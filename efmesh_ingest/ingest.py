# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype
# Copyright (C) 2026 EF Mesh contributors
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version. This program is distributed WITHOUT ANY WARRANTY; see
# the LICENSE file for details.
"""MQTT ServiceEnvelope ingest: root + channel allowlist, decrypt, OK-to-MQTT
check, dedupe, re-coarsen, rate cap, store. Feed it (topic, payload, now); it never touches the network."""
from __future__ import annotations

import hashlib
import secrets
from collections import Counter
from dataclasses import dataclass, field

from google.protobuf.message import DecodeError
from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2

from . import crypto
from .config import Config
from .position import coarsen
from .pseudo import DayKeys
from .ratelimit import TokenBuckets
from .storage import Storage

_VALID_PORTS = frozenset(v for v in portnums_pb2.PortNum.values() if v != 0)
TEXT_PORTS = frozenset({portnums_pb2.TEXT_MESSAGE_APP, portnums_pb2.TEXT_MESSAGE_COMPRESSED_APP})
# Data.bitfield bit 0: the sender's "OK to MQTT" switch. Firmware uploads a
# gateway's own packets even when it is off (src/mqtt/MQTT.cpp), so ingest has
# to check it. Packets from firmware that predates the field don't carry it
# and are treated as not OK.
BITFIELD_OK_TO_MQTT = 1
# Stored label for EVERY public-root (msh/EF) gateway. Public gateways are often
# attendees' own phones or nodes, so their ids are never stored: public RF data
# is one aggregate per hour and nodes.last_gateway says only "a public gateway".
# Trusted camp gateways (msh/EFT, ours) keep their "!xxxxxxxx" id. Review
# 2026-12-22 H2. ("pub:*" still matches the old `gateway LIKE 'pub:%'` queries.)
PUBLIC_GW = "pub:*"


@dataclass
class RfAgg:
    """One gateway-hour of RF data (trusted gateway id, or PUBLIC_GW for all
    public gateways together): no node ids."""
    n: int = 0
    rssi: list[int] = field(default_factory=list)
    snr: list[float] = field(default_factory=list)

    def add(self, rssi: int | None, snr: float | None) -> None:
        self.n += 1
        if rssi is not None:
            self.rssi.append(rssi)
        if snr is not None:
            self.snr.append(snr)

    def row(self) -> tuple:
        r, s = self.rssi, self.snr
        return (self.n, len(r), sum(r), min(r, default=None), max(r, default=None),
                len(s), float(sum(s)), min(s, default=None), max(s, default=None))


@dataclass(frozen=True)
class Topic:
    root: str
    channel: str
    gateway: str


def parse_topic(topic: str) -> Topic | None:
    """msh/<root...>/2/e/<channelId>/!<gatewayId>"""
    parts = topic.split("/")
    if len(parts) < 6 or parts[0] != "msh":
        return None
    if parts[-4] != "2" or parts[-3] != "e":
        return None
    gw = parts[-1]
    if not gw.startswith("!") or len(gw) != 9:
        return None
    try:
        int(gw[1:], 16)
    except ValueError:
        return None
    return Topic("/".join(parts[1:-4]), parts[-2], gw)


class Ingestor:
    def __init__(self, storage: Storage, config: Config | None = None,
                 batch_size: int = 5000, dedupe_cache: int = 200_000) -> None:
        self.cfg = config or Config()
        self.db = storage
        self.buckets = TokenBuckets(self.cfg.gateway_rate_per_s, self.cfg.gateway_burst)
        self.keys: dict[str, bytes] = {n: crypto.expand_psk(p) for n, p in self.cfg.channels.items()}
        self.hashes: dict[str, int] = {n: crypto.channel_hash(n, k) for n, k in self.keys.items()}
        self.batch_size = batch_size
        self.dedupe_cache = dedupe_cache
        self.stats: Counter[str] = Counter()
        self._seen: dict[tuple[int, int], tuple[bytes, str]] = {}
        self._rx_seen: dict[tuple[int, int, str], None] = {}
        # (from, id) of packets a trusted gateway has already relayed, so the
        # first trusted copy is the one that sets nodes.last_trusted_*.
        # Memory only, bounded like _rx_seen.
        self._trusted_seen: dict[tuple[int, int], None] = {}
        # Key for the stored ciphertext digest. Memory only, new per process:
        # never written anywhere, so the stored digests can't be used to
        # confirm a guessed plaintext. See schema.sql (packets.ct_digest).
        self._digest_key = secrets.token_bytes(32)
        # Open deletion requests (table `suppressed`): dropped at ingest.
        # Re-read at every flush, so a request made from another process
        # (purge CLI) takes effect within flush_s.
        self._suppressed: set[int] = storage.suppressed_nodes()
        # Daily node pseudonyms (pseudo.py, M8). Rows written by an earlier
        # process are under a key that no longer exists: unlinkable, and they
        # would sit beside new rows for the same nodes, so they go now.
        self.day_keys = DayKeys(self.cfg.presence_window_s, self.cfg.rotation_tz, self.cfg.rotation_hour)
        n = storage.drop_keys_except(self.day_keys.cur.key_id)
        n += storage.conn.execute("DELETE FROM packets").rowcount
        if n:
            storage.scrub()
        self._reset_buffers()

    # ----------------------------------------------------------------- buffers
    def _reset_buffers(self) -> None:
        self._packets: list[tuple] = []
        self._rf: dict[tuple[str, int], RfAgg] = {}
        self._hops: Counter[tuple[str, int, int]] = Counter()
        self._heard: dict[int, tuple[float, str]] = {}
        self._theard: dict[int, tuple[float, str]] = {}
        self._cells: dict[int, tuple[int, int, int, float]] = {}
        self._texts: Counter[tuple[str, int]] = Counter()
        self._drops: Counter[tuple[str, int]] = Counter()
        self._pending = 0

    def _pk(self, node: int, pid: int) -> bytes:
        """packets key: keyed hash of (from, id), process-lifetime memory-only
        key, so dedupe works across the daily rotation and no id is stored."""
        return hashlib.blake2b(node.to_bytes(4, "big") + pid.to_bytes(4, "big"),
                               digest_size=16, key=self._digest_key).digest()

    def flush(self) -> None:
        current = self.db.suppressed_nodes()
        added = current - self._suppressed
        self._suppressed = current
        pks = {n: [self._pk(*k) for k in self._seen if k[0] == n] for n in added}
        for n in added:                 # requested from another process
            self._forget(n)
        cur, prev = self.day_keys.cur, self.day_keys.prev
        touched = set(self._heard) | set(self._theard) | set(self._cells)
        if prev is not None and touched:
            # grace window after rotation: carry the node's row (and cell) over
            self.db.rekey([(prev.pn(n), cur.pn(n)) for n in touched], cur.key_id)
        self.db.write_batch(
            [r[1:] for r in self._packets], self._rf, self._hops,
            {cur.pn(n): v for n, v in self._heard.items()},
            {cur.pn(n): v for n, v in self._cells.items()},
            self._texts, self._drops,
            {cur.pn(n): v for n, v in self._theard.items()}, key_id=cur.key_id)
        self._reset_buffers()
        for n in added:                 # rows a flush wrote while that request was committing
            self.db.delete_node(n, pseuds=self.day_keys.lookup(n), packet_keys=pks[n])

    def advance(self, now: float) -> None:
        """Day-key schedule (called on every envelope and by MqttIngest):
        at 06:00 EF time flush under the old key, then rotate; when the
        presence window after rotation has passed, delete every row still
        under the previous key and zero that key."""
        dk = self.day_keys
        if dk.rotate_due(now):
            self.flush()
            dk.rotate(now)
        if dk.grace_over(now):
            self.flush()
            self.db.drop_keys_except(dk.cur.key_id)
            dk.retire()
            self.db.scrub()

    def node_status(self, node: int, now: float, db: Storage | None = None) -> dict | None:
        """Bot "check": the asking node's pseudonyms are computed from its id at
        query time. db: e.g. the status endpoint's read-only connection."""
        return (db or self.db).node_status(self.day_keys.lookup(node), now)

    def maintenance(self, now: float) -> dict:
        """The scheduled job (MqttIngest.run: hourly and at start): flush, then
        the rolling retention purge, or, from Config.festival_end +
        wipe_after_days on, a wipe of every table. Returns row counts only."""
        self.advance(now)
        self.flush()
        cfg = self.cfg
        if cfg.festival_end is not None and now >= cfg.festival_end + cfg.wipe_after_days * 86400:
            out = {"wipe": self.db.wipe_all()}
            self._seen.clear()
            self._rx_seen.clear()
            self._trusted_seen.clear()
            self.buckets.forget(list(self.buckets._state))
        else:
            out = {"purge": self.db.purge(now, cfg.retention_days)}
        self._suppressed = self.db.suppressed_nodes()
        return out

    def delete_node(self, node: int, suppress_until: float | None = None) -> dict[str, int]:
        """Deletion request handled by the running ingester: forget the node
        in every in-memory buffer and cache (so the next flush can't
        re-create a row), then Storage.delete_node(). With suppress_until,
        its packets are dropped at ingest until then (see Config.suppress_until)."""
        if suppress_until is not None:
            self._suppressed.add(node)
        pks = [self._pk(*k) for k in self._seen if k[0] == node]
        self._forget(node)
        return self.db.delete_node(node, suppress_until, pseuds=self.day_keys.lookup(node), packet_keys=pks)

    def _forget(self, node: int) -> None:
        """Drop the node from every in-memory buffer and cache. It can also
        appear as a gateway id ("!xxxxxxxx": a camp gateway, or a phone proxy
        in the rate limiter and RF dedupe memory), so those go too."""
        gid = f"!{node:08x}"
        gws = {gid, "pub:" + gid}
        self._packets = [r for r in self._packets if r[0] != node]
        for buf in (self._rf, self._hops):
            for k in [k for k in buf if k[0] in gws]:
                del buf[k]
        for buf in (self._heard, self._theard, self._cells):
            buf.pop(node, None)
        for buf in (self._heard, self._theard):
            for n, (t, g) in list(buf.items()):
                if g in gws:
                    buf[n] = (t, None)
        for k in [k for k in self._seen if k[0] == node]:
            del self._seen[k]
        for k in [k for k in self._trusted_seen if k[0] == node]:
            del self._trusted_seen[k]
        for k in [k for k in self._rx_seen if k[0] == node or k[2] in gws]:
            del self._rx_seen[k]
        self.buckets.forget(gws)

    def _drop(self, reason: str, now: float) -> str:
        self.stats["drop:" + reason] += 1
        self._drops[(reason, int(now // 3600))] += 1
        return "drop:" + reason

    def _tick(self) -> None:
        self._pending += 1
        if self._pending >= self.batch_size:
            self.flush()

    # ------------------------------------------------------------------ ingest
    def ingest(self, topic: str, payload: bytes, now: float) -> str:
        try:
            return self._ingest(topic, payload, now)
        finally:
            self._tick()

    def _ingest(self, topic: str, payload: bytes, now: float) -> str:
        self.advance(now)
        t = parse_topic(topic)
        if t is None:
            return self._drop("bad_topic", now)
        trusted = t.root == self.cfg.trusted_root
        # gw = what may be stored; rx = the real per-gateway key, memory only
        # (rate limit, per-(packet, gateway) RF dedupe).
        if trusted:
            gw = rx = t.gateway
        elif t.root == self.cfg.mqtt_root:
            gw, rx = PUBLIC_GW, "pub:" + t.gateway
        else:
            return self._drop("wrong_root", now)
        if trusted and int(t.gateway[1:], 16) in self._suppressed:
            return self._drop("deleted", now)    # a camp gateway whose owner asked for deletion
        if t.channel == "PKI":
            return self._drop("pki", now)
        key = self.keys.get(t.channel)
        if key is None:
            return self._drop("channel_not_allowed", now)
        if not self.buckets.allow(rx, now):
            return self._drop("rate_limited", now)

        env = mqtt_pb2.ServiceEnvelope()
        try:
            env.ParseFromString(payload)
        except DecodeError:
            return self._drop("bad_envelope", now)
        if env.channel_id != t.channel or env.gateway_id != t.gateway:
            return self._drop("envelope_mismatch", now)
        p = env.packet
        if p.pki_encrypted:
            return self._drop("pki", now)
        from_node = getattr(p, "from")
        if from_node == 0 or p.id == 0:
            return self._drop("bad_packet", now)
        if from_node in self._suppressed:
            return self._drop("deleted", now)    # deletion request: nothing about it is kept
        if p.WhichOneof("payload_variant") != "encrypted":
            # Plaintext on an encrypted topic: gateway with MQTT encryption
            # off, or injection. See Config.accept_plaintext.
            if not self.cfg.accept_plaintext or not p.HasField("decoded"):
                return self._drop("plaintext", now)
            data, ct = p.decoded, p.decoded.SerializeToString()
        else:
            data, ct = None, p.encrypted
            if p.channel != self.hashes[t.channel]:
                return self._drop("decrypt_failed", now)

        digest = hashlib.blake2b(ct, digest_size=16, key=self._digest_key).digest()
        pk = (from_node, p.id)
        prev = self._seen.get(pk)
        if prev is None:
            prev = self.db.packet_digest(self._pk(from_node, p.id))
            if prev is not None:
                self._remember(pk, prev)
        if prev is not None and prev == (digest, t.channel):
            self._record_rx(pk, rx, gw, p, now)
            if trusted and self._record_trusted(pk, gw, now):
                # A duplicate for the public dedupe can still be the first
                # copy a trusted gateway relayed: the trusted cross-check and
                # the busy evidence must not depend on which root's copy
                # arrived first.
                self._position_from_trusted_dup(key, from_node, p, now)
            self.stats["dup"] += 1
            return "dup"

        if data is None:
            data = mesh_pb2.Data()
            try:
                data.ParseFromString(crypto.aes_ctr(key, from_node, p.id, ct))
            except DecodeError:
                return self._drop("decrypt_failed", now)
            # CTR has no MAC: a wrong key gives random bytes that sometimes
            # still parse. A real packet always has a known, non-zero portnum.
            if data.portnum not in _VALID_PORTS:
                return self._drop("decrypt_failed", now)

        if not (data.HasField("bitfield") and data.bitfield & BITFIELD_OK_TO_MQTT):
            # Sender has "OK to MQTT" off (or firmware too old to say).
            # Nothing about it is kept, not even that it was heard.
            return self._drop("not_ok_to_mqtt", now)

        if prev is not None:
            # Same (from, id) but different ciphertext or channel: someone is
            # replaying or colliding. Keep the first; count the conflict.
            return self._drop("dedupe_conflict", now)

        self._remember(pk, (digest, t.channel))
        self._packets.append((from_node, self._pk(from_node, p.id), now, t.channel, data.portnum, digest))
        self._record_rx(pk, rx, gw, p, now)
        if now >= self._heard.get(from_node, (0.0, ""))[0]:
            self._heard[from_node] = (now, gw)
        first_trusted = trusted and self._record_trusted(pk, gw, now)

        if data.portnum in TEXT_PORTS:
            self._texts[(t.channel, int(now // 3600))] += 1   # count only
        elif data.portnum == portnums_pb2.POSITION_APP and first_trusted:
            # Busy evidence comes only from packets a trusted gateway heard:
            # channel keys are published, so anyone on msh/EF can forge
            # positions for invented or real node ids. A position whose public
            # copy came first is picked up when the trusted copy arrives.
            self._handle_position(from_node, p.id, data.payload, now)
        self.stats["new"] += 1
        return "new"

    def _remember(self, pk: tuple[int, int], val: tuple[bytes, str]) -> None:
        if len(self._seen) >= self.dedupe_cache:
            for k in list(self._seen)[: self.dedupe_cache // 2]:
                del self._seen[k]
        self._seen[pk] = val

    def _record_rx(self, pk: tuple[int, int], rx: str, gw: str, p, now: float) -> None:
        """Add this gateway's copy to the gateway-hour aggregate `gw`, first
        copy per (packet, real gateway `rx`) only, so the public bucket still
        counts packet-gateway pairs. The node and public gateway ids are used
        for that check in memory and not stored."""
        rk = (pk[0], pk[1], rx)
        if rk in self._rx_seen:
            return
        if len(self._rx_seen) >= self.cfg.rx_dedupe_cache:
            for k in list(self._rx_seen)[: self.cfg.rx_dedupe_cache // 2]:
                del self._rx_seen[k]
        self._rx_seen[rk] = None
        hour = int(now // 3600)
        agg = self._rf.get((gw, hour))
        if agg is None:
            agg = self._rf[(gw, hour)] = RfAgg()
        agg.add(p.rx_rssi or None, p.rx_snr if p.rx_snr else None)
        hops = p.hop_start - p.hop_limit if p.hop_start else -1
        self._hops[(gw, hour, max(-1, min(hops, 7)))] += 1

    def _record_trusted(self, pk: tuple[int, int], gw: str, now: float) -> bool:
        """A trusted gateway relayed this packet. The first trusted copy per
        packet sets the node's last_trusted_heard / last_trusted_gateway (the
        RF cross-check); later trusted copies of the same packet don't move it.
        Public copies never get here. Returns True for the first trusted copy."""
        if pk in self._trusted_seen:
            return False
        if len(self._trusted_seen) >= self.cfg.rx_dedupe_cache:
            for k in list(self._trusted_seen)[: self.cfg.rx_dedupe_cache // 2]:
                del self._trusted_seen[k]
        self._trusted_seen[pk] = None
        if now >= self._theard.get(pk[0], (0.0, ""))[0]:
            self._theard[pk[0]] = (now, gw)
        return True

    def _position_from_trusted_dup(self, key: bytes, node: int, p, now: float) -> None:
        """First trusted copy of a packet already accepted from the public
        root (same ciphertext, so the OK-to-MQTT check already passed): if it
        is a position, store its cell now."""
        if p.WhichOneof("payload_variant") == "encrypted":
            data = mesh_pb2.Data()
            try:
                data.ParseFromString(crypto.aes_ctr(key, node, p.id, p.encrypted))
            except DecodeError:
                return
        else:
            data = p.decoded
        if data.portnum == portnums_pb2.POSITION_APP:
            self._handle_position(node, p.id, data.payload, now)

    def _handle_position(self, node: int, pid: int, payload: bytes, now: float) -> None:
        pos = mesh_pb2.Position()
        try:
            pos.ParseFromString(payload)
        except DecodeError:
            self.stats["bad_position"] += 1
            return
        if not pos.HasField("latitude_i") or not pos.HasField("longitude_i"):
            return
        if pos.latitude_i == 0 and pos.longitude_i == 0:
            return
        lat, lon, bits = coarsen(pos.latitude_i, pos.longitude_i, pos.precision_bits,
                                 self.cfg.max_precision_bits)
        # The exact values never leave this function, and only the latest
        # cell per node is kept (no per-fix history).
        cur = self._cells.get(node)
        if cur is None or cur[3] <= now:
            self._cells[node] = (lat, lon, bits, now)
