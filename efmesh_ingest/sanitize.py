# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Sanitized feed for Sonoran (PREFLIGHT P6, option c, owner 2026-12-22).

Sonoran (the organiser dashboard) runs unmodified and subscribes ONLY to msh/<out_root>
(default msh/EFS), which only the ingest login may write and only the sonoran login may read.
For every envelope the ingest accepted, `Sanitizer.sanitize()` returns at most one new
envelope for that root, built from scratch (an allowlist of fields, never a copy):

* Ports: POSITION (latitude, longitude, precision only, capped at 19 bits and re-truncated
  however fine the input) and NODEINFO (id and both names = the pseudonym's short form, plus
  the role; no hardware model, public key, MAC or licence flag). Everything else is dropped:
  text (plain or compressed), telemetry (battery, device and environment), neighbour info,
  traceroute, routing, waypoints, paxcounter, range test, unknown ports.
* Never ciphertext: the output packet is DECODED (Sonoran's ingest reads `packet.decoded`
  when `encrypted` is empty), so Sonoran holds no encrypted bytes it or anyone could open
  with the published keys. Plaintext inputs (gateway with MQTT encryption off, or
  injection) are dropped, as in ingest.
* Pseudonyms: the sender (and a unicast destination) becomes alias(day_key, node), a
  32-bit number shown as a normal "!xxxxxxxx" id, stable for the day and unlinkable across
  days. day_key is random, memory only, and rotates at 06:00 EF time like ingest's own
  (pseudo.py), but it is a DIFFERENT key, so Sonoran's ids can't be joined to ingest's
  rows. Packet ids are re-mapped the same way (real ids count up per boot, which would
  link a node's pseudonyms across days); every gateway copy of one packet gets the same
  new id, so Sonoran still dedupes and counts copies.
* Opt-out: Data.bitfield bit 0 (OK to MQTT) must be set; a node seen with it off is
  dropped for the rest of the day (sticky), as is anything addressed to it; open deletion
  requests (ingest's `suppressed`) are dropped.
* Gateways: every public (msh/EF) gateway becomes the one label PUB_GW ("!00707562", the
  ASCII bytes of "pub", because Sonoran needs a hex id); trusted camp gateways (msh/EFT, ours)
  keep their id. One copy per (packet, gateway label) is forwarded. RSSI, SNR and hop counts
  are kept (that is the network-health part); relay byte, next hop, the gateway's clock
  (rx_time), want_ack, priority and transport are dropped.
* Fail closed: with `cleanup_stamp`, nothing is forwarded unless Sonoran's DB cleanup
  (efmesh-stack scripts/sonoran_cleanup.py) wrote that file within `stamp_max_age_s`.

The packet is decrypted and checked again here, independent of Ingestor's verdict
(defence in depth); MqttIngest additionally forwards only envelopes Ingestor returned
"new" or "dup" for (mqtt_client.forward_sanitized).
"""
from __future__ import annotations

import hashlib
import hmac
import os
from collections import Counter
from typing import Callable

from google.protobuf.message import DecodeError
from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2

from . import crypto
from .config import Config
from .ingest import BITFIELD_OK_TO_MQTT, parse_topic
from .position import coarsen
from .pseudo import DayKeys

BROADCAST = 0xFFFFFFFF
PUB_GW_NUM = int.from_bytes(b"pub", "big")          # 0x00707562
PUB_GW = f"!{PUB_GW_NUM:08x}"                       # "!00707562"
FORWARDED_PORTS = frozenset({portnums_pb2.POSITION_APP, portnums_pb2.NODEINFO_APP})
_VALID_PORTS = frozenset(v for v in portnums_pb2.PortNum.values() if v != 0)


def alias_ok(v: int) -> bool:
    """A usable pseudonym: a normal-looking node number. 0-3 are reserved by firmware
    (0 = unset, 1 = broadcast-no-LoRa), 0xFFFFFFFF is broadcast, PUB_GW_NUM is ours."""
    return 4 <= v < BROADCAST and v != PUB_GW_NUM


def _valid_data(raw: bytes) -> mesh_pb2.Data | None:
    """Decrypted bytes -> Data, or None. AES-CTR has no MAC, so (as Sonoran does) the
    known fields alone must reproduce the input; random bytes almost never do."""
    d = mesh_pb2.Data()
    try:
        d.ParseFromString(raw)
    except DecodeError:
        return None
    if d.portnum not in _VALID_PORTS:
        return None
    k = mesh_pb2.Data()
    k.CopyFrom(d)
    k.DiscardUnknownFields()
    return d if k.SerializeToString() == raw else None


class Sanitizer:
    def __init__(self, config: Config | None = None, out_root: str = "EFS",
                 suppressed: Callable[[], set[int]] = set,
                 cleanup_stamp: str | None = None, stamp_max_age_s: float = 7200.0,
                 memory: int = 200_000) -> None:
        self.cfg = config or Config()
        self.out_root = out_root
        self.suppressed = suppressed
        self.cleanup_stamp = cleanup_stamp
        self.stamp_max_age_s = stamp_max_age_s
        self.memory = memory
        self.keys: dict[str, bytes] = {n: crypto.expand_psk(p) for n, p in self.cfg.channels.items()}
        self.hashes: dict[str, int] = {n: crypto.channel_hash(n, k) for n, k in self.keys.items()}
        self.stats: Counter[str] = Counter()
        # Its own day key, independent of Ingestor's (Sonoran ids can't be joined to ingest
        # rows). grace 0: yesterday's pseudonyms die at 06:00 sharp.
        self.day = DayKeys(0, self.cfg.rotation_tz, self.cfg.rotation_hour)
        self._new_day()

    # ------------------------------------------------------------------ day state (memory only)
    def _new_day(self) -> None:
        self._alias: dict[int, int] = {}          # real -> alias
        self._taken: set[int] = set()             # aliases in use today
        self._opted_out: set[int] = set()         # seen with OK-to-MQTT off today (sticky)
        self._seen_out: dict[tuple[int, int, str], None] = {}   # (from, id, gw label) forwarded

    def _advance(self, now: float) -> None:
        if self.day.rotate_due(now):
            self.day.rotate(now)
            self.day.retire()                     # zero yesterday's key now
            self._new_day()
            self.stats["sanitize:rotated"] += 1

    def _hmac(self, label: bytes, *nums: int) -> bytes:
        msg = label + b"".join(n.to_bytes(4, "big") for n in nums)
        return hmac.new(bytes(self.day.cur.key), msg, hashlib.sha256).digest()

    def alias(self, node: int) -> int:
        a = self._alias.get(node)
        if a is not None:
            return a
        for ctr in range(64):
            v = int.from_bytes(self._hmac(b"node", ctr, node)[:4], "big")
            if alias_ok(v) and v not in self._taken:
                break
        else:                                     # pragma: no cover (2^-2000)
            raise RuntimeError("no free alias")
        self._alias[node] = v
        self._taken.add(v)
        return v

    def _packet_id(self, node: int, pid: int) -> int:
        return int.from_bytes(self._hmac(b"pkt", node, pid)[:4], "big") or 1

    # ------------------------------------------------------------------ checks
    def _drop(self, reason: str) -> list:
        self.stats["sanitize:drop:" + reason] += 1
        return []

    def stamp_fresh(self, now: float) -> bool:
        if self.cleanup_stamp is None:
            return True
        try:
            return now - os.stat(self.cleanup_stamp).st_mtime <= self.stamp_max_age_s
        except OSError:
            return False

    # ------------------------------------------------------------------ main
    def sanitize(self, topic: str, payload: bytes, now: float) -> list[tuple[str, bytes]]:
        """[] or [(topic, payload)] for msh/<out_root>."""
        self._advance(now)
        if not self.stamp_fresh(now):
            return self._drop("cleanup_stale")
        t = parse_topic(topic)
        if t is None:
            return self._drop("bad_topic")
        if t.root == self.cfg.trusted_root:
            label = t.gateway
        elif t.root == self.cfg.mqtt_root:
            label = PUB_GW
        else:
            return self._drop("wrong_root")
        key = self.keys.get(t.channel)
        if t.channel == "PKI" or key is None:
            return self._drop("channel")
        env = mqtt_pb2.ServiceEnvelope()
        try:
            env.ParseFromString(payload)
        except DecodeError:
            return self._drop("bad_envelope")
        if env.channel_id != t.channel or env.gateway_id != t.gateway or not env.HasField("packet"):
            return self._drop("envelope_mismatch")
        p = env.packet
        src = getattr(p, "from")
        if p.pki_encrypted:
            return self._drop("channel")
        if src == 0 or p.id == 0:
            return self._drop("bad_packet")
        if p.WhichOneof("payload_variant") != "encrypted":
            return self._drop("plaintext")
        if p.channel != self.hashes[t.channel]:
            return self._drop("decrypt_failed")
        if src in self.suppressed():
            return self._drop("deleted")
        if src in self._opted_out:
            return self._drop("opted_out")
        data = _valid_data(crypto.aes_ctr(key, src, p.id, p.encrypted))
        if data is None:
            return self._drop("decrypt_failed")
        if not (data.HasField("bitfield") and data.bitfield & BITFIELD_OK_TO_MQTT):
            self._opted_out.add(src)
            self._alias.pop(src, None)
            return self._drop("not_ok_to_mqtt")
        if data.portnum not in FORWARDED_PORTS:
            return self._drop("port")
        dst = p.to
        if dst not in (0, BROADCAST) and (dst in self._opted_out or dst in self.suppressed()):
            return self._drop("opted_out")

        sk = (src, p.id, label)
        if sk in self._seen_out:
            return self._drop("dup_copy")

        if data.portnum == portnums_pb2.POSITION_APP:
            body = self._position(data.payload)
        else:
            body = self._nodeinfo(data.payload, self.alias(src))
        if body is None:
            return self._drop("bad_payload")

        if t.root == self.cfg.trusted_root:
            self._taken.add(int(t.gateway[1:], 16))   # never hand a camp gateway's id out as an alias
        out = mesh_pb2.MeshPacket(
            to=dst if dst in (0, BROADCAST) else self.alias(dst),
            id=self._packet_id(src, p.id),
            hop_limit=p.hop_limit, hop_start=p.hop_start,
            rx_rssi=p.rx_rssi, rx_snr=p.rx_snr,
            decoded=mesh_pb2.Data(portnum=data.portnum, payload=body, bitfield=BITFIELD_OK_TO_MQTT))
        setattr(out, "from", self.alias(src))
        e = mqtt_pb2.ServiceEnvelope(packet=out, channel_id=t.channel, gateway_id=label)

        if len(self._seen_out) >= self.memory:
            for k in list(self._seen_out)[: self.memory // 2]:
                del self._seen_out[k]
        self._seen_out[sk] = None
        self.stats["sanitize:forwarded"] += 1
        return [(f"msh/{self.out_root}/2/e/{t.channel}/{label}", e.SerializeToString())]

    def _position(self, payload: bytes) -> bytes | None:
        pos = mesh_pb2.Position()
        try:
            pos.ParseFromString(payload)
        except DecodeError:
            return None
        if not pos.latitude_i and not pos.longitude_i:
            return None                           # no fix
        lat, lon, bits = coarsen(pos.latitude_i, pos.longitude_i, pos.precision_bits, self.cfg.max_precision_bits)
        return mesh_pb2.Position(latitude_i=lat, longitude_i=lon, precision_bits=bits).SerializeToString()

    def _nodeinfo(self, payload: bytes, alias: int) -> bytes | None:
        u = mesh_pb2.User()
        try:
            u.ParseFromString(payload)
        except DecodeError:
            return None
        short = f"{alias:08x}"[-4:]
        return mesh_pb2.User(id=f"!{alias:08x}", long_name=short, short_name=short,
                             role=u.role).SerializeToString()
