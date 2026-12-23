# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""End-to-end driver, run by run_e2e.sh (not collected by pytest).

  e2e.py publish --port P --cafile C --password-file F --stats S --plan OUT
      positive control first, then ~2,000 envelopes from 20 fake public gateways and
      5 trusted camp gateways (msh/EFT, camp login), a forged public crowd at Stage C
      (MQTT v5, so the broker's PUBACK reason code shows ACL refusals),
      then the special cases; waits until ingest has processed everything.
  e2e.py check --plan OUT --db DB --stats S --busy J
      assertions against the ingest DB, its counters and the internal busy JSON.
"""
from __future__ import annotations

import argparse
import json
import random
import sqlite3
import ssl
import sys
import threading
import time
from pathlib import Path

import paho.mqtt.client as mqtt
from meshtastic.protobuf import mesh_pb2, portnums_pb2

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from efmesh_ingest import crypto  # noqa: E402
from tests import synth  # noqa: E402

RC_NOT_AUTHORIZED = 135
GATEWAYS = [f"!e2e000{n:02x}" for n in range(1, 21)]
# camp/stage gateways, camp-sherwood login, msh/EFT. Five, so each sends ~100 envelopes in one go,
# under the per-gateway bucket burst (200), like the public ones.
TRUSTED_GWS = [f"!ca0e2e{n:02x}" for n in range(1, 6)]
SPOOF_GW = "!5f00f001"           # an id nobody connects as; published by GATEWAYS[0]
CONTROL_NODE, OPT_NODE, WK_NODE, PKI_NODE = 0x0C0C0001, 0x0FF00001, 0x0BAD0001, 0x0BB10001
WRONG_PSK = "d3Jvbmcta2V5LXdyb25nLWtleS13cm9uZy1rZXktISE="
N_A, N_B, N_OUT = 120, 40, 90      # nodes per stage: A -> Busy, B -> Normal, C -> Quiet
SPOOF_BURST = 260                  # > token-bucket burst (200)
N_FAKE, FAKE_BASE = 60, 0xFA0E2E00  # invented node ids, positions at Stage C, ONE public gateway
STAGE_C = (43.703, -86.347)


# ------------------------------------------------------------------ publisher
class Gw:
    def __init__(self, cid: str, port: int, cafile: str, pw: str, user: str = "efgw") -> None:
        self.acks: dict[int, int] = {}
        self.cv = threading.Condition()
        self.ready = threading.Event()
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cid, protocol=mqtt.MQTTv5)
        c.tls_set_context(ssl.create_default_context(cafile=cafile))  # full verify (SAN has 127.0.0.1)
        c.username_pw_set(user, pw)
        c.max_inflight_messages_set(20)
        c.on_connect = lambda cl, u, f, rc, p: (rc.is_failure or self.ready.set())
        c.on_publish = self._on_publish
        self.c = c
        c.connect("127.0.0.1", port, 30)
        c.loop_start()
        if not self.ready.wait(15):
            raise SystemExit(f"FAIL gateway {cid} could not connect")

    def _on_publish(self, client, userdata, mid, reason_code, properties) -> None:
        with self.cv:
            self.acks[mid] = reason_code.value
            self.cv.notify_all()

    def pub(self, items: list[tuple[str, bytes]]) -> list[int]:
        mids = [self.c.publish(t, p, qos=1).mid for t, p in items]
        with self.cv:
            if not self.cv.wait_for(lambda: all(m in self.acks for m in mids), 60):
                raise SystemExit("FAIL missing PUBACKs")
            return [self.acks[m] for m in mids]

    def close(self) -> None:
        self.c.disconnect()
        self.c.loop_stop()


def read_stats(path: str) -> dict:
    try:
        return json.loads(Path(path).read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def processed(st: dict) -> int:
    return sum(v for k, v in st.items() if k in ("new", "dup") or k.startswith("drop:"))


def wait_processed(stats: str, n: int, timeout: float) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        st = read_stats(stats)
        if processed(st) >= n:
            return st
        time.sleep(0.5)
    return read_stats(stats)


def node_pos(i: int, rng: random.Random) -> tuple[float, float]:
    lat = 43.7015 + rng.random() * 0.003
    if i < N_A:
        return lat, -86.3685 + rng.random() * 0.003
    if i < N_A + N_B:
        return lat, -86.3585 + rng.random() * 0.003
    return 43.73 + rng.random() * 0.01, -86.40 + rng.random() * 0.01


def cmd_publish(a) -> int:
    pw = Path(a.password_file).read_text().strip("\r\n")
    plan: dict = {"results": {}}
    gws = {g: Gw(g, a.port, a.cafile, pw) for g in GATEWAYS}
    camp_pw = Path(a.camp_password_file).read_text().strip("\r\n")
    tgws = {g: Gw(g, a.camp_port, a.cafile, camp_pw, user="camp-sherwood") for g in TRUSTED_GWS}
    g0, g1 = gws[GATEWAYS[0]], gws[GATEWAYS[1]]

    # 1. positive control: one known-good packet must arrive and be counted
    ctl = synth.msg("forest-chat", CONTROL_NODE, 0x100, synth.data_text("control"), gateway=GATEWAYS[0])
    plan["results"]["control_rc"] = g0.pub([ctl])[0]
    st = wait_processed(a.stats, 1, 20)
    plan["results"]["control_stats"] = st
    if st.get("new") != 1:
        print(f"FAIL positive control not counted by ingest (stats={st})")
        Path(a.plan).write_text(json.dumps(plan))
        return 1
    print("PASS positive control: known-good packet arrived and counted (new=1)")

    # 2. bulk: 250 nodes x (position + text/telemetry), each heard by 1-6 public gateways and one
    #    trusted camp gateway (published last, so its copy is usually a dup), ~5% resent
    rng = random.Random(7)
    uniques = []
    for i in range(N_A + N_B + N_OUT):
        node = 0x1000 + i
        lat, lon = node_pos(i, rng)
        uniques.append(("MediumFast", synth.encrypted_packet("MediumFast", node, 0x20000 + 2 * i,
                                                             synth.data_position(lat, lon))))
        ch, d = (("forest-chat", synth.data_text("hi")) if i % 2 else ("Weather", synth.data_telemetry()))
        uniques.append((ch, synth.encrypted_packet(ch, node, 0x20000 + 2 * i + 1, d)))
    per_gw: dict[str, list] = {g: [] for g in GATEWAYS + TRUSTED_GWS}
    pairs = resends = 0
    for ch, p in uniques:
        for g in rng.sample(GATEWAYS, rng.randint(1, 6)) + [rng.choice(TRUSTED_GWS)]:
            env = synth.envelope(ch, g, p, rssi=-60 - rng.randint(0, 50), snr=rng.randint(-10, 10) / 2)
            if g in TRUSTED_GWS:
                env = synth.trusted(env)
            per_gw[g].append(env)
            pairs += 1
            if rng.random() < 0.05:
                per_gw[g].append(env)          # same gateway re-sends the same envelope
                resends += 1
    bulk_rcs = []
    for g, items in per_gw.items():
        rng.shuffle(items)
        bulk_rcs += (tgws[g] if g in TRUSTED_GWS else gws[g]).pub(items)
    bulk_n = len(bulk_rcs)
    plan.update(n_nodes=len(uniques) // 2, n_unique=len(uniques), pairs=pairs, resends=resends,
                bulk=bulk_n)
    plan["results"]["bulk_rc_nonzero"] = sum(1 for r in bulk_rcs if r != 0)
    wait_processed(a.stats, 1 + bulk_n, 60)

    # 3. forged crowd: invented node ids with valid-key positions at the empty Stage C, all via one
    #    public gateway (efmesh-sim bug 2). Must not change Stage C's level.
    fake = [synth.msg("forest-chat", FAKE_BASE + i, 0x500 + i, synth.data_position(*STAGE_C, 19),
                      gateway=GATEWAYS[2]) for i in range(N_FAKE)]
    plan["results"]["fake_rc_nonzero"] = sum(1 for r in gws[GATEWAYS[2]].pub(fake) if r != 0)
    wait_processed(a.stats, 1 + bulk_n + N_FAKE, 60)

    # 4. special cases
    h_mf = crypto.channel_hash("MediumFast", crypto.expand_psk("AQ=="))
    pki_pkt = synth.encrypted_packet("MediumFast", PKI_NODE, 0x300, synth.data_text("dm"))
    pki_pkt.channel = 0
    pki_pkt.pki_encrypted = True
    pki = synth.envelope("PKI", GATEWAYS[1], pki_pkt)
    opt = synth.envelope("forest-chat", GATEWAYS[1], synth.encrypted_packet(
        "forest-chat", OPT_NODE, 0x400,
        mesh_pb2.Data(portnum=portnums_pb2.TEXT_MESSAGE_APP, payload=b"opted out", bitfield=0)))
    wk = synth.msg("MediumFast", WK_NODE, 0x7000, synth.data_text("wrong key"), gateway=GATEWAYS[1],
                   psk_b64=WRONG_PSK, hash_override=h_mf)
    plan["results"]["pki_rc"], plan["results"]["opt_rc"], plan["results"]["wk_rc"] = g1.pub([pki, opt, wk])

    # spoofed gateway id: GATEWAYS[0] publishes under SPOOF_GW (topic + envelope), copies of
    # already-ingested packets, as a single burst bigger than the per-gateway bucket
    spoof = [synth.envelope(ch, SPOOF_GW, p) for ch, p in
             (uniques[k % len(uniques)] for k in range(SPOOF_BURST))]
    srcs = g0.pub(spoof)
    plan["results"]["spoof_rc_ok"] = sum(1 for r in srcs if r == 0)
    plan["spoof_sent"] = len(spoof)
    # broker-accepted specials: opt + wk + spoof burst (+ pki only if the broker leaked it)
    accepted = 1 + bulk_n + N_FAKE + 2 + plan["results"]["spoof_rc_ok"] + (plan["results"]["pki_rc"] == 0)
    plan["expected_processed"] = accepted
    plan["stats_before_stop"] = wait_processed(a.stats, accepted, 60)
    for g in [*gws.values(), *tgws.values()]:
        g.close()
    Path(a.plan).write_text(json.dumps(plan, indent=1))
    print(f"published: control 1, bulk {bulk_n} ({plan['n_unique']} unique packets, {pairs} "
          f"packet-gateway pairs, {resends} same-gateway resends) from {len(GATEWAYS)} gateways, "
          f"forged crowd {N_FAKE}, specials 3, spoof burst {len(spoof)}; "
          f"total {1 + bulk_n + N_FAKE + 3 + len(spoof)}")
    return 0


# ---------------------------------------------------------------------- check
def cmd_check(a) -> int:
    plan = json.loads(Path(a.plan).read_text())
    r = plan["results"]
    st = read_stats(a.stats)
    db = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
    q = lambda sql, *p: db.execute(sql, p).fetchone()[0]  # noqa: E731
    fails = 0

    def check(ok: bool, msg: str, detail: str = "") -> None:
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + msg + (f"  [{detail}]" if detail else ""))
        fails += not ok

    U = plan["n_unique"]
    check(r["control_rc"] == 0 and r["control_stats"].get("new") == 1,
          "positive control accepted by broker and counted by ingest")
    check(r["bulk_rc_nonzero"] == 0, "broker accepted every legitimate gateway publish",
          f"{plan['bulk']} PUBACKs, {r['bulk_rc_nonzero']} non-zero")
    check(processed(st) == plan["expected_processed"],
          "ingest processed exactly the broker-accepted envelopes",
          f"{processed(st)} of {plan['expected_processed']}")
    # PKI
    check(r["pki_rc"] == RC_NOT_AUTHORIZED and st.get("drop:pki", 0) == 0,
          "ACL refused PKI-topic publish (PUBACK 0x87) and ingest never saw it",
          f"rc={r['pki_rc']} drop:pki={st.get('drop:pki', 0)}")
    # opted out / wrong key
    check(r["opt_rc"] == 0 and st.get("drop:not_ok_to_mqtt") == 1,
          "opted-out (bitfield 0) packet dropped by ingest, nothing stored",
          f"drop:not_ok_to_mqtt={st.get('drop:not_ok_to_mqtt')}")
    check(r["wk_rc"] == 0 and st.get("drop:decrypt_failed") == 1,
          "wrong-key packet dropped by ingest, nothing stored",
          f"drop:decrypt_failed={st.get('drop:decrypt_failed')}")
    # spoofed gateway id (KNOWN LIMITATION: the broker cannot bind topics to client ids)
    rl = st.get("drop:rate_limited", 0)
    spoof_dup = plan["results"]["spoof_rc_ok"] - rl
    check(r["spoof_rc_ok"] == plan["spoof_sent"],
          "spoofed-gateway-id publishes ACCEPTED by broker (known limitation)",
          f"{r['spoof_rc_ok']}/{plan['spoof_sent']} PUBACK 0")
    check(0 < rl < plan["spoof_sent"], "ingest rate-capped the spoofed gateway id",
          f"rate_limited={rl} of {plan['spoof_sent']}")
    # dedupe
    exp_dup = (plan["bulk"] - U) + spoof_dup
    check(st.get("new") == 1 + U + N_FAKE and q("SELECT COUNT(*) FROM packets") == 1 + U + N_FAKE,
          "dedupe: one stored packet per unique (from, id); spoofed copies added none",
          f"new={st.get('new')} packets={q('SELECT COUNT(*) FROM packets')} expected {1 + U + N_FAKE}")
    check(st.get("dup") == exp_dup, "dedupe: every cross-gateway copy, resend and spoofed copy counted as dup",
          f"dup={st.get('dup')} expected {exp_dup}")
    all_rf = q("SELECT COALESCE(SUM(n),0) FROM rf_hourly")
    spoof_pairs = min(spoof_dup, plan["n_unique"])      # spoofed copies of distinct packets
    check(all_rf == plan["pairs"] + 1 + N_FAKE + spoof_pairs,
          "RF aggregates: one per (packet, gateway); same-gateway resends not double-counted",
          f"{all_rf} vs {plan['pairs'] + 1 + N_FAKE} + {spoof_pairs} spoofed")
    gws = {g for (g,) in db.execute("SELECT gateway FROM rf_hourly UNION SELECT gateway FROM rf_hops")}
    check(gws == set(TRUSTED_GWS) | {"pub:*"},
          "RF rows: camp-login (msh/EFT) ids + ONE public bucket 'pub:*', no public gateway id", str(sorted(gws)))
    lastgw = {g for (g,) in db.execute("SELECT DISTINCT last_gateway FROM nodes")}
    check(lastgw <= set(TRUSTED_GWS) | {"pub:*"}, "nodes.last_gateway holds no public gateway id", str(sorted(lastgw)))
    dump = "\n".join(db.iterdump())
    cols = {r[1] for t in ("nodes", "packets") for r in db.execute(f"PRAGMA table_info({t})")}
    check(not cols & {"node", "from_node", "packet_id"} and
          q("SELECT COUNT(*) FROM nodes WHERE length(pseud) != 16") == 0 and str(CONTROL_NODE) not in dump,
          "nodes/packets keyed by pseudonyms: no raw node id stored")
    check(not any(g[1:] in dump for g in GATEWAYS + [SPOOF_GW]),
          "no public or spoofed gateway id anywhere in the DB")
    check(q("SELECT COUNT(*) FROM nodes") == plan["n_nodes"] + 1 + N_FAKE,
          "nodes table: exactly the real nodes + control + forged ids",
          f"{q('SELECT COUNT(*) FROM nodes')}")
    check(q("SELECT COUNT(*) FROM nodes WHERE last_trusted_heard IS NOT NULL") == plan["n_nodes"],
          "trusted cross-check: every real node heard by a camp gateway, even when a public copy came first",
          f"{q('SELECT COUNT(*) FROM nodes WHERE last_trusted_heard IS NOT NULL')} of {plan['n_nodes']}")
    check(r["fake_rc_nonzero"] == 0 and q("SELECT COUNT(*) FROM nodes WHERE "
                                          "cell_lat_i IS NOT NULL OR last_trusted_heard IS NOT NULL") == plan["n_nodes"],
          "forged public crowd: accepted by broker, but no cell or trusted presence stored")
    other = {k: v for k, v in st.items() if k.startswith("drop:") and k not in
             ("drop:not_ok_to_mqtt", "drop:decrypt_failed", "drop:rate_limited")}
    check(not other, "no unexpected drop reasons", str(other))
    # busy JSON (internal only, M6): not world-readable, and still no ids or counts
    mode = Path(a.busy).stat().st_mode & 0o777
    check(mode == 0o640, "busy JSON written 0640 (not world-readable)", oct(mode))
    raw = Path(a.busy).read_text()
    pub = json.loads(raw)
    stages = pub.get("stages", [])
    shape_ok = (set(pub) == {"generated_at", "stages"} and len(stages) == 3
                and all(set(s) == {"stage", "level"} for s in stages)
                and all(s["level"] in ("Quiet", "Normal", "Busy", "Packed") for s in stages))
    check(shape_ok, "busy JSON: only generated_at + {stage, level} entries")
    check("!" not in raw and "e2e" not in raw and not any(c in raw for c in ("lat", "lon", "count")),
          "busy JSON carries no ids, cells or counts")
    levels = {s["stage"]: s["level"] for s in stages}
    check(levels == {"Stage A (fake)": "Busy", "Stage B (fake)": "Normal", "Stage C (fake)": "Quiet"},
          "busy JSON levels match the synthetic crowd (A Busy, B Normal, C Quiet despite "
          f"{N_FAKE} forged public positions there)", str(levels))
    print(f"summary: {'PASS' if not fails else 'FAIL'} ({fails} failed)")
    return 1 if fails else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("publish")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--cafile", required=True)
    p.add_argument("--password-file", required=True)
    p.add_argument("--camp-port", type=int, required=True)
    p.add_argument("--camp-password-file", required=True)
    p.add_argument("--stats", required=True)
    p.add_argument("--plan", required=True)
    c = sub.add_parser("check")
    c.add_argument("--plan", required=True)
    c.add_argument("--db", required=True)
    c.add_argument("--stats", required=True)
    c.add_argument("--busy", required=True)
    a = ap.parse_args()
    return cmd_publish(a) if a.cmd == "publish" else cmd_check(a)


if __name__ == "__main__":
    sys.exit(main())
