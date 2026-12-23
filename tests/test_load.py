# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""300 gateways each relaying the same 2,000 packets (600,000 envelopes).
Checks dedupe correctness and that the whole run takes under 60 s."""
import random
import time

from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.storage import Storage

from . import synth

T0 = 1_780_000_000.0
N_GW, N_PKT = 300, 2000
TRUSTED_GW = 7


def test_dedupe_300_gateways_2000_packets_under_60s(tmp_path):
    start = time.perf_counter()
    rng = random.Random(3)
    packets = []
    for i in range(N_PKT):
        node = 1000 + i % 400
        kind = i % 4
        if kind == 0:
            ch, d = "forest-chat", synth.data_position(43.70 + rng.random() * 0.01, -86.37 + rng.random() * 0.02)
        elif kind == 1:
            ch, d = "forest-chat", synth.data_text("hello")
        elif kind == 2:
            ch, d = "Weather", synth.data_telemetry()
        else:
            ch, d = "MediumFast", synth.data_telemetry()
        packets.append((ch, synth.encrypted_packet(ch, node, 0x10000 + i, d)))

    db = Storage(str(tmp_path / "load.db"))
    ing = Ingestor(db, Config())   # default rate cap 20/s, burst 200
    gws = [synth.gw_id(0x100 + g) for g in range(N_GW)]
    for i, (ch, p) in enumerate(packets):
        now = T0 + i * 0.5         # each gateway sends 2 env/s: under the cap
        for g, gw in enumerate(gws):
            topic, payload = synth.envelope(ch, gw, p, rssi=-60 - g % 60, snr=(g % 20) / 2)
            if g == TRUSTED_GW:   # one camp gateway; its copies are dups, positions taken from them
                topic, payload = synth.trusted((topic, payload))
            ing.ingest(topic, payload, now + g * 1e-4)
    ing.flush()
    elapsed = time.perf_counter() - start

    c = db.conn
    assert ing.stats["new"] == N_PKT
    assert ing.stats["dup"] == N_PKT * (N_GW - 1)
    assert sum(v for k, v in ing.stats.items() if k.startswith("drop:")) == 0
    assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == N_PKT
    # RF aggregates: every gateway heard every packet once, no node ids; the
    # public gateways share one bucket, only the trusted one keeps its id.
    assert c.execute("SELECT SUM(n), COUNT(DISTINCT gateway) FROM rf_hourly").fetchone() == (N_PKT * N_GW, 2)
    assert c.execute("SELECT SUM(n) FROM rf_hops").fetchone()[0] == N_PKT * N_GW
    assert c.execute("SELECT MIN(rssi_min), MAX(rssi_max) FROM rf_hourly").fetchone() == (-119, -60)
    # first-seen = the first gateway's time for every packet
    assert [r[0] for r in c.execute("SELECT first_seen FROM packets ORDER BY first_seen")] == \
        [T0 + i * 0.5 for i in range(N_PKT)]
    assert c.execute("SELECT SUM(n) FROM text_counts").fetchone()[0] == N_PKT // 4
    # Positions: only the latest coarse cell per node (100 nodes sent fixes), all
    # stored from the trusted gateway's copies even though a public copy came first.
    assert c.execute("SELECT COUNT(*), MAX(cell_bits) FROM nodes WHERE cell_lat_i IS NOT NULL").fetchone() == (100, 19)
    print(f"\nload: {N_GW * N_PKT} envelopes in {elapsed:.1f}s "
          f"({N_GW * N_PKT / elapsed:,.0f}/s incl. generation)")
    assert elapsed < 60
