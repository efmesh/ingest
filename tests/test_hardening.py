# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Review fixes: opt-out, root, keyed digest, no movement trail, busy-index
noise, secure deletion. Each test here failed on the pre-fix code."""
import hashlib
import json
import random
from pathlib import Path

import pytest
from meshtastic.protobuf import mesh_pb2, portnums_pb2

from efmesh_ingest.busy import Publisher, load_stages
from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.storage import Storage

from . import synth

T0 = 1_780_000_000.0
STAGES = load_stages((Path(__file__).parent.parent / "config" / "stages.fake.geojson").read_text())
A = (43.703, -86.367)   # inside Stage A (fake)


@pytest.fixture
def ing():
    db = Storage()
    yield Ingestor(db, Config(laplace_b=0))
    db.close()


def q(ing, sql, *a):
    ing.flush()
    return ing.db.conn.execute(sql, a).fetchall()


# ------------------------------------------------------- 1. OK-to-MQTT opt-out
def _telemetry(bitfield=None):
    d = mesh_pb2.Data(portnum=portnums_pb2.TELEMETRY_APP, payload=b"\x08\x01")
    if bitfield is not None:
        d.bitfield = bitfield
    return d


@pytest.mark.parametrize("bitfield,expect", [
    (None, "drop:not_ok_to_mqtt"),   # old firmware: field absent
    (0, "drop:not_ok_to_mqtt"),      # OK to MQTT switched off
    (2, "drop:not_ok_to_mqtt"),      # other bits set, bit 0 clear
    (1, "new"),
    (3, "new"),
])
def test_ok_to_mqtt_bit_required(ing, bitfield, expect):
    assert ing.ingest(*synth.msg("MediumFast", 7, 1, _telemetry(bitfield)), now=T0) == expect
    if expect != "new":
        assert q(ing, "SELECT COUNT(*) FROM packets") == [(0,)]
        assert q(ing, "SELECT COUNT(*) FROM nodes") == [(0,)]
        assert q(ing, "SELECT n FROM drops WHERE reason='not_ok_to_mqtt'") == [(1,)]


def test_opt_out_applies_to_positions_and_plaintext():
    db = Storage()
    ing = Ingestor(db, Config(accept_plaintext=True))
    pos = synth.data_position(*A)
    pos.ClearField("bitfield")
    assert ing.ingest(*synth.msg("forest-chat", 8, 1, pos), now=T0) == "drop:not_ok_to_mqtt"
    p = mesh_pb2.MeshPacket(id=5, decoded=_telemetry(None))
    setattr(p, "from", 9)
    assert ing.ingest(*synth.envelope("MediumFast", "!0000aaaa", p), now=T0) == "drop:not_ok_to_mqtt"
    ing.flush()
    assert db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 0


# ------------------------------------------------------------- 2. root topic
def test_wrong_root_dropped(ing):
    for root in ("msh/US", "msh/US/AZ", "msh/ef", "msh/EF/extra"):
        topic, payload = synth.msg("MediumFast", 7, 1, synth.data_telemetry())
        topic = topic.replace(synth.ROOT, root, 1)
        assert ing.ingest(topic, payload, now=T0) == "drop:wrong_root", root
    assert q(ing, "SELECT COUNT(*) FROM packets") == [(0,)]
    assert ing.ingest(*synth.msg("MediumFast", 7, 1, synth.data_telemetry()), now=T0) == "new"


def test_root_is_configurable():
    ing = Ingestor(Storage(), Config(mqtt_root="EF27"))
    topic, payload = synth.msg("MediumFast", 7, 1, synth.data_telemetry())
    assert ing.ingest(topic, payload, now=T0) == "drop:wrong_root"
    assert ing.ingest(topic.replace("msh/EF/", "msh/EF27/", 1), payload, now=T0) == "new"


# ------------------------------------------------------- 3. keyed ct digest
def test_digest_is_keyed_and_per_process():
    p = synth.encrypted_packet("MediumFast", 42, 77, synth.data_text("guess me"))
    digests = []
    for _ in range(2):
        db = Storage()
        ing = Ingestor(db)
        assert ing.ingest(*synth.envelope("MediumFast", "!00000001", p), now=T0) == "new"
        ing.flush()
        digests.append(bytes(db.conn.execute("SELECT ct_digest FROM packets").fetchone()[0]))
    # Someone holding the DB can't confirm a guessed text by hashing it.
    for size in (16, 32, 64):
        assert hashlib.blake2b(p.encrypted, digest_size=size).digest()[:16] not in digests
    assert hashlib.sha256(p.encrypted).digest()[:16] not in digests
    # A fresh process gets a fresh key.
    assert digests[0] != digests[1]


# ---------------------------------------- 4. no movement trail, RF aggregated
def test_no_per_fix_position_history(ing):
    first, second = (43.7031, -86.3612), (43.7101, -86.3500)
    ing.ingest(*synth.trusted(synth.msg("forest-chat", 1, 1, synth.data_position(*first))), now=T0)
    ing.ingest(*synth.trusted(synth.msg("forest-chat", 1, 2, synth.data_position(*second))), now=T0 + 60)
    ing.flush()
    from efmesh_ingest.position import coarsen
    old = coarsen(round(first[0] * 1e7), round(first[1] * 1e7), 32, 19)
    new = coarsen(round(second[0] * 1e7), round(second[1] * 1e7), 32, 19)
    assert synth.node_row(ing, 1, "cell_lat_i, cell_lon_i, cell_bits") == new
    dump = "\n".join(ing.db.conn.iterdump())
    assert str(old[0]) not in dump and str(old[1]) not in dump


def test_only_packets_and_nodes_hold_node_ids(ing):
    ing.ingest(*synth.msg("forest-chat", 1, 1, synth.data_position(*A)), now=T0)
    ing.flush()
    tables = [r[0] for r in ing.db.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")]
    assert "positions" not in tables and "packet_rx" not in tables
    for t in tables:
        if t in ("packets", "nodes", "suppressed"):    # suppressed: deletion-request ids only (M5)
            continue
        cols = [r[1] for r in ing.db.conn.execute(f"PRAGMA table_info({t})")]
        assert not any("node" in c or "packet_id" in c for c in cols), (t, cols)


def test_rf_stored_per_gateway_per_hour(ing):
    p = synth.encrypted_packet("MediumFast", 42, 1234, synth.data_telemetry())
    p.hop_limit = 1                                   # 2 hops taken
    for g, (rssi, snr) in enumerate([(-80, 4.0), (-100, -2.5)]):
        ing.ingest(*synth.envelope("MediumFast", synth.gw_id(g + 1), p, rssi=rssi, snr=snr), now=T0 + g)
    ing.ingest(*synth.envelope("MediumFast", synth.gw_id(1), p, rssi=-120), now=T0 + 9)  # same gw again
    q2 = synth.encrypted_packet("MediumFast", 43, 1, synth.data_telemetry())       # 0 hops
    ing.ingest(*synth.envelope("MediumFast", synth.gw_id(1), q2, rssi=-60, snr=8.0), now=T0 + 10)
    hour = int(T0 // 3600)
    rows = q(ing, "SELECT gateway, hour, n, rssi_n, rssi_sum, rssi_min, rssi_max, "
                  "snr_n, snr_sum, snr_min, snr_max FROM rf_hourly ORDER BY gateway")
    # all public gateways in one bucket (H2): gw 1 twice + gw 2 once
    assert rows == [("pub:*", hour, 3, 3, -240, -100, -60, 3, 9.5, -2.5, 8.0)]
    assert q(ing, "SELECT gateway, hops, n FROM rf_hops ORDER BY gateway, hops") == \
        [("pub:*", 0, 1), ("pub:*", 2, 2)]


# ------------------------------------------------------- 5. busy-index noise
def _crowd(ing, n, now, latlon=A):
    for node in range(1, n + 1):
        ing.ingest(*synth.trusted(synth.msg("forest-chat", node, node, synth.data_position(*latlon))), now=now)
    ing.flush()


def test_public_json_is_levels_and_timestamp_only():
    db = Storage()
    ing = Ingestor(db, Config())
    _crowd(ing, 20, T0)
    for n in range(1, 9):
        ing.ingest(*synth.msg("MediumFast", 100 + n, n, synth.data_telemetry(), gateway="!a0000001"), now=T0)
    ing.flush()
    out = json.loads(Publisher(Config(), random.Random(1)).busy_json(db, STAGES, T0 + 10))
    assert set(out) == {"generated_at", "stages"}
    for s in out["stages"]:
        assert set(s) == {"stage", "level"}
        assert s["level"] in (None, "Quiet", "Normal", "Busy", "Packed")


def test_noise_fixed_within_window_so_repeats_dont_average_out():
    db = Storage()
    ing = Ingestor(db, Config())
    _crowd(ing, 15, T0)          # right on the Quiet/Normal boundary
    pub = Publisher(Config(laplace_b=3.0), random.Random(5))
    start = T0 - T0 % 300 + 300  # a fresh 5-minute window
    same = {json.dumps(pub.busy_index(db, STAGES, start + i)["stages"]) for i in range(0, 290, 2)}
    assert len(same) == 1
    # ...and across windows the noise is redrawn.
    levels = {pub.busy_index(db, STAGES, start + 300 * w)["stages"][0]["level"] for w in range(1, 60)}
    assert levels >= {"Quiet", "Normal"}


def test_k_suppression_decided_on_noisy_count():
    pub = Publisher(Config(laplace_b=2.0), random.Random(11))
    four = [pub.noisy_count("S", 4, T0 + 300 * w) for w in range(400)]
    six = [pub.noisy_count("S", 6, T0 + 300 * w + 1e6) for w in range(400)]
    # True 4 is sometimes published, true 6 sometimes hidden: the k cut alone
    # no longer reveals which side of 5 the real count is on.
    assert any(c is not None for c in four)
    assert any(c is None for c in six)
    assert all(c is None or c >= 5 for c in four + six)


# ----------------------------------------------------- 6. secure deletion
def _files(path: Path) -> bytes:
    out = b""
    for suffix in ("", "-wal", "-journal"):
        f = Path(str(path) + suffix)
        if f.exists():
            out += f.read_bytes()
    return out


def _db_with_two_nodes(tmp_path):
    path = tmp_path / "s.db"
    db = Storage(str(path))
    ing = Ingestor(db)
    digests = {}
    for node, now in ((1, T0), (2, T0 + 40 * 86400)):
        for pid in range(1, 40):
            ing.ingest(*synth.msg("MediumFast", node, pid, synth.data_telemetry()), now=now)
        ing.flush()
        # packets rows carry no node id (M8): tell them apart by insertion order
        seen = [d for ds in digests.values() for d in ds]
        digests[node] = [bytes(r[0]) for r in db.conn.execute("SELECT ct_digest FROM packets")
                         if bytes(r[0]) not in seen]
    assert all(d in _files(path) for d in digests[1]) and len(digests[2]) == 39
    return path, db, digests, ing


def test_secure_delete_on(tmp_path):
    db = Storage(str(tmp_path / "p.db"))
    assert db.conn.execute("PRAGMA secure_delete").fetchone()[0] == 1


def test_purge_leaves_no_bytes_on_disk(tmp_path):
    path, db, digests, _ = _db_with_two_nodes(tmp_path)
    db.purge(now=T0 + 40 * 86400, retention_days=30)
    raw = _files(path)
    assert not any(d in raw for d in digests[1])
    assert db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 39


def test_delete_node(tmp_path):
    path, db, digests, ing = _db_with_two_nodes(tmp_path)
    out = ing.delete_node(1)
    # node 1's nodes row already went at the day-key rotation (M8); its packets
    # are found through the ingester's memory of (from, id)
    assert out["packets"] == 39 and out["nodes"] == 0
    assert db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 39
    assert synth.node_row(ing, 1, "1") is None and synth.node_row(ing, 2, "1") == (1,)
    raw = _files(path)
    assert not any(d in raw for d in digests[1])
    assert all(d in raw for d in digests[2])


def test_purge_entry_point(tmp_path, capsys):
    from efmesh_ingest import purge
    path, db, digests, ing = _db_with_two_nodes(tmp_path)
    assert purge.main(["--db", str(path), "--now", str(T0 + 40 * 86400)]) == 0
    assert json.loads(capsys.readouterr().out)["purge"]["packets"] == 39
    # The CLI has no keys, so it can't name node 2's rows (M8): it records the
    # request, and the running ingester deletes them at its next flush.
    assert purge.main(["--db", str(path), "--node", "!00000002"]) == 0
    assert json.loads(capsys.readouterr().out)["delete_node"]["!00000002"]["packets"] == 0
    ing.flush()
    assert db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
    assert db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 0
    raw = _files(path)
    assert not any(d in raw for d in digests[1] + digests[2])


def test_packets_table_kept_only_for_dedupe_window():
    from efmesh_ingest.storage import Storage
    from efmesh_ingest.ingest import Ingestor
    from efmesh_ingest.config import Config
    from . import synth
    db = Storage(); ing = Ingestor(db, Config())
    t0 = 1_780_000_000.0
    ing.ingest(*synth.msg("MediumFast", 0x10, 1, synth.data_telemetry()), now=t0)
    ing.flush()
    db.purge(t0 + 3 * 3600)
    assert db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1
    db.purge(t0 + 7 * 3600)
    assert db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
    assert db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1   # node row stays 30 d
    db.close()


def test_node_status_only_last_heard():
    from efmesh_ingest.storage import Storage
    from efmesh_ingest.ingest import Ingestor
    from efmesh_ingest.config import Config
    from . import synth
    db = Storage(); ing = Ingestor(db, Config()); t0 = 1_780_000_000.0
    ing.ingest(*synth.msg("MediumFast", 0x77, 9, synth.data_telemetry()), now=t0); ing.flush()
    assert ing.node_status(0x77, t0 + 185) == {"heardAgoMin": 3}
    assert ing.node_status(0x78, t0) is None
    db.close()
