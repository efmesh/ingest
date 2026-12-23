# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Bugs found by the festival simulation (efmesh-sim REPORT.md section 6,
bugs/test_ingest_bugs.py), adapted to this repo's test style."""
import json
import logging

from efmesh_ingest import busy
from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.mqtt_client import MqttIngest
from efmesh_ingest.storage import Storage

from . import synth

T0 = 1_782_400_000.0
STAGE = busy.load_stages({"type": "FeatureCollection", "features": [{
    "type": "Feature", "properties": {"name": "S (fake)", "gateways": ["!ca000001"]},
    "geometry": {"type": "Polygon", "coordinates": [[[-86.351, 43.509], [-86.349, 43.509],
                                                     [-86.349, 43.511], [-86.351, 43.511], [-86.351, 43.509]]]}}]})
IN_STAGE = (43.510, -86.350)


def _trusted(tb):
    t, b = tb
    return t.replace("msh/EF/", "msh/EFT/", 1), b


def _rf(db, now):
    return busy.rf_counts(db, STAGE, now, 900)["S (fake)"]


def _present(db, now):
    return busy.internal_counts(db, STAGE, now, 900)["S (fake)"]["present"]


# ------------------------------------------- bug 1: trusted RF cross-check
def test_bug1_public_copy_arriving_first_keeps_trusted_rf_count():
    """A public-root copy of the same packet (phone proxy, or a spoofer
    replaying 0.5 s early) reaches the broker before the trusted stage
    gateway's copy. The trusted cross-check must still count the node."""
    db = Storage(); ing = Ingestor(db, Config())
    pkt = synth.encrypted_packet("MediumFast", 0x42, 7, synth.data_telemetry())
    assert ing.ingest(*synth.envelope("MediumFast", "!ca000001", pkt), T0) == "new"       # public first
    assert ing.ingest(*_trusted(synth.envelope("MediumFast", "!ca000001", pkt)), T0 + 0.5) == "dup"
    ing.flush()
    assert _rf(db, T0 + 60) == 1
    db.close()


def test_bug1_replay_after_flush_keeps_trusted_rf_count():
    """Same, with the trusted copy in a later batch than the public one."""
    db = Storage(); ing = Ingestor(db, Config())
    pkt = synth.encrypted_packet("MediumFast", 0x42, 7, synth.data_telemetry())
    ing.ingest(*synth.envelope("MediumFast", "!ca000001", pkt), T0)
    ing.flush()
    ing.ingest(*_trusted(synth.envelope("MediumFast", "!ca000001", pkt)), T0 + 0.5)
    ing.flush()
    # ...and a later public replay of the same packet changes nothing.
    ing.ingest(*synth.envelope("MediumFast", "!0badbad0", pkt), T0 + 1)
    ing.flush()
    assert _rf(db, T0 + 60) == 1
    db.close()


def test_bug1_forged_new_packet_via_public_gateway_keeps_trusted_rf_count():
    """Channel keys are published, so a public gateway can mint a new packet
    id for a real node. That must not move the node off its trusted gateway."""
    db = Storage(); ing = Ingestor(db, Config())
    ing.ingest(*_trusted(synth.msg("MediumFast", 0x42, 7, synth.data_telemetry(), gateway="!ca000001")), T0)
    ing.ingest(*synth.msg("MediumFast", 0x42, 8, synth.data_telemetry(), gateway="!0badbad0"), T0 + 1)
    ing.flush()
    assert _rf(db, T0 + 60) == 1
    db.close()


def test_trusted_gateway_is_first_trusted_copy_per_packet():
    """Per-(packet, gateway) first-copy accounting still holds for trusted
    gateways: the node belongs to the trusted gateway whose copy of its newest
    packet came first, a second trusted gateway's copy doesn't move it, and the
    rf_hourly aggregates get one row per (packet, trusted gateway)."""
    db = Storage(); ing = Ingestor(db, Config())
    pkt = synth.encrypted_packet("MediumFast", 0x42, 7, synth.data_telemetry())
    ing.ingest(*_trusted(synth.envelope("MediumFast", "!ca000001", pkt)), T0)
    ing.flush()
    ing.ingest(*_trusted(synth.envelope("MediumFast", "!ca000002", pkt)), T0 + 1)
    ing.ingest(*_trusted(synth.envelope("MediumFast", "!ca000001", pkt)), T0 + 2)   # same gw again
    ing.flush()
    assert _rf(db, T0 + 60) == 1
    assert dict(db.conn.execute("SELECT gateway, n FROM rf_hourly")) == {"!ca000001": 1, "!ca000002": 1}
    # The node's next packet, heard first by the other trusted gateway, moves it.
    pkt2 = synth.encrypted_packet("MediumFast", 0x42, 8, synth.data_telemetry())
    ing.ingest(*_trusted(synth.envelope("MediumFast", "!ca000002", pkt2)), T0 + 30)
    ing.ingest(*_trusted(synth.envelope("MediumFast", "!ca000001", pkt2)), T0 + 31)
    ing.flush()
    assert _rf(db, T0 + 60) == 0
    db.close()


# ------------------------------------- bug 2: forged positions on public root
def test_bug2_invented_nodes_via_public_gateway_dont_make_stage_busy():
    """60 invented node ids with forest-chat positions inside the stage, all
    from ONE public gateway, must not make an empty stage read Busy."""
    cfg = Config(laplace_b=0)
    db = Storage(); ing = Ingestor(db, cfg)
    for i in range(60):
        ing.ingest(*synth.msg("forest-chat", 0xFA000000 + i, 1 + i, synth.data_position(*IN_STAGE, 18),
                              gateway="!0badbad0"), T0 + i)
    ing.flush()
    out = json.loads(busy.Publisher(cfg).busy_json(db, STAGE, T0 + 120))
    assert out["stages"][0]["level"] == "Quiet"
    assert _present(db, T0 + 120) == 0
    db.close()


def test_bug2_forged_position_for_real_node_doesnt_move_it():
    """A real node heard by a trusted gateway elsewhere; a forged position for
    it via a public gateway must not place it at the stage."""
    db = Storage(); ing = Ingestor(db, Config(laplace_b=0))
    ing.ingest(*_trusted(synth.msg("forest-chat", 0x42, 1, synth.data_position(43.60, -86.20, 18),
                                   gateway="!ca000009")), T0)
    ing.ingest(*synth.msg("forest-chat", 0x42, 2, synth.data_position(*IN_STAGE, 18),
                          gateway="!0badbad0"), T0 + 5)
    ing.flush()
    assert _present(db, T0 + 60) == 0
    db.close()


def test_bug2_position_counts_once_a_trusted_gateway_hears_it():
    """A real position packet whose public copy arrives first still counts as
    soon as the trusted copy arrives (also in a later batch)."""
    db = Storage(); ing = Ingestor(db, Config(laplace_b=0))
    pkt = synth.encrypted_packet("forest-chat", 0x42, 3, synth.data_position(*IN_STAGE, 18))
    ing.ingest(*synth.envelope("forest-chat", "!0000aaaa", pkt), T0)
    ing.flush()
    assert _present(db, T0 + 60) == 0
    assert ing.ingest(*_trusted(synth.envelope("forest-chat", "!ca000005", pkt)), T0 + 1) == "dup"
    ing.flush()
    assert _present(db, T0 + 60) == 1
    db.close()


# ---------------------------------------------- bug 3: diluted drop ratio
def test_bug3_drop_ratio_alert_not_diluted_by_duplicate_copies():
    """With every node a gateway each packet arrives ~25-30 times. 600 real
    packets (x30 copies) and 5,000 junk envelopes is 89 % junk among unique
    traffic: the 50 % drop-ratio alert must fire."""
    db = Storage(); ing = Ingestor(db, Config())
    m = MqttIngest.__new__(MqttIngest); m.ing = ing; m._alert_hour = None; m._kept = 0
    msgs = []
    lg = logging.getLogger("efmesh_ingest.mqtt")
    h = logging.Handler(); h.emit = lambda r: msgs.append(r.getMessage()); lg.addHandler(h)
    t = 3600 * 500_000.0
    try:
        for i in range(600):
            pkt = synth.encrypted_packet("MediumFast", 0x100 + i, 1 + i, synth.data_telemetry())
            for g in range(30):
                m._count(ing.ingest(*_trusted(synth.envelope("MediumFast", f"!ca0000{g:02x}", pkt)), t + i), t + i)
        for i in range(5000):
            pkt = synth.encrypted_packet("MediumFast", 0x9000 + i, 1 + i, synth.data_telemetry(),
                                         psk_b64="AAAAAAAAAAAAAAAAAAAAAA==", hash_override=31)
            topic, b = synth.envelope("MediumFast", f"!b0{i % 400:06x}", pkt)
            m._count(ing.ingest(topic, b, t + 1000 + i * 0.1), t + 1000 + i * 0.1)
        m._count("dup", t + 3600)            # next hour: triggers the check
    finally:
        lg.removeHandler(h)
    assert any("drop ratio 5000/5600" in x for x in msgs), msgs
    db.close()


def test_bug3_duplicates_alone_never_alert():
    """The other direction: lots of duplicates and few drops stay quiet."""
    db = Storage(); ing = Ingestor(db, Config())
    m = MqttIngest.__new__(MqttIngest); m.ing = ing; m._alert_hour = None; m._kept = 0
    msgs = []
    lg = logging.getLogger("efmesh_ingest.mqtt")
    h = logging.Handler(); h.emit = lambda r: msgs.append(r.getMessage()); lg.addHandler(h)
    t = 3600 * 500_000.0
    try:
        for i in range(600):
            pkt = synth.encrypted_packet("MediumFast", 0x100 + i, 1 + i, synth.data_telemetry())
            for g in range(30):
                m._count(ing.ingest(*_trusted(synth.envelope("MediumFast", f"!ca0000{g:02x}", pkt)), t + i), t + i)
        for i in range(100):
            pkt = synth.encrypted_packet("MediumFast", 0x9000 + i, 1 + i, synth.data_telemetry(),
                                         psk_b64="AAAAAAAAAAAAAAAAAAAAAA==", hash_override=31)
            m._count(ing.ingest(*synth.envelope("MediumFast", "!b0000001", pkt), t + 1000 + i), t + 1000 + i)
        m._count("dup", t + 3600)
    finally:
        lg.removeHandler(h)
    assert not any("drop ratio" in x for x in msgs), msgs
    db.close()


def test_old_db_file_gets_trusted_columns(tmp_path):
    """A DB file created before the trusted columns existed is migrated on open."""
    import sqlite3
    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE nodes (node INTEGER PRIMARY KEY, last_heard REAL NOT NULL, last_gateway TEXT, "
              "cell_lat_i INTEGER, cell_lon_i INTEGER, cell_bits INTEGER, cell_seen REAL)")
    c.commit(); c.close()
    db = Storage(str(path)); ing = Ingestor(db, Config())
    ing.ingest(*_trusted(synth.msg("MediumFast", 0x42, 7, synth.data_telemetry(), gateway="!ca000001")), T0)
    ing.flush()
    assert _rf(db, T0 + 60) == 1
    db.close()


def test_old_db_cell_bits_check_migrated_to_19(tmp_path):
    """owner 12-22: forest-chat is 19 bits. A DB file made with CHECK (cell_bits BETWEEN 1 AND 18)
    is rebuilt on open so 19-bit cells store; 20+ is still refused. Its rows are keyed by raw node
    ids, so since M8 the rebuild drops them (they could not be re-keyed)."""
    import sqlite3
    path = tmp_path / "old18.db"
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE nodes (node INTEGER PRIMARY KEY, last_heard REAL NOT NULL, last_gateway TEXT, "
              "last_trusted_heard REAL, last_trusted_gateway TEXT, cell_lat_i INTEGER, cell_lon_i INTEGER, "
              "cell_bits INTEGER CHECK (cell_bits BETWEEN 1 AND 18), cell_seen REAL)")
    c.execute("INSERT INTO nodes VALUES (7, 1.0, '!ca000001', 1.0, '!ca000001', 10, 20, 18, 1.0)")
    c.commit()
    try:
        c.execute("UPDATE nodes SET cell_bits=19"); raise AssertionError("old check should refuse 19")
    except sqlite3.IntegrityError:
        pass
    c.close()
    db = Storage(str(path))
    assert db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 0
    db.conn.execute("INSERT INTO nodes(pseud, key_id, last_heard, cell_bits) VALUES (x'01', x'02', 1.0, 18)")
    assert "BETWEEN 1 AND 19" in db.conn.execute("SELECT sql FROM sqlite_master WHERE name='nodes'").fetchone()[0]
    assert db.conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='nodes_heard'").fetchone()[0] == 1
    db.conn.execute("UPDATE nodes SET cell_bits=19")
    try:
        db.conn.execute("UPDATE nodes SET cell_bits=20"); raise AssertionError("20 must be refused")
    except sqlite3.IntegrityError:
        pass
    db.close()
    Storage(str(path)).close()   # second open is a no-op


def test_19_bit_forest_chat_cell_stored_at_19(tmp_path):
    db = Storage(); ing = Ingestor(db, Config())
    ing.ingest(*_trusted(synth.msg("forest-chat", 0x43, 1, synth.data_position(*IN_STAGE, 19))), T0)
    ing.flush()
    assert synth.node_row(ing, 0x43, "cell_bits") == (19,)
    db.close()
