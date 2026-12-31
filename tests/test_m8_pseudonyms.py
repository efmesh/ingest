# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Review 2026-12-22 M8: no raw node id at rest. nodes is keyed by
HMAC-SHA256(day_key, node id)[:16]; day_key is random, in memory only, rotated
daily at 06:00 EF time (America/Detroit); the previous key lives only for the
presence window (15 min) after rotation, then it and its unclaimed rows go.
packets is keyed by a process-lifetime keyed hash of (from, id)."""
import hashlib
import hmac
import json
import sqlite3
import urllib.request
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from efmesh_ingest.busy import internal_counts, load_stages
from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.status_server import StatusServer
from efmesh_ingest.storage import Storage

from . import synth

EF = ZoneInfo("America/Detroit")
STAGES = load_stages((Path(__file__).parent.parent / "config" / "stages.fake.geojson").read_text())
A = (43.703, -86.367)                      # inside Stage A (fake)
X = 0xA1B2C3D4
TOKEN = "t" * 32


def ef(d, h, m=0, s=0, month=6, year=2027) -> float:
    return datetime(year, month, d, h, m, s, tzinfo=EF).timestamp()


def raw_files(d: Path) -> bytes:
    return b"".join(f.read_bytes() for f in d.iterdir() if f.is_file())


@pytest.fixture
def ing():
    db = Storage()
    yield Ingestor(db, Config(laplace_b=0))
    db.close()


def pos(ing, node, pid, now, latlon=A):
    return ing.ingest(*synth.trusted(synth.msg("forest-chat", node, pid, synth.data_position(*latlon),
                                               gateway="!ca000001")), now=now)


def tel(ing, node, pid, now):
    return ing.ingest(*synth.trusted(synth.msg("MediumFast", node, pid, synth.data_telemetry(),
                                               gateway="!ca000001")), now=now)


def present(ing, now) -> int:
    ing.flush()
    return internal_counts(ing.db, STAGES, now, ing.cfg.presence_window_s)["Stage A (fake)"]["present"]


# ------------------------------------------------------------ at rest
def test_no_raw_node_id_at_rest(tmp_path):
    db = Storage(str(tmp_path / "p.db"))
    ing = Ingestor(db, Config())
    t = ef(27, 12)
    pos(ing, X, 0x51, t)
    ing.flush()
    cols = {r[1] for r in db.conn.execute("PRAGMA table_info(nodes)")} | \
        {r[1] for r in db.conn.execute("PRAGMA table_info(packets)")}
    assert not ({"node", "from_node", "packet_id"} & cols)
    (pn,) = db.conn.execute("SELECT pseud FROM nodes").fetchone()
    key = bytes(ing.day_keys.cur.key)
    assert bytes(pn) == hmac.new(key, X.to_bytes(4, "big"), hashlib.sha256).digest()[:16]
    d = "\n".join(db.conn.iterdump())
    assert str(X) not in d and "a1b2c3d4" not in d.lower()
    db.close()
    assert X.to_bytes(4, "big") not in raw_files(tmp_path) and X.to_bytes(4, "little") not in raw_files(tmp_path)


# ------------------------------------------------------------ rotation
@pytest.mark.parametrize("now,expect", [
    (ef(27, 5, 59, 59), ef(27, 6)),                 # EDT: 10:00 UTC
    (ef(27, 6, 0, 0), ef(28, 6)),
    (ef(10, 12, month=1), ef(11, 6, month=1)),      # EST: 11:00 UTC
])
def test_rotation_at_0600_ef_time(now, expect):
    from efmesh_ingest.pseudo import DayKeys
    assert DayKeys(900).next_boundary(now) == expect


def test_new_key_each_day_old_key_wiped(ing):
    tel(ing, X, 1, ef(27, 12))
    ing.flush()
    old_key = ing.day_keys.cur.key                     # bytearray, held to check it gets zeroed
    (pn1,) = ing.db.conn.execute("SELECT pseud FROM nodes").fetchone()
    tel(ing, X, 2, ef(28, 7))                     # next day, after the 06:00 rotation + grace
    ing.flush()
    rows = ing.db.conn.execute("SELECT pseud FROM nodes").fetchall()
    assert len(rows) == 1 and rows[0][0] != pn1
    assert ing.day_keys.prev is None and old_key == bytearray(len(old_key))


def test_busy_window_boundary_across_rotation(ing):
    for n in range(1, 7):                          # 6 people at Stage A, last heard 05:50
        pos(ing, n, 100 + n, ef(27, 5, 50))
    assert present(ing, ef(27, 5, 59)) == 6
    tel(ing, 99, 1, ef(27, 6, 0, 1))               # traffic after 06:00: the key rotates
    assert ing.day_keys.prev is not None
    assert present(ing, ef(27, 6, 2)) == 6         # rows under the previous key still count
    for n in (1, 2, 3):                            # three are heard again (no new position)
        tel(ing, n, 200 + n, ef(27, 6, 3))
    assert present(ing, ef(27, 6, 4)) == 6         # re-keyed with their cell, not double-counted
    assert present(ing, ef(27, 6, 25, 1)) == 3     # 4-6: 05:50 + 35 min passed, as without rotation
    assert ing.db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 7
    tel(ing, 99, 2, ef(27, 6, 34, 59))             # grace not over yet
    assert ing.day_keys.prev is not None
    tel(ing, 99, 3, ef(27, 6, 35, 0))              # rotation + presence window: retire
    assert ing.day_keys.prev is None
    # 4-6 were last heard 05:50 (45 min ago): not present without rotation either.
    # 1-3 keep their 05:50 cell under today's key.
    assert present(ing, ef(27, 6, 35, 1)) == 3
    assert ing.db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 4


# ------------------------------------------------------------ bot check
def test_node_status_from_asking_id(ing):
    tel(ing, X, 1, ef(27, 5, 58))
    ing.flush()
    assert ing.node_status(X, ef(27, 6, 0, 0) - 1) == {"heardAgoMin": 1}
    tel(ing, 7, 1, ef(27, 6, 1))                   # rotation
    assert ing.node_status(X, ef(27, 6, 5)) == {"heardAgoMin": 7}      # via the previous key
    tel(ing, X, 2, ef(27, 6, 6))
    ing.flush()
    assert ing.node_status(X, ef(27, 6, 8)) == {"heardAgoMin": 2}
    assert ing.node_status(0x4321, ef(27, 6, 8)) is None


def test_status_endpoint_computes_pseudonym(tmp_path):
    dbp = str(tmp_path / "e.db")
    db = Storage(dbp)
    ing = Ingestor(db, Config())
    t = ef(27, 12)
    tel(ing, 0x1234, 77, t)
    ing.flush()
    ro = Storage.open_readonly(dbp)
    s = StatusServer("127.0.0.1", 0, TOKEN, str(tmp_path / "b.json"),
                     lambda num, now: ing.node_status(num, now, db=ro), clock=lambda: t + 300).start()
    try:
        def get(path):
            req = urllib.request.Request(f"http://127.0.0.1:{s.port}{path}",
                                         headers={"Authorization": "Bearer " + TOKEN})
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.loads(r.read())
        assert get(f"/node/{0x1234}/status") == {"heardAgoMin": 5}
        assert get("/node/4660999/status") is None
    finally:
        s.stop()
        ro.close()
        db.close()


# ------------------------------------------------------------ deletion
def test_delete_by_id_removes_todays_row_and_blocks(ing):
    pos(ing, X, 1, ef(27, 12))
    tel(ing, 5, 1, ef(27, 12))
    ing.flush()
    out = ing.delete_node(X, suppress_until=ef(28, 12))
    assert out["nodes"] == 1 and out["packets"] == 1
    assert ing.db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1
    assert ing.db.conn.execute("SELECT node FROM suppressed").fetchall() == [(X,)]
    assert pos(ing, X, 2, ef(27, 12, 1)) == "drop:deleted"


# ------------------------------------------------------------ packets dedupe
def test_packet_dedupe_across_rotation(ing):
    p = synth.encrypted_packet("MediumFast", X, 9, synth.data_telemetry())
    assert ing.ingest(*synth.envelope("MediumFast", "!00000001", p), now=ef(27, 5, 59, 58)) == "new"
    assert ing.ingest(*synth.envelope("MediumFast", "!00000002", p), now=ef(27, 6, 0, 2)) == "dup"
    ing.flush()
    ing._seen.clear()                              # memory cache evicted: the DB row must still match
    assert ing.ingest(*synth.envelope("MediumFast", "!00000003", p), now=ef(27, 6, 20)) == "dup"
    ing.flush()
    assert ing.db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1
    assert len(bytes(ing.db.conn.execute("SELECT pk FROM packets").fetchone()[0])) == 16


# ------------------------------------------------------------ restart / old DBs
def test_restart_drops_rows_under_lost_key(tmp_path):
    path = str(tmp_path / "r.db")
    db = Storage(path)
    ing = Ingestor(db, Config())
    pos(ing, X, 1, ef(27, 12))
    ing.flush()
    db.close()
    db = Storage(path)
    Ingestor(db, Config())                          # new process, new key: old rows are unlinkable
    assert db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 0
    assert db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
    db.close()


def test_old_db_with_raw_ids_is_migrated(tmp_path):
    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE packets (from_node INTEGER NOT NULL, packet_id INTEGER NOT NULL, "
              "first_seen REAL NOT NULL, channel TEXT NOT NULL, portnum INTEGER NOT NULL, "
              "ct_digest BLOB NOT NULL, PRIMARY KEY (from_node, packet_id)) WITHOUT ROWID")
    c.execute("CREATE TABLE nodes (node INTEGER PRIMARY KEY, last_heard REAL NOT NULL, last_gateway TEXT, "
              "last_trusted_heard REAL, last_trusted_gateway TEXT, cell_lat_i INTEGER, cell_lon_i INTEGER, "
              "cell_bits INTEGER CHECK (cell_bits BETWEEN 1 AND 19), cell_seen REAL)")
    c.execute("INSERT INTO packets VALUES (?, 1, 1.0, 'MediumFast', 67, x'00')", (X,))
    c.execute("INSERT INTO nodes(node, last_heard) VALUES (?, 1.0)", (X,))
    c.commit()
    c.close()
    db = Storage(str(path))
    assert db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 0
    assert "pseud" in {r[1] for r in db.conn.execute("PRAGMA table_info(nodes)")}
    assert "pk" in {r[1] for r in db.conn.execute("PRAGMA table_info(packets)")}
    db.close()
    assert X.to_bytes(4, "big") not in raw_files(tmp_path) and str(X).encode() not in raw_files(tmp_path)
