# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Review 2026-12-22 M5: the retention purge runs hourly INSIDE the
long-running ingest (it owns the connection); the scrub is retried until the
WAL is really emptied; a deletion request sticks (suppression until festival
end + 30 days) even while ingest runs; and a full wipe at festival end + 30
days, automatic and by command."""
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from efmesh_ingest import mqtt_client, purge
from efmesh_ingest.busy import Publisher
from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.storage import Storage

from . import synth

T0 = 1_780_000_000.0
X, XS = 0xA1B2C3D4, "!a1b2c3d4"
REPO = Path(__file__).resolve().parent.parent


def raw(dir_: Path) -> bytes:
    return b"".join(f.read_bytes() for f in dir_.iterdir() if f.is_file())


def rows(db: Storage, sql: str):
    return db.conn.execute(sql).fetchall()


# ------------------------------------------------------------- scrub retry
def test_scrub_retries_until_wal_is_really_truncated(tmp_path):
    path = tmp_path / "s.db"
    db = Storage(str(path))
    db.conn.execute("CREATE TABLE secret (v TEXT)")
    db.conn.execute("INSERT INTO secret VALUES ('needle-a1b2c3d4')")
    reader = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM secret").fetchall()       # pins the WAL: checkpoint reports busy
    db.conn.execute("DELETE FROM secret")
    threading.Timer(0.3, lambda: reader.execute("COMMIT")).start()
    db.scrub(retries=40, delay=0.05, busy_ms=20)
    assert os.path.getsize(str(path) + "-wal") == 0
    assert b"needle-a1b2c3d4" not in raw(tmp_path)
    reader.close()
    db.close()


def test_scrub_raises_when_it_never_gets_through(tmp_path):
    path = tmp_path / "s.db"
    db = Storage(str(path))
    db.conn.execute("CREATE TABLE secret (v TEXT)")
    db.conn.execute("INSERT INTO secret VALUES ('x')")
    reader = sqlite3.connect(path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM secret").fetchall()
    db.conn.execute("DELETE FROM secret")
    with pytest.raises(sqlite3.OperationalError):
        db.scrub(retries=3, delay=0.01, busy_ms=20)
    reader.execute("COMMIT")
    reader.close()
    db.close()


# ------------------------------------------------- deletion that sticks
def test_deleted_node_is_dropped_at_ingest_until_expiry(tmp_path):
    path = str(tmp_path / "d.db")
    db = Storage(path)
    ing = Ingestor(db, Config())
    ing.ingest(*synth.msg("MediumFast", X, 1, synth.data_telemetry()), now=T0)
    ing.delete_node(X, suppress_until=T0 + 86400)
    assert ing.ingest(*synth.msg("MediumFast", X, 2, synth.data_telemetry()), now=T0 + 10) == "drop:deleted"
    # a camp gateway with that id is dropped too (it would re-create RF rows)
    assert ing.ingest(*synth.trusted(synth.msg("MediumFast", 0x77, 3, synth.data_telemetry(), gateway=XS)),
                      now=T0 + 10) == "drop:deleted"
    ing.flush()
    db.close()
    # survives a restart (kept in the DB, not only in memory)
    db = Storage(path)
    ing = Ingestor(db, Config())
    assert ing.ingest(*synth.msg("MediumFast", X, 4, synth.data_telemetry()), now=T0 + 20) == "drop:deleted"
    ing.flush()
    assert rows(db, "SELECT COUNT(*) FROM nodes") == [(0,)]
    # after the suppression expires the hourly purge removes the entry and the node is heard again
    ing.maintenance(T0 + 86400 + 1)
    assert rows(db, "SELECT COUNT(*) FROM suppressed") == [(0,)]
    assert ing.ingest(*synth.msg("MediumFast", X, 5, synth.data_telemetry()), now=T0 + 86400 + 2) == "new"
    db.close()


def test_cli_delete_while_ingest_runs_is_not_undone(tmp_path):
    path = str(tmp_path / "live.db")
    ing = Ingestor(Storage(path), Config())
    ing.ingest(*synth.trusted(synth.msg("forest-chat", X, 1, synth.data_position(43.7, -86.36),
                                        gateway="!ca000001")), now=T0)
    ing.flush()
    ing.ingest(*synth.msg("MediumFast", X, 2, synth.data_telemetry()), now=T0 + 1)    # unflushed buffer
    assert purge.main(["--db", path, "--node", XS, "--now", str(T0 + 2)]) == 0           # separate process's view
    ing.ingest(*synth.msg("MediumFast", X, 3, synth.data_telemetry()), now=T0 + 3)    # node keeps talking
    ing.flush()
    ing.flush()
    d = "\n".join(line for line in ing.db.conn.iterdump() if "suppressed" not in line)
    assert str(X) not in d and XS[1:] not in d
    assert rows(ing.db, "SELECT node FROM suppressed") == [(X,)]
    assert rows(ing.db, "SELECT COUNT(*) FROM nodes") == [(0,)]
    assert rows(ing.db, "SELECT COUNT(*) FROM packets") == [(0,)]
    ing.db.close()


def test_suppression_lasts_until_festival_end_plus_30_days(tmp_path):
    path = str(tmp_path / "f.db")
    end = datetime(2027, 6, 28, tzinfo=timezone.utc).timestamp()
    Storage(path).close()
    assert purge.main(["--db", path, "--node", XS, "--festival-end", "2027-06-27", "--now", str(T0)]) == 0
    db = Storage(path)
    assert rows(db, "SELECT node, until FROM suppressed") == [(X, end + 30 * 86400)]
    db.close()


# --------------------------------------------------- hourly, in-process
class _FakeClient:
    def connect_async(self, *a): pass
    def loop_start(self): pass
    def loop_stop(self): pass
    def disconnect(self): pass


def test_purge_runs_on_a_schedule_inside_the_ingest_loop(tmp_path, monkeypatch):
    monkeypatch.setattr(mqtt_client.MqttIngest, "_make_client", lambda self: _FakeClient())
    db = Storage(str(tmp_path / "r.db"))
    cfg = Config(purge_interval_s=0.2)
    ing = Ingestor(db, cfg)
    old = time.time() - 40 * 86400
    ing.ingest(*synth.msg("MediumFast", 0x55, 1, synth.data_telemetry()), now=old)
    ing.flush()
    calls = []
    real = ing.maintenance
    monkeypatch.setattr(ing, "maintenance", lambda now: calls.append(now) or real(now))
    svc = mqtt_client.MqttIngest(ing, mqtt_client.MqttSettings("h", 1, "c", "u", "p"), Publisher(cfg), [],
                                 str(tmp_path / "busy.json"), interval_s=60, flush_s=0.05)
    threading.Timer(0.75, svc.stop).start()
    svc.run()                                   # SQLite connection stays on this thread
    assert len(calls) >= 3                      # once at start, then every purge_interval_s
    assert rows(db, "SELECT COUNT(*) FROM nodes") == [(0,)]       # the 40-day-old row is gone
    db.close()


def test_default_purge_interval_is_hourly():
    assert Config().purge_interval_s == 3600


# --------------------------------------------------- festival end + 30 days
def _fill(ing, now):
    ing.ingest(*synth.trusted(synth.msg("forest-chat", X, 1, synth.data_position(43.7, -86.36),
                                        gateway="!ca000001")), now=now)
    ing.ingest(*synth.msg("forest-chat", 0x66, 2, synth.data_text("hi")), now=now)
    ing.flush()


def test_maintenance_wipes_everything_after_festival_end_plus_30_days(tmp_path):
    end = T0
    db = Storage(str(tmp_path / "w.db"))
    ing = Ingestor(db, Config(festival_end=end))
    _fill(ing, end - 3600)
    out = ing.maintenance(end + 29 * 86400)                 # before: the normal rolling purge only
    assert "wipe" not in out and rows(db, "SELECT COUNT(*) FROM text_counts") == [(1,)]
    ing.delete_node(0x66, suppress_until=end + 30 * 86400)
    _fill(ing, end + 29 * 86400)
    out = ing.maintenance(end + 30 * 86400)
    assert "wipe" in out
    for (t,) in rows(db, "SELECT name FROM sqlite_master WHERE type='table'"):
        assert rows(db, f"SELECT COUNT(*) FROM {t}") == [(0,)], t
    db.close()
    assert XS[1:].encode() not in raw(tmp_path) and b"ca000001" not in raw(tmp_path)


def test_wipe_command_refuses_early_and_wipes_after(tmp_path, capsys):
    path = str(tmp_path / "c.db")
    ing = Ingestor(Storage(path), Config())
    end = datetime(2027, 6, 28, tzinfo=timezone.utc).timestamp()   # last day 2027-06-27
    _fill(ing, end - 3600)
    ing.db.close()
    early = str(end + 29 * 86400)
    assert purge.main(["--db", path, "--wipe", "--festival-end", "2027-06-27", "--now", early]) == 2
    assert "too early" in capsys.readouterr().err
    db = Storage(path)
    assert rows(db, "SELECT COUNT(*) FROM nodes") == [(2,)]
    db.close()
    with pytest.raises(SystemExit):                                 # needs the festival end date
        purge.main(["--db", path, "--wipe"])
    assert purge.main(["--db", path, "--wipe", "--festival-end", "2027-06-27",
                       "--now", str(end + 30 * 86400)]) == 0
    db = Storage(path)
    for (t,) in rows(db, "SELECT name FROM sqlite_master WHERE type='table'"):
        assert rows(db, f"SELECT COUNT(*) FROM {t}") == [(0,)], t
    db.close()
    assert b"ca000001" not in raw(tmp_path)


# ----------------------------------------------------------- one truth
def test_docs_state_one_schedule():
    texts = [(REPO / p).read_text() for p in ("README.md", "efmesh_ingest/purge.py",
                                               "efmesh_ingest/storage.py", "efmesh_ingest/config.py")]
    for t in texts:
        low = t.lower()
        assert "once a day" not in low and "every day" not in low and "daily by" not in low
    assert all("hourly" in t.lower() for t in texts)
