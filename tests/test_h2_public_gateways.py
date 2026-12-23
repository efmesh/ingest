# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Review 2026-12-22 H2: public gateways are often attendees' own phones or
nodes, so no public gateway id may be stored. Public-root RF data is one
aggregate per hour ('pub:*'); trusted camp gateways (msh/EFT, ours) keep their
ids. delete_node removes a node everywhere it can appear."""
import sqlite3
from pathlib import Path

import pytest

from efmesh_ingest.config import Config
from efmesh_ingest.ingest import PUBLIC_GW, Ingestor
from efmesh_ingest.storage import Storage

from . import synth

T0 = 1_780_000_000.0
HOUR = int(T0 // 3600)
PHONES = ["!a1b2c3d4", "!a1b2c3d5", "!a1b2c3d6"]   # public gateways = attendees' phones


@pytest.fixture
def ing():
    db = Storage()
    yield Ingestor(db, Config(laplace_b=0))
    db.close()


def dump(db: Storage) -> str:
    return "\n".join(db.conn.iterdump())


def test_public_rf_is_one_aggregate_per_hour(ing):
    p = synth.encrypted_packet("MediumFast", 0x42, 1, synth.data_telemetry())
    for i, gw in enumerate(PHONES):
        ing.ingest(*synth.envelope("MediumFast", gw, p, rssi=-80 - 10 * i, snr=float(i + 1)), now=T0 + i)
    ing.ingest(*synth.envelope("MediumFast", PHONES[0], p, rssi=-120), now=T0 + 5)   # same phone again
    ing.ingest(*synth.trusted(synth.envelope("MediumFast", "!ca000001", p, rssi=-70, snr=9.0)), now=T0 + 6)
    ing.flush()
    rows = ing.db.conn.execute(
        "SELECT gateway, hour, n, rssi_n, rssi_sum, rssi_min, rssi_max, snr_n, snr_sum, snr_min, snr_max "
        "FROM rf_hourly ORDER BY gateway").fetchall()
    # one row per (packet, gateway) pair still counts: 3 phones -> n=3 in the single public bucket
    assert rows == [("!ca000001", HOUR, 1, 1, -70, -70, -70, 1, 9.0, 9.0, 9.0),
                    (PUBLIC_GW, HOUR, 3, 3, -270, -100, -80, 3, 6.0, 1.0, 3.0)]
    assert ing.db.conn.execute("SELECT gateway, hops, n FROM rf_hops ORDER BY gateway").fetchall() == \
        [("!ca000001", 0, 1), (PUBLIC_GW, 0, 3)]
    d = dump(ing.db)
    for gw in PHONES:
        assert gw[1:] not in d


def test_last_gateway_never_holds_a_public_id(ing):
    ing.ingest(*synth.msg("MediumFast", 0x10, 1, synth.data_telemetry(), gateway=PHONES[0]), now=T0)
    ing.ingest(*synth.trusted(synth.msg("MediumFast", 0x11, 2, synth.data_telemetry(),
                                        gateway="!ca000001")), now=T0)
    # 0x12: trusted first, then a newer packet heard only by a phone
    ing.ingest(*synth.trusted(synth.msg("MediumFast", 0x12, 3, synth.data_telemetry(),
                                        gateway="!ca000002")), now=T0)
    ing.ingest(*synth.msg("MediumFast", 0x12, 4, synth.data_telemetry(), gateway=PHONES[1]), now=T0 + 1)
    ing.flush()
    rows = {n: synth.node_row(ing, n, "last_gateway, last_trusted_gateway") for n in (0x10, 0x11, 0x12)}
    assert rows == {0x10: (PUBLIC_GW, None), 0x11: ("!ca000001", "!ca000001"),
                    0x12: (PUBLIC_GW, "!ca000002")}


def test_public_rate_limit_is_per_gateway_in_memory_only():
    db = Storage()
    ing = Ingestor(db, Config(gateway_rate_per_s=1.0, gateway_burst=5))
    r = [ing.ingest(*synth.msg("MediumFast", 5, pid + 1, synth.data_telemetry(), gateway=PHONES[0]), now=T0)
         for pid in range(8)]
    assert r.count("new") == 5 and r.count("drop:rate_limited") == 3
    # A second phone has its own bucket, although both land in one stored aggregate.
    assert ing.ingest(*synth.msg("MediumFast", 5, 100, synth.data_telemetry(), gateway=PHONES[1]),
                      now=T0) == "new"
    ing.flush()
    assert db.conn.execute("SELECT DISTINCT gateway FROM rf_hourly").fetchall() == [(PUBLIC_GW,)]
    assert PHONES[0][1:] not in dump(db)
    db.close()


def _old_db(path: Path) -> None:
    """A DB written by the pre-fix code: per-phone 'pub:!id' rows."""
    c = sqlite3.connect(path)
    c.executescript((Path(__file__).parent.parent / "efmesh_ingest" / "schema.sql").read_text())
    rf = [("pub:!a1b2c3d4", HOUR, 2, 2, -180, -100, -80, 1, 4.0, 4.0, 4.0),
          ("pub:!a1b2c3d5", HOUR, 3, 1, -60, -60, -60, 2, -1.0, -3.0, 2.0),
          ("pub:!a1b2c3d4", HOUR + 1, 1, 0, 0, None, None, 0, 0.0, None, None),
          ("!ca000001", HOUR, 4, 4, -300, -90, -60, 4, 20.0, 2.0, 8.0)]
    c.executemany("INSERT INTO rf_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?)", rf)
    c.executemany("INSERT INTO rf_hops VALUES (?,?,?,?)",
                  [("pub:!a1b2c3d4", HOUR, 1, 2), ("pub:!a1b2c3d5", HOUR, 1, 3),
                   ("pub:!a1b2c3d5", HOUR, 2, 1), ("!ca000001", HOUR, 1, 4)])
    c.executemany("INSERT INTO nodes(pseud, key_id, last_heard, last_gateway, last_trusted_gateway) "
                  "VALUES (?,x'00',?,?,?)",
                  [(b"\x01" * 16, T0, "pub:!a1b2c3d4", None), (b"\x02" * 16, T0, "!ca000001", "!ca000001")])
    c.commit()
    c.close()


def test_migration_collapses_public_rows(tmp_path):
    path = tmp_path / "old.db"
    _old_db(path)
    db = Storage(str(path))
    rf = db.conn.execute("SELECT * FROM rf_hourly ORDER BY gateway, hour").fetchall()
    assert rf == [("!ca000001", HOUR, 4, 4, -300, -90, -60, 4, 20.0, 2.0, 8.0),
                  (PUBLIC_GW, HOUR, 5, 3, -240, -100, -60, 3, 3.0, -3.0, 4.0),
                  (PUBLIC_GW, HOUR + 1, 1, 0, 0, None, None, 0, 0.0, None, None)]
    assert db.conn.execute("SELECT * FROM rf_hops ORDER BY gateway, hops").fetchall() == \
        [("!ca000001", HOUR, 1, 4), (PUBLIC_GW, HOUR, 1, 5), (PUBLIC_GW, HOUR, 2, 1)]
    assert dict(db.conn.execute("SELECT pseud, last_gateway FROM nodes")) == \
        {b"\x01" * 16: PUBLIC_GW, b"\x02" * 16: "!ca000001"}
    db.close()
    raw = b"".join(f.read_bytes() for f in tmp_path.iterdir())
    assert b"a1b2c3d4" not in raw and b"a1b2c3d5" not in raw      # scrubbed, not just unlinked
    Storage(str(path)).close()                                      # second open: no-op


def test_delete_node_removes_it_everywhere(tmp_path):
    x, xs = 0xA1B2C3D4, "!a1b2c3d4"
    path = tmp_path / "d.db"
    db = Storage(str(path))
    ing = Ingestor(db, Config(laplace_b=0))
    # x is an attendee node that also runs a camp gateway (trusted) and a phone proxy (public)
    ing.ingest(*synth.msg("forest-chat", x, 1, synth.data_position(43.7, -86.36), gateway="!ca000009"), now=T0)
    ing.ingest(*synth.trusted(synth.msg("MediumFast", 0x77, 2, synth.data_telemetry(), gateway=xs)), now=T0)
    ing.ingest(*synth.msg("MediumFast", 0x78, 3, synth.data_telemetry(), gateway=xs), now=T0)
    ing.flush()
    assert xs[1:] in dump(db)
    out = ing.delete_node(x)      # the ingester holds the keys that name x's rows (M8)
    assert out["packets"] == 1 and out["nodes"] == 1 and out["rf_hourly"] == 1 and out["rf_hops"] == 1
    assert out["node_refs"] == 1                 # 0x77: last_gateway + last_trusted_gateway
    d = dump(db)
    assert xs[1:] not in d and str(x) not in d
    assert db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 2
    assert synth.node_row(ing, 0x77, "last_gateway, last_trusted_gateway") == (None, None)
    assert synth.node_row(ing, 0x78, "last_gateway, last_trusted_gateway") == (PUBLIC_GW, None)
    db.close()
    raw = b"".join(f.read_bytes() for f in tmp_path.iterdir())
    assert b"a1b2c3d4" not in raw


def test_ingestor_delete_node_drops_unflushed_buffers(ing):
    x, xs = 0xA1B2C3D4, "!a1b2c3d4"
    ing.ingest(*synth.trusted(synth.msg("forest-chat", x, 1, synth.data_position(43.7, -86.36),
                                        gateway="!ca000001")), now=T0)
    ing.ingest(*synth.trusted(synth.msg("MediumFast", 0x77, 2, synth.data_telemetry(), gateway=xs)), now=T0)
    ing.delete_node(x)            # before any flush
    ing.flush()
    d = dump(ing.db)
    assert xs[1:] not in d and str(x) not in d
    assert ing.db.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1
    assert synth.node_row(ing, 0x77, "last_gateway, last_trusted_gateway") == (None, None)
