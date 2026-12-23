# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Organiser heat export (heat.py). INTERNAL: organisers behind Access only.

Privacy properties proven here:
- k-anonymity: no area, grid cell, coarse total or flow pair under 5 distinct
  pseudonyms is stored (schema CHECK) or shown (export "<5" / cell left out);
- no trail: the heat tables have no pseudonym/id column, the DB keeps no
  pseudonym once the nodes rows are gone, the export holds no ids, and the
  in-memory flow state is one step only;
- purge: heat rows follow the 30-day purge and the festival-end wipe, and the
  export file follows the DB (rewritten after purge, deleted after the wipe);
- internal path: web roots refused like busy.json, file 0640.
"""
import json
import os
import re
import sqlite3
import stat
from pathlib import Path

import pytest

from efmesh_ingest import mqtt_client
from efmesh_ingest import run as run_mod
from efmesh_ingest.busy import Publisher, load_outline, load_stages
from efmesh_ingest.config import Config
from efmesh_ingest.heat import SUPPRESSED, HeatTracker, adjacency, grid_cell
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.storage import Storage

from . import synth

BS = 900
B0 = (1_780_000_000 // BS + 1) * BS        # a bucket start
W = 0.0024                                  # area width/height in degrees (> 2 grid cells)


def box(lon0, lat0, w=W, h=W):
    return [[[lon0, lat0], [lon0 + w, lat0], [lon0 + w, lat0 + h], [lon0, lat0 + h], [lon0, lat0]]]


GJ = {"type": "FeatureCollection", "features": [
    {"type": "Feature", "properties": {"kind": "outline", "name": "site (fake)"},
     "geometry": {"type": "Polygon", "coordinates": box(-86.372, 43.698, 0.02, 0.006)}},
    {"type": "Feature", "properties": {"name": "Main (fake)", "gateways": ["!a0000001"],
                                       "adjacent": ["Honeycomb (fake)"]},
     "geometry": {"type": "Polygon", "coordinates": box(-86.3700, 43.700)}},
    # Small stages without a gateway: counted from positions only.
    {"type": "Feature", "properties": {"name": "Honeycomb (fake)", "adjacent": ["Grand Artique (fake)"]},
     "geometry": {"type": "Polygon", "coordinates": box(-86.3670, 43.700)}},
    {"type": "Feature", "properties": {"name": "Grand Artique (fake)"},
     "geometry": {"type": "Polygon", "coordinates": box(-86.3640, 43.700)}},
    {"type": "Feature", "properties": {"name": "Far (fake)"},
     "geometry": {"type": "Polygon", "coordinates": box(-86.3000, 43.700)}},
]}
STAGES = load_stages(GJ)
OUTLINE = load_outline(GJ)


def centre(name):
    s = next(s for s in STAGES if s.name == name)
    ring = s.polygons[0][0]
    return (ring[0][1] + ring[2][1]) / 2, (ring[0][0] + ring[1][0]) / 2     # (lat, lon)


MAIN, HONEY, GRAND, FAR = (centre(n) for n in ("Main (fake)", "Honeycomb (fake)", "Grand Artique (fake)",
                                                  "Far (fake)"))


class World:
    def __init__(self, path=":memory:", **cfg):
        self.db = Storage(path)
        self.cfg = Config(**cfg)
        self.ing = Ingestor(self.db, self.cfg)
        self.heat = HeatTracker(self.cfg, STAGES, OUTLINE, started_at=B0)
        self.pid = 1

    def place(self, node, latlon, now, trusted=True, bits=32):
        self.pid += 1
        env = synth.msg("forest-chat", node, self.pid, synth.data_position(*latlon, bits))
        self.ing.ingest(*(synth.trusted(env) if trusted else env), now=now)

    def crowd(self, nodes, latlon, now, **kw):
        for n in nodes:
            self.place(n, latlon, now, **kw)

    def close_bucket(self, t0):
        """Flush and tick just after bucket t0 ends (what MqttIngest.run does)."""
        self.ing.flush()
        assert self.heat.tick(self.db, t0 + BS + 1)

    def export(self, now):
        return self.heat.export(self.db, now)


def area(out, name):
    return next(a for a in out["areas"] if a["name"] == name)["counts"]


def flow(out, a, b):
    return next(f for f in out["flows"] if (f["a"], f["b"]) == (a, b))["net"]


# ------------------------------------------------------------ suppression
def test_area_under_five_is_suppressed_and_five_is_shown():
    w = World()
    w.crowd(range(1, 5), MAIN, B0 + 60)            # 4 at Main
    w.crowd(range(10, 15), HONEY, B0 + 60)         # 5 at Honeycomb (no gateway there)
    w.close_bucket(B0)
    out = w.export(B0 + BS + 1)
    assert area(out, "Main (fake)") == [SUPPRESSED]
    assert area(out, "Honeycomb (fake)") == [5]
    assert area(out, "Grand Artique (fake)") == [SUPPRESSED]          # 0 is "<5" too
    # The DB never held the 4.
    assert w.db.conn.execute("SELECT area, n FROM heat_area").fetchall() == [("Honeycomb (fake)", 5)]


def test_grid_cell_under_five_is_left_out_of_the_export():
    w = World()
    w.crowd(range(1, 6), MAIN, B0 + 60)            # 5 in one 19-bit cell
    w.crowd(range(10, 14), GRAND, B0 + 60)         # 4 in another
    w.close_bucket(B0)
    frame = w.export(B0 + BS + 1)["grid"]["frames"][0]
    assert len(frame) == 1 and frame[0][2] == 5
    lat, lon, _ = frame[0]
    assert abs(lat - MAIN[0]) < 0.001 and abs(lon - MAIN[1]) < 0.001
    assert [r[0] for r in w.db.conn.execute("SELECT n FROM heat_cell")] == [5]


def test_coarse_positions_stay_out_of_the_grid_and_are_floored():
    w = World()
    w.crowd(range(1, 4), FAR, B0 + 60, bits=13)    # 3 stored far coarser than the grid
    w.close_bucket(B0)
    out = w.export(B0 + BS + 1)
    assert out["grid"]["frames"] == [[]] and out["coarse"] == [SUPPRESSED]
    assert grid_cell(1, 1, 13, 19) is None and grid_cell(1, 1, None, 19) is None


def test_schema_refuses_any_count_under_five():
    db = Storage()
    for bad in ({"areas": {"x": 4}}, {"cells": {(1, 1): 1}}, {"coarse": 2}):
        args = {"coarse": None, "areas": {}, "cells": {}, "flows": {}, **bad}
        with pytest.raises(sqlite3.IntegrityError):
            db.write_heat(B0, args["coarse"], args["areas"], args["cells"], args["flows"])
    with pytest.raises(ValueError, match="at least 5"):
        HeatTracker(Config(k_min=3), STAGES)
    db.close()


def test_only_trusted_evidence_counts():
    w = World()
    w.crowd(range(1, 21), MAIN, B0 + 60, trusted=False)     # forged/public-only positions
    w.close_bucket(B0)
    out = w.export(B0 + BS + 1)
    assert area(out, "Main (fake)") == [SUPPRESSED] and out["grid"]["frames"] == [[]]


# -------------------------------------------------------------------- flow
def test_flow_is_net_movement_between_adjacent_areas_with_k_floor():
    w = World()
    movers = list(range(1, 8))                     # 7 start at Main
    back = list(range(20, 22))                     # 2 start at Honeycomb
    few = list(range(30, 33))                      # 3 start at Honeycomb, go to Grand Artique
    w.crowd(movers, MAIN, B0 + 60)
    w.crowd(back + few, HONEY, B0 + 60)
    w.close_bucket(B0)
    w.crowd(movers, HONEY, B0 + BS + 60)           # 7 Main -> Honeycomb
    w.crowd(back, MAIN, B0 + BS + 60)              # 2 Honeycomb -> Main
    w.crowd(few, GRAND, B0 + BS + 60)              # 3 Honeycomb -> Grand Artique
    w.close_bucket(B0 + BS)
    out = w.export(B0 + 2 * BS + 1)
    # pair (Honeycomb, Main) by name: 2 went Honeycomb -> Main, 7 the other way -> net -5
    assert flow(out, "Honeycomb (fake)", "Main (fake)") == [SUPPRESSED, -5]
    assert flow(out, "Grand Artique (fake)", "Honeycomb (fake)") == [SUPPRESSED, SUPPRESSED]   # 3 < 5
    assert {(f["a"], f["b"]) for f in out["flows"]} == {("Honeycomb (fake)", "Main (fake)"),
                                                       ("Grand Artique (fake)", "Honeycomb (fake)")}


def test_non_adjacent_moves_and_gaps_give_no_flow():
    w = World()
    nodes = range(1, 11)
    w.crowd(nodes, MAIN, B0 + 60)
    w.close_bucket(B0)
    w.crowd(nodes, FAR, B0 + BS + 60)              # Main -> Far: not adjacent
    w.close_bucket(B0 + BS)
    w.crowd(nodes, MAIN, B0 + 3 * BS + 60)         # bucket B0+2BS never snapshotted: gap
    w.close_bucket(B0 + 3 * BS)
    assert w.db.conn.execute("SELECT COUNT(*) FROM heat_flow").fetchone() == (0,)
    out = w.export(B0 + 4 * BS + 1)
    assert area(out, "Main (fake)") == [10, SUPPRESSED, None, 10]   # None = no snapshot (no data)


def test_adjacency_explicit_or_by_distance():
    assert adjacency(STAGES, 250) == {("Honeycomb (fake)", "Main (fake)"),
                                      ("Grand Artique (fake)", "Honeycomb (fake)")}
    plain = load_stages({**GJ, "features": [{**f, "properties": {"name": f["properties"]["name"]}}
                                            for f in GJ["features"][1:]]})
    # boxes 0.0006 deg (~48 m) apart are adjacent; Far (~5 km) is not
    assert adjacency(plain, 250) == {("Honeycomb (fake)", "Main (fake)"),
                                     ("Grand Artique (fake)", "Honeycomb (fake)")}
    bad = load_stages({"type": "FeatureCollection", "features": [
        {"type": "Feature", "properties": {"name": "x", "adjacent": ["nope"]},
         "geometry": {"type": "Polygon", "coordinates": box(0, 0)}}]})
    with pytest.raises(ValueError, match="nope"):
        adjacency(bad, 250)


def test_outline_is_not_a_stage():
    assert "site (fake)" not in {s.name for s in STAGES} and len(OUTLINE) == 1


# --------------------------------------------------------------- no trail
def test_no_trail_heat_tables_have_no_per_node_column():
    db = Storage()
    for t in ("heat_buckets", "heat_area", "heat_cell", "heat_flow"):
        cols = {r[1] for r in db.conn.execute(f"PRAGMA table_info({t})")}
        assert cols <= {"t0", "coarse", "area", "n", "lat_i", "lon_i", "a", "b", "net"}, (t, cols)
    db.close()


def test_no_trail_one_node_walking_leaves_nothing_per_node(tmp_path):
    w = World(str(tmp_path / "h.db"))
    walker = 0xA1B2C3D4
    decoys = {"Main (fake)": range(100, 106), "Honeycomb (fake)": range(200, 206),
              "Grand Artique (fake)": range(300, 306)}
    path = [MAIN, HONEY, GRAND, HONEY, MAIN]
    seen_pseuds = set()
    for i, where in enumerate(path):
        t = B0 + i * BS + 60
        for name, nodes in decoys.items():
            w.crowd(nodes, centre(name), t)
        w.place(walker, where, t)
        w.ing.flush()
        seen_pseuds |= {bytes(p) for (p,) in w.db.conn.execute("SELECT pseud FROM nodes")}
        w.close_bucket(B0 + i * BS)
        # one step of memory only, for the bucket just taken; nothing accumulates
        assert w.heat._prev_t0 == B0 + i * BS
        assert set(w.heat._prev) <= seen_pseuds and len(w.heat._prev) == 19
    out = w.export(B0 + len(path) * BS + 1)
    text = json.dumps(out)
    # No ids or pseudonyms in the export, and no per-node structure: only these keys.
    assert set(out) == {"kind", "scope", "note", "generated_at", "bucket_s", "k_min", "buckets", "areas",
                        "flows", "grid", "coarse", "outline"}
    assert not re.search(r"![0-9a-f]{8}", text) and "a1b2c3d4" not in text
    for p in seen_pseuds:
        assert p.hex() not in text
    # The walker alone never crosses k: no flow is ever shown for one person.
    assert all(v == SUPPRESSED for f in out["flows"] for v in f["net"])
    # Delete every nodes row (what the daily key retirement / wipe does): the heat
    # tables must not have kept any pseudonym, so the file holds none.
    w.db.conn.execute("DELETE FROM nodes")
    w.db.scrub()
    raw = b"".join(f.read_bytes() for f in tmp_path.iterdir() if f.is_file())
    assert w.db.conn.execute("SELECT COUNT(*) FROM heat_area").fetchone()[0] > 0
    for p in seen_pseuds:
        assert p not in raw
    w.db.close()


def test_partial_bucket_after_start_is_skipped_and_each_bucket_taken_once():
    w = World()
    w.heat.started_at = B0 + 100                    # process started inside bucket B0
    w.crowd(range(1, 6), MAIN, B0 + 200)
    w.ing.flush()
    assert not w.heat.tick(w.db, B0 + BS + 1)       # B0 was only partly observed
    assert not w.heat.tick(w.db, B0 + BS + 30)
    w.crowd(range(1, 6), MAIN, B0 + BS + 60)
    w.ing.flush()
    assert w.heat.tick(w.db, B0 + 2 * BS + 1)
    assert not w.heat.tick(w.db, B0 + 2 * BS + 2)   # once
    assert w.db.conn.execute("SELECT t0 FROM heat_buckets").fetchall() == [(B0 + BS,)]


# ------------------------------------------------------------------ purge
def test_purge_removes_heat_rows_past_retention():
    w = World()
    w.crowd(range(1, 6), MAIN, B0 + 60)
    w.close_bucket(B0)
    later = B0 + 31 * 86400
    w.crowd(range(1, 6), MAIN, later + 60)
    w.heat._prev_t0 = None
    w.close_bucket(later)
    out = w.db.purge(later + BS + 1)
    assert out["heat_buckets"] == 1 and out["heat_area"] == 1 and out["heat_cell"] == 1
    assert w.db.conn.execute("SELECT t0 FROM heat_buckets").fetchall() == [(later,)]
    w.heat.cfg.heat_export_hours = 24 * 40                    # even a long export window can't see it
    out = w.export(later + BS + 1)
    assert len(out["buckets"]) == 1 and area(out, "Main (fake)") == [5]


def test_export_window_is_bounded():
    w = World(heat_export_hours=1)
    for i in range(6):
        w.crowd(range(1, 6), MAIN, B0 + i * BS + 60)
        w.close_bucket(B0 + i * BS)
    out = w.export(B0 + 6 * BS + 1)
    assert len(out["buckets"]) == 3          # buckets starting in the last hour: 3, 4, 5


class _FakeClient:
    def connect_async(self, *a): pass
    def loop_start(self): pass
    def loop_stop(self): pass
    def disconnect(self): pass


def _svc(tmp_path, monkeypatch, w):
    monkeypatch.setattr(mqtt_client.MqttIngest, "_make_client", lambda self: _FakeClient())
    return mqtt_client.MqttIngest(w.ing, mqtt_client.MqttSettings("h", 1, "c", "u", "p"), Publisher(w.cfg),
                                  STAGES, str(tmp_path / "busy.json"), heat=w.heat,
                                  heat_json=str(tmp_path / "heat.json"))


def test_export_file_is_0640_and_follows_purge_and_wipe(tmp_path, monkeypatch):
    end = B0 + 3 * 86400
    w = World(str(tmp_path / "w.db"), festival_end=end, heat_export_hours=24 * 60)
    svc = _svc(tmp_path, monkeypatch, w)
    w.crowd(range(1, 6), MAIN, B0 + 60)
    w.ing.flush()
    svc.heat_tick(B0 + BS + 1)
    path = tmp_path / "heat.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    assert json.loads(path.read_text())["areas"][0]["counts"] == [5]
    # 31 days on: the hourly purge drops the bucket and rewrites the file at once.
    monkeypatch.setattr(mqtt_client.time, "time", lambda: B0 + 31 * 86400)
    svc._maintenance()
    assert json.loads(path.read_text())["buckets"] == []
    # festival end + 30 days: wipe, and the export file is deleted.
    monkeypatch.setattr(mqtt_client.time, "time", lambda: end + 30 * 86400)
    svc._maintenance()
    assert not path.exists() and w.heat._prev == {}
    w.db.close()


def test_snapshot_failure_does_not_stop_ingest(tmp_path, monkeypatch, caplog):
    w = World()
    svc = _svc(tmp_path, monkeypatch, w)
    monkeypatch.setattr(w.heat, "tick", lambda db, now: 1 / 0)
    svc.heat_tick(B0 + BS + 1)
    assert "ALERT heat snapshot failed" in caplog.text


# ---------------------------------------------------------- internal path
BASE = ["--host", "127.0.0.1", "--cafile", "x", "--user", "u", "--password-file", "p",
        "--db", "d.db", "--stages", "s"]


def test_default_heat_path_is_internal():
    a = run_mod.build_parser().parse_args(BASE)
    assert a.heat_json == run_mod.DEFAULT_HEAT_JSON == "/var/lib/efmesh/internal/heat.json"
    run_mod.check_busy_path(a.heat_json, flag="--heat-json")


@pytest.mark.parametrize("path", ["/srv/www/heat.json", "/var/www/html/data/heat.json",
                                  "/home/ef/efmesh-pages/site/organiser/data/heat.json"])
def test_heat_json_under_a_web_root_is_refused(path):
    with pytest.raises(SystemExit) as e:
        run_mod.main(BASE + ["--heat-json", path])
    assert e.value.code == 2
    with pytest.raises(ValueError, match="--heat-json"):
        run_mod.check_busy_path(path, flag="--heat-json")


def test_no_heat_skips_the_path_check():
    a = run_mod.build_parser().parse_args(BASE + ["--no-heat", "--heat-json", "/srv/www/heat.json"])
    assert a.no_heat


def test_shipped_fake_stages_still_load():
    stages = load_stages((Path(__file__).parent.parent / "config" / "stages.fake.geojson").read_text())
    assert [s.name for s in stages] == ["Stage A (fake)", "Stage B (fake)", "Stage C (fake)"]
    assert all(s.adjacent == [] for s in stages)
