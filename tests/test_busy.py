# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
import json
import random
from pathlib import Path

import pytest

from efmesh_ingest.busy import Publisher, internal_counts, load_stages
from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.storage import Storage

from . import synth

T0 = 1_780_000_000.0
STAGES = load_stages((Path(__file__).parent.parent / "config" / "stages.fake.geojson").read_text())
A = (43.703, -86.367)   # inside Stage A (fake)
B = (43.703, -86.357)   # inside Stage B (fake)
OUTSIDE = (43.690, -86.300)


@pytest.fixture
def env():
    db = Storage()
    cfg = Config(laplace_b=0)
    yield Ingestor(db, cfg), Publisher(cfg, random.Random(1))
    db.close()


# Busy evidence comes only from trusted (camp/stage) gateways, so the crowd
# helpers publish on msh/EFT.
def place(ing, node, latlon, now, pid=None):
    pid = pid or int(now) % 100000 + node * 7
    ing.ingest(*synth.trusted(synth.msg("forest-chat", node, pid, synth.data_position(*latlon))), now=now)


def heard(ing, node, now, pid):
    ing.ingest(*synth.trusted(synth.msg("MediumFast", node, pid, synth.data_telemetry())), now=now)


def stage(out, name):
    return next(s for s in out["stages"] if s["stage"] == name)


def present(ing, now, stages=STAGES):
    """Internal exact counts (not public)."""
    return {k: v["present"] for k, v in internal_counts(ing.db, stages, now, 15 * 60).items()}


def test_presence_window(env):
    ing, pub = env
    for n in range(1, 8):
        place(ing, n, A, T0, pid=n)
    ing.flush()
    assert present(ing, T0 + 60)["Stage A (fake)"] == 7
    # 36 min later (window 35 min) with nothing heard: nobody present.
    assert present(ing, T0 + 36 * 60)["Stage A (fake)"] == 0
    assert stage(pub.busy_index(ing.db, STAGES, T0 + 36 * 60), "Stage A (fake)")["level"] is None
    # F10: no new position, but telemetry heard -> present at last cell again.
    for n in range(1, 8):
        heard(ing, n, T0 + 6 * 3600, pid=1000 + n)
    ing.flush()
    assert present(ing, T0 + 6 * 3600 + 60)["Stage A (fake)"] == 7


def test_node_moves_between_stages(env):
    ing, pub = env
    for n in range(1, 7):
        place(ing, n, A, T0, pid=n)
    place(ing, 1, B, T0 + 100, pid=50)
    ing.flush()
    counts = present(ing, T0 + 200)
    assert counts["Stage A (fake)"] == 5 and counts["Stage B (fake)"] == 1
    out = pub.busy_index(ing.db, STAGES, T0 + 200)
    assert stage(out, "Stage A (fake)")["level"] == "Quiet"
    assert stage(out, "Stage B (fake)")["level"] is None


def test_k_suppression_and_no_ids(env):
    ing, pub = env
    for n in range(1, 5):          # 4 nodes at A: below k=5
        place(ing, n, A, T0, pid=n)
    for n in range(10, 30):        # 20 at B
        place(ing, n, B, T0, pid=n)
    for n in range(40, 45):        # outside every stage
        place(ing, n, OUTSIDE, T0, pid=n)
    ing.flush()
    out = pub.busy_index(ing.db, STAGES, T0 + 10)
    a, b, c = (stage(out, s) for s in ("Stage A (fake)", "Stage B (fake)", "Stage C (fake)"))
    assert a == {"stage": "Stage A (fake)", "level": None}
    assert b == {"stage": "Stage B (fake)", "level": "Normal"}
    assert c["level"] is None
    inner = internal_counts(ing.db, STAGES, T0 + 10, 15 * 60)
    assert inner["Stage B (fake)"]["cells"][0]["count"] == 20
    text = json.dumps(out)
    for n in list(range(1, 5)) + list(range(10, 30)):
        assert f"!{n:08x}" not in text
    assert "from" not in text and "node" not in text


def test_levels_and_noise():
    cfg = Config(laplace_b=1.0)
    pub = Publisher(cfg, random.Random(7))
    assert [pub.level(n) for n in (5, 14, 15, 59, 60, 149, 150, 900)] == \
        ["Quiet", "Quiet", "Normal", "Normal", "Busy", "Busy", "Packed", "Packed"]
    vals = [pub.noisy_count("S", 50, T0 + 300 * w) for w in range(2000)]
    assert len(set(vals)) > 3                      # noise is applied
    assert abs(sum(vals) / len(vals) - 50) < 0.3   # and unbiased
    assert all(pub.noisy_count("S", 0, T0 + 300 * w) is None for w in range(50))
    shown = [c for c in (pub.noisy_count("S", 5, T0 + 300 * w) for w in range(500)) if c is not None]
    assert shown and min(shown) >= cfg.k_min


def test_rf_cross_check(env):
    ing, pub = env
    for n in range(1, 9):
        t, b = synth.msg("MediumFast", n, n, synth.data_telemetry(), gateway="!a0000001")
        ing.ingest(t.replace("msh/EF/", "msh/EFT/", 1), b, now=T0)   # stage gateways are our trusted camp gateways
    ing.flush()
    inner = internal_counts(ing.db, STAGES, T0 + 5, 15 * 60)
    assert inner["Stage A (fake)"]["rf"] == 8
    assert inner["Stage C (fake)"]["rf"] is None
    assert "rf" not in json.dumps(pub.busy_index(ing.db, STAGES, T0 + 5))


def test_small_stage_off_cell_centre_still_counts(env):
    """F17: a 19-bit cell (~90 x 65 m) can still be bigger than a small stage. A stage
    that covers part of the cell but not its centre must still get the node."""
    ing, pub = env
    lat, lon = 43.7031, -86.3612
    bits = 19
    trunc = lambda v: ((int(round(v * 1e7)) & 0xFFFFFFFF & (0xFFFFFFFF << (32 - bits))) + (1 << (31 - bits)))
    sgn = lambda u: u - (1 << 32) if u >= (1 << 31) else u
    clat, clon = sgn(trunc(lat)) * 1e-7, sgn(trunc(lon)) * 1e-7
    half = (1 << (31 - bits)) * 1e-7
    # A box covering the cell's north-east quarter, excluding the centre.
    box = [[clon + 0.1 * half, clat + 0.1 * half], [clon + 1.5 * half, clat + 0.1 * half],
           [clon + 1.5 * half, clat + 1.5 * half], [clon + 0.1 * half, clat + 1.5 * half], [clon + 0.1 * half, clat + 0.1 * half]]
    tiny = load_stages({"type": "FeatureCollection", "features": [
        {"type": "Feature", "properties": {"name": "Tiny"}, "geometry": {"type": "Polygon", "coordinates": [box]}}]})
    for n in range(1, 8):
        place(ing, n, (lat, lon), T0, pid=500 + n)
    ing.flush()
    assert present(ing, T0 + 60, tiny)["Tiny"] == 7


def test_public_json_never_reveals_suppression(env):
    ing, pub = env
    for n in range(1, 3):
        place(ing, n, A, T0, pid=900 + n)
    ing.flush()
    internal = stage(pub.busy_index(ing.db, STAGES, T0 + 60), "Stage A (fake)")
    assert internal["level"] is None          # suppressed internally
    public = json.loads(pub.busy_json(ing.db, STAGES, T0 + 60))
    levels = {s["stage"]: s["level"] for s in public["stages"]}
    assert levels["Stage A (fake)"] == "Quiet" and None not in levels.values()
