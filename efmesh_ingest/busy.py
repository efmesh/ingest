# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype
# Copyright (C) 2026 EF Mesh contributors
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version. This program is distributed WITHOUT ANY WARRANTY; see
# the LICENSE file for details.
"""Presence model and per-stage busy index (PLAN v4 section 5).

A node is present at a stage when its last coarse cell mostly overlaps the
stage polygon AND a trusted gateway (msh/EFT) relayed a packet from it in the
last window (35 min, config.presence_window_s). The cell, too, comes only from position packets a trusted
gateway relayed (ingest.py): on the public root anyone can forge positions and
packet ids with the published channel keys, so public-only evidence never moves
a busy level. See README "Busy evidence: trusted gateways only".

Busy output (busy_index / busy_json) is INTERNAL only (owner 12-22: read by the
mesh bot and the organiser dashboard, never the website). It is the timestamp
and one level per stage
(Quiet/Normal/Busy/Packed, or null when hidden): no counts, no cells, no ids.
The level comes from the count plus Laplace noise; the noise is drawn once per
stage per publish window and reused, and the k_min cut is applied to the noisy
count. Exact counts are only available from internal_counts(), which must
never be served publicly.
"""
from __future__ import annotations

import json
import random
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .config import Config
from .storage import Storage

Ring = list[tuple[float, float]]  # (lon, lat)


@dataclass
class Stage:
    name: str
    polygons: list[list[Ring]]  # polygon -> [outer, hole, ...]
    gateways: list[str] = field(default_factory=list)
    # Names of areas next to this one (GeoJSON property "adjacent"), used only by
    # the organiser heat export's flow (heat.py). Optional.
    adjacent: list[str] = field(default_factory=list)

    def contains(self, lon: float, lat: float) -> bool:
        for rings in self.polygons:
            if _in_ring(lon, lat, rings[0]) and not any(_in_ring(lon, lat, h) for h in rings[1:]):
                return True
        return False


def _in_ring(x: float, y: float, ring: Ring) -> bool:
    inside = False
    n = len(ring)
    j = n - 1
    for i in range(n):
        xi, yi = ring[i]
        xj, yj = ring[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


def _polygons(g: dict) -> list[list[Ring]] | None:
    if g["type"] == "Polygon":
        polys = [g["coordinates"]]
    elif g["type"] == "MultiPolygon":
        polys = g["coordinates"]
    else:
        return None
    return [[[(float(x), float(y)) for x, y, *_ in ring] for ring in p] for p in polys]


def load_outline(geojson: str | dict) -> list[list[Ring]]:
    """Polygons of features with properties.kind == "outline" (the festival-area
    outline the organiser heat page draws). Not stages: never counted."""
    gj = json.loads(geojson) if isinstance(geojson, str) else geojson
    out: list[list[Ring]] = []
    for f in gj["features"]:
        if (f.get("properties") or {}).get("kind") == "outline":
            out += _polygons(f["geometry"]) or []
    return out


def load_stages(geojson: str | dict) -> list[Stage]:
    """Stage/area polygons. Features with properties.kind == "outline" are skipped
    (see load_outline)."""
    gj = json.loads(geojson) if isinstance(geojson, str) else geojson
    stages = []
    for f in gj["features"]:
        if (f.get("properties") or {}).get("kind") == "outline":
            continue
        polys = _polygons(f["geometry"])
        if polys is None:
            continue
        props = f.get("properties") or {}
        stages.append(Stage(props["name"], polys, list(props.get("gateways", [])),
                            list(props.get("adjacent", []))))
    return stages


_STEPS = (-0.4, -0.2, 0.0, 0.2, 0.4)


def assign_stage(stages: list[Stage], lat_i: int, lon_i: int, bits: int | None) -> Stage | None:
    """The one stage a node in this coarse cell counts at, or None.

    A coarse cell (19 bits is ~90 x 65 m at EF) can be bigger than a stage area
    or straddle its edge, so testing only the cell centre undercounts. Each cell is
    sampled on a 5x5 grid; the node counts at the stage covering most samples
    (at most one stage), and not at all if no sample falls in any stage."""
    half = (1 << (31 - bits)) if bits and 0 < bits < 32 else 0  # cell half-width in 1e-7 deg
    best, best_hits = None, 0
    for s in stages:
        hits = sum(s.contains((lon_i + dx * 2 * half) * 1e-7, (lat_i + dy * 2 * half) * 1e-7)
                   for dy in _STEPS for dx in _STEPS) if half else (25 if s.contains(lon_i * 1e-7, lat_i * 1e-7) else 0)
        if hits > best_hits:
            best, best_hits = s, hits
    return best


def present_nodes(db: Storage, stages: list[Stage], now: float, window_s: float) -> dict[str, list[tuple[int, int]]]:
    """Stage name -> list of (cell_lat_i, cell_lon_i), one entry per present
    node. Node ids are used here and dropped before return. Stage choice:
    assign_stage()."""
    rows = db.conn.execute(
        "SELECT cell_lat_i, cell_lon_i, cell_bits FROM nodes "
        "WHERE last_trusted_heard >= ? AND cell_lat_i IS NOT NULL", (now - window_s,)).fetchall()
    out: dict[str, list[tuple[int, int]]] = {s.name: [] for s in stages}
    for lat_i, lon_i, bits in rows:
        best = assign_stage(stages, lat_i, lon_i, bits)
        if best is not None:
            out[best.name].append((lat_i, lon_i))
    return out


def rf_counts(db: Storage, stages: list[Stage], now: float, window_s: float) -> dict[str, int]:
    """RF cross-check: nodes a trusted gateway heard in the window whose
    latest trusted-heard packet came first through one of the stage's
    (trusted) gateways. Position-independent, and public-root copies
    (stored only as 'pub:*'), replays and forged packet ids can't change it."""
    out = {}
    for s in stages:
        if not s.gateways:
            continue
        q = ",".join("?" * len(s.gateways))
        out[s.name] = db.conn.execute(
            f"SELECT COUNT(*) FROM nodes WHERE last_trusted_heard >= ? "
            f"AND last_trusted_gateway IN ({q})",
            (now - window_s, *s.gateways)).fetchone()[0]
    return out


def internal_counts(db: Storage, stages: list[Stage], now: float, window_s: float) -> dict[str, dict]:
    """INTERNAL ONLY (operators behind Access, never a public page): exact
    per-stage present count, RF cross-check count, and per-cell counts."""
    present = present_nodes(db, stages, now, window_s)
    rf = rf_counts(db, stages, now, window_s)
    out = {}
    for s in stages:
        cells = present[s.name]
        out[s.name] = {
            "present": len(cells),
            "rf": rf.get(s.name),
            "cells": [{"lat": round(la * 1e-7, 5), "lon": round(lo * 1e-7, 5), "count": n}
                      for (la, lo), n in sorted(Counter(cells).items())],
        }
    return out


def laplace(rng: random.Random, b: float) -> float:
    if b <= 0:
        return 0.0
    return rng.expovariate(1 / b) - rng.expovariate(1 / b)


class Publisher:
    def __init__(self, cfg: Config, rng: random.Random | None = None) -> None:
        self.cfg = cfg
        # SystemRandom in production: a seeded PRNG would let anyone who
        # learns the seed subtract the noise.
        self.rng = rng or random.SystemRandom()
        self._noise_cache: dict[tuple[str, int], float] = {}

    def _noise(self, stage: str, now: float) -> float:
        """One Laplace draw per (stage, publish window), cached: publishing
        again inside the window reuses it, so averaging many publishes can't
        remove it."""
        w = int(now // self.cfg.publish_window_s)
        key = (stage, w)
        v = self._noise_cache.get(key)
        if v is None:
            for k in [k for k in self._noise_cache if k[1] < w - 1]:
                del self._noise_cache[k]
            v = self._noise_cache[key] = laplace(self.rng, self.cfg.laplace_b)
        return v

    def noisy_count(self, stage: str, n: int, now: float) -> int | None:
        """Noisy count for this stage and window, or None (hidden) when the
        NOISY count is under k_min. Deciding on the true count would make
        'hidden' an exact statement that fewer than k_min nodes are there."""
        c = n + self._noise(stage, now)
        if c < self.cfg.k_min:
            return None
        return round(c)

    def level(self, n: int) -> str:
        for bound, name in self.cfg.levels:
            if n < bound:
                return name
        return self.cfg.top_level

    def busy_index(self, db: Storage, stages: list[Stage], now: float) -> dict:
        """Busy index (internal): timestamp and a level per stage, nothing else."""
        present = present_nodes(db, stages, now, self.cfg.presence_window_s)
        out_stages = []
        for s in stages:
            c = self.noisy_count(s.name, len(present[s.name]), now)
            out_stages.append({"stage": s.name, "level": None if c is None else self.level(c)})
        return {
            "generated_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "stages": out_stages,
        }

    def busy_json(self, *a, **kw) -> str:
        """The busy JSON (internal, but built as if it leaked: no counts or ids).
        A suppressed stage (fewer than k nodes, decided on the noisy count) is
        written as "Quiet", which it is, rather than null: null would tell anyone
        reading the feed that a stage holds fewer than k nodes."""
        out = self.busy_index(*a, **kw)
        out = {**out, "stages": [{**s, "level": s["level"] or "Quiet"} for s in out["stages"]]}
        return json.dumps(out, indent=2)
