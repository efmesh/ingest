# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Organiser heat export: per-area counts over time, a coarse grid heat layer
and net flow between adjacent areas. INTERNAL ONLY (owner 12-22): organisers
behind Cloudflare Access, never the public website. Counts only, never text.

What a snapshot is. At the end of each 15-min bucket (Config.heat_bucket_s)
HeatTracker reads the nodes table once: the distinct pseudonyms a TRUSTED
gateway heard in that bucket, at their latest stored cell (the same presence
model and trusted-only evidence as busy.py). From those rows it computes, in
memory:

- per area (stage polygon, small stages included, no gateway needed): the
  number of distinct pseudonyms, area chosen by busy.assign_stage();
- per grid cell (the coarse cell at Config.heat_grid_bits, 19 = ~90 x 65 m):
  the number of distinct pseudonyms; nodes stored coarser than the grid go into
  one "coarse" total instead;
- flow: for each pair of ADJACENT areas, nodes that were in a in the previous
  bucket and are in b now, minus b -> a (net), if at least k crossed.

k-anonymity. Any area, cell, coarse total or flow pair with fewer than k_min (5)
distinct pseudonyms is dropped BEFORE anything is written: the DB never holds
a count under 5 (schema.sql CHECKs refuse one), and the export shows "<5".
Grid cells under 5 are left out of the export entirely, so a lone node's cell
does not light up; the page draws them as "<5 or nobody".

No trails. The heat tables have no pseudonym or id column. The only per-node
state is HeatTracker._prev: pseudonym -> area for the previous bucket, memory
only, never logged or written, replaced at every snapshot (one step back,
needed for flow) and cleared on wipe. Pseudonyms change daily (pseudo.py) and
a restart starts empty, so it can't link days either.

Retention. Rows carry t0 (bucket start) and go with the hourly 30-day purge
(Storage.purge) and the festival-end wipe (Storage.wipe_all). The export file
holds at most Config.heat_export_hours and is rebuilt from the DB, so purged
buckets leave it at the next write; after the wipe the file is deleted.

Residuals (README "Organiser heat export"): exact counts let a reader subtract
consecutive buckets (12 -> 13 means one node arrived) and subtract visible
cells from an area total (what is left sits in "<5" cells). Both give counts,
never which node.
"""
from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone

from .busy import Ring, Stage, assign_stage
from .config import Config
from .position import coarsen_i
from .storage import Storage

KIND = "efmesh-heat"          # marker the public-build guards look for (efmesh-pages, efmesh-site)
SCOPE = "organiser-only"
SUPPRESSED = "<5"


def _bbox(stage: Stage) -> tuple[float, float, float, float]:
    pts = [pt for poly in stage.polygons for ring in poly for pt in ring]
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    return min(xs), min(ys), max(xs), max(ys)


def bbox_gap_m(a: Stage, b: Stage) -> float:
    """Distance in metres between the two areas' bounding boxes (0 if they touch
    or overlap). Equirectangular; fine at festival scale."""
    ax0, ay0, ax1, ay1 = _bbox(a)
    bx0, by0, bx1, by1 = _bbox(b)
    lat = math.radians((ay0 + ay1 + by0 + by1) / 4)
    dx = max(0.0, bx0 - ax1, ax0 - bx1) * 111_320 * math.cos(lat)
    dy = max(0.0, by0 - ay1, ay0 - by1) * 110_540
    return math.hypot(dx, dy)


def adjacency(stages: list[Stage], max_gap_m: float) -> set[tuple[str, str]]:
    """Adjacent pairs (a, b) with a < b. If any area has an explicit "adjacent"
    list, only explicit lists are used (made symmetric); otherwise areas whose
    bounding boxes are within max_gap_m."""
    names = {s.name for s in stages}
    pairs: set[tuple[str, str]] = set()
    if any(s.adjacent for s in stages):
        for s in stages:
            for o in s.adjacent:
                if o not in names:
                    raise ValueError(f"stage {s.name!r}: adjacent area {o!r} is not in the stages file")
                if o != s.name:
                    pairs.add(tuple(sorted((s.name, o))))
        return pairs
    for i, a in enumerate(stages):
        for b in stages[i + 1:]:
            if bbox_gap_m(a, b) <= max_gap_m:
                pairs.add(tuple(sorted((a.name, b.name))))
    return pairs


def grid_cell(lat_i: int, lon_i: int, bits: int | None, grid_bits: int) -> tuple[int, int] | None:
    """Grid cell centre for a stored node cell, or None if the node is stored
    coarser than the grid (placing it in a 90 m cell would invent precision)."""
    if not bits or bits < grid_bits:
        return None
    return coarsen_i(lat_i, grid_bits), coarsen_i(lon_i, grid_bits)


class HeatTracker:
    """Takes one snapshot per closed bucket (tick()) and builds the export."""

    def __init__(self, cfg: Config, stages: list[Stage], outline: list[list[Ring]] | None = None,
                 started_at: float | None = None) -> None:
        if cfg.k_min < 5:
            raise ValueError("heat export: k_min must be at least 5 (schema floor)")
        self.cfg = cfg
        self.stages = stages
        self.outline = outline or []
        self.adjacent = adjacency(stages, cfg.heat_adjacent_m)
        # A bucket counts only if this process saw all of it: after a restart
        # the nodes table starts empty (pseudo.py), so a partial bucket reads low.
        self.started_at = started_at
        self._last_t0: float | None = None
        # MEMORY ONLY, one step: pseudonym -> area of the previous snapshot, for
        # flow. Never written or logged; replaced at every snapshot.
        self._prev: dict[bytes, str] = {}
        self._prev_t0: float | None = None

    # ------------------------------------------------------------ snapshots
    def tick(self, db: Storage, now: float) -> bool:
        """Call often (every flush). Snapshots the latest bucket that ended at or
        before now, once. Returns True if it wrote one."""
        bs = self.cfg.heat_bucket_s
        if self.started_at is None:
            self.started_at = now
        t0 = (math.floor(now / bs) - 1) * bs           # last fully closed bucket
        if self._last_t0 is not None and t0 <= self._last_t0:
            return False
        self._last_t0 = t0
        if t0 < self.started_at:                        # not fully observed
            self.forget()
            return False
        self.snapshot(db, t0)
        return True

    def snapshot(self, db: Storage, t0: float) -> dict:
        """Snapshot bucket [t0, t0 + bucket_s) from the nodes table as it is now
        and write it (k-floored). Returns what was written."""
        cfg, k = self.cfg, self.cfg.k_min
        end = t0 + cfg.heat_bucket_s
        rows = db.conn.execute(
            "SELECT pseud, cell_lat_i, cell_lon_i, cell_bits FROM nodes "
            "WHERE last_trusted_heard >= ? AND cell_lat_i IS NOT NULL",
            (end - cfg.heat_bucket_s,)).fetchall()
        cur: dict[bytes, str] = {}
        cells: Counter[tuple[int, int]] = Counter()
        coarse = 0
        for pseud, lat_i, lon_i, bits in rows:
            st = assign_stage(self.stages, lat_i, lon_i, bits)
            if st is not None:
                cur[bytes(pseud)] = st.name
            g = grid_cell(lat_i, lon_i, bits, cfg.heat_grid_bits)
            if g is None:
                coarse += 1
            else:
                cells[g] += 1
        areas = Counter(cur.values())
        flows: dict[tuple[str, str], int] = {}
        if self._prev_t0 is not None and abs(self._prev_t0 - (t0 - cfg.heat_bucket_s)) < 1e-6:
            moves: Counter[tuple[str, str]] = Counter()
            for p, a_now in cur.items():
                a_before = self._prev.get(p)
                if a_before is not None and a_before != a_now:
                    moves[(a_before, a_now)] += 1
            for a, b in sorted(self.adjacent):
                fwd, back = moves[(a, b)], moves[(b, a)]
                if fwd + back >= k:
                    flows[(a, b)] = fwd - back
        self._prev, self._prev_t0 = cur, t0              # one step only: the old map is dropped
        written = {
            "coarse": coarse if coarse >= k else None,
            "areas": {a: n for a, n in areas.items() if n >= k},
            "cells": {c: n for c, n in cells.items() if n >= k},
            "flows": flows,
        }
        db.write_heat(t0, written["coarse"], written["areas"], written["cells"], written["flows"])
        return written

    def forget(self) -> None:
        """Drop the one-step memory (restart gap, wipe)."""
        self._prev, self._prev_t0 = {}, None

    # --------------------------------------------------------------- export
    def export(self, db: Storage, now: float) -> dict:
        """The organiser export (INTERNAL). Built only from the heat_* tables, so
        it holds aggregates only and nothing older than the DB keeps."""
        cfg = self.cfg
        bs = cfg.heat_bucket_s
        since = now - cfg.heat_export_hours * 3600
        c = db.conn
        taken = {t0: coarse for t0, coarse in c.execute(
            "SELECT t0, coarse FROM heat_buckets WHERE t0 >= ? AND t0 <= ? ORDER BY t0", (since, now))}
        times: list[float] = []
        if taken:
            first, last = min(taken), max(taken)
            times = [first + i * bs for i in range(int(round((last - first) / bs)) + 1)]
        idx = {t: i for i, t in enumerate(times)}

        def series(default_taken):
            return [default_taken if t in taken else None for t in times]

        area_n = {s.name: series(SUPPRESSED) for s in self.stages}
        for t0, a, n in c.execute("SELECT t0, area, n FROM heat_area WHERE t0 >= ? AND t0 <= ?", (since, now)):
            if a in area_n and t0 in idx:
                area_n[a][idx[t0]] = n
        flow_net = {p: series(SUPPRESSED) for p in sorted(self.adjacent)}
        for t0, a, b, net in c.execute("SELECT t0, a, b, net FROM heat_flow WHERE t0 >= ? AND t0 <= ?",
                                       (since, now)):
            if (a, b) in flow_net and t0 in idx:
                flow_net[(a, b)][idx[t0]] = net
        frames: list[list | None] = [[] if t in taken else None for t in times]
        for t0, la, lo, n in c.execute(
                "SELECT t0, lat_i, lon_i, n FROM heat_cell WHERE t0 >= ? AND t0 <= ? ORDER BY t0, lat_i, lon_i",
                (since, now)):
            if t0 in idx:
                frames[idx[t0]].append([round(la * 1e-7, 6), round(lo * 1e-7, 6), n])
        iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat()  # noqa: E731
        ring_out = lambda r: [[round(x, 6), round(y, 6)] for x, y in r]    # noqa: E731
        adj_of = {s.name: sorted({b if a == s.name else a for a, b in self.adjacent if s.name in (a, b)})
                  for s in self.stages}
        return {
            "kind": KIND,
            "scope": SCOPE,
            "note": "INTERNAL: organisers behind Access only. Aggregates; counts under k are '<5'; no ids.",
            "generated_at": iso(now),
            "bucket_s": int(bs),
            "k_min": cfg.k_min,
            "buckets": [iso(t) for t in times],
            "areas": [{"name": s.name, "adjacent": adj_of[s.name],
                       "rings": [ring_out(poly[0]) for poly in s.polygons],
                       "counts": area_n[s.name]} for s in self.stages],
            "flows": [{"a": a, "b": b, "net": v} for (a, b), v in flow_net.items()],
            "grid": {
                "bits": cfg.heat_grid_bits,
                # cell size in degrees on each axis (the same for lat and lon in 1e-7 deg units)
                "cell_deg": round((1 << (32 - cfg.heat_grid_bits)) * 1e-7, 9),
                "frames": frames,
            },
            "coarse": [(taken[t] if taken[t] is not None else SUPPRESSED) if t in taken else None for t in times],
            "outline": [ring_out(poly[0]) for poly in self.outline],
        }
