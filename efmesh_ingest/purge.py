# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype
# Copyright (C) 2026 EF Mesh contributors
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version. This program is distributed WITHOUT ANY WARRANTY; see
# the LICENSE file for details.
"""Retention purge, deletion requests and the festival-end wipe, by hand.

The running ingest (`python -m efmesh_ingest.run`) already purges HOURLY in its
own process (and once at start): rows past the 30-day window, packets past 6 h,
expired deletion requests. No cron or timer is needed. With --festival-end it
also wipes every table once festival end + 30 days has passed. This CLI is for:

    python -m efmesh_ingest.purge --db efmesh.db                    # one purge now
    python -m efmesh_ingest.purge --db efmesh.db --node '!a1b2c3d4'  # deletion request
    python -m efmesh_ingest.purge --db efmesh.db --wipe --festival-end 2027-06-28

--node deletes the node everywhere and keeps its packets out until festival end
+ 30 days (at least 30 days from now); safe while ingest runs. Node and packet
rows are keyed by daily pseudonyms (M8) whose keys only the running ingest
holds, so it deletes today's row within --flush-seconds; older pseudonyms are
unlinkable and go at the day-key rotation (06:00 EF time + 15 min). --wipe deletes EVERY row of every table and refuses to run
before festival end + 30 days unless --force. Every run checkpoints the WAL
(TRUNCATE) and VACUUMs, retrying until no old page images are left. Prints a
JSON summary of row counts (--node: per requested id).

--festival-end is the festival's LAST DAY (YYYY-MM-DD; it ends at 24:00 UTC
that day) or an ISO 8601 date-time with a UTC offset.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone

from .config import Config
from .storage import Storage


def parse_node(s: str) -> int:
    """'!a1b2c3d4' or '0xa1b2c3d4' (hex) or a decimal node number."""
    s = s.strip()
    if s.startswith("!"):
        v = int(s[1:], 16)
    elif s.lower().startswith("0x"):
        v = int(s, 16)
    else:
        v = int(s, 10)
    if not 0 < v <= 0xFFFFFFFF:
        raise argparse.ArgumentTypeError(f"not a node id: {s}")
    return v


def parse_festival_end(s: str) -> float:
    """'2027-06-28' (last day; ends 24:00 UTC) or '2027-06-29T04:00:00+00:00'."""
    try:
        if len(s) == 10:
            d = datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return (d + timedelta(days=1)).timestamp()
        d = datetime.fromisoformat(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a date: {s}") from None
    if d.tzinfo is None:
        raise argparse.ArgumentTypeError(f"date-time needs a UTC offset: {s}")
    return d.timestamp()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m efmesh_ingest.purge", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True, help="SQLite database path")
    ap.add_argument("--node", action="append", type=parse_node, default=[],
                    help="delete every row for this node id (repeatable); skips the age purge")
    ap.add_argument("--retention-days", type=int, default=Config().retention_days)
    ap.add_argument("--festival-end", type=parse_festival_end, default=None,
                    help="festival's last day YYYY-MM-DD (UTC), or ISO date-time with offset")
    ap.add_argument("--wipe", action="store_true",
                    help="delete EVERY row (festival end + 30 days); needs --festival-end")
    ap.add_argument("--force", action="store_true", help="--wipe even before festival end + 30 days")
    ap.add_argument("--now", type=float, default=None, help="Unix time to purge relative to (default: now)")
    args = ap.parse_args(argv)
    if args.wipe and args.node:
        ap.error("--wipe and --node are separate runs")
    if args.wipe and args.festival_end is None:
        ap.error("--wipe needs --festival-end")
    cfg = Config(retention_days=args.retention_days, festival_end=args.festival_end)
    now = time.time() if args.now is None else args.now
    if args.wipe:
        due = args.festival_end + cfg.wipe_after_days * 86400
        if now < due and not args.force:
            print(f"too early: the wipe is due {datetime.fromtimestamp(due, timezone.utc).isoformat()} "
                  f"(festival end + {cfg.wipe_after_days} days); --force to wipe anyway", file=sys.stderr)
            return 2

    db = Storage(args.db)
    try:
        if args.wipe:
            out = {"wipe": db.wipe_all()}
        elif args.node:
            until = cfg.suppress_until(now)
            out = {"delete_node": {f"!{n:08x}": db.delete_node(n, until) for n in args.node}}
        else:
            out = {"purge": db.purge(now, args.retention_days)}
    finally:
        db.close()
    json.dump(out, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
