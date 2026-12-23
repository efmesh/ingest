# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Daily node pseudonyms (review 2026-12-22 M8).

The nodes table is keyed by HMAC-SHA256(day_key, node id)[:16], never the raw
id. day_key is 32 random bytes that live only in this process's memory: never
logged, never written. It rotates at 06:00 EF time (America/Detroit, so
EDT/EST is handled) every day, when the camps are quietest. After a rotation
the previous key is kept, in memory only, for one presence window (15 min) so
the busy count stays right across 06:00: a node heard again in that window has
its row moved to today's pseudonym (keeping its cell); then the previous key is
zeroed and every row still under it is deleted. Yesterday's rows can't be
linked to today's, or to a node id, by anyone holding the DB, even with the
current key.

A restart makes a new key, so rows written by the previous process are
unlinkable: Ingestor drops them at start.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import datetime, time as dtime, timedelta
from zoneinfo import ZoneInfo

EF_TZ = "America/Detroit"     # Electric Forest, Rothbury MI
ROTATE_HOUR = 6               # 06:00 local


@dataclass
class DayKey:
    key: bytearray = field(default_factory=lambda: bytearray(secrets.token_bytes(32)))
    # Random tag stored with each row, so rows under a retired key can be
    # found and deleted. Says nothing about the key or the node.
    key_id: bytes = field(default_factory=lambda: secrets.token_bytes(8))

    def pn(self, node: int) -> bytes:
        return hmac.new(bytes(self.key), node.to_bytes(4, "big"), hashlib.sha256).digest()[:16]

    def wipe(self) -> None:
        for i in range(len(self.key)):
            self.key[i] = 0


class DayKeys:
    def __init__(self, grace_s: float, tz: str = EF_TZ, hour: int = ROTATE_HOUR) -> None:
        self.tz = ZoneInfo(tz)
        self.hour = hour
        self.grace_s = grace_s
        self.cur = DayKey()
        self.prev: DayKey | None = None
        self.prev_until = 0.0
        self.next_rotation: float | None = None   # set from the first time seen

    def next_boundary(self, now: float) -> float:
        """First rotation time (06:00 local) strictly after now."""
        d = datetime.fromtimestamp(now, self.tz).date()
        for add in (0, 1, 2):
            t = datetime.combine(d + timedelta(days=add), dtime(self.hour), self.tz).timestamp()
            if t > now:
                return t
        raise AssertionError("unreachable")

    def last_boundary(self, now: float) -> float:
        """Latest rotation time at or before now."""
        d = datetime.fromtimestamp(now, self.tz).date()
        for sub in (0, 1, 2):
            t = datetime.combine(d - timedelta(days=sub), dtime(self.hour), self.tz).timestamp()
            if t <= now:
                return t
        raise AssertionError("unreachable")

    def rotate_due(self, now: float) -> bool:
        if self.next_rotation is None:
            self.next_rotation = self.next_boundary(now)
            return False
        return now >= self.next_rotation

    def rotate(self, now: float) -> None:
        """New key; the old one becomes `prev` until the last boundary + grace."""
        if self.prev is not None:
            self.prev.wipe()
        b = self.last_boundary(now)
        self.prev, self.cur = self.cur, DayKey()
        self.prev_until = b + self.grace_s
        self.next_rotation = self.next_boundary(now)

    def grace_over(self, now: float) -> bool:
        return self.prev is not None and now >= self.prev_until

    def retire(self) -> None:
        if self.prev is not None:
            self.prev.wipe()
        self.prev = None

    def lookup(self, node: int) -> list[bytes]:
        """Pseudonyms this node can have right now: today's, plus the previous
        day's during the grace window."""
        cur, prev = self.cur, self.prev          # snapshot: another thread may rotate
        out = [cur.pn(node)]
        if prev is not None:
            out.append(prev.pn(node))
        return out
