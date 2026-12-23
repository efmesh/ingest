# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype
# Copyright (C) 2026 EF Mesh contributors
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version. This program is distributed WITHOUT ANY WARRANTY; see
# the LICENSE file for details.
"""Per-gateway token bucket. Time is passed in, so tests are deterministic."""
from __future__ import annotations


class TokenBuckets:
    def __init__(self, rate_per_s: float, burst: float) -> None:
        self.rate = rate_per_s
        self.burst = burst
        self._state: dict[str, tuple[float, float]] = {}  # gw -> (tokens, t)

    def allow(self, key: str, now: float) -> bool:
        tokens, t = self._state.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + max(0.0, now - t) * self.rate)
        if tokens >= 1.0:
            self._state[key] = (tokens - 1.0, now)
            return True
        self._state[key] = (tokens, now)
        return False

    def forget(self, keys) -> None:
        """Drop the state for these keys (deletion request)."""
        for k in keys:
            self._state.pop(k, None)
