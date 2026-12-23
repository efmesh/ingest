"""Abuse / breakage alerts from the hourly drop counters (no node data).

check() returns human-readable alert strings for one hour; run.py logs them
at ERROR so the existing log alerting (Kuma/ntfy on the VPS) pages on them.
One alert per condition per hour, never one per packet."""
from __future__ import annotations

from .config import Config


def check(db, hour: int, kept: int, cfg: Config) -> list[str]:
    """kept = unique packets stored in the hour (ingest "new" results), not
    envelopes: the drop ratio is dropped / (unique + dropped), so duplicate
    copies of real packets can't dilute it."""
    rows = dict(db.conn.execute(
        "SELECT reason, SUM(n) FROM drops WHERE hour = ? GROUP BY reason", (hour,)).fetchall())
    dropped = sum(rows.values())
    total = dropped + kept
    out = []
    if total >= cfg.alert_min_volume and dropped / total > cfg.alert_drop_ratio:
        top = ", ".join(f"{r}={n}" for r, n in sorted(rows.items(), key=lambda x: -x[1])[:3])
        out.append(f"drop ratio {dropped}/{total} in hour {hour} (top: {top})")
    rl = rows.get("rate_limited", 0)
    if rl >= cfg.alert_rate_limited:
        out.append(f"rate_limited={rl} in hour {hour}: likely spam; check per-IP bans")
    return out
