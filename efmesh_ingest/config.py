# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype
# Copyright (C) 2026 EF Mesh contributors
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version. This program is distributed WITHOUT ANY WARRANTY; see
# the LICENSE file for details.
"""Configuration. Defaults follow PLAN v4 sections 5, 6 and 10."""
from __future__ import annotations

from dataclasses import dataclass, field

# Published channel keys (PLAN F5, section 6). The allowlist is exactly the
# keys of this mapping: anything else, PKI included, is dropped.
DEFAULT_CHANNELS: dict[str, str] = {
    "MediumFast": "AQ==",
    "forest-chat": "oU03W9b8s0vpL0IjhBIIHZtuW/sHui3QDhmlaOLflkk=",
    "Weather": "Ww==",
}


@dataclass
class Config:
    channels: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_CHANNELS))
    # MQTT root: only msh/<mqtt_root>/2/e/... is accepted (exact match, so
    # msh/US/... and msh/EF/extra/... are dropped).
    mqtt_root: str = "EF"
    # Trusted root: written only by our own per-camp gateway logins (broker ACL).
    # Their gateway ids are kept as-is ("!xxxxxxxx") and are the only ones that
    # stage-by-gateway counts and coverage stats trust. Public-login gateways
    # (anyone can claim any id there, and they are often attendees' phones) are
    # never stored by id: all of them share the one label "pub:*" (H2).
    trusted_root: str = "EFT"
    # Alerting (see alerts.py): per hour.
    alert_drop_ratio: float = 0.5        # dropped / (unique kept packets + dropped); dups not counted
    alert_min_volume: int = 500          # ignore ratios on tiny hours
    alert_rate_limited: int = 2000       # rate_limited drops in an hour
    # Highest position precision we will ever store (bits per axis). 19 = the
    # forest-chat precision (~90 x 65 m at EF, owner 2026-12-22). schema.sql's
    # cell_bits CHECK caps at the same value.
    max_precision_bits: int = 19
    # Per-gateway token bucket: sustained envelopes/second and burst size.
    gateway_rate_per_s: float = 20.0
    gateway_burst: float = 200.0
    # Presence: a node counts if heard within this window (seconds): 35 min, so a radio
    # standing still (EF firmware reports every 30 min) still counts (owner 12-30). Also the
    # grace window after the daily pseudonym-key rotation (pseudo.py, M8).
    presence_window_s: float = 35 * 60
    # Daily node-pseudonym key rotation: 06:00 EF time (Rothbury, MI).
    rotation_tz: str = "America/Detroit"
    rotation_hour: int = 6
    # Busy index: minimum count to publish (k-anonymity floor).
    k_min: int = 5
    # Laplace noise scale b (count units). 0 disables noise (tests only).
    laplace_b: float = 1.0
    # Noise is drawn once per stage per publish window and reused, so calling
    # the publisher again in the same window gives the same answer and
    # repeated publishes can't be averaged to strip the noise.
    publish_window_s: float = 5 * 60
    # Levels: (upper bound exclusive, name); last level has no bound.
    levels: list[tuple[float, str]] = field(
        default_factory=lambda: [(15, "Quiet"), (60, "Normal"), (150, "Busy")]
    )
    top_level: str = "Packed"
    # Raw data retention (days). The running ingest applies it itself, hourly
    # (Ingestor.maintenance() from MqttIngest.run, every purge_interval_s and
    # once at start): no cron or timer is needed. Review 2026-12-22 M5.
    retention_days: int = 30
    purge_interval_s: float = 3600.0
    # Last moment of the festival (Unix seconds; None = not set yet). From
    # festival_end + wipe_after_days on, the hourly job wipes EVERY table
    # (PLAN v4: raw data deleted 30 days after EF); `purge --wipe` does the
    # same by hand. Deletion requests are suppressed at ingest until then.
    festival_end: float | None = None
    wipe_after_days: int = 30
    # Organiser heat export (heat.py; INTERNAL, organisers behind Access only).
    # One snapshot per 15-min bucket of distinct pseudonyms present per area
    # and per grid cell; anything under k_min distinct pseudonyms is never
    # stored or shown ("<5"). schema.sql's CHECK (n >= 5) is the hard floor.
    heat_bucket_s: float = 15 * 60
    # Grid cell = the coarse position cell at this many bits (19 = ~90 x 65 m at
    # EF, the stored precision). Nodes stored coarser are left out of the grid.
    heat_grid_bits: int = 19
    # Buckets written to the export file (the DB keeps retention_days).
    heat_export_hours: float = 24.0
    # Areas without an explicit "adjacent" list: adjacent when their bounding
    # boxes are at most this far apart (metres).
    heat_adjacent_m: float = 250.0

    def suppress_until(self, now: float) -> float:
        """Until when a deletion request keeps a node's packets out: festival
        end + wipe_after_days, and at least retention_days from now."""
        t = now + self.retention_days * 86400
        if self.festival_end is not None:
            t = max(t, self.festival_end + self.wipe_after_days * 86400)
        return t
    # In-memory (packet, gateway) memory so a gateway re-sending a packet it
    # already relayed is not counted twice in the RF aggregates.
    rx_dedupe_cache: int = 200_000
    # Envelopes that arrive already decoded (gateway with MQTT encryption off)
    # are dropped by default: we can't tell them from injected plaintext.
    accept_plaintext: bool = False
