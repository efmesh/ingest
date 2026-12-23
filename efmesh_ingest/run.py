# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""python -m efmesh_ingest.run --host H --port 8883 --cafile ca.crt --user ingest
    --password-file /path/pw --db efmesh.db --stages stages.geojson
    [--busy-json /var/lib/efmesh/internal/busy.json] [--interval 60]
    [--status-port 8787 --status-token-file /etc/efmesh/status.token]

The password is only ever read from --password-file (never argv or env).
SIGTERM/SIGINT: stop, ingest what arrived, flush, write the JSON once more.
Retention: purges hourly in-process (and once at start); --festival-end turns on the
wipe at festival end + 30 days. See README "Retention, deletion and the festival-end wipe".

Busy levels are INTERNAL only (owner 12-22): read by the mesh bot (through the status
endpoint) and the organiser dashboard, never the website. --busy-json defaults to
DEFAULT_BUSY_JSON, written 0640; paths under a web root are refused unless
--allow-web-root (review 2026-12-22 M6).

--sanitize-root EFS turns on the sanitized feed for Sonoran (sanitize.py, PREFLIGHT P6 option c):
positions (<= 19 bits) and stripped NodeInfo only, daily pseudonyms, decoded, republished to
msh/EFS/2/e/<channel>/<gateway label> with this same login (the ACL lets only ingest write there and
only sonoran read it). It needs --sanitize-cleanup-stamp: nothing is forwarded unless Sonoran's DB
cleanup touched that file within --sanitize-stamp-max-age seconds (fail closed).

--heat-json (default DEFAULT_HEAT_JSON) is the ORGANISER heat export (heat.py): per-area counts per
15-min bucket, a ~90 m grid and net flow between adjacent areas, k >= 5, no ids. Internal only, like
the busy JSON: 0640, web roots refused unless --allow-web-root. --no-heat turns it off.

--status-port turns on the INTERNAL status endpoint for the mesh bot (status_server.py):
off by default, 127.0.0.1 only, token from --status-token-file, rate-limited."""
from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from pathlib import Path

from .busy import Publisher, load_outline, load_stages
from .heat import HeatTracker
from .config import Config
from .ingest import Ingestor
from .mqtt_client import MqttIngest, MqttSettings
from .purge import parse_festival_end
from .sanitize import Sanitizer
from .status_server import StatusServer, read_token, require_loopback
from .storage import Storage


# Private, outside any web root. The directory is created 0750 if missing.
DEFAULT_BUSY_JSON = "/var/lib/efmesh/internal/busy.json"
DEFAULT_HEAT_JSON = "/var/lib/efmesh/internal/heat.json"
# Common web roots (nginx, Apache, Caddy, lighttpd, Homebrew, macOS) and
# directory names static sites are served from. efmesh-pages deploys site/.
WEB_ROOT_PREFIXES = ("/srv/www", "/srv/http", "/var/www", "/usr/share/nginx", "/usr/share/caddy",
                     "/usr/local/www", "/usr/local/var/www", "/opt/homebrew/var/www",
                     "/Library/WebServer", "/var/lib/caddy", "/etc/nginx/html")
WEB_DIR_NAMES = frozenset({"public_html", "htdocs", "wwwroot", "www", "html", "public", "site",
                           "_site", "static", "dist", "webroot"})


def check_busy_path(path: str, allow_web_root: bool = False, flag: str = "--busy-json") -> None:
    """Raise ValueError if an internal file (busy JSON, heat export) would land
    under a web root (checked on the path as given and with symlinks resolved),
    unless allow_web_root."""
    if allow_web_root:
        return
    for p in {os.path.abspath(path), os.path.realpath(path)}:
        parts = p.split(os.sep)[:-1]
        if any(p == r or p.startswith(r + os.sep) for r in WEB_ROOT_PREFIXES) or \
                any(d.lower() in WEB_DIR_NAMES for d in parts):
            raise ValueError(f"{flag} {path} is under a web root ({p}); busy and heat data are internal "
                             "only. Use a private path such as " + os.path.dirname(DEFAULT_BUSY_JSON) + "/" +
                             ", or --allow-web-root if this directory is really not served")


def check_sanitize_args(a: argparse.Namespace) -> None:
    """--sanitize-root: a single topic level, not one of the input roots, and only with a
    cleanup stamp (fail closed: no proof of cleanup, no feed)."""
    if a.sanitize_root is None:
        return
    cfg = Config()
    r = a.sanitize_root
    if not r or not r.isalnum() or r in (cfg.mqtt_root, cfg.trusted_root):
        raise ValueError(f"--sanitize-root must be one alphanumeric topic level other than "
                         f"{cfg.mqtt_root}/{cfg.trusted_root} (got {r!r})")
    if not a.sanitize_cleanup_stamp:
        raise ValueError("--sanitize-root needs --sanitize-cleanup-stamp (fail closed)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m efmesh_ingest.run", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=8883)
    ap.add_argument("--cafile", required=True, help="CA (or self-signed server cert) to verify the broker")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password-file", required=True)
    ap.add_argument("--db", required=True)
    ap.add_argument("--stages", required=True, help="stage polygons (GeoJSON)")
    ap.add_argument("--busy-json", "--publish-json", dest="busy_json", default=DEFAULT_BUSY_JSON,
                    help="INTERNAL busy JSON (bot + organiser, never the website), replaced atomically, "
                         f"mode 0640 (default {DEFAULT_BUSY_JSON}); --publish-json is the old name")
    ap.add_argument("--allow-web-root", action="store_true",
                    help="allow --busy-json under a web root (refused by default)")
    ap.add_argument("--heat-json", default=DEFAULT_HEAT_JSON,
                    help="INTERNAL organiser heat export (per-area counts, grid, flow; k >= 5, no ids), "
                         f"mode 0640, rewritten every 15-min bucket (default {DEFAULT_HEAT_JSON})")
    ap.add_argument("--no-heat", action="store_true", help="turn the organiser heat export off")
    ap.add_argument("--interval", type=float, default=60.0, help="seconds between busy JSON writes")
    ap.add_argument("--flush-seconds", type=float, default=2.0, help="max seconds before a DB flush")
    ap.add_argument("--batch-size", type=int, default=5000)
    ap.add_argument("--stats-json", help="INTERNAL counters file (no ids); never serve it")
    ap.add_argument("--festival-end", type=parse_festival_end, default=None,
                    help="festival's last day YYYY-MM-DD (UTC): the hourly purge wipes every table "
                         "from festival end + 30 days on, and deletion requests last until then")
    ap.add_argument("--log-level", default="INFO")
    ap.add_argument("--status-port", type=int, default=None,
                    help="turn on the internal bot status endpoint on this port (0 = any free port); off by default")
    ap.add_argument("--status-host", default="127.0.0.1", help="loopback IP only; anything else is refused")
    ap.add_argument("--status-token-file", help="shared bot token (required with --status-port)")
    ap.add_argument("--sanitize-root", default=None,
                    help="republish the sanitized Sonoran feed under msh/<ROOT> (e.g. EFS); off by default")
    ap.add_argument("--sanitize-cleanup-stamp", default=None,
                    help="file Sonoran's DB cleanup touches on success; required with --sanitize-root")
    ap.add_argument("--sanitize-stamp-max-age", type=float, default=7200.0,
                    help="seconds a cleanup stamp stays valid (default 7200 = 2 h)")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    try:
        check_busy_path(a.busy_json, a.allow_web_root)
        if not a.no_heat:
            check_busy_path(a.heat_json, a.allow_web_root, "--heat-json")
    except ValueError as e:
        ap.error(str(e))
    try:
        check_sanitize_args(a)
    except ValueError as e:
        ap.error(str(e))
    status_token = None
    if a.status_port is not None:
        try:
            require_loopback(a.status_host)
            if not a.status_token_file:
                raise ValueError("--status-port needs --status-token-file")
            status_token = read_token(a.status_token_file)
        except (ValueError, OSError) as e:
            ap.error(str(e))

    logging.basicConfig(level=a.log_level.upper(), stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = Config(festival_end=a.festival_end)
    os.makedirs(os.path.dirname(os.path.abspath(a.busy_json)), mode=0o750, exist_ok=True)
    if not a.no_heat:
        os.makedirs(os.path.dirname(os.path.abspath(a.heat_json)), mode=0o750, exist_ok=True)
    stages_text = Path(a.stages).read_text()
    stages = load_stages(stages_text)
    heat = None if a.no_heat else HeatTracker(cfg, stages, load_outline(stages_text))
    db = Storage(a.db)
    ing = Ingestor(db, cfg, batch_size=a.batch_size)
    san = None
    if a.sanitize_root:
        san = Sanitizer(cfg, out_root=a.sanitize_root, suppressed=lambda: ing._suppressed,
                        cleanup_stamp=a.sanitize_cleanup_stamp, stamp_max_age_s=a.sanitize_stamp_max_age)
    svc = MqttIngest(ing,
                     MqttSettings(a.host, a.port, a.cafile, a.user, a.password_file, cfg.mqtt_root),
                     Publisher(cfg), stages, a.busy_json, interval_s=a.interval,
                     flush_s=a.flush_seconds, stats_json=a.stats_json, sanitizer=san,
                     heat=heat, heat_json=None if a.no_heat else a.heat_json)
    status = ro = None
    if status_token is not None:
        ro = Storage.open_readonly(a.db)
        status = StatusServer(a.status_host, a.status_port, status_token, a.busy_json,
                              lambda num, now: ing.node_status(num, now, db=ro)).start()
    signal.signal(signal.SIGTERM, svc.stop)
    signal.signal(signal.SIGINT, svc.stop)
    try:
        svc.run()
    finally:
        if status:
            status.stop()
            ro.close()
        db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
