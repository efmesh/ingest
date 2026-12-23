# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""INTERNAL status endpoint for the EF mesh bot (off by default; run.py --status-port).

Loopback only. It serves exactly two things:

  GET /busy                -> the busy JSON file, byte for byte (internal: bot + organiser,
                              never the website, owner 12-22)
  GET /node/<num>/status   -> {"heardAgoMin": n} from Storage.node_status(), or null when
                              our gateways never heard that node. Nothing else about any node.

Every request needs "Authorization: Bearer <token>" (token read from a file, compared in
constant time) and passes one global token bucket. Anything else gets an error with an
empty JSON body. Uses stdlib http.server only.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable

from .ratelimit import TokenBuckets

log = logging.getLogger("efmesh_ingest.status")

NODE_RE = re.compile(r"^/node/([0-9]{1,10})/status$")
MIN_TOKEN_LEN = 16


def read_token(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        tok = f.read().strip()
    if len(tok) < MIN_TOKEN_LEN:
        raise ValueError(f"status token in {path} is missing or shorter than {MIN_TOKEN_LEN} chars")
    return tok


def require_loopback(host: str) -> str:
    """Only a literal loopback address is accepted (no hostnames, no 0.0.0.0)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"status endpoint must bind a loopback IP literal, not {host!r}") from None
    if not ip.is_loopback:
        raise ValueError(f"status endpoint refuses non-loopback bind {host!r}")
    return host


class StatusServer:
    """busy_path: the busy JSON file run.py writes. node_status(num, now) -> dict | None."""

    def __init__(self, host: str, port: int, token: str, busy_path: str,
                 node_status: Callable[[int, float], dict | None],
                 rate_per_s: float = 5.0, burst: float = 20.0,
                 clock: Callable[[], float] = time.time) -> None:
        require_loopback(host)
        if len(token) < MIN_TOKEN_LEN:
            raise ValueError("status token too short")
        self.token = token.encode()
        self.busy_path = busy_path
        self.node_status = node_status
        self.clock = clock
        self.bucket = TokenBuckets(rate_per_s, burst)
        self._lock = threading.Lock()     # node_status may share one SQLite connection
        family = 10 if ":" in host else 2  # AF_INET6 / AF_INET
        outer = self

        class _Server(HTTPServer):
            address_family = family

        class Handler(BaseHTTPRequestHandler):
            server_version = "efmesh-status"
            sys_version = ""
            timeout = 5

            def log_message(self, fmt, *args):   # no paths (node numbers) in logs
                pass

            def _send(self, code: int, body: object) -> None:
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _raw(self, data: bytes) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                outer._handle(self)

            def _deny(self):
                self._send(405, {})

            do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _deny  # noqa: N815

        self.httpd = _Server((host, port), Handler)
        self.port = self.httpd.server_address[1]
        self._thread: threading.Thread | None = None

    def _authorized(self, h) -> bool:
        got = h.headers.get("Authorization", "")
        if not got.startswith("Bearer "):
            return False
        return hmac.compare_digest(got[7:].strip().encode(), self.token)

    def _handle(self, h) -> None:
        try:
            if not ipaddress.ip_address(h.client_address[0]).is_loopback:
                return h._send(403, {})
            if not self.bucket.allow("all", self.clock()):
                return h._send(429, {})
            if not self._authorized(h):
                return h._send(401, {})
            path = h.path
            if "?" in path or "#" in path:
                return h._send(404, {})
            if path == "/busy":
                try:
                    with open(self.busy_path, "rb") as f:
                        data = f.read()
                    json.loads(data)                 # never serve a broken file
                except (OSError, ValueError):
                    return h._send(503, {})
                return h._raw(data)
            m = NODE_RE.match(path)
            if m:
                num = int(m.group(1))
                if num > 0xFFFFFFFF:
                    return h._send(404, {})
                with self._lock:
                    st = self.node_status(num, self.clock())
                # whitelist: heardAgoMin only, whatever node_status returns
                return h._send(200, None if st is None else {"heardAgoMin": int(st["heardAgoMin"])})
            return h._send(404, {})
        except Exception:  # noqa: BLE001
            log.exception("status request failed")
            try:
                h._send(500, {})
            except Exception:  # noqa: BLE001
                pass

    def start(self) -> "StatusServer":
        self._thread = threading.Thread(target=self.httpd.serve_forever, name="efmesh-status", daemon=True)
        self._thread.start()
        log.info("status endpoint listening on %s:%d (internal, token required)",
                 self.httpd.server_address[0], self.port)
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
