# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""MQTT front end for Ingestor: TLS subscribe to the 3 public channel topics,
feed every message to Ingestor.ingest(), flush in batches, write the busy JSON
(INTERNAL: bot + organiser, never the website; mode 0640) atomically every
interval, run the retention purge hourly.

Threading: paho's network thread only puts (topic, payload, time) on a queue.
The main thread owns the Ingestor and its SQLite connection.
Reconnect: paho retries the first connect and every later drop itself, with
exponential backoff between reconnect_min_s and reconnect_max_s.
The password is read from a file and handed to paho; it is never logged.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import secrets
import ssl
import tempfile
import threading
import time
from dataclasses import dataclass

import paho.mqtt.client as mqtt

from . import alerts
from .busy import Publisher, Stage
from .ingest import Ingestor

log = logging.getLogger("efmesh_ingest.mqtt")

CHANNELS = ("MediumFast", "forest-chat", "Weather")


def topics(root: str = "EF", trusted_root: str | None = "EFT") -> list[str]:
    roots = [root] + ([trusted_root] if trusted_root else [])
    return [f"msh/{r}/2/e/{ch}/+" for r in roots for ch in CHANNELS]


def read_password(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        pw = f.read().strip("\r\n")
    if not pw:
        raise ValueError(f"password file is empty: {path}")
    return pw


def write_atomic(path: str, text: str, mode: int = 0o644) -> None:
    """Write to a temp file in the same directory, fsync, then rename over
    path, so a reader never sees a half-written file."""
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


@dataclass
class MqttSettings:
    host: str
    port: int
    cafile: str
    user: str
    password_file: str
    root: str = "EF"
    keepalive: int = 60
    reconnect_min_s: int = 1
    reconnect_max_s: int = 60


def forward_sanitized(sanitizer, client, result: str, topic: str, payload: bytes, now: float) -> None:
    """Sanitized feed for Sonoran (sanitize.py): only envelopes the Ingestor accepted ("new",
    or "dup" = another gateway's copy of an accepted packet) go to the Sanitizer, which checks
    everything again and returns at most one envelope for msh/<sanitize root>."""
    if sanitizer is None or result not in ("new", "dup"):
        return
    for t, p in sanitizer.sanitize(topic, payload, now):
        client.publish(t, p, qos=1)


class MqttIngest:
    def __init__(self, ingestor: Ingestor, settings: MqttSettings, publisher: Publisher,
                 stages: list[Stage], busy_json: str, interval_s: float = 60.0,
                 flush_s: float = 2.0, stats_json: str | None = None,
                 max_queue: int = 100_000, sanitizer=None, heat=None,
                 heat_json: str | None = None) -> None:
        self.sanitizer = sanitizer
        # Organiser heat export (heat.py): INTERNAL file, 0640, never the website.
        self.heat = heat
        self.heat_json = heat_json
        self.ing = ingestor
        self.s = settings
        self.publisher = publisher
        self.stages = stages
        self.busy_json = busy_json
        self.interval_s = interval_s
        self.flush_s = flush_s
        self._alert_hour: int | None = None
        self._kept = 0
        self.stats_json = stats_json
        self.q: queue.Queue = queue.Queue(maxsize=max_queue)
        self.stop_event = threading.Event()
        self.connected = threading.Event()
        self.client = self._make_client()

    # ------------------------------------------------------------ paho side
    def _make_client(self) -> mqtt.Client:
        # Random client id; clean session: nothing is queued for us while
        # we are away (a restart loses in-flight packets, by design).
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                        client_id="efmesh-ingest-" + secrets.token_hex(4),
                        clean_session=True, protocol=mqtt.MQTTv311)
        ctx = ssl.create_default_context(cafile=self.s.cafile)   # verifies chain + hostname
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        c.tls_set_context(ctx)
        c.username_pw_set(self.s.user, read_password(self.s.password_file))
        c.reconnect_delay_set(self.s.reconnect_min_s, self.s.reconnect_max_s)
        c.on_connect = self._on_connect
        c.on_disconnect = self._on_disconnect
        c.on_message = self._on_message
        c.on_subscribe = self._on_subscribe
        return c

    def _on_connect(self, client, userdata, flags, reason_code, properties) -> None:
        if reason_code.is_failure:
            log.warning("connect refused: %s", reason_code)
            return
        log.info("connected to %s:%d", self.s.host, self.s.port)
        client.subscribe([(t, 1) for t in topics(self.s.root, self.ing.cfg.trusted_root)])

    def _on_subscribe(self, client, userdata, mid, reason_codes, properties) -> None:
        bad = [str(rc) for rc in reason_codes if rc.is_failure]
        if bad:
            log.error("subscribe refused: %s", bad)
        else:
            log.info("subscribed to %d topics (QoS 1)", len(reason_codes))
            self.connected.set()

    def _on_disconnect(self, client, userdata, flags, reason_code, properties) -> None:
        self.connected.clear()
        if not self.stop_event.is_set():
            log.warning("disconnected (%s); paho will reconnect with backoff", reason_code)

    def _on_message(self, client, userdata, msg) -> None:
        try:
            self.q.put_nowait((msg.topic, msg.payload, time.time()))
        except queue.Full:
            self.ing.stats["drop:queue_full"] += 1   # Counter += is atomic enough for a stat

    # ------------------------------------------------------------ main side
    def _handle(self, topic: str, payload: bytes, t: float) -> None:
        result = self.ing.ingest(topic, payload, t)
        self._count(result, t)
        forward_sanitized(self.sanitizer, self.client, result, topic, payload, t)

    def write_busy(self, now: float | None = None) -> None:
        """Internal busy JSON, 0640: readable by the service group (bot,
        organiser dashboard), never world-readable, never on the website."""
        now = time.time() if now is None else now
        write_atomic(self.busy_json, self.publisher.busy_json(self.ing.db, self.stages, now), 0o640)

    def write_heat(self, now: float | None = None) -> None:
        """Organiser heat export (INTERNAL, 0640, behind Access only). A failure
        pages (ALERT) but never stops ingest or the busy JSON."""
        if self.heat is None or not self.heat_json:
            return
        now = time.time() if now is None else now
        try:
            write_atomic(self.heat_json, json.dumps(self.heat.export(self.ing.db, now), separators=(",", ":")),
                         0o640)
        except Exception as e:   # noqa: BLE001
            log.error("ALERT heat export write failed (%s: %s)", type(e).__name__, e)

    def heat_tick(self, now: float | None = None) -> None:
        if self.heat is None:
            return
        now = time.time() if now is None else now
        try:
            wrote = self.heat.tick(self.ing.db, now)
        except Exception as e:   # noqa: BLE001
            log.error("ALERT heat snapshot failed (%s: %s)", type(e).__name__, e)
            return
        if wrote:
            self.write_heat(now)

    def remove_heat(self) -> None:
        """Festival-end wipe: the export goes too."""
        if self.heat is not None:
            self.heat.forget()
        if self.heat_json:
            try:
                os.unlink(self.heat_json)
            except FileNotFoundError:
                pass

    def write_stats(self) -> None:
        # Internal only: counters, no node or gateway ids.
        if self.stats_json:
            st = dict(self.ing.stats)
            if self.sanitizer is not None:
                st.update(self.sanitizer.stats)
            write_atomic(self.stats_json, json.dumps(st, sort_keys=True), 0o600)

    def _count(self, result: str, t: float) -> None:
        """Per-hour count of UNIQUE kept packets ("new"); when the hour rolls
        over, check the finished hour. Duplicates are not counted: with every
        node a gateway, each packet arrives 25-30 times, and counting copies as
        kept would let junk hide behind them (efmesh-sim bug 3)."""
        hour = int(t // 3600)
        if self._alert_hour is not None and hour > self._alert_hour:
            self.ing.flush()
            for a in alerts.check(self.ing.db, self._alert_hour, self._kept, self.ing.cfg):
                log.error("ALERT %s", a)
            self._kept = 0
        if self._alert_hour is None or hour > self._alert_hour:
            self._alert_hour = hour
        if result == "new":
            self._kept += 1

    def _maintenance(self) -> float:
        """Retention purge (or the festival-end wipe) in THIS process, which
        owns the SQLite connection, so it never races a second writer and the
        in-memory buffers are flushed first. Returns seconds until the next
        run: purge_interval_s (hourly), or 60 s after a failure, which is
        logged as an ALERT so log alerting pages on it."""
        try:
            out = self.ing.maintenance(time.time())
        except Exception as e:   # noqa: BLE001 - keep ingesting; page and retry soon
            log.error("ALERT retention purge failed (%s: %s); retrying in 60 s", type(e).__name__, e)
            return 60.0
        log.info("retention %s", json.dumps(out, sort_keys=True))    # table names + row counts only
        if "wipe" in out:
            self.remove_heat()
        else:
            self.write_heat()          # purged buckets leave the export now, not at the next bucket
        return self.ing.cfg.purge_interval_s

    def run(self) -> None:
        self.client.connect_async(self.s.host, self.s.port, self.s.keepalive)
        self.client.loop_start()
        next_flush = time.monotonic() + self.flush_s
        next_pub = time.monotonic()        # publish once at start (all Quiet when empty)
        next_purge = time.monotonic()      # retention purge once at start, then hourly
        try:
            while not self.stop_event.is_set():
                timeout = max(0.0, min(next_flush, next_pub, next_purge) - time.monotonic())
                try:
                    topic, payload, t = self.q.get(timeout=min(timeout, 0.5))
                    self._handle(topic, payload, t)
                    # drain whatever else is waiting without blocking
                    for _ in range(10_000):
                        topic, payload, t = self.q.get_nowait()
                        self._handle(topic, payload, t)
                except queue.Empty:
                    pass
                mono = time.monotonic()
                if mono >= next_flush:
                    self.ing.advance(time.time())    # day-key rotation even without traffic
                    self.ing.flush()
                    self.write_stats()
                    self.heat_tick()
                    next_flush = mono + self.flush_s
                if mono >= next_pub:
                    self.ing.flush()
                    self.write_busy()
                    next_pub = mono + self.interval_s
                if mono >= next_purge:
                    next_purge = mono + self._maintenance()
        finally:
            self.client.disconnect()
            self.client.loop_stop()
            while True:   # ingest what already arrived
                try:
                    topic, payload, t = self.q.get_nowait()
                except queue.Empty:
                    break
                self.ing.ingest(topic, payload, t)
            self.ing.flush()
            self.write_stats()
            self.write_busy()
            log.info("stopped; stats %s", dict(self.ing.stats))

    def stop(self, *_a) -> None:
        self.stop_event.set()
