# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype
# Copyright (C) 2026 EF Mesh contributors
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version. This program is distributed WITHOUT ANY WARRANTY; see
# the LICENSE file for details.
"""SQLite storage. Schema and its privacy rules: schema.sql."""
from __future__ import annotations

import re
import sqlite3
import time
from pathlib import Path

SCHEMA = (Path(__file__).with_name("schema.sql")).read_text()
# Stored label for all public-root gateways together (ingest.PUBLIC_GW).
PUBLIC_GW = "pub:*"


class Storage:
    def __init__(self, path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(path, isolation_level=None)
        # Deleted rows are overwritten with zeros, not just unlinked.
        self.conn.execute("PRAGMA secure_delete=ON")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        """Add columns that older DB files lack (CREATE TABLE IF NOT EXISTS
        leaves an existing table as it was)."""
        self._migrate_raw_ids()
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(nodes)")}
        for col, typ in (("last_trusted_heard", "REAL"), ("last_trusted_gateway", "TEXT")):
            if col not in cols:
                self.conn.execute(f"ALTER TABLE nodes ADD COLUMN {col} {typ}")
        self._migrate_cell_bits_check()
        self._migrate_public_gateways()

    def _migrate_raw_ids(self) -> None:
        """Older DB files key nodes and packets by the raw node id (review
        2026-12-22 M8). Those rows can't be re-keyed (the day key of a new
        process is unrelated, and they would only be dropped at Ingestor start
        anyway), so the two tables are rebuilt empty and the file scrubbed."""
        c = self.conn
        dropped = False
        for table, col in (("nodes", "node"), ("packets", "from_node")):
            if col in {r[1] for r in c.execute(f"PRAGMA table_info({table})")}:
                c.execute(f"DROP TABLE {table}")
                dropped = True
        if dropped:
            c.executescript(SCHEMA)
            self.scrub()

    def _migrate_public_gateways(self) -> None:
        """Older DB files keep public gateway ids ('pub:!xxxxxxxx') in rf_hourly,
        rf_hops and nodes.last_gateway (review 2026-12-22 H2). Collapse every
        public row into one PUBLIC_GW row per hour (per hop count), set
        last_gateway to PUBLIC_GW, then scrub so the ids leave no bytes."""
        c = self.conn
        stale = c.execute(
            "SELECT EXISTS(SELECT 1 FROM rf_hourly WHERE gateway LIKE 'pub:!%') "
            "OR EXISTS(SELECT 1 FROM rf_hops WHERE gateway LIKE 'pub:!%') "
            "OR EXISTS(SELECT 1 FROM nodes WHERE last_gateway LIKE 'pub:!%')").fetchone()[0]
        if not stale:
            return
        c.execute("BEGIN IMMEDIATE")
        try:
            rf = c.execute(
                "SELECT hour, SUM(n), SUM(rssi_n), SUM(rssi_sum), MIN(rssi_min), MAX(rssi_max), "
                "SUM(snr_n), SUM(snr_sum), MIN(snr_min), MAX(snr_max) FROM rf_hourly "
                "WHERE gateway LIKE 'pub:%' GROUP BY hour").fetchall()
            hops = c.execute("SELECT hour, hops, SUM(n) FROM rf_hops WHERE gateway LIKE 'pub:%' "
                             "GROUP BY hour, hops").fetchall()
            c.execute("DELETE FROM rf_hourly WHERE gateway LIKE 'pub:%'")
            c.execute("DELETE FROM rf_hops WHERE gateway LIKE 'pub:%'")
            c.executemany("INSERT INTO rf_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                          [(PUBLIC_GW, *r) for r in rf])
            c.executemany("INSERT INTO rf_hops VALUES (?,?,?,?)", [(PUBLIC_GW, *r) for r in hops])
            c.execute("UPDATE nodes SET last_gateway=? WHERE last_gateway LIKE 'pub:%'", (PUBLIC_GW,))
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        self.scrub()

    def _migrate_cell_bits_check(self) -> None:
        """Older DB files have CHECK (cell_bits BETWEEN 1 AND 18) (or no check).
        SQLite can't alter a CHECK, so rebuild nodes with the current DDL from
        schema.sql (cap 19) and copy the rows. Existing cells (<= 18) are valid."""
        sql = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='nodes'").fetchone()[0]
        if "cell_bits BETWEEN 1 AND 19" in " ".join(sql.split()):
            return
        m = re.search(r"CREATE TABLE IF NOT EXISTS nodes \((.*?)\);", SCHEMA, re.S)
        cols = [r[1] for r in self.conn.execute("PRAGMA table_info(nodes)")]
        names = ", ".join(cols)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(f"CREATE TABLE nodes_mig ({m.group(1)})")
            self.conn.execute(f"INSERT INTO nodes_mig ({names}) SELECT {names} FROM nodes")
            self.conn.execute("DROP TABLE nodes")
            self.conn.execute("ALTER TABLE nodes_mig RENAME TO nodes")
            self.conn.execute("CREATE INDEX IF NOT EXISTS nodes_heard ON nodes(last_heard)")
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    @classmethod
    def open_readonly(cls, path: str) -> "Storage":
        """A second, read-only connection to an existing DB file (WAL lets it
        read while the ingest thread writes). For the status endpoint's thread:
        no schema, no migrations, writes fail."""
        self = cls.__new__(cls)
        uri = "file:" + Path(path).resolve().as_posix() + "?mode=ro"
        self.conn = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False)
        return self

    def close(self) -> None:
        self.conn.close()

    def packet_digest(self, pk: bytes) -> tuple[bytes, str] | None:
        row = self.conn.execute("SELECT ct_digest, channel FROM packets WHERE pk=?", (pk,)).fetchone()
        return (bytes(row[0]), row[1]) if row else None

    def rekey(self, pairs, key_id: bytes) -> int:
        """[(old pseudonym, new pseudonym)]: move a row to today's pseudonym
        (grace window after rotation), unless one already exists."""
        n = 0
        for old, new in pairs:
            n += self.conn.execute(
                "UPDATE nodes SET pseud=?, key_id=? WHERE pseud=? "
                "AND NOT EXISTS (SELECT 1 FROM nodes WHERE pseud=?)", (new, key_id, old, new)).rowcount
        return n

    def drop_keys_except(self, *key_ids: bytes) -> int:
        """Delete node rows under any other (retired or lost) day key."""
        q = ",".join("?" * len(key_ids))
        return self.conn.execute(f"DELETE FROM nodes WHERE key_id NOT IN ({q})", key_ids).rowcount

    def write_batch(self, packets, rf, hops, heard, cells, texts, drops, theard=None,
                    key_id: bytes = b"") -> None:
        """packets: rows for `packets` (pk, first_seen, channel, portnum,
        ct_digest); rf: {(gw, hour): RfAgg}; hops: {(gw, hour, hops): n};
        heard: {pseud: (time, gateway)}; cells: {pseud: (lat_i, lon_i, bits,
        time)}; texts/drops: {(key, hour): n}; theard: {pseud: (time, trusted
        gateway)}, first trusted copy of the node's newest packet a trusted
        gateway relayed. key_id tags new node rows with today's day key."""
        c = self.conn
        c.execute("BEGIN")
        try:
            c.executemany("INSERT OR IGNORE INTO packets VALUES (?,?,?,?,?)", packets)
            c.executemany(
                "INSERT INTO rf_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(gateway, hour) DO UPDATE SET n = n + excluded.n, "
                "rssi_n = rssi_n + excluded.rssi_n, rssi_sum = rssi_sum + excluded.rssi_sum, "
                "rssi_min = min(coalesce(rssi_min, excluded.rssi_min), coalesce(excluded.rssi_min, rssi_min)), "
                "rssi_max = max(coalesce(rssi_max, excluded.rssi_max), coalesce(excluded.rssi_max, rssi_max)), "
                "snr_n = snr_n + excluded.snr_n, snr_sum = snr_sum + excluded.snr_sum, "
                "snr_min = min(coalesce(snr_min, excluded.snr_min), coalesce(excluded.snr_min, snr_min)), "
                "snr_max = max(coalesce(snr_max, excluded.snr_max), coalesce(excluded.snr_max, snr_max))",
                [(gw, h, *a.row()) for (gw, h), a in rf.items()])
            c.executemany(
                "INSERT INTO rf_hops VALUES (?,?,?,?) "
                "ON CONFLICT(gateway, hour, hops) DO UPDATE SET n = n + excluded.n",
                [(gw, h, k, n) for (gw, h, k), n in hops.items()])
            c.executemany(
                "INSERT INTO nodes(pseud, key_id, last_heard, last_gateway) VALUES (?,?,?,?) "
                "ON CONFLICT(pseud) DO UPDATE SET "
                "last_gateway = CASE WHEN excluded.last_heard >= last_heard "
                "THEN excluded.last_gateway ELSE last_gateway END, "
                "last_heard = max(last_heard, excluded.last_heard)",
                [(n, key_id, t, gw) for n, (t, gw) in heard.items()])
            # Only nodes that already have a row: a trusted copy that is a
            # duplicate never creates one (e.g. after delete_node).
            c.executemany(
                "UPDATE nodes SET last_trusted_heard=?, last_trusted_gateway=? "
                "WHERE pseud=? AND (last_trusted_heard IS NULL OR last_trusted_heard <= ?)",
                [(t, gw, n, t) for n, (t, gw) in (theard or {}).items()])
            c.executemany(
                "UPDATE nodes SET cell_lat_i=?, cell_lon_i=?, cell_bits=?, cell_seen=? "
                "WHERE pseud=? AND (cell_seen IS NULL OR cell_seen <= ?)",
                [(la, lo, b, t, n, t) for n, (la, lo, b, t) in cells.items()])
            c.executemany(
                "INSERT INTO text_counts VALUES (?,?,?) "
                "ON CONFLICT(channel, hour) DO UPDATE SET n = n + excluded.n",
                [(ch, h, n) for (ch, h), n in texts.items()])
            c.executemany(
                "INSERT INTO drops VALUES (?,?,?) "
                "ON CONFLICT(reason, hour) DO UPDATE SET n = n + excluded.n",
                [(r, h, n) for (r, h), n in drops.items()])
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise

    def scrub(self, retries: int = 40, delay: float = 0.25, busy_ms: int = 1000) -> None:
        """Make deleted rows unrecoverable from the files on disk: secure_delete
        has zeroed freed pages in the DB; the WAL still holds old page images,
        so checkpoint and truncate it, VACUUM to rebuild the file without free
        pages, then truncate the WAL the VACUUM itself wrote.

        Another connection (the status endpoint's reader, a purge CLI) can make
        a checkpoint report busy WITHOUT raising, or make VACUUM fail with
        "database is locked"; either way the old pages would stay in the WAL.
        So every step is checked and the whole scrub retried; after `retries`
        failed attempts it raises sqlite3.OperationalError (the caller pages
        and tries again later; the DELETE itself has already committed).
        busy_ms caps how long each step waits on a lock (SQLite busy timeout)."""
        c = self.conn
        prev_ms = c.execute("PRAGMA busy_timeout").fetchone()[0]
        c.execute(f"PRAGMA busy_timeout={int(busy_ms)}")
        try:
            self._scrub_attempts(retries, delay)
        finally:
            c.execute(f"PRAGMA busy_timeout={int(prev_ms)}")

    def _scrub_attempts(self, retries: int, delay: float) -> None:
        c = self.conn
        last = ""
        for attempt in range(retries):
            try:
                busy = c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
                if not busy:
                    c.execute("VACUUM")
                    busy = c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
                if not busy:
                    return
                last = "checkpoint busy"
            except sqlite3.OperationalError as e:
                if "locked" not in str(e) and "busy" not in str(e):
                    raise
                last = str(e)
            if attempt + 1 < retries:
                time.sleep(delay)
        raise sqlite3.OperationalError(f"scrub incomplete after {retries} attempts: {last}")

    def suppressed_nodes(self) -> set[int]:
        """Node ids with an open deletion request (dropped at ingest)."""
        return {n for (n,) in self.conn.execute("SELECT node FROM suppressed")}

    def wipe_all(self) -> dict[str, int]:
        """Festival end + 30 days: delete every row of every table (deletion
        requests included), then scrub(). Returns rows deleted per table."""
        c = self.conn
        tables = [t for (t,) in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        c.execute("BEGIN")
        try:
            out = {t: c.execute(f'DELETE FROM "{t}"').rowcount for t in tables}
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        self.scrub()
        return out

    def purge(self, now: float, retention_days: int = 30, packets_keep_s: float = 6 * 3600) -> dict[str, int]:
        """Delete raw rows older than retention_days and expired deletion
        requests, then scrub(). Returns rows deleted per table. The running
        ingest calls this hourly (Ingestor.maintenance), which the packets
        table's 6 h window (packets_keep_s) needs. 'Deleted 30 days after EF'
        is wipe_all(), done by the same hourly job once Config.festival_end +
        30 days has passed, or by `python -m efmesh_ingest.purge --wipe`."""
        cutoff = now - retention_days * 86400
        hour_cut = int(cutoff // 3600)
        out = {}
        c = self.conn
        c.execute("BEGIN")
        try:
            # packets exists only for cross-gateway dedupe, which needs hours, not weeks. Kept for
            # 30 days it would be a per-node activity timeline, so it gets its own short window.
            out["packets"] = c.execute("DELETE FROM packets WHERE first_seen < ?",
                                       (max(cutoff, now - packets_keep_s),)).rowcount
            out["nodes"] = c.execute("DELETE FROM nodes WHERE last_heard < ?", (cutoff,)).rowcount
            for table in ("rf_hourly", "rf_hops", "text_counts", "drops"):
                out[table] = c.execute(f"DELETE FROM {table} WHERE hour < ?", (hour_cut,)).rowcount
            out["suppressed"] = c.execute("DELETE FROM suppressed WHERE until <= ?", (now,)).rowcount
            # Organiser heat aggregates (heat.py): same 30-day window, by bucket start.
            for table in ("heat_buckets", "heat_area", "heat_cell", "heat_flow"):
                out[table] = c.execute(f"DELETE FROM {table} WHERE t0 < ?", (cutoff,)).rowcount
            # A node heard recently keeps its row, but not a cell older than cutoff.
            out["node_cells"] = c.execute(
                "UPDATE nodes SET cell_lat_i=NULL, cell_lon_i=NULL, cell_bits=NULL, cell_seen=NULL "
                "WHERE cell_seen < ?", (cutoff,)).rowcount
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        self.scrub()
        return out

    def write_heat(self, t0: float, coarse: int | None, areas: dict[str, int],
                   cells: dict[tuple[int, int], int], flows: dict[tuple[str, str], int]) -> None:
        """One organiser heat snapshot (heat.py), already k-floored by the caller;
        the schema's CHECKs refuse any count under 5 anyway. Replaces a bucket
        written before (same t0)."""
        c = self.conn
        c.execute("BEGIN")
        try:
            for table in ("heat_buckets", "heat_area", "heat_cell", "heat_flow"):
                c.execute(f"DELETE FROM {table} WHERE t0=?", (t0,))
            c.execute("INSERT INTO heat_buckets VALUES (?,?)", (t0, coarse))
            c.executemany("INSERT INTO heat_area VALUES (?,?,?)", [(t0, a, n) for a, n in areas.items()])
            c.executemany("INSERT INTO heat_cell VALUES (?,?,?,?)",
                          [(t0, la, lo, n) for (la, lo), n in cells.items()])
            c.executemany("INSERT INTO heat_flow VALUES (?,?,?,?)",
                          [(t0, a, b, net) for (a, b), net in flows.items()])
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise

    def node_status(self, pseuds: list[bytes], now: float) -> dict | None:
        """For the bot's "check" reply, sent ONLY to the node asking about itself:
        minutes since any of our gateways last heard it. Nothing else is exposed.
        pseuds: the asking node's pseudonyms (Ingestor.node_status computes
        them from its id at query time)."""
        if not pseuds:
            return None
        q = ",".join("?" * len(pseuds))
        row = self.conn.execute(f"SELECT MAX(last_heard) FROM nodes WHERE pseud IN ({q})", pseuds).fetchone()
        if row is None or row[0] is None:
            return None
        return {"heardAgoMin": max(0, int((now - row[0]) // 60))}

    def delete_node(self, node_id: int, suppress_until: float | None = None,
                    pseuds: tuple | list = (), packet_keys: tuple | list = ()) -> dict[str, int]:
        """Deletion request (privacy page): remove the node everywhere it can
        appear, then scrub(): its packets and nodes rows; RF rows where it is
        the gateway ('!xxxxxxxx' as a camp gateway; 'pub:!xxxxxxxx' only in
        DBs from before the H2 fix); and other nodes' last_gateway /
        last_trusted_gateway references to it (set to NULL).
        Node and packet rows carry no id (M8): only the caller holding the
        keys (Ingestor.delete_node) can name them, via pseuds (today's and,
        in the grace window, yesterday's pseudonym) and packet_keys. Older
        pseudonyms are unlinkable and expire with their day key.
        With suppress_until, the id is also added to `suppressed`, so ingest
        drops the node's packets until then: a running ingester picks that up
        at its next flush (within seconds), clears its buffers and deletes
        again, so this is safe to call from a separate process."""
        gid = f"!{node_id:08x}"
        gws = (gid, "pub:" + gid)
        c = self.conn
        c.execute("BEGIN")
        try:
            out = {
                "packets": sum(c.execute("DELETE FROM packets WHERE pk=?", (k,)).rowcount for k in packet_keys),
                "nodes": sum(c.execute("DELETE FROM nodes WHERE pseud=?", (p,)).rowcount for p in pseuds),
                "rf_hourly": c.execute("DELETE FROM rf_hourly WHERE gateway IN (?,?)", gws).rowcount,
                "rf_hops": c.execute("DELETE FROM rf_hops WHERE gateway IN (?,?)", gws).rowcount,
                "node_refs": c.execute(
                    "SELECT COUNT(*) FROM nodes WHERE last_gateway IN (?,?) OR last_trusted_gateway IN (?,?)",
                    gws + gws).fetchone()[0],
            }
            c.execute("UPDATE nodes SET last_gateway=NULL WHERE last_gateway IN (?,?)", gws)
            c.execute("UPDATE nodes SET last_trusted_gateway=NULL WHERE last_trusted_gateway IN (?,?)", gws)
            if suppress_until is not None:
                c.execute("INSERT INTO suppressed VALUES (?,?) "
                          "ON CONFLICT(node) DO UPDATE SET until = max(until, excluded.until)",
                          (node_id, suppress_until))
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        self.scrub()
        return out
