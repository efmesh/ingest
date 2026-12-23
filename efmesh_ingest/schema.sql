-- SPDX-License-Identifier: GPL-3.0-or-later
-- efmesh-ingest SQLite schema (prototype). Copyright (C) 2026 EF Mesh contributors.
--
-- Privacy rules enforced by the code that writes these tables:
--   * no message text, no payload bytes, no node names are ever stored;
--   * no raw node id from traffic is stored (M8): nodes is keyed by a daily
--     pseudonym (pseudo.py: HMAC-SHA256 under a key that is random, memory
--     only, rotated 06:00 EF time; rows under a retired key are deleted 15 min
--     after rotation), packets by a keyed hash of (from, id) under a
--     per-process memory-only key. Only `suppressed` holds raw ids: those of
--     deletion requests. No per-fix position history and no per-node RF rows exist, so
--     the DB holds no movement trail;
--   * no public gateway id is stored anywhere: public gateways are often
--     attendees' own phones or nodes, so all public-root RF data is one
--     'pub:*' aggregate per hour and nodes.last_gateway is 'pub:*' for them.
--     Only trusted camp gateways (msh/EFT, ours) keep '!xxxxxxxx' (H2);
--   * delete_node(id) removes the node everywhere: packets, nodes, RF rows
--     where it is the gateway, and other nodes' references to it;
--   * positions are stored only after re-coarsening to <= 19 bits (the
--     forest-chat precision, ~90 x 65 m at EF; owner 2026-12-22);
--   * positions are stored only from packets a trusted (msh/EFT) gateway
--     relayed; public-only positions are never stored;
--   * packets from senders without "OK to MQTT" (Data.bitfield bit 0) are
--     never stored;
--   * every row carries a server-side time used by the 30-day purge;
--   * the organiser heat tables (heat_*) hold aggregate counts only, no
--     pseudonym or id column, and no count under 5 (CHECK): a bucket, area,
--     cell or flow pair with fewer than 5 distinct pseudonyms is not stored.
-- Times are server Unix seconds (REAL). Node ids and packet ids are uint32.
-- The connection sets PRAGMA secure_delete=ON; purge and delete_node then
-- checkpoint the WAL (TRUNCATE) and VACUUM so deleted rows leave no bytes.

-- One row per unique mesh packet, deduped on (from, id) across all gateways.
-- pk = BLAKE2b-128 of (from || id) keyed with the same in-memory secret as
-- ct_digest: no node id, and two rows of one node can't be linked. ct_digest = BLAKE2b-128 of the ciphertext keyed with a random
-- secret that lives only in the ingest process's memory: someone holding the
-- DB can't confirm a guessed message by hashing it. After a restart the key
-- is new, so stored rows can't be matched any more: Ingestor deletes them at
-- start (copies of a packet arrive within seconds, so dedupe loses nothing).
CREATE TABLE IF NOT EXISTS packets (
    pk          BLOB    PRIMARY KEY,   -- keyed hash of (from, id), 16 bytes
    first_seen  REAL    NOT NULL,
    channel     TEXT    NOT NULL,   -- one of the allowlisted channel names
    portnum     INTEGER NOT NULL,   -- meshtastic PortNum
    ct_digest   BLOB    NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS packets_seen ON packets(first_seen);

-- RF data, aggregated per gateway per hour with no node id: unique packets
-- heard (first copy per packet and gateway), RSSI and SNR summaries (0 = not
-- reported, excluded from *_n and the sums). Public gateways are summed into
-- the single 'pub:*' row per hour.
CREATE TABLE IF NOT EXISTS rf_hourly (
    gateway   TEXT    NOT NULL,     -- trusted '!xxxxxxxx', or 'pub:*' (all public gateways)
    hour      INTEGER NOT NULL,     -- floor(server time / 3600)
    n         INTEGER NOT NULL,
    rssi_n    INTEGER NOT NULL,
    rssi_sum  INTEGER NOT NULL,
    rssi_min  INTEGER,
    rssi_max  INTEGER,
    snr_n     INTEGER NOT NULL,
    snr_sum   REAL    NOT NULL,
    snr_min   REAL,
    snr_max   REAL,
    PRIMARY KEY (gateway, hour)
) WITHOUT ROWID;

-- Hop histogram per gateway per hour: hops = hop_start - hop_limit, or -1
-- when hop_start is 0 (older firmware, unknown).
CREATE TABLE IF NOT EXISTS rf_hops (
    gateway   TEXT    NOT NULL,
    hour      INTEGER NOT NULL,
    hops      INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY (gateway, hour, hops)
) WITHOUT ROWID;

-- Latest state per node for the presence model: last time any packet was
-- heard and the gateway that relayed the first copy of that packet (a trusted
-- id, or 'pub:*' for any public gateway: never a public id); last time a TRUSTED gateway relayed one of its packets and which
-- trusted gateway's copy of that packet came first (RF cross-check: public
-- copies, replays and forged packet ids on msh/EF never touch these two), and the last coarse cell (which may be hours old: 2.8 relays
-- drop unchanged positions for 6 h, PLAN F10). Only the latest cell is kept:
-- a new fix overwrites the old one.
CREATE TABLE IF NOT EXISTS nodes (
    pseud         BLOB    PRIMARY KEY, -- HMAC-SHA256(day_key, node id)[:16], never the id
    key_id        BLOB    NOT NULL,    -- random tag of the day key (to drop retired rows)
    last_heard    REAL    NOT NULL,
    last_gateway  TEXT,             -- trusted '!xxxxxxxx' or 'pub:*'
    last_trusted_heard   REAL,      -- NULL until a trusted gateway relays one
    last_trusted_gateway TEXT,      -- '!xxxxxxxx', trusted root only
    cell_lat_i    INTEGER,
    cell_lon_i    INTEGER,
    cell_bits     INTEGER CHECK (cell_bits BETWEEN 1 AND 19),
    cell_seen     REAL
);
CREATE INDEX IF NOT EXISTS nodes_heard ON nodes(last_heard);

-- Text messages: counts only, per channel per hour. Never the text.
CREATE TABLE IF NOT EXISTS text_counts (
    channel  TEXT    NOT NULL,
    hour     INTEGER NOT NULL,      -- floor(server time / 3600)
    n        INTEGER NOT NULL,
    PRIMARY KEY (channel, hour)
) WITHOUT ROWID;

-- Dropped envelopes: counts per reason per hour (no content kept).
CREATE TABLE IF NOT EXISTS drops (
    reason   TEXT    NOT NULL,
    hour     INTEGER NOT NULL,
    n        INTEGER NOT NULL,
    PRIMARY KEY (reason, hour)
) WITHOUT ROWID;

-- Deletion requests: node ids whose packets (and camp-gateway copies) are
-- dropped at ingest until `until` (festival end + 30 days, at least 30 days
-- from the request), so a node that keeps transmitting can't re-create what
-- was deleted. The id and the expiry only; the hourly purge removes expired
-- rows and the festival-end wipe removes all.
CREATE TABLE IF NOT EXISTS suppressed (
    node   INTEGER PRIMARY KEY,
    until  REAL    NOT NULL
);

-- Organiser heat export (heat.py). INTERNAL: organisers behind Access only,
-- never the website (owner 12-22). One snapshot per 15-min bucket, taken live at
-- the bucket's end from the nodes table (distinct pseudonyms a trusted gateway
-- heard in the bucket, at their latest cell). Aggregates only: no pseudonym, no
-- node id, no per-node row, so no trail. Counts under 5 are never written (the
-- CHECKs are the hard floor; Config.k_min cannot go below them). t0 = bucket
-- start, server Unix seconds, used by the 30-day purge.
CREATE TABLE IF NOT EXISTS heat_buckets (      -- one row per snapshot taken (absent = no data)
    t0      REAL    PRIMARY KEY,
    coarse  INTEGER CHECK (coarse IS NULL OR coarse >= 5)  -- present but stored coarser than the grid; NULL = <5
);
CREATE TABLE IF NOT EXISTS heat_area (         -- absent row in a taken bucket = <5
    t0      REAL    NOT NULL,
    area    TEXT    NOT NULL,
    n       INTEGER NOT NULL CHECK (n >= 5),
    PRIMARY KEY (t0, area)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS heat_cell (         -- grid cell centre at Config.heat_grid_bits
    t0      REAL    NOT NULL,
    lat_i   INTEGER NOT NULL,
    lon_i   INTEGER NOT NULL,
    n       INTEGER NOT NULL CHECK (n >= 5),
    PRIMARY KEY (t0, lat_i, lon_i)
) WITHOUT ROWID;
-- Net movement between two ADJACENT areas over one bucket: nodes whose area was
-- a in the previous bucket and b in this one, minus b -> a. Stored only when at
-- least 5 distinct pseudonyms crossed (either way); a < b by name.
CREATE TABLE IF NOT EXISTS heat_flow (
    t0      REAL    NOT NULL,
    a       TEXT    NOT NULL,
    b       TEXT    NOT NULL,
    net     INTEGER NOT NULL,
    PRIMARY KEY (t0, a, b),
    CHECK (a < b)
) WITHOUT ROWID;
