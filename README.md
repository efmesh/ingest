# efmesh-ingest (prototype, local only)

EF Mesh 2027 MQTT ingest + stage busy index. GPL-3.0-or-later (see LICENSE). Copyright (C) 2026 EF Mesh contributors.
Implements PLAN v4 sections 5, 6 (ingest layer) and 10. The library has no network
code (`Ingestor.ingest(topic, payload, now)`); `efmesh_ingest/mqtt_client.py` + `run.py`
connect it to the broker (efmesh-broker). efmesh-stack runs it next to the broker and Sonoran;
efmesh-deploy runs it on the server. Overview of all EF Mesh repos: `docs/HANDOVER.md` in efmesh-deploy.

- `efmesh_ingest/crypto.py`   AES-CTR + PSK expansion + channel hash (firmware v2.7.26 / master)
- `efmesh_ingest/ingest.py`   root check (msh/EF only), allowlist {MediumFast, forest-chat, Weather},
                              PKI drop, decrypt check, OK-to-MQTT check (Data.bitfield bit 0; absent =
                              not OK), dedupe on (from, id) with a keyed in-memory-secret digest, RF
                              aggregated per gateway per hour (no node ids), rate cap, re-coarsen
- `efmesh_ingest/position.py` firmware-identical truncate+centre, capped at 19 bits (the forest-chat precision)
- `efmesh_ingest/busy.py`     presence model; busy JSON (INTERNAL: read by the mesh bot and organiser dashboard, never served on the website, owner 12-22) = timestamp + Quiet/Normal/Busy/Packed per
                              stage only; Laplace noise drawn once per stage per 5 min, k>=5 on the
                              noisy count; `internal_counts()` for operators only
- `efmesh_ingest/heat.py`     ORGANISER heat export (internal, behind Access): per-area counts per 15-min bucket,
                              ~90 m grid, net flow between adjacent areas; k >= 5, no ids (see below)
- `efmesh_ingest/storage.py`  SQLite (secure_delete on) + `purge()`, `delete_node()` and `wipe_all()`,
                              each followed by WAL checkpoint(TRUNCATE) + VACUUM, retried until clean
- `efmesh_ingest/status_server.py` optional internal bot endpoint (loopback + token; see below)
- `efmesh_ingest/sanitize.py`  optional sanitized feed for Sonoran (`--sanitize-root EFS`; see below)
- `efmesh_ingest/purge.py`    `python -m efmesh_ingest.purge` CLI (one-off purge, deletion request, festival-end
                              wipe); the running ingest already purges hourly by itself
- `efmesh_ingest/schema.sql`  the schema, with what each table may and may not hold
- `config/stages.fake.geojson` FAKE stage polygons for tests

    python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
    .venv/bin/python -m pytest -q

## Running against the broker

    .venv/bin/python -m efmesh_ingest.run --host mqtt.example --port 8883 --cafile ca.crt \
        --user ingest --password-file /etc/efmesh/ingest.pw --db /var/lib/efmesh/efmesh.db \
        --stages stages.geojson --busy-json /var/lib/efmesh/internal/busy.json --interval 60

TLS (chain + hostname verified), QoS 1, clean session, subscribes to the 3 channel topics,
flushes to SQLite every `--flush-seconds` (2) or `--batch-size` envelopes, replaces the busy
JSON atomically every `--interval`, reconnects with backoff (1-60 s). The password is read only
from `--password-file`. `--stats-json` writes internal counters (no ids): never serve it.

End-to-end test (Docker broker, ~2,000 synthetic envelopes from 20 gateways, not in pytest):

    tests/e2e/run_e2e.sh          # BROKER_DIR defaults to ../efmesh-broker

Known limitation: the broker cannot bind a gateway to its own topic (phone-app MQTT proxies
use client ids like `MeshtasticAppleMqttProxy-!node-<uuid>`), so any efgw login can publish
under any gateway id. Ingest dedupe keeps spoofed copies out of the packet/node tables and the
per-gateway rate cap (in memory only) bounds them.

No public gateway id is stored (review 2026-12-22 H2): public gateways are often attendees' own
phones or nodes, so per-gateway rows would be an hourly activity history per person. All
public-root RF data goes into ONE `pub:*` row per hour in `rf_hourly`/`rf_hops` (still one count
per packet-gateway pair), and `nodes.last_gateway` is `pub:*` for them. Only trusted camp gateways
(msh/EFT, ours) keep their `!id`. Older DB files are migrated on open (public rows collapsed, then
scrubbed). The per-stage RF cross-check (`busy.rf_counts`) reads `nodes.last_trusted_heard` /
`last_trusted_gateway`, which only msh/EFT copies set (the first trusted copy of the node's newest
trusted-heard packet, duplicates included). A public copy arriving first, a replay or a forged
packet id on msh/EF can't move a node off its trusted gateway.

## Node pseudonyms: no raw node id at rest (review 2026-12-22 M8)

- `nodes` (last heard, last gateway, last trusted gateway, latest cell) is keyed by
  HMAC-SHA256(day_key, node id) truncated to 16 bytes (`efmesh_ingest/pseudo.py`). `day_key` is
  32 random bytes held only in the ingest process's memory (never logged or written).
- It rotates at **06:00 EF time** each morning (America/Detroit; EDT/EST handled), when the camps
  are quietest. The previous key is kept in memory for one presence window (35 min). A node heard
  in that window has its row moved to today's pseudonym, cell included, so busy counts neither
  drop nor double. Then the previous key is zeroed and every row still under it is deleted and
  scrubbed. Busy and k-anon behaviour are unchanged at the boundary
  (`tests/test_m8_pseudonyms.py`). One edge: a node silent through the whole 06:00-06:15 window
  loses its stored cell, so it counts again from its next position packet.
- `packets` (6 h, dedupe only) is keyed by a keyed BLAKE2b of (from, id) under the
  per-process, memory-only key that also keys `ct_digest`. Dedupe holds across the rotation, and
  no two rows of one node can be linked.
- A restart makes new keys, so rows from the previous process are unlinkable: they are deleted
  at start. Busy reads low for up to 35 min after a restart, and a late copy of a packet from
  before the restart can count once more.
- The bot's "check" (`Ingestor.node_status` and `GET /node/<num>/status`) computes the asking id's
  pseudonyms (today's, plus yesterday's in the grace window) at query time.
- Deletion by node id deletes today's pseudonym row and that node's packets the ingester still
  remembers, and adds the id to `suppressed`. Older pseudonyms can't be linked to the id and
  expire at the next rotation + 35 min. The purge CLI has no keys: it records the request, and
  the running ingest deletes within `--flush-seconds`.
- Site wording: "Deleted immediately; nothing older than a day is linkable to your node."
- Old DB files keyed by raw ids: `nodes` and `packets` are rebuilt empty on open and scrubbed.
- The cross-repo bot e2e (`efmesh-setup/test/botrun.e2e.test.js` with `tests/seed_status_e2e.py`)
  seeds the DB from a separate process. Since M8 those rows are unlinkable and dropped when
  `run.py` starts, so that test must seed through the running ingest (e.g. publish to the broker).

## Sanitized feed for Sonoran (`--sanitize-root EFS`, PREFLIGHT P6 option c, owner 12-22)

Sonoran (organiser dashboard, unmodified) reads only `msh/EFS`, which only the `ingest` login may write
and only the `sonoran` login may read (efmesh-stack `config/broker/acl.stack`). For each envelope
`Ingestor.ingest()` accepted (`new`, or `dup` = another gateway's copy), `sanitize.Sanitizer` checks
everything again and publishes at most one envelope, built from an allowlist of fields:

| Rule | What Sonoran gets |
|---|---|
| ports | POSITION and NODEINFO only. Text (plain/compressed), telemetry (battery, device, environment), neighbour info, traceroute, routing, waypoint, paxcounter, range test and unknown ports are dropped |
| no text, no ciphertext | the packet is re-encoded **decoded** (Sonoran reads `packet.decoded` when `encrypted` is empty); plaintext inputs are dropped; Sonoran is given no channel key |
| position | latitude, longitude, precision only; capped at 19 bits and always re-truncated (a packet claiming 19 bits with exact values is masked; 0 or 32 bits -> 19; coarser stays coarser); no fix -> dropped; altitude, time, speed, sats, PDOP dropped |
| NodeInfo | `id` = pseudonym, `long_name` = `short_name` = its last 4 hex digits, `role`. No real name, hardware model, public key, MAC or licence flag |
| node ids | `alias = HMAC-SHA256(day_key, node)[:4]` as a normal `!xxxxxxxx` (not 0-3, broadcast or the pub label; collisions re-drawn), same all day for every packet and gateway copy. Own random in-memory key, rotated 06:00 EF time like `pseudo.py` but **independent** of it, so Sonoran ids can't be joined to ingest rows. Unicast `to` is pseudonymised too. Packet ids re-mapped the same way (real ids count up per boot and would link days) |
| opt-out | Data.bitfield OK-to-MQTT bit required; a node seen with it off is dropped for the rest of the day, and so is anything addressed to it; open deletion requests (`suppressed`) dropped |
| gateways | every public gateway = `!00707562` (ASCII "pub"; Sonoran needs a hex id); trusted camp gateways keep their id. One copy per (packet, label). RSSI, SNR and hop counts kept; relay byte, next hop, `rx_time`, `want_ack`, priority, transport dropped |
| fail closed | `--sanitize-cleanup-stamp` is required: nothing is forwarded unless Sonoran's DB cleanup (efmesh-stack `scripts/sonoran_cleanup.py`) touched that file within `--sanitize-stamp-max-age` (2 h) |

    python -m efmesh_ingest.run ... --sanitize-root EFS --sanitize-cleanup-stamp /run/efmesh-stamps/sonoran-cleanup.ok

Counters go to `--stats-json` as `sanitize:forwarded` and `sanitize:drop:<reason>`. Tests:
`tests/test_sanitize.py` (one class per rule, plus the wiring and the CLI checks). Residual: positions
forged on the public root (published keys) still reach Sonoran's map, under a pseudonym, as they reach
ingest's public counts; a stationary node sits in the same 19-bit cell each day, so its daily pseudonyms
can be linked by place (that is what a map of fixed camps shows).

## Busy JSON: internal only

Busy levels are INTERNAL (owner 12-22): the mesh bot reads them through the status endpoint and
the organiser dashboard (behind Access) reads the file; they are never on the website.
`--busy-json` (old name `--publish-json`) defaults to `/var/lib/efmesh/internal/busy.json`
(directory created 0750), and the file is written 0640, never world-readable. A path under a
common web root (`/srv/www`, `/var/www`, `/usr/share/nginx`, `/usr/share/caddy`, `/srv/http`,
Homebrew/macOS web roots, or any directory named `public_html`, `htdocs`, `www`, `html`, `public`,
`site`, `static`, `dist`, ...; symlinks resolved) is refused at startup unless `--allow-web-root`.
The JSON still holds only `generated_at` + `{stage, level}` (k-floor and noise applied), so a
leak gives levels, never counts or ids.

## Organiser heat export (internal, behind Access only)

owner 12-22: no crowd map and no busy levels anywhere public; organisers may see who is at each stage,
small stages included (Honeycomb, Grand Artique, ...), from positions, even where no gateway sits. Counts
only, never text. `efmesh_ingest/heat.py`, on by default:

    --heat-json /var/lib/efmesh/internal/heat.json     # default; --no-heat turns it off

- **Snapshot.** At the end of every 15-min bucket the running ingest reads the `nodes` table once: the
  distinct pseudonyms a trusted gateway heard in that bucket, at their latest stored cell (busy.py's presence
  model and trusted-only evidence, same `assign_stage()`). It writes, per bucket: the count per area (every
  stage polygon in `--stages`; no gateway needed), the count per grid cell (the 19-bit cell, ~90 x 65 m at EF;
  nodes stored coarser go to one "coarse" total), and for each pair of **adjacent** areas the net number that
  moved a -> b minus b -> a since the previous bucket. Adjacency is the stage's `adjacent` property (names,
  made symmetric), or, if no stage has one, areas whose bounding boxes are within 250 m. A GeoJSON feature with
  `"kind": "outline"` is the festival outline the page draws; it is not a stage.
- **k-anonymity.** Anything with fewer than 5 distinct pseudonyms (area, cell, coarse total, flow pair counted
  as everyone who crossed either way) is dropped before it is written. The heat tables' `CHECK (n >= 5)` refuse
  a smaller count, and `k_min` below 5 is refused. The export shows `"<5"`; grid cells under 5 are left out
  entirely, so one node's cell never lights up. A bucket not taken (ingest down, or the partial bucket after a
  start) is `null`.
- **No trail.** The heat tables (`heat_buckets`, `heat_area`, `heat_cell`, `heat_flow`) have no pseudonym or id
  column. Flow needs one step of memory: pseudonym -> area for the previous bucket, in process memory only,
  never written or logged, replaced at every snapshot, cleared on wipe. Pseudonyms change daily and a restart
  starts empty.
- **Retention.** Rows carry the bucket start and go with the hourly 30-day purge and the festival-end wipe. The
  file holds the last `heat_export_hours` (24) and is rebuilt from the DB, so purged buckets leave it at the
  purge; after the wipe the file is deleted. Written 0640 like busy.json; web roots refused unless
  `--allow-web-root`. A failed snapshot or write logs `ALERT` and never stops ingest.
- **Format** (`"kind": "efmesh-heat"`, `"scope": "organiser-only"`; the public-build guards in efmesh-pages and
  efmesh-site fail on that marker): `buckets` (ISO times), `areas[{name, adjacent, rings, counts}]`,
  `flows[{a, b, net}]` (a < b by name; positive = a -> b), `grid{bits, cell_deg, frames[[lat, lon, n]...]}`,
  `coarse`, `outline`.
- **Residuals.** Counts are exact (no noise, unlike busy levels): a reader can subtract consecutive buckets
  (12 -> 13 = one node arrived) or subtract visible cells from an area total (the rest sits in "<5" cells).
  That gives counts, never which node. A deletion request does not rewrite past aggregates (a stored 12 stays
  12). A small stage narrower than a cell can also pick up nodes from the path beside it (the cell is assigned
  to the stage covering most of it).
- Tests: `tests/test_heat.py` (suppression, no-trail, flow, purge/wipe, path, file mode).

## Internal status endpoint for the mesh bot (off by default)

    .venv/bin/python -m efmesh_ingest.run ... --busy-json /var/lib/efmesh/internal/busy.json \
        --status-port 8787 --status-token-file /etc/efmesh/status.token

`efmesh_ingest/status_server.py` (stdlib `http.server`), started only with `--status-port`:

- binds a loopback IP literal only (`--status-host`, default 127.0.0.1); `0.0.0.0`, LAN IPs and
  hostnames are refused at startup; requests from non-loopback peers get 403;
- every request needs `Authorization: Bearer <token>` (file, >= 16 chars, constant-time compare),
  otherwise 401; one global token bucket (5/s, burst 20) -> 429, bad tokens spend it too;
- `GET /busy` = the busy JSON file byte for byte (503 if missing/broken);
  `GET /node/<decimal num>/status` = `{"heardAgoMin": n}` from `Storage.node_status()`, or `null`
  if never heard. The server whitelists that one field. Everything else: 404 (no query strings),
  non-GET 405. No request paths are logged. It reads through a second, read-only SQLite connection.

The bot (`efmesh-setup/bot/run.js`) is the only client. Never put this behind a proxy or on the website.
Tests: `tests/test_status_server.py`; cross-repo e2e: `efmesh-setup/test/botrun.e2e.test.js`
(seeds via `tests/seed_status_e2e.py`).

## Busy evidence: trusted gateways only

The channel keys are published, so anyone with a public `efgw` login can mint packets with a
valid key: invented node ids, new packet ids for real nodes, positions anywhere. The efmesh-sim
abuse run showed 60 invented nodes from ONE public gateway turning an empty stage Busy, and forged
positions for 50 real ids making an empty stage read Normal/Busy most of the evening.

So the busy level counts a node only on evidence a trusted camp gateway (msh/EFT) relayed:

- the node's coarse cell is stored only from a position packet a trusted gateway relayed (if the
  public copy arrived first, the cell is taken when the trusted copy arrives);
- the node is "present" only if a trusted gateway relayed one of its packets in the window
  (`nodes.last_trusted_heard`).

Public-root traffic still counts toward dedupe, text counts, the `pub:*` RF aggregate and the bot's
"heard N min ago" reply, but it can never move a busy level. A forger would need a radio in range
of a trusted gateway, i.e. be on site.

Trade-off: busy levels now depend on trusted coverage. A node heard only by phone proxies or other
public gateways, or whose position packets never reach a trusted gateway, is not counted, so a
stage without a trusted gateway nearby will read low (Quiet). Every stage needs at least one
trusted camp gateway in RF range of its crowd, and the thresholds should be calibrated on trusted
counts. Weighting or capping public-only evidence per gateway was rejected: on the public root
anyone can claim any gateway id, so a per-id cap is beaten by rotating ids, and "heard by two
distinct gateways" by claiming two. Nothing extra is tracked for this: the same two node tables,
still the latest cell only (no history), and public-only positions are no longer stored at all.

## Retention, deletion and the festival-end wipe

One schedule, no cron: the running ingest purges **hourly** in its own process (and once at
start), because it owns the SQLite connection and its in-memory buffers (review 2026-12-22 M5).
Each run deletes rows past the 30-day window, `packets` rows past 6 h (dedupe only) and expired
deletion requests, then checkpoints the WAL (TRUNCATE) and VACUUMs, retrying until no old page
images are left. A purge that still fails is logged as `ALERT ...` (log alerting pages) and
retried after 60 s. Start ingest with `--festival-end YYYY-MM-DD` (the festival's last day, UTC):
from festival end + 30 days on, the hourly job wipes EVERY table instead.

By hand (`efmesh_ingest/purge.py`):

    .venv/bin/python -m efmesh_ingest.purge --db /path/efmesh.db              # one purge now
    # deletion request for one node (privacy page); safe while ingest runs:
    .venv/bin/python -m efmesh_ingest.purge --db /path/efmesh.db --node '!a1b2c3d4' --festival-end 2027-06-28
    # festival end + 30 days: delete every row of every table (refused earlier without --force)
    .venv/bin/python -m efmesh_ingest.purge --db /path/efmesh.db --wipe --festival-end 2027-06-28

A deletion request removes the node everywhere it can appear (today's pseudonym row and its
remembered packets, see "Node pseudonyms"; RF rows where it is a camp gateway; other nodes'
references to it) and records the id in `suppressed`, so
its packets are dropped at ingest until festival end + 30 days (at least 30 days from the
request). A running ingester sees the request at its next flush (`--flush-seconds`), clears its
buffers and deletes again, so a node that keeps transmitting can't re-create its rows.
