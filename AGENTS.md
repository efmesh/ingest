# AGENTS.md: efmesh-ingest (what the EF Mesh server keeps, and what it never keeps)

For people and AI agents. Contributing rules for every EF Mesh repo: `CONTRIBUTING.md` in the `efmesh/.github`
repo. Overview of all repos: `docs/HANDOVER.md` in efmesh-deploy.

## What this repo is

The Python MQTT ingest: channel allowlist, decryption check, position coarsening, daily pseudonyms, dedupe,
rate caps, the stage busy index, the organiser heat export, retention, deletion requests and the
festival-end wipe, plus the sanitized feed for Sonoran. The library has no network code
(`Ingestor.ingest(topic, payload, now)`); `mqtt_client.py` + `run.py` connect it to the broker.

## How it fits

`efmesh-broker` delivers gateway traffic; this repo decides what is stored (SQLite) and republishes a
sanitized feed on `msh/EFS` for Sonoran. `efmesh-stack` runs it next to the broker and Sonoran, `efmesh-deploy`
on the server, `efmesh-sim` calls it in-process. Its virtualenv (`.venv`) is shared by stack, sim and pages.
Stage outlines come from efmesh-app `map/stages.geojson` (`--stages`); `config/stages.fake.geojson` is a test
layout.

## Commands

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q          # verified 2026-12-30: 219 passed
.venv/bin/python -m efmesh_ingest.purge --db <db>                  # one purge now
.venv/bin/python -m efmesh_ingest.purge --db <db> --wipe --festival-end <YYYY-MM-DD>
```

The broker end-to-end test (Docker broker, synthetic gateways, `tests/e2e`) is not part of pytest: README,
"End-to-end test". Production flags (`--festival-end`, `--sanitize-root EFS`, `--busy-json`): README and
efmesh-stack `compose.yml`.

## Rules that must not break

- Only `msh/EF` (and the trusted camp root `msh/EFT`) and only the three public channels, matched by key
  (`config.py`); PKI and everything else is dropped. Squad traffic never arrives and is never decoded.
- **No message text, payload bytes or node names are stored**; text is counted per channel per hour
  (`schema.sql` `text_counts`).
- Positions are re-coarsened to at most 19 bits (`position.py`; `schema.sql` `cell_bits BETWEEN 1 AND 19`).
- No real node ids at rest: daily pseudonyms from in-memory keys that are never written to disk (`pseudo.py`).
- k >= 5: no count under 5 is stored or shown (`config.py` `k_min`, `busy.py` on the noisy count, `heat.py`,
  `schema.sql` `CHECK (n >= 5)`). `k_min` can never go below the schema floor.
- Busy and heat outputs are internal only, never served on the public web.
- 30-day retention, hourly purge, and the festival-end wipe with `secure_delete`, WAL checkpoint and VACUUM
  (`storage.py`). `--festival-end` turns the wipe on (festival end + 30 days); production always sets it
  (efmesh-stack `compose.yml` refuses to start without it, efmesh-deploy `efmesh-guard` checks the date).
- Every privacy change comes with a test, and the matching line in efmesh-deploy `docs/PREFLIGHT.md`.

## Where to start reading

1. `README.md` (module list, pseudonyms, retention and wipe, status endpoint, sanitized feed).
2. `efmesh_ingest/schema.sql` (what can be stored at all), `config.py`, `ingest.py`.
3. `position.py`, `pseudo.py`, `busy.py`, `heat.py`, `sanitize.py`, `storage.py`, `purge.py`.
4. `tests/` (one file per review finding, for example `test_m5_retention.py`, `test_m8_pseudonyms.py`).
