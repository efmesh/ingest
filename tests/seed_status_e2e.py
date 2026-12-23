# SPDX-License-Identifier: GPL-3.0-or-later
"""Seed a DB for the bot <-> status endpoint end-to-end test (efmesh-setup test/botrun.e2e.test.js).

    .venv/bin/python -m tests.seed_status_e2e <db path>

Synthetic only (tests/synth.py through the real Ingestor into Storage), timestamped now:
40 nodes placed inside "Stage A (fake)" (trusted gateway), nobody at B or C, and node
0x00001234 heard 0 minutes ago. Prints {"heardNode": ..., "unknownNode": ...} as JSON.
"""
from __future__ import annotations

import json
import sys
import time

from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.storage import Storage

from . import synth

A = (43.703, -86.367)   # inside Stage A (fake)


def main(path: str) -> None:
    now = time.time()
    db = Storage(path)
    ing = Ingestor(db, Config())
    for n in range(1, 41):
        node = 0x7000_0000 + n
        ing.ingest(*synth.trusted(synth.msg("forest-chat", node, 1000 + n, synth.data_position(*A),
                                            gateway="!a0000001")), now=now)
    ing.ingest(*synth.trusted(synth.msg("MediumFast", 0x1234, 77, synth.data_telemetry())), now=now)
    ing.flush()
    db.close()
    print(json.dumps({"heardNode": 0x1234, "unknownNode": 0x4321}))


if __name__ == "__main__":
    main(sys.argv[1])
