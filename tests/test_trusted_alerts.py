"""Trusted per-camp root and hourly abuse alerts."""
from efmesh_ingest import alerts
from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.mqtt_client import topics
from efmesh_ingest.storage import Storage

from . import synth

T0 = 1_780_000_000.0


def _trusted(topic: str) -> str:
    return topic.replace("msh/EF/", "msh/EFT/", 1)


def test_gateway_labels_by_root():
    db = Storage(); ing = Ingestor(db, Config())
    t, b = synth.msg("MediumFast", 0x10, 1, synth.data_telemetry(), gateway="!ca000001")
    assert not ing.ingest(_trusted(t), b, T0).startswith("drop")
    t, b = synth.msg("MediumFast", 0x11, 2, synth.data_telemetry(), gateway="!ca000001")
    assert not ing.ingest(t, b, T0).startswith("drop")       # same id claimed on the public root
    t, b = synth.msg("MediumFast", 0x12, 3, synth.data_telemetry())
    assert ing.ingest(t.replace("msh/EF/", "msh/US/", 1), b, T0) == "drop:wrong_root"
    ing.flush()
    gws = {g for (g,) in db.conn.execute("SELECT DISTINCT gateway FROM rf_hourly")}
    assert gws == {"!ca000001", "pub:*"}     # a public claim never merges into the trusted one
    last = {n: synth.node_row(ing, n, "last_gateway")[0] for n in (0x10, 0x11)}
    assert last[0x10] == "!ca000001" and last[0x11] == "pub:*"   # no public gateway id stored (H2)
    db.close()


def test_subscribes_both_roots():
    ts = topics("EF", "EFT")
    assert "msh/EFT/2/e/MediumFast/+" in ts and "msh/EF/2/e/Weather/+" in ts and len(ts) == 6


def test_alerts_drop_ratio_and_rate_limit():
    cfg = Config(); db = Storage(); h = int(T0 // 3600)
    db.conn.execute("INSERT INTO drops VALUES ('rate_limited', ?, 2500)", (h,))
    db.conn.execute("INSERT INTO drops VALUES ('decrypt_failed', ?, 100)", (h,))
    out = alerts.check(db, h, kept=400, cfg=cfg)
    assert len(out) == 2 and "drop ratio 2600/3000" in out[0] and "rate_limited=2500" in out[1]
    assert alerts.check(db, h + 1, kept=10_000, cfg=cfg) == []          # quiet hour
    db.conn.execute("INSERT INTO drops VALUES ('pki', ?, 50)", (h + 2,))
    assert alerts.check(db, h + 2, kept=10, cfg=cfg) == []              # tiny volume: no page
    db.close()
