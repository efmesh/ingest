# SPDX-License-Identifier: GPL-3.0-or-later
"""Internal bot status endpoint: loopback only, token, rate limit, two paths, heardAgoMin only."""
from __future__ import annotations

import http.client
import json

import pytest

from efmesh_ingest import run as run_mod
from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.status_server import StatusServer, read_token, require_loopback
from efmesh_ingest.storage import Storage

from . import synth

TOKEN = "t0ken-for-tests-only-0123456789"
T0 = 1_780_000_000.0


def get(port, path, token=TOKEN, method="GET"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request(method, path, headers={"Authorization": f"Bearer {token}"} if token is not None else {})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, (json.loads(body) if body else None)


@pytest.fixture
def srv(tmp_path):
    busy = tmp_path / "busy.json"
    busy.write_text(json.dumps({"generated_at": "2027-06-01T00:00:00+00:00",
                                "stages": [{"stage": "Stage A (fake)", "level": "Busy"}]}))
    calls = []

    def node_status(num, now):
        calls.append(num)
        # pretend storage leaked extra fields: the server must drop them
        return {"heardAgoMin": 4, "lat": 43.7, "gateways": 3, "name": "x"} if num == 0x11 else None

    s = StatusServer("127.0.0.1", 0, TOKEN, str(busy), node_status, rate_per_s=1000, burst=1000).start()
    yield s, busy, calls
    s.stop()


def test_busy_is_the_file_byte_for_byte(srv):
    s, busy, _ = srv
    code, body = get(s.port, "/busy")
    assert code == 200 and body == json.loads(busy.read_text())


def test_node_status_only_heard_ago(srv):
    s, _, calls = srv
    assert get(s.port, "/node/17/status") == (200, {"heardAgoMin": 4})
    assert get(s.port, "/node/18/status") == (200, None)
    assert calls == [17, 18]


@pytest.mark.parametrize("token", [None, "", "wrong-token-wrong-token-xx", TOKEN + "x", TOKEN[:-1]])
def test_missing_or_wrong_token(srv, token):
    s, _, calls = srv
    for p in ("/busy", "/node/17/status"):
        code, body = get(s.port, p, token=token)
        assert code == 401 and body == {}
    assert calls == []


@pytest.mark.parametrize("path", ["/", "/busy/", "/busy?x=1", "/node/17", "/node/17/status?all=1",
                                  "/node/abc/status", "/node/-1/status", "/node/99999999999/status",
                                  "/node/17/position", "/nodes", "/internal_counts", "/stats",
                                  "/../busy", "/node/17/status/extra"])
def test_unknown_paths(srv, path):
    s, _, calls = srv
    code, body = get(s.port, path)
    assert code == 404 and body == {}
    assert calls == []


def test_only_get(srv):
    s, _, _ = srv
    assert get(s.port, "/busy", method="POST")[0] == 405
    assert get(s.port, "/busy", method="DELETE")[0] == 405


def test_broken_or_missing_busy_file_is_503(srv):
    s, busy, _ = srv
    busy.write_text("{not json")
    assert get(s.port, "/busy") == (503, {})
    busy.unlink()
    assert get(s.port, "/busy") == (503, {})


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.5", "10.0.0.1", "localhost", "example.com", ""])
def test_refuses_non_loopback_bind(tmp_path, host):
    with pytest.raises(ValueError):
        StatusServer(host, 0, TOKEN, str(tmp_path / "b.json"), lambda n, t: None)
    with pytest.raises(ValueError):
        require_loopback(host)


def test_refuses_short_token(tmp_path):
    with pytest.raises(ValueError):
        StatusServer("127.0.0.1", 0, "short", str(tmp_path / "b.json"), lambda n, t: None)
    f = tmp_path / "tok"
    f.write_text("\n")
    with pytest.raises(ValueError):
        read_token(str(f))


def test_rate_limited(tmp_path):
    now = [T0]
    s = StatusServer("127.0.0.1", 0, TOKEN, str(tmp_path / "b.json"), lambda n, t: None,
                     rate_per_s=1, burst=3, clock=lambda: now[0]).start()
    try:
        codes = [get(s.port, "/node/1/status")[0] for _ in range(5)]
        assert codes == [200, 200, 200, 429, 429]
        # bad tokens spend the bucket too (no free guessing)
        assert get(s.port, "/busy", token="nope")[0] == 429
        now[0] += 2
        assert get(s.port, "/node/1/status")[0] == 200
    finally:
        s.stop()


def test_real_storage_node_status(tmp_path):
    """Seeded via synth + Storage; served through a read-only second connection."""
    dbp = str(tmp_path / "e.db")
    db = Storage(dbp)
    ing = Ingestor(db, Config())
    ing.ingest(*synth.trusted(synth.msg("MediumFast", 0x1234, 77, synth.data_telemetry())), now=T0)
    ing.flush()
    ro = Storage.open_readonly(dbp)
    # the asking id's daily pseudonym is computed at query time (M8)
    s = StatusServer("127.0.0.1", 0, TOKEN, str(tmp_path / "b.json"),
                     lambda num, now: ing.node_status(num, now, db=ro),
                     clock=lambda: T0 + 300).start()
    try:
        assert get(s.port, f"/node/{0x1234}/status") == (200, {"heardAgoMin": 5})
        assert get(s.port, "/node/4660999/status") == (200, None)
        with pytest.raises(Exception):
            ro.conn.execute("DELETE FROM nodes")
    finally:
        s.stop()
        ro.close()
        db.close()


def test_run_refuses_bad_status_args(tmp_path):
    base = ["--host", "127.0.0.1", "--cafile", "x", "--user", "u", "--password-file", "p",
            "--db", str(tmp_path / "d.db"), "--stages", "s", "--busy-json", str(tmp_path / "b.json")]
    for extra in (["--status-port", "0"],                                     # no token file
                  ["--status-port", "0", "--status-host", "0.0.0.0", "--status-token-file", "t"],
                  ["--status-port", "0", "--status-token-file", str(tmp_path / "missing")]):
        with pytest.raises(SystemExit) as e:
            run_mod.main(base + extra)
        assert e.value.code == 2
