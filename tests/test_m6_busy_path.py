# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Review 2026-12-22 M6: busy levels are INTERNAL only (owner 12-22). The busy
JSON defaults to a private path outside any web root, paths under common web
roots are refused unless forced, and the file is not world-readable."""
import os
import stat

import pytest

from efmesh_ingest import mqtt_client
from efmesh_ingest import run as run_mod
from efmesh_ingest.busy import Publisher
from efmesh_ingest.config import Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.storage import Storage

BASE = ["--host", "127.0.0.1", "--cafile", "x", "--user", "u", "--password-file", "p",
        "--db", "d.db", "--stages", "s"]


def test_default_busy_path_is_private():
    a = run_mod.build_parser().parse_args(BASE)
    assert a.busy_json == run_mod.DEFAULT_BUSY_JSON == "/var/lib/efmesh/internal/busy.json"
    run_mod.check_busy_path(a.busy_json)                     # not refused


def test_old_flag_still_works_as_alias():
    a = run_mod.build_parser().parse_args(BASE + ["--publish-json", "/var/lib/efmesh/b.json"])
    assert a.busy_json == "/var/lib/efmesh/b.json"


@pytest.mark.parametrize("path", [
    "/srv/www/busy.json", "/var/www/html/busy.json", "/usr/share/nginx/html/data/busy.json",
    "/usr/share/caddy/busy.json", "/srv/http/busy.json", "/opt/homebrew/var/www/busy.json",
    "/home/ef/public_html/busy.json", "/opt/app/htdocs/busy.json",
    "/home/ef/efmesh-pages/site/data/busy.json", "/opt/x/public/busy.json",
])
def test_web_root_paths_are_refused(path):
    with pytest.raises(ValueError, match="web root"):
        run_mod.check_busy_path(path)
    run_mod.check_busy_path(path, allow_web_root=True)        # explicit override


def test_symlink_into_a_web_root_is_refused(tmp_path):
    web = tmp_path / "public_html"
    web.mkdir()
    link = tmp_path / "private"
    link.symlink_to(web)
    with pytest.raises(ValueError, match="web root"):
        run_mod.check_busy_path(str(link / "busy.json"))
    run_mod.check_busy_path(str(tmp_path / "internal" / "busy.json"))


def test_main_refuses_a_web_root_path():
    with pytest.raises(SystemExit) as e:
        run_mod.main(BASE + ["--busy-json", "/srv/www/busy.json"])
    assert e.value.code == 2


class _FakeClient:
    def connect_async(self, *a): pass
    def loop_start(self): pass
    def loop_stop(self): pass
    def disconnect(self): pass


def test_busy_json_is_not_world_readable(tmp_path, monkeypatch):
    monkeypatch.setattr(mqtt_client.MqttIngest, "_make_client", lambda self: _FakeClient())
    db = Storage()
    path = tmp_path / "busy.json"
    svc = mqtt_client.MqttIngest(Ingestor(db, Config()), mqtt_client.MqttSettings("h", 1, "c", "u", "p"),
                                 Publisher(Config()), [], str(path))
    svc.write_busy(1_780_000_000.0)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    assert not hasattr(svc, "write_public")
    db.close()
