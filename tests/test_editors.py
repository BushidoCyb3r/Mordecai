"""Opening hunt plans in a desktop app, and the dashboard endpoints around them."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_dashboard import H, login, make, wait_for  # noqa: E402

from mordecai import editors, huntplans  # noqa: E402
from mordecai.web.app import Dashboard  # noqa: E402


def test_open_ask(tmp_path, monkeypatch):
    plan = tmp_path / "report_x.md"
    plan.write_text("# r\n")
    monkeypatch.setattr(editors.sys, "platform", "linux")
    assert editors._portal_argv(7) is None or editors._portal_argv(7)[-6:] == ["", "7", "1", "ask", "b", "true"]
    # the portal gets the open file as an fd it can read, with ask=true
    probe = [sys.executable, "-c", "import os, sys, pathlib; pathlib.Path(sys.argv[2]).write_text(os.read(int(sys.argv[1]), 9).decode())"]
    monkeypatch.setattr(editors, "_portal_argv", lambda fd: probe + [str(fd), str(tmp_path / "seen.txt")])
    assert editors.open_ask(plan, dict(os.environ)).startswith("asked which app")
    assert (tmp_path / "seen.txt").read_text() == "# r\n"
    # no portal: the default app; its failure is reported
    monkeypatch.setattr(editors, "_portal_argv", lambda fd: None)
    monkeypatch.setattr(editors.shutil, "which", lambda c: None)
    monkeypatch.setattr(editors.subprocess, "run", lambda argv, **k: SimpleNamespace(returncode=4, stderr=b"no handler\n"))
    with pytest.raises(ValueError, match="no handler"):
        editors.open_ask(plan, {})
    monkeypatch.setattr(editors, "graphical_env", lambda: None)  # nobody logged in to the desktop
    with pytest.raises(ValueError, match="desktop session"):
        editors.open_ask(plan)


def test_viewer_on_host():
    def req(client, server):
        return SimpleNamespace(client=SimpleNamespace(host=client) if client else None, scope={"server": (server, 8765)})
    on = Dashboard.viewer_on_host
    assert on(req("127.0.0.1", "127.0.0.1")) and on(req("::1", "::1"))
    assert on(req("10.0.5.16", "10.0.5.16"))                # browser on the host, dashboard bound to its address
    assert on(req("::ffff:10.0.5.16", "10.0.5.16"))
    assert not on(req("10.0.5.20", "10.0.5.16"))            # another machine
    assert not on(req("testclient", "testserver")) and not on(req(None, "10.0.5.16"))


def test_plans_endpoints(tmp_path, monkeypatch):
    dash, app = make(tmp_path, monkeypatch, {})
    with TestClient(app) as c:
        login(c)
        h = dash.harness
        save = h.registry.tools["hunt_plan_save"].handler
        assert "saved" in save(name="APT29 Volt Typhoon", content="# APT29 / Volt Typhoon hunt plan\n\n| rank | T-code |\n")
        ev, _ = wait_for(c, "plan_saved")
        assert ev["data"]["name"] == "hunt_plan_APT29_Volt_Typhoon.md" and ev["data"]["kind"] == "plan"
        assert ev["data"]["title"] == "APT29 / Volt Typhoon hunt plan"
        assert any(r["kind"] == "plan_saved" for r in h.history.events(h.conversation["id"], 100))  # replayed later
        assert c.get("/api/state").json()["plans_folder"] == str(h.hunt_plans_dir)

        lt = {t["name"]: t for t in c.get("/api/local-tools").json()["tools"]}  # the Connectors page's local tools
        assert lt["volatility"]["what"] and "memprocfs" in lt and set(lt["file"]) == {"name", "found", "how", "what"}
        assert all(set(x) == {"name", "what", "installed"} for x in c.get("/api/local-tools").json()["sets"])
        d = c.get("/api/plans").json()
        assert d["folder"] == str(h.hunt_plans_dir)
        f = d["files"][0]
        assert f["name"] == "hunt_plan_APT29_Volt_Typhoon.md" and f["hunted"] is False and f["path"].startswith(str(h.hunt_plans_dir))
        assert d["host"]["available"] is False and "not on the dashboard's host" in d["host"]["why"]  # test client is remote

        r = c.get("/api/plans/hunt_plan_apt29_volt_typhoon.md")  # case-insensitive
        assert r.status_code == 200 and r.text.startswith("# APT29") and r.headers["content-type"].startswith("text/plain")
        r = c.get("/api/plans/hunt_plan_APT29_Volt_Typhoon.md?download=1")
        assert 'attachment; filename="hunt_plan_APT29_Volt_Typhoon.md"' == r.headers["content-disposition"]
        # only files directly in the folder: no traversal, no symlinks out
        (h.case.dir / "secret.md").write_text("case secret")
        (h.hunt_plans_dir / "hunt_plan_link.md").symlink_to(h.case.dir / "secret.md")
        for bad in ("..%2Fsecret.md", "%2E%2E%2Fsecret.md", "hunt_plan_link.md", "nope.md"):
            assert c.get(f"/api/plans/{bad}").status_code == 404, bad

        url = "/api/plans/hunt_plan_APT29_Volt_Typhoon.md/open"
        assert c.post(url, json={}).status_code == 403  # CSRF header
        r = c.post(url, json={}, headers=H)
        assert r.status_code == 403 and "not on the dashboard's host" in r.json()["error"]

        # a browser on the host: the server has the system open the file, and audits it
        monkeypatch.setattr(Dashboard, "viewer_on_host", staticmethod(lambda request: True))
        opened = []
        monkeypatch.setattr(editors, "open_ask", lambda path: opened.append(path) or "opened")
        monkeypatch.setattr(editors, "graphical_env", lambda: dict(os.environ))
        host = c.get("/api/plans").json()["host"]
        assert host == {"available": True, "why": ""}
        r = c.post(url, json={}, headers=H)
        assert r.status_code == 200 and opened == [h.hunt_plans_dir / "hunt_plan_APT29_Volt_Typhoon.md"]
        assert c.post("/api/plans/..%2Fsecret.md/open", json={}, headers=H).status_code == 404
        audit = [json.loads(x) for x in (h.case.dir / "audit.jsonl").read_text().splitlines()]
        assert any(a["event"] == "dashboard_open_file" and a["data"]["file"] == str(opened[0]) for a in audit)

        dash.open_on_host = False
        r = c.post(url, json={}, headers=H)
        assert r.status_code == 403 and "open_on_host" in r.json()["error"]


def test_entries_and_find(tmp_path):
    folder = huntplans.ensure(tmp_path / "hunt_plans")
    huntplans.save(folder, "apt29", "# APT29 plan")
    huntplans.save(folder, "apt29", "# results", kind="results")
    (folder / "attack_layer_apt29.json").write_text("{}")
    rows = {e["name"]: e for e in huntplans.entries(folder)}
    assert rows["hunt_plan_apt29.md"]["hunted"] is True and rows["hunt_results_apt29.md"]["kind"] == "results"
    assert rows["attack_layer_apt29.json"]["kind"] == "layer" and rows["attack_layer_apt29.json"]["title"] == ""
    assert huntplans.find(folder, "HUNT_PLAN_APT29.MD") == folder / "hunt_plan_apt29.md"
    assert huntplans.find(folder, "../hunt_plans/hunt_plan_apt29.md") == folder / "hunt_plan_apt29.md"  # name only
    assert huntplans.find(folder, "older") is None and huntplans.find(folder, "") is None
