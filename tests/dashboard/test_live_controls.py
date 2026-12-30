"""Global live indicator, stop-active-scan, and the stop/finish interface
release. No real scans run — the orchestrator is stubbed where needed."""
from __future__ import annotations

import json
import re
import threading
import time

import pytest
from fastapi.testclient import TestClient

from core import orchestrator as orch
from core import readiness, registry
from core.config import Config
from core.module import Manifest, Module
from core.state import get_interface_registry
from dashboard import app as app_mod
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from dashboard.state import RunState

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def make_env(tmp_path, readonly=False):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text("wifi_scan: { steps: [red.wifi_scan] }\n",
                                       encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def login_csrf(client):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', client.get("/login").text).group(1)
    client.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
                follow_redirects=False)
    return csrf


# --- global live indicator (shared base layout, every page) ----------------
def test_global_indicator_shows_active_run_on_any_page(tmp_path):
    _, _, app = make_env(tmp_path)
    app.state.run_state.try_start("full_audit", "10.0.0.0/24", "run-ind-1")
    c = TestClient(app)
    login_csrf(c)
    for path in ("/", "/settings", "/modules"):          # pages that don't pass active
        body = c.get(path).text
        assert "Scan running" in body, path
        assert "Full audit &rarr; 10.0.0.0/24" in body
        assert "/run/run-ind-1/live" in body             # link to the live view
        assert "/scan/stop" in body                      # stop control present


def test_a_scan_started_elsewhere_is_shown_and_keeps_others_out(tmp_path, monkeypatch):
    """The front panel's button and `sentinel run` scan in a process of their own."""
    cfg, _, app = make_env(tmp_path)
    monkeypatch.setattr(orch, "run_workflow", lambda *a, **k: pytest.fail("a second scan"))
    c = TestClient(app)
    csrf = login_csrf(c)
    held, release = threading.Event(), threading.Event()

    def panel():
        with readiness.run_lock(cfg, "quick_recon", "10.0.0.0/24"):
            readiness.name_run(cfg, "run-panel")
            held.set()
            release.wait(300)
    t = threading.Thread(target=panel)
    t.start()
    try:
        assert held.wait(5)
        active = c.get("/api/status").json()["active"]
        assert (active["workflow"], active["target"], active["run_id"]) == (
            "quick_recon", "10.0.0.0/24", "")                  # "": nothing to watch here
        assert active["result_id"] == "run-panel"              # but this file is being written
        assert abs(active["started_at"] - time.time()) < 30
        for path in ("/", "/settings", "/scan"):
            body = c.get(path).text
            assert "Scan running" in body and "Started outside the dashboard." in body, path
            assert "/run//live" not in body and 'data-run="outside"' in body
            assert re.search(r'id="li-stop" >', body)              # anyone's can be stopped
        r = c.post("/run/wifi_scan", data={"csrf": csrf, "target": "10.0.0.0/24"})
        assert r.status_code == 409 and "started outside the dashboard" in r.text
        assert "quick_recon on 10.0.0.0/24" in r.text
        assert app.state.run_state.is_active() is False
        r = c.post("/scan/stop", data={"csrf": csrf}, headers={"Accept": "application/json"})
        assert r.json()["ok"] is True and r.json()["active"]["stop_requested"] is True
        assert readiness.active_run(cfg)["stop_requested"] is True
        body = c.get("/").text
        assert "Stopping" in body and re.search(r'id="li-stop" hidden', body)
    finally:
        release.set()
        t.join()
    assert c.get("/api/status").json()["active"] is None
    assert "Scan running" not in c.get("/").text


def test_global_indicator_absent_when_idle(tmp_path):
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    assert "Scan running" not in c.get("/").text          # unobtrusive when idle


def test_global_indicator_reflects_shared_runstate(tmp_path):
    # The indicator reads run_state.current() — the SAME source the scheduler
    # feeds via _begin_run, so scheduler-launched runs show too.
    _, _, app = make_env(tmp_path)
    rs = app.state.run_state
    rs.try_start("wifi_scan", "", "sched-run-9")          # as a scheduler launch would
    c = TestClient(app)
    login_csrf(c)
    assert "sched-run-9" in c.get("/").text


# --- stop active scan ------------------------------------------------------
def test_stop_route_requests_stop(tmp_path):
    _, _, app = make_env(tmp_path)
    app.state.run_state.try_start("wifi_scan", "", "run-stop-1")
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/scan/stop", data={"csrf": csrf, "next": "/"}, follow_redirects=False)
    assert r.status_code == 303 and "stopped=1" in r.headers["location"]
    assert app.state.run_state.stop_requested() is True


def test_a_stop_from_the_front_panel_shows_in_the_dashboard(tmp_path):
    cfg, _, app = make_env(tmp_path)
    state = app.state.run_state
    live = state.try_start("full_audit", "10.0.0.0/24", "run-stop-2")
    c = TestClient(app)
    login_csrf(c)
    with readiness.run_lock(cfg, "full_audit", "10.0.0.0/24"):       # the dashboard's own scan
        assert c.get("/api/status").json()["active"]["stop_requested"] is False
        readiness.ask_to_stop(cfg)
        assert c.get("/api/status").json()["active"]["stop_requested"] is True
    assert state.stop_requested() and live.snapshot()["stopping"] is True


def test_a_scan_that_ends_with_the_service_is_not_put_down_to_the_operator(
        tmp_path, monkeypatch):
    class Idle(Module):
        manifest = Manifest(name="ml.idle", category="ml", title="Idle", description="")

        def is_available(self, ctx):
            return True, ""

        def run(self, ctx):
            ctx.store.add_finding(self.manifest.name, "note", "info", "", "It ran")

    monkeypatch.setitem(registry._REG, "ml.idle", Idle)
    cfg, _, app = make_env(tmp_path)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "idle: { steps: [ml.idle] }\n", encoding="utf-8")
    state = app.state.run_state
    state.try_start("idle", "", "run-service")
    app.state.begin_shutdown()
    app_mod._bg_run("idle", "", cfg, state, None, "run-service")
    run = json.loads((cfg.results_dir / "run-service.json").read_text(encoding="utf-8"))
    assert run["stats"]["status"] == "stopped" and run["stats"]["status_reason"] == (
        "the dashboard service was stopped before ml.idle; 1 step(s) not run")
    assert "operator" not in json.dumps(run)
    assert state.stop_requested() is False               # and the next scan starts afresh


def test_stop_blocked_in_readonly(tmp_path):
    _, _, app = make_env(tmp_path, readonly=True)
    app.state.run_state.try_start("wifi_scan", "", "run-ro")
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/scan/stop", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 403
    assert app.state.run_state.stop_requested() is False


def test_stop_rejects_open_redirect(tmp_path):
    # `next` must be a same-site PATH; protocol-relative / backslash forms that
    # browsers resolve to another origin are reset to "/".
    _, _, app = make_env(tmp_path)
    app.state.run_state.try_start("wifi_scan", "", "run-redir")
    c = TestClient(app)
    csrf = login_csrf(c)
    for evil in ("//evil.example", "/\\evil.example", "https://evil.example"):
        r = c.post("/scan/stop", data={"csrf": csrf, "next": evil},
                   follow_redirects=False)
        assert r.status_code == 303
        assert r.headers["location"].startswith("/?stopped="), evil


def test_logout_requires_csrf(tmp_path):
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    assert c.post("/logout", data={}, follow_redirects=False).status_code == 403
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"',
                     c.get("/login").text).group(1)
    r = c.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_invalid_run_id_rejected(tmp_path):
    # the tightened run-id check (manage.valid_run_id) rejects a leading-dot id
    # that the old permissive app regex accepted.
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    assert c.get("/run/.hidden/live", follow_redirects=False).status_code == 404


def test_password_change_rotates_secret_and_invalidates_sessions(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    old_secret = dc.secret
    c = TestClient(app)
    csrf = login_csrf(c)
    old_session = c.cookies.get("sentinel_session")
    new_pw = "brand-new-password-1234"
    r = c.post("/settings/password",
               data={"csrf": csrf, "current": PW, "new": new_pw, "confirm": new_pw},
               follow_redirects=False)
    assert r.status_code == 303
    assert dc.secret != old_secret                     # secret rotated
    # a stale session signed with the OLD secret no longer authenticates
    stale = TestClient(app)
    stale.cookies.set("sentinel_session", old_session)
    assert stale.get("/", follow_redirects=False).headers["location"] == "/login"


def test_stop_requires_csrf(tmp_path):
    _, _, app = make_env(tmp_path)
    app.state.run_state.try_start("wifi_scan", "", "run-csrf")
    c = TestClient(app)
    login_csrf(c)
    assert c.post("/scan/stop", data={}, follow_redirects=False).status_code == 403


# --- orchestrator cooperative stop -----------------------------------------
def test_orchestrator_honors_should_stop(tmp_path):
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(
        "full_audit:\n  steps: [red.recon_nmap, blue.capture_tshark]\n", encoding="utf-8")
    store = orch.run_workflow("full_audit", "10.0.0.0/24", config=Config(root=tmp_path),
                              should_stop=lambda: True)          # stop immediately
    stopped = [f for f in store.findings() if f.type == "module_status"
               and "stopped by operator" in f.title.lower()]
    assert stopped                                               # recorded, not silent
    # no module ran (stopped before step 1): no recon/capture findings
    assert not [f for f in store.findings() if f.module == "red.recon_nmap"]


# --- stop/finish releases the run's interface (safety net in _bg_run) -------
def test_bg_run_releases_interface_on_finish(tmp_path, monkeypatch):
    cfg = Config(root=tmp_path)
    reg = get_interface_registry(cfg)

    def fake_rw(wf, target, config=None, authorized=False, events=None, run_id=None,
                should_stop=None):
        reg.claim("wlan1", run_id, "monitor", label="Wi-Fi scan")   # leaves it held

    monkeypatch.setattr(orch, "run_workflow", fake_rw)
    rs = RunState(lock=threading.RLock())
    rs.try_start("wifi_scan", "", "run-rel")
    app_mod._bg_run("wifi_scan", "", cfg, rs, run_id="run-rel")
    assert reg.busy_reason("wlan1", "x") == ""              # released on finish
    assert rs.is_active() is False
