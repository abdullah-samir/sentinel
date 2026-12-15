# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine L4 — scope = your lab, in the launcher. Scope field + presets,
validation (400), the this-network endpoint, run-state reflected on the launch
control, and scope threaded into the run config."""
from __future__ import annotations

import re

from fastapi.testclient import TestClient

import core.orchestrator as orch
from core import scope as scope_mod
from core.config import Config
from dashboard import launcher
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def _env(tmp_path, *, readonly=False):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(
        "quick_recon: { profile: quick, steps: [red.recon_nmap] }\n", encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def _login(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)
    return csrf


# --- parse_options scope ----------------------------------------------------
def test_parse_options_scope_valid_and_invalid(tmp_path):
    cfg, _, _ = _env(tmp_path)
    opts = launcher.parse_options(cfg, "quick_recon",
                                  {"scope": "10.10.1.0/24, 10.10.2.5"})
    assert opts["scope"] == ["10.10.1.0/24", "10.10.2.5/32"]
    cfg2 = launcher.config_from_options(cfg, opts)
    assert cfg2.scope == ["10.10.1.0/24", "10.10.2.5/32"]
    # no scope field -> key absent, config scope stays default empty
    opts2 = launcher.parse_options(cfg, "quick_recon", {})
    assert "scope" not in opts2
    assert launcher.config_from_options(cfg, opts2).scope == []
    import pytest
    with pytest.raises(ValueError):
        launcher.parse_options(cfg, "quick_recon", {"scope": "999.1.1.1"})


# --- scope field renders, default empty -------------------------------------
def test_scan_page_has_scope_field(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)
    body = c.get("/scan").text
    assert 'id="scan_scope"' in body and 'name="scope"' in body
    assert "This network" in body and "This host (target)" in body
    assert 'id="scope_this_net"' in body


# --- this-network endpoint --------------------------------------------------
def test_this_network_endpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_mod, "_iface_networks",
                        lambda: [("eth0", "10.10.1.0/24"), ("wlan0", "192.168.1.0/24")])
    monkeypatch.setattr(scope_mod, "_uplink_iface", lambda: "wlan0")
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    assert c.get("/api/scan/this-network").status_code == 303 or \
        c.get("/api/scan/this-network", follow_redirects=False).status_code in (303, 401)
    _login(c)
    body = c.get("/api/scan/this-network").json()
    assert body["scope"] == ["10.10.1.0/24"]      # uplink subnet excluded


# --- run-state reflected on launch control ----------------------------------
def test_launch_button_disabled_when_active(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)
    assert "Start scan" in c.get("/scan").text
    app.state.run_state.try_start("quick_recon", "10.10.1.0/24")
    body = c.get("/scan").text
    assert "Scan in progress…" in body and "disabled" in body


# --- scope threads into the launched run ------------------------------------
def test_scope_threaded_to_run(tmp_path, monkeypatch):
    _, _, app = _env(tmp_path)
    seen = {}
    def fake_run(workflow, target, **k):
        seen["scope"] = list(getattr(k.get("config"), "scope", []) or [])
    monkeypatch.setattr(orch, "run_workflow", fake_run)
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/run/quick_recon",
               data={"target": "10.10.1.0/24", "scope": "10.10.1.0/24, 10.10.2.5",
                     "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert seen.get("scope") == ["10.10.1.0/24", "10.10.2.5/32"]


def test_invalid_scope_rejected_at_launch(tmp_path, monkeypatch):
    _, _, app = _env(tmp_path)
    monkeypatch.setattr(orch, "run_workflow", lambda *a, **k: None)
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/run/quick_recon",
               data={"target": "10.10.1.0/24", "scope": "not a host", "csrf": csrf},
               follow_redirects=False)
    assert r.status_code == 400


def test_bad_target_lands_on_themed_error_not_bare(tmp_path, monkeypatch):
    # A mistyped target must render the themed error page (sidebar + a way back),
    # not a bare white one-liner that strands the user with the form gone.
    _, _, app = _env(tmp_path)
    monkeypatch.setattr(orch, "run_workflow", lambda *a, **k: None)
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/run/quick_recon", data={"target": "10.0.0.0/33", "csrf": csrf},
               follow_redirects=False)
    assert r.status_code == 400
    assert "Invalid target" in r.text
    assert 'class="errpage"' in r.text          # themed, not a bare string
    assert 'href="/"' in r.text                 # a way back


def test_concurrent_run_rejected_with_themed_409(tmp_path):
    _, _, app = _env(tmp_path)
    app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-busy-1")
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/run/quick_recon", data={"target": "10.0.0.0/24", "csrf": csrf},
               follow_redirects=False)
    assert r.status_code == 409
    assert "already running" in r.text.lower()
    assert 'class="errpage"' in r.text
