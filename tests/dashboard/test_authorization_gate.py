# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Lab-authorization gate: default-on, Settings-controlled, env-pinnable, and
forwarded to the orchestrator by the dashboard run path."""
from __future__ import annotations

import re

from fastapi.testclient import TestClient

from core import orchestrator as orch
from core.config import Config
from dashboard import settings as settings_mod
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def _env(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text("quick_recon: { steps: [red.recon_nmap] }\n",
                                       encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=False, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def _login(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)
    return csrf


# --- settings layer ---------------------------------------------------------
def test_apply_to_defaults_authorized(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_AUTHORIZED_LAB", raising=False)
    cfg = Config(root=tmp_path)
    dc = DashConfig(user="a", password_hash="x", secret="s", readonly=False,
                    path=tmp_path / "data" / "dashboard.json")
    settings_mod.apply_to(cfg, dc)
    assert cfg.authorized_lab is True                 # appliance default = authorized


def test_update_can_disable_then_reenable(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_AUTHORIZED_LAB", raising=False)
    cfg = Config(root=tmp_path)
    dc = DashConfig(user="a", password_hash="x", secret="s", readonly=False,
                    path=tmp_path / "data" / "dashboard.json")
    settings_mod.update(cfg, dc, {"authorized_lab": False})
    assert cfg.authorized_lab is False                # persisted + applied
    settings_mod.apply_to(cfg, dc)                    # survives a restart
    assert cfg.authorized_lab is False
    settings_mod.update(cfg, dc, {"authorized_lab": True})
    assert cfg.authorized_lab is True


def test_env_pin_wins_and_blocks_toggle(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AUTHORIZED_LAB", "1")
    cfg = Config.from_env()                            # env pin -> True
    cfg.root = tmp_path
    dc = DashConfig(user="a", password_hash="x", secret="s", readonly=False,
                    path=tmp_path / "data" / "dashboard.json")
    # a stored "off" must NOT override an env pin
    settings_mod.save(cfg, {"authorized_lab": False})
    settings_mod.apply_to(cfg, dc)
    assert cfg.authorized_lab is True
    assert settings_mod.env_pinned("authorized_lab") is True


# --- dashboard run path forwards the gate -----------------------------------
def test_run_forwards_authorized_true_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_AUTHORIZED_LAB", raising=False)
    _, _, app = _env(tmp_path)
    calls = []
    monkeypatch.setattr(orch, "run_workflow",
                        lambda *a, **k: calls.append(k.get("authorized")))
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/run/quick_recon", data={"target": "10.0.0.0/24", "csrf": csrf},
               follow_redirects=False)
    assert r.status_code == 303 and calls == [True]


def test_toggling_off_blocks_offensive(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_AUTHORIZED_LAB", raising=False)
    _, _, app = _env(tmp_path)
    calls = []
    monkeypatch.setattr(orch, "run_workflow",
                        lambda *a, **k: calls.append(k.get("authorized")))
    c = TestClient(app)
    csrf = _login(c)
    # turn the gate OFF via Settings
    c.post("/settings/config", data={"csrf": csrf, "authorized_lab": ""},
           follow_redirects=False)
    r = c.post("/run/quick_recon", data={"target": "10.0.0.0/24", "csrf": csrf},
               follow_redirects=False)
    assert r.status_code == 303 and calls == [False]    # gate now withheld


def test_settings_page_shows_toggle(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_AUTHORIZED_LAB", raising=False)
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)
    body = c.get("/settings").text
    assert 'name="authorized_lab"' in body and "Lab authorization" in body


# --- L2 readiness endpoint --------------------------------------------------
def test_readiness_endpoint_requires_auth_and_reports(tmp_path, monkeypatch):
    import core.readiness as R
    monkeypatch.setattr(R, "_which", lambda p: "/usr/bin/nmap" if p == "nmap" else None)
    monkeypatch.setattr(R, "_free_disk_bytes", lambda root: 9_000_000_000)
    monkeypatch.setattr(R, "_free_mem_bytes", lambda: 2_000_000_000)
    monkeypatch.setattr(R, "_service_active", lambda n: None)
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    assert c.get("/api/readiness").status_code == 401     # auth required
    _login(c)
    body = c.get("/api/readiness").json()
    assert "modules" in body and "health" in body
    assert body["modules"]["red.recon_nmap"]["ok"] is True
    assert body["health"]["free_disk_bytes"] == 9_000_000_000
    assert body["health"]["dashboard_active"] is True
