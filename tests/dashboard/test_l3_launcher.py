# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine L3 — three-step launcher (goal -> depth -> target), plan preview
and health strip. The raw workflow grid moves behind Advanced but still launches;
existing launch behavior is unchanged."""
from __future__ import annotations

import re

from fastapi.testclient import TestClient

import core.orchestrator as orch
import core.readiness as R
from core.config import Config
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
        "quick_recon: { profile: quick, steps: [red.recon_nmap] }\n"
        "vuln_audit: { profile: deep, steps: [red.recon_nmap, red.detect, blue.vuln_match] }\n"
        "watch: { profile: standard, steps: [blue.passive_intel, blue.ids_monitor, blue.capture_tshark] }\n",
        encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def _login(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)
    return csrf


# --- goal cards + plan preview + health strip -------------------------------
def test_scan_page_shows_goals_plan_and_health(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "_free_disk_bytes", lambda root: 12 * 1073741824)
    monkeypatch.setattr(R, "_free_mem_bytes", lambda: 2 * 1073741824)
    monkeypatch.setattr(R, "_service_active", lambda n: True)
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)
    body = c.get("/scan").text
    # goal cards (human titles, not snake_case, no "Custom workflow." placeholder)
    assert "What do you want to do?" in body
    assert "Assess for vulnerabilities" in body and "Watch the network" in body
    assert "Custom workflow." not in body
    # plan preview + health strip
    assert 'id="plan-preview"' in body and "Plan preview" in body
    assert 'id="health-strip"' in body and "12.0 GB" in body
    # the raw workflow grid lives behind Advanced now
    assert 'id="adv-workflows"' in body and "pick a specific workflow" in body


def test_goal_param_selects_its_workflow(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)
    body = c.get("/scan?goal=assess").text
    # the form posts to the goal's workflow (vuln_audit) and marks the goal selected
    assert 'action="/run/vuln_audit"' in body
    assert 'data-goal="assess"' in body


def test_everything_goal_shows_soon_when_full_spectrum_absent(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)
    body = c.get("/scan?goal=everything").text
    assert "Everything (maximum strength)" in body
    assert "· soon" in body                 # full_spectrum not built until L6


# --- Advanced still launches any raw workflow (unchanged behavior) ----------
def test_advanced_launch_raw_workflow_still_works(tmp_path, monkeypatch):
    _, _, app = _env(tmp_path)
    calls = []
    monkeypatch.setattr(orch, "run_workflow",
                        lambda *a, **k: calls.append((a[0], a[1])))
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/run/quick_recon", data={"target": "10.77.1.0/24", "csrf": csrf},
               follow_redirects=False)
    assert r.status_code == 303 and calls and calls[0][0] == "quick_recon"


# --- /api/scan/plan ---------------------------------------------------------
def test_plan_endpoint_reports_readiness(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "_which", lambda p: "/usr/bin/nmap" if p == "nmap" else None)
    import core.vuln as vuln
    monkeypatch.setattr(vuln, "open_db", lambda p: None)      # no vuln db
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    csrf = _login(c)
    assert c.post("/api/scan/plan", data={"goal": "assess"}).status_code in (401, 200)
    body = c.post("/api/scan/plan",
                  data={"goal": "assess", "profile": "standard",
                        "target": "10.77.1.0/24", "csrf": csrf}).json()
    assert "plan" in body and "health" in body
    steps = {s["module"]: s for s in body["plan"]["steps"]}
    assert steps["red.recon_nmap"]["available"] is True
    assert steps["blue.vuln_match"]["available"] is False
    assert body["plan"]["profile"] == "standard"


def test_plan_endpoint_counts_the_limits_on_the_page(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)

    def estimate(**form):
        r = c.post("/api/scan/plan", data={"goal": "assess", "profile": "max", **form})
        assert r.status_code == 200
        return r.json()["plan"]["estimate"]
    assert "until nothing new turns up" in estimate()
    limits = dict(en_max_depth="0", en_max_total_tasks="40", en_wall_clock_seconds="0")
    assert "at most 40 follow-up checks" in estimate(**limits)
    assert "no follow-up checks" in estimate(en_categories="none")
    # a bad value is explained by the estimate beside it; the steps are still shown
    assert "until nothing new turns up" in estimate(en_max_depth="many")


def test_plan_endpoint_requires_auth(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    assert c.post("/api/scan/plan", data={"goal": "assess"}).status_code == 401


def test_plan_endpoint_rejects_unknown_goal(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/api/scan/plan", data={"goal": "bogus", "csrf": csrf})
    assert r.status_code == 404


def test_plan_endpoint_workflow_mode(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    csrf = _login(c)
    body = c.post("/api/scan/plan",
                  data={"workflow": "watch", "profile": "standard", "csrf": csrf}).json()
    assert body["plan"]["workflow"] == "watch"
    assert [s["module"] for s in body["plan"]["steps"]] == \
        ["blue.passive_intel", "blue.ids_monitor", "blue.capture_tshark"]
