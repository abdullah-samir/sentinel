# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine L5 — schedule + alert from the launcher. Weekly schedules, the
scheduled scan storing the resolved goal/profile/scope, and the alert toggle
wiring the existing notifier (mocked, no real send)."""
from __future__ import annotations

import logging
import re
import threading
from datetime import datetime
from types import SimpleNamespace

from fastapi.testclient import TestClient

from core import notify
from core.config import Config
from core.schema import RunResult
from core.store import Store
from dashboard import launcher
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from dashboard.schedule import Scheduler, next_weekly
from dashboard.state import RunState

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def _env(tmp_path, *, readonly=False):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(
        "vuln_audit: { profile: deep, steps: [red.recon_nmap, red.detect, blue.vuln_match] }\n",
        encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def _login(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)
    return csrf


# --- scheduler weekly -------------------------------------------------------
def test_next_weekly_is_future_on_correct_day():
    # Wed 2026-12-02 10:00 -> next Friday (dow=4) 02:00
    base = datetime(2026, 12, 2, 10, 0, 0).timestamp()
    ts = next_weekly("02:00", 4, base)
    d = datetime.fromtimestamp(ts)
    assert d.weekday() == 4 and d.hour == 2 and ts > base


def test_scheduler_create_weekly_stores_config(tmp_path):
    cfg = Config(root=tmp_path)
    (tmp_path / "workflows").mkdir(parents=True, exist_ok=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "vuln_audit: { profile: deep, steps: [red.recon_nmap] }\n", encoding="utf-8")
    sched = Scheduler(cfg, RunState(lock=threading.RLock()),
                      SimpleNamespace(readonly=False), threading.RLock(),
                      lambda *a: "rid", clock=lambda: datetime(2026, 12, 2, 10, 0).timestamp())
    options = {"profile": "deep", "scope": ["10.10.1.0/24"], "goal": "assess"}
    s = sched.create("vuln_audit", "10.10.1.0/24", options, "weekly", at="02:00", dow="4")
    assert s["kind"] == "weekly" and s["dow"] == 4 and s["at"] == "02:00"
    # the resolved goal/profile/scope ride in the stored options
    assert s["options"]["profile"] == "deep"
    assert s["options"]["scope"] == ["10.10.1.0/24"]
    assert s["options"]["goal"] == "assess"
    assert s["next_run"] > sched.clock()


def test_scheduler_weekly_rejects_bad_dow(tmp_path):
    import pytest
    cfg = Config(root=tmp_path)
    (tmp_path / "workflows").mkdir(parents=True, exist_ok=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "vuln_audit: { profile: deep, steps: [red.recon_nmap] }\n", encoding="utf-8")
    sched = Scheduler(cfg, RunState(lock=threading.RLock()),
                      SimpleNamespace(readonly=False), threading.RLock(), lambda *a: None)
    with pytest.raises(ValueError):
        sched.create("vuln_audit", "10.10.1.0/24", {}, "weekly", at="02:00", dow="9")


# --- alert options parse + config -------------------------------------------
def test_parse_options_alert(tmp_path):
    cfg = Config(root=tmp_path)
    (tmp_path / "workflows").mkdir(parents=True, exist_ok=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "vuln_audit: { profile: deep, steps: [red.recon_nmap] }\n", encoding="utf-8")
    opts = launcher.parse_options(cfg, "vuln_audit",
                                  {"alert": "1", "alert_conditions": "kev,chain,bogus"})
    assert opts["alert_enabled"] is True
    assert opts["alert_conditions"] == ["kev", "chain"]      # bogus dropped
    out = launcher.config_from_options(cfg, opts)
    assert out.alert_enabled is True and out.alert_conditions == ["kev", "chain"]
    # no alert field -> no override (config default kept)
    opts2 = launcher.parse_options(cfg, "vuln_audit", {})
    assert "alert_enabled" not in opts2


# --- notifier wiring (mocked, no real send) --------------------------------
def _ctx(tmp_path, cfg):
    run = RunResult(run_id="r1", workflow="vuln_audit", target="10.10.1.0/24", started_at="t")
    store = Store(run, tmp_path / "r1.json")
    return SimpleNamespace(config=cfg, store=store, log=logging.getLogger("t")), store


def test_alert_toggle_sends_exactly_one_when_condition_met(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(notify, "_post_webhook", lambda url, payload, **k: calls.append(url))
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_webhook_url = "https://example.invalid/hook"
    ctx, store = _ctx(tmp_path, cfg)
    store.add_finding(module="blue.vuln_match", type="vuln", severity="critical",
                      target="10.10.1.5", title="CVE-2021-41773", tags=["vuln", "kev"])
    notify.run_alerts(ctx)
    assert len(calls) == 1                           # exactly one send
    assert any(f.type == "alert_sent" for f in store.findings())


def test_alert_disabled_sends_nothing(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(notify, "_post_webhook", lambda url, payload, **k: calls.append(url))
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = False                         # toggle off
    cfg.alert_webhook_url = "https://example.invalid/hook"
    ctx, store = _ctx(tmp_path, cfg)
    store.add_finding(module="blue.vuln_match", type="vuln", severity="critical",
                      target="10.10.1.5", title="x", tags=["vuln", "kev"])
    notify.run_alerts(ctx)
    assert calls == []


def test_alert_condition_filter(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(notify, "_post_webhook", lambda url, payload, **k: calls.append(payload))
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_webhook_url = "https://example.invalid/hook"
    cfg.alert_conditions = ["chain"]                  # only chains -> a KEV alert is filtered out
    ctx, store = _ctx(tmp_path, cfg)
    store.add_finding(module="blue.vuln_match", type="vuln", severity="critical",
                      target="10.10.1.5", title="x", tags=["vuln", "kev"])
    notify.run_alerts(ctx)
    assert calls == []                                # KEV present but 'chain' selected -> nothing
    assert notify._condition_group("new-kev") == "kev"
    assert notify._condition_group("critical-chain") == "chain"
    assert notify._condition_group("new-high-vuln") == "change"


# --- launcher UI ------------------------------------------------------------
def test_scan_page_has_alert_and_schedule_controls(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)
    body = c.get("/scan?goal=assess").text
    assert 'name="alert"' in body and 'id="alert_conditions"' in body
    assert 'name="when"' in body and 'id="sched_fields"' in body
    assert 'value="weekly"' in body and 'name="dow"' in body
    assert 'name="workflow"' in body and 'name="goal"' in body


def test_schedule_from_launcher_stores_resolved_options(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/schedule", data={
        "csrf": csrf, "workflow": "vuln_audit", "goal": "assess", "target": "10.10.1.0/24",
        "profile": "deep", "scope": "10.10.1.0/24", "kind": "weekly", "at": "02:00", "dow": "4",
        "alert": "1", "alert_conditions": "kev,chain"}, follow_redirects=False)
    assert r.status_code == 303
    scheds = app.state.scheduler.list()
    assert scheds and scheds[0]["kind"] == "weekly" and scheds[0]["dow"] == 4
    opts = scheds[0]["options"]
    assert opts["profile"] == "deep" and opts["scope"] == ["10.10.1.0/24"]
    assert opts["goal"] == "assess" and opts["alert_enabled"] is True
    assert opts["alert_conditions"] == ["kev", "chain"]
