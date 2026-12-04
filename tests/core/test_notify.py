"""Alerting (S6): default-off no-op, condition gating, exactly-one send per
channel, and the invariant that NO secret reaches logs/result. Transport mocked;
no real webhook/SMTP."""
from __future__ import annotations

import json
import logging
from types import SimpleNamespace

from core import notify
from core.config import Config
from core.schema import RunResult
from core.store import Store


def _ctx(tmp_path, cfg, *, run_id="r1", target="10.10.1.0/24"):
    run = RunResult(run_id=run_id, workflow="vuln_audit", target=target, started_at="t")
    store = Store(run, tmp_path / f"{run_id}.json")
    ctx = SimpleNamespace(config=cfg, store=store, log=logging.getLogger("t.notify"))
    return ctx, store


def _kev(store):
    store.add_finding(module="blue.vuln_match", type="vuln", severity="critical",
                      target="10.10.1.5", title="CVE-2021-41773",
                      tags=["vuln", "kev", "cve:CVE-2021-41773"])


def _webhook(monkeypatch):
    calls = []
    monkeypatch.setattr(notify, "_post_webhook",
                        lambda url, payload, **k: calls.append((url, payload)))
    return calls


def _email(monkeypatch):
    calls = []
    monkeypatch.setattr(notify, "_send_email",
                        lambda smtp, subject, body: calls.append((smtp, subject, body)))
    return calls


def test_default_off_sends_nothing(tmp_path, monkeypatch):
    calls = _webhook(monkeypatch)
    cfg = Config(root=tmp_path)             # alert_enabled defaults False
    cfg.alert_webhook_url = "https://hook.example/abc"
    ctx, store = _ctx(tmp_path, cfg)
    _kev(store)
    notify.run_alerts(ctx)
    assert calls == []
    assert not any(f.type == "alert_sent" for f in store.findings())


def test_enabled_no_channel_is_noop(tmp_path, monkeypatch):
    calls = _webhook(monkeypatch)
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True                # but no channel configured
    ctx, store = _ctx(tmp_path, cfg)
    _kev(store)
    notify.run_alerts(ctx)
    assert calls == []


def test_enabled_condition_met_one_webhook(tmp_path, monkeypatch):
    calls = _webhook(monkeypatch)
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_webhook_url = "https://hook.example/abc"
    ctx, store = _ctx(tmp_path, cfg)
    _kev(store)
    notify.run_alerts(ctx)
    assert len(calls) == 1
    url, payload = calls[0]
    assert payload["alert_count"] >= 1
    assert "new-kev" in payload["conditions"] or "kev" in payload["conditions"]
    assert any(f.type == "alert_sent" for f in store.findings())


def test_enabled_no_condition_sends_nothing(tmp_path, monkeypatch):
    calls = _webhook(monkeypatch)
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_webhook_url = "https://hook.example/abc"
    ctx, store = _ctx(tmp_path, cfg)
    store.add_finding(module="red.recon_nmap", type="open_service", severity="low",
                      target="10.10.1.5", title="ssh", tags=[])
    notify.run_alerts(ctx)
    assert calls == []


def test_baseline_new_kev_triggers(tmp_path, monkeypatch):
    calls = _webhook(monkeypatch)
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_webhook_url = "https://hook.example/abc"
    ctx, store = _ctx(tmp_path, cfg)
    store.set("baseline", {"has_previous": True, "new_kev": [
        {"target": "10.10.1.5", "title": "CVE-2021-41773", "severity": "critical"}],
        "new_chains": [], "new_vulns": []})
    notify.run_alerts(ctx)
    assert len(calls) == 1
    assert "new-kev" in calls[0][1]["conditions"]


def test_email_channel(tmp_path, monkeypatch):
    ecalls = _email(monkeypatch)
    _webhook(monkeypatch)
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_smtp_host = "smtp.example"
    cfg.alert_smtp_to = "soc@example"
    ctx, store = _ctx(tmp_path, cfg)
    _kev(store)
    notify.run_alerts(ctx)
    assert len(ecalls) == 1


def test_no_secret_in_result_or_payload(tmp_path, monkeypatch):
    calls = _webhook(monkeypatch)
    monkeypatch.setenv("SENTINEL_ALERT_SMTP_PASS", "SUPERSECRETPASS")
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_webhook_url = "https://hook.example/TOKENSECRET123"
    ctx, store = _ctx(tmp_path, cfg)
    _kev(store)
    notify.run_alerts(ctx)
    assert len(calls) == 1
    _, payload = calls[0]
    blob = json.dumps(payload) + json.dumps([
        {"t": f.title, "d": f.detail, "tags": f.tags} for f in store.findings()])
    assert "TOKENSECRET123" not in blob       # webhook URL/token never in payload/result
    assert "SUPERSECRETPASS" not in blob       # SMTP password never anywhere
