"""Alerting (S6): default-off no-op, condition gating, exactly-one send per
channel, and the invariant that NO secret reaches logs/result. Transport mocked;
no real webhook/SMTP."""
from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest

from core import notify
from core.config import Config
from core.schema import RunResult
from core.store import Store


def _ctx(tmp_path, cfg, *, run_id="r1", target="10.77.1.0/24"):
    run = RunResult(run_id=run_id, workflow="vuln_audit", target=target, started_at="t")
    store = Store(run, tmp_path / f"{run_id}.json")
    ctx = SimpleNamespace(config=cfg, store=store, log=logging.getLogger("t.notify"))
    return ctx, store


def _kev(store):
    store.add_finding(module="blue.vuln_match", type="vuln", severity="critical",
                      target="10.77.1.5", title="CVE-2021-41773",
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
                      target="10.77.1.5", title="ssh", tags=[])
    notify.run_alerts(ctx)
    assert calls == []


def test_baseline_new_kev_triggers(tmp_path, monkeypatch):
    calls = _webhook(monkeypatch)
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_webhook_url = "https://hook.example/abc"
    ctx, store = _ctx(tmp_path, cfg)
    store.set("baseline", {"has_previous": True, "new_kev": [
        {"target": "10.77.1.5", "title": "CVE-2021-41773", "severity": "critical"}],
        "new_chains": [], "new_vulns": []})
    notify.run_alerts(ctx)
    assert len(calls) == 1
    assert "new-kev" in calls[0][1]["conditions"]


def test_what_is_reported_for_the_first_time_is_alerted(tmp_path):
    """Also where nobody had looked before: nobody has been told about it yet."""
    def row(title, severity, **over):
        return {"target": "10.77.1.5", "title": title, "severity": severity, "kev": False, **over}
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    store.set("baseline", {
        "has_previous": True, "nothing_before": False,
        "new_kev": [row("A", "high", kev=True, first_checked=True)],
        "new_chains": [row("B", "critical"), row("minor chain", "high")],
        "first_checked_chains": [row("C", "critical")],
        "new_vulns": [row("D", "high"), row("A", "high", kev=True), row("low one", "low")],
        "first_checked_vulns": [row("E", "critical"), row("medium one", "medium")]})
    assert sorted((i["kind"], i["title"]) for i in notify._alert_items(ctx)) == [
        ("new-critical-chain", "B"), ("new-critical-chain", "C"),
        ("new-high-vuln", "D"), ("new-high-vuln", "E"), ("new-kev", "A")]


@pytest.mark.parametrize("before", [None, "empty", "unfinished"])
def test_the_first_scan_that_finds_something_is_alerted(tmp_path, monkeypatch, before):
    # the only earlier run found nothing (cable out) or was stopped: all of it is news
    from core.baseline import run_baseline
    calls = _webhook(monkeypatch)
    cfg = Config(root=tmp_path)
    cfg.alert_enabled, cfg.alert_webhook_url = True, "https://hook.example/abc"
    cfg.results_dir.mkdir(parents=True)
    if before:
        (cfg.results_dir / "r0.json").write_text(json.dumps({
            "run_id": "r0", "workflow": "vuln_audit", "target": "10.77.1.0/24",
            "started_at": "2026-01-01T00:00:00Z", "findings": [], "assets": [], "stats": {},
            "finished_at": "2026-01-01T00:10:00Z" if before == "empty" else ""}), encoding="utf-8")
    ctx, store = _ctx(tmp_path, cfg)
    store.run.started_at = "2026-01-02T00:00:00Z"
    store.add_asset("10.77.1.5", alive=True, mac="02:00:00:00:00:05")
    _kev(store)
    store.add_finding(module="correlate", type="kev_exposed_service", severity="critical",
                      target="10.77.1.5", title="KEV service exposed", tags=["chain"])
    run_baseline(ctx)
    notify.run_alerts(ctx)
    assert [sorted(c[1]["conditions"]) for c in calls] == [["critical-chain", "kev"]]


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


# --- a failed delivery -------------------------------------------------------
URL = "https://hook.example/TOKENSECRET123"


def _enabled(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.alert_enabled = True
    cfg.alert_webhook_url = URL
    ctx, store = _ctx(tmp_path, cfg)
    _kev(store)
    return cfg, ctx, store


def _http(monkeypatch, status):
    import httpx
    monkeypatch.setattr(httpx, "post", lambda url, **k: httpx.Response(
        status, request=httpx.Request("POST", url)))


def _alert_findings(store):
    return [f for f in store.findings() if f.module == "core.notify"]


@pytest.mark.parametrize("status", [302, 401, 404, 500])
def test_a_rejected_webhook_is_a_failure_with_a_trace(tmp_path, monkeypatch, caplog, status):
    _http(monkeypatch, status)
    _, ctx, store = _enabled(tmp_path)
    notify.run_alerts(ctx)
    (f,) = _alert_findings(store)
    assert f.type == "module_error" and "alert-failed" in f.tags and "channel:webhook" in f.tags
    assert str(status) in f.detail and "could not be delivered" in f.title
    assert "TOKENSECRET123" not in f.title + f.detail + f.evidence + caplog.text


def test_an_accepted_webhook_is_recorded_as_sent(tmp_path, monkeypatch):
    _http(monkeypatch, 204)
    _, ctx, store = _enabled(tmp_path)
    notify.run_alerts(ctx)
    assert [f.type for f in _alert_findings(store)] == ["alert_sent"]


def test_an_unreachable_channel_names_the_error_never_the_url(tmp_path, monkeypatch, caplog):
    def refuse(url, payload, **k):
        raise ConnectionError(f"cannot reach {url}")
    monkeypatch.setattr(notify, "_post_webhook", refuse)
    mails = _email(monkeypatch)
    cfg, ctx, store = _enabled(tmp_path)
    cfg.alert_smtp_host, cfg.alert_smtp_to = "smtp.example", "soc@example"
    notify.run_alerts(ctx)
    by_type = {f.type: f for f in _alert_findings(store)}
    assert "ConnectionError" in by_type["module_error"].detail
    assert "channel:email" in by_type["alert_sent"].tags          # the other one still went
    assert "channel:webhook" not in by_type["alert_sent"].tags and len(mails) == 1
    assert "TOKENSECRET123" not in by_type["module_error"].detail + caplog.text


def test_mail_refused_for_a_recipient_is_a_failure(monkeypatch):
    import smtplib

    class Server:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self): pass
        def send_message(self, msg): return {"soc@example": (550, b"no such user")}
    monkeypatch.setattr(smtplib, "SMTP", Server)
    smtp = {"host": "h", "port": "25", "user": "", "password": "", "from": "a@example",
            "to": "soc@example"}
    with pytest.raises(smtplib.SMTPRecipientsRefused):
        notify._send_email(smtp, "s", "b")


def test_smtp_error_code_is_named_without_its_text():
    import smtplib
    why = notify._why_failed(smtplib.SMTPAuthenticationError(535, b"bad login for secretuser"))
    assert "535" in why and "secretuser" not in why


def test_the_alert_carries_the_grade_of_the_report(tmp_path, monkeypatch):
    from reporting import risk
    calls = _webhook(monkeypatch)
    _, ctx, store = _enabled(tmp_path)
    notify.run_alerts(ctx)
    assert calls[0][1]["grade"] == risk.grade_run(store.to_dict())["grade"] == "F"
