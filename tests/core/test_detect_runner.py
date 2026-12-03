"""Detection runner (core/detect/runner.py): finding emission, fact writes,
intrusive gate, per-host rate cap, per-run budget, and failure isolation.
All network mocked via FakeTransport."""
from __future__ import annotations

from core.config import Config
from core.detect import runner as runner_mod
from core.detect.match import Response
from core.detect.runner import DetectRunner
from core.detect.schema import parse_template
from core.detect.transport import FakeTransport
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store


def _store(tmp_path):
    run = RunResult(run_id="r1", workflow="w", target="10.10.1.5", started_at="t")
    return Store(run, tmp_path / "r1.json")


def _kb(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    return kb, RunKB(kb, "r1")


def _t(raw):
    return parse_template(raw)


HSTS_TMPL = {
    "id": "http-missing-hsts", "info": {"name": "Missing HSTS", "severity": "low"},
    "match": {"protocol": "http", "port_hints": [443]},
    "request": {"method": "GET", "path": "/"},
    "matchers": [{"type": "status", "values": [200]},
                 {"type": "header", "part": "strict-transport-security", "negative": True}],
    "matchers_condition": "and",
}
TLS_TMPL = {
    "id": "tls-self-signed", "info": {"name": "Self-signed", "severity": "medium"},
    "match": {"protocol": "tls", "port_hints": [443]},
    "matchers": [{"type": "cert_field", "part": "self_signed", "values": [True]}],
}


def test_emit_finding_type_is_template_id_and_severity(tmp_path):
    store = _store(tmp_path)
    kb, run_kb = _kb(tmp_path)
    fake = FakeTransport(responses={
        ("http", "10.10.1.5", 443, "/"): Response("http", status=200, headers={})})
    r = DetectRunner([_t(HSTS_TMPL)], fake, Config(), gate_ok=False)
    r.probe_service("10.10.1.5", 443, "https", store=store, kb=run_kb)
    fs = [f for f in store.findings() if f.type == "http-missing-hsts"]
    assert len(fs) == 1
    assert fs[0].severity == "low" and fs[0].module == "red.detect"
    assert fs[0].target == "10.10.1.5" and "443/tcp" in fs[0].evidence
    kb.close()


def test_writes_web_app_and_tls_cert_and_observation_facts(tmp_path):
    store = _store(tmp_path)
    kb, run_kb = _kb(tmp_path)
    fake = FakeTransport(responses={
        ("http", "10.10.1.5", 443, "/"): Response("http", status=200,
                                                   headers={"server": "nginx"}),
        ("tls", "10.10.1.5", 443): Response("tls", ok=True, tls_protocol="TLSv1.2",
                                            tls_cipher="AES",
                                            cert={"self_signed": True, "subject_cn": "x",
                                                  "issuer": "x", "days_to_expiry": 5})})
    r = DetectRunner([_t(HSTS_TMPL), _t(TLS_TMPL)], fake, Config(), gate_ok=False)
    r.probe_service("10.10.1.5", 443, "https", store=store, kb=run_kb)
    assert run_kb.get_facts("web_app") and run_kb.get_facts("web_app")[0].attributes["server"] == "nginx"
    tls_facts = run_kb.get_facts("tls_cert")
    assert tls_facts and tls_facts[0].attributes["self_signed"] is True
    assert run_kb.get_facts("observation")           # at least one matched observation
    kb.close()


def test_intrusive_template_refused_without_gate(tmp_path):
    store = _store(tmp_path)
    intrusive = dict(HSTS_TMPL, id="intrusive-check", intrusive=True)
    fake = FakeTransport(responses={
        ("http", "10.10.1.5", 443, "/"): Response("http", status=200, headers={})})
    # gate closed -> refused, not executed
    r = DetectRunner([_t(intrusive)], fake, Config(), gate_ok=False)
    r.probe_service("10.10.1.5", 443, "https", store=store)
    assert "intrusive-check" in r.stats.gate_refused
    assert not [f for f in store.findings() if f.type == "intrusive-check"]
    assert fake.calls == []                           # no request even made
    # gate open -> executed
    store2 = _store(tmp_path)
    r2 = DetectRunner([_t(intrusive)], fake, Config(), gate_ok=True)
    r2.probe_service("10.10.1.5", 443, "https", store=store2)
    assert [f for f in store2.findings() if f.type == "intrusive-check"]


def test_per_host_rate_cap_sleeps_between_requests(tmp_path):
    store = _store(tmp_path)
    clock = {"t": 100.0}
    slept = []
    # two templates with DIFFERENT requests -> two groups -> two requests, same host
    t1 = dict(HSTS_TMPL, id="a")
    t2 = dict(HSTS_TMPL, id="b", request={"method": "GET", "path": "/other"})
    fake = FakeTransport(default=Response("http", status=200, headers={}))
    cfg = Config()
    cfg.detect_per_host_interval_seconds = 0.5
    r = DetectRunner([_t(t1), _t(t2)], fake, cfg, gate_ok=False,
                     sleep=lambda s: (slept.append(s), clock.__setitem__("t", clock["t"] + s)),
                     monotonic=lambda: clock["t"])
    r.probe_service("10.10.1.5", 443, "https", store=store)
    assert len(fake.calls) == 2
    assert slept and abs(slept[0] - 0.5) < 1e-6       # waited the interval before #2


def test_per_run_request_budget(tmp_path):
    store = _store(tmp_path)
    t1 = dict(HSTS_TMPL, id="a")
    t2 = dict(HSTS_TMPL, id="b", request={"method": "GET", "path": "/other"})
    fake = FakeTransport(default=Response("http", status=200, headers={}))
    cfg = Config()
    cfg.detect_max_requests = 1
    cfg.detect_per_host_interval_seconds = 0
    r = DetectRunner([_t(t1), _t(t2)], fake, cfg, gate_ok=False)
    r.probe_service("10.10.1.5", 443, "https", store=store)
    assert len(fake.calls) == 1 and r.stats.budget_hit
    assert any(f.type == "skipped" and "budget" in f.detail for f in store.findings())


def test_failed_probe_is_skip_with_reason(tmp_path):
    store = _store(tmp_path)
    fake = FakeTransport(responses={
        ("http", "10.10.1.5", 443, "/"): Response("http", ok=False, error="timeout")})
    r = DetectRunner([_t(HSTS_TMPL)], fake, Config(), gate_ok=False)
    r.probe_service("10.10.1.5", 443, "https", store=store)
    assert any(f.type == "skipped" and "timeout" in f.detail for f in store.findings())


def test_one_template_error_does_not_abort(tmp_path, monkeypatch):
    store = _store(tmp_path)
    # two templates share the SAME request (one group); make eval raise for 'b'
    good = dict(HSTS_TMPL, id="good")
    bad = dict(HSTS_TMPL, id="bad")
    real_eval = runner_mod.evaluate_matchers

    def flaky(resp, t):
        if t.id == "bad":
            raise RuntimeError("boom")
        return real_eval(resp, t)
    monkeypatch.setattr(runner_mod, "evaluate_matchers", flaky)
    fake = FakeTransport(responses={
        ("http", "10.10.1.5", 443, "/"): Response("http", status=200, headers={})})
    r = DetectRunner([_t(good), _t(bad)], fake, Config(), gate_ok=False)
    r.probe_service("10.10.1.5", 443, "https", store=store)   # must not raise
    assert [f for f in store.findings() if f.type == "good"]
