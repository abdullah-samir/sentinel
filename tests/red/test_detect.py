"""red.detect plugin: availability, target resolution (triggered + standalone
from KB), skip-with-reason, and fact/finding emission via an injected
FakeTransport (zero real network)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.detect.match import Response
from core.detect.transport import FakeTransport
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from plugins.red import detect as detect_mod

HSTS = """
id: http-missing-hsts
info: {name: Missing HSTS, severity: low}
match: {protocol: http, port_hints: [443]}
request: {method: GET, path: /}
matchers:
  - {type: status, values: [200]}
  - {type: header, part: strict-transport-security, negative: true}
matchers_condition: and
"""


@pytest.fixture
def templates_dir(tmp_path):
    d = tmp_path / "det"
    d.mkdir()
    (d / "hsts.yaml").write_text(HSTS, encoding="utf-8")
    return d


def _ctx(tmp_path, cfg, *, target="10.10.1.5", trigger=None):
    run = RunResult(run_id="r1", workflow="web_audit", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    run_kb = RunKB(kb, "r1")
    import logging
    ctx = SimpleNamespace(target=target, workflow="web_audit", config=cfg,
                          store=store, kb=run_kb, trigger=trigger,
                          log=logging.getLogger("test.detect"))
    return ctx, store, kb, run_kb


def _cfg(templates_dir):
    cfg = Config()
    cfg.detect_templates_dir = str(templates_dir)
    cfg.detect_per_host_interval_seconds = 0
    return cfg


def test_is_available_with_httpx():
    ok, _ = detect_mod.Detect().is_available(SimpleNamespace(config=Config()))
    assert ok is True


def test_registered():
    assert "red.detect" in registry.discover()
    cls = registry.discover()["red.detect"]
    assert cls.manifest.consumes == ["service"]
    assert set(cls.manifest.produces) == {"web_app", "tls_cert", "observation"}
    assert cls.manifest.offensive is False


def test_triggered_probes_supplied_host_port(tmp_path, templates_dir, monkeypatch):
    cfg = _cfg(templates_dir)
    fake = FakeTransport(responses={
        ("http", "10.10.1.5", 443, "/"): Response("http", status=200, headers={})})
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)
    ctx, store, kb, _ = _ctx(tmp_path, cfg,
                             trigger={"port": 443, "options": {"service": "https"},
                                      "depth": 1, "rule": "r"})
    detect_mod.Detect().run(ctx)
    assert any(c["host"] == "10.10.1.5" and c["port"] == 443 for c in fake.calls)
    assert [f for f in store.findings() if f.type == "http-missing-hsts"]
    kb.close()


def test_standalone_reads_services_from_kb(tmp_path, templates_dir, monkeypatch):
    cfg = _cfg(templates_dir)
    fake = FakeTransport(responses={
        ("http", "10.10.1.9", 443, "/"): Response("http", status=200, headers={})})
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)
    # Launch target is the /24 that CONTAINS the KB service host, so scope-lock
    # permits the active probe (detect never probes a host outside the launch scope).
    ctx, store, kb, run_kb = _ctx(tmp_path, cfg, target="10.10.1.0/24", trigger=None)
    run_kb.add_fact("service", {"host": "10.10.1.9", "port": 443, "name": "https"})
    detect_mod.Detect().run(ctx)
    assert any(c["host"] == "10.10.1.9" for c in fake.calls)
    kb.close()


def test_standalone_skips_out_of_scope_kb_host(tmp_path, templates_dir, monkeypatch):
    # A service fact for a host OUTSIDE the launch target (e.g. one a passive sensor
    # observed) is never actively probed unless a sensor marked it in_scope.
    cfg = _cfg(templates_dir)
    fake = FakeTransport(responses={
        ("http", "8.8.8.8", 443, "/"): Response("http", status=200, headers={})})
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)
    ctx, store, kb, run_kb = _ctx(tmp_path, cfg, target="10.10.1.0/24", trigger=None)
    run_kb.add_fact("service", {"host": "8.8.8.8", "port": 443, "name": "https"})
    detect_mod.Detect().run(ctx)
    assert not any(c["host"] == "8.8.8.8" for c in fake.calls)
    # but the same host passes once a sensor vouches it is in scope
    run_kb.add_fact("service", {"host": "8.8.8.8", "port": 443, "name": "https",
                                "in_scope": True})
    detect_mod.Detect().run(ctx)
    assert any(c["host"] == "8.8.8.8" for c in fake.calls)
    kb.close()


def test_no_services_and_no_port_skips_with_reason(tmp_path, templates_dir, monkeypatch):
    cfg = _cfg(templates_dir)
    monkeypatch.setattr(detect_mod, "build_transport",
                        lambda config: FakeTransport())
    ctx, store, kb, _ = _ctx(tmp_path, cfg, trigger=None)   # empty KB, no trigger
    detect_mod.Detect().run(ctx)
    skips = [f for f in store.findings() if f.type == "skipped"]
    assert skips and "does not port-scan" in skips[0].detail
    kb.close()


def test_no_templates_skips(tmp_path, monkeypatch):
    cfg = Config()
    cfg.detect_templates_dir = str(tmp_path / "empty")   # missing dir -> no templates
    monkeypatch.setattr(detect_mod, "build_transport",
                        lambda config: FakeTransport())
    ctx, store, kb, _ = _ctx(tmp_path, cfg,
                             trigger={"port": 443, "options": {}, "depth": 1})
    detect_mod.Detect().run(ctx)
    assert any(f.type == "skipped" and "no detection templates" in f.detail
               for f in store.findings())
    kb.close()
