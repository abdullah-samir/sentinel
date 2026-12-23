"""End-to-end: a discovered service fact + the shipped trigger rules + a mocked
transport -> red.detect fires via the P1 trigger driver, with provenance and
bounded by P1 budgets. Also: the shipped triggers.yaml load-validates now that
red.detect is registered."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from core import orchestrator, registry
from core.config import Config
from core.detect.match import Response
from core.detect.transport import FakeTransport
from core.events import EventBus
from core.module import Manifest, Module
from core.triggers import load_rules
from plugins.red import detect as detect_mod


@pytest.fixture(autouse=True)
def _fixed_interfaces(monkeypatch):
    """The machine the tests run on may itself hold one of the addresses used here."""
    import core.scope as scope
    monkeypatch.setattr(scope, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(scope, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


REPO = Path(__file__).resolve().parents[2]


class _ServiceProducer(Module):
    manifest = Manifest(name="red.svcproducer", category="red", title="Svc",
                        description="emits a web service asset")

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        ctx.store.add_asset(ip="10.77.1.5", alive=True, kind="host", open_ports=[443],
                            ports=[{"port": 443, "proto": "tcp", "service": "https"}])


@pytest.fixture
def _registered():
    registry.discover()
    registry._REG[_ServiceProducer.manifest.name] = _ServiceProducer
    try:
        yield
    finally:
        registry._REG.pop(_ServiceProducer.manifest.name, None)


def test_shipped_triggers_validate_with_detect_registered():
    rules = load_rules(Config(root=REPO), registry.discover())
    by_id = {r.id: r for r in rules}
    assert {"detect-web-service", "detect-tls-service"} <= set(by_id)
    assert by_id["detect-web-service"].run == "red.detect"
    assert by_id["detect-tls-service"].run == "red.detect"


def _fake_transport():
    good_tls = Response("tls", ok=True, tls_protocol="TLSv1.3",
                        tls_cipher="TLS_AES_256_GCM_SHA384",
                        cert={"self_signed": False, "days_to_expiry": 200,
                              "subject_cn": "box", "issuer": "GoodCA",
                              "not_after": "Jan 1 00:00:00 2030 GMT"})
    return FakeTransport(responses={
        ("http", "10.77.1.5", 443, "/"): Response("http", status=200, headers={}),
        ("http",): Response("http", status=200, headers={}, body=""),
        ("tls",): good_tls,
    })


def test_service_fact_triggers_detect_through_orchestrator(tmp_path, _registered,
                                                           monkeypatch):
    # config root = tmp; bring the real triggers.yaml + point at real templates
    (tmp_path / "workflows").mkdir(parents=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "probe_flow: {steps: [red.svcproducer]}\n", encoding="utf-8")
    shutil.copy(REPO / "workflows" / "triggers.yaml",
                tmp_path / "workflows" / "triggers.yaml")
    cfg = Config(root=tmp_path)
    cfg.detect_templates_dir = str(REPO / "detections")
    cfg.detect_per_host_interval_seconds = 0

    fake = _fake_transport()
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)

    bus = EventBus()
    queued = []
    bus.subscribe("trigger_queued", lambda t, p: queued.append(p))

    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg, events=bus)

    # red.detect was triggered against the discovered host:port
    detect_q = [q for q in queued if q["module"] == "red.detect"]
    assert detect_q and detect_q[0]["target"] == "10.77.1.5" and detect_q[0]["port"] == 443
    # it probed via the mocked transport (no real network) and emitted findings
    assert any(c["host"] == "10.77.1.5" for c in fake.calls)
    detect_findings = [f for f in store.findings() if f.module == "red.detect"
                       and f.type.startswith("http-")]
    assert detect_findings, "expected at least one http detection finding"
    # P1 provenance stamped on triggered findings (rule + depth) + detect tag
    f = detect_findings[0]
    assert "triggered" in f.tags and "rule:detect-web-service" in f.tags
    assert "detect" in f.tags


def test_triggers_off_no_detection(tmp_path, _registered, monkeypatch):
    (tmp_path / "workflows").mkdir(parents=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "probe_flow: {steps: [red.svcproducer]}\n", encoding="utf-8")
    shutil.copy(REPO / "workflows" / "triggers.yaml",
                tmp_path / "workflows" / "triggers.yaml")
    cfg = Config(root=tmp_path)
    cfg.triggers_enabled = False
    cfg.detect_templates_dir = str(REPO / "detections")
    fake = _fake_transport()
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)

    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg)
    assert fake.calls == []                                   # no detection fired
    assert not [f for f in store.findings() if f.module == "red.detect"]
