"""End-to-end: correlation runs as a TERMINAL pass after the trigger queue
drains, sees triggered facts/findings, emits a chain, writes a chain observation
fact, and NEVER re-triggers. Disabled -> no chain findings (regression)."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from core import orchestrator, registry
from core.config import Config
from core.module import Manifest, Module
from core.vuln.sync import build_cache

REPO = Path(__file__).resolve().parents[2]

NVD = {"vulnerabilities": [
    {"cve": {"id": "CVE-2021-41773",
             "descriptions": [{"lang": "en", "value": "Apache path traversal"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 7.5,
                                                         "baseSeverity": "HIGH"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}}]}
KEV = {"dateReleased": "2026-11-30", "vulnerabilities": [
    {"cveID": "CVE-2021-41773", "dateAdded": "2021-11-05",
     "knownRansomwareCampaignUse": "Known"}]}
EPSS = "#score_date:2026-11-30\ncve,epss,percentile\nCVE-2021-41773,0.9,0.99\n"


class _SvcProducer(Module):
    manifest = Manifest(name="red.vulnproducer", category="red", title="svc",
                        description="emits a versioned service asset")

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        ctx.store.add_asset(
            ip="10.10.1.5", alive=True, kind="host", open_ports=[443],
            ports=[{"port": 443, "proto": "tcp", "service": "https",
                    "product": "Apache httpd", "version": "2.4.49",
                    "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}])


@pytest.fixture
def _registered():
    registry.discover()
    registry._REG[_SvcProducer.manifest.name] = _SvcProducer
    try:
        yield
    finally:
        registry._REG.pop(_SvcProducer.manifest.name, None)


def _setup(tmp_path, **cfg_over):
    (tmp_path / "workflows").mkdir(parents=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "vuln_flow: {steps: [red.vulnproducer]}\n", encoding="utf-8")
    for name in ("triggers.yaml", "correlations.yaml"):
        shutil.copy(REPO / "workflows" / name, tmp_path / "workflows" / name)
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=NVD, epss=EPSS, kev=KEV, now="2026-12-01T00:00:00Z")
    cfg = Config(root=tmp_path)
    cfg.vuln_db_path = str(dbp)
    cfg.vuln_min_confidence = "high"
    cfg.detect_templates_dir = str(tmp_path / "no-detections")
    for k, v in cfg_over.items():
        setattr(cfg, k, v)
    return cfg


def test_terminal_pass_emits_chain_from_triggered_evidence(tmp_path, _registered):
    cfg = _setup(tmp_path)
    store = orchestrator.run_workflow("vuln_flow", "10.10.1.0/24", config=cfg)
    chains = [f for f in store.findings() if "chain" in f.tags]
    assert len(chains) == 1
    c = chains[0]
    assert c.type == "kev_exposed_service"           # the KEV-on-service chain
    assert c.target == "10.10.1.5"
    assert c.severity == "critical"
    assert "rule:kev_exposed_service" in c.tags
    assert "kev-backed" in c.tags
    # it links the real constituent evidence
    assert "blue.vuln_match|vuln|10.10.1.5" in c.evidence
    assert "fact:service:" in c.evidence


def test_chain_is_terminal_not_triggered(tmp_path, _registered):
    cfg = _setup(tmp_path)
    store = orchestrator.run_workflow("vuln_flow", "10.10.1.0/24", config=cfg)
    chain = next(f for f in store.findings() if "chain" in f.tags)
    # correlation is a terminal pass: the chain is NOT a triggered task's output
    assert "triggered" not in chain.tags
    # and it did not spawn another vuln_match run (the CVE is reported once)
    cve = [f for f in store.findings()
           if f.type == "vuln" and "cve:CVE-2021-41773" in f.tags]
    assert len(cve) == 1


def test_disabled_adds_no_chains(tmp_path, _registered):
    cfg = _setup(tmp_path, correlate_enabled=False)
    store = orchestrator.run_workflow("vuln_flow", "10.10.1.0/24", config=cfg)
    assert [f for f in store.findings() if "chain" in f.tags] == []


def test_no_matching_rules_adds_no_findings(tmp_path, _registered):
    # A ruleset present but matching nothing (no service => no join) adds nothing.
    cfg = _setup(tmp_path)
    (tmp_path / "workflows" / "correlations.yaml").write_text("""
rules:
  - id: never
    name: never
    join: host
    severity: critical
    target_from: host
    narrative: ""
    clauses:
      - {select: finding, type: does_not_exist, key: {host: target}}
      - {select: fact, kind: ble_device, key: {host: mac}}
""", encoding="utf-8")
    store = orchestrator.run_workflow("vuln_flow", "10.10.1.0/24", config=cfg)
    assert [f for f in store.findings() if "chain" in f.tags] == []
