"""End-to-end: a discovered service (with version/CPE) + the shipped vuln rule +
a fixture CVE cache -> blue.vuln_match fires via the P1 trigger driver, offline,
with provenance; triggers-off probes nothing. Also: shipped triggers.yaml
load-validates with blue.vuln_match registered."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from core import orchestrator, registry
from core.config import Config
from core.module import Manifest, Module
from core.triggers import load_rules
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


def test_shipped_triggers_validate_with_vuln_match_registered():
    rules = {r.id: r for r in load_rules(Config(root=REPO), registry.discover())}
    assert "vuln-match-service" in rules
    assert rules["vuln-match-service"].run == "blue.vuln_match"


def _setup(tmp_path, **cfg_over):
    (tmp_path / "workflows").mkdir(parents=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "vuln_flow: {steps: [red.vulnproducer]}\n", encoding="utf-8")
    shutil.copy(REPO / "workflows" / "triggers.yaml",
                tmp_path / "workflows" / "triggers.yaml")
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=NVD, epss=EPSS, kev=KEV, now="2026-12-01T00:00:00Z")
    cfg = Config(root=tmp_path)
    cfg.vuln_db_path = str(dbp)
    cfg.vuln_min_confidence = "high"
    # keep detection out of the way: point its templates at an empty dir
    cfg.detect_templates_dir = str(tmp_path / "no-detections")
    for k, v in cfg_over.items():
        setattr(cfg, k, v)
    return cfg


def test_service_triggers_vuln_match(tmp_path, _registered):
    cfg = _setup(tmp_path)
    store = orchestrator.run_workflow("vuln_flow", "10.10.1.0/24", config=cfg)
    vulns = [f for f in store.findings() if f.type == "vuln"]
    assert vulns, "expected a triggered vuln finding"
    f = vulns[0]
    assert f.target == "10.10.1.5"
    assert any(t == "cve:CVE-2021-41773" for t in f.tags)
    assert "kev" in f.tags
    assert "triggered" in f.tags and "rule:vuln-match-service" in f.tags


def test_triggers_off_no_vuln_match(tmp_path, _registered):
    cfg = _setup(tmp_path, triggers_enabled=False)
    store = orchestrator.run_workflow("vuln_flow", "10.10.1.0/24", config=cfg)
    assert not [f for f in store.findings() if f.type == "vuln"]


def test_no_double_report_triggered_then_planned(tmp_path, _registered):
    # vuln_audit-style: producer + planned vuln_match step, with triggers ON the
    # service also triggers vuln_match -> the in-run dedup keeps findings single.
    (tmp_path / "workflows").mkdir(parents=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "vuln_flow2: {steps: [red.vulnproducer, blue.vuln_match]}\n", encoding="utf-8")
    shutil.copy(REPO / "workflows" / "triggers.yaml",
                tmp_path / "workflows" / "triggers.yaml")
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=NVD, epss=EPSS, kev=KEV, now="2026-12-01T00:00:00Z")
    cfg = Config(root=tmp_path)
    cfg.vuln_db_path = str(dbp)
    cfg.vuln_min_confidence = "high"
    store = orchestrator.run_workflow("vuln_flow2", "10.10.1.0/24", config=cfg)
    cve_findings = [f for f in store.findings()
                    if f.type == "vuln" and "cve:CVE-2021-41773" in f.tags]
    assert len(cve_findings) == 1          # not double-reported
