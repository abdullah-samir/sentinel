"""blue.vuln_match: offline CVE matching, bounding (cap + rollup), the single
no-DB info finding, provable no-network, and in-run dedup. Fixture cache only."""
from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from core.vuln.sync import build_cache
from plugins.blue import vuln_match as vm_mod
from plugins.blue.vuln_match import VulnMatch

NVD = {"vulnerabilities": [
    {"cve": {"id": "CVE-KEV-1", "descriptions": [{"lang": "en", "value": "kev bug"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 7.5,
                                                         "baseSeverity": "HIGH"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
    {"cve": {"id": "CVE-HIEPSS", "descriptions": [{"lang": "en", "value": "hot"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 5.0,
                                                         "baseSeverity": "MEDIUM"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
    {"cve": {"id": "CVE-LOW", "descriptions": [{"lang": "en", "value": "meh"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 3.0,
                                                         "baseSeverity": "LOW"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
]}
EPSS = ("#score_date:2026-11-30\ncve,epss,percentile\n"
        "CVE-KEV-1,0.05000,0.40000\nCVE-HIEPSS,0.80000,0.99000\nCVE-LOW,0.00100,0.10000\n")
KEV = {"dateReleased": "2026-11-30", "vulnerabilities": [
    {"cveID": "CVE-KEV-1", "dateAdded": "2021-11-05",
     "knownRansomwareCampaignUse": "Known"}]}


def _cache(tmp_path):
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=NVD, epss=EPSS, kev=KEV, now="2026-12-01T00:00:00Z")
    return dbp


def _ctx(tmp_path, cfg, *, assets=(), target="10.0.0.5", trigger=None, kb=True):
    run = RunResult(run_id="r1", workflow="vuln_audit", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    for a in assets:
        store.add_asset(**a)
    run_kb = None
    kbobj = None
    if kb:
        kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
        run_kb = RunKB(kbobj, "r1")
    ctx = SimpleNamespace(target=target, workflow="vuln_audit", config=cfg, store=store,
                          kb=run_kb, trigger=trigger, log=logging.getLogger("t.vuln"))
    return ctx, store, kbobj


def _cfg(tmp_path, dbp, **over):
    cfg = Config(root=tmp_path)
    cfg.vuln_db_path = str(dbp)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


HTTP_ASSET = {"ip": "10.0.0.5", "alive": True, "open_ports": [443],
              "ports": [{"port": 443, "proto": "tcp", "service": "http",
                         "product": "Apache httpd", "version": "2.4.49",
                         "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}


def test_registered_manifest():
    assert "blue.vuln_match" in registry.discover()
    m = registry.discover()["blue.vuln_match"].manifest
    assert m.consumes == ["service"] and m.produces == ["vuln"]
    assert m.offensive is False and not m.requires_hw


def test_missing_db_single_info_finding(tmp_path):
    cfg = _cfg(tmp_path, tmp_path / "absent.sqlite")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    VulnMatch().run(ctx)                         # invoked twice -> still ONE finding
    nodb = [f for f in store.findings() if f.title == "No local vulnerability database"]
    assert len(nodb) == 1 and "vuln-sync" in nodb[0].detail
    kb.close()


NOVER_ASSET = {"ip": "10.0.0.6", "alive": True, "open_ports": [22],
               "ports": [{"port": 22, "proto": "tcp", "service": "ssh",
                          "product": "", "version": "", "cpe": ""}]}


def test_no_version_services_emit_one_visibility_finding(tmp_path):
    # Services with no version/CPE (recon ran without -sV): instead of a silent
    # empty result, emit ONE info finding explaining the gap.
    cfg = _cfg(tmp_path, _cache(tmp_path))
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[NOVER_ASSET])
    VulnMatch().run(ctx)
    note = [f for f in store.findings()
            if f.title == "CVE matching had no service versions to work with"]
    assert len(note) == 1 and "no-version" in note[0].tags
    assert "-sV" in note[0].detail
    assert not [f for f in store.findings() if f.type == "vuln"]
    kb.close()


def test_matched_services_suppress_the_no_version_note(tmp_path):
    # When at least one service matches, the no-version note is NOT emitted.
    cfg = _cfg(tmp_path, _cache(tmp_path))
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET, NOVER_ASSET])
    VulnMatch().run(ctx)
    assert [f for f in store.findings() if f.type == "vuln"]
    assert not [f for f in store.findings()
                if f.title == "CVE matching had no service versions to work with"]
    kb.close()


def test_matches_and_enriches_with_cvss_epss_kev(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    vulns = [f for f in store.findings() if f.type == "vuln"]
    assert {t for f in vulns for t in f.tags if t.startswith("cve:")}
    kev = [f for f in vulns if "kev" in f.tags]
    assert kev and kev[0].title.startswith("CVE-KEV-1 [KEV]")
    assert "vuln data as of" in kev[0].evidence and "NVD 2026-12-01" in kev[0].evidence
    # vuln facts written for dedup
    assert kb.get_facts("r1", "vuln") if False else RunKB(kb, "r1").get_facts("vuln")
    kb.close()


def test_prioritization_order_kev_first(tmp_path):
    # thresholds at 0 so all three surface individually and we can read the order
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high",
               vuln_epss_threshold=0.0, vuln_cvss_threshold=0.0,
               vuln_max_findings_per_service=10)
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    ranks = {}
    for f in store.findings():
        if f.type != "vuln":
            continue
        cve = next((t.split(":", 1)[1] for t in f.tags if t.startswith("cve:")), "")
        rank = next((int(t.split(":", 1)[1]) for t in f.tags if t.startswith("rank:")), 0)
        ranks[cve] = rank
    # KEV-1 (kev) ranks above HIEPSS (epss .8) above LOW
    assert ranks["CVE-KEV-1"] < ranks["CVE-HIEPSS"] < ranks["CVE-LOW"]
    kb.close()


def test_per_service_cap_and_rollup(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high",
               vuln_max_findings_per_service=1, vuln_epss_threshold=0.0,
               vuln_cvss_threshold=0.0)   # everything surfaces -> cap forces rollup
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    individual = [f for f in store.findings() if f.type == "vuln"]
    rollup = [f for f in store.findings() if f.type == "vuln_rollup"]
    assert len(individual) == 1                  # capped
    assert len(rollup) == 1 and "additional lower-priority" in rollup[0].title
    assert "count:2" in rollup[0].tags
    kb.close()


def test_in_run_dedup_same_host_port(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    n1 = len([f for f in store.findings() if f.type == "vuln"])
    VulnMatch().run(ctx)                          # second pass: host:port already matched
    n2 = len([f for f in store.findings() if f.type == "vuln"])
    assert n1 > 0 and n2 == n1                    # no duplicates
    kb.close()


def test_triggered_filters_to_host_port(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    two_ports = dict(HTTP_ASSET)
    two_ports = {"ip": "10.0.0.5", "alive": True, "open_ports": [443, 22],
                 "ports": [HTTP_ASSET["ports"][0],
                           {"port": 22, "proto": "tcp", "service": "ssh",
                            "product": "OpenSSH", "version": "9.2"}]}
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[two_ports],
                          trigger={"port": 443, "options": {}, "depth": 1})
    VulnMatch().run(ctx)
    # only the 443 service was matched (22 has no matching CVE anyway, but assert
    # the matcher only looked at 443 by checking every finding's port tag)
    for f in store.findings():
        if f.type == "vuln":
            assert "port:443" in f.tags
    kb.close()


def test_no_network_access(tmp_path, monkeypatch):
    """Structural offline guarantee: poison socket so ANY network use raises."""
    import socket
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])

    def _boom(*a, **k):
        raise AssertionError("vuln_match attempted network I/O")
    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    VulnMatch().run(ctx)                          # must complete with no socket use
    assert [f for f in store.findings() if f.type == "vuln"]
    kb.close()
