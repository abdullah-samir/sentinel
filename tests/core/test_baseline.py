"""Baseline + change detection (S5): compute_changes diffs + the terminal pass
over fixture runs. Offline; deterministic."""
from __future__ import annotations

import logging
from types import SimpleNamespace

from core.baseline import compute_changes, run_baseline
from core.config import Config
from core.schema import RunResult
from core.store import Store


def _asset(ip, open_ports=None, ports=None):
    a = {"ip": ip, "open_ports": open_ports or []}
    if ports:
        a["ports"] = ports
    return a


def _finding(module, type, target, title="t", tags=None, severity="high"):
    return {"module": module, "type": type, "target": target, "title": title,
            "severity": severity, "evidence": "", "tags": tags or []}


def _run(run_id, started, *, assets=None, findings=None, workflow="vuln_audit",
         target="10.10.1.0/24"):
    return {"run_id": run_id, "workflow": workflow, "target": target,
            "started_at": started, "assets": assets or [], "findings": findings or []}


# --- pure diff -------------------------------------------------------------
def test_first_run_has_no_changes():
    cur = _run("r2", "2026-01-02", assets=[_asset("10.10.1.5", [80])])
    s = compute_changes(cur, None)
    assert s["has_previous"] is False
    assert s["new_hosts"] == [] and s["new_services"] == []


def test_new_host_and_service():
    prev = _run("r1", "2026-01-01", assets=[_asset("10.10.1.5", [80])])
    cur = _run("r2", "2026-01-02",
               assets=[_asset("10.10.1.5", [80, 443]), _asset("10.10.1.9", [22])])
    s = compute_changes(cur, prev)
    assert s["new_hosts"] == ["10.10.1.9"]
    assert {"host": "10.10.1.5", "port": "443"} in s["new_services"]
    assert {"host": "10.10.1.9", "port": "22"} in s["new_services"]


def test_changed_version():
    prev = _run("r1", "2026-01-01",
                assets=[_asset("10.10.1.5", [80], ports=[{"port": 80, "product": "Apache", "version": "2.4.49"}])])
    cur = _run("r2", "2026-01-02",
               assets=[_asset("10.10.1.5", [80], ports=[{"port": 80, "product": "Apache", "version": "2.4.58"}])])
    s = compute_changes(cur, prev)
    assert len(s["changed_versions"]) == 1
    cv = s["changed_versions"][0]
    assert cv["from"] == "Apache 2.4.49" and cv["to"] == "Apache 2.4.58"


def test_new_vuln_kev_chain_and_resolved():
    prev = _run("r1", "2026-01-01", findings=[
        _finding("blue.vuln_match", "vuln", "10.10.1.7", "old CVE",
                 tags=["vuln", "cve:CVE-2019-0001"])])
    cur = _run("r2", "2026-01-02", findings=[
        _finding("blue.vuln_match", "vuln", "10.10.1.5", "KEV CVE",
                 tags=["vuln", "kev", "cve:CVE-2021-41773"]),
        _finding("core.correlate", "kev_exposed_service", "10.10.1.5",
                 "chain", tags=["chain", "rule:kev_exposed_service"], severity="critical")])
    s = compute_changes(cur, prev)
    assert len(s["new_vulns"]) == 1 and s["new_vulns"][0]["kev"] is True
    assert len(s["new_kev"]) == 1
    assert len(s["new_chains"]) == 1
    assert len(s["resolved_vulns"]) == 1 and "old CVE" in s["resolved_vulns"][0]["title"]


# --- terminal pass ---------------------------------------------------------
def _ctx(tmp_path, cfg, run, **over):
    store = Store(run, tmp_path / f"{run.run_id}.json")
    ctx = SimpleNamespace(config=cfg, store=store, log=logging.getLogger("t.bl"), **over)
    return ctx, store


def _write_prior(cfg, tmp_path):
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    import json
    prior = _run("r1", "2026-01-01T00:00:00Z", assets=[_asset("10.10.1.5", [80])])
    (cfg.results_dir / "r1.json").write_text(json.dumps(prior), encoding="utf-8")


def test_terminal_pass_emits_changes(tmp_path):
    cfg = Config(root=tmp_path)
    _write_prior(cfg, tmp_path)
    run = RunResult(run_id="r2", workflow="vuln_audit", target="10.10.1.0/24",
                    started_at="2026-01-02T00:00:00Z")
    ctx, store = _ctx(tmp_path, cfg, run)
    # current has a new host
    store.add_asset(ip="10.10.1.5", open_ports=[80])
    store.add_asset(ip="10.10.1.9", open_ports=[22])
    run_baseline(ctx)
    types = {f.type for f in store.findings()}
    assert "change_new_host" in types
    assert all(f.severity == "info" for f in store.findings()
               if f.type.startswith("change_"))
    assert store.get("baseline")["has_previous"] is True


def test_first_run_emits_nothing(tmp_path):
    cfg = Config(root=tmp_path)
    run = RunResult(run_id="r1", workflow="vuln_audit", target="10.10.1.0/24",
                    started_at="2026-01-01T00:00:00Z")
    ctx, store = _ctx(tmp_path, cfg, run)
    store.add_asset(ip="10.10.1.5", open_ports=[80])
    run_baseline(ctx)
    assert [f for f in store.findings() if f.type.startswith("change_")] == []


def test_disabled_is_noop(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.baseline_enabled = False
    _write_prior(cfg, tmp_path)
    run = RunResult(run_id="r2", workflow="vuln_audit", target="10.10.1.0/24",
                    started_at="2026-01-02T00:00:00Z")
    ctx, store = _ctx(tmp_path, cfg, run)
    store.add_asset(ip="10.10.1.9", open_ports=[22])
    run_baseline(ctx)
    assert store.findings() == []
    assert store.get("baseline") is None
