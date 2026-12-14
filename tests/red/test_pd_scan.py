"""red.pd_scan (S4): availability/silence, tool orchestration + parsing, CVE
mapping, scope-lock fail-closed, rate/request bounds, intrusive-gate, dedup with
vuln_match. All tool calls mocked with fixture JSONL — zero network."""
from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

from core import registry
from core.config import Config
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from plugins.red import pd_scan as pd
from plugins.red.pd_scan import PdScan

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "pd"
_H = (FIX / "httpx.jsonl").read_text(encoding="utf-8")
_T = (FIX / "tlsx.jsonl").read_text(encoding="utf-8")
_N = (FIX / "nuclei.jsonl").read_text(encoding="utf-8")
_NA = (FIX / "naabu.jsonl").read_text(encoding="utf-8")


def _ctx(tmp_path, cfg, *, target="10.10.1.0/24", trigger=None, run_id="r1"):
    run = RunResult(run_id=run_id, workflow="asset_discovery", target=target, started_at="t")
    store = Store(run, tmp_path / f"{run_id}.json")
    kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
    ctx = SimpleNamespace(target=target, workflow="asset_discovery", config=cfg,
                          store=store, kb=RunKB(kbobj, run_id), trigger=trigger,
                          log=logging.getLogger("t.pd"))
    return ctx, store


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


def _seed_templates(cfg):
    d = pd.templates_dir(cfg)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cve.yaml").write_text("id: x\n", encoding="utf-8")


def _mock_tools(monkeypatch, calls):
    monkeypatch.setattr(pd, "which", lambda _p: "/usr/bin/tool")

    def fake_exec(args, *, timeout):
        calls.append(args)
        b = args[0]
        if b == "httpx":
            return (0, _H)
        if b == "tlsx":
            return (0, _T)
        if b == "nuclei":
            return (0, _N)
        if b == "naabu":
            return (0, _NA)
        return (1, "")
    monkeypatch.setattr(pd, "_exec", fake_exec)


def _add_service(ctx, host, port, name, **attrs):
    ctx.kb.add_fact("service", {"host": host, "port": port, "proto": "tcp",
                                "name": name, **attrs}, source_module="red.recon_nmap")


# --- availability / silence ------------------------------------------------
def test_registered_manifest():
    mods = registry.discover()
    assert "red.pd_scan" in mods
    m = mods["red.pd_scan"].manifest
    assert m.category == "red" and m.offensive is False
    assert "service" in m.consumes
    assert set(["web_app", "tls_cert", "vuln"]).issubset(set(m.produces))


def test_is_available_always_true(tmp_path):
    ctx, _ = _ctx(tmp_path, _cfg(tmp_path))
    assert PdScan().is_available(ctx) == (True, "")


def test_standalone_without_tools_emits_single_skip(tmp_path, monkeypatch):
    monkeypatch.setattr(pd, "which", lambda _p: None)   # no binaries
    ctx, store = _ctx(tmp_path, _cfg(tmp_path))
    PdScan().run(ctx)
    skips = [f for f in store.findings() if f.type == "skipped"]
    assert len(skips) == 1 and "nuclei" in skips[0].detail or "httpx" in skips[0].detail


def test_triggered_without_tools_is_silent(tmp_path, monkeypatch):
    monkeypatch.setattr(pd, "which", lambda _p: None)
    ctx, store = _ctx(tmp_path, _cfg(tmp_path),
                      trigger={"port": 8443, "options": {}}, target="10.10.1.5")
    PdScan().run(ctx)
    assert store.findings() == []          # byte-identical: nothing added


# --- full probe + parsing + CVE mapping ------------------------------------
def test_standalone_probe_emits_facts_and_findings(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.10.1.5", 8443, "https")
    PdScan().run(ctx)

    ftypes = {f.type for f in store.findings()}
    assert "web_fingerprint" in ftypes
    assert "tls_expired" in ftypes
    assert any(f.type == "vuln" and "cve:CVE-2021-41773" in (f.tags or [])
               for f in store.findings())
    # facts recorded in the KB
    assert ctx.kb.get_facts("web_app")
    assert ctx.kb.get_facts("tls_cert")
    assert any(v.attributes.get("cve") == "CVE-2021-41773"
               for v in ctx.kb.get_facts("vuln"))


# --- scope-lock fail-closed ------------------------------------------------
def test_scope_lock_runs_only_in_scope(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg, target="10.10.1.0/24")
    _add_service(ctx, "10.10.1.5", 8443, "https")            # in scope
    _add_service(ctx, "10.20.0.9", 443, "https")             # out of scope, not marked
    PdScan().run(ctx)

    probed = " ".join(" ".join(c) for c in calls)
    assert "10.10.1.5" in probed
    assert "10.20.0.9" not in probed                         # fail-closed refusal


def test_passive_in_scope_mark_allows_probe(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg, target="10.10.1.0/24")
    _add_service(ctx, "10.99.0.2", 8443, "https", in_scope=True)   # outside CIDR but marked
    PdScan().run(ctx)
    assert "10.99.0.2" in " ".join(" ".join(c) for c in calls)


# --- bounds ----------------------------------------------------------------
def test_request_cap(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, pd_max_requests=1)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.10.1.5", 80, "http")
    _add_service(ctx, "10.10.1.5", 8443, "https")
    PdScan().run(ctx)
    httpx_calls = [c for c in calls if c[0] == "httpx"]
    assert len(httpx_calls) == 1                             # capped to pd_max_requests


def test_rate_limit_passed_through(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, pd_rate_limit=7)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.10.1.5", 8443, "https")
    PdScan().run(ctx)
    nuclei = [c for c in calls if c[0] == "nuclei"][0]
    assert "-rate-limit" in nuclei and "7" in nuclei


# --- intrusive gate --------------------------------------------------------
def test_intrusive_excluded_without_gate(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, authorized_lab=False)       # explicit opt-out closes the gate
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.10.1.5", 8443, "https")
    PdScan().run(ctx)
    nuclei = [c for c in calls if c[0] == "nuclei"][0]
    assert "-exclude-tags" in nuclei


def test_intrusive_allowed_with_gate(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, authorized_lab=True)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.10.1.5", 8443, "https")
    PdScan().run(ctx)
    nuclei = [c for c in calls if c[0] == "nuclei"][0]
    assert "-exclude-tags" not in nuclei


# --- dedup with vuln_match -------------------------------------------------
def test_vuln_dedup_with_existing_finding(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg)
    # a prior vuln finding for the same CVE (as blue.vuln_match would emit)
    store.add_finding(module="blue.vuln_match", type="vuln", severity="high",
                      target="10.10.1.5", title="CVE-2021-41773",
                      tags=["vuln", "cve:CVE-2021-41773"])
    _add_service(ctx, "10.10.1.5", 8443, "https")
    PdScan().run(ctx)
    cve_findings = [f for f in store.findings()
                    if f.type == "vuln" and "cve:CVE-2021-41773" in (f.tags or [])]
    assert len(cve_findings) == 1                            # pd_scan did not duplicate
