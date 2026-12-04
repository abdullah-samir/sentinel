"""red.cve_verify (E5): nuclei verification flips a candidate to confirmed, the
offline searchsploit lookup adds a public-exploit signal, tools-absent is silent,
scope-lock holds, and the shipped rules fire. Tool layers mocked — no network."""
from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

from core import registry
from core.config import Config
from core.kb import Fact, KnowledgeBase, RunKB, make_key
from core.schema import RunResult
from core.store import Store
from core.triggers import TriggerEngine, load_rules
from plugins.red import cve_verify as cv
from plugins.red.cve_verify import CveVerify

REPO = Path(__file__).resolve().parents[2]


def _ctx(tmp_path, cfg, *, target="10.10.1.0/24", trigger=None):
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=None, log=logging.getLogger("t.cv"))
    return ctx, store


def _seed_vuln(ctx, host="10.10.1.7", port=443, cve="CVE-2021-1234"):
    ctx.kb.add_fact("vuln", {"host": host, "port": port, "cve": cve,
                             "confidence": "high", "kev": False},
                    source_module="blue.vuln_match")


def test_verify_flips_to_confirmed(tmp_path, monkeypatch):
    monkeypatch.setattr(cv, "which", lambda _p: "/usr/bin/nuclei")
    monkeypatch.setattr(cv, "templates_present", lambda _c: True)
    monkeypatch.setattr(cv, "run_verify",
                        lambda cve, url, cfg, *, gate_ok: [{"cve": cve, "severity": "high",
                                                            "template_id": cve}])
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert any(f.type == "vuln_confirmed" and "CONFIRMED" in f.title for f in store.findings())
    # KB vuln fact upgraded: verified=true + higher confidence
    vf = [f for f in ctx.kb.get_facts("vuln") if f.attributes.get("verified")]
    assert vf and vf[0].confidence >= 0.95


def test_verify_no_match_no_finding(tmp_path, monkeypatch):
    monkeypatch.setattr(cv, "which", lambda _p: "/usr/bin/nuclei")
    monkeypatch.setattr(cv, "templates_present", lambda _c: True)
    monkeypatch.setattr(cv, "run_verify", lambda cve, url, cfg, *, gate_ok: [])   # no match
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert not any(f.type == "vuln_confirmed" for f in store.findings())


def test_exploit_lookup_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(cv, "which", lambda _p: None)                 # nuclei absent
    monkeypatch.setattr(cv, "search_cve",
                        lambda cve, cfg: [{"title": "RCE", "edb_id": "50123", "type": "exploit"}])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    ex = [f for f in store.findings() if f.type == "exploit_available"]
    assert ex and "CVE-2021-1234" in ex[0].title
    assert any(f.attributes.get("exploit_available") for f in ctx.kb.get_facts("vuln"))


def test_tools_absent_is_silent_when_triggered(tmp_path, monkeypatch):
    monkeypatch.setattr(cv, "which", lambda _p: None)                 # nuclei absent
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [])        # searchsploit absent
    ctx, store = _ctx(tmp_path, Config(root=tmp_path), target="10.10.1.7",
                      trigger={"rule": "cve-verify-vuln", "port": 443,
                               "options": {"mode": "verify"}, "depth": 1})
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert store.findings() == []                                     # silent, no skip finding


def test_scope_lock_standalone(tmp_path, monkeypatch):
    monkeypatch.setattr(cv, "which", lambda _p: None)
    seen = []
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: seen.append(cve) or
                        [{"title": "x", "edb_id": "1", "type": "exploit"}])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx, host="10.10.1.7")                     # in scope
    ctx.kb.add_fact("vuln", {"host": "8.8.8.8", "port": 443, "cve": "CVE-2000-9999",
                             "in_scope": False}, source_module="blue.vuln_match")
    CveVerify().run(ctx)
    assert "CVE-2021-1234" in seen and "CVE-2000-9999" not in seen   # out-of-scope skipped


def test_shipped_rules_fire_on_vuln():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    f = Fact(run_id="r", kind="vuln",
             key=make_key("vuln", {"host": "10.10.1.7", "port": 443, "cve": "CVE-2021-1234"}),
             attributes={"host": "10.10.1.7", "port": 443, "cve": "CVE-2021-1234", "in_scope": True},
             source_module="blue.vuln_match", confidence=0.6)
    fired = {(t.rule_id, t.options.get("mode")) for t in eng.propose([f], 1)
             if t.module == "red.cve_verify"}
    assert ("cve-verify-vuln", "verify") in fired
    assert ("exploit-lookup-vuln", "exploit") in fired
