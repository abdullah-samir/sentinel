"""Scan Engine v4 E2 — universal live-host + version feeding and KB provenance.

Passive sensors mark discovered host/service facts in_scope; the shipped
triggers then (a) actively recon an in-scope discovered host and (b) match any
versioned service against the offline CVE cache — all scope-locked, no network.
Provenance accumulates the set of contributing source modules and bumps
confidence (bounded) when independent sources agree.
"""
from __future__ import annotations

from pathlib import Path

from core import registry
from core.config import Config
from core.kb import KnowledgeBase
from core.triggers import (TriggerEngine, load_rules, rule_matches,
                           scope_lock_ok)

REPO = Path(__file__).resolve().parents[2]
SHIPPED = REPO / "workflows" / "triggers.yaml"


def _rules():
    registry.discover()
    return load_rules(Config(root=REPO), set(registry.all_modules()), path=SHIPPED)


def _host(ip, in_scope, source="blue.passive_intel"):
    from core.kb import Fact, make_key
    attrs = {"ip": ip, "in_scope": in_scope}
    return Fact(run_id="r", kind="host", key=make_key("host", attrs),
                attributes=attrs, source_module=source, confidence=0.6)


# --------------------------- recon-on-discovered-host ----------------------
def test_inscope_discovered_host_triggers_recon():
    eng = TriggerEngine(_rules())
    tasks = eng.propose([_host("10.10.1.7", True)], depth=1)
    recon = [t for t in tasks if t.rule_id == "recon-discovered-host"]
    assert len(recon) == 1
    assert recon[0].module == "red.recon_nmap" and recon[0].target == "10.10.1.7"


def test_out_of_scope_observed_host_never_triggers_recon():
    eng = TriggerEngine(_rules())
    # A passively-observed external host marked in_scope=false must not match.
    tasks = eng.propose([_host("8.8.8.8", False)], depth=1)
    assert [t for t in tasks if t.rule_id == "recon-discovered-host"] == []


def test_recon_host_rule_is_scope_locked_fail_closed():
    # Even if a sensor mislabels an out-of-scope host in_scope=true, the engine's
    # fail-closed scope-lock rejects a recon task whose target is outside the
    # run's launch CIDR.
    ok, _ = scope_lock_ok("8.8.8.8", "10.10.1.0/24")
    assert ok is False
    ok2, _ = scope_lock_ok("10.10.1.7", "10.10.1.0/24")
    assert ok2 is True


def test_recon_host_rule_does_not_match_recon_own_facts():
    # recon's own host facts carry no in_scope marker -> no self-loop / re-scan.
    eng = TriggerEngine(_rules())
    from core.kb import Fact, make_key
    attrs = {"ip": "10.10.1.7", "open_ports": [22, 80]}       # recon-style, no in_scope
    f = Fact(run_id="r", kind="host", key=make_key("host", attrs),
             attributes=attrs, source_module="red.recon_nmap", confidence=0.8)
    assert [t for t in eng.propose([f], 1) if t.rule_id == "recon-discovered-host"] == []


# --------------------------- passive version -> CVE ------------------------
def test_passive_versioned_service_feeds_vuln_match():
    eng = TriggerEngine(_rules())
    from core.kb import Fact, make_key
    # A service fact with a product/version discovered passively (e.g. Zeek
    # software.log) must trigger the offline CVE matcher with no active probing.
    attrs = {"host": "10.10.1.7", "port": 22, "name": "ssh",
             "product": "OpenSSH", "version": "7.2", "in_scope": True}
    f = Fact(run_id="r", kind="service", key=make_key("service", attrs),
             attributes=attrs, source_module="blue.passive_intel", confidence=0.7)
    tasks = eng.propose([f], depth=1)
    assert any(t.module == "blue.vuln_match" and t.rule_id == "vuln-match-service"
               for t in tasks)


# --------------------------- KB provenance ---------------------------------
def test_provenance_single_source_recorded_no_bump(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    f = kb.add_fact("r", "host", {"ip": "10.0.0.1"}, source_module="red.recon_nmap",
                    confidence=0.6)
    assert f.attributes["sources"] == ["red.recon_nmap"]
    assert f.confidence == 0.6                      # one source -> no corroboration bump


def test_provenance_two_sources_union_and_confidence_bump(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    kb.add_fact("r", "host", {"ip": "10.0.0.1"}, source_module="red.recon_nmap",
                confidence=0.6)
    f = kb.add_fact("r", "host", {"ip": "10.0.0.1"}, source_module="blue.passive_intel",
                    confidence=0.6)
    assert f.attributes["sources"] == ["blue.passive_intel", "red.recon_nmap"]  # sorted
    assert f.confidence > 0.6 and f.confidence <= 0.99     # bounded corroboration bump


def test_provenance_same_source_twice_no_double_bump(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    kb.add_fact("r", "host", {"ip": "10.0.0.1"}, source_module="red.recon_nmap",
                confidence=0.6)
    f = kb.add_fact("r", "host", {"ip": "10.0.0.1"}, source_module="red.recon_nmap",
                    confidence=0.6)
    assert f.attributes["sources"] == ["red.recon_nmap"]
    assert f.confidence == 0.6                      # same source again -> no bump


def test_provenance_bump_is_bounded_below_one(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    for i, src in enumerate(["red.recon_nmap", "blue.passive_intel", "blue.ids_monitor",
                             "blue.kismet_monitor", "red.pd_scan"]):
        kb.add_fact("r", "host", {"ip": "10.0.0.1"}, source_module=src, confidence=0.95)
    f = kb.get_facts("r", "host")[0]
    assert len(f.attributes["sources"]) == 5
    assert f.confidence <= 0.99                      # never claims certainty
