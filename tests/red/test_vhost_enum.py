"""red.vhost_enum (E4): cert/DNS -> in-scope vhost web_app targets, scope-lock,
dedup, vhost-aware probe. Probe mocked — zero network."""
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
from plugins.red import vhost_enum as ve
from plugins.red.vhost_enum import VhostEnum

REPO = Path(__file__).resolve().parents[2]


def _ctx(tmp_path, cfg, *, target="10.10.1.0/24", trigger=None):
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=None, log=logging.getLogger("t.vh"))
    return ctx, store


def test_registers_in_scope_vhosts_and_skips_out_of_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(ve, "_probe", lambda *a, **k: None)   # no probe
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.kb.add_fact("tls_cert", {"host": "10.10.1.7", "port": 443,
                                 "subject_cn": "www.lab.test", "san": "api.lab.test"},
                    source_module="red.detect")
    ctx.kb.add_fact("tls_cert", {"host": "8.8.8.8", "port": 443,
                                 "subject_cn": "evil.example.com"}, source_module="red.detect")
    VhostEnum().run(ctx)
    vhosts = {f.attributes.get("vhost") for f in ctx.kb.get_facts("web_app")}
    assert vhosts == {"www.lab.test", "api.lab.test"}        # out-of-scope dropped
    assert any(f.type == "vhost_discovered" for f in store.findings())


def test_dedup_against_existing_web_app(tmp_path, monkeypatch):
    monkeypatch.setattr(ve, "_probe", lambda *a, **k: None)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    # vhost already registered -> must not be added again
    ctx.kb.add_fact("web_app", {"host": "10.10.1.7", "port": 443, "vhost": "www.lab.test"},
                    source_module="red.vhost_enum")
    ctx.kb.add_fact("tls_cert", {"host": "10.10.1.7", "port": 443, "subject_cn": "www.lab.test"},
                    source_module="red.detect")
    VhostEnum().run(ctx)
    added = [f for f in store.findings() if f.type == "vhost_discovered"]
    assert added == []                                       # nothing new


def test_vhost_aware_probe_records_fingerprint(tmp_path, monkeypatch):
    monkeypatch.setattr(ve, "_probe",
                        lambda ip, port, vhost, scheme, cfg: {"server": "nginx",
                                                              "title": "Lab", "status_code": 200})
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.kb.add_fact("tls_cert", {"host": "10.10.1.7", "port": 443, "subject_cn": "www.lab.test"},
                    source_module="red.detect")
    VhostEnum().run(ctx)
    fp = [f for f in store.findings() if f.type == "vhost_fingerprint"]
    assert fp and "nginx" in fp[0].title


def test_shipped_vhost_rules_fire():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    cert = Fact(run_id="r", kind="tls_cert",
                key=make_key("tls_cert", {"host": "10.10.1.7", "port": 443}),
                attributes={"host": "10.10.1.7", "port": 443, "subject_cn": "www.lab.test"},
                source_module="red.detect", confidence=0.7)
    host = Fact(run_id="r", kind="host", key=make_key("host", {"ip": "10.10.1.9"}),
                attributes={"ip": "10.10.1.9", "hostname": "nas.lab.test"},
                source_module="blue.passive_intel", confidence=0.6)
    fired = {(t.rule_id, t.module) for t in eng.propose([cert, host], 1)}
    assert ("vhost-from-cert", "red.vhost_enum") in fired
    assert ("vhost-from-dns", "red.vhost_enum") in fired
