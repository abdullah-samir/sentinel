"""red.name_discovery (E4b): reverse-DNS + fallback TLS-cert grab -> host(hostname)/
tls_cert facts that feed cert/dns vhost discovery. Resolver + cert grab mocked — zero
network. Also proves the shipped trigger rules fire and the output re-feeds vhost_enum."""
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
from plugins.red import name_discovery as nd
from plugins.red.name_discovery import NameDiscovery

REPO = Path(__file__).resolve().parents[2]


def _ctx(tmp_path, cfg=None, *, target="10.10.1.0/24", trigger=None):
    cfg = cfg or Config(root=tmp_path)
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=None, log=logging.getLogger("t.nd"))
    return ctx, store


def _no_net(monkeypatch, *, name="", cert=None):
    monkeypatch.setattr(nd, "_reverse_dns", lambda ip, t=6.0: name)
    monkeypatch.setattr(nd, "_grab_cert", lambda ip, port, cfg: cert)


def test_registered_manifest():
    assert "red.name_discovery" in registry.discover()
    m = registry.discover()["red.name_discovery"].manifest
    assert m.consumes == ["service", "host"]
    assert set(m.produces) == {"tls_cert", "host"}
    assert m.offensive is False and not m.requires_hw
    ok, _ = NameDiscovery().is_available(SimpleNamespace())
    assert ok is True


def test_reverse_dns_names_in_scope_host(tmp_path, monkeypatch):
    monkeypatch.setattr(nd, "_reverse_dns",
                        lambda ip, t=6.0: "nas.lab.test" if ip == "10.10.1.9" else "evil.example.com")
    monkeypatch.setattr(nd, "_grab_cert", lambda *a, **k: None)
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("host", {"ip": "10.10.1.9"}, source_module="red.recon_nmap")
    ctx.kb.add_fact("host", {"ip": "8.8.8.8"}, source_module="red.recon_nmap")  # out of scope
    NameDiscovery().run(ctx)
    names = {f.attributes.get("ip"): f.attributes.get("hostname")
             for f in ctx.kb.get_facts("host")}
    assert names.get("10.10.1.9") == "nas.lab.test"
    assert not names.get("8.8.8.8")                       # scope-lock dropped it
    assert any(f.type == "hostname_discovered" for f in store.findings())


def test_host_fact_has_no_in_scope_marker(tmp_path, monkeypatch):
    # Loop-safety: the merged host fact must NOT carry in_scope:true, else it would
    # re-trigger recon-discovered-host and re-scan an already-scanned host.
    _no_net(monkeypatch, name="nas.lab.test")
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("host", {"ip": "10.10.1.9"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    h = [f for f in ctx.kb.get_facts("host") if f.attributes.get("ip") == "10.10.1.9"][0]
    assert "in_scope" not in h.attributes
    assert h.attributes.get("hostname") == "nas.lab.test"   # but DOES carry the name


def test_cert_grab_fallback_writes_cn_and_san(tmp_path, monkeypatch):
    _no_net(monkeypatch, cert={"subject_cn": "www.lab.test", "subject_an": ["api.lab.test"]})
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("service", {"host": "10.10.1.7", "port": 443, "proto": "tcp",
                                "name": "https"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    certs = ctx.kb.get_facts("tls_cert")
    assert len(certs) == 1
    a = certs[0].attributes
    assert a["host"] == "10.10.1.7" and a["subject_cn"] == "www.lab.test"
    assert a["san"] == ["api.lab.test"]                   # SAN captured (pd_scan drops it)
    assert any(f.type == "cert_grabbed" for f in store.findings())


def test_cert_grab_skips_service_with_existing_cert(tmp_path, monkeypatch):
    # Fallback dedup: detect/pd_scan already produced a tls_cert for this host|port,
    # so name_discovery must NOT grab (or overwrite) it.
    calls = []
    monkeypatch.setattr(nd, "_reverse_dns", lambda *a, **k: "")
    monkeypatch.setattr(nd, "_grab_cert",
                        lambda ip, port, cfg: calls.append((ip, port)) or {"subject_cn": "x.lab.test"})
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("tls_cert", {"host": "10.10.1.7", "port": 443, "subject_cn": "real.lab.test"},
                    source_module="red.detect")
    ctx.kb.add_fact("service", {"host": "10.10.1.7", "port": 443, "proto": "tcp",
                                "name": "https"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    assert calls == []                                    # never probed the covered endpoint
    assert not [f for f in store.findings() if f.type == "cert_grabbed"]


def test_out_of_scope_https_service_not_grabbed(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(nd, "_reverse_dns", lambda *a, **k: "")
    monkeypatch.setattr(nd, "_grab_cert", lambda ip, port, cfg: calls.append(ip) or {"subject_cn": "x"})
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("service", {"host": "8.8.8.8", "port": 443, "proto": "tcp",
                                "name": "https"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    assert calls == [] and not ctx.kb.get_facts("tls_cert")


def test_tlsx_absent_still_resolves_names(tmp_path, monkeypatch):
    # _grab_cert returns None (no tlsx) -> no tls_cert, but reverse-DNS still works.
    _no_net(monkeypatch, name="nas.lab.test", cert=None)
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("host", {"ip": "10.10.1.9"}, source_module="red.recon_nmap")
    ctx.kb.add_fact("service", {"host": "10.10.1.7", "port": 443, "proto": "tcp",
                                "name": "https"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    assert not ctx.kb.get_facts("tls_cert")
    assert any(f.attributes.get("hostname") == "nas.lab.test"
               for f in ctx.kb.get_facts("host"))


def test_disabled_flag_is_a_noop(tmp_path, monkeypatch):
    _no_net(monkeypatch, name="nas.lab.test",
            cert={"subject_cn": "www.lab.test"})
    cfg = Config(root=tmp_path)
    cfg.name_discovery_enabled = False
    ctx, store = _ctx(tmp_path, cfg)
    ctx.kb.add_fact("host", {"ip": "10.10.1.9"}, source_module="red.recon_nmap")
    ctx.kb.add_fact("service", {"host": "10.10.1.7", "port": 443, "name": "https"},
                    source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    assert not ctx.kb.get_facts("tls_cert")
    assert not any(f.attributes.get("hostname") for f in ctx.kb.get_facts("host"))
    assert any(f.type == "skipped" for f in store.findings())    # untriggered -> explains


def test_failed_lookups_not_retried_across_firings(tmp_path, monkeypatch):
    # Per-run scratch: a host whose PTR failed must not be re-probed on a second firing
    # (the 50-fanout host trigger would otherwise re-resolve every unresolved host).
    n = {"calls": 0}

    def _rev(ip, t=6.0):
        n["calls"] += 1
        return ""                                         # always fails
    monkeypatch.setattr(nd, "_reverse_dns", _rev)
    monkeypatch.setattr(nd, "_grab_cert", lambda *a, **k: None)
    ctx, store = _ctx(tmp_path, trigger=object())         # triggered (no skip finding)
    ctx.kb.add_fact("host", {"ip": "10.10.1.9"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    NameDiscovery().run(ctx)                              # second firing, same ctx/store
    assert n["calls"] == 1                                # not re-probed


def test_shipped_rules_fire_and_output_feeds_vhost_enum():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    svc = Fact(run_id="r", kind="service",
               key=make_key("service", {"host": "10.10.1.7", "port": 443, "proto": "tcp"}),
               attributes={"host": "10.10.1.7", "port": 443, "proto": "tcp", "name": "https"},
               source_module="red.recon_nmap", confidence=0.8)
    host = Fact(run_id="r", kind="host", key=make_key("host", {"ip": "10.10.1.9"}),
                attributes={"ip": "10.10.1.9"}, source_module="red.recon_nmap", confidence=0.8)
    fired = {(t.rule_id, t.module) for t in eng.propose([svc, host], 1)}
    assert ("name-cert-grab", "red.name_discovery") in fired
    assert ("name-reverse-dns", "red.name_discovery") in fired
    # and the OUTPUT of name_discovery (tls_cert + host-with-hostname) re-feeds vhost_enum
    cert = Fact(run_id="r", kind="tls_cert",
                key=make_key("tls_cert", {"host": "10.10.1.7", "port": 443}),
                attributes={"host": "10.10.1.7", "port": 443, "subject_cn": "www.lab.test"},
                source_module="red.name_discovery", confidence=0.6)
    named = Fact(run_id="r", kind="host", key=make_key("host", {"ip": "10.10.1.9"}),
                 attributes={"ip": "10.10.1.9", "hostname": "nas.lab.test"},
                 source_module="red.name_discovery", confidence=0.6)
    downstream = {(t.rule_id, t.module) for t in eng.propose([cert, named], 2)}
    assert ("vhost-from-cert", "red.vhost_enum") in downstream
    assert ("vhost-from-dns", "red.vhost_enum") in downstream
    # loop-safety: the named host fact (no in_scope) must NOT re-trigger recon or name_discovery
    assert ("recon-discovered-host", "red.recon_nmap") not in downstream
