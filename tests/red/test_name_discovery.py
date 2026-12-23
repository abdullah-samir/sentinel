"""red.name_discovery (E4b): reverse-DNS + fallback TLS-cert grab -> host(hostname)/
tls_cert facts that feed cert/dns vhost discovery. Resolver + cert grab mocked — zero
network. Also proves the shipped trigger rules fire and the output re-feeds vhost_enum."""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.enrichment import options_for_profile
from core.kb import Fact, KnowledgeBase, RunKB, make_key
from core.schema import RunResult
from core.store import Store
from core.triggers import TriggerEngine, load_rules
from plugins.red import name_discovery as nd
from plugins.red.name_discovery import NameDiscovery


@pytest.fixture(autouse=True)
def _fixed_interfaces(monkeypatch):
    """The machine the tests run on may itself hold one of the addresses used here."""
    import core.scope as scope
    monkeypatch.setattr(scope, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(scope, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


REPO = Path(__file__).resolve().parents[2]


def _ctx(tmp_path, cfg=None, *, target="10.77.1.0/24", trigger=None):
    tmp_path.mkdir(exist_ok=True)
    cfg = cfg or Config(root=tmp_path)
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=None, log=logging.getLogger("t.nd"))
    return ctx, store


def _no_net(monkeypatch, *, name="", cert=None):
    monkeypatch.setattr(nd, "_reverse_dns", lambda ip, t=6.0, **kw: name)
    monkeypatch.setattr(nd, "_grab_cert", lambda ip, port, cfg, **kw: cert)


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
                        lambda ip, t=6.0, **kw: "nas.lab.test" if ip == "10.77.1.9" else "evil.example.com")
    monkeypatch.setattr(nd, "_grab_cert", lambda *a, **k: None)
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("host", {"ip": "10.77.1.9"}, source_module="red.recon_nmap")
    ctx.kb.add_fact("host", {"ip": "8.8.8.8"}, source_module="red.recon_nmap")  # out of scope
    NameDiscovery().run(ctx)
    names = {f.attributes.get("ip"): f.attributes.get("hostname")
             for f in ctx.kb.get_facts("host")}
    assert names.get("10.77.1.9") == "nas.lab.test"
    assert not names.get("8.8.8.8")                       # scope-lock dropped it
    assert any(f.type == "hostname_discovered" for f in store.findings())


def test_host_fact_has_no_in_scope_marker(tmp_path, monkeypatch):
    # Loop-safety: the merged host fact must NOT carry in_scope:true, else it would
    # re-trigger recon-discovered-host and re-scan an already-scanned host.
    _no_net(monkeypatch, name="nas.lab.test")
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("host", {"ip": "10.77.1.9"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    h = [f for f in ctx.kb.get_facts("host") if f.attributes.get("ip") == "10.77.1.9"][0]
    assert "in_scope" not in h.attributes
    assert h.attributes.get("hostname") == "nas.lab.test"   # but DOES carry the name


def test_cert_grab_fallback_writes_cn_and_san(tmp_path, monkeypatch):
    _no_net(monkeypatch, cert={"subject_cn": "www.lab.test", "subject_an": ["api.lab.test"]})
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("service", {"host": "10.77.1.7", "port": 443, "proto": "tcp",
                                "name": "https"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    certs = ctx.kb.get_facts("tls_cert")
    assert len(certs) == 1
    a = certs[0].attributes
    assert a["host"] == "10.77.1.7" and a["subject_cn"] == "www.lab.test"
    assert a["san"] == ["api.lab.test"]                   # SAN captured (pd_scan drops it)
    assert any(f.type == "cert_grabbed" for f in store.findings())


def test_cert_grab_skips_service_with_existing_cert(tmp_path, monkeypatch):
    # Fallback dedup: detect/pd_scan already produced a tls_cert for this host|port,
    # so name_discovery must NOT grab (or overwrite) it.
    calls = []
    monkeypatch.setattr(nd, "_reverse_dns", lambda *a, **k: "")
    monkeypatch.setattr(nd, "_grab_cert",
                        lambda ip, port, cfg, **kw: calls.append((ip, port)) or {"subject_cn": "x.lab.test"})
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("tls_cert", {"host": "10.77.1.7", "port": 443, "subject_cn": "real.lab.test"},
                    source_module="red.detect")
    ctx.kb.add_fact("service", {"host": "10.77.1.7", "port": 443, "proto": "tcp",
                                "name": "https"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    assert calls == []                                    # never probed the covered endpoint
    assert not [f for f in store.findings() if f.type == "cert_grabbed"]


def test_out_of_scope_https_service_not_grabbed(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(nd, "_reverse_dns", lambda *a, **k: "")
    monkeypatch.setattr(nd, "_grab_cert", lambda ip, port, cfg, **kw: calls.append(ip) or {"subject_cn": "x"})
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("service", {"host": "8.8.8.8", "port": 443, "proto": "tcp",
                                "name": "https"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    assert calls == [] and not ctx.kb.get_facts("tls_cert")


def test_tlsx_absent_still_resolves_names(tmp_path, monkeypatch):
    # _grab_cert returns None (no tlsx) -> no tls_cert, but reverse-DNS still works.
    _no_net(monkeypatch, name="nas.lab.test", cert=None)
    ctx, store = _ctx(tmp_path)
    ctx.kb.add_fact("host", {"ip": "10.77.1.9"}, source_module="red.recon_nmap")
    ctx.kb.add_fact("service", {"host": "10.77.1.7", "port": 443, "proto": "tcp",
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
    ctx.kb.add_fact("host", {"ip": "10.77.1.9"}, source_module="red.recon_nmap")
    ctx.kb.add_fact("service", {"host": "10.77.1.7", "port": 443, "name": "https"},
                    source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    assert not ctx.kb.get_facts("tls_cert")
    assert not any(f.attributes.get("hostname") for f in ctx.kb.get_facts("host"))
    assert any(f.type == "skipped" for f in store.findings())    # untriggered -> explains


def test_failed_lookups_not_retried_across_firings(tmp_path, monkeypatch):
    # Per-run scratch: a host whose PTR failed must not be re-probed on a second firing
    # (the 50-fanout host trigger would otherwise re-resolve every unresolved host).
    n = {"calls": 0}

    def _rev(ip, t=6.0, **kw):
        n["calls"] += 1
        return ""                                         # always fails
    monkeypatch.setattr(nd, "_reverse_dns", _rev)
    monkeypatch.setattr(nd, "_grab_cert", lambda *a, **k: None)
    ctx, store = _ctx(tmp_path, trigger=object())         # triggered (no skip finding)
    ctx.kb.add_fact("host", {"ip": "10.77.1.9"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    NameDiscovery().run(ctx)                              # second firing, same ctx/store
    assert n["calls"] == 1                                # not re-probed


def test_shipped_rules_fire_and_output_feeds_vhost_enum():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    svc = Fact(run_id="r", kind="service",
               key=make_key("service", {"host": "10.77.1.7", "port": 443, "proto": "tcp"}),
               attributes={"host": "10.77.1.7", "port": 443, "proto": "tcp", "name": "https"},
               source_module="red.recon_nmap", confidence=0.8)
    host = Fact(run_id="r", kind="host", key=make_key("host", {"ip": "10.77.1.9"}),
                attributes={"ip": "10.77.1.9"}, source_module="red.recon_nmap", confidence=0.8)
    fired = {(t.rule_id, t.module) for t in eng.propose([svc, host], 1)}
    assert ("name-cert-grab", "red.name_discovery") in fired
    assert ("name-reverse-dns", "red.name_discovery") in fired
    # and the OUTPUT of name_discovery (tls_cert + host-with-hostname) re-feeds vhost_enum
    cert = Fact(run_id="r", kind="tls_cert",
                key=make_key("tls_cert", {"host": "10.77.1.7", "port": 443}),
                attributes={"host": "10.77.1.7", "port": 443, "subject_cn": "www.lab.test"},
                source_module="red.name_discovery", confidence=0.6)
    named = Fact(run_id="r", kind="host", key=make_key("host", {"ip": "10.77.1.9"}),
                 attributes={"ip": "10.77.1.9", "hostname": "nas.lab.test"},
                 source_module="red.name_discovery", confidence=0.6)
    downstream = {(t.rule_id, t.module) for t in eng.propose([cert, named], 2)}
    assert ("vhost-from-cert", "red.vhost_enum") in downstream
    assert ("vhost-from-dns", "red.vhost_enum") in downstream
    # loop-safety: the named host fact (no in_scope) must NOT re-trigger recon or name_discovery
    assert ("recon-discovered-host", "red.recon_nmap") not in downstream


# --- names the run already knows come before any lookup ---------------------
def _lookups(monkeypatch, name=""):
    asked = []
    monkeypatch.setattr(nd, "_reverse_dns", lambda ip, t=6.0, **kw: asked.append(ip) or name)
    monkeypatch.setattr(nd, "_grab_cert", lambda *a, **k: None)
    return asked


def _host(ctx, ip, **attrs):
    ctx.kb.add_fact("host", {"ip": ip, **attrs}, source_module="red.recon_nmap", confidence=0.8)


def test_only_a_full_name_saves_the_lookup(tmp_path, monkeypatch):
    asked = _lookups(monkeypatch)
    ctx, store = _ctx(tmp_path, target="10.0.0.0/24")
    for ip, name in (("10.0.0.4", "hub.local"), ("10.0.0.5", "Kitchen display")):
        store.add_asset(ip=ip, extra={"identity": {"names": [{"name": name, "source": "mdns"}]}})
        _host(ctx, ip)
    _host(ctx, "10.0.0.6", hostname="DESKTOP-1")
    _host(ctx, "10.0.0.7")
    _host(ctx, "10.0.0.8", hostname="nas.lab.test")
    NameDiscovery().run(ctx)
    assert asked == ["10.0.0.7", "10.0.0.5", "10.0.0.6"]     # who has no name at all comes first


def test_certificate_name_is_used_instead_of_a_lookup(tmp_path, monkeypatch):
    asked = _lookups(monkeypatch)
    # the cert is grabbed in the same run, on a port only recon's tunnel flag marks as TLS
    monkeypatch.setattr(nd, "_grab_cert", lambda ip, port, cfg, **kw: {
        "subject_cn": "nas.lab.test"} if port == 8006 else None)
    ctx, store = _ctx(tmp_path, target="10.0.0.0/24")
    store.add_asset(ip="10.0.0.5", extra={"identity": {"names": [], "facts": {"model": "X"}}},
                    ports=[{"port": 8006, "proto": "tcp", "service": "http", "tunnel": "ssl",
                            "method": "probed"}])
    _host(ctx, "10.0.0.5")
    NameDiscovery().run(ctx)
    assert asked == []
    fact, = ctx.kb.get_facts("host")
    assert fact.attributes["hostname"] == "nas.lab.test"
    asset, = store.assets()
    assert asset.hostname == "nas.lab.test"
    assert asset.extra["identity"] == {"names": [{"name": "nas.lab.test", "source": "tls"}],
                                       "facts": {"model": "X"}}
    found, = [f for f in store.findings() if f.type == "hostname_discovered"]
    assert "TLS certificate" in found.detail


def test_a_name_is_announced_once_even_when_the_fact_keeps_another(tmp_path, monkeypatch):
    # recon's own hostname (higher confidence, no DNS name) stays on the fact
    _lookups(monkeypatch)
    ctx, store = _ctx(tmp_path, target="10.0.0.0/24", trigger={"rule": "name-reverse-dns", "options": {}})
    _host(ctx, "10.0.0.5", hostname="DESKTOP-1")
    ctx.kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 443, "subject_cn": "pc.lab.test"})
    NameDiscovery().run(ctx)
    n = len(store.findings())
    NameDiscovery().run(ctx)
    assert n and len(store.findings()) == n


def test_a_dead_resolver_is_given_up_on(tmp_path, monkeypatch):
    clock, asked = [0.0], []
    monkeypatch.setattr(nd, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def slow(ip, t=6.0, **kw):
        asked.append(ip)
        clock[0] += t
        return ""
    monkeypatch.setattr(nd, "_reverse_dns", slow)
    monkeypatch.setattr(nd, "_grab_cert", lambda *a, **k: None)
    ctx, _store = _ctx(tmp_path, target="10.0.0.0/24", trigger=object())
    for i in range(1, 9):
        _host(ctx, f"10.0.0.{i}")
    NameDiscovery().run(ctx)
    NameDiscovery().run(ctx)
    assert len(asked) == 3


def test_appliance_and_broadcast_are_left_alone(tmp_path, monkeypatch):
    asked = _lookups(monkeypatch)
    ctx, _store = _ctx(tmp_path, target="10.0.0.0/24")
    ctx.scope = ["10.0.0.0/24"]
    for ip in ("10.0.0.99", "10.0.0.255", "10.0.0.5"):
        _host(ctx, ip)
    NameDiscovery().run(ctx)
    assert asked == ["10.0.0.5"]


# --- a short name is not the full one ----------------------------------------
def test_a_host_known_by_a_short_name_still_gets_its_full_one(tmp_path, monkeypatch):
    # The NetBIOS name used to end the search: no lookup, and so no site to ask for
    from plugins.red import vhost_enum as ve
    asked = _lookups(monkeypatch, "srv1.corp.test")
    ctx, store = _ctx(tmp_path, target="10.0.0.0/24")
    store.add_asset(ip="10.0.0.6", hostname="SRV1", extra={"identity": {"names": [
        {"name": "SRV1", "source": "netbios"}]}})
    _host(ctx, "10.0.0.6", hostname="SRV1")
    ctx.kb.add_fact("service", {"host": "10.0.0.6", "port": 80, "proto": "tcp", "name": "http"})
    NameDiscovery().run(ctx)
    assert asked == ["10.0.0.6"]
    assert "10.0.0.6 is known as srv1.corp.test" in [f.title for f in store.findings()]
    asset, = store.assets()
    assert asset.hostname == "SRV1"                          # what it calls itself stays
    assert {"name": "srv1.corp.test", "source": "dns"} in asset.extra["identity"]["names"]
    fact, = ctx.kb.get_facts("host")
    assert fact.attributes["hostname"] == "SRV1" and "hostname_source" not in fact.attributes

    tried = []
    monkeypatch.setattr(ve, "_probe", lambda ip, port, vhost, *a, **k: tried.append(vhost))
    ve.VhostEnum().run(ctx)
    assert tried == ["srv1.corp.test"]


# --- which hosts -------------------------------------------------------------
def test_every_host_of_the_scope_and_no_other(tmp_path, monkeypatch):
    # The scope ends inside the network, so .63 and .64 are ordinary hosts. A sensor's mark
    # never widens a declared scope, and the setting of a passive sensor does not either.
    asked = _lookups(monkeypatch)
    certs = []
    monkeypatch.setattr(nd, "_grab_cert", lambda ip, port, cfg, **kw: certs.append(ip))
    ctx, _store = _ctx(tmp_path, Config(root=tmp_path, passive_intel_scope="10.0.0.0/24"),
                       target="10.0.0.0/26")
    ctx.scope = ["10.0.0.0/26", "10.0.0.63/32"]
    for i in (5, 63, 64):
        _host(ctx, f"10.0.0.{i}", in_scope=True)
        ctx.kb.add_fact("service", {"host": f"10.0.0.{i}", "port": 443, "name": "https",
                                    "in_scope": True})
    NameDiscovery().run(ctx)
    assert sorted(asked) == sorted(certs) == ["10.0.0.5", "10.0.0.63"]


def test_a_follow_up_keeps_to_its_own_host(tmp_path, monkeypatch):
    asked = _lookups(monkeypatch)
    ctx, _store = _ctx(tmp_path, target="10.0.0.6",
                       trigger={"rule": "name-reverse-dns", "options": {}})
    ctx.scope = ["10.0.0.0/24"]
    for i in (5, 6, 7):
        _host(ctx, f"10.0.0.{i}")
    NameDiscovery().run(ctx)
    assert asked == ["10.0.0.6"]


# --- lookups that were not made are named ------------------------------------
def test_lookups_beyond_the_limit_are_named(tmp_path, monkeypatch):
    asked = _lookups(monkeypatch)
    certs = []
    monkeypatch.setattr(nd, "_grab_cert", lambda ip, port, cfg, **kw: certs.append((ip, port)))
    ctx, store = _ctx(tmp_path, Config(root=tmp_path, name_discovery_max_targets=3),
                      target="10.0.0.0/24")
    for i in (5, 6, 7):
        _host(ctx, f"10.0.0.{i}")
    for port in (443, 8443):
        ctx.kb.add_fact("service", {"host": "10.0.0.5", "port": port, "name": "https"})
    NameDiscovery().run(ctx)
    assert len(certs) == 2 and asked == ["10.0.0.5"]
    note, = store.findings()
    assert note.title.startswith("Name & cert discovery incomplete: 2 ")
    assert note.evidence == "name of 10.0.0.6, name of 10.0.0.7"
    assert note.detail.endswith(note.evidence)          # the report shows the text only
    assert "name_discovery_max_targets" in note.detail and "coverage" in note.tags
    assert (note.type, note.severity, note.target) == ("skipped", "info", "10.0.0.0/24")


def test_a_stop_ends_it_and_names_what_was_not_looked_up(tmp_path, monkeypatch):
    pressed, passed_on = [], []

    def press(what, stop):
        passed_on.append(stop)
        pressed.append(what)
    monkeypatch.setattr(nd, "_grab_cert", lambda ip, port, cfg, should_stop=None:
                        passed_on.append(should_stop))
    monkeypatch.setattr(nd, "_reverse_dns", lambda ip, t, should_stop: press(ip, should_stop) or "")
    ctx, store = _ctx(tmp_path, target="10.0.0.0/24")
    ctx.should_stop = lambda: bool(pressed)                  # while the first name is asked for
    for i in (5, 6):
        _host(ctx, f"10.0.0.{i}")
    ctx.kb.add_fact("service", {"host": "10.0.0.5", "port": 443, "name": "https"})
    NameDiscovery().run(ctx)
    assert pressed == ["10.0.0.5"] and passed_on == [ctx.should_stop] * 2
    note, = store.findings()
    assert note.evidence == "name of 10.0.0.5, name of 10.0.0.6" and "was stopped" in note.detail

    # pressed before anything was asked: the certificate is missing too
    ctx, store = _ctx(tmp_path / "second", target="10.0.0.0/24")
    ctx.should_stop = lambda: True
    ctx.kb.add_fact("service", {"host": "10.0.0.5", "port": 443, "name": "https"})
    NameDiscovery().run(ctx)
    note, = store.findings()
    assert note.evidence == "certificate of 10.0.0.5:443"


# --- the two lookups themselves (nothing leaves the machine) -----------------
def test_a_hanging_resolver_holds_up_neither_the_run_nor_the_stop(monkeypatch):
    release = threading.Event()

    def hang(ip):
        release.wait(30)
        return "late.lab.test", [], []
    monkeypatch.setattr(nd.socket, "gethostbyaddr", hang)
    try:
        started = time.monotonic()
        assert nd._reverse_dns("10.0.0.5", 0.3) == ""
        assert nd._reverse_dns("10.0.0.5", 25, lambda: True) == ""
        assert time.monotonic() - started < 10
    finally:
        release.set()
    assert nd._reverse_dns("10.0.0.5", 5, lambda: False) == "late.lab.test"


def test_the_certificate_is_fetched_with_the_tool_that_was_found(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(nd, "find_tool", lambda cfg, tool: (f"/opt/pd/{tool}", ""))
    monkeypatch.setattr(nd, "run_tool", lambda args, *, timeout, should_stop=None:
                        started.append((args, should_stop))
                        or (0, 'noise\n{"subject_cn": "nas.lab.test"}\n'))
    stop = lambda: False                                      # noqa: E731
    found = nd._grab_cert("fd00::5", 8006, Config(root=tmp_path), stop)
    assert found == {"subject_cn": "nas.lab.test"}
    (args, passed_on), = started
    assert args[0] == "/opt/pd/tlsx" and args[-1] == "[fd00::5]:8006" and passed_on is stop


@pytest.mark.parametrize("depth, taken_away, trigger, looked_up", [
    ("deep", set(), {"port": 636}, ["cert", "dns"]),
    ("deep", {"dns_discovery"}, {"port": 636}, ["cert"]),    # two rules, and each started both
    ("deep", {"cert_discovery"}, {"port": None}, ["dns"]),
    ("deep", set(), None, ["cert", "dns"]),
    ("deep", {"dns_discovery"}, None, ["cert"]), ("deep", {"cert_discovery"}, None, ["dns"]),
    ("standard", set(), None, ["cert", "dns"]),              # has neither, but nobody took it away
])
def test_certificates_and_dns_have_a_switch_each(tmp_path, monkeypatch, depth, taken_away,
                                                 trigger, looked_up):
    calls = []
    monkeypatch.setattr(nd, "_reverse_dns", lambda *a, **k: calls.append("dns") or "")
    monkeypatch.setattr(nd, "_grab_cert", lambda *a, **k: calls.append("cert"))
    ctx, _ = _ctx(tmp_path, target="10.77.1.9", trigger=trigger)
    preset = options_for_profile(depth)
    ctx.enrichment = replace(preset, enabled_categories=preset.enabled_categories - taken_away)
    ctx.kb.add_fact("host", {"ip": "10.77.1.9"}, source_module="red.recon_nmap")
    ctx.kb.add_fact("service", {"host": "10.77.1.9", "port": 636, "proto": "tcp",
                                "name": "ldaps"}, source_module="red.recon_nmap")
    NameDiscovery().run(ctx)
    assert sorted(calls) == looked_up


def test_switched_off_is_said_before_a_run_starts_it(tmp_path):
    ctx, _store = _ctx(tmp_path, Config(root=tmp_path, name_discovery_enabled=False))
    assert NameDiscovery().is_available(ctx) == (
        False, "name_discovery disabled (name_discovery_enabled=false)")
