"""red.vhost_enum (E4): cert/DNS -> in-scope vhost web_app targets, scope-lock,
dedup, vhost-aware probe. Probe mocked — zero network."""
from __future__ import annotations

import logging
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.enrichment import EnrichmentOptions, options_for_profile
from core.kb import Fact, KnowledgeBase, RunKB, make_key
from core.schema import RunResult
from core.store import Store
from core.triggers import TriggerEngine, load_rules
from plugins.red import vhost_enum as ve
from plugins.red.vhost_enum import VhostEnum


@pytest.fixture(autouse=True)
def _fixed_interfaces(monkeypatch):
    """The machine the tests run on may itself hold one of the addresses used here."""
    import core.scope as scope
    monkeypatch.setattr(scope, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(scope, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


REPO = Path(__file__).resolve().parents[2]


def _ctx(tmp_path, cfg, *, target="10.77.1.0/24", trigger=None):
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=None, log=logging.getLogger("t.vh"))
    return ctx, store


def test_registers_in_scope_vhosts_and_skips_out_of_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(ve, "_probe", lambda *a, **k: None)   # no probe
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.kb.add_fact("tls_cert", {"host": "10.77.1.7", "port": 443,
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
    ctx.kb.add_fact("web_app", {"host": "10.77.1.7", "port": 443, "vhost": "www.lab.test"},
                    source_module="red.vhost_enum")
    ctx.kb.add_fact("tls_cert", {"host": "10.77.1.7", "port": 443, "subject_cn": "www.lab.test"},
                    source_module="red.detect")
    VhostEnum().run(ctx)
    added = [f for f in store.findings() if f.type == "vhost_discovered"]
    assert added == []                                       # nothing new


def test_vhost_aware_probe_records_fingerprint(tmp_path, monkeypatch):
    monkeypatch.setattr(ve, "_probe",
                        lambda ip, port, vhost, scheme, cfg, should_stop=None: {
                            "server": "nginx", "title": "Lab", "status_code": 200})
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.kb.add_fact("tls_cert", {"host": "10.77.1.7", "port": 443, "subject_cn": "www.lab.test"},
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
                key=make_key("tls_cert", {"host": "10.77.1.7", "port": 443}),
                attributes={"host": "10.77.1.7", "port": 443, "subject_cn": "www.lab.test"},
                source_module="red.detect", confidence=0.7)
    host = Fact(run_id="r", kind="host", key=make_key("host", {"ip": "10.77.1.9"}),
                attributes={"ip": "10.77.1.9", "hostname": "nas.lab.test"},
                source_module="blue.passive_intel", confidence=0.6)
    fired = {(t.rule_id, t.module) for t in eng.propose([cert, host], 1)}
    assert ("vhost-from-cert", "red.vhost_enum") in fired
    assert ("vhost-from-dns", "red.vhost_enum") in fired


# --- names are tried where the host runs a web server ------------------------
def _run(tmp_path, monkeypatch, fill, answer=None, **ctx_attrs):
    asked = []
    monkeypatch.setattr(ve, "_probe", lambda ip, port, vhost, scheme, cfg, should_stop=None:
                        asked.append((f"{scheme}://{ip}:{port}", vhost)) or answer)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path), target="10.0.0.0/24")
    for name, value in ctx_attrs.items():
        setattr(ctx, name, value)
    fill(ctx.kb, store)
    VhostEnum().run(ctx)
    return asked, store


def _service(kb, host, port, name="http", **attrs):
    kb.add_fact("service", {"host": host, "port": port, "proto": "tcp", "name": name, **attrs},
                source_module="red.recon_nmap")


def test_dns_name_is_tried_on_the_hosts_web_ports(tmp_path, monkeypatch):
    def fill(kb, store):
        kb.add_fact("host", {"ip": "10.0.0.5", "hostname": "nas.lab.test"})
        _service(kb, "10.0.0.5", 8123)
        _service(kb, "10.0.0.5", 8006, "https")
        _service(kb, "10.0.0.5", 22, "ssh")
    asked, _ = _run(tmp_path, monkeypatch, fill)
    assert asked == [("https://10.0.0.5:8006", "nas.lab.test"),
                     ("http://10.0.0.5:8123", "nas.lab.test")]


def test_no_web_server_no_virtual_host(tmp_path, monkeypatch):
    # it used to invent an https target on port 443
    def fill(kb, store):
        kb.add_fact("host", {"ip": "10.0.0.5", "hostname": "nas.lab.test"})
        _service(kb, "10.0.0.5", 22, "ssh")
    asked, store = _run(tmp_path, monkeypatch, fill)
    assert asked == [] and [f.type for f in store.findings()] == ["skipped"]


def test_redirects_and_device_names_are_candidates(tmp_path, monkeypatch):
    def fill(kb, store):
        store.add_asset(ip="10.0.0.5", extra={"identity": {"names": [
            {"name": "hub.local", "source": "mdns"}, {"name": "Living room", "source": "mdns"}]}})
        _service(kb, "10.0.0.5", 80)
        kb.add_fact("web_app", {"host": "10.0.0.5", "port": 80, "path": "/", "scheme": "http",
                                "location": "https://portal.example.com/login"})
    asked, store = _run(tmp_path, monkeypatch, fill)
    # asked at the in-scope address, under that name; the name is never resolved
    assert asked == [("http://10.0.0.5:80", "hub.local"),
                     ("http://10.0.0.5:80", "portal.example.com")]


def test_certificate_stays_with_its_port_and_is_https_there(tmp_path, monkeypatch):
    def fill(kb, store):
        kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 8006, "subject_cn": "a.lab.test"})
        kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 993, "subject_cn": "mail.lab.test"})
        _service(kb, "10.0.0.5", 8006, "https")
        _service(kb, "10.0.0.5", 993, "imaps")
    asked, _ = _run(tmp_path, monkeypatch, fill)
    assert asked == [("https://10.0.0.5:8006", "a.lab.test")]


def test_names_that_could_forge_a_header_are_dropped(tmp_path, monkeypatch):
    def fill(kb, store):
        kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 443,
                                 "san": ["a.test\r\nX-Evil:1", "ok.test"]})
    asked, _ = _run(tmp_path, monkeypatch, fill)
    assert [v for _u, v in asked] == ["ok.test"]


# --- a guess is no web server -----------------------------------------------
def test_a_port_that_only_looks_like_a_web_server_is_left_alone(tmp_path, monkeypatch):
    # 5000 is a usual web port and nmap's table calls it "upnp": nobody heard HTTP there
    def fill(kb, store):
        kb.add_fact("host", {"ip": "10.0.0.5", "hostname": "nas.lab.test"})
        _service(kb, "10.0.0.5", 5000, "upnp", method="table")
        _service(kb, "10.0.0.5", 8443, "https-alt", method="table")
        kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 8443, "subject_cn": "a.lab.test"})
    asked, store = _run(tmp_path, monkeypatch, fill)
    assert asked == [] and [f.type for f in store.findings()] == ["skipped"]


def test_a_guess_counts_once_the_port_has_answered(tmp_path, monkeypatch):
    def fill(kb, store):
        kb.add_fact("host", {"ip": "10.0.0.5", "hostname": "nas.lab.test"})
        for port in (5000, 8080, 8443):
            _service(kb, "10.0.0.5", port, "", method="table")
        kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 8443, "subject_cn": "a.lab.test"})
        kb.add_fact("web_app", {"host": "10.0.0.5", "port": 5000, "path": "/", "scheme": "http"})
        kb.add_fact("web_app", {"host": "10.0.0.5", "port": 8443, "path": "/", "scheme": "https"})
        # a site this module only assumed is no answer
        kb.add_fact("web_app", {"host": "10.0.0.5", "port": 8080, "path": "/", "scheme": "http",
                                "vhost": "old.lab.test"}, key="v")
    asked, _store = _run(tmp_path, monkeypatch, fill)
    assert asked == [("http://10.0.0.5:5000", "nas.lab.test"),
                     ("https://10.0.0.5:8443", "a.lab.test"),
                     ("https://10.0.0.5:8443", "nas.lab.test")]


# --- which hosts ------------------------------------------------------------
def _named(kb, *hosts, **attrs):
    for host in hosts:
        kb.add_fact("host", {"ip": host, "hostname": f"h{host.rsplit('.', 1)[1]}.lab.test",
                             **attrs})
        kb.add_fact("tls_cert", {"host": host, "port": 443, "subject_cn": "www.lab.test",
                                 **attrs})
        _service(kb, host, 443, "https", **attrs)


def test_every_host_of_the_scope_and_no_other(tmp_path, monkeypatch):
    # The scope ends inside the network, so .63 and .64 are ordinary hosts; the appliance
    # is one of them. A sensor's mark never widens a declared scope.
    def fill(kb, store):
        _named(kb, "10.0.0.5", "10.0.0.63", "10.0.0.64", "10.0.0.99", "10.0.0.255",
               in_scope=True)
    asked, _store = _run(tmp_path, monkeypatch, fill, scope=["10.0.0.0/26", "10.0.0.63/32",
                                                             "10.0.0.99/32"])
    assert {url for url, _name in asked} == {"https://10.0.0.5:443", "https://10.0.0.63:443"}


def test_a_follow_up_keeps_to_its_own_host(tmp_path, monkeypatch):
    def fill(kb, store):
        _named(kb, "10.0.0.5", "10.0.0.6")
    asked, _store = _run(tmp_path, monkeypatch, fill, target="10.0.0.6", scope=["10.0.0.0/24"],
                         trigger={"rule": "vhost-from-cert", "options": {}})
    assert asked == [("https://10.0.0.6:443", "h6.lab.test"),
                     ("https://10.0.0.6:443", "www.lab.test")]


# --- what is left out is named ----------------------------------------------
def test_names_beyond_the_limit_are_named(tmp_path, monkeypatch):
    def fill(kb, store):
        kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 443,
                                 "san": [f"s{i}.lab.test" for i in range(1, 6)]})
    cfg = Config(root=tmp_path, vhost_max_targets=3)
    asked, store = _run(tmp_path, monkeypatch, fill, config=cfg)
    assert [name for _url, name in asked] == ["s1.lab.test", "s2.lab.test", "s3.lab.test"]
    note, = [f for f in store.findings() if f.type == "skipped"]
    assert "incomplete: 2 " in note.title and "vhost_max_targets" in note.detail
    assert note.evidence == ("s4.lab.test on https://10.0.0.5:443, "
                             "s5.lab.test on https://10.0.0.5:443")
    assert note.detail.endswith(note.evidence)                 # the report shows the text only
    assert (note.severity, note.target) == ("info", "10.0.0.0/24") and "coverage" in note.tags


def test_a_stop_ends_it_and_names_what_was_not_tried(tmp_path, monkeypatch):
    asked, passed_on = [], []
    monkeypatch.setattr(ve, "_probe", lambda ip, port, vhost, scheme, cfg, should_stop:
                        passed_on.append(should_stop) or asked.append(vhost))
    ctx, store = _ctx(tmp_path, Config(root=tmp_path), target="10.0.0.0/24")
    ctx.should_stop = lambda: len(asked) == 2                  # while the second one runs
    ctx.kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 443,
                                 "san": ["a.lab.test", "b.lab.test", "c.lab.test"]})
    VhostEnum().run(ctx)
    assert asked == ["a.lab.test", "b.lab.test"] and passed_on == [ctx.should_stop] * 2
    note, = [f for f in store.findings() if f.type == "skipped"]
    assert "was stopped" in note.detail and note.evidence.startswith("b.lab.test on ")
    assert "c.lab.test" in note.evidence and "a.lab.test" not in note.evidence

    # pressed before the first one: nothing is asked for, nor put on record as a site
    asked, store = _run(tmp_path / "second", monkeypatch, lambda kb, store: kb.add_fact(
        "tls_cert", {"host": "10.0.0.5", "port": 443, "san": ["a.lab.test"]}),
        should_stop=lambda: True)
    note, = store.findings()
    assert asked == [] and note.evidence == "a.lab.test on https://10.0.0.5:443"


def test_the_same_site_on_two_ports_is_two_findings(tmp_path, monkeypatch):
    # the store drops an exact repeat, so the port has to be part of the title
    def fill(kb, store):
        kb.add_fact("host", {"ip": "10.0.0.5", "hostname": "nas.lab.test"})
        _service(kb, "10.0.0.5", 80)
        _service(kb, "10.0.0.5", 8080)
    _asked, store = _run(tmp_path, monkeypatch, fill, answer={"webserver": "nginx"})
    found = [f for f in store.findings() if f.type == "vhost_fingerprint"]
    assert [f.title for f in found] == ["nas.lab.test (http://10.0.0.5:80) — nginx",
                                        "nas.lab.test (http://10.0.0.5:8080) — nginx"]
    assert ["port:80" in f.tags for f in found] == [True, False]


# --- the tool ---------------------------------------------------------------
def test_is_available_says_what_is_missing(tmp_path, monkeypatch):
    cfg = Config(root=tmp_path)
    ctx, _store = _ctx(tmp_path, cfg)
    venv, tools = tmp_path / "venv", tmp_path / "tools"
    monkeypatch.setenv("PATH", f"{venv}:{tools}")
    assert VhostEnum().is_available(ctx) == (False, "httpx not installed")
    for folder, text in ((venv, "#!/opt/venv/bin/python3\n"), (tools, "\x7fELF")):
        ok, why = VhostEnum().is_available(ctx)
        assert not ok and why.startswith("httpx not installed")
        folder.mkdir()
        (folder / "httpx").write_text(text, encoding="utf-8")
        (folder / "httpx").chmod(0o755)
    assert "Python client" in why                            # the wrong httpx, on its own
    assert VhostEnum().is_available(ctx) == (True, "")
    started = []
    monkeypatch.setattr(ve, "run_tool", lambda args, *, timeout, should_stop=None:
                        started.append((args, should_stop)) or (0, '{"webserver": "nginx"}\n'))
    stop = lambda: False                                      # noqa: E731
    assert ve._probe("10.0.0.5", 8080, "a.lab.test", "http", cfg, stop) == {"webserver": "nginx"}
    (args, passed_on), = started
    assert args[0] == str(tools / "httpx") and passed_on is stop
    assert args[-1] == "http://10.0.0.5:8080" and "Host: a.lab.test" in args
    cfg.vhost_enum_enabled = False
    assert VhostEnum().is_available(ctx) == (
        False, "vhost_enum disabled (vhost_enum_enabled=false)")


# --- the option "Probe discovered virtual hosts" -------------------------------
@pytest.mark.parametrize("categories, trigger, asked", [
    ({"cert_discovery"}, {"port": 443}, 0),                 # a follow-up without the option
    ({"cert_discovery", "vhost"}, {"port": 443}, 1),
    ({"cert_discovery"}, None, 1),                          # a step does its whole job
])
def test_the_option_decides_whether_a_follow_up_asks(tmp_path, monkeypatch, categories,
                                                     trigger, asked):
    calls = []
    monkeypatch.setattr(ve, "_probe", lambda *a, **k: calls.append(a) or {"server": "nginx"})
    ctx, store = _ctx(tmp_path, Config(root=tmp_path), target="10.77.1.7", trigger=trigger)
    ctx.enrichment = EnrichmentOptions(enabled_categories=frozenset(categories))
    ctx.kb.add_fact("tls_cert", {"host": "10.77.1.7", "port": 443, "subject_cn": "www.lab.test"},
                    source_module="red.name_discovery")
    VhostEnum().run(ctx)
    assert len(calls) == asked
    assert [f.type for f in store.findings()][:1] == ["vhost_discovered"]     # listed anyway


@pytest.mark.parametrize("taken_away, names", [
    (set(), ["a.lab.test", "nas.lab.test"]), ({"cert_discovery"}, ["nas.lab.test"])])
def test_names_from_certificates_are_left_alone_when_unticked(tmp_path, monkeypatch, taken_away,
                                                              names):
    def fill(kb, store):
        kb.add_fact("host", {"ip": "10.0.0.5", "hostname": "nas.lab.test"})
        kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 8006, "subject_cn": "a.lab.test"})
        _service(kb, "10.0.0.5", 8006, "https")
    deep = options_for_profile("deep")
    asked, _ = _run(tmp_path, monkeypatch, fill, enrichment=replace(
        deep, enabled_categories=deep.enabled_categories - taken_away))
    assert sorted(v for _u, v in asked) == names


@pytest.mark.parametrize("categories, asked", [({"detect"}, 0), ({"detect", "vhost"}, 1)])
def test_pd_scan_keeps_to_the_option_too(tmp_path, monkeypatch, categories, asked):
    from plugins.red import pd_scan
    calls = []
    monkeypatch.setattr(pd_scan.PdScan, "is_available", lambda self, ctx: (True, ""))
    monkeypatch.setattr(pd_scan.PdScan, "_tools_ready", lambda self, cfg: (True, ""))
    monkeypatch.setattr(pd_scan.PdScan, "_probe_host", lambda self, *a: True)
    monkeypatch.setattr(pd_scan.PdScan, "_probe_vhosts", lambda self, *a: calls.append(1) or 0)
    ctx, _ = _ctx(tmp_path, Config(root=tmp_path), target="10.77.1.7", trigger={"port": 443})
    ctx.enrichment = EnrichmentOptions(enabled_categories=frozenset(categories))
    ctx.kb.add_fact("service", {"host": "10.77.1.7", "port": 443, "proto": "tcp",
                                "name": "https", "method": "probed"}, source_module="red.recon")
    pd_scan.PdScan().run(ctx)
    assert len(calls) == asked
