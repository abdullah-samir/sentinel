"""core/detect/targets.py: which ports are web/TLS services, merging what the knowledge
base and the port records say, and which addresses may be probed. Pure; no network."""
from __future__ import annotations

from dataclasses import asdict
from types import SimpleNamespace

import pytest

from core.baseline import RunRecord
from core.detect import targets as t
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store

ME = "10.0.0.99"


@pytest.fixture(autouse=True)
def _appliance(monkeypatch):
    import core.scope as scope
    monkeypatch.setattr(scope, "local_ips", lambda: {ME})
    monkeypatch.setattr(scope, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


def _ctx(tmp_path, *, target="10.0.0.0/24", scope=None, trigger=None):
    store = Store(RunResult(run_id="r", workflow="w", target=target, started_at="t"),
                  tmp_path / "r.json")
    return SimpleNamespace(target=target, scope=scope, store=store, trigger=trigger,
                           kb=RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r"))


# --- classify ---------------------------------------------------------------
@pytest.mark.parametrize("port,name,kw,expected", [
    # identified by the service itself: the port number does not matter
    (8123, "http", {"method": "probed"}, ("http", False, True)),
    (8006, "http", {"tunnel": "ssl", "method": "probed"}, ("https", True, True)),
    (443, "http", {"method": "probed"}, ("http", False, True)),
    (631, "ipp", {"method": "probed"}, ("http", False, True)),
    (9999, "https", {}, ("https", True, True)),
    (9999, "ssl/http", {}, ("https", True, True)),
    # TLS, but not the web
    (993, "imap", {"tunnel": "ssl", "method": "probed"}, ("", True, True)),
    (993, "imaps", {}, ("", True, True)),
    # TLS around something nmap has no name for: worth one question
    (8006, "ssl", {}, ("https", True, False)),
    (8006, "unknown", {"tunnel": "ssl"}, ("https", True, False)),
    # positively something else, even on a port web servers like
    (8080, "ssh", {"method": "probed"}, ("", False, True)),
    (5000, "rtsp", {"method": "probed"}, ("", False, True)),
    (593, "ncacn_http", {"method": "probed"}, ("", False, True)),
    # only the port number speaks: a guess
    (3000, "ppp", {"method": "table"}, ("http", False, False)),
    (8123, "http", {"method": "table"}, ("http", False, False)),
    (443, "https", {"method": "table"}, ("https", True, False)),
    (443, "http", {}, ("https", True, False)),
    (443, "", {}, ("https", True, False)),
    (80, None, {}, ("http", False, False)),
    # nmap's port table names HTTP on many ports: each is worth one question, not only
    # the ones a list of port numbers happens to know
    (9443, "tungsten-https", {"method": "table"}, ("https", True, False)),
    (7443, "oracleas-https", {"method": "table"}, ("https", True, False)),
    (6443, "sun-sr-https", {"method": "table"}, ("https", True, False)),
    (2381, "compaq-https", {"method": "table"}, ("https", True, False)),
    (16993, "amt-soap-https", {"method": "table"}, ("https", True, False)),
    (4849, "appserv-https", {"method": "table"}, ("https", True, False)),
    (5989, "wbem-https", {"method": "table"}, ("https", True, False)),
    (9762, "tungsten-http", {"method": "table"}, ("http", False, False)),
    (3128, "squid-http", {"method": "table"}, ("http", False, False)),
    (5800, "vnc-http", {"method": "table"}, ("http", False, False)),
    (5800, "vnc-http", {"method": "probed"}, ("http", False, True)),
    (593, "http-rpc-epmap", {"method": "table"}, ("", False, False)),
    (636, "ldapssl", {"method": "table"}, ("", True, False)),
    (6053, "x11", {"method": "table"}, ("", False, False)),
    (6053, "", {}, ("", False, False)),
])
def test_classify(port, name, kw, expected):
    assert t.classify(port, name, **kw) == expected


def test_port_number_rejects_what_is_not_a_port():
    assert [t.port_number(v) for v in (80, "443", "x", None, 0, 70000)] == \
        [80, 443, None, None, None, None]


# --- known_services ---------------------------------------------------------
def test_port_records_complete_the_facts(tmp_path):
    ctx = _ctx(tmp_path)
    # the fact has no tunnel: the port record on the asset does
    ctx.kb.add_fact("service", {"host": "10.0.0.5", "port": 8006, "proto": "tcp",
                                "name": "http"})
    ctx.store.add_asset(ip="10.0.0.5", vendor="Espressif Inc.", ports=[
        {"port": 8006, "proto": "tcp", "state": "open", "service": "http", "tunnel": "ssl",
         "method": "probed"},
        {"port": 81, "proto": "tcp", "state": "closed", "service": "http"},
        {"port": 5353, "proto": "udp", "state": "open", "service": "http"}])
    ctx.kb.add_fact("service", {"host": "10.0.0.5", "port": 443, "proto": "udp", "name": "http"})
    only, = t.known_services(ctx)
    assert (only.port, only.scheme, only.tls, only.sure) == (8006, "https", True, True)
    assert only.url == "https://10.0.0.5:8006" and only.fragile


def test_services_are_in_address_order_and_can_be_limited_to_a_host(tmp_path):
    ctx = _ctx(tmp_path)
    for host, port in (("10.0.0.10", 80), ("10.0.0.9", 8080), ("10.0.0.9", 80)):
        ctx.kb.add_fact("service", {"host": host, "port": port, "proto": "tcp", "name": "http"})
    assert [(s.host, s.port) for s in t.known_services(ctx)] == \
        [("10.0.0.9", 80), ("10.0.0.9", 8080), ("10.0.0.10", 80)]
    assert [s.host for s in t.known_services(ctx, "10.0.0.10")] == ["10.0.0.10"]


def test_triggered_service_uses_what_recon_knows(tmp_path):
    ctx = _ctx(tmp_path, target="10.0.0.5")
    ctx.store.add_asset(ip="10.0.0.5", ports=[
        {"port": 8006, "proto": "tcp", "service": "http", "tunnel": "ssl", "method": "probed"}])
    known = t.triggered_service(ctx, {"port": 8006, "options": {"service": "ftp"}})
    assert (known.name, known.scheme) == ("http", "https")      # not what the rule supposed
    assert t.triggered_service(ctx, {"port": "9000",
                                     "options": {"service": "http"}}).scheme == "http"
    assert t.triggered_service(ctx, {"port": None}) is None
    assert t.triggered_service(ctx, object()) is None


def test_a_rules_service_name_fills_in_for_a_port_without_one(tmp_path):
    # the port is known to speak TLS, but not what is inside: the rule says HTTP
    ctx = _ctx(tmp_path, target="10.0.0.5")
    ctx.kb.add_fact("service", {"host": "10.0.0.5", "port": 8006, "proto": "tcp",
                                "tunnel": "ssl"})
    s = t.triggered_service(ctx, {"port": 8006, "options": {"service": "http"}})
    assert (s.name, s.scheme, s.tls) == ("http", "https", True)


def test_task_host_is_the_address_of_a_triggered_task_only(tmp_path):
    rule = {"rule": "r", "port": 80}
    assert t.task_host(_ctx(tmp_path, target="10.0.0.5", trigger=rule)) == "10.0.0.5"
    assert t.task_host(_ctx(tmp_path, target="10.0.0.0/24", trigger=rule)) == ""
    assert t.task_host(_ctx(tmp_path, target="nas.lab.example", trigger=rule)) == ""
    assert t.task_host(_ctx(tmp_path, target="10.0.0.5")) == ""


def test_urls_bracket_ipv6():
    assert t.service_url("http", "fd00::5", 8080) == "http://[fd00::5]:8080"
    assert t.service_url("https", "10.0.0.5", None) == "https://10.0.0.5"


@pytest.mark.parametrize("fields,fragile", [
    ({"vendor": "Espressif Inc."}, True),
    ({"vendor": "Tuya Smart Inc."}, True),
    ({"device_type": "IoT device (ESPHome)"}, True),
    ({"extra": {"identity": {"facts": {"esphome": {"version": "1"}}}}}, True),
    ({"open_ports": [80, 6668]}, True),
    ({"vendor": "Dell Inc.", "device_type": "Windows computer", "open_ports": [80]}, False),
    ({"extra": {"identity": None}}, False),
    ({}, False)])
def test_is_fragile(tmp_path, fields, fragile):
    asset = _ctx(tmp_path).store.add_asset(ip="10.0.0.7", **fields)
    assert t.is_fragile(asset) is fragile
    assert t.is_fragile(None) is False


def test_every_service_of_a_small_device_is_marked_as_such(tmp_path):
    """A fragile host is one whatever says so: another port of its own, the vendor the
    knowledge base has, or the port the task is about."""
    ctx = _ctx(tmp_path)
    for host, ports in (("10.0.0.5", (80, 6053)), ("10.0.0.6", (80,)), ("10.0.0.7", (80,))):
        for port in ports:
            ctx.kb.add_fact("service", {"host": host, "port": port, "proto": "tcp",
                                        "name": "http", "method": "probed"})
    ctx.kb.add_fact("host", {"ip": "10.0.0.6", "vendor": "Shelly"})
    ctx.kb.add_fact("host", {"ip": "10.0.0.7", "vendor": "Dell Inc."})
    assert {(s.host, s.port): s.fragile for s in t.known_services(ctx)} == {
        ("10.0.0.5", 80): True, ("10.0.0.5", 6053): True, ("10.0.0.6", 80): True,
        ("10.0.0.7", 80): False}

    ctx.store.add_asset(ip="10.0.0.8", vendor="Beken Corporation")
    for host, port, fragile in (("10.0.0.5", 80, True), ("10.0.0.8", 8080, True),
                                ("10.0.0.9", 6668, True), ("10.0.0.9", 8080, False)):
        ctx.target = host
        assert t.triggered_service(ctx, {"port": port, "options": {}}).fragile is fragile


# --- the limit per host -----------------------------------------------------
def test_the_limit_is_per_host_and_guesses_go_last():
    def service(port, name="http", host="10.0.0.5", method="probed"):
        return t.make_service(host, port, name, method=method)
    guess, ssh, other = service(80, method="table"), service(22, "ssh"), \
        service(80, host="10.0.0.6")
    services = [ssh, guess, service(81), service(993, "imaps"), other]
    probe, left_out = t.within_limit(services, 2)
    # recon is sure about 81 and 993; ssh is none of the templates' business and is free
    assert left_out == [guess] and probe == [ssh, service(81), service(993, "imaps"), other]
    # what an earlier task of the run did counts too, for that host
    probe, left_out = t.within_limit(services, 2, done=[("10.0.0.5", 8080)])
    assert left_out == [guess, service(993, "imaps")]
    assert t.within_limit(services, 0)[0] == [ssh, service(81), other]       # at least one


def test_listed_services_fit_into_a_finding():
    services = [t.make_service("10.0.0.5", 80), t.make_service("fd00::5", 443)]
    assert t.listed(services) == "10.0.0.5:80, [fd00::5]:443" and t.listed([]) == ""
    assert t.listed(services, 2) == t.listed(services)
    assert t.listed(services * 30, 2) == "10.0.0.5:80, [fd00::5]:443, ..."


def test_every_service_that_was_left_out_is_named_once(tmp_path):
    ctx = _ctx(tmp_path)

    def leave_out(why, *ports):
        t.name_left_out(ctx, "red.detect", "{} not checked", [
            t.make_service("10.0.0.5", p) for p in ports], why, ["detect", "skipped"])
    for port in range(8000, 8045):                     # follow-ups: one port each
        leave_out("too many ports", port)
    leave_out("the run was stopped", 8000, 8044, 9000)
    many, stopped = ctx.store.findings()
    assert many.title == "45 not checked" and stopped.evidence == "10.0.0.5:9000"
    assert many.detail.endswith("10.0.0.5:8039, ...")
    # The next run reads here what it cannot compare: the ports named, and only those.
    run = RunRecord(asdict(ctx.store.run))
    assert [run.module_checked("red.detect", "10.0.0.5", port)
            for port in ("8000", "8044", "9000", "80")] == [False, False, False, None]


# --- TargetGate -------------------------------------------------------------
def test_gate_refuses_itself_broadcast_and_foreign_addresses(tmp_path):
    gate = t.TargetGate(_ctx(tmp_path, scope=["10.0.0.0/24"]))
    assert gate.allows("10.0.0.5")
    assert gate.problem(ME) == "own-address"
    assert gate.problem("10.0.0.255") == gate.problem("10.0.0.0") == "not-a-host"
    assert gate.problem("224.0.0.251") == "not-a-host"
    assert gate.problem("192.0.2.7") == "out-of-scope"
    assert gate.problem("printer") == gate.problem("") == "not-an-address"


def test_gate_knows_the_ends_of_a_network_that_was_cut_up(tmp_path):
    """A range runs as the blocks it splits into, a /26 of the /24 as itself: their first
    and last address are ordinary hosts, and the run lists them one by one."""
    scope = ["10.0.0.64/26", "10.0.0.64", "10.0.0.127"]
    gate = t.TargetGate(_ctx(tmp_path, target="10.0.0.64/26", scope=scope))
    assert gate.allows("10.0.0.64") and gate.allows("10.0.0.127") and gate.allows("10.0.0.70")
    assert not gate.allows("10.0.0.63") and not gate.allows("10.0.0.128")
    # the target as typed is not what is compared: the run's scope is
    ranged = t.TargetGate(_ctx(tmp_path, target="10.0.0.4-7", scope=["10.0.0.4/30", "10.0.0.4",
                                                                     "10.0.0.7"]))
    assert all(ranged.allows(f"10.0.0.{n}") for n in (4, 5, 6, 7))
    assert not ranged.allows("10.0.0.8")
    named = t.TargetGate(_ctx(tmp_path, target="nas.lab.example",
                              scope=["nas.lab.example", "10.0.0.5/32"]))
    assert named.allows("10.0.0.5") and not named.allows("10.0.0.6")


def test_declared_scope_is_the_boundary_whatever_a_sensor_marked(tmp_path):
    # narrower than the launch target, and a passive sensor vouches for a foreign host
    gate = t.TargetGate(_ctx(tmp_path, target="10.0.0.0/24", scope=["10.0.0.5"]))
    assert gate.allows("10.0.0.5")
    assert not gate.allows("10.0.0.6")
    assert not gate.allows("192.0.2.7", marked=True)


def test_without_a_scope_the_launch_target_or_a_sensors_mark_decides(tmp_path):
    gate = t.TargetGate(_ctx(tmp_path, scope=None))
    assert gate.allows("10.0.0.6") and not gate.allows("192.0.2.7")
    assert gate.allows("192.0.2.7", marked=True)
    assert not gate.allows(ME, marked=True)
    assert not t.TargetGate(_ctx(tmp_path, target="", scope=[])).allows("10.0.0.6")
