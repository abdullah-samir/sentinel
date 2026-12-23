# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine L4 — authorized scope (the one boundary).

Pure: scope parsing/validation, the "this network" preset excluding the uplink,
fail-closed membership, the guardrails' list-aware scope-lock, and the
orchestrator empty-run reason. No scan/network.
"""
from __future__ import annotations

import ipaddress

import pytest

from core import scope as S
from core.config import Config
from core.orchestrator import validate_target


# --- parse / validate -------------------------------------------------------
def test_parse_scope_normalizes_and_dedups():
    out = S.parse_scope("10.0.1.0/24, 10.0.1.0/24 10.0.2.5\nhost.lab")
    assert out == ["10.0.1.0/24", "10.0.2.5/32", "host.lab"]


def test_parse_scope_accepts_list():
    assert S.parse_scope(["10.0.1.5", "lab.local"]) == ["10.0.1.5/32", "lab.local"]


def test_parse_scope_empty():
    assert S.parse_scope("") == [] and S.parse_scope(None) == []


def test_parse_scope_rejects_invalid():
    for bad in ("999.999.1.1", "10.0.1.0/99", "bad_host", "-host", "http://nas.lab/"):
        with pytest.raises(ValueError):
            S.parse_scope(bad)
    assert S.parse_scope("bad host") == ["bad", "host"]      # a space separates two entries


@pytest.mark.parametrize("name", [
    "cafe", "db", "5b", "1e5", "dead.beef", "a.db.cafe.de", "cafe-1", "nas.lab", "node.1",
    "10-0-0-5", "3-com.lab", "10.0.0.5.nip.io"])
def test_a_host_name_may_consist_of_hex_digits(name):
    assert S.parse_scope(name) == [name]
    assert validate_target(name) == name          # what can be scanned can be a scope


@pytest.mark.parametrize("bad", [
    "10.0.0.300", "10.0.0", "10", "10.0.0.5.6", "10..0.5", "10.0.0.5.", "010.0.0.5",
    "10.0.0.5b", "10.0.0.a", "10.0.0.x", "10.0.O.5",               # a slip in one part
    "10.1", "0x0a.1", "0x7f000001",       # to a resolver: 10.0.0.1 (twice) and 127.0.0.1
    "10.0.0.5:80", "10.0.0.0/33", "10.0.0.0/", "cafe/24", "cafe:db", "fe80:::1", "1:2:3",
    "fd00::/129",
    "10.0.0.9-3", "10.0.0.1-300", "10.0.0.5-10.0.1.9", "10.0.0.1-5-9", "10.0.0.1-"])
def test_a_mistyped_address_does_not_pass_for_a_host_name(bad):
    with pytest.raises(ValueError, match="malformed IP"):
        S.parse_scope(["10.0.0.0/24", bad])


def test_a_range_is_one_entry_however_it_is_written():
    assert S.parse_scope("10.0.0.8-15 10.0.0.8-10.0.0.15") == ["10.0.0.8-15"]
    for text in ("10.0.0.0-255", "10.0.0.7-7", "10.0.0.8-10.0.0.15"):
        assert S.parse_scope(text) == [validate_target(text)]


# --- "this network" preset --------------------------------------------------
def test_this_network_excludes_uplink_subnet():
    ifaces = [("eth0", "10.0.1.0/24"), ("wlan0", "192.168.1.0/24")]
    assert S.this_network(None, interfaces=ifaces, uplink_iface="wlan0") == ["10.0.1.0/24"]
    # uplink is eth0 instead -> the other subnet is the lab
    assert S.this_network(None, interfaces=ifaces, uplink_iface="eth0") == ["192.168.1.0/24"]


def test_this_network_offers_the_only_lan_when_it_is_the_uplink():
    """One Wi-Fi network plus a VPN overlay: the LAN is the lab, the overlay never is."""
    ifaces = [("wlan0", "10.0.0.0/24"), ("tailscale0", "100.101.102.103/32")]
    assert S.this_network(None, interfaces=ifaces, uplink_iface="wlan0") == ["10.0.0.0/24"]


@pytest.mark.parametrize("iface,cidr", [
    ("tailscale0", "100.64.0.0/10"), ("wg0", "10.8.0.0/24"), ("tun0", "10.9.0.0/24"),
    ("docker0", "172.17.0.0/16"), ("br-1a2b3c", "172.18.0.0/16"), ("veth12", "10.7.0.0/24"),
    ("podman0", "10.88.0.0/16"), ("lxdbr0", "10.77.0.0/24"), ("lxcbr0", "10.0.3.0/24"),
    ("eth1", "10.0.0.7/32"), ("eth1", "10.0.0.6/31"), ("eth1", "100.64.3.0/24"),
    ("eth1", "169.254.0.0/16"), ("eth1", "8.8.8.0/24"), ("eth1", "garbage"),
])
def test_this_network_never_offers_overlays_or_links(iface, cidr):
    ifaces = [(iface, cidr), ("wlan0", "10.0.0.0/24")]
    assert S.this_network(None, interfaces=ifaces, uplink_iface="wlan0") == ["10.0.0.0/24"]
    assert S.this_network(None, interfaces=ifaces[:1], uplink_iface="wlan0") == []


def test_this_network_never_offers_a_public_uplink():
    ifaces = [("ppp1", "8.8.8.8/32"), ("eth0", "8.8.4.0/24")]
    assert S.this_network(None, interfaces=ifaces, uplink_iface="eth0") == []


def test_this_network_wired_and_wireless_on_one_lan():
    ifaces = [("eth0", "10.0.0.0/24"), ("wlan0", "10.0.0.0/24"), ("eth1", "10.5.0.0/24")]
    assert S.this_network(None, interfaces=ifaces, uplink_iface="eth0") == ["10.5.0.0/24"]
    assert S.this_network(None, interfaces=ifaces[:2], uplink_iface="eth0") == ["10.0.0.0/24"]


@pytest.mark.parametrize("name,settings,gateway,subnet", [
    ("mgmt_ap", {"mgmt_ap_enabled": True}, "10.42.1.1", "10.42.1.0/24"),
    ("mgmt_ap", {"mgmt_ap_enabled": True, "mgmt_ap_ip": "10.5.0.1", "mgmt_ap_prefix": 26},
     "10.5.0.1", "10.5.0.0/26"),
    ("provisioning", {"provisioning_enabled": True}, "10.42.0.1", "10.42.0.0/24"),
])
def test_this_network_never_offers_the_appliances_own_hotspot(
        tmp_path, monkeypatch, name, settings, gateway, subnet):
    """Its clients are the maintainer's phones. It is a LAN that is not the uplink, so it
    used to be preferred over the real network."""
    import json
    state = tmp_path / "data" / "state"
    state.mkdir(parents=True)
    (state / f"{name}.json").write_text(json.dumps(settings))
    cfg = Config(root=tmp_path)
    ifaces = [("wlan0", "10.0.0.0/24"), ("wlan1", subnet)]

    def offered(own, which=ifaces):
        monkeypatch.setattr(S, "local_ips", lambda: own)
        return S.this_network(cfg, interfaces=which, uplink_iface="wlan0")
    assert offered({"10.0.0.99", gateway}) == ["10.0.0.0/24"]
    assert offered({gateway}, ifaces[1:]) == []              # nothing else is connected
    # somebody else's network that happens to use the same subnet is one to offer
    assert offered({"10.0.0.99"}) == [subnet]
    # and so is a lab this appliance is the gateway of, when that is no hotspot
    (state / f"{name}.json").unlink()
    assert offered({"10.0.0.99", gateway}) == [subnet]


def test_this_network_survives_unreadable_hotspot_settings(monkeypatch):
    class NoRoot:
        lab_subnet = ""
    assert S.this_network(NoRoot(), interfaces=[("eth0", "10.0.0.0/24")], uplink_iface="") \
        == ["10.0.0.0/24"]


def test_this_network_honors_pin(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.lab_subnet = "172.16.0.0/16"
    assert S.this_network(cfg, interfaces=[("eth0", "10.0.1.0/24")], uplink_iface="") \
        == ["172.16.0.0/16"]


# --- membership (fail-closed) -----------------------------------------------
def test_in_scope_and_multi():
    scope = ["10.0.1.0/24", "10.0.2.5"]
    assert S.in_scope("10.0.1.99", scope) is True
    assert S.in_scope("10.0.2.5", scope) is True
    assert S.in_scope("8.8.8.8", scope) is False
    ok, reason = S.scope_lock_ok_multi("8.8.8.8", scope)
    assert not ok and "outside declared scope" in reason


def test_in_scope_rejects_addresses_that_are_not_hosts(monkeypatch):
    monkeypatch.setattr(S, "_iface_networks", lambda: [])    # not on any of these networks
    scope = ["10.0.0.0/24"]
    assert S.in_scope("10.0.0.254", scope) is True
    assert S.in_scope("10.0.0.255", scope) is False          # broadcast
    assert S.in_scope("10.0.0.0", scope) is False            # network
    # a /31 or /32 has no edges, and one entry's edge may be a host of another
    assert S.in_scope("10.0.0.255", ["10.0.0.255"]) is True
    assert S.in_scope("10.0.0.6", ["10.0.0.6/31"]) is True
    assert S.in_scope("10.0.0.255", ["10.0.0.0/24", "10.0.0.0/16"]) is True
    assert S.in_scope("224.0.0.5", ["0.0.0.0/0"]) is False
    assert S.in_scope("lab.local", ["lab.local"]) is True    # names match as written
    assert S.in_scope("10.0.0.5", ["lab.local"]) is False


@pytest.mark.parametrize("scope,hosts,edges", [
    (["10.0.0.0/26"], [1, 62, 63], [0]),
    (["10.0.0.64/26"], [64, 65, 126, 127], []),
    (["10.0.0.192/26"], [192, 254], [255]),
    (["10.0.0.0/25", "10.0.0.128/25"], [1, 127, 128, 254], [0, 255]),
    # the range 10.0.0.1-14 as CIDR blocks
    (["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/30", "10.0.0.8/30", "10.0.0.12/31",
      "10.0.0.14/32"], [1, 2, 3, 4, 7, 8, 11, 12, 14], []),
])
def test_a_piece_of_a_network_begins_and_ends_with_hosts(monkeypatch, scope, hosts, edges):
    """Every entry used to be taken for a subnet of its own, so a run aimed at a piece of
    the LAN silently lost the machines at both ends of each piece."""
    monkeypatch.setattr(S, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])
    f = S.HostFilter(scope, own=[])
    assert [n for n in hosts if not S.in_scope(f"10.0.0.{n}", scope)] == []
    assert [n for n in hosts if f.problem(f"10.0.0.{n}")] == []
    assert [n for n in edges if S.in_scope(f"10.0.0.{n}", scope)] == []
    assert {f.problem(f"10.0.0.{n}") for n in edges} <= {"not-a-host"}
    # membership itself is as strict as before
    outside = [n for n in range(256) if n not in hosts + edges and not any(
        ipaddress.ip_address(f"10.0.0.{n}") in ipaddress.ip_network(e) for e in scope)]
    assert [n for n in outside if S.in_scope(f"10.0.0.{n}", scope)] == []
    assert {f.problem(f"10.0.0.{n}") for n in outside} <= {"out-of-scope", "not-a-host"}


def test_in_scope_reads_the_interfaces_only_for_an_edge_address(monkeypatch):
    """It is asked about every asset and every fact; reading them runs a program."""
    reads = []
    monkeypatch.setattr(S, "_iface_networks", lambda: reads.append(1) or [])
    scope = ["10.0.0.0/26", "10.9.0.0/24"]
    assert all(S.in_scope(f"10.0.0.{n}", scope) for n in range(1, 63))
    assert not S.in_scope("10.0.0.200", scope) and not S.in_scope("224.0.0.5", scope)
    assert reads == []
    assert not S.in_scope("10.0.0.63", scope) and reads == [1]


# --- can this address be a host at all? -------------------------------------
@pytest.mark.parametrize("ip", [
    "10.0.0.99", "fd00::99",                                 # the appliance itself
    "10.0.0.0", "10.0.0.255", "255.255.255.255", "10.0.5.4", "10.0.5.7",
    "224.0.0.251", "239.255.255.250", "ff02::1", "0.0.0.0", "::", "127.0.0.1", "::1",
    "169.254.10.10", "fe80::1", "240.0.0.1", "nas.lan", "", None])
def test_not_a_scannable_host(ip):
    kw = dict(own=["10.0.0.99", "fd00::99"], networks=["10.0.0.0/24", "10.0.5.4/30"])
    assert S.is_scannable_host(ip, **kw) is False
    assert S.is_scannable_host(ip, ["10.0.0.0/8", "fd00::/8", "0.0.0.0/0"], **kw) is False


def test_scannable_host_and_scope():
    kw = dict(own=["10.0.0.99"], networks=["10.0.0.0/24"])
    for ip in ("10.0.0.5", "fd00::5", "8.8.8.8"):
        assert S.is_scannable_host(ip, **kw) is True         # no scope given: no lock here
        assert S.is_scannable_host(ip, [], **kw) is False    # an empty scope admits nothing
    assert S.is_scannable_host("10.0.0.5", ["10.0.0.0/24"], **kw) is True
    assert S.is_scannable_host("10.0.1.5", ["10.0.0.0/24"], **kw) is False
    # the edge of the LAN is no host even inside a much larger scope
    assert S.is_scannable_host("10.0.0.255", ["10.0.0.0/8"], **kw) is False
    assert S.is_scannable_host("10.0.0.7", ["10.0.0.6/31"], own=[], networks=[]) is True


def test_scannable_host_reads_this_machines_interfaces(monkeypatch):
    monkeypatch.setattr(S, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(S, "_iface_networks", lambda: [("eth0", "10.0.0.0/25")])
    assert S.is_scannable_host("10.0.0.99") is False
    assert S.is_scannable_host("10.0.0.127") is False
    assert S.is_scannable_host("10.0.0.126") is True


def test_host_filter_says_why():
    f = S.HostFilter(["10.0.0.0/24"], own=["10.0.0.99"], networks=[])
    assert [f.problem(x) for x in ("10.0.0.5", "10.0.0.99", "10.0.0.255", "10.1.0.5", "x")] \
        == ["", "own-address", "not-a-host", "out-of-scope", "not-an-address"]
    private = S.HostFilter(None, own=[], networks=[], private_only=True)
    assert private("10.0.0.5") and not private("8.8.8.8")


def test_recording_boundary_order():
    from types import SimpleNamespace as NS
    ctx = NS(scope=["10.0.0.0/24", "nas.lab"], target="10.9.0.0/24", config=NS(scope=[]))
    assert S.recording_boundary(ctx, "10.5.0.0/24, 10.6.0.1") == ["10.5.0.0/24", "10.6.0.1"]
    assert S.recording_boundary(ctx) == ["10.0.0.0/24", "nas.lab"]
    assert S.recording_boundary(NS(target="10.9.0.7/24")) == ["10.9.0.0/24"]
    assert S.recording_boundary(NS(target="(capture)")) == []


def test_multi_empty_scope_rejects():
    ok, reason = S.scope_lock_ok_multi("10.0.1.9", [])
    assert not ok and "no scope declared" in reason


# --- guardrails use the scope list ------------------------------------------
def test_guardrails_scope_list_any_match():
    from core.triggers import TriggerGuardrails, TriggerTask
    g = TriggerGuardrails(
        launch_target="10.0.9.0/24",            # different from scope on purpose
        max_tasks=100, max_depth=10, wall_clock_seconds=0,
        authorized_run=True, authorized_lab=True, is_offensive=lambda n: False,
        scope=["10.0.1.0/24", "10.0.2.0/24"])
    in_task = TriggerTask(rule_id="r", module="red.detect", target="10.0.2.9",
                          port=80, options={}, depth=1, fact_key="f1")
    out_task = TriggerTask(rule_id="r", module="red.detect", target="10.0.9.9",
                           port=80, options={}, depth=1, fact_key="f2")
    ok, _ = g.check(in_task)
    assert ok is True                             # inside scope entry #2
    ok2, reason = g.check(out_task)
    assert ok2 is False and "scope" in reason     # launch_target ignored; scope wins


def test_guardrails_no_scope_falls_back_to_launch_target():
    from core.triggers import TriggerGuardrails, TriggerTask
    g = TriggerGuardrails(
        launch_target="10.0.1.0/24", max_tasks=100, max_depth=10,
        wall_clock_seconds=0, authorized_run=True, authorized_lab=True,
        is_offensive=lambda n: False)            # no scope -> pre-L4 behavior
    t = TriggerTask(rule_id="r", module="red.detect", target="10.0.1.5",
                    port=80, options={}, depth=1, fact_key="f")
    assert g.check(t)[0] is True


# --- orchestrator empty-run reason ------------------------------------------
def test_empty_run_reason():
    from core.orchestrator import _empty_run_reason

    class _Run:
        assets = []
        findings = []

    r = _Run()
    assert "no scope was declared" in _empty_run_reason(r, [])
    assert "no live, in-scope hosts" in _empty_run_reason(r, ["10.0.1.0/24"])

    class _F:
        def __init__(self, sev, typ="", title=""):
            self.severity, self.type, self.title = sev, typ, title

    r.findings = [_F("info", "skipped", "skipped: nmap not installed")]
    assert "every module skipped" in _empty_run_reason(r, ["10.0.1.0/24"])
    r.findings = [_F("high", "open_service", "telnet open")]
    assert _empty_run_reason(r, ["10.0.1.0/24"]) == ""      # substantive -> no reason
    r.findings = []
    r.assets = [{"ip": "10.0.1.5"}]
    assert _empty_run_reason(r, ["10.0.1.0/24"]) == ""      # asset found -> no reason


# --- config env -------------------------------------------------------------
def test_config_scope_env(monkeypatch):
    monkeypatch.setenv("SENTINEL_SCOPE", "10.0.1.0/24, 10.0.2.5")
    cfg = Config.from_env()
    assert cfg.scope == ["10.0.1.0/24", "10.0.2.5/32"]
    monkeypatch.setenv("SENTINEL_SCOPE", "garbage/99")
    assert Config.from_env().scope == []                     # invalid -> empty (fail-closed)
    monkeypatch.setenv("SENTINEL_SCOPE", "10.0.0.0/24,db")   # one name used to undo it all
    assert Config.from_env().scope == ["10.0.0.0/24", "db"]


def test_a_scope_that_cannot_be_read_is_not_the_same_as_none(tmp_path, monkeypatch):
    from core.orchestrator import ScopeError, run_workflow
    from core.scope import unread_limit
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text("w: {steps: [red.recon_nmap]}")
    monkeypatch.setattr("core.registry.discover", lambda: None)
    for setting, declared, fine in (("10.0.0.0/99", [], False), ("10.0.0.0/99", ["10.0.0.5"], True),
                                    ("", [], True), (" ", [], True)):
        monkeypatch.setenv("SENTINEL_SCOPE", setting)
        assert (unread_limit(declared) == "") is fine
        cfg = Config(root=tmp_path, scope=declared)
        with pytest.raises(ValueError) as said:       # with a scope: refused for another reason
            run_workflow("w", "10.0.0.5" if not fine else "10.0.9.9;", config=cfg)
        assert isinstance(said.value, ScopeError) is not fine
        assert ("SENTINEL_SCOPE" in str(said.value)) is not fine
    assert not list(cfg.results_dir.glob("*.json"))


# --- local_ips: the appliance's own addresses (so recon never scans itself) -
def test_local_ips_parses_v4_v6_excludes_loopback(monkeypatch):
    import types
    v4 = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
          "2: wlan0    inet 10.0.1.99/24 brd 10.0.1.255 scope global wlan0\n")
    v6 = ("1: lo    inet6 ::1/128 scope host \n"
          "2: wlan0    inet6 fe80::1234/64 scope link \n")

    def fake_run(args, **kw):
        return types.SimpleNamespace(stdout=v4 if "-4" in args else v6)

    monkeypatch.setattr(S.subprocess, "run", fake_run)
    ips = S.local_ips()
    assert "10.0.1.99" in ips and "fe80::1234" in ips
    assert "127.0.0.1" not in ips and "::1" not in ips


def test_local_ips_empty_on_failure(monkeypatch):
    def boom(*a, **k):
        raise OSError("no ip tool")
    monkeypatch.setattr(S.subprocess, "run", boom)
    assert S.local_ips() == set()                            # fail-open: never raises
