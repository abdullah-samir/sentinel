"""Unit tests for dashboard.discovery — on-demand Wi-Fi sweeps, the quick host
discovery, the single-adapter fallback for background mode, and the background
monitor. No real radios/nmap: airodump/set-mode are injected, and hosts live on a
simulated LAN with its own clock."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess

import pytest

from core import airsearch, hostdisc as hd
from core import state as core_state
from core.config import Config
from core.state import InterfaceRegistry
from dashboard import discovery as disc
from dashboard import interfaces as ifm
from tests.core.iw_world import CHIP, NANO, STICK_24, World

CSV = (
    "\r\nBSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
    "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\r\n"
    "AA:BB:CC:DD:EE:01, t, t, 6, 54, WPA2, CCMP, PSK, -40, 10, 0, 0.0.0.0, 5, Net1, \r\n"
    "\r\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\r\n"
    "11:22:33:44:55:66, t, t, -50, 5, AA:BB:CC:DD:EE:01, \r\n"
)


def _reg(tmp_path):
    return InterfaceRegistry(tmp_path / "data" / "state" / "interfaces.json")


def _wlan(iface, selectable=True, busy=False, holder="", unsafe=False, capable=True):
    return {"iface": iface, "selectable": selectable, "busy": busy, "holder": holder,
            "unsafe": unsafe, "capable": capable, "note": ""}


def _choices(rows):
    def _f(config, registry, default=""):
        return list(rows)
    return _f


# --- clamp (settable duration bounds) -------------------------------------
def test_clamp_seconds():
    assert disc.clamp_seconds(99) == 99
    assert disc.clamp_seconds(9999) == 120
    assert disc.clamp_seconds(0) == 1
    assert disc.clamp_seconds("abc") == disc.DISCOVERY_DEFAULT_SECONDS


# --- Wi-Fi discovery: claim -> sweep -> release -> restore managed --------
def test_discover_wifi_claims_sweeps_releases_restores(tmp_path, monkeypatch):
    monkeypatch.setattr(ifm, "monitor_interface_choices", _choices([_wlan("wlan1")]))
    monkeypatch.setattr(core_state, "default_route_iface", lambda: "eth0")
    monkeypatch.setattr(core_state, "ssh_iface", lambda: "")
    reg = _reg(tmp_path)
    seen = {}

    def fake_airodump(iface, outdir, seconds):
        seen["seconds"] = seconds
        seen["busy_during"] = reg.busy_reason(iface, "someone-else")  # busy mid-sweep
        (outdir / "disc-01.csv").write_text(CSV, encoding="utf-8")

    modes = []

    def fake_setmode(iface, mode):
        modes.append(mode)
        return (True, f"{iface} {mode}")

    res = disc.discover_wifi(Config(root=tmp_path), reg, seconds=7,
                             airodump_fn=fake_airodump, set_mode_fn=fake_setmode)
    assert res["ok"] and res["iface"] == "wlan1"
    assert seen["seconds"] == 7                       # settable duration respected
    assert seen["busy_during"] != ""                  # claimed during the sweep
    assert modes == ["monitor", "managed"]            # set monitor, restored managed
    assert reg.busy_reason("wlan1", "x") == ""        # released afterwards
    assert any(t["kind"] == "ap" and t["value"] == "AA:BB:CC:DD:EE:01"
               for t in res["targets"])
    assert any(t["kind"] == "client" for t in res["targets"])


def test_discover_wifi_releases_on_error(tmp_path, monkeypatch):
    """An abandoned/failed sweep still restores managed and releases the radio."""
    monkeypatch.setattr(ifm, "monitor_interface_choices", _choices([_wlan("wlan1")]))
    monkeypatch.setattr(core_state, "default_route_iface", lambda: "eth0")
    monkeypatch.setattr(core_state, "ssh_iface", lambda: "")
    reg = _reg(tmp_path)
    modes = []

    def boom(iface, outdir, seconds):
        raise RuntimeError("radio died")

    res = disc.discover_wifi(Config(root=tmp_path), reg, seconds=5, airodump_fn=boom,
                             set_mode_fn=lambda i, m: (modes.append(m) or (True, "")))
    assert not res["ok"] and "radio died" in res["error"]
    assert "managed" in modes                         # restored despite the error
    assert reg.busy_reason("wlan1", "x") == ""        # released despite the error


def test_discover_wifi_no_free_adapter(tmp_path, monkeypatch):
    monkeypatch.setattr(ifm, "monitor_interface_choices",
                        _choices([_wlan("wlan1", selectable=False, busy=True,
                                        holder="Wi-Fi scan / Full Audit")]))
    res = disc.discover_wifi(Config(root=tmp_path), _reg(tmp_path), seconds=5,
                             airodump_fn=lambda *a: None, set_mode_fn=lambda *a: (True, ""))
    assert not res["ok"] and "no free monitor" in res["error"]


# --- quick host discovery (core.hostdisc on a short plan) ------------------
OWN = "10.0.0.2"


def _mac(n):
    return f"02:00:00:00:00:{n:02x}"


class FakeLAN(hd.SystemBackend):
    """A directly connected network on eth0 with a fake clock.

    hosts: ip -> how it can be found, any of "unicast", "arp", "heard"."""

    def __init__(self, hosts=None, net="10.0.0.0/24", own=OWN):
        self.t = 1000.0
        self.hosts = hosts or {}
        self.net, self.own = ipaddress.ip_network(net), own
        self.table, self.touched, self.listening = {}, [], 0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += max(0.0, seconds)

    def local_networks(self):
        return [hd.LocalNet("eth0", self.net, self.own, True)]

    def own_macs(self):
        return []

    def default_gateway(self):
        return ("", "")

    def neigh_show(self, iface):
        return [(ip, m, st) for ip, (m, st) in self.table.items()]

    def _reply(self, ip, how):
        self.touched.append(ip)
        if how in self.hosts.get(ip, ()):
            _a, _b, m, n = map(int, ip.split("."))
            self.table[ip] = (f"02:00:00:00:{m:02x}:{n:02x}", "REACHABLE")

    def neigh_probe(self, iface, pairs):
        for ip, _m in pairs:
            self._reply(ip, "unicast")
        return (True, "")

    def udp_poke(self, ips, rate, tick=None):
        sent = 0
        for ip in ips:
            self._reply(ip, "arp")
            sent += 1
            self.t += 1.0 / rate
            if tick and sent % int(rate) == 0 and tick():
                break
        return sent

    def passive_start(self, iface):
        self.listening += 1
        lan = self

        class Ear:
            def drain(self):
                return {ip: _mac(int(ip.split(".")[-1]))
                        for ip, how in lan.hosts.items() if "heard" in how}

            def stop(self):
                pass

        return (Ear(), "")


@pytest.fixture(autouse=True)
def _sealed(monkeypatch):
    """No test here may start nmap or read this machine's addresses."""
    real, leaked = subprocess.run, []

    def guard(argv, *a, **k):
        if "nmap" in argv:
            leaked.append(argv)
            raise FileNotFoundError("nmap")
        return real(argv, *a, **k)

    monkeypatch.setattr(subprocess, "run", guard)
    monkeypatch.setattr(disc.scope_mod, "local_ips", lambda: set())
    yield
    assert leaked == []


def _no_nmap(specs, hints):
    return {}


def _ips(res):
    return [t["value"] for t in res["targets"]]


def _remember(cfg, *last_octets, net="10.0.0.0/24"):
    known = hd.KnownHosts(hd.KnownHosts.path_for(cfg))
    known.record(net, "", [hd.HostEvidence(ip=f"10.0.0.{n}", mac=_mac(n))
                                     for n in last_octets])
    known.save()


def test_hosts_from_every_method_are_listed_with_how_they_were_found(tmp_path):
    cfg = Config(root=tmp_path)
    _remember(cfg, 20, 99)                                   # .99 has left the network
    lan = FakeLAN({"10.0.0.20": ("unicast",), "10.0.0.9": ("arp",), "10.0.0.30": ("heard",)})
    res = disc.discover_hosts(
        "10.0.0.0/24", config=cfg, backend=lan,
        nmap_ping=lambda specs, hints: {"10.0.0.110": {"mac": _mac(110)}})
    assert res["ok"] and res["subnet"] == "10.0.0.0/24" and res["error"] == ""
    assert _ips(res) == ["10.0.0.9", "10.0.0.20", "10.0.0.30", "10.0.0.110"]   # numeric order
    by_ip = {t["value"]: t for t in res["targets"]}
    assert all(t["kind"] == "host" and t["display"] == ip for ip, t in by_ip.items())
    assert {ip: t["tag"] for ip, t in by_ip.items()} == {
        "10.0.0.9": "ARP", "10.0.0.20": "known", "10.0.0.30": "heard", "10.0.0.110": "ping"}
    assert by_ip["10.0.0.20"]["methods"] == ["arp-unicast"]
    assert by_ip["10.0.0.20"]["found_by"] == [hd.METHOD_LABELS["arp-unicast"]]
    assert "1 host seen before did not answer." in res["note"]


def test_every_engine_method_has_a_short_tag():
    assert set(disc._METHOD_TAGS) == set(hd.METHOD_LABELS)


def test_the_sweep_and_the_scan_share_one_memory(tmp_path):
    cfg = Config(root=tmp_path)
    lan = FakeLAN({"10.0.0.20": ("arp", "unicast")})
    assert _ips(disc.discover_hosts("10.0.0.0/24", config=cfg, backend=lan,
                                    nmap_ping=_no_nmap)) == ["10.0.0.20"]
    # what the sweep saw is in the file the recon plugin reads ...
    known = hd.KnownHosts(hd.KnownHosts.path_for(cfg))
    assert set(known.candidates("10.0.0.0/24")) == {"10.0.0.20"}
    # ... and lets the next one find the host while it ignores broadcasts
    deaf = FakeLAN({"10.0.0.20": ("unicast",)})
    res = disc.discover_hosts("10.0.0.0/24", config=cfg, backend=deaf, nmap_ping=_no_nmap)
    assert [t["tag"] for t in res["targets"]] == ["known"]


def test_memory_and_listener_can_be_switched_off(tmp_path):
    cfg = Config(root=tmp_path, nmap_discovery_memory=False, nmap_discovery_passive=False)
    lan = FakeLAN({"10.0.0.9": ("arp",), "10.0.0.30": ("heard",)})
    res = disc.discover_hosts("10.0.0.0/24", config=cfg, backend=lan, nmap_ping=_no_nmap)
    assert _ips(res) == ["10.0.0.9"] and lan.listening == 0
    assert not hd.KnownHosts.path_for(cfg).exists()


def test_own_and_edge_addresses_are_never_probed_or_listed(monkeypatch, tmp_path):
    # .77 is a second address of the appliance that the engine's own inventory lacks
    monkeypatch.setattr(disc.scope_mod, "local_ips", lambda: {OWN, "10.0.0.77", "fe80::1"})
    mine = {"10.0.0.0", OWN, "10.0.0.77", "10.0.0.255"}
    lan = FakeLAN({ip: ("arp", "heard") for ip in mine | {"10.0.0.9"}})
    asked = []

    def ping(specs, hints):
        asked.extend(specs)
        return {ip: {} for ip in mine | {"10.0.0.9"}}

    res = disc.discover_hosts("10.0.0.0/24", config=Config(root=tmp_path), backend=lan,
                              nmap_ping=ping)
    assert _ips(res) == ["10.0.0.9"]
    assert asked and not mine & (set(asked) | set(lan.touched))


@pytest.mark.parametrize("subnet,lan_net,hosts", [
    ("10.0.0.0/25", "10.0.0.0/24", ["10.0.0.9", "10.0.0.127"]),
    ("10.0.0.128/25", "10.0.0.0/24", ["10.0.0.128"]),
    ("10.0.1.0/24", "10.0.0.0/22", ["10.0.1.0", "10.0.1.9", "10.0.1.255"]),
    ("10.0.0.0/23", "10.0.0.0/22", ["10.0.0.9", "10.0.0.127", "10.0.0.128", "10.0.0.255",
                                    "10.0.1.0", "10.0.1.9", "10.0.1.255"])])
def test_the_ends_of_a_typed_part_of_the_lan_are_ordinary_hosts(subnet, lan_net, hosts):
    """The launcher always proposes a /24. On a larger LAN its first and last address can
    be hosts; only the LAN's own network and broadcast address never are."""
    every = {"10.0.0.0", "10.0.0.9", "10.0.0.127", "10.0.0.128", "10.0.0.255", "10.0.1.0",
             "10.0.1.9", "10.0.1.255"}
    edges = {"10.0.0.0"} | ({"10.0.0.255"} if lan_net.endswith("/24") else set())
    lan = FakeLAN({ip: ("arp", "heard") for ip in every}, net=lan_net, own="10.0.0.77")
    asked = []
    res = disc.discover_hosts(subnet, backend=lan, nmap_ping=lambda specs, hints: (
        asked.extend(specs), {ip: {} for ip in every})[1])
    assert res["ok"] and _ips(res) == hosts
    assert not edges & (set(asked) | set(lan.touched))


def test_a_subnet_behind_a_router_keeps_its_edges_out(monkeypatch):
    calls = []

    def cli(**kw):
        calls.append(kw["exclude"])
        return lambda specs, hints: {ip: {} for ip in ("192.168.50.0", "192.168.50.5",
                                                       "192.168.50.255")}
    monkeypatch.setattr(hd, "nmap_ping_cli", cli)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    res = disc.discover_hosts("192.168.50.0/24", backend=FakeLAN())
    assert calls == [["192.168.50.0", "192.168.50.255"]] and _ips(res) == ["192.168.50.5"]


def test_unreadable_interfaces_mean_the_typed_edges(monkeypatch):
    class Blind(FakeLAN):
        def local_networks(self):
            raise OSError("no ip command")

    seen = []
    res = disc.discover_hosts("10.0.0.0/24", backend=Blind(), nmap_ping=lambda specs, hints: (
        seen.extend(specs), {ip: {} for ip in ("10.0.0.0", "10.0.0.9", "10.0.0.255")})[1])
    assert res["ok"] and seen == ["10.0.0.0/24"] and _ips(res) == ["10.0.0.9"]


def test_without_a_configuration_nothing_says_which_network_is_meant():
    lan = FakeLAN()
    res = disc.discover_hosts("", backend=lan, nmap_ping=_no_nmap)
    assert res == {"ok": False, "subnet": "", "targets": [],
                   "error": "no network was given: enter the one to look at"}
    assert lan.touched == []


@pytest.mark.parametrize("address,why", [
    (OWN, "this appliance's own address"), ("10.0.0.255", "broadcast address"),
    ("10.0.0.0", "network or broadcast address")])
def test_an_address_that_cannot_be_a_host_is_refused_with_the_reason(monkeypatch, address, why):
    monkeypatch.setattr(disc.scope_mod, "local_ips", lambda: {OWN})
    lan = FakeLAN()
    res = disc.discover_hosts(address, backend=lan, nmap_ping=_no_nmap)
    assert not res["ok"] and why in res["error"] and lan.touched == []


# the nmap pass: what reaches the command line, and the time limit
def _fake_cli(monkeypatch, lan, takes=0.0, finds=()):
    """Replace the engine's nmap command; returns the calls it receives. A call that takes
    longer than its timeout is stopped there, with what it had found (as the real one).
    `takes`: seconds, or a function of the call's targets."""
    calls = []

    def cli(**kw):
        def run(specs, hints):
            calls.append({**kw, "specs": list(specs), "onlink": hints.get("onlink")})
            needs = takes(specs) if callable(takes) else takes
            lan.t += min(needs, kw["timeout"])
            nets = [ipaddress.ip_network(s) for s in specs]
            found = hd.PingHosts({ip: {} for ip in finds
                                  if any(ipaddress.ip_address(ip) in n for n in nets)})
            if needs > kw["timeout"]:
                found.problem = "nmap was stopped, before it was through"
            return found
        return run

    monkeypatch.setattr(hd, "nmap_ping_cli", cli)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    return calls


@pytest.mark.parametrize("subnet,connected", [
    ("10.0.0.0/24", "10.0.0.0/24"), ("10.0.0.0/23", "10.0.0.0/23"),
    ("10.0.0.0/22", "10.0.0.0/22"),              # connected, but too large for the ARP sweep
    ("10.0.0.0/16", "10.0.0.0/24"),              # partly connected
    ("192.168.50.0/24", "10.0.0.0/24")])         # behind a router
@pytest.mark.parametrize("privileged", [True, False])
def test_the_control_returns_within_its_time_limit(monkeypatch, tmp_path, subnet, connected,
                                                   privileged):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    cfg = Config(root=tmp_path, nmap_privileged=privileged)
    _remember(cfg, *range(100, 140), net=connected)          # forty silent hosts to wait for
    lan = FakeLAN({"10.0.0.9": ("arp",)}, net=connected)
    calls = _fake_cli(monkeypatch, lan, takes=1000.0)
    res = disc.discover_hosts(subnet, config=cfg, backend=lan)
    assert res["ok"] and lan.t - 1000.0 <= 30
    # nmap runs as the settings say, and each call may take only what is left of the time
    assert all(c["privileged"] is privileged and 3 <= c["timeout"] <= 25 for c in calls)


@pytest.mark.parametrize("connected,subnet,wifi,as_root,without", [
    ("10.0.0.0/24", "10.0.0.0/24", True, "40", "760"),        # an address costs 19 packets
    ("10.0.0.0/16", "10.0.0.0/16", True, "100", "800"),
    ("10.0.0.0/24", "192.0.2.0/24", True, "800", "800"),      # behind a router
    ("10.0.0.0/24", "192.0.2.0/24", False, "no limit", "no limit")])
@pytest.mark.parametrize("root", [True, False])
def test_over_wifi_nmap_goes_no_faster_than_in_a_scan(monkeypatch, tmp_path, connected, subnet,
                                                      wifi, as_root, without, root):
    lan, ran = FakeLAN(net=connected), []
    lan.is_wireless = lambda iface: wifi
    lan.default_gateway = lambda: ("10.0.0.1", "eth0")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", lambda argv, **_kw: (
        ran.append(argv), subprocess.CompletedProcess(argv, 0, "<nmaprun/>", ""))[1])
    disc.discover_hosts(subnet, config=Config(root=tmp_path, nmap_privileged=root), backend=lan)
    assert {argv[argv.index("--max-rate") + 1] if "--max-rate" in argv else "no limit"
            for argv in ran} == {as_root if root else without}


def test_a_network_too_large_for_the_paced_sweep_goes_to_nmap_whole(monkeypatch, tmp_path):
    # Sweeping it would run out of time with most of it unchecked. How many nmap passes the
    # engine makes is its own business (at least two on a connected network: one broadcast
    # pass is never a census), so only what each pass covers is checked here.
    lan = FakeLAN(net="10.0.0.0/22")
    calls = _fake_cli(monkeypatch, lan, takes=20.0)
    res = disc.discover_hosts("10.0.0.0/22", config=Config(root=tmp_path), backend=lan)
    assert res["ok"] and lan.touched == []
    assert calls and all(c["specs"] == ["10.0.0.0/22"] for c in calls)
    assert "larger than 510 addresses" in res["note"]


def test_a_cut_short_discovery_says_so_and_spreads_what_it_missed(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    lan = FakeLAN({"10.0.0.9": ("arp",)})
    calls = _fake_cli(monkeypatch, lan, takes=7.0)
    res = disc.discover_hosts("10.0.0.0/24", backend=lan,
                              config=Config(root=tmp_path, nmap_privileged=True))
    # every address had its turn in the ARP sweep: only the second look was cut short
    assert res["note"] == "Stopped at the 25 s limit; a full scan looks longer."
    asked = [int(ip.split(".")[-1]) for c in calls for ip in c["specs"]]
    assert 0 < len(asked) < 252 and len(set(asked)) == len(asked)
    assert min(asked) < 10 and max(asked) > 245              # not just the low addresses


@pytest.mark.parametrize("subnet,connected,found", [
    ("192.168.50.0/24", "10.0.0.0/24", ["192.168.50.5"]),            # behind a router
    ("192.168.0.0/16", "10.0.0.0/24", ["192.168.50.5"]),
    ("10.0.0.0/16", "10.0.0.0/24", ["10.0.0.9", "10.0.3.5", "10.0.50.5"]),   # partly connected
    ("10.0.0.0/22", "10.0.0.0/22", ["10.0.0.9", "10.0.3.5"])])       # one large LAN
def test_an_nmap_pass_stopped_at_the_limit_is_not_shown_as_complete(
        monkeypatch, tmp_path, subnet, connected, found):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    lan = FakeLAN({"10.0.0.9": ("arp",)}, net=connected)
    # groups of single addresses are quick, a whole network takes many minutes
    calls = _fake_cli(monkeypatch, lan, takes=lambda specs: 1000.0 if "/" in specs[0] else 1.0,
                      finds=("192.168.50.5", "10.0.50.5", "10.0.3.5", "10.0.0.9"))
    res = disc.discover_hosts(subnet, config=Config(root=tmp_path), backend=lan)
    assert res["ok"] and calls and _ips(res) == found        # what it had found is kept ...
    assert "Stopped at the 25 s limit; a full scan looks longer." in res["note"]    # ... and said
    assert "nmap was stopped" not in res["note"].lower()                            # ... once


def test_a_routed_pass_that_finished_in_time_is_not_called_cut_short(monkeypatch, tmp_path):
    lan = FakeLAN()
    _fake_cli(monkeypatch, lan, takes=24.0, finds=("192.168.50.5",))
    res = disc.discover_hosts("192.168.50.0/24", config=Config(root=tmp_path), backend=lan)
    assert _ips(res) == ["192.168.50.5"] and res["note"] == ""


def test_a_cut_short_second_look_covers_another_part_next_time(monkeypatch, tmp_path):
    looked = set()
    for _ in range(20):
        lan = FakeLAN({"10.0.0.9": ("arp",)})
        calls = _fake_cli(monkeypatch, lan, takes=7.0)               # time for one group
        disc.discover_hosts("10.0.0.0/24", config=Config(root=tmp_path), backend=lan)
        looked.update(calls[0]["specs"])
    assert len(looked) > disc._NMAP_GROUP


def _nmap_says(monkeypatch, *replies):
    """The engine's nmap command answers with these, one call after the other: the hosts it
    found and its `problem`, or an exception."""
    left = list(replies)

    def run(specs, hints):
        reply = left.pop(0) if len(left) > 1 else left[0]
        if isinstance(reply, Exception):
            raise reply
        ips, problem = reply
        found = hd.PingHosts({ip: {} for ip in ips if ip in specs or "/" in specs[0]})
        found.problem = problem
        return found

    monkeypatch.setattr(hd, "nmap_ping_cli", lambda **kw: run)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")


def test_why_nmap_failed_is_told(monkeypatch, tmp_path):
    refused = "sudo did not let it run as root (a password is required)"
    _nmap_says(monkeypatch, RuntimeError(refused))
    res = disc.discover_hosts("10.0.0.0/24", config=Config(root=tmp_path),
                              backend=FakeLAN({"10.0.0.9": ("arp",)}))
    assert _ips(res) == ["10.0.0.9"]                    # the ARP sweep found this one
    assert res["note"].endswith(f" Nmap ping pass failed: {refused}.")
    # it ran, but something went wrong in one of the groups: told once, hosts kept
    partly = "nmap reported: no route to host; hosts it had not reached may be missing"
    _nmap_says(monkeypatch, (["10.0.0.200"], ""), (["10.0.0.200"], partly),
               (["10.0.0.200"], ""))
    res = disc.discover_hosts("10.0.0.0/24", config=Config(root=tmp_path / "b"),
                              backend=FakeLAN({"10.0.0.9": ("arp",)}))
    assert _ips(res) == ["10.0.0.9", "10.0.0.200"]
    assert res["note"].endswith(" " + partly[:1].upper() + partly[1:] + ".")
    assert res["note"].count(partly[1:]) == 1


def test_nmap_looks_too_when_the_sweep_found_nobody_new_or_failed(monkeypatch, tmp_path):
    cfg = Config(root=tmp_path)
    _remember(cfg, 20)
    lan = FakeLAN({"10.0.0.20": ("unicast", "arp")})         # a repeated discovery
    _fake_cli(monkeypatch, lan, takes=1.0, finds=("10.0.0.20", "10.0.0.77"))
    res = disc.discover_hosts("10.0.0.0/24", config=cfg, backend=lan)
    assert [(t["value"], t["tag"]) for t in res["targets"]] == [
        ("10.0.0.20", "known"), ("10.0.0.77", "ping")]

    class NoSocket(FakeLAN):
        def udp_poke(self, ips, rate, tick=None):
            raise OSError("no socket")

    lan = NoSocket()
    _fake_cli(monkeypatch, lan, takes=1.0, finds=("10.0.0.77",))
    res = disc.discover_hosts("10.0.0.0/24", backend=lan)
    assert _ips(res) == ["10.0.0.77"] and "ARP sweep failed: no socket" in res["note"]
    # both failed: an error with both reasons. Only nmap failed: the sweep's answer counts
    _nmap_says(monkeypatch, RuntimeError("nmap could not be started"))
    res = disc.discover_hosts("10.0.0.0/24", backend=NoSocket())
    assert not res["ok"] and "no socket" in res["error"] and "not be started" in res["error"]
    res = disc.discover_hosts("10.0.0.0/24", backend=FakeLAN())
    assert res["ok"] and res["targets"] == [] and "could not be started" in res["note"]


def test_a_failed_group_does_not_cost_the_hosts_of_the_others(monkeypatch, tmp_path):
    calls = []

    def run(specs, hints):
        calls.append(specs)
        if len(calls) > 1:
            raise RuntimeError("nmap reported: network is unreachable")
        return hd.PingHosts({specs[0]: {}})

    monkeypatch.setattr(hd, "nmap_ping_cli", lambda **kw: run)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    res = disc.discover_hosts("10.0.0.0/24", config=Config(root=tmp_path), backend=FakeLAN())
    assert res["ok"] and _ips(res) == [calls[0][0]] and len(calls) == 2
    assert res["note"].endswith(" Nmap ping pass failed: nmap reported: network is "
                                "unreachable; hosts may be missing.")


@pytest.mark.parametrize("subnet", ["192.168.50.0/24", "10.0.0.0/16"])
def test_where_only_nmap_can_look_its_failure_is_an_error(monkeypatch, subnet):
    # a routed network, and a connected one too large for the sweep
    refused = "sudo did not let it run as root (a password is required)"
    _nmap_says(monkeypatch, RuntimeError(refused))
    lan = FakeLAN(net="10.0.0.0/16")
    res = disc.discover_hosts(subnet, backend=lan)
    assert (res["ok"], res["error"], res["targets"]) == (
        False, f"nmap ping pass failed: {refused}", [])
    # a host found another way (it announced itself) is still an answer
    lan.table["10.0.3.3"] = (_mac(33), "REACHABLE")
    res = disc.discover_hosts("10.0.0.0/16", backend=lan)
    assert res["ok"] and _ips(res) == ["10.0.3.3"] and refused in res["note"]


def _whole_23(monkeypatch, tmp_path, runs=1):
    """Quick discoveries, one after another, of a /23 with 22 known hosts (one of them
    gone) and forty hosts nobody has seen yet at its upper end."""
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(disc.scope_mod, "local_ips", lambda: {OWN})
    cfg = Config(root=tmp_path, nmap_privileged=True)
    _remember(cfg, *range(10, 32), 200, net="10.0.0.0/23")
    top = {f"10.0.1.{n}" for n in range(211, 251)}
    out = []
    for _ in range(runs):
        lan = FakeLAN({ip: ("unicast", "arp") for ip in (
            *top, *(f"10.0.0.{n}" for n in range(10, 32)))}, net="10.0.0.0/23")
        _fake_cli(monkeypatch, lan, takes=5.0)
        res = disc.discover_hosts("10.0.0.0/23", config=cfg, backend=lan)
        every = {str(a) for a in ipaddress.ip_network("10.0.0.0/23").hosts()} - {OWN}
        out.append((res, every - set(lan.touched), top & set(_ips(res))))
    return out


def test_no_part_of_a_23_is_left_out_every_time(monkeypatch, tmp_path):
    """At the pace Wi-Fi needs, one run does not get through a /23. It used to stop short
    of the same upper addresses on every run, so hosts there were never found."""
    every = [str(a) for a in ipaddress.ip_network("10.0.0.0/23").hosts()]
    runs = _whole_23(monkeypatch, tmp_path, runs=3)
    for res, missed, _top in runs:
        assert res["ok"] and 0 < len(missed) < 150
        assert missed != set(every[-len(missed):])           # not simply the upper end
    first, second, third = (missed for _res, missed, _top in runs)
    assert len(first & second & third) < len(first) / 2      # a retry looks at others
    found = [top for _res, _missed, top in runs]
    assert len(found[0]) > 20 and found[0] <= found[1]       # and keeps what was found


def test_the_note_counts_what_a_retry_can_still_find(monkeypatch, tmp_path):
    (res, missed, _top), = _whole_23(monkeypatch, tmp_path)
    m = re.search(r"Stopped at the 25 s limit: (\d+) of (\d+) addresses were not checked\. "
                  r"Run it again to check others, or start a full scan\.", res["note"])
    assert m, res["note"]
    assert (int(m[1]), int(m[2])) == (len(missed), 509)          # 510 hosts, one is us


def test_an_address_that_only_nmap_may_ask_counts_as_checked(monkeypatch, tmp_path):
    """The engine never touches a static neighbour entry; nmap asks that address instead."""
    lan = FakeLAN({"10.0.0.9": ("arp",)}, net="10.0.0.0/23")
    lan.table["10.0.0.77"] = (_mac(77), "PERMANENT")
    calls = _fake_cli(monkeypatch, lan, takes=1.0)
    res = disc.discover_hosts("10.0.0.0/23", config=Config(root=tmp_path), backend=lan)
    assert calls[0]["specs"] == ["10.0.0.77"] and "10.0.0.77" not in lan.touched
    left = 510 - 1 - len(set(lan.touched) - {OWN}) - 1           # we, and that address
    assert left > 0 and f"{left} of 509 addresses were not checked" in res["note"]


def test_a_finished_discovery_does_not_claim_it_was_cut_short(monkeypatch, tmp_path):
    lan = FakeLAN({"10.0.0.9": ("arp",)})
    calls = _fake_cli(monkeypatch, lan, takes=1.0)               # which finds nobody new
    res = disc.discover_hosts("10.0.0.0/24", config=Config(root=tmp_path), backend=lan)
    assert _ips(res) == ["10.0.0.9"] and res["note"] == ""
    asked = sorted(int(ip.split(".")[-1]) for c in calls for ip in c["specs"])
    assert asked == [n for n in range(1, 255) if n not in (2, 9)]     # each one, once


def test_it_goes_on_while_a_round_finds_somebody_and_time_is_left(monkeypatch, tmp_path):
    class Drowsy(FakeLAN):
        """.51 misses the first broadcast."""
        def _reply(self, ip, how):
            if ip != "10.0.0.51" or ip in self.touched:
                return super()._reply(ip, how)
            self.touched.append(ip)

    lan = Drowsy({"10.0.0.9": ("arp",), "10.0.0.51": ("arp",)})
    _fake_cli(monkeypatch, lan, takes=1.0, finds=("10.0.0.40",))
    res = disc.discover_hosts("10.0.0.0/26", config=Config(root=tmp_path), backend=lan)
    assert _ips(res) == ["10.0.0.9", "10.0.0.40", "10.0.0.51"] and res["note"] == ""
    # a whole /24 takes longer: the limit ends the next round, and the list says so
    lan = Drowsy({"10.0.0.9": ("arp",)})
    _fake_cli(monkeypatch, lan, takes=1.0, finds=("10.0.0.40",))
    res = disc.discover_hosts("10.0.0.0/24", config=Config(root=tmp_path / "b"), backend=lan)
    assert res["note"] == "Stopped at the 25 s limit; a full scan looks longer."


def test_routed_nmap_command_excludes_own_and_edges(monkeypatch):
    monkeypatch.setattr(disc.scope_mod, "local_ips",
                        lambda: {"192.168.50.7", "10.0.0.2", "fe80::1"})
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    seen = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: (
        seen.append((argv, kw)), subprocess.CompletedProcess(argv, 0, "<nmaprun/>", ""))[1])
    res = disc.discover_hosts("192.168.50.0/24", backend=FakeLAN())
    assert res["ok"] and res["targets"] == []
    (argv, kw), = seen
    assert argv[0] == "nmap" and "-sn" in argv and argv[-1] == "192.168.50.0/24"
    # IPv6 and foreign addresses would make nmap reject the whole exclusion list
    assert argv[argv.index("--exclude") + 1] == "192.168.50.0,192.168.50.7,192.168.50.255"
    assert 0 < kw["timeout"] <= 25 and not kw.get("shell")


def test_hosts_reported_before_nmap_timed_out_are_kept(monkeypatch):
    """subprocess.TimeoutExpired carries BYTES even with text=True. Reading it as text
    used to throw away everything a stopped sweep had already found."""
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")

    def stopped(argv, **kw):
        assert kw["text"] is True
        host = (b'<hosthint><status state="up" reason="syn-ack"/>'
                b'<address addr="192.168.50.%d" addrtype="ipv4"/></hosthint>')
        out = b"<nmaprun>" + host % 5 + host % 40 + b'<hosthint><address addr="192.168.5\xc3'
        raise subprocess.TimeoutExpired(argv, kw["timeout"], output=out)

    monkeypatch.setattr(subprocess, "run", stopped)
    res = disc.discover_hosts("192.168.50.0/24", backend=FakeLAN())
    assert res["ok"] and _ips(res) == ["192.168.50.5", "192.168.50.40"]


def test_a_timeout_with_no_output_finds_nothing_quietly(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")

    def stopped(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout"])

    monkeypatch.setattr(subprocess, "run", stopped)
    res = disc.discover_hosts("192.168.50.0/24", backend=FakeLAN())
    assert res["ok"] and res["targets"] == []


# honest failures: never an exception, never an empty list that hides the reason
@pytest.mark.parametrize("subnet", ["not-a-subnet", "10.0.0.0/33", "10.0.0.300", "router.lan",
                                    "10.0.0.0/24, 10.0.1.0/24", "10.0.0.0/24;id", "-iL /x",
                                    "\u0661\u0660.0.0.0/24",
                                    pytest.param("9" * 5000, id="huge")])
def test_invalid_subnets_are_refused(subnet):
    res = disc.discover_hosts(subnet, backend=FakeLAN(), nmap_ping=_no_nmap)
    assert not res["ok"] and "invalid subnet" in res["error"] and res["targets"] == []


def test_ipv6_is_refused_with_the_reason():
    res = disc.discover_hosts("fd00::/64", backend=FakeLAN(), nmap_ping=_no_nmap)
    assert not res["ok"] and "IPv4" in res["error"]


@pytest.mark.parametrize("blank", ["", "   ", None])
def test_a_blank_subnet_uses_the_local_one(monkeypatch, tmp_path, blank):
    cfg = Config(root=tmp_path)
    monkeypatch.setattr(disc, "default_subnet", lambda: "10.0.0.0/24")
    monkeypatch.setattr(disc.scope_mod, "this_network", lambda config: [])
    lan = FakeLAN({"10.0.0.9": ("arp",)})
    assert _ips(disc.discover_hosts(blank, config=cfg, backend=lan,
                                    nmap_ping=_no_nmap)) == ["10.0.0.9"]
    monkeypatch.setattr(disc, "default_subnet", lambda: "")
    lan.touched.clear()
    res = disc.discover_hosts(blank, config=cfg, backend=lan, nmap_ping=_no_nmap)
    assert not res["ok"] and "enter the one to look at" in res["error"]
    assert lan.touched == []


def test_without_nmap_a_connected_network_still_works_and_a_routed_one_says_why(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    lan = FakeLAN({"10.0.0.9": ("arp",)})
    res = disc.discover_hosts("10.0.0.0/24", backend=lan)
    assert res["ok"] and _ips(res) == ["10.0.0.9"] and "nmap is not installed" in res["note"]
    res = disc.discover_hosts("192.168.50.0/24", backend=lan)
    assert not res["ok"] and "nmap is not installed" in res["error"]


def test_an_engine_failure_is_an_error_message_not_an_exception(monkeypatch):
    class Broken(FakeLAN):
        def udp_poke(self, ips, rate, tick=None):
            raise RuntimeError("no socket")

        def now(self):
            raise RuntimeError("clock stopped")

    res = disc.discover_hosts("10.0.0.0/24", backend=Broken(), nmap_ping=_no_nmap)
    assert not res["ok"] and "clock stopped" in res["error"]

    def crash(self):
        raise RuntimeError("table unreadable")

    monkeypatch.setattr(hd.Campaign, "_revalidate", crash)
    res = disc.discover_hosts("10.0.0.0/24", backend=FakeLAN(), nmap_ping=_no_nmap)
    assert not res["ok"] and "table unreadable" in res["error"]


@pytest.mark.parametrize("seconds,limit", [
    (None, 20), ("", 20), ("abc", 20), (-5, 20), (0, 20), (12, 20), ("25", 25), (27, 27),
    (90, 30), (10 ** 9, 30)])
def test_any_seconds_value_is_held_to_the_limits(monkeypatch, seconds, limit):
    # an nmap that never ends: the run lasts exactly as long as it is allowed to
    lan = FakeLAN()
    _fake_cli(monkeypatch, lan, takes=1000.0)
    res = disc.discover_hosts("192.168.50.0/24", seconds, backend=lan)
    assert res["ok"] and lan.t - 1000.0 == pytest.approx(limit, abs=0.1)
    assert f"Stopped at the {limit} s limit" in res["note"]


# --- mode (b) fallback with one adapter -----------------------------------
def test_background_falls_back_to_on_demand_with_one_adapter(tmp_path, monkeypatch):
    monkeypatch.setattr(ifm, "monitor_interface_choices", _choices([_wlan("wlan1")]))
    mode, note = disc.effective_discovery_mode("background", Config(root=tmp_path),
                                               _reg(tmp_path))
    assert mode == "on_demand" and "second monitor adapter" in note


def test_background_active_with_two_adapters(tmp_path, monkeypatch):
    monkeypatch.setattr(ifm, "monitor_interface_choices",
                        _choices([_wlan("wlan1"), _wlan("wlan2")]))
    mode, note = disc.effective_discovery_mode("background", Config(root=tmp_path),
                                               _reg(tmp_path))
    assert mode == "background" and note == ""


def test_on_demand_mode_has_no_note(tmp_path, monkeypatch):
    monkeypatch.setattr(ifm, "monitor_interface_choices", _choices([_wlan("wlan1")]))
    mode, note = disc.effective_discovery_mode("on_demand", Config(root=tmp_path),
                                               _reg(tmp_path))
    assert mode == "on_demand" and note == ""


# --- background monitor dedicates one adapter, leaves the other free ------
def test_background_monitor_dedicates_one_and_refreshes(tmp_path, monkeypatch):
    monkeypatch.setattr(ifm, "monitor_interface_choices",
                        _choices([_wlan("wlan1"), _wlan("wlan2")]))
    reg = _reg(tmp_path)
    clock = {"t": 1000.0}
    sweeps = {"n": 0}

    def sweep(iface, seconds):
        sweeps["n"] += 1
        return {"targets": [{"kind": "ap", "value": "AA", "display": "AA"}]}

    bm = disc.BackgroundMonitor(Config(root=tmp_path), reg, sweep_fn=sweep,
                                clock=lambda: clock["t"])
    s1 = bm.refresh(5)
    assert s1["active"] and s1["iface"] in ("wlan1", "wlan2")
    dedicated = s1["iface"]
    other = "wlan2" if dedicated == "wlan1" else "wlan1"
    assert reg.busy_reason(dedicated, "x") != ""      # dedicated one held (busy)
    assert reg.busy_reason(other, "x") == ""          # the other left free
    assert sweeps["n"] == 1 and s1["targets"]

    bm.refresh(5)
    assert sweeps["n"] == 1                            # still fresh -> no re-sweep
    clock["t"] += disc.BACKGROUND_STALE_S + 1
    bm.refresh(5)
    assert sweeps["n"] == 2                            # stale -> re-sweeps

    bm.stop()
    assert reg.busy_reason(dedicated, "x") == ""       # released on stop


# --- both bands -----------------------------------------------------------------
def _wifi_box(tmp_path, monkeypatch, *plugged):
    pi = World(tmp_path, monkeypatch)
    pi.plug("wlan0", CHIP, linked=True)
    for i, model in enumerate(plugged, 1):
        pi.plug(f"wlan{i}", model)
    monkeypatch.setattr(ifm, "monitor_interface_choices", _choices(
        [_wlan(f"wlan{i}") for i in range(len(plugged), 0, -1)]))
    monkeypatch.setattr(core_state, "default_route_iface", lambda: "wlan0")
    monkeypatch.setattr(core_state, "ssh_iface", lambda: "")
    return Config(root=tmp_path), core_state.get_interface_registry(Config(root=tmp_path))


def _five(channel):
    return CSV.replace("AA:BB:CC:DD:EE:01, t, t, 6,", f"AA:BB:CC:DD:EE:05, t, t, {channel},") \
        .replace("AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:05")


def test_a_sweep_hears_both_bands_at_once(tmp_path, monkeypatch):
    config, reg = _wifi_box(tmp_path, monkeypatch, STICK_24, NANO)
    used = []

    def airodump(iface, outdir, seconds):
        used.append(iface)
        (outdir / "disc-01.csv").write_text(CSV if iface == "wlan1" else _five(36))
    res = disc.discover_wifi(config, reg, 7, airodump_fn=airodump,
                             set_mode_fn=lambda i, m: (True, ""))
    assert res["ok"] and res["iface"] == "wlan1" and sorted(used) == ["wlan1", "wlan2"]
    assert {t["channel"] for t in res["targets"] if t["kind"] == "ap"} == {"6", "36"}
    assert reg.reservations() == {}


def test_without_an_ear_for_5_ghz_its_networks_are_searched_for(tmp_path, monkeypatch):
    config, reg = _wifi_box(tmp_path, monkeypatch, STICK_24)
    found = airsearch.Found("AA:BB:CC:DD:EE:05", "Net5", 36, 5180, -61, "WPA2", False)
    how = []
    monkeypatch.setattr(airsearch, "search", lambda *a, **k: how.append(k) or airsearch.Search(
        (found,), "wlan0", ("5",), ""))
    res = disc.discover_wifi(
        config, reg, 7, set_mode_fn=lambda i, m: (True, ""),
        airodump_fn=lambda i, outdir, s: (outdir / "disc-01.csv").write_text(CSV))
    (five,) = [t for t in res["targets"] if t.get("channel") in (36, "36")]
    assert five["value"] == "AA:BB:CC:DD:EE:05" and "ch 36" in five["display"]
    assert how == [{"first": True}], "the Movement radar gives the built-in chip back for it"


def test_a_failed_search_leaves_the_sweep_alone(tmp_path, monkeypatch):
    config, reg = _wifi_box(tmp_path, monkeypatch, STICK_24)
    monkeypatch.setattr(airsearch, "search", lambda *a, **k: 1 / 0)
    res = disc.discover_wifi(
        config, reg, 7, set_mode_fn=lambda i, m: (True, ""),
        airodump_fn=lambda i, outdir, s: (outdir / "disc-01.csv").write_text(CSV))
    assert res["ok"] and len(res["targets"]) == 2


def test_airodump_is_told_the_channels_on_5_ghz(tmp_path, monkeypatch):
    _wifi_box(tmp_path, monkeypatch, STICK_24, NANO)
    assert disc._hop("wlan1") == [] and disc._hop("wlan9") == []
    assert disc._hop("wlan2")[1].startswith("1,2,3,") and "165" in disc._hop("wlan2")[1]
    assert disc._hop("wlan2", "5")[1].startswith("36,40,")
