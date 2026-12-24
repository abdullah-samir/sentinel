"""The port scan must not harm the network it looks at, in whatever mode it runs: it stops
when devices stop answering, and it leaves microcontrollers out of its long sweep."""
from __future__ import annotations

import dataclasses
import ipaddress
import sys
import time
from types import SimpleNamespace

import pytest

from core import hostdisc
from plugins.red import recon_nmap as recon_mod
from plugins.red.recon_nmap import ReconNmap
from tests.core.test_hostdisc import OWN, FakeLAN, mac
from tests.red import test_recon_v5 as v5
from tests.red.test_recon_nmap import make_ctx
from tests.red.test_recon_v5 import (GW, MANY, FakeNet, _assets, _incident, _lan_hosts, _open,
                                     _raw, _run, _titles, _wide, _wifi)

EVERYTHING = dict(nmap_all_ports=True, nmap_fast=True, nmap_privileged=True,
                  nmap_identity=False)
VICTIMS = ["10.0.0.18", "10.0.0.19"]            # two of ten are enough to end a long sweep
ESP, ESP_MAC = "10.0.0.30", "0e:00:aa:00:00:30"
SSH = {"tcp": {22: _open("ssh")}}


def _hosts(**more):
    return {GW: {"tcp": {}}, **{ip: dict(h) for ip, h in MANY.items()},
            **{ip.replace("_", ".")[1:]: h for ip, h in more.items()}}


def _losing(victims, after=1, kinds=("health",), then=None):
    """`victims` stop answering these kinds of nmap calls at the first check that comes
    after `after` long ones. `then` happens at the same moment."""
    def prep(ctx, lan, net):
        def on_call(kind, _hosts, _args):
            if kind == "health" and len(_wide(net)) >= after:
                for ip in victims:
                    net.hosts[ip]["hide"] = set(kinds)
                if then is not None:
                    then(lan)
        net.on_call = on_call
    return prep


def _side_effects(ctx):
    return [f for f in ctx.store.findings() if f.type == "scan_side_effect"]


class RangeNet(FakeNet):
    """nmap asked about whole ranges. On the local network it wants an ARP answer from every
    address first, also under -Pn, and tells the hardware address and its maker."""

    def __call__(self):
        scanner = super().__call__()
        ask = scanner.scan

        def scan(hosts=None, arguments=None, **kw):
            asked = hosts
            if "/" in hosts:
                net = ipaddress.ip_network(hosts)
                asked = " ".join(ip for ip in self.hosts if ipaddress.ip_address(ip) in net)
            ask(hosts=asked, arguments=arguments, **kw)
            for ip, found in scanner._hosts.items():
                if self.hosts[ip].get("maker") and "--send-ip" not in arguments.split():
                    found["addresses"]["mac"] = ESP_MAC.upper()
                    found["vendor"] = {ESP_MAC.upper(): self.hosts[ip]["maker"]}
            return {}
        scanner.scan = scan
        return scanner


# --- once it was ended, it stays ended ------------------------------------------
def test_a_host_that_turns_up_after_the_sweep_was_ended_gets_no_long_one(tmp_path, monkeypatch):
    _wifi(monkeypatch)
    lan_hosts = _lan_hosts(*range(10, 20))
    lan_hosts["10.0.0.30"] = {"mac": mac(30), "broadcast": False, "unicast": False}

    def arrives(lan):
        lan.table["10.0.0.30"] = (mac(30), "REACHABLE")
    ctx, net, _ = _run(tmp_path, monkeypatch, lan_hosts, _hosts(_10_0_0_30=dict(SSH)),
                       prep=_losing(VICTIMS, then=arrives), nmap_discovery_plan="thorough",
                       **EVERYTHING)
    assert len(_wide(net)) == 1                                # the one before the trouble
    rec = ctx.store.annotation("recon")
    assert rec["late"] == ["10.0.0.30"] and "10.0.0.30" in rec["long_sweep_unfinished"]
    assert _assets(ctx)["10.0.0.30"].open_ports == [22]        # its short list was checked
    said, = _side_effects(ctx)
    assert "10.0.0.30" in said.detail.split("Not swept over the full range")[1]


def test_hosts_beyond_a_router_get_none_either(tmp_path, monkeypatch):
    _wifi(monkeypatch)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)),
                       _hosts(_10_0_1_5=dict(SSH)), target="10.0.0.0/23", ping_up={"10.0.1.5"},
                       prep=_losing(VICTIMS), **EVERYTHING)
    assert len(_wide(net)) == 1 and _assets(ctx)["10.0.1.5"].open_ports == [22]
    assert "10.0.1.5" in ctx.store.annotation("recon")["long_sweep_unfinished"]


def test_a_later_scan_of_the_same_run_starts_none_either(tmp_path, monkeypatch):
    _wifi(monkeypatch)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), _hosts(),
                       prep=_losing(VICTIMS), **EVERYTHING)
    before = len(net.calls)
    ReconNmap().run(dataclasses.replace(ctx, target="10.0.0.12 10.0.0.13",
                                        trigger={"rule": "x"}))
    later = net.calls[before:]
    assert later and not [c for c in later if "-p-" in c["arguments"].split()]
    said, = [f for f in ctx.store.findings() if f.title == "No long port sweep on 2 host(s)"]
    assert "10.0.0.12, 10.0.0.13" in said.detail and said.severity == "low"
    assert len(_side_effects(ctx)) == 1                        # the harm is reported once


def test_another_whole_scan_of_the_same_run_still_names_them(tmp_path, monkeypatch):
    _wifi(monkeypatch)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), _hosts(),
                       prep=_losing(VICTIMS), **EVERYTHING)
    ReconNmap().run(ctx)
    assert len(_wide(net)) == 1
    assert ctx.store.annotation("recon")["stopped_answering"] == VICTIMS


def test_hosts_of_the_first_sweep_are_still_watched_during_a_later_one(tmp_path, monkeypatch):
    _wifi(monkeypatch)
    lan_hosts = _lan_hosts(*range(10, 20))
    lan_hosts["10.0.0.30"] = {"mac": mac(30), "broadcast": False, "unicast": False}

    def prep(ctx, lan, net):
        def on_call(kind, _hosts, _args):
            if kind == "sweep":
                lan.table["10.0.0.30"] = (mac(30), "REACHABLE")
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, lan_hosts, _hosts(_10_0_0_30=dict(SSH)),
                       prep=prep, **EVERYTHING)
    assert _wide(net)[-1]["hosts"] == "10.0.0.30"
    assert set(net.of("health")[-1]["hosts"].split()) == {*MANY, "10.0.0.30"}


# --- which addresses are local ---------------------------------------------------
@pytest.mark.parametrize("unanswered", [1, 2, 99])
def test_the_question_for_the_local_networks_is_repeated(tmp_path, monkeypatch, caplog,
                                                         unanswered):
    """Without an answer no address counts as local, and nobody is watched any more."""
    _wifi(monkeypatch)
    asked = []

    def prep(ctx, lan, net):
        real = lan.local_networks

        def networks():
            if sys._getframe(1).f_code.co_name != "_connected":
                return real()                                  # discovery has its own question
            asked.append(1)
            return real() if len(asked) > unanswered else []
        lan.local_networks = networks
        _losing(VICTIMS)(ctx, lan, net)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), _hosts(), prep=prep,
                       **EVERYTHING)
    assert len(asked) == min(unanswered + 1, 3)
    assert bool(_side_effects(ctx)) == (unanswered < 3)
    assert ("no connected network found" in caplog.text) == (unanswered >= 3)


def test_this_device_is_no_host_of_its_network(monkeypatch):
    monkeypatch.setattr(hostdisc, "default_backend", lambda: FakeLAN({}))
    module = ReconNmap()
    assert module._onlink("10.0.0.10") and not module._onlink(OWN)
    assert not module._onlink("192.168.50.7")


# --- the same protection in every mode ------------------------------------------
MODES = [dict(nmap_pn=True), dict(nmap_discovery_plan="classic"),
         dict(nmap_host_discovery=False), dict(nmap_two_phase=False)]


@pytest.mark.parametrize("mode", MODES, ids=lambda m: "".join(m))
def test_the_sweep_ends_when_devices_drop_off_in_every_mode(tmp_path, monkeypatch, mode):
    monkeypatch.setattr(v5, "FakeNet", RangeNet)
    _wifi(monkeypatch)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), _hosts(),
                       ping_up=set(MANY), prep=_losing(VICTIMS), **EVERYTHING, **mode)
    assert len(_wide(net)) == 1
    said, = _side_effects(ctx)
    assert said.title.startswith("Long port sweep ended early: 2 device(s)")
    assert ctx.store.annotation("recon")["stopped_answering"] == VICTIMS


@pytest.mark.parametrize("mode", MODES, ids=lambda m: "".join(m))
def test_a_microcontroller_is_known_by_its_maker_in_every_mode(tmp_path, monkeypatch, mode):
    """It has port 80 open and nothing else, so only its maker tells it from a router."""
    monkeypatch.setattr(v5, "FakeNet", RangeNet)
    monkeypatch.setitem(v5.VENDORS, "0E00AA", "Espressif Inc.")
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, **{ESP: {"mac": ESP_MAC}}),
                       _hosts(_10_0_0_30={"tcp": {80: _open("http")}, "maker": "Espressif"}),
                       ping_up={"10.0.0.10", ESP}, **EVERYTHING, **mode)
    long_ones = {h for c in _wide(net) for h in c["hosts"].split()}
    assert "10.0.0.10" in long_ones and ESP not in long_ones
    assert ctx.store.annotation("recon")["small_devices_spared"] == [ESP]
    assert _assets(ctx)[ESP].open_ports == [80]


def test_one_microcontroller_scanned_with_pn_is_known_by_its_hardware_address(tmp_path,
                                                                              monkeypatch):
    monkeypatch.setitem(v5.VENDORS, "0E00AA", "Espressif Inc.")

    def prep(ctx, lan, net):
        lan.table[ESP] = (ESP_MAC, "REACHABLE")
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(), {ESP: {"tcp": {80: _open("http")}}},
                       target=ESP, prep=prep, nmap_pn=True, **EVERYTHING)
    assert net.of("sweep") and not _wide(net)
    assert ctx.store.annotation("recon")["small_devices_spared"] == [ESP]


@pytest.mark.parametrize("there", [True, False])
def test_pn_insists_on_one_silent_address_only_if_somebody_is_there(tmp_path, monkeypatch, there):
    def prep(ctx, lan, net):
        net.raw["sweep"] = _raw({"10.0.0.40": ("filtered", 1000)})
        if there:
            lan.table["10.0.0.40"] = (mac(40), "REACHABLE")
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(), {"10.0.0.40": {"tcp": {}}},
                       target="10.0.0.40", prep=prep, nmap_pn=True, **EVERYTHING)
    # asked in any case, also when it does not answer nmap's own ARP request
    assert all({"-Pn", "--send-ip"} <= set(c["arguments"].split()) for c in net.calls)
    assert len(_wide(net)) == (1 if there else 0)


@pytest.mark.parametrize("state,found", [("REACHABLE", True), ("STALE", True), ("FAILED", False),
                                         ("INCOMPLETE", False)])
def test_only_an_answered_entry_of_the_kernel_proves_a_host(tmp_path, monkeypatch, state, found):
    """An address nobody uses any more keeps its old hardware address for a while."""
    def prep(ctx, lan, net):
        net.raw["sweep"] = _raw({"10.0.0.40": ("filtered", 1000)})
        lan.table["10.0.0.40"] = (mac(40), state)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(), {"10.0.0.40": {"tcp": {}}},
                       target="10.0.0.40", prep=prep, nmap_pn=True, nmap_privileged=True,
                       nmap_identity=False)
    assert bool(_assets(ctx)) == found


def test_pn_over_a_local_range_says_who_was_left_out(tmp_path, monkeypatch):
    monkeypatch.setattr(v5, "FakeNet", RangeNet)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), {"10.0.0.10": dict(SSH)},
                       target="10.0.0.8/29", nmap_pn=True, nmap_privileged=True)
    # never forced on a range: every address nobody uses would count as up
    assert not [c for c in net.of("sweep") if "--send-ip" in c["arguments"].split()]
    said, = [f for f in ctx.store.findings() if "gave no answer and were not" in f.title]
    assert said.title.startswith("7 local address(es)") and said.severity == "info"
    assert "These did not answer: 10.0.0.8-9, 10.0.0.11-15." in said.detail
    assert set(_assets(ctx)) == {"10.0.0.10"}
    text = recon_mod.effective_recon(make_ctx(
        tmp_path, nmap_pn=True, nmap_privileged=True).config, "10.0.0.0/24")
    assert "leaves out those that do not answer" in text["discovery"]


@pytest.mark.parametrize("trouble", ["a failed call", "Stop", "UDP only", "one nmap call"])
def test_the_silent_addresses_are_named_whatever_happens_later(tmp_path, monkeypatch, trouble):
    monkeypatch.setattr(v5, "FakeNet", RangeNet)
    cfg = {"UDP only": dict(nmap_scan_type="udp", nmap_privileged=True),
           "one nmap call": dict(nmap_two_phase=False, nmap_privileged=True)}.get(
               trouble, EVERYTHING)

    def prep(ctx, lan, net):
        if trouble == "a failed call":
            net.on_call = lambda kind, hosts, args: RuntimeError("nmap quit") \
                if "-p-" in args.split() else None
        if trouble == "Stop":
            ctx.should_stop = lambda: len(net.of("sweep")) == 1
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10),
                       {"10.0.0.10": {**SSH, "udp": {53: _open("domain")}}},
                       target="10.0.0.0/28", prep=prep, nmap_pn=True, **cfg)
    said, = [f for f in ctx.store.findings() if "gave no answer and were not" in f.title]
    # without this device itself and the two edges of the network
    assert said.title.startswith("13 local address(es)")
    assert "These did not answer: 10.0.0.1, 10.0.0.3-9, 10.0.0.11-15." in said.detail


def test_pn_without_root_rights_scans_and_names_every_address(tmp_path, monkeypatch):
    """nmap cannot ask by ARP then: it calls every address up and scans it."""
    def prep(ctx, lan, net):
        net.hosts.update({f"10.0.0.{n}": {"tcp": {}} for n in range(8, 16) if n != 10})
        net.on_call = lambda kind, hosts, args: _raw(
            {ip: ("closed" if ip == "10.0.0.10" else "filtered", 100) for ip in net.hosts})
    monkeypatch.setattr(v5, "FakeNet", RangeNet)
    monkeypatch.setattr(recon_mod.os, "geteuid", lambda: 1000)
    for extra in ({}, dict(nmap_two_phase=False)):
        ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), {"10.0.0.10": dict(SSH)},
                           target="10.0.0.8/29", prep=prep, nmap_pn=True, **extra)
        assert set(_assets(ctx)) == {"10.0.0.10"}
        said, = [f for f in ctx.store.findings() if "gave no answer" in f.title]
        assert said.title == "7 address(es) gave no answer to the port scan"
        assert "10.0.0.8-9, 10.0.0.11-15" in said.detail and said.severity == "info"
        shown = recon_mod.effective_recon(ctx.config, "10.0.0.0/24")["discovery"]
        assert "every address is scanned" in shown and "ARP" not in shown


def test_a_search_for_hosts_only_speaks_of_no_port_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(v5, "FakeNet", RangeNet)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), {"10.0.0.10": {}},
                       target="10.0.0.8/29", ping_up={"10.0.0.10"}, nmap_pn=True,
                       nmap_ping_only=True, nmap_privileged=True)
    assert net.calls and not [f for f in ctx.store.findings() if "gave no answer" in f.title]


# --- devices that were silent before the long sweep began -----------------------
def test_devices_silent_since_the_first_pass_stop_the_long_sweep(tmp_path, monkeypatch):
    ctx, net, _ = _incident(tmp_path, monkeypatch, VICTIMS, after=0)
    assert not _wide(net) and len(net.of("sweep")) == 1
    said, = _side_effects(ctx)
    assert ", ".join(VICTIMS) in said.detail and said.severity == "medium"
    rec = ctx.store.annotation("recon")
    assert rec["stopped_answering"] == VICTIMS
    assert set(rec["long_sweep_unfinished"]) == {GW, *MANY}


def test_one_that_fell_asleep_is_named_and_not_watched_any_more(tmp_path, monkeypatch):
    _wifi(monkeypatch)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), _hosts(),
                       prep=_losing(VICTIMS[:1], after=0, kinds=("health", "sweep")),
                       **EVERYTHING)
    assert {h for c in _wide(net) for h in c["hosts"].split()} == {GW, *MANY}
    said, = [f for f in ctx.store.findings()
             if f.title == "1 device(s) stopped answering during the port scan"]
    assert "10.0.0.18" in said.detail and said.severity == "low" and not _side_effects(ctx)
    assert len([c for c in _wide(net) if "10.0.0.18" in c["hosts"].split()]) == 1   # not again
    first, *later = [c["hosts"].split() for c in net.of("health")]
    assert "10.0.0.18" in first and later and not any("10.0.0.18" in hosts for hosts in later)


@pytest.mark.parametrize("after", [0, 1])
def test_devices_that_answer_again_after_the_pause_do_not_stop_it(tmp_path, monkeypatch, after):
    _wifi(monkeypatch)
    monkeypatch.setattr(recon_mod, "_BREAKER_PAUSE_S", 20.0)
    slept = []
    monkeypatch.setattr(recon_mod, "time", SimpleNamespace(monotonic=time.monotonic, time=time.time,
                                                           sleep=slept.append))

    def prep(ctx, lan, net):
        def on_call(kind, _hosts, _args):
            for ip in VICTIMS:
                net.hosts[ip]["hide"] = {"health"} if len(_wide(net)) >= after and not slept \
                    else set()
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), _hosts(), prep=prep,
                       **EVERYTHING)
    assert slept == [20.0]                                     # they need time to come back
    assert {h for c in _wide(net) for h in c["hosts"].split()} == {GW, *MANY}
    assert not [t for t in _titles(ctx) if "stopped answering" in t]
