"""core/hostdisc.py — the host-discovery campaign, driven against a simulated LAN.

The fake backend models exactly the behaviours measured on the lab network:
broadcast ARP is lossy and differs per sweep, a unicast probe of a known pair is
reliable, a stale neighbour entry proves nothing, and some hosts are only ever
overheard. No test touches a real interface.
"""
from __future__ import annotations

import errno
import fcntl
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import timedelta

import pytest

from core import hostdisc as hd
from core import portsets
from core.hostdisc import (ARP_SWEEP, ARP_UNICAST, NEIGHBOUR, NMAP_PING, PASSIVE,
                           Campaign, HostEvidence, KnownHosts, LocalNet, Plan)

GW = "10.0.0.1"
OWN = "10.0.0.2"


def mac(n: int) -> str:
    return f"02:00:00:00:00:{n:02x}"


class FakePassive:
    def __init__(self):
        self.queue = []            # list of {ip: mac} batches, one per drain
        self.stopped = False

    def drain(self):
        return self.queue.pop(0) if self.queue else {}

    def stop(self):
        self.stopped = True


class FakeLAN(hd.SystemBackend):
    """A /24 on eth0 with a fake clock.

    hosts: ip -> {"mac", "unicast": bool, "broadcast": bool | set of sweep indexes}
    """

    def __init__(self, hosts, *, sudo=True, passive=True, net="10.0.0.0/24",
                 gateway=GW, own=OWN):
        self.t = 0.0
        self.net = ipaddress.ip_network(net)
        self.own = own
        self.gw = gateway
        self.hosts = hosts
        self.table = {}             # ip -> (mac, state)
        self.sudo = sudo
        self.sweeps = 0
        self.probe_calls = []
        self.poked = []
        self.passive = FakePassive() if passive else None

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += max(0.0, seconds)

    def local_networks(self):
        return [LocalNet("eth0", self.net, self.own, True),
                LocalNet("tailscale0", ipaddress.ip_network("100.64.0.9/32"), "100.64.0.9", False)]

    def own_macs(self):
        return [mac(2)]

    def default_gateway(self):
        return (self.gw, "eth0")

    def neigh_show(self, iface):
        if iface != "eth0":
            return []
        return [(ip, m, st) for ip, (m, st) in self.table.items()]

    def neigh_probe(self, iface, pairs):
        if not self.sudo:
            return (False, "sudo: a password is required")
        self.probe_calls.append(list(pairs))
        for ip, m in pairs:
            h = self.hosts.get(ip)
            if h and h.get("unicast", True) and h["mac"] == m:
                self.table[ip] = (m, "REACHABLE")
            else:
                self.table[ip] = ("", "FAILED")
        return (True, "")

    def _answers(self, h, idx):
        b = h.get("broadcast", True)
        return (idx in b) if isinstance(b, (set, frozenset, list, tuple)) else bool(b)

    def udp_poke(self, ips, rate, tick=None):
        idx = self.sweeps
        self.sweeps += 1
        for ip in ips:
            self.poked.append(ip)
            h = self.hosts.get(ip)
            held = self.table.get(ip, ("", ""))
            if h and held[1] in ("STALE", "DELAY", "PROBE") and held[0] == h["mac"] \
                    and h.get("unicast", True):
                self.table[ip] = (h["mac"], "REACHABLE")     # kernel re-validates unicast
            elif h and self._answers(h, idx):
                self.table[ip] = (h["mac"], "REACHABLE")
            else:
                self.table[ip] = ("", "FAILED")
        self.t += len(ips) / max(rate, 0.1)
        if tick:
            tick()
        return len(ips)

    def passive_start(self, iface):
        return (self.passive, "") if self.passive else (None, "tshark not installed")


def plan(**over) -> Plan:
    base = dict(name="test", min_rounds=1, max_rounds=4, dry_rounds=1, budget_s=600.0,
                sweep_rate=50.0, settle_s=1.0, probe_wait_s=1.0)
    base.update(over)
    return Plan(**base)


def known_with(tmp_path, pairs, gw_mac=mac(1), net="10.0.0.0/24"):
    k = KnownHosts(tmp_path / "known.json")
    k.record(net, gw_mac, [HostEvidence(ip=ip, mac=m) for ip, m in pairs.items()])
    k.save()
    return KnownHosts(tmp_path / "known.json")


# --------------------------------------------------------------------------- #
# the core promise: a union across methods and rounds
# --------------------------------------------------------------------------- #
def test_union_across_rounds_finds_hosts_a_single_sweep_misses():
    lan = FakeLAN({
        "10.0.0.10": {"mac": mac(10), "broadcast": {0}},      # answers sweep 1 only
        "10.0.0.11": {"mac": mac(11), "broadcast": {1}},      # asleep for sweep 1
        "10.0.0.12": {"mac": mac(12), "broadcast": False},    # never answers broadcast
    })
    seen_specs = []

    def nmap_ping(specs, hints):
        seen_specs.append((list(specs), dict(hints)))
        return {"10.0.0.12": {"mac": mac(12), "vendor": "Acme"}} \
            if "10.0.0.12" in specs else {}

    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=3), backend=lan,
                   nmap_ping=nmap_ping).run()
    assert res.live() == ["10.0.0.10", "10.0.0.11", "10.0.0.12"]
    assert res.hosts["10.0.0.10"].methods == [ARP_SWEEP]
    assert res.hosts["10.0.0.11"].methods == [ARP_SWEEP]
    assert res.hosts["10.0.0.11"].first_round.startswith("round 3")
    assert res.hosts["10.0.0.12"].methods == [NMAP_PING]
    assert res.hosts["10.0.0.12"].vendor == "Acme"
    # the on-link nmap pass is told it is on-link (-> paced ARP) and only gets the
    # addresses that are still unaccounted for
    specs, hints = seen_specs[0]
    assert hints["onlink"] is True and "10.0.0.10" not in specs and "10.0.0.11" in specs
    # three productive rounds, then one dry round ends the campaign
    assert [r["new"] for r in res.rounds] == [1, 1, 1, 0]


def test_stops_after_a_dry_round_once_min_rounds_are_done():
    lan = FakeLAN({"10.0.0.10": {"mac": mac(10)}})
    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=2, max_rounds=6, dry_rounds=1),
                   backend=lan, nmap_ping=lambda s, h: {}).run()
    # round 1 finds the host, round 2 (nmap) is dry -> stop; never 6 rounds
    assert [r["new"] for r in res.rounds] == [1, 0]
    assert lan.sweeps == 1


@pytest.mark.parametrize("sweep", ["finds nobody new", "fails"])
def test_even_the_quick_plan_gives_every_method_a_turn(sweep, tmp_path):
    # 10.0.0.12 never answers a broadcast. The sweep finds nobody new (or cannot be sent):
    # that says nothing about nmap.
    lan = FakeLAN({"10.0.0.10": {"mac": mac(10)},
                   "10.0.0.12": {"mac": mac(12), "broadcast": False}})
    known = known_with(tmp_path, {"10.0.0.10": mac(10)})
    if sweep == "fails":
        def broken(*_a, **_k):
            raise OSError("network is unreachable")
        lan.udp_poke = broken
    res = Campaign(["10.0.0.0/24"], plan=hd.PLANS["quick"], backend=lan, known=known,
                   nmap_ping=lambda specs, h: {ip: {"mac": mac(12)} for ip in ("10.0.0.12",)
                                               if ip in specs}).run()
    assert res.live() == ["10.0.0.10", "10.0.0.12"]
    assert res.hosts["10.0.0.12"].methods == [NMAP_PING]


def test_budget_ends_the_campaign_between_rounds():
    lan = FakeLAN({"10.0.0.10": {"mac": mac(10), "broadcast": {5}}})
    res = Campaign(["10.0.0.0/24"], backend=lan,
                   plan=plan(min_rounds=1, max_rounds=9, dry_rounds=9, budget_s=6.0,
                             sweep_rate=50.0)).run()
    assert res.live() == []                 # it would have answered sweep 6
    assert 1 <= lan.sweeps < 6


# --------------------------------------------------------------------------- #
# known-host unicast re-probe
# --------------------------------------------------------------------------- #
def test_known_pairs_are_reprobed_unicast_and_found_without_any_broadcast(tmp_path):
    lan = FakeLAN({
        "10.0.0.20": {"mac": mac(20), "broadcast": False},    # deaf to broadcast
        "10.0.0.21": {"mac": mac(21), "broadcast": False},
    })
    known = known_with(tmp_path, {"10.0.0.20": mac(20), "10.0.0.21": mac(21),
                                  "10.0.0.99": mac(99)})       # .99 has left
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan, known=known).run()
    assert res.live() == ["10.0.0.20", "10.0.0.21"]
    assert res.hosts["10.0.0.20"].methods == [ARP_UNICAST]
    assert res.hosts["10.0.0.20"].first_round == "known-host re-probe"
    assert res.hosts["10.0.0.20"].confirmed is True
    # a remembered pair that does not answer is a candidate, never a host
    assert [k["ip"] for k in res.known_unresponsive] == ["10.0.0.99"]
    assert res.known_candidates == 3


def test_a_reassigned_address_is_not_alive_from_memory(tmp_path):
    # memory says .30 is mac(30); the device now holding .30 is mac(31) and only
    # answers broadcast. The stale pair must not produce a host with the old MAC.
    lan = FakeLAN({"10.0.0.30": {"mac": mac(31), "broadcast": True}})
    known = known_with(tmp_path, {"10.0.0.30": mac(30)})
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan, known=known).run()
    assert res.hosts["10.0.0.30"].mac == mac(31)
    assert res.hosts["10.0.0.30"].methods == [ARP_SWEEP]


def test_stale_neighbour_entry_is_never_trusted():
    lan = FakeLAN({})
    lan.table["10.0.0.40"] = (mac(40), "STALE")      # hours-old entry, host is gone
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan).run()
    assert res.live() == []
    assert lan.probe_calls and ("10.0.0.40", mac(40)) in lan.probe_calls[0]


def test_reachable_neighbour_entry_counts_immediately():
    lan = FakeLAN({"10.0.0.41": {"mac": mac(41), "broadcast": False}})
    lan.table["10.0.0.41"] = (mac(41), "REACHABLE")
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan).run()
    assert res.hosts["10.0.0.41"].methods == [NEIGHBOUR]
    assert lan.probe_calls == []                     # nothing needed re-proving


def test_without_privileges_known_hosts_fall_back_to_datagrams(tmp_path):
    lan = FakeLAN({"10.0.0.50": {"mac": mac(50), "broadcast": {0}}}, sudo=False)
    known = known_with(tmp_path, {"10.0.0.50": mac(50)})
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan, known=known).run()
    assert res.live() == ["10.0.0.50"]
    assert ARP_UNICAST in res.methods_skipped
    assert "10.0.0.50" in lan.poked


def test_gateway_is_never_seeded_from_memory(tmp_path):
    lan = FakeLAN({GW: {"mac": mac(1), "broadcast": True}})
    known = known_with(tmp_path, {GW: mac(77)}, gw_mac="")    # wrong MAC in memory
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan, known=known).run()
    assert all(GW not in [ip for ip, _m in call] for call in lan.probe_calls)
    assert res.hosts[GW].mac == mac(1)               # resolved by the kernel instead


def test_kernel_held_gateway_mac_may_be_reprobed():
    lan = FakeLAN({GW: {"mac": mac(1), "broadcast": False}})
    lan.table[GW] = (mac(1), "STALE")
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan).run()
    assert res.live() == [GW] and res.hosts[GW].methods == [ARP_UNICAST]


# --------------------------------------------------------------------------- #
# passive evidence
# --------------------------------------------------------------------------- #
def test_overheard_host_is_recorded_and_then_confirmed_by_a_direct_probe():
    lan = FakeLAN({"10.0.0.60": {"mac": mac(60), "broadcast": False}})
    lan.passive.queue = [{"10.0.0.60": mac(60), "8.8.8.8": mac(61)}]
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan).run()
    h = res.hosts["10.0.0.60"]
    assert h.methods == [PASSIVE, ARP_UNICAST] and h.confirmed is True
    assert "8.8.8.8" not in res.hosts               # out of scope: ignored


def test_overheard_host_that_never_answers_stays_unconfirmed():
    lan = FakeLAN({"10.0.0.61": {"mac": mac(61), "broadcast": False, "unicast": False}})
    lan.passive.queue = [{"10.0.0.61": mac(61)}]
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan).run()
    assert res.hosts["10.0.0.61"].methods == [PASSIVE]
    assert res.hosts["10.0.0.61"].confirmed is False
    assert res.as_dict()["unconfirmed"] == ["10.0.0.61"]


def test_passive_listener_unavailable_is_reported_not_fatal():
    lan = FakeLAN({"10.0.0.10": {"mac": mac(10)}}, passive=False)
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan).run()
    assert res.live() == ["10.0.0.10"]
    assert res.methods_skipped[PASSIVE] == "tshark not installed"


def test_host_that_contacts_the_appliance_is_seen_in_the_neighbour_table():
    lan = FakeLAN({"10.0.0.62": {"mac": mac(62), "broadcast": False}})

    def nmap_ping(specs, hints):                     # the host ARPs for us meanwhile
        lan.table["10.0.0.62"] = (mac(62), "STALE")
        return {}

    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=2), backend=lan,
                   nmap_ping=nmap_ping).run()
    assert res.hosts["10.0.0.62"].methods == [NEIGHBOUR, ARP_UNICAST]


def test_two_macs_for_one_address_is_reported_as_a_conflict():
    lan = FakeLAN({"10.0.0.63": {"mac": mac(63)}})
    lan.passive.queue = [{}, {"10.0.0.63": mac(64)}]
    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=2), backend=lan,
                   nmap_ping=lambda s, h: {}).run()
    assert res.mac_conflicts == [{"ip": "10.0.0.63", "macs": [mac(63), mac(64)]}]
    assert res.hosts["10.0.0.63"].mac == mac(63)     # the answering station wins


# --------------------------------------------------------------------------- #
# scope: only declared targets, never ourselves
# --------------------------------------------------------------------------- #
def test_own_address_excludes_and_out_of_scope_are_never_probed_or_reported():
    lan = FakeLAN({"10.0.0.70": {"mac": mac(70)}, "10.0.0.71": {"mac": mac(71)},
                   OWN: {"mac": mac(2)}})
    lan.table["10.0.0.200"] = (mac(200 % 256), "REACHABLE")   # outside the /28 target
    res = Campaign(["10.0.0.64/28"], plan=plan(), backend=lan,
                   exclude=["10.0.0.71"], nmap_ping=lambda s, h: {"10.0.0.250": {}}).run()
    assert res.live() == ["10.0.0.70"]
    assert OWN not in lan.poked and "10.0.0.71" not in lan.poked
    assert all(ipaddress.ip_address(ip) in ipaddress.ip_network("10.0.0.64/28")
               for ip in lan.poked)
    assert res.onlink_addresses == 16 - 1            # the /28 minus the excluded host


def test_subnet_inside_the_connected_network_keeps_its_edge_addresses():
    # 10.0.0.64 and .79 are ordinary hosts of the connected /24, not network /
    # broadcast addresses, even though they are the edges of the /28 target.
    lan = FakeLAN({"10.0.0.64": {"mac": mac(64)}, "10.0.0.79": {"mac": mac(79)}})
    res = Campaign(["10.0.0.64/28"], plan=plan(), backend=lan).run()
    assert res.live() == ["10.0.0.64", "10.0.0.79"]


def test_network_and_broadcast_addresses_are_not_swept():
    lan = FakeLAN({})
    Campaign(["10.0.0.0/24"], plan=plan(), backend=lan).run()
    assert "10.0.0.0" not in lan.poked and "10.0.0.255" not in lan.poked
    assert len(set(lan.poked)) == 253               # 254 hosts minus the appliance


def test_routed_target_gets_exactly_one_nmap_pass_and_no_sweep():
    lan = FakeLAN({})
    calls = []

    def nmap_ping(specs, hints):
        calls.append((list(specs), dict(hints)))
        return {"192.168.50.7": {"mac": "", "vendor": ""}}

    res = Campaign(["192.168.50.0/24"], plan=plan(max_rounds=6), backend=lan,
                   nmap_ping=nmap_ping).run()
    assert calls == [(["192.168.50.0/24"], {"onlink": False, "rate": 20})]
    assert lan.sweeps == 0 and res.live() == ["192.168.50.7"]
    assert res.hosts["192.168.50.7"].methods == [NMAP_PING]


def test_null_backend_reduces_the_campaign_to_one_plain_nmap_pass():
    calls = []

    def nmap_ping(specs, hints):
        calls.append(list(specs))
        return {"10.0.0.5": {"mac": mac(5), "vendor": "V"}, "10.0.0.6": {}}

    res = Campaign(["10.0.0.0/24"], plan=hd.PLANS["thorough"], backend=hd.NullBackend(),
                   nmap_ping=nmap_ping).run()
    assert calls == [["10.0.0.0/24"]]
    assert res.live() == ["10.0.0.5", "10.0.0.6"]
    assert res.onlink_addresses == 0


def test_mixed_targets_sweep_the_onlink_part_and_nmap_the_routed_part():
    lan = FakeLAN({"10.0.0.10": {"mac": mac(10)}})
    calls = []

    def nmap_ping(specs, hints):
        calls.append((hints["onlink"], list(specs)))
        return {"172.16.5.5": {}} if not hints["onlink"] else {}

    res = Campaign(["10.0.0.0/24, 172.16.5.0/24"], plan=plan(min_rounds=2), backend=lan,
                   nmap_ping=nmap_ping).run()
    assert res.live() == ["10.0.0.10", "172.16.5.5"]
    assert (False, ["172.16.5.0/24"]) in calls
    assert sum(1 for onlink, _s in calls if not onlink) == 1


@pytest.fixture
def lookups(monkeypatch):
    """The names this campaign tried to look up (every one of them fails)."""
    asked = []

    def gethostbyname(name):
        asked.append(name)
        raise OSError("no such name")

    monkeypatch.setattr(hd.socket, "gethostbyname", gethostbyname)
    return asked


@pytest.mark.parametrize("spec, looked_up", [("10.0-3.9.7", True), ("printer.lan", True),
                                             ("fe80::1", False), ("2001:db8::/126", False)])
def test_a_spec_only_nmap_can_read_is_handed_to_nmap_as_it_is(lookups, spec, looked_up):
    lan = FakeLAN({})
    calls = []
    res = Campaign([spec], plan=plan(), backend=lan,
                   nmap_ping=lambda s, h: calls.append((s, h)) or {"10.2.9.7": {}}).run()
    assert calls == [([spec], {"onlink": False, "rate": 20})] and res.live() == ["10.2.9.7"]
    assert lan.poked == [] and lookups == ([spec] if looked_up else [])


@pytest.mark.parametrize("spec", ["10.9.9.1-20", "10.9.9.1-10.9.9.20"])
def test_a_range_somewhere_else_is_one_nmap_target(lookups, spec):
    lan = FakeLAN({})
    calls = []
    res = Campaign([spec], plan=plan(), backend=lan, nmap_ping=lambda s, h: (
        calls.append((s, h)) or {"10.9.9.3": {}, "10.9.9.21": {}})).run()
    # written the way nmap reads it, and .21 is not in it
    assert calls == [(["10.9.9.1-20"], {"onlink": False, "rate": 20})]
    assert res.live() == ["10.9.9.3"] and lan.poked == []
    assert lookups == []                    # a range is no name: no DNS server hears of it


def test_a_range_of_the_connected_network_gets_every_method(tmp_path, lookups):
    # regression: only nmap was ever asked about a range
    lan = FakeLAN({"10.0.0.10": {"mac": mac(10), "broadcast": False},    # known, deaf to broadcast
                   "10.0.0.11": {"mac": mac(11)},                       # answers the sweep
                   "10.0.0.12": {"mac": mac(12), "broadcast": False},    # only overheard
                   "10.0.0.13": {"mac": mac(13), "broadcast": False},    # only nmap finds it
                   "10.0.0.9": {"mac": mac(9)}, "10.0.0.14": {"mac": mac(14)}})
    lan.passive.queue = [{"10.0.0.12": mac(12), "10.0.0.9": mac(9)}]
    ping = {"10.0.0.13": {"mac": mac(13)}, "10.0.0.14": {"mac": mac(14)}}
    calls = []
    res = Campaign(["10.0.0.10-13"], plan=plan(min_rounds=2), backend=lan,
                   known=known_with(tmp_path, {"10.0.0.10": mac(10), "10.0.0.14": mac(14)}),
                   nmap_ping=lambda s, h: calls.append((s, h)) or dict(ping)).run()
    # the first and the last address of the range are ordinary hosts
    assert {ip: h.methods for ip, h in res.hosts.items()} == {
        "10.0.0.10": [ARP_UNICAST], "10.0.0.11": [ARP_SWEEP],
        "10.0.0.12": [PASSIVE, ARP_UNICAST], "10.0.0.13": [NMAP_PING]}
    assert calls[0] == (["10.0.0.13"], {"onlink": True, "rate": 20})
    # nobody outside the range is asked anything
    asked = set(lan.poked) | {ip for call in lan.probe_calls for ip, _m in call}
    assert asked == {"10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13"}
    assert res.onlink_addresses == 4 and res.routed_specs == [] and lookups == []


@pytest.mark.parametrize("spec, asked", [
    ("10.0.0.0-5", {"10.0.0.1", "10.0.0.3", "10.0.0.4"}),       # .0 network, .2 us, .5 excluded
    ("10.0.0.252-255", {"10.0.0.252", "10.0.0.253", "10.0.0.254"}),          # .255 broadcast
    ("10.0.0.7-7", {"10.0.0.7"})])
def test_a_range_leaves_out_what_is_no_host_and_what_is_excluded(spec, asked):
    lan = FakeLAN({})
    res = Campaign([spec], plan=plan(min_rounds=2), backend=lan, exclude=["10.0.0.5"],
                   nmap_ping=lambda s, h: {f"10.0.0.{n}": {} for n in (0, 2, 5, 255)}).run()
    assert set(lan.poked) == asked and res.onlink_addresses == len(asked)
    assert res.live() == []                 # not even when nmap says that they are up


def test_a_range_that_leaves_the_connected_network_is_split():
    lan = FakeLAN({"10.0.0.126": {"mac": mac(126)}}, net="10.0.0.0/25")
    calls = []
    res = Campaign(["10.0.0.120-135"], plan=plan(), backend=lan,
                   nmap_ping=lambda s, h: calls.append((h["onlink"], s)) or (
                       {} if h["onlink"] else {"10.0.0.130": {}})).run()
    assert set(lan.poked) == {f"10.0.0.{n}" for n in range(120, 127)}     # .127: its broadcast
    assert [s for onlink, s in calls if not onlink] == [["10.0.0.128-135"]]
    assert res.live() == ["10.0.0.126", "10.0.0.130"]


def test_oversized_onlink_target_skips_the_kernel_sweep_but_is_still_pinged():
    lan = FakeLAN({}, net="10.0.0.0/16")
    calls = []
    res = Campaign(["10.0.0.0/16"], plan=plan(max_sweep_addresses=1024), backend=lan,
                   nmap_ping=lambda s, h: calls.append(list(s)) or {}).run()
    # twice even though both passes were dry: one broadcast pass misses hosts at random
    assert lan.sweeps == 0 and calls == [["10.0.0.0/16"]] * 2
    note, = [n for n in res.notes if "larger than 1024" in n]
    assert note.startswith("10.0.0.0/16") and "2 nmap passes" in note


# --------------------------------------------------------------------------- #
# late joiners, stop, persistence
# --------------------------------------------------------------------------- #
def test_checkpoint_returns_hosts_that_appear_after_the_campaign(tmp_path):
    lan = FakeLAN({"10.0.0.80": {"mac": mac(80)},
                   "10.0.0.81": {"mac": mac(81), "broadcast": False, "unicast": False}})
    known = known_with(tmp_path, {"10.0.0.81": mac(81)})
    camp = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan, known=known)
    res = camp.run()
    assert res.live() == ["10.0.0.80"]
    assert camp.checkpoint() == []
    lan.hosts["10.0.0.81"]["unicast"] = True         # the sleeper wakes up
    lan.passive.queue = [{"10.0.0.82": mac(82)}]     # and a new device speaks
    lan.hosts["10.0.0.82"] = {"mac": mac(82), "broadcast": False}
    late = camp.checkpoint()
    assert [h.ip for h in late] == ["10.0.0.81", "10.0.0.82"]
    assert all(h.late for h in late)
    assert camp.result().as_dict()["late"] == ["10.0.0.81", "10.0.0.82"]
    camp.close()
    assert lan.passive.stopped is True
    assert camp.checkpoint() == []                   # closed campaigns stay closed


def test_should_stop_aborts_promptly():
    lan = FakeLAN({"10.0.0.10": {"mac": mac(10), "broadcast": {3}}})
    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=5, max_rounds=9), backend=lan,
                   should_stop=lambda: True).run()
    assert lan.sweeps <= 1 and res.live() == []


def test_campaign_never_raises_when_the_backend_explodes():
    class Broken(FakeLAN):
        def neigh_show(self, iface):
            raise RuntimeError("boom")

        def udp_poke(self, ips, rate, tick=None):
            raise OSError("no socket")

    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=4), backend=Broken({}),
                   nmap_ping=lambda s, h: (_ for _ in ()).throw(ValueError("nmap died"))).run()
    assert res.live() == [] and len(res.rounds) == 4
    for failure in ("ARP sweep failed", "nmap ping pass failed"):     # twice each, said once
        assert len([n for n in res.notes if failure in n]) == 1


def test_campaign_learns_and_the_next_one_starts_warm(tmp_path):
    hosts = {"10.0.0.90": {"mac": mac(90), "broadcast": {0}},
             GW: {"mac": mac(1), "broadcast": True}}
    path = tmp_path / "known.json"
    first = Campaign(["10.0.0.0/24"], plan=plan(), backend=FakeLAN(hosts),
                     known=KnownHosts(path))
    assert first.run().live() == [GW, "10.0.0.90"]
    first.close()
    saved = json.loads(path.read_text())
    assert list(saved["lans"]) == [f"10.0.0.0/24|{mac(1)}"]
    # second campaign: the host is deaf to broadcast now, memory finds it anyway
    hosts["10.0.0.90"]["broadcast"] = False
    lan2 = FakeLAN(hosts)
    lan2.table[GW] = (mac(1), "REACHABLE")
    res = Campaign(["10.0.0.0/24"], plan=plan(), backend=lan2, known=KnownHosts(path)).run()
    assert res.hosts["10.0.0.90"].methods == [ARP_UNICAST]


# --------------------------------------------------------------------------- #
# KnownHosts
# --------------------------------------------------------------------------- #
def test_known_hosts_are_kept_per_lan(tmp_path):
    k = KnownHosts(tmp_path / "k.json")
    k.record("192.168.1.0/24", mac(1), [HostEvidence(ip="192.168.1.5", mac=mac(5))])
    k.record("192.168.1.0/24", mac(9), [HostEvidence(ip="192.168.1.6", mac=mac(6))])
    assert list(k.candidates("192.168.1.0/24", mac(1))) == ["192.168.1.5"]
    assert list(k.candidates("192.168.1.0/24", mac(9))) == ["192.168.1.6"]
    # gateway unknown right now -> every record for that range is a candidate
    assert sorted(k.candidates("192.168.1.0/24", "")) == ["192.168.1.5", "192.168.1.6"]
    assert k.candidates("10.0.0.0/24", mac(1)) == {}


def test_known_hosts_reject_bad_addresses_and_macs(tmp_path):
    k = KnownHosts(tmp_path / "k.json")
    n = k.record("10.0.0.0/24", mac(1), [
        HostEvidence(ip="10.0.0.5", mac="ff:ff:ff:ff:ff:ff"),          # broadcast
        HostEvidence(ip="10.0.0.6", mac="01:00:5e:00:00:fb"),          # multicast
        HostEvidence(ip="10.0.0.7", mac="aa:bb:cc:dd:ee:ff\nlink set eth0 down"),
        HostEvidence(ip="10.0.9.9", mac=mac(9)),                       # other subnet
        HostEvidence(ip="10.0.0.8", mac="02-00-00-00-00-08"),          # dashes ok
    ])
    assert n == 1 and list(k.candidates("10.0.0.0/24", mac(1))) == ["10.0.0.8"]


def test_known_hosts_expire_and_survive_a_corrupt_file(tmp_path):
    path = tmp_path / "k.json"
    path.write_text(json.dumps({"version": 1, "lans": {f"10.0.0.0/24|{mac(1)}": {"hosts": {
        "10.0.0.5": {"mac": mac(5), "last_seen": "2020-01-01T00:00:00Z"},
        "10.0.0.6": {"mac": mac(6), "last_seen": hd._iso(hd._utcnow())},
        "not-an-ip": {"mac": mac(7)},
        "10.0.0.8": {"mac": "zz"}}}}}))
    k = KnownHosts(path, max_age_days=30)
    assert list(k.candidates("10.0.0.0/24", mac(1))) == ["10.0.0.6"]
    assert k.save() is True
    assert "10.0.0.5" not in path.read_text()
    path.write_text("{ this is not json")
    assert KnownHosts(path).candidates("10.0.0.0/24", mac(1)) == {}


def test_known_hosts_save_is_atomic_and_leaves_no_temp_files(tmp_path):
    k = KnownHosts(tmp_path / "sub" / "k.json")
    k.record("10.0.0.0/24", "", [HostEvidence(ip="10.0.0.5", mac=mac(5))])
    assert k.save() is True
    # the lock file stays: removing one while another process waits on it breaks the lock
    assert sorted(p.name for p in (tmp_path / "sub").iterdir()) == [".k.json.lock", "k.json"]


def test_every_method_has_a_label_in_plain_words():
    # the tokens are stored in results and caches: they stay
    tokens = ["arp-unicast", "arp-sweep", "nmap-ping", "passive", "neighbour", "name-reply"]
    assert [ARP_UNICAST, ARP_SWEEP, NMAP_PING, PASSIVE, NEIGHBOUR, hd.NAME_REPLY] == tokens
    assert sorted(hd.METHOD_LABELS) == sorted(tokens)
    labels = list(hd.METHOD_LABELS.values())
    assert len(set(labels)) == len(tokens)
    for label in labels:
        assert label[0].isupper() and len(label.split()) <= 5, label
        assert not re.search(r"arp|nmap|cast|passive|neighbo|netbios|dns|snmp|[^A-Za-z ]", label,
                             re.I), label


# --------------------------------------------------------------------------- #
# parsers + argument builders
# --------------------------------------------------------------------------- #
def test_norm_mac():
    assert hd.norm_mac("AA-BB-CC-DD-EE-F0") == "aa:bb:cc:dd:ee:f0"
    assert hd.norm_mac(" aa:bb:cc:dd:ee:f0\n") == "aa:bb:cc:dd:ee:f0"   # trimmed, never kept
    for bad in ("", None, "aa:bb:cc:dd:ee", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00",
                "01:00:5e:00:00:01", "aa:bb:cc:dd:ee:f0; rm -rf /",
                "aa:bb:cc:dd:ee:f0\nlink set wlan0 down", "aa:bb:cc:dd:ee:f0\n\n02"):
        assert hd.norm_mac(bad) == "", bad
    # interface names get the same full-string treatment
    assert hd.SystemBackend().neigh_show("wlan0\n") == []
    assert hd.SystemBackend().neigh_probe("wlan0\n", [("10.0.0.5", "02:00:00:00:00:05")])[0] is False


def test_parse_neigh():
    text = ("10.0.9.1 lladdr 02:00:00:00:ee:02 REACHABLE\n"
            "10.0.9.31 FAILED\n"
            "10.0.9.32 INCOMPLETE\n"
            "10.0.9.33 lladdr 02:00:00:00:ee:01 STALE\n"
            "10.0.9.34 dev wlan0 lladdr 02:00:00:00:ee:03 router DELAY\n"
            "fe80::1 lladdr 02:00:00:00:ee:02 router REACHABLE\n"
            "garbage line\n")
    assert hd.parse_neigh(text) == [
        ("10.0.9.1", "02:00:00:00:ee:02", "REACHABLE"), ("10.0.9.31", "", "FAILED"),
        ("10.0.9.32", "", "INCOMPLETE"), ("10.0.9.33", "02:00:00:00:ee:01", "STALE"),
        ("10.0.9.34", "02:00:00:00:ee:03", "DELAY")]


def test_parse_addrs_and_gateway():
    addrs = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n"
             "3: wlan0    inet 10.0.9.30/24 brd 10.0.9.255 scope global dynamic wlan0\\ x\n"
             "5: tailscale0    inet 100.64.0.9/32 scope global tailscale0\\ x\n")
    assert hd.parse_addrs(addrs) == [("lo", "127.0.0.1/8"), ("wlan0", "10.0.9.30/24"),
                                     ("tailscale0", "100.64.0.9/32")]
    assert hd.parse_default_gateway(
        "default via 10.0.9.1 dev wlan0 proto dhcp src 10.0.9.30 metric 600\n") \
        == ("10.0.9.1", "wlan0")
    assert hd.parse_default_gateway("10.0.9.0/24 dev wlan0 scope link\n") == ("", "")


NMAP_XML = """<?xml version="1.0"?><nmaprun>
<host><status state="up" reason="arp-response"/>
 <address addr="10.0.9.1" addrtype="ipv4"/>
 <address addr="02:00:00:00:ee:02" addrtype="mac" vendor="Acme Networks"/></host>
<host><status state="down" reason="no-response"/><address addr="10.0.9.35" addrtype="ipv4"/></host>
<host><status state="up" reason="syn-ack"/><address addr="10.0.9.34" addrtype="ipv4"/></host>
"""


def test_parse_nmap_ping_xml_complete_and_truncated():
    want = {"10.0.9.1": {"mac": "02:00:00:00:ee:02", "vendor": "Acme Networks"},
            "10.0.9.34": {"mac": "", "vendor": ""}}
    assert hd.parse_nmap_ping_xml(NMAP_XML + "</nmaprun>") == want
    assert hd.parse_nmap_ping_xml(NMAP_XML + "<host><status state=") == want   # killed nmap
    assert hd.parse_nmap_ping_xml("") == {} and hd.parse_nmap_ping_xml(None) == {}
    assert hd.parse_nmap_ping_xml(NMAP_XML + "\udcff</nmaprun>") == want   # not encodable


def test_nmap_ping_args_per_situation():
    onlink = hd.nmap_ping_args(onlink=True, privileged=True, timing="4", rate=15)
    assert onlink == ["-sn", "-n", "-T4", "--max-rate", "15", "--max-retries", "3"]
    routed = hd.nmap_ping_args(onlink=False, privileged=True)
    assert "-PE" in routed and any(a.startswith("-PS") for a in routed) \
        and any(a.startswith("-PU") for a in routed) and "--max-rate" not in routed
    # without root each address costs a packet per port, so the same pace is more packets
    unpriv = hd.nmap_ping_args(onlink=True, privileged=False, rate=15)
    ports = f"-PS{hd.PING_TCP_PORTS}"
    assert unpriv == ["-sn", "-n", "-T4", ports, "--max-rate", str(15 * len(ports.split(",")))]
    assert hd.nmap_ping_args(onlink=False, privileged=False) == ["-sn", "-n", "-T4", ports]


@pytest.mark.parametrize("onlink,root,rate", [(True, True, "100"), (True, False, "800"),
                                              (False, True, "800"), (False, False, "800")])
def test_no_nmap_pass_goes_above_the_ceiling_it_is_given(onlink, root, rate):
    args = hd.nmap_ping_args(onlink=onlink, privileged=root, rate=100, ceiling=800)
    assert args[args.index("--max-rate") + 1] == rate


def test_neigh_probe_only_ever_emits_validated_batch_lines(monkeypatch):
    sent = {}

    def fake_run(argv, timeout=6.0, stdin=None):
        sent["argv"], sent["stdin"] = argv, stdin
        return 0, "", ""

    be = hd.SystemBackend()
    monkeypatch.setattr(be, "_run", fake_run)
    monkeypatch.setattr(hd.os, "geteuid", lambda: 1000)
    ok, _why = be.neigh_probe("wlan0", [("10.0.0.5", mac(5)),
                                        ("10.0.0.6", "aa:bb:cc:dd:ee:f0\nlink set wlan0 down"),
                                        ("10.0.0.7; reboot", mac(7)),
                                        ("10.0.0.8", "ff:ff:ff:ff:ff:ff")])
    assert ok is True
    assert sent["argv"] == ["sudo", "-n", "ip", "-force", "-batch", "-"]
    assert sent["stdin"] == f"neigh replace 10.0.0.5 lladdr {mac(5)} dev wlan0 nud probe\n"
    assert be.neigh_probe("wlan0; reboot", [("10.0.0.5", mac(5))])[0] is False


def test_neigh_probe_reports_a_privilege_failure(monkeypatch):
    be = hd.SystemBackend()
    monkeypatch.setattr(be, "_run", lambda argv, timeout=6.0, stdin=None:
                        (1, "", "sudo: a password is required\n"))
    monkeypatch.setattr(hd.os, "geteuid", lambda: 1000)
    ok, why = be.neigh_probe("wlan0", [("10.0.0.5", mac(5))])
    assert ok is False and "password" in why


def test_plans_and_result_summary():
    assert hd.plan_for("THOROUGH").name == "thorough"
    assert hd.plan_for("nonsense").name == "standard"
    assert hd.PLANS["thorough"].sweep_rate < hd.PLANS["quick"].sweep_rate   # slower = better
    res = hd.DiscoveryResult(hosts={
        "10.0.0.10": HostEvidence("10.0.0.10", methods=[ARP_UNICAST, PASSIVE], confirmed=True),
        "10.0.0.9": HostEvidence("10.0.0.9", methods=[ARP_SWEEP], confirmed=True)})
    assert res.live() == ["10.0.0.9", "10.0.0.10"]            # numeric, not lexical
    assert res.by_method() == {ARP_UNICAST: 1, PASSIVE: 1, ARP_SWEEP: 1}
    assert res.first_by_method() == {ARP_UNICAST: 1, ARP_SWEEP: 1}
    assert res.single_source() == ["10.0.0.9"]
    json.dumps(res.as_dict())                                  # JSON-safe


def test_default_backend_is_inert_under_the_test_suite():
    # tests/conftest.py replaces the seam for every test: nothing here may be able
    # to reach the live network by forgetting to inject a backend.
    assert isinstance(hd.default_backend(), hd.NullBackend)
    assert hd.default_backend().local_networks() == []


# --------------------------------------------------------------------------- #
# port memory (Scan Engine v5): KnownHosts.remember_ports
# --------------------------------------------------------------------------- #
NET = "10.0.0.0/24"


def ev(ip: str, m: str) -> HostEvidence:
    return HostEvidence(ip=ip, mac=m)


def ports_of(known: KnownHosts, ip: str, gw=mac(1)):
    return known.candidates(NET, gw)[ip].get("tcp")


def test_remember_ports_unions_and_survives_a_reload(tmp_path):
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5)), ev("10.0.0.6", mac(6))])
    assert k.remember_ports(NET, mac(1), {"10.0.0.5": [8080, 22, 22]}) == 1
    assert ports_of(k, "10.0.0.5") == [22, 8080]
    assert ports_of(k, "10.0.0.6") is None                    # nothing seen, nothing claimed
    assert k.remember_ports(NET, mac(1), {"10.0.0.5": [47001, 22]}) == 1
    assert ports_of(k, "10.0.0.5") == [22, 8080, 47001]       # a union, sorted
    # nothing new is not an update, and a scan that saw no ports forgets none
    assert k.remember_ports(NET, mac(1), {"10.0.0.5": [22]}) == 0
    assert k.remember_ports(NET, mac(1), {"10.0.0.5": []}) == 0
    assert k.remember_ports(NET, mac(1), {}) == 0 and k.remember_ports(NET, mac(1), None) == 0
    assert k.save() is True
    assert ports_of(KnownHosts(path), "10.0.0.5") == [22, 8080, 47001]


def test_remember_ports_only_touches_recorded_hosts_of_that_lan(tmp_path):
    k = KnownHosts(tmp_path / "k.json")
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    k.record(NET, mac(9), [ev("10.0.0.5", mac(55))])          # another site, same range
    # a host nobody recorded has no MAC to tie the ports to: it is not created
    assert k.remember_ports(NET, mac(1), {"10.0.0.77": [22]}) == 0
    assert "10.0.0.77" not in k.candidates(NET, mac(1))
    assert k.remember_ports("172.16.0.0/24", mac(1), {"10.0.0.5": [22]}) == 0
    assert k.remember_ports(NET, mac(1), {"10.0.0.5": [22]}) == 1
    assert ports_of(k, "10.0.0.5") == [22] and ports_of(k, "10.0.0.5", mac(9)) is None


def test_port_memory_belongs_to_the_device_not_the_address(tmp_path):
    k = KnownHosts(tmp_path / "k.json")
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    k.remember_ports(NET, mac(1), {"10.0.0.5": [22, 8080]})
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5).upper())])   # the same device, seen again
    assert ports_of(k, "10.0.0.5") == [22, 8080]
    k.record(NET, mac(1), [ev("10.0.0.5", mac(66))])          # DHCP gave the address away
    assert k.candidates(NET, mac(1))["10.0.0.5"]["mac"] == mac(66)
    assert ports_of(k, "10.0.0.5") is None
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])           # and back: it starts afresh
    assert ports_of(k, "10.0.0.5") is None


def test_remembered_ports_are_capped_and_cleaned_of_junk(tmp_path):
    k = KnownHosts(tmp_path / "k.json")
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5)), ev("10.0.0.6", mac(6))])
    junk = [None, "x", "", 0, -1, 65536, 70000, 1.5, True, False, [22], {}, object(),
            float("nan"), float("inf")]
    assert k.remember_ports(NET, mac(1), {"10.0.0.5": junk}) == 0
    assert ports_of(k, "10.0.0.5") is None
    assert k.remember_ports(NET, mac(1), {"10.0.0.5": junk + ["443", 22, 22, 80.0, 65535, 1]}) == 1
    assert ports_of(k, "10.0.0.5") == [1, 22, 80, 443, 65535]
    for not_a_list in (None, 5.5, object(), "abc", b""):
        assert k.remember_ports(NET, mac(1), {"10.0.0.5": not_a_list}) == 0
    assert k.remember_ports(NET, mac(1), {"10.0.0.5": "8443"}) == 1     # one port, not 8, 4, 4, 3
    assert ports_of(k, "10.0.0.5") == [1, 22, 80, 443, 8443, 65535]
    # a host that "answers on everything" must not bloat the cache or the next sweep
    assert k.remember_ports(NET, mac(1), {"10.0.0.6": range(1, 65536)}) == 1
    assert len(ports_of(k, "10.0.0.6")) == hd._MAX_REMEMBERED_PORTS
    k.remember_ports(NET, mac(1), {"10.0.0.6": range(2000, 3000)})
    assert len(ports_of(k, "10.0.0.6")) == hd._MAX_REMEMBERED_PORTS
    # over the limit the unusual ports stay: the others are on the first-tier list anyway
    usual = portsets.expand(portsets.priority_tcp())[:80]
    assert k.remember_ports(NET, mac(1), {"10.0.0.7": usual + [47001, 60000]}) == 0
    k.record(NET, mac(1), [ev("10.0.0.7", mac(7))])
    assert k.remember_ports(NET, mac(1), {"10.0.0.7": usual + [47001, 60000]}) == 1
    assert ports_of(k, "10.0.0.7") == usual[:hd._MAX_REMEMBERED_PORTS - 2] + [47001, 60000]


def test_a_bad_port_list_in_the_cache_file_costs_only_itself(tmp_path):
    # regression: "tcp": 5 (not iterable) raised out of load() and every host in
    # the file was forgotten
    now = hd._iso(hd._utcnow())
    bad = [5, "abc", {"a": 1}, [None, "x", 70000], True, 1e999, None]
    hosts = {f"10.0.0.{10 + i}": {"mac": mac(10 + i), "last_seen": now, "tcp": t}
             for i, t in enumerate(bad)}
    hosts["10.0.0.99"] = {"mac": mac(99), "last_seen": now,
                          "tcp": [22, "47001", None] + list(range(47002, 47300))}
    path = tmp_path / "k.json"
    path.write_text(json.dumps({"version": 1, "lans": {f"{NET}|{mac(1)}": {"hosts": hosts}}}))
    got = KnownHosts(path).candidates(NET, mac(1))
    assert set(got) == set(hosts)
    assert got["10.0.0.10"]["tcp"] == [5]                     # one bare port number is a port
    assert all("tcp" not in got[f"10.0.0.{10 + i}"] for i in range(1, len(bad)))
    assert got["10.0.0.99"]["tcp"] == list(range(47001, 47001 + hd._MAX_REMEMBERED_PORTS))


# --------------------------------------------------------------------------- #
# port memory through a campaign + the facts the port scans ask for
# --------------------------------------------------------------------------- #
def test_ports_found_by_one_campaign_are_offered_to_the_next(tmp_path):
    path = tmp_path / "k.json"
    hosts = {"10.0.0.20": {"mac": mac(20)}, "10.0.0.21": {"mac": mac(21)},
             GW: {"mac": mac(1)}}

    def campaign():
        lan = FakeLAN(hosts)
        lan.table[GW] = (mac(1), "REACHABLE")                 # the LAN's identity is known
        return Campaign([NET], plan=plan(), backend=lan, known=KnownHosts(path))

    first = campaign()
    first.run()
    assert first.remembered_ports() == {}                     # a cold start remembers nothing
    first.remember_ports({"10.0.0.20": [22, 47001], "10.0.0.21": [80],
                          "10.0.0.250": [23], "172.16.0.9": [25]})
    # written at once, not only at close(): a scan killed later keeps the memory
    assert ports_of(KnownHosts(path), "10.0.0.20") == [22, 47001]
    first.close()
    assert {"10.0.0.250", "172.16.0.9"}.isdisjoint(KnownHosts(path).candidates(NET, mac(1)))

    second = campaign()
    assert second.run().live() == [GW, "10.0.0.20", "10.0.0.21"]
    got = second.remembered_ports()
    assert got == {"10.0.0.20": [22, 47001], "10.0.0.21": [80]}
    got["10.0.0.20"].append(1)                                # the caller's copy, not the cache
    assert second.remembered_ports()["10.0.0.20"] == [22, 47001]
    second.close()
    assert ports_of(KnownHosts(path), "10.0.0.20") == [22, 47001]


def test_remembered_ports_need_a_live_host_with_the_same_mac(tmp_path):
    k = known_with(tmp_path, {"10.0.0.20": mac(20), "10.0.0.21": mac(21), "10.0.0.22": mac(22)})
    k.remember_ports(NET, mac(1), {ip: [8080] for ip in ("10.0.0.20", "10.0.0.21", "10.0.0.22")})
    lan = FakeLAN({"10.0.0.20": {"mac": mac(20)},             # still there
                   "10.0.0.21": {"mac": mac(210)}})           # another device has the address
    lan.table[GW] = (mac(1), "STALE")                         # (.22 is gone altogether)
    camp = Campaign([NET], plan=plan(), backend=lan, known=k)
    res = camp.run()
    assert "10.0.0.21" in res.live() and res.hosts["10.0.0.21"].mac == mac(210)
    assert "10.0.0.22" not in res.live()
    assert camp.remembered_ports() == {"10.0.0.20": [8080]}
    camp.close()


def test_remember_ports_without_a_cache_or_with_a_broken_one_is_harmless(tmp_path):
    lan = FakeLAN({"10.0.0.20": {"mac": mac(20)}})
    camp = Campaign([NET], plan=plan(), backend=lan)          # no known-hosts cache at all
    camp.run()
    assert camp.remember_ports({"10.0.0.20": [22]}) is None and camp.remembered_ports() == {}

    class Exploding(KnownHosts):
        def remember_ports(self, *a, **k):
            raise RuntimeError("disk on fire")

    camp = Campaign([NET], plan=plan(), backend=FakeLAN({"10.0.0.20": {"mac": mac(20)}}),
                    known=Exploding(tmp_path / "k.json"))
    camp.run()
    camp.remember_ports({"10.0.0.20": [22]})                  # must not raise into the scan
    camp.remember_ports({})
    camp.remember_ports(None)
    assert camp.result().live() == ["10.0.0.20"]


class WirelessLAN(FakeLAN):
    """FakeLAN whose interfaces have a declared medium (the real check reads /sys)."""
    wifi = ("eth0",)

    def is_wireless(self, iface):
        return iface in self.wifi


def onlink(camp, ip) -> bool:
    return bool(camp._iface_of(ip))


def test_the_interfaces_describe_the_swept_part_of_the_scope():
    camp = Campaign(["10.0.0.0/28", "192.168.50.0/24"], plan=plan(), backend=FakeLAN({}),
                    exclude=["10.0.0.9"], nmap_ping=lambda s, h: {"192.168.50.7": {}})
    assert camp.interfaces() == [] and onlink(camp, "10.0.0.5") is False     # before run()
    camp.run()
    assert onlink(camp, "10.0.0.5") is True
    assert onlink(camp, "10.0.0.40") is False                 # connected, but outside the target
    assert onlink(camp, "10.0.0.9") is False and onlink(camp, OWN) is False
    assert onlink(camp, "192.168.50.7") is False              # alive, but behind a router
    for garbage in ("", None, "not-an-ip", "10.0.0.5/32", 5):
        assert onlink(camp, garbage) is False
    assert camp.interfaces() == ["eth0"]                      # never the tunnel
    camp.interfaces().append("x")
    assert camp.interfaces() == ["eth0"]                      # a copy
    camp.close()


def test_wireless_is_about_the_interfaces_in_scope_only():
    def run(cls, target=NET, **attrs):
        lan = cls({})
        for k, v in attrs.items():
            setattr(lan, k, v)
        camp = Campaign([target], plan=plan(), backend=lan, nmap_ping=lambda s, h: {})
        camp.run()
        return camp.wireless()

    assert run(WirelessLAN) is True
    assert run(WirelessLAN, wifi=()) is False
    assert run(WirelessLAN, wifi=("wlan7", "tailscale0")) is False     # Wi-Fi, but not in scope
    assert run(WirelessLAN, target="192.168.50.0/24") is False         # nothing on-link

    class Broken(FakeLAN):
        def is_wireless(self, iface):
            raise OSError("no sysfs")

    assert run(Broken) is False


# --------------------------------------------------------------------------- #
# route_is_wireless()
# --------------------------------------------------------------------------- #
class TwoNets(WirelessLAN):
    """Wired eth0 (10.0.0.0/24, the default route) beside Wi-Fi wlan0 (10.0.5.0/24)."""
    wifi = ("wlan0", "tailscale0")

    def __init__(self):
        super().__init__({})

    def local_networks(self):
        return super().local_networks() + [
            LocalNet("wlan0", ipaddress.ip_network("10.0.5.0/24"), "10.0.5.2", True)]


def test_route_is_wireless_follows_the_interface_that_reaches_the_target():
    be = TwoNets()
    assert hd.route_is_wireless("10.0.5.9", be) is True
    assert hd.route_is_wireless("10.0.5.0/24", be) is True
    assert hd.route_is_wireless("10.0.5.77/24", be) is True   # host bits set
    assert hd.route_is_wireless("10.0.0.9", be) is False
    assert hd.route_is_wireless("10.0.5.9, 10.0.0.9", be) is True      # the first of several
    assert hd.route_is_wireless("10.0.0.9 10.0.5.9", be) is False
    # off-link: decided by the default route; a tunnel is not an on-link network
    assert hd.route_is_wireless("192.168.50.9", be) is False
    assert hd.route_is_wireless("100.64.0.9", be) is False
    be.default_gateway = lambda: ("10.0.5.1", "wlan0")
    assert hd.route_is_wireless("192.168.50.9", be) is True
    assert hd.route_is_wireless("nas.lab.example", be) is True         # never resolved
    assert hd.route_is_wireless("10.0.0.9", be) is False               # on-link still wins


def test_route_is_wireless_reads_a_last_octet_range_as_the_addresses_it_covers():
    # regression: only an address or a CIDR was looked up, so a range on the Wi-Fi network
    # was planned like the wired default route (and kept -T5), and the other way round
    be = TwoNets()
    for spec in ("10.0.5.1-20", "10.0.5.1-10.0.5.20", "10.0.5.0-255", "10.0.5.7-7",
                 " 10.0.5.1-20 , 10.0.0.9"):
        assert hd.route_is_wireless(spec, be) is True, spec
    assert hd.route_is_wireless("10.0.0.1-20", be) is False
    assert hd.route_is_wireless("192.168.50.1-20", be) is False        # off-link: default route
    be.default_gateway = lambda: ("10.0.5.1", "wlan0")
    assert hd.route_is_wireless("10.0.0.1-20", be) is False
    assert hd.route_is_wireless("10.0.0.1-10.0.0.20", be) is False
    assert hd.route_is_wireless("192.168.50.1-20", be) is True

    class SmallWifi(TwoNets):                                          # less than a /24 of it
        def local_networks(self):
            return WirelessLAN({}).local_networks() + [
                LocalNet("wlan0", ipaddress.ip_network("10.0.5.64/26"), "10.0.5.66", True)]

    # part of the range is on the Wi-Fi network, as with a CIDR — even if its start is not
    assert hd.route_is_wireless("10.0.5.1-100", SmallWifi()) is True
    assert hd.route_is_wireless("10.0.5.0/24", SmallWifi()) is True
    assert hd.route_is_wireless("10.0.5.1-63", SmallWifi()) is False


@pytest.mark.parametrize("garbage", [None, "", "   ", ",", "not an ip", "999.1.1.1", "10.0.0.0/99",
                                     "fe80::1", "10.0.0.20-1", "10.0.0.1-300", "10.0.0.1-",
                                     "10.0.0.1-10.0.1.20", "10.0.0.1-nas", "10.0.0-1.1", 5, object(),
                                     [], "\x00", "a" * 5000])
def test_route_is_wireless_garbage_falls_back_to_the_default_route(garbage):
    be = TwoNets()
    assert hd.route_is_wireless(garbage, be) is False                  # default route: eth0
    be.default_gateway = lambda: ("10.0.5.1", "wlan0")
    assert hd.route_is_wireless(garbage, be) is True
    be.default_gateway = lambda: ("", "")                              # no route at all
    assert hd.route_is_wireless(garbage, be) is False


def test_route_is_wireless_never_raises_and_defaults_to_the_backend_seam():
    class Broken(TwoNets):
        def local_networks(self):
            raise RuntimeError("boom")

    assert hd.route_is_wireless("10.0.5.9", Broken()) is False
    assert hd.route_is_wireless("10.0.5.9", hd.NullBackend()) is False
    assert hd.route_is_wireless("10.0.5.9") is False                   # conftest's NullBackend


# --------------------------------------------------------------------------- #
# compact_targets()
# --------------------------------------------------------------------------- #
def test_compact_targets_merges_last_octet_runs():
    assert hd.compact_targets(["10.0.0.4", "10.0.0.2", "10.0.0.3", "10.0.0.9"]) \
        == ["10.0.0.2-4", "10.0.0.9"]
    assert hd.compact_targets(["10.0.0.5", " 10.0.0.5 ", "10.0.0.5"]) == ["10.0.0.5"]
    assert hd.compact_targets(["10.0.0.9", "10.0.0.10"]) == ["10.0.0.9-10"]    # numeric order
    # a run never crosses the third octet: "10.0.0.254-1" would be nonsense
    assert hd.compact_targets(["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"]) \
        == ["10.0.0.254-255", "10.0.1.0-1"]
    assert hd.compact_targets(["255.255.255.255", "0.0.0.0"]) == ["0.0.0.0", "255.255.255.255"]
    assert hd.compact_targets([]) == [] and hd.compact_targets(["", "  "]) == []
    # whatever is not a plain IPv4 address passes through, after the addresses
    assert hd.compact_targets(["nas.lab.example", "10.0.0.2", "fe80::1", "10.0.0.0/30"]) \
        == ["10.0.0.2", "nas.lab.example", "fe80::1", "10.0.0.0/30"]
    assert hd.compact_targets(ipaddress.ip_network("10.0.0.0/24").hosts()) == ["10.0.0.1-254"]


def test_compact_targets_covers_exactly_the_input():
    rnd = random.Random(3)

    def expand(spec):
        base, _, last = spec.partition("-")
        first = ipaddress.IPv4Address(base)
        return [str(first + i) for i in range(int(last or base.split(".")[3])
                                              - int(base.split(".")[3]) + 1)]

    for _ in range(60):
        start = int(ipaddress.IPv4Address("10.0.0.0"))
        ips = [str(ipaddress.IPv4Address(start + rnd.randint(0, 700)))
               for _ in range(rnd.randint(0, 500))]
        specs = hd.compact_targets(ips)
        covered = [ip for s in specs for ip in expand(s)]
        assert covered == hd.sort_ips(set(ips))                        # nothing lost, added or doubled


# --------------------------------------------------------------------------- #
# parse_nmap_ping_xml(): bytes, <hosthint>, and the timeout path that needs them
# --------------------------------------------------------------------------- #
def _hint(n: int, vendor: str = "") -> str:
    return (f'<hosthint><status state="up" reason="arp-response" reason_ttl="0"/>\n'
            f'<address addr="10.0.0.{n}" addrtype="ipv4"/>\n'
            f'<address addr="{mac(n).upper()}" addrtype="mac" vendor="{vendor}"/>\n'
            '<hostnames>\n</hostnames>\n</hosthint>\n')


def test_parse_nmap_ping_xml_accepts_bytes():
    assert NMAP_XML.isascii()
    want = hd.parse_nmap_ping_xml(NMAP_XML + "</nmaprun>")
    assert len(want) == 2
    for tail in ("</nmaprun>", "<host><status sta"):
        raw = (NMAP_XML + tail).encode()
        assert hd.parse_nmap_ping_xml(raw) == want and hd.parse_nmap_ping_xml(bytearray(raw)) == want
    # a pipe cut in the middle of a multi-byte character
    doc = ('<nmaprun>' + _hint(5, "Société")).encode() + "é".encode()[:1]
    assert hd.parse_nmap_ping_xml(doc) == {"10.0.0.5": {"mac": mac(5), "vendor": "Société"}}
    for junk in (b"", b"\x00\xff\xfe", b"<nmaprun", b"<host></host>", b"not xml"):
        assert hd.parse_nmap_ping_xml(junk) == {}


def test_parse_nmap_ping_xml_salvages_hosthints_of_an_early_kill():
    head = '<?xml version="1.0"?>\n<nmaprun scanner="nmap">\n'
    killed = head + _hint(5, "Acme") + _hint(6) + '<hosthint><status state="up"/><address addr="10.0.0.7"'
    assert hd.parse_nmap_ping_xml(killed) == {"10.0.0.5": {"mac": mac(5), "vendor": "Acme"},
                                              "10.0.0.6": {"mac": mac(6), "vendor": ""}}
    # a hint followed by the host's own (complete) record is one host
    host = ('<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>'
            f'<address addr="{mac(5)}" addrtype="mac" vendor="Acme"/></host>')
    assert hd.parse_nmap_ping_xml(head + _hint(5, "Acme") + host + "<host>") \
        == {"10.0.0.5": {"mac": mac(5), "vendor": "Acme"}}
    # in a COMPLETE document the results speak for themselves
    assert hd.parse_nmap_ping_xml(head + _hint(5) + "</nmaprun>") == {}


@pytest.mark.parametrize("as_type", [bytes, str])
def test_nmap_ping_cli_keeps_what_a_timed_out_nmap_had_reported(monkeypatch, as_type):
    # regression: subprocess hands the partial output over as BYTES on a timeout,
    # even with text=True; it was discarded and the pass returned no hosts
    partial = "<nmaprun>\n" + _hint(5) + _hint(6) + "<hostin"
    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        raise hd.subprocess.TimeoutExpired(argv, kw["timeout"],
                                           output=partial.encode() if as_type is bytes else partial)

    monkeypatch.setattr(hd.shutil, "which", lambda _n: "/usr/bin/nmap")
    monkeypatch.setattr(hd.subprocess, "run", fake_run)
    monkeypatch.setattr(hd.os, "geteuid", lambda: 1000)
    ping = hd.nmap_ping_cli(privileged=True, exclude=["10.0.0.10", "10.0.0.9"], timeout=7)
    found = ping(["10.0.0.5", "10.0.0.6", "10.0.0.7"], {"onlink": True, "rate": 15})
    assert sorted(found) == ["10.0.0.5", "10.0.0.6"]
    assert found.problem == ("nmap was stopped after 7 s, before it was through; "
                             "hosts it had not reached may be missing")
    (argv, kw), = calls
    assert argv[:2] == ["timeout", "--foreground"] and argv[4:7] == ["sudo", "-n", "nmap"]
    assert argv[-1] == "10.0.0.5-7"
    assert argv[argv.index("--exclude") + 1] == "10.0.0.9,10.0.0.10"
    # `timeout` ends it after 7 s; the limit of subprocess, which cannot, comes later
    assert argv[3] == "7" and 12 < kw["timeout"] < 30
    assert not kw.get("shell") and kw["stdin"] == subprocess.DEVNULL
    assert ping([], {}) == {} and len(calls) == 1             # nothing to ask, nothing run
    # without sudo the limit of subprocess is enough
    hd.nmap_ping_cli(privileged=False, timeout=7)(["10.0.0.5"], {"onlink": True})
    assert calls[1][0][0] == "nmap" and calls[1][1]["timeout"] == 7


@pytest.fixture
def stand_ins(tmp_path, monkeypatch):
    """PATH with nothing on it but ``timeout`` and scripts named ``sudo`` and ``nmap``.
    As with the real ones, only sudo can reach nmap (there because it belongs to root, here
    because it has a session of its own), and only with a signal that sudo can pass on."""
    tools = {name: shutil.which(name) for name in ("setsid", "sleep", "timeout")}

    def script(name, *lines):
        path = tmp_path / name
        path.write_text("\n".join(["#!/bin/sh", *lines, ""]))
        path.chmod(0o755)

    script("sudo", "shift", f'{tools["setsid"]} "$@" & child=$!',
           "trap 'kill -TERM $child' TERM", "wait $child || wait $child")
    script("nmap", f"echo $$ > {tmp_path}/pid", f"echo '<nmaprun>{_hint(5)}'",
           "printf '<!-- \\377 -->'",                         # not UTF-8
           f"exec {tools['sleep']} 30")
    (tmp_path / "timeout").symlink_to(tools["timeout"])
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(hd.os, "geteuid", lambda: 1000)

    def nmap_pid():
        """The process id of the running nmap, None when it is gone."""
        try:
            pid = int((tmp_path / "pid").read_text())
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                return pid if b"sleep" in f.read() else None
        except (OSError, ValueError):
            return None

    yield nmap_pid
    if nmap_pid():
        os.kill(nmap_pid(), signal.SIGKILL)


def test_an_nmap_under_sudo_is_ended_at_the_timeout(stand_ins):
    # regression: the timeout killed sudo, and nmap went on as root with nobody watching
    began = time.monotonic()
    found = hd.nmap_ping_cli(privileged=True, timeout=2)(["10.0.0.5"], {"onlink": True})
    assert 2 <= time.monotonic() - began < 7 and stand_ins() is None
    assert list(found) == ["10.0.0.5"] and "stopped after 2 s" in found.problem


def test_nmap_ping_cli_survives_a_timeout_without_output(monkeypatch):
    def fake_run(argv, **kw):
        raise hd.subprocess.TimeoutExpired(argv, kw["timeout"])

    monkeypatch.setattr(hd.shutil, "which", lambda _n: "/usr/bin/nmap")
    monkeypatch.setattr(hd.subprocess, "run", fake_run)
    found = hd.nmap_ping_cli(privileged=False)(["10.0.0.5"], {"onlink": True})
    assert found == {} and "stopped after 240 s" in found.problem


NO_SUDO = "sudo did not let it run as root ({}); the rule for nmap is in deploy/sudoers.d/sentinel-wifi"


@pytest.mark.parametrize("err, why", [
    ("sudo: a password is required\n", NO_SUDO.format("a password is required")),
    ("sudo: unable to resolve host pi: Name or service not known\nsudo: a password is required\n",
     NO_SUDO.format("a password is required")),
    ("Sorry, user web is not allowed to execute '/usr/bin/nmap -sn' as root on pi.\n",
     NO_SUDO.format("no rule allows it")),
    # that sudo cannot look up its own machine stops nothing: this is nmap's own trouble
    ("sudo: unable to resolve host pi: Name or service not known\n"
     "Couldn't open a raw socket. Error: Permission denied (13)\nQUITTING!\n",
     "nmap reported: Couldn't open a raw socket. Error: Permission denied (13)"),
    ("\n", "nmap ended with exit code 1 and gave no reason"),
    ("x" * 5000, "nmap reported: " + "x" * 200)])
def test_an_nmap_that_fails_says_why(monkeypatch, err, why):
    out = ["<nmaprun>"]
    monkeypatch.setattr(hd.shutil, "which", lambda _n: "/usr/bin/nmap")
    monkeypatch.setattr(hd.subprocess, "run", lambda argv, **kw:
                        subprocess.CompletedProcess(argv, 1, out[0], err))
    ping = hd.nmap_ping_cli(privileged=True)
    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=4), backend=FakeLAN({}),
                   nmap_ping=ping).run()
    assert res.notes == [f"nmap ping pass failed: {why}"]     # once, although it failed twice
    # what it had found when it broke off counts
    out[0] += _hint(5)
    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=4), backend=FakeLAN({}),
                   nmap_ping=ping).run()
    assert res.live() == ["10.0.0.5"]
    assert res.notes == [f"{why}; hosts it had not reached may be missing"]


def test_an_nmap_that_cannot_be_started_says_why(monkeypatch):
    def fake_run(argv, **kw):
        raise OSError(errno.ENOMEM, "Cannot allocate memory")

    monkeypatch.setattr(hd.shutil, "which", lambda _n: "/usr/bin/nmap")
    monkeypatch.setattr(hd.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="^nmap could not be started: Cannot allocate memory$"):
        hd.nmap_ping_cli(privileged=False)(["10.0.0.5"], {})
    monkeypatch.setattr(hd.shutil, "which", lambda _n: None)
    monkeypatch.setattr(hd.subprocess, "run", lambda *a, **k: pytest.fail("nmap is not installed"))
    with pytest.raises(RuntimeError, match="^nmap is not installed$"):
        hd.nmap_ping_cli(privileged=False)(["10.0.0.5"], {})


def test_a_failed_nmap_pass_is_not_counted_as_one():
    lan = FakeLAN({"10.0.0.9": {"mac": mac(9), "broadcast": False}})

    def broken(specs, hints):
        lan.table["10.0.0.9"] = (mac(9), "REACHABLE")        # a late answer to the sweep
        raise RuntimeError("nmap is not installed")

    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=2), backend=lan, nmap_ping=broken).run()
    assert res.hosts["10.0.0.9"].methods == [ARP_SWEEP]
    assert [r["probed"] for r in res.rounds][:2] == [253, 0]
    # nor does it show that nobody is left: the second sweep still takes place
    lan = FakeLAN({"10.0.0.9": {"mac": mac(9)}, "10.0.0.10": {"mac": mac(10), "broadcast": {1}}})
    res = Campaign(["10.0.0.0/24"], plan=plan(min_rounds=2), backend=lan, nmap_ping=broken).run()
    assert res.live() == ["10.0.0.9", "10.0.0.10"]
    # a large network, where nothing but nmap could have asked everybody
    lan = FakeLAN({}, net=BIG)
    res = Campaign([BIG], plan=plan(max_rounds=3), backend=lan, nmap_ping=broken).run()
    assert res.live() == ["10.0.0.9"] and res.hosts["10.0.0.9"].methods == [NEIGHBOUR]
    note, = [n for n in res.notes if "larger than" in n]
    assert "methods used: listening" in note and "nmap pass" not in note
    assert {r["probed"] for r in res.rounds} == {0}


# --------------------------------------------------------------------------- #
# a connected network too large for the ARP sweep (C9)
# --------------------------------------------------------------------------- #
BIG = "10.0.0.0/21"


class PingRounds:
    """An nmap ping pass; `rounds[i]` is what the i-th whole-network pass finds."""

    def __init__(self, *rounds):
        self.rounds, self.calls = list(rounds), []

    def __call__(self, specs, hints):
        self.calls.append((list(specs), dict(hints)))
        return self.rounds.pop(0) if self.rounds and hints.get("local") else {}


def test_a_large_connected_network_keeps_every_method_but_the_sweep(tmp_path):
    lan = FakeLAN({"10.0.5.10": {"mac": mac(10), "broadcast": False},     # known, deaf to broadcast
                   "10.0.6.12": {"mac": mac(12), "broadcast": False},     # overheard only
                   "10.0.7.11": {"mac": mac(11), "broadcast": False}}, net=BIG)
    lan.passive.queue = [{"10.0.6.12": mac(12), "10.0.8.1": mac(13)}]     # .8.1: outside the /21
    known = known_with(tmp_path, {"10.0.5.10": mac(10), "10.0.5.99": mac(99)}, net=BIG)
    known.remember_ports(BIG, mac(1), {"10.0.5.10": [22, 47001]})
    known.remember_full_sweep(BIG, mac(1), ["10.0.5.10"])
    # .11 misses the first broadcast pass, as one host in ten does on Wi-Fi
    ping = PingRounds({}, {"10.0.7.11": {"mac": mac(11), "vendor": "Acme"}})
    camp = Campaign([BIG], plan=hd.PLANS["thorough"], backend=lan, known=known, nmap_ping=ping)
    res = camp.run()
    assert {ip: h.methods for ip, h in res.hosts.items()} == {
        "10.0.5.10": [ARP_UNICAST], "10.0.6.12": [PASSIVE, ARP_UNICAST], "10.0.7.11": [NMAP_PING]}
    assert all(h.confirmed for h in res.hosts.values())
    assert lan.sweeps == 0 and lan.poked == []
    assert [k["ip"] for k in res.known_unresponsive] == ["10.0.5.99"]
    assert onlink(camp, "10.0.5.10") and onlink(camp, "10.0.1.255")      # an ordinary address here
    for ip in (OWN, "10.0.0.0", "10.0.7.255", "10.0.8.1", "", None, 5):
        assert onlink(camp, ip) is False, ip
    assert camp.interfaces() == ["eth0"]
    assert camp.remembered_ports() == {"10.0.5.10": [22, 47001]}
    assert list(camp.full_sweeps(7)) == ["10.0.5.10"]
    # the caller is told that the pass is local and how fast it may go
    assert len(ping.calls) >= 3 and all(specs == [BIG] for specs, _h in ping.calls)
    hints = ping.calls[0][1]
    assert hints["onlink"] is False and hints["local"] is True
    assert 2046 / 120 <= hints["rate"] <= 100
    assert res.onlink_addresses == 2048 - 2 - 1
    # what was found is remembered for next time, ports included
    camp.remember_ports({"10.0.7.11": [8080]})
    camp.close()
    again = KnownHosts(tmp_path / "known.json").candidates(BIG, mac(1))
    assert again["10.0.7.11"]["tcp"] == [8080] and "10.0.6.12" in again


def test_a_slash_16_is_never_written_out_address_by_address():
    lan = FakeLAN({}, net="10.0.0.0/16")
    ping = PingRounds()
    camp = Campaign(["10.0.0.0/16", "10.0.16.0/20", "10.0.0.0/16"], plan=plan(), backend=lan,
                    nmap_ping=ping, exclude=["10.0.3.4", "172.16.0.1", "nonsense"])
    res = camp.run()
    assert res.onlink_addresses == 65536 - 2 - 2                   # nested targets count once
    held = [v for v in vars(camp).values() if isinstance(v, (dict, list, set))]
    assert max(len(v) for v in held) < 20
    specs, hints = ping.calls[0]
    assert specs == ["10.0.0.0/16"]
    assert 2 * 65532 / hints["rate"] <= 120                         # two tries each, two minutes
    # a network just over the limit is not slowed below (or sped above) the plan's pace
    ping = PingRounds()
    Campaign(["10.0.0.0/22"], plan=plan(max_sweep_addresses=510, nmap_rate=40),
             backend=FakeLAN({}, net="10.0.0.0/22"), nmap_ping=ping).run()
    assert ping.calls[0][1]["rate"] == 40


def test_a_large_network_beside_a_small_one_still_gets_two_passes():
    class Both(FakeLAN):
        def local_networks(self):
            return super().local_networks() + [
                LocalNet("eth0", ipaddress.ip_network("10.4.0.0/16"), "10.4.0.2", True)]

    lan = Both({"10.0.0.10": {"mac": mac(10)}})
    ping = PingRounds({}, {"10.4.9.9": {"mac": mac(9)}})
    res = Campaign([NET, "10.4.0.0/16"], plan=plan(max_rounds=1), backend=lan,
                   nmap_ping=ping).run()
    assert res.live() == ["10.0.0.10", "10.4.9.9"]
    assert [h for _s, h in ping.calls if h.get("local")] and lan.sweeps >= 1
    assert all(ip.startswith("10.0.0.") for ip in lan.poked)
    assert "local" not in next(h for _s, h in ping.calls if h["onlink"])


def test_a_large_network_obeys_stop_and_works_without_nmap(tmp_path):
    ping = PingRounds()
    Campaign([BIG], plan=plan(), backend=FakeLAN({}, net=BIG), nmap_ping=ping,
             should_stop=lambda: True).run()
    assert ping.calls == []
    lan = FakeLAN({"10.0.5.10": {"mac": mac(10)}, "10.0.5.11": {"mac": mac(11)}}, net=BIG)
    lan.passive.queue = [{"10.0.5.11": mac(11)}]
    res = Campaign([BIG], plan=plan(), backend=lan,
                   known=known_with(tmp_path, {"10.0.5.10": mac(10)}, net=BIG)).run()
    assert res.live() == ["10.0.5.10", "10.0.5.11"]
    assert lan.t >= 20                                             # time to hear something
    note, = [n for n in res.notes if "larger than" in n]
    assert "nmap" not in note and "listening" in note


def test_an_answer_from_a_broadcast_address_is_no_host():
    # nmap reports them "up" when some device answers a broadcast ping
    ping = PingRounds({"10.0.7.255": {}, "10.0.0.0": {"mac": mac(7)}, "10.0.1.255": {}})
    res = Campaign([BIG], plan=plan(), backend=FakeLAN({}, net=BIG), nmap_ping=ping).run()
    assert res.live() == ["10.0.1.255"]                             # an ordinary one in a /21


@pytest.mark.parametrize("sudo", [True, False])
def test_an_unprivileged_pass_over_a_large_network_learns_every_mac(tmp_path, sudo):
    """Without root nmap reports no MACs. The kernel resolved each host on the way but only
    vouches for it for some 30 s, and the pass takes two minutes: three hosts in four were
    found, could not be identified, and were forgotten together with their ports."""
    path = tmp_path / "k.json"
    lan = deaf(FakeLAN({f"10.0.{n % 8}.{20 + n}": {"mac": mac(20 + n)} for n in range(40)},
                       net=BIG, sudo=sudo))

    def ping(specs, hints):
        for i, (ip, h) in enumerate(lan.hosts.items()):             # one every three seconds
            lan.table[ip] = (h["mac"], "REACHABLE" if i >= 30 else "STALE")
        lan.t += 120
        return {ip: {"mac": "", "vendor": ""} for ip in lan.hosts}

    camp = Campaign([BIG], plan=plan(budget_s=300), backend=lan, known=KnownHosts(path),
                    nmap_ping=ping)
    res = camp.run()
    assert {ip: h.mac for ip, h in res.hosts.items()} == {
        ip: h["mac"] for ip, h in lan.hosts.items()}
    camp.remember_ports({ip: [port(ip)] for ip in res.hosts})
    camp.close()
    hosts, = on_file(path).values()
    assert {ip: h["tcp"] for ip, h in hosts.items()} == {ip: [port(ip)] for ip in lan.hosts}


def test_a_mac_is_waited_for_only_while_the_kernel_is_asking():
    class Kernel(FakeLAN):
        """What a datagram sets off: a request at once for an unknown address, one after
        five seconds for an old entry; answered after another second and a half."""
        sent = None

        def udp_poke(self, ips, rate, tick=None):
            self.sent = self.t
            return len(ips)

        def neigh_show(self, iface):
            if self.sent is None:
                return []
            t, out = self.t - self.sent, []
            for ip, h in self.hosts.items():
                asked = 5 if h["old"] else 0
                state = ("DELAY" if t < asked else ("PROBE" if h["old"] else "INCOMPLETE")
                         if t < asked + 1.5 else "REACHABLE")
                out.append((ip, "" if state == "INCOMPLETE" else h["mac"], state))
            return out

    def took(lan, *up):
        camp = Campaign([BIG], plan=plan(max_rounds=1), backend=lan,
                        nmap_ping=PingRounds({ip: {} for ip in up}))
        return camp.run(), lan.t

    for old, least in ((True, 6.5), (False, 1.5)):
        lan = Kernel({"10.0.0.10": {"mac": mac(10), "old": old}}, net=BIG)
        res, seconds = took(lan, "10.0.0.10")
        assert res.hosts["10.0.0.10"].mac == mac(10) and least <= seconds < least + 1
    # up, says nmap, but the kernel has nothing to go on: no reason to sit and wait
    res, seconds = took(Kernel({}, net=BIG), "10.0.0.10")
    assert res.live() == ["10.0.0.10"] and res.hosts["10.0.0.10"].mac == "" and seconds < 1


def test_known_hosts_are_seeded_in_batches_the_kernel_table_can_hold(tmp_path):
    pairs = {f"10.0.{4 + i // 250}.{1 + i % 250}": mac(1 + i % 200) for i in range(600)}
    lan = FakeLAN({ip: {"mac": m} for ip, m in pairs.items()}, net=BIG)
    res = Campaign([BIG], plan=plan(), backend=lan, nmap_ping=PingRounds(),
                   known=known_with(tmp_path, pairs, net=BIG)).run()
    assert len(res.hosts) == 600
    assert len(lan.probe_calls) == 3 and max(len(c) for c in lan.probe_calls) <= 256


@pytest.mark.parametrize("budget,batches", [(600, 8), (6, 3)])
def test_reprobing_a_long_list_takes_no_more_than_half_the_budget(tmp_path, monkeypatch, budget,
                                                                  batches):
    monkeypatch.setattr(hd, "_PROBE_BATCH", 20)
    lan = FakeLAN({}, net=BIG)                                      # nobody is there any more
    lan.table[GW] = (mac(1), "REACHABLE")                           # but the gateway
    res = Campaign([BIG], plan=plan(budget_s=budget), backend=lan, nmap_ping=PingRounds(),
                   known=known_with(tmp_path, {f"10.0.3.{n}": mac(n) for n in range(1, 161)},
                                    net=BIG)).run()
    assert len(lan.probe_calls) == batches                          # each takes a second
    assert len(res.known_unresponsive) == 160                       # nmap asked all of them


def test_without_the_privilege_a_known_address_is_asked_once(tmp_path, clock):
    # a datagram carries no MAC: sending it again for the second MAC on file adds nothing
    k = KnownHosts(tmp_path / "k.json")
    for m in (mac(10), mac(77)):
        k.record(NET, mac(1), [ev("10.0.0.10", m), ev(GW, m)])
        clock[0] += timedelta(hours=1)
    lan = lab()
    lan.sudo = False
    Campaign([NET], plan=plan(max_rounds=1), backend=lan, known=k).run()
    assert lan.poked.count("10.0.0.10") == 2                        # the re-probe and the sweep


def test_the_gateway_gets_one_try_with_the_kernels_own_mac(tmp_path, clock):
    k = KnownHosts(tmp_path / "k.json")
    for m in (mac(66), mac(1)):
        k.record(NET, mac(1), [ev(GW, m)])
        clock[0] += timedelta(hours=1)
    lan = FakeLAN({GW: {"mac": mac(1), "unicast": False, "broadcast": False}})
    lan.table[GW] = (mac(1), "STALE")
    Campaign([NET], plan=plan(max_rounds=1), backend=lan, known=k).run()
    assert [m for call in lan.probe_calls for ip, m in call if ip == GW] == [mac(1)]
    assert lan.poked.count(GW) == 1                                 # the sweep, nothing else


# --------------------------------------------------------------------------- #
# memory of a LAN that cannot be identified by its gateway (SAFE-4)
# --------------------------------------------------------------------------- #
def site(*numbers, silent=()):
    """A LAN on an interface that is not the uplink: no gateway MAC to know it by."""
    return FakeLAN({f"10.0.0.{n}": {"mac": mac(n), "unicast": n not in silent,
                                    "broadcast": n not in silent} for n in numbers}, gateway="")


def scan(lan, path, **kw):
    camp = Campaign([NET], plan=plan(), backend=lan, known=KnownHosts(path), **kw)
    res = camp.run()
    return camp, res


def test_one_sites_hosts_never_appear_in_another_sites_result(tmp_path):
    path = tmp_path / "k.json"
    camp, _ = scan(site(20, 21, 22, 23), path)
    camp.remember_ports({"10.0.0.20": [22], "10.0.0.21": [80]})
    camp.close()
    # site B uses the same range; its .20 is another device
    lan_b = site(50, 51)
    lan_b.hosts["10.0.0.20"] = {"mac": mac(120)}
    camp, res = scan(lan_b, path)
    assert res.live() == ["10.0.0.20", "10.0.0.50", "10.0.0.51"]
    assert res.known_unresponsive == [] and camp.remembered_ports() == {}
    note, = [n for n in res.notes if "not relied on" in n]
    assert NET in note and "0 of 4" in note
    assert mac(22) not in json.dumps(res.as_dict())                # nothing of A leaks
    camp.remember_ports({"10.0.0.50": [25]})
    camp.close()
    # the two are stored apart ...
    lans = json.loads(path.read_text())["lans"]
    assert sorted(sorted(r["hosts"]) for r in lans.values()) == [
        ["10.0.0.20", "10.0.0.21", "10.0.0.22", "10.0.0.23"],
        ["10.0.0.20", "10.0.0.50", "10.0.0.51"]]
    assert {r["hosts"]["10.0.0.20"]["mac"] for r in lans.values()} == {mac(20), mac(120)}
    # ... so back at A only A's own missing host is reported, with A's ports
    camp, res = scan(site(20, 21, 22), path)
    assert [k["ip"] for k in res.known_unresponsive] == ["10.0.0.23"]
    assert camp.remembered_ports() == {"10.0.0.20": [22], "10.0.0.21": [80]}
    assert not [n for n in res.notes if "not relied on" in n]
    camp.close()
    assert len(json.loads(path.read_text())["lans"]) == 2          # and no third record


@pytest.mark.parametrize("known,answering,trusted", [
    (1, 1, True), (1, 0, False), (2, 1, True), (3, 1, False), (3, 2, True),
    (4, 1, False), (4, 2, True), (30, 1, False), (30, 2, True)])
def test_how_much_proof_an_unidentified_record_needs(tmp_path, known, answering, trusted):
    numbers = list(range(20, 20 + known))
    k = known_with(tmp_path, {f"10.0.0.{n}": mac(n) for n in numbers}, gw_mac="")
    k.remember_ports(NET, "", {"10.0.0.20": [8080]})
    lan = site(*numbers, silent=numbers[answering:])
    camp = Campaign([NET], plan=plan(), backend=lan, known=k)
    res = camp.run()
    assert len(res.hosts) == answering
    assert len(res.known_unresponsive) == (known - answering if trusted else 0)
    assert camp.remembered_ports() == ({"10.0.0.20": [8080]} if trusted else {})
    assert bool([n for n in res.notes if "not relied on" in n]) is not trusted


def test_an_address_answering_with_another_mac_proves_nothing(tmp_path):
    k = known_with(tmp_path, {"10.0.0.20": mac(20), "10.0.0.21": mac(21)}, gw_mac="")
    lan = site()
    lan.hosts = {"10.0.0.20": {"mac": mac(120)}, "10.0.0.21": {"mac": mac(121)}}
    res = Campaign([NET], plan=plan(), backend=lan, known=k).run()
    assert res.live() == ["10.0.0.20", "10.0.0.21"]
    assert [n for n in res.notes if "0 of 2" in n]


def test_a_known_gateway_does_not_let_an_unidentified_record_in(tmp_path):
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    k.record(NET, "", [ev(f"10.0.0.{n}", mac(n)) for n in (70, 71, 72, 73)])       # elsewhere
    k.record(NET, mac(1), [ev("10.0.0.20", mac(20)), ev("10.0.0.99", mac(99))])
    k.save()
    assert sorted(k.candidates(NET, mac(1))) == ["10.0.0.20", "10.0.0.99"]
    lan = FakeLAN({GW: {"mac": mac(1)}, "10.0.0.20": {"mac": mac(20)}})
    lan.table[GW] = (mac(1), "REACHABLE")
    camp, res = scan(lan, path)
    assert [r["ip"] for r in res.known_unresponsive] == ["10.0.0.99"]
    assert res.notes == []                                          # this LAN is identified
    camp.close()
    # with two of its pairs answering, the unidentified record IS this LAN's
    lan.hosts.update({"10.0.0.70": {"mac": mac(70)}, "10.0.0.71": {"mac": mac(71)}})
    _camp, res = scan(lan, path)
    assert [r["ip"] for r in res.known_unresponsive] == ["10.0.0.72", "10.0.0.73", "10.0.0.99"]


def test_a_late_check_can_complete_the_proof(tmp_path):
    k = known_with(tmp_path, {f"10.0.0.{n}": mac(n) for n in (20, 21, 22, 23)}, gw_mac="")
    lan = site(20, 21, silent=(21,))
    camp = Campaign([NET], plan=plan(), backend=lan, known=k)
    assert camp.run().known_unresponsive == []
    lan.hosts["10.0.0.21"]["unicast"] = True
    assert [h.ip for h in camp.checkpoint()] == ["10.0.0.21"]
    assert [r["ip"] for r in camp.result().known_unresponsive] == ["10.0.0.22", "10.0.0.23"]


def test_unidentified_records_do_not_pile_up_and_no_host_is_dropped(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(KnownHosts, "MAX_UNIDENTIFIED", 4)
    path, now = tmp_path / "k.json", hd._utcnow()
    k = KnownHosts(path)
    whole = [ev(f"10.0.0.{n}", mac(n)) for n in range(100, 120)]
    k.record(NET, "", whole, key=k.new_key(NET),
             seen={h.ip: now - timedelta(days=50) for h in whole})
    for i in range(8):
        ip, key = f"10.0.0.{10 + i}", k.new_key(NET)
        k.record(NET, "", [ev(ip, mac(10 + i))], key=key, seen={ip: now - timedelta(hours=i)})
        k.remember_ports(NET, "", {ip: [port(ip)]}, key=key)
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    with caplog.at_level(logging.INFO, logger="sentinel.hostdisc"):
        assert k.save() is True
    lans = on_file(path)
    assert len(lans) == 4 + 2 and f"{NET}|{mac(1)}" in lans        # + the unplaced hosts
    # an old but complete LAN outlasts newer fragments; of those the oldest give way ...
    assert sorted(len(h) for h in lans.values()) == [1, 1, 1, 1, 5, 20]
    # ... as LANs: the hosts and their ports stay, and the log says so
    assert {ip: h["tcp"] for ip, h in lans[f"{NET}|unplaced"].items()} == {
        f"10.0.0.{n}": [port(f"10.0.0.{n}")] for n in range(13, 18)}
    assert "the 5 smallest" in caplog.text
    assert KnownHosts(path).save() is True and on_file(path) == lans                # settled


def port(ip):
    return 40000 + int(ip.split(".")[-1])


def on_file(path):
    """The cache file as ``key -> {ip: host}``."""
    return {key: rec["hosts"] for key, rec in json.loads(path.read_text())["lans"].items()}


def deaf(lan):
    """Every host of `lan` misses broadcasts: only a probe to its MAC can find it."""
    for h in lan.hosts.values():
        h["broadcast"] = False
    return lan


@pytest.fixture
def clock(monkeypatch):
    """The module's wall clock, moved by hand: ``clock[0] += timedelta(...)``."""
    now = [hd._utcnow()]
    monkeypatch.setattr(hd, "_utcnow", lambda: now[0])
    return now


def visit(lan, path, targets=(NET,), swept=False):
    """One scan from start to end; `swept`: with an all-ports sweep that found one open
    port on each host."""
    camp = Campaign(list(targets), plan=plan(), backend=lan, known=KnownHosts(path))
    res = camp.run()
    if swept:
        camp.remember_ports({ip: [port(ip)] for ip in res.hosts})
        camp.remember_full_sweep(res.hosts)
    camp.close()
    return camp, res


def test_scans_of_single_devices_do_not_cost_a_lan_its_memory(tmp_path, clock):
    """A lab without an uplink, scanned as a whole once and then device by device. Every
    such scan opened a record of its own, and the ninth pushed the lab's out of the file."""
    path = tmp_path / "k.json"
    visit(site(*range(20, 40)), path, swept=True)
    for n in range(100, 140):
        clock[0] += timedelta(minutes=5)
        visit(site(n), path, [f"10.0.0.{n}"], swept=True)
    clock[0] += timedelta(hours=1)
    everyone = deaf(site(*range(20, 40), *range(100, 140)))
    camp, res = visit(everyone, path)
    assert len(res.hosts) == 60
    assert camp.remembered_ports() == {ip: [port(ip)] for ip in everyone.hosts}
    assert set(camp.full_sweeps(7)) == set(everyone.hosts)
    hosts, = on_file(path).values()                                 # and all of it is one LAN
    assert len(hosts) == 60


def test_devices_scanned_one_by_one_keep_their_ports(tmp_path, clock):
    path = tmp_path / "k.json"
    numbers = range(20, 32)
    for n in numbers:
        visit(site(n), path, [f"10.0.0.{n}"], swept=True)
    clock[0] += timedelta(days=1)
    for n in numbers:
        ip = f"10.0.0.{n}"
        camp, res = visit(deaf(site(n)), path, [ip])
        assert res.live() == [ip] and camp.remembered_ports() == {ip: [port(ip)]}
        assert list(camp.full_sweeps(7)) == [ip]
    assert {key: len(h) for key, h in on_file(path).items()} == {f"{NET}|unplaced": 12}


def test_a_network_scanned_in_pieces_is_remembered_in_full(tmp_path, clock, monkeypatch):
    monkeypatch.setattr(KnownHosts, "MAX_UNIDENTIFIED", 5)
    path = tmp_path / "k.json"
    pieces = 9                                                      # more than there are records

    def piece(i):
        return FakeLAN({f"10.0.{i}.{n}": {"mac": f"02:00:00:00:{i:02x}:{n:02x}"}
                        for n in (10, 11)}, net="10.0.0.0/16", gateway="")

    for i in range(pieces):
        clock[0] += timedelta(minutes=5)
        visit(piece(i), path, [f"10.0.{i}.0/24"], swept=True)
    clock[0] += timedelta(days=1)
    for i in range(pieces):
        camp, res = visit(deaf(piece(i)), path, [f"10.0.{i}.0/24"])
        assert len(res.hosts) == 2 and len(camp.remembered_ports()) == 2, i


def test_a_phone_that_keeps_changing_its_mac_takes_up_one_entry(tmp_path, clock):
    path = tmp_path / "k.json"
    visit(site(20, 21, 22, 23, 24), path)
    for i in range(40):
        clock[0] += timedelta(hours=1)
        lan = site()
        lan.hosts["10.0.0.60"] = {"mac": f"02:00:00:00:01:{i:02x}"}
        visit(lan, path, ["10.0.0.60"])
    assert sorted(len(h) for h in on_file(path).values()) == [1, 5]


@pytest.mark.parametrize("uplink", [False, True])
def test_records_that_turn_out_to_be_one_lan_are_joined(tmp_path, clock, uplink):
    """Made on two occasions with too little in common to tell, or before the gateway's MAC
    was known. The half that was not chosen used to be ignored, ports included."""
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    k.record(NET, "", [ev(f"10.0.0.{n}", mac(n)) for n in (20, 21, 22, 23, 24)])
    k.remember_ports(NET, "", {"10.0.0.20": [22], "10.0.0.21": [80]})
    clock[0] += timedelta(hours=8)
    other = k.new_key(NET)
    k.record(NET, "", [ev(f"10.0.0.{n}", mac(n)) for n in (20, 30, 31)], key=other)
    k.remember_ports(NET, "", {"10.0.0.20": [47001], "10.0.0.30": [8080]}, key=other)
    k.save()
    assert len(on_file(path)) == 2
    clock[0] += timedelta(hours=8)
    lan = site(20, 21, 22, 23, 30, 31)
    if uplink:
        lan.gw, lan.hosts[GW], lan.table[GW] = GW, {"mac": mac(1)}, (mac(1), "REACHABLE")
    camp, res = visit(lan, path)
    assert camp.remembered_ports() == {"10.0.0.20": [22, 47001], "10.0.0.21": [80],
                                       "10.0.0.30": [8080]}
    assert [r["ip"] for r in res.known_unresponsive] == ["10.0.0.24"]
    # one record on disk as well: the old copies there are joined too, not merged back in
    (key, hosts), = on_file(path).items()
    assert key == f"{NET}|" + (mac(1) if uplink else "")
    assert sorted(set(hosts) - {GW}) == [f"10.0.0.{n}" for n in (20, 21, 22, 23, 24, 30, 31)]
    assert hosts["10.0.0.20"]["tcp"] == [22, 47001]


def test_a_gateway_that_answers_during_the_scan_settles_which_lan_it_is(tmp_path):
    """Right after a boot the kernel has not met the gateway, so nothing is known at first."""
    path = tmp_path / "k.json"
    k = KnownHosts(path)                                            # .60, .61 travel with us
    k.record(NET, mac(9), [ev(f"10.0.0.{n}", mac(n)) for n in (60, 61, 70, 71)])
    k.save()
    lan = site(20, 60, 61)
    lan.gw, lan.hosts[GW] = GW, {"mac": mac(1)}
    _camp, res = visit(lan, path)
    assert res.known_unresponsive == [] and res.notes == []         # .70, .71: at the other site
    assert {key: sorted(h) for key, h in on_file(path).items()} == {
        f"{NET}|{mac(1)}": [GW, "10.0.0.20", "10.0.0.60", "10.0.0.61"],
        f"{NET}|{mac(9)}": ["10.0.0.60", "10.0.0.61", "10.0.0.70", "10.0.0.71"]}


def test_a_record_opened_before_the_gateway_answered_is_moved_to_its_place(tmp_path):
    path = tmp_path / "k.json"
    lan = site(20, 21)
    lan.gw, lan.hosts[GW] = GW, {"mac": mac(1), "broadcast": {2}}   # misses the first sweeps
    camp, _res = scan(lan, path)
    camp.remember_ports({"10.0.0.20": [22]})
    assert list(on_file(path)) == [f"{NET}|"]
    assert [h.ip for h in camp.checkpoint(sweep=True)] == [GW]
    camp.close()
    (key, hosts), = on_file(path).items()
    assert key == f"{NET}|{mac(1)}" and sorted(hosts) == [GW, "10.0.0.20", "10.0.0.21"]
    assert hosts["10.0.0.20"]["tcp"] == [22]


def test_a_record_filed_under_a_gateway_is_never_dissolved(tmp_path):
    # two gateways are two LANs, even where both records fit and neither gateway is known
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    for gw, numbers in ((8, (20, 21, 22)), (9, (30, 31, 32))):
        k.record(NET, mac(gw), [ev(f"10.0.0.{n}", mac(n)) for n in numbers])
    k.save()
    visit(site(20, 21, 30, 31), path)
    lans = on_file(path)
    assert sorted(lans) == [f"{NET}|{mac(8)}", f"{NET}|{mac(9)}"]
    assert set(lans[f"{NET}|{mac(9)}"]) == {"10.0.0.30", "10.0.0.31", "10.0.0.32"}


def test_two_networks_on_one_interface_are_remembered_apart(tmp_path):
    class Both(FakeLAN):
        def local_networks(self):
            return super().local_networks() + [
                LocalNet("eth0", ipaddress.ip_network("10.4.0.0/24"), "10.4.0.2", True)]

    path = tmp_path / "k.json"
    lan = Both({"10.0.0.10": {"mac": mac(10)}, "10.4.0.11": {"mac": mac(11)},
                "10.4.0.12": {"mac": mac(12)}}, gateway="")
    visit(lan, path, [NET, "10.4.0.0/24"], swept=True)
    assert {key: {ip: h["tcp"] for ip, h in hosts.items()}
            for key, hosts in on_file(path).items()} == {
        f"{NET}|unplaced": {"10.0.0.10": [40010]},
        "10.4.0.0/24|": {"10.4.0.11": [40011], "10.4.0.12": [40012]}}


def test_devices_that_travel_along_do_not_make_two_sites_one(tmp_path, clock):
    path = tmp_path / "k.json"
    visit(site(20, 21, 22, 23, 60, 61), path, swept=True)           # .60, .61: our own laptops
    clock[0] += timedelta(days=1)
    k = KnownHosts(path)
    b = k.new_key(NET)
    k.record(NET, "", [ev(f"10.0.0.{n}", mac(n)) for n in (40, 41, 42, 43, 60, 61)], key=b)
    k.save()
    clock[0] += timedelta(days=1)
    camp, res = visit(site(40, 41, 42, 60, 61), path)               # at the second site again
    assert [r["ip"] for r in res.known_unresponsive] == ["10.0.0.43"]
    # what is known about the laptops themselves is good anywhere
    assert camp.remembered_ports() == {ip: [port(ip)] for ip in ("10.0.0.60", "10.0.0.61")}
    lans = on_file(path)
    assert {key: len(h) for key, h in lans.items()} == {f"{NET}|": 6, b: 6}
    assert not {"10.0.0.40", "10.0.0.41"} & set(lans[f"{NET}|"])


def test_one_familiar_device_does_not_make_a_place_its_lan(tmp_path):
    path = tmp_path / "k.json"
    visit(site(*range(20, 30)), path)
    # elsewhere: only two addresses are scanned, one of them is our own laptop
    lan = site(20)
    lan.hosts["10.0.0.21"] = {"mac": mac(121)}
    visit(lan, path, ["10.0.0.20", "10.0.0.21"])
    lans = on_file(path)
    assert lans[f"{NET}|"]["10.0.0.21"]["mac"] == mac(21)
    assert {ip: h["mac"] for ip, h in lans[f"{NET}|unplaced"].items()} == {"10.0.0.21": mac(121)}


def test_unplaced_hosts_are_tried_but_never_called_missing(tmp_path):
    path = tmp_path / "k.json"
    for n in (20, 21, 22, 23):                                      # here, or anywhere
        visit(site(n), path, [f"10.0.0.{n}"], swept=True)
    lan = site(20, 21, 30)
    camp, res = visit(lan, path)
    assert {ip for call in lan.probe_calls for ip, _m in call} >= {"10.0.0.22", "10.0.0.23"}
    assert res.known_unresponsive == []
    note, = res.notes
    assert note.startswith(f"2 address(es) of {NET} remembered from scans too small")
    assert camp.remembered_ports() == {"10.0.0.20": [40020], "10.0.0.21": [40021]}
    # the ones that answered were seen together, so they have a LAN now
    lans = on_file(path)
    assert sorted(lans.pop(f"{NET}|unplaced")) == ["10.0.0.22", "10.0.0.23"]
    hosts, = lans.values()
    assert {ip: h.get("tcp") for ip, h in hosts.items()} == {
        "10.0.0.20": [40020], "10.0.0.21": [40021], "10.0.0.30": None}


def test_nothing_is_concluded_about_hosts_that_were_never_asked(tmp_path):
    k = known_with(tmp_path, {f"10.0.0.{n}": mac(n) for n in range(20, 26)}, gw_mac="")
    k.record(NET, "", [ev("10.0.0.60", mac(60))], key=KnownHosts.unplaced_key(NET))
    res = Campaign([NET], plan=plan(), backend=site(), known=k, should_stop=lambda: True).run()
    assert res.notes == [] and res.known_unresponsive == [] and res.known_candidates == 7


def test_a_late_check_leaves_the_addresses_of_other_sites_alone(tmp_path):
    k = known_with(tmp_path, {f"10.0.0.{n}": mac(n) for n in (20, 21, 22, 23)}, gw_mac="")
    k.record(NET, "", [ev(f"10.0.0.{n}", mac(n)) for n in (70, 71, 72)], key=k.new_key(NET))
    k.record(NET, "", [ev("10.0.0.80", mac(80))], key=KnownHosts.unplaced_key(NET))
    lan = site(20, 21, 22)
    lan.table["10.0.0.72"] = (mac(172), "STALE")                    # the kernel met this one
    camp = Campaign([NET], plan=plan(), backend=lan, known=k)
    camp.run()
    n = len(lan.probe_calls)
    camp.checkpoint()
    late = {ip for call in lan.probe_calls[n:] for ip, _m in call}
    assert late == {"10.0.0.23", "10.0.0.72", "10.0.0.80"}


def test_the_macs_of_this_lan_come_first_once_it_is_known(tmp_path, clock):
    k = KnownHosts(tmp_path / "k.json")
    k.record(NET, "", [ev(f"10.0.0.{n}", mac(n)) for n in (20, 21, 30)])
    for i in range(6):                                              # six other sites, all newer
        clock[0] += timedelta(days=1)
        k.record(NET, "", [ev("10.0.0.30", mac(130 + i)), ev(f"10.0.0.{70 + i}", mac(70 + i))],
                 key=k.new_key(NET))
    camp = Campaign([NET], plan=plan(), backend=deaf(site(20, 21, 30)), known=k)
    assert camp.run().live() == ["10.0.0.20", "10.0.0.21", "10.0.0.30"]


def test_a_device_answering_with_its_previous_mac_is_proof_too(tmp_path, clock):
    k = KnownHosts(tmp_path / "k.json")
    ips = [f"10.0.0.{n}" for n in (20, 21, 22, 23)]
    k.record(NET, "", [ev(ip, mac(int(ip[-2:]))) for ip in ips])
    clock[0] += timedelta(days=1)
    k.record(NET, "", [ev(ip, mac(90)) for ip in ips])              # seen through a repeater
    res = Campaign([NET], plan=plan(), backend=site(20, 21), known=k).run()
    assert [r["ip"] for r in res.known_unresponsive] == ["10.0.0.22", "10.0.0.23"]


# --------------------------------------------------------------------------- #
# only what answered is remembered (SAFE-5)
# --------------------------------------------------------------------------- #
def lab(**hosts):
    lan = FakeLAN({GW: {"mac": mac(1)}, **{ip.replace("_", "."): h for ip, h in hosts.items()}})
    lan.table[GW] = (mac(1), "REACHABLE")
    return lan


def test_a_forged_frame_cannot_replace_a_remembered_device(tmp_path):
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev("10.0.0.10", mac(10))])
    k.remember_ports(NET, mac(1), {"10.0.0.10": [22, 50022]})
    k.remember_full_sweep(NET, mac(1), ["10.0.0.10"])
    k.save()
    before = json.loads(path.read_text())["lans"][f"{NET}|{mac(1)}"]["hosts"]["10.0.0.10"]
    asleep = lab(**{"10.0.0.10": {"mac": mac(10), "broadcast": False, "unicast": False}})
    asleep.passive.queue = [{"10.0.0.10": mac(66), "10.0.0.40": mac(66)}]
    camp, res = scan(asleep, path)
    assert res.as_dict()["unconfirmed"] == ["10.0.0.10", "10.0.0.40"]
    camp.remember_ports({"10.0.0.10": [31337]})          # ports of whoever that is
    camp.remember_full_sweep(["10.0.0.10"])
    camp.close()
    after = json.loads(path.read_text())["lans"][f"{NET}|{mac(1)}"]["hosts"]
    assert after["10.0.0.10"] == before and "10.0.0.40" not in after
    # scan 2: awake again, but deaf to broadcast, so only the good MAC can find it
    awake = lab(**{"10.0.0.10": {"mac": mac(10), "broadcast": False}})
    camp, res = scan(awake, path)
    assert "10.0.0.10" in res.live() and camp.remembered_ports() == {"10.0.0.10": [22, 50022]}


def test_an_answer_without_a_mac_does_not_vouch_for_an_overheard_one(tmp_path):
    # an unprivileged nmap proves the ADDRESS is alive, not who the frame claimed it was
    path = tmp_path / "k.json"
    camp = Campaign([NET], plan=plan(), backend=lab(), known=KnownHosts(path))
    camp._expand()
    camp._mark("10.0.0.10", PASSIVE, mac(66), confirmed=False)
    camp._mark("10.0.0.10", NMAP_PING)
    h = camp.hosts["10.0.0.10"]
    assert h.confirmed and h.mac == mac(66)
    camp._persist()
    assert "10.0.0.10" not in KnownHosts(path).candidates(NET, mac(1))
    # the MAC that then answers a direct probe replaces the overheard one
    camp._mark("10.0.0.10", ARP_UNICAST, mac(10))
    assert h.mac == mac(10) and camp._conflicts["10.0.0.10"] == [mac(66), mac(10)]
    camp._persist()
    assert KnownHosts(path).candidates(NET, mac(1))["10.0.0.10"]["mac"] == mac(10)


def test_the_previous_mac_is_kept_and_both_are_probed(tmp_path):
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev("10.0.0.10", mac(10))])
    k.save()
    camp, res = scan(lab(**{"10.0.0.10": {"mac": mac(77)}}), path)      # rewritten by a repeater
    assert res.hosts["10.0.0.10"].mac == mac(77)
    camp.close()
    rec = KnownHosts(path).candidates(NET, mac(1))["10.0.0.10"]
    assert (rec["mac"], rec["prev_mac"]) == (mac(77), mac(10))
    # next time the device answers with its own MAC, to a direct probe only
    lan = lab(**{"10.0.0.10": {"mac": mac(10), "broadcast": False}})
    camp, res = scan(lan, path)
    assert res.hosts["10.0.0.10"].methods == [ARP_UNICAST]
    assert [dict(c).get("10.0.0.10") for c in lan.probe_calls] == [mac(77), mac(10)]
    camp.close()
    rec = KnownHosts(path).candidates(NET, mac(1))["10.0.0.10"]
    assert (rec["mac"], rec["prev_mac"]) == (mac(10), mac(77))


def test_what_a_scan_learned_never_lands_on_the_next_owner_of_the_address(tmp_path, clock):
    """A scan takes hours. Meanwhile the dashboard notes that .20 is another device now."""
    path = tmp_path / "k.json"
    slow, _ = scan(lab(**{"10.0.0.20": {"mac": mac(20)}, "10.0.0.30": {"mac": mac(30)}}), path)
    slow.remember_ports({"10.0.0.20": [21]})
    clock[0] += timedelta(hours=2)
    visit(lab(**{"10.0.0.20": {"mac": mac(120)}}), path)
    clock[0] += timedelta(hours=2)
    slow.remember_ports({"10.0.0.20": [22], "10.0.0.30": [80]})
    slow.remember_ports({"10.0.0.20": [22, 50022]})     # its own cache holds the new device by now
    slow.remember_full_sweep(["10.0.0.20", "10.0.0.30"])
    slow.close()
    recs = KnownHosts(path).candidates(NET, mac(1))
    assert (recs["10.0.0.20"]["mac"], recs["10.0.0.20"]["prev_mac"]) == (mac(120), mac(20))
    assert not {"tcp", "full_tcp"} & set(recs["10.0.0.20"])
    assert recs["10.0.0.30"]["tcp"] == [80] and "full_tcp" in recs["10.0.0.30"]


def test_facts_can_be_tied_to_the_mac_they_were_seen_on(tmp_path):
    k = KnownHosts(tmp_path / "k.json")
    k.record(NET, mac(1), [ev("10.0.0.20", mac(120)), ev("10.0.0.30", mac(30))])
    scanned = {"10.0.0.20": mac(20), "10.0.0.30": mac(30).upper()}
    assert k.remember_ports(NET, mac(1), {ip: [22] for ip in scanned}, macs=scanned) == 1
    assert k.remember_full_sweep(NET, mac(1), scanned, macs=scanned) == 1
    assert k.remember_ports(NET, mac(1), {"10.0.0.20": [22]}, macs={}) == 0
    recs = k.candidates(NET, mac(1))
    assert "tcp" in recs["10.0.0.30"] and not {"tcp", "full_tcp"} & set(recs["10.0.0.20"])


def test_a_clock_that_was_set_back_does_not_freeze_a_record(tmp_path, clock):
    # no battery-backed clock: the appliance can boot days ahead or behind
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev("10.0.0.20", mac(20))])
    k.save()
    clock[0] -= timedelta(days=3)
    visit(lab(**{"10.0.0.20": {"mac": mac(120)}}), path, swept=True)
    rec = KnownHosts(path).candidates(NET, mac(1))["10.0.0.20"]
    assert (rec["mac"], rec["prev_mac"], rec["tcp"]) == (mac(120), mac(20), [40020])


def test_record_skips_evidence_that_was_only_overheard(tmp_path):
    k = KnownHosts(tmp_path / "k.json")
    heard = HostEvidence("10.0.0.5", mac=mac(5), methods=[PASSIVE])
    assert k.record(NET, mac(1), [heard]) == 0 and k.candidates(NET, mac(1)) == {}
    heard.confirmed = True
    assert k.record(NET, mac(1), [heard]) == 1


# --------------------------------------------------------------------------- #
# the cache file (SAFE-7)
# --------------------------------------------------------------------------- #
def test_two_processes_saving_do_not_lose_each_others_hosts(tmp_path):
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    k.save()
    a, b = KnownHosts(path), KnownHosts(path)
    b.record(NET, mac(1), [ev("10.0.0.6", mac(6))])
    b.remember_ports(NET, mac(1), {"10.0.0.5": [80], "10.0.0.6": [25]})
    b.record("172.16.0.0/24", mac(9), [ev("172.16.0.9", mac(90))])
    assert b.save() is True
    a.remember_ports(NET, mac(1), {"10.0.0.5": [22]})
    a.record(NET, mac(1), [ev("10.0.0.7", mac(7))])
    assert a.save() is True
    for known in (KnownHosts(path), a):                            # on disk, and in the saver
        got = known.candidates(NET, mac(1))
        assert {ip: h.get("tcp") for ip, h in got.items()} == {
            "10.0.0.5": [22, 80], "10.0.0.6": [25], "10.0.0.7": None}
        assert list(known.candidates("172.16.0.0/24", mac(9))) == ["172.16.0.9"]


def test_the_fresher_record_wins_a_merge(tmp_path):
    path = tmp_path / "k.json"
    now = hd._utcnow()

    def seen(hours):
        return {"10.0.0.5": now - timedelta(hours=hours)}

    slow = KnownHosts(path)                                         # a scan that takes hours
    quick = KnownHosts(path)
    quick.record(NET, mac(1), [ev("10.0.0.5", mac(55))], seen=seen(1))
    quick.save()
    slow.record(NET, mac(1), [ev("10.0.0.5", mac(5))], seen=seen(6))
    slow.remember_ports(NET, mac(1), {"10.0.0.5": [22]})
    slow.save()
    rec = KnownHosts(path).candidates(NET, mac(1))["10.0.0.5"]
    assert rec["mac"] == mac(55) and rec["prev_mac"] == mac(5) and "tcp" not in rec


def test_a_vendor_stays_with_its_device(tmp_path):
    k = KnownHosts(tmp_path / "k.json")
    k.record(NET, mac(1), [HostEvidence("10.0.0.5", mac=mac(5), vendor="Acme")])
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])                 # an ARP reply names no vendor
    assert k.candidates(NET, mac(1))["10.0.0.5"]["vendor"] == "Acme"
    k.record(NET, mac(1), [ev("10.0.0.5", mac(55))])
    assert k.candidates(NET, mac(1))["10.0.0.5"]["vendor"] == ""


def test_a_table_over_its_limit_loses_the_hosts_seen_longest_ago(tmp_path, caplog):
    path, now = tmp_path / "k.json", hd._utcnow()
    k = KnownHosts(path, max_per_lan=10)
    hosts = [ev(f"10.0.0.{n}", mac(n)) for n in range(20, 35)]
    random.Random(4).shuffle(hosts)
    k.record(NET, mac(1), hosts, seen={h.ip: now - timedelta(hours=int(h.ip[-2:])) for h in hosts})
    with caplog.at_level(logging.INFO, logger="sentinel.hostdisc"):
        assert k.save() is True
    assert sorted(on_file(path)[f"{NET}|{mac(1)}"]) == [f"10.0.0.{n}" for n in range(20, 30)]
    assert "the 5 seen longest ago were dropped" in caplog.text


def test_concurrent_saves_from_many_threads_keep_everything(tmp_path):
    path = tmp_path / "k.json"
    ok = []

    def work(n):
        k = KnownHosts(path)
        k.record(NET, mac(1), [ev(f"10.0.0.{n}", mac(n))])
        ok.append(k.save())

    threads = [threading.Thread(target=work, args=(n,)) for n in range(10, 22)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert ok == [True] * 12
    assert len(KnownHosts(path).candidates(NET, mac(1))) == 12


def test_a_malformed_record_costs_only_itself(tmp_path, caplog):
    now = hd._iso(hd._utcnow())
    good = {"mac": mac(9), "last_seen": now, "count": 3}
    hosts = {f"10.0.0.{n}": dict(good, mac=mac(n)) for n in range(10, 40)}
    hosts["10.0.0.10"]["count"] = "x"                               # repaired
    hosts["10.0.0.11"].update(vendor={"a": 1}, first_seen=7, full_tcp="never", prev_mac="zz")
    hosts["10.0.0.12"] = ["not", "a", "record"]
    hosts["10.0.0.13"] = {"mac": 5}
    hosts["10.9.9.9"] = good                                        # not in this network
    path = tmp_path / "k.json"
    path.write_text(json.dumps({"version": 1, "lans": {
        f"{NET}|{mac(1)}": {"hosts": hosts}, "nonsense": {"hosts": hosts}, f"{NET}|": 5}}))
    with caplog.at_level(logging.WARNING, logger="sentinel.hostdisc"):
        k = KnownHosts(path)
    assert "ignored 5 malformed" in caplog.text
    got = k.candidates(NET, mac(1))
    assert len(got) == 28 and got["10.0.0.10"]["count"] == 0
    assert set(got["10.0.0.11"]) == {"mac", "vendor", "first_seen", "last_seen", "count"}
    assert k.save() is True and not list(tmp_path.glob("*.bad*"))
    assert len(KnownHosts(path).candidates(NET, mac(1))) == 28


@pytest.mark.parametrize("content", [
    b"{ this is not json", b"", b"[1, 2]", b"\xff\xfe\x00",
    b'{"version": 1, "lans": [1]}', b"[" * 100000,
    b'{"version": 2, "lans": {}}',                                  # written by a later release
    b'{"version": 1, "networks": {"10.0.0.0/24|": {"hosts": {}}}}',        # layouts of others
    b'{"version": 1, "lans": {"10.0.0.0/24|": {"hosts": {"10.0.0.5": "02:00:00:00:00:05"}}}}'])
def test_a_file_that_cannot_be_used_is_set_aside_not_overwritten(tmp_path, caplog, content):
    path = tmp_path / "k.json"
    path.write_bytes(content)
    with caplog.at_level(logging.WARNING, logger="sentinel.hostdisc"):
        k = KnownHosts(path)
    assert "could not be used" in caplog.text
    assert path.read_bytes() == content                             # loading changes nothing
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    assert k.save() is True
    assert (tmp_path / "k.json.bad").read_bytes() == content
    assert list(KnownHosts(path).candidates(NET, mac(1))) == ["10.0.0.5"]
    # a second one does not displace the first
    path.write_bytes(b"again")
    KnownHosts(path).save()
    assert (tmp_path / "k.json.bad").read_bytes() == content
    assert (tmp_path / "k.json.bad.1").read_bytes() == b"again"


def test_a_cache_without_hosts_is_not_a_broken_one(tmp_path, caplog):
    path = tmp_path / "k.json"
    KnownHosts(path).save()
    with caplog.at_level(logging.WARNING, logger="sentinel.hostdisc"):
        assert KnownHosts(path).save() is True
    assert caplog.text == "" and not list(tmp_path.glob("*.bad*"))


def _read_fails(monkeypatch, path, err):
    real = type(path).read_bytes

    def read_bytes(self):
        if self == path:
            raise err
        return real(self)

    monkeypatch.setattr(type(path), "read_bytes", read_bytes)


def test_a_file_of_another_user_is_kept_as_bad(tmp_path, monkeypatch, caplog):
    path = tmp_path / "k.json"
    known_before = known_with(tmp_path, {"10.0.0.9": mac(9)})
    os.replace(known_before.path, path)
    original = path.read_bytes()
    with monkeypatch.context() as m:
        _read_fails(m, path, PermissionError(errno.EACCES, "Permission denied"))
        k = KnownHosts(path)
        k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
        with caplog.at_level(logging.WARNING, logger="sentinel.hostdisc"):
            assert k.save() is True
    assert "k.json.bad" in caplog.text
    assert (tmp_path / "k.json.bad").read_bytes() == original


def test_a_passing_read_error_never_costs_the_file(tmp_path, monkeypatch):
    path = known_with(tmp_path, {"10.0.0.9": mac(9)}).path
    original = path.read_bytes()
    with monkeypatch.context() as m:
        _read_fails(m, path, OSError(errno.EMFILE, "Too many open files"))
        k = KnownHosts(path)
        k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
        assert k.save() is False
    assert path.read_bytes() == original and not list(tmp_path.glob("*.bad*"))
    assert k.save() is True                                         # the next one catches up
    assert sorted(KnownHosts(path).candidates(NET, mac(1))) == ["10.0.0.5", "10.0.0.9"]


def test_save_waits_for_the_lock_and_gives_up_cleanly(tmp_path, monkeypatch):
    path = known_with(tmp_path, {"10.0.0.9": mac(9)}).path
    original = path.read_bytes()
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    monkeypatch.setattr(KnownHosts, "LOCK_WAIT_S", 0.2)
    with open(tmp_path / ".known.json.lock", "rb") as other:
        fcntl.flock(other, fcntl.LOCK_EX)
        assert k.save() is False and path.read_bytes() == original
    assert k.save() is True


def test_a_root_run_leaves_files_to_the_owner_of_the_folder(tmp_path, monkeypatch):
    given, folders = [], []
    monkeypatch.setattr(hd.os, "geteuid", lambda: 0)
    monkeypatch.setattr(hd.os, "fchown", lambda fd, uid, gid: given.append(
        (os.path.basename(os.readlink(f"/proc/self/fd/{fd}")), uid, gid)))
    monkeypatch.setattr(hd.os, "chown", lambda p, uid, gid, **kw: folders.append((p, uid, gid)))
    path = tmp_path / "data" / "state" / "k.json"
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    assert k.save() is True
    st = tmp_path.stat()
    assert {(u, g) for _n, u, g in given} == {(st.st_uid, st.st_gid)}
    assert given[0][0] == ".k.json.lock" and given[1][0].startswith(".tmp-known-")
    assert {p for p, _u, _g in folders} == {path.parent, path.parent.parent}
    # an ordinary user changes no owners
    given.clear()
    monkeypatch.setattr(hd.os, "geteuid", lambda: 1000)
    assert k.save() is True and given == []


def test_the_lock_never_follows_a_link(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("precious")
    folder = tmp_path / "state"
    folder.mkdir()
    (folder / ".k.json.lock").symlink_to(victim)
    k = KnownHosts(folder / "k.json")
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    assert k.save() is False and victim.read_text() == "precious"


def test_a_host_without_a_usable_date_is_tried_but_not_kept_for_ever(tmp_path):
    path = tmp_path / "k.json"
    path.write_text(json.dumps({"lans": {f"{NET}|{mac(1)}": {"hosts": {
        "10.0.0.5": {"mac": mac(5), "last_seen": "yesterday"},
        "10.0.0.6": {"mac": mac(6), "last_seen": hd._iso(hd._utcnow())}}}}}))
    k = KnownHosts(path)
    assert sorted(k.candidates(NET, mac(1))) == ["10.0.0.5", "10.0.0.6"]
    k.save()
    assert list(KnownHosts(path).candidates(NET, mac(1))) == ["10.0.0.6"]


# --------------------------------------------------------------------------- #
# full-sweep memory (KnownHosts.remember_full_sweep, Campaign.full_sweeps)
# --------------------------------------------------------------------------- #
def test_a_full_sweep_is_remembered_per_device(tmp_path):
    path = tmp_path / "k.json"
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5)), ev("10.0.0.6", mac(6))])
    assert k.remember_full_sweep(NET, mac(1), ["10.0.0.5", "10.0.0.77"]) == 1    # .77: unknown
    assert k.remember_full_sweep(NET, mac(9), ["10.0.0.5"]) == 0                 # another LAN
    assert k.remember_full_sweep(NET, mac(1), None) == 0
    k.save()
    got = KnownHosts(path).candidates(NET, mac(1))
    assert hd._parse_iso(got["10.0.0.5"]["full_tcp"]) and "full_tcp" not in got["10.0.0.6"]
    k.record(NET, mac(1), [ev("10.0.0.5", mac(5))])
    assert "full_tcp" in k.candidates(NET, mac(1))["10.0.0.5"]                   # seen again
    k.record(NET, mac(1), [ev("10.0.0.5", mac(55))])                             # changed hands
    assert "full_tcp" not in k.candidates(NET, mac(1))["10.0.0.5"]


def test_campaign_offers_only_recent_full_sweeps_of_unchanged_live_hosts(tmp_path):
    path = tmp_path / "k.json"
    hosts = {f"10.0.0.{n}": {"mac": mac(n)} for n in (20, 21, 22, 23)}
    camp, _ = scan(lab(**hosts), path)
    assert camp.full_sweeps(7) == {}                                # a cold start
    camp.remember_full_sweep({"10.0.0.20", "10.0.0.21", "10.0.0.22", "10.0.0.23",
                              "10.0.0.250", "172.16.0.9"})
    camp.remember_full_sweep([])
    assert "full_tcp" in KnownHosts(path).candidates(NET, mac(1))["10.0.0.20"]   # at once
    camp.close()
    data = json.loads(path.read_text())
    recs = data["lans"][f"{NET}|{mac(1)}"]["hosts"]
    assert "10.0.0.250" not in recs
    recs["10.0.0.21"]["full_tcp"] = hd._iso(hd._utcnow() - timedelta(days=9))
    path.write_text(json.dumps(data))
    hosts["10.0.0.22"] = {"mac": mac(122)}                          # another device
    del hosts["10.0.0.23"]                                          # gone
    camp, _ = scan(lab(**hosts), path)
    assert list(camp.full_sweeps(7)) == ["10.0.0.20"]
    assert sorted(camp.full_sweeps(30)) == ["10.0.0.20", "10.0.0.21"]
    assert camp.full_sweeps(0) == {} and camp.full_sweeps(-1) == {} and camp.full_sweeps(None) == {}


def test_an_overheard_device_gets_only_what_was_learned_about_itself(tmp_path):
    k = known_with(tmp_path, {"10.0.0.61": mac(61), "10.0.0.62": mac(62)})
    k.remember_ports(NET, mac(1), {"10.0.0.61": [8061], "10.0.0.62": [8062]})
    k.remember_full_sweep(NET, mac(1), ["10.0.0.61", "10.0.0.62"])
    lan = lab()                                       # neither of them answers a probe
    lan.passive.queue = [{"10.0.0.61": mac(99), "10.0.0.62": mac(62)}]
    camp = Campaign([NET], plan=plan(), backend=lan, known=k)
    assert camp.run().as_dict()["unconfirmed"] == ["10.0.0.61", "10.0.0.62"]
    assert camp.remembered_ports() == {"10.0.0.62": [8062]}      # .61 is another device now
    assert list(camp.full_sweeps(7)) == ["10.0.0.62"]
    camp.close()


# --------------------------------------------------------------------------- #
# a known device that moved to another address
# --------------------------------------------------------------------------- #
def test_a_silent_host_found_at_another_address_says_where(tmp_path):
    k = known_with(tmp_path, {"10.0.0.20": mac(20), "10.0.0.30": mac(30)})
    lan = lab(**{"10.0.0.44": {"mac": mac(20)}})                    # DHCP moved .20 to .44
    camp = Campaign([NET], plan=plan(), backend=lan, known=k)
    silent = {r["ip"]: r for r in camp.run().known_unresponsive}
    assert silent["10.0.0.20"]["now_at"] == "10.0.0.44" and "now_at" not in silent["10.0.0.30"]
    camp.close()
    recs = KnownHosts(tmp_path / "known.json").candidates(NET, mac(1))
    assert recs["10.0.0.20"]["mac"] == recs["10.0.0.44"]["mac"] == mac(20)       # both are kept


def test_a_device_going_back_and_forth_between_two_addresses_is_never_just_missing(tmp_path, clock):
    path = tmp_path / "k.json"
    for day, n in enumerate((20, 44, 20, 44, 20)):
        _camp, res = visit(lab(**{f"10.0.0.{n}": {"mac": mac(20)}}), path)
        assert [(r["ip"], r.get("now_at")) for r in res.known_unresponsive] == (
            [(f"10.0.0.{64 - n}", f"10.0.0.{n}")] if day else []), day
        clock[0] += timedelta(days=1)


def test_a_repeater_answering_for_several_hosts_keeps_all_of_them(tmp_path, clock):
    path = tmp_path / "k.json"
    ips = ["10.0.0.20", "10.0.0.21", "10.0.0.22"]
    k = KnownHosts(path)
    k.record(NET, mac(1), [ev(ip, mac(90)) for ip in ips])
    k.save()
    clock[0] += timedelta(days=1)
    lan = lab(**{"10.0.0.20": {"mac": mac(90)}, "10.0.0.21": {"mac": mac(90)}})
    _camp, res = visit(lan, path)
    row, = res.known_unresponsive                                   # its MAC is alive, so say so
    assert (row["ip"], row["now_at"]) == ("10.0.0.22", "10.0.0.20")
    assert [on_file(path)[f"{NET}|{mac(1)}"][ip]["mac"] for ip in ips] == [mac(90)] * 3
    # an address that is new to the MAC tells more than one it always had
    lan.hosts["10.0.0.60"] = {"mac": mac(90)}
    _camp, res = visit(lan, path)
    assert [r["now_at"] for r in res.known_unresponsive] == ["10.0.0.60"]


# --------------------------------------------------------------------------- #
# static neighbour entries (SAFE-10)
# --------------------------------------------------------------------------- #
class RealTable(FakeLAN):
    """The simulated LAN with its table read through the real command line, answered the
    way `ip` does: entries without ARP are left out unless a state is asked for."""

    def neigh_show(self, iface):
        return hd.SystemBackend.neigh_show(self, iface)

    def _run(self, argv, timeout=6.0, stdin=None):
        assert argv[:6] == ["ip", "-4", "neigh", "show", "dev", "eth0"]
        every = argv[6:] == ["nud", "all"]
        assert every or not argv[6:]
        return 0, "".join(f"{ip} {'lladdr ' + m if m else ''} {state} \n"
                          for ip, (m, state) in self.table.items()
                          if every or state != "NOARP"), ""


@pytest.mark.parametrize("state", ["PERMANENT", "NOARP"])
def test_static_neighbour_entries_are_never_replaced(tmp_path, state):
    k = known_with(tmp_path, {"10.0.0.10": mac(66), GW: mac(1), "10.0.0.11": mac(11)})
    lan = RealTable({"10.0.0.11": {"mac": mac(11)}})
    lan.table.update({"10.0.0.10": (mac(10), state), GW: (mac(1), state)})
    lan.passive.queue = [{"10.0.0.10": mac(66)}]
    pinged = []

    def ping(specs, hints):
        pinged.append((list(specs), hints["onlink"]))
        return {"10.0.0.10": {}} if "10.0.0.10" in specs else {}

    camp = Campaign([NET], plan=plan(min_rounds=2), backend=lan, known=k, nmap_ping=ping)
    res = camp.run()
    camp.checkpoint(sweep=True)
    probed = {ip for call in lan.probe_calls for ip, _m in call}
    assert probed == {"10.0.0.11"}
    assert not {"10.0.0.10", GW} & set(lan.poked)                   # a datagram proves nothing
    assert lan.table["10.0.0.10"] == (mac(10), state) and lan.table[GW] == (mac(1), state)
    # they are checked by nmap instead, first thing
    assert pinged[0] == ([GW, "10.0.0.10"], True)
    assert res.hosts["10.0.0.10"].methods[0] == NMAP_PING and res.hosts["10.0.0.10"].confirmed
    assert [r["ip"] for r in res.known_unresponsive] == [GW]


def no_nmap(specs, hints):
    raise RuntimeError("nmap is not installed")


@pytest.mark.parametrize("ping, note", [(None, "static neighbour entry"),
                                        (no_nmap, "nmap is not installed")])
def test_a_static_entry_that_could_not_be_checked_is_not_called_silent(tmp_path, ping, note):
    k = known_with(tmp_path, {"10.0.0.10": mac(10), "10.0.0.11": mac(11)})
    lan = lab()
    lan.table["10.0.0.10"] = (mac(10), "PERMANENT")
    res = Campaign([NET], plan=plan(), backend=lan, known=k, nmap_ping=ping).run()
    assert [r["ip"] for r in res.known_unresponsive] == ["10.0.0.11"]
    assert any(note in n for n in res.notes)


def test_a_static_entry_does_not_keep_the_rounds_going():
    lan = lab()
    lan.table["10.0.0.10"] = (mac(10), "PERMANENT")
    res = Campaign(["10.0.0.10"], plan=plan(max_rounds=9), backend=lan).run()
    assert [r["probed"] for r in res.rounds] == [0] and lan.poked == []


# --------------------------------------------------------------------------- #
# what hold() must never do to the kernel's table (see also test_hostdisc_hold.py)
# --------------------------------------------------------------------------- #
class HeldLAN(RealTable):
    held = None                                  # what the last neigh_hold call declared

    def neigh_hold(self, iface, pairs, hold=True):
        self.held = dict(pairs)
        self.table.update({ip: (m, "REACHABLE" if hold else "STALE") for ip, m in pairs})
        return (True, "")


def holding(hosts, **kw):
    lan = HeldLAN({GW: {"mac": mac(1)}, **{f"10.0.0.{n}": {"mac": mac(n)} for n in hosts}})
    lan.table[GW] = (mac(1), "REACHABLE")
    camp = Campaign([NET], plan=plan(), backend=lan, **kw)
    camp.run()
    assert camp.hold() is True
    return lan, camp


def test_an_entry_we_keep_valid_ourselves_is_no_sign_of_life(tmp_path, clock):
    lan, camp = holding([10, 11, 12], known=KnownHosts(tmp_path / "k.json"))
    seen = hd._iso(clock[0])
    del lan.hosts["10.0.0.10"]                                      # switched off
    lan.hosts["10.0.0.12"]["mac"] = mac(112)                        # somebody else's by now
    clock[0] += timedelta(hours=5)
    camp.hold()
    assert lan.table["10.0.0.10"] == (mac(10), "REACHABLE")
    camp.checkpoint()
    assert camp.verify(["10.0.0.10", "10.0.0.11", "10.0.0.12"]) == ["10.0.0.11", "10.0.0.12"]
    camp.close()
    recs = KnownHosts(tmp_path / "k.json").candidates(NET, mac(1))
    assert recs["10.0.0.10"]["last_seen"] == seen and recs["10.0.0.12"]["last_seen"] == seen
    assert recs["10.0.0.11"]["last_seen"] == hd._iso(clock[0])      # that one answered again


def test_the_uplink_gateway_is_not_held():
    """The appliance is reached through it. Its MAC changes when the appliance roams to a
    repeater, and an entry kept valid stops the kernel from noticing."""
    lan, camp = holding([10])
    assert GW in camp.hosts and lan.held == {"10.0.0.10": mac(10)}
    lan.table[GW] = (mac(201), "REACHABLE")
    camp.hold()
    camp.close()
    assert lan.table[GW] == (mac(201), "REACHABLE")


def test_a_mac_that_was_only_overheard_is_not_held():
    lan = HeldLAN({"10.0.0.11": {"mac": mac(11)}})
    lan.passive.queue = [{"10.0.0.10": mac(66)}]                    # a forged frame
    camp = Campaign([NET], plan=plan(min_rounds=2), backend=lan,
                    nmap_ping=lambda specs, hints: {"10.0.0.10": {}})
    h = camp.run().hosts["10.0.0.10"]
    assert h.confirmed and h.mac == mac(66)
    assert camp.hold() is True and lan.held == {"10.0.0.11": mac(11)}
    camp.close()


def test_a_held_host_that_changes_its_mac_is_left_to_the_kernel():
    """A laptop roams to the repeater and says so in an ARP request. Putting the old MAC back
    every ten seconds would cut it off until the scan ends."""
    lan, camp = holding([10, 11])
    lan.hosts["10.0.0.10"]["mac"] = mac(110)
    lan.table["10.0.0.10"] = (mac(110), "STALE")
    camp.hold()
    assert lan.table["10.0.0.10"] == (mac(110), "STALE") and lan.held == {"10.0.0.11": mac(11)}
    lan.table["10.0.0.10"] = ("", "FAILED")
    camp.hold()                                            # for good: ours is outdated
    assert lan.table["10.0.0.10"] == ("", "FAILED")
    # once it has answered at the new MAC, that one is held
    lan.table["10.0.0.10"] = (mac(110), "STALE")
    sent = len(lan.poked)
    assert camp.verify(["10.0.0.10"]) == ["10.0.0.10"] and len(lan.poked) == sent
    camp.hold()
    assert lan.held == {"10.0.0.10": mac(110), "10.0.0.11": mac(11)}
    # a change nobody confirms is not held, and closing does not undo what the kernel learned
    del lan.hosts["10.0.0.11"]
    lan.table["10.0.0.11"] = (mac(111), "STALE")
    assert camp.verify(["10.0.0.11"]) == []
    lan.table["10.0.0.10"] = (mac(112), "REACHABLE")
    camp.close()
    assert lan.table["10.0.0.10"] == (mac(112), "REACHABLE")
    assert lan.table["10.0.0.11"] == ("", "FAILED")


@pytest.mark.parametrize("state", ["PERMANENT", "NOARP"])
def test_an_entry_pinned_while_it_is_held_stays_as_it_is(state):
    lan, camp = holding([10, 11])
    lan.table["10.0.0.10"] = (mac(10), state)
    camp.hold()
    assert lan.held == {"10.0.0.11": mac(11)}
    n = len(lan.probe_calls)
    camp.verify(["10.0.0.10", "10.0.0.11"])
    assert {ip for call in lan.probe_calls[n:] for ip, _m in call} == {"10.0.0.11"}
    camp.close()
    assert lan.table["10.0.0.10"] == (mac(10), state)


# --------------------------------------------------------------------------- #
# target specs (SAFE-11)
# --------------------------------------------------------------------------- #
def test_valid_target_spec():
    for good in ("10.0.0.5", "10.0.0.0/24", "10.0.0.7/24", "10.0.0.0/255.255.255.0", "fe80::1",
                 "fd00::/64", "nas.lab.example", "nas", "cafe", "my_host-2.lan.", "10.9.9.1-20"):
        assert hd.valid_target_spec(good), good
    for bad in ("-iL", "--script=/tmp/x.nse", "-", "--", "", None, "10.0.0.0/99", "10.0.0.300",
                "10.0.5", "2130706433", "nas;id", "nas|id", "$(id)", "a b", "nas\n", "/etc/passwd",
                "..", ".lan", "nas/24", "nas=1", "-nas.lan", "nas-", "fe80::1%-x", "a" * 64,
                "a." * 130, "\u0661\u0660.0.0.1", "@list"):
        assert not hd.valid_target_spec(bad), bad


def test_option_like_targets_never_reach_nmap(monkeypatch):
    ran = []
    monkeypatch.setattr(hd.shutil, "which", lambda _n: "/usr/bin/nmap")
    monkeypatch.setattr(hd.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(hd.subprocess, "run", lambda argv, **kw: (
        ran.append(argv), subprocess.CompletedProcess(argv, 0, "<nmaprun/>", ""))[1])
    ping = hd.nmap_ping_cli(privileged=True)
    camp = Campaign(["--script=/tmp/x.nse, 10.9.9.9 -iL", "/etc/passwd"], plan=plan(),
                    backend=hd.NullBackend(), nmap_ping=ping)
    res = camp.run()
    assert len(ran) == 1 and ran[0][-1] == "10.9.9.9"
    assert not [a for a in ran[0] if a.startswith(("--script", "-iL", "/etc"))]
    note, = res.notes
    assert "--script=/tmp/x.nse" in note and "-iL" in note and "/etc/passwd" in note
    # the command builder holds the line for any other caller too
    assert ping(["--script=/tmp/x.nse"], {"onlink": False}) == {} and len(ran) == 1
    # nothing usable at all: nothing runs, and the reason is on record
    res = Campaign(["-sV"], plan=plan(), backend=hd.NullBackend(), nmap_ping=ping).run()
    assert len(ran) == 1 and res.hosts == {} and "-sV" in res.notes[0]


def test_nmap_ping_cli_paces_a_large_local_network(monkeypatch):
    ran = []
    monkeypatch.setattr(hd.shutil, "which", lambda _n: "/usr/bin/nmap")
    monkeypatch.setattr(hd.subprocess, "run", lambda argv, **kw: (
        ran.append(argv), subprocess.CompletedProcess(argv, 0, "<nmaprun/>", ""))[1])
    hints = {"onlink": False, "local": True, "rate": 35}
    hd.nmap_ping_cli(privileged=True, exclude=[OWN])([BIG], hints)
    hd.nmap_ping_cli(privileged=True)([BIG], {"onlink": False, "rate": 35})      # routed
    assert ran[0][ran[0].index("--max-rate") + 1] == "35" and ran[0][-1] == BIG
    assert ran[0][ran[0].index("--exclude") + 1] == OWN
    assert "--max-rate" not in ran[1] and "-PE" in ran[1]


# --------------------------------------------------------------------------- #
# the passive listener (SAFE-8), with stand-in child processes instead of tshark
# --------------------------------------------------------------------------- #
def listener(monkeypatch, *scripts, **kw):
    """A PassiveCapture whose n-th child runs scripts[n] (the last one repeats)."""
    monkeypatch.setattr(hd.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(hd, "_PASSIVE_MIN_CYCLE_S", 0.0)
    children, argvs = [], []

    def popen(argv, **pk):
        argvs.append(argv)
        script = scripts[min(len(children), len(scripts) - 1)]
        children.append(subprocess.Popen([sys.executable, "-S", "-c", script], **pk))
        return children[-1]

    cap = hd.PassiveCapture("eth0", popen=popen, **kw)
    return cap, children, argvs


def until(check, seconds=8.0):
    end = time.monotonic() + seconds
    while not check() and time.monotonic() < end:
        time.sleep(0.02)
    return check()


def frame(ip, m, target=""):
    return f"{m}\\t{ip}\\t\\t{target}\\n"


IDLE = "import time; time.sleep(60)"


def test_listener_command_bounds_what_tshark_stores():
    argv = hd.PassiveCapture("eth0")._argv()
    snap, count = int(argv[argv.index("-s") + 1]), int(argv[argv.index("-c") + 1])
    assert 42 <= snap <= 128                       # an ARP frame / IP header, no payload
    assert count * (snap + 40) < 16 * 2 ** 20      # the whole temporary file


def test_listener_keeps_only_in_scope_sources_and_a_bounded_number(monkeypatch):
    cap = hd.PassiveCapture("eth0", own_macs=[mac(2)], own_ips=[OWN], networks=[NET])
    cap._take(f"{mac(5)}\t10.0.0.5\t\t10.0.0.9\n")
    cap._take(f"{mac(6)}\t\t10.0.0.6\t\n")
    cap._take(f"{mac(7)}\t8.8.8.8\t\t\n")
    cap._take(f"{mac(7)}\tnonsense\t\t\n")
    cap._take(f"{mac(2)}\t10.0.0.8\t\t\n")                          # our own frame
    cap._take(f"{mac(9)}\t10.0.0.9\t\t{OWN}\n")                     # answers our probe
    cap._take("garbage\n")
    assert cap.frames == 7
    assert cap.drain() == {"10.0.0.5": mac(5), "10.0.0.6": mac(6)} and cap.drain() == {}
    # a station claiming a new address in every frame
    monkeypatch.setattr(hd, "_PASSIVE_MAX_HOSTS", 100)
    cap.restrict(["10.0.0.0/8"])
    for i in range(1000):
        cap._take(f"{mac(66)}\t10.1.{i // 250}.{i % 250 + 1}\t\t\n")
    cap._take(f"{mac(67)}\t10.1.0.1\t\t\n")                         # still updated when full
    got = cap.drain()
    assert len(got) == 100 and got["10.1.0.1"] == mac(67)
    # narrowing the scope later forgets what falls outside it
    cap._take(f"{mac(5)}\t10.5.0.5\t\t\n")
    cap._take(f"{mac(5)}\t10.0.0.5\t\t\n")
    cap.restrict([NET, "10.0.0.128/25"])
    assert cap.drain() == {"10.0.0.5": mac(5)}


def test_listener_replaces_tshark_when_its_frame_limit_is_reached(monkeypatch):
    one = f"import time; time.sleep(0.6); print('{frame('10.0.0.5', mac(5))}', end='')"
    two = f"print('{frame('10.0.0.6', mac(6))}', end='', flush=True); {IDLE}"
    cap, children, argvs = listener(monkeypatch, one, two)
    assert cap.start() == (True, "")
    assert until(lambda: cap.frames == 2)
    assert cap.drain() == {"10.0.0.5": mac(5), "10.0.0.6": mac(6)}
    assert len(children) == 2 and argvs[0] == argvs[1] and cap.ended == ""
    assert children[0].returncode == 0                              # collected
    cap.stop()
    assert children[1].returncode is not None and len(children) == 2
    assert not cap._thread.is_alive()
    cap.stop()                                                      # idempotent


def test_listener_rests_when_a_flood_fills_its_quota_at_once(monkeypatch):
    burst = f"import time; time.sleep(0.6); print('{frame('10.0.0.5', mac(5))}', end='')"
    cap, children, _ = listener(monkeypatch, burst, burst, IDLE)
    monkeypatch.setattr(hd, "_PASSIVE_MIN_CYCLE_S", 30.0)
    rests = []

    class Stop(threading.Event):
        def wait(self, timeout=None):                               # noted, not sat out
            rests.append(timeout)
            return self.is_set()

    cap._stop = Stop()
    assert cap.start()[0] is True
    assert until(lambda: len(children) == 3)
    cap.stop()
    assert len(rests) == 2 and all(15 < r < 30 for r in rests)


def test_listener_that_dies_is_collected_and_says_why(monkeypatch):
    dies = ("import sys, time; time.sleep(0.6); sys.stderr.write('The adapter is gone\\n'); "
            "sys.exit(2)")
    cap, children, _ = listener(monkeypatch, dies)
    assert cap.start()[0] is True
    assert until(lambda: cap.ended != "")
    assert cap.ended == "The adapter is gone" and len(children) == 1
    assert children[0].returncode == 2                              # no zombie, no restart loop
    cap.stop()


def test_listener_that_fails_at_once_reports_it_and_leaves_nothing_behind(monkeypatch):
    cap, children, _ = listener(monkeypatch, "import sys; sys.stderr.write('no permission'); "
                                             "sys.exit(1)")
    spawn = cap._popen

    def popen(argv, **pk):
        child = spawn(argv, **pk)
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)     # over, not yet collected
        return child

    cap._popen = popen
    ok, why = cap.start()
    assert ok is False and "no permission" in why
    assert children[0].returncode == 1 and children[0].stdout.closed and cap._errfile is None


def test_a_child_that_ignores_sigterm_is_killed_and_collected(monkeypatch):
    stubborn = ("import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"print('{frame('10.0.0.5', mac(5))}', end='', flush=True); time.sleep(60)")
    cap, children, _ = listener(monkeypatch, stubborn)
    monkeypatch.setattr(hd.PassiveCapture, "TERM_WAIT_S", 0.3)
    assert cap.start()[0] is True and until(lambda: cap.frames == 1)
    cap.stop()
    assert children[0].returncode == -9                             # waited for, not a zombie
    assert not os.path.exists(f"/proc/{children[0].pid}")


def test_campaign_scopes_the_listener_and_reports_its_early_end():
    class Ear(FakePassive):
        ended = "The adapter is gone"

        def restrict(self, networks):
            self.scope = [str(n) for n in networks]

    lan = FakeLAN({"10.0.0.70": {"mac": mac(70)}})
    lan.passive = Ear()
    res = Campaign(["10.0.0.64/28", "192.168.50.0/24"], plan=plan(), backend=lan,
                   nmap_ping=lambda s, h: {}).run()
    assert lan.passive.scope == ["10.0.0.64/28"]
    assert [n for n in res.notes if "stopped early" in n and "adapter is gone" in n]
    assert len([n for n in res.notes if "stopped early" in n]) == 1


def test_a_station_claiming_every_address_cannot_fill_the_result(monkeypatch):
    monkeypatch.setattr(hd, "_MAX_OVERHEARD", 50)
    lan = FakeLAN({}, net=BIG)
    lan.passive.queue = [{f"10.0.{1 + i // 250}.{1 + i % 250}": mac(66) for i in range(900)}]
    res = Campaign([BIG], plan=plan(), backend=lan, nmap_ping=PingRounds()).run()
    assert len(res.hosts) == 50 and any("only overheard" in n for n in res.notes)
