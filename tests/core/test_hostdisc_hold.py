"""core/hostdisc.py — keeping the way to found hosts open during a long scan."""
from __future__ import annotations

import time

import pytest

from core import hostdisc as hd
from core import registry
from core.config import Config
from core.hostdisc import Campaign, NullBackend
from core.module import Manifest, Module
from core.orchestrator import run_workflow
from tests.core.test_hostdisc import OWN, FakeLAN, mac, plan


class HoldLAN(FakeLAN):
    def __init__(self, hosts, **kw):
        super().__init__(hosts, **kw)
        self.log = []                         # (state, {ip: mac}) in call order

    def neigh_hold(self, iface, pairs, hold=True):
        if not self.sudo:
            return (False, "sudo: a password is required")
        state = "REACHABLE" if hold else "STALE"
        self.log.append((state, dict(pairs)))
        for ip, m in pairs:
            self.table[ip] = (m, state)
        return (True, "")


def _campaign(lan, **kw):
    camp = Campaign(["10.0.0.0/24"], plan=plan(passive=False), backend=lan, **kw)
    camp.run()
    return camp


def test_found_hosts_stay_resolvable_without_any_packet(monkeypatch):
    monkeypatch.setattr(hd, "_HOLD_EVERY_S", 0.02)
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}, "10.0.0.11": {"mac": mac(11)}})
    camp = _campaign(lan)
    probes, pokes = len(lan.probe_calls), len(lan.poked)
    assert camp.hold() is True and camp.hold() is True          # idempotent
    lan.table["10.0.0.10"] = ("", "FAILED")                     # the kernel lost it mid-scan
    deadline = time.time() + 3
    while lan.table["10.0.0.10"][1] != "REACHABLE" and time.time() < deadline:
        time.sleep(0.01)
    assert lan.table["10.0.0.10"] == (mac(10), "REACHABLE")     # and got it back
    assert (len(lan.probe_calls), len(lan.poked)) == (probes, pokes)   # nothing was sent
    camp.close()


class ForgetfulLAN(HoldLAN):
    """Every device forgets the appliance's address five minutes after it last got a direct
    question, and its own call for it, a broadcast, never arrives. So was the real network:
    eight devices "gone" from a long scan, and all back after one question each."""

    def __init__(self, hosts, **kw):
        super().__init__(hosts, **kw)
        self.told = {ip: 0.0 for ip in hosts}

    def neigh_probe(self, iface, pairs):
        self.told.update({ip: self.t for ip, m in pairs if self.hosts.get(ip, {}).get("mac") == m})
        return super().neigh_probe(iface, pairs)

    def reachable(self, ip):
        """Would a packet to `ip` be answered now?"""
        ours = self.table.get(ip, ("", ""))
        return ours[1] in hd._VALID_STATES and ours[0] == self.hosts[ip]["mac"] \
            and self.t - self.told[ip] < 300


def test_a_device_that_forgets_our_address_is_reminded_in_time():
    lan = ForgetfulLAN({f"10.0.0.{n}": {"mac": mac(n)} for n in (10, 11)})
    camp = _campaign(lan)
    camp.hold()
    for _ in range(90):                                         # an hour and a half of scanning
        lan.t += hd._REMIND_EVERY_S
        assert lan.reachable("10.0.0.10") and lan.reachable("10.0.0.11")
        camp._keeper.remind()
    lan.t += 301
    camp.hold()                                                 # only OUR entry: not enough
    assert lan.table["10.0.0.10"][1] == "REACHABLE" and not lan.reachable("10.0.0.10")
    assert camp.verify(["10.0.0.10"]) == ["10.0.0.10"] and lan.reachable("10.0.0.10")
    camp.close()


def test_the_reminder_comes_by_itself_and_costs_nobody_its_entry(monkeypatch):
    monkeypatch.setattr(hd, "_HOLD_EVERY_S", 0.01)
    monkeypatch.setattr(hd, "_REMIND_EVERY_S", 0.05)
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}, "10.0.0.11": {"mac": mac(11)}})
    camp = _campaign(lan)
    asked = len(lan.probe_calls)
    lan.hosts["10.0.0.11"]["unicast"] = False                   # its answers get lost
    camp.hold()
    deadline = time.time() + 5
    while len(lan.probe_calls) < asked + 3 and time.time() < deadline:
        time.sleep(0.01)
    rounds = lan.probe_calls[asked:]
    assert len(rounds) >= 3 and all({ip for ip, _m in r} == {"10.0.0.10", "10.0.0.11"}
                                    for r in rounds)
    assert len(lan.log) > 2 * len(rounds)                       # valid far more often than asked
    camp._keeper.remind()
    assert {lan.table[ip][1] for ip in ("10.0.0.10", "10.0.0.11")} == {"REACHABLE"}
    camp.close()


def test_the_hold_of_a_run_outlives_the_campaign():
    """The checks after recon talk to the same devices, some of them an hour later."""
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}, "10.0.0.11": {"mac": mac(11)}})
    keeper = hd.AddressHold(lan)
    camp = _campaign(lan, hold=keeper)
    camp.hold()
    camp.close()
    assert keeper.active and keeper.held() == ["10.0.0.10", "10.0.0.11"]
    assert lan.log[-1][0] == "REACHABLE"
    keeper.close()
    assert lan.log[-1] == ("STALE", {"10.0.0.10": mac(10), "10.0.0.11": mac(11)})
    assert not keeper.active and keeper.held() == []
    assert keeper.add({"10.0.0.12": ("eth0", mac(12))}) is False    # the run is over


@pytest.mark.parametrize("crash", [False, True])
def test_the_steps_of_a_run_share_one_hold_that_ends_with_it(tmp_path, monkeypatch, crash):
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}})
    monkeypatch.setattr(hd, "default_backend", lambda: lan)
    registry.discover()                             # once per process: not into the copy
    monkeypatch.setattr(registry, "_REG", dict(registry._REG))
    seen = []

    def module(name, work):
        @registry.register
        class Step(Module):
            manifest = Manifest(name=name, category="red", title=name, description="")

            def is_available(self, ctx):
                return (True, "")

            def run(self, ctx):
                work(ctx)

    def find(ctx):
        assert ctx.hold.add({"10.0.0.10": ("eth0", mac(10))})
        if crash:
            raise RuntimeError("after it had found the host")
    module("red.finds", find)
    module("red.checks", lambda ctx: seen.append((ctx.hold.held(), lan.table["10.0.0.10"][1])))
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "two: {steps: [red.finds, red.checks]}\n", encoding="utf-8")
    run_workflow("two", "10.0.0.0/24", config=Config(root=tmp_path))
    assert seen == [(["10.0.0.10"], "REACHABLE")]
    assert lan.table["10.0.0.10"][1] == "STALE"                 # nothing is kept after the run


def test_what_the_run_keeps_valid_is_no_sign_of_life():
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}, "10.0.0.11": {"mac": mac(11)}})
    keeper = hd.AddressHold(lan)
    first = _campaign(lan, hold=keeper)
    first.hold()
    first.close()
    del lan.hosts["10.0.0.10"]                                  # switched off meanwhile
    keeper.refresh()
    second = _campaign(lan, hold=keeper)
    assert list(second.hosts) == ["10.0.0.11"]
    second.hold()                                               # it may only be asleep
    assert keeper.held() == ["10.0.0.10", "10.0.0.11"] and lan.table["10.0.0.10"][1] == "REACHABLE"
    # a follow-up that holds nothing itself gives back what it borrowed
    one = Campaign(["10.0.0.11"], plan=plan(passive=False), backend=lan, hold=keeper)
    one.run()
    assert keeper.held() == ["10.0.0.10"]
    one.close()
    assert keeper.held() == ["10.0.0.10", "10.0.0.11"]
    keeper.close()


def test_closing_hands_the_entries_back_as_unverified():
    # Left REACHABLE they would tell the next scan "this host answered just now".
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}})
    camp = _campaign(lan)
    camp.hold()
    camp.close()
    assert lan.log[-1] == ("STALE", {"10.0.0.10": mac(10)})
    n = len(lan.log)
    time.sleep(0.05)
    assert len(lan.log) == n and camp.hold() is False           # the keeper is gone


def test_a_campaign_that_never_held_changes_nothing_on_close():
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}})
    _campaign(lan).close()
    assert lan.log == []


def test_static_and_unconfirmed_entries_are_not_touched():
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}, "10.0.0.11": {"mac": mac(11)}})
    camp = _campaign(lan)
    camp._pinned.add("10.0.0.10")
    camp.hosts["10.0.0.11"].confirmed = False
    assert camp.hold() is False and lan.log == []
    camp.close()


def test_hold_needs_privilege_and_a_local_network():
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}}, sudo=False)
    camp = _campaign(lan)
    assert camp.hold() is False and not camp._keeper.active and camp._keeper.held() == []
    camp.close()
    routed = Campaign(["10.0.0.0/24"], backend=NullBackend())
    routed.run()
    assert routed.hold() is False
    routed.close()


def test_hosts_found_later_are_held_too():
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}})
    camp = _campaign(lan)
    camp.hold()
    camp.hosts["10.0.0.12"] = hd.HostEvidence(ip="10.0.0.12", mac=mac(12), confirmed=True)
    camp.hold()
    assert lan.log[-1][1] == {"10.0.0.10": mac(10), "10.0.0.12": mac(12)}
    camp.close()


def test_verify_tells_who_is_still_there_and_learns_a_changed_mac():
    lan = HoldLAN({"10.0.0.10": {"mac": mac(10)}, "10.0.0.11": {"mac": mac(11)},
                   "10.0.0.12": {"mac": mac(12)}})
    camp = _campaign(lan)
    camp.hold()
    del lan.hosts["10.0.0.11"]                                  # switched off
    lan.hosts["10.0.0.12"]["mac"] = mac(99)                     # now behind a repeater
    assert camp.verify(["10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.77"]) == [
        "10.0.0.10", "10.0.0.12"]
    state, pairs = lan.log[-1]
    assert state == "REACHABLE" and pairs["10.0.0.12"] == mac(99)
    assert pairs["10.0.0.11"] == mac(11)                        # kept: it may only be asleep
    camp.close()
    assert camp.verify(["10.0.0.10"]) == []


def test_the_real_backend_builds_validated_commands(monkeypatch):
    seen = []
    monkeypatch.setattr(hd.SystemBackend, "_run", staticmethod(
        lambda argv, timeout=6.0, stdin=None: (seen.append((argv, stdin)), (0, "", ""))[1]))
    b = hd.SystemBackend()
    pairs = [("10.0.0.10", mac(10)), ("10.0.0.11; rm -rf /", mac(11)), ("10.0.0.12", "nonsense")]
    assert b.neigh_hold("eth0", pairs) == (True, "") and b.neigh_hold("eth0", pairs, False)[0]
    assert b.neigh_probe("eth0", pairs)[0]
    states = [stdin.split()[-1] for _argv, stdin in seen]
    assert states == ["reachable", "stale", "probe"]
    for argv, stdin in seen:
        assert argv[-4:] == ["ip", "-force", "-batch", "-"]
        assert stdin == (f"neigh replace 10.0.0.10 lladdr {mac(10)} dev eth0 nud "
                         f"{stdin.split()[-1]}\n")
    assert b.neigh_hold("eth0; reboot", pairs)[0] is False and len(seen) == 3


def test_no_test_can_reach_the_real_neighbour_table():
    ok, why = hd.SystemBackend().neigh_hold("eth0", [("10.0.0.10", mac(10))])
    assert ok is False and "blocked" in why


assert OWN                                                      # (shared fixture constant)
