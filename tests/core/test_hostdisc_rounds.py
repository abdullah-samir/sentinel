"""core/hostdisc.py — by which interface, in how many rounds and how fast the search goes,
and what it says when it could not finish."""
from __future__ import annotations

import logging
from types import SimpleNamespace

import nmap
import pytest

from core import baseline
from core import hostdisc as hd
from core.config import Config
from core.hostdisc import ARP_SWEEP, Campaign, LocalNet
from core.schema import RunResult
from core.store import Store
from dashboard import launcher
from plugins.red import recon_nmap
from reporting.provenance import build_coverage
from tests.core.test_hostdisc import (BIG, NET, FakeLAN, PingRounds, WirelessLAN,
                                      known_with, mac, plan)
from tests.red.test_recon_nmap import make_ctx
from tests.red.test_recon_v5 import _assets, _run, _titles

HUGE = "10.77.0.0/16"


# --------------------------------------------------------------------------- #
# cable and Wi-Fi on the same network
# --------------------------------------------------------------------------- #
def _system(monkeypatch, addrs, routes):
    """The real backend, with these answers from ``ip``."""
    be, asked = hd.SystemBackend(), []

    def run(argv, timeout=6.0, stdin=None):
        asked.append(argv)
        return (0, "".join(f"{i}: {dev}    inet {cidr} scope global {dev}\\ valid_lft forever\n"
                           for i, (dev, cidr) in enumerate(addrs, 2))
                if "addr" in argv else routes, "")

    monkeypatch.setattr(be, "_run", run)
    monkeypatch.setattr(be, "_arp_capable", lambda iface: not iface.startswith("tailscale"))
    return be, asked


def _routes(*links):
    return "default via 10.0.0.1 dev eth0 proto dhcp metric 100\n" + "".join(
        f"{net} dev {dev} proto kernel scope link src 10.0.0.9 metric {metric}\n"
        for dev, net, metric in links)


ONE_NETWORK = [("eth0", "10.0.0.2/24"), ("wlan0", "10.0.0.3/24")]


@pytest.mark.parametrize("addrs,routes,order", [
    (ONE_NETWORK, _routes(("eth0", NET, 100), ("wlan0", NET, 600)), ["eth0", "wlan0"]),
    (ONE_NETWORK, _routes(("wlan0", NET, 50), ("eth0", NET, 100)), ["wlan0", "eth0"]),
    (ONE_NETWORK, "", ["eth0", "wlan0"]),                     # nothing to go by: as listed
    (ONE_NETWORK, "junk\ndev\n10.0.0.0/24 dev\n", ["eth0", "wlan0"]),
    # the narrower network wins, whatever its metric
    ([("eth0", "10.0.0.2/23"), ("wlan0", "10.0.0.3/24")],
     _routes(("eth0", "10.0.0.0/23", 100), ("wlan0", NET, 600)), ["wlan0", "eth0"])])
def test_the_interface_the_kernel_sends_by_comes_first(monkeypatch, addrs, routes, order):
    be, _asked = _system(monkeypatch, addrs, routes)
    nets = be.local_networks()
    assert [ln.iface for ln in nets] == order
    assert {(ln.iface, f"{ln.address}/{ln.network.prefixlen}") for ln in nets} == set(addrs)


def test_networks_that_do_not_overlap_need_no_look_at_the_routes(monkeypatch):
    be, asked = _system(monkeypatch, [("wlan0", "10.0.5.3/24"), ("eth0", "10.0.0.2/24"),
                                      ("tailscale0", "10.0.0.7/32")], "")
    assert [ln.iface for ln in be.local_networks()] == ["wlan0", "eth0", "tailscale0"]
    assert len(asked) == 1


class CableAndWifi(WirelessLAN):
    """The appliance is on the network twice. The kernel sends by `way`, so the answers and
    the entries for the hosts are there and nowhere else."""
    wifi = ("wlan0",)

    def __init__(self, hosts, way="eth0", **kw):
        super().__init__(hosts, **kw)
        self.way, self.ears, self.held = way, [], []

    def local_networks(self):
        return [LocalNet(dev, self.net, self.own, True)
                for dev in sorted(("eth0", "wlan0"), key=lambda d: d != self.way)]

    def default_gateway(self):
        return (self.gw, self.way)

    def neigh_show(self, iface):
        return super().neigh_show("eth0") if iface == self.way else []

    def neigh_hold(self, iface, pairs, hold=True):
        self.held.append((iface, sorted(ip for ip, _m in pairs), hold))
        return (True, "")

    def passive_start(self, iface):
        self.ears.append(iface)
        return super().passive_start(iface)


@pytest.mark.parametrize("way", ["eth0", "wlan0"])
def test_with_cable_and_wifi_on_one_network_the_answers_are_looked_for_where_they_are(way):
    lan = CableAndWifi({f"10.0.0.{n}": {"mac": mac(n)} for n in (1, 10, 11)}, way)
    camp = Campaign([NET], plan=plan(), backend=lan)
    res = camp.run()
    assert res.live() == ["10.0.0.1", "10.0.0.10", "10.0.0.11"]
    assert {m for h in res.hosts.values() for m in h.methods} == {ARP_SWEEP}
    assert camp.interfaces() == [way] == lan.ears and camp.wireless() is (way == "wlan0")
    assert hd.route_is_wireless("10.0.0.10", lan) is (way == "wlan0")     # sets the pace
    assert camp.hold() and {(iface, on) for iface, _ips, on in lan.held} == {(way, True)}
    camp.close()


def test_a_large_network_reached_twice_is_asked_and_counted_once():
    ping = PingRounds({"10.0.5.9": {"mac": mac(9)}})
    camp = Campaign([BIG], plan=plan(), backend=CableAndWifi({}, net=BIG), nmap_ping=ping)
    res = camp.run()
    assert res.live() == ["10.0.5.9"] and res.onlink_addresses == 2048 - 2 - 1
    assert len(ping.calls) == len(res.rounds) and camp.interfaces() == ["eth0"]


class CableToHalf(WirelessLAN):
    """The cable has the upper half of the Wi-Fi network: by it go the addresses of that
    half, all others over Wi-Fi."""
    wifi = ("wlan0",)

    def local_networks(self):
        return [LocalNet("eth0", hd.ipaddress.ip_network("10.0.1.0/24"), "10.0.1.2", True),
                LocalNet("wlan0", self.net, self.own, True)]

    def neigh_show(self, iface):
        return [entry for entry in super().neigh_show("eth0")
                if entry[0].startswith("10.0.1.") is (iface == "eth0")]


def test_a_cable_to_one_half_of_the_wifi_network_leaves_the_rest_to_the_wifi():
    lan = CableToHalf({"10.0.0.10": {"mac": mac(10)}, "10.0.1.11": {"mac": mac(11)}},
                      net="10.0.0.0/23")
    camp = Campaign(["10.0.0.0/23"], plan=plan(), backend=lan)
    assert camp.run().live() == ["10.0.0.10", "10.0.1.11"]
    assert camp.interfaces() == ["eth0", "wlan0"]


# --------------------------------------------------------------------------- #
# rounds
# --------------------------------------------------------------------------- #
def _one_per_sweep(*sweeps):
    """Hosts .10, .11, ... of which each answers one sweep only (0 = the first)."""
    return FakeLAN({f"10.0.0.{10 + i}": {"mac": mac(10 + i), "broadcast": {n}}
                    for i, n in enumerate(sweeps)})


def _rounds(lan, **over):
    camp = Campaign([NET], plan=plan(**{"max_rounds": 2, **over}), backend=lan)
    return camp, camp.run()


def test_rounds_go_on_until_one_finds_nobody():
    _camp, res = _rounds(_one_per_sweep(0, 1, 2, 3))
    assert [r["new"] for r in res.rounds] == [1, 1, 1, 1, 0] and len(res.hosts) == 4
    assert res.still_finding == 0 and res.shortfalls() == []
    # a plan that wants two empty rounds is content with one after its usual number of them
    assert [r["new"] for r in _rounds(_one_per_sweep(0), max_rounds=4, dry_rounds=2)[1].rounds] \
        == [1, 0, 0]
    assert [r["new"] for r in _rounds(_one_per_sweep(0, 2), max_rounds=3, dry_rounds=2)[1].rounds]\
        == [1, 0, 1, 0]


def test_when_the_time_is_up_first_that_is_said():
    camp, res = _rounds(_one_per_sweep(0, 1, 1, 2), budget_s=11)          # about 6 s a round
    assert [r["new"] for r in res.rounds] == [1, 2] and res.still_finding == 2
    assert res.shortfalls() == ["The last round still found 2 devices; more may be missing."]
    assert res.as_dict()["still_finding"] == 2 and res.notes == []
    one = _rounds(_one_per_sweep(0, 1, 2), budget_s=11)[1]
    assert one.shortfalls() == ["The last round still found 1 device; more may be missing."]
    # a sweep at the end of the scan that finds somebody else changes nothing, one that
    # finds nobody settles it; a check without a sweep proves nothing
    assert [h.ip for h in camp.checkpoint(sweep=True)] == ["10.0.0.13"]
    assert camp.result().still_finding == 2
    camp.checkpoint()
    assert camp.result().still_finding == 2
    assert camp.checkpoint(sweep=True) == [] and camp.result().still_finding == 0


def test_nothing_is_missing_when_every_address_answered_or_the_operator_stopped():
    lan = FakeLAN({f"10.0.0.{n}": {"mac": mac(n)} for n in (10, 11)})
    res = Campaign(["10.0.0.10-11"], plan=plan(budget_s=0.01), backend=lan).run()
    assert len(res.hosts) == 2 and res.shortfalls() == []
    lan = _one_per_sweep(0, 1, 2)
    res = Campaign([NET], plan=plan(), backend=lan, should_stop=lambda: lan.sweeps == 2).run()
    assert len(res.hosts) == 2 and res.shortfalls() == []         # the run says it was stopped


def test_an_nmap_that_keeps_failing_does_not_keep_the_rounds_going():
    def broken(specs, hints):
        lan.t += 1
        calls.append(specs)
        raise RuntimeError("nmap could not be started")

    calls, lan = [], _one_per_sweep(0, 1, 2)                      # sweeps still find somebody
    res = Campaign([NET], plan=plan(max_rounds=1), backend=lan, nmap_ping=broken).run()
    assert [r["new"] for r in res.rounds] == [1, 0, 1, 0, 1, 0, 0] and res.still_finding == 0

    def dies(specs, hints):
        if calls:
            broken(specs, hints)
        calls.append(specs)
        return {"10.0.5.9": {"mac": mac(9)}, "10.0.5.8": {"mac": mac(8)}}

    calls, lan = [], FakeLAN({}, net=BIG)                         # where only nmap can look
    res = Campaign([BIG], plan=plan(), backend=lan, nmap_ping=dies).run()
    assert len(calls) == 2 and res.still_finding == 2


def _what_was_said(ctx):
    """(text of the scan's finding about its search, notes of the report on it)"""
    found, = [f for f in ctx.store.findings() if f.type == "host_discovery"]
    stats = {"discovery": ctx.store.annotation("discovery")}
    return found.detail, build_coverage({"stats": stats}, {})["notes"]


CUT_SHORT = """<nmaprun><host><status state="up"/><address addr="10.0.0.12" addrtype="ipv4"/>
</host><runstats><finished time="1" exit="error" errormsg="out of memory"/>
<hosts up="1" down="0" total="1"/></runstats></nmaprun>"""
NO_OUTPUT = "nmap produced no parseable output (interrupted, timed out, or crashed)"


@pytest.mark.parametrize("end,said", [
    (nmap.PortScannerError("nmap: Killed\n"), "nmap: Killed"),
    (nmap.PortScannerError(b""), NO_OUTPUT),
    (nmap.PortScannerError(b"<?xml version='1.0'?><nmaprun>" + 500 * b" "), NO_OUTPUT),
    # it had reported one of the two before
    (CUT_SHORT, "nmap stopped early: out of memory; hosts it had not reached may be missing")])
def test_a_scan_looks_on_after_an_nmap_pass_that_failed_and_says_so(tmp_path, monkeypatch, end,
                                                                    said):
    # .11 misses the first sweep, .12 and .13 answer nothing but nmap
    lan = {f"10.0.0.{n}": {"mac": mac(n), "broadcast": when}
           for n, when in ((10, {0}), (11, {1, 2}), (12, False), (13, False))}
    passes = []

    def fails_once(_ctx, _lan, net):
        def on_call(kind, hosts, _args):
            if kind == "ping":
                passes.append(hosts)
                return end if len(passes) == 1 else None
        net.on_call = on_call

    ctx, _net, _lan = _run(tmp_path, monkeypatch, lan, dict.fromkeys(lan, {}), prep=fails_once,
                           ping_up=("10.0.0.12", "10.0.0.13"))
    assert set(_assets(ctx)) == set(lan) and len(passes) > 1
    detail, notes = _what_was_said(ctx)
    said = f"nmap ping pass failed: {said}"
    assert f" {said}. " in detail + " " and said in [note.rstrip(".") for note in notes]


# --------------------------------------------------------------------------- #
# a large network over Wi-Fi
# --------------------------------------------------------------------------- #
class SlowPing(PingRounds):
    """An nmap that needs the time its rate gives it: two packets for each address."""

    def __init__(self, lan, *rounds):
        super().__init__(*rounds)
        self.lan, self.longest = lan, 0.0

    def __call__(self, specs, hints):
        size = sum(hd.ipaddress.ip_network(s).num_addresses for s in specs)
        self.lan.t += 2 * size / hints["rate"]
        self.longest = max(self.longest, 2 * size / hints["rate"])
        return super().__call__(specs, hints)


def _wifi(net):
    return WirelessLAN({}, net=net, own="10.77.0.2", gateway="10.77.0.1", passive=False)


def _huge(name, lan=None):
    lan = lan or _wifi(HUGE)
    ping = SlowPing(lan)
    camp = Campaign([HUGE], plan=hd.plan_for(name), backend=lan, nmap_ping=ping)
    return camp, camp.run(), ping


@pytest.mark.parametrize("net,parts", [("10.77.0.0/21", 1), ("10.77.0.0/20", 1),
                                       ("10.77.0.0/18", 4), (HUGE, 16)])
def test_a_large_wifi_network_is_asked_slowly_and_in_parts(net, parts):
    lan = _wifi(net)
    ping = SlowPing(lan)
    res = Campaign([net], plan=hd.plan_for("thorough"), backend=lan, nmap_ping=ping).run()
    assert max(h["rate"] for _s, h in ping.calls) <= 100 and ping.longest <= 120
    first = [spec for specs, _h in ping.calls[:parts] for spec in specs]
    assert [str(n) for n in hd.ipaddress.collapse_addresses(
        map(hd.ipaddress.ip_network, first))] == [net]                    # all of it, once
    assert len(ping.calls) >= 2 * parts and res.shortfalls() == []        # and never just once
    size = hd.ipaddress.ip_network(net).num_addresses
    assert res.rounds[0]["probed"] == res.onlink_addresses == size - 3    # the ends, and us


def test_by_cable_one_call_asks_a_large_network_in_two_minutes():
    lan = FakeLAN({}, net=HUGE, own="10.77.0.2", passive=False)
    _camp, res, ping = _huge("quick", lan)
    assert {tuple(specs) for specs, _h in ping.calls} == {(HUGE,)} and ping.longest <= 120
    assert res.shortfalls() == []


class SmallAndLarge(WirelessLAN):
    """A small network over Wi-Fi and a large one by cable."""

    def local_networks(self):
        return [*super().local_networks(),
                LocalNet("eth1", hd.ipaddress.ip_network(HUGE), "10.77.0.2", True)]


def test_a_small_wifi_network_does_not_slow_down_a_large_one_on_the_cable():
    lan = SmallAndLarge({}, passive=False)
    ping = SlowPing(lan)
    Campaign([NET, HUGE], plan=hd.plan_for("quick"), backend=lan, nmap_ping=ping).run()
    large = [(specs, hints["rate"]) for specs, hints in ping.calls if hints.get("local")]
    assert large and all(specs == [HUGE] and rate > 1000 for specs, rate in large)


@pytest.mark.parametrize("targets,ceiling", [([HUGE], 0), ([HUGE, NET], 800)])
def test_a_search_by_hand_keeps_to_the_limit_of_a_scan_over_wifi(monkeypatch, targets, ceiling):
    limits = []
    monkeypatch.setattr(hd, "default_backend", lambda: SmallAndLarge({}, passive=False))
    monkeypatch.setattr(hd, "nmap_ping_cli",
                        lambda **kw: limits.append(kw["ceiling"]) or (lambda _specs, _hints: {}))
    assert hd._main([*targets, "--plan", "quick", "--no-known"]) == 0 and limits == [ceiling]


def test_a_late_sweep_of_a_small_network_proves_nothing_about_a_large_one():
    ping = PingRounds(*({f"10.77.0.{n}": {"mac": mac(n)}} for n in (11, 12)))
    camp = Campaign([NET, HUGE], plan=plan(budget_s=10), backend=SmallAndLarge({}),
                    nmap_ping=ping)
    assert camp.run().still_finding == 1
    assert camp.checkpoint(sweep=True) == [] and camp.result().still_finding == 1


LARGE, IN_PARTS = "10.77.0.0/18", [f"10.77.{n}.0/20" for n in (0, 16, 32, 48)]


@pytest.mark.parametrize("fails", [1, 99])
def test_a_part_that_nmap_failed_on_is_asked_again_or_named(tmp_path, monkeypatch, fails):
    asked = []

    def broken(_ctx, _lan, net):
        def on_call(kind, hosts, _args):
            asked.append(hosts)
            if hosts == IN_PARTS[1] and asked.count(hosts) <= fails:
                return RuntimeError("nmap: Killed")
        net.on_call = on_call

    ctx, _net, _lan = _run(tmp_path, monkeypatch, {}, {"10.77.0.9": {}}, target=LARGE,
                           ping_up=("10.77.0.9",), lan_cls=lambda _hosts: _wifi(LARGE),
                           prep=broken, nmap_privileged=True)
    detail, notes = _what_was_said(ctx)
    assert asked.count(IN_PARTS[1]) == 2 and "nmap ping pass failed: nmap: Killed" in notes
    assert ("did not get to 10.77.16.0/20" in detail) is (fails > 2)
    assert "Host discovery incomplete" not in _titles(ctx)        # said once, where it is true


@pytest.mark.parametrize("target,config,asked,rate", [
    (LARGE, {"nmap_privileged": True}, IN_PARTS, 100),
    (LARGE, {}, IN_PARTS, 200),                                   # without root: several ports
    (LARGE, {"nmap_thorough_discovery": True}, IN_PARTS, 800),    # or many, up to the ceiling
    (LARGE, {"nmap_privileged": True, "nmap_discovery_plan": "classic"}, [LARGE], 800),
    ("192.0.2.0/24", {"nmap_privileged": True}, ["192.0.2.0/24"], 800)])     # beyond a router
def test_a_scan_gives_nmap_that_pace(tmp_path, monkeypatch, target, config, asked, rate):
    calls = []

    class Nmap:
        def scan(self, hosts=None, arguments=None, **_kw):
            calls.append((hosts, arguments.split()))

        def all_hosts(self):
            return []

        def get_nmap_last_output(self):
            return ""

    monkeypatch.setattr(hd, "default_backend", lambda: _wifi(LARGE))
    monkeypatch.setattr(nmap, "PortScanner", Nmap)
    recon_nmap._WIRELESS_CACHE.clear()
    recon_nmap.ReconNmap().run(make_ctx(tmp_path, target=target, **config))
    assert [hosts for hosts, _a in calls[:len(asked)]] == asked
    assert {a[a.index("--max-rate") + 1] for _h, a in calls} == {str(rate)}


def test_what_there_was_no_time_to_ask_is_named():
    _camp, res, ping = _huge("quick")                                     # nine minutes
    assert len(ping.calls) == 7 and res.unasked == ["10.77.112.0/20", "10.77.128.0/17"]
    assert res.onlink_addresses - res.unasked_addresses == 7 * 4096 - 2 == res.rounds[0]["probed"]
    said, = res.shortfalls()
    assert "10.77.112.0/20, 10.77.128.0/17" in said and "target of its own" in said
    note, = res.notes
    assert "an nmap pass over a part" in note


def test_a_host_that_nobody_asked_is_not_a_silent_one(tmp_path, monkeypatch):
    monkeypatch.setattr(hd, "_PROBE_BATCH", 20)
    pairs = {f"10.77.{net}.{n}": mac(n) for net in (5, 125) for n in range(1, 101)}
    lan = _wifi(HUGE)
    lan.table["10.77.0.1"] = (mac(1), "REACHABLE")
    res = Campaign([HUGE], plan=hd.Plan(budget_s=6, probe_wait_s=1.0), backend=lan,
                   known=known_with(tmp_path, pairs, net=HUGE), nmap_ping=SlowPing(lan)).run()
    assert res.unasked == ["10.77.16.0/20", "10.77.32.0/19", "10.77.64.0/18", "10.77.128.0/17"]
    assert {k["ip"] for k in res.known_unresponsive} == {f"10.77.5.{n}" for n in range(1, 101)}


def test_stop_is_obeyed_between_the_parts():
    lan = _wifi(HUGE)
    ping = SlowPing(lan)
    res = Campaign([HUGE], plan=hd.plan_for("thorough"), backend=lan, nmap_ping=ping,
                   should_stop=lambda: len(ping.calls) == 3).run()
    assert len(ping.calls) == 3 and res.unasked[0] == "10.77.48.0/20"
    assert "did not get to 10.77.48.0/20" in res.shortfalls()[0]


def test_a_later_comparison_does_not_count_what_was_not_asked(tmp_path):
    _camp, res, _ping = _huge("quick")
    run = {"run_id": "a", "target": HUGE, "started_at": "2026-01-01T00:00:00+00:00",
           "finished_at": "2026-01-01T01:00:00+00:00", "assets": [], "findings": [],
           "stats": {"discovery": res.as_dict(), "recon": {"hosts_alive": 1}}}
    record = baseline.RunRecord(run)
    assert record.searched("10.77.5.9") and not record.searched("10.77.200.9")


# --------------------------------------------------------------------------- #
# what the reader is told
# --------------------------------------------------------------------------- #
def _told(res, tmp_path):
    """(text of the finding, coverage section of the report)"""
    store = Store(RunResult("t", "quick_recon", HUGE, ""), tmp_path / "t.json")
    ctx = SimpleNamespace(store=store, log=logging.getLogger("t"), config=Config(root=tmp_path))
    recon_nmap.ReconNmap()._discovery_findings(ctx, HUGE, res)
    found = next(f for f in store.findings() if f.type == "host_discovery")
    return found.detail, build_coverage({"stats": {"discovery": res.as_dict()}}, {})


def test_the_finding_and_the_report_say_that_devices_may_be_missing(tmp_path):
    detail, coverage = _told(_rounds(_one_per_sweep(0, 1, 1), budget_s=11)[1], tmp_path)
    assert "253 address(es) probed). The last round still found 2 devices; more may be " \
           "missing. Seen by" in detail
    gap, = [g for g in coverage["gaps"] if g["key"] == "still_finding"]
    assert gap["warn"] and gap["text"].endswith(
        "still found 2 devices. Scan again, or choose a more thorough discovery plan.")
    top = _told(_rounds(_one_per_sweep(0, 1, 1), budget_s=11, name="thorough")[1], tmp_path)[1]
    assert top["gaps"][0]["text"].endswith("still found 2 devices. Scan again.")
    detail, coverage = _told(_rounds(_one_per_sweep(0))[1], tmp_path)
    assert "more may be missing" not in detail and not coverage["gaps"]


def test_the_finding_and_the_report_say_how_much_of_a_large_network_was_asked(tmp_path):
    detail, coverage = _told(_huge("quick")[1], tmp_path)
    assert "28670 address(es) probed). The search did not get to 10.77.112.0/20" in detail
    gap, = [g for g in coverage["gaps"] if g["key"] == "unasked"]
    assert gap["warn"] and gap["title"].startswith("36863 addresses ")
    assert gap["items"] == ["10.77.112.0/20", "10.77.128.0/17"]
    assert ("Addresses checked", "28670") in coverage["facts"]


@pytest.mark.parametrize("name,budget,limit", [
    ("quick", 45, "a minute"), ("standard", 120, "2 minutes"), ("thorough", 300, "5 minutes")])
def test_the_texts_of_a_plan_name_its_time(name, budget, limit):
    assert hd.plan_for(name).budget_s == budget
    choices = dict(launcher.option_spec("red.recon_nmap", "nmap_discovery_plan")["choices"])
    for text in (choices[name], recon_nmap._discovery_text({"discovery_plan": name}, NET)):
        assert f"usually within {limit}" in text


def test_the_round_under_way_when_the_time_is_up_is_finished():
    lan = _one_per_sweep(0, 1)
    late, slow = {"10.0.0.20": {"mac": mac(20)}}, SlowPing(lan)
    res = Campaign([NET], plan=hd.plan_for("quick"), backend=lan,
                   nmap_ping=lambda specs, hints: slow(specs, hints) or late).run()
    assert [r["new"] for r in res.rounds] == [1, 1, 1, 0]
    assert 45 < res.elapsed_s <= 60                               # hence "within a minute"
