"""What the port scan could not check is said, host by host and with the right reason: nothing
here may read as "closed" or "no name" when the truth is "nobody knows"."""
from __future__ import annotations

import json

import pytest

from core import portsets
from core.baseline import RunRecord
from core.hostdisc import KnownHosts
from plugins.red import recon_nmap as recon_mod
from plugins.red.recon_nmap import ReconNmap
from reporting import provenance, risk
from tests.core.test_hostdisc import mac
from tests.red import test_recon_v5 as v5
from tests.red.test_recon_v5 import (GW, MANY, NET3, _assets, _lan_hosts, _open, _raw, _run,
                                     _titles, _wide, _wifi)

LAPTOP = "10.0.0.10"
EVERYTHING = dict(nmap_all_ports=True, nmap_fast=True, nmap_privileged=True,
                  nmap_identity=False)


def _finding(ctx, words):
    found, = [f for f in ctx.store.findings() if words in f.title]
    return found


def _report(ctx):
    """``(hosts, gaps by key)`` of the report on this run."""
    run = ctx.store.to_dict()
    hosts = risk.grade_run(run)["hosts"]
    return hosts, {g["key"]: g for g in provenance.build_coverage(run, hosts)["gaps"]}


# --- a host that slept through its long sweep -------------------------------------
def _asleep(tmp_path, monkeypatch, how, wakes=False):
    """The laptop answers the first ports and nothing in its long sweep. nmap leaves such a
    host out, or lists it with every port filtered."""
    def prep(ctx, lan, net):
        laptop = net.hosts[LAPTOP] = dict(NET3[LAPTOP])

        def on_call(kind, hosts, args):
            long_one = "-p-" in args.split() and LAPTOP in hosts.split()
            sleeps = long_one and not (wakes and hosts == LAPTOP)
            laptop["hide"] = {"sweep"} if sleeps and how == "left out" else set()
            laptop["tcp"] = {} if sleeps else NET3[LAPTOP]["tcp"]
            return _raw({h: ("filtered", 65535) if sleeps and h == LAPTOP else ("closed", 65535)
                         for h in hosts.split()}) if long_one and how == "filtered" else None
        net.on_call = on_call
    return _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), dict(NET3), prep=prep, **EVERYTHING)


@pytest.mark.parametrize("how", ["left out", "filtered"])
def test_a_host_that_slept_through_the_long_sweep_was_not_swept(tmp_path, monkeypatch, how):
    ctx, net, _ = _asleep(tmp_path, monkeypatch, how)
    mine = [c["hosts"] for c in _wide(net) if LAPTOP in c["hosts"].split()]
    assert len(mine) == 2 and mine[1] == LAPTOP                # one more try, on its own
    said = _finding(ctx, "did not answer the long port sweep")
    assert said.title.startswith("1 host(s)") and LAPTOP in said.detail and said.severity == "low"
    assert _assets(ctx)[LAPTOP].open_ports == [22]
    assert ctx.store.annotation("recon")["long_sweep_no_answer"] == [LAPTOP]
    # the report names it, and a later scan does not call its other ports new
    hosts, gaps = _report(ctx)
    assert gaps["sweep_no_answer"]["items"] == [LAPTOP] and gaps["sweep_no_answer"]["warn"]
    seen = RunRecord(ctx.store.to_dict())
    assert seen.port_checked(LAPTOP, 32469, "tcp") is False
    assert seen.port_checked(LAPTOP, 22, "tcp") is True
    assert seen.port_checked("10.0.0.12", 32469, "tcp") is True
    known = json.loads(KnownHosts.path_for(ctx.config).read_text())["lans"].popitem()[1]["hosts"]
    assert "full_tcp" not in known[LAPTOP] and "full_tcp" in known["10.0.0.12"]


SECOND = {"left out, then late": ("left out", "timedout"),
          "late, then left out": ("timedout", "left out"),
          "late, then silent": ("timedout", "filtered")}


@pytest.mark.parametrize("order", SECOND)
def test_two_calls_without_a_result_are_no_finished_sweep(tmp_path, monkeypatch, order):
    """The shared long call and the one of its own end badly in two different ways."""
    group, alone = SECOND[order]

    def prep(ctx, lan, net):
        laptop = net.hosts[LAPTOP] = dict(NET3[LAPTOP])

        def on_call(kind, hosts, args):
            how = "" if "-p-" not in args.split() or LAPTOP not in hosts.split() else (
                alone if hosts == LAPTOP else group)
            laptop["hide"] = {"sweep"} if how == "left out" else set()
            laptop["tcp"] = {} if how else NET3[LAPTOP]["tcp"]
            rows = {h: ("closed", 9) for h in hosts.split()}
            if how:
                rows[LAPTOP] = {"timedout": "timedout", "filtered": ("filtered", 65535)}.get(how)
            return _raw({h: r for h, r in rows.items() if r}) if how else None
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), dict(NET3), prep=prep,
                       **EVERYTHING)
    assert len([c for c in _wide(net) if LAPTOP in c["hosts"].split()]) == 2     # and no third
    rec = ctx.store.annotation("recon")
    mine = [k for k in ("long_sweep_no_answer", "long_sweep_timed_out") if LAPTOP in rec[k]]
    assert mine == ["long_sweep_no_answer" if alone == "filtered" else "long_sweep_timed_out"]
    assert _finding(ctx, "did not answer the long port sweep" if alone == "filtered"
                    else "ran out of time during the port sweep").severity == "low"
    seen = RunRecord(ctx.store.to_dict())
    assert seen.port_checked(LAPTOP, 32469, "tcp") is False
    assert seen.port_checked(LAPTOP, 22, "tcp") is True
    assert _report(ctx)[1]


def _no_first_result(tmp_path, monkeypatch, **cfg):
    """nmap gives up on the laptop in the first pass and leaves it out of the long one."""
    def prep(ctx, lan, net):
        laptop = net.hosts[LAPTOP] = dict(NET3[LAPTOP])

        def on_call(kind, hosts, args):
            long_one = "-p-" in args.split()
            laptop["hide"] = {"sweep"} if long_one else set()
            laptop["tcp"] = {}
            return _raw({h: "timedout" if h == LAPTOP else ("closed", 9) for h in hosts.split()
                         if not (long_one and h == LAPTOP)}) if kind == "sweep" else None
        net.on_call = on_call
    return _run(tmp_path, monkeypatch, _lan_hosts(12, **{LAPTOP: {"mac": "0e:00:aa:00:00:10"}}),
                dict(NET3), prep=prep, **EVERYTHING, **cfg)


@pytest.mark.parametrize("small", [False, True])
def test_a_host_without_a_first_result_has_no_checked_ports(tmp_path, monkeypatch, small):
    if small:
        monkeypatch.setitem(v5.VENDORS, "0E00AA", "Espressif Inc.")
    ctx, net, _ = _no_first_result(tmp_path, monkeypatch)
    assert bool([c for c in _wide(net) if LAPTOP in c["hosts"].split()]) == (not small)
    assert "No TCP ports are known for: 10.0.0.10." in _finding(ctx, "ran out of time").detail
    # and nothing says that its first ports were checked
    assert not [f.title for f in ctx.store.findings() if LAPTOP in f.detail and (
        "did not answer the long" in f.title or "small device" in f.title)]
    rec = ctx.store.annotation("recon")
    assert LAPTOP not in rec["long_sweep_no_answer"] + rec["small_devices_spared"]
    assert RunRecord(ctx.store.to_dict()).port_checked(LAPTOP, 80, "tcp") is False


@pytest.mark.parametrize("how", ["left out", "filtered"])
def test_a_host_that_answers_the_second_try_was_swept(tmp_path, monkeypatch, how):
    ctx, net, _ = _asleep(tmp_path, monkeypatch, how, wakes=True)
    assert len([c for c in _wide(net) if c["hosts"] == LAPTOP]) == 1
    assert not [t for t in _titles(ctx) if "did not answer the long port sweep" in t]
    assert ctx.store.annotation("recon")["long_sweep_no_answer"] == []
    assert RunRecord(ctx.store.to_dict()).port_checked(LAPTOP, 32469, "tcp") is True


def test_a_host_that_answered_nothing_at_all_is_not_tried_twice(tmp_path, monkeypatch):
    """A firewall that drops everything: minutes of the air for nothing."""
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: _raw(
            {h: ("filtered" if h == "10.0.0.12" else "closed", 999) for h in hosts.split()}) \
            if kind == "sweep" else None
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12),
                       {**NET3, "10.0.0.12": {"tcp": {}}}, prep=prep, **EVERYTHING)
    assert len([c for c in _wide(net) if "10.0.0.12" in c["hosts"].split()]) == 1
    rec = ctx.store.annotation("recon")
    assert rec["no_port_answer"] == ["10.0.0.12"] and rec["long_sweep_no_answer"] == []


def test_a_long_list_without_any_important_port_has_no_first_pass(tmp_path, monkeypatch):
    """So nothing at all is known of a host that runs out of time in it."""
    odd = set(range(2000, 9000)) - set(portsets.expand(portsets.priority_tcp()))

    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: _raw(
            {h: "timedout" if h == LAPTOP else ("closed", 9) for h in hosts.split()}) \
            if kind == "sweep" else None
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, prep=prep,
                       nmap_port_spec=portsets.compress(odd), nmap_fast=True)
    assert "No TCP ports are known for: 10.0.0.10." in _finding(ctx, "ran out of time").detail
    assert ctx.store.annotation("recon")["long_sweep_timed_out"] == []


def test_only_a_few_hosts_get_a_second_long_sweep(tmp_path, monkeypatch):
    """A second try takes minutes for each, so there is a limit; the rest is named."""
    def prep(ctx, lan, net):
        net.hosts = {ip: dict(h) for ip, h in net.hosts.items()}

        def on_call(kind, hosts, args):
            for ip in MANY:
                net.hosts[ip]["hide"] = {"sweep"} if "-p-" in args.split() else set()
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)),
                       {GW: {"tcp": {80: _open("http")}}, **MANY}, prep=prep, **EVERYTHING)
    asked = [h for c in _wide(net) for h in c["hosts"].split() if h in MANY]
    assert len(asked) - len(MANY) == recon_mod._MAX_SOLO_RETRIES == 6
    assert ctx.store.annotation("recon")["long_sweep_no_answer"] == sorted(MANY)


# --- the first, short pass of a big network ----------------------------------------
@pytest.mark.parametrize("wireless,hosts,calls", [(True, 60, 1), (True, 300, 5),
                                                  (False, 300, 5)])
def test_the_first_pass_is_cut_so_that_no_call_reaches_its_time_limit(wireless, hosts, calls):
    plan = {"ports": ("all", None), "timeout": 300, "broad_timeout_floor": 1800,
            "min_rate": 1000, "min_rate_derived": True, "wireless": wireless}
    first = ("custom", "1-1014")                         # nmap's top 1000 and the IoT ports
    everyone = [f"10.0.{n // 250}.{n % 250 + 1}" for n in range(hosts)]
    chunks = ReconNmap()._chunks(plan, first, everyone, set(), set(), False, True)
    assert [h for c in chunks for h in c["hosts"]] == everyone and len(chunks) == calls
    for c in chunks:                                     # half of the 300 s at the sure rate
        assert 1014 * len(c["hosts"]) / 500 <= 150


def test_a_short_time_limit_splits_the_first_pass_of_a_small_network(tmp_path, monkeypatch):
    _wifi(monkeypatch)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)),
                       {GW: {"tcp": {}}, **MANY}, nmap_timeout=24, nmap_top_ports=1000,
                       nmap_privileged=True, nmap_identity=False)
    sizes = [len(c["hosts"].split()) for c in net.of("sweep")]
    assert sum(sizes) == 11 and max(sizes) <= 5          # 12 s at 500 packets a second


@pytest.mark.parametrize("when", ["first", "long"])
def test_the_time_limit_is_told_apart_by_what_is_still_known(tmp_path, monkeypatch, when):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: _raw(
            {h: "timedout" if h == LAPTOP else ("closed", 9) for h in hosts.split()}) \
            if kind == "sweep" and (when == "first" or "-p-" in args.split()) else None
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep, **EVERYTHING)
    said = _finding(ctx, "ran out of time during the port sweep")
    nothing, some = "No TCP ports are known for: 10.0.0.10.", "most important ports were checked on"
    assert (nothing in said.detail, some in said.detail) == (when == "first", when == "long")


# --- names -----------------------------------------------------------------------------
@pytest.mark.parametrize("trouble", ["it failed", "it ran out of time", "none"])
def test_devices_that_could_not_be_asked_for_their_names_are_counted(tmp_path, monkeypatch,
                                                                     trouble):
    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            if kind != "identity" or trouble == "none":
                return None
            return RuntimeError("nmap quit") if trouble == "it failed" else _raw(
                {h: "timedout" for h in hosts.split()})
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, prep=prep,
                       nmap_privileged=True, nmap_fast=True)
    asked = [GW, "10.0.0.10", "10.0.0.11"]
    rec = ctx.store.annotation("recon")
    if trouble == "none":
        assert rec["names_incomplete"] == [] and not [t for t in _titles(ctx) if "names" in t]
        return
    said = _finding(ctx, "could not be asked for their names")
    assert said.title.startswith("3 host(s)") and said.severity == "low"
    assert ", ".join(asked) in said.detail and rec["names_incomplete"] == asked
    assert _assets(ctx)[LAPTOP].open_ports == [22]            # and it costs nothing else


def test_a_host_that_was_reached_by_the_second_question_was_asked(tmp_path, monkeypatch):
    """The first question runs out of time; the host answers when it is asked again."""
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: _raw(
            {h: "timedout" if net.kinds().count("identity") == 1 else ("closed", 9)
             for h in hosts.split()}) if kind == "identity" else None
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, prep=prep,
                       nmap_privileged=True, nmap_fast=True)
    assert net.kinds().count("identity") == 2
    assert ctx.store.annotation("recon")["names_incomplete"] == []
    assert not [t for t in _titles(ctx) if "asked for their names" in t]


# --- Stop --------------------------------------------------------------------------------
def test_hosts_the_stop_came_before_are_not_called_unresponsive(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        ctx.should_stop = lambda: "ping" in net.kinds()       # as soon as the search is over
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, prep=prep,
                       nmap_privileged=True, nmap_fast=True)
    everyone = [GW, "10.0.0.10", "10.0.0.11"]
    assert not net.of("sweep") and set(_assets(ctx)) == set(everyone)
    said = _finding(ctx, "not reached before the scan was stopped")
    assert said.title.startswith("3 live host(s)") and ", ".join(everyone) in said.detail
    assert not [t for t in _titles(ctx) if "could not be port-scanned" in t]
    assert ctx.store.annotation("recon")["not_reached"] == everyone
    hosts, gaps = _report(ctx)
    assert gaps["not_reached"]["items"] == everyone and "not_port_scanned" not in gaps
    assert {h["assessed"]["status"] for h in hosts.values()} == {"not_scanned"}
    assert all("the scan was stopped before any of its ports were checked" in
               h["assessed"]["reason"] for h in hosts.values())


def test_a_host_that_was_asked_before_the_stop_is_still_one_without_an_answer(tmp_path,
                                                                              monkeypatch):
    monkeypatch.setattr(recon_mod, "_balanced", lambda items, size: [[i] for i in items])

    def prep(ctx, lan, net):
        net.hosts = {ip: dict(h, hide={"sweep"}) for ip, h in NET3.items()}
        ctx.should_stop = lambda: len(net.of("sweep")) == 2
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep,
                       nmap_fast=True)
    rec = ctx.store.annotation("recon")
    assert rec["not_port_scanned"] == sorted(NET3) and len(rec["not_reached"]) == 2
    assert _finding(ctx, "could not be port-scanned").title.startswith("2 live host(s)")
    hosts, gaps = _report(ctx)
    assert (len(gaps["not_reached"]["items"]), len(gaps["not_port_scanned"]["items"])) == (2, 2)


def test_a_host_in_a_call_that_failed_was_asked(tmp_path, monkeypatch):
    monkeypatch.setattr(recon_mod, "_balanced", lambda items, size: [[i] for i in items])

    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: RuntimeError("nmap quit") \
            if kind == "sweep" else None
        ctx.should_stop = lambda: len(net.of("sweep")) == 1
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep,
                       nmap_fast=True)
    tried, = [c["hosts"] for c in net.of("sweep")]
    assert ctx.store.annotation("recon")["not_reached"] == sorted(set(NET3) - {tried})


def test_a_stop_before_the_first_ports_leaves_no_word_about_the_long_sweep(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        ctx.should_stop = lambda: "ping" in net.kinds()
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, prep=prep, **EVERYTHING)
    assert not net.of("sweep") and ctx.store.annotation("recon")["long_sweep_unfinished"] == []
    assert set(_report(ctx)[1]) & {"not_reached", "sweep_unfinished"} == {"not_reached"}


# --- hosts that join late ------------------------------------------------------------------
@pytest.mark.parametrize("plan", ["quick", "standard", "thorough"])
def test_a_scan_of_a_few_seconds_looks_for_late_hosts_too(tmp_path, monkeypatch, plan):
    lan_hosts = _lan_hosts(10)
    lan_hosts["10.0.0.13"] = {"mac": mac(13), "broadcast": False, "unicast": False}
    rounds = []

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            if kind == "sweep":
                rounds.append(lan.sweeps)
                lan.table["10.0.0.13"] = (mac(13), "REACHABLE")
        net.on_call = on_call
    ctx, net, lan = _run(tmp_path, monkeypatch, lan_hosts,
                         {**NET3, "10.0.0.13": {"tcp": {22: _open("ssh")}}}, prep=prep,
                         nmap_fast=True, nmap_discovery_plan=plan)
    assert ctx.store.annotation("recon")["late"] == ["10.0.0.13"]
    assert _assets(ctx)["10.0.0.13"].open_ports == [22]
    # it reads what the kernel and the listener know: another ARP sweep is for long scans
    assert lan.sweeps == rounds[0]


def test_one_address_has_no_late_check(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, target=LAPTOP)
    assert "late_check" not in ctx.store.annotation("recon")["stages"]
