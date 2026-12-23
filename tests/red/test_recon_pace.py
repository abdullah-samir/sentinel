"""How fast the port scan sends: the gentle timings T0 to T2, the ceiling over Wi-Fi with an
operator's own minimum rate, and what the launcher says about both before the start."""
from __future__ import annotations

import re

import pytest

from core import portsets
from core.baseline import RunRecord
from dashboard import launcher
from plugins.red import recon_nmap as recon_mod
from plugins.red.recon_nmap import ReconNmap
from reporting import provenance, risk
from tests.red import test_recon_v5 as v5
from tests.red.test_recon_nmap import make_ctx
from tests.red.test_recon_v5 import (GW, MANY, NET3, _assets, _lan_hosts, _open, _probed_tcp,
                                     _run, _wide, _wifi)

RANGE = "10.0.0.0/24"


def _rate(call, which="--max-rate"):
    """The value of a rate option in one nmap call, None without it."""
    found = re.search(rf"{which} (\d+)", call["arguments"])
    return int(found.group(1)) if found else None


def _full(tmp_path, monkeypatch, **cfg):
    """Every stage there is: discovery, names, ports, services, UDP."""
    lan = _lan_hosts(10, 12, **{"10.0.0.11": {"mac": "0e:00:aa:00:00:11"}})
    return _run(tmp_path, monkeypatch, lan, NET3, nmap_privileged=True,
                nmap_scan_type="syn,udp", nmap_fast=False, **cfg)


# --- T0, T1 and T2 ---------------------------------------------------------------
@pytest.mark.parametrize("wifi", [False, True], ids=["cable", "wifi"])
@pytest.mark.parametrize("timing,pace", [("0", 10), ("1", 30), ("2", 100)])
def test_a_gentle_timing_is_gentler_on_the_wire(tmp_path, monkeypatch, timing, pace, wifi):
    if wifi:
        _wifi(monkeypatch)
    monkeypatch.setitem(v5.VENDORS, "0E00AA", "Espressif Inc.")
    poked, real = [], v5.FakeLAN.udp_poke
    monkeypatch.setattr(v5.FakeLAN, "udp_poke", lambda lan, ips, rate, tick=None: (
        poked.append(rate), real(lan, ips, rate, tick))[1])
    ctx, net, _ = _full(tmp_path, monkeypatch, nmap_timing=timing, nmap_all_ports=True)
    assert poked and max(poked) <= pace                  # the search for hosts as well
    assert ctx.store.annotation("recon")["gently_paced"] == ["10.0.0.11"]    # and small devices
    assert {"ping", "identity", "sweep", "services", "udp"} <= set(net.kinds())
    for call in net.calls:
        toks = call["arguments"].split()
        assert _rate(call) and _rate(call) <= pace, call
        assert (_rate(call, "--min-rate") or 0) <= pace, call
        # nmap's own T0 waits five minutes between two probes: no scan would ever end
        assert "-T3" in toks and f"-T{timing}" not in toks
        if call["kind"] in ("services", "identity"):    # which --max-rate does not hold
            assert "--max-parallelism 4" in call["arguments"]


def test_the_default_timing_is_not_slowed_down(tmp_path, monkeypatch):
    ctx, net, _ = _full(tmp_path, monkeypatch, nmap_all_ports=True)
    assert all("-T4" in c["arguments"].split() for c in net.calls)
    assert "--max-parallelism" not in " ".join(c["arguments"] for c in net.calls)
    assert _rate(_wide(net)[0], "--min-rate") >= 800 and not ctx.store.annotation(
        "recon")["ports_left_out"]


def test_a_long_range_is_cut_at_a_gentle_timing_and_the_report_says_so(tmp_path, monkeypatch):
    ctx, net, _ = _full(tmp_path, monkeypatch, nmap_timing="2", nmap_all_ports=True)
    assert not _wide(net)
    probed = _probed_tcp(net.of("sweep")[0]["arguments"])
    assert set(portsets.top_tcp(1000)) <= probed and len(probed) < 1100
    said, = [f for f in ctx.store.findings() if f.title.startswith("Full port range left out")]
    assert said.title.endswith("at timing T2") and said.severity == "info"
    assert "at most 100 packets per second" in said.detail and "11 minutes" in said.detail
    assert "Choose T3 or faster" in said.detail
    rec = ctx.store.annotation("recon")
    assert rec["ports"] == "top-1000 ports" and rec["ports_left_out"] == said.detail
    run = ctx.store.to_dict()
    gaps = provenance.build_coverage(run, risk.grade_run(run)["hosts"])["gaps"]
    assert [g["text"] for g in gaps if g["key"] == "ports_left_out"] == [said.detail]
    seen = RunRecord(run)                                # and no comparison may count on it
    assert seen.port_checked("10.0.0.10", 32469, "tcp") is False
    assert seen.port_checked("10.0.0.10", 22, "tcp") is True


@pytest.mark.parametrize("cfg,ports", [
    (dict(nmap_all_ports=True), ("top", 1000)),
    (dict(nmap_top_ports=65535), ("top", 1000)),
    (dict(nmap_preset="deep"), ("top", 1000)),
    (dict(nmap_top_ports=5000), ("top", 5000)),                  # this one can be done
    (dict(nmap_port_spec="22,80"), ("custom", "22,80")),
    (dict(nmap_port_spec="1-65535"), ("custom", portsets.compress(portsets.top_tcp(1000)))),
    (dict(nmap_port_spec="20000-40000"), ("custom", portsets.compress(
        p for p in portsets.top_tcp(1000) if 20000 <= p <= 40000)))])
def test_which_ports_a_gentle_timing_checks(tmp_path, cfg, ports):
    gentle = make_ctx(tmp_path, nmap_timing="1", **cfg).config
    plan = recon_mod._resolve_plan(gentle, RANGE, True)
    assert plan["ports"] == ports and bool(plan["cut_from"]) == bool(recon_mod._cut_text(plan))
    normal = recon_mod._resolve_plan(make_ctx(tmp_path, **cfg).config, RANGE, True)
    assert plan["cut_from"] == (None if ports == normal["ports"] else normal["ports"])
    assert normal["cut_from"] is None


@pytest.mark.parametrize("cfg", [dict(nmap_all_ports=True), dict(nmap_top_ports=65535)])
def test_udp_alone_checks_the_same_short_list_at_every_timing(tmp_path, monkeypatch, cfg):
    """nmap never gets all 65535 UDP ports, and nothing says that it does."""
    probed, texts = set(), set()
    for timing in "0124":
        ctx, net, _ = _run(tmp_path / timing, monkeypatch, _lan_hosts(10),
                           {ip: {"udp": {53: _open("domain")}} for ip in (GW, "10.0.0.10")},
                           nmap_timing=timing, nmap_scan_type="udp", nmap_privileged=True, **cfg)
        probed.add(re.search(r" -p (\S+)", net.of("udp")[0]["arguments"]).group(1))
        rec = ctx.store.annotation("recon")
        shown = recon_mod.effective_recon(ctx.config, RANGE)
        texts |= {rec["ports"], shown["ports"]}
        assert not rec["ports_left_out"] and not shown["small_devices"]
        assert not [f for f in ctx.store.findings() if "left out at timing" in f.title]
    spec, = probed
    assert spec.startswith("U:") and recon_mod._custom_port_count(spec) == 80
    assert texts == {"80 most common UDP ports"}


@pytest.mark.parametrize("kind", ["services", "udp"])
def test_the_calls_of_a_gentle_scan_are_small_enough_for_their_time_limit(tmp_path, monkeypatch,
                                                                          kind):
    """All hosts of a call share one clock."""
    hosts = {f"10.0.0.{n}": {"tcp": {22: _open("ssh")}} for n in range(10, 22)}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 22)), {GW: {}, **hosts},
                       nmap_timing="0", nmap_privileged=True, nmap_fast=False,
                       nmap_top_ports=1000, nmap_scan_type="udp" if kind == "udp" else "syn")
    sizes = [len(c["hosts"].split()) for c in net.of(kind)]
    if kind == "services":
        assert sum(sizes) == 12 and max(sizes) <= 6
        return
    assert sum(sizes) == 13
    for call, size in zip(net.of("udp"), sizes):         # 1000 ports, asked up to three times
        limit = int(re.search(r"--host-timeout (\d+)s", call["arguments"]).group(1))
        assert "--top-ports 1000" in call["arguments"] and size * 3000 / 10 <= limit


def test_only_the_tcp_part_of_a_mixed_list_is_cut(tmp_path):
    cfg = make_ctx(tmp_path, nmap_timing="2", nmap_scan_type="syn,udp",
                   nmap_port_spec="T:1-65535,U:53,161").config
    kind, spec = recon_mod._resolve_plan(cfg, RANGE, True)["ports"]
    tcp, udp = recon_mod._split_port_spec(spec)
    assert kind == "custom" and udp == "53,161"
    assert set(portsets.expand(tcp)) == set(portsets.top_tcp(1000))


@pytest.mark.parametrize("timing,says", [
    ("0", "about 2 minutes of port checks per device, up to 7 minutes on one that stays silent"),
    ("1", "about 33 seconds of port checks per device, up to 2 minutes on one"),
    ("2", "about 10 seconds of port checks per device, up to 40 seconds on one"),
    ("3", ""), ("4", "")])
def test_the_launcher_shows_the_time_before_the_start(tmp_path, timing, says):
    cfg = make_ctx(tmp_path, nmap_timing=timing, nmap_all_ports=True, nmap_privileged=True).config
    shown = recon_mod.effective_recon(cfg, RANGE)
    cost = recon_mod.estimate_cost(cfg, RANGE)
    assert shown["gentle_time"].startswith(says) and bool(shown["gentle_time"]) == bool(says)
    assert (f"timing T{timing}: {shown['gentle_time']}" in cost["drivers"]) == bool(says)
    assert ("instead of all 65535 ports" in shown["ports"]) == bool(says)
    assert cost["category"] == ("slow" if timing == "2" else "very-slow")
    page = _estimate(tmp_path, 0, nmap_timing=timing, nmap_all_ports="1")["effective"]["readout"]
    assert (f"· T{timing} ({shown['gentle_time']}) ·" in page) == bool(says)
    assert (f"packets/s at timing T{timing}" in page) == bool(says)


def test_the_check_whether_devices_still_answer_keeps_the_pace_too(tmp_path, monkeypatch):
    hosts = {f"10.0.0.{10 + i}": {"tcp": {port: _open("x")}}
             for i, port in enumerate(portsets.top_tcp(10))}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), {GW: {}, **hosts},
                       nmap_timing="0", nmap_top_ports=5000, nmap_privileged=True,
                       nmap_identity=False)
    # ten hosts, ten ports and three retries take 40 s then, and nobody is silent before that
    checks = [c for c in net.calls if c["arguments"].endswith(
        "--max-retries 3 --max-rate 10 -T4 --host-timeout 40s")]
    assert len(checks) >= 2 and not net.of("health")
    assert ctx.store.annotation("recon")["stopped_answering"] == []


# --- the ceiling over Wi-Fi and the operator's own minimum -------------------------
@pytest.mark.parametrize("asked,floor,top", [(0, None, 800), (50, 50, 800), (800, 800, 800),
                                             (2000, 2000, 2000)])
def test_a_minimum_rate_raises_the_ceiling_only_above_it(tmp_path, monkeypatch, asked, floor,
                                                         top):
    _wifi(monkeypatch)
    hosts = {GW: {"tcp": {}}, **MANY}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), hosts,
                       nmap_min_rate=asked, nmap_all_ports=True, nmap_privileged=True,
                       nmap_identity=False)
    assert _wide(net) and {_rate(c) for c in net.of("sweep")} == {top}
    if floor is not None:
        assert {_rate(c, "--min-rate") for c in net.of("sweep")} == {floor}
    shown = recon_mod.effective_recon(ctx.config, RANGE)
    assert (shown["max_rate"], shown["max_rate_why"]) == (top, "over Wi-Fi")


@pytest.mark.parametrize("asked,top", [(0, 800), (50, 800), (2000, 2000)])
def test_the_ceiling_holds_in_a_single_nmap_call_too(tmp_path, monkeypatch, asked, top):
    _wifi(monkeypatch)
    cfg = make_ctx(tmp_path, nmap_min_rate=asked, nmap_top_ports=1000).config
    paced = recon_mod._paced(recon_mod._resolve_plan(cfg, RANGE, True))
    assert paced["max_rate"] == top and paced["min_rate"] == asked
    # the calls are cut for the rate that is certain, so none can run into its own timeout
    chunks = ReconNmap()._chunks({**paced, "ports": ("all", None)}, ("all", None),
                                 [f"10.0.0.{n}" for n in range(1, 24)], set(), set(), True, True)
    assert {c["max_rate"] for c in chunks} == {top}
    for c in chunks:
        assert len(c["hosts"]) == 1 or 65535 * len(c["hosts"]) / max(asked, 500) <= 241


# --- the estimate counts the ports that will really be checked ----------------------
@pytest.mark.parametrize("cfg,says", [
    (dict(nmap_all_ports=True), "all 65535 ports"),
    (dict(nmap_top_ports=65535), "all 65535 ports"),             # nmap's own list ends at 8300
    (dict(nmap_top_ports=65535, nmap_preset="quick"), "all 65535 ports"),
    (dict(nmap_port_spec="1-65535"), "ports 1-65535")])
def test_a_full_range_is_rated_very_slow_however_it_was_chosen(tmp_path, cfg, says):
    cost = recon_mod.estimate_cost(make_ctx(tmp_path, **cfg).config, RANGE)
    assert cost["category"] == "very-slow" and says in cost["drivers"]


def test_a_shorter_list_is_not(tmp_path):
    def cost(**cfg):
        return recon_mod.estimate_cost(make_ctx(tmp_path, **cfg).config, "10.0.0.5")
    assert cost(nmap_top_ports=100) == cost(nmap_port_spec="1-100") == cost()
    assert "top-5000 ports" in cost(nmap_top_ports=5000)["drivers"]
    # options that do not go together are refused at the start, not here
    assert cost(nmap_scan_type="syn,connect", nmap_privileged=True)["category"]


def _estimate(tmp_path, saved, **form):
    from core.config import Config
    (tmp_path / "workflows").mkdir(exist_ok=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "quick_recon: { steps: [red.recon_nmap] }\n")
    base = Config(root=tmp_path, nmap_top_ports=saved, nmap_privileged=True)
    form = {"profile": "quick", "nmap_top_ports": str(saved), **form}
    options = launcher.parse_options(base, "quick_recon", form)
    return launcher.global_estimate(base, "quick_recon", options, RANGE)


def test_the_page_says_why_a_quick_scan_checks_every_port(tmp_path):
    got = _estimate(tmp_path, 65535)
    note, = got["notes"]
    assert got["category"] == "very-slow" and got["effective"]["ports"] == "all 65535"
    assert '"Default top-ports" on the Settings page is 65535' in note
    assert "smaller number under \"Top ports\"" in note


@pytest.mark.parametrize("saved,form", [
    (0, {}), (1000, {}), (65535, {"nmap_top_ports": "100"}), (65535, {"nmap_port_spec": "22"}),
    (65535, {"nmap_all_ports": "1"}), (65535, {"nmap_ping_only": "1"}),
    (65535, {"nmap_timing": "2"}), (65535, {"profile": "standard"}),
    (0, {"nmap_top_ports": "65535"}), (65535, {"nmap_scan_type": "udp"})])
def test_and_only_when_the_saved_default_is_the_reason(tmp_path, saved, form):
    got = _estimate(tmp_path, saved, **form)
    assert got["effective"] and got["notes"] == []


def test_the_hosts_of_a_gentle_scan_are_all_reported(tmp_path, monkeypatch):
    ctx, net, _ = _full(tmp_path, monkeypatch, nmap_timing="0", nmap_all_ports=True)
    assert set(_assets(ctx)) == set(NET3)
    assert ctx.store.annotation("recon")["sweep_timed_out"] == []
