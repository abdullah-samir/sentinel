# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine v5 — the orchestrator and its enrichment chain.

What is pinned here: the chain's budget counts only the chain; the appliance and
broadcast addresses are never a target; a passively seen host costs one shared rescan
at most; nothing is enriched twice; Stop works inside the chain; every run is
finalized with a status; and what ran / did not run is saved with the run.
Everything is driven through run_workflow with stand-in modules: no scan, no network.
"""
from __future__ import annotations

import functools
import ipaddress
import json
import threading
from pathlib import Path

import pytest
import yaml

from core import orchestrator, readiness, registry
from core import scope as scope_mod
from core.config import Config
from core.correlate import CorrelationConfigError
from core.enrichment import (ALL_CATEGORIES, STEP_CATEGORIES, EnrichmentOptions,
                             options_for_profile, resolve_options)
from core.events import EventBus
from core.kb import KnowledgeBase, RunKB
from core.module import Manifest, Module
from core.triggers import (RUNAWAY_DEPTH, SKIP_LABELS, AddressFilter, TriggerConfigError,
                           TriggerGuardrails, TriggerTask, coalesce, edge_hosts,
                           is_lookup, load_rules, skip_category)

REPO = Path(__file__).resolve().parents[2]
NET = "10.0.0.0/24"
ME = "10.0.0.99"


class Clock:
    """A hand-wound clock for the chain budget."""

    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


class Lab:
    """Registers stand-in modules and runs workflows over them, recording each call as
    (module, target, port, mode). ``on`` gives a module a behaviour: f(ctx) -> None."""

    def __init__(self, tmp_path, monkeypatch):
        self.root, self.mp = tmp_path, monkeypatch
        self.calls = []
        self.unavailable = {}
        (tmp_path / "workflows").mkdir(parents=True, exist_ok=True)
        registry.discover()

    def on(self, name, behaviour=None, *, offensive=False):
        lab = self

        class _Double(Module):
            manifest = Manifest(name=name, category=name.split(".")[0], title=name,
                                description="stand-in", offensive=offensive)

            def is_available(self, ctx):
                why = lab.unavailable.get(name, "")
                return (not why, why)

            def run(self, ctx):
                tr = ctx.trigger or {}
                lab.calls.append((name, ctx.target, tr.get("port"),
                                  (tr.get("options") or {}).get("mode")))
                if behaviour is not None:
                    behaviour(ctx)

        self.mp.setitem(registry._REG, name, _Double)
        return self

    def rules(self, text):
        (self.root / "workflows" / "triggers.yaml").write_text(text, encoding="utf-8")
        return self

    def run(self, steps, target=NET, *, options=None, config=None, **kw):
        (self.root / "workflows" / "workflows.yaml").write_text(
            yaml.safe_dump({"flow": {"steps": steps}}), encoding="utf-8")
        cfg = Config(root=self.root)
        for k, v in (config or {}).items():
            setattr(cfg, k, v)
        kw.setdefault("run_id", "r1")
        return orchestrator.run_workflow("flow", target, config=cfg, options=options, **kw)

    def saved(self, run_id="r1"):
        return json.loads((self.root / "data" / "results" / f"{run_id}.json").read_text())

    def ran(self, name):
        return [c for c in self.calls if c[0] == name]


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {ME})
    monkeypatch.setattr(scope_mod, "_iface_networks", lambda: [("lan0", NET)])
    monkeypatch.setattr(orchestrator, "_resolve_host",
                        lambda name: pytest.fail(f"unexpected DNS lookup of {name}"))
    return Lab(tmp_path, monkeypatch)


def host(ctx, ip, *ports, **fields):
    ctx.store.add_asset(ip=ip, alive=True, open_ports=list(ports),
                        ports=[{"port": p, "proto": "tcp", "service": "http"} for p in ports],
                        **fields)


def heard(ctx, ip):
    """What a passive sensor records for an in-scope host."""
    ctx.kb.add_fact("host", {"ip": ip, "in_scope": True}, source_module="blue.sensor",
                    confidence=0.7)


def recon(*ips, ports=(80,)):
    """A stand-in recon: finds ``ips`` as a step, or whatever it was triggered on."""
    def _run(ctx):
        found = ctx.trigger["targets"] if ctx.trigger else ips
        for ip in found:
            host(ctx, ip, *ports)
        ctx.store.set("recon.hosts", sorted({*(ctx.store.get("recon.hosts") or []), *found}))
    return _run


def opts(*categories, tasks=50, depth=5, seconds=600):
    return EnrichmentOptions(profile="deep", enabled_categories=frozenset(categories),
                             max_depth=depth, max_total_tasks=tasks,
                             wall_clock_seconds=seconds)


PROBE_RULE = """
rules:
  - id: probe
    when: {kind: service}
    run: red.probe
    target_from: host
    port_from: port
"""

RESCAN_RULE = """
rules:
  - id: rescan
    when: {kind: host, match: {in_scope: {eq: true}}}
    run: red.recon_nmap
    target_from: ip
    batch: 16
    skip_covered: true
    max_fanout: 3
"""


# --------------------------------------------------------------------------- #
# 1. the time budget belongs to the chain
# --------------------------------------------------------------------------- #
def _with_clock(lab):
    clock = Clock()
    lab.mp.setattr(orchestrator, "TriggerGuardrails",
                   functools.partial(TriggerGuardrails, now_fn=clock))
    return clock


def test_a_slow_step_does_not_consume_the_chain_budget(lab):
    clock = _with_clock(lab)

    def slow(ctx):
        host(ctx, "10.0.0.5", 80)
        clock.t += 6000                              # recon took far longer than the budget
    lab.on("red.src", slow).on("red.probe").rules(PROBE_RULE)
    store = lab.run(["red.src"], options=opts(seconds=600))
    assert lab.ran("red.probe") == [("red.probe", "10.0.0.5", 80, None)]
    assert store.run.stats["chain"]["stopped_reason"] == ""
    assert store.run.stats["chain"]["seconds"] == 0


def test_chain_time_is_charged_across_steps_and_then_cuts(lab):
    clock = _with_clock(lab)
    lab.on("red.a", lambda ctx: host(ctx, "10.0.0.5", 80))
    lab.on("red.b", lambda ctx: host(ctx, "10.0.0.6", 80, 81))

    def probe(ctx):
        clock.t += 60
    lab.on("red.probe", probe).rules(PROBE_RULE)
    store = lab.run(["red.a", "red.b"], options=opts(seconds=100))
    chain = store.run.stats["chain"]
    # 60 s after step a, 60 s more after step b -> over 100 s, the third is cut
    assert [c[1:3] for c in lab.ran("red.probe")] == [("10.0.0.5", 80), ("10.0.0.6", 80)]
    assert chain["ran"] == 2 and chain["seconds"] == 120
    assert chain["skipped"] == {"time-budget": 1}
    assert "time budget" in chain["stopped_reason"] and "100" in chain["stopped_reason"]
    assert chain["not_run"] == [{"rule": "probe", "module": "red.probe",
                                 "target": "10.0.0.6", "port": 81, "reason": "time-budget"}]


def test_guard_clock_only_runs_inside_the_chain():
    clock = Clock()
    g = TriggerGuardrails(launch_target=NET, max_tasks=0, max_depth=0,
                          wall_clock_seconds=10, authorized_run=True, authorized_lab=True,
                          is_offensive=lambda n: False, now_fn=clock,
                          addresses=AddressFilter(own_addresses=set, connected_networks=list))
    clock.t += 1000
    with g.running():
        clock.t += 6
    clock.t += 1000
    assert g.chain_seconds == 6 and g.check_budget() == ""
    with g.running():
        clock.t += 5
        assert "chain_wall_clock_seconds" in g.check_budget()
    assert g.chain_seconds == 11


# --------------------------------------------------------------------------- #
# 2. what may be a target, and what a passively seen host costs
# --------------------------------------------------------------------------- #
def _filter(*networks, own=(ME,), connected=()):
    return AddressFilter(networks, own_addresses=lambda: own,
                         connected_networks=lambda: connected)


@pytest.mark.parametrize("address,category", [
    (ME, "own-address"), ("127.0.0.1", "own-address"), ("::1", "own-address"),
    ("10.0.0.0", "not-a-host"), ("10.0.0.255", "not-a-host"),
    ("224.0.0.251", "not-a-host"), ("255.255.255.255", "not-a-host"),
    ("0.0.0.0", "not-a-host"), ("ff02::fb", "not-a-host"), ("::", "not-a-host"),
])
def test_addresses_that_are_never_a_target(address, category):
    assert skip_category(_filter(NET).problem(address)) == category


def test_ordinary_addresses_and_names_are_fine():
    f = _filter(NET, "10.0.9.8/31", "10.0.9.7/32", "fd00::/64")
    for ok in ("10.0.0.1", "10.0.0.254", "10.0.9.8", "10.0.9.9", "10.0.9.7", "fd00::5",
               "nas.lab", ""):
        assert f.problem(ok) == ""


def test_edges_of_a_connected_network_inside_a_wider_scope():
    f = _filter("10.0.0.0/16", connected=("10.0.3.0/24",))
    assert f.problem("10.0.3.255") and f.problem("10.0.255.255")
    assert f.problem("10.0.4.255") == ""             # an ordinary host of the /16


@pytest.mark.parametrize("scope,connected,edges,hosts", [
    # where two entries adjoin or overlap there is no network boundary
    (["10.9.0.0/25", "10.9.0.128/25"], [], [0, 255], [127, 128]),
    (["10.9.0.0/24", "10.9.0.128/25"], [], [0, 255], [128]),
    # a subnet of its own has one, unless the scope lists that address by itself
    (["10.9.0.0/26"], [], [0, 63], [1, 62]),
    (["10.9.0.0/26", "10.9.0.63/32"], [], [0], [63]),
    # the connected network is a fact: a piece cut out of it begins with a plain host
    (["10.9.0.64/26"], ["10.9.0.0/24"], [0, 255], [64, 127]),
    (["10.9.0.0/25"], ["10.9.0.0/24"], [0], [127]),
    # ... and its own ends are no host, however the scope is written
    (["10.9.0.254/31", "10.9.0.255/32"], ["10.9.0.0/24"], [255], [254]),
])
def test_a_network_boundary_is_not_where_a_scope_was_cut(scope, connected, edges, hosts):
    f = _filter(*scope, own=(), connected=connected)
    assert [n for n in edges if not f.problem(f"10.9.0.{n}")] == []
    assert [n for n in hosts if f.problem(f"10.9.0.{n}")] == []
    # core.scope.in_scope judges entry by entry: with edge_hosts it agrees
    full = scope + edge_hosts(scope, connected)
    assert all(scope_mod.in_scope(f"10.9.0.{n}", full) for n in hosts)


def test_an_ordinary_scope_gets_no_extra_entries():
    for scope in ([], ["nas.lab"], ["10.0.0.5/32"], ["10.0.0.0/24", "10.9.0.0/16"],
                  ["fd00::/64"], ["10.0.0.0/25", "10.0.0.127/32"]):
        assert edge_hosts(scope, [NET]) == []


def test_a_failed_interface_lookup_never_drops_real_hosts():
    def boom():
        raise OSError("no ip tool")
    f = AddressFilter([NET], own_addresses=boom, connected_networks=boom)
    assert f.problem("10.0.0.5") == "" and f.problem("10.0.0.255")


def test_guard_rejects_own_and_broadcast_even_in_scope():
    g = TriggerGuardrails(launch_target=NET, max_tasks=0, max_depth=0, wall_clock_seconds=0,
                          authorized_run=True, authorized_lab=True,
                          is_offensive=lambda n: False, scope=[NET], addresses=_filter(NET))

    def task(t):
        return TriggerTask(rule_id="r", module="red.x", target=t, port=1, options={}, depth=1)
    assert g.check(task("10.0.0.5"))[0] is True
    for bad in (ME, "10.0.0.0", "10.0.0.255"):
        assert g.check(task(bad))[0] is False
    assert "scope-lock" in g.check(task("10.9.9.9"))[1]


def test_facts_about_the_appliance_or_broadcast_reach_no_module(lab):
    """A sensor hears everything on the wire. The batch steps read their targets from
    the KB, so such facts must not get in there either."""
    seen = []

    def sensor(ctx):
        for ip in (ME, "10.0.0.255", "10.0.0.5"):
            heard(ctx, ip)
            ctx.kb.add_fact("service", {"host": ip, "port": 80, "in_scope": True},
                            source_module="blue.sensor")
    lab.on("blue.sensor", sensor)
    lab.on("red.later", lambda ctx: seen.extend(
        f.attributes.get("ip") or f.attributes.get("host") for f in ctx.kb.get_facts()
        if f.kind in ("host", "service")))
    lab.on("red.recon_nmap", recon()).on("red.probe")
    lab.rules(PROBE_RULE + RESCAN_RULE.replace("\nrules:\n", ""))
    lab.run(["blue.sensor", "red.later"], options=opts())
    assert set(seen) == {"10.0.0.5"}
    assert {c[1] for c in lab.calls if c[0] in ("red.recon_nmap", "red.probe")} == {"10.0.0.5"}


def test_run_kb_without_a_filter_stores_everything(tmp_path):
    with KnowledgeBase(tmp_path / "kb.sqlite") as kb:
        plain, picky = RunKB(kb, "a"), RunKB(kb, "b", ignore=lambda a: a == ME)
        for r in (plain, picky):
            r.add_fact("host", {"ip": ME}, source_module="m")
            r.add_fact("observation", {"type": "x", "hash": "1", "target": ME})
        assert len(plain.get_facts("host")) == 1
        assert picky.get_facts("host") == [] and len(picky.get_facts("observation")) == 1


def test_a_fact_says_whether_its_host_is_inside_this_runs_scope(tmp_path):
    """Recon's facts carry no marker and a sensor's marker follows its own setting; what
    a module reads is the run's answer. What the rules match on stays as recorded."""
    with KnowledgeBase(tmp_path / "kb.sqlite") as kb:
        run = RunKB(kb, "a", in_scope=lambda a: a == "10.0.0.5")
        run.add_fact("service", {"host": "10.0.0.5", "port": 80})
        run.add_fact("host", {"ip": "10.0.0.6", "in_scope": True})
        run.add_fact("observation", {"type": "x", "hash": "1", "target": "10.0.0.5"})
        read = {f.kind: f.attributes.get("in_scope") for f in run.get_facts()}
        assert read == {"service": True, "host": False, "observation": None}
        assert [f.attributes["in_scope"] for f in run.facts_since(0)[:2]] == [True, False]
        assert "in_scope" not in kb.get_facts("a", "service")[0].attributes
        plain = RunKB(kb, "a").get_facts("host")[0]
        assert plain.attributes["in_scope"] is True       # no boundary given: as recorded


def test_hosts_recon_covered_are_not_rescanned(lab):
    lab.on("red.recon_nmap", recon("10.0.0.1", "10.0.0.2"))
    lab.on("blue.sensor", lambda ctx: [heard(ctx, ip) for ip in ("10.0.0.1", "10.0.0.2")])
    lab.rules(RESCAN_RULE)
    store = lab.run(["red.recon_nmap", "blue.sensor"], options=opts())
    assert len(lab.ran("red.recon_nmap")) == 1       # the step itself, no rescan
    assert store.run.stats["chain"]["skipped"] == {"already-scanned": 2}


def test_a_host_discovery_recorded_counts_as_covered(lab):
    """recon.hosts is published at the end of recon; a host it only discovered (it
    never answered the port scan) carries the evidence on its asset."""
    lab.on("red.recon_nmap", lambda ctx: ctx.store.add_asset(
        ip="10.0.0.7", alive=True, discovered_by=["arp-sweep"]))
    lab.on("blue.sensor", lambda ctx: heard(ctx, "10.0.0.7"))
    lab.rules(RESCAN_RULE)
    lab.run(["red.recon_nmap", "blue.sensor"], options=opts())
    assert len(lab.ran("red.recon_nmap")) == 1


def test_new_hosts_share_one_rescan_in_numeric_order(lab):
    new = ["10.0.0.10", "10.0.0.2", "10.0.0.33"]
    lab.on("red.recon_nmap", recon("10.0.0.1"))
    lab.on("blue.sensor", lambda ctx: [heard(ctx, ip) for ip in ["10.0.0.1", *new]])
    lab.rules(RESCAN_RULE)
    store = lab.run(["red.recon_nmap", "blue.sensor"], options=opts())
    assert [c[1] for c in lab.ran("red.recon_nmap")] == [
        NET, "10.0.0.2 10.0.0.10 10.0.0.33"]
    assert store.run.stats["chain"]["ran"] == 1


@pytest.mark.parametrize("tasks", [50, 0])           # 0 = uncapped: still bounded
def test_the_number_of_rescans_is_bounded_and_the_rest_is_named(lab, tasks):
    ips = [f"10.0.0.{n}" for n in range(1, 61)]
    lab.on("red.recon_nmap", recon())
    lab.on("blue.sensor", lambda ctx: [heard(ctx, ip) for ip in ips])
    lab.rules(RESCAN_RULE)
    store = lab.run(["blue.sensor"], options=opts(tasks=tasks))
    batches = [c[1].split() for c in lab.ran("red.recon_nmap")]
    assert [len(b) for b in batches] == [16, 16, 16]
    chain = store.run.stats["chain"]
    assert chain["skipped"] == {"fanout-limit": 12} and chain["not_run_total"] == 12
    assert [r["target"] for r in chain["not_run"]] == ips[48:]
    cut = [f for f in store.findings() if f.title.startswith("Enrichment cut short")]
    assert len(cut) == 1 and "10.0.0.60" in cut[0].detail


def test_uncapped_run_lifts_the_ordinary_fanout_cap(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", *range(1, 9))).on("red.probe")
    lab.rules(PROBE_RULE + "    max_fanout: 3\n")
    lab.run(["red.src"], options=opts(tasks=0, seconds=0))
    assert len(lab.ran("red.probe")) == 8
    lab.calls.clear()
    lab.run(["red.src"], options=opts(tasks=50), run_id="r2")
    assert len(lab.ran("red.probe")) == 3


def test_coalesce_keeps_a_single_host_task_plain():
    def t(ip):
        return TriggerTask(rule_id="r", module="m", target=ip, port=None, options={"a": 1},
                           depth=2, fact_key=ip)
    assert coalesce([t("10.0.0.5")]).target == "10.0.0.5"
    both = coalesce([t("10.0.0.12"), t("10.0.0.5")])
    assert both.hosts() == ["10.0.0.5", "10.0.0.12"] and both.depth == 2
    assert {i[1] for i in both.identities()} == {"10.0.0.5", "10.0.0.12"}


@pytest.mark.parametrize("extra", ["batch: -1", "batch: true", "batch: many",
                                   "skip_covered: 3"])
def test_bad_batch_options_fail_at_load(tmp_path, extra):
    p = tmp_path / "t.yaml"
    p.write_text(PROBE_RULE + f"    {extra}\n", encoding="utf-8")
    with pytest.raises(TriggerConfigError):
        load_rules(Config(root=tmp_path), {"red.probe"}, path=p)


# --------------------------------------------------------------------------- #
# 3. dedup sees the mode; chains still end
# --------------------------------------------------------------------------- #
def _shipped_rules(lab):
    lab.rules((REPO / "workflows" / "triggers.yaml").read_text(encoding="utf-8"))
    return lab


def test_shipped_mode_rules_both_fire(lab):
    def src(ctx):
        ctx.store.add_asset(ip="10.0.0.5", alive=True, mac="02:00:00:00:00:05",
                            os_guess="Linux 5.x")
        ctx.kb.add_fact("vuln", {"host": "10.0.0.5", "port": 80, "cve": "CVE-2020-0001"},
                        source_module="red.src")
    _shipped_rules(lab).on("red.src", src)
    for m in ("red.cve_verify", "blue.device_enrich", "red.name_discovery"):
        lab.on(m)
    lab.run(["red.src"], options=opts("cve_verify", "exploit_lookup", "device_enrich"))
    assert {c[3] for c in lab.ran("red.cve_verify")} == {"verify", "exploit"}
    assert len(lab.ran("blue.device_enrich")) == 1
    assert len(lab.calls) == 1 + 3                   # each exactly once


def test_same_module_same_options_is_still_a_duplicate(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe")
    lab.rules(PROBE_RULE + PROBE_RULE.replace("\nrules:\n", "").replace("probe\n    when",
                                                                         "probe2\n    when"))
    store = lab.run(["red.src"], options=opts())
    assert len(lab.ran("red.probe")) == 1
    assert store.run.stats["chain"]["skipped"] == {"dedup": 1}


def test_a_module_inventing_facts_forever_is_ended_on_an_uncapped_run(lab):
    def inventive(ctx):
        ctx.kb.add_fact("service", {"host": ctx.target, "proto": "tcp",
                                    "port": 1000 + ctx.trigger["depth"]})
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe", inventive)
    lab.rules(PROBE_RULE)
    store = lab.run(["red.src"], options=options_for_profile("max"))
    assert len(lab.ran("red.probe")) == RUNAWAY_DEPTH
    assert store.run.stats["chain"]["skipped"] == {"depth-limit": 1}


def test_a_cve_candidate_earns_a_deeper_chain(lab):
    """Under adaptive depth a host needs a signal to go past two hops. Requiring a
    VERIFIED vuln would be circular: verification itself is the third hop."""
    def probe(ctx):
        depth = ctx.trigger["depth"]
        if ctx.target == "10.0.0.5" and depth == 1:
            ctx.kb.add_fact("vuln", {"host": ctx.target, "port": 1, "cve": "CVE-2020-0001"})
        ctx.kb.add_fact("service", {"host": ctx.target, "proto": "tcp", "port": 1000 + depth})
    lab.on("red.src", lambda ctx: [host(ctx, "10.0.0.5", 80), host(ctx, "10.0.0.6", 80)])
    lab.on("red.probe", probe).rules(PROBE_RULE)
    store = lab.run(["red.src"], options=opts("fixpoint_loop", "adaptive_depth", depth=4))
    hops = {ip: len([c for c in lab.ran("red.probe") if c[1] == ip])
            for ip in ("10.0.0.5", "10.0.0.6")}
    assert hops == {"10.0.0.5": 4, "10.0.0.6": 2}
    assert store.run.stats["chain"]["skipped"] == {"adaptive-depth": 1, "depth-limit": 1}


# --------------------------------------------------------------------------- #
# 4. Stop
# --------------------------------------------------------------------------- #
def test_stop_ends_the_chain_between_tasks_even_in_the_last_step(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81, 82)).on("red.probe")
    lab.rules(PROBE_RULE)
    store = lab.run(["red.src"], options=opts(),
                    should_stop=lambda: len(lab.ran("red.probe")) >= 1)
    assert len(lab.ran("red.probe")) == 1
    stats = store.run.stats
    assert stats["status"] == "stopped" and "red.src" in stats["status_reason"]
    assert stats["chain"]["skipped"] == {"stopped": 2}
    titles = [f.title for f in store.findings()]
    assert titles.count("Run stopped by operator") == 1
    assert len([t for t in titles if t.startswith("Enrichment cut short")]) == 1


def test_a_module_can_poll_should_stop(lab):
    state = {"stop": False, "polls": []}

    def long_module(ctx):
        state["polls"].append(ctx.should_stop())
        state["stop"] = True
        state["polls"].append(ctx.should_stop())
        state["stop"] = False
        state["polls"].append(ctx.should_stop())      # sticky: a stop is a stop
    lab.on("red.long", long_module).on("red.next").rules("rules: []")
    store = lab.run(["red.long", "red.next"], should_stop=lambda: state["stop"])
    assert state["polls"] == [False, True, True]
    assert lab.ran("red.next") == []
    assert store.run.stats["status"] == "stopped"
    assert [(s["module"], s["status"]) for s in store.run.stats["steps"]] == [
        ("red.long", "ran"), ("red.next", "not_run")]


def test_a_step_stopped_half_way_did_only_the_hosts_it_reports_on(lab):
    pressed = []

    def batch(ctx):
        for ip in ("10.0.0.5", "10.0.0.6", "10.0.0.7"):
            if ctx.should_stop():
                return
            ctx.store.add_finding(module="red.probe", type="p", severity="info",
                                  target=ip, title="checked")
            pressed.append(True)
    lab.on("red.src", lambda ctx: [host(ctx, f"10.0.0.{n}", 80) for n in (5, 6, 7)])
    lab.on("red.probe", batch).rules(PROBE_RULE)
    store = lab.run(["red.src", "red.probe"], options=opts(), should_stop=lambda: bool(pressed))
    chain = store.run.stats["chain"]
    assert chain["left_to_steps"] == 1 and chain["ran"] == 0
    assert [r["target"] for r in chain["not_run"]] == ["10.0.0.6", "10.0.0.7"]
    assert chain["skipped"] == {"stopped": 2} and store.run.stats["status"] == "stopped"


def test_should_stop_defaults_to_never_and_survives_a_broken_predicate(lab):
    seen = []
    lab.on("red.a", lambda ctx: seen.append(ctx.should_stop())).rules("rules: []")
    lab.run(["red.a"])

    def broken():
        raise RuntimeError("no such run")
    store = lab.run(["red.a"], should_stop=broken, run_id="r2")
    assert seen == [False, False] and store.run.stats["status"] == "complete"


def test_low_resources_in_the_chain_stop_the_run(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81)).on("red.probe")
    lab.rules(PROBE_RULE)
    lab.mp.setattr(orchestrator, "_resource_stop", lambda cfg: (
        "device self-preservation: free disk 1 B below floor" if lab.ran("red.probe") else ""))
    store = lab.run(["red.src"], options=opts())
    assert len(lab.ran("red.probe")) == 1
    assert store.run.stats["status"] == "stopped"
    assert "free disk" in store.run.stats["status_reason"]
    assert store.run.stats["chain"]["skipped"] == {"low-resources": 1}


# --------------------------------------------------------------------------- #
# 5. every run is finalized
# --------------------------------------------------------------------------- #
def test_complete_run_status(lab):
    lab.on("red.a", lambda ctx: host(ctx, "10.0.0.5", 80)).rules("rules: []")
    lab.run(["red.a"])
    saved = lab.saved()
    assert saved["finished_at"] and saved["stats"]["status"] == "complete"
    assert saved["stats"]["status_reason"] == "" and saved["stats"]["hosts_up"] == 1


@pytest.mark.parametrize("error,status", [(KeyboardInterrupt(), "stopped"),
                                          (SystemExit(3), "error")])
def test_an_abort_inside_a_module_is_finalized_and_reraised(lab, error, status):
    def dies(ctx):
        host(ctx, "10.0.0.5", 80)
        ctx.store.add_finding(**_note("red.b", "open_service"))
        raise error
    lab.on("red.a").on("red.b", dies).on("red.c").rules("rules: []")
    with pytest.raises(type(error)):
        lab.run(["red.a", "red.b", "red.c"])
    saved = lab.saved()
    assert saved["finished_at"] and saved["stats"]["status"] == status
    assert saved["stats"]["status_reason"] and saved["stats"]["findings_by_severity"]
    assert [a["ip"] for a in saved["assets"]] == ["10.0.0.5"]       # kept what it had
    # the step it died in, with what that had done by then, and the one it never came to
    assert [(s["status"], s["assets"], s["findings"]) for s in saved["stats"]["steps"]] == [
        ("ran", 0, 0), ("error", 1, 1), ("not_run", 0, 0)]


def test_the_saved_file_says_which_step_is_running(lab):
    """That is all there is to go by after a power cut."""
    seen = {}
    lab.on("red.a").on("red.b", lambda ctx: seen.update(lab.saved())).on("red.c")
    lab.rules("rules: []").run(["red.a", "red.b", "red.c"])
    assert [(s["module"], s["status"]) for s in seen["stats"]["steps"]] == [
        ("red.a", "ran"), ("red.b", "running")]
    assert not seen["finished_at"] and "status" not in seen["stats"]


def test_ctrl_c_inside_the_chain_leaves_a_complete_record(lab):
    """The follow-up under way, the ones behind it, the work left to a later step and
    that step itself: all of it is named, none of it looks done."""
    def probe(ctx):
        if len(lab.ran("red.probe")) == 2:
            raise KeyboardInterrupt
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81, 82, 83)).on("red.probe", probe)
    lab.on("red.late").rules(PROBE_RULE + PROBE_RULE.replace("\nrules:\n", "")
                             .replace("probe", "late"))
    with pytest.raises(KeyboardInterrupt):
        lab.run(["red.src", "red.late"], options=opts())
    saved = lab.saved()
    stats, chain = saved["stats"], saved["stats"]["chain"]
    assert stats["status"] == "stopped" and saved["finished_at"]
    assert [(s["module"], s["status"], s["triggered"]) for s in stats["steps"]] == [
        ("red.src", "ran", 1), ("red.late", "not_run", 0)]
    assert chain["ran"] == 1 and chain["left_to_steps"] == 0
    assert sorted((r["module"], r["port"]) for r in chain["not_run"]) == [
        ("red.late", 80), ("red.late", 81), ("red.late", 82), ("red.late", 83),
        ("red.probe", 81), ("red.probe", 82), ("red.probe", 83)]
    assert chain["skipped"] == {"stopped": 7} and chain["not_run_total"] == 7
    assert chain["stopped_reason"] == SKIP_LABELS["stopped"]
    cut = [f for f in saved["findings"] if f["title"].startswith("Enrichment cut short")]
    assert len(cut) == 1 and "10.0.0.5:81" in cut[0]["detail"]


def test_ctrl_c_while_a_follow_up_is_decided_on_loses_none(lab):
    """Taking a decision may run a command (which addresses are ours?), so Ctrl-C can
    land there: after the task came up, before it ran or was entered anywhere."""
    asked = []

    def local_ips():
        asked.append(1)
        if len(asked) == 2:                              # 1: the facts, 2: the first task
            raise KeyboardInterrupt
        return {ME}
    lab.mp.setattr(scope_mod, "local_ips", local_ips)
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81)).on("red.probe")
    lab.rules(PROBE_RULE)
    with pytest.raises(KeyboardInterrupt):
        lab.run(["red.src"], options=opts())
    assert lab.ran("red.probe") == []
    assert [r["port"] for r in lab.saved()["stats"]["chain"]["not_run"]] == [80, 81]


def test_a_crash_inside_a_batch_names_every_host_that_was_waiting(lab):
    def dies(ctx):
        raise SystemExit(3)
    lab.on("blue.sensor", lambda ctx: [heard(ctx, f"10.0.0.{n}") for n in range(1, 21)])
    lab.on("red.recon_nmap", dies).rules(RESCAN_RULE)
    with pytest.raises(SystemExit):
        lab.run(["blue.sensor"], options=opts())
    chain = lab.saved()["stats"]["chain"]
    assert [r["target"] for r in chain["not_run"]] == [f"10.0.0.{n}" for n in range(1, 21)]
    assert chain["skipped"] == {"run-ended": 20} and lab.saved()["stats"]["status"] == "error"
    assert chain["stopped_reason"] == SKIP_LABELS["run-ended"]


@pytest.mark.parametrize("trouble", [RuntimeError("x"), KeyboardInterrupt()])
@pytest.mark.parametrize("where", ["ledger", "save"])
def test_a_run_is_finalized_whatever_happens_while_wrapping_up(lab, where, trouble):
    """KeyboardInterrupt: an impatient operator presses Ctrl-C twice."""
    from core.store import Store
    real, due = Store.save, []

    def once(place):
        if place == where and due:
            raise due.pop()

    def dies(ctx):
        due.append(trouble)
        raise SystemExit(3)
    lab.mp.setattr(orchestrator._Chain, "finish", lambda self, reason="": once("ledger"))
    lab.mp.setattr(Store, "save", lambda self: (once("save"), real(self)))
    lab.on("red.a", dies).rules("rules: []")
    with pytest.raises(BaseException) as raised:
        lab.run(["red.a"])
    assert raised.type is SystemExit                     # the first error, not the second
    assert not due and lab.saved()["finished_at"]
    assert lab.saved()["stats"]["status"] == "error"


def test_a_failure_after_the_steps_is_finalized_and_reraised(lab):
    lab.on("red.a", lambda ctx: host(ctx, "10.0.0.5", 80)).rules("rules: []")

    def bad(ctx):
        raise CorrelationConfigError("rule 'x' is broken")
    lab.mp.setattr(orchestrator, "run_correlation", bad)
    with pytest.raises(CorrelationConfigError):
        lab.run(["red.a"])
    saved = lab.saved()
    assert saved["finished_at"] and saved["stats"]["status"] == "error"
    assert "rule 'x' is broken" in saved["stats"]["status_reason"]
    assert saved["stats"]["hosts_up"] == 1


def test_a_malformed_correlation_file_fails_before_the_first_step(lab):
    lab.on("red.a").rules("rules: []")
    (lab.root / "workflows" / "correlations.yaml").write_text("rules: {a: 1}")
    with pytest.raises(CorrelationConfigError):
        lab.run(["red.a"])
    assert lab.calls == [] and not (lab.root / "data" / "results" / "r1.json").exists()


def test_a_crashing_module_does_not_end_the_run(lab):
    def dies(ctx):
        raise ValueError("boom")
    lab.on("red.a", dies).on("red.b").rules("rules: []")
    store = lab.run(["red.a", "red.b"])
    assert store.run.stats["status"] == "complete"
    row = store.run.stats["steps"][0]
    assert row["status"] == "error" and row["reason"] == "boom" and row["findings"] == 1
    assert lab.ran("red.b")


def test_an_unserialisable_record_costs_neither_the_step_nor_the_run(lab):
    lab.on("red.a", lambda ctx: ctx.store.add_asset(
        ip="10.0.0.5", alive=True, extra={"by": {("tcp", 80): "x"}}))
    lab.on("red.b", lambda ctx: host(ctx, "10.0.0.6", 22)).rules("rules: []")
    lab.run(["red.a", "red.b"])
    saved = lab.saved()
    assert [a["ip"] for a in saved["assets"]] == ["10.0.0.5", "10.0.0.6"]
    assert list(saved["assets"][0]["extra"]["by"].values()) == ["x"]
    assert saved["stats"]["status"] == "complete"


def test_a_failed_checkpoint_does_not_lose_the_run(lab):
    from core.store import Store
    real, fails = Store.save, {"left": 0}

    def flaky(self):
        if fails["left"]:
            fails["left"] -= 1
            raise OSError("disk hiccup")
        return real(self)
    lab.mp.setattr(Store, "save", flaky)
    lab.on("red.a", lambda ctx: fails.update(left=1) or host(ctx, "10.0.0.5", 80))
    lab.on("red.b").rules("rules: []")
    lab.run(["red.a", "red.b"])
    assert lab.ran("red.b") and lab.saved()["assets"][0]["ip"] == "10.0.0.5"


# --------------------------------------------------------------------------- #
# 6. the record of what happened
# --------------------------------------------------------------------------- #
def test_step_and_chain_record(lab):
    def src(ctx):
        host(ctx, "10.0.0.5", 80, 81)
        ctx.store.add_finding(module="red.src", type="open", severity="low",
                              target="10.0.0.5", title="t")

    def own_skip(ctx):
        ctx.store.add_finding(module="red.idle", type="skipped", severity="info",
                              target=NET, title="Idle skipped", detail="skipped: no input")

    def own_error(ctx):
        ctx.store.add_finding(module="red.bad", type="module_error", severity="low",
                              target=NET, title="Bad failed", detail="tool exited 1")
    lab.on("red.src", src).on("red.idle", own_skip).on("red.bad", own_error).on("red.gone")
    lab.on("red.off", offensive=True)
    lab.on("red.probe", lambda ctx: ctx.store.add_finding(
        module="red.probe", type="p", severity="info", target=ctx.target,
        title=f"p{ctx.trigger['port']}"))
    lab.unavailable["red.gone"] = "tool not installed"
    lab.rules(PROBE_RULE)
    store = lab.run(["red.src", "red.idle", "red.bad", "red.gone", "red.off", "red.nope"],
                    options=opts(), config={"authorized_lab": False})
    stats = lab.saved()["stats"]
    rows = {r["module"]: r for r in stats["steps"]}
    assert len(stats["steps"]) == 6
    assert set(rows["red.src"]) == {"module", "status", "reason", "seconds", "findings",
                                    "assets", "triggered", "chain_seconds"}
    assert (rows["red.src"]["findings"], rows["red.src"]["assets"],
            rows["red.src"]["triggered"]) == (1, 1, 2)
    assert {m: (r["status"], r["reason"]) for m, r in rows.items() if m != "red.off"} == {
        "red.src": ("ran", ""), "red.idle": ("skipped", "no input"),
        "red.bad": ("error", "tool exited 1"),
        "red.gone": ("skipped", "tool not installed"),
        "red.nope": ("skipped", "not a registered module")}
    assert rows["red.off"]["status"] == "refused"
    chain = stats["chain"]
    assert chain["enabled"] is True and chain["ran"] == 2 and chain["skipped"] == {}
    assert chain["by_rule"] == {"probe": 2} and chain["rules"]["probe"]["findings"] == 2
    assert chain["stopped_reason"] == "" and chain["not_run"] == []
    assert [(t["target"], t["port"], t["status"]) for t in chain["tasks"]] == [
        ("10.0.0.5", 80, "ran"), ("10.0.0.5", 81, "ran")]
    assert not [f for f in store.findings() if "Enrichment cut short" in f.title]


def _note(module, ftype, target="10.0.0.5", tags=(), **kw):
    return dict(module=module, type=ftype, severity="info", target=target,
                title=kw.pop("title", ftype), tags=list(tags), **kw)


@pytest.mark.parametrize("findings,left,status,reason", [
    # nothing but its own error: it failed
    ([_note("red.a", "module_error", detail="nmap died")], "", "error", "nmap died"),
    ([_note("red.a", "module_error", detail="nmap died"),
      _note("red.a", "module_status", title="how far it got")], "", "error", "nmap died"),
    ([_note("red.a", "capture_error", detail="no interface")], "", "error", "no interface"),
    ([_note("red.a", "module_error", detail=ValueError("x"))], "", "error", "x"),
    # an error on one host of several, next to results
    ([_note("red.a", "nse_info"), _note("red.a", "module_error", detail="nmap died")],
     "", "ran", "1 error: nmap died"),
    ([_note("red.a", "module_error", target=f"10.0.0.{n}", detail="nmap died")
      for n in (5, 6)], "asset", "ran", "2 errors: nmap died"),
    # a finding of the run about another module says nothing about this one
    ([_note("red.b", "module_error", detail="other")], "", "ran", ""),
    # it declined, and says why (some modules mark that by a tag only)
    ([_note("red.a", "skipped", detail="skipped: no input"),
      _note("red.a", "refused", detail="not allowed")], "", "skipped", "no input"),
    ([_note("red.a", "module_status", tags=["skipped"], detail="no database")],
     "", "skipped", "no database"),
    # a limit cut it short, or one service did not answer: that is no skipped module,
    # also when the services it did look at were clean and only facts tell of them
    ([_note("red.a", "skipped", detail="skipped: 80/tcp timed out"), _note("red.a", "nse_info"),
      _note("red.a", "skipped", detail="skipped: 300 requests used", target="10.0.0.6")],
     "", "ran", "partly skipped: 300 requests used"),
    ([_note("red.a", "skipped", detail="skipped: 80/tcp timed out")],
     "fact", "ran", "partly skipped: 80/tcp timed out"),
])
def test_what_a_step_reports_about_itself_decides_its_row(lab, findings, left, status, reason):
    def step(ctx):
        for f in findings:
            ctx.store.add_finding(**f)
        if left == "asset":
            host(ctx, "10.0.0.9", 80)
        if left == "fact":
            ctx.kb.add_fact("web_app", {"host": "10.0.0.9", "port": 80, "status": 200})
    lab.on("red.a", step).rules("rules: []")
    row = lab.run(["red.a"]).run.stats["steps"][0]
    assert (row["status"], row["reason"]) == (status, reason)


@pytest.mark.parametrize("learned,status", [(False, "error"), (True, "ran")])
def test_a_follow_up_that_reports_its_own_failure_is_recorded_as_one(lab, learned, status):
    def probe(ctx):
        ctx.store.add_finding(**_note("red.probe", "module_error", detail="tool exited 1"))
        if learned:
            ctx.kb.add_fact("web_app", {"host": ctx.target, "port": 80, "status": 200})
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe", probe)
    chain = lab.rules(PROBE_RULE).run(["red.src"], options=opts()).run.stats["chain"]
    assert [t["status"] for t in chain["tasks"]] == [status]


def test_one_finding_names_what_a_task_budget_left_out(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81, 82)).on("red.probe")
    lab.rules(PROBE_RULE + PROBE_RULE.replace("\nrules:\n", "").replace("probe\n    when",
                                                                         "probe2\n    when"))
    store = lab.run(["red.src"], options=opts(tasks=1))
    chain = store.run.stats["chain"]
    # two rules ask for the same three checks: what is left out is counted once
    assert chain["ran"] == 1 and chain["not_run_total"] == 2
    assert chain["skipped"] == {"dedup": 3, "task-budget": 2}
    cut = [f for f in store.findings() if f.title.startswith("Enrichment cut short")]
    assert len(cut) == 1
    assert cut[0].severity == "info" and cut[0].type == "module_status"
    assert "10.0.0.5:81" in cut[0].detail and "10.0.0.5:82" in cut[0].detail
    assert "10.0.0.5:80" not in cut[0].detail
    assert store.run.stats["status"] == "complete"       # the run itself did finish


def test_triggers_off_still_records_an_empty_chain(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe").rules(PROBE_RULE)
    store = lab.run(["red.src"], config={"triggers_enabled": False})
    chain = store.run.stats["chain"]
    assert chain["enabled"] is False and chain["ran"] == 0 and lab.ran("red.probe") == []


def test_an_unavailable_follow_up_is_reported_once(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81, 82)).on("red.probe")
    lab.unavailable["red.probe"] = "tool missing"
    lab.rules(PROBE_RULE)
    store = lab.run(["red.src"], options=opts())
    assert len([f for f in store.findings() if f.module == "red.probe"]) == 1
    assert store.run.stats["chain"]["skipped"] == {"module-unavailable": 3}
    assert store.run.stats["chain"]["ran"] == 0


def test_a_module_that_cannot_run_costs_the_others_no_budget(lab):
    asked = []
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81, 82)).on("red.probe").on("red.aa")
    lab.mp.setattr(registry._REG["red.aa"], "is_available",
                   lambda self, ctx: asked.append(1) or (False, "tool missing"))
    lab.rules(PROBE_RULE.replace("probe", "aa") + PROBE_RULE.replace("\nrules:\n", ""))
    chain = lab.run(["red.src"], options=opts(tasks=3)).run.stats["chain"]
    assert len(lab.ran("red.probe")) == 3 and chain["ran"] == 3
    assert chain["skipped"] == {"module-unavailable": 3} and chain["stopped_reason"] == ""
    assert len(asked) == 1


def test_trigger_done_event_carries_the_cost(lab):
    bus, done = EventBus(), []
    bus.subscribe("trigger_done", lambda t, p: done.append(p))
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe").rules(PROBE_RULE)
    lab.run(["red.src"], options=opts(), events=bus)
    assert len(done) == 1
    assert done[0]["module"] == "red.probe" and done[0]["status"] == "ran"
    assert done[0]["seconds"] >= 0


# --------------------------------------------------------------------------- #
# 7. nothing is enriched twice; order
# --------------------------------------------------------------------------- #
def test_a_follow_up_is_left_to_a_later_step(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe")
    lab.on("red.late", lambda ctx: host(ctx, "10.0.0.6", 81)).rules(PROBE_RULE)
    store = lab.run(["red.src", "red.probe", "red.late"], options=opts())
    # the step handled .5; the host found afterwards is still followed up
    assert [c[1:3] for c in lab.ran("red.probe")] == [(NET, None), ("10.0.0.6", 81)]
    chain = store.run.stats["chain"]
    assert chain["left_to_steps"] == 1 and chain["ran"] == 1 and chain["skipped"] == {}


@pytest.mark.parametrize("own_report", [False, True])
def test_a_step_that_failed_gives_its_work_back(lab, own_report):
    """By project rule modules catch their own errors, so a failure usually arrives as a
    module_error finding and a normal return."""
    def flaky(ctx):
        if ctx.trigger:
            return
        if not own_report:
            raise RuntimeError("batch failed")
        ctx.store.add_finding(**_note("red.probe", "module_error", target=NET,
                                      detail="script db unreadable"))
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe", flaky)
    lab.rules(PROBE_RULE)
    store = lab.run(["red.src", "red.probe"], options=opts())
    assert [c[1:3] for c in lab.ran("red.probe")] == [(NET, None), ("10.0.0.5", 80)]
    chain = store.run.stats["chain"]
    assert chain["ran"] == 1 and chain["left_to_steps"] == 0


def test_work_left_to_a_step_that_skipped_itself_is_not_called_done(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80, 81)).rules(PROBE_RULE)
    lab.on("red.probe", lambda ctx: ctx.store.add_finding(
        **_note("red.probe", "skipped", detail="skipped: no CVE database")))
    store = lab.run(["red.src", "red.probe"], options=opts())
    chain = store.run.stats["chain"]
    assert len(lab.ran("red.probe")) == 1                # it gave its answer once
    assert chain["left_to_steps"] == 0 and chain["ran"] == 0
    # not a gap either: the module may just have had nothing to do. Its reason says.
    assert chain["skipped"] == {} and chain["not_run_total"] == 0
    (note,) = [n for n in chain["notes"] if "red.probe" in n]
    assert note.startswith("2 follow-up check(s)") and "no CVE database" in note


@pytest.mark.parametrize("step", ["quiet", "adds", "skips"])
def test_what_a_step_looked_at_is_not_looked_at_again(lab, step):
    """A single-pass chain does not bring up what its own follow-ups found: here a rescan
    finds the service, and it is left to nobody. The module's step works through it all
    the same, so seeing the service once more (even through what the step itself wrote
    about it) is no reason to run the module on it again."""
    def probe(ctx):
        if step == "adds":
            ctx.store.add_asset(ip="10.0.0.5", scripts={"http-title": "x"})
        if step == "skips":
            ctx.store.add_finding(**_note("red.probe", "skipped", detail="skipped: no database"))
    lab.on("blue.sensor", lambda ctx: heard(ctx, "10.0.0.5")).on("red.recon_nmap", recon())
    lab.on("red.probe", probe)
    lab.on("red.again", lambda ctx: ctx.kb.add_fact(
        "service", {"host": "10.0.0.5", "port": 80, "proto": "tcp"}))
    lab.rules(PROBE_RULE + RESCAN_RULE.replace("\nrules:\n", ""))
    store = lab.run(["blue.sensor", "red.probe", "red.again"], options=opts())
    assert [c[1] for c in lab.ran("red.recon_nmap")] == ["10.0.0.5"]
    assert [c[1] for c in lab.ran("red.probe")] == [NET]
    assert set(store.run.stats["chain"]["skipped"]) == {"dedup"}


def test_what_a_step_finds_is_new_work_for_its_own_module(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80))
    lab.on("red.probe", lambda ctx: ctx.trigger or host(ctx, "10.0.0.5", 80, 81))
    lab.rules(PROBE_RULE).run(["red.src", "red.probe"], options=opts())
    assert [c[1:3] for c in lab.ran("red.probe")] == [(NET, None), ("10.0.0.5", 81)]


def test_work_left_to_a_step_that_could_not_start_is_reported(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe")
    lab.on("red.more", lambda ctx: host(ctx, "10.0.0.6", 80)).rules(PROBE_RULE)
    lab.unavailable["red.probe"] = "tool missing"
    store = lab.run(["red.src", "red.probe", "red.more"], options=opts())
    assert store.run.stats["chain"]["skipped"] == {"module-unavailable": 2}
    assert len([f for f in store.findings() if f.module == "red.probe"]) == 1    # said once


@pytest.mark.parametrize("target", [NET, "nas.lab", "10.0.0.1-60"])
def test_a_batch_step_sees_the_same_hosts_whatever_the_target_looks_like(lab, target):
    """The real blue.device_enrich (offline) asks each fact whether its host is in scope.
    Its work is left to it, so it must accept every host the run is about."""
    _dns(lab, nas=["10.0.0.5", "10.0.0.6"])

    def src(ctx):
        for n in (5, 6):
            ctx.store.add_asset(ip=f"10.0.0.{n}", alive=True, mac=f"02:00:00:00:00:0{n}")
        heard(ctx, "10.9.0.7")                           # outside, whoever marked it
        ctx.kb.add_fact("host", {"ip": "10.9.0.7", "mac": "02:00:00:00:00:07"})
    _shipped_rules(lab).on("red.src", src).on("red.name_discovery").on("red.recon_nmap")
    store = lab.run(["red.src", "blue.device_enrich"], target, options=opts("device_enrich"))
    with KnowledgeBase(lab.root / "data" / "state" / "kb.sqlite") as kb:
        typed = {f.attributes["host"] for f in kb.get_facts("r1", "observation", type="device")}
    assert typed == {"10.0.0.5", "10.0.0.6"}
    chain = store.run.stats["chain"]
    assert chain["ran"] == 0 and chain["left_to_steps"] == 2


def test_a_rule_the_step_cannot_stand_in_for_still_fires(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe")
    lab.rules(PROBE_RULE + "    options: {service: special}\n")
    lab.run(["red.src", "red.probe"], options=opts())
    assert [c[1] for c in lab.ran("red.probe")] == ["10.0.0.5", NET]


def test_stop_reports_the_work_that_was_waiting_for_a_step(lab):
    lab.on("red.src", lambda ctx: host(ctx, "10.0.0.5", 80)).on("red.probe").rules(PROBE_RULE)
    store = lab.run(["red.src", "red.probe"], options=opts(),
                    should_stop=lambda: bool(lab.ran("red.src")))
    assert lab.ran("red.probe") == []
    assert store.run.stats["chain"]["not_run"][0]["target"] == "10.0.0.5"
    assert store.run.stats["status"] == "stopped"


@pytest.mark.parametrize("target", [NET, "nas.lab", "10.0.0.1-60"])
def test_shipped_full_spectrum_enriches_everything_once(lab, target):
    """The shipped workflow + rules over stand-ins: the sensors hear one host recon
    also finds and one it misses. The missed one is scanned once, alone; every
    (module, host, port) is enriched by a step or by a follow-up, never both. That holds
    however the target is written: a name and a range stand for addresses too."""
    _dns(lab, nas=["10.0.0.1", "10.0.0.2", "10.0.0.50"])
    steps = yaml.safe_load((REPO / "workflows" / "workflows.yaml").read_text())[
        "full_spectrum"]["steps"]
    _shipped_rules(lab)
    work = []

    def enricher(name):
        def _run(ctx):
            if ctx.trigger:
                work.extend((name, h, ctx.trigger["port"]) for h in ctx.trigger["targets"])
            else:
                work.extend((name, f.attributes["host"], f.attributes["port"])
                            for f in ctx.kb.get_facts("service"))
        return _run
    for name in steps + ["red.pd_scan", "red.name_discovery"]:
        lab.on(name)
    for name in ("red.detect", "red.nse_enum", "red.pd_scan"):
        lab.on(name, enricher(name))
    lab.on("blue.passive_intel", lambda ctx: [heard(ctx, "10.0.0.1"), heard(ctx, "10.0.0.50"),
                                              heard(ctx, "10.0.0.255"), heard(ctx, ME)])
    lab.on("red.recon_nmap", recon("10.0.0.1", "10.0.0.2"))
    lab.on("blue.ids_monitor", lambda ctx: heard(ctx, "10.0.0.2"))
    store = lab.run(steps, target, options=options_for_profile("max"))

    assert [c[1] for c in lab.ran("red.recon_nmap")] == [target, "10.0.0.50"]
    assert len(work) == len(set(work)), "something was enriched twice"
    hosts = {"10.0.0.1", "10.0.0.2", "10.0.0.50"}
    for name in ("red.detect", "red.nse_enum", "red.pd_scan"):
        assert {h for m, h, _p in work if m == name} == hosts
    assert store.run.stats["status"] == "complete"
    assert [s["module"] for s in store.run.stats["steps"]] == steps
    assert store.run.stats["chain"]["not_run_total"] == 0


def test_shipped_full_spectrum_order_feeds_forward():
    steps = yaml.safe_load((REPO / "workflows" / "workflows.yaml").read_text())[
        "full_spectrum"]["steps"]
    at = {name: i for i, name in enumerate(steps)}
    assert at["blue.passive_intel"] < at["red.recon_nmap"]
    assert at["blue.ids_monitor"] < at["red.recon_nmap"]
    assert at["red.recon_nmap"] < min(at[m] for m in (
        "red.detect", "red.nse_enum", "red.vhost_enum", "blue.vuln_match",
        "red.cve_verify", "blue.device_enrich", "blue.capture_tshark"))
    assert at["red.nse_enum"] < at["blue.vuln_match"] < at["red.cve_verify"]


# --------------------------------------------------------------------------- #
# 8. the launch target and the declared scope
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("target", ["10.9.0.0/24", "10.0.0.0/16", "10.9.0.5", "10.9.0.1-20",
                                    "fd00::1"])
def test_a_target_outside_the_declared_scope_is_refused(lab, target):
    lab.on("red.a").rules("rules: []")
    with pytest.raises(orchestrator.ScopeError) as e:
        lab.run(["red.a"], target, config={"scope": [NET]})
    assert "outside the declared scope" in str(e.value) and NET in str(e.value)
    assert isinstance(e.value, ValueError)               # what callers already catch
    assert lab.calls == [] and not (lab.root / "data" / "results" / "r1.json").exists()


@pytest.mark.parametrize("target,scope", [
    (NET, [NET]), ("10.0.0.5", [NET]), ("10.0.0.0/25", [NET]), ("10.0.0.1-50", [NET]),
    (NET, ["10.0.0.0/25", "10.0.0.128/25"]),             # covered by two entries together
    ("", [NET]),                                         # wireless/passive run
    ("10.9.0.0/24", []),                                 # nothing declared
])
def test_a_target_inside_the_scope_runs(lab, target, scope):
    lab.on("red.a").rules("rules: []")
    lab.run(["red.a"], target, config={"scope": scope})
    assert len(lab.ran("red.a")) == 1


def _dns(lab, **names):
    lab.mp.setattr(orchestrator, "_resolve_host", lambda n: names.get(n.split(".")[0], []))


def test_a_hostname_target_is_followed_up_on_its_address(lab):
    """The launcher declares a blank scope as the target itself."""
    _dns(lab, nas=["10.0.0.20"])
    seen = {}

    def src(ctx):
        seen.update(scope=ctx.scope, passive=ctx.config.passive_intel_scope,
                    target=ctx.target)
        host(ctx, "10.0.0.20", 80)
        host(ctx, "10.0.0.21", 80)                       # someone else
    lab.on("red.src", src).on("red.probe").rules(PROBE_RULE)
    store = lab.run(["red.src"], "nas.lab", options=opts(), config={
        "scope": ["nas.lab"], "passive_intel_scope": "nas.lab"})
    assert [a.ip for a in store.assets()] == ["10.0.0.20"]
    assert [c[1] for c in lab.ran("red.probe")] == ["10.0.0.20"]
    assert seen == {"scope": ["nas.lab", "10.0.0.20/32"], "passive": "10.0.0.20/32",
                    "target": "nas.lab"}
    assert store.run.stats["target_ips"] == ["10.0.0.20"]
    assert store.run.stats["scope"] == ["nas.lab"]       # as declared


def test_the_hosts_of_a_run_are_counted_by_its_whole_boundary(lab):
    """Counted before the scope was on record, the stored number and a later count differed."""
    from core.schema import host_counts

    def src(ctx):
        for ip in ("10.0.0.5", "10.0.9.7"):
            ctx.store.add_asset(ip, alive=True)
    lab.on("red.src", src).rules("rules: []")
    run = lab.run(["red.src"], "10.0.0.0/24", config={"scope": ["10.0.0.0/24", "10.0.9.0/24"]}).run
    assert run.stats["hosts_up"] == host_counts(run)["hosts_up"] == 2


def test_the_refusal_names_the_scope_as_it_was_entered(lab):
    lab.on("red.a").rules("rules: []")
    with pytest.raises(orchestrator.ScopeError, match=r"declared scope \(10\.0\.0\.1-50\)"):
        lab.run(["red.a"], "10.0.0.51", config={"scope": ["10.0.0.1-50"]})


def test_hostname_target_against_an_address_scope(lab):
    lab.on("red.a").rules("rules: []")
    _dns(lab, nas=["10.0.0.20"], out=["10.9.0.1"], both=["10.0.0.20", "10.9.0.1"])
    lab.run(["red.a"], "nas.lab", config={"scope": [NET]})
    assert len(lab.ran("red.a")) == 1
    for name in ("out.lab", "both.lab"):                 # every address must be inside
        with pytest.raises(orchestrator.ScopeError, match="outside the declared scope"):
            lab.run(["red.a"], name, config={"scope": [NET]})
    with pytest.raises(orchestrator.ScopeError, match="does not resolve"):
        lab.run(["red.a"], "gone.lab", config={"scope": [NET]})
    assert len(lab.ran("red.a")) == 1


def test_an_unresolvable_hostname_keeps_its_assets(lab):
    _dns(lab)
    lab.on("red.a", lambda ctx: host(ctx, "10.0.0.20", 80)).rules("rules: []")
    store = lab.run(["red.a"], "nas.lab", config={"scope": ["nas.lab"]})
    assert [a.ip for a in store.assets()] == ["10.0.0.20"]


@pytest.mark.parametrize("target,scope,last", [
    ("10.0.0.1-50", [], range(1, 51)),
    ("10.0.0.1-10.0.0.50", [], [1, 4, 7, 8, 47, 50]),
    ("10.9.0.1-50", [], [1, 4, 7, 8, 47, 50]),           # not a connected network
    ("10.0.0.4", ["10.0.0.1-50"], [4]),                  # the scope is the range
    ("10.0.0.64/26", [], [64, 65, 127]),                 # a piece of the connected /24
    (NET, ["10.0.0.0/25", "10.0.0.128/25"], [1, 127, 128, 254]),
    (NET, ["10.0.0.0/24", "10.0.0.128/25"], [1, 127, 128, 254]),
])
def test_no_host_is_lost_where_a_scope_was_cut_up(lab, target, scope, last):
    """10.0.0.1-50 is .4/30 + .8/29 + ... as CIDRs. The first and last address of such a
    piece is a host like any other: recorded, visible to the later steps, followed up."""
    ips = [f"{'10.9.0' if target.startswith('10.9') else '10.0.0'}.{n}" for n in last]
    seen = set()
    lab.on("red.src", lambda ctx: [host(ctx, ip, 80) for ip in ips]).on("red.probe")
    lab.on("red.later", lambda ctx: seen.update(
        f.attributes["host"] for f in ctx.kb.get_facts("service") if f.attributes["in_scope"]))
    lab.rules(PROBE_RULE)
    store = lab.run(["red.src", "red.later"], target, options=opts(tasks=0),
                    config={"scope": scope})
    assert [ip for ip in ips if ip not in {a.ip for a in store.assets()}] == []
    assert [ip for ip in ips if ip not in seen] == []
    assert [ip for ip in ips if ip not in {c[1] for c in lab.ran("red.probe")}] == []
    assert store.run.stats["chain"]["skipped"] == {}


@pytest.mark.parametrize("target,last", [("10.0.0.1-50", 50), ("10.0.0.0/26", 63)])
def test_the_sensors_get_a_scope_in_which_every_host_counts(lab, target, last):
    """The launcher copies a blank scope from the target into the sensors' own."""
    seen = {}
    lab.on("blue.sensor", lambda ctx: seen.update(
        z=ctx.config.passive_intel_scope, s=ctx.config.ids_scope)).rules("rules: []")
    lab.run(["blue.sensor"], target, config={
        "scope": [target], "passive_intel_scope": target, "ids_scope": target})
    for value in seen.values():
        ok = scope_mod.HostFilter(value.split(","), own=(), networks=[NET])
        assert [n for n in range(1, last + 1) if not ok(f"10.0.0.{n}")] == []
        assert not ok(f"10.0.0.{last + 1}") and not ok("10.0.0.0")


@pytest.mark.parametrize("target,scope", [(NET, [NET]), (NET, []), ("10.0.0.5", [NET])])
def test_a_plain_scope_reaches_the_modules_as_it_was_declared(lab, target, scope):
    seen = {}
    lab.on("red.a", lambda ctx: seen.update(
        ctx=ctx.scope, config=ctx.config.scope, ids=ctx.config.ids_scope)).rules("rules: []")
    lab.run(["red.a"], target, config={"scope": scope, "ids_scope": NET})
    assert seen == {"ctx": [NET], "config": scope, "ids": NET}


@pytest.mark.parametrize("first,last,most", [(1, 50, 16), (1, 254, 34), (8, 15, 3), (7, 7, 1)])
def test_a_range_is_written_in_few_entries(first, last, most):
    """Every address is tested against every entry, and a capture filter takes 25."""
    entries = orchestrator.launch_scope(f"10.0.0.{first}-{last}").effective
    assert entries[0] == f"10.0.0.{first}-{last}" and len(set(entries)) == len(entries)
    nets = [ipaddress.ip_network(e) for e in entries[1:]]
    assert {str(a) for n in nets for a in n} == {
        f"10.0.0.{n}" for n in range(first, last + 1)}
    assert len(nets) <= most


def test_an_address_range_target_bounds_the_run(lab):
    lab.on("red.src", lambda ctx: [host(ctx, "10.0.0.5", 80), host(ctx, "10.0.0.60", 80)])
    lab.on("red.probe").rules(PROBE_RULE)
    store = lab.run(["red.src"], "10.0.0.1-50", options=opts())
    assert [a.ip for a in store.assets()] == ["10.0.0.5"]
    assert [c[1] for c in lab.ran("red.probe")] == ["10.0.0.5"]


def test_the_callers_config_is_never_changed(lab):
    _dns(lab, nas=["10.0.0.20"])
    lab.on("red.a").rules("rules: []")
    (lab.root / "workflows" / "workflows.yaml").write_text("flow: {steps: [red.a]}")
    cfg = Config(root=lab.root, scope=["nas.lab"], ids_scope="nas.lab")
    orchestrator.run_workflow("flow", "nas.lab", config=cfg)
    assert cfg.scope == ["nas.lab"] and cfg.ids_scope == "nas.lab"


@pytest.mark.parametrize("name", ["cafe", "db", "dead.beef", "nas.lab", "10-0-0-5", "3-com.lab",
                                  "10.0.0.1-50"])
def test_valid_targets_that_used_to_look_malformed(name):
    assert orchestrator.validate_target(name) == name


def test_a_range_written_out_is_the_range():
    """nmap only takes the short form; as a "host name" the long one scanned nothing."""
    assert orchestrator.validate_target(" 10.0.0.8-10.0.0.15 ") == "10.0.0.8-15"


@pytest.mark.parametrize("bad", ["10.0.0.300", "10.0.0.0/99", "1.2.3", "10.0.0.9-3",
                                 "10.0.0.1-300", "10.0.0.5-10.0.1.9", "10.0.0.1-5-9",
                                 "10.0.0.1-", "fe80:::1", "bad host", "-x",
                                 "10.0.0.5b", "10.0.0.x", "0x0a.0.0.5", "0x7f000001"])
def test_malformed_targets_are_still_rejected(bad):
    with pytest.raises(ValueError):
        orchestrator.validate_target(bad)


# --------------------------------------------------------------------------- #
# one scan at a time
# --------------------------------------------------------------------------- #
def test_a_run_holds_the_appliances_only_run_slot(lab):
    seen, second = [], []

    def another():
        try:
            second.append(orchestrator.run_workflow("flow", NET, config=Config(root=lab.root),
                                                    run_id="r2"))
        except Exception as e:  # noqa: BLE001
            second.append(e)

    def scan(ctx):
        seen.append(readiness.active_run(ctx.config))
        t = threading.Thread(target=another)
        t.start()
        t.join(10)
    lab.on("red.a", scan).run(["red.a"])
    assert (seen[0]["workflow"], seen[0]["target"]) == ("flow", NET)
    assert isinstance(second[0], readiness.RunBusy) and f"flow on {NET}" in str(second[0])
    assert len(lab.ran("red.a")) == 1
    assert readiness.active_run(Config(root=lab.root)) is None                  # given back


def test_the_command_line_may_hold_the_slot_around_the_run(lab):
    with readiness.run_lock(Config(root=lab.root), "flow", NET):
        lab.on("red.a").run(["red.a"])
        assert readiness.active_run(Config(root=lab.root)) is not None
    assert len(lab.ran("red.a")) == 1


def test_a_stop_asked_for_in_another_process_ends_the_run(lab, monkeypatch):
    monkeypatch.setattr(orchestrator, "_LOOK_EVERY_S", 0)
    seen = []

    def asked_meanwhile(ctx):
        seen.append(ctx.should_stop())
        readiness.ask_to_stop(Config(root=lab.root))
        seen.append(ctx.should_stop())                           # within the running module too
    run = lab.on("red.a", asked_meanwhile).on("red.b").run(["red.a", "red.b"]).run
    assert seen == [False, True]
    assert run.stats["status"] == "stopped" and not lab.ran("red.b")
    again = lab.on("red.a").run(["red.a", "red.b"]).run          # and only that one
    assert again.stats["status"] == "complete" and len(lab.ran("red.b")) == 1


def test_a_run_that_is_refused_gives_the_slot_back(lab):
    with pytest.raises(ValueError):
        lab.on("red.a").run(["red.a"], target="10.0.0.0/99")
    assert readiness.active_run(Config(root=lab.root)) is None


# --------------------------------------------------------------------------- #
# what the owner switched off, and what counts against the limits
# --------------------------------------------------------------------------- #
FULL = yaml.safe_load((REPO / "workflows" / "workflows.yaml").read_text(encoding="utf-8"))[
    "full_spectrum"]["steps"]


@pytest.mark.parametrize("unticked, left_out", [
    ([], []),
    (["detect"], ["red.detect"]),
    (["nse"], ["red.nse_enum"]),
    (["cve_match"], ["blue.vuln_match"]),
    (["device_enrich"], ["blue.device_enrich"]),
    # a step that does several things goes when all of them are unticked
    (["cve_verify"], []), (["cve_verify", "exploit_lookup"], ["red.cve_verify"]),
    (["vhost"], []), (["vhost", "cert_discovery", "dns_discovery"], ["red.vhost_enum"]),
    # recon and the sensors are what a scan is, not an extra
    (sorted(ALL_CATEGORIES), ["blue.device_enrich", "red.detect", "red.nse_enum",
                              "red.vhost_enum", "blue.vuln_match", "red.cve_verify"]),
])
def test_what_is_unticked_does_not_run_as_a_step_either(lab, unticked, left_out):
    for name in FULL:
        lab.on(name)
    options = resolve_options(profile="max", overrides={
        "enabled_categories": ALL_CATEGORIES - set(unticked)})
    store = lab.rules("rules: []").run(FULL, options=options)
    assert [c[0] for c in lab.calls] == [name for name in FULL if name not in left_out]
    rows = {r["module"]: (r["status"], r["reason"]) for r in store.run.stats["steps"]}
    assert set(rows) == set(FULL)
    assert {name for name, row in rows.items()
            if row == ("skipped", "switched off for this run")} == set(left_out)
    assert not [f for f in store.findings() if f.type == "skipped"]      # wanted, so no gap


@pytest.mark.parametrize("unticked, module, reason", [
    ([], "red.cve_verify", ""),
    (["cve_verify"], "red.cve_verify", "CVE verification switched off for this run"),
    (["exploit_lookup"], "red.cve_verify",
     "exploit lookup switched off for this run; partly skipped: no templates"),
    (["cert_discovery", "dns_discovery"], "red.vhost_enum",
     "names from certificates, names from DNS switched off for this run"),
    (["nse"], "red.cve_verify", ""),
])
def test_a_step_that_did_only_a_part_says_so(lab, unticked, module, reason):
    """Else the record reads as if the CVEs had been tested, without a result."""
    def step(ctx):
        ctx.store.add_asset(ip="10.0.0.5", alive=True)
        if reason.endswith("no templates"):
            ctx.store.add_finding(module=module, type="skipped", severity="info", target=NET,
                                  title="t", detail="skipped: no templates")
    lab.on(module, step).rules("rules: []").run([module], options=resolve_options(
        profile="max", overrides={"enabled_categories": ALL_CATEGORIES - set(unticked)}))
    row, = lab.saved()["stats"]["steps"]
    assert (row["status"], row["reason"]) == ("ran", reason)


def test_a_depth_that_lacks_a_category_leaves_no_step_out(lab):
    """It only starts no follow-ups of that kind: the owner chose the workflow for its steps."""
    for name in FULL:
        lab.on(name)
    lab.rules("rules: []").run(FULL, options=options_for_profile("quick"))
    assert [c[0] for c in lab.calls] == FULL


def test_every_module_the_shipped_rules_start_knows_its_categories():
    """Except recon: a rule starts it too, but as a step it finds the hosts of the scan."""
    started = {}
    for rule in load_rules(Config(root=REPO), set(registry.discover())):
        started.setdefault(rule.run, set()).add(rule.category)
    assert started.pop("red.recon_nmap") == {"passive_feed"}
    assert set(started) == set(STEP_CATEGORIES)
    for module, categories in started.items():
        assert categories <= STEP_CATEGORIES[module] <= ALL_CATEGORIES, module


def _three_hosts(ctx):
    for n in (5, 6, 7):
        ctx.store.add_asset(ip=f"10.0.0.{n}", alive=True, mac=f"02:00:00:00:00:0{n}",
                            open_ports=[80], ports=[{"port": 80, "proto": "tcp", "service": "http",
                                                     "product": "nginx", "version": "1.0"}])


def test_lookups_on_the_appliance_do_not_use_up_the_task_budget(lab):
    """The CVE lookup came last, so the budget was gone before a single version was matched."""
    _shipped_rules(lab).on("red.src", _three_hosts)
    for name in ("red.detect", "red.pd_scan", "blue.vuln_match", "blue.device_enrich"):
        lab.on(name)
    store = lab.run(["red.src"], options=opts("detect", "cve_match", "device_enrich", tasks=1))
    assert len(lab.ran("red.detect") + lab.ran("red.pd_scan")) == 1
    hosts = ["10.0.0.5", "10.0.0.6", "10.0.0.7"]
    for name in ("blue.vuln_match", "blue.device_enrich"):
        assert sorted(c[1] for c in lab.ran(name)) == hosts, name
    chain = store.run.stats["chain"]
    assert chain["ran"] == 1 + 3 + 3 and set(chain["skipped"]) == {"task-budget"}
    assert chain["stopped_reason"] == "task budget used up (1 check on the network)"
    cut, = [f for f in store.findings() if f.title.startswith("Enrichment cut short")]
    assert "Raise the enrichment task budget to run them." in cut.detail
    assert "blue." not in cut.detail


def test_a_test_with_nuclei_counts_and_the_exploit_lookup_does_not(lab):
    """One module does both, so the task decides, not the module."""
    def src(ctx):
        for n in (5, 6, 7):
            ctx.kb.add_fact("vuln", {"host": f"10.0.0.{n}", "port": 80, "cve": "CVE-2020-0001"},
                            source_module="red.src")
    _shipped_rules(lab).on("red.src", src).on("red.cve_verify")
    store = lab.run(["red.src"], options=opts("cve_verify", "exploit_lookup", tasks=1))
    assert sorted(c[3] for c in lab.ran("red.cve_verify")) == ["exploit"] * 3 + ["verify"]
    assert store.run.stats["chain"]["skipped"] == {"task-budget": 2}


def test_only_what_stays_on_the_appliance_is_free():
    """Every other module sends something, and so counts against the limit."""
    free = {(rule.run, rule.options.get("mode"))
            for rule in load_rules(Config(root=REPO), set(registry.discover()))
            if is_lookup(TriggerTask(rule.id, rule.run, "10.0.0.5", 80, dict(rule.options), 1))}
    assert free == {("blue.vuln_match", None), ("blue.device_enrich", None),
                    ("red.cve_verify", "exploit")}
    assert not is_lookup(TriggerTask("own", "red.cve_verify", "10.0.0.5", 80, {}, 1))  # does both


@pytest.mark.parametrize("profile, hosts", [("deep", 30), ("paranoid", 100)])
def test_the_task_limit_leaves_the_last_follow_ups_their_turn(lab, profile, hosts):
    """Scripts and the web scan come last. On a network with a known CVE on every service the
    others had used up the limit by then, and no web server was scanned."""
    every = [f"10.0.0.{n}" for n in range(101, 101 + hosts)]
    web = every[::4]

    def src(ctx):
        for ip in every:
            ports = [(22, "ssh"), *([(80, "http"), (443, "https")] if ip in web else [])]
            ctx.store.add_asset(ip=ip, alive=True, open_ports=[p for p, _ in ports], ports=[
                {"port": p, "proto": "tcp", "service": s, "product": "x", "version": "1"}
                for p, s in ports])

    def matched(ctx):
        ctx.kb.add_fact("vuln", {"host": ctx.target, "port": ctx.trigger["port"],
                                 "cve": "CVE-2020-0001"}, source_module="blue.vuln_match")
    _shipped_rules(lab).on("red.src", src).on("blue.vuln_match", matched)
    for name in ("red.detect", "red.name_discovery", "red.vhost_enum", "red.cve_verify",
                 "red.nse_enum", "red.pd_scan", "blue.device_enrich"):
        lab.on(name)
    store = lab.run(["red.src"], options=options_for_profile(profile))
    assert sorted(c[1] for c in lab.ran("red.pd_scan")) == web
    assert sorted(c[1] for c in lab.ran("red.nse_enum")) == every
    assert "task-budget" not in store.run.stats["chain"]["skipped"]


LOOKUP_RULE = """
rules:
  - id: lookup
    when: {kind: service}
    run: blue.vuln_match
    target_from: host
    port_from: port
"""


def test_lookups_on_the_appliance_keep_their_other_limits(lab):
    clock = _with_clock(lab)
    lab.on("red.src", _three_hosts)
    lab.on("blue.vuln_match", lambda ctx: setattr(clock, "t", clock.t + 60))
    slow = lab.rules(LOOKUP_RULE).run(["red.src"], options=opts(tasks=1, seconds=100))
    assert slow.run.stats["chain"]["ran"] == 2                       # the time is up
    assert slow.run.stats["chain"]["skipped"] == {"time-budget": 1}
    few = lab.rules(LOOKUP_RULE + "    max_fanout: 1\n").run(
        ["red.src"], options=opts(tasks=1, seconds=600))
    assert few.run.stats["chain"]["ran"] == 1                        # the limit of the rule
    assert few.run.stats["chain"]["skipped"] == {"fanout-limit": 2}


def test_a_scan_that_ran_out_of_both_limits_names_both(lab):
    clock = _with_clock(lab)
    lab.on("red.src", _three_hosts).on("blue.first")
    lab.on("blue.vuln_match", lambda ctx: setattr(clock, "t", clock.t + 60))
    lab.rules(PROBE_RULE.replace("red.probe", "blue.first")
              + LOOKUP_RULE.replace("\nrules:\n", ""))
    store = lab.run(["red.src"], options=opts(tasks=1, seconds=100))
    chain = store.run.stats["chain"]
    assert (len(lab.ran("blue.first")), len(lab.ran("blue.vuln_match"))) == (1, 2)
    assert chain["stopped_reason"] == ("task budget used up (1 check on the network) and "
                                       "time budget used up (100 s)")
    cut, = [f for f in store.findings() if f.title.startswith("Enrichment cut short")]
    assert "Raise the enrichment task and time budget to run them." in cut.detail


def test_the_shipped_web_scan_visits_every_host_once_for_all_its_ports(lab):
    """It had a task for each port and a limit of 25: of 14 hosts with 3 ports it saw 9."""
    from plugins.red.pd_scan import PdScan
    visits = []

    def visit(self, ctx, address, services, *rest):
        visits.append((address, [s.port for s in services]))
        return True
    lab.mp.setattr(PdScan, "is_available", lambda self, ctx: (True, ""))
    lab.mp.setattr(PdScan, "_tools_ready", lambda self, cfg: (True, ""))
    lab.mp.setattr(PdScan, "_probe_host", visit)

    def src(ctx):
        for n in range(1, 31):
            host(ctx, f"10.0.0.{n}", 80, 3000, 8080)
    _shipped_rules(lab).on("red.src", src).on("red.detect")
    store = lab.run(["red.src"], options=opts("detect", tasks=500))
    assert sorted(visits) == sorted((f"10.0.0.{n}", [80, 3000, 8080]) for n in range(1, 31))
    assert store.run.stats["chain"]["by_rule"]["pd-scan-web-service"] == 30


def test_the_live_page_counts_findings_as_the_report_does(lab):
    """The neighbours' Wi-Fi and the engine's own notes made its numbers larger."""
    from reporting import risk

    def src(ctx):
        for ftype, severity, tags in (
                ("open_service", "high", ["network"]), ("module_error", "low", []),
                ("wifi_open", "medium", ["wifi"]), ("wifi_open", "high", ["wifi", "own_network"]),
                ("change_new_host", "medium", ["change"]), ("skipped", "info", ["skipped"])):
            ctx.store.add_finding(module="red.src", type=ftype, severity=severity,
                                  target="10.0.0.5", title=f"{ftype} {severity}", tags=tags)
    bus, told = EventBus(), []
    for topic in ("step.done", "run.done"):
        bus.subscribe(topic, lambda t, p: told.append((t, p["findings_by_severity"])))
    lab.on("red.src", src).rules("rules: []").run(["red.src"], events=bus)
    want = {"critical": 0, "high": 2, "medium": 0, "low": 0, "info": 0}
    assert risk.severity_counts(lab.saved()["findings"]) == want
    assert told == [("step.done", want), ("run.done", want)]


# --------------------------------------------------------------------------- #
# the age of the data a run relied on
# --------------------------------------------------------------------------- #
def _feed(key, age, *readers):
    return readiness.Feed(key, key.upper(), True, "2026-12-01", age, "sentinel vuln-sync", readers)


def test_every_run_says_when_it_relied_on_old_data(lab, monkeypatch):
    monkeypatch.setattr(readiness, "feeds", lambda config, now=None: [
        _feed("nvd", 40, "red.a"), _feed("ids", 90, "red.b")])
    lab.on("red.a").run(["red.a"])
    saved = lab.saved()
    old = [f for f in saved["findings"] if "old-data" in f["tags"]]
    assert [(f["title"], f["severity"]) for f in old] == [("Checked against old data: NVD", "low")]
    assert [f["key"] for f in saved["stats"]["feeds"]] == ["nvd"]       # red.b did not run


def test_a_reader_that_only_ran_as_a_follow_up_counts_too(lab, monkeypatch):
    monkeypatch.setattr(readiness, "feeds", lambda config, now=None: [_feed("nvd", 40, "red.b")])
    lab.rules(PROBE_RULE.replace("red.probe", "red.b"))
    lab.on("red.b").on("red.a", lambda ctx: host(ctx, "10.0.0.5", 80)).run(["red.a"])
    assert lab.ran("red.b")
    assert [f["key"] for f in lab.saved()["stats"]["feeds"]] == ["nvd"]


def test_a_failure_to_date_the_data_does_not_end_the_run(lab, monkeypatch):
    def broken(config, now=None):
        raise OSError("unreadable")
    monkeypatch.setattr(readiness, "feeds", broken)
    lab.on("red.a").run(["red.a"])
    assert lab.saved()["stats"]["status"] == "complete"
