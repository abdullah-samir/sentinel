"""Scan Engine v4 E7 — fixpoint loop + adaptive, risk-driven depth. A synthetic
chaining probe (emits a new service fact each hop) drives multi-hop chaining so we
can prove: OFF == single hop (today), ON == bounded fixpoint, caps hold, a cycle
terminates, and adaptive depth spends more on high-signal hosts only. No network."""
from __future__ import annotations

import pytest

from core import orchestrator, registry
from core.config import Config
from core.enrichment import EnrichmentOptions
from core.module import Manifest, Module

PROBE_DEPTHS: list = []        # (host, depth) each chainprobe invocation


class _Producer(Module):
    manifest = Manifest(name="red.producer", category="red", title="P",
                        description="emits initial https services")
    EMIT = [("10.10.1.5", 443)]

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        for ip, port in self.EMIT:
            ctx.store.add_asset(ip=ip, alive=True, kind="host", open_ports=[port],
                                ports=[{"port": port, "proto": "tcp", "service": "https"}])


class _ChainProbe(Module):
    manifest = Manifest(name="red.chainprobe", category="red", title="C",
                        description="chains: emits a new https service each hop")
    CRIT_HOST = ""             # when set, this host gets a critical finding (high-signal)

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        tr = ctx.trigger or {}
        depth = tr.get("depth", 0)
        host = ctx.target
        PROBE_DEPTHS.append((host, depth))
        if host == self.CRIT_HOST and depth == 1:
            ctx.store.add_finding(module=self.manifest.name, type="x", severity="critical",
                                  target=host, title="critical!", tags=["kev"])
        # chain: a NEW service fact (new port) that re-matches the same rule
        port = 1000 + depth
        ctx.kb.add_fact("service", {"host": host, "port": port, "proto": "tcp",
                                    "name": "https"}, source_module=self.manifest.name)


_RULE = (
    "rules:\n"
    "  - id: chain\n"
    "    when: {kind: service, match: {name: {in: [https]}}}\n"
    "    run: red.chainprobe\n"
    "    target_from: host\n"
    "    port_from: port\n"
    "    category: nse\n"
)


@pytest.fixture(autouse=True)
def _doubles():
    global PROBE_DEPTHS
    PROBE_DEPTHS = []
    _Producer.EMIT = [("10.10.1.5", 443)]
    _ChainProbe.CRIT_HOST = ""
    registry.discover()
    reg = registry._REG
    for cls in (_Producer, _ChainProbe):
        reg[cls.manifest.name] = cls
    try:
        yield
    finally:
        reg.pop("red.producer", None)
        reg.pop("red.chainprobe", None)


def _cfg(tmp_path):
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text("probe_flow: {steps: [red.producer]}\n", encoding="utf-8")
    (wf / "triggers.yaml").write_text(_RULE, encoding="utf-8")
    return Config(root=tmp_path)


def _opts(cats, *, max_depth=3, max_tasks=50, wall=600):
    return EnrichmentOptions(profile="deep", enabled_categories=frozenset(cats),
                             max_depth=max_depth, max_total_tasks=max_tasks,
                             wall_clock_seconds=wall)


def _run(tmp_path, opts):
    orchestrator.run_workflow("probe_flow", "10.10.1.0/24", config=_cfg(tmp_path), options=opts)


def test_fixpoint_off_is_single_hop(tmp_path):
    _run(tmp_path, _opts({"nse"}))                      # fixpoint_loop NOT enabled
    assert [d for _, d in PROBE_DEPTHS] == [1]           # only the first hop


def test_fixpoint_on_chains_to_max_depth(tmp_path):
    _run(tmp_path, _opts({"nse", "fixpoint_loop"}, max_depth=3))
    assert sorted(d for _, d in PROBE_DEPTHS) == [1, 2, 3]   # bounded by max_depth


def test_fixpoint_respects_task_budget(tmp_path):
    _run(tmp_path, _opts({"nse", "fixpoint_loop"}, max_depth=10, max_tasks=2))
    assert len(PROBE_DEPTHS) == 2                        # global task cap stops the loop


def test_fixpoint_terminates_on_cycle(tmp_path):
    # chainprobe keeps emitting matching facts; depth + dedup guarantee termination.
    _run(tmp_path, _opts({"nse", "fixpoint_loop"}, max_depth=4, max_tasks=100))
    depths = [d for _, d in PROBE_DEPTHS]
    assert depths and max(depths) <= 4 and len(depths) < 100   # terminated, bounded


def test_adaptive_depth_favors_high_signal_host(tmp_path):
    _Producer.EMIT = [("10.10.1.5", 443), ("10.10.1.6", 443)]
    _ChainProbe.CRIT_HOST = "10.10.1.5"                 # only .5 becomes high-signal
    _run(tmp_path, _opts({"nse", "fixpoint_loop", "adaptive_depth"},
                         max_depth=4, max_tasks=100))
    hi = max((d for h, d in PROBE_DEPTHS if h == "10.10.1.5"), default=0)
    lo = max((d for h, d in PROBE_DEPTHS if h == "10.10.1.6"), default=0)
    assert hi > lo                                       # high-signal host chains deeper
    assert lo <= 2                                       # low-signal capped at adaptive_shallow (2)
    assert hi <= 4                                       # never past max_depth
