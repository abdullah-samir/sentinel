"""Orchestrator wiring for Scan Engine v2 (Phase P1).

Covers the critical regression (zero rules == no-op), and the full guardrailed
trigger path driven end-to-end through run_workflow with a synthetic producer
module and a recording probe double — no real scans, no network, no hardware.
"""
from __future__ import annotations

import pytest

from core import orchestrator, registry
from core.config import Config
from core.events import EventBus
from core.module import Manifest, Module

# --- shared test doubles (driven via module-level config each test) --------
PRODUCED: list = []       # (ip, port, service) the producer emits as assets
PROBE_RUNS: list = []     # (module, target, port, options, depth, rule) recorded
PROBE_AVAILABLE = True


class _Producer(Module):
    manifest = Manifest(name="red.producer", category="red", title="Producer",
                        description="emits deterministic assets/services")

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        for ip, port, svc in PRODUCED:
            ctx.store.add_asset(ip=ip, alive=True, kind="host", open_ports=[port],
                                ports=[{"port": port, "proto": "tcp", "service": svc}])
            ctx.store.add_finding(module=self.manifest.name, type="open_service",
                                  severity="info", target=ip,
                                  title=f"{svc} on {ip}:{port}")


class _RecordingProbe(Module):
    manifest = Manifest(name="red.recprobe", category="red", title="Probe",
                        description="records how it was triggered")

    def is_available(self, ctx):
        return (PROBE_AVAILABLE, "" if PROBE_AVAILABLE else "probe unavailable (test)")

    def run(self, ctx):
        tr = ctx.trigger or {}
        PROBE_RUNS.append((self.manifest.name, ctx.target, tr.get("port"),
                           tr.get("options"), tr.get("depth"), tr.get("rule")))
        ctx.store.add_finding(module=self.manifest.name, type="probe_result",
                              severity="low", target=ctx.target,
                              title=f"probed {ctx.target}")


class _OffensiveProbe(Module):
    manifest = Manifest(name="red.offprobe", category="red", title="OffProbe",
                        description="offensive probe double", offensive=True)

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        PROBE_RUNS.append(("red.offprobe", ctx.target, None, None, None, None))


@pytest.fixture(autouse=True)
def _register_doubles():
    """Register the test modules for the duration of each test, then remove them
    so the global registry (and the contract test) is left pristine."""
    global PRODUCED, PROBE_RUNS, PROBE_AVAILABLE
    PRODUCED = []
    PROBE_RUNS = []
    PROBE_AVAILABLE = True
    registry.discover()               # ensure real plugins are loaded (idempotent)
    reg = registry._REG
    added = []
    for cls in (_Producer, _RecordingProbe, _OffensiveProbe):
        reg[cls.manifest.name] = cls
        added.append(cls.manifest.name)
    try:
        yield
    finally:
        for name in added:            # leave the global registry pristine
            reg.pop(name, None)


def _setup(tmp_path, *, rules: str = "rules: []", steps: str = "[red.producer]"):
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(f"probe_flow: {{steps: {steps}}}\n",
                                       encoding="utf-8")
    (wf / "triggers.yaml").write_text(rules, encoding="utf-8")
    return Config(root=tmp_path)


_HTTPS_RULE = (
    "rules:\n"
    "  - id: probe_https\n"
    "    when: {kind: service, match: {name: {in: [https]}}}\n"
    "    run: red.recprobe\n"
    "    target_from: host\n"
    "    port_from: port\n"
    "    options: {quick: true}\n"
)


def _events():
    bus = EventBus()
    seen = {"queued": [], "skipped": [], "facts": []}
    bus.subscribe("trigger_queued", lambda t, p: seen["queued"].append(p))
    bus.subscribe("trigger_skipped", lambda t, p: seen["skipped"].append(p))
    bus.subscribe("fact_added", lambda t, p: seen["facts"].append(p))
    return bus, seen


# --------------------------------------------------------------------------- #
# REGRESSION: zero rules is a strict no-op
# --------------------------------------------------------------------------- #
def test_zero_rules_no_triggered_steps(tmp_path):
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https")]
    cfg = _setup(tmp_path)                    # triggers_enabled default True, empty rules
    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg)
    # the producer ran; NO probe ran; no finding carries a trigger tag
    assert PROBE_RUNS == []
    modules = {f.module for f in store.findings()}
    assert "red.recprobe" not in modules
    assert not any("triggered" in f.tags for f in store.findings())


def test_zero_rules_identical_to_triggers_off(tmp_path):
    """Enabling triggers with zero rules must yield the same findings/assets as
    turning the engine off entirely (ignoring volatile run_id/timestamps)."""
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https"), ("10.77.1.6", 22, "ssh")]

    cfg_on = _setup(tmp_path / "on")
    cfg_on.triggers_enabled = True
    store_on = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg_on)

    cfg_off = _setup(tmp_path / "off")
    cfg_off.triggers_enabled = False
    store_off = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg_off)

    def shape(store):
        findings = [(f.module, f.type, f.severity, f.target, f.title, tuple(f.tags))
                    for f in store.findings()]
        assets = [(a.ip, a.kind, tuple(a.open_ports)) for a in store.assets()]
        return findings, assets

    assert shape(store_on) == shape(store_off)


# --------------------------------------------------------------------------- #
# in-scope trigger runs the probe with the right target/port/options
# --------------------------------------------------------------------------- #
def test_in_scope_trigger_runs_recording_probe(tmp_path):
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https")]
    cfg = _setup(tmp_path, rules=_HTTPS_RULE)
    bus, seen = _events()
    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg, events=bus)

    assert len(PROBE_RUNS) == 1
    module, target, port, options, depth, rule = PROBE_RUNS[0]
    assert module == "red.recprobe" and target == "10.77.1.5" and port == 443
    assert options == {"quick": True} and depth == 1 and rule == "probe_https"
    # event + provenance
    assert len(seen["queued"]) == 1 and seen["queued"][0]["target"] == "10.77.1.5"
    probe_findings = [f for f in store.findings() if f.module == "red.recprobe"]
    assert probe_findings and "triggered" in probe_findings[0].tags
    assert "rule:probe_https" in probe_findings[0].tags
    assert "depth:1" in probe_findings[0].tags


def test_non_matching_service_does_not_trigger(tmp_path):
    global PRODUCED
    PRODUCED = [("10.77.1.5", 22, "ssh")]     # rule only matches https
    cfg = _setup(tmp_path, rules=_HTTPS_RULE)
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg)
    assert PROBE_RUNS == []


# --------------------------------------------------------------------------- #
# guardrails end-to-end
# --------------------------------------------------------------------------- #
def test_out_of_scope_trigger_rejected_failclosed(tmp_path):
    global PRODUCED
    PRODUCED = [("8.8.8.8", 443, "https")]    # outside the launch CIDR
    cfg = _setup(tmp_path, rules=_HTTPS_RULE)
    bus, seen = _events()
    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg, events=bus)
    # Two fail-closed layers now protect this. The out-of-scope service is emitted
    # as an asset, so the store's scope gate drops it before it ever becomes a
    # trigger candidate — the probe never runs and no out-of-scope asset leaks into
    # the report/baseline. (The trigger's own scope-lock, exercised directly in
    # tests/core/test_scope.py, remains the backstop for any non-asset source.)
    assert PROBE_RUNS == []
    assert all(a.ip != "8.8.8.8" for a in store.assets())


def test_wireless_empty_scope_rejects_all_triggers(tmp_path):
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https")]
    cfg = _setup(tmp_path, rules=_HTTPS_RULE)
    bus, seen = _events()
    # empty launch target (wireless run) -> scope cannot be decided -> fail closed
    orchestrator.run_workflow("probe_flow", "", config=cfg, events=bus)
    assert PROBE_RUNS == []
    assert seen["skipped"] and "scope-lock" in seen["skipped"][0]["reason"]


def test_task_count_budget_caps_triggers(tmp_path):
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https"), ("10.77.1.6", 443, "https"),
                ("10.77.1.7", 443, "https")]
    cfg = _setup(tmp_path, rules=_HTTPS_RULE)
    cfg.max_triggered_tasks = 1
    bus, seen = _events()
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg, events=bus)
    assert len(PROBE_RUNS) == 1                      # only one ran
    assert any("max_triggered_tasks" in s["reason"] for s in seen["skipped"])


def test_dedup_prevents_duplicate_task(tmp_path):
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https")]
    # Run the producer twice in the workflow: the same service re-appears, but the
    # (module, target, port) task — and the (rule, fact) pair — must not re-fire;
    # the probe runs exactly once.
    cfg = _setup(tmp_path, rules=_HTTPS_RULE, steps="[red.producer, red.producer]")
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg)
    assert len(PROBE_RUNS) == 1


def test_offensive_trigger_refused_unless_authorized(tmp_path):
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https")]
    off_rule = _HTTPS_RULE.replace("run: red.recprobe", "run: red.offprobe")
    cfg = _setup(tmp_path, rules=off_rule)
    cfg.authorized_lab = False                   # explicit opt-out (auth is on by default)
    bus, seen = _events()
    # de-authorized -> refused by the per-task offensive gate
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg, events=bus)
    assert PROBE_RUNS == []
    assert any("offensive module refused" in s["reason"] for s in seen["skipped"])


def test_offensive_trigger_runs_when_authorized(tmp_path):
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https")]
    off_rule = _HTTPS_RULE.replace("run: red.recprobe", "run: red.offprobe")
    cfg = _setup(tmp_path, rules=off_rule)
    cfg.authorized_lab = True
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg, authorized=True)
    assert len(PROBE_RUNS) == 1 and PROBE_RUNS[0][0] == "red.offprobe"


def test_kb_populated_but_result_unchanged_with_zero_rules(tmp_path):
    """Facts are written to the KB (fact_added fires) yet the RunResult is the
    producer's output only — proof the KB is a side store, not part of results."""
    global PRODUCED
    PRODUCED = [("10.77.1.5", 443, "https")]
    cfg = _setup(tmp_path)                    # zero rules
    bus, seen = _events()
    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg, events=bus)
    assert seen["facts"], "KB should still be populated with zero rules"
    # result holds exactly the producer's finding (+ no trigger findings)
    assert [f.module for f in store.findings()] == ["red.producer"]
