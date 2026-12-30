# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine L6 — the "everything" scan (full_spectrum) at maximum strength.

Reuses the E7 synthetic chaining probe to prove the uncapped "max" run
terminates by CONVERGENCE (no caps) even on a worst-case fan-out, that the
self-preservation guard stops gracefully, that scope-lock still holds, and that
intrusive/offensive work is auto-authorized in scope with no prompt — while
paranoid and every other profile stay unchanged. No network.
"""
from __future__ import annotations

import pytest

from core import orchestrator, readiness, registry
from core.config import Config
from core.enrichment import (ALL_CATEGORIES, PROFILE_PRESETS, PROFILES,
                            NSE_CATEGORY_CHOICES, options_for_profile)
from core.module import Manifest, Module
from core.triggers import RUNAWAY_DEPTH, TriggerGuardrails, TriggerTask
from core.radio import STEPS
from core.workflows import profile_for, steps_for

PROBE_DEPTHS: list = []


class _Producer(Module):
    manifest = Manifest(name="red.producer", category="red", title="P",
                        description="emits initial https services")
    EMIT = [("10.77.1.5", 443)]

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        for ip, port in self.EMIT:
            ctx.store.add_asset(ip=ip, alive=True, kind="host", open_ports=[port],
                                ports=[{"port": port, "proto": "tcp", "service": "https"}])


class _ChainProbe(Module):
    manifest = Manifest(name="red.chainprobe", category="red", title="C",
                        description="chains: emits a new https service each hop")

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        tr = ctx.trigger or {}
        depth = tr.get("depth", 0)
        PROBE_DEPTHS.append((ctx.target, depth))
        port = 1000 + depth                       # a NEW service each hop -> worst-case fan-out
        ctx.kb.add_fact("service", {"host": ctx.target, "port": port, "proto": "tcp",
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
    _Producer.EMIT = [("10.77.1.5", 443)]
    registry.discover()
    reg = registry._REG
    for cls in (_Producer, _ChainProbe):
        reg[cls.manifest.name] = cls
    try:
        yield
    finally:
        reg.pop("red.producer", None)
        reg.pop("red.chainprobe", None)


def _cfg(tmp_path, **over):
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text("probe_flow: {steps: [red.producer]}\n", encoding="utf-8")
    (wf / "triggers.yaml").write_text(_RULE, encoding="utf-8")
    cfg = Config(root=tmp_path)
    cfg.authorized_lab = True                      # appliance lab-authorized
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


# --- workflow + profile static facts ----------------------------------------
def test_full_spectrum_includes_every_module():
    cfg = Config()                                  # THIS checkout's workflows.yaml
    steps = steps_for(cfg, "full_spectrum")
    expected = {"red.recon_nmap", "red.detect", "red.nse_enum", "red.vhost_enum",
                "blue.vuln_match", "red.cve_verify", "blue.device_enrich",
                "blue.passive_intel", "blue.ids_monitor", "blue.kismet_monitor",
                "blue.esp_sensor", "red.wifi_scan", "blue.capture_tshark", "blue.tripwire", *STEPS}
    assert set(steps) == expected and len(steps) == len(expected) == 21
    assert profile_for(cfg, "full_spectrum") == "max"


def test_max_profile_is_uncapped_and_auto_authorized():
    m = options_for_profile("max")
    assert (m.max_depth, m.max_total_tasks, m.wall_clock_seconds) == (0, 0, 0)  # uncapped
    assert m.auto_authorize_in_scope is True and m.credentialed is True
    assert m.category_on("fixpoint_loop") and m.category_on("adaptive_depth")
    assert m.enabled_categories == ALL_CATEGORIES
    # full_spectrum deepens NSE to every NON-crashing category by default; the
    # crash/compromise tier stays OFF until the operator ticks it (but is selectable).
    for c in ("safe", "discovery", "vuln", "auth", "intrusive", "malware"):
        assert c in m.nse_categories
    for c in ("dos", "exploit", "brute", "fuzzer"):
        assert c not in m.nse_categories and c in NSE_CATEGORY_CHOICES
    assert "max" in PROFILES


def test_paranoid_and_others_unchanged():
    # the regression anchor: paranoid keeps its exact budgets + no auto-authorize.
    p = PROFILE_PRESETS["paranoid"]
    assert (p.max_depth, p.max_total_tasks, p.wall_clock_seconds) == (5, 500, 2400)
    assert p.auto_authorize is False and p.credentialed is False
    for name in ("quick", "standard", "deep", "paranoid"):
        o = options_for_profile(name)
        assert o.auto_authorize_in_scope is False and o.credentialed is False


# --- convergence on an uncapped run (worst-case fan-out) --------------------
def test_max_terminates_by_convergence_no_caps(tmp_path):
    cfg = _cfg(tmp_path)
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg,
                              options=options_for_profile("max"))
    # Uncapped (0/0/0) yet it STOPS. A chain over a finite scope converges through
    # dedup; this probe emits a new port on every hop, which never converges, so the
    # runaway ceiling ends it.
    assert len(PROBE_DEPTHS) == RUNAWAY_DEPTH
    # Truly uncapped: adaptive depth shares out a FINITE budget, so with none set it no
    # longer holds the chain at two hops (it did: "max" could never go deeper).
    assert max(d for _, d in PROBE_DEPTHS) > PROFILE_PRESETS["paranoid"].max_depth


# --- the self-preservation guard stops gracefully ---------------------------
def test_self_preservation_guard_stops(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, min_free_disk_bytes=10**15)     # impossible floor -> always "low"
    monkeypatch.setattr(readiness, "_free_disk_bytes", lambda root: 1000)
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg,
                              options=options_for_profile("max"))
    # the guard tripped: a stop finding is recorded and the chain did not run away
    assert len(PROBE_DEPTHS) < 500
    reason = orchestrator._resource_stop(cfg)
    assert "self-preservation" in reason


def test_resource_stop_quiet_when_healthy(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(readiness, "_free_disk_bytes", lambda root: 10**12)
    monkeypatch.setattr(readiness, "_free_mem_bytes", lambda: 10**12)
    assert orchestrator._resource_stop(cfg) == ""


# --- scope-lock still bounds active work under max --------------------------
def test_scope_lock_holds_under_max():
    g = TriggerGuardrails(
        launch_target="10.77.1.0/24", max_tasks=0, max_depth=0, wall_clock_seconds=0,
        authorized_run=True, authorized_lab=True, is_offensive=lambda n: True,
        scope=["10.77.1.0/24"])
    out = TriggerTask(rule_id="r", module="red.pd_scan", target="8.8.8.8",
                      port=443, options={}, depth=1, fact_key="f")
    ok, reason = g.check(out)
    assert not ok and "scope" in reason                  # out-of-scope rejected even uncapped


def test_max_auto_authorizes_offensive_in_scope():
    # effective authorization folds in auto_authorize when the lab is authorized,
    # so an offensive task passes with NO per-run prompt (authorized_run False here).
    g = TriggerGuardrails(
        launch_target="10.77.1.0/24", max_tasks=0, max_depth=0, wall_clock_seconds=0,
        authorized_run=True,                              # orchestrator folds auto_auth in
        authorized_lab=True, is_offensive=lambda n: True, scope=["10.77.1.0/24"])
    t = TriggerTask(rule_id="r", module="red.pd_scan", target="10.77.1.9",
                    port=443, options={}, depth=1, fact_key="f")
    assert g.check(t)[0] is True


# --- no check logs in to a device yet ---------------------------------------
@pytest.mark.parametrize("credentials", ["", "svc:not-a-real-one"])
def test_max_run_says_that_nothing_was_tested_with_credentials(tmp_path, credentials):
    """Also when some are set: the note was missing then, as if they had been used."""
    cfg = _cfg(tmp_path, scan_credentials=credentials)
    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg,
                                      options=options_for_profile("max"))
    note, = [f for f in store.findings() if f.title == "Credentialed checks skipped"]
    assert "No check logs in to a device yet" in note.detail and "are not used" in note.detail
    assert "not-a-real-one" not in store.path.read_text(encoding="utf-8")


# --- regression: a non-max run never emits the L6 extras --------------------
def test_standard_run_has_no_l6_extras(tmp_path):
    cfg = _cfg(tmp_path)
    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=cfg,
                                      options=options_for_profile("standard"))
    titles = [f.title for f in store.findings()]
    assert not any("Credentialed checks skipped" in t for t in titles)
    assert "auto_authorize_in_scope" not in options_for_profile("standard").as_dict()
