"""Scan Engine v4 E1 — EnrichmentOptions, profiles, precedence resolver, and the
orchestrator's category gating + budget threading + stats recording. Pure where
possible; the orchestrator path uses a synthetic producer + a category-tagged
probe rule (no real scans/network)."""
from __future__ import annotations

import pytest

from core import orchestrator, registry
from core.config import Config
from core.enrichment import (ALL_CATEGORIES, DEFAULT_PROFILE, PROFILES,
                             EnrichmentOptions, legacy_options, option_notes,
                             options_for_profile, resolve_options)
from core.module import Manifest, Module


# --------------------------- pure: profiles + resolver ---------------------
def test_profiles_present_and_standard_matches_today():
    # L6 adds "max" after paranoid; the pre-L6 four keep their order.
    assert PROFILES == ("quick", "standard", "deep", "paranoid", "max")
    std = options_for_profile("standard")
    # standard reproduces pre-v4 budgets + firing exactly
    assert (std.max_depth, std.max_total_tasks, std.wall_clock_seconds) == (3, 50, 600)
    assert "detect" in std.enabled_categories and "cve_match" in std.enabled_categories


def test_profile_budgets_scale():
    q, p = options_for_profile("quick"), options_for_profile("paranoid")
    assert q.max_depth < p.max_depth
    assert q.max_total_tasks < p.max_total_tasks
    assert q.enabled_categories == frozenset()          # quick chains nothing
    assert p.enabled_categories == ALL_CATEGORIES       # paranoid = everything


def test_unknown_profile_falls_back_to_default():
    assert options_for_profile("nope").profile == DEFAULT_PROFILE


def test_rule_allowed_untagged_always_fires():
    opts = options_for_profile("quick")          # no categories enabled
    assert opts.rule_allowed("") is True          # untagged -> always
    assert opts.rule_allowed("nse") is False      # tagged + disabled -> no


def test_legacy_options_fires_base_and_untagged_not_v4():
    cfg = Config(root="/tmp", max_triggered_tasks=7, max_trigger_depth=2,
                 chain_wall_clock_seconds=99)
    opts = legacy_options(cfg)
    assert opts.all_categories is True            # legacy marker (suppresses stats)
    assert opts.rule_allowed("") is True          # untagged / custom rule still fires
    assert opts.rule_allowed("detect") is True    # base (pre-v4) categories fire
    assert opts.rule_allowed("cve_match") is True
    assert opts.rule_allowed("passive_feed") is False  # v4 enrichment OFF in legacy
    assert opts.rule_allowed("nse") is False
    assert (opts.max_depth, opts.max_total_tasks, opts.wall_clock_seconds) == (2, 7, 99)


def test_resolver_precedence_form_over_profile():
    opts = resolve_options(profile="deep",
                           overrides={"max_depth": 9, "enabled_categories": ["nse"]})
    assert opts.profile == "deep"
    assert opts.max_depth == 9                            # form override wins
    assert opts.enabled_categories == frozenset({"nse"})  # replaced, validated


def test_resolver_workflow_profile_then_config_default():
    assert resolve_options(workflow_profile="paranoid").profile == "paranoid"
    cfg = Config(root="/tmp", default_profile="deep")
    assert resolve_options(config=cfg).profile == "deep"
    assert resolve_options().profile == DEFAULT_PROFILE


def test_resolver_rejects_bad_override_values_silently():
    # negative / non-numeric budgets ignored; unknown categories filtered out
    opts = resolve_options(profile="standard",
                           overrides={"max_depth": -1, "max_total_tasks": "lots",
                                      "enabled_categories": ["bogus", "nse"]})
    assert opts.max_depth == 3 and opts.max_total_tasks == 50   # -> profile default
    assert opts.enabled_categories == frozenset({"nse"})  # bogus filtered


def test_resolver_accepts_zero_as_no_limit():
    # 0 used to be dropped, so an "uncapped" budget could not be asked for: the form
    # value silently became the profile's cap. 0 means the same here as in the presets.
    opts = resolve_options(profile="deep", overrides={
        "max_depth": 0, "max_total_tasks": 0, "wall_clock_seconds": 0})
    assert (opts.max_depth, opts.max_total_tasks, opts.wall_clock_seconds) == (0, 0, 0)


def test_option_notes_name_selections_that_cannot_work():
    def notes(*cats, steps=()):
        return option_notes(EnrichmentOptions(enabled_categories=frozenset(cats)), steps)
    assert "without cve_match" in notes("cve_verify")[0]
    assert "without fixpoint_loop" in notes("cve_match", "exploit_lookup")[0]
    assert notes("cve_match", "cve_verify", "fixpoint_loop") == []
    # a workflow that matches CVEs as a step feeds the rule at the first hop
    assert notes("cve_verify", steps=["blue.vuln_match"]) == []
    for name in PROFILES:                                 # no preset contradicts itself
        assert option_notes(options_for_profile(name)) == []


# --------------------------- orchestrator gating ---------------------------
PROBE_RUNS: list = []


class _Producer(Module):
    manifest = Manifest(name="red.producer", category="red", title="Producer",
                        description="emits a deterministic https service")

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        ctx.store.add_asset(ip="10.77.1.5", alive=True, kind="host", open_ports=[443],
                            ports=[{"port": 443, "proto": "tcp", "service": "https"}])
        ctx.store.add_finding(module=self.manifest.name, type="open_service",
                              severity="info", target="10.77.1.5", title="https on 10.77.1.5:443")


class _Probe(Module):
    manifest = Manifest(name="red.recprobe", category="red", title="Probe",
                        description="records triggering")

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        PROBE_RUNS.append(ctx.target)
        ctx.store.add_finding(module=self.manifest.name, type="probe_result",
                              severity="low", target=ctx.target, title="probed")


_RULE = (
    "rules:\n"
    "  - id: probe_https\n"
    "    when: {kind: service, match: {name: {in: [https]}}}\n"
    "    run: red.recprobe\n"
    "    target_from: host\n"
    "    port_from: port\n"
    "    category: nse\n"
)
# Same rule with no category — a legacy/custom rule that always fires.
_UNTAGGED_RULE = _RULE.replace("    category: nse\n", "")


@pytest.fixture(autouse=True)
def _doubles():
    global PROBE_RUNS
    PROBE_RUNS = []
    registry.discover()
    reg = registry._REG
    for cls in (_Producer, _Probe):
        reg[cls.manifest.name] = cls
    try:
        yield
    finally:
        reg.pop("red.producer", None)
        reg.pop("red.recprobe", None)


def _cfg(tmp_path, rule: str = _RULE):
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text("probe_flow: {steps: [red.producer]}\n", encoding="utf-8")
    (wf / "triggers.yaml").write_text(rule, encoding="utf-8")
    return Config(root=tmp_path)


def test_category_enabled_fires_rule(tmp_path):
    opts = EnrichmentOptions(profile="deep", enabled_categories=frozenset({"nse"}))
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=_cfg(tmp_path), options=opts)
    assert PROBE_RUNS == ["10.77.1.5"]


def test_category_disabled_skips_rule(tmp_path):
    opts = EnrichmentOptions(profile="standard", enabled_categories=frozenset({"detect"}))
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=_cfg(tmp_path), options=opts)
    assert PROBE_RUNS == []                                # nse not enabled -> no fire


def test_legacy_fires_untagged_rule(tmp_path):
    # No options + no profile -> legacy. An UNTAGGED (custom/pre-v4) rule still fires.
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24",
                              config=_cfg(tmp_path, _UNTAGGED_RULE))
    assert PROBE_RUNS == ["10.77.1.5"]


def test_legacy_skips_v4_category_rule(tmp_path):
    # A v4-enrichment-category rule does NOT fire on a legacy (no-profile) run.
    orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=_cfg(tmp_path, _RULE))
    assert PROBE_RUNS == []


def test_stats_enrichment_recorded_only_when_profiled(tmp_path):
    opts = EnrichmentOptions(profile="deep", enabled_categories=frozenset({"nse"}))
    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24",
                                      config=_cfg(tmp_path), options=opts)
    assert store.run.stats.get("enrichment", {}).get("profile") == "deep"


def test_stats_enrichment_absent_on_legacy(tmp_path):
    store = orchestrator.run_workflow("probe_flow", "10.77.1.0/24", config=_cfg(tmp_path))
    assert "enrichment" not in store.run.stats       # legacy path = byte-identical
