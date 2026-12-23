# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine L1 — goal model + honest plan resolver.

Deterministic, no network: resolve_plan reads a tmp workflows.yaml and an
injected readiness probe. Covers every goal, the profile precedence, the honest
convergence estimate, graceful degradation for a not-yet-built workflow, and
readiness propagation into the plan + notes.
"""
from __future__ import annotations

import pytest

from core.config import Config
from core.goals import (GOALS, goals_public,
                        resolve_plan, workflow_plan)

WF = (
    "quick_recon: { profile: quick, steps: [red.recon_nmap] }\n"
    "vuln_audit: { profile: deep, steps: [red.recon_nmap, red.detect, blue.vuln_match] }\n"
    "watch: { profile: standard, steps: [blue.passive_intel, blue.ids_monitor, blue.capture_tshark] }\n"
    "wireless_survey: { profile: standard, steps: [blue.kismet_monitor, red.wifi_scan, blue.esp_sensor] }\n"
    "deep_assessment: { profile: paranoid, steps: [red.recon_nmap] }\n"
    # NOTE: full_spectrum deliberately absent — it is built in L6. The
    # "everything" goal must still resolve gracefully.
)


def _cfg(tmp_path):
    cfg = Config(root=tmp_path)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(WF, encoding="utf-8")
    return cfg


# --- catalogue --------------------------------------------------------------
def test_goals_catalogue_is_ordered_and_complete():
    keys = list(GOALS)
    assert keys == ["assess", "watch", "wireless", "quick", "everything"]
    pub = goals_public()
    assert [g["key"] for g in pub] == keys
    for g in pub:                                   # every goal is presentable
        assert g["title"] and g["description"] and g["icon"] and g["workflow"]


# --- per-goal resolution ----------------------------------------------------
def test_assess_resolves_vuln_audit_chain(tmp_path):
    cfg = _cfg(tmp_path)
    plan = resolve_plan(cfg, "assess", scope=["10.77.1.0/24"])
    assert plan.workflow == "vuln_audit"
    assert plan.profile == "standard"              # goal default (overrides wf's deep)
    assert [s.module for s in plan.steps] == \
        ["red.recon_nmap", "red.detect", "blue.vuln_match"]
    assert all(s.available for s in plan.steps)    # stub probe -> all available
    assert not plan.convergence
    assert plan.estimate == ("the steps below, then at most 50 follow-up checks on the network "
                             "within 10 min, one step per host: what they find is not followed up")


def test_watch_and_wireless_resolve_composite_workflows(tmp_path):
    cfg = _cfg(tmp_path)
    watch = resolve_plan(cfg, "watch", scope=["10.77.1.0/24"])
    assert watch.workflow == "watch"
    assert [s.module for s in watch.steps] == \
        ["blue.passive_intel", "blue.ids_monitor", "blue.capture_tshark"]
    wifi = resolve_plan(cfg, "wireless", scope=["10.77.1.0/24"])
    assert [s.module for s in wifi.steps] == \
        ["blue.kismet_monitor", "red.wifi_scan", "blue.esp_sensor"]


def test_quick_goal_uses_quick_profile(tmp_path):
    cfg = _cfg(tmp_path)
    plan = resolve_plan(cfg, "quick", target="10.77.1.5", scope=["10.77.1.5"])
    assert plan.workflow == "quick_recon" and plan.profile == "quick"
    assert plan.estimate == "the steps below, no follow-up checks" and not plan.convergence
    assert plan.target == "10.77.1.5"


def test_everything_goal_is_convergence_even_before_full_spectrum_exists(tmp_path):
    cfg = _cfg(tmp_path)
    plan = resolve_plan(cfg, "everything", scope=["10.77.1.0/24"])
    assert plan.workflow == "full_spectrum" and plan.profile == "max"
    assert plan.convergence is True and plan.estimate == "nothing to run"
    # full_spectrum isn't built yet -> no steps, but a clear note, no crash.
    assert plan.steps == []
    assert any("full_spectrum" in n for n in plan.notes)


# --- profile precedence (depth control overrides the goal default) ----------
def test_explicit_profile_overrides_goal_default(tmp_path):
    cfg = _cfg(tmp_path)
    plan = resolve_plan(cfg, "assess", profile="paranoid", scope=["10.77.1.0/24"])
    assert plan.profile == "paranoid"
    # it repeats while something new turns up, but within limits: 500 checks, 40 minutes
    assert plan.convergence is False
    assert "at most 500 follow-up checks on the network within 40 min" in plan.estimate


@pytest.mark.parametrize("limits,text,open_ended", [
    ({}, "follow-up checks until nothing new turns up", True),
    ({"max_total_tasks": 30}, "then at most 30 follow-up checks on the network", False),
    ({"wall_clock_seconds": 90}, "then follow-up checks within 90 s", False),
    ({"wall_clock_seconds": 5400}, "then follow-up checks within 90 min", False),
    ({"wall_clock_seconds": 150}, "then follow-up checks within 2.5 min", False),
    ({"max_depth": 2}, "then follow-up checks, up to 2 in a row for one host", False),
    # nothing repeats them: one step per host, whatever number the depth field holds
    ({"max_depth": 7, "enabled_categories": ["detect"]},
     "then follow-up checks, one step per host: what they find is not followed up", False),
    ({"enabled_categories": []}, "no follow-up checks", False),
])
def test_the_estimate_names_the_limits_this_run_has(tmp_path, limits, text, open_ended):
    """No limit of time, number or depth is what makes a run open-ended, not its depth's
    name; and what was typed on the page counts, not what the depth would set."""
    cfg = _cfg(tmp_path)
    for plan in (resolve_plan(cfg, "assess", profile="max", overrides=limits),
                 workflow_plan(cfg, "vuln_audit", profile="max", overrides=limits)):
        assert text in plan.estimate and plan.convergence is open_ended
        assert open_ended == ("how long depends" in plan.estimate)


def test_the_watch_goal_says_when_it_probes():
    text = GOALS["watch"].description
    assert "Listens only" in text and "unless you give a scope" in text


# --- categories switched off for this run ------------------------------------
def test_a_step_whose_category_was_unticked_is_shown_as_left_out(tmp_path):
    cfg = _cfg(tmp_path)
    for plan in (resolve_plan(cfg, "assess", overrides={"enabled_categories": ["cve_match"]}),
                 workflow_plan(cfg, "vuln_audit", overrides={"enabled_categories": ["cve_match"]})):
        assert [(s.module, s.available, s.reason) for s in plan.steps] == [
            ("red.recon_nmap", True, ""), ("red.detect", False, "switched off for this run"),
            ("blue.vuln_match", True, "")]
        assert not [n for n in plan.notes if "will skip" in n]      # nothing is missing for it


def test_a_plan_of_which_nothing_is_left_says_so(tmp_path):
    cfg = _cfg(tmp_path)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "cves: { profile: standard, steps: [blue.vuln_match] }\n", encoding="utf-8")
    plan = workflow_plan(cfg, "cves", overrides={"enabled_categories": ["detect"]})
    assert plan.runnable_steps == [] and plan.estimate == "nothing to run"


# --- readiness propagation --------------------------------------------------
def test_readiness_probe_marks_unavailable_steps_and_notes(tmp_path):
    cfg = _cfg(tmp_path)

    def probe(module):
        if module == "blue.vuln_match":
            return (False, "no local vulnerability database")
        return (True, "")

    plan = resolve_plan(cfg, "assess", scope=["10.77.1.0/24"], readiness=probe)
    by = {s.module: s for s in plan.steps}
    assert by["blue.vuln_match"].available is False
    assert "vulnerability database" in by["blue.vuln_match"].reason
    assert by["red.recon_nmap"].available is True
    assert [s.module for s in plan.runnable_steps] == ["red.recon_nmap", "red.detect"]
    assert any("1 of 3 modules will skip" in n for n in plan.notes)


def test_probe_exception_degrades_to_available(tmp_path):
    cfg = _cfg(tmp_path)

    def boom(_module):
        raise RuntimeError("probe blew up")

    plan = resolve_plan(cfg, "quick", scope=["10.77.1.5"], readiness=boom)
    assert plan.steps and all(s.available for s in plan.steps)   # never crashes


def test_empty_scope_is_noted(tmp_path):
    cfg = _cfg(tmp_path)
    plan = resolve_plan(cfg, "assess")             # no scope
    assert any("no scope declared" in n for n in plan.notes)


# --- contract ---------------------------------------------------------------
def test_unknown_goal_raises(tmp_path):
    cfg = _cfg(tmp_path)
    with pytest.raises(ValueError):
        resolve_plan(cfg, "does-not-exist")


def test_plan_as_dict_roundtrips(tmp_path):
    cfg = _cfg(tmp_path)
    d = resolve_plan(cfg, "assess", scope=["10.77.1.0/24"]).as_dict()
    assert d["goal"] == "assess" and d["workflow"] == "vuln_audit"
    assert isinstance(d["steps"], list) and d["steps"][0]["module"] == "red.recon_nmap"
    assert "estimate" in d and "convergence" in d
