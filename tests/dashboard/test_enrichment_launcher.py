"""Scan Engine v4 E1 — launcher parsing + EnrichmentOptions building. The per-run
enrichment knobs route through the SAME validated launcher path as every other
option (auth/CSRF/gate live in app.py)."""
from __future__ import annotations

import pytest

from core.config import Config
from dashboard import launcher


def test_parse_enrichment_valid():
    out = launcher.parse_enrichment({
        "profile": "deep", "en_max_depth": "4", "en_max_total_tasks": "80",
        "en_categories": "nse,detect", "en_nse_categories": "safe,vuln"})
    assert out["profile"] == "deep"
    assert out["max_depth"] == 4 and out["max_total_tasks"] == 80
    assert out["enabled_categories"] == ["nse", "detect"]
    assert out["nse_categories"] == ["safe", "vuln"]


def test_parse_enrichment_blank_fields_omitted():
    out = launcher.parse_enrichment({"profile": "", "en_max_depth": "", "en_categories": ""})
    assert out == {}                      # nothing set -> fall back to profile default


@pytest.mark.parametrize("form", [
    {"profile": "ultra"},
    {"en_max_depth": "51"},
    {"en_max_depth": "-3"},
    {"en_max_depth": "abc"},
    {"en_max_total_tasks": "100001"},
    {"en_wall_clock_seconds": "-1"},
    {"en_categories": "nse,bogus"},
    {"en_nse_categories": "safe,evil"},
])
def test_parse_enrichment_rejects_bad_input(form):
    with pytest.raises(ValueError):
        launcher.parse_enrichment(form)


def test_zero_means_no_limit():
    out = launcher.parse_enrichment({"en_max_depth": "0", "en_max_total_tasks": " 0 ",
                                     "en_wall_clock_seconds": "0"})
    assert out == {"max_depth": 0, "max_total_tasks": 0, "wall_clock_seconds": 0}


def test_none_ticked_is_not_the_same_as_left_blank():
    out = launcher.parse_enrichment({"en_categories": "none", "en_nse_categories": ""})
    assert out == {"enabled_categories": []}


def _cfg_with_wf(tmp_path, name, profile):
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    body = f"{name}:\n"
    if profile:
        body += f"  profile: {profile}\n"
    body += "  steps: [red.recon_nmap]\n"
    (wf / "workflows.yaml").write_text(body, encoding="utf-8")
    return Config(root=tmp_path)


def test_enrichment_from_options_form_profile_overrides_workflow(tmp_path):
    cfg = _cfg_with_wf(tmp_path, "myflow", profile="quick")
    opts = launcher.enrichment_from_options(cfg, "myflow", {"profile": "deep", "max_depth": 7})
    assert opts.profile == "deep" and opts.max_depth == 7


def test_limits_of_zero_and_an_empty_choice_reach_the_run(tmp_path):
    cfg = _cfg_with_wf(tmp_path, "myflow", profile="deep")
    options = launcher.parse_options(cfg, "myflow", {
        "en_max_depth": "0", "en_max_total_tasks": "0", "en_wall_clock_seconds": "0",
        "en_categories": "none"})
    opts = launcher.enrichment_from_options(cfg, "myflow", options)
    assert (opts.max_depth, opts.max_total_tasks, opts.wall_clock_seconds) == (0, 0, 0)
    assert not opts.enabled_categories and opts.nse_categories       # NSE: the depth's own


def test_enrichment_from_options_uses_workflow_profile(tmp_path):
    cfg = _cfg_with_wf(tmp_path, "myflow", profile="paranoid")
    opts = launcher.enrichment_from_options(cfg, "myflow", {})
    assert opts.profile == "paranoid"


def test_enrichment_from_options_without_any_depth_is_the_default_one(tmp_path):
    cfg = _cfg_with_wf(tmp_path, "myflow", profile=None)
    assert launcher.enrichment_from_options(cfg, "myflow", {}).profile == "standard"
    cfg.default_profile = "deep"
    assert launcher.enrichment_from_options(cfg, "myflow", {}).profile == "deep"
