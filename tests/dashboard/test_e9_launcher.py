# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine v4 E9 — launcher polish + full option review. Every phase's
enrichment knob appears in the panel, pre-filled from the profile and
overridable; a full POST yields the exact per-run EnrichmentOptions; invalid
input is rejected; readonly blocks launches; the offensive gate is unaffected."""
from __future__ import annotations

import re

from fastapi.testclient import TestClient

from core.config import Config
from core.enrichment import (ALL_CATEGORIES, CATEGORY_HELP, PROFILE_PRESETS,
                             PROFILES, profile_presets_public)
from dashboard import launcher
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def _env(tmp_path, *, readonly=False):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(
        "vuln_audit: { profile: deep, steps: [red.recon_nmap] }\n", encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def _login(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)
    return csrf


# --- static helpers ---------------------------------------------------------
def test_category_help_covers_every_category():
    assert set(CATEGORY_HELP) == set(ALL_CATEGORIES)
    assert all(CATEGORY_HELP[c].strip() for c in ALL_CATEGORIES)


def test_profile_presets_public_matches_presets():
    pub = profile_presets_public()
    assert set(pub) == set(PROFILES)
    for name, p in PROFILE_PRESETS.items():
        assert pub[name]["max_depth"] == p.max_depth
        assert pub[name]["max_total_tasks"] == p.max_total_tasks
        assert pub[name]["categories"] == sorted(p.categories)


# --- panel renders every knob ----------------------------------------------
def test_scan_panel_shows_all_categories_help_and_reset(tmp_path):
    _, _, app = _env(tmp_path)
    c = TestClient(app)
    _login(c)
    body = c.get("/scan?workflow=vuln_audit").text
    for cat in ALL_CATEGORIES:                           # every category is a checkbox
        assert f'value="{cat}"' in body
    assert 'id="en_reset"' in body and "Reset to profile defaults" in body
    assert 'id="en_presets"' in body                     # presets JSON for the reset control
    # a help string is surfaced as a tooltip
    assert CATEGORY_HELP["fixpoint_loop"] in body
    # deep profile pre-filled its budgets
    assert str(PROFILE_PRESETS["deep"].max_total_tasks) in body


# --- a full POST yields the exact per-run EnrichmentOptions -----------------
def test_full_override_post_yields_exact_options(tmp_path):
    cfg, _, _ = _env(tmp_path)
    form = {
        "profile": "paranoid", "en_max_depth": "5", "en_max_total_tasks": "99",
        "en_wall_clock_seconds": "1234",
        "en_categories": "detect,cve_match,nse,fixpoint_loop,adaptive_depth",
        "en_nse_categories": "safe,default,vuln",
    }
    parsed = launcher.parse_options(cfg, "vuln_audit", form)
    opts = launcher.enrichment_from_options(cfg, "vuln_audit", parsed)
    assert opts.profile == "paranoid"
    assert (opts.max_depth, opts.max_total_tasks, opts.wall_clock_seconds) == (5, 99, 1234)
    assert opts.enabled_categories == frozenset(
        {"detect", "cve_match", "nse", "fixpoint_loop", "adaptive_depth"})
    assert opts.nse_categories == frozenset({"safe", "default", "vuln"})


def test_blank_overrides_fall_back_to_profile(tmp_path):
    cfg, _, _ = _env(tmp_path)
    parsed = launcher.parse_options(cfg, "vuln_audit", {})   # no form overrides
    opts = launcher.enrichment_from_options(cfg, "vuln_audit", parsed)
    assert opts.profile == "deep"                           # workflow's declared profile
    assert opts.max_total_tasks == PROFILE_PRESETS["deep"].max_total_tasks


# --- guards: readonly + the offensive gate ----------------------------------
def test_readonly_blocks_launch(tmp_path):
    _, _, app = _env(tmp_path, readonly=True)
    c = TestClient(app)
    csrf = _login(c)
    r = c.post("/run/vuln_audit", data={"target": "10.10.1.0/24",
                                        "profile": "paranoid", "csrf": csrf},
               follow_redirects=False)
    assert r.status_code == 403                             # read-only: scans disabled
    assert "Read-only" in r.text


def test_enrichment_options_carry_no_authorization(tmp_path):
    # Selecting offensive categories in the launcher must NOT imply the lab gate;
    # the gate stays with config.authorized_lab + SENTINEL_AUTHORIZED at run time.
    cfg, _, _ = _env(tmp_path)
    parsed = launcher.parse_options(cfg, "vuln_audit",
                                    {"profile": "paranoid",
                                     "en_categories": ",".join(sorted(ALL_CATEGORIES))})
    opts = launcher.enrichment_from_options(cfg, "vuln_audit", parsed)
    assert not hasattr(opts, "authorized_lab") and not hasattr(opts, "authorized")
    # Authorization is a config/Settings concern, never carried by launcher options.
    assert "authorized" not in parsed and "authorized_lab" not in parsed
