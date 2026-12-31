# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase 2 Commit 1: the recon scan-options UI + live estimate endpoint."""
from __future__ import annotations

import html
import re

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from dashboard import launcher
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from tests.core.iw_world import CHIP, NANO, STICK_24, World

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def make_env(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(
        "quick_recon: { steps: [red.recon_nmap] }\n"
        "wifi_scan: { steps: [red.wifi_scan] }\n"
        "full_audit: { steps: [red.recon_nmap, blue.capture_tshark] }\n",
        encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=False, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def login_csrf(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)
    return csrf


def _page(tmp_path):
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    return c.get("/scan?workflow=quick_recon").text


def test_options_ui_renders_all_groups(tmp_path):
    body = _page(tmp_path)
    # "NSE scripts" is intentionally NOT a recon group: NSE selection lives only in
    # the enrichment "NSE script categories" (service-aware red.nse_enum).
    for group in ("Host discovery", "Ports", "Scan technique", "Version detection",
                  "OS detection", "Timing"):
        assert group in body, group
    assert 'name="nmap_scripts"' not in body
    assert "Advanced options" in body
    # presets one-click
    assert 'name="nmap_preset"' in body
    for p in ("quick", "standard", "thorough", "deep"):
        assert f'value="{p}"' in body


def test_options_ui_has_descriptions_and_time_impact(tmp_path):
    body = _page(tmp_path)
    assert "time impact:" in body
    assert "Nmap Scripting Engine" in body or "NSE" in body


def test_technique_is_multi_select_checkboxes_with_root_flags(tmp_path):
    body = _page(tmp_path)
    # multi-select: checkboxes feeding one hidden CSV field (not radios)
    assert re.search(r'<input type="hidden" name="nmap_scan_type"', body)
    assert re.search(r'<input type="checkbox" class="tech-cat"[^>]*data-val="syn"', body)
    # root-only techniques flagged + disabled when the dashboard isn't root
    assert "needs root" in body
    assert re.search(r'class="tech-cat"[^>]*data-val="syn"[^>]*disabled', body) \
        or re.search(r'data-val="syn"[^>]*disabled', body)


def test_root_required_and_intrusive_flagged(tmp_path):
    body = _page(tmp_path)
    assert "requires root" in body                  # e.g. OS detection / privileged
    assert "intrusive" in body                      # vuln NSE option flagged


def test_version_intensity_gated_to_sv(tmp_path):
    body = _page(tmp_path)
    # the intensity control declares its dependency; JS greys it unless -sV is on
    assert 'data-requires="nmap_version=on"' in body
    assert "syncIntensity" in body
    assert 'id="f_nmap_version_intensity"' in body


def test_estimate_box_rendered(tmp_path):
    body = _page(tmp_path)
    assert 'id="scan-estimate"' in body and "Estimated scope" in body
    # the estimate is now whole-scan, not recon-only
    assert "whole scan" in body.lower()


def test_estimate_is_global_folds_in_enrichment(tmp_path):
    """The whole-scan estimate folds enrichment chaining + the selected NSE
    categories on top of nmap recon, not recon alone (max profile)."""
    from dashboard import launcher
    core_config, _, _ = make_env(tmp_path)
    est = launcher.global_estimate(core_config, "full_spectrum",
                                   {"profile": "max"}, "10.0.0.5")
    joined = " ".join(est["drivers"]).lower()
    assert "enrichment" in joined          # enrichment folded in
    assert "nse" in joined                 # the selected NSE categories counted
    assert est["category"] in ("slow", "very-slow")
    assert est["intrusive"] is True        # caution-tier NSE (vuln/intrusive) -> intrusive
    # no depth chosen: the estimate is about the one the run will get
    plain = launcher.global_estimate(core_config, "quick_recon", {}, "10.0.0.5")
    assert plain == launcher.global_estimate(core_config, "quick_recon",
                                             {"profile": "standard"}, "10.0.0.5")
    assert "standard enrichment" in plain["drivers"]


def test_estimate_multi_technique(tmp_path):
    """Two techniques at once feed the estimate (UDP present -> very-slow)."""
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    est = c.post("/api/scan/estimate",
                 data={"workflow": "quick_recon", "target": "10.0.0.5",
                       "nmap_scan_type": "syn,udp"}).json()
    assert est["category"] == "very-slow"
    assert any("UDP" in d for d in est["drivers"])


def test_estimate_endpoint_shows_categories_and_drivers(tmp_path):
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    # default -> some category, no high-cost drivers
    base = c.post("/api/scan/estimate",
                  data={"workflow": "quick_recon", "target": "10.0.0.5"}).json()
    assert base["category"] in ("fast", "moderate", "slow", "very-slow")
    # all-ports -> very-slow + named driver
    allp = c.post("/api/scan/estimate",
                  data={"workflow": "quick_recon", "target": "10.0.0.5",
                        "nmap_all_ports": "1"}).json()
    assert allp["category"] == "very-slow" and "all 65535 ports" in allp["drivers"]
    # NSE scripts are no longer a recon-inline launcher field (NSE lives in the
    # enrichment "NSE script categories" that drives red.nse_enum); recon-level
    # vuln-scripts -> intrusive is covered in tests/red/test_recon_nmap.py.
    assert 'name="nmap_scripts"' not in c.get("/scan?workflow=quick_recon").text


def test_estimate_endpoint_requires_auth(tmp_path):
    _, _, app = make_env(tmp_path)
    r = TestClient(app).post("/api/scan/estimate",
                             data={"workflow": "quick_recon"})
    assert r.status_code == 401


# --- estimate relocated to the top + reflects derived recon state ------------
def test_estimate_bar_is_top_level_above_target(tmp_path):
    body = _page(tmp_path)
    assert 'id="scan-estimate-bar"' in body
    # the whole-scan estimate sits ABOVE the target input (top of the form),
    # no longer buried inside the nmap recon panel
    assert body.index('id="scan-estimate-bar"') < body.index('id="scan_target"')


def test_effective_recon_readout_rendered_for_recon(tmp_path):
    body = _page(tmp_path)                       # quick_recon
    assert 'id="est-recon"' in body
    assert "service detection" in body           # the derived -sV state is shown
    assert "OS o" in body                        # "OS on"/"OS off"


def test_estimate_updater_runs_for_non_recon_workflow(tmp_path):
    # the estimate script is no longer gated on recon — it ships (and live-updates)
    # for EVERY workflow, so the top estimate bar is never dead.
    body = _wifi_page(tmp_path)                   # wifi_scan: no nmap panel
    assert 'id="scan-estimate"' in body
    assert "/api/scan/estimate" in body          # updater present
    assert '{% if' not in body                    # no leaked Jinja (gate removed)


def test_global_estimate_effective_only_when_recon(tmp_path):
    from dashboard import launcher
    core_config, _, _ = make_env(tmp_path)
    rec = launcher.global_estimate(core_config, "quick_recon", {}, "10.0.0.5")
    assert "effective" in rec and "version" in rec["effective"]
    assert rec["effective"]["techniques"]        # non-empty technique list
    wifi = launcher.global_estimate(core_config, "wifi_scan", {}, "")
    assert "effective" not in wifi               # no recon step -> no readout


def test_estimate_endpoint_returns_effective(tmp_path):
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    est = c.post("/api/scan/estimate",
                 data={"workflow": "quick_recon", "target": "10.0.0.5"}).json()
    assert "effective" in est
    assert set(est["effective"]) >= {"version", "os", "techniques", "ports"}


# --- Priority 1 widgets: render + real submitting fields preserved -----------
def _wifi_page(tmp_path):
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    return c.get("/scan?workflow=wifi_scan").text


def test_workflow_selector_is_cards(tmp_path):
    body = _page(tmp_path)
    assert 'class="wf-card' in body                       # cards replace the <select>
    assert 'href="/scan?workflow=wifi_scan"' in body      # each workflow is selectable
    assert re.search(r'class="wf-card sel"[^>]*href="/scan\?workflow=quick_recon"', body)  # selected


def test_presets_are_segmented_chips_backed_by_radios(tmp_path):
    body = _page(tmp_path)
    assert 'class="seg"' in body
    assert 'name="nmap_preset"' in body and 'value="deep"' in body   # real field preserved


def test_duration_chips_back_a_real_numeric_field(tmp_path):
    body = _wifi_page(tmp_path)
    assert 'data-dur-for="f_wifi_scan_seconds"' in body and 'data-dur="30"' in body
    assert re.search(r'<input[^>]*id="f_wifi_scan_seconds"[^>]*name="wifi_scan_seconds"', body)


def test_channel_menu_backs_a_real_text_field(tmp_path):
    body = _wifi_page(tmp_path)
    assert 'data-chan-for="f_wifi_scan_channel"' in body and 'data-chan="6"' in body
    assert 'name="wifi_scan_channel"' in body


def test_custom_dropdown_overlays_a_real_select(tmp_path):
    body = _page(tmp_path)
    assert 'class="enh-select"' in body        # the real <select> stays the form field
    assert 'enh-trigger' in body               # the enhancer builds a custom trigger


def test_summary_confirm_modal_present(tmp_path):
    body = _page(tmp_path)
    assert 'id="scan-modal"' in body and "Review scan" in body and "Confirm" in body


# --- collapsible modules + truthful completeness indicator -------------------
def test_modules_are_collapsible_and_persisted(tmp_path):
    body = _page(tmp_path)
    assert 'class="mod open"' in body and 'data-mod="red.recon_nmap"' in body
    assert "mod-body" in body
    assert "sen.mod." in body          # open/closed persisted via localStorage


def test_completeness_indicator_from_server_required_set(tmp_path):
    body = _page(tmp_path)
    # recon genuinely needs a target (server skips without it) -> required=target
    assert 'data-required="target"' in body and "data-mod-dot" in body
    assert "updateCompleteness" in body


def test_module_without_required_shows_no_invented_dot(tmp_path):
    body = _wifi_page(tmp_path)
    # wifi_scan has no required input -> empty required set, no rendered dot (not a lie)
    assert 'data-mod="red.wifi_scan"' in body and 'data-required=""' in body
    assert '<span class="sdot" data-mod-dot>' not in body   # no indicator element rendered


# --- the bands of a Wi-Fi scan ---------------------------------------------------
def _pi(tmp_path, monkeypatch, *plugged):
    world = World(tmp_path, monkeypatch)
    world.plug("wlan0", CHIP, linked=True)
    for i, model in enumerate(plugged, 1):
        world.plug(f"wlan{i}", model)


def _scan_page(tmp_path, workflow="wifi_scan"):
    cfg, _, app = make_env(tmp_path)
    c = TestClient(app)
    return cfg, c, login_csrf(c), html.unescape(c.get(f"/scan?workflow={workflow}").text)


def test_the_page_says_who_listens_where(tmp_path, monkeypatch):
    _pi(tmp_path, monkeypatch, STICK_24)
    _, _, _, body = _scan_page(tmp_path)
    assert re.search(r'<select id="f_wifi_bands" name="wifi_bands"', body)
    assert "<b>2.4 GHz</b> <span>heard with wlan1</span>" in body
    assert "To listen there, plug in a USB stick for 5 GHz." in body
    assert re.search(r'chip-btn pale" data-chan="36" title="nobody can listen on [^"]*36', body)
    assert 'class="chip-btn" data-chan="6">' in body


def test_with_the_stick_no_channel_is_pale(tmp_path, monkeypatch):
    _pi(tmp_path, monkeypatch, STICK_24, NANO)
    _, _, _, body = _scan_page(tmp_path)
    assert "<b>5 GHz</b> <span>heard with wlan2</span>" in body and "chip-btn pale" not in body


def test_automatic_is_the_time_nobody_has_chosen(tmp_path, monkeypatch):
    _pi(tmp_path, monkeypatch, STICK_24)
    cfg, _, _, body = _scan_page(tmp_path)
    assert 'class="chip-btn sel" data-dur="0">automatic</button>' in body
    made = launcher.config_from_options(cfg, launcher.parse_options(
        cfg, "wifi_scan", {"wifi_scan_seconds": "0", "wifi_bands": "5"}))
    assert made.wifi_scan_seconds == 0 and made.wifi_bands == "5"


def test_channels_that_do_not_exist_are_refused(tmp_path):
    cfg, _, _ = make_env(tmp_path)
    assert launcher.parse_options(cfg, "wifi_scan", {"wifi_scan_channel": "149"})
    for bad in ("200", "0", "37", "6,11"):
        with pytest.raises(ValueError):
            launcher.parse_options(cfg, "wifi_scan", {"wifi_scan_channel": bad})


def test_two_steps_share_one_choice_of_bands(tmp_path):
    cfg, _, _ = make_env(tmp_path)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "both: { steps: [red.wifi_scan, blue.kismet_monitor] }\n", encoding="utf-8")
    keys = [s["key"] for _, specs in launcher.workflow_option_groups(cfg, "both") for s in specs]
    assert keys.count("wifi_bands") == 1 and "kismet_duration_seconds" in keys


def test_the_bands_are_a_setting(tmp_path, monkeypatch):
    cfg, c, csrf, _ = _scan_page(tmp_path)
    form = {"csrf": csrf, "nmap_timing": "4", "nmap_top_ports": "0", "wifi_iface": ""}
    assert "msg=saved" in c.post("/settings/config", data={**form, "wifi_bands": "2.4"},
                                 follow_redirects=False).headers["location"]
    assert cfg.wifi_bands == "2.4"
    assert '<option value="2.4" selected>' in c.get("/settings").text
    assert launcher.parse_options(cfg, "wifi_scan", {})["wifi_bands"] == "2.4"
    assert "msg=invalid" in c.post("/settings/config", data={**form, "wifi_bands": "6"},
                                   follow_redirects=False).headers["location"]
