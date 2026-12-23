# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine v5 in the launcher: the options and what they turn into, what the page
says will really run, what it refuses before anything starts, and the quick host discovery
behind /discover/nmap."""
from __future__ import annotations

import html
import json
import logging
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

import core.hostdisc as hd
import core.orchestrator as orch
from core import goals, registry
from core.config import Config
from core.enrichment import PROFILE_PRESETS, PROFILES
from core.workflows import load_workflows
from dashboard import app as app_mod
from dashboard import discovery as disc
from dashboard import launcher, live
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from plugins.red import recon_nmap as recon

REPO = Path(__file__).resolve().parents[2]
PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"
SWITCHES = ("nmap_discovery_memory", "nmap_discovery_passive", "nmap_identity")


def make_env(tmp_path, **config):
    cfg = Config(root=tmp_path, **config)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(
        "quick_recon: { steps: [red.recon_nmap] }\n"
        "wifi_scan: { steps: [red.wifi_scan], description: Listens nearby. }\n"
        "web_audit: { profile: standard, steps: [red.recon_nmap, red.detect] }\n"
        "empty: { steps: [] }\n", encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=False, path=tmp_path / "data" / "dashboard.json")
    return cfg, TestClient(create_app(cfg, dc))


def login(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)
    return csrf


@pytest.fixture(autouse=True)
def _wired_and_sealed(monkeypatch):
    """The target is reached over a cable unless a test says otherwise, and no test may
    start nmap or see this machine's addresses."""
    monkeypatch.setattr(recon, "_route_is_wireless", lambda target: False)
    monkeypatch.setattr(disc.scope_mod, "local_ips", lambda: set())
    monkeypatch.setattr(disc.scope_mod, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])
    monkeypatch.setattr(disc.scope_mod, "_uplink_iface", lambda: "eth0")
    monkeypatch.setattr(disc, "default_subnet", lambda: "10.0.0.0/24")
    monkeypatch.setattr(hd, "nmap_ping_cli", lambda **kw: lambda specs, hints: {})


def through_form(cfg, form, workflow="quick_recon"):
    """What a submitted form turns into: parse, then build the per-run Config."""
    return launcher.config_from_options(cfg, launcher.parse_options(cfg, workflow, form))


def estimate(c, **form):
    return c.post("/api/scan/estimate", data={"workflow": "quick_recon", **form}).json()


def scan_page(c, workflow="quick_recon", **query):
    r = c.get("/scan", params={"workflow": workflow, **query})
    assert r.status_code == 200
    return r.text


def store_launch(cfg, options, target="", workflow="quick_recon", run_id="run-x"):
    launcher.save_launch(cfg, run_id, workflow, target, options)
    return run_id


def text_of(body, element_id):
    """The text of an element of the page, up to the first closing tag of its own kind."""
    inner = re.search(rf'<(\w+)[^>]*\bid="{element_id}"[^>]*>(.*?)</\1>', body, re.S).group(2)
    return html.unescape(re.sub(r"<[^>]*>", " ", inner)).strip()


# --- options reach the per-run Config ----------------------------------------
@pytest.mark.parametrize("key", SWITCHES)
@pytest.mark.parametrize("stored", [True, False])
@pytest.mark.parametrize("sent,want", [(None, "stored"), ("", "stored"), ("on", True),
                                       ("off", False), ("maybe", "stored")])
def test_switch_default_on_off(tmp_path, key, stored, sent, want):
    cfg, _ = make_env(tmp_path, **{key: stored})
    run = through_form(cfg, {} if sent is None else {key: sent})
    assert getattr(run, key) is (stored if want == "stored" else want)
    assert getattr(cfg, key) is stored                        # the shared Config is untouched


@pytest.mark.parametrize("plan", recon.DISCOVERY_PLANS)
def test_every_plan_the_engine_knows_can_be_picked(tmp_path, plan):
    cfg, _ = make_env(tmp_path)
    run = through_form(cfg, {"nmap_discovery_plan": plan})
    assert run.nmap_discovery_plan == plan
    assert recon.effective_recon(run, "10.0.0.0/24")["discovery_plan"] == plan


def test_the_menu_offers_exactly_auto_and_the_engine_plans(tmp_path):
    spec = launcher.option_spec("red.recon_nmap", "nmap_discovery_plan")
    assert [v for v, _ in spec["choices"]] == ["", *recon.DISCOVERY_PLANS]
    assert dict(spec["choices"])[""] == "Auto (follows scan depth)"


def test_the_menu_does_not_suggest_that_only_some_plans_listen(tmp_path):
    cfg, _ = make_env(tmp_path)
    spec = launcher.option_spec("red.recon_nmap", "nmap_discovery_plan")
    assert not [label for _, label in spec["choices"] if "listen" in label.lower()]
    listens = {plan: "listener" in launcher.global_estimate(
        cfg, "quick_recon", {"nmap_discovery_plan": plan}, "10.0.0.0/24")["effective"]["discovery"]
        for plan in recon.DISCOVERY_PLANS}
    assert listens == {p: p != "classic" for p in recon.DISCOVERY_PLANS}


def test_auto_is_a_choice_of_its_own_when_a_plan_is_configured(tmp_path):
    cfg, _ = make_env(tmp_path, nmap_discovery_plan="classic")
    assert through_form(cfg, {}).nmap_discovery_plan == "classic"      # not submitted
    assert through_form(cfg, {"nmap_discovery_plan": ""}).nmap_discovery_plan == ""


@pytest.mark.parametrize("bad", ["bogus", "quick;id", "Q" * 5000, "قوي", " "],
                         ids=["word", "shell", "huge", "unicode", "space"])
def test_an_unknown_plan_is_ignored(tmp_path, bad):
    cfg, _ = make_env(tmp_path, nmap_discovery_plan="thorough")
    assert through_form(cfg, {"nmap_discovery_plan": bad}).nmap_discovery_plan == "thorough"


@pytest.mark.parametrize("sent,want", [
    (None, 45), ("", 45), ("0", 0), ("30", 30), ("3600", 3600), ("999999", 3600),
    # 0 means "no limit" here, so a value below it must not end up as 0
    ("-5", 45), ("abc", 45), ("1.5", 45), pytest.param("9" * 5000, 45, id="huge")])
def test_script_timeout_is_held_to_a_sane_range(tmp_path, sent, want):
    cfg, _ = make_env(tmp_path, nmap_script_timeout=45)
    form = {} if sent is None else {"nmap_script_timeout": sent}
    # the parsed value is what a re-run file or schedule stores, so it must be sane too
    assert launcher.parse_options(cfg, "quick_recon", form)["nmap_script_timeout"] == want
    assert through_form(cfg, form).nmap_script_timeout == want
    for stored, kept in ((10 ** 9, 3600), (-5, 45), ("-5", 45), (0, 0)):
        assert launcher.config_from_options(
            cfg, {"nmap_script_timeout": stored}).nmap_script_timeout == kept


@pytest.mark.parametrize("junk", [None, "x", [], {}, float("nan"), float("inf")])
def test_junk_in_a_stored_launch_leaves_the_configured_values(tmp_path, junk):
    # a re-run file or schedule goes straight to config_from_options
    cfg, _ = make_env(tmp_path, nmap_discovery_plan="quick", nmap_script_timeout=45,
                      nmap_identity=False)
    keys = (*SWITCHES, "nmap_script_timeout")
    run = launcher.config_from_options(cfg, {k: junk for k in keys})
    assert (run.nmap_discovery_memory, run.nmap_discovery_passive, run.nmap_identity,
            run.nmap_script_timeout) == (True, True, False, 45)
    if junk:                                       # an empty plan means Auto, not junk
        assert launcher.config_from_options(
            cfg, {"nmap_discovery_plan": junk}).nmap_discovery_plan == "quick"


def test_new_numbers_and_names_reach_the_run(tmp_path):
    cfg, _ = make_env(tmp_path)
    run = through_form(cfg, {
        "nmap_full_sweep_small_devices": "on", "nmap_full_resweep_days": "0",
        "detect_max_ports_per_host": "5", "pd_nuclei_timeout_seconds": "60",
        "pd_nuclei_budget_seconds": "900"})
    assert (run.nmap_full_sweep_small_devices, run.nmap_full_resweep_days,
            run.detect_max_ports_per_host, run.pd_nuclei_timeout_seconds,
            run.pd_nuclei_budget_seconds) == (True, 0, 5, 60, 900)
    blank = through_form(cfg, {})
    assert (blank.nmap_full_sweep_small_devices, blank.nmap_full_resweep_days,
            blank.pd_nuclei_budget_seconds) == (False, 7, 0)
    names = "Lab Ünï, 02:00:00:00:00:01"
    assert through_form(cfg, {"wifi_own_networks": names},
                        "wifi_scan").wifi_own_networks == names


@pytest.mark.parametrize("workflow,form", [
    ("quick_recon", {"nmap_full_resweep_days": "366"}),
    ("quick_recon", {"nmap_full_resweep_days": "soon"}),
    ("quick_recon", {"detect_max_ports_per_host": "0"}),
    ("quick_recon", {"pd_nuclei_timeout_seconds": "29"}),
    ("quick_recon", {"pd_nuclei_budget_seconds": "-1"}),
    ("wifi_scan", {"wifi_own_networks": "a\x00b"}),
    ("wifi_scan", {"wifi_own_networks": "x" * 501})])
def test_new_options_refuse_bad_input(tmp_path, workflow, form):
    cfg, _ = make_env(tmp_path)
    with pytest.raises(ValueError):
        launcher.parse_options(cfg, workflow, form)


@pytest.mark.parametrize("junk", [None, "x", [], -1, float("nan"), float("inf")])
def test_junk_for_the_new_numbers_in_a_stored_launch(tmp_path, junk):
    numbers = {"nmap_full_resweep_days": 3, "detect_max_ports_per_host": 4,
               "pd_nuclei_timeout_seconds": 50, "pd_nuclei_budget_seconds": 600}
    cfg, _ = make_env(tmp_path, **numbers)
    run = launcher.config_from_options(cfg, dict.fromkeys(numbers, junk))
    assert {k: getattr(run, k) for k in numbers} == numbers


def test_a_configured_value_outside_the_usual_range_can_be_launched(tmp_path):
    cfg, c = make_env(tmp_path, nmap_script_timeout=7200, pd_nuclei_timeout_seconds=10)
    login(c)
    body = scan_page(c)
    for key, value in (("nmap_script_timeout", 7200), ("pd_nuclei_timeout_seconds", 10)):
        tag = re.search(rf'<input[^>]*id="f_{key}"[^>]*>', body).group(0)
        low, high = (int(re.search(rf'{a}="(\d+)"', tag).group(1)) for a in ("min", "max"))
        assert f'value="{value}"' in tag and low <= value <= high
        assert getattr(through_form(cfg, {key: str(value)}), key) == value


def test_a_box_ticked_in_the_settings_can_be_unticked_for_one_run(tmp_path):
    cfg, c = make_env(tmp_path, nmap_pn=True)
    login(c)
    names = re.findall(r'<input type="(\w+)"[^>]*name="nmap_pn" value="(\d)"', scan_page(c))
    assert names == [("checkbox", "1"), ("hidden", "0")]        # the first value counts

    def discovery(fields):
        r = c.post("/api/scan/estimate", content="workflow=quick_recon&target=10.0.0.0/24" + fields,
                   headers={"Content-Type": "application/x-www-form-urlencoded"})
        return r.json()["effective"]["discovery"]

    assert discovery("&nmap_pn=1&nmap_pn=0").startswith("skipped (-Pn")      # ticked
    assert discovery("&nmap_pn=0").startswith("standard (")                  # unticked
    assert discovery("").startswith("skipped (-Pn")                          # not sent


def test_a_locked_box_leaves_the_setting_alone(tmp_path, monkeypatch):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    _, c = make_env(tmp_path, nmap_privileged=False)
    login(c)
    boxes = re.findall(r'<input type="(?:checkbox|hidden)"[^>]*name="nmap_privileged"[^>]*>',
                       scan_page(c))
    assert len(boxes) == 2 and all("disabled" in b for b in boxes)


def test_other_options_still_refuse_bad_input(tmp_path):
    cfg, _ = make_env(tmp_path)
    for form in ({"nmap_timing": "9"}, {"nmap_timeout": "999999"}, {"nmap_version": "x"}):
        with pytest.raises(ValueError):
            launcher.parse_options(cfg, "quick_recon", form)
    # and a blank value for a menu with no blank entry is still its default
    assert launcher.parse_options(cfg, "quick_recon", {"nmap_timing": ""})["nmap_timing"] == "4"


def test_a_launch_carries_the_options_and_a_rerun_shows_them(tmp_path, monkeypatch):
    cfg, c = make_env(tmp_path, nmap_privileged=True)
    seen = []
    monkeypatch.setattr(orch, "run_workflow",
                        lambda *a, **k: seen.append((k["run_id"], k["config"])))
    csrf = login(c)
    r = c.post("/run/quick_recon", follow_redirects=False, data={
        "csrf": csrf, "target": "10.0.0.0/24", "nmap_discovery_plan": "thorough",
        "nmap_discovery_memory": "off", "nmap_discovery_passive": "", "nmap_identity": "off",
        "nmap_script_timeout": "20"})
    assert r.status_code == 303
    (run_id, run), = seen
    assert (run.nmap_discovery_plan, run.nmap_discovery_memory, run.nmap_discovery_passive,
            run.nmap_identity, run.nmap_script_timeout) == ("thorough", False, True, False, 20)
    body = c.get(f"/scan?rerun={run_id}").text
    assert selected(body, "nmap_discovery_plan") == "thorough"
    assert selected(body, "nmap_discovery_memory") == "off"
    assert selected(body, "nmap_discovery_passive") == ""
    assert re.search(r'id="f_nmap_script_timeout"[^>]*value="20"', body)


# --- the controls on the page -------------------------------------------------
def select_html(body, key):
    return re.search(rf'<select id="f_{key}".*?</select>', body, re.S).group(0)


def selected(body, key):
    return re.search(r'<option value="([^"]*)" selected', select_html(body, key)).group(1)


def test_controls_sit_in_the_host_discovery_group(tmp_path):
    _, c = make_env(tmp_path, nmap_privileged=True)
    login(c)
    body = c.get("/scan?workflow=quick_recon").text
    group = next(f for f in re.findall(r"<fieldset.*?</fieldset>", body, re.S)
                 if "<legend" in f and ">Host discovery</legend>" in f)
    for key in ("nmap_discovery_plan", *SWITCHES, "nmap_script_timeout"):
        assert f'name="{key}"' in group, key
    for text in ("Auto (follows scan depth)", "Remember hosts between scans",
                 "Listen for hosts while scanning",
                 "Ask hosts for their names (NetBIOS / mDNS / UPnP / SNMP)"):
        assert text in group, text
    for key in SWITCHES:                       # a menu, so "off" can be told from "not sent"
        assert "Default (on)" in select_html(body, key) and selected(body, key) == ""


def test_a_switch_turned_off_in_the_config_is_labelled_off(tmp_path):
    _, c = make_env(tmp_path, nmap_discovery_memory=False)
    login(c)
    body = c.get("/scan?workflow=quick_recon").text
    assert "Default (off)" in select_html(body, "nmap_discovery_memory")
    assert "Default (on)" in select_html(body, "nmap_discovery_passive")


@pytest.mark.parametrize("privileged", [True, False])
def test_asking_for_names_needs_privileged_mode(tmp_path, monkeypatch, privileged):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    _, c = make_env(tmp_path, nmap_privileged=privileged)
    login(c)
    tag = select_html(c.get("/scan?workflow=quick_recon").text, "nmap_identity").split(">")[0]
    assert ("disabled" in tag) is not privileged


# --- what will really run -----------------------------------------------------
@pytest.mark.parametrize("asked,target,wireless,note", [
    ("5", "10.0.0.5", True, "T5 lowered to T4 because the target is reached over Wi-Fi"),
    ("5", "10.0.0.0/24", True, "T5 lowered to T4 because the target is reached over Wi-Fi"),
    ("5", "10.0.0.0/24", False, "T5 lowered to T4 because the target is large"),
    ("5", "10.0.0.5", False, ""), ("4", "10.0.0.0/24", True, "")])
def test_the_reason_for_a_lowered_timing(tmp_path, monkeypatch, asked, target, wireless, note):
    monkeypatch.setattr(recon, "_route_is_wireless", lambda t: wireless)
    cfg, c = make_env(tmp_path)
    login(c)
    eff = c.post("/api/scan/estimate", data={"workflow": "quick_recon", "target": target,
                                             "nmap_timing": asked}).json()["effective"]
    assert eff["timing_note"] == note
    assert eff["timing"] == ("4" if note else asked)


def test_first_render_shows_discovery_names_and_the_wifi_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(recon, "_route_is_wireless", lambda t: True)
    cfg, c = make_env(tmp_path, nmap_privileged=True, nmap_timing="5",
                      nmap_discovery_plan="quick")
    login(c)
    line = re.search(r'id="est-recon".*?</span>', c.get("/scan?workflow=quick_recon").text,
                     re.S).group(0)
    assert "host discovery: quick (" in line and "names pass on" in line
    assert "T4 (T5 lowered to T4 because the target is reached over Wi-Fi)" in line


def test_names_pass_is_reported_off_whenever_it_will_not_run(tmp_path):
    cfg, _ = make_env(tmp_path)

    def identity(**options):
        return launcher.global_estimate(cfg, "quick_recon", options,
                                        "10.0.0.0/24")["effective"]["identity"]

    assert identity(nmap_privileged=True) is True
    assert identity(nmap_privileged=True, nmap_identity="off") is False
    assert identity(nmap_privileged=False, nmap_identity="on") is False
    assert identity(nmap_privileged=True, nmap_ping_only=True) is False
    assert identity(nmap_privileged=True, nmap_pn=True) is False      # a range nobody pinged


@pytest.mark.parametrize("plan,says", [("", "one host: a direct check"),
                                       ("thorough", "one host: a direct check"),
                                       ("classic", "nmap's own ping")])
def test_one_host_gets_its_own_discovery_text(tmp_path, plan, says):
    cfg, _ = make_env(tmp_path)
    eff = launcher.global_estimate(cfg, "quick_recon", {
        "nmap_privileged": True, "nmap_discovery_plan": plan}, "10.0.0.5")["effective"]
    assert eff["discovery"].startswith(says) and f"host discovery: {says}" in eff["readout"]
    assert "listener" not in eff["readout"] and "rounds" not in eff["readout"]
    assert eff["probes"] == ""                         # no ping pass whose probes matter


def test_probe_types_are_told_only_for_a_ping_pass(tmp_path):
    cfg, _ = make_env(tmp_path)

    def probes(**options):
        return launcher.global_estimate(cfg, "quick_recon", options,
                                        "10.0.0.0/24")["effective"]["probes"]

    assert probes() == "default probes"
    assert probes(profile="deep") == probes(nmap_thorough_discovery="on") == "all probe types"
    assert probes(profile="deep", nmap_pn=True) == ""


def test_small_devices_and_the_rate_in_what_will_run(tmp_path, monkeypatch):
    _, c = make_env(tmp_path, nmap_privileged=True)
    login(c)

    def line(**form):
        return estimate(c, target="10.0.0.0/24", **form)["effective"]["readout"]

    every_port = {"nmap_all_ports": "1"}
    assert "small devices" not in line() and "packets/s" not in line()
    assert "small devices: priority and IoT ports only" in line(**every_port)
    assert "small devices: full range" in line(**every_port, nmap_full_sweep_small_devices="on")
    assert "automatic minimum rate (about 1000 packets/s)" in line(**every_port)
    assert "at least 2500 packets/s" in line(**every_port, nmap_min_rate="2500")
    monkeypatch.setattr(recon, "_route_is_wireless", lambda target: True)
    over_wifi = line(**every_port)                     # the ceiling holds for the minimum too
    assert "at most 800 packets/s over Wi-Fi" in over_wifi and "1000" not in over_wifi
    # only a typed rate above the ceiling raises it
    assert "at most 2500 packets/s over Wi-Fi" in line(**every_port, nmap_min_rate="2500")
    assert "at most 800 packets/s over Wi-Fi" in line(**every_port, nmap_min_rate="50")


def test_a_blank_target_is_estimated_as_the_network_it_stands_for(tmp_path, caplog, monkeypatch):
    started = []
    monkeypatch.setattr(orch, "run_workflow", lambda *a, **k: started.append(a[:2]))
    _, c = make_env(tmp_path)
    csrf = login(c)
    caplog.set_level(logging.INFO, logger="sentinel")
    assert estimate(c, target="") == estimate(c, target="10.0.0.0/24")
    assert "resolved to" not in caplog.text            # asking is not launching
    c.post("/run/quick_recon", data={"csrf": csrf, "target": "", "nmap_ping_only": "1"},
           follow_redirects=False)
    assert "blank target for quick_recon resolved to 10.0.0.0/24" in caplog.text
    assert started == [("quick_recon", "10.0.0.0/24")]


def test_only_a_workflow_with_a_recon_step_is_charged_for_recon(tmp_path):
    """The estimate for the ESP and Wi-Fi workflows named "two-phase recon"."""
    _, c = make_env(tmp_path)
    login(c)
    options = {"target": "10.0.0.5", "profile": "standard", "nmap_scan_type": "udp"}
    recon_run = estimate(c, **options)
    assert recon_run["category"] == "very-slow" and "UDP scan" in recon_run["drivers"]
    passive = estimate(c, **options, workflow="wifi_scan")
    assert (passive["category"], passive["drivers"]) == ("fast", ["standard enrichment"])
    assert "effective" not in passive


# --- limits and combinations ----------------------------------------------------
def test_the_form_takes_zero_as_no_limit_and_says_so(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    body = scan_page(c)
    for name in ("en_max_depth", "en_max_total_tasks", "en_wall_clock_seconds"):
        assert 'min="0"' in re.search(rf'<input[^>]*name="{name}"[^>]*>', body).group(0), name
        assert estimate(c, **{name: "0"})["problem"] is None
    label = re.search(r'<label[^>]*>([^<]*)<input[^>]*name="en_wall_clock_seconds"', body).group(1)
    assert "enrichment time only" in label
    assert "0 = no limit" in body and "the scan itself is not counted" in body


def shipped(tmp_path, **config):
    """make_env with the workflows of this checkout."""
    cfg, c = make_env(tmp_path, **config)
    shutil.copy(REPO / "workflows" / "workflows.yaml", tmp_path / "workflows")
    login(c)
    return cfg, c


@pytest.mark.parametrize("goal", sorted(goals.GOALS))
def test_every_goal_can_be_started_as_the_page_offers_it(tmp_path, goal):
    """A browser does not submit a number outside its min and max. The limits of depth max
    are 0, and with min="1" the button for "Everything" did nothing at all."""
    _, c = shipped(tmp_path)
    body = c.get(f"/scan?goal={goal}").text
    tags = re.findall(r'<input[^>]*type="number"[^>]*name=[^>]*>', body)
    assert len(tags) >= 3
    for tag in tags:
        value, low, high = (int(re.search(rf'\b{a}="(-?\d+)"', tag).group(1))
                            for a in ("value", "min", "max"))
        assert low <= value <= high, tag


def test_choices_that_cannot_work_together_are_named(tmp_path):
    cfg, c = make_env(tmp_path)
    login(c)
    note, = estimate(c, profile="deep", en_categories="cve_verify")["notes"]
    assert "cve_verify is selected without cve_match" in note
    assert estimate(c, profile="deep")["notes"] == []

    def box(body):
        return re.search(r'<div id="option_notes"[^>]*>', body).group(0), \
            text_of(body, "option_notes")

    tag, text = box(scan_page(c))
    assert "display:none" in tag and text == ""
    run = store_launch(cfg, {"profile": "deep", "enabled_categories": ["cve_verify"]})
    tag, text = box(c.get(f"/scan?rerun={run}").text)
    assert "display:none" not in tag and text == note


# --- scope and target ------------------------------------------------------------
def words(body):
    """The page as one line of text."""
    return " ".join(html.unescape(re.sub(r"<[^>]*>", "", body)).split())


def test_a_blank_scope_keeps_the_configured_one(tmp_path, monkeypatch):
    lab = ["10.0.0.0/24", "10.0.1.0/24"]
    cfg, c = make_env(tmp_path, scope=list(lab))
    for form in ({}, {"scope": ""}, {"scope": " , "}):
        assert through_form(cfg, form).scope == lab
    assert through_form(cfg, {"scope": "10.0.1.0/28"}).scope == ["10.0.1.0/28"]
    assert launcher.config_from_options(cfg, {"scope": []}, "10.0.1.5").scope == lab    # stored

    csrf, seen = login(c), []
    monkeypatch.setattr(orch, "run_workflow", lambda *a, **k: seen.append(k["config"].scope))
    r = c.post("/run/quick_recon", follow_redirects=False,
               data={"csrf": csrf, "target": "10.0.1.5", "scope": ""})
    assert r.status_code == 303 and seen == [lab]


@pytest.mark.parametrize("stored,want", [
    ("10.0.1.0/24, 10.0.0.5", ["10.0.1.0/24", "10.0.0.5/32"]), (["10.0.1.0/24"], ["10.0.1.0/24"]),
    ([""], ["10.0.0.0/24"]), (0, ["10.0.0.0/24"]),
    (["10.0.1.0/33"], None), ("10.0.1.0/24;x", None), (7, None), ([["10.0.1.0/24"]], None)])
def test_a_damaged_scope_in_a_stored_launch_never_lifts_the_limit(tmp_path, stored, want, caplog):
    cfg, c = make_env(tmp_path, scope=["10.0.0.0/24"])
    login(c)
    run = store_launch(cfg, {"scope": stored}, target="10.0.0.5")
    body = c.get(f"/scan?rerun={run}")
    assert body.status_code == 200
    if isinstance(stored, (str, list)):                            # shown as it was stored
        field = re.search(r'<input id="scan_scope"[^>]*?value="([^"]*)"', body.text, re.S)
        assert html.unescape(field.group(1)) == (stored if isinstance(stored, str) else
                                                 ", ".join(map(str, stored)))
    if want is None:
        with pytest.raises(ValueError):
            launcher.config_from_options(cfg, {"scope": stored}, "10.0.0.5")
        assert "scope" in text_of(body.text, "target_err")          # said, not a crash
        assert "could not work out" not in caplog.text
    else:
        assert launcher.config_from_options(cfg, {"scope": stored}, "10.0.0.5").scope == want


def test_the_page_says_what_a_blank_scope_means(tmp_path):
    _, c = make_env(tmp_path, scope=["10.0.0.0/24", "10.0.1.0/24"])
    login(c)
    body = scan_page(c)
    assert "Blank = as configured: 10.0.0.0/24, 10.0.1.0/24." in words(body)
    assert 'placeholder="as configured: 10.0.0.0/24, 10.0.1.0/24"' in body
    _, c = make_env(tmp_path / "free")
    login(c)
    assert "Blank = the target itself." in words(scan_page(c))
    passive = words(scan_page(c, "wifi_scan"))
    assert "with both blank, no follow-up scans are made" in passive
    assert "This workflow does not need a target." in passive


def test_this_network_is_described_as_what_it_fills_in(tmp_path):
    """With one LAN it is the uplink's own subnet (the fixture's), so the page must not say
    that this one is left out."""
    _, c = make_env(tmp_path)
    login(c)
    assert c.get("/api/scan/this-network").json()["scope"] == ["10.0.0.0/24"]
    said = words(scan_page(c))
    assert "fills in the private network the appliance is plugged into" in said
    assert "excludes" not in said and "uplink" not in said


REFUSED = [
    ({"target": "192.0.2.7"}, "target", "outside the declared scope (10.0.0.0/24)"),
    ({"target": "10.0.0.5", "scope": "10.0.1.0/24"}, "target",
     "outside the declared scope (10.0.1.0/24)"),
    ({"target": "10.0.0.300"}, "target", "Malformed IP/CIDR target"),
    ({"target": "10.0.0.50-10"}, "target", "Malformed address range"),
    ({"target": "two words"}, "target", "Invalid target"),
    ({"target": "", "scope": "10.0.1.0/24, 10.0.2.0/24"}, "target", "several places"),
    ({"target": "10.0.0.5", "scope": "10.0.0.0/33"}, "scope", "Malformed IP/CIDR in scope"),
    ({"target": "10.0.0.5", "en_max_depth": "99"}, "",
     "Follow-up depth must be between 0 (no limit) and 50"),
    ({"target": "10.0.0.5", "nmap_timeout": "abc"}, "", "")]


@pytest.mark.parametrize("form,field,says", REFUSED)
def test_what_a_launch_would_refuse_is_said_before(tmp_path, monkeypatch, form, field, says):
    monkeypatch.setattr(orch, "run_workflow", lambda *a, **k: pytest.fail("started"))
    _, c = make_env(tmp_path, scope=["10.0.0.0/24"])
    csrf = login(c)
    problem = estimate(c, **form)["problem"]
    assert problem["field"] == field and says in problem["text"]
    assert problem["text"][0].isupper()
    r = c.post("/run/quick_recon", data={"csrf": csrf, **form}, follow_redirects=False)
    assert r.status_code == 400                        # and it does refuse exactly that


@pytest.mark.parametrize("form", [
    {"target": "10.0.0.5"}, {"target": ""}, {"target": "10.0.0.10-20"},
    {"target": "10.0.1.5", "scope": "10.0.1.0/24"}])
def test_what_a_launch_would_accept_raises_no_alarm(tmp_path, monkeypatch, form):
    monkeypatch.setattr(orch, "run_workflow", lambda *a, **k: None)
    _, c = make_env(tmp_path, scope=["10.0.0.0/24"])
    csrf = login(c)
    assert estimate(c, **form)["problem"] is None
    r = c.post("/run/quick_recon", data={"csrf": csrf, **form}, follow_redirects=False)
    assert r.status_code == 303


def test_a_refusal_is_already_on_the_first_render(tmp_path, monkeypatch):
    cfg, c = make_env(tmp_path, scope=["10.0.0.0/24"])
    login(c)
    run = store_launch(cfg, {}, target="192.0.2.7")
    body = c.get(f"/scan?rerun={run}").text
    tag = re.search(r'<div id="target_err"[^>]*>', body).group(0)
    assert "outside the declared scope" in text_of(body, "target_err")
    assert "display:none" not in tag
    assert "display:none" in re.search(r'<div id="target_err"[^>]*>', scan_page(c)).group(0)
    # and without any network, which the wireless workflows do not need
    monkeypatch.setattr(disc, "default_subnet", lambda: "")
    monkeypatch.setattr(disc.scope_mod, "_iface_networks", lambda: [])
    _, c = make_env(tmp_path / "off")
    login(c)
    assert "is not connected to a local network" in text_of(scan_page(c), "target_err")
    assert text_of(scan_page(c, "wifi_scan"), "target_err") == ""


# --- cards, names, plan ------------------------------------------------------------
def test_every_shipped_workflow_says_what_it_does():
    flows = load_workflows(Config())                   # this checkout's workflows.yaml
    said = launcher.workflow_descriptions(Config())
    assert set(said) == set(flows) and len(set(said.values())) == len(said) >= 15
    for name, flow in flows.items():
        assert said[name] == flow["description"], name            # written, not a stopgap
        assert 25 < len(said[name]) <= 110 and said[name].endswith("."), name


def test_a_workflow_without_a_description_says_what_it_runs(tmp_path):
    cfg, c = make_env(tmp_path)
    login(c)
    said = launcher.workflow_descriptions(cfg)
    assert said == {"quick_recon": "Runs Recon (nmap).", "wifi_scan": "Listens nearby.",
                    "web_audit": "Runs Recon (nmap), Detection engine.",
                    "empty": "Has no steps yet."}
    cards = re.findall(r'<div class="wf-desc">(.*?)</div>', scan_page(c))
    assert cards[-4:] == [said[name] for name in sorted(said)]


def test_odd_workflow_files_still_get_a_line(tmp_path):
    cfg, _ = make_env(tmp_path)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "a: { steps: red.recon_nmap }\nb: 5\nc: { description: 7, steps: [no.such] }\n"
        "d: { description: '  ', steps: [no.such] }\n", encoding="utf-8")
    assert launcher.workflow_descriptions(cfg) == {
        "a": "Has no steps yet.", "b": "Has no steps yet.", "c": "7", "d": "Runs no.such."}


def test_the_goal_cards_have_a_layout_of_their_own(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    body = scan_page(c)
    grid = body[body.index('class="wf-grid goal-grid'):body.index('id="plan-preview"')]
    # static/css/scan.css places five: all in a row, or three above two. A sixth goal needs
    # another look at it.
    assert grid.count('class="wf-card') == len(goals.GOALS) == 5
    href = re.search(r'href="(/static/css/scan\.css\?v=[^"]+)"', body).group(1)
    css = c.get(href)
    assert css.status_code == 200 and ".goal-grid" in css.text


def test_one_name_per_module_on_the_whole_page(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    body = scan_page(c, "web_audit")
    plan = [html.unescape(n) for n in re.findall(r'<span class="k">(.*?)</span>', body)]
    assert plan == ["Recon (nmap)", "Detection engine"]
    panels = re.findall(r'<span class="mod-name">([^<]*)', body)
    assert [p.strip() for p in panels] == ["Recon (nmap)", "Detection engine", "Active web recon"]
    steps = c.post("/api/scan/plan", data={"workflow": "web_audit"}).json()["plan"]["steps"]
    assert [s["title"] for s in steps] == plan


def test_the_plan_knows_what_a_blank_scope_stands_for(tmp_path):
    cfg, c = make_env(tmp_path)
    login(c)

    def notes(**form):
        r = c.post("/api/scan/plan", data={"workflow": "quick_recon", **form})
        return " ".join(r.json()["plan"]["notes"])

    assert "no scope declared" not in notes()                        # the appliance's network
    assert "no scope declared" not in notes(target="10.0.0.5")
    assert "no scope declared" in notes(workflow="wifi_scan")        # nothing to fall back on
    assert "no scope declared" not in notes(workflow="wifi_scan", scope="10.0.0.0/24")
    # the same on the first render, where a re-run brings its scope along
    def plan(body):
        return body[body.index('id="plan-notes"'):body.index('id="adv-workflows"')]

    assert "no scope declared" in plan(scan_page(c, "wifi_scan"))
    for n, stored in enumerate((["10.0.0.0/24"], "10.0.0.0/24")):
        run = store_launch(cfg, {"scope": stored}, workflow="wifi_scan", run_id=f"run-{n}")
        body = c.get(f"/scan?rerun={run}").text
        assert 'id="scan_scope"' in body and 'value="10.0.0.0/24"' in body
        assert "no scope declared" not in plan(body)


# --- follow-up checks ----------------------------------------------------------------
def test_follow_ups_are_the_web_checks_the_shipped_rules_start():
    rules = yaml.safe_load((REPO / "workflows" / "triggers.yaml").read_text(encoding="utf-8"))
    rules = rules["rules"] if isinstance(rules, dict) else rules
    started = {r["run"] for r in rules if r.get("category") == "detect"
               and r["when"]["kind"] == "service"}
    assert set(launcher.FOLLOW_UPS) == started <= set(registry.discover())
    # "from depth standard up", as the page says
    assert [p for p in PROFILES if "detect" not in PROFILE_PRESETS[p].categories] == ["quick"]


def test_follow_up_options_are_offered_closed_and_only_where_they_matter(tmp_path):
    cfg, c = make_env(tmp_path)
    login(c)

    def panels(workflow):
        found = re.findall(r'<section class="mod( open)?" data-mod="([\w.]+)"[^>]*?( data-extra)?>',
                           scan_page(c, workflow))
        return {mod: (bool(is_open), bool(extra)) for is_open, mod, extra in found}

    step, extra = (True, False), (False, True)
    assert panels("quick_recon") == {"red.recon_nmap": step, "red.detect": extra,
                                     "red.pd_scan": extra}
    assert panels("web_audit") == {"red.recon_nmap": step, "red.detect": step,
                                   "red.pd_scan": extra}
    assert panels("wifi_scan") == {"red.wifi_scan": step}
    cfg.triggers_enabled = False                       # nothing is started automatically
    assert panels("quick_recon") == {"red.recon_nmap": step}


def test_the_schedule_page_offers_the_same_options(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    r = c.get("/schedule?workflow=quick_recon")
    assert r.status_code == 200
    for key in ("nmap_full_sweep_small_devices", "nmap_full_resweep_days",
                "detect_max_ports_per_host", "pd_nuclei_budget_seconds"):
        assert f'name="{key}"' in r.text, key


def test_the_schedule_page_names_the_techniques_its_box_takes(tmp_path):
    """It has no buttons to tick there: the page said "tick one" next to an empty box."""
    _, c = make_env(tmp_path, nmap_privileged=True)
    csrf = login(c)
    page = c.get("/schedule?workflow=quick_recon").text
    hint = html.unescape(re.sub(r"<[^>]+>", "", re.search(
        r'id="f_nmap_scan_type"[^>]*>(.*?)</div>', page, re.S).group(1))).strip()
    assert hint == "Type connect, syn, udp or ack; several with commas between them."
    r = c.post("/schedule", data={"csrf": csrf, "workflow": "quick_recon", "kind": "interval",
                                  "every_hours": "24", "nmap_scan_type": "syn, udp"},
               follow_redirects=False)
    stored, = c.app.state.scheduler.list()
    assert r.status_code == 303 and stored["options"]["nmap_scan_type"] == "syn,udp"


# --- a run that never ended ------------------------------------------------------------
@pytest.mark.parametrize("stats,finished,status", [
    ({"steps": [{"module": "red.recon_nmap", "status": "running"}]}, "", "unfinished"),
    ({"steps": [{"module": "red.recon_nmap", "status": "ok"}]}, "", "unfinished"),
    ({"steps": [], "status": "complete"}, "", "unfinished"),     # cut off after its last step
    ({"steps": [], "status": "error"}, "", "error"),             # recorded since
    ({}, "", "unfinished"), (None, "", "unfinished"),            # before v5, damaged
    ({"steps": [], "status": "complete"}, "2026-01-01T00:01:00+00:00", "complete"),
    ({}, "2026-01-01T00:01:00+00:00", ""), ({"steps": "junk"}, "2026-01-01T00:01:00+00:00", ""),
    (None, "2026-01-01T00:01:00+00:00", "")])
def test_a_run_without_a_finish_time_never_finished(stats, finished, status):
    assert live.run_facts({"stats": stats, "finished_at": finished})["status"] == status


def test_the_run_page_says_that_a_run_never_finished(tmp_path):
    cfg, c = make_env(tmp_path)
    login(c)
    run = {"schema_version": 1, "run_id": "20260101T000000_quick_recon_abcdef",
           "workflow": "quick_recon", "started_at": "2026-01-01T00:00:00+00:00",
           "finished_at": "", "target": "10.0.0.0/24", "findings": [], "assets": [],
           "stats": {"steps": [{"module": "red.recon_nmap", "status": "ok", "seconds": 3}]}}
    path = cfg.results_dir / f"{run['run_id']}.json"
    path.write_text(json.dumps(run), encoding="utf-8")
    assert "This scan never finished" in c.get(f"/run/{run['run_id']}").text
    run["stats"]["status"], run["finished_at"] = "complete", "2026-01-01T00:01:00+00:00"
    path.write_text(json.dumps(run), encoding="utf-8")
    assert "This scan never finished" not in c.get(f"/run/{run['run_id']}").text


# --- the page's own scripts ---------------------------------------------------
_DOM = r"""
const els = {}, lists = {}, hidden = new Set(["bgmon_list"]);
let made = 0, focused = "", reply = {}, held = null, sent = [];
function el(id) {
  return els[id] = els[id] || {
    id, value: "", style: {}, textContent: "", children: [], on: {}, title: "", attrs: {},
    checked: false, className: "", classes: new Set(), elements: [],
    get classList() { const s = this.classes; return { contains: c => s.has(c),
      add: c => s.add(c), remove: c => s.delete(c), toggle: (c, on) => on ? s.add(c) : s.delete(c) }; },
    setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    focus() { focused = id; }, scrollIntoView() {}, cloneNode() { return el("clone" + made++); },
    querySelector: () => null, querySelectorAll: () => [],
    addEventListener(k, f) { (this.on[k] = this.on[k] || []).push(f); },
    dispatchEvent(e) { fire(this.id, e.type); },
    appendChild(c) { this.children.push(c); },
    set innerHTML(v) { this.children = []; } };
}
// Run an element's handlers, then those of the form around it.
function fire(id, type) {
  const e = { type, target: el(id), preventDefault() {} };
  for (const at of new Set([id, "scan-form"])) (el(at).on[type] || []).forEach(f => f(e));
}
global.Event = class { constructor(type) { this.type = type; } };
global.document = {
  getElementById: id => hidden.has(id) ? null : el(id),
  createElement: () => el("new" + made++), addEventListener() {},
  querySelector: q => { const m = /data-eff-key="(\w+)"/.exec(q), n = /^\[name="(\w+)"\]$/.exec(q);
    return m ? el("badge_" + m[1]) : n ? el(n[1]) : null; },
  querySelectorAll: q => lists[q] || [] };
global.localStorage = { getItem: () => null, setItem() {} };
global.FormData = class { constructor() {
  this.target = el("scan_target").value; this.scope = el("scan_scope").value; } };
global.setTimeout = (f, ms) => { if (!(ms > 5000)) f(); return 1; };   // nobody is that patient
global.fetch = (url, o) => { sent.push([url, String((o || {}).body)]);
  const answer = v => ({ json: () => Promise.resolve(JSON.parse(JSON.stringify(v))) });
  if (reply === "offline") return Promise.reject(new Error("offline"));
  return held ? new Promise(done => held.push(v => done(answer(v)))) : Promise.resolve(answer(reply)); };
const settle = async () => { for (let i = 0; i < 20; i++) await null; };
const shown = id => el(id).style.display === "none" ? "" : el(id).textContent;
const texts = id => el(id).children.map(c => [c.textContent, ...c.children.map(d => d.textContent)]);
"""


def run_page_script(body, marker, scenario):
    """Run the page's inline <script>s that contain a `marker` (one, or several separated by
    "|") against a tiny DOM."""
    scripts = re.findall(r"<script>(.*?)</script>", body, re.S)
    chosen = []
    for m in marker.split("|"):
        script, = [s for s in scripts if m in s]
        chosen.append(script)
    before, _, after = scenario.partition("//RUN")       # field values, then the actions
    js = _DOM + before + "\n;" + "\n;".join(chosen) + "\n;(async () => {" + after + "})();"
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30,
                       check=False)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


@needs_node
def test_every_inline_script_parses(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    scripts = re.findall(r"<script>(.*?)</script>", c.get("/scan?workflow=quick_recon").text,
                         re.S)
    assert len(scripts) > 5
    for s in scripts:
        r = subprocess.run(["node", "--check", "-"], input=s, capture_output=True, text=True,
                           timeout=30, check=False)
        assert r.returncode == 0, r.stderr


@needs_node
def test_live_readout_matches_the_first_render_and_drives_the_badges(tmp_path, monkeypatch):
    monkeypatch.setattr(recon, "_route_is_wireless", lambda t: True)
    cfg, c = make_env(tmp_path, nmap_privileged=True, nmap_timing="5")
    login(c)
    body = c.get("/scan?workflow=quick_recon").text
    est = estimate(c, target="", nmap_privileged="1")
    pn = estimate(c, nmap_pn="1")
    out = run_page_script(body, "applyEffective", """
      el("f_nmap_timing").value = "5";
      //RUN
      const keys = ["nmap_discovery_plan", "nmap_identity", "nmap_timing", "nmap_thorough_discovery"];
      const seen = [];
      const change = async r => { reply = r; fire("scan-form", "change"); await settle();
        seen.push([el("est-recon").textContent, ...keys.map(k => shown("badge_" + k))]); };
      await change(%s);
      el("f_nmap_discovery_plan").value = "quick"; el("f_nmap_identity").value = "off";
      await change(%s);
      await change(%s);
      console.log(JSON.stringify(seen));
    """ % (json.dumps(est), json.dumps(est), json.dumps(pn)))
    auto, picked, skipped = out
    assert auto[1].startswith("will run: standard (") and auto[2] == "will run: names pass ON"
    assert auto[3] == "T5 lowered to T4 because the target is reached over Wi-Fi"
    assert picked[1:3] == ["", ""]                  # an explicit choice needs no badge ...
    assert skipped[1].startswith("host discovery skipped (-Pn")   # ... unless it is overruled
    assert auto[4] == "will run: default probes" and skipped[4] == ""   # no ping, no probes
    first = text_of(body, "est-recon")
    assert first == auto[0] and "Wi-Fi" in first and "names pass on" in first


@needs_node
def test_badges_for_small_devices_and_the_rate(tmp_path, monkeypatch):
    monkeypatch.setattr(recon, "_route_is_wireless", lambda t: True)
    _, c = make_env(tmp_path, nmap_privileged=True)
    login(c)
    body = scan_page(c)
    every = estimate(c, nmap_all_ports="1")
    for key in ("nmap_full_sweep_small_devices", "nmap_min_rate"):
        assert f'data-eff-key="{key}"' in body
    out = run_page_script(body, "applyEffective", """
      el("f_nmap_min_rate").value = "0";
      //RUN
      const both = () => ["nmap_full_sweep_small_devices", "nmap_min_rate"].map(k => shown("badge_" + k));
      const change = async r => { reply = r; fire("scan-form", "change"); await settle(); return both(); };
      const seen = [both(), await change(%s)];
      el("f_nmap_full_sweep_small_devices").value = "on"; el("f_nmap_min_rate").value = "2500";
      console.log(JSON.stringify([...seen, await change(%s)]));
    """ % (json.dumps(every), json.dumps(every)))
    assert out == [["", "will run: at most 800 packets/s over Wi-Fi"],       # no long sweep yet
                   ["will run: priority and IoT ports only",
                    "will run: at most 800 packets/s over Wi-Fi"], ["", ""]]


@needs_node
def test_the_notes_follow_the_choices(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    bad = estimate(c, profile="deep", en_categories="cve_verify")
    good = estimate(c, profile="deep")
    out = run_page_script(scan_page(c), "applyEffective", """
      //RUN
      const seen = [];
      for (const r of %s) {
        reply = r; fire("en_profile", "change"); await settle();
        seen.push([el("option_notes").style.display, texts("option_notes")]); }
      console.log(JSON.stringify(seen));
    """ % json.dumps([bad, good, bad]))
    shown = ["block", [[note] for note in bad["notes"]]]
    assert bad["notes"] and out == [shown, ["none", []], shown]


@needs_node
def test_changing_the_depth_brings_its_limits_and_categories(tmp_path):
    """All of them travel with the form: "deep" ran with what "standard" had filled in."""
    _, c = make_env(tmp_path)
    login(c)
    body = scan_page(c)
    presets = re.search(r'id="en_presets"[^>]*>(.*?)</script>', body, re.S).group(1)
    out = run_page_script(body, "en_reset", """
      const box = v => Object.assign(el("box_" + v), { value: v });
      lists[".en-cat"] = ["cve_verify", "detect", "nse"].map(box);
      lists[".nse-cat"] = ["dos", "safe", "vuln"].map(box);
      el("en_presets").textContent = %s;
      //RUN
      const fields = ["en_max_depth", "en_max_total_tasks", "en_wall_clock_seconds",
                      "en_categories", "en_nse_categories"];
      const now = () => fields.map(n => String(el(n).value));
      const seen = {};
      for (const p of ["quick", "standard", "deep", "max"]) {
        el("en_profile").value = p; fire("en_profile", "change"); seen[p] = now(); }
      el("en_max_depth").value = "9"; el("box_nse").checked = false; fire("box_nse", "change");
      seen.edited = now();
      let told = 0; el("scan-form").addEventListener("change", () => told++);
      fire("en_reset", "click"); seen.reset = now(); seen.told = told;
      ["cve_verify", "detect", "nse"].forEach(v => { el("box_" + v).checked = false; });
      fire("scan-form", "submit"); seen.none = now();
      console.log(JSON.stringify(seen));
    """ % json.dumps(presets))
    assert out["quick"] == ["1", "10", "120", "none", "safe"]
    assert out["standard"] == ["3", "50", "600", "detect", "safe"]
    assert out["deep"] == ["4", "200", "1200", "cve_verify,detect,nse", "safe"]
    assert out["max"] == ["0", "0", "0", "cve_verify,detect,nse", "safe,vuln"]
    assert out["edited"] == ["9", "0", "0", "cve_verify,detect", "safe,vuln"]
    assert out["reset"] == out["max"] and out["told"] == 1       # estimate and plan follow
    assert out["none"][3] == "none"


@needs_node
def test_a_refusal_shows_up_while_typing(tmp_path):
    _, c = make_env(tmp_path, scope=["10.0.0.0/24"])
    login(c)
    outside, good = estimate(c, target="192.0.2.7"), estimate(c, target="10.0.0.5")
    bad_scope = estimate(c, target="10.0.0.5", scope="10.0.0.0/33")
    bad_option = estimate(c, target="10.0.0.5", nmap_timeout="abc")
    out = run_page_script(scan_page(c), "applyEffective", """
      const R = %s;
      //RUN
      const errs = () => ["target_err", "scope_err", "form_err"].map(shown);
      const type = async (id, text, r, how) => { const n = sent.length; reply = r;
        el(id).value = text; fire(id, how || "input"); await settle();
        return [sent.length - n, errs()]; };
      const seen = {
        half: await type("scan_target", "192.0.", R.outside),
        whole: await type("scan_target", "192.0.2.7", R.outside),
        more: await type("scan_target", "192.0.2.7x", R.good),
        name: await type("scan_target", "lab-host", R.good),
        left: await type("scan_target", "lab-host", R.outside, "change"),
        fixed: await type("scan_target", "10.0.0.5", R.good),
        range: await type("scan_target", "10.0.0.5-20", R.good),
        list: await type("scan_scope", "10.0.0.0/24, 10.0.1.5", R.bad_scope),
        option: await type("f_nmap_timeout", "abc", R.bad_option, "change") };
      seen.forms = sent.map(s => s[1]);
      console.log(JSON.stringify(seen));
    """ % json.dumps({"outside": outside, "good": good, "bad_scope": bad_scope,
                      "bad_option": bad_option}))
    refused = outside["problem"]["text"]
    assert "outside the declared scope" in refused
    assert out["half"] == [0, ["", "", ""]]            # not a complete address: not asked
    assert out["whole"] == [1, [refused, "", ""]]
    assert out["more"] == [0, ["", "", ""]]            # that message was about the old text
    assert out["name"] == [0, ["", "", ""]]            # no look-up letter by letter ...
    assert out["left"] == [1, [refused, "", ""]]       # ... but when the field is left
    assert out["fixed"] == [1, ["", "", ""]] and out["range"][0] == 1
    assert out["list"] == [1, ["", bad_scope["problem"]["text"], ""]]
    assert out["option"] == [1, ["", "", bad_option["problem"]["text"]]]
    assert "target=192.0.2.7" in out["forms"][0] and "workflow=quick_recon" in out["forms"][0]


@needs_node
def test_only_the_newest_answer_counts(tmp_path):
    _, c = make_env(tmp_path, scope=["10.0.0.0/24"])
    login(c)
    answers = [estimate(c, target="192.0.2.7"), estimate(c, target="10.0.0.5")]
    out = run_page_script(scan_page(c), "applyEffective", """
      const [old, fresh] = %s;
      //RUN
      held = [];
      fire("scan-form", "change"); fire("scan-form", "change");
      held[1](fresh); await settle(); const first = [shown("target_err"), el("est-recon").textContent];
      held[0](old); await settle();
      console.log(JSON.stringify([first, [shown("target_err"), el("est-recon").textContent]]));
    """ % json.dumps(answers))
    assert out[0] == out[1] == ["", answers[1]["effective"]["readout"]]


@needs_node
def test_starting_a_scan_asks_first_and_keeps_the_form_when_refused(tmp_path):
    _, c = make_env(tmp_path, scope=["10.0.0.0/24"])
    login(c)
    r = {"outside": estimate(c, target="192.0.2.7"), "good": estimate(c, target="10.0.0.5"),
         "scope": estimate(c, target="10.0.0.5", scope="10.0.0.0/33"),
         "note": estimate(c, target="10.0.0.5", profile="deep", en_categories="cve_verify")}
    out = run_page_script(scan_page(c), "applyEffective|sum-confirm", """
      const R = %s;
      el("scan-start").textContent = "Start scan";
      //RUN
      const open = () => el("scan-modal").classList.contains("open");
      const start = async rep => { reply = rep; focused = ""; el("scan-modal").classList.remove("open");
        fire("scan-form", "submit"); const label = el("scan-start").textContent; await settle();
        return [open(), focused, label, el("scan-start").textContent]; };
      const seen = { outside: await start(R.outside), said: shown("target_err"),
        scope: await start(R.scope), good: await start(R.good), cleared: shown("scope_err"),
        offline: await start("offline"), old_server: await start({ error: "unauthorized" }) };
      // a schedule looks the network up when it is due, but a typed target must fit now
      el("scan-form").querySelector = q => /when/.test(q) ? { value: "schedule" } : null;
      el("scan_target").value = ""; seen.later = await start(R.outside);
      seen.later_said = shown("target_err");
      el("scan_target").value = "192.0.2.7"; seen.typed = await start(R.outside);
      console.log(JSON.stringify(seen));
    """ % json.dumps(r))
    assert out["outside"] == [False, "scan_target", "Checking…", "Start scan"]
    assert "outside the declared scope" in out["said"]
    assert out["scope"][:2] == [False, "scan_scope"]
    assert out["good"][0] is True and out["cleared"] == ""
    assert out["offline"][0] is True and out["old_server"][0] is True   # the launch checks again
    assert out["later"][0] is True and out["later_said"] == ""
    assert out["typed"][0] is False


@needs_node
def test_scope_presets_act_like_typing(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    out = run_page_script(scan_page(c), "scope_this_net", """
      el("scan_target").value = " 10.0.0.5 ";
      let told = 0; el("scan-form").addEventListener("change", () => told++);
      //RUN
      const press = async (id, r) => { reply = r; fire(id, "click"); await settle();
        return [el("scan_scope").value, told, shown("scope_err")]; };
      console.log(JSON.stringify([
        await press("scope_this_net", { scope: ["10.0.0.0/24", "10.0.1.0/24"] }),
        await press("scope_this_host"), await press("scope_clear"),
        await press("scope_this_net", { scope: [] }), await press("scope_this_net", "offline")]));
    """)
    failed = ["", 3, "Could not read this network. Enter the scope yourself."]
    assert out == [["10.0.0.0/24, 10.0.1.0/24", 1, ""], ["10.0.0.5", 2, ""], ["", 3, ""],
                   failed, failed]


@needs_node
def test_a_panel_needs_input_only_while_its_target_is_refused(tmp_path):
    """A blank target is no gap: it stands for the appliance's own network."""
    _, c = make_env(tmp_path, scope=["10.0.0.0/24"])
    login(c)
    replies = [estimate(c, target="192.0.2.7"), estimate(c, target="")]
    out = run_page_script(scan_page(c), "applyEffective|sum-confirm", """
      const dot = el("dot"), word = el("word"), mod = el("mod");
      mod.attrs["data-required"] = "target"; lists[".mod[data-required]"] = [mod];
      mod.querySelector = q => q === "[data-mod-dot]" ? dot : q === ".mod-status-txt" ? word : null;
      el("target_err").style.display = "none";
      //RUN
      const seen = [[dot.className, word.textContent]];
      for (const r of %s) { reply = r; fire("scan-form", "change"); await settle();
        seen.push([dot.className, word.textContent]); }
      console.log(JSON.stringify(seen));
    """ % json.dumps(replies))
    ready = ["sdot ok", "ready"]
    assert out == [ready, ["sdot warnx", "needs input"], ready]


@needs_node
def test_a_number_out_of_range_is_unfolded(tmp_path):
    """The browser refuses it, but points at nothing while the field is folded away."""
    _, c = make_env(tmp_path)
    login(c)
    out = run_page_script(scan_page(c), "sum-confirm", """
      let clicks = 0;
      const mod = Object.assign(el("m"), { tagName: "SECTION", parentNode: el("scan-form") });
      const fold = Object.assign(el("d"), { tagName: "DETAILS", open: false, parentNode: mod });
      Object.assign(el("bad"), { tagName: "INPUT", parentNode: fold });
      mod.classes.add("mod");
      mod.querySelector = q => q === ".mod-head" ? { click() { clicks++; mod.classes.add("open"); } } : null;
      //RUN
      fire("bad", "invalid"); fire("bad", "invalid");
      console.log(JSON.stringify([fold.open, mod.classes.has("open"), clicks]));
    """)
    assert out == [True, True, 1]


@needs_node
def test_the_review_says_what_blank_and_zero_mean(tmp_path):
    review = """
      const field = (name, value, more) => Object.assign(el("x_" + name), { name, value,
        type: "number", tagName: "INPUT" }, more);
      const f = [field("en_max_depth", "0"), field("en_max_total_tasks", "40"),
        field("en_wall_clock_seconds", "0"), field("detect_max_ports_per_host", "20"),
        field("nmap_full_resweep_days", "3")];
      f[3].attrs["data-default"] = "20"; f[4].attrs["data-default"] = "7";
      f.forEach(x => { f[x.name] = x; });
      el("scan-form").elements = f;
      const plain = document.querySelector;
      document.querySelector = q => q === ".en-cat" ? el("cat") : plain(q);
      el("option_notes").textContent = "a note"; el("option_notes").style.display = "%s";
      //RUN
      const rows = () => { fire("scan-form", "submit"); };
      reply = {}; rows(); await settle();
      const read = () => Object.fromEntries(el("sum-list").children.map(li => li.children.map(x => x.textContent)));
      const blank = read(); el("scan_target").value = "10.0.0.5"; rows(); await settle();
      console.log(JSON.stringify([blank, read(), el("sum-estimate").children.length]));
    """
    _, c = make_env(tmp_path)
    login(c)
    blank, typed, extras = run_page_script(scan_page(c), "sum-confirm", review % "block")
    assert blank["Target"] == "the network the appliance is on"
    assert typed["Target"] == "10.0.0.5"
    assert blank["Scope"] == typed["Scope"] == "the target itself"
    assert blank["Enrichment limits"] == "any depth, 40 checks on the network, no time limit"
    assert blank["full sweep again after (days)"] == "3"
    assert "web ports checked per host" not in blank               # nobody changed it
    assert run_page_script(scan_page(c), "sum-confirm", review % "none")[2] == extras - 1
    passive, _, _ = run_page_script(scan_page(c, "wifi_scan"), "sum-confirm", review % "none")
    assert "Target" not in passive and passive["Scope"] == "none (no follow-up scans)"
    _, c = make_env(tmp_path / "lab", scope=["10.0.0.0/24", "10.0.1.0/24"])
    login(c)
    kept, _, _ = run_page_script(scan_page(c), "sum-confirm", review % "none")
    assert kept["Scope"] == "as configured: 10.0.0.0/24, 10.0.1.0/24"


@needs_node
def test_the_plan_follows_the_scope(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    plan = {"profile": "deep", "estimate": "long", "notes": ["one", "two"], "steps": [
        {"module": "red.recon_nmap", "title": "Recon (nmap)", "available": True, "reason": ""},
        {"module": "no.title", "available": False, "reason": "<b>gone</b>"}]}
    out = run_page_script(scan_page(c), "plan-steps", """
      el("scan_scope").value = "10.0.1.0/24";
      //RUN
      reply = { plan: %s }; fire("scan_scope", "change"); await settle();
      const flat = li => li.children.map(s => [s.textContent, ...s.children.map(x => x.textContent)]);
      console.log(JSON.stringify([el("plan-steps").children.map(flat), texts("plan-notes"), sent]));
    """ % json.dumps(plan))
    steps, notes, sent = out
    assert steps == [[["Recon (nmap)"], ["", "ready"]],
                     [["no.title"], ["", "will skip — <b>gone</b>"]]]      # text, not markup
    assert notes == [["· one"], ["· two"]]
    assert sent[-1][0] == "/api/scan/plan" and "scope=10.0.1.0%2F24" in sent[-1][1]


@needs_node
def test_the_plan_follows_every_choice_on_the_form(tmp_path):
    """Its estimate names the limits of the follow-up checks, which are fields as well."""
    _, c = make_env(tmp_path)
    login(c)
    out = run_page_script(scan_page(c), "plan-steps", """
      const plain = FormData;
      FormData = class extends plain { constructor(f) { super(f); this.en_max_depth = "7"; } };
      //RUN
      reply = { plan: { steps: [] } };
      fire("en_max_depth", "change"); await settle(); const limit = sent.length;
      fire("en_profile", "change"); await settle();
      console.log(JSON.stringify([limit, sent]));
    """)
    limit, sent = out
    assert limit == 1 and len(sent) == 2                      # once each, the depth too
    assert all("en_max_depth=7" in body for _url, body in sent)


@needs_node
def test_quick_discovery_results_on_the_page(tmp_path):
    _, c = make_env(tmp_path)
    login(c)
    body = c.get("/scan?workflow=quick_recon").text
    assert "Hosts (quick discovery)" in body and "ping sweep)" not in body
    out = run_page_script(body, "disc_nmap_btn", """
      el("disc_subnet").value = "10.0.0.0/24"; el("disc_secs").value = "12";
      //RUN
      const seen = [];
      const go = async r => { reply = r; fire("disc_nmap_btn", "click");
        const waiting = el("disc_status").textContent; await settle();
        seen.push({ waiting, status: el("disc_status").textContent,
          chips: el("disc_results").children.map(b => [b.textContent, b.title,
            b.children.map(x => x.textContent)]) }); };
      await go({ ok: true, elapsed_s: 21.4, note: "1 host seen before did not answer.", targets: [
        { value: "10.0.0.9", display: "10.0.0.9", tag: "ARP + heard", found_by: ["A", "B"] },
        { value: "10.0.0.10", display: "10.0.0.10" }] });
      let told = 0; el("scan-form").addEventListener("change", () => told++);
      fire(el("disc_results").children[0].id, "click");
      await go({ ok: true, targets: [], note: "nmap is not installed." });
      await go({ ok: false, error: "invalid subnet: x" });
      console.log(JSON.stringify({ seen, sent, told, target: el("scan_target").value }));
    """)
    found, none, failed = out["seen"]
    assert "20 to 30 seconds" in found["waiting"]
    assert found["status"].startswith("2 found in 21 s") \
        and found["status"].endswith("1 host seen before did not answer.")
    assert found["chips"] == [["10.0.0.9", "Found by: A; B", ["ARP + heard"]],
                              ["10.0.0.10", "", []]]
    # the rest of the page hears of the new target as if it had been typed
    assert out["target"] == "10.0.0.9" and out["told"] == 1
    assert none["status"] == "No targets found. nmap is not installed."
    assert failed["status"] == "Discovery failed: invalid subnet: x"
    url, form = out["sent"][0]
    assert url == "/discover/nmap" and "subnet=10.0.0.0%2F24" in form
    assert "seconds" not in form                    # that field is the Wi-Fi sweep's duration


# --- the route ----------------------------------------------------------------
def test_route_uses_the_dashboards_config_and_the_engine(tmp_path, monkeypatch):
    calls = []

    def cli(**kw):
        def run(specs, hints):
            calls.append((kw, specs))
            return {"10.0.0.9": {"mac": "02:00:00:00:00:09", "vendor": ""}}
        return run

    monkeypatch.setattr(hd, "nmap_ping_cli", cli)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    cfg, c = make_env(tmp_path)
    csrf = login(c)
    r = c.post("/discover/nmap", data={"csrf": csrf, "subnet": "10.0.0.0/24"})
    assert r.status_code == 200
    target, = r.json()["targets"]
    assert target["value"] == "10.0.0.9" and target["tag"] == "ping"
    assert calls and hd.KnownHosts.path_for(cfg).exists()      # this dashboard's memory


def test_route_gives_a_sweep_its_own_time_not_the_wifi_one(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(disc, "discover_hosts", lambda subnet, seconds, config=None:
                        seen.append(seconds) or {"ok": True, "targets": []})
    cfg, c = make_env(tmp_path)
    csrf = login(c)
    assert app_mod.settings_mod.discovery_prefs(cfg)["seconds"] != disc.HOST_SWEEP_SECONDS
    for form in ({}, {"seconds": ""}, {"seconds": "28"}):
        c.post("/discover/nmap", data={"csrf": csrf, "subnet": "10.0.0.0/24", **form})
    assert seen == [disc.HOST_SWEEP_SECONDS, disc.HOST_SWEEP_SECONDS, "28"]


def test_route_reports_failures_as_messages(tmp_path, monkeypatch):
    _, c = make_env(tmp_path)
    csrf = login(c)
    r = c.post("/discover/nmap", data={"csrf": csrf, "subnet": "nonsense"})
    assert r.status_code == 400 and "invalid subnet" in r.json()["error"]

    def boom(*a, **k):
        raise RuntimeError("engine broke")

    monkeypatch.setattr(hd, "discover", boom)
    r = c.post("/discover/nmap", data={"csrf": csrf, "subnet": "10.0.0.0/24"})
    assert r.status_code == 400 and "engine broke" in r.json()["error"]
