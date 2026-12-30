# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""SENTINEL_RADIO=0 gives the workflows from before the radio features, everywhere."""
from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.goals import GOALS, goals_public, resolve_plan, workflow_plan
from core.radio import ONLY_RADIO, STEPS
from core.workflows import depth_for, load_workflows, steps_for

TAIL = ["blue.reach_test", "blue.ear_check", "ml.air_recogniser", "blue.jam_check",
        "blue.roll_call", "blue.side_doors"]
BEFORE = {
    "quick_recon": ["red.recon_nmap"],
    "capture_only": ["blue.capture_tshark"],
    "wifi_scan": ["red.wifi_scan"],
    "esp_monitor": ["blue.esp_sensor"],
    "full_audit": ["red.recon_nmap", "blue.tripwire", "red.wifi_scan", "blue.capture_tshark",
                   "blue.esp_sensor"],
    "web_audit": ["red.recon_nmap", "red.detect"],
    "vuln_audit": ["red.recon_nmap", "blue.tripwire", "red.detect", "blue.vuln_match"],
    "passive_intel": ["blue.passive_intel"],
    "ids_monitor": ["blue.ids_monitor"],
    "kismet_monitor": ["blue.kismet_monitor"],
    "asset_discovery": ["red.recon_nmap", "red.pd_scan"],
    "deep_assessment": ["red.recon_nmap"],
    "watch": ["blue.tripwire", "blue.passive_intel", "blue.ids_monitor", "blue.capture_tshark"],
    "wireless_survey": ["blue.kismet_monitor", "red.wifi_scan", "blue.esp_sensor"],
    "full_spectrum": ["blue.passive_intel", "blue.ids_monitor", "red.recon_nmap", "blue.tripwire",
                      "blue.device_enrich", "red.detect", "red.nse_enum", "red.vhost_enum",
                      "blue.vuln_match", "red.cve_verify", "blue.kismet_monitor",
                      "red.wifi_scan", "blue.capture_tshark", "blue.esp_sensor"]}
RADIO_WORDS = ("radio guard", "silent devices", "how well", "hotspot")


def _steps(config) -> dict:
    return {name: wf["steps"] for name, wf in load_workflows(config).items()}


def test_switched_off_every_workflow_is_the_one_from_before():
    off = Config(radio_enabled=False)
    assert _steps(off) == BEFORE and list(_steps(off)) == list(BEFORE)
    for name, wf in load_workflows(off).items():
        assert not any(w in wf["description"] for w in RADIO_WORDS), name
        assert set(wf) <= {"description", "profile", "steps"}
    for name in ONLY_RADIO:
        assert steps_for(off, name) == [] and workflow_plan(off, name).steps == []


def test_switched_on_the_same_workflows_have_more_steps_and_two_are_new():
    on = _steps(Config())
    assert set(on) == {*BEFORE, *ONLY_RADIO}
    for name, before in BEFORE.items():
        assert [s for s in on[name] if s not in STEPS] == before, name
    for name in ("full_audit", "wireless_survey", "full_spectrum"):
        assert on[name][-6:] == TAIL
    single = {"esp_monitor", "kismet_monitor", "wifi_scan", "quick_recon", "capture_only"}
    assert all(len(on[name]) == 1 for name in single)
    assert "without_radio" not in str(load_workflows(Config()))


def test_the_radio_check_asks_nobody_and_the_roll_call_only_who_is_there():
    on = _steps(Config())
    assert not {"red.recon_nmap", "red.wifi_scan", "blue.kismet_monitor", "blue.roll_call"} \
        & set(on["radio_check"])
    assert depth_for(Config(), "roll_call") == "quick"


@pytest.mark.parametrize("order", [(True, False, True), (False, True, False)])
def test_one_configuration_does_not_change_what_another_one_gets(order):
    got = [_steps(Config(radio_enabled=on)) for on in order]
    assert got[0] == got[2] != got[1]


def test_odd_entries_stay_as_they_are(tmp_path):
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "a: 7\nb: {steps: x}\nc: {}\nd: {steps: [blue.jam_check, red.mine]}\n")
    assert load_workflows(Config(root=tmp_path, radio_enabled=False)) == {
        "a": 7, "b": {"steps": "x"}, "c": {}, "d": {"steps": ["red.mine"]}}


def test_the_cards_of_the_goals_promise_only_what_runs():
    on, off = (goals_public(Config(radio_enabled=r)) for r in (True, False))
    assert [g["description"] for g in on] == [g.description for g in GOALS.values()]
    said = {g["key"]: g["description"] for g in off}
    assert not any(w in text for text in said.values() for w in (
        "radio guard", "did not answer", "how well", "hotspot"))
    assert said["quick"] == GOALS["quick"].description
    for goal in ("assess", "watch", "wireless"):
        plan = resolve_plan(Config(radio_enabled=False), goal)
        assert plan.description == said[goal] != GOALS[goal].description


@pytest.mark.parametrize("name", STEPS)
def test_with_the_radio_switched_off_every_step_says_so(tmp_path, name):
    """The page Modules lists what could run, also when no workflow asks for it."""
    registry.discover()
    ctx = SimpleNamespace(config=Config(root=tmp_path, radio_enabled=False))
    ok, why = registry.get(name)().is_available(ctx)
    assert not ok and "SENTINEL_RADIO=0" in why
