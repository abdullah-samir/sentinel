# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Putting a scan together on five buttons: what is offered for each kind of scan, that the
scan which starts is the one on the screen, and what is said about it before."""
from __future__ import annotations

import re
from dataclasses import replace
from datetime import timedelta

import pytest

from core import enrichment
from dashboard import launcher
from display import actions, facts_scan, gfx, scan_setup
from display.model import (Device, Job, Link, Network, Outcome, Past, Plan, Preset, Report, Request,
                           Running, Step)
from display.pages import Clock, Layout, View
from display.preview_alarms import with_radio
from display.preview_scan import PRESETS
from display.scan_setup import (UNDER_WAY, DeviceList, MoreScans, SetupSheet, preset_for,
                                settled)
from display.sheets import Text
from tests.display.fakes import MODEL, NOW, SCAN, Rig
from tests.display.test_pages import check, edges

HERE = "192.0.2.0/24"
CLOCK = Clock(NOW, 5.0)
FOUND = (Device("02:00:00:00:00:01", "Router", "192.0.2.1", maker="TP-Link"),
         Device("192.0.2.22", "", "192.0.2.22", maker="Espressif"),
         Device("02:00:00:00:00:03", "This Pi", "192.0.2.17", own=True),
         Device("02:00:00:00:00:04", "No address"))
NEAR = replace(MODEL, target=HERE, networks=(HERE, "198.51.100.0/24"),
               hosts=Report("x", "vuln_audit", "standard", SCAN, devices=FOUND))


@pytest.fixture
def plans(monkeypatch):
    """What the engine says about a request: ``plans[workflow] = {field: value}``. The
    requests that it was asked about are in ``plans["asked"]``."""
    plans = {"asked": []}

    def plan(config, request):
        plans["asked"].append(request)
        return Plan(request, **plans.get(request.workflow, {}))
    monkeypatch.setattr(actions, "plan", plan)
    return plans


@pytest.fixture
def started(monkeypatch):
    """The requests that were started."""
    started = []
    monkeypatch.setattr(actions, "scan", lambda config, request: (
        started.append(request), Outcome(True, "Finished."))[1])
    return started


@pytest.fixture
def rig(config, plans):
    return Rig(config, NEAR).begin()


def rows(rig):
    """The names of the sheet's rows, from the top."""
    return [b.name for b in rig.app.overlay.blocks(rig.app.model(), CLOCK)]


def texts(sheet, m):
    """Every text of a sheet, from the top to the bottom, in one line. The sheet itself stays
    where it is."""
    found, view = [], sheet.view
    sheet.view = View()
    walk(sheet, m, lambda frame, offset, end: found.extend(
        (box[1], re.findall(r"^text ['\"](.*)['\"]$", what, re.S)[0])
        for what, box, _ in frame.canvases[1].ink
        if what.startswith("text") and offset <= box[1] < end))
    sheet.view = view
    return " ".join(text for _, text in dict.fromkeys(found))


def walk(sheet, m, look=lambda frame, offset, end: None):
    """Draw a sheet at every place it can be scrolled to, down to its end."""
    for _ in range(400):
        layout = Layout(sheet.blocks(m, CLOCK))
        block = layout.focused(sheet.view)
        if block and block.hold:
            check(sheet.draw(m, CLOCK, .5))
        frame = check(sheet.draw(m, CLOCK, 0.0))
        offset = sheet.view.offset
        assert not edges(frame.canvases[1], offset, layout.end(offset))
        look(frame, offset, layout.end(offset))
        if not layout.can(sheet.view, 1):
            return
        layout.move(sheet.view, 1)
    pytest.fail("DOWN never comes to an end")


def written(rig):
    return texts(rig.app.overlay, rig.app.model())


def reach(rig, name):
    """Press DOWN until that row has the highlight: a press may only have scrolled."""
    view = rig.app.overlay.view if rig.app.overlay else rig.app.view()
    for _ in range(60):
        if view.focus == name:
            return
        rig.tap("down")
    pytest.fail(f"{name} cannot be reached")


def choose(rig, row, option=None):
    """Open that row of the sheet, and take the option with this number, if there is one."""
    rig.app.overlay.view.focus, rig.app.overlay.view.offset = "", 0
    rig.app.news()
    rig.wait(.1)
    if rig.app.overlay.view.focus != row:
        reach(rig, row)
    rig.tap("ok")
    if option is not None:
        sheet = rig.app.overlay
        assert rig.overlay == "Choice" and option < len(sheet.options)
        while sheet.view.focus != f"option{option}":
            rig.tap("down" if int(sheet.view.focus[6:]) < option else "up")
        rig.tap("ok")
        rig.finish_jobs()
    return rig


def hold(rig, seconds=1.6):
    """Go back to the first row, hold OK, and let the scan come to its end."""
    while rig.app.overlay.view.focus != "start":
        rig.tap("up")
    rig.down("ok")
    rig.wait(seconds)
    rig.up("ok")
    rig.finish_jobs()


# --------------------------------------------------------------------------- #
# the way to it, and the start
# --------------------------------------------------------------------------- #
def test_the_shortest_way_is_ok_and_then_ok_held(rig, started):
    rig.go("scan").tap("ok")
    assert rig.overlay == "SetupSheet" and rig.app.overlay.title == "Vulnerabilities"
    rig.finish_jobs()
    assert "Start: Standard" in written(rig) and HERE in written(rig)
    hold(rig)
    assert started == [Request("vuln_audit", "Vulnerabilities", HERE, "standard")]
    assert (rig.app.page.name, rig.overlay, rig.app.under) == ("scan", "", [])


@pytest.mark.parametrize("goal", [p for p in PRESETS if p.goal], ids=lambda p: p.workflow)
def test_each_goal_opens_its_own_sheet(rig, started, goal):
    rig.go("scan")
    reach(rig, f"kind-{goal.workflow}")
    rig.tap("ok")
    rig.finish_jobs()
    assert rig.app.overlay.title == goal.title
    hold(rig)
    assert [(r.workflow, r.depth, r.title) for r in started] == [
        (goal.workflow, goal.depth, goal.title)]


def test_the_other_kinds_are_one_sheet_further(rig, started):
    rig.go("scan")
    reach(rig, "more")
    rig.tap("ok")
    assert rig.overlay == "MoreScans"
    assert "Capture only" in written(rig) and "Records network" in written(rig)
    reach(rig, "web_audit")
    rig.tap("ok")
    rig.finish_jobs()
    assert rig.app.overlay.title == "Web audit"
    hold(rig)
    assert [r.workflow for r in started] == ["web_audit"] and rig.overlay == ""


def test_what_starts_is_what_was_chosen(rig, started):
    rig.set_up("vuln_audit")
    choose(rig, "depth", 2)
    choose(rig, "ports", 4)
    choose(rig, "speed", 1)
    choose(rig, "where", 1)
    assert "Start: Deep" in written(rig) and "198.51.100.0/24" in written(rig)
    hold(rig)
    assert started == [Request("vuln_audit", "Vulnerabilities", "198.51.100.0/24", "deep",
                               speed="2", ports="all")]


@pytest.mark.parametrize("row", ["depth", "where", "ports", "speed"])
def test_left_leaves_a_choice_as_it_was(rig, row):
    rig.set_up("vuln_audit")
    choose(rig, row)
    rig.tap("down", "left")
    assert rig.overlay == "SetupSheet" and rig.app.requests == {"vuln_audit": Request("vuln_audit")}


def test_the_hold_agrees_to_the_whole_request(rig):
    """What it covers is compared with what was drawn (display/app.py). Anything that differs
    has to make a difference there, not only what the row has room for."""
    seen = set()
    everything = [Request("vuln_audit"), Request("vuln_audit", depth="deep"),
                  Request("vuln_audit", target="192.0.2.8"),
                  Request("vuln_audit", target="192.0.2.8", no_ping=True),
                  Request("vuln_audit", ports="100"), Request("vuln_audit", speed="2")]
    for chosen in everything:
        block = SetupSheet({"vuln_audit": chosen}, "vuln_audit").blocks(NEAR, CLOCK)[0]
        assert block.hold and block.name == "start"
        seen.add(block.asks)
    assert len(seen) == len(everything)


@pytest.mark.parametrize("late", [False, True])
def test_a_choice_that_changes_under_the_finger_starts_nothing(rig, started, late):
    """``late``: after the last picture, just before the hold is done."""
    rig.set_up("vuln_audit").down("ok")
    rig.wait(1.4)
    if late:
        rig.app.requests["vuln_audit"] = Request("vuln_audit", depth="max")
        rig.t += .2
        rig.app.step()
    else:
        rig.app.overlay.change(rig.app, depth="max")
        rig.app.news()
    rig.wait(4)
    assert not rig.starting and not started


def test_a_warning_that_comes_up_under_the_finger_starts_nothing(rig, plans, started):
    """The engine needs a moment to say that the settings ask for every port."""
    plans["quick_recon"] = {"ports": "all"}
    rig.go("scan")
    scan_setup.open_setup(rig.app, "quick_recon")
    rig.wait(.1)
    rig.down("ok")
    rig.wait(.5)
    rig.finish_jobs()                                   # the plan is there now
    rig.wait(4)
    assert "All ports" in written(rig) and not rig.starting and not started
    rig.up("ok")
    hold(rig)                                           # it has been read, and is still wanted
    assert len(started) == 1


def test_without_a_network_to_name_nothing_can_be_started(config, plans, started):
    """The command line would look for one itself, and might find one by then."""
    rig = Rig(config, replace(NEAR, target="", networks=())).begin().set_up("quick_recon")
    assert "No network found" in written(rig)
    rig.down("ok")
    rig.wait(4)
    rig.up("ok")
    rig.finish_jobs()
    assert not started
    rig.app.go_home()
    rig.set_up("quick_recon", target="192.0.2.8")       # but one device can be scanned
    rig.finish_jobs()
    hold(rig)
    assert [r.target for r in started] == ["192.0.2.8"]


@pytest.mark.parametrize("why, changes, words", [
    ("read-only", {}, "read-only"),
    ("job", {}, "Busy: Hotspot"),
    ("background", {}, "Updating data"),
    ("running", {"running": Running("Full audit", HERE, NOW)}, "A scan is running"),
    ("problem", {}, "Cannot start")])
def test_when_it_cannot_start_the_row_says_why_and_offers_nothing(config, plans, started, why,
                                                                  changes, words):
    plans["vuln_audit"] = {"problem": "the network is too large"} if why == "problem" else {}
    rig = Rig(config, NEAR, readonly=why == "read-only").begin().set_up("vuln_audit")
    if why == "job":
        rig.app.job = Job("mgmt", rig.t)
    if why == "background":
        rig.app.do("update", lambda: 1, print, background=True)
    rig.facts_are(**changes)
    rig.wait(.1)
    assert words in written(rig)
    assert ("The network is too large." in written(rig)) is (why == "problem")
    rows = Layout(rig.app.overlay.blocks(rig.app.model(), CLOCK)).blocks
    assert rows[0].name == "start" and not rows[0].on_ok and not rows[0].hold
    rig.down("ok")
    rig.wait(4)
    assert not rig.starting and not started


# --------------------------------------------------------------------------- #
# which rows there are
# --------------------------------------------------------------------------- #
FULL = ["start", "depth", "where", "ports", "speed"]


@pytest.mark.parametrize("workflow, target, names", [
    ("vuln_audit", "", [*FULL, "what"]),
    ("quick_recon", "192.0.2.8", [*FULL, "silent", "what"]),
    ("full_spectrum", "", [*FULL, "listen", "what"]),
    ("watch", "", ["start", "where", "listen", "what"]),        # it only listens ...
    ("watch", HERE, [*FULL, "listen", "what"]),                 # ... but not with a network
    ("capture_only", "", ["start", "where", "listen", "what"]),
    ("capture_only", HERE, ["start", "where", "listen", "what"]),   # that only chooses traffic
    ("wireless_survey", "", ["start", "listen", "what"]),
    ("wireless_survey", HERE, ["start", "listen", "what"])])        # a network is nothing to it
def test_only_rows_that_do_something_for_this_kind_of_scan(workflow, target, names):
    sheet = SetupSheet({workflow: Request(workflow, target=target)}, workflow)
    shown = [b.name for b in sheet.blocks(NEAR, CLOCK) if b.name not in ("heavy", "before")]
    assert shown == names


def test_what_has_no_row_is_not_in_the_request_either():
    """A choice from before does not come along in silence."""
    chosen = Request("watch", target="", depth="", speed="2", ports="all", listen=300,
                     no_ping=True)
    assert settled(preset_for(NEAR, "watch"), chosen, NEAR) == Request(
        "watch", "Watch", "", "standard", listen=300)
    assert settled(preset_for(NEAR, "watch"), replace(chosen, target=HERE), NEAR) == Request(
        "watch", "Watch", HERE, "standard", "2", "all", 300)
    assert settled(preset_for(NEAR, "wireless_survey"), replace(
        chosen, workflow="wireless_survey", target=HERE), NEAR) == Request(
        "wireless_survey", "Wireless", "", "standard", listen=300)
    assert settled(preset_for(NEAR, "quick_recon"), replace(
        chosen, workflow="quick_recon"), NEAR) == Request(
        "quick_recon", "Quick scan", HERE, "quick", "2", "all")
    device = replace(chosen, workflow="quick_recon", target="192.0.2.8")
    assert settled(preset_for(NEAR, "quick_recon"), device, NEAR).no_ping


def test_only_listening_is_the_default_where_a_scan_only_listens(rig, started):
    rig.set_up("watch")
    assert "Only listens" in written(rig) and "Start" in written(rig)
    choose(rig, "where")
    assert "Only listen Nothing is sent" in written(rig) and "are scanned too" in written(rig)
    rig.tap("left")
    hold(rig)
    assert started == [Request("watch", "Watch", "", "standard")]


def test_a_network_adds_a_scan_of_what_is_heard_in_it(rig, started):
    rig.set_up("watch")
    choose(rig, "where", 1)
    choose(rig, "listen", 2)
    hold(rig)
    assert started == [Request("watch", "Watch", HERE, "standard", listen=300)]


def test_the_settings_may_name_a_network_for_a_scan_that_listens():
    """Then it is no longer true that it only listens."""
    m = replace(NEAR, presets=(replace(preset_for(NEAR, "watch"), where="scope"),))
    text = texts(SetupSheet({}, "watch"), m)
    assert "Listens and scans" in text and "Only listens" not in text and "Ports" in text


def test_the_depths_say_what_the_engine_does():
    presets = enrichment.PROFILE_PRESETS
    assert [value for value, *_ in scan_setup.DEPTHS] == list(presets)
    for value, _, about in scan_setup.DEPTHS:
        minutes = re.findall(r"(\d+) min", about)
        assert minutes == ([str(presets[value].wall_clock_seconds // 60)]
                           if presets[value].wall_clock_seconds and value != "quick" else [])
        assert ("All ports" in about) is (value in scan_setup.WIDE) is \
            enrichment.profile_wants_wide_ports(value)
    assert presets["max"].wall_clock_seconds == 0 and not presets["quick"].categories


def test_which_steps_follow_up_on_what_they_hear_is_the_dashboards_idea_too():
    assert set(facts_scan.HEARS) == set(launcher._HEARS_SERVICES)


# --------------------------------------------------------------------------- #
# one device
# --------------------------------------------------------------------------- #
def test_one_device_is_chosen_from_those_that_were_found(rig, started):
    rig.set_up("vuln_audit")
    choose(rig, "where", 2)
    assert rig.overlay == "DeviceList"
    text = written(rig)
    for word in ("Found 2 h ago.", "Router", "192.0.2.1", "192.0.2.22", "Espressif"):
        assert word in text, word
    assert "This Pi" not in text and "No address" not in text
    reach(rig, "192.0.2.22")
    rig.tap("ok")
    rig.finish_jobs()
    assert rig.overlay == "SetupSheet" and "192.0.2.22" in written(rig)
    choose(rig, "silent", 1)
    hold(rig)
    assert started == [Request("vuln_audit", "Vulnerabilities", "192.0.2.22", "standard",
                               no_ping=True)]


def test_the_device_that_was_chosen_can_be_left_again(rig):
    rig.app.requests["vuln_audit"] = Request("vuln_audit", target="192.0.2.8", no_ping=True)
    rig.set_up("vuln_audit")
    choose(rig, "where")
    assert "192.0.2.8 Only this device." in written(rig)
    rig.tap("left")
    choose(rig, "where", 0)
    now = settled(preset_for(NEAR, "vuln_audit"), rig.app.overlay.chosen, NEAR)
    assert now.target == HERE and not now.no_ping


@pytest.mark.parametrize("hosts", [None, Report(), Report(devices=FOUND[2:])])
def test_without_devices_the_list_says_what_to_do(hosts):
    assert "Scan the network first" in texts(DeviceList(print), replace(NEAR, hosts=hosts))


def test_a_long_list_ends_and_says_so():
    many = tuple(Device(f"d{i}", f"Device {i}", f"192.0.2.{i}") for i in range(1, 61))
    text = texts(DeviceList(print), replace(NEAR, hosts=Report(scan=SCAN, devices=many)))
    assert "Device 40" in text and "Device 41" not in text and "20 more" in text


# --------------------------------------------------------------------------- #
# what is kept
# --------------------------------------------------------------------------- #
def test_choices_are_kept_for_each_kind_until_the_panel_restarts(rig, config):
    rig.set_up("vuln_audit")
    choose(rig, "depth", 2)
    rig.tap("left")
    rig.set_up("quick_recon")
    assert "Start: Quick" in written(rig)
    rig.set_up("vuln_audit")
    assert "Start: Deep" in written(rig)
    assert "Start: Standard" in written(Rig(config, NEAR).begin().set_up("vuln_audit"))


def test_a_device_or_a_depth_from_another_page_is_for_that_once(rig, started):
    """Scanning one camera from its own page must not turn the next plain check into one of
    only that camera."""
    rig.set_up("vuln_audit", target="192.0.2.22", depth="deep")
    assert "Start: Deep" in written(rig) and "192.0.2.22" in written(rig)
    hold(rig)
    rig.set_up("vuln_audit")
    assert "Start: Standard" in written(rig) and HERE in written(rig)
    assert [(r.target, r.depth) for r in started] == [("192.0.2.22", "deep")]


def test_a_device_from_its_own_page_is_what_is_scanned_every_time(rig):
    """Whatever was chosen on its sheet before; the other choices are kept."""
    for _ in range(2):
        rig.set_up("vuln_audit", target="192.0.2.22", depth="deep")
        assert "192.0.2.22" in written(rig) and "Start: Deep" in written(rig)
        rig.app.overlay.change(rig.app, target="", depth="max", speed="2")
        rig.finish_jobs()
        assert HERE in written(rig)
        rig.app.close()
    assert rig.app.requests["vuln_audit 192.0.2.22 deep"].speed == "2"


def test_when_the_pi_is_in_another_network_the_sheet_says_and_takes_that(rig, plans):
    rig.set_up("vuln_audit")
    rig.facts_are(target="203.0.113.0/24", networks=("203.0.113.0/24",))
    rig.finish_jobs()
    assert "203.0.113.0/24" in written(rig) and plans["asked"][-1].target == "203.0.113.0/24"


def test_a_network_that_the_pi_has_left_is_marked(rig):
    rig.app.requests["vuln_audit"] = Request("vuln_audit", target="198.51.100.0/24")
    rig.set_up("vuln_audit")
    assert "not in this" not in written(rig)
    rig.facts_are(networks=(HERE,))
    assert "The Pi is not in" in written(rig)


@pytest.mark.parametrize("target, networks, here", [
    ("192.0.2.8", (HERE,), True), ("192.0.2.8/32", (HERE,), True), (HERE, ("192.0.2.0/25",), True),
    ("198.51.100.8", (HERE,), False), ("2001:db8::1", (HERE,), False),
    ("camera.lan", (HERE,), True),
    (HERE, ("", None), True)])
def test_where_a_target_lies(target, networks, here):
    assert scan_setup._here(target, networks) is here


# --------------------------------------------------------------------------- #
# what is said before the start
# --------------------------------------------------------------------------- #
def test_the_plan_is_made_for_what_is_on_the_screen_and_no_other(rig, plans):
    plans["vuln_audit"] = {"ports": "100", "speed": "4", "steps": (
        Step("Recon (nmap)"), Step("Kismet", "skipped", reason="no free adapter"))}
    rig.set_up("vuln_audit")
    assert plans["asked"] == [Request("vuln_audit", "Vulnerabilities", HERE, "standard")]
    text = written(rig)
    assert "100" in text and "Fast" in text and "1 step is skipped" in text
    rig.app.overlay.change(rig.app, depth="deep")       # until the new one is there, no numbers
    rig.wait(.1)
    assert "1 step is skipped" not in written(rig) and "as set" in written(rig)
    rig.finish_jobs()
    assert "1 step is skipped" in written(rig) and len(plans["asked"]) == 2
    rig.facts_are(address="192.0.2.99")                 # nothing that matters to it
    assert not rig.jobs
    rig.app.close()
    rig.set_up("vuln_audit")                            # an adapter may have been plugged in
    assert len(plans["asked"]) == 3


def test_what_it_does(rig, plans):
    plans["full_spectrum"] = {
        "effort": "very-slow", "ports": "all", "speed": "4", "listen": 180,
        "notes": ("Small devices are left alone.",),
        "steps": (Step("Recon (nmap)"), Step("Kismet", "skipped", reason="no free adapter"))}
    rig.set_up("full_spectrum")
    choose(rig, "what")
    text = written(rig)
    for words in ("Run every", "Takes very long", "Ports all 65535", "Speed fast",
                  "Listens for 3 min", "Small devices are left alone.", "2 steps, in this order",
                  "1 Recon (nmap)", "Kismet no free adapter"):
        assert words in text, words
    rig.tap("left")
    assert rig.overlay == "SetupSheet"


@pytest.mark.parametrize("plan, words", [
    (None, "being worked out"), ({}, "could not be worked"), ({"problem": "it is gone"},
                                                              "it is gone")])
def test_without_steps_what_it_does_says_why(plan, words):
    p = preset_for(NEAR, "vuln_audit")
    r = settled(p, Request("vuln_audit"), NEAR)
    m = replace(NEAR, plan=plan if plan is None else Plan(r, **plan))
    text = texts(Text("What it does", lambda m, clock: scan_setup._what(m, p, r)), m)
    assert words in text and p.text.split()[0] in text


def past(took=1900, workflow="vuln_audit", depth="standard", target=HERE, status="complete"):
    return Past("x", workflow, depth, replace(SCAN, target=target, status=status), took)


@pytest.mark.parametrize("history, words", [
    ((), ""), ((past(), past(60)), "31 min"), ((past(95),), "95 s"),
    ((past(None), past(1900)), "31 min"),
    ((past(status="stopped"),), ""), ((past(depth="deep"),), ""), ((past(workflow="web"),), ""),
    ((past(target="198.51.100.0/24"),), "")])
def test_the_last_time_is_that_of_the_same_scan(history, words):
    text = texts(SetupSheet({}, "vuln_audit"), replace(NEAR, history=history))
    assert ("Last time" in text) is bool(words) and words in text


def test_the_ports_are_those_that_are_really_checked(rig, plans):
    """At the gentle speed the engine leaves most of "all" out."""
    plans["vuln_audit"] = {"ports": "1000", "speed": "2"}
    rig.app.requests["vuln_audit"] = Request("vuln_audit", ports="all", speed="2")
    rig.set_up("vuln_audit")
    assert "Ports 1000" in written(rig) and "akes long" not in written(rig)


@pytest.mark.parametrize("seconds, words", [(30, "30 s"), (150, "2 min 30 s"), (180, "3 min"),
                                            (14400, "4 h 0 min")])
def test_how_long_it_listens_in_all(seconds, words):
    r = settled(preset_for(NEAR, "watch"), Request("watch"), NEAR)
    m = replace(NEAR, plan=Plan(r, listen=seconds))
    assert f"as set {words} in all" in texts(SetupSheet({}, "watch"), m)


@pytest.mark.parametrize("target, many", [
    (HERE, True), ("192.0.2.8", False), ("192.0.2.8/32", False), ("192.0.2.8-20", True),
    ("192.0.2.8-192.0.2.20", True), ("my-camera", False), ("my-camera.lan", False)])
def test_what_is_a_network(target, many):
    assert scan_setup.is_network(target) is many


def test_one_device_is_the_same_place_with_and_without_its_mask():
    chosen = {"vuln_audit": Request("vuln_audit", target="192.0.2.8")}
    m = replace(NEAR, history=(past(target="192.0.2.8/32"),))
    assert "Last time" in texts(SetupSheet(chosen, "vuln_audit"), m)


@pytest.mark.parametrize("chosen, ports, warns", [
    ({}, "", False), ({}, "100", False), ({"depth": "deep"}, "1000", False),
    ({"depth": "paranoid"}, "", True), ({"depth": "max"}, "", True), ({"ports": "all"}, "", True),
    ({}, "all", True),                                  # the dashboard's settings say so
    ({"depth": "max", "target": "192.0.2.8"}, "all", False)])
def test_a_warning_before_a_scan_that_keeps_a_whole_network_busy(chosen, ports, warns):
    request = Request("vuln_audit", **chosen)
    r = settled(preset_for(NEAR, "vuln_audit"), request, NEAR)
    m = replace(NEAR, plan=Plan(r, ports=ports))
    text = texts(SetupSheet({"vuln_audit": request}, "vuln_audit"), m)
    every = "all" in (ports, chosen.get("ports"))
    assert ("akes long" in text) is warns and ("All ports" in text) is (warns and every)
    if warns:
        m = replace(m, history=(past(11640, depth=r.depth),))
        text = texts(SetupSheet({"vuln_audit": request}, "vuln_audit"), m)
        assert "3 h 14" in text and "maybe" not in text


def test_the_ports_are_said_where_the_depth_is_chosen(rig, plans):
    """They come from the dashboard's settings: a quick scan of all ports is not quick."""
    plans["quick_recon"] = {"ports": "all"}
    rig.set_up("quick_recon")
    choose(rig, "depth")
    assert "all 65535, at every depth" in written(rig)
    rig.tap("left")
    choose(rig, "ports")
    assert "Now: all 65535." in written(rig)


# --------------------------------------------------------------------------- #
# missing, broken and extreme data
# --------------------------------------------------------------------------- #
LONG = "The quick brown fox " * 9
ODD = "Ünïcôdé 网络 \U0001F4F6 مقهى\u202e\x00"
STEPS = tuple(Step(f"{i} {LONG[:50] if i % 2 else 'W' * 40}", s, 10 ** i, LONG)
              for i, s in enumerate(("ran", "error", "skipped", "running", "", "odd", "")))
EXTREME = {
    "nothing": replace(MODEL, presets=()),
    "late": replace(MODEL, presets=(), late=("presets",)),
    "usual": NEAR,
    "no-network": replace(NEAR, target="", networks=()),
    "full": replace(
        NEAR, target="2001:db8:1234:5678:9abc:def0:1234:5678/128", readonly=False,
        presets=tuple(replace(p, title=LONG, text=LONG * 3) for p in PRESETS) + (
            Preset("w" * 60, "W" * 60, "W" * 200, "bolt", "w" * 60, "odd"),),
        networks=tuple(f"203.0.{i}.0/24" for i in range(40)),
        history=(Past("x", "vuln_audit", "standard", replace(SCAN, target=""), 10 ** 7),),
        hosts=Report(scan=SCAN, devices=tuple(Device(
            f"k{i}", LONG if i % 3 else "", f"2001:db8:1234:5678:9abc:def0:1234:{i:x}", maker=LONG)
            for i in range(60)))),
    "odd-letters": replace(NEAR, presets=tuple(replace(p, title=ODD, text=ODD) for p in PRESETS),
                           hosts=Report(devices=(Device("k", ODD, ODD, maker=ODD),))),
    "bare": replace(NEAR, presets=tuple(Preset(p.key, "", workflow=p.workflow, goal=p.goal,
                                               where="scan") for p in PRESETS),
                    hosts=Report(devices=(Device(""), Device("", address="192.0.2.8")))),
}
ABOUT = {
    "no-plan": None, "empty": {}, "refused": {"problem": LONG * 3},
    "usual": {"steps": (Step("Recon (nmap)"),), "effort": "slow", "ports": "100", "speed": "4"},
    "full": {"steps": STEPS, "effort": "odd", "ports": "all", "speed": "9", "listen": 10 ** 7,
             "notes": (LONG,)}}


@pytest.mark.parametrize("name", EXTREME)
@pytest.mark.parametrize("workflow", ["vuln_audit", "watch", "w" * 60])
def test_the_sheet_stays_in_its_boxes(name, workflow):
    m, p = EXTREME[name], preset_for(EXTREME[name], workflow)
    for chosen in (Request(workflow), Request(workflow, target="W" * 60, depth="max", speed="4",
                                              ports="all", listen=3600, no_ping=True)):
        r = settled(p, chosen, m) if p else chosen
        for about in ABOUT.values():
            now = replace(m, plan=None if about is None else Plan(r, **about))
            walk(SetupSheet({workflow: chosen}, workflow), now)
        for state in ({"job": Job("mgmt", 0.0)}, {"readonly": True}):
            walk(SetupSheet({workflow: chosen}, workflow), replace(now, **state))


@pytest.mark.parametrize("name", ["usual", "full", "odd-letters", "bare"])
@pytest.mark.parametrize("about", ABOUT)
def test_what_it_does_stays_in_its_boxes(name, about):
    m, p = EXTREME[name], EXTREME[name].presets[-1]
    r = settled(p, Request(p.workflow), m)
    m = replace(m, plan=None if ABOUT[about] is None else Plan(r, **ABOUT[about]))
    walk(Text("What it does", lambda m, clock: scan_setup._what(m, p, r)), m)


@pytest.mark.parametrize("name", EXTREME)
@pytest.mark.parametrize("make", [MoreScans, lambda: DeviceList(print)], ids=["more", "devices"])
def test_the_lists_stay_in_their_boxes(name, make):
    walk(make(), EXTREME[name])


@pytest.mark.parametrize("name", EXTREME)
def test_every_choice_can_be_opened_with_any_data(config, plans, name):
    rig = Rig(config, EXTREME[name]).begin().set_up("full_spectrum")
    plans["full_spectrum"] = {"ports": "all", "speed": "9"}
    for row in rows(rig):
        if row in ("depth", "where", "ports", "speed", "listen", "silent"):
            choose(rig, row)
            assert rig.overlay == "Choice"
            walk(rig.app.overlay, rig.app.model())
            rig.app.close()


def test_every_value_of_a_sheet_is_shown_whole():
    """Half an address is of no use, and neither is half a choice."""
    device = Request("quick_recon", target="198.51.100.234", depth="paranoid", ports="all",
                     speed="2", no_ping=True)
    m = replace(NEAR, target="198.51.100.0/24", history=(past(11640),))
    for chosen in (Request("quick_recon"), Request("quick_recon", depth="paranoid"), device):
        r = settled(preset_for(m, "quick_recon"), chosen, m)
        for about in ({}, {"ports": "1000", "speed": "5", "steps": STEPS[2:4]}):
            now = replace(m, plan=Plan(r, **about))
            assert "…" not in texts(SetupSheet({"quick_recon": chosen}, "quick_recon"), now)
    for p in PRESETS:
        assert "…" not in texts(SetupSheet({}, p.workflow), NEAR), p.title
    assert "…" not in texts(MoreScans(), NEAR)
    assert gfx.text_width("Start: Paranoid", "strong", 12) <= 122 - 32


def test_long_ago_and_never():
    old = replace(NEAR, hosts=Report(scan=replace(SCAN, at=NOW - timedelta(days=400)),
                                     devices=FOUND))
    assert "Found" in texts(DeviceList(print), old)


# --------------------------------------------------------------------------- #
# what the radio features say before a scan
# --------------------------------------------------------------------------- #
def _names(rig):
    return [b.name for b in rig.app.sheet.blocks(rig.app.model(), CLOCK)]


def _wifi(signal, kind="Wi-Fi"):
    return Network(links=(Link("wlan0", kind, "192.0.2.17", up=True, uplink=True,
                               signal=signal),))


@pytest.mark.parametrize("signal, kind, workflow, target, warned", [
    (-81, "Wi-Fi", "quick_recon", "", True), (-78, "Wi-Fi", "quick_recon", "", False),
    (None, "Cable", "quick_recon", "", False), (None, "Wi-Fi", "quick_recon", "", False),
    (-81, "Wi-Fi", "watch", "", False), (-81, "Wi-Fi", "watch", HERE, True)])
def test_a_weak_wifi_is_said_before_a_scan_that_asks_devices(
        rig, plans, signal, kind, workflow, target, warned):
    rig.facts_are(network=_wifi(signal, kind))
    rig.set_up(workflow, **({"target": target} if target else {}))
    assert ("weak" in _names(rig)) is warned
    check(rig.app.sheet.draw(rig.app.model(), CLOCK, 0.0))


@pytest.mark.parametrize("change, said", [
    ({"reach": {"running": {"id": 1}}}, "It waits until"), ({"find": {"active": True}}, "end it"),
    ({"ears": {"compare": {"running": True}}}, "ear check ends"), ({}, "")])
def test_what_is_under_way_is_said(rig, plans, change, said):
    rig.set_up()
    rig.facts_are(radio=with_radio(MODEL, change).radio)
    blocks = [b for b in rig.app.sheet.blocks(rig.app.model(), CLOCK) if b.name == "under way"]
    assert bool(blocks) is bool(said)
    assert not said or UNDER_WAY[rig.app.model().radio.brief["busy"]].endswith(".")


def test_a_remark_that_comes_up_does_not_cancel_a_held_ok(rig, plans, started):
    rig.set_up()
    before = _names(rig)[0]
    rig.down("ok")
    rig.wait(.7)
    rig.facts_are(network=_wifi(-85), radio=with_radio(MODEL, {"find": {"active": True}}).radio)
    assert {"weak", "under way"} <= set(_names(rig)) and _names(rig)[0] == before == "start"
    rig.wait(1.0)
    rig.up("ok")
    rig.finish_jobs()
    assert len(started) == 1
