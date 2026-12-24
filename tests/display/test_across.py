# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""From one page into another, with the buttons only: a device, an earlier scan, a plan or an
alarm leads to the scan or the finding it is about, and the dark screen to a restart of the
network."""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta

import pytest

from display import actions, actions_pi
from display.model import (Air, Dropout, Network, Outcome, Past, Plan, Planned, Radio, Repair,
                           Report, Request, Scan)
from display.preview_pi import NETWORK
from display.preview_report import CAMERA, DEVICES, WAY_IN
from tests.display.fakes import MODEL, NOW, Rig

ENDED = Scan("Vulnerabilities", "192.0.2.0/24", NOW - timedelta(hours=2), grade="C")
WHOLE = replace(
    MODEL, hosts=Report("run-a", "vuln_audit", scan=ENDED, devices=DEVICES),
    report=Report("run-a", "vuln_audit", scan=ENDED, issues=(WAY_IN,), devices=DEVICES),
    history=(Past("run-a", "vuln_audit", "deep", ENDED, 700, NOW, True),),
    planned=(Planned("Quick scan", "192.0.2.0/24", "daily at 03:00", NOW + timedelta(hours=3),
                     "quick", key="p1", workflow="quick_recon", repeats=True),),
    air=Air("Wi-Fi survey", NOW, (Radio("Workshop", "02:00:00:00:00:99", "6", -50, "WPA2"),),
            (WAY_IN,), 3, NOW))


@pytest.fixture
def started(monkeypatch):
    out = []
    monkeypatch.setattr(actions, "plan", lambda config, request: Plan(request, problem=""))
    monkeypatch.setattr(actions, "scan", lambda config, request: (
        out.append(request), Outcome(True, "Finished."))[1])
    return out


def press_on(rig, name):
    """DOWN until that row is highlighted, then OK."""
    for _ in range(80):
        if rig.app._shown().focus == name:
            rig.tap("ok")
            return
        rig.tap("down")
    raise AssertionError(f"{name} cannot be reached; {rig.app._layout().blocks}")


def names(rig):
    return [b.name for b in rig.app._layout().blocks if b.on_ok]


def row(rig, part):
    return next(n for n in names(rig) if part in n)


def begin(rig):
    """The set-up sheet is open: let its plan be made, then hold OK on Start."""
    assert rig.overlay == "SetupSheet"
    rig.finish_jobs()
    rig.wait(.1)
    while rig.app._shown().focus != names(rig)[0]:
        rig.tap("up")
    rig.down("ok")
    rig.wait(1.7)
    rig.up("ok")
    rig.finish_jobs()


@pytest.fixture
def rig(config):
    return Rig(config, WHOLE).begin()


def test_a_device_leads_to_a_scan_of_that_device(rig, started):
    rig.go("devices")
    press_on(rig, row(rig, CAMERA.key))
    assert rig.overlay == "DeviceSheet"
    press_on(rig, row(rig, "scan"))
    begin(rig)
    assert [(r.workflow, r.target) for r in started] == [("vuln_audit", CAMERA.address)]
    assert rig.app.page.name == "scan" and rig.overlay == ""


def test_an_earlier_scan_is_repeated_as_it_was(rig, started):
    rig.go("history")
    press_on(rig, names(rig)[0])
    press_on(rig, row(rig, "again"))
    begin(rig)
    assert [(r.workflow, r.target, r.depth) for r in started] == [
        ("vuln_audit", "192.0.2.0/24", "deep")]


def test_a_plan_is_started_by_hand(rig, started):
    rig.go("planned")
    press_on(rig, names(rig)[0])
    press_on(rig, names(rig)[0])
    begin(rig)
    assert [(r.workflow, r.target, r.depth) for r in started] == [
        ("quick_recon", "192.0.2.0/24", "quick")]


def test_listening_again_only_listens(rig, started):
    rig.go("air")
    press_on(rig, row(rig, "again") if any("again" in n for n in names(rig)) else
             row(rig, "listen"))
    begin(rig)
    assert [r.workflow for r in started] == ["wireless_survey"] and not started[0].target


def test_an_alarm_leads_to_its_finding(rig):
    rig.go("air")
    press_on(rig, names(rig)[0])
    assert rig.overlay == "IssueSheet"
    rig.tap("left")
    assert rig.overlay == "" and rig.app.page.name == "air"


@pytest.mark.parametrize("readonly", [False, True])
def test_the_findings_of_an_earlier_scan_can_be_read_on_every_panel(config, readonly):
    config.results_dir.mkdir(parents=True, exist_ok=True)
    (config.results_dir / "run-a.json").write_text(json.dumps({
        "schema_version": 1, "run_id": "run-a", "workflow": "vuln_audit", "target": "192.0.2.0/24",
        "started_at": "2026-03-14T11:00:00+00:00", "finished_at": "2026-03-14T11:20:00+00:00",
        "findings": [{"finding_id": "f-0001", "module": "red.recon_nmap", "type": "open_service",
                      "severity": "high", "target": "192.0.2.40", "title": "Telnet (23/tcp) open",
                      "detail": "", "evidence": "", "timestamp": "", "tags": []}],
        "assets": [{"ip": "192.0.2.40", "alive": True, "open_ports": [23]}], "stats": {}}))
    rig = Rig(config, replace(WHOLE, readonly=readonly), readonly=readonly).begin()
    rig.go("history")
    press_on(rig, names(rig)[0])
    assert any("again" in n for n in names(rig)) is not readonly
    press_on(rig, row(rig, "find"))
    rig.finish_jobs()
    assert rig.overlay == "ReportSheet"
    press_on(rig, row(rig, "issue"))
    assert rig.overlay == "IssueSheet"


def test_the_last_scans_card_leads_to_the_results(rig):
    rig.go("scan")
    press_on(rig, names(rig)[-1])
    assert rig.app.page.name == "results"


def test_every_kind_of_scan_can_be_started_from_the_panel(rig, started):
    """The five goals and the others, each through its own sheet."""
    for preset in WHOLE.presets:
        rig.app.go_home()
        rig.go("scan")
        if preset.goal:
            press_on(rig, row(rig, preset.workflow))
        else:
            press_on(rig, row(rig, "more"))
            press_on(rig, row(rig, preset.workflow))
        begin(rig)
    assert [r.workflow for r in started] == [p.workflow for p in WHOLE.presets]
    assert all(isinstance(r, Request) for r in started)


# --------------------------------------------------------------------------- #
# the internet is gone
# --------------------------------------------------------------------------- #
def on_screen(rig):
    """What the last picture said, whatever it was a picture of."""
    frame = rig.app.frame(rig.app.model(), rig.t)
    return " ".join(what[6:-1] for c in frame.canvases for what, _, _ in c.ink
                    if what.startswith("text"))


@pytest.fixture
def offline(config, monkeypatch):
    """The screen is dark, and the router gives no address any more. ``offline.asked`` counts."""
    rig = Rig(config, replace(WHOLE, network=NETWORK, repair=Repair(True))).begin()
    rig.asked = []
    monkeypatch.setattr(actions_pi, "restart_network",
                        lambda: rig.asked.append(rig.t) or actions.Answer(True))
    rig.wait(rig.app.prefs.sleep_s + 1)
    rig.facts_are(online=False, address="", fault="address", network=Network(internet="no"),
                  dropouts=(Dropout(NOW, None, ("address",)),))
    return rig


@pytest.mark.parametrize("way", ["right", "down down ok", "ok ok"])
def test_from_the_dark_screen_to_a_restart_of_the_network(offline, way):
    """RIGHT, the row on System or the menu: Restart is highlighted on arrival. At the end the
    same place says that it has helped, and LEFT leads back."""
    rig = offline
    assert rig.app.asleep and "No address since 14:07" in on_screen(rig)
    rig.tap("ok")                                       # it only wakes the panel
    assert rig.app.page.name == "system" and rig.overlay == ""
    assert "No address since 14:07" in on_screen(rig)
    rig.tap(*way.split())
    assert rig.app.page.name == "network" and rig.overlay == ""
    assert rig.app.view().focus == "restart" and "hold OK" in on_screen(rig).replace(":", "")
    rig.down("ok")
    rig.wait(1.7)
    rig.up("ok")
    assert "Restarting" in on_screen(rig)
    rig.facts_are(online=True, fault="", network=NETWORK, dropouts=(Dropout(NOW, 200),),
                  repair=Repair(True, helped="reconnect", seconds=6, ended=rig.t))
    rig.finish_job()
    assert len(rig.asked) == 1 and "Connected again after 6 s." in on_screen(rig)
    rig.tap("left")
    assert rig.app.page.name == "system" and "lost 1x today" in on_screen(rig)
    rig.wait(rig.app.prefs.sleep_s + 1)
    assert rig.app.asleep and "lost 1x" in on_screen(rig)


def test_a_restart_goes_on_while_the_screen_is_dark(offline):
    rig = offline
    rig.tap("ok", "right")
    rig.down("ok")
    rig.wait(1.7)
    rig.up("ok")
    rig.wait(rig.app.prefs.sleep_s + 1)
    assert rig.app.asleep and "Reconnecting" in on_screen(rig)
    assert "since" not in on_screen(rig)                # that would be since when it is gone
    rig.tap("down")
    assert not rig.app.asleep and "Restarting" in on_screen(rig)


def test_the_menu_on_system_leads_to_every_other_page(rig):
    for chosen in rig.app.pages[1:]:
        rig.app.go_home()
        rig.tap("ok")
        assert rig.overlay == "Menu" and rig.app._shown().focus == "network"
        press_on(rig, chosen.name)
        assert rig.app.page is chosen and rig.overlay == ""
