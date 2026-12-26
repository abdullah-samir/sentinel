# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of what the radio features add to the pages that are not theirs: alarms on the idle
screen, System and Overview, a device's place, and so on. Also the invented state of the engine
they are made of, which the tests use as well: it goes through the same gate as the real one."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from typing import Any, Dict, Optional

from core.radio import KEYS
from core.radio.client import Live
from display.actions import question
from display.facts_radio import gate
from display.model import (IN_USE, Air, Change, Changes, Device, Issue, Link, Model, Planned, Port,
                           Radio, RadioNote, RadioNow, Repair)
from display.overlays import Dialog
from display.page_air import NetworkSheet

AT = 1773497240.0                           # display.preview.NOW: 14 March 2026, 14:07:20
MINUTE, HOUR = 60.0, 3600.0
BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": True, "fault": ""}
WARM, HOT = {**BOARD, "temp": 53, "frames_s": 212.0}, {**BOARD, "temp": 92, "frames_s": 212.0}
QUIET = {**BOARD, "talking": False, "why": "The sensor board says nothing. Unplug it and plug it "
         "in again."}
LAMP, CAMERA, PHONE, ROUTER = (f"02:00:00:00:00:{n:02x}" for n in (0x30, 0x40, 0x12, 0x01))


def view(headline: str = "All as usual", level: str = "good", state: str = "ok", why: str = "",
         **more) -> dict:
    return {"state": state, "why": why, "headline": headline, "level": level, "at": AT, **more}


def case(kind: str = "disconnect", ago: float = 5 * MINUTE, *, on: bool = True, last: float = 0,
         **more) -> dict:
    return {"kind": kind, "verdict": "attack", "level": "bad", "on": on, "first": AT - ago,
            "last": AT if on else AT - last, "title": "Forged disconnects", **more}


def door(name: str = "kitchen lamp", key: str = LAMP, level: str = "bad", **more) -> dict:
    return {"id": "d1", "kind": "hotspot", "level": level, "open": True, "sure": True,
            "imitated": False, "now": False, "title": f"{name} has opened its own hotspot",
            "device": {"key": key, "name": name}, "first": AT - 2 * HOUR, "last": AT - 9 * MINUTE,
            **more}


LONG = "shelf-lamp-upstairs-left-behind-the-door"
ATTACK = {"proof": view("Attack on your Wi-Fi", "bad", incidents=[case()])}
OVER = {"proof": view("Attack on your Wi-Fi", "bad", incidents=[case(on=False, last=4 * MINUTE)])}
JAM = {"jam": view("The Wi-Fi is disturbed", "bad", since=AT - 12 * MINUTE)}
DOOR = {"doors": view("1 open hotspot", "bad", doors=[door()])}
SECOND = {"proof": view("Second access point", "warn", incidents=[case(
    "second", title="Another access point has your network's name")])}
SILENT = {"guard": view("The board is silent", "warn", "unavailable", QUIET["why"], on=True,
                        since=AT - 25 * MINUTE)}


def views(*changes: Dict[str, dict]) -> Dict[str, dict]:
    """A calm evening with the radio addition, and what is different."""
    out = {key: view() for key in KEYS}
    out["guard"].update(on=True, since=None, devices=[], devices_now=17, new_now=0)
    out["find"].update(headline="29 devices", level="none", active=False, candidates=[
        {"key": LAMP, "name": "kitchen lamp", "ip": "192.0.2.30"},
        {"key": CAMERA, "name": "Camera", "ip": "192.0.2.40"}])
    for change in changes:
        for key, more in change.items():
            out[key] = {**out[key], **more}
    return out


def radio(*changes: Dict[str, dict], page: str = "", board: Optional[dict] = None,
          at: float = AT, carried: bool = False, places: Any = ()) -> RadioNow:
    """What the panel would show of it on this page."""
    return gate(Live(True, "", at, board or BOARD, {}, views(*changes), {}, carried),
                {key: {"place": place} for key, place in dict(places).items()}, page, at)


def with_radio(m: Model, *changes: Dict[str, dict], **more) -> Model:
    return replace(m, radio=radio(*changes, **more))


def add(show, over) -> None:
    from display.preview import MODEL, NOW, SCAN, SYSTEM
    from display.preview_idle import Idle
    from display.preview_live import recorded, with_board
    from display.preview_report import report
    from display.report_sheets import DeviceSheet, IssueSheet
    from display.report_sheets import _noted as noted_card
    from display.scan_setup import SetupSheet
    from display.sheets import Text
    low = replace(MODEL, system=replace(SYSTEM, throttled=0x50005))
    planned = replace(MODEL, planned=(Planned("Quick scan", "192.0.2.0/24", "every 6 hours",
                                              NOW + timedelta(minutes=48), "quick", key="a"),))
    hot = replace(MODEL, live=recorded(lambda t: {**with_board(t), "board": 92 - min(8, t // 40)}))

    for name, m, changes in (
            ("attack", MODEL, (ATTACK,)), ("attack-over", MODEL, (OVER,)),
            ("attack-low-voltage", low, (ATTACK,)), ("disturbed", MODEL, (JAM,)),
            ("disturbed-attack", MODEL, (ATTACK, JAM)), ("hotspot", MODEL, (DOOR,)),
            ("second-wifi", MODEL, (SECOND,)),
            ("hotspot-long-name", MODEL, ({"doors": {"doors": [door(LONG)], "level": "bad"}},)),
            ("sensor-silent", MODEL, (SILENT,)), ("sensor-hot", hot, ()), ("radar-on", replace(
                MODEL, mgmt=replace(MODEL.mgmt, on=False, label="OFF", level="off")),
                ({"motion": {"now": "still"}},))):
        given = with_radio(m, *changes, board={"sensor-silent": QUIET, "sensor-hot": HOT}.get(
            name, BOARD))
        over(f"idle-radio-{name}", Idle, given)
        if name != "radar-on":
            show(f"system-radio-{name}", "system", given)
    # the temperature of the sensor board beside that of the Pi, when there is room
    off = replace(MODEL, mgmt=replace(MODEL.mgmt, on=False, label="OFF", level="off"))
    for name, m, degrees in (("board", MODEL, 53), ("board-cold", MODEL, -3), ("board-few", off, 78),
                             ("board-101", off, 101)):
        over(f"idle-{name}", Idle, with_radio(m, board={**BOARD, "temp": degrees}))
    over("idle-board-radar", Idle, with_radio(off, {"motion": {"now": "still"}}, board=WARM))
    over("idle-board-no-room", Idle, with_radio(planned, board=WARM))
    for name, change in (("attack", ATTACK), ("disturbed", JAM), ("hotspot", DOOR)):
        show(f"overview-radio-{name}", "overview", with_radio(MODEL, change))

    # what the page Wi-Fi says of a scan without an alarm, and whose networks there are
    at = NOW - timedelta(minutes=11)
    near = (
        Radio("Lab-WiFi", ROUTER, "6", -47, "WPA2", True, 12, "Zyxel", "Hall router",
              "the appliance is connected to it"),
        Radio("Lab-WiFi", "02:00:00:00:10:07", "11", -70, "OPEN", named=True),
        Radio("lamp-1234 Fallback", "02:00:00:00:00:31", "1", -66, "OPEN", hotspot="kitchen lamp"),
        Radio("Corner Cafe free", "02:00:00:00:20:01", "3", -72, "OPEN", False, 4, "TP-Link"))
    air = replace(MODEL, air=Air("Wireless", at, near, (), 17, at))

    def heard(worth: str, words: str) -> Model:
        return replace(air, air=replace(air.air, hearing=(worth, words)))
    show("air-radio-well", "air", with_radio(heard("well", "x")))
    show("air-radio-open", "air", with_radio(heard(
        "open", "We listened for only 30 seconds on channel 6. That is too short to say whether "
        "there was a Wi-Fi attack.")))
    show("air-radio-bad", "air", with_radio(heard(
        "bad", "We could not hear well enough to say whether there was a Wi-Fi attack: only 41 of "
        "100 calls of your router were heard.")))
    show("air-radio-now", "air", with_radio(heard("well", "x"), ATTACK, JAM))
    show("air-radio-list", "air", with_radio(air), offset=80)
    show("air-radio-list-end", "air", with_radio(air), offset=175)
    for name, i in (("own", 0), ("named", 1), ("hotspot", 2)):
        over(f"air-radio-{name}", lambda i=i: NetworkSheet(near[i]), with_radio(air, DOOR))

    # a device that the radio knows more of
    walk = {"reach": {"last": {"outside": False, "spots": [
        {"label": "In a cupboard", "tone": "weak", "state": "ok", "word": "Weak"}]}}}
    lamp = Device(LAMP, "kitchen lamp", "192.0.2.30", LAMP.upper(), "Espressif",
                  "IoT device (ESPHome)", ports=(Port(80, "tcp", "Web"),))
    heard_now = {"guard": {"devices": [{"key": LAMP, "now": True, "signal": "strong"}]}}
    where = {LAMP: "In a cupboard"}
    whole = report(SCAN, devices=(lamp,))
    m = with_radio(replace(MODEL, report=whole, hosts=whole), DOOR, walk, heard_now, places=where,
                   page="devices")
    for part, offset in {"": 0, "-b": 90, "-c": 999}.items():
        over(f"device-radio{part}", lambda offset=offset: _at(DeviceSheet(lamp, whole), offset), m)
    router = Device(ROUTER, "Hall router", "192.0.2.1", ROUTER.upper(), "Zyxel", "Router")
    over("device-radio-router", lambda: DeviceSheet(router, whole), replace(
        m, network=replace(MODEL.network, gateway="192.0.2.1")))

    # what a scan noted, a problem that leads to its feature, and a device that did not answer
    noted = (
        RadioNote("doors", "1 open hotspot", "bad", "", (
            "kitchen lamp has opened its own hotspot, without a password",), True),
        RadioNote("ears", "Misses some: 62 of 100", "warn", "The big antenna missed 38 of 100 calls "
                  "of your router: a short attack can have been missed.", (), True),
        RadioNote("rollcall", "2 did not answer", "note", "", (
            "hall lamp: It was heard on the Wi-Fi, so it is on.",
            "fan: It was heard on the Wi-Fi, so it is on."), False, 2),
        RadioNote("guard", "Listened all the time"))
    gone = (Change("gone", "hall lamp", "192.0.2.44", why="heard on Wi-Fi"),
            Change("gone", "kitchen lamp", "192.0.2.30", why="opened a hotspot"),
            Change("gone", "Old printer", "192.0.2.23"))
    whole = report(SCAN, radio=noted, changes=Changes(NOW - timedelta(days=1), gone))
    m = with_radio(replace(MODEL, report=whole, hosts=whole), page="results")
    show("results-radio", "results", m, offset=300)
    few = report(SCAN, radio=noted[2:], issues=(), devices=())
    show("results-radio-silent", "results", replace(m, report=few), offset=75)
    for part, offset in {"": 0, "-b": 110, "-c": 999}.items():
        over(f"results-radio-sheet{part}", lambda offset=offset: _at(
            Text("Radio", lambda m, clock: [noted_card(n) for n in noted]), offset), m)
    show("changes-radio", "changes", m, offset=999)
    over("issue-radio", lambda: IssueSheet(Issue(
        "Forged disconnect messages in the name of your access point", "high", "Lab-WiFi",
        ROUTER.upper(), "Somebody nearby sent messages that disconnect devices.",
        "Switch on protected management frames in the router.", about="proof"), whole), m)

    # Network: what the walk found, and a restart that cannot help
    lost = replace(MODEL, fault="internet", repair=Repair(installed=True), mgmt=replace(
        MODEL.mgmt, on=False, label="OFF", level="off"))
    show("network-radio-disturbed", "network", with_radio(lost, JAM))
    show("network-radio-reach", "network", with_radio(
        MODEL, {"reach": {"headline": "6 spots, 2 weak", "level": "warn"}}), offset=60)

    # Radio, Devices, Scan, Hotspot
    show("radio-look", "radio", with_radio(MODEL, ATTACK, DOOR, JAM, SECOND))
    show("radio-look-many", "radio", with_radio(MODEL, ATTACK, DOOR, JAM, {
        "ears": {"level": "warn"}, "reach": {"level": "warn"}}))
    show("radio-end", "radio", with_radio(MODEL), offset=999)
    show("devices-radio", "devices", with_radio(replace(MODEL, report=whole, hosts=whole), {
        "guard": {"new_now": 1}, "rollcall": {"missing_n": 2}}, page="devices"))
    weak = replace(MODEL, network=replace(MODEL.network, links=(
        Link("wlan0", "Wi-Fi", "192.0.2.17", up=True, uplink=True, signal=-82),)))
    over("scan-setup-radio", lambda: SetupSheet({}, "quick_recon"), with_radio(
        weak, {"reach": {"running": {"id": 1}}}))
    over("scan-setup-radio-check", lambda: SetupSheet({}, "radio_check"), with_radio(MODEL))
    used = replace(MODEL, mgmt=replace(MODEL.mgmt, on=False, label="OFF", level="off",
                                       clients=None, adapter_note=IN_USE))
    lent = with_radio(used, {"find": {"active": True, "source": "adapter"}})
    over("ask-adapter-lent", lambda: Dialog(question("mgmt", lent)), lent)


def _at(sheet, offset: int):
    sheet.view.offset = offset
    return sheet
