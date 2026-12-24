# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of History, Planned and Wi-Fi, with made-up scans."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from display.model import Air, Issue, Past, Planned, Radio
from display.page_air import NetworkSheet
from display.page_history import PastSheet
from display.page_planned import PlannedSheet


def add(show, over) -> None:
    from display.preview import MODEL, NOW, SCAN, SYSTEM

    def past(i: int, title: str, workflow: str, hours: float, took: int, **more) -> Past:
        depth, repeats = more.pop("depth", "standard"), more.pop("repeats", True)
        ended = NOW - timedelta(hours=hours)
        scan = replace(SCAN, title=title, at=ended, **more)
        return Past(f"run-{i}", workflow, depth, scan, took, ended - timedelta(seconds=took),
                    repeats)

    def everything(i: int, hours: float, grade: str, attention: int, **more) -> Past:
        return past(i, "Full spectrum", "full_spectrum", hours, 7860 + 60 * i, grade=grade,
                    attention=attention, depth="max", devices=26, **more)
    none = dict(devices=0, attention=0, grade="–", severities={})
    history = (
        past(1, "Wireless survey", "wireless_survey", .2, 167, target="", **none),
        everything(2, 3, "C", 3),
        past(3, "Quick scan", "quick_recon", 20, 96, depth="quick", grade="B", attention=0),
        everything(4, 27, "D", 5, severities={"critical": 0, "high": 3, "medium": 6, "low": 4}),
        everything(5, 51, "", 0, status="stopped", reason="Stopped by hand before it was done."),
        everything(6, 75, "D", 9), everything(7, 99, "F", 12), everything(8, 130, "D", 7),
        past(9, "Analyze", "analyze", 400, 12, target="/home/lab/night.pcap", repeats=False,
             **none),
        everything(10, 9000, "A", 0))
    m = replace(MODEL, history=history)
    show("history", "history", m)
    show("history-further", "history", m, offset=130)
    show("history-end", "history", m, offset=999)
    show("history-none", "history")
    show("history-reading", "history", replace(MODEL, late=("past",)))
    for name, i in (("ended", 1), ("wifi", 0), ("cut-short", 4), ("recording", 8)):
        over(f"history-{name}", lambda i=i: PastSheet(history[i]), m)
    over("history-ended-end", lambda: _end(PastSheet(history[1])), m)

    plans = (
        Planned("Quick scan", "192.0.2.0/24", "every 6 hours", NOW + timedelta(minutes=48),
                "quick", key="a", workflow="quick_recon", last=NOW - timedelta(hours=5),
                repeats=True),
        Planned("Vuln audit", "", "daily at 03:00", NOW + timedelta(hours=12, minutes=53),
                "standard", key="b", workflow="vuln_audit", last=NOW - timedelta(days=2),
                missed=2, repeats=True,
                problem="1 run missed: the appliance was off, the dashboard was stopped or "
                        "read-only, or the clock was wrong"),
        Planned("Full spectrum", "192.0.2.0/24, 198.51.100.0/24", "weekly, Wednesday at 02:00",
                NOW + timedelta(days=4), "max", key="c", workflow="full_spectrum"))
    p = replace(MODEL, planned=plans)
    waits = replace(p, planned=(replace(plans[0], waiting=True), *plans[1:]))
    show("planned", "planned", p)
    show("planned-waiting", "planned", waits)
    show("planned-none", "planned")
    show("planned-no-dashboard", "planned", replace(p, system=replace(SYSTEM, dashboard="failed")))
    over("planned-one", lambda: PlannedSheet(plans[0]), p)
    over("planned-one-end", lambda: _end(PlannedSheet(plans[0])), p)
    over("planned-missed", lambda: PlannedSheet(plans[1]), p)
    over("planned-one-waiting", lambda: PlannedSheet(plans[0]), waits)

    at = NOW - timedelta(minutes=11)
    wps = Issue("WPS enabled", "low", "Workshop", "02:00:00:00:10:01",
                "The access point announces Wi-Fi Protected Setup.", "Turn WPS off.")
    alarms = (
        Issue("Active Wi-Fi attack against an observed AP", "critical", "Workshop", path=True),
        Issue("Evil twin (duplicate SSID)", "medium", "Workshop"))
    radios = (
        Radio("Workshop", "02:00:00:00:10:01", "6", -47, "WPA2", True, 12, "Zyxel", "Hall router",
              "the appliance is connected to it", "on", (wps,)),
        Radio("Workshop-Guests", "02:00:00:00:10:02", "11", -63, "OPEN", True, 0),
        Radio("Corner Cafe free", "02:00:00:00:20:01", "3", -72, "OPEN", False, 4, "TP-Link"),
        Radio("", "02:00:00:00:20:02", "36", -81, "WPA3 WPA2", False, 1),
        Radio("Neighbour-5G-with-a-long-name", "02:00:00:00:20:03", "", None, "", False, 0))
    air = Air("Wireless survey", at, radios, alarms, 17, at)
    a = replace(MODEL, air=air)
    sensor = replace(air, listed=at - timedelta(days=1), noted=at,
                     note="wlan1 is busy — in use by provisioning AP")
    show("air", "air", a)
    show("air-networks", "air", a, offset=125)
    show("air-end", "air", a, offset=999)
    show("air-no-alarms", "air", replace(a, air=replace(air, alarms=())))
    show("air-adapter-busy", "air", replace(a, air=sensor), offset=190)
    show("air-only-networks", "air", replace(a, air=replace(air, alarms=(), watched=False)))
    show("air-nothing-yet", "air")
    show("air-not-possible", "air", replace(a, air=Air(note=sensor.note, noted=at)))
    show("air-read-only", "air", replace(a, readonly=True), offset=130)
    for name, i in (("own", 0), ("open-own", 1), ("neighbour", 2), ("unknown", 4)):
        over(f"air-{name}", lambda i=i: NetworkSheet(radios[i]), a)
    over("air-own-end", lambda: _end(NetworkSheet(radios[0])), a)


def _end(sheet):
    sheet.view.offset = 999
    return sheet
