# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the row Wi-Fi on the page Network and of what it opens: the saved networks in reach,
the question, and how a change goes and ends."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from core import wifi_choice
from display import wifi_sheets
from display.model import UP, Job, Network, Repair, SavedWifi, Wifi, WifiChange
from display.overlays import Message
from display.pages import Layout

HOME, LAB, HALL, LONG = "Workshop-WiFi", "Example Lab", "Hall", "Example network with 32 letters."
SAVED = (SavedWifi("u1", HOME, 78, True), SavedWifi("u2", LAB, 64), SavedWifi("u3", HALL, 31))
ENDS = {                                    # as the service words them (core/wifi_choice.py)
    "ok": f"The box is on {LAB} now.",
    "password": f"{LAB} did not let the box in. The saved password is probably wrong. The box is "
                f"back on {HOME}.",
    "gone": f"{LAB} is not in reach. The box stayed on {HOME}.",
    "internet": f"There is no internet on {LAB}. The box is back on {HOME}.",
    "stranded": f"The connection to {LAB} did not work. The box could not get back to {HOME} yet. "
                "It keeps trying by itself, and its setup hotspot comes up if that does not help."}


def add(show, over) -> None:
    from display.preview import CLOCK, MODEL, NOW
    wifi = Wifi("ok", HOME, "u1", SAVED, NOW - timedelta(minutes=3))
    m = replace(MODEL, repair=Repair(installed=True), wifi=wifi, mgmt=replace(
        MODEL.mgmt, on=False, label="OFF", level="off", clients=None))

    def having(**more):
        return replace(m, wifi=replace(wifi, **more))

    def change(step: str = "", key: str = "ok", after: float = 4, **more):
        """``after`` seconds since it began, or since its end."""
        return WifiChange(3, LAB, HOME, step, CLOCK.t - after, None if step else CLOCK.t - after,
                          key == "ok", None if key in ("ok", "gone") else key != "stranded",
                          "" if step else ENDS[key], **more)

    def at_work(step: str, after: float):
        there = step == "checking"
        return replace(having(name=LAB if there else "", uuid="u2" if there else "", networks=tuple(
            replace(n, now=there and n.name == LAB) for n in SAVED), change=change(
                step, after=after)), job=Job("wifi", CLOCK.t - after), online=there)

    def on_the_row(sheet, model, row: str):
        """The sheet after DOWN was pressed until that row is highlighted."""
        for _ in range(9):
            if sheet.view.focus != row:
                Layout(sheet.blocks(model, CLOCK)).move(sheet.view, 1)
        return sheet

    listed, ask = wifi_sheets.WifiSheet, lambda: wifi_sheets.Use("u2")
    show("network-choose-wifi", "network", m)
    show("network-choose-wifi-changing", "network", at_work("trying", 4))
    show("network-choose-wifi-none", "network", replace(having(
        name="", uuid="", networks=()), network=Network(internet="no"), online=False, fault="link"),
        offset=60)
    over("wifi", listed, m)
    both = (SavedWifi("u1", HOME, 78, True, ("2.4", "5")), SavedWifi("u2", LAB, 64, False, ("5",),
            "the built-in Wi-Fi chip (wlan2)"), SavedWifi("u3", HALL, 31, False, ("2.4", "5")))
    over("wifi-bands", listed, having(networks=both))
    over("wifi-bands-ask", ask, having(networks=both))
    over("wifi-looking", listed, having(looking=True))
    over("wifi-first-look", listed, having(networks=SAVED[:1], looked=None, looking=True))
    over("wifi-reading", listed, replace(m, wifi=Wifi()))
    over("wifi-none", listed, having(name="", uuid="", networks=()))
    over("wifi-long-names", listed, having(name=LONG, networks=(
        SavedWifi("u1", LONG, 91, True), SavedWifi("u4", LONG[::-1], 55), SAVED[1])))
    over("wifi-many", lambda: on_the_row(listed(), many, "network n6"), many := having(
        networks=(*SAVED, *(SavedWifi(f"n{i}", f"Example {i}", 30 - i) for i in range(9)))))
    over("wifi-blocked", listed, having(
        blocked=wifi_choice.SCAN_RUNS))
    over("wifi-read-only", listed, replace(m, readonly=True))
    for key, why in (("old", wifi_choice.RESTART_ONCE), ("silent", wifi_choice.SILENT)):
        over(f"wifi-{key}", listed, replace(m, wifi=Wifi("no", blocked=why)))
    over("wifi-ask", ask, m)
    over("wifi-ask-holding", ask, m, held=.6)
    over("wifi-ask-looking", ask, having(looking=True))
    over("wifi-ask-update", ask, replace(m, updating=NOW))
    over("wifi-ask-long-names", lambda: wifi_sheets.Use("u4"), having(name=LONG, networks=(
        SavedWifi("u1", LONG, 91, True), SavedWifi("u4", LONG[::-1], 55))))
    over("wifi-ask-not-connected", ask, having(name="", uuid="", networks=SAVED[1:]))
    over("wifi-ask-setup-hotspot", ask, replace(
        having(name="", uuid="", networks=SAVED[1:]), provisioning=replace(
            m.provisioning, label=UP)))
    over("wifi-begins", listed, replace(m, job=Job("wifi", CLOCK.t - 1)))
    over("wifi-trying", listed, at_work("trying", 7))
    over("wifi-checking", listed, at_work("checking", 16))
    over("wifi-returning", listed, at_work("returning", 49))
    for key in ENDS:
        name, uuid = {"ok": (LAB, "u2"), "stranded": ("", "")}.get(key, (HOME, "u1"))
        after = having(name=name, uuid=uuid, change=change(key=key), networks=tuple(
            replace(n, now=n.uuid == uuid) for n in SAVED))
        over(f"wifi-end-{key}", listed, after)
        if key in ("ok", "password", "stranded"):
            over(f"wifi-message-{key}", lambda after=after: wifi_sheets.at_the_end(
                wifi_sheets.outcome(after, CLOCK), after.wifi.change, after.wifi.name), after)
    over("wifi-refused", lambda: Message("Not changed", (wifi_choice.SILENT,)))
