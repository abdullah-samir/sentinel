# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of "Restart network", of the record of dropouts, and of what System and the idle
screen say about both."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from display import actions_pi, net_sheets
from display.model import Dropout, Job, Network, Repair, Running
from display.overlays import Message
from display.pages import Layout
from display.preview_idle import Idle
from display.preview_pi import LINKS, NETWORK

DROPOUTS = (("0:05", 367, ("address", "link")), ("3:40", 45, ("link",)),
            ("9:12", 1260, ("router", "internet")), ("21:30", 7900, ("names",)),
            ("98:00", 130, ("internet",)), ("400:00", 64, ("link", "address")))


def add(show, over) -> None:
    from display.preview import CLOCK, MODEL, NOW

    def ago(text: str) -> timedelta:
        hours, minutes = map(int, text.split(":"))
        return timedelta(hours=hours, minutes=minutes)
    dropouts = tuple(Dropout(NOW - ago(at) - timedelta(seconds=n), n, kinds)
                     for at, n, kinds in DROPOUTS)
    ready = Repair(installed=True)
    no_hotspot = replace(MODEL.mgmt, on=False, label="OFF", level="off", clients=None)
    fine = replace(MODEL, repair=ready, dropouts=dropouts)
    quiet = replace(fine, mgmt=no_hotspot)
    scanning = replace(fine, running=Running("Full audit", "192.0.2.0/24",
                                             NOW - timedelta(minutes=12), began="x"))

    def gone(fault: str, /, *, base=quiet, **repair):
        """Without internet, for want of ``fault``."""
        linked = fault not in ("link", "address")
        links = LINKS if linked else (replace(
            LINKS[0], up=fault == "address", uplink=False, address="", ssid=""), *LINKS[1:])
        now = Dropout(NOW - timedelta(minutes=6), None, (fault,))
        return replace(base, address=base.address if linked else "", online=linked, fault=fault,
                       dropouts=(now, *dropouts),
                       network=replace(NETWORK, links=links, internet="sign in" if fault ==
                                       "sign in" else "no") if linked else
                       Network(internet="no", links=links), repair=replace(ready, **repair))

    def at_work(step: str, *tried: str, after: float, base=None, **more):
        """``after`` seconds, by the clock of the pictures."""
        began = CLOCK.t - after
        return replace(base or gone("address"), job=Job("network", began), repair=replace(
            ready, step=step, since=began, step_since=CLOCK.t - 4, tried=(*tried, step), **more))

    def on_the_row(sheet, m):
        """The sheet after DOWN was pressed until its row is highlighted."""
        for _ in range(9):
            if sheet.view.focus != "restart":
                Layout(sheet.blocks(m, CLOCK)).move(sheet.view, 1)
        return sheet

    ended = {"ended": CLOCK.t - 5}
    show("network-restart", "network", quiet)
    show("network-restart-hotspot", "network", fine)
    show("network-restart-scan-first", "network", scanning)
    show("network-restart-not-set-up", "network", replace(quiet, repair=Repair()))
    show("network-restart-offline", "network", gone("address"))
    show("network-restart-holding", "network", gone("router"), held=.6)
    show("network-restart-read-only", "network", replace(gone("internet"), readonly=True))
    show("network-restart-begins", "network", replace(gone("address"), job=Job("network", 0)))
    show("network-restart-1", "network", at_work("reconnect", after=4))
    show("network-restart-2", "network", at_work("services", "reconnect", after=47))
    show("network-restart-3", "network", at_work("driver", "reconnect", "services", after=122))
    show("network-restart-cable", "network", at_work("services", "reconnect", after=47,
                                                     cable=True))
    show("network-restart-hotspot-returns", "network", replace(at_work(
        "services", "reconnect", after=56, base=fine, helped="services"), repair=replace(
            ready, step="hotspot", since=CLOCK.t - 56, tried=("reconnect", "services"),
            helped="services")))
    show("network-restart-helped", "network", replace(quiet, repair=replace(
        ready, helped="reconnect", seconds=6, tried=("reconnect",), **ended)))
    away = replace(MODEL.mgmt, label="NO HOTSPOT", level="warn", clients=None)
    show("network-restart-helped-no-hotspot", "network", replace(quiet, mgmt=away, repair=replace(
        ready, helped="services", seconds=52, no_hotspot=True, **ended)), offset=60)
    for fault in ("link", "address", "router", "internet", "names", "services", "adapter"):
        show(f"network-restart-failed-{fault}", "network", gone(
            fault if fault in net_sheets.SHORT else "link", fault=fault, seconds=171, **ended))
    show("network-restart-cut-off", "network", gone("link", fault="cut off", **ended))
    over("network-restart-ask", net_sheets.Ask, scanning)
    both = replace(scanning, updating=NOW - timedelta(minutes=2))
    over("network-restart-ask-holding", lambda: on_the_row(net_sheets.Ask(), both), both, held=.6)
    over("network-restart-how", net_sheets.NotInstalled, fine)
    over("network-restart-refused", lambda: Message("Not restarted", (
        "The system does not allow the panel to do this.",
        f"How to allow it: {actions_pi.NETWORK_RULES}")))
    for name, m in (("good", replace(quiet, repair=replace(ready, helped="services", seconds=24,
                                                           **ended))),
                    ("bad", gone("address", fault="address", seconds=171, **ended))):
        over(f"network-restart-end-{name}", lambda m=m: net_sheets.at_the_end(
            net_sheets.outcome(m, CLOCK)), m)
    show("network-dropouts", "network", gone("address"), offset=90)
    over("network-dropouts-all", net_sheets.Dropouts, gone("address"))
    show("network-unread", "network", replace(gone("link"), network=Network(),
                                              failed=("links",)), offset=90)

    show("system-internet-lost-today", "system", fine)
    for fault in net_sheets.SHORT:
        name, m = fault.replace(" ", "-"), gone(fault)
        show(f"system-internet-{name}", "system", m)
        over(f"idle-internet-{name}", Idle, m)
    show("system-internet-long-gone", "system", replace(gone("link"), dropouts=(
        Dropout(NOW - ago("960:00"), None, ("link",)),)))
    show("system-internet-reconnecting", "system", at_work("services", "reconnect", after=47))
    show("system-internet-unknown", "system", replace(fine, network=replace(
        NETWORK, internet="")))
    over("idle-internet-lost-today", Idle, fine)
    over("idle-internet-lost-a-moment-ago", Idle, replace(gone("link"), dropouts=()))
    over("idle-internet-reconnecting", Idle, at_work("services", "reconnect", after=47))
