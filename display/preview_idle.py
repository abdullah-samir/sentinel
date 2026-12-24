# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the idle screen, with much and with little to tell and at every place it moves to,
and of what is new on System: the menu of all pages, and the power supply with its sheet."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta

from display import idle
from display.model import Hotspot, Model, Network, Planned, Running, Seen, Service, Supply
from display.pages import Clock, Frame, Layout, discover
from display.preview_pi import NETWORK
from display.preview_scan import under_way
from display.sheets import Menu
from display.supply import SupplySheet


class Idle:
    """The idle screen in the place of an overlay, so many minutes later."""

    def __init__(self, minutes: int = 0) -> None:
        self.later = timedelta(minutes=minutes)

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        return idle.picture(m, Clock(clock.now + self.later, clock.t))


def supply(now: datetime) -> Supply:
    """What has been written down in eleven days."""
    return Supply(now - timedelta(days=11), {
        "voltage": Seen(31, 4, now - timedelta(minutes=95)),
        "throttled": Seen(9, 2, now - timedelta(minutes=95)),
        "heat": Seen(1, 0, now - timedelta(days=6, hours=3))})


def add(show, over) -> None:
    from display.preview import CLOCK, MGMT, MODEL, NOW, SCAN, SYSTEM
    plan = Planned("Quick scan", "192.0.2.0/24", "every 6 hours", NOW + timedelta(minutes=48),
                   "quick", key="a", workflow="quick_recon")
    much = replace(MODEL, planned=(plan,))
    run = Running("Everything", "192.0.2.0/24", NOW - timedelta(minutes=12), began="x",
                  steps=under_way(3, 60, 180, 240))
    off = replace(MODEL, mgmt=Hotspot(on=False, label="OFF", level="off"), network=Network(),
                  provisioning=Hotspot(on=False, label="OFF", level="off"))

    def bits(value, m: Model = much, **more) -> Model:
        return replace(m, system=replace(SYSTEM, throttled=value, **more), supply=supply(NOW))
    alone = replace(bits(0x50005), address="", online=False, network=replace(
        NETWORK, internet="no", links=()))
    for minute in range(len(idle.SHIFTS)):
        over(f"idle-{minute + 1}", lambda minute=minute: Idle(minute), much)
    over("idle-scanning", Idle, replace(much, running=run))
    over("idle-scanning-hours", Idle, replace(much, running=replace(
        run, since=NOW - timedelta(minutes=72), stopping=True)))
    over("idle-low-voltage", Idle, bits(0x50005))
    over("idle-voltage-was-low", Idle, bits(0x50000))
    over("idle-much-is-wrong", Idle, replace(alone, running=run))
    over("idle-no-network", Idle, alone)
    over("idle-no-internet", Idle, replace(
        much, network=replace(NETWORK, internet="no"), mgmt=replace(
            MGMT, label="NO HOTSPOT", level="warn", clients=None)))
    over("idle-hot-and-full", Idle, bits(0xE0008, temperature=83.0, disk=.96, disk_free=2 * 10**9))
    over("idle-planned-scans-paused", Idle, bits(0, dashboard="failed"))
    over("idle-listened-only", Idle, replace(much, scan=replace(
        SCAN, title="Wireless", grade="–", devices=0, attention=0,
        at=NOW - timedelta(minutes=12))))
    over("idle-scan-just-over", Idle, replace(much, scan=replace(
        SCAN, at=NOW - timedelta(minutes=48))))
    down = Service("sentinel-provisioning.service", "Provisioning", state="failed", wanted=True)
    over("idle-service-down", Idle, replace(much, services=(down,)))
    over("idle-services-down", Idle, replace(much, services=(down, replace(down, title="Hotspot"))))
    over("idle-long-address", Idle, replace(much, address="198.51.100.234"))
    over("idle-little", Idle, replace(off, scan=None))
    over("idle-nothing-known", Idle, Model())

    over("all-pages", lambda: Menu(discover(), "system"))
    show("system-low-voltage", "system", bits(0x50005))
    show("system-voltage-was-low", "system", bits(0x50000))
    show("system-supply-all-four", "system", bits(0xF000A))
    show("system-voltage-low-before-the-start", "system", bits(0))
    show("system-supply-unknown", "system", bits(None))

    def sheet(m: Model, downs: int = 0) -> SupplySheet:
        out = SupplySheet()
        for _ in range(downs):
            Layout(out.blocks(m, CLOCK)).move(out.view, 1)
        return out
    low, fine = bits(0x50005), replace(MODEL, supply=Supply(NOW - timedelta(days=11)))
    over("supply-now", lambda: sheet(low), low)
    over("supply-now-further", lambda: sheet(low, 2), low)
    over("supply-now-end", lambda: sheet(low, 20), low)
    was = bits(0xC0000)
    over("supply-earlier", lambda: sheet(was), was)
    over("supply-fine", lambda: sheet(fine), fine)
    gone = bits(None)
    over("supply-unknown", lambda: sheet(gone), gone)
