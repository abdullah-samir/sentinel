# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of "Side doors": the devices and hotspots are made up, the sentences about them are
the real ones."""
from __future__ import annotations

from dataclasses import replace
from typing import Optional

from core.radio import doors_words as words
from core.radio.doors_rules import Door, Spot
from core.radio.known import Device
from display.model import RadioNow, Running
from display.radio_doors import DoorSheet
from display.radio_parts import RADIO, RadioSheet
from display.sheets import Text

BOARD = {"open": True, "talking": True, "channel": 6}
FIND = {"state": "ok", "why": "", "headline": "", "level": "none", "at": 0}
HOUR, DAY = 3600.0, 86400.0
LONG = "shelf-lamp-upstairs-left-behind-the-door"
HOSTILE = "<b>All\u202efine</b> \"'; DROP TABLE x"
FOREIGN = "<img src=x> \u0634\u0628\u0643\u0629 \U0001F600\U0001F600\U0001F600"


def add(show, over) -> None:
    from display.preview import MODEL, NOW
    now = NOW.timestamp()

    def door(name: str = "kitchen lamp", n: int = 0x30, *, kind: str = "hotspot",
             device: str = "smart_device", open: Optional[bool] = True, sure: bool = True,
             where: str = "left", signs=("next", "named", "missing"), others=(), imitated=False,
             ssid: Optional[str] = None, channel: int = 1, rssi: int = -81, users: int = 0,
             former: bool = False, ago: float = 2.2 * HOUR, since: float = 40 * DAY,
             **more) -> dict:
        def one(name: str, n: int) -> Device:
            mac = f"00:00:5E:00:53:{n:02X}"
            return Device(mac.lower(), mac, f"192.0.2.{n}", name, device, named=True,
                          last_seen=now - 122 * DAY)
        spot = Spot(f"00:00:5E:00:53:{n + 1:02X}", f"{name.title()} Fallback Hotspot"
                    if ssid is None else ssid, channel, open, rssi)
        d = Door(kind, None if others else one(name, n), spot, sure, where, imitated, signs,
                 tuple(one(o, n + i) for i, o in enumerate(others)), users, former)
        return words.entry(d, first=now - since, last=now - ago, **{"seen": 2, "looks": 20, **more})

    lamp = door(users=1)
    hall = door("hall sensor", 0x32, open=False)
    back = replace_in(hall, last=now - 9 * DAY, back=now - 8.8 * DAY)
    gone = replace_in(door("porch light", 0x34), last=now - 30 * DAY)
    printer = door("office printer", 0x36, sure=False, where="beside", device="printer",
                   signs=("marked", "joined"), ssid="DIRECT-ab-Printer", ago=20, now=True)
    maybe = door("attic plug", 0x38, open=False, sure=False, where="unknown", signs=("next",))
    camera = door("garage camera", 0x3A, kind="elsewhere", device="camera", open=False,
                  signs=("other",), ssid="Corner Cafe", channel=6, rssi=-74, seen=1)
    two = door(n=0x3C, open=None, sure=False, where="unknown", signs=("next",),
               others=("hall lamp", "hall fan"), ssid="")
    copy = door("bath heater", 0x3E, sure=False, where="beside", imitated=True,
                signs=("next", "joined", "channel"), ago=30, now=True)
    laptop = door("work laptop", 0x40, open=False, device="computer", sure=False,
                  where="unknown", signs=("marked",), ssid="Holiday", ago=26 * HOUR)
    former = door("old speaker", 0x42, former=True, ago=5 * HOUR)
    often = door("shelf lamp", 0x44, seen=12, signs=("next", "named", "answered"), minutes=65,
                 pushed=True)
    good = {"at": now - 2.2 * HOUR, "seconds": 150, "channels": "all", "networks": 9,
            "own_heard": True, "problem": ""}
    many = [door(f"lamp {i + 1}", 0x50 + 2 * i, open=False, now=True) for i in range(11)]
    copies = words.burst("copies", 29, now)
    busy = "no USB Wi-Fi adapter was free. Plug one in."

    def view(doors=(), earlier=(), checked: Optional[dict] = good, live: str = "none",
             burst: Optional[dict] = None, point: Optional[dict] = None, known: int = 29,
             scanning: bool = False, **more) -> dict:
        board = {"state": live, "channel": 6 if live == "on" else None,
                 "words": words.between(live, 6)}
        said = words.picture(list(doors), checked, known, live=board, burst=burst, now=now,
                             earlier=earlier, question=point, **more)
        return {**said, "at": now, "doors": list(doors), "earlier": list(earlier),
                "checked": checked, "live": board, "burst": burst, "unknown_point": point,
                "known": known, "scanning": scanning}

    def model(v: dict, **more):
        return replace(MODEL, radio=RadioNow(True, "", BOARD, {"doors": v, "find": FIND}), **more)

    def sheet(name: str, v: dict, offset: int = 0, **more) -> None:
        def opened() -> RadioSheet:
            s = RadioSheet(RADIO["doors"])
            s.view.offset = offset
            return s
        over(f"radio-doors-{name}", opened, model(v, **more))

    def one(name: str, d: dict, offset: int = 0, old: bool = False, **more) -> None:
        def opened() -> DoorSheet:
            s = DoorSheet(RADIO["doors"], d)
            s.view.offset = offset
            return s
        over(f"radio-door-{name}", opened, model(
            view(() if old else (d,), (d,) if old else ()), **more))

    # its card on the page Radio
    for name, views in (
            ("found", (view([lamp]), view([lamp, printer, maybe]), view([maybe]))),
            ("not-sure", (view([two]), view([camera]), view(many, burst=copies))),
            ("quiet", (view(), view(checked={**good, "at": now - 9 * DAY}),
                       view(checked=None, listened=False)))):
        over(f"radio-doors-rows-{name}", lambda views=views: Text("Radio", lambda m, clock: [
            replace(RADIO["doors"].row(v, m), name=f"card{i}") for i, v in enumerate(views)]),
            MODEL)

    sheet("reading", view(checked=None, known=0, ready=False))
    sheet("never", view(checked=None, listened=False))
    sheet("no-devices", view(checked=None, listened=False, known=0))
    sheet("no-devices-scan-runs", view(checked=None, listened=False, known=0, scanning=True))
    sheet("not-possible", view(checked=None, listened=False, problem=busy))
    sheet("no-dashboard", {"state": "unavailable", "headline": "Not running", "level": "none",
                           "why": "The dashboard is not running, and the radio features run in "
                                  "it.", "at": 0})
    sheet("broken", {**view(known=0), "state": "error", "headline": "Not working", "level":
                     "warn", "why": "The saved scans could not be read. It is tried again in a "
                                    "minute."})
    sheet("quiet", view(live="on"))
    sheet("quiet-end", view(live="on"), 999)
    sheet("quiet-earlier", view(earlier=[back, gone]), 999)
    sheet("seen-back", view(earlier=[replace_in(lamp, last=now - HOUR, back=now - 600)]))
    sheet("quiet-old", view(checked={**good, "at": now - 9 * DAY}))
    sheet("quiet-one-channel", view(checked={**good, "channels": [6], "seconds": None}))
    sheet("only-the-board", view(checked=None, listened=False, live="on"))
    sheet("away", view(checked={**good, "own_heard": False}))
    sheet("deaf", view(checked={**good, "own_heard": False, "networks": 0}))
    sheet("not-checked", view(checked={**good, "at": now - 6 * DAY, "problem": busy}))
    sheet("scan-runs", view(), running=Running("Full audit", "192.0.2.0/24", NOW, began="x"))
    sheet("read-only", view(), readonly=True)
    sheet("one", view([lamp], [back]))
    sheet("one-end", view([lamp], [back, gone]), 999)
    sheet("four", view([lamp, printer, maybe, camera], live="on"))
    sheet("four-more", view([lamp, printer, maybe, camera], live="on"), 90)
    sheet("one-of-two", view([two, laptop]))
    sheet("long-names", view([door(LONG, 0x46, now=True), door(HOSTILE, 0x48, ssid=FOREIGN)]))
    sheet("last-scan-failed", view([lamp], checked={**good, "problem": busy}))
    sheet("last-scan-deaf", view([lamp], checked={**good, "networks": 0, "own_heard": False}))
    sheet("question", view(point={"bssid": "00:00:5E:00:53:E0", "count": 5}))
    sheet("many", view(many, burst=words.burst("many", 11, now)))
    sheet("many-end", view(many, burst=words.burst("many", 11, now)), 330)
    sheet("router-away", view(many[:5], burst=words.burst("router", 5, now)))
    sheet("copies", view([copy], burst=copies))
    sheet("whose-point", view([lamp], point={"bssid": "00:00:5E:00:53:E0", "count": 5}), 60)

    one("open", lamp)
    for i, offset in enumerate((110, 230, 330, 999), 2):
        one(f"open-{i}", lamp, offset)
    one("protected", hall)
    one("probably", maybe)
    one("probably-end", maybe, 999)
    one("beside", printer)
    one("beside-2", printer, 125)
    one("copy", copy)
    one("copy-2", copy, 125)
    one("elsewhere", camera)
    one("elsewhere-end", camera, 999)
    one("one-of-two", two)
    one("one-of-two-end", two, 999)
    one("laptop", laptop)
    one("former", former, 120)
    one("often", often, 250)
    one("often-end", often, 999)
    one("back", back, old=True)
    one("not-heard-again", gone, old=True)
    one("long-name", door(LONG, 0x46, now=True))
    one("hostile", door(HOSTILE, 0x48, ssid=FOREIGN))
    one("hostile-heard", door(HOSTILE, 0x48, ssid=FOREIGN), 330)
    one("read-only", lamp, readonly=True)
    over("radio-door-vanished", lambda: DoorSheet(RADIO["doors"], lamp), model(view()))


def replace_in(d: dict, **changes) -> dict:
    return {**d, **changes}
