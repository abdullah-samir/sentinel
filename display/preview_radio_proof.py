# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of "Wi-Fi alarms": the list in every state, each kind of case, and what the keys do.
The incidents are made up, the sentences about them are the real ones (core/radio/proof_words.py).
"""
from __future__ import annotations

from dataclasses import replace
from typing import Optional

from core import deauth
from core.adapters import NO_EAR
from core.radio import proof_words as words
from core.radio.far_ear import Ear
from core.radio.proof_incidents import (ATTACK, AWAY, DEVICES, DISCONNECT, GONE, NAMES, SECOND,
                                        Incident, Sum)
from display.model import Job, RadioNow, Running
from display.overlays import Message
from display.pages import Layout
from display.radio_parts import RadioSheet
from display.radio_proof import CaseSheet, ProofPanel

BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": True}
ROUTER, POINT, UNKNOWN = (f"00:00:5E:00:53:{n}" for n in ("01", "02", "C1"))
STEADY = 500_000.0                          # the box's steady clock in the pictures
MINUTE, HOUR = 60.0, 3600.0
OWN_JUDGED = {"compared": 32, "odd": 0, "fitting": 32, "weaker": 1}
ODD_JUDGED = {"compared": 32, "odd": 10, "fitting": 22, "weaker": -17}
SILENT = {"state": "unavailable", "headline": "The board is silent", "level": "warn",
          "why": "The sensor board says nothing. Unplug it and plug it in again."}


def add(show, over) -> None:
    from display.preview import MODEL, NOW
    here = words.Around(STEADY, NOW.timestamp() - STEADY, channel=6, own_channel=6,
                        ssid=lambda mac: "Lab-WiFi", device=lambda mac: "lamp" if mac else "",
                        since=STEADY - 30 * HOUR)

    def incident(n: int, kind: str, ago: float, lasts: float = 0.0, *, on: bool = False,
                 **more) -> Incident:
        """It began ``ago`` seconds before the picture; ``on``: it still goes on."""
        first = STEADY - ago
        last = STEADY - 3 if on else first + lasts
        return Incident(n, kind, more.pop("source", ROUTER), first, last,
                        **{"count": 412, "ended": None if on else last, **more})

    def attack(n: int = 17, ago: float = 192, lasts: float = 0.0, **more) -> Incident:
        return incident(n, DISCONNECT, ago, lasts, **{
            "verdict": ATTACK, "level": "bad", "apart": True, "by": "board",
            "signs": [deauth.NUMBERS, deauth.STRENGTH, deauth.EVERYBODY], "judged": ODD_JUDGED,
            "checked": (STEADY - ago + 4, STEADY - ago + 9, 32), **more})

    def second(n: int = 21, **more) -> Incident:
        return incident(n, SECOND, 27 * MINUTE, on=True, **{
            "source": UNKNOWN, "level": "warn", "channel": 11, "open": False, "count": 526,
            "ssid": "Lab-WiFi", **more})

    def gone(n: int = 25, ago: float = 5.3 * MINUTE, lasts: float = 0.0, **more) -> Incident:
        return incident(n, AWAY, ago, lasts, **{"verdict": GONE, "level": "warn", "count": 0,
                                                "judged": {"jam": "clear"}, **more})

    def unclear(n: int = 29, **more) -> Incident:
        return incident(n, DISCONNECT, 2.8 * HOUR, 130, count=6, **more)

    checked = incident(0, DISCONNECT, 20, 11, judged=OWN_JUDGED, checked=(
        STEADY - 16, STEADY - 12, 32))
    normal = {"checked": checked, "most": POINT, "twins": 55_825, "judging": True}

    def router(checked: Optional[Incident] = None, scan_at: Optional[float] = None,
               most: str = "", twins: int = 0, a: words.Around = here, **more) -> dict:
        covered = 144 if checked else more.pop("covered", 0)
        rows = [Sum(ROUTER, 6105, stretches=144, covered=covered, missed=144 - covered,
                    first=STEADY - 24 * HOUR, last=STEADY - 9)]
        return words.router(rows, checked, scan_at, most, twins, False, a, **more)

    def view(*incidents: Incident, own: Optional[dict] = None, a: words.Around = here,
             heard: float = 23.4 * HOUR, why: str = "", hindrance: Optional[dict] = None,
             cleared=(), others=(25, 12)) -> dict:
        return words.view([words.case(i, a) for i in incidents], own, others=dict(zip(
            ("devices", "networks"), others)), cleared=cleared, today={}, heard_s=heard,
            hindrance=hindrance or {}, why=why, a=a,
            can_clear=any(i.finished for i in incidents))

    def model(v: dict, **more):
        return replace(MODEL, radio=RadioNow(True, "", BOARD, {"proof": v}), **more)

    def sheet(name: str, v: dict, *, at: str = "", held: float = 0.0, **more) -> None:
        """The first sheet; ``at``: after DOWN until this row is highlighted, or the "end"."""
        m = model(v, **more)
        over(f"radio-proof-{name}", lambda: _down(RadioSheet(ProofPanel()), m, at), m, held)

    def case(name: str, i: Incident, a: words.Around = here, *also: Incident) -> None:
        """Its own sheet, one picture for each part of it."""
        v = view(i, *also, own=router(**normal), a=a)
        _each(name, v["incidents"][0], model(v))

    def _each(name: str, shown: dict, m) -> None:
        for n in range(1, _screens(lambda: CaseSheet(shown), m) + 1):
            over(f"radio-proof-case-{name}-{n}", lambda n=n: _turned(CaseSheet(shown), m, n), m)

    quiet = view(own=router(**normal))
    now, before = attack(on=True), attack(ago=10.9 * HOUR, lasts=250)
    several = view(now, second(), gone(on=True), unclear(), own=router(**normal),
                   cleared=[attack(3, 30 * HOUR, 60), unclear(4)])
    over_now = view(before, own=router(**normal))
    basic = view(own=router(), why=words.NEEDS_ADDITION)
    silent = replace(here, talking=False)
    small = replace(here, since=STEADY - 80)

    sheet("quiet", quiet)
    sheet("quiet-end", quiet, at="end")
    sheet("attack", view(now, own=router(**normal)))
    sheet("attack-over", over_now)
    sheet("several", several)
    sheet("several-unclear", several, at="case 29")
    sheet("several-end", several, at="end")
    sheet("clear-holding", over_now, at="clear", held=.6)
    sheet("clear-busy", over_now, at="end", job=Job("radio clear", 0))
    over("radio-proof-cleared", lambda: Message("Wi-Fi alarms", (words.CLEARED,), good=True))
    over("radio-proof-nothing-to-clear", lambda: Message("Wi-Fi alarms",
                                                         (words.NOTHING_TO_CLEAR,)))
    sheet("many", view(*(unclear(100 + i) for i in range(14)), own=router(**normal)), at="router")
    sheet("read-only", over_now, at="end", readonly=True)
    sheet("not-proven", basic)
    sheet("not-proven-end", basic, at="end")
    sheet("not-proven-scan-runs", {**basic, "others": {}}, running=Running(
        "Full audit", "192.0.2.0/24", NOW, began="x"))
    sheet("scan-checked", view(own=router(scan_at=STEADY - 3 * HOUR), why=words.NEEDS_ADDITION))
    sheet("listening-off", view(own=router(), why=words.SWITCHED_OFF), at="end")
    sheet("heard-little", view(own=router(**normal), hindrance=words.heard_little(.31)))
    sheet("wrong-channel", view(hindrance={"state": "waiting", **words.wrong_channel(11, 6)}))
    sheet("which-wifi", view(others=(0, 0), hindrance={
        "state": "waiting", "headline": "Which Wi-Fi is yours?", "level": "note",
        "why": words.WHICH}))
    sheet("starting", view(heard=80, others=(0, 0), a=small))
    sheet("silent", view(own=router(**normal, a=silent), a=silent, hindrance=SILENT))
    sheet("silent-attack", view(attack(ago=250, ended=None), own=router(**normal, a=silent),
                                a=silent, hindrance=SILENT))
    high = replace(here, far=(True, 36, 36))
    watched = {"on": True, "channel": 36, "learning": False, "heard_s": 50_000,
               "words": words.far(Ear("5", True, 36, state="on", learned=True))}
    sheet("5ghz", {**view(own=router(**normal), a=high), "far": watched}, at="end")
    sheet("5ghz-learns", {**view(own=router(**normal), a=high), "far": {
        **watched, "learning": True, "words": words.far(Ear("5", True, 36, state="on"))}}, at="end")
    sheet("5ghz-gone", {**quiet, "far": {
        **watched, "on": False, "channel": None,
        "words": words.far(Ear("5", why=NO_EAR["5"], state="none"))}}, at="end")
    first = {k: several[k] for k in ("state", "why", "headline", "level", "at")}
    sheet("first-moment", first)
    sheet("fault", {**first, "state": "error", "headline": "Not working", "level": "warn",
                    "why": "Something went wrong here. It is tried again in a minute."})

    case("attack", now)
    case("attack-over", before)
    case("unclear", unclear(apart=True, level="warn", signs=[deauth.NUMBERS], checked=(
        STEADY - 2.8 * HOUR, STEADY - 2.8 * HOUR + 7, 32), judged={**ODD_JUDGED, "weaker": 2}))
    case("nameless", unclear(source="", scan=True, asked_too_late=True))
    case("second", second())
    case("second-open", second(open=True, verdict=ATTACK, level="bad"))
    case("second-beside", second(level="note", judged={"beside": True}))
    case("copied", second(source=ROUTER, how="same_address", verdict=ATTACK, level="bad",
                          channel=6, signs=[deauth.CLOCKS, deauth.STRENGTH]))
    case("used-by-many", second(source="", how="many", many=7, level="note"))
    case("gone", gone(on=True))
    case("gone-disturbed", gone(on=True, judged={"jam": "strong"}))
    case("one-gone", gone(on=True, level="note", judged={"jam": "clear", "rest": True}))
    case("your-devices", incident(35, DEVICES, 500, on=True, many=1))
    case("counted-only", unclear(source=""))
    case("back", gone(ago=4.4 * HOUR, lasts=40, level="note", how="restarted"))
    case("names", incident(33, NAMES, 380, on=True, source="", count=38))
    long = replace(here, ssid=lambda mac: "شبكة المختبر الطويلة جدا",
                   device=lambda mac: "a-very-long-host-name-from-the-address-book.lan")
    case("long-names", now, long)
    for name, own in (("normal", router(**normal)), ("unproven", router()),
                      ("partly", router(covered=6)),
                      ("long-name", router(**normal, a=long))):
        _each(f"router-{name}", own, model(view(own=own)))
    over("radio-proof-case-vanished", lambda: CaseSheet(over_now["incidents"][0]), model(quiet))


def _down(sheet, m, at: str):
    """The sheet after DOWN was pressed until the row ``at`` is highlighted, or to its end."""
    from display.preview import CLOCK
    for _ in range(40):
        layout = Layout(sheet.blocks(m, CLOCK))
        layout.settle(sheet.view)
        if not at or sheet.view.focus == at or not layout.can(sheet.view, 1):
            break
        layout.move(sheet.view, 1)
    return sheet


def _turned(sheet, m, screen: int):
    """The sheet scrolled on by whole screens: the first, the second ..."""
    from display.preview import CLOCK
    layout = Layout(sheet.blocks(m, CLOCK))
    for _ in range(screen - 1):
        sheet.view.offset = layout.clamp(layout.end(sheet.view.offset))
    return sheet


def _screens(make, m) -> int:
    n = 1
    while _turned(make(), m, n + 1).view.offset > _turned(make(), m, n).view.offset:
        n += 1
    return n
