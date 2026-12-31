# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the sheet "Ear check" in every state that the engine can show, and of its row on
the page "Radio". The numbers are made up; every view is put together from them by the functions
that the engine uses (core/radio/ears_view.py), so the pictures show its real sentences."""
from __future__ import annotations

from dataclasses import replace
from typing import Dict, Optional, Sequence, Tuple

from core.adapters import NO_EAR
from core.radio import ears_view as views
from core.radio import hearing
from core.radio.ears_checks import NO_CHECK, verdict
from core.radio.ears_radios import WELL
from core.radio.ears_usual import Weaker
from core.radio.link import Reading
from core.radio.parts import NO_BOARD, SILENT
from display.model import Job, RadioNow
from display.pages import Layout
from display.radio_ears import EarsPanel
from display.radio_parts import RadioSheet

NOW = 1773497240.0                          # 14:07:20 on the day of the pictures
JUST, HOUR = 80.0, 3600.0
BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": True, "fault": ""}
LINKED, UNLINKED = Reading(True, signal=-64), Reading(False)
FAR, PLUG, JAM = ("Put the box nearer to the router.", "Check the antenna's plug.",
                  "See Jamming alarm.")
SILENT_BOARD = views.broken("silent", "silent since 14:02", {
    "state": "unavailable", "why": SILENT, "headline": "The board is silent", "level": "warn"})
UNPLUGGED = views.broken("unplugged", "not plugged in", {
    "state": "unavailable", "why": NO_BOARD, "headline": "No sensor board", "level": "warn"})
FAULT = views.broken("fault", "switched off", {
    "state": "unavailable", "headline": "Addition switched off", "level": "warn",
    "why": "The board restarted three times after the radio addition was switched on, so it "
           "stays off. The board's other functions go on as before."})
ONE_SILENT = ("one", "Small radio 2 does not answer. Check its wires.")
ONE_DEAF = ("deaf", "Small radio 2 hears nothing. Check its antenna.")
EVERYWHERE = "The small radios hear strong signals everywhere"
UNCLEAR = ("everywhere", f"{EVERYWHERE}, but the Wi-Fi works as always. What they show is not "
                         "used now.")
DISTURBED = ("disturbed", f"{EVERYWHERE}. See Jamming alarm.")
SCANNED = {"heard": 125, "wanted": 156, "share": .8, "signal": -61, "channel": 6, "seconds": 16.0,
           "at": NOW - 3 * HOUR}


def result(big: Optional[float], usb: float, best: str = "", ago: float = JUST,
           networks: Sequence[Optional[int]] = (14, 9), router_on: bool = True) -> dict:
    """The field ``compare`` after a check. ``big`` None: the big antenna did not count."""
    rows = [{"key": key, "heard": round(586 * share), "wanted": 586, "share": share,
             "signal": -53, "networks": n} for key, share, n in zip(
                 ("board", "adapter"), (big, usb), networks) if share is not None]
    return {**NO_CHECK, "at": NOW - ago, "by": "panel", "rows": rows, "best": best,
            "words": verdict(rows, best, not networks[1] and not usb, router_on)}


def cut(words: str) -> dict:
    return {**NO_CHECK, "at": NOW - 9, "by": "panel", "cut": words}


def view(share: Optional[float] = None, case: Optional[views.Case] = None, *,
         check: Optional[dict] = None, last: Optional[Tuple[float, float]] = None,
         scan: Optional[dict] = None, less: Optional[Weaker] = None, advice: str = "",
         radios: Tuple[str, str] = ("ok", WELL), resting: Optional[bool] = True,
         link: Optional[Reading] = LINKED, refused: str = "", scanning: bool = False,
         running: bool = False, far: Optional[dict] = None) -> dict:
    """What the engine shows when the big antenna has heard this ``share``, or has none for the
    reason ``case``. ``last``: share and age of an earlier check of the USB adapter. ``far``: the
    row of the stick for 5 GHz."""
    nowhere = case if case in (views.NO_ROUTER, views.FIVE_GHZ) else None
    usb = next((r for r in (check or {}).get("rows", ()) if r["key"] == "adapter"), None)
    last = (usb["share"], NOW - check["at"]) if usb else last
    checked = last and {"share": last[0], "at": NOW - last[1], "networks": 9, "signal": -59}
    fresh = bool(last) and last[1] <= HOUR
    ear = views.adapter(checked, fresh, scan, refused, NOW)
    if ear["by"]:                           # the time of day where the pictures are made
        ear["small"] = "scan 11:07" if ear["by"] == "scan" else "check 14:06" if usb else \
            "check 13:40" if fresh else "check 12 Mar"
    number = views.of_board(share, less, advice) if share is not None else None
    big = views.row("board", state=case.row, small=case.small, words=case.words) if case else \
        views.row("board", state="ok", level=hearing.level(share), of100=hearing.of_100(share),
                  value="", small=views.dbm(less.now if less else -53), share=share, at=NOW,
                  words=f"{hearing.words(share)}. This count is new and not proven yet.")
    front = views.front(case, number, checked, fresh, ear, *radios, far)
    front = views.running(front) if running else front
    return {"state": front.state, "why": front.why, "headline": front.headline,
            "level": front.level, "at": NOW, "main": front.main, "say": front.say,
            "watched": "board", "best": "", "busy": views.busy(
                nowhere, case is not views.START, scanning),
            "ears": [big, ear, views.link(link, NOW), views.radios(*radios, NOW, resting, case),
                     *([far] if far else [])],
            "compare": {**NO_CHECK, "running": True, "at": NOW - 18, "by": "panel"} if running
            else check or NO_CHECK, "checks": []}


def stick(share: Optional[float] = None, small: str = "", words: str = "",
          state: str = "waiting") -> dict:
    """The row of the stick for 5 GHz."""
    if share is None:
        return views.row("far", state=state, small=small, words=words)
    return views.row("far", state="ok", level=hearing.level(share), of100=hearing.of_100(share),
                     value="", small=views.dbm(-62), share=share, at=NOW, channel=36,
                     words=f"{hearing.words(share)}. {views.UNPROVEN}")


STATES: Dict[str, dict] = {
    # with a stick for 5 GHz, or without one where the router is on both bands
    "five": view(.97, scan=SCANNED, far=stick(.92)),
    "five-badly": view(.97, scan=SCANNED, far=stick(.31)),
    "five-no-ear": view(.97, scan=SCANNED, far=stick(
        None, "no ear", NO_EAR["5"], "not_installed")),
    "five-searching": view(.97, scan=SCANNED, far=stick(None, "looks for your Wi-Fi")),
    "five-only": view(case=views.FIVE_ONLY, far=stick(.92)),
    "five-speaks": view(case=views.NEEDS, far=stick(.92)),
    # with the addition
    "well": view(.97, scan=SCANNED),
    "some": view(.74, last=(.81, 27 * 60)),
    "badly-far": view(.31, advice=FAR, last=(.38, 27 * 60)),
    "badly-plug": view(.31, advice=PLUG, last=(.81, 27 * 60)),
    "badly-jam": view(.31, advice=JAM, last=(.36, 27 * 60), radios=DISTURBED),
    "nothing": view(.04, advice=PLUG, last=(.81, 27 * 60)),
    "weaker": view(.97, less=Weaker(True, -78, -53), last=(.92, 27 * 60)),
    "weaker-router": view(.97, less=Weaker(False, -78, -53)),
    "running": view(.97, running=True),
    "running-first-seconds": view(.97, running=True),
    "running-last-line": view(.97, running=True),
    "result": view(.97, check=result(.97, .81, "board")),
    "result-alike": view(.99, check=result(.99, .98)),
    "result-badly": view(.31, advice=PLUG, check=result(.31, .81, "adapter",
                                                        networks=(None, None))),
    "result-nobody": view(case=views.NOTHING, check=result(0.0, 0.0, networks=(0, 0),
                                                           router_on=False)),
    "result-deaf-adapter": view(.97, check=result(.97, 0.0, networks=(14, 0))),
    "scan-runs": view(.97, scan=SCANNED, scanning=True),
    "result-scan-runs": view(.97, check=result(.97, .81, "board"), scanning=True),
    "cut-by-scan": view(.97, scan=SCANNED, scanning=True,
                        check=cut("Stopped after 23 s: a scan has begun.")),
    "cut-by-hand": view(.97, scan=SCANNED, check=cut("Stopped after 23 s. Nothing was kept.")),
    "no-adapter": view(.97, refused="There is no second USB Wi-Fi adapter.",
                       check=cut("There is no second USB Wi-Fi adapter.")),
    "one-silent": view(.97, scan=SCANNED, radios=ONE_SILENT),
    "one-deaf": view(.31, advice=FAR, radios=ONE_DEAF),
    "radios-unclear": view(.97, scan=SCANNED, radios=UNCLEAR),
    "radios-in-use": view(.97, scan=SCANNED, resting=False),
    "not-on-wifi": view(.97, scan=SCANNED, link=UNLINKED),
    # no number: what is in the way
    "just-started": view(case=views.START, radios=("", ""), link=None),
    "first-minute": view(case=views.FIRST),
    "silent": view(case=SILENT_BOARD, last=(.81, 27 * 60)),
    "unplugged": view(case=UNPLUGGED, last=(.81, 27 * 60)),
    "fault": view(case=FAULT),
    "wrong-channel": view(case=views.channel(11, 6), last=(.81, 27 * 60)),
    "two-senders": view(case=views.TWO),
    "gone": view(case=views.not_heard("14:02"), link=UNLINKED),
    "not-heard": view(case=views.not_heard(""), link=UNLINKED),
    "nothing-heard": view(case=views.NOTHING, link=UNLINKED),
    "full": view(case=views.FULL),
    "guard-off": view(case=views.OFF),
    "no-counts": view(case=views.NO_LINES),
    "which-wifi": view(case=views.NO_ROUTER, link=UNLINKED),
    "5-ghz": view(case=views.FIVE_GHZ),
    "another-version": view(case=views.VERSION),
    "just-connected": view(case=views.CONNECTED),
    "on-trial": view(case=views.TRIAL),
    # today: the addition is not installed
    "today": view(case=views.NEEDS),
    "today-after-scan": view(case=views.NEEDS, scan=SCANNED),
    "today-running": view(case=views.NEEDS, running=True),
    "today-well": view(case=views.NEEDS, check=result(None, .97)),
    "today-some": view(case=views.NEEDS, check=result(None, .74)),
    "today-badly": view(case=views.NEEDS, check=result(None, .31)),
    "today-nothing": view(case=views.NEEDS, check=result(None, .04)),
    "today-deaf-adapter": view(case=views.NEEDS, check=result(None, 0.0, networks=(0, 0))),
    "today-older": view(case=views.NEEDS, last=(.97, 27 * 60)),
    "today-other-day": view(case=views.NEEDS, last=(.97, 46 * HOUR)),
    "today-check-then-scan": view(case=views.NEEDS, last=(.97, 46 * HOUR), scan=SCANNED),
    "today-no-adapter": view(case=views.NEEDS, refused="The Pi has no connection now, and its "
                             "adapter must stay free for that.", check=cut(
                                 "The Pi has no connection now, and its adapter must stay free "
                                 "for that.")),
    # the feature itself does not run
    "not-running": {"state": "unavailable", "level": "none", "headline": "Not running", "at": 0,
                    "why": "The dashboard is not running, and the radio features run in it."},
    "error": {"state": "error", "level": "warn", "headline": "Not working", "at": NOW,
              "why": "Something went wrong here. It is tried again in a minute."},
}


def _pulse(left: int, **shares: Optional[float]) -> dict:
    return {"left": left, "rows": [
        {"key": key, "of100": hearing.of_100(share), "level": hearing.level(share),
         "share": share} for key, share in shares.items()]}


PULSES: Dict[str, dict] = {
    "running": _pulse(42, board=.97, adapter=.81),
    "running-first-seconds": _pulse(58, board=None, adapter=None),
    "running-last-line": _pulse(0, board=.97, adapter=.81),
    "today-running": _pulse(42, adapter=.81)}


def radio(name: str) -> RadioNow:
    """What the panel would have read in this state."""
    return RadioNow(True, "", BOARD, {"ears": STATES[name]},
                    {"ears": PULSES[name]} if name in PULSES else {})


def after(downs: int, m, clock) -> RadioSheet:
    """The sheet once DOWN was pressed so often."""
    sheet = RadioSheet(EarsPanel())
    for _ in range(downs):
        Layout(sheet.blocks(m, clock)).move(sheet.view, 1)
    return sheet


def add(show, over) -> None:
    from display.preview import CLOCK, MODEL

    def sheet(name: str, m, downs: int = 0, held: float = 0.0) -> None:
        over(f"radio-ears-{name}", lambda: after(downs, m, CLOCK), m, held)
    for state in STATES:
        sheet(state, replace(MODEL, radio=radio(state)))
    for state, most in (("well", 5), ("weaker", 5), ("running", 3), ("result", 5), ("today", 4),
                        ("fault", 4)):
        for downs in range(1, most + 1):
            sheet(f"{state}-down-{downs}", replace(MODEL, radio=radio(state)), downs)
    well, running = (replace(MODEL, radio=radio(state)) for state in ("well", "running"))
    sheet("starting", replace(well, job=Job("radio compare", 0)))
    sheet("panel-busy", replace(well, job=Job("provisioning", 0)))
    sheet("read-only", replace(well, readonly=True))
    sheet("stop-holding", running, held=.6)
    sheet("stopping", replace(running, job=Job("radio stop", 0)))
    sheet("not-read-yet", replace(MODEL, radio=RadioNow()))
    for state in ("well", "badly-far", "weaker", "one-silent", "gone", "wrong-channel", "today",
                  "running", "today-well", "today-other-day"):
        show(f"radio-ears-row-{state}", "radio", replace(MODEL, radio=radio(state)))
