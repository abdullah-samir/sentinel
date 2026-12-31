# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the reach test in every state. The views are put together as the engine does it
(core/radio/part_reach.py), with its own words; the walks are made up."""
from __future__ import annotations

from dataclasses import replace
from typing import List, Optional, Sequence

from core.radio import reach_words as words
from display.model import Job, RadioNow
from display.radio_reach import About, NewTest, ReachPanel, ReachSheet

NO_WIFI = "Connect the box to your Wi-Fi first. Then it knows which one is yours."
SCAN = "A scan is running. Walk when it is over."
ODD = ("المطبخ", "Grandmother's sewing room", "<b>x</b> <script>alert(", "W" * 24)


def spot(n: int, label: str = "", signal: Optional[int] = None, why: str = "",
         sure: bool = True, big: Optional[int] = None, big_on: bool = False,
         five: Optional[int] = None, five_on: bool = False) -> dict:
    """A spot as it is stored (core/radio/reach_book.py)."""
    return {"n": n, "label": label, "at": 0, "signal": signal, "ap": "", "why": why,
            "sure": sure, "big": big, "big_on": big_on, "five": five,
            "five_on": five_on or five is not None}


INSIDE = (spot(1, "Hallway", -46), spot(2, "Kitchen", -61), spot(3, "Living room", -64),
          spot(4, "Bedroom", -81), spot(5, "", -73), spot(6, "Garage"))
OUTSIDE = (spot(1, "Front door", -58), spot(2, "Street", -71), spot(3, "Parking", -84),
           spot(4, "Corner"), spot(5, "", sure=False))
WITH_BIG = (spot(1, "Front door", -58, big=-49, big_on=True),
            spot(2, "Street", -93, big=-70, big_on=True),
            spot(3, "Parking", big=-88, big_on=True), spot(4, "Corner", big_on=True))
BOTH = (spot(1, "Hallway", -46, five=-51), spot(2, "Kitchen", -61, five=-70),
        spot(3, "Bedroom", -76, five=-84), spot(4, "Garage", -83, five_on=True),
        spot(5, "Attic", five=-79))


def view(**more) -> dict:
    return {"state": "ok", "why": "", "headline": "No test yet", "level": "none", "at": 1.0,
            "start": {"ok": True, "why": ""}, "running": None, "last": None, "tests": [], **more}


def walking(spots: Sequence[dict] = (), *, listens: Optional[str] = None, outside: bool = False,
            blocked: str = "", offline: bool = False, link: bool = False,
            no_five: str = "") -> dict:
    """A walk that goes on. ``listens``: the name of the spot that is being measured, if one
    is. ``blocked``: a key of ``reach_words.WHY``."""
    shown = [words.shown(s, outside, False) for s in spots]
    if listens is not None:
        shown.append(words.listening(len(shown) + 1, listens))
    scan = blocked == "scan"
    return view(
        state="waiting" if scan else "ok", start={"ok": False, "why": "A test is running."},
        why=words.WHY["scan"][1] if scan else words.OFFLINE if offline else "",
        headline="Waits for the scan" if scan else words.so_far(len(spots)),
        running={"id": 7, "outside": outside, "began": 1.0, "network": "Lab-WiFi",
                 "listening": listens is not None, "note": words.BY_LINK if link else "",
                 "takes": 6, "offline": offline, "spots": shown, "no_five": no_five,
                 "blocked": words.WHY[blocked][1] if blocked else "",
                 "names": words.names([], [s["label"] for s in shown], outside)})


def ended(spots: Sequence[dict], at: float, *, tests: int = 0, start: str = "", **more) -> dict:
    """The result of a walk. ``start``: why no new one can begin."""
    last = words.finished({
        "id": 6, "outside": False, "began": at, "end": at + 400, "network": "Lab-WiFi",
        "ear": "adapter", "open": False, "more": 0, "alone": False, "spots": list(spots), **more})
    return view(headline=last["headline"], level=last["level"], last=last,
                start={"ok": not start, "why": start}, tests=[
                    {"id": 5 - i, "outside": False, "at": at - 86400 * (i + 1),
                     "headline": "Weak at 1 of 4 spots"} for i in range(tests)])


def add(show, over) -> None:
    from display.preview import CLOCK, MODEL, NOW
    today, days = NOW.timestamp() - 2000, NOW.timestamp() - 3 * 86400

    def model(v: dict, *, left: Optional[int] = None, doing: str = "", addition: bool = False,
              **more):
        board = {"open": True, "talking": True, "channel": 6, "addition": addition}
        return replace(MODEL, job=Job(f"radio {doing}", CLOCK.t) if doing else None, radio=RadioNow(
            True, "", board, {"reach": v}, {} if left is None else {"reach": {"left": left}}),
            **more)

    def draw(name: str, v: dict, *, sheet=ReachSheet, offset: int = 0, focus: str = "", **more):
        def made():
            one = sheet(ReachPanel())
            one.view.offset, one.view.focus = offset, focus
            return one
        over(f"reach-{name}", made, model(v, **more))

    def up_to(n: int, spots: Sequence[dict] = INSIDE) -> List[dict]:
        return list(spots[:n])
    # before a walk
    draw("start", view())
    draw("start-pressed", view(), doing="begin")
    draw("start-scan", view(start={"ok": False, "why": SCAN}))
    draw("no-wifi", view(state="unavailable", why=NO_WIFI, headline="Your Wi-Fi is not known yet",
                         start={"ok": False, "why": NO_WIFI}))
    draw("reading", {k: x for k, x in view().items() if k in ("state", "why", "headline", "level")})
    draw("not-running", {"state": "unavailable", "why": "The dashboard is not running, and the "
                         "radio features run in it.", "headline": "Not running", "level": "none"})
    draw("error", {"state": "error", "why": "Something went wrong here. It is tried again in a "
                   "minute.", "headline": "Not working", "level": "warn"})
    # a walk
    draw("ready", walking())
    draw("ready-outside", walking(outside=True))
    draw("ready-by-link", walking(link=True))
    draw("ready-blocked", walking(blocked="scan"))
    draw("pressed", walking(up_to(2)), doing="spot")
    draw("listening-first", walking(listens=""), left=5)
    draw("listening", walking(up_to(2), listens=""), left=4)
    draw("listening-named", walking(up_to(2), listens="Living room"), left=1)
    draw("listening-longer", walking(up_to(2), listens=""), left=0)
    draw("very-strong", walking(up_to(1)))
    draw("strong", walking(up_to(3)))
    draw("fair", walking(up_to(5)))
    draw("weak", walking(up_to(4)))
    draw("weak-no-number", walking([*up_to(3), spot(4, "Garage", -93)]))
    draw("nothing", walking(up_to(6)))
    draw("outside", walking(up_to(2, OUTSIDE), outside=True))
    draw("outside-nothing", walking(up_to(4, OUTSIDE), outside=True))
    for i in range(1, 5):
        draw(f"outside-big-{i}", walking(up_to(i, WITH_BIG), outside=True), addition=True)
    for i in range(1, 6):
        draw(f"both-{i}", walking(up_to(i, BOTH)))
    draw("no-five", walking(up_to(3), no_five=words.WHY_5["none"]), offset=90, focus="finish")
    draw("below", walking(up_to(3)), offset=999, focus="remove")
    for why in words.WHY:
        draw(f"not-measured-{why}", walking(
            [*up_to(3), spot(4, why=why)], offline=why == "offline", link=why == "offline",
            blocked=why if why in ("scan", "busy", "gone") else ""))
    draw("not-measured-gone-below", walking([*up_to(3), spot(4, why="gone")], blocked="gone"),
         offset=70)
    draw("scan-between", walking(up_to(3), blocked="scan"))
    draw("offline", walking(up_to(3), offline=True))
    draw("offline-below", walking(up_to(3), offline=True), offset=90, focus="finish")
    draw("finishing", walking(up_to(3)), doing="finish", focus="finish")
    over("reach-names", lambda: _names(outside=False), model(walking(up_to(2), listens="")))
    over("reach-names-outside", lambda: _names(outside=True), model(walking(outside=True)))
    # a result
    draw("result", ended(INSIDE, today, tests=3))
    draw("result-below", ended(INSIDE, today, tests=3), offset=100)
    draw("result-end", ended(INSIDE, today, tests=3), offset=999, focus="about-result")
    draw("result-new", ended(INSIDE, today), sheet=NewTest)
    draw("result-new-scan", ended(INSIDE, today, start=SCAN), sheet=NewTest)
    draw("result-both", ended(BOTH, today, five="search", high=[36]))
    draw("result-both-below", ended(BOTH, today, five="search", high=[36]), offset=130)
    draw("result-strong", ended(up_to(3), days))
    draw("result-fair", ended([*up_to(3), spot(4, "Office", -73)], days))
    draw("result-alike", ended([spot(i, "", -60 - i) for i in (1, 2, 3)], today))
    draw("result-one", ended([spot(1, "Garage", -81)], today))
    draw("result-unsure", ended([*up_to(3), spot(4, "Garage", sure=False)], today))
    draw("result-nowhere", ended([spot(1, "", -80), spot(2, "", -84)], today))
    draw("result-gap", ended([spot(1, "", -40), spot(2, "", -80), spot(3, "", -82)], today))
    gaps = ended([*up_to(2), spot(3, "Living room", why="scan"), spot(4, why="router"),
                  spot(5, "Attic", why="busy"), spot(6, "Room 1", sure=False),
                  spot(7, "Living room 2", sure=False)], today, ear="link", more=2, alone=True)
    draw("result-gaps", gaps, offset=110)
    draw("result-gaps-below", gaps, offset=230)
    draw("result-outside", ended(OUTSIDE, days, outside=True))
    draw("result-outside-below", ended(OUTSIDE, days, outside=True), offset=110)
    draw("result-outside-big", ended(WITH_BIG, days, outside=True))
    draw("result-outside-open", ended(OUTSIDE, days, outside=True, open=True))
    # names and numbers that nobody expects
    odd = [spot(i + 1, label, dbm) for i, (label, dbm) in enumerate(zip(ODD, (-46, -61, -70, -86)))]
    for i in range(1, 5):
        draw(f"odd-name-{i}", walking(odd[:i]))
    draw("odd-names", ended(odd, today), offset=90)
    draw("forty-spots", ended([spot(i, "", -45 - i) for i in range(1, 41)], today), offset=999)
    # a panel that changes nothing
    draw("read-only", ended(INSIDE, today), readonly=True)
    draw("read-only-empty", view(), readonly=True)
    draw("read-only-walking", walking(up_to(4)), readonly=True)
    over("reach-about", About, model(view()))
    over("reach-about-end", lambda: _scrolled(About()), model(view(), addition=True))
    reach = ended(INSIDE, today)
    show("reach-on-the-page", "radio", model(reach), offset=999)


def _names(outside: bool):
    """The sheet as the row "Name this spot" opens it."""
    class Holder:
        overlay = None

        def open(self, sheet) -> None:
            self.overlay = sheet
    v, app = walking([] if outside else INSIDE[:2], outside=outside, listens=""), Holder()
    part = ReachPanel()
    part._name(app, v["running"], len(v["running"]["spots"]))
    return app.overlay


def _scrolled(sheet):
    sheet.view.offset = 999
    return sheet
