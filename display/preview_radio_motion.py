# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the movement radar: its row on the page Radio, and every state of its sheet. The
views and quick values they are made of are invented, and the tests use them as well."""
from __future__ import annotations

import math
import random
from dataclasses import replace
from typing import List, Optional, Sequence

from core.radio.motion_words import (CHOOSE_ONE, DISTURBED, GOES_ON, HINTS, IS_OFF, PAUSED,
                                     RUNNING, TEST, goes_on_in, watching)
from display.model import Job, Model, RadioNow
from display.pages import Layout
from display.radio_motion import MotionSheet
from display.radio_parts import RADIO

BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": True, "fault": ""}

# It cannot be switched on before something changes: state, headline, why. The last five are of
# the base (core/radio/parts.py).
IN_THE_WAY = {
    "waiting": ("waiting", "Waiting", "The box has just started. Try it again in a minute."),
    "no-csi": ("unavailable", "No wave data",
               "The radar needs a radio addition that can measure waves."),
    "no-board": ("unavailable", "No sensor board", "Plug the sensor board into a USB port of the "
                 "Pi. It starts by itself then."),
    "silent": ("unavailable", "The board is silent", "The sensor board says nothing. Unplug it "
               "and plug it in again."),
    "fault": ("unavailable", "Addition switched off", "The board has too little free memory for the "
              "radio addition now. The box tries again every minute."),
    "version": ("not_installed", "Another version", "The radio addition on the board belongs to "
                "another version of Sentinel. Install it again."),
    "missing": ("not_installed", "Addition not installed",
                "Needs the radio addition on the board."),
}
PLACE = "Nothing else is in the way, as far as the box can tell without it."
ALSO = ("Also in the way: The Wi-Fi of the box is on channel 11, the sensor board on 6. Set the router "
        "to channel 6, and your devices help, too.")
# The base makes these when the part or the engine does not run: they have no "now".
FAILED = {
    "error": ("error", "Not working", "Something went wrong here. It is tried again in a minute."),
    "not-running": ("unavailable", "Not running", "The dashboard is not running, and the radio "
                    "features run in it."),
}


# --------------------------------------------------------------------------- #
# invented views and quick values
# --------------------------------------------------------------------------- #
def _view(state: str, headline: str, why: str, level: str = "none", to: str = "your router",
          **more) -> dict:
    return {"state": state, "headline": headline, "why": why.format(to=to), "level": level,
            "at": 1.0, "now": "off", "can": False, "ended": False, "to": to, "hour": [],
            "place": "", "pinging": False, "fitted": False, "hint": "", "where": "", "found": 0,
            "using": 0, "map": {"points": []}, "round": None, **more}


def off(**more) -> dict:
    return _view("off", *IS_OFF, **{"can": True, **more})


def returns(broken: bool = False, **more) -> dict:
    """The box has started again, or something went wrong: it waits, and goes on by itself."""
    return _view("waiting", GOES_ON, goes_on_in(290, broken), can=True, ended=True, returns=True,
                 **more)


def in_the_way(key: str, **more) -> dict:
    state, headline, why = IN_THE_WAY[key]
    loud = key in ("no-board", "silent", "fault")
    return _view(state, headline, why, "warn" if loud else "note" if key == "version" else "none",
                 **{"ended": True, "place": PLACE if state == "not_installed" else "", **more})


def failed(key: str) -> dict:
    state, headline, why = FAILED[key]
    return {"state": state, "headline": headline, "why": why, "at": 1.0,
            "level": "warn" if key == "error" else "none"}


def running(now: str, why: str = "", **more) -> dict:
    """``why``: a key of PAUSED."""
    state, headline, reason, level = RUNNING[now]
    headline, reason = PAUSED.get(why, (headline, reason))
    return _view(state, headline, reason, level, **{
        "now": now, "pinging": now != "paused",
        "hour": past(), "fitted": True, "map": {"points": PLACE_OF_ALL}, "looked": True,
        "watch": watch([1, 2, 3], 8), "found": 9, "using": 6, "where": WHERE if now == "moving" else "", **more})


def watch(rings: List[int], on: int, chosen: int = 0, only: bool = False, quiet: str = "",
          none: str = "") -> dict:
    """The choice of lines, of the 8 that there are."""
    return {"rings": rings, "only": only, "every": not only and len(rings) == 3, "chosen": chosen,
            "on": on, "of": 8, "hand": 0, "none": none, "say": watching(on, 8), "quiet": quiet}


def _at(key: str, name: str, kind: str, angle: float, far: float, used: bool = True) -> dict:
    a = math.radians(angle)
    return {"key": key, "name": name, "kind": kind, "x": round(far * math.sin(a), 3),
            "y": round(far * math.cos(a), 3), "known": True, "ring": 2, "used": used, "on": True,
            "carried": None, "near": ""}


PLACE_OF_ALL = [_at("router", "Router", "router", 34, .66), _at("d1", "lamp", "fixed", 105, .62),
                _at("d2", "plug", "fixed", 150, .85), _at("d3", "camera", "fixed", 232, .7),
                _at("d4", "screen", "fixed", 300, .5), _at("p1", "Phone 1", "phone", 130, .5),
                _at("n1", "Light 1", "light", 12, .95, False),
                _at("n2", "Light 2", "light", 262, .95, False)]
WHERE = "Behind the box, to the right, towards plug."


def only(many: int) -> dict:
    """The same place, but only the first ones count."""
    return {"points": [{**p, "watched": i < many, "used": p["used"] and i < many}
                       for i, p in enumerate(PLACE_OF_ALL)]}


def waves(kind: str) -> dict:
    """The shares of all lines in the last six seconds, the newest first."""
    r = random.Random(3)
    high = {"moving": (.1, .8, .95, .1, .1, None), "little": (.1, .45, .1, .1, .1, None)}.get(
        kind, (.1, .08, .12, .1, .06, None))
    return {"n": 500, "ms": 250, "rows": [[None if h is None else round(h * r.uniform(.7, 1.05), 2)
                                           for h in (*high, None, None)] for _ in range(24)]}


def past(moved: bool = True) -> List[Optional[int]]:
    """An hour with 8 minutes that were not measured, and movement in 8 of the others."""
    r = random.Random(9)
    return [None if 24 <= i < 32 else r.randint(25, 100) if moved and (14 < i < 21 or 40 < i < 43)
            else 0 for i in range(60)]


def curve(kind: str) -> List[Optional[float]]:
    """The last minute, one value a second. The limit is at 0.4."""
    r, out = random.Random(4), []
    for i in range(60):
        moves = {"moving": i > 47, "restless": True, "still": 9 < i < 12}.get(kind, False)
        shifts = kind == "little" and i > 56
        hole = {"begins": True, "begun": i < 50, "paused": i > 35, "unsure": i > 48}.get(kind, False)
        calm = .1 + .05 * math.sin(i / 2.5) + .05 * r.random()
        out.append(None if hole else round(.5 + .5 * r.random() if moves else .5 if shifts
                                              else calm, 2))
    return out


def pulse(now: str, lasts: int = 0, moved: Optional[int] = None, much: bool = False,
          kind: str = "") -> dict:
    moves = now == "moving"
    cloud = {"x": .34, "y": -.42, "rx": .28 if much else .16, "ry": .17 if much else .12, "turn": -.9,
             "heat": .9 if much else .45}
    return {"now": now, "lasts": lasts, "much": much, "moved": moved,
            "series": curve(kind or now), "waves": None if now == "paused" else waves(
                "little" if moves and not much else now), "beam": None if now == "paused" else "d3",
            "clouds": [cloud] if moves else [], "trail": [], "moves": [],
            "sure": {"word": (95 if much else 80) if moves else 70 if now == "still" else None,
                     "still": 70 if now == "still" else None}}


def turns(step: str, angle: float = 0.0, left: int = 0, say: str = "") -> tuple:
    """Somebody looks round: the view and the quick values."""
    around = [round(.5 + .45 * math.cos(math.radians(10 * i - 34)), 2) for i in range(36)]
    known = around if step == "second" else [
        x if 10 * i < angle else None for i, x in enumerate(around)]
    turn = {"ready": 0, "first": 1, "second": 2}.get(step)
    quick = None if turn is None else {"turn": turn, "angle": angle, "left": left,
                                       "seen": {"router": known}}
    return (running("still", round={"step": step, "say": say, "sure": 4, "of": 6}, looked=False),
            {**pulse("still", 40, 200), "round": quick})


def rooms(walk: Optional[dict] = None) -> dict:
    """Somebody has walked through the rooms (``walk``: he does it now)."""
    said = "Rooms: right in 31 of 45 looks, always one room: 15."
    return {"proof": {"ok": True, "short": said}, "walk": walk}


# A home of four rooms; nobody has walked through the last one.
HOME = [{"id": "r0c4d1e", "name": "Study", "word": "here"}, {"id": "r5b2c3d", "name": "Kitchen", "word": "weakly"},
        {"id": "r77aa01", "name": "Hall", "word": "well"}, {"id": "r9e8d7c", "name": "Pantry", "word": "not walked"}]
LONG = "The large kitchen with the round table b"          # 40 letters


def told(tells: str = "", word: str = "Quiet", small: str = "", likely: bool = False,
         watched: Sequence[str] = ("r0c4d1e",), names: Optional[dict] = None) -> dict:
    """The rooms of a home of which only some are told, and what the box says of them (SPEC 5.5)."""
    home = [{**r, "name": (names or {}).get(r["id"], r["name"])} for r in HOME]
    return {"rooms": {**rooms(), "list": home, "watched": list(watched), "likely": likely, "tells": tells,
                      "tells_say": {"word": word, "small": small, "note": ""} if watched else
                      {"word": "", "small": "", "note": ""}}}


BREATH = [{"key": "d1", "keys": ["d1"], "rate": 14.6, "sure": .97, "swing": [0.0] * 80}]

# name: the view and the quick values. The tests go through all of them.
STATES = {
    "off": (off(), {}),
    "begins": (running("begins", hour=[None] * 60, fitted=False), pulse("begins", 2)),
    "begun": (running("still", hour=[None] * 60, fitted=False), pulse("still", 4, kind="begun")),
    "still": (running("still"), pulse("still", 732, 737)),
    "still-reading": (running("still"), {}),
    "moving": (running("moving"), pulse("moving", 12, 0, True)),
    "little": (running("moving"), pulse("moving", 3, 1, kind="little")),
    "moving-long": (running("moving"), pulse("moving", 660, 0, True, "restless")),
    "breath": (running("still", still=[{"key": "d1", "keys": ["d1"], "rate": 15, "near": "lamp"}],
                       least=1, many="At least 1: one keeps still"),
               {**pulse("still", 300, 320), "still": BREATH}),
    "two": (running("moving", least=2, many="At least 2: one moves (walking), one keeps still",
                    turning_say="Something turns steadily near the line to plug, perhaps a fan. It "
                    "does not count as movement."),
            {**pulse("moving", 12, 0, True), "speed": "walk", "still": BREATH}),
    "test": (running("still", test={"step": "run", "what": "still", "next": "still", "done": [],
                                    "say": TEST["still"], "total": None}),
             {**pulse("still", 40, 60), "test": {"left": 44, "of": 60}}),
    "tested": (running("still", test={
        "step": "choose", "what": "", "next": "walk", "total": [16, 20], "say": "Right in 10 of 10 in "
        "the empty room, in 6 of 10 while somebody kept still.",
        "done": [["alone", 10, 10], ["still", 6, 10]]}), pulse("still", 40, 60)),
    "room": (running("moving", where="Kitchen, likely, or Living room.", rooms=rooms()),
             pulse("moving", 12, 0, True)),
    "walk": (running("moving", rooms=rooms({"in": "Kitchen"})), pulse("moving", 12, 0, True)),
    "home": (running("moving", where="Kitchen, likely. Or Hall.", **told(watched=())), pulse("moving", 12, 0, True)),
    "told-quiet": (running("still", **told()), pulse("still", 40, 200)),
    "told-here": (running("moving", where="Study, likely.", **told("here", "Movement in Study")),
                  pulse("moving", 12, 0, True)),
    "told-elsewhere": (running("moving", where="Kitchen, likely.", **told(
        "elsewhere", "Movement elsewhere", "Kitchen, likely")), pulse("moving", 12, 0, True)),
    "told-likely": (running("moving", **told("likely", "Movement", "Not sure in which room. It may be Study.")),
                    pulse("moving", 5, 0, kind="little")),
    "told-likely-on": (running("moving", **told("likely", "Movement, perhaps in Study", likely=True)),
                       pulse("moving", 5, 0, True)),
    "told-unsure": (running("moving", **told("unsure", "Movement", "It cannot say in which room.")),
                    pulse("moving", 5, 0, kind="little")),
    "told-blind": (running("moving", **told("all", "Movement now", "It cannot tell your rooms apart yet, so "
                                            "every movement is told.")), pulse("moving", 12, 0, True)),
    "told-late": (running("still", **told()), pulse("moving", 0, 0)),
    "told-long": (running("moving", **told("here", f"Movement in {LONG}", watched=("r5b2c3d",),
                                           names={"r5b2c3d": LONG})), pulse("moving", 12, 0, True)),
    "told-two": (running("moving", **told("elsewhere", "Movement elsewhere", "Hall, likely",
                                          watched=("r0c4d1e", "r5b2c3d"))), pulse("moving", 12, 0, True)),
    "part": (running("still", watch=watch([1, 2], 6, quiet="Quiet on the 6 lines you watch"),
                     map=only(6), found=8, using=6),
             pulse("still", 40, 200)),
    "bands": (running("still", bands={"of": "both", "five": {"there": True},
                                      "lines": {"2.4": 5, "5": 3}}), pulse("still", 40, moved=95)),
    "ears": (running("still", ears={"all": [{"room": "Kitchen", "state": "on"},
                                            {"room": "Office", "state": "silent"}]}),
             pulse("still", 40, moved=95)),
    "chosen": (running("still", watch=watch([1, 2, 3], 3, chosen=3, only=True,
                                            quiet="Quiet on 2 of the 3 lines you watch"),
                       map=only(3), found=8, using=2),
               pulse("still", 4, kind="begun")),
    "nothing": (running("unsure", watch=watch([], 0, none=CHOOSE_ONE), map=only(0), found=8,
                        using=0), pulse("unsure", 9)),
    "unsure": (running("unsure"), pulse("unsure", 9, 40)),
    "paused": (running("paused", "scan"),
               pulse("paused", 24, 90)),
    "carried": (running("paused", "carried"),
                pulse("paused", 24, 90)),
    "disturbed": (running("unsure", disturbed=DISTURBED),
                  pulse("unsure", 9, 40)),
    "one-line": (running("moving", map={"points": PLACE_OF_ALL[:1]}, found=1, using=1, looked=False,
                         where="Near the line to the router.", hint=HINTS["alone"]),
                 pulse("moving", 8, 0, True)),
    "round-ready": turns("ready", 0, 6),
    "round-first": turns("first", 140, 24),
    "round-second": turns("second", 230, 26),
    "round-done": turns("done", say="4 of 6 devices have a direction now."),
    "round-failed": turns("failed", say="The two turns did not agree. Turn more slowly."),
    "returns": (returns(), {}), "returns-broken": (returns(True), {}),
    **{key: (in_the_way(key), {}) for key in IN_THE_WAY},
    "missing-and-more": (in_the_way("missing", place=ALSO), {}),
    **{key: (failed(key), {}) for key in FAILED},
}


def model(base: Model, view: dict, quick: Optional[dict] = None, **more) -> Model:
    return replace(base, radio=RadioNow(True, "", BOARD, {"motion": view},
                                        {"motion": quick} if quick else {}), **more)


def sheet(m: Model, clock, *, down: int = 0, show: str = "sonar") -> MotionSheet:
    """The sheet as it is after DOWN was pressed so often. ``show``: which picture was chosen."""
    part = type(RADIO["motion"])()
    part.show = show
    out = MotionSheet(part)
    if down:
        out.draw(m, clock, 0.0)             # or the first picture would go back to the top
    for _ in range(down):
        Layout(out.blocks(m, clock)).move(out.view, 1)
    return out


def add(show, over) -> None:
    from display.preview import CLOCK, MODEL

    def one(name: str, state: str, *, held: float = 0.0, down: int = 0, show: str = "sonar",
            view: Optional[dict] = None, **more) -> None:
        m = model(MODEL, view or STATES[state][0], STATES[state][1], **more)
        over(f"motion-{name}", lambda: sheet(m, CLOCK, down=down, show=show), m, held)

    for state in STATES:
        one(state, state)
    one("off-more", "off", down=9)
    one("off-holding", "off", held=.55)
    one("off-asked", "off", job=Job("radio on", 0))
    one("off-read-only", "off", readonly=True)
    one("still-rows", "still", down=1)
    one("still-last-row", "still", down=2)
    one("still-more", "still", down=9)
    one("paused-rows", "paused", down=1)
    one("ears-rows", "ears", down=2)
    one("home-rows", "home", down=1)
    one("told-rows", "told-elsewhere", down=1)
    one("told-long-rows", "told-long", down=1)
    one("moving-read-only", "moving", readonly=True, down=1)
    one("minute", "still", show="minute")
    one("minute-moving", "moving", show="minute")
    one("hour", "still", show="hour")
    one("hour-moving", "moving", show="hour")
    one("hour-calm", "still", show="hour", view=running("still", hour=past(moved=False)))
    one("hour-full", "still", show="hour", view=running("still", hour=[100, 60, 20] * 20))
    one("hour-begun", "begun", show="hour")
    for state in ("off", "begins", "still", "moving", "missing"):
        show(f"motion-list-{state}", "radio", model(MODEL, *STATES[state]))
