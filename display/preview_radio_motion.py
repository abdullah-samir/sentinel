# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the movement radar: its row on the page Radio, and every state of its sheet. The
views and quick values they are made of are invented, and the tests use them as well."""
from __future__ import annotations

import math
import random
from dataclasses import replace
from typing import List, Optional

from core.radio.part_motion import ENDED, RUNNING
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
    "twice": ("unavailable", "Not today", "The sensor board restarted twice while the radar was "
              "on. Try it again tomorrow."),
    "no-wifi": ("unavailable", "No Wi-Fi", "The box is not on your Wi-Fi. Connect it first."),
    "cable": ("unavailable", "On a cable", "The box reaches your router by cable. The radar needs "
              "Wi-Fi between the two."),
    "band": ("unavailable", "Wi-Fi on 5 GHz", "The sensor board hears only 2.4 GHz. Connect the "
             "box to your Wi-Fi on 2.4 GHz."),
    "channel": ("unavailable", "Wrong channel", "Your Wi-Fi is on channel 11, the sensor board on "
                "6. Set the router to channel 6."),
    "scan": ("waiting", "Switched off", "A scan is running. Try it again when it has ended."),
    "carried": ("waiting", "Box is carried", "Find it or Reach test is running, so the box is "
                "being carried. Put it down first."),
    "scan-first": ("waiting", "Scan first", "The box pings only devices that a scan has found. "
                   "Run a quick scan first."),
    "scope": ("unavailable", "Out of scope", "Your router is outside the lab scope, so the box "
              "may not ping it."),
    "no-board": ("unavailable", "No sensor board", "Plug the sensor board into a USB port of the "
                 "Pi. It starts by itself then."),
    "silent": ("unavailable", "The board is silent", "The sensor board says nothing. Unplug it "
               "and plug it in again."),
    "fault": ("unavailable", "Addition switched off", "The board restarts when the radio addition "
              "is switched on, so it stays off. The board's other functions go on as before."),
    "version": ("not_installed", "Another version", "The radio addition on the board belongs to "
                "another version of Sentinel. Install it again."),
    "missing": ("not_installed", "Addition not installed",
                "Needs the radio addition on the board."),
}
PLACE = "Nothing else is in the way, as far as the box can tell without it."
ALSO = f"Also in the way: {IN_THE_WAY['channel'][2]}"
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
            "place": "", "pinging": False, **more}


def off(**more) -> dict:
    return _view("off", *ENDED["off"], **{"can": True, **more})


def ended(key: str, **more) -> dict:
    """Off for another reason than a person's wish; it can be switched on again."""
    return _view("off", *ENDED[key], "none" if key == "ended" else "warn", can=True, ended=True,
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


def running(now: str, **more) -> dict:
    return _view(*RUNNING[now], **{
        "now": now, "pinging": now != "paused",
        "hour": past() if now not in ("away", "learning") else [], **more})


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
        hole = {"begun": i < 50, "paused": i > 35, "unsure": i > 48}.get(kind, False)
        calm = .1 + .05 * math.sin(i / 2.5) + .05 * r.random()
        out.append(None if hole else round(.5 + .5 * r.random() if moves else calm, 2))
    return out


def pulse(now: str, lasts: int = 0, left: Optional[int] = None, kind: str = "") -> dict:
    counts = now in ("away", "learning")
    return {"now": now, "lasts": lasts, "left": left,
            "series": [] if counts else curve(kind or now)}


# name: the view and the quick values. The tests go through all of them.
STATES = {
    "off": (off(), {}),
    "off-access-point": (off(to="your access point"), {}),
    "away": (running("away"), pulse("away", 3, 17)),
    "away-access-point": (running("away", to="your access point"), pulse("away", 0, 20)),
    "learning": (running("learning"), pulse("learning", 18, 42)),
    "learning-begins": (running("learning"), pulse("learning", 0, 60)),
    "learning-reading": (running("learning"), {}),
    "just-learned": (running("still", hour=[None] * 60), pulse("still", 4, kind="begun")),
    "still": (running("still"), pulse("still", 732)),
    "still-reading": (running("still"), {}),
    "moving": (running("moving"), pulse("moving", 12)),
    "moving-long": (running("moving"), pulse("moving", 660, kind="restless")),
    "unsure": (running("unsure"), pulse("unsure", 9)),
    "paused": (running("paused"), pulse("paused", 24)),
    **{f"ended-{key}": (ended(key), {}) for key in ENDED if key != "off"},
    "ended-unread-access-point": (ended("unread", to="your access point"), {}),
    **{key: (in_the_way(key), {}) for key in IN_THE_WAY},
    "missing-and-more": (in_the_way("missing", place=ALSO), {}),
    **{key: (failed(key), {}) for key in FAILED},
}


def model(base: Model, view: dict, quick: Optional[dict] = None, **more) -> Model:
    return replace(base, radio=RadioNow(True, "", BOARD, {"motion": view},
                                        {"motion": quick} if quick else {}), **more)


def sheet(m: Model, clock, *, down: int = 0, hour: bool = False) -> MotionSheet:
    """The sheet as it is after DOWN was pressed so often. ``hour``: and OK on the curve."""
    part = type(RADIO["motion"])()
    part.hour = hour
    out = MotionSheet(part)
    if down:
        out.draw(m, clock, 0.0)             # or the first picture would go back to the top
    for _ in range(down):
        Layout(out.blocks(m, clock)).move(out.view, 1)
    return out


def add(show, over) -> None:
    from display.preview import CLOCK, MODEL

    def one(name: str, state: str, *, held: float = 0.0, down: int = 0, hour: bool = False,
            view: Optional[dict] = None, **more) -> None:
        m = model(MODEL, view or STATES[state][0], STATES[state][1], **more)
        over(f"motion-{name}", lambda: sheet(m, CLOCK, down=down, hour=hour), m, held)

    for state in STATES:
        one(state, state)
    one("off-more", "off", down=9)
    one("off-holding", "off", held=.55)
    one("off-asked", "off", job=Job("radio on", 0))
    one("off-read-only", "off", readonly=True)
    one("learning-rows", "learning", down=1)
    one("still-rows", "still", down=1)
    one("still-last-row", "still", down=2)
    one("still-more", "still", down=9)
    one("paused-rows", "paused", down=1)
    one("moving-read-only", "moving", readonly=True, down=1)
    one("hour", "still", hour=True)
    one("hour-moving", "moving", hour=True)
    one("hour-calm", "still", hour=True, view=running("still", hour=past(moved=False)))
    one("hour-full", "still", hour=True, view=running("still", hour=[100, 60, 20] * 20))
    one("hour-begun", "just-learned", hour=True)
    for state in ("off", "learning", "still", "moving", "missing"):
        show(f"motion-list-{state}", "radio", model(MODEL, *STATES[state]))
