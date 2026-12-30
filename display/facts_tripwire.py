# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the Tripwire (core/tripwire) shows now, from the files of its service. Looked at every
second, also while the screen is dark, because an alarm lights it up; the files are only read
when they have changed. The names of the visitors come from the dashboard, which has the address
book; without it, or in the first second, an unknown device is only that."""
from __future__ import annotations

from typing import Tuple

from core.radio.protocol import text
from core.tripwire import view
from core.tripwire.table import DOORS
from core.tripwire.who import CHANGING, UNKNOWN
from display.facts import Facts, Source
from display.model import Trip, Tripwire

LAST = 4                                    # cases on the sheet
AGAIN_S = 10.0                              # read again without a new file: the service can end


def read_tripwire(facts: Facts) -> dict:
    sign, at = view.sign(facts.config), facts.clock()
    last = facts.cache.get("tripwire")
    if last is None or last[0] != sign or not 0 <= at - last[1] < AGAIN_S:
        last = facts.cache["tripwire"] = sign, at, _read(facts.config)
    return {"tripwire": last[2]}


def _read(config) -> Tripwire:
    now = view.live(config)
    if now.state == "off":
        return Tripwire("off")
    open_ = [DOORS[k].title for k, s in _doors(now) if s == "open"]
    return Tripwire(now.state, now.why, tuple(open_), alarms=tuple(
        _trip(a) for a in view.news(config)[:LAST]))


def _doors(now: view.Live) -> Tuple[Tuple[str, str], ...]:
    doors = now.now.get("doors")
    return tuple((k, doors.get(k)) for k in DOORS) if isinstance(doors, dict) else ()


def _trip(a: dict) -> Trip:
    name = "unknown device" if a["name"].startswith((CHANGING, UNKNOWN)) else a["name"]
    return Trip(a["id"], text(name, 60), text(a["title"], 160), a["level"], a["rose"])


SOURCES = (Source("tripwire", read_tripwire, 1, 1, direct=True),)
