# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the radio features hear, from the engine in the dashboard (core/radio/client.py). Two
small files in memory: read every few seconds, and four times a second while the sheet of a
feature is open, because a bar that follows somebody through the rooms must not lag. While the
live picture runs it is ten times a second. The larger of the two, with everything that the
features show, is then only read again when it has changed.

Every other page gets only what it can show: a new picture is drawn whenever the model differs,
and a time that nobody sees must not cause one.
"""
from __future__ import annotations

import os
import time
from dataclasses import replace
from typing import Any, Dict, List, Mapping, Tuple

from core.radio import KEYS, client, files, places, reach_words, words
from core.radio.files import number
from core.radio.protocol import text
from display.facts import Facts, Source
from display.model import RUNS, RadioNow

SHEETS = tuple(f"radio-{key}" for key in KEYS)      # what a feature's sheet calls itself
WATCH_S = 4.0                                       # how often the engine is told of it
OPEN_S, RUNS_S = 0.25, 0.1                          # between two looks at a sheet, and at a
                                                    # picture that runs
AGAIN_S = 1.0                                       # live.json is read again after so long, also
                                                    # unchanged: then it may be out of date
DEVICES = ("results", "devices", "changes", "history", "air")    # the pages that show devices

_SEEN = ("state", "why", "headline", "level")
_AIR = ("rows", "names_in", "pace", "flow")
_BOARD = ("open", "talking", "why", "channel", "addition", "fault")
WARMTH = ("", "system")                             # the idle screen, and where an alarm of the
                                                    # heat says it; no other page is redrawn for it


def read_radio(facts: Facts) -> dict:
    return {"radio": replace(_gated(facts), quick=_quick(facts))}


def pace(facts: Facts) -> float:
    """Until the next look, while the sheet of a feature is open."""
    return RUNS_S if facts.page == "radio-air" and facts.model().radio.runs else OPEN_S


def heard(facts: Facts) -> client.Live:
    """What all features showed last, for every source here."""
    try:
        at = os.stat(files.live_dir(facts.config) / "live.json")
        sign = at.st_ino, at.st_mtime_ns, at.st_size
    except OSError:
        sign = None
    last = facts.cache.get("radio-live")
    if last is None or last[0] != sign or not 0 <= facts.clock() - last[1] < AGAIN_S:
        last = facts.cache["radio-live"] = sign, facts.clock(), client.live(facts.config)
    return last[2]


def _gated(facts: Facts) -> RadioNow:
    """The same object as before as long as nothing new was read for the same page."""
    now, last = heard(facts), facts.cache.get("radio-gated")
    if last is None or last[0] is not now or last[1] != facts.page:
        last = facts.cache["radio-gated"] = now, facts.page, gate(
            now, places.places(facts.config), facts.page, time.time())
    return last[2]


def gate(now: client.Live, where: Mapping[str, dict], page: str, at: float) -> RadioNow:
    """What this page may know of it. ``where``: the places of the devices."""
    views = {key: now.part(key) for key in KEYS}
    live = views if now.fresh else {}
    seen = brief(live, page in DEVICES) if live else {}
    if page not in SHEETS:
        known = views["find"].get("candidates")         # a device's sheet offers to look for it
        views = {key: {f: v[f] for f in _SEEN} for key, v in views.items()}
        views["find"]["candidates"] = [{f: d.get(f) for f in ("key", "name", "ip")}
                                       for d in _rows(known)]
    fields = (*_BOARD, "temp") if page in WARMTH and now.fresh else _BOARD
    return RadioNow(now.fresh, now.why, {f: now.board.get(f) for f in fields}, views,
                    far={f: now.far.get(f) for f in ("on", "said")} if now.fresh else {},
                    carried=now.fresh and now.carried,
                    alarms=tuple(words.alarms(live, at, now.board)),
                    places={key: p["place"] for key, p in where.items()}, brief=seen)


def brief(views: Mapping[str, dict], devices: bool = False) -> Dict[str, Any]:
    """The few values that pages beside the feature's own show:

    ``new``: unknown devices on the Wi-Fi; ``silent``: how many the roll call misses; ``busy``:
    the feature that would be in the way of a scan ("find", "reach", "ears"); ``lent``: the same,
    when it has the USB adapter; ``radar``: the movement radar is on. Nothing else of that one
    leaves this function.
    With ``devices``, for the pages that show them: ``on_air``, how strong a device is heard now,
    by its key; ``doors``, its own hotspot, as (key, title, open, level); ``weak``, the names of
    the places where the Wi-Fi is weak."""
    guard, call, find = views["guard"], views["rollcall"], views["find"]
    compare, walk = views["ears"].get("compare"), views["reach"].get("running")
    busy = "find" if find.get("active") is True else "reach" if isinstance(walk, dict) else \
        "ears" if isinstance(compare, dict) and compare.get("running") is True else ""
    # A search can follow a device with the board, and a walk with the Pi's own connection.
    without = busy == "find" and find.get("source") != "adapter" or \
        busy == "reach" and bool(walk.get("note"))
    silent = call.get("state") == "ok" and call.get("apart") is not True
    out = {"new": _count(guard.get("new_now")),
           "silent": _count(call.get("missing_n")) if silent else 0,
           "busy": busy, "lent": "" if without else busy,
           "radar": views["motion"].get("now") not in (None, "", "off")}
    if devices:
        out.update(on_air=_on_air(guard), doors=_doors(views["doors"]),
                   weak=reach_words.weak_places(views["reach"].get("last")))
    return out


def _rows(value: Any) -> List[dict]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _count(value: Any) -> int:
    n = number(value, 0)
    return int(n) if 0 < n < 1e6 else 0


def _key(row: Any) -> str:
    key = row.get("key") if isinstance(row, dict) else None
    return key.lower() if isinstance(key, str) else ""


def _on_air(guard: dict) -> Dict[str, str]:
    return {_key(d): text(d.get("signal"), 20) or "heard" for d in _rows(guard.get("devices"))
            if d.get("now") is True and _key(d)}


def _doors(doors: dict) -> Tuple[Tuple[str, str, Any, str], ...]:
    """Not one that only looks like the hotspot of our device."""
    return tuple((_key(d.get("device")), text(d.get("title"), 80), d.get("open"),
                  str(d.get("level"))) for d in _rows(doors.get("doors"))
                 if d.get("kind") == "hotspot" and d.get("imitated") is not True
                 and _key(d.get("device")))


def _quick(facts: Facts) -> dict:
    if facts.page not in SHEETS:
        return {}
    key = facts.page.removeprefix("radio-")
    last = facts.cache.get("radio-watch")
    if last is None or last[0] != key or facts.clock() - last[1] >= WATCH_S:
        facts.cache["radio-watch"] = (key, facts.clock())
        client.watch(facts.config, key)
    return shown(client.pulses(facts.config))


def shown(quick: Dict[str, dict]) -> Dict[str, dict]:
    """Of the live picture only what the panel draws: the rest changes ten times a second, and
    each change costs a picture."""
    air = quick.get("air")
    if air is None:
        return quick
    fields = _AIR if air.get("pace") in RUNS else _AIR[:-1]
    return {**quick, "air": {f: air[f] for f in fields if f in air}}


SOURCES = (Source("radio", read_radio, 3, 15, SHEETS, pace, direct=True),)
