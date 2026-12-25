# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the radio features hear, from the engine in the dashboard (core/radio/client.py). Two
small files in memory: read every few seconds, and four times a second while the sheet of a
feature is open, because a bar that follows somebody through the rooms must not lag.

Every other page gets only what it can show: a new picture is drawn whenever the model differs,
and a time that nobody sees must not cause one.
"""
from __future__ import annotations

from core.radio import KEYS, client
from display.facts import Facts, Source
from display.model import RadioNow

SHEETS = tuple(f"radio-{key}" for key in KEYS)      # what a feature's sheet calls itself
WATCH_S = 4.0                                       # how often the engine is told of it


_SEEN = ("state", "why", "headline", "level")
_BOARD = ("open", "talking", "why", "channel", "addition", "fault")


def read_radio(facts: Facts) -> dict:
    now = client.live(facts.config)
    views = {key: now.part(key) for key in KEYS}
    if facts.page not in SHEETS:
        known = views["find"].get("candidates")         # a device's sheet offers to look for it
        views = {key: {f: v[f] for f in _SEEN} for key, v in views.items()}
        views["find"]["candidates"] = [{f: d.get(f) for f in ("key", "name", "ip")}
                                       for d in known or () if isinstance(d, dict)]
    return {"radio": RadioNow(now.fresh, now.why, {f: now.board.get(f) for f in _BOARD},
                              views, _quick(facts))}


def _quick(facts: Facts) -> dict:
    if facts.page not in SHEETS:
        return {}
    key = facts.page.removeprefix("radio-")
    last = facts.cache.get("radio-watch")
    if last is None or last[0] != key or facts.clock() - last[1] >= WATCH_S:
        facts.cache["radio-watch"] = (key, facts.clock())
        client.watch(facts.config, key)
    return client.pulses(facts.config)


SOURCES = (Source("radio", read_radio, 3, 15, SHEETS, 0.25, direct=True),)
