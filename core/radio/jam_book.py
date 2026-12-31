# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: what outlasts a power cut, ``data/state/radio/jam.json``.

    {"v": 1, "at": epoch of this writing,
     "places": {"<own router's BSSID, or ->/<channel>": {"at", "rows": [...], "calm": [...]}},
     "spells": [{"from", "to", "verdict", "cut", "told", "over", "scan",
                 "pauses": [[from, to]], "signs": [...]}]}

A *row* is one hour of calm listening: how many looks (``n``), the lowest usual ``frames`` a
second and share of the ``own`` router's beacons, and in ``peak`` the highest energy, reserved
time and length of one reservation (nothing reads that yet: it is for setting the limits by a
real week). A *spell* is one disturbance; ``to`` None means that it lasts, ``cut`` that its end
is not known, ``told`` and ``over`` that the history has its beginning and its end, ``pauses``
the quiet minutes in it.

The part writes the file, a scan reads it. Both take it through :func:`clean`, so a damaged
row costs only itself and a damaged file is an empty one. No address of a stranger is in it.

What was learned on 5 GHz stands in a file of its own, ``jam-five.json`` (``jam_far``), made alike.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List, Optional

from core import bands
from core.radio import files, jam_rules as rules, jam_words as W
from core.radio.protocol import text, whole

NAME = "jam"                               # of the file, for box.load and box.store
PLACES, SPELLS, CALM, PAUSES = 6, 50, 8, 60       # so many are kept
LATEST = 4e9                               # epoch; no time of ours is after the year 2096
VERDICTS = ("strong", "reserved", "router_off", "unclear")
_PLACE = re.compile(r"(?:(?:[0-9A-F]{2}:){5}[0-9A-F]{2}|-)/([1-9][0-9]{0,2})")


def path(config, name: str = NAME) -> Path:
    return files.folder(config) / f"{name}.json"


def empty() -> dict:
    return {"v": 1, "at": 0.0, "places": {}, "spells": []}


def place() -> dict:
    """One that nothing is known of."""
    return {"at": 0.0, "rows": [], "calm": []}


def clean(raw: Any) -> dict:
    """What can be believed of a file that was read."""
    if not isinstance(raw, dict) or raw.get("v") != 1:
        return empty()
    places = raw.get("places") if isinstance(raw.get("places"), dict) else {}
    spells = [s for s in map(_spell, _list(raw.get("spells"))) if s]
    book = {"v": 1, "at": files.number(raw.get("at"), 0.0),
            "places": {k: _place(v) for k, v in places.items()
                       if (m := _PLACE.fullmatch(k)) and bands.valid(int(m[1]))
                       and isinstance(v, dict)},
            "spells": spells}                  # in the order in which they happened: the clock
    #                                            may have been set back meanwhile
    return trim(book)


def trim(book: dict, here: str = "") -> dict:
    """Only so much as is kept: the place where we are (``here``) and the ones that were used
    last, the newest rows and spells."""
    newest = sorted(book["places"].items(), key=lambda kv: (kv[0] != here, -kv[1]["at"]))[:PLACES]
    for _key, place in newest:
        del place["rows"][:-rules.WEEK], place["calm"][:-CALM]
    book["places"] = dict(newest)
    del book["spells"][:-SPELLS]
    for s in book["spells"]:
        del s["pauses"][:-PAUSES]
    return book


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _place(raw: dict) -> dict:
    return {"at": files.number(raw.get("at"), 0.0),
            "rows": [r for r in map(_row, _list(raw.get("rows"))) if r],
            "calm": [[c[0], c[1]] for c in _list(raw.get("calm"))
                     if isinstance(c, list) and len(c) == 2 and _within(c[0], 1)
                     and whole(c[1], 0, 17) == c[1]]}


def _within(value: Any, most: float) -> bool:
    n = files.number(value)
    return n is not None and 0 <= n <= most


def _row(raw: Any) -> Optional[dict]:
    if not isinstance(raw, dict) or not whole(raw.get("n"), rules.FIRST, rules.HOUR) \
            or not all(raw.get(k) is None or _within(raw[k], most)
                       for k, most in (("frames", 1e5), ("own", 1))):
        return None
    peak = _list(raw.get("peak"))
    return {"n": int(raw["n"]), "frames": raw.get("frames"), "own": raw.get("own"),
            "peak": peak if len(peak) == 3 and all(_within(p, 1e6) for p in peak) else [0, 0, 0]}


def _spell(raw: Any) -> Optional[dict]:
    if not isinstance(raw, dict) or raw.get("verdict") not in VERDICTS:
        return None
    begin, end = files.number(raw.get("from")), files.number(raw.get("to"))
    if begin is None or (end is None) != (raw.get("to") is None) \
            or not 0 <= begin <= (begin if end is None else end) <= LATEST:
        return None
    signs: List[dict] = [{"key": s["key"], "text": text(s.get("text"), 200),
                          "usual": text(s.get("usual"), 200)}
                         for s in _list(raw.get("signs"))[:len(W.SIGNS)]
                         if isinstance(s, dict) and s.get("key") in W.SIGNS]
    pauses = [p for p in _list(raw.get("pauses")) if isinstance(p, list) and len(p) == 2
              and all(_within(t, LATEST) for t in p) and p[0] <= p[1]]
    return {"from": begin, "to": end, "verdict": raw["verdict"], "signs": signs,
            "pauses": pauses, **{k: raw.get(k) is True for k in ("cut", "told", "over", "scan")}}
