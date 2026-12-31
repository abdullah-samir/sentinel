# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The kept walks of the reach test, ``data/state/radio/reach.json``, for everybody who reads
them: the part itself, the module of a scan, and whoever else wants to know. Reading needs no
engine and never raises.

    {"next": 8, "running": TEST or None, "tests": [TEST, ...]}      finished ones, newest first

TEST  id        a number that only grows. It is the order; the time of day can jump
      outside   where can it be heard (True), or where is it weak (False)
      began, end, touched     epoch; the last one is that of the last press, and for a test
                that ended by itself this is also its end
      network, router, points, channels       whose Wi-Fi: its name, the router's hardware
                address, the own access points and their channels, as they were at the start
      ear       "adapter": the free USB adapter listened; "link": the box's own connection
      five      who measured 5 GHz, see ``reach_five``: "search", "link", "adapter", or "" for
                nobody; then five_why is a key of ``reach_words.WHY_5``. Tests from before 5 GHz
                have neither: there every value is one of 2.4 GHz
      high      the channels of the own access points at 5 GHz (``channels``: at 2.4 GHz)
      open      one of ours asked for no password
      more      access points with our name that are not known to be ours
      alone     it ended by itself, nobody has pressed "Finish"
      spots     [SPOT, ...]

SPOT  n         its place in the walk, from 1
      label, at
      signal    dBm, or None when nothing was heard; ap: the access point it belongs to
      why       "", or a key of ``reach_words.WHY``: it was not measured
      sure      nothing was heard, and later in the walk one of ours was heard again: so the
                router and the ear were alive
      big       what the big antenna of the board heard (outside), None for nothing ...
      big_on    ... which says something only when it did listen at this spot
      five      the strength at 5 GHz, None for nothing; five_on: somebody has looked there
"""
from __future__ import annotations

from typing import Any, List, Optional

from core import bands, device_names
from core.radio import files, protocol
from core.radio.reach_words import WHY, state

NAME = "reach"                             # of the file, for box.load and box.store
TESTS_MAX, SPOTS_MAX, LABEL_MAX, POINTS_MAX = 20, 40, 24, 64
_DAY = 86400
_NUMBERS = ("signal", "big", "five")


# --------------------------------------------------------------------------- #
# for everybody
# --------------------------------------------------------------------------- #
def tests(config) -> List[dict]:
    """The finished tests, the newest first."""
    return clean(files.read_json(files.folder(config) / f"{NAME}.json"))["tests"]


def same_network(test: dict, home) -> bool:
    """Was this test made in the network where the box is now (a ``known.Home``)? The box is
    portable, and a walk through one house says nothing about another. Of ``points`` only the
    first counts, the one the box was connected to: the others are also those that the owner has
    listed in the settings, wherever he walks."""
    here = protocol.address(home.router[1])
    return bool(here and here == test["router"]
                or home.link and home.link.bssid in test["points"][:1])


def newest(config, home, now: float, days: int = 30) -> Optional[dict]:
    """The newest finished test of the network where the box is now, if it is not older than
    so many days. One from the future (the clock was wrong) counts as one of today."""
    return next((t for t in tests(config)
                 if same_network(t, home) and now - t["end"] <= days * _DAY), None)


def label(text: Any) -> str:
    """A name for a spot, as it is stored: one line, not too long."""
    return device_names.clean(text)[:LABEL_MAX].rstrip()


# --------------------------------------------------------------------------- #
# from the file
# --------------------------------------------------------------------------- #
def clean(data: Any) -> dict:
    """What was stored, in the shape above whatever the file held. A test or a spot that makes
    no sense is left out."""
    data = data if isinstance(data, dict) else {}
    found = {t["id"]: t for t in map(_finished, _rows(data.get("tests"))) if t}
    kept = [found[i] for i in sorted(found, reverse=True)][:TESTS_MAX]
    running = _test(data.get("running"))
    if running and running["id"] in found:
        running = None
    used = [t["id"] for t in (*kept, *([running] if running else ()))]
    return {"next": max([protocol.whole(data.get("next"), 1) or 1, *(i + 1 for i in used)]),
            "running": running, "tests": kept}


def _rows(value: Any) -> list:
    return value[:200] if isinstance(value, list) else []


def _time(value: Any) -> Optional[float]:
    number = isinstance(value, (int, float)) and not isinstance(value, bool)
    return value if number and 0 <= value < 1e11 else None


def _finished(t: Any) -> Optional[dict]:
    test = _test(t)
    heard = test is not None and any(state(s) == "heard" for s in test["spots"])
    return test if heard and test["end"] is not None else None


def _test(t: Any) -> Optional[dict]:
    if not isinstance(t, dict):
        return None
    number, began = protocol.whole(t.get("id"), 1), _time(t.get("began"))
    if number is None or began is None:
        return None
    touched, points = _time(t.get("touched")), map(protocol.address, _rows(t.get("points")))
    spots = [s for s in map(_spot, _rows(t.get("spots"))) if s][:SPOTS_MAX]
    return {"id": number, "outside": t.get("outside") is True, "began": began,
            "end": _time(t.get("end")), "touched": began if touched is None else touched,
            "network": protocol.text(t.get("network")), "router": protocol.address(t.get("router")),
            "points": [p for p in points if p][:POINTS_MAX],
            "channels": sorted({c for c in map(protocol.channel, _rows(t.get("channels"))) if c}),
            "ear": "link" if t.get("ear") == "link" else "adapter",
            "five": t["five"] if t.get("five") in ("search", "link", "adapter") else "",
            "five_why": t["five_why"] if t.get("five_why") in ("none", "busy") else "",
            "high": sorted({c for c in _rows(t.get("high")) if bands.band(c) == "5"}),
            "open": t.get("open") is True,
            "more": protocol.whole(t.get("more"), 0, 10_000) or 0, "alone": t.get("alone") is True,
            "spots": [{**s, "n": i + 1} for i, s in enumerate(spots)]}


def _spot(s: Any) -> Optional[dict]:
    """A spot with an absurd number is left out: without the number it would say "nothing
    heard", and that would be a lie."""
    if not isinstance(s, dict):
        return None
    at, why = _time(s.get("at")), s.get("why") or ""
    heard = [protocol.whole(s.get(k), -127, -1) for k in _NUMBERS]
    if at is None or not isinstance(why, str) \
            or any(v is None and s.get(k) is not None for v, k in zip(heard, _NUMBERS)):
        return None
    if why:                                # the reason of a later version still means: failed
        why, heard = why if why in WHY else "gone", [None, None, heard[2]]
    signal, big, five = heard
    return {"n": 0, "label": label(s.get("label")), "at": at, "signal": signal,
            "ap": protocol.address(s.get("ap")), "why": why, "sure": s.get("sure") is True,
            "big": big, "big_on": big is not None or s.get("big_on") is True,
            "five": five, "five_on": five is not None or s.get("five_on") is True}


__all__ = ["LABEL_MAX", "NAME", "SPOTS_MAX", "TESTS_MAX", "clean", "label", "newest",
           "same_network", "tests"]
