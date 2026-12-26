# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What was there during a recording, and from when to when.

The same rules that name things beside the live picture (``air_watch``, ``air_rules``) see the
recording once more, row by row. A name comes to the picture 15 to 25 seconds after its sender,
because it needs that many looks. Afterwards one knows better: from the first second with a name
it goes back as long as the same places were about as busy.

An oven can be named only when the picture looked closer while it was recorded, and what the
owner's own model has said is not known here. So of the names that stood beside the picture
then, the ovens are taken over.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import deque
from statistics import median
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

from core.radio import air_rules, air_words
from core.radio.air_closer import Closer
from core.radio.air_looks import WHOLE, Looks
from core.radio.air_range import BLE, PLACES
from core.radio.air_watch import HOLE, Watch

GAP = 8.0                                  # seconds without its name, and it is the same still
BACK = 30                                  # ... that a name can come after its sender
FLICKER = 4000                             # ms: a guess that stood there for less is none
STILL, OTHER = .4, 3.0                     # of its usual level: it is there; it is something else
SOON = 5.0                                 # seconds until a closer look has its first row
STRONG, FAINT = .15, .01                   # of a weak Wi-Fi this is enough: an access point goes
#                                            on calling when nobody loads anything
_SURE = {"": 0, "maybe": 1, "likely": 2, "sure": 3}
Name = Dict[str, Any]


def timeline(contents: Dict[str, Any], looks: Looks) -> Tuple[List[Name], List[List[int]]]:
    """The names, the first one first, and [from, to] in ms of the times in which the whole band
    was busy, when nobody can tell one sender from another."""
    names, full = _again(contents, looks)
    ovens = [x for x in contents["names"] if x["kind"] == "oven"
             and not any(y["kind"] == "oven" and _meet(x, y) for y in names)]
    names = [x for x in names if x["kind"] not in ("unknown", "steady")
             or not any(_meet(x, y) and _same_place(x, y) for y in ovens)]
    out = [_edges(looks, x) for x in names + _joined(ovens)]
    out = [x for x in _joined(out) if x["to_ms"] - x["from_ms"] >= 2000]
    band = {"kind": "full", "lo": 2400 + looks.heard[0], "hi": 2400 + looks.heard[-1]} if looks.heard else {}
    spans: List[List[int]] = []
    for a, b in full:
        x = _edges(looks, {"from_ms": a, "to_ms": b, **band})
        if spans and x["from_ms"] <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], x["to_ms"])
        elif x["to_ms"] - x["from_ms"] >= FLICKER:
            spans.append([x["from_ms"], x["to_ms"]])
    return sorted(out, key=lambda x: (x["from_ms"], x["lo"])), spans


def _meet(x: Name, y: Name) -> bool:
    return min(x["to_ms"], y["to_ms"]) + 1000 * GAP >= max(x["from_ms"], y["from_ms"])


def _same_place(x: Name, y: Name) -> bool:
    return 2 * (min(x["hi"], y["hi"]) - max(x["lo"], y["lo"]) + 1) >= x["hi"] - x["lo"] + 1


# --------------------------------------------------------------------------- the rules once more
class _Then(Closer):
    """The closer look at what could be an oven, as far as there was one then. Without, a patch
    would wait for it to the end and stay without any name."""

    def __init__(self, whole: Sequence[float]) -> None:
        super().__init__()
        self._whole = whole                    # when the whole sweeps ended

    def _begin(self, b: air_rules.Block) -> None:
        i = bisect_right(self._whole, self._at)
        if i < len(self._whole) and self._whole[i] <= self._at + SOON:
            super()._begin(b)


def _again(contents: Dict[str, Any], looks: Looks) -> Tuple[List[Name], List[List[int]]]:
    watch, known = Watch(), contents["known"]
    watch.closer = _Then([ms / 1000 for ms, *_ in looks.whole])
    found: List[Name] = []
    full: List[List[int]] = []
    for at, lasted, row in _rows(contents, looks):
        watch.add(row, at, known, None, lasted)
        now = round(1000 * (at + lasted))
        for x in air_words.shown(watch.labels, contents["own_channel"], ours=known):
            found.append({"kind": x["kind"], "name": x["name"], "short": x["short"],
                          "sure": x["sure"], "from_ms": now, "to_ms": now,
                          "lo": x["from"], "hi": x["to"]})
        if watch.reason in ("full", "own"):
            if full and now - full[-1][1] <= 1000 * GAP:
                full[-1][1] = now
            else:
                full.append([now, now])
    return [x for x in _joined(found) if x["to_ms"] - x["from_ms"] >= FLICKER
            or x["kind"] in ("wifi", "beacons")], full


def _rows(contents: Dict[str, Any], looks: Looks):
    """Ten single looks added up, as ``singles`` does it, and the whole sweeps as they are:
    ``(second in which it was begun, how long it took, row)``."""
    own: Deque[Sequence[float]] = deque(contents["own"])
    share: Optional[float] = None
    ten: List[Tuple[int, str, Optional[str]]] = []
    pass_ms = looks.total * air_rules.CHANNEL_MS
    for ms, whole, row in sorted([(r[0], False, r) for r in looks.single]
                                 + [(r[0], True, r) for r in looks.whole], key=lambda x: x[0]):
        while own and own[0][0] <= ms:
            share = own.popleft()[1]
        if whole:
            ten = []
            sides = [_line(looks, [int(c, 16) for c in side] if side else None)
                     for side in row[1:]]
            took = WHOLE * pass_ms / 1000
            yield ms / 1000 - took, took, air_rules.Row(WHOLE, looks.total, *sides, share)
            continue
        if ten and (ms - ten[0][0] > 5000 or ms - ten[-1][0] > 1000 * HOLE
                    or (row[2] is None) != (ten[0][2] is None)):
            ten = []
        ten.append(row)
        if len(ten) == WHOLE:
            sides = [None if ten[0][i] is None else
                     [place.count("1") for place in zip(*(r[i] for r in ten))] for i in (1, 2)]
            begun = (ten[0][0] - pass_ms) / 1000
            yield begun, ms / 1000 - begun, air_rules.Row(
                WHOLE, looks.total, *(_line(looks, s) for s in sides), share, True)
            ten = []


def _line(looks: Looks, counts: Optional[Sequence[int]]) -> List[Optional[int]]:
    """The counts from the first place on as a line of all 84."""
    if counts is None:
        return [None] * PLACES
    return ([None] * looks.first + [min(WHOLE, c) for c in counts] + [None] * PLACES)[:PLACES]


def _joined(names: Sequence[Name]) -> List[Name]:
    """The same name again after a moment is one."""
    out: List[Name] = []
    last: Dict[str, Name] = {}
    for x in sorted(names, key=lambda x: x["from_ms"]):
        old = last.get(x["name"])
        if old is not None and x["from_ms"] - old["to_ms"] <= 1000 * GAP:
            old.update(to_ms=max(old["to_ms"], x["to_ms"]), lo=x["lo"], hi=x["hi"],
                       sure=max(old["sure"], x["sure"], key=_SURE.get))
        else:
            last[x["name"]] = dict(x)
            out.append(last[x["name"]])
    return out


# --------------------------------------------------------------------------- its real edges
def _its_places(looks: Looks, x: Name, first: int, last: int) -> List[int]:
    """Where to look for it. What jumps over the whole band shows best where nothing else is."""
    places = [n for n in range(x["lo"] - 2400, x["hi"] - 2399) if n in looks.heard]
    if x["kind"] == "beacons":
        return [n for n in places if n in BLE]
    if x["kind"] == "hopping":
        there = [looks.seconds[s] for s in range(first, last + 1) if s in looks.seconds]
        return sorted(places, key=lambda n: sum(s.hits[n] for s in there))[:len(places) // 2]
    return places


def _edges(looks: Looks, x: Name) -> Name:
    """A name from when its sender began until it stopped."""
    end = max(looks.seconds, default=0)
    first, last = x["from_ms"] // 1000, min(end, x["to_ms"] // 1000)
    places = _its_places(looks, x, first, last)

    def level(s: int) -> Optional[float]:
        """Over three seconds, because a weak sender is met only now and then."""
        near = [v for i in (s - 1, s, s + 1) if i in looks.seconds
                and (v := looks.seconds[i].share(places)) is not None]
        return sum(near) / len(near) if near else None
    usual = [v for s in range(first, last + 1) if (v := level(s)) is not None]
    if not usual or not places:
        return x
    # the window that is judged still holds rows from after its end: the median would be low
    level_then = max(usual) if x["kind"] == "full" else median(usual)
    if not level_then:                     # mostly nothing there: nobody can say how far it goes
        return x
    calls = x["kind"] in ("wifi", "beacons") and level_then < STRONG
    need, most = STILL * level_then, min(1.0, OTHER * level_then)
    if calls:
        need, most = min(need, FAINT), 1.0
    begin = first
    while begin > 0 and need <= (level(begin - 1) or 0) <= most \
            and (calls or first - begin < BACK):
        begin -= 1
    stop = last
    while stop > first and (level(stop) or 0) < need:
        stop -= 1
    stop = end + 1 if stop >= end else stop + 1
    return {**x, "from_ms": 1000 * begin,
            "to_ms": min(1000 * stop, max(x["to_ms"], round(1000 * looks.length)))}


__all__ = ["timeline"]
