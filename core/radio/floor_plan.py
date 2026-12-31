# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the plan of the home that the owner puts together from their rooms.

A room is a rectangle on a grid of steps, a floor is a list of such rooms, and nothing is measured: a
step is as long as somebody likes. Rooms may lie over each other, then the smaller one is on top. That
is how a corner is cut out of a room, so nobody needs walls to draw an L. A device, the box or an extra
ear stands at a part of the width and of the height of its room, so it stays where it is when the room
is stretched.

**In which room a thing stands is not said here.** That is its place, written down in ``places.json``,
``motion-place.json`` and the book of the ears. A place on the plan holds for the room for which it was
given; when the thing stands in another room by now, it is only somewhere in that one.

**The plan never decides anything.** It shows what the radar says. The one thing that is worked out from
it are the lines that pass through each room (:meth:`Plan.passing`), for "few lines pass here".

``data/state/radio/floor-plan.json``, by the id of the home, because the box is portable::

    {"v": 1, "plans": {"h1a2b3c": {"rev": 14, "at": 1767186000.0,
        "floors": [["f1", "Ground floor"], ["f2", "Upstairs"]],                    the lowest first
        "rooms": {"r0c4d1e": ["f1", 0, 0, 9, 7]},                                  floor, x, y, width, height
        "things": {"02:00:00:00:00:11": ["r0c4d1e", 0.08, 0.3], "box": ["r0c4d1e", 0.62, 0.45]},
        "before": [...]}}}                                       the plan as it was before the last sittings

Pure arithmetic: no files, no clock and no numpy, because the dashboard's process loads this.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field, replace
from itertools import cycle, islice
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from core import device_names
from core.radio import files

FILE, VERSION = "floor-plan", 1            # for box.load and box.store
BOX = "box"                                # the key of the box; an ear is "ear " and its id
SIDE_MIN, SIDE_MAX, FAR = 2, 40, 200       # steps: sides of a room, how far out one may lie
FLOORS_MAX, ROOMS_MAX, THINGS_MAX, PLANS_MAX = 6, 48, 200, 12
NAME_MAX, KEY_MAX = 24, 200                # letters
BEFORE_MAX, SITTING_S = 5, 900.0           # older plans that are kept; a pause so long begins a new one
FEW = 3                                    # fewer lines through a room, and movement there was told in
#                                            4 of 10 seconds instead of 7 or 8 (invented flats, box alone)
_ROOM, _FLOOR = re.compile(r"r[0-9a-f]{1,8}"), re.compile(r"f[1-9][0-9]?")
_NEAR = 1e-9
_TRIES = 20_000                            # exchanges of two rooms while a first plan is laid out, times rooms: 0.2 s at most

NOT_SO = "That does not fit on the plan."
FLOOR_FULL = f"{FLOORS_MAX} floors are the most."
FLOOR_USED = "There are rooms on this floor. Move them first."


class Rect(NamedTuple):
    floor: str
    x: int
    y: int
    w: int
    h: int


class Spot(NamedTuple):
    room: str                              # the room for which this place was given
    u: float                               # 0 the left wall, 1 the right one
    v: float


@dataclass(frozen=True)
class Plan:
    floors: Tuple[Tuple[str, str], ...] = (("f1", "Ground floor"),)
    rooms: Mapping[str, Rect] = field(default_factory=dict)
    things: Mapping[str, Spot] = field(default_factory=dict)
    rev: int = 0
    at: float = 0.0
    before: Tuple["Plan", ...] = ()        # the newest first, and none of them has an own `before`

    # --- changes ------------------------------------------------------------------------
    def changed(self, said: Any, now: float) -> Tuple["Plan", str]:
        """What the page wants: ``{"floors": [[id, name], ...], "rooms": {id: [floor, x, y, w, h] or
        None}, "things": {key: [room, u, v] or None}}``, each only when it is new. All of it is
        done or nothing: the plan, and "" or why not."""
        said = said if isinstance(said, dict) else {}
        floors, rooms, things = self.floors, dict(self.rooms), dict(self.things)
        if "floors" in said:
            floors = _floors(said["floors"])
            if not floors:
                return self, FLOOR_FULL if len(_list(said["floors"])) > FLOORS_MAX else NOT_SO
        for id_, row in _items(said.get("rooms")):
            rect = _rect(row, dict(floors)) if row is not None else None
            if not _ROOM.fullmatch(id_) or row is not None and rect is None:
                return self, NOT_SO
            rooms.pop(id_, None)
            if rect:
                rooms[id_] = rect
        for key, row in _items(said.get("things")):
            spot = _spot(row) if row is not None else None
            if not 0 < len(key) <= KEY_MAX or row is not None and spot is None:
                return self, NOT_SO
            things.pop(key, None)
            if spot:
                things[key] = spot
        if any(r.floor not in dict(floors) for r in rooms.values()):
            return self, FLOOR_USED
        if len(rooms) > ROOMS_MAX or len(things) > THINGS_MAX:
            return self, NOT_SO
        if (floors, rooms, things) == (self.floors, self.rooms, self.things):
            return self, ""
        old = self.before
        if self.rooms and now - self.at > SITTING_S:           # somebody sits down to it again
            old = (replace(self, before=()), *old)[:BEFORE_MAX]
        return Plan(floors, rooms, things, self.rev + 1, now, old), ""

    def back(self, now: float) -> "Plan":
        """As it was before the last sitting. Again: as it was before that."""
        if not self.before:
            return self
        return replace(self.before[0], rev=self.rev + 1, at=now, before=self.before[1:])

    # --- what follows from it --------------------------------------------------------------
    def only(self, alive: Iterable[str]) -> "Plan":
        """The plan as it is shown: without the rooms that are deleted. They stay written down, so a
        room that is brought back lies where it lay."""
        alive = set(alive)
        return replace(self, rooms={k: r for k, r in self.rooms.items() if k in alive})

    def spot(self, key: str, room: str) -> Optional[Spot]:
        """The place of this thing in the room in which it stands now, None: only the room is known."""
        spot = self.things.get(key)
        return spot if spot and spot.room == room else None

    def point(self, key: str, room: str) -> Optional[Tuple[str, float, float]]:
        """Floor, x and y in steps; without an own place the middle of the room. None: the room is
        not on the plan."""
        rect, spot = self.rooms.get(room), self.spot(key, room)
        if rect is None:
            return None
        u, v = (spot.u, spot.v) if spot else (.5, .5)
        return rect.floor, rect.x + u * rect.w, rect.y + v * rect.h

    def on_top(self, floor: str, x: float, y: float) -> str:
        """The room at this place, the smallest one when several lie over each other, "" for none."""
        here = [(r.w * r.h, id_) for id_, r in self.rooms.items() if r.floor == floor
                and r.x <= x <= r.x + r.w and r.y <= y <= r.y + r.h]
        return min(here)[1] if here else ""

    def beside(self, id_: str) -> Set[str]:
        """The rooms that share a piece of wall with this one, or lie over it."""
        a = self.rooms.get(id_)
        return {o for o, b in self.rooms.items() if o != id_ and b.floor == a.floor and touch(a, b)} \
            if a else set()

    def passing(self, lines: Iterable[Tuple[str, str, str, str]]) -> Dict[str, int]:
        """How many lines pass through each room or end in it. A line is the key and the room of the
        device, and the key and the room of who hears it. One between two floors counts in the
        rooms of its two ends only: how it goes through the ceiling nobody has drawn."""
        out = dict.fromkeys(self.rooms, 0)
        for key, room, ear, stands in lines:
            a, b = self.point(key, room), self.point(ear, stands)
            for id_, rect in self.rooms.items():
                if id_ in (room, stands) or a and b and a[0] == b[0] == rect.floor \
                        and _through(a[1:], b[1:], rect):
                    out[id_] += 1
        return out

    def written(self) -> Dict[str, Any]:
        own = {"rev": self.rev, "at": self.at, "floors": [list(f) for f in self.floors],
               "rooms": {k: list(r) for k, r in self.rooms.items()},
               "things": {k: list(s) for k, s in self.things.items()}}
        return {**own, "before": [b.written() for b in self.before]} if self.before else own


class Plans:
    """The plan of every home in which the box has been."""

    def __init__(self, stored: Any = None) -> None:
        table = stored.get("plans") if isinstance(stored, dict) else None
        self._all = {home: _read(said) for home, said in _items(table)[-PLANS_MAX:]}

    def of(self, home: str) -> Plan:
        return self._all.get(home) or Plan()

    def put(self, home: str, plan: Plan) -> None:
        self._all.pop(home, None)
        self._all[home] = plan
        while len(self._all) > PLANS_MAX:
            del self._all[next(iter(self._all))]

    def written(self) -> Dict[str, Any]:
        return {"v": VERSION, "plans": {k: p.written() for k, p in self._all.items()}}


# --- laid out by itself -----------------------------------------------------------------------
SIZES = {"small": (4, 4), "middle": (6, 5), "large": (8, 6), "long": (8, 3)}
_READY = {"living room": "large", "bathroom": "small", "hallway": "long", "stairs": "small",
          "balcony": "long", "garden": "large", "garage": "large", "classroom": "large",
          "lab": "large", "basement": "large", "attic": "large"}


def size_of(name: str, devices: int = 0) -> Tuple[int, int]:
    """Width and height for a new room, by its name."""
    return SIZES[_READY.get(name.casefold(), "large" if devices >= 5 else "middle")]


def laid_out(rooms: Mapping[str, Tuple[int, int]], ways: Iterable[Tuple[str, str]] = ()
             ) -> Dict[str, Tuple[int, int, int, int]]:
    """A first plan: rows of rooms, close together as in a home, in the order in which most rooms that
    follow each other in the walk (``ways``) touch. Which one lies left and which one right nobody
    knows, so the owner moves some of them. Of 4, 6, 8, 10 rooms 0.7, 2.0, 3.5, 5.7 are left to
    move, without the ways 1.1, 2.6, 4.7, 6.6 (invented floors, geometry only)."""
    pairs = {tuple(sorted(p)) for p in ways if p[0] != p[1] and p[0] in rooms and p[1] in rooms}
    many = {r: sum(r in p for p in pairs) for r in rooms}

    def cost(order: Sequence[str]) -> float:
        put = _rows(order, rooms)
        return sum(min(6.0, _apart(put[a], put[b])) for a, b in pairs)
    chain: List[str] = []
    left = sorted(rooms, key=lambda r: (-many[r], r))
    while left:                                        # one beginning: along the ways
        chain.append(next((r for r in left if chain and tuple(sorted((r, chain[-1]))) in pairs),
                          left[0]))
        left.remove(chain[-1])
    best: Tuple[float, List[str]] = (math.inf, chain)
    swaps = [(i, j) for i in range(len(chain)) for j in range(i + 1, len(chain))]
    for order in (chain, sorted(rooms)):
        order, now, idle = list(order), cost(order), 0
        for i, j in islice(cycle(swaps), _TRIES // max(12, len(chain))):
            if idle >= len(swaps) or not now:
                break
            new, idle = list(order), idle + 1
            new[i], new[j] = new[j], new[i]
            if cost(new) < now - _NEAR:
                order, now, idle = new, cost(new), 0
        best = min(best, (now, order), key=lambda b: b[0])
    return _rows(best[1], rooms)


def _rows(order: Sequence[str], size: Mapping[str, Tuple[int, int]]) -> Dict[str, tuple]:
    wide = max(1, math.ceil(math.sqrt(len(order))))
    out, x, y, high = {}, 0, 0, 0
    for i, r in enumerate(order):
        if i and i % wide == 0:
            x, y, high = 0, y + high, 0
        out[r] = (x, y, *size[r])
        x, high = x + size[r][0], max(high, size[r][1])
    return out


def _apart(a: Sequence[int], b: Sequence[int]) -> float:
    """Steps between two rooms, 0 when they share a piece of wall."""
    dx = max(a[0] - b[0] - b[2], b[0] - a[0] - a[2])
    dy = max(a[1] - b[1] - b[3], b[1] - a[1] - a[3])
    return float(max(dx, dy, 0)) if min(dx, dy) < 0 else dx + dy + .5


# --- geometry --------------------------------------------------------------------------------------
def touch(a: Rect, b: Rect) -> bool:
    """Do they share a piece of wall, or lie over each other? A corner is not enough."""
    across = min(a.x + a.w, b.x + b.w) - max(a.x, b.x)
    along = min(a.y + a.h, b.y + b.h) - max(a.y, b.y)
    return across >= 0 and along >= 0 and across + along > 0


def _through(a: Sequence[float], b: Sequence[float], r: Rect) -> bool:
    """Does the straight way from a to b pass through more than a corner of the room? (Liang, Barsky)"""
    begin, end = 0.0, 1.0
    for way, room in ((a[0] - b[0], a[0] - r.x), (b[0] - a[0], r.x + r.w - a[0]),
                      (a[1] - b[1], a[1] - r.y), (b[1] - a[1], r.y + r.h - a[1])):
        if abs(way) < _NEAR:
            if room < 0:
                return False
        elif way < 0:
            begin = max(begin, room / way)
        else:
            end = min(end, room / way)
    return end - begin > .02


# --- from a page or from the card: whatever it is -----------------------------------------------
def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _items(value: Any) -> List[Tuple[str, Any]]:
    return [(k, v) for k, v in value.items() if isinstance(k, str)] if isinstance(value, dict) else []


def _floors(value: Any) -> Tuple[Tuple[str, str], ...]:
    """() when it is no list of floors."""
    out: Dict[str, str] = {}
    for row in _list(value):
        if not (isinstance(row, list) and len(row) == 2 and isinstance(row[0], str)
                and _FLOOR.fullmatch(row[0]) and isinstance(row[1], str) and row[0] not in out):
            return ()
        out[row[0]] = device_names.clean(row[1])[:NAME_MAX].strip() or "Floor"
    return tuple(out.items()) if len(out) <= FLOORS_MAX else ()


def _rect(row: Any, floors: Mapping[str, str]) -> Optional[Rect]:
    if not (isinstance(row, list) and len(row) == 5 and isinstance(row[0], str) and row[0] in floors
            and all(type(n) is int for n in row[1:])):
        return None
    r = Rect(*row)
    good = SIDE_MIN <= r.w <= SIDE_MAX and SIDE_MIN <= r.h <= SIDE_MAX \
        and -FAR <= r.x <= FAR and -FAR <= r.y <= FAR
    return r if good else None


def _spot(row: Any) -> Optional[Spot]:
    if not (isinstance(row, list) and len(row) == 3 and isinstance(row[0], str)
            and _ROOM.fullmatch(row[0])):
        return None
    u, v = (files.number(n) for n in row[1:])
    return Spot(row[0], round(u, 3), round(v, 3)) \
        if u is not None and v is not None and 0 <= u <= 1 and 0 <= v <= 1 else None


def _read(said: Any, whole: bool = True) -> Plan:
    """What makes no sense is left out, the rest stays."""
    said = said if isinstance(said, dict) else {}
    floors = _floors(said.get("floors")) or Plan().floors
    rooms = {k: r for k, row in _items(said.get("rooms"))[:ROOMS_MAX]
             if _ROOM.fullmatch(k) and (r := _rect(row, dict(floors)))}
    things = {k: s for k, row in _items(said.get("things"))[:THINGS_MAX]
              if 0 < len(k) <= KEY_MAX and (s := _spot(row))}
    rev = said.get("rev")
    return Plan(floors, rooms, things, rev if type(rev) is int and rev >= 0 else 0,
                files.number(said.get("at"), 0.0),
                tuple(_read(b, False) for b in _list(said.get("before"))[:BEFORE_MAX]) if whole else ())


__all__ = ["BOX", "FEW", "FILE", "Plan", "Plans", "Rect", "Spot", "laid_out", "size_of", "touch"]
