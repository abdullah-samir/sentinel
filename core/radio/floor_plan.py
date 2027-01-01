# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the plan of the home that the owner puts together from their rooms.

A room is a rectangle on a grid of steps, a floor is a list of such rooms, and nothing is measured: a
step is as long as somebody likes. Rooms may lie over each other, then the smaller one is on top. That
is how a corner is cut out of a room, so nobody needs walls to draw an L. A device, the box or an extra
ear stands at a part of the width and of the height of its room, so it stays where it is when the room
is stretched.

**In which room a thing stands is not said here.** That is its place, written down in ``places.json``,
with the box and in the book of the ears. A place on the plan holds for the room for which it was given;
when the thing stands in another room by now, it is only somewhere in that one.

**The plan never decides anything.** It shows what the radar says. The one thing that is worked out from
it are the lines that pass through each room (:meth:`Plan.passing`), for "few lines pass here".

``data/state/radio/floor-plan.json``, by the id of the home, because the box is portable; the home used
last is the last one::

    {"v": 1, "plans": {"h1a2b3c": {"rev": 14, "at": 1767186000.0,
        "floors": [["f1", "Ground floor"], ["f2", "Upstairs"]],                    the lowest first
        "rooms": {"r0c4d1e": ["f1", 0, 0, 9, 7]},                                  floor, x, y, width, height
        "things": {"02:00:00:00:00:11": ["r0c4d1e", 0.08, 0.3], "box": ["r0c4d1e", 0.62, 0.45]},
        "before": [...],                                       the plan as it was before the last sittings
        "after": [...]}}}                                      ... and what "As it was before" has replaced

A thing goes by the key that its name and its place have, too (``device_names.key_of``); of several entries
that are one device by the first one of them (``core/device_bonds.py``). An extra ear is a device like others.

**It is the work of an evening.** It is on the card before anybody says "saved", an old one can be brought
back, also after a restart, and that can be taken back. Should the card damage the file, the one before it counts
(``floor-plan.last.json``). Nobody else gets it: it is in no public backup, no record, no download and no log.

Everything but the last part is pure arithmetic: no files, no clock and no numpy, because the dashboard's
process loads this.
"""
from __future__ import annotations

import logging
import math
import os
import re
import threading
from dataclasses import dataclass, field, replace
from itertools import cycle, islice
from pathlib import Path
from typing import (Any, Callable, Collection, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence,
                    Set, Tuple)

from core import device_names
from core.radio import files, room_book
from core.radio.room_book import NOT_THERE

log = logging.getLogger("sentinel.radio")

VERSION = 1
BOX = "box"                                # the key of the box
SIDE_MIN, SIDE_MAX, FAR = 2, 40, 200       # steps: sides of a room, how far out one may lie
FLOORS_MAX, ROOMS_MAX, THINGS_MAX = 6, room_book.MOST, 200
PLANS_MAX = room_book.HOMES_MOST           # as many as homes, so none goes while its home is there
NAME_MAX, KEY_MAX = 24, 200                # letters
BEFORE_MAX, SITTING_S = 5, 900.0           # older plans that are kept; a pause so long begins a new sitting
FILE_MAX = 100_000                         # bytes: what is larger is not written on the engine's thread, so
#                                            older plans go first
FEW = 3                                    # fewer lines through a room, and movement there was told in
#                                            4 of 10 seconds instead of 7 or 8 (invented flats, box alone)
_ROOM, _FLOOR = re.compile(r"r[0-9a-f]{1,8}"), re.compile(r"f[1-9][0-9]?")
_NEAR = 1e-9
_TRIES = 6000                              # exchanges of two rooms while a first plan is laid out, times rooms
#                                            and pairs of them: 25 ms at most on this Pi
_PHONE, _FEW_ROOMS = 14, 5                 # so many rooms are laid out no wider than that, so that their
#                                            names can be read on a phone

NOT_SO = "That does not fit on the plan."
FLOOR_FULL = f"{FLOORS_MAX} floors are the most."
FLOOR_USED = "There are rooms on this floor. Move them first."
OTHERS_COUNT = "The plan of that home counts again. The one that was drawn here meanwhile is behind it, under " \
               "\"As it was before\"."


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
    before: Tuple["Plan", ...] = ()        # older ones, the newest first; none of them has an own `before`
    after: Tuple["Plan", ...] = ()         # those that :meth:`back` has replaced, the last one first

    # --- changes ------------------------------------------------------------------------
    def changed(self, said: Any, alive: Collection[str], now: float, anew: bool = False) -> Tuple["Plan", str]:
        """What the page wants: ``{"floors": [[id, name], ...], "rooms": {id: [floor, x, y, w, h] or
        None}, "things": {key: [room, u, v] or None}}``, each only when it is new. All of it is done or
        nothing: the plan, and "" or why not. ``alive``: the rooms that there are now; no other one can be
        put on the plan. ``anew``: somebody sits down to it again, so this one is kept as an older one."""
        said = said if isinstance(said, dict) else {}
        floors, rooms, things = self.floors, dict(self.rooms), dict(self.things)
        if "floors" in said:
            floors = _floors(said["floors"])
            if not floors:
                return self, FLOOR_FULL if len(_list(said["floors"])) > FLOORS_MAX else NOT_SO
        known = dict(floors)
        for id_, row in _items(said.get("rooms")):
            rect = _rect(row, known) if row is not None else None
            if id_ not in alive or row is not None and rect is None:
                return self, NOT_SO if id_ in alive else NOT_THERE
            rooms.pop(id_, None)
            if rect:
                rooms[id_] = rect
        for key, row in _items(said.get("things")):
            spot = _spot(row) if row is not None else None
            if not 0 < len(key) <= KEY_MAX or row is not None and spot is None:
                return self, NOT_SO
            if spot and spot.room not in alive:
                return self, NOT_THERE
            things.pop(key, None)
            if spot:
                things[key] = spot
        if any(r.floor not in known for id_, r in rooms.items() if id_ in alive):
            return self, FLOOR_USED
        # Deleted rooms stay written down, and what stood in them, but nobody is refused for them.
        rooms = _room_for({k: r for k, r in rooms.items() if r.floor in known}, 2 * ROOMS_MAX, alive.__contains__)
        things = _room_for(things, THINGS_MAX, lambda k: things[k].room in alive)
        if sum(id_ in alive for id_ in rooms) > ROOMS_MAX or len(things) > THINGS_MAX:
            return self, NOT_SO
        if (floors, rooms, things) == (self.floors, self.rooms, self.things):
            return self, ""
        # Who goes on from an older plan has put a newer one aside for it: that one is not lost either.
        old = (self.bare(), *self.after, *self.before) if self.after or anew and self.rooms else self.before
        return Plan(floors, rooms, things, self.rev + 1, now, old[:BEFORE_MAX]), ""

    def bare(self) -> "Plan":
        """Without the others that are kept with it."""
        return replace(self, before=(), after=())

    def all(self) -> Tuple["Plan", ...]:
        """With the others that are kept with it, the newest first."""
        return (*reversed(self.after), self.bare(), *self.before)

    def back(self, now: float) -> "Plan":
        """As it was before the last sitting. Again: as it was before that. The same one when there is none."""
        if not self.before:
            return self
        return replace(self.before[0], rev=self.rev + 1, at=now, before=self.before[1:],
                       after=(self.bare(), *self.after))

    def forth(self, now: float) -> "Plan":
        """"Take that back": the plan that :meth:`back` has replaced last."""
        if not self.after:
            return self
        return replace(self.after[0], rev=self.rev + 1, at=now, before=(self.bare(), *self.before),
                       after=self.after[1:])

    def renamed(self, old: str, new: str) -> "Plan":
        """The thing with the key ``old`` has the key ``new`` now, here and on the older ones. Where the new key
        has a place of its own already, that one counts."""
        def moved(plan: "Plan") -> "Plan":
            if old not in plan.things:
                return plan
            things = {new if k == old else k: s for k, s in plan.things.items() if k != old or new not in plan.things}
            return replace(plan, things=things)
        got = replace(moved(self), before=tuple(map(moved, self.before)), after=tuple(map(moved, self.after)))
        return self if got == self else replace(got, rev=self.rev + 1)

    # --- what follows from it --------------------------------------------------------------
    def joined(self, now: Callable[[str], str]) -> "Plan":
        """A room of the plan may have been joined to another one since. When that one is not on the plan, it
        takes the place of the first, with all that stands there. ``now``: the id under which a room is shown."""
        of = {to: id_ for id_ in self.rooms if (to := now(id_)) and to not in self.rooms}
        if not of:
            return self
        to = {id_: new for new, id_ in of.items()}
        return replace(self, rooms={**self.rooms, **{new: self.rooms[id_] for new, id_ in of.items()}},
                       things={k: s._replace(room=to.get(s.room, s.room)) for k, s in self.things.items()})

    def only(self, alive: Collection[str]) -> "Plan":
        """The plan as it is shown: without the rooms that are deleted. They stay written down, so a
        room that is brought back lies where it lay."""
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

    def shown(self) -> Dict[str, Any]:
        return {"rev": self.rev, "floors": [list(f) for f in self.floors],
                "rooms": {k: list(r) for k, r in self.rooms.items()},
                "things": {k: list(s) for k, s in self.things.items()}}

    def written(self) -> Dict[str, Any]:
        return {"at": round(self.at, 1), **self.shown(),
                **{pile: [p.written() for p in plans] for pile in ("before", "after")
                   if (plans := getattr(self, pile))}}


class Plans:
    """The plan of every home in which somebody has drawn one. It is never changed: a change makes another."""

    def __init__(self, stored: Any = None) -> None:
        table = stored.get("plans") if isinstance(stored, dict) and \
            files.number(stored.get("v"), 0) <= VERSION else None
        self._all: Dict[str, Plan] = {home: _read(said) for home, said in _items(table) if isinstance(said, dict)}

    def of(self, home: str) -> Optional[Plan]:
        """None: nobody has drawn one there."""
        return self._all.get(home)

    @property
    def homes(self) -> List[str]:
        """The one used last is the last one."""
        return list(self._all)

    def put(self, home: str, plan: Optional[Plan], homes: Collection[str] = ()) -> "Plans":
        """With this plan of the home, or without any. ``homes``: those that there are. When there are too many
        plans, those go first whose home is gone."""
        out = Plans()
        out._all = {k: p for k, p in self._all.items() if k != home}
        if plan is not None:
            out._all = {**_room_for(out._all, PLANS_MAX - 1, homes.__contains__), home: plan}
            while len(out._all) > PLANS_MAX:
                del out._all[next(iter(out._all))]
        return out

    def renamed(self, old: str, new: str) -> "Plans":
        out = Plans()
        out._all = {k: p.renamed(old, new) for k, p in self._all.items()}
        return self if out._all == self._all else out

    def written(self) -> Dict[str, Any]:
        """Older plans only as long as there is room for them, those of the home used longest ago go first."""
        said = {"v": VERSION, "plans": {k: p.written() for k, p in self._all.items()}}
        left = FILE_MAX - len(files.dumps(said))
        for plan in said["plans"].values():
            while left < 0 and plan.get("before"):
                left += len(files.dumps(plan["before"].pop())) + 1
        return said


def _room_for(table: Mapping[str, Any], most: int, counts: Callable[[str], bool]) -> Dict[str, Any]:
    """Not more than ``most``, as far as that is possible: what does not count goes, the oldest first."""
    over = len(table) - most
    drop = set([k for k in table if not counts(k)][:over]) if over > 0 else ()
    return {k: v for k, v in table.items() if k not in drop}


# --- laid out by itself -----------------------------------------------------------------------
# Two of them side by side are never wider than ``_PHONE``.
SIZES = {"small": (4, 4), "middle": (6, 5), "large": (7, 6), "long": (7, 3)}
_READY = {"living room": "large", "bathroom": "small", "toilet": "small", "hall": "long", "hallway": "long",
          "corridor": "long", "stairs": "small", "balcony": "long", "terrace": "long", "garden": "large",
          "garage": "large", "classroom": "large", "lab": "large", "basement": "large", "attic": "large"}


def size_of(name: str, devices: int = 0) -> Tuple[int, int]:
    """Width and height for a new room, by its name."""
    return SIZES[_READY.get(name.casefold(), "large" if devices >= 5 else "middle")]


def laid_out(rooms: Mapping[str, Tuple[int, int]], ways: Iterable[Tuple[str, str]] = ()
             ) -> Dict[str, Tuple[int, int, int, int]]:
    """A first plan: rows of rooms, close together as in a home and nearly as high as wide. Without a walk in
    the order in which they are given; after one (``ways``: rooms that followed each other in it) in the order
    in which most of those touch. Which one lies left and which one right nobody knows, so the owner moves some
    of them. The same rooms always give the same plan."""
    if not rooms:
        return {}
    order, wide = list(rooms), _width(list(rooms.values()))
    pairs = {tuple(sorted(p)) for p in ways if p[0] != p[1] and p[0] in rooms and p[1] in rooms}
    if not pairs:
        return _rows(order, rooms, wide)
    many = {r: sum(r in p for p in pairs) for r in rooms}

    def cost(order: Sequence[str]) -> float:
        put = _rows(order, rooms, wide)
        return sum(min(6.0, _apart(put[a], put[b])) for a, b in pairs)
    chain: List[str] = []
    left = sorted(order, key=lambda r: -many[r])
    while left:                                        # one beginning: along the ways
        chain.append(next((r for r in left if chain and tuple(sorted((r, chain[-1]))) in pairs),
                          left[0]))
        left.remove(chain[-1])
    best: Tuple[float, List[str]] = (math.inf, chain)
    swaps = [(i, j) for i in range(len(chain)) for j in range(i + 1, len(chain))]
    for start in (chain, order):
        now_, now, idle = list(start), cost(start), 0
        for i, j in islice(cycle(swaps), _TRIES // max(24, len(chain) + len(pairs))):
            if idle >= len(swaps) or not now:
                break
            new, idle = list(now_), idle + 1
            new[i], new[j] = new[j], new[i]
            if cost(new) < now - _NEAR:
                now_, now, idle = new, cost(new), 0
        best = min(best, (now, now_), key=lambda b: b[0])
    return _rows(best[1], rooms, wide)


def _width(sizes: Sequence[Tuple[int, int]]) -> int:
    """How wide the rows may be, so that all of it comes out nearly as high as wide."""
    named, least = dict(enumerate(sizes)), max(w for w, _ in sizes)
    most = _PHONE if len(sizes) <= _FEW_ROOMS else math.ceil(math.sqrt(2 * sum(w * h for w, h in sizes)))

    def longer_side(wide: int) -> int:
        put = _rows(list(named), named, wide).values()
        return max(*(x + w for x, _, w, _ in put), *(y + h for _, y, _, h in put))
    return min(range(least, max(least, most) + 1), key=longer_side)


def _rows(order: Sequence[Any], size: Mapping[Any, Tuple[int, int]], wide: int) -> Dict[Any, tuple]:
    out, x, y, high = {}, 0, 0, 0
    for r in order:
        w, h = size[r]
        if x and x + w > wide:
            x, y, high = 0, y + high, 0
        out[r] = (x, y, w, h)
        x, high = x + w, max(high, h)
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


def _read(said: Mapping[str, Any], whole: bool = True) -> Plan:
    """What makes no sense is left out, the rest stays."""
    floors = _floors(said.get("floors")) or Plan().floors
    rooms = {k: r for k, row in _items(said.get("rooms"))[-2 * ROOMS_MAX:]
             if _ROOM.fullmatch(k) and (r := _rect(row, dict(floors)))}
    things = {k: s for k, row in _items(said.get("things"))[-THINGS_MAX:]
              if 0 < len(k) <= KEY_MAX and (s := _spot(row))}
    rev = said.get("rev")

    def pile(name: str) -> Tuple[Plan, ...]:
        return tuple(_read(p, False) for p in _list(said.get(name))[:BEFORE_MAX] if isinstance(p, dict)) \
            if whole else ()
    return Plan(floors, rooms, things, rev if type(rev) is int and rev >= 0 else 0,
                files.number(said.get("at"), 0.0), pile("before"), pile("after"))


# --- the file ------------------------------------------------------------------------------------------
_lock = threading.RLock()                  # Assets writes on a thread of its own when a key changes
_known: Dict[str, Tuple[tuple, Plans, bool]] = {}      # ... and whether the file itself could be read


def path(config) -> Path:
    return files.folder(config) / "floor-plan.json"


def last_path(config) -> Path:
    """The file as it was before its last change."""
    return path(config).with_name("floor-plan.last.json")


def load(config) -> Plans:
    """Never raises. The same object until the file is another one: this is asked for every second."""
    file = path(config)
    mark, where = files.stamp(file), str(file)
    if where not in _known or _known[where][0] != mark:
        said = files.read_json(file)
        good = isinstance(said, dict) and files.number(said.get("v"), 0) <= VERSION
        _known[where] = mark, Plans(said if good else files.read_json(last_path(config))), good
    return _known[where][1]


def change(config, how: Callable[[Plans], Plans]) -> Plans:
    """The one way to write it: ``how`` gets what is there and gives what shall be there. ``OSError`` when it
    could not be saved; then nothing has changed."""
    with _lock:
        old = load(config)
        new = how(old)
        if new is not old:
            file = path(config)
            if _known[str(file)][2]:
                _stays(file, last_path(config))
            files.keep(file, new.written())
        return new


def _stays(file: Path, last: Path) -> None:
    """The present file gets a second name, under which it is still there when the next one has taken its place. That
    costs nothing, because nothing is copied, and the two lie in different places of the card."""
    between = last.with_suffix(".tmp")
    try:
        files.unlink(between)
        os.link(file, between)
        os.replace(between, last)
    except OSError:
        pass                                           # not on this card: then there is only the one
    files.unlink(between)                              # still there when it was the same file already


def home_moved(config, old: str, new: str) -> str:
    """The home ``old`` turned out to be the known one ``new``. Its plan goes there when that one has none. Else
    the plan of the known home counts, and the other one is kept behind it as the oldest. "" or a sentence for
    the page. ``OSError`` as :func:`change`."""
    says = ""

    def how(plans: Plans) -> Plans:
        nonlocal says
        made, there = plans.of(old), plans.of(new)
        if made is None or old == new:
            return plans
        if there is None:
            there = made
        elif not there.rooms:                          # somebody has cleared it: what is behind it is kept
            there = replace(made, before=(*made.before, *(p for p in there.all() if p.rooms))[:BEFORE_MAX])
        elif made.rooms:
            says = OTHERS_COUNT
            there = replace(there, rev=there.rev + 1, before=(*there.before[:BEFORE_MAX - 1], made.bare()))
        return plans.put(old, None).put(new, there)
    change(config, how)
    return says


def home_apart(config, old: str, new: str) -> None:
    """"It is the same home" was wrong: ``new`` is a place of its own again. What somebody has drawn there goes along:
    :func:`home_moved` had given it to ``old`` or put it behind the plan there, and since then somebody may have
    gone back to it. The rest stays. ``OSError`` as :func:`change`."""
    book = room_book.load(config)
    nets = next((h.nets for h in book.homes if h.id == new), ())
    # Where a room was made says it, not where it is now: some of them stay joined to those of the other home.
    ours = {r.id for r in book.rooms                                       # J: ``Room.net`` comes with part R
            if (net in nets if (net := getattr(r, "net", "")) else r.home == new)}

    def drawn_there(plan: Plan) -> bool:
        return 2 * sum(r in ours for r in plan.rooms) > len(plan.rooms)

    def how(plans: Plans) -> Plans:
        there = plans.of(old)
        if there is None or plans.of(new):
            return plans
        go, stay = [], []
        for plan in there.all():
            (go if drawn_there(plan) else stay).append(plan)

        def pile(some: List[Plan]) -> Optional[Plan]:
            """The one that counted until now, or the newest one, with the others behind it."""
            if not any(p.rooms for p in some):
                return None
            i = some.index(there.bare()) if there.bare() in some else 0
            return replace(some[i], rev=there.rev + 1, before=tuple(some[i + 1:]), after=tuple(reversed(some[:i])))
        return plans.put(old, pile(stay)).put(new, pile(go)) if go else plans
    change(config, how)


def home_gone(config, home: str) -> None:
    """The home was forgotten with all that is in it. ``OSError`` as :func:`change`."""
    change(config, lambda plans: plans.put(home, None) if plans.of(home) else plans)
    files.unlink(last_path(config))                    # it is still in there


def key_moved(config, old: str, new: str) -> None:
    """A device that was known by its network address has shown its hardware address: called beside
    ``places.move``, for each one. Never raises."""
    try:
        change(config, lambda plans: plans.renamed(str(old).lower(), str(new).lower()))
    except OSError as why:
        log.warning("a device could not keep its place on the plan: %s", why)


__all__ = ["BEFORE_MAX", "BOX", "FEW", "FLOOR_FULL", "FLOOR_USED", "NOT_SO", "Plan", "Plans", "Rect", "SITTING_S",
           "Spot", "change", "home_apart", "home_gone", "home_moved", "key_moved", "laid_out", "last_path", "load",
           "path", "size_of", "touch"]
