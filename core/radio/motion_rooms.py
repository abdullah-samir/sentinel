# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: in which room does something move? Without a plan of the home.

A line is loud when somebody moves near it. How loud depends on the device, its place and the walls,
and nobody knows that beforehand; so each line is measured against what is *usual* on it. The lines
that are louder than usual at the same time point to a room, in two ways:

* **The places of the devices.** Who has written down in which rooms the devices and the box stand
  has said enough for a first guess: a line with both ends in a room is expected to be loud there, one
  with a single end in it half as much.
* **A walk with taps.** Somebody walks through the rooms and taps each on entering. Then it is known
  what the lines really do there, walls and echoes included, and that replaces the first guess little
  by little.

Both are the same comparison: how well does the pattern of the lines now go together with that of
each room? It is kept from look to look, because nobody changes the room every second.

**It is not believed because it can calculate.** Every visit of the walk is judged by a model that was
made without the whole round to which it belongs. Only when that was right often enough, and clearly
more often than somebody who always names the same room, is a room ever named, and only while the
model is as sure as it was then. Without a walk, or when the examination fails, the answer is None:
not sure. One ear alone often fails; that is what the examination is for.

**More ears.** Extra ears in other rooms (``outposts.py``) hear the same devices, and each of these
ways is a line of its own here. The same looks of the walk are then judged twice, with all lines and
with those of the box alone (``Proof.alone``), so that anybody can see what the ears are good for.
An ear may fall silent, or stand elsewhere than on the walk (``Rooms.rest``): then the walk is judged
once more by the lines that are left, and only what they have shown is believed. An ear that came after
the walk says nothing until the next one.

**A room is an id** here, as it was written down when something was learned in it (``room_book.py``).
What has become of it since, a new name, a deletion, a join, is no reason to learn or to examine
anything anew: ``Rooms.into`` says it, and only what is said goes through it.

**What takes long is done beside.** The model and its examination take some tenths of a second on this
Pi, after a long walk and with several ears. So ``Rooms`` may be given somebody who does such work on
a thread of its own (``run``). It works on copies, and what comes back is finished and only exchanged;
until then the old answer is gone (``Rooms.busy``) and no room is named.

Pure arithmetic: no files, no clock of its own, and no numpy, because the dashboard's process loads
this. Only devices that stand somewhere may be handed in: a phone would teach where the phone is.
"""
from __future__ import annotations

import copy
import math
import operator
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import (Any, Callable, Collection, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple,
                    Optional, Sequence, Set, Tuple)

from core import device_names
from core.radio import files
from core.radio.motion_map import is_stranger
from core.radio.places import same_room

try:
    from core.radio.motion_lit import USUAL, temper
except ImportError:                        # part L is not joined yet
    USUAL = 3.0

    def temper(looks: Iterable[Tuple[str, Mapping[str, float]]]) -> float:
        return USUAL

BOX = "box"                                # the ear that there is always
FIVE = "5 "                                # before the ident of a device that is heard on 5 GHz now:
#                                            the same device, but there it teaches another pattern
STAY_S = 8.0                               # somebody stays about so long in a room at least
LOOK_S = 2.0                               # seconds between two looks that say something new: each
#                                            is made of the waves of the last 2.5
EARLY_S = .5                               # a second comes a little early or late
HOLE_S = 60.0                              # after so long nothing is left of what was before
TAP_S = 2.0                                # so long before and after a tap nobody is sure who is
#                                            where
LITTLE = 4                                 # so many looks in a room count as much as the first guess
SPREAD_MIN = 1.0                           # dB: no line is steadier than that
GUESS, TAUGHT = 2.0, 1.5                   # how much one look says, by the places alone and after a
#                                            walk. Both tried in invented flats only
ROUND_OFF = .02                            # a room whose pattern is flat says nothing, not much
WANDERS, WANDERS_MIN = .6, .3              # variance of a line within one room, in units of its spread:
#                                            so long nothing is known, and no line is steadier
TOGETHER = 4.0                             # variance of what all lines do together
ROOMS_MIN, ROOMS_MAX = 2, 12               # of one walk
VISITS, VISITS_MIN = 3, 2                  # of each room: wanted, and the least
VISIT_LOOKS = 2                            # a shorter visit is none
SHORT_S = 8.0                              # who was so long in a room expects that it counted
LOOKS_MAX, LINES_MAX = 2000, 256           # that are stored; lines of one look
NUMBERS_MAX = 60_000                       # ... in all of them: thirty lines in each look
FOLDS = 8                                  # so many models judge at most. With more rounds each of
#                                            them leaves out several that follow each other
LIMITS = (.5, .6, .7, .8, .9, .95, .98)    # how sure it must be before it names a room
RIGHT, OF_MIN = .7, 10                     # then it was right so often, in so many looks at least
CLEARLY, VISITS_OF = 1.645, 5              # sigmas (one side), in so many visits at least. Five
#                                            limits are tried, so one alone must do better than 9 of
#                                            10. With lines that say nothing 1 walk of 8 still passed
#                                            (invented, 2 rooms; 1 of 11 with 3), before 1 of 5
DB_MIN, DB_MAX = -120.0, 60.0              # what a stored number may be
_AT_EAR = re.compile(r"^e\S+ ")            # no ident has a space
CUTS_MAX, PROOFS_MAX = 64, 32              # so many sets of lines a model has ready at once, and so many sets
#                                            of ears are examined
# The sum of the products of two rows. Python 3.12 brought one that is quicker still.
_dot = getattr(math, "sumprod", None) or (lambda p, q: sum(map(operator.mul, p, q)))


def at_ear(ear: str, ident: str) -> str:
    """What the line of this device to an extra ear is called. ``ear``: its name in the book of the
    ears, because its letter can be given to another one."""
    return f"e{str(ear).replace(' ', '')} {ident}"


@lru_cache(4096)                           # the same lines every second
def plain(line: str) -> str:
    """The ident of the device, whoever hears it on whichever band."""
    return _AT_EAR.sub("", line.removeprefix(FIVE), count=1)


@lru_cache(4096)
def _stands(line: str) -> bool:
    """May this line say something about rooms? Not that of a light: tomorrow it is somebody else."""
    return bool(line) and not is_stranger(plain(line))


@dataclass(frozen=True)
class Level:
    """One line in one second, all in dB beside its whole wave."""
    shift: Optional[float]                 # how much changed; None: too few waves
    floor: Optional[float] = None          # less than that this line cannot show
    usual: Optional[float] = None          # the middle of it while something moves; None: not known
    spread: Optional[float] = None         # ... and how far it lies from that
    ear: str = BOX                         # who hears it

    @property
    def much(self) -> Optional[float]:
        """The shift, and not less than can be measured."""
        if self.shift is None or self.floor is None:
            return self.shift
        return max(self.shift, self.floor)


@dataclass(frozen=True)
class Guess:
    room: str
    sure: float                            # 0 to 1
    second: str = ""                       # the next likely one
    second_sure: float = 0.0


@dataclass(frozen=True)
class Proof:
    """What the walk has shown."""
    right: int                             # looks in which the likeliest room was the true one ...
    of: int                                # ... of so many
    always: int                            # so many would be right by always naming ...
    always_room: str                       # ... this room, the best one for that
    limit: Optional[float]                 # it speaks from here on; None: never
    speaks: int                            # looks of the walk in which it would have spoken ...
    speaks_right: int                      # ... and was right
    by_room: Dict[str, Tuple[int, int]]    # right, of
    when: float = 0.0                      # epoch, 0: not told
    limits: Tuple[Tuple[float, int, int], ...] = ()                # each limit: spoke, was right
    visits: int = 0                        # stays in a room, of all walks
    alone: Optional["Proof"] = None        # the same looks with the lines of the box only; None: no
    #                                        extra ear took part
    looks: Tuple[Tuple[str, Dict[str, float]], ...] = field(default=(), compare=False, repr=False)
    #                                        where he was, and all chances then
    told: Dict[str, Tuple[int, int]] = field(default_factory=dict) # room -> so often it was the
    #                                        likeliest, and so often rightly

    @property
    def passed(self) -> bool:
        return self.limit is not None

    def said_as(self, into: Mapping[str, str]) -> "Proof":
        """The same examination for rooms that were deleted ("") or joined to others since. What was
        learned and the limit stay as they are: only what is said has changed."""
        if not any(k != v for k, v in into.items()):
            return self
        seen = [(into.get(here, here), likeliest(merged(chances, into))[0])
                for here, chances in self.looks]
        seen = [x for x in seen if x[0]]                           # nobody asks for the others
        of, told = Counter(here for here, _ in seen), Counter(top for _, top in seen if top)
        right = Counter(here for here, top in seen if here == top)
        if len(of) < ROOMS_MIN:
            return replace(self, limit=None, right=sum(right.values()), of=len(seen), told={},
                           by_room={r: (right[r], n) for r, n in sorted(of.items())})
        always_room, always = max(sorted(of.items()), key=lambda c: c[1])
        return replace(self, right=sum(right.values()), of=len(seen), always=always,
                       always_room=always_room,
                       by_room={r: (right[r], n) for r, n in sorted(of.items())},
                       told={r: (n, right[r]) for r, n in sorted(told.items())},
                       alone=self.alone and self.alone.said_as(into))


def merged(chances: Mapping[str, float], into: Mapping[str, str]) -> Dict[str, float]:
    """The chances of the rooms as they are now. Those of the deleted ones stay, under ""."""
    out: Dict[str, float] = {}
    for room, p in chances.items():
        now = into.get(room, room)
        out[now] = out.get(now, 0.0) + p
    return out


def likeliest(chances: Mapping[str, float]) -> Tuple[str, float]:
    return min(chances.items(), key=lambda x: (-x[1], x[0])) if chances else ("", 0.0)


class Look(NamedTuple):
    """One example: where he was, and how loud each line was."""
    round: int
    visit: int
    room: str
    much: Dict[str, float]


# --------------------------------------------------------------------------- #
# what each room does to the lines
# --------------------------------------------------------------------------- #
class Places(NamedTuple):
    """What the owner has said."""
    homes: Mapping[str, str]               # line -> room of its device, "" not given
    hears: Mapping[str, str]               # line -> ear
    ears: Mapping[str, str]                # ear -> room, "" not given

    def rooms(self) -> Set[str]:
        """All rooms with a device or an ear."""
        return {r for r in (*self.homes.values(), *self.ears.values()) if r}

    def share(self, line: str, room: str) -> Optional[float]:
        """How much of the line lies in this room: 1, a half or nothing. None: nobody knows."""
        home = self.homes.get(line)
        if not home:
            return None
        return .5 * (home == room) + .5 * (self.ears.get(self.hears.get(line, BOX)) == room)


class Sums:
    """Of every line in every room: in how many looks it was heard, the sum of its numbers and that of their
    squares. A model needs no more of the looks, so the examination goes through them once, and not once more
    for each of its models."""

    def __init__(self, looks: Iterable[Look] = ()) -> None:
        said: Dict[str, Dict[str, List[float]]] = {}
        for x in looks:
            of = said.setdefault(x.room, {})
            for k, v in x.much.items():
                if k in of:
                    of[k].append(v)
                else:
                    of[k] = [v]
        self.of: Dict[str, Dict[str, Tuple[float, float, float]]] = {
            room: {k: (len(v), sum(v), _dot(v, v)) for k, v in of.items()} for room, of in said.items()}

    @classmethod
    def together(cls, parts: Iterable["Sums"]) -> "Sums":
        out = cls()
        for part in parts:
            for room, lines in part.of.items():
                of = out.of.setdefault(room, {})
                for k, (n, whole, squares) in lines.items():
                    a, b, c = of.get(k, (0, 0.0, 0.0))
                    of[k] = a + n, b + whole, c + squares
        return out

    def usual(self) -> Tuple[Dict[str, float], Dict[str, float]]:
        """Middle and spread of each line over the walk. Every room counts alike, however long he was
        there."""
        lines: Dict[str, List[Tuple[float, float, float]]] = {}
        for of in self.of.values():
            for k, x in of.items():
                lines.setdefault(k, []).append(x)
        middle, spread = {}, {}
        for k, each in lines.items():
            m = middle[k] = sum(whole / n for n, whole, _ in each) / len(each)
            size = sum((squares - 2 * m * whole) / n + m * m for n, whole, squares in each) / len(each)
            spread[k] = max(SPREAD_MIN, math.sqrt(max(0.0, size)))
        return middle, spread


class _Cut(NamedTuple):
    """What a model needs to judge a look with just these lines."""
    counts: List[float]                    # the weight of each line
    whole: float
    rows: List[Tuple[List[float], float, float]]               # for each room: weight times pattern, line by
    #                                        line; the sum of these; the sum of weight times pattern squared


class Model:
    """The expected pattern of every room, from the places and from the examples.

    Before a walk only the *form* of the pattern is known (which lines should be louder than others), so a
    room is as good as its form goes together with the lines now. After a walk it is also known how much each
    line wanders while somebody stays in one room. Then every line counts by what it has proven: the more
    steadily it says the same in a room, the more it counts, and one that says anything everywhere counts for
    little (Gauss, each line by itself). What all lines do together is taken out with the same weights: a loud
    second is loud on all lines."""

    def __init__(self, looks: Sequence[Look], places: Places, rooms: Iterable[str],
                 sums: Optional[Sums] = None) -> None:
        """``sums``: of these looks, when somebody has them already."""
        self.rooms = sorted(rooms)
        self.trust = TAUGHT if looks else GUESS
        sums = Sums(looks) if sums is None else sums
        self.middle, self.spread = sums.usual()
        self._cuts: Dict[Tuple[str, ...], _Cut] = {}
        self._of: Dict[str, Dict[str, float]] = {}             # room -> line -> how loud it is there
        self._first: Dict[str, float] = {}                     # room -> middle of the first guess
        lines = {*self.middle, *(k for k, home in places.homes.items() if home)}
        for room in self.rooms:
            share = {k: v for k in lines if (v := places.share(k, room)) is not None}
            # Beside the middle of the lines of the walk: another one must not move their pattern.
            some = [v for k, v in share.items() if not self.middle or k in self.middle]
            middle = self._first[room] = sum(some) / len(some) if some else 0.0
            of, there = self._of.setdefault(room, {}), sums.of.get(room, {})
            for k in lines:
                n, z, _ = self._in_spreads(k, *there[k]) if k in there else (0, 0.0, 0.0)
                first = share[k] - middle if k in share else 0.0
                of[k] = (z + LITTLE * first) / (n + LITTLE)
        self._wanders = self._wander(sums, lines) if looks else {}

    def _wander(self, sums: Sums, lines: Iterable[str]) -> Dict[str, float]:
        """How much each line wanders while he stays in one room: the variance around the pattern of that
        room, in units of the line's spread over the walk."""
        size, many = dict.fromkeys(lines, 0.0), dict.fromkeys(lines, 0)
        for room, of in sums.of.items():
            for k, x in of.items():
                n, z, squares = self._in_spreads(k, *x)
                p = self._of[room][k]
                size[k] += max(0.0, squares - 2 * p * z + n * p * p)
                many[k] += n
        return {k: max(WANDERS_MIN, (size[k] + LITTLE * WANDERS) / (many[k] + LITTLE)) for k in size}

    def _in_spreads(self, line: str, n: float, whole: float, squares: float
                    ) -> Tuple[float, float, float]:
        """The same sums, counted from the middle of the line and in its spread."""
        m, s = self.middle[line], self.spread[line]
        return n, (whole - n * m) / s, (squares - 2 * m * whole + n * m * m) / (s * s)

    def place(self, line: str, places: Places) -> None:
        """This line was not there on the walk, so only the places say something of it. It changes nothing for
        the others, and is no reason to examine anything."""
        self._cuts.clear()
        for room, of in self._of.items():
            share = places.share(line, room)
            if share is None:
                of.pop(line, None)
            else:
                of[line] = share - self._first[room]
        if places.homes.get(line):
            self._wanders[line] = WANDERS
        else:
            self._wanders.pop(line, None)

    def beside(self, line: str, much: float, level: Optional[Level] = None) -> Optional[float]:
        """How much louder than usual a line is, in its own spread. What is usual the walk has shown,
        in which every room had its turn; of other lines the radar's memory knows it."""
        if line in self.middle:
            return (much - self.middle[line]) / self.spread[line]
        if level is None or level.usual is None:
            return None
        return (much - level.usual) / max(SPREAD_MIN, level.spread or 0.0)

    def all_beside(self, much: Mapping[str, float]) -> Dict[str, float]:
        """The same for all lines of a look at once. A line that the walk does not know here is left out."""
        middle, spread = self.middle, self.spread
        return {k: (v - middle[k]) / spread[k] for k, v in much.items() if k in middle}

    def scores(self, now: Mapping[str, Optional[float]]) -> List[float]:
        """How well the lines go together with the pattern of each room."""
        some = next(iter(self._of.values()), {})
        z = {k: v for k, v in now.items() if v is not None and k in some}
        if len(z) < 2:
            return [0.0] * len(self.rooms)
        return self._taught(z) if self._wanders else self._guessed(_beside(z))

    def _taught(self, z: Mapping[str, float]) -> List[float]:
        """The logarithm of the chance of these lines in each room, but for what is the same in all. With w the
        weight of a line and e how far it is from the pattern of the room:
        (sum(w e) ** 2 / whole - sum(w e e)) / 2, where the first part is what all lines do together. Multiplied
        out, so that only one product of two rows is left for each room."""
        lines = tuple(z)
        cut, v = self._cuts.get(lines) or self._cut(lines), list(z.values())
        some, squares = _dot(cut.counts, v), _dot(cut.counts, [x * x for x in v])
        return [((some - off) ** 2 / cut.whole - (squares - 2 * _dot(row, v) + size)) / 2
                for row, off, size in cut.rows]

    def _cut(self, lines: Tuple[str, ...]) -> _Cut:
        if len(self._cuts) >= CUTS_MAX:
            self._cuts.clear()
        counts, rows = [1 / self._wanders[k] for k in lines], []
        for room in self.rooms:
            of = [self._of[room][k] for k in lines]
            row = [w * p for w, p in zip(counts, of)]
            rows.append((row, sum(row), _dot(row, of)))
        self._cuts[lines] = _Cut(counts, sum(counts) + 1 / TOGETHER, rows)
        return self._cuts[lines]

    def _guessed(self, z: Mapping[str, float]) -> List[float]:
        out = []
        for room in self.rooms:
            of = self._of[room]
            expected = [of[k] for k in z]
            middle = sum(expected) / len(expected)
            size = sum((q - middle) ** 2 for q in expected)
            out.append(sum(q * v for q, v in zip(expected, z.values()))
                       / math.sqrt(size + ROUND_OFF * len(z)))
        return out


def _beside(values: Mapping[str, Optional[float]]) -> Dict[str, float]:
    """Those that are known, less their mean: a loud second is loud on all lines."""
    known = {k: v for k, v in values.items() if v is not None}
    middle = sum(known.values()) / len(known) if known else 0.0
    return {k: v - middle for k, v in known.items()}


class Track:
    """The chances of all rooms, from look to look."""

    def __init__(self, many: int) -> None:
        self.p = [1 / many] * many if many else []

    def go(self, seconds: float) -> None:
        """Time has passed: he may have gone somewhere else."""
        many = len(self.p)
        if many > 1:
            gone = 1 - math.exp(-max(0.0, seconds) / STAY_S)
            self.p = [(1 - gone) * p + gone * (1 - p) / (many - 1) for p in self.p]

    def see(self, scores: Sequence[float], trust: float) -> None:
        if not scores:
            return
        top = max(scores)
        p = [a * math.exp(trust * (s - top)) for a, s in zip(self.p, scores)]
        whole = sum(p)
        self.p = [a / whole for a in p]


# --------------------------------------------------------------------------- #
# the examination
# --------------------------------------------------------------------------- #
def examine(looks: Sequence[Look], places: Places, rooms: Iterable[str], when: float = 0.0
            ) -> Optional[Proof]:
    """Every visit is judged by a model that knows nothing of its whole round. None: there is
    nothing to judge. A room in which nobody walked is never named, so it is not judged as sure."""
    rooms, rounds = sorted(rooms), sorted({x.round for x in looks})
    walked = {x.room for x in looks}
    if len(walked) < ROOMS_MIN or len(rounds) < 2:
        return None
    many = min(FOLDS, len(rounds))
    fold = {r: i * many // len(rounds) for i, r in enumerate(rounds)}
    parts = [Sums(x for x in looks if fold[x.round] == i) for i in range(many)]
    models = [Model([x for x in looks if fold[x.round] != i], places, rooms,
                    Sums.together(part for j, part in enumerate(parts) if j != i)) for i in range(many)]
    track, before, judged, chances = Track(len(rooms)), None, [], []
    for x in looks:
        model = models[fold[x.round]]
        track.go(LOOK_S if x.visit == before else LOOK_S + 2 * TAP_S)
        track.see(model.scores(model.all_beside(x.much)), model.trust)
        best = max(range(len(rooms)), key=track.p.__getitem__)
        judged.append((x.visit, x.room, track.p[best] if rooms[best] in walked else 0.0,
                       rooms[best] == x.room))
        chances.append((x.room, dict(zip(rooms, track.p))))
        before = x.visit
    count = Counter(x.room for x in looks)
    always_room, always = max(sorted(count.items()), key=lambda c: c[1])
    limits = tuple((limit, sum(sure >= limit for _, _, sure, _ in judged),
                    sum(sure >= limit and good for _, _, sure, good in judged))
                   for limit in LIMITS)
    chosen = next((x for x in limits if x[1] >= OF_MIN and x[2] >= RIGHT * x[1]
                   and _better(judged, x[0], always / len(looks))), (None, 0, 0))
    return Proof(sum(good for *_, good in judged), len(looks), always, always_room, *chosen,
                 {room: (sum(good for _, r, _, good in judged if r == room), n)
                  for room, n in sorted(count.items())}, when, limits, len({x.visit for x in looks}),
                 None, tuple(chances), _told(chances))


def _told(chances: Sequence[Tuple[str, Dict[str, float]]]) -> Dict[str, Tuple[int, int]]:
    tops = [(here, likeliest(p)[0]) for here, p in chances]
    many, right = Counter(top for _, top in tops), Counter(top for here, top in tops if here == top)
    return {room: (n, right[room]) for room, n in sorted(many.items())}


def only(looks: Sequence[Look], hears: Mapping[str, str], ears: Iterable[str]) -> List[Look]:
    """The same looks, with the lines of these ears only."""
    ears = set(ears)
    keep = {k for x in looks for k in x.much if hears.get(k, BOX) in ears}
    return [x._replace(much={k: v for k, v in x.much.items() if k in keep}) for x in looks]


def _better(judged: Sequence[Tuple[int, str, float, bool]], limit: float, always: float) -> bool:
    """Is it clearly more often right than somebody who always names the same room? The looks of one
    visit are right or wrong together, so the visits are what is counted, not the looks. A few
    visits that are all right are never less uncertain than those of somebody who guesses."""
    more: Dict[int, float] = {}
    looks: Counter = Counter()
    for visit, _, sure, good in judged:
        if sure >= limit:
            more[visit] = more.get(visit, 0.0) + good - always
            looks[visit] += 1
    n = len(more)
    if n < VISITS_OF:
        return False
    whole = sum(more.values())
    free = n - 1
    noise = math.sqrt(sum((x - whole / n) ** 2 for x in more.values()) * n / free)
    noise *= 1 + .66 / free + .74 / free ** 2                      # Student's t, nearly
    guessed = math.sqrt(always * (1 - always) * sum(x * x for x in looks.values()))
    return whole > CLEARLY * max(noise, guessed)


# --------------------------------------------------------------------------- #
# the walk
# --------------------------------------------------------------------------- #
class Spent(NamedTuple):
    """One stay in a room, by its seconds. ``visit``: its number among the looks, 0 when it taught nothing."""
    visit: int
    room: str
    seconds: int
    told: int                              # ... in which movement was told


@dataclass
class _Visit:
    room: str
    begun: float
    looks: List[Tuple[float, Dict[str, float]]] = field(default_factory=list)
    open: bool = True
    paused: bool = False                   # not ended by going into the next room
    seconds: List[Tuple[float, bool]] = field(default_factory=list)            # was movement told then?

    def end(self, at: float, paused: bool) -> None:
        self.looks = [x for x in self.looks if x[0] <= at - TAP_S]
        self.seconds = [x for x in self.seconds if x[0] <= at - TAP_S]
        self.open, self.paused = False, paused


class _Walk:
    """``before``, ``spent``: what there is already of a walk that was interrupted and goes on now."""

    def __init__(self, rooms: Sequence[str], before: Sequence[Look] = (), spent: Sequence[Spent] = ()
                 ) -> None:
        self.rooms, self.taps = list(rooms), []
        self.before, self.spent = list(before), list(spent)
        self.lines = {k for x in self.before for k in x.much}      # that have taught something on it
        self.carried: Set[str] = set()     # those that somebody carried about meanwhile
        self._been = Counter(room for room, _ in {(x.room, x.visit) for x in self.before})

    def copy(self, at: Optional[float] = None) -> "_Walk":
        """For work beside the engine: a visit that has ended is never changed again. ``at``: the one that goes on
        now ends then, in the copy; else it is left out."""
        out = _Walk(self.rooms, self.before, self.spent)
        out.taps = [x for x in self.taps if not x.open]
        out.lines, out.carried = set(self.lines), set(self.carried)
        if self.here is not None and at is not None:
            here = replace(self.here)
            here.end(at, paused=True)
            out.taps.append(here)
        return out

    @property
    def here(self) -> Optional[_Visit]:
        """The visit that goes on now."""
        return self.taps[-1] if self.taps and self.taps[-1].open else None

    @property
    def ended(self) -> int:
        """So many visits have ended. Another number: there is something new to keep."""
        return sum(not x.open for x in self.taps)

    def second(self, at: float, moves: bool, much: Mapping[str, float]) -> None:
        """One more second. Beside a tap nobody is sure who is where, so nothing counts there."""
        here = self.here
        if here is None or at < here.begun + TAP_S:
            return
        here.seconds.append((at, moves))
        if not moves or len(much) < 2 or here.looks and at - here.looks[-1][0] < LOOK_S - EARLY_S \
                or sum(len(x.looks) for x in self.taps) + len(self.before) >= LOOKS_MAX:
            return
        here.looks.append((at, {k: round(v, 1) for k, v in list(much.items())[:LINES_MAX]}))
        self.lines.update(here.looks[-1][1])

    def visits(self) -> List[List[_Visit]]:
        """Finished stays in one room, each of one or more pieces: a pause does not make two of
        one, and neither does a tap by mistake that was put right at once."""
        out: List[List[_Visit]] = []
        for x in self.taps:
            if x.open or not x.looks:
                continue
            if out and out[-1][0].room != x.room and _looks(out[-1]) < VISIT_LOOKS:
                out.pop()
            if out and out[-1][0].room == x.room:
                out[-1].append(x)
            else:
                out.append([x])
        return [v for v in out if _looks(v) >= VISIT_LOOKS]

    def count(self) -> Dict[str, int]:
        done = Counter(v[0].room for v in self.visits())
        return {room: self._been[room] + done[room] for room in self.rooms}

    def taught(self, round_: int, visit: int, rooms: Collection[str]) -> Tuple[List[Look], List[Spent]]:
        """All looks in these rooms, and the seconds in every room, also where too little was noticed to learn
        from. ``round_``, ``visit``: the first numbers that are free. A round ends when he comes into a room
        a second time, so it is one piece of time with every room in it once at most."""
        some = [x for x in self.before if x.room in rooms]
        rounds = {n: round_ + i for i, n in enumerate(sorted({x.round for x in some}))}
        been = {n: visit + i for i, n in enumerate(sorted({x.visit for x in some}))}
        out = [Look(rounds[x.round], been[x.visit], x.room, x.much) for x in some]
        spent = [x._replace(visit=been.get(x.visit, 0)) for x in self.spent]
        round_, visit, seen, counted = round_ + len(rounds), visit + len(been), set(), set()
        for v in self.visits():
            room = v[0].room
            if room not in rooms:
                continue
            if room in seen:
                round_, seen = round_ + 1, set()
            seen.add(room)
            out += [Look(round_, visit, room, much) for piece in v for _, much in piece.looks]
            spent.append(_spent(visit, v))
            counted.update(map(id, v))
            visit += 1
        spent += [x for piece in self.taps if not piece.open and id(piece) not in counted
                  and (x := _spent(0, [piece])).seconds >= SHORT_S - 2 * TAP_S]
        return [y for x in out if len((y := _without(x, self.carried)).much) > 1], spent


def _looks(visit: Sequence[_Visit]) -> int:
    return sum(len(piece.looks) for piece in visit)


def _spent(number: int, visit: Sequence[_Visit]) -> Spent:
    told = [moves for piece in visit for _, moves in piece.seconds]
    return Spent(number, visit[0].room, len(told), sum(told))


def _without(look: Look, lines: Collection[str]) -> Look:
    """The look without these lines; the same one when it has none of them."""
    return look if not lines or lines.isdisjoint(look.much) else \
        look._replace(much={k: v for k, v in look.much.items() if k not in lines})


FEW_ROOMS = f"Choose at least {ROOMS_MIN} rooms."
MANY_ROOMS = f"Choose at most {ROOMS_MAX} rooms."
NO_WALK = "No walk is going on."


def missing(count: Mapping[str, int], name: Callable[[str], str] = str) -> str:
    """What is still missing until a walk with so many visits of each room can be examined, "" for nothing."""
    once = [room for room, n in count.items() if 0 < n < VISITS_MIN]
    if not once and sum(n >= VISITS_MIN for n in count.values()) >= ROOMS_MIN:
        return ""
    return f"{VISITS_MIN} visits of each room are the least. " + (
        f"{', '.join(map(name, once))}: once more." if once else "Go on through the rooms.")


# --------------------------------------------------------------------------- #
# what is made of it, beside the engine
# --------------------------------------------------------------------------- #
Ears = FrozenSet[str]


class Learned(NamedTuple):
    """The model and its examinations, finished: one for each set of ears that was asked for, and with it T, which
    says how far the chances may be believed (``motion_lit.py``)."""
    made_of: Any
    model: Model
    looks: Sequence[Look] = ()
    known: Places = Places({}, {}, {})     # what the examination may know: the places of the lines of the walk
    took: Ears = frozenset()               # the ears of the walk
    when: float = 0.0
    proofs: Mapping[Ears, Optional[Proof]] = {}
    tempers: Mapping[Ears, float] = {}


def learn(looks: Sequence[Look], places: Places, rooms: Iterable[str], when: float = 0.0,
          ears: Optional[Ears] = None, made_of: Any = None) -> Learned:
    """Model and examination anew. ``ears``: those of the walk that count now, None for all of them."""
    used = {k for x in looks for k in x.much}
    known = Places({k: v for k, v in places.homes.items() if k in used}, *places[1:])
    took = frozenset(places.hears.get(k, BOX) for k in used)
    out = Learned(made_of, Model(looks, known if looks else places, rooms), looks, known, took, when)
    by = took if ears is None else took & ears
    return prove(out, by) if by else out


def prove(learned: Learned, ears: Ears) -> Learned:
    """The same with one examination more: by the lines of these ears of the walk alone. Beside it stands the one of
    the box alone (``Proof.alone``)."""
    box = frozenset({BOX})
    if ears - box and box not in learned.proofs:
        learned = prove(learned, box)
    looks = learned.looks if ears == learned.took else only(learned.looks, learned.known.hears, ears)
    proof = examine(looks, learned.known, learned.model.rooms, learned.when)
    if proof is not None and ears - box:
        proof = replace(proof, alone=learned.proofs[box])
    return learned._replace(proofs={**learned.proofs, ears: proof}, tempers={
        **learned.tempers, ears: USUAL if proof is None else temper(proof.looks)})


# --------------------------------------------------------------------------- #
# all together
# --------------------------------------------------------------------------- #
class Rooms:
    """What is known of the rooms of one place, the walk, and the answer now.

    ``run(what, work, done)`` does a piece of ``work`` on a thread of its own and hands what came of it to ``done``
    on this one, None when it failed; ``what`` is one word for it, and of two of the same word the later one is
    enough. Without ``run`` everything is done at once."""

    def __init__(self, stored: Any = None, run: Optional[Callable[..., None]] = None) -> None:
        said = stored if isinstance(stored, dict) else {}
        self.run = run
        self._spelt: Dict[str, str] = {}   # one spelling for each room, the first that came
        self.ears: Dict[str, str] = {k: name for k, v in _pairs(said.get("ears"))
                                     if (name := clean(v))}
        self._homes: Dict[str, str] = {k: clean(v) for k, v in _pairs(said.get("homes"))}
        self._hears: Dict[str, str] = {k: v for k, v in _pairs(said.get("hears")) if v != BOX}
        self._looks: List[Look] = []
        self._when = files.number(said.get("when"), 0.0)
        self.spent: List[Spent] = []       # the seconds of all walks, room by room
        self._walk: Optional[_Walk] = None
        self.now: Optional[Guess] = None
        self.chances: Dict[str, float] = {}
        self.all_chances: Dict[str, float] = {}                    # ... of all rooms of the model, before ``into``
        self.into: Mapping[str, str] = {}  # rooms that were joined to another since, or deleted: ""
        self.rest: Ears = frozenset()      # ears of the walk that stand elsewhere now, or are gone: what they
        #                                    have taught counts again when they are back
        self._learned = Learned(None, Model((), Places({}, {}, {}), ()))
        self._used: FrozenSet[str] = frozenset()                   # the lines of the looks
        self._edition = 0                  # another number for other looks
        self._news: Set[str] = set()       # lines of which something else is said than at the last look
        self._told: Mapping[str, str] = {}                     # where the devices stand, as it was said last
        self._seen: Any = None             # ... and what was said of the ears then
        self._wants: Any = None            # what is being made anew now, by what it is made of
        self._proves = False               # is an examination being made?
        self._heard: Ears = frozenset()    # the ears of the walk that brought something in the last second ...
        self._by: Ears = frozenset()       # ... and those by which it was judged
        self._track, self._last = Track(0), None
        self._past: List[Tuple[float, Track]] = []                 # the last seconds of it
        self._take_looks([x._replace(room=self._name(x.room))
                          for x in _fitting(_read(said.get("looks")))])
        self._renew()

    def copy(self, at: Optional[float] = None) -> "Rooms":
        """For work beside the engine. What was learned is shared, because nobody changes it. ``at``: see
        :meth:`_Walk.copy`."""
        out = copy.copy(self)
        out.run, out._wants, out._proves = None, None, False
        out.ears, out._spelt = dict(self.ears), dict(self._spelt)
        out._homes, out._hears, out._news = dict(self._homes), dict(self._hears), set(self._news)
        out._walk = self._walk and self._walk.copy(at)
        return out

    def written(self) -> Dict[str, Any]:
        """Only what the walk has taught: the rooms, how loud the lines were, no time of day."""
        return self._written(self._looks) if self._looks else {}

    def _written(self, looks: Sequence[Look]) -> Dict[str, Any]:
        used = {k for x in looks for k in x.much}
        lines = [*(k for k in self._homes if k in used), *(k for k in self._homes if k not in used)][:LINES_MAX]
        return {"homes": {k: self._homes[k] for k in lines},
                "hears": {k: v for k, v in self._hears.items() if v != BOX and k in used},
                "ears": {k: v for k, v in self.ears.items() if v}, "when": self._when,
                "looks": [[x.round, x.visit, x.room, x.much] for x in looks]}

    @property
    def taught(self) -> bool:
        return bool(self._looks)

    @property
    def devices(self) -> FrozenSet[str]:
        """Whose lines have taught something."""
        return self._devices

    # --- what was learned ---------------------------------------------------------------
    @property
    def rooms(self) -> List[str]:
        """All rooms of the model, as they were written down."""
        return self._learned.model.rooms

    @property
    def _counts(self) -> Ears:
        """The ears of the walk whose examples count now."""
        return self._learned.took - self.rest

    @property
    def proof(self) -> Optional[Proof]:
        """The examination by all ears that count now. None: there is none, or it is not ready."""
        return None if self._wants is not None else self._learned.proofs.get(self._counts)

    @property
    def temper(self) -> float:
        """T of the examination that counted in the last second."""
        return self._learned.tempers.get(self._by & self._counts or self._counts, USUAL)

    @property
    def busy(self) -> bool:
        """Is that being made on which every answer depends? Until it is there no room is named."""
        return self._wants is not None or bool(self._counts) and self._counts not in self._learned.proofs

    def look(self) -> bool:
        """Also while nobody hears anything. Is what was learned still made of what is said now? And an ear may fall silent
        at any time: the examinations without one of them are made before they are needed. True: nothing is left to be
        done until something else is said."""
        self._renew()
        counts, proofs = self._counts, self._learned.proofs
        if self._wants is not None or self._proves:
            return False
        for some in (counts, self._heard & counts, *(counts - {x} for x in sorted(counts))):
            if self.run is not None and some and some not in proofs and len(proofs) < PROOFS_MAX:
                self._prove(some)
                return False
        return True

    def _prove(self, ears: Ears) -> None:
        learned, self._proves = self._learned, True

        def done(made: Optional[Learned]) -> None:
            self._proves = False
            if self._learned is learned:   # else it was made of what is not true any more
                self._learned = made or learned._replace(proofs={**learned.proofs, ears: None})
        self._begin("prove", lambda: prove(learned, ears) if self._learned is learned else None, done)

    def _begin(self, what: str, work: Callable[[], Any], done: Callable[[Any], None]) -> None:
        if self.run is None:
            done(work())
        else:
            self.run(what, work, done)

    def _name(self, room: Any) -> str:
        """"kitchen" and "Kitchen" are one room."""
        name = clean(room)
        return self._spelt.setdefault(same_room(name), name) if name else ""

    def _take_looks(self, looks: List[Look]) -> None:
        self._looks, self._edition = looks, self._edition + 1
        self._used = frozenset(k for x in looks for k in x.much)
        self._devices = frozenset(map(plain, self._used))
        there = {x.visit for x in looks}
        self.spent = [x for x in self.spent if not x.visit or x.visit in there]

    def _renew(self) -> None:
        """The model and its examination, when somebody has said something new of what they are made of: the rooms of
        the lines of the walk, of the box and of the ears, and which rooms there are. Of any other line only the
        place counts, and that is added at once."""
        ears = {k: self._name(v) for k, v in self.ears.items()}
        if not self._news and (ears, self._edition) == self._seen:
            return
        news, self._news, self._seen = self._news - self._used, set(), (ears, self._edition)
        places = Places(dict(self._homes), dict(self._hears), ears)
        if not self._looks:                # only a first guess, and nothing to examine
            self._exchange(learn((), places, places.rooms()))
            return
        rooms = places.rooms() | {x.room for x in self._looks}
        took = {self._hears.get(k, BOX) for k in self._used} | {BOX}
        made_of = (self._edition, rooms, {k: v for k, v in ears.items() if k in took},
                   {k: (self._homes.get(k, ""), self._hears.get(k, BOX)) for k in self._used})
        if made_of == self._learned.made_of:                       # also when somebody took it back at once
            self._wants = None
            for k in news:
                self._place(k, places)
        elif made_of != self._wants:
            self._wants = made_of
            looks, when, counts = self._looks, self._when, frozenset(took - self.rest)
            self._begin("learn", lambda: learn(looks, places, rooms, when, counts, made_of),
                        lambda made: self._finished(made, made_of))

    def _finished(self, made: Optional[Learned], made_of: Any) -> None:
        """What was made beside is there. None: that went wrong, so nothing is known until something else is said."""
        if made_of != self._wants:
            return                         # something else is true meanwhile, and is being made
        self._wants = None
        self._exchange(made or Learned(made_of, Model((), Places({}, {}, {}), ())))
        places = Places(self._homes, self._hears, {k: self._name(v) for k, v in self.ears.items()})
        for k in self._homes.keys() - self._used:
            self._place(k, places)

    def _exchange(self, learned: Learned) -> None:
        if learned.model.rooms != self._learned.model.rooms:
            self._track, self._past = Track(len(learned.model.rooms)), []
        self._learned = learned

    def _place(self, line: str, places: Places) -> None:
        """A line that was not there on the walk. That of an ear which came later says nothing until the next one."""
        if places.hears.get(line, BOX) in self._learned.took | {BOX}:
            self._learned.model.place(line, places)

    # --- once a second ------------------------------------------------------------------
    def second(self, at: float, moves: bool, lines: Mapping[str, Level], rooms: Mapping[str, str]
               ) -> None:
        """``moves``: does the radar say movement now? ``lines``: every fixed device and the router
        that counts, by ``Line.ident``; ``rooms``: where they stand, "" or left out: not given."""
        lines = {k: x for k, x in lines.items() if _stands(k)}
        for k, x in lines.items():
            if self._hears.get(k) != x.ear or k not in self._homes:
                self._hears[k] = x.ear
                self._homes.setdefault(k, "")
                self._news.add(k)
        if self._news or rooms != self._told:                  # all lines of a device at once, also the silent ones
            self._told = rooms
            for k, before in self._homes.items():
                said = rooms.get(k, rooms.get(plain(k)))
                if said is not None and self._name(said) != before:
                    self._homes[k] = self._name(said)
                    self._news.add(k)
        much = {k: v for k, x in lines.items() if files.number(v := x.much) is not None}
        self.now, self.chances, self.all_chances = None, {}, {}
        if self._walk is not None:         # as long as somebody walks no room is named
            self._walk.second(at, moves, much)
            return
        self._renew()
        proof, much = self._judged_by(much)
        passed = None if self._last is None else at - self._last
        if passed is None or not 0 <= passed < HOLE_S:
            self._track, passed, self._past = Track(len(self.rooms)), 0.0, []
        self._last = at
        if any(self._hears[k] != BOX for k in much):
            passed = self._go_back(at, passed)
        else:
            self._past = []
        self._track.go(passed)
        self._past.append((at, self._track))
        if not moves or len(self.rooms) < ROOMS_MIN or self.busy:
            return
        # Looks lie LOOK_S apart where the numbers were found; closer ones share their waves.
        part, model = min(1.0, passed / LOOK_S) if passed else .5, self._learned.model
        self._track.see(model.scores({k: model.beside(k, v, lines[k]) for k, v in much.items()}),
                        part * model.trust)
        self.all_chances = dict(zip(self.rooms, self._track.p))
        said = merged(self.all_chances, self.into)
        best = sorted(((p, room) for room, p in said.items()), key=lambda x: (-x[0], x[1]))
        self.chances = {room: p for p, room in best if room}
        (sure, room), (less, second) = (*best, (0.0, ""))[:2]
        walked = {self.into.get(r, r) for r in proof.by_room} if proof is not None else ()
        if proof is not None and proof.limit is not None and sure >= proof.limit \
                and room and room in walked:               # of the others nobody knows how it does
            self.now = Guess(room, sure, second, less if second else 0.0)

    def _judged_by(self, much: Dict[str, float]) -> Tuple[Optional[Proof], Dict[str, float]]:
        """The examination that counts for this second, and the lines that may say something. An ear of the walk that
        is silent or stands elsewhere takes its lines along: then that examination counts which was made without
        them. Where there is none yet, some of the others are left out as well, until it is made."""
        took, proofs = self._learned.took, self._learned.proofs
        if not took:
            return None, much              # nobody has walked
        self._heard = there = self._counts & {self._hears[k] for k in much}
        if there and there not in proofs and self.run is None:
            self._prove(there)
            proofs = self._learned.proofs
        if there not in proofs:
            there = max((x for x in proofs if x <= there), key=len, default=frozenset())
        self._by = there
        box = BOX not in took              # none of its lines was there on the walk: then the places say something
        return proofs.get(there), {k: v for k, v in much.items()
                                   if (ear := self._hears[k]) in there or box and ear == BOX}

    def _go_back(self, at: float, passed: float) -> float:
        """With extra ears each second goes on from the chances of LOOK_S before, so a look counts
        whole and shares no waves with the one before it, as in the examination. That is quicker
        than half of the weight each second: right in 3 to 4 of 100 seconds more (invented flats).
        Returns how long ago that was, ``passed``: as long as the last look."""
        if not self._past:
            return passed
        old = [x for x in self._past if x[0] <= at - LOOK_S + EARLY_S]
        then, track = old[-1] if old else self._past[0]
        self._past = [x for x in self._past if x[0] >= then]
        self._track = Track(0)
        self._track.p = list(track.p)
        return at - then

    # --- the walk -----------------------------------------------------------------------
    def walk(self, rooms: Sequence[str], at: float) -> str:
        """Begins a walk through these rooms. "", or why not. What earlier walks have taught stays
        and is added to; who wants to begin anew takes another ``Rooms``."""
        names = list(dict.fromkeys(filter(None, map(self._name, rooms if isinstance(
            rooms, (list, tuple)) else ()))))
        if not ROOMS_MIN <= len(names) <= ROOMS_MAX:
            return FEW_ROOMS if len(names) < ROOMS_MIN else MANY_ROOMS
        self._walk = _Walk(names)
        return ""

    @property
    def walking(self) -> bool:
        return self._walk is not None

    @property
    def asked(self) -> List[str]:
        """The rooms of the walk that is going on."""
        return list(self._walk.rooms) if self._walk else []

    @property
    def room(self) -> str:
        """The room that was tapped and in which he still is, "": none."""
        here = self._walk and self._walk.here
        return here.room if here else ""

    @property
    def visits(self) -> Dict[str, int]:
        """How often each room of this walk was visited, without the visit that goes on now."""
        return self._walk.count() if self._walk else {}

    @property
    def ended(self) -> int:
        """So many visits of this walk have ended, however short."""
        return self._walk.ended if self._walk else 0

    def carry(self, idents: Iterable[str]) -> None:
        """These are carried about now. What a line has taught on this walk before that was seen
        teaches where the phone was, so nothing of it counts."""
        if self._walk is not None:
            idents = set(idents)
            self._walk.carried |= {k for k in self._walk.lines if plain(k) in idents}

    def enter(self, room: str, at: float) -> bool:
        """He has tapped this room on going in. False: it is none of this walk."""
        walk, room = self._walk, self._spelt.get(same_room(clean(room)), "")
        if walk is None or room not in walk.rooms:
            return False
        here = walk.here
        if here is None or here.room != room:                      # else he has tapped it twice
            if here is not None:
                here.end(at, paused=False)
            walk.taps.append(_Visit(room, at))
        return True

    def take_back(self, at: float) -> bool:
        """The last tap was a mistake: what was heard since then is thrown away, and the visit
        before it goes on. False: there is none."""
        walk = self._walk
        if walk is None or walk.here is None:
            return False
        walk.taps.pop()
        if walk.taps and not walk.taps[-1].paused:
            walk.taps.append(_Visit(walk.taps[-1].room, at))
        return True

    def pause(self, at: float) -> None:
        """Somebody pressed Pause, a scan begins, the board restarts: this visit ends here. He goes
        on by tapping a room."""
        if self._walk is not None and self._walk.here is not None:
            self._walk.here.end(at, paused=True)

    def finish(self, at: float, when: float = 0.0) -> str:
        """The walk is over: "" and it is examined, or what is still missing, and it goes on.
        ``when``: the time of day, only to be told again."""
        why = self.end(at, when)
        if not why:
            self._renew()
        return why

    def end(self, at: float, when: float = 0.0, whatever: bool = False) -> str:
        """The first half of it: what the walk has taught is there, but not examined yet. ``whatever``: with the
        rooms in which he was often enough, also when some are missing."""
        if self._walk is None:
            return NO_WALK
        walk = self._walk.copy(at)
        count = walk.count()
        good = {room: n for room, n in count.items() if n >= VISITS_MIN}
        why = missing(good if whatever else count)
        if why:
            return why
        # What an ear that stands elsewhere now has taught before is replaced by what it says there.
        gone, old = {k for k in self._used if self._hears.get(k, BOX) in self.rest}, self._looks
        old = [y for x in old if len((y := _without(x, gone)).much) > 1]
        looks, spent = walk.taught(max((x.round for x in old), default=0) + 1,
                                   max((x.visit for x in (*old, *self.spent)), default=0) + 1, good)
        self.spent = [*self.spent, *spent]
        self._take_looks(_fitting([*old, *looks]))
        self._walk, self._when, self.rest = None, files.number(when, 0.0), frozenset()
        return ""

    def cancel(self) -> None:
        """The walk is given up; what was known before it stays."""
        self._walk = None

    def ear_moved(self, letter: str) -> None:
        """This extra ear was put into another room in the middle of a walk: what it has said on it so far counts no
        more."""
        gone = {k for k, ear in self._hears.items() if ear == letter != BOX}
        for piece in self._walk.taps if self._walk else ():
            piece.looks = [(at, left) for at, much in piece.looks
                           if len(left := {k: v for k, v in much.items() if k not in gone}) > 1]

    # --- a walk that was interrupted ------------------------------------------------------
    def written_walk(self) -> Tuple[Dict[str, Any], List[Spent], List[str]]:
        """Of a :meth:`copy`: what the walk has taught until now, as :meth:`written` has it, the seconds, and the lines
        that were carried about."""
        looks, spent = self._walk.taught(1, 1, self._walk.rooms)
        return self._written(looks), spent, sorted(self._walk.carried)

    @classmethod
    def interrupted(cls, stored: Any, asked: Sequence[str], spent: Sequence[Spent], carried: Iterable[str]
                    ) -> "Rooms":
        """The way back: a walk through the rooms ``asked`` that can go on."""
        said = stored if isinstance(stored, dict) else {}
        out = cls({k: v for k, v in said.items() if k != "looks"})
        out._walk = _Walk([out._name(room) for room in asked], _read(said.get("looks")), spent)
        out._walk.carried = set(carried)
        return out

    def join(self, walk: "Rooms") -> None:
        """The walk that is in ``walk`` was made here and adds to what is known: now :meth:`end` can be asked."""
        self._walk, self.ears = walk._walk, {**self.ears, **walk.ears}
        self._homes.update(walk._homes)
        self._hears.update(walk._hears)
        self._news |= walk._homes.keys()


def clean(room: Any) -> str:
    """The name of a room as it is shown, "" for none."""
    return _clean(room) if isinstance(room, str) else ""


@lru_cache(256)                            # the same few names every second, for every line
def _clean(room: str) -> str:
    return device_names.clean(room)


def _fitting(looks: List[Look]) -> List[Look]:
    """The newest rounds that there is room for. Never half a round."""
    while (len(looks) > LOOKS_MAX or sum(len(x.much) for x in looks) > NUMBERS_MAX) \
            and looks[0].round != looks[-1].round:
        looks = [x for x in looks if x.round != looks[0].round]
    return looks[-LOOKS_MAX:]


# --- from the card: whatever the file held -------------------------------------------------
def _pairs(table: Any) -> List[Tuple[str, str]]:
    return [(k, v) for k, v in list(table.items())[:LINES_MAX]
            if isinstance(k, str) and isinstance(v, str) and 0 < len(k) <= 64 and len(v) <= 200] \
        if isinstance(table, dict) else []


def _read(rows: Any) -> List[Look]:
    out = []
    for row in rows[-LOOKS_MAX:] if isinstance(rows, list) else ():
        if not (isinstance(row, list) and len(row) == 4 and all(
                type(n) is int and 0 <= n < 1_000_000 for n in row[:2])
                and clean(row[2]) and isinstance(row[3], dict) and len(row[3]) <= LINES_MAX):
            continue
        much = {k: float(v) for k, v in row[3].items() if len(k) <= 64 and _stands(k)
                and type(v) in (int, float) and DB_MIN <= v <= DB_MAX}
        if len(much) > 1:
            out.append(Look(row[0], row[1], clean(row[2]), much))
    names = {x.room for x in out}
    return sorted(out, key=lambda x: (x.round, x.visit)) if len(names) <= 4 * ROOMS_MAX else []


__all__ = ["BOX", "FIVE", "Guess", "Level", "Look", "Model", "Places", "Proof", "ROOMS_MAX", "ROOMS_MIN", "Rooms",
           "SHORT_S", "Spent", "VISITS", "VISITS_MIN", "at_ear", "examine", "learn", "missing", "only", "plain", "prove"]