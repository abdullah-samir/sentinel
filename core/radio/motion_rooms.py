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
CUTS_MAX = 64                              # so many sets of lines a model has ready at once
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
        size, many = dict.fromkeys(lines, 0.0), dict.fromkeys(lines, 0)
        for room in self.rooms:
            share = {k: v for k in lines if (v := places.share(k, room)) is not None}
            # Beside the middle of the lines of the walk: another one must not move their pattern.
            some = [v for k, v in share.items() if not self.middle or k in self.middle]
            middle = self._first[room] = sum(some) / len(some) if some else 0.0
            of, there = self._of.setdefault(room, {}), sums.of.get(room, {})
            for k in lines:
                n, z, squares = self._in_spreads(k, *there[k]) if k in there else (0, 0.0, 0.0)
                first = share[k] - middle if k in share else 0.0
                of[k] = p = (z + LITTLE * first) / (n + LITTLE)
                size[k] += squares - 2 * p * z + n * p * p
                many[k] += n
        # How much each line wanders while he stays in one room: the variance around the pattern of that
        # room, in units of the line's spread over the walk.
        self._wanders = {k: max(WANDERS_MIN, (max(0.0, size[k]) + LITTLE * WANDERS) / (many[k] + LITTLE))
                         for k in lines} if looks and self.rooms else {}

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
@dataclass
class _Visit:
    room: str
    begun: float
    looks: List[Tuple[float, Dict[str, float]]] = field(default_factory=list)
    open: bool = True
    paused: bool = False                   # not ended by going into the next room

    def end(self, at: float, paused: bool) -> None:
        self.looks = [x for x in self.looks if x[0] <= at - TAP_S]
        self.open, self.paused = False, paused


class _Walk:
    def __init__(self, rooms: Sequence[str]) -> None:
        self.rooms, self.taps = list(rooms), []
        self.carried: Set[str] = set()     # lines that somebody carried about during the walk

    @property
    def here(self) -> Optional[_Visit]:
        """The visit that goes on now."""
        return self.taps[-1] if self.taps and self.taps[-1].open else None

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
        return {room: done[room] for room in self.rooms}

    def examples(self, round_: int, visit: int, rooms: Set[str]) -> List[Look]:
        """All looks. A round ends when he comes into a room a second time, so it is one piece of
        time with every room in it once at most."""
        out, seen = [], set()
        for v in self.visits():
            room = v[0].room
            if room not in rooms:
                continue
            if room in seen:
                round_, seen = round_ + 1, set()
            seen.add(room)
            for much in (much for piece in v for _, much in piece.looks):
                stands = {k: x for k, x in much.items() if k not in self.carried}
                out += [Look(round_, visit, room, stands)] if len(stands) > 1 else []
            visit += 1
        return out


def _looks(visit: Sequence[_Visit]) -> int:
    return sum(len(piece.looks) for piece in visit)


FEW_ROOMS = f"Choose at least {ROOMS_MIN} rooms."
MANY_ROOMS = f"Choose at most {ROOMS_MAX} rooms."
NO_WALK = "No walk is going on."


# --------------------------------------------------------------------------- #
# all together
# --------------------------------------------------------------------------- #
class Rooms:
    """What is known of the rooms of one place, the walk, and the answer now."""

    def __init__(self, stored: Any = None) -> None:
        said = stored if isinstance(stored, dict) else {}
        self._spelt: Dict[str, str] = {}   # one spelling for each room, the first that came
        self.ears: Dict[str, str] = {k: name for k, v in _pairs(said.get("ears"))
                                     if (name := clean(v))}
        self._homes: Dict[str, str] = {k: clean(v) for k, v in _pairs(said.get("homes"))}
        self._hears: Dict[str, str] = {k: v for k, v in _pairs(said.get("hears")) if v != BOX}
        self._looks: List[Look] = [x._replace(room=self._name(x.room))
                                   for x in _fitting(_read(said.get("looks")))]
        self._when = files.number(said.get("when"), 0.0)
        self._walk: Optional[_Walk] = None
        self.now: Optional[Guess] = None
        self.chances: Dict[str, float] = {}
        self.all_chances: Dict[str, float] = {}                    # ... of all rooms of the model, before ``into``
        self.into: Dict[str, str] = {}     # rooms that were joined to another since, or deleted: ""
        self.proof: Optional[Proof] = None
        self._model = Model((), Places({}, {}, {}), ())
        self._track, self._last = Track(0), None
        self._past: List[Tuple[float, Track]] = []                 # the last seconds of it
        self._made: Any = None             # what the model was made of, and the examination
        self._judged: Any = None
        self._took: FrozenSet[str] = frozenset()                   # the ears of the walk
        self._known = Places({}, {}, {})                           # what the examination may know
        self._proofs: Dict[FrozenSet[str], Optional[Proof]] = {}   # by the ears that are there
        self._renew()

    def written(self) -> Dict[str, Any]:
        """Only what the walk has taught: room names, how loud the lines were, no time of day."""
        if not self._looks:
            return {}
        used = {k for x in self._looks for k in x.much}
        return {"looks": [[x.round, x.visit, x.room, x.much] for x in self._looks],
                "homes": {k: v for k, v in self._homes.items() if v},
                "hears": {k: v for k, v in self._hears.items() if v != BOX and k in used},
                "ears": {k: v for k, v in self.ears.items() if v}, "when": self._when}

    @property
    def taught(self) -> bool:
        return bool(self._looks)

    # --- once a second ------------------------------------------------------------------
    def second(self, at: float, moves: bool, lines: Mapping[str, Level], rooms: Mapping[str, str]
               ) -> None:
        """``moves``: does the radar say movement now? ``lines``: every fixed device and the router
        that counts, by ``Line.ident``; ``rooms``: where they stand, "" or left out: not given."""
        lines = {k: x for k, x in lines.items() if k and not is_stranger(plain(k))}
        for k, x in lines.items():
            room = rooms.get(k) or rooms.get(plain(k)) or ""
            self._homes[k], self._hears[k] = self._name(room), x.ear
        self._renew()
        much = {k: v for k, x in lines.items() if files.number(v := x.much) is not None}
        if moves and len(much) > 1:
            self._teach(at, much)
        passed = None if self._last is None else at - self._last
        if passed is None or not 0 <= passed < HOLE_S:
            self._track, passed, self._past = Track(len(self._model.rooms)), 0.0, []
        self._last = at
        if any(self._hears[k] != BOX for k in much):
            passed = self._go_back(at, passed)
        else:
            self._past = []
        self._track.go(passed)
        self._past.append((at, self._track))
        self.now, self.chances, self.all_chances = None, {}, {}
        if not moves or len(self._model.rooms) < ROOMS_MIN:
            return
        # Looks lie LOOK_S apart where the numbers were found; closer ones share their waves.
        part = min(1.0, passed / LOOK_S) if passed else .5
        self._track.see(self._model.scores({k: self._model.beside(k, v, lines[k])
                                            for k, v in much.items()}), part * self._model.trust)
        self.all_chances = dict(zip(self._model.rooms, self._track.p))
        said = merged(self.all_chances, self.into)
        best = sorted(((p, room) for room, p in said.items()), key=lambda x: (-x[0], x[1]))
        self.chances = {room: p for p, room in best if room}
        (sure, room), (less, second) = (*best, (0.0, ""))[:2]
        proof = self._proof_of({self._hears[k] for k in much})
        walked = {self.into.get(r, r) for r in proof.by_room} if proof is not None else ()
        if proof is not None and proof.limit is not None and sure >= proof.limit \
                and room and room in walked:               # of the others nobody knows how it does
            self.now = Guess(room, sure, second, less if second else 0.0)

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

    def _proof_of(self, ears: Set[str]) -> Optional[Proof]:
        """The examination by the lines of those ears of the walk that are there now."""
        there = self._took & ears
        if not there or there == self._took:
            return self.proof
        if there not in self._proofs:
            self._proofs[there] = examine(only(self._looks, self._hears, there), self._known,
                                          self._model.rooms, self._when)
        return self._proofs[there]

    def _name(self, room: Any) -> str:
        """"kitchen" and "Kitchen" are one room."""
        name = clean(room)
        return self._spelt.setdefault(same_room(name), name) if name else ""

    def _renew(self) -> None:
        """The model and its examination, when somebody has said something new."""
        places = Places(self._homes, self._hears, {k: self._name(v) for k, v in self.ears.items()})
        made = ({k: v for k, v in self._homes.items() if v},
                {k: v for k, v in self._hears.items() if v != BOX}, places.ears, id(self._looks))
        if made == self._made:
            return
        self._made = made
        rooms = places.rooms() | {x.room for x in self._looks}
        used = {k for x in self._looks for k in x.much}
        self._took = frozenset(self._hears.get(k, BOX) for k in used)
        homes = self._homes if not used else {
            k: v for k, v in self._homes.items() if self._hears.get(k, BOX) in self._took | {BOX}}
        self._model = Model(self._looks, places._replace(homes=homes), rooms)
        if len(self._track.p) != len(rooms):
            self._track, self._past = Track(len(rooms)), []
        judged = ({k: self._homes.get(k) for k in used}, {k: self._hears.get(k, BOX) for k in used},
                  places.ears, rooms, id(self._looks))
        if judged != self._judged:
            self._judged = judged
            known = Places({k: v for k, v in self._homes.items() if k in used}, *places[1:])
            self._known, self._proofs = known, {}
            self.proof = examine(self._looks, known, rooms, self._when)
            if self.proof is not None and self._took - {BOX}:
                self.proof = replace(self.proof, alone=examine(
                    only(self._looks, self._hears, (BOX,)), known, rooms, self._when))

    # --- the walk -----------------------------------------------------------------------
    def walk(self, rooms: Sequence[str], at: float) -> str:
        """Begins a walk through these rooms. "", or why not. What earlier walks have taught stays
        and is added to; who wants to begin anew calls :meth:`forget` first."""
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

    def _teach(self, at: float, much: Mapping[str, float]) -> None:
        here = self._walk and self._walk.here
        if not here or at < here.begun + TAP_S \
                or here.looks and at - here.looks[-1][0] < LOOK_S - EARLY_S \
                or sum(len(x.looks) for x in self._walk.taps) >= LOOKS_MAX:
            return
        here.looks.append((at, {k: round(v, 1) for k, v in list(much.items())[:LINES_MAX]}))

    def carry(self, idents: Iterable[str]) -> None:
        """These are carried about now. What a line has taught on this walk before that was seen
        teaches where the phone was, so nothing of it counts."""
        if self._walk is not None:
            taught, idents = {k for x in self._walk.taps for _, much in x.looks for k in much}, \
                set(idents)
            self._walk.carried |= {k for k in taught if plain(k) in idents}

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
        if self._walk is None:
            return NO_WALK
        here = self._walk.here
        ended = _Walk(self._walk.rooms)
        ended.carried = self._walk.carried
        ended.taps = [_Visit(x.room, x.begun, list(x.looks), x.open) for x in self._walk.taps]
        if here is not None:
            ended.taps[-1].end(at, paused=True)
        count = ended.count()
        once = [room for room, n in count.items() if 0 < n < VISITS_MIN]
        good = {room for room, n in count.items() if n >= VISITS_MIN}
        if once or len(good) < ROOMS_MIN:
            return f"{VISITS_MIN} visits of each room are the least. " + (
                f"{', '.join(once)}: once more." if once else "Go on through the rooms.")
        old = self._looks
        new = ended.examples(max((x.round for x in old), default=0) + 1,
                             max((x.visit for x in old), default=0) + 1, good)
        self._looks = _fitting([*old, *new])
        self._walk, self._when = None, files.number(when, 0.0)
        self._renew()
        return ""

    def cancel(self) -> None:
        """The walk is given up; what was known before it stays."""
        self._walk = None

    def ear_moved(self, letter: str) -> None:
        """This extra ear stands in another room now, or it is none any more: what the walk has
        shown of its lines counts no more. Those of the box stay as they are."""
        gone = {k for k, ear in self._hears.items() if ear == letter != BOX}
        if not gone:
            return

        def left(much: Dict[str, float]) -> Dict[str, float]:
            return {k: v for k, v in much.items() if k not in gone}
        looks = [x._replace(much=left(x.much)) for x in self._looks]
        self._looks = [x for x in looks if len(x.much) > 1]
        for piece in self._walk.taps if self._walk else ():
            piece.looks = [(at, left(much)) for at, much in piece.looks if len(left(much)) > 1]
        for k in gone:
            self._hears.pop(k)
            self._homes.pop(k, None)
        self._renew()

    def forget(self) -> None:
        """The box stands somewhere else now, or somebody wants it: only the places that the owner
        gave stay."""
        self._walk, self._looks, self._when = None, [], 0.0
        self.now, self.chances, self.all_chances = None, {}, {}
        self._renew()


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
        much = {k: float(v) for k, v in row[3].items()
                if 0 < len(k) <= 64 and not is_stranger(plain(k))
                and files.number(v) is not None and DB_MIN <= v <= DB_MAX}
        if len(much) > 1:
            out.append(Look(row[0], row[1], clean(row[2]), much))
    names = {x.room for x in out}
    return sorted(out, key=lambda x: (x.round, x.visit)) if len(names) <= 4 * ROOMS_MAX else []


__all__ = ["BOX", "FIVE", "Guess", "Level", "Look", "Model", "Places", "Proof", "Rooms", "VISITS",
           "VISITS_MIN", "at_ear", "examine", "only", "plain"]