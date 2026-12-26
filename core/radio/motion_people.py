# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, "Teach": how many people move, or in which room, learned at this very place.

Nobody can say from the waves alone how many people there are: it depends on the room and on where
the devices stand. But a place can be taught. A person says "two people now", two people walk about
for a minute, and so on for every number, and then all of it once more. The first round makes a
small model, and **the second round is its examination**. A number is only ever said when at
least 7 of 10 pieces of the second round were right for *every* number that was taught, and always
together with how many were right. Else nothing is said, however much somebody would like to know.

The model is as plain as it can be: seconds become pieces of five, a piece becomes a few numbers,
and the class whose middle is nearest wins, measured in the usual spread. With a minute of examples
nothing cleverer would hold.

The examples are the only thing of the radar that is stored: numbers without a time. They count for
the place where they were made, and are thrown away when the box is moved.
"""
from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from statistics import mean
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

from core.radio import files
from core.radio.motion_map import is_stranger

PIECE = 5                                  # seconds of one piece
MINUTE, AWAY = 60, 10                      # seconds that count, and those before them that do not
PIECES_MIN = 8                             # of the twelve in a minute
RIGHT = .7                                 # of the pieces of every class
KEEP = 3                                   # pieces: what most of them say is told
N_MAX, ROOMS_MAX = 9, 12
AGAINST, AGAINST_OF = 6, 12                # pieces that the phones contradict, and it is over
MOVED_DB = 10

Vector = List[float]


@dataclass(frozen=True)
class Second:
    """All lines in one second."""
    shares: Mapping[str, float]            # by the device, 0 to 1: a third is the limit
    carried: int = 0                       # phones


def numbers(seconds: Sequence[Second]) -> Optional[Vector]:
    """One piece for the question "how many": nothing in it depends on which devices there are."""
    if len(seconds) < PIECE - 1 or any(not s.shares for s in seconds):
        return None
    each = [sorted(s.shares.values()) for s in seconds]
    middle = [mean(e) for e in each]
    steps = [mean(abs(b.shares[k] - a.shares[k]) for k in both)
             for a, b in zip(seconds, seconds[1:]) if (both := a.shares.keys() & b.shares.keys())]
    return [mean(middle),
            mean(math.sqrt(mean((x - m) ** 2 for x in e)) for e, m in zip(each, middle)),
            mean(sum(x > 1 / 3 for x in e) / len(e) for e in each),
            mean(steps) if steps else 0.0,
            mean(e[-1] for e in each),
            .3 * mean(min(3, s.carried) for s in seconds)]


def pattern(seconds: Sequence[Second]) -> Optional[Dict[str, float]]:
    """One piece for the question "where": which lines are restless, not how much. Only
    devices of the own network: nobody can find the others again. None while nothing moves."""
    keys = {k for s in seconds for k in s.shares if not is_stranger(k)}
    means = {k: mean(s.shares.get(k, 0.0) for s in seconds) for k in keys}
    whole = math.sqrt(sum(v * v for v in means.values()))
    if len(seconds) < PIECE - 1 or max(means.values(), default=0.0) <= 1 / 3:
        return None
    return {k: round(v / whole, 3) for k, v in means.items()}


# --------------------------------------------------------------------------- #
# the plain model
# --------------------------------------------------------------------------- #
class Nearest:
    """The class whose middle is nearest, every number measured in its usual spread."""

    def __init__(self, examples: Mapping[Any, Sequence[Vector]]) -> None:
        self._middle = {c: [mean(col) for col in zip(*rows)] for c, rows in examples.items()}
        width = len(next(iter(self._middle.values())))
        self._spread = [math.sqrt(mean(
            (row[i] - self._middle[c][i]) ** 2 for c, rows in examples.items() for row in rows))
            + .02 for i in range(width)]

    def says(self, piece: Vector) -> Any:
        return min(self._middle, key=lambda c: sum(
            ((x - m) / s) ** 2 for x, m, s in zip(piece, self._middle[c], self._spread)))


@dataclass(frozen=True)
class Exam:
    """What the second round said about the model of the first."""
    ok: bool
    right: int
    of: int
    worst: Any = None                      # the class that it knows least

    @property
    def in_ten(self) -> int:
        """Never rounded up."""
        return 10 * self.right // self.of if self.of else 0

    @property
    def words(self) -> str:
        return f"right in {self.in_ten} of 10 tests here"


def examine(model: Nearest, second: Mapping[Any, Sequence[Vector]]) -> Exam:
    share, right, of = {}, 0, 0
    for c, rows in second.items():
        good = sum(model.says(r) == c for r in rows)
        share[c], right, of = good / len(rows), right + good, of + len(rows)
    worst = min(share, key=lambda c: share[c])
    return Exam(len(share) > 1 and share[worst] >= RIGHT, right, of, worst)


# --------------------------------------------------------------------------- #
# the lesson
# --------------------------------------------------------------------------- #
@dataclass
class Lesson:
    """The minute that runs now."""
    what: str                              # "people" or "rooms"
    label: Any                             # how many, or which room
    turn: int                              # 1 or 2
    began: float
    seconds: List[Second] = field(default_factory=list)


class School:
    """Examples, model and answer, for one of the two questions."""

    def __init__(self, what: str) -> None:
        self.what = what
        self.rounds: Tuple[Dict[Any, list], Dict[Any, list]] = ({}, {})
        self.model: Optional[Nearest] = None
        self.exam: Optional[Exam] = None
        self.gone = ""                     # why a model that was good is not used any more
        self._keys: List[str] = []         # rooms: the lines, in the order of the numbers
        self._last: Deque[Any] = deque(maxlen=KEEP)
        self._against: Deque[bool] = deque(maxlen=AGAINST_OF)

    def add(self, label: Any, turn: int, pieces: list) -> None:
        self.rounds[turn - 1][label] = pieces
        if turn == 1:                      # taught anew: the old examination says nothing
            self.rounds[1].pop(label, None)
        self.learn()

    def next_turn(self, label: Any) -> int:
        """1, then 2, then from the beginning again."""
        return 2 if label in self.rounds[0] and label not in self.rounds[1] else 1

    def done(self) -> List[list]:
        return [[c, turn] for turn in (1, 2) for c in sorted(self.rounds[turn - 1])]

    def learn(self) -> None:
        """Only from classes that have both rounds."""
        first, second = self.rounds
        both = [c for c in first if c in second]
        self.model = self.exam = None
        self.gone = ""
        self._last.clear()
        self._against.clear()
        if len(both) < 2:
            return
        self._keys = sorted({k for c in both for p in first[c] for k in p}) \
            if self.what == "rooms" else []
        model = Nearest({c: [self._vector(p) for p in first[c]] for c in both})
        self.exam = examine(model, {c: [self._vector(p) for p in second[c]] for c in both})
        self.model = model if self.exam.ok else None

    def _vector(self, piece: Any) -> Vector:
        return [piece.get(k, 0.0) for k in self._keys] if self.what == "rooms" else piece

    def piece(self, seconds: Sequence[Second]) -> None:
        """Five more seconds: what does the model say?"""
        if self.model is None:
            return
        made = pattern(seconds) if self.what == "rooms" else numbers(seconds)
        said = None if made is None else self.model.says(self._vector(made))
        self._last.append(said)
        if self.what == "people" and said is not None:
            # Who carries a phone about is there. More phones than people, again and again:
            # then the place is not the one that was taught any more.
            self._against.append(max(s.carried for s in seconds) > said)
            if sum(self._against) >= AGAINST:
                self.model, self.gone = None, "phones"

    @property
    def now(self) -> Any:
        """What most of the last pieces say, None when they do not agree or nothing is known."""
        told = Counter(x for x in self._last if x is not None).most_common(1)
        return told[0][0] if self.model is not None and told and told[0][1] * 2 > KEEP else None

    def pause(self) -> None:
        self._last.clear()

    # --- stored ---------------------------------------------------------------------
    def written(self) -> list:
        return [[c, turn + 1, pieces] for turn, r in enumerate(self.rounds)
                for c, pieces in r.items()]

    def read(self, rows: Any) -> None:
        for row in rows if isinstance(rows, list) else ():
            if not (isinstance(row, list) and len(row) == 3 and row[1] in (1, 2)
                    and isinstance(row[2], list)):
                continue
            label = clean(self.what, row[0])
            pieces = [p for p in (self._piece(x) for x in row[2][:60]) if p is not None]
            if label is not None and len(pieces) >= PIECES_MIN:
                self.rounds[row[1] - 1][label] = pieces
        self.learn()

    def _piece(self, value: Any) -> Any:
        if self.what == "rooms":
            ok = isinstance(value, dict) and 0 < len(value) <= 256 and all(
                files.number(v) is not None for v in value.values())
        else:
            ok = isinstance(value, list) and len(value) == 6 and all(
                files.number(v) is not None for v in value)
        return value if ok else None


def clean(what: str, label: Any) -> Any:
    """How many, or which room; None when it is neither."""
    if what == "people":
        return label if type(label) is int and 0 <= label <= N_MAX else None
    text = " ".join(str(label).split())[:32] if isinstance(label, str) else ""
    return text if text and text.isprintable() else None


class Teacher:
    """Both schools, the lesson that runs, and whether the box still stands where it was taught."""

    def __init__(self, stored: Any = None) -> None:
        self.schools = {what: School(what) for what in ("people", "rooms")}
        self.lesson: Optional[Lesson] = None
        self.strengths: Dict[str, int] = {}
        self.here: Optional[bool] = None   # None: not known since the examples were read
        self.last = "people"
        self.short = False                 # too little was heard in the last lesson
        self._seconds: List[Second] = []
        if isinstance(stored, dict):
            for what, school in self.schools.items():
                school.read(stored.get(what))
            said = stored.get("strengths")
            self.strengths = {str(k): int(v) for k, v in said.items()
                              if files.number(v) is not None} if isinstance(said, dict) else {}

    def written(self) -> dict:
        return {"strengths": self.strengths,
                **{what: s.written() for what, s in self.schools.items()}}

    @property
    def taught(self) -> bool:
        return any(s.rounds[0] for s in self.schools.values())

    def begin(self, what: str, label: Any, at: float) -> Optional[Lesson]:
        label = clean(what, label) if what in self.schools else None
        school = self.schools.get(what)
        if label is None or school is None or (
                what == "rooms" and label not in school.rounds[0]
                and len(school.rounds[0]) >= ROOMS_MAX):
            return None
        self.last, self.short = what, False
        self.lesson = Lesson(what, label, school.next_turn(label), at)
        return self.lesson

    def left(self, at: float) -> int:
        """Seconds until the minute is over."""
        return max(0, math.ceil(self.lesson.began + AWAY + MINUTE - at)) if self.lesson else 0

    def second(self, now: Second, strengths: Mapping[str, int], at: float) -> str:
        """Once a second. "learned" when a lesson has just ended well, else ""."""
        if self.lesson is not None:
            return self._lesson(self.lesson, now, strengths, at)
        self._seconds.append(now)
        if len(self._seconds) >= PIECE:
            if self.here:
                for school in self.schools.values():
                    school.piece(self._seconds)
            self._seconds = []
        return ""

    def _lesson(self, lesson: Lesson, now: Second, strengths: Mapping[str, int], at: float) -> str:
        if at - lesson.began > AWAY:
            lesson.seconds.append(now)
        if self.left(at) > 0:
            return ""
        self.lesson = None
        make = pattern if lesson.what == "rooms" else numbers
        pieces = [p for i in range(0, len(lesson.seconds), PIECE)
                  if (p := make(lesson.seconds[i:i + PIECE])) is not None]
        self.short = len(pieces) < PIECES_MIN
        if self.short:
            return ""
        self.schools[lesson.what].add(lesson.label, lesson.turn, pieces)
        self.strengths, self.here = dict(strengths), True
        return "learned"

    def check(self, strengths: Mapping[str, int]) -> bool:
        """After a new start: do the devices arrive as they did when it was taught? True when the
        examples have just been thrown away."""
        if self.here is not None or not self.taught:
            return False
        both = [abs(v - self.strengths[k]) for k, v in strengths.items() if k in self.strengths]
        if len(both) < 2 and len(self.strengths) > 1:
            return False                   # not enough of them are heard yet
        if not both:
            return False
        if 2 * sum(d >= MOVED_DB for d in both) >= len(both):
            self.forget()
            return True
        self.here = True
        return False

    def elsewhere(self) -> None:
        """The box may stand somewhere else: nothing is said until ``check`` knows better."""
        self.here = None
        self.pause()

    def forget(self) -> None:
        self.schools = {what: School(what) for what in self.schools}
        self.lesson, self.strengths, self.here = None, {}, None

    def pause(self) -> None:
        """A scan, or the box is carried: what was said before does not go on."""
        self.lesson, self._seconds = None, []
        for school in self.schools.values():
            school.pause()


__all__ = ["Exam", "Nearest", "School", "Second", "Teacher", "examine", "numbers", "pattern"]
