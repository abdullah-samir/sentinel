# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, "Watch only this room": what is told aloud.

It changes nothing of what is measured, noted or learned, only which movement is told. The choice of lines
(``motion_watch.py``) is not the tool for this: in invented flats a line with an end in the room was loud
in 71 of 100 seconds of movement there and in 62 of 100 of movement elsewhere, and other lines would
silence the walk. What decides are the rooms that are lit in this second (``motion_lit.py``), so the words,
the plan and this never say two things.

* **here**: the radar names a watched room now, and it did so in two of the last three seconds, or has less
  than ten seconds ago. A second in which it does not name the room is never "here". Somebody is there then in
  67 of 100 seconds with the box alone, in 88 with two extra ears; when the word stood for ten seconds whatever
  came, in 42 and 37, and nobody was told once more for it (invented flats).
* **likely**: not that, but a watched room was lit in two of the last three seconds, named or "or here".
* **elsewhere**: other rooms are lit, and no watched one is.
* **unsure**: something moves, and no room is lit; or a watched one is for the first second.
* **all**: the radar cannot tell the rooms apart here, now. Then it cannot leave anything out either.
* "": nothing moves.

Pure arithmetic. The choice is kept for each home (``motion_kept.py``), the words are in
``motion_room_words.py``.
"""
from __future__ import annotations

from collections import deque
from typing import Deque, Iterable, NamedTuple, Optional, Sequence, Tuple

NEED, OF_S = 2, 3                          # named, or lit, in so many of the last seconds
AGAIN_S = 10.0                             # after that one second in which it is named is enough for so long
KEPT = 14                                  # so many seconds are remembered: a new choice begins with them
HERE, LIKELY, ELSEWHERE, UNSURE, ALL, QUIET = "here", "likely", "elsewhere", "unsure", "all", ""


class Second(NamedTuple):
    at: float
    moves: bool
    named: str                             # the room that is named, as it is shown now ...
    also: Tuple[str, ...]                  # ... and the others that are lit
    speaks: bool                           # may the radar name rooms here at all?


class Told:
    """``rooms``: the watched ones as they are shown now, () for the whole home. ``likely``: tell also what is
    only likely there. ``before``: with another choice until now; its last seconds count for this one as if it
    had been made then, so nobody has to wait for an answer."""

    def __init__(self, rooms: Iterable[str] = (), likely: bool = False, before: Optional["Told"] = None) -> None:
        self.rooms = tuple(dict.fromkeys(rooms))
        self.likely = likely
        self.state = QUIET
        self.room = ""                     # "here": this one
        self.maybe: Tuple[str, ...] = ()   # "likely": these, the likelier one first
        self._seconds: Deque[Second] = deque(maxlen=KEPT)
        self._until = -1e9
        for x in before._seconds if before else ():
            self.second(*x)

    @property
    def aloud(self) -> bool:
        """Is it told aloud? Nobody has chosen a room: every movement is."""
        return self.state in (HERE, ALL) or self.state == LIKELY and self.likely \
            or not self.rooms and self.state != QUIET

    def second(self, at: float, moves: bool, named: str, also: Sequence[str], speaks: bool) -> None:
        self._seconds.append(Second(at, moves, named, tuple(also), speaks))
        last = [x for x in self._seconds if 0 <= at - x.at < OF_S]
        if sum(self._named(x) for x in last) >= NEED:
            self._until = at + AGAIN_S
        now, self.room, self.maybe = self._seconds[-1], "", ()
        if not moves:
            self.state = QUIET
        elif not speaks:
            self.state = ALL
        elif self._named(now) and at < self._until:
            self.state, self.room = HERE, named
        elif sum(bool(self._lit(x)) for x in last) >= NEED:
            self.state, self.maybe = LIKELY, tuple(dict.fromkeys(r for x in reversed(last) for r in self._lit(x)))
        else:
            self.state = ELSEWHERE if (named or also) and not self._lit(now) else UNSURE

    def _named(self, x: Second) -> bool:
        return x.moves and x.speaks and x.named in self.rooms

    def _lit(self, x: Second) -> Tuple[str, ...]:
        """The watched rooms that were lit in this second."""
        return tuple(r for r in (x.named, *x.also) if r in self.rooms) if x.moves and x.speaks else ()


__all__ = ["AGAIN_S", "ALL", "ELSEWHERE", "HERE", "LIKELY", "QUIET", "Second", "Told", "UNSURE"]
