# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: "Test it". One person can find out how often it is right here.

The box says what to do, a minute for each step: nobody near the box, somebody who keeps still,
somebody who walks, and for two people one of each. What the radar says meanwhile is compared with
what was asked for, in ten pieces of six seconds, and the answer is "right in 9 of 10". It teaches
the radar nothing and is needed for nothing: it only tells how far it can be trusted in this place.

The time before a step counts is given with it: a person has to get there first, and a breath is
looked for in a whole minute. The results belong to the place where the box stood (``motion_stands.Stand.tests``):
they rest with it, and are here again when the box is back.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

STEPS = ("alone", "still", "walk", "two")
BEFORE = {"alone": 20, "still": 60, "walk": 10, "two": 75}         # seconds that do not count
PIECE, PIECES = 6, 10                      # seconds, how many of them


@dataclass(frozen=True)
class Said:
    """What the radar said in one second."""
    moves: bool
    breaths: int                           # so many keep still and breathe
    least: int                             # so many people at least


@dataclass
class _Step:
    what: str
    began: float
    seconds: List[Optional[bool]] = field(default_factory=list)


def right(what: str, said: Said) -> bool:
    if what == "alone":
        return not said.moves and not said.breaths
    if what == "still":
        return said.breaths == 1
    return said.moves if what == "walk" else said.least == 2


class Trial:
    def __init__(self) -> None:
        self.now: Optional[_Step] = None
        self.results: Dict[str, Tuple[int, int]] = {}      # what: right, of. The table of the place itself

    def begin(self, what: str, at: float) -> bool:
        if what not in STEPS:
            return False
        self.now = _Step(what, at)
        return True

    @property
    def next(self) -> str:
        """The first step that has no result yet, "" when all have one."""
        return next((s for s in STEPS if s not in self.results), "")

    def left(self, at: float) -> Tuple[int, int]:
        """Seconds until this part of the step is over, and how long it is. The first part is the
        time before it counts."""
        before, gone = BEFORE[self.now.what], at - self.now.began
        whole = before if gone < before else PIECE * PIECES
        return max(0, round(whole - (gone if gone < before else gone - before))), whole

    def counts(self, at: float) -> bool:
        return self.now is not None and at - self.now.began >= BEFORE[self.now.what]

    def second(self, said: Optional[Said], at: float) -> bool:
        """One second is over; None: the radar could say nothing. True when a step has ended."""
        step = self.now
        if step is None or not self.counts(at):
            return False
        step.seconds.append(None if said is None else right(step.what, said))
        if len(step.seconds) < PIECE * PIECES:
            return False
        pieces = [step.seconds[i:i + PIECE] for i in range(0, len(step.seconds), PIECE)]
        # Where nobody is, a single wrong second is a false alarm. A person may be missed for one.
        need = PIECE if step.what == "alone" else PIECE // 2 + 1
        told = [p for p in pieces if None not in p]
        self.now = None
        if told:
            self.results[step.what] = sum(sum(p) >= need for p in told), len(told)
        return True

    def stop(self) -> None:
        self.now = None

    def forget(self) -> None:
        self.now = None
        self.results.clear()

    @property
    def total(self) -> Optional[Tuple[int, int]]:
        if not self.results:
            return None
        return sum(r for r, _ in self.results.values()), sum(n for _, n in self.results.values())


__all__ = ["BEFORE", "PIECE", "PIECES", "STEPS", "Said", "Trial", "right"]
