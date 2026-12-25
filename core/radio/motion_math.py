# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: from the board's lines to yes, no or "cannot tell".

Pure functions: no clock, no files, no numpy. Every time is a steady second that the caller
hands in, so a clock that jumps cannot disturb it.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from statistics import median
from typing import Deque, List, Optional, Sequence, Tuple, Union

ENOUGH = 8            # samples in one second; the board itself wants 5 in its window
LEARN_S, LEARN_MIN = 60, 50
FACTOR, ABOVE = 1.5, 10
RESTLESS, RESTLESS_FROM = 3.0, 25
LIMIT_MAX = 60
YES_S, NO_S, NONE_S = 3, 10, 3


@dataclass(frozen=True)
class Level:
    limit: int
    usual: int                                            # the middle second, for the curve
    rssi: Optional[int]


class Seconds:
    """Gathers the board's lines (four a second) into one value for each second."""

    def __init__(self) -> None:
        self._at: Optional[int] = None
        self._lines: List[Tuple[int, int, Optional[int]]] = []

    def line(self, at: float, score: int, n: int, rssi: Optional[int]) -> list:
        """The seconds that ended before this line: (second, value or None, dBm or None)."""
        out = self.until(at)
        self._lines.append((score, n, rssi))
        return out

    def until(self, at: float) -> list:
        """The same without a line: a silent board must become None, not calm."""
        now, out = int(at), []
        if self._at is None or now < self._at:
            self._at, self._lines = now, []
            return out
        while self._at < now and len(out) < 60:
            out.append((self._at, *second(self._lines)))
            self._at, self._lines = self._at + 1, []
        if self._at < now:                                # a very long hole
            self._at = now
        return out


def second(lines: Sequence[Tuple[int, int, Optional[int]]]
           ) -> Tuple[Optional[float], Optional[int]]:
    """One second: the middle score of its lines, None when too little was measured."""
    good = [(s, r) for s, n, r in lines if n > 0]
    if not good or sum(n for _, n, _ in lines) < ENOUGH:
        return None, None
    heard = [r for _, r in good if r is not None]
    return median(s for s, _ in good), (int(median(heard)) if heard else None)


def learn(values: Sequence[Optional[float]], rssi: Sequence[Optional[int]] = ()
          ) -> Union[Level, str]:
    """The limit from LEARN_S calm seconds, or why not: "thin" or "restless"."""
    v = sorted(x for x in values if x is not None)
    if len(v) < LEARN_MIN:
        return "thin"
    middle, top = median(v), v[-1]
    limit = max(FACTOR * top, top + ABOVE)
    if top > max(RESTLESS * middle, RESTLESS_FROM) or limit > LIMIT_MAX:
        return "restless"
    heard = [r for r in rssi if r is not None]
    return Level(round(limit), round(middle), int(median(heard)) if heard else None)


class Judge:
    """True, False or None. None is "not measured" and never becomes False by itself."""

    def __init__(self, limit: float) -> None:
        self.limit = limit
        self.moving: Optional[bool] = None
        self._up = self._down = self._none = 0

    def second(self, value: Optional[float]) -> Optional[bool]:
        if value is None:
            self._up = self._down = 0
            self._none += 1
            if self._none >= NONE_S:
                self.moving = None
            return self.moving
        self._none = 0
        if value > self.limit:
            self._up, self._down = self._up + 1, 0
            if self._up >= YES_S:
                self.moving = True
        else:
            self._up, self._down = 0, self._down + 1
            if self._down >= NO_S:
                self.moving = False
        return self.moving


class Hour:
    """60 numbers, one a minute: the share of its measured seconds with movement, None = a hole."""

    def __init__(self) -> None:
        self._minutes: Deque[Optional[float]] = deque(maxlen=60)
        self._now: List[Optional[bool]] = []

    def second(self, moving: Optional[bool]) -> None:
        self._now.append(moving)
        if len(self._now) == 60:
            seen = [m for m in self._now if m is not None]
            self._minutes.append(sum(seen) / len(seen) if len(seen) >= 30 else None)
            self._now = []

    def minutes(self) -> List[Optional[float]]:
        return list(self._minutes)
