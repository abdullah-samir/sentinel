# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: from the board's lines to yes, no or "cannot tell".

Four times a second the board says how much the shape of the router's waves changed (a score
from 0 to 1000) and from how many samples it knows that. Here lines become seconds, a calm
minute becomes a limit, and seconds above or below the limit become an answer. What was not
measured is None all the way through and never turns into "no movement".

Pure functions: no clock, no files, no numpy. Every time is a steady second that the caller
hands in, so a clock that jumps cannot disturb it. The numbers come from recordings of other
boards. Ours fits them so far: in its first two minutes (26 December 2026) a second had 12 to 102
while somebody was about, and 0 to 18, mostly 7, when it was calm.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from statistics import median
from typing import Deque, List, Optional, Sequence, Tuple, Union

ENOUGH = 8                                 # samples in one second; the pings bring about 18
HOLE_MAX = 60                              # seconds that are told of a longer silence
LEARN_S, LEARN_MIN = 60, 50                # seconds to learn, and how many must be measured
# The limit keeps a distance from the highest calm second, because calm air passes that one
# many times a day. In a good place calm is so low that a factor alone would be no distance.
FACTOR, ABOVE = 1.5, 10
# One second so far above the middle one: something moved. Up to 25 it is only noise.
RESTLESS, RESTLESS_FROM = 3.0, 25
LIMIT_MAX = 60                             # above it: movement all the time, or a noisy place
YES_S, NO_S = 3, 10                        # seconds in a row until the answer changes
NONE_S = 3                                 # so many of the last NO_S not measured: no answer
MINUTE_MIN = 30                            # seconds with an answer, else the minute is a hole

Line = Tuple[int, int, Optional[int]]      # score, samples since the last line, dBm


@dataclass(frozen=True)
class Level:
    """What a calm minute looked like at this place."""
    limit: int                             # above it something moves
    usual: int                             # the middle second
    rssi: Optional[int]                    # the middle strength, to notice a box that was moved


class Seconds:
    """Gathers the board's lines into one value for each second."""

    def __init__(self) -> None:
        self._at: Optional[int] = None     # the second that is being filled
        self._lines: List[Line] = []

    def line(self, at: float, score: int, n: int, rssi: Optional[int]) -> list:
        """The seconds that ended before this line: ``(second, value or None, dBm or None)``."""
        out = self.until(at)
        self._lines.append((score, n, rssi))
        return out

    def until(self, at: float) -> list:
        """The same without a line. Ask it all the time: the seconds of a board that has
        fallen silent must become None, not go missing. A very long silence is cut short."""
        now, out = int(at), []
        if self._at is None or now < self._at:
            self._at, self._lines = now, []
        while self._at < now and len(out) < HOLE_MAX:
            out.append((self._at, *second(self._lines)))
            self._at, self._lines = self._at + 1, []
        self._at = now
        return out


def second(lines: Sequence[Line]) -> Tuple[Optional[float], Optional[int]]:
    """One second: the middle score and strength of its lines, None when too little was
    measured. The samples decide that, never the score: 0 is a real value of calm air."""
    good = [(score, rssi) for score, n, rssi in lines if n > 0]
    if sum(n for _, n, _ in lines) < ENOUGH:
        return None, None
    heard = [rssi for _, rssi in good if rssi is not None]
    return median(score for score, _ in good), int(median(heard)) if heard else None


def learn(values: Sequence[Optional[float]], rssi: Sequence[Optional[int]] = ()
          ) -> Union[Level, str]:
    """The level from LEARN_S seconds in which nothing should have moved, or why there is
    none: "thin" (too little was measured) or "restless" (something moved, or it is as noisy
    here as if something did)."""
    calm = [v for v in values if v is not None]
    if len(calm) < LEARN_MIN:
        return "thin"
    middle, top = median(calm), max(calm)
    limit = max(FACTOR * top, top + ABOVE)
    if top > max(RESTLESS * middle, RESTLESS_FROM) or limit > LIMIT_MAX:
        return "restless"
    heard = [r for r in rssi if r is not None]
    return Level(round(limit), round(middle), int(median(heard)) if heard else None)


def to_go(values: Sequence[Optional[float]]) -> int:
    """Seconds until there has been a calm minute, if nothing moves from now on. Every second that
    is too restless for :func:`learn` begins the minute anew."""
    seen = sorted(v for v in values if v is not None)
    low = seen[len(seen) // 4] if seen else 0.0            # calm air, also while somebody is about
    most = min(LIMIT_MAX / FACTOR, max(RESTLESS * low, RESTLESS_FROM))
    calm = 0
    for value in reversed(values):
        if value is not None and value > most:
            break
        calm += 1
    return max(0, LEARN_S - calm)


class Judge:
    """Does something move? True, False, or None for "cannot tell".

    Yes and no need several seconds in a row, so that the answer does not flicker. A second
    that was not measured breaks both rows; one or two of the last ten keep the answer."""

    def __init__(self, limit: float) -> None:
        self.limit = limit
        self.moving: Optional[bool] = None
        self._above = self._below = 0                      # in a row, up to now
        self._holes: Deque[bool] = deque(maxlen=NO_S)

    def second(self, value: Optional[float]) -> Optional[bool]:
        """The answer after one more second."""
        hole = value is None
        above = not hole and value > self.limit
        self._holes.append(hole)
        self._above = self._above + 1 if above else 0
        self._below = self._below + 1 if not hole and not above else 0
        if self._above >= YES_S:
            self.moving = True
        elif self._below >= NO_S:
            self.moving = False
        elif sum(self._holes) >= NONE_S:
            self.moving = None
        return self.moving


class Hour:
    """The last 60 minutes, only as the share of each one's seconds with movement."""

    def __init__(self) -> None:
        self._minutes: Deque[Optional[float]] = deque(maxlen=60)
        self._now: List[Optional[bool]] = []

    def second(self, moving: Optional[bool]) -> None:
        self._now.append(moving)
        if len(self._now) == 60:
            told = [m for m in self._now if m is not None]
            self._minutes.append(sum(told) / len(told) if len(told) >= MINUTE_MIN else None)
            self._now = []

    def minutes(self) -> List[Optional[float]]:
        """The minutes that are over, up to 60, the newest last: 0 to 1, None for a hole."""
        return list(self._minutes)
