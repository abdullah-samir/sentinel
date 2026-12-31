# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""From the strengths of single frames to a calm "warm, getting warmer" (feature 4, Find it).

Pure: no clock, no files, no threads. Times are steady seconds, strengths dBm. The numbers were
chosen with invented walks through invented flats; nobody has walked with them yet. ``NEAR``
above all is a guess until somebody has stood one metre from a few real devices.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from statistics import median
from typing import Deque, List, Optional, Sequence, Tuple

from core import bands

WORDS = ("Very cold", "Cold", "Cool", "Warm", "Hot", "Very hot")

BAR_S = 2.0                     # the word follows the mean of what was heard in this time
NEW_S, OLD_S = 2.0, 3.0         # the direction: the newest seconds against those before them
NEED = 5                        # values needed in both: with two a second it would be chance
RISE_DB = 5.0                   # so much more is "warmer"; it stays until half of it is gone
STEP_DB, HOLD_DB = 8.0, 3.0     # width of a step; it is left only so far beyond its edge
WORD_S, WAY_S = 5.0, 3.0        # so old may the newest value be for a word, for a direction
# "Very hot" from here, on 2.4 GHz. On 5 GHz the same spot is 6 to 10 dB weaker: another scale.
NEAR = {"board": -34.0, "adapter": -39.0, "link": -39.0, "search": -39.0}
FIVE_DB = 8.0

Value = Tuple[float, float]     # (when, dBm)


def near(ear: str, channel: Optional[int]) -> float:
    """From how many dBm on is it "Very hot" for this ear on this channel?"""
    return NEAR[ear] - (FIVE_DB if bands.band(channel) == "5" else 0.0)


def usable(dbm) -> bool:
    """0 is what the adapter's driver writes when it measured nothing, -1 a common "unknown"."""
    return isinstance(dbm, (int, float)) and not isinstance(dbm, bool) and -100 <= dbm <= -5


@dataclass(frozen=True)
class Reading:
    rssi: Optional[int] = None          # calm strength; None when nothing was heard for WORD_S
    step: Optional[int] = None          # 0..5, an index of WORDS
    way: int = 0                        # 1 warmer, -1 colder, 0 no change or not known


class Meter:
    """One search with one ear. A new ear or a new device needs a new meter: another scale."""

    def __init__(self, near: float = NEAR["board"]) -> None:
        self.near = near
        self._best: Optional[Value] = None                     # of the strongest spot
        self._rows: Deque[Value] = deque(maxlen=320)           # four a second for 80 seconds
        self._step: Optional[int] = None
        self._way = 0

    def add(self, at: float, strengths: Sequence[float]) -> bool:
        """Everything heard since the last turn (0.25 s), as one value: its median. A download
        of the device with hundreds of frames must not outweigh the quiet moments."""
        good = [s for s in strengths if usable(s)]
        if not good or (self._rows and at < self._rows[-1][0]):
            return False
        self._rows.append((at, float(median(good))))
        return True

    def _after(self, start: float) -> List[Value]:
        """The values since then, the newest first."""
        out = []
        for row in reversed(self._rows):
            if row[0] <= start:
                break
            out.append(row)
        return out

    def _mean(self, start: float, end: float) -> Tuple[Optional[float], int]:
        v = [s for at, s in self._after(start) if at <= end]
        return (sum(v) / len(v) if v else None), len(v)

    def read(self, now: float) -> Reading:
        last = self._rows[-1][0] if self._rows else None
        if last is None or now - last > WORD_S:                 # silence has no temperature
            self._step, self._way = None, 0
            return Reading()
        value, count = self._mean(now - BAR_S, now)
        if value is None:                                       # the last ones keep their place
            value, count = self._mean(last - BAR_S, last)
        self._step = step_of(value, self.near, self._step)
        self._way = self._turn(now) if now - last <= WAY_S else 0
        if count > 1 and (self._best is None or value > self._best[1]):
            self._best = (now, value)
        return Reading(round(value), self._step, self._way)

    def _turn(self, now: float) -> int:
        if not self.can_tell(now):
            return 0
        rise = self._mean(now - NEW_S, now)[0] - self._mean(now - NEW_S - OLD_S, now - NEW_S)[0]
        if self._way and self._way * rise >= RISE_DB / 2:
            return self._way
        return 1 if rise >= RISE_DB else -1 if rise <= -RISE_DB else 0

    def can_tell(self, now: float) -> bool:
        """Are there enough values for a direction? If not: "Stand still for 5 s"."""
        return (self._mean(now - NEW_S, now)[1] >= NEED
                and self._mean(now - NEW_S - OLD_S, now - NEW_S)[1] >= NEED)

    def strongest(self, now: float) -> Optional[Tuple[float, float]]:
        """(dBm, seconds ago) of the strongest spot of this search."""
        return None if self._best is None else (self._best[1], now - self._best[0])

    def series(self, now: float, seconds: int = 60) -> List[Optional[int]]:
        """One value a second, the newest last; None = nothing heard in that second."""
        out: List[List[float]] = [[] for _ in range(seconds)]
        for at, s in self._after(now - seconds):
            out[seconds - 1 - int(now - at)].append(s)
        return [round(sum(v) / len(v)) if v else None for v in out]

    def still(self, now: float) -> bool:
        """Nothing has changed for a minute: is anybody carrying the box at all?"""
        spans: List[List[float]] = [[] for _ in range(6)]
        for at, s in self._after(now - 60):
            spans[int((now - at) // 10)].append(s)
        if any(len(v) < 2 for v in spans):
            return False
        means = [sum(v) / len(v) for v in spans]
        return max(means) - min(means) < 6

    def seldom(self, now: float) -> bool:
        """It speaks only now and then: two silences of more than 5 s in the last 90 s, and less
        than one value a second. A talkative device behind two thick walls is no sleeper."""
        ats = [at for at, _ in self._after(now - 90)]
        return sum(new - old > WORD_S for new, old in zip(ats, ats[1:])) >= 2 \
            and len(ats) < now - ats[-1]

    def two_senders(self, now: float, jump: float = 15.0) -> bool:
        """Do strong and weak frames take turns, six times in 5 s? In invented walks one sender
        almost never did that; a second one with this address does it all the time, unless the
        device itself speaks more often."""
        turns, side, mark = 0, 0, None
        for _at, s in reversed(self._after(now - 5.0)):
            if mark is None:
                mark = s
            elif side >= 0 and s <= mark - jump:
                turns, side, mark = turns + 1, -1, s
            elif side <= 0 and s >= mark + jump:
                turns, side, mark = turns + 1, 1, s
            elif side:
                mark = max(mark, s) if side > 0 else min(mark, s)
        return turns >= 6


def step_of(dbm: float, near: float, last: Optional[int] = None) -> int:
    """0 (very cold) to 5 (very hot), each STEP_DB wide. With ``last`` a step is left only when
    the strength is clearly beyond its edge."""
    step = max(0, min(5, 5 + int((dbm - near) // STEP_DB)))
    if last is not None and step != last:
        edge = near + STEP_DB * (last - 4 if step > last else last - 5)
        if abs(dbm - edge) < HOLD_DB:
            return last
    return step
