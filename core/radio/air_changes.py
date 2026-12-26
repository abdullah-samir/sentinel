# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The moments of a recording at which a part of the band clearly changed: something began to send
or stopped.

For every second the ten before it are held against the ten after it, in pieces of the band as
wide as Wi-Fi and in small ones. Traffic of people comes in packs of some seconds, so the mean
alone says little. It counts as a change only when nearly all seconds of one side are busier
than nearly all of the other, by a lot, and by far more than they differ among themselves.

Pure functions, no clock, no file.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from statistics import fmean, pvariance
from typing import Dict, List, Optional, Sequence, Tuple

from core.radio.air_looks import Looks

SIDE, FEWEST = 10, 6                       # seconds before and after; at the edges fewer
MORE = .08                                 # of the looks: a smaller change is not told
TIMES = 2.5                                # ... and so many times as much
FAR = 7.0                                  # ... and so many times its own error
APART = 5                                  # seconds: what changes together is one event
MOST = 12
PIECES = tuple((lo, lo + 16) for lo in range(4, 65, 5)) \
    + tuple((lo, lo + 4) for lo in range(0, 80, 5))


@dataclass(frozen=True)
class Change:
    second: int                            # when: between this second and the one before
    lo: int                                # places: 2400 + n MHz
    hi: int
    before: float                          # share of the looks there
    after: float

    @property
    def size(self) -> float:
        return abs(self.after - self.before)


def find(looks: Looks) -> List[Change]:
    """In their order in time, the largest :data:`MOST` of them."""
    found: List[Change] = []
    for lo, hi in PIECES:
        places = [n for n in range(lo, hi + 1) if n in looks.heard]
        if len(places) * 2 > hi - lo:
            found += _in_piece(looks, places)
    found.sort(key=lambda c: -c.size)
    out: List[Change] = []
    for c in found:
        c = _spread(looks, c)
        if not any(abs(c.second - x.second) <= APART
                   and min(c.hi, x.hi) >= max(c.lo, x.lo) - 3 for x in out):
            out.append(c)
    return sorted(out[:MOST], key=lambda c: (c.second, c.lo))


def _in_piece(looks: Looks, places: Sequence[int]) -> List[Change]:
    share = {s: x.share(places) for s, x in looks.seconds.items() if x.looks >= 4}
    passed: Dict[int, Change] = {}
    for s in range(FEWEST, max(share, default=0) + 2 - FEWEST):
        before, after = _sides(share, s)
        if _differ(before, after):
            passed[s] = Change(s, places[0], places[-1], fmean(before), fmean(after))
    out: List[Change] = []
    for c in sorted(passed.values(), key=lambda c: -c.size):       # of one step the best second
        if all(abs(c.second - x.second) > APART for x in out):
            out.append(c)
    return out


def _sides(share: Dict[int, float], s: int) -> Tuple[List[float], List[float]]:
    return ([share[i] for i in range(s - SIDE, s) if i in share],
            [share[i] for i in range(s, s + SIDE) if i in share])


def _differ(a: List[float], b: List[float]) -> bool:
    if min(len(a), len(b)) < FEWEST:
        return False
    low, high = (a, b) if fmean(a) < fmean(b) else (b, a)
    step = fmean(high) - fmean(low)
    if step < MORE or fmean(high) < TIMES * fmean(low):
        return False
    if sorted(high)[1] <= sorted(low)[-2] or min(high) <= fmean(low):
        return False
    # neighbouring seconds are alike, so they count for half of their number
    error = math.sqrt(2 * pvariance(a) / len(a) + 2 * pvariance(b) / len(b))
    return step >= FAR * error


def _spread(looks: Looks, c: Change) -> Change:
    """The places that changed together with this piece."""
    sides = []
    for seconds in (range(c.second - SIDE, c.second), range(c.second, c.second + SIDE)):
        there = [looks.seconds[s] for s in seconds if s in looks.seconds]
        n = sum(x.looks for x in there)
        sides.append([sum(x.hits[p] for x in there) / n for p in range(len(there[0].hits))])
    sign = 1 if c.after > c.before else -1
    step = {p: sign * (sides[1][p] - sides[0][p]) for p in looks.heard}
    top: Optional[int] = max((p for p in step if c.lo <= p <= c.hi), key=step.get)
    ends = []
    for way in (-1, 1):
        p, end, miss = top + way, top, 0
        while p in step and miss <= 2:
            end, miss = (p, 0) if step[p] >= .35 * step[top] else (end, miss + 1)
            p += way
        ends.append(end)
    places = range(ends[0], ends[1] + 1)
    return Change(c.second, ends[0], ends[1], *(fmean(side[p] for p in places) for side in sides))


__all__ = ["Change", "find"]
