# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What comes back regularly in a recording: every 0.3 to 30 seconds, at the same place.

The band is cut into overlapping pieces. In each, a *beginning* is a look that meets something
where the look before met nothing. If something comes back every P seconds, its beginnings all
stand at the same point of a clock that goes round in P.

Chance puts some there as well, and one tries tens of thousands of periods in dozens of places.
So a period counts only if chance would hardly make it in any of them: for every round it is
known how many beginnings there were, and so how likely one of them stands at that point by
accident. That also holds for traffic that comes in packs, because a pack fills one round, not
many. At last the same looks are put into a shuffled order, again and again: if the search finds
anything nearly as good there, nothing is said.

What it cannot see: something shorter than a look (47.5 ms for the whole band, ten times a
second) is met only now and then, and a period needs :data:`ROUNDS` rounds at least.

Pure functions, no clock, no file.
"""
from __future__ import annotations

import math
import random
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass, replace
from statistics import median
from typing import List, Optional, Sequence, Set, Tuple

from core.radio.air_looks import Looks
from core.radio.air_range import PLACES

SHORTEST, LONGEST = .3, 30.0               # seconds
FEWEST = 100                               # single looks
ROUNDS = 5                                 # that a period needs
MET = .3                                   # ... in so many of them it must have been there; a
SELDOM = .1                                # part of a period that was found already: this is enough
WINDOW = .1                                # seconds before and after: looks are that far apart
CHANCE = .003                              # of any false find in a whole recording
SHUFFLES = 20
TRIES = 12                                 # periods that are looked at closely in one piece
CROWDED = .4                               # a piece that is busy in more looks has no beginnings
SENDERS_MAX = 5                            # different ones that are told
# Pieces of the band: narrow senders, Bluetooth and Zigbee, Wi-Fi.
PIECES = tuple((lo, lo + 3) for lo in range(0, 81, 2)) \
    + tuple((lo, lo + 9) for lo in range(0, 75, 5)) \
    + tuple((lo, lo + 16) for lo in range(4, 65, 5)) + ((0, PLACES - 1),)
_Row = Tuple[float, int, int]              # second, bits of both radios


@dataclass(frozen=True)
class Repeat:
    lo: int                                # places: 2400 + n MHz
    hi: int
    every: float                           # seconds
    met: int                               # rounds in which it was there ...
    rounds: int                            # ... of so many in which somebody listened
    score: float                           # how far beyond chance: natural logarithm
    usual: float = 0.0                     # rounds in which chance alone would have been there


def reach(looks: Looks) -> Optional[Tuple[float, float]]:
    """The shortest and the longest period that these looks can show; None: they show none."""
    times = [ms / 1000 for ms, *_ in looks.single]
    if len(times) < FEWEST:
        return None
    each = median(b - a for a, b in zip(times, times[1:]))
    shortest, longest = _limits(times[-1] - times[0], each)
    return (shortest, longest) if shortest < longest else None


def _limits(length: float, each: float) -> Tuple[float, float]:
    """``each``: seconds from look to look. What is quicker than three of them melts together."""
    return max(SHORTEST, 3.2 * each), min(LONGEST, length / ROUNDS)


def find(looks: Looks, seed: int = 1) -> List[Repeat]:
    """The surest first. Works on single looks only: a whole sweep of ten passes lasts too
    long to say when something began."""
    rows = _rows(looks)
    if len(rows) < FEWEST:
        return []
    each = median(b[0] - a[0] for a, b in zip(rows, rows[1:]))
    found: List[Tuple[Repeat, Tuple[int, int], float]] = []
    for piece in PIECES:
        if not set(range(piece[0], piece[1] + 1)) & set(looks.heard):
            continue
        busy = _busy(rows, piece)
        best = _best(rows, busy, each)
        if best is not None:
            found.append((best[0], piece, best[1]))
    found.sort(key=lambda x: -x[0].score)
    out: List[Repeat] = []
    chance = random.Random(seed)
    for r, piece, phase in found:
        if len(out) >= SENDERS_MAX:
            break
        lo, hi = _where(rows, r, phase, piece, looks.heard)
        r = replace(r, lo=lo, hi=hi)
        if any(_same(r, x) for x in out) or _by_chance(rows, piece, each, r.score, chance):
            continue
        out.append(r)
    return out


def _rows(looks: Looks) -> List[_Row]:
    """The single looks as numbers: bit n is place n."""
    shift = looks.first

    def number(bits: Optional[str]) -> int:
        return int(bits[::-1], 2) << shift if bits else 0
    return [(ms / 1000, number(a), number(b)) for ms, a, b in looks.single]


def _busy(rows: Sequence[_Row], piece: Tuple[int, int]) -> List[bool]:
    """Did a look meet something in this piece? Two hits at least, and a quarter of it."""
    wide = piece[1] - piece[0] + 1
    mask, need = (1 << wide) - 1 << piece[0], max(2, wide / 2)
    return [(a & mask).bit_count() + (b & mask).bit_count() >= need for _, a, b in rows]


def _beginnings(rows: Sequence[_Row], busy: Sequence[bool], each: float) -> List[float]:
    """When something began. After a pause nobody knows."""
    return [rows[i][0] for i in range(1, len(rows))
            if busy[i] and not busy[i - 1] and rows[i][0] - rows[i - 1][0] <= 3 * each]


# --------------------------------------------------------------------------- the search
def _best(rows: Sequence[_Row], busy: Sequence[bool],
          each: float) -> Optional[Tuple[Repeat, float]]:
    """The period of this piece that is farthest beyond chance, and its point on the clock.
    None when there is none."""
    if sum(busy) > CROWDED * len(rows):
        return None
    starts = _beginnings(rows, busy, each)
    if len(starts) < ROUNDS:
        return None
    length = rows[-1][0] - rows[0][0]
    shortest, longest = _limits(length, each)
    best: Optional[Tuple[Repeat, float]] = None
    for lag in _lags(starts, shortest, longest, length):
        every = _refined(starts, lag, length)
        if shortest <= every <= longest:
            got = _judge(rows, starts, every, each)
            if got and (best is None or got[0].score > best[0].score):
                best = got
    return best and _shorter(rows, starts, best, shortest, length, each)


def _shorter(rows: Sequence[_Row], starts: Sequence[float], best: Tuple[Repeat, float],
             shortest: float, length: float, each: float) -> Tuple[Repeat, float]:
    """Something short is met so seldom that at first only a multiple of its period stands out.
    When it was also there in the rounds between, more often than by chance, the shorter
    period is the right one."""
    found = [best]
    for part in range(2, 13):
        if best[0].every / part < shortest:
            break
        got = _judge(rows, starts, _refined(starts, best[0].every / part, length), each, SELDOM)
        if got is None:
            continue
        more = got[0].met - best[0].met
        usual = max(.1, got[0].usual * (1 - best[0].rounds / got[0].rounds))
        if more >= 3 and more > usual and more * math.log(more / usual) - more + usual >= 4.6:
            found.append(got)
    return max(found[1:] or found, key=lambda x: x[0].score)


def _reach(every: float) -> float:
    """Seconds by which something may come early or late. Few things keep time to a hundredth."""
    return max(WINDOW, every / 100)


def _lags(starts: Sequence[float], shortest: float, longest: float,
          length: float) -> List[float]:
    """Distances that occur more often than their neighbours do, and often enough for something
    that was there in :data:`MET` of the rounds."""
    count: Counter = Counter()
    for i, t in enumerate(starts):
        for u in starts[i + 1:bisect_right(starts, t + longest + WINDOW)]:
            count[int((u - t) / WINDOW)] += 1
    end = int(longest / WINDOW) + 1
    row = [count[i] for i in range(end + 12)]
    peaks = []
    for i in range(int(shortest / WINDOW), end):
        here = row[i] + row[i + 1]
        around = row[max(0, i - 9):max(0, i - 1)] + row[i + 3:i + 11]
        usual = 2 * sum(around) / max(1, len(around))
        if here >= max(3, .6 * MET ** 2 * length / ((i + 1) * WINDOW)):
            peaks.append(((here - usual) / math.sqrt(usual + 1), (i + 1) * WINDOW))
    peaks.sort(reverse=True)
    out: List[float] = []
    for _, lag in peaks:
        if all(abs(lag - x) > 1.5 * WINDOW for x in out):
            out.append(lag)
        if len(out) == TRIES:
            break
    return out


def _refined(starts: Sequence[float], lag: float, length: float) -> float:
    """The period more exactly, from beginnings that are 1, 2, 4, 8 ... rounds apart: there most
    distances lie close together."""
    every, apart, near = lag, 1, 2.5 * WINDOW
    while abs(every - lag) < .2 * lag and apart * every <= length / 2:
        wanted, off = apart * every, []
        for t in starts:
            j = bisect_left(starts, t + wanted - near)
            while j < len(starts) and starts[j] - t <= wanted + near:
                off.append(starts[j] - t - wanted)
                j += 1
        off.sort()
        most, begin = 0, 0
        for i, x in enumerate(off):
            n = bisect_right(off, x + 2 * WINDOW) - i
            if n > most:
                most, begin = n, i
        if not most:
            break
        every += median(off[begin:begin + most]) / apart
        apart *= 2
    return every


def _judge(rows: Sequence[_Row], starts: Sequence[float], every: float, each: float,
           least: float = MET) -> Optional[Tuple[Repeat, float]]:
    """How good is this period? The point on the clock where most beginnings are, in how many
    rounds one was there, and how likely chance alone does that."""
    reach = _reach(every)
    phases = sorted((t % every, t) for t in starts)
    points = [p for p, _ in phases] + [p + every for p, _ in phases]
    most, point = 0, 0.0
    for i, p in enumerate(points[:len(phases)]):
        n = bisect_right(points, p + 2 * reach) - i
        if n > most:
            inside = points[i:i + n]
            most, point = n, (inside[0] + inside[-1]) / 2
    # rounds are counted so that the point is in the middle of each
    length = rows[-1][0] - rows[0][0]
    offset = point - every / 2
    in_round: Counter = Counter()
    met = set()
    for t in starts:
        number, rest = divmod(t - offset, every)
        in_round[number] += 1
        if abs(rest - every / 2) <= reach:
            met.add(number)
    part = min(1.0, 2 * reach / every)
    odds = {n: 1 - (1 - part) ** k for n, k in in_round.items()}
    tried = len(PIECES) * math.log(LONGEST / SHORTEST) * length / reach * max(1, every / reach / 2)
    limit = math.log(tried / CHANCE)
    known = least < MET                        # a part of what was found is no new find
    if len(met) < ROUNDS or not known and -_log_chance(list(odds.values()), len(met)) <= limit:
        return None                            # most end here, before the slow part
    rounds = _listened(rows, offset, every, reach, each)
    met &= rounds
    chances = [odds[n] for n in rounds if n in odds]
    score = -_log_chance(chances, len(met)) - limit
    if score <= 0 and not known or len(rounds) < ROUNDS \
            or len(met) < max(ROUNDS, least * len(rounds)):
        return None
    return Repeat(0, 0, every, len(met), len(rounds), score, sum(chances)), point % every


def _listened(rows: Sequence[_Row], offset: float, every: float, reach: float,
              each: float) -> Set[float]:
    """The rounds in which somebody looked at their middle."""
    out = set()
    for (t, _, _), (u, _, _) in zip(rows, rows[1:]):
        if u - t <= 3 * each:
            number, rest = divmod(u - offset, every)
            if abs(rest - every / 2) <= reach:
                out.add(number)
    return out


def _log_chance(odds: Sequence[float], met: int) -> float:
    """The logarithm of the chance that at least ``met`` of these come true. Exact for few
    rounds, for many the bound of Chernoff, which is never too low."""
    if met > len(odds):
        return -math.inf
    if len(odds) <= 80:
        row = [1.0] + [0.0] * len(odds)
        for i, p in enumerate(odds, 1):
            for k in range(i, 0, -1):
                row[k] += p * (row[k - 1] - row[k])
            row[0] *= 1 - p
        return math.log(max(1e-300, sum(row[met:])))
    usual = sum(odds)
    return 0.0 if met <= usual else met - usual - met * math.log(met / usual)


# --------------------------------------------------------------------------- the checks
def _by_chance(rows: Sequence[_Row], piece: Tuple[int, int], each: float, score: float,
               chance: random.Random) -> bool:
    """Does the search find something half as good when the same looks stand in a shuffled
    order?"""
    order = _busy(rows, piece)
    for _ in range(SHUFFLES):
        chance.shuffle(order)
        got = _best(rows, order, each)
        if got and got[0].score > score / 2:
            return True
    return False


def _where(rows: Sequence[_Row], r: Repeat, point: float, piece: Tuple[int, int],
           heard: Sequence[int]) -> Tuple[int, int]:
    """The places that are busier when it comes than between."""
    inside, between = [0] * PLACES, [0] * PLACES
    n_in = n_between = 0
    for t, a, b in rows:
        rest = (t - point + r.every / 2) % r.every - r.every / 2
        near = abs(rest) <= _reach(r.every)
        if not near and abs(rest) < 2 * _reach(r.every):
            continue
        n_in, n_between = n_in + near, n_between + (not near)
        target = inside if near else between
        for bits in (a, b):
            while bits:
                low = bits & -bits
                place = low.bit_length() - 1
                if place < PLACES:
                    target[place] += 1
                bits ^= low
    more = {n: inside[n] / max(1, n_in) - between[n] / max(1, n_between) for n in heard}
    middle = [n for n in range(piece[0], piece[1] + 1) if n in more]
    top = max(middle, key=more.get)
    ends = []
    for step in (-1, 1):
        n, end, miss = top + step, top, 0
        while n in more and miss <= 2:
            end, miss = (n, 0) if more[n] >= .4 * more[top] else (end, miss + 1)
            n += step
        ends.append(end)
    return ends[0], ends[1]


def _same(a: Repeat, b: Repeat) -> bool:
    """The same sender in another piece, or a multiple of its period."""
    if min(a.hi, b.hi) < max(a.lo, b.lo) - 2:
        return False
    ratio = max(a.every, b.every) / min(a.every, b.every)
    near = round(ratio)
    return near <= 12 and abs(ratio - near) <= .02 * near


__all__ = ["Repeat", "find"]
