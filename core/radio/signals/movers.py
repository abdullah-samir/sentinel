# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who moves: on which lines, how quickly, what is only a machine, and how many at least.

Nothing here was learned from people who moved somewhere. Each limit is a chance: how rarely noise
alone looks like this.

**Movement.** What a body adds to a wave is smooth over the carriers, because its way is only some
metres longer than the straight one, and it is slower than some 16 Hz. So it can lie in a few of the
104 directions of the clean stream only, and they follow from the still picture and the speed of light
(:func:`directions`). Everything that lies elsewhere is noise, measured *at the same moment*. The ratio of
the two has a known distribution (F) when nothing moves: no calm minute is needed, and noise that grows does
not look like movement (matched subspace detector, Scharf and Friedlander 1994). Slower than .7 Hz
is left out: that is breath, and ``still.py`` looks after it. The wildest wave of each look is
left out, too: one crash on the air is no movement.

**Its own noise.** Where the smooth directions are always a little louder than the others, the
quietest fifth of the last minutes shows it, and the line is measured by that (:class:`Usual`). Noise
is new in every wave; when somebody moves, neighbours in time go together (WiDetect, Zhang et al. 2019).
So who walks about from the beginning, without a pause, is not taken for noise, and is found by
this alone after ten seconds to half a minute.

**A machine** does the same again and again: what the line shows now, it showed one period ago, and ten
periods ago. No person does that, not even a sleeping one. Its lines are measured by what the machine
usually does, so that somebody who moves besides it is still seen.

**Speed.** The quicker somebody walks, the sooner his waves forget what they were (:class:`Memory`; the
idea of WiSpeed, Zhang et al. 2018). It needs 50 waves a second; with fewer nothing is said.

**At least two.** One person disturbs many lines, some more, some less, and which ones changes as he walks. So
neither the number of restless lines nor how they change says anything. But whoever stops, stops
on all lines at once, and what he does weaker is weaker on all lines by as much. When one line falls from loud
to calm within a second, or rises so, and another loud line does not change at that moment, no
single body can have done both (:class:`Apart`). Two who walk side by side, or never rest, count as one.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

from core.radio.signals.front import CHANNELS, Stream
from core.radio.signals.mind import Movement, Moving
from core.radio.signals.rows import CARRIERS, NUMBER

LIGHT, APART_HZ, WAVE = 299_792_458.0, 312_500.0, .123
WAYS = np.arange(-20.0, 61.0, 4.0)         # metres: ways over a body beside the still ones
USUAL_WAY = 15.0                           # ... each so many metres count a third
WIDTH = 8                                  # directions in which a movement can lie
SLOWEST, QUICKEST = .7, 16.0               # Hz: below is breath, above moves nobody at home
LOOKS = (1.0, 2.5, 6.0)                    # seconds; all three are tried
GATHER, FEWER = 40, 70                     # waves a second, waves: see looks()
RINGS = .1                                 # a breath has quicker parts, too: never more than this
FEW = 5                                    # waves: with fewer nothing can be said
FIRST_LEVEL = 12.0                         # see unknown()
CRASH_EACH = 25                            # one of so many waves is left out, at least one


# --- which directions ------------------------------------------------------------------
def directions(still: np.ndarray, back: np.ndarray) -> np.ndarray:
    """The directions (104 x WIDTH) of the white channels in which a movement can lie, the likeliest
    first. ``back``: the way from the white channels to the plain ones."""
    strong = np.abs(still).astype(float)
    turn = still.conj() / np.maximum(strong, 1e-9)
    v = np.exp(-2j * np.pi * APART_HZ / LIGHT * np.outer(WAYS, NUMBER)) * turn
    v *= np.exp(-np.abs(WAYS) / USUAL_WAY / 2)[:, None]
    plain = np.block([[v.real, v.imag], [-v.imag, v.real]])
    # Phase and delay were fitted away: in these two directions nothing is left.
    none = np.zeros(CARRIERS)
    gone, _ = np.linalg.qr(np.stack([np.r_[none, strong], np.r_[none, strong * NUMBER]], axis=1))
    white = np.linalg.solve(back.astype(float).T, (plain - plain @ gone @ gone.T).T)
    size, turned = np.linalg.eigh(white.T @ white)
    size, turned = size[:-WIDTH - 1:-1], turned[:, :-WIDTH - 1:-1]
    return (white @ turned / np.sqrt(np.maximum(size, 1e-30))).astype(np.float32)


@dataclass
class Seen:
    """What this file needs of one line at one moment."""
    now: float
    t: np.ndarray                          # true times of the last 8 s
    z: np.ndarray                          # n x WIDTH: the directions of movement
    rest: np.ndarray                       # n: energy in the other ones, only noise
    rate: float
    size: np.ndarray                       # WIDTH x WIDTH: from here to shares of the whole wave
    learned: float = 1.0                   # how well its noise is known
    slow: Optional[Tuple[np.ndarray, np.ndarray]] = None   # (z, waves) of 8 slots a second


class Eye:
    """Turns the streams of one line into :class:`Seen`."""

    def __init__(self) -> None:
        self._still: Optional[np.ndarray] = None
        self._turn = self._size = np.zeros(0)

    def see(self, s: Stream, slow: bool) -> Seen:
        if s.still is not self._still:
            self._still, self._turn = s.still, directions(s.still, s._back)
            way = self._turn.T @ s._back
            self._size = way @ way.T / float(np.sum(np.abs(s.still) ** 2))
        z = s.x @ self._turn
        rest = np.einsum("ij,ij->i", s.x, s.x) - np.einsum("ij,ij->i", z, z)
        long = None
        if slow:
            _, x, n = s.slow()
            long = (x @ self._turn).astype(float), n
        return Seen(s.now, s.t, z, np.maximum(rest, 0), s.rate, self._size, s.learned, long)


# --- chance ----------------------------------------------------------------------------
def sigmas(ratio: float, a: float, b: float) -> float:
    """How far a ratio of two noises with ``a`` and ``b`` free numbers lies out, as if it were normal
    (Paulson 1942)."""
    root, u, v = max(ratio, 1e-9) ** (1 / 3), 2 / (9 * a), 2 / (9 * b)
    return ((1 - v) * root - (1 - u)) / math.sqrt(v * root * root + u)


def chance(z: float) -> float:
    return .5 * math.erfc(z / math.sqrt(2))


@dataclass
class Look:
    """The movement in the last seconds of one line, beside the noise of the same seconds."""
    ratio: float                           # 1: only noise
    a: int                                 # free numbers in it
    b: int                                 # ... and in the noise
    alike: float                           # sum over neighbours in time, 0 for noise ...
    pairs: float                           # ... whose spread is the root of this
    share: float                           # of the whole wave
    sway: float                            # what is slower than a movement, in the units of ratio


def looks(lines: Sequence[Seen], seconds: float) -> List[Optional[Look]]:
    """All lines at once: one by one it would take five times as long."""
    out: List[Optional[Look]] = [None] * len(lines)
    low = int(2 * seconds * SLOWEST) + 1
    size = [int(np.count_nonzero(s.t > s.now - seconds)) for s in lines]
    good = [i for i, n in enumerate(size) if n >= max(FEW, low + 3)]
    for group in ([i for i in good if size[i] <= FEWER], [i for i in good if size[i] > FEWER]):
        if group:
            for i, x in zip(group, _looks([lines[i] for i in group], [size[i] for i in group],
                                          seconds, low)):
                out[i] = x
    return out


def look(s: Seen, seconds: float) -> Optional[Look]:
    return looks([s], seconds)[0]


def _gather(t: np.ndarray, z: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Many waves a second, put together to 33: what moves is not quicker, and the noise gets less. Times,
    sums, and how many."""
    slot = np.floor(t * 2 * QUICKEST).astype(np.int64)
    first = np.flatnonzero(np.r_[True, np.diff(slot) > 0])
    n = np.diff(np.r_[first, len(t)])
    return np.add.reduceat(t, first) / n, np.add.reduceat(z, first, axis=0), n


def _looks(lines: Sequence[Seen], size: Sequence[int], seconds: float, low: int) -> List[Look]:
    count, most = len(lines), max(size)
    t, w = np.zeros((count, most)), np.zeros((count, most, 1), np.float32)
    z, rest = np.zeros((count, most, WIDTH), np.float32), np.zeros(count)
    for i, (s, n) in enumerate(zip(lines, size)):
        at, some = s.t[-n:], s.z[-n:]
        rest[i] = float(s.rest[-n:].sum()) / (n * (CHANNELS - 2 - WIDTH))
        if n > GATHER * seconds:
            at, some, many = _gather(at, some)
            n = len(at)
            w[i, :n, 0] = np.sqrt(many)
            some = some / w[i, :n]
        else:
            w[i, :n] = 1
        t[i, :n], z[i, :n] = at - s.now + seconds, some
    # The wildest ones out. A place without a wave has the weight 0.
    n = np.count_nonzero(w[..., 0], axis=1)
    middle = (z * w).sum(axis=1, keepdims=True) / (w * w).sum(axis=1, keepdims=True)
    far = np.sum((z - w * middle) ** 2, axis=2) - (w[..., 0] == 0)
    out = 1 + n // CRASH_EACH
    edge = np.take_along_axis(np.sort(far, axis=1), (most - out)[:, None], axis=1)
    w[far >= edge] = 0
    z *= w > 0
    n = n - out
    # What is slow, by least squares over the true times.
    c = np.cos(np.pi / seconds * t[..., None] * np.arange(low)).astype(np.float32) * w
    much = c.transpose(0, 2, 1) @ c
    much[:, range(low), range(low)] += 1e-4 * n[:, None]
    hat = np.linalg.solve(much, c.transpose(0, 2, 1))
    slow = c @ (hat @ z)
    # Taking out the slow part makes neighbours a little unlike each other: by so much.
    less = np.einsum("ijk,ikj->i", c[:, :-1], hat[:, :, 1:]) * WIDTH
    y = z - slow
    mean = (slow * w).sum(axis=1, keepdims=True) / (w * w).sum(axis=1, keepdims=True)
    sway = np.sum((slow - w * mean) ** 2, axis=(1, 2))
    both = y.transpose(0, 2, 1) @ y
    alike = np.einsum("ijk,ijk->i", y[:, 1:], y[:, :-1])
    pairs = np.count_nonzero(w[:, 1:, 0] * w[:, :-1, 0], axis=1) * WIDTH
    made = []
    for i, s in enumerate(lines):
        whole, free = float(both[i].trace()), int(n[i] - low) * WIDTH
        noise = max(rest[i], 1e-9)
        like = float(alike[i]) / max(whole / free, 1e-9) + float(less[i])
        made.append(Look(whole / free / noise, free, size[i] * (CHANNELS - 2 - WIDTH), like,
                         float(pairs[i]), float(np.sum(both[i] * s.size)) / float(np.sum(w[i] ** 2)),
                         float(sway[i]) / free / noise))
    return made


def unknown(learned: float) -> float:
    """So much louder than the others may the directions of movement be while the noise is not
    learned yet: what all carriers of a chip do together was up to 7.5 times in 18 recordings of
    empty rooms by others."""
    return FIRST_LEVEL ** math.sqrt(max(0.0, 1 - learned))


def _part(turn: np.ndarray, z: np.ndarray, many: int) -> Tuple[np.ndarray, np.ndarray]:
    """What the first cosines explain of ``z``, and its squares (WIDTH x WIDTH)."""
    c = np.cos(np.outer(turn, np.arange(many)))
    on = c.T @ z
    much = c.T @ c
    much.flat[::many + 1] += 1e-6 * len(turn)
    solved = np.linalg.solve(much, on)
    return c @ solved, on.T @ solved


# --- what is usual here ----------------------------------------------------------------
BLOCK_S, USUAL_S, USUAL_FROM = 2.5, 300.0, 4
QUIET = .2                                 # the quietest fifth
LEAST, MOST = .3, 2.5                      # times the noise: more is never taken for noise
ALIKE = .02                                # so much alike may neighbours be in calm air
ON_AND_ON = 12                             # blocks: half a minute of movement without a pause
BESIDE, MACHINE_OF = 1.5, 48               # a machine's loudest usual times this: somebody else


class Usual:
    """How loud the directions of movement are on this line when nothing moves."""

    def __init__(self) -> None:
        # Moment, ratio, free numbers, how alike neighbours are, pairs of them.
        self._blocks: Deque[Tuple[float, float, int, float, float]] = deque()
        self._low: Optional[float] = None  # the quietest fifth; None: not known yet
        self._loudest = 1.0
        self._moves = False                # was somebody there most of the time?
        self.on_and_on = 0.0               # sigmas by which it is a movement without a pause

    def add(self, now: float, x: Look) -> None:
        if self._blocks and 0 <= now - self._blocks[-1][0] < BLOCK_S:
            return
        # What is only the quicker part of a breath is alike, too: that does not count.
        alike = x.alike - (ALIKE + RINGS * x.sway / max(x.ratio, .1)) * x.pairs
        self._blocks.append((now, x.ratio, x.a, alike, x.pairs))
        while self._blocks and not 0 <= now - self._blocks[0][0] < USUAL_S:
            self._blocks.popleft()
        n, all_ = len(self._blocks), list(self._blocks)
        if n < USUAL_FROM:
            return
        late = sorted(b[1] for b in all_[-MACHINE_OF:])
        self._loudest = BESIDE * late[int(.9 * (len(late) - 1))]
        order = sorted(all_, key=lambda b: b[1])
        u = 2 / (9 * order[n // 2][2])
        self._low = order[int(QUIET * (n - 1))][1] / (1 - u - .84 * math.sqrt(u)) ** 3
        last = all_[-ON_AND_ON:]
        middle = sorted(b[1] for b in last)[len(last) // 2]
        goes = last[-1][3] + last[-2][3] > 0 and last[-1][1] > .7 * middle
        self.on_and_on = _together(last) if goes else 0.0
        self._moves = max(_together(last), _together(order[:(n + 1) // 2]), _together(all_) - 1) > 2

    def level(self, machine: bool, learned: float) -> float:
        """The noise in the directions of movement beside that in the others."""
        if machine:
            return max(1.0, self._loudest)
        if self._low is None:
            return unknown(learned)
        if self._moves:                    # then he may have become a part of the noise
            return max(LEAST, min(1.0, self._low))
        return max(unknown(learned), min(self._low, MOST))


def _together(blocks: Sequence[Tuple[float, float, int, float, float]]) -> float:
    """Do neighbours in time go together, as they do only when something moves? In sigmas."""
    pairs = sum(b[4] for b in blocks)
    return sum(b[3] for b in blocks) / math.sqrt(pairs) if pairs else 0.0


# --- machines --------------------------------------------------------------------------
PERIOD, BACK_S = (.4, 20.0), (30.0, 60.0)  # seconds: of a machine; so far back it is the same
SAME, OTHER = .9, .3                       # correlation: the same again; in between it was not
STEADY_S = 300.0                           # so long it is remembered after it was seen
NO_MEMORY = .1                             # so little alike after 1/80 s: nobody is so quick
TONES, ONE_TONE = (2.0, 40.0), .4          # Hz of a drum or motor; its share of all that moves
TIMES, TIMES_OF = 6, 8                     # looks that must say so


def repeats(z: np.ndarray, n: np.ndarray, hz: float = 8.0) -> Optional[float]:
    """The period in seconds when the last two minutes show the same thing again and again."""
    there = (n > 0).astype(float)
    if there.sum() < .5 * BACK_S[1] * hz:
        return None
    slots = len(n)
    first = int(np.argmax(there))
    if slots - first < 1.4 * BACK_S[0] * hz:
        return None
    x = (np.arange(slots) - first) / (slots - first)
    slow = np.cos(np.pi * np.outer(x, np.arange(4))) * there[:, None]
    z = z * there[:, None]
    z = z - slow @ np.linalg.solve(slow.T @ slow + 1e-6 * np.eye(4), slow.T @ z)
    long = 2 * slots
    f, g = np.fft.rfft(z, long, axis=0), np.fft.rfft(there, long)
    many = np.fft.irfft(np.abs(g) ** 2, long)[:slots]
    r = np.fft.irfft(np.sum(np.abs(f) ** 2, axis=1), long)[:slots] / np.maximum(many, 1)
    noise = min(z.shape[1] * float(np.mean(1 / n[n > 0])), r[0] - r[1])
    size = max(r[1], (r[0] - noise) / 2)                         # what is new in every wave is not it
    if size < noise / 4:                                          # too little to tell
        return None
    r = np.where(many > .25 * there.sum(), r / size, 0)
    top = min(slots, int(BACK_S[1] * hz))
    # The first time at which it is the same again, after it was not.
    other = np.flatnonzero(r[:top] < OTHER)
    if not len(other):
        return None
    late = np.arange(top)[other[0]:]
    again = late[r[late] > SAME]
    again = again[(again >= PERIOD[0] * hz) & (again <= PERIOD[1] * hz)]
    if not len(again):
        return None
    i = again[0]
    while i + 1 < top and r[i + 1] > r[i]:
        i += 1
    period = float(i)
    k = 2
    while period * k <= top - 2:                                  # and so on, for a minute
        at = int(round(period * k))
        near = np.arange(max(1, at - 2), min(top, at + 3))
        best = near[np.argmax(r[near])]
        if r[best] < SAME:
            return None
        period = best / k
        k += 1
    return period / hz if period * (k - 1) >= BACK_S[0] * hz else None


def tone(s: Seen) -> float:
    """The frequency of the one tone that is most of the movement in eight seconds, or 0. Somebody
    who walks changes his speed and direction all the time and gives many."""
    n = len(s.t)
    z = (s.z - s.z.mean(axis=0)).astype(np.float32)
    noise = float(s.rest.sum()) / (n * (CHANNELS - 2 - WIDTH)) * WIDTH
    size = float(np.sum(z * z)) - n * noise
    if size < n * noise / 4:
        return 0.0
    hz = np.arange(*TONES, .06)
    turn = (2 * np.pi * np.outer(hz, s.t - s.t[0])).astype(np.float32)
    p = np.sum((np.cos(turn) @ z) ** 2 + (np.sin(turn) @ z) ** 2, axis=1) * 2 / n - 2 * noise
    i = int(np.argmax(p))
    return float(hz[i]) if p[i] > ONE_TONE * size else 0.0


class Machine:
    """Does something turn or swing steadily near this line?"""

    def __init__(self) -> None:
        self._until = -1e9
        self._short: Deque[float] = deque(maxlen=TIMES_OF)
        self._tones: Deque[float] = deque(maxlen=3)

    def look(self, s: Seen, memory: Optional["Memory"]) -> None:
        if s.slow is not None:                                     # not at every look
            self._tones.append(tone(s) if memory is not None else 0.0)
            if repeats(*s.slow) is not None or len(self._tones) == 3 and min(self._tones) > 0 \
                    and np.ptp(self._tones) < .15:
                self._until = s.now + STEADY_S
        if memory is not None:
            self._short.append(memory.short)
            if sum(r < NO_MEMORY for r in self._short) >= TIMES:
                self._until = s.now + STEADY_S

    def runs(self, now: float) -> bool:
        return now < self._until


# --- speed -----------------------------------------------------------------------------
SPEED_RATE, SPEED_S = 50.0, 3.0            # waves a second that it takes; seconds of one look
SPEED_SURE = 8.0                           # sigmas of the movement itself
LAG_S, LAGS = .005, 50                     # pairs of waves are sorted into lags of this length
SHORTEST = .016                            # seconds: the shortest lags
HALF = .16                                 # wavelengths walked when the likeness has halved
SLOW_MS, QUICK_MS = .6, 1.7                # metres a second between the words


class Memory:
    """How long the waves of a line remember what they were. Only for a line that gets many.

    Pairs of waves, sorted by the time between them, show how alike a movement is to itself a moment
    later. Noise has no memory and falls out, and it does not matter that the waves come unevenly.
    When somebody has walked a sixth of a wavelength (2 cm), the likeness has halved: with ways that
    come from all sides it would be .18 of it (the square of Bessel's J0 for the two
    halves of each way), in the invented rooms it was .13 to .17 from .3 to 1.8 m/s."""

    def __init__(self, alike: np.ndarray) -> None:
        self.alike = alike                 # for each lag, 1 = the same; nan: no pairs

    @classmethod
    def of(cls, s: Seen) -> Optional["Memory"]:
        new = s.t > s.now - SPEED_S
        n = int(np.count_nonzero(new))
        if n < SPEED_RATE * SPEED_S:
            return None
        t, z = s.t[new], s.z[new]
        z = z - _part(np.pi / SPEED_S * (t - t[0]), z, int(2 * SPEED_S * SLOWEST) + 1)[0]
        noise = float(s.rest[new].sum()) / (n * (CHANNELS - 2 - WIDTH)) * WIDTH
        size = float(np.sum(z * z)) / n - noise
        if size < noise:
            return None
        much, many = np.zeros(LAGS), np.zeros(LAGS)
        for k in range(1, n):
            lag = ((t[k:] - t[:-k]) / LAG_S).astype(int)
            near = lag < LAGS
            if not near.any():
                break
            much += np.bincount(lag[near], np.einsum("ij,ij->i", z[k:], z[:-k])[near], LAGS)
            many += np.bincount(lag[near], minlength=LAGS)
        return cls(np.where(many > 20, much / np.maximum(many, 1) / size, np.nan))

    @property
    def short(self) -> float:
        """How alike two waves are that follow each other at once."""
        first = self.alike[:int(SHORTEST / LAG_S)]
        return float(np.nanmean(first)) if np.isfinite(first).any() else 1.0

    def speed(self) -> Optional[float]:
        """Metres a second, roughly."""
        known = np.flatnonzero(np.isfinite(self.alike))
        r = self.alike[known]
        below = np.flatnonzero(r < .5)
        if not len(below):
            return HALF * WAVE / (LAGS * LAG_S)
        i, at = below[0], (known + .5) * LAG_S
        half = at[0] if i == 0 else \
            at[i - 1] + (r[i - 1] - .5) / (r[i - 1] - r[i]) * (at[i] - at[i - 1])
        return float(HALF * WAVE / half)


def word(speeds: Sequence[float]) -> Optional[str]:
    if len(speeds) < 3:
        return None
    v = float(np.median(speeds))
    return "slow" if v < SLOW_MS else "quick" if v > QUICK_MS else "walk"


# --- at least two ----------------------------------------------------------------------
CALM_DB, LOUD_DB, GOES_ON_DB = 0.0, 12.0, 6.0      # of the movement beside the noise, in a second
LIKE_BEFORE_DB = 4.0                       # so little has the other line changed meanwhile
BEFORE, AFTER = slice(0, 3), slice(5, 8)   # of the last eight looks, half a second apart
PROOFS, PROOF_S = 2, 600.0                 # so many times, within so many seconds


class Apart:
    """Two loud things at the same time that no single body can be."""

    def __init__(self) -> None:
        self._last: Dict[str, Deque[Optional[float]]] = {}
        self._proofs: Deque[float] = deque(maxlen=PROOFS)
        self._two: Optional[Tuple[List[str], List[str]]] = None

    def look(self, now: float, loud: Mapping[str, Optional[float]]) -> List[List[str]]:
        """``loud``: dB of the movement beside the noise, for each line. The lines of the two, or
        nothing. Call it every half second."""
        for key in [k for k in self._last if k not in loud]:
            del self._last[key]
        rows: Dict[str, np.ndarray] = {}
        for key, db in loud.items():
            last = self._last.setdefault(key, deque(maxlen=8))
            last.append(db)
            if len(last) == 8 and None not in last:
                rows[key] = np.array(last, float)
        steady = [k for k, x in rows.items() if x.min() >= GOES_ON_DB
                  and abs(x[AFTER].mean() - x[BEFORE].mean()) <= LIKE_BEFORE_DB]
        up = [k for k, x in rows.items() if x[BEFORE].max() <= CALM_DB and x[AFTER].min() >= LOUD_DB]
        down = [k for k, x in rows.items()
                if x[AFTER].max() <= CALM_DB and x[BEFORE].min() >= LOUD_DB]
        if steady and (up or down):
            if not self._proofs or now - self._proofs[-1] > 4.0:
                self._proofs.append(now)
            if up and self._two is None:
                self._two = (steady, up)
        if self._two and not all(
                any(max((x for x in list(self._last.get(k, ()))[-3:] if x is not None),
                        default=-99.0) >= GOES_ON_DB for k in group) for group in self._two):
            self._two = None
        if self._two and len(self._proofs) == PROOFS and now - self._proofs[0] < PROOF_S:
            return [list(g) for g in self._two]
        return []


# --- all together ----------------------------------------------------------------------
ON, OFF, OFF_S = 1e-7, 1e-3, 2.0           # chance: something moves; nothing moves any more
SLOW_EVERY = 10.0                          # seconds between two looks for machines
DB_FROM, DB_TO = -60.0, -10.0              # of the whole wave: 0 and 99 on the picture


@dataclass
class _Line:
    eye: Eye = field(default_factory=Eye)
    usual: Usual = field(default_factory=Usual)
    machine: Machine = field(default_factory=Machine)
    speeds: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=5))
    slow_at: float = -1e9
    how: str = ""


class Movers:
    """Two looks a second at all lines."""

    def __init__(self) -> None:
        self._lines: Dict[str, _Line] = {}
        self._apart = Apart()
        self._moving = False
        self._calm_since: Optional[float] = None
        self._at = -1e9

    def look(self, now: float, streams: Mapping[str, Stream], who: Mapping[str, Any]) -> Movement:
        for key in [k for k in self._lines if k not in streams]:
            del self._lines[key]
        seen = {}
        for key, s in streams.items():
            line = self._lines.setdefault(key, _Line())
            if s.how != line.how or not 0 <= now - line.slow_at < 60:      # another kind of frame
                line = self._lines[key] = _Line(eye=line.eye, how=s.how, slow_at=now - SLOW_EVERY)
            if s.rate:
                seen[key] = line.eye.see(s, now - line.slow_at >= SLOW_EVERY)
        return self.judge(now, seen)

    def judge(self, now: float, seen: Mapping[str, Seen]) -> Movement:
        out, loud, middle = Movement(), {}, []
        all_ = list(seen.values())
        for (key, s), *three in zip(seen.items(), *(looks(all_, x) for x in LOOKS)):
            line = self._lines.setdefault(key, _Line())
            got, z, db = self._one(line, s, three)
            out.lines[key], loud[key] = got, db
            if z is not None:
                middle.append(z)
        alone = min((m.chance for m in out.lines.values()), default=1.0) * max(1, len(middle))
        whole = chance(sum(middle) / math.sqrt(len(middle))) if middle else 1.0
        self._decide(now, min(1.0, 2 * min(alone, whole)))
        groups = self._apart.look(now, loud) if now - self._at < 2 else []
        self._at = now
        if not self._moving:
            return out
        out.least, out.sure = 1, round(1 - 1e-3, 3)
        out.groups = groups or [[k for k, m in out.lines.items() if m.sure > .5]]
        if groups:
            out.least = 2
        return out

    @staticmethod
    def _one(line: _Line, s: Seen, three: Sequence[Optional[Look]]
             ) -> Tuple[Moving, Optional[float], Optional[float]]:
        """One line: what it shows, sigmas of the middle look, dB beside the noise."""
        if s.slow is not None:
            line.slow_at = s.now
        memory = Memory.of(s)
        line.machine.look(s, memory)
        short, middle, _ = three
        if middle is None:
            return Moving(), None, None
        line.usual.add(s.now, middle)
        machine = line.machine.runs(s.now)
        level = line.usual.level(machine, s.learned)
        z = [sigmas(x.ratio / (level + RINGS * x.sway), x.a, x.b) if x else None for x in three]
        most = max(x for x in z if x is not None)
        if not machine:
            most = max(most, line.usual.on_and_on)
        by_chance = min(1.0, (len(LOOKS) + 1) * chance(most))
        sure = 1 / (1 + by_chance / 1e-5)
        db = None if short is None else 10 * math.log10(
                                                    max(short.ratio / level - RINGS * short.sway
                                                        - 1, .1))
        share = middle.share * max(0.0, 1 - level / middle.ratio) if sure > .5 else 0.0
        move = 99 * (10 * math.log10(share + 1e-12) - DB_FROM) / (DB_TO - DB_FROM)
        fast = memory.speed() if memory and z[1] > SPEED_SURE and not machine else None
        line.speeds.append(fast)
        return Moving(int(min(99, max(1 if sure > .5 else 0, move))), round(sure, 3), by_chance,
                      word([v for v in line.speeds if v is not None]), machine), z[1], db

    def _decide(self, now: float, by_chance: float) -> None:
        if by_chance < ON:
            self._moving, self._calm_since = True, None
        elif by_chance > OFF and self._moving:
            self._calm_since = now if self._calm_since is None else self._calm_since
            if now - self._calm_since >= OFF_S:
                self._moving = False
        else:
            self._calm_since = None


__all__ = ["Apart", "Eye", "Look", "Machine", "Memory", "Movers", "Seen", "Usual", "chance", "directions",
           "look", "looks", "repeats", "sigmas", "tone", "unknown", "word"]
