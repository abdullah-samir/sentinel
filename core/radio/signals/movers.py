# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who moves: on which lines, how quickly, and what is only a machine.

Nothing here was learned from people who moved somewhere. Each limit is a chance: how rarely noise
alone looks like this.

**Movement.** What a body adds to a wave is smooth over the carriers, because its way is only some
metres longer than the straight one, and it is slower than some 16 Hz. So it can lie in a few of
the 104 directions of the clean stream only, and they follow from the still picture and the speed
of light (:func:`directions`). Everything that lies elsewhere is noise, measured *at the same
moment*. The ratio of the two has a known distribution (F) when nothing moves: no calm minute is
needed, and noise that grows does not look like movement (matched subspace detector, Scharf and
Friedlander 1994). Slower than .7 Hz is left out: that is breath, and ``still.py`` looks after it.
One wave that lies far out while the one before it and the one after it do not is a crash on the
air, or somebody else's wave under a wrong name: it counts no more than a few times as much as its
neighbours (:data:`ALONE`), and the wildest of each look is left out.

**Its own noise.** Where the smooth directions are always a little louder than the others, the
quietest fifth of the last minutes shows it, and the line is measured by that (:class:`Usual`).
Noise is new in every wave; when somebody moves, neighbours in time go together (WiDetect, Zhang et
al. 2019). So who walks about from the beginning, without a pause, is not taken for noise, and is
found by this alone after ten seconds to half a minute.

**Few waves, many waves.** Most lines of a real place have one to four waves a second. That is too
seldom to tell a breath from a movement by its pace, so there a breath is what is always there. With
thirty a second somebody who only sits there would show, too: what is little more than usual counts
as a movement only as far as neighbours in time go together more than his do (:func:`beyond`).

**A machine** does the same again and again: what the line shows now, it showed one period ago, and
ten periods ago. No person does that, not even a sleeping one. Its lines are measured by what the
machine usually does, so that somebody who moves besides it is still seen.

**Speed.** The quicker somebody walks, the sooner his waves forget what they were (:class:`Memory`;
the idea of WiSpeed, Zhang et al. 2018). It needs 50 waves a second; with fewer nothing is said.

**Both bands.** All frequencies here are written for the waves of 2.4 GHz. On 5 GHz a wave is less
than half as long, so the same step turns it more than twice as far, and everything goes by
quicker by just that (:func:`quicker`): what is a breath, what is too quick for anybody, and the
time after which a walk has forgotten itself.

**How many.** ``least`` is never more than one here, and that was measured, not guessed. One person
disturbs many lines at once, some more, some less, and which ones changes as he walks, stops and
uses his hands. It was tried what no single body should be able to do: one line falls from loud to
calm, or rises, within a second while another loud one does not change, twice. In 165 invented
places one person looked like that in up to 0.9 percent of the time, and two in 4: far too near to
each other. So two who walk are called one. That somebody else keeps still meanwhile is found by
``mind.py``.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from typing import (Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Sequence,
                    Tuple)

import numpy as np

from core.radio.signals.front import CHANNELS, GONE, Stream, gone_ways
from core.radio.signals.mind import Movement, Moving, of_board
from core.radio.signals.rows import NUMBER, WAVE
from core.radio.signals.shelf import ODD, Shelf, Thing

LIGHT, APART_HZ = 299_792_458.0, 312_500.0
WAYS = np.arange(-20.0, 61.0, 4.0)         # metres: ways over a body beside the still ones
USUAL_WAY = 15.0                           # ... each so many metres count a third
WIDTH = 8                                  # directions in which a movement can lie
OTHERS = CHANNELS - GONE - WIDTH           # ... and those that hold only noise
SLOWEST, QUICKEST = .7, 16.0               # Hz: below is breath, above moves nobody at home
LOOKS = (1.0, 2.5, 6.0)                    # seconds; all three are tried
GATHER, FEWER = 40, 70                     # waves a second, waves: see looks()
RINGS = .1                                 # a breath has quicker parts, too: never more than this
FEW, SLOW_FEW, OF_SLOW = 5, 7, 3           # waves: with fewer nothing can be said; in the longest
#                                            look; one of so many may go for what is slow
FIRST_LEVEL, TWO_LEVEL, CHIP_LEVEL = 12.0, 60.0, 150.0     # see unknown()
SELDOM = 3.0                               # see of_chip()
CLEARLY, ALIKE_COUNTS = 2.0, 1.7           # see beyond()
CRASH_EACH = 25                            # one of so many waves is left out, at least one
ALONE = 4.0                                # times the louder one of its two neighbours: no wave
#                                            counts for more


def quicker(wave: float) -> float:
    """So many times as quick as on 2.4 GHz does the same movement go by, on waves of this
    length."""
    return WAVE / wave


# --- which directions ------------------------------------------------------------------
def directions(still: np.ndarray, back: np.ndarray) -> np.ndarray:
    """The directions (104 x WIDTH) of the white channels in which a movement can lie, the likeliest
    first. ``back``: the way from the white channels to the plain ones."""
    strong = np.abs(still).astype(float)
    turn = still.conj() / np.maximum(strong, 1e-9)
    v = np.exp(-2j * np.pi * APART_HZ / LIGHT * np.outer(WAYS, NUMBER)) * turn
    v *= np.exp(-np.abs(WAYS) / USUAL_WAY / 2)[:, None]
    plain = np.block([[v.real, v.imag], [-v.imag, v.real]])
    gone = gone_ways(still)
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
    first: float = FIRST_LEVEL             # see unknown()
    known: Optional[float] = None          # see of_chip(); None: a line of the board
    wave: float = WAVE                     # metres


class Eye:
    """Turns the streams of one line into :class:`Seen`."""

    def __init__(self) -> None:
        self._still: Optional[np.ndarray] = None
        self._back: Optional[np.ndarray] = None
        self._turn = self._size = np.zeros(0)

    def see(self, s: Stream, slow: bool) -> Seen:
        if s.still is not self._still or s._back is not self._back:
            # The noise is learned anew more often than the picture, and turns the channels.
            self._still, self._back = s.still, s._back
            self._turn = directions(s.still, s._back)
            way = self._turn.T @ s._back
            self._size = way @ way.T / float(np.sum(np.abs(s.still) ** 2))
        z = s.x @ self._turn
        rest = np.einsum("ij,ij->i", s.x, s.x) - np.einsum("ij,ij->i", z, z)
        long = None
        if slow:
            _, x, n = s.slow()
            long = (x @ self._turn).astype(float), n
        return Seen(s.now, s.t, z, np.maximum(rest, 0), s.rate, self._size, s.learned, long,
                    wave=s.wave)


# --- chance ----------------------------------------------------------------------------
def sigmas(ratio: float, a: float, b: float) -> float:
    """How far a ratio of two noises with ``a`` and ``b`` free numbers lies out, as if it were
    normal (Paulson 1942)."""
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
    apart: float = .1                      # seconds between neighbours


def looks(lines: Sequence[Seen], seconds: float) -> List[Optional[Look]]:
    """All lines of a band at once: one by one it would take five times as long."""
    out: List[Optional[Look]] = [None] * len(lines)
    for wave in dict.fromkeys(s.wave for s in lines):
        mine = [i for i, s in enumerate(lines) if s.wave == wave]
        for i, x in zip(mine, _of_wave([lines[i] for i in mine], seconds, quicker(wave))):
            out[i] = x
    return out


def _of_wave(lines: Sequence[Seen], seconds: float, quick: float) -> List[Optional[Look]]:
    out: List[Optional[Look]] = [None] * len(lines)
    low = int(2 * seconds * SLOWEST * quick) + 1
    size = [int(np.count_nonzero(s.t > s.now - seconds)) for s in lines]
    # A line with few waves cannot tell slow from quick: less is taken out of it, and only the
    # longest look counts, where a breath is a part of what is usual.
    least = max(FEW, low + 3) if seconds < LOOKS[-1] else SLOW_FEW
    good = [i for i, n in enumerate(size) if n >= least]
    for group in ([i for i in good if size[i] <= FEWER], [i for i in good if size[i] > FEWER]):
        if group:
            for i, x in zip(group, _looks([lines[i] for i in group], [size[i] for i in group],
                                          seconds, low, quick)):
                out[i] = x
    return out


def beyond(x: Look, level: float) -> float:
    """Sigmas by which this look is more than the usual ``level``. With many waves a second even a
    tenth more is far beyond chance, and it may only be that the noise is not known better. So a
    little more counts only as far as neighbours in time go together, as in every movement."""
    usual = level + RINGS * x.sway
    z = sigmas(x.ratio / usual, x.a, x.b)
    if x.ratio > CLEARLY * usual:
        return z
    return min(z, max(sigmas(x.ratio / usual / CLEARLY, x.a, x.b),
                      ALIKE_COUNTS * (x.alike - sways(x) * x.pairs) / math.sqrt(max(x.pairs, 1))))


def sways(x: Look) -> float:
    """So much alike are neighbours in time when somebody only sits there."""
    return float(np.interp(x.apart, *ALIKE))


def look(s: Seen, seconds: float) -> Optional[Look]:
    return looks([s], seconds)[0]


def _gather(t: np.ndarray, z: np.ndarray, quick: float
            ) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Many waves a second, put together to 33: what moves is not quicker, and the noise gets less.
    Times, sums, and how many."""
    slot = np.floor(t * 2 * QUICKEST * quick).astype(np.int64)
    first = np.flatnonzero(np.r_[True, np.diff(slot) > 0])
    n = np.diff(np.r_[first, len(t)])
    return np.add.reduceat(t, first) / n, np.add.reduceat(z, first, axis=0), n


def _looks(lines: Sequence[Seen], size: Sequence[int], seconds: float, low: int, quick: float
           ) -> List[Optional[Look]]:
    count, most = len(lines), max(size)
    t, w = np.zeros((count, most)), np.zeros((count, most, 1), np.float32)
    z, rest = np.zeros((count, most, WIDTH), np.float32), np.zeros(count)
    for i, (s, n) in enumerate(zip(lines, size)):
        at, some = s.t[-n:], s.z[-n:]
        rest[i] = float(s.rest[-n:].sum()) / (n * OTHERS)
        if n > GATHER * quick * seconds:
            at, some, many = _gather(at, some, quick)
            n = len(at)
            w[i, :n, 0] = np.sqrt(many)
            some = some / w[i, :n]
        else:
            w[i, :n] = 1
        t[i, :n], z[i, :n] = at - s.now + seconds, some
    # The wildest ones out. A place without a wave has the weight 0.
    n = np.count_nonzero(w[..., 0], axis=1)
    middle = (z * w).sum(axis=1, keepdims=True) / (w * w).sum(axis=1, keepdims=True)
    far = np.sum((z - w * middle) ** 2, axis=2)
    beside = np.maximum(np.pad(far[:, 1:], ((0, 0), (0, 1))), np.pad(far[:, :-1], ((0, 0), (1, 0))))
    top = ALONE * np.maximum(beside, WIDTH * np.maximum(rest, 1e-9)[:, None])
    part = np.sqrt(np.minimum(1, top / np.maximum(far, 1e-9))).astype(np.float32)[..., None]
    z = w * middle + (z - w * middle) * part
    far = far * part[..., 0] ** 2 - (w[..., 0] == 0)
    out = 1 + n // CRASH_EACH
    edge = np.take_along_axis(np.sort(far, axis=1), (most - out)[:, None], axis=1)
    w[far >= edge] = 0
    z *= w > 0
    n = n - out
    # What is slow, by least squares over the true times.
    c = np.cos(np.pi / seconds * t[..., None] * np.arange(low)).astype(np.float32) * w
    lows = np.minimum(low, np.maximum(1, n // OF_SLOW)) if seconds == LOOKS[-1] else 0 * n + low
    c *= np.arange(low) < lows[:, None, None]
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
    made: List[Optional[Look]] = []
    for i, s in enumerate(lines):
        if not w[i].any():                 # all its waves are the same, to the last digit: none is
            made.append(None)              # wilder than the others, so all are out. It says nothing,
            continue                       # and the other lines go on
        whole, free = float(both[i].trace()), int(n[i] - lows[i]) * WIDTH
        noise = max(rest[i], 1e-9)
        like = float(alike[i]) / max(whole / free, 1e-9) + float(less[i])
        share = float(np.sum(both[i] * s.size)) / float(np.sum(w[i] ** 2))
        made.append(Look(whole / free / noise, free, size[i] * OTHERS, like,
                         float(pairs[i]), share, float(sway[i]) / free / noise,
                         seconds / max(1, int(n[i]))))
    return made


def unknown(learned: float, first: float = FIRST_LEVEL) -> float:
    """So much louder than the others may the directions of movement be while the noise is not
    learned yet: what all carriers of a chip do together was up to 7.5 times in 18 recordings of
    empty rooms by others, and up to 60 times when the sender has two pictures."""
    return first ** math.sqrt(max(0.0, 1 - learned))


def of_chip(known: float) -> float:
    """The same for a line of the Pi's own chip. The noise of some senders there lies in a few
    directions only: one that sends from two antennas and makes the second one a little stronger or
    weaker from frame to frame came to 121 times. How large the noise is on average does not help
    then, only to know these directions. A matrix made from ``known`` waves, that begins with
    ``CHANNELS`` invented ones in which all are alike (see ``Noise.white``), leaves so much of it.
    What a sender does seldom is in few of these waves: so three times that."""
    if known >= 2 * CHANNELS:
        return 1.0
    return min(CHIP_LEVEL, SELDOM * CHIP_LEVEL * (known + CHANNELS)
               / (known * CHIP_LEVEL + CHANNELS))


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
NEAR = 1.3                                 # times that: still calm
LEAST, MOST = .3, 2.5                      # times the noise: more is never taken for noise
ALIKE = ((.03, .1), (.16, .025))           # so much alike may neighbours be that lie so many
#                                            seconds apart: somebody who sits there sways a little.
#                                            In recordings of our chip who sits came to .13 and .02,
#                                            who walks had .22 and .03 at least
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
        alike = x.alike - (sways(x) + RINGS * x.sway / max(x.ratio, .1)) * x.pairs
        self._blocks.append((now, x.ratio, x.a, alike, x.pairs))
        while self._blocks and not 0 <= now - self._blocks[0][0] < USUAL_S:
            self._blocks.popleft()
        self._work_out()

    def put_by(self) -> Optional[Thing]:
        """Its blocks, their moments counted back from the last one."""
        if len(self._blocks) < USUAL_FROM:
            return None
        blocks = np.array(self._blocks)
        blocks[:, 0] -= blocks[-1, 0]
        return {"blocks": blocks.astype(np.float32)}

    def go_on(self, was: Thing, now: float) -> None:
        """As if there had been no pause."""
        blocks = was["blocks"].astype(float).reshape(-1, 5)
        self._blocks.extend((now - BLOCK_S + min(t, 0.0), ratio, max(1, int(a)), alike, pairs)
                            for t, ratio, a, alike, pairs in blocks.tolist())
        self._work_out()
        self.on_and_on = 0.0                                       # that was then

    def _work_out(self) -> None:
        n, all_ = len(self._blocks), list(self._blocks)
        if n < USUAL_FROM:
            return
        late = sorted(b[1] for b in all_[-MACHINE_OF:])
        self._loudest = BESIDE * late[int(.9 * (len(late) - 1))]
        order = sorted(all_, key=lambda b: b[1])
        u = 2 / (9 * order[n // 2][2])
        low = order[int(QUIET * (n - 1))][1] / (1 - u - .84 * math.sqrt(u)) ** 3
        # The middle one is surer, as long as it is not far from that: then somebody was there.
        self._low = max(low, min(order[n // 2][1], NEAR * low))
        last = all_[-ON_AND_ON:]
        middle = sorted(b[1] for b in last)[len(last) // 2]
        goes = last[-1][3] + last[-2][3] > 0 and last[-1][1] > .7 * middle
        self.on_and_on = _together(last) if goes else 0.0
        self._moves = max(_together(last), _together(order[:(n + 1) // 2]), _together(all_) - 1) > 2

    def level(self, machine: bool, learned: float, first: float = FIRST_LEVEL, slow: bool = False,
              known: Optional[float] = None) -> float:
        """The noise in the directions of movement beside that in the others. ``slow``: a line with
        so few waves that a breath cannot be told from a movement, but by being there always.
        ``known``: see :func:`of_chip`; None: a line of the board."""
        if machine:
            return max(1.0, self._loudest)
        # Of the board's noise more is known than of the chip's: there ten seconds say enough.
        least = unknown(learned) if known is None else of_chip(known)
        if self._low is None:
            return unknown(learned, first) if known is None else least
        if self._moves:                    # then he may have become a part of the noise
            return max(LEAST if known is None else least, min(1.0, self._low))
        most = first if first > FIRST_LEVEL and learned < 1 else FIRST_LEVEL if slow else MOST
        return max(least, min(self._low, most))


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
HARDLY = .3                                # so little alike in every one of these looks is a blade,
#                                            too: 26 strangers who moved about had .41 at least in
#                                            their quickest four seconds, most of them .8 to .9
ALONE = 2.5                                # the rest of the wave beside its noise: with a blade it stays
#                                            as it was learned (.9 to 1.5). When it is louder, waves
#                                            were disturbed (12 and more), and no memory is no proof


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
    size = max(r[1], (r[0] - noise) / 2)                          # new in every wave: not it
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
    period, last = float(i), i
    k = 2
    while period * k <= top - 2:                                  # and so on, for a minute
        at = int(round(period * k))
        near = np.arange(max(1, at - 2), min(top, at + 3))
        best = near[np.argmax(r[near])]
        if r[best] < SAME or best <= last:                        # it must also go forward, or this
            return None                                           # would never end
        period, last = best / k, best
        k += 1
    return period / hz if period * (k - 1) >= BACK_S[0] * hz else None


def tone(s: Seen) -> float:
    """The frequency of the one tone that is most of the movement in eight seconds, or 0. Somebody
    who walks changes his speed and direction all the time and gives many."""
    n = len(s.t)
    z = (s.z - s.z.mean(axis=0)).astype(np.float32)
    noise = float(s.rest.sum()) / (n * OTHERS) * WIDTH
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
        self.period: Optional[float] = None
        self._short: Deque[float] = deque(maxlen=TIMES_OF)
        self._tones: Deque[float] = deque(maxlen=3)

    def look(self, s: Seen, memory: Optional["Memory"]) -> None:
        if s.slow is not None:                                     # not at every look
            self._tones.append(tone(s) if memory is not None else 0.0)
            period = repeats(*s.slow)
            self.period = period or (self.period if self.runs(s.now) else None)
            if period or len(self._tones) == 3 and min(self._tones) > 0 \
                    and np.ptp(self._tones) < .15:
                self._until = s.now + STEADY_S
        # A sender with two antennas makes waves unlike each other also where somebody walks.
        if memory is not None and s.first != TWO_LEVEL \
                and float(np.mean(s.rest[s.t > s.now - SPEED_S])) < ALONE * OTHERS:
            self._short.append(memory.short)
            if sum(r < NO_MEMORY for r in self._short) >= TIMES \
                    or len(self._short) == TIMES_OF and max(self._short) < HARDLY:
                self._until = s.now + STEADY_S

    def runs(self, now: float) -> bool:
        return now < self._until


# --- speed -----------------------------------------------------------------------------
SPEED_RATE, SPEED_S = 50.0, 3.0            # waves a second that it takes; seconds of one look
SPEED_SURE = 8.0                           # sigmas of the movement itself
LAG_S, LAGS = .005, 50                     # pairs of waves are sorted into lags of this length,
#                                            shorter ones for shorter waves
SHORTEST = .016                            # seconds: the shortest lags
HALF = .16                                 # wavelengths walked when the likeness has halved
STAYS = .25                                # so alike long afterwards: it is not one movement
SLOW_MS, QUICK_MS = .6, 1.7                # metres a second between the words


class Memory:
    """How long the waves of a line remember what they were. Only for a line that gets many.

    Pairs of waves, sorted by the time between them, show how alike a movement is to itself a moment
    later. Noise has no memory and falls out, and it does not matter that the waves come unevenly.
    When somebody has walked a sixth of a wavelength (2 cm), the likeness has halved: with ways that
    come from all sides it would be .18 of it (the square of Bessel's J0 for the two
    halves of each way), in the invented rooms it was .13 to .17 from .3 to 1.8 m/s."""

    def __init__(self, alike: np.ndarray, wave: float = WAVE) -> None:
        self.alike = alike                 # for each lag, 1 = the same; nan: no pairs
        self.wave, self.lag = wave, LAG_S / quicker(wave)          # metres, seconds

    @classmethod
    def of(cls, s: Seen) -> Optional["Memory"]:
        new = s.t > s.now - SPEED_S
        n = int(np.count_nonzero(new))
        if n < SPEED_RATE * SPEED_S:
            return None
        t, z = s.t[new], s.z[new]
        quick = quicker(s.wave)
        z = z - _part(np.pi / SPEED_S * (t - t[0]), z, int(2 * SPEED_S * SLOWEST * quick) + 1)[0]
        noise = float(s.rest[new].sum()) / (n * OTHERS) * WIDTH
        size = float(np.sum(z * z)) / n - noise
        if size < noise:
            return None
        much, many = np.zeros(LAGS), np.zeros(LAGS)
        for k in range(1, n):
            lag = ((t[k:] - t[:-k]) / (LAG_S / quick)).astype(int)
            near = lag < LAGS
            if not near.any():
                break
            much += np.bincount(lag[near], np.einsum("ij,ij->i", z[k:], z[:-k])[near], LAGS)
            many += np.bincount(lag[near], minlength=LAGS)
        return cls(np.where(many > 20, much / np.maximum(many, 1) / size, np.nan), s.wave)

    @property
    def short(self) -> float:
        """How alike two waves are that follow each other at once."""
        first = self.alike[:int(SHORTEST / LAG_S)]
        return float(np.nanmean(first)) if np.isfinite(first).any() else 1.0

    def speed(self) -> Optional[float]:
        """Metres a second, roughly. None when it is no single movement, or too quick for it."""
        if self.short < 2 * NO_MEMORY:
            return None
        known = np.flatnonzero(np.isfinite(self.alike))
        r = self.alike[known]
        if self.wave != WAVE and (not len(r) or r[0] < 2 * NO_MEMORY):
            return None                    # its waves never come as close together as they must
        below = np.flatnonzero(r < .5)
        if not len(below):
            return HALF * self.wave / (LAGS * self.lag)
        i, at = below[0], (known + .5) * self.lag
        half = at[0] if i == 0 else \
            at[i - 1] + (r[i - 1] - .5) / (r[i - 1] - r[i]) * (at[i] - at[i - 1])
        late = r[(at > 3 * half) & (at < 8 * half)]
        if len(late) and late.mean() > STAYS:
            return None                    # something quick on top of something slow: a fan
        return float(HALF * self.wave / half)


def word(speeds: Sequence[float]) -> Optional[str]:
    if len(speeds) < 3:
        return None
    v = float(np.median(speeds))
    return "slow" if v < SLOW_MS else "quick" if v > QUICK_MS else "walk"


# --- all together ----------------------------------------------------------------------
ON, OFF, OFF_S = 1e-7, 1e-3, 2.0           # chance: something moves; nothing moves any more
SURE_AT = 1e-5                             # by this chance noise alone: as good as anything else
STILL_THERE = .5                           # sigmas of the middle look that the long one needs
SLOW_EVERY = 10.0                          # seconds between two looks for machines
DB_FROM, DB_TO = -60.0, -10.0              # of the whole wave: 0 and 99 on the picture
NEEDS, NEEDS_ALL = 4.6, 5.3                # sigmas at which a line, and all together, are sure


@dataclass
class _Seen:
    """What was decided last about one line, for ``inside.py``."""
    ratio: float                           # movement beside the noise of the same seconds
    level: float                           # what it usually is here
    sigmas: List[Optional[float]]          # of the three looks
    memory: Optional["Memory"]


@dataclass
class _Line:
    eye: Eye = field(default_factory=Eye)
    usual: Usual = field(default_factory=Usual)
    machine: Machine = field(default_factory=Machine)
    speeds: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=5))
    slow_at: float = -1e9
    how: str = ""
    seen: Optional[_Seen] = None


TWICE = "\n2"                              # behind the name of a line: its second picture


def twice(streams: Mapping[str, Stream]) -> Dict[str, Stream]:
    """A sender with two antennas has two pictures: two looks at the same movement, each with a
    noise of its own."""
    out = dict(streams)
    out.update((k + TWICE, s.other) for k, s in streams.items() if s.other is not None)
    return out


def _thing(key: str, how: str) -> str:
    """How its things are called on the shelf."""
    return f"usual {how}" + " 2" * key.endswith(TWICE)


def both(a: Moving, b: Moving) -> Moving:
    """The two looks at one line. What moves in the room shows in both, a wave at the wrong picture
    in one. That noise alone passes a chance twice at the same time has the square of it."""
    less, more = sorted((a, b), key=lambda m: m.chance)
    by_chance = more.chance ** 2
    sure = 1 / (1 + by_chance / SURE_AT)
    return Moving(max(a.move, b.move, 1) if sure > .5 else 0, round(sure, 3), by_chance,
                  less.speed or more.speed, a.machine or b.machine, a.period or b.period)


def _by_chance(lines: Iterable[Moving], middle: Sequence[float]) -> float:
    """How likely noise alone looks like this: one of the lines by itself, or all together."""
    alone = min((m.chance for m in lines), default=1.0) * max(1, len(middle))
    whole = chance(sum(middle) / math.sqrt(len(middle))) if middle else 1.0
    return min(1.0, 2 * min(alone, whole))


class Movers:
    """Two looks a second at all lines."""

    def __init__(self, ident: Callable[[str], str] = lambda key: "") -> None:
        self.shelf, self.ident = Shelf(), ident                    # as in front.py
        self._lines: Dict[str, _Line] = {}
        self._moving, self._sure = False, 0.0
        self._calm_since: Optional[float] = None
        self.whole = (0, 0.0)              # lines that were looked at together, and their sigmas

    def look(self, now: float, streams: Mapping[str, Stream], who: Mapping[str, Any]) -> Movement:
        streams = twice(streams)
        for key in [k for k in self._lines if k not in streams]:
            self._put_by(key)
            del self._lines[key]
        seen = {}
        for key, s in streams.items():
            line = self._lines.get(key)
            if line is None or s.how != line.how \
                    or not 0 <= now - line.slow_at < 60:           # another kind of frame, a pause
                line = self._begin(key, s.how, now)
            if s.rate and s.asked:
                seen[key] = line.eye.see(s, now - line.slow_at >= SLOW_EVERY)
                if s.wave != WAVE:
                    seen[key].first, seen[key].known = CHIP_LEVEL, s.known
                elif s.other is not None or key.endswith(TWICE):
                    seen[key].first = TWO_LEVEL
        return self.judge(now, seen)

    def _begin(self, key: str, how: str, now: float) -> _Line:
        """A line that is new, or was away: what is usual for it may be known."""
        old = self._lines.get(key)
        if old is not None:
            self._put_by(key)
        line = self._lines[key] = _Line(eye=old.eye if old else Eye(), how=how,
                                        slow_at=now - SLOW_EVERY)
        was = self.shelf.of(self.ident(key.split(TWICE)[0]), _thing(key, how))
        try:
            if was is not None:
                line.usual.go_on(was, now)
        except ODD:
            line.usual = Usual()
        return line

    def load(self, shelf: Shelf) -> None:
        self.shelf = shelf
        for key in [k for k, x in self._lines.items() if x.usual.put_by() is None]:
            del self._lines[key]

    def put_by(self) -> None:
        for key in self._lines:
            self._put_by(key)

    def _put_by(self, key: str) -> None:
        line = self._lines[key]
        self.shelf.put(self.ident(key.split(TWICE)[0]), _thing(key, line.how), line.usual.put_by())

    def judge(self, now: float, seen: Mapping[str, Seen]) -> Movement:
        out, middle, known, board = Movement(), [], set(), []
        all_ = list(seen.values())
        for (key, s), *three in zip(seen.items(), *(looks(all_, x) for x in LOOKS)):
            line = self._lines.setdefault(key, _Line())
            said, z = self._one(line, s, three)
            name = key.split(TWICE)[0]
            if name in known and z is not None:
                said = both(out.lines[name], said)
            if name not in known:                                  # ... or too few waves for it
                out.lines[name] = said
            if z is not None:
                out.lines[name] = said
                known.add(name)
                middle.append(z)
                board += [z] if of_board(key, s.wave) else []
        self.whole = len(middle), sum(middle) / math.sqrt(len(middle)) if middle else 0.0
        by_chance = _by_chance(out.lines.values(), middle)
        self._decide(now, by_chance)
        out.chance = by_chance
        if len(board) < len(middle):
            out.board = _by_chance([out.lines[k] for k, s in seen.items() if k in out.lines
                                    and of_board(k, s.wave)], board)
        if self._moving:
            self._sure = max(self._sure * .8, 1 - by_chance)
            out.least, out.sure = 1, self._sure
            out.groups = [[k for k, m in out.lines.items() if m.sure > .5 and not m.machine]]
        return out

    @staticmethod
    def _one(line: _Line, s: Seen, three: Sequence[Optional[Look]]
             ) -> Tuple[Moving, Optional[float]]:
        """One line: what it shows, and sigmas of the middle look; of a slow line, the long one."""
        if s.slow is not None:
            line.slow_at = s.now
        middle = three[1] or three[2]
        if middle is None:
            line.seen = None
            return Moving(), None
        line.usual.add(s.now, middle)
        slow = three[1] is None
        # Only what is clearly more than the noise can be a machine or have a speed.
        clear = sigmas(middle.ratio / line.usual.level(False, s.learned, s.first, slow, s.known),
                       middle.a, middle.b)
        memory = Memory.of(s) if clear > SPEED_SURE else None
        line.machine.look(s, memory)
        machine = line.machine.runs(s.now)
        level = line.usual.level(machine, s.learned, s.first, slow, s.known)
        z = [beyond(x, level) if x else None for x in three]
        line.seen = _Seen(middle.ratio, level, list(z), memory)
        if z[1] is not None and z[1] < STILL_THERE:
            z[2] = None                    # it was some seconds ago
        most = max(x for x in z if x is not None)
        if not machine:
            most = max(most, line.usual.on_and_on)
        by_chance = min(1.0, (len(LOOKS) + 1) * chance(most))
        sure = 1 / (1 + by_chance / SURE_AT)
        share = middle.share * max(0.0, 1 - level / middle.ratio) if sure > .5 else 0.0
        move = 99 * (10 * math.log10(share + 1e-12) - DB_FROM) / (DB_TO - DB_FROM)
        fast = memory.speed() if memory and not machine else None
        line.speeds.append(fast)
        return Moving(int(min(99, max(1 if sure > .5 else 0, move))), round(sure, 3), by_chance,
                      word([v for v in line.speeds if v is not None]), machine,
                      line.machine.period if machine else None), \
            z[2] if three[1] is None else z[1]

    def _decide(self, now: float, by_chance: float) -> None:
        if by_chance < ON:
            self._moving, self._calm_since = True, None
        elif by_chance > OFF and self._moving:
            self._calm_since = now if self._calm_since is None else self._calm_since
            if now - self._calm_since >= OFF_S:
                self._moving = False
        else:
            self._calm_since = None


__all__ = ["Eye", "Look", "Machine", "Memory", "Movers", "Seen", "Usual", "chance", "directions",
           "look", "looks", "repeats", "sigmas", "tone", "unknown", "word"]
