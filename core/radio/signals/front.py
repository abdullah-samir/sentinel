# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Waves in, clean streams in units of their own noise out.

What the chip measures on carrier ``k`` at the moment ``t`` is

    Y_k(t) = gain(t) * exp(j (phase(t) + k delay(t))) * [S_k + what moves] + noise

``S`` is the still room. Phase and delay are new in every frame, because sender and board have
clocks of their own, and the gain jumps. This file takes out, one after the other, everything that
is not movement, and measures how large the rest is when nothing moves. What depends on the place,
the devices or the board is learned while it runs, all the time.

1. **Gain.** The chip makes every frame about equally strong and tells in two bytes how much it took
   for that. Measured on our own board (27 Dec 2026): these bytes are true, but only to .3 dB from
   one frame to the next, ten times worse than the shape of a wave is known; and access points
   send their frames with a power of their own for each speed, up to 5 dB apart. So the strength
   as such says nothing about movement, and it did look like it, eight times in ten minutes. Every
   wave is made equally strong; of 104 numbers that costs one. What the shape shows remains. What
   a step of the gain does to the shape (a ripple over the carriers) is learned for all lines
   together, because it is the same chip: from three waves in a row of which only the middle one
   has another gain (:class:`Gains`).
2. **Phase and delay** are fitted to the line's own still picture (:func:`fit`). Of 104 numbers the
   fit costs two. (Ratios between carriers do the same without a picture; on recordings of real
   boards both came out alike.)
3. **The still picture** is the geometric median of the last minutes, newer moments counting more.
   Half of them may be spoilt by people who walk about, it stays the room's. When something was
   moved, the new state has the majority after half a minute; when nothing fits any more (the box
   was carried away), it begins again at once.
   A sender with two antennas has **two pictures**: the sign between its antennas changes by chance
   from frame to frame. Where the waves of a line form two heaps and jump between them without
   memory, each heap gets a picture and a stream of its own (:func:`heaps`). A person never does
   that. (T. Kim, data set RippleSign, 2026.) A slow line shows it only in the waves of a minute.
   Frames of the old speeds and of 802.11n leave such a sender in two different ways as well (seen
   at a repeater of our own and in those recordings): they are two kinds of frames, never mixed.
4. **Spoilt waves** (another frame on top) are rough over the carriers. A movement never is: a way
   over a body that is 60 m longer still turns the phase by only 22 degrees from one carrier to
   the next. For the same reason the rough part of any wave is noise, also while people walk
   about: that is how large the noise is supposed to be until calm air tells it better.
5. **Noise** from three neighbours in a row: how far the middle one lies from the straight line
   between the two others (Gasser, Sroka and Jennen-Steinmetz 1986). Slow changes, a breath also,
   hardly count there. Only the calmest stretches of the last minutes are learned from, and at
   first only when they are hardly louder than their rough part. The noise is not the same in all
   directions of the 104 numbers: with its covariance the streams are made *white* (as the minimum
   noise fraction of Green et al. 1988 does with pictures), so that chance alone gives 1 in every
   direction, and what is louder than chance stands out.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, replace
from typing import Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

import numpy as np

from core.radio.signals.rows import CARRIERS, NUMBER, WAVE, Row, waves
from core.radio.signals.shelf import BOARD, ODD, Shelf, Thing

CHANNELS = 2 * CARRIERS                    # strength and phase of each carrier
GONE = 3                                   # directions in which nothing is left: phase, delay and
#                                            strength of the whole wave
QUICK_S, SLOW_S, SLOW_HZ = 8.0, 128.0, 8   # what a stream remembers
SLOTS = int(SLOW_S * SLOW_HZ)

NEWER_S = 40.0                             # the still picture: a moment so old counts a third
PICTURE_OF = 128                           # moments are enough for it
LEARN_AT = (1.0, 3.0, 8.0, 15.0)           # seconds after the beginning, then every ...
LEARN_S = 30.0
STEP = 2.0                                 # sigmas: so far from the old picture is another room
HEAPS_N, HEAP_N, APART = 40, 6, 4.5        # two pictures: of so many waves, each heap at least so
OTHER = .2                                 # many, so many sigmas from the middle between them,
#                                            and so much of a wave another one. Less is just noise
#                                            in one direction, which the white streams leave out
OTHER_FIVE = .03                           # ... on 5 GHz: a router's calls came from two antennas in
#                                            turns, their pictures .08 and 32 sigmas from each other
JUMPS = 1.5                                # who walks jumps less, he remembers
HEAPS_S = 1.0                              # it is looked for so often. In recordings people who
#                                            walk came to 3.9 sigmas, two antennas had 10 to 60
SELDOM = .15                               # this share of the waves or less is a seldom picture
NEW_SPEEDS = 16                            # from here on a rate is one of 802.11n
AWAY, AWAY_S, AWAY_N = .3, 3.0, 6          # this share fits no more, for so long: begin again

BELIEVED, JUDGED_OF = 1.5, 100             # dB on average, of so many waves: the gain is true
UNSURE, UNSURE_S = 3.0, 120.0              # noise at most so many times its rough part; so long
EVEN_N = 8                                 # ... or until so many pieces were equally loud
CALM_S = 300.0                             # the calmest tenth of so many seconds is the noise
CALM = 1.3                                 # times the calmest tenth: still calm
BLOCK_S, BLOCK_N = 4.0, 12                 # it is looked at in pieces of so many seconds, waves
MEMORY = 6000                              # waves that the noise remembers
SPOILT, SPOILT_OF = 3.0, 60                # times the roughness that four of five of the last
#                                            waves stay below
KNOWN = 3                                  # pieces that a noise from the shelf counts at first
SEEN_MOST = 50                             # ... and times a gain was seen: it may be another board
ALONE_S = 60.0                             # so long unused, and a second picture is forgotten
GONE_S = 600.0                             # so long silent, and a line is forgotten

_ONE = np.flatnonzero(np.diff(NUMBER) == 1)    # carriers whose right neighbour is the next one
_MIDST = np.flatnonzero(NUMBER[2:] - NUMBER[:-2] == 2) + 1     # ... and who has two such ones
_K2 = NUMBER * NUMBER
_HALF = np.triu_indices(CHANNELS)              # a covariance is the same on both sides
SECOND = " 2"                                  # behind the name of a thing: of the second picture


# --- 1. the gain ------------------------------------------------------------------------
class Gains:
    """What the receiver does to a wave when it changes its gain. The same for all lines."""

    def __init__(self) -> None:
        self._fault = np.zeros((256, CARRIERS), np.complex64)      # of each analog step: logarithm
        self._seen = np.zeros(256)
        self.believed = True               # do the two bytes go with the strength in dBm?
        self._off, self._of = 0.0, 0       # dB by which they do not, and of how many waves

    def level(self, agc: np.ndarray, y: np.ndarray) -> np.ndarray:
        """The waves, all equally strong and without the ripple of their gain. ``agc`` below 0: the
        chip did not tell it."""
        less = 1 / np.sqrt(np.mean(y.real ** 2 + y.imag ** 2, axis=1) + 1e-9)
        a = np.maximum(agc, 0)
        sure = np.where(agc >= 0, self._seen[a] / (self._seen[a] + 8), 0)
        return (y * (less[:, None] * np.exp(-sure[:, None] * self._fault[a]))).astype(np.complex64)

    def judge(self, off: np.ndarray) -> None:
        """``off``: by how many dB each wave's strength lies beside what its line usually has
        above its dBm, which are whole numbers. Too far: these two bytes are something else.
        ``whose.py`` asks for that, and nobody learns the ripple of such a gain."""
        self._of = min(self._of + len(off), JUDGED_OF)
        self._off += (float(np.mean(np.abs(off))) - self._off) * min(1.0, len(off) / self._of)
        self.believed = self._of < JUDGED_OF or self._off < BELIEVED

    def learn(self, agc: np.ndarray, a: np.ndarray) -> None:
        """``a``: waves of one line that follow each other, fitted to one picture. Where only the
        middle one of three has another gain, what it has beside the others is the gain's: a
        movement changes the gain, too, but as often to one side as to the other."""
        middle = np.flatnonzero((agc[:-2] == agc[2:]) & (agc[1:-1] != agc[2:]) & (agc[1:-1] >= 0)
                                & (agc[2:] >= 0)) + 1
        for j in middle:
            beside = (a[j - 1] + a[j + 1]) / 2
            strong = np.abs(beside) > .3 * np.mean(np.abs(beside))
            ratio = np.where(strong, a[j] / np.where(strong, beside, 1), 1)
            if np.any(np.abs(ratio - 1) > .7):
                continue                                          # a movement, or spoilt
            much = np.log(ratio) / 2
            for state, sign in ((agc[j], 1), (agc[j - 1], -1)):
                self._seen[state] += 1
                self._fault[state] += sign * much * max(.004, 1 / (1 + self._seen[state]))

    def put_by(self) -> Optional[Thing]:
        states = np.flatnonzero(self._seen)
        return {"states": states, "seen": self._seen[states], "fault": self._fault[states]} \
            if len(states) else None

    def go_on(self, was: Thing) -> None:
        states = was["states"].astype(int)
        self._fault[states] = was["fault"]
        self._seen[states] = np.minimum(was["seen"], SEEN_MOST)


# --- 2. phase and delay -----------------------------------------------------------------
def _back(turn: np.ndarray, slope: np.ndarray) -> np.ndarray:
    """exp(-j (turn + slope k)) for every row and carrier: by powers, because a sine costs ten times
    as much as a product."""
    half = np.empty((len(slope), CARRIERS // 2 + 1), np.complex64)
    half[:, 0], half[:, 1:] = 1, np.exp(-1j * slope)[:, None]
    half = np.multiply.accumulate(half, axis=1)
    out = np.concatenate([half[:, :0:-1].conj(), half[:, 1:]], axis=1)
    out *= np.exp(-1j * turn)[:, None]
    return out


def fit(y: np.ndarray, still: np.ndarray) -> np.ndarray:
    """Turns every wave (rows x carriers) so that it lies as close as possible to ``still`` (one
    picture, or one for each row): least squares over one phase and one delay for each of them."""
    p = y * still.conj()
    slope = np.angle(np.sum(p[:, _ONE + 1] * p[:, _ONE].conj(), axis=1))
    p = p * _back(0 * slope, slope)
    turn = np.angle(p.sum(axis=1))
    p *= np.exp(-1j * turn)[:, None]
    for _ in range(2):                                            # Newton: exact after two
        w, b = np.maximum(p.real, 0), p.imag
        s0, s1, s2 = w.sum(axis=1), w @ NUMBER, w @ _K2
        b0, b1 = b.sum(axis=1), b @ NUMBER
        whole = np.maximum(s0 * s2 - s1 * s1, 1e-30)
        d_turn, d_slope = (s2 * b0 - s1 * b1) / whole, (s0 * b1 - s1 * b0) / whole
        p *= _back(d_turn, d_slope)
        turn, slope = turn + d_turn, slope + d_slope
    return (y * _back(turn, slope)).astype(np.complex64)


def misfit(a: np.ndarray, still: np.ndarray) -> np.ndarray:
    """The share of each fitted wave that the still picture does not explain, 0 to 1."""
    both = np.abs(np.sum(a * still.conj(), axis=-1)) ** 2
    each = np.sum(np.abs(a) ** 2, axis=-1) * np.sum(np.abs(still) ** 2, axis=-1)
    return 1 - both / np.maximum(each, 1e-30)


def gone_ways(still: np.ndarray) -> np.ndarray:
    """The directions (104 x GONE) of the plain channels in which nothing is left of a wave: its
    phase, its delay and its strength were taken out."""
    strong, none = np.abs(still).astype(float), np.zeros(CARRIERS)
    return np.linalg.qr(np.stack([np.r_[none, strong], np.r_[none, strong * NUMBER],
                                  np.r_[strong, none]], axis=1))[0]


# --- 3. the still picture ---------------------------------------------------------------
def picture(a: np.ndarray, weight: np.ndarray, begin: Optional[np.ndarray] = None) -> np.ndarray:
    """The geometric median of waves that need not be fitted to each other yet."""
    if begin is None:                                             # the wave most like all others
        some = a[np.linspace(0, len(a) - 1, min(len(a), 9)).astype(int)]
        begin = some[np.argmin([np.sum(misfit(fit(some, s), s)) for s in some])]
    still = begin
    for _ in range(4):
        a = fit(a, still)
        far = np.sqrt(np.sum(np.abs(a - still) ** 2, axis=1))
        middle = np.median(far)
        w = weight / np.maximum(far, .05 * middle + 1e-9)
        before, still = still, ((w[:, None] * a).sum(axis=0) / w.sum()).astype(np.complex64)
        if np.sum(np.abs(still - before) ** 2) < .1 * middle ** 2 / len(a):
            break                                                 # less than it is known to
    return still


def heaps(a: np.ndarray, still: np.ndarray, least: float = OTHER) -> Optional[np.ndarray]:
    """Do these waves (in the order of time) form two heaps, and do they jump between them without
    memory? Then which one belongs to the second heap. That the gain goes with the heaps says
    nothing against it: one picture is often stronger than the other. What the gain itself does to a
    wave is a hundred times less than ``OTHER``."""
    n, r = len(a), a - still
    if n < HEAPS_N:
        return None
    r = np.concatenate([r.real, r.imag], axis=1)
    way = r[np.argmax(np.sum(r * r, axis=1))]                     # the direction of most change
    for _ in range(8):
        way = (r @ way) @ r
        way = way / (np.linalg.norm(way) + 1e-30)
    c = r @ way
    order = np.sort(c)
    left, k = np.cumsum(order)[HEAP_N - 1:n - HEAP_N], np.arange(HEAP_N, n - HEAP_N + 1)
    middle = left / k - (order.sum() - left) / (n - k)            # between the two means
    best = int(np.argmax(k * (n - k) * middle ** 2))
    second = c > order[k[best] - 1]
    within = np.concatenate([c[second] - c[second].mean(), c[~second] - c[~second].mean()])
    share = np.mean(second)
    if middle[best] ** 2 < max((2 * APART * np.std(within)) ** 2,
                               least ** 2 * np.sum(np.abs(still) ** 2)):
        return None
    jumps = np.mean(second[1:] != second[:-1])
    if jumps < JUMPS * share * (1 - share):                        # without memory: twice that
        return None
    return second if share < .5 else ~second


# --- 4. spoilt ones ---------------------------------------------------------------------
def rough(change: np.ndarray) -> np.ndarray:
    """How rough each wave's change is over the carriers: the variance that noise alone, new on
    each carrier, would have on a carrier's strength and on its phase."""
    return bend(change)[1]


def bend(change: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """How much each carrier leaves the line of its neighbours, and :func:`rough` of that."""
    bent = change[:, _MIDST - 1] - 2 * change[:, _MIDST] + change[:, _MIDST + 1]
    return bent, np.mean(bent.real ** 2 + bent.imag ** 2, axis=1) / 12


# --- 5. the noise -----------------------------------------------------------------------
def between(t: np.ndarray, x: np.ndarray) -> np.ndarray:
    """How far each inner value lies from the straight line between its neighbours, scaled so
    that pure noise keeps its size."""
    left = (t[2:] - t[1:-1]) / np.maximum(t[2:] - t[:-2], 1e-6)
    part = np.sqrt(1 + left ** 2 + (1 - left) ** 2)
    left = left.reshape(-1, *[1] * (x.ndim - 1))
    out = x[1:-1] - left * x[:-2] - (1 - left) * x[2:]
    return out / part.reshape(left.shape)


class Noise:
    """The covariance of one line's noise, from its calmest stretches.

    A matrix makes the very waves that it was learned from look a little too smooth. So waves teach
    it only when they have left the quick stream; how large the noise is counts at once."""

    def __init__(self) -> None:
        self._sum = np.zeros((CHANNELS, CHANNELS), np.float32)
        self.n = 0.0                                              # waves that the matrix knows
        self.each, self._sized = 0.0, 0.0                         # variance of a channel, waves
        self._blocks: Deque[Tuple[float, float]] = deque()
        self._young: Deque[Tuple[float, np.ndarray]] = deque()
        self._begun: Optional[float] = None
        self._used = (0.0, 0.0)                                   # n and size of the last matrix
        self._over = 1.0                                          # see white()

    def add(self, at: float, rest: np.ndarray, first: float, white: np.ndarray) -> None:
        """``rest``: some seconds, from :func:`between`; ``first``: the variance that is supposed
        as long as no calm is known; ``white``: the matrix in use."""
        if self._begun is None:
            self._begun = at
        while self._young and at - self._young[0][0] >= QUICK_S:
            self._learn(self._young.popleft()[1])
        much = float(np.sum(rest * rest)) / (len(rest) * (CHANNELS - GONE)) + 1e-30
        self._blocks.append((at, much))
        while self._blocks and at - self._blocks[0][0] > CALM_S:
            self._blocks.popleft()
        sizes = sorted(q for _, q in self._blocks)
        calm = sizes[len(sizes) // 10]
        even = len(sizes) >= EVEN_N and sizes[len(sizes) // 2] < CALM * calm
        if much > CALM * calm or much > UNSURE * first and not even \
                and at - self._begun < UNSURE_S:
            return                                                # something moves
        if self._sized and self.each > CALM * CALM * much:
            self._sum[:], self.n, self._sized = 0, 0.0, 0.0       # that was no calm before
            self._young.clear()
        if self._used[1]:
            self._over += .2 * (float(np.mean((rest @ white) ** 2)) - 1) * self._over
        self._sized = min(self._sized + len(rest), MEMORY / 4)
        self.each += (much - self.each) * len(rest) / self._sized
        self._young.append((at, rest))

    def _learn(self, rest: np.ndarray) -> None:
        keep = min(1.0, MEMORY / (self.n + len(rest)))
        self._sum = self._sum * keep + rest.T @ rest
        self.n = self.n * keep + len(rest)

    def forget(self) -> None:
        """Another place: what is known counts only as a first guess."""
        less = min(1.0, CHANNELS / 2 / max(1.0, self.n))
        self._sum, self.n, self._sized = self._sum * less, self.n * less, self._sized * less
        self._blocks.clear()
        self._young.clear()

    def put_by(self) -> Thing:
        return {"sum": self._sum[_HALF], "n": self.n, "each": self.each, "sized": self._sized,
                "over": self._over}

    def go_on(self, was: Thing, at: float) -> None:
        """What is louder than it used to be is no calm, until minutes have shown that it stays."""
        half = np.zeros_like(self._sum)
        half[_HALF] = was["sum"]
        self._sum = half + np.triu(half, 1).T
        self.n, self.each, self._sized = was["n"], was["each"], was["sized"]
        self._over, self._used, self._begun = was["over"], (self.n, self.each), at
        self._blocks.extend([(at, self.each)] * KNOWN)

    @property
    def used(self) -> float:
        """So many waves are in the matrix that is in use."""
        return self._used[0]

    @property
    def news(self) -> bool:
        """Does it know so much more than when the streams were made white that they should be
        made anew?"""
        n, each = self._used
        return n < 3 * CHANNELS and self.n > 2 * n + CHANNELS / 4 \
            or self._sized > 0 and not each / CALM < self.each < each * CALM

    def white(self, first: float) -> Tuple[np.ndarray, np.ndarray]:
        """The matrix that makes the noise 1 in every direction, and the way back. As long as few
        waves are known, all directions count the same. A matrix learned from few waves fits these
        better than those that come after it: by how much, the calm stretches after it tell."""
        each, before = (self.each if self._sized else first), self._used[0]
        self._over = 1 + max(0.0, self._over - 1) * min(1.0, before / max(1.0, self.n)) \
            if before else 1.15 if self.n else 1.0
        self._used = (self.n, each)
        value, turn = np.linalg.eigh(
            (self._sum + CHANNELS * each * np.eye(CHANNELS, dtype=np.float32))
            / (self.n + CHANNELS))
        root = np.sqrt(np.maximum(value, each * 1e-2) * self._over)
        return ((turn / root) @ turn.T).astype(np.float32), \
            ((turn * root) @ turn.T).astype(np.float32)


# --- what others get --------------------------------------------------------------------
@dataclass
class Stream:
    """One line, clean. Read only. ``x`` has 104 channels: 0 to 51 the strength of each carrier
    beside the still picture, 52 to 103 its phase, made white: noise alone is 1 in every channel
    and in every direction, and independent from one wave to the next."""
    line: str
    how: str                               # the kind of frame that it was made of
    now: float                             # the board's clock
    t: np.ndarray                          # true times of the last 8 s, uneven
    x: np.ndarray                          # len(t) x 104
    rate: float                            # good waves a second, now
    lost: float                            # share of waves that were spoilt
    learned: float                         # 0 to 1: how well its noise and its room are known
    seen_db: float                         # the smallest change that shows within a second, in
    #                                        dB beside the whole wave: -60 is very good, -20 poor
    good: float                            # the same as 0 to 1
    breaks: Tuple[float, ...]              # moments at which its room became another one
    still: np.ndarray                      # the still picture, 52 complex numbers
    _back: np.ndarray
    _slow: "_Slow"
    other: Optional["Stream"] = None       # of a sender with two antennas: the waves of its second
    #                                        picture. The same line, the same moments, but another
    #                                        look at what moves: never mix the two
    wave: float = WAVE                     # metres: the same step shows more on a shorter wave
    a: Optional[np.ndarray] = None         # len(t) x 52: the waves of ``x`` before they were made
    #                                        white, each fitted to the still picture
    most: float = math.inf                 # rougher than that a wave is spoilt
    anew: Optional[float] = None           # when its picture was learned from nothing; None: it
    #                                        went on with the one from the shelf
    asked: bool = True                     # False, on 5 GHz: too few waves until now to see whether
    #                                        the sender has two pictures. It would look like somebody
    known: float = 0.0                     # waves from which it is known in which directions its
    #                                        noise lies

    def slow(self, seconds: float = SLOW_S) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """``(t, x, n)``: eight a second, evenly. ``n`` waves are in each, 0 marks a gap (x is 0
        there). The noise of a value is 1 / sqrt(n)."""
        return self._slow.last(self.now, seconds)

    def ripple(self, x: np.ndarray) -> np.ndarray:
        """Back from white channels to the waves: the complex change of each carrier, turned so that
        the still picture is real, as a share of its mean strength."""
        plain = x @ self._back
        return (plain[..., :CARRIERS] + 1j * plain[..., CARRIERS:]) \
            / np.sqrt(np.mean(np.abs(self.still) ** 2))


class _Slow:
    """The last two minutes in eighths of a second. Holds the waves themselves, too, because a new
    still picture gives all of them new values."""

    def __init__(self) -> None:
        self.a = np.zeros((SLOTS, CARRIERS), np.complex64)         # sums
        self.x = np.zeros((SLOTS, CHANNELS), np.float32)
        self.n = np.zeros(SLOTS, np.int32)
        self.top: Optional[int] = None                             # the newest slot

    def reach(self, slot: int) -> None:
        """Time has come to this slot; what lies between is empty."""
        if self.top is None or slot - self.top >= SLOTS or self.top - slot > SLOTS // 8:
            self.n[:], self.a[:], self.x[:] = 0, 0, 0
            self.top = slot
        elif slot > self.top:
            new = np.arange(self.top + 1, slot + 1) % SLOTS
            self.n[new], self.a[new], self.x[new] = 0, 0, 0
            self.top = slot

    def add(self, t: np.ndarray, a: np.ndarray, x: np.ndarray) -> None:
        slot = np.floor(t * SLOW_HZ).astype(np.int64)
        self.reach(int(slot.max()))
        fresh = slot > self.top - SLOTS
        i = slot[fresh] % SLOTS
        np.add.at(self.n, i, 1)
        np.add.at(self.a, i, a[fresh])
        np.add.at(self.x, i, x[fresh])

    def filled(self) -> Tuple[np.ndarray, np.ndarray]:
        """Indices of the slots with waves, the oldest first, and how old they are in seconds."""
        i = (np.arange(1, SLOTS + 1) + (self.top or 0)) % SLOTS
        i = i[self.n[i] > 0]
        return i, ((self.top or 0) - i) % SLOTS / SLOW_HZ

    def last(self, now: float, seconds: float) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        end = math.floor(now * SLOW_HZ)
        many = min(SLOTS, int(seconds * SLOW_HZ))
        slots = np.arange(end - many + 1, end + 1)
        i = slots % SLOTS
        n = self.n[i].copy()
        n[(slots > (self.top or 0)) | (slots <= (self.top or 0) - SLOTS)] = 0
        x = self.x[i] / np.maximum(n, 1)[:, None]
        x[n == 0] = 0
        return (slots + .5) / SLOW_HZ, x, n


class _Line:
    """One kind of frame of one line."""

    def __init__(self, line: str, how: str) -> None:
        self.line, self.how = line, how
        self.t = np.zeros(0)
        self.a = np.zeros((0, CARRIERS), np.complex64)             # fitted, without the gain
        self.x = np.zeros((0, CHANNELS), np.float32)
        self.agc = np.zeros(0, np.int64)
        self.slow, self.noise = _Slow(), Noise()
        self.still = np.ones(CARRIERS, np.complex64)
        self.turned = self.still                                   # its phase, to be taken out
        self.white = self.back = np.eye(CHANNELS, dtype=np.float32)
        self.first = 1e-30                                         # noise by the rough part ...
        self.rough: List[float] = []                               # ... of each of the last waves
        self.most = 0.0                                            # rougher than that is spoilt
        self.above: Optional[float] = None                         # dB above the dBm, usually
        self.begun = self.next = self.away = self.learned = self.looked = 0.0
        self.split = 0.0                                           # when heaps are looked for again
        self.least = OTHER                                         # ... so far from each other
        self.heat = self.clear = 0.0
        self.breaks: List[float] = []
        self.good = self.spoilt = 0.0                              # waves, of the last ones
        self.anew: Optional[float] = None                          # see Stream
        self.twin: Optional[_Line] = None                          # the second picture ...
        self.second = False                                        # ... is this one
        self.asked = False                                         # were there waves enough for it?

    # --- waves in -----------------------------------------------------------------------
    def begin(self, t: float, y: np.ndarray) -> None:
        self.begun, self.next, self.looked = t, t + LEARN_AT[0], t
        self.anew = t
        still = picture(y, np.ones(len(y)))
        self._rough(rough(fit(y, still) - still) if len(y) > 2 else rough(y))
        self._renew(still)

    def put_by(self) -> Optional[Thing]:
        """What is worth keeping of it. None: too little is known yet."""
        if not self.noise.each or self.noise.n < CHANNELS:
            return None
        return {"still": self.still, "rough": np.array(self.rough, np.float32),
                "above": self.above, **self.noise.put_by()}

    def go_on(self, was: Thing, second: Optional[Thing], t: float, y: np.ndarray) -> bool:
        """Where it stopped, if the first waves look as the last ones did. False: they do not, so
        something was moved meanwhile: :meth:`begin`. When they look a little different, the pictures
        are made anew from the first seconds."""
        self._take_up(was, t)
        strange = misfit(fit(y, self.still), self.still) - self.heat
        if second is not None:
            twin = self.twin = _Line(self.line, self.how)
            twin.second = True
            twin._take_up(second, t)
            strange = np.minimum(strange, misfit(fit(y, twin.still), twin.still) - twin.heat)
        off = float(np.median(strange))
        if off <= AWAY:
            for x in (self, self.twin) if off > self.heat else ():
                if x is not None:
                    x.next = t + LEARN_AT[1]
            return True
        self.twin = None
        self.noise.forget()
        return False

    def _take_up(self, was: Thing, t: float) -> None:
        self.noise.go_on(was, t)
        self.rough, self.above = was["rough"].tolist(), was["above"]
        self._rough(np.zeros(0))
        self.asked = True
        self.begun, self.next, self.looked = t - LEARN_AT[-1], t + LEARN_S, t
        self._renew(was["still"].astype(np.complex64))

    def _rough(self, much: np.ndarray) -> None:
        self.rough = (self.rough + much.tolist())[-SPOILT_OF:]
        usual = sorted(self.rough)
        self.first = usual[len(usual) // 2] + 1e-30
        self.most = SPOILT * usual[4 * len(usual) // 5] + 1e-30

    def beside(self, above: np.ndarray) -> np.ndarray:
        """``above``: dB of the waves above their dBm. By how much is that not as usual?"""
        if self.above is None:
            self.above = float(np.median(above))
        off = above - self.above
        self.above += .05 * float(np.mean(off))
        return off

    def share(self, t: np.ndarray, y: np.ndarray, a: np.ndarray, agc: np.ndarray,
              uneven: np.ndarray, strange: np.ndarray, gains: Gains) -> None:
        """Waves of this line in the order of time: ``y`` as they came, ``a`` fitted to its
        picture. When it has two, each wave goes to the nearer one."""
        twin = self.twin
        if twin is not None and len(twin.t) and t[-1] - twin.t[-1] > ALONE_S:
            twin = self.twin = None
        if twin is None:
            return self.take(t, a, agc, uneven, strange, gains)
        b = fit(y, twin.still)
        near = np.sum(np.abs(b - twin.still) ** 2, axis=1) < np.sum(np.abs(a - self.still) ** 2, 1)
        if near.any():
            b, still = b[near], twin.still
            twin.take(t[near], b, agc[near], rough(b - still), misfit(b, still), gains)
        if not near.all():
            i = ~near
            self.take(t[i], a[i], agc[i], uneven[i], strange[i], gains)

    def take(self, t: np.ndarray, a: np.ndarray, agc: np.ndarray, uneven: np.ndarray,
             strange: np.ndarray, gains: Gains) -> None:
        """Waves of one picture, fitted to it."""
        self._rough(uneven)
        keep = uneven < self.most
        kept, less = int(np.count_nonzero(keep)), .98 ** len(keep)
        self.good, self.spoilt = less * self.good + kept, less * self.spoilt + len(keep) - kept
        if not kept:
            return
        if kept < len(keep):
            t, a, agc, strange = t[keep], a[keep], agc[keep], strange[keep]
        x = self._channels(a)
        self.slow.add(t, a, x)
        old = int(np.searchsorted(self.t, t[-1] - QUICK_S, "right"))
        self.t, self.agc = np.concatenate([self.t[old:], t]), np.concatenate([self.agc[old:], agc])
        self.a, self.x = np.concatenate([self.a[old:], a]), np.concatenate([self.x[old:], x])
        now = float(t[-1])
        if now - self.looked >= min(BLOCK_S, max(BLOCK_S / 3, (now - self.begun) / 2)):
            self._listen(now, gains)                               # sooner at the beginning
        self._watch(t, strange - self.heat > AWAY)
        if now >= self.split and self._two(now):
            return
        if now >= self.next:
            self._learn(now)
        elif self.noise.news and now > self.learned + 1:
            self.learned = now
            self._renew(self.still)

    def _channels(self, a: np.ndarray) -> np.ndarray:
        """The 104 numbers of each wave, white."""
        return self._plain(a) @ self.white

    def _plain(self, a: np.ndarray) -> np.ndarray:
        u = a * self.turned
        return np.concatenate([u.real - np.abs(self.still), u.imag], axis=1).astype(np.float32)

    # --- learning -----------------------------------------------------------------------
    def _listen(self, now: float, gains: Gains) -> None:
        """What do the last seconds teach about the noise and the gain?"""
        begin = max(0, int(np.searchsorted(self.t, self.looked, "right")) - 2)
        t, a = self.t[begin:], self.a[begin:]
        if len(t) < BLOCK_N + 2 and now - self.looked < QUICK_S - .5:
            return                                                # a slow line: wait for more
        self.looked = now
        if len(t) < BLOCK_N // 2 + 2:
            return
        gains.learn(self.agc[begin:], a)
        close = t[2:] - t[:-2] < 2.0
        if np.count_nonzero(close) >= BLOCK_N // 2:
            self.noise.add(now, between(t, self._plain(a))[close], self.first, self.white)

    def _watch(self, t: np.ndarray, strange: np.ndarray) -> None:
        """Does the still picture explain anything any more?"""
        for at, odd in zip(t.tolist(), strange.tolist()):
            if not odd:
                self.away = 0.0
            elif not self.away:
                self.away = at
        if not self.away or t[-1] - self.away < AWAY_S:
            return
        new = self.t >= self.away
        if np.count_nonzero(new) >= AWAY_N:
            self._broke(self.away)
            self.twin, self.anew = None, float(t[-1])
            self.away, self.begun = 0.0, float(t[-1]) - AWAY_S
            self.noise.forget()
            self._renew(picture(self.a[new], np.ones(np.count_nonzero(new))))
            self._later(float(t[-1]))

    def _learn(self, now: float) -> None:
        """The still picture and the noise anew, and with them all values that are remembered."""
        i, age = self.slow.filled()
        step = max(1, len(i) // PICTURE_OF)                        # neighbours are put together
        many = np.arange(0, len(i), step)
        n = np.add.reduceat(self.slow.n[i], many)
        mean = np.add.reduceat(self.slow.a[i], many) / n[:, None]
        old = self.still
        self._renew(picture(mean, np.exp(-age[many] / NEWER_S) * np.sqrt(n), old))
        self._note(old, i, now - age)
        self._later(now)

    def _two(self, now: float) -> bool:
        """Has the sender two pictures? A line with few waves shows it in its last minute."""
        self.split = now + HEAPS_S
        if self.twin is not None or self.second:
            return False
        a = self.a
        if len(a) < HEAPS_N:
            i, age = self.slow.filled()
            i = i[(self.slow.n[i] == 1) & (age < NEWER_S)][-3 * HEAPS_N:]
            if len(i) > len(a):
                a = fit(self.slow.a[i], self.still)
        self.asked |= len(a) >= HEAPS_N
        other = heaps(a, self.still, self.least)
        if other is None:
            return False
        self._split([picture(a[mine], np.ones(np.count_nonzero(mine))) for mine in (~other, other)],
                    np.mean(other) < SELDOM, now)
        return True

    def _split(self, stills: List[np.ndarray], seldom: bool, now: float) -> None:
        """Two pictures from now on. What was learned of the mixture is worth nothing, unless the
        second one is ``seldom``: then the calmest stretches were without it."""
        twin = self.twin = _Line(self.line, self.how)
        twin.second = twin.asked = True
        t, y, agc = self.t, self.a, self.agc
        i, age = self.slow.filled()
        i, age = i[self.slow.n[i] == 1], age[self.slow.n[i] == 1]  # a mixture of both is nobody's
        at, old = now - age, self.slow.a[i]
        fits = [[fit(x, still) for still in stills] for x in (y, old)]
        nearer = [np.sum(np.abs(b - stills[1]) ** 2, 1) < np.sum(np.abs(a - stills[0]) ** 2, 1)
                  for a, b in fits]
        for k, line in enumerate((self, twin)):
            mine, his = (x if k else ~x for x in nearer)
            line.slow, line.noise = _Slow(), Noise() if k or not seldom else line.noise
            line.t, line.a, line.agc = t[mine], fits[0][k][mine], agc[mine]
            line.begun, line.looked, line.rough = self.begun, now, []
            known = line.a if len(line.a) else fits[1][k][his]
            line._rough(rough(known - stills[k]))
            line._renew(stills[k])
            earlier = his & (at < (t[0] if len(t) else now) - 1 / SLOW_HZ)
            if earlier.any():
                a = fits[1][k][earlier]
                line.slow.add(at[earlier], a, line._channels(a))
            if len(line.t):
                line.slow.add(line.t, line.a, line.x)
            line._later(now)

    def _note(self, old: np.ndarray, i: np.ndarray, at: np.ndarray) -> None:
        """When the picture became another one, the moment is written down: the last one that was
        nearer to the old picture."""
        way = self._channels(fit(old[None], self.still))[0]
        far = float(np.sum(way * way))
        if far > CHANNELS * STEP ** 2:
            near = np.flatnonzero(self.slow.x[i] @ way / self.slow.n[i] > .5 * far)
            if len(near) and near[-1] < len(i) - 1:
                self._broke(float(at[near[-1]]))

    def _broke(self, at: float) -> None:
        self.breaks = [b for b in self.breaks if at - SLOW_S < b < at - 1] + [at]

    def _later(self, now: float) -> None:
        self.learned = now
        self.next = next((self.begun + s for s in LEARN_AT if self.begun + s > now + .5),
                         now + LEARN_S)

    def _renew(self, still: np.ndarray) -> None:
        """Another picture, or only another matrix, and all values that are remembered with it."""
        old, self.still = self.still, still
        self.turned = still.conj() / np.maximum(np.abs(still), 1e-9)
        self.white, self.back = self.noise.white(self.first)
        power = float(np.sum(np.abs(still) ** 2))
        noise = CHANNELS * (self.noise.each or self.first)
        self.heat = noise / (noise + power)                        # share of a wave that is noise
        # What a change in any direction that is left does to the white channels, on average.
        gone = gone_ways(still)
        left = self.white - gone @ (gone.T @ self.white)
        self.clear = power * float(np.sum(left ** 2)) / (CHANNELS - GONE)
        if not len(self.t):
            return
        i, _ = self.slow.filled()
        n, new = self.slow.n[i, None], still is not old
        a = self.slow.a[i] / n
        if new:
            self.a, a = fit(self.a, still), fit(a, still)
            self.slow.a[i] = a * n
        self.x, self.slow.x[i] = self._channels(self.a), self._channels(a) * n

    # --- streams out --------------------------------------------------------------------
    def stream(self, now: float, wave: float = WAVE) -> Stream:
        """Of two pictures the one that had more waves when they were found, always the same one,
        and the other one beside it."""
        one = self._stream(now, wave)
        return one if self.twin is None else replace(one, other=self.twin._stream(now, wave))

    def _stream(self, now: float, wave: float) -> Stream:
        begin = int(np.searchsorted(self.t, now - QUICK_S, "right"))
        rate = (len(self.t) - int(np.searchsorted(self.t, now - 3.0, "right"))) / 3.0
        # Half of it is how large the noise is, half in which directions.
        learned = (.5 * bool(self.noise.each) + .5 * min(1.0, self.noise.n / (2 * CHANNELS))) \
            * min(1.0, max(0.0, now - self.begun) / LEARN_AT[-1])
        seen = -10 * math.log10(max(1e-9, self.clear * max(rate, .1)))
        return Stream(self.line, self.how, now, self.t[begin:], self.x[begin:], rate,
                      self.spoilt / max(1.0, self.good + self.spoilt), round(learned, 3),
                      round(seen, 1), min(1.0, max(0.0, (-seen - 20) / 40)) if rate else 0.0,
                      tuple(self.breaks), self.still, self.back, self.slow, wave=wave,
                      a=self.a[begin:], most=self.most, anew=self.anew,
                      asked=self.asked or self.least == OTHER, known=self.noise.used)


def kind(row: Row) -> str:
    """Frames that a sender may send in different ways: "t", and "t+" for those of 802.11n."""
    return row.how + "+" * (row.rate is not None and row.rate >= NEW_SPEEDS)


class Front:
    """All lines of one receiver. ``ident`` says who a line is, "" when nobody finds him again: what
    was learned of him lies on the ``shelf`` by that name (see ``shelf.py``). ``wave`` says how long
    its waves are, ``chip`` by which name the gains of this receiver lie on the shelf."""

    def __init__(self, ident: Callable[[str], str] = lambda key: "",
                 wave: Callable[[str], float] = lambda key: WAVE, chip: str = BOARD) -> None:
        self.shelf, self.ident, self.wave, self.chip = Shelf(), ident, wave, chip
        self.knew: Set[str] = set()        # lines that went on where they had stopped
        self.gains = Gains()
        self._lines: Dict[Tuple[str, str], _Line] = {}
        self._shown: Dict[str, str] = {}                           # which kind of frame of a line

    def add(self, rows: Iterable[Row]) -> None:
        """New waves, in any order. All lines go through the arithmetic together, because a small
        step of numpy costs as much for one wave as for a hundred. Nothing of what comes from the
        air makes it stumble."""
        rows = sorted((r for r in rows if r.iq.count(0) < len(r.iq)),
                      key=lambda r: (r.line, kind(r), r.t))
        if not rows:
            return
        y = waves([r.iq for r in rows])
        told = np.array([None not in (r.agc, r.fft) for r in rows])
        agc = np.array([r.agc & 255 if k else -1 for r, k in zip(rows, told)])
        fft = np.array([max(-128, min(127, r.fft)) if k else 0 for r, k in zip(rows, told)])
        t = np.array([r.t for r in rows])
        db = 10 * np.log10(np.mean(y.real ** 2 + y.imag ** 2, axis=1) + 1e-9) - agc - fft / 4
        y = self.gains.level(agc if self.gains.believed else 0 * agc - 1, y)
        # Which rows belong to which line, and which of them are new?
        kinds = [(r.line, kind(r)) for r in rows]
        begins = [0] + [i for i in range(1, len(rows)) if kinds[i] != kinds[i - 1]]
        parts: List[Tuple[_Line, slice]] = []
        keep = np.ones(len(rows), bool)
        keep[1:] = t[1:] > t[:-1] + 1e-5
        for a, b in zip(begins, begins[1:] + [len(rows)]):
            part = slice(a, b)
            line = self._line(kinds[a], t[part], y[part])
            line.least = OTHER if self.wave(line.line) == WAVE else OTHER_FIVE
            keep[a] = True
            if len(line.t):
                keep[part] &= t[part] > line.t[-1] + 1e-5
            parts.append((line, part))
        self._true(rows, told, parts, db)
        still = np.repeat(np.stack([line.still for line, _ in parts]),
                          [p.stop - p.start for _, p in parts], axis=0)
        fitted = fit(y, still)
        uneven, strange = rough(fitted - still), misfit(fitted, still)
        for line, part in parts:
            new = part if keep[part].all() else np.arange(part.start, part.stop)[keep[part]]
            if len(t[new]):
                line.share(t[new], y[new], fitted[new], agc[new], uneven[new], strange[new],
                           self.gains)

    def _true(self, rows: List[Row], told: np.ndarray, parts: List[Tuple[_Line, slice]],
              db: np.ndarray) -> None:
        """Do the gain bytes go with the dBm?"""
        off = []
        for line, part in parts:
            i = [k for k in range(part.start, part.stop) if told[k] and rows[k].rssi is not None]
            if i:
                off.append(line.beside(db[i] - [rows[k].rssi for k in i]))
        if off:
            self.gains.judge(np.concatenate(off))

    def _line(self, key: Tuple[str, str], t: np.ndarray, y: np.ndarray) -> _Line:
        """This line and kind of frame, or a new one: also when the board's clock began again."""
        line = self._lines.get(key)
        if line is None or len(line.t) and t[-1] < line.t[-1] - 5:
            who, what = self.ident(key[0]), f"line {key[1]}"
            was, line = self.shelf.of(who, what), _Line(*key)
            try:
                known = was is not None and line.go_on(was, self.shelf.of(who, what + SECOND),
                                                       float(t[0]), y)
            except ODD:
                known, line = False, _Line(*key)
                self.shelf.drop(who, what)
            if known:
                self.knew.add(key[0])
            else:
                line.begin(float(t[0]), y)
            self._lines[key] = line
        return line

    def load(self, shelf: Shelf) -> None:
        """Who has begun a moment ago and lies on it begins once more, with that."""
        self.shelf, was = shelf, shelf.of(self.chip, "gains")
        for key in [k for k, x in self._lines.items() if x.put_by() is None
                    and shelf.of(self.ident(k[0]), f"line {k[1]}")]:
            del self._lines[key]
        try:
            if was is not None:
                self.gains.go_on(was)
        except ODD:
            self.gains = Gains()

    def put_by(self) -> None:
        """All that is known now goes on the shelf."""
        self.shelf.put(self.chip, "gains", self.gains.put_by())
        for key in list(self._lines):
            self._put_by(key)

    def _put_by(self, key: Tuple[str, str]) -> None:
        line, who, what = self._lines[key], self.ident(key[0]), f"line {key[1]}"
        thing = line.put_by()
        if not who or thing is None:
            return
        self.shelf.put(who, what, thing)
        second = line.twin.put_by() if line.twin is not None else None
        if second is None:
            self.shelf.drop(who, what + SECOND)
        self.shelf.put(who, what + SECOND, second)

    def forget(self, line: str) -> None:
        for key in [k for k in self._lines if k[0] == line]:
            del self._lines[key]

    def streams(self, now: float) -> Dict[str, Stream]:
        """Every line that was heard in the last ten minutes; one that is silent now has the rate 0
        and no waves. Of several kinds of frames the one that comes most: they are sent differently
        and never mixed, and it is not changed for a few waves more or less."""
        kinds: Dict[str, Dict[str, Stream]] = {}
        for (name, how), line in list(self._lines.items()):
            newest = max((x.t[-1] for x in (line, line.twin) if x is not None and len(x.t)),
                         default=line.begun)
            if now - newest > GONE_S:
                self._put_by((name, how))
                del self._lines[name, how]
            else:
                kinds.setdefault(name, {})[how] = line.stream(now, self.wave(name))
        for name, some in kinds.items():
            most = max(some, key=lambda how: some[how].rate)
            old = some.get(self._shown.get(name, ""))
            if old is None or some[most].rate > 1.5 * old.rate + 1:
                self._shown[name] = most
        self._shown = {name: how for name, how in self._shown.items() if name in kinds}
        return {name: some[self._shown[name]] for name, some in kinds.items()}


__all__ = ["CHANNELS", "Front", "GONE", "Gains", "SLOW_HZ", "Stream", "between", "fit",
           "gone_ways", "heaps", "misfit", "picture", "rough"]
