# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Waves in, clean streams in units of their own noise out.

What the chip measures on carrier ``k`` at the moment ``t`` is

    Y_k(t) = gain(t) * exp(j (phase(t) + k delay(t))) * [S_k + what moves] + noise

``S`` is the still room. Phase and delay are new in every frame, because sender and board have
clocks of their own, and the gain jumps. This file takes out, one after the other, everything that
is not movement, and measures how large the rest is when nothing moves. No number in here was
tuned at a place: what depends on the place, the devices or the board is learned while it runs.

1. **Gain.** The two gain bytes give the strength back. What a step of the gain does besides (a small
   fault, a ripple over the carriers) is learned for all lines together, because it is the same
   chip: from three waves in a row of which only the middle one has another gain (:class:`Gains`).
   A chip that does not tell its gain: every wave is made equally strong.
2. **Phase and delay** are fitted to the line's own still picture (:func:`fit`). Of 104 numbers the fit
   costs two.
3. **The still picture** is the geometric median of the last minutes, newer moments counting more.
   Half of them may be spoilt by people who walk about, it stays the room's. When something was
   moved, the new state has the majority after half a minute; when nothing fits any more (the box
   was carried away), it begins again at once.
4. **Spoilt waves** (another frame on top) are rough over the carriers. A movement never is: a way
   over a body that is 60 m longer still turns the phase by only 22 degrees from one carrier to
   the next.
5. **Noise** from three neighbours in a row: how far the middle one lies from the straight line between
   the two others (Gasser, Sroka and Jennen-Steinmetz 1986). Slow changes, a breath also, hardly
   count there. Only the calmest stretches of the last minutes are learned from, and as long as
   none was really calm, no more noise is believed in than such a receiver can have. The noise is
   not the same in all directions of the 104 numbers: with its covariance the streams are made
   *white* (as the minimum noise fraction of Green et al. 1988 does with pictures), so that chance
   alone gives 1 in every direction, and what is louder than chance stands out.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

from core.radio.signals.rows import CARRIERS, NUMBER, Row, waves

CHANNELS = 2 * CARRIERS                    # strength and phase of each carrier
QUICK_S, SLOW_S, SLOW_HZ = 8.0, 128.0, 8   # what a stream remembers
SLOTS = int(SLOW_S * SLOW_HZ)

NEWER_S = 40.0                             # the still picture: a moment so old counts a third
LEARN_AT = (1.0, 2.0, 4.0, 8.0, 15.0)      # seconds after the beginning, then every ...
LEARN_S = 30.0
PICTURE_OF = 128                           # moments are enough for a picture
STEP = 2.0                                 # sigmas: so far from the old picture is another room
AWAY, AWAY_S, AWAY_N = .3, 3.0, 6          # this share fits no more, for so long: begin again
CALM_S = 300.0                             # the calmest tenth of so many seconds is the noise
BLOCK_S, BLOCK_N, BLOCK_MAX_S = 4.0, 12, 12.0
CALM = 1.3                                 # times the calmest tenth: still calm
MEMORY = 6000                              # waves that the noise remembers
ROUND = 1 / 12                             # variance of rounding to whole numbers
HEAT = -95.0                               # dBm: heat of a receiver for 20 MHz, 6 dB above theory
EACH = .015                                # of the strength: a first guess of its other noise ...
UNSURE, UNSURE_S = 3.0, 120.0              # ... at first at most so many times that; for so long
SPOILT, SPOILT_OF = 3.0, 60                # times the usual roughness, that of so many waves
GONE_S = 600.0                             # so long silent, and a line is forgotten

_ONE = np.flatnonzero(np.diff(NUMBER) == 1)    # carriers whose right neighbour is the next one
_MIDST = np.flatnonzero(NUMBER[2:] - NUMBER[:-2] == 2) + 1     # ... and who has two such ones
_K2 = NUMBER * NUMBER


# --- 1. the gain ------------------------------------------------------------------------
class Gains:
    """What each step of the analog gain does to a wave besides making it stronger: one complex
    number for each carrier, the same for all lines."""

    def __init__(self) -> None:
        self._fault = np.zeros((256, CARRIERS), np.complex64)      # as a logarithm
        self._seen = np.zeros(256)

    def level(self, agc: np.ndarray, fft: np.ndarray, y: np.ndarray) -> np.ndarray:
        """The waves without their gain. ``agc`` below 0: the chip did not tell it."""
        told = agc >= 0
        out = np.empty_like(y)
        if told.any():
            a = agc[told]
            sure = (self._seen[a] / (self._seen[a] + 8))[:, None]
            out[told] = y[told] * np.exp(-math.log(10) / 20 * (a + fft[told] / 4)[:, None]
                                         - sure * self._fault[a])
        if not told.all():
            z = y[~told]
            out[~told] = z / np.sqrt(np.mean(np.abs(z) ** 2, axis=1, keepdims=True) + 1e-9)
        return out

    def learn(self, agc: np.ndarray, a: np.ndarray) -> None:
        """``a``: waves of one line that follow each other, fitted to one picture. Where only the
        middle one of three has another gain, what it has beside the others is the gain's."""
        i = np.flatnonzero((agc[:-2] == agc[2:]) & (agc[1:-1] != agc[2:]) & (agc[1:-1] >= 0)
                           & (agc[2:] >= 0))
        for j in i:
            beside = (a[j] + a[j + 2]) / 2
            strong = np.abs(beside) > .3 * np.mean(np.abs(beside))
            ratio = np.where(strong, a[j + 1] / np.where(strong, beside, 1), 1)
            if not np.all(np.abs(ratio[strong] - 1) < .7):
                continue                                          # a movement, or spoilt
            much, middle, outer = np.log(ratio), agc[j + 1], agc[j]
            for s, sign in ((middle, 1), (outer, -1)):
                self._seen[s] += 1
                self._fault[s] += sign * much / 2 * max(.004, 1 / (1 + self._seen[s]))


# --- 2. phase and delay -----------------------------------------------------------------
def fit(y: np.ndarray, still: np.ndarray) -> np.ndarray:
    """Turns every wave (rows x carriers) so that it lies as close as possible to ``still``: least
    squares over one phase and one delay for each of them."""
    p = y * still.conj()
    slope = np.angle(np.sum(p[:, _ONE + 1] * p[:, _ONE].conj(), axis=1))
    p = p * np.exp(-1j * slope[:, None] * NUMBER)
    turn = np.angle(p.sum(axis=1))
    p *= np.exp(-1j * turn[:, None])
    for _ in range(2):                                            # Newton: exact after two
        w, b = np.maximum(p.real, 0), p.imag
        s0, s1, s2 = w.sum(axis=1), w @ NUMBER, w @ _K2
        b0, b1 = b.sum(axis=1), b @ NUMBER
        whole = np.maximum(s0 * s2 - s1 * s1, 1e-30)
        d_turn, d_slope = (s2 * b0 - s1 * b1) / whole, (s0 * b1 - s1 * b0) / whole
        p *= np.exp(-1j * (d_turn[:, None] + d_slope[:, None] * NUMBER))
        turn, slope = turn + d_turn, slope + d_slope
    return (y * np.exp(-1j * (turn[:, None] + slope[:, None] * NUMBER))).astype(np.complex64)


def misfit(a: np.ndarray, still: np.ndarray) -> np.ndarray:
    """The share of each fitted wave that the still picture does not explain, 0 to 1."""
    both = np.abs(a @ still.conj()) ** 2
    return 1 - both / np.maximum(np.sum(np.abs(a) ** 2, axis=1) * np.sum(np.abs(still) ** 2), 1e-30)


# --- 3. the still picture ---------------------------------------------------------------
def picture(a: np.ndarray, weight: np.ndarray, begin: Optional[np.ndarray] = None) -> np.ndarray:
    """The geometric median of waves that need not be fitted to each other yet."""
    if begin is None:                                             # the wave most like all others
        some = a[np.linspace(0, len(a) - 1, min(len(a), 24)).astype(int)]
        begin = some[np.argmin([np.sum(misfit(fit(some, s), s)) for s in some])]
    still = begin
    for _ in range(5):
        a = fit(a, still)
        far = np.sqrt(np.sum(np.abs(a - still) ** 2, axis=1))
        w = weight / np.maximum(far, .05 * np.median(far) + 1e-9)
        still = ((w[:, None] * a).sum(axis=0) / w.sum()).astype(np.complex64)
    return still


# --- 4. spoilt ones ---------------------------------------------------------------------
def rough(change: np.ndarray) -> np.ndarray:
    """How rough each wave's change is over the carriers."""
    bent = change[:, _MIDST - 1] - 2 * change[:, _MIDST] + change[:, _MIDST + 1]
    return np.mean(bent.real ** 2 + bent.imag ** 2, axis=1) / 6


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
    """The covariance of one line's noise, from its calmest stretches."""

    def __init__(self) -> None:
        self._sum = np.zeros((CHANNELS, CHANNELS), np.float32)
        self.n = 0.0                                              # waves that it knows
        self._blocks: Deque[Tuple[float, float]] = deque()
        self._wait: List[np.ndarray] = []
        self._begun: Optional[float] = None
        self._since = 0.0
        self._used = (0.0, 0.0)                                   # n and size of the last matrix

    def add(self, at: float, rest: np.ndarray, first: float) -> None:
        """``rest``: from :func:`between`; ``first``: the variance that is supposed before any is
        measured."""
        if self._begun is None or at < self._since:
            self._begun, self._since, self._wait = at, at, []
        self._wait.append(rest)
        many, long = sum(map(len, self._wait)), at - self._since
        if long < BLOCK_S or many < BLOCK_N and long < BLOCK_MAX_S:
            return
        r = np.concatenate(self._wait)
        self._wait, self._since = [], at
        if len(r) < BLOCK_N // 2:
            return
        much = max(float(np.mean(r * r)), first / 20)
        self._blocks.append((at, much))
        while self._blocks and at - self._blocks[0][0] > CALM_S:
            self._blocks.popleft()
        calm = float(np.quantile([q for _, q in self._blocks], .1))
        if much > CALM * calm or much > UNSURE * first and at - self._begun < UNSURE_S:
            return                                                # something moves
        if self.n and self.each > CALM * CALM * much:
            self._sum[:], self.n = 0, 0.0                         # that was no calm before
        keep = min(1.0, MEMORY / (self.n + len(r)))
        self._sum = self._sum * keep + r.T @ r
        self.n = self.n * keep + len(r)

    @property
    def each(self) -> float:
        """The variance of a channel on average."""
        return float(np.trace(self._sum)) / CHANNELS / self.n if self.n else 0.0

    def forget(self) -> None:
        """Another place: what is known counts only as a first guess."""
        if self.n > CHANNELS / 2:
            self._sum *= CHANNELS / 2 / self.n
            self.n = CHANNELS / 2
        self._blocks.clear()

    @property
    def news(self) -> bool:
        """Does it know so much more than when the streams were made white that they should be
        made anew?"""
        n, each = self._used
        return self.n > 0 and (n < 3 * CHANNELS and self.n > 2 * n
                               or not each / CALM < self.each < each * CALM)

    def white(self, first: float) -> Tuple[np.ndarray, np.ndarray]:
        """The matrix that makes the noise 1 in every direction, and the way back. As long as few
        waves are known, all directions count the same."""
        each = self.each if self.n else first
        self._used = (self.n, each)
        value, turn = np.linalg.eigh(
            (self._sum + CHANNELS * each * np.eye(CHANNELS, dtype=np.float32))
            / (self.n + CHANNELS))
        root = np.sqrt(np.maximum(value, each * 1e-2))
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
        """Indices of the slots with waves, and how old they are in seconds."""
        i = np.flatnonzero(self.n)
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
        self.rough = np.zeros(0)                                   # of the last waves
        self.slow, self.noise = _Slow(), Noise()
        self.still: Optional[np.ndarray] = None
        self.white = self.back = np.eye(CHANNELS, dtype=np.float32)
        self.first = 1.0                                           # variance to begin with
        self.begun = self.next = self.away = self.learned = 0.0
        self.breaks: List[float] = []
        self.good = self.spoilt = 0.0                              # waves, of the last ones

    # --- waves in -----------------------------------------------------------------------
    def add(self, t: np.ndarray, y: np.ndarray, agc: np.ndarray, first: np.ndarray,
            gains: Gains) -> None:
        """``y``: without the gain; ``first``: the variance that each may have by theory."""
        order = np.argsort(t, kind="stable")
        fresh = np.concatenate([[True], np.diff(t[order]) > 1e-5])
        if len(self.t):
            fresh &= t[order] > self.t[-1]
        order = order[fresh]
        t, y, agc = t[order], y[order], agc[order]
        if not len(t):
            return
        self.first += (float(np.median(first)) - self.first) * (.05 if self.still is not None else 1)
        if self.still is None:
            self.begun, self.next = t[0], t[0] + LEARN_AT[0]
            self.still = picture(y, np.ones(len(y)))
            self._measure()
        a = fit(y, self.still)
        keep = self._clean(a)
        self.good = .98 ** len(keep) * self.good + keep.sum()
        self.spoilt = .98 ** len(keep) * self.spoilt + (~keep).sum()
        if keep.any():
            self._take(t[keep], a[keep], agc[keep], gains)

    def _clean(self, a: np.ndarray) -> np.ndarray:
        """Which waves are not spoilt?"""
        much = rough(a - self.still)
        self.rough = np.concatenate([self.rough, much])[-SPOILT_OF:]
        return much < SPOILT * np.median(self.rough)

    def _channels(self, a: np.ndarray) -> np.ndarray:
        """The 104 numbers of each wave, white."""
        strong = np.abs(self.still)
        u = a * (self.still.conj() / np.maximum(strong, 1e-9))
        return np.concatenate([u.real - strong, u.imag], axis=1).astype(np.float32) @ self.white

    def _take(self, t: np.ndarray, a: np.ndarray, agc: np.ndarray, gains: Gains) -> None:
        x = self._channels(a)
        old = min(2, len(self.t))
        near_t = np.concatenate([self.t[len(self.t) - old:], t])
        near_a = np.concatenate([self.a[len(self.a) - old:], a])
        near_agc = np.concatenate([self.agc[len(self.agc) - old:], agc])
        if len(near_t) >= 3:
            gains.learn(near_agc, near_a)
            strong = np.abs(self.still)
            u = near_a * (self.still.conj() / np.maximum(strong, 1e-9))
            plain = np.concatenate([u.real, u.imag], axis=1).astype(np.float32)
            close = near_t[2:] - near_t[:-2] < 2.0
            if close.any():
                self.noise.add(float(t[-1]), between(near_t, plain)[close], self.first)
        self.slow.add(t, a, x)
        kept = self.t > t[-1] - QUICK_S
        self.t = np.concatenate([self.t[kept], t])
        self.a, self.x = np.concatenate([self.a[kept], a]), np.concatenate([self.x[kept], x])
        self.agc = np.concatenate([self.agc[kept], agc])
        self._watch(t, a)
        if t[-1] >= self.next or self.noise.news and t[-1] > self.learned + 1:
            self._learn(float(t[-1]))

    # --- learning -----------------------------------------------------------------------
    def _watch(self, t: np.ndarray, a: np.ndarray) -> None:
        """Does the still picture explain anything any more?"""
        strange = misfit(a, self.still) - self._heat() > AWAY
        for at, s in zip(t, strange):
            if not s:
                self.away = 0.0
            elif not self.away:
                self.away = at
        if self.away and t[-1] - self.away >= AWAY_S:
            new = self.t >= self.away
            if new.sum() >= AWAY_N:
                self._broke(float(self.away))
                self.away = 0.0
                self.noise.forget()
                self.begun = float(t[-1]) - LEARN_AT[1]
                self._renew(picture(self.a[new], np.ones(int(new.sum()))))
                self._later(float(t[-1]))

    def _heat(self) -> float:
        """The share of a wave that is noise."""
        noise = CHANNELS * (self.noise.each if self.noise.n else self.first)
        return noise / (noise + float(np.sum(np.abs(self.still) ** 2)))

    def _learn(self, now: float) -> None:
        """The still picture and the noise anew, and with them all values that are remembered."""
        i, age = self.slow.filled()
        order = np.argsort(-age)
        i, age = i[order], age[order]
        step = max(1, len(i) // PICTURE_OF)                        # neighbours are put together
        many = np.arange(0, len(i), step)
        n = np.add.reduceat(self.slow.n[i], many)
        mean = np.add.reduceat(self.slow.a[i], many) / n[:, None]
        old = self.still
        self._renew(picture(mean, np.exp(-age[many] / NEWER_S) * np.sqrt(n), old))
        self._note(old, i, now - age)
        self._later(now)

    def _note(self, old: np.ndarray, i: np.ndarray, at: np.ndarray) -> None:
        """When the picture became another one, the moment is written down: the last one that was
        nearer to the old picture."""
        way = self._channels(fit(old[None], self.still))[0]
        if np.sum(way * way) > CHANNELS * STEP ** 2:
            near = self.slow.x[i] @ way / self.slow.n[i] > .5 * np.sum(way * way)
            if near.any() and not near[-1]:
                self._broke(float(at[np.flatnonzero(near)[-1]]))

    def _broke(self, at: float) -> None:
        self.breaks = [b for b in self.breaks if at - SLOW_S < b < at - 1] + [at]

    def _later(self, now: float) -> None:
        self.learned = now
        self.next = next((self.begun + s for s in LEARN_AT if self.begun + s > now + .5),
                         now + LEARN_S)

    def _renew(self, still: np.ndarray) -> None:
        self.still = still
        self._measure()
        self.a = fit(self.a, still)
        self.x = self._channels(self.a)
        i, _ = self.slow.filled()
        if len(i):
            n = self.slow.n[i, None]
            a = fit(self.slow.a[i] / n, still)
            self.slow.a[i] = a * n
            self.slow.x[i] = self._channels(a) * n

    def _measure(self) -> None:
        self.white, self.back = self.noise.white(max(self.first, 1e-12))

    # --- streams out --------------------------------------------------------------------
    def stream(self, now: float) -> Stream:
        fresh = self.t > now - QUICK_S
        t, x = self.t[fresh], self.x[fresh]
        last = np.count_nonzero(t > now - 3.0) / 3.0
        n = self.noise.n
        learned = min(1.0, n / (3 * CHANNELS)) * min(1.0, max(0.0, now - self.begun) / 15)
        # What a change in any direction does to the white channels, on average.
        clear = float(np.sum(np.abs(self.still) ** 2)) * float(np.mean(self.white ** 2)) * CHANNELS
        seen = -10 * math.log10(max(1e-9, clear * max(last, .1)))
        return Stream(self.line, self.how, now, t, x, last,
                      self.spoilt / max(1.0, self.good + self.spoilt), round(learned, 3),
                      round(seen, 1), min(1.0, max(0.0, (-seen - 20) / 40)) if last else 0.0,
                      tuple(self.breaks), self.still, self.back, self.slow)


class Front:
    """All lines."""

    def __init__(self) -> None:
        self.gains = Gains()
        self._lines: Dict[Tuple[str, str], _Line] = {}
        self._newest: Dict[str, float] = {}

    def add(self, rows: Iterable[Row]) -> None:
        """New waves, in any order. Nothing of what comes from the air makes it stumble."""
        groups: Dict[Tuple[str, str], List[Row]] = {}
        for row in rows:
            groups.setdefault((row.line, row.how), []).append(row)
        for key, some in groups.items():
            y = waves([r.iq for r in some])
            power = np.mean(np.abs(y) ** 2, axis=1)
            t = np.array([r.t for r in some])
            told = np.array([r.agc is not None and r.fft is not None for r in some])
            agc = np.array([(r.agc & 255) if k else -1 for r, k in zip(some, told)])
            fft = np.array([max(-128, min(127, r.fft)) if k else 0 for r, k in zip(some, told)],
                           float)
            dbm = np.array([HEAT if r.rssi is None else r.rssi for r in some], float)
            real = power > 0
            if not real.any():
                continue
            line = self._lines.get(key)
            if line is not None and len(line.t) and t.max() < line.t[-1] - 5:
                line = None                                       # the board's clock began again
            if line is None:
                line = self._lines[key] = _Line(*key)
            y, power = y[real], power[real]
            clean = self.gains.level(agc[real], fft[real], y)
            first = np.mean(np.abs(clean) ** 2, axis=1) * (
                ROUND / power + EACH ** 2 + 10 ** ((HEAT - dbm[real]) / 10) / 2)
            line.add(t[real], clean, agc[real], first, self.gains)

    def forget(self, line: str) -> None:
        for key in [k for k in self._lines if k[0] == line]:
            del self._lines[key]

    def streams(self, now: float) -> Dict[str, Stream]:
        """Every line that was heard in the last ten minutes. Of several kinds of frames the one
        that comes most: they are sent differently and never mixed."""
        out: Dict[str, Stream] = {}
        for key, line in list(self._lines.items()):
            if not len(line.t):
                continue
            if now - line.t[-1] > GONE_S:
                del self._lines[key]
                continue
            stream = line.stream(now)
            other = out.get(key[0])
            if other is None or (stream.rate, stream.seen_db) > (other.rate * 1.2, other.seen_db):
                out[key[0]] = stream
        return out


__all__ = ["CHANNELS", "Front", "Gains", "SLOW_HZ", "Stream", "between", "fit", "misfit", "picture"]
