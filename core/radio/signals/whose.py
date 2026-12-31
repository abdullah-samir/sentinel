# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Whose receipt is it? Gives the waves without a name their owners.

A device confirms every frame with a receipt (ACK) that is heard far away but does not say who sent
it. The board names those whose question it could read; most questions are too fast or too weak for
it. The others come here, only with the access point that they were for (kind ``"n"``).

**What tells two devices apart.** Whoever stands somewhere has a picture of his own in the waves:
strength and phase of 52 carriers after the common phase and the delay of the frame were taken out,
and how strong they are altogether. For each access point there is a list of pictures
(:class:`Look`), each with what was *measured* on it: its noise, how exact its strength is, and
how far its waves lie beside the picture when something moves near it. That gives the likelihood
of a wave under each picture (:func:`likely`): Gaussian noise in all directions, and more, in
several sizes, in the few smooth directions in which a way over a body can change a wave (the same
idea as in ``movers.py``). By Bayes' rule and with how often each one talks this becomes the chance
that the wave is his. Besides all pictures there is always somebody unknown.

**In doubt a wave is thrown away.** A wrong name looks like a movement. A wave is given to somebody
only when all others together are less likely than ``DOUBT``. Nothing here is tuned to a place.

**New pictures** are born where several unknown waves lie as close together as noise allows. Two
pictures that noise cannot tell apart become one.

**Names.** The radar asks the devices of its own network, and tells when it asked whom and when
the answer came. In between the device has confirmed the question. So the picture that comes up
after the questions to a device, and not after those to others, is the device's (:class:`Names`).
Which moment of the Pi's clock is which one of the board's, the waves tell themselves. The name is
checked with every further question and taken back when it stops fitting. A known name helps in
turn: just before an answer a receipt of him who gave it is much more likely than any other.

The Pi confirms the answers as well, from a few centimetres. Its own picture is recognised,
thrown away, and its strength is told to the radar, so that the board need not send it any more.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from typing import (Any, Callable, Container, Deque, Dict, Iterable, List, Mapping, Optional,
                    Sequence, Set, Tuple)

import numpy as np

from core.radio.signals.front import fit, picture, rough
from core.radio.signals.rows import CARRIERS, NUMBER, Row, waves
from core.radio.signals.shelf import ODD, Shelf, Thing

NAMELESS, PI = "n", "pi"                   # the kind of these rows; the key of the box itself
DOUBT, DOUBT_MOVED = .002, .0005           # chance of all others together: more is thrown away;
#                                            the same when it does not look like his usual ones
UNKNOWN = .5                               # waves a second of somebody whom nobody knows
SIZES = (0.0, .002, .01, .04, .16)         # the moved part of a wave, as a share of its power
RARE, SMALL = .01, .01                     # so likely each of them is at least; no large one
LEVEL, LEVEL_DBM = .05, .10                # how exact a strength is until it was measured, as a
#                                            share of the amplitude: by the gains, by dBm alone
WEAK = .5                                  # noise in a wave: more, and it is nobody's
FAR_DB = 9.0                               # a wave so much stronger or weaker is somebody else's
KEEP, KEEP_S = 96, 60.0                    # waves that a picture is made of, and their age
RELEARN_S, RATE_S = 5.0, 30.0
BORN, BORN_S, POOL_S, POOL = 6, 1.0, 20.0, 240         # waves alike, over so long; who waits
ALIKE = 10.0                               # log of the odds by which looks alone may be wrong
RECENT, AGAIN_S = 3000, 10.0               # waves of the last minute; until he is looked for again
CENTRES = 12                               # so many of the newest ones are looked at each time
SILENT_S, MOST, STATES = 600.0, 48, 4      # a picture that nobody sees; pictures of one access
#                                            point, and of one sender: beside him somebody moves
HOLD_S = 1.0                               # a wave waits so long at most for the pings beside it
NAME_S = 10.0                              # a new picture waits so long for its name
SURE_NAME, LOST_NAME, OTHER = 14.0, 3.0, 5  # log of the odds: 1 in a million; times the next one
BOTH = "&"                                 # ... together with the picture that has the name
PINGS, NAMES_S = 100, 1.0                  # answers of a device that count; looked at so often
FEW = .25                                  # of its answers at least so many must show the picture
COPIES, TRIED_S = 24, 180.0                # a picture from the shelf counts like so many waves at
#                                            first, and goes when none has come in so long

_NS = 2 * math.pi * .3125e6 * 1e-9
_ways = np.exp(-1j * _NS * np.outer(np.arange(-60, 241, 20), NUMBER))
SMOOTH = np.linalg.svd(_ways, full_matrices=False)[2][:6].astype(np.complex64)     # 6 x 52
FREE = SMOOTH.shape[0]
SPEEDS = 24                                # rates of a frame, as the board numbers them ...
KINDS, OF_RATES = 8, 200                   # ... that a receipt can have; waves that are remembered
_ONES = np.ones(CARRIERS, np.complex64)
_SIZES = np.array(SIZES, np.float32)


def upright(still: np.ndarray) -> np.ndarray:
    """A picture whose waves come at the time 0 on average, so that the smooth directions fit."""
    return fit(still[None], _ONES)[0]


def beside(y: np.ndarray, stills: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """How far each wave lies beside the picture in the same row, fitted to it: the power in the
    rough directions, in the smooth ones without the strength, and how much stronger it is."""
    r = fit(y, stills) - stills
    all_ = np.sum(r.real ** 2 + r.imag ** 2, axis=1)
    z = r @ SMOOTH.conj().T
    smooth = np.sum(z.real ** 2 + z.imag ** 2, axis=1)
    more = np.sum((r * stills.conj()).real, axis=1) / np.sqrt(
        np.sum(stills.real ** 2 + stills.imag ** 2, axis=1))
    return np.maximum(all_ - smooth, 0), np.maximum(smooth - more ** 2, 0), more


def likely(rest: np.ndarray, smooth: np.ndarray, more: np.ndarray, noise: np.ndarray,
           power: np.ndarray, exact: np.ndarray) -> np.ndarray:
    """The logarithm of the likelihood, pairs x sizes. ``noise``: of the wave itself, variance of
    one complex carrier; ``power`` of the picture, ``exact`` spread of its strength as a share of
    the amplitude. In the rough directions the noise is taken as large as it is there: whoever
    has the same picture with a bit more noise is nobody else."""
    v = noise[:, None] + _SIZES * power[:, None] / FREE
    a = v / 2 + (exact ** 2 * power)[:, None]
    return -((CARRIERS - FREE) * np.log(rest + 1e-30))[..., None] \
        - smooth[..., None] / v - (FREE - 1) * np.log(v) \
        - .5 * (more[..., None] ** 2 / a + np.log(a))


def unknown(noise: np.ndarray, power: np.ndarray) -> np.ndarray:
    """The same for somebody with any picture and any strength."""
    each = power / FREE
    return -(CARRIERS - FREE) * np.log((CARRIERS - FREE) * noise) \
        - (FREE - .5) * (1 + np.log(each)) - 3.0


def alike(y: np.ndarray, noise: np.ndarray, stills: np.ndarray, his: np.ndarray, exact: float
          ) -> np.ndarray:
    """Could noise alone have made these waves (n) different from these pictures (m)? n x m.
    ``his``: the noise of the pictures, 0 for one that was made of many waves."""
    v = noise[:, None] + his
    size, of = (np.sqrt(np.sum(np.abs(x) ** 2, axis=1)) for x in (y, stills))
    near = np.abs(size[:, None] - of) < 3 * np.sqrt(v / 2 + 2 * (exact * of) ** 2)
    i, j = np.nonzero(near)
    rest, smooth, _ = beside(y[i], stills[j])
    near[i, j] = (smooth < v[i, j] * (FREE + 3 * math.sqrt(FREE))) \
        & (rest < v[i, j] * (CARRIERS + 4 * math.sqrt(CARRIERS)))
    return near


def _speed(row: Row) -> int:
    return row.rate if row.rate is not None and 0 <= row.rate < SPEEDS else -1


def _sum(x: np.ndarray, axis: int) -> np.ndarray:
    top = x.max(axis=axis, keepdims=True)
    return (top + np.log(np.sum(np.exp(x - top), axis=axis, keepdims=True))).squeeze(axis)


@dataclass
class Look:
    """One picture, and what was measured on it."""
    id: str                                # "x7"; of one that the board has named "=d12"
    key: str                               # of its line: the id while nobody knows the name
    still: np.ndarray
    noise: float
    born: float
    named: bool = False
    how: str = "d"                         # who sends it: "d" a device, "r" an access point
    exact: float = LEVEL
    sizes: np.ndarray = field(default_factory=lambda: np.array([.6, .1, .1, .1, .1]))
    rate: float = 0.0                      # waves a second
    idle: float = 0.0                      # ... that no question of ours has brought
    last: float = 0.0
    y: Deque[Tuple[float, np.ndarray]] = field(default_factory=lambda: deque(maxlen=KEEP))
    much: Deque[Tuple[float, float]] = field(default_factory=lambda: deque(maxlen=KEEP))
    dbm: Deque[int] = field(default_factory=lambda: deque(maxlen=KEEP))
    times: Deque[float] = field(default_factory=lambda: deque(maxlen=KEEP))      # of waves that
    #                                        look like it, whoever was asked just then
    waits: List[Row] = field(default_factory=list)          # until it has a name
    shown: bool = False
    mixed: bool = False                    # it seems to be more than one sender
    taught: float = -1e9
    speeds: np.ndarray = field(default_factory=lambda: np.zeros(SPEEDS))      # how often each rate
    fresh: int = 0                         # waves since the picture was made
    count: float = 0.0                     # ... and since its rates were looked at: the chances
    others: float = 0.0                    # of all waves, also of those that were thrown away

    @property
    def weights(self) -> np.ndarray:
        """How often each size comes. Whose moments nobody knows may not be taken for one who
        moves much: he would take the waves of all others, and become wider with every one."""
        w = self.sizes / self.sizes.sum()
        return w if self.named else np.where(_SIZES > SMALL, RARE / 10, w)

    @property
    def power(self) -> float:
        return float(np.sum(np.abs(self.still) ** 2))

    def add(self, row: Row, y: np.ndarray, rest: float, more: float,
            sizes: Optional[np.ndarray]) -> None:
        """One more wave of it."""
        self.y.append((row.t, y))
        self.much.append((rest, more / math.sqrt(self.power)))
        if sizes is not None:
            self.sizes += .03 * (sizes + RARE - self.sizes)
        self.last = max(self.last, row.t)
        self.fresh += 1
        if row.rate is not None and 0 <= row.rate < SPEEDS:
            self.speeds *= 1 - 1 / OF_RATES
            self.speeds[row.rate] += 1

    def speed(self, rates: np.ndarray) -> np.ndarray:
        """The logarithm of the chance that a receipt of his has this rate (-1: not told). Most
        devices always answer with the same one. It is no proof: the rate follows that of the
        question, so another one is only less likely, the less the more was heard."""
        much = np.log((self.speeds + .5) / (self.speeds.sum() + .5 * KINDS))
        return np.where(rates < 0, 0.0, much[rates])

    def put_by(self) -> Optional[Thing]:
        """What makes it known again. None: it was hardly seen."""
        if not self.named or len(self.much) < BORN:
            return None
        return {"still": self.still, "noise": self.noise, "exact": self.exact, "how": self.how,
                "sizes": self.sizes, "speeds": self.speeds, "rate": self.rate, "idle": self.idle}

    @classmethod
    def again(cls, id_: str, key: str, was: Thing, now: float) -> "Look":
        """One from the shelf. It has its name until the questions say otherwise."""
        still = was["still"].astype(np.complex64)
        look = cls(id_, key, still, float(was["noise"]), now, named=True, how=str(was["how"]),
                   exact=float(was["exact"]), rate=float(was["rate"]), idle=float(was["idle"]),
                   last=now - SILENT_S + TRIED_S, taught=now,
                   sizes=was["sizes"].astype(float).reshape(len(SIZES)),
                   speeds=was["speeds"].astype(float).reshape(SPEEDS))
        look.y.extend((now - KEEP_S / COPIES * n, still) for n in range(COPIES, 0, -1))
        return look

    def learn(self, now: float) -> None:
        """The picture anew from its last waves, soon at first and then every few seconds."""
        if not self.fresh or now - self.taught < RELEARN_S and self.fresh < len(self.y) / 3:
            return
        some = [(t, y) for t, y in self.y if now - t < KEEP_S] or list(self.y)[-1:]
        t, y = np.array([t for t, _ in some]), np.stack([y for _, y in some])
        self.still = upright(picture(y, np.exp(-(now - t) / KEEP_S), self.still))
        self.taught, self.fresh = now, 0
        if len(self.much) >= 8:
            rest, more = np.array(self.much).T
            self.noise = float(np.median(rest)) / (CARRIERS - FREE - .67)
            spread = 1.4826 * float(np.median(np.abs(more - np.median(more))))
            self.exact = float(np.clip(math.sqrt(max(0.0, spread ** 2 - self.noise / 2
                                                     / self.power)), .015, .12))


# --- names ------------------------------------------------------------------------------
class Names:
    """Which picture comes up just before the answers of which device?

    ``pings``: ``(key, sent, answered)`` by the Pi's clock. ``lag``: how much later than the
    board's clock the Pi's is when a line comes in at its quickest. The true difference is some
    milliseconds less, and that is measured: beside the answers the receipts stand in a heap."""

    BIN, FROM, BINS = .001, -.04, 100
    WIDE = 12                              # bins that belong to the heap at most

    def __init__(self) -> None:
        self.lag: Optional[float] = None
        self.window: Optional[Tuple[float, float]] = None          # beside an answer, seconds
        self._pings: Deque[Tuple[str, float, float]] = deque(maxlen=4000)
        self._times: Deque[float] = deque(maxlen=6000)              # of receipts
        self._due = 0.0
        self.asked: Dict[str, float] = {}                          # answers that count
        self.hits: Dict[Tuple[str, ...], float] = {}               # (device, whose picture)
        self._all: Dict[str, Tuple[np.ndarray, np.ndarray, np.ndarray]] = {}
        self.until = -1e9                                          # told up to here (the board's
        #                                                            clock)

    def told(self, pings: Iterable[Tuple[str, float, float]], lag: float, to: float) -> None:
        if self.lag is not None and abs(lag - self.lag) > 1.0:      # the board began anew
            self.__init__()                                        # type: ignore[misc]
        self.lag, self.until = lag, to - lag
        self._pings.extend((str(k), float(s) - lag, float(a) - lag) for k, s, a in pings)

    def heard(self, times: Iterable[float]) -> None:
        self._times.extend(times)

    def align(self, now: float) -> None:
        """Where beside the answers is the heap? Again every few seconds: two quartzes drift."""
        if now < self._due:
            return
        self._due = now + 5.0
        a = np.array([a for _, _, a in self._pings if now - a < 40.0])
        t = np.sort(np.array([t for t in self._times if now - t < 41.0]))
        if len(a) < 30 or len(t) < 30:
            return
        count = np.array([np.searchsorted(t, a + self.FROM + i * self.BIN).sum()
                          for i in range(self.BINS + 1)], float)
        count = np.diff(count)
        usual = np.sort(count)[:self.BINS // 2].mean() + 1
        stands = count > usual + 4 * math.sqrt(usual)
        top = int(np.argmax(count))
        if not stands[top] or count[top] < usual + 6 * math.sqrt(usual):
            return
        low = high = top
        while low > 0 and (stands[low - 1] or low > 1 and stands[low - 2]) \
                and high - low < self.WIDE:
            low -= 1
        while high < self.BINS - 1 and stands[high + 1] and high - low < self.WIDE:
            high += 1
        self.window = (self.FROM + (low - .5) * self.BIN, self.FROM + (high + 1.5) * self.BIN)

    def around(self, begin: float, end: float) -> List[Tuple[str, float, float]]:
        """``(device, from, until)``: when its receipt must have come, for all answers in this
        time. Never before the question."""
        if self.window is None:
            return []
        low, high = self.window
        return [(k, max(a + low, s + high - 3 * self.BIN), a + high) for k, s, a in self._pings
                if begin - .1 < a < end + .1]

    def count(self, windows: Sequence[Tuple[str, float, float]], t: np.ndarray, keys: Sequence[str]
              ) -> None:
        """``t`` and ``keys``: the waves that were given to a picture by their looks alone."""
        order = np.argsort(t)
        t, keys = t[order], [keys[i] for i in order]
        for device, a, b in windows:
            i, j = np.searchsorted(t, [a, b])
            less = 1 - 1 / PINGS
            self.asked[device] = less * self.asked.get(device, 0.0) + 1
            there = set(keys[i:j])
            for pair in [p for p in self.hits if p[0] == device]:
                self.hits[pair] *= less
            for key in there:
                self.hits[device, key] = self.hits.get((device, key), 0.0) + 1
                if key != device in there:
                    self.hits[device, key, BOTH] = self.hits.get((device, key, BOTH), 0.0) + 1

    def share(self, device: str, key: str = "") -> float:
        """In how many of its answers this one is seen; without a name: it itself."""
        return min(.95, self.hits.get((device, key or device), 0.0)
                   / max(3.0, self.asked.get(device, 0.0)))

    def only(self, device: str, t: np.ndarray) -> float:
        """The odds that waves at these moments, all alike, are partly this device's: they come
        before its answers more often than anywhere else, and not before most others'."""
        share = {}
        for d, (a, b, _) in self._all.items():
            if self.asked.get(d, 0) >= 10 or d == device:
                share[d] = float(np.mean(np.searchsorted(t, b, "right") > np.searchsorted(t, a)))
        mine, others = share.pop(device, 0.0), sorted(share.values())
        if mine < FEW or len(others) < 2 or others[(len(others) - 1) // 2] > mine / 2:
            return 0.0
        return self.inside(t).get(device, (0.0, 0.0))[0]

    def rival(self, device: str, key: str) -> bool:
        """Does it come up together with the picture that has this name already? One question
        brings one receipt, so these are two senders."""
        return self.hits.get((device, key, BOTH), 0.0) > .3 * self.hits.get((device, key), 0.0)

    def always(self, key: str) -> bool:
        """Does it come up beside the answers of all devices? That is who gets them: the Pi."""
        some = [d for d, n in self.asked.items() if n >= 10]
        return len(some) > 1 and all(self.share(d, key) > .4 for d in some)

    def spread(self, now: float) -> None:
        """All windows of the last minute, for :meth:`inside`."""
        by: Dict[str, List[Tuple[float, float]]] = {}
        for device, a, b in self.around(now - KEEP_S, now):
            by.setdefault(device, []).append((a, b))
        self._all = {}
        for device, some in by.items():
            a, b = np.array(sorted(some)).T
            self._all[device] = a, b, np.concatenate([[0.0], np.cumsum(b - a)])

    def beside(self, device: str, t: np.ndarray) -> np.ndarray:
        """Which of these moments lie just before an answer of this device?"""
        a, b, _ = self._all.get(device) or (np.zeros(1), np.zeros(1), None)
        at = np.maximum(0, np.searchsorted(a, t, "right") - 1)
        return (t >= a[at]) & (t <= b[at])

    def inside(self, t: np.ndarray) -> Dict[str, Tuple[float, float]]:
        """``t``: the times of a picture's last waves, sorted. For each device the odds that it is
        his, by how many of them stand just before one of his answers, and that share. By chance
        it is the share of time in which one could."""
        out: Dict[str, Tuple[float, float]] = {}
        for device, (a, b, long) in self._all.items():
            mine = t[(t >= a[0]) & (t <= b[-1])]
            if len(mine) < 3:
                continue
            at = np.searchsorted(a, mine, "right") - 1
            there, n = int(np.count_nonzero(mine <= b[at])), len(mine)
            i, j = at[0], at[-1] + 1
            chance = min(.9, max(.01, (long[j] - long[i]) / max(1.0, mine[-1] - mine[0])))
            q = min(.99, there / n)
            if q > chance:
                out[device] = (there * math.log(q / chance)
                               + (n - there) * math.log((1 - q) / (1 - chance)), q)
        return out

    def rename(self, old: str, new: str) -> None:
        for p, h in [(p, h) for p, h in self.hits.items() if p[1] == old != new]:
            del self.hits[p]
            if len(p) == 2:
                self.hits[p[0], new] = max(h, self.hits.get((p[0], new), 0.0))


# --- the pictures of one access point -----------------------------------------------------
class Point:
    """Everybody who answers one access point."""

    def __init__(self, whose: "Whose", key: str) -> None:
        self.whose, self.key = whose, key
        self.looks: List[Look] = []                                # without a name of the board
        self.pool: Deque[Tuple[float, np.ndarray, Row, str]] = deque(maxlen=POOL)   # and whose
        self._new = -1e9
        self.all_rows: Deque[Tuple[float, np.ndarray, Row]] = deque(maxlen=RECENT)
        self._tried: Dict[str, float] = {}

    def all(self) -> List[Look]:
        """And those whom the board has named, as far as they can answer this one."""
        return self.looks + [k for key, k in self.whose.known.items() if k.born < 0
                             and self.whose.home(key) in ("", self.key) and key != self.key]

    def sort(self, rows: Sequence[Row], y: np.ndarray, now: float) -> List[Optional[Look]]:
        """Whose is each of these waves? None: nobody knows, or it is not sure enough."""
        t = np.array([r.t for r in rows])
        noise = 2 * rough(fit(y, _ONES)) + 1e-30
        power = np.sum(np.abs(y) ** 2, axis=1)
        nobody = unknown(noise, power) + math.log(UNKNOWN)
        looks, out = self.all(), [None] * len(rows)                # type: List[Look], list
        if not looks:
            self.pool.extend((r.t, w, r, "") for r, w in zip(rows, y))
            return out
        level = np.array([k.power for k in looks])
        far = np.abs(10 * np.log10(power[:, None] / level)) > FAR_DB
        i, j = np.nonzero(~far)
        still = np.stack([k.still for k in looks])
        rest, smooth, more = beside(y[i], still[j])
        size = likely(rest, smooth, more, noise[i], level[j],
                      np.array([k.exact for k in looks])[j]) \
            + np.log(np.stack([k.weights for k in looks]))[j]
        speeds = np.array([_speed(r) for r in rows])
        nobody = nobody - np.where(speeds < 0, 0.0, math.log(KINDS))
        each = np.full(far.shape, -1e9)
        each[i, j] = _sum(size, 1) + np.stack([k.speed(speeds) for k in looks], axis=1)[i, j]
        pair = np.full(far.shape, -1)
        pair[i, j] = np.arange(len(i))
        keys = [k.key for k in looks]
        same = np.array([[a == b for b in keys] for a in keys])
        usual = np.array([max(k.rate, .02) for k in looks])
        idle = np.array([max(k.idle if k.named else k.rate, .02) for k in looks])
        rate = np.tile(idle, (len(rows), 1))
        asked, before = np.zeros(far.shape, bool), np.zeros(len(rows), int)
        for device, a, b in self.whose.names.around(float(t.min()), float(t.max())):
            n = np.flatnonzero((t >= a) & (t <= b))
            before[n] += 1
            his = [m for m, key in enumerate(keys) if key == device] if len(n) else []
            whole = sum(looks[m].rate for m in his) + 1e-9
            for m in his:
                rate[n, m] += max(.3, self.whose.names.share(device)) \
                    * looks[m].rate / whole / (b - a)
                asked[n, m] = True

        def chances(rate: np.ndarray) -> np.ndarray:
            x = np.concatenate([each + np.log(rate), nobody[:, None]], axis=1)
            return np.exp(x - _sum(x, 1)[:, None])
        mine, full = chances(np.broadcast_to(usual, far.shape))[:, :-1] @ same, chances(rate)
        together, best = full[:, :-1] @ same, full[:, :-1].argmax(axis=1)
        # Of two that look alike each one would soon learn only from the waves that he likes, and
        # both would become very sure and often wrong. So whose name is known learns from the waves
        # before his own answers, whoever they look like.
        known = [k.named and self.whose.names.asked.get(k.key, 0) >= 10 for k in looks]
        top = np.maximum(each.max(axis=1), nobody)
        for n, m in zip(*np.nonzero(asked & (before == 1)[:, None])):
            k = pair[n, m]
            mates = [q for q, key in enumerate(keys) if key == keys[m] and pair[n, q] >= 0]
            if known[m] and k >= 0 and each[n, m] > top[n] - ALIKE \
                    and each[n, m] == max(each[n, q] for q in mates):
                part = np.exp(size[k] - size[k].max())
                looks[m].add(rows[n], y[n], rest[k], more[k], part / part.sum())
        for m, look in enumerate(looks):
            look.count += float(full[:, m].sum())
            look.others += float(full[:, m] @ ~asked[:, m])
        for n, m in enumerate(best):
            look, k = looks[m], pair[n, m]
            if look.key != PI:
                self.all_rows.append((rows[n].t, y[n], rows[n]))
            if mine[n, m] > .9:
                self.whose.seen.append((rows[n].t, look.key))
                look.times.append(rows[n].t)
            if k >= 0 and 1 - together[n, m] <= DOUBT:
                part = np.exp(size[k] - size[k].max())
                part /= part.sum()
                if part[:2].sum() < .5 and (1 - together[n, m] > DOUBT_MOVED or known[m]
                                            and not asked[n, m]):
                    continue                                       # not his usual picture, and he
                #                                                    was not asked just now
                out[n] = look
                look.last = max(look.last, rows[n].t)
                if rows[n].rssi is not None:
                    look.dbm.append(rows[n].rssi)
                if not known[m]:
                    look.add(rows[n], y[n], rest[k], more[k], part)
                if part[:2].sum() < .5:                            # is this where it is now?
                    self.pool.append((rows[n].t, y[n], rows[n], look.key))
            elif full[n, -1] > .5:
                self.pool.append((rows[n].t, y[n], rows[n], ""))
        return out

    # --- new ones and old ones ------------------------------------------------------------
    def born(self, now: float) -> None:
        """Are there several waves that noise alone could have made different, but no picture for
        them? They are somebody new, or somebody known who has got another picture, because
        something was moved or somebody stands beside him."""
        while self.pool and now - self.pool[0][0] > POOL_S:
            self.pool.popleft()
        if len(self.pool) < BORN or len(self.looks) >= MOST or self.pool[-1][0] <= self._new:
            return
        pool = list(self.pool)
        t, y = np.array([p[0] for p in pool]), fit(np.stack([p[1] for p in pool]), _ONES)
        some = np.flatnonzero(t > self._new)[-CENTRES:]
        self._new = pool[-1][0]
        noise = 2 * rough(y) + 1e-30
        speeds = np.array([_speed(p[2]) for p in pool])
        near = alike(y, noise, y[some], noise[some], self.whose.exact) \
            & (speeds[:, None] == speeds[some])
        i = np.flatnonzero(near[:, int(near.sum(axis=0).argmax())])
        if len(i) < BORN or np.ptp(t[i]) < BORN_S:
            return
        still = upright(picture(y[i], np.ones(len(i))))
        look = Look(self.whose.next_id(), "", still, float(np.median(noise[i])), now,
                    exact=self.whose.exact)
        look.key, look.rate = look.id, len(i) / max(np.ptp(t[i]), BORN_S)
        rest, _, more = beside(y[i], np.repeat(still[None], len(i), axis=0))
        look.times.extend(sorted(t[i].tolist()))
        for n, k in enumerate(i):
            look.add(pool[k][2], pool[k][1], float(rest[n]), float(more[n]), None)
            if not pool[k][3]:
                look.waits.append(pool[k][2])
        mine = set(i.tolist())
        self.pool = deque((p for k, p in enumerate(pool) if k not in mine), maxlen=POOL)
        self.looks.append(look)
        whose = {pool[k][3] for k in i} - {""}
        self.whose.christen(self, look, whose.pop() if len(whose) == 1 else "")

    def missed(self, now: float) -> None:
        """A device answers, but no picture has its name: it may look just like another one. Then
        its waves are those just before its own answers and nobody else's, as far as they are
        alike and come there more often than anywhere else."""
        names = self.whose.names
        have = {k.key for k in self.all()}
        for device, n in sorted(names.asked.items(), key=lambda x: self._tried.get(x[0], 0.0)):
            if n < PINGS / 5 or device in have or now < self._tried.get(device, 0.0) \
                    or not self.whose.may_be(device, self.key):
                continue
            self._tried[device] = now + AGAIN_S
            some = [x for x in self.all_rows if now - x[0] < KEEP_S]
            t = np.array([x[0] for x in some])
            his, others = names.beside(device, t), np.zeros(len(t), bool)
            for d in names.asked:
                if d != device:
                    others |= names.beside(d, t)
            i = np.flatnonzero(his & ~others)
            if len(i) < BORN:
                return
            y = fit(np.stack([x[1] for x in some]), _ONES)
            noise = 2 * rough(y) + 1e-30
            near = alike(y[i], noise[i], y[i[-2 * CENTRES:]], noise[i[-2 * CENTRES:]],
                         self.whose.exact)
            group = i[near[:, int(near.sum(axis=0).argmax())]]
            if len(group) < BORN:
                return
            still = upright(picture(y[group], np.ones(len(group))))
            like = alike(y, noise, still[None], np.zeros(1), self.whose.exact)[:, 0]
            if names.only(device, t[like]) < SURE_NAME:
                return
            look = Look(self.whose.next_id(), device, still, float(np.median(noise[group])), now,
                        named=True, exact=self.whose.exact, rate=len(group) / KEEP_S)
            rest, _, more = beside(y[group], np.repeat(still[None], len(group), axis=0))
            look.times.extend(sorted(t[group].tolist()))
            for k, a, b in zip(group, rest, more):
                look.add(some[k][2], some[k][1], float(a), float(b), None)
            for x in [x for x in self.looks if not x.named]:       # it was a mixture of several
                if alike(x.still[None], np.array([x.noise]), still[None], np.zeros(1),
                         self.whose.exact)[0, 0]:
                    self.looks.remove(x)
                    if x.shown:
                        self.whose.gone.add(x.key)
            self.looks.append(look)
            return                                                 # one at a time

    def tidy(self, now: float) -> None:
        """Two pictures that noise cannot tell apart are one; who is silent for long is gone."""
        self.looks = [k for k in self.looks if now - k.last < SILENT_S]
        by: Dict[str, List[Look]] = {}
        for k in self.looks:
            by.setdefault(k.key, []).append(k)
        for some in by.values():                                   # who moves gets ever new ones
            for k in sorted(some, key=lambda k: -k.rate)[STATES:]:
                self.looks.remove(k)
        every = self.all()
        for a in list(self.looks):
            for b in every:
                if a is b or a not in self.looks or b.id.startswith("x") and b not in self.looks:
                    continue
                if a.key != b.key and (a.named or b.named) or not b.named and a.born < b.born:
                    continue                                       # never a name; else the younger
                rest, smooth, more = (float(x[0]) for x in beside(a.still[None], b.still[None]))
                v = a.noise + b.noise
                if smooth < v * FREE and rest < v * CARRIERS \
                        and abs(more) < 2 * math.sqrt(v / 2 + 2 * b.exact ** 2 * b.power):
                    self.looks.remove(a)
                    self.whose.joined(a, b)


class Whose:
    """Rows in, rows with an owner out. ``moments``: this is an extra ear, and they are what all the
    ears know of the same receipts (``ears.py``). It stands in another room than the Pi, and who has
    no name there is no line."""

    def __init__(self, ident: Callable[[str], str] = lambda key: "", moments: Any = None) -> None:
        self.shelf, self.ident = Shelf(), ident                    # as in front.py
        self.moments = moments
        self.news = False                  # somebody has come, or the shelf: see recall()
        self._recalled: Set[Tuple[str, str]] = set()
        self.names = Names()
        self.points: Dict[str, Point] = {}
        self.known: Dict[str, Look] = {}                           # named by the board
        self.who: Mapping[str, Mapping[str, Any]] = {}             # what the lines are
        self.seen: List[Tuple[float, str]] = []                    # by their looks alone
        self.gone: Set[str] = set()                                # keys that nobody has any more
        self.aside: Container[str] = ()                            # lines that nobody watches
        self.exact = LEVEL
        self.kept = self.lost = 0.0                                # of the last some hundred
        self.loudest: Optional[int] = None                         # of others than the Pi, dBm
        self._waits: List[Row] = []
        self._ids, self._last, self._counted, self._due = 0, 0.0, -1e9, 0.0
        self._nameless = -1e9                                      # when one came last
        self._told: Optional[bool] = None                          # does the chip say its gains?

    def next_id(self) -> str:
        self._ids += 1
        return f"x{self._ids}"

    def home(self, key: str) -> str:
        """Which access point does this line answer? "": not known, or an access point itself."""
        return (self.who.get(key) or {}).get("at") or ""

    # --- rows --------------------------------------------------------------------------------
    def sort(self, rows: Iterable[Row], now: float, believed: bool = True, tidies: bool = True
             ) -> List[Row]:
        """``believed``: do the gains go with the strength in dBm? ``tidies``: names, new pictures
        and rates are looked after, too; twice a second, and once for an extra ear."""
        out, mine = [], []
        for r in rows:
            if r.how == NAMELESS:
                self._nameless = now
            if r.how in (NAMELESS, "d", "r") or r.line == PI:
                mine.append(r)
            else:
                out.append(r)
        if not self.works(now):                                    # an older board: as it came
            waits, self._waits = self._waits, []
            return out + [r for r in waits + mine if r.how != NAMELESS and r.line != PI]
        until = self.names.until if now - self.names.until < 3 else now
        mine = sorted(self._waits + mine, key=lambda r: r.t)
        self._waits = [r for r in mine if r.t > until and r.t > now - HOLD_S]
        mine = [r for r in mine if (r.t <= until or r.t <= now - HOLD_S)
                and r.iq.count(0) < len(r.iq)]
        if mine:
            out += self._owners(mine, now, believed)
        if tidies:
            self._look_after(now)
        out += self._shown(now)
        return sorted(out, key=lambda r: r.t)

    def _true(self, rows: Sequence[Row], believed: bool) -> np.ndarray:
        """The waves as strong as they were at the antenna."""
        y = waves([r.iq for r in rows])
        told = np.array([None not in (r.agc, r.fft) for r in rows]) & believed
        if self._told is None or bool(np.mean(told) > .5) != self._told:
            self._told = bool(np.mean(told) > .5)
            self.points, self.known, self.names.hits = {}, {}, {}  # another scale: begin again
            self.exact = LEVEL if self._told else LEVEL_DBM
            self._recalled, self.news = set(), True
        if self._told:
            less = np.array([-(r.agc + r.fft / 4) if ok else -200.0 for r, ok in zip(rows, told)])
        else:
            less = np.array([(-200.0 if r.rssi is None else r.rssi) for r in rows]) \
                - 10 * np.log10(np.mean(np.abs(y) ** 2, axis=1))
        return (y * (10 ** (less / 20))[:, None]).astype(np.complex64)

    def _owners(self, rows: List[Row], now: float, believed: bool) -> List[Row]:
        y, out = self._true(rows, believed), []
        if self.moments is not None:
            for r in rows:                 # only names that were read, none by the picture
                if r.how == "d":
                    self.moments.add(r.t, r.line)
            rows = [self._elsewhere(r) for r in rows]
        if self.news:
            self._recall(now)
        lies = {} if self.moments is None else self._beside(rows, y)
        for i, r in enumerate(rows):
            if r.how != NAMELESS:
                self._learn(r, y[i], lies.get(i))
                if r.line != PI:
                    out.append(r)
        self.names.heard([r.t for r in rows if r.line != PI])
        places: Dict[str, List[int]] = {}
        clear = 2 * CARRIERS * rough(fit(y, _ONES)) < WEAK * np.sum(np.abs(y) ** 2, axis=1)
        for i, r in enumerate(rows):
            if r.how == NAMELESS and clear[i]:                     # else it is hardly a wave
                places.setdefault(r.line, []).append(i)
        for key, i in places.items():
            point = self.points.setdefault(key, Point(self, key))
            some = [rows[k] for k in i]
            for r, look in zip(some, point.sort(some, y[i], now)):
                if look is None or look.key != PI:
                    self.kept, self.lost = .999 * self.kept, .999 * self.lost
                    self.kept, self.lost = self.kept + (look is not None), \
                        self.lost + (look is None)
                if look is None or not self.is_line(look):
                    continue
                if look.shown or look.named:
                    out.append(r._replace(line=look.key, how=look.how))
                else:
                    look.waits.append(r)
        return out

    def _beside(self, rows: Sequence[Row], y: np.ndarray) -> Dict[int, Tuple[float, float]]:
        """What :meth:`_learn` asks of each wave whose sender is told and has a picture, for all of
        them at once: with several ears that is a tenth of a core."""
        known = [(i, look.still) for i, r in enumerate(rows) if r.how != NAMELESS
                 and (look := self.known.get(r.line)) is not None and look.born < 0]
        if not known:
            return {}
        rest, _, more = beside(y[[i for i, _ in known]], np.stack([still for _, still in known]))
        return {i: (float(a), float(b)) for (i, _), a, b in zip(known, rest, more)}

    def _elsewhere(self, r: Row) -> Row:
        """A receipt whose sender another ear knows: this one learns his picture from it."""
        who = self.moments.who(r.t) if r.how == NAMELESS else ""
        if not who or who not in self.who or not self.may_be(who, r.line):
            return r
        self.moments.helped += 1
        return r._replace(line=who, how="d")

    # --- what outlasts the run -----------------------------------------------------------------
    def load(self, shelf: Shelf) -> None:
        self.shelf, self.news = shelf, True

    def _recall(self, now: float) -> None:
        """The pictures of those who are there now, from the shelf: each one once."""
        self.news = False
        keys = {self.ident(key): key for key in self.who}
        keys.pop("", None)
        for who, what in self.shelf.all("look"):
            _, at, *_ = [*what.split(" "), ""]
            key, point = PI if who == PI else keys.get(who), keys.get(at)
            if key is None or at and point is None or (who, what) in self._recalled:
                continue
            self._recalled.add((who, what))
            try:
                was = self.shelf.of(who, what)
                if was["told"] is not self._told:
                    continue
                look = Look.again(self.next_id() if at else f"={key}", key, was, now)
            except ODD:
                continue
            if at:
                there = self.points.setdefault(point, Point(self, point)).looks
                if self.may_be(key, point) and sum(k.key == key for k in there) < STATES:
                    there.append(look)
            elif key not in self.known:
                look.born = -1.0                                   # it can be used
                self.known[key] = look

    def put_by(self) -> None:
        """The best pictures of everybody who has a name that lasts."""
        for p in self.points.values():
            at = self.ident(p.key)
            by: Dict[str, List[Look]] = {}
            for k in p.looks if at else ():
                by.setdefault(PI if k.key == PI else self.ident(k.key), []).append(k)
            for who, some in by.items():
                some = sorted(some, key=lambda k: -k.rate)
                things = [x for x in (k.put_by() for k in some) if x is not None][:STATES]
                for n in range(STATES if who and things else 0):
                    self.shelf.drop(who, f"look {at} {n}")
                    if n < len(things):
                        self.shelf.put(who, f"look {at} {n}", {**things[n], "told": self._told})
        for key, k in self.known.items():
            thing = k.put_by() if k.born < 0 else None
            self.shelf.put(PI if key == PI else self.ident(key), "look",
                           None if thing is None else {**thing, "told": self._told})

    def _learn(self, r: Row, y: np.ndarray, lies: Optional[Tuple[float, float]] = None) -> None:
        """A receipt that the board has named itself. ``lies``: how it lies beside the picture."""
        look = self.known.get(r.line)
        if look is None:
            look = self.known[r.line] = Look("=" + r.line, r.line, upright(y),
                                             2 * float(rough(fit(y[None], _ONES))[0]) + 1e-30, 1.0,
                                             named=True, how="r" if r.how == "r" else "d",
                                             exact=self.exact)
        if lies is None:
            rest, _, more = (float(x[0]) for x in beside(y[None], look.still[None]))
        else:
            rest, more = lies
        look.count, look.others = look.count + 1, look.others + 1
        if r.rssi is not None:
            look.dbm.append(r.rssi)
        look.add(r, y, rest, more, None)
        if look.born > 0 and len(look.y) >= BORN:                  # below 0: it can be used
            look.learn(r.t)
            look.born = -1.0

    # --- names --------------------------------------------------------------------------------
    def told(self, pings: Iterable[Tuple[str, float, float]], lag: float, to: float) -> None:
        self.names.told(pings, lag, to)

    def _look_after(self, now: float) -> None:
        """Names, new pictures, rates."""
        passed, self._last = min(5.0, max(.01, now - self._last)), now
        every = [k for p in self.points.values() for k in p.looks] + list(self.known.values())
        for k in every:
            k.rate += (k.count / passed - k.rate) * min(1.0, passed / RATE_S)
            k.idle += (k.others / passed - k.idle) * min(1.0, passed / RATE_S)
            k.count = k.others = 0
            k.learn(now)
        names = self.names
        names.align(now)
        end = now - .7
        if names.window is not None and end > self._counted:
            done = [w for w in names.around(self._counted, end) if self._counted < w[2] <= end]
            self.seen = [s for s in self.seen if s[0] > self._counted - .2]
            names.count(done, np.array([t for t, _ in self.seen]), [k for _, k in self.seen])
            self._counted = end
        if now >= self._due:
            self._due = now + (NAMES_S if self.moments is None else NAMES_S / 2)
            names.spread(end)
            for p in self.points.values():
                self._name(p)
            for p in self.points.values():
                p.missed(now)
        for p in self.points.values():
            p.born(now)
            p.tidy(now)

    def _name(self, p: Point) -> None:
        """Who is who among the pictures of this access point?"""
        names, taken = self.names, []
        strongest = max(p.looks, key=lambda x: x.power, default=None)
        # Nobody is nearer to the box's board than the Pi. An extra ear hears it as one of many.
        for k in [strongest] * (strongest is not None) if self.moments is None else list(p.looks):
            if k.key != PI and names.always(k.key):
                self._call(k, PI)
        for k in list(p.looks):
            if k.key == PI:
                continue
            ours = [d for d in names.asked if self.may_be(d, p.key)]
            by_rows = self._by_rows(p, k)
            if k.named:                                            # does it still fit?
                other = self._first(k, by_rows)
                if other:
                    taken.append((by_rows[0][0], k, other))
                elif k.key in self.aside:
                    continue                                       # nobody asks him any more, so his
                #                                                    moments prove nothing
                elif len(k.times) >= PINGS / 4 and names.asked.get(k.key, 0) > PINGS / 4 and max(
                        [o for o, d, _ in by_rows if d == k.key], default=0.0) < LOST_NAME:
                    taken.append((0.0, k, ""))
                continue
            device = self._first(k, by_rows)
            if device:
                taken.append((by_rows[0][0], k, device))
            # Before the answers of two devices: a mixture. Point.missed() will part them.
            k.mixed = not device and bool(by_rows) and by_rows[0][0] > SURE_NAME / 2
        for odds, k, device in sorted(taken, key=lambda x: -x[0]):
            has = [x for x in p.looks if x.key == device and x is not k]
            if device and has and names.rival(device, k.key):
                before = [o for x in has for o, d, _ in self._by_rows(p, x) if d == device]
                if odds < 1.5 * max(before, default=0.0):
                    continue                                       # who has the name keeps it
                for x in has:
                    self._call(x, "")
            self._call(k, device)

    def _by_rows(self, p: Point, k: Look) -> List[Tuple[float, str, float]]:
        """``(odds, device, share)``, the best first: by the moments of its waves."""
        inside = self.names.inside(np.array(sorted(k.times)))
        return sorted(((o, d, q) for d, (o, q) in inside.items() if self.may_be(d, p.key)),
                      reverse=True)

    def _first(self, k: Look, odds: List[Tuple[float, str, float]]) -> str:
        """The device that is far better than chance and than every other one, if that is not its
        name already. Most of these waves must be answers to our questions, or he must talk a
        lot besides: then many of his answers show the picture."""
        (best, device, part), (second, _, _) = (odds + [(0.0, "", 0.0)] * 2)[:2]
        sure = best >= SURE_NAME and second < max(LOST_NAME, best / OTHER) \
            and (part >= .5 or self.names.share(device, k.key) >= FEW)
        return device if sure and device != k.key else ""

    def christen(self, p: Point, k: Look, before: str) -> None:
        """A picture that was just born, from waves of which some were given to ``before``. Is it
        he, only that something has changed? The moments of the waves must not say otherwise."""
        odds = self._by_rows(p, k)
        name = self._first(k, odds)
        if not name and before and not before.startswith("x") and (
                before not in self.names.asked or before in self.aside
                or odds and odds[0][1] == before):
            name = before
        if name:
            k.key, k.named = name, not name.startswith("x")

    def is_line(self, k: Look) -> bool:
        """Not the box itself, and not a phone: that one is asked, too, but it is carried about, so
        its waves say nothing about the place. It has a name here, so that nobody else gets
        them."""
        return not k.named or k.key in self.who

    def may_be(self, device: str, point: str) -> bool:
        """Can this device be among those who answer this access point?"""
        return self.home(device) in ("", point) and not self.is_point(device)

    def is_point(self, key: str) -> bool:
        x = self.who.get(key) or {}
        return bool(x.get("kind") == "router" or x.get("point"))

    def _call(self, k: Look, device: str) -> None:
        """From now on this is its name; "": the old one does not fit any more."""
        if k.shown and not k.named:
            self.gone.add(k.key)
        if not device:
            device, k.born, k.shown = self.next_id(), self._last, False
        elif not k.named:
            self.names.rename(k.key, device)
        k.key, k.named = device, not device.startswith("x")

    def joined(self, a: Look, b: Look) -> None:
        """The picture ``a`` was ``b`` all the time."""
        if a.shown and not a.named:
            self.gone.add(a.key)
        self.names.rename(a.key, b.key)
        b.rate += a.rate
        b.waits = sorted(a.waits + b.waits, key=lambda r: r.t)

    def _shown(self, now: float) -> List[Row]:
        """What has waited for a name and has one now, or has waited long enough."""
        out: List[Row] = []
        others = -999
        for p in self.points.values():
            for k in p.looks:
                if not (k.named or k.shown):
                    k.shown = now - k.born > NAME_S and k.rate >= 1.0 and not k.mixed \
                        and self.moments is None
                    k.waits = [r for r in k.waits if now - r.t < 2 * NAME_S]
                if (k.named or k.shown) and k.waits:
                    if self.is_line(k):
                        out += [r._replace(line=k.key, how=k.how) for r in k.waits]
                    k.waits = []
                if k.key != PI and k.dbm:
                    others = max(others, sorted(k.dbm)[-1 - len(k.dbm) // 10])
        own = [d for k in [*(k for p in self.points.values() for k in p.looks),
                           *self.known.values()] if k.key == PI for d in k.dbm]
        if len(own) >= 20:
            limit = sorted(own)[len(own) // 20] - 3
            self.loudest = limit if limit > others + 3 else None
        return out

    def works(self, now: float) -> bool:
        """Does the board send waves without a name at all?"""
        return now - self._nameless <= 10

    def leave(self) -> List[str]:
        """Keys that nobody has any more, once."""
        gone, self.gone = sorted(self.gone), set()
        return gone

    def answer(self) -> Dict[str, Any]:
        """For the radar: how much of it could be given to somebody, the pictures without a name
        and the strength above which there is only the Pi."""
        looks = [k for p in self.points.values() for k in p.looks]
        return {"kept": round(self.kept / max(1.0, self.kept + self.lost), 3),
                "named": sorted({k.key for k in looks if k.named and k.key != PI}),
                "others": {k.key: {"dbm": sorted(k.dbm)[len(k.dbm) // 2] if k.dbm else None,
                                   "at": p.key}
                           for p in self.points.values() for k in p.looks
                           if k.shown and not k.named},
                "loudest": self.loudest}


__all__ = ["Look", "NAMELESS", "Names", "PI", "Point", "Whose", "beside", "likely", "upright"]
