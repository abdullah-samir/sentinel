# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Invented rooms, and what the board would measure in them: rows exactly as they come from it.

**Physics**, checked against formulas in ``test_signals_rows.py``. A wave is the sum of its ways:
straight, over walls, floor and ceiling (mirror images, first and second order), over furniture,
and over each part of every body. A way of the length ``d`` arrives with the strength 1/d (free
space) and turns once for every wavelength (12.3 cm) that it grows. A body sends back what an
object of its radar cross section does (bistatic radar equation), and takes away from the straight
way what a strip as wide as a trunk does (Fresnel's integral). So a walk gives the Doppler shift
that it must, and a chest that rises by some millimetres the swing that it must.

**The chip.** Heat of the receiver from the strength in dBm; a gain in steps, chosen anew for each
frame, with small faults of its own; whole numbers of 8 bit; a phase and a delay that are new in
every frame.

**Invented, not measured**: how the gain is chosen and its faults (:class:`Chip`), how people sway
and fidget, how often frames are lost. Where recordings of real boards gave a number, it says so. A
test with these rooms shows that the logic is right, never how well it works in a real one.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np

from core.radio.signals.rows import NUMBER, Row, raw

LIGHT = 299_792_458.0
HZ = 2.437e9                               # channel 6
WAVE = LIGHT / HZ                          # 12.3 cm
FIVE = LIGHT / 5.18e9                      # 5.8 cm: channel 36, what the box's own Wi-Fi chip hears
APART_HZ = 312_500.0
_K = np.array(NUMBER, float)
_BIN = .4                                  # metres: ways are gathered in steps of this length
Point = Tuple[float, float, float]


# --- ways -------------------------------------------------------------------------------
def _taps(far: np.ndarray, strength: np.ndarray, wave: float = WAVE) -> np.ndarray:
    """The sum of many ways on 52 carriers. ``far``, ``strength``: moments x ways. The length
    counts exactly for the carrier in the middle; over the 16 MHz of the channel it is gathered on
    a grid of 40 cm with the share of both neighbours, which is right to a thousandth."""
    n = far.shape[0]
    x = far / _BIN
    low = np.floor(x).astype(np.int64)
    part = x - low
    first = int(low.min())
    wide = int(low.max()) - first + 2
    value = strength * np.exp(-2j * np.pi / wave * far)
    index = (low - first) + wide * np.arange(n)[:, None]
    grid = np.zeros(n * wide, complex)
    for i, w in ((index, 1 - part), (index + 1, part)):
        v = value * w
        grid += np.bincount(i.ravel(), v.real.ravel(), n * wide) \
            + 1j * np.bincount(i.ravel(), v.imag.ravel(), n * wide)
    metres = (first + np.arange(wide)) * _BIN
    turn = np.exp(-2j * np.pi * APART_HZ / LIGHT * np.outer(metres, _K))
    return (grid.reshape(n, wide).astype(np.complex64) @ turn.astype(np.complex64))


_V = np.linspace(0, 40, 80_001)
_F = np.concatenate([[0], np.cumsum(np.exp(-.5j * np.pi * ((_V[1:] + _V[:-1]) / 2) ** 2))
                     * (_V[1] - _V[0])])


def fresnel(v: np.ndarray) -> np.ndarray:
    """Fresnel's integral of exp(-j pi u^2 / 2) from 0 to v."""
    a = np.minimum(np.abs(v), _V[-1])
    return np.sign(v) * (np.interp(a, _V, _F.real) + 1j * np.interp(a, _V, _F.imag))


def behind(low: np.ndarray, high: np.ndarray) -> np.ndarray:
    """The share of a wave that a strip between these two edges takes away (Babinet)."""
    return (1 + 1j) / 2 * (fresnel(high) - fresnel(low))


@dataclass
class Room:
    """A box of walls. ``send``: strength of a wave after a wall, as a share of before."""
    size: Point = (6.0, 5.0, 2.6)
    send: float = .45
    floor: float = .5
    through: float = .4                    # what is left behind a wall (8 dB less)

    def images(self, p: np.ndarray, order: int) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Mirror images of points (... x 3): images x ... x 3, their strength, their order."""
        where, strong, times = [], [], []
        size = np.array(self.size)
        for i in range(-order, order + 1):
            for j in range(-order, order + 1):
                for k in range(-order, order + 1):
                    n = abs(i) + abs(j) + abs(k)
                    if n > order:
                        continue
                    turned = np.array([i, j, k])
                    q = turned * size + np.where(turned % 2 == 0, p, size - p)
                    where.append(q)
                    strong.append((-self.send) ** (abs(i) + abs(j)) * (-self.floor) ** abs(k))
                    times.append(n)
        return np.array(where), np.array(strong), np.array(times)

    def inside(self, p: np.ndarray) -> np.ndarray:
        return np.all((p >= 0) & (p <= np.array(self.size)), axis=-1)


# --- what moves -------------------------------------------------------------------------
@dataclass
class Part:
    """A piece of a body: where it is at each moment (n x 3), its radar cross section in square
    metres, and by how much its surface comes out towards everybody (metres)."""
    at: np.ndarray
    square: np.ndarray
    out: np.ndarray


def _smooth(random: np.random.Generator, t: np.ndarray, seconds: float, start: float = -10.0
            ) -> np.ndarray:
    """A curve that wanders by chance around 0, as wide as 1, no quicker than ``seconds``.
    The same for the same ``random``, whatever moments are asked for."""
    step = seconds / 2
    n = int((HOURS_S - start) / step) + 4
    points = random.standard_normal(n)
    i = (t - start) / step
    low = np.clip(np.floor(i).astype(int), 1, len(points) - 3)
    x = i - low
    a, b, c, d = (points[low + k] for k in (-1, 0, 1, 2))      # Catmull-Rom
    return .5 * (2 * b + (c - a) * x + (2 * a - 5 * b + 4 * c - d) * x * x
                 + (3 * b - a - 3 * c + d) * x ** 3)


HOURS_S = 4 * 3600.0                       # the longest time that anybody is invented for


@dataclass
class Body:
    """Something that moves. ``here(t)``: is it moving, is it there (for the truth of the bench)."""
    seed: int = 0

    def parts(self, t: np.ndarray) -> List[Part]:
        raise NotImplementedError

    def random(self, what: int) -> np.random.Generator:
        return np.random.default_rng([self.seed, what])

    def moving(self, t: float) -> bool:
        return False

    def still(self, t: float) -> bool:
        """Somebody who breathes and does not walk."""
        return False

    def trunk(self, t: np.ndarray) -> Optional[Tuple[np.ndarray, float, float, float]]:
        """What stands in the way of a wave: middle (n x 3), width, from which to which height."""
        return None


def breath(t: np.ndarray, rate: float, random: np.random.Generator, uneven: float = .08
           ) -> np.ndarray:
    """0 to 1, ``rate`` times a minute. One breath differs from the next by ``uneven`` in its length
    (4 to 12 % are measured in people at rest) and in its depth; in is quicker than out, with a
    short rest behind it; and the rate itself wanders slowly."""
    n = int(HOURS_S / 60 * rate * 1.6) + 20
    bell = np.hanning(42)[1:-1]            # the rate itself: over some 20 breaths
    slow = np.convolve(random.standard_normal(n + 40), bell / np.sqrt(np.sum(bell ** 2)),
                       "valid")[:n]
    long = 60 / rate * np.clip(1 + uneven * .8 * random.standard_normal(n)
                               + uneven * .6 * slow, .5, 1.8)
    start = np.concatenate([[0], np.cumsum(long)]) - 60 / rate * random.random()
    i = np.clip(np.searchsorted(start, t, "right") - 1, 0, n - 1)
    x = np.clip((t - start[i]) / long[i], 0, 1)
    deep = np.clip(1 + .15 * random.standard_normal(n), .5, 1.6)[i]
    into, out = .4, .5                     # shares of a breath
    return deep * np.where(x < into, .5 - .5 * np.cos(np.pi * x / into),
                           np.where(x < into + out,
                                    .5 + .5 * np.cos(np.pi * (x - into) / out), 0))


@dataclass
class Sitter(Body):
    """Somebody who keeps still. Shifts on his chair now and then."""
    at: Tuple[float, float] = (3.0, 2.0)
    facing: float = 0.0                    # degrees, 0 looks along x
    rate: float = 15.0                     # breaths a minute
    deep: float = .007                     # metres: 4 to 12 mm
    high: float = 1.0
    sway: float = .0015                    # metres
    fidget: float = 60.0                   # seconds between two shifts, 0: never
    square: float = .6

    def parts(self, t: np.ndarray) -> List[Part]:
        n = len(t)
        look = np.array([math.cos(math.radians(self.facing)), math.sin(math.radians(self.facing)),
                         0.0])
        side = np.array([-look[1], look[0], 0.0])
        b = self.deep * breath(t, self.rate, self.random(1))
        heart = .0003 * np.maximum(0, np.sin(2 * np.pi * 1.15 * t)) ** 6
        sway = self.sway * (_smooth(self.random(2), t, 4.0)[:, None] * look
                            + _smooth(self.random(3), t, 5.0)[:, None] * side)
        shift = self._shifts(t)
        middle = np.array([*self.at, self.high]) + sway + shift
        chest = middle + look * (.12 + b + heart)[:, None]
        zero, one = np.zeros(n), np.ones(n)
        legs = np.array([*self.at, .45]) + .35 * look + .3 * shift
        return [Part(chest, .4 * self.square * one, .15 * b),
                Part(middle - look * .1, .3 * self.square * one, .1 * b),
                Part(middle + np.array([0, 0, .45]), .1 * self.square * one, zero),
                Part(legs, .2 * self.square * one, zero)]

    def _shifts(self, t: np.ndarray) -> np.ndarray:
        """Every now and then he sits a bit differently, and moves a hand on the way."""
        if not self.fidget:
            return np.zeros((len(t), 3))
        r = self.random(4)
        many = int(HOURS_S / self.fidget) + 2
        when = np.cumsum(r.exponential(self.fidget, many))
        to = np.cumsum(np.vstack([np.zeros(3), r.normal(0, .012, (many, 3))]) * [1, 1, .3], axis=0)
        to -= np.vstack([np.zeros((8, 3)), to])[:len(to)] * .9        # he does not wander off
        i = np.searchsorted(when, t, "right")
        last = np.where(i > 0, when[np.maximum(0, i - 1)], -1e9)
        x = np.clip((t - last) / 1.2, 0, 1)
        x = (x * x * (3 - 2 * x))[:, None]
        hand = np.sin(np.pi * np.clip((t - last) / 1.2, 0, 1))[:, None] * .05
        return to[np.maximum(0, i - 1)] * (1 - x) + to[i] * x + hand

    def fidgets(self, t: float) -> bool:
        if not self.fidget:
            return False
        when = np.cumsum(self.random(4).exponential(self.fidget, int(HOURS_S / self.fidget) + 2))
        i = np.searchsorted(when, t, "right")
        return bool(i > 0 and t - when[i - 1] < 1.5)

    def moving(self, t: float) -> bool:
        return self.fidgets(t)

    def still(self, t: float) -> bool:
        return True

    def trunk(self, t):
        middle = np.array([*self.at, self.high]) + self._shifts(t)
        return middle, .4, 0.0, self.high + .35


@dataclass
class Walker(Body):
    """Somebody who walks along ``way`` and back to its beginning, again and again. ``rests``:
    seconds that he stands at each corner."""
    way: Sequence[Tuple[float, float]] = ((1.0, 1.0), (5.0, 4.0))
    speed: float = 1.1                     # metres a second
    rests: float = 0.0
    square: float = .7
    rate: float = 17.0
    begin: float = 0.0                     # comes at this second, goes at that one
    end: float = 1e9

    def _where(self, t: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Place, direction, and whether he walks."""
        points = np.array([*self.way, self.way[0]], float)
        legs = np.hypot(*np.diff(points, axis=0).T)
        times, spots, now = [0.0], [points[0]], 0.0
        for i, leg in enumerate(legs):
            now += leg / self.speed
            times.append(now)
            spots.append(points[i + 1])
            if self.rests:
                now += self.rests
                times.append(now)
                spots.append(points[i + 1])
        times, spots = np.array(times), np.array(spots)
        x = (t - min(self.begin, 1e8)) % times[-1]
        at = np.stack([np.interp(x, times, spots[:, k]) for k in (0, 1)], axis=1)
        i = np.clip(np.searchsorted(times, x, "right") - 1, 0, len(times) - 2)
        step = spots[i + 1] - spots[i]
        far = np.hypot(*step.T)
        ahead = step / np.maximum(far, 1e-9)[:, None]
        return at, ahead, far > 1e-9

    def parts(self, t: np.ndarray) -> List[Part]:
        at, ahead, goes = self._where(t)
        there = ((t >= self.begin) & (t < self.end)).astype(float)
        ahead = np.column_stack([ahead, np.zeros(len(t))])
        look = np.where(goes[:, None], ahead, [1.0, 0, 0])
        steps = 2 * np.pi * (self.speed / 1.4) * t               # two steps are 1.4 m long
        swing = np.where(goes, 1.0, 0.0)
        b = .006 * breath(t, self.rate, self.random(1))
        sway = .005 * _smooth(self.random(2), t, 3.0)
        middle = np.column_stack([at, np.full(len(t), 1.2)]) \
            + look * (.02 * swing * np.sin(2 * steps) + sway + b)[:, None]
        def limb(high, part, much, phase):
            return Part(np.column_stack([at, np.full(len(t), high)])
                        + look * (much * swing * np.sin(steps + phase))[:, None],
                        part * self.square * there, np.zeros(len(t)))
        return [Part(middle, .55 * self.square * there, np.zeros(len(t))),
                limb(1.0, .06, .22, 0.0), limb(1.0, .06, .22, math.pi),
                limb(.45, .16, .32, math.pi), limb(.45, .16, .32, 0.0)]

    def moving(self, t: float) -> bool:
        return self.begin <= t < self.end and bool(self._where(np.array([t]))[2][0])

    def still(self, t: float) -> bool:
        return self.begin <= t < self.end and not self.moving(t)

    def trunk(self, t):
        at, _, _ = self._where(t)
        gone = ~((t >= self.begin) & (t < self.end))
        return np.column_stack([at + gone[:, None] * 1e4, np.full(len(t), 1.2)]), .4, 0.0, 1.7


@dataclass
class Fan(Body):
    """A table fan. Its blades turn quickly, and its head to and fro when ``turns`` is set."""
    at: Tuple[float, float] = (4.0, 3.0)
    high: float = 1.0
    hz: float = 17.0                       # turns a second
    turns: float = 0.0                     # seconds for once to and fro
    square: float = .03

    def parts(self, t: np.ndarray) -> List[Part]:
        out, one = [], np.ones(len(t))
        head = np.zeros(len(t)) if not self.turns else \
            .7 * np.sin(2 * np.pi * t / self.turns)
        for i in range(3):
            a = 2 * np.pi * (self.hz * t + i / 3)
            across = .12 * np.cos(a)
            at = np.column_stack([self.at[0] + .1 * np.cos(head) - across * np.sin(head),
                                  self.at[1] + .1 * np.sin(head) + across * np.cos(head),
                                  self.high + .12 * np.sin(a)])
            # A blade is oblique: it sends more to one side in one half of its turn.
            out.append(Part(at, self.square / 3 * (1 + .6 * np.cos(a)) ** 2 * one, 0 * t))
        if self.turns:
            at = np.column_stack([self.at[0] + .1 * np.cos(head), self.at[1] + .1 * np.sin(head),
                                  np.full(len(t), self.high)])
            out.append(Part(at, .05 * one, 0 * t))
        return out


@dataclass
class Pump(Body):
    """Something that shakes a little at one frequency that never changes."""
    at: Tuple[float, float] = (4.0, 3.0)
    hz: float = .3
    far: float = .004
    square: float = .3

    def parts(self, t: np.ndarray) -> List[Part]:
        x = self.at[0] + self.far * np.sin(2 * np.pi * self.hz * t)
        return [Part(np.column_stack([x, np.full(len(t), self.at[1]), np.full(len(t), .4)]),
                     np.full(len(t), self.square), 0 * t)]


@dataclass
class Pet(Walker):
    """A cat: low, small, quick, and it rests a lot."""
    speed: float = .7
    rests: float = 25.0
    square: float = .05

    def parts(self, t: np.ndarray) -> List[Part]:
        at, _, _ = self._where(t)
        there = ((t >= self.begin) & (t < self.end)).astype(float)
        b = .003 * breath(t, 25.0, self.random(1))
        return [Part(np.column_stack([at, np.full(len(t), .2)]), self.square * there, b)]

    def still(self, t: float) -> bool:
        return False

    def trunk(self, t):
        return None


@dataclass
class Door(Body):
    """Opens or closes at each of these moments, and stays so."""
    at: Tuple[float, float] = (0.05, 3.0)
    when: Sequence[float] = (30.0,)
    takes: float = 1.5

    def parts(self, t: np.ndarray) -> List[Part]:
        open_ = np.zeros(len(t))
        for i, w in enumerate(self.when):
            x = np.clip((t - w) / self.takes, 0, 1)
            open_ += (1 if i % 2 == 0 else -1) * x * x * (3 - 2 * x)
        a = open_ * 1.4
        return [Part(np.column_stack([self.at[0] + far * np.sin(a), self.at[1] + far * np.cos(a),
                                      np.full(len(t), high)]), np.full(len(t), .12), 0 * t)
                for far in (.3, .75) for high in (.7, 1.5)]

    def moving(self, t: float) -> bool:
        return any(w <= t < w + self.takes for w in self.when)


@dataclass
class Curtain(Body):
    """Moves in the draught, never the same way twice."""
    at: Tuple[float, float] = (3.0, 4.9)
    far: float = .02

    def parts(self, t: np.ndarray) -> List[Part]:
        out = []
        for i in range(3):
            y = self.at[1] + self.far * _smooth(self.random(i), t, 2.5) * (1 + i) / 2
            out.append(Part(np.column_stack([np.full(len(t), self.at[0] + .4 * i), y,
                                             np.full(len(t), .8 + .3 * i)]),
                            np.full(len(t), .04), 0 * t))
        return out


# --- the chip ---------------------------------------------------------------------------
@dataclass
class Chip:
    """The receiver of an ESP32-S3. ``told``: does it say its two gain bytes?

    Measured in 76 open recordings of real boards: the noise ``each`` and ``heat``, the
    scale (every frame is made equally strong, 51.7 steps on average, or just half of it, by
    chance), the size of the delay, the mirror. Not measured, because nobody recorded the gain
    bytes: how the gain is chosen, ``fault``, ``ripple``."""
    told: bool = True
    each: float = .015                     # of the strength: noise of a carrier's strength, phase
    heat: float = -96.0                    # dBm in the 20 MHz
    level: float = 51.7                    # steps of 8 bit that a carrier has on average
    halves: float = .1                     # share of frames with half of it: it counts as gain
    half_told: bool = True                 # ... in the byte of the digital gain
    unsure: float = .6                     # dB: how surely the gain is chosen for a frame
    fault: float = .15                     # dB: how far each step is off
    ripple: float = .003                   # ... and how unevenly over the carriers (below .8 %)
    delay: float = .06                     # samples of 50 ns by which a frame begins off
    shake: float = .006                    # share: what all carriers do together, new each frame
    mirror: float = .012                   # share of the carrier on the other side
    seed: int = 0
    wave: float = WAVE                     # metres: a short one brings less strength

    def __post_init__(self) -> None:
        r = np.random.default_rng([self.seed, 77])
        self._off = r.normal(0, self.fault, 256)
        x = np.linspace(-1, 1, 52)
        waves = np.stack([np.cos(np.pi * k * x / 2 + p) for k, p in
                          zip((1, 2, 3, 4), r.uniform(0, 6.28, 4))])
        self._ripple = np.exp((r.normal(0, self.ripple, (256, 4))
                               + 1j * r.normal(0, self.ripple, (256, 4))) @ waves)
        a = r.normal(0, 1, (3, 4)) @ waves + 1j * r.normal(0, 1, (3, 4)) @ waves
        self._shake = a / np.sqrt(np.mean(np.abs(a) ** 2, axis=1, keepdims=True))
        signs = np.where(r.random(52) < .5, -1, 1)         # of the training the image keeps those
        self._mirror = self.mirror * signs * signs[::-1] * np.exp(1j * r.uniform(0, 6.28))

    def measure(self, h: np.ndarray, sent: float, random: np.random.Generator,
                loud: Optional[np.ndarray] = None
                ) -> Tuple[List[bytes], np.ndarray, np.ndarray, np.ndarray]:
        """``h``: moments x carriers, 1 = one metre in free space. ``sent``: dBm of the sender.
        Gives the bytes, dBm, and the two gain bytes."""
        n = len(h)
        h = h * self.wave / (4 * np.pi) * 10 ** (sent / 20)      # its square: milliwatts
        jitter = random.standard_normal((n, 3)).astype(np.float32) @ self._shake
        strong = np.sqrt(np.mean(np.abs(h) ** 2, axis=1, keepdims=True))
        h = h * (1 + self.shake / math.sqrt(3) * jitter)
        heat = 10 ** (self.heat / 10) * (1 if loud is None else 10 ** (loud[:, None] / 10))
        noise = random.standard_normal((n, 52, 2), np.float32)
        h = h + np.sqrt(heat / 2 + (self.each * strong) ** 2) * (noise[..., 0] + 1j * noise[..., 1])
        dbm = 10 * np.log10(np.mean(np.abs(h) ** 2, axis=1))
        # The analog gain comes in steps of 1 dB, the digital one in quarters.
        agc = np.clip(np.rint(-25 - dbm + random.normal(0, self.unsure, n)), 0, 63).astype(int)
        after = dbm + agc + self._off[agc]
        half = random.random(n) < self.halves
        fft = np.clip(np.rint(4 * (-25 - after + random.normal(0, .1, n))), -40, 40).astype(int)
        whole = 20 * math.log10(self.level) + 25 + agc + self._off[agc] + fft / 4 - 6.02 * half
        turn = np.exp(1j * (random.uniform(0, 2 * np.pi, n)[:, None]
                            + 2 * np.pi / 64 * random.normal(0, self.delay, n)[:, None] * _K))
        out = h * (10 ** (whole / 20))[:, None] * self._ripple[agc] * turn
        out = out + self._mirror * out.conj()[:, ::-1]
        return raw(out), np.rint(dbm + random.normal(0, .3, n)), agc, \
            fft - (24 * half if self.half_told else 0)


def second_ear(seed: int = 0, shake: float = .055) -> Chip:
    """The box's own Wi-Fi chip on 5 GHz. In the one public recording of such a chip (566 frames of
    one sender, see ``tests/fixtures/radio/measure``) a frame began up to 7 samples off, its carriers
    did .055 of the strength together, new in every frame, and .022 each for themselves. That was
    mostly its sender: the chip of our own Pi (30 December 2026, four minutes) had .006 in all for a
    router's calls, once its two antennas were told apart, and .0095 for a device's receipts, as
    calm as the board. So this is a bad case; ``shake`` .006 is the usual one."""
    return Chip(told=False, each=.022, shake=shake, halves=0.0, delay=3.5, level=80.0, ripple=0.0,
                seed=seed, wave=FIVE)


# --- the place --------------------------------------------------------------------------
@dataclass
class Device:
    """A sender. ``rate``: waves a second. ``how``: as in :class:`Row`."""
    at: Point = (4.0, 3.0, 1.0)
    sent: float = 2.0                      # dBm, less what small antennas swallow
    clear: float = 1.0                     # share of the straight way that comes through
    rate: float = 10.0
    how: str = "d"
    lost: float = .08                      # share of waves that never come
    hush: Tuple[float, float] = (0.0, 0.0)     # it is silent from ... to ...
    second: float = 0.0                    # strength of a second antenna 8 cm beside the first:
    turned: float = .3                     # ... its sign is the other one in this share of frames


@dataclass
class Place:
    """The box, devices and who is there. The same seed gives the same place."""
    devices: Dict[str, Device]
    people: List[Body] = field(default_factory=list)
    box: Point = (1.0, 1.0, .8)
    room: Room = field(default_factory=Room)
    furniture: int = 6
    seed: int = 1
    chip: Optional[Chip] = None
    bursts: float = 1 / 300                # a second: another frame on top of ours
    oven: Tuple[float, float] = (0.0, 0.0)     # a microwave oven runs from ... to ...
    long: float = WAVE                     # metres of a wave; FIVE: what the second ear hears here

    def __post_init__(self) -> None:
        self.chip = self.chip or (Chip(seed=self.seed) if self.long == WAVE
                                  else second_ear(self.seed))
        r = np.random.default_rng([self.seed, 5])
        size = np.array(self.room.size)
        self.things = r.uniform(.05, .95, (self.furniture, 3)) * size
        self.squares = r.uniform(.05, .6, self.furniture)

    def rows(self, seconds: float, start: float = 0.0, only: Sequence[str] = ()) -> List[Row]:
        """What the board says from ``start`` on, in the order of time."""
        out: List[Row] = []
        for number, (key, device) in enumerate(self.devices.items()):
            if only and key not in only:
                continue
            random = np.random.default_rng([self.seed, 9, number, int(start * 10)])
            t = self.moments(device, seconds, start, random)
            if not len(t):
                continue
            h, loud = self.wave(device, t), self._loud(t, random)
            if device.second:              # it sends 200 ns later (measured: RippleSign, 2026)
                beside = replace(device, at=(device.at[0], device.at[1] + .08, device.at[2]))
                sign = np.where(random.random(len(t)) < device.turned, -1, 1)[:, None]
                late = np.exp(-2j * np.pi * APART_HZ * 200e-9 * _K)
                h = h + sign * device.second * late * self.wave(beside, t)
            iq, dbm, agc, fft = self.chip.measure(h, device.sent, random, loud)
            told = self.chip.told
            out += [Row(float(a), key, device.how, int(b), int(c) if told else None,
                        int(d) if told else None, e)
                    for a, b, c, d, e in zip(t, dbm, agc, fft, iq)]
        return sorted(out, key=lambda row: row.t)

    def moments(self, device: Device, seconds: float, start: float,
                random: np.random.Generator) -> np.ndarray:
        """One ping after the other: some late, some lost."""
        n = int(seconds * device.rate)
        t = start + (np.arange(n) + random.uniform(-.2, .2, n) + .3) / device.rate
        t = t + (random.random(n) < .1) * random.exponential(.5 / device.rate, n)
        t = np.sort(t[random.random(n) >= device.lost])
        t = t[(t < device.hush[0]) | (t >= device.hush[1])]
        if self.oven[1] > start:           # half of each period of the mains nothing gets through
            on = (t >= self.oven[0]) & (t < self.oven[1]) & (t * 50 % 1 < .5)
            t = t[~(on & (random.random(len(t)) < .7))]
        return np.round(t, 4)

    def _loud(self, t: np.ndarray, random: np.random.Generator) -> np.ndarray:
        """dB by which something else on the air covers a wave."""
        hit = random.random(len(t)) < self.bursts * 3
        oven = (t >= self.oven[0]) & (t < self.oven[1]) & (t * 50 % 1 < .5)
        return np.where(hit | oven, random.uniform(10, 35, len(t)), 0.0)

    def wave(self, device: Device, t: np.ndarray) -> np.ndarray:
        """Moments x carriers. 1 is what a way of one metre gives."""
        tx, rx = np.array(device.at, float), np.array(self.box, float)
        still = self._still(tx, rx, device.clear)
        moving: List[Part] = [p for body in self.people for p in body.parts(t)]
        out = np.repeat(still[None], len(t), axis=0)
        if not moving:
            return out
        far, strong = [], []
        for part in moving:
            a, b = self._over(part, tx, rx)
            far.append(a)
            strong.append(b)
        out = out + _taps(np.concatenate(far, axis=1), np.concatenate(strong, axis=1), self.long)
        return out + device.clear * self._shadow(tx, rx, t)

    def _still(self, tx: np.ndarray, rx: np.ndarray, clear: float) -> np.ndarray:
        both = self.room.inside(tx) and self.room.inside(rx)
        far, strong = [], []
        if both:
            where, s, order = self.room.images(tx, 2)
            s = s * np.where(order == 0, clear, 1)
            d = np.linalg.norm(where - rx, axis=-1)
            far, strong = list(d), list(s / d)
        else:
            d = float(np.linalg.norm(tx - rx))
            far, strong = [d], [clear * self.room.through / d]
        for thing, square in zip(self.things, self.squares):
            d1, d2 = np.linalg.norm(thing - tx), max(.3, np.linalg.norm(thing - rx))
            far.append(d1 + d2)
            strong.append(math.sqrt(square / (4 * math.pi)) / (max(.3, d1) * d2)
                          * (1 if both else self.room.through))
        return _taps(np.array([far]), np.array([strong]), self.long)[0]

    def _over(self, part: Part, tx: np.ndarray, rx: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """All ways over one piece of a body: straight, and with one wall before or behind it."""
        room, inside = self.room, bool(self.room.inside(part.at[0]))
        order = 1 if inside else 0
        from_, s1, n1 = room.images(tx, order if room.inside(tx) else 0)
        to, s2, n2 = room.images(rx, order if room.inside(rx) else 0)
        less = (1 if room.inside(tx) == inside else room.through) \
            * (1 if room.inside(rx) == inside else room.through)
        far, strong = [], []
        ahead = part.at[None] - from_[:, None]                    # images x moments x 3
        back = to[:, None] - part.at[None]
        d1, d2 = (np.maximum(.25, np.linalg.norm(x, axis=-1)) for x in (ahead, back))
        for i in range(len(from_)):
            for j in range(len(to)):
                if n1[i] + n2[j] > 1:
                    continue
                # Straight on, a body gives a shadow, which _shadow reckons, and no echo.
                same = -np.sum(ahead[i] * back[j], axis=-1) / (d1[i] * d2[j])
                echo = np.minimum(1, 1.5 * np.sqrt(np.maximum(0, (1 + same) / 2)))
                far.append(d1[i] + d2[j] - 2 * part.out)
                strong.append(less * s1[i] * s2[j] * echo * np.sqrt(part.square / (4 * math.pi))
                              / (d1[i] * d2[j]))
        return np.stack(far, axis=1), np.stack(strong, axis=1)

    def _shadow(self, tx: np.ndarray, rx: np.ndarray, t: np.ndarray) -> np.ndarray:
        """What bodies take away from the straight way."""
        line = rx - tx
        d = float(np.linalg.norm(line))
        flat = float(np.hypot(line[0], line[1]))
        out = np.zeros((len(t), 52), np.complex64)
        if flat < .3:
            return out
        along = line[:2] / flat
        for body in self.people:
            trunk = body.trunk(t)
            if trunk is None:
                continue
            middle, wide, low, high = trunk
            to = middle[:, :2] - tx[:2]
            s = to @ along / flat
            off = to @ np.array([-along[1], along[0]])
            between = (s > .03) & (s < .97) & (np.abs(off) < 3)
            if not between.any():
                continue
            s = np.clip(s, .03, .97)
            scale = np.sqrt(2 / (self.long * d * s * (1 - s)))
            height = tx[2] + s * line[2]
            gone = behind(scale * (off - wide / 2), scale * (off + wide / 2)) \
                * behind(scale * (low - height), scale * (high - height))
            loss = self.room.through if self.room.inside(tx) != self.room.inside(rx) else 1.0
            way = _taps(np.full((1, 1), d), np.full((1, 1), loss / d), self.long)[0]
            out -= (np.where(between, gone, 0)[:, None] * way).astype(np.complex64)
        return out

    # --- the truth ----------------------------------------------------------------------
    def truth(self, t: float) -> Tuple[int, int]:
        """How many people walk, how many keep still at this moment."""
        people = [b for b in self.people if isinstance(b, (Sitter, Walker))
                  and not isinstance(b, Pet)]
        going = sum(b.moving(t) for b in people)
        return going, sum(b.still(t) and not b.moving(t) for b in people)


def spread(count: int, seed: int = 1, room: Optional[Room] = None, rate: float = 10.0,
           router: bool = True) -> Dict[str, Device]:
    """So many devices somewhere in the room, the first one the router."""
    room, r = room or Room(), np.random.default_rng([seed, 21])
    out: Dict[str, Device] = {}
    for i in range(count):
        at = tuple(float(x) for x in r.uniform([.3, .3, .3], np.array(room.size) - .3))
        key = "router" if router and i == 0 else f"d{i}"
        sent = r.uniform(2, 6) if key == "router" else r.uniform(-14, 3)
        out[key] = Device(at, float(sent), float(r.uniform(.3, 1)), rate,
                          "r" if key == "router" else "d")
    return out


__all__ = ["Body", "Chip", "Curtain", "Device", "Door", "Fan", "Pet", "Place", "Pump", "Room",
           "Sitter", "WAVE", "Walker", "breath", "fresnel", "behind", "spread", "replace"]
