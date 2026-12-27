# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who keeps still, found by the breath.

A chest that rises by 4 to 12 mm makes the way of a wave over it longer by twice that at most: a
tenth of a wavelength. So all channels of a line swing in step, each with a strength of its own,
0.1 to 0.7 times a second. That is all that is looked for here, and only what stands clear of the
chance that was measured on the same line, in the same minute, is handed on.

1. **Directions.** A body changes the 52 carriers smoothly: its way is a few metres longer than
   that of the wave as such, and that turns the phase evenly from carrier to carrier. Of the 104
   white channels only the 4 to 8 directions that such a way can reach are looked at
   (:func:`ways`). It is the same in every room, and it leaves out nine tenths of the noise.
2. **Bursts.** Somebody who shifts on his chair makes a second or two that are louder than a
   minute of breath, and sits differently afterwards. Such moments get no weight, and the step
   from before to after is taken out together with the slow drift (:func:`calm`).
3. **Spectrum** of the last minute by three sine tapers (Riedel and Sidorenko 1995): a breath is
   no sharp line, one differs from the next by 4 to 12 percent, and three tapers are as wide as
   that.
4. **Peak.** At every rate the strongest direction in which all channels swing together, measured
   against what the neighbouring rates have in the same direction (Roy's largest root, 1953). So
   it does not matter how loud the line is or whether slow swaying lies below: a limit is a
   chance, not a strength. The chance was computed for pure noise once (:data:`TAIL`), not learned
   at a place.
5. **All lines** at the same rate: how improbable is it that the best one, the best two, the best
   three ... are as good as they are (Berk and Jones 1979)? One good line suffices, many weak ones
   do too, and many deaf ones do not hide them.
6. **Time.** Evidence of windows half a window apart is added up along paths whose rate changes
   slowly (track before detect, by Viterbi's rule). Chance does not come back at the same rate.
7. **Machine or person.** A pump keeps its rate to a thousandth, breath left to itself wanders.
   What stays one single sharp line for two minutes, twice, or keeps the same rate to a hundredth
   for eight, is a machine and is not handed on as a person.

The best single carrier, which most papers use, the ratio between carriers (SA-WiSense, arXiv
2507.17623) and the autocorrelation (SMARS) were tried on the same recordings and found much less
at the same number of false alarms; the sum of the ten best carriers came near.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

from core.radio.signals.front import CHANNELS, Stream, gone_ways
from core.radio.signals.mind import Breath, Movement
from core.radio.signals.rows import NUMBER

HZ = 4                                     # values a second are enough for breath
WINDOW_S, SHORT_S = 64.0, 40.0             # one look; the shortest one, at the beginning
TAPERS = 3
LOW, HIGH = .1, .7                         # Hz: 6 to 42 breaths a minute
DRIFT = .03                                # Hz: slower than that is drift
STEP = 1 / 128                             # Hz between two rates
GRID = np.arange(4, 193) * STEP            # 0.03 to 1.5 Hz: the rates and their neighbours
FIRST, LAST = int(np.searchsorted(GRID, LOW)), int(np.searchsorted(GRID, HIGH + 1e-9))
FAR = 40                                   # so many cells beside a rate are its neighbours
LEFT = 8                                   # so many slower ones are enough to count half

REACH = np.arange(-10.0, 30.1, 2.0)        # metres that a way over a body is longer than the mean
APART = 2 * math.pi * 312_500.0 / 299_792_458.0      # turn from carrier to carrier for a metre
SHARE = .98                                # of what such ways can do: so much is looked at

BURST, BURSTS = 10.0, 6                    # times the usual unrest; more than so many: no look
SPOILT = .4                                # more of the window than that: no look
QUICK = .4                                 # unrest beside all movement: breath .3, a walk .6

BEST = 4                                   # lines that may prove a breath together
SURE = 22.0                                # -ln of the chance: more than that no look can say
LOOK_S, HOP_S = 4.0, 32.0                  # a line's next look; evidence is added at this distance
STAY, WANDER = 4.0, 4                      # price of going on; cells that a rate wanders
MEMORY = 24.0                              # of older evidence, no more counts: some minutes
STAY_2, MEMORY_2 = 5.0, 9.0                # ... for a second person: a trace of the first one stays
#                                            for minutes, too. And for what may be a machine
WIDE = .3                                  # so much beside a sharp line: it wanders, as people do
FRESH = 5.0                                # so much must the last half minute itself show
TELL, KEEP = 15.0, 9.0                     # evidence to begin with, and to go on
OTHERS = 7                                 # cells (3.3 a minute) that a second person is away
UNEVEN = .10                               # so far from the double rate a harmonic may wander
SECOND_S = 60.0                            # so long both must be there
MOST = 3                                   # people that can be told apart by their rates
SHARP, CLEAR = .03, .1                     # a machine: so little beside one sharp line, and so
SHARP_S = 120.0                            # little noise that this can be seen; for so long
SURELY, SHARPLY = 2, 4                     # looks that make a first idea of a person, of a machine
STEADY, STEADY_N = .0075, 8                # or so little change of the rate in so many windows
SWING_S = 20.0


# --- 1. directions ----------------------------------------------------------------------
_ONE = np.flatnonzero(np.diff(NUMBER) == 1)


def ways(still: np.ndarray, back: np.ndarray) -> np.ndarray:
    """The directions of the white channels (104 x d, best first) that a way over a body reaches.
    ``still``: the line's still picture, ``back``: from white channels to the plain ones."""
    slope = np.angle(np.sum(still[_ONE + 1] * still[_ONE].conj())) - APART * REACH
    turn = still.conj() / np.maximum(np.abs(still), 1e-9)
    u = np.exp(1j * np.outer(slope, NUMBER)) * turn
    u = np.concatenate([u, 1j * u])
    plain = np.concatenate([u.real, u.imag], axis=1)
    gone = gone_ways(still)                                        # the front has taken these out
    plain -= (plain @ gone) @ gone.T
    # Back to white: least squares, because a carrier may be dead.
    b = back.astype(float)
    g = b @ b.T
    white = np.linalg.solve(g + 1e-8 * np.trace(g) / CHANNELS * np.eye(CHANNELS), b @ plain.T).T
    _, much, to = np.linalg.svd(white, full_matrices=False)
    if not much[0] > 0:
        return np.zeros((CHANNELS, 0))                             # a line that was never heard
    d = int(np.searchsorted(np.cumsum(much ** 2) / np.sum(much ** 2), SHARE)) + 1
    return to[:min(max(d, 2), 8)].T


# --- 2. bursts, drift, steps ------------------------------------------------------------
def quarter(x: np.ndarray, n: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """Eight values a second become four."""
    many = len(n) // 2
    x, n = x[-2 * many:].reshape(many, 2, -1), n[-2 * many:].reshape(many, 2).astype(float)
    whole = n.sum(axis=1)
    return (x * n[:, :, None]).sum(axis=1) / np.maximum(whole, 1)[:, None], whole


def unrest(y: np.ndarray, n: np.ndarray) -> np.ndarray:
    """How far each value lies beside its neighbours, over a second: 1 for pure noise. Breath is
    too slow to show here."""
    out = np.zeros(len(y))
    good = (n[:-2] > 0) & (n[1:-1] > 0) & (n[2:] > 0)
    m = np.maximum(n, 1)
    size = 1 / m[:-2] + 4 / m[1:-1] + 1 / m[2:]
    out[1:-1] = np.where(good, np.mean((y[:-2] - 2 * y[1:-1] + y[2:]) ** 2, axis=1) / size, 0)
    seen = np.zeros(len(y))
    seen[1:-1] = good
    four = np.ones(4)
    return np.convolve(out, four, "same") / np.maximum(np.convolve(seen, four, "same"), 1)


def calm(y: np.ndarray, n: np.ndarray, steps: Sequence[int] = ()
         ) -> Optional[Tuple[np.ndarray, np.ndarray]]:
    """``(values without drift, their weights)``, or None when too much goes on."""
    much = unrest(y, n)
    usual = float(np.median(much[n > 0])) if (n > 0).any() else 0.0
    loud = much > BURST * max(usual, .3)
    begin = np.flatnonzero(np.diff(np.concatenate([[0], loud])) == 1)
    if len(begin) > BURSTS:
        return None
    w = n / (n + 2)                                                # more waves, but no much louder
    w[loud] = 0
    if np.mean(w > 0) < 1 - SPOILT:
        return None
    at = np.arange(len(y))
    waves = np.arange(int(2 * DRIFT * len(y) / HZ) + 1)
    base = [np.cos(np.pi * np.outer(at + .5, waves) / len(y))]
    for i in sorted({int(b) for b in begin} | set(steps)):
        if 4 * HZ < i < len(y) - 4 * HZ:
            base.append((at >= i).astype(float)[:, None])
    b = np.concatenate(base, axis=1)
    g = b.T @ (b * w[:, None])
    y = y - b @ np.linalg.solve(g + 1e-6 * np.trace(g) / len(g) * np.eye(len(g)),
                                b.T @ (y * w[:, None]))
    kept = w > 0
    size = float(np.mean(np.mean(y[kept] ** 2, axis=1) * n[kept]))
    quick = float(np.mean(much[kept]))
    if quick > 1.3 and quick - 1 > QUICK * (size - 1):
        return None                                                # somebody walks: no breath
    return y, w


# --- 3. the spectrum --------------------------------------------------------------------
_kept: Dict[int, Tuple[np.ndarray, np.ndarray]] = {}


def _tables(many: int) -> Tuple[np.ndarray, np.ndarray]:
    """For a window of so many values: all rates' waves in each taper, and the tapers."""
    if many not in _kept:
        at = np.arange(many)
        sines = math.sqrt(2 / (many + 1)) * np.sin(
            np.pi * np.outer(np.arange(1, TAPERS + 1), at + 1) / (many + 1))
        turn = 2 * np.pi * np.outer(GRID, at) / HZ
        waves = np.stack([np.cos(turn), -np.sin(turn)])[:, :, None] * sines
        _kept[many] = (waves.reshape(-1, many).astype(np.float32), sines)
    return _kept[many]


def spectrum(y: np.ndarray, w: np.ndarray, n: np.ndarray) -> np.ndarray:
    """Rates x tapers x directions; pure noise has the size 1."""
    waves, sines = _tables(len(y))
    size = np.sqrt(((sines * w) ** 2 / np.maximum(n, 1)).sum(axis=1))
    out = (waves @ (y * w[:, None]).astype(np.float32)).reshape(2, len(GRID), TAPERS, -1)
    return (out[0] + 1j * out[1]) / size[:, None]


# --- 4. the peak ------------------------------------------------------------------------
def near(many: int) -> int:
    """So many cells on each side belong to the peak itself, for a window of ``many`` values."""
    return round((TAPERS + 1) / 2 * HZ / many / STEP) + 2


def roots(e: np.ndarray, near: int, leave: Sequence[int] = ()) -> Tuple[np.ndarray, np.ndarray]:
    """For each rate from FIRST to LAST the largest root against its neighbours, and its direction.
    ``leave``: rates (cells) that somebody else has; they are nobody's neighbours."""
    many, tapers, d = e.shape
    both = np.concatenate([e.real, e.imag], axis=1).astype(float)
    m = both.transpose(0, 2, 1) @ both / tapers
    use = np.ones(many)
    for c in leave:
        use[max(0, c - near + 1):c + near] = 0
    total = np.concatenate([np.zeros((1, d, d)), np.cumsum(m * use[:, None, None], axis=0)])
    count = np.concatenate([[0.0], np.cumsum(use)])
    k = np.arange(FIRST, LAST)
    a, b = np.maximum(k - FAR, 0), np.maximum(k - near, 0)
    c, z = np.minimum(k + near + 1, many), np.minimum(k + FAR + 1, many)
    slow = (total[b] - total[a]) / np.maximum(count[b] - count[a], 1)[:, None, None]
    quick = (total[z] - total[c]) / np.maximum(count[z] - count[c], 1)[:, None, None]
    half = (np.minimum((count[b] - count[a]) / LEFT, 1) / 2)[:, None, None]
    beside = half * slow + (1 - half) * quick
    much = np.trace(beside, axis1=1, axis2=2) / d
    beside = beside + (.1 * much + .1)[:, None, None] * np.eye(d)
    low = np.linalg.inv(np.linalg.cholesky(beside))
    white = low @ m[k] @ low.transpose(0, 2, 1)
    value, turn = np.linalg.eigh((white + white.transpose(0, 2, 1)) / 2)
    return value[:, -1], np.einsum("fab,fa->fb", low, turn[:, :, -1])


# --- chance -----------------------------------------------------------------------------
# By number of directions: the root that pure noise passes at one of ten rates, and how much more it
# takes for each further factor of ten. From 6000 minutes of numbers out of a random generator, run
# through this very file (tests/radio/test_signals_still.py does it again in small). A
# shorter window and the slowest rates, which have few slower neighbours, need more.
TAIL = {2: (2.15, 1.15), 3: (2.59, 1.22), 4: (3.02, 1.32), 5: (3.43, 1.43), 6: (3.84, 1.54),
        7: (4.25, 1.65), 8: (4.66, 1.76)}
SHORTER, SLOWER, SLOW = .13, 1.17, .2      # Hz
CYCLES = 5.5                               # fewer breaths in a window are not a rhythm yet
_SLOWER = np.where(GRID[FIRST:LAST] < SLOW, SLOWER, 1.0)


def rare(root: np.ndarray, d: int, many: int) -> np.ndarray:
    """-ln of the chance that pure noise reaches such a root at one rate."""
    tenth, more = TAIL[d]
    root = root / _SLOWER / (1 + SHORTER * (WINDOW_S * HZ / many - 1))
    root[GRID[FIRST:LAST] * many < CYCLES * HZ] = 0
    return np.maximum(math.log(10) * (1 + (root - tenth) / more), 0)


# --- 5. all lines -----------------------------------------------------------------------
def together(looks: np.ndarray) -> np.ndarray:
    """``looks``: lines x rates, each -ln of a chance. The same for all of them: the chance that
    of so many lines the best, the best two ... are as good as that, and one of these cases was
    chosen."""
    many = len(looks)
    best = -np.sort(-np.minimum(looks, SURE), axis=0)[:BEST]
    price = [math.log(math.comb(many, j)) for j in range(1, len(best) + 1)]
    all_ = np.arange(1, len(best) + 1)[:, None] * best - np.array(price)[:, None]
    return np.maximum(all_.max(axis=0) - math.log(len(best)), 0)


# --- 6. time ----------------------------------------------------------------------------
class Paths:
    """Evidence for each rate, added up along paths that wander slowly. Of pure noise each window
    brings 1 on average, and as good as never 4 again and again; a weak breath that goes on for
    minutes does."""

    def __init__(self, stay: float = STAY, memory: float = MEMORY) -> None:
        self._then: Deque[Tuple[float, np.ndarray]] = deque()
        self._stay, self._memory = stay, memory

    def add(self, now: float, chance: np.ndarray) -> np.ndarray:
        while self._then and now - self._then[0][0] > HOP_S + LOOK_S:
            self._then.popleft()
        out = chance - 1                                           # noise alone has 1 on average
        if self._then and now - self._then[0][0] >= HOP_S - .1:
            old = np.pad(self._then[0][1], WANDER)
            old = np.lib.stride_tricks.sliding_window_view(old, 2 * WANDER + 1).max(axis=1)
            out = out + np.maximum(np.minimum(old, self._memory) - self._stay, 0)
        self._then.append((now, out))
        return out

    def forget(self) -> None:
        self._then.clear()


# --- 7. machine or person ---------------------------------------------------------------
def began(z: np.ndarray, w: np.ndarray, hz: float) -> int:
    """Since which value something swings at ``hz``: behind the last one at which its strength over
    two periods is less than half of the usual one. 0: since before the first value."""
    turn = z * w * np.exp(-2j * np.pi * hz * np.arange(len(z)) / HZ)
    two = np.ones(min(len(z), round(2 * HZ / hz)))
    much = np.abs(np.convolve(turn, two, "same")) / np.maximum(np.convolve(w, two, "same"), 1e-9)
    less = np.flatnonzero(much < np.median(much[len(z) // 2:]) / 2)
    return int(less[-1]) + 1 if len(less) else 0


def sharp(z: np.ndarray, w: np.ndarray, n: np.ndarray, hz: float, white: float = 1.0
          ) -> Tuple[float, float, float]:
    """``(what lies beside one single sharp line at about hz, as a share of the line; the share
    that is noise; where the line is, in Hz)``. Thomson's harmonic test (1982) with five sine
    tapers.
    ``white``: the size of pure noise in ``z``."""
    at = np.arange(len(z))
    sines = np.sin(np.pi * np.outer(np.arange(1, 6), at + 1) / (len(z) + 1)) * w
    size = np.sqrt((sines ** 2 / np.maximum(n, 1)).sum(axis=1))
    sines = sines / size[:, None]
    fine = hz + np.arange(-100, 101) / 2048
    turn = np.exp(-2j * np.pi * np.outer(fine, at) / HZ)
    y, u = turn @ (sines * z).T, sines.sum(axis=1)
    line = np.abs(y @ u) ** 2 / (u @ u)
    k = int(np.argmax(line))
    rest = float(np.sum(np.abs(y[k]) ** 2) - line[k])
    side = np.exp(-2j * np.pi * np.outer(hz + np.r_[-36:-19, 20:37] / 256, at) / HZ)
    # A fan that turns its head has many lines side by side: the fifth part that is lowest, and no
    # more than the front says.
    beside = np.mean(np.abs(side @ (sines * z).T) ** 2, axis=1)
    noise = 4 * min(float(np.quantile(beside, .2)) / .62, white)   # .62: chance's fifth part
    much = max(float(line[k]), 1e-9)
    return max(rest - noise, 0) / much, noise / much, float(fine[k])


# --- one line ---------------------------------------------------------------------------
@dataclass
class Look:
    """One line's last window."""
    at: float
    y: np.ndarray                          # values (4 a second) x directions, without drift
    w: np.ndarray
    n: np.ndarray
    e: np.ndarray                          # its spectrum
    chance: np.ndarray                     # for each rate, -ln
    to: np.ndarray                         # rates x directions: the filter that shows it best
    out: np.ndarray                        # 104 x directions: back to the plain carriers

    def without(self, cells: Sequence[int]) -> np.ndarray:
        """The chance of each rate when those who breathe at ``cells`` are taken out: they swing in
        one direction each, somebody else sits elsewhere and swings in another one."""
        gone = []
        for c in cells:
            if self.chance[c] > 3:
                m = self.e[c + FIRST]
                gone.append(np.real(m.conj().T @ (m @ self.to[c])))
        if not gone:
            return self.chance
        d = self.y.shape[1]
        if d - len(gone) < 2:
            return np.zeros_like(self.chance)
        rest = np.linalg.svd(np.array(gone).T, full_matrices=True)[0][:, len(gone):]
        leave = [c + FIRST for c in cells] + [2 * (c + FIRST) + 4 for c in cells]
        root, _ = roots(self.e @ rest, near(len(self.y)), leave)
        return rare(root, rest.shape[1], len(self.y))


class _Ear:
    """What is remembered of one line."""

    def __init__(self) -> None:
        self.look: Optional[Look] = None
        self.due = 0.0
        self._of: Tuple[Optional[np.ndarray], Optional[np.ndarray]] = (None, None)
        self.ways: Optional[np.ndarray] = None

    def take(self, s: Stream, seconds: float = WINDOW_S) -> Optional[Look]:
        t, x, n = s.slow(seconds)
        x, n = quarter(x, n)
        known = np.flatnonzero(n)
        if not len(known):
            return None
        many = (len(n) - int(known[0])) // 16 * 16                 # so that few tables are needed
        if many < SHORT_S * HZ:
            return None
        x, n, begin = x[-many:], n[-many:], t[-1] - many / HZ
        if self._of[0] is not s.still or self._of[1] is not s._back:
            self._of, self.ways = (s.still, s._back), ways(s.still, s._back)
        to = self.ways
        if not to.shape[1]:
            return None
        y = x.astype(float) @ to
        steps = [int((b - begin) * HZ) for b in s.breaks]
        got = calm(y, n, steps)
        if got is None and many > 40 * HZ:                         # perhaps it is calm again
            y, n = y[-40 * HZ:], n[-40 * HZ:]
            got = calm(y, n)
        if got is None:
            return None
        y, w = got
        e = spectrum(y, w, n)
        root, which = roots(e, near(len(y)))
        return Look(s.now, y, w, n, e, rare(root, y.shape[1], len(y)), which, s._back.T @ to)


# --- people -----------------------------------------------------------------------------
@dataclass
class _Person:
    cell: int
    since: float
    heard: float = 0.0                     # when a window showed him last
    told: bool = False
    clear: bool = False                    # it took no minutes to find him
    wide: bool = False                     # ... it did, but he wanders: no weak pump
    machine: Optional[int] = 0             # see Still._ask
    votes: int = 0                         # looks that say person, less those that say machine
    asked: float = 0.0
    at: float = 0.0                        # Hz: where the sharp line is, if it is one
    sharp: Optional[float] = None          # since when two minutes at a time are one sharp line
    noted: float = -1e9
    rates: Deque[float] = field(default_factory=lambda: deque(maxlen=8))   # one for each window
    sign: Optional[Tuple[str, np.ndarray]] = None


class Still:
    """``look`` twice a second; every line has its turn every four seconds."""

    def __init__(self) -> None:
        self._ears: Dict[str, _Ear] = {}
        self._paths = [Paths()] + [Paths(STAY_2, MEMORY_2) for _ in range(MOST - 1)]
        self._soon = Paths(STAY_2, MEMORY_2)                       # of the first one, without minutes
        self._people: List[_Person] = []
        self._found: List[Breath] = []
        self._next = 0.0
        self.evidence = _NOTHING                                   # of all lines, for each rate
        self.machines: List[Tuple[float, List[str]]] = []          # rate and lines of each

    def look(self, now: float, streams: Mapping[str, Stream],
             movement: Optional[Movement] = None) -> List[Breath]:
        """Who breathes. ``movement`` is not needed: a line on which somebody walks is known by its
        own unrest, and a deep breath may well count as movement there."""
        if now < self._next - 2 * LOOK_S:                          # the clock began again
            self.__init__()
        for key in [k for k in self._ears if k.split("\n")[0] not in streams]:
            del self._ears[key]
        looks = 0
        for key, s in sorted(_all(streams), key=lambda a: self._ears.get(a[0], _NEW).due):
            ear = self._ears.setdefault(key, _Ear())
            if ear.due > now or looks > len(self._ears) / (2 * LOOK_S):
                break
            ear.look, ear.due = ear.take(s), now + LOOK_S
            looks += 1
        if now >= self._next:
            self._next = now + LOOK_S
            self._found = self._put(now, dict(_all(streams)))
        return self._found

    # --- all lines together -------------------------------------------------------------
    def _put(self, now: float, streams: Mapping[str, Stream]) -> List[Breath]:
        looks = {k: e.look for k, e in self._ears.items()
                 if e.look and now - e.look.at < 2 * LOOK_S}
        people: List[_Person] = []
        found, self.machines = [], []
        for path in self._paths:
            fresh = together(_lines(looks, people)) if looks else _NOTHING
            much = path.add(now, fresh)
            if not people:
                self.evidence, soon = much, self._soon.add(now, fresh)
            p = self._who(now, much, fresh, len(people)) if looks else None
            if p is None or people and _flank(p, looks, people):
                break
            people.append(p)
            evidence = float(much[p.cell])
            near_ = slice(max(0, p.cell - WANDER), p.cell + WANDER + 1)
            p.clear = p.clear or len(people) > 1 or soon[near_].max() >= TELL
            lines = _best(looks, p.cell)
            rate = _rate([looks[k] for k in lines], p.cell)
            p.cell = min(max(round((rate / 60 - GRID[0]) / STEP) - FIRST, 0), LAST - FIRST - 1)
            self._ask(now, p, looks, lines[0], streams)
            if p.machine == 1:
                self.machines.append((60 * p.at, _names(lines)))
            elif p.told or p.machine is not None and (p.clear or p.wide) and (
                    len(people) == 1 or now - p.since >= SECOND_S):
                p.told = True
                found.append(Breath(rate, _sure(evidence, p.machine == -1), _names(lines),
                                    _swing(p, looks, lines), float(np.exp(-evidence))))
        for path in self._paths[len(people) + 1:]:
            path.forget()
        self._people = people
        return found

    def _who(self, now: float, much: np.ndarray, fresh: np.ndarray, i: int) -> Optional[_Person]:
        """The person that this path knew goes on as long as the evidence does, and as long as the
        last windows show him themselves; else a new one."""
        if i < len(self._people):
            p = self._people[i]
            low = max(0, p.cell - WANDER)
            near_ = much[low:p.cell + WANDER + 1]
            if fresh[low:p.cell + WANDER + 1].max() >= FRESH:
                p.heard = now
            if near_.max() >= KEEP and now - p.heard <= HOP_S / 2:
                p.cell = low + int(np.argmax(near_))
                return p
            self._paths[i].forget()                                # gone: what was, counts no more
            return None
        c = int(np.argmax(much))
        if much[c] < TELL or fresh[max(0, c - 1):c + 2].max() < FRESH:
            return None
        return _Person(c, now, heard=now)

    def _ask(self, now: float, p: _Person, looks: Mapping[str, Look], line: str,
             streams: Mapping[str, Stream]) -> None:
        """Machine or person? ``p.machine``: above 0 a machine, below 0 a person, 0: cannot tell.
        None: a sharp line, but not long enough yet."""
        if now < p.asked or line not in streams:
            return
        p.asked = now + 2 * LOOK_S
        look, hz = looks[line], float(GRID[p.cell + FIRST])
        white = float(np.sum(look.to[p.cell] ** 2))
        z = look.y @ look.to[p.cell]
        k = began(z, look.w, hz)                                   # that something has begun makes
        if len(z) - k < SHORT_S * HZ:                              # any line wide: wait for more
            p.machine = p.machine if p.told else None
            return
        beside, noise, p.at = sharp(z[k:], look.w[k:], look.n[k:], hz, white)
        p.wide = beside > max(WIDE, noise)
        if now - p.noted >= WINDOW_S:
            p.noted = now
            p.rates.append(p.at)
        if len(p.rates) >= STEADY_N and float(np.std(p.rates) / np.mean(p.rates)) < STEADY:
            p.machine = 1                                          # quiet, but the same for minutes
            return
        x, n = quarter(*streams[line].slow()[1:])
        got = calm(x.astype(float) @ self._ears[line].ways, n) if n.any() else None
        if got is None:
            return
        z, k = got[0] @ look.to[p.cell], int(np.argmax(n > 0))
        k += began(z[k:], got[1][k:], hz)
        if len(n) - k < SHARP_S * HZ:                              # one minute: only a first idea
            if beside > SHARP:
                p.votes = min(p.votes + 1, SURELY)
            elif noise < CLEAR:
                p.votes = max(p.votes - 1, -SHARPLY)
            if p.votes >= SURELY:
                p.machine = -1
            elif p.votes == -SHARPLY:                              # the first idea was wrong
                p.machine, p.told = None, False
            elif not p.told:
                p.machine = None if p.votes else 0
            return
        beside, noise, p.at = sharp(z, got[1], n, hz, white)
        if p.machine == 1 and beside < WIDE:                       # a machine that is disturbed a
            beside = min(beside, SHARP)                            # little is no person
        if beside > SHARP or noise > CLEAR:
            p.machine, p.sharp = -1 if beside > SHARP else 0, None
        else:                                                      # twice, a minute apart
            p.sharp = p.sharp or now
            p.machine = 1 if now - p.sharp >= WINDOW_S else None
            p.told = False


_NEW = _Ear()
_NOTHING = np.zeros(LAST - FIRST)


def _lines(looks: Mapping[str, Look], known: Sequence[_Person]) -> np.ndarray:
    """Lines x rates: the chances, without those who are known already."""
    gone = [p.cell for p in known]
    each: Dict[str, np.ndarray] = {}
    for key, look in looks.items():
        chance = look.without(gone).copy()
        name = key.split("\n")[0]
        twice = name + "\n2" in looks                              # the better one of two looks
        chance = np.maximum(chance - math.log(2), 0) if twice else chance
        each[name] = np.maximum(each[name], chance) if name in each else chance
    out = np.array(list(each.values()))
    for p in known:
        for begin, end, lower in _zones(p):
            for chance in out:
                if lower:
                    chance[begin:end] = 0
                else:
                    _cut(chance, begin, end)
    return out


def _zones(p: _Person) -> List[Tuple[int, int, bool]]:
    """The cells that are his: his rate, its harmonics, and half of it, because what was found may
    itself be the harmonic (the last value says so)."""
    zero = FIRST + GRID[0] / STEP                                  # cells below the first one
    own, out = p.cell + zero, []
    for at in (own / 2, own, 2 * own, 3 * own):
        wide = max(OTHERS if at == own else WANDER, UNEVEN * at)
        if p.machine in (1, None):
            wide = OTHERS if at == own else 2                      # a machine does not wander
        begin, end = math.ceil(at - wide - zero), math.floor(at + wide - zero) + 1
        out.append((max(begin, 0), max(end, 0), at < own))
    return out


def _flank(p: _Person, looks: Mapping[str, Look], known: Sequence[_Person]) -> bool:
    """Is this one only the slope of a peak that belongs to somebody else?"""
    look = looks[_best(looks, p.cell)[0]]
    chance = look.without([q.cell for q in known])
    low = max(0, p.cell - OTHERS)
    top = low + int(np.argmax(chance[low:p.cell + OTHERS + 1]))
    return any(begin <= top < end for q in known for begin, end, _ in _zones(q))


def _cut(chance: np.ndarray, begin: int, end: int) -> None:
    """Takes a peak out, with both flanks down to where something else begins to rise."""
    begin, end = max(begin, 0), min(end, len(chance))
    if begin >= end:
        return
    while begin > 0 and chance[begin - 1] < chance[begin]:
        begin -= 1
    while end < len(chance) and chance[end] < chance[end - 1]:
        end += 1
    chance[begin:end] = 0


def _best(looks: Mapping[str, Look], cell: int) -> List[str]:
    """The lines that show this rate, the clearest one first."""
    clear = {k: float(v.chance[max(0, cell - 1):cell + 2].max()) for k, v in looks.items()}
    least = 3 + math.log(len(looks))
    order = sorted(clear, key=lambda k: -clear[k])
    return [k for k in order if clear[k] > least] or order[:1]


def _names(lines: Sequence[str]) -> List[str]:
    return list(dict.fromkeys(k.split("\n")[0] for k in lines))


def _rate(looks: Sequence[Look], cell: int) -> float:
    """Breaths a minute: the middle of the peak, looked for again around what was found first."""
    middle = float(cell + FIRST)
    for _ in range(3):
        at = np.arange(max(0, round(middle) - 5), min(len(GRID), round(middle) + 6))
        much = np.zeros(len(at))
        for v in looks:
            to = v.to[min(max(round(middle) - FIRST, 0), LAST - FIRST - 1)]
            p = np.mean(np.abs(v.e[at] @ to) ** 2, axis=1)
            much += (p - p.min()) / max(p.max(), 1e-9) * v.chance[cell]
        if not much.sum() > 0:
            break
        middle = float(much @ at / much.sum())
    return float(60 * STEP * (middle + GRID[0] / STEP))


def _sure(much: float, person: bool) -> float:
    return min(.99 if person else .95, max(.6, 1 - .1 * math.exp((TELL - much) / 4)))


def _swing(p: _Person, looks: Mapping[str, Look], lines: Sequence[str]) -> List[float]:
    """The measured movement of the last 20 s, four values a second: 1 is a usual breath of the last
    minute. In is not told from out, but the sign stays the same."""
    line = p.sign[0] if p.sign and p.sign[0] in lines else lines[0]
    look = looks[line]
    z = look.y @ look.to[p.cell]
    usual = math.sqrt(2 * float(np.sum(z * z * look.w) / max(look.w.sum(), 1e-9))) or 1.0
    m = look.e[p.cell + FIRST]
    plain = look.out @ np.real(m.conj().T @ (m @ look.to[p.cell]))
    if p.sign and p.sign[0] == line and p.sign[1] @ plain < 0:
        z, plain = -z, -plain
    p.sign = (line, plain)
    z = np.where(look.w > 0, z, 0)
    z = np.convolve(z, [.25, .5, .25], "same")[-int(SWING_S * HZ):]
    return [round(float(v), 3) for v in np.clip(z / usual, -3, 3)]


def _all(streams: Mapping[str, Stream]) -> List[Tuple[str, Stream]]:
    """A sender with two antennas gives two looks at the same room."""
    out = list(streams.items())
    return out + [(k + "\n2", s.other) for k, s in streams.items() if s.other is not None]
