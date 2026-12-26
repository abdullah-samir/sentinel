# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, "Look round": in which direction does each device stand?

One antenna hears no direction. But a person who holds the box at his chest is in the way of
everything behind him: a device arrives strongest when he faces it, and weakest when he has turned
his back on it (described as "I am the antenna", MobiCom 2011, and SpinLoc, HotMobile 2012). So he
turns once round with the mark on the screen, 40 seconds, and once back. The strength of every
device against the angle is a hill; its middle is the direction.

A direction counts only when it is sure: the shadow is deep enough, it stands out from the ripples
that reflections make, and both turns say the same. Everybody turns a little behind the mark. On
the way back that error has the other sign, so the two turns together cancel it, and what all
devices have in common of it is known. Where a phone gives its compass, its angle is used instead.
"""
from __future__ import annotations

import math
from bisect import bisect_left
from statistics import median
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

READY_S, TURN_S = 8.0, 40.0                # seconds
SHOWN_S = 120.0                            # so long the result stays on the screen
BINS = 36                                  # of 10 degrees
COVERED = 24                               # so many of them must have been heard, in each turn
DEEP = 3.0                                 # dB between the strong and the weak side
STANDS_OUT = 4.0                           # times the ripple
AGREE = 30.0                               # degrees between the two turns
LATE_MAX = 60.0                            # nobody is so far behind the mark
COMPASS_MIN = 20                           # so many of its angles in each turn
FOLLOWS = 60.0                             # degrees that a compass in the hand is off the mark

SAY = {
    "ready": "Hold the box close to your chest and face the mark. It begins in a moment.",
    "first": "Turn slowly to the right with the mark, once round.",
    "second": "Now turn back to the left with the mark.",
    "nothing": "No direction is sure. Try it again with the box closer to your chest, and turn as "
               "slowly as the mark.",
    "stopped": "Stopped. What was known before is kept.",
}

Sample = Tuple[float, float]               # steady seconds, dBm


class Hill(NamedTuple):
    """One device in one turn."""
    angle: float                           # degrees, the middle of the strong half
    deep: float                            # dB between its top and its foot
    ripple: float                          # dB that do not fit, as an error of ``deep``


def hill(bins: Sequence[Optional[float]]) -> Optional[Hill]:
    """The smooth hill that fits the strengths round the circle best. None: too little heard."""
    heard = [(math.radians(360 / len(bins) * (i + .5)), s) for i, s in enumerate(bins)
             if s is not None]
    n = len(heard)
    if n < COVERED:
        return None
    # Least squares for s = m + a cos + b sin; three unknowns, also when bins are missing.
    rows = [(1.0, math.cos(t), math.sin(t)) for t, _ in heard]
    solved = _solve([[sum(r[i] * r[j] for r in rows) for j in range(3)] for i in range(3)],
                    [sum(r[i] * s for r, (_, s) in zip(rows, heard)) for i in range(3)])
    if solved is None:
        return None
    m, a, b = solved
    left = sum((s - m - a * r[1] - b * r[2]) ** 2 for r, (_, s) in zip(rows, heard)) / (n - 3)
    return Hill(math.degrees(math.atan2(b, a)) % 360, 2 * math.hypot(a, b),
                2 * math.sqrt(2 * left / n))


def _solve(m: List[List[float]], v: List[float]) -> Optional[List[float]]:
    """Three equations with three unknowns."""
    m = [row + [x] for row, x in zip(m, v)]
    for i in range(3):
        top = max(range(i, 3), key=lambda r: abs(m[r][i]))
        m[i], m[top] = m[top], m[i]
        if abs(m[i][i]) < 1e-9:
            return None
        for r in range(3):
            if r != i:
                f = m[r][i] / m[i][i]
                m[r] = [x - f * y for x, y in zip(m[r], m[i])]
    return [m[i][3] / m[i][i] for i in range(3)]


def bins_of(samples: Sequence[Tuple[float, float]]) -> List[Optional[float]]:
    """``(angle, dBm)`` -> the middle strength in each of the 36 bins."""
    boxes: List[List[float]] = [[] for _ in range(BINS)]
    for angle, dbm in samples:
        boxes[int(angle % 360 / 360 * BINS) % BINS].append(dbm)
    return [median(b) if b else None for b in boxes]


def _turned(a: float, b: float) -> float:
    """From b to a, -180 to 180."""
    return math.remainder(a - b, 360)


def directions(turns: Dict[str, Tuple[Optional[Hill], Optional[Hill]]], compass: bool = False
               ) -> Dict[str, float]:
    """The sure ones: ``{device: degrees}``."""
    clear = {k: (a, b) for k, (a, b) in turns.items() if a and b and all(
        h.deep >= DEEP and h.deep >= STANDS_OUT * h.ripple for h in (a, b))}
    late = 0.0
    if not compass:
        behind = sorted(_turned(a.angle, b.angle) / 2 for a, b in clear.values())
        # With one or two devices nobody can say whether they or the person are off.
        late = median(behind) if len(behind) >= 3 else 0.0
        if not -LATE_MAX / 3 <= late <= LATE_MAX:
            return {}
    out = {}
    for k, (a, b) in clear.items():
        one, two = a.angle - late, b.angle + late
        if abs(_turned(one, two)) <= AGREE:
            out[k] = round((two + _turned(one, two) / 2) % 360, 1)
    return out


class LookRound:
    """One round, from the press to the result. Times are steady seconds."""

    def __init__(self, at: float) -> None:
        self.began = at
        self.step = "ready"                # "ready", "first", "second", "done", "failed"
        self.say = SAY["ready"]
        self.sure: Dict[str, float] = {}
        self.of = 0
        self.north: Optional[float] = None     # the compass angle of the front, when it is known
        self.ended: Optional[float] = None
        self._heard: Dict[str, List[Sample]] = {}
        self._phones: Dict[str, List[Tuple[float, float]]] = {}
        self._compass: List[Tuple[float, float]] = []      # of the phone that turned along

    @property
    def turning(self) -> bool:
        return self.ended is None

    def mark(self, at: float) -> Tuple[int, float, float]:
        """Which turn, where the mark stands, seconds left of this step."""
        t = at - self.began - READY_S
        if t < 0:
            return 0, 0.0, -t
        if t < TURN_S:
            return 1, 360 * t / TURN_S, TURN_S - t
        t = min(t - TURN_S, TURN_S)
        return 2, 360 * (1 - t / TURN_S), TURN_S - t

    def hear(self, key: str, dbm: Optional[int], at: float) -> None:
        if dbm is not None and self.turning:
            self._heard.setdefault(key, []).append((at, float(dbm)))

    def compass(self, deg: float, at: float, whose: str = "") -> None:
        """A phone says how it is turned. Several may have the page open, and most of them lie on
        a table: which one is with the box shows in the end."""
        if self.turning and self.mark(at)[0] and (whose in self._phones or len(self._phones) < 8):
            self._phones.setdefault(whose, []).append((at, deg % 360))

    def _with_the_box(self) -> List[Tuple[float, float]]:
        """The angles of the phone that has followed the mark, [] when none has."""
        best: Tuple[float, List[Tuple[float, float]]] = (FOLLOWS, [])
        for rows in self._phones.values():
            off = [math.radians(deg - self.mark(t)[1]) for t, deg in rows]
            middle = math.degrees(math.atan2(sum(map(math.sin, off)), sum(map(math.cos, off))))
            wide = median(abs(_turned(math.degrees(o), middle)) for o in off)
            if wide < best[0] and all(self._covers(rows, turn) for turn in (1, 2)):
                best = wide, rows
        return best[1]

    def go(self, at: float) -> bool:
        """Once a tick. True when the round has just ended."""
        if not self.turning:
            return False
        turn, _angle, left = self.mark(at)
        if turn and not (turn == 2 and left <= 0):
            self.step = "first" if turn == 1 else "second"
            self.say = SAY[self.step]
        if turn < 2 or left > 0:
            return False
        self._judge(at)
        return True

    def stop(self, at: float) -> None:
        if self.turning:
            self.step, self.say, self.ended = "failed", SAY["stopped"], at

    def _span(self, turn: int) -> Tuple[float, float]:
        """When this turn began and ended."""
        a = self.began + READY_S + (turn - 1) * TURN_S
        return a, a + TURN_S

    def _covers(self, rows: Sequence[Tuple[float, float]], turn: int) -> bool:
        a, b = self._span(turn)
        inside = [t for t, _ in rows if a <= t < b]
        return len(inside) >= COMPASS_MIN and inside[-1] - inside[0] > .8 * TURN_S

    def _judge(self, at: float) -> None:
        self._compass = self._with_the_box()
        compass = bool(self._compass)
        if compass:
            self.north = self._compass[0][1]
        turns = {k: tuple(hill(bins_of(self._placed(k, turn, compass))) for turn in (1, 2))
                 for k in self._heard}
        self.of = len(turns)
        self.sure = directions(turns, compass)
        self.step, self.ended = ("done" if self.sure else "failed"), at
        self.say = f"{len(self.sure)} of {self.of} directions are sure." if self.sure \
            else SAY["nothing"]

    def _placed(self, key: str, turn: int, compass: bool) -> List[Tuple[float, float]]:
        """The strengths of one turn with the angle that the box faced at that moment."""
        a, b = self._span(turn)
        out = []
        for t, dbm in self._heard.get(key, ()):
            if a <= t < b:
                out.append((self._facing(t) if compass else self.mark(t)[1], dbm))
        return out

    def _facing(self, t: float) -> float:
        """By the compass, 0 = where the box faced when the first turn began."""
        i = bisect_left(self._compass, (t,))
        near = self._compass[max(0, i - 1):i + 1]
        deg = min(near, key=lambda c: abs(c[0] - t))[1]
        return (deg - (self.north or 0.0)) % 360

    # --- shown ---------------------------------------------------------------------
    def view(self) -> dict:
        return {"step": self.step, "say": self.say, "sure": len(self.sure),
                "of": self.of or len(self._heard)}

    def pulse(self, at: float) -> Optional[dict]:
        if not self.turning:
            return None
        turn, angle, left = self.mark(at)
        seen = {}
        for key in self._heard if turn else ():
            bins = bins_of(self._placed(key, turn, False))
            known = [b for b in bins if b is not None]
            low, high = min(known, default=0.0), max(known, default=0.0)
            seen[key] = [None if b is None else round((b - low) / max(DEEP, high - low), 2)
                         for b in bins]
        return {"turn": turn, "angle": round(angle, 1), "left": math.ceil(left), "seen": seen}


__all__ = ["LookRound", "SAY", "directions", "hill"]
