# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the waves themselves, where the cable to the board is quick enough for them.

The board's score of a line is made of all 52 carriers alike. But a movement shows on some of them
much more than on others, and which ones they are depends on the place. From the shapes the box
learns, for each line, on which carriers a movement stood out from the calm most, and says by how
much the board's score would be higher or lower with this most sensitive third alone. The score
itself stays the board's, so a line without shapes, or with few, is judged like all others.

Single samples that lie far off are left out: a collision on the air spoils one, not a row of them.
"""
from __future__ import annotations

import math
from collections import deque
from statistics import median
from typing import Any, Container, Deque, Dict, List, Optional, Sequence, Tuple

from core.radio.flow import Flow
from core.radio.protocol import CARRIERS

KEEP_S = 1.5                               # seconds of shapes that one look uses
ENOUGH = 5                                 # shapes in it
APART = 4                                  # carriers: noise of two so far apart is independent
WILD = 3 * 1.4826                          # times the middle distance: such a sample is left out
THIRD = CARRIERS // 3
CALM_MIN, MOVED_MIN = 20, 5                # seconds of each before the choice means something
SLOW = .05                                 # how quickly the memory of a carrier follows
FLOOR = 6e-3                               # of the score, in shares of the strength: below is noise
LEAST, MOST = .8, 2.0                      # the factor stays between them
PICTURE = 300                              # rows of a tenth of a second for the page
LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


class _Carriers:
    """What one line has taught about its carriers."""

    def __init__(self) -> None:
        self.rows: Deque[Tuple[float, bytes]] = deque(maxlen=60)
        self.mean = {False: [0.0] * CARRIERS, True: [0.0] * CARRIERS}      # calm, moving
        self.seconds = {False: 0, True: 0}
        self.receipt = -1e9                # when its last receipt came

    def learn(self, energy: Sequence[float], moving: bool) -> None:
        self.seconds[moving] += 1
        part = max(SLOW, 1 / self.seconds[moving])
        self.mean[moving] = [m + part * (e - m) for m, e in zip(self.mean[moving], energy)]

    def best(self) -> Optional[List[int]]:
        """The third of the carriers on which a movement stood out most."""
        if self.seconds[False] < CALM_MIN or self.seconds[True] < MOVED_MIN:
            return None
        calm, moved = self.mean[False], self.mean[True]
        return sorted(range(CARRIERS),
                      key=lambda i: moved[i] / (abs(calm[i]) + FLOOR ** 2))[-THIRD:]


def energies(shapes: Sequence[Sequence[int]]) -> Optional[List[float]]:
    """How much each carrier has changed within these shapes. Neighbours that change together
    count; noise, which every carrier has for itself, cancels out."""
    rows = []
    for shape in shapes:
        mean = sum(shape) / CARRIERS
        if mean > 0:
            rows.append([v / mean for v in shape])
    if len(rows) < ENOUGH:
        return None
    usual = [median(column) for column in zip(*rows)]
    rows = [[v - u for v, u in zip(row, usual)] for row in rows]
    far = [math.sqrt(sum(v * v for v in row) / CARRIERS) for row in rows]
    middle = median(far)
    most = middle + WILD * median(abs(f - middle) for f in far) + 1e-9
    rows = [row for row, f in zip(rows, far) if f <= most]
    if len(rows) < ENOUGH - 1:
        return None
    pairs = [sum(row[i] * row[i + APART] for row in rows) / len(rows)
             for i in range(CARRIERS - APART)]
    return pairs + pairs[-APART:]


class Shapes:
    """The shapes of all lines, in memory only."""

    def __init__(self) -> None:
        self._lines: Dict[str, _Carriers] = {}
        self._flow = Flow(PICTURE, "", lambda a, b: b)
        self._whose = ""                   # whose shapes the picture shows
        self._came: Dict[str, int] = {}

    def add(self, key: str, how: str, at: float, raw: bytes) -> None:
        """``how``: "d" and "r" are receipts, "t" other frames. The two are sent differently, so
        they are never mixed: while receipts come, only they count."""
        line = self._lines.setdefault(key, _Carriers())
        if how != "t":
            if at - line.receipt > KEEP_S:
                line.rows.clear()
            line.receipt = at
        elif at - line.receipt <= KEEP_S:
            return
        line.rows.append((at, raw))
        self._came[key] = self._came.get(key, 0) + 1
        if key == self._whose:
            self._flow.add(letters(raw), at, .1)

    def second(self, key: str, moving: Optional[bool], at: float) -> float:
        """One second of this line is over: the factor for its score from now on."""
        line = self._lines.get(key)
        if line is None:
            return 1.0
        rows = [s for t, s in line.rows if at - t <= KEEP_S]
        energy = energies(rows) if len(rows) >= ENOUGH else None
        if energy is None:
            return 1.0
        best = line.best()
        if moving is not None:
            line.learn(energy, moving)
        if best is None:
            return 1.0
        whole = math.sqrt(max(0.0, sum(energy) / CARRIERS))
        part = math.sqrt(max(0.0, sum(energy[i] for i in best) / THIRD))
        return min(MOST, max(LEAST, (part + FLOOR) / (whole + FLOOR)))

    def choose(self, router: str, among: Container[str]) -> None:
        """Once a second: the picture shows the router's waves, or else those that come most, of
        the lines that are watched."""
        came = {k: n for k, n in self._came.items() if k in among}
        old = self._whose if self._whose in among else ""
        whose = router if came.get(router) else max(came, key=lambda k: came[k], default=old)
        self._came = {}
        if whose != self._whose and (not old or self._quiet(old, whose)):
            self._whose = whose

    def _quiet(self, old: str, new: str) -> bool:
        """The picture must not change over between two lines all the time."""
        a, b = (self._lines[k].rows[-1][0] if k in self._lines and self._lines[k].rows else -1e9
                for k in (old, new))
        return b - a > 3 or not old

    def forget(self, key: str) -> None:
        self._lines.pop(key, None)

    def shown(self, at: float) -> Optional[Dict[str, Any]]:
        if not self._whose:
            return None
        self._flow.skip(at - .5)
        return self._flow.shown()


def letters(shape: Sequence[int]) -> str:
    """A shape as 52 letters, 0 to 61: as strong as each carrier is."""
    top = max(shape)
    return "".join(LETTERS[round(61 * v / top)] for v in shape) if top > 0 else ""


__all__ = ["Shapes", "energies", "letters"]
