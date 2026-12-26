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

from collections import deque
from typing import Any, Deque, Dict, Optional, Tuple

import numpy as np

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
_LETTERS = np.array(list("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"))


class _Carriers:
    """What one line has taught about its carriers."""

    def __init__(self) -> None:
        self.rows: Deque[Tuple[float, np.ndarray]] = deque(maxlen=60)
        self.calm = np.zeros(CARRIERS)
        self.moved = np.zeros(CARRIERS)
        self.seconds = {False: 0, True: 0}
        self.receipt = -1e9                # when its last receipt came

    def learn(self, energy: np.ndarray, moving: bool) -> None:
        self.seconds[moving] += 1
        part = max(SLOW, 1 / self.seconds[moving])
        mean = self.moved if moving else self.calm
        mean += part * (energy - mean)

    def best(self) -> Optional[np.ndarray]:
        if self.seconds[False] < CALM_MIN or self.seconds[True] < MOVED_MIN:
            return None
        return np.argsort((self.moved + 1e-7) / (np.abs(self.calm) + FLOOR ** 2))[-THIRD:]


def energies(shapes: np.ndarray) -> Optional[np.ndarray]:
    """How much each carrier has changed within these shapes (one a row). Neighbours that change
    together count; noise, which every carrier has for itself, cancels out."""
    mean = shapes.mean(axis=1, keepdims=True)
    good = mean[:, 0] > 0
    x = shapes[good] / mean[good]
    if len(x) < ENOUGH:
        return None
    x = x - np.median(x, axis=0)
    far = np.sqrt((x ** 2).mean(axis=1))
    middle = np.median(far)
    x = x[far <= middle + WILD * np.median(np.abs(far - middle)) + 1e-9]
    if len(x) < ENOUGH - 1:
        return None
    pairs = (x[:, :-APART] * x[:, APART:]).mean(axis=0)
    out = np.empty(CARRIERS)
    out[:-APART] = pairs
    out[-APART:] = pairs[-APART:]
    return out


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
        shape = np.frombuffer(raw, dtype=np.uint8).astype(float)
        line.rows.append((at, shape))
        self._came[key] = self._came.get(key, 0) + 1
        if key == self._whose:
            self._flow.add(letters(shape), at, .1)

    def second(self, key: str, moving: Optional[bool], at: float) -> float:
        """One second of this line is over: the factor for its score from now on."""
        line = self._lines.get(key)
        if line is None:
            return 1.0
        rows = [s for t, s in line.rows if at - t <= KEEP_S]
        energy = energies(np.array(rows)) if len(rows) >= ENOUGH else None
        if energy is None:
            return 1.0
        best = line.best()
        if moving is not None:
            line.learn(energy, moving)
        if best is None:
            return 1.0
        whole, part = (np.sqrt(max(0.0, float(e.mean()))) for e in (energy, energy[best]))
        return float(np.clip((part + FLOOR) / (whole + FLOOR), LEAST, MOST))

    def choose(self, router: str) -> None:
        """Once a second: the picture shows the router's waves, or else those that come most."""
        whose = router if self._came.get(router) else \
            max(self._came, key=lambda k: self._came[k], default=self._whose)
        self._came = {}
        if whose and whose != self._whose and self._quiet(self._whose, whose):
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


def letters(shape: np.ndarray) -> str:
    """A shape as 52 letters, 0 to 61: as strong as each carrier is."""
    top = float(shape.max())
    if top <= 0:
        return ""
    return "".join(_LETTERS[np.round(61 * shape / top).astype(int)])


__all__ = ["Shapes", "energies", "letters"]
