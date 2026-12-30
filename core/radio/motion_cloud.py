# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: over which lines does something move?

All lines begin at the box, like the spokes of a wheel. A body that moves makes the spokes near it
restless. So the *direction* of a movement can be told when the directions of the devices are
known; how far out it is only roughly: close to the box all lines are restless, far out one or two.

The cloud is a sum: every restless line spreads its share along itself, widest in the middle, and
calm lines take away where they pass. What is left is one patch with a middle, a size and a heat.
It is the place of the *restless lines*, not of a person. There is none while nothing moves.

Two clouds: when restless lines lie far apart with calm ones on both ways between them, one cloud
cannot explain them. A movement can do that for a moment by the way the waves run, so it counts
only when it was so in 3 of the last 5 seconds, and only between directions that are known.

Tried on 30 December 2026 and left out: the shift of each line beside its own usual (``shift.py``) in
place of its share. In the 12 invented rooms where its scale was chosen the cloud lay more often on the
side of whoever walked, in 6 others it did not.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Optional, Sequence, Tuple

from core.radio.motion_lines import EDGE
from core.radio.motion_map import angle_of, apart

CELLS, SIDE = 31, 1.15                     # on each side of the grid, which reaches so far out
FAINT = .02                                # cells that belong less to a line are left out
BEYOND = .2                                # a line's trace ends so far behind its device
WIDE, NARROW = .20, .07                    # of the trace: in the middle, at the ends
FADE_S = 2.0                               # an old share has faded to a tenth in this time
CUT = .35                                  # cells below this part of the highest do not count
TRAIL_S, TRAIL_EACH = 10.0, .5
SPLIT, SPLIT_OF = 3, 5                     # seconds in which one cloud was not enough
CLEAR, CALM = 1.5 * EDGE, .75 * EDGE       # shares: clearly restless, clearly calm
FAR_APART = 60                             # degrees between two places
PLACES_MAX = 3

_AXIS = [SIDE * (2 * i / (CELLS - 1) - 1) for i in range(CELLS)]
_XY = [(x, y) for y in _AXIS for x in _AXIS]
Trace = List[Tuple[int, float]]            # (cell, how much it belongs to the line)


@dataclass(frozen=True)
class Ray:
    """A line of the picture: where its device stands and its share."""
    key: str
    x: float
    y: float
    share: float
    known: bool = False                    # is the direction known?


@dataclass(frozen=True)
class Cloud:
    x: float
    y: float
    rx: float                              # half its length along ``turn`` ...
    ry: float                              # ... and across
    turn: float                            # radians, anticlockwise from the right, of ``rx``
    heat: float                            # 0 to 1

    def shown(self) -> Dict[str, float]:
        return {k: round(getattr(self, k), 3) for k in ("x", "y", "rx", "ry", "turn", "heat")}


def _trace(x: float, y: float) -> Trace:
    """The cells of the line from the box to (x, y)."""
    length = max(.05, math.hypot(x, y))
    ux, uy, out = x / length, y / length, []
    for i, (cx, cy) in enumerate(_XY):
        along = (cx * ux + cy * uy) / length               # 0 at the box, 1 at the device
        if not -BEYOND < along < 1 + BEYOND:
            continue
        width = NARROW + (WIDE - NARROW) * math.sin(math.pi * min(1.0, max(0.0, along)))
        weight = math.exp(-.5 * ((cx * uy - cy * ux) / width) ** 2) \
            * min(1.0, 1 - max(-along, along - 1) / BEYOND)
        if weight >= FAINT:
            out.append((i, weight))
    return out


class Sky:
    """The clouds and their trail while the radar runs."""

    def __init__(self) -> None:
        self._traces: Dict[Tuple[float, float], Trace] = {}
        self._shares: Dict[str, float] = {}                # smoothed
        self._at: Optional[float] = None
        self._split: Deque[int] = deque(maxlen=SPLIT_OF)   # places in each of the last seconds
        self._second = -1
        self._trail: Deque[Tuple[float, float, float, float]] = deque(maxlen=60)
        self.now: List[Cloud] = []

    @property
    def places(self) -> int:
        """In at least how many places does something move?"""
        return len(self.now)

    def _of(self, x: float, y: float) -> Trace:
        key = (round(x, 2), round(y, 2))
        if key not in self._traces:
            if len(self._traces) > 500:
                self._traces.clear()
            self._traces[key] = _trace(*key)
        return self._traces[key]

    def turn(self, rays: Sequence[Ray], moving: bool, at: float) -> List[Cloud]:
        """The clouds now. ``rays``: all lines that were measured; ``moving``: does anything move
        at all? Without that there is no cloud, however restless a single line is."""
        passed = 0.0 if self._at is None else max(0.0, at - self._at)
        self._at, keep = at, .1 ** (passed / FADE_S)
        self._shares = {r.key: max(r.share, r.share + (self._shares.get(r.key, r.share) - r.share)
                                   * keep) for r in rays}
        smooth = [Ray(r.key, r.x, r.y, self._shares[r.key], r.known) for r in rays]
        if int(at) != self._second:
            self._second = int(at)
            self._split.append(len(_apart(smooth)) if moving else 0)
        self.now = self._clouds(smooth) if moving else []
        for c in self.now if not self._trail or at - self._trail[-1][3] >= TRAIL_EACH else ():
            self._trail.append((c.x, c.y, c.heat, at))
        return self.now

    def _clouds(self, rays: List[Ray]) -> List[Cloud]:
        groups = _apart(rays) if sum(n > 1 for n in self._split) >= SPLIT else []
        calm = [r for r in rays if r.share < CALM]
        if len(groups) < 2:
            groups = [[r for r in rays if r.share > EDGE]]
        return [c for c in (self._cloud(g, calm) for g in groups[:PLACES_MAX]) if c is not None]

    def _cloud(self, restless: List[Ray], calm: List[Ray]) -> Optional[Cloud]:
        if not restless:
            return None
        cells: Dict[int, float] = {}
        for r in restless:
            for i, w in self._of(r.x, r.y):
                cells[i] = cells.get(i, 0.0) + r.share * w
        for r in calm if len(restless) > 1 else ():        # one alone: the whole line is the cloud
            off = .8 * (1 - r.share / EDGE)
            for i, w in self._of(r.x, r.y):
                if i in cells:
                    cells[i] *= 1 - off * w
        least = CUT * max(cells.values())
        spots = [(c, *_XY[i]) for i, c in cells.items() if c >= least]
        whole = sum(c for c, _, _ in spots)
        mx, my = sum(c * x for c, x, _ in spots) / whole, sum(c * y for c, _, y in spots) / whole
        xx = sum(c * (x - mx) ** 2 for c, x, _ in spots) / whole
        yy = sum(c * (y - my) ** 2 for c, _, y in spots) / whole
        xy = sum(c * (x - mx) * (y - my) for c, x, y in spots) / whole
        half, more = (xx + yy) / 2, math.hypot((xx - yy) / 2, xy)
        weight = sum(r.share for r in restless)
        return Cloud(mx, my, max(.08, 1.6 * math.sqrt(half + more)),
                     max(.08, 1.6 * math.sqrt(max(0.0, half - more))),
                     .5 * math.atan2(2 * xy, xx - yy),
                     min(1.0, sum(r.share ** 2 for r in restless) / weight))

    def trail(self, at: float) -> List[list]:
        """Where the clouds were, the newest last: x, y, heat, seconds ago."""
        return [[round(x, 3), round(y, 3), round(h, 2), round(at - t, 1)]
                for x, y, h, t in self._trail if at - t <= TRAIL_S]


def _apart(rays: Sequence[Ray]) -> List[List[Ray]]:
    """The clearly restless lines in groups that one place cannot explain, the strongest first."""
    known = sorted((r for r in rays if r.known and not CALM <= r.share <= CLEAR),
                   key=lambda r: (angle_of(r.x, r.y), r.key))
    calm = [i for i, r in enumerate(known) if r.share < CALM]
    if len(calm) < 2:
        return []
    known = known[calm[0]:] + known[:calm[0]]              # begins with a calm one
    groups: List[List[Ray]] = []
    new = True
    for r in known:
        if r.share < CALM:
            new = True
        elif new:
            groups.append([r])
            new = False
        else:
            groups[-1].append(r)
    groups.sort(key=lambda g: -sum(r.share for r in g))
    out: List[List[Ray]] = []
    for g in groups:
        near = next((o for o in out if _gap(g, o) < FAR_APART), None)
        if near is None:
            out.append(g)
        else:
            near.extend(g)
    return out


def _gap(a: Sequence[Ray], b: Sequence[Ray]) -> float:
    return min(apart(angle_of(p.x, p.y), angle_of(q.x, q.y)) for p in a for q in b)


__all__ = ["Cloud", "Ray", "Sky"]
