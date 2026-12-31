# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: phones, tablets and laptops as dots that may move.

How far out a dot stands is its strength; that is all its own radio tells. Its direction can only
come from others: when just one phone is being carried and something moves in just one place, the
two belong together. A dot of which no direction is known has a circle of doubt round the box
itself, as wide as its ring.

A phone that has the radar's page open can tell more: which way it goes and how many steps, by its
own compass. That gives a real path, once "Look round" has been done with such a phone, because
only then is it known which way the box faces. The circle grows by a tenth of the way, and shrinks
when the phone arrives as strongly as only beside the box.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from core.radio.motion_cloud import Cloud
from core.radio.motion_lines import Line
from core.radio.motion_map import OUTSIDE, RADIUS, Spot, angle_of, spot

STEP = .05                                 # of the picture's half width: the scale is a guess
DRIFT = .1                                 # of the way
GUESS = .3                                 # the doubt of a direction that a cloud gave
SURE = .45                                 # with less doubt than that its direction is known
NEAR_BOX = .3                              # doubt of a phone that is right beside the box
WALKS_S = 4.0                              # after its last step it is still on its way
STEPS_MAX = 5                              # in one message: two a second come at most
QUICK = .35                                # how much of a new distance is taken over in a second


@dataclass
class Dot:
    """Where one phone is, as far as anybody knows."""
    x: float = 0.0
    y: float = 0.0
    doubt: float = OUTSIDE
    walked: float = -1e9                   # steady seconds: its last step
    talks: float = -1e9                    # ... and the last message of its page
    moves: bool = False

    @property
    def known(self) -> bool:
        return self.doubt <= SURE and bool(self.x or self.y)   # (0, 0): only how far, not where


class Dots:
    def __init__(self) -> None:
        self.all: Dict[str, Dot] = {}

    def second(self, phones: Sequence[Line], clouds: Sequence[Cloud], looked: bool, at: float
               ) -> None:
        """Once a second. ``looked``: are directions known at all?"""
        here = {x.key for x in phones}
        self.all = {k: d for k, d in self.all.items() if k in here}
        carried = [x for x in phones if x.carried() or self._walks(x.key, at)]
        for x in phones:
            dot = self.all.setdefault(x.key, Dot())
            dot.moves = x in carried
            if x.ring is None or self._walks(x.key, at):
                continue
            ring = RADIUS[x.ring]
            if dot.moves and looked and len(carried) == 1 and len(clouds) == 1:
                to = spot(angle_of(clouds[0].x, clouds[0].y), ring)
                part = QUICK if dot.known else 1.0
                dot.x, dot.y = dot.x + part * (to[0] - dot.x), dot.y + part * (to[1] - dot.y)
                dot.doubt = GUESS
            elif not dot.known:
                dot.x, dot.y, dot.doubt = 0.0, 0.0, ring   # somewhere on this circle
            elif dot.moves:                                # it goes on, nobody knows where to
                dot.doubt = min(OUTSIDE, dot.doubt + .03)
                far = math.hypot(dot.x, dot.y) or 1.0
                r = far + QUICK * (ring - far)
                dot.x, dot.y = dot.x * r / far, dot.y * r / far

    def _walks(self, key: str, at: float) -> bool:
        dot = self.all.get(key)
        return dot is not None and at - dot.walked < WALKS_S

    def step(self, line: Line, deg: float, steps: int, north: Optional[float], at: float) -> None:
        """Its page says: so many steps in this direction of the compass."""
        dot = self.all.setdefault(line.key, Dot())
        dot.talks = at
        if steps <= 0:
            return
        dot.walked, dot.moves = at, True
        if north is None:                                  # which way does the box face?
            return
        way = STEP * min(steps, STEPS_MAX)
        dx, dy = spot((deg - north) % 360, way)
        dot.x, dot.y = dot.x + dx, dot.y + dy
        dot.doubt = min(OUTSIDE, dot.doubt + DRIFT * way)
        far = math.hypot(dot.x, dot.y)
        if line.ring == 1 and dot.doubt > NEAR_BOX:        # so strong only beside the box
            dot.doubt = NEAR_BOX
            if far > RADIUS[1]:
                dot.x, dot.y, far = dot.x * RADIUS[1] / far, dot.y * RADIUS[1] / far, RADIUS[1]
        if far > 1:
            dot.x, dot.y = dot.x / far, dot.y / far

    def forget(self) -> None:
        """The box was moved."""
        self.all.clear()

    def helps(self, at: float) -> bool:
        """Does a phone tell its way now?"""
        return any(at - d.talks < 10 for d in self.all.values())

    def spots(self, spots: Mapping[str, Spot], row_of: Callable[[str], str] = str) -> Dict[str, Spot]:
        """The places of the picture, with the phones where they are now. ``row_of``: key of a line -> its
        device; a phone may have two addresses."""
        return {**spots, **{row_of(k): Spot(round(d.x, 3), round(d.y, 3), True)
                            for k, d in self.all.items() if d.known and row_of(k) in spots}}

    def moving(self) -> List[Tuple[str, float, float, float]]:
        return [(k, round(d.x, 3), round(d.y, 3), round(d.doubt, 2))
                for k, d in self.all.items() if d.moves]


__all__ = ["Dot", "Dots"]
