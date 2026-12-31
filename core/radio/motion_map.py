# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: where the devices stand on the picture, without anybody drawing it.

The box is the middle, (0, 0). ``x`` goes to the right and ``y`` to where the box faces, from -1
to 1; angles are degrees, clockwise from the front. How far out a device stands is only its
strength, in three rings; it is never a distance. Its direction is known in one of two ways:
somebody has turned round with the box ("Look round", ``motion_round.py``), or has dragged it to
its place. Else nobody knows it:

* as long as no direction is known, lines that are often restless in the same second stand beside
  each other, and so do devices of the same room. A movement then does not jump about in the
  picture, but the picture says nothing about left and right;
* once some are known, all others stand on the outer edge.

A device of several lines is one point. It stands where the first of its entries does of which that is
known, and as near as the nearest of its lines (``motion_one.Whole``).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union

from core.radio import files
from core.radio.motion_lines import Line

if TYPE_CHECKING:
    from core.radio.motion_one import Whole

RADIUS = {1: .4, 2: .66, 3: .92}
OUTSIDE = 1.0
TOLD_FROM = 6                              # so often restless, and its neighbours mean something
ORDER_EVERY = 30.0                         # seconds between two looks at the order
RING_MAX = 24                              # so many are put in order, the others follow
PLACES_MAX = 60                            # of a file
AWAY_S = 600.0                             # so long the place of somebody who has left stays free
MOVED_DB, MOVED_S = 10, 60                 # the box was moved: so far off, for so long


class Spot(NamedTuple):
    x: float
    y: float
    known: bool                            # is its direction known?


@dataclass
class Directions:
    """What somebody has shown. Gone when the box is moved."""
    angles: Dict[str, float] = field(default_factory=dict)       # by Line.ident
    hand: Dict[str, Tuple[float, float]] = field(default_factory=dict)
    looked: bool = False                   # somebody has turned round with the box

    @property
    def any(self) -> bool:
        return bool(self.angles or self.hand)

    def without_strangers(self) -> "Directions":
        """For the next run: nobody can find a light of the last one again."""
        def ours(table: dict) -> dict:
            return {k: v for k, v in table.items() if not is_stranger(k)}
        return Directions(ours(self.angles), ours(self.hand), self.looked)

    def of(self, x: Union[Line, "Whole"]) -> Optional[Tuple[float, float]]:
        """Where this device stands, None when its direction is not known."""
        if not self.any:
            return None
        for k in x.idents:
            if k in self.hand:
                return self.hand[k]
        for k in x.idents:
            if k in self.angles:
                return spot(self.angles[k], RADIUS.get(x.ring or 3, .92))
        return None


def is_stranger(ident: str) -> bool:
    """Is this ``Line.ident`` that of a light? All others are addresses."""
    return ident[:1] in ("n", "x")


def point(x: Any, y: Any) -> Optional[Tuple[float, float]]:
    """A place on the picture that came from outside, None when it is none."""
    x, y = files.number(x, math.nan), files.number(y, math.nan)
    if not (math.isfinite(x) and math.isfinite(y)) or math.hypot(x, y) < .05:
        return None
    far = max(1.0, math.hypot(x, y))
    return round(x / far, 3), round(y / far, 3)


def spot(angle: float, radius: float) -> Tuple[float, float]:
    return (round(radius * math.sin(math.radians(angle)), 3),
            round(radius * math.cos(math.radians(angle)), 3))


def angle_of(x: float, y: float) -> float:
    return math.degrees(math.atan2(x, y)) % 360


def apart(a: float, b: float) -> float:
    """Degrees between two directions, 0 to 180."""
    return abs(math.remainder(a - b, 360))


class Together:
    """Which lines are restless in the same seconds? They are neighbours, wherever that is."""

    def __init__(self) -> None:
        self._alone: Dict[str, float] = {}
        self._both: Dict[Tuple[str, str], float] = {}
        self.order: List[str] = []                     # round the picture, also who has just left
        self._heard: Dict[str, float] = {}             # when he was there last
        self._due = -1e9

    def written(self) -> Dict[str, Any]:
        """For the card. A light has another key the next time, so only its place is kept: ""."""
        return {"alone": {k: n for k, n in self._alone.items() if not is_stranger(k)},
                "both": [[a, b, n] for (a, b), n in self._both.items()
                         if not is_stranger(a) and not is_stranger(b)],
                "order": ["" if is_stranger(k) else k for k in self.order]}

    @classmethod
    def read(cls, said: Any) -> "Together":
        """Whatever the file held; what makes no sense is left out."""
        out, said = cls(), said if isinstance(said, dict) else {}
        alone, both, order = (said.get(k) for k in ("alone", "both", "order"))
        for k, n in alone.items() if isinstance(alone, dict) else ():
            if files.number(n, 0) > 0:
                out._alone[k] = float(n)
        for row in both if isinstance(both, list) else ():
            if isinstance(row, list) and len(row) == 3 and files.number(row[2], 0) > 0 \
                    and all(isinstance(k, str) and k in out._alone for k in row[:2]):
                out._both[min(row[:2]), max(row[:2])] = float(row[2])
        order = [k for k in order if isinstance(k, str)] if isinstance(order, list) else []
        out.order = list(dict.fromkeys(k or f"x-{i}" for i, k in enumerate(order[:PLACES_MAX])))
        return out

    def second(self, restless: Sequence[str]) -> None:
        for i, a in enumerate(restless):
            self._alone[a] = self._alone.get(a, 0.0) + 1
            for b in restless[i + 1:]:
                pair = (min(a, b), max(a, b))
                self._both[pair] = self._both.get(pair, 0.0) + 1

    def forget(self, key: str) -> None:
        self._alone.pop(key, None)
        self._both = {p: n for p, n in self._both.items() if key not in p}

    def near(self, a: str, b: str) -> float:
        """0 to 1: how often the one that was restless less was so together with the other."""
        least = min(self._alone.get(a, 0.0), self._alone.get(b, 0.0))
        return self._both.get((min(a, b), max(a, b)), 0.0) / least if least >= TOLD_FROM else 0.0

    @property
    def told(self) -> bool:
        """Does the order say anything yet?"""
        return any(self.near(a, b) for a, b in zip(self.order, self.order[1:]))

    def around(self, keys: Sequence[str], rooms: Mapping[str, str], at: float) -> List[str]:
        """An order round the picture with all these keys in it. A picture that rearranges itself all
        the time tells nothing. So whoever has left keeps his place for some minutes, a light that is
        new takes that of one that has left (each restart of the board makes all of them new), and the
        order changes only when another one is clearly better."""
        self._heard.update(dict.fromkeys(keys, at))
        self.order = [k for k in self.order if at - self._heard.setdefault(k, at) < AWAY_S]
        here, known = set(keys), set(self.order)
        free = [i for i, k in enumerate(self.order) if is_stranger(k) and k not in here]
        for k in keys:
            if k not in known and is_stranger(k) and free:
                self.order[free.pop(0)] = k
            elif k not in known:
                self.order.append(k)
        self._heard = {k: self._heard[k] for k in self.order}
        if at >= self._due:
            self._due = at + ORDER_EVERY
            better = self._improved(self.order[:RING_MAX], rooms) + self.order[RING_MAX:]
            if self._cost(better, rooms) < .9 * self._cost(self.order, rooms):
                self.order = better
        return self.order

    def _tie(self, a: str, b: str, rooms: Mapping[str, str]) -> float:
        same = rooms.get(a) and rooms.get(a) == rooms.get(b)
        return max(self.near(a, b), .8 if same else 0.0)

    def _cost(self, order: Sequence[str], rooms: Mapping[str, str]) -> float:
        n = min(len(order), RING_MAX)
        return sum(self._tie(order[i], order[j], rooms) * min(j - i, n - j + i)
                   for i in range(n) for j in range(i + 1, n))

    def _improved(self, order: Sequence[str], rooms: Mapping[str, str]) -> List[str]:
        """Turn pieces of the ring round as long as that helps."""
        order, n = list(order), len(order)
        ties = {(a, b): self._tie(a, b, rooms) for a in order for b in order if a != b}
        if not any(ties.values()):
            return order

        def cost(row: List[str]) -> float:
            return sum(ties[row[i], row[j]] * min(j - i, n - j + i)
                       for i in range(n) for j in range(i + 1, n) if ties[row[i], row[j]])
        best = cost(order)
        for _ in range(4):                                 # this must stay quick
            before = best
            for i in range(n - 1):
                for j in range(i + 1, n):
                    new = order[:i] + order[i:j + 1][::-1] + order[j + 1:]
                    c = cost(new)
                    if c < best - 1e-9:
                        order, best = new, c
            if best >= before - 1e-9:
                break
        return order


def places(lines: Sequence[Union[Line, "Whole"]], shown: Directions, together: Together, at: float
           ) -> Dict[str, Spot]:
    """``{key: Spot}`` for everybody on the picture, one for each device."""
    out: Dict[str, Spot] = {}
    unknown = []
    for x in lines:
        where = shown.of(x)
        if where is None:
            unknown.append(x)
        else:
            out[x.key] = Spot(*where, True)
    order = together.around([x.key for x in unknown], {x.key: x.room for x in unknown if x.room},
                            at)
    ring, known = {x.key: x.ring for x in unknown}, bool(out) and shown.any
    for i, key in enumerate(order):
        if key in ring:                                # else he has left: his place is empty
            radius = OUTSIDE if known else RADIUS.get(ring[key] or 3, .92)
            out[key] = Spot(*spot(360 * i / len(order), radius), False)
    return out


class Moved:
    """Was the box put somewhere else? Then many devices arrive with quite another strength than
    in the minutes before, and what was known of directions is wrong."""

    def __init__(self) -> None:
        self.seconds = 0

    def second(self, lines: Sequence[Line], row_of: Callable[[str], str] = str) -> bool:
        """Once a second. True when it has just been found out. ``row_of``: key of a line -> its device. A device
        has changed when at least half of its lines have: a router that changes its power is one, not three."""
        far: Dict[str, List[bool]] = {}
        for x in lines:
            if x.kind != "phone" and x.on and x.rssi is not None and x.fit.rssi is not None and x.share is not None:
                far.setdefault(row_of(x.key), []).append(abs(x.rssi - x.fit.rssi) >= MOVED_DB)
        off = sum(2 * sum(d) >= len(d) for d in far.values())
        self.seconds = self.seconds + 1 if off and 2 * off >= len(far) else 0
        if self.seconds < MOVED_S:
            return False
        self.seconds = 0
        return True
