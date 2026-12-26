# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An invented place for the movement radar: a room, a flat or an office with devices and people who
walk about in it, and what the board would say about everybody's waves there.

What is real: the calm seconds (``CALM``) and how strong a walk between box and router shows
(10 to 102, in the middle 34), both measured with the real board on 26 December 2026.
What is invented: everything else. That a body disturbs a line the more the shorter the way over it
is (``REACH``), that it also stirs all lines of its room a little, by reflections (``ROOM``), how
often a device answers, how much a body behind the box takes away. So a test with this place shows
that the logic holds together, never how well the radar works in a real room.
"""
from __future__ import annotations

import base64
import math
import random
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

CALM = [10, 9, 12, 5, 3, 7, 9, 8, 10, 9, 9, 12, 9, 8, 2, 8, 9, 2, 10, 2, 18, 13, 8, 9, 12, 9, 6, 3,
        8, 8, 4, 6, 4, 6, 7, 8, 0, 8, 10, 11, 10, 8, 5, 6, 7, 6, 7, 4, 10, 8, 7, 8, 4, 7, 6, 10, 9,
        6, 3, 0, 0, 7, 6, 7, 6, 2, 2, 5]
WALK, REACH = 85.0, .45                    # score on the line itself; metres of longer way
ROOM, ROOM_REACH = 14.0, 2.5               # the same by reflections, and metres
SHADOW = 9.0                               # dB that the body of who carries the box takes away
BURST = 1 / 1200                           # a second in which something else disturbs one line


@dataclass
class Person:
    """Walks to and fro between points; stands still while ``rest`` is above 0."""
    way: List[Tuple[float, float]]
    speed: float = 1.0                     # metres a second
    x: float = 0.0
    y: float = 0.0
    phone: str = ""                        # the address of the phone he carries
    rest: float = 0.0
    _next: int = 0

    def __post_init__(self) -> None:
        self.x, self.y = self.way[0]

    @property
    def moving(self) -> bool:
        return self.rest <= 0 and len(self.way) > 1

    def go(self, seconds: float) -> None:
        self.rest -= seconds if self.rest > 0 else 0
        if not self.moving:
            return
        to = self.way[self._next % len(self.way)]
        far, step = math.dist((self.x, self.y), to), self.speed * seconds
        if far <= step:
            (self.x, self.y), self._next = to, self._next + 1
        else:
            self.x += (to[0] - self.x) * step / far
            self.y += (to[1] - self.y) * step / far


@dataclass
class Place:
    """The box stands at (0, 0) and faces up. Positions are metres."""
    spots: Dict[str, Tuple[float, float]] = field(default_factory=dict)
    people: List[Person] = field(default_factory=list)
    seed: int = 7
    facing: float = 0.0                    # degrees that the box is turned ...
    held: bool = False                     # ... by somebody who holds it at his chest
    bursts: bool = True

    def __post_init__(self) -> None:
        self.random = random.Random(self.seed)
        self._calm: Dict[str, float] = {}
        self._second = -1

    def spot(self, mac: str) -> Tuple[float, float]:
        """Where it stands; a place of its own for everybody who has none yet."""
        if mac not in self.spots:
            n = zlib.crc32(mac.encode())
            angle, far = math.radians(n % 360), 2 + n // 360 % 40 / 10
            self.spots[mac] = (far * math.sin(angle), far * math.cos(angle))
        return next(((p.x, p.y) for p in self.people if p.phone == mac), self.spots[mac])

    def go(self, seconds: float) -> None:
        for p in self.people:
            p.go(seconds)

    def score(self, mac: str, now: float, weak: float = 1.0) -> int:
        """What the board says of this device's waves in the last second."""
        if int(now) != self._second:               # its window is one second long
            self._second, self._calm = int(now), {}
        if mac not in self._calm:
            burst = self.random.uniform(20, 80) if self.bursts and self.random.random() < BURST \
                else 0
            self._calm[mac] = self.random.choice(CALM) * weak + burst
        d, moved = self.spot(mac), 0.0
        far = max(.3, math.hypot(*d))
        lively = .4 + (zlib.crc32(mac[::-1].encode()) % 100) / 100     # lines differ
        for p in self.people:
            if not p.moving:
                continue
            here = math.hypot(p.x, p.y)
            longer = here + math.dist((p.x, p.y), d) - far
            on = WALK * math.exp(-longer / REACH) + ROOM * math.exp(-min(
                here, math.dist((p.x, p.y), d)) / ROOM_REACH)
            moved = math.hypot(moved, on * lively * p.speed)
        if any(p.phone == mac and p.moving for p in self.people):
            moved = math.hypot(moved, 90)          # who is carried changes his own waves
        wave = moved * self.random.uniform(.6, 1.4) if moved else 0.0
        return max(0, min(1000, round(math.hypot(self._calm[mac], wave)
                                      + self.random.uniform(-1, 1))))

    def shift(self, mac: str) -> float:
        """dB beside its usual strength: by a body on the line, and by the one who holds the
        box."""
        d, out = self.spot(mac), 0.0
        far = max(.3, math.hypot(*d))
        for p in self.people:
            if p.moving and p.phone != mac:
                longer = math.hypot(p.x, p.y) + math.dist((p.x, p.y), d) - far
                out -= 6 * math.exp(-longer / .2) * self.random.random()
        if any(p.phone == mac for p in self.people):       # nearer and farther, as it is carried
            out += -25 * math.log10(max(.5, far) / 3)
        if self.held:
            away = math.radians(math.degrees(math.atan2(*d)) - self.facing)
            out -= SHADOW * ((1 - math.cos(away)) / 2) ** 1.5
        return out

    def shape(self, mac: str, score: int) -> str:
        """The strengths of the 52 carriers, as the board sends them."""
        r = random.Random(zlib.crc32(mac.encode()))
        a, b, c = r.uniform(.1, .4), r.uniform(3, 9), r.uniform(0, 6)
        now = self.random.gauss(0, score / 250)
        out = bytes(max(0, min(255, round(90 * (1 + a * math.sin(i / b + c)
                                                + now * math.sin(i / 7 + c))
                                          + self.random.gauss(0, 2)))) for i in range(52))
        return base64.b64encode(out).decode()


def walker(*way: Tuple[float, float], **more) -> Person:
    return Person(list(way), **more)


def pacer(place: Place, near: str = "", phone: str = "", speed: float = 1.0) -> Optional[Person]:
    """Somebody who walks to and fro across the line of this device."""
    x, y = place.spot(near)
    far = math.hypot(x, y) or 1.0
    ux, uy, mid = x / far, y / far, .6 * far
    side = .8
    p = walker((mid * ux - side * uy, mid * uy + side * ux),
               (mid * ux + side * uy, mid * uy - side * ux), speed=speed, phone=phone)
    place.people.append(p)
    return p


__all__ = ["CALM", "Person", "Place", "pacer", "walker"]
