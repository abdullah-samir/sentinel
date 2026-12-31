# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One invented room that several ears hear: the box, and extra ones at other places of it.

    many = Many(place, {"b": (4.0, 3.0, 1.0)})
    many.rows(60)                          # rows of the box, "d1", and of the ear, "bd1"
    many.who()                             # ... and what the chain is told of the lines

Every device sends once, so all ears hear a receipt at the same moment; each has a chip of its own,
with its own noise and its own faults, and misses some. ``named``: the share of the receipts whose
question an ear could read, the others come without a name (``access`` is their access point)."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Dict, Iterable, List, Mapping, Tuple

import numpy as np

from core.radio.signals.pipe import Row
from tests.radio.simwaves import Chip, Place, Point

ONE_S = .0003                              # so long at least from one receipt to the next
NUMBER = {letter: str(100 + i) for i, letter in enumerate("bcdefghi")}     # in the book of the ears


class Own(Chip):
    """Two places with one seed draw the same chances. Two chips do not have the same noise."""

    def measure(self, h, sent, random, loud=None):
        mine = np.random.default_rng([self.seed, 31, int(random.integers(1 << 30))])
        return super().measure(h, sent, mine, loud)


@dataclass
class Many:
    place: Place
    ears: Mapping[str, Point]
    named: Dict[str, float] = field(default_factory=dict)          # letter -> share, else all
    access: str = "router"
    lost: float = .04

    def __post_init__(self) -> None:
        self.places = {"": replace(self.place, chip=Own(seed=self.place.seed * 10))}
        for n, (letter, at) in enumerate(self.ears.items(), 1):
            chip = Own(seed=self.place.seed * 10 + n)
            self.places[letter] = replace(self.place, box=at, chip=chip)
        self.truth: Dict[Tuple[str, float], str] = {}              # (ear, moment) -> device

    def who(self, only: Iterable[str] = ()) -> Dict[str, dict]:
        out = {}
        for letter in only or self.places:
            for key in self.place.devices:
                kind = "router" if key == "router" else "fixed"
                out[letter + key] = {"kind": kind, "point": kind == "router", "id": f"id-{key}",
                                     "at": "" if kind == "router" else self.access}
                if letter:
                    out[letter + key].update(id=f"id-{key}/{NUMBER[letter]}", ear=NUMBER[letter])
        return out

    def rows(self, seconds: float, start: float = 0.0, only: Iterable[str] = ()) -> List[Row]:
        out: List[Row] = []
        for letter in only or self.places:
            luck = np.random.default_rng([self.place.seed, 13, ord(letter or "a"), int(start * 10)])
            before = -1.0
            for r in self.places[letter].rows(seconds, start):
                if r.t - before < ONE_S:                           # there is only one air
                    continue
                before = r.t
                if letter and luck.random() < self.lost:
                    continue
                self.truth[letter, r.t] = r.line
                if r.how == "d" and luck.random() >= self.named.get(letter, 1.0):
                    r = r._replace(line=self.access, how="n")
                out.append(r._replace(line=letter + r.line))
        return sorted(out, key=lambda r: r.t)


def looks(chain, rows: List[Row], end: float, begin: float = 0.0):
    """Two looks a second, as the process does: ``(now, answer)``."""
    i, now = 0, begin
    while now < end:
        now, j = now + .5, i
        while j < len(rows) and rows[j].t < now:
            j += 1
        yield now, chain.look(rows[i:j], now)
        i = j


__all__ = ["Many", "NUMBER", "Own", "looks"]
