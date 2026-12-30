# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Somebody in rooms, for whatever is made of the loudness of the lines. The waves are left out: here
the lines are simply louder in the room that he is in::

    home = Home(lab)                       # Kitchen, Lab and Hall, each with some devices
    home.he("Kitchen"); lab.run(10)        # he walks about there; "" : nobody moves

The whole way, from waves made by physics, is in ``test_motion_rooms_whole.py``."""
from __future__ import annotations

import random
from typing import Dict, Optional

from core.radio.motion_rooms import Level
from tests.radio.simsignals import answer, line

ROOMS = ("Kitchen", "Lab", "Hall")


class Home:
    """Every device that stands somewhere belongs to one of the rooms, in turn."""

    def __init__(self, lab, rooms=ROOMS, clear: float = 12.0, seed: int = 3) -> None:
        self.lab, self.rooms, self.clear = lab, rooms, clear       # clear: dB louder in his room
        self.room: str = ""
        self._rng, self._of = random.Random(seed), {}
        self.part = lab.engine.parts["motion"]
        self.part.signals.levels, self.part.signals.shifts = self.levels, self.shifts
        lab.signals.says = self.says

    def stands(self, ident: str) -> str:
        return self._of.setdefault(ident, self.rooms[len(self._of) % len(self.rooms)])

    def he(self, room: str) -> "Home":
        self.room = room
        return self

    def _heard(self) -> dict:
        return {k: x for k, x in self.part.run.lines.all.items() if x.kind in ("router", "fixed")}

    def says(self, _lab) -> Optional[dict]:
        """The answer of the signal chain: movement while he is somewhere."""
        if self.part.run is None:
            return None
        return answer({k: line(60, .99) if self.room else line() for k in self._heard()})

    def levels(self, _lines) -> Dict[str, Level]:
        out = {}
        for x in self._heard().values():
            if x.counts:
                here = self.stands(x.ident) == self.room
                much = -40 + self.clear * here + self._rng.gauss(0, 2) if self.room else -58.0
                out[x.ident] = Level(much, -60.0, -36.0, 4.0)
        return out

    def shifts(self) -> Dict[str, dict]:
        """The same by the names of the page, as the pulse has it."""
        levels = self.levels(None)
        return {key: {"now": x.shift, "floor": x.floor, "usual": x.usual, "spread": x.spread,
                      "loud": None}
                for key, line_ in self._heard().items() if (x := levels.get(line_.ident))}

    # --- as somebody does it on the page ------------------------------------------------------
    def goes(self, room: str, seconds: float = 8.0) -> None:
        """He taps the room, goes in and walks about."""
        assert self.lab.ask("motion", "walk_in", room=room).ok
        self.he(room).lab.run(seconds)

    def walks(self, rounds: int = 3, seconds: float = 8.0) -> None:
        """The whole walk, without its end."""
        assert self.lab.ask("motion", "walk", rooms=list(self.rooms)).ok
        for _ in range(rounds):
            for room in self.rooms:
                self.goes(room, seconds)


__all__ = ["Home", "ROOMS"]
