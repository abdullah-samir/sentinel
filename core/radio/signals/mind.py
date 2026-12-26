# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Puts together what the others found: who moves, who keeps still, how many at least.

``movers.py`` and ``still.py`` look at the same clean streams and hand in what they found in the shapes
below. Each says how sure he is, and by which chance noise alone would have looked like that. Here
the two become one answer that the radar can show, the lowest number of people that explains it, and
the wish for more waves from the lines on which something is going on.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from core.radio.signals.front import Stream


# --- what the two hand in ---------------------------------------------------------------
@dataclass
class Moving:
    """One line, by ``movers.py``."""
    move: int = 0                          # 0 to 99: how much moves
    sure: float = 0.0                      # 0 to 1: that something moves at all
    chance: float = 1.0                    # by which chance noise alone looks like this or more
    speed: Optional[str] = None            # "slow", "walk", "quick"; None: too few waves for it
    machine: bool = False                  # something turns steadily


@dataclass
class Movement:
    """All lines, by ``movers.py``."""
    lines: Dict[str, Moving] = field(default_factory=dict)
    least: int = 0                         # so many move at the same time, at least
    sure: float = 0.0
    groups: List[List[str]] = field(default_factory=list)      # which lines belong to whom


@dataclass
class Breath:
    """Somebody who keeps still, by ``still.py``."""
    rate: float                            # breaths a minute
    sure: float
    lines: List[str]
    swing: List[float]                     # the measured movement of the last 20 s
    chance: float = 1.0


class Mind:
    def put(self, now: float, streams: Mapping[str, Stream], movement: Movement,
            breaths: Sequence[Breath]) -> Dict[str, Any]:
        """One answer, as the radar gets it."""
        lines = {}
        for key, s in streams.items():
            m = movement.lines.get(key, Moving())
            lines[key] = {"move": m.move, "sure": round(m.sure, 2), "speed": m.speed,
                          "machine": m.machine, "learned": round(s.learned, 2),
                          "good": round(s.good, 2), "rate": round(s.rate, 1)}
        least, why = self._least(movement, breaths)
        learned = [s.learned for s in streams.values() if s.rate]
        return {"at": round(now, 2), "lines": lines,
                "still": [{"rate": round(b.rate, 1), "sure": round(b.sure, 2), "lines": b.lines,
                           "swing": [round(x, 3) for x in b.swing]} for b in breaths],
                "movers": {"least": movement.least, "sure": round(movement.sure, 2),
                           "groups": movement.groups},
                "least": least, "why": why, "ask": [],
                "learned": round(max(learned, default=0.0), 2)}

    @staticmethod
    def _least(movement: Movement, breaths: Sequence[Breath]) -> Tuple[int, str]:
        """Who moves is not one of those who keep still."""
        still = len(breaths)
        if movement.least and still:
            return movement.least + still, "move+still"
        return (movement.least, "move") if movement.least else (still, "still" if still else "")


__all__ = ["Breath", "Mind", "Movement", "Moving"]
