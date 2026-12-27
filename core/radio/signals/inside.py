# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the chain has just seen and decided on one line, for a page that shows how it calculates.

Nothing is reckoned for this that the others have not reckoned anyway: it only collects their last
values in small numbers, and only for the one line that somebody looks at. Waves are written as
letters, 0 to 61 (``LETTERS``), because 52 numbers as text would be four times as long.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from core.radio.signals import movers, still
from core.radio.signals.front import Stream
from core.radio.signals.rows import CARRIERS, Row, waves

LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
WAVES = 6                                  # of the last half second
CLEAN = 6.0                                # sigmas: the first and the last letter
VALUES = 60                                # in one row of numbers


def letters(values: np.ndarray, low: float, high: float) -> str:
    """Each value as a letter: ``low`` is the first one, ``high`` the last."""
    at = np.clip((np.nan_to_num(values) - low) / (high - low), 0, 1) * (len(LETTERS) - 1)
    return "".join(LETTERS[int(i)] for i in np.rint(at))


def _numbers(values: Sequence[float], digits: int = 2) -> List[Optional[float]]:
    return [round(float(v), digits) if math.isfinite(v) else None for v in values][:VALUES]


def measured(rows: Sequence[Row]) -> List[List[str]]:
    """The last waves as the chip gave them, the newest first: strength beside the strongest
    carrier, and phase from -pi to pi."""
    if not rows:
        return []
    h = waves([r.iq for r in rows[-WAVES:]])[::-1]
    strong = np.abs(h)
    return [[letters(a, 0, max(float(a.max()), 1e-9)), letters(np.angle(b), -np.pi, np.pi)]
            for a, b in zip(strong, h)]


def cleaned(s: Stream) -> List[List[str]]:
    """The same after gain, phase and delay are taken out: strength and phase beside the still
    picture, in units of their own noise, -6 to 6."""
    return [[letters(x[:CARRIERS], -CLEAN, CLEAN), letters(x[CARRIERS:], -CLEAN, CLEAN)]
            for x in s.x[-WAVES:][::-1]]


def energy(line: Optional[movers._Line]) -> Optional[Dict[str, Any]]:
    """The movement of the last 1, 2.5 and 6 seconds against the limit of this line."""
    if line is None or line.seen is None:
        return None
    now = line.seen
    return {"ratio": round(now.ratio, 2), "usual": round(now.level, 2),
            "sigmas": [None if z is None else round(z, 1) for z in now.sigmas],
            "limit": movers.NEEDS, "going_on": round(line.usual.on_and_on, 1)}


def alike(line: Optional[movers._Line]) -> Optional[Dict[str, Any]]:
    """How alike two waves are, by the time between them. None: too few waves, or no movement."""
    if line is None or line.seen is None or line.seen.memory is None:
        return None
    memory = line.seen.memory
    speed = memory.speed()
    return {"ms": 1000 * movers.LAG_S, "values": _numbers(memory.alike),
            "half": .5, "speed": None if speed is None else round(speed, 1)}


def rhythm(who: still.Still, key: str, now: float) -> Optional[Dict[str, Any]]:
    """What swings on this line, rate by rate, and what all lines say together over time. The
    second one is what decides: from ``limit`` on somebody breathes."""
    ear = who._ears.get(key)
    look = ear.look if ear else None
    if look is None or now - look.at > 3 * still.LOOK_S:
        return None
    best = int(np.argmax(look.chance))
    return {"from": round(60 * float(still.GRID[still.FIRST]), 2), "step": round(60 * still.STEP, 4),
            "line": _numbers(look.chance, 1), "all": _numbers(who.evidence, 1),
            "limit": still.TELL, "seconds": round(len(look.y) / still.HZ),
            "peak": round(60 * float(still.GRID[still.FIRST + best]), 1)}


def inside(key: str, now: float, s: Optional[Stream], rows: Sequence[Row],
           moves: Optional[movers.Movers], breath: Optional[still.Still]) -> Dict[str, Any]:
    """One line, step by step. A step that has nothing to show yet is None or empty."""
    if s is None:
        return {"line": key, "rate": 0.0}
    line = moves._lines.get(key) if moves else None
    whole = moves.whole if moves else (0, 0.0)
    return {"line": key, "how": s.how, "rate": round(s.rate, 1), "lost": round(s.lost, 3),
            "seen_db": round(s.seen_db, 1), "learned": round(s.learned, 2),
            "good": round(s.good, 2),
            "measured": measured(rows), "clean": cleaned(s), "energy": energy(line),
            "alike": alike(line), "rhythm": rhythm(breath, key, now) if breath else None,
            "together": {"lines": whole[0], "sigmas": round(whole[1], 1),
                         "limit": movers.NEEDS_ALL}}


__all__ = ["LETTERS", "inside", "letters"]
