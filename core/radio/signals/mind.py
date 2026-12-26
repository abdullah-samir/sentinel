# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Puts together what the others found: who moves, who keeps still, how many at least.

``movers.py`` and ``still.py`` look at the same clean streams and hand in what they found in the shapes
below. Each says how sure he is, and by which chance noise alone would have looked like that. Here
the two become one answer that the radar can show, the lowest number of people that explains it, and
the wish for more waves from the lines on which something is going on.

It also watches itself (:class:`Watch`): in calm times a chance of one in a hundred must come up in
one look of a hundred. Where it comes more often, that line is more restless than the theory
knows, and its chances are taken for less than they say, by as much as it was seen here.
"""
from __future__ import annotations

import importlib
import logging
import math
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from core.radio.signals.front import Front, Stream
from core.radio.signals.rows import Row

log = logging.getLogger("sentinel.radio")

PIECE = 120                                # looks of a line that are judged together: a minute
PIECES, PIECES_MIN = 60, 9                 # an hour is remembered; so many before it judges
WANTED = 1e-5                              # chance of a line above which nobody is sure of it
APART_S = 10.0                             # so long still while another one moves: two people
ASK_S = 5.0                                # a wish for more waves lasts so long
BEAMS, BEAM, CLOSER = 3, 60, 20            # lines at once; waves a second: moves; may breathe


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


# --- does chance keep its word? ---------------------------------------------------------
class Watch:
    """One line's chances over the last hour, against theory."""

    def __init__(self) -> None:
        self._now: List[float] = []
        self._pieces: Deque[Tuple[float, float]] = deque(maxlen=PIECES)
        self.keeps = 1.0                   # 1: as theory says. 0.5: 1 in 10,000 is 1 in 100 here

    def add(self, chance: float) -> None:
        self._now.append(-math.log10(max(chance, 1e-300)))
        if len(self._now) < PIECE:
            return
        last = sorted(self._now)
        self._pieces.append((last[int(.9 * PIECE)], last[int(.99 * PIECE)]))
        self._now = []
        if len(self._pieces) < PIECES_MIN:
            return
        # Somebody may have been there for most of the hour. The calmest third was calm if any was.
        calm = sorted(self._pieces)[:len(self._pieces) // 3]
        tenth = sum(p[0] for p in calm) / len(calm)               # by theory 1 ...
        rare = sum(p[1] for p in calm) / len(calm)                # ... and 2
        self.keeps = min(1.0, 1 / max(tenth, .1), 2 / max(rare, .1))

    def fair(self, chance: float) -> float:
        """The chance as it is here."""
        return chance ** self.keeps


# --- one answer -------------------------------------------------------------------------
class Mind:
    def __init__(self) -> None:
        self.watches: Dict[str, Watch] = {}
        self._moved: Dict[str, float] = {}                         # when each line moved last
        self._wishes: Dict[str, Tuple[int, float]] = {}            # rate, until when

    def put(self, now: float, streams: Mapping[str, Stream], movement: Movement,
            breaths: Sequence[Breath]) -> Dict[str, Any]:
        """One answer, as the radar gets it."""
        movement = self._doubted(streams, movement)
        lines = {}
        for key, s in streams.items():
            m = movement.lines.get(key, Moving())
            if m.sure > .5 and m.move and not m.machine:
                self._moved[key] = now
            lines[key] = {"move": m.move, "sure": round(m.sure, 2), "speed": m.speed,
                          "machine": m.machine, "learned": round(s.learned, 2),
                          "good": round(s.good, 2), "rate": round(s.rate, 1)}
        least, why = self._least(now, movement, breaths)
        learned = [s.learned for s in streams.values() if s.rate]
        return {"at": round(now, 2), "lines": lines,
                "still": [{"rate": round(b.rate, 1), "sure": round(b.sure, 2), "lines": b.lines,
                           "swing": [round(x, 3) for x in b.swing]} for b in breaths],
                "movers": {"least": movement.least, "sure": round(movement.sure, 2),
                           "groups": movement.groups},
                "least": least, "why": why, "ask": self._ask(now, streams, movement, breaths),
                "learned": round(max(learned, default=0.0), 2)}

    def _doubted(self, streams: Mapping[str, Stream], said: Movement) -> Movement:
        """What a line says that is restless in calm times, too, counts only when it is far more
        than that."""
        for key in [k for k in self.watches if k not in streams]:
            del self.watches[key]
        lines, doubted = dict(said.lines), set()
        for key, m in said.lines.items():
            if key not in streams or not streams[key].rate:
                continue
            watch = self.watches.setdefault(key, Watch())
            if not m.machine:
                watch.add(m.chance)
            fair = watch.fair(m.chance)
            if watch.keeps < 1 and m.sure > .5 and fair > WANTED:
                lines[key] = Moving(0, round(WANTED / (WANTED + fair), 3), fair)
                doubted.add(key)
        if not doubted:
            return said
        groups = [g for g in ([k for k in g if k not in doubted] for g in said.groups) if g]
        return Movement(lines, min(said.least, len(groups)), said.sure if groups else 0.0, groups)

    def _least(self, now: float, movement: Movement, breaths: Sequence[Breath]
               ) -> Tuple[int, str]:
        """The lowest number of people that explains it. A breath is measured over a minute. So who
        moves now may be he who sat there: only somebody whose lines have stayed still for a while,
        while others moved, is one more."""
        moves, still = movement.least, len(breaths)
        if not moves:
            return still, "still" if still else ""
        apart = [b for b in breaths
                 if all(now - self._moved.get(k, -1e9) > APART_S for k in b.lines)]
        if apart and moves:
            return moves + len(apart), "move+still"
        return (moves, "move") if moves >= still else (still, "still")

    def _ask(self, now: float, streams: Mapping[str, Stream], movement: Movement,
             breaths: Sequence[Breath]) -> List[Dict[str, Any]]:
        """More waves from the lines that see most of what goes on: many where something moves,
        because only they tell how quickly; some where somebody seems to breathe."""
        moving = sorted((k for k, m in movement.lines.items()
                         if m.sure > .5 and k in streams and not m.machine),
                        key=lambda k: -streams[k].good * (1 + movement.lines[k].move))
        for key in moving[:BEAMS]:
            self._wishes[key] = (BEAM, now + ASK_S)
        for key in {k for b in breaths for k in b.lines if k in streams}:
            if self._wishes.get(key, (0, 0.0))[1] <= now:
                self._wishes[key] = (CLOSER, now + ASK_S)
        self._wishes = {k: w for k, w in self._wishes.items() if w[1] > now and k in streams}
        best = sorted(self._wishes, key=lambda k: (-self._wishes[k][0], -self._wishes[k][1], k))
        beams = [k for k in best if self._wishes[k][0] == BEAM][:BEAMS]
        return [{"line": k, "rate": self._wishes[k][0]} for k in best
                if k in beams or self._wishes[k][0] != BEAM]


# --- all together -----------------------------------------------------------------------
class Chain:
    """Waves in, an answer out. A part that stumbles is left out for that look: the others go on."""

    def __init__(self) -> None:
        self.front, self.mind = Front(), Mind()
        self.movers, self.still = _part("movers", "Movers"), _part("still", "Still")
        self.lines: Dict[str, Dict[str, Any]] = {}
        self._told: set = set()

    def who(self, who: Any) -> None:
        """What the lines are; None instead: it is gone."""
        for key, what in who.items() if isinstance(who, dict) else ():
            if isinstance(what, dict):
                self.lines[key] = what
            else:
                self.lines.pop(key, None)
                self.front.forget(key)

    def look(self, rows: Iterable[Row], now: float) -> Dict[str, Any]:
        self._try("front", None, self.front.add, rows)
        streams = self._try("front", {}, self.front.streams, now)
        movement = self._try("movers", Movement(), self.movers.look, now, streams, self.lines) \
            if self.movers else Movement()
        breaths = self._try("still", [], self.still.look, now, streams, movement) \
            if self.still else []
        return self.mind.put(now, streams, movement, breaths)

    def _try(self, what: str, otherwise: Any, work: Any, *more: Any) -> Any:
        try:
            return work(*more)
        except Exception:                                          # noqa: BLE001
            if what not in self._told:                             # once is enough
                self._told.add(what)
                log.exception("radar: %s failed", what)
            return otherwise


def _part(file: str, name: str) -> Any:
    """``movers`` and ``still``: None when it is not there or does not work."""
    try:
        return getattr(importlib.import_module(f"core.radio.signals.{file}"), name)()
    except Exception:                                              # noqa: BLE001
        log.warning("radar: the part %s cannot be used", file, exc_info=True)
        return None


__all__ = ["Breath", "Chain", "Mind", "Movement", "Moving", "Watch"]
