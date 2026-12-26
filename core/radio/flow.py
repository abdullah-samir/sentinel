# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A picture that moves: one value for each tenth of a second, the newest first.

A flow is only ever added to at the front. So whoever has seen it up to slot ``n`` needs nothing
but the new rows, and a page that opens in the middle gets it whole. What was told once never
changes: a second value for the same slot goes into the next one.

The slots are counted by the steady clock, which the board does not know: its lines come a bit
early or late, now and then two in one slot.
"""
from __future__ import annotations

import math
from collections import deque
from typing import Any, Callable, Deque, Dict, Optional

MS = 100                                   # length of a slot
_SLACK = .15                               # seconds by which a line may come late


def slot(at: float) -> int:
    return math.floor(at * 1000 / MS + 1e-6)


class Flow:
    def __init__(self, keep: int, nothing: Any, both: Callable[[Any, Any], Any]) -> None:
        """``nothing``: what stands where nobody listened. ``both(a, b)``: one value for two."""
        self._nothing, self._both = nothing, both
        self._rows: Deque[Any] = deque(maxlen=keep)
        self._late: Any = None                 # came when its slot had been told already
        self._shown: Optional[Dict[str, Any]] = None
        self.n: Optional[int] = None           # number of the newest slot

    def begin(self, at: float) -> None:
        """Somebody looks from now on. What is there already stays."""
        if self.n is None:
            self.n = slot(at) - 1

    def add(self, value: Any, at: float, lasted: float, before: Any = None) -> None:
        """``value`` was measured in the ``lasted`` seconds before ``at``. ``before``: what the
        older slots of that time get, when it is not the same."""
        newest = slot(at)
        self.begin(at)
        if newest <= self.n:
            self._late = value if self._late is None else self._both(self._late, value)
            return
        first = min(newest, max(self.n + 1, slot(at - lasted - _SLACK) + 1))
        self._extend(first - 1, self._nothing)
        self._extend(newest - 1, value if before is None else before)
        self._extend(newest, value)

    def skip(self, at: float) -> None:
        """Nobody has listened up to ``at``."""
        self.begin(at)
        self._extend(slot(at - _SLACK), self._nothing)

    def _extend(self, to: int, value: Any) -> None:
        new = min(to - self.n, self._rows.maxlen or 0)
        if new <= 0:
            return
        self.n, self._shown = to, None
        if self._late is not None:
            first = self._late if value == self._nothing else self._both(self._late, value)
            self._rows.appendleft(first)
            self._late, new = None, new - 1
        self._rows.extendleft([value] * new)

    def shown(self) -> Dict[str, Any]:
        """As it stands in a pulse. Never changed afterwards: other threads read it."""
        if self._shown is None:
            self._shown = {"n": self.n or 0, "ms": MS, "rows": list(self._rows)}
        return self._shown


def newer(now: Dict[str, Any], had: Any) -> Dict[str, Any]:
    """What somebody who has seen ``had`` still needs of ``now``: the new rows, or all of them
    when the two do not follow each other."""
    if isinstance(had, dict) and had.get("ms") == now["ms"] and type(had.get("n")) is int:
        new = now["n"] - had["n"]
        if 0 <= new < len(now["rows"]) >= len(had["rows"]):
            return {**now, "rows": now["rows"][:new]}
    return now
