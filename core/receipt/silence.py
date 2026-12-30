# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""When did a device fall silent?

Only a device that was answering, was then asked again and again, and gave nothing back, fell
silent. One that nobody asked any more did not. One that lets nearly everything drop from the
start (a computer behind a firewall answers one question in thousands) never did either.
"""
from __future__ import annotations

from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

ASKED, LASTED = 20, 20                      # at least so many questions, over so many seconds
ONE_IN = 10                                 # "was answering": at least one packet back for so many
BEFORE, AFTER = 60, 119                     # the seconds of the picture around the last answer
TAIL = 15                                   # and so many after it answered again

Row = Tuple[int, int, int]                  # second, asked, heard


class Silence:
    """Of one device, from its first answer on: feed it every second in which it was asked or
    heard, in their order."""

    __slots__ = ("_rows", "_last", "_first", "_until", "_asked", "_best")

    def __init__(self) -> None:
        self._rows: Deque[Row] = deque()    # from a minute before the last answer on
        self._last: Optional[int] = None    # the second of the last answer
        self._first = self._until = 0       # of the questions since then: the first, the last
        self._asked = 0                     # ... and how many
        self._best: Optional[Dict[str, Any]] = None

    def add(self, second: int, asked: int, heard: int) -> None:
        row = (second, asked, heard)
        if heard:
            self._keep(second)
        best = self._best
        if best and best["back"] and second <= best["from"] + min(AFTER, best["seconds"] + TAIL):
            best["rows"].append(row)
        if heard:
            self._last, self._asked = second, 0
            self._rows.append(row)
            while self._rows[0][0] < second - BEFORE:
                self._rows.popleft()
        elif asked and self._last is not None:
            if not self._asked:
                self._first = second
            self._asked, self._until = self._asked + asked, second
            if second <= self._last + AFTER:
                self._rows.append(row)

    def _keep(self, back: Optional[int] = None) -> None:
        """The time since the last answer, if it was a silence and the longest so far."""
        if self._last is None or self._asked < ASKED or self._until - self._first < LASTED:
            return
        before = [r for r in self._rows if r[0] <= self._last]
        asked, heard = sum(r[1] for r in before), sum(r[2] for r in before)
        seconds = (self._until if back is None else back) - self._last
        if heard * ONE_IN < asked or (self._best and self._best["seconds"] >= seconds):
            return
        self._best = {"from": self._last, "seconds": seconds, "back": back is not None,
                      "asked": self._asked, "before": asked, "rows": list(self._rows)}

    def worst(self) -> Optional[Dict[str, Any]]:
        """The longest silence: ``from`` (a second), ``seconds``, ``back``, ``asked``, ``before``
        and ``points`` (seconds counted from the last answer); None without one."""
        self._keep()
        if self._best is None:
            return None
        found = {k: v for k, v in self._best.items() if k != "rows"}
        points: List[List[int]] = [[s - found["from"], a, h] for s, a, h in self._best["rows"]]
        return {**found, "points": points}
