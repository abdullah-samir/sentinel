# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The extra ears in the signal chain: small boards in other rooms, that hear the same devices.

What the front learns of a line belongs to the chip that hears it: its gains, its noise, the picture
that the way from the device to this very place gives. So each ear has a front of its own, and a
part of its own that finds out whose the receipts without a name are. From there on all lines are
alike, and the others look at all of them together.

**The same receipt at several ears.** It leaves the device once, and all ears that hear it write the
same moment of the access point's clock beside it (``motion_many.RouterClock`` brings that into the
time of the waves). An ear knows the names of only some of the receipts, those whose question it
could read. But as soon as one ear knows whose a receipt is, all of them know it (:class:`Moments`).
"""
from __future__ import annotations

from collections import deque
from typing import Any, Callable, Container, Deque, Dict, List, Mapping, Sequence, Tuple

from core.radio.signals.front import Front
from core.radio.signals.rows import Row
from core.radio.signals.whose import Whose

SAME_S = .0001                             # two receipts never follow each other so closely, and
#                                            two ears agree within some millionths of a second
OLD_S = 5.0                                # a packet that is later than this helps nobody


class Moments:
    """When a receipt was heard, and whose it is, for all ears together."""

    def __init__(self) -> None:
        self._at: Dict[int, List[Tuple[float, str]]] = {}
        self._line: Deque[Tuple[float, int]] = deque()             # in the order in which they came
        self.helped = 0                                            # waves that got a name by this

    def add(self, t: float, device: str) -> None:
        slot = int(t / SAME_S)
        there = self._at.setdefault(slot, [])
        if (t, device) not in there:
            there.append((t, device))
            self._line.append((t, slot))
        while self._line and self._line[0][0] < t - OLD_S:
            self._at.pop(self._line.popleft()[1], None)

    def who(self, t: float) -> str:
        """"": nobody knows, or two ears say different things."""
        slot = int(t / SAME_S)
        names = {device for s in (slot - 1, slot, slot + 1) for at, device in self._at.get(s, ())
                 if abs(at - t) < SAME_S}
        return names.pop() if len(names) == 1 else ""


class Ear:
    """One of them. Inside, its lines go by the plain keys of the devices; outside, the letter of
    the ear stands before them. ``number``: what it is called in the book of the ears, and on the
    shelf, because its letter may be given to another one some day."""

    def __init__(self, letter: str, number: str, ident: Callable[[str], str],
                 wave: Callable[[str], float], moments: Moments) -> None:
        self.letter, self.number = letter, number
        self.front = Front(ident, wave, f"ear {number}")
        self.whose = Whose(lambda key: ident(letter + key), moments)
        self._tidies = bool(ord(letter) % 2)                       # not all ears in the same look

    def hear(self, rows: Sequence[Row], now: float, lines: Mapping[str, Mapping[str, Any]],
             aside: Container[str]) -> List[Row]:
        """Its waves in, those with an owner out. ``lines``, ``aside``: by the plain keys."""
        self.whose.who, self.whose.aside = lines, aside
        self._tidies = not self._tidies
        rows = self.whose.sort([r._replace(line=r.line[1:]) for r in rows], now,
                               self.front.gains.believed, self._tidies)
        self.whose.leave()                                         # whom it cannot name is no line
        return [r._replace(line=self.letter + r.line) for r in rows]


__all__ = ["Ear", "Moments"]
