# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The last ten minutes of the movement radar, second by second, for whoever opens its page now and
wants to look back, and a list of what happened since it was switched on. In memory only: it begins
empty with every run and goes with it.

A second is written as short as possible, because the page asks for all of them at once: one letter
for the state, one letter for how disturbed each line was (0 to 61, "-": not measured), and only
when there was one the cloud, the speed and the lines of who kept still."""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

KEPT = 600                                 # seconds
LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
STATES = {"still": "s", "moving": "m", "begins": "b", "unsure": "u", "paused": "p"}
MUCH, HOLE = "M", "-"
EVENTS, JOINED_S = 40, 4                   # so many are kept; a pause so short belongs to one
LINES, TREMBLES = 3, 1 / 3                 # lines that are named; the share at a line's limit


def letter(share: Optional[float]) -> str:
    return HOLE if share is None else LETTERS[round(61 * min(1.0, max(0.0, share)))]


@dataclass
class _Event:
    """One stretch of movement, from its first to its last second."""
    began: int
    last: int
    much: bool = False
    over: bool = False                     # somebody chose other lines, so it does not go on
    speeds: Counter = field(default_factory=Counter)
    lines: Counter = field(default_factory=Counter)        # how much each one trembled, summed

    def shown(self, now: int) -> Dict[str, Any]:
        return {"ago": now - self.began, "lasts": self.last - self.began + 1, "much": self.much,
                "on": now - self.last < JOINED_S and not self.over,
                "speed": self.speeds.most_common(1)[0][0] if self.speeds else None,
                "lines": [k for k, _ in self.lines.most_common(LINES)]}


class Past:
    def __init__(self) -> None:
        self._events: Deque[_Event] = deque(maxlen=EVENTS)
        self._rows: Deque[Tuple[str, Dict[str, str], tuple]] = deque(maxlen=KEPT)
        self._last: Optional[int] = None
        self.map = 0                       # so many times the devices stood elsewhere on the picture

    def second(self, at: int, now: str, much: bool, shares: Mapping[str, Optional[float]],
               clouds: Sequence[Mapping[str, float]] = (), speed: Optional[str] = None,
               still: Sequence[str] = ()) -> None:
        """What was shown in the second ``at``. One that nobody told stays a hole."""
        if self._last is not None and at <= self._last:
            return
        for _ in range(min(KEPT, at - self._last - 1) if self._last is not None else 0):
            self._rows.append((HOLE, {}, ()))
        self._last = at
        if now == "moving":
            self._moves(at, much, shares, speed)
        state = MUCH if now == "moving" and much else STATES.get(now, HOLE)
        spots = [[round(c[k], 2) for k in ("x", "y", "rx", "ry", "turn", "heat")] for c in clouds]
        more: tuple = (spots, speed, list(still)) if spots or speed or still else ()
        self._rows.append((state, {k: letter(v) for k, v in shares.items() if v is not None},
                           more))

    def _moves(self, at: int, much: bool, shares: Mapping[str, Optional[float]],
               speed: Optional[str]) -> None:
        if not self._events or self._events[-1].over or at - self._events[-1].last > JOINED_S:
            self._events.append(_Event(at, at))
        event = self._events[-1]
        event.last, event.much = at, event.much or much
        event.speeds.update([speed] if speed else [])
        event.lines.update({k: v for k, v in shares.items() if v is not None and v > TREMBLES})

    def cut(self) -> None:
        """From now on other lines count: what moves then is told apart from what moved before."""
        if self._events:
            self._events[-1].over = True

    def moved(self) -> None:
        """The devices stand elsewhere on the picture from now on. Which lines trembled is still
        true, but a cloud of before would lie at a wrong place."""
        self.map += 1
        self._rows = deque(((state, shares, ([], *more[1:]) if more else ())
                            for state, shares, more in self._rows), maxlen=KEPT)

    def elsewhere(self) -> None:
        """Another network, so another place: what was before says nothing of these devices."""
        self.map += 1
        self._rows.clear()
        self._events.clear()
        self._last = None

    def events(self) -> List[Dict[str, Any]]:
        """What happened, the newest first: how many seconds ago it began, how long it lasted, the
        lines that trembled most, and the speed that was told most often."""
        return [e.shown(self._last or 0) for e in reversed(self._events)]

    def shown(self, order: Sequence[str]) -> Dict[str, Any]:
        """``order``: the lines that are there now; those that have left stand behind them. A row
        is ``[state, letters, clouds, speed, still]``, the newest last, without its empty end."""
        keys = list(order)
        known = set(keys)
        for _, shares, _ in self._rows:
            for key in shares:
                if key not in known:
                    known.add(key)
                    keys.append(key)
        rows: List[list] = [[state, "".join(shares.get(k, HOLE) for k in keys).rstrip(HOLE), *more]
                            for state, shares, more in self._rows]
        return {"keys": keys, "rows": rows, "events": self.events()}


__all__ = ["KEPT", "LETTERS", "Past", "letter"]
