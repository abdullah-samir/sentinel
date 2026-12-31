# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, "Watch only this room": what is told aloud.

It changes nothing of what is measured or noted, only which movement is told. The choice of lines
(``motion_watch.py``) is not the tool for this: in invented flats a line with an end in the room was loud
in 71 of 100 seconds of movement there and in 62 of 100 of movement elsewhere, and other lines would
silence the walk. What decides is the room that the walk's examination allows to be named.

A room is told when it was named in two of the last three seconds. That takes most of the false
tellings away and hardly a true one. Pure arithmetic; ``motion_part`` keeps the choice for each home.
"""
from __future__ import annotations

from collections import deque
from typing import Deque, FrozenSet, Iterable, Optional, Tuple

NEED, OF_S = 2, 3                          # named in so many of the last seconds
HOLD_S = 10.0                              # one telling, however often it is named in between
HERE, MAYBE, ELSEWHERE, QUIET = "here", "maybe", "elsewhere", ""


class Told:
    """``state``: "here" movement in a watched room; "maybe" movement, and no room can be named; "elsewhere"
    another room is named; "" nothing moves. ``aloud``: is it to be told now? ``begins``: has that just
    begun? Nobody has chosen a room: every movement is told."""

    def __init__(self, rooms: Iterable[str] = (), maybe: bool = False) -> None:
        self.rooms: FrozenSet[str] = frozenset(rooms)
        self.maybe = maybe                 # tell also what no room is known for
        self._last: Deque[Tuple[float, bool]] = deque(maxlen=OF_S)
        self._until = -1e9                 # the telling goes on
        self.room = ""                     # the watched one that was named last
        self.state, self.aloud, self.begins = QUIET, False, False

    def second(self, at: float, moves: bool, room: str, speaks: bool) -> None:
        """``room``: the one that is named in this second, as it is shown now; ``speaks``: may the radar name
        rooms here at all? Without that it cannot leave anything out, so everything is told."""
        named = moves and bool(room) and room in self.rooms
        self._last.append((at, named))
        self.room = room if named else self.room
        sure = sum(n for t, n in self._last if at - t < OF_S) >= NEED
        if not moves:
            self.state = QUIET
        elif sure or named and at < self._until:
            self.state = HERE
        else:
            self.state = ELSEWHERE if room and not named else MAYBE
        tell = moves and (not self.rooms or not speaks or self.state == HERE
                          or self.maybe and self.state == MAYBE)
        self.begins = tell and at >= self._until
        self._until = at + HOLD_S if tell else self._until
        self.aloud = tell or at < self._until


def left(rooms: Iterable[str], now: Iterable[Optional[str]]) -> Tuple[str, ...]:
    """The chosen rooms as they are now: a joined one is the other, a deleted one is none. When none
    is left the whole home is told again, and the page has to say so."""
    return tuple(dict.fromkeys(filter(None, now))) if any(rooms) else ()


__all__ = ["ELSEWHERE", "HERE", "MAYBE", "QUIET", "Told", "left"]
