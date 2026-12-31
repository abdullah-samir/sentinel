# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The last ten minutes of the movement radar, second by second, for whoever opens its page now and
wants to look back, and a list of what happened. This is the part in memory. What outlasts a restart
is on the card (``motion_record.py``), and what is there of the last ten minutes comes back here
when the radar goes on (:meth:`Past.restore`).

A second is written as short as possible, because the page asks for all of them at once: one letter
for the state, one letter for how disturbed each line was (0 to 61, "-": not measured), and only
when there was one the cloud, the speed and the lines of who kept still."""
from __future__ import annotations

import math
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
class Event:
    """One stretch of movement, from its first to its last second."""
    began: int
    last: int
    much: bool = False
    over: bool = False                     # somebody chose other lines, so it does not go on
    speeds: Counter = field(default_factory=Counter)
    rooms: Counter = field(default_factory=Counter)        # seconds in which each was named
    lines: Counter = field(default_factory=Counter)        # how much each one trembled, summed

    @property
    def room(self) -> str:
        """The one that was named for more than half of it, "" when there is none."""
        room, many = self.rooms.most_common(1)[0] if self.rooms else ("", 0)
        return room if 2 * many > self.last - self.began + 1 else ""

    def shown(self, now: int) -> Dict[str, Any]:
        return {"ago": now - self.began, "lasts": self.last - self.began + 1, "much": self.much,
                "on": now - self.last < JOINED_S and not self.over, "room": self.room,
                "speed": self.speeds.most_common(1)[0][0] if self.speeds else None,
                "lines": [k for k, _ in self.lines.most_common(LINES)]}


class Events:
    """What happened: seconds of movement that belong together. Seconds may be of any clock, as long as
    it is always the same one."""

    def __init__(self, joined: int = JOINED_S, most: int = EVENTS) -> None:
        self._all: Deque[Event] = deque(maxlen=most)
        self._joined = joined

    @property
    def newest(self) -> Optional[Event]:
        return self._all[-1] if self._all else None

    def second(self, at: int, much: bool, shares: Mapping[str, Optional[float]],
               speed: Optional[str], room: str = "") -> None:
        """Something moved in the second ``at``. ``room``: the one that was named then."""
        event = self.newest
        if event is None or event.over or at - event.last > self._joined:
            event = Event(at, at)
            self._all.append(event)
        event.last, event.much = at, event.much or much
        event.speeds.update([speed] if speed else [])
        event.rooms.update([room] if room else [])
        event.lines.update({k: v for k, v in shares.items() if v is not None and v > TREMBLES})

    def cut(self) -> None:
        """What moves from now on is told apart from what moved before."""
        if self._all:
            self._all[-1].over = True

    def add(self, event: Event) -> None:
        """One of before a restart; the oldest first."""
        self._all.append(event)

    def follow(self, later: "Events") -> None:
        self._all.extend(later._all)

    def shown(self, now: int) -> List[Dict[str, Any]]:
        """The newest first."""
        return [e.shown(now) for e in reversed(self._all)]


class Past:
    def __init__(self) -> None:
        self._events = Events()
        self._rows: Deque[Tuple[str, Dict[str, str], tuple]] = deque(maxlen=KEPT)
        self._last: Optional[int] = None
        self.map = 0                       # so many times the devices stood elsewhere on the picture

    def second(self, at: int, now: str, much: bool, shares: Mapping[str, Optional[float]],
               clouds: Sequence[Mapping[str, float]] = (), speed: Optional[str] = None,
               still: Sequence[str] = (), room: str = "") -> None:
        """What was shown in the second ``at``. One that nobody told stays a hole."""
        if not self._reach(at):
            return
        if now == "moving":
            self._events.second(at, much, shares, speed, room)
        state = MUCH if now == "moving" and much else STATES.get(now, HOLE)
        spots = [[round(c[k], 2) for k in ("x", "y", "rx", "ry", "turn", "heat")] for c in clouds]
        more: tuple = (spots, speed, list(still)) if spots or speed or still else ()
        self._rows.append((state, {k: letter(v) for k, v in shares.items() if v is not None},
                           more))

    def _reach(self, at: int) -> bool:
        """The next row is that of the second ``at``: is that a new one?"""
        if self._last is not None and at <= self._last:
            return False
        for _ in range(min(KEPT, at - self._last - 1) if self._last is not None else 0):
            self._rows.append((HOLE, {}, ()))
        self._last = at
        return True

    def cut(self) -> None:
        """From now on other lines count: what moves then is told apart from what moved before."""
        self._events.cut()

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
        self._events = Events()
        self._last = None

    def restore(self, keys: Sequence[str], rows: Sequence[Tuple[int, Sequence[Any]]],
                events: Sequence[Mapping[str, Any]]) -> None:
        """What the card still knows of before a restart, the oldest first. ``rows``: the second and
        what :meth:`shown` had said of it, with a letter for each of ``keys``. ``events``: ``at``,
        ``lasts``, ``much``, ``speed``, ``room`` and ``lines``. What has come since stays behind it. Where the
        devices stood then nobody knows for certain, so no cloud comes back."""
        since, last, happened = list(self._rows), self._last, self._events
        began = math.inf if last is None else last - len(since) + 1
        self._rows.clear()
        self._last, self._events = None, Events()
        for e in (e for e in events if e["at"] < began):
            at, lasts = int(e["at"]), max(1, int(e["lasts"]))
            lines = Counter({k: n for n, k in enumerate(reversed(list(e["lines"])), 1)})
            self._events.add(Event(at, at + lasts - 1, bool(e["much"]), True,
                                   Counter([e["speed"]] if e["speed"] else []),
                                   Counter({e["room"]: lasts} if e.get("room") else {}), lines))
        for at, (state, letters, *more) in rows:
            if at < began and self._reach(at):
                told = {k: c for k, c in zip(keys, letters) if c != HOLE}
                self._rows.append((state, told, ([], *more[1:]) if more else ()))
        if since:
            self._reach(int(began))
            self._rows.extend(since)
            self._last = last
            self._events.follow(happened)

    def events(self) -> List[Dict[str, Any]]:
        """What happened, the newest first: how many seconds ago it began, how long it lasted, the
        lines that trembled most, the speed that was told most often, and the room if one was
        named for most of it."""
        return self._events.shown(self._last or 0)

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


__all__ = ["Event", "Events", "KEPT", "LETTERS", "Past", "letter"]
