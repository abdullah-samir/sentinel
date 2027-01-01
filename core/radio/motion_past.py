# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The last ten minutes of the movement radar, second by second, for whoever opens its page now and
wants to look back, and a list of what happened. This is the part in memory. What outlasts a restart
is on the card (``motion_record.py``), and what is there of the last ten minutes comes back here
when the radar goes on (:meth:`Past.restore`).

A second is written as short as possible, because the page asks for all of them at once: one letter
for the state, one letter for how disturbed each line was (0 to 61, "-": not measured), and only
when there was one the cloud, the speed, the lines of who kept still and the rooms that were lit.

Every line is kept by itself. Which of them are one device is asked when somebody looks: so a device
that was put together or taken apart is that for the last ten minutes, too."""
from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

KEPT = 600                                 # seconds
LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
STATES = {"still": "s", "moving": "m", "begins": "b", "unsure": "u", "paused": "p"}
MUCH, HOLE = "M", "-"
EVENTS, JOINED_S = 40, 4                   # so many are kept; a pause so short belongs to one
LINES, TREMBLES = 3, 1 / 3                 # lines that are named; the share at a line's limit
LIT = 4                                    # rooms of one second that the page gets: the named one, and three
THROUGH, PART, PART_S = 3, .2, 3           # rooms that somebody went through: so many, each for such a part of it and so long


def letter(share: Optional[float]) -> str:
    return HOLE if share is None else LETTERS[round(61 * min(1.0, max(0.0, share)))]


def as_now(rooms: Sequence[str], now: Callable[[str], str]) -> Tuple[str, ...]:
    """The rooms of a second, the named one first ("" for none), as they are now: two that were joined since are
    one. ``now``: the id of today; a room that was deleted keeps its own."""
    named, *others = (now(r) if r else "" for r in rooms or ("",))
    return (named, *dict.fromkeys(r for r in others if r and r != named))


@dataclass
class Event:
    """One stretch of movement, from its first to its last second."""
    began: int
    last: int
    much: bool = False
    over: bool = False                     # somebody chose other lines, so it does not go on
    speeds: Counter = field(default_factory=Counter)
    rooms: Counter = field(default_factory=Counter)        # id -> seconds in which it was named
    lines: Counter = field(default_factory=Counter)        # how much each one trembled, summed

    @property
    def room(self) -> str:
        """The one that was named for more than half of it, "" when there is none."""
        room, many = self.rooms.most_common(1)[0] if self.rooms else ("", 0)
        return room if 2 * many > self.last - self.began + 1 else ""

    @property
    def through(self) -> Tuple[str, ...]:
        """Whoever goes from one room into another moves in none of them for most of the time. So these are the rooms that
        were named for a good part of it, in the order in which he came there; () when one was named for most of it, or
        when they do not say where most of it was."""
        long = self.last - self.began + 1
        rooms = [r for r, many in self.rooms.items() if many >= max(PART_S, PART * long)][:THROUGH]
        return tuple(rooms) if not self.room and 2 * sum(self.rooms[r] for r in rooms) > long else ()

    def shown(self, now: int, of: Callable[[str], str] = str) -> Dict[str, Any]:
        """``of``: the row under which the page has a line. A device is named once."""
        loud: Counter = Counter()
        for key, much in self.lines.items():
            loud[of(key)] = max(loud[of(key)], much)
        return {"ago": now - self.began, "lasts": self.last - self.began + 1, "much": self.much,
                "on": now - self.last < JOINED_S and not self.over, "in": self.room,
                "speed": self.speeds.most_common(1)[0][0] if self.speeds else None,
                "lines": [k for k, _ in loud.most_common(LINES)],
                **({"through": list(self.through)} if self.through else {})}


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
        """Something moved in the second ``at``. ``room``: the id of the one that was named then."""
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

    def follow(self, later: "Events", since: float = -math.inf) -> None:
        """Behind these come the ``later`` ones, but none that began before ``since``."""
        self._all.extend(e for e in later._all if e.began >= since)

    def shown(self, now: int, of: Callable[[str], str] = str) -> List[Dict[str, Any]]:
        """The newest first."""
        return [e.shown(now, of) for e in reversed(self._all)]


class Past:
    def __init__(self) -> None:
        self._events = Events()
        # State, letters, what else there was, and the rooms: ids, the named one first ("" for none), then the
        # others that were lit; None where nothing moved, or where no rooms were noted yet.
        self._rows: Deque[Tuple[str, Dict[str, str], tuple, Optional[Tuple[str, ...]]]] = deque(maxlen=KEPT)
        self._last: Optional[int] = None
        self._own: Optional[int] = None    # the first second that did not come from the card
        self.map = 0                       # so many times the devices stood elsewhere on the picture

    def second(self, at: int, now: str, much: bool, shares: Mapping[str, Optional[float]],
               clouds: Sequence[Mapping[str, float]] = (), speed: Optional[str] = None,
               still: Sequence[str] = (), rooms: Sequence[str] = ("",)) -> None:
        """What was shown in the second ``at``. One that nobody told stays a hole. ``rooms``: those that were lit,
        the named one first, "" for none."""
        if not self._reach(at):
            return
        self._own = at if self._own is None else self._own
        if now == "moving":
            self._events.second(at, much, shares, speed, rooms[0])
        state = MUCH if now == "moving" and much else STATES.get(now, HOLE)
        spots = [[round(c[k], 2) for k in ("x", "y", "rx", "ry", "turn", "heat")] for c in clouds]
        more: tuple = (spots, speed, list(still)) if spots or speed or still else ()
        self._rows.append((state, {k: letter(v) for k, v in shares.items() if v is not None},
                           more, tuple(rooms) if now == "moving" else None))

    def _reach(self, at: int) -> bool:
        """The next row is that of the second ``at``: is that a new one?"""
        if self._last is not None and at <= self._last:
            return False
        for _ in range(min(KEPT, at - self._last - 1) if self._last is not None else 0):
            self._rows.append((HOLE, {}, (), None))
        self._last = at
        return True

    def cut(self) -> None:
        """From now on other lines count: what moves then is told apart from what moved before."""
        self._events.cut()

    def moved(self) -> None:
        """The devices stand elsewhere on the picture from now on. Which lines trembled is still
        true, but a cloud of before would lie at a wrong place."""
        self.map += 1
        self._rows = deque(((state, shares, ([], *more[1:]) if more else (), rooms)
                            for state, shares, more, rooms in self._rows), maxlen=KEPT)

    def elsewhere(self) -> None:
        """Another network, so another place: what was before says nothing of these devices."""
        self.map += 1
        self._rows.clear()
        self._events = Events()
        self._last = self._own = None

    def restore(self, keys: Sequence[str], rows: Sequence[Tuple[int, Sequence[Any]]],
                events: Sequence[Mapping[str, Any]]) -> None:
        """What the card still knows of before a restart, the oldest first. ``rows``: the second and what was
        noted of it (``motion_book.recent``), with a letter for each of ``keys``. ``events``: ``at``, ``lasts``,
        ``much``, ``speed``, ``in``, ``room`` and ``lines``; the word ``room`` takes the place of the id where the
        list knows no such room. What has come since stays behind it. Where the devices stood then nobody knows
        for certain, so no cloud comes back. Done again when somebody has set the clock: what had come back
        before that had a wrong age, and goes."""
        since, last, happened = list(self._rows), self._last, self._events
        began = math.inf if self._own is None else self._own
        since = since[-(last - self._own + 1):] if self._own is not None else []
        self._rows.clear()
        self._last, self._events = None, Events()
        for e in (e for e in events if e["at"] < began):
            at, lasts = int(e["at"]), max(1, int(e["lasts"]))
            lines = Counter({k: n for n, k in enumerate(reversed(list(e["lines"])), 1)})
            self._events.add(Event(at, at + lasts - 1, bool(e["much"]), True,
                                   Counter([e["speed"]] if e["speed"] else []),
                                   Counter({room: lasts} if (room := e.get("in") or e.get("room")) else {}), lines))
        for at, (state, letters, *more) in rows:
            if at < began and self._reach(at):
                told = {k: c for k, c in zip(keys, letters) if c != HOLE}
                self._rows.append((state, told, ([], *more[1:3]) if any(more[1:3]) else (),
                                   tuple(more[3]) if len(more) > 3 else None))
        if since:
            self._reach(last - len(since) + 1)
            self._rows.extend(since)
            self._last = last
            self._events.follow(happened, began)

    def events(self, of: Callable[[str], str] = str) -> List[Dict[str, Any]]:
        """What happened, the newest first: how many seconds ago it began, how long it lasted, the
        lines that trembled most, the speed that was told most often, and ``in`` which room, if one
        was named for most of it, else ``through`` which ones, if that is known."""
        return self._events.shown(self._last or 0, of)

    def shown(self, order: Sequence[str], of: Callable[[str], str] = str, now: Callable[[str], str] = str
              ) -> Dict[str, Any]:
        """``order``: the rows of the page that are there now, and ``of``: the one in which a line stands; those
        that have left stand behind them. Of several lines of one device the one counts that trembled most.
        A row is ``[state, letters, clouds, speed, still, lit]``, the newest last, without its empty end;
        ``lit``: places in the list ``in``, that of the named room first, -1 for none. A second in which
        something moved has all of it, but for ``lit`` when it is of before rooms were noted. ``now``: the id
        that a room has today (:func:`as_now`)."""
        row_of = {k: of(k) for k in dict.fromkeys(k for _, shares, *_ in self._rows for k in shares)}
        keys, in_ = list(dict.fromkeys([*order, *row_of.values()])), {}
        bound = {k for k, r in row_of.items() if k != r}
        rows: List[list] = []
        for state, shares, more, lit in self._rows:
            if bound and not bound.isdisjoint(shares):
                own, shares = shares, {}
                for k, c in own.items():
                    shares[row_of[k]] = max(c, shares.get(row_of[k], c))
            row = [state, "".join(shares.get(k, HOLE) for k in keys).rstrip(HOLE), *more]
            if more and bound:
                row[4] = list(dict.fromkeys(map(of, row[4])))
            if state in (STATES["moving"], MUCH):
                row += [] if more else [[], None, []]
                if lit is not None:
                    told = [in_.setdefault(r, len(in_)) if r else -1 for r in as_now(lit, now)[:LIT]]
                    row.append(told + [-1] * (LIT - len(told)))
            rows.append(row)
        return {"keys": keys, "rows": rows, "in": list(in_), "events": self.events(of)}


__all__ = ["Event", "Events", "KEPT", "LETTERS", "LIT", "Past", "as_now", "letter"]
