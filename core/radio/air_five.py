# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The live picture of 5 GHz: on which channels is how much of the time used, and how wide?

The two small radios of the board hear only 2.4 GHz, so here is no picture of energy, and nothing
that is not Wi-Fi can show. What can be known comes from real frames: a USB adapter goes from
channel to channel, a quarter of a second on each, and from the first bytes of every frame
(``core/ear.py``) come its length, its speed and its width, and so its time on the air. The own
channel gets every fourth visit; a round over all channels takes about ten seconds.

**It is always "at least".** An adapter hears what is as wide as it listens, and with as many
antennas as it has. What it cannot read it does not count. That something is missing can be seen
now and then: a device confirms frames that were never heard. Then the picture says "more".

It only listens, also on the channels that are shared with radar. Devices of the own network are
counted by name, all others are one number, as in the closer look (``air_ear``).

:class:`Rounds` listens, on the adapter's thread. :class:`Picture` adds up. No clock in here:
all times are steady seconds that somebody passes in. ``five_ear`` borrows the adapter.
"""
from __future__ import annotations

import math
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Collection, Deque, Dict, Iterable, List, Mapping, NamedTuple, \
    Optional, Sequence, Tuple

from core import bands, ear
from core.radio.air_ear import BEHIND, OTHERS, STRANGERS, Heard

VISIT_S = 0.25                             # two calls of a router and a half
OWN_EVERY = 3                              # so many others, then one of the own channels
MOST = 3000                                # frames in one visit: a flood costs no more than that
LATELY = 32.0                              # seconds over which the shares are taken: three rounds
ROUNDS = 40                                # rounds in the picture below: six to seven minutes
FORGET = 90.0                              # so long a network counts that nobody has heard again
WIDTHS = (20, 40, 80, 160)
_WIDE = ((36, 64), (100, 128), (149, 177))             # the pieces of 160 MHz
_ANSWER, _DATA = 0x94, 0x08                # the first byte of "I have got them", and of data
SURE_MORE = 3                              # answers to frames that nobody heard, for "more"


def piece(channel: int, width: int) -> int:
    """A number that all channels of the same 20, 40, 80 or 160 MHz wide piece share."""
    if width == 160:
        return next((first for first, last in _WIDE if first <= channel <= last), channel)
    return bands.block(channel, width) or channel


def order(channels: Sequence[int], own: Collection[int]) -> List[int]:
    """One round: every channel once, and after three of them one of the own ones again, because
    the owner's devices are there."""
    first = [c for c in channels if c in own]
    rest = [c for c in channels if c not in own]
    if not first or not rest:
        return first or rest
    out: List[int] = []
    for i, c in enumerate(rest):
        if i % OWN_EVERY == 0:
            out.append(first[i // OWN_EVERY % len(first)])
        out.append(c)
    return out


@dataclass
class Visit:
    """What was heard on one channel in a quarter of a second."""
    channel: int
    round: int
    began: float
    ended: float = math.inf
    us: List[float] = field(default_factory=lambda: [0.0] * 4)         # by width
    frames: int = 0
    unread: int = 0                        # their speed is not known, so their time is not
    answers: int = 0                       # "I have got them" ...
    blind: int = 0                         # ... of frames that were not heard
    who: Dict[int, List[float]] = field(default_factory=dict)  # sender -> frames, us, widest
    points: Dict[Any, Tuple[str, int]] = field(default_factory=dict)   # name ("": others), width
    _asked: set = field(default_factory=set, repr=False)

    @property
    def seconds(self) -> float:
        return max(0.0, self.ended - self.began)

    def add(self, f: ear.Frame, who: int) -> None:
        self.frames += 1
        row = self.who.setdefault(who, [0, 0.0, 20])
        row[0] += 1
        row[2] = max(row[2], f.width or 20)
        if f.air_us is None:
            self.unread += 1
        else:
            self.us[WIDTHS.index(f.width) if f.width in WIDTHS else 0] += f.air_us
            row[1] += f.air_us
        kind = f.head[0] if f.head else 0
        if kind == _ANSWER and f.sender:
            self.answers += 1
            if (f.receiver, f.sender) in self._asked:
                self._asked.discard((f.receiver, f.sender))
            else:
                self.blind += 1
        elif kind & 0x0C == _DATA and f.sender:
            self._asked.add((f.sender, f.receiver))


class Rounds(Heard):
    """The adapter goes round all channels of 5 GHz, until ``over``."""

    def __init__(self, known, home, own: Iterable[int] = ()) -> None:
        super().__init__(0, known, home)
        self.own = {c for c in own if bands.band(c) == "5"}
        self.channels: Tuple[int, ...] = ()            # those it can be put on
        self.done = 0                                  # whole rounds
        self.any = False                               # was there a single frame?
        self._joins = ear.Joins()
        self._visits: List[Visit] = []
        self._left: Deque[int] = deque()
        self._until = 0.0
        self._full = False
        self._narrow: set = set()                      # where a wide ear was refused
        self._tune: Callable[[int, int], bool] = lambda channel, width: False
        self._widths: Tuple[int, ...] = (20,)
        self._mono: Callable[[], float] = lambda: 0.0

    # --- the adapter's thread -------------------------------------------------------
    def begin(self, channels: Iterable[int], widths: Collection[int],
              tune: Callable[[int, int], bool], mono: Callable[[], float]) -> None:
        self.channels = tuple(sorted(c for c in channels if bands.band(c) == "5"))
        self._widths = tuple(w for w in (80, 40) if w in widths) + (20,)
        self._tune, self._mono, self.since = tune, mono, mono()

    def turn(self) -> None:
        """Several times a second: time for the next channel?"""
        now = self._mono()
        if now < self._until:
            return
        with self._lock:
            if self._visits and self._visits[-1].ended == math.inf:
                self._visits[-1].ended = now
        if not self._left:
            self.done += self._until > 0
            if self.done >= 2 and not self.any:
                raise RuntimeError("it hears nothing at all, on no channel")
            self._left.extend(order(self.channels, self.own))
        for _ in range(len(self._left)):
            channel = self._left.popleft()
            if self._go(channel):
                now = self._mono()
                self._until, self._full = now + VISIT_S, False
                with self._lock:
                    self._visits.append(Visit(channel, self.done, now))
                return
        raise RuntimeError("it cannot be put on any channel of 5 GHz")

    def _go(self, channel: int) -> bool:
        """As wide as it can: it hears nothing that is sent wider than it listens."""
        for width in self._widths if channel not in self._narrow else (20,):
            if width > 20 and bands.block(channel, width) is None:
                continue
            if self._tune(channel, width):
                return True
            if width > 20:
                self._narrow.add(channel)
        return False

    def raw(self, packet: bytes, now: float, size: int, stamp: float) -> None:
        """Every frame as it comes (``core.ear.tap``)."""
        self.any = True
        if self._full:
            return
        f = ear.frame(packet, now, size, stamp, True, self._joins)
        if f is not None:
            self.take(f)

    def take(self, f: ear.Frame) -> None:
        when = self._when(f)
        with self._lock:
            visit = next((v for v in self._visits if v.began <= when < v.ended), None)
        if visit is None or f.channel not in (None, visit.channel):
            return                                     # it came while the adapter was moving
        sender = f.sender
        if sender:
            who = self._whose(sender)
        else:                                          # a short answer to the frame before it
            who = self._whose(self._last[1]) if f.receiver and f.receiver == self._last[0] \
                else OTHERS
        self._last = (sender, f.receiver)
        with self._lock:
            visit.add(f, who)
            if f.beacon is not None and f.beacon.channel in (None, visit.channel):
                self._point(visit, sender, f.beacon)
            if visit.frames >= MOST and visit is self._visits[-1]:
                visit.ended, self._full = max(when, visit.began + .001), True

    def _point(self, visit: Visit, sender: str, said: ear.Beacon) -> None:
        own = self._home.points.get(sender) if sender in self._points else None
        if own is not None:
            self.own.add(visit.channel)
            visit.points[sender] = own.ssid or "your network", said.width
        elif len(visit.points) < STRANGERS:
            visit.points[hash(sender)] = "", said.width

    # --- the engine's ---------------------------------------------------------------
    def ready(self, mono: float) -> List[Visit]:
        """The visits of which all frames have come, each once, the oldest first."""
        with self._lock:
            over = [v for v in self._visits if v.ended + BEHIND <= mono]
            self._visits = [v for v in self._visits if v.ended + BEHIND > mono]
        return over


# --------------------------------------------------------------------------- adding up
class Column(NamedTuple):
    """One channel, as it is drawn."""
    channel: int
    shares: Tuple[float, float, float, float]          # of the time, by the width of the frames
    more: bool                                         # something was not heard that was there
    frames: int                                        # a second

    @property
    def busy(self) -> float:
        return min(1.0, sum(self.shares))


def columns(visits: Iterable[Visit]) -> List[Column]:
    """How much of its time each visited channel is used, by the width of what is sent there. A
    frame of 80 MHz fills four channels, whichever of them it was heard on. So the most that was
    heard on one of the four counts for all, and nothing twice."""
    total: Dict[int, List[float]] = {}
    for v in visits:
        row = total.setdefault(v.channel, [0.0] * 8)
        for i, us in enumerate((*v.us, v.seconds, v.answers, v.blind, v.frames)):
            row[i] += us
    alone = {c: [us / 1e6 / row[4] for us in row[:4]] for c, row in total.items() if row[4] > 0}
    out = []
    for c in sorted(alone):
        shares = [alone[c][0]]
        for i, width in enumerate(WIDTHS[1:], 1):
            shares.append(max(alone[d][i] for d in alone if piece(d, width) == piece(c, width)))
        much = sum(shares)
        if much > 1:                                   # measured at different moments
            shares = [s / much for s in shares]
        answers, blind = total[c][5], total[c][6]
        out.append(Column(c, tuple(round(s, 4) for s in shares),
                          blind >= SURE_MORE and 2 * blind > answers,
                          round(total[c][7] / total[c][4])))
    return out


class Point(NamedTuple):
    channel: int
    name: str                              # of the own network, "" for others
    width: int
    seen: float


class Picture:
    """What the last half minute has shown, and below it one row for each round."""

    def __init__(self) -> None:
        self.visits: Deque[Visit] = deque()
        self.rows: Deque[Tuple[int, List[Column]]] = deque(maxlen=ROUNDS)
        self.points: Dict[Any, Point] = {}
        self._round: List[Visit] = []
        self._columns: Optional[List[Column]] = None   # until something new comes

    def add(self, visits: Sequence[Visit]) -> None:
        for v in visits:
            if self._round and self._round[-1].round != v.round:
                self.rows.appendleft((self._round[-1].round, columns(self._round)))
                self._round = []
            self._round.append(v)
            self.visits.append(v)
            for key, (name, width) in v.points.items():
                if key in self.points or len(self.points) < STRANGERS:
                    self.points[key] = Point(v.channel, name, width, v.ended)
        if visits:
            last, self._columns = visits[-1].ended, None
            while self.visits and self.visits[0].ended < last - LATELY:
                self.visits.popleft()
            self.points = {k: p for k, p in self.points.items() if last - p.seen < FORGET}

    def columns(self) -> List[Column]:
        if self._columns is None:
            self._columns = columns(self.visits)
        return self._columns

    def networks(self) -> Dict[int, Dict[str, Any]]:
        """By channel: the names of the own ones, how many others, and how wide the widest is."""
        out: Dict[int, Dict[str, Any]] = {}
        for p in self.points.values():
            row = out.setdefault(p.channel, {"own": [], "others": 0, "width": 20})
            row["width"] = max(row["width"], p.width)
            if not p.name:
                row["others"] += 1
            elif p.name not in row["own"]:
                row["own"] = sorted((*row["own"], p.name))
        return out

    def who(self, senders: Sequence[Mapping[str, str]],
            own: Collection[int] = ()) -> List[Dict[str, Any]]:
        """Which of the own devices used which channel how much, the most first."""
        return shares_of(self.visits, senders, own)


def shares_of(visits: Iterable[Visit], senders: Sequence[Mapping[str, str]],
              own: Collection[int] = ()) -> List[Dict[str, Any]]:
    """Who used how much of the time where. What is sent 80 MHz wide is heard on four channels:
    that is one row, with the channel of the own network when it is among them."""
    listened: Dict[int, float] = {}
    total: Dict[Tuple[int, int], List[float]] = {}
    widest: Dict[int, int] = {}
    for v in visits:
        listened[v.channel] = listened.get(v.channel, 0.0) + v.seconds
        for who, (frames, us, width) in v.who.items():
            if 0 <= who < len(senders):
                row = total.setdefault((who, v.channel), [0, 0.0])
                row[0] += frames
                row[1] += us
                widest[who] = max(widest.get(who, 20), int(width))
    rows: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for (who, channel), (frames, us) in sorted(total.items()):
        if listened[channel] <= 0:
            continue
        share = round(min(1.0, us / 1e6 / listened[channel]), 3)
        row = rows.setdefault((who, piece(channel, widest[who])), {
            **senders[who], "channel": channel, "width": widest[who], "share": 0.0, "frames": 0})
        row["share"], row["frames"] = max(row["share"], share), row["frames"] + int(frames)
        if channel in own and row["channel"] not in own:
            row["channel"] = channel
    return sorted(rows.values(), key=lambda r: (-r["share"], r["name"], r["channel"]))


__all__ = ["LATELY", "WIDTHS", "Column", "Picture", "Rounds", "Visit", "columns", "order",
           "piece", "shares_of"]
