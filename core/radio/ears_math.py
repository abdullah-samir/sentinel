# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the big antenna heard of the own access points, line by line, and whose silence it is
when nothing comes: the router's or the ear's. No files and no clock of its own."""
from __future__ import annotations

from collections import deque
from dataclasses import replace
from statistics import median
from typing import Deque, Dict, Iterable, List, NamedTuple, Optional, Tuple

from core.radio.beacons import Meter, Tally
from core.radio.protocol import Beacons

KNOWN = 100                 # beacons that must have been due before a share means anything: 10 s
TOO_MANY = 1.2              # more were heard than one sender can have sent
LINE_MAX_MS = 15_000        # a lost line took its beacons with it: that time was not measured
KEEP_LINES = 8640           # 24 hours of lines
KEEP_S = 86400.0            # an access point that is not counted any more is forgotten then
SILENT_S = 20.0             # two lines without one beacon
CLOCK_SLACK_S = 2.0         # the router's clock and the board's differ by this much at most ...
CLOCK_DRIFT = 200e-6        # ... plus what two bad crystals drift apart
JUMPS, JUMPS_S = 3, 300.0   # a clock that jumps this often in this time is two clocks


class Row(NamedTuple):
    """One line of the board about one access point, or the sum of several. ``sure`` False: not
    one beacon came, and nothing proves that the access point was on: this is no measurement."""
    mono: float                             # steady seconds when it came
    seconds: float                          # the time it covers
    heard: int
    sent: int
    signal: Optional[int]
    sure: bool = True


def shown(row: Row) -> int:
    """The number heard as people see it: the edges of a line can add one or two to it."""
    return row.heard if share(row) is None else min(row.heard, row.sent)


def share(row: Row, known: int = KNOWN) -> Optional[float]:
    """None: too few were due, or more were heard than one access point can send."""
    if row.sent < known or row.heard > TOO_MANY * row.sent + 3:
        return None
    return min(1.0, row.heard / row.sent)


class Round:
    """What the board counted in ten seconds can come in several lines, all with the same
    uptime. An access point that is missing in one of them is not silent."""

    def __init__(self) -> None:
        self._lines: Dict[int, Beacons] = {}

    def add(self, said: Beacons) -> Optional[Beacons]:
        """All of it as one line, None while something is missing."""
        of = getattr(said, "of", 1)                           # older lines do not number it
        if of == 1:
            return said
        if any(line.uptime_ms != said.uptime_ms for line in self._lines.values()):
            self._lines = {}                                  # the rest of the last one got lost
        self._lines[said.part] = said
        if len(self._lines) < of:
            return None
        lines, self._lines = self._lines, {}
        points = {p.bssid: p for i in sorted(lines) for p in lines[i].points}
        # ``more`` counts the access points that are not in this one line
        return replace(said, points=tuple(points.values()), part=0, of=1,
                       more=max(0, said.more + len(said.points) - len(points)))


class Ear:
    """A line that did not come is time without measurement, not loss. When a router comes back
    after a silence, its own clock says whose silence it was: it began again near zero, so the
    router had been off; it simply went on, so the router was there and we were deaf."""

    def __init__(self) -> None:
        self._meter = Meter()
        self._up: Optional[int] = None
        self._rows: Dict[str, Deque[Row]] = {}
        self._last: Dict[str, float] = {}                     # when it was last heard, mono
        self._silent: Dict[str, float] = {}                   # seconds without a beacon since
        self._clock: Dict[str, Tuple[int, int, float]] = {}   # its clock, the board's, mono
        self._jumps: Dict[str, Deque[float]] = {}

    def feed(self, said: Beacons, own: Iterable[str], mono: float) -> Dict[str, Tally]:
        """``own``: the own access points that send on the board's channel. Returns what was
        heard of each access point, everybody's, since the line before."""
        own, up = list(own), said.uptime_ms
        ms = up - self._up if self._up is not None else 0
        self._up = up
        if ms < 0:                                            # the board started again
            self._clock.clear()
        said = replace(said, points=tuple(p if 20 <= p.interval <= 1000 else
                                          replace(p, interval=100) for p in said.points))
        tallies = self._meter.feed(said)
        if 1000 <= ms <= LINE_MAX_MS:
            for bssid in own:
                t = tallies.get(bssid)
                if t is None and said.more:                   # no place in the list
                    continue
                row = Row(mono, ms / 1000, t.heard, t.sent, t.rssi, t.heard > 0) if t else \
                    Row(mono, ms / 1000, 0, round(ms / 102.4), None, False)
                self._rows.setdefault(bssid, deque(maxlen=KEEP_LINES)).append(row)
                if row.heard:
                    self._last[bssid] = mono
                self._silent[bssid] = 0.0 if row.heard else \
                    self._silent.get(bssid, 0.0) + row.seconds
        for bssid in [b for b, r in self._rows.items() if not r or mono - r[-1].mono > KEEP_S]:
            for kept in (self._rows, self._last, self._silent, self._clock, self._jumps):
                kept.pop(bssid, None)
        for p in said.points:
            # without the moment of that call the two clocks cannot be compared
            if p.bssid in own and p.heard and None not in (p.clock_us, p.at_ms):
                self._check_clock(p.bssid, p.clock_us, p.at_ms, mono)
        return tallies

    def _check_clock(self, bssid: str, clock_us: int, at_ms: int, mono: float) -> None:
        old = self._clock.get(bssid)
        self._clock[bssid] = (clock_us, at_ms, mono)
        if old is None:
            return
        by_board, by_router = (at_ms - old[1]) / 1000, (clock_us - old[0]) / 1e6
        if abs(by_board - by_router) <= CLOCK_SLACK_S + CLOCK_DRIFT * abs(by_board):
            self.was_on(bssid, before_last=True)              # it went on: we were deaf
            return
        if clock_us / 1e6 > by_board + CLOCK_SLACK_S:         # else it only began again
            self._jumps.setdefault(bssid, deque(maxlen=JUMPS)).append(mono)
        rows = self._rows.get(bssid)
        while rows and rows[-1].mono >= old[2]:               # since it was last heard before
            rows.pop()

    def was_on(self, bssid: str, before_last: bool = False) -> None:
        """Something proves that it was sending while nothing came: the silence counts."""
        rows = self._rows.get(bssid, ())
        for i in range(len(rows) - 1 - before_last, -1, -1):
            if rows[i].sure:                                  # and so is all before it
                break
            rows[i] = rows[i]._replace(sure=True)

    def two_senders(self, bssid: str, now: float) -> bool:
        jumps, row = self._jumps.get(bssid, ()), self.count(bssid, now)
        return (len(jumps) == JUMPS and now - jumps[0] <= JUMPS_S) or \
            row.heard > TOO_MANY * row.sent + 3

    def last_heard(self, bssid: str) -> Optional[float]:
        return self._last.get(bssid)

    def silent_s(self, bssid: str) -> float:
        """Measured seconds without one beacon until now."""
        return self._silent.get(bssid, 0.0)

    def since(self, bssid: str) -> Optional[float]:
        """When (mono) the first line came that is still kept."""
        rows = self._rows.get(bssid)
        return rows[0].mono - rows[0].seconds if rows else None

    def count(self, bssid: str, until: float, seconds: float = 60.0) -> Row:
        """The sum of the lines that came in the ``seconds`` before ``until``."""
        rows = []
        for row in reversed(self._rows.get(bssid, ())):
            if row.mono <= until - seconds:
                break
            if row.mono <= until and row.sure:
                rows.append(row)
        return _sum(until, rows)

    def worst(self, bssid: str, until: float, seconds: float,
              span: float = 600.0) -> Optional[Row]:
        """The worst ten minutes of a longer time, None when it was not measured that long."""
        rows = [r for r in self._rows.get(bssid, ())
                if r.sure and until - seconds < r.mono <= until]
        found, first, heard, sent, took = None, 0, 0, 0, 0.0
        for r in rows:
            heard, sent, took = heard + r.heard, sent + r.sent, took + r.seconds
            while r.mono - rows[first].mono >= span:
                f, first = rows[first], first + 1
                heard, sent, took = heard - f.heard, sent - f.sent, took - f.seconds
            if took >= span / 2 and (found is None or heard * found.sent < found.heard * sent):
                found = Row(r.mono, took, heard, sent, None)
        return found


def _sum(at: float, rows: List[Row]) -> Row:
    signals = [r.signal for r in rows if r.heard and r.signal is not None]   # not an old one
    return Row(at, sum(r.seconds for r in rows), sum(r.heard for r in rows),
               sum(r.sent for r in rows), round(median(signals)) if signals else None)


def who_is_silent(silent_s: float, others: int, usual_others: float, connected: bool) -> str:
    """"" (it is heard) | "router" | "ear" | "unclear". ``others``: foreign access points in the
    last line; ``connected``: the Pi's own link to this router took in packets in the last ten
    seconds, so the router is certainly on."""
    if silent_s < SILENT_S:
        return ""
    if connected:
        return "ear"
    return "router" if usual_others >= 1 and others >= max(1.0, usual_others / 2) else "unclear"


GONE_DBM = -95              # what is not heard any more counts as this strong
WEAKER_DB, ROOM_DB, NEAR_ALL = 10, 15, 0.8


def weaker(now: Dict[str, int], usual: Dict[str, int]) -> Optional[int]:
    """dB by which everything arrives weaker than usual, or None. An ear with a loose or covered
    antenna loses the same from every sender; a moved box loses here and gains there. Only access
    points with room to become weaker can show it: the faint ones just vanish."""
    steps = [now.get(b, GONE_DBM) - dbm for b, dbm in usual.items() if dbm >= GONE_DBM + ROOM_DB]
    if len(steps) < 3:
        return None
    middle, down = median(steps), sum(1 for s in steps if s <= -WEAKER_DB / 2) / len(steps)
    return round(-middle) if middle <= -WEAKER_DB and down >= NEAR_ALL else None
