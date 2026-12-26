# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One own access point over the hours: is it there, was it restarted, is it still the same one?

Every beacon carries its sender's own clock, which starts at zero when the sender is switched
on. So one number says a lot: ``zero``, the moment (on the box's steady clock) at which that
clock stood at zero. It stays the same for as long as the access point runs.

  * The same zero after a silence: it was only not heard, or its Wi-Fi was off meanwhile.
  * A zero after the last beacon heard before: it was switched on again in the silence.
  * A zero from before that: this clock ran already while the old one was still on the air, so
    it is another device.
  * Two zeros by turns: two devices use one address at the same time.

Pure, no I/O. Times are the steady seconds of the box (``box.mono()``), never the time of day,
which jumps.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from statistics import median
from typing import Deque, List, Optional, Sequence, Tuple

SAME, RESTARTED, OTHER = "same", "restarted", "other"

_CLOCK_ERROR = 0.5         # seconds, when the line tells when that beacon came ("at") ...
_LINE_ERROR = 6.0          # ... and when only the line's arrival is known: it may have waited
_CLOCK_DRIFT = 2e-4        # each of the two clocks may be wrong by 100 parts in a million
_WELL = 0.5                # only of one that was heard so well a silence means something
_EAR = 0.5                 # share of the usual beacons of others: below, the ear may be off
_JUMPS = 3                 # one jump is a restart, three are two clocks by turns
_ENOUGH = 6                # lines, a minute, before "usual" means anything
_SLICE = 300.0             # seconds, see BoardClock


class BoardClock:
    """When, on the box's steady clock, did the board start? A line can arrive late but never
    early, so the smallest difference seen is the right one. Only the last minutes count: the
    two clocks drift apart by some seconds in a day."""

    def __init__(self) -> None:
        self.forget()

    def forget(self) -> None:
        """Another connection, or the board has started again."""
        self._up = -1.0
        self._until = 0.0
        self._now: Optional[float] = None
        self._before: Optional[float] = None

    def feed(self, mono: float, up_ms: int) -> None:
        up = up_ms / 1000
        if up < self._up - 60:             # its counter began again (after 49 days it must)
            self.forget()
        self._up = up
        if mono >= self._until:
            self._until, self._before, self._now = mono + _SLICE, self._now, None
        start = mono - up
        self._now = start if self._now is None else min(start, self._now)

    @property
    def start(self) -> Optional[float]:
        """The board's zero in steady seconds, None before the first line."""
        known = [s for s in (self._now, self._before) if s is not None]
        return min(known) if known else None


def clock_says(old_zero: float, old_last: float, new_zero: float, now: float,
               error: float = _CLOCK_ERROR) -> str:
    """What a new clock value under a known address means."""
    if abs(new_zero - old_zero) <= error + _CLOCK_DRIFT * max(0.0, now - old_last):
        return SAME
    return RESTARTED if new_zero >= old_last - error else OTHER


@dataclass
class Report:
    at: float
    share: float                           # beacons heard, of those one access point sends
    zero: Optional[float]                  # when its clock stood at zero
    others: int                            # beacons of other access points in the same time
    jumps: int = 0
    double: bool = False                   # far more beacons than one can send


@dataclass
class Passport:
    """Feed it every line of the board (every 10 s), also those in which this access point is
    silent."""
    bssid: str
    reports: Deque[Report] = field(default_factory=lambda: deque(maxlen=60))    # ten minutes
    zero: Optional[float] = None
    last: Optional[float] = None           # when a beacon was heard last
    silent: int = 0                        # lines without one, while the ear worked
    gone_since: Optional[float] = None
    exact: bool = True                     # do the lines tell when the beacon came?

    @property
    def _error(self) -> float:
        return _CLOCK_ERROR if self.exact else _LINE_ERROR

    def usual_share(self) -> Optional[float]:
        """How well it is usually heard, None before there is a "usual"."""
        return median(r.share for r in self.reports) if len(self.reports) >= _ENOUGH else None

    def line(self, at: float, heard: int, sent: int, *, clock_us: Optional[int] = None,
             beacon_at: Optional[float] = None, jumps: int = 0, others: int = 0,
             linked: Optional[bool] = None, double: bool = False) -> str:
        """One line: ``heard`` of ``sent`` beacons (``core.radio.beacons.Meter``); the clock in
        the newest one, which came at ``beacon_at``; ``linked``: is the Pi connected to it now
        (a fresh reading), None = cannot be told. Returns what happened: "" | "gone" | "back"
        (the same clock) | "restarted" | "other"."""
        if not heard:
            return self._nothing(others, linked)
        self.exact = beacon_at is not None
        zero = None if not clock_us else (at if beacon_at is None else beacon_at) - clock_us / 1e6
        said = ""
        if self.silent or self.gone_since is not None:
            # A jump without a silence is no restart; two clocks by turns are found elsewhere.
            if zero is not None and self.zero is not None and self.last is not None:
                said = clock_says(self.zero, self.last, zero, at, self._error)
            if said in (SAME, ""):
                said = "back" if self.gone_since is not None else ""
        self.reports.append(Report(at, heard / max(1, sent), zero, others, jumps, double))
        self.zero, self.last = self.zero if zero is None else zero, at
        self.silent, self.gone_since = 0, None
        return said

    def _nothing(self, others: int, linked: Optional[bool]) -> str:
        if self.last is None or self.gone_since is not None or (self.usual_share() or 0) < _WELL:
            return ""
        if others < max(1, _EAR * median(r.others for r in self.reports)):
            return ""                      # nearly nothing at all is heard: that may be the ear
        self.silent += 1
        # The Pi's own connection is the second witness. It loses an access point within seconds.
        if linked or self.silent < (2 if linked is False else 3):
            return ""
        self.gone_since = self.last
        return "gone"

    def two_clocks(self) -> bool:
        """Do two clocks answer by turns under this address? One wrong value is not enough."""
        if sum(1 for r in list(self.reports)[-3:] if r.jumps >= _JUMPS) >= 2:
            return True
        zeros = [r.zero for r in self.reports if r.zero is not None]
        if not zeros or max(zeros) - min(zeros) <= self._error:
            return False                   # the ordinary case, quickly
        groups: List[Tuple[float, List[float]]] = []
        for r in self.reports:
            if r.zero is None:
                continue
            for zero, times in groups:
                if abs(zero - r.zero) <= self._error + _CLOCK_DRIFT * abs(r.at - times[0]):
                    times.append(r.at)
                    break
            else:
                groups.append((r.zero, [r.at]))
        real = [t for _, t in groups if len(t) >= 2]
        return any(a is not b and a[0] < b[0] < a[-1] for a in real for b in real)

    def two_senders(self) -> bool:
        """Time to ask for the kept frames and look closely (``deauth.same_address``)."""
        return self.two_clocks() or sum(1 for r in list(self.reports)[-3:] if r.double) >= 2


def second_point(*, tie: str, open_: Optional[bool], own_open: Optional[bool],
                 two_senders: Sequence[str], known: int, hours: float) -> Tuple[str, str]:
    """(verdict, level) of an access point that announces an own network's name. ``tie`` =
    ``home().tie(address)``; ``two_senders`` = the signs that its address is used twice;
    ``known`` = how many unknown addresses with this name there are; ``hours`` = how long it
    has been there. Its strength, clock and channel say nothing: every repeater has its own."""
    if two_senders:                        # one address, two access points
        return ("attack", "bad") if len(two_senders) >= 2 else ("unclear", "warn")
    if tie == "own":
        return "own", "good"
    if open_ and own_open is False:        # it wants no password, yours does
        return "attack", "bad"
    if tie or known >= 4 or hours >= 24:   # beside yours, a big network, a lasting neighbour
        return "unclear", "note"
    return "unclear", "warn"
