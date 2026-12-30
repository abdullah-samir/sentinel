# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What one ear has told the Wi-Fi alarms: the sensor board on 2.4 GHz, or the stick on 5 GHz.

Each has a clock of its own, hears other access points and is deaf at other times, so nothing of
it is mixed. Only the list of cases (``proof_incidents.Book``) is one for both.

The board raises alarms itself. The stick only hands over what it heard, so :func:`alarms` counts
as the board does: ten disconnect messages of one sender in a second.
"""
from __future__ import annotations

from collections import Counter, deque
from typing import Collection, Deque, Dict, List, Optional, Tuple

from core import deauth
from core.radio import protocol
from core.radio.beacons import Meter
from core.radio.history import SLOT
from core.radio.proof_passport import BoardClock, Passport

SILENCES = 200
SLOTS = 150                                # a day of ten minutes, and a little more
QUIET = 15.0                               # the stick says something every 5 s
CROWD = 80                                 # so many access points on one channel are invented
_KICKS = (0xA0, 0xC0)


class Side:
    def __init__(self, band: str) -> None:
        self.band = band
        self.began: Optional[float] = None             # steady: its first line ...
        self.at: Optional[float] = None                # ... and its last one
        self.talking = False
        self.silences: Deque[List[float]] = deque(maxlen=SILENCES)     # [from, to]
        self.clock = BoardClock()
        self.parts: Dict[int, dict] = {}               # id -> a proof that is coming in
        self.stretch = 0                               # of the stick: another one, another place
        # the own access points
        self.habits: Dict[str, deauth.Habit] = {}
        self.meter = Meter()
        self.passports: Dict[str, Passport] = {}
        self.beacons_at: Optional[float] = None        # the last line about them ...
        self.beacons_on: Optional[int] = None          # ... and the channel it spoke of
        self.silent: List[Tuple[Passport, dict]] = []  # lines that wait for the link
        self.look_again: Dict[str, float] = {}         # address -> two senders? asked when
        self.deaf_since: Optional[float] = None        # lines without any own access point
        self._heard: Dict[float, float] = {}           # ten minutes -> seconds heard well

    def forget(self) -> None:
        """A new connection, or another place: its clock began anew, nothing of before is there."""
        self.clock.forget()
        self.meter.forget()
        self.parts.clear()
        self.silent.clear()
        self.deaf_since = None

    def elsewhere(self, channel: Optional[int]) -> None:
        """It listens on another channel, where other access points are heard."""
        self.beacons_on = channel
        self.meter.forget()
        self.passports.clear()

    def talks(self, on: bool, mono: float) -> None:
        if on == self.talking:
            return
        self.talking = on
        if not on:
            self.silences.append([mono, float("inf")])
        elif self.silences:
            self.silences[-1][1] = mono

    # --- how long the own network was heard ---------------------------------------
    def hear(self, now: float, seconds: float) -> None:
        """So long it was heard well enough to notice an attack. ``now``: time of day."""
        slot = now - now % SLOT
        self._heard[slot] = self._heard.get(slot, 0.0) + seconds
        while len(self._heard) > SLOTS:
            del self._heard[min(self._heard)]

    def heard_s(self, since: float = 0.0) -> float:
        return sum(s for at, s in self._heard.items() if at >= since)

    def listened(self, since: float, until: float, mono: float) -> Tuple[float, float]:
        """(from when on, how many seconds) of this time somebody listened at all."""
        begin = max(since, self.began if self.began is not None else mono)
        end = min(until, mono)
        return begin, max(0.0, max(0.0, end - begin) - sum(
            max(0.0, min(end, b) - max(begin, a)) for a, b in self.silences))


def alarms(rows: Collection[tuple]) -> List[str]:
    """Who sent ten disconnect messages within one second, by the frames of a proof: addresses,
    or "" when the many messages of that second name many senders."""
    kicks = sorted((at, raw[10:16]) for at, _dbm, _dlt, raw in rows
                   if len(raw) >= 16 and raw[0] in _KICKS)
    count: Counter = Counter()
    first, most, busy = 0, 0, {}
    for i, (at, sender) in enumerate(kicks):
        count[sender] += 1
        while at - kicks[first][0] > 1.0:
            count[kicks[first][1]] -= 1
            first += 1
        most = max(most, i - first + 1)
        if count[sender] >= 10:
            busy[sender] = True
    return [protocol.address(s.hex(":").upper()) for s in busy] or \
        ([""] if most >= 20 else [])


__all__ = ["CROWD", "QUIET", "SLOTS", "Side", "alarms"]
