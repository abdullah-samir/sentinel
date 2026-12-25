# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How many beacons of an access point were heard, of those it must have sent.

An access point sends a beacon about ten times a second, day and night, so its silence says
something. How many should have come is worked out from the *board's* time between two of its
lines, never from the clock inside the beacons: one forged beacon with a clock far ahead would
otherwise turn good hearing into bad. Beacons are slow and easy to hear, so the share is an
upper limit for everything else.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Dict, List, Optional

from core.radio import protocol

_LONGEST = 60_000                          # ms; a longer pause between two lines tells nothing


@dataclass(frozen=True)
class Tally:
    """Of one access point, between two lines of the board."""
    heard: int
    sent: int
    rssi: Optional[int] = None
    double: bool = False                   # far more than it can have sent: somebody else uses
    #                                        its address too

    @property
    def share(self) -> Optional[float]:
        return min(1.0, self.heard / self.sent) if self.sent else None


class Meter:
    """Feed it every ``guard_beacons`` line."""

    def __init__(self) -> None:
        self._up: Optional[int] = None
        self._known: Dict[str, int] = {}   # BSSID -> its interval, of those heard before
        self._round: List[protocol.Beacons] = []       # the lines of a round so far

    def feed(self, said: protocol.Beacons) -> Dict[str, Tally]:
        """``{BSSID: Tally}`` for the time since the round before; {} for the first one, and
        until all lines of a round are there. An access point that is not in the list any more
        was not heard, unless the list was full."""
        if said.of > 1:
            if self._round and self._round[0].uptime_ms != said.uptime_ms:
                self._round = []           # a line of the last round got lost
            self._round.append(said)
            if len({b.part for b in self._round}) < said.of:
                return {}
            points = {p.bssid: p for b in self._round for p in b.points}
            self._round = []
            said = replace(said, points=tuple(points.values()), part=0, of=1,
                           more=max(0, said.more + len(said.points) - len(points)))
        ms = said.uptime_ms - self._up if self._up is not None else 0
        self._up = said.uptime_ms
        listed = {p.bssid: p for p in said.points}
        out = {}
        if 1000 <= ms <= _LONGEST:
            for bssid, interval in {**self._known, **{b: p.interval for b, p in
                                                      listed.items()}}.items():
                p = listed.get(bssid)
                if p is None and said.more:
                    continue
                sent = round(ms / (1.024 * max(20, interval)))
                heard = p.heard if p else 0
                out[bssid] = Tally(heard, sent, p.rssi if p else None, heard > 1.4 * sent + 3)
        elif ms < 0:                       # the board has restarted
            self._known.clear()
        for p in said.points:
            if p.heard:
                self._known[p.bssid] = p.interval
        while len(self._known) > 64:
            del self._known[next(iter(self._known))]
        return out

    def forget(self) -> None:
        """The board was unplugged or listens elsewhere now."""
        self._up = None
        self._known.clear()
