# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who was heard on the own Wi-Fi in the last day, in memory only.

The board's own list forgets everybody when it restarts and keeps nobody for longer than a few
minutes; this one survives that, so a lamp that speaks every ten minutes does not come and go.
It is never written to the card: when somebody was heard last is nobody's record.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from core.radio import protocol
from core.radio.guard_rules import KEEP, LISTS
from core.radio.presence import Seen

NOW_S = 900.0                              # "now" is the last 15 minutes, as in Roll call
DAY = 86400.0
STEP = 5                                   # dB; a smaller change of the strength is none


@dataclass
class Row:
    last: float                            # steady: its latest sign of life
    rssi: Optional[int] = None
    joined: bool = False                   # it has sent encrypted data: it is on the network


class Here:
    def __init__(self) -> None:
        self.rows: Dict[str, Row] = {}
        self._proven: Dict[str, str] = {}  # device -> the access point that it sent
        #                                    encrypted data to

    def feed(self, roster: protocol.Roster) -> None:
        """Every part of every list: who has proven to be on a network? Only what a device sends
        itself counts: an access point also answers somebody with a wrong password."""
        for s in roster.stations:
            if s.data and s.bssid:
                self._proven.pop(s.mac, None)
                self._proven[s.mac] = s.bssid
        while len(self._proven) > 2 * KEEP:
            del self._proven[next(iter(self._proven))]

    def joined(self, seen: Seen, open_network: bool) -> Optional[bool]:
        """Is it on the network, or does it only knock? True: proven. None: most likely, in a
        network without encryption or when the board does not count encrypted frames: there
        were signs of life in four lists. False: nothing says so."""
        if self._proven.get(seen.mac) == seen.bssid:
            return True
        return None if (open_network or not seen.tells) and seen.rosters >= LISTS else False

    def note(self, seen: Seen, joined: bool) -> None:
        row = self.rows.get(seen.mac)
        if row is None:
            row = self.rows[seen.mac] = Row(seen.last)
        row.last, row.joined = max(row.last, seen.last), row.joined or joined
        if seen.rssi is not None and (row.rssi is None or abs(seen.rssi - row.rssi) >= STEP):
            row.rssi = seen.rssi

    def trim(self, mono: float, known: Callable[[str], bool]) -> None:
        """Forget who was silent for a day. When there are too many, unknown ones go first, some
        more than necessary: in a flood this is not done for every list."""
        for mac in [m for m, r in self.rows.items() if mono - r.last > DAY]:
            del self.rows[mac]
        if len(self.rows) > KEEP:
            order = sorted(self.rows, key=lambda m: (known(m), self.rows[m].last))
            for mac in order[:len(order) - KEEP + 100]:
                del self.rows[mac]

    def now(self, mono: float) -> List[str]:
        return [m for m, r in self.rows.items() if mono - r.last <= NOW_S]
