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
    last: float                            # steady: its latest sign of life, perhaps only the
    #                                        router's words to it
    spoke: float                           # ... and the latest frame of its own
    rssi: Optional[int] = None
    joined: bool = False                   # it has sent encrypted data: it is on the network
    band: str = "2.4"                      # the ear that heard it last


class Here:
    def __init__(self) -> None:
        self.rows: Dict[str, Row] = {}

    def feed(self, roster: protocol.Roster, mono: float) -> None:
        """Every part of every list: who has sent something himself? A router goes on calling a
        phone that has left."""
        for s in roster.stations:
            if s.mac in self.rows and (s.frames or s.frames is None and s.rssi is not None):
                self.rows[s.mac].spoke = mono

    @staticmethod
    def joined(seen: Seen, open_network: bool) -> Optional[bool]:
        """Is it on the network, or does it only knock? True: proven. None: most likely, in a
        network without encryption or when the board does not count encrypted frames: there
        were signs of life in four lists. False: nothing says so."""
        if seen.connected:
            return True
        return None if (open_network or not seen.tells) and seen.rosters >= LISTS else False

    def note(self, seen: Seen, joined: bool) -> None:
        row = self.rows.get(seen.mac)
        if row is None:
            row = self.rows[seen.mac] = Row(seen.last, seen.last, band=seen.band)
        moved = seen.band != row.band and seen.last >= row.last
        if moved:
            row.band = seen.band               # another band is another strength
        elif seen.band != row.band:
            return
        row.last, row.joined = max(row.last, seen.last), row.joined or joined
        if seen.rssi is not None and (moved or row.rssi is None
                                      or abs(seen.rssi - row.rssi) >= STEP):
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
