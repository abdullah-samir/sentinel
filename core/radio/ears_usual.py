# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How strong the access points around the box usually arrive.

Close to the router the share of heard calls says nothing about the antenna: with its plug
loose 99 of 100 still arrive, only much weaker, and every distant device is lost. So a median
is kept for every ten minutes of the last day, and the newest one is held against them. While it
is weaker nothing is learned, or a loose plug would be the usual thing after half a day.
"""
from __future__ import annotations

from collections import deque
from statistics import median
from typing import Any, Deque, Dict, Iterable, List, NamedTuple, Optional

from core.oui import mac_key
from core.radio import protocol
from core.radio.ears_math import GONE_DBM, ROOM_DB, weaker
from core.radio.known import private

SLOT_S = 600.0
KEEP = 144                                 # slots: a day
ENOUGH = 36                                # slots (six hours) with an access point before
#                                            anything about it is "usual"
VALUES, STRONGEST = 10, 16                 # of one slot: strengths of an access point, and points
GIVE_UP = 7 * KEEP                         # slots (a week): then this is how it is here
ALONE_DB = 15                              # too few others to compare with: only this much counts


class Weaker(NamedTuple):
    everything: bool                       # all access points, or only the own one can be told
    now: int                               # dBm of the own one
    usual: int


class Usual:
    def __init__(self) -> None:
        self.slots: Deque[Dict[str, int]] = deque(maxlen=KEEP)
        self.each: Dict[str, int] = {}     # what is usual, by access point
        self._heard: Dict[str, List[int]] = {}
        self._weak = 0                     # slots in a row that were weaker

    def hear(self, points: Iterable[protocol.Beacon]) -> None:
        for p in points:
            if p.heard and p.rssi is not None:
                self._heard.setdefault(p.bssid, []).append(p.rssi)

    def skip(self) -> None:
        """These ten minutes were not usual: learn nothing from them."""
        self._heard = {}

    def close(self, main: str) -> Optional[Weaker]:
        """Ten minutes are over. Does everything arrive weaker than usual? The hotspots of
        phones are left out: they are people who come and go, and that is not written down."""
        heard, self._heard = self._heard, {}
        medians = {b: round(median(v)) for b, v in heard.items()
                   if len(v) >= VALUES and (b == main or not private(b))}
        now = dict(sorted(medians.items(), key=lambda x: -x[1])[:STRONGEST])
        if main in medians:                # the own one always, however faint
            now[main] = medians[main]
        if self.slots and not any(main in slot for slot in self.slots):
            self.slots.clear()             # another router, or the box lives elsewhere now
        usual = self.each = self._usual()
        less = self._weaker(main, now, usual) if main in now and main in usual else None
        self._weak = self._weak + 1 if less else 0
        if self._weak > GIVE_UP:
            self.slots.clear()
            self.each, self._weak, less = {}, 0, None
        if now and not less:
            self.slots.append(now)
        return less

    @staticmethod
    def _weaker(main: str, now: Dict[str, int], usual: Dict[str, int]) -> Optional[Weaker]:
        everything = weaker(now, usual) is not None
        others = sum(dbm >= GONE_DBM + ROOM_DB for dbm in usual.values())
        alone = others < 3 and now[main] <= usual[main] - ALONE_DB
        return Weaker(everything, now[main], usual[main]) if everything or alone else None

    def _usual(self) -> Dict[str, int]:
        values: Dict[str, List[int]] = {}
        for slot in self.slots:
            for bssid, dbm in slot.items():
                values.setdefault(bssid, []).append(dbm)
        return {b: round(median(v)) for b, v in values.items() if len(v) >= ENOUGH}

    # --- the file ------------------------------------------------------------
    def load(self, kept: Any) -> None:
        """What :attr:`slots` were before the last restart. ``ValueError`` when damaged."""
        if not isinstance(kept, list) or len(kept) > KEEP:
            raise ValueError("not the slots of a day")
        for slot in kept:
            if not isinstance(slot, dict) or len(slot) > STRONGEST + 1 or any(
                    mac_key(b) != b or protocol.strength(dbm) is None for b, dbm in slot.items()):
                raise ValueError("not a slot")
        self.slots = deque(({b: int(dbm) for b, dbm in slot.items()} for slot in kept),
                           maxlen=KEEP)
        self.each = self._usual()
