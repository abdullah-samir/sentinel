# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""When is a side door news? Turns many looks into few events. Pure: every time is passed in,
in seconds of the steady clock (the time of day jumps after a start)."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Collection, Dict, Iterable, List, Optional, Tuple

ROUTER_GONE = 60.0         # the own access point is silent for so long: it is away
SETTLE = 600.0             # so long after it is back, open hotspots are still its fault
FLOOD, FLOOD_TIME = 3, 600.0       # more new ones than that within ten minutes: one event
HEARD_NOW = 600.0          # "now" = in the last ten minutes
KEEP = 30 * 86400.0        # a hotspot that nobody has heard for so long is forgotten

Event = Tuple[str, str, Tuple[str, ...]]   # kind, level, the devices' addresses


@dataclass
class Case:
    """One of our devices and its hotspot, from the first time it was heard until the device is
    back in the network. Stored, so that a restart tells nothing twice."""
    mac: str
    first: float
    last: float
    ear: str = ""                          # board | scan
    where: str = "unknown"
    open: Optional[bool] = None
    imitated: bool = False
    level: str = "note"
    hits: int = 0                          # looks that heard it
    told: str = ""                         # "" | one | many | router
    worst: str = ""                        # the level that was told


class Watch:
    def __init__(self, stored: Iterable[dict] = ()) -> None:
        self.cases: Dict[str, Case] = {c["mac"]: Case(**c) for c in stored}
        self.away_since: Optional[float] = None        # the own access point; None: it is there
        self.back_since = -SETTLE
        self.met = False                               # was it heard since the start?
        self.told_away = False
        self.many_at = -FLOOD_TIME                     # when "many at once" was told

    def stored(self) -> List[dict]:
        return [asdict(c) for c in self.cases.values()]

    def router(self, at: float, heard: bool) -> None:
        """Is the own access point on the air (its beacons, else the Pi's own connection)?"""
        if heard:
            self.met = True
        if not heard and not self.met:
            return                             # on a cable, or not at home: nothing is "away"
        if not heard:
            self.away_since = at if self.away_since is None else self.away_since
        elif self.away_since is not None:
            self.back_since = at if self.away(at) else self.back_since
            self.away_since, self.told_away = None, False

    def away(self, at: float) -> bool:
        return self.away_since is not None and at - self.away_since >= ROUTER_GONE

    def look(self, at: float, doors: Iterable, connected: Collection[str], ear: str
             ) -> List[Event]:
        """One look is over: a scan, or a roster of the board. Its doors, and the devices that
        were heard connected to the own network in it."""
        heard = {d.device.mac: d for d in doors if d.kind == "hotspot" and d.device}
        for mac, d in heard.items():
            c = self.cases.setdefault(mac, Case(mac, at, at))
            c.hits, c.last, c.ear, c.where = c.hits + 1, at, ear, d.where
            c.imitated, c.level = d.imitated, d.level
            c.open = c.open if d.spot.open is None else d.spot.open
        events: List[Event] = []
        for c in list(self.cases.values()):
            back = c.mac in connected and c.mac not in heard and c.where != "beside"
            if back and c.told in ("one", "many"):
                events.append(("door_closed", "good", (c.mac,)))
            if back or at - c.last > KEEP:
                del self.cases[c.mac]
        return events + self.news(at)

    def news(self, at: float) -> List[Event]:
        """What has to be told now. Also called without a look, once a minute."""
        if self.away_since is None and at - self.back_since >= SETTLE:
            for c in self.cases.values():          # still open: from now on it counts as usual
                c.told = "" if c.told == "router" else c.told
        # A protected hotspot beside the own network (a printer's) is no news. And the board
        # hears one channel all day long: one odd frame is no door yet.
        new = [c for c in self.cases.values() if c.level != "note" and at - c.last <= HEARD_NOW
               and (c.ear != "board" or c.hits > 1)
               and (not c.told or c.told == "one" and c.level == "bad" != c.worst)]
        if not new:
            return []
        if self.away_since is not None or at - self.back_since < SETTLE:
            if not self.away(at) and self.away_since is not None:
                return []                          # silent for less than a minute: wait
            for c in new:
                c.told = "router"
            said, self.told_away = self.told_away, True
            return [] if said else [("doors_router_away", "note", tuple(c.mac for c in new))]
        fresh = {c.mac for c in self.cases.values() if at - c.first <= FLOOD_TIME}
        many = len(fresh | {c.mac for c in new}) > FLOOD or at - self.many_at < FLOOD_TIME
        for c in new:
            c.told, c.worst = "many" if many else "one", c.level
        if not many:
            return [("door_open", c.level, (c.mac,)) for c in new]
        known, self.many_at = at - self.many_at < FLOOD_TIME, at     # stragglers belong to it
        return [] if known else [("doors_many", "warn", tuple(c.mac for c in new))]

    def heard_now(self, mac: str, at: float) -> bool:
        return mac in self.cases and at - self.cases[mac].last <= HEARD_NOW
