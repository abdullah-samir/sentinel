# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""When is a side door news? Turns many looks into few events. Pure: every time is passed in,
in seconds of the steady clock (the time of day jumps after a start)."""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Collection, Dict, Iterable, List, Optional, Tuple

from core.oui import mac_key
from core.radio import files
from core.radio.doors_rules import LEVELS

ROUTER_GONE = 60.0         # the own access point is silent for so long: it is away
SETTLE = 600.0             # so long after it is back, open hotspots are still its fault
FLOOD, FLOOD_TIME = 3, 600.0       # more new ones than that within ten minutes: one event
HEARD_NOW = 600.0          # what was heard so lately can still become news
KEEP = 30 * 86400.0        # a hotspot that nobody has heard for so long is forgotten
CASES_MAX = 1000           # that are read back; no address book here is near that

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


def _case(kept: Any) -> Optional[Case]:
    """A stored case, None when it makes no sense: the file may be from another version."""
    kept = kept if isinstance(kept, dict) else {}
    mac = mac_key(kept.get("mac"))
    first, last = files.number(kept.get("first")), files.number(kept.get("last"))
    if not mac or first is None or last is None:
        return None
    words = {k: str(kept.get(k) or "") for k in ("ear", "where", "told", "worst")}
    return Case(mac, first, last, **words, imitated=kept.get("imitated") is True,
                open=kept["open"] if isinstance(kept.get("open"), bool) else None,
                level=kept["level"] if kept.get("level") in ("bad", "warn") else "note",
                hits=int(files.number(kept.get("hits"), 0)))


class Watch:
    def __init__(self, stored: Any = (), offset: float = 0.0, began: float = math.inf) -> None:
        """``stored``: what :meth:`stored` returned. ``offset``: the time of day minus the
        steady clock; ``began``: the steady clock now."""
        self.began = began
        self.cases: Dict[str, Case] = {}
        for c in map(_case, stored[-CASES_MAX:] if isinstance(stored, list) else ()):
            if c:
                c.first, c.last = min(c.first - offset, began), min(c.last - offset, began)
                self.cases[c.mac] = c
        self.away_since: Optional[float] = None        # the own access point; None: it is there
        self.away_from = self.back_since = -math.inf   # the last time that it was away
        self.met = False                               # was it heard since the start?
        self.told_away = False
        self.many_at = -math.inf                       # when "many at once" was told

    def stored(self, offset: float = 0.0) -> List[dict]:
        """The cases, with the time of day."""
        return [{**asdict(c), "first": round(c.first + offset, 1),
                 "last": round(c.last + offset, 1)} for c in self.cases.values()]

    def clock_moved(self, seconds: float) -> None:
        """The time of day was set, so what was stored before the start is older than it seemed."""
        for c in self.cases.values():
            c.first -= seconds if c.first <= self.began else 0
            c.last -= seconds if c.last <= self.began else 0

    # --- the own access point --------------------------------------------------
    def router(self, at: float, heard: bool) -> None:
        """Is the own access point on the air (its beacons, else the Pi's own connection)?"""
        if heard:
            self.met = True
        if not heard and not self.met:
            return                             # on a cable, or not at home: nothing is "away"
        if not heard and self.away_since is None:
            # Silent again before all has settled: still the same story.
            self.told_away = self.told_away and self.unsettled(at)
            self.away_since = at
        elif heard and self.away_since is not None:
            if self.away(at):
                self.away_from, self.back_since = self.away_since, at
            self.away_since = None

    def deaf(self) -> None:
        """No ear is left that could hear the own access point: its silence means nothing."""
        self.met, self.away_since = False, None

    def away(self, at: float) -> bool:
        return self.away_since is not None and at - self.away_since >= ROUTER_GONE

    def unsettled(self, at: float) -> bool:
        """Was it silent then, or had it only just come back? A scan tells of what it heard
        long after it has listened, so ``at`` may be before all that."""
        return self.away_since is not None and at >= self.away_since \
            or self.away_from <= at < self.back_since + SETTLE

    # --- the doors ---------------------------------------------------------------
    def look(self, at: float, doors: Iterable, connected: Collection[str], ear: str
             ) -> List[Event]:
        """One look is over: a scan, or a roster of the board. Its doors, and the devices that
        were heard connected to the own network in it."""
        heard: Dict[str, Any] = {}
        for d in doors:                        # two hotspots of one device: the worse counts
            if d.kind == "hotspot" and d.device:
                old = heard.get(d.device.mac)
                if old is None or LEVELS.index(d.level) < LEVELS.index(old.level):
                    heard[d.device.mac] = d
        for mac, d in heard.items():
            c = self.cases.setdefault(mac, Case(mac, at, at))
            c.hits, c.last, c.ear, c.where = c.hits + 1, max(c.last, at), ear, d.where
            c.imitated, c.level = d.imitated, d.level
            c.open = c.open if d.spot.open is None else d.spot.open
        events: List[Event] = []
        for c in list(self.cases.values()):
            back = c.where == "back" or c.mac in connected and c.mac not in heard \
                and c.where != "beside"
            if back and c.told in ("one", "many"):
                events.append(("door_closed", "good", (c.mac,)))
            if back or at - c.last > KEEP:
                del self.cases[c.mac]
        return events + self.news(at)

    def news(self, at: float) -> List[Event]:
        """What has to be told now. Also called without a look, once a minute."""
        if not self.unsettled(at):
            for c in self.cases.values():          # still open: from now on it counts as usual
                c.told = "" if c.told == "router" else c.told
        # A protected hotspot beside the own network (a printer's) is no news. And the board
        # hears one channel all day long: one odd frame is no door yet.
        new = [c for c in self.cases.values() if c.level != "note" and at - c.last <= HEARD_NOW
               and (c.ear != "board" or c.hits > 1)
               and (not c.told or c.told == "one" and c.level == "bad" != c.worst)]
        if not new:
            return []
        if self.unsettled(at):
            if self.away_since is not None and not self.away(at):
                return []                          # silent for less than a minute: wait
            for c in new:
                c.told = "router"
            said, self.told_away = self.told_away, True
            return [] if said else [("doors_router_away", "note", tuple(c.mac for c in new))]
        crowd = {c.mac: c for c in self.cases.values()
                 if c.level != "note" and abs(at - c.first) <= FLOOD_TIME}
        crowd.update((c.mac, c) for c in new)
        known = 0 <= at - self.many_at < FLOOD_TIME        # stragglers belong to it
        many = known or len(crowd) > FLOOD
        for c in new:
            c.told, c.worst = "many" if many else "one", c.level
        if not many:
            return [("door_open", c.level, (c.mac,)) for c in new]
        self.many_at = at
        return [] if known else [("doors_many", "warn", tuple(crowd))]

    def crowd(self, told: str, since: float) -> int:
        """How many were told together (``many`` or ``router``) and heard after ``since``."""
        return sum(c.told == told and c.last >= since for c in self.cases.values())
