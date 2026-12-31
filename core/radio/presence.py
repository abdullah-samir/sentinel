# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who can be heard now: one list for all features, so that they never show two numbers for
one fact. The engine feeds it with the rosters of both ears; the parts read it as
``box.presence``: joined (:class:`Both`), or only what the sensor board hears, for a part that
cannot tell the bands apart.

Three traps are settled here. A row stays in the board's roster for five minutes, so a row alone
is no sign of life: ``frames`` or ``to`` must have grown. A stranger with a wrong password talks
to the own access point too, and is answered, so a device only counts as *connected* once
encrypted data was heard from it. And a device of which only the access point's side is heard
later is still there, but its strength is not known.

With two ears comes a fourth: a device changes the band whenever it likes, and each list of who
is there looks back 30 seconds, so for a while both ears have it. It is one device all the time,
where it was heard last, and never a new one.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Tuple

from core import bands
from core.radio import protocol

WINDOW = 900.0                             # seconds: "now" is the last quarter of an hour
_KEEP, _MOST = 3600.0, 600                 # an hour, and as many addresses


@dataclass
class Seen:
    """One address, since it was first heard. Times are steady seconds (``box.mono``)."""
    mac: str
    first: float
    last: float
    ap: bool = False
    rssi: Optional[int] = None             # the latest one of its own frames
    channel: Optional[int] = None
    bssid: str = ""                        # the access point it uses
    ssid: str = ""
    open: Optional[bool] = None
    rosters: int = 0                       # in how many rosters it gave a sign of life
    connected: bool = False                # really on that access point, not only trying
    tells: bool = False                    # does the board say so at all? (older ones do not)
    band: str = "2.4"                      # the ear that heard it (last)
    other: Optional["Seen"] = None         # what the other ear has of it

    @property
    def bands(self) -> Tuple[str, ...]:
        """Where it was heard, in order."""
        have = {self.band, *((self.other.band,) if self.other else ())}
        return tuple(b for b in bands.BANDS if b in have)

    def on(self, band: str) -> Optional["Seen"]:
        """What the ear for this band has of it."""
        return self if self.band == band else self.other


class Presence:
    """What one ear has heard."""

    def __init__(self, band: str = "2.4") -> None:
        self.band = band
        self.seen: Dict[str, Seen] = {}
        self.at: Optional[float] = None    # when the last roster came
        self.more = 0                      # devices for which the board had no room

    def feed(self, roster: protocol.Roster, mono: float) -> None:
        self.at, self.more = mono, roster.more
        for s in roster.stations:
            alive = bool(s.frames or s.to) if s.frames is not None else (s.ago or 0) < 40
            old = self.seen.get(s.mac)
            if old is None and not alive:
                continue
            if old is None or (s.bssid and old.bssid and s.bssid != old.bssid):
                old = Seen(s.mac, mono, mono, band=self.band)    # new, or it has changed over
            old.ap = old.ap or s.ap
            old.ssid, old.bssid = s.ssid or old.ssid, s.bssid or old.bssid
            old.channel = s.channel or old.channel
            old.open = s.open if s.open is not None else old.open
            old.tells = old.tells or s.data is not None or s.to is not None
            old.connected = old.connected or bool(s.data)
            if alive:
                old.last, old.rosters = mono - min(s.ago or 0, 60), old.rosters + 1
                old.rssi = s.rssi if s.rssi is not None else old.rssi
            self.seen.pop(s.mac, None)
            self.seen[s.mac] = old                     # the latest at the end
        for mac in [m for m, s in self.seen.items() if mono - s.last > _KEEP]:
            del self.seen[mac]
        while len(self.seen) > _MOST:
            del self.seen[next(iter(self.seen))]

    def own(self, home, mono: float, window: float = WINDOW) -> List[Seen]:
        """The devices that are connected to the own network now, the strongest first. Not
        the Pi itself, no access points, nobody who only tries to join, and nobody on an
        access point that is only *beside* an own one: that is often the guest network."""
        return self._on(home, mono, window, ("own", "through"))

    def beside(self, home, mono: float, window: float = WINDOW) -> int:
        """How many are on an access point that is probably ours, but not certainly: for
        example the router's guest network. Visitors are nobody's list."""
        return len(self._on(home, mono, window, ("beside",)))

    def _on(self, home, mono: float, window: float, ties: tuple) -> List[Seen]:
        out = [s for s in self.seen.values() if not s.ap and mono - s.last <= window
               and s.mac not in home.own and (s.connected or not s.tells)
               and home.tie(s.bssid) in ties]
        return sorted(out, key=lambda s: (-(s.rssi or -127), s.mac))

    def points(self, mono: float, window: float = WINDOW) -> List[Seen]:
        """The access points and hotspots heard now, everybody's, the strongest first."""
        return sorted((s for s in self.seen.values() if s.ap and mono - s.last <= window),
                      key=lambda s: (-(s.rssi or -127), s.mac))

    def others(self, home, mono: float, window: float = WINDOW) -> int:
        """How many devices and access points of other people. Only the number is anybody's
        business."""
        own = {s.mac for s in self._on(home, mono, window, ("own", "through", "beside"))}
        return sum(mono - s.last <= window and s.mac not in own and s.mac not in home.own
                   and not (s.ap and home.is_own(s.mac)) for s in self.seen.values())

    def forget(self) -> None:
        """The board was unplugged. (After a restart it goes on: everybody is still there.)"""
        self.seen.clear()
        self.at, self.more = None, 0


class Both(Presence):
    """What both ears have heard, as one list. As long as only the board has heard anything it is
    exactly the board's."""

    def __init__(self) -> None:
        self.ears = {b: Presence(b) for b in bands.BANDS}
        self._joined: Optional[Dict[str, Seen]] = None

    def feed(self, roster: protocol.Roster, mono: float, band: str = "2.4") -> None:
        self.ears[band].feed(roster, mono)
        self._joined = None

    @property
    def seen(self) -> Dict[str, Seen]:
        low, high = (self.ears[b].seen for b in bands.BANDS)
        if not high:
            return low
        if self._joined is None:
            self._joined = {mac: _both(s, high[mac]) if mac in high else s
                            for mac, s in low.items()}
            self._joined.update((m, s) for m, s in high.items() if m not in low)
        return self._joined

    @property
    def at(self) -> Optional[float]:
        return max((e.at for e in self.ears.values() if e.at is not None), default=None)

    @property
    def more(self) -> int:
        return sum(e.more for e in self.ears.values())

    def forget(self, band: str = "") -> None:
        """What this ear has heard (without a name: both)."""
        for b, one in self.ears.items():
            if band in ("", b):
                one.forget()
        self._joined = None


def _both(a: Seen, b: Seen) -> Seen:
    """One device that two ears have heard: it is where it was heard last. If it only looked for
    networks there, or has not got in yet, it is still where it was before."""
    new, old = (a, b) if a.last >= b.last else (b, a)
    if not new.ap and new.last - old.last <= 90 and (
            old.bssid and not new.bssid or old.connected and not new.connected):
        new, old = old, new
    return replace(new, first=min(a.first, b.first), last=max(a.last, b.last), ap=a.ap or b.ap,
                   rosters=a.rosters + b.rosters, tells=a.tells or b.tells, other=old,
                   ssid=new.ssid or old.ssid)


__all__ = ["Both", "Presence", "Seen", "WINDOW"]
