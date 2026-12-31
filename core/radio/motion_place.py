# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what stays when it is switched off or the power goes. Two small files.

**The place** (``motion-place.json``, an entry for each network, because the box is portable): which
device had which key, so that "Device 3" is the same one tomorrow and the days on the card stay
readable; where somebody has shown that the devices stand; how often two lines were restless
together, which makes them neighbours on the picture; in which room the box stands, if somebody has
said so; and how strong each one arrived, by which a box that was put somewhere else meanwhile gives
itself away. Of other networks there is nothing. The networks stand in the order of use, the one used
last at the end.

**The wish** (``motion-on.json``): somebody has switched the radar on. Then it goes on by itself when
the program or the whole box has started again, until somebody switches it off.

What the waves of each device look like is in ``signals/shelf.py``, what happened in
``motion_record.py``."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional

from core import device_names
from core.radio import room_book
from core.radio.files import number
from core.radio.motion_lines import ROUTER
from core.radio.motion_map import Directions, Together, is_stranger, point

PLACE, WISH = "motion-place", "motion-on"  # for box.load and box.store
NETS_MAX, KEYS_MAX, IDENT_MAX = 12, 400, 64
# It may be the radar that makes a weak power supply give way. When it has gone on by itself and the
# box or the program started again within LASTED_S, it waits so long before the next try.
LASTED_S = 600.0
WAITS = (0.0, 0.0, 300.0, 600.0, 1800.0)
_KEY = re.compile(r"[dp][1-9]\d{0,4}")


@dataclass
class Place:
    """Devices are meant by ``Line.ident``, two lines beside each other by their keys."""
    keys: Dict[str, str] = field(default_factory=dict)     # the one that came last is the last one
    rows: Dict[str, str] = field(default_factory=dict)     # of a device of several entries: its first entry ->
    #                                        the key under which the page knows it (``motion_one.Rows``)
    directions: Directions = field(default_factory=Directions)
    north: Optional[float] = None          # the compass angle of the box's front
    beside: Together = field(default_factory=Together)
    stood: Dict[str, int] = field(default_factory=dict)    # dBm of all when it was last on
    room: str = ""                         # where the box stands, in the owner's word ...
    room_id: str = ""                      # ... and which room of the list that is, as it was written down

    def moved(self) -> None:
        """The box stands somewhere else now: only who is who still holds."""
        self.directions, self.north = Directions(), None
        self.beside, self.stood = Together(), {}
        self.room = self.room_id = ""


class Places:
    """The place in every network that the box has been in."""

    def __init__(self, stored: Any = None) -> None:
        nets = stored.get("nets") if isinstance(stored, dict) else None
        self._nets: Dict[str, Place] = {}
        for net, said in list(nets.items())[-NETS_MAX:] if isinstance(nets, dict) else ():
            if isinstance(said, dict) and 0 < len(net) <= IDENT_MAX:
                self._nets[net] = _read(said)
        self.net, self.now = "", Place()
        self._ran = self.last              # where the radar has run last

    @property
    def last(self) -> str:
        """The network that was used last, "" when the box has not been in any."""
        return next(reversed(self._nets), "")

    def enter(self, net: str, runs: bool = True) -> Place:
        """The box is in this network. Who has just come from another one was carried, so nobody knows
        which way the box faces now, also when it stands where it stood before. While the radar does not
        run (``runs``) nothing is thrown away: the strengths will tell when it does."""
        place = self._nets.pop(net, None)
        if place is None:                      # new here: what is known since a moment ago holds
            place = self.now if not self.net else Place()
        elif runs and self._ran != net:
            place.moved()
        self.net, self.now = net, place
        self._nets[net] = place
        while len(self._nets) > NETS_MAX:
            del self._nets[next(iter(self._nets))]
        if runs:
            self.begins()
        return place

    def begins(self) -> None:
        """The radar runs here now."""
        self._ran = self.net or self._ran

    def written(self) -> Dict[str, Any]:
        return {"nets": {net: _written(p) for net, p in self._nets.items()}}


def _written(p: Place) -> Dict[str, Any]:
    d = p.directions.without_strangers()
    return {"keys": dict(list(p.keys.items())[-KEYS_MAX:]), "north": p.north, "looked": d.looked,
            "angles": {k: round(a, 1) for k, a in d.angles.items()},
            "hand": {k: list(xy) for k, xy in d.hand.items()},
            "beside": p.beside.written(), "stood": p.stood, "room": p.room,
            **({"in": p.room_id} if p.room_id else {}), **({"rows": p.rows} if p.rows else {})}


def _read(said: Mapping[str, Any]) -> Place:
    """Whatever the file held; what makes no sense is left out."""
    keys: Dict[str, str] = {}
    for ident, key in _table(said, "keys"):
        if isinstance(key, str) and _KEY.fullmatch(key) and key not in keys.values():
            keys[ident] = key
    angles = {k: float(a) % 360 for k, a in _table(said, "angles") if number(a) is not None}
    hand = {k: where for k, xy in _table(said, "hand")
            if isinstance(xy, list) and len(xy) == 2 and (where := point(*xy))}
    north, room = number(said.get("north")), said.get("room")
    rows = {k: key for k, key in _table(said, "rows") if isinstance(key, str)
            and (key == ROUTER or _KEY.fullmatch(key))}
    return Place(keys, rows, Directions(angles, hand, said.get("looked") is True and bool(angles)),
                 None if north is None else north % 360, Together.read(said.get("beside")),
                 {k: s for k, s in _table(said, "stood") if type(s) is int and -127 <= s < 0},
                 device_names.clean(room) if isinstance(room, str) else "",
                 said["in"] if room and room_book.is_id(said.get("in")) else "")


def _table(said: Mapping[str, Any], name: str) -> list:
    table = said.get(name)
    return [(k, v) for k, v in list(table.items())[-KEYS_MAX:]
            if 0 < len(k) <= IDENT_MAX and not is_stranger(k)] if isinstance(table, dict) else []


class Wish:
    """Does somebody want the radar to be on? And how often in a row did going on by itself not last?"""

    def __init__(self, stored: Any = None) -> None:
        said = stored if isinstance(stored, dict) else {}
        self.on = said.get("on") is True
        self.tries = said["tries"] if type(said.get("tries")) is int and said["tries"] > 0 else 0

    @property
    def wait(self) -> float:
        """Seconds until it may go on by itself."""
        return WAITS[min(self.tries, len(WAITS) - 1)]

    def written(self) -> Dict[str, Any]:
        return {"on": self.on, "tries": self.tries}


__all__ = ["KEYS_MAX", "LASTED_S", "PLACE", "Place", "Places", "WAITS", "WISH", "Wish"]
