# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what stays when it is switched off or the power goes. Two small files.

**The networks** (``motion-place.json``, an entry for each one, because the box is portable): which device had
which key there, so that "Device 3" is the same one tomorrow and the days on the card stay readable. Of other
networks there is nothing. They stand in the order of use, the one used last at the end.

Beside the keys stands a copy of the place where the box stands there, or stood last. It is for an older program,
which knows one place for each network and has it here; the places themselves are in ``motion_stands.py``.
``stand`` says from which of them it was copied. That program does not know the word and throws it away, so a copy
without it was written by that program, and what it says counts (``Stands.take``).

**The wish** (``motion-on.json``): somebody has switched the radar on. Then it goes on by itself when
the program or the whole box has started again, until somebody switches it off.

What the waves of each device look like is in ``signals/shelf.py``, what happened in
``motion_record.py``."""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, Mapping, Optional

from core import device_names
from core.radio import room_book
from core.radio.motion_lines import ROUTER, Lines
from core.radio.motion_map import Together
from core.radio.motion_stands import (IDENT_MAX, Stand, Stands, faced, other_keys, read_faced, read_strengths,
                                      table)

PLACE, WISH = "motion-place", "motion-on"  # for box.load and box.store
NETS_MAX, KEYS_MAX = 12, 400
# It may be the radar that makes a weak power supply give way. When it has gone on by itself and the
# box or the program started again within LASTED_S, it waits so long before the next try.
LASTED_S = 600.0
WAITS = (0.0, 0.0, 300.0, 600.0, 1800.0)
_KEY = re.compile(r"[dp][1-9]\d{0,4}")
Keys = Dict[str, str]                      # Line.ident -> key on the page; the one that came last is the last one


def _of_the_stand(name: str) -> property:
    return property(lambda self: getattr(self.stand, name), lambda self, value: setattr(self.stand, name, value))


class Place:
    """One network: who has which key on the page there, and the place where the box stands. What the radar asks
    of that place all the time it can ask here."""

    def __init__(self, keys: Optional[Keys] = None, stand: Optional[Stand] = None) -> None:
        self.keys: Keys = {} if keys is None else keys
        self.stand = Stand() if stand is None else stand

    directions, north, beside = map(_of_the_stand, ("directions", "north", "beside"))
    stood, room, room_id = map(_of_the_stand, ("stood", "room", "in_"))


def _nobody(_net: str) -> str:
    return ""


class Places:
    """The networks that the box has been in, and the place of now. ``meant``: which room of the list a word
    means in the home of a network."""

    def __init__(self, stored: Any = None, stands: Optional[Stands] = None,
                 meant: Callable[[str, str], str] = lambda net, word: "") -> None:
        nets = stored.get("nets") if isinstance(stored, dict) else None
        self.stands = Stands() if stands is None else stands
        self._keys: Dict[str, Keys] = {}
        for net, said in list(nets.items())[-NETS_MAX:] if isinstance(nets, dict) else ():
            if isinstance(said, dict) and 0 < len(net) <= IDENT_MAX:
                self._keys[net], head = _read_keys(said), _read_head(said)
                head.in_ = head.in_ or head.room and meant(net, head.room)
                self.stands.take(net, head, str(said.get("stand") or ""))
        self.net, self.now = "", Place()

    @property
    def last(self) -> str:
        """The network that was used last, "" when the box has not been in any."""
        return next(reversed(self._keys), "")

    def enter(self, net: str, home: Callable[[str], str] = _nobody, heard: Mapping[str, str] = {}) -> Place:
        """The box is behind this router now. ``home``: to which home a router belongs, "" for none; ``heard``: who
        is heard now keeps his key.

        Behind the same router as the last time the box stands where it stood. Behind another one of the same
        home, too, because nobody has carried it by that. Else it was carried, and stands at a new place until it
        turns out that it is one of the old ones (``motion_do_stands.py``)."""
        first, former = not self.net, self.net or self.last
        keys, here = self._keys.pop(net, None), self.stands.last(former)
        shown = self.now.stand if first else None      # what somebody has put there before the network was known
        self.net, self.now = net, Place(self.now.keys if keys is None and first else keys or {})
        self.now.keys.update(heard)
        self._keys[net] = self.now.keys
        while len(self._keys) > NETS_MAX:
            del self._keys[next(iter(self._keys))]
        if net == former:
            self.put(here or self.stands.new())
        elif here and home(net) and home(net) == home(former):
            self.put(self.stands.along(here, net))
        else:
            self.put(self.stands.new(before=here.id if here and here.worth else ""))
        if shown is not None:
            self.now.stand.takes(shown)
        return self.now

    def put(self, stand: Stand, instead: Optional[Stand] = None) -> None:
        """The box stands at this place, behind the router of now. ``instead`` as in ``Stands.use``."""
        if not self.net:
            self.now.stand = stand                     # nobody knows yet where that is
            return
        if stand.net not in ("", self.net):
            self._call(stand, self._keys.get(stand.net, {}))
        self.now.stand = self.stands.use(stand, self.net, instead)

    def forget_rooms(self, nets: Iterable[str]) -> None:
        """The home behind these routers was forgotten with all that is in it, so with every place where the box stood
        there. Never the place of now."""
        self.stands.forget([s for s in self.stands.list if s.net in set(nets) and s is not self.now.stand])

    def _call(self, stand: Stand, before: Keys) -> None:
        """Who stands beside whom is written down by the keys of the page, and behind another router each device
        has another one."""
        known, new = stand.beside.written()["alone"], Lines(keys=self.now.keys)
        stand.beside = other_keys(stand.beside, {ROUTER: ROUTER, **{
            key: new.keep(ident, key[:1], key) for ident, key in before.items() if key in known}})

    def written(self) -> Dict[str, Any]:
        return {"nets": {net: _written(keys, self.stands.last(net)) for net, keys in self._keys.items()}}


def _written(keys: Keys, stand: Optional[Stand]) -> Dict[str, Any]:
    s = stand or Stand()
    return {"keys": dict(list(keys.items())[-KEYS_MAX:]), **faced(s.directions, s.north),
            "beside": s.beside.written(), "stood": s.stood, "room": s.room,
            **({"in": s.in_} if s.in_ else {}), **({"stand": s.id} if s.id else {})}


def _read_keys(said: Mapping[str, Any]) -> Keys:
    """Whatever the file held; what makes no sense is left out."""
    keys: Keys = {}
    for ident, key in table(said, "keys"):
        if isinstance(key, str) and _KEY.fullmatch(key) and key not in keys.values():
            keys[ident] = key
    return keys


def _read_head(said: Mapping[str, Any]) -> Stand:
    room, shown = said.get("room"), read_faced(said)
    room = device_names.clean(room) if isinstance(room, str) else ""
    return Stand(room=room, in_=said["in"] if room and room_book.is_id(said.get("in")) else "",
                 stood=read_strengths(said), directions=shown.directions, north=shown.north,
                 beside=Together.read(said.get("beside")))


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


__all__ = ["KEYS_MAX", "LASTED_S", "NETS_MAX", "PLACE", "Place", "Places", "WAITS", "WISH", "Wish"]
