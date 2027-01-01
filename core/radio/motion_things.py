# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the devices of the home as things that stand somewhere. Who is who, in which room each
one stands, and what the page calls it.

A line comes and goes with the waves (``motion_lines.py``); a device stays, also while the radar is off. It
has three names, and here they are turned into each other:

* The **entry** is what the files keep it by, as its name and its place: a hardware address in small letters,
  or the network address of a device that has no other (``device_names.key_of``). ``Line.ident`` is one.
* The **lead** is the first entry of several that are one device (``core/device_bonds.py``). Who is bound to
  nobody is his own lead. What a person says of a device is written there, and what is read is what the
  first of its entries has.
* The **key** is what the page gets ("d17", "router", "box"). No address ever goes there. A device without a
  line gets its key from the same table, and it is the one that its line will have.

In which room a device stands is its place, as somebody has written it down on Assets, in "Find it" or here,
so all of them say the same. Its room has two ids:

* :meth:`Things.written`: as it was written down. This one goes to whatever has *learned* something in the
  room, the walk and its model. So a room that is deleted or joined changes nothing there, and nothing has to
  be examined anew.
* :meth:`Things.shown`: the room as it is now. This one goes to whatever is said, drawn or counted.

All of it comes from some small files and from the address book. They are only read when they are others.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

from core import device_bonds, device_kinds, device_names
from core.device_bonds import Bonds
from core.oui import mac_key
from core.radio import files, outpost_book, places, room_book
from core.radio.known import private
from core.radio.motion_lines import ROUTER, Lines
from core.radio.room_book import same_room

BOX = "box"                                # the box itself, as an entry and as a key
OFFER = 30                                 # places that somebody has named, to be offered again
CARRIED = ("phone", "computer")            # these stand only where the owner says so


class Thing(NamedTuple):
    """A device that has no line now and may stand on the plan of the home."""
    entry: str                             # its lead
    name: str
    kind: str                              # "router", "fixed", "ear"
    named: bool                            # the owner or the device itself gave the name; else it only says
    #                                        what it is
    last: bool                             # the newest scan has found it, or it is there for sure


class Things:
    """``keys``: gives the table of the network of now, entry -> key of the page (``Place.keys``)."""

    def __init__(self, box: Any, keys: Callable[[], Dict[str, str]]) -> None:
        self._box, self._table = box, keys
        # As text and only once: this is asked every second, day and night, and a Path costs more than the look.
        self._paths = [str(of(box.config)) for of in (places.path, room_book.path, room_book.last_path,
                                                      device_names.path, device_bonds.path, outpost_book.path)]
        self.stamp = 0                     # another number as soon as anything here may say something else
        self.gave = False                  # somebody got a new key that the card does not have yet
        self.bonds = Bonds()
        self.waits: Set[str] = set()       # entries whose room is only a word: the list does not know it
        self._files: Any = None            # as they were when they were read
        self._known: Any = None            # the address book and the network, as they were then
        self._home: Any = None
        self._around: Any = None           # what counts of the network here
        self._list = room_book.Book()
        self._said: Dict[str, dict] = {}
        self._rooms: Dict[str, Tuple[str, str]] = {}           # entry -> (id as it was written, word of now)
        self._stands: Dict[str, Tuple[str, str]] = {}          # ... and for each ident that was asked for
        self._names: Dict[str, str] = {}   # entry -> what the owner calls it
        self._ears: Dict[str, str] = {}    # entry of an extra ear -> its room

    def look(self) -> None:
        """Every second: has somebody written something meanwhile, on whichever page?"""
        known, home, now = self._box.known(), self._box.home(), [files.stamp(p) for p in self._paths]
        if known is self._known and home is self._home and now == self._files:
            return
        around = self._around
        if home is not self._home:                     # it is read anew all the time: how strong, how quick
            around = (home.router, home.own, home.link and home.link.bssid,
                      sorted((p.bssid, p.ssid) for p in home.points.values()))
        another = known is not self._known or around != self._around or now != self._files
        self._known, self._home, self._around = known, home, around
        if not another:
            return
        self.stamp += 1
        self._stands.clear()
        if now != self._files:
            self._files = now
            self._read(self._box.config)

    def _read(self, config) -> None:
        self._list, self._said = room_book.load(config), places.places(config)
        self._names, self.bonds = device_names.load(config), device_bonds.load(config)
        self._ears = {e.mac.lower(): e.room for e in outpost_book.load(config).ears if e.mac}
        rooms, book = places.rooms(config), self._list
        self.waits = {k for k, (id_, _) in rooms.items() if not book.knows(id_)}
        spelt: Dict[str, str] = {}         # one spelling for each room that is only a word, the newest
        for k, (_, word) in rooms.items():
            if k in self.waits:
                spelt.setdefault(same_room(word), word)
        self._rooms = {}
        for k, (id_, word) in rooms.items():
            if k in self.waits:
                self._rooms[k] = id_, spelt[same_room(word)]
            elif book.home(id_) == book.here:
                self._rooms[k] = id_, book.name(id_) if book.room(id_) else ""
            else:                                      # who stands in a room of another home stands in none here
                self._said.pop(k, None)

    # --- who is who ---------------------------------------------------------------------------
    @staticmethod
    def entry(ident: str) -> str:
        """Under which key the lists of names and places have this ``Line.ident``."""
        return ident.lower()

    def lead(self, ident: str) -> str:
        return self.bonds.lead(self.entry(ident))

    def _entries(self, ident: str) -> Tuple[str, ...]:
        """Under which entries something may stand about this device, the one that counts first. An access
        point has an address for each band, and only one of them is in the scans: as long as nobody has bound
        them, it stands where the device beside whose address its own is stands."""
        own, book = self.entry(ident), self._box.known()
        if self.bonds.bond(own):
            return self.bonds.of(own)
        d = book.by_key(own) or book.by_mac(own)
        return tuple(dict.fromkeys((*self.bonds.of(d.key), own))) if d else (own,)

    def name(self, ident: str) -> str:
        """What the owner calls this device, "" when he calls it nothing."""
        return self.bonds.first(self._names, self.entry(ident)) or ""

    # --- in which room ------------------------------------------------------------------------
    def _room(self, ident: str) -> Tuple[str, str]:
        """Remembered until the next change: each line asks for it several times a second."""
        if ident not in self._stands:
            self._stands[ident] = next((self._rooms[k] for k in self._entries(ident) if k in self._rooms), ("", ""))
        return self._stands[ident]

    def written(self, ident: str) -> str:
        """The id of its room as it was written down, for whoever has learned something there. "" for none, and
        while the room is only a word."""
        return self._room(ident)[0]

    def shown(self, ident: str) -> str:
        """The id of its room as it is now: "" for none, also when the room was deleted."""
        return self._list.now(self.written(ident))

    def word(self, ident: str) -> str:
        """What its room is called now, "" for none."""
        return self._room(ident)[1]

    def put(self, ident: str, room: str) -> None:
        """Into the room of this name, "" into none. The spot ("on a shelf") stays while the room does. It is
        written at the lead; who is taken out of his room is it under all his entries, or an old room of
        another one would come up. OSError and ValueError as in ``places.set_place``."""
        config, room = self._box.config, places.room_of(room)
        if room and same_room(self.word(ident)) == same_room(room):
            return
        first, *others = self._entries(ident)
        if room and self.bonds.bond(first):
            others = []                    # they keep what they have, for the day when they are taken apart
        places.forget(config, others if room else [first, *others])
        if room:
            places.set_place(config, first, room, self._box.now())
        self.look()

    def put_in(self, ident: str, id_: str) -> Dict[str, Optional[dict]]:
        """Into the room with this id, "" into none, as :meth:`put`; but what is written beside the room stays.
        Returns what ``places.put_back`` needs to undo it."""
        first, *others = self._entries(ident)
        if id_ and self.bonds.bond(first):
            others = []
        before = places.set_rooms(self._box.config, {**dict.fromkeys(others, ""), first: id_}, self._box.now())
        self.look()
        return before

    def used(self) -> List[str]:
        """The owner's own words for rooms, the newest first."""
        return list(dict.fromkeys(filter(None, map(places.room_of, places.used(self._said, OFFER)))))

    # --- what the page calls it -----------------------------------------------------------------
    def _router(self) -> str:
        """The access point that the box is connected to: its line is always called ``ROUTER``."""
        link = self._box.home().link
        return link.bssid.lower() if link else ""

    def key(self, entry: str) -> str:
        """The page's name for this device, for good; one that has none yet gets the next."""
        entry = self.entry(entry)
        if entry in (BOX, self._router()):
            return BOX if entry == BOX else ROUTER
        table = self._table()
        if entry not in table:
            d, points = self._box.known().by_key(entry), self._box.home().points
            stands = entry in self._ears or mac_key(entry) in points
            carried = not stands and Lines._carried(d, d.mac if d else mac_key(entry), None)
            Lines("", keys=table).keep(entry, "p" if carried else "d")         # as its line will do it
            self.gave = True
        return table[entry]

    def of(self, key: Any) -> str:
        """The way back: which device the page means, "" for nobody."""
        if key in (BOX, ROUTER):
            return BOX if key == BOX else self._router()
        return next((entry for entry, k in self._table().items() if k == key), "")

    # --- what has no line now ---------------------------------------------------------------------
    def without_line(self, lines: Iterable[str] = ()) -> List[Thing]:
        """Every device of this home that may stand somewhere and has no line now. ``lines``: the idents of
        those that have one. Who is one device is one thing. Not among them: the box itself, devices that
        were only found in other networks, and what people carry about, unless the owner has put it into a
        room."""
        home, known = self._box.home(), self._box.known()
        mine = self._list.home_of(self._list.net)
        moved = mine is not None and len(mine.nets) > 1        # who was found behind the old router is at home, too
        found = [Thing(e, outpost_book.called(room), "ear", True, True) for e, room in self._ears.items()]
        for d in known.devices:
            stands = d.kind not in CARRIED and not private(d.mac) or bool(self.word(d.key))
            here = d.here is not False or moved and bool(self.shown(d.key))
            if here and d.mac not in home.own and d.kind != "appliance" and stands:
                found.append(Thing(d.key, d.name, "router" if d.mac and d.mac == home.router[1] else "fixed",
                                   d.name != device_kinds.called(d.kind, d.vendor), d.in_last_run))
        found += [Thing(p.bssid.lower(), p.ssid or "Access point", "router" if p.linked else "fixed",
                        False, p.linked) for p in home.points.values()]
        has, out = {self._entries(x)[0] for x in lines}, {}
        for x in found:                    # the first that is found of a device tells what it is
            first = self._entries(x.entry)[0]
            if first not in has and first not in out:
                name = self.name(first) or self.name(x.entry)
                out[first] = x._replace(entry=first, name=name or x.name, named=bool(name) or x.named)
        return list(out.values())


__all__ = ["BOX", "Thing", "Things"]
