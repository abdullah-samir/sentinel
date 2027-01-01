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
  line gets its key from the same table, and it is the one that its line will have. One of several entries
  has one key, that of its row (``motion_one.Rows``).

In which room a device stands is its place, as somebody has written it down on Assets, in "Find it" or here,
so all of them say the same. Its room has two ids:

* :meth:`Things.written`: as it was written down. This one goes to whatever has *learned* something in the
  room, the walk and its model. So a room that is deleted or joined changes nothing there, and nothing has to
  be examined anew.
* :meth:`Things.shown`: the room as it is now. This one goes to whatever is said, drawn or counted.

All of it comes from some small files and from the address book. They are only read when they are others.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, MutableMapping, NamedTuple, Optional, Set, Tuple

from core import device_bonds, device_kinds, device_names
from core.device_bonds import Bonds
from core.oui import mac_key
from core.radio import files, outpost_book, places, room_book
from core.radio.known import private
from core.radio.motion_lines import ROUTER, Lines
from core.radio.motion_one import Rows, age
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
    """``keys``: gives the table of the network of now, entry -> key of the page (``Place.keys``); ``rows``: the
    same for a device of several entries, by its lead (``Place.rows``)."""

    def __init__(self, box: Any, keys: Callable[[], Dict[str, str]],
                 rows: Optional[Callable[[], MutableMapping[str, str]]] = None) -> None:
        own: Dict[str, str] = {}
        self._box, self._table, self._kept = box, keys, rows or (lambda: own)
        # As text and only once: this is asked every second, day and night, and a Path costs more than the look.
        self._paths = [str(of(box.config)) for of in (places.path, room_book.path, room_book.last_path,
                                                      device_names.path, device_bonds.path, outpost_book.path)]
        self.stamp = 0                     # another number as soon as anything here may say something else
        self.gave = False                  # somebody got a new key that the card does not have yet
        self.bonds = Bonds()
        self.rows = Rows(lambda: self.bonds, self._kept, self._of_left)        # the lines of now, by device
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
        self._unnamed: Set[str] = set()    # entries whose name was taken away since the start
        self._called: Dict[Tuple[str, str], str] = {}          # what was asked for since the last change: names ...
        self._placed: Dict[str, str] = {}                      # ... and places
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
        for found in (self._stands, self._called, self._placed):
            found.clear()
        if now != self._files:
            self._files = now
            self._read(self._box.config)

    def _read(self, config) -> None:
        self._list, self._said = room_book.load(config), places.places(config)
        names, self.bonds = device_names.load(config), device_bonds.load(config)
        self._unnamed = (self._unnamed | (self._names.keys() - names.keys())) - names.keys()
        self._names = names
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

    def entries(self, ident: str) -> Tuple[str, ...]:
        """Under which entries something may stand about this device, the one that counts first. An access
        point has an address for each band, and only one of them is in the scans: as long as nobody has bound
        them, it stands where the device beside whose address its own is stands."""
        own, book = self.entry(ident), self._box.known()
        if self.bonds.bond(own):
            return self.bonds.of(own)
        d = book.by_key(own) or book.by_mac(own)
        return tuple(dict.fromkeys((*self.bonds.of(d.key), own))) if d else (own,)

    _entries = entries                     # J: parts L and R still call it so; goes with them

    def name(self, ident: str) -> str:
        """What the owner calls this device, "" when he calls it nothing."""
        return self.bonds.first(self._names, self.entry(ident)) or ""

    def names(self, ident: str) -> Dict[str, str]:
        """The same for each entry of it that has a name of its own."""
        return {k: self._names[k] for k in self.bonds.of(self.entry(ident)) if k in self._names}

    def called(self, ident: str, own: str = "") -> str:
        """What the page calls it: what its owner says, else what the scans know of it, else what it is. ``own``:
        what the line itself is called; that is all there is of a device with one entry."""
        if (ident, own) not in self._called:           # each device is asked for once a second, at least
            self._called[ident, own] = self._name_of(ident, own)
        return self._called[ident, own]

    def _name_of(self, ident: str, own: str) -> str:
        entry, book = self.entry(ident), self._box.known()
        name, bond = self.name(entry), self.bonds.bond(entry)
        if name:
            return name
        # The address book hears only later that a name was taken away.
        found = [(d, device_kinds.called(d.kind, d.vendor), d.named and k in self._unnamed)
                 for k in self.bonds.of(entry) if (d := book.by_key(k)) is not None]
        if bond is None:
            return next((what for d, what, gone in found if gone and own == d.name), own)
        # Not only what it is, and not "_gateway", as the Pi itself calls whoever is its router.
        said = [d.name for d, what, gone in found if d.name != what and not gone and d.name[:1] != "_"]
        return next(iter((*said, *(what for d, what, _ in found if d.kind != "phone"))), "") \
            or ("Router" if self.is_router(entry) else own)

    def is_router(self, ident: str) -> bool:
        """Is it the router: is one of its entries the router's address on the cable, or the access point that the
        box is connected to?"""
        return not {self._box.home().router[1].lower(), self._router()}.isdisjoint(self.bonds.of(self.entry(ident)))

    # --- in which room ------------------------------------------------------------------------
    def _room(self, ident: str) -> Tuple[str, str]:
        """Remembered until the next change: each line asks for it several times a second."""
        if ident not in self._stands:
            self._stands[ident] = next((self._rooms[k] for k in self.entries(ident) if k in self._rooms), ("", ""))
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

    def place(self, ident: str) -> str:
        """The whole text of its place, "Kitchen, On a shelf": of the first of its entries that has one."""
        if ident not in self._placed:
            self._placed[ident] = (self.bonds.first(self._said, self.entry(ident)) or {}).get("place", "")
        return self._placed[ident]

    def put(self, ident: str, room: str) -> None:
        """Into the room of this name, "" into none. The spot ("on a shelf") stays while the room does. It is
        written at the lead; who is taken out of his room is it under all his entries, or an old room of
        another one would come up. OSError and ValueError as in ``places.set_place``."""
        config, room = self._box.config, places.room_of(room)
        if room and same_room(self.word(ident)) == same_room(room):
            return
        first, *others = self.entries(ident)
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
        """The page's name for this device, for good; one that has none yet gets the next. Several entries that are
        one device have one name: that of its row, also while none of its lines is there."""
        entry = self.entry(entry)
        if entry == BOX:
            return BOX
        table, of = self._table(), self.bonds.of(entry)
        row = self.rows.of_lead(of[0]) or self.rows.of(table.get(entry, ""))
        if row is not None and row.lead == of[0]:
            return row.key
        keys = [table[k] for k in of if k in table]
        if len(of) > 1 and self._kept().get(of[0]) in keys:
            return self._kept()[of[0]]
        if self._router() in of:
            return ROUTER
        if not keys:
            entry = of[0]
            d, points = self._box.known().by_key(entry), self._box.home().points
            stands = entry in self._ears or mac_key(entry) in points
            carried = not stands and Lines._carried(d, d.mac if d else mac_key(entry), None)
            keys = [Lines("", keys=table).keep(entry, "p" if carried else "d")]        # as its line will do it
            self.gave = True
        return min(keys, key=age)

    def _of_left(self, key: str) -> str:
        """The key of the device of this line, which is not there any more."""
        entry = self.of(key)
        return self.key(entry) if entry else key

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
        room. Who was put into a room of this home is there, also when no scan has ever met it."""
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
        rooms = {r.id for r in self._list.shown()}
        found += [Thing(k, "", "fixed", False, False) for k, (id_, _) in self._rooms.items()
                  if self._list.now(id_) in rooms and not (known.by_key(k) or known.by_mac(k))]
        has, out = {self.entries(x)[0] for x in lines}, {}
        for x in found:                    # the first that is found of a device tells what it is
            first = self.entries(x.entry)[0]
            if first in out:
                out[first] = out[first]._replace(last=out[first].last or x.last,
                                                 kind="router" if x.kind == "router" else out[first].kind)
            elif first not in has:
                name = self.name(first) or self.name(x.entry)
                out[first] = x._replace(entry=first, name=name or self.called(first, x.name), named=bool(name) or x.named)
        return list(out.values())


__all__ = ["BOX", "Thing", "Things"]
