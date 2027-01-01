# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The rooms of every home that the box has been in: one list for all of Sentinel.
``data/state/radio/rooms.json``.

A room has an id that never changes and that nobody sees. Whatever stands in a room, was learned in it
or happened there is kept under that id, so a new name changes one word in one file. A room that is
deleted, or joined to another one, stays in the list with a mark: nothing else is touched, and taking
the mark away brings back everything.

    {"v": 1, "net": "02:00:00:00:00:01",
     "homes": [{"id": "h1a2b3c", "name": "", "nets": ["02:00:00:00:00:01"], "at": 1767186000.0}],
     "rooms": [{"id": "r0c4d1e", "name": "Study", "home": "h1a2b3c", "was": ["Office"], "at": 1767186000.0,
                "net": "02:00:00:00:00:01"},
               {"id": "r77aa01", ..., "gone": 1767190000.0},                             deleted
               {"id": "r5b2c3d", ..., "gone": 1767190500.0, "into": "r0c4d1e"}],         joined
     "took": ["w1a2b3c"]}

**Homes.** The box is portable, and an office must not get the rooms of the flat. ``net`` is the router
behind which the box is now, by its hardware address, and the home of now is the one that has it among its
``nets``. A network in which nobody has said anything has no home, and its list is empty. Being somewhere
never makes a home (:func:`enter`); the first room does, or somebody who says "Another place" (``own``).
But a new router at home is a new network, too. So a home that somebody has begun by a first room, while the
box knows others, waits for a word (``new``): is it one of them (:func:`same`) or not? The homes stand in the
order of use, the newest last, and nothing goes by ``at``: this Pi has no clock of its own.

The order of the rooms is the order in which they are shown. Where a room lies is not said here: that is
the plan of the home (``floor_plan.py``), and nobody needs one. Every other file keeps the name beside the
id, as it was when it was written: for a program from before this list, and so that a lost list can be made
again (``room_first.py``). ``took``: walks of that older program that were taken over once.

After a power cut there is the old list or the new one. Before each write the present one becomes
``rooms.last.json``, and that is read whenever ``rooms.json`` cannot be.
"""
from __future__ import annotations

import logging
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Collection, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from core import device_names
from core.radio import files

log = logging.getLogger("sentinel.radio")

VERSION = 1
MOST, GONE_MOST, WAS_MOST = 48, 48, 8      # rooms of one home; deleted ones of it; former names
HOMES_MOST, NETS_MOST, TOOK_MOST = 24, 8, 100
_ROOM, _HOME = re.compile(r"r[0-9a-f]{6}"), re.compile(r"h[0-9a-f]{6}")
_lock = threading.RLock()

# Ready words for a place inside a room. ``places.py`` offers them beside those for rooms.
SPOTS = ("In a cupboard", "On a shelf", "On a table", "Behind the TV", "On the wall",
         "On the ceiling", "On the floor", "At a socket", "By the window", "By the door",
         "In a bag")

NOT_SAVED = "It could not be saved. The card may be full."
NO_NAME = "Write a name first."
A_SPOT = "That is a place inside a room. Give the room another name."
NOT_THERE = "There is no such room any more."
CHANGED = "It was changed somewhere else meanwhile."
FULL = f"{MOST} rooms are the most."
HOMES_FULL = f"{HOMES_MOST} places are the most. Forget the one used longest ago?"
NO_HOME = "There is no such place any more."
SAME = "That is the same room."
NO_NET = "The box is still looking for its network. Try again in a minute."


def there_is(name: str) -> str:
    return f"There is a room {name} already. You can join the two."


def is_back(name: str) -> str:
    return f"{name} is back."


@lru_cache(512)                            # the same few names every second
def same_room(name: str) -> str:
    """What two spellings of one room have in common: "Kitchen", "kitchen"."""
    return unicodedata.normalize("NFKC", name).casefold()


def name_of(text: Any) -> str:
    """What somebody typed, as the name of a room is kept: one line, and no comma, because in the place of a
    device ("Kitchen, On a shelf") that stands between the room and the spot in it."""
    return device_names.clean(str(text or "").replace(",", " "))


def is_id(value: Any) -> bool:
    """Does it look like the id of a room? Whether there is such a room is not asked."""
    return isinstance(value, str) and _ROOM.fullmatch(value) is not None


def is_home_id(value: Any) -> bool:
    return isinstance(value, str) and _HOME.fullmatch(value) is not None


class NotDone(Exception):
    """Why not, in a sentence for the page. ``join``: the id of the room that has the name already."""

    def __init__(self, why: str, join: str = "") -> None:
        super().__init__(why)
        self.join = join


@dataclass(frozen=True)
class Room:
    id: str
    name: str
    home: str
    was: Tuple[str, ...] = ()              # former names, the newest first; another spelling is one, too
    at: float = 0.0
    gone: float = 0.0                      # when it was deleted or joined, 0: it is there
    into: str = ""                         # ... to this one
    net: str = ""                          # the router behind which it was made


@dataclass(frozen=True)
class Home:
    id: str
    nets: Tuple[str, ...] = ()             # the hardware addresses of its routers, the newest last
    name: str = ""
    at: float = 0.0
    own: bool = False                      # somebody has said "Another place": it is never compared again
    new: bool = False                      # nobody has said yet whether it is one of the others


@dataclass(frozen=True)
class Book:
    """The whole list. It never changes: every change makes another one, so what is asked of it several times a
    second for each device is looked up and not searched."""
    rooms: Tuple[Room, ...] = ()
    homes: Tuple[Home, ...] = ()           # the one used last is the last one
    net: str = ""                          # the router of now, or of the last time
    took: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        home = self.home_of(self.net)
        for name, value in (("_by_id", {r.id: r for r in reversed(self.rooms)}), ("_by_home", {}),
                            ("_here", home.id if home else "")):
            object.__setattr__(self, name, value)

    def _replace(self, **changes: Any) -> "Book":
        return replace(self, **changes)

    # --- homes ------------------------------------------------------------------------------
    def home_of(self, net: str) -> Optional[Home]:
        """The home to which this router belongs. Should two of them name it, the one used last has it: with the
        other one the list would show now these rooms and now those."""
        return next((h for h in reversed(self.homes) if net and net in h.nets), None)

    def router(self, home: str, *nets: str) -> str:
        """The first of these routers that is one of this home, else the one that was used last there."""
        of = next((h.nets for h in self.homes if h.id == home), ())
        return next((n for n in nets if n in of), of[-1] if of else "")

    @property
    def here(self) -> str:
        """The home of now, "" while its network has none."""
        return self._here

    def others(self, net: str = "") -> List[Home]:
        """The homes with rooms to which this router (that of now) does not belong, the one used last at the end."""
        full, mine = {r.home for r in self.rooms if not r.gone}, self.home_of(net or self.net)
        return [h for h in self.homes if h.id in full and h is not mine]

    @property
    def new(self) -> bool:
        """Is it still open whether the network of now belongs to one of the homes?"""
        home = self.home_of(self.net)
        return home is None or home.new

    # --- one room, by its id ------------------------------------------------------------------
    def _of(self, id_: str) -> Optional[Room]:
        return self._by_id.get(id_)

    def knows(self, id_: str) -> bool:
        """Also a deleted one."""
        return self._of(id_) is not None

    def home(self, id_: str) -> str:
        """The home in which this room is, or was; "" when nobody knows it."""
        room = self._of(id_)
        return room.home if room else ""

    def net_of(self, id_: str) -> str:
        """The router behind which this room was made, "" when nobody knows it."""
        room = self._of(id_)
        return room.net if room else ""

    def _end(self, id_: str) -> Optional[Room]:
        """The room itself, or what it was joined to in the end."""
        room, seen = self._of(id_), {id_}
        while room and room.into and room.into not in seen:
            seen.add(room.into)
            room = self._of(room.into) or room
        return room

    def end(self, id_: str) -> str:
        """The id of that room, also of a deleted one; "" when nobody knows it."""
        room = self._end(id_)
        return room.id if room else ""

    def room(self, id_: str) -> Optional[Room]:
        """The room that this id means now. None: deleted, or never there."""
        room = self._end(id_)
        return room if room and not room.gone else None

    def now(self, id_: str) -> str:
        """The id under which it is shown now, "" for a deleted one."""
        room = self.room(id_)
        return room.id if room else ""

    def name(self, id_: str, then: str = "") -> str:
        """As it is called now. ``then``: what a record of the past says; it is used when the room
        is not there any more."""
        room = self.room(id_)
        old = None if room else self._end(id_)
        return room.name if room else then or (old.name if old else "")

    def names(self, ids: Iterable[str]) -> str:
        """"Kitchen, Bedroom": where somebody went through, each room once. No name has a comma in it."""
        return ", ".join(dict.fromkeys(filter(None, map(self.name, ids))))

    # --- the rooms of a home; None: of the one of now -------------------------------------------
    def _in(self, home: Optional[str]) -> Tuple[Room, ...]:
        in_ = self.here if home is None else home
        if in_ not in self._by_home:
            self._by_home[in_] = tuple(r for r in self.rooms if r.home == in_)
        return self._by_home[in_]

    def shown(self, home: Optional[str] = None) -> List[Room]:
        """In the owner's order."""
        return [r for r in self._in(home) if not r.gone]

    def deleted(self, home: Optional[str] = None) -> List[Room]:
        """Those that can be brought back, the newest first; also those that were joined to others."""
        return sorted((r for r in self._in(home) if r.gone), key=lambda r: -r.gone)

    def named(self, name: str, home: Optional[str] = None) -> Optional[Room]:
        """The room that is shown under this name."""
        key = same_room(name_of(name))
        return next((r for r in self.shown(home) if key and same_room(r.name) == key), None)

    def meant(self, name: str, home: Optional[str] = None) -> Optional[Room]:
        """The room that this word means in a file from before: one that is shown, else one that had the
        name before, else one that was joined to another (as it was written: its ``into`` does the rest),
        else a deleted one, which stays deleted. None: nobody knows the word."""
        key, gone = same_room(name_of(name)), self.deleted(home)
        if not key:
            return None

        def had(room: Room) -> bool:
            return key in map(same_room, (room.name, *room.was))
        return self.named(name, home) or next(filter(had, self.shown(home)), None) \
            or next((r for r in gone if r.into and had(r)), None) or next(filter(had, gone), None)


# --- the file ------------------------------------------------------------------------------------
def path(config) -> Path:
    return files.folder(config) / "rooms.json"


def last_path(config) -> Path:
    """The list as it was before its last change."""
    return path(config).with_name("rooms.last.json")


_read: Dict[str, Tuple[tuple, Book]] = {}
_at: Dict[str, Tuple[str, str]] = {}       # the two files as text: this is asked many times a second, and to
#                                            put a path together costs five times as much as the look


def _where(config) -> Tuple[str, str]:
    root = str(config.root)
    if root not in _at:
        _at[root] = str(path(config)), str(last_path(config))
    return _at[root]


def stamp(config) -> tuple:
    """Changes whenever the list does: for whoever keeps something that was made of it."""
    list_, last = _where(config)
    return files.stamp(list_), files.stamp(last)


def lost(config) -> bool:
    """Is there neither the list nor the one before it, or can nobody read them?"""
    return _said(path(config)) is None and _said(last_path(config)) is None


def load(config) -> Book:
    """Never raises. The same object until the file is another one: this runs every second."""
    mark, where = stamp(config), _where(config)[0]
    if where not in _read or _read[where][0] != mark:
        said = _said(path(config))
        _read[where] = mark, book_of(_said(last_path(config)) if said is None else said)
    return _read[where][1]


def _said(path_: Path) -> Optional[dict]:
    """What this file says, None when it cannot be read or is one of a later program."""
    said = files.read_json(path_)
    return said if isinstance(said, dict) and files.number(said.get("v"), 0) <= VERSION else None


def book_of(said: Any) -> Book:
    """Whatever the file held; what makes no sense is left out."""
    said = said if isinstance(said, dict) else {}
    homes = {h.id: h for h in map(_home, _list(said.get("homes"))[-HOMES_MOST:]) if h}
    rooms = {r.id: r for r in map(_room, _list(said.get("rooms"))) if r and r.home in homes}
    net = said.get("net")
    return Book(tuple(rooms.values()), tuple(homes.values()), net if isinstance(net, str) else "",
                _names(said.get("took"), TOOK_MOST))


def written(book: Book) -> Dict[str, Any]:
    def plain(x: Any) -> Dict[str, Any]:
        return {k: v for k, v in vars(x).items() if v not in ((), 0.0, "", False) or k in ("id", "name")}
    return {"v": VERSION, "net": book.net, "homes": [plain(h) for h in book.homes],
            "rooms": [plain(r) for r in book.rooms], "took": list(book.took)}


def _list(value: Any) -> list:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _names(value: Any, most: int) -> Tuple[str, ...]:
    return tuple(filter(None, (device_names.clean(v) for v in value[:most]
                               if isinstance(v, str)))) if isinstance(value, list) else ()


def _home(said: Mapping[str, Any]) -> Optional[Home]:
    id_ = said.get("id")
    if not is_home_id(id_):
        return None
    return Home(id_, _names(said.get("nets"), NETS_MOST), device_names.clean(said.get("name")),
                files.number(said.get("at"), 0.0), said.get("own") is True, said.get("new") is True)


def _room(said: Mapping[str, Any]) -> Optional[Room]:
    id_, name, into = said.get("id"), device_names.clean(said.get("name")), said.get("into")
    if not is_id(id_) or not name:
        return None
    return Room(id_, name, str(said.get("home")), _names(said.get("was"), WAS_MOST),
                files.number(said.get("at"), 0.0), files.number(said.get("gone"), 0.0),
                into if is_id(into) else "", device_names.clean(said.get("net")))


def _change(config, change: Callable[[Book], Book]) -> Book:
    """The one way to write it. ``NotDone`` with the reason when that is not possible."""
    with _lock:
        old = load(config)
        new = _in_order(change(old))
        if new == old:
            return old
        try:
            present = _said(path(config))
            if present is not None:                    # else the one before it is the better one
                files.write_json(last_path(config), present, durable=True)
            files.keep(path(config), written(new))
        except OSError as error:
            raise NotDone(NOT_SAVED) from error
        return new


def _in_order(book: Book) -> Book:
    """The home of now is the one used last. Of the deleted rooms of a home only the newest stay, and those
    into which others were joined."""
    here = book.home_of(book.net)
    if here is not None and book.homes[-1] is not here:
        book = book._replace(homes=(*(h for h in book.homes if h is not here), here))
    meant = {r.into for r in book.rooms}
    drop = {r.id for h in book.homes for r in book.deleted(h.id)[GONE_MOST:] if r.id not in meant}
    return book._replace(rooms=tuple(r for r in book.rooms if r.id not in drop)) if drop else book


def _new(kind: str, taken: Iterable[str]) -> str:
    """Random, never counted: the records of the past outlive a restored backup, and there a number
    would mean another room."""
    taken = set(taken)
    while (id_ := kind + secrets.token_hex(3)) in taken:
        pass
    return id_


def new_home_id(taken: Iterable[str]) -> str:
    return _new("h", taken)


def _with(book: Book, id_: str, **changes: Any) -> Book:
    return book._replace(rooms=tuple(replace(r, **changes) if r.id == id_ else r
                                     for r in book.rooms))


def _there(book: Book, id_: Any) -> Room:
    room = book.room(id_) if isinstance(id_, str) else None
    if room is None or room.id != id_:
        raise NotDone(NOT_THERE)
    return room


def _good(name: Any) -> str:
    """The name as it is kept, if a room may be called so."""
    name = name_of(name)
    if not name:
        raise NotDone(NO_NAME)
    if same_room(name) in map(same_room, SPOTS):
        raise NotDone(A_SPOT)
    return name


def _free(book: Book, name: Any, home: str, but: str = "") -> str:
    """... and if no other room of this home has it."""
    name = _good(name)
    there = book.named(name, home)
    if there is not None and there.id != but:
        raise NotDone(there_is(there.name), there.id)
    return name


# --- what the owner does -------------------------------------------------------------------------
THERE, BACK, NEW = "there", "back", "new"  # what became of a word that somebody typed


def typed(config, name: str, home: str = "", net: str = "", now: float = 0.0) -> Tuple[Room, str]:
    """The room that a person means who writes this word: the one of that name that is shown, else one that
    was deleted or joined to another, which comes back with all that stood in it, else a new one; and which
    of the three it was. ``home``: that of the device of which he speaks; without one that of the router
    ``net``, or of the router of now. Where there is none yet, this is its first room."""
    made: List[Tuple[Room, str]] = []

    def change(book: Book) -> Book:
        called = _good(name)
        book, in_ = (book, home) if home in {h.id for h in book.homes} else \
            _with_home(book, net or book.net, now, new=bool(book.others(net)))
        there = book.named(called, in_)
        if there is not None:
            made.append((there, THERE))
            return book
        if len(book.shown(in_)) >= MOST:
            raise NotDone(FULL)
        old = next((r for r in book.deleted(in_) if same_room(r.name) == same_room(called)), None)
        if old is not None:
            made.append((replace(old, name=called, gone=0.0, into=""), BACK))
            return _with(book, old.id, name=called, gone=0.0, into="")
        made.append((Room(_new("r", (r.id for r in book.rooms)), called, in_, at=now or time.time(),
                          net=book.router(in_, net, book.net)), NEW))
        return book._replace(rooms=(*book.rooms, made[0][0]))
    _change(config, change)
    return made[0]


def add(config, name: str, now: float = 0.0) -> Room:
    """A room in the home of now, also before anything stands in it: as :func:`typed`, but ``NotDone`` when a
    room of that name is there."""
    with _lock:
        book = load(config)
        _free(book, name, book.here)
        return typed(config, name, now=now)[0]


def rename(config, id_: str, name: str, before: Optional[str] = None) -> Room:
    """``before``: only if it is still called so, for whoever takes a new name back."""
    def change(book: Book) -> Book:
        room = _there(book, id_)
        if before is not None and room.name != before:
            raise NotDone(CHANGED)
        called = _free(book, name, room.home, but=id_)
        was = tuple(w for w in dict.fromkeys((room.name, *room.was)) if w != called)
        return _with(book, id_, name=called, was=was[:WAS_MOST])
    return _change(config, change).room(id_)


def delete(config, id_: str, now: float = 0.0) -> Book:
    return _change(config, lambda b: _with(b, _there(b, id_).id, gone=now or time.time()))


def join(config, id_: str, into: str, now: float = 0.0) -> Book:
    """Two were one all the time: all of ``id_`` is in ``into`` from now on. Also a deleted one: when another
    room has its name meanwhile it can only come back like this."""
    def change(book: Book) -> Book:
        a, b = book._of(id_) if isinstance(id_, str) else None, _there(book, into)
        if a is None or a.home != b.home:
            raise NotDone(NOT_THERE)
        if a.id == b.id:
            raise NotDone(SAME)
        return _with(book, a.id, gone=now or time.time(), into=b.id)
    return _change(config, change)


def back(config, id_: str) -> Room:
    """A deleted room is there again, or the two that were joined are two again."""
    def change(book: Book) -> Book:
        room = book._of(id_)
        if room is None or not room.gone:
            raise NotDone(NOT_THERE)
        if len(book.shown(room.home)) >= MOST:
            raise NotDone(FULL)
        _free(book, room.name, room.home)
        return _with(book, id_, gone=0.0, into="")
    return _change(config, change).room(id_)


def order(config, ids: Sequence[str]) -> Book:
    """These rooms first, in this order; whoever is not named stays behind them."""
    def change(book: Book) -> Book:
        at = {k: n for n, k in enumerate(dict.fromkeys(ids))}
        return book._replace(rooms=tuple(sorted(book.rooms, key=lambda r: at.get(r.id, len(at)))))
    return _change(config, change)


# --- the homes -----------------------------------------------------------------------------------
def enter(config, net: str) -> Book:
    """The box is behind this router now. If it has a home, that is the one used last. Never makes one."""
    return _change(config, lambda b: b._replace(net=net)) if net else load(config)


def home_for(config, net: str = "", own: bool = False, now: float = 0.0) -> Home:
    """The home of this router (of the one of now), made when it has none: something is to be kept in it.
    ``own``: somebody has said that this is a place of its own, whatever stands there."""
    made: List[Home] = []

    def change(book: Book) -> Book:
        book, id_ = _with_home(book, net or book.net, now)
        if own:
            book = book._replace(homes=tuple(replace(h, own=True, new=False) if h.id == id_ else h
                                             for h in book.homes))
        made.append(next(h for h in book.homes if h.id == id_))
        return book
    _change(config, change)
    return made[0]


def same(config, id_: str, now: float = 0.0) -> Book:
    """The network of now belongs to this home: it only has a new router. The rooms that somebody has made there
    meanwhile move into it, behind its own; two of one name are one from now on."""
    def change(book: Book) -> Book:
        if not book.net:
            raise NotDone(NO_NET)
        home, made = next((h for h in book.homes if h.id == id_), None), book.home_of(book.net)
        if home is None:
            raise NotDone(NO_HOME)
        if made is home:
            return book
        moves, stay = [], [r for r in book.rooms if made is None or r.home != made.id]
        for r in book.rooms if made else ():
            if r.home == made.id:
                there = None if r.gone else book.named(r.name, id_)
                moves.append(replace(r, home=id_) if there is None else
                             replace(r, home=id_, gone=now or time.time(), into=there.id))
        nets = tuple(dict.fromkeys((*home.nets, *(made.nets if made else ()), book.net)))
        homes = [h for h in book.homes if h not in (home, made)]
        return book._replace(rooms=(*stay, *moves), homes=(*homes, replace(home, nets=nets[-NETS_MOST:])))
    return _change(config, change)


def apart(config, goes: Collection[str], stays: Collection[str], now: float = 0.0
          ) -> Tuple[Dict[str, str], Dict[str, str]]:
    """The network of now is a place of its own, and no longer one of the home in which it is. Each room belongs
    to the place where it was made, with all that was learned in it, and so does a deleted one. ``goes``, ``stays``:
    the rooms (``Book.end``) in which something of this place stands, and something of the home. Who stands in one
    that was made at the other place gets one of the same name: the one that had become one with it, or a new one,
    which is deleted when that one is. Returns these for the new home and for the old one:
    ``{room: the one that stands for it}``."""
    ours: Dict[str, str] = {}
    left: Dict[str, str] = {}

    def change(book: Book) -> Book:
        net, old = book.net, book.home_of(book.net)
        if old is None or set(old.nets) <= {net}:
            raise NotDone(NO_HOME)
        rest = replace(old, nets=tuple(n for n in old.nets if n != net))
        new, id_ = _with_home(book._replace(homes=tuple(rest if h is old else h for h in book.homes)), net, now)
        rooms = [r for r in book.rooms if r.home != old.id]
        for home, behind, needs, instead in ((id_, net, goes, ours), (old.id, rest.nets[-1], stays, left)):
            made = [r for r in book.rooms if r.home == old.id and (r.net == net) == (home == id_)]
            shown, ids = {same_room(r.name): r.id for r in made if not r.gone}, {r.id for r in made}
            for r in made:
                end = book._end(r.id) or r
                if r.into and end.id in ids:
                    r = replace(r, into=end.id)
                elif r.into and end.gone:              # deleted together with the one of the other place
                    instead.setdefault(end.id, r.id)
                    r = replace(r, into="")
                elif r.into:                           # a room again, or a part of the one that has the name now
                    there = instead.setdefault(end.id, shown.setdefault(same_room(r.name), r.id))
                    r = replace(r, gone=0.0, into="") if there == r.id else replace(r, into=there)
                rooms.append(replace(r, home=home))
            for r in book.rooms:
                if r.id in needs and r.id not in ids and r.id not in instead:
                    there = "" if r.gone else shown.get(same_room(r.name), "")
                    instead[r.id] = there or _new("r", (x.id for x in (*book.rooms, *rooms)))
                    if not there:
                        rooms.append(Room(instead[r.id], r.name, home, at=now or time.time(), gone=r.gone, net=behind))
        return new._replace(rooms=tuple(rooms), homes=tuple(replace(h, own=True) if h.id == id_ else h
                                                            for h in new.homes))
    _change(config, change)
    return ours, left


def forget_home(config, id_: str) -> Book:
    """This home and all its rooms are gone, and cannot be brought back. Never the one of now."""
    def change(book: Book) -> Book:
        if id_ == book.here or id_ not in {h.id for h in book.homes}:
            raise NotDone(NO_HOME)
        return book._replace(homes=tuple(h for h in book.homes if h.id != id_),
                             rooms=tuple(r for r in book.rooms if r.home != id_))
    return _change(config, change)


def _with_home(book: Book, net: str, now: float, new: bool = False) -> Tuple[Book, str]:
    """The book with a home for this router, and its id. A new one pushes out the one used longest ago of
    those without a room. A home with rooms never goes by itself, also when all of them are deleted."""
    there = book.home_of(net)
    if there is not None:
        return book, there.id
    if not net:
        raise NotDone(NO_NET)
    homes, full = book.homes, {r.home for r in book.rooms}
    if len(homes) >= HOMES_MOST:
        empty = next((h for h in homes if h.id not in full), None)
        if empty is None:
            raise NotDone(HOMES_FULL)
        homes = tuple(h for h in homes if h is not empty)
    made = Home(_new("h", (h.id for h in book.homes)), (net,), at=now or time.time(), new=new)
    return book._replace(homes=(*homes, made)), made.id


# --- from before there was this list ---------------------------------------------------------------
def take(config, said: Iterable[Tuple[str, str]], now: float = 0.0,
         ids: Mapping[Tuple[str, str], str] = {}) -> Dict[Tuple[str, str], str]:
    """Rooms of which other files speak only by a word: ``(router, "Kitchen")``. Gives the id that each of
    them means (``Book.meant``). Only a word that nobody knows makes a room, and with it its router gets a
    home. May be done again and again. A word for which the list has no room left is not in the answer. ``ids``: what
    stands beside the word there, when the list does not know it: then the room was made by a change that was lost
    with the list, and it comes back with this id, under which the plan and the walks have it."""
    found: Dict[Tuple[str, str], str] = {}

    def change(book: Book) -> Book:
        for net, word in said:
            try:
                name = _good(word)
                grown, in_ = _with_home(book, net, now)
                room = grown.meant(name, in_)
                if room is None:
                    if len(grown.shown(in_)) >= MOST:
                        raise NotDone(FULL)
                    had = ids.get((net, word), "")
                    id_ = had if is_id(had) and not grown.knows(had) else _new("r", (r.id for r in grown.rooms))
                    room = Room(id_, name, in_, at=now or time.time(), net=net)
                    grown = grown._replace(rooms=(*grown.rooms, room))
            except NotDone as why:
                log.warning("a room from before there was a list of rooms stays a word: %s", why)
                continue
            book, found[net, word] = grown, room.id
        return book
    _change(config, change)
    return found


def took(config, walk: str) -> Book:
    """This walk of the older program was taken over, and never is again, also when it is forgotten here."""
    return _change(config, lambda b: b if walk in b.took else b._replace(took=(*b.took, walk)[-TOOK_MOST:]))


def make_again(config, book: Book) -> Book:
    """The list was lost, and this is what the other files still say of it (``room_first.py``)."""
    return _change(config, lambda _lost: book)


__all__ = ["A_SPOT", "BACK", "Book", "CHANGED", "FULL", "HOMES_FULL", "HOMES_MOST", "Home", "MOST", "NEW",
           "NOT_SAVED", "NOT_THERE", "NO_HOME", "NO_NAME", "NO_NET", "NotDone", "Room", "SPOTS", "THERE", "add",
           "apart", "back", "book_of", "delete", "enter", "forget_home", "home_for", "is_back", "is_home_id",
           "is_id", "join", "last_path", "load", "lost", "make_again", "name_of", "new_home_id", "order", "path",
           "rename", "same", "same_room", "stamp", "take", "there_is", "took", "typed", "written"]
