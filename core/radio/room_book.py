# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The rooms of the home: one list for all of Sentinel. ``data/state/radio/rooms.json``.

A room has an id that never changes and that nobody sees. Whatever stands in a room, was learned in it
or happened there is kept under that id, so a new name changes one word in one file. A room that is
deleted, or joined to another one, stays in the list with a mark: nothing else is touched, and taking
the mark away brings back everything. The file is written whole and synced (``files.write_json``), so
after a power cut there is the old list or the new one.

    {"v": 1, "here": "h1a2b3c",
     "homes": [{"id": "h1a2b3c", "nets": ["02:00:00:00:00:01"], "name": "", "at": 1767186000.0}],
     "rooms": [{"id": "r0c4d1e", "home": "h1a2b3c", "name": "Study", "was": ["Office"], "at": ...,
                "floor": 0, "shape": [[0, 0, 4.0, 3.0]]},
               {"id": "r77aa01", ..., "gone": 1767190000.0},                 deleted
               {"id": "r5b2c3d", ..., "gone": 1767190500.0, "into": "r0c4d1e"}]}         joined

The order of the list is the order in which rooms are shown. ``floor`` and ``shape`` belong to the plan of
the home, and nobody needs one. Every other file keeps the name beside the id, as it was when it was
written: for a program from before this list, and so that a lost list can be made again.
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
from typing import (Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence,
                    Tuple)

from core import device_names
from core.radio import files

log = logging.getLogger("sentinel.radio")

VERSION = 1
MOST, GONE_MOST, WAS_MOST = 48, 48, 8      # rooms of one home; deleted ones of all; former names
HOMES_MOST, NETS_MOST = 12, 8
SHAPES_MOST, FAR = 8, 1000.0               # rectangles of one room; how far out one may lie
_ROOM, _HOME = re.compile(r"r[0-9a-f]{6}"), re.compile(r"h[0-9a-f]{6}")
_lock = threading.RLock()

NOT_SAVED = "It could not be saved. The card may be full."
NO_NAME = "Write a name first."
NOT_THERE = "There is no such room any more."
FULL = f"{MOST} rooms are the most."
SAME = "That is the same room."


def there_is(name: str) -> str:
    return f"There is a room {name} already. You can join the two."


@lru_cache(512)                            # the same few names every second
def same_room(name: str) -> str:
    """What two spellings of one room have in common: "Kitchen", "kitchen"."""
    return unicodedata.normalize("NFKC", name).casefold()


class NotDone(Exception):
    """Why not, in a sentence for the page."""


@dataclass(frozen=True)
class Room:
    id: str
    name: str
    home: str
    was: Tuple[str, ...] = ()              # former names, the newest first
    at: float = 0.0
    floor: int = 0
    shape: Tuple[Tuple[float, ...], ...] = ()      # x, y, width, height; (): not on the plan
    gone: float = 0.0                      # when it was deleted or joined, 0: it is there
    into: str = ""                         # ... to this one


@dataclass(frozen=True)
class Home:
    id: str
    nets: Tuple[str, ...] = ()             # the hardware addresses of its routers, the newest last
    name: str = ""
    at: float = 0.0


class Book(NamedTuple):
    rooms: Tuple[Room, ...] = ()
    homes: Tuple[Home, ...] = ()
    here: str = ""                         # the home in which the box is, or was last

    def _of(self, id_: str) -> Optional[Room]:
        return next((r for r in self.rooms if r.id == id_), None)

    def knows(self, id_: str) -> bool:
        """Also a deleted one."""
        return self._of(id_) is not None

    def _end(self, id_: str) -> Optional[Room]:
        """The room itself, or what it was joined to in the end."""
        room, seen = self._of(id_), {id_}
        while room and room.into and room.into not in seen:
            seen.add(room.into)
            room = self._of(room.into) or room
        return room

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

    def shown(self, home: str = "") -> List[Room]:
        """The rooms of a home (of the one where the box is), in the owner's order."""
        return [r for r in self.rooms if r.home == (home or self.here) and not r.gone]

    def deleted(self, home: str = "") -> List[Room]:
        """Those that can be brought back, the newest first."""
        return sorted((r for r in self.rooms if r.home == (home or self.here) and r.gone),
                      key=lambda r: -r.gone)

    def find(self, name: str, home: str = "") -> Optional[Room]:
        """The room of this name; if none has it now, the one that had it before."""
        key, there = same_room(device_names.clean(name)), self.shown(home)
        return next((r for r in there if same_room(r.name) == key), None) or next(
            (r for r in there if key in map(same_room, r.was)), None) if key else None

    def home_of(self, net: str) -> Optional[Home]:
        return next((h for h in self.homes if net and net in h.nets), None)


# --- the file ------------------------------------------------------------------------------------
def path(config) -> Path:
    return files.folder(config) / "rooms.json"


_read: Dict[str, Tuple[tuple, Book]] = {}


def stamp(config) -> tuple:
    """Changes whenever the list does: for whoever keeps something that was made of it."""
    try:
        st = path(config).stat()
        return st.st_mtime_ns, st.st_size, st.st_ino
    except OSError:
        return ()


def load(config) -> Book:
    """Never raises. The same object until the file is another one: this runs every second."""
    mark, where = stamp(config), str(path(config))
    if where not in _read or _read[where][0] != mark:
        _read[where] = mark, book_of(files.read_json(path(config)))
    return _read[where][1]


def book_of(said: Any) -> Book:
    """Whatever the file held; what makes no sense is left out."""
    said = said if isinstance(said, dict) else {}
    homes = {h.id: h for h in map(_home, _list(said.get("homes"))[:HOMES_MOST]) if h}
    rooms = {r.id: r for r in map(_room, _list(said.get("rooms"))) if r and r.home in homes}
    here = said.get("here")
    return Book(tuple(rooms.values()), tuple(homes.values()),
                here if here in homes else next(iter(homes), ""))


def written(book: Book) -> Dict[str, Any]:
    def plain(x: Any) -> Dict[str, Any]:
        return {k: v for k, v in vars(x).items() if v not in ((), 0.0, "") or k in ("id", "name")}
    return {"v": VERSION, "here": book.here, "homes": [plain(h) for h in book.homes],
            "rooms": [plain(r) for r in book.rooms]}


def _list(value: Any) -> list:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _names(value: Any, most: int) -> Tuple[str, ...]:
    return tuple(filter(None, (device_names.clean(v) for v in value[:most]
                               if isinstance(v, str)))) if isinstance(value, list) else ()


def _home(said: Mapping[str, Any]) -> Optional[Home]:
    id_ = said.get("id")
    if not isinstance(id_, str) or not _HOME.fullmatch(id_):
        return None
    return Home(id_, _names(said.get("nets"), NETS_MOST), device_names.clean(said.get("name")),
                files.number(said.get("at"), 0.0))


def _room(said: Mapping[str, Any]) -> Optional[Room]:
    id_, name, into = said.get("id"), device_names.clean(said.get("name")), said.get("into")
    if not isinstance(id_, str) or not _ROOM.fullmatch(id_) or not name:
        return None
    floor = said.get("floor")
    return Room(id_, name, str(said.get("home")), _names(said.get("was"), WAS_MOST),
                files.number(said.get("at"), 0.0),
                floor if type(floor) is int and -9 <= floor <= 99 else 0,
                shape(said.get("shape")) or (), files.number(said.get("gone"), 0.0),
                into if isinstance(into, str) and _ROOM.fullmatch(into) else "")


def shape(value: Any) -> Optional[Tuple[Tuple[float, ...], ...]]:
    """Rectangles [x, y, width, height]; None when it makes no sense."""
    if not isinstance(value, (list, tuple)) or len(value) > SHAPES_MOST:
        return None
    for box in value:
        if not isinstance(box, (list, tuple)) or len(box) != 4 or any(
                files.number(v) is None or abs(v) > FAR for v in box) or min(box[2:]) <= 0:
            return None
    return tuple(tuple(round(float(v), 3) for v in box) for box in value)


def _change(config, change: Callable[[Book], Book]) -> Book:
    """The one way to write it. ``NotDone`` with the reason when that is not possible."""
    with _lock:
        if path(config).exists() and not isinstance(files.read_json(path(config)), dict):
            path(config).replace(path(config).with_suffix(".damaged"))         # not lost silently
            log.error("the list of rooms was damaged; it is kept as rooms.damaged")
        old = load(config)
        new = change(old)
        if new != old:
            gone = sorted((r for r in new.rooms if r.gone), key=lambda r: -r.gone)
            meant = {r.into for r in new.rooms}
            drop = {r.id for r in gone[GONE_MOST:] if r.id not in meant}
            new = new._replace(rooms=tuple(r for r in new.rooms if r.id not in drop))
            try:
                files.write_json(path(config), written(new), durable=True)
            except OSError as error:
                raise NotDone(NOT_SAVED) from error
        return new


def _new(kind: str, taken: Iterable[str]) -> str:
    """Random, never counted: the records of the past outlive a restored backup, and there a number
    would mean another room."""
    taken = set(taken)
    while (id_ := kind + secrets.token_hex(3)) in taken:
        pass
    return id_


def _with(book: Book, id_: str, **changes: Any) -> Book:
    return book._replace(rooms=tuple(replace(r, **changes) if r.id == id_ else r
                                     for r in book.rooms))


def _there(book: Book, id_: Any) -> Room:
    room = book.room(id_) if isinstance(id_, str) else None
    if room is None or room.id != id_:
        raise NotDone(NOT_THERE)
    return room


def _free(book: Book, name: str, home: str, but: str = "") -> str:
    """The name as it is kept, if no other room has it."""
    name = device_names.clean(name)
    if not name:
        raise NotDone(NO_NAME)
    for room in book.shown(home):
        if room.id != but and same_room(room.name) == same_room(name):
            raise NotDone(there_is(room.name))
    return name


# --- what the owner does -------------------------------------------------------------------------
def add(config, name: str, home: str = "", now: float = 0.0) -> Room:
    """A new room, also before anything stands in it. One that was deleted under this name comes back
    with all that was in it."""
    made: List[Room] = []

    def change(book: Book) -> Book:
        book = book if book.here else _with_home(book, "", now or time.time())
        in_ = home or book.here
        called = _free(book, name, in_)
        if len(book.shown(in_)) >= MOST:
            raise NotDone(FULL)
        old = next((r for r in book.deleted(in_)
                    if not r.into and same_room(r.name) == same_room(called)), None)
        if old:
            made.append(replace(old, gone=0.0, name=called))
            return _with(book, old.id, gone=0.0, name=called)
        made.append(Room(_new("r", (r.id for r in book.rooms)), called, in_,
                         at=now or time.time()))
        return book._replace(rooms=(*book.rooms, made[0]))
    _change(config, change)
    return made[0]


def rename(config, id_: str, name: str) -> Room:
    def change(book: Book) -> Book:
        room = _there(book, id_)
        called = _free(book, name, room.home, but=id_)
        was = room.was if same_room(called) == same_room(room.name) else (room.name, *room.was)
        was = tuple(w for w in dict.fromkeys(was) if same_room(w) != same_room(called))
        return _with(book, id_, name=called, was=was[:WAS_MOST])
    return _change(config, change).room(id_)


def delete(config, id_: str, now: float = 0.0) -> Book:
    return _change(config, lambda b: _with(b, _there(b, id_).id, gone=now or time.time()))


def join(config, id_: str, into: str, now: float = 0.0) -> Book:
    """Two were one all the time: all of ``id_`` is in ``into`` from now on."""
    def change(book: Book) -> Book:
        a, b = _there(book, id_), _there(book, into)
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


def draw(config, id_: str, floor: Optional[int] = None, shape_: Any = None) -> Room:
    """Where it lies on the plan. ``shape_`` []: not on the plan any more."""
    def change(book: Book) -> Book:
        room, box = _there(book, id_), None if shape_ is None else shape(shape_)
        if shape_ is not None and box is None:
            raise NotDone("That is no shape of a room.")
        return _with(book, id_, floor=room.floor if floor is None else max(-9, min(99, floor)),
                     shape=room.shape if box is None else box)
    return _change(config, change).room(id_)


# --- the home ------------------------------------------------------------------------------------
def _with_home(book: Book, net: str, now: float) -> Book:
    home = Home(_new("h", (h.id for h in book.homes)), (net,) if net else (), "", now)
    return book._replace(homes=(*book.homes, home)[-HOMES_MOST:], here=home.id)


def enter(config, net: str, stand: Iterable[str] = (), now: float = 0.0) -> Book:
    """The box is in the network of this router. ``stand``: the rooms (ids) of the devices that are heard
    here and stand somewhere. A router that nobody knows is a new home; but where three devices or
    more that stand in one known home are heard, and they are more than half of those that stand
    anywhere, only the router is new."""
    def change(book: Book) -> Book:
        home = book.home_of(net)
        if home is None and book.homes and not any(h.nets for h in book.homes):
            home = book.homes[-1]                      # rooms from before any network was known
        if home is None:
            homes = [r.home for r in map(book.room, stand) if r]
            most = max(set(homes), key=homes.count, default="")
            home = next((h for h in book.homes if h.id == most), None) \
                if homes.count(most) >= 3 and 2 * homes.count(most) > len(homes) else None
        if home is None:
            return _with_home(book, net, now or time.time())
        nets = home.nets if net in home.nets else (*home.nets, net)[-NETS_MOST:]
        return book._replace(here=home.id, homes=tuple(
            replace(h, nets=nets) if h.id == home.id else h for h in book.homes))
    return _change(config, change) if net else load(config)


def gather(config, said: Iterable[Tuple[str, str]], now: float = 0.0) -> Dict[str, str]:
    """Rooms that other files speak of, as (id or "", name), become rooms of the list: when there was
    none yet, or when it was lost. Returns name -> id. May be done again and again."""
    found: Dict[str, str] = {}

    def change(book: Book) -> Book:
        book = book if book.here else _with_home(book, "", now or time.time())
        for id_, name in said:
            name = device_names.clean(name)
            if not name or id_ and book._of(id_):
                continue
            room = None if id_ else book.find(name)
            if room is None:
                if len(book.shown()) >= MOST:
                    continue
                room = Room(id_ if _ROOM.fullmatch(id_) else _new("r", (r.id for r in book.rooms)),
                            name, book.here, at=now or time.time())
                book = book._replace(rooms=(*book.rooms, room))
            found[same_room(name)] = room.id
        return book
    _change(config, change)
    return found


__all__ = ["Book", "FULL", "Home", "MOST", "NOT_SAVED", "NOT_THERE", "NotDone", "Room", "add", "back",
           "book_of", "delete", "draw", "enter", "gather", "join", "load", "order", "path",
           "rename", "same_room", "shape", "stamp", "there_is", "written"]
