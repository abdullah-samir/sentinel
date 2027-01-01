# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which extra ears there are: ``data/state/radio/outposts.json``, readable by its owner only.

An ear is known by its key, which was made when it was set up and which only the box and this one
ear have. So this file is as secret as a saved Wi-Fi network: it is in a backup like those, or a
restored box would not know its ears any more, and no key is ever in a log, on a page or in an
error message.

An ear that is forgotten still has the name and the password of the Wi-Fi in it. It is told to
forget them (``outposts.py``), and because it may be unplugged just then, its key stays here for a
while on a list of its own.

An ear is a new device in the owner's own network. The one place where names of devices come from
is ``core.device_names``, and where they stand ``core.radio.places``. So the ear gets its name and
its room there, before it is in the network for the first time, and every page, report, scan and
alarm calls it by them. Its room stands here as well, with its id in the list of rooms (``in``): what the
walk has learned with this ear counts only in that room. So whoever says where an ear stands says it here
(:func:`place`, :func:`write_down`), and what has come another way is brought in (:func:`follow`).

Reading never raises. What can be read is used, and a damaged file is kept beside the new one.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from core import device_names
from core.oui import mac_key
from core.radio import files, places, room_book
from core.radio.outpost import KEY_BYTES, ear_id

log = logging.getLogger("sentinel.radio")

LETTERS = "bcdefghi"                       # "a" would be the box itself
MOST = len(LETTERS)
GONE_MOST, GONE_DAYS = 16, 90              # so many forgotten ones are remembered, for so long
SAID = "Radar ear"                         # what such a device is called: "Radar ear, Kitchen"
_lock = threading.RLock()

FULL = f"There are {MOST} ears already. Forget one of them first."
NO_ROOM = "Choose the room first."
NEEDS_ROOM = "An extra ear needs a room. Say where it stands now."
NOT_THERE = "There is no such ear any more."
NOT_SAVED = "It could not be saved. Is the card full?"


class NotDone(Exception):
    """Why not, in words for the owner."""


@dataclass(frozen=True)
class Ear:
    letter: str
    key: bytes = field(repr=False)
    room: str = ""
    mac: str = ""                          # its own address in the Wi-Fi
    network: str = ""                      # the address of the router there
    wifi: str = ""                         # the name of its Wi-Fi: a router can be replaced
    since: float = 0.0                     # when it was set up, epoch
    heard: float = 0.0                     # when it was heard for the first time; 0: never
    gone: float = 0.0                      # when it was forgotten; 0: it is not
    told: bool = False                     # ... and has it been told to forget the password?
    room_id: str = ""                      # of ``room``, as it was written down; "": not in the list yet

    @property
    def id(self) -> int:
        return ear_id(self.key)


@dataclass(frozen=True)
class Book:
    ears: Tuple[Ear, ...] = ()             # by letter
    gone: Tuple[Ear, ...] = ()             # forgotten ones, the latest first
    last: Mapping[str, float] = field(default_factory=dict)    # letter -> when it was given away
    sensor: Mapping[str, str] = field(default_factory=dict)    # the USB marks of the box's own
    #                                        sensor board, so that no set-up ever writes to it

    def ear(self, letter: str) -> Optional[Ear]:
        return next((e for e in self.ears if e.letter == letter), None)

    def with_mac(self, mac: str) -> Optional[Ear]:
        """The ear that is this device, if it is one."""
        mac = mac_key(mac)
        return next((e for e in self.ears if mac and e.mac == mac), None)


def path(config) -> Path:
    return files.folder(config) / "outposts.json"


_at: Dict[str, str] = {}                   # the file as text: this is asked every few seconds, day and night


def mark(config) -> Any:
    """Another one when the file has changed, None when there is none."""
    root = str(config.root)
    if root not in _at:
        _at[root] = str(path(config))
    return files.stamp(_at[root]) or None


# --- the file -------------------------------------------------------------------------------
def _ear(said: Any) -> Optional[Ear]:
    try:
        key, letter = bytes.fromhex(said["key"]), str(said["letter"])
        if len(key) != KEY_BYTES or letter not in LETTERS or len(letter) != 1:
            return None
    except (KeyError, TypeError, ValueError):
        return None
    return Ear(letter, key, device_names.clean(said.get("room")), mac_key(said.get("mac")),
               mac_key(said.get("network")), str(said.get("wifi") or "")[:64],
               *(files.number(said.get(k), 0.0) for k in ("since", "heard", "gone")),
               said.get("told") is True,
               said["in"] if room_book.is_id(said.get("in")) else "")


def _ears(said: Any) -> List[Ear]:
    return [e for x in (said if isinstance(said, list) else []) if (e := _ear(x)) is not None]


def load(config) -> Book:
    data = files.read_json(path(config))
    if not isinstance(data, dict):
        return Book()
    ears: Dict[str, Ear] = {}
    for e in _ears(data.get("ears")):
        ears.setdefault(e.letter, e)
    last, sensor = data.get("last"), data.get("sensor")
    return Book(
        tuple(ears[k] for k in sorted(ears)),
        tuple(sorted(_ears(data.get("gone")), key=lambda e: -e.gone))[:GONE_MOST],
        {k: files.number(v, 0.0) for k, v in last.items() if k in LETTERS}
        if isinstance(last, dict) else {},
        {k: str(sensor[k])[:200] for k in ("usb", "kind", "serial") if k in sensor}
        if isinstance(sensor, dict) else {})


def _plain(e: Ear) -> dict:
    return {"letter": e.letter, "id": f"{e.id:08x}", "key": e.key.hex(), "room": e.room,
            **({"in": e.room_id} if e.room_id else {}), "mac": e.mac, "network": e.network,
            "wifi": e.wifi, "since": e.since, "heard": e.heard,
            **({"gone": e.gone, "told": e.told} if e.gone else {})}


def _change(config, how: Callable[[Book], Book]) -> Book:
    """The one way to write. Raises :class:`NotDone`."""
    with _lock:
        book = load(config)
        after = how(book)
        if after == book:
            return book
        try:
            files.keep(path(config), {     # a damaged one is put aside
                "version": 1, "ears": [_plain(e) for e in after.ears],
                "gone": [_plain(e) for e in after.gone], "last": dict(after.last),
                "sensor": dict(after.sensor)})
        except OSError as error:
            log.warning("the list of ears could not be written: %s", error.strerror)
            raise NotDone(NOT_SAVED) from None
        return after


# --- what changes it ------------------------------------------------------------------------
def add(config, key: bytes, room: str, *, mac: str, network: str, wifi: str = "",
        now: float = 0.0) -> Ear:
    """A board gets its key now. One that had been set up before is the same ear again."""
    room, mac, now = device_names.clean(room), mac_key(mac), now or time.time()
    if not room:
        raise NotDone(NO_ROOM)
    made: List[Ear] = []

    def how(book: Book) -> Book:
        old = next((e for e in book.ears if mac and e.mac == mac), None)
        rest = tuple(e for e in book.ears if e is not old)
        free = [old.letter] if old else [x for x in LETTERS if x not in {e.letter for e in rest}]
        if not free:
            raise NotDone(FULL)
        # The letter that has rested longest: what the radar has learned of the lines of an ear
        # that is gone must not be taken for that of a new one.
        letter = min(free, key=lambda x: (book.last.get(x, 0.0), x))
        made[:] = [Ear(letter, key, room, mac, mac_key(network), wifi[:64], now,
                       room_id=_room_id(config, room, mac, network))]
        return replace(book, ears=tuple(sorted((*rest, *made), key=lambda e: e.letter)),
                       gone=tuple(e for e in book.gone if not mac or e.mac != mac),
                       last={**book.last, letter: now})
    book = _change(config, how)
    _call(config, made[0], book)
    return made[0]


def place(config, letter: str, room: str = "", id_: str = "") -> str:
    """"" or why not. The ear stands in another room now: in the one of this name, or in the one with this id.
    Two files say so, the places first: after a power cut in between :func:`follow` does the rest."""
    was, there = load(config).ear(letter), room_book.load(config).room(id_)
    room = there.name if there else "" if id_ else device_names.clean(room)
    if was is None or not room:
        return NOT_THERE if was is None else room_book.NOT_THERE if id_ else NO_ROOM
    key, before = was.mac.lower(), {}
    try:
        id_ = id_ or _room_id(config, room, was.mac, was.network)
        if key and id_:
            before = places.set_rooms(config, {key: id_})
        book = _set(config, letter, room=room, room_id=id_)
    except (NotDone, OSError, ValueError) as why:
        _put_back(config, before)
        return str(why) if isinstance(why, NotDone) else NOT_SAVED
    now = replace(was, room=room, room_id=id_)
    if key:
        _name(config, now, book, was)
    if key and not id_:                                    # the list of rooms has no place for it: a word, then
        _where(config, now)
    return ""


def _put_back(config, before: Mapping[str, Optional[dict]]) -> None:
    try:
        places.put_back(config, before)
    except OSError as error:                               # then follow() brings the new room in one day
        log.warning("the ear's place could not be put back: %s", error)


def write_down(config, key: str, text: str, now: float = 0.0, met: str = "") -> str:
    """``places.set_place`` for whoever does not ask whether this device is an extra ear: the room of an ear
    stands here, too, and it always has one. Raises as that does."""
    ear = load(config).with_mac(key)
    if ear is not None and not places.room_of(device_names.clean(text)):
        raise ValueError(NEEDS_ROOM)
    text = places.set_place(config, key, text, now, met)
    if ear is not None:
        try:
            follow(config)
        except NotDone as why:
            raise OSError(str(why)) from why
    return text


def follow(config) -> None:
    """The place of an ear was changed on another page or by an older program, or its room is called otherwise
    now: this book and the name of the device say the same again. ``NotDone`` when it cannot be saved."""
    rooms, stands = room_book.load(config), places.rooms(config)
    for e in load(config).ears:
        id_, word = stands.get(e.mac.lower(), ("", ""))
        if e.mac and not word and rooms.room(e.room_id):       # somebody took it out of its room
            _where(config, e)
        elif rooms.room(id_) and (word, rooms.now(id_)) != (e.room, rooms.now(e.room_id)):
            moved = rooms.now(id_) != rooms.now(e.room_id)
            now = replace(e, room=word, room_id=id_ if moved else e.room_id)
            _name(config, now, _set(config, e.letter, room=now.room, room_id=now.room_id), e, asked=False)


def _room_id(config, room: str, mac: str, network: str) -> str:
    """The room of the list that this word means for this ear; "" when the list cannot be written: then it is
    only a word for now (``room_first.py``)."""
    net = mac_key(network)
    try:
        return places.room_for(config, mac, room, net) if mac else room_book.typed(config, room, net=net)[0].id
    except room_book.NotDone as why:
        log.warning("the room of the ear could not be kept in the list of rooms: %s", why)
        return ""


def give_ids(config, ids: Mapping[str, str]) -> None:
    """The ears with these letters stand in these rooms of the list; what their rooms are called stays."""
    if ids:
        _change(config, lambda b: replace(b, ears=tuple(
            replace(e, room_id=ids.get(e.letter, e.room_id)) for e in b.ears)))


def _set(config, letter: str, **what: Any) -> Book:
    return _change(config, lambda b: replace(b, ears=tuple(
        replace(e, **what) if e.letter == letter else e for e in b.ears)))


def heard(config, letter: str, now: float, network: str = "") -> None:
    """The ear has spoken for the first time, or behind another router than before."""
    ear = load(config).ear(letter)
    network = mac_key(network) or (ear.network if ear else "")
    if ear is not None and (not ear.heard or ear.network != network):
        _set(config, letter, heard=ear.heard or now, network=network)


def gone_of(config, mac: str) -> Optional[Ear]:
    """The forgotten ear that this board was, and that may still have the password."""
    return next((e for e in load(config).gone if mac and e.mac == mac_key(mac)), None)


def drop(config, letter: str, before: Optional[Ear] = None, gone: Optional[Ear] = None) -> None:
    """Its set-up has failed: nothing of it is on the board. ``before``: what the same board was
    until then, if it was an ear already. ``gone``: what it was if it had been forgotten."""
    was = load(config).ear(letter)
    if was is not None:
        book = _change(config, lambda b: replace(b, ears=tuple(
            before if e.letter == letter else e for e in b.ears
            if before or e.letter != letter),
            gone=((gone, *b.gone) if gone else b.gone)[:GONE_MOST]))
        if before:
            _call(config, before, book, was)
        else:
            _uncall(config, was)


def forget(config, letter: str, now: float = 0.0) -> str:
    """"" or why not. It is no ear any more, and has still to be told so."""
    now, was = now or time.time(), load(config).ear(letter)
    if was is None:
        return NOT_THERE
    try:
        _change(config, lambda b: replace(
            b, ears=tuple(e for e in b.ears if e.letter != letter),
            gone=(replace(was, gone=now, told=False), *(
                e for e in b.gone if now - e.gone < GONE_DAYS * 86400))[:GONE_MOST],
            last={**b.last, letter: now}))
    except NotDone as why:
        return str(why)
    _uncall(config, was)
    return ""


def told(config, id_: int, done: bool) -> None:
    """A forgotten ear was told to forget the password and is silent since; or it has come back."""
    _change(config, lambda b: replace(b, gone=tuple(
        replace(e, told=done) if e.id == id_ else e for e in b.gone)))


def sensor_is(config, marks: Mapping[str, str]) -> None:
    """How the box's own sensor board looks on the USB, noted whenever a set-up has seen it."""
    if marks:
        _change(config, lambda b: replace(b, sensor={
            k: str(marks[k])[:200] for k in ("usb", "kind", "serial") if k in marks}))


# --- the device in the network --------------------------------------------------------------
def called(room: str) -> str:
    return device_names.clean(f"{SAID}, {room}")


def _made_of(name: str, room: str) -> bool:
    """Has this program made this name of the room, perhaps with a number behind it?"""
    whole = called(room)
    return name == whole or name[:-2] == whole[:device_names.MAX_LENGTH - 2] and name[-2:-1] == " " and name[-1].isdigit()


def _call(config, ear: Ear, book: Book, was: Optional[Ear] = None) -> None:
    """Its name and room, where all of Sentinel looks."""
    if ear.mac:
        _name(config, ear, book, was)
        _where(config, ear)


def _name(config, ear: Ear, book: Book, was: Optional[Ear] = None, asked: bool = True) -> None:
    """What it is called. A name that the owner has given it stays. ``asked``: a person has said where it stands;
    else only the name that this program had made of the room ``was`` follows."""
    try:
        key, names = ear.mac.lower(), device_names.load(config)
        now = names.get(key, "")
        if not now or asked and now.startswith(SAID) or was and _made_of(now, was.room):
            others = {names.get(e.mac.lower()) for e in book.ears if e.letter != ear.letter}
            name, n = called(ear.room), 1
            while name in others:
                n += 1
                name = f"{called(ear.room)[:device_names.MAX_LENGTH - 2]} {n}"
            if name != now:
                device_names.save(config, key, name)
    except (OSError, ValueError) as error:
        log.warning("the ear's name could not be saved: %s", error)


def _where(config, ear: Ear) -> None:
    """Its room, in the list of places. A spot in the room that is written there stays."""
    key = ear.mac.lower()
    try:
        if room_book.load(config).room(ear.room_id):
            places.set_rooms(config, {key: ear.room_id})
        else:
            places.set_place(config, key, ear.room)
    except (OSError, ValueError) as error:
        log.warning("the ear's place could not be saved: %s", error)


def _uncall(config, ear: Ear) -> None:
    if not ear.mac:
        return
    try:
        key = ear.mac.lower()
        if device_names.load(config).get(key, "").startswith(SAID):
            device_names.save(config, key, "")
        places.set_place(config, key, "")
    except (OSError, ValueError) as error:
        log.warning("the ear's name could not be taken away: %s", error)


__all__ = ["Book", "Ear", "FULL", "LETTERS", "MOST", "NEEDS_ROOM", "NO_ROOM", "NOT_SAVED", "NOT_THERE",
           "NotDone", "SAID", "add", "called", "drop", "follow", "forget", "give_ids", "heard", "load", "mark",
           "path", "place", "sensor_is", "told", "write_down"]
