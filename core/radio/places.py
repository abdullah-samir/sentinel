# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the devices stand ("Kitchen, On a shelf"), written down by whoever has found them.

A scan knows an address and the radio a strength, but only a person knows the place. Kept by
the key a device has in the inventory (``core.device_names.key_of``), like its name, and apart
from the scans: deleting one does not lose a place.

    {"02:00:00:00:01:01": {"place": "Kitchen, On a shelf", "at": 1767186000.0, "room": "r5b2c3d", "word": "Kitchen",
                           "net": "00:00:5E:00:53:01"}}

``place`` is the text as it was written down, ``word`` what the room is called in it, and ``room`` the id of
that room in the list of rooms (``room_book.py``). A room that gets another name, is deleted or joined
changes nothing in this file: the text is shown with the name of today (:func:`places`). A text from before
that list has no id yet, and is shown as it stands there (``room_first.py`` finds its room). An empty
``word`` says that somebody has taken the device out of its room: what is left ("cupboard") is none. ``net`` is
the router behind which the box was when the device came into this home (:func:`came_by`).
"""
from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from core import device_names
from core.radio import files, room_book
from core.radio.room_book import SPOTS, same_room

log = logging.getLogger("sentinel.radio")

_MAX = 2000
_lock = threading.Lock()

# Ready words, because the front panel has no keyboard. One list for all features, so that
# "the lamp stands in the garage" and "the garage has weak Wi-Fi" speak of the same garage.
# Those for a place inside a room are ``SPOTS``.
ROOMS = ("Living room", "Kitchen", "Bedroom", "Bathroom", "Hallway", "Office", "Stairs",
         "Balcony", "Garage", "Basement", "Attic", "Garden", "Lab", "Classroom", "Room 1",
         "Room 2", "Room 3")
OUTSIDE = ("Front door", "Street", "Garden", "Parking", "Courtyard", "Gate", "Corner",
           "Next door", "Stairwell", "Roof")


def path(config) -> Path:
    return files.folder(config) / "places.json"


_at: Dict[str, str] = {}                   # the file as text: this is asked every second, day and night


def stamp(config) -> tuple:
    """Changes whenever :func:`places` may say something else: another place, or another name of a
    room. For whoever keeps something that was made of them."""
    root = str(config.root)
    if root not in _at:
        _at[root] = str(path(config))
    return files.stamp(_at[root]), room_book.stamp(config)


# --- reading ------------------------------------------------------------------------------------
def places(config) -> Dict[str, dict]:
    """``{device key: {"place": text, "at": epoch, "room": id}}``, with the rooms as they are now: "room" is
    "" when the text names none, or one that was deleted. Never raises."""
    book, out = room_book.load(config), {}
    for key, value in _raw(config).items():
        place = _now(value, book)
        if place:
            out[key] = {"place": place, "at": value["at"], "room": book.now(value.get("room", ""))}
    return out


def rooms(config) -> Dict[str, Tuple[str, str]]:
    """``{device key: (id, word)}`` for every device that was put into a room, the newest first. The id is the
    one **that was written down**, whatever has become of the room since, and "" while the text has none; the
    word is what the room is called now, "" when it was deleted."""
    book, out = room_book.load(config), {}
    for key, value in _newest(_raw(config)):
        id_, word = value.get("room", ""), value.get("word", "")
        name = _called(value, book) if id_ or "word" in value else room_of(value["place"])
        if id_ or name:
            out[key] = id_, name if name != word else room_of(word) or word
    return out


def came_by(config) -> Dict[str, Tuple[str, str]]:
    """``{device key: (id of its room as it was written down, router)}``: behind which router was the box when
    somebody put this device into a room of this home? For a text of an older program, which does not say it, the
    one behind which the room was made. Should that network turn out to be another place, the device goes there."""
    book = room_book.load(config)
    return {k: (v["room"], v.get("net") or book.net_of(v["room"])) for k, v in _raw(config).items() if "room" in v}


def _newest(raw: Mapping[str, Dict[str, Any]]) -> List[Tuple[str, Dict[str, Any]]]:
    return sorted(raw.items(), key=lambda x: -x[1]["at"])


def _raw(config) -> Dict[str, Dict[str, Any]]:
    """What the file says."""
    data = files.read_json(path(config), {})
    out: Dict[str, Dict[str, Any]] = {}
    for key, value in data.items() if isinstance(data, dict) else ():
        place = device_names.clean(value.get("place")) if isinstance(value, dict) else ""
        if place:
            out[str(key).lower()] = {"place": place, "at": files.number(value.get("at"), 0.0)}
            id_, word = value.get("room"), value.get("word")
            if room_book.is_id(id_) and isinstance(word, str) and word:
                net = device_names.clean(value.get("net"))
                out[str(key).lower()].update(room=id_, word=word, **({"net": net} if net else {}))
            elif word == "":
                out[str(key).lower()]["word"] = ""
    return out


def _called(value: Mapping[str, Any], book: room_book.Book) -> str:
    """What the room of this text is called now. The spelling of the text stays until somebody gives the room
    another name. "" when it was deleted; the word itself when the list does not know the room."""
    id_, word = value.get("room", ""), value.get("word", "")
    room = book.room(id_)
    if room is None:
        return "" if book.knows(id_) else word
    return word if same_room(word) == same_room(room.name) and word not in room.was else room.name


def _now(value: Mapping[str, Any], book: room_book.Book) -> str:
    """The text with the room's name of today; without it when the room was deleted."""
    word, name = value.get("word", ""), _called(value, book)
    if name == word:
        return value["place"]
    parts = [p.strip() for p in value["place"].split(",")]
    at = next((i for i, p in enumerate(parts) if same_room(p) == same_room(word)), None)
    if at is None:
        return value["place"]
    parts[at] = name
    return device_names.clean(", ".join(filter(None, parts)))


def room_of(place: str) -> str:
    """"Kitchen, on a shelf" is in the "Kitchen"; "" when a place says only the spot."""
    said = [p.strip() for p in str(place or "").split(",") if p.strip()]
    ready = {r.casefold(): r for r in ROOMS}
    spots = {s.casefold() for s in SPOTS}
    return next((ready[p.casefold()] for p in said if p.casefold() in ready), "") \
        or next((p for p in said if p.casefold() not in spots), "")


def ready(names: Iterable[str]) -> List[str]:
    """The ready words that are none of these names."""
    taken = {same_room(n) for n in names}
    return [r for r in ROOMS if same_room(r) not in taken]


def offered(config) -> List[str]:
    """Names of rooms for somebody who chooses one, on whichever page: those of the home of now in the owner's
    order, then the ready words."""
    names = [r.name for r in room_book.load(config).shown()]
    return names + ready(names)


def offered_again(config, known: Mapping[str, dict]) -> List[str]:
    """The same for a whole place ("Kitchen, On a shelf"): first the rooms of the home of now, then places from
    ``known`` (:func:`places`) that say more than a room, the newest first. The ready words are not in it."""
    names = [r.name for r in room_book.load(config).shown()]
    return names + [p for p in used(known) if same_room(p) not in map(same_room, names)]


def _word(place: str) -> str:
    """The same, as it is spelt in this text."""
    room = same_room(room_of(place))
    return next((p.strip() for p in place.split(",") if room and same_room(p.strip()) == room), "")


# --- writing ------------------------------------------------------------------------------------
def set_place(config, key: str, place: str, now: float = 0.0, met: str = "") -> str:
    """Write down where a device is, in the words of a person; "" forgets it. Returns the text as stored. ``met``: the
    router behind which a scan has met it last, for one that the radar has never heard: the box may be somewhere else
    now, and then its room is not one of this place. ``ValueError`` for no device, ``OSError`` when it could not be
    saved."""
    key, place = _key(key), device_names.clean(place)
    with _lock:
        known = _raw(config)
        before = known.pop(key, {})
        if place:
            if len(known) >= _MAX:
                raise ValueError(f"{_MAX} devices have a place already")
            known[key] = {"place": place, "at": now or time.time()}
            try:
                if room_of(place):
                    id_ = _typed(config, key, room_of(place), before.get("room", ""), net_of(config, key) or met)
                    known[key].update(room=id_, word=_word(place), **_behind(room_book.load(config), before, id_))
            except room_book.NotDone as why:           # then it is a text without a room for now
                log.warning("the room could not be kept: %s", why)
        files.keep(path(config), known)
    return place


def set_room(config, key: str, id_: str, now: float = 0.0) -> str:
    """Put a device into this room of the list, "" into none. The spot in its text stays: "Kitchen, On a
    shelf" becomes "Study, On a shelf". Returns the text; raises as :func:`set_place`."""
    key = _key(key)
    set_rooms(config, {key: id_}, now)
    return _raw(config).get(key, {}).get("place", "")


def set_rooms(config, ids: Mapping[str, str], now: float = 0.0) -> Dict[str, Optional[dict]]:
    """The same for several devices at once: ``{device key: id of the room, or ""}``. Returns what was written
    down of them, so that :func:`put_back` can undo it."""
    book, were = room_book.load(config), {}
    with _lock:
        had = _raw(config)
        known = dict(had)
        for key, id_ in ids.items():
            room = book.room(id_)
            if id_ and room is None:
                raise ValueError(room_book.NOT_THERE)
            before = were[_key(key)] = known.pop(_key(key), None)
            spot, name = _without_room(before) if before else "", room.name if room else ""
            place = ", ".join(filter(None, (name, spot)))
            place = place if len(place) <= device_names.MAX_LENGTH else name       # no half a spot
            if place:
                if len(known) >= _MAX:
                    raise ValueError(f"{_MAX} devices have a place already")
                known[_key(key)] = {"place": place, "at": now or time.time(), "word": name,
                                    **({"room": room.id, **_behind(book, before or {}, room.id)} if room else {})}
        if known != had:
            files.keep(path(config), known)
    return were


def _behind(book: room_book.Book, before: Mapping[str, Any], id_: str) -> Dict[str, str]:
    """The ``net`` of a device that comes into this room: always a router of the home of that room. From one room of a
    home into another it stays; a device of another home can get a room, too, while the box is here."""
    net = book.router(book.home(id_), before.get("net", ""), book.net)
    return {"net": net} if net else {}


def forget(config, keys: Iterable[str]) -> Dict[str, dict]:
    """These devices stand nowhere any more, all at once. Returns what was written down of them, so that
    :func:`put_back` can undo it. ``OSError`` when it could not be saved."""
    with _lock:
        known = _raw(config)
        gone = {k: known.pop(k) for k in dict.fromkeys(str(k).lower() for k in keys) if k in known}
        if gone:
            files.keep(path(config), known)
    return gone


def written_down(config, keys: Iterable[str]) -> Dict[str, dict]:
    """What stands there of these devices now, for :func:`put_back`."""
    known = _raw(config)
    return {k: known[k] for k in dict.fromkeys(str(k).lower() for k in keys) if k in known}


def put_back(config, before: Mapping[str, Optional[dict]]) -> None:
    """All is as it was before :func:`forget` or :func:`set_rooms`; None: nothing was written down."""
    with _lock:
        now = {**_raw(config), **before}
        files.keep(path(config), {k: v for k, v in now.items() if v is not None})


def _key(key: str) -> str:
    key = str(key or "").strip().lower()
    if not key or len(key) > 200:
        raise ValueError("no such device")
    return key


def _without_room(value: Mapping[str, Any]) -> str:
    """What the text says beside the room."""
    word = same_room(value["word"] if "word" in value else _word(value["place"]))
    return ", ".join(p.strip() for p in value["place"].split(",") if p.strip() and same_room(p.strip()) != word)


def room_for(config, key: str, word: str, net: str = "") -> str:
    """The id of the room that a person means who writes this ``word`` for this device; it is made, or comes
    back, when there is none (``room_book.typed``). It is one of the home in which the device stands, else of
    the home of the router behind which the radar has met it last, else of the home of now. ``net``: the
    router, for whoever knows better. ``NotDone`` when it cannot be kept."""
    return _typed(config, _key(key), word, _raw(config).get(_key(key), {}).get("room", ""), net)


def _typed(config, key: str, word: str, before: str, net: str = "") -> str:
    home = room_book.load(config).home(before)
    return room_book.typed(config, word, home, net or net_of(config, key))[0].id


def net_of(config, key: str) -> str:
    """The router behind which the radar has met this device: the one of now when it was met there, else the last one,
    "" when it never was. Who had which key on the page stands in ``motion-place.json``, by network, the one used last at
    the end; but that file is only written when something in it would be lost. So where the box is now says the list of
    rooms."""
    said = files.read_json(files.folder(config) / "motion-place.json")
    nets = said.get("nets") if isinstance(said, dict) else None
    nets, now = nets if isinstance(nets, dict) else {}, room_book.load(config).net
    for net in dict.fromkeys((*(n for n in (now,) if n in nets), *reversed(nets))):
        place = nets[net]
        keys = place.get("keys") if isinstance(place, dict) else None
        if key == net.lower() or isinstance(keys, dict) and key in keys:
            return net                                 # it is this router itself, or was heard behind it
    return ""


# --- texts without an id ----------------------------------------------------------------------------
def without_id(config) -> Dict[str, str]:
    """The devices whose text names a room of which the list knows nothing, with that room, the newest
    first: ``{device key: "Kitchen"}``."""
    book = room_book.load(config)
    return {k: room for k, v in _newest(_raw(config)) if not book.knows(v.get("room", ""))
            and v.get("word") != "" and (room := room_of(v["place"]))}


def give_ids(config, ids: Mapping[str, str]) -> None:
    """These texts belong to these rooms: ``{device key: id}``. Nothing that is shown changes."""
    with _lock:
        known = _raw(config)
        now = {k: {**v, "room": ids[k], "word": _word(v["place"])} if k in ids and _word(v["place"]) else v
               for k, v in known.items()}
        if now != known:
            files.keep(path(config), now)


# --- as names do ------------------------------------------------------------------------------------
def move(config, moves: Dict[str, str]) -> Dict[str, dict]:
    """Keep every place at its device: ``moves`` maps the key a device used to have (only its
    address was known) to the one it has now. Returns them; never raises."""
    with _lock:
        known = _raw(config)
        now = {k: v for k, v in known.items() if k not in moves}
        for old, new in moves.items():
            if old in known:
                now.setdefault(str(new).lower(), known[old])
        if now != known:
            try:
                files.keep(path(config), now)
            except OSError as e:
                log.warning("the places could not be moved: %s", e)
                return {new: v for k, v in places(config).items()
                        for new in [str(moves.get(k, k)).lower()]}
    return places(config)


def used(known: Dict[str, dict], most: int = 8) -> List[str]:
    """The different places of ``places(config)``, the newest first: the owner's own words, to
    be offered again."""
    return list(dict.fromkeys(v["place"] for _, v in _newest(known)))[:most]
