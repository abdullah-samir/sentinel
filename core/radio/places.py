# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the devices stand ("cupboard, room 2"), written down by whoever has found them.

A scan knows an address and the radio a strength, but only a person knows the place. Kept by
the key a device has in the inventory (``core.device_names.key_of``), like its name, and apart
from the scans: deleting one does not lose a place.
"""
from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping

from core import device_names
from core.radio import files, room_book
from core.radio.room_book import same_room

log = logging.getLogger("sentinel.radio")

_MAX = 2000
_lock = threading.Lock()

# Ready words, because the front panel has no keyboard. One list for all features, so that
# "the lamp stands in the garage" and "the garage has weak Wi-Fi" speak of the same garage.
ROOMS = ("Living room", "Kitchen", "Bedroom", "Bathroom", "Hallway", "Office", "Stairs",
         "Balcony", "Garage", "Basement", "Attic", "Garden", "Lab", "Classroom", "Room 1",
         "Room 2", "Room 3")
OUTSIDE = ("Front door", "Street", "Garden", "Parking", "Courtyard", "Gate", "Corner",
           "Next door", "Stairwell", "Roof")
SPOTS = ("In a cupboard", "On a shelf", "On a table", "Behind the TV", "On the wall",
         "On the ceiling", "On the floor", "At a socket", "By the window", "By the door",
         "In a bag")


def path(config) -> Path:
    return files.folder(config) / "places.json"


def stamp(config) -> tuple:
    """Changes whenever :func:`places` may say something else: another place, or another name of a
    room. For whoever keeps something that was made of them."""
    try:
        st = path(config).stat()
        own = st.st_mtime_ns, st.st_size, st.st_ino
    except OSError:
        own = ()
    return own, room_book.stamp(config)


def places(config) -> Dict[str, dict]:
    """``{device key: {"place": text, "at": epoch, "room": id}}``, with the rooms as they are called now;
    "room" is "" when the text names none, or one that was deleted. Never raises."""
    book, out = room_book.load(config), {}
    for key, value in _raw(config).items():
        place = _now(value, book)
        if place:
            out[key] = {"place": place, "at": value["at"], "room": book.now(value.get("room", ""))}
    return out


def _raw(config) -> Dict[str, Dict[str, Any]]:
    """What the file says: ``place`` as it was written down, ``room`` the id of the room and ``word`` what
    it was called in that text."""
    data = files.read_json(path(config), {})
    out: Dict[str, Dict[str, Any]] = {}
    for key, value in data.items() if isinstance(data, dict) else ():
        place = device_names.clean(value.get("place")) if isinstance(value, dict) else ""
        if place:
            out[str(key).lower()] = {"place": place, "at": files.number(value.get("at"), 0.0), **{
                k: v for k in ("room", "word") if isinstance(v := value.get(k), str) and v}}
    return out


def _now(value: Mapping[str, Any], book: room_book.Book) -> str:
    """The text with the room's name of today; without it when the room was deleted."""
    id_, word = value.get("room", ""), same_room(value.get("word", ""))
    if not word or not book.knows(id_) or same_room(book.name(id_) if book.room(id_) else "") == word:
        return value["place"]
    parts = [p.strip() for p in value["place"].split(",")]
    at = next((i for i, p in enumerate(parts) if same_room(p) == word), None)
    if at is None:
        return value["place"]
    parts[at] = book.name(id_) if book.room(id_) else ""
    return device_names.clean(", ".join(filter(None, parts)))


def room_of(place: str) -> str:
    """"Kitchen, on a shelf" is in the "Kitchen"; "" when a place says only the spot."""
    said = [p.strip() for p in str(place or "").split(",") if p.strip()]
    ready = {r.casefold(): r for r in ROOMS}
    spots = {s.casefold() for s in SPOTS}
    return next((ready[p.casefold()] for p in said if p.casefold() in ready), "") \
        or next((p for p in said if p.casefold() not in spots), "")


def set_place(config, key: str, place: str, now: float = 0.0) -> str:
    """Write down where a device is; "" forgets it. Returns the text as stored.
    ``ValueError`` for no device, ``OSError`` when it could not be saved."""
    key, place = str(key or "").strip().lower(), device_names.clean(place)
    if not key or len(key) > 200:
        raise ValueError("no such device")
    with _lock:
        if path(config).exists() and not isinstance(files.read_json(path(config)), dict):
            path(config).replace(path(config).with_suffix(".damaged"))     # not lost silently
            log.error("the list of places was damaged; it is kept as places.damaged")
        known = _raw(config)
        known.pop(key, None)
        if place:
            if len(known) >= _MAX:
                raise ValueError(f"{_MAX} devices have a place already")
            known[key] = _with_room(config, {"place": place, "at": now or time.time()})
        files.write_json(path(config), known, durable=True)
    return place


def _with_room(config, value: Dict[str, Any]) -> Dict[str, Any]:
    """The same with the id of its room; a room that nobody knew is one from now on."""
    word = next((p.strip() for p in value["place"].split(",")
                 if same_room(p.strip()) == same_room(room_of(value["place"]))), "")
    if not word:
        return value
    try:
        id_ = room_book.gather(config, [("", room_of(value["place"]))]).get(same_room(word))
    except room_book.NotDone as why:                   # then it is a text without a room, as before
        log.warning("the room could not be kept: %s", why)
        id_ = None
    return {**value, "room": id_, "word": word} if id_ else value


def take_over(config) -> None:
    """Places from before there was a list of rooms get the ids of their rooms. May be done again."""
    with _lock:
        known = _raw(config)
        now = {k: v if v.get("room") else _with_room(config, v) for k, v in known.items()}
        if now != known:
            files.write_json(path(config), now, durable=True)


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
                files.write_json(path(config), now, durable=True)
            except OSError as e:
                log.warning("the places could not be moved: %s", e)
                return {new: v for k, v in places(config).items()
                        for new in [str(moves.get(k, k)).lower()]}
    return places(config)


def used(known: Dict[str, dict], most: int = 8) -> List[str]:
    """The different places of ``places(config)``, the newest first: the owner's own words, to
    be offered again."""
    newest = sorted(known.values(), key=lambda v: -v["at"])
    return list(dict.fromkeys(v["place"] for v in newest))[:most]
