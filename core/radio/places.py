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
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Dict, List

from core import device_names
from core.radio import files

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


def places(config) -> Dict[str, dict]:
    """``{device key: {"place": text, "at": epoch}}``. Never raises."""
    data = files.read_json(path(config), {})
    out = {}
    for key, value in data.items() if isinstance(data, dict) else ():
        place = device_names.clean(value.get("place")) if isinstance(value, dict) else ""
        if place:
            out[str(key).lower()] = {"place": place, "at": files.number(value.get("at"), 0.0)}
    return out


def room_of(place: str) -> str:
    """"Kitchen, on a shelf" is in the "Kitchen"; "" when a place says only the spot."""
    said = [p.strip() for p in str(place or "").split(",") if p.strip()]
    ready = {r.casefold(): r for r in ROOMS}
    spots = {s.casefold() for s in SPOTS}
    return next((ready[p.casefold()] for p in said if p.casefold() in ready), "") \
        or next((p for p in said if p.casefold() not in spots), "")


@lru_cache(512)                            # the same few names every second
def same_room(name: str) -> str:
    """What two spellings of one room have in common: "Kitchen", "kitchen"."""
    return unicodedata.normalize("NFKC", name).casefold()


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
        known = places(config)
        known.pop(key, None)
        if place:
            if len(known) >= _MAX:
                raise ValueError(f"{_MAX} devices have a place already")
            known[key] = {"place": place, "at": now or time.time()}
        files.write_json(path(config), known, durable=True)
    return place


def move(config, moves: Dict[str, str]) -> Dict[str, dict]:
    """Keep every place at its device: ``moves`` maps the key a device used to have (only its
    address was known) to the one it has now. Returns them; never raises."""
    with _lock:
        known = places(config)
        now = {k: v for k, v in known.items() if k not in moves}
        for old, new in moves.items():
            if old in known:
                now.setdefault(str(new).lower(), known[old])
        if now != known:
            try:
                files.write_json(path(config), now, durable=True)
            except OSError as e:
                log.warning("the places could not be moved: %s", e)
    return now


def used(known: Dict[str, dict], most: int = 8) -> List[str]:
    """The different places of ``places(config)``, the newest first: the owner's own words, to
    be offered again."""
    newest = sorted(known.values(), key=lambda v: -v["at"])
    return list(dict.fromkeys(v["place"] for v in newest))[:most]
