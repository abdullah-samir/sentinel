# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The rooms at a start of the program: words become rooms of the list, and a lost list is made again.

Before there was a list of rooms (``room_book.py``) a room was a word: in the place of a device
(``places.json``), in the place where the box stands (``motion-place.json``) and at an extra ear
(``outposts.json``). An older program still writes such words, so this is looked through **at every start**,
from files alone, whether the radar is on or not and whether the network is known or not. Doing it twice
changes nothing, and nothing that is shown changes by it.

**To which home does a word belong?** The box may have been in two buildings, and both have a kitchen.

1. An extra ear: its router stands in its own file.
2. The device was heard by the radar behind a router (the one used last, if there are several), or it is
   that router: the home of this router. It gets one by that. So does a router behind which the box was put
   into a room.
3. Of anything else nobody knows it yet. It waits, and is shown by its text as before, until the box is in
   a network where a scan has found the device or the radar hears it (:func:`take_over` with ``here``).

What a word means then says ``room_book.Book.meant``: a former name still leads to its room, and a deleted
room stays deleted.

**A power cut in the middle** of "It is the same home" or "This is another place" (``motion_do_homes.py``): the list of
rooms is written first, and then the files that point into it. What is missing then is done at the next start
(:func:`settle`).

**A lost list** (:func:`begin`): the plan, the walks and the watched rooms are kept under ids that nobody
could name any more. They come back with their ids, and with the best name that any file still has.
"""
from __future__ import annotations

import logging
from collections import Counter
from typing import Any, Container, Dict, Iterable, List, Mapping

from core import device_bonds, device_names
from core.radio import files, floor_plan, motion_kept, outpost_book, places, room_book
from core.radio.room_book import Book, Home, Room, is_id, same_room

log = logging.getLogger("sentinel.radio")

# What somebody has said or chosen, and where the box stood: the files of which the page has a sentence when one of them
# cannot be read (``motion_words.LISTS``).
LISTS = (device_names, device_bonds, places, room_book, outpost_book, floor_plan)
NAMED = ("motion-place", "motion-stands", "motion-watch", "motion-more", "motion-teach", "motion-on")


def begin(config) -> None:
    """At every start of the program, before anything asks for a room. Never raises: without it the rooms are
    shown as the words that they were."""
    folder = files.folder(config)
    files.look([*(x.path(config) for x in LISTS), *(folder / f"{name}.json" for name in NAMED)], {"v": 1})
    files.look([folder / "walks" / "draft.json"], {"v": 2})
    try:
        if room_book.lost(config):
            _make_again(config)
        take_over(config)
        settle(config)
    except (OSError, room_book.NotDone, outpost_book.NotDone) as why:
        log.warning("the rooms of before could not be taken into the list: %s", why)
    except Exception:  # noqa: BLE001 - whatever stands in an odd file, the radar has to start
        log.exception("the rooms of before could not be taken into the list")


def take_over(config, net: str = "", here: Container[str] = ()) -> None:
    """Every word whose home is known becomes a room of the list. ``here``: the devices (as in
    ``places.json``) that are behind the router ``net`` now. ``OSError`` and ``NotDone`` when it cannot be
    saved; then it is tried again another time."""
    book, nets = room_book.load(config), _nets(config)
    waits, ears = places.without_id(config), outpost_book.load(config).ears
    ear_net = {e.mac.lower(): e.network for e in ears if e.mac}
    texts = [(key, ear_net.get(key, "") or _behind(nets, key) or (net if key in here else ""), word)
             for key, word in waits.items()]
    lost = [e for e in ears if e.network and e.room and not book.knows(e.room_id)]
    said = [*((n, word) for _, n, word in texts if n), *((e.network, e.room) for e in lost),
            *((n, place["room"]) for n, place in nets.items() if isinstance(place.get("room"), str)
              and place["room"].strip() and not book.knows(str(place.get("in"))))]        # else it is no word any more
    order = {n: i for i, n in enumerate(nets)}         # the homes stand in the order of use, too
    written = places.rooms(config)                     # with an id only when the list has lost that room
    had = {**{(n, place.get("room")): place.get("in") for n, place in nets.items()},
           **{(e.network, e.room): e.room_id for e in lost}, **{(n, word): written[key][0] for key, n, word in texts}}
    ids = room_book.take(config, sorted(said, key=lambda x: order.get(x[0], len(order))), ids=had)
    # First the list, then those who point into it: after a power cut in between it is simply done again.
    places.give_ids(config, {key: ids[n, word] for key, n, word in texts if (n, word) in ids})
    outpost_book.give_ids(config, {e.letter: ids[e.network, e.room] for e in lost
                                   if (e.network, e.room) in ids})


def settle(config) -> None:
    """Something may stand in a room of a home to which its router does not belong: then the power went while two places
    became one home, or one home two. It gets the room that stands for that one in its own home, as it would have got it
    then; and the watched rooms and the plans go where their rooms are. Where all is right nothing is written."""
    book = room_book.load(config)
    if len(book.homes) > 1:                            # with one home all rooms are in it, and each start pays for this
        _settle_things(config, book)
    _settle_watched(config, book)
    _settle_plans(config, book)


def _settle_things(config, book: Book) -> None:
    """The devices, and the places of the box."""
    ears = {e.mac.lower(): e.network for e in outpost_book.load(config).ears if e.mac}

    def own(net: Any, id_: Any) -> Any:
        home = book.home_of(net) if isinstance(net, str) and is_id(id_) else None
        if home is None or book.home(id_) in ("", home.id):
            return id_
        room = book.meant(book.name(id_), home.id)
        return room.id if room else id_
    if others := {k: to for k, (id_, net) in places.came_by(config).items() if (to := own(ears.get(k, net), id_)) != id_}:
        places.give_ids(config, others)
    stands = _read(config, "motion-stands")
    rows = [x for x in stands.get("list", ()) if isinstance(x, dict)] if isinstance(stands.get("list"), list) else []
    rooms = {x.get("id"): x.get("in") for x in rows if isinstance(x.get("id"), str)}
    moved = {n: to for n, x in enumerate(rows) if (to := own(x.get("net"), x.get("in"))) != x.get("in")
             and rooms.get(x.get("twin")) != x.get("in")}     # a place that has only come along goes home by itself
    if moved:
        for n, to in moved.items():
            rows[n]["in"] = to
        files.keep(files.folder(config) / "motion-stands.json", {**stands, "list": rows})


def _settle_watched(config, book: Book) -> None:
    path = files.folder(config) / f"{motion_kept.FILE}.json"
    said, homes = motion_kept.read(files.read_json(path)), {}
    for home, w in said.homes.items():
        for room in w.rooms:
            at = book.home(room) or home
            had = homes.get(at, motion_kept.Watched(likely=w.likely))
            homes[at] = motion_kept.Watched(tuple(dict.fromkeys((*had.rooms, room))), had.likely or w.likely)
        homes.setdefault(home, w) if not w.rooms else None
    if homes != dict(said.homes):
        files.keep(path, motion_kept.written(said._replace(homes=homes)))


def _settle_plans(config, book: Book) -> None:
    homes = [h.id for h in book.homes]
    for home in floor_plan.load(config).homes:
        if home not in homes:
            plan = floor_plan.load(config).of(home)
            most = Counter(at for room in plan.rooms if (at := book.home(room))).most_common(1)
            if most:
                floor_plan.home_moved(config, home, most[0][0])
    for home in homes:
        for other in floor_plan.load(config).homes if floor_plan.load(config).of(home) is None else ():
            floor_plan.home_apart(config, other, home)


def _nets(config) -> Dict[str, Dict[str, Any]]:
    """What the radar knows behind each router, the one used last at the end."""
    nets = _dict(_read(config, "motion-place").get("nets"))
    return {net: place for net, place in nets.items() if net and isinstance(place, dict)}


def _behind(nets: Mapping[str, Mapping[str, Any]], key: str) -> str:
    return next((net for net in reversed(list(nets)) if key == net.lower() or key in _dict(nets[net].get("keys"))),
                "")


def _read(config, name: str) -> Dict[str, Any]:
    return _dict(files.read_json(files.folder(config) / f"{name}.json"))


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _ids(value: Any) -> List[str]:
    return [x for x in value if is_id(x)] if isinstance(value, (list, dict)) else []


# --- a lost list -----------------------------------------------------------------------------------
def _make_again(config) -> None:
    """From the ids that stand in the other files. A home takes its old id, under which the plan and the
    watched rooms are kept; which routers belong to it, the rooms say that were used behind them."""
    nets = _nets(config)
    names: Dict[str, List[str]] = {}                   # id -> what the room was called, the best word first
    homes: Dict[str, List[str]] = {}                   # id of a home -> its rooms
    behind: Dict[str, List[str]] = {}                  # router -> the rooms of which something is known there

    def met(net: Any, id_: Any, word: Any = "") -> None:
        if is_id(id_) and isinstance(net, str) and net:
            behind.setdefault(net, []).append(id_)
        if is_id(id_) and isinstance(word, str) and room_book.name_of(word):
            names.setdefault(id_, []).append(room_book.name_of(word))
    for walk in _walks(config):                        # the newest first: it has the newest names
        for id_, word in _dict(walk.get("names")).items():
            met(walk.get("net"), id_, word)
    stands = _read(config, "motion-stands").get("list")
    for x in stands if isinstance(stands, list) else ():
        met(_dict(x).get("net"), _dict(x).get("in"), _dict(x).get("room"))
    for e in outpost_book.load(config).ears:
        met(e.network, e.room_id, e.room)
    came_by = places.came_by(config)
    for key, (id_, word) in places.rooms(config).items():
        met(came_by.get(key, ("", ""))[1] or _behind(nets, key), id_, word)
    for id_, plan in _dict(_read(config, "floor-plan").get("plans")).items():
        homes[id_] = _ids(_dict(_dict(plan).get("rooms")))
    for id_, said in _dict(_read(config, "motion-more").get("homes")).items():
        homes.setdefault(id_, []).extend(_ids(_dict(said).get("rooms")))
    book = _put_together(homes, behind, names, list(nets))
    if book.rooms:
        log.error("the list of rooms was lost; %d rooms are made again from other files", len(book.rooms))
        room_book.make_again(config, book)


def _walks(config) -> List[Dict[str, Any]]:
    folder = files.folder(config) / "walks"
    walks = [_dict(files.read_json(p)) for p in sorted(folder.glob("*.json"))] if folder.is_dir() else []
    return sorted(walks, key=lambda w: -files.number(w.get("at"), 0.0))


def _put_together(homes: Mapping[str, Iterable[str]], behind: Mapping[str, Iterable[str]],
                  names: Mapping[str, List[str]], used: List[str]) -> Book:
    made = {id_: Home(id_) for id_ in homes if room_book.is_home_id(id_)}
    rooms: Dict[str, str] = {}                         # id of a room -> its home
    for id_ in made:
        for room in homes[id_]:
            rooms.setdefault(room, id_)
    for net in sorted(behind, key=lambda n: used.index(n) if n in used else -1):
        most = Counter(rooms[r] for r in behind[net] if r in rooms).most_common(1)
        id_ = most[0][0] if most else room_book.new_home_id(made)
        old = made.pop(id_, Home(id_))                 # the home of the router used last comes last
        made[id_] = Home(id_, (*old.nets, net))
        for room in behind[net]:
            rooms.setdefault(room, id_)
    out: List[Room] = []
    for id_, home in rooms.items():
        taken = {same_room(r.name) for r in out if r.home == home}
        name, *was = dict.fromkeys(names.get(id_, [""]))
        out.append(Room(id_, _unused(name, taken), home, tuple(was[:room_book.WAS_MOST])))
    return Book(tuple(out), tuple(made.values()), used[-1] if used else "")


def _unused(name: str, taken: Container[str]) -> str:
    """The name, or "Room 1", "Room 2" where nobody knows it any more."""
    n = 1
    while not name or same_room(name) in taken:
        name, n = f"Room {n}", n + 1
    return name


__all__ = ["begin", "settle", "take_over"]
