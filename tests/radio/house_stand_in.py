# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A stand-in for the box with rooms, for the page Radar until the real program is there, and for its tests
afterwards. It behaves: a room that was renamed has its new name in the next view, the plan counts its
changes, Undo takes back, a full card refuses. An invented home, nothing of it is measured::

    house = House("flat").scene("2")       # one of SCENES: the states of the page, SPEC 7.6
    house.view(); house.pulse()            # what the page gets, without an engine, in a millisecond
    house.ask("room_name", id=HALL, name="Hallway")        # Answer(ok, words, data)

    lab = attach(House("flat"), tmp_path, "2")             # the same over the real movement radar: the
    lab.view("motion"); lab.ask("motion", "plan")          # Sonar, the waves and the strip are its own

Homes: ``flat`` (5 rooms, 10 devices, an extra ear), ``house`` (14 rooms on 3 floors, 40 devices, 2 ears),
``one`` (a single room), ``none`` (no room yet), ``odd`` (the flat with names of 40 letters, Arabic, "<b>").
Every field is as ``house_fields.py`` says; a test holds the two against each other."""
from __future__ import annotations

import copy
import math
import zlib
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from core import device_names
from core.radio import motion_room_words as room_words, motion_words as words
from core.radio.parts import Answer, complete
from tests.radio.house_fields import FIELDS, HOUR, LOG, ORDERS, PAST, PLAN, PULSE, RECORD, faults, rules

LIVING, KITCHEN, HALL, STUDY, BED = "r1a2b3c", "r5b2c3d", "r77aa01", "r0c4d1e", "r9e8d7c"
HOME, SECOND = "h1a2b3c", "h2b3c4d"
BOX = "box"
RUNS = ("begins", "still", "moving", "unsure", "paused")
START = 1_798_740_000.0                    # an evening
MOST, WALK_MOST, FLOORS_MOST, MORE_MOST, UNDO_S = 48, 12, 6, 5, 10

# --- what it says -----------------------------------------------------------------------------------------
READY = ("Living room", "Kitchen", "Bedroom", "Bathroom", "Hall", "Study", "Stairs", "Balcony", "Garage",
         "Basement", "Attic", "Garden")
SPOTS = ("on a shelf", "on a table", "behind the tv", "on the wall", "by the window", "by the door")
NOT_SAVED = "It could not be saved. The card may be full."
NO_NET = "The box is still looking for its network. Try again in a minute."
CHANGED = "It was changed somewhere else meanwhile."
NOT_THERE, NO_NAME = "There is no such room any more.", "Write a name first."
A_SPOT = "That is a place inside a room. Give the room another name."
NOT_SO, FLOOR_USED = "That does not fit on the plan.", "There are rooms on this floor. Move them first."
TWO_AT_LEAST, TWELVE = "Choose at least two rooms.", "A walk takes twelve rooms."
TOO_LATE, FINISH_FIRST = "That was too long ago.", "Finish the walk first."
HELP_EAR = "An extra ear in {room} would help most."
HELP_DEVICE = "A device that stands in {room} and is always on would help."
BATTERY = "This one runs on a battery. Being asked often keeps it awake and empties it sooner. " \
          "Ask it more often all the same?"
ROUTER_SENDS = "The router sends with every question to anybody, so it is heard most of all already."
WHY_ONE = "Their addresses follow each other, and they are on different bands."
TWICE = "Both call the name Lab-WiFi on channel 6. One box does that only once."


def clean(name: Any) -> str:
    return device_names.clean(str(name or "").replace(",", " "))


def listed(names: Sequence[str], last: str = "or") -> str:
    return f" {last} ".join(filter(None, (", ".join(names[:-1]), names[-1]))) if names else ""


def there_is(name: str) -> str:
    return f"There is a room {name} already. You can join the two."


# --- what is in it ---------------------------------------------------------------------------------------
@dataclass
class Room:
    id: str
    name: str
    home: str = HOME
    gone: float = 0.0
    into: str = ""
    seen: Optional[Tuple[int, int]] = None               # seconds noticed, seconds in it
    apart: Optional[Tuple[int, int, int, int]] = None    # looks: right, there; wrongly named, elsewhere
    walked: bool = False


@dataclass
class Thing:
    """An entry: one way to a device, or a device that is not heard now."""
    key: str
    name: str
    room: str = ""
    spot: Optional[Tuple[float, float]] = None           # its place in the room, 0 to 1: only until the plan has it
    kind: str = "fixed"                                  # router, fixed, ear, phone, light
    hears: str = ""                                      # the letter of the ear that hears it best, "": the box
    dbm: int = -60
    rate: float = 8.0
    band: str = "2.4"
    line: bool = True
    letter: str = ""                                     # it is an extra ear
    battery: bool = False
    on: bool = True                                      # not left out
    more: bool = False                                   # asked more often
    net: str = ""                                        # an access point: the name that it calls

    @property
    def mac(self) -> str:
        n = 1 if self.key == "router" else int(self.key[1:]) + 1 + 100 * "dpne".index(self.key[0])
        return f"00:00:5E:00:53:{n % 256:02X}" if n < 256 else f"00:00:5E:00:54:{n % 256:02X}"

    @property
    def stands(self) -> bool:
        return self.kind in ("router", "fixed", "ear")


@dataclass
class Plan:
    floors: List[List[str]] = field(default_factory=lambda: [["f1", "Ground floor"]])
    rooms: Dict[str, List[Any]] = field(default_factory=dict)
    things: Dict[str, List[Any]] = field(default_factory=dict)         # by the key of an entry
    rev: int = 0
    older: List[Any] = field(default_factory=list)       # the newest first
    after: Any = None                                    # what "As it was before" has just replaced

    def now(self) -> Tuple[Any, ...]:
        return copy.deepcopy((self.floors, self.rooms, self.things))

    def set(self, was: Tuple[Any, ...]) -> None:
        self.floors, self.rooms, self.things = copy.deepcopy(was)


@dataclass
class Book:
    """What is kept for one home."""
    plan: Optional[Plan] = None                          # None: nobody has drawn one
    walked: float = 0.0                                  # when; 0: never
    counts: bool = True                                  # the box stands where the walk was made
    always: str = ""                                     # always saying this room ...
    always_right: int = 0
    watched: List[str] = field(default_factory=list)
    likely: bool = False
    draft: Optional[Dict[str, int]] = None               # visits of a walk that was interrupted


@dataclass
class Bond:
    of: List[str]                                        # keys of entries, the lead first
    by: str = "you"


class Stay(NamedTuple):
    """Something moved: from ``ago`` seconds before the beginning of the scene to ``to`` (None: it goes on)."""
    ago: float
    to: Optional[float]
    named: str = ""
    also: Tuple[str, ...] = ()
    loud: Mapping[str, float] = {}                       # key of an entry -> how restless its line was


# --- the homes -------------------------------------------------------------------------------------------
def _flat() -> Tuple[List[Room], List[Thing], Plan, str]:
    seen = {LIVING: (41, (11, 12, 6, 48)), KITCHEN: (27, (7, 12, 3, 48)), HALL: (38, (10, 12, 5, 48)),
            STUDY: (44, (11, 12, 4, 48)), BED: (12, (2, 12, 1, 48))}
    rooms = [Room(i, n, seen=(seen[i][0], 45), apart=seen[i][1], walked=True) for i, n in (
        (LIVING, "Living room"), (KITCHEN, "Kitchen"), (HALL, "Hall"), (STUDY, "Study"), (BED, "Bedroom"))]
    wifi = "Lab-WiFi"
    things = [
        Thing("router", "Router", HALL, (.2, .5), "router", dbm=-54, rate=16, net=wifi),
        Thing("d2", "Repeater", LIVING, (.1, .56), hears="b", dbm=-58, rate=12, net=wifi),
        Thing("d3", "Lamp by the door", HALL, (.86, .5), dbm=-63, rate=7),
        Thing("d4", "TV", LIVING, (.62, .15), hears="b", dbm=-57, rate=9),
        Thing("d5", "Speaker", KITCHEN, (.74, .3), hears="b", dbm=-66, rate=22, more=True),
        Thing("d6", "Printer", STUDY, (.84, .78), dbm=-49, rate=8),
        Thing("d7", "Plug", BED, (.2, .74), dbm=-68, rate=7),
        Thing("d8", "Heating", KITCHEN, (.2, .76), line=False),
        Thing("d9", "Camera", BED, (.84, .26), dbm=-71, rate=4, battery=True),
        Thing("d10", "Toothbrush charger", line=False),
        Thing("d11", "", "", None, band="5", dbm=-61, rate=9, net=wifi),
        Thing("d12", "Extra ear", LIVING, (.36, .4), "ear", dbm=-55, rate=10, letter="b")]
    plan = Plan(rooms={LIVING: ["f1", 0, 0, 10, 6], KITCHEN: ["f1", 10, 0, 6, 4], HALL: ["f1", 6, 4, 10, 2],
                       STUDY: ["f1", 0, 6, 7, 4], BED: ["f1", 7, 6, 9, 4]}, rev=14,
                things={BOX: [STUDY, .36, .52]})
    return rooms, things, plan, STUDY


FLOORS = [["f1", "Basement"], ["f2", "Ground floor"], ["f3", "Upstairs"]]
LARGE = (("Living room", "f2", (0, 0, 8, 6), 40, "TV,Speaker,Lamp,Game console,Light strip,Repeater"),
         ("Kitchen", "f2", (8, 0, 6, 4), 26, "Fridge,Oven,Dishwasher,Coffee machine,Kettle,Radio"),
         ("Hall", "f2", (8, 4, 6, 3), 38, "Router,Lamp by the door,Doorbell"),
         ("Study", "f2", (0, 6, 5, 4), 44, "Printer,Desk lamp"),
         ("Bathroom", "f2", (5, 6, 3, 4), 11, "Heating,Scale"),
         ("Pantry", "f2", (8, 7, 6, 3), None, "Freezer"),
         ("Bedroom", "f3", (0, 0, 7, 6), 25, "Extra ear,Reading lamp,Plug,Clock"),
         ("Children's room", "f3", (7, 0, 7, 5), 39, "Night light,Baby monitor,Tablet dock,Fan"),
         ("Landing", "f3", (7, 5, 7, 2), 40, "Smoke alarm,Thermostat"),
         ("Guest room", "f3", (0, 6, 7, 4), 12, "Camera,Blinds"),
         ("Dressing room", "f3", (7, 7, 7, 3), None, "Mirror light"),
         ("Laundry", "f1", (0, 0, 6, 5), 24, "Washing machine,Dryer,Water sensor"),
         ("Workshop", "f1", (6, 0, 8, 5), 37, "Extra ear,Charger,Work light"),
         ("Cellar", "f1", (0, 5, 14, 3), 10, "Boiler,Air dryer"))


def _house() -> Tuple[List[Room], List[Thing], Plan, str]:
    rooms, things, plan, n, letters = [], [], Plan(copy.deepcopy(FLOORS), rev=31), 1, iter("bc")
    for i, (name, floor, rect, seen, there) in enumerate(LARGE):
        id_ = f"r{0x10a001 + 0x1117 * i:06x}"
        right = None if seen is None else round(12 * min(1, seen / 45 + .04))
        rooms.append(Room(id_, name, seen=None if seen is None else (seen, 45), walked=seen is not None,
                          apart=None if seen is None else (right, 12, (i * 7) % 9, 132)))
        plan.rooms[id_] = [floor, *rect]
        names = there.split(",")
        for j, called in enumerate(names):
            n += called != "Router"
            x = Thing("router" if called == "Router" else f"d{n}", called, id_, None, dbm=-48 - (13 * n) % 27,
                      rate=4 + n % 9, hears={"f1": "c", "f3": "b"}.get(floor, ""),
                      battery=called in ("Scale", "Doorbell", "Water sensor"))
            if called in ("Router", "Repeater"):
                x.net, x.kind = "Lab-WiFi", "router" if called == "Router" else "fixed"
            if called == "Extra ear":
                x.kind, x.letter, x.hears = "ear", next(letters), ""
            if j < 2:
                x.spot = (.24 + .5 * j, .34 + .3 * ((i + j) % 2))
            things.append(x)
    study = rooms[3].id
    plan.things[BOX] = [study, .5, .5]
    things += [Thing("p1", "Phone 1", kind="phone", dbm=-52, rate=6),
               Thing("n1", "Light 1", kind="light", dbm=-82, rate=2), Thing("n2", "Light 2", kind="light", dbm=-86, rate=1)]
    return rooms, things, plan, study


def _one() -> Tuple[List[Room], List[Thing], Plan, str]:
    return [Room(LIVING, "Living room")], [
        Thing("router", "Router", LIVING, (.8, .3), "router", dbm=-51, rate=16, net="Lab-WiFi"),
        Thing("d2", "TV", LIVING, (.2, .2), dbm=-47, rate=9)], \
        Plan(rooms={LIVING: ["f1", 0, 0, 9, 6]}, things={BOX: [LIVING, .4, .5]}, rev=2), LIVING


ARABIC = "\u063a\u0631\u0641\u0629 \u0627\u0644\u0645\u0639\u064a\u0634\u0629"          # "living room"
ODD = {LIVING: ARABIC, KITCHEN: "The large kitchen with the round table b", HALL: "<b>Hall</b> & \"door\"",
       STUDY: "O'Brien's study", BED: "W" * 40}
ODD_THINGS = {"d3": "<img src=x onerror=alert(1)>", "d4": "\u062a\u0644\u0641\u0632\u064a\u0648\u0646",
              "d5": "The old speaker from the room upstairs x", "d6": "M" * 40}


def _odd() -> Tuple[List[Room], List[Thing], Plan, str]:
    rooms, things, plan, box = _flat()
    return [replace(r, name=ODD[r.id]) for r in rooms], \
        [replace(t, name=ODD_THINGS.get(t.key, t.name)) for t in things], plan, box


def _none() -> Tuple[List[Room], List[Thing], None, str]:
    return [], [replace(t, room="", spot=None) for t in _flat()[1]], None, ""


HOMES: Dict[str, Callable[[], Tuple[List[Room], List[Thing], Optional[Plan], str]]] = {
    "flat": _flat, "house": _house, "one": _one, "none": _none, "odd": _odd}

# How a home was lived in before the scene begins, the newest first; the last hour and History are made of it.
DAY = (Stay(107, 67, HALL, (LIVING,), {"router": .8, "d3": .6}), Stay(392, 360, BED, (), {"d9": .7, "d7": .85}),
       Stay(1160, 970, LIVING, (), {"d4": .8, "d2": .5}), Stay(1310, 1298, "", (), {"d3": .4}),
       Stay(2320, 2280, KITCHEN, (HALL,), {"d5": .9}), Stay(3200, 3080, STUDY, (), {"d6": .9}),
       Stay(4270, 4262), Stay(5380, 5355, BED, (), {"d7": .7}), Stay(6250, 5990, STUDY, (LIVING,), {"d6": .8}))
IN_KITCHEN = Stay(32, None, KITCHEN, (HALL,), {"d5": .95, "router": .62, "d3": .5})
QUIET = (Stay(400, 360, HALL, (), {"router": .7, "d3": .5}), Stay(660, 540, KITCHEN, (), {"d5": .8}), *DAY[2:])


# --- the box ------------------------------------------------------------------------------------------------
class House:
    def __init__(self, home: str = "flat", clock: Optional[Callable[[], float]] = None) -> None:
        self.clock = clock or (lambda: START)
        rooms, things, plan, box = HOMES[home]()
        self.kind = home
        self.rooms: Dict[str, Room] = {r.id: r for r in rooms}
        self.things: Dict[str, Thing] = {t.key: t for t in things}
        self.box = box                                   # the id of its room, as it was written
        self.homes: Dict[str, Book] = {}
        self.here = ""                                   # the home of this network, "" for none yet
        if rooms:
            walked = any(r.walked for r in rooms)
            self.here = HOME
            plan.things.update({t.key: [t.room, *t.spot] for t in things if t.spot})
            self.homes[HOME] = Book(plan, self.clock() - 90_000 if walked else 0.0, always=rooms[0].id, always_right=14)
        self.last = HOME if rooms else ""                # the home that is offered at a new place
        self.bonds: List[Bond] = [Bond(["router", "d11"], "box")] if "d11" in self.things else []
        self.alike: List[Tuple[str, List[str], str]] = []              # proposals
        self.never: set = set()
        self.put_off: set = {"look"}                     # questions that were put away
        self.asks: Dict[str, str] = {}                   # questions that only a scene raises: id -> its room
        # --- not on the card
        self.on, self.busy, self.saves, self.quicker = True, False, True, False
        self.unread = ""
        self.noted = "rooms"                             # what the past knows: "none", nobody had walked; "before", it is of the older program
        self.walk: Optional[Dict[str, Any]] = None
        self.draft_on = True
        self.few: List[str] = []
        self.zero = self.clock()                         # when the scene began
        self.stays: List[Stay] = [*DAY]
        self.undos: Dict[int, Any] = {}
        self.n = 0                                       # of the last thing that can be undone
        self.carried: Optional[Tuple[float, Any]] = None
        self.paused = False

    # --- small questions ----------------------------------------------------------------------------------
    @property
    def book(self) -> Book:
        return self.homes.get(self.here) or Book()

    def now_id(self, id_: str) -> str:
        """The id that this room has now: joined ones are the other, deleted ones none (SPEC D16)."""
        for _ in range(MOST):
            r = self.rooms.get(id_)
            if r is None or r.home != self.here:
                return ""
            if not r.gone:
                return r.id
            id_ = r.into
        return ""

    def shown(self) -> List[Room]:
        return [r for r in self.rooms.values() if r.home == self.here and not r.gone] if self.here else []

    def name(self, id_: str) -> str:
        return self.rooms[id_].name if id_ in self.rooms else ""

    def called(self, name: str) -> Optional[Room]:
        """The room that is shown under this name."""
        return next((r for r in self.shown() if r.name.casefold() == name.casefold()), None)

    def lead(self, key: str) -> str:
        """The entry that has the name and the room of this one."""
        return next((b.of[0] for b in self.bonds if key in b.of), key)

    def row(self, key: str) -> str:
        """The key of the row that this entry stands in: `router`, else the lowest number."""
        bond = next((b for b in self.bonds if key in b.of), None)
        return key if bond is None else \
            min(bond.of, key=lambda k: (k != "router", not self.things[k].line, int(k[1:]) if k != "router" else 0))

    def lines(self, row: str) -> List[Thing]:
        return [self.things[k] for k in self._of(row) if self.things[k].line]

    def _of(self, key: str) -> List[str]:
        return next((sorted(b.of, key=lambda k: (k != self.row(key), k)) for b in self.bonds if key in b.of), [key])

    def first(self, key: str, what: str) -> Any:
        """Of the first entry of its bond that has something."""
        of = next((b.of for b in self.bonds if key in b.of), [key])
        return next((v for k in of if (v := getattr(self.things[k], what))), getattr(self.things[key], what))

    def room_of(self, key: str) -> str:
        return self.now_id(self.box if key == BOX else self.first(key, "room"))

    def title(self, key: str) -> str:
        """An entry without a name is called by what it is."""
        if key == BOX:
            return "This box"
        t = self.things[key]
        return self.first(key, "name") or f"Access point, {t.band} GHz"

    def key(self, name: str) -> str:
        """The page's key of the device with this name."""
        return next(self.row(t.key) for t in self.things.values() if t.name == name)

    def rows(self) -> List[str]:
        """The keys of all rows with a line, the router first."""
        return list(dict.fromkeys(self.row(t.key) for t in self.things.values() if t.line))

    def walks(self) -> bool:
        """Is there a walk that counts, so that rooms can be told apart?"""
        b = self.book
        return bool(b.walked and b.counts and not self.busy and self.walk is None
                    and sum(r.walked for r in self.shown()) >= 2)

    # --- what moves ------------------------------------------------------------------------------------------
    def stay(self, at: Optional[float] = None) -> Optional[Stay]:
        ago = self.zero - (self.clock() if at is None else at)
        return next((s for s in self.stays if s.ago >= ago and (s.to is None or ago > s.to)), None)

    def goes(self, room: str, also: Sequence[str] = (), loud: Optional[Mapping[str, float]] = None) -> "House":
        """From now on somebody moves in this room (its id or name), "" : nobody does."""
        ago = self.zero - self.clock()
        self.stays = [s if s.to is not None else s._replace(to=ago) for s in self.stays]
        if room:
            r = self.rooms.get(room) or self.called(room)
            if loud is None:
                loud = {t.key: .9 - .1 * i for i, t in enumerate(
                    t for t in self.things.values() if t.line and self.room_of(t.key) == r.id)}
            self.stays.insert(0, Stay(ago, None, r.id, tuple(also), loud))
        return self

    def lit(self, stay: Optional[Stay]) -> Tuple[str, List[str]]:
        """The room that is named and the others that are lit. A deleted one lights nothing; one that was not on the
        walk is never named, but it may be lit as "or here" (measured, build/M/FIRST.md)."""
        if stay is None or not self.walks() or stay.named and not self.now_id(stay.named):
            return "", []
        named = self.now_id(stay.named)
        also = [i for i in dict.fromkeys(map(self.now_id, stay.also)) if i and i != named]
        if named and not self.rooms[named].walked:
            named = ""
        also = also[:3 - bool(named)]
        return ("", []) if not named and len(also) == len(self.shown()) else (named, also)

    def ago(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        now, lit = self.clock(), self.lit(self.stay())[0]
        for s in self.stays if self.walks() else ():
            id_, passed = self.now_id(s.named), round(now - self.zero + s.to) if s.to is not None else 0
            if s.to is not None and id_ and id_ != lit and 0 <= passed <= 3600:
                out[id_] = min(passed, out.get(id_, 3600))
        return out

    def loud(self, at: Optional[float] = None) -> Dict[str, float]:
        """How restless the line of each entry is, 0 to 1."""
        s = self.stay(at)
        return {k: v for k, v in s.loud.items() if k in self.things and self.things[k].on} if s and self.on else {}

    def stands_for(self, row: str) -> str:
        """The line that speaks for the device now: the surest, else its own."""
        loud, of = self.loud(), [t.key for t in self.lines(row)]
        return max(of, key=lambda k: (loud.get(k, 0), k == row)) if of else row

    # --- the words -------------------------------------------------------------------------------------------
    def where(self) -> str:
        s = self.stay()
        if s is None:
            return ""
        if self.busy:
            return "One moment."
        named, also = self.lit(s)
        names = [self.name(i) for i in also]
        if named:
            return f"{self.name(named)}, likely." + (f" Or {listed(names)}." if names else "")
        if names:
            return f"Not sure: {listed(names)}."
        if self.walks() and (self.now_id(s.named) if s.named else s.also):
            return "Not sure in which room."
        near = [self.title(self.row(k)) for k in sorted(self.loud(), key=lambda k: -self.loud()[k])]
        return f"Near the line to {', '.join(dict.fromkeys(near))}." if near else ""

    def told(self) -> Tuple[str, Dict[str, str]]:
        """What is told while only some rooms are watched (SPEC 5.5)."""
        watched, s = self.watched(), self.stay()
        if not watched:
            return "", {"word": "", "small": "", "note": ""}
        named, also = self.lit(s)
        mine = [i for i in (named, *also) if i in watched]
        looks = [self.rooms[i].apart for i in watched if self.rooms[i].apart]
        a, b, c, d = (sum(x[i] for x in looks) for i in range(4)) if looks else (0, 0, 0, 0)
        note = room_words.on_the_walk((a, b), (c, d)) if looks and self.walks() else ""

        def say(tells: str, word: str, small: str = "") -> Tuple[str, Dict[str, str]]:
            return tells, {"word": word, "small": small, "note": note}
        if s is None:
            return say("", "Quiet")
        if not self.walks():
            return say("all", "Movement now", "It cannot tell your rooms apart yet, so every movement is told.")
        if named in watched:
            return say("here", f"Movement in {self.name(named)}")
        if mine:
            may = listed([self.name(i) for i in mine])
            return say("likely", f"Movement, perhaps in {may}") if self.book.likely else \
                say("likely", "Movement", f"Not sure in which room. It may be {may}.")
        if named or also:                                              # not named, but none of those it may be is watched
            return say("elsewhere", "Movement elsewhere", f"{self.name(named)}, likely" if named else
                       f"Not sure: {listed([self.name(i) for i in also])}.")
        return say("unsure", "Movement", "It cannot say in which room.")

    def watched(self) -> List[str]:
        return [i for i in dict.fromkeys(map(self.now_id, self.book.watched)) if i]

    def _state(self, r: Room) -> Dict[str, Any]:
        """How the box stands to a room (SPEC 5.4)."""
        there = [k for k in self._standing() if self.room_of(k) == r.id]
        lines = [k for k in there if self.things[k].line]
        near = min((self._ring(self.things[k]) for k in lines), default=None)
        out = {"id": r.id, "name": r.name, "things": len(there), "lines": len(lines), "box": self.now_id(self.box) == r.id,
               "ear": next((self.things[k].letter for k in there if self.things[k].letter), ""), "word": "unknown",
               "say": "", "help": "", "seen": None, "apart": None, "near": near, "walk": False}
        if len(self.shown()) < 2:                                      # with one room there is nothing to tell apart
            return {**out, "word": "here" if out["box"] else "unknown"}
        if not self.walks():
            word, say = {1: ("well", "Not tested yet. Movement here is probably noticed."),
                         3: ("hardly", "Not tested yet. Movement here is probably often missed.")}.get(
                near, ("unknown", "Not known. Walk through the rooms once."))
        elif not r.walked or not r.seen or not r.apart:
            word, say = "not walked", "Not on your walk, so it is never named."
        else:
            share, apart = r.seen[0] / r.seen[1], r.apart[0] / r.apart[1]
            word = "well" if share >= .8 else "weakly" if share >= .4 else "hardly"
            told = "well" if apart >= .6 else "weakly" if apart >= .35 else "not"
            say = f"Noticed in {r.seen[0]} of {r.seen[1]} seconds on your walk."
            if told == "not":
                say += " It could hardly tell it from the other rooms."
            out.update(seen=list(r.seen), apart=[*r.apart[:2], told], walk=True)
            if (word != "well" or told != "well") and not out["ear"]:
                out["help"] = (HELP_EAR if there else HELP_DEVICE).format(room=r.name)
        if out["box"]:
            word, say = "here", "The box stands here." + (f" {say}" if out["walk"] else "")
        return {**out, "word": word, "say": say}

    @staticmethod
    def _ring(t: Thing) -> int:
        return 1 if t.dbm > -58 else 2 if t.dbm > -68 else 3

    def _standing(self) -> List[str]:
        """Rows of what stands somewhere: with a line and without."""
        return list(dict.fromkeys(self.row(t.key) for t in self.things.values() if t.stands))

    def question(self) -> Optional[Dict[str, str]]:
        """The first one of SPEC 5.11 that there is. What cannot be answered while the radar is off is not asked."""
        rooms, many, two = self.shown(), len(self.shown()), {}
        was = self.asks.get("moved") or self.now_id(self.box)

        def ask(id_: str, say: str, yes: str, no: str, opens: str = "", when: Any = True) -> None:
            if when and id_ not in self.put_off:
                two.setdefault("question", {"id": id_, "say": say, "yes": yes, "no": no, "opens": opens})
        ask("unsaved", "The last change is not saved. The card may be full.", "Try again", "", when="unsaved" in self.asks)
        ask("home", "This is a new place for the box. At home behind a new router? Then its rooms, plan and walk "
            "come back.", "It is the same home", "Another place", when=not self.here and self.last)
        ask("moved", f"Was the box carried? What it learned in {self.name(was)} waits until it is back.", "Yes",
            f"No, it is still in {self.name(was)}", when="moved" in self.asks)
        ask("same", f"Does the box stand in {self.name(self.asks.get('same', ''))} again?", "Yes", "No",
            when="same" in self.asks)
        d = self._draft()
        ask("draft", d["say"] if d else "", "Go on" if d and d["on"] else "Finish with what there is",
            "Finish with what there is" if d and d["on"] else "Drop it", when=d)
        ask("box-room", "In which room does this box stand?", "Choose", "Not now", "box-room",
            rooms and not self.now_id(self.box))
        ask("faces", "Does the box face the same way as before?", "Yes", "No", when="faces" in self.asks)
        ask("walk", "Take a walk through your rooms. Then the radar can say in which room something moves.", "Begin",
            "Not now", "walk", self.on and many >= 2 and not self.book.walked and not self.walk and not self.busy)
        if many >= 2:
            ask("plan", "The order of the rooms is a guess. Move them to where they lie.", "Edit", "Not now", "plan",
                self.book.plan is None)
        else:
            ask("plan", "Draw your place from its rooms. A rough sketch is enough.", "Begin", "Not now", "plan",
                self.book.plan is None and self.here in ("", HOME) or not self.here)
        for id_, keys, why in self.alike[:1]:
            ask(f"one:{id_}", f"{listed([self.title(k) for k in keys], 'and')} look like one device. {why}",
                "Make them one", "No", when=self.on)
        ask("look", "Look round once. Then the directions are right.", "Begin", "Not now", "look", self.on)
        return two.get("question")

    def _draft(self) -> Optional[Dict[str, Any]]:
        d = self.book.draft
        if d is None or self.walk is not None:
            return None
        twice = sum(n >= 2 for n in d.values())
        say = f"You have been in {twice} rooms twice." if twice != 1 else "You have been in 1 room twice."
        return {"say": f"Your walk was interrupted. {say}" if self.draft_on else
                "Your walk was interrupted. The box stands somewhere else now, so the walk cannot go on.",
                "on": self.draft_on and self.on, "rooms": self._visits(d)}

    def _visits(self, of: Mapping[str, int]) -> List[Dict[str, Any]]:
        return [{"id": i, "name": self.name(i), "n": n} for i, n in of.items() if self.now_id(i)]

    # --- the view ---------------------------------------------------------------------------------------------
    def fields(self) -> Dict[str, Any]:
        """What the new program adds at the top of the view, on or off."""
        on, s = self.on, self.stay() if self.on else None
        b, shown = self.book, self.shown()
        named, also = self.lit(s)
        tells, tells_say = self.told() if on else ("", {"word": "Quiet" if self.watched() else "", "small": "", "note": ""})
        gone = sorted((r for r in self.rooms.values() if r.home == self.here and r.gone), key=lambda r: -r.gone)
        taken = {r.name.casefold() for r in shown}
        w, plan = self.walk, self._plan()
        return {
            "question": self.question(), "unread": self.unread,
            "rooms": {
                "home": {"id": self.here, "new": not self.here}, "list": [self._state(r) for r in shown],
                "gone": [{"id": r.id, "name": r.name, "at": r.gone, "into": self.name(self.now_id(r.into))} for r in gone],
                "ready": [n for n in READY if n.casefold() not in taken],
                "watched": self.watched(), "likely": b.likely, "tells": tells, "tells_say": tells_say,
                "draft": self._draft(), "busy": self.busy, "box": self.name(self.now_id(self.box)),
                "box_id": self.now_id(self.box), "say": self._walk_say(), "proof": self._proof(),
                "now": {"room": self.name(named), "id": named, "second": self.name(also[0]) if also else "",
                        "keys": [k for k in self.rows() if self.room_of(k) == named]} if named else None,
                "unsure": bool(s) and self.walks() and not named, "gave_up": False,
                "given": sum(bool(self.room_of(k)) for k in self._standing()),
                "walk": {"rooms": self._visits(w["rooms"]), "in": w["in"], "long": self._long(w), "back": bool(w["was"]), "done": self._enough(),
                         "say": words.walk(self.name(w["in"]), not w["in"] and bool(w["was"]), self.paused, self._enough(), "", self._long(w))}
                if w else None},
            "plan": {"rev": b.plan.rev if b.plan else 0, "rooms": len(plan["rooms"]), "guess": plan["guess"],
                     "stamp": self._stamp()},
            "lit": {"named": named, "also": also}, "ago": self.ago() if on else {},
            "few": [i for i in map(self.now_id, self.few) if i] if on and not b.walked else [],
            "alike": [{"id": i, "keys": [self.row(k) for k in keys], "why": why} for i, keys, why in self.alike] if on else []}

    def over(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        """The view of a program without rooms, and over it what the new one gives."""
        v = dict(view)
        self.on = v.get("now") in RUNS
        v.update(self.fields())
        moves = v.get("now") == "moving"
        if not moves:                                                  # the real radar decides whether something moves
            v["lit"], v["rooms"] = {"named": "", "also": []}, {**v["rooms"], "now": None, "unsure": False}
            if self.watched():
                v["rooms"].update(tells="", tells_say={**v["rooms"]["tells_say"], "word": "Quiet", "small": ""})
        old = {p["key"]: p for p in v["map"]["points"]}
        order = self.order(list(old)) if self.on else []
        v["map"] = {**v["map"], "points": [self._point(k, old.get(self.stands_for(k) if k in self.things else k) or old.get(k))
                                           for k in order]}
        v["where"] = self.where() if moves else ""
        v["ears"] = {**(v.get("ears") or {}), "all": self._ears()}
        if self.watched():
            v["headline"] = v["rooms"]["tells_say"]["word"] if v["now"] in ("still", "moving") else v["headline"]
        if not self.on:
            return v
        mine = [p for p in v["map"]["points"]]
        on = [p for p in mine if p["watched"] and p["on"]]
        v["lines"] = [{**x, "key": self.row(x["key"])} if x["key"] in self.things else x for x in v["lines"]
                      if x["key"] not in self.things or x["key"] == self.row(x["key"])]
        v["found"], v["using"] = len(mine), sum(p["used"] for p in mine)
        if v.get("watch"):
            out = sum(not p["on"] for p in mine)
            say = f"Watching all {len(mine)} devices" if len(on) == len(mine) != 1 else \
                f"Watching {len(on)} of {len(mine)} device{'s' * (len(mine) != 1)}"
            v["watch"] = {**v["watch"], "on": len(on), "of": len(mine), "hand": out, "say": say,
                          "quiet": v["watch"]["quiet"].replace("lines", "devices").replace("the line", "the device")}
        return v

    def order(self, base: Sequence[str]) -> List[str]:
        """The rows in the order of the real lines; what the real radar does not know stands behind."""
        return list(dict.fromkeys([*(self.row(k) if k in self.things else k for k in base), *self.rows()]))

    def _point(self, key: str, base: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
        if key not in self.things:                                     # a stranger of the simulated air
            return {**base, "in": None if base["room"] is None else "", "more": None if base["kind"] == "light" else self._more(None)}
        t, x = self.things[key], self._sonar(key)
        out = {"key": key, "kind": t.kind if t.kind != "ear" else "fixed", "band": t.band, "x": x[0], "y": x[1], "known": True,
               "ring": self._ring(t), "on": t.on, "watched": t.on, "picked": False, "used": t.on, "near": "",
               "carried": True if t.kind == "phone" else None, **(base or {})}
        room = self.room_of(key)
        out.update(key=key, name=self.title(key), on=t.on, room=self.name(room) if t.stands else None,
                   **{"in": room if t.stands else None}, more=self._more(t))
        out["watched"], out["used"] = out["watched"] and t.on, out["used"] and t.on
        out.pop("ear", None)
        if t.letter:
            out["ear"] = t.letter
        of = self.lines(key)
        if len(of) > 1:
            stands = self.stands_for(key)
            by = next(b.by for b in self.bonds if key in b.of)
            out["one"] = {"by": by, "lines": [{"key": x.key, "band": x.band, "name": x.net or x.name, "dbm": x.dbm,
                                               "rate": float(x.rate), "stands": x.key == stands} for x in of]}
        return out

    def _sonar(self, key: str) -> Tuple[float, float]:
        """Where it stands on the Sonar: in the direction in which it lies on the plan."""
        far, t = {1: .4, 2: .66, 3: .92}[self._ring(self.things[key])], self.spot(key)
        me, (x, y) = self.spot(BOX) or (0, 0), t or (0, 0)
        angle = math.atan2(x - me[0], me[1] - y) if t and (x, y) != me else math.radians(zlib.crc32(key.encode()) % 360)
        return round(far * math.sin(angle), 3), round(far * math.cos(angle), 3)

    def spot(self, key: str) -> Optional[Tuple[float, float]]:
        """Steps on the plan; None: it lies on no floor."""
        room, plan = self.room_of(key), self._plan()
        rect = plan["rooms"].get(room)
        if rect is None:
            return None
        u, v = plan["things"].get(key, [0, *(.2 + .6 * (zlib.crc32(f"{key}{i}".encode()) % 100) / 100 for i in "xy")])[1:]
        return rect[1] + u * rect[3], rect[2] + v * rect[4]

    def _more(self, t: Optional[Thing]) -> Optional[Dict[str, Any]]:
        if t is not None and t.kind == "light":
            return None
        heard = round(t.rate) if t else 4
        cannot = ROUTER_SENDS if t and "router" in self._of(t.key) else "An extra ear sends by itself." if t and t.letter else \
            "It is left out, so it is asked nothing." if t and not t.on else ""
        on = bool(t and t.more and t.on)
        return {"on": on, "is": "more" if on else "off", "why": "", "left": 0, "asked": 25 if on else heard, "heard": heard,
                "say": f"{heard} answer{'s' * (heard != 1)} a second now.", "warn": BATTERY if t and t.battery and not on else "",
                "cannot": cannot}

    def _ears(self) -> List[Dict[str, Any]]:
        out = []
        for t in (t for t in self.things.values() if t.letter):
            n = sum(x.hears == t.letter for x in self.things.values())
            out.append({"letter": t.letter, "room": self.name(self.room_of(t.key)), "in": self.room_of(t.key), "state": "on",
                        "say": "It measures.", "since": 4000, "devices": n, "waves": 9 * n + 3, "well": n, "of": n + 2,
                        "place": f"It hears {n} of {n + 2} devices well. The place is good.", "good": True})
        return out

    def _walk_say(self) -> str:
        if self.walk or not self.book.walked or self.book.counts:
            return ""
        return "The box stands somewhere else now. What it learned on the walk waits until it is back."

    def _proof(self) -> Optional[Dict[str, Any]]:
        b, of = self.book, [r for r in self.shown() if r.walked and r.apart]
        if not b.walked or self.walk or len(of) < 2:
            return None
        right, all_, always = sum(r.apart[0] for r in of), sum(r.apart[1] for r in of), self.now_id(b.always)
        said = f"Right in {right} of {all_} looks of your walk." + (
            f" Always saying {self.name(always)} would be right in {b.always_right}." if always else "")
        return {"ok": True, "say": said, "then": f"When something moves it now names a room about half of the time. {words.HARDER}",
                "sure": "When it named a room, it was right in 9 of 10 looks.", "short": f"Rooms: right in {right} of {all_}.",
                "right": right, "of": all_, "at": b.walked, "always": {"id": always, "name": self.name(always),
                                                                      "right": b.always_right} if always else None,
                "rooms": [{"id": r.id, "name": r.name, "right": r.apart[0], "of": r.apart[1]} for r in of]}

    # --- the view and the pulse without an engine ---------------------------------------------------------------
    def view(self) -> Dict[str, Any]:
        s = self.stay() if self.on else None
        now = "off" if not self.on else "paused" if self.paused else "moving" if s else "still"
        state, headline, why, level = words.RUNNING[now] if self.on else ("off", words.IS_OFF[0], words.IS_OFF[1], "none")
        n = int(now == "moving")
        w = {"rings": [1, 2, 3], "only": False, "every": True, "chosen": 0, "on": 0, "of": 0, "hand": 0, "none": "",
             "say": "", "quiet": ""}
        hour = self.minutes()
        base = {"state": state, "headline": headline, "why": why.format(to="your router"), "level": level, "at": self.clock(),
                "now": now, "can": not self.on, "ended": False, "to": "your router", "returns": False, "place": "",
                "pinging": self.on, "fitted": self.on, "hint": "", "disturbed": "", "looked": True, "beside": False,
                "map": {"points": [], "n": 1}, "lines": [{"key": k, "share": self.loud().get(k, .06), "samples": 9, "limit": 3,
                                                         "fitted": True, "hour": [None if x is None else round(x) for x in hour]}
                                                        for k in self.things if self.things[k].line and self.on],
                "hour": hour if self.on else [], "found": 0, "using": 0, "waits": 0, "helping": ["Sensor board", "Pi's Wi-Fi"],
                "where": "", "places": n, "least": n if self.on else None, "people": None, "carried": None, "round": None,
                "teach": None, "exam": None, "many": "At least 1: one moves" if n else "", "still": [], "still_say": "",
                "turning": [], "turning_say": "", "speed": "walk" if n else None, "test": None, "watch": w if self.on else None,
                "signals": {"state": "on", "say": "", "learned": 100, "breath_in": None} if self.on else None,
                "sure": {"word": 92} if self.on else None, "sure_say": "", "simple": False,
                "bands": {"of": "both", "say": "", "five": {"there": False, "say": ""}, "lines": {"2.4": 9} if self.on else {},
                          "measured": {}},
                "records": {"on": True, "days": 7, "since": self.clock() - 7000, "saved": [], "busy": False},
                "ears": {"can": True, "full": False, "all": [], "box": None, "offer": [], "leaving": [], "set": None},
                "kept": {"say": ""}, "falls": {"n": 0, "last": None, "measured": 100, "caught": 0, "say": ""}, "rooms": {}}
        return complete(self.over(base), self.clock())

    def minutes(self) -> List[Optional[float]]:
        """The last hour: percent of each minute with movement, the newest last."""
        now, out = self.clock(), []
        for i in range(60):
            end = now - 60 * (59 - i)
            out.append(round(100 * sum(self.stay(end - s) is not None for s in range(0, 60, 5)) / 12))
        return out

    def pulse(self) -> Optional[Dict[str, Any]]:
        if not self.on:
            return None
        s, now, keys = self.stay(), self.clock(), [t.key for t in self.things.values() if t.line]
        rows = []
        for i in range(24):                                            # six seconds, four rows each, the newest first
            loud = self.loud(now - i / 4)
            rows.append([round(loud[k] * (.85 + .15 * math.sin(i + n)), 2) if k in loud else
                         round(.07 + .04 * math.sin(i * .7 + n), 2) for n, k in enumerate(keys)])
        began = next((x for x in self.stays if x.to is None), None)
        ended = next((x for x in self.stays if x.to is not None), None)
        moved = 0 if s else None if ended is None else round(now - self.zero + ended.to)
        base = {"now": "paused" if self.paused else "moving" if s else "still", "much": False, "moved": moved,
                "lasts": round(now - self.zero + began.ago) if s and began else moved or 0, "series": [.1] * 60,
                "waves": {"n": int(now * 4), "ms": 250, "rows": rows}, "beam": None, "cloud": None, "clouds": [], "trail": [],
                "moves": [], "shape": None, "round": None, "teach": None, "still": [], "speed": None,
                "chain": {k: [40.0 * self.loud().get(k, 0), 12, .2, .5, 8] for k in keys}, "asks": {}, "inside": None,
                "prints": {}, "whose": {}, "doubt": "", "sure": {"word": 92, "still": None}, "sure_say": "", "evidence": None,
                "test": None, "rooms": {}, "by_ear": {}, "heard_by": {}}
        return self.over_pulse(base, keys)

    def over_pulse(self, pulse: Mapping[str, Any], keys: Sequence[str]) -> Dict[str, Any]:
        """``keys``: the lines of the columns of ``waves``, as the program without rooms has them."""
        p, order, at = dict(pulse), self.order(keys), {k: i for i, k in enumerate(keys)}
        column = [at.get(self.stands_for(k) if k in self.things else k, at.get(k)) for k in order]
        flow = p.get("waves")
        if flow and flow.get("rows"):
            p["waves"] = {**flow, "rows": [[None if i is None or i >= len(r) else r[i] for i in column]
                                           if isinstance(r, (list, tuple)) else r for r in flow["rows"]]}
        for name in ("chain", "prints", "asks"):                       # by the key of a row, values of the line that stands for it
            of = p.get(name)
            if isinstance(of, dict):
                p[name] = {k: of[x] for k in order if (x := self.stands_for(k) if k in self.things else k) in of or (x := k) in of}
        loud, s = self.loud(), self.stay()
        chances = {}
        if s and self.walks() and p.get("now") == "moving":
            named, also = self.lit(s)
            chances = {r.id: .04 for r in self.shown() if r.walked}
            chances.update({i: .2 for i in also}, **({named: .62} if named else {}))
            total = sum(chances.values())
            chances = {k: round(v / total, 2) for k, v in chances.items()}
        lines = [t for t in self.things.values() if t.line and t.kind != "light"]
        p["rooms"] = {"in": (self.walk["in"] or None) if self.walk else None,
                      "lines": {t.key: [round(-58 + 22 * loud.get(t.key, 0), 1), -58.0] for t in lines}, "chances": chances}
        ears = {t.key: t.hears for t in lines if t.hears}
        if any(t.letter for t in self.things.values()):
            p["by_ear"] = ears
            p["heard_by"] = {t.key: {"": round(t.rate / (3 if t.hears else 1), 1), **({t.hears: float(t.rate)} if t.hears else {})}
                             for t in lines}
        return p

    # --- the plan ------------------------------------------------------------------------------------------------
    def _plan(self) -> Dict[str, Any]:
        """The answer of the order `plan`, without what is not on it."""
        p, shown = self.book.plan, {r.id for r in self.shown()}
        if p is None:
            guess = len(shown) >= 2
            return {"rev": 0, "guess": guess, "floors": [["f1", "Ground floor"]], "things": {},
                    "rooms": {i: ["f1", *r] for i, r in laid_out([(r.id, r.name) for r in self.shown()]).items()} if guess else {}}
        things = {}
        for key, (room, u, v) in p.things.items():
            row = key if key == BOX else self.row(key) if key in self.things else ""
            if row and self.room_of(row) and self.now_id(room) == self.room_of(row):       # else it was given for another room
                things[row] = [self.room_of(row), u, v]
        return {"rev": p.rev, "guess": False, "floors": copy.deepcopy(p.floors),
                "rooms": {i: list(r) for i, r in p.rooms.items() if i in shown}, "things": things}

    def _whole(self) -> Dict[str, Any]:
        b, heard = self.book, set(self.rows()) if self.on else set()
        others = [k for k in self._standing() if k not in heard]
        placed = [k for k in others if self.room_of(k)]
        loose = sorted((k for k in others if not self.room_of(k)), key=lambda k: not self.first(k, "name"))

        def thing(k: str) -> Dict[str, Any]:
            t = self.things[k]
            return {"key": k, "name": self.title(k), "kind": t.kind, "in": self.room_of(k), **({"ear": t.letter} if t.letter else {})}
        return {**self._plan(), "others": [thing(k) for k in (*placed[:200], *loose[:60])], "more": max(0, len(loose) - 60),
                "back": len(b.plan.older) if b.plan else 0, "after": bool(b.plan and b.plan.after)}

    def _stamp(self) -> str:
        """Another one whenever the answer of `plan` would differ though `rev` is the same."""
        w = self._whole()
        said = repr(([(r.id, r.name) for r in self.shown()], w["others"], w["things"], w["back"], w["after"],
                     [(k, self.room_of(k), self.title(k)) for k in self.rows()], self.room_of(BOX)))
        return f"{zlib.crc32(said.encode()):08x}"

    # --- the orders ------------------------------------------------------------------------------------------------
    KEPT = ("rooms", "things", "homes", "here", "last", "box", "bonds", "alike", "never", "put_off")

    def _kept(self) -> Dict[str, Any]:
        return copy.deepcopy({k: getattr(self, k) for k in self.KEPT})

    def _again(self, kept: Mapping[str, Any]) -> None:
        for k, v in copy.deepcopy(dict(kept)).items():
            setattr(self, k, v)

    def knows(self, verb: str) -> bool:
        return hasattr(self, "_do_" + verb)

    def ask(self, verb: str, **args: Any) -> Answer:
        """An order as the page sends it. What cannot be saved is not changed (SPEC 1.8)."""
        if not self.knows(verb):
            return Answer(False, "This cannot be done here.")
        before = self._kept()
        answer = getattr(self, "_do_" + verb)(args)
        if not self.saves and self._kept() != before:
            self._again(before)
            return Answer(False, NOT_SAVED)
        return answer

    def _room(self, args: Mapping[str, Any], name: str = "id") -> Optional[Room]:
        r = self.rooms.get(args.get(name)) if isinstance(args.get(name), str) else None
        return r if r is not None and r.home == self.here and not r.gone else None

    def _typed(self, args: Mapping[str, Any]) -> Tuple[Optional[Room], str]:
        """The room that is meant by an id or a word. Only a word that nobody knows makes a room."""
        if args.get("id"):
            r = self._room(args)
            return r, "" if r else NOT_THERE
        name = clean(args.get("room") or args.get("name"))
        if not name:
            return None, NO_NAME
        if name.casefold() in SPOTS:
            return None, A_SPOT
        gone = next((r for r in self.rooms.values() if r.home == self.here and r.gone
                     and r.name.casefold() == name.casefold()), None)
        r = self.called(name) or gone
        if r is None and len(self.shown()) >= MOST:
            return None, f"{MOST} rooms are the most."
        if r is None:
            if not self.here:                                          # the first room of a place makes its home
                self.here = f"h{zlib.crc32(f'{len(self.homes)}'.encode()) % 0xffffff:06x}"
                self.homes[self.here] = Book()
            r = Room(f"r{zlib.crc32(f'{len(self.rooms)}{name}'.encode()) % 0xffffff:06x}", name, self.here)
            self.rooms[r.id] = r
        r.gone, r.into = 0.0, ""
        return r, ""

    def _do_room_add(self, args: Dict[str, Any]) -> Answer:
        name = clean(args.get("name"))
        if name and self.called(name):
            return Answer(False, there_is(self.called(name).name))
        was = {i for i, r in self.rooms.items() if r.gone}
        r, why = self._typed({"name": name})
        if r is None:
            return Answer(False, why)
        return Answer(True, f"{r.name} is back." if r.id in was else f"{r.name} is in the list now.", {"id": r.id})

    def _do_room_name(self, args: Dict[str, Any]) -> Answer:
        r, name = self._room(args), clean(args.get("name"))
        if r is None or not name or name.casefold() in SPOTS:
            return Answer(False, NOT_THERE if r is None else A_SPOT if name else NO_NAME)
        if "was" in args and args["was"] != r.name:
            return Answer(False, CHANGED)
        other = self.called(name)
        if other and other is not r:
            return Answer(False, there_is(other.name), {"join": other.id})
        r.name = name
        return Answer(True, f"It is called {name} now.")

    def _in(self, id_: str) -> List[str]:
        return [k for k in self._standing() if self.room_of(k) == id_]

    def _do_room_gone(self, args: Dict[str, Any]) -> Answer:
        r = self._room(args)
        if r is None or self.walk:
            return Answer(False, NOT_THERE if r is None else FINISH_FIRST)
        there, box = self._in(r.id), self.room_of(BOX) == r.id
        if any(self.things[k].letter for k in there):
            return Answer(False, f"An extra ear stands in {r.name}. Say first where it stands now.")
        if (there or box) and args.get("sure") is not True:
            n = len(there)
            who = listed([*(["This box"] if box else []), *([f"{n} device{'s' * (n != 1)}"] if n else [])], "and")
            said = f"Delete {r.name}? {who} will stand in no room. The radar will not name it any more. You can bring it back."
            return Answer(False, said, {"ask": said})
        alone = self.watched() == [r.id]
        r.gone, r.into = self.clock(), ""
        return Answer(True, f"{r.name} is deleted, so the whole home is told again." if alone else f"{r.name} is deleted.")

    def _do_room_join(self, args: Dict[str, Any]) -> Answer:
        """Also one that was deleted: its name may belong to another room by now, and `room_back` said so."""
        r, into = self.rooms.get(args.get("id", "")), self._room(args, "into")
        r = r if r is not None and r.home == self.here else None
        if r is None or into is None or r is into or self.walk:
            return Answer(False, NOT_THERE if r is None or into is None else FINISH_FIRST if self.walk else "That is the same room.")
        if args.get("sure") is not True:
            said = f"Put {r.name} into {into.name}? They become one room. You can undo this."
            return Answer(False, said, {"ask": said})
        r.gone, r.into = self.clock(), into.id
        return Answer(True, f"{r.name} is part of {into.name} now.")

    def _do_room_back(self, args: Dict[str, Any]) -> Answer:
        r = self.rooms.get(args.get("id", ""))
        if r is None or r.home != self.here or not r.gone:
            return Answer(False, NOT_THERE)
        other = self.called(r.name)
        if other:
            return Answer(False, there_is(other.name), {"join": other.id})
        r.gone, r.into = 0.0, ""
        return Answer(True, f"{r.name} is back.")

    def _do_room_order(self, args: Dict[str, Any]) -> Answer:
        ids = [i for i in args.get("ids") or () if i in self.rooms]
        self.rooms = {i: self.rooms[i] for i in dict.fromkeys([*ids, *self.rooms])}
        return Answer(True, "")

    def _do_home_same(self, args: Dict[str, Any]) -> Answer:
        to = args.get("home") or self.last
        if to not in self.homes or to == self.here:
            return Answer(False, "There is no such home any more.")
        made, self.here = self.here, to
        for r in [r for r in self.rooms.values() if made and r.home == made]:              # equal names become one
            same = self.called(r.name)
            r.home = to
            if same:
                r.gone, r.into = r.gone or self.clock(), same.id
        if made:
            self.homes[to].plan = self.homes[to].plan or self.homes[made].plan
            del self.homes[made]
        self.last = ""
        return Answer(True, "New router, same home. Rooms, plan and walk are back.",
                      {"home": to, "rooms": [r.name for r in self.shown()]})

    def _do_home_new(self, _args: Dict[str, Any]) -> Answer:
        self.last = self.here or self.last
        self.here = SECOND if SECOND not in self.homes else f"h{len(self.homes):06x}"
        self.homes[self.here] = Book()
        return Answer(True, "This place has rooms of its own now. Those of the other one wait until the box is back there.")

    def _do_home_gone(self, args: Dict[str, Any]) -> Answer:
        old = next((h for h in self.homes if h != self.here), "")
        if not old:
            return Answer(False, "There is no other place to forget.")
        names = [r.name for r in self.rooms.values() if r.home == old and not r.gone]
        if args.get("sure") is not True:
            said = f"Forget the place used longest ago? It has {len(names)} rooms: {listed(names, 'and')}. This cannot be taken back."
            return Answer(False, said, {"ask": said, "home": old})
        del self.homes[old]
        self.rooms = {i: r for i, r in self.rooms.items() if r.home != old}
        self.last = ""
        return Answer(True, "That place is forgotten.")

    def _thing(self, args: Mapping[str, Any]) -> str:
        """The lead of the device that is meant, "" for nobody."""
        key = str(args.get("key", ""))
        return key if key == BOX else self.lead(key) if key in self.things else ""

    def _do_room(self, args: Dict[str, Any]) -> Answer:
        lead, box = self._thing(args), args.get("key") == BOX
        if not lead or not box and not self.things[lead].stands:
            return Answer(False, words.NO_ROOM_THERE)
        now = self.room_of(lead)
        if "was" in args and args["was"] not in (now, self.name(now)):
            return Answer(False, CHANGED)
        none = not args.get("id") and not clean(args.get("room"))
        if none and (box or self.first(lead, "letter")):
            return Answer(False, "Choose a room for the box." if box else
                          "An extra ear needs a room. Say where it stands now.")
        r, why = (None, "") if none else self._typed(args)
        if r is None and not none:
            return Answer(False, why)
        if box:
            self.box = r.id
            return Answer(True, f"The box stands in {r.name} now.")
        for k in next((b.of for b in self.bonds if lead in b.of), [lead]) if none else [lead]:
            self.things[k].room = r.id if r else ""
        name = self.title(self.row(lead))
        return Answer(True, f"{name} stands in {r.name} now." if r else f"{name} has no room now.")

    def _do_ears_place(self, args: Dict[str, Any]) -> Answer:
        key = next((t.key for t in self.things.values() if t.letter and t.letter == args.get("letter")), "")
        return self._do_room({**args, "key": key}) if key else Answer(False, "There is no such ear any more.")

    def _do_ears_forget(self, args: Dict[str, Any]) -> Answer:
        key = next((t.key for t in self.things.values() if t.letter and t.letter == args.get("letter")), "")
        if not key:
            return Answer(False, "There is no such ear any more.")
        said = f"The ear in {self.name(self.room_of(key))} is forgotten. It is told to delete the password of your Wi-Fi."
        self.things.pop(key)
        for t in self.things.values():
            t.hears = "" if t.hears == args["letter"] else t.hears
        return Answer(True, said)

    def _do_watch_rooms(self, args: Dict[str, Any]) -> Answer:
        ids = [i for i in args.get("ids") or () if isinstance(i, str)]
        if any(self.now_id(i) != i for i in ids):
            return Answer(False, NOT_THERE)
        if any(not self.rooms[i].walked for i in ids) and self.walks():
            return Answer(False, "Walk through it first.")
        self.homes.setdefault(self.here, Book())
        self.book.watched, self.book.likely = ids, args.get("likely") is True
        names = [self.name(i) for i in ids]
        return Answer(True, f"Only {listed(names, 'and')} {'is' if len(names) == 1 else 'are'} told." if names else
                      "The whole home is told.")

    def _do_box_room(self, args: Dict[str, Any]) -> Answer:
        if args.get("undo") is True:
            if self.carried is None or self.clock() - self.carried[0] > UNDO_S:
                return Answer(False, TOO_LATE)
            self._again(self.carried[1])
            self.carried = None
            return Answer(True, f"The box stands in {self.name(self.now_id(self.box))} as before.")
        r, was = self._room(args), self.now_id(self.box)
        if r is None:
            return Answer(False, NOT_THERE)
        carried = args.get("carried") is True and bool(was) and was != r.id
        kept = self._kept()
        self.box, self.carried = r.id, (self.clock(), kept) if carried else None
        if carried:
            self.book.counts = False
        return Answer(True, f"The box stands in {r.name} now." + (f" What it learned in {self.name(was)} waits." if carried else ""))

    def _do_stand(self, args: Dict[str, Any]) -> Answer:
        for what in ("same", "faces"):
            if isinstance(args.get(what), bool):
                room = self.asks.pop(what, "")
                if what == "same" and args[what] and room:
                    self.box, self.book.counts = room, True
                    return Answer(True, f"The box is back in {self.name(room)}. Its walk counts again.")
                return Answer(True, "The directions count again." if what == "faces" and args[what] else "")
        return Answer(False, "Say whether it is so.")

    # --- the walk
    def _enough(self) -> bool:
        n = [x for x in (self.walk or {}).get("rooms", {}).values() if x]
        return sum(x >= 2 for x in n) >= 2 and min(n) >= 2

    def _do_walk(self, args: Dict[str, Any]) -> Answer:
        if not self.on:
            return Answer(False, words.FIRST_ON)
        d = self._draft()
        if d:
            return Answer(False, d["say"], {"ask": d["say"], "on": d["on"]})
        ids = []
        for said in args.get("rooms") or ():
            r, _why = self._typed({"id": said} if said in self.rooms else {"room": said})
            ids += [r.id] if r else []
        ids = list(dict.fromkeys(ids))
        if not 2 <= len(ids) <= WALK_MOST:
            return Answer(False, TWELVE if len(ids) > WALK_MOST else TWO_AT_LEAST)
        self.walk = {"rooms": dict.fromkeys(ids, 0), "in": "", "was": []}
        return Answer(True, "")

    def _do_walk_in(self, args: Dict[str, Any]) -> Answer:
        said = args.get("room") or args.get("id") or ""
        r = self.rooms.get(said) or self.called(clean(said))
        if not self.walk or r is None or r.id not in self.walk["rooms"]:
            return Answer(False, words.NO_SUCH_ROOM if self.walk else words.NO_WALK)
        self._leave()
        self.walk["in"], self.walk["since"] = r.id, self.clock()
        return Answer(True, "")

    def _long(self, w: Dict[str, Any]) -> bool:
        """Half a minute in this room is over."""
        return bool(w["in"]) and self.clock() - w.get("since", self.clock()) >= 30

    def _leave(self) -> None:
        """A visit counts when it is over; then the draft is on the card."""
        w = self.walk
        w["was"].append((dict(w["rooms"]), w["in"]))
        if w["in"]:
            w["rooms"][w["in"]] += 1
            self.homes.setdefault(self.here, Book()).draft = dict(w["rooms"])
        w["in"] = ""

    def _do_walk_back(self, _args: Dict[str, Any]) -> Answer:
        if not self.walk or not self.walk["was"]:
            return Answer(False, words.NOT_BACK)
        self.walk["rooms"], self.walk["in"] = self.walk["was"].pop()
        return Answer(True, "")

    def _do_walk_pause(self, _args: Dict[str, Any]) -> Answer:
        if not self.walk:
            return Answer(False, words.NO_WALK)
        if self.walk["in"]:
            self._leave()
        return Answer(True, "")

    def _do_walk_done(self, _args: Dict[str, Any]) -> Answer:
        if not self.walk:
            return Answer(False, words.NO_WALK)
        if self.walk["in"]:
            self._leave()
        if not self._enough():
            return Answer(False, "Go into at least two rooms twice, then it can be examined.")
        self._walked(self.walk["rooms"])
        return Answer(True, "")

    def _walked(self, visits: Mapping[str, int]) -> None:
        """The examination: the same walk gives the same figures."""
        for r in self.shown():
            r.walked = visits.get(r.id, 0) >= 2
            if r.walked and not r.seen:
                n = zlib.crc32(r.name.encode()) % 34
                r.seen, r.apart = (11 + n, 45), (min(12, 2 + n // 3), 12, n % 9, 12 * (len(visits) - 1))
        b = self.homes.setdefault(self.here, Book())
        b.walked, b.counts, b.draft, self.walk = self.clock(), True, None, None
        b.always, b.always_right = next(iter(visits)), 14

    def _do_walk_stop(self, _args: Dict[str, Any]) -> Answer:
        self.walk, self.book.draft = None, None
        return Answer(True, "")

    def _do_walk_forget(self, _args: Dict[str, Any]) -> Answer:
        self.walk, self.book.draft, self.book.walked = None, None, 0.0
        for r in self.shown():
            r.walked, r.seen, r.apart = False, None, None
        return Answer(True, "The walk is forgotten.")

    def _do_walk_more(self, args: Dict[str, Any]) -> Answer:
        d = self.book.draft
        if d is None:
            return Answer(False, words.NO_WALK)
        if args.get("do") == "on":
            if not self.on or not self.draft_on:
                return Answer(False, words.FIRST_ON if not self.on else "The box stands somewhere else now, so the walk cannot go on.")
            self.walk = {"rooms": dict(d), "in": "", "was": []}
        elif args.get("do") == "finish":
            if sum(n >= 2 for n in d.values()) < 2:
                return Answer(False, "That is too little to finish. Go into at least two rooms twice.")
            self._walked(d)
        elif args.get("do") == "drop":
            self.book.draft = None
        else:
            return Answer(False, "Go on, finish or drop?")
        return Answer(True, "")

    # --- the plan
    def _do_plan(self, _args: Dict[str, Any]) -> Answer:
        return Answer(True, "", self._whole())

    def _put(self, args: Mapping[str, Any], check: bool = True) -> str:
        """"" or why not. All of it or nothing."""
        p, new = self.book.plan, self.book.plan.now()
        floors, rooms, things = new
        if "floors" in args:
            floors = [[str(i), clean(n)[:24] or "Floor"] for i, n in args["floors"]]
            if not 0 < len(floors) <= FLOORS_MOST:
                return f"{FLOORS_MOST} floors are the most."
        known = {f[0] for f in floors}
        for id_, rect in (args.get("rooms") or {}).items():
            if self.now_id(id_) != id_:
                return NOT_THERE
            rooms.pop(id_, None)
            if rect is not None:
                if len(rect) != 5 or rect[0] not in known or not all(type(n) is int for n in rect[1:]) \
                        or not (2 <= rect[3] <= 40 and 2 <= rect[4] <= 40) or max(map(abs, rect[1:3])) > 200:
                    return NOT_SO
                rooms[id_] = list(rect)
        for key, spot in (args.get("things") or {}).items():
            lead = self._thing({"key": key})
            if not lead or spot is not None and (len(spot) != 3 or self.now_id(spot[0]) != spot[0]
                                                 or not all(0 <= n <= 1 for n in spot[1:])):
                return NOT_SO
            things.pop(lead, None)
            if spot is not None:
                things[lead] = [spot[0], round(spot[1], 3), round(spot[2], 3)]
        if any(r[0] not in known for i, r in rooms.items() if self.now_id(i) == i):
            return FLOOR_USED
        p.set((floors, rooms, things))
        return ""

    def _do_plan_put(self, args: Dict[str, Any]) -> Answer:
        book = self.homes.setdefault(self.here, Book()) if self.here else None
        if book is None:
            return Answer(False, NO_NET)
        if self.quicker:                                               # somebody else has just moved a room
            self.quicker = False
            self.elsewhere()
        first = book.plan is None
        if first:
            all_ = set(self._plan()["rooms"])
            if len(all_) > 1 and ("floors" not in args or not all_ <= set(args.get("rooms") or ())):       # the first one carries all floors and rooms
                return Answer(False, CHANGED if "floors" in args else NOT_SO, {**self._whole(), "other": True})
            book.plan = Plan(rev=0)
        whole = self._plan()
        for what, said in (args.get("was") or {}).items():
            now = whole[what]
            if (said != now) if what == "floors" else any(now.get(k) != v for k, v in said.items()):
                return Answer(False, CHANGED, {**self._whole(), "other": True})
        behind = args.get("rev") != book.plan.rev
        kept = book.plan.now()
        why = self._put(args)
        if why:
            book.plan = None if first else book.plan
            return Answer(False, why)
        book.plan.rev, book.plan.after = book.plan.rev + 1, None
        if not book.plan.older and not first:
            book.plan.older = [kept]                                   # the first change of a sitting
        return Answer(True, "", {**self._whole(), "other": True} if behind and not first else {"rev": book.plan.rev})

    def elsewhere(self) -> None:
        """Another page moves the last room one step to the right."""
        p = self.book.plan
        if p is None or not p.rooms:
            return
        id_ = [i for i in p.rooms if self.now_id(i) == i][-1]
        p.rooms[id_][1] += 1
        p.rev += 1

    def _do_plan_lay(self, args: Dict[str, Any]) -> Answer:
        plan, floor = self._plan(), args.get("floor")
        if floor not in {f[0] for f in plan["floors"]}:
            return Answer(False, NOT_SO)
        if args.get("all") is True:
            of, right = [r for r in self.shown() if plan["rooms"].get(r.id, [floor])[0] == floor], 0
        else:
            of = [r for r in self.shown() if r.id not in plan["rooms"]]
            right = max((r[1] + r[3] for r in plan["rooms"].values() if r[0] == floor), default=0)
        put = laid_out([(r.id, r.name) for r in of])
        return Answer(True, "", {"rooms": {i: [floor, x + right, y, w, h] for i, (x, y, w, h) in put.items()}})

    def _do_plan_back(self, args: Dict[str, Any]) -> Answer:
        p = self.book.plan
        if p is None or args.get("rev") != p.rev:
            return Answer(False, CHANGED, self._whole())
        if args.get("forth") is True:
            if p.after is None:
                return Answer(False, "There is nothing to take back.", self._whole())
            p.older, now, p.after = [p.now(), *p.older], p.after, None
        else:
            if not p.older:
                return Answer(False, "There is no older plan.", self._whole())
            now, p.older, p.after = p.older[0], p.older[1:], p.now()
        p.set(now)
        p.rev += 1
        return Answer(True, "", self._whole())

    # --- several entries that are one device, names, asking more
    def _undo(self) -> int:
        self.n += 1
        self.undos[self.n] = self._kept()
        return self.n

    def _do_one(self, args: Dict[str, Any]) -> Answer:
        said = [k for k in args.get("keys") or () if k in self.things]
        keys = list(dict.fromkeys(k for key in said for k in self._of(key)))
        if len(keys) < 2 or any(self.things[k].kind in ("light", "phone") for k in keys):
            return Answer(False, "Choose at least two.")
        rooms = list(dict.fromkeys(i for k in keys if (i := self.now_id(self.things[k].room))))
        calls = [(self.things[k].net, self.things[k].band) for k in keys if self.things[k].net]
        if len(set(calls)) < len(calls) and args.get("sure") is not True:
            return Answer(False, TWICE, {"ask": "two", "rooms": [], "say": TWICE})
        room, _why = self._typed({"id" if args.get("room") in self.rooms else "room": args["room"]}) if args.get("room") else (None, "")
        if len(rooms) > 1 and room is None:
            by = {i: self.title(next(k for k in keys if self.now_id(self.things[k].room) == i)) for i in rooms}
            say = f"{by[rooms[0]]} is in {self.name(rooms[0])}, the other entry in {self.name(rooms[1])}. One device has one room."
            return Answer(False, say, {"ask": "rooms", "rooms": rooms[:2], "say": say})
        n = self._undo()
        lead = next((k for k in keys if self.things[k].kind == "router"), next((k for k in keys if self.things[k].name), keys[0]))
        self.bonds = [b for b in self.bonds if not set(b.of) & set(keys)] + [Bond([lead, *(k for k in keys if k != lead)])]
        if room:
            self.things[lead].room = room.id
        self.alike = [a for a in self.alike if not set(a[1]) <= set(keys)]
        row = self.row(lead)
        return Answer(True, f"{self.title(row)} is one device now, with {len(keys)} lines.", {"n": n, "key": row})

    def _do_one_yes(self, args: Dict[str, Any]) -> Answer:
        keys = next((k for i, k, _ in self.alike if i == args.get("id")), None)
        return self._do_one({**args, "keys": keys}) if keys else Answer(False, "That question is gone.")

    def _do_one_no(self, args: Dict[str, Any]) -> Answer:
        if not any(i == args.get("id") for i, _, _ in self.alike):
            return Answer(False, "That question is gone.")
        n = self._undo()
        self.never |= {tuple(sorted(k)) for i, k, _ in self.alike if i == args["id"]}
        self.alike = [a for a in self.alike if a[0] != args["id"]]
        return Answer(True, "Good. The box will not ask again.", {"n": n})

    def _do_one_apart(self, args: Dict[str, Any]) -> Answer:
        bond = next((b for b in self.bonds if args.get("key") in b.of), None)
        if bond is None:
            return Answer(False, "That is no device of several entries.")
        n, line = self._undo(), args.get("line")
        bond = next(b for b in self.bonds if args["key"] in b.of)
        self.bonds.remove(bond)
        rest = [k for k in bond.of if k != line]
        if line in bond.of and len(rest) > 1:
            self.bonds.append(Bond(rest, bond.by))
        return Answer(True, "Taken apart. Each has its old name and room again.", {"n": n})

    def _do_one_undo(self, args: Dict[str, Any]) -> Answer:
        kept = self.undos.pop(args.get("n"), None)
        if kept is None:
            return Answer(False, TOO_LATE)
        self._again({k: kept[k] for k in ("bonds", "alike", "never", "things")})
        return Answer(True, "")

    def _do_name(self, args: Dict[str, Any]) -> Answer:
        lead, name = self._thing(args), clean(args.get("name"))
        if not lead or lead == BOX:
            return Answer(False, words.NOT_NOW)
        was = self.first(lead, "name")
        if "was" in args and args["was"] != was:
            return Answer(False, CHANGED)
        self.things[lead].name = name
        return Answer(True, f"It is called {self.title(self.row(lead))} now.", {"was": was})

    def _do_more(self, args: Dict[str, Any]) -> Answer:
        lead, on = self._thing(args), args.get("on") is True
        if not lead or lead == BOX or not self.on or not self.lines(self.row(lead)):
            return Answer(False, words.NOT_NOW)
        t = self.things[self.row(lead)]
        cannot = self._more(t)["cannot"] if on else ""
        if cannot or on and sum(x.more for x in self.things.values()) >= MORE_MOST:
            return Answer(False, cannot or f"{MORE_MOST} devices are the most.")
        t.more, t.rate = on, 22 if on else 7
        name = self.title(self.row(lead))
        return Answer(True, f"{name} is asked more often from now on." if on else f"{name} is asked as usual again.")

    def _do_device(self, args: Dict[str, Any]) -> Answer:
        """"Leave out" and "Use again": all lines of a device."""
        lead, on = self._thing(args), args.get("on") is not False
        if not lead or lead == BOX:
            return Answer(False, words.NOT_NOW)
        for k in self._of(lead):
            self.things[k].on = on
        name = self.title(self.row(lead))
        return Answer(True, f"{name} counts again." if on else f"{name} is left out.")

    def _do_answer(self, args: Dict[str, Any]) -> Answer:
        """The question of the box. The second button of one that can wait says "Not now": it is put away."""
        id_, yes, q = args.get("id", ""), args.get("yes"), self.question()
        if q is None or q["id"] != id_:
            return Answer(False, "That question is gone.")
        if yes == "later" or yes is False and q["no"] == "Not now":
            self.put_off.add(id_)
            return Answer(True, "")
        if id_ == "home":
            return self._do_home_same({}) if yes else self._do_home_new({})
        if id_ == "draft":
            return self._do_walk_more({"do": "on" if yes and self._draft()["on"] else "finish" if yes or self._draft()["on"] else "drop"})
        if id_ in ("same", "faces"):
            return self._do_stand({id_: yes is True})
        if id_ == "moved":
            room = self.asks.pop("moved")
            self.box, self.book.counts = ("", False) if yes else (room, True)
            return Answer(True, "" if yes else f"The box is still in {self.name(room)}. Its walk counts.")
        if id_ == "unsaved":
            if not self.saves:
                return Answer(False, NOT_SAVED)
            self.asks.pop("unsaved")
            return Answer(True, "It is saved.")
        if id_.startswith("one:"):
            return (self._do_one_yes if yes else self._do_one_no)({"id": id_[4:]})
        return Answer(True, "")                                        # it opens something, the page does that

    # --- looking back -----------------------------------------------------------------------------------------------
    def was_lit(self, at: float) -> Optional[Tuple[str, Tuple[str, ...]]]:
        """The rooms of that second as they were noted; None: nothing moved."""
        s = self.stay(at)
        if s is None or self.noted != "rooms":
            return None if s is None else ("", ())
        return self.now_id(s.named), tuple(filter(None, map(self.now_id, s.also)))

    def events(self) -> List[Dict[str, Any]]:
        """Every movement of the story, the newest first, by the clock of the box."""
        out, now = [], self.clock()
        for s in sorted(self.stays, key=lambda s: s.ago):
            at, end = self.zero - s.ago, now if s.to is None else self.zero - s.to
            room = self.now_id(s.named) if self.noted == "rooms" else ""
            out.append({"at": at, "lasts": max(1, round(end - at)), "much": False, "speed": "walk" if s.loud else None, "in": room,
                        "room": self.name(room), "lines": [k for k in s.loud if k in self.things][:3], "on": s.to is None})
        return out

    def _names(self, ids: Sequence[str]) -> Dict[str, str]:
        return {i: self.name(i) for i in dict.fromkeys(ids) if i}

    def over_past(self, data: Mapping[str, Any]) -> Dict[str, Any]:
        """The answer of the order `past`: rows for devices, a sixth value for the rooms, `in` at events."""
        now, d = self.clock(), dict(data)
        began = now - len(d["rows"]) if "rows" in d else now - 600
        mine = {round(e["at"]): e for e in self.events()}
        told = [{**e, "in": self._in_at(now - e["ago"], e["lasts"])} for e in d.get("events", ())]
        first = min([began, *(now - e["ago"] for e in told)])
        told += [{"ago": round(now - e["at"]), **{k: v for k, v in e.items() if k != "at"}} for e in mine.values() if e["at"] < first - 5]
        for e in told:
            e["room"] = self.name(e["in"])
        ids: List[str] = []
        if "rows" in d:
            keys, rows = d["keys"], []
            order = self.order(keys)
            at = {k: i for i, k in enumerate(keys)}
            for i, (state, letters, *more) in enumerate(d["rows"]):
                more = more[:3]                        # the rooms are those of this home, not those of the real radar below it
                line = "".join((letters[n] if (n := at.get(k, 999)) < len(letters) else "-") for k in order).rstrip("-")
                lit = self.was_lit(now - len(d["rows"]) + 1 + i)
                if state in "mM" and lit is not None and self.noted != "before":
                    ids += [x for x in (lit[0], *lit[1]) if x and x not in ids]
                    places = [ids.index(x) if x else -1 for x in (lit[0], *lit[1])]
                    more = [*(more or ([], None, [])), (places + [-1] * 4)[:4]]
                rows.append([state, line, *more])
            d.update(keys=order, rows=rows, **{"in": ids})
        else:
            d["in"] = ids
        d["events"], d["names"] = told, self._names([*ids, *(e["in"] for e in told)])
        return d

    def _in_at(self, at: float, lasts: float) -> str:
        """The room that was named for most of it."""
        got = [self.was_lit(at + lasts * i / 8) for i in range(1, 8)]
        named = [g[0] for g in got if g and g[0]]
        return max(set(named), key=named.count) if 2 * len(named) > len(got) else ""

    def over_log(self, data: Mapping[str, Any], start: float, end: float) -> Dict[str, Any]:
        """`/api/radar/log`: rooms at the events, and the story of before the real radar began."""
        names = {k: self.title(self.row(k)) for k in self.things}
        told = [{**e, "in": self._in_at(e["at"], e["lasts"])} for e in data.get("events", ())]
        first = min((e["at"] for e in told), default=self.clock())
        told += [{**{k: v for k, v in e.items() if k != "on"}, "lines": [names[k] for k in e["lines"]]} for e in self.events()
                 if not e["on"] and start <= e["at"] < min(end, first - 5)]
        for e in told:
            e["room"] = self.name(e["in"])
        told.sort(key=lambda e: -e["at"])
        return {**data, "events": told, "names": self._names([e["in"] for e in told])}

    def over_record(self, data: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
        """`/api/radar/record/<id>`: the rooms of each second (SPEC 3.8)."""
        if data is None:
            return None
        parts, used = [], []
        for part in data["parts"]:
            ids: List[str] = []
            who, also = "", ""
            for i, (state, *_rest) in enumerate(part["rows"]):
                named, others = self.was_lit(part["at"] + i) or ("", ()) if state in "mM" else ("", ())
                ids += [x for x in (named, *others) if x and x not in ids]
                who += "0123456789abcdefghijklmnopqrstuvwxyz"[ids.index(named)] if named else "-"
                also += "".join(["0123456789abcdefghijklmnopqrstuvwxyz"[ids.index(x)] for x in others][:3]).ljust(3, "-")
            used += ids
            if part.get("points"):                                     # several lines of one device say under which one it is shown
                part = {**part, "points": [{**p, "one": self.row(p["key"])} if p and p["key"] in self.things and len(self.lines(self.row(p["key"]))) > 1 else p
                                           for p in part["points"]]}
            parts.append({**part, "home": self.here, **({} if self.noted == "before" else {
                "in": ids, "who": who.rstrip("-"), "also": also.rstrip("-"), "rooms": self._names(ids)})})
        told = [{**e, "in": self._in_at(e["at"], e["lasts"])} for e in data["events"]]
        for e in told:
            e["room"] = self.name(e["in"])
        return {**data, "parts": parts, "events": told, "home": self.here, "names": self._names([*used, *(e["in"] for e in told)])}

    def last_hour(self) -> Dict[str, Any]:
        """`GET /api/radar/rooms`: for each minute in which part of it each room was named."""
        n, step = 60, 60
        begin = math.floor(self.clock() / step) * step - (n - 1) * step
        rooms = {r.id: [0.0] * n for r in self.shown()}
        noted: List[Optional[float]] = [0.0] * n
        for i in range(n):
            for s in range(0, 60, 2):
                lit = self.was_lit(begin + i * step + s)
                if lit is not None and begin + i * step + s <= self.clock():
                    noted[i] += 2 / 60
                    if lit[0] in rooms:
                        rooms[lit[0]][i] += 2 / 60
        if self.kind in ("flat", "house", "odd"):                      # the box was off for a few minutes
            for i in range(20, 23):
                noted[i] = None
                for row in rooms.values():
                    row[i] = None
        return {"from": float(begin), "step": step, "n": n, "noted": [None if x is None else round(x, 3) for x in noted],
                "rooms": {i: [None if x is None else round(x, 3) for x in row] for i, row in rooms.items()}, "names": self._names(list(rooms))}

    # --- scenes ------------------------------------------------------------------------------------------------------
    def scene(self, name: str, ahead: float = 0.0) -> "House":
        """The box as it is in one of :data:`SCENES`, from its beginning. ``ahead``: the scene begins in so
        many seconds; until then its past is lived through."""
        s = SCENES[name]
        self.__init__(s.home, self.clock)  # type: ignore[misc]
        self.zero = self.clock() + ahead
        self.stays = [*s.stays]
        if s.make:
            s.make(self)
        return self


# --- a first layout --------------------------------------------------------------------------------------------
SIZES = {"living room": (8, 6), "garden": (8, 6), "garage": (8, 6), "basement": (8, 6), "attic": (8, 6), "workshop": (8, 5),
         "bathroom": (4, 4), "stairs": (4, 4), "toilet": (3, 3), "hall": (8, 3), "hallway": (8, 3), "balcony": (8, 3)}


def laid_out(rooms: Sequence[Tuple[str, str]]) -> Dict[str, List[int]]:
    """Rows of rooms, nearly as high as wide: id -> x, y, width, height."""
    out: Dict[str, List[int]] = {}
    wide = max(14, math.ceil(math.sqrt(1.2 * sum(math.prod(SIZES.get(n.casefold(), (6, 5))) for _, n in rooms))))
    x = y = high = 0
    for id_, name in rooms:
        w, h = SIZES.get(name.casefold(), (6, 5))
        if x and x + w > wide:
            x, y, high = 0, y + high, 0
        out[id_] = [x, y, w, h]
        x, high = x + w, max(high, h)
    return out


# --- the states of the page (SPEC 7.6), and more that have to be seen -------------------------------------------------
class Scene(NamedTuple):
    """``taps``: what has to be touched on the page to see that state, by the names of the design; the picture tool
    does it. ``{Speaker}`` is the key of the device with this name, ``back:90`` looks back so many seconds, ``back:-10`` goes on so many."""
    say: str
    home: str = "flat"
    stays: Tuple[Stay, ...] = (IN_KITCHEN, *DAY)
    make: Optional[Callable[[House], Any]] = None
    taps: Tuple[str, ...] = ()


def _before_walk(h: House) -> None:
    h.ask("walk_forget")
    h.few, h.noted = [BED], "none"


def _watch(*ids: str) -> Callable[[House], Any]:
    return lambda h: h.ask("watch_rooms", ids=list(ids), likely=False)


def _guess(h: House) -> None:
    h.book.plan = None


def _new_place(h: House) -> None:
    h.here = ""


def _interrupted(on: bool) -> Callable[[House], Any]:
    def make(h: House) -> None:
        h.ask("walk_forget")
        h.book.draft, h.draft_on, h.noted = {LIVING: 2, KITCHEN: 2, HALL: 2, STUDY: 1, BED: 0}, on, "none"
    return make


def _second_radio(room: str = "") -> Callable[[House], Any]:
    """An access point on 5 GHz without a name: the other half of the repeater, says the box."""
    def make(h: House) -> None:
        h.things["d13"] = Thing("d13", "", room, None, hears="b", dbm=-64, rate=9, band="5", net="Lab-WiFi")
        h.alike = [("a7", ["d2", "d13"], WHY_ONE)]
        h.put_off.add("one:a7")                                        # it is shown in the drawer, not as the question
    return make


def _then(*steps: Callable[[House], Any]) -> Callable[[House], Any]:
    def make(h: House) -> None:
        for step in steps:
            step(h)
    return make


def _set(**what: Any) -> Callable[[House], Any]:
    return lambda h: [setattr(h, k, v) for k, v in what.items()]


def _raise(question: str, room: str = STUDY) -> Callable[[House], Any]:
    return lambda h: h.asks.__setitem__(question, room)


def _deleted(h: House) -> None:
    r = h._typed({"name": "Dining corner"})[0]
    r.gone = h.clock() - 5400


NOT_SURE = Stay(4, None, "", (HALL, LIVING), {"d4": .8, "router": .9, "d3": .5})
IN_STUDY = Stay(32, None, STUDY, (), {"d6": .95, "router": .6})
UNSURE = Stay(12, None, "", (), {"d7": .5, "d3": .45})
PERHAPS = Stay(9, None, "", (STUDY, BED), {"d6": .7, "d7": .6})
RAIL = ".rd-rail [data-open={}]"


def _upstairs(h: House) -> None:
    ids = {r.name: r.id for r in h.rooms.values()}
    keys = {t.name: t.key for t in h.things.values()}
    day = ((107, 67, "Hall", "Router"), (392, 360, "Bedroom", "Clock"), (1160, 970, "Living room", "TV"), (2320, 2280, "Kitchen", "Fridge"),
           (3200, 3080, "Study", "Printer"), (3420, 3390, "Laundry", "Dryer"))
    h.stays = [Stay(32, None, ids["Children's room"], (ids["Landing"],),
                    {keys["Baby monitor"]: .95, keys["Fan"]: .7, keys["Smoke alarm"]: .5}),
               *(Stay(a, b, ids[r], (), {keys[t]: .8}) for a, b, r, t in day)]


SCENES: Dict[str, Scene] = {
    "1": Scene("the plan, calm", stays=QUIET),
    "2": Scene("one room likely, one \"or here\""),
    "3": Scene("not sure: two rooms", stays=(NOT_SURE, *DAY)),
    "4": Scene("before a walk: lines only, a hatched room, the question \"walk\"", make=_before_walk),
    "5": Scene("watching one room: movement there", stays=(IN_STUDY, *DAY), make=_watch(STUDY)),
    "5b": Scene("watching one room: movement elsewhere", make=_watch(STUDY)),
    "5c": Scene("watching one room: no room can be said", stays=(UNSURE, *DAY), make=_watch(STUDY)),
    "5d": Scene("watching one room: perhaps there", stays=(PERHAPS, *DAY), make=_watch(STUDY)),
    "5e": Scene("watching one room: not sure where, but not there", stays=(NOT_SURE, *DAY), make=_watch(STUDY)),
    "6": Scene("no rooms yet: the Sonar and the question \"plan\"", "none", (IN_KITCHEN, *DAY)),
    "7": Scene("the box has no room yet", stays=QUIET, make=_set(box="")),
    "7b": Scene("... and it is chosen on the plan", stays=QUIET, make=_set(box=""), taps=("[data-mo=ask-yes]",)),
    "8": Scene("the radar is off, with a plan", stays=QUIET, make=_set(on=False)),
    "9": Scene("the card of a room", taps=(f"[data-room={KITCHEN}]",)),
    "9b": Scene("... it is to be deleted", taps=(f"[data-room={KITCHEN}]", "[data-mo=room-delete]")),
    "10": Scene("the card of a device with two lines", taps=("[data-thing=router]",)),
    "10b": Scene("the card of a device that is asked more often", taps=("[data-thing={Speaker}]",)),
    "11": Scene("the card of a device with a battery", stays=QUIET, taps=("[data-thing={Camera}]", "[data-mo=card-ask]")),
    "12": Scene("editing: a room is chosen", stays=QUIET, taps=("[data-mo=house-edit]", f"[data-room={KITCHEN}]")),
    "12b": Scene("editing: new rooms", stays=QUIET, taps=("[data-mo=house-edit]", "[data-mo=edit-tray] [data-new]")),
    "13": Scene("editing: a device in the hand", stays=QUIET,
                taps=("[data-mo=house-edit]", "[data-mo=edit-tray] [data-thing={Toothbrush charger}]")),
    "14": Scene("the drawer Rooms: a deleted one, and the question of a deletion", make=_deleted,
                taps=(RAIL.format("rooms"), f"[data-id={BED}] .rd-rm-head", f"[data-id={BED}] [data-act=gone]")),
    "15": Scene("the drawer Devices: a proposal, a bound row is open", make=_second_radio(),
                taps=(RAIL.format("devices"), "[data-key=router] .rd-dev-head")),
    "15b": Scene("... and entries are being chosen", make=_second_radio(),
                 taps=(RAIL.format("devices"), "[data-mo=choose]", "[data-key=d2] .rd-dev-head", "[data-key=d13] .rd-dev-head")),
    "16": Scene("fourteen rooms on three floors, forty devices", "house", (), _upstairs),
    "17": Scene("looking back at a moment", stays=(IN_KITCHEN, Stay(104, 72, BED, (HALL,), {"d9": .7, "d7": .85}), *DAY[2:]), taps=("[data-mo=events] li:nth-child(2) .rd-event", "back:-10")),
    "17b": Scene("... of before rooms were noted", stays=(IN_KITCHEN, Stay(104, 72, BED, (HALL,), {"d9": .7, "d7": .85}), *DAY[2:]),
                 make=_set(noted="before"), taps=("[data-mo=events] li:nth-child(2) .rd-event", "back:-10")),
    "18": Scene("a new place", stays=(), make=_new_place, taps=(RAIL.format("rooms"),)),
    "19": Scene("the walk was interrupted", stays=QUIET, make=_interrupted(True), taps=(RAIL.format("setup"),)),
    "19b": Scene("... and the box stands somewhere else now", stays=QUIET, make=_interrupted(False), taps=(RAIL.format("setup"),)),
    "20": Scene("the last hour by room", taps=(RAIL.format("rooms"), "[data-lens=hour]")),
    "21": Scene("watching a room without a walk", make=_then(_before_walk, _watch(STUDY), _set(few=[]), lambda h: h.put_off.add("walk"))),
    "22": Scene("\"One moment.\"", make=_set(busy=True)),
    "23": Scene("the plan is a guess", make=_guess),
    "24": Scene("entries that stand in two rooms are made one device", make=_second_radio(HALL),
                taps=(RAIL.format("devices"), "[data-mo=choose]", "[data-key=d2] .rd-dev-head", "[data-key=d13] .rd-dev-head", "[data-mo=one-go]")),
    "25": Scene("two boxes are made one device", taps=(RAIL.format("devices"), "[data-mo=choose]", "[data-key=router] .rd-dev-head",
                                                       "[data-key=d2] .rd-dev-head", "[data-mo=one-go]")),
    "26": Scene("a device without a line", stays=QUIET, taps=("[data-thing={Heating}]",)),
    "27": Scene("not saved: the card is full", make=_set(saves=False), taps=(RAIL.format("rooms"), f"[data-id={HALL}] .rd-rm-head")),
    "28": Scene("the plan is changed on another page while this one edits", stays=QUIET, make=_set(quicker=True), taps=("[data-mo=house-edit]",)),
    "29": Scene("the box was tapped: every room with its word", stays=QUIET, taps=("[data-thing=box]",)),
    "30": Scene("one single room", "one", (Stay(32, None, LIVING, (), {"d2": .9}),)),
    "31": Scene("fourteen rooms in the drawer, two that were not on the walk", "house", (), _upstairs, (RAIL.format("rooms"),)),
    # --- more
    "off-none": Scene("the radar is off and there are no rooms", "none", (), _set(on=False)),
    "names": Scene("names of 40 letters, Arabic and HTML", "odd"),
    "names-watch": Scene("... one of them is watched", "odd", (IN_STUDY, *DAY), _watch(STUDY)),
    "away": Scene("the box was carried to another room, its walk waits", stays=QUIET,
                  make=lambda h: h.ask("box_room", id=KITCHEN, carried=True)),
    "unread": Scene("a file could not be read: said once", make=_set(unread="The list of names could not be read. It was kept.")),
    "q-unsaved": Scene("the question \"unsaved\"", make=_then(_set(saves=False), _raise("unsaved"))),
    "q-moved": Scene("the question \"moved\"", stays=QUIET, make=_raise("moved")),
    "q-same": Scene("the question \"same\"", stays=QUIET, make=_raise("same")),
    "q-faces": Scene("the question \"faces\"", stays=QUIET, make=_raise("faces")),
    "q-look": Scene("the question \"look\"", stays=QUIET, make=_set(put_off=set())),
    "q-one": Scene("the question \"one\"", stays=QUIET, make=_then(_second_radio(), lambda h: h.put_off.discard("one:a7"))),
}


# --- over the real movement radar ------------------------------------------------------------------------------------
def attach(house: House, root: Any, scene: str = "", lived: float = 130.0, step: float = 1.0):
    """A ``Lab`` with the devices of this home on its air, whose movement radar runs, and over it the box with
    rooms. ``lived``: so many seconds of the scene's past are lived through before it begins (the strip shows them)."""
    from core.radio.known import Device, Point
    from core.radio.part_motion import MotionPart
    from tests.radio.helpers import Lab, sim
    from tests.radio.simplace import Place as Metres
    from tests.radio.simsignals import answer, line
    lab = Lab(root, MotionPart, addition=True, seed=7)
    house.clock = lambda: lab.time
    house.scene(scene or "1", lived + 24)
    if not scene:
        house.stays = []
    off = not house.on
    house.on = True
    macs = {t.key: sim.ROUTER if t.key == "router" else t.mac for t in house.things.values()}
    pi, start = lab.air.radios[sim.PI], lab.time
    lab.air.radios, lab.air.place = {sim.PI: pi}, Metres({}, seed=7)
    known, points = [], dict(lab.home.points)
    kinds = {"router": "router", "phone": "phone"}
    for i, t in enumerate(house.things.values()):
        mac, (x, y) = macs[t.key], house._sonar(t.key)
        lab.air.place.spots[mac] = (6 * x, 6 * y)
        light = t.kind == "light"
        if t.line and t.band == "2.4":                                 # of 5 GHz the simulated board hears nothing
            router = t.key == "router"
            lab.air.radios[mac] = sim.Radio(mac, t.dbm, bssid="" if router or t.net or light else sim.ROUTER, ap=bool(t.net or light),
                                            ssid=sim.OWN_NAME if t.net else f"Net {i}" if light else "", rate=40 if router else 6.0)
        if t.net and not light:
            points[mac] = Point(mac, sim.OWN_NAME, 36 if t.band == "5" else 6)
        if not light and not (t.net and t.key != "router"):
            known.append(Device(mac.lower(), mac, f"192.0.2.{i + 1}", t.name, kinds.get(t.kind, "smart_device"), first_seen=start - 9e6,
                                last_seen=start, here=True))
    lab.known = replace(lab.known, devices=tuple(known))
    lab.home = lab.engine.home = replace(lab.home, points=points)
    lab.board._listen = lambda passed: None                            # no frames are counted: saves time
    part = lab.engine.parts["motion"]
    view, pulse, act = part.view, part.pulse, part.act

    def says(_lab: Any) -> Optional[Dict[str, Any]]:
        if part.run is None:
            return None
        loud = house.loud(lab.time)
        return answer({k: line(round(99 * loud[k]), .99) if k in loud else line() for k, x in part.run.lines.all.items() if x.kind != "phone"})
    lab.signals.says = says

    def ask(verb: str, args: Dict[str, Any], by: str) -> Answer:
        if verb == "past":
            got = act(verb, args, by)
            return Answer(got.ok, got.words, house.over_past(got.data) if got.data else {})
        if not house.knows(verb):
            return act(verb, args, by)
        got = house.ask(verb, **args)
        if verb == "device" and got.ok and part.run:
            for t in house.lines(house.row(str(args.get("key", "")))):
                act(verb, {"key": t.key, "on": t.on}, by)
        return got
    part.act = ask
    part.view = lambda now: house.over(view(now))
    part.pulse = lambda now: None if (got := pulse(now)) is None else house.over_pulse(got, part.run.lines.order())
    lab.run(8)
    part.signals.state = lambda at: {"state": "on", "breath_in": None, "learned": 100}
    for t in house.things.values():                                    # everybody keeps the key that he has here
        if t.kind != "light" and t.key != "router":
            part.place.keys[macs[t.key].lower()] = t.key
    lab.ask("motion", "on")
    lab.run(8)
    for t in house.things.values():
        if t.line and t.band == "2.4" and t.stands:
            lab.ask("motion", "put", **dict(zip("xy", house._sonar(t.key))), key=t.key)
    lab.run(max(0.0, house.zero - lab.time), step)
    if off:
        lab.ask("motion", "off")
    lab.run(2)
    lab.house = house
    return lab


def wire(app: Any, house: House) -> None:
    """The routes of a dashboard that shows such a lab: the last hour by room, the log and the records with rooms."""
    from fastapi.responses import JSONResponse

    from dashboard import radar_record as rec
    log, hour = rec.log, rec.hour
    rec.log = lambda config, start, end, slots: house.over_log(log(config, start, end, slots), start, end)
    rec.hour = lambda config, id_, since: house.over_record(hour(config, id_, since))

    @app.get("/api/radar/rooms")
    def last_hour() -> JSONResponse:
        return JSONResponse(house.last_hour())
    app.router.routes.insert(0, app.router.routes.pop())


__all__ = ["BED", "FIELDS", "HALL", "HOMES", "HOUR", "House", "KITCHEN", "LIVING", "LOG", "ORDERS", "PAST", "PLAN", "PULSE", "RECORD",
           "SCENES", "START", "STUDY", "Scene", "Stay", "Thing", "attach", "faults", "laid_out", "rules", "wire"]
