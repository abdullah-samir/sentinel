# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A whole home for the tests across the parts of the movement radar: an invented flat, a box that is carried about, other
networks, and **what its owner remembers** of all that he has said and made::

    house = House(tmp_path)                # the real radar with the simulated board
    house.makes("Kitchen").puts(0, "Kitchen").switches(True).walks()
    house.wrong()                          # [] or what the box says otherwise than he remembers

``House.mind`` is written by the story alone, never read from the program: so it says what has to be there after a
restart, a trip, a new router. The keys of ``Mind.remembers`` are the rows of the promise (the table "what is kept").

``Card`` takes a copy of the card after each single write, as it would be if the power went at that moment, with what the
owner remembers just before and just after. A new box gets that copy (``House(cut.root, world=cut.world)``)."""
from __future__ import annotations

import os
import shutil
from copy import deepcopy
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from core import device_bonds
from core.radio import files, motion_book, room_book
from core.radio.known import Device, Home as Network, Link, Point
from core.radio.motion_run import TAUGHT
from core.radio.part_motion import MotionPart
from tests.radio import helpers
from tests.radio.helpers import START, Lab, sim
from tests.radio.simfive import Radio as Five
from tests.radio.simrooms import Home
from tests.radio.simstands import HOME, HOME_2, MINUTE, OFFICE, SPOTS, STRONG, WEAK
from tests.radio.test_motion_walk_story import KNOWN, MOVED, Walker

ROOMS = ("Kitchen", "Lab", "Hall")         # where somebody walks about; lamp n stands in the room n modulo 3
LAMPS = 6
FIVE = sim.ROUTER[:-2] + "00"              # the router's second radio, the number beside the first one
CABLE, HIGH = "router", "router, 5 GHz"    # what the owner calls these two
EAR, EAR_MAC = "ear", "00:00:5E:00:53:71"  # a small board in another room
ON_THE_WAY = 45.0                          # seconds in which nobody is heard


def lamp(n: int) -> str:
    return f"00:00:5E:00:54:{n:02X}"


def things_of(net: str) -> Tuple[str, str]:
    """Two devices that stand in another network."""
    return f"00:00:5E:00:55:{net[-2:]}", f"00:00:5E:00:56:{net[-2:]}"


# --- what its owner remembers ------------------------------------------------------------------------------
@dataclass
class Spot:
    """One place of the box."""
    room: str = ""                         # by its id
    angles: Dict[str, float] = field(default_factory=dict)
    north: Optional[float] = None
    hand: Dict[str, Tuple[float, float]] = field(default_factory=dict)
    faces: bool = False                    # does he still have to say whether the box faces the same way?
    walk: Any = None                       # what the box has said after it
    tests: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    taught: bool = False
    beside: bool = False


@dataclass
class Flat:
    """One home of his."""
    rooms: Dict[str, str] = field(default_factory=dict)                # id -> name, in his order
    gone: Dict[str, str] = field(default_factory=dict)                 # id -> into which room, "" for deleted
    stands: Dict[str, str] = field(default_factory=dict)               # device -> the room into which he has put it
    names: Dict[str, str] = field(default_factory=dict)
    plan: Any = None                                                   # floors, rooms, things
    watched: Tuple[str, ...] = ()
    likely: bool = False
    called: Dict[str, str] = field(default_factory=dict)               # of every room that there ever was

    def end(self, room: str) -> str:
        """Itself, or the room of which it is a part, which may be a part of another one."""
        while self.gone.get(room):
            room = self.gone[room]
        return room

    def now(self, room: str) -> str:
        """The same, and "" when that one was deleted."""
        return room if (room := self.end(room)) in self.rooms else ""

    def drawn(self) -> Any:
        """The plan as it is shown. A room that is a part of one that lies nowhere gives that one its place."""
        if self.plan is None:
            return None
        rooms, things, to = dict(self.plan["rooms"]), dict(self.plan["things"]), {}
        for r in self.plan["rooms"]:
            new = self.now(r)
            if new and new not in self.plan["rooms"]:
                rooms[new], to[r] = self.plan["rooms"][r], new
        return {"floors": self.plan["floors"], "rooms": rooms, "things": {
            k: [to.get(x[0], x[0]), *x[1:]] for k, x in things.items()}}


@dataclass
class Mind:
    flats: Dict[str, Flat] = field(default_factory=dict)               # by a word of his own
    of: Dict[str, str] = field(default_factory=dict)                   # network -> which of them
    net: str = HOME
    spot: Spot = field(default_factory=Spot)
    one: List[List[str]] = field(default_factory=list)
    out: Dict[str, List[str]] = field(default_factory=dict)            # network -> devices that are left out
    more: Dict[str, List[str]] = field(default_factory=dict)           # ... that are asked more often
    away: List[str] = field(default_factory=list)                      # questions
    waits: Dict[str, int] = field(default_factory=dict)                # a walk that is not over: room -> visits
    records: List[str] = field(default_factory=list)

    @property
    def flat(self) -> Flat:
        return self.flats.get(self.of.get(self.net, ""), Flat())

    def remembers(self) -> Dict[str, Any]:
        """Row by row, in the form of :meth:`House.says`."""
        flat, spot = self.flat, self.spot
        stands, plan = {k: flat.rooms[now] for k, r in flat.stands.items() if (now := flat.now(r))}, flat.drawn()
        plan = plan and {**plan, "rooms": {r: x for r, x in plan["rooms"].items() if r in flat.rooms},
                         "things": {k: x for k, x in plan["things"].items() if x[0] in flat.rooms and x[0] == flat.now(
                             spot.room if k == "box" else flat.stands.get(k, ""))}}
        ear = stands.get(EAR)                                  # what it is called follows its room
        return deepcopy({
            "rooms": list(flat.rooms.items()), "deleted": {
                r: flat.called[flat.end(r)] if into else "" for r, into in flat.gone.items()},
            "in rooms": stands, "plan": plan,
            "names": {**flat.names, **({EAR: f"Radar ear, {ear}"} if ear else {})}, "one device": sorted(self.one), "watched": (list(dict.fromkeys(filter(None, map(flat.now, flat.watched)))), flat.likely),
            "left out": sorted(self.out.get(self.net, ())), "asked more": sorted(self.more.get(self.net, ())),
            "room of the box": flat.now(spot.room), "directions": (spot.angles, spot.north), "put by hand": spot.hand,
            "asks how it faces": spot.faces, "walk": spot.walk, "walk that is not over": self.waits, "tests": spot.tests,
            "lessons": spot.taught, "neighbours": spot.beside, "questions put away": sorted(self.away),
            "records": sorted(self.records)})


# --- the card, and the power ----------------------------------------------------------------------------------
class World(NamedTuple):
    """Where the box is, and when. ``clock``: does it know the time of day? It has no clock of its own, and after a start
    it goes on with the time of the last one until somebody tells it. ``met``: behind which routers a scan has met the lamps;
    elsewhere nobody knows their addresses."""
    net: str = HOME
    spot: str = "Study"
    at: float = START
    clock: bool = True
    met: Tuple[str, ...] = (HOME,)


class Cut(NamedTuple):
    """The card as it was when the power went."""
    n: int
    after: str                             # the last write
    step: str
    root: Path
    world: World
    mind: int                              # the number of what the owner remembered when it went

    def again(self) -> Path:
        """A card of its own for each box that begins with it."""
        n = len(list(self.root.parent.glob(f"{self.root.name}-*")))
        return shutil.copytree(self.root, self.root.with_name(f"{self.root.name}-{n}"))


class Card:
    """After each write below ``root`` a copy, as it would be found after a power cut. ``patch``: monkeypatch."""

    def __init__(self, house: "House", to: Path, patch: Any) -> None:
        self.house, self.to, self.cuts, self.step = house, to, [], ""
        self.minds: List[Dict[str, Any]] = [house.mind.remembers()]
        self.ends: Dict[str, int] = {}                     # the number of what he remembered when a step was over
        self.from_, self.unsynced = Path(house.lab.config.root) / "data", []
        self._link = os.link
        for name in ("replace", "rename", "link", "unlink", "remove"):
            patch.setattr(os, name, self._then(getattr(os, name), name))
        real = files.write_raw

        def write(path: Path, raw: bytes, *, durable: bool = False) -> None:
            if not durable and self._counts(path) and path.suffix == ".json":
                self.unsynced.append(path.name)
            real(path, raw, durable=durable)
        patch.setattr(files, "write_raw", write)

    def _counts(self, path: Any) -> bool:
        """Neither what lies in the memory of the real box nor half a file."""
        path = Path(path)
        return path.is_relative_to(self.from_) and "live" not in path.parts and path.suffix != ".tmp"

    def _then(self, real: Any, name: str) -> Any:
        def do(*args: Any, **more: Any) -> Any:
            out = real(*args, **more)
            if self._counts(args[-1]):
                self._cut(f"{name} {Path(args[-1]).relative_to(self.from_)}")
            return out
        return do

    def _cut(self, after: str) -> None:
        root = self.to / f"{len(self.cuts):04d}"
        for folder, _, names in os.walk(self.from_):
            here = root / "data" / Path(folder).relative_to(self.from_)
            if "live" in here.parts:
                continue
            here.mkdir(parents=True, exist_ok=True)
            for name in names:                             # a file of ours is replaced and never changed, but for the days
                if not name.endswith(".tmp"):
                    (shutil.copyfile if name.endswith("l") else self._link)(os.path.join(folder, name), here / name)
            (here / f".{here.name}.json.1.abc.tmp").write_bytes(b'{"half":')        # ... and something half written
        self.cuts.append(Cut(len(self.cuts), after, self.step, root, self.house.world, len(self.minds) - 1))

    def learns(self) -> None:
        """The owner has heard that something is done, so from now on it has to be there."""
        now = self.house.mind.remembers()
        if now != self.minds[-1]:
            self.minds.append(now)

    def step_is_over(self) -> None:
        self.learns()
        self.ends[self.step] = len(self.minds) - 1

    def lost(self, cut: Cut, said: Dict[str, Any]) -> List[str]:
        """What a box says with that card, and what it may not say: each row is as it was when the power went, or as it
        came to be in the rest of that step."""
        may = self.minds[cut.mind:self.ends[cut.step] + 1]

        def fits(row: str) -> bool:
            """An order may write two files. So each device may be before it or after it, and the whole need not be one."""
            now, were = said[row], [m[row] for m in may]
            if not isinstance(now, dict):
                return now in were
            return all(any(now.get(k) == (m or {}).get(k) for m in were) for k in {k for x in (now, *were) for k in x or ()})
        return [f"{row}: {said[row]}, and not {' or '.join(dict.fromkeys(str(m[row]) for m in may))}"
                for row in said if not fits(row)]


# --- the home ---------------------------------------------------------------------------------------------------
class House(Walker):
    """``world``: where the box is when it begins. Everything that he does or says has a method, which gives the house
    back, so that a story reads like one."""

    def __init__(self, root: Path, world: World = World(), louder: Optional[Dict[str, str]] = None) -> None:
        kept, helpers.START = helpers.START, world.at
        try:
            lab = self.lab = Lab(root, MotionPart, addition=True)
        finally:
            helpers.START = kept
        lab.board._listen = lambda passed: None
        if not world.clock:
            lab.engine.clock_set = Path(root) / "nobody has set it"
        lab.signals = self.worker(lab)
        self.macs = [lamp(n) for n in range(LAMPS)]
        self.louder = louder if louder is not None else {m.lower(): ROOMS[n % 3] for n, m in enumerate(self.macs)}
        self.louder.setdefault(sim.ROUTER.lower(), "Hall")
        self.mind, self.card_, self.net, self.spot, self.met = Mind(), None, world.net, world.spot, world.met
        self._known_since = START
        lab.five.there, lab.five.radios = True, {}
        self._air()
        self._around(world.net, world.spot)
        self.run(.5).listens().run(2.5)

    @classmethod
    def after(cls, cut: Cut, late: float = 0.0, clock: bool = True) -> "House":
        """The power is back, and the card has what was on it when it went. ``late``: seconds by which the clock is wrong."""
        box = cls(cut.again(), cut.world._replace(at=cut.world.at + late, clock=clock))
        return box.until(lambda: not box.view["rooms"]["busy"], 20)

    # --- the world ------------------------------------------------------------------------------------------
    def _air(self) -> None:
        """All who send something anywhere."""
        radios = {m: self.lab.air.radios[m] for m in (sim.PI, sim.ROUTER)}
        radios.update({m: sim.Radio(m, WEAK, bssid=sim.ROUTER, rate=8.0) for m in self.macs})
        self.lab.air.radios = radios

    def _around(self, net: str, spot: str) -> None:
        """The box is there now: who is heard, how strong, and what the address book says of it."""
        radios, here = self.lab.air.radios, net in (HOME, HOME_2)
        point = sim.ROUTER if net == HOME else net
        others = things_of(net)
        for mac in () if here else others:
            radios.setdefault(mac, sim.Radio(mac, -60, bssid=net, rate=8.0))
        radios.setdefault(point, sim.Radio(point, -53, ssid=f"Net {net[-2:]}", ap=True, rate=40))
        for r in radios.values():
            r.on = r.mac in (point, sim.PI) or (r.mac in self.macs if here else r.mac in others)
            if r.mac in ((*self.macs, sim.PI) if here else (sim.PI,)):
                r.bssid = point
        for n, mac in enumerate(self.macs):
            radios[mac].rssi = STRONG if n % 4 in SPOTS[spot] else WEAK
        radios[point].rssi = {"Study": -53, "Kitchen": -66, "Hall": -41, "Attic": -78}[spot]
        name = radios[point].ssid
        points = {point: Point(point, name, 6)}
        self.lab.five.radios = {}
        if net == HOME:
            points[FIVE] = Point(FIVE, f"{name}-5G", 36, "router")
            self.lab.five.radios = {FIVE: Five(10, -52, True)}
        before = {*self.lab.home.points, *self.lab.home.elsewhere}
        self.lab.home = Network(points, frozenset({name}), ("192.0.2.1", net), frozenset({sim.PI}),
                                Link("wlan9", point, name, 6, 2437, radios[point].rssi, True), True,
                                frozenset(before - points.keys()))
        # The first router is still in the address book.
        book = [*((r, "Router", "router", r == net) for r in dict.fromkeys((net, HOME))),
                *((m, f"lamp {n}", "smart_device", net in self.met) for n, m in enumerate(self.macs)),
                *((m, f"thing {m[-5:]}", "smart_device", True) for m in (() if here else others))]
        self.lab.known = replace(self.lab.known, devices=tuple(Device(
            m.lower(), m, f"192.0.2.{n + 1}" if at else "", name, kind, first_seen=START - 9e6, last_seen=START,
            in_last_run=True, here=at) for n, (m, name, kind, at) in enumerate(book)))
        self.lab.engine._due["facts"] = 0
        self.net, self.spot = net, spot

    def to(self, spot: str, beside: int = 0) -> "House":
        self._around(self.net, spot)
        return self

    def travels(self, net: str, spot: str = "Study", way: float = ON_THE_WAY) -> "House":
        """He takes the box along. On the way nobody is heard, and there is no network."""
        for r in self.lab.air.radios.values():
            r.on = False
        self.lab.five.radios = {}
        self.lab.home = replace(self.lab.home, router=("", ""), link=None)
        self.lab.engine._due["facts"] = 0
        self.run(way, 1.0 if way > 10 else .5)
        self._around(net, spot)
        return self.run(3)

    def is_behind(self, net: str, spot: Optional[Spot] = None) -> "House":
        """He knows that, and the box does, too. ``spot``: where it stands, as far as it can know that already."""
        self.mind.net = net
        return self.stands_at(spot or Spot())

    @property
    def world(self) -> World:
        return World(self.net, self.spot, self.lab.time + 30.0, met=self.met)

    def scans(self) -> "House":
        """A scan meets all who are here."""
        self.met = (*self.met, self.net)
        self._around(self.net, self.spot)
        return self.run(3)

    def listens(self) -> "House":
        super().listens()
        self.home.rooms = ROOMS
        return self

    def restart(self, power: bool = False, run: float = 2.0) -> "House":
        """Of a walk the visit that was going on does not count."""
        if self.part.wish.on:                              # as if it had lasted ten minutes, or the next start would wait
            self.part._want(True)
        if self.part.walk.walking:
            waits = self.mind.waits
            waits[self._in] -= 1
            self.mind.waits = {r: n for r, n in waits.items() if n}
        Walker.restart(self, power, .5)
        return self.run(run)

    # --- who is who --------------------------------------------------------------------------------------------
    def entry(self, device: str) -> str:
        """"3" is the fourth lamp."""
        own = {CABLE: sim.ROUTER, HIGH: FIVE, EAR: EAR_MAC}
        return (own[device] if device in own else device if ":" in device else lamp(int(device))).lower()

    def key(self, device: Any) -> str:
        return "box" if device == "box" else self.part.things.key(self.entry(str(device)))

    def _device(self, entry: str) -> str:
        return next((d for d in (CABLE, HIGH, EAR, *map(str, range(LAMPS))) if self.entry(d) == entry), entry)

    def id(self, room: str) -> str:
        """As he remembers it, also of a deleted one."""
        flat = self.mind.flat
        return next((i for i, name in flat.rooms.items() if name == room), "") or self.ids.get((self.mind.of.get(self.mind.net), room), "")

    # --- what the box says ------------------------------------------------------------------------------------------
    def says(self) -> Dict[str, Any]:
        """The same rows by the view, the plan and the other answers that a page gets; what no page shows, from the radar."""
        part, view, plan = self.part, self.view, self.ask("plan").data
        rooms, book = view["rooms"], room_book.load(self.lab.config)
        # Two of one key are one device, and he calls it as the first of them.
        who = {self.key(d): d for d in (*reversed([str(n) for n in range(LAMPS)]), HIGH, CABLE)}

        def kind(key: str) -> str:
            """What he calls the device that the page calls so."""
            return key if key == "box" else who.get(key) or self._device(part.things.of(key)) or key
        seen = {p["key"]: (p["in"], p["name"]) for p in view["map"]["points"] if p["kind"] != "light"}
        seen.update({x["key"]: (x["in"], x["name"]) for x in plan["others"]})
        walk = (rooms["walk"] or rooms["draft"] or {"rooms": []})["rooms"]
        proof = rooms["proof"]
        directions = part.stand.waits.directions if part.stand.waits else part.place.directions
        north = part.stand.waits.north if part.stand.waits else part.stand.north
        exam = part.teacher.schools["people"].exam
        off = {self._device(x) for x in part.watch.now.off} if part.watch.net == part.places.net else {
            self._device(x) for x in part.watch.written().get("nets", {}).get(part.places.net, {}).get("off", ())}
        return {
            "rooms": [(r["id"], r["name"]) for r in rooms["list"]],
            "deleted": {r["id"]: r["into"] for r in rooms["gone"]},
            # The second radio of the router is no device of its own before it is heard; then it stands where that one does.
            "in rooms": {d: book.name(in_) for k, (in_, _) in seen.items() if in_ and (d := kind(k)) != HIGH},
            "plan": None if plan["guess"] or not plan["rooms"] else {
                "floors": plan["floors"], "rooms": plan["rooms"],
                "things": {kind(k): x for k, x in plan["things"].items()}},
            "names": {kind(k): name for k, (_, name) in seen.items()
                      if part.things.name(part.things.of(k))},
            "one device": sorted(sorted(map(self._device, b.of)) for b in device_bonds.load(self.lab.config).one),
            "watched": (rooms["watched"], rooms["likely"]), "left out": sorted(off - {HIGH}),
            "asked more": sorted(map(self._device, part.kept.more(part.places.net))), "room of the box": rooms["box_id"],
            "directions": ({self._device(k): a for k, a in directions.angles.items()}, north),
            "put by hand": {self._device(k): tuple(xy) for k, xy in directions.hand.items()},
            "asks how it faces": part.stand.faces, "walk": proof and plain_proof(proof),
            "walk that is not over": {r["id"]: r["n"] for r in walk if r["n"]},
            "tests": dict(part.trial.results), "lessons": bool(exam and exam.ok),
            "neighbours": part.stand.beside.near(*map(self.key, (2, 3))) > 0,
            "questions put away": sorted(q for q in ("walk", "plan", "look", "box-room") if part.kept.rests(q)),
            "records": sorted(x["name"] for x in motion_book.saved(self.lab.config))}

    def wrong(self, *but: str) -> List[str]:
        """What he remembers otherwise, row by row."""
        said, mind = self.says(), self.mind.remembers()
        return [f"{row}: he remembers {mind[row]}, and the box says {said[row]}" for row in mind
                if said[row] != mind[row] and row not in but]

    # --- what he says and makes: the radar may be off --------------------------------------------------------------
    @property
    def ids(self) -> Dict[Tuple[Optional[str], str], str]:
        return self.__dict__.setdefault("_ids", {})

    def learned(self) -> "House":
        if self.card_ is not None:
            self.card_.learns()
        return self

    def does(self, verb: str, **args: Any) -> Any:
        said = self.ask(verb, **args)
        assert said.ok, (verb, args, said)
        return said

    def switches(self, on: bool) -> "House":
        self.does("on" if on else "off")
        return self.run(3 * MINUTE if on else 1)

    def _flat(self, called: str = "") -> Flat:
        """In a network without a home the first thing that he makes begins one."""
        mind = self.mind
        if mind.net not in mind.of:
            mind.of[mind.net] = called or f"at {mind.net}"
            mind.flats[mind.of[mind.net]] = Flat()
        return mind.flat

    def makes(self, *names: str) -> "House":
        for name in names:
            id_ = self.does("room_add", name=name).data["id"]
            flat = self._flat()
            if id_ in flat.gone:                               # he has deleted it before, and it is back with all of its own
                self._is_there(id_)
            flat.rooms[id_] = flat.called[id_] = name
            self.ids[self.mind.of[self.mind.net], name] = id_
            self.learned()
        return self

    def _is_there(self, id_: str) -> None:
        """It was deleted or a part of another one. Its place in the list is that which it had."""
        flat = self.mind.flat
        del flat.gone[id_]
        rooms = {**flat.rooms, id_: flat.called[id_]}
        flat.rooms = {r["id"]: rooms[r["id"]] for r in self.view["rooms"]["list"]}

    def puts(self, device: Any, room: str) -> "House":
        """A device into a room, "box": the room was wrong; "" into none."""
        id_ = self.id(room) if room else ""
        if device == "box":
            self.does("box_room", id=id_, carried=False)
            self.mind.spot.room = id_
        else:
            self.does("room", key=self.key(device), id=id_)
            self.mind.flat.stands[str(device)] = id_
        return self.learned()

    def calls(self, device: Any, name: str) -> "House":
        self.does("name", key=self.key(device), name=name)
        self.mind.flat.names[str(device)] = name
        return self.learned()

    def draws(self, rooms: Dict[str, list], things: Dict[str, list] = {}, floors: Optional[list] = None) -> "House":
        """``rooms``: name -> [floor, x, y, w, h]; ``things``: device -> [room, u, v]."""
        flat, said = self._flat(), {"rooms": {self.id(r): x for r, x in rooms.items()}}
        said["things"] = {str(k): [self.id(x[0]), *x[1:]] for k, x in things.items()}
        rev = self.does("plan").data["rev"]
        old = flat.drawn() or {"floors": [["f1", "Ground floor"]], "rooms": {}, "things": {}}
        floors = floors or old["floors"]
        self.does("plan_put", rev=rev, floors=floors, rooms=said["rooms"],
                  things={self.key(k): x for k, x in said["things"].items()})
        flat.plan = {"floors": floors, **{k: {**old[k], **said[k]} for k in said}}
        return self.learned()

    def watches(self, *rooms: str, likely: bool = False) -> "House":
        self.does("watch_rooms", ids=[self.id(r) for r in rooms], likely=likely)
        self.mind.flat.watched, self.mind.flat.likely = tuple(self.id(r) for r in rooms), likely
        return self.learned()

    def puts_away(self, question: str) -> "House":
        """"Not now"."""
        assert self.question and self.question["id"] == question, self.question
        self.does("answer", id=question, yes=False)
        self.mind.away.append(question)
        return self.learned()

    def room_goes(self, name: str, into: str = "") -> "House":
        flat, id_ = self.mind.flat, self.id(name)
        if into:
            self.does("room_join", id=id_, into=self.id(into), sure=True)
        else:
            self.does("room_gone", id=id_, sure=True)
        del flat.rooms[id_]
        flat.gone[id_] = self.id(into) if into else ""
        return self.learned()

    def room_comes_back(self, id_: str) -> "House":
        self.does("room_back", id=id_)
        self._is_there(id_)
        return self.learned()

    def room_is_called(self, name: str, new: str) -> "House":
        flat, id_ = self.mind.flat, self.id(name)
        self.does("room_name", id=id_, name=new)
        flat.rooms[id_] = flat.called[id_] = new
        self.ids[self.mind.of[self.mind.net], new] = id_
        return self.learned()

    # --- what belongs to the place where the box stands ----------------------------------------------------------------
    def learns(self) -> "House":
        """He turns round with it, puts a lamp where it stands, tests it and teaches it; something moved meanwhile."""
        spot, part, run = self.mind.spot, self.part, self.part.run
        keys = {x.ident: k for k, x in run.lines.all.items()}
        run.round = SimpleNamespace(go=lambda at: True, sure={keys[self.entry("0")]: 90.0}, of=4, north=12.0, ended=None,
                                    say="", view=lambda: {}, turning=False, stop=lambda at: None)
        part._look_round(run, "")
        run.round, spot.angles, spot.north, spot.faces = None, {"0": 90.0}, 12.0, False
        self.learned()
        self.does("put", key=self.key(5), x=.5, y=.5)
        spot.hand = {"5": (.5, .5)}
        self.learned()
        for _ in range(10):
            part.place.beside.second([self.key(2), self.key(3)])
        part.trial.results["alone"] = (9, 10)
        assert part._keep_stand()
        spot.tests, spot.beside = {"alone": (9, 10)}, True
        self._lessons = self.__dict__.get("_lessons", 7) + 1           # no two places have the same examples
        self.learned().teaches(self._lessons)
        spot.taught = True
        return self.learned().run(1)

    def walks(self, rounds: int = 2, rooms: Tuple[str, ...] = ROOMS) -> "House":
        """The whole walk through these rooms."""
        self.begins_walk(rooms).visits(*rooms * rounds)
        return self.ends_walk()

    def begins_walk(self, rooms: Tuple[str, ...] = ROOMS) -> "House":
        self.does("walk", rooms=[self.id(r) for r in rooms])
        return self

    def visits(self, *rooms: str, seconds: float = 8.0) -> "House":
        for room in rooms:
            self.does("walk_in", room=self.id(room))
            self.run(1)                                    # so that the visit before is on the card
            self.learned()
            self.home.he(room)
            self.run(seconds)
            self.home.he("")
            self._in = self.id(room)
            self.mind.waits[self._in] = self.mind.waits.get(self._in, 0) + 1
        return self

    def ends_walk(self) -> "House":
        self.does("walk_done")
        self.run(4)
        proof = self.view["rooms"]["proof"]
        assert proof and proof["ok"], proof
        self.mind.spot.walk, self.mind.waits = plain_proof(proof), {}
        self.mind.spot.beside = True                       # whoever walks shows which lamps stand side by side
        return self.learned()

    def is_named(self, room: str) -> bool:
        """He walks about in this room: does the box say so?"""
        self.home.he(room)
        self.run(12)
        named = self.view["lit"]["named"]
        self.home.he("")
        self.run(5)
        return named == self.id(room)

    # --- trips ------------------------------------------------------------------------------------------------------
    def leaves(self, spot: str) -> "House":
        """The box is put somewhere else, and has noticed it. What belongs to the old place rests."""
        here = self.stand
        self.run(MINUTE).to(spot).until(lambda: self.stand is not here).run(1)
        assert self.stand is not here
        return self

    def finds(self, spot: Spot, faces: bool = True) -> "House":
        """The box stands at this place again, and finds it by itself; until then it stands nowhere that it knows. Then he
        says that it faces the same way."""
        self.until(lambda: self.stand.in_ and room_book.load(self.lab.config).now(self.stand.in_) == spot.room).run(3)
        self.stands_at(Spot()).stands_at(replace(spot, faces=bool(spot.angles or spot.north is not None)))
        if self.mind.spot.faces and faces:
            assert self.question["id"] == "faces", self.question
            self.does("answer", id="faces", yes=True)
        self.stands_at(spot)
        return self.until(lambda: self.view["rooms"]["proof"] or not spot.walk, 20)

    def stands_at(self, spot: Spot) -> "House":
        self.mind.spot = spot
        return self.learned()


def plain_proof(proof: Dict[str, Any]) -> Tuple[Any, ...]:
    """What a page shows of a walk."""
    return proof["right"], proof["of"], tuple((r["id"], r["right"], r["of"]) for r in proof["rooms"])


__all__ = ["CABLE", "Card", "Cut", "FIVE", "Flat", "HIGH", "House", "KNOWN", "LAMPS", "MOVED", "Mind", "ON_THE_WAY", "ROOMS",
           "Spot", "World", "lamp", "plain_proof", "things_of", "TAUGHT", "HOME", "HOME_2", "OFFICE"]
