# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Evenings by lot: rooms come, go, get other names and become one; devices and the box go from room to room; a plan is
drawn; somebody walks through the rooms, or is interrupted; the box is carried about, into the office, home again; there
is a new router at home, and then the old one again; the board, the program and the power restart. After every step the
box says what its owner remembers (``simhouse.Mind``), and a new start changes nothing. More of them:
``Evening(path, seed).lives(40)``."""
import json
import logging
import random
from copy import deepcopy
from typing import Dict, List

import pytest

from core.radio import room_book
from tests.radio.house_fields import faults, rules
from tests.radio.simhouse import CABLE, HIGH, HOME, HOME_2, LAMPS, MOVED, OFFICE, ROOMS, House, Spot
from tests.radio.simstands import LATE, MINUTE, SOON, quick
from tests.radio.test_house_nonsense import Trouble

NAMES = ("Kitchen", "Lab", "Hall", "Attic", "Store", "Küche №2", "<b>Den</b>", "galley", "مطبخ")


class Evening:
    def __init__(self, root, seed: int) -> None:
        self.lot, self.did, self.log = random.Random(seed), [], Trouble()
        h = self.h = House(root)
        h.makes(*ROOMS).puts("box", "Hall")
        for n in range(4):
            h.puts(n, ROOMS[n % 3])
        self.walked = {name: h.id(name) for name in ROOMS}             # where he really walks -> what the room is for the box
        self.spots: Dict[str, Spot] = {}                               # where the box has stood at home, and what was learned
        self.ids: Dict[str, str] = {}                                  # ... and what the box calls this place
        self.net = HOME                                                # the router at home
        h.switches(True)
        h.mind.one = [[CABLE, HIGH]]
        self.walk(fresh=True)

    # --- what may happen: each says what it was, None when it is not possible now ----------------------------------
    def _room(self, of=None) -> str:
        names = list(self.h.mind.flat.rooms.values() if of is None else of)
        return self.lot.choice(names) if names else ""

    def a_room(self):
        name, flat = self.lot.choice(NAMES), self.h.mind.flat
        if room_book.same_room(name) in map(room_book.same_room, flat.rooms.values()):
            return None
        self.h.makes(name)
        return name

    def a_room_goes(self):
        name = self._room()
        if len(self.h.mind.flat.rooms) < 4:
            return None
        into = self._room(n for n in self.h.mind.flat.rooms.values() if n != name) if self.lot.random() < .5 else ""
        self.h.room_goes(name, into)
        return f"{name} into {into}" if into else name

    def a_room_comes_back(self):
        flat = self.h.mind.flat
        free = [i for i in flat.gone if room_book.same_room(flat.called[i]) not in map(room_book.same_room, flat.rooms.values())]
        if not free:
            return None
        id_ = self.lot.choice(free)
        self.h.room_comes_back(id_)
        return flat.called[id_]

    def another_name(self):
        name, new = self._room(), self.lot.choice(NAMES)
        if room_book.same_room(new) in map(room_book.same_room, self.h.mind.flat.rooms.values()):
            return None
        self.h.room_is_called(name, new)
        return f"{name}: {new}"

    def a_device_into_a_room(self):
        n, room = self.lot.randrange(LAMPS), self._room() if self.lot.random() < .8 else ""
        self.h.puts(n, room)
        return f"{n} into {room or 'none'}"

    def the_box_into_a_room(self):
        """The room was wrong."""
        room = self._room()
        self.h.puts("box", room)
        return room

    def a_name(self):
        n, name = self.lot.randrange(LAMPS), self.lot.choice(("Kettle", "Lamp \"<1>\"", "مصباح"))
        self.h.calls(n, name)
        return f"{n}: {name}"

    def a_plan(self):
        h, lot, flat = self.h, self.lot, self.h.mind.flat
        rooms = list(flat.rooms.values()) if flat.plan is None else [self._room()]
        things = {k: [flat.rooms[now], round(lot.random(), 3), round(lot.random(), 3)] for k in ("box", "0", "3")
                  if (now := flat.now(h.mind.spot.room if k == "box" else flat.stands.get(k, ""))) and lot.random() < .5}
        h.draws({r: ["f1", lot.randrange(-50, 50), lot.randrange(-50, 50), lot.randrange(2, 9), lot.randrange(2, 9)] for r in rooms}, things)
        return ", ".join(rooms)

    def watches(self):
        h, proof = self.h, self.h.view["rooms"]["proof"]
        may = [r["name"] for r in h.view["rooms"]["list"] if proof and r["walk"] and r["word"] != "not walked" and r["id"] in {
            x["id"] for x in proof["rooms"] if x["of"]}]
        if not may or len(h.mind.flat.rooms) < 2:
            return None
        rooms = self.lot.sample(may, self.lot.randrange(len(may) + 1))
        h.watches(*rooms, likely=self.lot.random() < .5)
        return ", ".join(rooms) or "the whole home"

    def asks_more(self):
        """Nobody is left out here: with six lamps one less is enough that some of the spots are not told apart."""
        h, n = self.h, str(self.lot.randrange(LAMPS))
        line = h.part.run.lines.all.get(h.key(n)) if h.part.run else None
        if line is None or not line.ip:                    # the radar looks for new addresses once a minute
            return None
        now = set(h.mind.more.get(h.net, ()))
        h.does("more", key=h.key(n), on=n not in now)
        h.mind.more[h.net] = sorted(now ^ {n})
        return n

    def learns(self):
        h = self.h
        if h.part.run is None or not {h.key(0), h.key(5)} <= h.part.run.lines.all.keys():
            return None
        h.learns()
        return "all that belongs to the place"

    def walk(self, fresh=False):
        """Two rounds. What the walk of before has taught counts on, when the box still stands there."""
        h = self.h
        if h.part.run is None or h.net != self.net or any(r not in h.mind.flat.rooms for r in self.walked.values()) \
                or h.part._why_not_walk() or h.view["rooms"]["busy"] \
                or h.stand.moved or (h.view["rooms"]["say"] and not fresh):
            return None
        h.does("walk", rooms=list(self.walked.values()))
        for where in (*ROOMS, *ROOMS):
            h.does("walk_in", room=self.walked[where])
            h.home.he(where)
            h.run(8)
        h.home.he("")
        h.does("walk_done")
        h.run(4).until(lambda: h.view["rooms"]["proof"], 20)
        h.mind.spot.walk, h.mind.spot.beside = tuple(self.walked.values()), True
        return "done"

    def interrupted(self):
        """In the middle of a walk the program ends; he drops what there is."""
        h = self.h
        if h.part.run is None or h.net != self.net or any(r not in h.mind.flat.rooms for r in self.walked.values()) \
                or h.part._why_not_walk() or h.view["rooms"]["busy"] or h.stand.moved:
            return None
        h.does("walk", rooms=list(self.walked.values()))
        for where in (*ROOMS, "Kitchen", "Lab"):
            h.does("walk_in", room=self.walked[where])
            h.home.he(where)
            h.run(8)
        h.home.he("")
        h._in, h.mind.waits = self.walked["Lab"], {self.walked["Lab"]: 1}
        h.restart(power=self.lot.random() < .5)
        h.until(lambda: h.view["rooms"]["draft"], 20)
        assert sum(r["n"] for r in h.view["rooms"]["draft"]["rooms"]) >= 4, "one visit at most is lost"
        h.does("walk_more", do="drop")
        h.mind.waits = {}
        h.until(lambda: not h.view["rooms"]["busy"], 20)
        return "dropped"

    def the_board(self):
        self.h.lab.board.restart()
        self.h.run(4)
        return "restarts"

    def the_program(self):
        self.h.restart(power=self.lot.random() < .5)
        return "restarts"

    def off_or_on(self):
        on = self.h.part.run is None
        if on:
            self.h.run(8)                                  # "The board was just connected."
        self.h.switches(on)
        return "on" if on else "off"

    def anew(self):
        if self.h.part.run is None:
            return None
        self.h.does("anew")
        self.h.run(MINUTE)
        return "begins"

    def carried(self):
        """To another spot of the flat: one that it knows, or a new one."""
        h, to = self.h, self.lot.choice(("Study", "Kitchen", "Hall", "Attic"))
        if h.part.run is None or h.net != self.net or to == h.spot or h.stand.moved:
            return None
        here = h.stand
        self.spots[h.spot], self.ids[h.spot] = h.mind.spot, here.id
        h.run(3 * MINUTE).to(to).until(lambda: h.stand is not here)
        assert h.stand is not here, "nobody has noticed that it was carried"
        self._arrives(to)
        return to

    def _arrives(self, to: str) -> None:
        """Does it stand at a place that it knows? Either it finds that out by itself, or he is asked and says how it is."""
        h, known = self.h, self.spots.get(to)
        if h.part.run:
            h.until(lambda: h.stand.in_ or h.stand.walk or h.stand.worth and not h.stand.moved, MOVED + SOON + LATE)
        else:
            h.run(2)
        while perhaps := h.part._stands_perhaps(h.part.run):
            h.does("stand", same=perhaps.id == self.ids.get(to))
            h.run(1)
        if h.stand.moved:                                  # "No, it is still there" would be wrong
            h.does("stand", same=False)
        if known is None or h.stand.id != self.ids.get(to):
            assert not h.stand.worth, f"{to} is taken for another place"
            assert known is None or not (known.walk or known.room or known.angles), f"it does not find {to} again: {known}"
            known = Spot()
        elif h.stand.faces:
            h.does("stand", faces=True)
        h.mind.spot, self.ids[to] = known, h.stand.id

    def to_the_office(self):
        """There and back again with the radar as it is. He says a word there, and comes back to where it stood."""
        h, mind, flat = self.h, self.h.mind, self.h.mind.flat
        if h.net != self.net or h.stand.moved:
            return None
        where, home = h.spot, mind.of[self.net]
        self.spots[where], self.ids[where] = mind.spot, h.stand.id
        h.travels(OFFICE, way=40 if h.part.run else 2)
        mind.net, mind.spot = OFFICE, Spot()
        h.run(2)
        if OFFICE not in mind.of:
            h.makes("Desk", "Kitchen")
        wrong = h.wrong("room of the box", "walk", "directions", "put by hand", "asks how it faces", "tests", "lessons", "neighbours",
                        "left out", "asked more")
        assert wrong == [], wrong
        h.travels(self.net, where, way=40 if h.part.run else 2)
        mind.net = self.net
        assert mind.flats[home] is flat
        self._arrives(where)
        return "and back"

    def another_router(self):
        """Nobody has carried the box. The first time it finds out by itself that this is its home, or asks him when fewer
        than three of his devices stand in rooms; and a scan meets the lamps there."""
        h, mind, to = self.h, self.h.mind, HOME_2 if self.net == HOME else HOME
        if h.part.run is None or h.net != self.net or h.stand.moved or h.stand.faces:
            return None
        home, id_, first = mind.of[self.net], h.stand.id if h.stand.worth else "", to not in mind.of
        h.travels(to, h.spot, way=40)
        h.until(lambda: room_book.load(h.lab.config).home_of(to), 50)
        if room_book.load(h.lab.config).home_of(to) is None:
            h.until(lambda: (h.question or {}).get("id") == "home")
            h.does("answer", id="home", yes=True)
        if first and mind.more.get(self.net):              # it begins with what was chosen behind the other one
            mind.more[to] = list(mind.more[self.net])
        mind.of[to], mind.net, self.net = home, to, to
        if to not in h.met:
            h.scans().until(lambda: len(h.stand.stood) > 5, 130)
            assert len(h.stand.stood) > 5, "a minute after they can be asked it knows how strong they arrive here"
        for _ in range(2):                                 # before the strengths are compared, and after that
            assert not h.stand.moved and (h.stand.id == id_ if id_ else not h.stand.worth), "nobody has touched the box"
            h.until(lambda: not h.part.run.stood, LATE)
        return to[-2:]

    # --- and after each step ---------------------------------------------------------------------------------------------
    def wrong(self) -> List[str]:
        """What a walk says of its rooms changes with them. It is shown as long as two of them are left to tell apart."""
        h, flat = self.h, self.h.mind.flat
        h.until(lambda: not h.view["rooms"]["busy"], 20)
        said, mind = h.says(), h.mind.remembers()
        said["walk"], mind["walk"] = bool(said["walk"]), len({*map(flat.now, mind["walk"] or ())} - {""}) > 1
        if mind["neighbours"] is False:                    # somebody may have moved there meanwhile
            said["neighbours"] = False
        view, plan = json.loads(json.dumps(h.view)), json.loads(json.dumps(h.ask("plan").data))
        return [f"{row}: he remembers {mind[row]}, and the box says {said[row]}" for row in mind if said[row] != mind[row]] + \
            faults(view) + rules(view, plan) + self.log.said

    ACTS = {"a_room": 4, "a_room_goes": 3, "a_room_comes_back": 3, "another_name": 2, "a_device_into_a_room": 6, "the_box_into_a_room": 2,
            "a_name": 2, "a_plan": 4, "watches": 2, "asks_more": 2, "learns": 2, "walk": 2, "interrupted": 1, "the_board": 1,
            "the_program": 3, "off_or_on": 2, "anew": 1, "carried": 9, "to_the_office": 3,
            "another_router": 2}

    def lives(self, steps: int) -> List[str]:
        """What was wrong, and after which steps; [] when nothing was."""
        logging.getLogger("sentinel").addHandler(self.log)
        try:
            while len(self.did) < steps:
                act = self.lot.choices(list(self.ACTS), self.ACTS.values())[0]
                before = deepcopy(self.h.mind.remembers())
                try:
                    what = getattr(self, act)()
                except AssertionError as error:
                    return [f"{act}: {str(error)[:1500]}", str(before)[:1500], *self.did[-12:]]
                if what is None:
                    continue
                self.did.append(f"{act.replace('_', ' ')}: {what}")
                self.h.run(1)
                if wrong := self.wrong():
                    return [*wrong, *self.did[-12:]]
            return []
        finally:
            logging.getLogger("sentinel").removeHandler(self.log)
            self.h.lab.engine.close()


@pytest.mark.parametrize("seed", range(1, 7))
def test_an_evening_by_lot(tmp_path, monkeypatch, seed):
    quick(monkeypatch)
    assert Evening(tmp_path, seed).lives(22) == []
