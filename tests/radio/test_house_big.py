# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A home as large as one may be: 48 rooms, 60 lines, three extra ears, and twelve walks at as many places of the box, the
one that counts with 900 looks. Nothing of it may hold up the engine, which is one thread in the dashboard. Measured is the
processor time of that thread, and the limits are wide, because this has to hold on a busy Pi, too: the program of before
needed 3.8 seconds in the first turn after a start, this one 0.05."""
import json
import random
import statistics
import time
from typing import Callable, List

import pytest

from core.radio import files, outpost_book, places, room_book
from core.radio.motion_rooms import Level
from core.radio.motion_stands import Stand, Stands
from core.radio.motion_walks import MOST, VERSION, Walks
from tests.radio import simworlds
from tests.radio.house_fields import faults, rules
from tests.radio.simear import key_of
from tests.radio.simsignals import answer, line

ROOMS, LINES, EARS, LOOKS = room_book.MOST, 60, "bcd", 900


class Big:
    """Every device stands in a room, in turn, and the walk went through the first twelve of them."""

    def __init__(self, root, patch) -> None:
        patch.setitem(simworlds.DEVICES, "office", LINES - 1)
        lab, lot = simworlds.world(root, "office"), random.Random(5)
        self.lab, config, self.net = lab, lab.config, lab.home.router[1]
        lab.run(2)
        self.rooms = [room_book.add(config, f"Room number {n}").id for n in range(ROOMS)]
        devices = [d.key for d in lab.known.devices]
        places.set_rooms(config, {k: self.rooms[n % ROOMS] for n, k in enumerate(devices)})
        for n, letter in enumerate(EARS):
            outpost_book.add(config, key_of(n), f"Room number {5 * n + 2}", mac=f"00:00:5E:00:55:{n:02X}", network=self.net)
        ears = {e.letter: (str(e.id), e.room_id) for e in outpost_book.load(config).ears}
        lab.ask("motion", "on")
        lab.run(100)
        part = lab.engine.parts["motion"]
        strong, link = part._strengths(part.run), lab.home.link.bssid.lower()
        idents = [link, *(k for k in devices if k != link)][:LINES]
        stood, home = {k: strong.get(k, -60) for k in idents}, {k: self.rooms[n % ROOMS] for n, k in enumerate(devices)}
        # Each line by whoever hears it: (its name in a walk, the letter, the device)
        self.ways = [(k, "", k) for k in idents] + [(f"e{ears[e][0]} {k}", e, k) for e in EARS for k in idents[::3]]
        stands = {"": self.rooms[0], **{e: room for e, (_, room) in ears.items()}}

        def look(room: str, louder: float = 0.0) -> dict:
            return {name: round(-35 + n % 7 + louder + 4 * (home.get(k) == room) + 4 * (stands[e] == room) + lot.gauss(0, 2.5), 1)
                    for n, (name, e, k) in enumerate(self.ways)}

        def walk(looks: int) -> dict:
            walked, out = self.rooms[:12], []
            for visit in range(48):
                louder = lot.gauss(0, 3)
                out += [[visit // 12 + 1, visit + 1, walked[visit % 12], look(walked[visit % 12], louder)]
                        for _ in range(max(2, looks // 48))]
            return {"looks": out, "homes": {name: home.get(k, "") for name, _, k in self.ways}, "when": 1.8e9,
                    "hears": {name: e for name, e, _ in self.ways if e}, "ears": {"box": self.rooms[0], **{e: stands[e] for e in EARS}}}
        self.look = look
        lab.ask("motion", "off")
        lab.engine.close()
        kept = Stands(files.read_json(files.folder(config) / "motion-stands.json"))
        for n in reversed(range(MOST)):                    # the one that counts is the last one
            id_, strengths = f"w0000{n:02x}", {k: dbm if n == 0 else -80 for k, dbm in stood.items()}
            Walks(config).write(id_, {
                "v": VERSION, "id": id_, "net": self.net, "at": 1.8e9, "by": "", "box": self.rooms[0], "stood": strengths, "names": {},
                "stand": f"s0000{n:02x}", "added": [], "spent": [], "ears": {e: list(x) for e, x in ears.items()}, "lost": False,
                "rooms": walk(LOOKS if n == 0 else 100)}, 1)
            kept.use(Stand(f"s0000{n:02x}", self.net, f"Room number {n}", self.rooms[n], stood=strengths, walk=id_), self.net)
        files.keep(files.folder(config) / "motion-stands.json", kept.written())
        self.now: dict = {}
        self.moves = False
        lab.restart_engine()
        lab.engine._threads = True                         # what takes long is done beside it, as in the real dashboard

    @property
    def part(self):
        return self.lab.engine.parts["motion"]

    def listens(self) -> None:
        part = self.part
        part.signals.levels = lambda _lines: {name: Level(self.now[name], -60.0, -36.0, 4.0, e) for name, e, _ in self.ways
                                              if name in self.now}
        self.lab.signals.says = lambda _lab: answer({k: line(60, .99) if self.moves else line() for k, x in part.run.lines.all.items()
                                                     if x.kind in ("router", "fixed")}) if part.run else None

    def turns(self, n: int, pace: float = 0.0) -> List[float]:
        """Milliseconds of the processor for each turn of the engine, without what the simulated world needs. ``pace``:
        the others get their turn in between."""
        out = []
        for _ in range(n):
            self.lab._pass(self.lab.steady + .25)
            self.lab.engine.watch("motion")
            out.append(took(self.lab.engine.step))
            time.sleep(pace)
        return out


def took(what: Callable) -> float:
    began = time.thread_time()
    what()
    return 1000 * (time.thread_time() - began)


@pytest.fixture(scope="module")
def big(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        home = Big(tmp_path_factory.mktemp("big"), patch)
        home.first = home.turns(1)
        home.listens()
        home.first += home.turns(60, pace=.05)
        home.lab.ask("motion", "on")
        home.now = home.look(home.rooms[3])
        home.turns(400, pace=.005)
        end = time.monotonic() + 60
        while home.lab.view("motion")["rooms"]["proof"] is None and time.monotonic() < end:
            home.turns(4, pace=.1)
        yield home
        home.lab.engine._threads = False
        home.lab.engine.close()


def test_the_program_starts_without_holding_up_the_others(big):
    assert max(big.first) < 400, "the longest turn: 43 ms on a Pi with nothing else to do"
    assert statistics.median(big.first) < 30


def test_everything_counts_in_so_large_a_home(big):
    view, plan = (json.loads(json.dumps(x)) for x in (big.lab.view("motion"), big.lab.ask("motion", "plan").data))
    assert faults(view) + rules(view, plan) == []
    rooms = view["rooms"]
    assert len(rooms["list"]) == ROOMS and rooms["proof"]["ok"] and rooms["proof"]["of"] > 400 and rooms["box_id"] == big.rooms[0]
    assert sum(r["walk"] for r in rooms["list"]) == 12 and [r["ear"] for r in rooms["list"] if r["ear"]] == list(EARS)
    assert view["found"] == LINES + 2 or view["found"] >= LINES - 2, view["found"]
    assert len(json.dumps(view, separators=(",", ":"))) < 75_000, "it goes to every open page"


def test_a_second_in_which_somebody_walks_about_costs_a_part_of_it(big):
    big.moves, named = True, set()
    big.turns(20)
    each = []
    for n in range(30):
        big.now = big.look(big.rooms[3 if n % 20 < 10 else 7])
        each.append(sum(big.turns(4)))
        named.add(big.lab.view("motion")["lit"]["named"])
    big.moves = False
    assert named & {big.rooms[3], big.rooms[7]}, "and the rooms are named"
    assert statistics.mean(each) < 700, "260 ms on a Pi with nothing else to do"


def test_no_order_about_the_plan_takes_long(big):
    lab, said = big.lab, {}

    def ask(verb, **args):
        answer = []
        ms = took(lambda: answer.append(lab.ask("motion", verb, **args)))
        assert answer[0].ok, (verb, answer[0])
        said[verb] = max(ms, said.get(verb, 0))
        return answer[0].data
    plan = ask("plan")
    assert plan["guess"] and len(plan["rooms"]) == ROOMS
    rev = ask("plan_put", rev=0, floors=plan["floors"], rooms=plan["rooms"])["rev"]
    for n in range(5):
        rev = ask("plan_put", rev=rev, things={"box": [big.rooms[0], .1 * n, .5]})["rev"]
    ask("plan_lay", floor="f1", all=True)
    ask("room_name", id=big.rooms[5], name="Galley")
    ask("room_gone", id=big.rooms[40], sure=True)
    ask("room_back", id=big.rooms[40])
    assert max(said.values()) < 250, said                  # 20 to 30 ms on a Pi with nothing else to do
    big.turns(8, pace=.05)
    view, plan = (json.loads(json.dumps(x)) for x in (lab.view("motion"), lab.ask("motion", "plan").data))
    assert faults(view) + rules(view, plan) == []
