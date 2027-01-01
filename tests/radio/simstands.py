# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A home of invented devices, and a box that is carried about in it, for the places of the box (``motion_stands.py``)::

    box = Carried(tmp_path, devices=4)     # the real radar with the simulated board, and it is on
    box.learns()                           # somebody has said and taught everything that belongs to a place
    box.to("Kitchen").run(40)              # every device arrives differently there
    box.behind(OFFICE)                     # another network

How strong a device arrives at each spot is invented: 20 dB more or less for half of them or all is another room, 6 dB
are a metre or two. A minute of measuring is six seconds here (:func:`quick`), or nobody would run these tests."""
from __future__ import annotations

import random
from dataclasses import replace
from typing import Any, Callable, Dict, List, Optional

from core.radio import files, motion_do_stands, motion_map, motion_math, motion_stands, part_motion, room_book
from core.radio.known import Device
from core.radio.motion_map import Directions
from core.radio.part_motion import MotionPart
from core.radio.motion_run import TAUGHT
from tests.radio.helpers import START, Lab, sim
from tests.radio.simsignals import SimWorker

HOME, HOME_2, OFFICE = sim.ROUTER, "00:00:5E:00:53:02", "02:00:00:00:99:01"
STRONG, WEAK = -50, -70
SPOTS = {                                  # which devices are near, by their number modulo 4
    "Study": (0, 2), "Kitchen": (1, 3), "Hall": (0, 1), "Attic": (2, 3)}
MINUTE, SOON, LATE = 6, 14.0, 26.0


def quick(monkeypatch) -> None:
    """A minute of measuring is six seconds, ten minutes of waiting are half a minute, and it looks all the time."""
    monkeypatch.setattr(motion_math, "KNOWN_FROM", MINUTE)
    monkeypatch.setattr(motion_map, "MOVED_S", MINUTE)
    monkeypatch.setattr(motion_do_stands, "SOON_EACH", 2.0)
    monkeypatch.setattr(motion_do_stands, "LATE_EACH", 4.0)
    for module in (motion_stands, motion_do_stands, part_motion):
        monkeypatch.setattr(module, "SOON_S", SOON, raising=False)
        monkeypatch.setattr(module, "LATE_S", LATE)


class NoWaves(SimWorker):
    """Of the signal chain nothing is needed here, and without it the board sends no raw waves. That saves most of the
    time."""

    def begin(self) -> None:
        super().begin()
        self.state = "cannot"


class Carried:
    worker = NoWaves                       # who needs somebody that moves takes SimWorker

    def __init__(self, root, devices: int = 4, on: bool = True, spot: str = "Study") -> None:
        lab = self.lab = Lab(root, MotionPart, addition=True)
        lab.signals = self.worker(lab)
        lab.board._listen = lambda passed: None
        self.macs = [f"00:00:5E:00:54:{n:02X}" for n in range(devices)]
        radios = {m: lab.air.radios[m] for m in (sim.PI, sim.ROUTER)}
        radios.update({m: sim.Radio(m, WEAK, bssid=sim.ROUTER, rate=8.0) for m in self.macs})
        lab.air.radios = radios
        known = [d for d in lab.known.devices if d.mac == sim.ROUTER]
        known += [Device(m.lower(), m, f"192.0.2.{n + 60}", f"lamp {n}", "smart_device", first_seen=START - 9e6,
                         last_seen=START, in_last_run=True, here=True) for n, m in enumerate(self.macs)]
        lab.known = replace(lab.known, devices=tuple(known))
        self.to(spot).run(3)
        if on:
            assert lab.ask("motion", "on").ok
            self.run(3 * MINUTE)

    # --- what happens to the box ----------------------------------------------------------------------
    def to(self, spot: str, beside: int = 0) -> "Carried":
        """The box is put there. ``beside``: so many dB off, up and down in turn."""
        for n, mac in enumerate(self.macs):
            near = n % 4 in SPOTS[spot]
            self.lab.air.radios[mac].rssi = (STRONG if near else WEAK) + (beside if n % 2 else -beside)
        self.lab.air.radios[sim.ROUTER].rssi = {"Study": -53, "Kitchen": -66, "Hall": -41, "Attic": -78}[spot]
        return self

    def silent(self, *numbers: int) -> "Carried":
        """These lamps are switched off, and all others are on."""
        for n, mac in enumerate(self.macs):
            self.lab.air.radios[mac].on = n not in numbers
        return self

    def router(self, router: str) -> "Carried":
        self.lab.home = replace(self.lab.home, router=("192.0.2.1", router) if router else ("", ""))
        return self

    def behind(self, router: str, seconds: float = 2.0) -> "Carried":
        """The box is in this network now, and has noticed it."""
        self.router(router).lab.engine._due["facts"] = 0
        return self.run(seconds)

    def run(self, seconds: float, step: float = 1.0) -> "Carried":
        self.lab.run(seconds, step)
        return self

    def until(self, what: Callable[[], Any], most: float = 60.0) -> "Carried":
        """As long as that is not so, but no longer than ``most`` seconds: who asks looks himself whether it is."""
        end = self.lab.steady + most
        while not what() and self.lab.steady < end:
            self.run(2)
        return self

    def back(self, room: str = "Study") -> "Carried":
        """It has found out that it stands there again."""
        return self.until(lambda: self.stand.room == room)

    def leaves(self, to: str) -> "Carried":
        """The box is carried there after a while, and has noticed that."""
        here = self.stand
        return self.run(MINUTE).to(to).until(lambda: self.stand is not here)

    def restart(self, power: bool = False, run: float = 2.0) -> "Carried":
        """The program starts again; ``power``: it could not say goodbye."""
        lab = self.lab
        if not power:
            lab.engine.close()
        lab.time += 20.0
        lab.steady = 40.0 if power else lab.steady + 20.0
        if power:
            lab.board.restart()
        lab.board.now, lab.heard = lab.time, lab.steady
        lab.questions, lab.signals = [], self.worker(lab)
        lab.engine = lab._engine((MotionPart,))
        return self.run(run)

    # --- what somebody does ---------------------------------------------------------------------------
    def ask(self, verb: str, **args):
        return self.lab.ask("motion", verb, **args)

    def room(self, name: str) -> str:
        """The id of this room; it is made when there is none, as an order does it."""
        id_ = (room_book.load(self.lab.config).named(name) or room_book.add(self.lab.config, name)).id
        self.part.things.look()
        return id_

    @property
    def question(self) -> Optional[dict]:
        return self.view["question"]

    def answer(self, id_: str, yes: bool = True):
        assert self.question and self.question["id"] == id_, self.question
        return self.ask("answer", id=id_, yes=yes)

    def learns(self) -> "Carried":
        """Everything that belongs to a place: somebody has said and taught it, in Study."""
        part, idents = self.part, [m.lower() for m in self.macs]
        assert self.ask("box_room", id=self.room("Study")).ok
        part.stand.looked({idents[0]: 90.0}, 12.0)
        part.stand.directions = Directions(part.stand.directions.angles, {idents[-1]: (.5, .5)}, True)
        for _ in range(10):
            part.place.beside.second(["d1", "d2"])
        part.trial.results["alone"] = (9, 10)
        self.teaches(8)
        part.stand.walk = "w1a2b3c"
        assert part._keep_stand() and part.kept.put_away("plan")
        return self

    def teaches(self, seed: int) -> None:
        """"Teach": nobody, one and two people, twice, as if it had been learned just now."""
        part, rng = self.part, random.Random(seed)
        school = part.teacher.schools["people"]
        for turn in (1, 2):
            for n in (0, 1, 2):
                school.add(n, turn, [[.1 + .3 * n + rng.gauss(0, .01)] * 6 for _ in range(12)])
        part.teacher.strengths, part.teacher.here = dict(part._strengths(part.run)) if part.run else {}, True
        self.lab.engine.parts["motion"].box.store(TAUGHT, part.teacher.written())

    # --- what is to be seen ---------------------------------------------------------------------------------
    @property
    def part(self) -> MotionPart:
        return self.lab.engine.parts["motion"]

    @property
    def view(self) -> dict:
        return self.lab.view("motion")

    @property
    def stand(self) -> motion_stands.Stand:
        return self.part.stand

    def card(self, name: str) -> dict:
        return files.read_json(files.folder(self.lab.config) / f"{name}.json", {})

    def has(self) -> Dict[str, object]:
        """What the box knows of the place of now, in short."""
        part, s = self.part, self.part.stand
        exam = part.teacher.schools["people"].exam
        return {"room": s.room, "angles": dict(s.directions.angles), "hand": dict(s.directions.hand), "north": s.north,
                "faces": s.faces, "walk": s.walk, "tests": dict(part.trial.results), "taught": bool(exam and exam.ok),
                "beside": s.beside.near("d1", "d2") > 0}

    def rooms(self) -> List[str]:
        """Of the places that rest, the one used longest ago first."""
        return [s.room for s in self.part.stands.list if s is not self.stand]


__all__ = ["Carried", "HOME", "HOME_2", "LATE", "MINUTE", "OFFICE", "SOON", "SPOTS", "quick"]
