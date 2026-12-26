# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Whole invented places for the movement radar, to try it and to draw it::

    lab = world(tmp_path, "flat")          # "room", "flat", "office", "strangers", "nothing"
    lab.ask("motion", "on"); lab.run(90)
    put_all(lab)                           # as if somebody had looked round without a mistake
    people(lab, 2)                         # two people walk about
    pulses = lab.watch("motion", 30)

What is invented in them stands in ``simplace.py``."""
from __future__ import annotations

import math
import random
from dataclasses import replace
from typing import Dict, List, Tuple

from core.radio.known import Device
from core.radio.part_motion import MotionPart
from tests.radio.helpers import START, Lab, sim
from tests.radio.simplace import Person, Place, walker

SIZES = {"room": (4.0, 3.0), "flat": (6.0, 5.0), "office": (14.0, 10.0), "strangers": (6.0, 5.0),
         "nothing": (4.0, 3.0)}            # half its width and depth, in metres
DEVICES = {"room": 3, "flat": 10, "office": 50, "strangers": 8, "nothing": 0}
ROOMS = ("Kitchen", "Living room", "Bedroom", "Office", "Hallway")


def strength(far: float) -> int:
    return round(-42 - 24 * math.log10(max(.5, far)))


def world(root, name: str, seed: int = 7, phones: int = 0) -> Lab:
    """The radar in this place, with a fresh box that has just started."""
    lab, rng = Lab(root, MotionPart, addition=True, seed=seed), random.Random(seed)
    wide, deep = SIZES[name]
    air, own = lab.air, name in ("room", "flat", "office")
    air.radios = {sim.PI: air.radios[sim.PI]}
    air.place = Place({}, seed=seed)
    book: List[Device] = []

    def add(mac: str, x: float, y: float, kind: str, called: str, **more) -> None:
        air.place.spots[mac] = (x, y)
        air.radios[mac] = sim.Radio(mac, strength(math.hypot(x, y)), **{
            "bssid": sim.ROUTER if own else sim.NEIGHBOUR, "rate": 1.0, **more})
        if own and kind != "light":
            book.append(Device(mac.lower(), mac, f"192.0.2.{len(book) + 1}", called, kind,
                               first_seen=START - 9e6, last_seen=START, here=True))
    if name != "nothing":
        point = sim.ROUTER if own else sim.NEIGHBOUR
        add(point, wide * .7, deep * .8, "router", "router", ap=True, bssid="",
            ssid=sim.OWN_NAME if own else sim.NEIGHBOUR_NAME, rate=40)
    for i in range(DEVICES[name]):
        # All round, at the walls, as lamps, plugs and cameras are.
        angle = 2 * math.pi * (i + rng.uniform(-.3, .3)) / max(1, DEVICES[name])
        out = min(wide / max(.01, abs(math.sin(angle))), deep / max(.01, abs(math.cos(angle))))
        far = out * rng.uniform(.6, 1.0)
        add(f"00:00:5E:00:54:{i:02X}", far * math.sin(angle), far * math.cos(angle),
            "camera" if i % 5 == 0 else "smart_device", f"device {i + 1}",
            rate=6.0 if not own else 1.0)
    for i in range(phones):
        add(f"02:00:00:00:55:{i:02X}", rng.uniform(-1, 1), rng.uniform(-1, 1), "phone",
            f"phone {i + 1}")
    lab.known = replace(lab.known, devices=tuple(book))
    if not own:
        lab.home = replace(lab.home, link=None)
    lab.board._listen = lambda passed: None                    # no frames are counted: saves time
    return lab.run(8)


def put_all(lab: Lab) -> None:
    """All directions are known and right."""
    part = lab.engine.parts["motion"]
    for key, (x, y) in truth(lab).items():
        far = math.hypot(x, y) or 1.0
        ring = part.run.lines.all[key].ring or 2
        r = {1: .4, 2: .66, 3: .92}[ring]
        lab.ask("motion", "put", key=key, x=x / far * r, y=y / far * r)


def truth(lab: Lab) -> Dict[str, Tuple[float, float]]:
    """Where everybody of the picture really stands, by his key; strangers by their number."""
    lines = lab.engine.parts["motion"].run.lines
    numbers = {n: mac for mac, n in lab.board.numbers.items()}
    return {k: lab.air.place.spot(numbers[x.number]) for k, x in lines.all.items()
            if x.number in numbers and x.kind != "phone"}


def people(lab: Lab, many: int, name: str = "flat", seed: int = 1, phones: bool = False
           ) -> List[Person]:
    """So many walk about, each in a part of the place of his own."""
    rng, (wide, deep) = random.Random(seed), SIZES[name]
    place, out = lab.air.place, []
    carried = [m for m in lab.air.radios if m.startswith("02:00:00:00:55")] if phones else []
    begin = rng.uniform(0, 2 * math.pi)
    for i in range(many):
        angle = begin + 2 * math.pi * i / max(1, many)
        x, y = .55 * wide * math.sin(angle), .55 * deep * math.cos(angle)
        reach = min(wide, deep) * .3
        way = [(x + rng.uniform(-reach, reach), y + rng.uniform(-reach, reach)) for _ in range(9)]
        out.append(walker(*way, speed=rng.uniform(.6, 1.2),
                          phone=carried[i] if i < len(carried) else ""))
    place.people = out
    lab.air.moving = bool(out)
    return out


__all__ = ["DEVICES", "SIZES", "people", "put_all", "truth", "world"]
