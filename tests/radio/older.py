# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The program of before there was a list of rooms (as it was live until the end of 2026): the real one, out of the history
of this repository, in a process of its own. The owner may go back to it one day, and then forward again::

    before = Before(tmp_path_factory.mktemp("before"))         # skips where git has no history
    said = before.does(root, "h.on(); h.room(0, 'Kitchen')")   # the same folder; gives what its page says then

The same invented flat as in ``simhouse.py`` is around it, on the same spots. ``h`` is a ``Box`` of :data:`BOX`, which is
written for that program: nothing of today is loaded there."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any, Dict

import pytest

COMMIT = "9041bc5"
PARTS = ("core", "dashboard", "display", "plugins", "reporting", "workflows", "detections", "tests/__init__.py", "tests/radio")

BOX = '''
import json, sys
from dataclasses import replace
from pathlib import Path
from core import device_names
from core.radio import files, motion_map, motion_math, outpost_book, places
from core.radio.known import Device
from core.radio.part_motion import MotionPart
from tests.radio import helpers
from tests.radio.helpers import Lab, sim
from tests.radio.simear import key_of
from tests.radio.simrooms import Home
motion_math.KNOWN_FROM = motion_map.MOVED_S = 6                    # as simstands.quick
ROOMS, SPOTS = ("Kitchen", "Lab", "Hall"), {"Study": (0, 2), "Kitchen": (1, 3), "Hall": (0, 1), "Attic": (2, 3)}
HOME, EAR = sim.ROUTER, "00:00:5E:00:53:71"


def mac(n, net=HOME):
    """The lamp n at home; of another network the first and the second thing."""
    return f"00:00:5E:00:54:{n:02X}" if net == HOME else f"00:00:5E:00:5{5 + n}:{net[-2:]}"


class Box:
    def __init__(self, root, net, spot, at):
        helpers.START = at
        self.net, lab = net, Lab(root, MotionPart, addition=True)
        self.lab, self.config, lab.board._listen = lab, lab.config, lambda passed: None
        self.macs = [mac(n, net) for n in range(6 if net == HOME else 2)]
        radios = {m: lab.air.radios[m] for m in (sim.PI, sim.ROUTER)}
        for n, m in enumerate(self.macs):
            radios[m] = sim.Radio(m, (-50 if n % 4 in SPOTS[spot] else -70) if net == HOME else -60, bssid=sim.ROUTER, rate=8.0)
        radios[sim.ROUTER].rssi = {"Study": -53, "Kitchen": -66, "Hall": -41, "Attic": -78}[spot]
        lab.air.radios, lab.home = radios, replace(lab.home, router=("192.0.2.1", net))
        # It knows the devices of both places, as its address book does.
        both = [(m, f"lamp {n}", net == HOME) for n, m in enumerate(map(mac, range(6)))]
        both += [(m, f"thing {m[-5:]}", True) for m in self.macs if net != HOME]
        lab.known = replace(lab.known, devices=tuple(
            [d for d in lab.known.devices if d.mac == sim.ROUTER] + [Device(
                m.lower(), m, f"192.0.2.{n + 60}" if here else "", name, "smart_device", first_seen=at - 9e6, last_seen=at,
                in_last_run=True, here=here) for n, (m, name, here) in enumerate(both)]))
        lab.run(4)
        self.walks_in()
        lab.run(16 if self.part.run else 1)

    part = property(lambda self: self.lab.engine.parts["motion"])

    def walks_in(self):
        self.home = Home(self.lab)
        self.home._of = {**{m.lower(): ROOMS[n % 3] for n, m in enumerate(self.macs)}, sim.ROUTER.lower(): "Hall"}

    def ask(self, verb, **args):
        said = self.lab.ask("motion", verb, **args)
        assert said.ok, (verb, args, said)
        self.lab.run(1)
        return said

    def on(self):
        self.ask("on")
        self.walks_in()
        self.lab.run(18)

    def key(self, n):
        ident = EAR if n == "ear" else sim.ROUTER if n == "router" else self.macs[n]
        return next(k for k, x in self.part.run.lines.all.items() if x.ident == ident.lower())

    def room(self, n, name):
        self.ask("room", key="box" if n == "box" else self.key(n), room=name)

    def writes(self, n, text):
        places.set_place(self.config, self.macs[n], text)
        self.lab.run(1)

    def ear(self, room):
        outpost_book.add(self.config, key_of(1), room, mac=EAR, network=self.net)
        self.lab.run(6)

    def walk(self, rounds=2):
        self.home.walks(rounds)
        self.ask("walk_done")
        self.home.he("")
        self.lab.run(12)

    def says(self):
        view = self.lab.view("motion")
        rooms, points = view["rooms"], view["map"]["points"]
        out = {"rooms": {p["name"]: p["room"] for p in points if p["room"]}, "near": {p["name"]: p["near"] for p in points if p["near"]},
               "box": rooms["box"], "off": sorted(p["name"] for p in points if not p["on"]), "walk": bool(rooms["proof"]),
               "places": {k: v["place"] for k, v in places.places(self.config).items()}, "named": {},
               "ear": [e.room for e in outpost_book.load(self.config).ears], "names": device_names.load(self.config),
               "rings": sorted(self.part.watch.now.rings), "only": len(self.part.watch.now.only or ()) if isinstance(
                   self.part.watch.now.only, (list, tuple)) else 0,
               "hand": {k: list(v) for k, v in self.part.place.directions.hand.items()}}
        for room in ROOMS if self.part.run and rooms["proof"] else ():
            self.home.he(room)
            self.lab.run(12)
            now = self.lab.view("motion")["rooms"]["now"]
            out["named"][room] = now["room"] if now else ""
            self.home.he("")
            self.lab.run(6)
        return out


h = Box(Path(sys.argv[1]), sys.argv[2], sys.argv[3], float(sys.argv[4]))
exec(sys.stdin.read())
said = h.says()
h.lab.engine.close()
print("SAID" + json.dumps(said))
'''


class Before:
    def __init__(self, folder: Path) -> None:
        root = Path(__file__).resolve().parents[2]
        try:
            packed = subprocess.run(["git", "-C", str(root), "archive", COMMIT, "--", *PARTS, ":!esp32"], capture_output=True)
        except OSError:
            packed = None
        if packed is None or packed.returncode:
            pytest.skip("git has no history here")
        with tarfile.open(fileobj=io.BytesIO(packed.stdout)) as tar:
            tar.extractall(folder, filter="data")
        self.folder, self.box = folder, folder / "box_of_before.py"
        self.box.write_text(BOX)

    def does(self, root: Path, what: str, *, net: str = "00:00:5E:00:53:01", spot: str = "Study", at: float = 1_800_000_000.0
             ) -> Dict[str, Any]:
        """It starts on the files below ``root``, ``what`` happens, and it ends. What its page says at the end."""
        done = subprocess.run([sys.executable, str(self.box), str(root), net, spot, str(at)], input=what, text=True,
                              capture_output=True, cwd=self.folder, env={
                                  **os.environ, "PYTHONPATH": str(self.folder), "PYTHONDONTWRITEBYTECODE": "1"})
        assert done.returncode == 0, done.stderr[-3000:]
        return json.loads(done.stdout.split("SAID")[-1])


__all__ = ["BOX", "Before", "COMMIT"]
