# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The program of the ears itself, twice and compiled for this Pi, up to the room on the page: two
ears in two rooms hear an invented air, each tells the box in signed packets what it measures,
somebody walks through both rooms and taps, and the page names the room. The box itself notices
nothing of him, so whatever is right here came from the ears. The waves are drawn, they are no
physics: this shows that the pieces fit together, and nothing about a real home."""
from __future__ import annotations

import importlib
import random
import subprocess
from collections import Counter
from dataclasses import replace
from itertools import accumulate
from typing import Any, List

import pytest

from core.radio import outpost as o
from tests.radio import simwaves
from tests.radio.earlab import EarLab
from tests.radio.helpers import sim
from tests.radio.simear import BOX, key_of
from tests.radio.simsignals import real
from tests.radio.test_radar_page import find, section, site, text  # noqa: F401 - two are fixtures

board = pytest.importorskip("tests.radio.ear_board", reason="the program of the ears is not here")
tape = importlib.import_module("air").tape                    # deploy/ear/test, see ear_board.py

ROOMS = {"b": "Kitchen", "c": "Office"}
OURS = {tape.ROUTER: sim.ROUTER, tape.LAMP: sim.LAMP, tape.CAMERA: sim.CAMERA}


def recording(moves: bool, seed: int) -> bytes:
    """Half a minute of everybody's frames. ``moves``: the waves change smoothly and never in the
    same way twice, as beside one who walks. What swings evenly would be a fan for the radar."""
    frames = tape.everybody(30, asked=30, seed=seed)
    if moves:
        chance = random.Random(seed)
        knots = [chance.uniform(0, 24) for _ in range(100)]          # two a second

        def shape(at: float) -> int:
            k, part = divmod(at * 2, 1)
            return round(knots[int(k)] * (1 - part) + knots[int(k) + 1] * part)
        at = accumulate(f.gap_us / 1e6 for f in frames)
        frames = [replace(f, shape=f.shape + shape(t)) if f.shape is not None else f
                  for f, t in zip(frames, at)]
    out = tape.tape(frames)
    for theirs, ours in OURS.items():
        out = out.replace(tape.raw(theirs), tape.raw(ours))
    return out


class Program:
    """An ear's own program, in the place of ``simear.SimEar``."""

    def __init__(self, program: Any, n: int, send: Any, at: float, tapes: List[Any]) -> None:
        self.send, self.at, self.tapes = send, at, tapes
        self.p = subprocess.Popen([str(program)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True)
        settings = o.settings_image(o.Settings(key_of(n), bytes([192, 0, 2, 10]), b"Lab-WiFi",
                                               b"an invented one", b"EG"))
        self.do("begin", settings.hex(), "-", 0, 1, 0)
        self.hears(False)
        self.do("air", 1, tape.raw(sim.ROUTER).hex(), "body")
        self.do("online", 1)

    def do(self, *words: Any) -> None:
        self.p.stdin.write(" ".join(map(str, words)) + "\n")
        self.p.stdin.flush()
        while (line := self.p.stdout.readline())[:1] != ".":
            assert line, f"the program ended at {words[0]!r}"
            what, _, rest = line.strip().partition(" ")
            if what == "send":
                to, packet = rest.split()
                self.send(bytes.fromhex(packet), to.split(":")[0])

    def hears(self, moves: bool) -> None:
        self.do("tape", self.tapes[moves])

    def hear(self, packet: bytes, _at: float) -> None:
        self.do("hear", f"{BOX[0]}:{BOX[1]}", packet.hex())

    def step(self, at: float) -> None:
        if (ms := round((at - self.at) * 1000)) > 0:
            self.at += ms / 1000
            self.do("run", ms)


@pytest.fixture
def lab(tmp_path):
    program = board.compiled("talks", tmp_path)
    lab = EarLab(tmp_path / "box", ROOMS)
    place = simwaves.Place({sim.ROUTER: simwaves.Device((3.0, 1.0, 1.2), 4.0, how="r"),
                            sim.LAMP: simwaves.Device((1.0, 3.0, 1.0), 0.0)},
                           [], box=(2.0, 2.0, .8), room=simwaves.Room((4.0, 4.0, 2.6)), seed=5)
    lab.board._listen = lambda passed: None
    lab.air.radios = {m: r for m, r in lab.air.radios.items() if m in (sim.PI, *place.devices)}
    real(lab, place)
    for n, letter in enumerate(ROOMS, 1):
        tapes = [tmp_path / f"{letter}-{moves}.air" for moves in (0, 1)]
        for moves, path in enumerate(tapes):
            path.write_bytes(recording(bool(moves), seed=10 * n + moves))
        lab.flat.ears[letter] = Program(program, n, lab.flat._sends(letter), lab.flat.at, tapes)
    yield lab
    for ear in lab.flat.ears.values():
        ear.p.kill()
        ear.p.wait()
        ear.p.stdin.close()
        ear.p.stdout.close()


def goes(lab: EarLab, room: str, seconds: float) -> dict:
    for letter, ear in lab.flat.ears.items():
        ear.hears(ROOMS[letter] == room)
    lab.run(seconds)
    return lab.view("motion")


def test_two_ears_with_their_own_program_name_the_room_on_the_page(lab, section):  # noqa: F811
    lab.run(8)
    assert lab.ask("motion", "on").ok
    calm = goes(lab, "", 50)
    ears = calm["ears"]["all"]
    assert [e["state"] for e in ears] == ["on", "on"] and min(e["waves"] for e in ears) > 5, ears
    assert calm["now"] == "still"

    assert lab.ask("motion", "walk", rooms=list(ROOMS.values())).ok
    for _ in range(3):
        for room in ROOMS.values():
            assert lab.ask("motion", "walk_in", room=room).ok
            goes(lab, room, 12)
    goes(lab, "", .5)
    assert lab.ask("motion", "walk_done").ok
    view, proof = goes(lab, "", 12), lab.motion.walk.rooms.proof
    assert view["rooms"]["proof"]["ok"] and proof.right > .8 * proof.of, proof
    assert proof.alone.right < proof.right and proof.alone.limit is None, \
        "the box heard nothing of him: alone it would name no room"

    for letter, room in ROOMS.items():
        goes(lab, room, 4)
        stood = Counter()                                      # who stood for the router's line
        for _ in range(10):
            lab.run(1)
            stood[lab.motion.signals.by_ear.get("router")] += 1
        view = lab.view("motion")
        assert view["now"] == "moving" and set(stood) <= {letter, ""} and stood[letter], stood
        assert text(next(find(section(view)[0], mo="where"))).startswith(f"{room}, likely")
        assert goes(lab, "", 20)["now"] == "still"
