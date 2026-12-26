# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The process of the signal chain: waves in, answers out, and the radar never waits for it."""
import json
import os
import subprocess
import sys
import time

import pytest

from core.radio.signals.pipe import Row, pack
from core.radio.signals.worker import AGAIN, END_S, NO_NUMPY, WAIT_MAX, Worker

ROW = Row(1.0, "d1", "d", -60, 20, 0, bytes(range(104)))


class Program:
    """A process that is none: two pipes and a code."""
    def __init__(self):
        read, write = os.pipe()
        self.stdin, self.got = os.fdopen(write, "wb", 0), read
        read, write = os.pipe()
        self.stdout, self.says = os.fdopen(read, "rb", 0), write
        self.code, self.killed = None, False

    def poll(self):
        return self.code

    def kill(self):
        self.killed, self.code = True, -9


@pytest.fixture
def world():
    class World:
        now, made = 100.0, []

        def start(self, *args, **more):
            self.made.append(Program())
            self.args, self.env = args[0], more["env"]
            return self.made[-1]
    w = World()
    w.made = []
    w.worker = Worker(w.start, lambda: w.now)
    return w


def test_it_starts_takes_answers_and_ends(world):
    w = world.worker
    assert w.state == "off" and w.answer() is None
    w.feed([ROW])                                           # nobody is there: nothing happens
    w.begin()
    p = world.made[0]
    assert w.state == "on" and world.env["OPENBLAS_NUM_THREADS"] == "1"
    w.feed([ROW, ROW])
    assert os.read(p.got, 9999) == pack(ROW) * 2
    os.write(p.says, b'{"at":1}\n{"at":2}\n{"at":3')
    w.turn()
    assert w.answer() == {"at": 2}
    world.now += 5
    assert w.answer() is None                               # too old to be shown
    w.end()
    assert w.state == "off" and p.stdin.closed and not p.killed
    world.now += END_S + 1
    w.turn()
    assert p.killed                                         # it did not end by itself


def test_a_full_pipe_never_makes_it_wait_and_no_wave_is_torn(world):
    world.worker.begin()
    begin = time.monotonic()
    world.worker.feed([ROW] * 5000)
    assert time.monotonic() - begin < 5 and world.worker.lost > 1000
    p, got = world.made[0], b""
    while world.worker._out:
        got += os.read(p.got, 1 << 16)
        world.worker.turn()
    os.set_blocking(p.got, False)
    got += os.read(p.got, 1 << 17)
    assert len(got) > WAIT_MAX and len(got) % len(pack(ROW)) == 0


def test_it_is_started_again_later_and_later_and_told_who_is_who(world):
    w = world.worker
    w.begin()
    w.who({"d1": {"kind": "fixed"}, "d2": {"kind": "phone"}})
    w.who({"d2": None})
    for wait in AGAIN[:3]:
        world.made[-1].code = 1
        w.turn()
        assert w.state == "waits"
        n = len(world.made)
        world.now += wait - .5
        w.turn()
        assert len(world.made) == n
        world.now += 1
        w.turn()
        assert len(world.made) == n + 1 and w.state == "on"
    w.turn()
    assert b'{"who":{"d1":{"kind":"fixed"}}}' in os.read(world.made[-1].got, 999)


def test_without_numpy_it_is_not_tried_again(world):
    world.worker.begin()
    world.made[0].code = NO_NUMPY
    world.worker.turn()
    world.now += 1e6
    world.worker.turn()
    assert world.worker.state == "cannot" and len(world.made) == 1


def test_the_radars_side_does_not_load_numpy():
    code = "import sys, core.radio.signals.worker; sys.exit('numpy' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], timeout=60).returncode == 0


def test_the_real_program_answers_and_ends_with_its_pipe():
    pytest.importorskip("numpy")
    from tests.radio import simwaves as sim
    rows = sim.Place(sim.spread(2)).rows(3)
    worker = Worker()
    worker.begin()
    try:
        worker.who({"d1": {"kind": "fixed", "point": "router"}})
        worker.feed(rows)
        end = time.monotonic() + 60
        while worker.answer() is None and time.monotonic() < end:
            time.sleep(.1)
            worker.turn()
        said = worker.answer()
        assert set(said["lines"]) == {"router", "d1"} and 2.5 < said["at"] < 60
        assert json.dumps(said) and worker.state == "on"
    finally:
        worker.end()
    end = time.monotonic() + 20
    while worker._old.poll() is None and time.monotonic() < end:
        time.sleep(.1)
    assert worker._old.poll() == 0
