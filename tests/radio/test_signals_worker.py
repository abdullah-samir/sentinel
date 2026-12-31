# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The process of the signal chain: waves in, answers out, and the radar never waits for it."""
import json
import os
import subprocess
import sys
import time

import pytest

from core.radio.signals.pipe import Reader, Row, pack, pack_say
from core.radio.signals.worker import (AGAIN, END_S, HANGS_S, LASTS_S, NO_NUMPY, WAIT_MAX,
                                       Worker)

HELLO = pack_say({"who": {}, "inside": "", "aside": []})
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
    assert os.read(p.got, 9999) == HELLO + pack(ROW) * 2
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
    world.worker.feed([ROW] * (WAIT_MAX // len(pack(ROW)) + 5000))
    assert time.monotonic() - begin < 5 and world.worker.lost > 1000
    p, got = world.made[0], b""
    while world.worker._out:
        got += os.read(p.got, 1 << 16)
        world.worker.turn()
    os.set_blocking(p.got, False)
    got += os.read(p.got, 1 << 17)
    assert len(got) > WAIT_MAX and (len(got) - len(HELLO)) % len(pack(ROW)) == 0


def test_so_many_lines_that_one_message_cannot_hold_them_are_all_told(world):
    who = {f"{ear}d{i}": {"kind": "fixed", "point": False, "at": "router", "ear": "4294967295",
                          "id": f"02:00:00:00:00:{i:02x}/4294967295"}
           for ear in "bcdefghi" for i in range(60)}
    w = world.worker
    w.begin()
    w.who(who)
    w.end()
    w.begin()                                               # a new one is told everything at once
    for p in world.made:
        os.set_blocking(p.got, False)
        said = Reader().feed(b"".join(iter(lambda: _some(p.got), b"")))
        told = {}
        for x in said:
            told.update(x["who"])
        assert told == who and len(said) > 3


def _some(pipe):
    try:
        return os.read(pipe, 1 << 16)
    except BlockingIOError:
        return b""


def test_it_is_started_again_later_and_later_and_told_who_is_who(world):
    w = world.worker
    w.begin()
    w.who({"d1": {"kind": "fixed"}, "d2": {"kind": "phone"}})
    w.who({"d2": None})
    assert len(AGAIN) == 3                                  # and that is all
    for wait in AGAIN:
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
    assert b'{"who":{"d1":{"kind":"fixed"}},"inside":"","aside":[]}' in os.read(world.made[-1].got, 999)


def test_after_three_new_starts_it_stays_down_until_somebody_switches_it_on_again(world):
    w = world.worker
    w.begin()
    for _ in range(6):
        world.made[-1].code = 1
        w.turn()
        world.now += 1000
        w.turn()
    assert len(world.made) == 4 and w.state == "cannot"
    w.end()
    w.begin()
    assert w.state == "on" and len(world.made) == 5


def test_nothing_of_a_process_is_left_over(world):
    w = world.worker
    w.begin()
    w.end()
    w.begin()                                               # the old one has not gone yet
    assert len(world.made) == 1 and w._old is world.made[0]
    world.made[0].code = 0
    w.turn()                                                # its code is read: no zombie
    assert w._old is None and len(world.made) == 2 and w.state == "on"


def test_one_line_is_asked_for_its_inside_and_only_when_that_changes(world):
    w = world.worker
    w.begin()
    p = world.made[0]
    w.turn()
    assert os.read(p.got, 999) == HELLO
    w.inside("d1")
    w.inside("d1")
    assert os.read(p.got, 999) == pack_say({"inside": "d1"})
    w.aside({"d3", "d2"})                                  # nobody watches these: told once, too
    w.aside(["d2", "d3"])
    assert os.read(p.got, 999) == pack_say({"aside": ["d2", "d3"]})
    world.made[0].code = 1
    w.turn()
    world.now += AGAIN[0] + 1
    w.turn()
    w.turn()
    assert b'"inside":"d1","aside":["d2","d3"]' in os.read(world.made[1].got, 999)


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
        assert json.dumps(said) and worker.state == "on" and "inside" not in said
        worker.inside("d1")
        end = time.monotonic() + 60
        while "inside" not in (worker.answer() or {}) and time.monotonic() < end:
            worker.feed(rows)
            time.sleep(.1)
            worker.turn()
        inside = worker.answer()["inside"]
        assert inside["line"] == "d1" and inside["how"] == "d" and len(json.dumps(inside)) < 5000
    finally:
        worker.end()
    old, end = worker._old, time.monotonic() + 20
    while worker._old is not None and time.monotonic() < end:
        time.sleep(.1)
        worker.turn()
    assert worker._old is None and old.returncode == 0


def test_one_that_hangs_is_ended_and_started_again(world):
    w = world.worker
    w.begin()
    p = world.made[0]
    world.now += 100
    w.turn()
    assert w.state == "on"                                  # no waves came: nothing to answer
    w.feed([ROW])
    world.now += HANGS_S - 1
    w.turn()
    os.write(p.says, b'{"at":1}\n')
    w.turn()
    world.now += HANGS_S - 1                                # it has answered: all is well
    w.turn()
    assert w.state == "on"
    w.feed([ROW])
    world.now += HANGS_S + 1
    w.turn()
    assert w.state == "waits" and p.stdin.closed
    world.now += END_S + 1
    w.turn()
    assert p.killed
    w.turn()
    assert w.state == "on" and len(world.made) == 2


def test_falls_that_lie_hours_apart_do_not_add_up(world):
    w = world.worker
    w.begin()
    for n in range(8):
        world.now += LASTS_S + 1
        world.made[-1].code = 1
        w.turn()
        world.now += AGAIN[0]
        w.turn()
        assert w.state == "on" and len(world.made) == n + 2
