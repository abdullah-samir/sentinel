# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, which room: several lines of one device count as much as one line (``Rooms.one``)."""
import random
from dataclasses import replace

import pytest

from core.radio.motion_rooms import Level, Rooms, at_ear
from tests.radio.test_motion_rooms import FLAT, HOMES, levels


def walked(copies=(), one=None, ear=False, stay="Kitchen"):
    """A walk and a stay. ``copies``: these lines are there once more, exactly as loud."""
    r, rng, at = Rooms(), random.Random(5), 100.0
    r.one = one or {}
    homes = {**HOMES, **{k + "2": HOMES[k] for k in copies}}

    def second(room):
        nonlocal at
        at += 1
        now = levels(room, rng)
        now.update({k + "2": now[k] for k in copies})
        if ear:
            now.update({at_ear("e1", k): replace(now[k], ear="b") for k in ("a", "c")})
        r.second(at, True, now, homes)
    assert r.walk(list(FLAT), at) == ""
    for room in tuple(FLAT) * 3:
        r.enter(room, at)
        for _ in range(20):
            second(room)
    assert r.finish(at, 1.0) == ""
    for _ in range(12):
        second(stay)
    return r


def test_three_lines_that_say_the_same_weigh_as_much_as_one():
    alone, bound, loose = walked(), walked("a", {"a": "a", "a2": "a"}), walked("a")
    assert bound.chances == pytest.approx(alone.chances)
    assert (bound.proof.right, bound.proof.limit) == (alone.proof.right, alone.proof.limit)
    assert loose.chances != pytest.approx(alone.chances)


def test_binding_after_the_walk_examines_it_again_and_taking_apart_brings_back_what_was():
    r = walked("ab")
    before = r.proof
    r.one = {"a": "a", "a2": "a", "b": "b", "b2": "b"}
    r.second(500.0, False, {k: Level(-30.0) for k in HOMES}, HOMES)
    assert r.proof is not before and r.proof.of == before.of
    r.one = {}
    r.second(501.0, False, {k: Level(-30.0) for k in HOMES}, HOMES)
    assert (r.proof.right, r.proof.limits) == (before.right, before.limits)


def test_what_two_ears_hear_of_one_device_are_two_ways_and_both_count():
    r = walked(ear=True, one={"a": "a"})
    device = r._model._one
    assert device["a"] != device[at_ear("e1", "a")]


def test_a_device_that_is_alone_says_nothing_of_rooms_however_many_lines_it_has():
    r = Rooms()
    r.one = {"a": "a", "a2": "a"}
    for at in range(1, 9):
        r.second(at, True, {"a": Level(-9.0, -60, -28, 3), "a2": Level(-20.0, -60, -28, 3)}, {"a": "Kitchen", "a2": "Kitchen", "b": "Lab"})
    assert not r.chances or max(r.chances.values()) == pytest.approx(min(r.chances.values()))
