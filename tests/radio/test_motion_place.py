# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the devices stand in the picture, over whom something moves, and in how many places. The
rule that matters most: no cloud in calm air, and no left or right that nobody has shown."""
import json
import math
import random

import pytest

from core.radio import motion_map as map_
from core.radio.motion_cloud import Ray, Sky
from core.radio.motion_lines import Line
from core.radio.motion_map import (AWAY_S, Directions, Moved, Together, angle_of, apart, places,
                                   spot)
from core.radio.motion_place import Places


def line(key, rssi=-60, **more):
    x = Line(key, key, 0.0, **more)
    for _ in range(10):
        x.second(5.0, rssi)
    return x


def ray(key, angle, share, radius=.8, known=True):
    return Ray(key, *spot(angle, radius), share, known)


def ring(shares, **more):
    """Devices all round the box, each with this share."""
    return [ray(f"d{i}", 360 * i / len(shares), s, **more) for i, s in enumerate(shares)]


def play(sky, rays, moving=True, seconds=6.0, begin=0.0):
    at = begin
    while at < begin + seconds:
        sky.turn(rays, moving, at)
        at += .25
    return sky.now


# --- the cloud ----------------------------------------------------------------------------------
def test_there_is_no_cloud_in_calm_air_whatever_a_single_line_does():
    rng, sky = random.Random(3), Sky()
    for i in range(400):
        shares = [min(1.0, abs(rng.gauss(.1, .08)) + (rng.random() < .02)) for _ in range(8)]
        assert sky.turn(ring(shares), False, i / 4) == []
        assert sky.places == 0 and sky.trail(i / 4) == []


def test_there_is_none_either_when_nothing_is_above_its_limit():
    assert play(Sky(), ring([.3] * 8)) == [] and play(Sky(), []) == []


@pytest.mark.parametrize("angle", range(0, 360, 45))
def test_the_cloud_lies_in_the_direction_of_the_restless_lines(angle):
    shares = [.05] * 8
    shares[angle // 45] = .9
    shares[(angle // 45 + 1) % 8] = .6
    cloud, = play(Sky(), ring(shares))
    assert apart(angle_of(cloud.x, cloud.y), angle + 18) < 20
    assert .2 < math.hypot(cloud.x, cloud.y) < .8 and cloud.heat > .5


def test_one_line_alone_gives_a_cloud_as_long_as_the_line():
    for angle in (0, 60, 90, 200):
        cloud, = play(Sky(), [ray("router", angle, .9)])
        # ``turn``: anticlockwise from the right; the angle: clockwise from the front
        along = (90 - math.degrees(cloud.turn)) % 180
        assert min(abs(along - angle % 180), 180 - abs(along - angle % 180)) < 5
        assert cloud.rx > 1.8 * cloud.ry and cloud.rx > .3


def test_when_everybody_is_restless_the_cloud_is_round_and_at_the_box():
    cloud, = play(Sky(), ring([.8] * 10))
    assert math.hypot(cloud.x, cloud.y) < .1 and cloud.rx < 1.3 * cloud.ry


def test_it_fades_when_it_becomes_calm_and_leaves_a_trail_of_ten_seconds():
    sky = Sky()
    assert play(sky, ring([.9, .1, .1, .1]))
    assert play(sky, ring([.1] * 4), True, 3, 6) == []         # still "movement", but no line is
    trail = sky.trail(9)
    assert trail and all(len(t) == 4 and 0 <= t[3] <= 10 for t in trail)
    assert sky.trail(30) == []


# --- places ---------------------------------------------------------------------------------------
def test_two_places_need_restless_lines_far_apart_with_calm_ones_between():
    assert len(play(Sky(), ring([.9, .1, .1, .1, .9, .1, .1, .1]))) == 2
    assert len(play(Sky(), ring([.9, .9, .1, .1, .1, .1, .1, .1]))) == 1      # neighbours
    assert len(play(Sky(), ring([.9, .1, .9] + [.1] * 13))) == 1           # close
    assert len(play(Sky(), ring([.9, .6, .6, .6, .9, .6, .6, .6]))) == 1      # nothing calm
    assert len(play(Sky(), ring([.9, .28, .28, .28, .9, .28, .28, .28]))) == 1   # not clearly


def test_three_places_and_never_more():
    assert len(play(Sky(), ring([.9, .1, .1] * 3))) == 3
    assert len(play(Sky(), ring([.9, .1, .1] * 5))) == 3


def test_a_short_moment_is_not_a_second_place():
    sky = Sky()
    play(sky, ring([.9, .1, .1, .1, .1, .1, .1, .1]), seconds=5)
    both = ring([.9, .1, .1, .1, .9, .1, .1, .1])
    assert len(play(sky, both, seconds=1.75, begin=5)) == 1
    assert len(play(sky, both, seconds=3, begin=6.75)) == 2


def test_without_known_directions_there_is_never_more_than_one_place():
    assert len(play(Sky(), ring([.9, .1, .1, .1, .9, .1, .1, .1], known=False))) == 1


# --- where the devices stand -----------------------------------------------------------------
def test_a_strong_device_is_near_and_does_not_jump_at_the_edge():
    assert [line("a", r).ring for r in (-40, -60, -80)] == [1, 2, 3]
    x = line("a", -54)
    for rssi in (-56, -54, -56) * 10:
        x.second(5.0, rssi)
    assert x.ring == 1
    for _ in range(10):
        x.second(5.0, -60)
    assert x.ring == 2


def test_known_directions_stand_there_and_all_others_on_the_outer_edge():
    lines = [line("a", -50), line("b", -60), line("c", -50)]
    shown = Directions({"a": 90.0}, {"b": (-.5, 0.0)}, True)
    where = places(lines, shown, Together(), 0.0)
    assert where["a"] == (.4, 0.0, True) and where["b"] == (-.5, 0.0, True)
    assert not where["c"].known and math.hypot(*where["c"][:2]) == pytest.approx(1.0, abs=.01)


def test_nobody_is_known_as_long_as_nobody_has_shown_it():
    where = places([line(f"d{i}") for i in range(6)], Directions(), Together(), 0.0)
    assert not any(s.known for s in where.values()) and len(set(where.values())) == 6


def test_lines_that_are_restless_together_come_to_stand_together():
    keys, beside = [f"d{i}" for i in range(8)], Together()
    lines = [line(k) for k in keys]
    places(lines, Directions(), beside, 0.0)
    for _ in range(20):
        for pair in (["d0", "d4"], ["d1", "d5"], ["d2", "d6"], ["d3", "d7"]):
            beside.second(pair)
    where = places(lines, Directions(), beside, 40.0)
    for a, b in (("d0", "d4"), ("d1", "d5"), ("d2", "d6"), ("d3", "d7")):
        assert apart(angle_of(*where[a][:2]), angle_of(*where[b][:2])) == pytest.approx(45, abs=1)
    assert beside.told
    assert places(lines, Directions(), beside, 41.0) == where  # and the picture rests


def test_nobody_moves_on_the_picture_when_others_come_and_go():
    beside, ours = Together(), [line(k) for k in ("router", "d1", "p1")]
    before = places(ours + [line("n1"), line("x4")], Directions(), beside, 0.0)
    alone = places([ours[0], ours[2]], Directions(), beside, 1.0)             # the board restarts
    assert alone == {k: before[k] for k in ("router", "p1")}
    after = places(ours + [line("n1"), line("x7")], Directions(), beside, 9.0)
    assert after == {**{k: before[k] for k in ("router", "d1", "p1", "n1")}, "x7": before["x4"]}
    # and the same after a restart of the program, when all lights are new
    again = Together.read(json.loads(json.dumps(beside.written())))
    assert "n1" not in json.dumps(beside.written())
    late = places(ours + [line("x9"), line("n2")], Directions(), again, 5000.0)
    assert {k: late[k] for k in ("router", "d1", "p1")} == {k: before[k] for k in ("router", "d1", "p1")}
    assert {late["x9"], late["n2"]} == {before["n1"], before["x4"]}
    # who does not come back gives his place up
    places(ours[:2], Directions(), again, 5001.0)
    last = places(ours[:2], Directions(), again, 5001.0 + AWAY_S)
    assert apart(angle_of(*last["router"][:2]), angle_of(*last["d1"][:2])) == pytest.approx(180, abs=1)


def test_devices_of_one_room_stand_together_from_the_beginning():
    lines = [line(f"d{i}", room="Kitchen" if i in (0, 3) else "") for i in range(6)]
    where = places(lines, Directions(), Together(), 40.0)
    assert apart(angle_of(*where["d0"][:2]), angle_of(*where["d3"][:2])) == pytest.approx(60, abs=1)


def test_the_room_of_the_box_belongs_to_the_place_and_not_to_the_next_one():
    known = Places()
    known.enter("Lab-WiFi").room = "Kitchen"
    stored = json.loads(json.dumps(known.written()))
    assert Places(stored).enter("Lab-WiFi").room == "Kitchen"
    back = Places(stored)
    assert back.enter("Other").room == "" and back.enter("Lab-WiFi").room == "", "it was carried"
    assert [s.room for s in back.stands.list] == ["Kitchen", ""], "and what was known of the place waits there"
    known.put(known.stands.new())
    assert known.now.room == ""
    for odd in (7, None, ["Kitchen"], {"a": 1}):
        stored["nets"]["Lab-WiFi"]["room"] = odd
        assert Places(stored).enter("Lab-WiFi").room == ""
    stored["nets"]["Lab-WiFi"]["room"] = " x\n" + "x" * 500
    said = Places(stored).enter("Lab-WiFi").room
    assert len(said) <= 80 and "\n" not in said


def test_the_box_was_moved_when_many_strengths_change_for_a_minute():
    lines, moved = [line(f"d{i}") for i in range(5)], Moved()
    for x in lines:
        x.share = .1
        for _ in range(100):
            x.second(5.0, -60)
    assert not any(moved.second(lines) for _ in range(100))
    for x in lines[:2]:                                        # two devices were moved, not the box
        x.rssi = -75
    assert not any(moved.second(lines) for _ in range(100))
    for x in lines[:4]:
        x.rssi = -75
    assert [moved.second(lines) for _ in range(60)] == [False] * 59 + [True]


@pytest.mark.parametrize("x, y, there", [
    (.5, -.5, (.5, -.5)), (3, 4, (.6, .8)), (0, 0, None), ("1", 0, None), (math.nan, 1, None),
    (1e400, 1, None), (None, None, None), (True, 1, None)])
def test_a_place_from_outside_is_checked(x, y, there):
    assert map_.point(x, y) == there
