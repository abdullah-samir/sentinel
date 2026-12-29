# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, "Look round": the directions that a person finds who turns with the box in front
of his body. The person and the air are invented. What must never happen: a direction is shown that
the two turns do not agree on."""
import math
import random

import pytest

from core.radio import motion_round as round_
from core.radio.motion_map import apart
from core.radio.motion_round import Hill, LookRound, directions, hill
from tests.radio.helpers import sim
from tests.radio.simworlds import truth, world

LATE = 12.0                                # degrees that everybody turns behind the mark


def turned(truth_, shadow=9.0, noise=2.0, ripple=2.0, late=LATE, seed=3, compass=None, other=None):
    """A whole round. ``other``: true directions in the second turn, when they are not the same."""
    rng, look, at = random.Random(seed), LookRound(0.0), 0.0
    waves = {k: [(rng.uniform(0, ripple), h, rng.uniform(0, 6.3)) for h in (2, 3)] for k in truth_}
    while look.turning:
        at += .25
        turn, mark, _left = look.mark(at)
        face = mark - late if turn == 1 else mark + late
        if compass is not None and turn:
            look.compass(face + compass, at)
        for key, angle in (other if other and turn == 2 else truth_).items():
            if rng.random() < .4:
                away = math.radians(angle - face)
                dbm = -60 - shadow * ((1 - math.cos(away)) / 2) ** 1.5 + rng.gauss(0, noise) + sum(
                    a * math.sin(h * math.radians(face) + p) for a, h, p in waves[key])
                look.hear(key, round(dbm), at)
        look.go(at)
    return look


ALL = {f"d{i}": 40.0 * i for i in range(9)}


def test_it_takes_88_seconds_and_says_what_to_do():
    look, steps = LookRound(10.0), []
    for i in range(4 * 95):
        look.go(10 + i / 4)
        if not steps or steps[-1][1] != look.step:
            steps.append((i / 4, look.step, look.say))
    assert [(t, s) for t, s, _ in steps] == [(0, "ready"), (8, "first"), (48, "second"),
                                             (88, "failed")]
    assert all(say.endswith(".") for _, _, say in steps)
    assert look.mark(10 + 28) == (1, 180.0, 20.0) and look.mark(10 + 58)[:2] == (2, 270.0)


def test_the_directions_are_right_although_the_person_lags_behind():
    look = turned(ALL)
    assert look.step == "done" and set(look.sure) == set(ALL)
    assert all(apart(look.sure[k], ALL[k]) < 20 for k in ALL)
    assert look.view()["sure"] == look.view()["of"] == 9


@pytest.mark.parametrize("seed", range(6))
def test_without_a_shadow_no_direction_is_sure(seed):
    look = turned(ALL, shadow=0.0, noise=3.0, ripple=3.0, seed=seed)
    assert look.sure == {} and look.step == "failed" and look.say == round_.SAY["nothing"]


@pytest.mark.parametrize("seed", range(6))
def test_a_direction_that_both_turns_do_not_agree_on_is_never_shown(seed):
    second = {**ALL, "d2": 200.0, "d5": 80.0}
    look = turned(ALL, other=second, seed=seed)
    assert "d2" not in look.sure and "d5" not in look.sure and len(look.sure) >= 5


def test_the_rule_itself_shows_only_what_both_turns_say():
    def of(a, b, deep=9.0, ripple=.5):
        return Hill(a, deep, ripple), Hill(b, deep, ripple)
    good = {f"g{i}": of(40.0 * i + 10, 40.0 * i - 10) for i in range(5)}
    out = directions({**good, "far": of(100, 170), "flat": of(50, 50, deep=2.0),
                      "rough": of(50, 50, ripple=4.0), "once": (Hill(5, 9, .5), None)})
    assert set(out) == set(good) and out["g1"] == pytest.approx(40.0)
    rng = random.Random(5)
    for _ in range(300):
        turns = {f"d{i}": of(rng.uniform(0, 360), rng.uniform(0, 360)) for i in range(6)}
        late = sorted(round_._turned(a.angle, b.angle) / 2 for a, b in turns.values())
        middle = (late[2] + late[3]) / 2
        for key in directions(turns):
            a, b = turns[key]
            assert apart(a.angle - middle, b.angle + middle) <= round_.AGREE + .1


def test_with_a_phone_its_compass_says_how_the_box_really_stood():
    """This one turns 50 degrees behind the mark, more than any rule could make good."""
    look = turned(ALL, late=50.0, compass=200.0)
    assert set(look.sure) == set(ALL) and look.north is not None
    # The front is where the box faced in the first moment: 50 degrees before the mark.
    assert all(apart(look.sure[k] - 50.0, ALL[k]) < 20 for k in ALL)
    assert apart(look.north, 200.0 - 50.0) < 5


def test_a_phone_on_the_table_is_not_the_compass_of_the_box():
    look, at = LookRound(0.0), 0.0
    while look.turning:
        at += .5
        look.compass(123.0, at, "table")
        look.compass(look.mark(at)[1] + 90, at, "hand")
        look.go(at)
    assert look.north == pytest.approx(90.0, abs=6) and len(look._phones) == 2
    alone, at = LookRound(0.0), 0.0
    while alone.turning:
        at += .5
        alone.compass(123.0, at, "table")
        alone.go(at)
    assert alone.north is None


def test_a_device_that_was_hardly_heard_has_no_hill():
    assert hill([None] * 20 + [-50.0] * 16) is None
    assert hill([-50.0] * 36).deep < .01


def test_the_mark_and_what_was_seen_so_far():
    look, at = LookRound(0.0), 0.0
    while at < 28:
        look.go(at)
        look.hear("d1", -60 + round(5 * math.cos(math.radians(look.mark(at)[1]))), at)
        at += .25
    p = look.pulse(at)
    assert p["turn"] == 1 and 178 <= p["angle"] <= 182 and p["left"] == 20
    seen = p["seen"]["d1"]
    assert len(seen) == 36 and seen[20:] == [None] * 16 and seen[0] == 1.0 and seen[17] == 0.0
    look.stop(at)
    assert look.pulse(at) is None and look.step == "failed" and not look.go(at + 100)


# --- with the whole radar ------------------------------------------------------------------------
def look_round(lab, late=8.0):
    """Somebody presses the button and turns with the box at his chest."""
    assert lab.ask("motion", "round").ok
    place = lab.air.place
    place.held = True
    seen = []
    while (p := lab.engine.parts["motion"].run.round) and p.turning:
        turn, mark, _ = p.mark(lab.steady)
        place.facing = mark - late if turn == 1 else mark + late if turn == 2 else 0.0
        seen += lab.watch("motion", .25)
    place.held, place.facing = False, 0.0
    lab.run(1)
    return seen


@pytest.fixture(scope="module")
def flat(tmp_path_factory):
    lab = world(tmp_path_factory.mktemp("flat"), "flat")
    lab.ask("motion", "on")
    lab.run(70)
    lab.seen = look_round(lab)
    return lab


def test_after_looking_round_the_picture_knows_where_the_devices_are(flat):
    v = flat.view("motion")
    assert v["round"]["step"] == "done" and v["looked"] and not v["hint"]
    assert v["round"]["sure"] >= .7 * v["round"]["of"] >= 7
    real = truth(flat)
    known = [p for p in v["map"]["points"] if p["known"]]
    off = [apart(math.degrees(math.atan2(p["x"], p["y"])),
                 math.degrees(math.atan2(*real[p["key"]]))) for p in known]
    assert len(known) == v["round"]["sure"] and sorted(off)[len(off) // 2] < 15 and max(off) < 45


def test_meanwhile_it_says_nothing_about_movement(flat):
    turning = [p for p in flat.seen if p["round"] and p["round"]["turn"]]
    assert {p["round"]["turn"] for p in turning} == {1, 2}
    assert all(p["clouds"] == [] and p["now"] != "moving" for p in turning[20:])
    assert all(0 <= x <= 1 for p in turning for row in p["round"]["seen"].values()
               for x in row if x is not None)


def test_it_goes_on_by_itself_afterwards(flat):
    flat.run(12)
    assert flat.view("motion")["now"] == "still"


def test_it_can_be_stopped_and_what_was_known_is_kept(flat):
    before = dict(flat.engine.parts["motion"].place.directions.angles)
    assert flat.ask("motion", "round").ok
    flat.run(20)
    assert flat.view("motion")["headline"] == "Look round"
    assert flat.ask("motion", "round_stop").ok
    flat.run(1)
    assert flat.view("motion")["round"]["step"] == "failed"
    assert flat.engine.parts["motion"].place.directions.angles == before
    flat.run(125)
    assert flat.view("motion")["round"] is None


def test_a_scan_ends_it(flat):
    flat.ask("motion", "round")
    flat.run(12)
    flat.scan = {"id": 1}
    flat.run(1)
    assert flat.view("motion")["round"]["step"] == "failed"
    assert not flat.ask("motion", "round").ok
    flat.scan = None
    flat.run(12)


def test_it_needs_the_radar_to_be_on(tmp_path):
    lab = world(tmp_path, "room")
    assert not lab.ask("motion", "round").ok and lab.ask("motion", "round_stop").ok


def test_a_box_that_was_moved_forgets_the_directions_and_says_so(flat):
    flat.run(130)
    assert flat.view("motion")["looked"]
    for r in flat.air.radios.values():
        r.rssi -= 16 if r.mac != sim.PI else 0
    flat.run(75)
    v = flat.view("motion")
    assert not v["looked"] and "moved" in v["hint"]
    assert not any(p["known"] for p in v["map"]["points"])
