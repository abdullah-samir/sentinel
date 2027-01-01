# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which rooms are lit: the rule that was measured in invented flats, and nothing else decides it. The chances
here are written by hand; that they come from the examination of a real walk is tested at the end."""
import ast
import math
import random
from pathlib import Path

import pytest

from core.radio import motion_lit
from core.radio.motion_lit import Lit, honest, lit, temper
from core.radio.motion_rooms import Rooms
from tests.radio.test_motion_rooms import Home

STUDY, KITCHEN, HALL, STORE, BATH = "r00005d", "r0c17c4", "r0a11aa", "r570e5e", "rba7470"
ALL = (STUDY, KITCHEN, HALL, STORE, BATH)


def shares(*many):
    return dict(zip(ALL, many))


def rule(chances, t, into, rooms, named=""):
    """The rule once more, as part M had written it to measure it (M/tools/lit.py)."""
    q = {}
    for r, p in honest(chances, t).items():
        s = into.get(r, r)
        s = s if s in rooms else ""
        q[s] = q.get(s, 0.0) + p
    order = sorted(q, key=lambda r: (r != named or not named, -q[r], r))
    if order[0] == "":
        return ()
    some, total = [], 0.0
    for r in order:
        if total >= .8 - 1e-12 or len(some) == 3:
            break
        total += q[r]
        some += [r] if r else []
    if len(some) >= len(rooms):
        some = some[:max(1, len(rooms) - 1)] if named else []
    return tuple(some)


# --------------------------------------------------------------------------- the chances made honest
def test_honest_chances_keep_their_order_and_are_less_sure():
    raw = shares(.95, .03, .01, .005, .005)
    soft = honest(raw, 3)
    assert math.isclose(sum(soft.values()), 1) and sorted(soft, key=soft.get)[::-1][:3] == [STUDY, KITCHEN, HALL]
    assert .4 < soft[STUDY] < .7 and honest(raw, 1)[STUDY] == pytest.approx(.95)
    assert honest(shares(1.0, 0, 0), 3)[KITCHEN] > 0          # a chance of nothing is never quite nothing


def test_how_soft_they_become_is_learned_from_the_walk():
    sure = shares(.97, .02, .01)
    right, wrong = [(STUDY, sure)] * 60, [(KITCHEN, sure)] * 60
    assert temper(right) == 2.2                                # always right: as sure as it may ever be
    assert temper(wrong) == 7.5                                # always wrong
    assert temper(right[:40] + wrong[:20]) in (3.0, 4.0, 5.5)
    assert temper([]) == temper(()) == 3.0
    assert temper(right[:1]) == 3.0                            # one look alone does not decide


def test_nothing_in_the_looks_can_break_it():
    odd = [(STUDY, {}), ("r999999", shares(.5, .5)), (STUDY, {STUDY: 1.0}), (KITCHEN, shares(1.0, 0.0))]
    assert temper(odd) in motion_lit.TEMPERS


# --------------------------------------------------------------------------- the rule
def test_the_likeliest_rooms_until_eighty_of_a_hundred():
    of = shares(.5, .29, .1, .07, .04)
    assert lit(of, 1, {}, ALL) == Lit("", (STUDY, KITCHEN, HALL))
    assert lit(of, 1, {}, ALL, named=STUDY) == Lit(STUDY, (KITCHEN, HALL))
    assert lit(shares(.85, .1, .02, .02, .01), 1, {}, ALL, named=STUDY) == Lit(STUDY, ())
    assert lit(shares(.5, .3, .1, .05, .05), 1, {}, ALL) == Lit("", (STUDY, KITCHEN))        # exactly 80
    assert len(lit(shares(.2, .2, .2, .2, .2), 1, {}, ALL).also) == 3                         # three at most


def test_who_is_named_is_not_decided_here():
    """``Rooms.now`` names it, by the limit of the examination. It comes first, also when the honest chances
    have another one in front, and it is never made up."""
    of = shares(.3, .4, .2, .06, .04)
    assert lit(of, 1, {}, ALL, named=STUDY) == Lit(STUDY, (KITCHEN, HALL))
    assert lit(of, 1, {}, ALL).named == ""
    assert lit(shares(.99, .01, 0, 0, 0), 1, {}, ALL) == Lit("", (STUDY,))
    assert lit(of, 1, {}, ALL, named="r999999") == lit(of, 1, {}, ALL)                        # nobody knows it


def test_three_rooms_never_light_three():
    three = (STUDY, KITCHEN, HALL)
    of = dict(zip(three, (.4, .35, .25)))
    assert lit(of, 3, {}, three) == Lit("", ())                # "Not sure in which room."
    assert lit(of, 3, {}, three, named=STUDY) == Lit(STUDY, (KITCHEN,))
    assert lit(of, 3, {}, (*three, STORE)).also == three       # in a home of four these three say something
    two = {STUDY: .6, KITCHEN: .4}
    assert lit(two, 1, {}, two) == Lit() and lit(two, 1, {}, two, named=STUDY) == Lit(STUDY)
    rng = random.Random(3)
    for _ in range(300):
        some = {r: rng.random() ** 4 + 1e-6 for r in three}
        got = lit(some, 3, {}, three, named=rng.choice(("", max(some, key=some.get))))
        assert bool(got.named) + len(got.also) < 3


def test_a_single_room_is_never_lit():
    """There the lines say where."""
    assert lit({STUDY: 1.0}, 3, {}, (STUDY,), named=STUDY) == Lit()
    assert lit({STUDY: .7, KITCHEN: .3}, 3, {KITCHEN: STUDY}, (STUDY,), named=STUDY) == Lit()
    assert lit({}, 3, {}, ALL) == Lit() == lit(shares(1.0), 3, {}, ())


# --------------------------------------------------------------------------- rooms that changed since the walk
def test_movement_in_a_deleted_room_lights_nothing():
    in_store = shares(.02, .02, .03, .9, .03)
    before = lit(in_store, 1, {}, ALL)
    assert before == Lit("", (STORE,))
    deleted = {STORE: ""}
    left = [r for r in ALL if r != STORE]
    assert lit(in_store, 1, deleted, left) == Lit("", ())
    assert lit(in_store, 3, deleted, left) == Lit("", ())
    assert lit(in_store, 1, {STORE: STORE}, ALL) == before     # brought back: it lights that room again


def test_the_share_of_nowhere_counts_but_is_not_lit():
    """Nobody else is lit in the place of the deleted room, and the others are lit as before."""
    of = shares(.45, .1, .05, .35, .05)
    left = [r for r in ALL if r != STORE]
    assert lit(of, 1, {}, ALL) == Lit("", (STUDY, STORE))
    assert lit(of, 1, {STORE: ""}, left) == Lit("", (STUDY,))
    elsewhere = shares(.55, .3, .05, .05, .05)
    assert lit(elsewhere, 1, {STORE: ""}, left) == lit(elsewhere, 1, {}, ALL) == Lit("", (STUDY, KITCHEN))
    assert lit(of, 1, {STORE: ""}, left, named=KITCHEN).named == KITCHEN


def test_joined_rooms_are_one_after_they_were_made_honest():
    """Each of the two was learned by itself, so each is made honest by itself."""
    of = {STUDY: .5, KITCHEN: .25, HALL: .25}
    into, left = {HALL: KITCHEN}, (STUDY, KITCHEN)
    soft = honest(of, 3)
    assert soft[KITCHEN] + soft[HALL] > soft[STUDY]
    assert lit(of, 3, into, (*left, STORE)).also[0] == KITCHEN
    assert honest({STUDY: .5, KITCHEN: .5}, 3)[KITCHEN] == .5  # joined before, both would be alike


def test_a_room_that_was_not_walked_may_be_lit_but_is_not_named():
    """As long as it is among ``rooms`` it is somewhere. Who counts it as nowhere leaves the plan dark."""
    of = shares(.2, .15, .05, .55, .05)
    assert lit(of, 1, {}, ALL) == Lit("", (STORE, STUDY, KITCHEN))
    assert lit(of, 1, {}, [r for r in ALL if r != STORE]) == Lit()


def test_it_is_the_rule_that_was_measured():
    """The same answers as the program with which part M has counted, on many chances of all kinds."""
    rng, seen = random.Random(11), set()
    for _ in range(4000):
        rooms = [f"r{i:06x}" for i in range(rng.randint(2, 9))]
        raw = {r: rng.random() ** rng.choice((1, 6, 30)) for r in rooms}
        whole = sum(raw.values())
        of = {r: p / whole for r, p in raw.items()}
        into = {r: rng.choice(("", rng.choice(rooms))) for r in rooms if rng.random() < .2}
        into = {r: to for r, to in into.items() if not to or to not in into}
        now = {into.get(r, r) for r in rooms} - {""}
        if len(now) < 2:
            continue                                           # there it differs on purpose: see above
        t, named = rng.choice(motion_lit.TEMPERS), rng.choice(("", rng.choice(sorted(now))))
        got = lit(of, t, into, now, named)
        assert (*filter(None, (got.named,)), *got.also) == rule(of, t, into, now, named)
        assert got.named == named or not rule(of, t, into, now, named)
        seen.add((bool(got.named), len(got.also)))
    assert {(True, 0), (True, 1), (True, 2), (False, 0), (False, 1), (False, 2), (False, 3)} == seen


# --------------------------------------------------------------------------- with a real examination
def test_the_looks_of_a_walk_and_the_chances_of_now_fit_together():
    home = Home()
    assert home.walk() == ""
    t = temper(home.rooms.proof.looks)
    assert t in motion_lit.TEMPERS
    home.stay("Kitchen", 12)
    rooms: Rooms = home.rooms
    got = lit(rooms.all_chances, t, {}, set(rooms.all_chances), rooms.now.room)
    assert got.named == "Kitchen" and len(got.also) <= 1
    home.stay("Kitchen", 3, moves=False)
    assert rooms.all_chances == {} and lit(rooms.all_chances, t, {}, ("Kitchen", "Bedroom")) == Lit()


def test_it_reads_no_file_and_knows_no_plan():
    text = Path(motion_lit.__file__).read_text(encoding="utf-8")
    names = {a.name for x in ast.walk(ast.parse(text)) if isinstance(x, ast.Import) for a in x.names} \
        | {x.module for x in ast.walk(ast.parse(text)) if isinstance(x, ast.ImportFrom)}
    assert names == {"__future__", "math", "typing"}
