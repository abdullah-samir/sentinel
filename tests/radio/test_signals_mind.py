# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The answer of the signal chain: the lowest number of people that explains what was found, limits
that rise by themselves where a line is restless in calm air, and wishes for more waves."""
import numpy as np
import pytest

from core.radio.signals import mind as M
from core.radio.signals.front import Stream
from core.radio.signals.movers import directions


def stream(key, rate=10.0, good=.9):
    return Stream(key, "d", 0.0, np.zeros(0), np.zeros((0, 104)), rate, 0.0, 1.0, -55.0, good, (),
                  np.ones(52, complex), np.eye(104), None)


def lines(*keys, **more):
    return {k: stream(k, **more) for k in keys}


def moves(*groups, sure=.99, chance=1e-9, least=None):
    return M.Movement({k: M.Moving(40, sure, chance) for g in groups for k in g},
                      len(groups) if least is None else least, sure, [list(g) for g in groups])


def breath(*keys, rate=15.0):
    return M.Breath(rate, .97, list(keys), [0.0] * 5, 1e-6)


CALM = M.Movement()


def test_nothing_found_is_nobody_counted():
    said = M.Mind().put(1.0, lines("d1", "router"), CALM, [])
    assert (said["least"], said["why"]) == (0, "")
    assert {a["rate"] for a in said["ask"]} == {M.CLOSER}          # somebody may breathe there
    assert said["lines"]["d1"] == {"move": 0, "sure": 0, "speed": None, "machine": False,
                                   "learned": 1.0, "good": .9, "rate": 10.0}


def test_who_gets_up_is_not_two_people():
    """His breath is still in the last minute when he begins to walk."""
    mind, all_ = M.Mind(), lines("d1", "d2")
    assert mind.put(0, all_, CALM, [breath("d1")])["least"] == 1
    for now in np.arange(1, 9, .5):
        assert mind.put(now, all_, moves(["d1", "d2"]), [breath("d1")])["least"] == 1


class Slow:
    """Two minutes of a line, eight slots a second: noise, and a breath until ``gone``."""

    def __init__(self, way, hz=.25, much=1.5, gone=1e9):
        self.way, self.hz, self.much, self.gone = way, hz, much, gone

    def last(self, now, seconds):
        t = now - seconds + (np.arange(int(8 * seconds)) + .5) / 8
        x = np.random.default_rng(int(now * 2)).standard_normal((len(t), 104))
        x += (self.much * np.sin(2 * np.pi * self.hz * t) * (t < self.gone))[:, None] * self.way
        return t, x, np.ones(len(t), int)


def two_lines(**breath_of):
    """d1 where somebody walks, d2 where somebody sits."""
    all_ = lines("d1", "d2")
    way = directions(all_["d2"].still, all_["d2"]._back)[:, 1]
    all_["d1"]._slow, all_["d2"]._slow = Slow(way, much=0), Slow(way, **breath_of)
    return all_


def walks(speed="walk", *more):
    said = moves(["d1"], *more)
    said.lines["d1"].speed = speed
    return said


def beside(all_, movement=walks, before=15.0, seconds=30, moment=False):
    """Somebody breathes (``before``: his rate in calm, None: he was not found then), and after
    five seconds something moves on the other line."""
    mind, said = M.Mind(), []
    if moment:                             # something moved shortly before that
        mind.put(-10.0, all_, walks(), [])
    for now in np.arange(0, seconds, .5):
        for s in all_.values():
            s.now = now
        if now < 5:
            mind.put(now, all_, CALM, [breath("d2", rate=before)] if before else [])
        else:
            said.append(mind.put(now, all_, movement(), [breath("d2")]))
    return said


def test_one_walks_and_another_one_keeps_still_elsewhere():
    said = beside(two_lines())
    assert not any(a["least"] > 1 for a in said[:2 * int(M.APART_S)])
    assert (said[-1]["least"], said[-1]["why"]) == (2, "move+still")


@pytest.mark.parametrize("what", ["he left", "a curtain", "a machine",
                                  "the breath is on a line that moves",
                                  "he paces, and nobody was there before", "another rate before",
                                  "it was found only while he rested a moment"])
def test_one_person_is_never_made_two_by_what_was_or_by_what_only_hangs_there(what):
    def movement():
        said = walks("slow" if what == "a curtain" else "walk")
        if what == "a machine":
            said.lines["d2"] = M.Moving(0, 0, 1.0, None, True)
        if what.startswith("the breath"):
            said.lines["d2"] = M.Moving(20, .9, 1e-7)
        return said
    before = {"he paces, and nobody was there before": None, "another rate before": 20.0}
    said = beside(two_lines(gone=5.0 if what == "he left" else 1e9), movement,
                  before.get(what, 15.0), 45, what.startswith("it was found only"))
    assert all(a["least"] == 1 for a in said)


def test_the_swing_of_a_machine_is_nobody():
    turning = M.Movement({"d2": M.Moving(0, 0, 1.0, None, True)})
    for best_on, least in (["d2", "d1"], 0), (["d1", "d2"], 1):
        said = M.Mind().put(1, lines("d1", "d2"), turning, [breath(*best_on)])
        assert said["least"] == least and len(said["still"]) == least


@pytest.mark.parametrize("rate,least", [(12.0, 0), (24.1, 0), (13.0, 1), (17.0, 1)])
def test_a_multiple_of_a_machines_pace_is_nobody(rate, least):
    turning = M.Movement({"d2": M.Moving(0, 0, 1.0, None, True, 10.0)})
    said = M.Mind().put(1, lines("d1", "d2", "d3"), turning, [breath("d1", "d3", rate=rate)])
    assert said["least"] == least


def test_a_swing_that_goes_on_stands_out_and_noise_does_not():
    all_ = two_lines(much=1.3)
    all_["d1"].now = all_["d2"].now = 50.0
    assert M.goes_on(all_["d2"], .25, 16) > 5 and M.goes_on(all_["d2"], .4, 16) < 3
    z = []
    for now in range(200):
        all_["d1"].now = float(now)
        z.append(M.goes_on(all_["d1"], .25, 16))
    assert np.mean(np.array(z) > 2.33) < .03 and abs(np.mean(z)) < .25


def test_a_breath_that_begins_with_a_movement_is_the_walkers_and_not_told():
    """Who paces up and down sways the lines around him as evenly as a chest does."""
    mind, all_ = M.Mind(), lines("d1", "d2")
    for now in range(0, 20):
        said = mind.put(float(now), all_, moves(["d1"]), [breath("d2", rate=9)])
        assert not said["still"] and said["least"] == 1
        assert now < 1 or {"line": "d2", "rate": M.CLOSER} in said["ask"]    # but looked at
    assert not mind.put(50.0, all_, CALM, [breath("d2", rate=9)])["still"]
    assert mind.put(70.0, all_, CALM, [breath("d2", rate=9)])["still"]


def test_who_was_found_in_calm_is_told_while_somebody_else_moves():
    mind, all_ = M.Mind(), lines("d1", "d2")
    for now in range(0, 60, 5):
        mind.put(float(now), all_, CALM, [breath("d2")])
    assert mind.put(61.0, all_, moves(["d1"]), [breath("d2")])["still"]


def test_two_breaths_are_two_and_movers_count_as_they_are_told():
    all_ = lines("d1", "d2", "d3")
    assert M.Mind().put(1, all_, CALM, [breath("d1"), breath("d2", rate=20)])["least"] == 2
    said = M.Mind().put(1, all_, moves(["d1"], ["d2", "d3"]), [])
    assert said["least"] == said["movers"]["least"] == 2


# --- limits that set themselves ---------------------------------------------------------
def test_chances_that_keep_their_word_are_left_as_they_are():
    r, watch = np.random.default_rng(1), M.Watch()
    for p in r.random(M.PIECE * 30):
        watch.add(float(p))
    assert watch.keeps > .85 and watch.fair(1e-9) < 1e-7


def test_a_restless_line_needs_more_until_it_is_believed():
    r, mind, all_ = np.random.default_rng(2), M.Mind(), lines("d1")
    for i, p in enumerate(r.random(M.PIECE * 12)):
        mind.put(i / 2, all_, M.Movement({"d1": M.Moving(0, 0, float(p) ** 4)}), [])
    assert mind.watches["d1"].keeps == pytest.approx(.25, abs=.07)
    said = mind.put(1e4, all_, moves(["d1"], chance=1e-12), [])
    assert said["least"] == 0 and not said["movers"]["groups"] and said["lines"]["d1"]["sure"] < .5
    assert mind.put(1e4, all_, moves(["d1"], chance=1e-60), [])["least"] == 1


def test_somebody_who_is_there_most_of_the_hour_does_not_make_it_blind():
    r, watch = np.random.default_rng(3), M.Watch()
    for piece in range(60):
        for p in r.random(M.PIECE):
            watch.add(float(p) if piece % 3 == 0 else 1e-40)
    assert watch.keeps > .8


# --- more waves -------------------------------------------------------------------------
def test_it_asks_for_more_waves_where_something_goes_on_and_not_for_ever():
    mind, all_ = M.Mind(), lines("d1", "d2", "d3", "d4", "d5")
    said = mind.put(10, all_, moves(["d1", "d2", "d3", "d4"]), [breath("d5")])
    assert len([a for a in said["ask"] if a["rate"] == M.BEAM]) == M.BEAMS
    assert {"line": "d5", "rate": M.CLOSER} in said["ask"]
    assert mind.put(12, all_, CALM, [])["ask"] and not mind.put(16, all_, CALM, [])["ask"]


def test_while_nothing_moves_the_best_lines_are_listened_to_in_turns():
    mind, names, heard = M.Mind(), [f"d{i}" for i in range(8)], set()
    for now in np.arange(0, 480, 2.0):
        asked = mind.put(now, lines(*names), CALM, [])["ask"]
        assert all(a["rate"] == M.CLOSER for a in asked) and len(asked) <= 2 * M.LISTEN
        heard |= {a["line"] for a in asked}
    assert heard == set(names)
    asked = mind.put(481, lines(*names), moves(["d1"]), [])["ask"]
    assert {"line": "d1", "rate": M.BEAM} in asked


def test_it_asks_for_more_waves_until_it_knows_the_noise():
    all_ = lines(*(f"d{i}" for i in range(8)))
    for s in all_.values():
        s.learned = .5
    all_["d7"].good = 1.0
    ask = M.Mind().put(1, all_, CALM, [])["ask"]
    assert len(ask) == M.LEARN and {"line": "d7", "rate": M.CLOSER} in ask


def test_a_part_that_stumbles_does_not_take_the_others_with_it():
    class Bad:
        def look(self, *_):
            raise ValueError("no")
    chain = M.Chain()
    chain.movers = chain.still = Bad()
    chain.who({"d1": {"kind": "fixed"}, "d2": None})
    chain.who("nonsense")
    said = chain.look([], 1.0)
    assert said["least"] == 0 and said["lines"] == {} and chain.lines == {"d1": {"kind": "fixed"}}


def test_a_board_that_begins_again_leaves_no_moments_of_its_old_clock():
    chain = M.Chain()
    chain.who({"d1": {"kind": "fixed"}})
    chain.look([], 9000.0)
    chain.mind._last, chain.whose._due, old = 9000.0, 9001.0, chain.front    # it moved just now
    chain.look([], 8998.0)
    assert chain.front is old                              # only a wave that came late
    chain.look([], 3.0)
    assert chain.front is not old and chain.mind._last < 0 and chain.whose._due < 9
    assert chain.lines == {"d1": {"kind": "fixed"}}
