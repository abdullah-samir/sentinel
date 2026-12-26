# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar, "Teach": how many people, and in which room. The rule that matters most: a number
that has not passed its examination here is never shown, and neither is one that the phones or a
moved box make doubtful. All seconds are invented."""
import json
import random

import pytest

from core.radio import motion_people as teach
from core.radio.motion_people import Nearest, School, Second, Teacher, examine, numbers, pattern
from core.radio.part_motion import TAUGHT
from tests.radio.simworlds import people, world


def seconds(n, many=60, rng=None, clear=1.0, lines=8, carried=0):
    """What so many people do to eight lines. ``clear``: 0 means that all numbers look alike."""
    rng = rng or random.Random(n)
    level = .1 + .22 * n * clear
    return [Second({f"d{i}": min(1.0, max(0.0, rng.gauss(level, .08) + (
        .5 * clear if i < n else 0))) for i in range(lines)}, carried) for _ in range(many)]


def pieces(rows, make=numbers):
    return [p for i in range(0, len(rows), 5) if (p := make(rows[i:i + 5])) is not None]


def taught(school, labels, clear=1.0, seed=1, second=None):
    rng = random.Random(seed)
    for turn in (1, 2):
        for n in labels:
            c = clear if turn == 1 or second is None else second
            school.add(n, turn, pieces(seconds(n, rng=rng, clear=c)))
    return school


# --- the examination ----------------------------------------------------------------------------
def test_a_clear_place_passes_and_the_number_comes_with_its_result():
    school = taught(School("people"), (0, 1, 2, 3))
    assert school.exam.ok and school.exam.in_ten >= 8 and school.model
    assert school.exam.words == f"right in {school.exam.in_ten} of 10 tests here"
    for n in (0, 1, 2, 3):
        school.pause()
        for i in range(3):
            school.piece(seconds(n, 5, random.Random(100 + i)))
        assert school.now == n


@pytest.mark.parametrize("seed", range(8))
def test_a_number_that_fails_its_examination_is_never_said(seed):
    school = taught(School("people"), (0, 1, 2, 3), clear=.05, seed=seed)
    assert not school.exam.ok and school.model is None
    for n in (0, 1, 2, 3) * 5:
        school.piece(seconds(n, 5))
        assert school.now is None


def test_one_bad_number_is_enough_to_fail():
    """0 and 1 are known well, but 2 and 3 are mixed up: then nothing at all is said."""
    rng, school = random.Random(2), School("people")
    for turn in (1, 2):
        for n, like in ((0, 0), (1, 1), (2, 3), (3, 3)):
            school.add(n, turn, pieces(seconds(like, rng=rng)))
    assert school.exam.right >= .7 * school.exam.of or not school.exam.ok
    assert not school.exam.ok and school.exam.worst in (2, 3) and school.model is None


def test_the_second_round_never_teaches():
    """The model is made of the first round alone, whatever the second one says."""
    school = taught(School("people"), (0, 1, 2), second=.0)
    assert not school.exam.ok
    first = {n: school.rounds[0][n] for n in (0, 1, 2)}
    assert examine(Nearest(first), first).ok                   # it would know its own examples


def test_seven_of_ten_for_every_number_and_never_rounded_up():
    class Says:
        def __init__(self, right):
            self.right = right

        def says(self, piece):
            return piece[0] if piece[1] < self.right else "wrong"
    second = {n: [[n, i] for i in range(10)] for n in (0, 1)}
    assert examine(Says(7), second).ok and not examine(Says(6), second).ok
    assert examine(Says(7), second).in_ten == 7
    assert teach.Exam(True, 79, 100).in_ten == 7
    assert not examine(Says(10), {0: second[0]}).ok            # one number alone is no question


def test_teaching_a_number_anew_needs_a_new_examination():
    school = taught(School("people"), (0, 1))
    assert school.model and school.next_turn(1) == 1
    school.add(1, 1, pieces(seconds(1, rng=random.Random(9))))
    assert school.model is None and school.next_turn(1) == 2 and school.now is None


def test_more_phones_than_people_again_and_again_ends_it():
    school = taught(School("people"), (0, 1, 2))
    for i in range(12):
        school.piece([Second(s.shares, 4) for s in seconds(1, 5, random.Random(i))])
    assert school.model is None and school.gone == "phones" and school.now is None


def test_it_says_nothing_when_the_last_pieces_do_not_agree():
    school = taught(School("people"), (0, 1, 2))
    for n in (0, 1, 2):
        school.piece(seconds(n, 5))
    assert school.now is None


def test_a_piece_with_a_hole_is_no_piece():
    rows = seconds(2, 5)
    assert numbers(rows) and numbers(rows[:3]) is None
    assert numbers([*rows[:4], Second({})]) is None
    assert pattern([Second({"a": .1, "b": .2})] * 5) is None   # nothing moves: no place either


# --- rooms -----------------------------------------------------------------------------------
def in_room(hot, rng, many=60):
    return [Second({f"d{i}": min(1.0, max(0.0, rng.gauss(.8 if i in hot else .1, .1)))
                    for i in range(6)}) for _ in range(many)]


def test_rooms_are_learned_by_which_lines_are_restless():
    rng, school, rooms = random.Random(4), School("rooms"), {"Kitchen": (0, 1), "Lab": (3, 4)}
    for turn in (1, 2):
        for room, hot in rooms.items():
            school.add(room, turn, pieces(in_room(hot, rng), pattern))
    assert school.exam.ok
    for room, hot in rooms.items():
        school.pause()
        for _ in range(3):
            school.piece(in_room(hot, rng, 5))
        assert school.now == room
    for _ in range(3):
        school.piece([Second({f"d{i}": .1 for i in range(6)})] * 5)
    assert school.now is None                                  # nothing moves


def test_what_strangers_send_is_no_part_of_a_room():
    rows = [Second({"a": .9, "b": .1, "n3": .9})] * 5
    assert set(pattern(rows)) == {"a", "b"} and pattern([Second({"n3": .9})] * 5) is None


def test_a_minute_in_which_too_little_was_heard_does_not_count():
    t = Teacher()
    t.begin("people", 1, 0.0)
    for at in range(1, 71):
        t.second(Second({}), {}, float(at))
    assert t.lesson is None and t.short and not t.taught


# --- kept, and forgotten ---------------------------------------------------------------------
STRENGTHS = {"a": -50, "b": -60, "c": -70}


def teacher(strengths=STRENGTHS):
    t = Teacher()
    taught(t.schools["people"], (0, 1, 2))
    t.strengths, t.here = dict(strengths), True
    return t


def test_the_examples_survive_a_restart_but_count_only_when_the_box_stands_there_still():
    stored = json.loads(json.dumps(teacher().written()))
    again = Teacher(stored)
    assert again.schools["people"].exam.ok and again.here is None
    for i in range(3):
        for s in seconds(2, 5, random.Random(i)):
            again.second(s, {}, float(i))
    assert again.schools["people"].now is None                 # not known yet where it stands
    assert not again.check({"a": -50}) and again.here is None  # one device proves nothing
    assert not again.check({"a": -52, "b": -58}) and again.here
    moved = Teacher(stored)
    assert moved.check({"a": -70, "b": -75, "c": -70}) and not moved.taught


@pytest.mark.parametrize("stored", [None, [], "x", {"people": 5}, {"people": [[1, 1]]}, {
    "people": [[1, 3, []], ["1", 1, [[1] * 6] * 9], [1, 1, [[float("nan")] * 6] * 9],
               [1, 1, [[1, 2]] * 9], [True, 1, [[1] * 6] * 9]], "rooms": {"a": 1},
    "strengths": {"a": "x"}}])
def test_a_file_that_is_damaged_teaches_nothing(stored):
    t = Teacher(stored)
    assert not t.taught and t.strengths == {}


@pytest.mark.parametrize("what, label, good", [
    ("people", 0, True), ("people", 9, True), ("people", 10, False), ("people", -1, False),
    ("people", True, False), ("people", 1.0, False), ("people", None, False),
    ("rooms", " Kitchen ", True), ("rooms", "", False), ("rooms", "\x07", False),
    ("rooms", 5, False),
    ("weights", 1, False), ("", None, False)])
def test_what_can_be_taught(what, label, good):
    assert (Teacher().begin(what, label, 0.0) is not None) is good


# --- with the whole radar --------------------------------------------------------------------
@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    """A flat in which 0, 1 and 2 people were taught, twice."""
    lab = world(tmp_path_factory.mktemp("taught"), "flat")
    lab.ask("motion", "on")
    lab.run(70)
    lab.steps = []
    for turn in (1, 2):
        for n in (0, 1, 2):
            people(lab, n, seed=turn)
            answer = lab.ask("motion", "teach", what="people", n=n)
            assert answer.ok and f"round {turn} of 2" in answer.words
            lab.run(5)
            lab.steps.append((lab.view("motion")["teach"], lab.watch("motion", .25)[-1]["teach"]))
            lab.run(67)
            lab.steps.append((lab.view("motion")["teach"], lab.watch("motion", .25)[-1]["teach"]))
    return lab


def test_the_steps_can_be_followed(lab):
    first, clock = lab.steps[0]
    assert (first["step"], first["what"], first["n"], first["turn"]) == ("rest", "people", 0, 1)
    assert clock == {"left": 65, "of": 70}
    after, clock = lab.steps[1]
    assert (after["step"], after["n"], after["done"], clock) == ("choose", None, [[0, 1]], None)
    assert lab.steps[2][0]["step"] == "walk" and lab.steps[-1][0]["step"] == "result"
    assert lab.steps[-1][0]["done"] == [[0, 1], [1, 1], [2, 1], [0, 2], [1, 2], [2, 2]]


def test_the_view_says_a_number_only_when_the_examination_was_passed(lab):
    v = lab.view("motion")
    exam = v["exam"]
    assert exam["of"] >= 24 and (exam["ok"] is True) == exam["say"].startswith("Passed")
    said = []
    for n in (1, 2):
        people(lab, n, seed=3)
        lab.run(8)
        for _ in range(30):
            lab.run(1)
            said.append(lab.view("motion")["people"])
    if exam["ok"]:
        assert any(said) and all(s["right"] == exam["say"][8:-1] for s in said if s)
    else:
        assert not any(said)


def test_a_model_that_failed_shows_nothing_whatever_happens(lab):
    school = lab.engine.parts["motion"].teacher.schools["people"]
    good = school.model, school.exam
    school.model, school.exam = None, teach.Exam(False, 10, 36, 2)
    people(lab, 2, seed=3)
    for _ in range(30):
        lab.run(1)
        assert lab.view("motion")["people"] is None
    v = lab.view("motion")
    said = v["exam"]["say"]
    assert not v["exam"]["ok"] and "Not passed" in said and "2 people" in said
    school.model, school.exam = good


def test_who_is_quiet_is_not_counted_as_nobody(lab):
    people(lab, 0)
    lab.run(25)
    v = lab.view("motion")
    assert v["now"] == "still" and v["people"] is None


def test_only_the_examples_are_stored_and_they_can_be_deleted(lab):
    path = lab.config.root / "data" / "state" / "radio" / f"{TAUGHT}.json"
    stored = json.loads(path.read_text())
    assert set(stored) == {"people", "rooms", "strengths"} and len(stored["people"]) == 6
    assert lab.ask("motion", "teach_forget").ok
    assert json.loads(path.read_text()) == {}
    lab.run(1)
    v = lab.view("motion")
    assert v["teach"] is None and v["exam"] is None and v["people"] is None


def test_a_lesson_ends_with_a_scan_and_can_be_stopped(lab):
    lab.ask("motion", "teach", what="rooms", room="Kitchen")
    lab.run(3)
    assert lab.view("motion")["teach"]["room"] == "Kitchen"
    assert lab.ask("motion", "teach_stop").ok
    lab.run(1)
    assert lab.view("motion")["teach"] is None
    lab.ask("motion", "teach", what="people", n=1)
    lab.scan = {"id": 1}
    lab.run(2)
    assert lab.view("motion")["teach"] is None
    assert not lab.ask("motion", "teach", what="people", n=1).ok
    lab.scan = None
    lab.run(3)
