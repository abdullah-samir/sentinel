# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How the box stands to a room: one word, one sentence and what would help. Numbers go in; the rooms are invented."""
import pytest

from core.radio import motion_room_state as states, motion_room_words as words
from core.radio.motion_room_state import Walked

GOOD = Walked((38, 45), (17, 20), (17, 19))


def state(room="Study", box=False, things=1, ear=False, near=2, walked=None, walk=False, none=words.NOT_KNOWN, **more):
    return states.state(room, box, things, ear, near, walked, "" if walk else none, **more)


# --------------------------------------------------------------------------- before a walk
@pytest.mark.parametrize("near, word, say", [
    (1, "well", "Not tested yet. Movement here is probably noticed."),
    (3, "hardly", "Not tested yet. Movement here is probably often missed."),
    (2, "unknown", "Not known. Walk through the rooms once."),
    (None, "unknown", "Not known. Walk through the rooms once.")])
def test_before_a_walk_it_says_that_it_only_guesses(near, word, say):
    s = state(near=near)
    assert (s.word, s.say, s.help) == (word, say, "")


def test_the_walk_of_another_place_says_nothing_here():
    assert state(near=2, none=words.OTHER_PLACE).say == "Not known here. The walk was made from another place."
    assert state(near=1, none=words.OTHER_PLACE).word == "well"


def test_while_the_walk_is_read_nothing_is_guessed():
    for near in (1, 2, 3, None):
        assert state(near=near, none=words.ONE_MOMENT) == ("unknown", "One moment.", "", "")
    assert state(box=True, none=words.ONE_MOMENT).say == "The box stands here."


def test_the_room_of_the_box():
    assert state(box=True, near=3) == ("here", "The box stands here.", "", "")
    s = state(box=True, walked=GOOD, walk=True)
    assert (s.word, s.say) == ("here", "The box stands here. Noticed in 38 of 45 seconds on your walk.")
    assert state(box=True, walk=True).say == "The box stands here. Not on your walk, so it is never named."


# --------------------------------------------------------------------------- after one
@pytest.mark.parametrize("seen, word", [((36, 45), "well"), ((35, 45), "weakly"), ((18, 45), "weakly"),
                                        ((17, 45), "hardly"), ((0, 45), "hardly")])
def test_the_word_is_what_the_walk_has_shown(seen, word):
    s = state(near=1, walked=Walked(seen, (20, 20), (20, 20)), walk=True)
    assert s.word == word and s.say == f"Noticed in {seen[0]} of 45 seconds on your walk."


@pytest.mark.parametrize("apart, told, grade", [
    ((12, 20), (12, 20), "well"), ((12, 20), (12, 21), "weakly"), ((7, 20), (7, 7), "weakly"),
    ((20, 20), (20, 60), "not"),                           # always naming one room finds it in every look
    ((6, 20), (6, 6), "not"), ((0, 20), None, "not"), ((12, 20), None, "well")])
def test_a_room_is_told_apart_as_well_as_the_worse_of_its_two_shares(apart, told, grade):
    s = state(walked=Walked((45, 45), apart, told), walk=True)
    assert s.apart == grade
    assert ("It could hardly tell it from the other rooms." in s.say) is (grade == "not")


def test_a_room_that_was_not_on_the_walk():
    s = state(near=1, walk=True)
    assert (s.word, s.say, s.help) == ("not walked", "Not on your walk, so it is never named.", "")


def test_a_room_in_which_hardly_anything_was_noticed_is_never_named():
    s = state(walked=Walked((3, 45)), walk=True)
    assert s.word == "hardly" and s.apart == "" and s.help == "An extra ear in Study would help most."
    assert s.say == "Noticed in 3 of 45 seconds on your walk. That was too little, so it is never named."


def test_an_old_walk_did_not_count_the_seconds():
    s = state(walked=Walked(None, (17, 20), (17, 19)), walk=True)
    assert s.word == "unknown" and s.say.startswith("It was on your walk.")


# --------------------------------------------------------------------------- what would help
def test_only_one_thing_is_said_to_help_and_only_where_something_is_missing():
    weak = Walked((20, 45), (17, 20), (17, 19))
    assert state(walked=GOOD, walk=True).help == ""
    assert state(walked=weak, walk=True, things=0).help == \
        "A device that stands in Study and is always on would help."
    assert state(walked=weak, walk=True).help == "An extra ear in Study would help most."
    assert state(walked=GOOD._replace(told=(17, 40)), walk=True).help == "An extra ear in Study would help most."
    assert state(walked=weak, walk=True, ear=True, visits=8).help == "Walk through the rooms once more."
    assert state(walked=weak, walk=True, ear=True, visits=30).help == ""


def test_the_only_room_gets_no_grade():
    assert states.single(True) == ("here", "The box stands here.", "", "") and states.single(False).word == "unknown"
    assert states.single(False).say == ""


def test_what_the_page_gets():
    s = state(walked=GOOD, walk=True)
    assert states.shown(s, GOOD) == {"word": "well", "say": s.say, "help": "", "seen": [38, 45],
                                     "apart": [17, 20, "well"], "walk": True}
    assert states.shown(state(), None) == {"word": "unknown", "say": "Not known. Walk through the rooms once.",
                                           "help": "", "seen": None, "apart": None, "walk": False}


# --------------------------------------------------------------------------- the figures of the watched rooms
def test_how_often_a_room_was_named_on_the_walk():
    looks = [("a", {"a": .9, "b": .1}), ("a", {"a": .6, "b": .4}), ("a", {"a": .2, "b": .8}),
             ("b", {"a": .9, "b": .1}), ("b", {"a": .3, "b": .7}), ("b", {"a": .1, "b": .9})]
    walked = {"a", "b"}
    assert states.on_walk(looks, .7, {}, walked, ["a"]) == ((1, 3), (1, 3))      # .6 is not enough to name it
    assert states.on_walk(looks, .7, {}, walked, ["a", "b"]) == ((5, 6), (0, 0))
    assert states.on_walk(looks, None, {}, walked, ["a"]) is None and states.on_walk(looks, .7, {}, walked, []) is None
    assert states.on_walk(looks, .7, {}, {"b"}, ["a"]) == ((0, 3), (0, 3))       # it was not walked: never named


def test_the_figures_are_those_of_this_home_and_say_that_life_is_harder():
    assert words.on_the_walk((11, 20), (4, 20)) == "On your walk: 11 of 20 looks there, 4 of 20 elsewhere. " \
        "Daily life is harder: two thirds of that there, more elsewhere (invented flats)."


def test_joined_and_deleted_rooms_count_as_what_they_are_now():
    looks = [("a", {"a": .4, "b": .4, "c": .2}), ("c", {"a": .3, "b": .3, "c": .4}), ("b", {"a": .1, "b": .1, "c": .8})]
    into = {"a": "a", "b": "a", "c": "c"}
    assert states.on_walk(looks, .7, into, {"a", "c"}, ["a"]) == ((1, 2), (0, 1))
    gone = {"a": "a", "b": "b", "c": ""}
    assert states.on_walk(looks, .4, gone, {"a", "b", ""}, ["a"]) == ((1, 1), (0, 1))    # looks in it are not asked for
