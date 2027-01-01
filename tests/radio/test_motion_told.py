# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Watch only this room: what is told aloud, and that nothing is left out while the radar cannot tell the rooms apart.
The rooms are invented."""
import pytest

from core.radio import motion_room_words as words
from core.radio.motion_told import AGAIN_S, ALL, ELSEWHERE, HERE, LIKELY, QUIET, UNSURE, Told

K, L, S = "r000001", "r000002", "r000003"          # Kitchen, Living room, Study


def goes(told, seconds, at=100.0, speaks=True):
    """``seconds``: what is lit in each: "" nothing moves, "?" it moves and nothing is lit, "K" the kitchen is named,
    "K+S" and the study is lit beside it, "+S" the study is lit and none is named."""
    ids, out = {"K": K, "L": L, "S": S, "?": "", "": ""}, []
    for n, said in enumerate(seconds):
        named, *also = said.split("+")
        told.second(at + n, bool(said), ids[named], [ids[x] for x in also], speaks)
        out.append(told.state)
    return out


def test_a_room_is_told_when_it_was_named_in_two_of_three_seconds():
    assert goes(Told([K]), ["K", "L", "L", "K", "?", "K"]) == [UNSURE, ELSEWHERE, ELSEWHERE, UNSURE, UNSURE, HERE]


def test_after_that_one_second_is_enough_for_ten_seconds():
    told = Told([K])
    assert goes(told, ["K", "K", "L", "L", "L", "K", "L"]) == [UNSURE, HERE, LIKELY, ELSEWHERE, ELSEWHERE, HERE, ELSEWHERE]
    assert told.room == ""
    late = ["K", "K", *["L"] * int(AGAIN_S), "K"]          # the last pair was named eleven seconds ago
    assert goes(Told([K]), late)[-1] == UNSURE and goes(Told([K]), late[:-2] + ["K"])[-1] == HERE


def test_a_second_in_which_the_room_is_not_named_is_never_told_as_movement_in_it():
    """When the word stood for ten seconds whatever came, somebody was there in only a third of them."""
    out = goes(Told([K]), ["K", "K", "K+S", "S+K", "+K", "?", "L", "", "K"])
    assert out == [UNSURE, HERE, HERE, LIKELY, LIKELY, LIKELY, ELSEWHERE, QUIET, HERE]


def test_a_room_that_is_only_lit_is_likely():
    told = Told([K, S])
    assert goes(told, ["+K", "L+K", "L+S"]) == [UNSURE, LIKELY, LIKELY]
    assert told.maybe == (S, K) and not told.aloud         # the newest first
    aloud = Told([K, S], likely=True)
    goes(aloud, ["+K", "L+K", "L+S"])
    assert aloud.aloud


def test_elsewhere_also_when_no_room_is_named_but_others_are_lit():
    """He is really elsewhere then in more than 90 of 100 seconds."""
    assert goes(Told([K]), ["+L+S", "L", "?", "L+K", "L"]) == [ELSEWHERE, ELSEWHERE, UNSURE, UNSURE, ELSEWHERE]


def test_nothing_is_left_out_while_the_radar_cannot_tell_the_rooms_apart():
    told = Told([K])
    assert goes(told, ["?", "L", "K"], speaks=False) == [ALL] * 3 and told.aloud
    assert goes(told, [""], speaks=False) == [QUIET] and not told.aloud


def test_without_a_choice_every_movement_is_told():
    told = Told()
    for said in (["K", "K"], ["?"], ["L"]):
        goes(told, said)
        assert told.aloud and told.rooms == ()
    goes(told, [""])
    assert not told.aloud


def test_a_hole_in_time_is_no_second():
    told = Told([K])
    told.second(100.0, True, K, (), True)
    told.second(200.0, True, K, (), True)                  # a scan lay between: that is one of three
    assert told.state == UNSURE
    told.second(150.0, True, K, (), True)                  # a clock that goes back
    assert told.state == UNSURE


def test_a_new_choice_counts_as_if_it_had_been_made_before():
    was = Told()
    goes(was, ["K", "K", "K", "S", "K"])
    assert Told([K], before=was).state == HERE and Told([S], before=was).state == ELSEWHERE
    assert Told([L], before=was).state == ELSEWHERE and Told([K]).state == QUIET


# --------------------------------------------------------------------------- the words of it
@pytest.mark.parametrize("state, more, word, small", [
    (HERE, {"room": "Study"}, "Movement in Study", ""),
    (LIKELY, {"maybe": ["Study"], "likely": True}, "Movement, perhaps in Study", ""),
    (LIKELY, {"maybe": ["Study"]}, "Movement", "Not sure in which room. It may be Study."),
    (LIKELY, {"maybe": ["Study", "Hall"]}, "Movement", "Not sure in which room. It may be Study or Hall."),
    (LIKELY, {"maybe": ["Study"], "named": "Kitchen", "also": ["Study", "Hall"]}, "Movement", "Kitchen, likely. Or Study or Hall."),      # as the plan shows it
    (ELSEWHERE, {"named": "Kitchen", "also": ["Hall"]}, "Movement elsewhere", "Kitchen, likely"),
    (ELSEWHERE, {"also": ["Kitchen", "Hall"]}, "Movement elsewhere", "Not sure: Kitchen or Hall."),
    (UNSURE, {}, "Movement", "It cannot say in which room."),
    (ALL, {}, "Movement now", "It cannot tell your rooms apart yet, so every movement is told."),
    (QUIET, {}, "Quiet", "")])
def test_the_words(state, more, word, small):
    args = {"room": "", "maybe": [], "named": "", "also": [], "likely": False, **more}
    assert words.told(state, **args) == (word, small)


def test_a_watched_room_is_never_called_quiet():
    """In many of the seconds in which somebody is there the box does not name the room."""
    for state in (HERE, LIKELY, ELSEWHERE, UNSURE, ALL, QUIET):
        word, small = words.told(state, "Study", ["Study"], "Hall", ["Attic"], True)
        assert "quiet in" not in f"{word} {small}".lower()
