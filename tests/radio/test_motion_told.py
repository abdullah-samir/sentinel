# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Watch only this room: what is told aloud, and that nothing is left out while the radar cannot tell rooms apart."""
from core.radio.motion_told import ELSEWHERE, HERE, MAYBE, QUIET, Told

K, L = "r000001", "r000002"


def goes(told, seconds, at=100.0, speaks=True):
    """``seconds``: the room that is named in each; "?": it moves, and none is named; "": nothing moves."""
    out = []
    for n, room in enumerate(seconds):
        told.second(at + n, bool(room), "" if room == "?" else room, speaks)
        out.append((told.state, told.aloud, told.begins))
    return out


def test_two_of_three_seconds_are_needed():
    out = goes(Told([K]), [K, L, L, K, "?", K])
    assert [s for s, *_ in out] == [MAYBE, ELSEWHERE, ELSEWHERE, MAYBE, MAYBE, HERE]
    assert [aloud for _, aloud, _ in out] == [False] * 5 + [True]


def test_one_telling_goes_on_over_short_gaps_and_begins_once():
    out = goes(Told([K]), [K, K, "?", "?", L, "", K, "?"] + [""] * 14 + [K, K])
    assert [n for n, (_, _, begins) in enumerate(out) if begins] == [1, 23]
    assert out[5][0] == QUIET and out[5][1] and not out[20][1]


def test_what_moves_elsewhere_is_never_told_but_what_nobody_can_place_is_when_it_is_wanted():
    assert not any(aloud for _, aloud, _ in goes(Told([K]), [L] * 5 + ["?"] * 5))
    out = goes(Told([K], maybe=True), [L] * 5 + ["?"] * 5)
    assert [aloud for _, aloud, _ in out] == [False] * 5 + [True] * 5


def test_without_a_walk_that_passed_nothing_is_left_out():
    assert all(aloud for _, aloud, _ in goes(Told([K]), ["?"] * 5, speaks=False))


def test_without_a_choice_every_movement_is_told():
    assert all(aloud for _, aloud, _ in goes(Told(), [K, "?", L]))


def test_a_hole_in_time_is_no_second():
    told = Told([K])
    told.second(100.0, True, K, True)
    told.second(200.0, True, K, True)                      # a scan lay between: that is one of three
    assert told.state == MAYBE
