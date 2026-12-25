# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The arithmetic of the reach test, with invented beacons and a clock of numbers."""
from __future__ import annotations

from collections import namedtuple

import pytest

from core.radio import reach_math as M
from tests.radio import simboard as sim

Said = namedtuple("Said", "ssid channel protected")
Frame = namedtuple("Frame", "at sender dbm beacon")
OURS, SECOND, TWIN, NEXT_DOOR = sim.ROUTER, sim.ROUTER_2, sim.TWIN, sim.NEIGHBOUR
LINKED = (OURS, -60)


def ear(*talk, tuned=((0.0, 6),)):
    """talk: (address, dBm, from, to[, channel]); ten beacons a second."""
    e = M.Ear(lambda b: b in (OURS, SECOND), lambda s: s == "Lab-WiFi")
    for at, channel in tuned:
        e.tune(at, channel)
    frames = []
    for who, dbm, start, end, *more in talk:
        name = "Neighbour" if who == NEXT_DOOR else "Lab-WiFi"
        frames += [Frame(start + i * .1024, who, dbm, Said(name, more[0] if more else 6, True))
                   for i in range(int((end - start) / .1024))]
    for f in sorted(frames, key=lambda f: f.at):
        e.add(f)
    return e


def spot(e, start=20.0, end=26.0):
    return M.by_adapter(e, start, end)


def test_a_spot_is_the_middle_of_its_own_beacons_only():
    r = spot(ear((OURS, -40, 0, 20), (OURS, -70, 20, 26), (OURS, -40, 26, 30)))
    assert (r["signal"], r["ap"], r["why"]) == (-70, OURS, "")


def test_the_strongest_own_access_point_counts_and_a_stranger_never():
    r = spot(ear((OURS, -80, 0, 30), (SECOND, -60, 0, 30), (TWIN, -30, 0, 30)))
    assert (r["signal"], r["ap"], r["more"]) == (-60, SECOND, 1)


def test_too_far_away_is_a_result():
    r = spot(ear((OURS, -60, 0, 8), (OURS, -88, 8, 18), (NEXT_DOOR, -80, 0, 30)))
    assert (r["signal"], r["why"]) == (None, "")


@pytest.mark.parametrize("off_for", [3, 60, 400])
def test_a_router_that_falls_silent_is_no_weak_spot(off_for):
    start = 30.0 + off_for
    e = ear((OURS, -60, 0, 30), (NEXT_DOOR, -80, 0, start + 10))
    r = spot(e, start, start + 6)
    assert (r["signal"], r["why"]) == (None, "router")


def test_everything_gone_at_once_is_a_closed_door():
    r = spot(ear((OURS, -60, 0, 18), (NEXT_DOOR, -80, 0, 18)))
    assert (r["signal"], r["why"]) == (None, "")


def test_without_neighbours_only_who_faded_before_is_far_away():
    e = ear((OURS, -60, 0, 18))
    assert spot(e)["why"] == spot(e, 60, 66)["why"] == "router"
    assert spot(ear((OURS, -60, 0, 10), (OURS, -84, 10, 18)))["why"] == ""


def test_a_few_strong_beacons_are_no_value_but_one_faint_one_is_heard():
    assert spot(ear((OURS, -60, 0, 20.4), (NEXT_DOOR, -80, 0, 30)))["why"] == "router"
    faint = spot(ear((OURS, -90, 0, 20.4), (NEXT_DOOR, -80, 0, 30)))
    assert (faint["signal"], faint["why"]) == (-90, "")


def test_silence_means_nothing_before_the_network_was_heard_once():
    assert spot(ear((NEXT_DOOR, -80, 0, 30)))["why"] == "unheard"


def test_cut_off_listening_is_no_silence():
    r = spot(ear((OURS, -88, 0, 10), tuned=((0.0, 6), (24.0, 0))))
    assert r["why"] == "cut"
    r = spot(ear((OURS, -60, 0, 24), tuned=((0.0, 6), (24.0, 0))))     # 4 s are enough
    assert (r["signal"], r["why"]) == (-60, "")


def test_the_own_connection_alone():
    assert M.by_link(LINKED, None)["signal"] == -60
    gone = None
    assert (M.by_link(gone, (4, -84))["signal"], M.by_link(gone, (4, -84))["why"]) == (None, "")
    assert M.by_link(gone, (4, -60))["why"] == "router"
    assert M.by_link(gone, (90, -84))["why"] == "offline" == M.by_link(gone, None)["why"]


def test_the_tuner_stays_searches_and_never_during_a_spot():
    e, t = ear((OURS, -60, 0, 20)), M.Tuner([6], 0.0)
    assert {t.next(e, 10 + i / 2, False) for i in range(20)} == {6}
    assert {t.next(e, 26 + i / 2, False) for i in range(13)} == set(range(1, 14))
    assert {t.next(e, 40 + i / 2, True) for i in range(13)} == {6}
    e.add(Frame(45.0, OURS, -60, Said("Lab-WiFi", 11, True)))
    assert {t.next(e, 45.5 + i / 2, False) for i in range(6)} == {6, 11} and t.seconds() == 6.0
    far, t = ear((OURS, -88, 0, 20)), M.Tuner([6], 0.0)      # it may have changed meanwhile
    assert {t.next(far, 40 + i / 2, False) for i in range(13)} == set(range(1, 14))
    assert M.Tuner([1, 6, 11], 0.0).seconds() == 9.0


def test_forged_channels_do_not_make_a_spot_longer():
    e, t = ear((OURS, -60, 0, 20)), M.Tuner([6], 0.0)
    for channel in range(1, 14):
        e.add(Frame(20.0, OURS, -60, Said("Lab-WiFi", channel, True)))
    t.next(e, 20.5, False)
    assert t.plan == (6, 13) and t.seconds() == 6.0


def walk(*levels):
    return [{"n": i + 1, "signal": v, "why": ""} for i, v in enumerate(levels)]


@pytest.mark.parametrize("levels, kind, near, to", [
    ((-50,), "few", 0, 0),
    ((-45, -60, -66), "fine", 0, 3),
    ((-45, -60, -78), "fair", 0, 3),
    ((-72, -80, -85), "nowhere", 0, 3),
    ((-45, -62, -79), "fall", 2, 3),
    ((-45, -62, None), "fall", 2, 3),
    ((-40, -80, -82), "gap", 0, 3),                          # one beside the router helps nobody
    ((-40, -42, -84), "gap", 0, 3),                          # both in the router's room
    ((-45, -70, -79, -90), "fall", 2, 4),                    # 9 dB are no fall yet
    ((-51, -60, -72, -80, -84, -64, -51), "fall", 6, 5),     # back again: both ways count
])
def test_one_piece_of_advice(levels, kind, near, to):
    a = M.advice(walk(*levels))
    assert (a["kind"], a["from"], a["to"]) == (kind, near, to)


def test_the_other_weak_spots_are_named_too():
    assert M.advice(walk(-45, -62, -84, -80, -60, None))["also"] == [3, 4]


def test_spots_that_were_not_measured_say_nothing():
    s = walk(-45, -62, None, -60)
    s[2]["why"] = "router"
    assert M.advice(s)["kind"] == "fine"


def test_a_long_walk_among_many_neighbours_stays_small_and_quick():
    e = M.Ear(lambda b: b == OURS, lambda s: s == "Lab-WiFi")
    for i in range(60000):
        name = Said("Lab-WiFi" if i % 2 else "x", 6, True)
        e.add(Frame(i * .02, f"02:00:00:01:00:{i % 200:02X}", -80, name))
        if i % 5 == 0:
            e.add(Frame(i * .02, OURS, -60, Said("Lab-WiFi", 6, True)))
    assert len(e._others) <= 181 and len(e._namesakes) <= 200 and len(e._mine) <= 1000
