# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The live picture of 5 GHz: a stick goes from channel to channel, and from the frames comes how
much of the time each channel is used, and how wide. All frames are invented."""
from dataclasses import replace

import pytest

from core.radio import air_five
from core.radio.air_five import Picture, columns, order, piece
from core.radio.known import Known, Point
from tests.radio import simboard as sim
from tests.radio.air_five_world import CHANNELS, STRANGER, World
from tests.radio.helpers import devices, home
from tests.radio.simfar import HIGH


def known():
    run = {"id": "run-1", "at": 0, "end": 1}
    return Known(tuple(devices()), run, run, ready=True)


def own(channel=36):
    here = home()
    return replace(here, points={**here.points, HIGH: Point(HIGH, sim.OWN_NAME, channel, "router")})


def heard(world, seconds=14.0, wanted=(36,)):
    rounds = world.rounds(known(), own(), wanted)
    return rounds, world.run(rounds, seconds)


def by_channel(visits):
    return {c.channel: c for c in columns(visits)}


# --------------------------------------------------------------------------- where it goes
def test_a_round_meets_every_channel_and_the_own_one_again_and_again():
    one = order(CHANNELS, {36})
    assert set(one) == set(CHANNELS) and all(one.count(c) == 1 for c in CHANNELS if c != 36)
    assert one.count(36) == 8 and one[0] == 36
    assert order(CHANNELS, ()) == list(CHANNELS)
    assert order((36,), {36}) == [36] and order((), {36}) == []
    two = order(CHANNELS, {36, 149})                   # two radios of the own network take turns
    assert abs(two.count(36) - two.count(149)) <= 1


def test_a_round_takes_about_ten_seconds():
    _, visits = heard(World().network(), 25)
    begins = [next(v.began for v in visits if v.round == n) for n in (0, 1, 2)]
    assert 8 < begins[1] - begins[0] < 11.5 and 8 < begins[2] - begins[1] < 11.5
    assert all(.2 <= v.seconds <= .35 for v in visits)


def test_it_listens_as_wide_as_the_adapter_can_and_less_where_that_is_refused():
    world = World(refused={(36, 80), (40, 80)}).network()
    tuned = []
    tune = world.tune
    world.tune = lambda c, w: tuned.append((c, w, tune(c, w))) or tuned[-1][2]
    heard(world, 22)
    assert (44, 80, True) in tuned
    # where 80 was refused, 40 is tried, and 80 not again
    assert tuned.count((36, 80, False)) == 1 and (36, 40, True) in tuned
    assert not any(ok for c, w, ok in tuned if (c, w) == (40, 80))


def test_an_adapter_that_goes_nowhere_or_hears_nothing_at_all_says_so():
    world = World(refused={(c, w) for c in CHANNELS for w in (20, 40, 80)})
    with pytest.raises(RuntimeError, match="any channel"):
        heard(world)
    with pytest.raises(RuntimeError, match="hears nothing"):
        heard(World(), 40)


# --------------------------------------------------------------------------- how much, how wide
@pytest.mark.parametrize("width, channels", [
    (20, [40]), (40, [36, 40]), (80, [36, 40, 44, 48])])
def test_a_frame_fills_the_channels_that_it_is_wide(width, channels):
    world = World().network().sends(40, width, .4)
    _, visits = heard(world, 22)
    there = by_channel(visits)
    for c in CHANNELS:
        share = there[c].shares[air_five.WIDTHS.index(width)]
        assert share == pytest.approx(.4, abs=.06) if c in channels else share < .02, c


def test_what_is_wide_is_not_counted_twice():
    """Two devices share 80 MHz: together 60 of 100 on each of its four channels, not 240."""
    world = World().network().sends(36, 80, .3).sends(36, 80, .3, sim.LAMP)
    _, visits = heard(world, 22)
    assert by_channel(visits)[44].busy == pytest.approx(.6, abs=.08)


def test_never_more_than_all_of_the_time():
    world = World().sends(36, 80, .9, until=108).sends(36, 20, .9, since=108)
    _, visits = heard(world, 22)
    assert all(c.busy <= 1.0 + 1e-9 for c in columns(visits))


def test_what_the_adapter_cannot_read_is_said_and_not_guessed():
    world = World(antennas=1).network().sends(36, 80, .5, streams=2)
    _, visits = heard(world, 14)
    at = by_channel(visits)[36]
    assert at.more and at.busy < .05
    calm = by_channel(heard(World().network().sends(36, 80, .5), 14)[1])[36]
    assert not calm.more and calm.busy > .4


def test_frames_from_before_the_change_of_the_channel_do_not_count_on_the_new_one():
    """They wait in the pipe while the adapter moves: their own clock says where they belong."""
    world = World(delay=.2).sends(36, 20, .8)
    _, visits = heard(world, 14)
    assert all(c.busy == 0 for c in columns(visits) if c.channel != 36)
    assert by_channel(visits)[36].busy == pytest.approx(.8, abs=.12)


def test_a_flood_costs_no_more_than_its_first_frames():
    world = World().network()
    rounds = world.rounds(known(), own(), (36,))
    rounds.turn()
    packet = next(p for p, _ in world.sends(36, 20, .3)._air(100, 100.05))
    for i in range(3 * air_five.MOST):
        at = world.now + i * 2e-5
        rounds.raw(packet, at, len(packet), world.day + at)
    visit = rounds._visits[-1]
    assert visit.frames == air_five.MOST and visit.seconds < .07


# --------------------------------------------------------------------------- who
def test_own_devices_have_names_and_all_others_are_a_number():
    world = World().network().network(STRANGER, 149, "Next door", 80) \
        .sends(36, 80, .3).sends(149, 80, .2, STRANGER, to="02:00:00:00:77:02")
    rounds, visits = heard(world, 14)
    picture = Picture()
    picture.add(visits)
    who = picture.who(rounds.senders, {36})
    assert [(w["name"], w["channel"]) for w in who if w["share"] > .05] == [("Sam's phone", 36)]
    assert who[0]["share"] == pytest.approx(.3, abs=.05) and who[0]["width"] == 80
    assert "Next door" not in repr(picture.networks()) and STRANGER not in repr(rounds.senders)
    assert picture.networks()[36] == {"own": [sim.OWN_NAME], "others": 0, "width": 80}
    assert picture.networks()[149] == {"own": [], "others": 1, "width": 80}


def test_the_channel_of_the_own_network_is_found_by_its_address_not_by_its_name():
    world = World().network(HIGH, 149).network(STRANGER, 44, sim.OWN_NAME)
    rounds, _ = heard(world, 14, wanted=())
    assert rounds.own == {149}


# --------------------------------------------------------------------------- the picture
def test_the_picture_forgets_and_keeps_a_row_for_each_round():
    world = World().network().sends(36, 80, .5, until=115)
    rounds, picture = world.rounds(known(), own(), (36,)), Picture()
    for _ in range(9):
        picture.add(world.run(rounds, 8))
    assert max(c.busy for c in picture.columns()) < .05
    busy = [next(c for c in row if c.channel == 40).busy for _, row in picture.rows]
    assert len(busy) >= 5 and busy[-1] > .3 and busy[0] == 0
    assert [n for n, _ in picture.rows] == sorted((n for n, _ in picture.rows), reverse=True)


def test_pieces():
    assert piece(36, 160) == piece(64, 160) != piece(100, 160) and piece(144, 160) == 144
    assert piece(36, 80) == piece(48, 80) != piece(52, 80) and piece(165, 20) == 165
