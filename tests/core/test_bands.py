# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/bands.py: the channels of both bands."""
from __future__ import annotations

import pytest

from core import bands, esp_link

FIVE = (32, 36, 40, 44, 48, 52, 56, 60, 64, 68, 96, 100, 104, 108, 112, 116, 120, 124, 128, 132,
        136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177)


def test_every_channel_there_and_back():
    assert bands.on("2.4") == tuple(range(1, 15)) and bands.on("5") == FIVE and bands.on("6") == ()
    for c in (*bands.on("2.4"), *bands.on("5")):
        assert bands.valid(c) and bands.channel(bands.mhz(c)) == c
        assert bands.band(c) == bands.band(frequency=bands.mhz(c)) == ("2.4" if c < 15 else "5")
    assert (bands.mhz(1), bands.mhz(13), bands.mhz(14), bands.mhz(36), bands.mhz(149)) == (
        2412, 2472, 2484, 5180, 5745)


def test_the_boards_own_table_says_the_same_on_two_point_four():
    assert [bands.mhz(c) for c in range(1, 15)] == [esp_link.wifi_center(c) for c in range(1, 15)]
    assert [esp_link.wifi_channel(bands.mhz(c)) for c in FIVE] == [None] * len(FIVE)


@pytest.mark.parametrize("wrong", [None, 0, 15, 34, 38, 42, 148, 178, -1, 36.0, "36", True, [36], {}])
def test_what_is_no_channel(wrong):
    assert not bands.valid(wrong) and bands.mhz(wrong) is None and bands.band(wrong) is None
    assert not bands.radar(wrong)
    assert bands.words(wrong) == "an unknown channel"


@pytest.mark.parametrize("f, c, b", [
    (2437, 6, "2.4"), ("2437", 6, "2.4"), (5180.2, 36, "5"), (2440, None, "2.4"), (5210, None, "5"),
    (5955, None, "6"), (6115, None, "6"), (900, None, None), (None, None, None), ("x", None, None),
    (float("nan"), None, None), (float("inf"), None, None), (5910, None, None)])
def test_frequencies(f, c, b):
    assert bands.channel(f) == c and bands.band(frequency=f) == b


def test_six_gigahertz_is_never_mixed_up_with_the_others():
    # 6 GHz counts from 1 again: its channels 1, 5, 37 lie at 5955, 5975, 6135 MHz.
    assert [bands.channel(f) for f in range(5945, 7126, 5)] == [None] * 237
    assert bands.short(frequency=6135) == "37 (6 GHz)"


def test_by_band():
    assert bands.split([149, 6, 36, 6, None, 99, 1]) == {"2.4": [1, 6], "5": [36, 149]}
    assert bands.split([]) == {"2.4": [], "5": []}


def test_channels_that_belong_to_radar_first():
    assert [c for c in FIVE if bands.radar(c)] == [52, 56, 60, 64, 68, 96, *range(100, 145, 4)]
    assert not any(map(bands.radar, (1, 13, 36, 48, 149, 165)))


@pytest.mark.parametrize("c, forty, eighty", [
    (36, 5190, 5210), (40, 5190, 5210), (44, 5230, 5210), (48, 5230, 5210), (52, 5270, 5290),
    (64, 5310, 5290), (100, 5510, 5530), (144, 5710, 5690), (149, 5755, 5775), (161, 5795, 5775),
    (165, 5835, 5855), (177, 5875, 5855), (68, None, None), (32, None, None), (6, None, None)])
def test_wide_pieces(c, forty, eighty):
    assert bands.block(c, 40) == forty and bands.block(c, 80) == eighty
    assert bands.block(c, 20) is None and bands.block(c, 160) is None


def test_words():
    assert bands.words(36) == "channel 36 (5 GHz)" and bands.words(6) == "channel 6 (2.4 GHz)"
    assert bands.short(36) == bands.short(frequency=5180) == "36 (5 GHz)"
    assert bands.short(frequency=2437) == "6 (2.4 GHz)" and bands.short(frequency=100) == ""


# --- one ear, many channels ---------------------------------------------------
def total(visits):
    return sum(v.seconds for v in visits)


def test_the_own_channels_come_first_and_get_half_of_the_time():
    every = [*range(1, 14), *(c for c in FIVE if c != 32)]
    got = bands.plan(every, own=(6, 36), seconds=60)
    assert [v.channel for v in got[:2]] == [6, 36] and {v.channel for v in got} == set(every)
    assert total(got) == pytest.approx(60) and total(got[:2]) == pytest.approx(30)
    assert min(v.seconds for v in got) >= bands.VISIT


def test_when_time_is_short_channels_are_left_out_not_shortened():
    every = list(FIVE)
    got = bands.plan(every, own=(36,), seconds=4)
    assert got[0] == (36, 2.0) and len(got) == 1 + 8 and total(got) == pytest.approx(4)
    assert min(v.seconds for v in got) >= bands.VISIT
    assert bands.plan(every, own=(36,), seconds=.4) == [(36, .4)]
    assert bands.plan([36, 40], seconds=.2) == [(36, .2)]


@pytest.mark.parametrize("seconds", [0, -5, .05, float("nan")])
def test_no_time_no_visits(seconds):
    assert bands.plan([1, 6, 36], own=(6,), seconds=seconds) == []


def test_odd_wishes():
    assert bands.plan([], seconds=10) == [] and bands.plan([99, None, "6"], seconds=10) == []
    assert bands.plan([6, 6, 6], own=(6,), seconds=10) == [(6, 10.0)]
    assert bands.plan([1, 6], own=(36,), seconds=10) == [(1, 5.0), (6, 5.0)]
