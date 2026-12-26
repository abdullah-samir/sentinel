# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One Wi-Fi channel or a range of the band: which places belong to it, how busy it is, and when
one of 1, 6 and 11 may be called the calmest."""
import random

import pytest

from core.radio import air_range, air_rules, air_watch
from core.radio.air_range import busy, calmest, differs, spots
from tests.radio.air_frames import Air


def test_every_choice_has_its_places():
    assert spots("all") == tuple(range(84))
    assert spots("wifi-1") == tuple(range(4, 21)) and spots("wifi-13") == tuple(range(64, 81))
    assert spots("own", 6) == spots("wifi-6") == tuple(range(29, 46))
    assert spots("ble") == (1, 2, 3, 25, 26, 27, 79, 80, 81)
    assert spots("2412-2437") == tuple(range(12, 38)) and spots("2412-2412") == (12,)
    assert [key for key, _ in air_range.CHOICES][:3] == ["all", "own", "wifi-1"]
    for key, name in air_range.CHOICES:
        assert spots(key, 6) and name
    assert all(air_range.wifi_spots(ch)[8] == air_rules.centre(ch) for ch in range(1, 14))


@pytest.mark.parametrize("choice", ["", "wifi-0", "wifi-14", "wifi-06", "WIFI-6", "2437-2412",
                                    "2399-2420",
                                    "2400-2484", "2412-", "all ", "wifi-6\n", "٢٤١٢-٢٤٣٧", None, 6,
                                    ["all"], {}, "../x"])
def test_anything_else_has_none(choice):
    assert spots(choice, 6) == ()


@pytest.mark.parametrize("own", [None, 0, 14, "6"])
def test_the_own_channel_must_be_known(own):
    assert spots("own", own) == ()


def test_busy_is_hits_by_looks_of_exactly_these_places():
    air = Air(4)
    for passes in (1, 10):
        for _ in range(20):
            row = air_rules.read_row(air.frame(passes, download=6), passes)
            text = air_watch.text(row)
            for choice in ("wifi-6", "wifi-11", "ble", "2412-2437", "all"):
                heard = [n for n in spots(choice) if row.a[n] is not None]
                hits = sum(row.a[n] + row.b[n] for n in heard)
                assert busy(text, spots(choice)) == pytest.approx(
                    hits / (2 * passes * len(heard)), abs=.02 if passes == 1 else .001)


def test_places_that_nobody_listened_to_do_not_count():
    row = "-" + "K" * 10 + "0" * 10 + "-" * 63
    assert busy(row, spots("2400-2420")) == .5 and busy(row, spots("wifi-13")) is None
    for odd in ("", "K", "é" * 84, "-" * 84):
        assert busy(odd, spots("wifi-6")) is None
    assert busy("0" * 84, ()) is None


# --------------------------------------------------------------------------- the calmest
def _parts(rng, level, count=12):
    """Parts of five seconds with packs: most are calm, some are not."""
    return [level * rng.choice((.2, .5, 1, 1, 2, 3)) for _ in range(count)]


def test_three_alike_channels_have_no_calmest_one():
    rng, wrong = random.Random(3), 0
    for _ in range(3000):
        level = rng.choice((.01, .05, .2))
        c = calmest({ch: _parts(rng, level) for ch in (1, 6, 11)})
        wrong += c.channel is not None
    assert wrong <= 15                                     # one in 200 at most


def test_a_clear_difference_is_named_and_a_small_one_is_not():
    rng = random.Random(5)
    calm = {1: _parts(rng, .20, 24), 6: _parts(rng, .15, 24), 11: [.01] * 24}
    c = calmest(calm)
    assert c.channel == 11 and c.busier == (1, 6) and c.mean[11] == pytest.approx(.01)
    c = calmest({1: [.01, .012] * 6, 6: _parts(rng, .15), 11: [.011] * 12})
    assert c.channel is None and c.busier == (6,)
    assert calmest({1: [.001] * 12, 6: [.012] * 12, 11: [.012] * 12}).channel is None


def test_too_few_parts_say_nothing():
    assert not differs([.0] * 5, [.9] * 5) and differs([.0] * 6, [.9] * 6)
    assert not differs([.0, None] * 5, [.9] * 10) and not differs([], [])
    assert calmest({1: [.0] * 12, 6: [None] * 12, 11: [.9] * 12}).channel is None
