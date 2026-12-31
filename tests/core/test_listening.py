"""Who listens where in a scan, and for how long (core/listening.py). Invented adapters only."""
from __future__ import annotations

import logging

import pytest

from core import airodump, bands, listening
from core.config import Config
from core.state import LOAN, get_interface_registry
from tests.core.iw_world import CHIP, CHIP_LISTENS, NANO, STICK_24, World

LOG = logging.getLogger("test.listening")
LOW = tuple(range(1, 14))
HIGH = (*range(36, 65, 4), *range(100, 145, 4), *range(149, 166, 4))


@pytest.fixture
def pi(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_WIFI_IFACE", raising=False)
    world = World(tmp_path, monkeypatch)
    world.plug("wlan0", STICK_24, linked=True)
    world.plug("wlan2", CHIP)
    return world


@pytest.fixture
def config(tmp_path):
    return Config(root=tmp_path)


class Switch:
    """Stands for the commands that put an adapter into monitor mode and back."""
    def __init__(self, *broken):
        self.broken, self.said = broken, []

    def on(self, post):
        self.said.append(("on", post.iface))
        if post.iface in self.broken:
            raise RuntimeError(f"{post.iface} does not listen")

    def off(self, iface):
        self.said.append(("off", iface))


def _hold(config, switch, channels=None, check=lambda iface, **how: (True, ""), **more):
    return listening.hold(config, channels or listening.wanted(config), run_id="r1", label="a scan",
                          module=more.pop("module", listening.WIFI_SCAN), on=switch.on,
                          off=switch.off, log=LOG, check=check)


# --- who and how long -----------------------------------------------------------
def test_the_box_of_today_listens_on_2_4_and_says_what_is_missing(pi, config):
    pi.plug("wlan1", STICK_24)
    held = listening.expected(config, listening.wanted(config))
    assert held.posts == [listening.Post("wlan1", LOW)]
    assert held.missing == {"5": "5 GHz is only searched for networks. To listen there, plug in "
                                 "a USB stick for 5 GHz."}
    assert listening.seconds(config, listening.WIFI_SCAN) == 30
    assert listening.seconds(config, listening.KISMET) == 90


def test_with_the_stick_each_band_has_its_own_ear(pi, config):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    held = listening.expected(config, listening.wanted(config))
    assert held.posts == [listening.Post("wlan1", LOW), listening.Post("wlan3", HIGH)]
    assert held.missing == {}
    assert listening.seconds(config, listening.WIFI_SCAN) == 60      # both at the same time
    assert listening.seconds(config, listening.KISMET) == 90


def test_one_ear_for_both_bands_takes_longer(pi, config):
    pi.plug("wlan3", NANO)
    (post,) = listening.expected(config, listening.wanted(config)).posts
    assert post == listening.Post("wlan3", LOW + HIGH) and post.bands == ("2.4", "5")
    assert listening.seconds(config, listening.WIFI_SCAN) == 90
    assert listening.seconds(config, listening.KISMET) == 180


def test_a_chosen_time_is_kept(pi, config):
    pi.plug("wlan3", NANO)
    config.wifi_scan_seconds, config.kismet_duration_seconds = 45, 20
    assert listening.seconds(config, listening.WIFI_SCAN) == 45
    assert listening.seconds(config, listening.KISMET) == 20


@pytest.mark.parametrize("only, iface, channels, seconds", [
    ("2.4", "wlan1", LOW, 30), ("5", "wlan3", HIGH, 60)])
def test_one_band_can_be_chosen(pi, config, only, iface, channels, seconds):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    config.wifi_bands = only
    held = listening.expected(config, listening.wanted(config))
    assert held.posts == [listening.Post(iface, channels)] and held.missing == {}
    assert listening.seconds(config, listening.WIFI_SCAN) == seconds


def test_a_single_channel_takes_the_adapter_that_has_it(pi, config):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    for channel, iface in (("6", "wlan1"), ("36", "wlan3"), ("149", "wlan3")):
        config.wifi_scan_channel = channel
        held = listening.expected(config, listening.wanted(config, channel))
        assert held.posts == [listening.Post(iface, (int(channel),))] and not held.missing
        assert listening.seconds(config, listening.WIFI_SCAN) == 30


def test_only_channels_that_airodump_knows(config):
    assert listening.wanted(config, "200") == [] and listening.wanted(config, "177") == []
    assert listening.wanted(config, "36, 40,36") == [36, 40]
    assert all(map(airodump.takes, listening.wanted(config)))
    assert set(bands.on("5")) - set(listening.wanted(config)) == {32, 68, 96, 177}


def test_a_chosen_adapter(pi, config, monkeypatch):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    pi.plug("wlan4", STICK_24)
    config.wifi_iface = "wlan1"                        # the baked-in name is no choice
    assert listening.pinned(config) == ""
    monkeypatch.setenv("SENTINEL_WIFI_IFACE", "wlan4")
    held = listening.expected(config, listening.wanted(config))
    assert [p.iface for p in held.posts] == ["wlan4", "wlan3"]
    monkeypatch.setenv("SENTINEL_WIFI_IFACE", "wlan3")
    assert [p.iface for p in listening.expected(config, listening.wanted(config)).posts] == ["wlan3"]
    monkeypatch.setenv("SENTINEL_WIFI_IFACE", "wlan2")
    held = listening.expected(config, listening.wanted(config))
    assert held.missing == {"2.4": "wlan2 was chosen, but cannot listen."}
    monkeypatch.setenv("SENTINEL_WIFI_IFACE", "wlan9")         # not there: as if not chosen
    assert [p.iface for p in listening.expected(config, listening.wanted(config)).posts] \
        == ["wlan1", "wlan3"]


def test_the_box_own_connection_is_never_an_ear(pi, config):
    held = listening.expected(config, listening.wanted(config))
    assert not held.posts and "own connection" in held.missing["2.4"]
    pi.unplug("wlan2")
    pi.plug("wlan2", CHIP_LISTENS)                     # a driver that lets the chip listen
    held = listening.expected(config, listening.wanted(config))
    assert [p.iface for p in held.posts] == ["wlan2"] and held.posts[0].bands == ("2.4", "5")


# --- holding them ----------------------------------------------------------------
def test_both_are_claimed_and_given_back(pi, config):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    registry, switch = get_interface_registry(config), Switch()
    with _hold(config, switch) as held:
        assert [p.iface for p in held.posts] == ["wlan1", "wlan3"]
        assert "a scan" in registry.busy_reason("wlan1") and registry.busy_reason("wlan3")
    assert registry.reservations() == {}
    assert switch.said == [("on", "wlan1"), ("on", "wlan3"), ("off", "wlan1"), ("off", "wlan3")]


def test_both_are_given_back_when_the_work_fails(pi, config):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    switch = Switch()
    with pytest.raises(ValueError):
        with _hold(config, switch):
            raise ValueError("work")
    assert get_interface_registry(config).reservations() == {}
    assert switch.said[-2:] == [("off", "wlan1"), ("off", "wlan3")]


def test_an_adapter_that_fails_is_passed_over(pi, config):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    switch = Switch("wlan1")
    with _hold(config, switch) as held:                # the other one hears 2.4 GHz as well
        assert held.posts == [listening.Post("wlan3", LOW + HIGH)]
        assert held.missing == {} and "wlan1" not in get_interface_registry(config).reservations()
    assert switch.said[:2] == [("on", "wlan1"), ("off", "wlan1")]


def test_one_that_fails_alone_costs_only_its_band(pi, config):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan3", NANO)
    with _hold(config, Switch("wlan3")) as held:
        assert held.posts == [listening.Post("wlan1", LOW)]
        assert held.missing == {"5": "wlan3 does not listen"} and held.failed


def test_a_hotspot_on_the_small_stick_leaves_the_other_one_to_listen(pi, config):
    pi.plug("wlan1", STICK_24)
    registry = get_interface_registry(config)
    assert registry.claim("wlan1", "mgmt", mode="ap", label="Hotspot")[0]
    with _hold(config, Switch(), check=lambda iface, **how: (not registry.busy_reason(iface), "busy: Hotspot")) as held:
        assert held.posts == [] and held.missing["2.4"] == "busy: Hotspot"
    pi.plug("wlan3", NANO)
    with _hold(config, Switch()) as held:
        assert held.posts == [listening.Post("wlan3", LOW + HIGH)]
    assert registry.reservations()["wlan1"]["label"] == "Hotspot"


def test_a_borrowed_one_is_waited_for(pi, config, caplog):
    pi.plug("wlan3", NANO)
    registry = get_interface_registry(config)
    assert registry.claim("wlan3", f"{LOAN}ear5", label="Ear for 5 GHz")[0]

    def check(iface, *, wait, **how):
        assert wait > 0
        registry.release(iface)                        # as the ear does within seconds
        return True, ""
    with caplog.at_level("INFO"), _hold(config, Switch(), check=check) as held:
        assert held.posts[0].iface == "wlan3"
    assert "lent to Ear for 5 GHz; it comes back in a moment" in caplog.text


def test_only_plug_it_in(pi, config):
    pi.plug("wlan1", STICK_24)
    with _hold(config, Switch()) as held:
        assert [p.bands for p in held.posts] == [("2.4",)]
    pi.plug("wlan3", NANO)
    with _hold(config, Switch()) as held:
        assert [p.bands for p in held.posts] == [("2.4",), ("5",)]
    pi.unplug("wlan3")
    with _hold(config, Switch()) as held:
        assert [p.bands for p in held.posts] == [("2.4",)] and "5" in held.missing


def test_kismet_has_its_own_choice(pi, config):
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan4", STICK_24)
    config.kismet_interface = "wlan4"
    assert [p.iface for p in listening.expected(config, LOW, listening.KISMET).posts] == ["wlan4"]
    assert [p.iface for p in listening.expected(config, LOW).posts] == ["wlan1"]
