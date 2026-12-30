# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What each Wi-Fi adapter can do, and which one is taken for which work."""
from __future__ import annotations

from pathlib import Path

import pytest

from core import adapters, bands, state
from core.config import Config
from core.radio import known
from tests.core.iw_world import CHIP, CHIP_LISTENS, EGYPT, NANO, NO_COUNTRY, STICK_24, World

RADAR = [*range(52, 65, 4), *range(100, 145, 4)]


@pytest.fixture
def pi(tmp_path, monkeypatch) -> World:
    return World(tmp_path, monkeypatch)


@pytest.fixture
def today(pi) -> World:
    """The box as it is: one stick carries the connection, one is free, the chip is not used."""
    pi.plug("wlan0", STICK_24, linked=True)
    pi.plug("wlan2", CHIP)
    pi.plug("wlan1", STICK_24)
    return pi


@pytest.fixture
def config(tmp_path) -> Config:
    return Config(root=tmp_path)


# --------------------------------------------------------------------------- #
# what each one can do
# --------------------------------------------------------------------------- #
def test_the_stick_of_today(today):
    a = adapters.abilities()["wlan1"]
    assert (a.usb, a.driver, a.mac) == (True, "8188eu", "02:00:00:00:00:12")
    assert a.channels == tuple(range(1, 14)) and a.bands() == ("2.4",) and not a.quiet
    assert (a.listen, a.search, a.hotspot, a.widths) == (True, True, True, (20, 40))
    assert a.hears(6) and not a.hears(14) and not a.hears(36)


def test_the_built_in_chip_searches_both_bands_but_does_not_listen(today):
    a = adapters.abilities()["wlan2"]
    assert not a.usb and a.bands() == ("2.4", "5") and not a.hears(36) and not a.listen
    assert a.search and a.hotspot and a.widths == (20, 40, 80)
    assert a.channels == (*range(1, 12), *range(36, 49, 4), *RADAR, *range(149, 166, 4))
    assert a.quiet == set(RADAR), "these it may hear, and never send there first"


def test_the_chip_becomes_an_ear_on_the_day_its_driver_can_listen(pi):
    pi.plug("wlan0", CHIP_LISTENS)
    a = adapters.abilities()["wlan0"]
    assert a.hears(36) and a.hears(100) and not a.hears(13) and a.search and a.hotspot


def test_the_stick_for_5_ghz_only_listens(pi):
    pi.plug("wlan0", NANO)
    a = adapters.abilities()["wlan0"]
    assert a.hears(1) and a.hears(13) and a.hears(36) and a.hears(100) and a.hears(165)
    assert not a.search and not a.hotspot, "it is kept for that, although its driver offers more"
    assert a.widths == (20, 40, 80) and a.quiet == {*RADAR, 149, 153, 157, 161, 165}


def test_one_that_says_nothing_can_do_nothing(pi, config, monkeypatch):
    pi.plug("wlan0", STICK_24)
    monkeypatch.setattr(adapters, "_iw", lambda *a: "")
    a = adapters.abilities()["wlan0"]
    assert a.channels == () and a.bands() == () and not (a.listen or a.search or a.hotspot)
    assert adapters.pick(config, "listen")[0] == []
    monkeypatch.setattr(adapters, "_iw", pi.iw)
    assert adapters.abilities()["wlan0"].listen, "it is asked again at once"


@pytest.mark.parametrize("said", ["", "nonsense\x00", "\tBand 1:\n\t\tFrequencies:\n",
                                  "\tBand 1:\n\t\t\t* 5955.0 MHz [1] (12.0 dBm)\n",
                                  "\tBand 2:\n\t\t\t* 99999999999999999999 MHz [1] (x)\n"])
def test_no_answer_raises(said):
    assert adapters.parse_phy(said).channels == () and adapters.parse_rules(said) == ()


def test_an_older_iw_is_understood():
    phy = adapters.parse_phy("\tBand 1:\n\t\tFrequencies:\n\t\t\t* 2412 MHz [1] (20.0 dBm)\n"
                             "\t\t\t* 2467 MHz [12] (20.0 dBm) (passive scanning, no IBSS)\n")
    assert phy.channels == (1, 12) and phy.quiet == {12}


# --------------------------------------------------------------------------- #
# coming and going
# --------------------------------------------------------------------------- #
def test_the_kernel_is_asked_once_until_something_changes(today):
    for _ in range(50):
        adapters.abilities()
    assert len(today.asked) == 3
    today.plug("wlan3", NANO)
    assert adapters.abilities()["wlan3"].hears(36) and len(today.asked) == 4
    today.unplug("wlan3")
    assert "wlan3" not in adapters.abilities()
    today.plug("wlan3", STICK_24)                          # another one under the same name
    assert not adapters.abilities()["wlan3"].hears(36) and len(today.asked) == 5


def test_a_stick_that_disappears_in_the_middle(today, monkeypatch):
    """Between the look at the list and the question."""
    today.plug("wlan3", NANO)
    real = today.iw

    def gone(*args):
        if args[:2] == ("phy", "phy3"):
            today.unplug("wlan3")
        return real(*args)
    monkeypatch.setattr(adapters, "_iw", gone)
    assert adapters.abilities()["wlan3"].channels == ()
    assert set(adapters.abilities()) == {"wlan0", "wlan1", "wlan2"}


def test_after_ten_minutes_it_is_asked_again(today, monkeypatch):
    """The country is sometimes set only after the start."""
    clock = [100.0]
    monkeypatch.setattr(adapters.time, "monotonic", lambda: clock[0])
    adapters.abilities()
    clock[0] += adapters.KEEP_S + 1
    adapters.abilities()
    assert len(today.asked) == 6


def test_no_wifi_at_all(pi, config):
    assert adapters.abilities() == {}
    assert adapters.pick(config, "listen") == ([], "There is no second USB Wi-Fi adapter.")
    assert not adapters.may_send("wlan0", 6)


# --------------------------------------------------------------------------- #
# sending
# --------------------------------------------------------------------------- #
def test_sending_needs_the_adapter_and_the_law(today):
    allowed = [c for b in bands.BANDS for c in bands.on(b) if adapters.may_send("wlan2", c)]
    assert allowed == [*range(1, 12), 36, 40, 44, 48], "the chip alone would also take 149"
    assert not adapters.may_send("wlan1", 36) and adapters.may_send("wlan1", 13)
    assert not adapters.may_send("wlan1", 14)


def test_without_a_country_nobody_sends_on_5_ghz(today):
    assert adapters.may_send("wlan2", 36)
    today.country = NO_COUNTRY
    assert not adapters.may_send("wlan2", 36) and adapters.may_send("wlan2", 6)
    today.country = ""
    assert not adapters.may_send("wlan2", 36) and adapters.may_send("wlan2", 6)
    assert not adapters.may_send("wlan1", 13)


@pytest.mark.parametrize("channel", RADAR)
def test_never_beside_a_radar(today, channel):
    today.country = "global\ncountry XX: DFS-UNSET\n\t(5150 - 5900 @ 80), (N/A, 30), (N/A)\n"
    assert not adapters.may_send("wlan2", channel)


def test_the_law_is_that_of_the_country_not_that_of_an_adapter():
    rules = adapters.parse_rules(EGYPT)
    assert [(r.low, r.high, r.send) for r in rules][:3] == [
        (2402, 2483, True), (5150, 5250, True), (5250, 5350, False)] and len(rules) == 5


# --------------------------------------------------------------------------- #
# who is taken
# --------------------------------------------------------------------------- #
def test_the_least_capable_one_that_is_enough(today, config):
    assert adapters.pick(config, "listen") == (["wlan1"], "")
    assert adapters.pick(config, "listen", [6]) == (["wlan1"], "")
    assert adapters.pick(config, "listen", [36]) == ([], (
        "5 GHz is only searched for networks. To listen there, plug in a USB stick for 5 GHz."))
    assert adapters.pick(config, "search", [1, 36]) == (["wlan2"], "")
    assert adapters.pick(config, "search") == (["wlan1", "wlan2"], "")
    assert adapters.pick(config, "hotspot") == (["wlan1", "wlan2"], "")
    assert adapters.pick(config, "hotspot", [36]) == (["wlan2"], "")
    assert adapters.pick(config, "hotspot", [100])[0] == []
    today.plug("wlan3", NANO)
    assert adapters.pick(config, "listen", [36]) == (["wlan3"], "")
    assert adapters.pick(config, "listen", [6]) == (["wlan1", "wlan3"], "")
    assert adapters.pick(config, "listen", [6, 36]) == (["wlan3"], "")
    assert adapters.pick(config, "search", [1, 36]) == (["wlan2"], "")
    assert adapters.pick(config, "hotspot") == (["wlan1", "wlan2"], "")


def test_the_stick_goes_before_the_chip_that_could_do_more(today, config):
    today.unplug("wlan2")
    today.plug("wlan2", CHIP_LISTENS)
    today.plug("wlan3", NANO)
    assert adapters.pick(config, "listen", [36]) == (["wlan3", "wlan2"], "")


def test_the_own_connection_is_never_taken(pi, config, monkeypatch):
    mine = pi.plug("wlan0", STICK_24, linked=True)
    assert adapters.pick(config, "listen") == (
        [], "The USB Wi-Fi adapter carries the Pi's own connection.")
    pi.plug("wlan1", STICK_24)
    pi.linked = ["eth0", "wlan0"]                          # beside a cable
    assert adapters.pick(config, "listen")[0] == ["wlan1"]
    pi.linked, pi.ssh = ["eth0"], "wlan0"
    assert adapters.pick(config, "listen")[0] == ["wlan1"]
    pi.linked, pi.ssh = [], ""                             # lost: nobody knows which one it was
    assert adapters.pick(config, "listen") == (
        [], "The Pi has no connection now, and its adapter must stay free for that.")
    assert adapters.pick(config, "hotspot")[0] == ["wlan0", "wlan1"], "the only way in, perhaps"
    monkeypatch.setattr(known, "uplink_mac", lambda c: mine.upper())
    assert adapters.pick(config, "listen")[0] == ["wlan1"]
    assert adapters.pick(config, "hotspot")[0] == ["wlan1"]


def test_who_has_it_is_said(today, config):
    held = state.get_interface_registry(config)
    held.claim("wlan1", "run-1", label="Wi-Fi scan")
    assert adapters.pick(config, "listen") == (
        [], "The USB Wi-Fi adapter is in use: Wi-Fi scan.")
    held.claim("wlan2", "mgmt-ap", mode="ap", label="Management hotspot")
    assert adapters.pick(config, "search", [36]) == (
        [], "The built-in Wi-Fi chip is in use: Management hotspot.")
    today.plug("wlan3", NANO)
    assert adapters.pick(config, "listen", [6]) == (["wlan3"], ""), "the better one helps out"


def test_what_a_radio_feature_has_borrowed_can_be_had(today, config):
    held = state.get_interface_registry(config)
    held.claim("wlan1", f"{state.LOAN}find", label="Find it")
    today.listens("wlan1")
    assert adapters.pick(config, "listen") == (["wlan1"], "")


def test_a_second_interface_on_a_radio_that_is_in_use(today, config):
    """Whoever changes its channel changes that of the first one."""
    today.second("wlan1mon", "wlan1")
    assert adapters.pick(config, "listen")[0] == ["wlan1", "wlan1mon"]
    state.get_interface_registry(config).claim("wlan1", "run-1", label="Wi-Fi scan")
    assert adapters.pick(config, "listen") == (
        [], "The USB Wi-Fi adapter is in use: Wi-Fi scan.")


def test_what_nobody_can_do_is_said_exactly(today, config):
    assert adapters.pick(config, "listen", [14])[1] == \
        "No Wi-Fi adapter here can listen on channel 14 (2.4 GHz)."
    assert adapters.pick(config, "hotspot", [149])[1] == \
        "No Wi-Fi adapter here can open a hotspot on channel 149 (5 GHz)."
    assert adapters.pick(config, "search", [13, 36])[1] == \
        "No single Wi-Fi adapter here can look for networks on all of these channels."
    with pytest.raises(ValueError):
        adapters.pick(config, "jam")


def test_the_real_iw_is_only_asked(monkeypatch):
    """No rights, no change, and a program that is missing is no error."""
    seen = []
    monkeypatch.setattr(adapters.subprocess, "run", lambda args, **k: seen.append(args) or (
        _ for _ in ()).throw(OSError("not there")))
    assert adapters._iw("reg", "get") == "" and seen == [[adapters.IW, "reg", "get"]]
    assert adapters._Book().rules() == ()
    text = Path(adapters.__file__).read_text(encoding="utf-8")
    assert "sudo" not in text and '"set"' not in text


def test_a_hotspot_takes_the_least_capable_one(today, monkeypatch):
    """The others stay free: the chip to search, the stick to listen on 5 GHz."""
    today.plug("wlan3", NANO)
    assert adapters.hotspot_order(["wlan2", "wlan0", "wlan1", "wlan3"]) == [
        "wlan0", "wlan1", "wlan2"]
    assert adapters.hotspot_order(["wlan2", "wlan0"]) == ["wlan0", "wlan2"]
    monkeypatch.setattr(adapters, "_iw", lambda *args: "")
    monkeypatch.setattr(adapters, "_book", adapters._Book())
    assert adapters.hotspot_order(["wlan2", "wlan0"]) == ["wlan2", "wlan0"], "as it was"
