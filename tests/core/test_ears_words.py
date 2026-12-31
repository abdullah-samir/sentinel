# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One sentence about what cannot be heard, the same everywhere."""
from __future__ import annotations

import pytest

from core import adapters, bands, ears_words, state
from core.config import Config
from core.radio import client
from tests.core.iw_world import CHIP, CHIP_LISTENS, NANO, STICK_24, World

FIVE = "5 GHz is only searched for networks. To listen there, plug in a USB stick for 5 GHz."


@pytest.fixture
def pi(tmp_path, monkeypatch) -> World:
    world = World(tmp_path, monkeypatch)
    world.plug("wlan0", STICK_24, linked=True)
    return world


@pytest.fixture
def config(tmp_path) -> Config:
    return Config(root=tmp_path)


@pytest.fixture
def board(monkeypatch):
    def connect(there: bool = True, fresh: bool = True) -> None:
        monkeypatch.setattr(client, "live", lambda c: client.Live(fresh, board={"open": there}))
    return connect


def test_the_box_as_it_is(pi, config, board):
    board()
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan2", CHIP)
    assert ears_words.heard(config) == {"2.4": "listened", "5": "searched"}
    assert ears_words.missing("listen", "2.4", config) == ""
    assert ears_words.missing("listen", "5", config) == FIVE
    assert ears_words.missing("search", "5", config) == ""
    assert ears_words.missing("hotspot", "5", config) == ""
    assert adapters.pick(config, "listen", [36])[1] == FIVE, "the same words everywhere"


def test_only_plug_it_in(pi, config, board):
    board()
    pi.plug("wlan1", NANO)
    assert ears_words.heard(config) == {"2.4": "listened", "5": "listened"}
    assert not any(ears_words.missing(job, band, config)
                   for job in ("listen", "search") for band in bands.BANDS)
    assert ears_words.missing("hotspot", "5", config) == \
        "No free Wi-Fi adapter here may open a hotspot on 5 GHz."
    # At work for somebody: it is still there.
    state.get_interface_registry(config).claim("wlan1", "run-1", label="Wi-Fi scan")
    assert ears_words.heard(config)["5"] == "listened"
    pi.unplug("wlan1")
    assert ears_words.heard(config)["5"] == "none"
    assert ears_words.missing("listen", "5", config) == \
        "No ear for 5 GHz. To listen there, plug in a USB stick for 5 GHz."
    assert ears_words.missing("search", "5", config) == \
        "No free Wi-Fi adapter here can look for networks on 5 GHz."


def test_without_the_board(pi, config, board):
    for there, fresh in ((False, True), (True, False)):
        board(there, fresh)
        assert ears_words.heard(config) == {"2.4": "none", "5": "none"}, "the connection is no ear"
    assert ears_words.missing("listen", "2.4", config) == \
        "No ear for 2.4 GHz. To listen there, connect the sensor board."
    pi.plug("wlan1", CHIP)
    assert ears_words.heard(config)["2.4"] == "searched"
    assert ears_words.missing("listen", "2.4", config).startswith("2.4 GHz is only searched")
    pi.plug("wlan2", STICK_24)
    assert ears_words.heard(config)["2.4"] == "listened"


def test_the_chip_that_can_listen_is_an_ear(pi, config):
    pi.plug("wlan1", CHIP_LISTENS)
    assert ears_words.heard(config) == {"2.4": "listened", "5": "listened"}


def test_no_config_is_the_usual_one(pi, monkeypatch, tmp_path):
    monkeypatch.setattr(Config, "from_env", classmethod(lambda cls: Config(root=tmp_path)))
    assert ears_words.missing("listen", "5").startswith("No ear for 5 GHz")


@pytest.mark.parametrize("record, said", [
    (None, ("listened", "none")), ({}, ("listened", "none")),
    ({"bands": "5"}, ("listened", "none")),
    ({"bands": {"2.4": "listened", "5": "searched"}}, ("listened", "searched")),
    ({"bands": {"5": "listened"}}, ("none", "listened")),
    ({"bands": {"2.4": ["x"], "5": "<b>"}}, ("none", "none"))])
def test_an_old_record_has_heard_only_2_4(record, said):
    assert tuple(ears_words.of(record).values()) == said


def test_every_sentence_is_short_and_plain():
    for text in (*adapters.NONE.values(), *adapters.NO_EAR.values(),
                 *adapters.ONLY_SEARCHED.values()):
        assert len(text) <= 90 and text.endswith(".") and "!" not in text


class Run:
    """The part of a store that a step uses to say where it was."""

    def __init__(self) -> None:
        self.stats = {}

    def annotation(self, key):
        return self.stats.get(key)

    def annotate(self, key, value):
        self.stats[key] = value


def test_the_steps_of_a_run_say_where_they_were_and_the_better_word_stays():
    run = Run()
    ears_words.note(run, [36, 40], ears_words.SEARCHED)
    assert run.stats["wifi"] == {"bands": {"2.4": "none", "5": "searched"}, "seconds": 0,
                                 "channels": {"2.4": [], "5": [36, 40]},
                                 "each": {"2.4": 0.0, "5": 0.0}}
    ears_words.note(run, [6, 1, 36, 5000], ears_words.LISTENED, 30)
    ears_words.note(run, [6, 149], ears_words.SEARCHED)
    ears_words.note(run, [11], ears_words.LISTENED, 60.4)
    assert run.stats["wifi"] == {"bands": {"2.4": "listened", "5": "listened"}, "seconds": 90,
                                 "channels": {"2.4": [1, 6, 11], "5": [36, 40, 149]},
                                 # 30 s over four channels (5000 is none, but was counted), 60 on one
                                 "each": {"2.4": 67.9, "5": 7.5}}
    assert ears_words.each(run.stats["wifi"]) == {"2.4": 67.9, "5": 7.5}
    ears_words.note(run, [36], ears_words.LISTENED, 60, {"5": 2.5})
    assert ears_words.each(run.stats["wifi"]) == {"2.4": 67.9, "5": 10.0}
    assert ears_words.each({"each": {"5": "x"}}) == ears_words.each(None) == {"2.4": 0, "5": 0}
    assert ears_words.of(run.stats["wifi"]) == run.stats["wifi"]["bands"]


@pytest.mark.parametrize("low, high, words", [
    ("listened", "listened", "This scan listened on 2.4 and 5\u00a0GHz."),
    ("listened", "searched", "This scan listened on 2.4\u00a0GHz. 5\u00a0GHz was only searched for "
     "networks, so devices there are not listed."),
    ("listened", "none", "This scan listened on 2.4\u00a0GHz. Nobody listened on 5\u00a0GHz: what is "
     "there is not in this list."),
    ("none", "listened", "This scan listened on 5\u00a0GHz. Nobody listened on 2.4\u00a0GHz: what is "
     "there is not in this list.")])
def test_a_list_of_networks_says_what_it_cannot_know(low, high, words):
    assert ears_words.told({"bands": {"2.4": low, "5": high}}) == words


@pytest.mark.parametrize("record", [None, 5, {}, {"bands": "x"}])
def test_a_run_from_before_5_ghz_is_reported_as_it_was(record):
    assert ears_words.told(record) == ""


@pytest.mark.parametrize("odd", [None, 5, {}, {"channels": "all"}, {"channels": {"5": "x"}},
                                 {"channels": {"2.4": [None, "6", 36, [1]], "5": None}}])
def test_a_record_that_does_not_say_where_it_was(odd):
    assert ears_words.visited(odd) == {"2.4": [], "5": []}
