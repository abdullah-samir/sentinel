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
