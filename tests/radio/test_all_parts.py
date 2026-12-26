# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""All ten features in one engine: whatever happens is told once, by the one that knows it best,
and the others stay silent. The engine is the real one; the board and the air are simulated."""
from __future__ import annotations

from typing import List, Tuple

import pytest

from core.radio import KEYS, client, files, history, jam_book
from core.radio.guard_rules import LEARN_S
from core.radio.words import alarms
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, home
from tests.radio.test_guard_live import machine, write            # noqa: F401 (a fixture)
from tests.radio.test_jam_live import calm_again, disturb, remember
from tests.radio.test_proof_live import FOUND, LOST, Kept


@pytest.fixture
def lab(tmp_path) -> Lab:
    """A box that has listened here for a month, some minutes after its start."""
    box = Lab(tmp_path / "all", addition=True)
    remember(box.config)
    write(box, begun=START - 30 * 86400, learned={sim.ROUTER: LEARN_S})
    box.kept = Kept(box)
    box.run(330, 1)
    assert set(box.engine.parts) == set(KEYS)
    assert told(box) == []
    return box


def told(lab: Lab) -> List[Tuple[str, str]]:
    return [(e["part"], e["kind"]) for e in history.events(lab.config, limit=1000)]


def red(lab: Lab) -> List[str]:
    """What the idle screen and the bar of the dashboard would show."""
    return [a.kind for a in alarms(lab.engine.views, lab.time, lab.engine.live()["board"])]


def test_an_ordinary_quarter_of_an_hour_tells_nothing(lab):
    """The own router throws devices out all the time, and nobody makes an alarm of it."""
    lab.run(900, 1)
    assert told(lab) == [] and red(lab) == []


def test_the_router_is_off_for_three_minutes(lab):
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(180, 1)
    assert told(lab) == [("proof", "router_gone")] and red(lab) == []
    lab.reading = FOUND
    lab.air.router_back(lab.board.now)
    lab.run(300, 1)
    assert told(lab) == [("proof", "router_gone"), ("proof", "router_back")]
    assert red(lab) == []


def test_the_router_moves_to_another_channel(lab):
    lab.air.move_channel(11)
    lab.home = lab.engine.home = home(channel=11)
    lab.run(400, 1)
    assert told(lab) == [("guard", "channel_moved")] and red(lab) == []


def test_an_attack_is_one_event_of_one_feature(lab):
    lab.kept.attack(60, .5)
    lab.run(120, 1)
    assert told(lab) == [("proof", "attack")] and red(lab) == ["attack"]
    lab.run(900, 1)
    assert red(lab) == [] and told(lab) == [("proof", "attack")]


def test_a_lamp_opens_a_hotspot(lab):
    lab.air.scene("lamp_hotspot")
    lab.run(400, 1)
    assert told(lab) == [("doors", "door_open")]
    # It is only probably the lamp's until a scan has asked the lamp: that is nothing red.
    assert lab.view("doors")["doors"][0]["level"] == "warn" and red(lab) == []


def test_something_disturbs_the_radio(lab):
    disturb(lab)
    lab.run(180, 1)
    assert told(lab) == [("jam", "jam")] and red(lab) == ["jam"]
    calm_again(lab)
    lab.run(100, 1)
    assert red(lab) == []
    lab.run(900, 5)                        # a pause of a quarter of an hour is no end
    assert told(lab) == [("jam", "jam"), ("jam", "jam_over")]


def test_the_board_is_unplugged(lab):
    lab.plugged = False
    lab.run(1500, 1)
    assert told(lab) == [("guard", "board_silent")] and red(lab) == ["silent"]


def test_the_movement_radar_is_told_nowhere_and_teaches_nobody(lab):
    before = files.read_json(jam_book.path(lab.config))["places"]
    answer = lab.ask("motion", "on")
    assert answer.ok, answer.words
    lab.air.scene("movement")
    lab.run(1500, 1)
    assert lab.ask("motion", "off").ok
    lab.run(5, 1)
    assert told(lab) == [] and red(lab) == []
    after = files.read_json(jam_book.path(lab.config))["places"]
    assert {k: v["rows"] for k, v in after.items()} == {k: v["rows"] for k, v in before.items()}


def test_what_everybody_reads_is_small_and_complete(lab):
    lab.kept.attack(30, .5)
    disturb(lab)
    lab.run(60, 1)
    seen = client.live(lab.config, lab.time)
    assert set(seen.parts) == set(KEYS)
    assert len(files.dumps(lab.engine.live())) < 120_000
