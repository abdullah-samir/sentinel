# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the page and the panel read of the movement radar (``notes/scene-shapes.md`` was the
agreement): every field is there in every state, and means what it says."""
import json
from dataclasses import replace

import pytest

from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab, sim
from tests.radio.simworlds import people, world

VIEW = {"now", "can", "ended", "to", "hour", "place", "pinging", "fitted", "hint", "disturbed",
        "map", "looked", "beside", "lines", "found", "using", "waits", "helping", "where",
        "places", "least", "people", "carried", "round", "teach", "exam", "many", "still",
        "still_say", "turning", "turning_say", "speed", "signals", "test", "watch", "simple",
        "bands", "sure", "sure_say", "records", "kept", "falls", "returns", "rooms", "ears", "question",
        "unread"}
# What each subject adds (motion_run.py), one line for each.
OF_ONE = {"alike"}
OF_STANDS = set()
OF_WALK = set()
OF_ROOMS = set()
OF_PLAN = {"plan", "lit", "ago", "few"}
OF_MORE = set()
VIEW |= OF_ONE | OF_STANDS | OF_WALK | OF_ROOMS | OF_PLAN | OF_MORE
PULSE = {"now", "lasts", "much", "moved", "series", "waves", "beam", "cloud", "clouds", "trail",
         "moves", "shape", "round", "teach", "still", "speed", "chain", "asks", "inside", "prints", "whose", "test",
         "sure", "sure_say", "evidence", "rooms", "doubt"}
BASE = {"state", "why", "headline", "level", "at"}


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.board._listen = lambda passed: None                # the radar needs no frames counted
    return lab.run(8)


def view(lab):
    return lab.view("motion")


def names(lab):
    return {p["name"]: p for p in view(lab)["map"]["points"]}


def test_every_field_is_there_whatever_happens(lab, tmp_path):
    assert set(view(lab)) == VIEW | BASE                   # off
    assert lab.ask("motion", "on").ok
    for _ in range(3):
        pulse = lab.watch("motion", 5)[-1]
        assert set(view(lab)) == VIEW | BASE and set(pulse) == PULSE
        json.dumps([view(lab), pulse], allow_nan=False)
    old = Lab(tmp_path / "old", MotionPart).run(60)        # today's firmware without the addition
    assert set(view(old)) == VIEW | BASE and view(old)["state"] == "not_installed"


def test_everybody_who_is_heard_joins_by_himself(lab):
    lab.ask("motion", "on")
    lab.run(12)
    points = view(lab)["map"]["points"]
    assert points[0]["kind"] == "router" and points[0]["name"] == "Router"
    kinds = {name: p["kind"] for name, p in names(lab).items()}
    assert kinds["lamp"] == kinds["camera"] == "fixed" and kinds["Sam's phone"] == "phone"
    assert kinds["Light 1"] == "light"                     # it belongs to somebody else
    assert view(lab)["found"] == len(points) == 7          # the Pi itself is not among them
    assert all(-1 <= p["x"] <= 1 and -1 <= p["y"] <= 1 for p in points)
    assert "looked" in view(lab) and not any(p["known"] for p in points)


def test_no_address_of_anybody_is_told(lab):
    lab.ask("motion", "on")
    pulse = lab.watch("motion", 12)[-1]
    text = json.dumps([view(lab), pulse]).upper()
    for mac in lab.air.radios:
        assert mac not in text and mac.replace(":", "") not in text


def test_the_rows_of_the_waves_have_the_order_of_the_points(lab):
    lab.ask("motion", "on")
    lab.run(30)
    lab.air.scene("walk_near", sim.CAMERA)
    pulse = lab.watch("motion", 6)[-1]
    order = [p["name"] for p in view(lab)["map"]["points"]]
    waves = pulse["waves"]
    assert waves["ms"] == 250 and all(len(r) == len(order) for r in waves["rows"][:20])
    newest = [max(r[i] or 0 for r in waves["rows"][:4]) for i in range(len(order))]
    assert order[newest.index(max(newest))] == "camera"


def test_a_line_that_was_not_measured_is_none_and_not_calm(lab):
    lab.ask("motion", "on")
    lab.run(10)
    lab.air.radios[sim.CAMERA].on = False
    waves = lab.watch("motion", 6)[-1]["waves"]
    at = [p["name"] for p in view(lab)["map"]["points"]].index("camera")
    assert [r[at] for r in waves["rows"][:4]] == [None] * 4
    assert not names(lab)["camera"]["used"] or names(lab)["camera"]["on"]


def test_the_beam_is_at_a_device_that_is_asked(lab):
    lab.ask("motion", "on")
    lab.run(5)
    keys = {p["key"] for p in view(lab)["map"]["points"]}
    beams = {p["beam"] for p in lab.watch("motion", 5)}
    assert len(beams) >= 4 and beams <= keys


def test_who_joins_or_leaves_makes_all_rows_new(lab):
    lab.ask("motion", "on")
    before = lab.watch("motion", 10)[-1]["waves"]
    lab.air.scene("stranger")
    after = lab.watch("motion", 12)[-1]["waves"]
    assert after["n"] - before["n"] > 240 >= len(after["rows"])
    assert {len(r) for r in after["rows"]} == {view(lab)["found"]}


def test_a_light_of_the_last_time_hands_nothing_on_to_the_next(lab):
    lab.ask("motion", "on")
    lab.run(12)
    for name in ("Light 1", "camera"):
        key = names(lab)[name]["key"]
        assert lab.ask("motion", "put", key=key, x=.5, y=.5).ok
        assert lab.ask("motion", "device", key=key, on=False).ok
    lab.ask("motion", "off")
    lab.ask("motion", "on")
    lab.run(12)
    light, camera = names(lab)["Light 1"], names(lab)["camera"]
    assert (light["known"], light["on"], camera["known"], camera["on"]) == (
        False, True, True, False)


def test_a_device_can_be_left_out_and_dragged(lab):
    lab.ask("motion", "on")
    lab.run(12)
    key = names(lab)["camera"]["key"]
    assert lab.ask("motion", "device", key=key, on=False).ok
    lab.run(2)
    assert not names(lab)["camera"]["on"] and not names(lab)["camera"]["used"]
    assert key not in [w[0] for w in lab.engine.parts["motion"].asker.wishes]
    assert lab.ask("motion", "device", key=key, on=True).ok
    assert lab.ask("motion", "put", key=key, x=.5, y=-.5).ok
    lab.run(2)
    p = names(lab)["camera"]
    assert (p["x"], p["y"], p["known"], p["on"]) == (.5, -.5, True, True)
    assert view(lab)["looked"]
    for odd in ({}, {"key": key}, {"key": "x", "x": 1, "y": 1}, {"key": [], "x": 1, "y": 1},
                {"key": key, "x": float("nan"), "y": 1}, {"key": key, "x": "1", "y": 1}):
        assert not lab.ask("motion", "put", **odd).ok
        assert not lab.ask("motion", "device", **odd).ok


def test_nothing_depends_on_who_made_the_devices(tmp_path):
    """The same place with other makers, and with none that is known: only the names differ."""
    said = []
    for maker in ("", "Samsung", "Espressif"):
        lab = world(tmp_path / (maker or "none"), "flat")
        lab.known = replace(lab.known, devices=())
        lab.engine.parts["motion"]._maker = lambda mac, m=maker: m
        assert lab.ask("motion", "on").ok
        lab.run(40)
        people(lab, 1)
        pulses = lab.watch("motion", 10)
        points = [{k: x for k, x in p.items() if k != "name"}
                  for p in lab.view("motion")["map"]["points"]]
        said.append((points, [(p["now"], p["clouds"], p["waves"]["rows"][0]) for p in pulses]))
    assert said[0] == said[1] == said[2]
    assert any(now == "moving" and clouds for now, clouds, _ in said[0][1])
