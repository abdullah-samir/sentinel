# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The reach test while somebody walks: the real engine, a simulated radio, and an adapter that
listens on a thread of its own from the first to the last spot."""
from __future__ import annotations

import json
import time
from dataclasses import replace

import pytest

from core import ear
from core.radio import adapter, files, history, reach_book, reach_listen, reach_words, room_book
from core.radio.adapter import NoAdapter
from core.radio.known import Home, Link, Point
from core.radio.link import Reading
from core.radio.part_reach import ReachPart
from core.radio.parts import Answer, Part
from core.radio.reach_listen import Listener, Order
from core.radio.reach_math import Ear, Tuner
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, home
from tests.radio.reach_walk import WalkLab, walks_end  # noqa: F401

FAR, GONE = -24, -60                       # dB: a weak room, and one where nothing arrives
SCAN = {"id": "run-2"}
PHONE_SPOT, BESIDE = "00:00:5E:00:53:E1", "00:00:5E:00:53:02"
MY_HOME = "00:00:5E:00:53:77"


class FindStub(Part):
    """What the reach test sees of Find it: is it active, and it may hold the board's ear."""
    key, title, order = "find", "Find it", 40
    active = False

    def view(self, now):
        return {"state": "ok", "headline": "x", "active": self.active}


def begin(lab, **args):
    answer = lab.ask("reach", "begin", **args)
    assert answer.ok, answer
    lab.run(5)
    return lab


def walking(tmp_path, *parts, outside=False, **more):
    lab = WalkLab(tmp_path, ReachPart, *parts, **more)
    lab.run(1)
    return begin(lab, outside=outside)


def spot(lab, seconds=12):
    """Measure one, and wait for it. Returns it as it is shown."""
    answer = lab.ask("reach", "spot")
    assert answer.ok, answer
    lab.run(seconds)
    shown = lab.view("reach")["running"]["spots"][answer.data["n"] - 1]
    assert shown["state"] != "listening"
    return shown


def no_board(lab):
    """Without the sensor board, as many are: and an hour passes much faster."""
    lab.plugged, lab.board.until = False, lambda now, step=0: []
    return lab


def running(lab):
    return lab.view("reach")["running"]


def stored(lab):
    return reach_book.clean(files.read_json(files.folder(lab.config) / "reach.json"))


def quick(lab, *labels, outside=False):
    """A finished test with one good spot per label. Returns its id."""
    number = begin(lab, outside=outside).engine.parts["reach"]._test["id"]
    for i, label in enumerate(labels, 1):
        spot(lab, 7)
        lab.ask("reach", "rename", id=number, n=i, label=label)
    assert lab.ask("reach", "finish").ok
    lab.run(1)
    return number


def points(lab, *more, **changes):
    """The own network knows these access points as well."""
    lab.home = replace(lab.home, points={**lab.home.points, **{p.bssid: p for p in more}},
                       **changes)
    lab.engine.home = lab.home


# --------------------------------------------------------------------------- #
# a walk
# --------------------------------------------------------------------------- #
def test_the_words_fall_with_the_strength_and_the_end_says_so(tmp_path):
    lab = walking(tmp_path)
    assert lab.view("reach")["headline"] == "No spot yet"
    assert spot(lab)["word"] == "Strong"
    lab.walk((8, -12))
    assert spot(lab)["word"] == "Fair"
    lab.walk((8, FAR))
    assert spot(lab)["word"] == "Weak"
    view = lab.view("reach")
    assert (view["state"], view["headline"], view["level"]) == ("ok", "3 spots so far", "none")
    answer = lab.ask("reach", "finish")
    assert (answer.ok, answer.words) == (True, "Weak at 1 of 3 spots")
    view = lab.view("reach")
    assert view["running"] is None and view["last"]["id"] == answer.data["id"]
    assert (view["headline"], view["level"]) == ("Weak at 1 of 3 spots", "note")
    lab.run(2)
    assert lab.over and stored(lab)["running"] is None and len(stored(lab)["tests"]) == 1
    told = history.events(lab.config, part="reach")
    assert [(e["kind"], e["level"], e["detail"]) for e in told] == [
        ("done", "note", "Weak at 1 of 3 spots")]


def test_a_stronger_stranger_with_our_name_changes_nothing_but_a_note(tmp_path):
    lab = walking(tmp_path)
    before = spot(lab)["signal"]
    lab.air.twin()                                     # -45 dBm, and it asks for no password
    assert abs(spot(lab)["signal"] - before) <= 2
    test = lab.engine.parts["reach"]._test
    assert (test["more"], test["open"], test["spots"][1]["ap"]) == (1, False, sim.ROUTER)


def test_the_strongest_of_our_access_points_counts(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    lab.air.second_point()
    lab.air.radios[sim.ROUTER].rssi = -80
    points(lab, Point(sim.ROUTER_2, sim.OWN_NAME, 6, "through"))
    assert spot(begin(lab))["signal"] == pytest.approx(-70, abs=2)
    assert lab.engine.parts["reach"]._test["spots"][0]["ap"] == sim.ROUTER_2


def test_the_boxs_own_hotspot_and_that_of_a_phone_do_not_count(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    for mac, dbm, name in ((sim.PI, -15, "Setup"), (PHONE_SPOT, -20, "Sam's phone"),
                           (BESIDE, -25, sim.OWN_NAME)):
        lab.air.radios[mac] = sim.Radio(mac, dbm, ssid=name, ap=True)
    points(lab, Point(sim.PI, "Setup", 6, "joined"), Point(PHONE_SPOT, "Sam's phone", 6, "joined"))
    assert lab.home.tie(BESIDE) == "beside"
    assert spot(begin(lab))["word"] == "Strong"
    test = lab.engine.parts["reach"]._test
    assert test["points"] == [sim.ROUTER] and test["more"] == 1


def test_an_access_point_without_a_password_is_noticed(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    lab.air.radios[sim.ROUTER].open = True
    begin(lab, outside=True)
    spot(lab)
    lab.ask("reach", "finish")
    assert "no password" in lab.view("reach")["last"]["advice"]


# --------------------------------------------------------------------------- #
# nothing heard, and why
# --------------------------------------------------------------------------- #
def test_a_good_spot_after_a_dead_one_gets_its_right_word(tmp_path):
    """The Pi stays without a connection for minutes; the ear does not need one."""
    lab = walking(tmp_path)
    first = spot(lab)
    lab.walk((10, GONE))
    assert spot(lab)["word"] == "Nothing heard"
    view = lab.view("reach")
    assert view["running"]["offline"] and view["why"] == reach_words.OFFLINE
    lab.air.box_shift = 0                              # back again, but home() has no link yet
    lab.run(6)
    assert lab.home.link is None and spot(lab)["word"] == first["word"]
    assert running(lab)["offline"]


def test_silence_is_only_sure_when_ours_is_heard_again(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.walk((10, GONE))
    spot(lab)
    assert [s["sure"] for s in lab.engine.parts["reach"]._test["spots"]] == [False, False]
    lab.walk((5, 0))                                   # walking back is enough
    assert [s["sure"] for s in lab.engine.parts["reach"]._test["spots"]] == [False, True]
    lab.ask("reach", "finish")
    assert lab.view("reach")["last"]["spots"][1]["word"] == "Nothing heard"


def test_who_never_comes_back_is_told_that_it_is_not_sure(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.walk((10, GONE))
    spot(lab)
    lab.ask("reach", "finish")
    last = lab.view("reach")["last"]
    assert last["spots"][1]["word"] == "Not sure"
    assert "Nothing was heard at spot 2" in last["advice"]


def test_a_router_that_is_switched_off_is_no_dead_spot(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.air.router_off()
    lab.run(5)
    shown = spot(lab)
    assert (shown["state"], shown["why"]) == ("failed", reach_words.WHY["router"][1])
    lab.air.router_back()
    lab.air.move_channel(11)
    lab.run(20)
    assert spot(lab)["word"] == "Strong"


def test_silence_before_our_network_was_ever_heard_is_no_result(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    lab.air.router_off()
    assert spot(begin(lab))["why"] == reach_words.WHY["unheard"][1]
    assert lab.ask("reach", "finish") == Answer(False, reach_words.NOTHING)
    lab.run(1)
    view = lab.view("reach")
    assert view["running"] is view["last"] is None and view["headline"] == "No test yet"
    assert stored(lab)["tests"] == [] and history.events(lab.config, part="reach") == []


# --------------------------------------------------------------------------- #
# something comes between
# --------------------------------------------------------------------------- #
def test_a_scan_costs_only_the_spot_that_is_being_measured(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.ask("reach", "spot")
    lab.run(2)
    lab.scan = SCAN
    lab.run(2)
    view = lab.view("reach")
    assert lab.over                                    # it has given the adapter back
    assert (view["state"], view["why"]) == ("waiting", reach_words.WHY["scan"][1])
    assert view["running"]["spots"][1]["about"] == "a scan has started"
    assert lab.ask("reach", "spot") == Answer(False, reach_words.WHY["scan"][1])
    lab.scan = None
    lab.run(2)
    assert running(lab)["blocked"] == "" and not lab.over
    assert "is running" not in str(running(lab))       # nor does the spot say so any more
    assert spot(lab)["word"] == "Strong" and len(running(lab)["spots"]) == 3


def test_a_scan_before_the_first_spot_does_not_change_the_ear(tmp_path):
    lab = walking(tmp_path)
    lab.scan = SCAN
    lab.run(3)
    lab.scan = None
    lab.run(3)
    assert running(lab)["note"] == "" and spot(lab)["signal"] == pytest.approx(-59, abs=2)


def test_an_adapter_that_is_pulled_out_is_never_replaced_by_the_connection(tmp_path):
    lab = walking(tmp_path)
    lab.reading = Reading(True, sim.ROUTER, signal=-48, inactive_ms=5)
    spot(lab)
    lab.ask("reach", "spot")
    lab.run(1)
    lab.adapter = ""
    lab.run(2)
    assert running(lab)["spots"][1]["about"] == "the adapter is gone"
    assert running(lab)["blocked"] == reach_words.WHY["gone"][1]
    assert lab.ask("reach", "spot") == Answer(False, reach_words.WHY["gone"][1])
    lab.run(20)
    assert running(lab)["blocked"]
    lab.adapter = "wlan8"
    lab.run(6)
    assert running(lab)["blocked"] == "" and spot(lab)["word"] == "Strong"
    assert "-48" not in json.dumps(lab.view("reach"))


def test_an_adapter_that_somebody_else_needs_is_busy_and_not_gone(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.ask("reach", "spot")
    lab.run(1)
    part = lab.engine.parts["reach"]
    part._listener.ended = True                        # as when the set-up hotspot asks for it
    lab.run(1)
    assert running(lab)["spots"][1]["about"] == "the adapter was busy"
    assert running(lab)["blocked"] == reach_words.WHY["busy"][1]
    lab.run(6)
    assert running(lab)["blocked"] == ""


def test_an_ear_that_says_nothing_is_given_up_and_its_late_result_thrown_away(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    part = lab.engine.parts["reach"]
    lab.ask("reach", "spot")
    listener, late = part._listener, part._now.id
    listener.order = None                              # it has not noticed the order
    lab.run(17)
    assert running(lab)["listening"]
    lab.run(2)
    assert running(lab)["spots"][1]["about"] == "the adapter is gone"
    listener.said.put((late, {"signal": -20, "ap": sim.ROUTER, "why": "", "more": 0,
                              "open": False}))
    lab.run(1)
    assert [s["signal"] for s in running(lab)["spots"]][1:] == [None]


# --------------------------------------------------------------------------- #
# the box's own connection as the ear
# --------------------------------------------------------------------------- #
def alone(tmp_path, reading=Reading(True, sim.ROUTER, signal=-61, inactive_ms=5)):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    lab.adapter, lab.reading = "", reading
    return begin(lab)


def test_without_a_free_adapter_the_own_connection_measures_and_says_so(tmp_path):
    lab = alone(tmp_path)
    assert running(lab)["note"] == reach_words.BY_LINK
    lab.ask("reach", "spot")
    lab.run(5)
    assert running(lab)["listening"]                   # the driver needs six seconds to follow
    lab.reading = replace(lab.reading, signal=-70)
    lab.run(3)
    assert running(lab)["spots"][0]["signal"] == -70   # the last look, not the mean
    lab.adapter = "wlan8"                              # plugged in later: the ear stays
    lab.run(20)
    lab.ask("reach", "finish")
    last = lab.view("reach")["last"]
    assert last["ear"] == "link" and "own Wi-Fi connection" in last["notes"][0]


def test_a_spot_that_was_asked_for_before_there_was_an_ear_is_measured_all_the_same(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    lab.adapter = ""
    lab.ask("reach", "begin")
    lab.ask("reach", "spot")                           # the adapter has not answered yet
    lab.run(8)
    assert running(lab)["spots"][0]["signal"] == -53


def test_a_lost_connection_that_is_the_ear(tmp_path):
    lab = alone(tmp_path)
    spot(lab, 8)
    lab.reading = replace(lab.reading, signal=-84)
    lab.run(3)
    lab.reading = Reading(False)                       # it was weak before: a dead spot
    assert spot(lab, 8)["word"] == "Nothing heard"
    lab.run(30)
    shown = spot(lab, 8)                               # it is not back yet: says nothing here
    assert (shown["state"], shown["about"]) == ("failed", "the box was offline")
    assert running(lab)["offline"] and lab.view("reach")["why"] == reach_words.OFFLINE
    lab.reading = Reading(True, sim.ROUTER, signal=-60, inactive_ms=5)
    lab.run(3)
    assert [s["sure"] for s in lab.engine.parts["reach"]._test["spots"]] == [False, True, False]


def test_a_connection_that_is_only_kept_up_is_not_alive(tmp_path):
    lab = alone(tmp_path)
    lab.reading = replace(lab.reading, inactive_ms=4000)
    assert spot(lab, 8)["state"] == "failed"


def test_a_phones_hotspot_that_the_box_joins_on_its_way_is_not_our_network(tmp_path):
    lab = alone(tmp_path)
    lab.home = replace(lab.home, link=replace(lab.home.link, bssid=PHONE_SPOT, ssid="Sam's phone"))
    lab.engine.home, lab.reading = lab.home, Reading(True, PHONE_SPOT, signal=-20, inactive_ms=5)
    lab.run(30)
    assert spot(lab, 8)["about"] == "the box was offline"


def test_a_connection_at_5_ghz_does_not_pass_for_a_strength_at_2_4(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    lab.adapter = ""
    points(lab, link=replace(lab.home.link, channel=36, mhz=5180))
    shown = spot(begin(lab), 8)
    assert (shown["signal"], shown["strength"]) == (None, "")
    assert (shown["about"], shown["five"]) == ("only at 5 GHz", "strong, -53 dBm")
    assert running(lab)["note"] == reach_words.BY_LINK


def test_an_adapter_that_cannot_listen_at_all_gives_way_to_the_connection(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)

    def broken(*args, **more):
        raise RuntimeError("dumpcap cannot be started")
    lab.tap = broken
    assert spot(begin(lab), 8)["signal"] == -53
    assert running(lab)["note"] == reach_words.BY_LINK


# --------------------------------------------------------------------------- #
# requests
# --------------------------------------------------------------------------- #
def refused(lab, words):
    assert not lab.view("reach")["start"]["ok"]
    assert lab.view("reach")["start"]["why"] == words
    assert lab.ask("reach", "begin") == Answer(False, words)


def test_when_no_test_can_begin(tmp_path):
    lab = WalkLab(tmp_path, ReachPart, FindStub)
    lab.run(.25)
    refused(lab, "The box is still finding out which Wi-Fi is yours. One moment.")
    lab.run(1)
    lab.scan = SCAN
    lab.run(2)
    refused(lab, "A scan is running. Walk when it is over.")
    lab.scan = None
    lab.engine.parts["find"].active = True
    lab.run(2)
    refused(lab, "Find it is running. End it first, then walk.")
    lab.engine.parts["find"].active = False
    lab.engine.home = replace(lab.home, points={})
    lab.run(1)
    refused(lab, "The box is connected to a Wi-Fi that you have marked as not yours.")
    lab.engine.home = Home(ready=True)
    lab.run(1)
    refused(lab, "Connect the box to your Wi-Fi first. Then it knows which one is yours.")
    view = lab.view("reach")
    assert (view["state"], view["headline"], view["level"]) == (
        "unavailable", "Your Wi-Fi is not known yet", "none")
    lab.engine.home = lab.home
    begin(lab)
    refused(lab, "A test is running already: no spot yet.")
    spot(lab)
    refused(lab, "A test is running already: 1 spot so far.")


def test_two_presses_in_a_second_are_one_spot(tmp_path):
    lab = walking(tmp_path)
    assert lab.ask("reach", "spot") == Answer(True, "", {"n": 1})
    lab.run(1)
    wait = Answer(False, "Still listening at spot 1. One moment.")
    assert lab.ask("reach", "spot") == wait == lab.ask("reach", "finish")
    lab.run(12)
    assert len(running(lab)["spots"]) == 1


def test_a_press_that_comes_late_from_a_page_out_of_reach_is_no_spot(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    for shown in (0, 2, True, "1"):
        assert lab.ask("reach", "spot", after=shown) == Answer(
            False, "The list has changed. Press again.")
    assert lab.ask("reach", "spot", after=1) == Answer(True, "", {"n": 2})


def test_without_a_test_every_request_says_so(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    for verb in ("spot", "undo", "finish", "cancel"):
        assert lab.ask("reach", verb) == Answer(False, "No test is running.")
    for verb in ("rename", "delete", "show"):
        assert lab.ask("reach", verb) == Answer(False, "This test is not there any more.")


@pytest.mark.parametrize("args, words", [
    ({"id": 1, "n": 1, "label": 5}, "That is not a name."),
    ({"id": 1, "n": 1}, "That is not a name."),
    ({"id": 1, "n": 1, "label": "\x00\x01"}, "That is not a name."),
    ({"id": 1, "n": -1, "label": "x"}, "There is no such spot."),
    ({"id": 1, "n": True, "label": "x"}, "There is no such spot."),
    ({"id": 1, "n": 2, "label": "x"}, "There is no such spot."),
    ({"id": 1, "n": [1], "label": "x"}, "There is no such spot."),
    ({"id": True, "n": 1, "label": "x"}, "This test is not there any more."),
    ({"id": "../../x", "n": 1, "label": "x"}, "This test is not there any more."),
    ({"id": {}, "n": 1, "label": "x"}, "This test is not there any more."),
    ({}, "This test is not there any more.")])
def test_odd_requests_change_nothing(tmp_path, args, words):
    lab = walking(tmp_path)
    spot(lab)
    before = json.dumps(running(lab)["spots"])
    assert lab.ask("reach", "rename", **args) == Answer(False, words)
    lab.ask("reach", "finish")
    assert lab.ask("reach", "rename", **args) == Answer(False, words)
    assert before == json.dumps(lab.view("reach")["last"]["spots"])
    for verb in ("delete", "show"):
        if args.get("id") != 1 or isinstance(args["id"], bool):
            assert lab.ask("reach", verb, **args) == Answer(
                False, "This test is not there any more.")
    assert lab.view("reach")["last"] is not None
    assert lab.ask("reach", "begin", outside="yes") == Answer(False, "Choose Inside or Outside.")
    assert running(lab) is None


@pytest.mark.parametrize("typed, name", [
    ("Kitchen", "Kitchen"), ("<b>", "<b>"), ("two\nlines ", "two lines"),
    ("x" * 10_000, "x" * 24), ("  ", ""), ("", "")])
def test_names_are_one_short_line(tmp_path, typed, name):
    lab = walking(tmp_path)
    number = running(lab)["id"]
    lab.ask("reach", "spot")                           # also while it is being measured
    answer = lab.ask("reach", "rename", id=number, n=1, label=typed)
    assert answer == Answer(True, f"Spot 1 is now {name}." if name else "Spot 1 has no name now.")
    lab.run(12)
    assert running(lab)["spots"][0]["label"] == name
    lab.ask("reach", "rename", id=number, n=1, label="Office")
    lab.ask("reach", "finish")
    assert lab.ask("reach", "rename", id=number, n=1, label=typed).ok
    assert lab.view("reach")["last"]["spots"][0]["label"] == name
    lab.run(1)
    assert stored(lab)["tests"][0]["spots"][0]["label"] == name


def test_a_spot_can_be_taken_back_also_while_it_is_measured(tmp_path):
    lab = walking(tmp_path)
    assert lab.ask("reach", "undo") == Answer(False, "There is no spot yet.")
    spot(lab)
    lab.ask("reach", "spot")
    lab.run(3)
    assert lab.ask("reach", "undo") == Answer(True, "Spot 2 is removed.")
    assert not running(lab)["listening"]
    lab.walk((.5, FAR))
    assert lab.ask("reach", "spot").data == {"n": 2}   # at once: the late result is not its own
    lab.run(12)
    assert [s["word"] for s in running(lab)["spots"]] == ["Strong", "Weak"]
    assert lab.ask("reach", "undo") == Answer(True, "Spot 2 is removed.")
    lab.run(1)
    assert [s["n"] for s in stored(lab)["running"]["spots"]] == [1]


def test_cancel_keeps_nothing_and_the_next_test_begins_at_once(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    assert lab.ask("reach", "cancel") == Answer(True, "Nothing was kept.")
    assert lab.view("reach")["running"] is None
    assert begin(lab).view("reach")["running"]["id"] == 2      # its adapter was just ending
    assert spot(lab)["word"] == "Strong"
    assert stored(lab)["tests"] == []


def test_forty_spots_are_the_most(tmp_path):
    lab = no_board(walking(tmp_path))
    for _ in range(40):
        spot(lab, 7)
    assert lab.ask("reach", "spot") == Answer(
        False, "40 spots are the most. Finish this test, then start a new one.")


def test_older_tests_can_be_shown_renamed_and_deleted(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    first, second = quick(lab, "Hall", "Kitchen"), quick(lab, "Attic")
    view = lab.view("reach")
    assert view["last"]["id"] == second
    assert view["tests"] == [{"id": first, "outside": False, "at": view["tests"][0]["at"],
                              "headline": "Strong at both spots"}]
    assert lab.ask("reach", "rename", id=first, n=2, label="Stairs").ok
    shown = lab.ask("reach", "show", id=first).data
    assert [s["label"] for s in shown["spots"]] == ["Hall", "Stairs"]
    assert lab.ask("reach", "delete", id=second) == Answer(True, "The test is deleted.")
    assert lab.view("reach")["last"] == shown and lab.view("reach")["tests"] == []
    assert not lab.ask("reach", "delete", id=second).ok
    lab.run(1)
    assert [t["id"] for t in reach_book.tests(lab.config)] == [first]


def test_the_names_of_the_last_walk_come_first(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    quick(lab, "Sam's desk", "Kitchen")
    quick(lab, "Gate", outside=True)
    begin(lab)
    number = running(lab)["id"]
    assert running(lab)["names"][:3] == ["Sam's desk", "Kitchen", "Living room"]
    spot(lab, 7)
    lab.ask("reach", "rename", id=number, n=1, label="Sam's desk")
    assert running(lab)["names"][:2] == ["Kitchen", "Living room"]


def test_the_rooms_of_the_home_come_before_the_ready_words(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    room_book.enter(lab.config, sim.ROUTER)                # as the movement radar does it; it is not in this lab
    for name in ("Study", "The room behind the big stairs", "Kitchen"):
        room_book.add(lab.config, name)
    begin(lab)
    assert running(lab)["names"][:4] == ["Study", "The room behind the big", "Kitchen", "Living room"]
    spot(lab, 7)
    lab.ask("reach", "rename", id=running(lab)["id"], n=1, label="Study")
    assert running(lab)["names"][0] == "The room behind the big" and "Study 2" in running(lab)["names"]


# --------------------------------------------------------------------------- #
# the box goes off, is forgotten, or is set to another time
# --------------------------------------------------------------------------- #
def test_a_restart_costs_only_the_spot_that_was_being_measured(tmp_path):
    lab = walking(tmp_path)
    number = running(lab)["id"]
    for i, name in enumerate(("Hall", "Kitchen", "Attic"), 1):
        spot(lab, 7)
        lab.ask("reach", "rename", id=number, n=i, label=name)
    lab.ask("reach", "spot")
    lab.run(2)
    lab.restart_engine()
    lab.run(10)
    now = running(lab)
    assert [s["label"] for s in now["spots"]] == ["Hall", "Kitchen", "Attic"]
    assert not now["listening"] and now["id"] == number
    assert spot(lab)["n"] == 4


def test_a_power_cut_costs_no_more_although_the_clock_is_behind_afterwards(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.run(1)
    lab.ask("reach", "spot")
    lab.run(1)
    after = WalkLab(tmp_path, ReachPart).run(5)        # nobody has said goodbye
    assert len(running(after)["spots"]) == 1 and spot(after)["n"] == 2


def test_a_walk_that_ended_with_the_battery_is_kept_and_not_gone_on_with(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.run(1)
    after = WalkLab(tmp_path, ReachPart)
    after.time += 3 * 86400
    after.run(2)
    view = after.view("reach")
    assert view["running"] is None and after.over
    assert view["last"]["end"] < START + 60            # when the last key was pressed
    assert "ended by itself" in view["last"]["notes"][-1]


@pytest.mark.parametrize("damage", [
    b"", b"\x00" * 900, b"[1, 2]", b'{"next": 3, "tests": [{"id": 2, "spots": [', b'"x"',
    b'{"next": true, "running": {"id": "7"}, "tests": {"a": 1}}',
    b'{"next": -4, "running": [], "tests": [null, 5, {"id": 1}, {"id": 1, "began": 1e999}]}'],
    ids=["empty", "zeros", "a list", "cut off", "a word", "odd", "of another version"])
def test_a_damaged_file_is_an_empty_one(tmp_path, damage):
    path = tmp_path / "data" / "state" / "radio" / "reach.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(damage)
    lab = WalkLab(tmp_path, ReachPart).run(1)
    assert lab.view("reach")["headline"] == "No test yet"
    assert spot(begin(lab))["word"] == "Strong"


def test_a_forgotten_walk_ends_by_itself_and_leaves_nothing_behind(tmp_path):
    lab = walking(tmp_path, outside=True, addition=True)
    lab.run(5)
    spot(lab)
    assert lab.engine._track[0] == "reach" and "reach" in lab.engine._needs
    lab.run(1700, step=5)                              # nobody looks at a screen meanwhile
    assert running(lab) is not None and lab.engine.carried
    lab.run(110, step=5)
    assert running(lab) is None and lab.view("reach")["last"]["headline"] == "Heard at 1 spot"
    lab.run(2)
    assert lab.over and lab.engine._track == ("", "") and "reach" not in lab.engine._needs
    no_board(lab).run(560, step=5)
    assert lab.engine.carried
    lab.run(60, step=5)
    assert not lab.engine.carried


def test_a_forgotten_walk_without_a_spot_is_dropped(tmp_path):
    lab = no_board(walking(tmp_path))
    lab.run(1810, step=5)
    assert running(lab) is None and lab.view("reach")["last"] is None


def test_every_press_shows_that_somebody_is_there(tmp_path):
    lab = no_board(walking(tmp_path))
    lab.scan = SCAN
    for _ in range(2):
        lab.run(1200, step=5)
        lab.ask("reach", "spot")                       # refused: a long scan
    assert running(lab) is not None


def test_the_clock_is_set_between_two_spots(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.set_clock(40 * 86400)
    lab.run(5)
    spot(lab)
    lab.set_clock(-90 * 86400)
    lab.run(5)
    assert lab.ask("reach", "finish").ok
    lab.run(1)
    test = reach_book.tests(lab.config)[0]
    times = [test["began"], *(s["at"] for s in test["spots"]), test["end"]]
    assert times == sorted(times) and times[-1] - times[0] < 60


# --------------------------------------------------------------------------- #
# what is kept and shown
# --------------------------------------------------------------------------- #
def test_nothing_is_kept_of_other_peoples_access_points(tmp_path):
    lab = no_board(WalkLab(tmp_path, ReachPart).run(1))
    strangers = [f"00:00:5E:00:{i // 100 + 60}:{i % 100:02d}" for i in range(200)]
    for i, mac in enumerate(strangers):
        name = sim.OWN_NAME if i % 40 == 0 else f"Neighbour {i}"
        lab.air.radios[mac] = sim.Radio(mac, -60 - i % 25, ssid=name, ap=True)
    begin(lab)
    spot(lab, 7)
    spot(lab, 7)
    views = json.dumps(lab.engine.live())
    lab.ask("reach", "finish")
    lab.run(1)
    kept = "".join(p.read_text(errors="replace") for p in tmp_path.rglob("*") if p.is_file())
    for text in (views, json.dumps(lab.engine.live()), kept):
        assert "Neighbour" not in text and not any(mac in text for mac in strangers)
    assert "5 more access points" in " ".join(lab.view("reach")["last"]["notes"])


def full_book():
    def one(number):
        return {"id": number, "outside": False, "began": START - number, "end": START, "ear":
                "adapter", "touched": START, "network": "Lab-WiFi", "router": sim.ROUTER,
                "points": [sim.ROUTER], "channels": [6], "open": False, "more": 0,
                "alone": False, "spots": [
                    {"n": n, "label": "W" * 24, "at": START, "signal": -40 - n, "ap": sim.ROUTER,
                     "why": "", "sure": False, "big": None, "big_on": False}
                    for n in range(1, 41)]}
    return {"next": 41, "running": one(40), "tests": [one(n) for n in range(30, 5, -1)]}


def test_a_full_book_stays_small_and_an_unchanged_view_is_the_same(tmp_path):
    lab = WalkLab(tmp_path, ReachPart)
    lab.engine.parts["reach"].box.store("reach", full_book())
    lab.run(2)
    view = json.dumps(lab.view("reach"))
    assert len(view) < 40_000
    assert len(lab.view("reach")["tests"]) == 19
    assert all(set(t) == {"id", "outside", "at", "headline"} for t in lab.view("reach")["tests"])
    lab.run(30)
    assert json.dumps(lab.view("reach")) == view
    lab.ask("reach", "finish")
    lab.run(1)
    assert [t["id"] for t in reach_book.tests(lab.config)] == [40, *range(30, 11, -1)]


def test_only_the_seconds_travel_while_it_listens(tmp_path):
    lab = walking(tmp_path)
    assert lab.watch("reach", 1)[-1] == {"left": 0}    # so the page knows that it is in reach
    lab.ask("reach", "spot")
    pulses = [p["left"] for p in lab.watch("reach", 5.5)]
    assert pulses == sorted(pulses, reverse=True) and pulses[0] == 6 and pulses[-1] == 1
    views = {json.dumps(running(lab))}
    lab.run(.25)
    assert views == {json.dumps(running(lab))} and running(lab)["takes"] == 6
    lab.run(12)
    lab.ask("reach", "finish")
    assert lab.watch("reach", 2) == []


def test_the_seconds_do_not_begin_before_the_ear_does(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    lab.hold.add("reach store")
    lab.ask("reach", "begin")
    lab.ask("reach", "spot")
    part = lab.engine.parts["reach"]
    lab.steady += 3
    assert part.pulse(lab.time) == {"left": 6}


def test_several_channels_take_longer(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    points(lab, Point("00:00:5E:00:53:F2", sim.OWN_NAME, 1, "router"),
           Point("00:00:5E:00:53:F3", sim.OWN_NAME, 11, "router"))
    begin(lab)
    assert running(lab)["takes"] == 9
    lab.ask("reach", "spot")
    lab.run(8)
    assert running(lab)["listening"]
    lab.run(3)
    assert running(lab)["spots"][0]["word"] == "Strong"


# --------------------------------------------------------------------------- #
# outside: the big antenna
# --------------------------------------------------------------------------- #
def test_outside_the_big_antenna_listens_too(tmp_path):
    lab = walking(tmp_path, outside=True, addition=True)
    lab.run(5)
    assert lab.board.track == sim.ROUTER
    shown = spot(lab)
    small, big = (lab.engine.parts["reach"]._test["spots"][0][k] for k in ("signal", "big"))
    assert big > small and shown["big"] == f"{big} dBm" and shown["about"] == "can be heard here"
    lab.walk((8, -42))
    assert spot(lab)["about"] == "only the big antenna"
    lab.walk((8, GONE))
    shown = spot(lab)
    assert (shown["state"], shown["big"]) == ("silent", "nothing")
    lab.ask("reach", "finish")
    lab.run(5)
    assert lab.board.track == ""


def test_without_the_addition_there_is_no_word_about_the_big_antenna(tmp_path):
    lab = walking(tmp_path, outside=True)
    assert spot(lab)["big"] == "" and lab.board.commands == []
    lab.ask("reach", "finish")
    assert any("radio addition" in n for n in lab.view("reach")["last"]["notes"])


def test_inside_the_big_antenna_is_left_alone(tmp_path):
    lab = walking(tmp_path, addition=True)
    lab.run(5)
    assert spot(lab)["big"] == "" and lab.board.track == ""


def test_an_address_that_find_it_follows_is_not_ours(tmp_path):
    lab = WalkLab(tmp_path, ReachPart, FindStub, addition=True).run(40)
    assert lab.engine.track("find", sim.LAMP)
    begin(lab, outside=True)
    lab.run(5)
    assert spot(lab)["big"] == "" and lab.board.track == sim.LAMP
    lab.ask("reach", "finish")
    lab.run(5)
    assert lab.engine._track == ("find", sim.LAMP) and lab.board.track == sim.LAMP


def test_a_board_on_another_channel_is_not_asked(tmp_path):
    lab = WalkLab(tmp_path, ReachPart, addition=True).run(40)
    lab.air.move_channel(11)
    points(lab, Point(sim.ROUTER, sim.OWN_NAME, 11),
           link=replace(lab.home.link, channel=11, mhz=2462))
    lab.home = replace(lab.home, points={sim.ROUTER: Point(sim.ROUTER, sim.OWN_NAME, 11)})
    lab.engine.home = lab.home
    begin(lab, outside=True)
    assert spot(lab)["big"] == "" and lab.board.track == ""


# --------------------------------------------------------------------------- #
# day and night
# --------------------------------------------------------------------------- #
def test_a_fault_ends_the_listening_and_the_walk_goes_on_afterwards(tmp_path, monkeypatch):
    lab = walking(tmp_path)
    spot(lab)

    def broken(self):
        raise ValueError("on purpose")
    with monkeypatch.context() as patched:
        patched.setattr(ReachPart, "_see_alive", broken)
        lab.run(1)
    lab.run(1)
    assert lab.over and lab.view("reach")["state"] == "error"
    lab.run(62)
    assert spot(lab)["word"] == "Strong" and len(running(lab)["spots"]) == 2


def test_what_cannot_be_written_is_tried_again(tmp_path, monkeypatch):
    lab = walking(tmp_path)
    real, tries = files.write_json, []

    def full(path, value, **more):
        if path.name == "reach.json":
            tries.append(lab.steady)
            raise OSError("no space left")
        return real(path, value, **more)
    with monkeypatch.context() as patched:
        patched.setattr(files, "write_json", full)
        spot(lab)
        lab.run(130)
    assert 2 <= len(tries) <= 5
    lab.run(61)
    assert len(stored(lab)["running"]["spots"]) == 1


def test_an_older_state_never_replaces_a_newer_one(tmp_path):
    lab = walking(tmp_path)
    part = lab.engine.parts["reach"]
    spot(lab)
    older = part._snapshot()
    spot(lab)
    lab.run(1)
    assert part._write(*older) and len(stored(lab)["running"]["spots"]) == 2


def test_a_whole_day_of_rest_costs_next_to_nothing(tmp_path):
    lab = no_board(Lab(tmp_path, ReachPart).run(1))
    lab.run(86400, step=300)
    assert not (files.folder(lab.config) / "reach.json").exists()      # the card rests, too
    part, began = lab.engine.parts["reach"], time.process_time()
    for _ in range(10_000):
        part.frame({"t": "heartbeat"}, lab.time)
        part.tick(lab.time)
    assert (time.process_time() - began) / 10_000 < .0005


def test_one_turn_of_a_long_walk_is_quick(tmp_path):
    lab = WalkLab(tmp_path, ReachPart)
    lab.engine.parts["reach"].box.store("reach", full_book())
    lab.run(5)
    part, began = lab.engine.parts["reach"], time.process_time()
    for _ in range(2000):
        part.frame({"t": "heartbeat"}, lab.time)
        part.tick(lab.time)
    assert (time.process_time() - began) / 2000 < .001


# --------------------------------------------------------------------------- #
# the reader for everybody
# --------------------------------------------------------------------------- #
def test_the_newest_walk_of_this_network(tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    number = quick(lab, "Hall")
    here, day = home(), 86400
    other = Home(router=("192.0.2.1", sim.STRANGER), ready=True)
    assert reach_book.newest(lab.config, here, lab.time)["id"] == number
    assert reach_book.newest(lab.config, here, lab.time - 9 * day)["id"] == number     # "today"
    assert reach_book.newest(lab.config, here, lab.time + 29 * day)["id"] == number
    assert reach_book.newest(lab.config, here, lab.time + 31 * day) is None
    assert reach_book.newest(lab.config, other, lab.time) is None
    assert reach_book.newest(lab.config, Home(), lab.time) is None
    assert reach_book.newest(lab.config, replace(other, link=here.link), lab.time) is not None


def test_a_spot_with_an_absurd_number_is_left_out_and_not_called_silent():
    good = {"at": 5, "signal": -60}
    odd = [{"at": 5, "signal": n} for n in (0, 7, -400, True, "x", [], 1e999)]
    test = {"id": 3, "began": 1, "end": 9, "spots": [*odd, good, {"at": "x"}, None, 7,
                                                     {"at": 6, "why": "of a later version"}]}
    book = reach_book.clean({"next": 1, "tests": [test, test, {**test, "id": True},
                                                  {**test, "end": None}, {**test, "id": 2,
                                                                          "spots": odd}]})
    assert book["next"] == 4 and len(book["tests"]) == 1
    assert [(s["n"], s["signal"], s["why"]) for s in book["tests"][0]["spots"]] == [
        (1, -60, ""), (2, None, "gone")]


def test_what_is_stored_is_read_back_unchanged(tmp_path):
    lab = walking(tmp_path, outside=True)
    spot(lab)
    lab.walk((8, GONE))
    spot(lab)
    lab.run(1)
    raw = json.loads((files.folder(lab.config) / "reach.json").read_text())
    assert reach_book.clean(raw) == raw


# --------------------------------------------------------------------------- #
# what the reviewers found
# --------------------------------------------------------------------------- #
def _lab(tmp_path, **more):
    return WalkLab(tmp_path, ReachPart, **more).run(1)


def _finish(lab):
    assert lab.ask("reach", "finish").ok
    lab.run(2)


class EarsStub(Part):
    key, title, order = "ears", "Ear check", 50

    def view(self, now):
        return {"state": "ok", "headline": "x", "compare": {"running": True}}


def test_a_router_that_changes_its_channel_while_we_are_far_away_is_found_again(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.air.radios[sim.ROUTER].rssi = -75
    lab.run(8)
    spot(lab)
    lab.air.move_channel(11)
    lab.run(10)
    lab.air.radios[sim.ROUTER].rssi = -40
    lab.run(30)
    assert spot(lab)["word"] in ("Very strong", "Strong")


def test_different_namesakes_at_different_spots_are_added_up(tmp_path):
    lab = walking(tmp_path)
    for i in range(3):
        mac = f"00:00:5E:00:53:D{i}"
        lab.air.radios[mac] = sim.Radio(mac, -50, ssid=sim.OWN_NAME, ap=True)
        lab.run(1)
        spot(lab)
        lab.air.radios[mac].on = False
        lab.run(2)
    assert lab.engine.parts["reach"]._test["more"] == 3


def by_link(tmp_path, signal, outside=False):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    lab.adapter, lab.reading = "", Reading(True, sim.ROUTER, signal=signal, inactive_ms=5)
    return begin(lab, outside=outside)


def test_one_look_in_a_pause_does_not_make_a_heard_spot_silent(tmp_path):
    lab = by_link(tmp_path, -84)
    assert lab.ask("reach", "spot").ok
    lab.run(5.5)
    lab.reading = replace(lab.reading, inactive_ms=1100)
    lab.run(2)
    assert running(lab)["spots"][0]["word"] == "Weak"


def test_outside_a_lost_connection_is_not_silence(tmp_path):
    lab = by_link(tmp_path, -84, outside=True)
    lab.reading = Reading(False)
    assert spot(lab, 8)["about"] == "the box was offline"


def test_after_a_restart_the_network_has_been_heard_before(tmp_path):
    lab = walking(tmp_path)
    spot(lab)
    lab.air.radios[sim.ROUTER].rssi = -140
    lab.restart_engine()
    lab.run(5)
    assert spot(lab)["word"] == "Nothing heard"


def test_the_big_antenna_that_follows_another_access_point_says_nothing(tmp_path):
    lab = walking(tmp_path, outside=True, addition=True)
    lab.run(5)
    part = lab.engine.parts["reach"]
    assert lab.ask("reach", "spot").ok
    part._now.lines = 20
    part._write_down(signal=-70, ap="00:00:5E:00:53:02")
    assert running(lab)["spots"][0]["big"] == ""


def test_no_walk_begins_while_the_ear_check_compares(tmp_path):
    lab = WalkLab(tmp_path, ReachPart, EarsStub)
    lab.run(2)
    assert not lab.ask("reach", "begin", outside=False).ok


def test_an_adapter_that_is_just_given_back_is_still_the_ear(tmp_path):
    lab = WalkLab(tmp_path, ReachPart)
    lab.run(1)
    real, free = lab.engine._borrow, lab.steady + 2
    def borrow(key, work, channel=None):
        if lab.steady < free:
            raise NoAdapter("The USB Wi-Fi adapter is in use: wlan8 is busy — in use by Find it.")
        return real(key, work, channel)
    lab.engine._borrow = borrow
    lab.ask("reach", "begin", outside=False)
    lab.run(12)
    assert lab.view("reach")["running"]["note"] == ""


def test_an_adapter_that_fails_at_once_is_not_switched_all_the_time(tmp_path):
    lab = WalkLab(tmp_path, ReachPart)
    lab.run(1)
    lab.ask("reach", "begin", outside=False)
    lab.run(5)
    lab.ask("reach", "spot")
    lab.run(12)
    tries = []
    def borrow(key, work, channel=None):
        tries.append(lab.steady)
        raise RuntimeError("dumpcap ended by itself")
    lab.engine._borrow = borrow
    lab.adapter = ""
    lab.run(600)
    assert len(tries) <= 20, len(tries)


def test_a_walk_elsewhere_is_not_told_at_home_because_home_is_listed(tmp_path):
    lab = _lab(tmp_path)                                   # a visit; wifi_own_networks = home
    lab.home = replace(lab.home, points={**lab.home.points,
                                         MY_HOME: Point(MY_HOME, "", None, "listed")})
    lab.engine.home = lab.home
    lab.ask("reach", "begin")
    lab.run(2)
    spot(lab, 8)
    _finish(lab)
    link = Link("w", MY_HOME, "Home", 1, 2412, -50, True)
    at_home = Home({MY_HOME: Point(MY_HOME, "Home", 1)}, frozenset({"Home"}),
                   ("198.51.100.1", "00:00:5E:00:53:88"), frozenset(), link, True)
    assert reach_book.newest(lab.config, at_home, lab.time) is None


def test_no_walk_begins_in_a_strange_network_because_home_is_listed(tmp_path):
    lab = _lab(tmp_path)
    lab.home = lab.engine.home = replace(lab.home, points={
        MY_HOME: Point(MY_HOME, "", None, "listed")})
    answer = lab.ask("reach", "begin")
    assert not answer.ok and "marked as not yours" in answer.words


def test_a_dead_spot_on_two_channels_is_silent_although_tuning_takes_time(monkeypatch):
    now, said = [100.0], []

    def tune(_iface, _channel):
        now[0] += .06                                      # sudo + iw
        return True

    def tap(_iface, each, stopping, *, beacons, turn):
        while not stopping():
            now[0] += .125
            if now[0] < 115:                               # it fades: -60, then -84
                each(ear.Frame(now[0], sim.ROUTER, "", -60 if now[0] < 105 else -84,
                               ear.Beacon(sim.OWN_NAME, 6, .1024, True, 0, 0)))
            if now[0] > 130 and listener.order is None:
                listener.order = Order(1, now[0])
            turn()
            if not listener.said.empty():
                said.append(listener.said.get()[1])
                listener.ended = True
    monkeypatch.setattr(adapter, "tune", tune)
    monkeypatch.setattr(reach_listen.adapter_ear, "tap", tap)
    listener = Listener(Ear({sim.ROUTER}.__contains__, lambda _s: False), Tuner([6, 11], 100.0),
                        lambda: now[0], lambda: False)
    listener.run("w", 6)
    assert said[0]["why"] == ""                            # is "cut", shown as "adapter is gone"


def test_forged_channels_do_not_end_the_walk(tmp_path):
    lab = _lab(tmp_path)
    lab.ask("reach", "begin")
    lab.run(2)
    for channel in range(1, 14):
        lab.engine.parts["reach"]._ear.add(ear.Frame(
            lab.steady, sim.ROUTER, "", -60, ear.Beacon(sim.OWN_NAME, channel, .1024, True, 0, 0)))
    lab.run(30)                                            # it was one moment, long ago
    spot(lab, 30)
    assert lab.view("reach")["running"]["spots"][-1]["state"] == "heard"


def test_yesterdays_walk_stays_of_yesterday_when_the_clock_is_set(tmp_path):
    lab = _lab(tmp_path)
    lab.ask("reach", "begin")
    lab.run(2)
    spot(lab, 8)
    path = tmp_path / "data/state/radio/reach.json"
    raw = path.read_text()
    lab.restart_engine()                                   # the battery was empty; the Pi's
    path.write_text(raw)                                   # clock goes on where it stopped
    lab.engine = lab._engine((ReachPart,))
    lab.run(5)
    lab.set_clock(86400)
    lab.run(3)
    test = reach_book.clean(json.loads(path.read_text()))
    assert test["running"] is None and test["tests"][0]["began"] < START + 60


def test_a_walk_that_ended_before_the_clock_was_set_is_of_today(tmp_path):
    lab = _lab(tmp_path)
    lab.ask("reach", "begin")
    lab.run(2)
    spot(lab, 8)
    _finish(lab)
    lab.set_clock(40 * 86400)
    lab.run(3)
    assert reach_book.newest(lab.config, lab.home, lab.time) is not None


def test_an_addition_that_is_there_is_not_asked_for(tmp_path):
    lab = _lab(tmp_path, addition=True)
    lab.air.move_channel(11)                               # the board stays on 6
    lab.home = lab.engine.home = home(channel=11)
    lab.run(40)
    assert lab.board.on
    lab.ask("reach", "begin", outside=True)
    lab.run(5)
    spot(lab)
    _finish(lab)
    assert "Needs the radio" not in " ".join(lab.view("reach")["last"]["notes"])


def test_a_strength_at_5_ghz_never_passes_for_one_at_2_4(tmp_path):
    lab, five = _lab(tmp_path), "00:00:5E:00:53:02"
    lab.home = replace(lab.home, points={**lab.home.points,
                                         five: Point(five, sim.OWN_NAME, 36, "joined")})
    lab.engine.home, lab.adapter = lab.home, ""
    lab.ask("reach", "begin")
    lab.run(2)
    lab.reading = Reading(True, five, signal=-58, inactive_ms=5)     # home() says so in 30 s
    spot(lab, 8)
    assert lab.view("reach")["running"]["spots"][0]["signal"] is None


def test_a_router_that_the_big_antenna_hears_has_not_fallen_silent(tmp_path):
    lab = _lab(tmp_path, addition=True)
    lab.run(40)
    lab.ask("reach", "begin", outside=True)
    lab.run(5)
    spot(lab)
    lab.air.radios[sim.ROUTER].rssi -= 42                  # through the front door; the
    lab.run(3)                                             # neighbours are as strong as before
    spot(lab)
    shown = lab.view("reach")["running"]["spots"][-1]
    assert (shown["state"], shown["about"]) == ("heard", "only the big antenna")
