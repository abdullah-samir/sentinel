# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What outlasts a restart of the movement radar: that it was on, who had which key, where everybody
stands, the last ten minutes and what was learned; and how a board that falls again and again is told.
Nothing of strangers is on the card, and of nobody a breath."""
from __future__ import annotations

import json
import random
from collections import deque
from dataclasses import replace

import pytest

from core.radio import files, motion_words as words, part_motion
from core.radio.motion_lines import Lines
from core.radio.motion_map import Directions, Together
from core.radio.motion_place import (KEYS_MAX, LASTED_S, NETS_MAX, PLACE, WAITS, WISH, Places,
                                     Wish)
from core.radio.motion_stands import Stands
from core.radio.part_motion import BROKEN_S, MotionPart
from tests.radio import helpers
from tests.radio.helpers import sim
from tests.radio.simsignals import SimWorker, answer, line
from tests.radio.test_motion_live import facts, lab_, now, on, part, view

HOME, WORK = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
LAMP, CAMERA = sim.LAMP.lower(), sim.CAMERA.lower()


def again(lab, away=20.0, power=False, run=12.0):
    """The program is started again. ``power``: the power was away, so nothing could say goodbye, the
    steady clock begins again and the board, too."""
    if not power:
        lab.engine.close()
    lab.time += away
    lab.steady = 40.0 if power else lab.steady + away
    if power:
        lab.board.restart()
    lab.board.now, lab.heard = lab.time, lab.steady
    lab.questions, lab.signals = [], SimWorker(lab)
    lab.engine = lab._engine((MotionPart,))
    return lab.run(run)


def stored(lab, name):
    return files.read_json(files.folder(lab.config) / f"{name}.json", {})


def names(lab):
    return {p["key"]: p["name"] for p in view(lab)["map"]["points"] if p["kind"] != "light"}


def key(lab, ident):
    return next(k for k, x in part(lab).run.lines.all.items() if x.ident == ident)


# --- the file of the places --------------------------------------------------------------------
def filled():
    places = Places()
    here = places.enter(HOME)
    here.keys.update({"a": "d2", "b": "p1"})
    here.directions = Directions({"a": 33.33, "n4": 12.0}, {"b": (.5, -.25)}, True)
    here.north, here.stood = 120.5, {"a": -61}
    for _ in range(8):
        here.beside.second(["d2", "router", "n4"])
    here.beside.around(["d2", "n4", "router"], {}, 0.0)
    return places


def test_a_place_comes_back_from_its_file_and_strangers_are_not_in_it():
    raw = json.loads(json.dumps(filled().written()))
    assert "n4" not in json.dumps(raw)
    places = Places(raw)
    here = places.enter(HOME)
    assert here.keys == {"a": "d2", "b": "p1"} and here.north == 120.5 and here.stood == {"a": -61}
    assert here.directions == Directions({"a": 33.3}, {"b": (.5, -.25)}, True)
    assert here.beside.near("d2", "router") == 1 and here.beside.order == ["d2", "x-1", "router"]
    assert places.written() == raw


def test_who_comes_from_another_network_was_carried_so_only_the_keys_still_hold():
    """And the place waits with all that is known of it, until the strengths say that the box is back there."""
    places = filled()
    rests = places.now.stand
    there = places.enter(WORK)
    assert not there.keys and not there.directions.any
    again = Places(json.loads(json.dumps(places.written())), Stands(json.loads(json.dumps(places.stands.written()))))
    back = again.enter(HOME)
    assert back.keys == {"a": "d2", "b": "p1"}
    assert not back.directions.any and back.north is None and not back.stood and not back.beside.order
    waits = again.stands.of(rests.id)
    assert waits.directions.any and waits.north == 120.5 and waits.stood == {"a": -61} and waits.beside.order
    places.enter(HOME)
    assert places.stands.of(rests.id) is rests and places.now.stand is not rests


def test_what_was_shown_before_the_network_was_known_belongs_to_it():
    places = Places()
    places.now.directions.hand["a"] = (.1, .9)
    assert places.enter(HOME).directions.hand == {"a": (.1, .9)}
    assert not places.enter(WORK).directions.any


def test_only_the_last_networks_and_devices_stay():
    places = Places()
    for n in range(NETS_MAX + 3):
        places.enter(f"net{n}").keys.update({f"id{i}": f"d{i + 1}" for i in range(KEYS_MAX + 5)})
    said = places.written()["nets"]
    assert list(said) == [f"net{n}" for n in range(3, NETS_MAX + 3)]
    assert len(said["net5"]["keys"]) == KEYS_MAX and "id0" not in said["net5"]["keys"]


@pytest.mark.parametrize("raw", [
    None, [], "x", {"nets": 3}, {"nets": {"": {}, "x" * 99: {}, HOME: 7}},
    {"nets": {HOME: {"keys": {"a": 5, "b": "d0", "c": "n3", "d": "../x", "e": "d1", "f": "d1"},
                     "angles": {"a": "x", "b": None, "c": float("nan")}, "north": "north",
                     "hand": {"a": [1], "b": "xy", "c": [0, 0]}, "looked": 1, "stood": {"a": 5},
                     "beside": {"alone": {"d1": "x", "d2": -3}, "both": [[1, 2, 3], ["d1", "d2", 2]],
                                "order": {"d1": 1}}}}}])
def test_a_file_that_makes_no_sense_is_no_place(raw):
    here = Places(raw).enter(HOME)
    assert here.keys in ({}, {"e": "d1"}) and not here.directions.any and not here.directions.looked
    assert here.north is None and here.stood == {} and here.beside.written() == Together().written()


def test_odd_files_never_make_it_stumble():
    rng = random.Random(4)
    odd = [None, True, -1, 1e999, "d1", "", [], {}, [1, 2], {"d1": "d2"}, ["d1", "d2", 3], "n1"]
    for _ in range(3000):
        said = {k: rng.choice(odd) if rng.random() < .5 else {str(rng.choice(odd)): rng.choice(odd)}
                for k in ("keys", "angles", "hand", "north", "looked", "beside", "stood")}
        json.dumps(Places({"nets": {HOME: said}}).written())
        Wish(rng.choice([said, rng.choice(odd), {"on": rng.choice(odd), "tries": rng.choice(odd)}]))


# --- the same key for the same device ------------------------------------------------------------
def test_a_device_gets_its_key_back_and_a_new_one_never_that_of_another():
    keys = {"a": "d2", "b": "d1", "c": "p1"}
    lines = Lines(keys=keys)
    assert [lines._new("d", i, 0).key for i in ("new", "a", "b")] == ["d3", "d2", "d1"]
    assert lines._new("d", "c", 0).key == "d4"                 # it was a phone, it stands now
    assert lines._new("n", "", 0).key == "n1" and lines._new("n", "", 0).key == "n2"
    assert keys == {"new": "d3", "a": "d2", "b": "d1", "c": "d4"}
    assert lines.keep("e", "d", "d9") == "d9" and lines.keep("f", "d", "d9") == "d5"
    assert lines.keep("g", "p", "d8") == "p1"


def test_who_leaves_and_comes_back_is_the_same_device(tmp_path):
    lab = on(lab_(tmp_path), 30)
    lamp, before = key(lab, LAMP), names(lab)
    for at in range(640):                                  # ten minutes without a word of anybody
        lab.steady, lab.time = lab.steady + 1, lab.time + 1
        part(lab).tick(lab.time)
    assert set(part(lab).run.lines.all) == {"router"}
    lab.heard = lab.steady
    lab.run(40)
    assert key(lab, LAMP) == lamp and names(lab) == before


# --- it goes on by itself ------------------------------------------------------------------------
@pytest.mark.parametrize("power", [False, True])
def test_after_a_restart_it_goes_on_by_itself_and_everything_is_where_it_was(tmp_path, power):
    lab = on(lab_(tmp_path), 60)
    lamp = key(lab, LAMP)
    lab.ask("motion", "put", key=lamp, x=.5, y=.5)
    lab.air.scene("movement")
    lab.run(20)
    lab.air.scene("still")
    lab.run(75)                                            # until the notes are on the card
    was, before = names(lab), lab.ask("motion", "past").data
    assert before["events"] and now(lab) == "still"
    again(lab, power=power, run=20)
    assert part(lab).run is not None and now(lab) == "still" and names(lab) == was
    spot = next(p for p in view(lab)["map"]["points"] if p["key"] == lamp)
    assert (spot["x"], spot["y"], spot["known"]) == (.5, .5, True)
    past = lab.ask("motion", "past").data
    assert past["events"][0]["lines"] == before["events"][0]["lines"]
    old = {k: "".join(row[1][i:i + 1] or "-" for row in past["rows"][:100])
           for i, k in enumerate(past["keys"])}
    assert any(c not in "-0123" for c in old[lamp]), "the letters stand at the right device"
    gap = [row[0] for row in past["rows"]].count("-")
    assert 18 <= gap <= (95 if power else 40)              # while it was away nothing was noted


def test_the_last_ten_minutes_come_back_before_what_has_come_meanwhile(tmp_path):
    """Reading the card takes a moment, and the radar does not wait for it."""
    lab = on(lab_(tmp_path), 40)
    lab.air.scene("movement")
    lab.run(10)
    lab.air.scene("still")
    lab.run(70)
    before = lab.ask("motion", "past").data
    lab.hold.add("motion-past")
    again(lab, run=12)
    alone = lab.ask("motion", "past").data
    assert not alone["events"] and 8 <= len(alone["rows"]) <= 13
    lab.finish("motion-past")
    lab.run(1)
    past = lab.ask("motion", "past").data
    states = "".join(row[0] for row in past["rows"])
    assert states[-8:].strip("s") == "" and past["events"][0]["lines"] == before["events"][0]["lines"]
    assert abs(past["events"][0]["ago"] - before["events"][0]["ago"] - 33) <= 3
    assert len(past["rows"]) > 130


def test_who_switched_it_off_finds_it_off_after_a_restart(tmp_path):
    lab = on(lab_(tmp_path), 20)
    assert stored(lab, WISH)["on"] is True
    lab.ask("motion", "off")
    again(lab)
    assert now(lab) == "off" and view(lab)["headline"] == "Switched off"
    assert stored(lab, WISH) == {"on": False, "tries": 0}


def test_a_box_that_was_carried_while_it_had_no_power_forgets_its_directions(tmp_path):
    lab = on(lab_(tmp_path), 60)
    lab.ask("motion", "put", key=key(lab, LAMP), x=.5, y=.5)
    lab.run(270, step=1)                                       # nothing says goodbye
    for radio in lab.air.radios.values():
        radio.rssi -= 20
    again(lab, power=True, run=90)
    assert not part(lab).place.directions.any and view(lab)["hint"].startswith("The box was moved")


def test_a_box_that_was_never_switched_on_stays_off(tmp_path):
    lab = again(lab_(tmp_path))
    assert now(lab) == "off" and not stored(lab, WISH) and part(lab).run is None


def test_when_the_box_falls_again_and_again_the_radar_waits_longer(tmp_path):
    """It might be the radar that makes a weak power supply give way."""
    lab = on(lab_(tmp_path), 20)
    for n, wait in enumerate(WAITS[:4], 1):
        again(lab, power=True, run=8)
        if wait:
            v = view(lab)
            assert (v["now"], v["headline"], v["can"]) == ("off", words.GOES_ON, True)
            assert f"waits {wait / 60:.0f} more minutes" in v["why"] and part(lab).run is None
            lab.run(wait - 15, step=1)
            assert part(lab).run is None
            lab.run(12)
        assert part(lab).run is not None and stored(lab, WISH)["tries"] == n
    lab.run(LASTED_S + 5, step=1)
    assert stored(lab, WISH) == {"on": True, "tries": 0}       # this time it lasted


def test_who_does_not_want_to_wait_presses_the_button(tmp_path):
    lab = on(lab_(tmp_path), 5)
    for _ in range(2):
        again(lab, power=True, run=8)
    again(lab, power=True, run=8)
    assert now(lab) == "off" and lab.ask("motion", "on").ok
    assert now(lab) == "begins" and stored(lab, WISH) == {"on": True, "tries": 0}


def test_after_something_went_wrong_it_goes_on_a_minute_later_and_later_after_the_third_time(
        tmp_path, monkeypatch):
    lab = on(lab_(tmp_path), 30)
    monkeypatch.setattr(MotionPart, "_second", lambda *_a: 1 / 0)
    lab.run(2)
    assert part(lab).run is None and view(lab)["state"] == "error"
    lab.run(2 * BROKEN_S + 10)
    assert part(lab).run is None and stored(lab, WISH)["tries"] == 2
    v = lab.run(BROKEN_S).view("motion")
    assert v["headline"] == words.GOES_ON and "went wrong" in v["why"] and "4 more minutes" in v["why"]
    monkeypatch.undo()
    lab.run(200, step=1)
    assert part(lab).run is None
    lab.run(50, step=1)
    assert now(lab) == "still"


def test_a_scan_after_the_start_comes_first(tmp_path):
    lab = on(lab_(tmp_path), 20)
    lab.scan = {"id": 1}
    again(lab, run=30)
    assert part(lab).run is None
    lab.scan = None
    lab.run(5)
    assert part(lab).run is not None


# --- what the signal chain keeps ------------------------------------------------------------------
def test_the_signal_chain_is_told_where_it_keeps_what_it_learns(tmp_path):
    lab = on(lab_(tmp_path), 3)
    place = lab.signals.place
    assert place["net"] == sim.ROUTER and "fresh" not in place
    assert place["file"].startswith(str(files.folder(lab.config) / "learned")) \
        and sim.ROUTER.lower() not in place["file"].lower()
    told = {k: x["id"] for k, x in lab.signals.told.items()}
    assert told["router"] == sim.ROUTER.lower() and told[key(lab, LAMP)] == LAMP
    lab.run(3)
    lights = [k for k, x in part(lab).run.lines.all.items() if x.kind == "light"]
    assert lights and all(lab.signals.told[k]["id"] == "" for k in lights if k in lab.signals.told)
    lab.ask("motion", "anew")
    assert lab.signals.place == {**place, "fresh": True}


def test_another_network_is_another_place_for_it(tmp_path):
    lab = on(lab_(tmp_path), 5)
    one = lab.signals.place
    facts(lab, router=("192.0.2.1", sim.STRANGER))
    assert lab.signals.place["net"] == sim.STRANGER and lab.signals.place["file"] != one["file"]
    assert [p and p["net"] for p in lab.signals.places] == [sim.ROUTER, sim.STRANGER]


def test_without_a_known_router_nothing_is_kept_and_later_it_is(tmp_path, monkeypatch):
    """It never was known since the start: a network that was known a moment ago goes on counting, also when the radar was
    off then (``test_motion_net.py``)."""
    here = helpers.home()
    monkeypatch.setattr(helpers, "home", lambda *a, **k: replace(here, router=("192.0.2.1", "")))
    lab = on(lab_(tmp_path), 5)
    assert lab.signals.place is None and not stored(lab, PLACE)
    was = names(lab)
    facts(lab, router=("192.0.2.1", sim.ROUTER))
    assert lab.signals.place["net"] == sim.ROUTER and names(lab) == was
    lab.ask("motion", "off")
    assert set(stored(lab, PLACE)["nets"][sim.ROUTER]["keys"]) >= {LAMP, CAMERA}


@pytest.mark.parametrize("kept, said", [
    ({"knew": 0, "here": False, "saved": None}, ""),
    ({"knew": 0, "here": True, "saved": None}, "saved after two minutes"),
    ({"knew": 0, "here": True, "saved": 30}, "is saved"),
    ({"knew": 1, "here": True, "saved": None}, "knew 1 device,"),
    ({"knew": 7, "here": True, "saved": 30}, "knew 7 devices, so nothing had to be learned again")])
def test_the_page_says_what_was_kept(tmp_path, kept, said):
    lab = lab_(tmp_path)
    lab.signals.says = {**answer({"d1": line()}), "kept": kept}
    on(lab, 4)
    assert said in view(lab)["kept"]["say"] and bool(view(lab)["kept"]["say"]) == bool(said)


# --- a board that falls -------------------------------------------------------------------------------
def test_a_short_restart_of_the_board_changes_no_answer(tmp_path):
    lab = on(lab_(tmp_path), 60)
    assert now(lab) == "still"
    lab.board.hang()
    said = []
    for _ in range(48):
        lab.run(.25)
        said.append(now(lab))
    assert "paused" in said and said[-1] == "still"
    after = said[len(said) - said[::-1].index("paused"):]
    listens = after.count("begins")
    assert set(after[listens:]) == {"still"} and listens <= 8, "the first second it measures is enough"


def test_after_a_long_silence_it_finds_out_anew(tmp_path):
    lab = on(lab_(tmp_path), 60)
    lab.plugged = False
    lab.run(40)
    assert now(lab) == "paused" and part(lab).run.judge.moving is None


def test_the_restarts_of_the_last_hour_are_told_with_how_much_it_listened(tmp_path):
    lab = on(lab_(tmp_path), 100)
    assert view(lab)["falls"] == {"n": 0, "last": None, "measured": 100, "caught": 0, "say": ""}
    for _ in range(2):
        lab.board.hang()
        lab.run(50)
    falls = view(lab)["falls"]
    assert falls["n"] == 2 and 45 < lab.time - falls["last"] < 51 and 90 <= falls["measured"] < 100
    assert falls["say"] == f"The board restarted 2 times in the last hour. The radar listened " \
                           f"{falls['measured']} % of that time."
    run = part(lab).run
    run.falls = deque(at - 3600 for at in run.falls)           # an hour later
    lab.run(1)
    assert view(lab)["falls"] == {"n": 0, "last": None, "measured": falls["measured"], "caught": 0, "say": ""}


def test_what_the_board_has_caught_is_told_since_the_radar_was_switched_on(tmp_path):
    lab = lab_(tmp_path)
    lab.run(5)
    lab.board.say(t="guard_blocks", short=7, odd=0)        # before it was switched on
    on(lab.run(1), 60)
    assert view(lab)["falls"]["caught"] == 0 and view(lab)["falls"]["say"] == ""
    lab.board.say(t="guard_blocks", short=8, odd=0)
    lab.run(1)
    assert view(lab)["falls"]["say"].startswith("The board threw away 1 damaged piece of what it heard.")
    lab.board.say(t="guard_blocks", short=19, odd=2)
    lab.run(1)
    falls = view(lab)["falls"]
    assert falls["caught"] == 12 and "threw away 12 damaged pieces" in falls["say"]
    lab.board.hang()                                                # its own count begins anew, ours goes on
    lab.run(30)
    lab.board.say(t="guard_blocks", short=1, odd=0)
    lab.run(1)
    falls = view(lab)["falls"]
    assert falls["n"] == 1 and falls["caught"] == 13
    assert falls["say"].startswith("The board restarted once in the last hour.") and "13 damaged" in falls["say"]


# --- when it is written ---------------------------------------------------------------------------------
def test_the_place_is_written_when_somebody_new_has_come_and_seldom_otherwise(tmp_path, monkeypatch):
    lab = lab_(tmp_path)
    box, wrote = part(lab).box, []
    real = box.store
    monkeypatch.setattr(box, "store", lambda name, value: wrote.append(name) or real(name, value))
    monkeypatch.setattr(part_motion, "PLACE_S", 20.0)
    monkeypatch.setattr(part_motion, "SLOWLY_S", 120.0)
    on(lab, 0)
    lab.run(720, step=1)
    assert wrote.count(WISH) == 1 and 4 <= wrote.count(PLACE) <= 9
    lab.ask("motion", "put", key=key(lab, LAMP), x=0, y=1)
    assert wrote[-1] == PLACE
    assert stored(lab, PLACE)["nets"][sim.ROUTER]["hand"] == {LAMP: [0, 1]}


def test_nothing_of_strangers_and_no_breath_is_on_the_card(tmp_path):
    """Everything that a run leaves behind, looked through letter by letter."""
    lab = lab_(tmp_path)
    lab.signals.says = answer({"d1": line(), "d2": line()}, still=[(15.4, "d1")])
    on(lab, 75)
    lights = [x for x in part(lab).run.lines.all.values() if x.kind == "light"]
    assert lights and view(lab)["still"], "there are strangers, and somebody breathes"
    lab.air.scene("movement")
    lab.run(30)
    lab.air.scene("still")
    lab.run(60)
    lab.ask("motion", "off")
    lab.run(3)
    lab.engine.close()
    live = files.live_dir(lab.config)
    kept = [p for p in files.folder(lab.config).rglob("*") if p.is_file() and live not in p.parents]
    assert {p.name.split("-")[0] for p in kept} >= {"motion", "day"}
    for path in kept:
        text = path.read_text(errors="replace")
        assert sim.STRANGER.lower() not in text.lower() and "Light " not in text, path
        assert "15.4" not in text and "breath" not in text and "rate" not in text, path
        for name in {x.name for x in lights} | {x.key for x in lights}:
            assert f'"{name}"' not in text, (path, name)
