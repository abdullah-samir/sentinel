# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The questions of the box, all of them together: each one comes up in a life as it happens, in its words and with its
buttons, and each button does what it says. Only one is asked at a time, the most important one first. The parts of the
radar have tests of their own for when they ask; here none of them is put out of the way."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core import device_bonds
from core.device_bonds import YOU, Bonds
from core.radio import files
from core.radio.motion_do_homes import COMPARE_S
from core.radio.motion_run import LATER, RANKS
from tests.radio.helpers import sim
from tests.radio.simstands import HOME, LATE, MINUTE, OFFICE, SOON, Carried, quick
from tests.radio.test_motion_carried import carried_away
from tests.radio.test_motion_do_one import FAR, network, part
from tests.radio.test_motion_do_one import made as radios
from tests.radio.test_motion_walk_story import ROOMS, Walker

AWHILE = 3 * MINUTE


@pytest.fixture
def box(tmp_path, monkeypatch) -> Walker:
    """A home with three rooms, and the box has listened long enough to know where it stands."""
    quick(monkeypatch)
    box = Walker(tmp_path)
    return box.run(SOON).listens()


def until(box, id_: str) -> dict:
    """As it comes: the question, when the box asks this one."""
    asked = box.until(lambda: (box.question or {}).get("id") == id_, 3 * COMPARE_S).question
    assert asked and asked["id"] == id_, asked
    return asked


def says(asked: dict) -> tuple:
    return asked["say"], asked["yes"], asked["no"], asked["opens"]


def in_hall(box) -> Walker:
    assert box.ask("box_room", id=box.room("Hall")).ok
    return box


def gone(box, id_: str) -> bool:
    return (box.run(1).question or {}).get("id") != id_


# --------------------------------------------------------------------------- what a new home is asked
def test_one_after_the_other_and_not_now_is_for_a_month(box):
    """Nothing is urgent in a new home: first the room of the box, then the walk, the plan and the directions."""
    for id_, said in (
            ("box-room", ("In which room does this box stand?", "Choose", LATER, "box-room")),
            ("walk", ("Take a walk through your rooms. Then the radar can say in which room something moves.", "Begin", LATER, "walk")),
            ("plan", ("The order of the rooms is a guess. Move them to where they lie.", "Edit", LATER, "plan")),
            ("look", ("Look round once, then the directions are right.", "Begin", LATER, "look"))):
        assert says(until(box, id_)) == said
        assert not box.ask("answer", id="home", yes=True).ok, "that one is not asked now"
        assert box.answer(id_, False).ok
    assert box.run(2).question is None
    box.restart().run(AWHILE)
    assert box.question is None, "the box keeps it, not the browser"
    box.lab.time += 31 * 86400
    until(box, "box-room")


def test_what_is_done_is_not_asked_any_more(box):
    in_hall(box)
    until(box, "walk")
    box.walks()
    assert until(box, "plan")
    d = box.ask("plan").data
    assert box.ask("plan_put", rev=0, floors=d["floors"], rooms=d["rooms"]).ok
    assert until(box, "look")["no"] == LATER


def test_a_place_without_rooms_may_be_drawn(tmp_path, monkeypatch):
    quick(monkeypatch)
    box = Carried(tmp_path)
    assert says(until(box, "plan")) == ("Draw your place from its rooms. A rough sketch is enough.", "Begin", LATER, "plan")


# --------------------------------------------------------------------------- the walk
@pytest.mark.parametrize("yes", [True, False])
def test_an_interrupted_walk(box, yes):
    in_hall(box).begins().goes(*ROOMS, *ROOMS, "Kitchen")
    box.ask("off")
    box.ask("on")
    assert says(until(box, "draft")) == ("Your walk was interrupted. You have been in 3 rooms twice.", "Go on",
                                         "Finish with what there is", "")
    assert box.answer("draft", yes).ok and gone(box, "draft")
    if yes:
        assert box.walk["walk"] and box.question is None, "while somebody walks nobody asks him anything"
    else:
        box.run(3)
        assert box.walk["proof"]["ok"]


# --------------------------------------------------------------------------- where the box stands
@pytest.mark.parametrize("yes", [True, False])
def test_was_it_carried(box, yes):
    in_hall(box).walks()
    carried_away(box)
    assert says(until(box, "moved")) == ("Was the box carried? What it learned in Hall waits until it is back.", "Yes",
                                         "No, it is still in Hall", "")
    assert box.answer("moved", yes).ok and gone(box, "moved")
    assert box.stand.room == ("" if yes else "Hall")
    if yes:
        until(box, "box-room")


@pytest.mark.parametrize("yes", [True, False])
def test_does_it_stand_there_again(box, yes):
    """After a journey, while the radar is off, nothing can be compared."""
    in_hall(box).walks()
    box.ask("off")
    box.behind(OFFICE).behind(HOME)
    assert says(until(box, "same")) == ("Does the box stand in Hall again?", "Yes", "No", "")
    assert box.answer("same", yes).ok and gone(box, "same")
    assert box.stand.room == ("Hall" if yes else "") and (box.until(lambda: box.walk["proof"]).walk["proof"] is not None) is yes


@pytest.mark.parametrize("yes", [True, False])
def test_does_it_face_the_same_way(box, yes):
    box.learns()
    was = dict(box.stand.directions.angles)
    carried_away(box)
    assert box.answer("moved", True).ok
    box.run(LATE).to("Study").back()
    assert says(until(box, "faces")) == ("Does the box face the same way as before?", "Yes", "No", "")
    assert box.answer("faces", yes).ok and gone(box, "faces")
    assert box.stand.directions.angles == (was if yes else {})


@pytest.mark.parametrize("yes", [True, False])
def test_a_new_place(box, yes):
    """A router that nobody knows, and not enough devices that could tell whether it is the same home."""
    in_hall(box)
    home = box.walk["home"]["id"]
    box.behind(OFFICE)
    assert box.walk["list"] == []
    assert says(until(box, "home")) == (
        "This is a new place for the box. At home behind a new router? Then its rooms, plan and walk come back.",
        "It is the same home", "Another place", "")
    assert box.answer("home", yes).ok and gone(box, "home")
    assert (box.walk["home"]["id"] == home) is yes and bool(box.walk["list"]) is yes


def test_what_cannot_be_saved_comes_before_everything_else(box, monkeypatch):
    in_hall(box)
    until(box, "walk")
    with monkeypatch.context() as patch:
        patch.setattr(files, "write_json", lambda *a, **k: (_ for _ in ()).throw(OSError("full")))
        box.leaves("Kitchen")
        assert says(until(box, "unsaved")) == ("The last change is not saved. The card may be full.", "Try again", "", "")
        assert not box.ask("answer", id="unsaved", yes=False).ok and not box.ask("answer", id="unsaved", yes="later").ok
        said = box.answer("unsaved")
        assert not said.ok and "could not be saved" in said.words
    assert box.answer("unsaved").ok and until(box, "moved")


# --------------------------------------------------------------------------- one device
def away(lab) -> None:
    for other in set(RANKS) - {"one", "two"}:
        assert part(lab).kept.put_away(other)


@pytest.mark.parametrize("yes", [True, False])
def test_do_they_look_like_one_device(tmp_path, yes):
    lab = radios(tmp_path, (FAR, "Lab-WiFi-5G", 36))
    away(lab)
    asked = lab.run(2).view("motion")["question"]
    assert asked["id"] == "one:a1" and " look like one device. " in asked["say"]
    assert (asked["yes"], asked["no"], asked["opens"]) == ("Make them one", "No", "")
    assert lab.ask("motion", "answer", id="one:a1", yes=yes).ok
    assert lab.run(2).view("motion")["question"] is None and bool(device_bonds.load(lab.config).one) is yes


@pytest.mark.parametrize("yes", [True, False])
def test_or_like_two(tmp_path, yes):
    second = "02:00:00:9A:44:08"
    lab = radios(tmp_path, (second, "Old name", 6))
    away(lab)
    device_bonds.change(lab.config, Bonds.bind, [lab.home.link.bssid, second], YOU)
    network(lab, {**lab.home.points, second: replace(lab.home.points[second], ssid=sim.OWN_NAME)})
    asked = lab.run(2).view("motion")["question"]
    assert asked["id"].startswith("two:") and " may be two boxes. " in asked["say"]
    assert (asked["yes"], asked["no"], asked["opens"]) == ("Take apart", "Leave them together", "")
    assert lab.ask("motion", "answer", id=asked["id"], yes=yes).ok
    assert lab.run(2).view("motion")["question"] is None and bool(device_bonds.load(lab.config).one) is not yes


def test_each_question_of_the_list_is_in_this_file():
    from pathlib import Path
    text = Path(__file__).read_text(encoding="utf-8")
    assert [name for name in RANKS if f'"{name}"' not in text and f'"{name}:' not in text] == []
