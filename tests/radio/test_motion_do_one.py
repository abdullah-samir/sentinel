# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Several entries that are one device: what a person can ask, what the box does by itself and what it only asks, and
that all of it can be taken back. Nothing that he has said is lost: taken apart, each entry has what it had. An invented
home; the orders are those of the page."""
import errno
import json
from dataclasses import replace

import pytest

from core import device_bonds, device_names
from core.device_bonds import BOX, YOU, Bonds
from core.radio import files, motion_words as words, places, room_book
from core.radio.known import Device, Point
from core.radio.motion_do_one import DAY_S, LOOK_S, UNDO_MAX
from core.radio.motion_lines import LEAVE_S, ROUTER
from core.radio.motion_run import SUBJECTS
from core.radio.part_motion import MotionPart
from tests.radio.helpers import START, Lab, sim
from tests.radio.simfive import Radio as Five
from tests.radio.test_motion_devices import CABLE, FIVE, GUESTS

LAMP, CAMERA = sim.LAMP.lower(), sim.CAMERA.lower()
FAR = "00:00:5E:00:53:91"                  # a radio on 5 GHz with a number of quite another place
LOW, HIGH = "02:00:00:77:10:20", "02:00:00:77:10:21"               # an access point of another maker


def made(root, *radios, on=True, since=0.0, scans=()) -> Lab:
    """A home whose router calls ``radios``: (address, name, channel, or None where nobody knows it)."""
    lab = Lab(root, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.five.there, lab.five.radios = True, {}
    points = {m: replace(p, since=since) for m, p in lab.home.points.items()}
    for mac, name, channel in radios:
        points[mac] = Point(mac, name, channel, "router", since=since)
        if channel and channel < 15:
            lab.air.radios[mac] = replace(lab.air.radios[CABLE], mac=mac, ssid=name)
        elif channel:
            lab.five.radios[mac] = Five(10, -52, True)
    lab.home = replace(lab.home, points=points)
    lab.known = replace(lab.known, devices=(*lab.known.devices, *(
        Device(m.lower(), m, ip, name, "smart_device", here=True, in_last_run=True) for m, ip, name in scans)))
    lab.run(3)
    for other in set(SUBJECTS) - {"one"}:                  # they may have something more urgent to ask
        setattr(part(lab), f"_question_{other}", lambda run: [])
    if on:
        lab.ask("motion", "on")
        lab.run(20)
    return lab


@pytest.fixture
def lab(tmp_path) -> Lab:
    return made(tmp_path)


def part(lab) -> MotionPart:
    return lab.engine.parts["motion"]


def key(lab, mac) -> str:
    return next(k for k, x in part(lab).run.lines.all.items() if x.ident == mac.lower())


def rows(lab) -> dict:
    """name -> entry of the page"""
    return {p["name"]: p for p in lab.view("motion")["map"]["points"]}


def ask(lab, verb, **args):
    said = lab.ask("motion", verb, **args)
    assert not said.words or said.words[-1] in ".?", said
    return said


def bonds(lab) -> list:
    return [(b.of, b.by) for b in device_bonds.load(lab.config).one]


def looks_again(lab) -> dict:
    """The signs are looked at once more, as every ten minutes. The view after that."""
    part(lab)._looked = None
    return lab.run(2).view("motion")


def network(lab, points) -> None:
    """These are the radios of the own network from now on; the engine reads it twice a minute."""
    lab.home = replace(lab.home, points=points)
    lab.engine._due["facts"] = 0.0
    lab.run(1)


def full(lab, monkeypatch, *names):
    """The card is full: nothing can be written to these files any more."""
    real = files.write_raw

    def write(path, raw, **more):
        if path.stem in names:
            raise OSError(errno.ENOSPC, "No space left on device")
        real(path, raw, **more)
    monkeypatch.setattr(files, "write_raw", write)


# --------------------------------------------------------------------------- put together
def test_two_devices_become_one_and_whatever_is_said_of_one_line_is_said_of_all(lab):
    device_names.save(lab.config, CAMERA, "Door camera")
    lamp, camera = key(lab, LAMP), key(lab, CAMERA)
    said = ask(lab, "one", keys=[lamp, camera])
    assert said.ok and said.words == "Door camera is one device now, with 2 lines." and said.data == {"n": 1, "key": lamp}
    p = rows(lab)["Door camera"]
    assert p["key"] == lamp and [x["key"] for x in p["one"]["lines"]] == [lamp, camera] and p["one"]["by"] == "you"
    assert "lamp" not in rows(lab) and bonds(lab) == [((LAMP, CAMERA), YOU)]
    all_ = part(lab).run.lines.all
    for on in (False, True):                               # by the key of the line below it
        said = ask(lab, "device", key=camera, on=on)
        assert said.ok and said.words == f"Door camera {'helps again' if on else 'is left out'}."
        lab.run(1.25)
        assert (all_[lamp].on, all_[camera].on, rows(lab)["Door camera"]["on"]) == (on, on, on)
        assert part(lab).watch.now.off == (set() if on else {LAMP, CAMERA})
    assert ask(lab, "put", key=camera, x=.3, y=.4).words == "Door camera stands there now."
    assert part(lab).place.directions.hand == {LAMP: (.3, .4)}, "written at the lead"
    lab.run(1.25)
    p = rows(lab)["Door camera"]
    assert (p["x"], p["y"], p["known"]) == (.3, .4, True)
    assert ask(lab, "watch", only=[camera]).words.startswith("Watching 1 of ")
    assert part(lab).watch.now.chosen == (LAMP, CAMERA) and all_[lamp].watched and rows(lab)["Door camera"]["picked"]


@pytest.mark.parametrize("args, why", [
    ({}, "at least two"), ({"keys": []}, "at least two"), ({"keys": "d1"}, "at least two"), ({"keys": ["LAMP"]}, "at least two"),
    ({"keys": ["LAMP", "LAMP"]}, "at least two"), ({"keys": ["LAMP", "d99"]}, "not there"), ({"keys": ["LAMP", 7]}, "not there"),
    ({"keys": ["LAMP", "box"]}, "not there|box itself"), ({"keys": ["LAMP", "LIGHT"]}, "another network"),
    ({"keys": [None, {}]}, "not there")])
def test_what_makes_no_sense_changes_nothing(tmp_path, args, why, _kept={}):
    lab = _kept.get("lab") or _kept.setdefault("lab", made(tmp_path))      # one home for all of them
    names = {"LAMP": key(lab, LAMP), "LIGHT": next(k for k, x in part(lab).run.lines.all.items() if x.kind == "light")}
    if isinstance(args.get("keys"), list):
        args = {"keys": [names.get(k, k) if isinstance(k, str) else k for k in args["keys"]]}
    said = ask(lab, "one", **args)
    import re
    assert not said.ok and re.search(why, said.words) and said.data == {} and bonds(lab) == []


def test_two_rooms_are_asked_about_and_the_chosen_one_is_written_at_the_lead(lab):
    places.set_place(lab.config, LAMP, "Kitchen, On a shelf", START)
    places.set_place(lab.config, CAMERA, "Hall", START + 1)
    lab.run(1)
    lamp, camera, things = key(lab, LAMP), key(lab, CAMERA), part(lab).things
    kitchen, hall = things.shown(LAMP), things.shown(CAMERA)
    said = ask(lab, "one", keys=[lamp, camera])
    assert not said.ok and said.data == {"ask": "rooms", "rooms": [kitchen, hall], "say": said.words}
    assert said.words == "lamp is in Kitchen and camera is in Hall. One device has one room." and bonds(lab) == []
    said = ask(lab, "one", keys=[lamp, camera], room=hall)
    p = rows(lab)["lamp"]
    assert said.ok and (p["room"], p["in"], p["near"]) == ("Hall", hall, "Hall, On a shelf")
    assert places.rooms(lab.config)[CAMERA] == (hall, "Hall")
    assert ask(lab, "one_undo", n=said.data["n"]).ok
    assert {n: (p["room"], p["near"]) for n, p in rows(lab).items() if n in ("lamp", "camera")} == {
        "lamp": ("Kitchen", "Kitchen, On a shelf"), "camera": ("Hall", "Hall")}
    said = ask(lab, "one", keys=[camera, lamp], room="Study")              # a word is allowed, too
    assert said.ok and rows(lab)["camera"]["room"] == "Study" and [r.name for r in room_book.load(lab.config).shown()] == [
        "Kitchen", "Hall", "Study"]


def test_an_order_that_is_refused_makes_no_room(lab):
    said = ask(lab, "one", keys=[key(lab, LAMP)], room="Study")
    assert (said.ok, said.words) == (False, "Choose at least two.") and room_book.load(lab.config).rooms == ()


def test_undo_is_one_write_so_a_power_cut_takes_no_room_away(lab, monkeypatch):
    """Else the lamp would stand nowhere for a moment: neither in the kitchen, where it stood, nor in the hall."""
    places.set_place(lab.config, LAMP, "Kitchen", START)
    places.set_place(lab.config, CAMERA, "Hall", START + 1)
    lab.run(1)
    said, rooms, real = ask(lab, "one", keys=[key(lab, LAMP), key(lab, CAMERA)], room="Hall"), [], files.write_raw

    def write(path, raw, **more):
        real(path, raw, **more)
        rooms.append(places.places(lab.config).get(LAMP, {}).get("place"))
    monkeypatch.setattr(files, "write_raw", write)
    assert said.ok and ask(lab, "one_undo", n=said.data["n"]).ok and set(rooms) == {"Kitchen"}


def test_a_room_that_he_has_given_meanwhile_is_not_taken_back(lab):
    places.set_place(lab.config, LAMP, "Kitchen", START)
    places.set_place(lab.config, CAMERA, "Hall", START + 1)
    lab.run(1)
    lamp = key(lab, LAMP)
    n = ask(lab, "one", keys=[lamp, key(lab, CAMERA)], room=part(lab).things.shown(CAMERA)).data["n"]
    assert ask(lab, "room", key=lamp, room="Study").ok
    assert ask(lab, "one_undo", n=n).ok and rows(lab)["lamp"]["room"] == "Study" and rows(lab)["camera"]["room"] == "Hall"


# --------------------------------------------------------------------------- and apart
def test_taken_apart_each_has_what_it_had_and_the_box_never_does_it_again(tmp_path):
    lab = made(tmp_path, (GUESTS, "Lab-Guests", 6), (FIVE, "Lab-WiFi-5G", 36))
    device_names.save(lab.config, GUESTS, "For guests")    # a second name would have kept the box from it
    device_names.save(lab.config, GUESTS, "")
    assert bonds(lab) == [((CABLE.lower(), FIVE.lower(), GUESTS.lower()), BOX)] or set(bonds(lab)[0][0]) == {
        m.lower() for m in (CABLE, FIVE, GUESTS)}
    p = next(p for p in lab.view("motion")["map"]["points"] if p["key"] == ROUTER)
    five = next(x["key"] for x in p["one"]["lines"] if x["band"] == "5")
    said = ask(lab, "one_apart", key=ROUTER, line=five)
    assert said.ok and said.words == words.OUT and said.data == {"n": 1}
    lab.run(1)
    assert "Lab-WiFi-5G" in rows(lab) and len(next(p for p in rows(lab).values() if p["key"] == ROUTER)["one"]["lines"]) == 2
    assert ask(lab, "one_apart", key=ROUTER).words == words.APART and bonds(lab) == []
    v = looks_again(lab)
    assert bonds(lab) == [] and v["alike"] == [] and v["question"] is None
    for args in ({"key": ROUTER}, {}, {"key": "d99"}, {"key": 3}):
        assert not ask(lab, "one_apart", **args).ok
    assert ask(lab, "one", keys=[ROUTER, five]).ok         # but he can
    assert ask(lab, "one_apart", key=ROUTER, line="d99").words == words.NOT_NOW


def test_each_order_is_taken_back_by_its_number_and_only_that_one(lab):
    device_names.save(lab.config, LAMP, "Lamp")
    lamp, camera, laptop = (key(lab, m) for m in (LAMP, CAMERA, sim.LAPTOP))
    one = ask(lab, "one", keys=[lamp, camera]).data["n"]
    apart = ask(lab, "one_apart", key=lamp).data["n"]
    other = ask(lab, "one", keys=[lamp, laptop]).data["n"]
    assert (one, apart, other) == (1, 2, 3)
    said = ask(lab, "one_undo", n=one)
    assert not said.ok and said.words == device_bonds.CHANGED and len(bonds(lab)) == 1
    assert ask(lab, "one_undo", n=other).ok and ask(lab, "one_undo", n=apart).ok
    assert bonds(lab) == [((LAMP, CAMERA), YOU)] and Bonds() != device_bonds.load(lab.config)
    assert ask(lab, "one_undo", n=one).ok and device_bonds.load(lab.config) == Bonds(), "as if nothing had been"
    for n in (one, 99, 0, None, "1", True, [1]):
        assert ask(lab, "one_undo", n=n).words == words.TOO_LATE
    for _ in range(UNDO_MAX):
        ask(lab, "one", keys=[lamp, camera])
        last = ask(lab, "one_apart", key=lamp).data["n"]
    assert len(part(lab)._undos) == UNDO_MAX and ask(lab, "one_undo", n=last).ok


def test_what_is_not_on_the_card_is_not_said_to_be(lab, monkeypatch):
    lamp, camera = key(lab, LAMP), key(lab, CAMERA)
    places.set_place(lab.config, LAMP, "Kitchen", START)
    places.set_place(lab.config, CAMERA, "Hall", START + 1)
    lab.run(1)
    hall = part(lab).things.shown(CAMERA)
    with monkeypatch.context() as m:
        full(lab, m, "device_bonds")
        said = ask(lab, "one", keys=[lamp, camera], room=hall)
        assert not said.ok and "could not be saved" in said.words and bonds(lab) == [] and rows(lab)["lamp"]["room"] == "Kitchen"
    with monkeypatch.context() as m:
        full(lab, m, "places")
        said = ask(lab, "one", keys=[lamp, camera], room=hall)
        assert not said.ok and "could not be saved" in said.words and bonds(lab) == [], "half of it is nothing"
    with monkeypatch.context() as m:
        full(lab, m, "motion-watch", "device_names")
        for verb, args in (("device", {"key": lamp, "on": False}), ("watch", {"only": [lamp]}), ("name", {"key": lamp, "name": "x"})):
            said = ask(lab, verb, **args)
            assert not said.ok and "could not be saved" in said.words
        p = rows(lab)["lamp"]
        assert p["on"] and not p["picked"] and lab.view("motion")["watch"]["every"]
    assert ask(lab, "device", key=lamp, on=False).ok


# --------------------------------------------------------------------------- names
@pytest.mark.parametrize("name", ["Desk <b>lamp</b>", '"Lamp"', "مصباح", "L" * 40])
def test_a_name_is_text_and_is_written_at_the_lead(lab, name):
    lamp, camera = key(lab, LAMP), key(lab, CAMERA)
    ask(lab, "one", keys=[lamp, camera])
    said = ask(lab, "name", key=camera, name=f"  {name}\n")
    assert said.ok and said.words == f"It is called {name} now." and name in rows(lab)
    assert device_names.load(lab.config) == {LAMP: name}


def test_a_name_is_taken_away_everywhere_and_one_undo_brings_all_of_them_back(lab):
    device_names.save(lab.config, CAMERA, "Old camera")
    lamp, camera = key(lab, LAMP), key(lab, CAMERA)
    ask(lab, "one", keys=[lamp, camera])
    assert "Old camera" in rows(lab) and ask(lab, "name", key=lamp, name="Corner").ok
    said = ask(lab, "name", key=lamp, name="")
    assert said.ok and device_names.load(lab.config) == {} and said.words == "It is called lamp now." and "lamp" in rows(lab)
    assert not ask(lab, "name", key=lamp, name="Corner", was="Something else").ok
    assert ask(lab, "name", key=lamp, name="Corner", was="").ok
    assert device_names.load(lab.config) == {LAMP: "Corner", CAMERA: "Old camera"}, "also the one that nobody saw"
    said = ask(lab, "name", key=lamp, name="Old camera", was="Corner")     # he goes on taking back? that is a name of its own
    assert said.ok and "Old camera" in rows(lab)
    ask(lab, "one_apart", key=lamp)
    assert "Old camera" in rows(lab)


def test_the_first_name_can_be_taken_back_to_none(lab):
    lamp = key(lab, LAMP)
    assert ask(lab, "name", key=lamp, name="Corner").ok and "Corner" in rows(lab)
    assert ask(lab, "name", key=lamp, name="lamp", was="Corner").ok, "the page only knows what it was called"
    assert device_names.load(lab.config) == {} and "lamp" in rows(lab)
    for name, was in (("Desk", ""), ("Shelf", "Desk"), ("", "Shelf")):
        assert ask(lab, "name", key=lamp, name=name).data == {"was": was}
    ask(lab, "name", key=lamp, name=" The  desk ")
    assert ask(lab, "name", key=lamp, name="", was=" The  desk ").ok, "as he has typed it"
    assert device_names.load(lab.config) == {}, "none was none"
    for args in ({}, {"key": lamp}, {"key": "box", "name": "x"}, {"key": "d99", "name": "x"}, {"key": lamp, "name": 5}):
        assert not ask(lab, "name", **args).ok
    assert ask(lab, "name", key=ROUTER, name="Big one").ok and "Big one" in rows(lab)


# --------------------------------------------------------------------------- while the radar is off
def test_all_of_it_works_while_the_radar_is_off(lab):
    places.set_place(lab.config, LAMP, "Kitchen", START)
    lamp, camera = key(lab, LAMP), key(lab, CAMERA)
    lab.ask("motion", "off")
    lab.run(2)
    v = lab.view("motion")
    assert v["alike"] == [] and v["map"]["points"] == []
    said = ask(lab, "one", keys=[camera, lamp])
    assert said.ok and said.words == "camera is one device now, with 2 lines." and said.data == {"n": 1, "key": min(lamp, camera)}
    assert ask(lab, "name", key=camera, name="Both").words == "It is called Both now."
    assert part(lab).things.key(LAMP) == part(lab).things.key(CAMERA) == said.data["key"]
    assert [t.name for t in part(lab).things.without_line()].count("Both") == 1, "one thing on the plan"
    lab.ask("motion", "on")
    lab.run(15)
    p = rows(lab)["Both"]
    assert p["key"] == said.data["key"] and len(p["one"]["lines"]) == 2 and p["room"] == "Kitchen"
    lab.ask("motion", "off")
    assert ask(lab, "one_apart", key=p["key"]).ok and ask(lab, "one_undo", n=2).ok and len(bonds(lab)) == 1


def test_a_device_that_was_left_out_with_all_its_lines_stays_so_and_one_with_one_line_goes_on(lab):
    lamp, camera, laptop = (key(lab, m) for m in (LAMP, CAMERA, sim.LAPTOP))
    for k in (lamp, camera):
        ask(lab, "device", key=k, on=False)
    n = ask(lab, "one", keys=[lamp, camera]).data["n"]
    lab.run(1)
    assert not rows(lab)["lamp"]["on"] and lab.view("motion")["watch"]["hand"] == 1
    said = ask(lab, "one", keys=[lamp, laptop])            # the laptop was not
    lab.run(1)
    assert said.ok and rows(lab)["lamp"]["on"] and lab.view("motion")["watch"]["hand"] == 0
    assert all(x.watched for x in (part(lab).run.lines.all[k] for k in (lamp, camera, laptop)))
    assert part(lab).watch.now.off == {LAMP, CAMERA}, "what each line had holds again when it is taken apart"
    ask(lab, "one_undo", n=said.data["n"])
    ask(lab, "one_undo", n=n)
    lab.run(1)
    now = rows(lab)
    assert (now["lamp"]["on"], now["camera"]["on"], now["laptop"]["on"]) == (False, False, True)


# --------------------------------------------------------------------------- by itself
def test_the_box_waits_a_day_before_it_puts_radios_together_by_itself(tmp_path):
    """The rival may not have been heard yet. It does not ask either: tomorrow it knows."""
    lab = made(tmp_path, (FIVE, "Lab-WiFi-5G", 36), since=START - DAY_S + 1200)
    v = lab.view("motion")
    assert bonds(lab) == [] and v["alike"] == [] and v["question"] is None
    lab.ask("motion", "off")
    lab.run(1150, 30)
    assert bonds(lab) == []
    lab.run(LOOK_S + 60, 30)                               # it looks every ten minutes, also while the radar is off
    assert [(set(of), by) for of, by in bonds(lab)] == [({CABLE.lower(), FIVE.lower()}, BOX)]


def test_nothing_is_done_by_itself_as_long_as_the_clock_is_wrong(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True)
    lab.engine.clock_set = tmp_path / "none"
    lab.home = replace(lab.home, points={**lab.home.points, FIVE: Point(FIVE, "Lab-WiFi-5G", 36, "router")})
    lab.run(30)
    assert bonds(lab) == []
    lab.engine.clock_set = tmp_path                        # somebody has set it
    lab.run(3)
    assert len(bonds(lab)) == 1, "also while the radar is off: the plan has one thing less"


def test_nothing_by_itself_after_a_list_that_could_not_be_read(tmp_path):
    """There may have been a "no" in it. Then the box asks, and goes on asking after the next start."""
    path = device_bonds.path(Lab(tmp_path).config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"v": 1, "one": [{"of": [')
    lab = made(tmp_path, (FIVE, "Lab-WiFi-5G", 36))
    v = lab.view("motion")
    assert bonds(lab) == [] and len(v["alike"]) == 1 and v["question"]["id"] == "one:" + v["alike"][0]["id"]
    assert ask(lab, "one_no", id=v["alike"][0]["id"]).ok and path.with_name("device_bonds.damaged").exists()
    assert "several entries could not be read" in lab.run(1).view("motion")["unread"]
    lab.engine.close()
    again = made(tmp_path, (GUESTS, "Lab-Guests", 6))
    assert not part(again)._sound and bonds(again) == [] and len(again.view("motion")["alike"]) == 1


@pytest.mark.parametrize("says", ["two names", "two rooms", "one of his own", "a radio of which nobody knows the band"])
def test_the_box_only_asks_where_something_that_he_has_said_would_vanish(tmp_path, says):
    config = Lab(tmp_path).config
    if says == "two names":
        device_names.save(config, CABLE, "Router")
        device_names.save(config, FIVE, "Router, quick")
    elif says == "two rooms":                              # of a second access point: numbers of another maker
        room_book.enter(config, CABLE)
        places.set_place(config, LOW, "Hall", START)
        places.set_place(config, HIGH, "Study", START)
    elif says == "one of his own":
        device_bonds.change(config, Bonds.bind, [FIVE.lower(), LAMP])
    lab = made(tmp_path, *([(LOW, "Upstairs", 6), (HIGH, "Upstairs-5G", 36)] if says == "two rooms" else [(FIVE, "Lab-WiFi-5G", 36)]),
               *([("02:00:00:00:00:70", "Lab-WiFi", None)] if "band" in says else ()))
    v = lab.view("motion")
    assert not any(by == BOX for _, by in bonds(lab)) and len(v["alike"]) == 1
    assert v["alike"][0]["why"] == "Their addresses follow each other, and they are on different bands."
    if says == "two rooms":                                # "yes" and then he is asked which one
        said = ask(lab, "answer", id=v["question"]["id"], yes=True)
        assert not said.ok and said.data["ask"] == "rooms" and len(said.data["rooms"]) == 2
        said = ask(lab, "one_yes", id=v["alike"][0]["id"], room=said.data["rooms"][1])
        assert said.ok and rows(lab)["Upstairs"]["room"] == part(lab).things.word(LOW) in ("Hall", "Study")


def test_a_bond_of_the_box_goes_when_a_rival_is_heard_and_one_of_his_own_never(tmp_path):
    lab = made(tmp_path, (FIVE, "Lab-WiFi-5G", 36))
    assert len(bonds(lab)) == 1
    ask(lab, "one", keys=[key(lab, LAMP), key(lab, CAMERA)])
    low, high = "00:00:5E:00:53:04", "00:00:5E:00:53:03"   # another box of a set: numbers side by side, the same names
    network(lab, {**lab.home.points, low: Point(low, "Lab-WiFi", 11, "router"), high: Point(high, "Lab-WiFi-5G", 44, "router")})
    lab.run(2)
    assert bonds(lab) == [((LAMP, CAMERA), YOU)] and device_bonds.load(lab.config).may([CABLE, FIVE]), "without a no"
    v = lab.run(2).view("motion")
    assert [(set(x["keys"]), x["why"]) for x in v["alike"]] == [
        ({ROUTER, key(lab, FIVE)}, "Their addresses are counted in the same way in every box here.")], "so now it asks"


def test_a_radio_that_comes_later_joins_what_the_box_has_put_together(tmp_path):
    lab = made(tmp_path, (FIVE, "Lab-WiFi-5G", 36))
    row = next(p for p in rows(lab).values() if "one" in p)["key"]
    lab.air.radios[GUESTS] = replace(lab.air.radios[CABLE], mac=GUESTS, ssid="Lab-Guests")
    network(lab, {**lab.home.points, GUESTS: Point(GUESTS, "Lab-Guests", 6, "router")})
    lab.run(12)
    assert len(bonds(lab)) == 1 and len(bonds(lab)[0][0]) == 3
    p = next(p for p in rows(lab).values() if "one" in p)
    assert p["key"] == row and len(p["one"]["lines"]) == 3


# --------------------------------------------------------------------------- questions
def test_the_box_asks_once_and_a_yes_is_his_bond(tmp_path):
    """Radios with numbers of other makers: one on each band is all there is."""
    lab = made(tmp_path, (FAR, "Lab-WiFi-5G", 36))
    v = lab.view("motion")
    assert v["alike"] == [{"id": "a1", "keys": [ROUTER, key(lab, FAR)], "why": "There is one radio of yours on each band."}]
    assert v["question"] == {"id": "one:a1", "say": "Router and Lab-WiFi-5G look like one device. There is one radio of yours "
                                                    "on each band.", "yes": "Make them one", "no": "No", "opens": ""}
    assert looks_again(lab)["alike"] == v["alike"], "the same question keeps its number"
    said = ask(lab, "answer", id="one:a1", yes=True)
    assert said.ok and said.words == "router is one device now, with 2 lines." and bonds(lab)[0][1] == YOU
    v = lab.run(2).view("motion")
    assert v["alike"] == [] and v["question"] is None and ask(lab, "one_yes", id="a1").words == words.ANSWERED
    assert ask(lab, "one_undo", n=said.data["n"]).ok and len(lab.run(2).view("motion")["alike"]) == 1


def test_a_no_holds_for_ever_and_can_be_taken_back(tmp_path):
    lab = made(tmp_path, (FAR, "Lab-WiFi-5G", 36))
    said = ask(lab, "answer", id="one:a1", yes=False)
    assert said.ok and said.words == "Good. The box will not ask again."
    v = lab.run(2).view("motion")
    assert v["alike"] == [] and v["question"] is None and ask(lab, "one_no", id="a1").words == words.ANSWERED
    assert ask(lab, "one_undo", n=said.data["n"]).ok
    assert [x["id"] for x in lab.run(2).view("motion")["alike"]] == ["a2"]
    assert ask(lab, "one_no", id="a2").ok
    lab.engine.close()
    assert made(tmp_path, (FAR, "Lab-WiFi-5G", 36)).view("motion")["alike"] == [], "also after a restart"


def test_a_set_of_three_boxes_is_three_questions_and_one_at_a_time(tmp_path):
    """Numbers side by side: nothing is sure, and nothing is done by itself."""
    boxes = [("00:00:5E:00:53:02", 36), ("00:00:5E:00:53:05", 11), ("00:00:5E:00:53:06", 44), ("00:00:5E:00:53:09", 1),
             ("00:00:5E:00:53:0A", 48)]
    lab = made(tmp_path, *((m, "Lab-WiFi", c) for m, c in boxes))
    lab.five.radios = {m: Five(10, -52, True) for m, c in boxes if c > 15}
    lab.run(5)
    v = lab.view("motion")
    assert bonds(lab) == [] and len(v["alike"]) <= 3 and v["question"]["id"] == "one:" + v["alike"][0]["id"]
    assert "Lab-WiFi, 5 GHz" in v["question"]["say"] or "Router" in v["question"]["say"]
    assert [int(x["id"][1:]) for x in v["alike"]] == sorted(int(x["id"][1:]) for x in v["alike"]), "the oldest first"


def test_two_that_he_has_put_together_and_that_look_like_two_boxes_are_asked_about_once(tmp_path):
    second = "02:00:00:9A:44:08"
    lab = made(tmp_path, (second, "Old name", 6), (FIVE, "Lab-WiFi-5G", 36))
    said = ask(lab, "one", keys=[ROUTER, key(lab, second)])
    assert said.ok, "nothing speaks against it today"
    network(lab, {**lab.home.points, second: replace(lab.home.points[second], ssid=sim.OWN_NAME)})
    v = lab.run(2).view("motion")
    q = v["question"]
    assert q["id"] == "two:a1" and q["say"] == f"router may be two boxes. Both call the name {sim.OWN_NAME} on channel 6. One box " \
        "does that only once." and (q["yes"], q["no"]) == ("Take apart", "Leave them together")
    assert ask(lab, "answer", id="two:a1", yes=False).ok
    assert looks_again(lab)["question"] is None and device_bonds.load(lab.config).one[0].sure
    device_bonds.path(lab.config).unlink()
    lab.run(1)
    device_bonds.change(lab.config, Bonds.bind, [CABLE, FIVE, second], YOU)
    q = lab.run(2).view("motion")["question"]
    assert q["id"].startswith("two:") and ask(lab, "answer", id=q["id"], yes=True).ok
    assert bonds(lab) == [((CABLE.lower(), FIVE.lower()), YOU)], "the one that does not belong to the others goes"


# --------------------------------------------------------------------------- what stays
def test_after_a_restart_all_is_as_it_was(lab, tmp_path):
    lamp, camera = key(lab, LAMP), key(lab, CAMERA)
    ask(lab, "one", keys=[lamp, camera])
    ask(lab, "name", key=lamp, name="Corner")
    ask(lab, "device", key=lamp, on=False)
    part(lab).place.rows[LAMP] = max(lamp, camera)         # it had this key: only that line was there then
    part(lab).rows._who = ()
    lab.run(1)
    assert rows(lab)["Corner"]["key"] == max(lamp, camera)
    lab.engine.close()
    kept = json.loads((tmp_path / "data/state/radio/motion-place.json").read_text())["nets"][CABLE]
    assert kept["rows"] == {LAMP: max(lamp, camera)}
    again = made(tmp_path)
    p = rows(again)["Corner"]
    assert (p["key"], p["on"], p["one"]["by"], len(p["one"]["lines"])) == (max(lamp, camera), False, "you", 2)


def test_the_box_goes_to_the_other_radio_of_its_router_and_nothing_changes(tmp_path):
    lab = made(tmp_path, (GUESTS, "Lab-Guests", 6))
    device_names.save(lab.config, CABLE, "Hall router")
    places.set_place(lab.config, CABLE, "Hall", START)
    lab.run(1)
    before = rows(lab)["Hall router"]
    lab.air.radios[sim.PI].bssid = GUESTS
    lab.home = replace(lab.home, link=replace(lab.home.link, bssid=GUESTS))
    network(lab, lab.home.points)
    lab.run(12)                                            # the board says every ten seconds who is there
    after = rows(lab)["Hall router"]
    assert after["one"]["lines"][0]["key"] == after["key"] and len(after["one"]["lines"]) == 2
    assert {k: after[k] for k in ("name", "room", "in", "on", "kind")} == {k: before[k] for k in ("name", "room", "in", "on", "kind")}
    assert before["key"] == after["key"] == ROUTER


def test_a_line_that_falls_silent_leaves_the_device_where_it_is(tmp_path):
    lab = made(tmp_path, (GUESTS, "Lab-Guests", 6))
    lamp, camera = key(lab, LAMP), key(lab, CAMERA)
    ask(lab, "one", keys=[lamp, camera])
    lab.run(20)
    lab.air.radios[sim.LAMP].on = False
    seen = []
    for _ in range(15):
        lab.run(1)
        v = lab.view("motion")
        p = rows(lab)["lamp"]
        seen.append((p["key"], next(x["key"] for x in p["one"]["lines"] if x["stands"]), v["now"]))
    assert {k for k, _, _ in seen} == {lamp} and seen[-1][1] == camera and "moving" not in {n for *_, n in seen}
    del lab.board.numbers[sim.LAMP]                        # and the board has forgotten it
    part(lab).run.lines.all[lamp].heard -= LEAVE_S         # ten minutes later
    lab.run(12)
    p = rows(lab)["lamp"]
    assert p["key"] == camera and [x["key"] for x in p["one"]["lines"]] == [camera], "he can still take it apart"
    assert ask(lab, "one_apart", key=camera).ok and "one" not in rows(lab)["camera"]


def test_two_questions_at_once_are_answered_each_for_itself(tmp_path):
    lab = made(tmp_path, (FAR, "Lab-WiFi-5G", 36))
    me = part(lab)
    bond = device_bonds.change(lab.config, Bonds.bind, [LAMP, CAMERA]).one[0]
    me.things.look()
    me._twos = [(me._ask_whether(bond.of, "Both call one name."), bond, CAMERA)]
    (_, first), (_, second) = me._question_one(me.run)
    assert (first.id, second.id) == ("one:a1", "two:a2") and second.say == "lamp may be two boxes. Both call one name."
    assert second.answer(True).ok and bonds(lab) == []
    assert first.answer(True).ok and bonds(lab) == [((CABLE.lower(), FAR.lower()), YOU)] and me._alike == []


def test_an_undo_that_the_card_did_not_take_can_be_tried_again(lab, monkeypatch):
    places.set_place(lab.config, LAMP, "Kitchen", START)
    places.set_place(lab.config, CAMERA, "Hall", START + 1)
    lab.run(1)
    n = ask(lab, "one", keys=[key(lab, LAMP), key(lab, CAMERA)], room=part(lab).things.shown(CAMERA)).data["n"]
    for name in ("places", "device_bonds"):
        with monkeypatch.context() as m:
            full(lab, m, name)
            said = ask(lab, "one_undo", n=n)
            assert not said.ok and "could not be saved" in said.words
    assert ask(lab, "one_undo", n=n).ok and bonds(lab) == [] and rows(lab)["lamp"]["room"] == "Kitchen"


def test_a_device_whose_hardware_address_is_learned_keeps_what_was_said_of_it(lab, tmp_path):
    """The dashboard tells it when somebody opens Assets, and each time again."""
    me, old = part(lab), "192.0.2.30"
    me.kept.ask_more(CABLE, [old], True)
    me.watch.now.off.add(old)
    me.place.directions.hand[old], me.place.keys[old] = (.1, .2), "d77"
    for _ in range(2):
        lab.engine.tell("motion", "entries_moved", {old: LAMP.upper()})
        lab.run(1)
        assert me.kept.more(CABLE) == {LAMP} and me.watch.now.off == {LAMP} and me.place.directions.hand == {LAMP: (.1, .2)}
        assert not rows(lab)["lamp"]["on"] and rows(lab)["lamp"]["known"] and old not in me.place.keys
    kept = json.loads((tmp_path / "data/state/radio/motion-watch.json").read_text())["nets"][CABLE]
    assert kept["off"] == [LAMP]
    assert me.things.key(LAMP) == key(lab, LAMP), "its line has its key already"


def test_an_extra_ear_does_not_listen_to_a_device_that_is_left_out_and_does_when_one_line_counts(lab):
    lines = part(lab).run.lines
    ask(lab, "one", keys=[key(lab, LAMP), key(lab, CAMERA)])
    lines.off.add(LAMP)
    assert not lines.left_out(LAMP) and not lines.left_out(CAMERA)
    lines.off.add(CAMERA)
    assert lines.left_out(LAMP) and lines.left_out(CAMERA) and not lines.left_out(sim.LAPTOP.lower())


def test_a_router_of_which_one_line_was_left_out_goes_on_listening(tmp_path):
    """The box puts its radios together by itself: that must not silence the whole router, nor bring back one that he has
    left out with all its lines."""
    lab = made(tmp_path, (FIVE, "Lab-WiFi-5G", 36), since=START - 3600)
    five = key(lab, FIVE)
    ask(lab, "device", key=five, on=False)

    def a_day_later():
        network(lab, {m: replace(p, since=1.0) for m, p in lab.home.points.items()})
        return looks_again(lab)
    v = a_day_later()
    row = next(p for p in v["map"]["points"] if p["key"] == ROUTER)
    lines = part(lab).run.lines.all
    assert bonds(lab)[0][1] == BOX and row["on"] and row["watched"] and v["watch"]["hand"] == 0
    assert lines[ROUTER].watched and lines[five].watched and "router" in {k for k, *_ in part(lab).asker.wishes}
    assert ask(lab, "device", key=five, on=False).ok       # the switch of the row is one for all
    row = next(p for p in lab.run(2).view("motion")["map"]["points"] if p["key"] == ROUTER)
    assert not row["on"] and part(lab).watch.now.off == {CABLE.lower(), FIVE.lower()}
    assert "router" not in {k for k, *_ in part(lab).asker.wishes}
    assert ask(lab, "device", key=ROUTER, on=True).ok      # and it can always be used again
    assert next(p for p in lab.run(2).view("motion")["map"]["points"] if p["key"] == ROUTER)["on"]


def test_a_router_that_was_left_out_whole_stays_out_when_the_box_puts_it_together(tmp_path):
    lab = made(tmp_path, (FIVE, "Lab-WiFi-5G", 36), since=START - 3600)
    for k in (ROUTER, key(lab, FIVE)):
        ask(lab, "device", key=k, on=False)
    network(lab, {m: replace(p, since=1.0) for m, p in lab.home.points.items()})
    v = looks_again(lab)
    assert bonds(lab)[0][1] == BOX and v["watch"]["hand"] == 1
    assert not next(p for p in v["map"]["points"] if p["key"] == ROUTER)["on"]
