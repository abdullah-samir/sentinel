# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The plan of the home as the page asks for it, and which rooms are lit: with the real engine, a simulated board
and an invented flat. What a plan is by itself is tested in ``test_floor_plan.py``."""
import json
import re
from types import SimpleNamespace

import pytest

from core import device_bonds
from core.device_bonds import Bonds
from core.radio import files, floor_plan, motion_do_plan, outpost_book, places, room_book
from core.radio.motion_lit import Lit
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab, sim
from tests.radio.simrooms import ROOMS, Home

ADDRESS = re.compile(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.I)
LAMP, CAMERA, ROUTER = sim.LAMP.lower(), sim.CAMERA.lower(), sim.ROUTER.lower()


def new_lab(root):
    lab = Lab(root, MotionPart, addition=True)
    lab.board._listen = lambda passed: None                # the radar needs no frames counted
    return lab


@pytest.fixture
def lab(tmp_path):
    return new_lab(tmp_path).run(4)


def ask(lab, verb="plan", **args):
    return lab.ask("motion", verb, **args)


def rooms_of(lab, *names):
    """These rooms are made: their ids."""
    return [room_book.add(lab.config, name).id for name in names]


def view(lab):
    lab.run(1)
    return lab.view("motion")


def key_of(lab, entry):
    return lab.engine.parts["motion"].things.key(entry)


def asked(lab):
    """What the plan would like to ask now; other parts may have something that comes first."""
    part = lab.engine.parts["motion"]
    lab.run(1)
    return [question.shown() for _, question in part._question_plan(part.run)]


@pytest.fixture
def flat(lab):
    """Three rooms with the lamp and the camera in them, and a plan of the owner."""
    lab.ids = kitchen, hall, study = rooms_of(lab, "Kitchen", "Hall", "Study")
    places.set_room(lab.config, LAMP, kitchen)
    places.set_room(lab.config, CAMERA, hall)
    lab.run(2)
    said = ask(lab).data
    lab.first = {kitchen: ["f1", 0, 0, 6, 5], hall: ["f1", 6, 0, 8, 3], study: ["f1", 0, 5, 6, 5]}
    assert ask(lab, "plan_put", rev=said["rev"], floors=said["floors"], rooms=lab.first).data == {"rev": 1}
    return lab


# --------------------------------------------------------------------------- before anybody has drawn one
def test_without_rooms_there_is_nothing_and_one_is_invited_to_draw(lab):
    v = view(lab)
    assert (v["plan"]["rev"], v["plan"]["rooms"], v["plan"]["guess"]) == (0, 0, False) and v["plan"]["stamp"]
    assert asked(lab) == [{"id": "plan", "say": motion_do_plan.DRAW, "yes": "Begin", "no": "Not now", "opens": "plan"}]
    said = ask(lab).data
    assert (said["rooms"], said["guess"], said["floors"], said["back"], said["after"]) == ({}, False, [["f1", "Ground floor"]], 0, False)
    assert (v["lit"], v["ago"], v["few"]) == ({"named": "", "also": []}, {}, [])
    one, = rooms_of(lab, "Kitchen")
    assert ask(lab).data["rooms"] == {} and view(lab)["plan"]["rooms"] == 0              # one room is no plan yet
    assert ask(lab, "plan_put", rev=0, rooms={one: ["f1", 0, 0, 9, 6]}).ok and view(lab)["plan"]["rooms"] == 1
    assert asked(lab) == []


def test_two_rooms_are_laid_out_by_the_box_and_nothing_is_saved(lab):
    ids = rooms_of(lab, "Kitchen", "Hall", "Study")
    v, said = view(lab), ask(lab).data
    assert v["plan"]["guess"] and said["guess"] and v["plan"]["rooms"] == 3 and list(said["rooms"]) == ids and said["rev"] == 0
    assert [(q["say"], q["yes"]) for q in asked(lab)] == [(motion_do_plan.GUESSED, "Edit")]
    assert ask(lab).data["rooms"] == said["rooms"] and not floor_plan.path(lab.config).exists()
    # the first change carries all of it, or the page and the card would have two plans
    moved = {**said["rooms"], ids[0]: ["f1", 20, 0, 6, 5]}
    for less in ({"rooms": {ids[0]: moved[ids[0]]}}, {"floors": said["floors"], "rooms": {ids[0]: moved[ids[0]]}}):
        refused = ask(lab, "plan_put", rev=0, **less)
        assert not refused.ok and refused.data["other"] and refused.data["rooms"] == said["rooms"]
    assert not floor_plan.path(lab.config).exists()
    assert ask(lab, "plan_put", rev=0, floors=said["floors"], rooms=moved).data == {"rev": 1}
    v = view(lab)
    assert (v["plan"]["guess"], v["plan"]["rev"], asked(lab)) == (False, 1, []) and ask(lab).data["rooms"] == moved


def test_the_box_lays_the_rooms_out_as_one_went_through_them(lab, monkeypatch):
    ids = rooms_of(lab, "Kitchen", "Hall", "Study", "Bedroom", "Attic")
    seen = []
    monkeypatch.setattr(motion_do_plan, "laid_out", lambda rooms, ways: seen.append((list(rooms), ways)) or {
        r: (0, 9 * i, 6, 5) for i, r in enumerate(rooms)})
    part = lab.engine.parts["motion"]
    looks = tuple((r, {}) for r in ("Kitchen", "Kitchen", ids[2], ids[2], "Hall", ids[2], "nowhere", ids[0]))
    part._plan_look()
    walk, part.walk = part.walk, SimpleNamespace(rooms=SimpleNamespace(proof=SimpleNamespace(looks=looks)))
    assert list(part._plan_told()["rooms"]) == ids == list(part._plan_told()["rooms"])
    part.walk = walk
    assert len(seen) == 1 and seen[0][0] == ids                            # worked out once
    assert {frozenset(p) for p in seen[0][1]} == {frozenset((ids[0], ids[2])), frozenset((ids[1], ids[2]))}


def test_as_long_as_nobody_knows_the_network_nothing_can_be_kept(tmp_path):
    lab = new_lab(tmp_path)
    lab.home = lab.home.__class__()                            # no router, no Wi-Fi
    lab.run(3)
    assert ask(lab).ok and asked(lab) == []
    for verb in ("plan_put", "plan_back"):
        said = ask(lab, verb, rev=0, floors=[["f1", "Flat"]])
        assert not said.ok and said.words == room_book.NO_NET


# --------------------------------------------------------------------------- changing it
def test_what_was_drawn_is_there_after_a_restart_with_the_radar_off_or_on(flat, tmp_path):
    kitchen, hall, _ = flat.ids
    lamp = key_of(flat, LAMP)
    assert ask(flat, "plan_put", rev=1, things={lamp: [kitchen, .25, .5]}).data == {"rev": 2}
    before = ask(flat).data
    again = new_lab(tmp_path).run(4)                           # the program has started again
    said = ask(again).data
    assert (said["rev"], said["rooms"], said["floors"]) == (2, flat.first, before["floors"])
    assert said["things"] == {key_of(again, LAMP): [kitchen, .25, .5]} and asked(again) == []
    again.ask("motion", "on")
    again.run(12)
    assert ask(again, "plan_put", rev=2, rooms={hall: ["f1", 7, 0, 8, 3]}).data == {"rev": 3}
    assert ask(again).data["back"] == 1                         # a new sitting begins with each start


def test_two_pages_change_it_at_once_and_nobody_loses_anything(flat):
    kitchen, hall, study = flat.ids
    assert ask(flat, "plan_put", rev=1, rooms={kitchen: ["f1", 0, 0, 7, 5]}).data == {"rev": 2}
    late = ask(flat, "plan_put", rev=1, rooms={hall: ["f1", 7, 0, 8, 3]})       # it does not know of that yet
    assert late.ok and late.data["other"] and late.data["rev"] == 3
    assert late.data["rooms"] == {kitchen: ["f1", 0, 0, 7, 5], hall: ["f1", 7, 0, 8, 3], study: flat.first[study]}
    assert set(late.data) == {"rev", "guess", "floors", "rooms", "things", "others", "more", "back", "after", "other"}


def test_undo_says_what_ought_to_stand_there(flat):
    kitchen, hall, _ = flat.ids
    lamp, was = key_of(flat, LAMP), flat.first[kitchen]
    new = ["f1", 1, 1, 6, 5]
    assert ask(flat, "plan_put", rev=1, rooms={kitchen: new}, things={lamp: [kitchen, 1 / 3, .5]}).ok
    undone = ask(flat, "plan_put", rev=2, rooms={kitchen: was}, things={lamp: None},
                 was={"rooms": {kitchen: new}, "things": {lamp: [kitchen, 1 / 3, .5]}})
    assert undone.data == {"rev": 3} and ask(flat).data["things"] == {} and ask(flat).data["rooms"] == flat.first
    # somebody else has moved it meanwhile: nothing is changed, and the page gets what is there
    for wrong in ({"rooms": {kitchen: new}}, {"things": {lamp: [kitchen, .3, .5]}}, {"rooms": {hall: None}},
                  {"floors": [["f1", "Attic"]]}, {"rooms": {"r999999": None}}, {"things": {"d999": [kitchen, .5, .5]}}):
        refused = ask(flat, "plan_put", rev=3, rooms={kitchen: ["f1", 5, 5, 6, 5]}, was=wrong)
        assert not refused.ok and refused.words == motion_do_plan.CHANGED and refused.data["other"] and refused.data["rev"] == 3
    right = {"rooms": {kitchen: was}, "things": {lamp: None}, "floors": [["f1", "Ground floor"]]}
    assert ask(flat, "plan_put", rev=3, rooms={kitchen: new}, was=right).ok


def test_a_place_that_no_longer_counts_is_none_for_undo_too(flat):
    """The lamp was put into another room on Assets: its place in the kitchen counts for nothing."""
    kitchen, hall, _ = flat.ids
    lamp = key_of(flat, LAMP)
    ask(flat, "plan_put", rev=1, things={lamp: [kitchen, .2, .2]})
    places.set_room(flat.config, LAMP, hall)
    flat.run(2)
    assert not ask(flat, "plan_put", rev=2, things={lamp: None}, was={"things": {lamp: [kitchen, .2, .2]}}).ok
    assert ask(flat, "plan_put", rev=2, things={lamp: [hall, .5, .5]}, was={"things": {lamp: None}}).ok


def test_as_it_was_before_and_take_that_back(flat):
    kitchen, *_ = flat.ids
    assert ask(flat, "plan_back", rev=1).words == motion_do_plan.NO_OLDER
    flat.run(floor_plan.SITTING_S + 60)                          # a pause: somebody sits down to it again
    assert ask(flat, "plan_put", rev=1, rooms={kitchen: None}).ok and view(flat)["plan"]["rooms"] == 2
    old = ask(flat, "plan_back", rev=1)
    assert not old.ok and old.words == motion_do_plan.CHANGED and old.data["rev"] == 2 and old.data["back"] == 1
    back = ask(flat, "plan_back", rev=2)
    assert back.ok and (back.data["rooms"], back.data["rev"], back.data["back"], back.data["after"]) == (flat.first, 3, 0, True)
    assert ask(flat, "plan_back", rev=3).words == motion_do_plan.NO_OLDER
    forth = ask(flat, "plan_back", rev=3, forth=True)
    assert forth.ok and kitchen not in forth.data["rooms"] and (forth.data["back"], forth.data["after"]) == (1, False)
    assert ask(flat, "plan_back", rev=4, forth=True).words == motion_do_plan.NOT_BACK


def test_what_is_not_on_the_card_has_not_happened(flat, monkeypatch):
    kitchen, *_ = flat.ids
    before = ask(flat).data
    monkeypatch.setattr(files, "write_json", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    said = ask(flat, "plan_put", rev=1, rooms={kitchen: None})
    assert not said.ok and "could not be saved" in said.words and said.data == {}
    assert ask(flat).data == before
    monkeypatch.undo()
    assert ask(flat, "plan_put", rev=1, rooms={kitchen: None}).data == {"rev": 2}


@pytest.mark.parametrize("args", [
    {"rooms": {"r999999": ["f1", 0, 0, 4, 4]}}, {"rooms": "all"}, {"rooms": []}, {"floors": 7}, {"things": {"d999": ["r999999", .5, .5]}},
    {"things": {"n1": None}}, {"things": [1]}, {"things": {"box": ["r999999", .1, .1]}}, {"rooms": {"": None}}, {"was": 5},
    {"floors": [["f1", "x"]] * 9}, {"rev": [], "floors": None}, {"rev": "1", "things": {"router": "here"}}])
def test_nonsense_changes_nothing(flat, args):
    before = ask(flat).data
    said = ask(flat, "plan_put", **{"rev": 1, **args})
    assert said.ok is (not (args.keys() - {"was", "rev"}) or args.get("rooms") in ("all", []) or args.get("things") == [1])
    now = ask(flat).data
    assert now == before
    for verb in ("plan", "plan_lay", "plan_back"):
        ask(flat, verb, **args, floor=[], all="yes", forth=1)
    assert ask(flat).data["rooms"] == before["rooms"]


def test_the_rooms_that_lie_nowhere_are_proposed_beside_the_others(flat):
    kitchen, hall, study = flat.ids
    attic, cellar = rooms_of(flat, "Attic", "Basement")
    ask(flat, "plan_put", rev=1, floors=[["f2", "Basement"], ["f1", "Ground floor"]])
    put = ask(flat, "plan_lay", floor="f1", all=False).data["rooms"]
    assert set(put) == {attic, cellar} and all(r[0] == "f1" and r[1] >= 14 for r in put.values())
    assert min(r[2] for r in put.values()) == 0 and ask(flat).data["rev"] == 2        # only proposed
    assert set(ask(flat, "plan_lay", floor="f1", all=True).data["rooms"]) == {kitchen, hall, study, attic, cellar}
    assert set(ask(flat, "plan_lay", floor="f2", all=True).data["rooms"]) == {attic, cellar}
    assert not ask(flat, "plan_lay", floor="f3").ok
    assert ask(flat, "plan_put", rev=2, rooms=put).ok


# --------------------------------------------------------------------------- rooms and devices that change
def test_a_deleted_room_goes_and_comes_back_where_it_lay(flat):
    kitchen, hall, study = flat.ids
    lamp = key_of(flat, LAMP)
    ask(flat, "plan_put", rev=1, things={lamp: [kitchen, .2, .8]})
    stamp = view(flat)["plan"]["stamp"]
    room_book.delete(flat.config, kitchen)
    v, said = view(flat), ask(flat).data
    assert set(said["rooms"]) == {hall, study} and said["things"] == {} and v["plan"]["rooms"] == 2
    assert v["plan"]["stamp"] != stamp and v["plan"]["rev"] == 2            # so the page asks again
    refused = ask(flat, "plan_put", rev=2, rooms={kitchen: ["f1", 0, 0, 4, 4]})
    assert not refused.ok and refused.words == room_book.NOT_THERE
    room_book.back(flat.config, kitchen)
    flat.run(2)
    assert ask(flat).data["rooms"] == {**flat.first} and ask(flat).data["things"] == {lamp: [kitchen, .2, .8]}
    # joined to one that lies there: its things are somewhere in that one
    room_book.join(flat.config, kitchen, hall)
    flat.run(2)
    said = ask(flat).data
    assert set(said["rooms"]) == {hall, study} and said["things"] == {}


def test_every_page_says_in_which_room_a_device_stands_and_the_plan_only_where_in_it(flat):
    kitchen, hall, _ = flat.ids
    lamp = key_of(flat, LAMP)
    ask(flat, "plan_put", rev=1, things={lamp: [kitchen, .2, .8]})
    places.set_room(flat.config, LAMP, hall)                     # on Assets
    flat.run(2)
    said = ask(flat).data
    assert said["things"] == {} and {o["key"]: o["in"] for o in said["others"]}[lamp] == hall
    places.set_room(flat.config, LAMP, kitchen)
    flat.run(2)
    assert ask(flat).data["things"] == {lamp: [kitchen, .2, .8]}


def test_the_box_has_its_place_in_its_room(flat):
    kitchen, hall, _ = flat.ids
    assert ask(flat, "plan_put", rev=1, things={"box": [kitchen, .5, .5]}).ok and ask(flat).data["things"] == {}
    flat.ask("motion", "on")
    flat.run(3)
    assert flat.ask("motion", "room", key="box", room="Kitchen").ok
    stamp = view(flat)["plan"]["stamp"]
    assert ask(flat).data["things"] == {"box": [kitchen, .5, .5]}
    assert flat.ask("motion", "room", key="box", room="Hall").ok
    assert view(flat)["plan"]["stamp"] != stamp and ask(flat).data["things"] == {}


def test_of_several_entries_that_are_one_device_the_first_has_the_place(flat):
    """Given at the first entry, taken from all: or the place of another entry would come up."""
    kitchen, hall, _ = flat.ids
    lamp, camera = key_of(flat, LAMP), key_of(flat, CAMERA)
    assert ask(flat, "plan_put", rev=1, things={lamp: [kitchen, .2, .2], camera: [hall, .9, .9]}).ok
    device_bonds.change(flat.config, Bonds.bind, [CAMERA, LAMP])
    flat.run(2)
    said = ask(flat).data
    assert said["things"] == {key_of(flat, CAMERA): [hall, .9, .9]}       # the room of the first one counts
    assert ask(flat, "plan_put", rev=2, things={lamp: [hall, .1, .1]}).ok        # meant by any of its keys
    stored = floor_plan.load(flat.config).of(room_book.load(flat.config).here).things
    assert stored == {LAMP: (kitchen, .2, .2), CAMERA: (hall, .1, .1)}
    assert ask(flat, "plan_put", rev=3, things={camera: None}).ok
    assert floor_plan.load(flat.config).of(room_book.load(flat.config).here).things == {}
    # the first has none, another one has: that one counts, as with names and rooms
    places.forget(flat.config, [CAMERA])
    flat.run(2)
    device_bonds.change(flat.config, Bonds.take_apart, [LAMP])
    flat.run(2)
    assert ask(flat, "plan_put", rev=4, things={lamp: [kitchen, .3, .3]}).ok
    device_bonds.change(flat.config, Bonds.bind, [CAMERA, LAMP])
    flat.run(2)
    assert list(ask(flat).data["things"].values()) == [[kitchen, .3, .3]]


def test_the_router_has_one_place_by_its_cable_and_by_its_radio(flat, monkeypatch):
    """Its line goes by the address of a radio, the scans know the one on the cable: nobody has bound them, but they
    are beside each other. The place that it got while its line was there is there with the radar off, too."""
    from dataclasses import replace
    kitchen, hall, _ = flat.ids
    cable = sim.ROUTER[:-1] + "2"                              # the number after that of its radio
    flat.known = replace(flat.known, devices=tuple(
        replace(d, key=cable.lower(), mac=cable) if d.mac == sim.ROUTER else d for d in flat.known.devices))
    places.set_room(flat.config, cable.lower(), hall)
    flat.ask("motion", "on")
    flat.run(70)                                               # the address book is read once a minute
    assert ask(flat, "plan_put", rev=1, things={"router": [hall, .1, .9]}).ok
    assert ask(flat).data["things"] == {"router": [hall, .1, .9]}
    assert list(floor_plan.load(flat.config).of(room_book.load(flat.config).here).things) == [cable.lower()]
    flat.ask("motion", "off")
    flat.run(2)
    said = ask(flat).data
    router, = [o for o in said["others"] if o["name"] == "router"]
    assert said["things"] == {router["key"]: [hall, .1, .9]} and router["in"] == hall
    assert ask(flat, "plan_put", rev=2, things={router["key"]: None}).ok and ask(flat).data["things"] == {}


def test_the_page_hears_when_the_answer_would_be_another_one(flat):
    """A name, a room, something put together, a line that is gone: each time the stamp is another one."""
    kitchen, *_ = flat.ids
    seen = [view(flat)["plan"]["stamp"]]
    assert view(flat)["plan"]["stamp"] == seen[0]

    def changes():
        seen.append(view(flat)["plan"]["stamp"])
        assert seen[-1] not in seen[:-1], len(seen)
    room_book.rename(flat.config, kitchen, "Galley"), changes()
    places.set_room(flat.config, LAMP, ""), changes()
    device_bonds.change(flat.config, Bonds.bind, [CAMERA, LAMP]), changes()
    flat.ask("motion", "on")
    flat.run(12)
    changes()
    flat.ask("motion", "off")
    changes()
    # who draws knows his own `rev`, but not that there is an older plan now, or that one is gone
    flat.run(floor_plan.SITTING_S + 60)
    assert ask(flat, "plan_put", rev=1, floors=[["f1", "My flat"]]).data == {"rev": 2}
    changes()
    assert ask(flat, "plan_back", rev=2).ok
    changes()


# --------------------------------------------------------------------------- what has no line now
def test_everything_that_stands_somewhere_is_on_it_with_the_radar_off(flat):
    kitchen, hall, _ = flat.ids
    said = ask(flat).data
    lamp, camera, router = (key_of(flat, e) for e in (LAMP, CAMERA, ROUTER))
    others = {o["key"]: o for o in said["others"]}
    assert others[lamp] == {"key": lamp, "name": "lamp", "kind": "fixed", "in": kitchen} and others[camera]["in"] == hall
    assert router == "router" and others["router"]["kind"] == "router" and others["router"]["in"] == ""
    assert not any(o["name"] in ("Sam's phone", "laptop") for o in said["others"])       # people carry these about
    assert [o["in"] for o in said["others"]] == [kitchen, hall, ""] and said["more"] == 0
    flat.ask("motion", "on")
    flat.run(12)
    assert ask(flat).data["others"] == []                         # all of them have a line now
    text = json.dumps([ask(flat).data, flat.view("motion")["plan"]])
    assert not ADDRESS.search(text) and not ADDRESS.search(json.dumps(said))


def test_an_extra_ear_stands_on_it_with_its_letter(flat):
    kitchen, hall, study = flat.ids
    ear = "00:00:5E:00:53:71"
    letter = outpost_book.add(flat.config, b"k" * 32, "Study", mac=ear, network=sim.ROUTER).letter
    flat.run(4)
    said = next(o for o in ask(flat).data["others"] if o["kind"] == "ear")
    assert (said["in"], said["ear"]) == (study, letter)
    assert ask(flat, "plan_put", rev=1, things={said["key"]: [study, .5, .1]}).ok
    assert ask(flat).data["things"] == {said["key"]: [study, .5, .1]}
    # one of another home is not offered here
    there, shed = "02:00:00:00:00:99", "00:00:5E:00:53:72"
    outpost_book.add(flat.config, b"m" * 32, "Shed", mac=shed, network=there)
    places.set_room(flat.config, shed, room_book.typed(flat.config, "Shed", net=there)[0].id)
    flat.run(4)
    assert [o["ear"] for o in ask(flat).data["others"] if o["kind"] == "ear"] == [letter]


def test_of_many_devices_those_that_stand_somewhere_come_first(flat, monkeypatch):
    from core.radio.motion_things import Thing
    kitchen, *_ = flat.ids
    things = flat.engine.parts["motion"].things
    for i in range(3):
        places.set_room(flat.config, f"02:00:00:00:77:{i:02x}", kitchen)
    flat.run(2)
    many = [Thing(f"02:00:00:00:77:{i:02x}", f"device {i}", "fixed", i % 2 == 0, i % 5 != 0) for i in range(100)]
    monkeypatch.setattr(things, "without_line", lambda lines=(): many)
    said = ask(flat).data
    assert [o["in"] for o in said["others"][:4]] == [kitchen, kitchen, kitchen, ""] and len(said["others"]) == 3 + 60
    seen = [i for i in range(3, 100) if i % 5]                     # the others were not in the newest scan
    assert said["more"] == len(seen) - 60
    assert [o["name"] for o in said["others"][3:6]] == ["device 4", "device 6", "device 8"]      # who has a name comes first


# --------------------------------------------------------------------------- which rooms are lit
@pytest.fixture
def walked(tmp_path):
    """Somebody has walked through three rooms, and the radar can tell them apart."""
    lab = new_lab(tmp_path).run(4)
    lab.rooms = dict(zip(ROOMS, rooms_of(lab, *ROOMS)))
    assert lab.ask("motion", "on").ok
    lab.run(3)
    lab.house = Home(lab)
    lab.run(8)
    lab.house.walks()
    assert lab.ask("motion", "walk_done").ok
    lab.house.he("")
    lab.run(12)
    return lab


def test_the_room_that_is_named_is_lit_and_told_afterwards(walked):
    lab, ids = walked, walked.rooms
    v = lab.view("motion")
    # Another one may be there by now: the lines need some seconds to calm down after the walk.
    assert v["lit"] == {"named": "", "also": []} and ids["Kitchen"] not in v["ago"]
    lab.house.he("Kitchen")
    lab.run(12)
    v = lab.view("motion")
    assert v["now"] == "moving" and v["lit"]["named"] == ids["Kitchen"] and len(v["lit"]["also"]) <= 1
    assert ids["Kitchen"] not in v["ago"]                         # it is there now, not some time ago
    chances = lab.watch("motion", 1)[-1]["rooms"]["chances"]
    assert set(chances) <= set(ids.values()) and max(chances, key=chances.get) == ids["Kitchen"]
    lab.house.he("")
    lab.run(30)
    v = lab.view("motion")
    assert v["lit"] == {"named": "", "also": []} and v["ago"][ids["Kitchen"]] in (1, 30)
    told = [lab.run(1).view("motion")["ago"][ids["Kitchen"]] for _ in range(70)]
    assert told == sorted(told) and set(told[2:]) <= {30, 60, 90, 120} and len(set(told)) <= 4, "in steps of half a minute"
    at = lab.engine.parts["motion"]._lit_at
    at[ids["Kitchen"]] -= 3600                                    # an hour later nobody asks for it any more
    assert ids["Kitchen"] not in lab.run(2).view("motion")["ago"]


def test_the_view_is_not_another_one_only_because_time_passes(walked):
    """Whenever something in it is another one, all of it is written anew and goes to every page that is open."""
    lab, seen = walked, []
    for _ in range(41):
        seen.append({k: x for k, x in lab.run(1).view("motion").items() if k != "at"})
    assert seen[-1]["ago"] and sum(a == b for a, b in zip(seen, seen[1:])) >= 26


def test_movement_in_a_deleted_room_lights_nothing_and_after_bring_back_that_room(walked):
    lab, ids = walked, walked.rooms
    room_book.delete(lab.config, ids["Kitchen"])
    lab.run(2)
    lab.house.he("Kitchen")
    lab.run(12)
    v = lab.view("motion")
    assert v["now"] == "moving" and v["lit"] == {"named": "", "also": []}
    lab.house.he("Lab")
    lab.run(14)
    assert lab.view("motion")["lit"]["named"] == ids["Lab"]         # the others as before
    lab.house.he("")
    lab.run(12)
    room_book.back(lab.config, ids["Kitchen"])
    lab.run(2)
    lab.house.he("Kitchen")
    lab.run(12)
    assert lab.view("motion")["lit"]["named"] == ids["Kitchen"]


def test_nothing_is_lit_before_a_walk_while_one_goes_on_and_when_the_radar_pauses(walked):
    lab = walked
    lab.house.he("Hall")
    lab.run(10)
    assert lab.view("motion")["lit"]["named"] == lab.rooms["Hall"]
    lab.scan = {"id": "x", "workflow": "quick"}                    # a scan begins
    lab.run(3)
    assert lab.view("motion")["lit"] == {"named": "", "also": []}
    lab.scan = None
    lab.run(10)
    assert lab.view("motion")["lit"]["named"] == lab.rooms["Hall"]
    lab.ask("motion", "walk", rooms=list(ROOMS))
    lab.house.goes("Hall", 8)
    v = lab.view("motion")
    assert v["now"] == "moving" and v["lit"] == {"named": "", "also": []} and asked(lab) == []
    lab.ask("motion", "walk_forget")
    lab.run(5)
    assert lab.view("motion")["lit"] == {"named": "", "also": []}
    lab.ask("motion", "off")
    assert lab.engine.parts["motion"].lit == Lit()


def test_the_plan_changes_nothing_of_what_the_radar_says(tmp_path):
    """Three boxes hear the same: one has no plan, one a plan, one the same plan turned round."""
    said = []
    for turn in (None, 1, -1):
        root = tmp_path / str(turn)
        lab = new_lab(root).run(4)
        ids = dict(zip(ROOMS, rooms_of(lab, *ROOMS)))
        if turn:
            rooms = {i: ["f1", turn * 9 * n, turn * 4 * n, 6, 5] for n, i in enumerate(ids.values())}
            assert ask(lab, "plan_put", rev=0, floors=[["f1", "Flat"]], rooms=rooms).ok
        lab.ask("motion", "on")
        lab.run(3)
        home = Home(lab)
        lab.run(8)
        home.walks()
        lab.ask("motion", "walk_done")
        told = []
        names = {i: n for n, i in ids.items()}
        for room in ("Lab", "", "Kitchen", "Hall"):
            home.he(room)
            for _ in range(9):
                lab.run(1)
                v = lab.view("motion")
                told.append((v["now"], v["where"], names.get(v["lit"]["named"]), [names[r] for r in v["lit"]["also"]],
                             lab.engine.parts["motion"].walk.rooms.chances and sorted(
                                 round(p, 9) for p in lab.engine.parts["motion"].walk.rooms.chances.values())))
        said.append(told)
    assert said[0] == said[1] == said[2] and any(x[2] for x in said[0])


# --------------------------------------------------------------------------- few lines pass here
def test_a_room_through_which_few_lines_pass_is_told_before_a_walk_only(flat):
    kitchen, hall, study = flat.ids
    attic, = rooms_of(flat, "Attic")
    ask(flat, "plan_put", rev=1, rooms={attic: ["f1", 30, 30, 6, 5]})
    flat.ask("motion", "on")
    flat.run(45)
    assert flat.view("motion")["few"] == []                       # nobody has said where the box stands
    flat.ask("motion", "room", key="box", room="Study")
    flat.run(35)
    few = flat.view("motion")["few"]
    assert attic in few and set(few) <= {kitchen, hall, study, attic}
    for entry in (LAMP, CAMERA):                                  # nor about any device: then nobody knows it
        places.set_room(flat.config, entry, "")
    flat.run(35)
    assert flat.view("motion")["few"] == []
    places.set_room(flat.config, LAMP, kitchen)
    places.set_room(flat.config, CAMERA, hall)
    flat.run(35)
    assert attic in flat.view("motion")["few"]
    part = flat.engine.parts["motion"]
    part._lit_walked = lambda: True                               # a walk has shown how each room is seen
    assert flat.run(2).view("motion")["few"] == []
    flat.run(40)
    assert part._lit_few == []


def test_few_lines_are_no_matter_on_a_guess(lab):
    rooms_of(lab, "Kitchen", "Hall")
    lab.ask("motion", "on")
    lab.run(45)
    assert lab.view("motion")["plan"]["guess"] and lab.view("motion")["few"] == []
