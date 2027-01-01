# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a person can ask about the rooms, by the real radar with a simulated board, switched on and off. Every name and
address is invented."""
import json
from types import SimpleNamespace

import pytest

from core.radio import files, outpost_book, places, room_book
from core.radio.motion_lit import Lit
from core.radio.motion_room_words import NOT_APART
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab, sim
from tests.radio.simear import key_of

LAMP, CAMERA, PHONE, EAR = sim.LAMP.lower(), sim.CAMERA.lower(), sim.PHONE.lower(), "00:00:5E:00:53:71"
ODD = ("<b>Lab</b> \"1\" & 'two'", "مطبخ كبير", "Küche №2", "x" * 40)


class Box(Lab):
    """The lab with short ways to ask and to look."""

    def do(self, verb, **args):
        return self.ask("motion", verb, **args)

    def run(self, seconds, step=.25):
        self.engine.watch("motion")                            # somebody has the page open
        return super().run(seconds, step)

    @property
    def part(self):
        return self.engine.parts["motion"]

    @property
    def rooms(self):
        return self.view("motion")["rooms"]

    def names(self):
        return [r["name"] for r in self.rooms["list"]]

    def id(self, name):
        return next(r["id"] for r in self.rooms["list"] if r["name"] == name)

    def key(self, name):
        return next(p["key"] for p in self.view("motion")["map"]["points"] if p["name"] == name)

    def room(self, name):
        return next(r for r in self.rooms["list"] if r["name"] == name)


@pytest.fixture(params=[True, False], ids=["radar on", "radar off"])
def on(request):
    return request.param


@pytest.fixture
def box(tmp_path, on):
    """Kitchen, Hall and Study; the lamp stands in the kitchen, the box in the study."""
    lab = Box(tmp_path, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.run(2)
    lab.do("on")
    lab.run(12)
    for name in ("Kitchen", "Hall", "Study"):
        assert lab.do("room_add", name=name).ok
    lab.keys = {name: lab.key(name) for name in ("lamp", "camera", "Sam's phone", "Light 1")}
    assert lab.do("room", key=lab.keys["lamp"], id=lab.id("Kitchen")).ok
    assert lab.do("room", key="box", id=lab.id("Study")).ok
    if not on:
        lab.do("off")
    return lab.run(1)


def ear(lab, room="Hall"):
    outpost_book.add(lab.config, key_of(1), room, mac=EAR, network=sim.ROUTER)
    lab.part.extra.changed()
    lab.run(2)


# --------------------------------------------------------------------------- the list
def test_a_room_is_there_at_once_in_the_order_of_the_owner(box):
    assert box.names() == ["Kitchen", "Hall", "Study"]
    answer = box.do("room_add", name="  Attic ")
    assert answer.ok and answer.words == "Attic is in the list now." and answer.data == {"id": box.id("Attic")}
    ids = [box.id(n) for n in ("Attic", "Study")]
    assert box.do("room_order", ids=[*ids, "r999999", 7]).ok
    assert box.names() == ["Attic", "Study", "Kitchen", "Hall"]
    box.restart_engine()
    box.run(2)
    assert box.names() == ["Attic", "Study", "Kitchen", "Hall"]


def test_names_are_text_whatever_they_say(box):
    for name in ODD:
        assert box.do("room_add", name=name).ok
    assert box.names()[3:] == list(ODD)
    assert box.do("room_add", name="Bath, upstairs").ok and box.names()[-1] == "Bath upstairs"
    for wrong, why in (("", "Write a name first."), (" , ", "Write a name first."), (None, "Write a name first."),
                       ({"a": 1}, "Write a name first."), ("kitchen", "There is a room Kitchen already."),
                       ("On a shelf", "That is a place inside a room.")):
        answer = box.do("room_add", name=wrong)
        assert not answer.ok and answer.words.startswith(why), wrong


def test_a_new_name_and_two_pages_at_once(box):
    kitchen = box.id("Kitchen")
    assert box.do("room_name", id=kitchen, name="Galley").words == "It is called Galley now."
    assert box.names()[0] == "Galley" and (box.room("Galley")["id"], box.room("Galley")["things"]) == (kitchen, 1)
    assert box.do("room_name", id=kitchen, name="Pantry", was="Galley").ok             # the other page is quicker ...
    answer = box.do("room_name", id=kitchen, name="Kitchen", was="Galley")             # ... than "Undo" on this one
    assert not answer.ok and answer.words == "It was changed somewhere else meanwhile." and box.names()[0] == "Pantry"
    answer = box.do("room_name", id=kitchen, name="hall")
    assert not answer.ok and answer.data == {"join": box.id("Hall")}                   # "Join the two"
    for args in ({}, {"id": kitchen}, {"id": "r999999", "name": "A"}, {"id": 7, "name": "A"}, {"id": kitchen, "name": []}):
        assert not box.do("room_name", **args).ok


def test_an_empty_room_goes_at_once_and_one_with_something_in_it_is_asked_about(box):
    assert box.do("room_gone", id=box.id("Hall"), sure=False).words == "Hall is deleted."
    box.run(1)
    answer = box.do("room_gone", id=box.id("Kitchen"), sure=False)
    ask = "Delete Kitchen? 1 device will stand in no room. The radar will not name it any more. You can bring it back."
    assert not answer.ok and answer.words == ask and answer.data == {"ask": ask} and "Kitchen" in box.names()
    assert box.do("room", key=box.keys["camera"], id=box.id("Study")).ok
    assert box.do("room_gone", id=box.id("Study")).words.startswith("Delete Study? This box and 1 device will stand in no")
    study, kitchen = box.id("Study"), box.id("Kitchen")
    assert box.do("room_gone", id=study, sure=True).words == "Study is deleted."
    assert (box.rooms["box"], box.rooms["box_id"]) == ("", "") and box.names() == ["Kitchen"]
    assert [(r["name"], r["into"]) for r in box.rooms["gone"]] == [("Study", ""), ("Hall", "")]        # the newest first
    assert box.do("room_back", id=study).words == "Study is back."
    assert box.rooms["box"] == "Study" and box.room("Study")["things"] == 1 and box.id("Study") == study
    assert not box.do("room_gone", id=study + "0", sure=True).ok and not box.do("room_back", id=kitchen).ok


def test_joined_rooms_are_one_and_two_again(box):
    kitchen, study = box.id("Kitchen"), box.id("Study")
    answer = box.do("room_join", id=kitchen, into=study)
    assert not answer.ok and answer.data["ask"] == answer.words == \
        "Put Kitchen into Study? They become one room. You can undo this."
    assert box.do("room_join", id=kitchen, into=study, sure=True).words == "Kitchen is part of Study now."
    assert box.names() == ["Hall", "Study"] and box.room("Study")["things"] == 1
    assert box.rooms["gone"][0]["into"] == "Study"
    assert box.do("room_back", id=kitchen).ok and box.room("Kitchen")["things"] == 1
    for args in ({"id": kitchen, "into": kitchen, "sure": True}, {"id": kitchen, "sure": True}, {"into": study},
                 {"id": "r999999", "into": study, "sure": True}):
        assert not box.do("room_join", **args).ok


def test_who_was_put_into_the_joined_room_stays_there(box):
    """Two rooms are one, and somebody says once more that the lamp stands in it. When the old room is there again, the
    lamp stays where he has said."""
    kitchen, hall = box.id("Kitchen"), box.id("Hall")
    assert box.do("room", key=box.keys["camera"], id=kitchen).ok
    assert box.do("room_join", id=kitchen, into=hall, sure=True).ok and box.room("Hall")["things"] == 2
    assert box.do("room", key=box.keys["lamp"], id=hall).ok
    assert box.do("room_back", id=kitchen).ok
    assert [box.room(n)["things"] for n in ("Kitchen", "Hall")] == [1, 1]
    assert places.rooms(box.config)[LAMP] == (hall, "Hall") and places.rooms(box.config)[CAMERA] == (kitchen, "Kitchen")


def test_a_deleted_room_whose_name_is_taken_can_be_joined_to_the_other(box):
    kitchen = box.id("Kitchen")
    box.do("room_gone", id=kitchen, sure=True)
    box.do("room_name", id=box.id("Hall"), name="Kitchen")
    answer = box.do("room_back", id=kitchen)
    assert not answer.ok and answer.data == {"join": box.id("Kitchen")}
    assert box.do("room_join", id=kitchen, into=answer.data["join"], sure=True).ok
    assert box.room("Kitchen")["things"] == 1 and len(box.names()) == 2


def test_the_name_of_a_deleted_room_brings_it_back(box):
    kitchen = box.id("Kitchen")
    box.do("room_gone", id=kitchen, sure=True)
    answer = box.do("room_add", name="kitchen")
    assert (answer.ok, answer.words, answer.data) == (True, "kitchen is back.", {"id": kitchen})
    assert box.room("kitchen")["things"] == 1


def test_forty_eight_rooms_are_the_most(box):
    for n in range(45):
        assert box.do("room_add", name=f"Room {n + 1}").ok
    answer = box.do("room_add", name="Attic")
    assert not answer.ok and answer.words == "48 rooms are the most." and len(box.names()) == 48
    assert not box.do("room", key=box.keys["camera"], room="Attic").ok
    assert places.places(box.config).keys() == {LAMP}


# --------------------------------------------------------------------------- what stands in a room
def test_a_device_stands_in_a_room_by_its_id_or_by_a_word(box):
    camera, hall = box.keys["camera"], box.id("Hall")
    assert box.do("room", key=camera, id=hall).words == "camera stands in Hall now."
    assert places.places(box.config)[CAMERA]["place"] == "Hall" and box.room("Hall")["things"] == 1
    assert box.do("room", key=camera, room="study, On a shelf").ok and box.room("Study")["things"] == 1
    answer = box.do("room", key=camera, room="Loft")       # a word that nobody knows makes the room
    assert answer.ok and box.names()[-1] == "Loft" and box.room("Loft")["things"] == 1
    box.do("room_gone", id=box.id("Hall"), sure=True)
    assert box.do("room", key=camera, room="Hall").words == "camera stands in Hall now. Hall is back."
    assert box.do("room", key=camera, id="").words == "camera has no room now."
    assert CAMERA not in places.places(box.config)
    for args in ({"key": camera}, {"key": "d99", "id": hall}, {"key": camera, "id": "r999999"}, {"id": hall},
                 {"key": camera, "id": 7}, {"key": camera, "room": "On a shelf"}, {"key": [], "id": hall}):
        assert not box.do("room", **args).ok, args


def test_what_is_written_beside_the_room_stays(box):
    places.set_place(box.config, LAMP, "Kitchen, On a shelf")
    box.run(1)
    lamp = box.keys["lamp"]
    assert box.do("room", key=lamp, id=box.id("Hall")).ok
    assert places.places(box.config)[LAMP]["place"] == "Hall, On a shelf"
    assert box.do("room", key=lamp, id="").ok and places.places(box.config)[LAMP]["place"] == "On a shelf"
    assert box.room("Hall")["things"] == 0


def test_undo_and_somebody_who_was_quicker(box):
    lamp, kitchen, hall = box.keys["lamp"], box.id("Kitchen"), box.id("Hall")
    assert box.do("room", key=lamp, id=hall, was=kitchen).ok
    assert box.do("room", key=lamp, id=kitchen, was=hall).ok                           # "Undo"
    places.set_place(box.config, LAMP, "Study")            # on Assets, in the same second
    answer = box.do("room", key=lamp, id=hall, was=kitchen)
    assert not answer.ok and answer.words == "It was changed somewhere else meanwhile."
    assert places.places(box.config)[LAMP]["place"] == "Study" and box.room("Study")["things"] == 1


def test_nobody_who_is_carried_about_gets_a_room_here(box, on):
    for name in ("Sam's phone", *(["Light 1"] if on else [])):
        answer = box.do("room", key=box.keys[name], id=box.id("Hall"))
        assert not answer.ok and answer.words == "Only a device that stands somewhere has a room.", name
    assert not box.do("room", key=box.keys["Light 1"], id=box.id("Hall")).ok
    assert places.places(box.config).keys() == {LAMP}


def test_the_box_stands_in_a_room(box):
    assert box.do("room", key="box", id=box.id("Hall"), was=box.id("Study")).words == "The box stands in Hall now."
    assert (box.rooms["box"], box.rooms["box_id"], box.room("Hall")["box"]) == ("Hall", box.id("Hall"), True)
    assert box.do("room", key="box", room="Loft").ok and box.rooms["box"] == "Loft"
    box.do("room_name", id=box.id("Loft"), name="Attic")
    assert box.rooms["box"] == "Attic" and box.view("motion")["ears"]["box"] is None
    box.restart_engine()
    box.run(2)
    assert box.rooms["box"] == "Attic"


def test_an_extra_ear_needs_a_room(box):
    ear(box)
    key = box.part.things.key(EAR.lower())
    assert box.room("Hall")["ear"] == "b" and box.view("motion")["ears"]["all"][0]["in"] == box.id("Hall")
    answer = box.do("room", key=key, id="")
    assert not answer.ok and answer.words == "An extra ear needs a room. Say where it stands now."
    answer = box.do("room_gone", id=box.id("Hall"), sure=True)
    assert not answer.ok and answer.words == "An extra ear stands in Hall. Say first where it stands now."
    assert box.do("room", key=key, id=box.id("Kitchen"), was=box.id("Hall")).words == "The ear stands in Kitchen now."
    now = outpost_book.load(box.config).ear("b")
    assert (now.room, now.room_id) == ("Kitchen", box.id("Kitchen")) and box.room("Kitchen")["ear"] == "b"
    assert places.places(box.config)[EAR.lower()]["room"] == box.id("Kitchen")
    assert box.do("room_gone", id=box.id("Hall")).ok       # nothing stands in it any more
    assert box.do("room", key=key, room="Loft").ok and outpost_book.load(box.config).ear("b").room == "Loft"


def test_the_card_of_the_ears_takes_ids_too(box):
    ear(box)
    assert box.do("ears_place", letter="b", id=box.id("Study")).words == "The ear stands in Study now."
    assert box.room("Study")["ear"] == "b" and box.room("Hall")["ear"] == ""
    assert box.do("ears_place", letter="b", room="Porch").ok and box.names()[-1] == "Porch"
    for args in ({"letter": "b"}, {"letter": "b", "id": "r999999"}, {"letter": "z", "id": box.id("Study")}):
        assert not box.do("ears_place", **args).ok
    assert not box.do("ears_write", id="r999999").ok


def test_a_new_name_reaches_the_ear_and_so_does_a_place_from_another_page(box):
    ear(box)
    assert box.do("room_name", id=box.id("Hall"), name="Landing").ok
    assert outpost_book.load(box.config).ear("b").room == "Landing"
    assert box.view("motion")["ears"]["all"][0]["room"] == "Landing"
    outpost_book.write_down(box.config, EAR.lower(), "Study, On the wall")             # Assets
    places.set_place(box.config, EAR.lower(), "Kitchen")   # an older program
    box.run(2)
    assert outpost_book.load(box.config).ear("b").room == "Kitchen" and box.room("Kitchen")["ear"] == "b"


# --------------------------------------------------------------------------- what cannot be done
def test_nothing_changes_while_the_card_is_full(box, monkeypatch):
    ids = {n: box.id(n) for n in box.names()}
    before, files_before = json.dumps(box.rooms), {p.name: p.read_bytes() for p in files.folder(box.config).glob("*.json")}
    monkeypatch.setattr(files, "write_json", lambda path, *a, durable=False: (_ for _ in ()).throw(OSError("full")))
    for verb, args in (("room_add", {"name": "Attic"}), ("room_name", {"id": ids["Hall"], "name": "Attic"}),
                       ("room_gone", {"id": ids["Hall"]}), ("room_join", {"id": ids["Hall"], "into": ids["Study"], "sure": True}),
                       ("room_order", {"ids": [ids["Study"]]}), ("watch_rooms", {"ids": [ids["Study"]], "likely": False}),
                       ("room", {"key": box.keys["lamp"], "id": ids["Hall"]}), ("room", {"key": box.keys["lamp"], "id": ""}),
                       ("room", {"key": "box", "id": ids["Hall"]}), ("room", {"key": box.keys["lamp"], "room": "Attic"})):
        answer = box.do(verb, **args)
        assert not answer.ok and "could not be saved" in answer.words, verb
    assert json.dumps(box.rooms) == before
    assert files_before == {p.name: p.read_bytes() for p in files.folder(box.config).glob("*.json")}


def test_before_the_network_is_known_nothing_can_be_kept(tmp_path):
    lab = Box(tmp_path, MotionPart, addition=True)
    lab.home = lab.home.__class__(ready=True)
    lab.engine._due["facts"] = 0
    lab.run(3)
    for verb, args in (("room_add", {"name": "Attic"}), ("room_name", {"id": "r000001", "name": "A"}), ("room_gone", {"id": "r000001"}),
                       ("room_join", {"id": "r000001", "into": "r000002"}), ("room_back", {"id": "r000001"}),
                       ("room_order", {"ids": []}), ("watch_rooms", {"ids": []}), ("room", {"key": "box", "id": ""}),
                       ("home_same", {}), ("home_new", {}), ("home_gone", {"sure": True})):
        answer = lab.do(verb, **args)
        assert not answer.ok and answer.words == room_book.NO_NET, verb
    assert lab.rooms["home"] == {"id": "", "new": True} and lab.names() == []


def test_the_list_belongs_to_the_network_of_now_or_nothing_is_written(box, monkeypatch):
    """The card was full when the box came here: a room must not come into the home where it was before."""
    real, full = files.write_json, [True]
    monkeypatch.setattr(files, "write_json", lambda path, value, durable=False: (_ for _ in ()).throw(OSError("full"))
                        if durable and full else real(path, value, durable=durable))
    box.home = box.home.__class__(box.home.points, box.home.names, ("192.0.2.1", "02:00:00:00:99:01"), box.home.own,
                                  box.home.link, True)
    box.engine._due["facts"] = 0
    box.run(2)
    assert box.do("room_add", name="Attic").words == room_book.NOT_SAVED
    full.clear()
    assert box.do("room_add", name="Attic").ok and box.names() == ["Attic"]


def test_during_a_walk_no_room_is_deleted_or_joined(box, on):
    if not on:
        pytest.skip("a walk needs the radar")
    assert box.do("walk", rooms=["Kitchen", "Hall"]).ok
    for verb, args in (("room_gone", {"id": box.id("Hall"), "sure": True}), ("home_new", {}), ("home_same", {}),
                       ("room_join", {"id": box.id("Hall"), "into": box.id("Study"), "sure": True})):
        answer = box.do(verb, **args)
        assert not answer.ok and answer.words == "Finish the walk first.", verb
    assert box.do("room_add", name="Attic").ok and box.do("room_name", id=box.id("Hall"), name="Landing").ok


# --------------------------------------------------------------------------- the list in the view
def test_the_fields_of_the_view(box, on):
    assert set(box.rooms) >= {"home", "list", "gone", "ready", "watched", "likely", "tells", "tells_say", "box", "box_id",
                              "now", "unsure", "given"} and "offer" not in box.rooms
    kitchen = box.room("Kitchen")
    assert set(kitchen) == {"id", "name", "things", "lines", "box", "ear", "word", "say", "help", "seen", "apart", "near",
                            "walk"}
    assert (kitchen["things"], kitchen["lines"], kitchen["near"] is not None) == ((1, 1, True) if on else (1, 0, False))
    assert box.rooms["home"] == {"id": room_book.load(box.config).here, "new": False}
    assert box.rooms["ready"][:2] == ["Living room", "Bedroom"] and "Kitchen" not in box.rooms["ready"]
    assert box.rooms["tells"] == "" and box.rooms["tells_say"] == {"word": "", "small": "", "note": ""}
    assert (box.rooms["given"], box.rooms["now"], box.rooms["unsure"]) == (1, None, False)
    text = json.dumps(box.view("motion")).upper()
    assert not [m for m in box.air.radios if m in text or m.replace(":", "") in text]


def test_a_place_that_was_written_on_another_page_is_there_a_second_later(box):
    places.set_place(box.config, CAMERA, "Cellar, On the wall")
    box.run(2)
    assert box.names()[-1] == "Cellar" and box.room("Cellar")["things"] == 1
    places.set_place(box.config, CAMERA, "")
    box.run(2)
    assert box.room("Cellar")["things"] == 0


def test_with_one_room_nothing_is_graded(box):
    box.do("room_gone", id=box.id("Hall"))
    box.do("room_join", id=box.id("Kitchen"), into=box.id("Study"), sure=True)
    assert [(r["word"], r["say"], r["help"], r["seen"]) for r in box.rooms["list"]] == [("here", "The box stands here.", "", None)]
    answer = box.do("watch_rooms", ids=[box.id("Study")])
    assert not answer.ok and answer.words.startswith("With one room there is nothing to choose")


# --------------------------------------------------------------------------- watching some rooms
def test_the_choice_is_kept_and_follows_what_becomes_of_the_room(box):
    kitchen, hall = box.id("Kitchen"), box.id("Hall")
    assert box.do("watch_rooms", ids=[kitchen, hall], likely=True).words == "Kitchen and Hall are chosen. " + NOT_APART    # nobody has walked
    assert box.rooms["watched"] == [kitchen, hall] and box.rooms["likely"] is True
    assert box.rooms["tells_say"]["note"] == NOT_APART     # also while nothing moves: "only" would not be true
    assert box.do("room_gone", id=hall).words == "Hall is deleted." and box.rooms["watched"] == [kitchen]
    assert box.do("room_gone", id=kitchen, sure=True).words == "Kitchen is deleted, so the whole home is told again."
    assert box.rooms["watched"] == [] and box.rooms["tells_say"]["word"] == ""
    assert box.do("room_back", id=kitchen).words == "Kitchen is back. Kitchen is chosen. " + NOT_APART
    box.do("room_join", id=kitchen, into=box.id("Study"), sure=True)
    assert box.rooms["watched"] == [box.id("Study")]
    box.restart_engine()
    box.run(2)
    assert box.rooms["watched"] == [box.id("Study")] and box.rooms["likely"] is True
    assert box.do("watch_rooms", ids=[]).words == "The whole home is told." and box.rooms["watched"] == []
    box.restart_engine()
    box.run(2)
    assert box.rooms["likely"] is True                     # the switch stays where somebody has put it


def test_only_rooms_that_there_are_can_be_watched(box):
    for ids in (["r999999"], "x", None, [7], [box.id("Hall"), "r999999"]):
        assert not box.do("watch_rooms", ids=ids).ok
    assert box.rooms["watched"] == []


class Walk:
    """What a walk that counts here has shown."""

    def __init__(self, box, facts, speaks=True, busy=False):
        self.said, self.does, self.busy = facts, speaks, busy
        self.was = box.part.walk

    def __getattr__(self, name):
        return getattr(self.was, name)

    def facts(self):
        return {} if self.busy else self.said

    def speaks(self, by):
        return self.does and not self.busy


def fact(seen=(40, 45), apart=(17, 20), told=(17, 19)):
    return SimpleNamespace(seen=seen, apart=apart, told=told)


def lights(monkeypatch, lit):
    """These rooms are lit in each second from now on."""
    monkeypatch.setattr(MotionPart, "_second_plan", lambda self, run, moves: setattr(self, "lit", lit if moves else Lit()))


def moves(box, monkeypatch, lit):
    """From now on something moves, and these rooms are lit."""
    lights(monkeypatch, lit)
    box.air.scene("walk_near", sim.CAMERA)
    for _ in range(40):
        box.run(1)
        if box.view("motion")["now"] == "moving":
            return box.run(4)
    raise AssertionError("nothing moves")


@pytest.mark.parametrize("on", [True], indirect=True, ids=["radar on"])
def test_the_word_is_about_the_watched_room(box, monkeypatch):
    kitchen, hall = box.id("Kitchen"), box.id("Hall")
    box.do("watch_rooms", ids=[kitchen])
    box.run(1)
    assert box.view("motion")["headline"] == box.rooms["tells_say"]["word"] == "Quiet" and box.rooms["tells"] == ""
    walk = box.part.walk = Walk(box, {kitchen: fact(), hall: fact()})
    moves(box, monkeypatch, Lit(kitchen))
    v = box.view("motion")
    assert (v["headline"], v["rooms"]["tells"], v["level"], v["where"]) == \
        ("Movement in Kitchen", "here", "note", "Kitchen, likely.")
    assert v["rooms"]["now"] == {"room": "Kitchen", "id": kitchen, "second": "", "keys": [box.keys["lamp"]]}
    lights(monkeypatch, Lit(hall, (box.id("Study"),)))
    v = box.run(4).view("motion")
    assert (v["headline"], v["rooms"]["tells"], v["level"]) == ("Movement elsewhere", "elsewhere", "none")
    assert v["rooms"]["tells_say"]["small"] == "Hall, likely" and v["where"] == "Hall, likely. Or Study."
    walk.busy = True
    v = box.run(1).view("motion")
    assert v["headline"] == v["rooms"]["tells_say"]["word"] == "Movement now" and v["rooms"]["tells"] == "all"
    assert v["rooms"]["tells_say"]["small"].startswith("It cannot tell your rooms apart yet")
    box.scan = {"run_id": "x"}                             # what else it has to say goes first
    v = box.run(3).view("motion")
    assert v["headline"] == v["rooms"]["tells_say"]["word"] == "Paused by a scan" and v["rooms"]["tells"] == ""


@pytest.mark.parametrize("on", [True], indirect=True, ids=["radar on"])
def test_without_a_choice_all_is_said_as_before(box, monkeypatch):
    box.part.walk = Walk(box, {box.id("Kitchen"): fact()})
    moves(box, monkeypatch, Lit("", (box.id("Kitchen"), box.id("Hall"))))
    v = box.view("motion")
    assert v["headline"] == "Movement now" and v["where"] == "Not sure: Kitchen or Hall." and v["rooms"]["unsure"]
    assert v["rooms"]["tells"] == "" and v["rooms"]["tells_say"]["word"] == "" and v["rooms"]["now"] is None


def test_a_room_that_was_not_walked_is_walked_first(box):
    kitchen, hall = box.id("Kitchen"), box.id("Hall")
    box.part.walk = Walk(box, {kitchen: fact((38, 45)), hall: fact(None, (3, 20), (3, 30))})
    box.run(1)
    assert box.do("watch_rooms", ids=[box.id("Study")]).words == "Walk through it first."
    assert box.do("watch_rooms", ids=[kitchen]).words == "Only Kitchen is told."
    row = box.room("Kitchen")
    assert (row["word"], row["say"], row["seen"], row["apart"], row["walk"]) == \
        ("well", "Noticed in 38 of 45 seconds on your walk.", [38, 45], [17, 20, "well"], True)
    assert box.room("Hall")["apart"] == [3, 20, "not"] and box.room("Hall")["help"].startswith("A device that stands in Hall")
    assert box.room("Study")["say"].endswith("Not on your walk, so it is never named.") and not box.room("Study")["walk"]


@pytest.mark.parametrize("on", [True], indirect=True, ids=["radar on"])
def test_while_nothing_changes_nothing_is_read_or_worked_out_again(box, monkeypatch):
    from core.radio import motion_do_rooms
    kitchen = box.id("Kitchen")
    box.part.walk = Walk(box, {kitchen: fact()})
    box.do("watch_rooms", ids=[kitchen])
    box.run(30)                                            # until everybody has come and lies in his ring
    made, read = [], []
    state, read_json = motion_do_rooms.states.state, files.read_json
    monkeypatch.setattr(motion_do_rooms.states, "state", lambda *a, **k: made.append(1) or state(*a, **k))
    monkeypatch.setattr(files, "read_json", lambda path, *a, **k: read.append(path.name) or read_json(path, *a, **k))
    for _ in range(20):
        box.run(1)
        assert box.rooms["watched"] == [kitchen]
    assert made == [] and not {"rooms.json", "places.json", "outposts.json", "motion-more.json"} & set(read)
    box.do("room_name", id=box.id("Hall"), name="Landing")
    assert len(made) == 3 and "rooms.json" in read
