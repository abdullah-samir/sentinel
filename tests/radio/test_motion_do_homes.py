# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""To which home does a network belong? A new router at home, an office, a friend's flat: by the real radar with a
simulated board, switched on and off. Every address is invented."""
import json
from dataclasses import replace

import pytest

from core import device_bonds
from core.radio import files, outpost_book, places, room_book
from core.radio.known import Device, Point
from core.radio.motion_do_plan import PlanOrders
from core.radio.motion_kept import Watched
from core.radio.part_motion import MotionPart
from tests.radio.helpers import sim
from tests.radio.simear import key_of
from tests.radio.test_motion_do_rooms import Box

HOME, NEW, OFFICE = sim.ROUTER, "02:00:00:00:77:01", "02:00:00:00:99:01"
LAMP, CAMERA = sim.LAMP.lower(), sim.CAMERA.lower()
PLUG, FRIDGE, DESK, PRINTER = (f"00:00:5e:00:53:{n:02x}" for n in range(0x61, 0x65))       # found by scans, never heard
QUESTION = {"id": "home", "yes": "It is the same home", "no": "Another place", "opens": "",
            "say": "This is a new place for the box. At home behind a new router? Then its rooms, plan and walk come back."}


@pytest.fixture(params=[True, False], ids=["radar on", "radar off"])
def on(request):
    return request.param


@pytest.fixture
def box(tmp_path, on, monkeypatch):
    """At home: lamp and plug in the kitchen, the camera in the hall, the box in the study."""
    entered = []
    monkeypatch.setattr(PlanOrders, "_enter_plan", lambda self, run, net: entered.append(net))
    lab = Box(tmp_path, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.entered = entered
    scan(lab, LAMP, CAMERA, PLUG, FRIDGE)
    lab.run(2)
    if on:
        lab.do("on")
        lab.run(12)
    for name in ("Kitchen", "Hall", "Study"):
        assert lab.do("room_add", name=name).ok
    for mac, name in ((LAMP, "Kitchen"), (PLUG, "Kitchen"), (CAMERA, "Hall")):
        places.set_place(lab.config, mac, name)
    assert lab.do("room", key="box", id=lab.id("Study")).ok
    return lab.run(2)


def scan(lab, *here):
    """A scan has found these behind the router of now; the others were met elsewhere."""
    rows = {d.key: replace(d, here=False) for d in lab.known.devices}
    for mac in here:
        rows[mac] = replace(rows.get(mac) or Device(mac, mac.upper(), "", f"thing {mac[-2:]}", "smart_device",
                                                    in_last_run=True), here=True)
    lab.known = replace(lab.known, devices=tuple(rows.values()))
    lab.engine._due["facts"] = 0


def goes(lab, router, *here, hears=False):
    """The box is behind this router now. ``hears``: nobody has carried it, so the board still hears who was around it, by
    the same access point. Else it was on the way for a minute, and there is another one."""
    radios, home = lab.air.radios, lab.home
    for r in radios.values():
        r.on = hears
    if not hears:
        if lab.part.run:
            lab.run(40, 1.0)
        radios.setdefault(router, sim.Radio(router, sim.OWN_SIGNAL, ssid="Elsewhere", ap=True, rate=40)).on = True
        home = replace(home, points={router: Point(router, radios[router].ssid, 6)}, link=replace(home.link, bssid=router),
                       elsewhere=(home.elsewhere | home.points.keys()) - {router})
    lab.home = replace(home, router=("192.0.2.1", router))
    scan(lab, *here)
    return lab.run(3)


def question(lab):
    asked = lab.view("motion")["question"]
    return asked and asked["id"]


# --------------------------------------------------------------------------- the box finds out by itself
def test_a_trip_with_the_radar_on_does_not_make_the_office_a_part_of_the_home(box):
    """Nobody switches the radar off before he goes. The lines of the devices at home stay for ten minutes, and the board
    goes on naming whom it has heard: that says nothing of who is here."""
    places.set_place(box.config, sim.LAPTOP, "Study")
    goes(box, OFFICE, DESK).run(75)
    assert box.names() == [] and room_book.load(box.config).home_of(OFFICE) is None and question(box) == "home"
    assert box.view("motion")["unread"] == ""
    places.set_place(box.config, sim.LAMP, "Kitchen, On a shelf")          # Assets shows the devices of every place
    goes(box, HOME, LAMP, CAMERA, PLUG)
    assert box.room("Kitchen")["things"] == 2 and box.names() == ["Kitchen", "Hall", "Study"]


def test_a_word_for_a_device_that_was_heard_in_both_networks_means_the_one_of_now(box):
    """Two routers in one flat. What the card has of the networks is only written when something would be lost, so the
    order in it does not say where the box is."""
    if box.part.run is None:
        pytest.skip("heard is who has a line")
    goes(box, OFFICE, DESK, hears=True)
    goes(box, HOME, LAMP, CAMERA, PLUG, FRIDGE, hears=True)
    places.set_place(box.config, sim.LAPTOP, "Attic")
    assert room_book.load(box.config).named("Attic").net == HOME and places.net_of(box.config, LAMP) == HOME


def test_a_new_router_at_home_brings_everything_back(box):
    home, ids = room_book.load(box.config).here, {n: box.id(n) for n in box.names()}
    box.do("watch_rooms", ids=[ids["Hall"]], likely=True)
    goes(box, NEW, LAMP, CAMERA, PLUG)
    assert box.names() == [] and box.rooms["home"] == {"id": "", "new": True} and box.rooms["watched"] == []
    box.run(45)
    assert {n: box.id(n) for n in box.names()} == ids and box.rooms["home"] == {"id": home, "new": False}
    assert box.rooms["watched"] == [ids["Hall"]] and box.room("Kitchen")["things"] == 2
    assert room_book.load(box.config).home_of(NEW).nets == (HOME, NEW) and box.entered[-2:] == [NEW, NEW]
    v = box.view("motion")
    assert v["unread"] == "New router, same home. Rooms, plan and walk are back." and question(box) != "home"
    box.run(700, 5)
    assert box.view("motion")["unread"] == "" and question(box) != "home"
    goes(box, HOME, LAMP, CAMERA)                          # the old one is plugged in again
    assert box.names() == ["Kitchen", "Hall", "Study"]


@pytest.mark.parametrize("on", [True], indirect=True, ids=["radar on"])
def test_who_is_heard_is_here_without_any_scan(box):
    scan(box, LAMP, CAMERA, PLUG, FRIDGE)
    places.set_place(box.config, sim.ROUTER.lower(), "Hall")                           # a third one that is heard
    box.run(1)
    goes(box, NEW, hears=True)
    box.run(45)
    assert box.names() == ["Kitchen", "Hall", "Study"]


def test_two_devices_are_not_enough_then_the_owner_is_asked_once(box):
    goes(box, NEW, LAMP, CAMERA)
    assert question(box) != "home"                         # the box looks for itself first
    box.run(45)
    assert box.view("motion")["question"] == QUESTION and box.names() == []
    answer = box.do("answer", id="home", yes=True)
    assert answer.ok and answer.words == "New router, same home. Rooms, plan and walk are back."
    assert box.names() == ["Kitchen", "Hall", "Study"] and question(box) != "home"
    box.restart_engine()
    box.run(45)
    assert box.names() == ["Kitchen", "Hall", "Study"] and question(box) != "home"


def test_another_place_is_never_compared_again(box):
    goes(box, OFFICE, LAMP, DESK)                          # the lamp was taken along
    box.run(45)
    answer = box.do("answer", id="home", yes=False)
    assert answer.ok and answer.words.startswith("This place has rooms of its own now.")
    assert box.names() == [] and box.rooms["home"]["new"] is False and question(box) != "home"
    scan(box, LAMP, CAMERA, PLUG)                          # one day all of them are here
    box.run(70)
    box.restart_engine()
    box.run(70)
    assert box.names() == [] and question(box) != "home"
    goes(box, HOME, LAMP, CAMERA)
    assert box.names() == ["Kitchen", "Hall", "Study"]


def test_half_of_them_is_not_more_than_half(box):
    goes(box, OFFICE, DESK, PRINTER, FRIDGE)
    box.do("home_new")
    for mac in (DESK, PRINTER, FRIDGE):
        places.set_place(box.config, mac, "Lab")
    box.run(1)
    goes(box, NEW, LAMP, CAMERA, PLUG, DESK, PRINTER, FRIDGE)
    box.run(45)
    assert box.names() == [] and question(box) == "home"
    scan(box, LAMP, CAMERA, PLUG, DESK, PRINTER)           # three of five
    box.run(31)
    assert box.names() == ["Kitchen", "Hall", "Study"]


def test_several_entries_of_one_device_are_one(box):
    device_bonds.change(box.config, device_bonds.Bonds.bind, [LAMP, PLUG])
    box.run(1)
    goes(box, NEW, LAMP, CAMERA, PLUG)
    box.run(45)
    assert box.names() == [] and question(box) == "home"


def test_where_no_other_home_is_known_nothing_is_asked(tmp_path):
    lab = Box(tmp_path, MotionPart, addition=True)
    lab.run(70)
    assert question(lab) != "home" and lab.rooms["home"] == {"id": "", "new": True}
    assert lab.do("room_add", name="Lab").ok and lab.rooms["home"]["new"] is False
    lab.run(70)
    assert question(lab) != "home"
    answer = lab.do("home_same")
    assert not answer.ok and answer.words == "There is no such place any more."
    assert not lab.do("home_gone", sure=True).ok and lab.names() == ["Lab"]


def test_nobody_is_asked_to_draw_a_place_before_it_is_known_whether_it_is_a_new_one(box):
    """In the first minute behind a new router the page asked "Draw your place from its rooms". Whoever began had his home
    twice, and was not asked any more whether it is the old one."""
    goes(box, NEW, LAMP, CAMERA)
    assert question(box) not in ("plan", "home")
    box.run(45)
    assert question(box) == "home"
    assert box.do("answer", id="home", yes=False).ok and question(box) == "plan"


# --------------------------------------------------------------------------- what was made there meanwhile
def test_rooms_made_meanwhile_move_into_the_home(box):
    ids = {n: box.id(n) for n in box.names()}
    box.do("watch_rooms", ids=[ids["Study"]])
    goes(box, NEW, CAMERA)
    box.run(45)
    assert box.do("room_add", name="kitchen").ok and box.do("room_add", name="Attic").ok
    assert box.do("room", key="box", id=box.id("Attic")).ok
    assert question(box) == "home" and box.rooms["home"]["new"] is True                # nobody has answered yet
    attic, second = box.id("Attic"), box.id("kitchen")
    places.set_place(box.config, FRIDGE, "Attic")
    box.do("watch_rooms", ids=[attic], likely=True)
    answer = box.do("home_same")
    assert answer.ok and answer.data == {"home": box.rooms["home"]["id"], "rooms": ["Kitchen", "Hall", "Study", "Attic"]}
    assert {n: box.id(n) for n in ids} == ids and box.id("Attic") == attic and box.rooms["box"] == "Attic"
    book = room_book.load(box.config)
    assert book.now(second) == ids["Kitchen"] and len(book.homes) == 1
    assert box.rooms["watched"] == [ids["Study"], attic] and box.rooms["likely"] is True
    assert box.do("room_name", id=ids["Study"], name="Office").ok
    goes(box, HOME, LAMP, CAMERA)
    assert box.names() == ["Kitchen", "Hall", "Office", "Attic"]


def test_the_net_begins_with_the_choices_of_the_home(box, on):
    if not on:
        pytest.skip("the choice of lines needs lines")
    lamp = box.key("lamp")
    assert box.do("device", key=lamp, on=False).ok
    goes(box, NEW, LAMP, CAMERA, PLUG, hears=True)
    box.run(45)
    assert box.names() and box.part.watch.net == NEW and box.part.watch.now.off == {LAMP}
    assert files.read_json(files.folder(box.config) / "motion-watch.json")["nets"][NEW]["off"] == [LAMP]


def test_names_of_another_home_are_not_shown_before_somebody_has_said_so(box):
    goes(box, NEW, LAMP, CAMERA, hears=True)
    said = json.dumps(box.view("motion")["rooms"])
    assert "Kitchen" not in said.replace('"ready": ["Living room", "Kitchen"', "") and "Study" not in said
    assert not [p for p in box.view("motion")["map"]["points"] if p["room"]]
    assert places.places(box.config)[LAMP]["place"] == "Kitchen"                       # Assets says it as before


# --------------------------------------------------------------------------- a mistake is put right
def test_a_place_that_was_taken_for_the_home_gets_its_own_rooms(box):
    ids = {n: box.id(n) for n in box.names()}
    goes(box, OFFICE, DESK, PRINTER)
    box.do("room_add", name="Porch")
    assert box.do("home_same").ok and box.names()[-1] == "Porch"                       # a wrong tap
    for mac, name in ((DESK, "Kitchen"), (PRINTER, "Lab")):
        places.set_place(box.config, mac, f"{name}, On a table")
    lab, both = room_book.load(box.config).named("Lab").id, room_book.load(box.config).named("Kitchen").id
    assert both == ids["Kitchen"]
    box.run(1)
    assert box.do("room", key="box", id=lab).ok
    box.part._keep_place()
    answer = box.do("home_new")
    assert answer.ok and answer.words.startswith("This place has rooms of its own now.")
    assert sorted(box.names()) == ["Kitchen", "Lab", "Porch"] and box.id("Lab") == lab
    assert box.id("Kitchen") != ids["Kitchen"]
    assert box.rooms["box"] == "Lab" and box.room("Kitchen")["things"] == 1
    assert places.places(box.config)[DESK]["place"] == "Kitchen, On a table"
    goes(box, HOME, LAMP, CAMERA, PLUG)
    assert {n: box.id(n) for n in box.names()} == ids and box.room("Kitchen")["things"] == 2


def test_nothing_that_was_made_at_home_goes_along(box):
    """Whoever opens the plan at the other place gives the devices of the home a key there, also when the radar has
    never been on at home. That does not make them devices of that place."""
    assert box.do("room_add", name="Attic").ok
    ids = {n: box.id(n) for n in box.names()}
    goes(box, OFFICE, DESK, PRINTER)
    assert box.do("home_same").ok and box.do("plan").ok
    places.set_place(box.config, DESK, "Attic")            # nothing else stands in this room of the home
    for name in ("Porch", "Cellar"):
        assert box.do("room_add", name=name).ok
    places.set_place(box.config, PRINTER, "Porch")
    assert box.do("room_gone", id=box.id("Cellar"), sure=True).ok
    goes(box, HOME, LAMP, CAMERA, PLUG)                    # nobody has noticed it yet
    places.set_place(box.config, CAMERA, "Porch")
    porch = box.id("Porch")
    goes(box, OFFICE, DESK, PRINTER)
    assert box.do("home_new").ok
    assert sorted(box.names()) == ["Attic", "Porch"] and [r["name"] for r in box.rooms["gone"]] == ["Cellar"]
    assert box.id("Attic") != ids["Attic"] and box.id("Porch") == porch, "what was learned in a room stays where it was made"
    assert [box.room(n)["things"] for n in ("Attic", "Porch")] == [1, 1]
    goes(box, HOME, LAMP, CAMERA, PLUG)
    assert {n: box.id(n) for n in box.names() if n != "Porch"} == ids and box.rooms["gone"] == []
    assert [box.room(n)["things"] for n in ("Kitchen", "Hall", "Attic", "Porch")] == [2, 0, 0, 1]
    assert box.id("Porch") != porch, "the camera stands in a porch of the home now"


def test_what_was_deleted_by_mistake_can_be_brought_back_at_both_places(box):
    """Something of the home stands in a room that was made at the other place, and that is deleted before the two are
    told apart."""
    goes(box, OFFICE, DESK)
    assert box.do("home_same").ok and box.do("room_add", name="Porch").ok
    places.set_place(box.config, DESK, "Porch, On a shelf", 5.0)
    goes(box, HOME, LAMP, CAMERA, PLUG)
    places.set_place(box.config, CAMERA, "Porch")
    assert box.do("room_gone", id=box.id("Porch"), sure=True).ok
    assert box.do("home_new").ok                           # this time it is the home that leaves
    for router, here, device, text in ((HOME, (LAMP, CAMERA, PLUG), CAMERA, "Porch"), (OFFICE, (DESK,), DESK, "Porch, On a shelf")):
        goes(box, router, *here)
        [porch] = [r["id"] for r in box.rooms["gone"]]
        assert box.do("room_back", id=porch).words == "Porch is back." and box.room("Porch")["things"] == 1
        assert places.places(box.config)[device]["place"] == text
    assert places.places(box.config)[DESK]["at"] == 5.0, "nobody has put it anywhere since"
    assert box.names() == ["Porch"]


def test_rooms_of_the_same_names_are_two_again(box):
    """Most places have a kitchen. The one in which nothing stands comes back, too: somebody may have drawn it."""
    home = {n: box.id(n) for n in box.names()}
    goes(box, OFFICE, DESK)
    for name in ("Kitchen", "Study"):
        assert box.do("room_add", name=name).ok
    there = {n: box.id(n) for n in box.names()}
    places.set_place(box.config, DESK, "Kitchen")
    assert box.do("home_same").ok and {n: box.id(n) for n in box.names()} == home
    assert box.room("Kitchen")["things"] == 3
    assert box.do("home_new").ok and {n: box.id(n) for n in box.names()} == there
    assert [box.room(n)["things"] for n in ("Kitchen", "Study")] == [1, 0]
    goes(box, HOME, LAMP, CAMERA, PLUG)
    assert {n: box.id(n) for n in box.names()} == home and box.room("Kitchen")["things"] == 2


def test_a_wrong_tap_costs_the_place_of_the_box_at_home_nothing(box):
    """With "It is the same home" the place where the box stands comes along behind the other router."""
    study = box.id("Study")
    box.part._stands_so(box.part.run) if box.part.run else box.part.stand.stood.update({LAMP: -52})
    box.part.stand.walk = "w1a2b3c"                        # as if somebody had walked through the rooms
    assert box.part._keep_stand()
    goes(box, OFFICE, DESK)
    assert box.do("home_same").ok and box.rooms["box"] == "Study"
    assert box.do("home_new").ok and box.names() == [] and box.rooms["box"] == "" and box.part.stand.walk == ""
    goes(box, HOME, LAMP, CAMERA, PLUG)                    # where the box stands there the strengths say, or its owner
    [place] = [x for x in box.part.stands.list if x.walk]
    assert (place.net, place.in_, place.walk) == (HOME, study, "w1a2b3c")


def test_the_plans_go_where_their_rooms_go(box):
    plan = lambda: {k: tuple(v) for k, v in box.do("plan").data["rooms"].items()} if not box.do("plan").data["guess"] else {}
    home = {box.id("Kitchen"): ["f1", 0, 0, 4, 4], box.id("Hall"): ["f1", 4, 0, 4, 4], box.id("Study"): ["f1", 0, 4, 4, 4]}
    assert box.do("plan_put", rev=0, floors=[["f1", "Ground floor"]], rooms=home).ok
    goes(box, OFFICE, DESK)
    for name in ("Lab", "Desk"):
        box.do("room_add", name=name)
    office = {box.id("Lab"): ["f1", 0, 0, 4, 4], box.id("Desk"): ["f1", 0, 4, 4, 4]}
    assert box.do("plan_put", rev=0, floors=[["f1", "Office"]], rooms=office).ok
    said = box.do("home_same")                             # a wrong tap: the plan of the home counts, and that is said
    assert said.ok and "plan" in said.words and "are back" not in said.words
    assert plan() == {k: tuple(v) for k, v in home.items()}
    assert box.do("home_new").ok and plan() == {k: tuple(v) for k, v in office.items()}
    goes(box, HOME, LAMP, CAMERA, PLUG)
    assert plan() == {k: tuple(v) for k, v in home.items()}


def test_the_only_network_of_a_home_has_rooms_of_its_own_already(box):
    before = room_book.load(box.config)
    answer = box.do("home_new")
    assert answer.ok and answer.words == "This place has rooms of its own already."
    assert box.names() == ["Kitchen", "Hall", "Study"] and room_book.load(box.config).rooms == before.rooms


# --------------------------------------------------------------------------- too many
def test_the_home_used_longest_ago_can_be_forgotten_for_good(box):
    goes(box, OFFICE, DESK)
    box.do("home_new")
    assert box.do("room_add", name="Lab").ok
    answer = box.do("home_gone")
    ask = "Forget the place used longest ago? It has 3 rooms: Kitchen, Hall and Study. This cannot be taken back."
    assert not answer.ok and answer.data == {"ask": ask, "home": room_book.load(box.config).homes[0].id}
    outpost_book.add(box.config, key_of(1), "Hall", mac="00:00:5E:00:53:71", network=HOME)
    box.part.extra.changed()
    assert outpost_book.load(box.config).ear("b").room_id == next(
        r.id for r in room_book.load(box.config).rooms if r.name == "Hall")
    refused = box.do("home_gone", sure=True)
    assert not refused.ok and refused.words == "An extra ear belongs to that place, in Hall. Forget the ear first."
    box.do("ears_forget", letter="b")
    assert box.do("home_gone", sure=True).words == "That place is forgotten." and box.names() == ["Lab"]
    box.restart_engine()
    box.run(12)
    goes(box, HOME, LAMP, CAMERA, PLUG)
    box.run(12)
    assert box.names() == [] and [r.name for r in room_book.load(box.config).rooms] == ["Lab"]
    assert places.places(box.config) == {}


def test_a_second_tap_or_another_page_never_forgets_a_second_home(box):
    for n in range(3):
        room_book.enter(box.config, f"02:00:00:00:98:{n:02X}")
        room_book.add(box.config, f"Lab {n}")
    goes(box, OFFICE, DESK)
    asked = box.do("home_gone").data["home"]
    for _page in range(2):
        assert box.do("home_gone", sure=True, home=asked).words == "That place is forgotten."
    left = [h.id for h in room_book.load(box.config).homes]
    assert asked not in left and len(left) == 3
    # The home that was named was used meanwhile, so another one is the oldest: he is asked anew, with its rooms.
    answer = box.do("home_gone", sure=True, home=left[-1])
    assert not answer.ok and answer.data["home"] == left[0] and room_book.load(box.config).shown(left[0])[0].name in answer.words
    assert [h.id for h in room_book.load(box.config).homes] == left


def test_twenty_four_homes_are_the_most(box):
    for n in range(23):
        net = f"02:00:00:00:98:{n:02X}"
        room_book.enter(box.config, net)
        room_book.add(box.config, f"Lab {n}")
    goes(box, OFFICE, DESK)
    for verb, args in (("room_add", {"name": "Shed"}), ("home_new", {}), ("room", {"key": "box", "room": "Shed"})):
        answer = box.do(verb, **args)
        assert (answer.ok, answer.data) == (False, {"full": True}) and answer.words.startswith("24 places are the most.")
    assert box.do("home_gone", sure=True).ok and box.do("room_add", name="Shed").ok
    assert len(room_book.load(box.config).homes) == 24


def test_nonsense_is_refused(box):
    goes(box, OFFICE, DESK)
    for args in ({"home": 7}, {"home": "h999999"}, {"home": ""}, {"home": ["h1"]}):
        assert not box.do("home_same", **args).ok
    assert box.names() == []


def test_a_full_card_changes_no_home(box, monkeypatch):
    goes(box, OFFICE, DESK)
    before = room_book.load(box.config)
    monkeypatch.setattr(files, "write_json", lambda path, *a, durable=False: (_ for _ in ()).throw(OSError("full")))
    for verb, args in (("home_same", {}), ("home_new", {}), ("home_gone", {"sure": True})):
        answer = box.do(verb, **args)
        assert not answer.ok and "could not be saved" in answer.words, verb
    assert room_book.load(box.config) == before and box.part.kept.watched(before.homes[0].id) == Watched()
