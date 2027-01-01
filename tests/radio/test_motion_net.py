# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""In which network the box is, with the radar on and off: its place there, its home and its rooms follow. And the first
start with a list of rooms, by the whole radar. Simulated board, invented places."""
import json
from dataclasses import replace

import pytest

from core.radio import files, places, room_book
from core.radio.motion_do_plan import PlanOrders
from core.radio.motion_place import PLACE
from core.radio.motion_run import ROUTER_S
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab, sim

HOME, OFFICE = sim.ROUTER, "02:00:00:00:99:01"
LAMP, CAMERA = sim.LAMP.lower(), sim.CAMERA.lower()


@pytest.fixture
def make(tmp_path, monkeypatch):
    """The box starts in a network that is known only after ``knows`` seconds; None: never."""
    entered = []
    monkeypatch.setattr(PlanOrders, "_enter_plan", lambda self, run, net: entered.append((run is not None, net)))

    def make(router=HOME, **before) -> Lab:
        for name, value in before.items():
            write(tmp_path, name.replace("_", "-"), value)
        lab = Lab(tmp_path, MotionPart, addition=True)
        lab.board._listen = lambda passed: None
        lab.entered = entered
        return at(lab, router)
    return make


def write(root, name, value):
    files.write_json(files.folder(type("Config", (), {"root": root})) / f"{name}.json", value, durable=True)


def card(lab, name):
    return files.read_json(files.folder(lab.config) / f"{name}.json")


def at(lab, router):
    """The box is behind this router now; "" for none."""
    lab.home = replace(lab.home, router=("192.0.2.1", router) if router else ("", ""))
    lab.engine._due["facts"] = 0
    return lab


def part(lab):
    return lab.engine.parts["motion"]


def shown(lab):
    return [r.name for r in room_book.load(lab.config).shown()]


def points(lab):
    return {p["name"]: p for p in lab.view("motion")["map"]["points"]}


# --------------------------------------------------------------------------- the network is followed
def test_place_and_home_are_entered_also_while_the_radar_is_off(make):
    lab = make().run(2)
    assert part(lab).run is None and part(lab).places.net == HOME == room_book.load(lab.config).net
    assert lab.entered == [(False, HOME)] and not files.folder(lab.config).joinpath(f"{PLACE}.json").exists()
    room_book.add(lab.config, "Study")
    at(lab, OFFICE).run(2)
    assert part(lab).places.net == OFFICE and shown(lab) == [] and lab.entered[-1] == (False, OFFICE)
    at(lab, HOME).run(2)
    assert shown(lab) == ["Study"] and len(lab.entered) == 3
    assert lab.ask("motion", "on").ok and lab.run(3) and len(lab.entered) == 3     # it is entered already
    at(lab, OFFICE).run(2)
    assert lab.entered[-1] == (True, OFFICE) and part(lab).run is not None


def test_a_network_that_changes_while_it_runs_changes_the_choice_and_the_record_too(make):
    lab = make().run(2)
    lab.ask("motion", "on")
    lab.run(12)
    lab.ask("motion", "watch", rings=[1])
    at(lab, OFFICE).run(3)
    assert part(lab).watch.net == OFFICE and part(lab).watch.now.every
    lab.ask("motion", "off")
    lines = [json.loads(x) for p in sorted(files.folder(lab.config).glob("radar/day-*")) for x in p.read_text().splitlines()]
    assert [x["net"] for x in lines if x["k"] == "on"] == [HOME, OFFICE]


def test_each_network_keeps_its_own_keys_when_the_box_goes_to_and_fro_with_the_radar_on(make):
    """Two routers in one flat. "d1" is somebody else behind each of them, and all are heard all the time. Whoever brought
    the key of the other network along would share it with a second device, and what is written down by the keys (who
    stands beside whom, the days on the card) would be said of the wrong one."""
    keys = {HOME: {LAMP: "d1", CAMERA: "d2"}, OFFICE: {CAMERA: "d1", LAMP: "d2"}}
    lab = make(motion_place={"nets": {net: {"keys": of} for net, of in keys.items()}}).run(2)
    assert lab.ask("motion", "on").ok
    for router in (HOME, OFFICE, HOME, OFFICE):
        at(lab, router).run(14)
        run, table = part(lab).run, part(lab).place.keys
        assert {x.ident: x.key for x in run.lines.all.values() if x.ident in (LAMP, CAMERA)} == keys[router]
        assert keys[router].items() <= table.items() and len(set(table.values())) == len(table)


def test_the_power_goes_between_the_two_files_when_the_box_is_back(make):
    """The place where it stands is written first, and then the networks: they still say that it is in the office."""
    place = {"id": "s000001", "net": HOME, "room": "", "in": "", "stood": {}, "walk": "w1a2b3c", "angles": {LAMP: 90.0}, "looked": True}
    lab = make(motion_stands={"v": 1, "now": {HOME: "s000001"}, "list": [place]},
               motion_place={"nets": {HOME: {"stand": "s000001"}, OFFICE: {"keys": {}}}}).run(2)
    assert part(lab).stand.id == "s000001" and not part(lab).stand.faces and part(lab).stand.directions.angles == {LAMP: 90.0}


def test_without_a_router_for_a_minute_the_network_used_last_counts(make):
    lab = make().run(2)
    room_book.add(lab.config, "Study")
    at(lab, "")
    lab.run(ROUTER_S + 5)
    assert part(lab).places.net == HOME                    # it is still the same one
    lab.restart_engine()
    lab.run(ROUTER_S - 5)
    assert part(lab).places.net == "" and lab.entered == [(False, HOME)]
    lab.run(10)
    assert part(lab).places.net == HOME and shown(lab) == ["Study"] and lab.entered[-1] == (False, HOME)
    at(lab, OFFICE).run(2)
    assert part(lab).places.net == OFFICE


def test_a_box_that_was_in_no_network_yet_waits_for_one(make):
    lab = make("")
    lab.run(ROUTER_S + 20)
    assert part(lab).places.net == "" and lab.entered == [] and not room_book.path(lab.config).exists()


def test_what_belongs_to_a_place_is_not_said_to_be_kept_before_the_network_is_known(make):
    lab = make("").run(2)
    assert lab.ask("motion", "on").ok
    lab.run(12)
    lamp = points(lab)["lamp"]["key"]
    for verb, args in (("room", {"key": "box", "room": "Study"}), ("room", {"key": lamp, "room": "Study"}),
                       ("put", {"key": lamp, "x": .5, "y": .5}), ("more", {"key": lamp, "on": True})):
        said = lab.ask("motion", verb, **args)
        assert (said.ok, said.words) == (False, "The box is still looking for its network. Try again in a minute."), verb
    assert places.places(lab.config) == {} and part(lab).place.room == ""
    light = points(lab)["Light 1"]["key"]                  # that is for this run only, wherever the box is
    assert lab.ask("motion", "put", key=light, x=.5, y=.5).ok
    lab.run(1)
    assert points(lab)["Light 1"]["known"]
    at(lab, HOME).run(2)
    for verb, args in (("room", {"key": "box", "room": "Study"}), ("room", {"key": lamp, "room": "Study"}),
                       ("put", {"key": lamp, "x": .5, "y": .5})):
        assert lab.ask("motion", verb, **args).ok
    study = room_book.load(lab.config).named("Study").id
    assert card(lab, PLACE)["nets"][HOME]["room"] == "Study" and card(lab, PLACE)["nets"][HOME]["in"] == study
    assert places.rooms(lab.config)[LAMP] == (study, "Study")
    assert part(lab).things.written(LAMP) == study == part(lab).place.room_id


def test_an_order_says_so_when_the_card_is_full(make, monkeypatch):
    lab = make().run(2)
    lab.ask("motion", "on")
    lab.run(12)
    lamp = points(lab)["lamp"]["key"]
    room_book.add(lab.config, "Study")
    monkeypatch.setattr(files, "write_json", lambda path, *a, durable=False: (_ for _ in ()).throw(OSError("full"))
                        if durable else None)
    for verb, args in (("room", {"key": "box", "room": "Study"}), ("room", {"key": "box", "room": "Attic"}),
                       ("room", {"key": lamp, "room": "Study"}), ("put", {"key": lamp, "x": .5, "y": .5}),
                       ("more", {"key": lamp, "on": True})):
        said = lab.ask("motion", verb, **args)
        assert not said.ok and "could not be saved" in said.words, verb
    assert part(lab)._keep_place() is False and part(lab).place.room == "" and not part(lab).place.directions.hand


def test_a_network_that_could_not_be_written_is_tried_again(make, monkeypatch):
    lab = make()
    real, full = files.write_json, []
    monkeypatch.setattr(files, "write_json", lambda path, value, durable=False: (_ for _ in ()).throw(OSError("full"))
                        if durable and not full else real(path, value, durable=durable))
    lab.run(5)
    assert part(lab).places.net == HOME and room_book.load(lab.config).net == ""
    full.append("no longer")
    lab.run(12)
    assert room_book.load(lab.config).net == HOME


def test_a_trip_with_the_radar_off_costs_two_taps_and_nothing_else(make):
    """The box was carried, and while the radar is off nothing can tell where it stands now. So the owner is asked."""
    lab = make().run(2)
    lab.ask("motion", "on")
    lab.run(12)
    lamp = points(lab)["lamp"]["key"]
    assert lab.ask("motion", "room", key="box", room="Study").ok and lab.ask("motion", "put", key=lamp, x=.5, y=.5).ok
    lab.ask("motion", "off")
    at(lab, OFFICE).run(5)
    lab.restart_engine()
    lab.run(35)                                            # the board says every half minute what it has
    at(lab, HOME).run(2)
    assert part(lab).place.room == "" and not part(lab).place.directions.any
    for asked in ("same", "faces"):
        assert lab.view("motion")["question"]["id"] == asked and lab.ask("motion", "answer", id=asked, yes=True).ok
        lab.run(1)
    assert part(lab).place.room == "Study" and part(lab).place.directions.hand[LAMP] == (.5, .5)
    assert lab.ask("motion", "on").ok
    lab.run(12)
    assert part(lab).place.room == "Study" and part(lab).place.directions.hand[LAMP] == (.5, .5)
    assert points(lab)["lamp"]["key"] == lamp


def test_who_asks_is_answered_by_what_stands_there_now(make):
    """While it is off and nobody looks the files are only looked at now and then."""
    lab = make().run(12)
    things = part(lab).things
    places.set_place(lab.config, LAMP, "Kitchen")
    lab.run(2)
    assert things.word(LAMP) == ""
    lab.ask("motion", "answer", id="nothing", yes=True)
    assert things.word(LAMP) == "Kitchen"
    places.set_place(lab.config, LAMP, "Hall")
    lab.watch("motion", 2)                                 # somebody has the page open
    assert things.word(LAMP) == "Hall"


# --------------------------------------------------------------------------- the first start, by the whole radar
def before(**heard):
    return {"places": {LAMP: {"place": "Kitchen, On a shelf", "at": 1.0}, CAMERA: {"place": "Hall", "at": 2.0}},
            "motion_place": {"nets": {
                OFFICE: {"keys": {CAMERA: "d9"}, "room": "Lab"},
                HOME: {"keys": {LAMP: "d4"}, "room": "Study", "north": None, "stood": {}, **heard}}}}


@pytest.mark.parametrize("on", [True, False], ids=["radar on", "radar off"])
def test_the_first_start_shows_the_words_of_before(make, on):
    lab = make(**before(), motion_on={"on": on, "tries": 0}).run(3)
    assert (part(lab).run is not None) is on
    if not on:
        assert lab.ask("motion", "on").ok
    lab.run(12)
    now = points(lab)
    # The camera was met behind the other router: its room is one of the office, and here it stands in none.
    assert (now["lamp"]["room"], now["camera"]["room"], now["Router"]["room"]) == ("Kitchen", "", "")
    assert now["lamp"]["key"] == "d4" and lab.view("motion")["rooms"]["box"] == "Study"
    book = room_book.load(lab.config)
    assert {r.name for r in book.shown()} == {"Kitchen", "Study"}
    assert {r.name for r in book.shown(book.home_of(OFFICE).id)} == {"Hall", "Lab"}     # the camera was met there last
    assert part(lab).things.written(LAMP) == book.named("Kitchen").id and part(lab).place.room_id == book.named("Study").id
    kept = {p.name: p.read_bytes() for p in files.folder(lab.config).glob("*.json") if p.name in ("rooms.json", "places.json")}
    lab.restart_engine()
    lab.run(5)
    assert kept == {n: files.folder(lab.config).joinpath(n).read_bytes() for n in kept}


def test_who_was_never_met_by_the_radar_belongs_to_the_home_where_a_scan_has_found_him(make):
    lab = make(places={LAMP: {"place": "Kitchen", "at": 1.0}, "00:00:5e:00:53:77": {"place": "Shed", "at": 2.0}}).run(3)
    assert shown(lab) == ["Kitchen"] and set(places.without_id(lab.config)) == {"00:00:5e:00:53:77"}


def test_an_unknown_network_gets_no_home_by_that_while_another_one_is_known(make):
    """It may be the known home behind a new router. That has to be found out first, or the owner says so."""
    lab = make("02:00:00:00:77:01", places={LAMP: {"place": "Kitchen", "at": 1.0}},
               motion_place={"nets": {HOME: {"keys": {}, "room": "Study"}}}).run(15)
    assert shown(lab) == [] and set(places.without_id(lab.config)) == {LAMP}
    assert places.places(lab.config)[LAMP]["place"] == "Kitchen"
    room_book.home_for(lab.config, own=True)               # "Another place"
    lab.run(12)
    assert shown(lab) == ["Kitchen"] and places.without_id(lab.config) == {}


def test_nothing_private_is_in_the_view(make):
    lab = make(**before()).run(3)
    lab.ask("motion", "on")
    lab.run(12)
    said = json.dumps([lab.view("motion"), lab.watch("motion", 3)[-1]]).upper()
    for mac in (*lab.air.radios, HOME, OFFICE):
        assert mac not in said and mac.replace(":", "") not in said


# --------------------------------------------------------------------------- the time of day
def test_when_the_time_of_day_is_right(make, tmp_path):
    lab = make()
    box = part(lab).box
    assert box.clock_ok()
    lab.engine.clock_set = tmp_path / "synchronized"
    assert box.clock_ok()                                  # once right, always right
    lab.restart_engine()
    lab.engine.clock_set = tmp_path / "synchronized"
    lab.run(5)
    assert not part(lab).box.clock_ok()
    lab.set_clock(5 * 3600)                                # the network has set it
    lab.run(1)
    assert part(lab).box.clock_ok()
    lab.restart_engine()
    lab.engine.clock_set = tmp_path / "synchronized"
    lab.run(598, 2)
    assert not part(lab).box.clock_ok()
    lab.run(4)
    assert part(lab).box.clock_ok()                        # nobody will set it any more
