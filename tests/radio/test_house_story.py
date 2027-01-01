# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One story of a home, step by step, and after each step: **is everything still there that its owner has said and made?**
The rows of the promise are those of ``simhouse.Mind``, its columns are what happens in the story: the board restarts, the
radar is switched off and on, the program ends, the power goes, the box is carried away and comes back, it is in
another network, it gets a new router, somebody looks round and begins anew.

Then once more with the power going: **after every single write** of the whole story a box begins with the card as it was at
that moment. It may know the last thing that he did or not know it yet, but nothing else may be missing."""
from __future__ import annotations

import json
from typing import Callable, Dict, List, Tuple

import pytest

from core import device_names
from core.radio import outpost_book, places, room_book
from core.radio.motion_stands import FILE as STANDS
from tests.radio.house_fields import faults, rules
from tests.radio.simear import key_of
from tests.radio.simhouse import CABLE, EAR, EAR_MAC, HIGH, HOME_2, MOVED, OFFICE, Card, Flat, House, Spot, World
from tests.radio.simstands import HOME, LATE, MINUTE, SOON, quick

ODD = "<b>مخزن & \"Co\"</b>"


# --------------------------------------------------------------------------- what happens, one after the other
def makes_rooms(h: House) -> None:
    """The radar is off, and nobody has ever been here."""
    h.makes("Kitchen", "Lab", "Hall", "Attic", ODD)
    for n, room in enumerate(("Kitchen", "Lab", "Hall", "Kitchen", "Lab")):
        h.puts(n, room)
    h.puts("box", "Hall").calls(0, "Kettle").calls(3, "Lamp \"<3>\"")


def draws_a_plan(h: House) -> None:
    h.draws({"Kitchen": ["f1", 0, 0, 6, 5], "Lab": ["f1", 6, 0, 6, 5], "Hall": ["f1", 0, 5, 7, 3], ODD: ["f1", 7, 5, 4, 3],
             "Attic": ["f2", 0, 0, 7, 6]}, floors=[["f1", "Ground floor"], ["f2", "Upstairs"]])
    h.draws({}, {0: ["Kitchen", .1, .2], 2: ["Hall", .9, .5], "box": ["Hall", .5, .5]})


def switches_it_on(h: House) -> None:
    """The box finds out by itself that the router has two radios."""
    h.switches(True)
    h.mind.one = [[CABLE, HIGH]]
    h.puts(CABLE, "Hall")


def walks_through_it(h: House) -> None:
    assert h.question["id"] == "walk"
    h.walks()


def somebody_moves(h: House) -> None:
    """A room is lit, and nothing of it changes what he has said."""
    assert h.is_named("Kitchen") and h.is_named("Lab")


def teaches_it(h: House) -> None:
    """Which lines count comes first: what was tested with others says nothing of these."""
    h.does("device", key=h.key(5), on=False)
    h.mind.out[HOME] = ["5"]
    h.learned().does("more", key=h.key(1), on=True)
    h.mind.more[HOME] = ["1"]
    h.learned().run(1).puts_away("look").learns()


def the_board_restarts(h: House) -> None:
    h.lab.board.restart()
    h.run(5)


def off_and_on(h: House) -> None:
    h.does("off")
    h.run(2)
    assert h.wrong() == [], "and while it is off it is all there, too"
    h.switches(True)


def the_program_restarts(h: House) -> None:
    h.restart().until(lambda: h.view["rooms"]["proof"])


def the_power_goes(h: House) -> None:
    h.restart(power=True).until(lambda: h.view["rooms"]["proof"])


def looks_round(h: House) -> None:
    h.learns()


def begins_anew(h: House) -> None:
    h.does("anew")
    h.run(MINUTE)


def carried_away(h: House) -> None:
    """What the box knows of its old place rests, and the new one knows nothing."""
    h.old = h.mind.spot
    h.leaves("Kitchen").stands_at(Spot())
    assert h.question["id"] == "moved"


def says_where_it_is(h: House) -> None:
    h.does("answer", id="moved", yes=True)
    h.run(1).puts("box", "Kitchen").run(MINUTE + SOON)


def and_back(h: House) -> None:
    h.to("Study").finds(h.old)


def a_third_place(h: House) -> None:
    """He says it himself, and then carries it."""
    h.old = h.mind.spot
    h.does("box_room", id=h.id("Attic"), carried=True)
    h.stands_at(Spot(h.id("Attic"))).run(MINUTE).to("Attic").run(MOVED + SOON)


def another_network(h: House) -> None:
    """The radar stays on while he travels."""
    h.old = h.mind.spot
    h.travels(OFFICE).is_behind(OFFICE).run(75)
    assert h.question["id"] == "home"
    h.does("answer", id="home", yes=False)
    h.makes("Desk", "Kitchen").puts("box", "Desk").draws({"Desk": ["f1", 0, 0, 5, 5], "Kitchen": ["f1", 5, 0, 5, 5]})


def home_again(h: House) -> None:
    h.office = h.mind.spot
    h.travels(HOME).is_behind(HOME).finds(h.old)


def a_new_router(h: House) -> None:
    """Nobody has carried the box. The lamps come back one after the other, and then the box knows where it is."""
    h.travels(HOME_2).is_behind(HOME_2)
    h.until(lambda: room_book.load(h.lab.config).home_of(HOME_2), 90)
    h.mind.of[HOME_2] = h.mind.of[HOME]
    for table in (h.mind.out, h.mind.more):
        table[HOME_2] = list(table[HOME])
    h.learned().stands_at(h.old)
    h.until(lambda: h.view["rooms"]["proof"])


def the_old_router_again(h: House) -> None:
    h.travels(HOME).is_behind(HOME, h.old)
    h.until(lambda: h.view["rooms"]["proof"]).run(MINUTE)


def the_program_ends_during_a_walk(h: House) -> None:
    """What he has walked so far waits, and goes on; it is added to the walk of before."""
    h.begins_walk().visits("Kitchen", "Lab", "Hall")
    h.restart().until(lambda: (h.view["rooms"]["draft"] or {}).get("on"))


def the_walk_goes_on(h: House) -> None:
    assert h.question["id"] == "draft"
    h.does("answer", id="draft", yes=True)
    h.visits("Hall", "Kitchen", "Lab", "Hall").ends_walk()
    assert h.mind.spot.walk[1] > 12, "both walks count"


def the_program_ends_while_he_draws(h: House) -> None:
    h.draws({"Kitchen": ["f1", 0, 0, 7, 5]}).draws({}, {3: ["Kitchen", .5, .9]})
    h.restart().until(lambda: h.view["rooms"]["proof"])
    assert h.ask("plan").data["back"], "and he can go back to what was there before"


def off_restarted_and_another_room(h: House) -> None:
    """The room was wrong; nobody has carried the box."""
    h.does("off")
    h.restart(power=True).puts("box", "Lab").run(3)
    assert h.wrong() == []
    h.puts("box", "Hall").switches(True)


def the_router_is_taken_apart(h: House) -> None:
    """Both stay in the room that he has given the router, and the box does not put them together again."""
    h.does("one_apart", key=h.key(CABLE))
    h.mind.one = []
    h.learned().run(15)


def two_lamps_are_one(h: House) -> None:
    h.does("one", keys=[h.key(0), h.key(1)], room=h.id("Kitchen"))
    h.mind.one = [["0", "1"]]
    h.mind.flat.stands.update({"0": h.id("Kitchen"), "1": ""})
    h.learned().run(2).until(lambda: h.view["rooms"]["proof"])


def and_two_again(h: House) -> None:
    h.does("one_apart", key=h.key(0))
    h.mind.one = []
    h.mind.flat.stands["1"] = h.id("Lab")
    h.learned().run(2)


def one_device_in_a_third_room(h: House) -> None:
    """They stand in two rooms, so he has to say which one counts; and then he takes all of it back."""
    keys, stands = [h.key(0), h.key(4)], dict(h.mind.flat.stands)
    assert h.ask("one", keys=keys).data["ask"] == "rooms"
    n = h.does("one", keys=keys, room=h.id("Hall")).data["n"]
    h.mind.one = [["0", "4"]]
    stands["0"], stands["4"], h.mind.flat.stands = h.id("Hall"), "", stands | {"0": h.id("Hall"), "4": ""}
    h.learned().run(1)
    assert h.wrong("walk") == []
    h.does("one_undo", n=n)
    h.mind.one = []
    h.mind.flat.stands.update({"0": h.id("Kitchen"), "4": h.id("Lab")})
    h.learned().run(2).until(lambda: h.view["rooms"]["proof"])


def he_writes_on_another_page(h: House) -> None:
    """Assets and "Find it" write the same files, beside the radar."""
    config = h.lab.config
    places.set_place(config, h.entry("5"), "Hall, On a shelf")
    h.mind.flat.stands["5"] = h.id("Hall")
    h.learned()
    device_names.save(config, h.entry("5"), "Night lamp")
    h.mind.flat.names["5"] = "Night lamp"
    h.learned().run(3).until(lambda: h.view["rooms"]["proof"])


def an_extra_ear(h: House) -> None:
    outpost_book.add(h.lab.config, key_of(1), "Lab", mac=EAR_MAC, network=HOME)
    h.mind.flat.stands[EAR] = h.id("Lab")
    h.learned().run(1)
    assert h.part.extra.letter_of(h.entry(EAR)) == "b", "it is known at once, whoever has set it up"
    h.puts(EAR, "Kitchen").run(2).until(lambda: h.view["rooms"]["proof"])


def a_wrong_tap(h: House) -> None:
    """In the office he says that it is his home, and then that it is another place. Both have a kitchen and a plan."""
    h.old, mind = h.mind.spot, h.mind
    h.travels(OFFICE).is_behind(OFFICE)
    h.until(lambda: (h.question or {}).get("id") == "same")
    h.does("answer", id="same", yes=True)
    h.stands_at(h.office)
    home, office = mind.of[HOME], mind.of[OFFICE]
    desk, kitchen, flat = h.id("Desk"), h.id("Kitchen"), mind.flats[home]
    h.does("home_same")
    mind.of[OFFICE] = home
    mind.flats[home] = Flat({**flat.rooms, desk: "Desk"}, {**flat.gone, kitchen: h.ids[home, "Kitchen"]}, flat.stands, flat.names,
                            flat.plan, flat.watched, flat.likely, {**flat.called, **mind.flats[office].called})
    mind.out[OFFICE], mind.more[OFFICE] = list(mind.out[HOME]), list(mind.more[HOME])
    h.learned().run(2)
    assert h.wrong() == []
    h.does("home_new")
    mind.of[OFFICE], mind.flats[home] = office, flat
    h.learned().run(2)
    assert h.wrong() == []
    h.travels(HOME).is_behind(HOME).finds(h.old)


def the_office_is_forgotten(h: House) -> None:
    h.does("home_gone", sure=True)
    del h.mind.flats[h.mind.of.pop(OFFICE)]


def watches_a_room(h: House) -> None:
    h.watches("Kitchen", likely=True)
    assert h.is_named("Kitchen")


def rooms_change(h: House) -> None:
    h.room_is_called("Kitchen", "Galley").room_goes(ODD, into="Hall").room_goes("Attic")


def what_was_deleted_is_back(h: House) -> None:
    for name in ("Attic", ODD):
        h.room_comes_back(h.id(name))


def the_ear_goes(h: House) -> None:
    """Its room stays, and so does all that the walk knows of it."""
    assert h.ask("ears_forget", letter="b").ok
    del h.mind.flat.stands[EAR]
    h.learned().run(2).until(lambda: h.view["rooms"]["proof"])


def saves_a_record(h: House) -> None:
    now = h.lab.time
    h.does("record_flush")
    h.does("record_save", **{"from": now - 120, "to": now, "name": "An evening"})
    h.run(4).mind.records.append("An evening")
    h.learned()


STORY: Tuple[Tuple[str, Callable[[House], None]], ...] = (
    ("rooms", makes_rooms), ("a plan", draws_a_plan), ("switched on", switches_it_on), ("a walk", walks_through_it),
    ("somebody moves", somebody_moves), ("taught", teaches_it), ("the board restarts", the_board_restarts),
    ("off and on", off_and_on), ("the program restarts", the_program_restarts), ("the power goes", the_power_goes),
    ("look round", looks_round), ("begin anew", begins_anew), ("carried away", carried_away),
    ("he says where it is", says_where_it_is), ("and back", and_back), ("a third place", a_third_place),
    ("back from there", and_back), ("another network", another_network), ("home again", home_again),
    ("a new router", a_new_router), ("the old router again", the_old_router_again),
    ("the program ends during a walk", the_program_ends_during_a_walk), ("the walk goes on", the_walk_goes_on),
    ("the program ends while he draws", the_program_ends_while_he_draws),
    ("off, restarted, another room", off_restarted_and_another_room),
    ("the router is taken apart", the_router_is_taken_apart), ("two lamps are one", two_lamps_are_one),
    ("and two again", and_two_again), ("one device in a third room, and undone", one_device_in_a_third_room),
    ("written on another page", he_writes_on_another_page), ("an extra ear", an_extra_ear), ("a wrong tap", a_wrong_tap),
    ("the office is forgotten", the_office_is_forgotten), ("a room is watched", watches_a_room),
    ("rooms change", rooms_change), ("what was deleted is back", what_was_deleted_is_back),
    ("the ear goes", the_ear_goes), ("a record", saves_a_record))


# --------------------------------------------------------------------------- looked at
def form(house: House) -> List[str]:
    """What does not fit the table of fields, or does not agree; also an address anywhere."""
    view, plan = (json.loads(json.dumps(x)) for x in (house.view, house.ask("plan").data))
    pulse = json.loads(json.dumps(house.lab.watch("motion", 1)[-1])) if house.part.run else None
    return faults(view) + rules(view, plan, pulse)


@pytest.fixture(scope="module")
def told(tmp_path_factory):
    """The whole story, once: the card after each write, and what was wrong after each step."""
    with pytest.MonkeyPatch.context() as patch:
        quick(patch)
        root, wrong = tmp_path_factory.mktemp("story"), {}
        house = House(root / "home")
        card = house.card_ = Card(house, root / "cuts", patch)
        for card.step, step in STORY:
            step(house)
            house.run(1)
            card.step_is_over()
            wrong[card.step] = house.wrong() + form(house)
        house.lab.engine.close()
        house.card_ = None
        yield card, wrong


@pytest.mark.parametrize("step", [name for name, _ in STORY])
def test_all_that_he_has_said_and_made_is_there_after_each_step(told, step):
    assert told[1][step] == []


PARTS = 8


@pytest.mark.parametrize("part", range(PARTS))
def test_after_a_power_cut_nothing_is_missing_whichever_write_was_the_last(told, part):
    """Every second time the clock has gone back by an hour, and nobody has set it yet."""
    card, _ = told
    found = {}
    for cut in card.cuts[part::PARTS]:
        box = House.after(cut) if (cut.n // PARTS + part) % 2 else House.after(cut, -3600.0, False)
        lost = card.lost(cut, box.says()) + form(box)
        box.lab.engine.close()
        if lost:
            found[f"{cut.n}, in '{cut.step}', after {cut.after}"] = lost
    assert found == {}


def test_switched_off_in_the_office_and_on_at_home(told):
    """On the way it had no power at all. It finds its place by itself, and then all is there but for one question."""
    card, _ = told
    was = card.minds[card.ends["back from there"]]
    there = [cut for cut in card.cuts if cut.step == "another network"]
    for cut in (there[3], there[len(there) // 2], there[-1]):
        box = House(cut.again(), World(HOME, "Study", cut.world.at + 7200))
        assert [r["id"] for r in box.view["rooms"]["list"]] == [id_ for id_, _ in was["rooms"]] and box.says()["plan"]
        box.until(lambda: box.stand.walk).run(1)
        if box.stand.faces:
            assert box.question["id"] == "faces" and box.does("answer", id="faces", yes=True)
        box.until(lambda: box.view["rooms"]["proof"])
        assert {row: (x, was[row]) for row, x in box.says().items() if x != was[row]} == {}, cut
        box.lab.engine.close()


def test_switched_off_at_home_and_on_in_the_office(told):
    card, _ = told
    cut = [cut for cut in card.cuts if cut.step == "a walk"][-1]
    box = House(cut.again(), World(OFFICE, "Study", cut.world.at + 7200)).run(60)
    said = box.says()
    assert said["rooms"] == [] and said["in rooms"] == {} and said["plan"] is None and said["walk"] is None
    assert said["room of the box"] == "" and box.question["id"] == "home"
    assert "Kitchen" not in json.dumps([box.view["rooms"]["list"], box.view["rooms"]["gone"], box.question], ensure_ascii=False)


def test_the_story_writes_every_file_that_lasts_and_each_one_is_on_the_card_at_once(told):
    """"Synced" is what makes a write outlast a power cut; the copies above take that for granted."""
    card, _ = told
    written = {cut.after.split()[-1] for cut in card.cuts}
    names = {"device_names", "device_bonds", *(f"radio/{x}" for x in (
        "rooms", "rooms.last", "places", "outposts", "motion-place", "motion-stands", "motion-watch", "motion-more",
        "motion-teach", "motion-on", "floor-plan", "floor-plan.last", "walks/draft"))}
    assert {f"state/{x}.json" for x in names} <= written
    assert any(x.startswith("state/radio/walks/w") for x in written) and any("/saved/" in x for x in written)
    assert card.unsynced == [] and len(card.cuts) > 200
