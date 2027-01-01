# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The real movement radar against the table of fields by which its page was built (``house_fields.py``): whatever the box
says of rooms, of the plan, of the walk and of its questions is there, in its form, and the fields agree with each other.

In an invented home somebody lives a story: he makes rooms, draws a plan with two floors, walks through his rooms, watches
one of them, makes two entries one device, sets up an extra ear, deletes a room, carries the box into another network.
After every step the view, the pulse, the plan and the last ten minutes are held against the table, and so is every
answer of an order. Another flat has the real signal chain and somebody who walks about in waves made by physics."""
from __future__ import annotations

import json
from typing import Dict, List, Set

import pytest

from core.radio import motion_book, outpost_book
from dashboard import radar_record
from tests.radio.house_fields import ADDRESS, HOUR, LOG, ORDERS, PAST, PLAN, PULSE, RECORD, faults, rules
from tests.radio.simear import key_of
from tests.radio.simrooms import ROOMS
from tests.radio.simstands import HOME, MINUTE, OFFICE, Carried, quick
from tests.radio.simworlds import people, put_all, world
from tests.radio.test_motion_do_one import FAR, looks_again, made, part
from tests.radio.test_motion_walk_story import Walker
from tests.radio.test_radar_page import AGAIN, NO_BUTTON, RUNS

ODD = "<b>مخزن & \"Co\"</b>"


def plain(what):
    """As the page gets it."""
    return json.loads(json.dumps(what))


def answer_faults(verb: str, said) -> List[str]:
    """What an order gives back, against ``ORDERS``."""
    order, has = ORDERS[verb], set(said.data)
    if "other" in said.data:                               # another page was quicker: the whole plan
        return [] if verb.startswith("plan_") else [f"{verb}: {sorted(has)}"]
    if verb == "answer":                                   # it hands on what the order behind the question says
        return [] if has <= {"n", "key", "ask", "rooms", "say"} else [f"answer: {sorted(has)}"]
    if said.ok:
        return [] if has == set(order.gives.split()) else [f"{verb}: {sorted(has)} where the table says {order.gives!r}"]
    return [] if has <= {*order.asks.split(), "full"} else [f"{verb}, refused: {sorted(has)} where the table says {order.asks!r}"]


def held(view, plan, pulse=None, past=None) -> List[str]:
    """All of one moment, as the page gets it."""
    view, plan, pulse, past = map(plain, (view, plan, pulse, past))
    out = faults(view) + faults(plan, PLAN, "plan") + rules(view, plan, pulse)
    if pulse is not None:
        out += faults(pulse, PULSE, "pulse")
    return out + (faults(past, PAST, "past") if past else [])


class Story(Walker):
    """``steps``: what did not fit after each step of it; ``answers``: verb -> has it been done, refused, or both?"""

    def __init__(self, root) -> None:
        self.steps: Dict[str, List[str]] = {}
        self.answers: Dict[str, Set[bool]] = {}
        self.odd: List[str] = []                               # answers that do not fit
        self.off: Set[str] = set()                             # orders that were done while the radar was off
        self.noted: List[dict] = []                            # the log, the last hour by room, a saved stretch
        Carried.__init__(self, root, on=False)
        self.louder: Dict[str, str] = {}
        self.listens()

    def ask(self, verb, **args):
        on = self.part.run is not None
        said = super().ask(verb, **args)
        if verb in ORDERS:
            self.answers.setdefault(verb, set()).add(said.ok)
            self.odd += answer_faults(verb, said)
            if said.ok and not on:
                self.off.add(verb)
        return said

    def does(self, verb, **args):
        said = self.ask(verb, **args)
        assert said.ok, (verb, args, said)
        return said

    def step(self, name: str) -> dict:
        on = self.part.run is not None
        pulse = self.lab.watch("motion", 1)[-1] if on else None
        view = self.view
        self.steps[name] = held(view, self.ask("plan").data, pulse, self.ask("past").data if on else None)
        return view

    def key(self, n: int) -> str:
        """The key of the lamp ``n`` on the page."""
        return self.part.things.key(self.macs[n].lower())


@pytest.fixture(scope="module")
def story(tmp_path_factory) -> Story:
    with pytest.MonkeyPatch.context() as patch:
        quick(patch)
        box = Story(tmp_path_factory.mktemp("story"))
        lives(box)
        yield box


def lives(box: Story) -> None:
    box.step("off, and nobody has said anything")
    box.does("on")
    box.run(3 * MINUTE).listens()
    box.step("on, and nobody has said anything")
    box.does("off")

    # rooms, and what stands in them: the radar is off
    id_ = {name: box.does("room_add", name=name).data["id"] for name in (*ROOMS, "Attic", ODD)}
    for n, name in enumerate(("Kitchen", "Lab", "Hall", "Attic")):
        box.does("room", key=box.key(n), id=id_[name])
    box.does("box_room", id=id_["Hall"], carried=False)
    view = box.step("off, with rooms and a guessed plan")
    assert view["plan"] == {**view["plan"], "rev": 0, "rooms": 5, "guess": True}
    laid = box.does("plan_lay", floor="f1", all=True).data["rooms"]
    floors = [["f1", "Ground floor"], ["f2", "Upstairs"]]
    rooms = {r: ["f2" if r == id_["Attic"] else "f1", *at[1:]] for r, at in laid.items()}
    rev = box.does("plan_put", rev=0, floors=floors, rooms=rooms, things={
        "box": [id_["Hall"], .5, .5], box.key(3): [id_["Attic"], .2, .8]}).data["rev"]
    box.step("off, with a plan of two floors")
    assert box.does("plan_put", rev=rev - 1, things={box.key(0): [id_["Kitchen"], .1, .1]}).data["other"] is True
    assert not box.ask("plan_back", rev=1).ok and len(box.ask("plan").data["floors"]) == 2

    # a walk
    box.does("on")
    box.run(3 * MINUTE).listens()
    box.home.he("Kitchen")
    box.run(10)
    view = box.step("something moves, before a walk")
    assert view["now"] == "moving" and not view["lit"]["named"] and view["few"] is not None
    box.home.he("")
    box.run(4)
    box.begins().goes("Kitchen", "Lab")
    box.step("on a walk")
    box.does("walk_back")
    box.goes("Lab", "Hall", "Kitchen")
    box.does("walk_pause")
    box.does("off")
    box.step("off, and a walk waits")
    box.does("on")
    box.until(lambda: box.walk["draft"]["on"]).listens()
    view = box.step("a walk waits")
    assert view["question"]["id"] == "draft" and not box.ask("walk", rooms=list(ROOMS)).ok
    box.does("answer", id="draft", yes=True)
    box.goes("Lab", "Hall", *ROOMS)
    box.lab.hold.add("walk")
    box.does("walk_done")
    assert box.step("one moment")["rooms"]["busy"] is True
    box.lab.hold.discard("walk")
    box.lab.finish("walk")
    box.home.he("")
    box.run(16)                                            # what moved is over, so what comes now is told by itself
    view = box.step("after the walk")
    assert view["rooms"]["proof"]["ok"] and [r["word"] for r in view["rooms"]["list"]].count("not walked") == 2

    # which room, and only some rooms
    box.home.he("Kitchen")
    box.run(10)
    view = box.step("a room is named")
    assert view["lit"]["named"] == view["rooms"]["now"]["id"] == id_["Kitchen"]
    box.home.he("")
    box.run(16)
    box.does("watch_rooms", ids=[id_["Kitchen"]], likely=True)
    assert not box.ask("watch_rooms", ids=[id_["Attic"]], likely=False).ok, "nobody has walked there"
    box.home.he("Kitchen")
    box.run(12)
    assert box.step("somebody is in the watched room")["rooms"]["tells"] == "here"
    box.home.he("Lab")
    box.run(16)
    assert box.step("somebody is elsewhere")["rooms"]["tells"] == "elsewhere"
    box.home.he("")
    box.run(10)
    assert box.step("nothing moves, and a room is watched")["rooms"]["tells_say"]["word"] == "Quiet"

    # several entries, one device; asked more often; left out
    one_device(box, id_)
    lamp = box.key(0)
    box.does("more", key=lamp, on=True)
    box.run(3)
    view = box.step("two entries are one device, asked more often")
    row = next(p for p in view["map"]["points"] if p["key"] == lamp)
    assert len(row["one"]["lines"]) == 2 and row["more"]["on"] and row["name"] == "Big lamp"
    box.does("device", key=lamp, on=False)
    box.step("a device is left out")
    box.does("device", key=lamp, on=True)
    box.does("more", key=lamp, on=False)

    # an extra ear; rooms go, come back and get other names
    outpost_book.add(box.lab.config, key_of(1), "Lab", mac="00:00:5E:00:53:71", network=HOME)
    box.run(8)
    view = box.step("an extra ear")
    assert [e["in"] for e in view["ears"]["all"]] == [id_["Lab"]]
    assert not box.ask("room_gone", id=id_["Lab"], sure=True).ok
    rooms_go(box, id_)
    view = box.step("one room is deleted, one joined, one renamed")
    assert {r["into"] for r in view["rooms"]["gone"]} == {"", "Hall"}
    rooms_come_back(box, id_)

    # a pause, a restart, a move
    box.lab.scan = {"id": 1}
    box.run(2)
    assert box.step("a scan pauses it")["now"] == "paused"
    box.lab.scan = None
    box.run(4)
    box.restart()
    box.until(lambda: box.walk["proof"])
    box.step("after a restart")
    plan_there_and_back(box, id_)
    box.does("box_room", id=id_["Attic"], carried=True)
    box.run(2)
    view = box.step("the box was carried into another room")
    assert view["rooms"]["proof"] is None and view["rooms"]["box_id"] == id_["Attic"]
    box.does("box_room", undo=True)
    box.run(MINUTE).to("Kitchen").until(lambda: (box.question or {}).get("id") == "moved")
    assert box.step("the strengths say that it was carried")["question"]["id"] == "moved"
    assert box.to("Study").until(lambda: box.walk["proof"]).walk["box"] == "Hall", "put back, and it knows the place"

    # another network, on and off
    other_places(box)
    box.behind(HOME).until(lambda: box.walk["proof"])
    assert box.step("back at home")["rooms"]["proof"]
    box.begins().goes("Kitchen")
    box.does("walk_stop")
    box.begins().goes("Kitchen", "Lab")
    box.does("off")
    box.step("off, with all of it")
    box.noted = looked_up(box)

    # what can be done while it is off
    box.does("walk_more", do="drop")
    box.restart()                                          # a new sitting with the plan
    plan_there_and_back(box, id_)
    for verb, args in (("stand", {"same": True}), ("answer", {"id": "same", "yes": True})):
        box.behind(OFFICE).behind(HOME)
        assert box.step("off, and the box was somewhere else")["question"]["id"] == "same"
        box.does(verb, **args)
    one_device(box, id_)
    rooms_go(box, id_)
    box.step("off, and all of that once more")
    rooms_come_back(box, id_)
    box.does("watch_rooms", ids=[id_["Kitchen"]], likely=False)
    other_places(box, "off, ")
    box.behind(HOME).does("on")
    box.run(3 * MINUTE).does("walk_forget")
    assert box.step("the walk is forgotten")["rooms"]["proof"] is None
    box.behind(OFFICE).does("off")
    box.ask("ears_forget", letter="b")
    assert box.ask("home_gone", sure=False).data["ask"]
    box.does("home_gone", sure=True)
    box.step("off, and the home is forgotten")


def looked_up(box: Story) -> List[dict]:
    """What the card has of this evening, as the page History gets it."""
    config, now = box.lab.config, box.lab.time
    for verb, args in (("record_flush", {}), ("record_save", {"from": now - 1800, "to": now, "name": "An evening"})):
        assert box.ask(verb, **args).ok
        box.run(3)
    return [plain(x) for x in (radar_record.log(config, now - 7200, now, 60), radar_record.rooms(config, now),
                               radar_record.hour(config, motion_book.saved(config)[0]["id"], 0))]


def plan_there_and_back(box: Story, id_: Dict[str, str]) -> None:
    """A change, and as it was before this sitting."""
    rev = box.does("plan_put", rev=box.ask("plan").data["rev"], things={"box": [id_["Hall"], .9, .9]}).data["rev"]
    rev = box.does("plan_back", rev=rev).data["rev"]
    assert box.does("plan_back", rev=rev, forth=True).data["things"]["box"] == [id_["Hall"], .9, .9]


def one_device(box: Story, id_: Dict[str, str]) -> None:
    """Two lamps that stand in two rooms are one device; taken apart; and that is taken back."""
    a, b = box.key(0), box.key(1)
    if a == b:                                             # they are one already
        box.does("one_apart", key=a)
        a, b = box.key(0), box.key(1)
    said = box.ask("one", keys=[a, b])
    assert said.data["ask"] == "rooms" and set(said.data["rooms"]) == {id_["Kitchen"], id_["Lab"]}
    n = box.does("one", keys=[a, b], room=id_["Kitchen"]).data["n"]
    box.does("name", key=b, name="Big lamp")
    box.does("one_undo", n=box.does("one_apart", key=a).data["n"])
    assert not box.ask("one_undo", n=n + 50).ok


def rooms_go(box: Story, id_: Dict[str, str]) -> None:
    assert box.ask("room_gone", id=id_["Attic"]).data["ask"] and box.ask("room_join", id=id_[ODD], into=id_["Hall"]).data["ask"]
    box.does("room_gone", id=id_["Attic"], sure=True)
    box.does("room_join", id=id_[ODD], into=id_["Hall"], sure=True)
    box.does("room_name", id=id_["Kitchen"], name="Galley", was="Kitchen")
    assert box.ask("room_name", id=id_["Kitchen"], name="Hall").data["join"] == id_["Hall"]


def rooms_come_back(box: Story, id_: Dict[str, str]) -> None:
    for name in ("Attic", ODD):
        box.does("room_back", id=id_[name])
    box.does("room_name", id=id_["Kitchen"], name="Kitchen")
    box.does("room_order", ids=[id_["Attic"], id_["Kitchen"]])


def other_places(box: Story, off: str = "") -> None:
    """The box comes into another network; somebody says first that it is his home, and then that it is not."""
    box.behind(OFFICE)
    view = box.step(f"{off}in another network")
    if not off:
        assert view["rooms"]["list"] == [] and not view["rooms"]["home"]["id"]
    box.does("home_same")
    box.step(f"{off}it is the same home, they say")
    box.does("home_new")
    box.does("room_add", name="Desk" if not off else "Shelf")
    box.step(f"{off}another place with a room of its own")


STEPS = (
    "off, and nobody has said anything", "on, and nobody has said anything", "off, with rooms and a guessed plan",
    "off, with a plan of two floors", "something moves, before a walk", "on a walk", "off, and a walk waits",
    "a walk waits", "one moment", "after the walk", "a room is named", "somebody is in the watched room",
    "somebody is elsewhere", "nothing moves, and a room is watched", "two entries are one device, asked more often",
    "a device is left out", "an extra ear", "one room is deleted, one joined, one renamed", "a scan pauses it",
    "after a restart", "the box was carried into another room", "the strengths say that it was carried",
    "in another network", "it is the same home, they say", "another place with a room of its own", "back at home",
    "off, with all of it", "off, and the box was somewhere else", "off, and all of that once more",
    "off, in another network", "off, it is the same home, they say", "off, another place with a room of its own",
    "the walk is forgotten", "off, and the home is forgotten")


@pytest.mark.parametrize("step", STEPS)
def test_every_field_is_there_in_its_form_and_all_agree(story, step):
    assert story.steps[step] == []


def test_the_story_has_no_step_that_nobody_looks_at(story):
    assert tuple(story.steps) == STEPS


def test_every_answer_of_an_order_has_what_the_table_says(story, tmp_path):
    """Also of the two that answer a proposal of the box: a router whose second radio has an address of quite another
    kind. And each order that the table calls possible while the radar is off was done while it was off."""
    lab, said, off = made(tmp_path, (FAR, "Lab-WiFi-5G", 36)), set(), set()

    def ask(verb, **args):
        on, answer = part(lab).run is not None, lab.ask("motion", verb, **args)
        assert answer.ok and answer_faults(verb, answer) == [], (verb, answer)
        said.add(verb)
        off.update(() if on else {verb})
        view = looks_again(lab) if on else lab.run(12).view("motion")
        assert faults(plain(view)) == [], verb
        return answer.data, view
    view = looks_again(lab)
    assert view["alike"] and view["question"]["id"] == f"one:{view['alike'][0]['id']}"
    for on in (True, False):
        data, view = ask("one_no", id=part(lab)._alike[0].id)
        assert view["alike"] == [] and view["question"] is None and not part(lab)._alike
        ask("one_undo", n=data["n"])
        data, view = ask("one_yes", id=part(lab)._alike[0].id)
        assert any("one" in p for p in view["map"]["points"]) is on
        ask("one_undo", n=data["n"])
        lab.ask("motion", "off")
        assert plain(lab.run(12).view("motion"))["alike"] == [], "nothing is shown of it while the radar is off"
    assert story.odd == []
    done = {verb for verb, how in story.answers.items() if True in how}
    assert done | said == ORDERS.keys(), "an order that nobody has tried"
    assert story.off | off == {verb for verb, order in ORDERS.items() if order.off}


def test_what_can_be_looked_up_later_fits_too(story):
    """The log, a saved stretch of it and the last hour by room, before that home was forgotten."""
    log, hour, record = story.noted
    assert faults(log, LOG, "log") == [] and {e["in"] for e in log["events"]} > {""}
    assert faults(hour, HOUR, "hour") == [] and any(any(x) for x in hour["rooms"].values())
    assert faults(record, RECORD, "record") == [] and any(p["home"] for p in record["parts"])
    assert not ADDRESS.search(json.dumps(story.noted))


@pytest.mark.parametrize("on", [True, False], ids=["on", "off"])
def test_a_flat_with_real_waves_and_somebody_who_walks_about(tmp_path, on):
    lab = world(tmp_path, "flat")
    lab.ask("motion", "on")
    lab.run(20)
    put_all(lab)
    for key, room in (("d1", "Kitchen"), ("d2", "Kitchen"), ("d3", "Hall"), ("box", ODD)):
        assert lab.ask("motion", "room", key=key, room=room).ok
    people(lab, 1)
    lab.run(6)
    if not on:
        lab.ask("motion", "off")
    pulse = lab.watch("motion", 1)[-1] if on else None
    view = lab.view("motion")
    assert held(view, lab.ask("motion", "plan").data, pulse, lab.ask("motion", "past").data if on else None) == []
    assert view["now"] == ("moving" if on else "off") and view["rooms"]["box"] == ODD and len(view["rooms"]["list"]) == 3


@pytest.mark.parametrize("state", [*RUNS, *AGAIN, *(k for k in NO_BUTTON if k != "error")])
def test_the_invented_states_of_the_page_have_the_form_of_the_real_ones(state):
    """Else the page would be tested with something that it never gets."""
    assert faults({**RUNS, **AGAIN, **NO_BUTTON}[state]) == []
