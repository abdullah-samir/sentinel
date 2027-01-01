# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The card is full. Every order that keeps something says so, in the words by which the page offers "Try again", and then
nothing has changed, neither on the card nor in what the page shows. As soon as there is room again the same order works.
What the box keeps without being asked is tried again by itself."""
import errno
import json

import pytest

from core.radio import files, outpost_book
from tests.radio.house_fields import ORDERS, faults, rules
from tests.radio.simear import key_of
from tests.radio.simhouse import EAR_MAC, HOME, OFFICE, House
from tests.radio.simstands import MINUTE, quick
from tests.radio import test_house_nonsense
from tests.radio.test_house_nonsense import Trouble


def card(h: House) -> dict:
    """But for the older plan: that the present one gets a second name takes no room on the card."""
    return {k: v for k, v in test_house_nonsense.card(h).items() if k != "radio/floor-plan.last.json"}


class Full:
    """``on``: nothing can be written any more, but for what lies in the memory of the real box."""

    def __init__(self, patch):
        self.on, real = False, files.write_raw

        def write(path, raw, **more):
            if self.on and "live" not in path.parts:
                raise OSError(errno.ENOSPC, "No space left on device")
            real(path, raw, **more)
        patch.setattr(files, "write_raw", write)


def orders(h: House):
    """One after the other, each as somebody would send it then."""
    def id_(name):
        return next(r["id"] for r in (*h.view["rooms"]["list"], *h.view["rooms"]["gone"]) if r["name"] == name)

    def rev():
        return h.ask("plan").data["rev"]
    if h.part.run:
        yield "test_forget", {}
        yield "teach_forget", {}
    yield "room_add", {"name": "Porch"}
    yield "room_name", {"id": id_("Porch"), "name": "Veranda", "was": "Porch"}
    yield "room_gone", {"id": id_("Veranda"), "sure": True}
    yield "room_back", {"id": id_("Veranda")}
    yield "room_join", {"id": id_("Veranda"), "into": id_("Hall"), "sure": True}
    yield "room_order", {"ids": [r["id"] for r in h.view["rooms"]["list"]][::-1]}
    yield "room", {"key": h.key(0), "id": id_("Hall"), "was": id_("Kitchen")}
    yield "room", {"key": h.key(0), "id": ""}
    yield "room", {"key": h.key(0), "room": "Kitchen, On a shelf"}
    yield "room", {"key": h.key(5), "room": "A new room"}
    yield "room", {"key": "box", "id": id_("Lab")}
    yield "room", {"key": h.key("ear"), "id": id_("Lab")}
    yield "watch_rooms", {"ids": [id_("Kitchen")], "likely": True}
    yield "box_room", {"id": id_("Hall"), "carried": False}
    yield "box_room", {"id": id_("Attic"), "carried": True}
    yield "box_room", {"undo": True}
    yield "plan_put", {"rev": rev(), "things": {h.key(1): [id_("Lab"), .5, .5]}}
    yield "plan_back", {"rev": rev()}
    yield "plan_back", {"rev": rev(), "forth": True}
    yield "one", {"keys": [h.key(0), h.key(3)], "room": id_("Kitchen")}
    yield "one_undo", {"n": h.part._orders}
    yield "one", {"keys": [h.key(0), h.key(3)], "room": id_("Kitchen")}
    yield "one_apart", {"key": h.key(0)}
    yield "name", {"key": h.key(1), "name": "Night lamp"}
    yield "name", {"key": h.key(1), "name": ""}
    yield "box_room", {"id": ""}
    assert h.question["id"] == "box-room"
    yield "answer", {"id": "box-room", "yes": False}       # "Not now"
    yield "box_room", {"id": id_("Lab")}
    if h.part.run:
        yield "more", {"key": h.key(2), "on": True}
        yield "device", {"key": h.key(2), "on": False}
        yield "device", {"key": h.key(2), "on": True}
        yield "watch", {"rings": [1, 2]}
        yield "watch", {"rings": [1, 2, 3]}
        yield "put", {"key": h.key(4), "x": .1, "y": .1}
        yield "walk_forget", {}
    yield "bands", {"of": "2.4"}
    yield "bands", {"of": "both"}
    yield "simple", {"on": False}
    yield "simple", {"on": True}
    yield "ears_forget", {"letter": "b"}


@pytest.mark.parametrize("on", [True, False], ids=["the radar is on", "the radar is off"])
def test_an_order_that_cannot_be_saved_says_so_and_changes_nothing(tmp_path, monkeypatch, on):
    quick(monkeypatch)
    full, h = Full(monkeypatch), House(tmp_path)
    h.makes("Kitchen", "Lab", "Hall", "Attic").puts("box", "Hall")
    for n, room in enumerate(("Kitchen", "Lab", "Hall", "Attic")):
        h.puts(n, room)
    at = {"Kitchen": ["f1", 0, 0, 6, 5], "Lab": ["f1", 6, 0, 6, 5], "Hall": ["f1", 0, 5, 7, 3], "Attic": ["f1", 7, 5, 4, 3]}
    h.draws(at, {0: ["Kitchen", .1, .2]}).switches(True).walks().learns()
    outpost_book.add(h.lab.config, key_of(1), "Attic", mac=EAR_MAC, network=HOME)
    h.restart().until(lambda: h.view["rooms"]["proof"])    # another sitting, so there is an older plan from now on
    if not on:
        h.switches(False)
    tried, log = set(), Trouble()
    for verb, args in orders(h):
        was, before = h.says(), card(h)
        full.on = True
        said = h.ask(verb, **args)
        now = h.says()
        full.on = False
        assert not said.ok and "could not be saved" in said.words, (verb, args, said)
        assert card(h) == before and {k: (was[k], v) for k, v in now.items() if v != was[k]} == {}, (verb, args)
        said = h.ask(verb, **args)
        assert said.ok, (verb, args, said)
        if verb != "answer":
            assert h.says() != was or card(h) != before, (verb, args)
        h.run(1).until(lambda: not h.view["rooms"]["busy"], 20)
        tried.add(verb)
    view, plan = json.loads(json.dumps(h.view)), json.loads(json.dumps(h.ask("plan").data))
    assert faults(view) + rules(view, plan) == [] and log.said == []
    # Tried somewhere else: what belongs to several homes, to a question, or to a walk that goes on.
    assert {v for v, o in ORDERS.items() if (o.off or on) and v not in tried} == {
        "home_same", "home_new", "home_gone", "stand", "one_yes", "one_no", "plan", "plan_lay", *(
            ("walk", "walk_in", "walk_back", "walk_pause", "walk_done", "walk_stop") if on else ()), "walk_more"}


def test_the_answers_about_homes_and_places_say_so_too(tmp_path, monkeypatch):
    quick(monkeypatch)
    full, h = Full(monkeypatch), House(tmp_path)
    h.makes("Kitchen", "Lab").puts("box", "Kitchen").puts(0, "Kitchen").switches(True).learns().run(MINUTE)

    def refused(verb, **args):
        was, before = h.says(), card(h)
        full.on = True
        said, now = h.ask(verb, **args), h.says()
        full.on = False
        assert not said.ok and "could not be saved" in said.words, (verb, said)
        assert now == was and card(h) == before, verb
        h.does(verb, **args)
        h.run(1)
    spot = h.stand
    h.leaves("Kitchen")
    refused("answer", id="moved", yes=True)
    h.to("Study").until(lambda: h.stand is spot).run(1)
    refused("stand", faces=True)
    h.run(3 * MINUTE).leaves("Attic")
    refused("answer", id="moved", yes=False)
    h.travels(OFFICE).makes("Desk").run(75)
    refused("home_same")
    refused("home_new")
    h.travels(HOME)
    refused("home_gone", sure=True)


def test_what_the_box_keeps_by_itself_is_tried_again_and_he_is_told(tmp_path, monkeypatch):
    """The box is carried away while the card is full, and the new place with what was learned at the old one is not on it."""
    quick(monkeypatch)
    full, h = Full(monkeypatch), House(tmp_path)
    h.makes("Kitchen", "Lab").puts("box", "Kitchen").switches(True).learns().run(MINUTE)
    before = card(h)
    full.on = True
    h.leaves("Attic").run(3)
    assert h.question == {"id": "unsaved", "say": "The last change is not saved. The card may be full.", "yes": "Try again", "no": "",
                          "opens": ""}
    said = h.ask("answer", id="unsaved", yes=True)
    assert not said.ok and "could not be saved" in said.words and card(h) == before
    full.on = False
    h.run(14)
    assert h.question["id"] == "moved" and card(h) != before
    h.restart(power=True).run(2)
    assert h.question["id"] == "moved" and h.stand.room == "" and [s.room for s in h.part.stands.list] == ["Kitchen", ""]
