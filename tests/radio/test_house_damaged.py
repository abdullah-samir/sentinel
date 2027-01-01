# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Each file of the movement radar damaged, empty, far too large, of a later program, something else altogether, or not
there, one at a time (the small backup, which is public, leaves the plan and the walks out). The box starts all the same and
says which one it could not read; nothing is missing but what stood in that file alone; and the file is still there, letter
by letter, after somebody has written a new one."""
import json
import logging
import shutil
from copy import deepcopy
from typing import Dict, Tuple

import pytest

from core.radio import files, outpost_book
from tests.radio.house_fields import faults, rules
from tests.radio.simear import key_of
from tests.radio.simhouse import EAR_MAC, HOME, House, World
from tests.radio.simstands import quick
from tests.radio.test_house_nonsense import Trouble

ODD = {"damaged": None, "empty": b"", "too large": b" " * (files.READ_MAX + 10) + b"{}",
       "of a later program": b'{"v": 99, "version": 99, "what": 1}', "a list": b"[1, 2]", "no text": bytes(range(256)) * 9,
       "not there": None}
# file -> what may be missing without it, and what somebody does so that it is written anew ("": nothing writes over it)
FILES: Dict[str, Tuple[tuple, str]] = {
    "device_names": (("names",), "name"),
    "device_bonds": (("one device", "in rooms", "plan"), "one"),       # two lamps are two again, each in its own room
    "radio/rooms": (("rooms", "walk"), "room_add"),                    # the list before its last change is there, see below
    "radio/rooms.last": ((), "room_add"),
    "radio/places": (("in rooms", "plan"), "room"),
    "radio/outposts": (("names",), "ear"),                             # the ear is a device like others
    "radio/floor-plan": (("plan",), "plan_put"),                       # the same
    "radio/floor-plan.last": ((), "plan_put"),
    "radio/motion-place": (("neighbours",), "box_room"),
    "radio/motion-stands": (("walk", "tests", "neighbours"), "box_room"),  # the walk is found again, see below
    "radio/motion-watch": (("left out",), "device"),
    "radio/motion-more": (("asked more", "watched", "questions put away"), "more"),
    "radio/motion-teach": (("lessons",), ""),
    "radio/motion-on": ((), "off"),
    "radio/walks/draft": (("walk that is not over",), ""),
    "radio/walks/walk": (("walk",), ""),
}


@pytest.fixture(scope="module")
def lived_in(tmp_path_factory):
    """Something in every file. What he has done last: the order of the rooms, and the name of the floor; each time one change
    and then back again."""
    with pytest.MonkeyPatch.context() as patch:
        quick(patch)
        h = House(tmp_path_factory.mktemp("home"))
        h.makes("Kitchen", "Lab", "Hall", "Attic", "Store").puts("box", "Hall")
        for n, room in enumerate(("Kitchen", "Lab", "Hall", "Attic")):
            h.puts(n, room)
        h.draws({"Kitchen": ["f1", 0, 0, 6, 5], "Lab": ["f1", 6, 0, 6, 5], "Hall": ["f1", 0, 5, 7, 3], "Attic": ["f1", 7, 5, 4, 3],
                 "Store": ["f1", 11, 5, 2, 3]},
                {0: ["Kitchen", .1, .2], 3: ["Attic", .5, .5], "box": ["Hall", .5, .5]})
        h.calls(0, "Kettle").switches(True).does("one", keys=[h.key(2), h.key(4)])
        h.mind.one = [["2", "4"], ["router", "router, 5 GHz"]]
        h.walks().room_goes("Store")
        h.does("device", key=h.key(5), on=False)
        h.does("more", key=h.key(1), on=True)
        h.mind.out[HOME], h.mind.more[HOME] = ["5"], ["1"]
        h.learns().watches("Kitchen", likely=True)
        outpost_book.add(h.lab.config, key_of(1), "Attic", mac=EAR_MAC, network=HOME)
        h.mind.flat.stands["ear"] = h.id("Attic")
        h.part.kept.put_away("look")
        h.mind.away = ["look"]
        h.run(3).until(lambda: h.view["rooms"]["proof"]).begins_walk().visits("Kitchen", "Lab", "Hall", "Kitchen")
        ids = [r["id"] for r in h.view["rooms"]["list"]]
        h.does("room_order", ids=ids[::-1])
        h.does("room_order", ids=ids)
        rev = h.does("plan").data["rev"]
        h.does("plan_put", rev=rev, floors=[["f1", "Downstairs"]])
        h.does("plan_put", rev=rev + 1, floors=[["f1", "Ground floor"]])
        h.restart().until(lambda: h.view["rooms"]["proof"])
        assert h.wrong() == []
        h.lab.engine.close()
        return h.lab.config.root, h.mind, h.ids, h.stand.walk


def damaged(raw: bytes, how: str) -> bytes:
    return raw[:len(raw) // 2] if ODD[how] is None else ODD[how]


def does(h: House, what: str) -> None:
    """Somebody does something for which this file has to be written."""
    for verb, args in {
            "": (), "name": (("name", {"key": h.key(1), "name": "New"}),), "room_add": (("room_add", {"name": "New"}),),
            "one": (("one", {"keys": [h.key(0), h.key(3)], "room": h.id("Attic")}),), "ear": (),
            "room": (("room", {"key": h.key(5), "id": h.id("Hall")}),), "box_room": (("box_room", {"id": h.id("Lab")}),),
            "plan_put": (("plan_put", {"rev": h.ask("plan").data["rev"], "floors": [["f1", "New"]],
                                       "rooms": h.ask("plan").data["rooms"]}),),
            "device": (("device", {"key": h.key(1), "on": False}),), "more": (("more", {"key": h.key(3), "on": True}),),
            "off": (("on", {}), ("off", {}))}[what]:
        said = h.ask(verb, **args)
        assert said.ok, (verb, said)
    if what == "ear":
        outpost_book.add(h.lab.config, key_of(2), "Hall", mac="00:00:5E:00:53:72", network=HOME)


@pytest.mark.parametrize("how", ODD)
@pytest.mark.parametrize("name", FILES)
def test_one_file_that_cannot_be_read_costs_what_stood_in_it_and_nothing_else(lived_in, tmp_path, monkeypatch, name, how):
    quick(monkeypatch)
    root, mind, ids, walk = lived_in
    may, order = FILES[name]
    path = shutil.copytree(root, tmp_path / "x") / "data" / "state" / f"{name.replace('walks/walk', f'walks/{walk}')}.json"
    gone, bad = how == "not there", damaged(path.read_bytes(), how)
    path.unlink()                                          # never into the file of the others: it may be a second name of it
    if not gone:
        path.write_bytes(bad)
    log = Trouble()
    h = House(tmp_path / "x", World(at=1_800_000_900.0))
    h.mind, h._ids = deepcopy(mind), dict(ids)
    logging.getLogger("sentinel").addHandler(log)
    try:
        h.run(2).until(lambda: not h.view["rooms"]["busy"], 20)
        assert (h.part.run is None) is (name == "radio/motion-on")
        wrong = [x for x in h.wrong() if x.split(":")[0] not in may]
        view, plan = json.loads(json.dumps(h.view)), json.loads(json.dumps(h.ask("plan").data))
        assert wrong == [] and faults(view) + rules(view, plan) == []
        says, was = h.says(), mind.remembers()
        if name == "radio/rooms":
            assert says["rooms"] == was["rooms"][::-1] and sorted(says["walk"][2]) == sorted(was["walk"][2])
        if name == "radio/floor-plan":
            assert says["plan"] == {**was["plan"], "floors": [["f1", "Downstairs"]]}
        last = name.endswith(".last")
        assert ("could not be read. It was kept." in view["unread"]) is (not last and "walks/w" not in name and not gone)
        if name == "radio/motion-stands":              # nobody knows which walk belongs here, so the strengths have to say it
            h.until(lambda: h.view["rooms"]["proof"], 90)
            assert not [x for x in h.wrong("tests", "neighbours")]
        does(h, order)
        h.run(3)
        aside = [p.read_bytes() for p in path.parent.glob(f"{path.stem}.damaged*")]
        still = not order and aside == [] and path.exists() and path.read_bytes() == bad       # nobody has written over it
        assert last or aside == [bad] or still or gone and aside == [], "it is there, letter by letter"
        assert [x for x in log.said if "could not be read" not in x and "cannot be read" not in x] == []
        h.restart()
        assert h.view["rooms"]["list"]
    finally:
        logging.getLogger("sentinel").removeHandler(log)
        h.lab.engine.close()
