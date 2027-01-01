# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The power goes in the middle of an order about rooms: between any two writes, or before the first. After the start there
is what was there before, or what was asked for, and never half of it. And the list of rooms may be damaged. By the real
radar, switched off; an invented home."""
import shutil

import pytest

from core.radio import files, outpost_book, places, room_book
from core.radio.part_motion import MotionPart
from tests.radio.helpers import sim
from tests.radio.simear import key_of
from tests.radio.test_motion_do_rooms import CAMERA, EAR, LAMP, Box

OFFICE, NEW = "02:00:00:00:99:01", "02:00:00:00:77:01"


@pytest.fixture(scope="module")
def ready(tmp_path_factory):
    """The files of a home with four rooms, a lamp, a camera and an ear in them, and of an office with one."""
    root = tmp_path_factory.mktemp("home")
    lab = begin(root)
    for name in ("Kitchen", "Hall", "Study", "Store"):
        assert lab.do("room_add", name=name).ok
    places.set_place(lab.config, LAMP, "Kitchen, On a shelf")
    places.set_place(lab.config, CAMERA, "Hall")
    outpost_book.add(lab.config, key_of(1), "Hall", mac=EAR, network=sim.ROUTER)
    assert lab.do("room", key="box", id=lab.id("Study")).ok and lab.do("watch_rooms", ids=[lab.id("Kitchen")]).ok
    room_book.enter(lab.config, OFFICE)
    room_book.home_for(lab.config, own=True)
    room_book.add(lab.config, "Lab")
    room_book.enter(lab.config, sim.ROUTER)
    return root


def begin(root, router=sim.ROUTER):
    lab = Box(root, MotionPart, addition=True)
    lab.board._listen = lambda passed: None
    lab.home = lab.home.__class__(lab.home.points, lab.home.names, ("192.0.2.1", router), lab.home.own, lab.home.link, True)
    lab.engine._due["facts"] = 0
    return lab.run(2)


def state(lab):
    """All that a person has said of the rooms, in words."""
    rooms = lab.rooms
    ear = outpost_book.load(lab.config).ear("b")
    return {"rooms": [r["name"] for r in rooms["list"]], "gone": sorted(r["name"] for r in rooms["gone"]),
            "box": rooms["box"], "watched": [r["name"] for r in rooms["list"] if r["id"] in rooms["watched"]],
            "places": {k: v["place"] for k, v in places.places(lab.config).items()}, "ear": ear and ear.room,
            "homes": len(room_book.load(lab.config).homes)}


def ids(lab):
    return {r["name"]: r["id"] for r in (*lab.rooms["list"], *lab.rooms["gone"])}


ORDERS = {
    "add": lambda lab: ("room_add", {"name": "Attic"}),
    "name": lambda lab: ("room_name", {"id": ids(lab)["Kitchen"], "name": "Galley"}),
    "name of the room of an ear": lambda lab: ("room_name", {"id": ids(lab)["Hall"], "name": "Landing"}),
    "delete": lambda lab: ("room_gone", {"id": ids(lab)["Kitchen"], "sure": True}),
    "join": lambda lab: ("room_join", {"id": ids(lab)["Hall"], "into": ids(lab)["Kitchen"], "sure": True}),
    "order": lambda lab: ("room_order", {"ids": [ids(lab)["Store"]]}),
    "a device": lambda lab: ("room", {"key": lab.part.things.key(LAMP), "id": ids(lab)["Study"]}),
    "a device by a new word": lambda lab: ("room", {"key": lab.part.things.key(LAMP), "room": "Loft"}),
    "no room": lambda lab: ("room", {"key": lab.part.things.key(LAMP), "id": ""}),
    "the box": lambda lab: ("room", {"key": "box", "id": ids(lab)["Hall"]}),
    "an ear": lambda lab: ("room", {"key": lab.part.things.key(EAR.lower()), "id": ids(lab)["Study"]}),
    "watch": lambda lab: ("watch_rooms", {"ids": [ids(lab)["Hall"], ids(lab)["Study"]], "likely": True}),
    "forget the office": lambda lab: ("home_gone", {"sure": True}),
}


class Cut(BaseException):
    """The power is gone."""


@pytest.mark.parametrize("name", ORDERS)
def test_there_is_the_old_or_the_new_and_never_half_of_it(ready, tmp_path, monkeypatch, name):
    replace, left = files.os.replace, []

    def cut(*args):
        if left and left.pop() == "cut":
            raise Cut()
        return replace(*args)
    monkeypatch.setattr(files.os, "replace", cut)

    def after(n):
        """The same order on the same files, and the power goes at the write number ``n``. None: it was over before."""
        root = tmp_path / str(n)
        shutil.copytree(ready, root)
        lab = begin(root)
        verb, args = ORDERS[name](lab)
        left[:] = ["cut", *["goes"] * n]                       # taken from the end
        try:
            assert lab.do(verb, **args).ok
        except Cut:
            pass
        else:
            assert n >= 100 or left                            # there was no such write any more
            if n < 100:
                return None
        left.clear()
        return begin(root)
    first = begin(shutil.copytree(ready, tmp_path / "before"))
    before, new = state(first), state(after(100))
    assert new != before
    for n in range(12):
        lab = after(n)
        if lab is None:
            break
        lab.run(3)
        now = state(lab)
        assert all(now[k] in (before[k], new[k]) for k in now), (n, now)
        if now != new:                                         # it can be asked for again
            verb, args = ORDERS[name](lab)
            assert lab.do(verb, **args).ok or name.startswith(("add", "name"))
            assert {k: v for k, v in state(lab).items()} == new, n
    assert 1 <= n < 12


# --------------------------------------------------------------------------- the list itself is damaged
@pytest.mark.parametrize("damage", [b"", b'{"v": 1, "rooms": [{', b"[]", b'{"v": 99}', b"\xff\xfe\x00"])
def test_a_damaged_list_with_the_one_before_it(ready, tmp_path, damage):
    root = shutil.copytree(ready, tmp_path / "home")
    first = begin(root)
    first.do("room_add", name="Attic")
    was, before = ids(first), [r["name"] for r in first.rooms["list"]]
    path = room_book.path(first.config)
    path.write_bytes(damage)
    lab = begin(root)
    assert [r["name"] for r in lab.rooms["list"]] == before[:-1]       # all but the last change
    assert ids(lab).items() <= was.items() and lab.rooms["box"] == "Study"
    assert lab.do("room_add", name="Loft").ok and lab.names() == [*before[:-1], "Loft"]
    assert path.with_name("rooms.damaged").read_bytes() == damage
    assert lab.view("motion")["unread"] == "The list of rooms could not be read. It was kept."
    assert files.read_json(path)["v"] == 1


def test_a_damaged_list_and_none_before_it(ready, tmp_path):
    """Then the ids and the names that the other files have beside them make it again."""
    root = shutil.copytree(ready, tmp_path / "home")
    was = ids(begin(root))
    config = begin(root).config
    room_book.path(config).write_bytes(b"{")
    room_book.last_path(config).unlink()
    lab = begin(root)
    assert set(lab.names()) == {"Kitchen", "Hall", "Study"} and "Store" not in ids(lab)        # nothing speaks of the store
    assert ids(lab).items() <= was.items() and lab.rooms["box"] == "Study"
    assert lab.rooms["watched"] == [was["Kitchen"]] and lab.room("Kitchen")["things"] == 1
    assert outpost_book.load(lab.config).ear("b").room_id == was["Hall"]


# --------------------------------------------------------------------------- one home or two
DESK, PRINTER = "00:00:5e:00:53:63", "00:00:5e:00:53:64"


def drawn(lab, **rooms):
    put = {ids(lab)[name]: ["f1", x, 0, 5, 5] for name, x in rooms.items()}
    assert lab.do("plan_put", rev=lab.do("plan").data["rev"], floors=[["f1", "Here"]], rooms=put).ok


def whole(root):
    """The same of both places, with the plan, the box and the lines that count there."""
    out = {}
    for name, net in (("home", sim.ROUTER), ("office", OFFICE)):
        lab = begin(root, net)
        plan, called = lab.do("plan").data, {r["id"]: r["name"] for r in lab.rooms["list"]}
        out[name] = {**state(lab), "plan": None if plan["guess"] else {called[r]: at for r, at in plan["rooms"].items()},
                     "boxes": sorted((s.net, s.room, lab.part._rooms_book.home(s.in_) == lab.part._home(s.net))
                                     for s in lab.part.stands.list)}
        out[name].pop("places")
    out["places"] = state(lab)["places"]
    return out


@pytest.fixture(scope="module")
def two(ready, tmp_path_factory):
    """Somebody has drawn his home, and his office, in which there is a kitchen, too."""
    root = shutil.copytree(ready, tmp_path_factory.mktemp("two") / "home")
    drawn(begin(root), Kitchen=0, Hall=5, Study=10, Store=15)
    lab = begin(root, OFFICE)
    assert lab.do("room_add", name="Kitchen").ok
    drawn(lab, Lab=0, Kitchen=6)
    places.set_place(lab.config, DESK, "Kitchen, By the window")
    assert lab.do("room", key="box", id=lab.id("Lab")).ok and lab.do("watch_rooms", ids=[lab.id("Lab")]).ok
    return root


@pytest.fixture(scope="module")
def one(two, tmp_path_factory):
    """He has said that they are one, by mistake, and has gone on: things of the office stand in rooms of the home."""
    root = shutil.copytree(two, tmp_path_factory.mktemp("one") / "home")
    lab = begin(root, OFFICE)
    assert lab.do("home_same").ok
    places.set_place(lab.config, PRINTER, "Hall")
    assert lab.do("room", key="box", id=lab.id("Study")).ok
    assert lab.do("watch_rooms", ids=[lab.id("Lab"), lab.id("Hall")]).ok
    return root


@pytest.mark.parametrize("name", ["home_same", "home_new"])
def test_two_places_become_one_and_one_becomes_two_also_when_the_power_goes_in_between(two, one, tmp_path, monkeypatch, name):
    """Five files speak of the rooms. As soon as the first one is written the next start does the rest."""
    replace, left, ready = files.os.replace, [], two if name == "home_same" else one

    def cut(*args):
        if left and left.pop() == "cut":
            raise Cut()
        return replace(*args)
    monkeypatch.setattr(files.os, "replace", cut)
    begin(shutil.copytree(ready, tmp_path / "before"), OFFICE)
    before = whole(tmp_path / "before")
    new, n, seen = None, 100, []
    while new is None or n < 30:
        root = shutil.copytree(ready, tmp_path / str(n))
        lab = begin(root, OFFICE)
        left[:] = ["cut", *["goes"] * n]
        try:
            assert lab.do(name).ok
        except Cut:
            pass
        over, left[:] = bool(left), []
        now = whole(root)
        if new is None:
            new, n = now, -1
            assert new != before
        else:
            assert now in (before, new), {k: (v, before[k], new[k]) for k, v in now.items() if v not in (before[k], new[k])}
            seen.append(now == new)
            if over:
                break
        n += 1
    assert seen == sorted(seen) and seen[0] is False and sum(seen) > 4, "after the first file it is done"
