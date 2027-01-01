# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The files of the program that was live before, and the way back to it. Both with the real one (``older.py``): its files
in the first start of this program, which has to say what that one said; and this program, that one with a change in each
of its files, and this one again, where nothing may be missing but what was changed there."""
import json
import shutil
from copy import deepcopy

import pytest

from core import device_names
from core.radio import files, motion_walks, outpost_book, places, room_book
from core.radio.motion_place import WISH
from tests.radio.older import Before
from tests.radio.simear import key_of
from tests.radio.simhouse import CABLE, EAR_MAC, HIGH, HOME, OFFICE, House, World, lamp, things_of
from tests.radio.simstands import quick

KITCHEN = "kitchen, On a shelf"            # the same room, spelt otherwise
HOME_SAYS = f'''
h.on(); h.room(0, "Kitchen"); h.writes(3, "{KITCHEN}"); h.room(1, "Lab"); h.writes(4, "Lab"); h.room(2, "Hall")
h.room("box", "Hall"); h.ask("device", key=h.key(5), on=False); h.ask("put", key=h.key(4), x=.4, y=.4)
h.ear("Attic"); device_names.save(h.config, h.macs[0], "Kettle"); h.lab.run(2); h.walk()'''
OFFICE_SAYS = '''
h.on(); h.writes(0, "Kitchen"); h.writes(1, "Desk, By the window"); h.room("box", "Meeting room"); h.ask("watch", rings=[1, 2])'''


@pytest.fixture(scope="module")
def before(tmp_path_factory):
    return Before(tmp_path_factory.mktemp("before"))


@pytest.fixture(scope="module")
def old(before, tmp_path_factory):
    """The files of that program after some weeks in two buildings, and what its page said in each of them."""
    root = tmp_path_factory.mktemp("old")
    office = before.does(root, OFFICE_SAYS, net=OFFICE)
    home = before.does(root, HOME_SAYS, at=1_800_050_000.0)
    assert home["walk"] and home["named"] == {r: r for r in ("Kitchen", "Lab", "Hall")} and home["box"] == "Hall"
    return root, {HOME: home, OFFICE: office}


def starts(root, net=HOME, at=1_800_100_000.0, spot="Study") -> House:
    """This program on those files."""
    h = House(root, World(net, spot, at))
    return h.until(lambda: not h.view["rooms"]["busy"], 30)


def ends(h: House) -> None:
    if h.part.wish.on:                                     # as if it had lasted ten minutes, or the next start would wait
        h.part._want(True)
    h.lab.engine.close()


def says(h: House) -> dict:
    """The same words of this program, in the form of ``older.Box.says``."""
    view, config = h.view, h.lab.config
    seen = [p for p in view["map"]["points"] if p["kind"] != "light"]
    # While the radar is off the page has the devices without a line.
    words = {x["key"]: room_book.load(config).name(x["in"]) for x in h.ask("plan").data["others"] if x["in"]}
    names = {h.key(n): f"lamp {n}" for n in range(6)} | {h.key(m): f"thing {m[-5:]}" for m in things_of(OFFICE)}
    out = {"rooms": {**{names.get(p["key"], p["name"]): p["room"] for p in seen if p["room"]},
                     **{names.get(k, k): word for k, word in words.items() if k in names}},
           "box": view["rooms"]["box"], "walk": bool(view["rooms"]["proof"]), "named": {},
           "places": {k: v["place"] for k, v in places.places(config).items()}, "names": device_names.load(config),
           "ear": [e.room for e in outpost_book.load(config).ears], "rings": sorted(h.part.watch.now.rings),
           "off": sorted(f"lamp {h._device(e)}" for e in h.part.watch.now.off),
           "hand": {k: list(v) for k, v in h.part.place.directions.hand.items()}}
    for room in ("Kitchen", "Lab", "Hall") if view["rooms"]["proof"] and h.part.run else ():
        h.home.he(room)
        h.run(12)
        now = h.view["rooms"]["now"]
        out["named"][room] = now["room"] if now else ""
        h.home.he("")
        h.run(6)
    return out


def on_card(h: House) -> dict:
    """The files that speak of rooms and walks, without the clock of their last change."""
    folder = files.folder(h.lab.config)
    return {p.name: p.read_bytes() for p in (*folder.glob("rooms.json"), *folder.glob("places.json"), *folder.glob("outposts.json"),
                                             *folder.glob("walks/w*.json"), *folder.glob("motion-rooms.json"))}


def copy(root, to, on=True):
    shutil.copytree(root, to)
    if not on:
        files.write_json(to / "data" / "state" / "radio" / f"{WISH}.json", {"on": False, "tries": 0})
    return to


# --------------------------------------------------------------------------- the files of before
@pytest.mark.parametrize("on", [True, False], ids=["the radar was on", "the radar was off"])
@pytest.mark.parametrize("net", [HOME, OFFICE], ids=["at home", "in the office"])
def test_the_first_start_says_what_the_program_of_before_said(old, tmp_path, monkeypatch, on, net):
    """And the second one changes nothing any more. In the office the box has been somewhere else since, and hears only two
    devices: so it asks whether it stands again where it stood there."""
    quick(monkeypatch)
    root, said = copy(old[0], tmp_path / "x", on), old[1][net]
    h = starts(root, net)
    if net == OFFICE:
        h.until(lambda: (h.question or {}).get("id") == "same")
        assert "Meeting room" in h.question["say"]
        h.does("answer", id="same", yes=True)
    now = says(h)
    assert (h.part.run is not None) is on
    for what in ("rooms", "box", "walk", *(("rings", "hand", "off", "named") if on else ("hand",))):
        assert now[what] == said[what], what
    for what in ("places", "names"):                       # it was in the office first, and both are in one file
        assert now[what].items() >= said[what].items() and (net == OFFICE or now[what] == said[what]), what
    assert now["ear"] == ["Attic"]
    assert [r["name"] for r in h.view["rooms"]["list"]].count("Kitchen") == 1, "two spellings are one room"
    assert {r["name"] for r in h.view["rooms"]["list"]} == (
        {"Kitchen", "Lab", "Hall", "Attic"} if net == HOME else {"Kitchen", "Desk", "Meeting room"})
    ends(h)
    first = on_card(h)
    again = starts(root, net, 1_800_200_000.0)
    assert {k: v for k, v in says(again).items() if k != "named"} == {k: v for k, v in now.items() if k != "named"}
    again.lab.engine.close()
    assert on_card(again) == first


def test_two_buildings_are_two_homes_and_neither_knows_the_rooms_of_the_other(old, tmp_path, monkeypatch):
    quick(monkeypatch)
    root = copy(old[0], tmp_path / "x")
    h = starts(root)
    book = room_book.load(h.lab.config)
    assert sorted(sorted(r.name for r in book.shown(x.id)) for x in book.homes) == [
        ["Attic", "Hall", "Kitchen", "Lab"], ["Desk", "Kitchen", "Meeting room"]]
    assert book.home_of(HOME).id == book.homes[-1].id, "the one used last is the last one"
    h.travels(OFFICE)
    assert {r["name"] for r in h.view["rooms"]["list"]} == {"Kitchen", "Desk", "Meeting room"}
    assert h.view["rooms"]["proof"] is None, "nobody has walked here"


def test_ten_starts_give_one_walk_and_a_forgotten_one_never_comes_back(old, tmp_path, monkeypatch):
    quick(monkeypatch)
    root = copy(old[0], tmp_path / "x")
    for n in range(10):
        h = starts(root, at=1_800_100_000.0 + 1000 * n)
        proof = h.view["rooms"]["proof"]
        assert proof and proof["ok"] and len(h.files) == 1, n
        ends(h)
    h = starts(root, at=1_800_200_000.0)
    assert h.ask("walk_forget").ok and h.run(3).files == [] and h.view["rooms"]["proof"] is None
    for n in range(3):
        ends(h)
        h = starts(root, at=1_800_300_000.0 + 1000 * n)
        assert h.files == [] and h.view["rooms"]["proof"] is None and not motion_walks.id_of_old(
            files.read_json(files.folder(h.lab.config) / "motion-rooms.json")), "also for the program of before"


# --------------------------------------------------------------------------- there and back again
@pytest.fixture(scope="module")
def lived_in(tmp_path_factory):
    """A home of this program, with all that the one of before does not know."""
    with pytest.MonkeyPatch.context() as patch:
        quick(patch)
        root = tmp_path_factory.mktemp("home")
        h = House(root)
        h.makes("Kitchen", "Lab", "Hall", "Attic", "Store", "Pantry").puts("box", "Hall")
        for n, room in enumerate(("Kitchen", "Lab", "Hall", "Pantry", "Store")):
            h.puts(n, room)
        h.draws({"Kitchen": ["f1", 0, 0, 6, 5], "Lab": ["f1", 6, 0, 6, 5], "Hall": ["f1", 0, 5, 7, 3], "Attic": ["f2", 0, 0, 7, 6],
                 "Store": ["f1", 7, 5, 2, 3], "Pantry": ["f1", 9, 5, 3, 3]},
                {0: ["Kitchen", .1, .2], "box": ["Hall", .5, .5]}, [["f1", "Ground floor"], ["f2", "Upstairs"]])
        h.calls(0, "Kettle").switches(True).walks().learns()
        h.does("device", key=h.key(5), on=False)
        h.does("more", key=h.key(1), on=True)
        h.mind.out[HOME], h.mind.more[HOME], h.mind.one, h.mind.spot.tests = ["5"], ["1"], [[CABLE, HIGH]], {}
        h.puts(CABLE, "Hall").watches("Kitchen").room_goes("Store").room_goes("Pantry", into="Kitchen")
        h.room_is_called("Lab", "Workshop")
        outpost_book.add(h.lab.config, key_of(1), "Attic", mac=EAR_MAC, network=HOME)
        h.mind.flat.stands["ear"] = h.id("Attic")
        h.run(3).until(lambda: h.view["rooms"]["proof"])
        assert h.wrong() == []
        ends(h)
        return root, h.mind, h.ids


def goes_on(root, mind, ids, at=1_800_200_000.0) -> House:
    h = starts(root, at=at)
    h.mind, h._ids = deepcopy(mind), dict(ids)
    return h.until(lambda: not h.part.run.stood).run(2)


def test_only_looked_at_by_the_program_of_before_nothing_is_lost(before, lived_in, tmp_path, monkeypatch):
    """It runs for a while, somebody walks about, and it ends."""
    quick(monkeypatch)
    root = copy(lived_in[0], tmp_path / "x")
    said = before.does(root, "h.home.he('Kitchen'); h.lab.run(20); h.home.he(''); h.lab.run(310)", at=1_800_100_000.0)
    assert said["box"] == "Hall" and said["rooms"]["lamp 0"] == "Kitchen" and said["off"] == ["lamp 5"]
    h = goes_on(root, *lived_in[1:])
    assert h.wrong() == []


def test_the_program_of_before_changes_one_thing_in_each_file_and_nothing_else_is_lost(before, lived_in, tmp_path, monkeypatch):
    """It throws away every word that it does not know in each file that it writes."""
    quick(monkeypatch)
    root = copy(lived_in[0], tmp_path / "x")
    before.does(root, """
h.writes(2, "workshop, On the wall"); h.room("box", "Loft"); h.ask("put", key=h.key(3), x=-.3, y=.3)
h.ask("device", key=h.key(1), on=False); device_names.save(h.config, h.macs[4], "Night lamp")
assert outpost_book.place(h.config, "b", "Hall") == ""; h.lab.run(310)""", at=1_800_100_000.0)
    h = goes_on(root, *lived_in[1:])
    flat, book = h.mind.flat, room_book.load(h.lab.config)
    loft = book.named("Loft")
    assert loft, "a word that nobody knew is a room"
    flat.rooms[loft.id] = "Loft"
    flat.stands.update({"2": h.id("Workshop"), "ear": h.id("Hall")})
    flat.names["4"] = "Night lamp"
    h.mind.spot.room, h.mind.spot.hand = loft.id, {"5": (.5, .5), "3": (-.3, .3)}
    h.mind.out[HOME] = ["1", "5"]
    assert h.wrong() == []
    assert places.places(h.lab.config)[lamp(2).lower()]["place"] == "workshop, On the wall", "as he has spelt it"
    assert {r.name for r in book.deleted()} == {"Store", "Pantry"}, "and none of them comes back"
    h.restart()
    h.until(lambda: h.view["rooms"]["proof"] and not h.part.run.stood).run(2)
    assert h.wrong() == []


def test_a_walk_of_the_program_of_before_counts_until_somebody_walks_here(before, lived_in, tmp_path, monkeypatch):
    """He has walked there meanwhile, so that is the newer one; and the one of this program is not thrown away."""
    quick(monkeypatch)
    root = copy(lived_in[0], tmp_path / "x")
    was = {p.name for p in (root / "data" / "state" / "radio" / "walks").glob("w*.json")}
    said = before.does(root, "h.ask('walk_forget'); h.walk(3)", at=1_800_100_000.0)
    assert said["walk"]
    h = goes_on(root, *lived_in[1:])
    h.until(lambda: h.stand.walk + ".json" not in was, 60)
    proof = h.view["rooms"]["proof"]
    assert proof and proof["of"] > lived_in[1].spot.walk[1] and was < set(h.files)
    assert h.wrong("walk", "rooms") == [] and h.is_named("Kitchen")


def test_what_the_files_say_is_read_by_both(lived_in):
    """The program of before reads these with its own eyes; here only that nothing stands there which it would choke on."""
    folder = lived_in[0] / "data" / "state" / "radio"
    head = files.read_json(folder / "motion-place.json")["nets"][HOME]
    assert head["room"] == "Hall" and {"keys", "angles", "hand", "north", "stood", "beside"} <= head.keys()
    assert all(set(json.loads((folder / "places.json").read_text())[k]) >= {"place", "at"} for k in (lamp(0).lower(), lamp(1).lower()))
