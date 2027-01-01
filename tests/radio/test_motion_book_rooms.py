# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""In which rooms something moved, in the files of the movement radar's notes. These files are the owner's years of
days: whatever stands in them from before is still read, and the program from before reads what is written now."""
import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest

from core import device_bonds
from core.device_bonds import Bonds
from core.radio import motion_book as book, room_book
from dashboard import radar_record
from tests.radio import simboard as sim
from tests.radio.radar_noted import IDS, NOON, config, note, points, rows, text

STUDY, KITCHEN, HALL, STORE = "r00005d", "r0c17c4", "r0a11aa", "r570e5e"
HOME, OTHER = "h1a2b3c", "h2b3c4d"
NET, OTHER_NET = sim.ROUTER, sim.NEIGHBOUR
AT = int(NOON)
BEFORE = "9041bc5"                         # the last program that knew no rooms, as it was live


@pytest.fixture
def box(tmp_path):
    """A home with four rooms, and one behind another router."""
    box = config(tmp_path)

    def made(_book):
        return room_book.Book(tuple(room_book.Room(i, n, HOME) for i, n in (
            (STUDY, "Study"), (KITCHEN, "Kitchen"), (HALL, "Hall"), (STORE, "Store"))),
            (room_book.Home(OTHER, (OTHER_NET,)), room_book.Home(HOME, (NET,))), NET)
    room_book.make_again(box, made(None))
    return box


def write(box, at, seconds, rooms=None, **more):
    note(box, at, seconds, rooms=rooms, net=more.pop("net", NET), **more)


def seconds_of(rec):
    """second -> rooms, of a stretch; "-": not noted."""
    return {part["at"] + i: ((said := book.lit(part, len(part["rows"]))) and said[i]) if "in" in part else "-"
            for part in rec["parts"] for i, row in enumerate(part["rows"]) if row[0] in "mM"}


def line(box, n=0):
    return [x for x in text(box).splitlines() if '"k":"rows"' in x][n]


# --------------------------------------------------------------------------- how a line looks
def test_the_rooms_stand_between_the_seconds_and_the_sum(box):
    """A line is known by its two ends, also by a program from before: nothing may stand behind the sum."""
    seconds = rows(8, [(1, 7)])
    write(box, NOON, seconds, [(), (KITCHEN,), (KITCHEN, HALL), (KITCHEN,), ("", HALL, KITCHEN, STUDY), (), (HALL, STUDY), ()])
    said = line(box)
    assert list(json.loads(said)) == ["k", "at", "run", "n", "keys", "z", "in", "who", "also", "sum"]
    assert '","in":["r0c17c4","r0a11aa","r00005d"],"who":"-000--1","also":"------1-----102---2","sum":{' in said
    assert said.count('"k":') == 1 and book._sums(said.encode()) == (2, 6, 0, 0, 0)


def test_a_calm_minute_says_nothing_of_rooms_and_an_unsure_one_says_that(box):
    write(box, NOON, rows(120, [(70, 80)]), [()] * 120)
    assert '"in"' not in line(box, 0) and '"in":[],"who":"","also":"","sum"' in line(box, 1)


def test_there_are_no_more_rooms_in_a_minute_than_signs(box):
    ids = [f"r{i:06x}" for i in range(40)]
    write(box, NOON, rows(40, [(0, 40)]), [(r, ids[0]) if i else (r,) for i, r in enumerate(ids)])
    said = json.loads(line(box))
    assert said["in"] == ids[:36] and said["who"] == book._SIGNS and len(said["also"]) == 3 * 39 + 1
    assert [r[0] if r else "" for r in book.lit(said, 40)][34:38] == [ids[34], ids[35], "", ""]


@pytest.mark.parametrize("said, second", [
    ({"in": "r0c17c4"}, None), ({}, None), ({"in": None}, None), ({"in": []}, ()), ({"in": [KITCHEN]}, ()),
    ({"in": [KITCHEN], "who": 5, "also": ["0"]}, ()), ({"in": [KITCHEN], "who": "z"}, ()), ({"in": ["<b>", KITCHEN], "who": "0", "also": "1"}, ("", KITCHEN)),
    ({"in": [KITCHEN, HALL], "who": "0", "also": "1-0111"}, (KITCHEN, HALL, KITCHEN)), ({"in": [7], "who": "0"}, ())])
def test_a_room_that_makes_no_sense_is_none(said, second):
    got = book.lit(said, 2)
    assert got is None if second is None else got[0] == second and len(got) == 2


# --------------------------------------------------------------------------- a stretch
def test_a_stretch_has_the_rooms_of_exactly_its_seconds(box):
    lit = [(KITCHEN, HALL)] * 50 + [("", HALL)] * 30 + [(STUDY,)] * 60 + [()] * 10
    write(box, NOON, rows(150, [(0, 150)]), lit)
    whole = book.collect(box, NOON, NOON + 150)
    assert len(whole["parts"]) == 1 and whole["parts"][0]["home"] == HOME
    assert seconds_of(whole) == {AT + i: r for i, r in enumerate(lit)}
    piece = book.collect(box, NOON + 45, NOON + 100)
    assert seconds_of(piece) == {AT + i: lit[i] for i in range(45, 100)}
    assert piece["rooms"] == {KITCHEN: "Kitchen", HALL: "Hall", STUDY: "Study"}
    assert "STORE" not in piece["rooms"] and book.collect(box, NOON + 145, NOON + 150)["rooms"] == {}


def test_a_gap_and_another_picture_leave_every_second_its_rooms(box):
    write(box, NOON, rows(60, [(0, 60)]), [(KITCHEN,)] * 60)
    write(box, NOON + 63, rows(57, [(0, 57)]), [(HALL, KITCHEN)] * 57, begin=False)              # three seconds are missing
    renamed = points()
    renamed[1]["name"] = "desk lamp"
    book.append(box, [{"k": "map", "at": NOON + 100, "run": "a1b2c3", "points": renamed}])
    got = book.collect(box, NOON, NOON + 120)
    assert [(p["at"] - NOON, len(p["rows"])) for p in got["parts"]] == [(0, 100), (100, 20)]
    assert got["parts"][0]["who"][58:65] == "00---11" and got["parts"][0]["also"][3 * 58:3 * 65] == "-" * 15 + "0--0--"
    assert seconds_of(got) == {**{AT + i: (KITCHEN,) for i in range(60)}, **{AT + i: (HALL, KITCHEN) for i in range(63, 120)}}
    assert got["parts"][1]["in"] == [HALL, KITCHEN] and got["parts"][1]["who"] == "0" * 20


def test_what_moved_before_rooms_were_noted_stays_apart_from_what_moved_since(box):
    """The page says "In which room was not noted then." for the one and nothing for the other."""
    write(box, NOON, rows(180, [(10, 20), (130, 140)]))                       # the program from before
    write(box, NOON + 180, rows(180, [(70, 80)]), [()] * 180, begin=False)
    got = book.collect(box, NOON, NOON + 360)
    assert [(p["at"] - NOON, len(p["rows"]), "in" in p) for p in got["parts"]] == [(0, 240, False), (240, 120, True)]
    calm = book.collect(box, NOON + 20, NOON + 130)
    assert [("in" in p, len(p["rows"])) for p in calm["parts"]] == [(False, 110)]          # nothing moved, nothing is said


def test_a_part_has_no_more_rooms_than_signs(box):
    ids = [f"r{i:06x}" for i in range(48)]
    write(box, NOON, rows(120, [(0, 120)]), [(ids[i % 24],) for i in range(60)] + [(ids[24 + i % 24],) for i in range(60)])
    got = book.collect(box, NOON, NOON + 120)
    assert [len(p["in"]) for p in got["parts"]] == [24, 24] and len(seconds_of(got)) == 120
    assert all(r and r[0] in ids for r in seconds_of(got).values())


def test_a_saved_stretch_comes_back_with_its_rooms_and_their_names_of_then(box):
    write(box, NOON, rows(100, [(0, 100)]), [(KITCHEN, HALL)] * 40 + [()] * 60,
          events=[{"at": AT, "lasts": 40, "room": "Kitchen", "in": KITCHEN}])
    contents = {**book.collect(box, NOON, NOON + 100), "name": "x", "made": NOON}
    id_ = book.new_id(NOON)
    book.save(box, id_, contents)
    assert book.load(box, id_) == {**contents, "id": id_}
    room_book.rename(box, KITCHEN, "Galley")
    room_book.join(box, HALL, STUDY)
    got = radar_record.hour(box, id_, 0)
    assert got["names"] == {KITCHEN: "Galley", STUDY: "Study"} and got["home"] == HOME == got["parts"][0]["home"]
    assert got["parts"][0]["in"] == [KITCHEN, STUDY] and [e["room"] for e in got["events"]] == ["Galley"]
    room_book.make_again(box, room_book.Book(net=NET))                        # the list knows none of them any more
    got = radar_record.hour(box, id_, 0)
    assert got["names"] == {KITCHEN: "Kitchen", HALL: "Hall"} and got["home"] == "" and got["parts"][0]["home"] == HOME
    assert [(e["in"], e["room"]) for e in got["events"]] == [(KITCHEN, "Kitchen")]
    contents["rooms"] = {}                                                    # ... and nobody has written them down
    book.save(box, id_, contents)
    assert radar_record.hour(box, id_, 0)["names"] == {KITCHEN: "Kitchen", HALL: radar_record.NAMELESS}


def test_a_home_that_became_one_with_another_is_that_one_in_saved_stretches(box):
    write(box, NOON, rows(60, [(0, 30)]), [(KITCHEN,)] * 60)
    write(box, NOON + 100, rows(60), run="b1b2c3")
    book.save(box, id_ := book.new_id(NOON), book.collect(box, NOON, NOON + 160))
    merged = room_book.load(box)
    room_book.make_again(box, merged._replace(
        homes=(room_book.Home(OTHER, (OTHER_NET, NET)),),
        rooms=tuple(room_book.Room(r.id, r.name, OTHER) for r in merged.rooms)))
    got = radar_record.hour(box, id_, 0)
    assert got["home"] == OTHER and [p["home"] for p in got["parts"]] == [OTHER, OTHER]        # the calm part as well


def test_a_room_that_went_to_another_home_does_not_take_what_was_recorded_along(box):
    write(box, NOON, rows(60, [(0, 30)]), [(KITCHEN, HALL)] * 60)
    book.save(box, id_ := book.new_id(NOON), book.collect(box, NOON, NOON + 60))
    now = room_book.load(box)
    room_book.make_again(box, now._replace(rooms=tuple(r if r.id != HALL else room_book.Room(HALL, "Hall", OTHER) for r in now.rooms)))
    got = radar_record.hour(box, id_, 0)
    assert got["home"] == HOME == got["parts"][0]["home"] and got["names"] == {KITCHEN: "Kitchen", HALL: "Hall"}


@pytest.mark.parametrize("since", [0, 1800, 3599, 3600, 5000, 7199])
def test_an_hour_of_a_record_has_the_rooms_of_that_hour(box, since):
    lit = [((KITCHEN, HALL, STUDY)[i // 7 % 3],) if i % 50 < 30 else () for i in range(7200)]
    write(box, NOON, rows(7200, [(0, 7200)]), lit)
    book.save(box, id_ := book.new_id(NOON), book.collect(box, NOON, NOON + 7200))
    got = radar_record.hour(box, id_, since)
    assert seconds_of(got) == {AT + i: lit[i] for i in range(since, min(7200, since + 3600))}
    assert set(got["names"]) == {KITCHEN, HALL, STUDY} and "sum" not in got


def test_hostile_rooms_lose_what_cannot_be(box):
    write(box, NOON, rows(60, [(0, 60)]), [(KITCHEN,)] * 60)
    contents = book.collect(box, NOON, NOON + 60)
    part = contents["parts"][0]
    bad = {**part, "home": "../x", "in": [KITCHEN, "<b>", 5], "who": "0123" + "0" * 500, "also": {"x": 1},
           "floors": [["f1", "x"]], "things": {"d1": 1}, "points": [{**p, "one": "<b>"} for p in part["points"]]}
    book.save(box, id_ := book.new_id(NOON), {**contents, "parts": [bad], "rooms": {KITCHEN: "<b>K</b>\n", "x": "y", HALL: 7}})
    got = book.load(box, id_)
    part, = got["parts"]
    assert (part["home"], part["in"], part["who"][:5], len(part["who"]), part["also"]) == ("", [KITCHEN], "0---0", 60, "")
    assert not {"floors", "things"} & set(part) and got["rooms"] == {KITCHEN: "<b>K</b>"} and not any("one" in p for p in part["points"])


def test_the_clock_that_is_set_moves_the_rooms_along(box):
    lit = [(KITCHEN,)] * 60 + [()] * 60
    write(box, NOON, rows(120, [(0, 120)]), lit, end="off", events=[{"at": AT, "lasts": 60, "room": "Kitchen", "in": KITCHEN}])
    book.shift(box, "a1b2c3", [86400 * 3])
    got = book.collect(box, NOON + 86400 * 3, NOON + 86400 * 3 + 120)
    assert seconds_of(got) == {AT + 86400 * 3 + i: r for i, r in enumerate(lit)} and got["events"][0]["in"] == KITCHEN
    assert book.overview(box, NOON + 86400 * 3, NOON + 86400 * 3 + 120, 2)["slots"] == "ii"
    assert all(book._sums(x.encode()) for x in text(box).splitlines() if '"rows"' in x)


# --------------------------------------------------------------------------- what happened, and the last ten minutes
def test_what_happened_is_told_with_the_names_of_today(box):
    write(box, NOON, rows(60), events=[{"at": AT + 5, "lasts": 9, "room": "Kitchen", "in": KITCHEN},
                                       {"at": AT + 20, "lasts": 9, "room": "Store"},                  # of before: only a word
                                       {"at": AT + 40, "lasts": 9, "room": "Cellar"}])
    room_book.rename(box, KITCHEN, "Galley")
    room_book.rename(box, STORE, "Pantry")
    got = radar_record.log(box, NOON, NOON + 60, 10)
    assert [(e["in"], e["room"]) for e in got["events"]] == [("", "Cellar"), (STORE, "Pantry"), (KITCHEN, "Galley")]
    assert got["names"] == {STORE: "Pantry", KITCHEN: "Galley"}
    room_book.delete(box, KITCHEN)
    assert [e["room"] for e in book.events(box, NOON, NOON + 30)] == ["Kitchen", "Pantry"]     # one that is gone: as it was called then
    table = "".join(radar_record.happened(box, NOON, NOON + 60))
    assert "Kitchen" in table and KITCHEN not in table


def test_after_a_restart_the_last_ten_minutes_have_their_rooms(box):
    write(box, NOON, rows(60, [(0, 3)]))
    write(box, NOON + 60, rows(60, [(0, 3)]), [(KITCHEN, HALL), (), ("", STUDY)] + [()] * 57, begin=False,
          events=[{"at": AT + 60, "lasts": 3, "room": "Kitchen", "in": KITCHEN}, {"at": AT, "lasts": 3, "room": "Hall"}])
    got = book.recent(box, NET, NOON + 130)
    assert [len(row) for _, row in got["rows"]][:4] == [5, 5, 5, 2]                       # of before: nobody noted it
    assert [row[5] for _, row in got["rows"][60:63]] == [[KITCHEN, HALL], [""], ["", STUDY]]
    assert [(e["in"], e["room"]) for e in got["events"]] == [(HALL, "Hall"), (KITCHEN, "Kitchen")]


# --------------------------------------------------------------------------- several lines, one device
def test_lines_that_are_one_device_today_are_told_as_one_and_written_down_apart(box):
    write(box, NOON, rows(60, [(0, 30)]), [(KITCHEN,)] * 60, events=[{"at": AT, "lasts": 30, "lines": ["d1", "router", "d2"]}])
    was = book.collect(box, NOON, NOON + 60)
    assert not any("one" in p for p in was["parts"][0]["points"])
    device_bonds.change(box, Bonds.bind, [IDS[0], IDS[1]])
    got = book.collect(box, NOON, NOON + 60)
    assert {p["key"]: p.get("one") for p in got["parts"][0]["points"]} == {"router": "router", "d1": "router", "d2": None, "d3": None}
    assert got["parts"][0]["rows"] == was["parts"][0]["rows"] and got["parts"][0]["keys"] == was["parts"][0]["keys"]
    assert [e["lines"] for e in book.events(box, NOON, NOON + 60)] == [["lamp", "camera"]]          # each device once
    book.save(box, id_ := book.new_id(NOON), got)
    table = "".join(radar_record.download(box, book.load(box, id_), "seconds.csv")).splitlines()
    assert table[0] == "Time,State,\"Room, likely\",Or here,router,lamp,camera,Sam's phone"            # a column for each line
    device_bonds.change(box, Bonds.take_apart, [IDS[1]])
    assert book.collect(box, NOON, NOON + 60) == was and len(book.recent(box, NET, NOON + 70)["keys"]) == 4
    assert {p["key"]: p.get("one") for p in book.load(box, id_)["parts"][0]["points"]}["d1"] == "router"   # saved is saved


# --------------------------------------------------------------------------- the last hour by room
def test_the_last_hour_by_room(box):
    start = AT // 60 * 60
    write(box, start, rows(60, [(0, 45)]), [(KITCHEN, HALL)] * 30 + [("", HALL)] * 15 + [()] * 15)
    write(box, start + 60, [["p", ""]] * 60, begin=False)                                 # paused: nothing was measured
    write(box, start + 120, rows(60, [(0, 6)]), begin=False)                               # by the program from before
    write(box, start + 180, rows(60, [(0, 60)]), [(STORE,)] * 60, begin=False)
    write(box, start, rows(300, [(0, 300)]), [(KITCHEN,)] * 300, net=OTHER_NET, run="b1b2c3")    # in another home
    room_book.delete(box, STORE)
    room_book.join(box, KITCHEN, STUDY)
    got = radar_record.rooms(box, start + 4 * 60 + 10)
    assert (got["n"], got["step"], got["from"]) == (60, 60, start - 55 * 60) and len(got["noted"]) == 60
    assert got["noted"][-5:] == [.75, None, .1, 1.0, None] and got["noted"][:55] == [None] * 55
    assert list(got["rooms"]) == [STUDY, HALL, STORE]                                      # the one that is gone comes last
    assert got["rooms"][STUDY][-5:] == [.5, None, 0.0, 0.0, None] == [x if x is None else x for x in got["rooms"][STUDY][-5:]]
    assert got["rooms"][HALL][-5:] == [0.0, None, 0.0, 0.0, None] and got["rooms"][STORE][-5:] == [0.0, None, 0.0, 1.0, None]
    assert got["names"] == {STUDY: "Study", HALL: "Hall", STORE: "Store"}
    assert radar_record.rooms(config(box.root / "nowhere"), NOON) == {
        "from": start - 59 * 60, "step": 60, "n": 60, "rooms": {}, "noted": [None] * 60, "names": {}}


# --------------------------------------------------------------------------- downloads
def test_the_tables_have_the_rooms_by_their_names(box):
    write(box, NOON, rows(60, [(0, 3)]), [(KITCHEN, HALL, STUDY), ("", HALL), ()] + [()] * 57,
          events=[{"at": AT, "lasts": 3, "room": "Kitchen", "in": KITCHEN}])
    book.save(box, id_ := book.new_id(NOON), book.collect(box, NOON, NOON + 60))
    rec = book.load(box, id_)
    room_book.rename(box, HALL, "=Hall")                                                   # no formula in a spreadsheet
    lines = "".join(radar_record.download(box, rec, "seconds.csv")).splitlines()
    assert lines[0].startswith("Time,State,\"Room, likely\",Or here,router")
    assert lines[1].split(",", 1)[1].startswith("moving,Kitchen,\"'=Hall, Study\"") and ",moving,,'=Hall," in lines[2]
    assert ",moving,,," in lines[3] and ",still,,," in lines[4]
    whole = json.loads(b"".join(radar_record.download(box, rec, "record.json")))
    assert whole["rooms"] == {KITCHEN: "Kitchen", HALL: "=Hall", STUDY: "Study"} and whole["parts"][0]["who"] == "0"
    for word in ("`who`", "`also`", "`rooms`", "home:", "`one`"):
        assert word in whole["help"]


def test_without_rooms_a_table_looks_as_before(box):
    write(box, NOON, rows(60, [(0, 3)]))
    rec = book.collect(box, NOON, NOON + 60)
    assert "".join(radar_record.download(box, rec, "seconds.csv")).startswith("Time,State,router,lamp,")


# --------------------------------------------------------------------------- the program from before
@pytest.fixture(scope="module")
def older(tmp_path_factory):
    """``motion_book.py`` of the program that was live before this one, out of the history."""
    root = Path(__file__).resolve().parents[2]
    try:
        code = subprocess.run(["git", "-C", str(root), "show", f"{BEFORE}:core/radio/motion_book.py"], check=True,
                              capture_output=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        pytest.skip("this copy has no history")
    path = tmp_path_factory.mktemp("before") / "older_book.py"
    path.write_bytes(code)
    spec = importlib.util.spec_from_file_location("older_book", path)
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules["older_book"] = module
    spec.loader.exec_module(module)
    assert not hasattr(module, "lit")
    yield module
    del sys.modules["older_book"]


def test_the_program_from_before_reads_the_new_days(box, older):
    seconds = rows(300, [(0, 50), (100, 260)])
    write(box, NOON, seconds, [(KITCHEN, HALL)] * 150 + [("", STORE)] * 150, end="off",
          events=[{"at": AT, "lasts": 50, "room": "Kitchen", "in": KITCHEN}, {"at": AT + 100, "lasts": 160}])
    book.shift(box, "a1b2c3", [3600])                                                       # and those whose clock was set
    at = NOON + 3600
    was = older.collect(box, at, at + 300)
    now = book.collect(box, at, at + 300)
    assert [p["rows"] for p in was["parts"]] == [seconds] and was["sum"] == now["sum"]
    assert older.overview(box, at, at + 300, 5) == book.overview(box, at, at + 300, 5)
    assert older.noted(box, at, at + 300) and older.kept(box) == book.kept(box)
    assert [e["room"] for e in older.events(box, at, at + 300)] == ["Kitchen", ""]
    assert [row[:2] for _, row in older.recent(box, NET, at + 310)["rows"]] == [row[:2] for row in seconds]
    assert all(older._sums(x.encode()) for x in text(box).splitlines() if '"rows"' in x)


def test_the_program_from_before_moves_the_new_lines_and_loses_nothing(box, older):
    """It is started again for a day, and somebody sets the clock then: the rooms are still in the lines."""
    lit = [(KITCHEN,)] * 60
    write(box, NOON, rows(60, [(0, 60)]), lit, events=[{"at": AT, "lasts": 60, "room": "Kitchen", "in": KITCHEN}])
    older.shift(box, "a1b2c3", [600])
    got = book.collect(box, NOON + 600, NOON + 660)
    assert list(seconds_of(got).values()) == lit and got["events"][0]["in"] == KITCHEN


def test_the_program_from_before_opens_a_new_saved_stretch(box, older):
    write(box, NOON, rows(200, [(0, 100)]), [(KITCHEN, HALL)] * 200)
    book.save(box, id_ := book.new_id(NOON), {**book.collect(box, NOON, NOON + 200), "name": "x"})
    got, now = older.load(box, id_), book.load(box, id_)
    assert [p["rows"] for p in got["parts"]] == [p["rows"] for p in now["parts"]] and got["sum"] == now["sum"]
    assert older.saved(box) == book.saved(box)


def test_what_the_program_from_before_wrote_and_saved_is_read_as_it_was(box, older):
    lines = [{"k": "on", "at": NOON, "run": "a1b2c3", "net": NET, "wifi": "Lab-WiFi"},
             {"k": "map", "at": NOON, "run": "a1b2c3", "points": points()},
             *(older.rows_line(AT + i, "a1b2c3", ["router", "d1", "d2", "d3"], rows(60, [(5, 50)])) for i in (0, 60)),
             {"k": "event", "at": AT + 5, "run": "a1b2c3", "lasts": 45, "much": False, "speed": "walk", "lines": ["d1"],
              "on": False, "room": "Kitchen"}]
    older.append(box, lines)
    was, now = older.collect(box, NOON, NOON + 120), book.collect(box, NOON, NOON + 120)
    assert [{k: v for k, v in p.items() if k != "home"} for p in now["parts"]] == was["parts"]      # and nothing about rooms
    assert [(e["room"], e["in"]) for e in now["events"]] == [("Kitchen", KITCHEN)]
    older.save(box, id_ := book.new_id(NOON), was)
    got = book.load(box, id_)
    assert [{k: v for k, v in p.items() if k != "home"} for p in got["parts"]] == was["parts"] and got["rooms"] == {}
    assert radar_record.hour(box, id_, 0)["names"] == {} and radar_record.hour(box, id_, 0)["events"][0]["room"] == "Kitchen"


# --------------------------------------------------------------------------- nothing of the plan
RECTANGLE = re.compile(r'\["f[1-9][0-9]?",-?\d+,-?\d+,\d+,\d+\]')


def test_nothing_of_the_plan_is_in_a_day_a_stretch_or_a_table(box):
    from core.radio import floor_plan
    plan, why = floor_plan.Plan().changed({"rooms": {KITCHEN: ["f1", 0, 0, 9, 7]}, "things": {IDS[1]: [KITCHEN, .123, .456]}},
                                          [KITCHEN], NOON)
    assert why == ""
    floor_plan.change(box, lambda plans: plans.put(HOME, plan))
    assert RECTANGLE.search(floor_plan.path(box).read_text())
    write(box, NOON, rows(60, [(0, 60)]), [(KITCHEN,)] * 60)
    book.save(box, id_ := book.new_id(NOON), book.collect(box, NOON, NOON + 60))
    rec = book.load(box, id_)
    all_ = [text(box), json.dumps(radar_record.hour(box, id_, 0), separators=(",", ":")), json.dumps(radar_record.rooms(box, NOON + 60)),
            json.dumps(radar_record.log(box, NOON, NOON + 60, 10)),
            *(b"".join(x.encode() if isinstance(x, str) else x for x in radar_record.download(box, rec, f)).decode() for f in radar_record.TYPES)]
    for said in all_:
        assert not RECTANGLE.search(said) and '"things"' not in said and '"floors"' not in said and "0.456" not in said
