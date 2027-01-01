# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the card remembers of the rooms, from one end to the other: somebody has walked through three invented rooms
and goes about in them; the program is started again, the clock is set, devices are put together and taken apart,
rooms get other names. And nothing of the plan of the home gets into what can be given to others."""
import csv
import io
import json
import re
import shutil
from types import SimpleNamespace

import pytest

from core import device_bonds
from core.device_bonds import Bonds
from core.radio import floor_plan, motion_book as book, room_book
from core.radio.motion_past import LETTERS
from dashboard import radar_record
from tests.radio.helpers import sim
from tests.radio.simrooms import ROOMS, Home
from tests.radio.test_motion_do_plan import new_lab, rooms_of

RECTANGLE = re.compile(r'\[\s*"f[1-9][0-9]?",\s*-?\d+,\s*-?\d+,\s*\d+,\s*\d+\s*\]')
THREE = (sim.ROUTER.lower(), sim.LAMP.lower(), sim.CAMERA.lower())


@pytest.fixture(scope="module")
def story(tmp_path_factory):
    """He was in the Kitchen, then nobody moved, then he was in the Lab. Then the program ended. It is lived through
    once; each test goes on from there in a copy."""
    root = tmp_path_factory.mktemp("lived")
    lab = new_lab(root).run(4)
    ids = dict(zip(ROOMS, rooms_of(lab, *ROOMS)))
    said = lab.ask("motion", "plan").data
    assert lab.ask("motion", "plan_put", rev=0, floors=[["f1", "My flat"]], rooms=said["rooms"], things={}).ok
    assert lab.ask("motion", "on").ok
    lab.run(3)
    house = Home(lab)
    lab.run(8)
    house.walks(seconds=7)
    assert lab.ask("motion", "walk_done").ok
    house.he("")
    lab.run(12)
    start = lab.time
    for room, seconds in (("Kitchen", 22), ("", 15), ("Lab", 16), ("", 10)):
        house.he(room)
        lab.run(seconds)
    past = lab.ask("motion", "past").data
    lab.engine.close()
    return SimpleNamespace(root=root, ids=ids, start=start, end=lab.time, past=past)


@pytest.fixture
def begin(story, tmp_path):
    """``begin(60)``: the program begins again so many seconds after the end. ``clock``: is the time of day right?
    Once more goes on from where the last one ended."""
    root, at = tmp_path / "box", [story.end, None]
    shutil.copytree(story.root, root)

    def start(seconds, clock=True):
        if at[1]:
            at[0] = at[1].time
            at[1].engine.close()
        lab = at[1] = new_lab(root)
        lab.time = at[0] + seconds
        if not clock:
            lab.engine.clock_set = root / "nobody has set it"
        return lab.run(9)
    return start


def named(past):
    """How many seconds each room was named in the last ten minutes."""
    out = {}
    for row in past["rows"]:
        if row[0] in "mM" and len(row) > 5 and row[5][0] >= 0:
            name = past["names"][past["in"][row[5][0]]]
            out[name] = out.get(name, 0) + 1
    return out


def past_of(lab):
    return lab.ask("motion", "past").data


# --------------------------------------------------------------------------- the last ten minutes
def test_who_looks_back_sees_in_which_room_it_was_also_after_a_restart(story, begin):
    was = story.past
    assert named(was)["Kitchen"] >= 16 and named(was)["Lab"] >= 10
    assert [(e["room"], e["in"]) for e in was["events"][:2]] == [("Lab", story.ids["Lab"]), ("Kitchen", story.ids["Kitchen"])]
    lab = begin(60)
    past, ago = past_of(lab), lab.view("motion")["ago"]
    assert named(past) == named(was)
    assert [(e["room"], e["lasts"]) for e in past["events"]] == [(e["room"], e["lasts"]) for e in was["events"]]
    assert (ago[story.ids["Lab"]], ago[story.ids["Kitchen"]]) == (60, 90)      # 65 to 85 and 95 to 115, in steps of 30 s
    room_book.rename(lab.config, story.ids["Kitchen"], "Galley")
    room_book.delete(lab.config, story.ids["Lab"])
    assert named(past_of(lab)) == {"Galley" if k == "Kitchen" else k: n for k, n in named(was).items()}       # it was there then
    room_book.join(lab.config, story.ids["Kitchen"], story.ids["Hall"])
    past = past_of(lab)
    assert story.ids["Kitchen"] not in past["in"] and named(past)["Hall"] >= 16
    lab = begin(3600)
    assert not set(story.ids.values()) & set(lab.view("motion")["ago"]) and named(past_of(lab)) == {}


def test_nothing_on_the_card_has_an_age_before_somebody_has_set_the_clock(begin):
    """The box was off for five hours, and it has no clock of its own: it goes on with the time at which it was
    switched off."""
    lab = begin(5, clock=False)
    assert lab.view("motion")["ago"] == {} and past_of(lab)["events"] == []
    lab.set_clock(5 * 3600)
    lab.run(3)
    past = past_of(lab)
    assert lab.view("motion")["ago"] == {} and named(past) == {}
    assert [e["room"] for e in past["events"]][:2] == ["Lab", "Kitchen"] and past["events"][0]["ago"] > 5 * 3600


def test_what_came_back_by_a_wrong_clock_is_told_anew(begin):
    """Everybody took the time for the right one, and then somebody set it."""
    lab = begin(5)
    assert named(past_of(lab))["Kitchen"] >= 16 and len(lab.view("motion")["ago"]) >= 2
    lab.set_clock(5 * 3600)
    lab.run(3)
    past = past_of(lab)
    assert lab.view("motion")["ago"] == {} and named(past) == {} and past["events"][0]["ago"] > 5 * 3600
    lab.set_clock(-10 * 3600)                                  # all of it seems to be of tomorrow now
    lab.run(3)
    assert past_of(lab)["events"] == [] and lab.view("motion")["ago"] == {}


def test_who_went_through_three_rooms_has_all_of_them_in_the_list_also_after_a_restart(story, begin):
    lab = begin(700)
    house = Home(lab)
    start = lab.time
    for room, seconds in (("Kitchen", 10), ("Hall", 10), ("Lab", 9), ("", 10)):
        house.he(room)
        lab.run(seconds)
    [event] = [e for e in past_of(lab)["events"] if e["ago"] < 60]
    assert (event["room"], event["in"]) == ("Kitchen, Hall, Lab", "") and "through" not in event
    room_book.rename(lab.config, story.ids["Kitchen"], "Galley")
    assert past_of(lab)["events"][0]["room"] == "Galley, Hall, Lab", "as it is called today"
    lab = begin(60)                                            # the card has the words of then
    assert past_of(lab)["events"][0]["room"] == "Kitchen, Hall, Lab" and past_of(lab)["events"][0]["in"] == ""
    told = radar_record.log(lab.config, start, lab.time, 60)
    assert [(e["room"], e["in"]) for e in told["events"]] == [("Kitchen, Hall, Lab", "")]
    table = list(csv.reader(io.StringIO("".join(radar_record.happened(lab.config, start, lab.time)))))
    assert [row[5] for row in table] == ["Room, likely", "Kitchen, Hall, Lab"]


# --------------------------------------------------------------------------- lines and devices
def test_lines_that_were_one_device_for_a_while_are_all_there_when_they_are_taken_apart(begin):
    """Every LINE goes on being written, bound or not: in the strip, in the table of seconds, and after a restart."""
    lab = begin(700)
    house = Home(lab)
    start = lab.time
    device_bonds.change(lab.config, Bonds.bind, THREE)
    house.he("Kitchen")
    lab.run(60)
    house.he("")
    lab.run(60)
    device_bonds.change(lab.config, Bonds.take_apart, THREE)
    lab.run(3)
    end = lab.time
    lines = [x.key for x in lab.engine.parts["motion"].run.lines.all.values() if x.ident in THREE]
    past = past_of(lab)
    assert len(lines) == 3 and set(lines) <= set(past["keys"])
    for key in lines:
        at = past["keys"].index(key)
        assert all(row[1][at:at + 1] in LETTERS and row[1][at:] for row in past["rows"][-118:-5] if row[0] in "smM"), key
    assert lab.ask("motion", "record_save", **{"from": start, "to": end, "name": "bound"}).ok
    lab.run(3)
    rec = book.load(lab.config, book.saved(lab.config)[0]["id"])
    table = list(csv.reader(io.StringIO("".join(radar_record.download(lab.config, rec, "seconds.csv")))))
    full = [name for i, name in enumerate(table[0]) if i > 1 and sum(row[i] != "" for row in table[1:]) >= len(table) - 12]
    assert len(full) >= 3, table[0]
    back = book.recent(lab.config, sim.ROUTER, end)
    for id_ in THREE:
        at = next(i for i, k in enumerate(back["keys"]) if back["ids"].get(k) == id_)
        told = [row[1][at:at + 1] for second, row in back["rows"] if start + 5 < second < end - 5 and row[0] in "smM"]
        assert len(told) > 90 and all(c and c in LETTERS for c in told), id_


# --------------------------------------------------------------------------- what can be given to others
def test_a_day_a_record_and_every_table_say_the_room_and_never_where_it_lies(story, begin):
    lab = begin(30)
    plan = floor_plan.path(lab.config).read_text()
    assert RECTANGLE.search(plan) and "My flat" in plan
    assert lab.ask("motion", "record_save", **{"from": story.start, "to": story.end, "name": "an evening"}).ok
    lab.run(3)
    id_ = book.saved(lab.config)[0]["id"]
    rec = book.load(lab.config, id_)
    hour = radar_record.hour(lab.config, id_, 0)
    log = radar_record.log(lab.config, story.start, story.end, 20)
    last = radar_record.rooms(lab.config, lab.time)
    assert set(hour["names"].values()) >= {"Kitchen", "Lab"} and hour["home"] == hour["parts"][0]["home"] != ""
    assert [e["room"] for e in log["events"]] == ["Lab", "Kitchen"]
    assert 16 / 60 <= sum(x or 0 for x in last["rooms"][story.ids["Kitchen"]]) <= 40 / 60 and sum(x or 0 for x in last["noted"]) > .6
    given = {"the days": "".join(p.read_text() for _, p, _ in book.days(lab.config)), "log": json.dumps(log), "hour": json.dumps(last),
             "record": json.dumps(hour), "saved": json.dumps(rec), "past": json.dumps(past_of(lab)), "view": json.dumps(lab.view("motion")),
             **{f: "".join(x if isinstance(x, str) else x.decode() for x in radar_record.download(lab.config, rec, f)) for f in radar_record.TYPES}}
    for what, said in given.items():
        assert not RECTANGLE.search(said) and "My flat" not in said and '"floors"' not in said and '"things": {' not in said, what
        if what != "the days":
            assert not any(mac in said.lower() for mac in THREE), what
    assert "Kitchen" in given["seconds.csv"] and "Kitchen" in given["events.csv"]
