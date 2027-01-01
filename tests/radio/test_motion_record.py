# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the movement radar notes by itself: when it writes, what a restart, a full card and a clock
that is set do to it, the stretches that somebody saves, and that nobody else's devices are in it."""
from __future__ import annotations

import builtins
import json
import os
import random
import time

import pytest

from core.radio import files, motion_book as book, motion_record, room_book
from core.radio.motion_lines import EDGE
from core.radio.motion_past import LETTERS, TREMBLES, Past
from core.radio.motion_record import Records
from tests.radio.helpers import sim
from tests.radio.radar_noted import IDS, NAMES, NET, NOON, Box, points, text
from tests.radio.test_motion_live import lab_, on, part

KEYS = ("router", "d1", "d2", "d3")
MIDNIGHT = time.mktime((2026, 12, 30, 0, 0, 0, 0, 0, -1))
CLOUD = {"x": .123, "y": -.4, "rx": .2, "ry": .1, "turn": 33.4, "heat": .77}


class Loud(set):
    def add(self, name):
        raise AssertionError(f"{name} raised")


class Radar:
    """The part, as far as the notes are concerned: it says every second what it shows."""

    def __init__(self, root, at=NOON, on=True, **settings):
        self.box = Box(root, at)
        if settings:
            files.write_json(files.folder(self.box.config) / "motion-records.json",
                             {"v": 1, "days": 7, "plan": None, **settings}, durable=True)
        self.records = Records(self.box)
        self.records.start()
        self.records.stumbled = Loud()                  # a test must not pass over a mistake
        self.scene, self.on, self.begun = points(), False, []
        if on:
            self.switch_on()

    def switch_on(self):
        self.records.begin(NET, "Lab-WiFi")
        self.begun.append(self.records._run)
        self.on, self.n = True, 0

    def off(self, why="off"):
        self.records.end(why)
        self.on = False
        return self

    def run(self, seconds, state="s", **more):
        for _ in range(seconds):
            self.box.time, self.box.steady = self.box.time + 1, self.box.steady + 1
            self.box.turn()
            if self.on:
                moving = state in "mM"
                shares = {k: (.8 if moving and i % 2 else .1) for i, k in enumerate(KEYS)}
                told = {"clouds": [CLOUD], "speed": "walk"} if moving else {}
                self.records.second(self.box.time, state, **{"shares": shares, **told, **more})
                if self.n % 5 == 0:
                    self.records.scene(self.scene)
                self.n += 1
            self.records.tick(self.box.time)
        return self

    def set_clock(self, seconds):
        self.box.time += seconds
        self.records.clock_moved(seconds)
        return self

    def ask(self, verb, **args):
        answer = self.records.act(f"record_{verb}", args, "test")
        self.box.turn()
        self.box.turn()
        return answer

    @property
    def view(self):
        return self.records.view(self.box.time)

    def lines(self, kind=None):
        got = [json.loads(line) for line in text(self.box.config).splitlines()]
        return [x for x in got if kind in (None, x["k"])]

    def all(self, before=book.DAY):
        return book.collect(self.box.config, self.box.time - before, self.box.time + 1)


@pytest.fixture
def radar(tmp_path):
    return Radar(tmp_path)


def states(rec):
    return "".join(row[0] for part in rec["parts"] for row in part["rows"])


# --------------------------------------------------------------------------- which rooms were lit
KITCHEN, HALL = "r0c17c4", "r0a11aa"


def test_the_rooms_of_a_movement_are_noted_second_for_second(radar):
    room_book.make_again(radar.box.config, room_book.Book(tuple(
        room_book.Room(i, n, "h1a2b3c") for i, n in ((KITCHEN, "Kitchen"), (HALL, "Hall"))), (room_book.Home("h1a2b3c", (NET,)),), NET))
    radar.run(20).run(15, "m", rooms=(KITCHEN, HALL)).run(5, "m", rooms=("", HALL)).run(4, "m").run(80, rooms=(KITCHEN,))
    part, = radar.all()["parts"]
    said = book.lit(part, len(part["rows"]))
    assert said[20:44] == [(KITCHEN, HALL)] * 15 + [("", HALL)] * 5 + [()] * 4 and not any(said[:20] + said[44:])      # calm: none
    assert ["in" in x for x in radar.lines("rows") if x["sum"]["m"]] == [True] * sum(x["sum"]["m"] > 0 for x in radar.lines("rows"))
    assert not any("in" in x for x in radar.lines("rows") if not x["sum"]["m"])
    newest = radar.lines("event")[-1]
    assert (newest["room"], newest["in"], newest["lasts"]) == ("Kitchen", KITCHEN, 24)      # named for more than half of it


def test_a_movement_names_three_devices_and_not_three_lines_of_one(radar):
    """The router is there three times; while it is one device on the page it is named once."""
    radar.scene = points((*NAMES, "television"))
    shares = {"router": .5, "d1": .9, "d2": .8, "d3": .6, "d4": .7}
    radar.run(10).run(6, "m", shares=shares, of={"d1": "router", "d2": "router"}).run(10)
    assert radar.lines("event")[-1]["lines"] == ["router", "d4", "d3"]
    radar.run(6, "m", shares=shares).run(10)
    assert radar.lines("event")[-1]["lines"] == ["d1", "d2", "d4"]
    rows = [row for part in radar.all()["parts"] for row in part["rows"] if row[0] == "m"]
    assert len(rows) == 12 and len({row[1] for row in rows}) == 1 and len(rows[0][1]) == 5         # every line, as it was


# --------------------------------------------------------------------------- when it writes
def test_a_quiet_hour_is_sixty_lines(radar):
    radar.run(3600)
    lines = radar.lines("rows")
    assert len(lines) == 60 and {x["n"] for x in lines} == {60}
    assert states(radar.all()) == "s" * 3600


def test_a_movement_is_on_the_card_soon_after_it_began_and_ended(radar):
    radar.run(100)
    assert radar.lines("event") == []
    radar.run(3, "m")
    event, = radar.lines("event")
    assert (event["at"], event["lasts"], event["on"]) == (NOON + 101, 2, True)
    assert event["lines"] == ["d1", "d3"] and event["speed"] == "walk"
    radar.run(17, "M").run(6)
    assert [(e["lasts"], e["on"], e["much"]) for e in radar.lines("event")] \
        == [(2, True, False), (20, False, True)]
    assert states(radar.all())[-3:] == "sss"
    assert [e["on"] for e in radar.all()["events"]] == [False]


def test_a_long_movement_is_told_again_every_minute(radar):
    radar.run(200, "m")
    assert [e["lasts"] for e in radar.lines("event")] == [2, 62, 122, 182]


def test_a_single_second_is_told_when_it_is_over(radar):
    radar.run(30).run(1, "m").run(30)
    assert [(e["lasts"], e["on"]) for e in radar.lines("event")] == [(1, False)]


def test_what_moves_all_the_time_a_little_does_not_wear_out_the_card(radar, monkeypatch):
    writes, real = [], book.append
    monkeypatch.setattr(book, "append", lambda *a, **k: (writes.append(radar.box.steady),
                                                         real(*a, **k))[1])
    for _ in range(60):
        radar.run(3, "m").run(6)
    gaps = [b - a for a, b in zip(writes, writes[1:])]
    assert min(gaps) >= 10 and max(gaps) <= 60


def test_switching_off_writes_at_once(radar):
    radar.run(25).run(2, "m").off()
    assert states(radar.all()) == "s" * 25 + "mm"
    assert radar.lines()[-1]["why"] == "off" and not radar.lines("event")[-1]["on"]


def test_the_end_of_the_program_waits_for_the_card(radar, monkeypatch):
    radar.run(25)
    radar.box.hold = {"motion-notes"}                       # no worker comes back
    synced = []
    monkeypatch.setattr(book, "sync", synced.append)
    radar.off("stop")
    assert len(synced) == 1 and radar.lines()[-1]["why"] == "stop"


def test_a_power_cut_costs_a_minute_at_most(radar):
    radar.run(3600 + 59)                                    # and then nothing more is said
    assert len(states(radar.all())) == 3600


# --------------------------------------------------------------------------- what a second is
def test_a_second_comes_back_as_it_was_shown(radar):
    radar.run(5).run(1, "M", still=["d2"]).run(1, "u").run(1, "p", shares={}).off()
    rows = radar.all()["parts"][0]["rows"]
    assert rows[1] == ["s", "7777"] and rows[5] \
        == ["M", "7n7n", [[.12, -.4, .2, .1, 33, .8]], "walk", ["d2"]]
    assert [r[0] for r in rows] == list("sssssMup")


def test_a_share_is_noted_in_steps_that_change_nothing_that_counts():
    shares = [i / 1000 for i in range(1001)]
    noted = [LETTERS.index(motion_record._noted(s)) / 61 for s in shares]
    assert noted[0] == 0 and noted[-1] == 1 and noted == sorted(noted)
    assert all(abs(n - s) < (.03 if s > TREMBLES else .06) for n, s in zip(noted, shares))
    assert all(n >= EDGE for n, s in zip(noted, shares) if s >= 1.05 * EDGE)    # still disturbed
    assert motion_record._noted(-3) == "0" and motion_record._noted(7) == "z"


@pytest.mark.parametrize("off", [0, .0001, .4999, .5, .9999])
def test_seconds_that_come_a_bit_early_or_late_are_no_holes(tmp_path, off):
    radar = Radar(tmp_path, NOON + off)
    for i in range(300):
        wobble = (-1) ** i * .0004
        radar.box.time += wobble
        radar.run(1)
        radar.box.time -= wobble
    radar.off()
    assert states(radar.all()) == "s" * 300


def test_a_few_missing_seconds_are_holes_and_many_end_the_line(radar):
    radar.run(10)
    radar.box.time, radar.box.steady = radar.box.time + 3, radar.box.steady + 3
    radar.run(10)
    radar.box.time, radar.box.steady = radar.box.time + 40, radar.box.steady + 40
    radar.run(10).off()
    assert [(p["at"] - NOON, "".join(r[0] for r in p["rows"])) for p in radar.all()["parts"]] \
        == [(1, "s" * 10 + "---" + "s" * 10), (64, "s" * 10)]


def test_a_run_over_midnight_is_in_both_days_and_each_explains_itself(tmp_path):
    radar = Radar(tmp_path, MIDNIGHT - 95).run(90).run(10, "m").run(200).off()
    first, second = book.days(radar.box.config)
    second[1].write_bytes(second[1].read_bytes())
    os.unlink(first[1])                                     # the day before is gone
    got = radar.all()
    assert got["wifi"] == "Lab-WiFi" and got["parts"][0]["at"] == MIDNIGHT
    assert [p["name"] for p in got["parts"][0]["points"]] == list(NAMES)
    assert [m["what"] for m in got["marks"]] == ["off"]     # it only went on: no second "on"


def test_two_runs_in_a_day_have_names_of_their_own(radar):
    radar.run(30).off().run(100)
    radar.scene = points(("router", "camera"))
    radar.switch_on()
    radar.run(30, shares={"router": .1, "d1": .2}).off()
    assert [[p["name"] for p in part["points"]] for part in radar.all()["parts"]] \
        == [list(NAMES), ["router", "camera"]]


def test_going_on_without_an_end_closes_what_was_there(radar):
    """The board was started again and nobody said "off"."""
    radar.run(20, "m")
    radar.switch_on()
    radar.run(20).off()
    assert len({x["run"] for x in radar.lines()}) == 2
    assert states(radar.all()) == "m" * 20 + "s" * 20
    assert [e["on"] for e in radar.lines("event")][-1] is False


def test_other_lines_begin_another_event(radar):
    radar.run(20, "m")
    radar.records.cut()
    radar.run(20, "m").off()
    assert [(e["at"] - NOON, e["lasts"]) for e in radar.all()["events"]] == [(1, 20), (21, 20)]


# --------------------------------------------------------------------------- the picture
def test_the_picture_is_noted_only_when_it_has_changed(radar):
    radar.run(600)
    assert len(radar.lines("map")) == 1
    radar.scene[2]["x"] += .01
    radar.run(120)
    assert len(radar.lines("map")) == 1
    radar.scene[2]["name"] = "door camera"
    radar.run(120).off()
    assert len(radar.lines("map")) == 2
    assert [p["points"][2]["name"] for p in radar.all()["parts"]] == ["camera", "door camera"]


def test_a_place_that_changes_all_the_time_is_noted_every_ten_minutes(radar):
    for i in range(1900):
        radar.scene[1]["x"] = (i % 7) / 10
        radar.run(1)
    assert len(radar.lines("map")) == 4


def test_when_many_stand_elsewhere_it_is_noted_within_a_minute(radar):
    for i in range(300):
        for p in radar.scene[1:]:
            p["x"] = (i % 7) / 10
        radar.run(1)
    assert 4 <= len(radar.lines("map")) <= 6


def test_a_device_that_leaves_ends_its_part(radar):
    radar.run(30)
    radar.scene = points()[:3]
    radar.run(30).off()
    assert [len(p["keys"]) for p in radar.all()["parts"]] == [4, 3]
    assert len(states(radar.all())) == 60


def test_nothing_of_devices_of_other_networks_is_ever_written(radar):
    """The radar leaves them out before it calls. If that ever fails, nothing leaks anyway."""
    stranger = {"key": "n7", "id": "02:00:00:00:77:77", "name": "Neighbour-TV", "kind": "light",
                "x": .5, "y": .5, "known": False, "ring": 3, "band": "2.4"}
    radar.scene.append(stranger)
    radar.run(70, shares={"router": .1, "n7": .9}, still=["n7"])
    radar.run(20, "m", shares={"n7": 1.0, "d1": .9}, still=["n7"]).off()
    radar.ask("save", **{"from": NOON, "to": NOON + 200})
    saved = radar.view["saved"][0]["id"]
    record = b"".join(book.pieces(book.load(radar.box.config, saved))).decode()
    for said in (text(radar.box.config), record):
        assert not any(x in said for x in ("n7", "Neighbour", "77:77", "light"))
    assert radar.lines("event")[-1]["lines"] == ["d1"]


def test_the_whole_radar_writes_nothing_of_the_neighbours(tmp_path):
    """The real part and its engine in an invented place, with strangers around."""
    lab = on(lab_(tmp_path))
    records = part(lab).records
    records.begin(sim.ROUTER.lower(), "Lab-WiFi")           # whoever has begun it already
    lab.run(80)
    lines = part(lab).run.lines.all
    strangers = {k for k, x in lines.items() if x.kind == "light"}
    lab.ask("motion", "record_save", **{"from": lab.time - 60, "to": lab.time, "name": "x"})
    records.end("off")
    lab.run(2)
    line, = lab.view("motion")["records"]["saved"]
    assert strangers and line["measured"] > 30
    said = text(lab.config) + b"".join(book.pieces(book.load(lab.config, line["id"]))).decode()
    known = {d.mac.lower() for d in lab.known.devices}
    others = {m.lower() for m in lab.air.radios} - known - {sim.ROUTER.lower()}
    assert others and not any(x in said.lower() for x in (*others, "light"))
    keys = {k for x in map(json.loads, text(lab.config).splitlines()) for k in x.get("keys", ())}
    assert keys == set(lines) - strangers


# --------------------------------------------------------------------------- the clock is set
@pytest.mark.parametrize("steps", [(9000,), (9000, -9000), (-7200.4,), (86400 * 30 + .3, -50.2)])
def test_the_clock_jumps_while_the_radar_runs(radar, steps):
    radar.run(100).run(10, "m").run(20)
    for step in steps:
        radar.set_clock(step).run(100)
    radar.off()
    n, moved = 130 + 100 * len(steps), sum(round(s) for s in steps)
    got = book.collect(radar.box.config, NOON + moved - 5, NOON + moved + n + 5)
    assert states(got) == "s" * 100 + "m" * 10 + "s" * (n - 110)
    assert [e["at"] - NOON - moved for e in got["events"]] == [101]
    assert len(got["parts"]) == 1 and [m["what"] for m in got["marks"]] == ["on", "off"]
    everything = book.collect(radar.box.config, NOON - book.DAY // 2, NOON + book.DAY // 2)
    if abs(moved) > book.DAY:                               # nothing is left where it was before
        assert everything["parts"] == []


def test_a_second_that_is_told_before_anybody_knew_of_the_new_time(radar):
    """The engine sees the new time only at its next turn."""
    radar.run(30)
    radar.box.time += 86400 * 40
    radar.run(1)                                            # this one was told in between
    radar.records.clock_moved(86400 * 40)
    radar.run(30).off()
    assert states(radar.all()) == "s" * 61
    assert len(book.days(radar.box.config)) == 1


def test_only_this_run_gets_the_new_time(radar):
    radar.run(60).off().run(60)
    radar.switch_on()
    radar.run(60).set_clock(3600).run(10).off()
    ats = sorted({x["at"] - NOON for x in radar.lines("rows")})
    assert ats == [1, 3721, 3781]


def test_the_card_cannot_be_written_while_the_time_is_put_right(radar, monkeypatch):
    radar.run(70)
    real = book._replace
    monkeypatch.setattr(book, "_replace", lambda *_: (_ for _ in ()).throw(OSError(28, "full")))
    radar.set_clock(7200).run(5)
    monkeypatch.setattr(book, "_replace", real)
    radar.run(130).off().run(3)                             # tried again after the next line
    assert states(radar.all()) == "s" * 205 and radar.all()["parts"][0]["at"] == NOON + 7201


# --------------------------------------------------------------------------- the card is full
def test_a_full_card_never_stops_the_radar_and_nothing_is_lost_meanwhile(radar, monkeypatch):
    real, full = os.write, [True]

    def write(fd, raw):
        if full[0]:
            raise OSError(28, "No space left on device")
        return real(fd, raw)
    radar.run(100)
    monkeypatch.setattr(book.os, "write", write)
    radar.run(600).run(20, "m").run(100)
    assert radar.view["failed"] == motion_record.FULL_NOW
    full[0] = False
    radar.run(100).off()
    assert radar.view["failed"] == ""
    assert states(radar.all()) == "s" * 700 + "m" * 20 + "s" * 200


def test_what_cannot_be_written_does_not_fill_the_memory(radar, monkeypatch):
    monkeypatch.setattr(book, "_grow", lambda *_: (_ for _ in ()).throw(OSError(5, "I/O")))
    radar.run(3 * 3600)
    assert radar.view["failed"] == motion_record.BROKEN_NOW
    assert len(radar.records._lines) < 70
    monkeypatch.undo()
    radar.run(70).off()
    got = radar.all()
    assert 3600 <= len(states(got)) <= 3800 and got["parts"][0]["points"]      # still with names


def test_a_mistake_in_here_does_not_reach_the_radar(tmp_path, monkeypatch, caplog):
    records = Records(Box(tmp_path))
    records.start()
    records.begin(NET, "Lab-WiFi")
    records.scene([{"key": "d1"}])
    monkeypatch.setattr(book, "append", lambda *_: 1 / 0)
    for i in range(200):
        records.second(NOON + i, None, {"d1": "x"}, [{"x": 1}])
        records.box.steady += 1
        records.tick(NOON + i)
    records.clock_moved(float("nan"))
    records.end("off")
    assert records.recent(None, "x") == {} and records.view(0)["days"] == 7
    assert not records.act("record_save", {"from": [], "to": {}}, "").ok
    assert caplog.text.count("notes failed in second") == 1


# --------------------------------------------------------------------------- everything at once
@pytest.mark.parametrize("seed", range(8))
def test_whatever_comes_together_no_second_is_lost_or_told_twice(tmp_path, monkeypatch, seed):
    """Slow workers, a card that is full now and then, a clock that is set, a radar that goes off and
    on, saves and readers, in any order. Then all that was shown is there, at its time."""
    luck, real, full = random.Random(seed), os.write, [False]

    def write(fd, raw):
        if full[0]:
            raise OSError(28, "No space left on device")
        return real(fd, raw)
    monkeypatch.setattr(book.os, "write", write)
    radar = Radar(tmp_path, NOON + luck.random())
    shown, run = [], 0                                      # [run, its second, state]
    steps = {0: 0}                                          # what the clock was set by in a run
    for _ in range(150):
        what = luck.choice(("run", "run", "run", "clock", "off", "hold", "free", "save", "flush",
                            "full", "room", "cut"))
        if what == "run":
            state, n = luck.choice("sssmMpu"), luck.choice((1, 3, 20, 70))
            first = radar.box.time + 1
            radar.run(n, state)
            if radar.on:
                shown += [[run, int(first - steps[run]) + i, state] for i in range(n)]
        elif what == "clock":
            by = luck.choice((-7000, 100, 90_000, 9))
            if any(x["run"] != radar.records._run for x in radar.records._lines):
                by = 100                    # what a run before could not write waits for an hour
            radar.set_clock(by)
            steps[run] += by if radar.on else 0
        elif what == "off":
            if radar.on:
                radar.off(luck.choice(("off", "broken")))
            else:
                run += 1
                steps[run] = 0
                radar.switch_on()
        elif what in ("hold", "free"):
            radar.box.hold = {"motion-records", "motion-notes"} if what == "hold" else set()
            for name in ("motion-records", "motion-notes"):
                if what == "free":
                    radar.box.release(name)
        elif what in ("full", "room"):
            full[0] = what == "full"
        elif what == "save":
            radar.ask("save", **{"from": radar.box.time - 300, "to": radar.box.time})
        elif what == "flush":
            radar.ask("flush")
        else:
            radar.records.cut()
    full[0], radar.box.hold = False, set()
    for _ in range(9):
        radar.box.release("motion-records")
        radar.box.release("motion-notes")
        radar.run(1)
        shown += [[run, int(radar.box.time - steps[run]), "s"]] if radar.on else []
    radar.off() if radar.on else radar.run(70)
    for _ in range(9):
        radar.run(1)
    there = sorted([radar.begun.index(x["run"]), x["at"] + i, row[0]] for x in radar.lines("rows")
                   for i, row in enumerate(book._unpacked(x)) if row[0] != "-")
    wanted = sorted([r, at + steps[r], state] for r, at, state in shown)
    assert len(there) == len(wanted) > 100 and there == wanted


# --------------------------------------------------------------------------- after a restart
def test_a_radar_that_goes_on_knows_the_last_ten_minutes(tmp_path):
    first = Radar(tmp_path).run(700).run(30, "m").run(20).off("stop")
    later = Radar(tmp_path, first.box.time + 45)
    got = later.records.recent(NET, later.box.time)
    assert got["rows"][0][0] >= later.box.time - 600 and got["rows"][-1][0] == first.box.time
    assert got["ids"] == dict(zip(KEYS, IDS)) and [e["lasts"] for e in got["events"]] == [30]
    past = Past()
    past.restore(got["keys"], got["rows"], got["events"])
    shown = past.shown(got["keys"])
    assert shown["rows"][-1] == ["s", "7777"] and shown["events"][0]["lasts"] == 30
    assert later.records.recent("02:00:00:00:00:99", later.box.time) == {}


def test_what_is_there_is_known_after_a_restart(tmp_path):
    first = Radar(tmp_path).run(130).off("stop")
    view = Radar(tmp_path, first.box.time + 9, on=False).run(1).view
    assert view["since"] == NOON + 1 and view["bytes"] == len(text(first.box.config))
    assert view["days"] == 7 and view["plan"] is None and not view["busy"]


@pytest.mark.parametrize("said", [b"", b"{", b"[1]", b'{"v":2,"days":0}', b'{"v":1,"days":true}',
                                  b'{"v":1,"days":5,"plan":{"from":5,"to":1}}',
                                  b'{"v":1,"plan":{"from":"x"}}'])
def test_damaged_settings_are_the_usual_ones(tmp_path, said):
    path = files.folder(Box(tmp_path).config) / "motion-records.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(said)
    view = Radar(tmp_path).view
    assert view["days"] == 7 and view["plan"] is None


# --------------------------------------------------------------------------- saving a stretch
def test_the_last_ten_minutes_are_saved_with_what_was_still_in_memory(radar):
    radar.run(595).run(5, "m")
    answer = radar.ask("save", **{"from": NOON, "to": NOON + 600, "name": " Kitchen\n"})
    assert answer.ok and answer.words == motion_record.SAVING
    line, = radar.view["saved"]
    assert (line["id"], line["name"], line["measured"], line["moving"], line["events"]) \
        == (answer.data["id"], "Kitchen", 599, 4, 1)
    rec = book.load(radar.box.config, line["id"])
    assert rec["made"] == NOON + 600 and states(rec) == "s" * 595 + "m" * 4


def test_it_says_that_it_is_busy_and_does_not_take_too_many(radar):
    radar.run(60)
    radar.box.hold = {"motion-records"}
    span = {"from": NOON, "to": NOON + 60}
    assert [radar.ask("save", **span).ok for _ in range(4)] == [True, True, True, False]
    assert radar.view["busy"] and radar.view["saved"] == []
    radar.box.hold = set()
    for _ in range(4):
        radar.box.release("motion-records")
        radar.run(1)
    assert not radar.view["busy"] and len(radar.view["saved"]) == 3


@pytest.mark.parametrize("span, words", [
    ({}, "DAMAGED"), ({"from": "a", "to": 1}, "DAMAGED"), ({"from": True, "to": NOON}, "DAMAGED"),
    ({"from": float("nan"), "to": NOON}, "DAMAGED"), ({"from": -5, "to": NOON}, "DAMAGED"),
    ({"from": NOON + 9, "to": NOON + 9}, "BACKWARDS"), ({"from": NOON + 50, "to": 5}, "BACKWARDS"),
    ({"from": NOON - 86400, "to": NOON + 50}, "TOO_LONG"), ({"from": 1e300, "to": 1e301}, "BACKWARDS"),
    ({"from": NOON - 900, "to": NOON - 300}, "NOTHING"),
    ({"from": NOON + 9999, "to": NOON + 99999}, "BACKWARDS")])
def test_a_span_that_cannot_be_saved(radar, span, words):
    radar.run(60)
    answer = radar.ask("save", **span)
    assert not answer.ok and answer.words == getattr(motion_record, words)
    assert radar.view["saved"] == [] and not radar.view["busy"]


def test_a_paused_time_has_nothing_to_save(radar):
    radar.run(60, "p")
    assert radar.ask("save", **{"from": NOON, "to": NOON + 60}).words == motion_record.NOTHING


def test_no_more_than_fifty(radar, monkeypatch):
    monkeypatch.setattr(book, "MOST", 2)
    radar.run(60)
    span = {"from": NOON, "to": NOON + 60}
    assert radar.ask("save", **span).ok and radar.ask("plan", seconds=600).ok
    answer = radar.ask("save", **span)                      # the last place is for the plan
    assert not answer.ok and "limit" in answer.words


def test_a_card_that_is_full_when_somebody_saves(radar, monkeypatch):
    radar.run(60)
    monkeypatch.setattr(book, "save", lambda *_: (_ for _ in ()).throw(OSError(28, "full")))
    assert radar.ask("save", **{"from": NOON, "to": NOON + 60}).ok
    view = radar.view
    assert not view["busy"] and view["failed"] == "The record was not saved: the card is full."
    monkeypatch.undo()
    assert radar.ask("save", **{"from": NOON, "to": NOON + 60}).ok and radar.view["failed"] == ""


def test_a_new_name_and_the_end_of_a_record(radar):
    radar.run(60)
    id_ = radar.ask("save", **{"from": NOON, "to": NOON + 60}).data["id"]
    assert radar.ask("rename", id=id_, name="Hall").ok and radar.view["saved"][0]["name"] == "Hall"
    for odd in (None, "../../settings", 5, "20261229-121000-ffff"):
        assert not radar.ask("rename", id=odd, name="x").ok and not radar.ask("delete", id=odd).ok
    assert radar.ask("delete", id=id_).ok and radar.view["saved"] == []


def test_there_is_no_other_button(radar):
    for verb in ("", "x", "_store", "store", "__init__"):
        assert not radar.ask(verb).ok


# --------------------------------------------------------------------------- from now on
def test_from_now_on_is_saved_at_its_end(radar):
    radar.run(100)
    assert radar.ask("plan", seconds=300, name="Night").ok
    assert radar.view["plan"] == {"from": NOON + 100, "to": NOON + 400, "name": "Night"}
    assert not radar.ask("plan", seconds=300).ok
    radar.run(299)
    assert radar.view["saved"] == []
    radar.run(5)
    line, = radar.view["saved"]
    assert (line["name"], line["from"], line["to"]) == ("Night", NOON + 100, NOON + 400)
    assert line["measured"] == 300 and radar.view["plan"] is None
    assert radar.box.load("motion-records")["plan"] is None


def test_it_outlasts_a_restart(tmp_path):
    first = Radar(tmp_path).run(50)
    first.ask("plan", seconds=300, name="Night")
    first.run(100).off("stop")
    later = Radar(tmp_path, first.box.time + 40).run(200)
    line, = later.view["saved"]
    assert line["name"] == "Night" and line["measured"] == 101 + 159


def test_a_plan_that_ended_while_the_box_was_off(tmp_path):
    first = Radar(tmp_path).run(50)
    first.ask("plan", seconds=300)
    first.run(120)                                          # and the power goes
    later = Radar(tmp_path, first.box.time + 9999, on=False).run(5)
    line, = later.view["saved"]
    assert line["measured"] >= 60 and later.view["plan"] is None


def test_a_plan_in_which_nothing_was_measured(tmp_path):
    radar = Radar(tmp_path, on=False)
    answer = radar.ask("plan", seconds=60)
    assert answer.ok and "switched off" in answer.words
    radar.run(70)
    assert radar.view["plan"] is None and radar.view["failed"] == motion_record.NOTHING
    assert radar.view["saved"] == []


def test_a_plan_can_be_stopped_with_and_without_saving(radar):
    assert not radar.ask("cancel").ok
    radar.ask("plan", seconds=600)
    radar.run(50)
    assert radar.ask("cancel").words == motion_record.STOPPED and radar.view["saved"] == []
    radar.ask("plan", seconds=600, name="Half")
    radar.run(50)
    assert radar.ask("cancel", save=True).data["id"] == radar.view["saved"][0]["id"]
    assert radar.view["saved"][0]["measured"] >= 49 and radar.view["plan"] is None
    radar.ask("plan", seconds=600)
    assert radar.ask("cancel", save=True).words == motion_record.STOPPED_EMPTY


@pytest.mark.parametrize("seconds", [None, 59, 86401, "x", True, -60, float("inf")])
def test_a_plan_has_a_sensible_length(radar, seconds):
    assert not radar.ask("plan", seconds=seconds).ok and radar.view["plan"] is None


def test_a_plan_goes_with_the_clock_only_when_it_was_made_by_it(tmp_path):
    first = Radar(tmp_path).run(10)
    first.ask("plan", seconds=600)
    first.set_clock(5000)
    assert first.view["plan"]["from"] == NOON + 5010
    first.off("stop")
    later = Radar(tmp_path, NOON - 3000)                    # the box starts with an old time
    later.set_clock(8100).run(1)
    assert later.view["plan"]["from"] == NOON + 5010


# --------------------------------------------------------------------------- how long it is kept
def test_nothing_is_kept_by_itself_when_the_owner_wants_that(tmp_path):
    radar = Radar(tmp_path, days=0).run(300).run(20, "m").run(300)
    assert book.days(radar.box.config) == [] and radar.view["since"] is None
    radar.off("stop")
    assert book.days(radar.box.config) == []


def test_without_keeping_the_last_minutes_can_still_be_saved_twice(tmp_path):
    radar = Radar(tmp_path, days=0).run(600)
    for i in range(2):
        assert radar.ask("save", **{"from": NOON, "to": NOON + 600}).ok
        radar.run(2)
        assert len(radar.view["saved"]) == i + 1 and radar.view["saved"][0]["measured"] == 599
        assert book.days(radar.box.config) == []            # and nothing else stays
    assert len(radar.records._lines) < 20
    radar.run(2 * 3600)
    assert len(radar.records._lines) < 70                   # an hour of memory, not more


def test_without_keeping_a_plan_still_works_and_leaves_nothing_else(tmp_path):
    first = Radar(tmp_path, days=0).run(30)
    first.ask("plan", seconds=300)
    first.run(200).off("stop")
    assert len(book.days(first.box.config)) == 1            # the restart needs them
    later = Radar(tmp_path, first.box.time + 30).run(100)
    assert later.view["saved"][0]["measured"] >= 260
    assert book.days(later.box.config) == [] and later.view["bytes"] == 0


def test_keeping_less_deletes_at_once_and_goes_on(radar):
    radar.run(100)
    assert radar.ask("keep", days=0).ok
    assert book.days(radar.box.config) == [] and radar.view["days"] == 0
    assert radar.ask("keep", days=30).words == "From now on it is kept for 30 days."
    radar.run(200).off()
    got = radar.all()
    assert len(got["parts"][0]["rows"]) >= 200 and got["parts"][0]["points"]   # who was there, too
    for odd in (2, None, "7", True, 1.0, -1):
        assert not radar.ask("keep", days=odd).ok
    assert radar.box.load("motion-records")["days"] == 30


def test_old_days_go_by_themselves(tmp_path):
    first = Radar(tmp_path, NOON - 9 * book.DAY).run(60).off()
    assert len(book.days(first.box.config)) == 1
    Radar(tmp_path, days=30)
    assert len(book.days(first.box.config)) == 1
    later = Radar(tmp_path, NOON - 2 * book.DAY, days=7)
    assert len(book.days(first.box.config)) == 1
    later.box.time += 86400
    later.box.steady += 86400
    later.run(1)
    assert book.days(first.box.config)[0][0] == book.day_of(NOON - 2 * book.DAY)


def test_all_can_be_deleted_while_the_radar_is_on(radar):
    radar.run(100).run(10, "m")
    id_ = radar.ask("save", **{"from": NOON, "to": NOON + 100}).data["id"]
    assert radar.ask("forget").ok
    assert book.days(radar.box.config) == [] and radar.view["since"] is None
    radar.run(100).off()
    got = radar.all()
    assert got["parts"][0]["at"] == NOON + 111 and got["parts"][0]["points"]
    assert got["events"] == [] and got["wifi"] == "Lab-WiFi"
    assert [x["id"] for x in radar.view["saved"]] == [id_]


# --------------------------------------------------------------------------- for the page
def test_the_page_can_have_everything_on_the_card_but_not_all_the_time(radar):
    radar.run(75)
    assert len(states(radar.all())) == 60
    assert radar.ask("flush").ok and len(states(radar.all())) == 75
    radar.run(5)
    assert radar.ask("flush").ok and len(states(radar.all())) == 75


def test_the_view_touches_no_file(radar, monkeypatch):
    radar.run(100)
    radar.ask("save", **{"from": NOON, "to": NOON + 100, "name": "x"})
    radar.ask("plan", seconds=600)

    def no(*_a, **_k):
        raise AssertionError("a file")
    for name in ("open", "stat", "listdir", "scandir", "replace", "unlink", "lstat"):
        monkeypatch.setattr(os, name, no)
    monkeypatch.setattr(builtins, "open", no)
    view = radar.view
    monkeypatch.undo()
    assert set(view) == {"days", "since", "bytes", "plan", "busy", "failed", "saved"}
    assert view["since"] == NOON + 1 and view["bytes"] > 0 and view["plan"]["name"] == ""
    json.dumps(view)


def test_what_the_view_gave_does_not_change_later(radar):
    radar.run(60)
    radar.ask("save", **{"from": NOON, "to": NOON + 60, "name": "one"})
    view = radar.view
    radar.ask("rename", id=view["saved"][0]["id"], name="two")
    assert view["saved"][0]["name"] == "one" and radar.view["saved"][0]["name"] == "two"
