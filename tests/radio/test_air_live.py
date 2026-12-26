# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The live picture of the air: when it runs and when it must not, what it says about the rows,
and what is left of it afterwards. All air is invented (``air_frames``): these tests show that
the logic holds, not how well a name fits a real room."""
import errno
import itertools
import json
import random
import re
from collections import Counter
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core.config import Config
from core.radio import air_box, air_model, air_rules, air_words, files, part_air
from core.radio.air_rules import LIKELY, MAYBE, SURE, Label
from core.radio.air_watch import LETTERS, Watch, packed, text, unpacked
from core.radio.known import Home, Link, Point
from core.radio.part_air import AirPart
from core.radio.parts import Part, discover
from tests.radio import simboard as sim
from tests.radio.air_frames import Air, absurd, damaged, play
from tests.radio.helpers import Lab


class Still:
    """This box sends hardly anything, or as much as the test says."""
    def __init__(self, share=.001):
        self.value = share

    def share(self, mono):
        return self.value


def laboratory(tmp_path, *others, **scene):
    lab = Lab(tmp_path, AirPart, *others)
    lab.engine.parts["air"].sending = Still()
    play(lab, **scene)
    return lab.run(6)


def running(tmp_path, *others, **scene):
    lab = laboratory(tmp_path, *others, **scene)
    assert lab.ask("air", "start").ok
    return lab


def sweeps(lab):
    return sum(c.startswith("scan") for c in lab.board.commands)


def rows_of(seed=1, count=20, own=.001, **scene):
    air = Air(seed)
    return [air_rules.read_row(air.frame(**scene), 10, own) for _ in range(count)]


def fed(rows, known=(6,), watch=None, at=0.0):
    """A watch that got these rows, one a second."""
    watch = watch or Watch()
    for i, row in enumerate(rows):
        watch.add(row, at + i, known)
    return watch


def kinds(watch):
    return {x.kind for x in watch.labels}


# --------------------------------------------------------------------------- when it runs
def test_it_is_found_by_itself():
    assert AirPart in discover()


def test_looking_alone_starts_nothing(tmp_path):
    lab = laboratory(tmp_path)
    lab.watch("air", 20)
    v = lab.view("air")
    assert sweeps(lab) == 0 and "air" not in lab.engine.pulses
    assert (v["state"], v["headline"], v["level"]) == ("off", "Runs while open", "none")
    assert not v["active"] and v["labels"] == [] and v["say"] is None and v["ended"] == ""


def _asked(lab):
    return Counter(c for c in lab.board.commands if c.startswith("scan"))


def test_it_looks_about_seven_times_a_second_and_makes_a_row_of_every_ten(tmp_path):
    lab = running(tmp_path)
    lab.board.ballast = 650                    # as long as the answers of the real board
    lab.watch("air", 60)
    assert set(_asked(lab)) == {"scan 1"} and 380 <= sweeps(lab) <= 460
    p = lab.engine.pulses["air"]
    assert len(p["rows"]) == sweeps(lab) // 10 and all(len(r) == 84 for r in p["rows"])
    assert p["pace"] == "fast" and p["rate"] == pytest.approx(sweeps(lab) / 60, abs=1.5)


def test_when_the_band_is_full_whole_sweeps_say_more_in_the_same_time(tmp_path):
    """The line needs 0.4 s for a full answer, whether it is about one pass or ten."""
    lab = running(tmp_path, full=.95)
    lab.watch("air", 60)
    assert _asked(lab)["scan 10"] >= 45 and _asked(lab)["scan 1"] <= 20
    p = lab.engine.pulses["air"]
    assert len(p["rows"]) >= 45 and "" not in p["rows"] and p["pace"] == "close"
    v = lab.view("air")
    assert v["headline"] == "The band is full" and v["pace_note"].startswith("Slower: the whole")


def test_the_moving_picture_has_a_row_for_every_tenth_of_a_second(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 20)
    flow = lab.engine.pulses["air"]["flow"]
    assert flow["ms"] == 100 and len(flow["rows"]) == 120 and "" not in flow["rows"]
    assert {len(r) for r in flow["rows"]} == {84} and set("".join(flow["rows"])) <= set("-0AK")
    assert abs(flow["n"] - lab.steady * 10) <= 2 and lab.engine.quick
    lab.scan = {"id": "x"}
    lab.watch("air", 3)                        # nobody listens, and the picture says so
    now = lab.engine.pulses["air"]["flow"]
    new = now["n"] - flow["n"]
    assert 27 <= new <= 30 and now["rows"][:20] == [""] * 20
    assert now["rows"][new:] == flow["rows"][:120 - new]


def test_what_was_told_of_the_moving_picture_never_changes(tmp_path):
    lab = Lab(tmp_path, AirPart, addition=True)
    lab.engine.parts["air"].sending = Still()
    play(lab)
    lab.run(6)
    lab.ask("air", "start")
    told = {"flow": {}, "heard": {}}
    for p in lab.watch("air", 40):
        for name, seen in told.items():
            for i, row in enumerate(p[name]["rows"]):
                assert seen.setdefault(p[name]["n"] - i, row) == row
    assert all(len(seen) >= 380 for seen in told.values())


def test_the_wifi_heard_is_fine_with_the_addition_and_coarse_without(tmp_path):
    fine, coarse = (Lab(tmp_path / str(with_it), AirPart, addition=with_it)
                    for with_it in (True, False))
    for lab in (fine, coarse):
        play(lab)
        lab.run(12)
        lab.ask("air", "start")
        lab.watch("air", 32)
    a, b = (lab.engine.pulses["air"]["heard"] for lab in (fine, coarse))
    assert a["fine"] and len(a["rows"]) == 300 and a["rows"].count(None) == 0
    assert len({tuple(r) for r in a["rows"]}) > 20 and a["rows"][0][1] > 0
    assert fine.board.commands.count("guard quick") == 4
    assert not b["fine"] and b["rows"][0] == [coarse.engine.board.frames_s, None, 0]
    assert len({tuple(r) for r in b["rows"]}) <= 8


def test_disconnect_frames_are_counted_once(tmp_path):
    lab = Lab(tmp_path, AirPart, addition=True).run(6)
    lab.ask("air", "start")
    lab.watch("air", 3)
    before = lab.board.kicked
    lab.air.scene("router_kicks")
    lab.watch("air", 4)
    counted = sum(r[2] for r in lab.engine.pulses["air"]["heard"]["rows"] if r)
    assert 8 <= counted <= 16 and before == 0


def test_names_come_after_the_third_judgement_and_not_before(tmp_path):
    lab = running(tmp_path)
    before = []
    while not lab.view("air")["labels"]:
        before.append((lab.view("air")["headline"], lab.view("air")["say"]))
        lab.watch("air", 1)
        assert len(before) < 20
    rows = [r for r in lab.engine.pulses["air"]["rows"] if r]
    assert len(rows) == 14 and set(before) == {("Listening", None)}
    v = lab.view("air")
    assert v["state"] == "ok" and v["headline"] == "Wi-Fi 6, Bluetooth" and v["level"] == "none"
    assert [x["kind"] for x in v["labels"]] == ["wifi", "beacons"] and v["own_channel"] == 6
    assert "Your network is on it" in v["labels"][0]["about"]


def test_it_ends_when_nobody_looks_any_more(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 30)
    lab.run(20)                                # 15 s are allowed between two looks
    count = sweeps(lab)
    v = lab.view("air")
    assert (v["state"], v["ended"], v["active"], v["labels"]) == ("off", "left", False, [])
    lab.run(60)
    assert sweeps(lab) == count
    lab.watch("air", 2)
    assert "air" not in lab.engine.pulses      # older than a minute: the rows are nowhere


def test_who_comes_back_soon_finds_the_last_rows_with_their_hole(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 20)
    lab.run(25)
    lab.ask("air", "start")
    lab.watch("air", 5)
    rows = lab.engine.pulses["air"]["rows"]
    assert all(rows[:4]) and "" in rows and rows[-1]
    assert lab.view("air")["headline"] == "Listening"


def test_a_second_start_joins_and_stop_ends_it_for_everybody(tmp_path):
    lab = running(tmp_path, quiet=True)
    lab.watch("air", 16)
    assert lab.ask("air", "start").ok          # somebody else
    lab.watch("air", 4)
    assert len(lab.engine.pulses["air"]["rows"]) >= 17
    assert lab.view("air")["headline"] == "Nothing strong"
    assert lab.ask("air", "stop").ok
    lab.watch("air", .5)                       # one was on its way
    count = sweeps(lab)
    lab.watch("air", 5)
    v = lab.view("air")
    assert (v["state"], v["headline"], v["why"], v["ended"]) == (
        "off", "Stopped", "Somebody has stopped it.", "stopped")
    assert sweeps(lab) == count and lab.engine.pulses["air"]["rows"]      # drawn in grey


def test_a_view_with_nothing_new_does_not_change(tmp_path):
    lab = running(tmp_path, quiet=True)
    lab.watch("air", 20)
    turn, before = lab.engine.turn, dict(lab.view("air"), at=0)
    lab.watch("air", 60)
    assert dict(lab.view("air"), at=0) == before and lab.engine.turn <= turn + 1


def test_the_minute_changes_with_a_row_and_not_ten_times_a_second(tmp_path):
    lab = running(tmp_path)
    lab.ask("air", "teach", kind="quiet")
    seen = [json.dumps([p["rows"], p["start"], p["names_in"], p["example_left"]])
            for p in lab.watch("air", 20)]
    assert 18 <= len(set(seen)) <= 24 and len(seen) >= 70


class ByHand:
    """The part without the engine around it, for hours: the board answers inside the question."""

    def __init__(self, tmp_path, monkeypatch, **scene):
        self.lab = laboratory(tmp_path)
        self.part = self.lab.engine.parts["air"]
        self.frames, self.asked = {n: Air(1).frame(n, **scene) for n in (1, 10)}, []
        monkeypatch.setattr(self.part.box, "sweep", self.sweep, raising=False)

    def sweep(self, passes, done, who):
        self.asked.append(self.lab.steady)
        done(self.frames[passes], "")
        return True

    def pass_time(self, seconds, look=False, step=1.0):
        engine, part = self.lab.engine, self.part
        for _ in range(round(seconds / step)):
            self.lab.time += step
            self.lab.steady += step
            engine.board.last = self.lab.steady
            if look:
                engine.watch("air")
            part.frame({"t": "heartbeat", "dropped": 0}, self.lab.time)
            part.tick(self.lab.time)


def test_it_ends_after_an_hour_and_leaves_no_file(tmp_path, monkeypatch):
    monkeypatch.setattr(Watch, "add", lambda self, row, at, *a: setattr(self, "last", at))
    hand = ByHand(tmp_path, monkeypatch)
    before = {p for p in files.folder(hand.lab.config).rglob("*") if p.is_file()}
    hand.part.act("start", {}, "test")
    hand.pass_time(3590, look=True)
    assert hand.part.active and len(hand.asked) > 3500
    hand.pass_time(610, look=True)
    v = hand.part.view(hand.lab.time)
    assert v["ended"] == "hour" and v["why"].startswith("Stopped after an hour")
    assert hand.asked[-1] - hand.asked[0] <= 3600
    assert {p for p in files.folder(hand.lab.config).rglob("*") if p.is_file()} == before


def test_a_day_passes_and_nothing_grows(tmp_path, monkeypatch):
    hand = ByHand(tmp_path, monkeypatch, music=True)
    for _ in range(3):
        hand.part.act("start", {}, "test")
        hand.pass_time(40, look=True)
        assert hand.part.active
        hand.pass_time(8 * 3600 - 40, step=2.5)
        assert not hand.part.active and hand.part.pulse(hand.lab.time) is None
    assert 120 <= len(hand.asked) <= 170
    watch = hand.part.watch
    assert not watch.picture and len(watch._rows) <= 30 and len(watch._first) <= 20


# --------------------------------------------------------------------------- giving way
def test_a_scan_has_the_radios_and_the_picture_goes_on_after_it(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 20)
    names = lab.view("air")["labels"]
    lab.scan = {"id": "x"}
    lab.watch("air", 2.5)
    count = sweeps(lab)
    lab.watch("air", 17.5)
    v = lab.view("air")
    assert sweeps(lab) == count and v["active"]
    assert (v["state"], v["headline"]) == ("waiting", "Paused by a scan")
    assert names and v["labels"] == names and v["say"] is None
    lab.scan = None
    lab.watch("air", 5)
    rows = lab.engine.pulses["air"]["rows"]
    hole = rows[rows.index(""):len(rows) - rows[::-1].index("")]
    assert set(hole) == {""} and 18 <= len(hole) <= 21 and all(rows[:3])
    assert lab.view("air")["headline"] == "Listening" and lab.view("air")["labels"] == []


@pytest.mark.parametrize("key, view, title", [
    ("find", {"active": True}, "Find it"), ("reach", {"running": {"id": 1}}, "Reach test"),
    ("ears", {"compare": {"running": True}}, "Ear check"),
    ("motion", {"learning": {"left": 5}}, "Movement radar"),
    ("motion", {"state": "learning"}, "Movement radar")])
def test_it_waits_for_a_feature_that_needs_the_radios_more(tmp_path, key, view, title):
    lab = running(tmp_path)
    lab.watch("air", 3)
    lab.engine.views[key] = view
    lab.watch("air", 1)
    count = sweeps(lab)
    lab.watch("air", 5)
    v = lab.view("air")
    assert sweeps(lab) == count and v["state"] == "waiting" and v["headline"] == f"Waits: {title}"
    assert v["why"] == f"{title} is running. The picture goes on after it."
    del lab.engine.views[key]
    lab.watch("air", 3)
    assert sweeps(lab) > count and lab.view("air")["state"] == "ok"


@pytest.mark.parametrize("view", [{}, {"active": 0, "running": None}, {"compare": 5},
                                  {"compare": [], "running": []}])
def test_odd_views_of_other_features_do_no_harm(tmp_path, view):
    lab = running(tmp_path)
    for key in ("find", "reach", "ears"):
        lab.engine.views[key] = view
    lab.watch("air", 3)
    assert sweeps(lab) >= 2


class Greedy(Part):
    """Another feature that wants a sweep at every turn."""
    key, title, order = "jam", "Greedy", 80

    def __init__(self, box):
        super().__init__(box)
        self.got = []

    def tick(self, now):
        self.box.sweep(4, lambda frame, why: self.got.append(self.box.mono()), "jam")

    def view(self, now):
        return {"state": "ok", "headline": "x"}


def test_others_get_their_turn_too(tmp_path):
    lab = running(tmp_path, Greedy)
    lab.watch("air", 20)
    got = [t for t in lab.engine.parts["jam"].got if t > 107]
    assert max(b - a for a, b in zip(got, got[1:])) <= 3
    rows = lab.engine.pulses["air"]["rows"]
    assert len(rows) >= 9 and "" not in rows and lab.view("air")["state"] == "ok"


# --------------------------------------------------------------------------- the board
def test_an_answer_inside_the_question_does_not_stop_it_for_ever(tmp_path):
    lab = running(tmp_path)
    ask = lab.engine.bridge.ask
    lab.engine.bridge.ask = lambda command, done: False        # its port is busy
    lab.watch("air", 5)
    assert lab.view("air")["state"] == "ok" and not lab.engine.pulses["air"]["rows"]
    lab.engine.bridge.ask = ask
    lab.watch("air", 4)
    assert len(lab.engine.pulses["air"]["rows"]) >= 2


def test_a_board_that_does_not_answer_is_asked_again_after_half_a_minute(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 5)
    asked, ask = [], lab.engine.bridge.ask

    def no_answer(command, done):
        asked.append(command)
        done(False, "the ESP did not answer in time", None)
        return True
    lab.engine.bridge.ask = no_answer
    lab.watch("air", 25)
    v = lab.view("air")
    assert (v["state"], v["headline"], v["level"]) == ("unavailable", "No answer", "warn")
    assert len(asked) == 2                     # a single line may get lost, two are trouble
    lab.engine.bridge.ask = ask
    lab.watch("air", 10)
    assert lab.view("air")["state"] == "ok"


def test_a_question_that_is_never_answered_is_given_up(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 5)
    lab.engine.bridge.ask = lambda command, done: True
    lab.watch("air", 20)
    assert lab.view("air")["headline"] == "No answer"
    part = lab.engine.parts["air"]
    lab.watch("air", 10)
    assert not part._asking and part._next > lab.steady + 20


def test_a_silent_or_missing_board_is_told_in_the_words_of_all_features(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 5)
    lab.board.silent = True
    lab.watch("air", 20)
    assert lab.view("air")["headline"] == "The board is silent" and lab.view("air")["active"]
    lab.plugged = False
    lab.watch("air", 2)
    assert lab.view("air")["headline"] == "No sensor board"
    lab.plugged, lab.board.silent = True, False
    lab.watch("air", 10)
    assert lab.view("air")["state"] == "ok"


def test_it_goes_on_by_itself_after_a_restart_of_the_board(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 10)
    lab.board.restart()
    lab.engine.bridge.ask, ask = lambda command, done: False, lab.engine.bridge.ask
    lab.watch("air", 2)
    v = lab.view("air")
    assert (v["state"], v["headline"]) == ("waiting", "Board restarted")
    lab.engine.bridge.ask = ask
    lab.watch("air", 13)
    assert lab.view("air")["state"] == "ok" and all(lab.engine.pulses["air"]["rows"][:5])


def test_two_restarts_end_it(tmp_path):
    lab = running(tmp_path)
    for _ in range(2):
        lab.watch("air", 10)
        lab.board.restart()
    lab.watch("air", 2)
    v = lab.view("air")
    assert (v["state"], v["level"], v["ended"]) == ("off", "warn", "guard")
    assert v["why"] == "Stopped, because the sensor board has restarted twice."
    count = sweeps(lab)
    lab.watch("air", 60)
    assert sweeps(lab) == count
    lab.ask("air", "start")                    # only a person begins again
    lab.watch("air", 5)
    assert lab.view("air")["state"] == "ok" and sweeps(lab) > count


def test_lost_frames_end_it_when_the_picture_may_be_the_cause(tmp_path):
    lab = laboratory(tmp_path)
    for _ in range(3):                         # it does not run: not its fault
        lab.board.dropped += 5
        lab.run(5)
    lab.ask("air", "start")
    lab.watch("air", 11)
    lab.board.dropped += 1                     # once is chance
    lab.watch("air", 11)
    assert lab.view("air")["active"]
    for _ in range(2):
        lab.board.dropped += 1
        lab.watch("air", 5)
    v = lab.view("air")
    assert v["ended"] == "guard" and v["level"] == "warn"
    assert v["why"] == "Stopped, because the attack detection lost frames."


def test_radios_that_somebody_uses_are_left_alone(tmp_path):
    lab = laboratory(tmp_path)
    lab.board.resting = False
    lab.board.command("status")                # as the page ESP asks it
    lab.run(1)
    lab.ask("air", "start")
    lab.watch("air", 10)
    v = lab.view("air")
    assert sweeps(lab) == 0 and (v["state"], v["headline"]) == ("waiting", "Radios in use")
    lab.board.resting = True
    lab.board.command("status")
    lab.watch("air", 3)
    assert lab.view("air")["state"] == "ok" and sweeps(lab)


def test_a_board_that_says_only_when_asked_that_its_radios_are_in_use(tmp_path):
    lab = running(tmp_path)
    lab.board.resting = False
    lab.watch("air", 10)
    assert sweeps(lab) == 0 and lab.view("air")["headline"] == "Radios in use"


def test_a_few_channels_are_no_picture_and_never_look_quiet(tmp_path):
    lab = running(tmp_path, narrow=True)
    lab.watch("air", 25)
    v = lab.view("air")
    assert (v["state"], v["headline"]) == ("unavailable", "Few channels set")
    assert lab.engine.pulses["air"]["rows"] == [] and sweeps(lab) <= 3
    play(lab)                                  # somebody chooses the usual setting again
    lab.watch("air", 12)
    assert lab.view("air")["state"] == "ok" and lab.engine.pulses["air"]["rows"]


def test_two_dead_radios_are_told(tmp_path):
    lab = running(tmp_path, modules=[{"id": 1, "ok": False}, {"id": 2, "ok": False}])
    lab.watch("air", 3)
    assert lab.view("air")["headline"] == "Radios are silent"


def test_answers_that_cannot_be_used_make_no_row(tmp_path):
    lab = running(tmp_path)
    lab.board._sweep = lambda verb, passes: lab.board.say(**Air(1).frame(50))      # not ours
    lab.watch("air", 3)
    assert lab.view("air")["headline"] == "Listening"
    lab.watch("air", 5)
    assert lab.view("air")["headline"] == "No answer" and sweeps(lab) == 5
    assert not lab.engine.pulses["air"]["rows"]


def test_sweeps_that_are_switched_off_are_told(tmp_path):
    lab = Lab(tmp_path, AirPart, config=Config(root=tmp_path, esp_active_sweep=False)).run(6)
    lab.ask("air", "start")
    lab.watch("air", 3)
    assert lab.view("air")["headline"] == "Sweeps switched off" and sweeps(lab) == 0


def test_it_needs_no_network(tmp_path):
    lab = laboratory(tmp_path)
    lab.home = lab.engine.home = Home(ready=True)
    lab.ask("air", "start")
    lab.watch("air", 26)
    v = lab.view("air")
    assert v["state"] == "ok" and v["own_channel"] is None
    assert all("network" not in x["about"] for x in v["labels"])


def test_a_clock_that_is_set_changes_nothing_in_the_picture(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 20)
    lab.set_clock(201)
    lab.watch("air", 5)
    rows = lab.engine.pulses["air"]["rows"]
    assert "" not in rows and len(rows) >= 22 and lab.view("air")["labels"]
    assert 0 <= lab.time - lab.view("air")["at"] < 3


@pytest.mark.parametrize("f", [{}, {"t": None}, {"t": "heartbeat"}, {"t": ["heartbeat"]},
                               {"t": "heartbeat", "dropped": "9"},
                               {"t": "heartbeat", "dropped": float("nan")},
                               {"t": "heartbeat", "dropped": -4}])
def test_odd_lines_of_the_board_do_no_harm(tmp_path, f):
    lab = running(tmp_path)
    part = lab.engine.parts["air"]
    for _ in range(4):
        part._row_since_beat = True
        part.frame(f, lab.time)
    assert part.active


# --------------------------------------------------------------------------- rows
def test_what_was_not_listened_to_is_never_a_zero():
    usual, wide = (text(rows_of(count=1, **more)[0]) for more in ({}, {"wide": True}))
    assert [i for i, c in enumerate(usual) if c == "-"] == [0, 81, 82, 83]
    assert [i for i, c in enumerate(wide) if c == "-"] == [0]
    assert len(usual) == len(wide) == 84 and set(usual + wide) <= {"-", *LETTERS}


def test_damaged_frames_make_no_row_and_no_noise():
    for f in damaged():
        assert air_rules.read_row(f, 10) is None and air_rules.unusable(f, 10) == "broken", f
    row = air_rules.read_row(absurd(), 10)
    assert row.a[6] == 10 and set(row.a[7:11]) == {0} and row.a[82] is None
    assert text(row)[6] == LETTERS[10]


def test_why_a_frame_cannot_be_used():
    air = Air()
    assert air_rules.unusable(air.frame(), 10) == air_rules.unusable(air.frame(wide=True), 10) == ""
    assert air_rules.unusable(air.frame(50), 10) == "other"
    assert air_rules.unusable(air.frame(narrow=True), 10) == "few"
    assert air_rules.unusable(air.frame(modules=[{"ok": False}, {"ok": False}]), 10) == "silent"


def test_a_row_survives_being_saved():
    for scene in ({}, {"download": 11}, {"one_dead": True}, {"wide": True}):
        row = rows_of(count=1, **scene)[0]
        again = unpacked(json.loads(json.dumps(packed(row))), row.n, row.channels)
        assert (list(row.a), list(row.b), row.own) == (list(again.a), list(again.b), again.own)


@pytest.mark.parametrize("value", [
    None, 5, [], ["x"], [0.1, "0" * 84], [0.1, "0" * 83, "0" * 84], [0.1, "0" * 84, 7],
    [2, "0" * 84, "0" * 84], ["0", "0" * 84, "0" * 84], [True, "0" * 84, "0" * 84],
    [None, "B" * 84, "0" * 84], [None, "?" * 84, "0" * 84], [float("nan"), "0" * 84, "0" * 84]])
def test_a_damaged_saved_row_is_none(value):
    assert unpacked(value, 10, 80) is None


# --------------------------------------------------------------------------- names
@pytest.fixture(scope="module")
def evening():
    """Ten minutes of an ordinary evening: what was shown after every second row."""
    watch, shown = Watch(), []
    for i, row in enumerate(rows_of(3, 600)):
        watch.add(row, i, (6,))
        if i > 14 and i % 2:
            shown.append((watch.reason, watch.new, watch.labels))
    return shown


def test_an_ordinary_evening_is_nothing_but_wifi_and_beacons(evening):
    count = Counter(x.kind for _, _, labels in evening for x in labels)
    assert min(count["wifi"], count["beacons"]) >= .95 * len(evening)
    assert not count["oven"] and not count["steady"] and count["hopping"] <= 1
    assert {reason for reason, _, _ in evening} == {""}
    assert not any(new for _, new, _ in evening)


def test_a_name_does_not_wobble(evening):
    own = [[(x.sure, x.lo, x.hi) for x in labels if x.kind == "wifi"] for _, _, labels in evening]
    assert sum(a != b for a, b in zip(own, own[1:])) <= 3


@pytest.mark.parametrize("scene, kind, seconds", [
    ({"music": True}, "hopping", 24), ({"oven": True}, "oven", 16),
    ({"steady": 2440}, "steady", 14)])
def test_a_clear_sender_gets_its_name_most_of_the_time(scene, kind, seconds):
    named = []
    for seed in range(16):
        watch, seen = Watch(), []
        for i, row in enumerate(rows_of(seed, seconds, **scene)):
            watch.add(row, i, (6,))
            seen += [x for x in watch.labels if x.kind == kind]
        named += seen[-1:]
    assert len(named) >= 12
    # nobody has seen a real oven or loudspeaker through these radios yet
    assert {x.sure for x in named} == {LIKELY if kind == "steady" else MAYBE}


@pytest.mark.parametrize("share", [.053, .57, .72, .95])
def test_energy_on_every_channel_gets_no_name(share):
    for seed in range(4):
        watch = fed(rows_of(seed, full=share))
        assert watch.reason == "full" and watch.labels == [] and watch.new is None


@pytest.mark.parametrize("own, reason", [(.001, "full"), (.2, "own")])
@pytest.mark.parametrize("after, names", [({}, {"wifi", "beacons"}), ({"quiet": True}, set())])
def test_a_band_that_is_full_no_longer_is_not_called_full(own, reason, after, names):
    for seed in range(6):
        watch, seen = fed(rows_of(seed, 24, own=own, full=.7)), []
        assert watch.reason == reason
        for i, row in enumerate(rows_of(seed + 50, 24, **after)):
            watch.add(row, 24 + i, (6,))
            seen.append((watch.reason, watch.names_in))
        assert seen[8] == ("", 7) and {r for r, _left in seen[8:]} == {""}
        assert watch.names_in == 0 and {x.kind for x in watch.labels} == names


def test_a_full_band_that_never_stops_is_judged_all_the_time():
    """Neither chance nor a pause of some seconds makes it "Listening" for ever."""
    for seed in range(4):
        rows = rows_of(seed, 100, full=.06)
        assert not any(air_rules.was_everything(rows[:n]) for n in range(10, 101, 2))
    lit, dark = rows_of(1, 60, full=.6), rows_of(2, 60)
    watch = fed([dark[i] if i % 12 < 4 else lit[i] for i in range(60)])
    assert watch.reason == "full" and watch.names_in == 0


def test_a_lit_band_while_this_box_sends_much_is_blamed_on_the_box():
    assert fed(rows_of(own=.2, full=.3)).reason == "own"
    assert "wifi" in kinds(fed(rows_of(own=.001, download=6)))


@pytest.mark.parametrize("scene, own, reason", [
    ({"one_dead": True}, .001, "one"), ({"stuck": True}, .001, "disagree"),
    ({"deaf": True}, .02, "deaf")])
def test_radios_that_are_not_to_be_believed_never_say_nothing_strong(tmp_path, scene, own, reason):
    lab = running(tmp_path, **scene)
    lab.engine.parts["air"].sending = Still(own)
    lab.watch("air", 40)
    v = lab.view("air")
    assert lab.engine.parts["air"].watch.reason == reason and v["level"] == "warn"
    assert v["say"] == air_words.say(reason, bool(v["labels"]))
    assert "Nothing strong" not in json.dumps(v) and bool(v["labels"]) == (reason == "one")


def test_only_a_second_ear_makes_wifi_sure():
    alone = [x.sure for seed in range(6) for x in fed(rows_of(seed, download=11), ()).labels
             if x.kind == "wifi" and x.wifi == 11]
    heard = [x.sure for seed in range(6) for x in fed(rows_of(seed, download=11), (11,)).labels
             if x.kind == "wifi" and x.wifi == 11]
    assert alone and max(alone) <= LIKELY and heard and max(heard) == SURE


def test_one_odd_judgement_does_not_change_the_reason(monkeypatch):
    said = iter(["", "", "full", "", "full", "full", "", "own", "", ""])
    monkeypatch.setattr(air_rules, "verdict", lambda rows, known, **_more: (next(said), []))
    watch, seen = fed(rows_of(count=9)), []
    for i, row in enumerate(rows_of(2, 20)):
        watch.add(row, 9 + i)
        if i % 2 == 0:
            seen.append(watch.reason)
    assert seen == ["", "", "", "", "", "full", "full", "full", "full", ""]


def test_something_new_needs_no_name_and_a_new_start_forgets_it():
    watch = fed(rows_of(1, 24, full=.3))
    assert watch.reason == "full" and watch.new is None
    fed(rows_of(2, 8, full=.3, download=11), watch=watch, at=24)
    low, high = watch.new
    assert watch.labels == [] and 50 <= low <= 56 and 68 <= high <= 74
    watch.begin(32)
    assert watch.new is None and watch.start == ""
    fed(rows_of(3, 26, full=.3, download=11), watch=watch, at=32)
    assert watch.new is None


def test_something_new_makes_room_for_a_name_that_explains_it():
    watch, seen = fed(rows_of(1, 24, full=.1)), []
    for i, row in enumerate(rows_of(2, 16, full=.1, download=11)):
        watch.add(row, 24 + i, (6, 11))
        seen.append((watch.new is not None, 11 in {x.wifi for x in watch.labels}))
    assert (True, False) in seen[:10] and seen[-1] == (False, True)
    assert (True, True) not in seen


def test_a_name_of_the_first_rows_does_not_explain_something_new():
    watch = fed(rows_of(1, 24), (6,))
    fed(rows_of(2, 10, download=6), watch=watch, at=24)
    assert kinds(watch) >= {"wifi"} and watch.new and watch.new[0] <= 32 <= 42 <= watch.new[1]


@pytest.mark.parametrize("hole", [3, 7, 10, 12, 13, 15, 19, None])
def test_a_hole_among_the_first_rows_does_not_hide_something_new(hole):
    first, seen = rows_of(1, 24), []
    watch, at = Watch(), 0.0
    for i, row in enumerate([*first, *rows_of(2, 12, download=6)]):
        at += 11 if i == hole else 1
        watch.add(row, at, (6,))
        seen.append(watch.new)
    assert any(seen)


def test_a_name_that_came_late_still_explains_what_is_new():
    """A quiet room at the start: the download is the first name of all, and no riddle."""
    watch = fed(rows_of(1, 30, quiet=True), (11,))
    fed(rows_of(2, 16, quiet=True, download=11), (11,), watch, at=30)
    assert watch.new is None and {x.wifi for x in watch.labels} == {11}


def test_strong_signals_without_a_name_are_not_nothing():
    """A film in bursts: two seconds on, eight off."""
    nameless = 0
    for seed in range(8):
        on, off = rows_of(seed, 30, quiet=True, download=11), rows_of(seed, 30, quiet=True)
        rows = [on[i] if i % 10 < 2 else off[i] for i in range(30)]
        for end in range(14, 31, 2):
            watch = fed(rows[:end], ())
            assert watch.signals
            nameless += not watch.labels and not watch.reason
    assert nameless
    assert not fed(rows_of(1, 20, quiet=True)).signals


def _video(seed, channel, known):
    """A flat table on this channel that comes as evenly from row to row as an oven."""
    rng = random.Random(seed)
    side = [None] + [0] * 80 + [None] * 3
    middle = air_rules.centre(channel)
    return [air_rules.Row(10, 80, *([v if v is None or abs(c - middle) > 9 else
                                     3 + (rng.random() < .3) for c, v in enumerate(side)]
                                    for _ in "ab"), .001) for _ in range(20)]


@pytest.mark.parametrize("channel", [6, 9, 11])
def test_a_video_where_an_access_point_was_read_is_no_oven(channel):
    for seed in range(4):
        rows = _video(seed, channel, ())
        found = {x.kind for x in air_rules.verdict(rows, (channel,))[1]}
        assert "wifi" in found and not found & {"oven", "unknown"}
    assert "oven" in {x.kind for x in air_rules.verdict(_video(1, 9, ()), ())[1]}   # the trap


def test_names_go_when_nobody_listened_for_a_while():
    watch = fed(rows_of(1, 20))
    assert watch.labels and watch.names_in == 0
    watch.add(rows_of(2, 1)[0], 60, (6,))
    assert watch.labels == [] and watch.names_in == 13
    assert watch.picture[1:41] == [""] * 40 and watch.picture[41]


def test_another_setting_of_the_board_begins_a_new_window():
    watch = fed(rows_of(1, 20))
    watch.add(rows_of(2, 1, wide=True)[0], 20, (6,))
    assert watch.labels == [] and watch.start == "" and len(watch.picture) == 21


def test_the_first_twenty_rows_are_the_thin_line():
    watch = fed(rows_of(1, 19, download=11))
    assert watch.start == ""
    watch.add(rows_of(2, 1, download=11)[0], 19, ())
    assert len(watch.start) == 84 and watch.start[0] == "-" and watch.start[62] in "BCD"


def test_two_patches_of_one_name_are_one_line_that_keeps_its_place():
    watch = Watch()
    near, far = Label("unknown", MAYBE, 10, 12), Label("unknown", MAYBE, 60, 62)
    assert watch._one_each([near, far]) == [near]
    watch._shown = {("unknown", 0): far}
    assert watch._one_each([near, far]) == [far]


# --------------------------------------------------------------------------- what is shown when
def _at_home(lab, **more):
    lab.home = lab.engine.home = replace(lab.home, **more)


def test_names_from_before_a_pause_are_not_told_as_of_now(tmp_path):
    lab = running(tmp_path, download=11)
    lab.watch("air", 30)
    lab.scan = {"id": "x"}
    lab.watch("air", 60)
    assert lab.view("air")["labels"] and lab.view("air")["state"] == "waiting"
    lab.scan = None
    lab.engine.sweep = lambda *a: False            # the board talks, but no row comes
    lab.watch("air", 5)
    v = lab.view("air")
    assert (v["state"], v["headline"], v["labels"]) == ("ok", "Listening", [])
    assert lab.engine.parts["air"].pulse(0)["names_in"] >= 14


def test_one_silent_radio_and_nothing_strong(tmp_path):
    lab = running(tmp_path, quiet=True, one_dead=True)
    lab.watch("air", 25)
    v = lab.view("air")
    assert v["labels"] == [] and v["headline"] == v["say"]["line"] == "Nothing strong"
    assert v["say"]["remark"] == "One radio is silent" and v["level"] == "warn"


@pytest.mark.parametrize("scene, own", [({"quiet": True}, .02), ({"full": .3}, .2)])
def test_sending_on_5_ghz_is_not_beside_the_radios(tmp_path, scene, own):
    lab = running(tmp_path, **scene)
    part = lab.engine.parts["air"]
    part.sending = Still(own)
    _at_home(lab, link=Link("wlan9", sim.ROUTER, sim.OWN_NAME, None, 5180, -50, True))
    lab.watch("air", 40)
    assert part.watch.reason not in ("deaf", "own")
    assert "with this box" not in json.dumps(lab.view("air"))


def test_waiting_for_a_scan_is_no_hour_of_the_radios(tmp_path, monkeypatch):
    monkeypatch.setattr(part_air, "HOUR", 60.0)
    lab = running(tmp_path)
    lab.watch("air", 20)
    lab.scan = {"id": "x"}
    lab.watch("air", 70)
    lab.scan = None
    lab.watch("air", 30)
    assert lab.view("air")["active"]
    lab.watch("air", 20)
    assert lab.view("air")["ended"] == "hour"


def test_the_end_of_the_hour_waits_for_an_example(tmp_path, monkeypatch):
    monkeypatch.setattr(part_air, "HOUR", 60.0)
    lab = running(tmp_path)
    lab.watch("air", 40)
    assert lab.ask("air", "teach", kind="oven").ok
    lab.watch("air", 70)
    v = lab.view("air")
    assert v["example"]["state"] == "saved" and v["ended"] == "hour"


def test_a_board_that_is_too_slow_for_names_is_told(tmp_path):
    lab = laboratory(tmp_path)
    part = lab.engine.parts["air"]
    lab.engine.sweep = lambda *a: False
    lab.ask("air", "start")
    for i, row in enumerate(rows_of(1, 22)):       # one row in 3 s
        lab.watch("air", 3)
        part._well = lab.steady
        part.watch.add(row, lab.steady)
        early = lab.view("air") if i == 5 else early if i > 5 else None
    v = lab.view("air")
    assert early["headline"] == "Listening" and v["headline"] == "No names now"
    assert v["say"]["about"] == "The sensor board answers too slowly for names."


def test_a_setting_in_which_no_oven_shows_says_so(tmp_path):
    lab = running(tmp_path, wide=True)
    lab.watch("air", 20)
    assert lab.view("air")["note"] == air_words.NO_OVEN
    play(lab)
    lab.watch("air", 5)
    assert lab.view("air")["note"] == ""


# --------------------------------------------------------------------------- the box itself
def _counters(net, iface, frames, octets):
    folder = net / iface / "statistics"
    folder.mkdir(parents=True, exist_ok=True)
    (net / iface / "phy80211").mkdir(exist_ok=True)
    (folder / "tx_packets").write_text(f"{frames}\n")
    (folder / "tx_bytes").write_text(f"{octets}\n")


def test_what_the_box_sends_itself(tmp_path):
    _counters(tmp_path, "wlan5", 1000, 1_000_000)
    (tmp_path / "eth0" / "statistics").mkdir(parents=True)
    sending = air_box.Sending(tmp_path)
    assert sending.share(10) is None
    _counters(tmp_path, "wlan5", 1100, 1_900_000)
    assert sending.share(11) == pytest.approx(100 * 45e-6 + 900_000 * 8 / 72e6)
    _counters(tmp_path, "wlan5", 3, 500)
    assert sending.share(12) is None                       # it began again
    assert sending.share(13) == 0
    assert sending.share(19) is None                       # a pause
    _counters(tmp_path, "wlan6", 10 ** 6, 10 ** 9)
    assert sending.share(20) == 0 and sending.share(45) is None      # an adapter was plugged in
    assert sending.share(46) == 0
    assert air_box.Sending(tmp_path / "none").share(1) is None


def test_the_channels_that_another_ear_has_heard():
    def point(mac, channel, how="linked"):
        return Point(mac, "x", channel, how)
    own = {sim.ROUTER: point(sim.ROUTER, 36), sim.ROUTER_2: point(sim.ROUTER_2, 11, "listed"),
           sim.LAMP: point(sim.LAMP, 1, "through"), sim.TWIN: point(sim.TWIN, None)}
    home = Home(own, link=Link("wlan9", sim.ROUTER, "x", 36, 5180, -50, True))
    heard = [SimpleNamespace(channel=c) for c in (13, 13, 149, None, 0, "6", True)]
    assert air_box.channels(home, heard) == (1, 11, 13)
    assert air_box.own_channel(home) == 11                 # the Pi itself is on 5 GHz
    assert air_box.own_channel(Home()) is None and air_box.channels(Home()) == ()
    assert air_box.linked(home) is None and air_box.beside(home, .2) is None      # 5 GHz
    assert air_box.beside(Home(), .2) == .2


def test_without_any_network_nothing_of_another_place_is_ours():
    points = {sim.ROUTER: Point(sim.ROUTER, "x", 6, "joined")}
    away = Home(points)
    assert air_box.own_channel(away) is None and air_box.channels(away) == ()
    on_a_cable = Home(points, router=("192.0.2.1", sim.ROUTER))
    assert air_box.own_channel(on_a_cable) == 6 and air_box.linked(on_a_cable) is None


# --------------------------------------------------------------------------- examples
def _saved_files(lab):
    folder = files.folder(lab.config) / "air"
    return sorted(folder.iterdir()) if folder.is_dir() else []


def _saved_counts(lab):
    return {x["kind"]: x["saved"] for x in lab.view("air")["examples"]}


def test_the_whole_life_of_an_example(tmp_path):
    lab = laboratory(tmp_path, oven=True)
    assert lab.ask("air", "teach", kind="oven").ok         # this starts the picture too
    v = lab.view("air")
    assert v["active"] and v["example"] == {"kind": "oven", "name": "Microwave oven",
                                            "state": "saving", "words": ""}
    pulse = lab.watch("air", 18)[-1]
    assert pulse["example_left"] in (42, 43)
    a = lab.ask("air", "teach", kind="music")
    assert not a.ok and a.words == "An example is being saved already, 42 seconds left."
    lab.ask("air", "start")                                # somebody else looks in, and away
    lab.run(41)
    assert lab.view("air")["example"]["state"] == "saving" and not _saved_files(lab)
    lab.run(3)
    v = lab.view("air")
    assert v["example"]["words"] == "Saved: Microwave oven, 1 example now."
    assert v["example"]["state"] == "saved" and _saved_counts(lab)["oven"] == 1
    assert [x["kind"] for x in v["examples"]] == ["quiet", "download", "music", "oven", "other"]
    lab.run(20)
    assert lab.view("air")["example"] is None
    [file] = _saved_files(lab)
    assert re.fullmatch(r"oven-\d{8}-[0-9a-f]{6}\.json", file.name)
    data = json.loads(file.read_text())
    assert set(data) == {"v", "kind", "day", "passes", "channels", "known", "rows"}
    assert (data["v"], data["kind"], data["passes"], data["channels"]) == (1, "oven", 10, 80)
    assert data["known"] == [6] and 54 <= len(data["rows"]) <= 60
    assert all(unpacked(r, 10, 80) for r in data["rows"])
    assert sim.ROUTER not in file.read_text() and sim.OWN_NAME not in file.read_text()


def test_counting_is_by_name_and_foreign_or_cut_files_do_no_harm(tmp_path):
    folder = files.folder(Config(root=tmp_path)) / "air"
    folder.mkdir(parents=True)
    for name in ("oven-20270115-aaaaaa.json", "oven-20270116-bbbbbb.json",
                 "music-20270116-cccccc.json"):
        (folder / name).write_text('{"v":1,"ro')           # cut off: the training skips it
    for name in ("notes.txt", "oven.json", ".oven-20270115-aaaaaa.json.7.x.tmp",
                 "camera-20270115-aaaaaa.json"):
        (folder / name).write_text("x")
    lab = laboratory(tmp_path)
    assert _saved_counts(lab) == {"quiet": 0, "download": 0, "music": 1, "oven": 2, "other": 0}
    assert lab.ask("air", "forget", kind="oven").words == "2 examples deleted: Microwave oven."
    a = lab.ask("air", "forget", kind="oven")
    assert not a.ok and a.words == "There are none."
    assert _saved_counts(lab)["oven"] == 0 and len(_saved_files(lab)) == 5


@pytest.mark.parametrize("what, words", [
    ("scan", "a scan began"), ("stop", "the picture was stopped"), ("silent", "fell silent"),
    ("restart", "fell silent"), ("find", "something else needed the radios"),
    ("narrow", "a few channels only"), ("wide", "other channels meanwhile")])
def test_an_example_with_a_hole_is_thrown_away(tmp_path, what, words):
    lab = laboratory(tmp_path)
    lab.ask("air", "teach", kind="music")
    lab.watch("air", 30)
    if what == "scan":
        lab.scan = {"id": "x"}
    elif what == "stop":
        lab.ask("air", "stop")
    elif what == "silent":
        lab.board.silent = True
    elif what == "restart":
        lab.board.restart()
        lab.engine.bridge.ask = lambda command, done: False
    elif what == "find":
        lab.engine.views["find"] = {"active": True}
    else:
        play(lab, **{what: True})
    said = None
    for _ in range(40):
        lab.watch("air", 1)
        said = lab.view("air")["example"] or said
    assert said["state"] == "failed" and said["words"].startswith("Not saved: ")
    assert words in said["words"] and not _saved_files(lab)


def test_an_example_with_too_few_rows_is_thrown_away(tmp_path, monkeypatch):
    monkeypatch.setattr(part_air, "EVERY", 2.0)            # no hole, but only 30 rows
    lab = laboratory(tmp_path)
    lab.ask("air", "teach", kind="quiet")
    lab.watch("air", 62)
    assert lab.view("air")["example"]["words"] == \
        "Not saved: the sensor board was too busy. Try again."


def test_an_example_can_be_taken_back(tmp_path):
    lab = running(tmp_path)
    a = lab.ask("air", "cancel")
    assert not a.ok and a.words == "Nothing is being saved."
    lab.ask("air", "teach", kind="quiet")
    lab.watch("air", 5)
    assert lab.ask("air", "cancel").words == "Cancelled."
    lab.watch("air", 60)
    assert lab.view("air")["example"] is None and lab.view("air")["active"]
    assert not _saved_files(lab)


@pytest.mark.parametrize("args", [{}, {"kind": "../x"}, {"kind": 5}, {"kind": ""},
                                  {"kind": ["oven"]}, {"kind": None}, {"kind": "Oven"}])
def test_only_the_five_kinds_can_be_saved_or_deleted(tmp_path, args):
    lab = laboratory(tmp_path)
    for verb in ("teach", "forget"):
        a = lab.ask("air", verb, **args)
        assert not a.ok and a.words == "That request was damaged."
    assert not lab.view("air")["active"]


def test_an_example_that_cannot_begin_says_why(tmp_path):
    lab = laboratory(tmp_path)
    lab.scan = {"id": "x"}
    lab.run(1)
    a = lab.ask("air", "teach", kind="oven")
    assert not a.ok and a.words == "A scan is running. The picture goes on after it."
    assert not lab.view("air")["active"]
    lab.scan, lab.plugged = None, False
    lab.run(1)
    assert not lab.ask("air", "teach", kind="oven").ok


def test_many_examples_are_deleted_in_small_lots(tmp_path):
    folder = files.folder(Config(root=tmp_path)) / "air"
    folder.mkdir(parents=True)
    for i in range(25):
        (folder / f"other-20270115-{i:06x}.json").write_text("{}")
    lab = laboratory(tmp_path)
    assert lab.ask("air", "forget", kind="other").words == "20 examples deleted: Something else."
    assert _saved_counts(lab)["other"] == 5
    assert lab.ask("air", "forget", kind="other").words == "5 examples deleted: Something else."


def test_two_hundred_examples_are_the_limit(tmp_path):
    folder = files.folder(Config(root=tmp_path)) / "air"
    folder.mkdir(parents=True)
    for i in range(200):
        (folder / f"other-20270115-{i:06x}.json").write_text("{}")
    lab = laboratory(tmp_path)
    a = lab.ask("air", "teach", kind="oven")
    assert not a.ok and a.words.startswith("Not saved: 200 examples are the limit.")


@pytest.mark.parametrize("error, words", [
    (OSError(errno.ENOSPC, "x"), "Not saved: the disk is full."),
    (PermissionError(errno.EACCES, "x"), "Not saved: the file could not be written.")])
def test_a_card_that_takes_nothing_is_told(tmp_path, monkeypatch, error, words):
    lab = laboratory(tmp_path)
    lab.ask("air", "teach", kind="oven")
    lab.watch("air", 55)
    real = files.write_json

    def write(path, value, *, durable=False):
        if "air" in path.parts:
            raise error
        real(path, value, durable=durable)
    monkeypatch.setattr(files, "write_json", write)
    lab.watch("air", 8)
    v = lab.view("air")
    assert v["example"]["state"] == "failed" and v["example"]["words"] == words
    assert v["state"] == "ok"


# --------------------------------------------------------------------------- the model
def test_a_model_is_named_and_one_that_cannot_be_read_costs_nothing(tmp_path, monkeypatch):
    model = SimpleNamespace(made="2027-01-20", examples=24, days=3)
    monkeypatch.setattr(air_model, "load", lambda config: (model, ""))
    for name in "ab":
        (tmp_path / name).mkdir()
    assert laboratory(tmp_path / "a").view("air")["model"] == {
        "made": "2027-01-20", "examples": 24, "days": 3}

    def broken(config):
        raise RuntimeError("on purpose")
    monkeypatch.setattr(air_model, "load", broken)
    assert laboratory(tmp_path / "b").view("air")["model"] is None


# --------------------------------------------------------------------------- words
def _label(kind, wifi=0, lo=40, hi=70, sure=LIKELY):
    return Label(kind, sure, lo, hi, wifi)


def test_the_names_have_a_fixed_order_and_the_own_wifi_comes_first():
    found = [_label("oven"), _label("wifi", 1), _label("hopping"), _label("unknown", lo=1, hi=4),
             _label("wifi", 11), _label("steady", lo=9, hi=9), _label("beacons"),
             _label("wifi", 6), _label("unknown", lo=20, hi=22)]
    shown = air_words.shown(found, 6, (30, 40))
    assert [x["short"] for x in shown] == [
        "Wi-Fi, ch 6", "Wi-Fi, ch 1", "Wi-Fi, ch 11", "Bluetooth", "Bluetooth", "Microwave",
        "Steady signal", "Something new"]                 # eight at most
    assert "Your network is on it" in shown[0]["about"]
    assert "Your network is not on it" in shown[1]["about"]
    assert "network" not in air_words.shown([_label("wifi", 6)], None)[0]["about"]


def test_a_kind_that_nobody_knows_is_unknown_and_never_printed():
    [x] = air_words.shown([_label("<b>drone</b>")], 6)
    assert x["name"] == "Unknown sender" and x["sure"] == "" and "drone" not in json.dumps(x)


def test_whose_network_a_wifi_name_belongs_to():
    found = [_label("wifi", 6), _label("wifi", 11), _label("wifi", 1)]
    by = {x["name"][-2:].strip(): x["about"] for x in
          air_words.shown(found, 6, ours=(6, 11), linked=6)}
    assert "on it, with this box" in by["6"]
    assert "network is on it, and" in by["11"] and "with this box" not in by["11"]
    assert "Your network is not on it." in by["1"]
    assert "with this box" not in air_words.shown(found, 6, ours=(6,))[0]["about"]


def test_one_spot_is_not_told_as_three():
    [x] = air_words.shown([_label("beacons", sure=MAYBE)], 6)
    assert x["about"].startswith("One of the three spots") and "three" not in air_words.where(x)


def test_a_headline_always_fits():
    kinds_ = ["beacons", "hopping", "oven", "steady", "unknown"]
    for n in range(len(kinds_) + 1):
        for some in itertools.combinations(kinds_, n):
            for wifi in ((), (6,), (6, 11), (13, 10, 11, 12), (1, 4, 7, 10, 13)):
                for new, sure in itertools.product((None, (30, 40)), (MAYBE, LIKELY)):
                    shown = air_words.shown([_label(k, sure=sure) for k in some]
                                            + [_label("wifi", w, sure=sure) for w in wifi], 6, new)
                    for reason in ("", "one", "few", "full", "own", "disagree", "deaf"):
                        assert 0 < len(air_words.headline(shown, reason)) <= 34
    assert all(len(headline) <= 34 for _, _, headline, _ in air_words.STATES.values())
    assert all(len(air_words.state(t)[2]) <= 34 for t in ("Movement radar", "Reach test"))


def test_headlines():
    def line(*labels, reason="", new=None):
        return air_words.headline(air_words.shown(labels, 6, new), reason)
    wifi, other = _label("wifi", 6), _label("wifi", 11)
    assert line(wifi) == "Wi-Fi, channel 6"
    assert line(wifi, other) == "Wi-Fi 6 and 11"
    assert line(wifi, other, _label("beacons"), _label("hopping")) == "Wi-Fi 6 and 11, Bluetooth"
    assert line(wifi, _label("beacons"), _label("oven")) == "Wi-Fi 6, Bluetooth, Microwave"
    assert line(wifi, _label("beacons"), _label("oven", sure=MAYBE)) == \
        "Wi-Fi 6, Bluetooth, Microwave?"
    assert line(_label("oven", sure=MAYBE)) == "Maybe a microwave oven"
    assert line(_label("wifi", 13, sure=MAYBE)) == "Maybe Wi-Fi, channel 13"
    assert line(_label("beacons", sure=MAYBE), _label("hopping"), wifi) == "Wi-Fi 6, Bluetooth"
    assert line(wifi, _label("beacons"), _label("oven"), _label("steady")) == \
        "Wi-Fi 6, Bluetooth and 2 more"
    assert (line(), line(reason="few"), line(reason="full"), line(reason="one")) == (
        "Nothing strong", "Listening", "The band is full", "Nothing strong")
    assert air_words.headline([], signals=True) == air_words.headline([], "one", True) \
        == air_words.headline([], "slow") == "No names now"
    assert line(new=(30, 40)) == "Something new"


def test_places_in_words():
    assert air_words.channels_text(2440, 2475) == "channels 7 to 13"
    assert air_words.channels_text(2428, 2446) == "channels 5 to 7"
    assert air_words.channels_text(2439, 2440) == "channel 6" \
        and air_words.channels_text(2400, 2401) == "channel 1"
    shown = air_words.shown([_label("beacons"), _label("hopping"), _label("oven")], 6)
    assert [air_words.where(x) for x in shown] == [
        "three fixed spots", "the whole band", "channels 7 to 12"]


def test_what_stands_there_instead_of_names():
    assert air_words.say("", True) is None and air_words.say("few", False) is None
    assert air_words.say("", False)["line"] == "Nothing strong"
    assert air_words.say("full", False, new=True)["remark"] == "Something new"
    assert air_words.say("one", True)["line"] == ""
    assert air_words.say("one", False)["line"] == "Nothing strong"
    assert air_words.say("one", False, signals=True)["line"] == "No names now"
    assert air_words.say("", False, signals=True)["remark"] == "Signals, but no pattern"
    assert air_words.say("", True, signals=True) is None
    assert [air_words.level(r) for r in ("", "few", "full", "own", "disagree", "deaf", "one")] \
        == ["none", "none", "note", "note", "warn", "warn", "warn"]


def test_no_text_promises_too_much():
    """Nothing about a channel that is better, a place that is safe, or a strength."""
    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for v in value.values():               # a key is no text
                yield from strings(v)
        elif isinstance(value, (tuple, list)):
            for v in value:
                yield from strings(v)
    texts = list(strings([v for k, v in vars(air_words).items() if k.isupper() or k[0] == "_"
                          if k[:2] != "__" and k not in ("EXAMPLES", "_ORDER")]))
    texts += [t for _kind, *more in air_words.EXAMPLES for t in more]
    texts += [air_words.saved("oven", 2), air_words.deleted("oven", 1), air_words.already(1)]
    assert len(texts) > 60
    for t in texts:
        assert not re.search(r"\b(free|empty|quiet|clean|best channel|better channel|dBm|camera|"
                             r"safe|all clear|nobody is here)\b|!", t, re.I), t
        assert "addition" not in t                         # it works without it
