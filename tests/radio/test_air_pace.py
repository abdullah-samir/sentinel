# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The paces of the live picture: the closer look at what could be a microwave oven, and how the
picture gives way when the board suffers. The invented oven follows the mains look by look."""
from collections import Counter

import pytest

from core.radio import air_rules, air_words
from core.radio.air_closer import Closer
from core.radio.air_rules import MAYBE, Label
from core.radio.air_watch import Watch
from core.radio.part_air import AirPart
from core.radio.singles import Singles
from tests.radio.air_frames import LOOK, Air, play
from tests.radio.helpers import Lab
from tests.radio.test_air_live import Still, _asked, running, sweeps


def split_rows(count, seed=1, at=0.0, **scene):
    """Rows of ten single sweeps, each asked for at some moment of the mains' beat."""
    air, singles, out = Air(seed), Singles(), []
    while len(out) < count:
        at += .09 + air.random.random() * .03
        total = singles.add(air.frame(1, at=at, **scene), at)
        if total:
            out.append(air_rules.read_row(total, 10, .001))
    return out


def whole_rows(count, seed=1, **scene):
    air = Air(seed)
    return [air_rules.read_row(air.frame(10, at=i * .63 + air.random.random() * .02, **scene),
                               10, .001) for i in range(count)]


def states(lab, seconds, step=.5):
    """What people see: [(kinds of the names, pace, note)], twice a second."""
    out, end = [], lab.steady + seconds
    while lab.steady < end:
        lab.watch("air", step)
        v = lab.view("air")
        out.append(({x["kind"] for x in v["labels"]}, lab.engine.pulses["air"]["pace"],
                    v["pace_note"]))
    return out


# --------------------------------------------------------------------------- the beat
def test_the_beat_shows_in_whole_sweeps_and_split_rows_do_not_claim_one():
    for seed in range(10):
        whole, split = whole_rows(20, seed, oven=True), split_rows(20, seed, oven=True)
        assert not any(r.split for r in whole) and all(r.split for r in split)
        assert "oven" in {x.kind for x in air_rules.verdict(whole, (6,))[1]}
        assert "oven" not in {x.kind for x in air_rules.verdict(split, (6,))[1]}
        assert all(b.beat is None for b in air_rules.judge(split, (6,)).blocks)
        mixed = [*whole[:10], split[0], *whole[10:]]
        assert all(b.beat is None for b in air_rules.judge(mixed[-20:], (6,)).blocks)


def test_a_model_is_not_asked_about_split_rows():
    from core.radio import air_model
    from tests.radio.test_air_model import file
    model = air_model.read(file("oven"))
    whole = whole_rows(20, download=10, share=.35)
    assert air_model.settle([], whole, model)
    rows = split_rows(20, oven=True)
    found = air_rules.verdict(rows, (6,))[1]
    assert air_model.settle(found, rows, model) == air_model.settle(found, rows)


# --------------------------------------------------------------------------- the closer look
def test_an_oven_gets_its_name_by_a_closer_look_and_keeps_it_when_the_picture_is_fast(tmp_path):
    lab = running(tmp_path, oven=True)
    seen = states(lab, 90)
    named = [i for i, (kinds, _, _) in enumerate(seen) if "oven" in kinds]
    assert named[0] <= 36 and named == list(range(named[0], len(seen)))        # within 18 s
    assert not any("unknown" in kinds for kinds, _, _ in seen)
    paces = [pace for _, pace, _ in seen]
    close = paces.count("close")
    assert paces[0] == paces[-1] == "fast" and 12 <= close <= 24               # 6 to 12 s
    notes = [note for _, _, note in seen]      # they come once a second, so a bit later
    assert set(notes) == {
        "", "Looking closer for some seconds: this could be a microwave oven."}
    assert abs(sum(map(bool, notes)) - close) <= 2 and notes[-1] == ""
    assert 11 <= _asked(lab)["scan 10"] <= 18


def test_what_is_no_oven_is_looked_at_once(tmp_path):
    lab = running(tmp_path, download=10, share=.35)
    seen = states(lab, 120)
    assert not any(kinds & {"oven", "unknown"} for kinds, _, _ in seen)
    assert "wifi" in seen[40][0] and seen[40:] == [seen[40]] * len(seen[40:])
    assert 9 <= _asked(lab)["scan 10"] <= 20


def test_an_oven_that_starts_later_and_one_that_pauses(tmp_path):
    lab = running(tmp_path)
    states(lab, 25)
    play(lab, oven=True)
    seen = [kinds for kinds, _, _ in states(lab, 30)]
    assert "oven" in seen[32] and all("oven" in kinds for kinds in seen[32:])
    ever = 0
    for _ in range(3):                         # at half power it rests for seconds
        play(lab)
        states(lab, 11)
        play(lab, oven=True)
        ever += any("oven" in kinds for kinds, _, _ in states(lab, 11))
    assert ever == 3


def test_an_oven_at_half_power_from_the_start(tmp_path):
    lab, named = running(tmp_path), 0
    for _ in range(5):
        play(lab, oven=True)
        named += any("oven" in kinds for kinds, _, _ in states(lab, 11))
        play(lab)
        states(lab, 11)
    assert named >= 3


def test_after_minutes_it_looks_again_and_no_name_moves(tmp_path):
    lab = running(tmp_path, oven=True)
    states(lab, 30)
    before = _asked(lab)["scan 10"]
    seen = states(lab, 340)
    assert all("oven" in kinds for kinds, _, _ in seen)
    assert 8 <= _asked(lab)["scan 10"] - before <= 20


def test_in_full_spectrum_no_oven_can_be_told_and_nobody_looks_closer(tmp_path):
    lab = running(tmp_path, oven=True, wide=True)
    seen = states(lab, 40)
    assert {pace for _, pace, _ in seen} == {"fast"} and not any("oven" in k for k, _, _ in seen)
    assert lab.view("air")["note"] == air_words.NO_OVEN


def test_a_scan_ends_a_closer_look(tmp_path):
    lab = running(tmp_path, oven=True)
    while lab.engine.pulses.get("air", {}).get("pace") != "close":
        lab.watch("air", .25)
    lab.scan = {"id": "x"}
    lab.watch("air", 1)
    count = sweeps(lab)
    lab.watch("air", 10)
    assert sweeps(lab) == count and lab.view("air")["pace_note"] == ""
    lab.scan = None
    assert any("oven" in kinds for kinds, _, _ in states(lab, 25))


def test_answers_are_forgotten_a_minute_after_the_patch_has_gone():
    closer, oven = Closer(), whole_rows(12, oven=True)
    closer.suspect(split_rows(6, oven=True), (6,), 0.0)
    assert closer.looking
    found = [x for i, r in enumerate(oven) if (x := closer.add(r, (6,), None, i * .6))]
    assert [x.kind for x in found] == ["oven"] and found[0].sure == MAYBE and not closer.looking
    patch = air_rules.patches(split_rows(6, seed=5, oven=True))[0]
    assert closer.beat(patch, (6,), 20) < .45 and not closer.looking
    quiet = split_rows(1)[0]
    closer.add(quiet, (6,), None, 60.0)
    assert closer.beat(patch, (6,), 20) is not None        # it was seen a moment ago ...
    closer.add(quiet, (6,), None, 130.0)
    assert closer.beat(patch, (6,), 20) is None and closer.looking         # ... and now it was not


def test_a_name_that_a_model_gave_to_whole_rows_holds_for_split_ones():
    closer = Closer()
    patch = air_rules.patches(split_rows(6, oven=True))[0]
    closer.suspect(split_rows(6, oven=True), (6,), 0.0)
    for i, r in enumerate(whole_rows(12, oven=True)):
        closer.add(r, (6,), None, i * .6)
    closer._answers[0].oven = Label("oven", 2, patch.lo, patch.hi, signs=("model",))
    split = Label("oven", MAYBE, patch.lo + 1, patch.hi)
    assert [(x.kind, x.sure, x.lo) for x in closer.settle([split])] == [("oven", 2, patch.lo + 1)]
    wifi = Label("wifi", 2, 1, 20, 1)
    assert closer.settle([wifi]) == [wifi]


@pytest.mark.parametrize("scene, kind", [
    ({}, "wifi"), ({}, "beacons"), ({"music": True}, "hopping"), ({"steady": 2465}, "steady"),
    ({"download": 11}, "wifi")])
def test_the_other_names_come_from_split_rows_as_from_whole_ones(scene, kind):
    def share(make):
        good = [kind in {x.kind for x in air_rules.verdict(make(20, seed, **scene), (6,))[1]}
                for seed in range(30)]
        return sum(good) / len(good)
    assert share(split_rows) >= share(whole_rows) - .25


@pytest.mark.parametrize("lasts", [.62, 1.02, 1.4, 3.5])
def test_a_line_of_the_minute_is_a_second_however_long_a_row_takes(lasts):
    watch, rows = Watch(), whole_rows(16)
    for i, row in enumerate(rows):
        watch.add(row, i * lasts, (6,), None, lasts - .02)
    assert abs(len(watch.picture) - 16 * lasts) <= 1.5 and "" not in watch.picture
    watch.add(rows[0], 16 * lasts + 10, (6,), None, .6)        # nobody listened for ten seconds
    assert watch.picture.count("") in (9, 10, 11) and watch.picture[0]


# --------------------------------------------------------------------------- sparing the board
def test_one_lost_frame_makes_it_slow_and_two_more_end_it(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 12)
    lab.board.dropped += 1
    lab.watch("air", 6)
    p, v = lab.engine.pulses["air"], lab.view("air")
    assert p["pace"] == "slow" and v["active"] and v["state"] == "ok"
    assert v["pace_note"] == "Slower for ten minutes: the board was losing frames."
    count = sweeps(lab)
    lab.watch("air", 20)
    assert 18 <= sweeps(lab) - count <= 21 and lab.engine.pulses["air"]["rate"] <= 1.4
    lab.watch("air", 580)
    assert lab.engine.pulses["air"]["pace"] == "fast" and lab.view("air")["pace_note"] == ""
    for _ in range(3):
        lab.board.dropped += 1
        lab.watch("air", 5)
    v = lab.view("air")
    assert v["ended"] == "guard" and v["why"].endswith("lost frames.") and not v["active"]
    assert v["pace_note"] == ""


def test_a_late_heartbeat_makes_it_slow_and_two_more_end_it(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 12)
    lab.board._due["heartbeat"] += 2.5
    lab.watch("air", 9)
    assert lab.engine.pulses["air"]["pace"] == "slow"
    assert lab.view("air")["pace_note"] == "Slower for ten minutes: the board could not keep up."
    for _ in range(2):
        lab.board._due["heartbeat"] += 2.5
        lab.watch("air", 7.5)
    v = lab.view("air")
    assert v["ended"] == "guard" and v["why"] == \
        "Stopped, because the sensor board could not keep up."


def test_one_heartbeat_that_got_damaged_on_its_way_is_not_a_late_one(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 12)
    lab.board._due["heartbeat"] += 5
    lab.watch("air", 14)
    assert lab.engine.pulses["air"]["pace"] == "fast" and lab.view("air")["pace_note"] == ""


def test_a_port_that_was_lent_for_a_while_is_not_the_boards_fault(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 12)
    lab.plugged = False
    lab.watch("air", 13)
    lab.plugged = True
    lab.watch("air", 14)
    assert lab.engine.pulses["air"]["pace"] == "fast" and lab.view("air")["pace_note"] == ""


def test_a_hot_board_gets_ten_minutes_and_then_a_rest(tmp_path):
    lab = Lab(tmp_path, AirPart, addition=True)
    lab.engine.parts["air"].sending = Still()
    play(lab)
    lab.run(6)
    lab.ask("air", "start")
    lab.watch("air", 10)
    lab.board.temp = 92
    lab.watch("air", 6)
    assert lab.engine.pulses["air"]["pace"] == "slow"
    assert lab.view("air")["pace_note"] == \
        "Slower for ten minutes: the sensor board got hot."
    lab.board.temp = 84                        # that has helped
    lab.watch("air", 610, step=.5)
    assert lab.engine.pulses["air"]["pace"] == "fast"
    lab.board.temp = 93                        # ... and now it does not
    lab.watch("air", 595, step=.5)
    assert lab.view("air")["active"]
    lab.watch("air", 20)
    v = lab.view("air")
    assert v["ended"] == "guard" and v["why"] == "Stopped, because the sensor board is hot."


def test_what_was_lost_while_nobody_swept_is_not_the_pictures_fault(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 12)
    lab.scan = {"id": "x"}
    lab.watch("air", 6)
    for _ in range(3):
        lab.board.dropped += 4
        lab.watch("air", 5)
    lab.scan = None
    lab.watch("air", 1)
    assert lab.engine.pulses["air"]["pace"] == "fast"


def test_an_example_is_taken_as_ever(tmp_path):
    """New examples must be like the old ones: whole sweeps, one a second."""
    lab = running(tmp_path)
    lab.watch("air", 5)
    lab.board.commands.clear()
    assert lab.ask("air", "teach", kind="music").ok
    lab.watch("air", 55)
    assert _asked(lab)["scan 10"] >= 50 and _asked(lab)["scan 1"] <= 2
    assert lab.engine.pulses["air"]["pace"] == "slow" and lab.view("air")["pace_note"] == ""
    lab.watch("air", 8)
    assert lab.view("air")["example"]["state"] == "saved"
    assert lab.engine.pulses["air"]["pace"] == "fast"


# --------------------------------------------------------------------------- everybody else
def test_nobody_starves_while_the_picture_runs(tmp_path):
    lab = Lab(tmp_path, addition=True)         # every feature
    play(lab)
    lab.run(30)
    lab.ask("air", "start")
    lab.watch("air", 200)
    jam = lab.engine.parts["jam"]
    assert jam.band.seen is not None and lab.steady - jam.band.seen[0] < 200
    assert lab.steady - lab.engine.parts["ears"].radios.at < 15
    asked = _asked(lab)
    assert asked["scan 1"] > 1200 and lab.engine.pulses["air"]["rate"] > 7
    assert "" not in lab.engine.pulses["air"]["rows"]


def test_somebody_else_who_wants_the_radios_all_the_time_gets_his_turns(tmp_path):
    from tests.radio.test_air_live import Greedy
    lab = running(tmp_path, Greedy)
    lab.watch("air", 40)
    got = [t for t in lab.engine.parts["jam"].got if t > 107]
    assert max(b - a for a, b in zip(got, got[1:])) <= 3
    v, p = lab.view("air"), lab.engine.pulses["air"]
    assert "" not in p["rows"] and v["labels"] and p["pace"] == "close"
    assert v["pace_note"] == "Slower: another check needs the radios as well."


def test_a_proof_in_the_middle_does_not_make_the_picture_slower(tmp_path):
    """The board keeps the line for itself for 1.5 s then, and that says nothing about the air."""
    lab = Lab(tmp_path, addition=True)
    lab.board.ballast = 650
    play(lab)
    lab.run(30)
    lab.ask("air", "start")
    lab.watch("air", 15)
    lab.engine.board.send("guard proof")
    seen = states(lab, 11, step=.25)
    assert lab.board.commands.count("guard proof") >= 1
    assert {(pace, note) for _, pace, note in seen} == {("fast", "")}
    p = lab.engine.pulses["air"]
    assert "" not in p["rows"] and p["flow"]["rows"].count("") <= 5


@pytest.mark.parametrize("ballast, rate", [(0, 9), (650, 6.5), (2300, 3.2)])
def test_ordinary_air_is_fast_however_long_its_answers_are(tmp_path, ballast, rate):
    """Seen on the real board: 1,000 bytes in the evening, up to 3,300 for moments."""
    lab = running(tmp_path)
    lab.board.ballast = ballast
    seen = states(lab, 60)
    assert {pace for _, pace, _ in seen} == {"fast"}
    p = lab.engine.pulses["air"]
    assert p["rate"] >= rate and "" not in p["rows"] and "" not in p["flow"]["rows"]
    assert {"wifi", "beacons"} <= seen[-1][0]


def test_the_countdown_to_the_names_is_in_seconds(tmp_path):
    lab = running(tmp_path)
    lab.board.ballast = 650
    lab.watch("air", 4)
    left, began = lab.engine.pulses["air"]["names_in"], lab.steady
    while not lab.view("air")["labels"]:
        lab.watch("air", .5)
    assert abs(lab.steady - began - left) <= 3 and lab.engine.pulses["air"]["names_in"] <= 1


def test_the_wifi_heard_has_no_holes_when_lines_wait_behind_a_long_answer(tmp_path):
    lab = Lab(tmp_path, AirPart, addition=True)
    part, delay = lab.engine.parts["air"], [0]
    feed = lab.engine.feed

    def late(frame):                           # every third line comes 0.3 s late, with the next
        delay[0] += 1
        held.append(frame)
        if delay[0] % 4 == 0 or frame["t"] != "guard_live":
            while held:
                feed(held.pop(0))
    held = []
    play(lab)
    lab.run(6)
    lab.engine.feed = late
    lab.ask("air", "start")
    lab.watch("air", 40)
    rows = lab.engine.pulses["air"]["heard"]["rows"]
    assert len(rows) == 300 and None not in rows and part._is_fine(lab.steady)
    assert len({tuple(r) for r in rows}) > 40


def test_the_picture_that_nobody_looks_at_ends_with_its_quick_lines(tmp_path):
    lab = Lab(tmp_path, AirPart, addition=True).run(6)
    lab.ask("air", "start")
    lab.run(20)
    count, said = sweeps(lab), lab.board.commands.count("guard quick")
    lab.run(60)
    assert sweeps(lab) == count and lab.board.commands.count("guard quick") == said
    assert not lab.engine.quick and not lab.engine.parts["air"].active


def test_an_answer_that_never_comes_in_the_middle_of_a_fast_picture(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 5)
    ask, lab.engine.bridge.ask = lab.engine.bridge.ask, lambda command, done: True
    lab.watch("air", 6)
    flow = lab.engine.pulses["air"]["flow"]
    assert flow["rows"][:30] == [""] * 30 and abs(flow["n"] - lab.steady * 10) <= 4
    assert lab.engine.pulses["air"]["rate"] is None
    lab.engine.bridge.ask = ask
    lab.engine._sweeping = ""                  # the link gives up after ten seconds
    lab.watch("air", 60)
    assert lab.view("air")["state"] == "ok" and lab.engine.pulses["air"]["rate"] > 7


def test_one_lost_line_costs_the_fast_picture_a_moment(tmp_path):
    lab = running(tmp_path)
    lab.watch("air", 5)
    ask, asked = lab.engine.bridge.ask, []

    def lost(command, done):
        asked.append(command)
        lab.engine.bridge.ask = ask
        done(False, "the ESP did not answer in time", None)
        return True
    lab.engine.bridge.ask = lost
    lab.watch("air", 4)
    assert asked == ["scan 1"] and lab.engine.pulses["air"]["rate"] > 7
    assert lab.view("air")["state"] == "ok"


def test_with_one_dead_radio_a_look_is_all_or_nothing(tmp_path):
    lab = running(tmp_path, one_dead=True, download=6)
    lab.watch("air", 12)
    rows = lab.engine.pulses["air"]["flow"]["rows"]
    assert len(rows) == 120 and {c for row in rows for c in row} == {"-", "0", "K"}


def test_a_restart_of_the_board_in_the_middle_of_a_fast_picture(tmp_path):
    lab = Lab(tmp_path, AirPart, addition=True)
    play(lab)
    lab.run(6)
    lab.ask("air", "start")
    lab.watch("air", 10)
    lab.board.restart()
    lab.watch("air", 12)
    v, p = lab.view("air"), lab.engine.pulses["air"]
    assert v["state"] == "ok" and p["pace"] == "fast" and p["rate"] > 7 and p["heard"]["fine"]


def test_every_look_of_the_mains_is_met_by_the_invented_oven():
    air = Air(1)
    hits = Counter(air._burns(55, 1, t * .0011, 80 * LOOK) for t in range(2000))
    assert .42 <= hits[1] / 2000 <= .5
    assert air._burns(20, 10, 0, 80 * LOOK) == 0
