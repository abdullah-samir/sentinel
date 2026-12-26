# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Recordings of the live picture: when one runs and ends, what is in it, what stays on the disk
after a power cut, a full disk or a file that somebody has made himself. All air is invented."""
import errno
import gzip
import json
import os
import re
import subprocess
import sys
import time

import pytest

from core.radio import air_record, air_study, air_words, files
from core.radio.air_record import Recorder, checked, digits, load, valid_id
from core.radio.part_air import AirPart
from tests.radio import simboard as sim
from tests.radio.air_frames import Air, play
from tests.radio.helpers import Lab
from tests.radio.test_air_live import Still

ID = "20270115-080000-4f3a"


@pytest.fixture(autouse=True)
def studied_at_once(monkeypatch):
    """The study runs in the test itself and not as a program of its own."""
    def run(config, id_, stopping):
        air_study.write(config, id_)
        return True
    monkeypatch.setattr(air_study, "run", run)


def laboratory(tmp_path, addition=False, seconds=6, **scene):
    lab = Lab(tmp_path, AirPart, addition=addition)
    lab.engine.parts["air"].sending = Still()
    play(lab, **scene)
    return lab.run(seconds)


def recording(tmp_path, minutes=1, addition=False, **more):
    lab = laboratory(tmp_path, addition)
    a = lab.ask("air", "record", minutes=minutes, **more)
    assert a.ok, a.words
    return lab


def items(lab):
    return lab.view("air")["recordings"]


def only(lab):
    """What is on the disk of the only recording there is."""
    (item,) = items(lab)
    return load(lab.config, item["id"])


def folder(lab):
    return air_record.folder(lab.config)


def contents(rows=30, **more):
    row = "0" * 20
    return {"v": 1, "id": ID, "name": "Kitchen", "at": 1_800_000_000.0, "seconds": 60.0,
            "own_channel": 6, "known": [6], "mode": "r", "first": 1, "channels": 80, "fast": 9.0,
            "note": "", "air": None, "names": [], "pauses": [], "own": [], "heard": [],
            "rows": [[100 * i, row, row] for i in range(rows)], **more}


# --------------------------------------------------------------------------- one recording
def test_a_minute_is_recorded_saved_and_studied_although_nobody_looks(tmp_path):
    lab = recording(tmp_path, name="Kitchen,\n oven on")
    v = lab.view("air")
    assert v["active"] and v["recordings"] == []
    r = v["recording"]
    assert valid_id(r["id"]) and r["since"] == pytest.approx(lab.time, abs=1)
    assert (r["until"], r["adapter"], r["channel"], r["by"]) == (60, False, None, "test")
    lab.run(30)                                # nobody looks any more
    assert lab.view("air")["recording"]["seconds"] in (29, 30, 31)
    lab.run(32)
    (item,) = items(lab)
    assert lab.view("air")["recording"] is None
    assert (item["id"], item["name"], item["seconds"], item["state"]) == (
        r["id"], "Kitchen, oven on", 60, "ready")
    assert item["line"] and item["bytes"] > 1000 and not item["adapter"]
    got = only(lab)
    assert 380 <= len(got["rows"]) <= 800 and got["note"] == "" and got["pauses"] == []
    assert got["fast"] == pytest.approx(len(got["rows"]) / 60, abs=.3)
    assert (got["own_channel"], got["first"], got["channels"], got["mode"]) == (6, 1, 80, "r")
    assert not lab.view("air")["active"]       # and the picture ends when nobody looks


def test_every_single_look_is_in_it_as_the_board_has_sent_it(tmp_path):
    lab = laboratory(tmp_path)
    sent, say = [], lab.board.say

    def heard(**frame):
        if frame["t"] == "scan_result":
            sent.append(frame)
        say(**frame)
    lab.board.say = heard
    assert lab.ask("air", "record", minutes=1).ok
    lab.run(62)
    rows = only(lab)["rows"]
    for (ms, *sides), frame in zip(rows, sent):
        for side, module in zip(sides, frame["modules"]):
            bits = f"{int(side, 16):080b}"
            assert len(side) == 20 and [h["ch"] for h in module["hits"]] == [
                i + 1 for i, bit in enumerate(bits) if bit == "1"]
    times = [ms for ms, *_ in rows]
    assert times == sorted(times) and times[0] < 300 and 59_000 < times[-1] <= 60_100


def test_a_whole_sweep_is_written_as_a_count_for_each_place():
    module = Air(3).frame(10, download=11)["modules"][0]
    text = digits(module, 1, 80, 10)
    assert len(text) == 80 and set(text) <= set("0123456789A")
    assert {h["ch"]: h["hits"] for h in module["hits"]} == {
        i + 1: int(c, 16) for i, c in enumerate(text) if c != "0"}
    single = {"hits": [{"ch": 1, "hits": 1}, {"ch": 80, "hits": 1}, {"ch": 5, "hits": 0}, 7,
                       {"ch": 99, "hits": 1}, {"ch": "3", "hits": 1}, {"ch": 8, "hits": True}]}
    assert digits(single, 1, 80, 1) == "8" + "0" * 18 + "1"
    assert digits(single, 1, 100, 1) == "8" + "0" * 18 + "1" + "00002"


def test_names_are_in_it_from_when_to_when(tmp_path):
    lab = laboratory(tmp_path)
    assert lab.ask("air", "record", minutes=5).ok
    lab.run(90)
    play(lab, download=11)
    lab.run(100)
    play(lab)
    lab.run(115)
    names = {x["name"]: x for x in only(lab)["names"]}
    x = names["Wi-Fi, channel 11"]
    assert 95_000 < x["from_ms"] < 130_000 and 190_000 < x["to_ms"] < 220_000
    assert 2450 <= x["lo"] <= 2456 and 2468 <= x["hi"] <= 2474 and x["short"] == "Wi-Fi, ch 11"
    assert names["Wi-Fi, channel 6"]["to_ms"] > 290_000


def test_how_much_wifi_was_heard_is_fine_with_the_addition_and_coarse_without(tmp_path):
    fine, coarse = (only(recording(tmp_path / str(a), addition=a).run(62)) for a in (True, False))
    assert len(fine["heard"]) >= 580 and all(None not in row for row in fine["heard"])
    assert 10 <= len(coarse["heard"]) <= 13
    assert all(row[1] > 50 and row[2:] == [None, None] for row in coarse["heard"])


# --------------------------------------------------------------------------- how it ends
def test_until_stop_and_ten_minutes_at_most(tmp_path):
    lab = recording(tmp_path, minutes=0)
    assert lab.view("air")["recording"]["until"] is None
    lab.run(20)
    assert lab.ask("air", "record_stop").ok
    lab.run(1)
    assert items(lab)[0]["seconds"] == 20 and only(lab)["note"] == ""
    a = lab.ask("air", "record_stop")          # somebody else has pressed it as well
    assert not a.ok and a.words == air_words.NOT_RECORDING
    assert lab.ask("air", "record", minutes=0).ok
    lab.run(602)
    assert lab.view("air")["recording"] is None and items(lab)[0]["seconds"] == 600


def test_the_time_left_is_in_the_pulse(tmp_path):
    lab = recording(tmp_path)
    left = [p["record_left"] for p in lab.watch("air", 61)]
    assert left[0] == 60 and left[-1] is None and left[-20] <= 5
    assert [x for x in left if x is not None] == sorted((x for x in left if x is not None),
                                                         reverse=True)


def test_a_scan_ends_it_and_what_there_is_stays(tmp_path):
    lab = recording(tmp_path, minutes=5)
    lab.run(40)
    lab.scan = {"id": "x"}
    lab.run(5)
    (item,) = items(lab)
    assert lab.view("air")["recording"] is None and 39 <= item["seconds"] <= 42
    assert only(lab)["note"] == air_words.CUT_SHORT["scan"]
    assert item["state"] == "studying"         # not beside a scan
    a = lab.ask("air", "record", minutes=1)
    assert not a.ok and "scan" in a.words
    lab.scan = None
    lab.run(3)
    assert items(lab)[0]["state"] == "ready"


@pytest.mark.parametrize("verb", ["stop", "engine", "raises"])
def test_whatever_ends_the_picture_the_recording_is_kept(tmp_path, verb, monkeypatch):
    lab = recording(tmp_path, minutes=5)
    lab.run(30)
    if verb == "stop":
        assert lab.ask("air", "stop").ok
        lab.run(1)
    elif verb == "raises":
        monkeypatch.setattr(AirPart, "_watch_heat", lambda *a: 1 / 0)
        lab.run(1)
        lab.engine.close()
    else:
        lab.engine.close()
    (there,) = air_record.recordings(lab.config)
    assert there["seconds"] in (30, 31) and there["state"] in ("ready", "studying")
    assert load(lab.config, there["id"])["note"] == air_words.CUT_SHORT[
        {"stop": "stopped", "engine": "ended", "raises": "broken"}[verb]]
    lab.restart_engine()                       # and is studied after the next start
    lab.run(8)
    assert [x["state"] for x in items(lab)] == ["ready"]


def test_a_silent_or_restarting_board_makes_a_pause(tmp_path):
    lab = recording(tmp_path)
    lab.run(15)
    lab.board.restart()
    lab.run(5)
    assert lab.view("air")["recording"]
    lab.board.silent = True
    lab.run(25)
    lab.board.silent = False
    lab.run(17)
    got = only(lab)
    (begin, end, why), = got["pauses"]
    assert 19_000 < begin < 22_000 and 40_000 < end < 60_000 and why
    assert not any(begin + 100 < ms < end - 100 for ms, *_ in got["rows"])


def test_a_board_that_is_pulled_out_leaves_no_recording_of_nothing(tmp_path):
    lab = recording(tmp_path)
    lab.plugged = False
    lab.run(62)
    (item,) = items(lab)
    assert item["state"] == "failed" and item["line"] == air_words.NOTHING_HEARD
    assert not folder(lab).exists() or not os.listdir(folder(lab))
    assert lab.ask("air", "record_delete", id=item["id"]).ok and items(lab) == []


def test_other_channels_end_it_because_nothing_can_be_compared(tmp_path):
    lab = recording(tmp_path, minutes=5)
    lab.run(30)
    play(lab, wide=True)
    lab.run(5)
    assert only(lab)["note"] == air_words.CUT_SHORT["changed"]
    assert lab.ask("air", "record", minutes=1).ok
    lab.run(62)
    got = load(lab.config, items(lab)[0]["id"])
    assert got["channels"] == 100 and {len(a) for _, a, _ in got["rows"]} <= {25, 100}


def test_a_clock_that_is_set_moves_the_day_and_not_the_looks(tmp_path):
    lab = recording(tmp_path)
    lab.run(20)
    lab.set_clock(3600)
    lab.run(42)
    got = only(lab)
    assert got["at"] == pytest.approx(lab.time - 62, abs=3) and got["seconds"] == 60
    assert got["pauses"] == []


# --------------------------------------------------------------------------- who may what
def test_two_people_who_press_at_once(tmp_path):
    lab = recording(tmp_path)
    a = lab.ask("air", "record", minutes=5)
    assert not a.ok and a.words == "A recording is running already, 60 seconds left at most."
    assert not lab.ask("air", "teach", kind="quiet").ok
    lab.run(62)
    assert len(items(lab)) == 1
    lab.engine.watch("air")
    assert lab.ask("air", "teach", kind="quiet").ok
    a = lab.ask("air", "record", minutes=1)
    assert not a.ok and a.words == air_words.WHILE_SAVING


@pytest.mark.parametrize("args", [{}, {"minutes": 2}, {"minutes": True}, {"minutes": "1"},
                                  {"minutes": 1, "adapter": "yes"}, {"minutes": 1, "name": ["x"]},
                                  {"minutes": 1, "channel": 14}, {"minutes": 1, "channel": "6"},
                                  {"minutes": None}, {"minutes": 1e9}])
def test_odd_wishes_are_refused_in_a_sentence(tmp_path, args):
    lab = laboratory(tmp_path)
    a = lab.ask("air", "record", **args)
    assert not a.ok and a.words.endswith(".") and lab.view("air")["recording"] is None


def test_thirty_are_the_limit(tmp_path):
    lab = laboratory(tmp_path)
    for i in range(air_record.MOST):
        air_record.save(lab.config, contents(id=f"20270115-0800{i:02d}-0000"))
        air_study.write(lab.config, f"20270115-0800{i:02d}-0000")
    lab.restart_engine()
    lab.run(6)
    assert len(items(lab)) == 30 and items(lab)[0]["id"] == "20270115-080029-0000"
    a = lab.ask("air", "record", minutes=1)
    assert not a.ok and a.words == air_words.SHELF_FULL
    assert lab.ask("air", "record_delete", id=items(lab)[3]["id"]).ok
    assert lab.ask("air", "record", minutes=1).ok


def test_a_new_name_and_a_deletion(tmp_path):
    lab = recording(tmp_path)
    lab.run(62)
    id_ = items(lab)[0]["id"]
    assert lab.ask("air", "record_rename", id=id_, name="  <b>Bath</b>\x00\n" + "x" * 99).ok
    assert items(lab)[0]["name"] == ("<b>Bath</b> " + "x" * 99)[:40] == load(
        lab.config, id_)["name"]
    lab.restart_engine()
    lab.run(6)
    assert items(lab)[0]["name"].startswith("<b>Bath</b> x")
    assert lab.ask("air", "record_delete", id=id_).ok
    assert items(lab) == [] and os.listdir(folder(lab)) == []
    assert not lab.ask("air", "record_delete", id=id_).ok


EVIL = ["../../../etc/passwd", "..", "", None, 7, "20270115-080000-4f3a/../x",
        "20270115-080000-4F3A",
        "20270115-080000-4f3a\n", "٢٠٢٧٠١١٥-080000-4f3a", ["20270115-080000-4f3a"], {}]


@pytest.mark.parametrize("id_", EVIL)
def test_an_id_from_outside_never_becomes_a_path(tmp_path, id_):
    lab = laboratory(tmp_path)
    outside = files.folder(lab.config) / "air" / "settings.json.gz"
    outside.parent.mkdir(parents=True)
    outside.write_bytes(b"x")
    assert not valid_id(id_)
    assert load(lab.config, id_) is None and air_record.study_of(lab.config, id_) is None
    assert not air_record.rename(lab.config, id_, "x") and not air_record.delete(lab.config, id_)
    for verb in ("record_delete", "record_rename"):
        a = lab.ask("air", verb, id=id_, name="x")
        assert not a.ok and a.words == air_words.NO_RECORDING
    with pytest.raises(ValueError):
        air_record.save(lab.config, contents(id=id_))
    with pytest.raises(ValueError):
        air_record.keep_study(lab.config, id_, {})
    assert outside.read_bytes() == b"x"


# --------------------------------------------------------------------------- the disk
def test_a_full_disk_is_said_and_leaves_nothing_behind(tmp_path, monkeypatch):
    lab = recording(tmp_path)
    lab.run(30)
    real = os.fsync

    def full(fd):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(os, "fsync", full)
    lab.run(32)
    monkeypatch.setattr(os, "fsync", real)
    (item,) = items(lab)
    assert (item["state"], item["line"]) == ("failed", air_words.NOT_SAVED["disk"])
    assert os.listdir(folder(lab)) == []
    assert lab.ask("air", "record", minutes=1).ok
    lab.run(62)
    assert [x["state"] for x in items(lab)] == ["ready", "failed"]


def test_a_disk_that_is_nearly_full_is_said_before_ten_minutes_are_lost(tmp_path, monkeypatch):
    lab = laboratory(tmp_path)
    monkeypatch.setattr(os, "statvfs", lambda p: os.statvfs_result((4096,) * 2 + (1000,) * 8))
    a = lab.ask("air", "record", minutes=10)
    assert not a.ok and a.words == air_words.NOT_SAVED["disk"]


def test_the_engine_goes_on_while_a_slow_card_is_written(tmp_path):
    lab = laboratory(tmp_path)
    lab.hold = {"air-save"}
    assert lab.ask("air", "record", minutes=1).ok
    lab.run(70)
    (item,) = items(lab)
    assert item["state"] == "studying" and item["bytes"] == 0
    assert lab.ask("air", "record_delete", id=item["id"]).words == air_words.STILL_SAVING
    lab.finish("air-save")
    lab.run(2)
    assert items(lab)[0]["state"] == "ready"


def test_deleting_one_while_it_is_studied_costs_no_other_that_is_being_saved(tmp_path):
    lab = laboratory(tmp_path)
    folder(lab).mkdir(parents=True)
    air_record.save(lab.config, contents())
    lab.restart_engine()
    lab.hold = {"air-study"}
    lab.run(6)
    assert lab.ask("air", "record_delete", id=ID).ok
    (folder(lab) / f"{ID}.study.json").write_text("{}")            # it ended a moment too late
    half = folder(lab) / ".20270115-090000-4f3a.json.gz.abc123.tmp"
    half.write_bytes(b"half")
    lab.finish("air-study")
    lab.run(1)
    assert os.listdir(folder(lab)) == [half.name]


def test_a_power_cut_in_the_middle_of_writing_leaves_nothing_that_is_shown(tmp_path):
    lab = laboratory(tmp_path)
    folder(lab).mkdir(parents=True)
    air_record.save(lab.config, contents())
    for name in (f".{ID}.json.gz.abc123.tmp", "20270115-080001-4f3a.study.json", "notes.txt"):
        (folder(lab) / name).write_bytes(b"{")
    lab.restart_engine()
    lab.run(6)
    assert [x["id"] for x in items(lab)] == [ID]
    assert sorted(os.listdir(folder(lab))) == sorted(
        [f"{ID}.json.gz", f"{ID}.about.json", f"{ID}.study.json", "notes.txt"])


def test_the_small_file_can_be_lost(tmp_path):
    lab = laboratory(tmp_path)
    air_record.save(lab.config, contents())
    for damage in (b"", b"{", b"[1]", b'{"v": 9}'):
        (folder(lab) / f"{ID}.about.json").write_bytes(damage)
        (r,) = air_record.recordings(lab.config)
        assert (r["name"], r["seconds"], r["at"]) == ("Kitchen", 60, 1_800_000_000.0)


def test_a_file_that_is_cut_off_damaged_or_a_bomb_costs_only_itself(tmp_path):
    lab = laboratory(tmp_path)
    air_record.save(lab.config, contents())
    path = folder(lab) / f"{ID}.json.gz"
    whole = path.read_bytes()
    for damage in (b"", whole[:len(whole) // 2], b"\x1f\x8b" + b"x" * 40, whole[:30] + b"\xff" * 30,
                   gzip.compress(b"[" * 100_000), gzip.compress(b"0" * 30_000_000),
                   gzip.compress(b'{"v": 1}'), gzip.compress(b'"x"')):
        path.write_bytes(damage)
        assert load(lab.config, ID) is None
    lab.restart_engine()
    lab.run(6)
    (item,) = items(lab)
    assert item["state"] == "failed" and item["line"] == "The file is damaged."
    assert lab.ask("air", "record_delete", id=ID).ok


def test_what_somebody_has_made_himself_is_cleaned_or_left_out():
    row = "0" * 20
    good = contents(
        rows=0, name="=cmd|' /C calc'!A0\x07", note=["x"], own_channel=99, known=[6, 99, "x"],
        names=[{"kind": "x", "name": "<script>", "short": None, "sure": "certain", "from_ms": 5,
                "to_ms": 9, "lo": 2412, "hi": 2437, "more": 1},
               {"kind": "wifi", "from_ms": 9, "to_ms": 5, "lo": 2412, "hi": 2437}, 7],
        pauses=[[1, 2, "x\ny"], [2, 1, "x"], [1, 2]], own=[[1, .5], [2, 7], [3, "x"]],
        heard=[[300, 5, None, None], [100, 7, 3, 1], [1, -4, 3, 1], [1, 2.5, 3, 1]],
        air={"channel": 6, "senders": [{"key": "k", "name": "lamp\n"}, 5], "points": "x",
             "seconds": [[1, [[0, 1, 2, 3, 0], [9, 1, 2, 3, 0], "x"]], [10 ** 9, []]]})
    good["rows"] = [[900, row, row], [100, row, None], [5, "xyz", row], [7, row, row[:-1]],
                    [-1, row, row], [10 ** 9, row, row], ["1", row, row], [1, None, row],
                    [3, "A" * 80, "0" * 80], None]
    got = checked(good, ID)
    assert [ms for ms, *_ in got["rows"]] == [3, 100, 900]
    assert (got["name"], got["note"], got["own_channel"], got["known"]) == (
        "=cmd|' /C calc'!A0", "", None, [6])
    assert got["names"] == [{"kind": "unknown", "name": "<script>", "short": "Unknown", "sure": "",
                             "from_ms": 5, "to_ms": 9, "lo": 2412, "hi": 2437}]
    assert got["pauses"] == [[1, 2, "x y"]] and got["own"] == [[1, .5]]
    assert got["heard"] == [[100, 7, 3, 1], [300, 5, None, None]]
    assert got["air"]["senders"] == [{"key": "k", "name": "lamp"}, {"key": "", "name": ""}]
    assert got["air"]["seconds"] == [[1, [[0, 1, 2, 3, 0]]]] and got["air"]["points"] == 0
    for damage in ({"v": 2}, {"first": -1}, {"channels": 0}, {"seconds": 1e9}, {"seconds": "x"},
                   {"seconds": float("nan")}):
        assert checked({**good, **damage}, ID) is None
    assert checked({**good, "rows": "x", "names": {}, "air": 7}, ID)["rows"] == []


# --------------------------------------------------------------------------- the engine stays quick
def test_ten_busy_minutes_cost_the_engine_next_to_nothing(tmp_path):
    tape, air = Recorder(ID, 0.0, 0.0, own_channel=6), Air(2)
    frames = [air.frame(1, download=6, music=True) for _ in range(50)]
    began = time.process_time()
    for i in range(9000):
        assert tape.look(frames[i % 50], i / 15)
    each = (time.process_time() - began) / 9000
    began = time.process_time()
    got = tape.contents(600.0)
    assert time.process_time() - began < .02 and each < .002
    assert len(got["rows"]) == 9000 and got["fast"] == 15.0
    size = air_record.save(Lab(tmp_path, AirPart).config, got)
    assert size < 1_000_000


# --------------------------------------------------------------------------- the program
def test_the_study_is_a_program_of_its_own(tmp_path, monkeypatch):
    monkeypatch.undo()
    lab = Lab(tmp_path, AirPart)
    air_record.save(lab.config, contents())
    assert air_study.run(lab.config, ID, lambda: False)
    assert air_record.study_of(lab.config, ID)["sentence"]
    with pytest.raises(ValueError):
        air_study.run(lab.config, "../x", lambda: False)

    def sleeps(args, **more):
        return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], **more)
    began = time.monotonic()
    assert not air_study.run(lab.config, ID, lambda: True, start=sleeps)
    assert time.monotonic() - began < 20

    def fails(args, **more):
        return subprocess.Popen([sys.executable, "-c", "raise SystemExit('no idea')"], **more)
    with pytest.raises(RuntimeError, match="no idea"):
        air_study.run(lab.config, ID, lambda: False, start=fails)


def test_nothing_of_strangers_is_in_a_recording(tmp_path):
    lab = recording(tmp_path, addition=True)
    lab.run(62)
    text = json.dumps(only(lab))
    assert not re.search(r"([0-9A-Fa-f]{2}:){5}", text) and sim.NEIGHBOUR_NAME not in text


# --------------------------------------------------------------------------- the view
def test_which_access_points_are_on_which_channel(tmp_path):
    lab = laboratory(tmp_path, addition=True, seconds=40)
    v = lab.view("air")
    assert v["stations"][0]["channel"] == 6 and v["stations"][0]["own"] == [sim.OWN_NAME]
    assert sim.NEIGHBOUR_NAME not in json.dumps(v)


# --------------------------------------------------------------------------- all of it together
def test_an_oven_that_runs_is_named_by_the_study_of_a_real_recording(tmp_path):
    """The picture looks closer while it records, and the study sees the same whole sweeps."""
    lab = laboratory(tmp_path)
    assert lab.ask("air", "record", minutes=5).ok
    lab.run(60)
    play(lab, oven=True)
    lab.run(70)
    play(lab)
    lab.run(30)
    assert lab.ask("air", "record_stop").ok
    lab.run(1)
    got, (item,) = only(lab), items(lab)
    assert {len(a) for _, a, _ in got["rows"]} == {20, 80}
    assert re.fullmatch(r"Maybe a microwave oven ran for (6[6-9]|7[0-4]) seconds, around channels "
                        r"\d+ to \d+\.( Your Wi-Fi is there as well\.)?", item["line"])
    study = air_record.study_of(lab.config, item["id"])
    (oven,) = [x for x in study["names"] if x["kind"] == "oven"]
    assert abs(oven["from_ms"] - 60_000) <= 3000 and abs(oven["to_ms"] - 130_000) <= 3000
