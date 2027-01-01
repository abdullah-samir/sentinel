# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The files of the movement radar's notes: what comes back of them, also when they are torn,
damaged, of another version or made by somebody else, and what never gets into a saved record."""
from __future__ import annotations

import base64
import gzip
import json
import os
import time
import zlib

import pytest

from core.radio import files, motion_book as book
from tests.radio.radar_noted import (IDS, NET, NOON, config, note, points, rows, text)

HOUR = 3600


@pytest.fixture
def box(tmp_path):
    return config(tmp_path)


def slots(got):
    return got["slots"]


# --------------------------------------------------------------------------- days and lines
def test_a_line_lies_in_the_file_of_its_own_day(box):
    midnight = time.mktime((2026, 12, 30, 0, 0, 0, 0, 0, -1))
    note(box, midnight - 120, rows(240))
    assert [day for day, *_ in book.days(box)] == ["2026-12-29", "2026-12-30"]
    got = book.collect(box, midnight - 120, midnight + 120)
    assert len(got["parts"]) == 1 and len(got["parts"][0]["rows"]) == 240
    assert got["sum"] == {"measured": 240, "still": 240, "moving": 0, "much": 0, "paused": 0}


def test_the_files_are_for_their_owner_alone(box):
    note(box, NOON, rows(60))
    book.save(box, book.new_id(NOON), book.collect(box, NOON, NOON + 60))
    for path in book.folder(box).rglob("*.*"):
        if path.is_file():
            assert os.stat(path).st_mode & 0o777 == 0o600, path


def test_what_was_noted_comes_back_as_it_was(box):
    was = rows(130, [(20, 40)])
    note(box, NOON, was)
    got = book.collect(box, NOON, NOON + 130)
    assert got["parts"][0]["rows"] == was
    assert got["parts"][0]["at"] == NOON and got["parts"][0]["keys"] == ["router", "d1", "d2", "d3"]
    assert got["wifi"] == "Lab-WiFi" and got["zone"] == time.localtime(NOON).tm_gmtoff


def test_a_torn_last_line_costs_only_itself(box):
    note(box, NOON, rows(120))
    path = book.days(box)[0][1]
    path.write_bytes(path.read_bytes()[:-40])
    assert book.collect(box, NOON, NOON + 120)["sum"]["measured"] == 60
    note(box, NOON + 120, rows(60), begin=False)               # the next line begins on its own
    got = book.collect(box, NOON, NOON + 180)
    assert got["sum"]["measured"] == 120 and len(got["parts"]) == 2


@pytest.mark.parametrize("z", ["", "!!!", "AAAA", None, 7, "eJwrzy/KSVGoysxTKEktLgEAKagFwQ=="])
def test_a_damaged_block_in_the_middle_is_a_hole(box, z):
    note(box, NOON, rows(180))
    path = book.days(box)[0][1]
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    lines[3]["z"] = z
    path.write_text("".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines))
    got = book.collect(box, NOON, NOON + 180)
    assert got["sum"]["measured"] == 120
    assert [p["at"] - NOON for p in got["parts"]] == [0, 120]
    assert got["marks"][-1] == {"at": NOON + 60, "what": "hole", "why": "", "lasts": 60}


def test_rubbish_between_the_lines_disturbs_nobody(box):
    note(box, NOON, rows(60))
    path = book.days(box)[0][1]
    raw = path.read_bytes()
    path.write_bytes(b"\x00\xff\n[]\n{}\n" + b'{"k":"rows"}\n{"k":7,"at":1,"run":"a1b2c3"}\n'
                     b'{"k":"rows","at":"x","run":"a1b2c3","n":60}\n' + b"[" * 5000 + b"\n"
                     b'{"k":"later","at":1,"run":"a1b2c3"}\n'
                     b'{"k":"event","at":%d,"run":"a1b2c3","lasts":-4}\n' % NOON + raw)
    got = book.collect(box, NOON - 10, NOON + 70)
    assert got["sum"]["measured"] == 60 and got["events"] == []


@pytest.mark.parametrize("change", [
    lambda raw: raw.replace(b'"s":60', b'"s":999'),               # more than it has
    lambda raw: raw.replace(b'"s":60', b'"s":-60'),
    lambda raw: raw[:raw.index(b'"sum"')] + b'"x":1}',
    lambda raw: raw.replace(b'"sum":{', b'"sum":[{')])
def test_a_wrong_sum_is_never_believed(box, change):
    """The sums at the end of a line save the unpacking; they decide nothing."""
    note(box, NOON, rows(60))
    path = book.days(box)[0][1]
    raw = path.read_bytes()
    assert b'"s":60' in raw and book.overview(box, NOON, NOON + 120, 2)["slots"] == "s-"
    path.write_bytes(change(raw))
    assert book.overview(box, NOON, NOON + 120, 2)["slots"] in ("s-", "--")
    n = book.collect(box, NOON, NOON + 120)["parts"]
    assert sum(len(x["rows"]) for x in n) in (0, 60)


def test_two_lines_that_ran_into_each_other_are_no_seconds(box):
    note(box, NOON, rows(120))
    path = book.days(box)[0][1]
    first, second = [x for x in path.read_bytes().splitlines() if b'"rows"' in x]
    path.write_bytes(first[:120] + second + b"\n")
    assert book.overview(box, NOON, NOON + 120, 2)["slots"] == "--"
    assert not book.noted(box, NOON, NOON + 120)


def put(box, at, seconds):
    """A line that the box itself would never write."""
    line = book.rows_line(int(at), "a1b2c3", ["router", "d1", "d2", "d3"], [])
    packed = base64.b64encode(zlib.compress(json.dumps(seconds).encode())).decode()
    book.append(box, [{**line, "n": len(seconds), "z": packed}])


def test_seconds_that_cannot_be_true_are_holes(box):
    good = ["s", "0123"]
    bad = [["x", "0"], ["s"], "s", ["s", "0", []], ["s", "00000000"], ["s", "0<b>"], [["s"], "0"],
           ["m", 5], {"s": 1}, None]
    put(box, NOON, [good, *bad, good])
    row, = [p["rows"] for p in book.collect(box, NOON, NOON + 12)["parts"]]
    assert row == [good, *[["-", ""] for _ in bad], good]
    odd = [["m", "01", [["a"] * 6, [1, 2, 3], [0, 0, .1, .1, 1e9, 0], [0, 0, .1, .1, 45, .5]],
            "<b>", ["d1", "nobody", 4]]]
    put(box, NOON + 100, odd)
    row = book.collect(box, NOON + 100, NOON + 101)["parts"][0]["rows"][0]
    assert row == ["m", "01", [[0, 0, .1, .1, 45, .5]], None, ["d1"]]


# --------------------------------------------------------------------------- a stretch of time
def test_two_runs_in_one_day_are_two_parts_with_what_was_between(box):
    note(box, NOON, rows(60), end="off")
    note(box, NOON + 300, rows(60), run="b1b2c3", scene=points()[:3])
    got = book.collect(box, NOON - 60, NOON + 600)
    assert [(p["at"] - NOON, len(p["rows"]), len(p["points"])) for p in got["parts"]] \
        == [(0, 60, 4), (300, 60, 3)]
    assert [(m["at"] - NOON, m["what"], m["why"], m["lasts"]) for m in got["marks"]] \
        == [(0, "on", "", 0), (60, "off", "off", 240), (300, "on", "", 0)]


def test_a_power_cut_is_a_hole_and_not_switched_off(box):
    note(box, NOON, rows(60))
    note(box, NOON + 95, rows(60), run="b1b2c3")
    got = book.collect(box, NOON, NOON + 200)
    assert [m for m in got["marks"] if m["what"] == "hole"] \
        == [{"at": NOON + 60, "what": "hole", "why": "restart", "lasts": 35}]


def test_a_few_silent_seconds_stay_in_the_same_part(box):
    note(box, NOON, rows(60))
    note(box, NOON + 64, rows(60), begin=False)
    part, = book.collect(box, NOON, NOON + 124)["parts"]
    assert [r[0] for r in part["rows"][58:66]] == ["s", "s", "-", "-", "-", "-", "s", "s"]


def test_a_new_picture_begins_a_new_part_in_the_second_it_came(box):
    note(box, NOON, rows(120))
    moved = points()
    moved[1] = {**moved[1], "x": .9}
    book.append(box, [{"k": "map", "at": NOON + 30.4, "run": "a1b2c3", "points": moved}])
    got = book.collect(box, NOON, NOON + 120)
    assert [(p["at"] - NOON, len(p["rows"]), p["points"][1]["x"]) for p in got["parts"]] \
        == [(0, 31, .1), (31, 89, .9)]


def test_only_the_time_that_was_asked_for(box):
    note(box, NOON, rows(300), events=[{"at": int(NOON) + 50, "lasts": 40}])
    got = book.collect(box, NOON + 70, NOON + 130)
    part, = got["parts"]
    assert (got["from"], got["to"], part["at"], len(part["rows"])) \
        == (NOON + 70, NOON + 130, NOON + 70, 60)
    event, = got["events"]
    assert (event["at"], event["lasts"], event["on"]) == (NOON + 70, 20, False)


def test_a_time_with_nothing_in_it(box):
    empty = book.collect(box, NOON, NOON + 60)
    assert empty["parts"] == [] and empty["sum"]["measured"] == 0 and empty["marks"] == []
    assert not book.noted(box, NOON, NOON + 60)
    note(box, NOON, [["p", ""]] * 60 + rows(60))
    assert not book.noted(box, NOON, NOON + 60) and book.noted(box, NOON, NOON + 61)
    assert not book.noted(box, NOON + 120, NOON + 900)


def test_blocks_that_overlap_never_go_back_in_time(box):
    note(box, NOON, rows(120))
    note(box, NOON + 90, rows(120), run="b1b2c3")
    parts = book.collect(box, NOON, NOON + 300)["parts"]
    assert [(p["at"] - NOON, len(p["rows"])) for p in parts] == [(0, 210)]


def test_no_address_of_a_device_is_in_what_can_be_given_away(box):
    named = points(("router", "192.0.2.40", "cam 02:00:00:00:00:07", "ESP 0200000000AA"),
                   (*IDS[:3], "02:00:00:00:00:07"))
    note(box, NOON, rows(60), scene=named, events=[{"at": int(NOON), "lasts": 9,
                                                   "lines": ["d1", "d2", "d3"]}])
    got = book.collect(box, NOON, NOON + 60)
    said = b"".join(book.pieces(got)).decode()
    for id_ in (*IDS, "192.0.2.40", "00:07", "0200000000AA", '"id":"02'):
        assert id_ not in said
    assert [p["name"] for p in got["parts"][0]["points"]] == ["router", "A device", "cam", "ESP"]
    assert "192.0.2.40" not in json.dumps(book.events(box, NOON, NOON + 60))


# --------------------------------------------------------------------------- what happened
def test_events_have_the_names_that_the_devices_had_then(box):
    note(box, NOON, rows(60), events=[{"at": int(NOON) + 5, "lasts": 9}])
    renamed = points()
    renamed[1]["name"] = "desk lamp"
    book.append(box, [{"k": "map", "at": NOON + 60, "run": "a1b2c3", "points": renamed}])
    note(box, NOON + 60, rows(60), begin=False, events=[{"at": int(NOON) + 70, "lasts": 9}])
    assert [(e["at"] - NOON, e["lines"]) for e in book.events(box, NOON, NOON + 120)] \
        == [(5, ["lamp", "router"]), (70, ["desk lamp", "router"])]


def test_the_newest_line_about_an_event_counts(box):
    at = int(NOON)
    note(box, NOON, rows(120), events=[{"at": at, "lasts": 2, "on": True},
                                       {"at": at, "lasts": 90, "much": True}])
    event, = book.events(box, NOON + 60, NOON + 120)           # the first line was over by then
    assert event == {"at": at, "lasts": 90, "much": True, "speed": "walk",
                     "lines": ["lamp", "router"], "room": "", "in": "", "on": False}


def test_the_room_of_a_movement_comes_back_and_goes_into_a_record(box):
    at = int(NOON)
    note(box, NOON, rows(60), events=[{"at": at + 5, "lasts": 9, "room": "Kitchen"},
                                      {"at": at + 30, "lasts": 9, "room": ["Lab"]},
                                      {"at": at + 45, "lasts": 9, "room": "a\x07b" + "c" * 200}])
    long = "a b" + "c" * (book.WORDS_MAX - 3)             # who went through three rooms has three names
    assert [e["room"] for e in book.events(box, NOON, NOON + 60)] == ["Kitchen", "", long]
    assert [e["room"] for e in book.recent(box, NET, NOON + 70)["events"]] == ["Kitchen", "", long]
    rec = book.collect(box, NOON, NOON + 60)
    id_ = book.new_id(NOON)
    book.save(box, id_, {**rec, "name": "", "made": NOON})
    assert [e["room"] for e in book.load(box, id_)["events"]] == ["Kitchen", "", long]


def test_an_event_goes_on_only_while_somebody_says_so(box):
    note(box, NOON, rows(60), events=[{"at": int(NOON) + 50, "lasts": 10, "on": True}])
    assert book.events(box, NOON, NOON + 60, now=NOON + 100)[0]["on"]
    assert not book.events(box, NOON, NOON + 60, now=NOON + 900)[0]["on"]      # the power went
    note(box, NOON + 60, [], begin=False, end="off")
    assert not book.events(box, NOON, NOON + 60, now=NOON + 61)[0]["on"]


def test_an_event_that_began_before_midnight_is_found_after_it(box):
    midnight = time.mktime((2026, 12, 30, 0, 0, 0, 0, 0, -1))
    note(box, midnight - 60, rows(180), events=[{"at": int(midnight) - 30, "lasts": 90}])
    assert len(book.events(box, midnight + 10, midnight + 20)) == 1


# --------------------------------------------------------------------------- the strip
def test_a_letter_for_each_piece_of_time(box):
    note(box, NOON, rows(600, [(120, 180), (300, 330)]))
    note(box, NOON + 600, rows(60, [(0, 6)], much=True), begin=False)
    note(box, NOON + 660, [["p", ""]] * 60, begin=False)
    got = book.overview(box, NOON - 60, NOON + 780, 14)
    assert slots(got) == "-ssissessss" + "Ap" + "-"
    assert (got["slot"], got["since"], got["until"]) == (60, NOON, NOON + 720)


def test_the_letters_are_the_same_however_the_time_is_cut(box):
    """Whole lines go by their sums, others are opened: both must say the same."""
    note(box, NOON, rows(1200, [(70, 95), (400, 700)]))
    whole_ = slots(book.overview(box, NOON, NOON + 1200, 20))
    single = slots(book.overview(box, NOON, NOON + 1200, 1200))
    assert len(single) == 1200 and single.count("i") == 325 and single.count("s") == 875
    shifted = slots(book.overview(box, NOON + 7, NOON + 1207, 20))
    for wide, cut in ((whole_, 0), (shifted, 7)):
        for i, letter in enumerate(wide):
            moving = single[cut + 60 * i:cut + 60 * i + 60].count("i")
            assert (letter == "s") == (moving == 0)


def test_no_more_letters_than_seconds(box):
    note(box, NOON, rows(60))
    assert slots(book.overview(box, NOON, NOON + 30, 600)) == "s" * 30


def test_not_judged_is_not_still(box):
    note(box, NOON, [["u", ""]] * 31 + rows(29) + [["u", ""]] * 29 + rows(31))
    assert slots(book.overview(box, NOON, NOON + 120, 2)) == "ps"


# --------------------------------------------------------------------------- after a restart
def test_the_last_ten_minutes_come_back_with_one_key_for_each_device(box):
    note(box, NOON, rows(60), events=[{"at": int(NOON) + 3, "lasts": 5, "lines": ["d2"]}])
    other = [dict(p, key=k) for p, k in zip(points(), ("router", "d2", "d1", "d3"))]
    note(box, NOON + 90, rows(60), run="b1b2c3", scene=other)
    got = book.recent(box, NET, NOON + 160)
    assert got["keys"] == ["router", "d2", "d1", "d3"]
    assert got["ids"] == dict(zip(got["keys"], IDS))
    assert [at - NOON for at, _ in got["rows"]] == [*range(60), *range(90, 150)]
    old, new = rows(1)[0][1], got["rows"][0][1][1]
    assert new == old                                       # the camera was d2 and is d1 now
    assert got["events"] == [{"at": NOON + 3, "lasts": 5, "much": False, "speed": "walk",
                              "room": "", "in": "", "lines": ["d1"]}]


def test_only_what_belongs_to_this_network_comes_back(box):
    note(box, NOON, rows(60), net="02:00:00:00:00:99")
    assert book.recent(box, NET, NOON + 70) == {} and book.recent(box, "", NOON + 70) == {}
    assert book.recent(config(box.root / "nowhere"), NET, NOON) == {}


# --------------------------------------------------------------------------- the clock is set
def ats(box):
    return sorted(json.loads(line)["at"] for line in text(box).splitlines())


def test_all_lines_of_a_run_get_the_right_time(box):
    note(box, NOON - 400, rows(60), run="0ddba1")
    note(box, NOON, rows(120), end="off", events=[{"at": int(NOON) + 5, "lasts": 9}])
    was = book.collect(box, NOON, NOON + 121)
    days = 3 * book.DAY
    book.shift(box, "a1b2c3", [days])
    assert [day for day, *_ in book.days(box)] == ["2026-12-29", "2027-01-01"]
    got = book.collect(box, NOON + days, NOON + days + 121)
    assert got["parts"][0]["rows"] == was["parts"][0]["rows"] and len(got["events"]) == 1
    assert book.collect(box, NOON - 500, NOON + 500)["sum"]["measured"] == 60    # the other run
    assert not (book.folder(box) / "moving.json").exists()


def test_there_and_back_again(box):
    note(box, NOON, rows(120), end="off", events=[{"at": int(NOON) + 5, "lasts": 9}])
    was = ats(box)
    for steps in ([7200], [7200, -7200], [7200, -7200, 90_000], [7200, -7200, 90_000, -90_000]):
        book.shift(box, "a1b2c3", steps)
        assert ats(box) == [at + sum(steps) for at in was]


def test_lines_from_before_and_after_the_first_step(box):
    note(box, NOON, rows(60))
    book.shift(box, "a1b2c3", [60])
    note(box, NOON + 120, rows(60), begin=False)               # would be g 1 from the writer
    path = book.days(box)[0][1]
    path.write_text(path.read_text().replace(f'"at":{int(NOON) + 120},"run"',
                                             f'"at":{int(NOON) + 120},"g":1,"run"'))
    book.shift(box, "a1b2c3", [60, 5])
    assert book.collect(box, NOON, NOON + 300)["parts"][0]["at"] == NOON + 65
    assert [a - NOON for a in ats(box)] == [65, 65, 65, 125]


@pytest.mark.parametrize("writes", range(0, 6))
def test_a_power_cut_while_the_time_is_put_right(box, monkeypatch, writes):
    """The run lies over midnight, so its lines change files in both directions."""
    midnight = time.mktime((2026, 12, 30, 0, 0, 0, 0, 0, -1))
    note(box, midnight - 90, rows(180), end="off")
    note(box, midnight - 500, rows(60), run="0ddba1")
    was, real, count = ats(box), book._replace, [0]

    class Cut(BaseException):
        pass

    def replace(path, lines):
        if count[0] >= writes:
            raise Cut
        count[0] += 1
        real(path, lines)
    monkeypatch.setattr(book, "_replace", replace)
    try:
        book.shift(box, "a1b2c3", [book.DAY])
    except Cut:
        assert (book.folder(box) / "moving.json").exists()
    monkeypatch.setattr(book, "_replace", real)
    book.mend(box)
    moved = [at + (book.DAY if at >= midnight - 90 else 0) for at in was]
    assert ats(box) == sorted(moved)
    assert not (book.folder(box) / "moving.json").exists()


@pytest.mark.parametrize("said", ["{", "[]", '{"v":1,"run":"../x","by":[5]}', '{"v":9}',
                                  '{"v":1,"run":"a1b2c3","by":["x"]}'])
def test_a_damaged_note_about_the_clock_changes_nothing(box, said):
    note(box, NOON, rows(60))
    was = text(box)
    (book.folder(box) / "moving.json").write_text(said)
    book.mend(box)
    assert text(box) == was and not (book.folder(box) / "moving.json").exists()


# --------------------------------------------------------------------------- old days go
def test_old_days_go_and_what_is_wanted_stays(box):
    for ago in range(5):
        note(box, NOON - ago * book.DAY, rows(60), run=f"a1b2c{ago}")
    book.tidy(box, 3, NOON)
    assert [d[-2:] for d, *_ in book.days(box)] == ["26", "27", "28", "29"]
    book.tidy(box, 1, NOON, since=NOON - 2 * book.DAY)
    assert [d[-2:] for d, *_ in book.days(box)] == ["27", "28", "29"]
    book.tidy(box, 0, NOON, since=NOON - 60)
    assert [d[-2:] for d, *_ in book.days(box)] == ["29"]
    book.tidy(box, 0, NOON)
    assert book.days(box) == [] and book.kept(box) == {"since": None, "until": None, "bytes": 0}


def test_forgetting_leaves_the_saved_ones(box):
    note(box, NOON, rows(60))
    id_ = book.new_id(NOON)
    book.save(box, id_, book.collect(box, NOON, NOON + 60))
    book.forget(box)
    assert book.days(box) == [] and book.load(box, id_)["sum"]["measured"] == 60


def test_what_a_power_cut_left_is_taken_away_at_the_start(box):
    note(box, NOON, rows(60))
    book.save(box, "20261229-120000-aaaa", book.collect(box, NOON, NOON + 60))
    saved = book.folder(box) / "saved"
    (saved / "20261229-120000-bbbb.about.json").write_text("{}")
    (saved / ".x.json.gz.abc.tmp").write_text("x")
    (book.folder(box) / ".day-2026-12-29.jsonl.abc.tmp").write_text("x")
    book.mend(box)
    assert sorted(p.name for p in book.folder(box).rglob("*") if p.is_file()) == [
        "20261229-120000-aaaa.about.json", "20261229-120000-aaaa.json.gz", "day-2026-12-29.jsonl"]


# --------------------------------------------------------------------------- saved records
@pytest.fixture
def rec(box):
    note(box, NOON, rows(300, [(60, 90)]), end="off",
         events=[{"at": int(NOON) + 60, "lasts": 30, "much": True}])
    contents = {**book.collect(box, NOON, NOON + 400), "name": "Kitchen", "made": NOON + 500}
    id_ = "20261229-121000-4f3a"
    return id_, contents, book.save(box, id_, contents)


def test_a_record_comes_back_whole(box, rec):
    id_, contents, size = rec
    assert book.load(box, id_) == {**contents, "id": id_}
    assert book.saved(box) == [{"id": id_, "name": "Kitchen", "from": NOON, "to": NOON + 400,
                                "events": 1, "measured": 300, "moving": 30, "bytes": size}]


def test_the_pieces_are_the_same_json(rec):
    _, contents, _ = rec
    assert json.loads(b"".join(book.pieces(contents))) == json.loads(files.dumps(contents))


def test_a_new_name_and_the_end_of_it(box, rec):
    id_, _, _ = rec
    assert book.rename(box, id_, "<b>Hall</b>\n" + "x" * 90)
    assert book.load(box, id_)["name"] == ("<b>Hall</b> " + "x" * 90)[:40]
    assert not book.rename(box, "20261229-121000-ffff", "x")
    assert book.delete(box, id_) and not book.delete(box, id_)
    assert book.saved(box) == [] and book.load(box, id_) is None


def test_the_record_that_was_read_last_is_not_read_again(box, rec, monkeypatch):
    id_, contents, _ = rec
    assert book.load(box, id_)["parts"] == contents["parts"]
    reads, real = [], book._opened
    monkeypatch.setattr(book, "_opened", lambda path: (reads.append(path), real(path))[1])
    book.rename(box, id_, "Hall")
    assert book.load(box, id_)["name"] == "Hall" and reads == []
    book.save(box, id_, {**contents, "wifi": "other"})          # another file of the same name
    assert book.load(box, id_)["wifi"] == "other" and len(reads) == 1


@pytest.mark.parametrize("id_", ["../../../settings", "20261229-121000-4f3a/..", "", None, 5,
                                 "20261229-121000-4F3A", "20261229-121000-4f3a\n", "a" * 300])
def test_an_id_never_leads_somewhere_else(box, rec, id_):
    assert not book.valid_id(id_)
    assert book.load(box, id_) is None and not book.delete(box, id_)
    assert not book.rename(box, id_, "x") and book.shown(box, id_) is None
    with pytest.raises(ValueError):
        book.save(box, id_, rec[1])


def test_a_lost_name_is_found_in_the_big_file(box, rec):
    id_, _, size = rec
    (book.folder(box) / "saved" / f"{id_}.about.json").write_text('{"v": 1')
    assert book.saved(box)[0]["name"] == "Kitchen" and book.saved(box)[0]["moving"] == 30


def big(box, id_):
    return book.folder(box) / "saved" / f"{id_}.json.gz"


def test_a_record_that_cannot_be_read_can_still_be_deleted(box, rec):
    id_, _, _ = rec
    big(box, id_).write_bytes(big(box, id_).read_bytes()[:200])
    (book.folder(box) / "saved" / f"{id_}.about.json").unlink()
    assert book.load(box, id_) is None
    line, = book.saved(box)
    assert (line["id"], line["name"], line["measured"]) == (id_, "", 0)
    assert book.delete(box, id_)


@pytest.mark.parametrize("change", [
    {"v": 2}, {"from": "x"}, {"to": 1}, {"from": NOON - 10 * book.DAY}, {"to": None}])
def test_a_record_of_another_version_or_without_a_time_is_none(box, rec, change):
    id_, contents, _ = rec
    big(box, id_).write_bytes(gzip.compress(json.dumps({**contents, **change}).encode()))
    assert book.load(box, id_) is None


def test_hostile_contents_lose_what_cannot_be(box, rec):
    id_, contents, _ = rec
    part = contents["parts"][0]
    contents = {**contents, "id": "../x", "wifi": "\x00" * 9 + "a" * 90, "zone": "x", "made": "now",
                "sum": {"measured": 10 ** 9},
                "parts": [part, {**part, "at": part["at"] + 5}, {"at": NOON + 350, "keys": ["../"],
                          "points": [{"key": "d1", "kind": "light", "name": "neighbour", "x": 0,
                                      "y": 0}, 7], "rows": [["s", ""]] * 10}, 5, {"rows": []}],
                "events": [{"at": NOON - 50, "lasts": 5}, {"at": NOON + 5, "lasts": 5,
                           "keys": ["d1", "<b>"], "lines": ["a", 5]}, "x"],
                "marks": [{"at": NOON, "what": "<b>"}, {"at": NOON, "what": "on", "why": 7}]}
    big(box, id_).write_bytes(gzip.compress(json.dumps(contents).encode()))
    got = book.load(box, id_)
    assert got["id"] == id_ and got["wifi"] == "a" * 32 and (got["zone"], got["made"]) == (0, 0)
    assert [(p["at"] - NOON, p["keys"], len(p["points"])) for p in got["parts"]] \
        == [(0, part["keys"], 4), (350, [], 0)]
    assert got["sum"]["measured"] == 310
    assert got["events"] == [{"at": NOON + 5, "lasts": 5, "much": False, "speed": None,
                              "lines": ["a", "A device"], "room": "", "in": "", "on": False, "keys": []}]
    assert got["marks"] == [{"at": NOON, "what": "on", "why": "", "lasts": 0}]


def test_a_full_card_leaves_nothing_half(box, rec, monkeypatch):
    _, contents, _ = rec
    monkeypatch.setattr(book.os, "replace", lambda *_: (_ for _ in ()).throw(OSError(28, "full")))
    with pytest.raises(OSError):
        book.save(box, "20261229-130000-aaaa", contents)
    assert len(list((book.folder(box) / "saved").iterdir())) == 2      # the one that was there


def test_a_line_that_does_not_fit_leaves_no_half(box, monkeypatch):
    note(box, NOON, rows(60))
    was, real = text(box), os.write
    monkeypatch.setattr(book.os, "write", lambda fd, raw: real(fd, raw[:10]))
    with pytest.raises(OSError):
        note(box, NOON + 60, rows(60), begin=False)
    monkeypatch.undo()
    assert text(box) == was


def test_too_much_is_not_saved(box, rec, monkeypatch):
    monkeypatch.setattr(book, "UNPACKED_MAX", 5000)
    with pytest.raises(OSError):
        book.save(box, "20261229-130000-aaaa", rec[1])
    assert book.load(box, rec[0]) is None
