# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The strip over days, the page of a saved record and its downloads, from the real dashboard: who
may see them, what they say, and that nothing from outside becomes a path or a formula."""
from __future__ import annotations

import csv
import io
import json
import time

import jinja2
import pytest

from core.radio import motion_book as book, room_book
from core.radio.motion_past import LETTERS
from dashboard import app as app_mod, radar_record
from tests.dashboard.radio_web import make_web, plain
from tests.radio import simboard as sim
from tests.radio.radar_noted import IDS, NOON, note, points, rows

ID = "20261229-121000-4f3a"
PAGE, API = f"/radar/record/{ID}", f"/api/radar/record/{ID}"
LOG = f"/api/radar/log?from={NOON:.0f}&to={NOON + 600:.0f}&slots=10"
LIST = f"/radar/log/events.csv?from={NOON:.0f}&to={NOON + 600:.0f}"
ALL = [PAGE, API, LOG, LIST, "/api/radar/rooms", *(f"{PAGE}/{f}" for f in radar_record.TYPES)]


@pytest.fixture(autouse=True)
def a_page_of_a_record(monkeypatch):
    """The page itself has tests of its own; here only that it gets what it needs."""
    real = app_mod.FileSystemLoader
    monkeypatch.setattr(app_mod, "FileSystemLoader", lambda path: jinja2.ChoiceLoader([
        jinja2.DictLoader({"radar_record.html": "<p>{{ about.name }} {{ about.measured }}</p>"}),
        real(path)]))


def fill(config, seconds=None, name="Kitchen", scene=None, **event):
    note(config, NOON, rows(600, [(60, 90)]) if seconds is None else seconds, scene=scene, end="off",
         events=[{"at": int(NOON) + 60, "lasts": 30, "much": True, **event}])
    contents = book.collect(config, NOON, NOON + (600 if seconds is None else len(seconds)))
    book.save(config, ID, {**contents, "name": name, "made": NOON + 600})


@pytest.fixture
def web(tmp_path):
    web = make_web(tmp_path, {})
    fill(web.config)
    return web


def table(answer):
    assert answer.status_code == 200
    return list(csv.reader(io.StringIO(answer.text)))


def local(at):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at))


# --------------------------------------------------------------------------- who
@pytest.mark.parametrize("path", ALL)
def test_only_for_people_who_are_signed_in(tmp_path, path):
    web = make_web(tmp_path, {}, sign_in=False)
    fill(web.config)
    answer = web.get(path, follow_redirects=False)
    assert answer.status_code == (401 if path.startswith("/api") else 303)
    assert "Kitchen" not in answer.text and "lamp" not in answer.text


@pytest.mark.parametrize("path", [*ALL, "/radar/record/20261229-121000-ffff", "/api/radar/log"])
def test_a_read_only_dashboard_tells_nobody_whether_something_moved(tmp_path, path):
    web = make_web(tmp_path, {}, readonly=True)
    fill(web.config)
    answer = web.get(path)
    assert answer.status_code == 403
    assert "Kitchen" not in answer.text and "lamp" not in answer.text


# --------------------------------------------------------------------------- the strip
def test_the_strip_with_what_happened(web):
    got = web.get(LOG).json()
    assert {k: got[k] for k in ("from", "to", "slot", "since", "until", "slots", "more")} == {
        "from": NOON, "to": NOON + 600, "slot": 60, "since": NOON, "until": NOON + 600,
        "slots": "sessssssss", "more": False}
    assert got["events"] == [{"at": NOON + 60, "lasts": 30, "much": True, "speed": "walk",
                              "lines": ["lamp", "router"], "room": "", "in": "", "on": False}]


def test_the_newest_events_first_and_not_all_of_them(web):
    events = [{"at": int(NOON) + 100 + i, "lasts": 1} for i in range(250)]
    note(web.config, NOON + 100, [], run="b1b2c3", events=events)
    got = web.get(LOG).json()
    assert len(got["events"]) == 200 and got["more"]
    assert got["events"][0]["at"] == NOON + 349 and got["events"][1]["at"] == NOON + 348


def test_an_empty_time_is_an_answer_too(tmp_path):
    got = make_web(tmp_path, {}).get(LOG).json()
    assert got["slots"] == "-" * 10 and got["events"] == []
    assert got["since"] is None and got["until"] is None


@pytest.mark.parametrize("query", ["", "from=1", "from=5&to=4", "from=x&to=9", "from=nan&to=nan",
                                   "from=0&to=inf", "from=-5&to=9", "from=0&to=9999999",
                                   "from=1e300&to=2e300", "from=1&to=1"])
def test_a_time_that_makes_no_sense_is_refused(web, query):
    assert web.get(f"/api/radar/log?{query}").status_code == 400
    assert web.get(f"/radar/log/events.csv?{query}").status_code == 400


@pytest.mark.parametrize("slots, letters", [("1", 10), ("999999", 600), ("x", 600), ("", 600)])
def test_the_number_of_letters_stays_sensible(web, slots, letters):
    path = f"/api/radar/log?from={NOON:.0f}&to={NOON + 600:.0f}&slots={slots}"
    assert len(web.get(path).json()["slots"]) == letters


def test_a_whole_month_may_be_asked_for(web):
    assert web.get(f"/api/radar/log?from={NOON - 31 * 86400:.0f}&to={NOON:.0f}").status_code == 200


# --------------------------------------------------------------------------- a record
def test_the_page_gets_the_line_of_the_list(web):
    assert plain(web.get(PAGE).text) == "Kitchen 600"


@pytest.mark.parametrize("bad", ["../../dashboard", "..%2f..%2fdashboard", "20261229-121000-4F3A",
                                 "20261229-121000-4f3b", "x", "%00", f"{ID}.about"])
def test_what_is_no_record_is_not_found(web, bad):
    for path in (f"/radar/record/{bad}", f"/api/radar/record/{bad}",
                 f"/radar/record/{bad}/events.csv", f"{PAGE}/{bad}"):
        assert web.get(path).status_code == 404, path


def test_a_record_is_given_an_hour_at_a_time(tmp_path):
    web = make_web(tmp_path, {})
    fill(web.config, rows(9000, [(60, 90)]))
    first = web.get(API).json()
    assert (first["seconds"], first["from"], first["next"]) == (9000, 0, 3600)
    assert first["about"]["name"] == "Kitchen" and "id" in first["about"]
    assert [len(p["rows"]) for p in first["parts"]] == [3600]
    last = web.get(f"{API}?from=7200").json()
    assert (last["from"], last["next"]) == (7200, None)
    assert [(p["at"], len(p["rows"])) for p in last["parts"]] == [(NOON + 7200, 1800)]
    assert last["events"] == first["events"] and last["marks"] == first["marks"]
    whole = web.get(f"{API}?from=0").json()["parts"][0]["rows"]
    assert whole + web.get(f"{API}?from=3600").json()["parts"][0]["rows"] \
        + last["parts"][0]["rows"] == book.load(web.config, ID)["parts"][0]["rows"]
    for odd, where in (("-5", 0), ("x", 0), ("999999", 9000)):
        assert web.get(f"{API}?from={odd}").json()["from"] == where


def test_a_record_that_was_cut_off_is_not_found(web):
    path = book.folder(web.config) / "saved" / f"{ID}.json.gz"
    path.write_bytes(path.read_bytes()[:99])
    assert web.get(API).status_code == 404 and web.get(f"{PAGE}/record.json").status_code == 404


def test_it_is_packed_for_who_can_read_that(web):
    assert web.get(API, headers={"accept-encoding": "gzip"}).headers["content-encoding"] == "gzip"
    assert "content-encoding" not in web.get(API, headers={"accept-encoding": "x"}).headers


# --------------------------------------------------------------------------- downloads
def test_every_download_has_a_plain_name_and_is_kept_by_nobody(web):
    for path, name in ((f"{PAGE}/events.csv", "radar-2026-12-29-1200-events.csv"),
                       (f"{PAGE}/seconds.csv", "radar-2026-12-29-1200-seconds.csv"),
                       (f"{PAGE}/record.json", "radar-2026-12-29-1200-record.json"),
                       (LIST, "radar-2026-12-29-1200-events.csv")):
        head = web.get(path).headers
        assert head["content-disposition"] == f'attachment; filename="{name}"'
        assert head["cache-control"] == "no-store"


def test_the_list_of_what_happened_as_a_spreadsheet(web):
    for path in (LIST, f"{PAGE}/events.csv"):
        assert table(web.get(path)) == [
            ["Began", "Ended", "Seconds", "How strong", "Speed", "Room, likely", "Devices"],
            [local(NOON + 60), local(NOON + 90), "30", "much", "walking", "", "lamp, router"]]


def test_the_seconds_as_a_spreadsheet(web):
    got = table(web.get(f"{PAGE}/seconds.csv"))
    assert got[0] == ["Time", "State", "router", "lamp", "camera", "Sam's phone"]
    assert len(got) == 601 and got[1][:2] == [local(NOON), "still"]
    assert got[61][:2] == [local(NOON + 60), "moving"]
    letters = book.load(web.config, ID)["parts"][0]["rows"][60][1]
    assert got[61][2:] == [str(round(100 * LETTERS.index(c) / 61)) for c in letters]


def test_a_column_belongs_to_a_name_over_all_parts(tmp_path):
    """The keys of another run mean other devices; two devices may have the same name."""
    web = make_web(tmp_path, {})
    note(web.config, NOON, [["s", "z0"]], scene=points(("router", "lamp")))
    note(web.config, NOON + 60, [["s", "0-z5"]], run="b1b2c3",
         scene=points(("router", "camera", "lamp", "lamp"), ("a", "b", "c", "d")))
    book.save(web.config, ID, {**book.collect(web.config, NOON, NOON + 61), "made": NOON})
    got = table(web.get(f"{PAGE}/seconds.csv"))
    assert got == [["Time", "State", "router", "lamp", "camera", "lamp (2)"],
                   [local(NOON), "still", "100", "0", "", ""],
                   [local(NOON + 60), "still", "0", "100", "", "8"]]


@pytest.mark.parametrize("name", ["=1+1", "+cmd|' /C calc'!A0", "-2", "@SUM(A1)", '"=1'])
def test_no_name_becomes_a_formula(tmp_path, name):
    web = make_web(tmp_path, {})
    fill(web.config, rows(120), scene=points(("router", name)), lines=["d1"])
    for path in (LIST, f"{PAGE}/events.csv", f"{PAGE}/seconds.csv"):
        cells = [c for row in table(web.get(path)) for c in row]
        assert any(name in c for c in cells), path
        assert not any(c.startswith(("=", "+", "-", "@")) for c in cells), path


def test_everything_as_json(web):
    got = web.get(f"{PAGE}/record.json").json()
    assert "seconds since" in got.pop("help")
    assert got == book.load(web.config, ID)


def test_no_address_of_a_device_is_in_anything_that_goes_out(tmp_path):
    web = make_web(tmp_path, {})
    fill(web.config, scene=points(("192.0.2.1", "02:00:00:00:00:03", "cam", "x")),
         lines=["d1", "router"])
    raw = "".join(p.read_text() for _, p, _ in book.days(web.config))
    assert IDS[1] in raw                                    # the days have them, for the restart
    for path in ALL:
        said = web.get(path).text.lower()
        assert not any(id_ in said for id_ in (*IDS, "192.0.2.1", "02:00:00:00:00:03")), path


def test_the_quiet_request_of_the_page_stays_out_of_the_log(web, caplog):
    """While somebody edits, the plan comes twice a second. What is in it is never in the log."""
    verbs = ["record_flush", "record_forget", "plan", "plan_put", "plan_back"]
    with caplog.at_level("INFO", "sentinel.dashboard"):
        for verb in verbs:
            web.post(f"/api/radio/motion/{verb}", data={"csrf": web.token, "args": json.dumps(
                {"rev": 1, "rooms": {"r0c4d1e": ["f1", 0, 0, 9, 7]}})})
    assert [v for _, v, *_ in web.engine.asked] == verbs
    assert "record_forget" in caplog.text and "plan_back" in caplog.text and "r0c4d1e" not in caplog.text
    assert not any(f" {verb} " in caplog.text for verb in ("record_flush", "plan", "plan_put"))


def test_the_last_hour_by_room(tmp_path):
    web, now = make_web(tmp_path, {}), time.time()
    got = web.get("/api/radar/rooms")
    assert got.headers["cache-control"] == "no-store" and got.json()["rooms"] == {} == got.json()["names"]
    room_book.enter(web.config, sim.ROUTER)
    kitchen, hall = (room_book.add(web.config, name).id for name in ("Kitchen", "Hall"))
    begin = now // 60 * 60 - 600
    note(web.config, begin, rows(60, [(0, 30)]), net=sim.ROUTER, rooms=[(kitchen,)] * 15 + [()] * 45)
    got = web.get("/api/radar/rooms").json()
    at = round((begin - got["from"]) / got["step"])
    assert (got["n"], len(got["noted"]), got["noted"][at], got["names"]) == (60, 60, .5, {kitchen: "Kitchen", hall: "Hall"})
    assert got["rooms"][kitchen][at] == .25 and got["rooms"][hall][at] == 0 and got["rooms"][hall][at + 1] is None
