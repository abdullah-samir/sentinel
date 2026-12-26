# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page of a recording of the air and its downloads, from the real dashboard: what it says
without JavaScript, what each file holds, and that nothing from outside becomes a path, a tag or
a formula. All air is invented (tests/radio/air_recorded.py)."""
from __future__ import annotations

import base64
import csv
import gzip
import io
import json
import re

import pytest

from core.radio import air_record, air_study
from core.radio.parts import Answer
from dashboard import radio_picture, radio_recording as rr
from tests.dashboard.radio_web import EVIL, make_web, plain
from tests.radio.air_recorded import folder, recording, save, study

Image = pytest.importorskip("PIL.Image")
ONE, TWO = "20261226-151000-4f3a", "20261226-143000-0b0b"
PAGE = f"/radio/recording/{ONE}"
CLEAN = " ".join(EVIL.replace("\u202e", " ").split())


@pytest.fixture(scope="module")
def web(tmp_path_factory):
    """One dashboard for all tests that only read."""
    web = make_web(tmp_path_factory.mktemp("site"), {})
    one = recording(20, download=(5, 12), adapter=True)
    save(web.config, one, study(one))
    two = recording(12, seed=2, rec_id=TWO, name="", at=1798288200.0)
    save(web.config, two, study(two))
    return web


@pytest.fixture
def mine(tmp_path):
    """One of one's own, to change and to damage: ``mine(rec, study)`` -> the client."""
    web = make_web(tmp_path, {})

    def put(rec, found=None):
        save(web.config, rec, found)
        return web
    put.web = web
    return put


def compare(first, second):
    """What ``air_study.compare`` gives, with fixed words."""
    a, b = (study(x)["busy"]["wifi"] for x in (first, second))
    return {"sentence": "Channel 11 is busier than before.", "more": ["The rest is as it was."],
            "wifi": [{"channel": x["channel"], "before": x["busy"], "after": y["busy"],
                      "clear": x["channel"] == 11} for x, y in zip(a, b)], "mhz": []}


# --------------------------------------------------------------------------- the page
def test_the_page_says_everything_without_javascript(web):
    html = web.get(PAGE).text
    text = plain(html)
    for said in ("Kitchen", "26 December 2026, 15:10 · 0:20 min · your Wi-Fi on channel 6",
                 "10 looks a second", "with the USB adapter on channel 6",
                 "An ordinary minute: some Wi-Fi on your channel 6 and little else.",
                 "Channel 1 was the calmest of 1, 6 and 11.",
                 "The board heard 96 Wi-Fi frames a second, 412 in the busiest one, 38 KB",
                 "0:05 Much busier from here on: 2453 to 2471 MHz.",
                 "Wi-Fi, channel 11 likely 0:05 to 0:12 2453 to 2471 MHz",
                 "Something at 2480 MHz comes back every 1.28 seconds.", "6, yours",
                 "camera 12 % 5,120", "Others, not your devices 9 %", "Nobody heard 71 %",
                 "3 access points of others were heard on it.",
                 "there is no wave form and no content in it"):
        assert said in text, said
    assert "None" not in text and "Undefined" not in text
    assert re.search(r'<noscript><img[^>]+src="/radio/recording/[^"]+/picture.png\?show"', html)
    for file in rr.TYPES:
        assert f'href="{PAGE}/{file}" download' in html
    assert html.count('class="fill"') == 13 + 4                    # a bar for each number


def test_the_calmest_channel_is_told_in_words_and_only_when_it_is_clear():
    found = study(recording(5))
    rows = rr.study(found, 6)["bars"]["rows"]
    calm = found["busy"]["calmest"]
    assert [r["channel"] for r in rows if r["calmest"]] == [calm["channel"]]
    calm["clear"] = False
    assert not any(r["calmest"] for r in rr.study(found, 6)["bars"]["rows"])


def test_the_page_carries_the_looks_for_its_picture(web):
    html = web.get(PAGE).text
    data = json.loads(re.search(r'id="rec-data">(.*?)</script>', html, re.S).group(1))
    rec = air_record.load(web.config, ONE)
    assert {**data["recording"], "names": rec["names"]} == rec
    assert [x["name"] for x in data["recording"]["names"]] == ["Wi-Fi, channel 6",
                                                               "Wi-Fi, channel 11"]
    assert data["study"]["events"][0]["ms"] == 5000


def test_the_names_are_those_of_the_study_once_there_is_one():
    rec = recording(20, download=(5, 12))
    found = study(rec, names=[{"name": "Microwave oven", "sure": "maybe", "from_ms": 100,
                               "to_ms": 4000, "lo": 2440, "hi": 2470},
                              {"name": EVIL, "sure": EVIL, "from_ms": -5, "to_ms": 1}, 7,
                              {"name": "x", "from_ms": 0, "to_ms": 1e9}])
    assert rr.names(rec, None) == rec["names"]
    assert rr.names(rec, found) == [{"name": "Microwave oven", "short": "Microwave oven",
                                     "sure": "maybe", "from_ms": 100, "to_ms": 4000}]
    lines = "".join(rr.spreadsheet(rec, found)).splitlines()
    assert ",Microwave oven," in lines[2] and ",Microwave oven," not in lines[-1]


def test_times_in_which_the_whole_band_was_busy_stand_beside_the_names():
    rec = recording(20)
    found = study(rec, names=[], full=[[2000, 9000], [12000, 15000], EVIL, [1]])
    assert [(x["name"], x["from_ms"], x["to_ms"]) for x in rr.names(rec, found)] == [
        ("All over the band", 2000, 9000), ("All over the band", 12000, 15000)]
    assert rr.study(found)["names"][0]["times"] == "0:02 to 0:09, 0:12 to 0:15"


def test_a_sentence_is_said_once_and_the_words_of_an_event_without_its_time():
    rec = recording(5)
    found = study(rec, more=["Calm.", "B."], looked={"longest_s": None},
                  events=[{"ms": 1000, "lo": 2440, "hi": 2450, "words": "0:01: busier there."}])
    found["busy"]["calmest"]["words"] = "Calm."
    shown = rr.study(found)
    assert shown["calmest"] == "" and shown["events"][0]["words"] == "Busier there."
    assert shown["no_repeat"].startswith("There are too few looks")
    found["looked"].update(shortest_s=.4, longest_s=12)
    assert "every 0.4 to 12 seconds" in rr.study(found)["no_repeat"]


def test_the_real_study_of_a_recording_fits_the_page(mine):
    rec = recording(40, each=.12, oven=(5, 18), adapter=True)
    web = mine(rec)
    found = air_study.study(air_record.load(web.config, ONE))
    save(web.config, rec, found)
    text = plain(web.get(PAGE).text)
    assert found["sentence"] in text and all(line in text for line in found["more"])
    assert "camera" in text and "Microwave oven" in text
    save(web.config, {**rec, "id": TWO, "at": 5.0}, {**found, "id": TWO})
    both = plain(web.get(f"{PAGE}?against={TWO}").text)
    assert "No Wi-Fi channel was clearly busier or calmer in the second recording." in both
    assert found["sentence"] in plain(web.get(f"{PAGE}/study.html").text)


def test_it_is_packed_only_for_who_can_read_that(web):
    packed = web.get(PAGE, headers={"Accept-Encoding": "gzip"})
    loose = web.get(PAGE, headers={"Accept-Encoding": "identity"})
    assert packed.headers["content-encoding"] == "gzip" and "content-encoding" not in loose.headers
    assert int(packed.headers["content-length"]) < len(loose.content) / 2
    assert "Kitchen" in packed.text and "Kitchen" in loose.text


def test_while_it_is_studied_and_when_that_failed(mine):
    web = mine(recording(6))
    text = plain(web.get(PAGE).text)
    assert "The box is studying this recording." in text and "How busy" not in text
    assert 'data-state="studying"' in web.get(PAGE).text and "study.html" not in web.get(PAGE).text
    (folder(web.config) / f"{ONE}.study.json").write_text(
        json.dumps({"v": 1, "id": ONE, "failed": "It took too long."}))
    text = plain(web.get(PAGE).text)
    assert "The study did not work out. It took too long." in text
    assert web.get(f"{PAGE}/picture.png").status_code == 200
    assert web.get(f"{PAGE}/study.html").status_code == 404


def test_a_recording_without_looks_has_a_page(mine):
    rec = {**recording(1), "rows": [], "heard": [], "names": []}
    web = mine(rec)
    assert "There are no looks in it." in plain(web.get(PAGE).text)
    assert [web.get(f"{PAGE}/{f}").status_code for f in ("picture.png", "looks.csv")] == [200, 200]


# --------------------------------------------------------------------------- who and what
@pytest.mark.parametrize("path", [
    PAGE, *(f"{PAGE}/{f}" for f in rr.TYPES), f"/api{PAGE}", f"/api{PAGE}/against/{TWO}"])
def test_only_for_people_who_are_signed_in(web, tmp_path, path):
    stranger = make_web(tmp_path, {}, sign_in=False)
    save(stranger.config, recording(3), study(recording(3)))
    answer = stranger.get(path, follow_redirects=False)
    assert answer.status_code == (401 if path.startswith("/api") else 303)
    assert "Kitchen" not in answer.text


@pytest.mark.parametrize("bad", ["../../dashboard", "..%2f..%2fdashboard", "20261226-151000-4f3a.x",
                                 "20261226-151000-FFFF", "x", "20261226-151000-4f3b", "%00"])
def test_what_is_no_recording_is_not_found(web, bad):
    assert web.get(f"/radio/recording/{bad}").status_code == 404
    assert web.get(f"/radio/recording/{bad}/picture.png").status_code == 404
    assert web.get(f"/api/radio/recording/{bad}").status_code == 404
    assert web.get(f"{PAGE}/{bad}").status_code == 404
    assert web.get(f"/api{PAGE}/against/{bad}").status_code == 404


def test_a_read_only_page_shows_and_changes_nothing(tmp_path):
    web = make_web(tmp_path, {}, readonly=True)
    save(web.config, recording(4), study(recording(4)))
    html = web.get(PAGE).text
    assert "Download" in plain(html) and "Delete" not in html and "rec-rename" not in html
    answer = web.post("/api/radio/air/record_delete",
                      data={"csrf": web.token, "args": json.dumps({"id": ONE})})
    assert answer.status_code == 403 and web.engine.asked == []


def test_renaming_and_deleting_go_through_the_engine(web):
    web.engine.answer = Answer(True, "")
    for verb, args in (("record_rename", {"id": ONE, "name": "x"}), ("record_delete", {"id": ONE})):
        assert web.post(f"/api/radio/air/{verb}", data={
            "csrf": web.token, "args": json.dumps(args)}).json()["ok"]
        assert web.engine.asked[-1] == ("air", verb, args, "dashboard admin")
        assert web.post(f"/api/radio/air/{verb}", data={
            "csrf": "x", "args": json.dumps(args)}).status_code == 403


# --------------------------------------------------------------------------- from outside
def test_hostile_words_stay_words(mine):
    rec = recording(6, name=EVIL[:40], adapter=True)
    found = study(rec, sentence=EVIL, more=[EVIL, 7, None], level=EVIL)
    found["busy"]["calmest"]["words"] = EVIL
    found["events"] = [{"ms": 500, "lo": 2440, "hi": 2450, "words": EVIL}, {"ms": EVIL}, 7]
    found["repeats"] = [{"words": EVIL, "lo": EVIL, "hi": 5}]
    found["air"]["own"][0]["name"] = EVIL
    found["names"][0]["name"] = EVIL
    web = mine(rec, found)
    for html in (web.get(PAGE).text, web.get(f"{PAGE}/study.html").text):
        assert "<script>alert" not in html and "\u202e" not in html
        assert CLEAN[:20] in plain(html).replace("&lt;", "<").replace("&gt;", ">")


@pytest.mark.parametrize("broken", [
    {}, {"busy": 7}, {"busy": {"wifi": [7, {"channel": 99, "busy": 1}, {"channel": 3}]}},
    {"busy": {"wifi": [{"channel": 1, "busy": 1e300}]}, "names": 5, "events": {}, "repeats": "x"},
    {"air": {"own": [{"share": -1}], "others": True}, "wifi_heard": {"mean": "x"}, "more": 3}])
def test_a_damaged_study_shows_what_is_sound(mine, broken):
    rec = recording(6)
    web = mine(rec, {"v": 1, "id": ONE, "sentence": "Something.", **broken})
    assert "Something." in plain(web.get(PAGE).text)
    assert "Something." in web.get(f"{PAGE}/study.html").text


def test_a_file_that_was_cut_off_is_no_recording(mine):
    web = mine(recording(6))
    path = folder(web.config) / f"{ONE}.json.gz"
    path.write_bytes(path.read_bytes()[:200])
    assert web.get(PAGE).status_code == 404 and web.get(f"/api{PAGE}").status_code == 404


# --------------------------------------------------------------------------- side by side
def test_two_recordings_side_by_side_the_older_one_first(web, monkeypatch):
    asked = []
    monkeypatch.setattr(air_study, "compare", lambda a, b: asked.append((a["id"], b["id"]))
                        or compare(a, b), raising=False)
    html = web.get(f"{PAGE}?against={TWO}").text
    text = plain(html)
    assert "Channel 11 is busier than before. The rest is as it was." in text
    assert "Before: 26 Dec, 14:30 After: Kitchen (26 Dec, 15:10) (this one)" in text
    assert re.findall(r"(\d+) (?:under )?\d+ % (?:under )?\d+ % (?:busier|calmer)", text) == ["11"]
    assert f'value="{TWO}" selected' in html
    got = web.get(f"/api/radio/recording/{TWO}/against/{ONE}").json()
    assert got["names"][0] == "26 Dec, 14:30" and got["this"] == 0
    assert asked == [(TWO, ONE)] * 2


def test_a_recording_is_not_compared_with_itself_or_with_nothing(web):
    for other in (ONE, "../x", "20260101-000000-0000"):
        assert "That recording cannot be read." in plain(web.get(f"{PAGE}?against={other}").text)


def test_only_studied_ones_can_be_chosen(mine):
    mine(recording(6), study(recording(6)))
    web = mine(recording(5, rec_id=TWO))
    assert "There is no other one yet that has been studied." in plain(web.get(PAGE).text)


# --------------------------------------------------------------------------- the files
def test_every_download_has_a_plain_name(web):
    for file, end in (("picture.png", "png"), ("looks.csv", "csv"), ("recording.json", "json"),
                      ("study.html", "html")):
        answer = web.get(f"{PAGE}/{file}")
        assert answer.status_code == 200 and answer.headers["cache-control"] == "no-store"
        assert answer.headers["content-disposition"] == \
            f'attachment; filename="air-2026-12-26-1510.{end}"'
    shown = web.get(f"{PAGE}/picture.png?show")
    assert shown.headers["content-disposition"].startswith("inline")


def test_the_spreadsheet_has_one_line_for_each_radio_and_look(web):
    lines = list(csv.reader(io.StringIO(web.get(f"{PAGE}/looks.csv").text)))
    head, first, second = lines[:3]
    assert head[:6] == ["Seconds", "Time", "Radio", "Looks in this line", "Wi-Fi frames a second",
                        "What it may be"]
    assert (head[6], head[-1], len(head)) == ("2401 MHz", "2480 MHz", 86)
    rec = air_record.load(web.config, ONE)
    assert len(lines) == 1 + 2 * len(rec["rows"])
    assert first[:4] == ["0.1", "2026-12-26 15:10:00.100", "1", "1"] and second[2] == "2"
    assert first[5] == "Wi-Fi, channel 6"
    ms, one, _two = rec["rows"][70]
    bits = f"{int(one, 16):080b}"
    assert "".join(lines[1 + 140][6:]) == bits and float(lines[141][0]) == ms / 1000


def test_whole_sweeps_and_a_silent_radio_in_the_spreadsheet():
    rec = {**recording(1, each=.5), "rows": [[500, "0" * 79 + "A", None],
                                             [1000, "5" + "0" * 79, "0" * 80]]}
    lines = list(csv.reader(io.StringIO("".join(rr.spreadsheet(rec)))))
    assert [r[2:4] for r in lines[1:]] == [["1", "10"], ["1", "10"], ["2", "10"]]
    assert (lines[1][-1], lines[2][6], lines[3][6]) == ("10", "5", "0")


@pytest.mark.parametrize("name", ["=1+1", "+1", "-2", "@SUM(A1)", "\t=1", "=cmd|' /C calc'!A0"])
def test_no_name_becomes_a_formula(name):
    rec = recording(.2)
    rec["names"][0]["name"] = name
    line = list(csv.reader(io.StringIO("".join(rr.spreadsheet(rec)))))[1]
    assert line[5] == f"'{name}"


def test_everything_as_json(web):
    got = web.get(f"{PAGE}/recording.json").json()
    assert set(got) == {"about", "recording", "study"} and "highest bit" in got["about"]["rows"]
    assert got["recording"] == web.get(f"/api{PAGE}").json()["recording"]
    assert got["study"]["id"] == ONE


def test_the_study_is_one_file_with_its_picture(web):
    html = web.get(f"{PAGE}/study.html").text
    assert "<script" not in html and "http" not in html
    assert not re.search(r'(src|href)="(?!data:)', html) and "url(" not in html
    image = re.search(r'src="data:image/png;base64,([^"]+)"', html).group(1)
    assert Image.open(io.BytesIO(base64.b64decode(image))).size[0] == radio_picture.WIDTH
    text = plain(html)
    for said in ("An ordinary minute", "How busy each Wi-Fi channel was", "camera",
                 "There is no wave form and no content in it."):
        assert said in text
    assert "<button" not in html


def test_without_a_library_to_draw_with_only_the_picture_is_missing(web, monkeypatch):
    import sys

    import dashboard
    from core.hardware import base
    monkeypatch.delitem(sys.modules, "dashboard.radio_picture", raising=False)
    monkeypatch.delattr(dashboard, "radio_picture", raising=False)

    def missing(name):
        raise base.HardwareMissing(f"{name} is not installed")
    monkeypatch.setattr(base, "import_library", missing)
    answer = web.get(f"{PAGE}/picture.png")
    assert answer.status_code == 503 and "python3-pil" in answer.text
    html = web.get(f"{PAGE}/study.html").text
    assert "An ordinary minute" in html and "<img" not in html


# --------------------------------------------------------------------------- the picture
def _pixel(rec, seconds, mhz, light=False):
    im = Image.open(io.BytesIO(rr.picture(rec, None, inside=light))).convert("RGB")
    wide = radio_picture.WIDTH - radio_picture.LEFT - radio_picture.RIGHT
    # the frame of the picture is the only long line of its colour: find its upper left corner
    top = next(y for y in range(im.height) if all(
        im.getpixel((radio_picture.LEFT + x, y)) == (radio_picture.LIGHT if light else
                                                     radio_picture.DARK).line for x in range(99)))
    return im.getpixel((radio_picture.LEFT + int(wide * seconds / rec["seconds"]),
                        top + 1 + int((2483 - mhz + .5) * radio_picture.EACH)))


@pytest.mark.parametrize("light", [False, True])
def test_the_picture_shows_when_and_where(light):
    look = radio_picture.LIGHT if light else radio_picture.DARK
    zero, full = "0" * 20, "F" * 20
    one = f"{1 << 79 - 36:020X}"                                   # 2437 MHz alone
    rows = [[100 * i, *([full] * 2 if i > 80 else [one, zero] if i > 40 else [zero] * 2)]
            for i in range(1, 121) if not 20 < i <= 60]
    rec = {**recording(12), "rows": rows, "names": []}
    assert _pixel(rec, 1, 2437, light) == look.card
    assert all(abs(a - b) <= 1 for a, b in zip(_pixel(rec, 7, 2437, light),
                                               radio_picture.shade(.5, look)))
    assert _pixel(rec, 7, 2440, light) == look.card
    assert _pixel(rec, 10, 2437, light) == _pixel(rec, 10, 2402, light) == look.most
    # nobody listened: neither above 2480 MHz nor in the pause
    assert {_pixel(rec, 1, 2482, light), _pixel(rec, 4, 2437, light)} <= {look.page, look.line}


def test_the_colours_of_the_picture_are_those_of_the_page():
    script = (radio_picture._FONTS.parent / "js/radio/air_draw.js").read_text(encoding="utf-8")
    card, cyan, white = (tuple(map(int, x.split(","))) for x in re.search(
        r"CARD = \[(.+?)\], CYAN = \[(.+?)\], WHITE = \[(.+?)\]", script).groups())
    dark = radio_picture.DARK
    assert (dark.card, dark.full) == (card, cyan)
    assert dark.dim == radio_picture._mix(card, cyan, .25)
    assert dark.most == radio_picture._mix(cyan, white, .7)


@pytest.mark.parametrize("name", ["", "\u0645\u0637\u0628\u062e", "W" * 40, "\U0001f373 oven"])
def test_a_picture_with_any_name(name):
    names = [{"kind": "wifi", "name": f"Name {i}", "short": "n", "sure": "maybe", "from_ms": i,
              "to_ms": i, "lo": 2410, "hi": 2420} for i in range(12)]
    rec = recording(3, name=name, names=names, one_radio=True)
    raw = rr.picture(rec, study(rec, sentence="Long words " * 40))
    assert Image.open(io.BytesIO(raw)).size[0] == 1600


def test_ten_minutes_with_a_hundred_places(mine):
    """The board's widest mode has places above 2483 MHz: they are in the numbers, not drawn."""
    rec = recording(3)
    rows = [[ms, a + "FFFFF", b + "00000"] for ms, a, b in rec["rows"]]
    web = mine({**rec, "rows": rows, "channels": 100, "mode": "f"})
    assert web.get(f"{PAGE}/picture.png").status_code == 200
    head, line = web.get(f"{PAGE}/looks.csv").text.splitlines()[:2]
    assert head.endswith("2500 MHz") and line.endswith("1,1,1,1,1")
    assert gzip.decompress((folder(web.config) / f"{ONE}.json.gz").read_bytes())
