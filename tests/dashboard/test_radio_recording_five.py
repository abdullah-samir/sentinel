# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page of a recording of 5 GHz and its downloads, from the real dashboard. It must never be
taken for one of 2.4 GHz, nor be compared with one. All air is invented."""
from __future__ import annotations

import base64
import csv
import io
import json
import re
from html import unescape

import pytest

from core.radio import air_five_words as F, air_study
from dashboard import radio_recording, radio_recording_five as rr
from tests.dashboard.radio_web import EVIL, make_web, plain
from tests.radio.air_five_world import STRANGER, World
from tests.radio.air_recorded import recording, save, study
from tests.radio.test_five_study import recorded

Image = pytest.importorskip("PIL.Image")
ONE, TWO, LOW = "20270115-080000-ab12", "20270115-093000-0c0c", "20261226-151000-4f3a"
PAGE = f"/radio/recording/{ONE}"


def evening(share=.4, id_=ONE, name="Evening", **more):
    world = World().network().network(STRANGER, 149, "Next door").sends(36, 80, share) \
        .sends(149, 80, .1, STRANGER, to="02:00:00:00:77:02").sends(100, 40, .2, STRANGER,
                                                                   streams=4)
    return {**recorded(world, 45), "id": id_, "name": name, **more}


@pytest.fixture(scope="module")
def web(tmp_path_factory):
    web = make_web(tmp_path_factory.mktemp("site"), {})
    for rec in (evening(), evening(.1, TWO, "")):
        save(web.config, rec, air_study.study(rec))
    low = recording(8)
    save(web.config, low, study(low))
    return web


@pytest.fixture
def mine(tmp_path):
    web = make_web(tmp_path, {})

    def put(rec, found=None):
        save(web.config, rec, found)
        return web
    return put


def test_the_page_says_everything_and_needs_no_script(web):
    html = web.get(PAGE).text
    text = unescape(plain(html))
    assert re.search(r"5 GHz · 15 January 2027, 08:00 · 0:4\d min · your Wi-Fi on channel 36", text)
    for said in ("Evening",
                 "Most was sent on channels 36 to 48", "Your Wi-Fi is there.", "36, yours",
                 "Sam's phone", "36, 80 MHz", F.AT_LEAST, F.ONLY_WIFI):
        assert said in text, said
    assert "None" not in text and "Undefined" not in text and "Next door" not in text
    body = html[html.index('id="recording"'):html.index("</main>") if "</main>" in html else None]
    assert "<script" not in body.split('id="rec-h-files"')[0]
    for file in radio_recording.TYPES:
        assert f'href="{PAGE}/{file}" download' in html
    assert f'src="{PAGE}/picture.png?show"' in html
    assert not re.search(r"wave form|small radios say|2400", text)


def test_the_bars_have_their_layers(web):
    kept = json.loads(web.get(f"/api/radio/recording/{ONE}").text)
    bars = rr.study(kept["study"], 36)["bars"]
    by = {r["channel"]: r for r in bars["rows"]}
    assert len(by) == 25 and by[44]["layers"][0]["tone"] == 2                  # 80 MHz first
    assert by[52]["layers"] == [] and by[52]["words"] == "0\u00a0%"
    assert by[100]["more"] or by[104]["more"]                    # sent in a way it cannot read


def test_only_recordings_of_the_same_band_are_compared(web):
    html = web.get(PAGE).text
    assert f'value="{TWO}"' in html and f'value="{LOW}"' not in html
    low = web.get(f"/radio/recording/{LOW}").text
    assert ONE not in low and TWO not in low
    said = plain(web.get(f"{PAGE}?against={TWO}").text)
    assert "clearly calmer in the second recording" in said and "calmer" in said
    assert "Before: Evening" in said and "(this one)" in said
    assert "cannot be compared" in plain(web.get(f"{PAGE}?against={LOW}").text)
    assert web.get(f"/api/radio/recording/{ONE}/against/{LOW}").status_code == 404
    assert web.get(f"/api/radio/recording/{LOW}/against/{ONE}").status_code == 404
    assert web.get(f"/api/radio/recording/{ONE}/against/{TWO}").json()["rows"]


def test_the_picture(web):
    for query in ("", "?show"):
        r = web.get(f"{PAGE}/picture.png{query}")
        assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    im = Image.open(io.BytesIO(r.content)).convert("RGB")
    assert im.width == 1600 and 500 < im.height < 1000
    assert len(im.getcolors(1 << 20)) > 20


def test_the_spreadsheet_has_one_line_for_each_visit(web):
    r = web.get(f"{PAGE}/looks.csv")
    assert "air-2027-01-15-0800.csv" in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.text)))
    kept = web.get(f"{PAGE}/recording.json").json()
    assert len(rows) == len(kept["recording"]["visits"]) > 100
    mine = [float(x["In use (%)"]) for x in rows if x["Channel"] == "36"]
    assert sum(mine) / len(mine) == pytest.approx(40, abs=8)
    assert all(0 <= float(x["With 80 MHz (%)"]) <= 100 for x in rows)
    assert "visits" in kept["about"] and kept["study"]["band"] == "5"


def test_the_study_as_one_file(web):
    text = web.get(f"{PAGE}/study.html").text
    assert "<script" not in text and "http" not in re.sub(r"base64,[^\"]+", "", text)
    image = re.search(r"base64,([^\"]+)", text).group(1)
    assert Image.open(io.BytesIO(base64.b64decode(image))).width == 1600
    assert "Most was sent on channels 36 to 48" in plain(text)


def test_while_it_is_studied_and_when_that_failed(mine):
    web = mine(evening())
    text = plain(web.get(PAGE).text)
    assert "The box is studying this recording." in text and "Compare" not in text
    assert web.get(f"{PAGE}/study.html").status_code == 404
    assert web.get(f"{PAGE}/picture.png").status_code == 200


def test_an_empty_one_and_a_hostile_name(mine):
    rec = evening(name=EVIL)
    web = mine({**rec, "visits": []}, {
        "v": 1, "band": "5", "id": ONE, "level": "none", "sentence": EVIL, "more": [EVIL, 5], "channels": [
        {"channel": 36, "busy": 7}, {"channel": 6, "busy": .1, "shares": [0, 0, 0, 0]}, None, {
            "channel": 40, "busy": .1, "shares": ["x", 9, None, .1], "own": EVIL, "others": "x"}],
        "who": [{"name": EVIL, "share": .5, "channel": 36, "width": 7}, 5]})
    html = web.get(PAGE).text
    assert "<script>alert" not in html and "Nothing was heard in it." in plain(html)
    for file in radio_recording.TYPES:
        assert web.get(f"{PAGE}/{file}").status_code == 200, file


def test_a_damaged_list_does_not_hide_it(mine):
    web = mine(evening(), None)
    next(p for p in (web.config.root / "data").rglob(f"{ONE}.about.json")).unlink()
    assert "5 GHz" in plain(web.get(PAGE).text)
