# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The 5 GHz tab of the live picture: what the page says without JavaScript and without a stick,
and what its script draws, with the values that the real part has made from invented frames."""
from __future__ import annotations

import json
import re

import pytest

from core.radio import air_five, air_five_words as F
from tests.dashboard.test_topology_map import needs_node
from tests.radio.test_air_page import (EVIL, SCRIPTS, WIFI, browse, page, section,  # noqa: F401
                                       view, web, words)

CHANNELS = [*range(36, 65, 4), *range(100, 145, 4), *range(149, 166, 4)]
MISSING = "No USB stick for 5 GHz is plugged in."
FIVE = {"active": True, "missing": "", "free": True, "why": "", "left": 840, "own": [36],
        "headline": "Busiest: 36 to 48, 40 %", "looked": True}
OFF = {**FIVE, "active": False, "left": 0, "headline": ""}
#            channel, share of the time by the width of the frames, was there more?, frames a second
COLUMNS = [[c, [.05, 0, .35, 0] if c <= 48 else [.02, .1, 0, 0] if c in (100, 104) else [0, 0, 0, 0],
            c == 100, 240 if c <= 48 else 12] for c in CHANNELS]
PULSE = {"five": {
    "channels": CHANNELS, "round": 7, "here": 52, "columns": COLUMNS,
    "networks": [{"channel": 36, "words": "Lab-WiFi and 2 others", "own": True, "width": 80}],
    "who": [{"key": "a", "name": "laptop", "channel": 36, "width": 80, "share": .3, "frames": 90},
            {"key": "", "name": "Others", "channel": 100, "width": 20, "share": .02, "frames": 9}],
    "said": "Most was sent on channels 36 to 48: at least 40 % of the time. Your Wi-Fi is there."},
    "five_rows": {"n": 7, "ms": 9600, "rows": [
        [40 if c <= 48 else None if c == 165 else 0 for c in CHANNELS]] * 8}}
HERE = """
const five = name => page.querySelector(`[data-five="${name}"]`), wide = 612;
const shown = band => page.querySelectorAll("[data-band]").filter(n => n.attrs["data-band"] === band && !n.hidden).length;
const pen = name => five(name).getContext("2d");
"""


def five(**more):
    return view(WIFI, five={**FIVE, **more})


# --------------------------------------------------------------------------- without JavaScript
def test_without_a_stick_one_sentence_says_what_is_missing(page):  # noqa: F811
    said = words(section(page(view(WIFI, five={**OFF, "missing": MISSING, "free": False}))))
    assert said.count(MISSING) == 1 and "The picture on 5 GHz" in said
    assert F.ONLY_WIFI in said and F.ABOUT not in said


def test_with_a_stick_it_explains_itself(page):  # noqa: F811
    said = words(section(page(five())))
    for sentence in (F.ABOUT, F.AT_LEAST, F.AWAY, F.ONLY_WIFI):
        assert sentence in said


def test_a_page_of_an_engine_that_does_not_know_5_ghz(page):  # noqa: F811
    assert page({}) and page(view(WIFI))


def test_a_read_only_page_has_no_button_for_5_ghz(page):  # noqa: F811
    html = page(five(), readonly=True)
    assert 'data-five="picture"' in html and 'data-five="start"' not in html


# --------------------------------------------------------------------------- with it
@needs_node
def test_one_band_at_a_time_and_the_address_keeps_it(page):  # noqa: F811
    out = browse(page(five()), HERE + """
      const before = [shown("2.4") > 0, shown("5")];
      named("5 GHz").click();
      const high = [shown("2.4"), shown("5") > 0, window.location.href, at("picture").gone()];
      named("2.4 GHz").click();
      return [before, high, [shown("2.4") > 0, shown("5"), window.location.href]];""")
    assert out == [[True, 0], [0, True, "http://box/radio?band=5", True],
                   [True, 0, "http://box/radio"]]


@needs_node
def test_the_columns_are_as_high_and_as_wide_as_what_was_sent(page):  # noqa: F811
    out = browse(page(five()), HERE + """
      send(D.v); pulse(D.p);
      const each = Math.floor((wide - 16) / 25), x = i => i * each + (i > 7 ? 8 : 0) + (i > 19 ? 8 : 0);
      const sky = pen("sky"), tones = (i, y) => sky.at(x(i) + 2, y);
      const past = pen("past");
      return { each, foot: tones(0, 188), top: tones(0, 5), light: tones(0, 42), gap: sky.at(x(1) - 1, 188),
               alone: sky.at(x(4) - 1, 188), free: tones(5, 188), narrow: [tones(8, 188), sky.at(x(9) - 1, 188), sky.at(x(10) - 1, 188)],
               more: sky.boxes.filter(b => b[4] === "#FBBF24").length,
               past: [past.at(x(0) + 2, 2), past.at(x(6) + 2, 2), past.at(x(24) + 2, 2)],
               ticks: five("ticks").words(), axis: five("axis").words(), own: five("axis").querySelectorAll(".own").map(n => n.words()),
               said: five("said").words(), oldest: five("oldest").words(), who: five("who").children.map(n => n.words()) };""",
                 v=five(), p=PULSE, address="?band=5")
    assert out["foot"] == "#0891B2" and out["top"] is None               # 80 MHz at the bottom
    assert out["light"] == "#A5F3FC"                                     # 20 MHz above it
    assert out["gap"] == "#0891B2" and out["alone"] != "#0891B2"         # 36 to 48 are one block
    assert out["free"] in (None, "#31425f")
    assert out["narrow"][:2] == ["#22D3EE"] * 2 and out["narrow"][2] != "#22D3EE"
    assert out["more"] == 1 and out["past"][2] == "hatch"
    assert out["past"][0] != out["past"][1] and out["own"] == ["36"]
    assert out["ticks"].endswith("0") and "149" in out["axis"]
    assert out["said"] == PULSE["five"]["said"] and out["oldest"] == "1 min"
    assert out["who"] == ["laptop, 36 (80 MHz) 30 %", "Others, 100 2 %"]


@needs_node
def test_the_script_knows_the_places_of_wide_frames_as_the_box_does():
    import subprocess
    code = next(s for s in SCRIPTS if "function piece(" in s)
    both = "\n".join(re.search(rf"  function {n}\(.*\n", code).group(0) for n in ("group", "piece"))
    pairs = [(c, w) for c in CHANNELS for w in air_five.WIDTHS]
    out = subprocess.run(["node", "-e", f"{both}console.log(JSON.stringify({json.dumps(pairs)}"
                          ".map(p => piece(p[0], p[1]))))"], capture_output=True, text=True,
                         timeout=30, check=True).stdout
    here = {}
    for (c, w), first in zip(pairs, json.loads(out)):
        here.setdefault((w, first), set()).add(c)
    there = {}
    for c, w in pairs:
        there.setdefault((w, air_five.piece(c, w)), set()).add(c)
    assert sorted(map(sorted, here.values())) == sorted(map(sorted, there.values()))


@needs_node
def test_a_channel_tells_its_numbers_when_somebody_points_at_it(page):  # noqa: F811
    out = browse(page(five()), HERE + """
      send(D.v); pulse(D.p);
      five("plot").on.pointermove({ clientX: 3 });
      const first = five("spot").words();
      five("plot").on.pointerleave({});
      five("numbers").open = true; five("numbers").on.toggle();
      return [first, five("spot").words(), five("table").children.map(n => n.words())];""",
                 v=five(), p=PULSE, address="?band=5")
    assert out[0] == ("Channel 36: at least 40 % of the time (5 % with 20 MHz, 35 % with 80 MHz), "
                      "240 frames a second. Lab-WiFi and 2 others.")
    assert out[1] == "Point at a channel for its numbers."
    assert out[2][0] == "36, yours 40 % 240 Lab-WiFi and 2 others" and len(out[2]) == 25
    assert out[2][8] == "100 12 %, more than that 12 –"


@needs_node
def test_the_buttons_ask_for_what_they_say(page):  # noqa: F811
    out = browse(page(view(WIFI, five=OFF)), HERE + """
      const press = async words => { named(words).click(); await settle(); return asked.at(-1); };
      const out = [await press("Show 5 GHz")];
      send(D.v); out.push(five("left").words());
      out.push(await press("Record a minute of 5 GHz"));
      send({ ...D.v, recording: { band: "5", seconds: 3, until: 60, adapter: true, channel: 36 } });
      out.push(page.querySelector('[data-rec="runswith"]').words(), await press("Stop recording"), await press("Stop"));
      return out;""", v=five(), address="?band=5")
    assert out == [["five", {}], "Ends by itself in 14 min",
                   ["record", {"band": "5", "minutes": 1, "name": ""}],
                   "5 GHz, with the USB adapter", ["record_stop", {}], ["five_stop", {}]]


@needs_node
def test_the_form_records_the_band_that_is_shown(page):  # noqa: F811
    out = browse(page(five()), """
      send(D.v);
      const form = page.querySelector('[data-rec="begin"]');
      page.querySelector('[data-rec="name"]').value = "";
      form.on.submit({ preventDefault() {} }); await settle();
      named("2.4 GHz").click();
      form.on.submit({ preventDefault() {} }); await settle();
      return asked.map(a => a[1]);""", v=five(), address="?band=5")
    assert out[0] == {"minutes": 1, "band": "5", "name": ""} and "band" not in out[1]


@needs_node
@pytest.mark.parametrize("why, free", [("A scan is using it.", False), (F.ENDED["long"], True)])
def test_why_it_does_not_run_is_said(page, why, free):  # noqa: F811
    out = browse(page(five()), HERE + """
      send(D.v); return [five("why").words(), five("start").disabled, five("start").gone()];""",
                 v=view(WIFI, five={**OFF, "why": why, "free": free}), address="?band=5")
    assert out == [why, not free, False]


@needs_node
def test_hostile_values_break_nothing_on_5_ghz(page):  # noqa: F811
    bad = [None, 5, [], {"five": 7}, {"five": {"channels": "x"}}, {"five": {"channels": [36, EVIL, 1e9],
           "columns": [[36, "x", 1, EVIL], [36, [9, -1, None, EVIL], True, -4], 7, None],
           "networks": [None, {"channel": 36, "words": {}}, {"channel": 36, "words": EVIL}],
           "who": [None, {"name": EVIL, "share": 99, "channel": EVIL}], "said": {}},
           "five_rows": {"n": 3, "ms": 9600, "rows": [None, 5, [EVIL, -3, 900]]}}]
    out = browse(page(five()), HERE + """
      for (const v of D.bad) { pulse(v); }
      five("plot").on.pointermove({ clientX: 3 });
      for (const v of [{}, { five: 5 }, { five: { own: "x", missing: 7, why: {} } }]) send({ ...D.v, ...v });
      return five("picture").querySelectorAll("img").length;""", v=five(), bad=bad, address="?band=5")
    assert out == 0


@needs_node
def test_the_list_says_which_band_a_recording_is_of(page):  # noqa: F811
    item = {"id": "20270115-120000-0123", "name": "Kitchen", "seconds": 60, "state": "ready",
            "line": "Most was sent on channel 36."}
    v = view(WIFI, five=OFF, recordings=[{**item, "band": "5"}, {
        **item, "id": "20270115-110000-0123", "band": "2.4"}])
    said = words(section(page(v)))
    assert said.count("1 min, 5 GHz") == 1
    out = browse(page(v), """
      send(D.v); return page.querySelector('[data-rec="list"]').children.map(n => n.children[1].words());""", v=v)
    assert out[0].endswith("1 min, 5 GHz") and out[1].endswith("1 min")
