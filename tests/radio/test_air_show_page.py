# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One Wi-Fi channel, Bluetooth's places or a range of one's own in the live picture: that the
page counts like ``core/radio/air_range.py``, what it draws then, and that the choice is kept in
the address. The scripts run in the small browser of test_air_page.py. All air is invented."""
from __future__ import annotations

import json
import random
import subprocess

import pytest

from core.radio import air_range, air_watch
from tests.dashboard.test_topology_map import needs_node
from tests.radio.test_air_page import (  # noqa: F401  (page and web are fixtures)
    DASHBOARD, EVIL, VIEWS, browse, minute, page, row, web)

CHOICES = [c for c, _ in air_range.CHOICES] + ["2412-2437", "2400-2483", "2450-2450"]


def in_node(js, **data):
    code = ("const D = JSON.parse(require('fs').readFileSync(0)), window = {}, document = {};\n"
            + (DASHBOARD / "static/js/radio/air_range.js").read_text(encoding="utf-8")
            + f"\nconst W = window.AirRange; console.log(JSON.stringify((() => {{{js}}})()));")
    r = subprocess.run(["node", "-e", code], input=json.dumps(data), text=True,
                       capture_output=True, timeout=300, check=False)
    assert r.returncode == 0 and not r.stderr, r.stderr[-2000:]
    return json.loads(r.stdout)


def air(seed, seconds=60, **busy):
    """Rows of a second each: every place 2 of 100 looks, and ``_54=.3`` from place 54 on."""
    dice, rows = random.Random(seed), []
    for _ in range(seconds):
        text = ["-"]
        for n in range(1, 81):
            share = next((v for k, v in busy.items() if 0 <= n - int(k[1:]) < 17), .02)
            text.append(air_watch.LETTERS[sum(dice.random() < share for _ in range(20))])
        rows.append("".join(text) + "---")
    return rows


# --------------------------------------------------------------------------- the same arithmetic
@needs_node
def test_the_page_knows_the_same_places_as_the_box():
    got = in_node("return D.own.map(own => D.choices.map(c => W.spots(c, own)));",
                  choices=CHOICES, own=[1, 6, 13])
    assert got == [[list(air_range.spots(c, own)) for c in CHOICES] for own in (1, 6, 13)]


@needs_node
def test_the_page_finds_a_part_as_busy_as_the_box():
    rows = [*air(1, 20, _29=.4), "", "-" * 84, "0" * 84, "K" * 84, "K" * 30, "?" * 84, EVIL]
    places = [air_range.spots(c, 6) for c in CHOICES]
    got = in_node("return D.rows.map(r => D.places.map(p => W.busy(r, p)));", rows=rows,
                  places=places)
    for line, text in zip(got, rows):
        for js, spots in zip(line, places):
            here = air_range.busy(text, spots)
            assert (js is None) == (here is None) and (here is None or js == pytest.approx(here))


@needs_node
def test_the_page_calls_the_same_differences_clear_as_the_box():
    dice, pairs = random.Random(4), []
    for gap in (0, .005, .01, .02, .03, .05, .1):
        for noise in (.001, .01, .03):
            for _ in range(20):
                a = [max(0, dice.gauss(.03, noise)) for _ in range(12)]
                pairs.append([a, [None if dice.random() < .05 else x + dice.gauss(gap, noise)
                                  for x in a]])
    got = in_node("return D.pairs.map(p => W.differs(p[0], p[1]));", pairs=pairs)
    assert got == [air_range.differs(a, b) for a, b in pairs]
    assert 100 < sum(got) < len(pairs) - 100                       # both answers were there


@needs_node
@pytest.mark.parametrize("text, choice", [
    ("own", "own"), ("wifi-1", "wifi-1"), ("wifi-13", "wifi-13"), ("ble", "ble"),
    ("2412-2437", "2412-2437"), ("all", "all"), ("", "all"), (None, "all"), ("wifi-0", "all"),
    ("wifi-14", "all"), ("2437-2412", "all"), ("2412-2499", "all"), ("2400-2483x", "all"),
    ("wifi-6\n", "all"), (EVIL, "all")])
def test_a_choice_out_of_an_address_is_one_of_ours_or_the_whole_band(text, choice):
    assert in_node("return W.read(D.text);", text=text) == choice
    assert air_range.spots(choice, 6)


@needs_node
def test_this_channel_beside_the_calmest_only_when_that_is_clear():
    cases = [(air(1, _29=.2), 6), (air(2, _29=.2), 1), (air(3), 6), (air(4, 30, _29=.2), 6),
             (air(5, _29=.2, _54=.2), 1), (air(6, _29=.2), 3), ([], 6)]
    got = in_node("return D.cases.map(c => W.beside(c[0], c[1]));", cases=cases)
    assert got[0]["channel"] in (1, 11) and got[0]["here"] > .15 and got[0]["there"] < .04
    assert got[1] is None                                          # 1 and 11 are alike
    assert got[2] is None and got[6] is None
    assert got[4] == {"channel": 0, "here": got[4]["here"], "there": got[4]["here"]}
    assert got[5]["channel"] in (1, 11)                            # it overlaps with 6


@needs_node
def test_chance_alone_is_hardly_ever_called_clear():
    cases = [air(seed) for seed in range(100, 220)]
    got = in_node("return D.cases.map(c => [1, 6, 11].map(ch => W.beside(c, ch)));", cases=cases)
    assert sum(any(x) for x in got) <= 1


# --------------------------------------------------------------------------- what is drawn
@needs_node
def test_the_whole_band_comes_first_and_a_press_enlarges_one_channel(page):  # noqa: F811
    rows = [row(_37="K", _54="K")]
    out = browse(page(VIEWS["names"]), """
        const said = [], c = at("canvas"), g = c.getContext("2d");
        const pressed = () => at("choices").all().filter(n => n.getAttribute("aria-pressed") === "true").map(n => n.words());
        pulse(D.minute); run(400); said.push(pressed(), at("part").hidden, window.location.search);
        const wide = c.width;
        named("Channel 6, yours").click(); run(400);
        const at_ = place => g.at((place - 29 + .5) * wide / 17, 271 + 1);
        said.push(pressed(), at("part").hidden, window.location.href, c.width === wide, at_(37), at_(30), at_(45),
          at("parttitle").words(), at("partends").words(), at("axis").words(), at("axis").className);
        named("Whole band").click(); run(100);
        said.push(at("part").hidden, window.location.search, g.at(37 * 7 + 1, 272), at("axis").words());
        return said;""", minute=minute(*rows, flow=rows), address="?a=1#radio-air")
    before, after = out[:3], out[3:7]
    assert before == [["Whole band"], True, "?a=1"]
    assert after == [["Channel 6, yours"], False, "http://box/radio?a=1&show=own#radio-air", True]
    bright, dark, edge, title, ends, axis, kind = out[7:14]
    assert bright != dark == edge and (title, ends) == ("Channel 6, yours", "2429 to 2445 MHz")
    assert axis.startswith("2430 MHz 2432 2434") and "channel 5 channel 6, yours channel 7" in axis
    assert kind == "air-axis two"
    assert out[14:16] == [True, "?a=1"] and out[16] == bright
    assert out[17] == "Wi-Fi channel 1 6 , yours 11 13"


@needs_node
def test_the_busy_number_its_graph_and_the_minute(page):  # noqa: F811
    """Half of the looks at the channel for the last two seconds, before that nothing: the number
    is that of now, the highest second and the mean are those of the minute."""
    half, none = row(**{f"_{n}": "A" for n in range(29, 46)}), row()
    flow, seconds = [half] * 20 + [none] * 100, [half] * 2 + [none] * 58
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); run(600);
        const g = at("partgraph").getContext("2d"), line = g.drawn, said = [at("load").words(), at("partthen").words(), at("partticks").words()];
        const high = line.filter(p => p[1] < 60).length;
        at("partplot").on.pointermove({ clientX: 1 + 610 * (1 - 100 / 300) }); said.push(at("partthen").words());
        at("partplot").on.pointerleave({});
        said.push(line.length >= 295, high >= 15 && high <= 25);
        send(D.views.scan); said.push(at("load").words());
        return said;""", minute=minute(*seconds, flow=flow), address="?show=wifi-6")
    assert out == ["50 %", "In the last minute 2 %, in its busiest second 50 %.", "100 % 50 % 0",
                   "10 s ago: 0 %", True, True, "–"]


@needs_node
def test_where_nobody_listened_it_says_so_and_never_zero(page):  # noqa: F811
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); run(600); return [at("load").words(), at("partthen").words()];
        """, minute=minute(row(), flow=[row()] * 50), address="?show=2482-2483")
    assert out == ["–", "Nobody has listened there yet."]


@needs_node
def test_who_is_on_the_channel_own_ones_by_name_and_others_as_a_number(page):  # noqa: F811
    v = {**VIEWS["names"], "stations": [{"channel": 6, "own": ["Lab-WiFi"], "others": 3},
                                        {"channel": 11, "own": [], "others": 1},
                                        {"channel": EVIL, "own": EVIL, "others": EVIL}, None]}
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); send(D.v);
        return ["Channel 6, yours", "11", "1", "Bluetooth"].map(name => { named(name).click(); return at("stations").words(); });
        """, minute=minute(row(), flow=[row()]), v=v)
    assert out == ["On it: Lab-WiFi and 3 access points of others.",
                   "On it: 1 access point of others.", "", ""]


@needs_node
def test_dragging_over_the_picture_chooses_a_range(page):  # noqa: F811
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); const c = at("canvas"), said = [], x = place => 1 + (place + .5) * 7;
        const drag = (a, b, end = "pointerup") => { c.on.pointerdown({ clientX: x(a), button: 0 }); c.on.pointermove({ clientX: x(b) });
          said.push(at("pick").hidden, at("pick").words()); c.on[end]({}); said.push(at("pick").hidden, window.location.search); };
        drag(37, 37.3); drag(20, 30, "pointercancel"); drag(46, 12);
        const wide = c.width / 35;                              // 12 to 46: now each place is wider
        c.on.pointerdown({ clientX: 1 + 2.5 * wide, button: 0 }); c.on.pointermove({ clientX: 1 + 6.5 * wide }); c.on.pointerup({});
        said.push(window.location.search, at("parttitle").words());
        return said;""", minute=minute(row(), flow=[row()]))
    assert out == [True, "", True, "", False,
                   "2420 to 2430 MHz", True, "", False, "2412 to 2446 MHz", True,
                   "?show=2412-2446", "?show=2414-2418", "2414 to 2418 MHz"]


@needs_node
def test_two_numbers_choose_a_range_in_any_order(page):  # noqa: F811
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); const form = at("choices").children[1], [low, high] = form.querySelectorAll("input"), said = [form.hidden];
        named("A range").click(); said.push(form.hidden);
        const put = (a, b) => { low.value = a; high.value = b; form.on.submit({ preventDefault() {} }); said.push(window.location.search); };
        put(2470, 2450); put(5000, 1); put("x", ""); return said;""", minute=minute(row(), flow=[row()]))
    assert out == [True, False, "?show=2450-2470", "?show=2450-2470", "?show=2450-2470"]


@needs_node
def test_bluetooth_shows_its_three_places_side_by_side(page):  # noqa: F811
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); run(300); const c = at("canvas"), g = c.getContext("2d"), wide = (c.width - 12) / 9;
        const look = i => g.at((i + .5) * wide + 6 * Math.floor(i / 3), 272);
        return [Array.from({ length: 9 }, (_, i) => look(i)), at("axis").words(), at("partends").words(), g.at(3 * wide + 3, 272)];
        """, minute=minute(row(_2="K", _26="K", _80="K")), address="?show=ble")
    colours, axis, ends, between = out
    bright = colours[1]
    assert [c == bright for c in colours] == [False, True, False] * 3
    assert axis == "2402 MHz 2426 2480" and between == "#31425f"
    assert ends == "2401 to 2403, 2425 to 2427, 2479 to 2481 MHz"


@needs_node
def test_the_own_choice_follows_the_router(page):  # noqa: F811
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); const said = [at("parttitle").words()];
        send({ ...D.views.names, own_channel: 11 }); said.push(at("parttitle").words(), at("choices").words().slice(0, 40));
        send({ ...D.views.names, own_channel: null }); said.push(at("part").hidden, window.location.search);
        return said;""", minute=minute(row(), flow=[row()]), address="?show=own")
    assert out == ["Channel 6, yours", "Channel 11, yours",
                   "Whole band Channel 11, yours 1 2 3 4 5 6", False, "?show=own"]
