# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Longer looks back on the page Radar, saving a time span, the list of what happened, the saved
records and how long everything is kept: the page's own scripts, run in node beside a box that only
answers what a test tells it to."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from urllib.parse import parse_qs, urlparse

import pytest

from tests.radio.test_radar_page import (  # noqa: F401 - section and site are fixtures
    AGAIN, EVIL, POINTS, STATIC, find, in_browser, running, section, site, text)

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

NOW = 1_800_000_000                        # 15 January 2027, 08:00 UTC
DAY = 86400

# `say`: the view with the box's own clock; `timers`: what waits is done now; `box`: answers what the
# page asks for, a strip with `letters` and `events`, until nothing is asked any more.
PAGE = r"""
clock = 1000 * D.NOW;
const say = v => streams.at(-1).on.live({ data: JSON.stringify({ running: true, at: clock / 1000, board: {}, parts: { motion: v } }) });
const timers = () => { const all = later; later = []; all.forEach(fn => fn && fn()); };
const answers = { letters: "s", events: [], more: false, status: 200, ok: true, words: "", data: {} };
let last = 0;
async function box() {
  for (let i = 0; i < 9; i++) { await settle(); if (last === asked.length) return; last = asked.length;
    const q = new URL(asked.at(-1)[0], "http://box").searchParams, n = Number(q.get("slots"));
    if (asked.at(-1)[1] !== null) reply({ ok: answers.ok, words: answers.words, data: answers.data });
    else reply({ from: Number(q.get("from")), to: Number(q.get("to")), slots: answers.letters.repeat(n).slice(0, n), since: D.NOW - 5 * 86400,
                 until: D.NOW, events: answers.events, more: answers.more }, answers.status); } }
const open = v => { const el = load(D.page); last = 0; for (const n of ["mark", "log"]) mo(el, n).clientWidth = 1000;
  mo(el, "mark").getBoundingClientRect = () => ({ left: 0, width: 1000 }); say(v); return el; };
const verbs = () => asked.map(a => a[1] === null ? "log" : a[0].split("/").pop() + " " + a[1]);
const press = (el, css) => el.querySelector(css).click();
const pressed = (el, name) => mo(el, name).children.filter(b => b.attrs["aria-pressed"] === "true").map(b => b.textContent).join();
const seen_ = (el, name) => !mo(el, name).closest("[hidden]");
const event = (ago, lasts = 30, more = {}) => ({ at: D.NOW - ago, lasts, much: false, speed: "walk", lines: ["lamp"], on: false, ...more });
"""


def record(i=1, name="Kitchen", ago=7200, long=3600, **more):
    return {"id": f"20270115-06000{i}-ab0{i}", "name": name, "from": NOW - ago, "to": NOW - ago + long,
            "events": 7, "measured": long, "moving": 640, "bytes": 40000, **more}


def kept(days=7, since=NOW - 5 * DAY, plan=None, saved=(), **more):
    return {"days": days, "since": since, "bytes": 5_300_000, "plan": plan, "busy": False, "failed": "",
            "saved": list(saved), **more}


OFF = {**AGAIN["off"], "records": kept()}
ON = running("still", records=kept())


@pytest.fixture(autouse=True)
def the_clock_on_the_wall(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")


@pytest.fixture
def page(section):  # noqa: F811
    def run(scenario, view=ON, **data):
        return in_browser(PAGE + scenario, page=section(view)[1], NOW=NOW, view=view, **data)
    return run


def alone(scenario, zone="UTC", **data):
    """log.js without a page."""
    js = ("const D = JSON.parse(require('fs').readFileSync(0)), fills = [];\n"
          "const window = { RadarDraw: { INK: 'ink', DIM: 'dim', BACK: 'back', BRIGHT: 'much', FONT: 'x',"
          " css: x => x, tone: () => 'moves' } };\n"
          "new Function('window', 'document', D.log)(window, {}); const L = window.RadarLog;\n"
          "console.log(JSON.stringify((() => {" + scenario + "})()));")
    r = subprocess.run(["node", "-e", js], text=True, capture_output=True, timeout=300, check=False,
                       env={"TZ": zone, "PATH": "/usr/bin:/bin:/usr/local/bin"}, input=json.dumps(
                           {"log": (STATIC / "js/radar/log.js").read_text("utf-8"), **data}))
    assert r.returncode == 0 and not r.stderr, r.stderr[-1500:]
    return json.loads(r.stdout)


# --------------------------------------------------------------------------- times, letters, the strip
def test_how_long_something_was_is_told_in_words():
    seconds = [0, 1, 89, 90, 3599, 3600, 5400, 86400, 2 * DAY, 7 * DAY, -5]
    assert alone("return D.all.map(L.lasted);", all=seconds) == [
        "0 s", "1 s", "89 s", "2 min", "1 h", "1 h", "1 h 30 min", "24 h", "2 days", "7 days", "0 s"]


def test_a_strip_has_round_times_also_on_the_day_when_the_clock_is_put_forward():
    out = alone("""
      const a = Date.UTC(2027, 2, 27, 23) / 1000;              // the night of 28 March: 2 o'clock is left out
      return [L.ticks(a, a + 21600, 600), L.ticks(a, a + 604800, 600), L.ticks(a, a + 600, 600)].map(all => all.map(t => t.words));""",
                zone="Europe/Berlin")
    assert out[0] == ["28 Mar", "01:00", "03:00", "04:00", "05:00", "06:00"] or \
        out[0][:2] == ["28 Mar", "01:00"] and all(re.fullmatch(r"0\d:00", w) for w in out[0][1:])
    assert out[1] == ["28 Mar", "29 Mar", "30 Mar", "31 Mar", "1 Apr", "2 Apr", "3 Apr", "4 Apr"][:len(out[1])]
    assert len(out[1]) >= 7 and all(re.fullmatch(r"\d\d:\d\d|28 Mar", w) for w in out[2])


def test_nothing_noted_never_looks_like_still():
    out = alone("""
      const g = new Proxy({}, { get: (me, k) => k in me ? me[k] : k === "measureText" ? () => ({ width: 9 })
        : k === "fillRect" ? (...r) => fills.push([me.fillStyle, ...r]) : () => {}, set: (me, k, v) => (me[k] = v, true) });
      return ["-", "p", "s", "a", "i", "I"].map(c => { fills.length = 0;
        L.paint({ g, W: 100, H: 80 }, 0, 100, { from: 0, to: 100, slots: c.repeat(10) });
        return [...new Set(fills.slice(1).map(x => x[0] + " " + Math.round(x[4])))]; });""")
    gap, paused, still, little, all_, much = out
    assert gap == [], "only the grey ground"
    assert len({json.dumps(x) for x in out}) == 6
    assert "back 60" in still and still[1].endswith(" 4") and little[1].startswith("moves")
    assert int(little[1].split()[1]) < int(all_[1].split()[1]) and much[1].startswith("much")


def test_a_damaged_answer_is_no_answer_and_a_damaged_second_is_nothing_noted():
    out = alone("""
      const ok = { from: 0, to: 100, slots: "ss-aP" };
      return [[null, 7, [], {}, { ...ok, slots: 7 }, { ...ok, slots: "" }, { ...ok, to: 0 }, { ...ok, from: "0" }].map(L.checked),
        L.checked({ ...ok, events: [null, 7, {}, { at: 1 }, { at: 5, lasts: -3, lines: [7, "lamp", null], much: "yes" }, { at: 9, lasts: 2 }] }).events,
        L.measured({ from: 0, to: 100, slots: "ss-ap" }), [-1, 0, 45, 99, 100].map(at => L.letter({ from: 0, to: 100, slots: "ss-ap" }, at)),
        [null, 7, "s", [], [null, 7, 7, 7, 7], ["m", "0z*zz", [[1]], "walk", ["a"]]].map(r => L.row(r, ["a", "b", "c"]))];""")
    assert out[0] == [None] * 8
    assert [e["at"] for e in out[1]] == [9, 5] and out[1][1]["lasts"] == 1
    assert out[1][1]["lines"] == ["lamp"] and out[1][1]["much"] is False
    assert out[2] == 60 and out[3] == ["-", "s", "-", "p", "-"]
    assert [r["s"] for r in out[4]] == ["-"] * 5 + ["m"]
    assert out[4][5]["v"] == {"a": 0, "b": 1} and out[4][5]["still"] is True


# --------------------------------------------------------------------------- how far to look back
def test_a_longer_look_back_is_asked_of_the_box_and_told_in_words(page):
    out = page("""
      const el = open(D.view), out = [pressed(el, "ranges"), seen_(el, "time"), seen_(el, "log")];
      answers.events = [event(500), event(9000)]; await box(); asked = []; last = 0;
      press(el, '[data-range="86400"]'); await box();
      out.push(verbs(), asked.at(-1)[0], pressed(el, "ranges"), seen_(el, "time"), seen_(el, "log"), mo(el, "log").attrs["aria-label"], mo(el, "later").disabled);
      press(el, '[data-mo="earlier"]'); await box(); out.push(asked.at(-1)[0], mo(el, "later").disabled);
      press(el, '[data-mo="later"]'); await box(); out.push(mo(el, "later").disabled);
      press(el, '[data-range="600"]'); out.push(pressed(el, "ranges"), seen_(el, "time"), seen_(el, "log"));
      return out;""")
    assert out[:3] == ["10 min", True, False]
    assert out[3] == ["record_flush {}", "log"], "what is still in memory is written first"
    q = {k: int(v[0]) for k, v in parse_qs(urlparse(out[4]).query).items()}
    assert q["to"] - q["from"] == DAY and NOW <= q["to"] < NOW + 200 and q["slots"] == 480
    assert out[5:8] == ["24 h", False, True] and "2 movements, measured for 24 h" in out[8] and out[9]
    back = {k: int(v[0]) for k, v in parse_qs(urlparse(out[10]).query).items()}
    assert back["to"] - back["from"] == DAY and q["to"] - back["to"] == pytest.approx(DAY, abs=200)
    assert out[11:] == [False, True, "10 min", True, False]


def test_while_the_radar_is_off_the_last_day_stands_there(page):
    out = page("""
      const el = open(D.view); await box();
      return [pressed(el, "ranges"), el.querySelector('[data-range="600"]').disabled, seen_(el, "log"), seen_(el, "events"), verbs(), seen_(el, "next"), seen_(el, "next-off")];""",
               view=OFF)
    assert out[:4] == ["24 h", True, True, True]
    assert set(out[4]) == {"log"}, "there is nothing in memory that could be written first"


def test_where_nothing_was_ever_noted_there_is_no_strip(page):
    out = page("""
      const el = open(D.view); await box();
      return ["past", "what", "records", "saved-none", "kept-lane"].map(n => seen_(el, n)).concat(asked.length, mo(el, "saved-none").textContent);""",
               view={**OFF, "records": kept(since=None)})
    assert out[:-1] == [False, False, True, True, True, 0]
    assert "Save a time span" not in out[-1], "that button is not there yet"


def test_a_box_that_does_not_answer_is_said_and_asked_again_after_a_minute(page):
    out = page("""
      const el = open(D.view); answers.status = 500; press(el, '[data-range="21600"]'); await box();
      const out = [mo(el, "log-say").textContent, asked.length]; pass(30); await box(); out.push(asked.length);
      answers.status = 200; answers.letters = "-"; pass(40); await box(); out.push(mo(el, "log-say").textContent);
      answers.letters = "s"; pass(70); await box(); out.push(mo(el, "log-say").textContent, seen_(el, "log-say")); return out;""")
    assert out[0].startswith("The box did not answer") and out[1] == out[2]
    assert out[3:] == ["Nothing was noted in this time.", "", False]


def test_only_the_newest_answer_counts(page):
    out = page("""
      const el = open(D.view); await box();
      press(el, '[data-range="21600"]'); await settle(); reply({ ok: true, words: "", data: {} }); await settle(); const old = reply;
      press(el, '[data-range="3600"]'); await settle(); reply({ ok: true, words: "", data: {} }); await settle();
      const a = { from: D.NOW - 3600, to: D.NOW, slots: "s".repeat(360), events: [event(60)], since: 0, until: D.NOW };
      reply(a); await settle(); const now = mo(el, "log").attrs["aria-label"];
      old({ ...a, events: [event(60), event(90)] }); await settle(); return [now, mo(el, "log").attrs["aria-label"]];""")
    assert out[0] == out[1] and "1 movement," in out[0]


# --------------------------------------------------------------------------- choosing and saving
def test_the_last_hour_is_saved_with_a_name(page):
    out = page("""
      const el = open(D.view); await box(); press(el, '[data-mo="save-open"]'); const out = [pressed(el, "lasts"), seen_(el, "save"), seen_(el, "mark-from")];
      answers.events = [event(500)]; press(el, '[data-last="3600"]'); timers(); await box();
      out.push(pressed(el, "lasts"), mo(el, "span-long").textContent, mo(el, "span-when").textContent, mo(el, "span-say").textContent, mo(el, "span-from").value, mo(el, "span-to").value);
      mo(el, "save-name").value = "  Kitchen "; asked = []; last = 0; answers.data = { id: D.id };
      mo(el, "save").send("submit", { preventDefault() {} }); await box(); out.push(verbs()[0], seen_(el, "save"), mo(el, "done-words").textContent, seen_(el, "done-go"));
      say({ ...D.view, records: { ...D.view.records, saved: [D.saved] } }); out.push(mo(el, "done-words").textContent, mo(el, "done-go").href);
      return out;""", id=record()["id"], saved=record())
    assert out[:3] == ["Last 10 min", True, True]
    assert out[3:7] == ["Last hour", "1 h", "07:00 to 08:00", "1 movement, measured for 1 h"]
    assert out[7:9] == ["2027-01-15T07:00", "2027-01-15T08:00"]
    verb, args = out[9].split(" ", 1)
    assert verb == "record_save" and json.loads(args) == {"from": NOW - 3600, "to": NOW, "name": "Kitchen"}
    assert out[10:] == [False, "It is being saved.", False, "It is saved.", f"/radar/record/{record()['id']}"]


def test_a_refused_save_says_why_and_keeps_what_was_chosen(page):
    out = page("""
      const el = open(D.view); await box(); press(el, '[data-mo="save-open"]'); mo(el, "save-name").value = "Kitchen";
      answers.ok = false; answers.words = "Nothing was measured in that time."; asked = []; last = 0;
      mo(el, "save").send("submit", { preventDefault() {} }); await box();
      return [seen_(el, "save"), mo(el, "span-say").textContent, mo(el, "save-name").value, mo(el, "save-go").disabled];""")
    assert out == [True, "Nothing was measured in that time.", "Kitchen", False]


def test_two_typed_times_are_checked_before_they_count(page):
    out = page("""
      const el = open(D.view); await box(); press(el, '[data-mo="save-open"]');
      const type = (a, b) => { mo(el, "span-from").value = a; mo(el, "span-to").value = b; mo(el, "span-from").send("change");
        return [mo(el, "span-say").textContent, mo(el, "span-long").textContent, mo(el, "save-go").disabled]; };
      const out = [type("", "2027-01-15T07:00"), type("2027-01-15T07:00", "2027-01-15T06:00"), type("2027-01-16T07:00", "2027-01-16T08:00"), type("2027-01-15T05:00", "2027-01-15T06:30")];
      out.push(pressed(el, "ranges")); type("2027-01-11T05:00", "2027-01-14T05:00"); out.push(mo(el, "span-long").textContent); timers(); await box(); out.push(mo(el, "span-say").textContent); return out;""")
    assert out[0] == ["Type a day and a time in both fields.", "", True]
    assert out[1] == ["The end must come after the beginning.", "", True]
    assert out[2] == ["That time has not come yet.", "", True]
    assert out[3][1:] == ["1 h 30 min", False] and out[4] == "6 h", "the strip shows what was typed"
    assert out[5] == "24 h" and "24 hours at most" in out[6]


DRAG = """
  const el = open(D.view); await box(); press(el, '[data-range="3600"]'); await box(); const mark = mo(el, "mark");
  const at = (what, x, more = {}) => mark.send(what, { target: mark, pointerId: 1, button: 0, clientX: x, pointerType: "mouse", ...more });
  const span = () => ["span-long", "span-when"].map(n => mo(el, n).textContent);
"""


def test_a_span_is_dragged_over_the_strip_and_its_ends_can_be_moved(page):
    out = page(DRAG + """
      at("pointerdown", 250); at("pointermove", 253); const out = [seen_(el, "save")];
      at("pointermove", 500); at("pointerup", 500); out.push(seen_(el, "save"), span(), [mo(el, "mark-in").style.left, mo(el, "mark-in").style.right]);
      at("pointerdown", 500, { target: mo(el, "mark-to") }); at("pointermove", 750); at("pointerup", 750); out.push(span());
      at("pointerdown", 750, { target: mo(el, "mark-to") }); at("pointermove", 0); at("pointerup", 0); out.push(span());        // over the other end
      mo(el, "mark-from").send("keydown", { key: "PageUp", target: mo(el, "mark-from"), preventDefault() {} }); out.push(span());
      return out;""")
    assert out[0] is False, "a hand that trembles chooses nothing"
    assert out[1] is True and out[2] == ["15 min", "07:15:00 to 07:30:00"] and out[3] == ["25.00%", "50.00%"]
    assert out[4] == ["30 min", "07:15:00 to 07:45:00"] and out[5] == ["15 min", "07:00:00 to 07:15:00"]
    assert out[6][1].startswith("07:01:40") or out[6][1].startswith("06:58:20")


def test_a_finger_that_moves_the_page_chooses_nothing_and_a_tap_takes_the_movement(page):
    out = page(DRAG + """
      answers.events = [event(1800, 60)]; press(el, '[data-range="3600"]'); await box(); const finger = { pointerType: "touch" };
      at("pointerdown", 300, finger); at("pointermove", 304, finger); at("pointercancel", 304, finger); const out = [seen_(el, "save")];
      at("pointerdown", 100, finger); at("pointerup", 100, finger); out.push(seen_(el, "save"), mo(el, "log-read").textContent);
      at("pointerdown", 505, finger); at("pointerup", 505, finger); out.push(seen_(el, "save"), span(), mo(el, "log-read").textContent);
      return out;""")
    assert out[:2] == [False, False] and out[2].endswith(": quiet")
    assert out[3] is True and out[4] == ["3 min", "07:29:00 to 07:32:00"], "a minute before and after"
    assert out[5] == "07:30:00, 60 s, walking, near the line to lamp"


def test_from_now_on_is_a_plan_with_an_end_that_can_be_stopped(page):
    out = page("""
      const el = open(D.view); await box(); press(el, '[data-mo="save-open"]'); mo(el, "save-name").value = "Test"; asked = []; last = 0;
      press(el, '[data-next="1800"]'); await box(); const out = [verbs(), seen_(el, "save"), seen_(el, "plan")];
      say({ ...D.view, records: { ...D.view.records, plan: { from: D.NOW, to: D.NOW + 1800, name: "Test" } } }); out.push(mo(el, "plan-words").textContent, seen_(el, "plan"));
      pass(600); out.push(mo(el, "plan-words").textContent); asked = []; last = 0; answers.data = { id: "x" };
      press(el, '[data-mo="plan-save"]'); await box(); press(el, '[data-mo="plan-drop"]'); await box(); out.push(verbs().filter(v => v.startsWith("record_cancel")));
      say(D.view); out.push(seen_(el, "plan")); return out;""")
    assert out[0] == ['record_plan {"seconds":1800,"name":"Test"}'] and out[1:3] == [False, False]
    assert out[3] == '"Test" is being saved until 08:30, 30 min more.' and out[4] is True
    assert "20 min more" in out[5] and out[6] == ['record_cancel {"save":true}', "record_cancel {}"]
    assert out[7] is False


# --------------------------------------------------------------------------- what happened
def test_what_happened_goes_on_from_memory_to_the_card_and_nothing_stands_there_twice(page):
    out = page("""
      const el = open(D.view); await box(); const own = [{ ...event(300), lines: ["d1"] }, { ...event(4000), lines: ["n1", "d1"], much: true }];
      el.dispatchEvent(new CustomEvent("happened", { detail: own }));
      const lines = () => mo(el, "events").children.map(li => li.children.map(n => n.textContent).join("|") || li.textContent);
      const out = [lines(), mo(el, "events-earlier").textContent]; asked = []; last = 0;
      answers.events = [event(302), event(4001), event(5000), event(40000)]; press(el, '[data-mo="events-earlier"]'); await box();
      out.push(verbs(), lines(), mo(el, "events-earlier").textContent);
      asked = []; last = 0; mo(el, "events").querySelectorAll("button").at(-1).click(); await box(); out.push(verbs());
      press(el, '[data-mo="events-earlier"]'); await box(); out.push(seen_(el, "events-earlier")); return out;""",
               view=running("still", records=kept(saved=[record(ago=5100, long=300)]), map={"points": POINTS}))
    assert out[0] == ["07:55:0030 s, walking, near the line to lamp|Save", "06:53:2030 s, walking, near the line to lamp|Save"]
    assert out[1] == "Earlier: last 24 hours" and out[2] == ["record_flush {}", "log"]
    assert [w[:8] for w in out[3]] == ["07:55:00", "06:53:20", "06:36:40", "14 Jan", "20:53:20"]
    assert out[3][2].endswith("|Watch"), "that one stands in a saved record"
    assert out[4] == "Earlier: last 7 days"
    verb, args = out[5][0].split(" ", 1)
    assert verb == "record_save" and json.loads(args) == {"from": NOW - 40060, "to": NOW - 39910, "name": ""}
    assert out[6] is False


def test_a_movement_goes_on_only_while_something_moves(page):
    out = page("""
      const el = open(D.moving), lines = () => mo(el, "events").children.map(li => li.textContent);
      el.dispatchEvent(new CustomEvent("happened", { detail: [{ ...event(20), on: true }] }));
      say(D.moving); const out = [lines()]; say(D.still); out.push(lines()); return out;""",
               moving=running("moving", records=kept()), still=running("still", records=kept()))
    assert "goes on" in out[0][0] and "goes on" not in out[1][0] and "30 s" in out[1][0]


def test_the_empty_list_says_for_how_long_it_is_empty(page):
    out = page("""
      const el = open(D.view), out = [mo(el, "events-none").textContent]; await box(); out.push(mo(el, "events-none").textContent);
      press(el, '[data-mo="events-earlier"]'); await box(); out.push(mo(el, "events-none").textContent, seen_(el, "events-none")); return out;""", view=OFF)
    assert out[1:] == ["No movement was noted in the last 24 hours.", "No movement was noted in the last 7 days.", True]


# --------------------------------------------------------------------------- the saved records
def test_a_saved_record_is_told_and_can_be_watched_and_downloaded(page):
    saved = [record(), record(2, "", 27 * 3600, 640, events=1, measured=500), record(3, EVIL)]
    out = page("""
      const el = open(D.view); await box();
      return mo(el, "saved-list").children.map(li => [li.children[0].textContent, li.querySelectorAll("a").map(a => a.href), li.textContent, li.querySelectorAll("img").length]);""",
               view={**OFF, "records": kept(saved=saved)})
    assert out[0][0] == "Kitchen06:00 to 07:001 h, 7 movements, measured all the time"
    assert out[1][0] == "14 Jan, 05:00 to 05:1011 min, 1 movement, measured 78 % of the time"
    home = f"/radar/record/{saved[0]['id']}"
    assert out[0][1] == [home, f"{home}/events.csv", f"{home}/seconds.csv", f"{home}/record.json"]
    assert EVIL in out[2][2] and out[2][3] == 0


def test_deleting_and_forgetting_ask_once_more_and_calm_down_again(page):
    out = page("""
      const el = open(D.view); await box(); mo(el, "kept-lane").open = true; asked = []; last = 0; const out = [];
      const bin = () => mo(el, "saved-list").querySelectorAll("button").find(b => /elete/.test(b.textContent));
      bin().click(); out.push(bin().textContent, asked.length); timers(); out.push(bin().textContent);
      bin().click(); bin().click(); await box(); out.push(verbs());
      asked = []; last = 0; press(el, '[data-mo="kept-forget"]'); out.push(mo(el, "kept-forget").textContent, asked.length); press(el, '[data-mo="kept-forget"]'); await box(); out.push(verbs());
      return out;""", view={**OFF, "records": kept(saved=[record()])})
    assert out[:3] == ["Really delete it?", 0, "Delete"]
    assert out[3] == [f'record_delete {{"id":"{record()["id"]}"}}']
    assert out[4:] == ["Really delete all of it?", 0, ["record_forget {}"]]


def test_a_record_gets_another_name_and_the_list_does_not_move_while_somebody_types(page):
    other = {**OFF, "records": kept(saved=[record(), record(2, "Second")])}
    out = page("""
      const el = open(D.view); await box(); const saved = mo(el, "saved-list"); saved.querySelectorAll("button").find(b => b.textContent === "Rename").click();
      const field = saved.querySelector("input"), out = [field.value]; field.value = " Hall "; say(D.other); out.push(saved.querySelector("input") === field);
      asked = []; last = 0; saved.querySelector("form").send("submit", { preventDefault() {} }); await box(); out.push(verbs(), saved.querySelectorAll("input").length, saved.children.length); return out;""",
               view={**OFF, "records": kept(saved=[record()])}, other=other)
    assert out == ["Kitchen", True, [f'record_rename {{"id":"{record()["id"]}","name":"Hall"}}'], 0, 2]


def test_keeping_less_asks_first_and_keeping_more_does_not(page):
    out = page("""
      const el = open(D.view); await box(); asked = []; last = 0; const say_ = () => [pressed(el, "keep-days"), mo(el, "keep-sure").hidden, mo(el, "keep-words").textContent];
      const out = [[mo(el, "kept-now").textContent, mo(el, "kept-room").textContent, mo(el, "note-kept").textContent]];
      for (const d of [1, 0]) { press(el, `[data-days="${d}"]`); out.push(say_()); } out.push(asked.length);
      press(el, '[data-mo="keep-no"]'); out.push(mo(el, "keep-sure").hidden); press(el, '[data-days="1"]'); press(el, '[data-mo="keep-go"]'); await box(); out.push(verbs());
      asked = []; last = 0; press(el, '[data-days="30"]'); await box(); out.push(verbs());
      say({ ...D.view, records: { ...D.view.records, days: 0, since: null, busy: true, failed: "The card is full." } });
      out.push(["kept-now", "kept-room", "note-kept", "saved-failed"].map(n => mo(el, n).textContent), seen_(el, "saved-busy"), seen_(el, "kept-forget")); return out;""", view=OFF)
    assert out[0][0] == "The last 7 days, 5.3 MB now" and "10 Jan" in out[0][1] and "for 7 days" in out[0][2]
    assert out[1] == ["7 days", False, "Keep only 1 day? Everything older will be deleted."]
    assert out[2][2].startswith("Keep nothing?") and out[3] == 0 and out[4] is True
    assert out[5] == ['record_keep {"days":1}'] and out[6] == ['record_keep {"days":30}']
    assert out[7][:2] == ["Nothing", "Nothing has been noted yet."] and "only in memory" in out[7][2]
    assert out[7][3] == "The card is full." and out[8:] == [True, False]


def test_two_sentences_of_the_box_stand_there_from_the_first_moment(section, page):  # noqa: F811
    view = running("still", records=kept(), kept={"say": "It knows this place."}, falls={"say": "The board restarted twice."})
    part = section(view)[0]
    assert [text(next(find(part, mo=n))) for n in ("kept", "falls")] == ["It knows this place.", "The board restarted twice."]
    assert page("const el = open(D.view); return [mo(el, 'kept').textContent, mo(el, 'falls').hidden];",
                view={**view, "falls": {"say": ""}}) == ["It knows this place.", True]


ODD = [None, 7, [], {}, {"days": "7", "since": "x", "saved": 7, "plan": 7}, {"since": NOW - 9, "saved": [None, 7, {}, {"id": 7}, {"id": "a"}], "plan": {"to": "x"}},
       {"days": 3, "since": NOW - 9, "bytes": "x", "saved": [{"id": "a", "name": 7, "from": None, "to": {}, "events": EVIL}], "failed": {}}]


def test_no_two_things_on_a_page_have_the_same_name():
    """The scripts find everything by its name: with one name for two buttons,
    "Forget all examples" would also have deleted all notes."""
    for name in ("radar.html", "radar_record.html"):
        names = re.findall(r'data-mo="([\w-]+)"', (STATIC.parent / "templates" / name).read_text("utf-8"))
        assert names and not {n for n in names if names.count(n) > 1}, name


def test_odd_and_hostile_values_do_not_stop_the_page(page):
    out = page("""
      const out = []; for (const now of ["still", "off"]) for (const records of D.odd) {
        const el = open({ ...D.view, now, records, kept: records, falls: 7 }); await box(); timers(); pass(3); out.push([el.children.filter(n => n.tag !== "script").map(n => n.textContent).join(" "), el.querySelectorAll("img").length]); }
      const el = open(D.view); await box(); answers.events = [null, 7, { at: D.NOW - 90, lasts: 5, lines: [D.evil + "$&", 7], speed: "toString" }]; press(el, '[data-range="3600"]'); await box();
      press(el, '[data-mo="events-earlier"]'); await box(); out.push([mo(el, "events").textContent, el.querySelectorAll("img").length]); return out;""", odd=ODD, evil=EVIL)
    assert not [w for w, n in out if n or re.search(r"undefined|NaN|\[object|function", w)]
    assert EVIL + "$&" in out[-1][0]


# --------------------------------------------------------------------------- while the board restarts
def test_while_the_board_restarts_the_last_picture_stays_dimmed(page):
    paused = {**running("paused"), "headline": "The board restarted", "why": "It goes on by itself."}
    out = page("""
      Object.assign(globalThis.performance.constructor.prototype, {}); let ms = 1000; const frames = [];
      Object.defineProperty(globalThis, "performance", { configurable: true, value: { now: () => ms } });
      phone = { devicePixelRatio: 1, matchMedia: () => ({ matches: true }), requestAnimationFrame: fn => frames.push(fn) };
      const g = new Proxy({}, { get: (me, k) => k in me ? me[k] : k === "measureText" ? () => ({ width: 9 }) : /Gradient$/.test(k) ? () => ({ addColorStop() {} }) : () => {}, set: (me, k, v) => (me[k] = v, true) });
      Node.prototype.getContext = () => g; for (const k of ["clientWidth", "clientHeight"]) Object.defineProperty(Node.prototype, k, { configurable: true, get: () => 600, set() {} });
      const run = n => { for (; n > 0; n--) { ms += 33; frames.splice(0).forEach(fn => fn(ms)); } };
      const el = load(D.page), rows = { n: 9, ms: 250, rows: [[.9, .9, .9, .9]] }; say(D.view); pulse({ now: "still", waves: rows }); run(30);
      const points = window.RadarNow.scene.points.length, look = () => [mo(el, "stage").className.includes("is-old"), mo(el, "chip").textContent, mo(el, "word").textContent, window.RadarNow.scene.points.length];
      const out = [look()]; say(D.paused); pulse({ now: "paused" }); run(90); out.push(look(), frames.length);
      say({ ...D.paused, headline: "Paused by a scan" }); pulse({ now: "paused" }); out.push(look()[1]);
      say(D.view); pulse({ now: "still", waves: rows }); run(3); out.push(look()); return out;""", view=running("still"), paused=paused)
    now, still, drawing, scan, again = out
    assert now[0] is False and now[3] >= 3
    assert still == [True, "Back in a few seconds", "Paused", now[3]], "the devices stay where they were"
    assert drawing == 0, "a picture that stands still is not drawn again and again"
    assert scan != "Back in a few seconds" and again == now
