# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page of a saved record of the radar (dashboard/templates/radar_record.html), from the real
dashboard and with a real record; its scripts run in node on a canvas that only counts."""
from __future__ import annotations

import json
import re
import shutil

import pytest

from core.radio import motion_book as book
from dashboard import radar_record
from tests.dashboard.radio_web import make_web
from tests.radio.radar_noted import NOON, note, points, rows
from tests.radio.test_radar_page import EVIL, STATIC, _Tree, find, in_browser, text

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
ID = "20261229-121000-4f3a"
PAGE = f"/radar/record/{ID}"
A = int(NOON)

# `wait`: frames of 33 ms go by; `box`: the hours that are asked for come, each from D.hours.
PLAYER = r"""
let ms = 1000, frames = [], last = 0, lost = false; clock = 1000 * D.now;
Object.defineProperty(globalThis, "performance", { configurable: true, value: { now: () => ms } });
phone = { devicePixelRatio: 1, matchMedia: () => ({ matches: false }), requestAnimationFrame: fn => frames.push(fn) };
const g = new Proxy({}, { get: (me, k) => k in me ? me[k] : k === "measureText" ? () => ({ width: 9 }) : /Gradient$/.test(k) ? () => ({ addColorStop() {} })
  : (...all) => { if (all.some(x => typeof x === "number" && !isFinite(x))) throw new Error(k + " " + all); }, set: (me, k, v) => (me[k] = v, true) });
Node.prototype.getContext = () => g; Node.prototype.setPointerCapture = () => {}; Node.prototype.getBoundingClientRect = () => ({ left: 0, width: 600, top: 0, height: 80 });
for (const k of ["clientWidth", "clientHeight"]) Object.defineProperty(Node.prototype, k, { configurable: true, get: () => 600 });
load(D.page); const el = document.getElementById("replay");
const timers = () => { const all = later; later = []; all.forEach(fn => fn && fn()); };
const box = async () => { for (let i = 0; i < 9; i++) { await settle(); if (last === asked.length) return; last++; const n = Number(asked[last - 1][0].split("=")[1]) / 3600; if (lost) reply({}, D.status || 500); else reply(D.hours[n]); } };
const wait = async seconds => { for (let t = 0; t < 1000 * seconds; t += 33) { ms += 33; frames.splice(0).forEach(fn => fn(ms)); if (last < asked.length) await box(); } };
const at = () => Number(mo(el, "tape").attrs["aria-valuenow"]), say = () => ["word", "lines", "clock"].map(n => mo(el, n).textContent), hours = () => asked.map(a => Number(a[0].split("=")[1]) / 3600);
const key = k => mo(el, "tape").send("keydown", { key: k, preventDefault() {} });
const press = name => mo(el, name).click(), pace = n => el.querySelector(`[data-speed="${n}"]`).click();
"""


@pytest.fixture
def web(tmp_path):
    return make_web(tmp_path, {})


@pytest.fixture
def replay(web):
    def run(scenario, seconds, name="Kitchen", events=(), holes=(), scene=None, change=None, **data):
        """``holes``: seconds from .. to of which nothing was noted."""
        begin = 0
        for a, b in (*holes, (len(seconds), None)):
            note(web.config, A + begin, seconds[begin:a], run=f"{begin + 1:06x}", scene=scene, end="" if b else "off",
                 events=[{**e, "at": A + e["at"]} for e in events if begin <= e["at"] < a])
            begin = b
        book.save(web.config, ID, {**book.collect(web.config, A, A + len(seconds)), "name": name, "made": A})
        page = web.get(PAGE)
        assert page.status_code == 200
        hours = [web.get(f"/api/radar/record/{ID}?from={n}").json() for n in range(0, len(seconds), 3600)]
        if change:
            change(hours)
        files = [re.sub(r"^/static/js/|\?.*", "", x) for x in re.findall(r'<script src="([^"]+)"', page.text)
                 if "/radar/" in x or "air_draw" in x]
        return in_browser(PLAYER + scenario, files=files, page=_Tree(page.text).root, hours=hours, now=A + 10**6, **data)
    return run


# --------------------------------------------------------------------------- without a script
def test_the_page_tells_which_record_it_is_and_has_no_button_that_changes_anything(web):
    note(web.config, NOON, rows(120), end="off")
    book.save(web.config, ID, {**book.collect(web.config, NOON, NOON + 120), "name": EVIL[:40], "made": NOON})
    page = web.get(PAGE).text
    [part] = [n for n in _Tree(page).root and find(_Tree(page).root) if n[1].get("id") == "replay"]
    assert "<img src=x" not in page and EVIL[:20] in text(part)
    assert not re.search(r"data-do=|<form|core\.js|/api/radio", page[page.index('id="replay"'):page.index("</section>")])
    links = {n[1]["href"] for n in find(part) if n[0] == "a"}
    assert links == {"/radar", *(f"{PAGE}/{f}" for f in radar_record.TYPES)}
    words = text(part) + next(find(part, mo="top"))[1]["data-words"]
    words = re.sub(r"\{\w+\} %|not a place and not a person", "", words)
    assert not re.search(r"\b(nobody|no one|intruder|person|safe|all clear|score|the Pi)\b|%|!", words, re.I)


def test_a_record_without_a_name_is_called_by_its_time(web):
    note(web.config, NOON, rows(120), end="off")
    book.save(web.config, ID, {**book.collect(web.config, NOON, NOON + 120), "name": "", "made": NOON})
    assert "Saved record" in web.get(PAGE).text


# --------------------------------------------------------------------------- with it
WALK = rows(1200, [(300, 330), (900, 960)])
EVENTS = ({"at": 300, "lasts": 30}, {"at": 900, "lasts": 60, "much": True})


@needs_node
def test_it_begins_shortly_before_the_first_movement_and_plays_at_three_speeds(replay):
    out = replay("""
      const out = [say()[0], mo(el, "play").disabled]; await box(); out.push(at(), say(), mo(el, "about").textContent, mo(el, "play").disabled);
      press("play"); await wait(1); out.push(at(), mo(el, "play").textContent, say().slice(0, 2)); pace(60); await wait(2); out.push(at()); pace(1); await wait(3); out.push(at());
      press("play"); await wait(2); out.push(at(), mo(el, "play").textContent); return out;""", WALK, events=EVENTS)
    assert out[:2] == ["Reading", True] and out[2] == 295 and out[3] == ["Quiet", "", "12:04:55"]
    assert out[4] == "29 Dec, 12:00 to 12:20, 20 min, 2 movements, measured all the time." and out[5] is False
    assert out[6] == pytest.approx(305, abs=1) and out[7] == "Stop"
    assert out[8][0] == "Movement" and out[8][1].startswith("Near the line to ") and out[8][1].endswith(", walking.")
    assert out[9] == pytest.approx(425, abs=3) and out[10] == pytest.approx(out[9] + 3, abs=1)
    assert out[11:] == [out[10], "Play"]


@needs_node
def test_the_picture_is_fed_from_the_record(replay):
    out = replay("""
      await box(); const scene = window.RadarNow.scene, look = () => [scene.points.map(p => p.name).sort(), scene.points.some(p => scene.along(p, 0) > .33)];
      await wait(.2); const out = [look()]; press("play"); await wait(1.5); out.push(look(), scene.back > 305); return out;""", WALK, events=EVENTS)
    assert out[0] == [["Sam's phone", "camera", "lamp", "router"], False] and out[1][1] is True and out[2] is True


@needs_node
def test_a_moment_is_chosen_with_the_mouse_the_finger_the_keys_and_the_list(replay):
    out = replay("""
      await box(); const t = mo(el, "tape"), out = [], send = (what, x, how) => t.send(what, { pointerId: 1, clientX: x, pointerType: how });
      send("pointerdown", 300, "mouse"); out.push(at()); send("pointermove", 450, "mouse"); send("pointerup", 450, "mouse"); send("pointermove", 10, "mouse"); out.push(at());
      send("pointerdown", 100, "touch"); send("pointermove", 103, "touch"); send("pointercancel", 103, "touch"); out.push(at());
      send("pointerdown", 100, "touch"); send("pointerup", 100, "touch"); out.push(at());
      for (const k of ["ArrowRight", "PageUp", "Home", "End"]) { key(k); out.push(at()); }
      mo(el, "events").querySelectorAll("button")[1].click(); out.push(at(), mo(el, "play").textContent, t.attrs["aria-valuetext"]); await wait(1);
      out.push(mo(el, "events").querySelectorAll("button").map(b => b.attrs["aria-current"] || "")); return out;""", WALK, events=EVENTS)
    assert out[:4] == [600, 900, 900, 200], "a finger that moves the page does not count"
    assert out[4:8] == [205, 145, 0, 1199]
    assert out[8:10] == [898, "Stop"] and out[10] == "12:14:58, Quiet" and out[11] == ["", "true"]


@needs_node
def test_a_hole_is_said_the_picture_is_dimmed_and_playing_goes_on_behind_it(replay):
    out = replay("""
      await box(); key("Home"); for (let i = 0; i < 19; i++) key("ArrowRight"); pace(10); press("play"); await wait(.4); const out = [at()]; await wait(.6);
      out.push(say()[0], mo(el, "stage").className.includes("is-old"), at() >= 100 && at() < 104); await wait(1.2); out.push(at() > 400, say()[0], mo(el, "stage").className.includes("is-old"), mo(el, "about").textContent); return out;""",
                 rows(600), holes=[(100, 400)])
    assert out[0] < 100 and out[1:4] == ["Nothing was noted", True, True]
    assert out[4:7] == [True, "Quiet", False] and "no movements" not in out[7] and "measured 50 % of the time" in out[7]


@needs_node
def test_a_long_record_comes_by_the_hour_and_the_next_one_before_it_is_needed(replay):
    out = replay("""
      await box(); const out = [hours()]; for (let i = 0; i < 49; i++) key("PageDown"); await box(); out.push(at(), hours());
      key("PageDown"); key("PageDown"); await box(); out.push(hours()); key("End"); await box(); out.push(hours()); key("Home"); await box(); out.push(say()[0], hours()); return out;""", rows(4 * 3600 - 60))
    assert out[0] == [0] and out[1] == 2940 and out[2] == [0]
    assert out[3] == [0, 1] and out[4] == [0, 1, 3] and out[5] == "Quiet" and out[6] == [0, 1, 3], "what is there is not asked for twice"


@needs_node
def test_a_whole_day_does_not_fill_the_memory(replay):
    out = replay("""
      await box(); for (let n = 1; n < 9; n++) { for (let i = 0; i < 60; i++) key("PageDown"); await box(); } const before = hours().length;
      key("Home"); await box(); return [before, hours().at(-1), say()[0]];""", rows(9 * 3600, lines=2, moves=[]), scene=points(("router", "lamp")))
    assert out == [9, 0, "Quiet"], "the first hour was forgotten, and comes again"


@needs_node
def test_a_room_that_comes_only_in_a_later_hour_has_its_name_too(replay):
    """Each hour brings the names of its own rooms: one that was deleted since, or is of another home, the page knows from nowhere else."""
    def change(hours):
        for hour, id_, name in zip(hours, ("r000001", "r000002"), ("Kitchen", "Attic")):
            part = hour["parts"][0]
            part["in"], part["who"], hour["names"] = [id_], "0" * len(part["rows"]), {id_: name}
            for row in part["rows"]:
                row[0] = "m"
    out = replay("""
      await box(); const out = [say()[1]]; for (let i = 0; i < 60; i++) key("PageDown"); await box(); key("End"); await box(); key("ArrowLeft"); await box(); out.push(say()[1]);
      key("Home"); await box(); out.push(say()[1]); return out;""", rows(2 * 3600 - 60), change=change)
    assert out == ["Kitchen, likely.", "Attic, likely.", "Kitchen, likely."]


@needs_node
def test_a_box_that_does_not_answer_is_asked_again_but_not_at_once(replay):
    out = replay("""
      lost = true; await box(); await wait(1); const out = [say()[0], asked.length, mo(el, "play").disabled]; timers(); await box(); out.push(asked.length);
      lost = false; timers(); await box(); out.push(asked.length, say()[0], mo(el, "play").disabled); return out;""", rows(300))
    assert out == ["The box does not answer", 1, True, 2, 3, "Quiet", False]


@needs_node
def test_a_record_whose_file_is_damaged_says_so_and_asks_no_more(replay):
    out = replay("""
      lost = true; await box(); timers(); await box(); timers(); await box(); return [say()[0], asked.length, mo(el, "play").disabled];""", rows(300), status=404)
    assert out == ["This record cannot be read", 1, True]


@needs_node
def test_hostile_values_stay_texts_and_do_not_stop_it(replay):
    def change(hours):
        first = hours[0]
        first["events"] = [None, 7, {"at": "x"}, {"at": A + 50, "lasts": 9, "lines": [EVIL, None], "speed": "constructor"}]
        first["marks"] = [None, 7, {}, {"what": "hole", "at": "x", "lasts": -5}, {"what": "hole", "at": A - 900, "lasts": 1e12}]
        part = first["parts"][0]
        part["points"] = [None, 7, {}, {**part["points"][1], "name": EVIL, "x": "x", "y": None}, *part["points"][:1]]
        part["rows"][40:46] = [None, 7, "s", [], [None, 5, 5, 5, 5], ["m", "zzzz", [[None, "x"], 7], "constructor", 7]]
        first["parts"] += [None, 7, {"at": "x"}, {"at": A - 100, "rows": [["s", "0"]] * 5000, "keys": 7}]
    out = replay("""
      await box(); const out = []; for (let i = 0; i < 12; i++) { key("ArrowRight"); await wait(.1); out.push(say().join()); } press("play"); await wait(1);
      return [out, mo(el, "events").textContent, el.querySelectorAll("img").length, el.textContent];""", rows(300), change=change)
    assert EVIL in out[1] and out[2] == 0 and not re.search(r"undefined|NaN|\[object|function", " ".join(out[0]) + out[3])


def test_the_page_loads_what_it_names_and_not_the_live_connection(web):
    note(web.config, NOON, rows(120), end="off")
    book.save(web.config, ID, {**book.collect(web.config, NOON, NOON + 120), "name": "", "made": NOON})
    page = web.get(PAGE).text
    files = [x.split("?")[0] for x in re.findall(r'<script src="([^"]+)"', page)]
    assert "/static/js/radio/core.js" not in files and files.index("/static/js/radar/feed.js") < files.index("/static/js/radar/show.js") < files.index("/static/js/radar/player.js")
    assert all((STATIC.parent / f[1:]).is_file() for f in files), json.dumps(files)
