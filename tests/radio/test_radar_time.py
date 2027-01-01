# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Looking back on the page Radar (dashboard/static/js/radar/time.js), run in node beside a page that only
remembers: its seconds, the moment that is shown, and what happens when the devices stand elsewhere."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

JS = Path(__file__).resolve().parents[2] / "dashboard" / "static" / "js" / "radar"
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

PAGE = r"""
let now = 1.8e12, second = null, part = null, answer = null, asked = 0;
const nothing = () => {}, el = name => ({ name, dataset: { mo: name }, hidden: false, children: [], clientWidth: 0, textContent: "",
  classList: { toggle: nothing }, addEventListener(what, f) { this["on" + what] = f; }, setAttribute(k, v) { this[k] = v; }, getAttribute(k) { return this[k]; },
  getBoundingClientRect: () => ({ left: 0, width: 600 }), setPointerCapture: nothing, dispatchEvent: nothing, appendChild: nothing, getContext: () => ({}) });
const f = {}, section = el("section"); section.querySelectorAll = () => ["time", "play", "now", "then", "then-word", "then-when", "then-lines", "tile", "top", "past", "what", "events", "events-none"].map(n => f[n] = el(n));
const window = { requestAnimationFrame: nothing, RadarDraw: { LIMIT: 1 / 3, still: () => true }, Radio: {
  each: (a, g) => Array.from(a).forEach(g), text: (e, t) => { e.textContent = t; }, clear: nothing, make: () => el("made"), part: (_, p) => { part = p; },
  ask: (_, verb, args) => ({ then: g => { if (!args.events) { asked += 1; if (answer) g({ ok: true, data: answer }); } } }) } };
const scene = { all: [{ key: "a", at: 0, on: true, name: "Lamp" }], fogs(c) { this.now = c; } }; window.RadarNow = { scene, wake: nothing };
const words = { speed: {}, past: { live: "now", ago: "ago", at: "{t}", quiet: "Quiet", moved: "Movement", unknown: "Not known", paused: "Paused", kept: "", trembled: "{to}" } };
class Clock extends Date { constructor(...a) { super(...(a.length ? a : [now])); } static now() { return now; } }
const start = () => { D.forEach(src => new Function("window", "document", "Date", "setInterval", src)(window, { hidden: false }, Clock, g => { second = g; }));
  const all = section.querySelectorAll(); section.querySelectorAll = () => all; f.top.dataset.words = JSON.stringify(words); part.init(section); };
const view = n => part.view({ now: "still", map: { points: [], n } }), pulse = x => part.pulse({ now: "still", waves: { rows: [[x]] } });
const tick = (ms, x = 0) => { now += ms; pulse(x); second(); };
const box = (rows, clouds = []) => ({ keys: ["a"], rows: Array.from({ length: rows }, (_, i) => ["m", i % 2 ? "z" : "0", clouds]), events: [] });
const look = ago => f.time.onpointerdown({ pointerId: 1, clientX: 600 - ago }), when = () => f["then-when"].textContent.slice(0, 8);
"""


def told(scenario: str):
    js = "const D = JSON.parse(require('fs').readFileSync(0));\n" + PAGE + \
        "console.log(JSON.stringify((() => {" + scenario + "})()));"
    r = subprocess.run(["node", "-e", js], input=json.dumps(
        [(JS / name).read_text(encoding="utf-8") for name in ("log.js", "time.js")]),
                       env={"TZ": "UTC", "PATH": "/usr/bin:/bin:/usr/local/bin"}, text=True,
                       capture_output=True, timeout=300, check=False)
    assert r.returncode == 0 and not r.stderr, r.stderr[-1500:]
    return json.loads(r.stdout)


def test_the_times_stay_right_although_a_browsers_second_is_a_little_too_long():
    """Every hundredth second falls between two looks. Left out, the times were ten minutes later wrong by
    six seconds, and after a day by a quarter of an hour."""
    out = told("""
      answer = box(10); start(); view(0); pulse(0);
      for (let i = 0; i < 1500; i++) tick(1010);
      look(60); return [when(), new Date(now - 60000).toISOString().slice(11, 19), asked];""")
    apart = [sum(int(x) * n for x, n in zip(t.split(":"), (3600, 60, 1))) for t in out[:2]]
    assert abs(apart[0] - apart[1]) <= 1 and out[2] == 1


def test_who_looks_back_keeps_his_moment_when_the_ten_minutes_come_anew():
    out = told("""
      answer = box(600); start(); view(0); pulse(0); for (let i = 0; i < 300; i++) tick(1000);
      look(100); const before = when(); tick(30000); return [before, when(), asked];""")
    assert out[0] == out[1] and out[2] == 2


def test_when_the_devices_stand_elsewhere_the_ten_minutes_come_anew_and_the_picture_shows_now():
    out = told("""
      answer = box(300, [[.5, .5, .1, .1, 0, 1]]); start(); view(0); pulse(0); look(100); const out = [scene.back !== null, asked];
      view(0); out.push(asked); view(1); out.push(scene.back); pulse(0); out.push(asked); return out;""")
    assert out == [True, 1, 1, None, 2]


@pytest.mark.parametrize("named, shows", [("b", "Bedroom, likely."), ("k", "Kitchen, likely."), ("", "Kitchen, likely.")])
def test_a_tap_on_a_movement_shows_it_in_the_room_that_its_row_names(named, shows):
    """Somebody went from the kitchen into the bedroom, and there he stayed. The row says "Bedroom", so the picture must not
    stand still in the kitchen. Without a room it shows the movement two seconds after it began."""
    out = told("""
      const row = n => ["m", "z", [], null, [], [n, -1, -1, -1]]; words.past.likely = "{room}, likely.";
      answer = { keys: ["a"], "in": ["k", "b"], names: { k: "Kitchen", b: "Bedroom" }, events: [], rows: Array.from({ length: 40 }, (_, i) => i < 10 ? ["s", "0"] : row(i < 18 ? 0 : 1)) };
      start(); view(0); pulse(0); window.RadarTime.watch({ at: now / 1000 - 29, lasts: 30, "in": "%s" }); return [f["then-lines"].textContent, scene.back];""" % named)
    assert out[0] == shows and (out[1] >= 18) is (named == "b")
