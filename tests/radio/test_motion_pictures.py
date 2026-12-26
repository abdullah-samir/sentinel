# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The pictures of the movement radar (dashboard/static/js/radio/motion_*.js), run in node on a canvas
that only counts: what moves is moved by a measured value, nothing old stays, and no value from the
air stops them."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

JS = Path(__file__).resolve().parents[2] / "dashboard" / "static" / "js" / "radio"
FILES = ("air_draw.js", "motion_draw.js", "motion_scene.js", "motion_sonar.js", "motion_room.js", "motion_waves.js")
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# A canvas of 600 x 600. `count`: how often each call was made since clear(); every number that is
# handed to it has to be finite, as a browser would silently draw nothing.
BROWSER = r"""
let count = {}, less = false, bad = [];
const context = () => new Proxy({}, {
  get(me, name) {
    if (name in me) return me[name];
    if (/^create.*Gradient$/.test(name)) return () => ({ addColorStop() {} });
    if (name === "measureText") return words => ({ width: 6 * String(words).length });
    return (...all) => { count[name] = (count[name] || 0) + 1;
      if (all.some(x => typeof x === "number" && !isFinite(x))) bad.push(name + " " + all); };
  } });
const canvas = () => ({ width: 0, height: 0, style: {}, g: null, getContext() { return this.g = this.g || context(); } });
const window = { devicePixelRatio: 1, matchMedia: () => ({ get matches() { return less; } }), requestAnimationFrame() {} };
const document = { createElement: canvas, hidden: false };
for (const src of D.sources) new Function("window", "document", "performance", src)(window, document, { now: () => 0 });
const M = window.MotionDraw, clear = () => { count = {}; };
const flow = (n, rows, ms = 250) => ({ n, ms, rows });
function place(name, view) {
  const stage = M.stage(canvas()), scene = window.MotionScene(), p = M.pictures[name](stage, scene);
  scene.view(view); stage.fit(600, 600); p.place();
  const me = { stage, scene, p, t: 1000 };
  me.pulse = quick => { scene.pulse(quick, me.t); if (p.pulse) p.pulse(quick, me.t); };
  me.go = (ms = 33) => { me.t += ms; scene.step(me.t); p.draw(me.t); };
  return me;
}
const point = (key, x, y, more = {}) => ({ key, name: key, kind: "fixed", x, y, known: true, ring: 2, used: true, on: true, ...more });
const steady = (n, row) => flow(n, Array.from({ length: 40 }, () => row));
"""
CLOUD = {"x": .4, "y": -.3, "rx": .3, "ry": .15, "turn": .5, "heat": .8}


def drawn(scenario: str, **data):
    sources = [(JS / name).read_text(encoding="utf-8") for name in FILES]
    js = "const D = JSON.parse(require('fs').readFileSync(0));\n" + BROWSER + \
        "console.log(JSON.stringify((() => {" + scenario + "})()));"
    r = subprocess.run(["node", "-e", js], input=json.dumps({"sources": sources, **data}), text=True,
                       capture_output=True, timeout=60, check=False)
    assert r.returncode == 0 and not r.stderr, r.stderr[-1500:]
    return json.loads(r.stdout)


def test_a_calm_line_is_straight_and_a_disturbed_one_is_as_rough_as_it_was_measured():
    out = drawn("""
      return [0, .05, .3, .9, null].map(v => {
        const s = place("sonar", { map: { points: [point("lamp", .8, 0)] } });
        s.pulse({ waves: steady(100, [v]) }); s.go(); clear(); s.go();
        const spots = [0, .25, .5, .75, 1].map(part => Math.abs(s.scene.wave(s.scene.points[0], part, v || 0)));
        return [count.lineTo || 0, Math.max(...spots)]; });""")
    lines, bends = zip(*out)
    assert lines[0] == lines[1] == lines[4] < 6 < 30 < lines[2] == lines[3]
    assert bends[0] == 0 and bends[1] < .06 and bends[3] > bends[2] and max(bends) <= .9


def test_a_line_carries_its_own_last_three_seconds_from_the_box_outwards():
    out = drawn("""
      less = true;                                   // then the newest row is at the edge at once
      const s = place("sonar", { map: { points: [point("lamp", .8, 0)] } });
      const rows = Array.from({ length: 40 }, (_, i) => [i < 6 ? .9 : 0]);          // disturbed for 1.5 s
      s.pulse({ waves: flow(100, rows) }); s.go();
      return [0, .2, .4, .6, .8, 1].map(part => s.scene.along(s.scene.points[0], part));""")
    assert out[0] == out[1] == .9 and out[3] == out[4] == out[5] == 0


def test_the_curves_of_a_turn_have_holes_where_nothing_was_heard_yet():
    out = drawn("""
      const row = Array.from({ length: 36 }, (_, i) => i < 9 ? .5 : null);
      const s = place("sonar", { map: { points: [point("lamp", .5, .5)] } });
      const quick = more => ({ round: { turn: 1, angle: 90, left: 30, seen: { lamp: row }, ...more } });
      s.pulse(quick()); s.go(); clear(); s.go(); const some = count.lineTo;
      s.pulse(quick({ seen: {} })); s.go(); clear(); s.go(); const none = count.lineTo;
      s.pulse(quick({ turn: 2, angle: 90 })); return [some - none, s.scene.round.done];""")
    assert out == [8, .75]


def test_nothing_old_stays_when_the_quick_values_stop():
    out = drawn("""
      return ["sonar", "room"].map(name => {
        const s = place(name, { map: { points: [point("lamp", .5, .5)] }, lines: [{ key: "lamp", share: .9 }] });
        s.pulse({ waves: steady(9, [.9]), clouds: [D.cloud], trail: [[.1, .1, .8, 2]], beam: "lamp" });
        for (let i = 0; i < 30; i++) s.go();
        const before = [s.scene.disturbed().length, s.scene.clouds.length, s.scene.trail.length];
        s.scene.forget(); s.go();
        return [before, [s.scene.disturbed().length, s.scene.clouds.length, s.scene.trail.length]]; });""",
                cloud=CLOUD)
    assert out == [[[1, 1, 1], [0, 0, 0]]] * 2


def test_the_cloud_comes_moves_and_goes_without_a_jump():
    out = drawn("""
      const s = place("sonar", { map: { points: [] } }), c = () => s.scene.clouds.map(c => [c.x, c.heat]), out = [];
      s.go(); s.pulse({ clouds: [D.cloud] }); s.go(); out.push(c()); for (let i = 0; i < 60; i++) s.go(); out.push(c());
      s.pulse({ clouds: [{ ...D.cloud, x: -.4 }] }); s.go(); out.push(c()); for (let i = 0; i < 90; i++) s.go(); out.push(c());
      s.pulse({ clouds: [] }); s.go(); out.push(c()); for (let i = 0; i < 90; i++) s.go(); out.push(c());
      return out;""", cloud=CLOUD)
    [[x0, h0]], [[x1, h1]], [[x2, _]], [[x3, _]], [[_, h4]], gone = out
    assert x0 == .4 and h0 < .15 and abs(h1 - .8) < .01 and x1 == .4
    assert .3 < x2 < .4 and abs(x3 + .4) < .02 and .6 < h4 < .8 and gone == []


def test_who_asked_for_less_motion_sees_everything_at_its_place_at_once():
    out = drawn("""
      less = true; const s = place("sonar", { map: { points: [point("p1", 0, 0, { kind: "phone" })] } });
      s.pulse({ clouds: [D.cloud], moves: [["p1", .5, .5, .2]] }); s.go();
      const p = s.scene.points[0]; return [p.x, p.y, p.doubt, s.scene.clouds[0].heat];""", cloud=CLOUD)
    assert out == [.5, .5, .2, .8]


def test_the_light_turns_only_when_the_box_really_asks_one_after_the_other():
    out = drawn("""
      const around = [0, 45, 90, 135, 180, 225, 270, 315].map(a => point("d" + a, .7 * Math.sin(a * Math.PI / 180), .7 * Math.cos(a * Math.PI / 180)));
      return [[0, 45, 90, 135, 180, 225], [0, 180, 45, 270, 90, 0]].map(order => {
        const s = place("sonar", { map: { points: around } });
        order.forEach(a => { s.pulse({ beam: "d" + a }); for (let i = 0; i < 12; i++) s.go(); });
        const b = s.scene.beam, lit = [b.light > .5, Math.round(b.angle * 180 / Math.PI)];
        for (let i = 0; i < 60; i++) s.go();
        return [...lit, b.light]; });""")
    assert out[0][0] is True and 190 < (out[0][1] + 360) % 360 <= 225 and out[0][2] == 0
    assert out[1][0] is False, "asked in another order, only the devices light up"


def test_a_phone_leaves_its_way_behind_for_ten_seconds():
    out = drawn("""
      const s = place("room", { map: { points: [point("p1", 0, .5, { kind: "phone" })] } }), out = [];
      for (let i = 0; i < 20; i++) { s.pulse({ moves: [["p1", i / 20, .5, .1]] }); for (let k = 0; k < 8; k++) s.go(125); }
      out.push(s.scene.points[0].path.length, s.scene.points[0].walks);
      s.pulse({ moves: [] }); out.push(s.scene.points[0].walks, s.scene.points[0].doubt); return out;""")
    assert 9 <= out[0] <= 11 and out[1:] == [True, False, 0]


def test_a_phone_whose_direction_is_not_known_keeps_its_place_and_gets_a_ring_round_the_box():
    out = drawn("""
      const s = place("sonar", { map: { points: [point("p1", 0, 0, { kind: "phone", known: false })] } });
      s.pulse({ moves: [["p1", 0, 0, .66]] }); for (let i = 0; i < 30; i++) s.go();
      const p = s.scene.points[0]; return [Math.round(100 * Math.hypot(p.x, p.y)), p.anywhere, p.doubt];""")
    assert out == [64, True, .66]


def test_a_finger_finds_the_device_and_a_place_on_the_disc_is_the_right_place():
    out = drawn("""
      const s = place("sonar", { map: { points: [point("a", .5, .5), point("b", -.5, .1)] } }); s.go();
      const to = (x, y) => [300 + 288 * x, 300 - 288 * y], out = [];
      for (const [x, y] of [[.5, .5], [-.47, .08], [0, -.8]]) { const p = s.p.at(...to(x, y)); out.push(p && p.key); }
      return out.concat([s.p.back(...to(.3, -.2)), s.p.back(...to(3, 0))].map(a => a.map(v => Math.round(100 * v) / 100)));""")
    assert out == ["a", "b", None, [.3, -.2], [1, 0]]


def test_the_room_can_be_turned_and_the_devices_turn_with_it():
    out = drawn("""
      const s = place("room", { map: { points: [point("a", .6, .6)] } }), spot = () => s.scene.points[0].spot.slice(0, 2); s.go();
      const before = spot(); s.p.turn(200, 0); s.go(); const after = spot();
      return [before, after, s.p.at(...after).key, s.p.at(before[0], before[1])];""")
    assert abs(out[0][0] - out[1][0]) > 60 and out[2] == "a" and out[3] is None


def test_every_row_of_the_waves_is_painted_once():
    """However often the picture is drawn. A row like those before is one stroke; where it differs from
    them it is brighter, so it has more."""
    out = drawn("""
      const row = "Uz".repeat(26), s = place("waves", { map: { points: [] } }), out = [], rows = Array.from({ length: 200 }, () => row);
      s.pulse({ shape: flow(500, rows, 100) }); s.go(); out.push(count.stroke); clear();
      for (let i = 0; i < 5; i++) s.go(); out.push(count.stroke || 0); clear();
      s.pulse({ shape: flow(503, rows, 100) }); s.go(); out.push(count.stroke); clear();
      s.pulse({ shape: flow(504, ["", ...rows], 100) }); s.go(); out.push(count.stroke || 0);           // nothing came: a gap
      clear(); s.pulse({ shape: flow(505, ["Uz".repeat(12) + "zU" + "Uz".repeat(13), ...rows], 100) }); s.go(); out.push(count.stroke);
      return out;""")
    assert 60 < out[0] < 120 and out[1:] == [0, 3, 0, 3]


def test_without_shapes_the_lanes_show_the_shares_of_all_lines():
    out = drawn("""
      const s = place("waves", { map: { points: [point("a", .5, .5), point("off", .1, .5, { on: false }), point("b", -.5, .1)] } });
      s.pulse({ waves: steady(50, [.9, .5, .1]) }); s.go(); clear();
      s.pulse({ waves: steady(52, [.9, .5, null]) }); s.go();
      return [count.fill, s.p.at(100).key, s.p.at(500).key];""")
    assert out == [4, "a", "b"], "two rows of one lane, two layers each: the other was not measured"


VIEWS = [None, {}, {"map": 5}, {"map": {"points": "x"}}, {"map": {"points": [None, 3, {}, {"key": None, "x": "a", "ring": 77}]}},
         {"map": {"points": [{"key": "a", "x": 1e300, "y": -1e300, "name": "<img>" * 40, "kind": "ufo"}]}, "lines": [None, {}, {"key": "a", "share": "x"}]}]
PULSES = [None, {}, {"waves": 5, "clouds": "x", "trail": 7, "moves": 3, "shape": [], "beam": {}},
          {"waves": {"n": 5, "ms": 250, "rows": [None, "x", [None, "a", 1e308, -5]]}, "clouds": [None, {}, {"x": 1}, {**CLOUD, "rx": 1e300, "ry": 0, "heat": 99}]},
          {"trail": [None, [], [1, 2], ["a", 1, 1, 1], [9, 9, 9, -5]], "moves": [None, ["a"], ["a", 1e300, 0, 1e300], ["zz", 0, 0, 0]], "beam": "a"},
          {"shape": {"n": 7, "ms": 100, "rows": [None, "", "?" * 52, "z" * 400, 5]}, "cloud": CLOUD},
          {"round": {"turn": 2, "angle": 1e9, "left": None, "seen": {"a": [None, 5, "x"], "b": 7}}}]


@pytest.mark.parametrize("name", ["sonar", "room", "waves"])
def test_no_value_from_the_air_stops_a_picture(name):
    out = drawn("""
      for (const view of D.views) for (const quick of D.pulses) {
        const s = place(D.name, view); s.pulse(quick); for (let i = 0; i < 4; i++) s.go(250);
        s.p.at(300, 300); s.p.pick(s.scene.points[0] || null); s.go();
        s.scene.forget(); if (s.p.pulse) s.p.pulse(null, s.t); s.go();
      }
      return bad.slice(0, 5);""", name=name, views=VIEWS, pulses=PULSES)
    assert out == []
