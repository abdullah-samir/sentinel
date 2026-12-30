# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The pictures of the page Radar (dashboard/static/js/radar/), run in node on a canvas that only counts: what moves is moved by a measured value, nothing old stays, and no value from the
air stops them."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

JS = Path(__file__).resolve().parents[2] / "dashboard" / "static" / "js"
FILES = ("radio/air_draw.js", *(f"radar/{n}.js" for n in ("draw", "scene", "ground", "round", "disc", "waves")))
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
const M = window.RadarDraw, clear = () => { count = {}; };
const flow = (n, rows, ms = 250) => ({ n, ms, rows });
function place(name, view) {
  const stage = M.stage(canvas()), scene = window.RadarScene(), p = M.pictures[name === "waves" ? name : "disc"](stage, scene);
  scene.view(view); stage.fit(600, 600); p.place();
  const me = { stage, scene, p, t: 1000 };
  if (name === "room") { p.lean(1); for (let i = 0; i < 90; i++) { me.t += 33; scene.step(me.t); p.draw(me.t); } }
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
                       capture_output=True, timeout=300, check=False)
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
    assert lines[0] == lines[1] == lines[4] < lines[2] - 20 and lines[2] <= lines[3]
    assert bends[0] == 0 and bends[1] < .06 and bends[3] > bends[2] and max(bends) <= .9


def test_a_line_on_5_ghz_is_dashed_and_its_name_says_so():
    out = drawn("""
      return ["2.4", "5"].map(band => {
        const said = [], labels = M.labels;
        M.labels = (h, all, ...more) => { said.push(...all.map(w => w.words)); return labels(h, all, ...more); };
        const s = place("sonar", { map: { points: [point("lamp", .8, 0, { band })] } });
        s.pulse({ waves: steady(100, [0]) }); s.go(); M.labels = labels; clear(); s.go();
        return [count.setLineDash, said]; });""")
    assert [o[1] for o in out] == [["This box", "lamp"], ["This box", "lamp, 5 GHz"]]
    assert out[1][0] == out[0][0] + 1


def test_only_the_devices_of_the_named_room_are_ringed_and_nobody_when_none_is_named():
    out = drawn("""
      const at = now => { const v = { map: { points: [point("d1", .8, 0), point("d2", 0, .8, { room: "Kitchen" }), point("p1", 0, -.8, { kind: "phone", room: null })] }, rooms: { now } };
        const s = place("sonar", v); s.pulse({ waves: steady(100, [0, 0, 0]) }); s.go(); clear(); s.go(); return [s.scene.points.map(p => p.home), count.arc]; };
      return [at(null), at({ room: "Kitchen", keys: ["d2"] }), at({ room: "Kitchen", keys: ["d1", "d2"] }), at({ room: "Attic", keys: [] }), at({ keys: 7 }), at("Kitchen")];""")
    none = [[False] * 3, out[0][1]]
    assert out[0] == none == out[3] == out[4] == out[5]
    assert out[1] == [[False, True, False], none[1] + 1] and out[2] == [[True, True, False], none[1] + 2]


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
        s.pulse({ waves: steady(13, [.9]), clouds: [D.cloud], chain: { lamp: [50, 99, null, 0, 9, 100] } }); s.pulse({ waves: steady(13, [.9]), clouds: [D.cloud], chain: { lamp: [50, 99, null, 0, 9, 104] } }); s.go();
        const now = () => [s.scene.disturbed().length, s.scene.clouds.length, s.scene.trail.length, s.scene.lights.length], before = now();
        s.scene.forget(); s.go();
        return [before, now()]; });""",
                cloud=CLOUD)
    assert [o[1] for o in out] == [[0, 0, 0, 0]] * 2 and all(o[0][:2] == [1, 1] and o[0][2] >= 1 and o[0][3] == 4 for o in out)


def test_the_cloud_comes_moves_and_goes_without_a_jump():
    out = drawn("""
      const s = place("sonar", { map: { points: [] } }), c = () => s.scene.clouds.map(c => [c.x, c.heat]), out = [];
      s.go(); s.pulse({ clouds: [D.cloud] }); s.go(); out.push(c()); for (let i = 0; i < 60; i++) s.go(); out.push(c());
      s.pulse({ clouds: [{ ...D.cloud, x: -.4 }] }); s.go(); out.push(c()); for (let i = 0; i < 150; i++) s.go(); out.push(c());
      s.pulse({ clouds: [] }); s.go(); out.push(c()); for (let i = 0; i < 260; i++) s.go(); out.push(c());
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


def test_a_light_runs_for_every_wave_that_was_counted_and_for_nothing_else():
    out = drawn("""
      const s = place("sonar", { map: { points: [point("a", .8, 0), point("b", 0, .8)] } }), out = [], say = (a, b) => s.pulse({ chain: { a: [0, 1, null, 0, 6, a], b: [0, 1, null, 0, 0, b] } });
      const by = () => ["a", "b"].map(k => s.scene.lights.filter(l => l.p.key === k).length);
      say(500, 40); out.push(by());                                    // what came before the page did
      s.t += 500; say(506, 40); out.push(by()); const at = s.scene.lights.map(l => l.at - s.t); out.push(Math.min(...at) >= 0 && Math.max(...at) < 500);
      s.go(300); out.push(s.scene.lights.map(l => Math.round(100 * s.scene.way(l))).filter(w => w > 0).length);
      for (let i = 0; i < 60; i++) s.go(); out.push(by());              // they have all arrived
      say(3, 40); out.push(by());                                      // the board began anew: no light for that
      s.scene.every = 3; s.t += 500; say(9, 40); out.push(by()); return out;""")
    assert out == [[0, 0], [6, 0], True, 4, [0, 0], [0, 0], [2, 0]], "a slow machine gets one for three"


def test_a_line_swells_with_the_breath_as_it_was_measured_and_only_then():
    out = drawn("""
      const s = place("sonar", { map: { points: [point("a", .8, 0), point("b", 0, .8)] } }), rows = Array.from({ length: 80 }, (_, i) => i < 72 ? 0 : 2), out = [];
      const still = [{ key: "a", keys: ["a"], rate: 15, sure: .97, swing: rows }], deep = () => s.scene.points.map(p => Math.round(100 * p.swell) / 100);
      s.pulse({ now: "still", still }); for (let i = 0; i < 30; i++) s.go(); out.push(deep()); for (let i = 0; i < 60; i++) s.go(); out.push(deep());
      s.pulse({ now: "still", still: [] }); for (let i = 0; i < 60; i++) s.go(); out.push(deep()); return out;""")
    assert out == [[0, 0], [2, 0], [0, 0]]


def test_looking_back_shows_the_tape_and_no_wave_that_arrives_now():
    out = drawn("""
      const s = place("sonar", { map: { points: [point("a", .8, 0)] } }), out = [], now = () => [s.scene.points[0].share, s.scene.lights.length];
      s.pulse({ waves: steady(50, [0]), chain: { a: [0, 0, null, 0, 9, 1] } }); s.pulse({ waves: steady(50, [0]), chain: { a: [0, 0, null, 0, 9, 9] } }); s.go(); out.push(now());
      s.scene.tape = { share: (key, at) => key === "a" ? at / 100 : null }; s.scene.back = 70; s.go(); out.push(now(), s.scene.along(s.scene.points[0], 1));
      s.scene.back = null; s.go(); out.push(now()[0]); return out;""")
    assert out == [[0, 8], [.7, 0], .67, 0]


def test_a_spring_follows_without_a_jump_and_never_swings_over():
    out = drawn("""
      const o = { x: 0 }, way = []; for (let i = 0; i < 120; i++) way.push(M.pull(o, "x", 1, i % 3 ? 16 : 40, 300));
      return [way[0], way.every((v, i) => !i || v >= way[i - 1]), Math.max(...way) <= 1, way[119], M.pull({ x: 5 }, "x", 2, 1e6, 300)];""")
    assert out[0] < .05 and out[1] and out[2] and out[3] > .999 and out[4] == 2


def test_a_slow_machine_gets_fewer_lights_and_fewer_pictures_but_never_a_full_load():
    out = drawn("""
      const seen = []; let t = 0, clock = 0, next = null; const cost = 14;      // milliseconds for one picture at first
      const P = new Function("window", "document", "performance", D.sources[1])(Object.assign(window, { requestAnimationFrame: fn => { next = fn; } }), document, { now: () => clock });
      let level = 0, spent = 0, drawn = 0; const wake = window.RadarDraw.pace(() => { const c = cost / (1 + level); clock += c; spent += c; drawn += 1; }, () => true, () => true, l => { level = window.RadarDraw.LEVELS.indexOf(l); });
      wake(); for (let i = 0; i < 1200; i++) { t += 16.7; clock = Math.max(clock, t); if (i === 600) spent = drawn = 0; const fn = next; next = null; fn(t); }
      return [level, spent / 10000, drawn / 10];""")
    assert out[0] >= 2 and out[1] < .25 and out[2] >= 15, out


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
      const to = (x, y) => [300 + 278 * x, 300 - 278 * y], out = [];
      for (const [x, y] of [[.5, .5], [-.47, .08], [0, -.8]]) { const p = s.p.at(...to(x, y)); out.push(p && p.key); }
      return out.concat([s.p.back(...to(.3, -.2)), s.p.back(...to(3, 0))].map(a => a.map(v => Math.round(100 * v) / 100)));""")
    assert out == ["a", "b", None, [.3, -.2], [1, 0]]


def test_the_room_can_be_turned_and_the_devices_turn_with_it():
    out = drawn("""
      const s = place("room", { map: { points: [point("a", .6, .6)] } }), spot = () => s.scene.points[0].spot.slice(0, 2); s.go();
      const before = spot(); s.p.turn(200, 0); s.go(); const after = spot();
      return [before, after, s.p.at(...after).key, s.p.at(before[0], before[1]), s.p.corrects(), s.p.turns()];""")
    assert abs(out[0][0] - out[1][0]) > 60 and out[2:] == ["a", None, False, True], "and no device can be dragged there"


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


# --- lines that nobody watches ------------------------------------------------------------------------
def test_who_does_not_count_any_more_fades_and_never_moves_again():
    out = drawn("""
      const v = watched => ({ watch: { rings: [1, 2, 3], only: !watched }, map: { points: [point("lamp", .8, 0, { watched, used: watched }), point("tv", -.5, .2)] } });
      return ["sonar", "room"].map(name => {
        const s = place(name, v(true)), waves = { waves: steady(100, [.9, 0]), clouds: [D.cloud] };
        s.pulse(waves); for (let i = 0; i < 60; i++) s.go();
        const lamp = s.scene.all[0], out = [[lamp.here, lamp.glow > .8, s.scene.trail.length > 0]];
        s.scene.view(v(false)); s.pulse({ waves: steady(100, [null, 0]), chain: { lamp: [90, 99, null, 0, 9, 1], tv: [0, 1, null, 0, 9, 1] } });
        s.go(); out.push([lamp.here > .9, s.scene.lively()]);                 // it does not vanish with a jump
        for (let i = 0; i < 90; i++) s.go();
        s.pulse({ waves: steady(101, [.9, 0]), chain: { lamp: [90, 99, null, 0, 9, 50], tv: [0, 1, null, 0, 9, 2] } }); s.go();
        out.push([lamp.here < .02, lamp.glow < .01, s.scene.points.length, s.scene.trail.length, s.scene.disturbed().length, s.scene.lights.every(l => l.p.key === "tv")]);
        const drawn = () => { clear(); s.go(); return (count.arc || 0); }, faint = drawn(); s.scene.faint = false; const hidden = drawn();
        out.push([faint - hidden, s.p.at(...s.scene.all[0].spot) === null]);      // its sign, no line; it cannot be asked
        return out; });""", cloud=CLOUD)
    for before, after, later, sign in out:
        assert before == [1, True, True] and after == [True, True]
        assert later == [True, True, 1, 0, 0, True] and sign == [1, True]


def test_who_chooses_can_point_at_everybody_and_sees_a_tick():
    out = drawn("""
      const s = place("sonar", { map: { points: [point("lamp", .8, 0, { watched: false, used: false }), point("tv", -.5, .2), point("fan", 0, .6, { on: false, watched: false, used: false })] } });
      s.pulse({ waves: steady(9, [null, .1, null]) }); s.go();
      const at = k => { const p = s.scene.all[k]; return s.p.at(p.spot[0], p.spot[1]); }, key = p => p && p.key;
      const before = [0, 1, 2].map(k => key(at(k)));
      s.scene.picks = {}; clear(); s.go(); const rings = count.arc;
      s.scene.picks = { lamp: true }; clear(); s.go();
      return [before, [0, 1, 2].map(k => key(at(k))), count.arc - rings];""")
    assert out == [[None, "tv", None], ["lamp", "tv", None], 1], "who was left out by hand stays out"


def test_a_moment_of_before_stands_still_until_it_goes_on():
    """While somebody looks back at one second, its fog must not drift, and a phone that walks now does
    not walk there."""
    out = drawn("""
      const s = place("sonar", { map: { points: [point("p", .8, 0, { kind: "phone" })] } }), out = [], fog = () => Math.round(1000 * s.scene.clouds[0].flown), run = n => { for (let i = 0; i < n; i++) s.go(); };
      s.pulse({ clouds: [D.cloud] }); run(60); const live = fog(); run(30); out.push(fog() > live);
      s.scene.tape = { share: () => .8 }; s.scene.back = 70; s.scene.fogs([D.cloud]); run(1); const at = fog(), x = s.scene.points[0].x;
      s.pulse({ moves: [["p", -.5, .5, .1]] }); run(60); out.push(fog() - at, s.scene.points[0].x === x);
      s.scene.back = 70.5; run(1); out.push(fog() > at); s.scene.back = null; run(90); out.push(Math.round(10 * s.scene.points[0].x)); return out;""", cloud=CLOUD)
    assert out == [True, 0, True, True, -5]
