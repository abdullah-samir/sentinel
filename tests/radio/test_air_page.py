# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Live picture of the air on the page "Radio": what the section says without JavaScript, that
its script says the same and draws what the box sent, and what its buttons ask for. The page
comes from the real dashboard; js/radio/core.js and the scripts of the picture run in node, with
a browser that is just large enough for them, and with a clock that the tests turn. All air is
invented. The closer look and the recordings beside the picture: test_air_record_page.py."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from core.radio import air_rules, air_watch, air_words, heat, part_air
from core.radio.air_rules import Label
from core.radio.parts import complete
from tests.dashboard.test_topology_map import _Tree, needs_node
from tests.radio.air_frames import play
from tests.radio.helpers import Lab
from tests.radio.test_base_shown import _Running

DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"
NAMES = ("air_draw", "air_range", "air_record", "air_tab_five", "air")       # as on the page
SCRIPTS = [(DASHBOARD / f"static/js/radio/{n}.js").read_text(encoding="utf-8") for n in NAMES]
SCRIPT = "\n".join(SCRIPTS)
STYLE = (DASHBOARD / "static/css/radio/air.css").read_text(encoding="utf-8")
EVIL = "<img src=x onerror=alert(1)>\"'`{{ 7 * 7 }}</script>\u202e" + "W" * 80
MEANING = ("Brighter means more often, not stronger. Only strong, near senders show, and only on "
           "2.4 GHz: a dark spot may still be in use. The names tell the kind of sender, never "
           "which device.")
LATER = "Names come after about 20 seconds of listening."

WIFI = Label("wifi", 3, 28, 46, wifi=6)
OTHER = Label("wifi", 2, 54, 71, wifi=11)
CALLS = Label("beacons", 2, 2, 80)
OVEN = Label("oven", 1, 41, 73)


# --------------------------------------------------------------------------- what the box says
def view(*labels, reason="", key="", active=True, own=6, new=None, saved=None, signals=False,
         **more):
    """The view of ``part_air`` in one state: ``key`` of ``air_words.STATES``, "" = it runs."""
    shown = air_words.shown(labels, own, new, linked=own)
    state, level, head, why = air_words.state(key) if key else (
        "ok", air_words.level(reason), air_words.headline(shown, reason, signals), "")
    return complete({
        "state": state, "level": level, "headline": head, "why": why, "at": 5.0,
        "active": active, "ended": "", "own_channel": own, "labels": shown,
        "say": None if key else air_words.say(reason, bool(shown), new is not None, signals),
        "recording": None, "recordings": [], "closer": None, "adapter": {"free": True, "why": ""},
        "five": {"active": False, "missing": "", "free": False, "why": "", "left": 0, "own": [],
                 "headline": "", "looked": True},
        "far": {"channel": None, "free": False, "why": ""},
        "stations": [], "example": None, "examples": [
            {"kind": k, "name": n, "hint": h, "saved": (saved or {"oven": 2}).get(k, 0)}
            for k, n, h in air_words.EXAMPLES], "model": None, "note": "", "pace_note": "",
        **more}, 5.0)


def example(state, words="", kind="oven"):
    return {"kind": kind, "name": air_words.example_name(kind), "state": state, "words": words}


VIEWS = {
    "never": view(key="left", active=False),
    "early": view(reason="few"), "nameless": view(signals=True),
    "wide": view(WIFI, note=air_words.NO_OVEN),
    "names": view(WIFI, CALLS, OVEN),
    "many": view(WIFI, OTHER, CALLS, OVEN, Label("hopping", 1, 2, 80), Label("steady", 2, 9, 9),
                 Label("unknown", 1, 20, 22), new=(60, 75)),
    "nothing": view(),
    "full": view(reason="full"), "full and new": view(reason="full", new=(5, 78)),
    "own": view(reason="own"), "disagree": view(reason="disagree"), "deaf": view(reason="deaf"),
    "one": view(WIFI, reason="one"),
    **{key: view(key=key, active=air_words.STATES[key][0] != "off") for key in air_words.STATES
       if key != "left"},
    "find": view(key="Find it"),
    "saving": view(WIFI, example=example("saving")),
    "saved": view(WIFI, example=example("saved", air_words.saved("oven", 2))),
    "failed": view(WIFI, example=example("failed", air_words.NOT_SAVED["scan"])),
    "no board": complete({"state": "unavailable", "headline": "No sensor board",
                          "why": "Plug the sensor board into a USB port of the Pi."}, 5.0),
    "broken": complete({"state": "error"}, 5.0),
}
VIEWS["hostile"] = {**{k: EVIL for k in ("headline", "why", "own_channel", "ended")},
                    "state": "ok", "level": "warn", "at": 5.0, "active": True,
                    "labels": [{k: EVIL for k in ("kind", "name", "short", "sure", "about")}],
                    "say": {k: EVIL for k in ("line", "remark", "about")},
                    "example": {k: EVIL for k in ("kind", "name", "words")} | {"state": "failed"},
                    "examples": [{"kind": EVIL, "name": EVIL, "hint": EVIL, "saved": 3}],
                    "model": {k: EVIL for k in ("made", "examples", "days")}}


# --------------------------------------------------------------------------- the page
class _Air(_Running):
    pulses: dict = {}

    def live(self):
        return {**super().live(), "titles": {"air": "Live picture of the air"}}


@pytest.fixture(scope="module")
def web(tmp_path_factory):
    """The real dashboard, signed in, once for all tests: starting it is what takes long."""
    from dashboard.app import create_app
    from dashboard.auth import hash_password
    from dashboard.config import DashConfig
    root = tmp_path_factory.mktemp("site")
    config = Config(root=root)
    config.results_dir.mkdir(parents=True)
    app = create_app(config, DashConfig(user="admin", password_hash=hash_password("pw"),
                                        secret="s" * 32, readonly=False,
                                        path=root / "data" / "dashboard.json"))
    client = TestClient(app)
    token = re.search(r'name="csrf" value="([^"]+)"', client.get("/login").text).group(1)
    client.post("/login", data={"username": "admin", "password": "pw", "csrf": token})
    return client


@pytest.fixture
def page(web):
    def get(v, readonly=False):
        web.app.state.radio = _Air({"air": v} if v else {})
        web.app.state.dash_config.readonly = readonly
        answer = web.get("/radio")
        assert answer.status_code == 200
        return answer.text
    return get


def without_script(node):
    """The names of all tags that stand there also without the script."""
    if isinstance(node, str) or "air-js" in node[1].get("class", ""):
        return []
    return [node[0], *(tag for kid in node[2] for tag in without_script(kid))]


def section(html):
    return next(n for n in _Tree(html).all("section") if n[1].get("id") == "radio-air")


def words(node) -> str:
    """What stands there for everybody: nothing hidden, nothing that needs the script."""
    if isinstance(node, str):
        return node
    if "hidden" in node[1] or "air-js" in node[1].get("class", ""):
        return ""
    return " ".join(" ".join(map(words, node[2])).split())


def test_the_page_loads_the_scripts_of_the_picture_in_their_order(page):
    found = re.findall(r"/static/js/radio/(air\w*)\.js", page(VIEWS["never"]))
    assert tuple(found) == NAMES


# --------------------------------------------------------------------------- without JavaScript
@pytest.mark.parametrize("name", [n for n in VIEWS if n != "hostile"])
def test_the_state_and_the_names_stand_there_without_javascript(page, name):
    v, html = VIEWS[name], page(VIEWS[name])
    text = words(section(html))
    assert v["why"] in text and "The moving picture needs JavaScript." in text
    assert "Saving needs JavaScript." in text
    assert MEANING in text and "take them as a hint" in text
    assert v["headline"] in " ".join(_Tree.text(n) for n in _Tree(html).all("nav"))
    for label in v.get("labels") or []:
        assert f"{label['name']} {label['sure']}".strip() in text and label["about"] in text
    say = v.get("say")
    if say:
        assert (say["line"] or say["remark"]) in text and say["about"] in text
    nothing = LATER if v["state"] in ("ok", "off") else "No names now."
    possible = v["state"] not in ("unavailable", "error")          # else the reason is enough
    assert (nothing in text) == (possible and not say and not v.get("labels"))
    assert ("What it may be" in text) == (possible or bool(v.get("labels")))
    for e in v.get("examples") or []:
        assert e["name"] in text and e["hint"] in text
    assert ("2 saved" in text) == bool(v.get("examples"))
    assert "None" not in text and "Undefined" not in text


def test_a_page_whose_engine_does_not_run_says_so(page):
    text = words(section(page(None)))
    assert "It has not started yet." in text and MEANING in text


def test_what_needs_the_script_is_not_shown_without_it(page):
    """A button that can do nothing, an empty frame, a table without numbers."""
    tree = _Tree(page(VIEWS["never"]))
    assert "@media (scripting:none){.air .air-js{display:none}}" in STYLE
    inside = [n for n in tree.all("div", section(page(VIEWS["never"])))
              if "air-js" in n[1].get("class", "")]
    assert {"canvas", "button"} <= {n[0] for box in inside for n in tree.all("", box)}
    assert not {"canvas", "button", "input", "form"} & set(without_script(section(
        page(VIEWS["never"]))))


def test_hostile_words_stay_words(page):
    html = page(VIEWS["hostile"])
    assert "<img" not in html and html.count("</script>") == html.count("<script")
    assert EVIL.split("{")[0] in _Tree.text(section(html)) and "49" not in words(section(html))


def test_no_html_is_made_from_data_and_no_handler_stands_in_the_page():
    template = (DASHBOARD / "templates/radio/air.html").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|\beval\b", SCRIPT)
    assert not re.search(r"\son[a-z]+=|\|\s*safe|javascript:|\sstyle=", template)


@pytest.mark.parametrize("name", VIEWS)
def test_a_read_only_page_has_no_button(page, name):
    part = section(page(VIEWS[name], readonly=True))
    assert not _Tree("").all("button", part)
    assert "Saved examples" in words(part) and "Save an example" not in words(part)


def test_how_it_tells_them_apart_names_the_model_only_when_there_is_one(page):
    without = words(section(page(VIEWS["names"])))
    assert "The names come from fixed rules: how wide," in without and "model" not in without
    v = {**VIEWS["names"], "model": {"made": "2027-01-20", "examples": 24, "days": 3}}
    assert ("fixed rules and from a model of 2027-01-20, trained with 24 examples from 3 days."
            in words(section(page(v))))
    assert "Nobody has measured" in without and "Nobody has measured" not in words(section(page(v)))


def test_a_setting_without_ovens_is_told_below_the_names(page):
    assert air_words.NO_OVEN in words(section(page(VIEWS["wide"])))
    assert "R.text(at.note" in SCRIPT


def test_the_words_promise_nothing(page):
    """Dark is not free and bright is not strong. "Calmer" stands only beside a clear difference
    and the time in which it was measured; what it means for the future nobody says."""
    said = " ".join(_Tree.text(section(page(v, ro))) for n, v in VIEWS.items() if n != "hostile"
                    for ro in (False, True)) + " ".join(re.findall(r'"([^"\n]*)"', SCRIPT))
    assert not re.search(r"\b(free|empty|quiet|clean|dBm|camera|nRF24|safe)\b|"
                         r"(best|better) channel|!", said.replace('"use strict"', ""))


def test_the_script_counts_like_the_box():
    def constant(name):
        return re.search(rf'\b{name} = ("[^"]+"|\d+|\[[^\]]+\])', SCRIPT).group(1)
    assert constant("LETTERS").strip('"') == air_watch.LETTERS
    assert int(constant("SPOTS")) == air_rules.CHANNELS
    assert int(constant("ROWS")) == air_watch.PICTURE
    assert int(constant("LOOKS")) == 2 * air_rules.PASSES == len(air_watch.LETTERS) - 1
    assert int(constant("EXAMPLE")) == part_air.EXAMPLE
    style = (DASHBOARD / "static/css/sentinel.css").read_text(encoding="utf-8")
    for name, token in (("CARD", "surface-2"), ("CYAN", "cyan")):
        hexa = re.search(rf"--{token}:#(\w{{6}})", style).group(1)
        assert json.loads(constant(name)) == list(bytes.fromhex(hexa))
    for name, token in (("LINE", "border-strong"), ("INK", "ink"), ("PEAK", "cyan-2"),
                        ("WARN", "warn")):
        found = re.search(rf"--{token}:(#\w{{6}})", style).group(1)
        assert constant(name).strip('"').lower() == found.lower()
    core = (DASHBOARD / "static/js/radio/core.js").read_text(encoding="utf-8")
    assert f"WARM = {heat.WARM}, HOT = {heat.HOT};" in core


# --------------------------------------------------------------------------- with JavaScript
# As much of a browser as core.js and air.js use. `written`: how often anything was changed.
BROWSER = r"""
const inks = {}; let written = 0, frames = [], streams = [], asked = [], timers = [], answer = { ok: true, words: "" }, active = null, top_ = 0;
class Node {
  constructor(tag, attrs = {}, kids = []) {
    this.tag = tag; this.attrs = { ...attrs }; this.kids = []; this.on = {}; this.dataset = {}; this.parentNode = null;
    this.style = new Proxy({}, { set: (o, k, v) => { if (o[k] !== v) written++; o[k] = v; return true; } });
    for (const k in attrs) if (k.startsWith("data-")) this.dataset[k.slice(5)] = attrs[k];
    kids.forEach(k => { const n = typeof k === "string" ? k : new Node(...k); if (n.tag) n.parentNode = this; this.kids.push(n); });
  }
  get children() { return this.kids.filter(k => typeof k !== "string"); }
  get firstChild() { return this.kids[0] || null; }
  get lastElementChild() { return this.children.at(-1) || null; }
  appendChild(k) { written++; k.parentNode = this; this.kids.push(k); return k; }
  removeChild(k) { written++; this.kids.splice(this.kids.indexOf(k), 1); return k; }
  get textContent() { return this.kids.map(k => typeof k === "string" ? k : k.textContent).join(""); }
  set textContent(t) { written++; this.kids = t === "" ? [] : [String(t)]; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  setAttribute(k, v) { if (this.attrs[k] !== String(v)) written++; this.attrs[k] = String(v); }
  get className() { return this.attrs.class || ""; }
  set className(c) { this.setAttribute("class", c); }
  all() { return this.children.flatMap(k => [k, ...k.all()]); }
  fits(css) {
    const m = css.match(/^\[([\w-]+)(?:="(.*)")?\]$/);
    if (!m) return css[0] === "." ? this.className.split(" ").includes(css.slice(1)) : this.tag === css;
    return m[1] in this.attrs && (m[2] === undefined || this.attrs[m[1]] === m[2]);
  }
  querySelectorAll(css) { return this.all().filter(n => n.fits(css)); }
  querySelector(css) { return this.querySelectorAll(css)[0] || null; }
  addEventListener(what, fn) { this.on[what] = fn; }
  gone() { return this.hidden || !!this.parentNode && this.parentNode.gone(); }
  click() {
    if (this.gone() || this.disabled || !this.on.click) throw new Error("cannot be pressed: " + this.textContent);
    active = this; this.on.click({});
  }
  focus() { active = this; }
  scrollIntoView() { this.shown = true; }
  blur() { if (active === this) active = null; }
  getBoundingClientRect() { return { top: top_, bottom: top_ + 900, left: 0 }; }
  get clientWidth() { return this.gone() ? 0 : WIDTH; }
  get clientHeight() { return this.gone() ? 0 : 110; }
  get offsetHeight() { return 20 + 30 * this.all().filter(n => n.tag === "li" && !n.gone()).length; }
  words() {
    if (this.gone()) return "";
    return this.kids.map(k => typeof k === "string" ? k : k.words()).join(" ").replace(/\s+/g, " ").trim();
  }
  getContext() {                             // remembers what was painted where, the last one wins
    const c = this; if (c.pen) return c.pen;
    return c.pen = { boxes: [], line: [], rows: [], texts: [], save() {}, restore() {}, rect() {}, clip() {}, roundRect() {}, setTransform() {},
      measureText: t => ({ width: 6 * t.length }), fillText(t, x, y) { this.texts.push([String(t), x, y]); }, createPattern: () => "hatch", beginPath() { this.line = []; }, stroke() { this.drawn = this.line; }, fill() { this.filled = this.line; },
      clearRect() { this.boxes = []; this.texts = []; }, createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(4 * w * h) }),
      putImageData(p, x, y) { for (let j = 0; j < p.height; j++) this.rows[y + j] = Array.from({ length: p.width }, (_, i) => { const d = p.data, n = 4 * (j * p.width + i), key = d[n] << 16 | d[n + 1] << 8 | d[n + 2]; return d[n + 3] ? inks[key] ||= `rgb(${d[n]},${d[n + 1]},${d[n + 2]})` : null; }); },
      drawImage(from, sx, sy, sw, sh, x, y, w, h) {          // the nearest pixel, as a browser takes it
        const rows = from.pen.rows.slice();
        this.boxes.push([x, y, w, h, (px, py) => (rows[Math.floor(sy + (py + .5 - y) * sh / h)] || [])[Math.floor(sx + (px + .5 - x) * sw / w)] || null]);
      },
      moveTo(x, y) { this.line.push([x, y]); }, lineTo(x, y) { this.line.push([x, y]); },
      fillRect(x, y, w, h) {
        if (!x && !y && w === c.width && h === c.height) { this.boxes = []; this.drawn = null; }
        this.boxes.push([x, y, w, h, this.fillStyle]);
      },
      at(x, y) {
        const there = this.boxes.filter(b => x >= b[0] && x < b[0] + b[2] && y >= b[1] && y < b[1] + b[3]);
        return there.reverse().map(b => typeof b[4] === "function" ? b[4](x, y) : b[4]).find(Boolean) || null;
      } };
  }
}
for (const flag of ["hidden", "open", "disabled"]) Object.defineProperty(Node.prototype, flag, {
  get() { return flag in this.attrs; },
  set(yes) {
    if (yes === flag in this.attrs) return;
    written++;
    if (yes) this.attrs[flag] = ""; else delete this.attrs[flag];
  } });
let WIDTH = D.width || 612;
const page = new Node(...D.page);
const document = { hidden: false, body: new Node("body"), addEventListener() {}, createElement: t => new Node(t),
  get activeElement() { return active || this.body; },
  getElementById: id => page.all().find(n => n.attrs.id === id) || null,
  querySelector: css => page.querySelector(css), querySelectorAll: css => page.querySelectorAll(css) };
const window = { innerHeight: 900, devicePixelRatio: D.sharp || 1, on: {}, addEventListener(what, fn) { this.on[what] = fn; }, console,
  location: new URL("http://box/radio" + (D.address || "")), history: { replaceState(_a, _b, to) { window.location = new URL(to, "http://box"); } },
  requestAnimationFrame: fn => frames.push(fn), matchMedia: () => ({ matches: !!D.still }) };
class EventSource { constructor() { this.on = {}; streams.push(this); } addEventListener(w, fn) { this.on[w] = fn; } close() {} }
const fetch = (url, how) => { asked.push([url.replace("/api/radio/air/", ""), how ? JSON.parse(how.body.get("args")) : null]);
  return Promise.resolve({ status: 200, json: () => Promise.resolve(answer) }); };
const setTimeout = (fn, ms) => timers.push([fn, ms]), clearTimeout = n => { if (timers[n - 1]) timers[n - 1][0] = () => {}; };
let clock_ = 1.8e12; const every = [], setInterval = fn => every.push(fn), pass = ms => { clock_ += ms; every.forEach(fn => fn()); };
class Clock extends Date { static now() { return clock_; } }
const performance = { now: () => clock_ - 1.8e12 + 5000 };
const world = { document, window, EventSource, fetch, setInterval, setTimeout, clearTimeout, location: {}, URL, URLSearchParams, Date: Clock, performance };
for (const src of [D.core, ...D.scripts]) new Function(...Object.keys(world), src)(...Object.values(world));
const at = name => page.querySelector(`[data-air="${name}"]`), el = document.getElementById("radio-air");
const send = v => streams.at(-1).on.live({ data: JSON.stringify({ running: true, at: 5, board: {}, parts: { air: v } }) });
const pulse = p => streams.at(-1).on.pulse({ data: JSON.stringify({ air: p }) });
const run = (ms, each) => { for (let i = 0; i < ms; i += 10) { clock_ += 10; if (each) each(); frames.splice(0).forEach(fn => fn(performance.now())); } };
const settle = async () => { for (let i = 0; i < 20; i++) await null; };
const later = ms => { const due = timers.filter(t => t[1] === ms); due.forEach(t => { t[0](); t[0] = () => {}; }); };
const named = words => page.all().find(n => n.tag === "button" && !n.gone() && n.words() === words);
const seen = b => !!b && !b.gone() && !b.disabled && !b.className.includes(" off");
"""


def browse(html, scenario, **data):
    """Open this page in node and play the scenario: a list of what it returns."""
    data = {"core": (DASHBOARD / "static/js/radio/core.js").read_text(encoding="utf-8"),
            "scripts": SCRIPTS, "page": _Tree(html).root, "views": VIEWS, **data}
    js = ("const D = JSON.parse(require('fs').readFileSync(0));\n" + BROWSER
          + "(async () => { console.log(JSON.stringify(await (async () => {" + scenario
          + "})())); })();")
    r = subprocess.run(["node", "-e", js], input=json.dumps(data), text=True,
                       capture_output=True, timeout=300, check=False)
    assert r.returncode == 0 and not r.stderr, r.stderr[-3000:]
    return json.loads(r.stdout)


def row(**spots):
    """One row: everything listened to and nothing heard, but for ``_37="A"``."""
    letters = ["-", *"0" * 80, "-", "-", "-"]
    for spot, letter in spots.items():
        letters[int(spot[1:])] = letter
    return "".join(letters)


def minute(*rows, start="", left=None, flow=None, heard=None, fine=True, n=1000, **more):
    """A complete pulse: the seconds, and if wanted the tenths of the picture and of the Wi-Fi."""
    out = {"rows": list(rows), "start": start, "names_in": 0, "example_left": left,
           "record_left": None, **more}
    if flow is not None:
        out["flow"] = {"n": n, "ms": 100, "rows": flow}
    if heard is not None:
        out["heard"] = {"n": n, "ms": 100, "rows": heard, "fine": fine}
    return out


@needs_node
def test_the_script_says_what_the_page_said(page):
    """Nothing changes by loading it, and nothing is lost when a state comes later."""
    text = "[el.querySelector('[data-why]'), at('side')].map(n => n.words())"
    came = browse(page(VIEWS["many"]), f"""const said = {{}};
        for (const name in D.views) {{ send(D.views[name]); said[name] = {text}; }}
        return said;""")
    for name, v in VIEWS.items():
        tree = section(page(v))
        said = [words(next(n for n in _Tree("").all("", tree) if n[1].get(key) == value))
                for key, value in (("data-why", ""), ("data-air", "side"))]
        assert came[name] == said, name
        if name in ("never", "names", "one", "scan", "no board", "hostile"):
            assert browse(page(v), f"return {text};") == said, name


@needs_node
def test_hostile_values_draw_nothing_and_break_nothing(page):
    mess = [{"rows": [EVIL, 5, None, {}, "Z" * 200, "0"], "start": EVIL, "example_left": EVIL},
            {"rows": EVIL}, {}, 7, {"rows": None, "start": 3}]
    out = browse(page(VIEWS["hostile"]), """
        at("numbers").open = true;
        D.mess.forEach(p => { pulse(p); at("numbers").on.toggle(); });
        const below = at("axis").words();
        send({ labels: "x", examples: 5, say: 3, example: "y", state: 7 }); send({}); send(null);
        return [page.all().filter(n => n.tag === "img").length, below, at("names").words()];
        """, mess=mess)
    assert out == [0, "Wi-Fi channel 1 6 11 13", ""]


@needs_node
def test_the_picture_shows_each_second_and_each_spot(page):
    """Dark = listened and nothing strong; hatched = nobody listened, and never the other way."""
    rows = [row(_37="K", _38="1"), "", row(_37="4")]
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); run(500);                              // the newest tenth has come in completely
        const c = at("canvas"), g = c.getContext("2d"), px = c.width / 84, zones = at("zones").children;
        const look = (x, y) => g.at(x * px + 1, 271 + y * 3 + 1), fast = (x, y) => g.at(x * px + 1, 65 + y * 2);
        return { size: [c.width, c.height, c.style.width, c.style.height], cells: [look(37, 0), look(38, 0), look(37, 2), look(10, 0)],
                 fast: [fast(37, 0), fast(38, 0), fast(37, 2), fast(10, 0)],
                 holes: [0, 1].flatMap(i => { const f = [look, fast][i]; return [f(0, 0), f(81, 0), f(83, 2), f(37, 1), f(10, 1), f(10, 3), f(37, 59)]; }),
                 bars: [g.at(37 * px + 1, 60), g.at(10 * px + 1, 60), g.at(0, 60)], old: at("frame").className, chip: at("chip").hidden,
                 zones: zones.map(z => [z.words(), z.style.top, z.style.height]) };
        """, minute=minute(*rows, flow=rows))
    assert out["size"] == [84 * 7, 64 + 1 + 100 * 2 + 6 + 60 * 3, "590px", "453px"]
    assert out["zones"] == [["Last 10 seconds", "66px", "200px"], ["Last minute", "272px", "180px"]]
    assert out["fast"] == out["cells"]
    bright, dim, middle, dark = out["cells"]
    assert dark == "rgb(21,29,44)" and len({bright, dim, middle, dark}) == 4
    assert sum(map(int, re.findall(r"\d+", dim))) > 1.5 * (21 + 29 + 44)       # clearly visible
    assert out["holes"] == ["hatch"] * 14
    assert out["bars"] == ["rgb(34,211,238)", dark, "hatch"]
    assert out["old"] == "air-frame" and out["chip"]


@needs_node
@pytest.mark.parametrize("width, sharp, wide, tenth, second", [
    (290, 1, 3, 2, 2), (290, 2, 6, 3, 4), (290, 3, 9, 5, 6), (612, 2, 14, 4, 6)])
def test_every_spot_is_as_wide_as_the_others(page, width, sharp, wide, tenth, second):
    out = browse(page(VIEWS["names"]), "pulse(D.minute); const c = at('canvas'); return [c.width, c.height, c.style.width];",
                 minute=minute(row()), width=width, sharp=sharp)
    bars = (44 if width < 400 else 64) * sharp
    assert out == [84 * wide, bars + sharp + 100 * tenth + 6 * sharp + 60 * second,
                   f"{84 * wide / sharp + 2:g}px"]
    assert 84 * wide / sharp + 2 + 20 <= width                    # the names of the zones fit beside it


@needs_node
def test_a_picture_of_the_past_is_grey_and_has_no_bars(page):
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute);
        const g = at("canvas").getContext("2d"), said = {};
        for (const name in D.views) {
          send(D.views[name]);
          said[name] = [at("chip").words(), !!named("Show the picture"), at("frame").className,
                        g.at(37 * 7 + 1, 60), !!g.drawn, at("names").className];
        }
        return said;""", minute=minute(*[row(_37="K")] * 9, start=row(_37="K"), flow=[row(_37="K")] * 90))
    past = ["air-frame old", "rgb(21,29,44)", False, "r-list air-names old"]
    for name, chip, button in (
            ("scan", "Paused", False), ("find", "Paused", False), ("no answer", "Paused", False),
            ("no board", "Stopped", False), ("broken", "Stopped", False), ("hour", "", True),
            ("stopped", "", True), ("lost", "", True), ("never", "", True)):
        assert out[name] == [chip, button, *past], name
    assert out["full"] == ["", False, "air-frame", "rgb(34,211,238)", True, "r-list air-names"]


@needs_node
def test_a_box_that_falls_silent_leaves_no_picture_that_looks_new(page):
    out = browse(page(VIEWS["names"]), """
        const said = [], look = () => said.push([at("frame").className, at("chip").words()]);
        pulse(D.minute); look(); pass(2000); look(); pass(2000); look(); pulse(D.minute); look();
        top_ = 2000; pass(4000); look();                         // he has scrolled on: no word
        send(D.views.never); pass(9000); pulse({ rows: [], start: "", flow: null }); look();
        return said;""", minute=minute(row()))
    assert out == [["air-frame", ""], ["air-frame", ""],
                   ["air-frame old", "No answer from the box"], ["air-frame", ""],
                   ["air-frame old", ""], ["air-frame", ""]]


@needs_node
def test_one_reason_and_no_frame_when_there_never_was_a_picture(page):
    out = browse(page(VIEWS["never"]), """
        const seen = {};
        for (const name in D.views) { send(D.views[name]); seen[name] = [!at("picture").hidden, at("chip").words()]; }
        return seen;""")
    for name in ("few", "silent", "no answer", "sweeps off", "no board", "broken"):
        assert out[name][0] is False, name
    for name in ("early", "names", "nothing"):
        assert out[name] == [True, "Listening"], name
    assert out["scan"] == [True, "Paused"] and out["never"] == [True, ""]


@needs_node
def test_the_own_channel_is_marked_and_no_number_covers_another(page):
    want = {6: "1 6 , yours 11 13", None: "1 6 11 13", 1: "1 , yours 6 11 13",
            2: "2 , yours 6 11 13", 13: "1 6 11 13 , yours", 12: "1 6 12 , yours",
            0: "1 6 11 13", 14: "1 6 11 13"}
    out = browse(page(VIEWS["names"]), """
        return D.own.map(own => {
          send({ ...D.views.names, own_channel: own });
          return [at("axis").words(), at("axis").children.map(m => [+m.children[1].words(), parseFloat(m.style.left)])];
        });""", own=list(want))
    for (said, marks), channels in zip(out, want.values()):
        assert said == f"Wi-Fi channel {channels}"
        for channel, left in marks:
            assert left == pytest.approx((7 + 5 * channel + .5) / 84 * 100)


@needs_node
def test_the_numbers_say_how_often_over_the_width_of_the_channel(page):
    """17 spots; the newest 10 seconds; a second without listening does not count."""
    wide = {f"_{n}": "A" for n in range(54, 71)}                   # channel 11: 10 of 20 looks
    rows = [row(**wide), "", *[row(**wide)] * 8, *[row(_12="K")] * 50]
    out = browse(page(VIEWS["names"]), """
        const said = [], table = () => at("table").children.map(tr => tr.children.map(td => td.words()));
        pulse(D.minute); said.push(table());                    // folded: nothing is worked out
        at("numbers").open = true; at("numbers").on.toggle(); said.push(table());
        send({ ...D.views.scan, own_channel: 3 }); said.push(table());
        send({ ...D.views.names, own_channel: null }); said.push(table());
        return said;""", minute=minute(*rows, start=row(_12="1", _37="K")))
    folded, now, paused, unknown = out
    assert folded == []
    assert now == [["1", "0", "under 1"], ["6, yours", "0", "6"], ["11", "50", "under 3"]]
    assert paused == [["1", "–", "under 1"], ["3, yours", "–", "under 3"], ["6", "–", "6"],
                      ["11", "–", "under 3"]]
    assert [r[0] for r in unknown] == ["1", "6", "11"]


@needs_node
def test_nothing_is_touched_when_nothing_has_changed(page):
    """No flicker, and a screen reader is not told the same names again."""
    out = browse(page(VIEWS["saving"]), """
        send(D.views.saving); pulse(D.minute);
        const before = written; send(D.views.saving); pulse(D.minute); const again = written - before;
        const names = at("names").children.slice(); send(D.views.many);
        return [again, names.length > 0 && names.every(li => at("names").children.includes(li))];
        """, minute=minute(row(), left=42))
    assert out == [0, True]


@needs_node
def test_the_list_of_names_never_gets_shorter(page):
    out = browse(page(VIEWS["early"]), """
        const side = at("side"), high = [];
        for (const name of ["early", "many", "early", "nothing"]) { send(D.views[name]); high.push(side.style.minHeight); }
        window.on.resize(); high.push(side.style.minHeight);     // a phone hides its address bar
        WIDTH = 400; window.on.resize(); high.push(side.style.minHeight);
        return high;""")
    few, many, *still, turned = [int(h.removesuffix("px")) for h in out]
    assert few < many and still == [many] * 3 and turned == few + 30


@needs_node
def test_only_a_press_starts_it_and_it_can_be_stopped(page):
    out = browse(page(VIEWS["never"]), """
        const said = [];
        window.on.scroll(); later(300); pulse(D.minute); said.push([...asked]);
        named("Show the picture").click(); said.push([at("chip").words(), seen(at("show"))]);
        await settle(); said.push([...asked]);
        send(D.views.early); said.push([at("chip").words(), seen(at("stop")), active === at("stop")]);
        at("stop").click(); await settle(); said.push(asked.at(-1));
        send(D.views.stopped); said.push([seen(at("show")), seen(at("stop")), active === at("show")]);
        return said;""", minute=minute())
    assert out == [[], ["Listening", False], [["start", {}]], ["Listening", True, True],
                   ["stop", {}], [True, False, True]]


@needs_node
def test_a_refused_start_gives_the_button_back_and_says_why(page):
    out = browse(page(VIEWS["never"]), """
        answer = { ok: false, words: "The radio features are not running." };
        at("show").click(); await settle();
        return [seen(at("show")), at("chip").words(), document.getElementById("radio-said").words()];""")
    assert out == [True, "", "The radio features are not running."]


@needs_node
def test_it_goes_on_by_itself_only_for_who_had_started_it_here(page):
    out = browse(page(VIEWS["never"]), """
        const left = { ...D.views.never, ended: "left" }, n = () => asked.filter(a => a[0] === "start").length, said = [];
        send(left); await settle(); said.push(n());                              // he only scrolls past
        at("show").click(); await settle(); send(D.views.names); said.push(n());
        top_ = 2000; send(left); await settle(); said.push(n());                 // further down on the page
        top_ = 0; send(left); await settle(); said.push(n());                    // back again
        send(left); later(4000); send(left); await settle(); said.push(n());     // once
        send(D.views.names); send(left); await settle(); said.push(n());         // left another time
        send(D.views.names); at("stop").click(); await settle(); send(D.views.stopped); send(left); await settle(); said.push(n());
        return said;""")
    assert out == [0, 1, 1, 2, 2, 3, 3]


@needs_node
def test_on_a_read_only_page_nothing_is_asked_and_the_way_is_named(page):
    out = browse(page(VIEWS["never"], readonly=True), """
        send({ ...D.views.never, ended: "left" }); await settle();
        const said = [at("chip").words()];
        send(D.views.saving); pulse(D.minute);
        said.push(at("chip").words(), el.all().filter(n => n.tag === "button" &&
            !at("choices").all().includes(n) && !page.querySelector('[data-five="tabs"]').all().includes(n)).length,
          at("examples").words().includes("42 seconds left"), asked);
        return said;""", minute=minute(row(), left=42))
    assert out == ["This dashboard is read-only. Start the picture on the front panel, then it "
                   "shows here too.", "", 0, True, []]


@needs_node
def test_an_example_from_the_press_to_its_end(page):
    """The other rows are off meanwhile, the end is told once, and the keyboard keeps its place."""
    out = browse(page(VIEWS["names"]), """
        const li = n => at("examples").children[n], said = [], tell = document.getElementById("radio-said");
        const oven = li(3), save = oven.children[4];
        save.click(); await settle(); said.push(asked.at(-1));
        send(D.views.saving); pulse(D.minute); said.push(oven.words(), oven.children[6].firstChild.style.width);
        const buttons = li => li.children.filter(n => seen(n) && n.tag === "button").map(n => n.words());
        said.push(at("examples").children.map(buttons), active.words());
        pulse({ ...D.minute, example_left: 1 }); said.push(oven.words());
        send(D.views.saved); said.push(oven.words(), tell.words(), tell.className, active === save);
        tell.textContent = ""; send(D.views.saved); said.push(tell.words());
        return said;""", minute=minute(row(), left=42))
    hint = "It runs, with a cup of water in it."
    assert out == [["teach", {"kind": "oven"}], f"Microwave oven 42 seconds left Cancel {hint}",
                   "30%", [[], [], [], ["Cancel"], []], "Cancel",
                   f"Microwave oven 1 second left Cancel {hint}",
                   "Microwave oven 2 saved Delete Save 60 s Saved: Microwave oven, 2 examples now.",
                   "Saved: Microwave oven, 2 examples now.", "r-said", True, ""]


@needs_node
def test_a_failed_or_cancelled_example(page):
    out = browse(page(VIEWS["saved"]), """
        const said = [], tell = document.getElementById("radio-said"), save = at("examples").children[3].children[4];
        save.click(); await settle(); pulse(D.minute); said.push(tell.words());  // the end of the one before is no news
        send(D.views.saving); send(D.views.failed);
        said.push(tell.words(), tell.className, at("examples").children[3].children[5].className);
        save.click(); await settle(); send(D.views.saving); named("Cancel").click(); await settle(); said.push(asked.at(-1));
        tell.textContent = ""; send(D.views.names); said.push(tell.words());
        send(D.views.scan); said.push(at("examples").children.map(li => li.children[4].disabled));
        return said;""", minute=minute(row()))
    assert out == ["", air_words.NOT_SAVED["scan"], "r-said bad", "bad", ["cancel", {}], "",
                   [True] * 5]


@needs_node
def test_deleting_takes_two_presses_within_five_seconds(page):
    out = browse(page(VIEWS["names"]), """
        const said = [], del = at("examples").children[3].children[2], n = () => asked.length;
        said.push(at("examples").children.map(li => seen(li.children[2])));      // only where there are some
        del.click(); said.push(del.words(), del.getAttribute("aria-label"), n());
        later(5000); said.push(del.words());
        del.click(); del.click(); await settle(); said.push(asked, del.words());
        return said;""")
    assert out == [[False, False, False, True, False], "Delete 2?", "Delete 2? Microwave oven", 0,
                   "Delete", [["forget", {"kind": "oven"}]], "Delete"]


# --------------------------------------------------------------------------- what moves
def flows(n, *rows, ms=100, **more):
    return {"flow": {"n": n, "ms": ms, "rows": list(rows), **more}}


@needs_node
def test_the_differences_of_the_stream_become_the_complete_values(page):
    """Rows in front, "" for a hole, null for what has gone; what is not said stays."""
    sent = [{**flows(10, "c", "b", "a"), "rate": 9.4, "start": "x", "heard": {
                "n": 10, "ms": 100, "rows": [[5, None, 0]], "fine": True}},
            flows(12, "e", "d"), {}, flows(15, "g"), {"rate": None, "start": "y"},
            {"heard": {"n": 11, "ms": 100, "rows": [None], "fine": False}},
            flows(16, "i", "h", "G"),                              # it says some of them again
            flows(4, "z"), flows(5, "q", ms=200)]                  # it has begun anew
    got = browse(page(VIEWS["names"]), """
        const got = []; window.Radio.part("air", { pulse: v => got.push(v) });
        D.sent.forEach(pulse); return got;""", sent=sent)
    rows = [p["flow"]["rows"] for p in got]
    assert rows == [list("cba"), list("edcba"), list("edcba"), ["g", "", "", *"edcba"],
                    ["g", "", "", *"edcba"], ["g", "", "", *"edcba"],
                    ["i", "h", "G", "", *"edcba"], ["z"], ["q"]]
    assert [p["flow"]["n"] for p in got] == [10, 12, 12, 15, 15, 15, 16, 4, 5]
    assert [(p["rate"], p["start"]) for p in got[3:5]] == [(9.4, "x"), (None, "y")]
    assert got[4]["heard"]["rows"] == [[5, None, 0]] and got[4]["heard"]["fine"] is True
    assert got[5]["heard"] == {"n": 11, "ms": 100, "rows": [None, [5, None, 0]], "fine": False}


@needs_node
def test_a_flow_never_grows_beyond_400_rows_and_a_new_connection_begins_anew(page):
    got = browse(page(VIEWS["names"]), """
        const got = []; window.Radio.part("air", { pulse: v => got.push(v.flow.rows) });
        for (let n = 1; n <= 450; n++) pulse({ flow: { n, ms: 100, rows: ["r" + n] } });
        pulse({ flow: { n: 100000, ms: 100, rows: ["far"] } });
        const said = [got[449].length, got[449][0], got[449][399], got[450].length, got[450][0], got[450][1], got[450][399]];
        document.hidden = true; window.on.scroll(); later(300);              // he goes to another tab ...
        document.hidden = false; window.on.scroll(); later(300);             // ... and comes back
        pulse({ flow: { n: 100001, ms: 100, rows: ["new"] } });
        return [said, got.at(-1), streams.length];""")
    assert got == [[400, "r450", "r51", 400, "far", "", ""], ["new"], 2]


@needs_node
def test_after_three_seconds_without_a_word_the_script_is_told_and_nothing_is_lost(page):
    """The connection was only slow: what comes then builds on what this page had."""
    got = browse(page(VIEWS["names"]), """
        const got = []; window.Radio.part("air", { pulse: v => got.push(v && v.flow.rows) });
        pulse({ flow: { n: 5, ms: 100, rows: ["a"] } }); pass(2000); pass(2000); pass(2000);
        pulse({ flow: { n: 6, ms: 100, rows: ["b"] } });
        return got;""")
    assert got == [["a"], None, ["b", "a"]]


@needs_node
def test_the_picture_flows_downwards_a_little_behind_the_newest_row(page):
    """One bright row every second: it stands 20 pixels lower after each second, never jumps, and
    uneven arrival does not show."""
    out = browse(page(VIEWS["names"]), """
        const bright = "-" + "0".repeat(36) + "K".repeat(44) + "---", dark = "-" + "0".repeat(80) + "---";
        const line = n => n % 10 ? dark : bright, all = n => Array.from({ length: 120 }, (_, i) => line(n - i));
        let n = 1000, next = 0; const g = at("canvas").getContext("2d"), places = [], tops = [];
        pulse({ ...D.minute, flow: { n, ms: 100, rows: all(n) } });
        const wait = [40, 160, 100, 20, 180, 100, 250, 10, 40, 100];         // ms until the next pulse
        let begun = clock_, due = clock_ + 40, k = 0;
        run(6000, () => {
          if (clock_ >= due) { due += wait[++k % 10]; const now = 1000 + Math.floor((clock_ - begun) / 100), rows = [];
            for (let i = now; i > n; i--) rows.push(line(i)); if (rows.length) { n = now; pulse({ flow: { n, ms: 100, rows } }); } }
          const seen = []; for (let y = 65; y < 265; y++) if (g.at(40 * 7 + 1, y) !== "rgb(21,29,44)" && (y === 65 || g.at(40 * 7 + 1, y - 1) === "rgb(21,29,44)")) seen.push(y - 65);
          places.push(seen);
        });
        return { places, still: g.at(40 * 7 + 1, 68) !== null, waiting: frames.length };
        """, minute=minute(row()))
    seen = [p for p in out["places"][150:] if p]                   # it has found its distance
    assert all(b - a == 20 for p in seen for a, b in zip(p[1:], p[2:]))     # evenly spaced
    first = [p[1] for p in seen]                                   # the second one from the top
    steps = [b - a for a, b in zip(first, first[1:])]
    assert all(0 <= s <= 2 or s < -15 for s in steps), steps       # down in small steps; the next one
    moved = sum(s for s in steps if s > 0)
    assert 80 <= moved <= 100                                      # 4.5 seconds, 20 pixels each
    assert out["waiting"] == 1                                     # one drawing at a time


@needs_node
def test_nothing_is_drawn_while_nobody_can_see_it_or_it_does_not_run(page):
    out = browse(page(VIEWS["names"]), """
        const said = [], n = () => { run(100); return frames.length; };
        const tenth = k => pulse({ flow: { n: 1000 + k, ms: 100, rows: [D.minute.flow.rows[0]] } });
        pulse(D.minute); said.push(n());
        top_ = 2000; tenth(1); run(100); said.push(n());          // scrolled past
        top_ = 0; tenth(2); said.push(n());                       // back again
        send(D.views.scan); said.push(n());                       // paused
        send(D.views.names); said.push(n());
        pass(4000); said.push(n());                               // the box does not answer
        return said;""", minute=minute(row(), flow=[row()] * 100))
    assert out == [1, 0, 1, 0, 1, 0]


@needs_node
def test_with_less_motion_it_changes_twice_a_second_and_does_not_flow(page):
    out = browse(page(VIEWS["names"]), """
        const g = at("canvas").getContext("2d"), top = () => g.at(37 * 7 + 1, 65);
        pulse(D.minute); const said = [frames.length, timers.filter(t => t[1] === 500).length, top()];
        pulse({ flow: { n: 1001, ms: 100, rows: [D.bright] } }); said.push(top());
        clock_ += 500; later(500); said.push(top(), g.at(37 * 7 + 1, 60), timers.filter(t => t[1] === 500).length);
        return said;""", minute=minute(row(), flow=[row()] * 100), bright=row(_37="K"), still=True)
    dark, bright = "rgb(21,29,44)", "rgb(189,242,250)"
    assert out == [0, 1, dark, dark, bright, "rgb(34,211,238)", 2]


@needs_node
def test_the_bars_are_the_last_second_and_a_mark_sinks_from_the_highest(page):
    """Ten tenths busy of ten is the whole height; a second later the bar is gone, its mark is not."""
    out = browse(page(VIEWS["names"]), """
        const g = at("canvas").getContext("2d"), x = 37 * 7 + 1, said = [];
        const look = () => { const col = Array.from({ length: 64 }, (_, y) => g.at(x, y));
          return [col.filter(c => c === "rgb(34,211,238)").length, col.indexOf("#5BE6F7")]; };
        let n = 1000; pulse({ ...D.minute, flow: { n, ms: 100, rows: Array(100).fill(D.busy) } }); run(1500); said.push(look());
        const go = ms => run(ms, () => { if (Math.floor((clock_ - 1.8e12 - 1500) / 100) > n - 1000) pulse({ flow: { n: ++n, ms: 100, rows: [D.dark] } }); });
        go(2500); said.push(look()); go(3000); said.push(look()); go(5000); said.push(look());
        return said;""", minute=minute(row()), busy=row(_37="K"), dark=row())
    (full, top), (bar1, mark1), (bar2, mark2), (bar3, mark3) = out
    assert full == 60 and top == 3
    assert bar1 == bar2 == bar3 == 0
    assert 3 < mark1 < mark2 < 64 and mark3 == -1


@needs_node
@pytest.mark.parametrize("rates, said", [
    ([9.4], "9 looks a second"), ([9.4, 9.6, 9.4], "9 looks a second"),
    ([9.4, 5.6], "6 looks a second"), ([1.6], "2 looks a second"), ([1.0], "1 look a second"),
    ([0.5], "A look every 2 seconds"), ([None], ""), ([0], ""), (["9"], "")])
def test_it_says_how_often_it_looks(page, rates, said):
    out = browse(page(VIEWS["names"]), """
        D.rates.forEach(rate => pulse({ ...D.minute, rate }));
        const now = at("rate").words(); send(D.views.scan); return [now, at("rate").words()];
        """, minute=minute(row()), rates=rates)
    assert out == [said, ""]


@needs_node
def test_why_it_is_slower_stands_beside_it(page):
    slow = "Slower for ten minutes: the board was losing frames."
    out = browse(page(VIEWS["names"]), """
        pulse(D.minute); send({ ...D.views.names, pace_note: D.slow });
        const said = [at("pace").words()]; send(D.views.names); said.push(at("pace").words()); return said;
        """, minute=minute(row()), slow=slow)
    assert out == [slow, ""]


# --------------------------------------------------------------------------- Wi-Fi heard here
@needs_node
def test_how_much_wifi_is_heard(page):
    """The number is the mean of the last second; the scale is round; a tenth with a disconnect
    message has a mark in the colour of a warning; what is not known is a gap and never a zero."""
    rows = [[200, 40_000, 0]] * 5 + [[300, 60_000, 0]] * 5 + [[900, 90_000, 2]] + [None] * 10 \
        + [[100, 8000, 0]] * 279
    out = browse(page(VIEWS["names"]), """
        const said = [at("heard").hidden];
        pulse(D.minute); pulse({}); run(600);
        const g = at("graph").getContext("2d"), marks = g.boxes.filter(b => b[4] === "#FBBF24"), line = g.drawn;
        const gaps = line.slice(1).filter((p, i) => line[i][0] - p[0] > 3).length;
        said.push(at("heard").hidden, at("fps").words(), at("bytes").words(), at("ticks").words(), at("then").words(),
          at("coarse").hidden, at("kicks").hidden, marks.length, gaps, Math.max(...line.map(p => p[0])) <= at("graph").width,
          Math.min(...line.map(p => p[1])), Math.max(...line.map(p => p[1])));
        at("plot").on.pointermove({ clientX: 1 + 610 * (1 - 10.2 / 300) }); said.push(at("then").words(), at("cross").hidden);
        at("plot").on.pointermove({ clientX: 1 + 610 * (1 - 15.5 / 300) }); said.push(at("then").words());
        at("plot").on.pointerleave({}); said.push(at("cross").hidden);
        send(D.views.scan); said.push(at("fps").words(), at("bytes").words(), at("heard").className);
        return said;""", minute=minute(row(), flow=[row()], heard=rows))
    before, hidden, fps, size, ticks, most, coarse, kicks, marks, gaps, inside, high, low = out[:13]
    assert before is True and hidden is False and (fps, size) == ("250", "50 KB a second")
    assert ticks == "1,000 500 0" and most == "Highest in these 30 seconds: 900 frames a second"
    assert coarse is True and kicks is False and marks == 2 and gaps == 1 and inside   # and its shade
    assert 2 <= high < 20 and 90 < low < 110                       # 900 and 100 of 1,000
    assert out[13:] == ["1 s ago: 900 frames a second, 90 KB a second, 2 disconnect messages", False,
                        "2 s ago: not known", True, "–", "", "air-heard air-js old"]


@needs_node
def test_without_the_addition_it_says_that_it_is_coarse(page):
    html = page(VIEWS["names"])
    out = browse(html, """
        pulse(D.minute); const said = [at("fps").words(), at("bytes").words(), at("kicks").hidden, at("coarse").words()];
        streams.at(-1).on.live({ data: JSON.stringify({ running: true, at: 5, board: { addition: true, channel: 6 }, parts: { air: D.views.names } }) });
        said.push(at("coarse").words(), at("where").words()); return said;
        """, minute=minute(row(), heard=[[73, None, 0]] * 300, fine=False))
    assert out == ["73", "", True, "A new value comes only every 5 seconds. For ten a second the "
                   "board needs the radio addition.",
                   "At the moment a new value comes only every 5 seconds.", ", here on channel 6"]


@needs_node
def test_the_scale_grows_at_once_and_shrinks_only_with_much_room(page):
    out = browse(page(VIEWS["names"]), """
        const said = []; let n = 1000;
        for (const v of [80, 150, 480, 6200, 1900, 1500, 30, 0]) {
          pulse({ ...D.minute, heard: { n: n += 500, ms: 100, rows: Array(300).fill([v, null, 0]), fine: true } });
          run(100); said.push(at("ticks").children[0].words());
        }
        return said;""", minute=minute(row()))
    assert out == ["100", "200", "1,000", "10,000", "3,000", "2,000", "100", "100"]


@needs_node
def test_hostile_flows_draw_nothing_and_break_nothing(page):
    mess = [{"flow": EVIL, "heard": 7}, {"flow": {"n": EVIL, "ms": 100, "rows": [EVIL]}},
            {"flow": {"n": -5, "ms": 100, "rows": ["0"]}}, {"flow": {"n": 5.5, "ms": 100, "rows": []}},
            {"flow": {"n": 5, "ms": 0, "rows": ["0"]}}, {"flow": {"n": 5, "ms": 100, "rows": [EVIL, 5, None, {}]}},
            {"heard": {"n": 5, "ms": 100, "rows": [EVIL, [EVIL], [-1, -1, -1], [1e300, 1e300, 1], {}]}},
            {"heard": {"n": 6, "ms": 100, "rows": [[5, EVIL, EVIL]], "fine": EVIL}, "rate": EVIL}]
    out = browse(page(VIEWS["names"]), """
        D.mess.forEach(p => { pulse(p); run(100); });
        return [page.all().filter(n => n.tag === "img").length, at("fps").words(), at("bytes").words(), at("rate").words()];
        """, mess=mess)
    assert out == [0, "5", "", ""]


# --------------------------------------------------------------------------- with the real part
@needs_node
@pytest.mark.parametrize("addition", [False, True])
def test_the_page_understands_what_the_real_feature_sends(page, tmp_path, addition):
    lab = Lab(tmp_path, part_air.AirPart, addition=addition)
    play(lab, download=11)
    lab.run(6)
    assert set(lab.view("air")) == set(VIEWS["never"])
    lab.ask("air", "start")
    pulses = lab.watch("air", 40)
    v = lab.view("air")
    assert v["state"] == "ok" and v["labels"]
    assert set(pulses[-1]) == set(minute(flow=[], heard=[], rate=9.4, pace="fast"))
    assert set(pulses[-1]["heard"]) == {"n", "ms", "rows", "fine"}
    out = browse(page(VIEWS["never"]), """
        send(D.real); D.pulses.forEach(p => { pulse(p); run(100); });
        at("numbers").open = true; at("numbers").on.toggle();
        const c = at("canvas"), g = c.getContext("2d");
        return [at("names").words(), at("chip").words(), at("table").children.map(tr => tr.words()),
                g.at(62 * 7 + 1, 272), g.drawn.length, at("rate").words(), at("fps").words(), at("kicks").hidden,
                Array.from({ length: 200 }, (_, y) => g.at(62 * 7 + 1, 65 + y)).filter(c => c !== "hatch" && c !== "rgb(21,29,44)").length];
        """, real=v, pulses=pulses)
    names, chip, table, colour, line, rate, frames, coarse, fast = out
    assert "look" in rate and 0 < int(frames.replace(",", "")) and coarse is (not addition)
    assert fast > 10                                               # the upper zone has it as well
    assert all(x["name"] in names and x["about"] in names for x in v["labels"]) and chip == ""
    assert table[1].startswith("6, yours ") and int(table[2].split()[1]) > 40
    assert colour not in ("hatch", "rgb(21,29,44)") and line == 80
