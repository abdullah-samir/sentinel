# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Jamming alarm" of the page Radio: what the server writes in every state, and
that the script turns any state into any other exactly as the server would have written it."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from itertools import combinations
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jinja2 import Environment, FileSystemLoader

from core.config import Config
from core.radio import jam_far_words as F, jam_words as W
from core.radio.parts import complete
from tests.radio.test_base_shown import _Running

STATIC = Path(__file__).resolve().parents[2] / "dashboard" / "static"
EVIL = "<img src=x onerror=alert(1)>\"'`</script>\u202e" + "W" * 90
READONLY = "Read-only mode. It looks by itself every 15 minutes."
AIR = "What is it? The live picture of the air may name it."
FILL = {"ch": 6, "own": 11, "h": "5 h", "look": "Last look at 14:02.", "day": "today 13:20",
        "at": "14:02", "took": "4 min", "cause": "Strong signals", "n": 3, "need": 6,
        "quiet": "13:24", "seen": "14:07", "what": "Nothing heard, reason unclear"}
SILENT = {"start", "scan", "after_scan", "scan_alarm", "carried", "channel",
          "off"}                           # nothing is judged
NO_LOOK = {"start", "scan", "after_scan", "scan_alarm", "off", "used", "no_sweeps"}
VERDICTS = ("strong", "reserved", "router_off", "unclear")


def sign(key, n, usual, word="usual", bad=False, about=None):
    name, what = W.SIGNS[key]
    value, text = W.VALUE[key]
    return {"key": key, "name": name, "word": word, "value": value.format(n=n, ch=6), "bad": bad,
            "text": text.format(n=n, ch=6), "usual": W.USUAL[key].format(n=usual, ch=6),
            "about": (about or what).format(ch=6)}


CALM = [sign("heard", 62, 30), sign("router", 97, 94), sign("strong", 12, 30),
        sign("reserved", 3, 50)]


def view(name, **more):
    """What the engine would show in this state."""
    state, level, headline, why = W.STATES[name]
    learning = state == "learning"
    signs = [] if name in SILENT else [CALM[0], CALM[2]]
    v = {"state": state, "level": level, "headline": headline.format(**FILL),
         "why": why.format(**FILL), "at": 5.0, "since": None, "channel": 6, "own_channel": 6,
         "verdict": name if name in VERDICTS else None if learning or not signs else "clear",
         "can_look": name not in NO_LOOK, "checking": False, "looked_at": 5.0,
         "learned_h": 3 if learning else 6, "need_h": 6, "todo": list(W.TODO.get(name, ())),
         "signs": [{**s, "word": "", "usual": ""} for s in signs] if learning else signs,
         "summary": W.summary(["" if learning else s["word"] for s in signs]),
         "not_measured": W.NO_ADDITION if signs else "", "last_alarm": None}
    return complete({**v, **more}, 5.0)


def heard(*several):
    return {"signs": list(several), "summary": W.summary([s["word"] for s in several])}


LAST = {"from": 1.0, "to": 2.0, "verdict": "strong",
        "text": W.LAST.format(at="Thu 22:10", took="4 min", cause="Strong signals")}
VIEWS = {name: view(name) for name in W.STATES}
VIEWS["strong"] = view("strong", last_alarm=LAST, **heard(
    sign("heard", 3, 30, "little", True), sign("strong", 98, 30, "many", True)))
VIEWS["reserved"] = view("reserved", **heard(
    sign("heard", 9, 30, "little", True), sign("router", 41, 94, "half", True), CALM[2],
    sign("reserved", 96, 50, "much", True)), not_measured="")
VIEWS["router_off"] = view("router_off", not_measured="", **heard(
    CALM[0], sign("router", 0, 94, "none", True), CALM[2], CALM[3]))
VIEWS["unclear"] = view("unclear", **heard(sign("heard", 0, 30, "none", True), CALM[2]))
VIEWS["partly"] = view("partly", not_measured="", **heard(
    CALM[0], sign("router", 48, 94, "half", True), CALM[2], CALM[3]))
VIEWS["deaf"] = view("deaf", **heard(sign("heard", 0, 30, "none", True), CALM[2]))
VIEWS["good"] = view("nothing", level="good", not_measured="", last_alarm=LAST, **heard(*CALM))
VIEWS["scan_alarm"] = view("scan_alarm", verdict="strong", todo=list(W.TODO["strong"]))
VIEWS["energy"] = view("nothing", **heard(
    CALM[0], sign("strong", 98, 30, "many", about=W.ALONE)))
VIEWS["checking"] = view("nothing", checking=True)
VIEWS["no board"] = complete({"state": "unavailable", "why": "Plug the board in.", "level": "warn",
                              "headline": "No sensor board", "last_alarm": LAST}, 5.0)
VIEWS["error"] = complete({"state": "error", "why": "It is tried again in a minute."}, 5.0)
VIEWS["hostile"] = {**{k: EVIL for k in ("headline", "why", "summary", "not_measured")},
                    "state": "ok", "level": "bad", "verdict": "strong", "can_look": True,
                    "todo": [EVIL, EVIL], "last_alarm": {"text": EVIL}, "at": 5.0,
                    "signs": [{k: EVIL for k in ("key", "name", "word", "value", "text", "usual",
                                                 "about")} | {"bad": True}]}


def far(name, **more):
    """What the stick for 5 GHz has noticed, in this state of ``jam_far_words``."""
    state, level, headline, why = F.STATES[name]
    fill = {**FILL, "ch": 36, "at": "13:58", "ear": "No USB stick for 5 GHz is plugged in."}
    signs = [] if state != "ok" else [sign("heard", 62, 30), sign("reserved", 3, 50)]
    return {"state": state, "level": level, "headline": headline.format(**fill),
            "why": why.format(**fill), "todo": list(F.TODO.get(name, ())), "signs": signs,
            "summary": W.summary([s["word"] for s in signs]), "last": "", **more}


VIEWS |= {f"far {name}": view("nothing", far=far(name)) for name in F.STATES}
VIEWS["far last"] = view("strong", far=far("nothing", last=F.LAST.format(
    at="Today 09:10", what=F.WHAT["unclear"], took="4 min")))
VIEWS["far hostile"] = view("nothing", far={k: EVIL for k in (
    "headline", "why", "summary", "last", "level")} | {"todo": [EVIL], "signs": [
        {"name": EVIL, "word": EVIL, "text": EVIL, "usual": EVIL, "about": "", "bad": True}]})


class _Jam(_Running):
    pulses = {}

    def __init__(self, v):
        super().__init__({"jam": v} if v else {})

    def live(self):
        return {**super().live(), "titles": {"jam": "Jamming alarm"}}


class _Tree(HTMLParser):
    """HTML as nested lists: ``[tag, attributes, [children]]``, a text as a string."""
    EMPTY = {"meta", "link", "input", "br", "img", "hr", "path", "circle", "rect", "line", "use",
             "polyline", "polygon", "ellipse"}

    def __init__(self, html):
        super().__init__()
        self.root = ["html", {}, []]
        self.open = [self.root]
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        node = [tag, {k: v or "" for k, v in attrs}, []]
        self.open[-1][2].append(node)
        if tag not in self.EMPTY:
            self.open.append(node)

    def handle_endtag(self, tag):
        while len(self.open) > 1 and tag in [n[0] for n in self.open[1:]]:
            if self.open.pop()[0] == tag:
                break

    def handle_data(self, data):
        self.open[-1][2].append(data)


def find(node, test):
    if not isinstance(node, str):
        if test(node):
            yield node
        for child in node[2]:
            yield from find(child, test)


def text(node, hidden=False):
    """What a person can read there (or everything)."""
    if isinstance(node, str):
        return node
    if not hidden and ("hidden" in node[1] or "data-why" in node[1]):      # see jam.css
        return ""
    return re.sub("[ \n]+", " ", " ".join(text(c, hidden) for c in node[2])).strip()


@pytest.fixture(scope="module")
def section(tmp_path_factory):
    """What the server writes: the section, what the scripts need of the page, all of it."""
    from dashboard.app import create_app
    from dashboard.auth import hash_password
    from dashboard.config import DashConfig
    root = tmp_path_factory.mktemp("jam")
    config = Config(root=root)
    config.results_dir.mkdir(parents=True)
    app = create_app(config, DashConfig(user="admin", password_hash=hash_password("pw"),
                                        secret="s" * 32, readonly=False,
                                        path=root / "data" / "dashboard.json"))
    web, drawn = TestClient(app), {}
    token = re.search(r'name="csrf" value="([^"]+)"', web.get("/login").text).group(1)
    web.post("/login", data={"username": "admin", "password": "pw", "csrf": token})

    def draw(v, readonly=False):
        app.state.radio, app.state.dash_config.readonly = _Jam(v), readonly
        page = web.get("/radio").text
        tree = _Tree(page).root
        part, *rest = [next(find(tree, lambda n, i=i: n[1].get("id") == i)) for i in (
            "radio-jam", "radio-board", "radio-said", "radio-live")]
        tile = find(tree, lambda n: n[1].get("data-tile") == "jam")
        return part, ["main", {}, [part, *rest, *tile]], page

    def get(v, readonly=False):
        key = json.dumps([v, readonly])
        if key not in drawn:
            drawn[key] = draw(v, readonly)
        return drawn[key]
    return get


def place(part, name):
    return next(find(part, lambda n: n[1].get("data-jam") == name))


# --------------------------------------------------------------------------- #
# without JavaScript
# --------------------------------------------------------------------------- #
def test_every_state_is_told_without_a_script(section):
    for name, v in VIEWS.items():
        if "hostile" in name:
            continue
        part, _, _ = section(v)
        words = text(part)
        both = (v.get("far") or {}).get("headline") == v["headline"]    # once for each band
        assert words.count(v["headline"]) == 1 + both and words.count(v["why"]) == 1, name
        for sentence in v.get("todo") or []:
            assert sentence in words, name
        for s in v.get("signs") or []:
            assert s["text"] in words and s["usual"] in words, name
        assert (v.get("not_measured") or "") in words
        assert ("Last alarm: Thu 22:10" in words) == bool(v.get("last_alarm")), name
        assert "None" not in words and "undefined" not in words
        assert not list(find(part, lambda n: n[0] == "button")), name       # it could do nothing


def test_5_ghz_is_told_beside_it_and_only_where_somebody_listens(section):
    part, _, _ = section(VIEWS["nothing"])
    assert "5 GHz" in text(part) and "On 5 GHz" not in text(part)       # only that nobody does
    assert "hidden" in place(part, "far")[1] and "hidden" in place(part, "both")[1]
    for name in F.STATES:
        v = VIEWS[f"far {name}"]
        part, _, _ = section(v)
        words = text(part)
        assert f"On 5 GHz: {v['far']['headline']}" in words and v["far"]["why"] in words, name
        assert "It watches 2.4 GHz only" not in words, name
        assert all(t in words for t in v["far"]["todo"]), name
        assert "hidden" not in place(part, "farline")[1]
    part, _, _ = section(view("unclear", far=far("unclear", headed=True)))     # the head says it
    assert "hidden" in place(part, "farline")[1] and "hidden" not in place(part, "fartodo")[1]
    part, _, page = section(VIEWS["far hostile"])
    assert "<img src=x" not in page
    assert "Today 09:10, for 4 min. Nothing was heard on 5 GHz." in text(
        section(VIEWS["far last"])[0])


def test_an_alarm_is_framed_and_its_signs_are_open(section):
    for name, frame, opened in (("strong", "banner err", True), ("router_off", "banner warn", True),
                                ("nothing", "", False), ("energy", "", False),
                                ("learning", "", True), ("partly", "", True)):
        part, _, _ = section(VIEWS[name])
        assert place(part, "now")[1]["class"] == f"jam-now {frame}".strip(), name
        assert ("open" in place(part, "hears")[1]) is opened, name


def test_calm_is_short_and_a_state_without_signs_shows_no_list(section):
    part, _, _ = section(VIEWS["off"])
    assert text(part) == ("Jamming alarm Switched off Switch it on in the dashboard: Settings, "
                          "Radio.")
    part, _, _ = section(VIEWS["scan"])
    assert "What it" not in text(part)


def test_what_a_sign_is_stands_there_once(section):
    part, _, _ = section(VIEWS["energy"])
    heard, strong = place(part, "signs")[2]
    assert text(heard) == ("Wi-Fi heard usual 62 messages a second on channel 6, of all networks. "
                           "Under 30 is unusual.")
    assert text(strong).endswith(W.ALONE) and "jam-odd" not in strong[2][1][1]["class"]


def test_the_learning_bar_follows_the_hours(section):
    def width(**hours):
        part, _, _ = section(view("learning", **hours))
        return place(part, "bar")[2][0][1]["style"]
    assert width() == "width:50%" and width(learned_h=0) == "width:0%"
    assert width(learned_h=99) == "width:100%" and width(learned_h=None) == "width:0%"


def test_a_hostile_text_stays_a_text(section):
    part, _, page = section(VIEWS["hostile"])
    assert "<img src=x" not in page
    assert not list(find(_Tree(page).root, lambda n: "onerror" in n[1]))
    assert text(part).count(EVIL[:28]) == 11       # each of its places, `about` like `text` once


def test_the_link_to_the_air_needs_that_section_and_a_strong_signal_now(section):
    from dashboard import radio
    jam = [s for s in radio.sections(_Jam(VIEWS["strong"]).live() | {"why": ""})
           if s["key"] == "jam"]
    for others, there in (([], False), ([{**jam[0], "key": "air"}], True)):
        env = Environment(loader=FileSystemLoader(STATIC.parent / "templates"), autoescape=True)
        draw = env.get_template("radio/jam.html").render
        for name in ("strong", "unclear", "scan_alarm"):
            part = _Tree(draw(v=VIEWS[name], key="jam", sections=jam + others)).root
            assert (AIR in text(part)) is (there and name == "strong"), name


def test_a_read_only_page_has_no_button_and_promises_only_what_happens(section):
    for name in VIEWS:
        part, _, _ = section(VIEWS[name], readonly=True)
        assert not list(find(part, lambda n: n[1].get("data-jam") == "acts"))
        by_itself = name not in SILENT | NO_LOOK | {"no board", "error"}
        assert (READONLY in text(part)) is by_itself, name


def test_no_word_soothes_or_accuses(section):
    words = " ".join(text(section(v)[0], hidden=True) for k, v in VIEWS.items() if k != "hostile")
    words = words.replace("Jamming alarm", "")
    assert not re.search(r"\b(safe|clear|jam\w*|attack\w*|neighbou?r\w*|beacons?|frames?|nRF24)\b",
                         words, re.I)
    assert "!" not in words and not re.search(r"\d\d:\d\d:\d\d|\d\.\d(?! GHz)", words)


# --------------------------------------------------------------------------- #
# with it
# --------------------------------------------------------------------------- #
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# As much of a browser as core.js and jam.js use. `written`: every element that was written to.
BROWSER = r"""
let written = [], streams = [], asked = [], timers = [], answer = { ok: true, words: "Looking." };
class Node {
  constructor(tag, attrs = {}, kids = []) {
    this.tag = tag; this.attrs = { ...attrs }; this.kids = []; this.on = {}; this.style = {};
    this.dataset = {};
    for (const k in attrs) if (k.startsWith("data-")) this.dataset[k.slice(5)] = attrs[k];
    if (attrs.style) this.style.width = attrs.style.replace("width:", "");
    this.kids = kids.map(k => typeof k === "string" ? k : new Node(...k));
  }
  get children() { return this.kids.filter(k => typeof k !== "string"); }
  get firstElementChild() { return this.children[0]; }
  get lastElementChild() { return this.children.at(-1); }
  get firstChild() { return this.kids[0]; }
  appendChild(k) { written.push(this); this.kids.push(k); return k; }
  removeChild(k) { written.push(this); this.kids.splice(this.kids.indexOf(k), 1); }
  get textContent() {
    return this.kids.map(k => typeof k === "string" ? k : k.textContent).join(""); }
  set textContent(t) { written.push(this); this.kids = t === "" ? [] : [String(t)]; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  setAttribute(k, v) { written.push(this); this.attrs[k] = String(v); }
  get className() { return this.attrs.class || ""; }
  set className(c) { this.setAttribute("class", c); }
  all() { return this.children.flatMap(k => [k, ...k.all()]); }
  fits(css) {
    const m = css.match(/^\[([\w-]+)(?:="(.*)")?\]$/);
    return m ? m[1] in this.attrs && (m[2] === undefined || this.attrs[m[1]] === m[2])
      : css[0] === "." ? this.className.split(" ").includes(css.slice(1)) : this.tag === css;
  }
  querySelectorAll(css) { return this.all().filter(n => n.fits(css)); }
  querySelector(css) { return this.querySelectorAll(css)[0] || null; }
  addEventListener(what, fn) { this.on[what] = fn; }
  click() { this.on.click && this.on.click({}); }
  getBoundingClientRect() { return { top: 0, bottom: 10 }; }
  seen() {                                   // the page as a person gets it, for comparing
    if (this.dataset.jam === "acts") return ["the button is the script's own"];
    const a = { ...this.attrs }; delete a.style;
    if (this.tag === "i") a.width = this.style.width;
    if (a.class !== undefined && !a.class) delete a.class;
    const out = [];
    for (const k of this.kids) {
      const one = typeof k === "string" ? k.replace(/\s+/g, " ") : k.seen();
      if (typeof one === "string" && typeof out.at(-1) === "string") out.push(out.pop() + one);
      else if (one !== "" && one !== " ") out.push(one);
    }
    return [this.tag, Object.fromEntries(Object.entries(a).sort()), out];
  }
}
for (const flag of ["hidden", "open"]) Object.defineProperty(Node.prototype, flag, {
  get() { return flag in this.attrs; },
  set(yes) { written.push(this); if (yes) this.attrs[flag] = ""; else delete this.attrs[flag]; } });
let document, window;
function load(tree) {
  const page = new Node(...tree); streams = []; asked = []; timers = [];
  document = { hidden: false, addEventListener() {}, createElement: t => new Node(t),
    getElementById: id => page.all().find(n => n.attrs.id === id) || null,
    querySelector: css => page.querySelector(css),
    querySelectorAll: css => page.querySelectorAll(css) };
  window = { innerHeight: 900, addEventListener() {}, console };
  const EventSource = class { constructor() { this.on = {}; streams.push(this); }
    addEventListener(w, fn) { this.on[w] = fn; } close() {} };
  const fetch = (url, how) => { asked.push([url, how.body.get("csrf"), how.body.get("args")]);
    return Promise.resolve({ status: 200, json: () => Promise.resolve(answer) }); };
  const run = src => new Function("document", "window", "EventSource", "fetch", "setInterval",
    "setTimeout", "clearTimeout", "location", src)(document, window, EventSource, fetch, () => 0,
    (fn, ms) => timers.push([fn, ms]), () => {}, {});
  run(CORE); run(JAM);
  return document.getElementById("radio-jam");
}
const send = v => streams.at(-1).on.live({ data: JSON.stringify(
  { running: true, at: 5, board: {}, parts: { jam: v } }) });
const settle = async () => { for (let i = 0; i < 20; i++) await null; };
const later = ms => {
  const due = timers.filter(t => t[1] === ms);
  timers = timers.filter(t => t[1] !== ms);
  due.forEach(t => t[0]());
};
const place = (el, name) => el.querySelector(`[data-jam="${name}"]`);
"""


def in_browser(scenario, **data):
    """Run the page's scripts in node: ``scenario`` prints what the test wants to know."""
    sources = {"CORE": (STATIC / "js/radio/core.js").read_text(encoding="utf-8"),
               "JAM": (STATIC / "js/radio/jam.js").read_text(encoding="utf-8")}
    js = BROWSER + ("const D = JSON.parse(require('fs').readFileSync(0)), { CORE, JAM } = D;\n"
                    "(async () => {" + scenario + "})();")
    r = subprocess.run(["node", "-e", js], input=json.dumps({**sources, **data}), text=True,
                       capture_output=True, timeout=300, check=False)
    assert r.returncode == 0 and not r.stderr, r.stderr[-2000:]
    return json.loads(r.stdout)


@needs_node
def test_the_script_turns_every_state_into_every_other_as_the_server_writes_it(section):
    trees = {name: section(v)[1] for name, v in VIEWS.items()}
    # a walk on which every state follows once on every other one
    walk = [name for pair in combinations(VIEWS, 2) for name in pair] + list(VIEWS)[:1]
    out = in_browser("""
      const wrong = [], moved = [], right = {};
      for (const name in D.trees) {
        const el = load(D.trees[name]);
        const mine = el.querySelectorAll("[data-jam]").flatMap(n => [n, ...n.all()]);
        right[name] = JSON.stringify(el.seen());
        written = []; send(D.views[name]);
        if (written.some(n => mine.includes(n))) moved.push(name);
      }
      const el = document.getElementById("radio-jam");
      let before = "";
      for (const name of D.walk) {
        send(D.views[name]);
        const is = JSON.stringify(el.seen());
        if (is !== right[name] && wrong.length < 3) wrong.push([before, name, is, right[name]]);
        before = name;
      }
      console.log(JSON.stringify([wrong, moved]));""", trees=trees, views=VIEWS, walk=walk)
    assert out == [[], []]                 # and the same view again touches nothing at all


@needs_node
def test_look_now_asks_once_and_keeps_its_place(section):
    out = in_browser("""
      const el = load(D.tree), acts = place(el, "acts"), button = acts.querySelector("button");
      const now = () => [button.textContent, button.getAttribute("aria-disabled"), button.hidden,
        acts.children[0] === button];
      const seen = [[acts.hidden, acts.textContent], now()];
      button.click(); button.click(); await settle(); button.click(); seen.push(now());
      send(D.checking); later(3000); button.click(); seen.push(now());
      send(D.calm); seen.push(now());
      send({ ...D.calm, looked: "Looked at 14:07." }); seen.push([acts.children[1].textContent]);
      send(D.scan); seen.push(acts.hidden);
      console.log(JSON.stringify([seen, asked]));""", tree=section(VIEWS["nothing"])[1],
                     checking=VIEWS["checking"], calm=VIEWS["nothing"], scan=VIEWS["scan"])
    (first, *states, looked, hidden), asked = out
    assert looked == ["Looked at 14:07."]           # the answer stands where the hint was
    assert first == [False, "Look nowTakes about 15 seconds. It only listens."] and hidden
    free, busy = ["Look now", "false", False, True], ["Looking", "true", False, True]
    assert states == [free, busy, busy, free]
    assert len(asked) == 1 and asked[0][0] == "/api/radio/jam/check" and asked[0][1]


@needs_node
def test_a_refusal_frees_the_button_and_is_told(section):
    out = in_browser("""
      const el = load(D.tree), button = place(el, "acts").querySelector("button");
      answer = { ok: false, words: D.words };
      button.click(); await settle();
      const said = document.getElementById("radio-said");
      console.log(JSON.stringify([button.textContent, said.textContent]));
      """, tree=section(VIEWS["nothing"])[1], words=W.ANSWERS["scan"])
    assert out == ["Look now", W.ANSWERS["scan"]]


@needs_node
def test_the_list_stays_as_somebody_put_it(section):
    out = in_browser("""
      const el = load(D.tree), fold = place(el, "hears"), seen = [fold.open];
      send(D.strong); seen.push(fold.open); send(D.calm); seen.push(fold.open);
      fold.querySelector("summary").click(); fold.open = true;
      send(D.strong); send(D.calm); seen.push(fold.open);
      console.log(JSON.stringify(seen));""", tree=section(VIEWS["nothing"])[1],
                     strong=VIEWS["strong"], calm=VIEWS["nothing"])
    assert out == [False, True, False, True]


@needs_node
def test_before_the_engine_runs_the_words_of_the_server_stay(section):
    part, tree, _ = section(None)
    said = text(place(part, "now"))
    out = in_browser("""
      const el = load(D.tree);
      console.log(JSON.stringify([place(el, "headline").textContent, place(el, "acts").hidden]));
      """, tree=tree)
    assert out == ["Not running", True] and said.startswith("Not running")


@needs_node
def test_a_read_only_page_gets_no_button_from_the_script(section):
    out = in_browser("""
      const el = load(D.tree), seen = [];
      for (const v of [D.calm, D.carried, D.calm]) {
        send(v); seen.push(place(el, "itself").hidden);
      }
      console.log(JSON.stringify([el.querySelectorAll("button").length, seen]));""",
                     tree=section(VIEWS["nothing"], readonly=True)[1], calm=VIEWS["nothing"],
                     carried=VIEWS["carried"])
    assert out == [0, [False, True, False]]


def test_the_script_never_writes_html():
    js = (STATIC / "js/radio/jam.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|eval", js)
