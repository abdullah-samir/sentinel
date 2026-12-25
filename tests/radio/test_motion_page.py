# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Movement radar" of the page Radio: what the server writes in every state, that
the script writes the same, and that neither ever shows an old answer or a number."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from core.radio.part_motion import ENDED, RUNNING, SCAN
from core.radio.parts import complete
from tests.radio.helpers import Lab
from tests.radio.test_base_shown import _Running, site  # noqa: F401 - site is a fixture

STATIC = Path(__file__).resolve().parents[2] / "dashboard" / "static"
EVIL = "<img src=x onerror=alert(1)>\"'`</script>\u202e" + "W" * 90
LEAD = ("An experiment: notices when something moves between the box and your router. "
        "It misses people who sit still or pass by quickly.")
STEP = "Press the button and step away. You have 20 seconds."
HOUR = [None] * 4 + [0] * 10 + [30, 60, 100] + [None] * 8 + [0] * 30 + [5] * 5      # 48 measured
HOUR_SAID = "Movement in 8 of the 48 minutes it measured. Not measured for 8 minutes."
WORD = {"away": "Step away", "learning": "Learning", "still": "No movement",
        "moving": "Movement", "unsure": "Cannot tell", "paused": "Paused"}
TURNING = ("away", "learning")                  # counting down: no curves yet


def view(state="off", headline="", why="", level="none", **more):
    return complete({"state": state, "headline": headline, "why": why, "level": level, "at": 5.0,
                     "now": "off", "can": False, "ended": False, "to": "your router", "hour": [],
                     "place": "", "pinging": False, **more}, 5.0)


def running(now, **more):
    state, headline, why, level = RUNNING[now]
    return view(state, headline, why.format(to="your router"), level, now=now, pinging=True,
                **{"hour": [] if now in TURNING else HOUR, **more})


def off(reason):
    headline, why = ENDED[reason]
    return view("off", headline, why.format(to="your router"),
                "none" if reason in ("off", "ended") else "warn", can=True, ended=reason != "off")


def blocked(state, headline, why, **more):
    return view(state, headline, why, ended=True, **more)


MISSING = "Needs the radio addition on the board."
FITS = "Nothing else is in the way, as far as the box can tell without it."
RUNS = {now: running(now) for now in RUNNING}
AGAIN = {reason: off(reason) for reason in ENDED}
NO_BUTTON = {
    "missing": blocked("not_installed", "Addition not installed", MISSING, place=FITS),
    "missing, cable": blocked("not_installed", "Addition not installed", MISSING,
                              place="Also in the way: The box reaches your router by cable."),
    "scan": blocked("waiting", "Switched off", SCAN),
    "error": complete({"state": "error", "why": "It is tried again in a minute."}, 5.0)}
VIEWS = {**RUNS, **AGAIN, **NO_BUTTON}
SERIES = [None] * 20 + [.1] * 30 + [None] * 3 + [.9] * 7


def pulse(now, lasts=12, left=None, series=()):
    return {"now": now, "lasts": lasts, "left": left, "series": list(series)}


class _Motion(_Running):
    pulses = {}

    def __init__(self, v):
        super().__init__({"motion": v} if v else {})

    def live(self):
        return {**super().live(), "titles": {"motion": "Movement radar"}}


class _Tree(HTMLParser):
    """HTML as nested lists: ``[tag, attributes, [children]]``, a text as a string."""
    EMPTY = {"meta", "link", "input", "br", "img", "hr", "path", "circle", "rect", "line"}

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


def find(node, **attrs):
    if not isinstance(node, str):
        if all(node[1].get("data-" + k) == v for k, v in attrs.items()):
            yield node
        for child in node[2]:
            yield from find(child, **attrs)


def text(node, script=False):
    """What a person can read there (``script``: with JavaScript, so without <noscript>)."""
    return _text(node, script).strip()


def _text(node, script):
    if isinstance(node, str):
        return node
    if "hidden" in node[1] or node[0] == "style" or script and node[0] == "noscript":
        return ""
    return re.sub("[ \n]+", " ", "".join(_text(c, script) for c in node[2]))


@pytest.fixture
def section(site):  # noqa: F811
    def get(v, readonly=False):
        site.state.radio, site.state.dash_config.readonly = _Motion(v), readonly
        page = site.get("/radio")
        assert page.status_code == 200
        tree = _Tree(page.text).root
        [part] = [n for n in find(tree, part="motion")]
        return part, tree, page.text
    return get


def buttons(part):
    """The buttons that can be seen: {word: is it grey}"""
    return {text(b): "disabled" in b[1] for do in ("on", "off") for b in find(part, do=do)
            if text(b)}


def drawn(part, name):
    [path] = find(part, mo=name)
    return path[1].get("d", "")


# --------------------------------------------------------------------------- #
# without JavaScript
# --------------------------------------------------------------------------- #
def test_every_state_is_told_without_a_script(section):
    for name, v in VIEWS.items():
        part, _, page = section(v)
        words = text(part)
        assert LEAD in words and "Not an alarm system." in words, name
        assert v["why"] in words and "None" not in words and "{" not in words, name
        assert (STEP in words) == (name in AGAIN), name
        assert ("Reach test work without it. " in words) == name.startswith("missing"), name
        assert v.get("place", "") in words
        assert ("need JavaScript" in words) == (name not in NO_BUTTON), name
        now = v.get("now", "off")
        assert ("Last hour" in words) == (now in RUNS and now not in TURNING), name
        assert "Last minute" not in words, "that curve comes from the script"


def test_the_buttons_of_each_state_are_grey_until_the_script_runs(section):
    wanted = {**{n: {"Switch on": True} for n in AGAIN}, **{n: {} for n in NO_BUTTON},
              **{n: {"Learn again": True, "Switch off": True} for n in RUNS},
              **{n: {"Switch off": True} for n in TURNING}}
    assert {name: buttons(section(v)[0]) for name, v in VIEWS.items()} == wanted


def test_the_word_of_the_server_says_when_it_was_true(section):
    for now in RUNS:
        [tile] = find(section(RUNS[now])[0], mo="tile")
        assert text(tile).startswith(WORD[now] + " "), now
        assert ("is-moving" in tile[1]["class"]) == (now == "moving")
        assert "when this page was loaded" in text(tile) or now in ("unsure", "paused"), now


def test_the_hour_is_drawn_and_told(section):
    part, _, _ = section(RUNS["still"])
    [said] = find(part, mo="hour-words")
    assert text(said) == HOUR_SAID
    assert drawn(part, "hour-bars").count("M") == 8 and drawn(part, "hour-calm").count("M") == 48
    assert drawn(part, "hour-holes").count("M") == 12
    assert "M161 100V0h8V100Z" in drawn(part, "hour-bars"), "a minute full of movement"
    assert "M551 100V92h8V100Z" in drawn(part, "hour-bars"), "a little of it can still be seen"


@pytest.mark.parametrize("now,hour,said", [
    ("still", [None] * 60, "No minute with an answer in the last hour."),
    # also right after the learning, when the curve above already shows measured seconds
    ("paused", [None] * 60, "No minute with an answer in the last hour."),
    ("still", [None] * 59 + [0], "No movement noticed in the 1 minute it measured."),
    ("still", [None] * 59 + [7], "Movement in the 1 minute it measured."),
    ("still", [None] * 58 + [0, 0], "No movement noticed in the 2 minutes it measured."),
    ("still", [None] * 57 + [0, None, 9],
     "Movement in 1 of the 2 minutes it measured. Not measured for 1 minute."),
    ("paused", [0] * 50 + [None] * 10,
     "No movement noticed in the 50 minutes it measured. Not measured for 10 minutes.")])
def test_the_sentence_of_the_hour(section, now, hour, said):
    [found] = find(section(running(now, hour=hour))[0], mo="hour-words")
    assert text(found) == said


def test_another_access_point_is_called_by_its_right_name(section):
    part, _, _ = section(running("away", to="your access point"))
    assert text(part).count("your access point") == 3 and "your router" not in text(part)


def test_a_read_only_page_says_on_or_off_and_no_more(section):
    for name, v in {**VIEWS, "cut by the dashboard": view("ok", now="on"),
                    "nothing": None}.items():
        part, _, _ = section(v, readonly=True)
        [why] = [n for n in part[2] if not isinstance(n, str) and "data-why" in n[1]]
        part[2].remove(why)                          # the style beside it hides it
        on = name in RUNS or name == "cut by the dashboard"
        assert text(part) == "Movement radar " + LEAD + " " + (
            "The radar is on. A read-only dashboard says no more about it." if on else
            "The radar is off."), name
        [style] = [n for n in part[2] if n[0] == "style"]
        assert style[2] == ["#radio-motion > [data-why]{display:none}"]
        assert "motion-learn" not in str(part) and not list(find(part, do="on")), name


def test_no_word_promises_or_counts_what_nobody_measured(section):
    for name, v in VIEWS.items():
        part, _, _ = section({**v, "score": 837, "limit": 841, "level_db": 843})
        words = text(part) + json.dumps(json.loads(next(find(part, mo="top"))[1]["data-words"]))
        assert not re.search(r"\b(nobody|no one|intruder|person|safe|all clear|score|the Pi)\b|%|!",
                             words, re.I), name
        assert not re.search(r"837|841|843|\bdBm?\b", str(part)), name


ODD = [{}, {"state": "ok"}, {"now": "off", "can": "yes"}, {"now": ["still"]}, {"now": "reading"},
       {"now": "still"}, {"now": "still", "hour": "x" * 60}, {"now": "still", "hour": {"a": 1}},
       {"now": "moving", "hour": [EVIL, -1, 101, float("inf"), None, {}, 5]},
       {"now": "still", "hour": [0] * 500}, {"now": 7, "place": 7, "to": 7, "hour": 7},
       {"now": "moving", "to": EVIL}, {"now": "on", "can": True}]


def test_an_odd_view_does_not_break_the_page(section):
    for v in ODD:
        part, _, page = section(complete(v, 5.0))
        assert LEAD in text(part) and "<img src=x" not in page, v
    assert drawn(section(complete(ODD[8], 5.0))[0], "hour-bars").count("M") == 1
    assert drawn(section(complete(ODD[9], 5.0))[0], "hour-calm").count("M") == 60


def test_a_hostile_text_stays_a_text(section):
    part, tree, page = section(blocked("unavailable", EVIL, EVIL, place=EVIL))
    assert "<img src=x" not in page and text(part).count("onerror") == 2
    assert not [n for n in find(tree) if "onerror" in n[1]]


# --------------------------------------------------------------------------- #
# with it
# --------------------------------------------------------------------------- #
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# As much of a browser as core.js and motion.js use. `written`: elements that were written to.
BROWSER = r"""
let written = [], streams = [], asked = [], every = [], clock = 1e12, reply = null, active = null;
class Node {
  constructor(tag, attrs = {}, kids = [], up = null) {
    Object.assign(this, { tag, attrs: { ...attrs }, on: {}, up, dataset: {} });
    for (const k in attrs) if (k.startsWith("data-")) this.dataset[k.slice(5)] = attrs[k];
    this.kids = kids.map(k => typeof k === "string" ? k : new Node(...k, this));
  }
  get firstChild() { return this.kids[0]; }
  get textContent() {
    return this.kids.map(k => typeof k === "string" ? k : k.textContent).join("");
  }
  set textContent(t) { written.push(this); this.kids = t === "" ? [] : [String(t)]; }
  set innerHTML(t) { throw new Error("HTML was written"); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  setAttribute(k, v) { written.push(this); this.attrs[k] = String(v); }
  get className() { return this.attrs.class || ""; }
  set className(c) { this.attrs.class = c; }
  get classList() { return { toggle: (c, yes) => {
    const others = this.className.split(" ").filter(x => x && x !== c);
    this.className = others.concat(yes ? c : []).join(" "); } }; }
  all() { return this.kids.flatMap(k => typeof k === "string" ? [] : [k, ...k.all()]); }
  fits(css) {
    const m = css.match(/^\[([\w-]+)(?:="(.*)")?\]$/);
    return m ? m[1] in this.attrs && (m[2] === undefined || this.attrs[m[1]] === m[2])
      : css[0] === "." ? this.className.split(" ").includes(css.slice(1)) : this.tag === css;
  }
  querySelectorAll(css) { return this.all().filter(n => n.fits(css)); }
  querySelector(css) { return this.querySelectorAll(css)[0] || null; }
  closest(css) { return this.fits(css) ? this : this.up && this.up.closest(css); }
  contains(n) { return n === this || !!n && this.contains(n.up); }
  addEventListener(what, fn) { this.on[what] = fn; }
  focus() { if (!this.closest("[hidden]") && !this.disabled) active = this; }
  click() { if (!this.disabled && !this.closest("[hidden]")) { active = this; this.on.click({}); } }
  getBoundingClientRect() { return { top: 0, bottom: 10 }; }
  tree() {
    return [this.tag, this.attrs, this.kids.map(k => typeof k === "string" ? k : k.tree())];
  }
}
for (const flag of ["hidden", "disabled"]) Object.defineProperty(Node.prototype, flag, {
  get() { return flag in this.attrs; },
  set(yes) {
    if (yes === this[flag]) return;
    written.push(this);
    if (yes) this.attrs[flag] = ""; else delete this.attrs[flag];
    if (yes && flag === "disabled" && active === this) active = document.body;   // as Chromium does
  } });
let document, window, body, seen;
function load(tree) {
  const page = new Node(...tree); streams = []; asked = []; every = []; seen = {};
  body = active = page.querySelector("body");
  document = { hidden: false, body, get activeElement() { return active; },
    addEventListener: (w, fn) => { (seen[w] = seen[w] || []).push(fn); },
    getElementById: id => page.all().find(n => n.attrs.id === id) || null,
    querySelector: css => page.querySelector(css),
    querySelectorAll: css => page.querySelectorAll(css) };
  window = { innerHeight: 900, addEventListener() {},
    console: { error: (...a) => { throw a[1]; } } };
  const EventSource = class { constructor() { this.on = {}; streams.push(this); }
    addEventListener(w, fn) { this.on[w] = fn; } close() {} };
  const fetch = (url, how) => new Promise(done => { asked.push([url, how.body.get("args")]);
    reply = a => done({ status: 200, json: () => Promise.resolve(a) }); });
  const NOW = class extends Date { static now() { return clock; } };
  const run = src => new Function("document", "window", "EventSource", "fetch", "setInterval",
    "setTimeout", "clearTimeout", "location", "Date", src)(document, window, EventSource, fetch,
    fn => every.push(fn), () => 0, () => {}, {}, NOW);
  run(CORE); run(MOTION);
  return document.getElementById("radio-motion");
}
const live = v => streams.at(-1).on.live({ data: JSON.stringify(
  { running: true, at: 5, board: {}, parts: { motion: v } }) });
const pulse = p => streams.at(-1).on.pulse({ data: JSON.stringify({ motion: p }) });
const pass = seconds => {
  for (; seconds > 0; seconds--) { clock += 1000; every.forEach(fn => fn()); }
};
const settle = async () => { for (let i = 0; i < 30; i++) await null; };
const mo = (el, name) => el.querySelector(`[data-mo="${name}"]`);
const tile = el => ["word", "count", "small"].map(n => mo(el, n).textContent)
  .concat(mo(el, "tile").className.includes("is-moving"));
"""


def in_browser(scenario, **data):
    """Run the page's scripts in node: what ``scenario`` returns."""
    js = BROWSER + ("const D = JSON.parse(require('fs').readFileSync(0)), { CORE, MOTION } = D;\n"
                    "(async () => {" + scenario + "})().then(r => console.log(JSON.stringify(r)));")
    sources = {name: (STATIC / "js" / "radio" / file).read_text(encoding="utf-8")
               for name, file in (("CORE", "core.js"), ("MOTION", "motion.js"))}
    r = subprocess.run(["node", "-e", js], input=json.dumps({**sources, **data}), text=True,
                       capture_output=True, timeout=60, check=False)
    assert r.returncode == 0 and not r.stderr, r.stderr[-2000:]
    return json.loads(r.stdout)


@needs_node
def test_the_script_turns_every_state_into_what_the_server_writes(section):
    """From off and from a running radar to each state. What the pulse says is left out: the
    tile, the curve of the last minute, and the sentence about movement."""
    pages = {name: section(v) for name, v in VIEWS.items()}
    out = in_browser("""
      return D.names.map(name => ["off", "still"].map(from => {
        const el = load(D.pages[from]);
        live(D.views[name]);
        return el.tree(); }));""", names=list(VIEWS), views=VIEWS,
                     pages={n: pages[n][1] for n in ("off", "still")})
    for name, found in zip(VIEWS, out):
        for part in found:
            for p in (part, pages[name][0]):
                for only in ("tile", "minute", "beside"):
                    for n in find(p, mo=only):
                        n[2].clear()
            assert text(part, True) == text(pages[name][0], True), name
            assert set(buttons(part)) == set(buttons(pages[name][0])), name
            assert not any(buttons(part).values()), "with the script they can be pressed"
            if name in RUNS and name not in TURNING:
                for d in ("hour-bars", "hour-calm", "hour-holes"):
                    assert drawn(part, d) == drawn(pages[name][0], d), (name, d)


@needs_node
def test_the_word_comes_from_the_pulse_and_never_stays_when_it_stops(section):
    out = in_browser("""
      const el = load(D.page), out = [tile(el)];
      for (const p of D.pulses) { pulse(p); out.push(tile(el)); }
      pass(3); out.push(tile(el)); pass(1); out.push(tile(el));
      out.push(["line", "wash"].map(n => mo(el, n).getAttribute("d")));
      pulse(D.pulses[0]); out.push(tile(el));
      document.hidden = true; seen.visibilitychange.forEach(fn => fn()); out.push(tile(el));
      return out;""", page=section(RUNS["still"])[1], pulses=[
        pulse("still", 119), pulse("still", 120), pulse("still", 3600), pulse("moving", 0),
        pulse("unsure"), pulse("paused")])
    reading = ["Reading", "", "", False]
    assert out == [reading, ["No movement", "", "noticed for 119 s", False],
                   ["No movement", "", "noticed for 2 min", False],
                   ["No movement", "", "noticed for over 1 h", False],
                   ["Movement", "", "for 0 s", True],
                   ["Cannot tell", "", "no clear answer yet", False],
                   ["Paused", "", "a scan is running", False],
                   ["Paused", "", "a scan is running", False], reading, ["", ""],
                   ["No movement", "", "noticed for 119 s", False], reading]


@needs_node
def test_the_countdown_and_the_end_of_it(section):
    out = in_browser("""
      const el = load(D.page), out = [], look = () => out.push([...tile(el).slice(0, 3),
        ...["away", "learning", "minute", "hour", "learn"].filter(
          n => !mo(el, n).closest("[hidden]"))]);
      live(D.away); look();
      pulse(D.away20); look(); pulse(D.learn60); look(); pulse(D.learn7); look();
      pulse(D.still); look();                          // the view follows within a second
      live(D.calm); look(); live(D.ended); look();
      return out;""", page=section(AGAIN["off"])[1], away=RUNS["away"], calm=RUNS["still"],
                     away20=pulse("away", 0, 20), learn60=pulse("learning", 0, 60),
                     learn7=pulse("learning", 53, 7), still=pulse("still", 0, None, SERIES),
                     ended=AGAIN["restless"])
    still = ["No movement", "", "noticed for 0 s", "minute", "hour", "learn"]
    assert out[:6] == [["Reading", "", "", "away"], ["Step away", "20", "seconds", "away"],
                       ["Learning", "1:00", "to go", "learning"],
                       ["Learning", "0:07", "to go", "learning"], still, still]
    assert out[6][3:] == []


@needs_node
def test_the_minute_has_gaps_where_nothing_was_measured(section):
    out = in_browser("""
      const el = load(D.page);
      return D.series.map(s => { pulse({ now: "still", lasts: 1, left: null, series: s });
        return ["line", "wash", "holes"].map(n => mo(el, n).getAttribute("d")); });""",
                     page=section(RUNS["still"])[1],
                     series=[SERIES, [None] * 60, [], [.4], ["x", True, -1, 2, None, {}], "no",
                             [1] * 70])
    line, wash, holes = out[0]
    assert line.startswith("M200 87L205 87") and "H500M530 15" in line and line.endswith("H600")
    assert wash.count("Z") == 2 and holes.count("M") == 23
    assert out[1] == out[2] == out[4] == out[5] and out[1][0] == "" and out[1][2].count("M") == 60
    assert out[3][0] == "M590 60L595 60H600", "one value is a short line, on the limit"
    assert out[6][2] == "" and out[6][0].count("L") == 60


@needs_node
def test_movement_that_does_not_end_gets_other_advice(section):
    out = in_browser("""
      const el = load(D.page);
      return D.pulses.map(p => { pulse(p); return mo(el, "beside").textContent; });""",
                     page=section(RUNS["moving"])[1], pulses=[
                         pulse("still"), pulse("moving", 599), pulse("moving", 600)])
    assert out[0] == "" and out[1].startswith("Your hand counts too")
    assert out[2] == ("Not true? Then a fan may be running, or the box was moved: "
                      "learn again.")


@needs_node
def test_the_buttons_ask_only_for_on_and_off_and_wait_for_the_answer(section):
    out = in_browser("""
      const out = [];
      for (const [page, name] of D.presses) {
        const el = load(page), b = mo(el, name);
        b.click(); b.click(); out.push([asked.length, asked[0], b.disabled]);
        await settle(); reply({ ok: false, words: "Not now." }); await settle();
        out.at(-1).push(b.disabled, active === b,
                        document.getElementById("radio-said").textContent);
      }
      return out;""", presses=[(section(AGAIN["off"])[1], "on"),
                               (section(RUNS["still"])[1], "learn"),
                               (section(RUNS["still"])[1], "off")])
    assert out == [[1, [f"/api/radio/motion/{verb}", "{}"], True, False, True, "Not now."]
                   for verb in ("on", "on", "off")]


@needs_node
def test_the_keyboard_stays_in_the_section(section):
    """A button that was pressed goes away; the next key must not begin at the top of the page."""
    out = in_browser("""
      const at = () => active === body ? "" : active.dataset.mo || active.attrs.id, out = [];
      for (const [page, name, then] of D.presses) for (const first of ["view", "answer"]) {
        const el = load(page);
        mo(el, name).focus(); mo(el, name).click();
        const seen = [at()];
        for (const what of [first, first === "view" ? "answer" : "view"]) {
          if (what === "view") live(then);
          else { reply({ ok: true, words: "Done." }); await settle(); }
          seen.push(at());
        }
        out.push(seen);
      }
      const el = load(D.presses[0][0]);                // who is elsewhere is left there
      live(D.presses[0][2]); out.push(at());
      return out;""", presses=[(section(AGAIN["off"])[1], "on", RUNS["away"]),
                               (section(RUNS["away"])[1], "off", AGAIN["off"]),
                               (section(RUNS["still"])[1], "off", NO_BUTTON["scan"])])
    assert out == [["", "", "tile"], ["", "on", "tile"], ["", "", "on"], ["", "off", "on"],
                   ["", "", "radio-motion"], ["", "off", "radio-motion"], ""]


@needs_node
def test_nothing_is_written_when_nothing_has_changed(section):
    out = in_browser("""
      const el = load(D.page), n = []; live(D.view); pulse(D.pulse);
      for (const send of [() => pulse(D.pulse), () => live(D.view),
                          () => pulse({ ...D.pulse, lasts: 13 })]) {
        written = []; send(); n.push(written.filter(e => el.contains(e)).map(e => e.dataset.mo)); }
      return n;""", page=section(RUNS["still"])[1], view=RUNS["still"],
                     pulse=pulse("still", 12, None, SERIES))
    assert out == [[], [], ["small"]]


@needs_node
def test_a_read_only_page_stays_silent_whatever_arrives(section):
    out = in_browser("""
      const el = load(D.page), out = [];
      for (const v of D.views) { live(v); pulse(D.pulse); out.push(el.tree()); }
      return out;""", page=section(AGAIN["off"], readonly=True)[1], pulse=pulse("moving", 5),
                     views=[RUNS["moving"], AGAIN["restless"], view("ok", now="on"), {}])
    for part, on in zip(out, (True, False, True, False)):
        [said] = find(part, mo="readonly")
        assert text(said).startswith("The radar is on." if on else "The radar is off.")
        assert "Movement now" not in str(said) and len(list(find(part, mo="word"))) == 0


@needs_node
def test_odd_and_hostile_data_do_not_stop_the_script(section):
    odd = [v if v != ODD[8] else {"now": "moving", "hour": [EVIL, -1, 101, None, {}, 5]}
           for v in ODD]
    out = in_browser("""
      const el = load(D.page), out = [];
      for (const v of D.odd) { live(v); pulse(D.pulse); out.push(el.textContent); }
      for (const p of [null, {}, { now: 5 }, { now: "off" }, { now: "away", left: "x" },
                       { now: "still", lasts: "x", series: 7 }]) {
        live(D.still); pulse(p); out.push(tile(el)[2]); }
      live(D.evil); out.push(mo(el, "place").textContent, mo(el, "place").kids.length);
      return out;""", page=section(RUNS["still"])[1], odd=odd, pulse=pulse("moving"),
                     still=RUNS["still"], evil=blocked("ok", EVIL, EVIL, place=EVIL))
    assert not any(EVIL in words for words in out[:len(odd)])
    assert out[len(odd):] == ["", "", "", "", "seconds", "noticed for 0 s", EVIL, 1]


def test_the_script_writes_no_html():
    source = (STATIC / "js" / "radio" / "motion.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|eval\(", source)


# --------------------------------------------------------------------------- #
# with the real part
# --------------------------------------------------------------------------- #
def test_the_page_shows_what_the_real_part_says(tmp_path, section):
    lab = Lab(tmp_path, addition=True).run(40)
    assert buttons(section(lab.view("motion"))[0]) == {"Switch on": True}
    assert lab.ask("motion", "on").ok
    assert "Step away" in text(section(lab.view("motion"))[0])
    lab.run(85)
    part, _, _ = section(json.loads(json.dumps(lab.view("motion"))))
    assert "No movement" in text(part) and "No minute with an answer" in text(part)
    assert lab.ask("motion", "off").ok
    assert STEP in text(section(lab.view("motion"))[0])


def test_without_the_addition_the_page_says_what_works(tmp_path, section):
    part, _, _ = section(Lab(tmp_path).run(100).view("motion"))
    assert MISSING in text(part) and FITS in text(part) and buttons(part) == {}
