# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page Radar: what the server writes in every state, that
the script writes the same, and that neither ever shows an old answer or a number."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from core.radio.motion_words import GOES_ON, IS_OFF, PAUSED, RUNNING, goes_on_in, watching
from core.radio.parts import complete
from dashboard.radio import RADAR, scripts
from tests.radio.helpers import Lab
from tests.radio.test_base_shown import _Running, site  # noqa: F401 - site is a fixture

STATIC = Path(__file__).resolve().parents[2] / "dashboard" / "static"
EVIL = "<img src=x onerror=alert(1)>\"'`</script>\u202e" + "W" * 90
LEAD = "An experiment. Who keeps still is found only now and then, by their breath."
STEP = "Every device around joins by itself, nothing has to be prepared."
HOUR = [None] * 4 + [0] * 10 + [30, 60, 100] + [None] * 8 + [0] * 30 + [5] * 5      # 48 measured
HOUR_SAID = "Movement in 8 of the 48 minutes it measured. Not measured for 8 minutes."
WORD = {"begins": "Listening", "still": "Quiet now", "moving": "Movement now", "unsure": "Cannot tell", "paused": "Paused"}


def view(state="off", headline="", why="", level="none", **more):
    return complete({"state": state, "headline": headline, "why": why, "level": level, "at": 5.0,
                     "now": "off", "can": False, "ended": False, "to": "your router", "hour": [],
                     "place": "", "pinging": False, "fitted": False, "hint": "", "disturbed": "",
                     "map": {"points": []}, "looked": False, "beside": False, "lines": [], "found": 0,
                     "using": 0, "waits": 0, "helping": [], "where": "", "places": None, "people": None,
                     "carried": None, "round": None, "teach": None, "exam": None, "many": "", "still": [], "still_say": "",
                     "turning": [], "turning_say": "", "speed": None, "signals": None, "test": None, "watch": None,
                     "question": None, "unread": "", "rooms": rooms(), "alike": [], "ago": {}, "few": [],
                     "plan": {"rev": 0, "rooms": 0, "guess": False, "stamp": "0.0"}, "lit": {"named": "", "also": []}, **more}, 5.0)


def watch(rings=(1, 2, 3), on=4, of=4, only=False, chosen=0, hand=0, quiet="", none=""):
    """Which lines count."""
    return {"rings": list(rings), "only": only, "every": not only and len(rings) == 3, "chosen": chosen, "on": on, "of": of,
            "hand": hand, "none": none, "say": watching(on, of), "quiet": quiet}


def point(key, name="", kind="fixed", x=.5, y=.5, **more):
    stands = None if kind in ("phone", "light") else ""
    asked = None if kind == "light" else {"on": False, "is": "off", "why": "", "left": 0, "asked": 0, "heard": 0,
                                          "say": "", "warn": "", "cannot": ""}
    return {"key": key, "name": name, "kind": kind, "x": x, "y": y, "known": True, "ring": 2, "used": True,
            "on": True, "watched": True, "picked": False, "carried": None, "near": "", "room": stands, "in": stands,
            "more": asked, **more}


POINTS = [point("router", "Router", "router", .4, .5), point("d1", "lamp", x=.6, y=-.2),
          point("p1", "Phone 1", "phone", -.4, .2, carried=True), point("n1", "Light 1", "light", -.9, 0, used=False)]
LINES = [{"key": "router", "share": .1, "samples": 9, "limit": 3, "fitted": True, "hour": [None] * 50 + [0] * 10},
         {"key": "d1", "share": .8, "samples": 9, "limit": 3, "fitted": True, "hour": [0] * 58 + [40, 100]}]


OFFER = ["Living room", "Kitchen", "Bedroom", "Bathroom", "Hallway"]


def rooms(**more):
    """What the box says of its rooms: here nobody has made one yet."""
    return {"home": {"id": "", "new": False}, "list": [], "gone": [], "ready": OFFER, "watched": [], "likely": False,
            "tells": "", "tells_say": {"word": "", "small": "", "note": ""}, "draft": None, "busy": False, "box": "",
            "box_id": "", "say": "", "proof": None, "now": None, "unsure": False, "gave_up": False, "given": 0,
            "walk": None, **more}


def running(now, **more):
    state, headline, why, level = RUNNING[now]
    if now == "paused":
        headline, why = PAUSED["scan"]
    return view(state, headline, why.format(to="your router"), level, now=now, pinging=True,
                **{"hour": HOUR, "fitted": now != "begins", "map": {"points": POINTS}, "lines": LINES,
                   "watch": watch(), "found": 9, "using": 3, "waits": 2, "helping": ["Sensor board", "Pi's Wi-Fi"],
                   "where": "To the right, towards lamp." if now == "moving" else "",
                   "places": 1 if now == "moving" else 0, "carried": 1, "rooms": rooms(),
                   "many": "At least 1: one moves, 1 phone seems to be carried", **more})


def off():
    return view("off", *IS_OFF, can=True)


def returns(broken=False):
    return view("waiting", GOES_ON, goes_on_in(290, broken), can=True, ended=True, returns=True)


def blocked(state, headline, why, **more):
    return view(state, headline, why, ended=True, **more)


MISSING = "Needs the radio addition on the board."
FITS = "Nothing else is in the way, as far as the box can tell without it."
RUNS = {now: running(now) for now in RUNNING}
RUNS["two"] = running("moving", places=2, carried=2, waits=0, many="At least 2: 2 phones seem to be carried", where="Behind the box; to the left.")
RUNS["people"] = running("still", people={"n": 2, "say": "About 2 people", "right": "right in 8 of 10 tests here"})
RUNS["breath"] = running("still", still=[{"key": "d1", "keys": ["d1"], "rate": 15, "near": "lamp"}],
                         many="At least 1: one keeps still", signals={"state": "on", "say": ""},
                         still_say="Somebody keeps still near the line to lamp, about 15 breaths a minute.",
                         turning=["d2"], turning_say="Something turns steadily near the line to plug, perhaps a fan.")
RUNS["alone"] = running("still", map={"points": POINTS[:1]}, lines=LINES[:1], found=1, using=1, carried=0, waits=0, many="",
                        hint="Only the router is heard. Every other device on this Wi-Fi that is switched on helps.")
RUNS["part"] = running("still", watch=watch((1, 2), 3, quiet="Quiet on the 3 lines you watch"))
RUNS["chosen"] = running("still", watch=watch(on=2, only=True, chosen=2, hand=1, quiet="Quiet on 1 of the 2 lines you watch"))
RUNS["none left"] = {**running("unsure", watch=watch((), 0, none="Choose at least one.")), "headline": "No line is left", "why": "Choose at least one."}
RUNS["without one"] = running("still", watch=watch(on=3, hand=1, quiet="Quiet on the 3 lines you watch"))
RUNS["disturbed"] = running("unsure", disturbed="Something loud is on the air, perhaps a microwave oven.")
HEARS = "On 5 GHz it listens on channel 36: 30 measurements a second."


def bands(of="both", low=3, high=1, there=True, say="", hears=HEARS):
    """How many lines each band has, and how the ear for 5 GHz is."""
    five = {"there": there, "state": "on" if there else "waits", "channel": 36, "a_second": 30, "say": hears}
    return {"of": of, "say": say, "five": five, "lines": {"2.4": low, "5": high}, "measured": {}}


FIVE = [{**p, "band": "5" if p["key"] == "d1" else "2.4"} for p in POINTS]
RUNS["both bands"] = running("still", bands=bands(), map={"points": FIVE})
RUNS["only 5 GHz"] = running("moving", bands=bands("5", 0, 1), map={"points": FIVE[1:2]})
RUNS["2.4 GHz disturbed"] = running("still", bands=bands(say="2.4 GHz is disturbed now, so only the lines on 5 GHz count."))
RUNS["no ear for 5 GHz"] = running("still", bands=bands(low=4, high=0, there=False, hears="Measuring on 5 GHz is not installed."))
WAITS = {"returns": returns(), "broken": returns(True)}                 # it goes on by itself
AGAIN = {"off": off(), **WAITS}
NO_BUTTON = {
    "missing": blocked("not_installed", "Addition not installed", MISSING, place=FITS),
    "missing, cable": blocked("not_installed", "Addition not installed", MISSING,
                              place="Also in the way: The box reaches your router by cable."),
    "just started": blocked("waiting", "Waiting", "The box has just started. Try it again in a minute."),
    "error": complete({"state": "error", "why": "It is tried again in a minute."}, 5.0)}
VIEWS = {**RUNS, **AGAIN, **NO_BUTTON}


def pulse(now, lasts=12, moved=None, series=(), much=False):
    return {"now": now, "lasts": lasts, "much": much, "moved": moved, "series": list(series)}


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
    if "hidden" in node[1] or node[0] in ("style", "script") or script and node[0] == "noscript":
        return ""
    return re.sub("[ \n]+", " ", "".join(_text(c, script) for c in node[2]))


@pytest.fixture
def section(site):  # noqa: F811
    def get(v, readonly=False):
        site.state.radio, site.state.dash_config.readonly = _Motion(v), readonly
        page = site.get("/radar")
        assert page.status_code == 200
        tree = _Tree(page.text).root
        [part] = [n for n in find(tree, part="motion")]
        # the description that every feature has is of the page (tests/radio/test_about.py)
        without(part, "about-motion")
        return part, tree, page.text
    return get


def without(node, name):
    node[2] = [n for n in node[2] if isinstance(n, str) or n[1].get("id") != name]
    for child in node[2]:
        if not isinstance(child, str):
            without(child, name)


def leads(node):
    """A button that only opens a view of the drawer, a row in it or the sheet "More": always there
    (tests/radio/test_radar_drawer.py)."""
    return "data-open" in node[1] or node[1].get("data-mo", "").startswith("part-") or node[1].get("data-mo") == "more" or \
        node[1].get("class", "").split(" ")[0] in ("rd-say", "rd-step")


def buttons(part):
    """What can be pressed or stands there grey: the words, and whether it is grey."""
    if isinstance(part, str) or "hidden" in part[1]:
        return {}
    if part[0] == "button":
        return {text(part): "disabled" in part[1]} if text(part) and not leads(part) else {}
    return {k: v for c in part[2] for k, v in buttons(c).items()}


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
        assert (LEAD in words) == (name not in RUNS) and "Not an alarm system." in words, name
        assert "who keeps still is found only now and then, by their breath." in words.lower(), name
        assert v["why"] in words and "None" not in words and "{" not in words, name
        assert (STEP in words) == (name == "off") and (GOES_ON in words) == (name in WAITS), name
        assert ("How it calculates" in words) == (name == "breath"), "only with the signal chain"
        assert ("Reach test work without it. " in words) == name.startswith("missing"), name
        assert v.get("place", "") in words
        assert ("need JavaScript" in words) == (name not in NO_BUTTON), name
        now = v.get("now", "off")
        assert ("Last hour" in words) == (name in RUNS), name
        assert ("Rough so far" in words) == (now == "begins"), name
        assert ("Fitted to this place." in words) == (name in RUNS and now != "begins"), name
        assert "10 min ago" not in words, "the last ten minutes come from the script"


def test_the_buttons_of_each_state_are_grey_until_the_script_runs(section):
    wanted = {"off": {"Switch on": True}, **{n: {"Switch on": True, "Leave it off": True} for n in WAITS},
              **{n: {} for n in NO_BUTTON},
              **{n: {"Look round": True, "Teach": True, "Test it": True, "Begin anew": True, "Switch off": True,
                      "Use the old simple measure as a backup: off": True,
                      "Choose": True, "Walk through the rooms": True, **({"Hide the others": True} if RUNS[n]["watch"]["on"] < 4 else {}), **({"Use them again": True} if RUNS[n]["watch"]["hand"] else {}),
                      **({} if RUNS[n]["watch"]["every"] else {"All devices again": True}),
                      **({b: True for b in ("Both", "2.4 GHz", "5 GHz")} if RUNS[n].get("bands", {}).get("of") in ("2.4", "5") else {})}
                 for n in RUNS}}
    assert {name: buttons(section(v)[0]) for name, v in VIEWS.items()} == wanted


def test_the_word_of_the_server_says_when_it_was_true(section):
    for now in RUNNING:
        [tile] = find(section(RUNS[now])[0], mo="tile")
        assert text(tile).startswith(WORD[now] + " "), now
        assert ("is-moving" in tile[1]["class"]) == (now == "moving")
        assert "when this page was loaded" in text(tile) or now in ("unsure", "paused"), now


def test_the_server_says_where_how_many_and_who_helps(section):
    def fact(name, what):
        return text(next(find(section(RUNS[name])[0], mo=what)))
    assert fact("moving", "where") == "To the right, towards lamp."
    assert fact("still", "where") == "No line is disturbed now."
    assert fact("moving", "many") == "At least 1: one moves, 1 phone seems to be carried"
    assert fact("two", "many") == "At least 2: 2 phones seem to be carried"
    assert fact("breath", "still") == RUNS["breath"]["still_say"] and "a fan" in fact("breath", "turning")
    assert fact("alone", "many") == "Nothing to count now."
    assert fact("people", "many") == "About 2 people, right in 8 of 10 tests here"
    assert fact("moving", "who") == "3 of 9 devices, 2 wait for their turn"
    assert fact("two", "who") == "3 of 9 devices" and fact("alone", "who") == "1 device"
    assert fact("moving", "helps") == "Sensor boardPi's Wi-Fi"
    assert fact("disturbed", "disturbed").startswith("Something loud")
    assert fact("disturbed", "word") == "Disturbed" and fact("unsure", "word") == "Cannot tell"
    assert fact("paused", "small") == "by a scan"
    assert fact("alone", "hint").startswith("Only the router is heard.")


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
    # also in the first minute, when the curve above already shows measured seconds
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
    part, _, _ = section(running("begins", to="your access point", found=0))
    assert "Only the line to your access point." in text(part) and "your router" not in text(part)


def test_a_read_only_page_says_on_or_off_and_no_more(section):
    for name, v in {**VIEWS, "cut by the dashboard": view("ok", now="on"),
                    "nothing": None}.items():
        part, _, _ = section(v, readonly=True)
        assert not [n for n in find(part) if "data-why" in n[1]], "no reason is told"
        on = name in RUNS or name == "cut by the dashboard"
        assert text(part) == "Radar " + LEAD + " " + (
            "The radar is on. A read-only dashboard says no more about it." if on else
            "The radar is off."), name
        assert "Begin anew" not in str(part) and not list(find(part, do="on")), name


def test_no_word_promises_or_counts_what_nobody_measured(section):
    for name, v in VIEWS.items():
        part, _, _ = section({**v, "score": 837, "limit": 841, "level_db": 843})
        words = text(part) + json.dumps(json.loads(next(find(part, mo="top"))[1]["data-words"]))
        words = words.replace("not a person", "").replace("1 person", "")
        words = re.sub(r"\{\w+\} %", "", words)             # how much of the noise is known: measured
        assert not re.search(r"\b(nobody|no one|intruder|person|safe|all clear|score|the Pi)\b|%|!",
                             words, re.I), name
        # how strong a line arrives is measured, too: in the opened row of a device, and in its card
        assert not re.search(r"837|841|843|\bdBm?\b", str(part).replace("{dbm} dBm, ", "")), name


ODD = [{}, {"state": "ok"}, {"now": "off", "can": "yes"}, {"now": ["still"]}, {"now": "reading"},
       {"now": "still"}, {"now": "still", "hour": "x" * 60}, {"now": "still", "hour": {"a": 1}},
       {"now": "moving", "hour": [EVIL, -1, 101, float("inf"), None, {}, 5]},
       {"now": "still", "hour": [0] * 500}, {"now": 7, "place": 7, "to": 7, "hour": 7},
       {"now": "moving", "to": EVIL}, {"now": "on", "can": True}]


def test_an_odd_view_does_not_break_the_page(section):
    for v in ODD:
        part, _, page = section(complete(v, 5.0))
        assert LEAD[-49:] in text(part) and "<img src=x" not in page, v
    assert drawn(section(complete(ODD[8], 5.0))[0], "hour-bars").count("M") == 1
    assert drawn(section(complete(ODD[9], 5.0))[0], "hour-calm").count("M") == 60


def test_a_hostile_text_stays_a_text(section):
    part, tree, page = section(blocked("unavailable", EVIL, EVIL, place=EVIL))
    assert "<img src=x" not in page and text(part).count("onerror") == 3
    assert not [n for n in find(tree) if "onerror" in n[1]]


# --------------------------------------------------------------------------- #
# with it
# --------------------------------------------------------------------------- #
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# As much of a browser as core.js and motion.js use. `written`: elements that were written to.
BROWSER = r"""
let written = [], streams = [], asked = [], every = [], later = [], clock = 1e12, reply = null, replies = [], active = null;
class Styles { setProperty(k, v) { this[k] = v; } removeProperty(k) { delete this[k]; } getPropertyValue(k) { return this[k] || ""; } }
class Node {
  constructor(tag, attrs = {}, kids = [], up = null) {
    Object.assign(this, { tag, attrs: { ...attrs }, on: {}, up, dataset: {}, style: new Styles() });
    for (const k in attrs) if (k.startsWith("data-")) this.dataset[k.slice(5)] = attrs[k];
    this.kids = kids.map(k => typeof k === "string" ? k : new Node(...k, this));
  }
  get firstChild() { return this.kids[0]; }
  get children() { return this.kids.filter(k => typeof k !== "string"); }
  get parentNode() { return this.up; }
  beside(by) { const all = this.up ? this.up.kids : []; return all[all.indexOf(this) + by] || null; }
  get previousSibling() { return this.beside(-1); }
  get nextSibling() { return this.beside(1); }
  removeChild(n) { written.push(this); this.kids = this.kids.filter(k => k !== n); n.up = null; }
  insertBefore(n, before) {
    if (n.up) n.up.removeChild(n);
    written.push(this); n.up = this;
    this.kids.splice(before ? this.kids.indexOf(before) : this.kids.length, 0, n);
  }
  appendChild(n) { this.insertBefore(n, null); }
  get textContent() {
    return this.kids.map(k => typeof k === "string" ? k : k.textContent).join("");
  }
  set textContent(t) { written.push(this); this.kids = t === "" ? [] : [String(t)]; }
  set innerHTML(t) { throw new Error("HTML was written"); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  setAttribute(k, v) { written.push(this); this.attrs[k] = String(v); }
  removeAttribute(k) { written.push(this); delete this.attrs[k]; }
  get className() { return this.attrs.class || ""; }
  set className(c) { this.attrs.class = c; }
  get classList() { return { toggle: (c, yes) => {
    const others = this.className.split(" ").filter(x => x && x !== c);
    this.className = others.concat(yes ? c : []).join(" "); } }; }
  all(into = []) { for (const k of this.kids) if (typeof k !== "string") { into.push(k); k.all(into); } return into; }
  fits(css) {
    const m = css.match(/^\[([\w-]+)(?:="(.*)")?\]$/);
    return m ? m[1] in this.attrs && (m[2] === undefined || this.attrs[m[1]] === m[2])
      : css[0] === "." ? this.className.split(" ").includes(css.slice(1)) : this.tag === css;
  }
  querySelectorAll(css) { return this.all().filter(n => n.fits(css)); }
  querySelector(css) { return this.querySelectorAll(css)[0] || null; }
  closest(css) { return css.split(", ").some(one => this.fits(one)) ? this : this.up && this.up.closest(css); }
  contains(n) { return n === this || !!n && this.contains(n.up); }
  addEventListener(what, fn) { (this.on[what] = this.on[what] || []).push(fn); }
  send(what, e = {}) { (this.on[what] || []).forEach(fn => fn(e)); }
  dispatchEvent(e) { this.send(e.type, e); }
  focus() { if (!this.closest("[hidden]") && !this.disabled) active = this; }
  click() { if (!this.disabled && !this.closest("[hidden]")) { active = this; this.send("click"); } }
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
const NO_PLAN = { rev: 0, guess: false, floors: [["f1", "Ground floor"]], rooms: {}, things: {}, others: [], more: 0, back: 0, after: false };
let document, window, body, seen, sensors, phone = null, place = {};          // phone: what a window on a phone has besides; place: the address
function load(tree) {
  const page = new Node(...tree); streams = []; asked = []; every = []; later = []; seen = {};
  body = active = page.querySelector("body");
  document = { hidden: false, body, get activeElement() { return active; },
    addEventListener: (w, fn) => { (seen[w] = seen[w] || []).push(fn); },
    createElement: tag => new Node(tag), createElementNS: (_, tag) => new Node(tag),
    getElementById: id => page.all().find(n => n.attrs.id === id) || null,
    querySelector: css => page.querySelector(css),
    querySelectorAll: css => page.querySelectorAll(css) };
  sensors = {};
  window = { innerHeight: 900, addEventListener: (w, fn) => { sensors[w] = fn; }, ...phone,
    console: { error: (...a) => { throw a[1]; } } };
  const EventSource = class { constructor() { this.on = {}; streams.push(this); }
    addEventListener(w, fn) { this.on[w] = fn; } close() {} };
  const fetch = (url, how) => new Promise(done => {
    if (!D.answers && url.endsWith("/motion/plan")) {                    // the page asks for the plan by itself; who does not look at that (`answers`) has a box without one
      done({ status: 200, json: () => Promise.resolve({ ok: true, words: "", data: NO_PLAN }) }); return; }
    asked.push([url, how.body ? how.body.get("args") : null]);
    replies.push(reply = (a, status = 200) => done({ status, json: () => Promise.resolve(a) })); });
  const NOW = class extends Date { static now() { return clock; } };
  const run = src => new Function("document", "window", "EventSource", "fetch", "setInterval",
    "setTimeout", "clearTimeout", "location", "Date", src)(document, window, EventSource, fetch,
    fn => every.push(fn), fn => later.push(fn), n => { delete later[n - 1]; }, place, NOW);
  ALL.forEach(run);
  return document.getElementById("radar");
}
const live = v => streams.at(-1).on.live({ data: JSON.stringify(
  { running: true, at: 5, board: {}, parts: { motion: v } }) });
const pulse = p => streams.at(-1).on.pulse({ data: JSON.stringify({ motion: p }) });
const pass = seconds => {
  for (; seconds > 0; seconds--) { clock += 1000; every.forEach(fn => fn()); }
};
const settle = async () => { for (let i = 0; i < 30; i++) await null; };
const mo = (el, name) => el.querySelector(`[data-mo="${name}"]`);
const edge = (el, name) => mo(el, "rail").querySelector(`[data-open="${name}"]`);          // a button at the edge; the picture has some that open a view, too
const tile = el => ["word", "small"].map(n => mo(el, n).textContent)
  .concat(mo(el, "tile").className.includes("is-moving"));
"""


def in_browser(scenario, files=(), **data):
    """Run the page's scripts in node (``files``: others): what ``scenario`` returns."""
    js = BROWSER + ("const D = JSON.parse(require('fs').readFileSync(0)), { ALL } = D;\n"
                    "(async () => {" + scenario + "})().then(r => console.log(JSON.stringify(r)));")
    # In the order of the page. There is no canvas here, so the pictures leave the rest alone.
    sources = [(STATIC / "js" / file).read_text(encoding="utf-8") for file in
               files or ("radio/core.js", "radio/air_draw.js", *(f"radar/{name}.js" for name in RADAR))]
    r = subprocess.run(["node", "-e", js], input=json.dumps({"ALL": sources, **data}), text=True,
                       capture_output=True, timeout=300, check=False)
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
                for only in ("tile", "beside", "where", "devices", "past", "events", "what", "sure", "sure-name", "caption"):
                    for n in find(p, mo=only):
                        n[2].clear()
            assert text(part, True) == text(pages[name][0], True), name
            assert set(buttons(part)) == set(buttons(pages[name][0])), name
            assert not any(buttons(part).values()), "with the script they can be pressed"
            if name in RUNS:
                for d in ("hour-bars", "hour-calm", "hour-holes"):
                    assert drawn(part, d) == drawn(pages[name][0], d), (name, d)


@needs_node
def test_the_word_comes_from_the_pulse_and_never_stays_when_it_stops(section):
    out = in_browser("""
      const el = load(D.page), out = [tile(el)];
      for (const p of D.pulses) { pulse(p); out.push(tile(el)); }
      pass(3); out.push(tile(el)); pass(1); out.push(tile(el));
      pulse(D.pulses[0]); out.push(tile(el));
      document.hidden = true; seen.visibilitychange.forEach(fn => fn()); out.push(tile(el));
      return out;""", page=section(RUNS["still"])[1], pulses=[
        pulse("still", 5, 119), pulse("still", 5, 120), pulse("still", 5, 3600), pulse("still"),
        pulse("moving", 0, 0), pulse("moving", 0, 0, much=True), pulse("unsure"),
        pulse("paused")])
    reading = ["Reading", "", False]
    assert out == [reading, ["Quiet now", "last movement 119 s ago", False],
                   ["Quiet now", "last movement 2 min ago", False],
                   ["Quiet now", "last movement over 1 h ago", False],
                   ["Quiet now", "nothing since it was switched on", False],
                   ["Movement now", "a little, for 0 s", True],
                   ["Movement now", "much, for 0 s", True],
                   ["Cannot tell", "no clear answer yet", False],
                   ["Paused", "it goes on by itself", False],
                   ["Paused", "it goes on by itself", False], reading,
                   ["Quiet now", "last movement 119 s ago", False], reading]


@needs_node
def test_movement_that_does_not_end_gets_other_advice(section):
    out = in_browser("""
      const el = load(D.page);
      return D.pulses.map(p => { pulse(p); return mo(el, "beside").textContent; });""",
                     page=section(RUNS["moving"])[1], pulses=[
                         pulse("still"), pulse("moving", 599), pulse("moving", 600)])
    assert out[0] == "" and out[1].startswith("Your hand counts too")
    assert out[2] == ("Not true? Then a fan may be running, or the box was moved: "
                      "begin anew.")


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
                               (section(RUNS["still"])[1], "anew"),
                               (section(RUNS["still"])[1], "off")])
    assert out == [[1, [f"/api/radio/motion/{verb}", "{}"], True, False, True, "Not now."]
                   for verb in ("on", "anew", "off")]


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
      return out;""", presses=[(section(AGAIN["off"])[1], "on", RUNS["begins"]),
                               (section(RUNS["begins"])[1], "off", AGAIN["off"]),
                               (section(RUNS["still"])[1], "off", NO_BUTTON["just started"])])
    assert out == [["", "", "tile"], ["", "on", "tile"], ["", "", "on"], ["", "off", "on"],
                   ["", "", "radar"], ["", "off", "radar"], ""]


@needs_node
def test_nothing_is_written_when_nothing_has_changed(section):
    out = in_browser("""
      const el = load(D.page), n = []; live(D.view); pulse(D.pulse);
      for (const send of [() => pulse(D.pulse), () => live(D.view),
                          () => pulse({ ...D.pulse, moved: 13 })]) {
        written = []; send(); n.push(written.filter(e => el.contains(e)).map(e => e.dataset.mo)); }
      return n;""", page=section(RUNS["still"])[1], view=RUNS["still"],
                     pulse=pulse("still", 12, None))
    assert out == [[], [], ["small"]]


@needs_node
def test_a_read_only_page_stays_silent_whatever_arrives(section):
    out = in_browser("""
      const el = load(D.page), out = [];
      for (const v of D.views) { live(v); pulse(D.pulse); out.push(el.tree()); }
      return out;""", page=section(AGAIN["off"], readonly=True)[1], pulse=pulse("moving", 5),
                     views=[RUNS["moving"], AGAIN["broken"], view("ok", now="on"), {}])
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
      for (const p of [null, {}, { now: 5 }, { now: "off" }, { now: "begins", lasts: "x" },
                       { now: "still", moved: "x", series: 7 }]) {
        live(D.still); pulse(p); out.push(tile(el)[1]); }
      live(D.evil); out.push(mo(el, "place").textContent, mo(el, "place").kids.length);
      return out;""", page=section(RUNS["still"])[1], odd=odd, pulse=pulse("moving"),
                     still=RUNS["still"], evil=blocked("ok", EVIL, EVIL, place=EVIL))
    assert not any(EVIL in words for words in out[:len(odd)])
    assert out[len(odd):] == ["", "", "", "", "the first answer usually comes within half a minute",
                               "nothing since it was switched on", EVIL, 1]


def test_the_scripts_write_no_html():
    files = sorted((STATIC / "js" / "radar").glob("*.js"))
    replay = {"feed", "player"}                               # only on the page of a saved record
    assert {f.stem for f in files} == {*RADAR, *replay} and scripts("motion") == ["motion.js"]
    for name in (*files, STATIC / "js" / "radio" / "motion.js"):
        source = name.read_text(encoding="utf-8")
        assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|eval\(", source), name


# --------------------------------------------------------------------------- #
# the lists and the two guided dialogues
# --------------------------------------------------------------------------- #
@needs_node
def test_the_last_hour_has_a_strip_for_each_line_and_says_it_in_words(section):
    out = in_browser("""
      const el = load(D.page), strips = () => mo(el, "strips").children.map(li => [li.attrs["aria-label"],
        ...li.querySelectorAll("path").map(p => p.attrs.d.split("M").length - 1)]);
      const lane = mo(el, "hourlane"), drawer = el.querySelector('[data-open="history"]');
      lane.open = true; live(D.view); const out = [strips()];                         // nothing is made while nobody looks at it
      lane.open = false; drawer.click(); out[0].push(...strips());
      lane.open = true; el.send("hours"); out.push(strips());
      live({ ...D.view, lines: [D.view.lines[1]] }); out.push(strips());
      live({ ...D.view, lines: [] }); out.push(strips(), mo(el, "strips-none").hidden);
      return out;""", page=section(RUNS["moving"])[1], view=RUNS["moving"])
    assert out.pop(0) == []
    assert out[0] == [["Router: movement in 0 of 10 minutes", 50, 10, 0],
                      ["lamp: movement in 2 of 60 minutes", 0, 60, 2]]
    assert out[1] == out[0][1:] and out[2:] == [[], False]


@needs_node
def test_every_device_can_be_left_out_and_comes_back(section):
    out = in_browser("""
      const el = load(D.page); live(D.view);
      const rows = () => mo(el, "devices").children.map(li => li.querySelector(".rd-dev-head").children.slice(1, 3).map((e, i) => (i ? e : e.children[0]).textContent));     // its room: test_radar_rooms_page
      const out = [mo(el, "watching").textContent, rows().length];
      edge(el, "devices").click(); out.push(rows());
      const lamp = mo(el, "devices").children[2], leave = () => lamp.querySelector('[data-leave="d1"]'); lamp.querySelector(".rd-dev-head").click(); out.push(leave().textContent);
      leave().click(); out.push(asked.at(-1)); reply({ ok: true, words: "" }); await settle();
      const off = structuredClone(D.view); off.map.points[1].on = false; live(off); out.push(rows()[2], leave().textContent);
      leave().click(); out.push(asked.at(-1));
      return out;""", page=section(RUNS["moving"])[1], view=RUNS["moving"])
    assert out[:2] == ["Watching all 4 devices", 0], "nothing is made for a list that nobody sees"
    assert out[2] == [["This box", "it listens to all the others"], ["Router", "access point \u00b7 middle"], ["lamp", "middle"],
                      ["Phone 1", "phone, tablet or laptop \u00b7 middle \u00b7 is being carried"], ["Light 1", "middle \u00b7 waits for its turn"]]
    assert out[3:5] == ["Leave out", ["/api/radio/motion/device", '{"key":"d1","on":false}']]
    assert out[5:7] == [["lamp", "left out"], "Use again"]
    assert out[7] == ["/api/radio/motion/device", '{"key":"d1","on":true}']


# --------------------------------------------------------------------------- #
# which lines count
# --------------------------------------------------------------------------- #
BAR = """
      const el = load(D.page), at = n => mo(el, n), out = [];
      const bar = () => ({ rings: at("rings").children.map(b => (b.attrs["aria-pressed"] === "true" ? 1 : 0) + (b.disabled ? "x" : "")).join(" "),
        says: at("watching").textContent, all: !at("all").hidden, others: at("others").hidden ? null : at("others").textContent,
        hand: at("hand").hidden ? null : at("hand-words").textContent });
"""


@needs_node
def test_the_three_switches_ask_for_the_rings_and_say_how_many_lines_count(section):
    out = in_browser(BAR + """
      live(D.still); out.push(bar(), at("rings").hidden); edge(el, "devices").click(); at("choose").click();         // the rings are a quick way of choosing
      const [near, middle, far] = at("rings").children;
      far.click(); out.push(asked.at(-1), far.disabled); reply({ ok: true, words: "" }); await settle(); out.push(far.disabled);
      live(D.part); out.push(bar(), at("word").textContent); pulse({ now: "still", lasts: 4, moved: null }); out.push(at("word").textContent, at("where").textContent);
      far.click(); out.push(asked.at(-1)[1]); reply({ ok: true, words: "" }); await settle();
      at("all").click(); out.push(asked.at(-1)[1]); reply({ ok: true, words: "" }); await settle();
      live(D.chosen); out.push(bar()); near.click(); out.push(asked.at(-1)[1]); reply({ ok: true, words: "" }); await settle(); at("hand-go").click(); out.push(asked.at(-1)[1]);
      at("others").click(); out.push(at("others").textContent);
      live(D.none); pulse({ now: "unsure", lasts: 4 }); out.push(tile(el), at("where").textContent, at("why").textContent);
      return out;""", page=section(RUNS["still"])[1], none=RUNS["none left"], **{k: RUNS[k] for k in ("still", "part", "chosen")})
    assert out[0] == {"rings": "1 1 1", "says": "Watching all 4 devices", "all": False, "others": None, "hand": None}
    assert out.pop(1) is True
    assert out[1:4] == [["/api/radio/motion/watch", '{"rings":[1,2]}'], True, False]
    assert out[4] == {"rings": "1 1 0", "says": "Watching 3 of 4 devices", "all": True, "others": "Hide the others", "hand": None}
    assert out[5:8] == ["Reading", "Quiet on the 3 lines you watch", "No line that you watch is disturbed now."]
    assert out[8:10] == ['{"rings":[1,2,3]}', '{"rings":[1,2,3],"only":[]}']
    assert out[10] == {"rings": "0 0 0", "says": "Watching 2 of 4 devices", "all": True, "others": "Hide the others",
                       "hand": "1 left out by hand."}, "the rings say nothing while single lines are chosen"
    assert out[11:14] == ['{"rings":[1],"only":[]}', '{"hand":[]}', "Show the others"]
    assert out[14:] == [["No line is left", "nothing is watched now", False], "No line is watched now.", "Choose at least one."]


def test_the_page_says_how_many_lines_each_band_has_and_how_5_ghz_is_heard(section):
    def says(name):
        page = section(RUNS[name])[0]
        [said], [switch] = find(page, mo="bands-say"), find(page, mo="bands")
        return None if "hidden" in said[1] else " ".join(text(said).split()), "hidden" not in switch[1]
    assert says("both bands") == ("3 lines on 2.4 GHz, 1 line on 5 GHz. " + HEARS, False), "both count: the switch waits under Choose"
    assert says("only 5 GHz") == ("1 line on 5 GHz. " + HEARS, True)
    assert says("2.4 GHz disturbed")[0].endswith("so only the lines on 5 GHz count.")
    assert says("no ear for 5 GHz") == ("4 lines on 2.4 GHz. Measuring on 5 GHz is not installed.", False)
    assert says("still") == (None, False), "an older answer of the box"


@needs_node
def test_the_switch_for_the_bands_and_every_line_says_its_band_in_words(section):
    out = in_browser(BAR + """
      const on = () => at("bands").hidden ? null : at("bands").children.map(b => b.attrs["aria-pressed"] === "true" ? 1 : 0).join("");
      live(D.none); edge(el, "devices").click(); at("choose").click(); out.push(on()); live(D.both); out.push(on());
      out.push(at("devices").children.map(li => li.querySelector(".rd-dev-head").children[2].textContent));
      const five = at("bands").children[2]; five.click(); out.push(asked.at(-1), five.disabled); reply({ ok: true, words: "" }); await settle(); out.push(five.disabled);
      live(D.only); out.push(on()); at("chosen-end").click(); out.push(on()); live(D.both); out.push(on()); return out;""", page=section(RUNS["still"])[1],
                     none=RUNS["no ear for 5 GHz"], both=RUNS["both bands"], only=RUNS["only 5 GHz"])
    assert out[:2] == [None, "100"] and out[4:] == [True, False, "001", "001", None], "one band alone is always in sight"
    assert out[2][1].startswith("access point \u00b7 middle \u00b7 2.4 GHz") and out[2][2].startswith("middle \u00b7 5 GHz")
    assert out[3] == ["/api/radio/motion/bands", '{"of":"5"}']


@needs_node
def test_the_old_simple_score_is_a_switch_that_is_off(section):
    out = in_browser(BAR + """
      const b = at("simple"), on = () => b.getAttribute("aria-pressed") + " " + at("simple-is").textContent;
      live({ ...D.still, simple: false }); out.push(on(), b.disabled);
      b.click(); out.push(asked.at(-1), b.disabled); reply({ ok: true, words: "" }); await settle(); out.push(b.disabled);
      live({ ...D.still, simple: true }); out.push(on()); b.click(); out.push(asked.at(-1)[1]);
      return out;""", page=section(RUNS["still"])[1], still=RUNS["still"])
    assert out == ["false off", False, ["/api/radio/motion/simple", '{"on":true}'], True, False, "true on", '{"on":false}']


@needs_node
def test_devices_are_chosen_one_by_one_with_a_tick_in_the_picture_or_in_the_list(section):
    out = in_browser(BAR + """
      const head = i => at("devices").children[i].querySelector(".rd-dev-head"), rows = () => [1, 2, 3, 4].map(i => [head(i).children[1].children[0].textContent, head(i).attrs["aria-checked"] || null]);      // the first row is the box
      const go = () => [at("chosen").hidden, at("chosen-go").disabled, at("pick-go").textContent];
      const v = structuredClone(D.view); v.map.points[3].on = v.map.points[3].watched = false; live(v);
      edge(el, "devices").click(); at("choose").click(); out.push(at("pickbar").hidden, go(), el.dataset.view, rows());
      head(2).click(); el.send("pick", { detail: "router" }); el.send("pick", { detail: "p1" }); el.send("pick", { detail: "p1" });      // in the list, and in the picture
      out.push(go(), rows());
      head(4).click(); out.push(go()[2]);                                                  // left out by hand: it can be bound, but it stays out
      at("chosen-go").click(); out.push(asked.at(-1)); reply({ ok: true, words: "" }); await settle(); out.push(at("chosen").hidden, rows()[1]);
      v.map.points[1].picked = v.map.points[0].picked = true; live(structuredClone(v)); at("choose").click(); out.push(go()[2]); at("chosen-end").click();        // nobody binds by mistake what he watched the last time
      v.watch.only = true; live(structuredClone(v)); at("choose").click(); out.push(go()[2]);                                                                   // ... but while only they are watched they are ticked
      at("chosen-end").click(); out.push(at("chosen").hidden, asked.length);
      at("choose").click(); live(D.off); out.push(at("chosen").hidden, at("choice").hidden);
      return out;""", page=section(RUNS["still"])[1], view=RUNS["still"], off=off())
    assert out[:3] == [True, [False, True, "Watch only these (0)"], "devices"], "one bar, and with the drawer open it is in there"
    assert out[3] == [["Router", "false"], ["lamp", "false"], ["Phone 1", "false"], ["Light 1", "false"]]
    assert out[4] == [False, False, "Watch only these (2)"]
    assert out[5] == [["Router", "true"], ["lamp", "true"], ["Phone 1", "false"], ["Light 1", "false"]]
    assert out[6] == "Watch only these (2)"
    assert out[7] == ["/api/radio/motion/watch", '{"only":["router","d1"]}']
    assert out[8:10] == [True, ["lamp", None]]
    assert out[10:12] == ["Watch only these (0)", "Watch only these (2)"] and out[12:] == [True, 1, True, True]


GUIDE = """
      const el = load(D.page), at = n => mo(el, n), out = []; live(D.view);
      const shown = () => at("guide").closest("[hidden]") ? null : [at("guide-title").textContent, at("guide-say").textContent,
        at("clock").hidden ? null : at("left").textContent,
        ["guide-go", "guide-end"].filter(n => !at(n).hidden).map(n => at(n).textContent)];
"""


@needs_node
def test_look_round_leads_step_by_step_and_stop_ends_it_on_the_box(section):
    steps = [{"step": s, "say": "", "sure": 0, "of": 3} for s in ("ready", "first", "second")]
    done = {"step": "done", "say": "3 of 3 devices have a direction now.", "sure": 3, "of": 3}
    out = in_browser(GUIDE + """
      out.push(shown()); at("look").click(); out.push(shown(), at("round-steps").hidden);
      at("guide-go").click(); out.push(asked.at(-1)); reply({ ok: true, words: "" }); await settle();
      for (const [round, left] of D.steps) {
        live({ ...D.view, round }); pulse({ now: "still", round: left === null ? null : { turn: 1, angle: 3, left } });
        out.push(shown());
      }
      at("guide-end").click(); out.push(asked.at(-1), shown(), active.dataset.mo);
      return out;""", page=section(RUNS["still"])[1], view=RUNS["still"],
                     steps=[[steps[0], 7.2], [steps[1], 31], [steps[2], 12], [done, None]])
    assert out[0] is None and out[1] == ["Look round", "", None, ["Begin", "Close"]] and out[2] is False
    assert out[3] == ["/api/radio/motion/round", "{}"]
    assert out[4][0] == "Get ready" and out[4][2] == "8" and out[4][3] == ["Stop"]
    assert out[5] == ["Turn to the right", "Turn slowly with the mark, once round.", "31", ["Stop"]]
    assert out[6] == ["Now turn back", "Back the same way, just as slowly.", "12", ["Stop"]]
    assert out[7] == ["Done", done["say"], None, ["Once more", "Close"]]
    assert out[8] == ["/api/radio/motion/round", "{}"] and out[9:] == [None, "look"], "it had ended by itself"


@needs_node
def test_stop_ends_the_turn_on_the_box_and_the_next_one_begins_anew(section):
    out = in_browser(GUIDE + """
      live({ ...D.view, round: { step: "second", say: "" } }); at("guide-end").click(); out.push(asked.at(-1)[0]);
      live({ ...D.view, round: { step: "failed", say: "Stopped." } }); at("look").click(); out.push(shown());
      live({ ...D.view, round: { step: "ready", say: "" } }); live({ ...D.view, round: { step: "failed", say: "Stopped." } }); out.push(shown());
      return out;""", page=section(RUNS["still"])[1], view=RUNS["still"])
    assert out == ["/api/radio/motion/round_stop", ["Look round", "", None, ["Begin", "Close"]],
                   ["That did not work", "Stopped.", None, ["Once more", "Close"]]]


@needs_node
def test_what_was_begun_at_the_panel_opens_here_once_and_goes_with_the_radar(section):
    out = in_browser(GUIDE + """
      const turning = { ...D.view, round: { step: "first", say: "" } };
      live(turning); out.push(shown() && shown()[0]);
      at("guide-end").click(); live(turning); out.push(shown());         // closed here: it does not come back
      live(D.view); live(turning); out.push(shown() && shown()[0]); live(D.off); out.push(shown());
      return out;""", page=section(RUNS["still"])[1], view=RUNS["still"], off=AGAIN["off"])
    assert out == ["Turn to the right", None, "Turn to the right", None]


@needs_node
def test_teach_asks_for_a_number_twice_and_says_how_the_test_went(section):
    choose = {"step": "choose", "what": "people", "n": None, "turn": 1, "proposed": 2, "done": [[0, 1], [0, 2], [1, 1]], "say": ""}
    walk = {**choose, "step": "walk", "n": 2}
    exam = {"ok": True, "say": "Passed: right in 8 of 10 tests here.", "right": 40, "of": 48}
    out = in_browser(GUIDE + """
      const cells = () => at("numbers").querySelectorAll(".mo-num").filter(b => b.kids.length === 3)
        .map(b => [b.children[0].textContent, b.children[2].textContent, b.className.includes("is-next")]);
      at("teach").click(); out.push(shown(), cells());
      live({ ...D.view, teach: D.choose }); out.push(cells(), at("phones").textContent, at("exam").textContent);
      at("numbers").children[2].click(); out.push(asked.at(-1)); reply({ ok: true, words: "" }); await settle();
      live({ ...D.view, teach: D.walk }); pulse({ now: "still", teach: { left: 41, of: 60 } }); out.push(shown());
      live({ ...D.view, teach: { ...D.choose, step: "result" }, exam: D.exam }); out.push(at("exam").textContent);
      live({ ...D.view, teach: D.walk }); at("guide-end").click(); out.push(asked.at(-1));
      return out;""", page=section(RUNS["still"])[1], view=RUNS["still"], choose=choose, walk=walk, exam=exam)
    assert out[0][0] == "Teach it this place" and out[0][3] == ["Close"]
    assert out[1] == [["0", "not yet", True], ["1", "not yet", False], ["2", "not yet", False], ["3", "not yet", False]]
    assert out[2] == [["0", "twice", False], ["1", "once", False], ["2", "not yet", True], ["3", "not yet", False]]
    assert out[3] == "By the phones that are carried: 2." and "only after it has passed a test" in out[4]
    assert out[5] == ["/api/radio/motion/teach", '{"n":2}']
    assert out[6] == ["2 people", "Walk about as you usually do.", "41", ["Stop"]]
    assert out[7] == "Passed: right in 8 of 10 tests here."
    assert out[8] == ["/api/radio/motion/teach_stop", "{}"], "Stop in the middle of a minute; Close asks nothing"


@needs_node
def test_test_it_leads_through_the_steps_and_says_how_often_it_was_right(section):
    ready = {"step": "ready", "what": "still", "next": "alone", "steps": ["alone", "still", "walk", "two"],
             "say": "Sit down and keep still.", "done": [["alone", 9, 10]], "total": [9, 10]}
    out = in_browser(GUIDE + """
      const steps = () => at("tries").children.filter(b => !b.hidden).map(b => [b.children[0].textContent, b.children[1].textContent, b.className.includes("is-next")]);
      at("test").click(); out.push(shown(), steps());
      live({ ...D.view, signals: { state: "on", say: "" } }); out.push(steps().length);
      at("tries").children[1].click(); out.push(asked.at(-1)); reply({ ok: true, words: "" }); await settle();
      live({ ...D.view, test: D.ready }); pulse({ now: "still", test: { left: 41, of: 60 } }); out.push(shown());
      live({ ...D.view, test: { ...D.ready, step: "run" } }); out.push(shown()[0]);
      live({ ...D.view, test: { ...D.ready, step: "choose", next: "still" } }); out.push(steps()[0], at("test-total").textContent);
      live({ ...D.view, test: D.ready }); at("guide-end").click(); out.push(asked.at(-1)[0], shown(), active.dataset.mo);
      return out;""", page=section(RUNS["still"])[1], view=RUNS["still"], ready=ready)
    assert out[0][0] == "Test it" and out[0][3] == ["Close"]
    assert out[1] == [["Empty room", "80 s", True], ["Walk", "70 s", False]], "only what can be found"
    assert out[2] == 4 and out[3] == ["/api/radio/motion/test", '{"what":"walk"}']
    assert out[4] == ["Get into place", "Sit down and keep still.", "41", ["Stop"]] and out[5] == "Now it counts"
    assert out[6] == ["Empty room", "right in 9 of 10", False] and out[7] == "Together: right in 9 of 10 tests here."
    assert out[8:] == ["/api/radio/motion/test_stop", None, "test"]


@needs_node
def test_a_breath_is_told_in_large_words_and_never_from_an_old_answer(section):
    still = [{"key": "d1", "keys": ["d1"], "rate": 14.6, "sure": .97, "swing": []}]
    out = in_browser("""
      const el = load(D.page), at = n => mo(el, n), out = [], say = () => out.push([at("word").textContent, at("small").textContent]);
      live(D.view); pulse({ now: "still", moved: 9, still: D.still }); say();
      pulse({ now: "still", moved: 9, still: [] }); say();
      pulse({ now: "moving", lasts: 12, much: true, speed: "walk", still: D.still }); say();
      pulse(null); say();
      return out;""", page=section(RUNS["breath"])[1], view=RUNS["breath"], still=still)
    assert out[0] == ["Somebody keeps still", "about 15 breaths a minute"]
    assert out[1] == ["Quiet now", "last movement 9 s ago"]
    assert out[2] == ["Movement now", "much, for 12 s, walking"] and out[3][0] == "Reading"


@needs_node
def test_a_phone_says_by_itself_which_way_it_faces_and_how_many_steps_were_made(section):
    out = in_browser("""
      const hand = { matchMedia: q => ({ matches: q.includes("coarse") }), DeviceOrientationEvent: class {}, ondeviceorientationabsolute: null };
      const said = el => mo(el, "phone").hidden ? "" : mo(el, "phone-words").textContent, out = [];
      phone = hand; let el = load(D.page); live(D.view); out.push(said(el));                     // came by http
      phone = { ...hand, isSecureContext: true }; el = load(D.page); mo(el, "pictures").hidden = false; live(D.view); pulse(D.pulse); pass(1); out.push(said(el), asked.length);
      sensors.deviceorientationabsolute({ absolute: true, alpha: 270 });
      const swing = z => sensors.devicemotion({ accelerationIncludingGravity: { x: 0, y: 0, z } });
      for (let i = 0; i < 3; i++) { swing(9.8); clock += 400; swing(13); clock += 100; swing(13); swing(9.5); }
      pulse(D.pulse); every.forEach(fn => fn()); out.push(asked.at(-1));
      reply({ ok: false, words: "Not there." }); await settle();
      const which = mo(el, "phone-which"); out.push(said(el), which.children.map(b => b.textContent));
      which.children[0].click(); clock += 400; swing(13); pulse(D.pulse); every.forEach(fn => fn()); out.push(asked.at(-1));
      reply({ ok: true, words: "" }); await settle(); out.push(said(el));
      const n = asked.length; pulse(D.pulse); every.forEach(fn => fn()); out.push(asked.length - n);        // nothing new to say
      live(D.off); pass(4); sensors.deviceorientationabsolute({ absolute: true, alpha: 10 }); every.forEach(fn => fn()); out.push(asked.length - n);
      return out;""", page=section(RUNS["still"])[1], view=RUNS["still"], off=AGAIN["off"], pulse=pulse("still"))
    assert out[0].startswith("Open this page by its https address") and out[1:3] == ["", 0]
    assert out[3] == ["/api/radio/motion/heading", '{"deg":90,"steps":3}']
    assert out[4].startswith("Which of these is the phone in your hand?") and out[5] == ["Phone 1", "None of them"]
    assert out[6][1] == '{"deg":90,"steps":1,"key":"p1"}' and out[7].startswith("This phone helps")
    assert out[8:] == [0, 0], "and nothing at all when the radar is off"


def test_whose_phone_it_is_says_the_connection_and_not_the_page(site):  # noqa: F811
    seen = []

    class Radio(_Motion):
        def ask(self, key, verb, args, by):
            from core.radio.parts import Answer
            seen.append((verb, args))
            return Answer(True, "")
    site.state.radio = Radio(RUNS["still"])
    for verb in ("heading", "on"):
        said = site.post(f"/api/radio/motion/{verb}", data={
            "csrf": site.token, "args": '{"deg": 90, "steps": 2, "ip": "192.0.2.77"}'})
        assert said.status_code == 200 and said.json()["ok"]
    assert seen[0] == ("heading", {"deg": 90, "steps": 2, "ip": "testclient"})
    assert seen[1][1]["ip"] == "192.0.2.77", "every other request goes through as it is"


# --------------------------------------------------------------------------- #
# with the real part
# --------------------------------------------------------------------------- #
def test_the_page_shows_what_the_real_part_says(tmp_path, section):
    lab = Lab(tmp_path, addition=True).run(40)
    assert buttons(section(lab.view("motion"))[0]) == {"Switch on": True}
    assert lab.ask("motion", "on").ok
    assert "Listening" in text(section(lab.view("motion"))[0])
    lab.run(20)
    part, _, _ = section(json.loads(json.dumps(lab.view("motion"))))
    assert "Quiet now" in text(part) and "No minute with an answer" in text(part)
    assert re.search(r"\d of \d devices", text(next(find(part, mo="who"))))
    lab.air.scene("movement")
    lab.run(6)
    part, _, _ = section(json.loads(json.dumps(lab.view("motion"))))
    assert "Movement now" in text(part) and "At least 1" in text(next(find(part, mo="many")))
    assert "router" in text(next(find(part, mo="where")))
    assert lab.ask("motion", "off").ok
    assert STEP in text(section(lab.view("motion"))[0])


def test_without_the_addition_the_page_says_what_works(tmp_path, section):
    part, _, _ = section(Lab(tmp_path).run(100).view("motion"))
    assert MISSING in text(part) and buttons(part) == {}


# --------------------------------------------------------------------------- #
# what is new beside the picture, and the card on the page Radio
# --------------------------------------------------------------------------- #
@needs_node
def test_the_least_number_stands_there_as_figures_and_how_sure_by_the_lines(section):
    out = in_browser("""
      const el = load(D.page), at = n => mo(el, n), out = [];
      const say = p => { clock += 1000; pulse(p); out.push([at("people").children.length, at("sure").hidden ? null : at("sure").textContent]); };
      const waves = row => ({ n: clock, ms: 250, rows: [row] });
      live({ ...D.view, least: 2, signals: { state: "on", learned: 100, say: "" } });
      say({ now: "moving", waves: waves([.9, .5, .1, null]), chain: { d1: [50, 99, null, 0, 17, 100], router: [0, 1, null, 0, 24, 5] } });
      say({ now: "moving", chain: null, waves: waves([.2, .2, .1, null]) }); say({ now: "still", waves: waves([0, .1, .1, null]) });
      live({ ...D.view, least: null, signals: { state: "learns", learned: 40, say: "" } }); say({ now: "still", waves: waves([0]) });
      pulse(null); out.push([at("people").children.length, at("sure").hidden]);
      return out;""", page=section(RUNS["moving"])[1], view=RUNS["moving"])
    assert out[0] == [2, "2 of 3 lines tremble. 41 waves a second."]
    assert out[1][1] == "Only all 3 lines together show it, none by itself."
    assert out[2][1] == "All 3 lines are calm."
    assert out[3] == [0, "The only line is calm. It knows 40 % of the noise here."]
    assert out[4] == [0, True], "nothing of it stays when the quick values stop"


def test_the_percentage_stands_beside_its_own_word_and_goes_with_it(section):
    out = in_browser("""
      const el = load(D.page), at = n => mo(el, n), out = [];
      const say = p => { clock += 1000; pulse(p); out.push([at("word").textContent, at("ring").hidden ? null : at("ring-n").textContent + " " + at("ring-of").textContent, at("sure").textContent.slice(0, 40)]); };
      const waves = { n: 1, ms: 250, rows: [[.9, .5]] }, b = [{ key: "d1", keys: ["d1"], rate: 15, swing: [] }];
      live({ ...D.view, signals: { state: "on", learned: 100, say: "" } });
      say({ now: "moving", much: true, waves, sure: { word: 92 }, sure_say: "About 92 % for movement, estimated." });
      say({ now: "still", moved: 9, waves, sure: { word: 70, still: null }, sure_say: "A walk near these 2 lines would show in about 7 of 10 cases, estimated." });
      say({ now: "still", moved: 9, waves, still: b, sure: { word: 70, still: 80 } });
      for (const odd of [null, 7, {}, { word: null }, { word: "92" }, { word: 12 }, { word: 100 }]) say({ now: "moving", waves, sure: odd, sure_say: 7 });
      say({ now: "unsure", sure: { word: 92 } }); pulse(null); out.push(at("ring").hidden);
      return out;""", page=section(RUNS["moving"])[1], view=RUNS["moving"])
    assert out[0] == ["Movement now", "92 % for movement, estimated", "About 92 % for movement, estimated. 2 of"]
    assert out[1] == ["Quiet now", "70 % of walks would show, estimated", "A walk near these 2 lines would show in "]
    assert out[2][:2] == ["Somebody keeps still", "80 % estimated"]
    assert all(x[1] is None for x in out[3:11]) and out[3][2].startswith("2 of 2 lines"), out[3:]
    assert out[-1] is True, "nothing of it stays when the quick values stop"


def test_how_exact_is_there_also_while_it_is_off_and_begins_with_his_own_test(section):
    from core.radio.motion_sure import CANNOT, KNOWN, PROOF
    done = {"step": "choose", "what": "", "next": "", "steps": [], "say": "Right in 9 of 10 while somebody walked.",
            "done": [["walk", 9, 10]], "total": [9, 10]}
    for v in (RUNS["still"], AGAIN["off"], {**RUNS["still"], "test": done}):
        [known] = find(section(v)[0], mo="exact")
        said = text(known)
        assert all(f"{x.says} {PROOF[x.proof]} {x.right} How that was tried{x.tried}What makes it wrong{x.wrong}" in said for x in KNOWN)
        assert said.startswith("Everything, in this place your own test")
        assert CANNOT in said and ("Not done yet." in said) == (v.get("test") is None)
    assert "your own test Right in 9 of 10 while somebody walked." in said
    out = in_browser("""
      const el = load(D.page), own = () => mo(el, "exact-own").textContent, out = [own()];
      live({ ...D.view, test: D.done }); pulse({ now: "still" }); out.push(own());
      mo(el, "exact-test").click(); out.push(el.dataset.guide); return out;""",
                     page=section(RUNS["still"])[1], view=RUNS["still"], done=done)
    assert out == ["Not done yet.", done["say"], "test"]


def test_the_page_radio_has_only_a_card_that_leads_here(site):  # noqa: F811
    def card(v, readonly=False):
        site.state.radio, site.state.dash_config.readonly = _Motion(v), readonly
        page = site.get("/radio")
        [part] = find(_Tree(page.text).root, part="motion")
        return part, page.text
    for name, v in VIEWS.items():
        part, page = card(v)
        assert "/static/css/radio/motion.css" in page, "it hides what is hidden"
        assert 'href="/radar"' in page and "js/radar/" not in page and "canvas" not in str(part), name
        assert set(buttons(part)) == {*["Switch on"] * (name in AGAIN),
                                      *["Switch off"] * (name in {**RUNS, **WAITS})}, name
        assert "It is on." in text(part) if name in RUNS else "The radar is off." in text(part), name
        assert "Movement now" not in text(part), "a card is only as new as the page"
        part, _ = card(v, readonly=True)
        said = text(part)
        assert ("The radar is on." in said) == (name in RUNS) and "Open the radar" not in said, name


@needs_node
def test_the_card_follows_and_asks(site):  # noqa: F811
    site.state.radio, site.state.dash_config.readonly = _Motion(AGAIN["off"]), False
    page = _Tree(site.get("/radio").text).root
    js = BROWSER.replace('getElementById("radar")', 'getElementById("radio-motion")')
    js += """const D = JSON.parse(require('fs').readFileSync(0)), { ALL } = D;
      (async () => { const el = load(D.page), on = el.querySelector('[data-mc="on"]'), off = el.querySelector('[data-mc="off"]'), out = [];
        on.click(); on.click(); out.push(asked, on.disabled); await settle(); reply({ ok: true, words: "" }); await settle(); out.push(on.disabled);
        live(D.still); out.push(on.hidden, off.hidden, el.querySelector('[data-mc="say"]').textContent); live({ now: 7 }); out.push(on.hidden, off.hidden);
        return out; })().then(r => console.log(JSON.stringify(r)));"""
    sources = [(STATIC / "js/radio" / f).read_text(encoding="utf-8") for f in ("core.js", "motion.js")]
    r = subprocess.run(["node", "-e", js], input=json.dumps({"ALL": sources, "page": page, "still": RUNS["still"]}),
                       text=True, capture_output=True, timeout=300, check=False)
    assert r.returncode == 0, r.stderr[-1500:]
    out = json.loads(r.stdout)
    assert out[:3] == [[["/api/radio/motion/on", "{}"]], True, False]
    assert out[3:5] == [True, False] and out[5].startswith("It is on.") and out[6:] == [True, True]


def test_the_way_to_the_page_stands_beside_topology_and_in_the_settings(site):  # noqa: F811
    settings = site.get("/settings").text
    site.state.radio = _Motion(RUNS["still"])
    page = site.get("/radar").text
    found = re.findall(r'<a class="nav ?(active)? ?" href="(/[a-z/]*)"', page)
    at = [where for _, where in found]
    assert at.index("/radar") == at.index("/topology") + 1 and [w for a, w in found if a] == ["/radar"]
    assert settings.count('href="/radar"') == 2, "the way there and the sentence on the settings"


def test_nobody_sees_the_page_without_signing_in(site):  # noqa: F811
    site.cookies.clear()
    said = site.get("/radar", follow_redirects=False)
    assert said.status_code in (302, 303, 307) and "/login" in said.headers["location"]


def test_the_page_hears_only_of_the_radar():
    import asyncio

    from dashboard import radio

    class Two(_Motion):
        def live(self):
            return {**super().live(), "parts": {"motion": RUNS["still"], "guard": {"state": "ok"}}}

    async def first(only):
        s = radio.stream(Two(RUNS["still"]), ["motion"], only=only)
        try:
            return json.loads((await s.__anext__()).split("data: ", 1)[1])
        finally:
            await s.aclose()
    assert set(asyncio.run(first("motion"))["parts"]) == {"motion"}
    assert set(asyncio.run(first(""))["parts"]) == {"motion", "guard"}
