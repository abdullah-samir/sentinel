# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Side doors" of the page Radio: what it says without JavaScript, and that its
script then says the same, changes only what is new, and asks for the right things.

The script runs in node, in a small imitation of a browser (``_BROWSER``) that is filled with
the page as the dashboard sends it, together with the real ``js/radio/core.js``.
"""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from core.radio import doors_words as words
from core.radio.doors_rules import Door, Spot
from core.radio.known import Device
from core.radio.words import signal_word

NOW = 1_800_000_000.0
MIN, HOUR, DAY = 60.0, 3600.0, 86400.0
EVIL = "<img src=x onerror=alert(1)>\"'`"
STATIC = Path(__file__).parents[2] / "dashboard" / "static" / "js" / "radio"


# --------------------------------------------------------------------------- what is shown
def device(n: int, name: str, kind: str = "smart_device", **more) -> Device:
    mac = f"00:00:5E:00:53:{n:02X}"
    return Device(mac.lower(), mac, f"192.0.2.{n}", name, kind, named=True, last_seen=NOW - DAY,
                  **more)


LAMP, PRINTER, CAMERA = device(0x34, "lamp"), device(0x60, "office printer"), \
    device(0x40, "camera", "camera")


def door(of=LAMP, spot=None, signs=("next", "named", "missing"), sure=True, where="left",
         kind="hotspot", **more) -> dict:
    """As the live part makes it: only ``entry`` writes sentences."""
    told = {"first": NOW - 56 * DAY, "last": NOW - 2 * HOUR, "seen": 2, "looks": 20, **more}
    spot = spot or Spot("00:00:5E:00:53:35", "lamp fallback", 1, True, -81)
    users, one_of = told.pop("users", 0), told.pop("one_of", ())
    return words.entry(Door(kind, of, spot, sure, where, told.pop("imitated", False), signs,
                            one_of, users, told.pop("former", False)), **told)


def view(doors=(), earlier=(), known=29, live="none", channel=None, scanning=False, ready=True,
         burst=None, point=None, listened=True, problem="", ear5=None, **checked) -> dict:
    """The view of the part, with the real words."""
    seen = {"at": NOW - 2 * HOUR, "seconds": 150, "channels": "all", "networks": 9,
            "own_heard": True, "problem": problem, **checked} if listened else None
    if seen:
        seen["how"] = words.how(seen)
    lives = {"state": live, "channel": channel, "five": ear5,
             "words": words.between(live, channel, ear5)}
    said = words.picture(list(doors), seen, known, ready=ready, listened=listened,
                         problem=problem, live=lives, burst=burst, now=NOW,
                         earlier=earlier, question=point)
    return {**said, "at": NOW - 2 * HOUR, "scanning": scanning, "known": known,
            "doors": list(doors), "earlier": list(earlier), "checked": seen, "live": lives,
            "burst": burst, "unknown_point": point}


OPEN_LAMP = door(users=1)
PRINTER_DOOR = door(PRINTER, Spot("02:00:5E:00:53:60", "DIRECT-ab-Printer", 6, False, -58),
                    ("marked", "joined"), False, "beside", now=True, last=NOW - 20, seen=0)
PHONE_5 = door(CAMERA, Spot("02:00:00:00:00:4A", "camera setup", 149, True, -63), ("marked",
               "missing"), last=NOW - HOUR, seen=0)    # heard only by the adapter on 5 GHz
BOTH = {"five": [36, 40, 44, 48, 52, 56, 60, 64], "bands": {"2.4": "listened", "5": "listened"}}
ELSEWHERE = door(CAMERA, Spot("00:00:5E:00:53:B1", "Corner Cafe", 11, None, None), ("other",),
                 False, "left", "elsewhere", last=NOW - 3 * DAY)
TWINS = door(None, Spot("00:00:5E:00:53:71", "", 0, None, -70), ("next",), False, "unknown",
             one_of=(device(0x70, "hall lamp"), device(0x72, "hall sensor")), users=3)
BACK = door(device(0x20, "hall sensor"), Spot("00:00:5E:00:53:21", "sensor", 1, False, -90),
            last=NOW - 12 * DAY, back=NOW - 10 * DAY, seen=12)
GONE = door(device(0x22, "porch light"), Spot("00:00:5E:00:53:23", "porch", 1, True, -88),
            last=NOW - 40 * DAY)
JUST_BACK = door(last=NOW - HOUR, back=NOW - 30 * MIN)  # heard after the newest scan
AWAY = door(CAMERA, Spot("00:00:5E:00:53:B1", "Corner Cafe", 11, None, -80), ("other",), False,
            "left", "elsewhere", last=NOW - 30 * DAY)
HOSTILE = door(device(0x50, EVIL + " شبكة"), Spot("00:00:5E:00:53:51", EVIL[:32], 1, True, -40),
               signs=("next", "missing"))
QUESTION = {"bssid": "00:00:5E:00:53:F1", "count": 5, "ssid": "Upstairs", "channel": 11}

STATES = {
    "reading": view(known=0, ready=False, listened=False),
    "broken": {**view(known=0, ready=False, listened=False), "state": "error",
               "why": "The saved scans could not be read. It is tried again in a minute.",
               "headline": "Not working"},
    "no-devices": view(known=0, listened=False),
    "never": view(listened=False),
    "never-board-on": view(listened=False, live="on", channel=6),
    "could-not": view(listened=False, problem="no USB Wi-Fi adapter was free. Plug one in."),
    "quiet": view(earlier=[BACK, GONE, AWAY]),
    "seen-back": view(earlier=[JUST_BACK, GONE]),
    "quiet-one-device": view(known=1, seconds=None, live="version"),
    "quiet-channel-6": view(channels=[6], seconds=45, live="on", channel=6),
    "quiet-both-bands": view(**BOTH, live="on", channel=6, ear5=36),
    "quiet-5-searched": view(bands={"2.4": "listened", "5": "searched"}),
    "quiet-only-searched": view(channels=[1, 6, 11], seconds=None,
                                bands={"2.4": "searched", "5": "searched"}),
    "door-on-5": view([PHONE_5], **BOTH, ear5=36),
    "quiet-old": view(at=NOW - 7 * DAY, live="silent"),
    "not-at-home": view(own_heard=False, live="off"),
    "deaf": view(networks=0, own_heard=False, live="fault"),
    "failed-lately": view(problem="no USB Wi-Fi adapter was free", live="board"),
    "doors": view([OPEN_LAMP, PRINTER_DOOR, ELSEWHERE], [BACK], live="on", channel=6),
    "one-of": view([TWINS], live="new"),
    "scanning": view([OPEN_LAMP], scanning=True),
    "doors-failed-lately": view([OPEN_LAMP], problem="the adapter is busy. Try 192.0.2.1"),
    "router-away": view([PRINTER_DOOR], burst=words.burst("router", 5, NOW - 60)),
    "copies": view([PRINTER_DOOR], burst=words.burst("copies", 29, NOW - 60)),
    "many": view([OPEN_LAMP], burst=words.burst("many", 10, NOW - 60)),
    "question": view(point=QUESTION),
    "hostile": view([HOSTILE], [{**HOSTILE, "id": "h2"}], point={"bssid": EVIL, "count": 1}),
}


# --------------------------------------------------------------------------- the page
class Engine:
    """An engine that shows one view."""
    running, turn, beat, pulses = True, 1, 1, {}

    def __init__(self, shown: dict) -> None:
        self.shown = shown

    def live(self) -> dict:
        return {"at": NOW, "slot": None, "parts": {"doors": self.shown},
                "titles": {"doors": "Side doors"},
                "board": {"open": True, "talking": True, "channel": 6, "addition": False}}


@pytest.fixture(scope="module")
def web(tmp_path_factory):
    from dashboard.app import create_app
    from dashboard.auth import hash_password
    from dashboard.config import DashConfig
    root = tmp_path_factory.mktemp("doors")
    config = Config(root=root)
    config.results_dir.mkdir(parents=True)
    shutil.copytree(Path(__file__).parents[2] / "workflows", root / "workflows")
    app = create_app(config, DashConfig(
        user="admin", password_hash=hash_password("pw"), secret="s" * 32, readonly=False,
        path=root / "data" / "dashboard.json"))
    client = TestClient(app)
    token = re.search(r'name="csrf" value="([^"]+)"', client.get("/login").text).group(1)
    client.post("/login", data={"username": "admin", "password": "pw", "csrf": token})
    client.state = app.state
    return client


@pytest.fixture(scope="module")
def page(web):
    """page(view) -> the page as a tree, page(view, readonly=True) as others see it. A page
    takes a while on a busy box, so each one is made once and nobody changes it."""
    made = {}

    def load(shown: dict, readonly: bool = False) -> "Tree":
        key = json.dumps([shown, readonly])
        if key not in made:
            web.state.radio, web.state.dash_config.readonly = Engine(shown), readonly
            got = web.get("/radio")
            web.state.radio, web.state.dash_config.readonly = None, False
            assert got.status_code == 200
            made[key] = Tree(got.text)
        return made[key]
    return load


class Tree(HTMLParser):
    """A page as nested lists: [tag, {attribute: value}, [children]]; a text is a string."""
    EMPTY = {"meta", "link", "input", "br", "img", "hr", "path", "circle", "rect", "line"}

    def __init__(self, html: str) -> None:
        super().__init__()
        self.top = ["html", {}, []]
        self.stack = [self.top]
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        node = [tag, {k: v or "" for k, v in attrs}, []]
        self.stack[-1][2].append(node)
        if tag not in self.EMPTY:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.stack[-1][2].append([tag, {k: v or "" for k, v in attrs}, []])

    def handle_endtag(self, tag):
        if tag in [n[0] for n in self.stack[1:]]:
            while self.stack.pop()[0] != tag:
                pass

    def handle_data(self, data):
        self.stack[-1][2].append(data)


def nodes(node, unseen: bool = False):
    """All elements that a person without JavaScript sees, in order."""
    for child in node[2]:
        if isinstance(child, list) and child[0] not in ("template", "script") and (
                unseen or "hidden" not in child[1]):
            yield child
            yield from nodes(child, unseen)


def text(node) -> str:
    """What stands in it, as a person reads it."""
    def parts(n):
        for c in n[2]:
            if isinstance(c, str):
                yield c
            elif "hidden" not in c[1] and c[0] not in ("template", "script", "noscript"):
                yield " "
                yield from parts(c)
                yield " "
    return " ".join("".join(parts(node)).split())


def section(tree) -> list:
    top = tree.top if isinstance(tree, Tree) else tree
    return next(n for n in nodes(top) if n[1].get("id") == "radio-doors")


def places(node) -> list:
    """[(name, text, class, link, switched off)] of every named place that can be seen."""
    return [(n[1]["data-f"], text(n), n[1].get("class", ""), unquote(n[1].get("href", "")),
             "disabled" in n[1]) for n in nodes(node) if "data-f" in n[1]]


def named(node, name: str) -> list:
    return [text(n) for n in nodes(node) if n[1].get("data-f") == name]


# --------------------------------------------------------------------------- without JavaScript
@pytest.mark.parametrize("name", STATES)
def test_every_state_is_told_without_javascript(page, name):
    v = STATES[name]
    said, spoken = section(page(v)), text(section(page(v)))
    assert named(said, "headline") == [v["headline"]] and v["why"] in spoken
    assert v["live"]["words"] in spoken
    for d in v["doors"] + v["earlier"]:
        row = next(n for n in nodes(said) if n[1].get("id") == "door-" + d["id"])
        for key in ("title", "means", "why", "bssid"):
            assert " ".join(d[key].split()) in text(row)
        # Whoever is back needs no advice, and nobody uses a hotspot of last week.
        assert (" ".join(d["todo"].split()) in text(row)) is not bool(d["back"])
        assert named(row, "guests") == ([d["guests"]] if d["guests"] and d in v["doors"] else [])
    if v["burst"]:
        assert all(v["burst"][k] in spoken for k in ("title", "means", "todo"))
    assert ("A scan is running" in spoken) is v["scanning"]
    assert "None" not in spoken.replace("None heard", "") and "undefined" not in spoken


@pytest.mark.parametrize("name", [n for n, v in STATES.items() if v["checked"]])
def test_how_the_box_listened_is_told_in_the_words_of_the_report(page, name):
    v = STATES[name]
    how, = named(section(page(v)), "how")
    sentence, _, ago = how.rpartition(", ")
    report = words.none_words(v["checked"], v["known"])
    if v["doors"] or name == "seen-back":      # then only how and how long it listened
        assert "No hotspot" not in how
        report = report[report.index("Listened"):]
    if name == "door-on-5":
        assert "149 (5 GHz)" in named(section(page(v)), "channel")
        assert named(section(page(v)), "scans") == ["not yet, only the adapter on 5 GHz has "
                                                    "heard it"]
    assert sentence + "." == report
    assert ago == ("7 days ago." if name == "quiet-old" else "2 h ago.")


def test_an_old_door_stays_when_the_last_scan_could_not_listen(page):
    said = section(page(STATES["doors-failed-lately"]))
    assert named(said, "problem") == ["The last scan could not listen: the adapter is busy."]
    assert named(said, "title") == [OPEN_LAMP["title"]]
    # without a door the base shows that reason itself, above everything: not twice
    alone = section(page(STATES["failed-lately"]))
    assert named(alone, "problem") == [] and text(alone).count("could not listen") == 1


@pytest.mark.parametrize("problem", ["The adapter is busy", "Not at 192.0.2.1. Try again.",
                                     "x" * 300])
def test_that_reason_is_told_in_the_same_words_with_and_without_doors(page, problem):
    alone = view(problem=problem)["why"]
    assert named(section(page(view([OPEN_LAMP], problem=problem))), "problem") == [alone]


def test_the_part_itself_fills_the_section(page, tmp_path):
    from core.radio.part_doors import DoorsPart
    from tests.radio.helpers import Lab
    lab = Lab(tmp_path, DoorsPart, addition=True).run(60)
    lab.air.scene("lamp_hotspot")
    said = section(page(lab.run(100).view("doors")))
    assert named(said, "title") == ["lamp probably opened its own hotspot, without a password"]
    assert named(said, "when") == ["heard now"] and named(said, "lock") == ["none"]
    assert named(said, "scans") == ["not yet, only the sensor board has heard it"]
    assert "listens on channel 6 only" in named(said, "between")[0]


def test_a_door_says_only_what_was_heard(page):
    rows = {n[1]["id"]: n for n in nodes(section(page(STATES["doors"])))
            if n[0] == "li"}
    lamp, printer, camera, sensor = (rows["door-" + d["id"]] for d in (
        OPEN_LAMP, PRINTER_DOOR, ELSEWHERE, BACK))
    assert [named(r, "when") for r in (lamp, printer, camera, sensor)] == [
        ["heard 2 h ago"], ["heard now"], ["heard 3 days ago"], ["heard 12 days ago"]]
    assert [named(r, "lock") for r in (lamp, printer, camera)] == [
        ["none"], ["asks for one"], ["not known"]]
    assert [named(r, "ssid") for r in (lamp, camera)] == [["“lamp fallback”"], ["“Corner Cafe”"]]
    assert named(lamp, "scans") == ["2 of 20 that listened"]
    assert named(printer, "scans") == ["not yet, only the sensor board has heard it"]
    assert [named(r, "reason") for r in (lamp, printer, camera)] == [
        ["Why yours"], ["Why it may be yours"], ["How we know"]]
    assert named(camera, "signal") == ["not known"]
    assert named(sensor, "after") == ["Seen back in your network 10 days ago."]
    assert "is-back" in sensor[1]["class"] and "is-bad" in lamp[1]["class"]


def test_an_earlier_door_that_fell_silent_is_not_called_closed(page):
    after = named(section(page(STATES["quiet"])), "after")
    assert after[1:] == ["Not heard since then. That does not prove that it is closed.",
                         "Not heard there since then."]


def test_a_hotspot_that_fits_two_devices_names_both_and_leads_to_none(page):
    row = next(n for n in nodes(section(page(STATES["one-of"]))) if n[0] == "li")
    assert named(row, "which") == [TWINS["why"]] and "hall lamp or hall sensor" in TWINS["why"]
    assert named(row, "ssid") == ["hidden"] and not [n for n in nodes(row) if n[0] == "a"]
    assert named(row, "why") == []                      # it stands above already


@pytest.mark.parametrize("dbm", [-30, -50, -51, -65, -66, -78, -79, -99])
def test_the_strength_has_the_same_word_as_everywhere(page, dbm):
    said = section(page(view([{**OPEN_LAMP, "rssi": dbm}])))
    assert named(said, "signal") == [f"{signal_word(dbm)} ({dbm} dBm)"]


def test_the_question_names_the_access_point(page):
    said = section(page(STATES["question"]))
    assert named(said, "question") == [words.question(5)]
    assert named(said, "point") == [QUESTION["bssid"]]
    assert named(section(page(view(point={**QUESTION, "count": 1}))), "question") == [
        words.question(1)]
    assert named(said, "answers") == []                 # two buttons that need JavaScript


def test_names_from_the_air_are_only_text(page):
    tree = page(STATES["hostile"])
    assert not [n for n in nodes(tree.top, unseen=True) if n[0] == "img" or "onerror" in n[1]]
    assert EVIL[:32] in named(section(tree), "ssid")[0]


def test_the_section_still_speaks_when_nothing_runs(web):
    said = section(Tree(web.get("/radio").text))
    assert "SENTINEL_RADIO=0" in text(said)
    assert named(said, "listen") == named(said, "how") == named(said, "scan") == []


# --------------------------------------------------------------------------- the ways on
def test_listen_again_is_a_plain_form_for_the_survey(page, web):
    for name, label, off in (("doors", "Listen again (3 min)", False),
                             ("scanning", "Listen again (3 min)", True),
                             ("never", "Listen now (3 min)", False)):
        said = section(page(STATES[name]))
        form = next(n for n in nodes(said) if n[0] == "form")
        assert (form[1]["method"], form[1]["action"]) == ("post", "/run/wireless_survey")
        fields = {n[1]["name"]: n[1]["value"] for n in nodes(form) if n[0] == "input"}
        assert fields == {"csrf": web.cookies["sentinel_csrf"], "target": ""}
        button = next(n for n in nodes(form) if n[0] == "button")
        assert (text(button), "disabled" in button[1]) == (label, off)


def test_the_links_lead_to_pages_that_choose_the_right_thing(page, web):
    links = [n[1]["href"] for n in nodes(section(page(STATES["doors"]))) if n[0] == "a"]
    assert "/schedule?workflow=wireless_survey" in links
    assert "/assets/" + LAMP.key in [unquote(x) for x in links]
    chosen = web.get("/schedule?workflow=wireless_survey").text
    assert re.search(r'<option value="wireless_survey" selected', chosen)
    said = section(page(STATES["no-devices"]))
    assert [n[1]["href"] for n in nodes(said) if n[0] == "a"][0] == "/scan?goal=quick"
    assert named(said, "listen") == []                  # first the network, then the air
    for name in ("reading", "broken"):                  # which of the two is not known then
        said = section(page(STATES[name]))
        assert named(said, "listen") == named(said, "scan") == []


@pytest.mark.parametrize("name", ["doors", "question", "no-devices", "never"])
def test_a_read_only_page_has_no_buttons(page, name):
    said = section(page(STATES[name], readonly=True))
    assert not [n for n in nodes(said, unseen=True) if n[0] in ("button", "form", "input")]
    links = {n[1]["href"].partition("/assets/")[1] for n in nodes(said) if n[0] == "a"}
    assert links <= {"/assets/"}                        # only to the pages of the devices
    assert STATES[name]["headline"] in text(said)


# --------------------------------------------------------------------------- the script
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

_BROWSER = r"""
const vm = require("vm"), input = JSON.parse(require("fs").readFileSync(0, "utf8"));
let writes = [], moved = [], scrolled = [];           // what the script did to the page
class Element {
  constructor(tag, attrs) {
    this.tag = tag; this.attrs = attrs || {}; this.kids = []; this.parent = null; this.on = {};
    this.dataset = new Proxy({}, { get: (_, k) => this.attrs["data-" + String(k)] });
  }
  static of([tag, attrs, kids]) {
    const e = new Element(tag, Object.assign({}, attrs));
    const into = tag === "template" ? (e.content = new Element("fragment")) : e;
    for (const k of kids) into.kids.push(typeof k === "string" ? k : Element.of(k));
    into.children.forEach(k => { k.parent = into; });
    return e;
  }
  tree() { return [this.tag, { ...this.attrs }, this.kids.map(k => k.tree ? k.tree() : k)]; }
  cloneNode() { return Element.of(this.tree()); }
  get children() { return this.kids.filter(k => k instanceof Element); }
  get firstChild() { return this.kids[0] || null; }
  get textContent() { return this.kids.map(k => k.tree ? k.textContent : k).join(""); }
  set textContent(t) { writes.push(this.attrs["data-f"] || this.tag); this.kids = [String(t)]; }
  get id() { return this.attrs.id || ""; }
  set id(v) { this.attrs.id = v; }
  get className() { return this.attrs.class || ""; }
  set className(v) { this.attrs.class = v; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  matches(selector) {                                 // tag.class[name="value"], each optional
    const m = /^(\w+)?(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(selector);
    if (!m) throw new Error("not a selector this page knows: " + selector);
    return (!m[1] || this.tag === m[1]) && (!m[2] || this.className.split(" ").includes(m[2]))
      && (!m[3] || (m[3] in this.attrs && (m[4] === undefined || this.attrs[m[3]] === m[4])));
  }
  all() { return this.children.flatMap(k => [k, ...k.all()]); }
  querySelectorAll(s) { return this.all().filter(e => e.matches(s)); }
  querySelector(s) { return this.querySelectorAll(s)[0] || null; }
  closest(s) { return this.matches(s) ? this : this.parent && this.parent.closest(s); }
  contains(e) { return e === this || !!e.parent && this.contains(e.parent); }
  removeChild(k) { this.kids.splice(this.kids.indexOf(k), 1); k.parent = null; }
  insertBefore(k, before) {
    if (k.parent) k.parent.removeChild(k);
    this.kids.splice(before ? this.kids.indexOf(before) : this.kids.length, 0, k);
    k.parent = this; moved.push(k.id);
  }
  addEventListener(type, f) { (this.on[type] = this.on[type] || []).push(f); }
  click() {
    if (this.disabled) return;
    for (let e = this; e; e = e.parent) (e.on.click || []).forEach(f => f({ target: this }));
  }
  getBoundingClientRect() { return { top: 0, bottom: 10 }; }
  scrollIntoView() { scrolled.push(this.id); }
}
for (const flag of ["hidden", "open", "disabled"])
  Object.defineProperty(Element.prototype, flag, {
    get() { return flag in this.attrs; },
    set(on) { if (on) this.attrs[flag] = ""; else delete this.attrs[flag]; } });

async function visit(job) {
  const html = Element.of(job.page), byId = id => html.all().find(e => e.id === id) || null;
  const old = byId("radio-find");                     // the neighbour that Find it leads to
  if (old) old.parent.removeChild(old);
  if (job.find) html.insertBefore(new Element("section", { id: "radio-find" }), null);
  const answers = [...job.answers || []], asked = [], timers = [];
  let clock = 1.7e12, stream = null;
  const window = { innerHeight: 900, console, addEventListener() {} };
  const context = vm.createContext({
    window, console, URLSearchParams, location: { hash: job.hash || "" }, clock: () => clock,
    document: { hidden: false, getElementById: byId, createElement: t => new Element(t),
                querySelector: s => html.querySelector(s), addEventListener() {},
                querySelectorAll: s => html.querySelectorAll(s) },
    setTimeout() {}, clearTimeout() {}, AbortController,
    setInterval: (f, ms) => timers.push([f, ms]),
    EventSource: class {
      constructor() { this.heard = {}; stream = this; }
      addEventListener(type, f) { this.heard[type] = f; }
      close() {}
    },
    fetch: async (url, o) => {
      asked.push([url, JSON.parse(o.body.get("args")), o.body.get("csrf")]);
      const said = answers.shift() || { ok: true, words: "Noted." };
      return { status: 200, json: async () => said };
    } });
  const look = () => ({ writes: writes.splice(0), moved: moved.splice(0), asked: asked.splice(0),
    scrolled: scrolled.splice(0), hash: context.location.hash, page: html.tree() });
  look();
  vm.runInContext("Date.now = clock;", context);
  vm.runInContext(input.core, context);
  vm.runInContext(input.script, context);
  const seen = [look()];
  for (const step of job.steps || []) {
    if (step.show) stream.heard.live({ data: JSON.stringify(
      { ...job.live, parts: { doors: step.show } }) });
    if (step.wait) { clock += step.wait * 1000; timers.forEach(t => t[1] > 9000 && t[0]()); }
    if (step.close) byId(step.close).querySelector("details").open = false;
    if (step.click) (step.row ? byId(step.row) : html).querySelector(step.click).click();
    await new Promise(done => setImmediate(done));    // the answer of the box is there
    seen.push(look());
  }
  return seen;
}
(async () => {
  const out = [];
  for (const job of input.jobs) out.push(await visit(job));
  console.log(JSON.stringify(out));
})();
"""


def main(tree) -> list:
    """The part of the page that the scripts of the radio features work on."""
    return next(n for n in nodes(tree.top) if n[0] == "main")


def browse(*jobs: dict) -> list:
    """Each job is a visit: {"page": Tree, "steps": [{"show": view} | {"click": ..} ..]}. Back
    comes what the script has done after loading and after each step, and the page then."""
    told = Engine({}).live()
    for job in jobs:
        job["page"] = main(job["page"])
        job["live"] = {"running": True, "why": "", **told}
    r = subprocess.run(
        ["node", "-e", _BROWSER], text=True, capture_output=True, timeout=120, check=False,
        input=json.dumps({"jobs": jobs, "core": (STATIC / "core.js").read_text("utf-8"),
                          "script": (STATIC / "doors.js").read_text("utf-8")}))
    assert r.returncode == 0 and not r.stderr, r.stderr
    return json.loads(r.stdout)


def as_text(told: list) -> list:
    """The places without the buttons that only a script can serve, and what contains them."""
    return [p for p in told if p[0] not in ("find", "answers", "acts", "ask")]


@needs_node
def test_the_script_can_be_read_by_node():
    r = subprocess.run(["node", "--check", str(STATIC / "doors.js")], capture_output=True,
                       text=True, timeout=30, check=False)
    assert r.returncode == 0, r.stderr
    assert "innerHTML" not in (STATIC / "doors.js").read_text("utf-8")


@needs_node
def test_the_script_says_what_the_template_says(page):
    """From every state to the next one, in both directions: what the script has made of the
    old page is what the new one says without it."""
    names, pages = list(STATES), {n: page(v) for n, v in STATES.items()}
    there = [(a, b) for a, b in zip(names, names[1:] + names[:1])]
    ways = there + [(b, a) for a, b in there]
    visits = browse(*({"page": pages[a], "steps": [{"show": STATES[b]}]} for a, b in ways))
    for (a, b), visit in zip(ways, visits):
        assert as_text(places(section(visit[1]["page"]))) == as_text(
            places(section(pages[b]))), f"{a} -> {b}"


@needs_node
def test_nothing_is_written_when_nothing_has_changed(page):
    visits = browse(*({"page": page(v), "steps": [{"show": v}, {"wait": 5}]}
                      for v in STATES.values()))
    for name, visit in zip(STATES, visits):
        assert all(seen["writes"] == seen["moved"] == [] for seen in visit), name


@needs_node
def test_a_new_value_changes_its_place_and_nothing_else(page):
    louder = {**OPEN_LAMP, "rssi": -60, "now": True, "last": NOW - 5}
    row = "door-" + OPEN_LAMP["id"]
    visit, = browse({"page": page(STATES["doors"]), "steps": [
        {"close": row},
        {"show": view([louder, PRINTER_DOOR, ELSEWHERE], [BACK], live="on", channel=6)}]})
    step = visit[2]
    assert sorted(step["writes"]) == ["signal", "when"] and step["moved"] == []
    lamp = next(n for n in nodes(section(step["page"])) if n[1].get("id") == row)
    assert not [n for n in nodes(lamp) if n[0] == "details" and "open" in n[1]]


@needs_node
def test_doors_come_go_and_change_their_order(page):
    a, b, c = OPEN_LAMP, PRINTER_DOOR, ELSEWHERE
    visit, = browse({"page": page(view([a, b])), "steps": [
        {"show": view([c, a, b])}, {"show": view([b, c])}, {"show": view([], [a])},
        {"show": view([a])}]})
    lists = [[n[1]["id"][5:] for n in nodes(section(s["page"])) if n[0] == "li"]
             for s in visit[1:]]
    assert lists == [[c["id"], a["id"], b["id"]], [b["id"], c["id"]], [a["id"]], [a["id"]]]
    assert visit[1]["moved"] == ["door-" + c["id"]]       # the others stay in place
    first = next(n for n in nodes(section(visit[4]["page"])) if n[0] == "details")
    assert "open" in first[1]


@needs_node
def test_the_ages_go_on_by_themselves(page):
    visit, = browse({"page": page(STATES["doors"]), "steps": [{"wait": 3 * HOUR}]})
    said = section(visit[1]["page"])
    assert named(said, "when")[0] == "heard 5 h ago"
    assert named(said, "how")[0].endswith("2.4 GHz channels, 5 h ago.")


@needs_node
def test_find_it_only_for_a_hotspot_that_is_surely_ours(page):
    protected = {**OPEN_LAMP, "id": "h9", "open": False}
    doubtful = {**OPEN_LAMP, "id": "h8", "sure": False}
    doors = [OPEN_LAMP, protected, PRINTER_DOOR, ELSEWHERE, TWINS, doubtful]
    shown = view(doors, [BACK])
    with_it, without, refused, there = browse(
        {"page": page(shown), "find": True, "steps": [
            {"click": '[data-f="find"]', "row": "door-h9"},
            {"click": '[data-f="find"]', "row": "door-h9"}]},
        {"page": page(shown), "find": False},
        {"page": page(shown), "find": True, "answers": [{"ok": False, "words": "Not now."}],
         "steps": [{"click": '[data-f="find"]', "row": "door-h9"}]},
        {"page": page(shown), "find": True, "hash": "#radio-find",
         "steps": [{"click": '[data-f="find"]', "row": "door-h9"}]})
    rows = {n[1]["id"]: named(n, "find") for n in nodes(section(with_it[0]["page"]))
            if n[0] == "li"}
    assert [k[5:] for k, v in rows.items() if v] == [OPEN_LAMP["id"], "h9"]
    assert named(section(without[0]["page"]), "find") == []
    _, first, again = with_it
    (url, args, csrf), = first["asked"]
    assert url == "/api/radio/find/start" and args == {"key": LAMP.key, "door": True} and csrf
    assert first["hash"] == "radio-find"
    assert again["asked"]                               # the button can be pressed again
    assert refused[1]["hash"] == ""                     # stay here, core.js shows the reason
    assert there[1]["scrolled"] == ["radio-find"]       # the address says so already


@needs_node
def test_the_owner_answers_whose_access_point_it_is(page):
    visit, no, refused = browse(
        {"page": page(STATES["question"]), "steps": [
            {"click": '[data-answer="yes"]'}, {"show": {**STATES["question"], "known": 30}}]},
        {"page": page(STATES["question"]), "steps": [{"click": '[data-answer="no"]'}]},
        {"page": page(STATES["question"]), "answers": [{"ok": False, "words": "Not now."}],
         "steps": [{"click": '[data-answer="yes"]'}]})
    assert named(section(visit[0]["page"]), "answers") == ["Yes, it is mine No"]
    (url, args, _), = visit[1]["asked"]
    assert url == "/api/radio/doors/mine" and args == {"bssid": QUESTION["bssid"], "yes": True}
    assert no[1]["asked"][0][1]["yes"] is False
    # answered: it does not come up again while the box still thinks about it
    assert [named(section(s["page"]), "question") for s in visit[1:]] == [[], []]
    assert named(section(refused[1]["page"]), "question") == [words.question(5)]


def test_the_question_names_the_access_point_and_a_read_only_page_says_why_it_is_silent(page):
    said = section(page(STATES["question"]))
    assert named(said, "point-name") == ["Its name: “Upstairs”, channel 11."]
    assert "read-only" not in text(said)
    assert "cannot be answered here" in text(section(page(STATES["question"], readonly=True)))


def test_nobody_is_said_to_have_no_hotspot_when_nobody_is_known(page):
    assert "No hotspot" not in text(section(page(view(known=0))))


@needs_node
def test_a_link_from_another_page_opens_its_door(page):
    row = "door-" + ELSEWHERE["id"]
    visit, = browse({"page": page(STATES["doors"]), "hash": "#" + row})
    opened = [n for n in nodes(section(visit[0]["page"])) if n[1].get("id") == row]
    assert [n for n in nodes(opened[0]) if n[0] == "details" and "open" in n[1]]


@needs_node
def test_a_read_only_page_gets_no_buttons_from_the_script(page):
    visit, = browse({"page": page(STATES["quiet"], readonly=True), "find": True, "steps": [
        {"show": STATES["doors"]}, {"show": STATES["question"]}, {"show": STATES["no-devices"]}]})
    for step in visit[1:]:
        said = section(step["page"])
        assert not [n for n in nodes(said, unseen=True) if n[0] in ("button", "form")]


@needs_node
def test_hostile_names_stay_text_in_the_script(page):
    visit, = browse({"page": page(STATES["quiet"]), "steps": [{"show": STATES["hostile"]}]})
    said = section(visit[1]["page"])
    assert not [n for n in nodes(said, unseen=True) if n[0] == "img"]
    assert EVIL[:32] in named(said, "ssid")[0] and EVIL[:20] in named(said, "title")[0]


@needs_node
def test_the_engine_goes_away_and_comes_back(page):
    gone = {"state": "unavailable", "why": "The radio features are not running.",
            "headline": "Not running", "level": "none", "at": 0}
    visit, = browse({"page": page(STATES["doors"]), "steps": [
        {"show": gone}, {"show": STATES["doors"]}]})
    lost, back = (section(s["page"]) for s in visit[1:])
    assert named(lost, "headline") == ["Not running"] and named(lost, "title") == []
    assert len(named(back, "title")) == 4
