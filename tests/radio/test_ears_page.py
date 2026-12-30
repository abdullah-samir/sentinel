# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check on the page "Radio": what the section says without JavaScript, and that its script
says the same afterwards. The page comes from the real dashboard; js/radio/core.js and ears.js
run in node with a browser that is just large enough for them. All numbers are made up."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
from jinja2 import Environment, FileSystemLoader

from core.adapters import NO_EAR
from core.radio import hearing
from core.radio.ears_view import UNPROVEN
from core.radio.part_ears import EarsPart
from tests.dashboard.test_topology_map import _Tree, needs_node
from tests.dashboard.test_v5_dashboard import login, make_env
from tests.radio.helpers import Lab
from tests.radio.test_base_shown import _Running
from tests.radio.test_ears_live import long_tap

DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"
TEMPLATE = DASHBOARD / "templates" / "radio" / "ears.html"
SCRIPTS = [DASHBOARD / "static" / "js" / "radio" / name for name in ("core.js", "ears.js")]
NOW = 1_800_000_000.0
MIN, HOUR = 60, 3600
EVIL = "<img src=x onerror=alert(1)>\"'`{{ 7 * 7 }}"


# --------------------------------------------------------------------------- #
# what the engine can say (designs/ears.md, 2.1)
# --------------------------------------------------------------------------- #
def _ear(key: str, name: str, **more) -> dict:
    return {"key": key, "name": name, "state": "waiting", "level": "none", "of100": None,
            "about": False, "value": "–", "small": "", "words": "", "heard": None, "wanted": None,
            "share": None, "seconds": None, "signal": None, "usual": None, "channel": 6, "at": NOW,
            "by": "", "networks": None, **more}


def _board(n=None, **more) -> dict:
    if n is None:
        return _ear("board", "Big antenna", **{"small": "needs the addition", "state":
                    "not_installed", "words": "Needs the radio addition on the board.", **more})
    return _ear("board", "Big antenna", **{
        "state": "ok", "level": hearing.level(n / 100), "of100": n, "value": "", "small": "−53 dBm",
        "words": hearing.words(n / 100) + ".", "heard": n * 29 + 29, "wanted": 2930,
        "share": n / 100, "seconds": 300, "signal": -53, "usual": -53, **more})


def _adapter(n=None, **more) -> dict:
    if n is None:
        return _ear("adapter", "USB adapter", **{"small": "not checked yet", **more})
    return _ear("adapter", "USB adapter", **{
        "state": "ok", "level": hearing.level(n / 100), "of100": n, "value": "",
        "words": "The USB adapter hears well here.", "heard": round(5.86 * n), "wanted": 586,
        "share": n / 100, "seconds": 60, "signal": -61, "at": NOW - 5 * MIN, "by": "check",
        "networks": 9, **more})


LINK = _ear("link", "Pi's own Wi-Fi", state="ok", level="good", value="strong", signal=-64,
            small="−64 dBm", words="Shows only the strength, it cannot count.")
RADIOS = _ear("radios", "Small radios", state="ok", level="good", value="answer",
              at=NOW - 12 * MIN, small="strong signals only",
              words="They notice strong signals and cannot count.")
SCAN = _adapter(80, about=True, level="none", heard=125, wanted=156, seconds=16, by="scan",
                at=NOW - 3 * HOUR, networks=None, words="An estimate: only 16 s on your channel.")
NO_CHECK = {"running": False, "at": 0, "by": "", "rows": [], "best": "", "cut": "", "words": ""}


def _counted(board, adapter, **more) -> dict:
    rows = [{"key": k, "heard": round(586 * s), "wanted": 586, "share": s, "signal": -55,
             "networks": n} for k, s, n in (("board", board, 14), ("adapter", adapter, 9))
            if s is not None]
    return {"at": NOW - 5 * MIN, "rows": rows, "best": "", **more}


def _view(*ears, n=None, **more) -> dict:
    share = None if n is None else n / 100
    return {"state": "ok", "why": "", "at": NOW, "headline": hearing.headline(share),
            "level": hearing.level(share), "say": hearing.meaning(share), "main": "board",
            "watched": "board", "best": "", "busy": None, "ears": [*ears, LINK, RADIOS],
            "compare": NO_CHECK, "checks": [], **more}


BOTH = _counted(.97, .81, best="board")
SCANNING = {"short": "a scan is running", "words": "A scan is running. Check "
                                                   "again when it has ended."}
FAR = _ear("far", "Stick for 5\u00a0GHz", state="ok", level="good", of100=92, value="", signal=-62,
           small="−62 dBm", words=f"Hears well. {UNPROVEN}", heard=2696, wanted=2930, share=.92,
           seconds=300, usual=-61, channel=36)
NO_FAR = _ear("far", "Stick for 5\u00a0GHz", state="not_installed", small="no ear",
              words=NO_EAR["5"], channel=None, at=None)


def _five(far: dict, **more) -> dict:
    v = _view(_board(97), SCAN, n=97, **more)
    return {**v, "ears": [*v["ears"], far]}


STATES = {
    "five": _five(FAR),
    "five badly": _five({**FAR, "of100": 31, "share": .31, "level": "warn"}, level="warn"),
    "five missing": _five(NO_FAR),
    "well": _view(_board(97), SCAN, n=97, checks=[
        BOTH, _counted(None, .62, at=NOW - 2 * HOUR), _counted(1.0, .999, at=NOW - 3 * 86400)]),
    "badly": _view(_board(31, signal=-88), _adapter(81), n=31, why="Check the antenna's plug."),
    "result": _view(_board(97), _adapter(81), n=97, checks=[BOTH], compare={
        **NO_CHECK, **BOTH, "clock": "14:06",
        "words": "The big antenna hears your router better here."}),
    "alike": _view(_board(99), _adapter(98), n=99, compare={
        **NO_CHECK, **_counted(.99, .98), "words": "Both hear the router equally well here. "
                                                   "Check again farther from it."}),
    "nobody": _view(_board(0), _adapter(0, networks=0), n=0, compare={
        **NO_CHECK, **_counted(0.0, 0.0), "words": "No ear hears your router. Is it on?"}),
    "cut": _view(_board(97), SCAN, n=97, busy=SCANNING, compare={
        **NO_CHECK, "at": NOW - 30, "cut": "Stopped after 23 s: a scan has begun."}),
    "old result": _view(_board(97), _adapter(81, at=NOW - 2 * HOUR, level="none"), n=97, compare={
        **NO_CHECK, **BOTH, "at": NOW - 601, "words": "The big antenna hears it better."}),
    "running": _view(_board(97), _adapter(), headline="Checking all ears", level="none",
                     why="Keep the box still.", compare={**NO_CHECK, "running": True, "at": NOW}),
    "today": _view(_board(), _adapter(), state="waiting", headline="Not checked yet", main=None,
                   why="The big antenna needs the radio addition on the board. The USB adapter "
                       "counts in a check without it."),
    "today, checked": _view(_board(), _adapter(97), headline="USB adapter hears well: 97 of 100",
                            level="good", main="adapter", say="", compare={
                                **NO_CHECK, **_counted(None, .97)}),
    "silent": _view(_board(small="silent since 14:02", words="Silent since 14:02."), _adapter(81),
                    state="unavailable", headline="The board is silent", level="warn",
                    why="The sensor board says nothing. The other ears still work."),
    "busy radios": {**_view(_board(97), SCAN, n=97), "ears": [
        _board(97), SCAN, {**LINK, "value": "–", "small": "not on Wi-Fi", "signal": None,
                           "words": "The Pi uses a cable, or has no connection."},
        {**RADIOS, "value": "in use", "small": "asked when they rest", "words": "", "at": None}]},
    "no router": _view(_board(small="", words=""), _adapter(), state="waiting", main=None,
                       headline="Which Wi-Fi is yours?", why="Connect the Pi to it once.",
                       busy={"short": "which Wi-Fi?", "words": "Sentinel does not know yet which "
                                                               "Wi-Fi is yours."}),
    "hostile": {**_view(_board(value=EVIL, small=EVIL, words=EVIL, level=EVIL, by=EVIL),
                        _adapter(value="", small=EVIL, words=EVIL), headline=EVIL, say=EVIL,
                        why=EVIL, main=EVIL),
                "busy": {"short": EVIL, "words": EVIL},
                "compare": {**NO_CHECK, "at": NOW - 5, "cut": EVIL}},
    "fault": {"state": "error", "why": "Something went wrong here. It is tried again in a minute.",
              "headline": "Not working", "level": "warn", "at": NOW},
}


class Engine(_Running):
    pulses: dict = {}

    def live(self):
        return {**super().live(), "at": NOW, "titles": {"ears": "Ear check"}}


@pytest.fixture(scope="module")
def web(tmp_path_factory):
    """Somebody who is signed in: one for all tests here, they only look."""
    _config, _dash, app = make_env(tmp_path_factory.mktemp("page"))
    return login(app)[0]


def _page(web, view, readonly=False) -> str:
    web.app.state.radio = Engine({"ears": view} if view else {})
    web.app.state.dash_config.readonly = readonly
    answer = web.get("/radio")
    assert answer.status_code == 200
    return answer.text


def _section(html: str) -> str:
    return re.search(r'<section [^>]*id="radio-ears".*?</section>', html, re.S).group(0)


def _words(html: str) -> str:
    """What a person reads: nothing that is hidden, no tags."""
    tree = _Tree(html)

    def read(node):
        if isinstance(node, str):
            return node
        return "" if "hidden" in node[1] else " ".join(map(read, node[2]))
    return " ".join(read(tree.root).split())


# --------------------------------------------------------------------------- #
# without JavaScript
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name, said", [
    ("well", ["Hears well: 97 of 100 “No alarm” means something here.",
              "Takes about a minute and only listens.", "about 8 of 10",
              "An estimate: only 16 s on your channel. scan 3 h ago · 125 of 156 calls · −61 dBm",
              "Hears well. 2,842 of 2,930 calls in 5 min · −53 dBm, usually −53 dBm",
              "Strong signal", "Both answer They notice strong signals and cannot count. "
                               "asked 12 min ago", "97 of 100, 14 networks 81 of 100, 9 networks",
              "2 h ago – 62 of 100, 9 networks", "3 days ago 100 of 100, 14 networks 99 of 100"]),
    ("badly", ["Check the antenna's plug.", "31 of 100", "“No alarm” means little here."]),
    ("result", ["Checked at 14:06: big antenna 97 of 100, USB adapter 81 of 100. The big "
                "antenna hears your router better here.", "check 5 min ago · 475 of 586 calls · −61 dBm · "
                                            "9 networks heard well"]),
    ("alike", ["Both hear the router equally well here."]),
    ("nobody", ["Checked: big antenna 0 of 100, USB adapter 0 of 100. No ear hears your router."]),
    ("cut", ["Stopped after 23 s: a scan has begun.", SCANNING["words"]]),
    ("running", ["Checking all ears", "A check is running. It takes about a minute."]),
    ("today", ["Not checked yet", "Needs the addition", "Not checked yet"]),
    ("today, checked", ["USB adapter hears well: 97 of 100", "Checked: USB adapter 97 of 100."]),
    ("silent", ["The board is silent", "Silent since 14:02", "81 of 100"]),
    ("busy radios", ["Not on Wi-Fi", "In use", "Asked when they rest.", "about 8 of 10"]),
    ("no router", ["Which Wi-Fi is yours?", "No number", "Sentinel does not know yet"]),
    ("five", ["Stick for 5 GHz your router's channel there 92 of 100 Hears well. This count is "
              "new and not proven yet. 2,696 of 2,930 calls in 5 min · −62 dBm, usually −61 dBm"]),
    ("five missing", [f"Stick for 5 GHz your router's channel there No ear {NO_EAR['5']}"]),
])
def test_the_present_state_is_there_without_javascript(web, name, said):
    words = _words(_section(_page(web, STATES[name])))
    for one in [*said, "Your router calls “I am here” about ten times a second"]:
        assert one in words
    assert ("The button needs JavaScript. The front panel can start a check." in words) == (
        name != "running")
    if STATES[name]["why"]:
        assert words.count(STATES[name]["why"]) == 1, "the page says it already, above"


def test_what_the_reason_says_is_not_repeated_beside_the_ear(web):
    why = "The sensor board is not connected."
    view = _view(_board(small="not connected", words=why), _adapter(81), why=f"{why} The other "
                 "ears still work.", headline="No sensor board", level="warn")
    words = _words(_section(_page(web, view)))
    assert words.count(why) == 1 and "Big antenna the sensor board, one channel only Not " \
                                     "connected USB adapter" in words


def test_always_the_same_rows_and_the_stick_only_where_it_matters(web):
    for name, view in STATES.items():
        for ears in (view.get("ears"), (view.get("ears") or [])[2:]):
            html = _section(_page(web, {**view, "ears": ears} if ears else view))
            names = re.findall(r'<div class="ear-who"><b>([^<]*)', html)
            assert names == ["Big antenna", "USB adapter", "Pi&#39;s own Wi-Fi",
                             "Small radios", "Stick for 5\u00a0GHz"], name
            assert ("Stick for" in _words(html)) == name.startswith("five"), name


def test_what_is_not_known_is_never_a_nought(web):
    words = _words(_section(_page(web, STATES["today"])))
    assert not re.search(r"\b0 of", words) and "None" not in words and "null" not in words


def test_a_result_is_shown_for_ten_minutes(web):
    assert "Checked:" not in _words(_section(_page(web, STATES["old result"])))


def test_the_button_works_only_with_the_script_and_never_when_the_box_is_busy(web):
    for name, view in STATES.items():
        html = _section(_page(web, view))
        assert re.search(r'<button[^>]*data-e="compare" disabled', html), name
        assert re.search(r'<button[^>]*data-e="stop" hidden', html), name


def test_a_read_only_page_offers_nothing_to_press(web):
    for name in ("well", "running", "today", "cut"):
        html = _section(_page(web, STATES[name], readonly=True))
        assert "<button" not in html and "needs JavaScript" not in html
        assert ("Read-only here. The front panel can start a check." in html) == (name != "running")


def test_a_fault_and_a_dashboard_without_the_engine_show_the_reason_alone(web):
    for view in (STATES["fault"], None):
        words = _words(_section(_page(web, view)))
        assert "Big antenna" not in words and "Check all ears" not in words
        assert ("Something went wrong here." if view else "It has not started yet.") in words


def test_nothing_from_outside_becomes_html(web):
    html = _section(_page(web, STATES["hostile"]))
    assert "<img" not in html and "49" not in html.split("<details")[0]
    assert html.count("&lt;img src=x onerror=alert(1)&gt;") >= 8
    source = TEMPLATE.read_text(encoding="utf-8") + SCRIPTS[1].read_text(encoding="utf-8")
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "|safe",
                "onclick", "eval("):
        assert bad not in source


def test_no_word_promises_more_than_was_measured(web):
    for name, view in STATES.items():
        words = _words(_section(_page(web, view)))
        assert not re.search(r"\bsafe\b|\bOK\b|all clear|%|!", words, re.I) or name == "hostile"


# --------------------------------------------------------------------------- #
# with the script
# --------------------------------------------------------------------------- #
_BROWSER = r"""
const input = JSON.parse(require("fs").readFileSync(0, "utf8")), out = {};
let T = input.now * 1000, timers = [], writes = [], focused = null; const sent = [];
Date.now = () => T;
class Node {
  constructor(tag, attrs, kids) { this.tag = tag; this.attrs = attrs || {}; this.kids = []; this.on = {}; this.style = {};
    (this.attrs.style || "").split(";").forEach(s => { const [k, v] = s.split(":"); if (v) this.style[k] = v; });
    (kids || []).forEach(k => this.kids.push(typeof k === "string" ? k : Object.assign(new Node(...k), { parent: this }))); }
  wrote(what) { writes.push([this.attrs["data-e"] || this.attrs.class || this.tag, what]); }
  get textContent() { return this.kids.map(k => typeof k === "string" ? k : k.textContent).join(""); }
  set textContent(s) { this.wrote(s); this.kids = s === "" ? [] : [String(s)]; }
  getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; }
  setAttribute(n, v) { this.wrote(n + "=" + v); this.attrs[n] = String(v); }
  get hidden() { return "hidden" in this.attrs; }
  set hidden(v) { if (v === this.hidden) return; this.wrote("hidden=" + v); if (v) this.attrs.hidden = ""; else delete this.attrs.hidden; }
  get disabled() { return "disabled" in this.attrs; }
  set disabled(v) { if (v) this.attrs.disabled = ""; else delete this.attrs.disabled; }
  get className() { return this.attrs.class || ""; } set className(v) { this.attrs.class = v; }
  get dataset() { return { part: this.attrs["data-part"], csrf: this.attrs["data-csrf"], readonly: this.attrs["data-readonly"] }; }
  get firstChild() { return this.kids[0]; } get firstElementChild() { return this.kids.find(k => k instanceof Node); }
  removeChild(k) { this.wrote("removed"); this.kids.splice(this.kids.indexOf(k), 1); }
  appendChild(k) { this.wrote("added"); k.parent = this; this.kids.push(k); return k; }
  contains(k) { while (k && k !== this) k = k.parent; return !!k; }
  focus() { focused = this; } addEventListener(n, f) { this.on[n] = f; }
  click() { focused = this; if (!this.disabled && !this.hidden) this.on.click(); }
  getBoundingClientRect() { return { top: 0, bottom: 10 }; }
  *below() { for (const k of this.kids) if (k instanceof Node) { yield k; yield* k.below(); } }
  is(one) { return one.match(/#[\w-]+|\.[\w-]+|\[[^\]]+\]|^\w+/g).every(p => p[0] === "#" ? this.attrs.id === p.slice(1) :
    p[0] === "." ? this.className.split(" ").includes(p.slice(1)) : p[0] !== "[" ? this.tag === p :
    ((m = p.match(/\[([\w-]+)(?:="(.*)")?\]/)) => m[1] in this.attrs && (m[2] === undefined || this.attrs[m[1]] === m[2]))()); }
  querySelectorAll(q) { const [last, ...up] = q.split(" ").reverse();
    return [...this.below()].filter(n => n.is(last) && up.every(u => { let p = n.parent; while (p && !p.is(u)) p = p.parent; return p; })); }
  querySelector(q) { return this.querySelectorAll(q)[0] || null; }
}
const root = new Node("document", {}, input.page), stream = {};
globalThis.document = { hidden: false, addEventListener() {}, createElement: t => new Node(t), getElementById: i => root.querySelector("#" + i),
  querySelector: q => root.querySelector(q), querySelectorAll: q => root.querySelectorAll(q), get activeElement() { return focused || root; } };
globalThis.window = globalThis; globalThis.addEventListener = () => {}; globalThis.innerHeight = 900; globalThis.location = {};
globalThis.EventSource = class { addEventListener(n, f) { stream[n] = f; } close() {} };
globalThis.setTimeout = (f, ms) => { timers.push({ f, at: T + (ms || 0) }); return timers[timers.length - 1]; };
globalThis.clearTimeout = t => { timers = timers.filter(x => x !== t); };
globalThis.setInterval = (f, ms) => { const again = () => { f(); setTimeout(again, ms); }; setTimeout(again, ms); };
let answer = { ok: true, words: "Started. It takes about a minute.", data: {} };
globalThis.fetch = (url, o) => { sent.push([url, o.body.get("csrf"), o.body.get("args")]); return Promise.resolve({ status: 200, json: () => Promise.resolve(answer) }); };
const pass = async s => { for (const end = T + s * 1000; ;) { await new Promise(r => setImmediate(r));
  const next = timers.filter(t => t.at <= end).sort((a, b) => a.at - b.at)[0]; if (!next) { T = end; return; }
  clearTimeout(next); T = Math.max(T, next.at); next.f(); } };
const live = view => stream.live({ data: JSON.stringify({ running: true, at: T / 1000, board: {}, parts: { ears: view } }) });
const pulse = p => stream.pulse({ data: JSON.stringify({ ears: p }) });
const at = name => root.querySelector('[data-e="' + name + '"]'), ear = (key, what) => root.querySelector('[data-ear="' + key + '"] ' + what).textContent;
const all = n => typeof n === "string" ? n : n.hidden ? "" : n.kids.map(all).join(" "), words = () => all(root.querySelector("#radio-ears")).split(/\s+/).join(" ").trim();
const bars = () => root.querySelectorAll("li .ear-bar").map(b => [b.hidden, b.attrs["aria-valuenow"], b.attrs["aria-valuetext"], b.firstElementChild.style.width, b.parent.attrs["data-level"]]);
"""


def _browse(html: str, steps: str, **more) -> dict:
    """The page with its scripts; what `steps` puts into `out` comes back."""
    page = re.sub(r"<noscript>.*?</noscript>", "", html, flags=re.S)
    js = _BROWSER + "\n".join(p.read_text(encoding="utf-8") for p in SCRIPTS) + \
        "\n(async () => {" + steps + "\nprocess.stdout.write(JSON.stringify(out)); })();"
    done = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=120,
                          input=json.dumps({"now": NOW, "page": _Tree(page).root[2], **more}),
                          check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    assert not done.stderr, done.stderr[-3000:]        # core.js catches and logs what a part raises
    return json.loads(done.stdout)


def _alike(words: str) -> str:
    """The two texts differ on purpose in three places: the button to stop a check, what only
    stands there without a script, and the clock instead of an age in the table."""
    words = words.split(" When Big antenna")[0].replace("a minute. Stop ", "a minute. ")
    return words.replace(" The button needs JavaScript. The front panel can start a check.", "")


@needs_node
def test_the_script_says_the_same_as_the_page_in_every_state(web):
    """From every state to every other one, so that nothing of the one before stays behind."""
    pages = {name: _page(web, view) for name, view in STATES.items()}
    names = [*STATES, *reversed(STATES), "well", "fault", "result", "today", "badly", "running"]
    out = _browse(pages["well"], """
      out.first = [words(), bars()];
      out.seen = input.views.map(v => { live(v); return [words(), bars()]; });""",
                  views=[STATES[n] for n in names])
    for name, (words, bars) in zip(["well", *names], [out["first"], *out["seen"]]):
        html = _section(pages[name])
        assert _alike(words) == _alike(_words(html)), name
        served = re.findall(r'data-level="([^"]*)"(?: hidden)?>\s*<div class="ear-who">.*?valuenow="(\d+)" '
                            r'aria-valuetext="([^"]*)"( hidden)?><i style="width:(\d+%)',
                            html, re.S)
        if STATES[name].get("ears") and name != "hostile":
            assert [[bool(h), n, t, w, level] for level, n, t, h, w in served] == bars, name


@needs_node
def test_every_share_is_written_as_the_engine_writes_it(web):
    """The template and the script have no opinion of their own about a number."""
    shares = [n / 1000 for n in (*range(0, 1031, 5), 4, 6, 994, 996, 999, 1021)] + [
        -.1, None, .0004]
    env = Environment(loader=FileSystemLoader(DASHBOARD / "templates"), autoescape=True)
    page = env.get_template("radio/ears.html").make_module(
        {"v": {}, "live": {"at": NOW}, "readonly": False})
    tens = [0, 1, 4, 5, 6, 15, 25, 35, 45, 55, 65, 75, 85, 94, 95, 96, 100]
    out = _browse(_page(web, None), """
      live({ headline: "", level: "none", why: "", checks: input.shares.map(s => ({ at: 1, rows: [{ key: "adapter", share: s }] })) });
      out.of100 = at("checks").querySelectorAll("td").filter((td, i) => i % 3 === 2).map(td => td.textContent);
      out.about = input.tens.map(n => { live({ headline: "", level: "none", why: "",
        ears: [{ key: "adapter", about: true, of100: n }] }); return ear("adapter", ".ear-much"); });""",
                  shares=shares, tens=tens)
    right = [hearing.of_100(s) for s in shares]
    right = ["not counted" if n is None else f"{n} of 100" for n in right]
    assert [str(page.of100(s)) for s in shares] == right
    assert out["of100"] == right
    right = [hearing.about(n / 100) for n in tens]
    assert [str(page.much({"about": True, "of100": n})) for n in tens] == right
    assert out["about"] == right


@needs_node
def test_a_check_from_the_press_to_the_result(web):
    out = _browse(_page(web, STATES["today"]), """
      live(input.before); const state = () => [at("note").textContent, at("compare").hidden, at("compare").disabled, at("stop").hidden, at("bar").firstElementChild.style.width, focused === at("acts")];
      out.before = state(); at("compare").click(); out.pressed = state(); at("compare").click(); await pass(1); out.sent = sent;
      live(input.running); out.runs = state();
      pulse({ left: 45, rows: [{ key: "adapter", heard: 90, wanted: 98, of100: null, level: "none", signal: -61, networks: 4 }] });
      out.early = [state(), ear("adapter", ".ear-much")];
      pulse({ left: 42, rows: [{ key: "adapter", heard: 1160, wanted: 1176, of100: 98, level: "good", signal: -61, networks: 4 }] });
      out.later = [state()[0], ear("adapter", ".ear-much"), ear("adapter", ".ear-say"), ear("board", ".ear-much")];
      await pass(9); out.quiet = [state()[0], ear("adapter", ".ear-much")];
      pulse({ left: 0, rows: [] }); out.end = state()[0];
      writes = []; live(input.after); out.told = writes.filter(w => w[0] === "result"); out.after = state();
      out.row = [ear("adapter", ".ear-much"), at("result").textContent, at("checks").hidden];
      pulse({ left: 3, rows: [] }); out.late = state()[0];
      writes = []; await pass(270); out.minutes = writes.filter(w => w[0] === "result"); await pass(40); out.over = at("result").textContent;""",
                  before=STATES["today"], running=STATES["running"],
                  after={**STATES["today, checked"], "checks": [_counted(None, .97)]})
    takes = "Takes about a minute and only listens."
    assert out["before"][:4] == [takes, False, False, True]
    assert out["pressed"] == ["Starting.", False, True, True, None, True], "grey at once"
    assert [url for url, _, _ in out["sent"]] == ["/api/radio/ears/compare"], "and only once"
    assert out["sent"][0][1] and out["sent"][0][2] == "{}"
    assert out["runs"][:4] == ["A check is running. It takes about a minute.", True, False, False]
    assert out["runs"][5], "the place keeps the focus, so a second press stops nothing"
    assert out["early"] == [["45 s left.", True, False, False, "25%", True], "Not checked yet"]
    assert out["later"] == ["42 s left.", "98 of 100",
                            "In this check, so far.1,160 of 1,176 calls · −61\xa0dBm", "97 of 100"]
    assert out["quiet"] == ["42 s left.", "98 of 100"], "no new values: the last ones stay"
    assert out["end"] == "Almost done."
    assert out["told"] == [["result", "Checked: USB adapter 97 of 100."]], "said aloud once"
    assert out["after"][:4] == [takes, False, False, True] and out["after"][5]
    assert out["row"] == ["97 of 100", "Checked: USB adapter 97 of 100.", False]
    assert out["late"] == takes, "a late value does not bring the check back"
    assert out["minutes"] == [] and out["over"] == "", "ten minutes later it is gone"


@needs_node
def test_a_refusal_gives_the_button_back(web):
    out = _browse(_page(web, STATES["well"]), """
      const state = () => [at("note").textContent, at("compare").disabled];
      answer = { ok: false, words: "The USB adapter is not free now. Try again in a moment.", data: {} };
      at("compare").click(); await pass(1); out.refused = [...state(), document.getElementById("radio-said").textContent];
      answer = { ok: true, words: "", data: {} }; at("compare").click(); await pass(1); out.taken = state();
      await pass(3); out.nothing = state(); live(input.busy); out.busy = state();
      live(input.running); at("stop").click(); out.stop = at("stop").disabled; await pass(1); out.sent = sent.map(s => s[0]);""",
                  busy=STATES["cut"], running=STATES["running"])
    takes = "Takes about a minute and only listens."
    assert out["refused"] == [takes, False,
                              "The USB adapter is not free now. Try again in a moment."]
    assert out["taken"] == ["Starting.", True], "until the engine shows that it runs"
    assert out["nothing"] == [takes, False]
    assert out["busy"] == [SCANNING["words"], True] and out["stop"]
    assert out["sent"][-1] == "/api/radio/ears/stop"


@needs_node
def test_nothing_is_written_again_that_stands_there(web):
    """No flicker, and nothing for a screen reader to say, when a view brings nothing new."""
    out = _browse(_page(web, STATES["result"]), """
      live(input.view); const table = at("checks").querySelectorAll("td"); writes = [];
      for (let i = 0; i < 5; i++) { live({ ...input.view, at: input.now + i }); await pass(10); }
      out.writes = writes.filter(w => w[0].startsWith("ear") || at(w[0]));
      out.same = at("checks").querySelectorAll("td").every((td, i) => td === table[i]);
      out.when = table[0].textContent; out.cells = table.slice(1).map(td => td.textContent);""",
                  view=STATES["result"])
    assert out["writes"] == [] and out["same"]
    assert re.search(r"\d\d:\d\d", out["when"]), "the time, to tell one check from the next"
    assert out["cells"] == ["97 of 100, 14\xa0networks", "81 of 100, 9\xa0networks"]


@needs_node
def test_names_from_outside_stay_text(web):
    evil = {**STATES["hostile"], "compare": {**NO_CHECK, "at": NOW, "words": EVIL, "rows": [
        {"key": "board", "share": EVIL, "networks": EVIL}, None, {"key": EVIL}]},
        "checks": [{"at": EVIL, "rows": [{"key": "adapter", "share": EVIL}]}]}
    out = _browse(_page(web, STATES["today"]), """
      live(input.evil); out.words = words(); out.tags = root.querySelectorAll("img").length;
      out.cells = at("checks").querySelectorAll("td").map(td => td.textContent);""", evil=evil)
    assert out["words"].count(EVIL) >= 6 and out["tags"] == 0
    assert out["cells"] == ["–", "–", "not counted"]


@needs_node
def test_the_script_offers_nothing_on_a_read_only_page(web):
    out = _browse(_page(web, STATES["well"], readonly=True), """
      out.well = words(); live(input.running); pulse({ left: 42, rows: [] }); out.runs = [words(), at("bar").hidden];
      live(input.fault); out.fault = at("acts").hidden && at("ears").hidden; live(input.running); out.back = at("ears").hidden;
      out.buttons = root.querySelector("#radio-ears").querySelectorAll("button").length;""",
                  running=STATES["running"], fault=STATES["fault"])
    assert "Read-only here. The front panel can start a check." in out["well"]
    assert "42 s left." in out["runs"][0] and out["runs"][1] is False
    assert out["fault"] and not out["back"] and out["buttons"] == 0


# --------------------------------------------------------------------------- #
# with the real engine
# --------------------------------------------------------------------------- #
@needs_node
@pytest.mark.parametrize("addition", [False, True])
def test_what_the_real_engine_shows_fits_the_page(web, tmp_path, addition):
    """From the start over a whole check to a scan: every view on the page as it is served, the
    same by the script, and the quick values in between."""
    lab = Lab(tmp_path, EarsPart, addition=addition)
    views, pulses = {}, []

    def keep(name):
        views[name] = lab.view("ears")

    def looks(seconds):
        lab.engine.watch("ears")
        if "ears" in lab.engine.pulses and seconds > 30:
            keep("running")
            pulses.append(lab.engine.pulses["ears"])
    lab.run(1)
    keep("start")
    lab.run(180)
    keep("calm")
    lab.tap, lab.hold = long_tap(lab, .8, looks), {"adapter ears"}
    assert lab.ask("ears", "compare").ok
    lab.finish("adapter ears")
    lab.run(2)
    keep("checked")
    lab.scan = {"run_id": "x"}
    lab.run(2)
    keep("scan")
    lab.plugged = False
    lab.run(40)
    keep("silent")

    names = list(views)
    pages = [_page(web, views[n]) for n in names]
    out = _browse(pages[0], """
      out.seen = input.views.map(v => { live(v); return words(); });
      live(input.views[input.names.indexOf("running")]); pulse(input.pulse); out.runs = [at("note").textContent, ear("adapter", ".ear-much"), ear("adapter", ".ear-say small")];""",
                  views=list(views.values()), names=names, pulse=pulses[-1])
    for name, page, words in zip(names, pages, out["seen"]):
        served, view = _words(_section(page)), views[name]
        assert _alike(words) == _alike(served), name
        assert view["headline"].replace("\xa0", " ") in served and "None" not in served, name
        assert all(e["words"] in served for e in view["ears"]), name
    assert re.search(r"Checked at \d\d:\d\d: (big antenna 9\d of 100, )?USB adapter [78]\d of 100", out["seen"][
        names.index("checked")])
    assert (": big antenna" in out["seen"][names.index("checked")]) == addition
    assert re.fullmatch(r"\d+ s left\.|Almost done\.", out["runs"][0])
    assert re.fullmatch(r"[78]\d of 100", out["runs"][1]) and " calls · −" in out["runs"][2]
