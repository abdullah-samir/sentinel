# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Wi-Fi alarms" of the page Radio: what the server writes for every state, and
that the script makes of any page what the server would have written, without taking away what
somebody reads just now."""
from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from core.radio import proof_words as words
from tests.radio.proof_views import NOW, VIEWS
from tests.radio.test_base_shown import _Running, site  # noqa: F401 - site is a fixture

STATIC = Path(__file__).resolve().parents[2] / "dashboard" / "static"
EVIL = "<img src=x onerror=alert(1)>\"'`</script></template>\u202e" + "W" * 90
READ_ONLY = "Read-only here. The front panel can clear the list."


def _hostile(value):
    """The same view with a hostile text in place of every text that is not a fixed word."""
    if isinstance(value, dict):
        return {k: v if k in ("state", "level", "verdict", "kind") else _hostile(v)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_hostile(v) for v in value]
    return EVIL if isinstance(value, str) and value else value


def _reading(view, **more):
    return {**copy.deepcopy(view), **more}


FAR = {"on": True, "channel": 36, "learning": False, "heard_s": 5000,
       "words": "5 GHz is watched too, on channel 36."}
SHOWN = {**VIEWS, "hostile": _hostile(VIEWS["several"]),
         "scan runs": _reading(VIEWS["unclear"], scanning=True),
         "no room": _reading(VIEWS["several"], more=3),
         "5 GHz too": _reading(VIEWS["attack_now"], limits=words.limits(6, 36), far=FAR),
         "5 GHz gone": _reading(VIEWS["quiet"], far={**FAR, "on": False, "words":
                                                    "No ear for 5 GHz."}),
         "many others": _reading(VIEWS["quiet"], others={"devices": 0, "networks": 63_999})}


class _Proof(_Running):
    pulses = {}

    def __init__(self, view):
        super().__init__({"proof": view} if view else {})

    def live(self):
        return {**super().live(), "at": NOW, "titles": {"proof": "Wi-Fi alarms"}}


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


def marked(node, name):
    return next(find(node, lambda n: f"data-{name}" in n[1]))


def rows_of(node, name):
    return [n for n in marked(node, name)[2] if not isinstance(n, str)]


def text(node):
    """What a person can read there, with every fold open."""
    if isinstance(node, str):
        return node
    if "hidden" in node[1] or node[0] == "template":
        return ""
    return re.sub("[ \n]+", " ", " ".join(text(c) for c in node[2])).strip()


@pytest.fixture
def section(site):  # noqa: F811
    def get(view, readonly=False):
        """(the section, what the scripts need of the page, the page)"""
        site.state.radio, site.state.dash_config.readonly = _Proof(view), readonly
        page = site.get("/radio")
        assert page.status_code == 200
        parts = {n[1]["id"]: n for n in find(_Tree(page.text).root, lambda n: n[1].get("id") in (
            "radio-board", "radio-proof", "radio-said", "radio-live"))}
        return parts["radio-proof"], ["body", {}, list(parts.values())], page.text
    return get


# --------------------------------------------------------------------------- #
# without JavaScript
# --------------------------------------------------------------------------- #
def test_every_state_is_told_without_a_script(section):
    for name, view in SHOWN.items():
        said = text(section(view)[0])
        assert view["headline"][:28] in said and view["why"] in said and \
            view.get("limits", "")[:28] in said, name
        assert "None" not in said and "undefined" not in said.lower(), name
        assert "Load it again for newer news." in said


def test_a_case_is_told_completely_without_a_script(section):
    for name in ("attack_now", "several", "second_open", "copied", "gone", "basic_checked",
                 "long_names", "cleared"):
        view = VIEWS[name]
        part, _, _ = section(view)
        for c in [*view["incidents"], *([view["router"]] if view["router"] else [])]:
            row = text(next(find(part, lambda n: n[1].get("data-id") == str(c["id"]))))
            for sentence in (c["title"], c["when"] or "now", c["words"], c["do"], c["asks"],
                             *(s["long"] for s in c["signs"]), *c["notes"],
                             *(f"{label} {value}" for label, value in c["facts"])):
                assert " ".join(sentence.split()) in row, (name, sentence)
            assert ("What to do" in row) is bool(c["do"])
        for c in view["cleared"]:
            assert f"{c['title']} {c['when']}" in text(part)


def test_nothing_that_needs_a_script_is_offered_without_one(section):
    for name, view in SHOWN.items():
        part, _, _ = section(view)
        assert all("hidden" in b[1] for b in find(part, lambda n: n[0] == "button")), name


def test_only_the_first_bad_case_is_open(section):
    for name, view in SHOWN.items():
        part, _, _ = section(view)
        opened = [row[1]["data-id"] for row in find(part, lambda n: n[0] == "li")
                  if any("open" in d[1] for d in row[2] if d[0] == "details")]
        bad = [str(c["id"]) for c in view.get("incidents", []) if c["level"] == "bad"]
        assert opened == bad[:1], name


def test_a_sign_can_be_told_without_seeing_its_colour(section):
    part, _, _ = section(_reading(VIEWS["attack_now"]))
    signs = VIEWS["attack_now"]["incidents"][0]["signs"]
    marks = [n[1]["aria-label"] for n in find(marked(part, "cases"),
                                              lambda n: n[1].get("role") == "img")]
    assert marks == [{True: "fits", False: "does not fit", None: "not known"}[s["fits"]]
                     for s in signs]
    assert "does not fit" in marks


def test_the_row_of_the_router_is_called_normal_only_when_it_is_proven(section):
    for name, heading in (("quiet", "Normal alarms"), ("basic", "Probably normal alarms"),
                          ("basic_checked", "Probably normal alarms")):
        part, _, _ = section(VIEWS[name])
        assert text(marked(part, "verdict")) == heading
    assert "ormal" not in text(marked(section(VIEWS["which"])[0], "proof"))


def test_calm_has_no_empty_headings(section):
    part, _, _ = section(VIEWS["starting"])
    said = text(marked(part, "proof"))
    for heading in ("Needs a look", "Normal", "Other alarms", "Cleared earlier", "Not shown"):
        assert heading not in said


def test_the_other_alarms_are_counted_shortly(section):
    part, _, _ = section(SHOWN["many others"])
    said = text(marked(part, "others"))
    assert "About other networks: 63k ." in said and "own devices" not in said
    assert words.number(63_999) == "63k"               # as in the cases


def test_a_scan_is_offered_only_where_it_helps_and_not_while_one_runs(section):
    link = "Check with a scan"
    assert link in text(section(VIEWS["unclear"])[0])
    assert "/scan?goal=wireless" in section(VIEWS["unclear"])[2]
    assert link not in text(section(VIEWS["quiet"])[0])
    said = text(section(SHOWN["scan runs"])[0])
    assert link not in said and "it checks the alarms of its time." \
        in said


def test_a_hostile_text_stays_a_text(section):
    part, _, page = section(SHOWN["hostile"])
    assert "<img src=x" not in page
    assert not list(find(_Tree(page).root, lambda n: "onerror" in n[1]))
    rows = rows_of(part, "cases")
    assert len(rows) == len(SHOWN["hostile"]["incidents"])
    assert all(text(row).count(EVIL[:28]) >= 4 for row in rows)
    names = list(find(part, lambda n: n[0] == "dd"))
    assert names and all(n[2][0][0] == "bdi" for n in names)


def test_a_read_only_page_has_no_button_and_says_who_can(section):
    for name, view in SHOWN.items():
        part, _, _ = section(view, readonly=True)
        assert not list(find(part, lambda n: n[0] in ("button", "a"))), name
        assert (READ_ONLY in text(part)) is bool(view.get("can_clear")), name


def test_nobody_is_called_the_sender_and_nothing_leads_to_the_victim(section):
    part, _, page = section(VIEWS["attack_now"])
    said = text(part)
    assert "in the name of your router" in said and "Sender unknown" in said
    ours = page.split('id="radio-proof"', 1)[1].split('id="radio-', 1)[0]        # not the others'
    assert "Find it" not in said and "/radio?find" not in ours


def test_the_page_says_what_was_never_tried(section):
    said = text(section(VIEWS["quiet"])[0])
    assert "Tried only with made-up messages, never with a real attack." in said
    assert "at least two signs" in said
    assert not re.search(r"\b(deauth\w*|bssid|ssid|evil twin|beacons?|offender|safe|rssi)\b", said,
                         re.I)


def test_before_the_engine_runs_the_page_says_so(section):
    part, _, _ = section(None)
    assert "Not running" in text(part) and "Needs a look" not in text(part)


# --------------------------------------------------------------------------- #
# with JavaScript
# --------------------------------------------------------------------------- #
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# As much of a browser as core.js and proof.js use. `written`: every element that was written to.
BROWSER = r"""
let written = [], streams = [], asked = [], questions = [], says = true, time = 0;
let answer = { ok: true, words: "Cleared." }, timers = [], every = {};
class Node {
  constructor(tag, attrs = {}, kids = []) {
    this.tag = tag; this.attrs = { ...attrs }; this.on = {}; this.kids = []; this.up = null;
    kids.forEach(k => this.kids.push(typeof k === "string" ? k : Object.assign(new Node(...k), { up: this })));
    this.dataset = new Proxy(this.attrs, { get: (a, k) => a["data-" + k] });
    if (tag === "template") this.content = this;
  }
  get children() { return this.kids.filter(k => typeof k !== "string"); }
  get firstElementChild() { return this.children[0] || null; }
  get lastElementChild() { return this.children.at(-1) || null; }
  get parentNode() { return this.up; }
  insertBefore(k, next) {
    written.push(this);
    if (k.up) { k.up.removeChild(k); if (k.contains(document.activeElement)) document.activeElement = null; }
    this.kids.splice(next ? this.kids.indexOf(next) : this.kids.length, 0, k); k.up = this; return k;
  }
  appendChild(k) { return this.insertBefore(k, null); }
  removeChild(k) { written.push(this); this.kids.splice(this.kids.indexOf(k), 1); k.up = null; return k; }
  cloneNode() { return new Node(...this.plain()); }
  plain() { return [this.tag, { ...this.attrs }, this.kids.map(k => typeof k === "string" ? k : k.plain())]; }
  contains(n) { while (n && n !== this) n = n.up; return !!n; }
  closest(css) { let n = this; while (n && !n.fits(css)) n = n.up; return n; }
  get textContent() { return this.kids.map(k => typeof k === "string" ? k : k.textContent).join(""); }
  set textContent(t) { written.push(this); this.kids = t === "" ? [] : [String(t)]; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  setAttribute(k, v) { written.push(this); this.attrs[k] = String(v); }
  removeAttribute(k) { written.push(this); delete this.attrs[k]; }
  get className() { return this.attrs.class || ""; }
  set className(c) { this.setAttribute("class", c); }
  all() { return this.children.flatMap(k => [k, ...(k.tag === "template" ? [] : k.all())]); }
  fits(css) {
    const m = css.match(/^\[([\w-]+)(?:="(.*)")?\]$/);
    return m ? m[1] in this.attrs && (m[2] === undefined || this.attrs[m[1]] === m[2])
      : css[0] === "." ? this.className.split(" ").includes(css.slice(1)) : this.tag === css;
  }
  querySelectorAll(css) { return this.all().filter(n => n.fits(css)); }
  querySelector(css) { return this.querySelectorAll(css)[0] || null; }
  addEventListener(what, fn) { this.on[what] = fn; }
  focus() { document.activeElement = this; }
  press() {                                        // a click, or Enter on what has the keyboard
    this.focus();
    for (let n = this; n; n = n.up) if (n.on.click) n.on.click({ target: this });
    if (this.tag === "summary") this.up.open = !this.up.open;
  }
  getBoundingClientRect() { return { top: 0, bottom: 10 }; }
  seen() {                                         // as a person gets it, for comparing
    const a = { ...this.attrs };
    delete a.open; delete a["data-reading"];       // the reader's own
    if (this.tag === "button") delete a.hidden;    // the server hides them all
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
  const page = new Node(...tree); streams = []; asked = []; timers = []; every = {};
  time = D.now * 1000;
  document = { hidden: false, activeElement: null, addEventListener() {}, createElement: t => new Node(t),
    getElementById: id => page.all().find(n => n.attrs.id === id) || null,
    querySelector: css => page.querySelector(css), querySelectorAll: css => page.querySelectorAll(css) };
  window = { innerHeight: 900, addEventListener() {}, console, confirm: q => { questions.push(q); return says; } };
  const EventSource = class { constructor() { this.on = {}; streams.push(this); }
    addEventListener(w, fn) { this.on[w] = fn; } close() {} };
  const fetch = (url, how) => { asked.push([url, how.body.get("args")]);
    return Promise.resolve({ status: 200, json: () => Promise.resolve(answer) }); };
  class Clock extends Date { static now() { return time; } }
  let n = 0;
  const run = src => new Function("document", "window", "Radio", "EventSource", "fetch", "Date", "setInterval",
    "clearInterval", "setTimeout", "clearTimeout", "location", src)(document, window, window.Radio, EventSource, fetch,
    Clock, (fn, ms) => { every[++n] = [fn, ms]; return n; }, id => { delete every[id]; }, () => 0, () => {}, {});
  run(D.core); run(D.proof);
  return document.getElementById("radio-proof");
}
const send = v => streams.at(-1).on.live({ data: JSON.stringify({ running: true, at: time / 1000, board: {}, parts: { proof: v } }) });
const pass = s => { time += s * 1000; Object.values(every).forEach(e => e[0]()); };
const settle = async () => { for (let i = 0; i < 20; i++) await null; };
const at = (el, name) => el.querySelector(`[data-${name}]`);
const row = (el, id) => el.querySelector(`[data-id="${id}"]`);
const order = el => at(el, "cases").children.map(li => +li.attrs["data-id"]);
const say = x => console.log(JSON.stringify(x));
"""


def in_browser(scenario, tree, **data):
    """Run the page's scripts in node; ``scenario`` prints what the test wants to know."""
    data.update(tree=tree, now=NOW, core=(STATIC / "js/radio/core.js").read_text("utf-8"),
                proof=(STATIC / "js/radio/proof.js").read_text("utf-8"))
    js = ("const D = JSON.parse(require('fs').readFileSync(0));\n" + BROWSER
          + "(async () => {" + scenario + "})();")
    r = subprocess.run(["node", "-e", js], input=json.dumps(data), text=True, timeout=300,
                       capture_output=True, env={"TZ": "UTC", "PATH": "/usr/bin:/bin"},
                       check=False)
    assert r.returncode == 0 and not r.stderr, r.stderr[-2000:]
    return json.loads(r.stdout)


def _still(views):
    """An attack that goes on is counted by the script alone; here it is not to differ."""
    out = copy.deepcopy(views)
    for view in out.values():
        for c in view.get("incidents", []):
            c.update(runs=False, when=c["when"] or "now")
    return out


@needs_node
def test_the_script_makes_of_every_state_what_the_server_writes(section):
    views, hubs = _still(SHOWN), ["several", "fault"]
    out = in_browser("""
      const wrong = [], moved = [], names = Object.keys(D.views);
      const right = Object.fromEntries(names.map(k => [k, JSON.stringify(
        at(new Node(...D.trees[k]).all().find(n => n.attrs.id === "radio-proof"), "proof").seen())]));
      const check = (el, from, to) => {
        send(D.views[to]);
        const is = JSON.stringify(at(el, "proof").seen());
        if (is !== right[to] && wrong.length < 2) wrong.push([from, to, is, right[to]]);
      };
      for (const from of names) {
        const el = load(D.trees[from]);
        written = []; send(D.views[from]);
        if (written.some(n => at(el, "proof").contains(n))) moved.push(from);
        D.hubs.forEach(hub => { check(el, from, hub); check(el, hub, from); });
      }
      say([wrong, moved]);""", None, views=views, hubs=hubs,
                     trees={name: section(view)[1] for name, view in views.items()})
    assert out == [[], []]                 # and the same news again touches nothing at all


@needs_node
def test_a_running_attack_is_counted_and_only_as_long_as_the_box_is_heard(section):
    view = VIEWS["attack_now"]
    ago = NOW - view["incidents"][0]["first"]
    out = in_browser("""
      const el = load(D.tree), pill = at(row(el, D.id), "when"), seen = [pill.textContent];
      pass(1); seen.push(pill.textContent); pass(59); send(D.view); pass(3600 - D.ago - 59);
      seen.push(pill.textContent); send(D.view); seen.push(pill.textContent);
      written = []; pass(1); seen.push(written.length, Object.values(every).filter(e => e[1] === 1000).length);
      send(D.over); seen.push(pill.textContent, Object.values(every).filter(e => e[1] === 1000).length);
      say(seen);""", section(view)[1], view=view, id=view["incidents"][0]["id"], ago=ago,
                     over=_still({"x": view})["x"])
    first, second, lost, long, written, clocks, over, after = out
    assert (first, second) == ("now, for 3:12", "now, for 3:13") and ago == 192
    assert re.fullmatch(r"as of \d\d:\d\d( [AP]M)?", lost)     # a wall, or the attack itself
    assert long == "now, for 1:00:01" and written == 1         # only the seconds change
    assert over == "now" and clocks == after + 1


@needs_node
def test_news_leaves_the_folds_and_the_places_to_the_reader(section):
    several, on = VIEWS["several"], VIEWS["attack_now"]["incidents"]
    ids = [c["id"] for c in several["incidents"]]
    new = {**several, "incidents": on + several["incidents"][:-1]}
    turned = {**several, "incidents": several["incidents"][::-1]}
    out = in_browser("""
      const el = load(D.tree), open = () => at(el, "cases").children.filter(li => li.querySelector("details").open).map(li => +li.attrs["data-id"]);
      const out = [[order(el), open()]];
      send(D.new); out.push([order(el), open()]);            // nobody has touched anything
      send(D.several); row(el, D.ids[2]).querySelector("summary").press(); document.activeElement = null;
      send(D.turned); out.push([order(el), open()]);         // somebody reads the third
      send(D.new); out.push([order(el), open()]);
      row(el, D.ids[2]).querySelector("summary").press(); document.activeElement = null;
      send(D.turned); out.push([order(el), open()]);
      row(el, D.ids[1]).querySelector("summary").focus();
      send(D.several); out.push([order(el), document.activeElement === row(el, D.ids[1]).querySelector("summary")]);
      say(out);""", section(several)[1], several=several, new=new, turned=turned, ids=ids)
    loaded, came, read, joined, closed, keyboard = out
    assert loaded == [ids, ids[:1]]
    assert came == [[on[0]["id"], *ids[:-1]], ids[:1]]         # on top, and closed
    assert read == [ids, [ids[0], ids[2]]]                     # nothing moves under the finger
    assert joined == [[*ids[:-1], on[0]["id"]], [ids[0], ids[2]]]
    assert closed == [ids[::-1], ids[:1]]
    assert keyboard == [ids[::-1], True]


@needs_node
def test_clear_asks_once_and_the_keyboard_is_not_lost(section):
    out = in_browser("""
      const el = load(D.tree), button = at(el, "clear"), seen = [button.hidden];
      button.press(); button.press(); seen.push(button.getAttribute("aria-busy"));
      await settle(); seen.push(button.getAttribute("aria-busy"), document.getElementById("radio-said").textContent);
      send(D.quiet); seen.push(button.hidden, document.activeElement === at(el, "headline"), asked);
      send(D.over); seen.push(button.hidden);
      say(seen);""", section(VIEWS["attack_over"])[1], quiet=VIEWS["cleared"],
                     over=VIEWS["attack_over"])
    assert out == [False, "true", None, "Cleared.", True, True,
                   [["/api/radio/proof/clear", "{}"]], False]


@needs_node
def test_it_is_mine_is_asked_first_and_names_the_case(section):
    view = VIEWS["second"]
    case = view["incidents"][0]
    out = in_browser("""
      const el = load(D.tree), button = at(row(el, D.id), "mine"), seen = [button.hidden];
      says = false; button.press(); await settle(); seen.push(asked.length);
      says = true; button.press(); await settle(); seen.push(asked);
      send(D.quiet); seen.push(document.activeElement === at(el, "headline"), questions);
      say(seen);""", section(view)[1], id=case["id"], quiet=VIEWS["quiet"])
    hidden, before, asked, kept, questions = out
    assert not hidden and before == 0 and kept
    assert asked == [["/api/radio/proof/mine", json.dumps({"id": case["id"]}, separators=(",", ":"))]]
    assert questions[0] == (f"Is {case['mine']} really your own access point? Then it counts as "
                            "yours and this alarm ends.")


@needs_node
def test_only_a_second_access_point_can_be_mine(section):
    for name in ("attack_over", "copied", "unclear"):
        out = in_browser("""
          const el = load(D.tree);
          say(el.querySelectorAll("[data-mine]").map(b => b.hidden));""", section(VIEWS[name])[1])
        assert out and all(out), name


@needs_node
def test_before_the_engine_runs_the_words_of_the_server_stay(section):
    out = in_browser("""
      const el = load(D.tree); say([at(el, "headline").textContent, at(el, "clear").hidden]);""",
                     section(None)[1])
    assert out == ["Not running", True]


@needs_node
def test_a_read_only_page_gets_no_button_from_the_script(section):
    out = in_browser("""
      const el = load(D.tree), seen = [];
      for (const v of [D.over, D.second, D.quiet]) { send(v); seen.push(el.querySelectorAll("button").length, at(el, "clearable").hidden); }
      say(seen);""", section(VIEWS["quiet"], readonly=True)[1], over=VIEWS["attack_over"],
                     second=VIEWS["second"], quiet=VIEWS["quiet"])
    assert out == [0, False, 0, True, 0, True]


def test_the_script_never_writes_html():
    js = (STATIC / "js/radio/proof.js").read_text("utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|eval|\$\{", js)


def test_what_is_watched_on_5_ghz_stands_below_the_limits(site):  # noqa: F811
    def lines(view):
        site.app.state.radio = _Proof(view)
        html = site.get("/radio").text
        return re.findall(r'<p class="pf-limits" data-(limits|far)( hidden)?>([^<]*)</p>', html)
    assert lines(VIEWS["quiet"])[1] == ("far", " hidden", "")
    assert lines(SHOWN["5 GHz too"]) == [
        ("limits", "", "On channels 6 and 36 only. A slow or careful attack can go unnoticed."),
        ("far", "", FAR["words"])]
