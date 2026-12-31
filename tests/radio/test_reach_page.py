# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The reach test on the page /radio: what the real page says before any script runs, and what
its script makes of new data and of presses.

The script runs in node, on a small imitation of a document that is built from the real page.
It has no layout and no innerHTML: whatever a name contains can only become text.
"""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from core.radio import reach_words as words
from core.radio.part_reach import ReachPart
from core.radio.parts import complete
from tests.radio.reach_walk import WalkLab, walks_end  # noqa: F401

STATIC = Path(__file__).parents[2] / "dashboard" / "static"
SCRIPT = STATIC / "js" / "radio" / "reach.js"
EVIL = "<img src=x onerror=alert(1)>\"'`"
NOW = 1_800_000_000.0
OK = {"ok": True, "why": ""}
SCAN = "A scan is running. Walk when it is over."
NO_WIFI = "Connect the box to your Wi-Fi first. Then it knows which one is yours."
PHONE = "The box measures, not your phone"
LOST = "No connection to the box. Go on with its keys: page Radio, Reach test."
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


# --------------------------------------------------------------------------- #
# invented tests, with the real sentences
# --------------------------------------------------------------------------- #
def spot(n, label="", signal=None, why="", sure=True, big=None, big_on=False, **more):
    return {"n": n, "label": label, "at": NOW, "signal": signal, "ap": "", "why": why,
            "sure": sure, "big": big, "big_on": big_on, **more}


def kept(number, outside, *spots, **more):
    return {"id": number, "outside": outside, "began": NOW - 4000, "end": NOW - 3600,
            "network": "Lab-WiFi", "ear": "adapter", "open": False, "more": 0, "alone": False,
            "spots": list(spots), **more}


INSIDE = kept(9, False, spot(1, "Hallway", -46), spot(2, "Kitchen", -61), spot(3, "", -81),
              spot(4, "Garage"))
OUTSIDE = kept(4, True, spot(1, "Front door", -58, big=-49, big_on=True),
               spot(2, "Street", None, big=-80, big_on=True), spot(3, "Gate", big_on=True),
               spot(4, "Corner"))
ODD = kept(7, False, spot(1, EVIL[:24], -46), spot(2, "W" * 24, -95), spot(3, why="scan"),
           spot(4, "المطبخ", sure=False), network=EVIL, more=2, alone=True)


def heads(*tests):
    return [{"id": t["id"], "outside": t["outside"], "at": t["began"],
             "headline": words.headline(t)} for t in tests]


def view(**more):
    return {"state": "ok", "why": "", "headline": "No test yet", "level": "none", "at": NOW,
            "start": OK, "running": None, "last": None, "tests": [], **more}


def rest(test, *older, **more):
    done = words.finished(test)
    return view(**{"headline": done["headline"], "level": done["level"], "last": done,
                   "tests": heads(*older), **more})


def walk(test, count, listens=False, top=None, **more):
    spots = [words.shown(s, test["outside"], False) for s in test["spots"][:count]]
    if listens:
        spots.append(words.listening(count + 1, ""))
    names = words.names((), [s["label"] for s in spots], test["outside"])
    return view(**{"headline": words.so_far(count), "last": words.finished(OUTSIDE),
                   "start": {"ok": False, "why": "A test is running already."},
                   "running": {"id": test["id"], "outside": test["outside"], "began": NOW - 60,
                               "network": test["network"], "note": "", "listening": listens,
                               "takes": 6, "offline": False, "blocked": "", "names": names,
                               "spots": spots, **more}, **(top or {})})


ON_5 = [{"five": dbm, "five_on": True} for dbm in (-51, -84, None, -72)]
BOTH = kept(10, False, spot(1, "Hallway", -46, **ON_5[0]), spot(2, "Kitchen", -61, **ON_5[1]),
            spot(3, "Garage", -81, **ON_5[2]), spot(4, "Attic", why="high", **ON_5[3]),
            five="search", high=[36])
CUT_SHORT = kept(9, False, spot(1, "", -50), spot(2, why="scan"))
GONE, IN_SCAN = words.WHY["gone"][1], words.WHY["scan"][1]
STATES = {
    "never": view(),
    "unknown": view(state="unavailable", why=NO_WIFI, headline="Your Wi-Fi is not known yet",
                    start={"ok": False, "why": NO_WIFI}),
    "result": rest(INSIDE, OUTSIDE), "outside": rest(OUTSIDE), "odd": rest(ODD, INSIDE),
    "scan": rest(INSIDE, OUTSIDE, start={"ok": False, "why": SCAN}),
    "ready": walk(INSIDE, 0), "ready outside": walk(OUTSIDE, 0),
    "listening": walk(INSIDE, 1, True), "word": walk(INSIDE, 3), "silent": walk(INSIDE, 4),
    "outside heard": walk(OUTSIDE, 1), "outside big": walk(OUTSIDE, 2),
    "outside silent": walk(OUTSIDE, 3),
    "both": walk(BOTH, 2), "not on 5": walk(BOTH, 3), "only on 5": walk(BOTH, 4),
    "both listening": walk(BOTH, 1, True), "both result": rest(BOTH, INSIDE),
    "nobody on 5": walk(INSIDE, 1, no_five=words.WHY_5["none"]),
    "failed": walk(kept(9, False, spot(1, "", -50), spot(2, why="gone")), 2, blocked=GONE),
    "blocked": walk(INSIDE, 2, blocked=words.WHY["busy"][1]),
    "waiting": walk(CUT_SHORT, 2, blocked=IN_SCAN, top={"state": "waiting", "why": IN_SCAN}),
    "after the scan": walk(CUT_SHORT, 2),
    "offline": walk(INSIDE, 2, offline=True, top={"why": words.OFFLINE}),
    "by the link": walk(INSIDE, 2, note=words.BY_LINK),
    "error": complete({"state": "error", "why": "Something went wrong here."}, NOW),
}


# --------------------------------------------------------------------------- #
# the real page
# --------------------------------------------------------------------------- #
class _Engine:
    running, turn, beat, pulses = True, 1, 1, {}
    shown = None

    def live(self):
        return {"at": NOW, "slot": None, "parts": {"reach": self.shown}, "board": {},
                "titles": {"reach": "Reach test"}}

    def watch(self, key):
        pass


@pytest.fixture(scope="module")
def page(tmp_path_factory):
    """page(view, readonly=False): the section as a tree of [tag, attributes, children]."""
    from dashboard.app import create_app
    from dashboard.auth import hash_password
    from dashboard.config import DashConfig
    root = tmp_path_factory.mktemp("site")
    config = Config(root=root)
    config.results_dir.mkdir(parents=True)
    dash = DashConfig(user="admin", password_hash=hash_password("pw"), secret="s" * 32,
                      readonly=False, path=root / "data" / "dashboard.json")
    app = create_app(config, dash)
    app.state.radio = engine = _Engine()
    web = TestClient(app)
    token = re.search(r'name="csrf" value="([^"]+)"', web.get("/login").text).group(1)
    web.post("/login", data={"username": "admin", "password": "pw", "csrf": token})

    def get(shown, readonly=False):
        engine.shown, dash.readonly = shown, readonly
        answer = web.get("/radio")
        assert answer.status_code == 200
        return section(answer.text)
    return get


class _Tree(HTMLParser):
    VOID = {"input", "img", "br", "meta", "link", "path", "circle", "rect"}

    def __init__(self):
        super().__init__()
        self.root = ["root", {}, []]
        self.open = [self.root]

    def handle_starttag(self, tag, attrs):
        node = [tag, {k: v or "" for k, v in attrs}, []]
        self.open[-1][2].append(node)
        if tag not in self.VOID:
            self.open.append(node)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self.VOID:
            self.open.pop()

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        assert self.open[-1][0] == tag, f"</{tag}> closes <{self.open[-1][0]}>"
        self.open.pop()

    def handle_data(self, data):
        self.open[-1][2].append(data)


def section(html):
    found = re.search(r'<section [^>]*id="radio-reach".*?</section>', html, re.S)
    tree = _Tree()
    tree.feed(found.group(0))
    return tree.root[2][0]


def nodes(tree, templates=True):
    if isinstance(tree, list) and (templates or tree[0] != "template"):
        yield tree
        for child in tree[2]:
            yield from nodes(child, templates)


def part(tree, name):
    return next(n for n in nodes(tree) if n[1].get("data-rt") == name)


def seen(tree):
    """The words that a browser without scripts shows."""
    if isinstance(tree, str):
        return tree
    if tree[0] in ("template", "svg", "style") or "hidden" in tree[1] \
            or tree[1].get("class") == "rt-tip":             # hidden by a rule in <noscript>
        return ""
    return " ".join(" ".join(map(seen, tree[2])).split())


# --------------------------------------------------------------------------- #
# without JavaScript
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name, there, not_there", [
    ("never", ["No test yet", "Carry the box", "Inside: where is it weak?", PHONE],
     ["Measure here", "Earlier tests", "Press a name", "New test"]),
    ("unknown", ["Your Wi-Fi is not known yet"], ["No test yet"]),
    ("result", ["Weak at 2 of 4 spots", "From spot 2 to spot", "Hallway", "Very strong",
                "-46 dBm", "Spot 3", "-81 dBm", "Nothing heard", "Lab-WiFi", "66 min ago",
                "only at 2.4 GHz", "Earlier tests (1)", "Heard at 2 of 4 spots", "New test"],
     ["Measure here", "Name of spot"]),
    ("scan", [SCAN, "Weak at 2 of 4 spots"], []),
    ("ready", ["Inside", "Ready", "Begin at the router.", "Measure here", "Cancel", PHONE],
     ["Finish", "Name of spot", "Where"]),
    ("ready outside", ["Outside", "Begin at your door."], ["Begin at the router."]),
    ("listening", ["Spot 2", "Turn round slowly", "Listening", "Name of spot 2", "Hallway"],
     ["Nothing heard", "Measure here"]),
    ("word", ["Spot 3", "Weak", "-81 dBm", "Devices may drop out.", "Measure here", "Finish",
              "Remove spot 3", "Turn round once, slowly", "1 min ago"],
     ["Inside: where is it weak?", "Delete this test"]),
    ("silent", ["Garage", "Nothing heard", "Not by this box."], ["Not measured"]),
    ("outside heard", ["Can be heard here.", "Big antenna: -49 dBm"], []),
    ("outside big", ["Only the big antenna: -80 dBm"], ["Only the big antenna."]),
    ("outside silent", ["Not by this antenna.", "Big antenna: nothing"], []),
    ("both", ["Strong", "-61 dBm", "5 GHz: strong, -51 dBm", "5 GHz: weak, -84 dBm"], []),
    ("not on 5", ["Weak", "5 GHz: not heard"], []),
    ("only on 5", ["Attic", "Fair", "Only at 5 GHz.", "5 GHz: fair, -72 dBm"],
     ["Not measured", "Only the big antenna"]),
    ("both result", ["5 GHz: not heard", "5 GHz was not heard at spot 3: devices there need",
                     "5 GHz is weak at spot 2.", "compare each band only with itself"],
     ["only at 2.4 GHz"]),
    ("nobody on 5", [words.WHY_5["none"]], ["5 GHz: "]),
    ("failed", ["Not measured", GONE], ["Name of spot", "Nothing heard"]),
    ("blocked", [words.WHY["busy"][1]], []), ("waiting", [IN_SCAN], []),
    ("after the scan", ["Not measured", "A scan has started."], ["is running."]),
    ("offline", [words.OFFLINE], []), ("by the link", [words.BY_LINK], []),
    ("error", ["Something went wrong here."], ["No test yet", "Inside:", "Measure here"]),
])
def test_the_page_says_the_state_without_a_script(page, name, there, not_there):
    said = seen(page(STATES[name]))
    assert [w for w in there if w not in said] == []
    assert [w for w in not_there if w in said] == []


@pytest.mark.parametrize("name", STATES)
def test_a_reason_stands_there_once(page, name):
    said = seen(page(STATES[name]))
    for reason in (SCAN, NO_WIFI, GONE, IN_SCAN, words.OFFLINE):
        assert said.count(reason) <= 1


def test_without_a_script_every_control_is_grey_and_the_page_says_why(page):
    for shown in (STATES["never"], STATES["word"], STATES["odd"]):
        tree = page(shown)
        controls = [n for n in nodes(tree, templates=False) if n[0] in ("button", "input")]
        assert controls and all("disabled" in n[1] for n in controls)
        assert "The buttons need JavaScript. The keys on the box do the same." in seen(tree)
        assert [n[2] for n in nodes(tree) if n[0] == "style"] == [[".rt-tip{display:none}"]]


def test_the_words_for_a_lost_connection_are_there_and_hidden(page):
    lost = part(page(STATES["word"]), "lost")
    assert "hidden" in lost[1] and LOST in lost[2][0]


@pytest.mark.parametrize("name", ["odd", "ready", "word", "result"])
def test_a_read_only_page_has_nothing_to_press(page, name):
    tree = page(STATES[name], readonly=True)
    assert [n for n in nodes(tree) if n[0] in ("button", "input", "form")] == []
    said = seen(tree)
    assert "Read-only mode: a test is started with the keys on the box." in said
    assert "The buttons need" not in said
    assert not any(n[1].get("class") == "rt-tip" for n in nodes(tree))


def test_hostile_names_are_text(page):
    tree = page(STATES["odd"])
    assert not any(n[0] == "img" or "onerror" in n[1] for n in nodes(tree))
    said = seen(tree)
    assert EVIL in said and EVIL[:24] in said and "W" * 24 in said and "المطبخ" in said


def test_the_script_never_writes_html():
    script = SCRIPT.read_text()
    assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|eval\(", script)


def test_outside_nothing_is_good_or_bad(page):
    for name in ("outside", "ready outside", "outside heard", "outside big", "outside silent"):
        tree = page(STATES[name])
        said = " ".join(seen(n) for n in tree[2] if not isinstance(n, str)
                        and n[1].get("data-rt") == "grid").split("About this test")[0].lower()
        for judging in ("good", "safe", "out of reach", "nothing to do", "drop out", "enough"):
            assert judging not in said
        assert not any(set(n[1].get("class", "").split()) & {"t-good", "t-weak"}
                       for n in nodes(tree, templates=False))


def test_the_engine_does_not_run(page, tmp_path):
    said = seen(page(complete({"state": "unavailable", "why": "It has not started yet."}, 0)))
    assert "It has not started yet." in said and "No test yet" not in said


def test_a_real_walk_is_shown(page, tmp_path):
    lab = WalkLab(tmp_path, ReachPart).run(1)
    assert "No test yet" in seen(page(lab.view("reach")))
    assert lab.ask("reach", "begin", outside=False).ok
    lab.run(5)
    assert lab.ask("reach", "spot", after=0).ok
    assert "Turn round slowly" in seen(page(lab.view("reach")))
    lab.run(12)
    now = lab.view("reach")["running"]["spots"][0]
    said = seen(page(lab.view("reach")))
    assert now["word"] in said and now["strength"] in said and "Measure here" in said
    assert lab.ask("reach", "finish").ok
    said = seen(page(lab.view("reach")))
    assert lab.view("reach")["last"]["advice"] in said and "Lab-WiFi" in said
    lab.engine.close()
    lab.breathe()


# --------------------------------------------------------------------------- #
# the script
# --------------------------------------------------------------------------- #
DOCUMENT = r"""
const fs = require("fs"), data = JSON.parse(fs.readFileSync(0, "utf8")), V = data.views;
let changes = 0;                             // of texts and elements: what could flicker
class Text {
  constructor(words) { this.words = words; }
  get textContent() { return this.words; }
  cloneNode() { return new Text(this.words); }
}
class Element {
  constructor(tag, attrs = {}) {
    Object.assign(this, { tag, attrs: { ...attrs }, nodes: [], parentNode: null });
    Object.assign(this, { on: {}, style: {} });
    if (tag === "input") this.value = attrs.value || "";
    const own = this.attrs;
    this.dataset = new Proxy({}, { get: (_, k) => own["data-" + k],
      set: (_, k, v) => { own["data-" + k] = String(v); return true; } });
    this.classList = { contains: c => this.classes.includes(c), toggle: (c, yes) => {
      this.className = [...this.classes.filter(x => x !== c), ...(yes ? [c] : [])].join(" "); } };
  }
  get className() { return this.attrs.class || ""; }
  set className(v) { this.attrs.class = v; }
  get classes() { return this.className.split(/\s+/).filter(Boolean); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  get textContent() { return this.nodes.map(n => n.textContent).join(""); }
  set textContent(t) { changes++; this.nodes = t === "" ? [] : [new Text(t)]; }
  get children() { return this.nodes.filter(n => n instanceof Element); }
  get firstElementChild() { return this.children[0] || null; }
  get lastElementChild() { return this.children.at(-1) || null; }
  get content() { return this; }             // of a <template>
  appendChild(n) { return this.insertBefore(n, null); }
  insertBefore(n, before) {
    changes++; n.parentNode = this;
    this.nodes.splice(before ? this.nodes.indexOf(before) : this.nodes.length, 0, n);
  }
  removeChild(n) { changes++; this.nodes = this.nodes.filter(x => x !== n); n.parentNode = null; }
  remove() { this.parentNode.removeChild(this); }
  cloneNode() {
    return adopt(new Element(this.tag, this.attrs), this.nodes.map(n => n.cloneNode()));
  }
  *all() { for (const c of this.children) { yield c; if (c.tag !== "template") yield* c.all(); } }
  is(one) {                                  // tag.class[name="value"]
    const [, tag, names, attr, value] =
      /^([a-z]*)((?:\.[\w-]+)*)(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(one);
    return (!tag || tag === this.tag) &&
      names.split(".").filter(Boolean).every(c => this.classes.includes(c)) &&
      (!attr || (value === undefined ? attr in this.attrs : this.attrs[attr] === value));
  }
  matches(selectors) {
    return selectors.split(",").some(s => {
      const chain = s.trim().split(/\s+/);
      if (!this.is(chain.pop())) return false;
      for (let up = this.parentNode; chain.length; up = up.parentNode) {
        if (!up) return false;
        if (up.is(chain.at(-1))) chain.pop();
      }
      return true;
    });
  }
  querySelectorAll(selectors) { return [...this.all()].filter(n => n.matches(selectors)); }
  querySelector(selectors) { return this.querySelectorAll(selectors)[0] || null; }
  closest(selectors) {
    return this.matches(selectors) ? this : this.parentNode?.closest(selectors);
  }
  contains(n) { return n === this || !!n && this.contains(n.parentNode); }
  get isConnected() { return el.contains(this); }
  get shows() { return this === el || !this.hidden && !!this.parentNode && this.parentNode.shows; }
  getClientRects() { return this.shows ? [1] : []; }
  getBoundingClientRect() { return onScreen ? { top: 1, bottom: 500 } : { top: -9, bottom: -1 }; }
  focus() { document.activeElement = this; }
  select() {}
  addEventListener(kind, f) { (this.on[kind] ||= []).push(f); }
  fire(kind, more) {
    const e = { target: this, preventDefault() {}, ...more };
    for (let n = this; n; n = n.parentNode) (n.on[kind] || []).forEach(f => f(e));
  }
}
for (const name of ["hidden", "disabled"]) Object.defineProperty(Element.prototype, name, {
  get() { return name in this.attrs; },
  set(yes) { if (yes) this.attrs[name] = ""; else delete this.attrs[name]; } });
function adopt(parent, nodes) {
  for (const n of nodes) { n.parentNode = parent; parent.nodes.push(n); }
  return parent;
}
function build(tree) {
  return typeof tree === "string" ? new Text(tree) :
    adopt(new Element(tree[0], tree[1]), tree[2].map(build));
}

let el, box, onScreen = true, clock = 1e12, every = [], later = [];
Date.now = () => clock;
globalThis.setInterval = f => every.push(f);
globalThis.setTimeout = (f, ms) => later.push([clock + ms, f]);
globalThis.clearTimeout = i => { if (i) later[i - 1] = null; };
const settle = async () => { for (let i = 0; i < 30; i++) await null; };
async function wait(seconds, pulse) {        // time passes; pulse: what the box sends each second
  while (seconds--) {
    clock += 1000;
    if (pulse) box.pulse(pulse);
    later.forEach((t, i) => { if (t && t[0] <= clock) { later[i] = null; t[1](); } });
    every.forEach(f => f());
    await settle();
  }
}
const asked = [], told = [], questions = [], answers = {};
globalThis.document = { hidden: false, activeElement: null };
globalThis.window = globalThis; globalThis.innerHeight = 800;
globalThis.confirm = words => { questions.push(words); return true; };
globalThis.Radio = {
  part: (key, p) => { box = p; },
  ask: (key, verb, args, quiet) => {
    asked.push([verb, args || {}]);
    const a = { ok: true, words: "", data: {}, ...answers[verb] };
    if (!quiet && a.words) told.push(a.words);
    return a.never ? new Promise(() => {}) : Promise.resolve(a);
  },
  tell: words => told.push(words), clock: () => "THEN",
  text: (n, words) => {
    words = String(words ?? "");
    if (n && n.textContent !== words) n.textContent = words;
  },
  make: (tag, cls, words) =>
    adopt(new Element(tag, { class: cls }), words ? [new Text(words)] : []),
  clear: n => { changes++; n.nodes = []; },
  each: (list, f) => Array.prototype.forEach.call(list, f)
};
function open(tree, view) {                  // the page has just been loaded
  every = []; later = []; el = build(tree);
  document.activeElement = null; Radio.readonly = data.readonly;
  (0, eval)(fs.readFileSync(data.script, "utf8"));
  box.init(el, view); box.view(view);
}
const q = s => el.querySelector(s), rt = n => q(`[data-rt="${n}"]`), b = v => q(`[data-do="${v}"]`);
const chips = () => rt("chips").querySelectorAll('[data-do="chip"]');
const rests = n => n.getAttribute("aria-disabled") === "true";
async function press(n) {
  if (n.disabled || !n.shows) throw new Error("nobody can press this");
  n.focus(); n.fire("click"); await settle();
}
/* What the eye reads: without times, which only the script can write, without <noscript>, and
   without the reason above the section, which js/radio/core.js keeps up to date. */
const SKIP = 'template, noscript, svg, .at, [data-why], [data-rt="when"], [data-rt="aside"]';
function seen(n) {
  if (n instanceof Text) return n.words;
  if (n.hidden || n.matches(SKIP)) return "";
  return [...n.nodes.map(seen), n.value || ""].join(" ").split(/\s+/).filter(Boolean).join(" ");
}
/* ... how it looks, and what a screen reader calls it. */
function look() {
  const hidden = "svg, path, circle, noscript, [data-why]";
  const width = n => n.style.width || (n.attrs.style || "width:0%").slice(6);
  return [...el.all()].filter(n => n.shows && !n.matches(hidden)).map(n => [n.tag,
    ...n.classes.filter(c => c !== "sel").sort(), n.getAttribute("aria-label"),
    n.tag === "i" ? width(n) : ""].join(" "));
}
"""


def run(what, page, start="never", readonly=False, trees=None, **views):
    """Open the page in one state and run these lines there; what they return."""
    js = DOCUMENT + "(async () => { open(data.tree, V[data.start]);\n" + what + \
        "\n})().then(r => console.log(JSON.stringify(r)))"
    given = {"tree": page(STATES[start], readonly), "start": start, "readonly": readonly,
             "script": str(SCRIPT), "views": {**STATES, **views},
             "trees": {name: page(v, readonly) for name, v in (trees or {}).items()}}
    r = subprocess.run(["node", "-e", js], input=json.dumps(given), capture_output=True,
                       text=True, timeout=120, check=False)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout)


@needs_node
@pytest.mark.parametrize("readonly", [False, True])
def test_template_and_script_say_and_show_the_same(page, readonly):
    """Each state twice: as the server writes it, and as the script makes it out of another."""
    found = run("""
      const out = {};
      for (const [name, tree] of Object.entries(data.trees)) {
        el = build(tree);
        const server = [seen(el), look()];
        for (const before of ["never", "word", "odd"]) {
          open(data.trees[before], V[before]); box.view(V[name]);
          out[name + " after " + before] = [server, [seen(el), look()]];
        }
      }
      return out;""", page, readonly=readonly, trees=STATES)
    assert len(found) == 3 * len(STATES)
    for name, (server, script) in found.items():
        assert script == server, name


@needs_node
def test_nothing_is_drawn_again_when_nothing_has_changed(page):
    assert run("""
      return ["odd", "word", "listening", "result"].map(name => {
        box.view(V[name]);
        const before = changes;
        box.view(structuredClone(V[name]));
        return changes - before;
      });""", page) == [0, 0, 0, 0]


@needs_node
def test_one_key_for_the_whole_walk(page):
    """The focus stays on "Measure here", the word is said once, the seconds are not."""
    said = run("""
      const m = b("spot"), said = [], word = () => rt("measureword").textContent;
      const aside = () => rt("aside").textContent, ear = () => rt("ear").textContent;
      await press(m);                       said.push([word(), rests(m)]);
      box.view(V.first); box.pulse({ left: 6 });
                                            said.push([word(), rests(m), aside(), ear()]);
      await press(m); box.pulse({ left: 3 });
      said.push([aside(), rt("progress").firstElementChild.style.width]);
      box.pulse({ left: 0 });               said.push([aside()]);
      box.view(V.done);
      said.push([word(), rests(m), ear(), document.activeElement === m, asked]);
      return said;""", page, "ready", first=walk(INSIDE, 0, True), done=walk(INSIDE, 1))
    assert said == [["One moment", True], ["Listening", True, "6 s", ""], ["3 s", "50%"],
                    ["One moment"], ["Measure here", False, "Spot 1, Hallway: very strong", True,
                                     [["spot", {"after": 0}]]]]


@needs_node
def test_out_of_reach_the_page_says_so_and_its_buttons_rest(page):
    said, asked = run("""
      const said = [], now = () => said.push([!rt("lost").hidden, rests(b("spot")),
                                              rests(b("finish")), rests(q(".nm"))]);
      await wait(10, { left: 0 }); now();
      await wait(3); now();
      await wait(2); now();
      await press(b("spot")); await press(b("undo")); rt("name").fire("submit"); await settle();
      box.pulse({ left: 0 }); now();
      onScreen = false; await wait(30); now();        // the box sends only what is looked at
      onScreen = true; await wait(2); now();
      await wait(3); now();
      box.view(V.word); now();
      return [said, asked];""", page, "word")
    fine, gone = [False] * 4, [True] * 4
    assert said == [fine, fine, gone, fine, fine, fine, gone, fine]
    assert asked == []


@needs_node
def test_without_a_test_silence_means_nothing(page):
    assert run("await wait(60); return rt('lost').hidden;", page, "result") is True


@needs_node
def test_a_press_without_an_answer_points_to_the_keys_of_the_box(page):
    assert run("""
      answers.spot = { ok: false, lost: true, words: "The box did not answer. Try again." };
      await press(b("spot")); await wait(1, { left: 0 });
      answers.finish = { ok: false, words: "No test is running." };
      await press(b("finish")); await wait(1, { left: 0 });
      return [told, rests(b("spot"))];""", page, "word") == [
          ["The box did not answer. Press OK on the box instead.", "No test is running."], False]


@needs_node
def test_an_answer_that_never_comes_does_not_block_the_page_for_ever(page):
    assert run("""
      answers.spot = { never: true };
      await press(b("spot")); await wait(2, { left: 0 }); const first = rests(b("spot"));
      await wait(6); box.pulse({ left: 0 });
      return [first, rests(b("spot")), rt("measureword").textContent];""", page, "word") == [
          True, False, "Measure here"]


@needs_node
def test_a_name_that_is_being_typed_is_not_lost(page):
    out = run("""
      const i = rt("input"), out = [];
      i.focus(); i.value = "Cel"; i.fire("input");
      box.view(V.news); out.push(i.value);
      i.value = "Cellar"; i.fire("input"); await press(b("spot")); out.push(asked);
      box.view(V.next); out.push(i.value, rt("nameof").textContent);
      return out;""", page, "word", news=walk(INSIDE, 3, offline=True),
              next=walk(INSIDE, 3, True))
    assert out == ["Cel", [["rename", {"id": 9, "n": 3, "label": "Cellar"}],
                           ["spot", {"after": 3}]], "", "Name of spot 4"]


@needs_node
def test_a_ready_name_saves_at_once_and_stays_under_the_finger(page):
    def two(label):
        return walk(kept(9, False, spot(1, "Hallway", -46), spot(2, label, -61)), 2)
    out = run("""
      box.view(V.bare);
      const words = () => chips().map(c => c.textContent).join(), before = words();
      const attic = chips().find(c => c.textContent === "Attic");
      await press(attic); box.view(V.named);
      const same = words() === before;
      await press(b("more"));
      return [asked, same, attic.classList.contains("sel"), rt("input").value,
              b("more").getAttribute("aria-expanded")];""",
              page, "ready", bare=two(""), named=two("Attic"))
    assert out == [[["rename", {"id": 9, "n": 2, "label": "Attic"}]], True, True, "Attic", "true"]


@needs_node
def test_a_name_in_the_list_is_changed_in_its_place(page):
    new = kept(9, False, *INSIDE["spots"][:3], spot(4, EVIL))
    out = run("""
      const nm = rt("list").children[3].querySelector(".nm"), out = [];
      const field = () => q(".rt-edit input"), here = n => document.activeElement === n;
      await press(nm);
      out.push([field().value, field().getAttribute("aria-label"), here(field())]);
      field().fire("keydown", { key: "Escape" }); out.push([field(), here(nm)]);
      await press(nm); field().value = "Cellar";
      box.view(V.scan); out.push(field().value);              // news do not close it
      q(".rt-edit").fire("submit"); await settle(); box.view(V.changed);
      out.push([asked, field(), here(nm), nm.textContent]);
      return out;""", page, "result", changed=rest(new, OUTSIDE))
    assert out == [["Garage", "Name of spot 4", True], [None, True], "Cellar",
                   [[["rename", {"id": 9, "n": 4, "label": "Cellar"}]], None, True, EVIL]]


@needs_node
def test_an_earlier_test_takes_the_place_of_the_newest_until_a_walk_begins(page):
    out, asked = run("""
      const out = [], old = rt("tests").querySelector('[data-do="show"]');
      const now = () => out.push([rt("headline").textContent, !b("newest").hidden]);
      answers.show = { data: V.past };
      await press(old); now(); out.push(document.activeElement === rt("headline"));
      box.view(V.scan); now();                                // other news leave it there
      await press(b("newest")); now();
      await press(old); box.view(V.ready); box.view(V.result); now();
      return [out, asked];""", page, "result", past=words.finished(OUTSIDE))
    old, new = [words.headline(OUTSIDE), True], [words.headline(INSIDE), False]
    assert out == [old, True, old, new, new]
    assert asked == [["show", {"id": 4}]] * 2


@needs_node
def test_deleting_asks_first(page):
    assert run("""
      confirm = words => { questions.push(words); return questions.length > 1; };
      const older = rt("tests").querySelector('[data-do="delete"]');
      await press(older); const none = asked.length;
      await press(older); await press(rt("drop").querySelector("button"));
      return [none, asked, questions[0]];""", page, "result") == [
          0, [["delete", {"id": 4}], ["delete", {"id": 9}]],
          "Delete this test? It cannot be brought back."]


@needs_node
def test_the_start_and_the_end_of_a_walk(page):
    out, asked, told = run("""
      const out = [], at = () => out.push(document.activeElement.dataset.rt);
      await press(b("outside")); box.view(V["ready outside"]); at();
      await press(b("cancel")); box.view(V.never); at();
      await press(b("inside")); box.view(V.word);
      await press(b("finish")); box.view(V.result); at();
      box.view(V.scan); await press(b("inside"));             // it rests while a scan runs
      return [out, asked, told];""", page)
    assert out == ["measure", "headline", "headline"] and told == []
    assert asked == [["begin", {"outside": True}], ["cancel", {}], ["begin", {"outside": False}],
                     ["finish", {}]]
