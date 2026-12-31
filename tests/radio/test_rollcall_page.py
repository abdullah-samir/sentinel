# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Roll call" of the page /radio. The template must say everything without
JavaScript; the script must then draw exactly what the template would have written. Both are
held against each other here: the real page is read into a small document, the real scripts run
in it (node), and after every message the section has to look like a freshly loaded page."""
import copy
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

import dashboard
from core.config import Config
from core.radio import rollcall_words as words_mod
from core.radio.parts import complete
from core.schema import workflow_title
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

JS = Path(dashboard.__file__).parent / "static" / "js" / "radio"
EVIL = "\"><img src=x onerror=alert(1)>'`"
NOW = 1_800_000_000.0
LAMP, CAMERA, STRANGER = "00:00:5E:00:53:05", "00:00:5E:00:53:09", "00:00:5E:00:53:77"
ROUTER_5 = "00:00:5E:00:53:0B"
PI = "This appliance itself is not counted."


# --------------------------------------------------------------------------- #
# invented results, in the shape that part and module share
# --------------------------------------------------------------------------- #
def silent(name="lamp", mac=LAMP, ip="192.0.2.31", **more):
    return {"mac": mac, "key": mac.lower(), "name": name, "kind": "Smart-home device", "ip": ip,
            "signal": "fair", "now": True, "guess": "rare", "short": "perhaps asleep",
            "why": "It is heard rarely: it may be asleep. Wake it, then call again.",
            "scan": True, **more}


def stranger(n=0, maker="Espressif", signal="strong"):
    return {"mac": f"{STRANGER[:-2]}{n:02X}", "maker": maker, "signal": signal}


def many(n, name="device"):
    return [{"key": f"00:00:5e:00:53:{i:02x}", "name": f"{name} {i}"} for i in range(n)]


def result(running=False, guarded=False, source="live", deaf="", run=None, **facts):
    """All that were heard answered; ``facts`` changes it. The words are the real ones."""
    return words_mod.finish(
        {"answered": 24, "heard": 18, "both": 18, "unheard": 6, "only_spoken": 4,
         "listened": {"seconds": 8700, "by": "board"},
         "names": {"both": many(18), "unheard": many(6, "cable")}, **facts}, NOW,
        run=run or {"id": "2027-01-15_06-00_full_spectrum_000001", "at": NOW - 9000,
                    "end": NOW - 7300, "workflow": "full_spectrum"},
        running=running, guarded=guarded, source=source, deaf=deaf)


def nothing(reason, running=False):
    """No result yet, and why."""
    state, headline, why, level = reason
    return words_mod.without(state, headline, why, NOW, level, running)


def unknown(n, proven=True, *listed):
    return {"n": n, "proven": proven, "list": list(listed)}


TWO = {"heard": 20, "missing_n": 2, "missing": [
    silent(), silent("camera", CAMERA, "192.0.2.40", guess="moved", now=False, scan=False,
                     why=words_mod.GUESS["moved"][1])]}
STATES = {
    "all answered": result(),
    "two silent": result(**TWO),
    "in a scan, without the addition": result(
        **TWO, source="scan", listened={"seconds": 69, "by": "adapter"},
        deaf=words_mod.not_now("", False)),
    "an older run that does not say how long": result(
        **TWO, source="scan", listened={"seconds": 0, "by": "adapter"}),
    "heard by both": result(source="scan", listened={"seconds": 7200, "by": "both"}),
    "on both bands": result(
        **{**TWO, "missing": [silent(band="5"), silent("camera", CAMERA, band="5", signal=""),
                              silent("plug", ROUTER_5, band="2.4")], "missing_n": 3},
        listened={"seconds": 8700, "by": "both"}, bands={"2.4": "listened", "5": "listened"},
        names={"both": [{**d, "band": "5" if i % 2 else "2.4"} for i, d in enumerate(many(4))],
               "unheard": many(6, "cable")}, unknown=unknown(1, True, stranger() | {"band": "5"})),
    "only on 5 GHz": result(
        listened={"seconds": 8700, "by": "adapter"}, bands={"2.4": "none", "5": "listened"},
        deaf=words_mod.only_on("5", "The sensor board is not connected.")),
    "one unknown": result(**{**TWO, "heard": 21}, unknown=unknown(1, True, stranger())),
    "unknown, perhaps not let in": result(**{**TWO, "heard": 23}, unknown=unknown(
        3, False, stranger(1), stranger(2, ""), stranger(3, signal=""))),
    "a dozen unknown": result(heard=30, unknown=unknown(12, True, *(
        stranger(i, m) for i, m in enumerate(("Espressif", "Example", "", "Example"))))),
    "far too many unknown": result(heard=430, unknown=unknown(
        412, False, *map(stranger, range(5)))),
    "unknown, but the guard tells": result(heard=19, unknown=unknown(1, True, stranger()),
                                           guarded=True),
    "a scan runs": result(**TWO, running=True),
    "a scan runs, no result yet": nothing(words_mod.NOT_CALLED, running=True),
    "one cause for nearly all": result(apart=True, answered=1, heard=20, both=1, unheard=0,
                                       only_spoken=0, missing_n=19,
                                       names={"both": many(1), "unheard": []}),
    "the router alone": result(heard=1, both=1, points=1, unheard=23, hinted=1, names={
        "both": many(1), "unheard": many(23)}, deaf=words_mod.not_now(words_mod.NO_DEVICE, True)),
    "the first scan here": result(heard=20, unmet=2, later_scan=0, source="scan"),
    "nobody heard": result(heard=0, both=0, unheard=24, only_spoken=24,
                           names={"both": [], "unheard": many(24)}),
    "one of each": result(answered=2, heard=1, both=1, unheard=1, only_spoken=1,
                          names={"both": many(1), "unheard": many(1, "cable")}),
    "more than fit": result(answered=91, heard=160, both=90, unheard=1, only_spoken=0,
                            missing=[silent(f"lamp {i}") for i in range(64)], missing_n=70,
                            names={"both": many(64), "unheard": many(1, "cable")}),
    "hostile names": result(
        missing=[silent(EVIL, ip=EVIL, why=EVIL, signal=EVIL), silent(""), silent("", kind=""),
                 silent("x" * 200, ip="", signal="")], missing_n=4,
        names={"both": [{"key": EVIL, "name": EVIL}], "unheard": [{"key": "k", "name": ""}]},
        run={"id": "a?b", "at": 0, "end": 0, "workflow": EVIL},
        unknown=unknown(1, True, stranger(1, EVIL))),
    "a scan of tomorrow": result(run={"id": "x", "at": NOW, "end": NOW + 86400,
                                      "workflow": "wifi_scan"}),
    "nothing to compare": words_mod.finish({"heard": 14}, NOW, nobody_asked=True),
    "never called": nothing(words_mod.NOT_CALLED),
    "learning": nothing(words_mod.learning(NOW)),
    "no addition": nothing(("not_installed", "Addition not installed",
                            "Needs the radio addition on the board.", "none")),
    "other channel": nothing(words_mod.other_channel(6, 11)),
    "switched off": nothing(words_mod.SWITCHED_OFF),
    "failed": complete({"state": "error", "why": "Something went wrong here."}, NOW),
    "not started yet": {},
}


# --------------------------------------------------------------------------- #
# the real page
# --------------------------------------------------------------------------- #
class _Engine:
    """Shows what the test wants."""
    running, turn, beat, pulses = True, 1, 1, {}

    def __init__(self, view, find="ok"):
        self.parts = {"find": {"state": find, "why": "", "headline": "", "level": "none",
                               "at": NOW}, **({"rollcall": view} if view else {})}

    def live(self):
        return {"at": NOW, "slot": None, "parts": self.parts, "titles": {"rollcall": "Roll call"},
                "board": {"open": True, "talking": True, "channel": 6, "addition": True}}


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    root = tmp_path_factory.mktemp("site")
    config = Config(root=root)
    config.results_dir.mkdir(parents=True)
    app = create_app(config, DashConfig(user="admin", password_hash=hash_password("pw"),
                                        secret="s" * 32, readonly=False,
                                        path=root / "data" / "dashboard.json"))
    web = TestClient(app)
    token = re.search(r'name="csrf" value="([^"]+)"', web.get("/login").text).group(1)
    web.post("/login", data={"username": "admin", "password": "pw", "csrf": token})
    web.state = app.state
    return web


@pytest.fixture(scope="module")
def load(site):
    known = {}

    def load(view, find="ok", readonly=False) -> list:
        """The page with this view, as a tree of elements (every page is made only once)."""
        name = json.dumps([view, find, readonly])
        if name not in known:
            site.state.radio = _Engine(view, find)
            site.state.dash_config.readonly = readonly
            page = site.get("/radio")
            assert page.status_code == 200
            reader = _Reader()
            reader.feed(page.text)
            known[name] = reader.root
        return copy.deepcopy(known[name])
    return load


class _Reader(HTMLParser):
    """HTML as nested lists: [tag, {attributes}, [children]], text as strings."""
    EMPTY = {"meta", "link", "input", "br", "img", "hr", "use", "path", "circle", "line", "rect",
             "polyline", "polygon"}

    def __init__(self):
        super().__init__()
        self.root = ["#document", {}, []]
        self.open = [self.root]

    def handle_starttag(self, tag, attrs):
        made = [tag, {k: v or "" for k, v in attrs}, []]
        self.open[-1][2].append(made)
        if tag not in self.EMPTY:
            self.open.append(made)

    def handle_startendtag(self, tag, attrs):
        self.open[-1][2].append([tag, {k: v or "" for k, v in attrs}, []])

    def handle_endtag(self, tag):
        if tag not in self.EMPTY and any(e[0] == tag for e in self.open):
            while self.open.pop()[0] != tag:
                pass

    def handle_data(self, data):
        self.open[-1][2].append(data)


def below(tree):
    yield tree
    for kid in tree[2]:
        if not isinstance(kid, str):
            yield from below(kid)


def section(tree):
    return next(e for e in below(tree) if e[1].get("id") == "radio-rollcall")


def text(tree) -> str:
    """What a person can read: nothing that is hidden."""
    if isinstance(tree, str):
        return tree
    if "hidden" in tree[1]:
        return ""
    gap = " " if tree[0] in ("p", "b", "li", "div", "dt", "dd", "h2", "h3", "small") else ""
    return gap + "".join(text(k) for k in tree[2]) + gap


def words(tree) -> str:
    return " ".join(text(section(tree)).replace("\u00a0", " ").split())


def links(tree):
    return [e[1]["href"] for e in below(section(tree)) if e[0] == "a" and "href" in e[1]]


def shown(tree):
    """The section without what only the script adds, to compare two of them."""
    if isinstance(tree, str):
        return " ".join(tree.split())
    if "hidden" in tree[1]:
        return [tree[0], "hidden"]
    kids = [shown(k) for k in tree[2] if isinstance(k, str) or k[0] != "button"]
    about = {k: unquote(v) if k == "href" else v for k, v in tree[1].items()
             if k != "data-id" and (k != "class" or v)}
    return [tree[0], about, [k for k in kids if k != ""]]


# --------------------------------------------------------------------------- #
# without JavaScript
# --------------------------------------------------------------------------- #
def test_the_result_can_be_read_without_javascript(load):
    said = words(load(STATES["one unknown"]))
    for part in ("1 unknown device heard", "The scan: Full spectrum, 2 h ago.",
                 "Heard, no answer (3)", "Espressif, 00:00:5E:00:53:00", "strong signal",
                 "lamp It is heard rarely: it may be asleep.", "last at 192.0.2.31",
                 "fair signal, now", "fair signal, earlier", "Answered 24", "Heard on Wi-Fi 21",
                 "Listened 2 h 25 min by the big antenna", "Answered, but not heard (6)",
                 "Your router talks to 4 of them.", "Answered and heard (18)", PI):
        assert part in said, part
    assert "but were not heard" not in said                  # once is enough


@pytest.mark.parametrize("name", STATES)
def test_every_state_is_a_page_without_loose_ends(load, name):
    said = words(load(STATES[name]))
    assert not re.search(r"\b(None|undefined|missing|gone|safe)\b", said, re.I), said
    assert " ," not in said and "()" not in said


def test_the_adapter_only_estimates_how_long_it_listened(load):
    said = words(load(STATES["in a scan, without the addition"]))
    assert "Listened about 1 min by the USB adapter" not in said     # under two minutes: seconds
    assert "Listened about 69 s by the USB adapter" in said
    assert "fair signal, in the scan" in said and "signal, now" not in said
    assert said.count("Needs the radio addition on the board to say who is here now.") == 1


def test_without_a_result_the_page_says_why_and_offers_what_works(load):
    page = load(STATES["no addition"])
    assert words(page) == ("Roll call Needs the radio addition on the board. Works without it: "
                           "New roll call Listens to your Wi-Fi, then asks who is here. Takes "
                           "some minutes.")
    assert "Works without it" not in words(load(STATES["never called"]))
    assert "Not called yet" in words(load(STATES["never called"]))


def test_one_cause_for_nearly_all_names_nobody(load):
    said = words(load(STATES["one cause for nearly all"]))
    assert words_mod.APART in said and "Heard, no answer" not in said
    assert "Heard on Wi-Fi 20" in said


def test_many_unknown_ones_are_a_number(load):
    said = words(load(STATES["a dozen unknown"]))
    assert "12 unknown devices No saved scan has found them." in said
    assert "among them Espressif, Example" in said and STRANGER[:-2] not in said
    assert "at once" not in said
    assert "somebody may be making them up" in words(load(STATES["far too many unknown"]))


def test_amber_is_for_unknown_devices_that_really_got_in(load):
    for name, amber in (("one unknown", 1), ("a dozen unknown", 1),
                        ("unknown, perhaps not let in", 0), ("far too many unknown", 0)):
        rows = [e for e in below(section(load(STATES[name]))) if e[0] == "li"]
        assert sum(e[1].get("class") == "unknown" for e in rows) == amber, name


def test_what_does_not_fit_is_counted(load):
    said = words(load(STATES["more than fit"]))
    assert "Heard, no answer (70)" in said and "and 6 more" in said and "and 26 more" in said


def test_a_scan_of_tomorrow_has_no_age(load):
    assert "The scan: Wi-Fi scan. " in words(load(STATES["a scan of tomorrow"]))


def test_names_from_the_air_are_text(load):
    page = load(STATES["hostile names"])
    assert not [e for e in below(section(page)) if e[0] in ("img", "script")]
    assert [e for e in below(section(page)) if any(k.startswith("on") for k in e[1])] == []
    assert EVIL in words(page)
    assert all(re.fullmatch(r"[\w/?=&%.:-]+", href) for href in links(page)), links(page)


# --------------------------------------------------------------------------- #
# buttons
# --------------------------------------------------------------------------- #
def test_the_links_lead_to_the_launcher_the_run_and_the_devices(load):
    found = links(load(STATES["two silent"]))
    assert found[0] == "/run/2027-01-15_06-00_full_spectrum_000001"
    assert [h for h in found if h.startswith("/scan")] == [
        "/scan?workflow=vuln_audit&target=192.0.2.31", "/scan?workflow=roll_call"]
    assert "/assets/00%3A00%3A5e%3A00%3A53%3A00" in found


def launchers(tree):
    """What starts something and can be seen."""
    if isinstance(tree, str) or "hidden" in tree[1]:
        return []
    mine = [tree] if tree[0] == "button" or tree[1].get("href", "").startswith("/scan") else []
    return mine + [e for kid in tree[2] for e in launchers(kid)]


@pytest.mark.parametrize("name", STATES)
def test_nothing_can_be_started_read_only_or_while_a_scan_runs(load, name):
    for page in (load(STATES[name], readonly=True), load({**STATES[name], "running": True})):
        assert launchers(section(page)) == [] and "Works without it" not in words(page)
    assert launchers(section(load(STATES[name]))) or "a scan runs" in name


# --------------------------------------------------------------------------- #
# with JavaScript
# --------------------------------------------------------------------------- #
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# A document that is just large enough: it can be read back, and it refuses markup.
DOCUMENT = r"""
const { visits, core, script } = JSON.parse(require("fs").readFileSync(0, "utf8")), vm = require("vm");
let active = null;
class El {
  constructor(tag, attrs, kids) { this.tag = tag; this.attrs = attrs || {}; this.kids = []; this.on = {}; this.parentNode = null;
    (kids || []).forEach(k => this.appendChild(typeof k === "string" ? new Words(k) : new El(...k))); }
  get firstChild() { return this.kids[0] || null; }
  get lastChild() { return this.kids[this.kids.length - 1] || null; }
  get textContent() { return this.kids.map(k => k.textContent).join(""); }
  set textContent(t) { this.kids.slice().forEach(k => this.removeChild(k)); if (String(t)) this.appendChild(new Words(t)); }
  set innerHTML(v) { throw new Error("markup written: " + v); }
  set outerHTML(v) { throw new Error("markup written: " + v); }
  insertAdjacentHTML(v) { throw new Error("markup written: " + v); }
  appendChild(k) { if (k.parentNode) k.parentNode.removeChild(k); this.kids.push(k); k.parentNode = this; return k; }
  removeChild(k) { if (k.contains(active)) active = null; this.kids.splice(this.kids.indexOf(k), 1); k.parentNode = null; return k; }
  contains(e) { for (; e; e = e.parentNode) if (e === this) return true; return false; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  get hidden() { return "hidden" in this.attrs; }
  set hidden(yes) { if (yes) this.attrs.hidden = ""; else delete this.attrs.hidden; }
  get dataset() { return new Proxy(this.attrs, { get: (a, k) => a["data-" + k] }); }
  querySelectorAll(way) {
    const [first, ...rest] = way.split(" "), m = first.match(/^(\w*)(?:\.([\w-]+))?(?:\[([\w-]+)(?:="(.*)")?\])?$/), out = [];
    (function walk(e) { e.kids.forEach(k => { if (!(k instanceof El)) return;
      if ((!m[1] || k.tag === m[1]) && (!m[2] || k.className.split(" ").includes(m[2])) && (!m[3] || (m[3] in k.attrs && (m[4] === undefined || k.attrs[m[3]] === m[4])))) out.push(k);
      walk(k); }); })(this);
    return rest.length ? out.flatMap(k => k.querySelectorAll(rest.join(" "))) : out;
  }
  querySelector(way) { return this.querySelectorAll(way)[0] || null; }
  getBoundingClientRect() { return { top: 0, bottom: 10 }; }
  scrollIntoView() { asked.push("scrolled to " + this.attrs.id); }
  addEventListener(what, act) { this.on[what] = act; }
  focus() { active = this; }
  tree() { return [this.tag, { ...this.attrs }, this.kids.map(k => k instanceof El ? k.tree() : k.textContent)]; }
}
for (const [name, attr] of [["className", "class"], ["href", "href"], ["type", "type"]])
  Object.defineProperty(El.prototype, name, { get() { return this.attrs[attr] || ""; }, set(v) { this.attrs[attr] = String(v); } });
class Words { constructor(t) { this.textContent = String(t); this.parentNode = null; } contains(e) { return e === this; } }

let asked = [];

async function visit(page, steps) {
  asked = [];
  const root = new El(...page), timers = [], streams = [];
  const window = { addEventListener() {}, innerHeight: 900, console };
  const document = { hidden: false, addEventListener() {}, createElement: t => new El(t), createTextNode: t => new Words(t),
    getElementById: id => root.querySelector('[id="' + id + '"]'), querySelector: w => root.querySelector(w),
    querySelectorAll: w => root.querySelectorAll(w), get activeElement() { return active; } };
  class EventSource { constructor() { this.on = {}; streams.push(this); } addEventListener(k, f) { this.on[k] = f; } close() {} }
  const world = vm.createContext(Object.assign(window, { window, document, EventSource, URLSearchParams, location: { hash: "" },
    setInterval: f => timers.push(f), setTimeout: () => 0, clearTimeout() {}, AbortController,
    fetch: (to, how) => { asked.push(to + " " + how.body.get("args")); return Promise.resolve({ status: 200, json: () => ({ ok: true }) }); } }));
  vm.runInContext(core, world); vm.runInContext(script, world);
  const part = document.getElementById("radio-rollcall"), out = [part.tree()];
  for (const step of steps) {
    if (step.live) streams[streams.length - 1].on.live({ data: JSON.stringify(step.live) });
    if (step.focus) root.querySelector(step.focus).focus();
    if (step.click) { root.querySelector(step.click).on.click(); await new Promise(r => setImmediate(r)); }
    if (step.keep) part.querySelectorAll("li").forEach(li => { li.old = true; });
    timers.forEach(f => f());
    out.push(step.say ? { focus: active && active.attrs["data-id"], asked, hash: world.location.hash,
                          rebuilt: part.querySelectorAll("li").filter(li => !li.old).length } : part.tree());
  }
  return out;
}
(async () => {
  const all = [];
  for (const [page, ...steps] of visits) all.push(await visit(page, steps));
  console.log(JSON.stringify(all));
})().catch(e => { console.error(e); process.exit(1); });
"""


def browse_all(*visits):
    """Every visit is a page and the messages that its browser gets then. Answers with the
    section as it looks at first and after each message."""
    done = subprocess.run(["node", "-e", DOCUMENT], text=True, capture_output=True, timeout=120,
                          input=json.dumps({"visits": visits, "core": (JS / "core.js").read_text(),
                                            "script": (JS / "rollcall.js").read_text()}))
    assert done.returncode == 0 and not done.stderr, done.stderr
    return json.loads(done.stdout)


def browse(page, *steps):
    return browse_all([page, *steps])[0]


def message(view, find="ok"):
    return {"live": {"running": True, "why": "", **_Engine(view, find).live()}}


def test_the_band_stands_beside_the_device(load):
    said = words(load(STATES["on both bands"]))
    for part in ("fair signal on 5 GHz, now", "heard on 5 GHz now", "strong signal on 5 GHz",
                 "device 1 on 5 GHz", "On a cable, too far away, or quiet while the box",
                 "by the big antenna and the USB adapter"):
        assert part in said, part
    said = words(load(STATES["only on 5 GHz"]))
    assert "So now only 5\u00a0GHz is heard." in said.replace("5 GHz is", "5\u00a0GHz is")
    assert "On a cable or 2.4" in said


@needs_node
def test_the_script_draws_what_the_template_would_have_written(load):
    """From every state into every next one, and back again."""
    pages = {n: load(v) for n, v in STATES.items() if v}
    order = [*pages, *reversed(pages)]
    drawn = browse(load(STATES["not started yet"]), *(message(STATES[n]) for n in order))
    for name, tree in zip(order, drawn[1:], strict=True):
        assert shown(tree) == shown(section(pages[name])), name


@needs_node
def test_loading_the_page_changes_nothing_that_can_be_seen(load):
    pages = [load(v) for v in STATES.values()]
    for name, page, seen in zip(STATES, pages, browse_all(*([p] for p in pages)), strict=True):
        assert shown(seen[0]) == shown(section(page)), name


@needs_node
def test_read_only_stays_read_only(load):
    page = load(STATES["never called"], readonly=True)
    for tree in browse(page, *(message(v) for v in STATES.values() if v)):
        assert launchers(tree) == []


@needs_node
def test_find_it_is_offered_when_it_can_run(load):
    page = load(STATES["two silent"], find="not_installed")
    no, yes, busy = browse(page, message(STATES["two silent"]), message(STATES["a scan runs"]))
    buttons = [[e for e in below(t) if e[0] == "button"] for t in (no, yes, busy)]
    assert [len(b) for b in buttons] == [0, 2, 0]
    assert buttons[1][0][1]["aria-label"] == "Find it: lamp"
    said = browse(load(STATES["two silent"]), {"click": ".rc-list button", "say": True})[1]
    assert said["asked"][0] == f'/api/radio/find/start {{"mac":"{LAMP}"}}'


@needs_node
def test_a_list_is_only_built_again_when_it_changed_and_the_keyboard_keeps_its_place(load):
    two, later = STATES["two silent"], copy.deepcopy(STATES["two silent"])
    later["missing"][0].update(why="It did not answer.", signal="weak")
    same, new = browse(load(two), {"keep": True}, {"focus": f'[data-id="scan-{LAMP}"]'},
                       {**message({**two, "answered": 25}), "say": True},
                       {**message(later), "say": True})[3:]
    assert same["rebuilt"] == 0 and new["rebuilt"] == 2
    assert same["focus"] == new["focus"] == f"scan-{LAMP}"


@needs_node
def test_what_somebody_opened_stays_open(load):
    page = load(STATES["two silent"])
    for e in below(section(page)):
        if e[0] == "details":
            e[1]["open"] = ""
    last = browse(page, message(STATES["never called"]), message(STATES["all answered"]))[-1]
    assert [("open" in e[1], "hidden" in e[1]) for e in below(last) if e[0] == "details"] == [
        (True, False)] * 2


@needs_node
def test_titles_and_times_are_spelled_as_everywhere(load):
    views = [result(run={"id": f"run-{seconds}", "at": 0, "end": NOW - seconds, "workflow": name},
                    listened={"seconds": seconds, "by": "adapter"})
             for seconds, name in ((0, "full_spectrum"), (9, "wifi_scan"), (119, "ids_watch"),
                                   (120, "esp_check"), (3599, ""), (3600, "quick"),
                                   (3661, "a__b"), (7200, "x"), (86400 * 2, "y"))]
    pages = [load(v) for v in views]
    for view, page, drawn in zip(views, pages, browse(load(STATES["not started yet"]), *map(message, views)
                                                      )[1:], strict=True):
        assert f"The scan: {workflow_title(view['run']['workflow'])}, " in words(page)
        assert f"Listened {words_mod.heard_for(view['listened'])} by the" in words(page)
        assert shown(drawn) == shown(section(page))


def test_the_script_never_writes_markup():
    script = (JS / "rollcall.js").read_text()
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", script)


def test_the_sentences_are_those_of_the_other_screens(load):
    """Those that the page has to write itself."""
    def said(name):
        return words(load(STATES[name]))
    assert words_mod.RUNNING in said("a scan runs")
    for name, n, proven in (("one unknown", 1, True), ("unknown, perhaps not let in", 1, False),
                            ("a dozen unknown", 12, True), ("far too many unknown", 412, False)):
        assert words_mod.unknown_why(n, proven) in said(name)
    assert f"by the {words_mod.EARS['board']}" in said("all answered")
    assert f"by the {words_mod.EARS['adapter']}" in said("in a scan, without the addition")
