# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Find it" of the page Radio. First what the page says without a script; then how it
behaves in a browser: the page of the real dashboard with its real scripts, in the small browser of
the Topology tests (no markup can be written in it). The views are made up here; one test compares
them with what the engine's side really shows."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from core.radio import places
from core.radio.known import Known
from core.radio.part_find import FindPart
from tests.dashboard.test_topology_map import _BROWSER_JS, _Tree, needs_node
from tests.radio.helpers import Lab
from tests.radio.test_base_shown import _Running, site  # noqa: F401 - site is a fixture

JS = Path(__file__).parents[2] / "dashboard" / "static" / "js" / "radio"
NOW = 1_800_000_000.0
CAMERA, LAMP, PLUG, NAS = (f"00:00:5e:00:53:{n}" for n in (40, 34, 77, 12))
EVIL = "<img src=x onerror=alert(1)>\"'"
SIX = ("Very cold", "Cold", "Cool", "Warm", "Hot", "Very hot")
LISTENS = "The box listens, not your phone"


def _device(key: str, name: str, ip: str, **more) -> dict:
    return {"key": key, "name": name, "what": "Smart-home device", "ip": ip, "place": "",
            "heard": None, "rssi": None, "cable": False, **more}


DEVICES = [_device(CAMERA, "camera", "192.0.2.40", heard=True), _device(LAMP, "lamp", "192.0.2.34"),
           _device(PLUG, "", "192.0.2.77"), _device(NAS, "NAS", "192.0.2.12", cable=True)]


def _view(**more) -> dict:
    return {"state": "ok", "why": "", "headline": "Choose a device and walk", "level": "none",
            "at": NOW, "active": False, "target": None, "by": "", "since": None,
            "source": "board", "band": "", "note": "The sensor board listens with its big antenna.",
            "ended": None, "candidates": DEVICES, "places": [], "used": [], **more}


def _search(key: str = CAMERA, name: str = "camera", ip: str = "192.0.2.40", *, id: int = 1,
            door: bool = False, **more) -> dict:
    return _view(**{"active": True, "by": "dashboard", "since": NOW, "note": "", "level": "note",
                    "band": "2.4",
                    "target": {"id": id, "key": key, "name": name, "what": "Smart-home device",
                               "ip": ip, "place": "", "mac": key.upper(), "door": door}, **more})


def _ended(said: str = "Stopped after 10 minutes.", by: str = "", again: bool = True,
           **more) -> dict:
    return _view(ended={"id": 1, "key": CAMERA, "name": "camera", "door": False, "why": said,
                        "again": again, "by": by, "at": NOW}, **more)


def _place(key: str, name: str, place: str, days: float = 2) -> dict:
    return {"key": key, "name": name, "place": place, "at": NOW - days * 86400, "room": "r0c4d1e"}


def _pulse(word: str, step, say: str = "", hint: str = "", mood: str = "", **more) -> dict:
    return {"id": 1, "word": word, "step": step, "say": say, "hint": hint, "mood": mood,
            "rssi": None if step is None else -61, "ago": 0.3, "still": False,
            "series": [None] * 57 + [-70, -65, -61], **more}


WARM = _pulse("Warm", 3, "Getting warmer", "Warmest 40 s ago", "good")
NO_DEVICE = {"candidates": [], "note": "", "state": "waiting",
             "headline": "Scan the network first",
             "why": "No scan has found a device yet. Scan the network first."}


class _Shows(_Running):
    def live(self) -> dict:
        return {**super().live(), "at": NOW, "titles": {"find": "Find it"}}


def _page(site, view: dict, readonly: bool = False, url: str = "/radio") -> str:  # noqa: F811
    site.state.radio = _Shows({"find": view})
    site.state.dash_config.readonly = readonly
    answer = site.get(url)
    assert answer.status_code == 200
    return answer.text


# --------------------------------------------------------------------------- #
# without a script
# --------------------------------------------------------------------------- #
def _part(page: str) -> list:
    return next(t for t in _Tree(page).all("section") if t[1].get("id") == "radio-find")


def _read(node) -> str:
    """The words that somebody sees who has no script."""
    if isinstance(node, str):
        return node
    if "hidden" in node[1]:
        return " "
    return " " * (node[0] != "b") + "".join(map(_read, node[2]))


def _words(page: str) -> str:
    return re.sub(r"\s+", " ", _read(_part(page)))


@pytest.mark.parametrize("view", [_view(), _search(), _search(by="panel"), _ended()])
def test_it_always_says_that_the_box_listens_and_not_the_phone(site, view):  # noqa: F811
    words = _words(_page(site, view))
    assert LISTENS in words and "need JavaScript" in words


def test_without_a_script_no_button_pretends_to_work(site):  # noqa: F811
    for view in (_view(places=[_place(LAMP, "lamp", "Kitchen")]), _search(), _ended()):
        part = _part(_page(site, view))
        buttons = [t for t in _Tree("").all("button", part)]
        assert len(buttons) >= 9 and all("disabled" in b[1] for b in buttons
                                         if b[1].get("data-f") not in ("save", "cancel", "forget"))
        form = next(t for t in _Tree("").all("form", part) if t[1].get("data-f") == "form")
        assert "hidden" in form[1], "the other three are in a form that only the script opens"


def test_a_search_is_named_but_has_no_temperature_without_a_script(site):  # noqa: F811
    words = _words(_page(site, _search(by="panel")))
    assert "camera 192.0.2.40" in words and "Searching now" in words
    assert "Started on the front panel." in words and "Choose a device" not in words
    assert "Started on" not in _words(_page(site, _search()))


def test_the_end_says_why(site):  # noqa: F811
    words = _words(_page(site, _ended()))
    assert "camera Stopped after 10 minutes. Look again Here it is" in words
    assert "Look again" not in _words(_page(site, _ended(again=False)))
    assert "camera Stopped in the dashboard." in _words(_page(site, _ended(
        "Stopped in the dashboard.", "dashboard"))), "somebody else may have done that"


def test_places_stand_there_with_their_age(site):  # noqa: F811
    words = _words(_page(site, _view(places=[_place(LAMP, "lamp", "Hallway, on the ceiling")])))
    assert "1 device has a place. lamp Hallway, on the ceiling written down 2 days ago" in words
    many = [_place(f"00:00:5e:00:53:{n}", f"device {n}", "Kitchen", n / 24) for n in range(10, 30)]
    part = _part(_page(site, _view(places=many)))
    assert "20 devices have a place." in _read(part) and "Show the other 12" in _read(part)
    lists = [t for t in _Tree("").all("ul", part) if "fi-list" in t[1]["class"]]
    assert [len(_Tree("").all("li", u)) for u in lists] == [8, 12]
    assert "None yet." in _words(_page(site, _view()))


def test_devices_stand_in_their_group_with_what_tells_them_apart(site):  # noqa: F811
    part = _part(_page(site, _view()))
    groups = {g[1]["label"]: [_Tree.text(o) for o in _Tree("").all("option", g)]
              for g in _Tree("").all("optgroup", part)}
    assert groups == {"Your devices": ["camera, 192.0.2.40, heard lately", "lamp, 192.0.2.34",
                                       "192.0.2.77, Smart-home device"],
                      "Not heard on Wi-Fi so far": ["NAS, 192.0.2.12"]}


def test_a_hostile_name_stays_a_name(site):  # noqa: F811
    for view in (_view(candidates=[_device(CAMERA, EVIL, EVIL, what=EVIL)], note=EVIL,
                       places=[_place('"><i>', EVIL, EVIL)], used=[EVIL]),
                 _search(name=EVIL, ip=EVIL, note=EVIL)):
        page = _page(site, view)
        ours = page.split('id="radio-find"', 1)[1].split('id="radio-', 1)[0]     # not the others'
        assert "<img" not in page and "<i>" not in ours and EVIL in _words(page)


def test_with_nothing_to_look_for_only_the_reason_and_the_way_out(site):  # noqa: F811
    words = _words(_page(site, _view(**NO_DEVICE)))
    assert "Scan the network first. Go to Scan" in words
    assert "Places" not in words and "Which thing" not in words and "JavaScript" not in words


def test_it_stands_when_the_features_do_not_run(site):  # noqa: F811
    site.state.radio = None
    words = _words(site.get("/radio").text)
    assert "switched off" in words and "Go to Scan" not in words and "Searching" not in words
    broken = {"state": "error", "why": "Something went wrong here.", "headline": "Not working",
              "level": "warn", "at": 0.0}
    assert "Something went wrong here." in _words(_page(site, broken))


def test_read_only_says_who_can_start_a_search(site):  # noqa: F811
    words = _words(_page(site, _view(), readonly=True))
    assert "This dashboard is read-only. The front panel can start a search: Radio, Find it." \
        in words
    assert "read-only" not in _words(_page(site, _view()))


def _ask(lab: Lab, verb: str, **args) -> bool:
    """Like ``lab.ask``, which has no room for an argument with the name "key"."""
    said = lab.engine._answer("find", verb, args, "dashboard admin")
    lab.run(1.5)
    return said.ok


def test_the_made_up_views_are_like_the_real_ones(tmp_path, site):  # noqa: F811
    lab = Lab(tmp_path, FindPart, addition=True)
    lab.run(40)
    shapes = [(_view(), lab.view("find"))]
    assert _ask(lab, "place", key=lab.known.devices[2].key, text="Kitchen")
    shapes.append((_view(places=[_place(LAMP, "lamp", "Kitchen")]), lab.view("find")))
    assert _ask(lab, "start", key=lab.known.devices[3].key)
    pulse = lab.watch("find", 12)[-1]
    shapes.append((_search(), lab.view("find")))
    assert _ask(lab, "stop")
    shapes.append((_ended(), lab.view("find")))
    for mine, real in shapes:
        assert mine.keys() == real.keys()
        for field in ("target", "ended"):
            assert (mine[field] or {}).keys() == (real[field] or {}).keys(), field
        for field in ("candidates", "places"):
            if mine[field]:
                assert real[field] and real[field][0].keys() == mine[field][0].keys(), field
        assert LISTENS in _words(_page(site, real))
    assert pulse.keys() == WARM.keys() and pulse["word"] in SIX and len(pulse["series"]) == 60


def test_the_button_to_the_scan_goes_by_the_words_of_the_engine(tmp_path, site):  # noqa: F811
    lab = Lab(tmp_path, FindPart)
    for known, there in ((Known(ready=False), False), (Known(ready=True), True)):
        lab.known = known
        lab.engine._due["facts"] = 0
        lab.run(3)
        assert ("Go to Scan" in _words(_page(site, lab.view("find")))) is there


def test_the_ready_answers_are_those_of_all_features():
    script = (JS / "find.js").read_text(encoding="utf-8")
    rooms = json.loads(re.search(r"ROOMS = (\[.*?\])", script, re.S).group(1))
    assert tuple(rooms) == places.ROOMS[:8]


# --------------------------------------------------------------------------- #
# in a browser
# --------------------------------------------------------------------------- #
# The elements are those of the Topology tests; what a form and this page need besides is here.
_HERE_JS = _BROWSER_JS.split("/* What can be read and followed")[0] + r"""
const words = k => k.replace(/[A-Z]/g, c => "-" + c.toLowerCase()), P = Node.prototype, focus = P.focus, inner = P.closest;
const own = (name, how) => Object.defineProperty(P, name, Object.assign({ configurable: true }, how));
own("dataset", { get() { const a = this.attrs; return new Proxy({}, { get: (t, k) => a["data-" + words(String(k))], set(t, k, v) { a["data-" + words(k)] = String(v); return true; } }); } });
own("disabled", { get() { return "disabled" in this.attrs; }, set(on) { if (on) this.attrs.disabled = ""; else delete this.attrs.disabled; } });
own("label", { get() { return this.attrs.label; }, set(v) { this.attrs.label = v; } });
own("value", {
  get() { return this.tag === "option" ? this.attrs.value : this.tag !== "select" ? this.typed || "" : (this.querySelectorAll("option").filter(o => o === this.picked)[0] || this.querySelectorAll("option")[0]).value; },
  set(v) { if (this.tag === "option") this.attrs.value = v; else if (this.tag === "select") this.picked = this.querySelectorAll("option").filter(o => o.value === v)[0]; else this.typed = v; } });
P.focus = function () { if (!this.disabled) focus.call(this); };
P.select = function () { this.selected = true; };
P.removeChild = function (e) { e.remove(); return e; };
P.getBoundingClientRect = function () { return this.doc.away ? { top: 3000, bottom: 4000 } : { top: 0, bottom: 800 }; };
P.closest = function (q) { if (q !== "[hidden]") return inner.call(this, q); for (let e = this; e; e = e.parentNode) if (e.hidden) return e; return null; };
const hiding = Object.getOwnPropertyDescriptor(P, "hidden");       // a browser takes the focus away only when it draws
own("hidden", { get: hiding.get, set(on) { if (on) this.attrs.hidden = ""; else delete this.attrs.hidden; } });

async function open(tree, how) {
  how = how || {};
  const doc = { heard: {}, hidden: false, keyboard: false, away: false, lose(e) { if (doc.activeElement && e.contains(doc.activeElement)) doc.activeElement = doc.body; } };
  const grow = t => {
    if (typeof t === "string") return doc.createTextNode(t);
    const e = new Node(t[0], Object.assign({}, t[1]), doc);
    t[2].forEach(k => e.appendChild(grow(k)));
    return e;
  };
  Object.assign(doc, {
    createElement: tag => new Node(tag, {}, doc), createTextNode: t => Object.assign(new Node("#text", {}, doc), { text: String(t) }),
    getElementById(id) { for (const e of below(doc.root)) if (e.attrs.id === id) return e; return null; },
    querySelector: q => doc.root.querySelector(q), querySelectorAll: q => doc.root.querySelectorAll(q), addEventListener: P.addEventListener });
  doc.root = grow(["#document", {}, tree]);
  doc.body = doc.querySelector("body"); doc.activeElement = doc.body;
  let now = 0, timers = [], ids = 0;
  const url = new URL("http://sentinel.test" + (how.url || "/radio")), T0 = input.now * 1000;
  class Clock extends Date { constructor(...a) { a.length ? super(...a) : super(T0 + now); } static now() { return T0 + now; } }
  const w = { document: doc, AbortController, URLSearchParams, URL, console: { error(...what) { throw new Error(what.map(e => e.stack || e).join(" ")); } }, Date: Clock, innerHeight: 900, asked: [], answers: [], awake: 0, sources: [],
    location: { search: url.search, hash: url.hash, href: "" }, navigator: how.nolock ? {} : { wakeLock: { request: () => { w.awake++; return Promise.resolve({ release() { w.awake--; } }); } } },
    matchMedia: () => ({ matches: !how.phone }),
    EventSource: class { constructor(to) { this.heard = {}; w.sources.push(to); w.source = this; } addEventListener(n, act) { this.heard[n] = act; } close() {} },
    setTimeout(act, ms, every) { timers.push({ id: ++ids, at: now + (ms || 0), act, every }); return ids; },
    setInterval: (act, ms) => w.setTimeout(act, ms, ms), clearTimeout(id) { timers = timers.filter(t => t.id !== id); },
    fetch(to, what) { w.asked.push([to.replace("/api/radio/", ""), JSON.parse(what.body.get("args"))]);
      return new Promise(ok => { w.answer = a => ok({ status: 200, json: () => a }); if (!how.slow) w.answer(w.answers.shift() || { ok: true, words: "", data: {} }); }); },
    heard: {}, addEventListener: P.addEventListener };
  w.window = doc.win = w;
  vm.createContext(w);
  input.scripts.forEach(js => vm.runInContext(js, w));
  const f = name => doc.querySelector('[data-f="' + name + '"]');
  const seen = e => e.tag === "#text" ? e.text : e.hidden || e.tag === "noscript" || e.tag === "option" ? "" : (e.tag === "b" || e.tag === "a" ? "" : " ") + e.kids.map(seen).join("");
  const p = { w, doc, f, settle: async () => { for (let i = 0; i < 20; i++) await null; return p; },
    async pass(ms) {
      for (const end = now + ms; ;) {
        const due = timers.filter(t => t.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
        if (!due) { now = end; return p.settle(); }
        timers = timers.filter(t => t !== due); now = due.at;
        if (due.every) timers.push(Object.assign({}, due, { at: now + due.every }));
        due.act(); await p.settle();
      }
    },
    send(name, data) { w.source.heard[name]({ data: JSON.stringify(data) }); return p.settle(); },
    view(v) { return p.send("live", { running: true, why: "", at: input.now + now / 1000, board: { open: true, talking: true, channel: 6 }, parts: { find: v }, titles: {} }); },
    pulse(q) { return p.send("pulse", { find: q }); },
    press(e) { e = typeof e === "string" ? f(e) : e; if (e.disabled || e.closest("[hidden]")) throw new Error("cannot be pressed: " + e.textContent);
      e.focus(); if (e.attrs.type === "submit") e.closest("form").fire("submit"); else e.fire("click"); return p.settle(); },
    choose(key) { f("device").focus(); f("device").value = key; f("device").fire("change"); return p.settle(); },
    leave() { const e = doc.activeElement; doc.activeElement = doc.body; e.fire("blur"); return p.pass(1); },
    type(t) { f("place").value = t; f("place").fire("input"); return p.settle(); },
    text: () => seen(doc.getElementById("radio-find")).replace(/\s+/g, " ").trim(), said: () => { const e = doc.getElementById("radio-said"); return e.hidden ? "" : e.textContent; },
    can: () => doc.getElementById("radio-find").querySelectorAll("button").filter(b => !b.disabled && !b.closest("[hidden]")).map(b => b.textContent),
    lit: () => f("steps").children.filter(e => e.classList.contains("on")).length, on: () => { const e = doc.activeElement; return e.attrs["data-f"] || e.attrs["data-change"] || e.tag; },
    row: key => f("places").querySelectorAll("[data-change]").filter(b => b.attrs["data-change"] === key)[0] };
  return p.settle();
}
"""


def _browse(steps: str, page: str, **more) -> dict:
    """Runs ``steps`` with ``await open(page, {url, slow, phone})``; what they put into ``out``
    comes back."""
    js = _HERE_JS + "const page = input.page, out = {};\n(async () => {" + steps \
        + "\n})().then(() => process.stdout.write(JSON.stringify(out)), e => { console.error(e); process.exit(1); });"
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=300, check=False,
                       input=json.dumps({"page": _Tree(page).root[2], "now": NOW, **more, "scripts": [
                           (JS / name).read_text(encoding="utf-8") for name in ("core.js", "find.js")]}))
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout)


def _six(words: str) -> list:
    """The words of warmth in what somebody reads, without the scale below the bars."""
    return [w for w in SIX if re.search(rf"(?<!\w){w}(?!\w)", words.replace(" ".join(SIX), ""))]


@needs_node
def test_from_the_choice_to_the_word(site):  # noqa: F811
    out = _browse("""
      const p = await open(page, { slow: true });
      out.first = [p.can(), p.w.asked.length];
      await p.choose(input.camera); await p.leave();
      out.chosen = p.can();
      await p.press("start");
      out.at_once = [p.text(), p.can(), p.w.asked.slice(), p.on()];
      p.w.answer({ ok: true, words: "", data: { id: 1 } }); await p.settle();
      await p.view(input.search); out.begun = [p.text(), p.can()];
      await p.pulse(input.warm); out.warm = [p.text(), p.lit(), p.f("word").attrs, p.said()];
      await p.view(input.five); out.five = p.text();
      await p.view(input.look); out.look = p.text();""",
                  _page(site, _view()), camera=CAMERA, search=_search(), warm=WARM,
                  five=_search(source="adapter", band="5"), look=_search(source="search", band="5"))
    assert out["first"] == [[], 0], "nothing is chosen by itself"
    assert out["chosen"] == ["Start", "I know where it is"]
    words, can, asked, focus = out["at_once"]
    assert "camera 192.0.2.40 One moment" in words and can == [] and focus == "name"
    assert asked == [["find/start", {"key": CAMERA}]] and "Which thing" not in words
    assert LISTENS in words and out["begun"][1] == ["Here it is", "Stop"]
    words, lit, attrs, said = out["warm"]
    assert "camera 192.0.2.40 heard just now Warm " in words and lit == 4 and said == ""
    assert "Getting warmer. Warmest 40 s ago." in words and "-61 dBm at the big antenna" in words
    assert "1 min ago -70 to -61 dBm now" in words and attrs["role"] == "status"
    assert "-61 dBm at the USB adapter, on 5 GHz." in out["five"]
    assert "-61 dBm in a search for networks, on 5 GHz." in out["look"]


@needs_node
def test_no_word_of_warmth_without_news(site):  # noqa: F811
    out = _browse("""
      const p = await open(page), look = () => [p.text(), p.lit()];
      out.before = look();
      await p.pulse(input.warm); await p.pass(2500); out.still = look();
      await p.pass(2000); out.lost = look();
      await p.pulse(input.warm); out.back = look();
      p.doc.hidden = true; p.doc.root.fire("visibilitychange"); await p.settle(); out.pocket = look();
      p.doc.hidden = false; p.doc.root.fire("visibilitychange"); await p.pass(400); await p.pulse(input.warm);
      p.doc.away = true; await p.pass(5000); p.doc.away = false; out.scrolled = look();
      await p.pulse(input.other); out.other = look();""",
                  _page(site, _search()), warm=WARM, other={**WARM, "id": 2})
    for name in ("before", "lost", "pocket", "scrolled", "other"):
        words, lit = out[name]
        assert "One moment" in words and _six(words) == [] and lit == 0, name
        assert "dBm" not in words and "heard just now" not in words, name
        assert ("No news from the box. Trying again." in words) is (name == "lost"), name
    for name in ("still", "back"):
        assert _six(out[name][0]) == ["Warm"] and out[name][1] == 4


MOMENTS = [
    (_pulse("Listening", None, "", "Walk slowly. Stand still now and then.", ago=None,
            series=[None] * 60), "Listening", "Walk slowly. Stand still now and then."),
    (_pulse("Not heard yet", None, "", "It may sleep, be far away, or use a cable, 5 GHz or "
            "another channel.", ago=None, series=[None] * 60), "Not heard yet", "It may sleep"),
    (_pulse("Cold", 1, "Getting colder", "Warmest 20 s ago"), "Cold",
     "Getting colder. Warmest 20 s ago."),
    (_pulse("Warm", 3, "About the same", ""), "Warm", "About the same."),
    (_pulse("Warm", 3, "About the same", "Warmest 20 s ago", still=True), "Warm",
     "About the same. Nothing changes. Are you carrying the box?"),
    (_pulse("Very hot", 5, "Look around here", "Also behind the wall.", "good"), "Very hot",
     "Look around here. Also behind the wall."),
    (_pulse("Quiet", None, "Not heard for 12 s", "Stand still and wait.", "trouble", ago=12.2),
     "Quiet", "Not heard for 12 s. Stand still and wait."),
    (_pulse("Heard", None, "Strength unknown", "Go to another spot.", "trouble"), "Heard",
     "Strength unknown. Go to another spot."),
    (_pulse("Unclear", None, "Two strengths", "Perhaps two devices.", "trouble"), "Unclear",
     "Two strengths. Perhaps two devices.")]


@needs_node
def test_every_moment_is_shown_as_it_is_told(site):  # noqa: F811
    out = _browse("""
      const p = await open(page); out.all = [];
      for (const m of input.moments) { await p.pulse(m); out.all.push([p.f("word").textContent, p.f("say").textContent, p.lit(), p.text(), p.f("curve").hidden, p.f("steps").classList.contains("top"), p.f("say").className]); }""",
                  _page(site, _search()), moments=[m[0] for m in MOMENTS])
    assert len(out["all"]) == len(MOMENTS)
    for (pulse, word, said), shown in zip(MOMENTS, out["all"]):
        is_word, is_said, lit, words, no_curve, top, css = shown
        assert is_word == word and is_said.startswith(said), word
        assert lit == (0 if pulse["step"] is None else pulse["step"] + 1)
        assert no_curve is (pulse["ago"] is None) and top is (word == "Very hot")
        assert ("dBm at" in words) is (pulse["step"] is not None)
        assert (pulse["mood"] or "fi-say") in css and "null" not in words


@needs_node
def test_the_curve_has_gaps_where_nothing_was_heard(site):  # noqa: F811
    series = [None] * 50 + [-95, -65, None, None, -50, None, -20, -200, -61, None]
    out = _browse("""
      const p = await open(page); await p.pulse(input.one);
      out.d = ["line", "dots", "area"].map(n => p.f(n).attrs.d).concat(p.f("range").textContent);
      await p.pulse(input.none); out.none = [p.f("line").attrs.d, p.f("dots").attrs.d, p.f("range").textContent];""",
                  _page(site, _search()), one={**WARM, "series": series},
                  none={**WARM, "series": [None] * 60})
    line, dots, area, text = out["d"]
    assert line == "M50,60L51,30M56,0L57,60L58,26" and dots == "M54,15L54,15"
    assert area.count("Z") == 3 and text == "-200 to -20 dBm"
    assert out["none"] == ["", "", "no strength measured"]


@needs_node
def test_stop_answers_at_once_and_is_not_explained_to_who_pressed_it(site):  # noqa: F811
    out = _browse("""
      const p = await open(page); await p.pulse(input.warm);
      await p.press("stop"); out.at_once = [p.text(), p.w.asked.slice(), p.on(), p.f("device").value];
      await p.view(input.search); out.late = p.text();
      await p.view(input.here); out.here = p.text(); await p.view(input.panel); out.panel = p.text();
      await p.view(input.search); out.anew = p.text();""",
                  _page(site, _search()), warm=WARM, search=_search(),
                  here=_ended("Stopped in the dashboard.", "dashboard"),
                  panel={**_view(), "ended": {
                      **_ended("Stopped on the front panel.", "panel")["ended"], "id": 2}})
    words, asked, focus, device = out["at_once"]
    assert "Which thing is that?" in words and _six(words.split("Which")[1]) == []
    assert asked == [["find/stop", {}]] and focus == "start" and device == CAMERA
    assert "One moment" not in out["late"], "an older view arrives after the answer"
    assert "Stopped" not in out["here"] and "camera Stopped on the front panel." in out["panel"]
    assert "One moment" in out["anew"], "after a restart the engine counts from 1 again"


@needs_node
def test_stopped_in_another_browser_is_told(site):  # noqa: F811
    out = _browse("""const p = await open(page); await p.view(input.ended); out.text = p.text();""",
                  _page(site, _search()), ended=_ended("Stopped in the dashboard.", "dashboard"))
    assert "camera Stopped in the dashboard." in out["text"]


@needs_node
def test_look_again_and_a_refusal(site):  # noqa: F811
    refused = "Not started: a scan is using the USB Wi-Fi adapter. Look again when it is over."
    out = _browse("""
      const p = await open(page); p.w.answers = [{ ok: false, words: input.refused }];
      await p.press("again"); out.no = [p.text(), p.said(), p.w.asked.slice(), p.can()];
      await p.press("again"); await p.pass(1000); out.yes = p.text();
      await p.pass(3000); out.never = p.text();
      await p.view(input.scan); out.scan = [p.text(), p.can()];""",
                  _page(site, _ended()), refused=refused,
                  scan=_ended("Stopped: a scan needs the USB Wi-Fi adapter. Look again when it is "
                              "over.", again=False, state="unavailable", why="A scan is using it."))
    words, said, asked, can = out["no"]
    assert said == refused and asked == [["find/start", {"key": CAMERA}]]
    assert "Stopped after 10 minutes." in words and can[:2] == ["Look again", "Here it is"]
    assert "One moment" in out["yes"] and "Stopped after 10 minutes." in out["never"]
    assert "a scan needs the USB Wi-Fi adapter" in out["scan"][0]
    assert out["scan"][1] == ["Here it is"]


@needs_node
def test_a_search_for_its_hotspot_is_repeated_as_one(site):  # noqa: F811
    view = _ended()
    view["ended"]["door"] = True
    out = _browse("""
      const p = await open(page); await p.press("again"); out.asked = p.w.asked.slice();
      await p.view(input.door); out.door = p.text();""", _page(site, view), door=_search(door=True))
    assert out["asked"] == [["find/start", {"key": CAMERA, "door": True}]]
    assert "camera its own hotspot" in out["door"] and "192.0.2.40" not in out["door"]


@needs_node
def test_here_it_is_writes_the_place_down(site):  # noqa: F811
    used = ["Room 2, behind the big shelf", "Kitchen"]
    out = _browse("""
      const p = await open(page, { slow: true }); await p.pulse(input.warm);
      await p.press("here"); out.form = [p.text(), p.can(), p.f("place").value, p.on()];
      out.chips = p.f("chips").children.map(e => e.textContent);
      await p.type("   "); out.blank = p.can().includes("Save");
      await p.press(p.f("chips").children[1]); out.chip = p.f("place").value;
      await p.type("Kitchen, in a cupboard "); await p.press("save");
      out.sent = [p.w.asked.slice(), p.can()];
      p.w.answer({ ok: false, words: "Not saved: the disk is full or takes no changes." }); await p.settle();
      out.failed = [p.said(), p.f("place").value, p.can().includes("Save")];
      await p.press("save"); p.w.answer({ ok: true, words: "", data: { place: "x" } }); await p.settle();
      out.saved = [p.said(), p.text()];""",
                  _page(site, _search(used=used)), warm=WARM)
    words, can, value, focus = out["form"]
    assert "Where is it?" in words and "Saving ends the search." in words and value == ""
    assert _six(words) == [] and focus == "place" and "Save" not in can and "Forget it" not in can
    assert out["chips"] == used + ["Living room", "Bedroom", "Bathroom", "Hallway", "Office",
                                   "Stairs"]
    assert out["blank"] is False and out["chip"] == "Kitchen"
    assert out["sent"] == [[["find/place", {"key": CAMERA, "text": "Kitchen, in a cupboard"}]], []]
    said, value, again = out["failed"]
    assert said.startswith("Not saved:") and value == "Kitchen, in a cupboard " and again
    said, words = out["saved"]
    assert said.startswith("Saved.") and "Which thing is that?" in words, "the search is over"


@needs_node
def test_a_place_is_changed_and_forgotten(site):  # noqa: F811
    rows = [_place(LAMP, "lamp", "Hallway, on the ceiling"), _place(NAS, "NAS", "Office", 40)]
    out = _browse("""
      const p = await open(page); await p.press(p.row(input.lamp));
      out.form = [p.f("place").value, p.can(), p.text(), p.f("place").selected, p.f("chips").children[0].textContent];
      p.f("form").fire("keydown", { key: "Escape" }); await p.settle();
      out.cancelled = [p.text(), p.on(), p.w.asked.length];
      await p.press(p.row(input.lamp)); await p.press("forget"); out.forgot = [p.w.asked.slice(), p.said(), p.on()];
      await p.view(input.after); out.after = p.text(); out.next = p.on();
      await p.choose(input.camera); await p.leave(); await p.press("know");
      out.know = [p.f("place").value, p.text()];""",
                  _page(site, _view(places=rows)), lamp=LAMP, camera=CAMERA,
                  after=_view(places=rows[1:]))
    value, can, words, selected, first = out["form"]
    assert value == first == "Hallway, on the ceiling" and selected and "Forget it" in can
    assert "Saving ends the search" not in words
    assert "Which thing" in out["cancelled"][0] and out["cancelled"][1:] == [LAMP, 0]
    assert out["forgot"] == [[["find/place", {"key": LAMP, "text": ""}]],
                             "The place is forgotten.", LAMP]
    assert out["next"] == "device", "its row is gone, but the keyboard is not lost"
    assert "lamp Hallway" not in out["after"] and "1 device has a place." in out["after"]
    assert out["know"][0] == "" and "camera" in out["know"][1]


@needs_node
def test_on_a_phone_the_keyboard_does_not_cover_the_ready_answers(site):  # noqa: F811
    out = _browse("""const p = await open(page, { phone: true }); await p.press("here"); out.on = p.on();""",
                  _page(site, _search()))
    assert out["on"] == "where"


@needs_node
def test_the_list_is_left_alone_while_somebody_chooses(site):  # noqa: F811
    more = [_device("00:00:5e:00:53:01", "a new one", "192.0.2.99")] + DEVICES
    out = _browse("""
      const p = await open(page), options = () => p.f("device").querySelectorAll("option");
      const first = options()[2]; await p.choose(input.lamp);
      await p.view(input.more); out.during = [options().length, options()[2] === first, p.f("device").value];
      await p.leave(); out.after = [options().length, p.f("device").value, p.can()];
      const kept = options()[3], row = p.row(input.nas);
      await p.view(input.same); out.same = [options()[3] === kept, p.row(input.nas) === row];
      await p.view(input.gone); out.gone = [p.f("device").value, p.can()];""",
                  _page(site, _view(places=[_place(NAS, "NAS", "Office")])), lamp=LAMP, nas=NAS,
                  more=_view(candidates=more, places=[_place(NAS, "NAS", "Office")]),
                  same=_view(candidates=more, places=[_place(NAS, "NAS", "Office")], note="Other."),
                  gone=_view(candidates=DEVICES[:1]))
    assert out["during"] == [5, True, LAMP]
    assert out["after"][:2] == [6, LAMP] and "Start" in out["after"][2]
    assert out["same"] == [True, True], "nothing is written anew when nothing has changed"
    assert out["gone"] == ["", []], "a device that is no longer there is not looked for"


@needs_node
def test_the_link_of_another_page_chooses_and_starts_nothing(site):  # noqa: F811
    out = _browse("""
      const go = async (key, v) => { const p = await open(page, { url: "/radio?find=" + encodeURIComponent(key) + "#radio-find" });
        if (v) await p.view(v); await p.pass(10); return [p.f("device").value, p.on(), p.w.asked.length, p.can(), p.f("idleNote").textContent]; };
      out.lamp = await go(input.lamp.toUpperCase()); out.unknown = await go("00:00:5e:00:53:99"); out.odd = await go("<b>");""",
                  _page(site, _view()), lamp=LAMP)
    assert out["lamp"][:4] == [LAMP, "start", 0, ["Start", "I know where it is"]]
    assert out["unknown"] == out["odd"] == ["", "body", 0, [], (
        "This device cannot be looked for: no scan has heard it on Wi-Fi.")]
    assert "cannot be looked for" not in out["lamp"][4]


@needs_node
def test_the_link_waits_for_the_list(site):  # noqa: F811
    out = _browse("""
      const p = await open(page, { url: "/radio?find=" + input.lamp }); await p.view(input.now); await p.pass(10);
      out.now = [p.f("device").value, p.on()];
      await p.choose(input.camera); await p.leave(); await p.view(input.later); out.later = p.f("device").value;""",
                  _page(site, _view(candidates=[], state="waiting", headline="Waiting")),
                  lamp=LAMP, camera=CAMERA, now=_view(), later=_view(note="Other."))
    assert out == {"now": [LAMP, "start"], "later": CAMERA}, "it chooses once"


@needs_node
def test_read_only_shows_everything_and_offers_nothing(site):  # noqa: F811
    rows = [_place(LAMP, "lamp", "Hallway")]
    out = _browse("""
      const p = await open(page, { url: "/radio?find=" + input.lamp }); await p.pass(10);
      out.idle = [p.can(), p.f("device").value]; await p.view(input.search); await p.pulse(input.warm);
      out.search = [p.can(), p.text()]; await p.view(input.ended); out.ended = p.can(); out.asked = p.w.asked.slice();""",
                  _page(site, _view(places=rows), readonly=True), lamp=LAMP, warm=WARM,
                  search=_search(places=rows), ended=_ended(places=rows))
    assert out["idle"] == [[], LAMP] and out["search"][0] == [] and out["ended"] == []
    assert _six(out["search"][1]) == ["Warm"] and "lamp Hallway" in out["search"][1]
    assert out["asked"] == []


@needs_node
def test_nothing_can_listen_but_a_place_can_be_written_down(site):  # noqa: F811
    out = _browse("""
      const p = await open(page); await p.choose(input.lamp); await p.leave(); out.can = p.can();
      await p.view(input.router); await p.choose(input.lamp); await p.leave(); out.router = p.can();""",
                  _page(site, _view(state="unavailable", why="A scan is using it.", note="")),
                  lamp=LAMP, router=_view(state="not_installed", source="link"))
    assert out == {"can": ["I know where it is"], "router": ["Start", "I know where it is"]}


@needs_node
def test_a_hostile_name_is_only_text_in_the_browser_too(site):  # noqa: F811
    bad = _view(candidates=[_device(CAMERA, EVIL, EVIL, what=EVIL)], used=[EVIL + "2"],
                places=[_place(CAMERA, EVIL, EVIL)], note=EVIL)
    search = _search(name=EVIL, ip=EVIL, note=EVIL)
    out = _browse("""
      const p = await open(page); await p.view(input.bad); await p.press(p.row(input.camera));
      out.form = p.text(); out.chips = p.f("chips").children.length; await p.press("cancel");
      out.link = p.f("list").querySelector("a").href;
      await p.view(input.search); await p.pulse(input.pulse); out.search = p.text();
      out.images = p.doc.querySelectorAll("img").length;""",
                  _page(site, _view()), bad=bad, search=search, camera=CAMERA,
                  pulse=_pulse(EVIL, 3, EVIL, EVIL))
    assert EVIL in out["form"] and out["chips"] == 8 and out["images"] == 0
    assert out["link"] == "/assets/00%3A00%3A5e%3A00%3A53%3A40"
    assert out["search"].count(EVIL) >= 5


@needs_node
def test_the_phone_stays_awake_only_during_a_search(site):  # noqa: F811
    out = _browse("""
      const p = await open(page), awake = async v => { await p.view(v); return p.w.awake; };
      out.all = [p.w.awake, await awake(input.search), await awake(Object.assign({}, input.search, { note: "Other." }))];
      p.doc.hidden = true; p.doc.root.fire("visibilitychange"); await p.settle(); out.all.push(p.w.awake);
      p.doc.hidden = false; p.doc.root.fire("visibilitychange"); await p.settle(); out.all.push(p.w.awake, await awake(input.idle));
      const q = await open(page, { nolock: true }); await q.view(input.search); out.without = q.text();""",
                  _page(site, _view()), search=_search(), idle=_view())
    assert out["all"] == [0, 1, 1, 0, 1, 0]
    assert "One moment" in out["without"], "over http there is no such thing"


@needs_node
def test_whoever_uses_the_keyboard_keeps_a_place(site):  # noqa: F811
    out = _browse("""
      const p = await open(page); await p.press("here"); await p.press("cancel"); out.on = [p.on()];
      p.f("stop").focus(); await p.view(input.ended); out.on.push(p.on());
      p.f("again").focus(); await p.view(input.idle); out.on.push(p.on());
      p.row(input.lamp).focus(); await p.view(input.changed); out.on.push(p.on());
      p.doc.body.focus(); p.doc.activeElement = p.doc.body; await p.view(input.search); out.on.push(p.on());""",
                  _page(site, _search()), ended=_ended(), lamp=LAMP, search=_search(),
                  idle=_view(places=[_place(LAMP, "lamp", "Hallway")]),
                  changed=_view(places=[_place(LAMP, "lamp", "Kitchen")]))
    assert out["on"] == ["name", "again", "start", LAMP, "body"], \
        "and somebody who is elsewhere on the page is not pulled here"


@needs_node
def test_the_page_empties_when_the_features_stop(site):  # noqa: F811
    out = _browse("""
      const p = await open(page); await p.pulse(input.warm);
      await p.send("live", { running: false, why: "The radio features are not running.", at: 0, board: {}, parts: {}, titles: {} });
      out.text = p.text();""", _page(site, _search()), warm=WARM)
    assert out["text"].startswith("Find it The radio features are not running.")
    assert _six(out["text"]) == [] and "camera" not in out["text"]
