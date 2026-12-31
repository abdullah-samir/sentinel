# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Radio guard" of the dashboard's page Radio: what the server draws for a reader
without JavaScript, and what ``guard.js`` makes of it later. The script runs in Node on the real
page, in a browser of about a hundred lines that refuses to take HTML from a script."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

import dashboard
from core.adapters import NO_EAR
from core.radio import guard_words as words
from core.radio.part_guard import GuardPart
from display.radio_guard import KINDS
from tests.dashboard.test_topology_map import _Tree, needs_node
from tests.radio.helpers import Lab, sim
from tests.radio.test_base_shown import _Running, site  # noqa: F401 - a fixture

STATIC = Path(dashboard.__file__).parent / "static" / "js" / "radio"
NOW, HOUR, DAY = 1_800_014_400.0, 3600, 86400          # Friday, 12:00 UTC
EVIL = "<img src=x onerror=alert(1)>\"'`"


# --------------------------------------------------------------------------- #
# invented views, in the shape of designs/guard.md 2.1
# --------------------------------------------------------------------------- #
def device(n: int, name: str = "Camera", now: bool = True, **more) -> dict:
    mac = f"00:00:5E:00:53:{n:02X}"
    return {"mac": mac, "key": mac.lower(), "name": name, "kind": "Camera", "ip": f"192.0.2.{n}",
            "maker": "Example", "known": True, "new": False, "joined": True, "near": "",
            "rssi": -60, "signal": "strong", "now": now, "first": None,
            "last": None if now else NOW - 3 * HOUR, **more}


def stranger(n: int = 0x99, ago: float = 3 * HOUR, **more) -> dict:
    return device(n, **{"name": "Example device", "kind": "", "ip": "", "known": False,
                        "new": True, "first": NOW - ago, **more})


def gap(ago: float, seconds=None, why: str = "silent") -> dict:
    return {"from": NOW - ago, "to": None if seconds is None else NOW - ago + seconds,
            "why": why, "words": words.gap(why)}


NOTHING = {"devices": [], "devices_now": None, "hidden_now": None, "neighbours_now": None}
FINE = {"attack": 0, "own": 3, "gone": 0, "unclear": 0, "last": None}


def view(state="ok", level="good", name="listening", values=None, **more) -> dict:
    return {"state": state, "level": level, "at": NOW,
            **words.state(name, **(values or {"devices": "3 devices"})),
            "on": True, "mode": "full", "since": NOW - 2 * HOUR, "by": "", "channel": 6,
            "own_channel": 6, "right_channel": True, "net": "Lab-WiFi", "heard_day": .99,
            "begun": NOW - 30 * DAY, "gaps": [gap(5 * HOUR, 120), gap(11 * HOUR, 430, "engine")],
            "learned_h": None, "devices": [device(0x40), device(0x50, "Laptop", now=False)],
            "devices_now": 3, "hidden_now": 2, "new_now": 0, "crowd": False,
            "neighbours_now": 40, "more": False, "frames_s": None, "alarms_day": FINE,
            "far": None, "not_heard": words.NOT_HEARD, **more}


def far(on=True, **more) -> dict:
    """The stick for 5 GHz, as ``guard_far.shown`` tells it."""
    return {"on": on, "state": "on" if on else "none", "channel": 36 if on else None,
            "said": "The stick for 5 GHz listens on channel 36." if on else NO_EAR["5"],
            "since": NOW - 2 * HOUR if on else None, "begun": NOW - 2 * DAY, "heard_day": .97,
            "gaps": [{**gap(9 * HOUR, 1800, "scan"), "words": words.gap("scan", "5")}],
            "learned_h": None, **more}


def deaf(name, level="warn", values=None, state="unavailable", **more) -> dict:
    return view(state, level, name, values or {"why": "The reason."}, **{**NOTHING, **more})


BASIC = {"mode": "basic", "frames_s": 69, "alarms_day": None}
VIEWS = {
    "fine": view(),
    "new": view("ok", "note", "new", {"new": "1 new device"}, new_now=1, devices_now=4,
                devices=[stranger(), device(0x40)]),
    "crowd": view("ok", "note", "crowd", crowd=True, new_now=5, more=True, devices_now=9, devices=[
        stranger(0x90 + i, HOUR * (i + 1), joined=None if i else True) for i in range(5)]),
    "nobody": view("ok", "note", "nobody", devices=[], devices_now=0, hidden_now=0,
                   neighbours_now=4),
    "nobody yet": view(name="nobody_yet", devices=[], devices_now=0, hidden_now=0,
                       neighbours_now=0, since=NOW - 50),
    "just started": view(heard_day=None, gaps=[]),    # what was before is not worked out yet
    "deaf for a minute": view("ok", "note", "nobody_yet", gaps=[gap(70, None, "nothing")],
                              **NOTHING),
    "learning": view("learning", "note", "learning", {"hours": 4}, learned_h=4, gaps=[],
                     begun=NOW - 4.2 * HOUR, heard_day=1.0, devices=[
                         stranger(new=False, first=None), device(0x40, kind="", ip="")]),
    "first minute": view("learning", "note", "learning", {"hours": 0}, learned_h=0, gaps=[],
                         begun=NOW - 40, since=NOW - 40, heard_day=None, devices=[],
                         devices_now=0, hidden_now=0, neighbours_now=0),
    "basic": deaf("basic", "note", {"why": words.NOT_INSTALLED}, "ok", **BASIC),
    "off": deaf("off", "none", state="off", on=False, mode="basic", by="panel",
                gaps=[gap(2 * HOUR, None, "off")]),
    "silent": deaf("silent", mode="basic", gaps=[gap(2 * HOUR)]),
    "starting": deaf("starting", "none", state="waiting", mode="basic", since=None,
                     alarms_day=None),
    "which": deaf("which", "note", state="waiting", net="", own_channel=None, right_channel=None,
                  since=None),
    "nothing": deaf("nothing", gaps=[gap(2 * HOUR, None, "nothing")]),
    "channel": deaf("channel", values={"own": 11, "channel": 6}, own_channel=11,
                    right_channel=False, gaps=[gap(2 * HOUR, None, "channel")]),
    "unheard": deaf("unheard", values={"channel": 6}, own_channel=None, right_channel=None),
    "never a board": deaf("no_board", mode="basic", since=None, begun=None, heard_day=None,
                          gaps=[], alarms_day=None),
    "error": {"state": "error", "level": "warn", "at": NOW, "headline": "Not working",
              "why": "Something went wrong here."},
}


VIEWS.update({
    "5 GHz too": view(far=far(), not_heard=words.not_heard(("2.4", "5")), devices=[
        device(0x40, band="5"), device(0x50, "Laptop", now=False, band="2.4")]),
    "5 GHz learns": view(level="note", why=words.STILL_LEARNS_5, far=far(
        learned_h=3, gaps=[], begun=NOW - 3 * HOUR, heard_day=1.0)),
    "5 GHz gone": view(level="note", why=words.MISSED_5.format(why=NO_EAR["5"]), far=far(
        False, gaps=[{**gap(3 * HOUR, None), "words": words.gap("no_stick", "5")}])),
    "only 5 GHz": view(level="note", why=words.ONLY_5.format(why="The reason."), begun=None,
                       heard_day=None, gaps=[], channel=None, alarms_day=None, far=far(),
                       not_heard=words.not_heard(("5",))),
    "board gone, 5 GHz not": deaf("no_board", far=far(), channel=None),
})


def _known(*views: dict) -> list:
    """As if a scan had every device of these views in the address book."""
    return [{"key": d["key"]} for v in views for d in v.get("devices") or []]


class _Engine(_Running):
    """An engine that shows one view of the guard, at noon."""
    beat, pulses = 0, {}

    def __init__(self, v: dict, *others: str, **board) -> None:
        plain = {"state": "ok", "why": "", "headline": "-", "level": "good", "at": NOW}
        super().__init__({"guard": v, **{k: plain for k in others}})
        if "find" in others:
            self.parts_["find"] = {**plain, "candidates": _known(v)}
        self.board = {"open": True, "talking": True, "channel": 6, "fault": "", **board}

    def live(self) -> dict:
        return {**super().live(), "at": NOW, "board": self.board}


def page(site, v: dict, *others: str, **board) -> _Tree:  # noqa: F811
    site.app.state.radio = _Engine(v, *others, **board)
    return _Tree(site.get("/radio").text)


def section(tree: _Tree) -> list:
    return next(t for t in tree.all("section") if t[1].get("id") == "radio-guard")


def shown(node) -> str:
    """The words that can be read, as one line: nothing hidden, no templates. An opened and a
    closed row count alike."""
    def walk(n) -> str:
        if isinstance(n, str):
            return n
        if "hidden" in n[1] or n[0] in ("template", "script", "datalist"):
            return " "
        return "".join(map(walk, n[2])) + ("" if n[0] in ("i", "path", "rect") else " ")
    return re.sub(r" ([.,])", r"\1", " ".join(walk(node).split()))


def drawn(site, v: dict, *others: str, **board) -> str:  # noqa: F811
    return shown(section(page(site, v, *others, **board)))


def by(node, attribute: str) -> list:
    return next(t for t in _Tree.all(_Tree(""), node=node) if attribute in t[1])


def every(node, tag: str) -> list:
    return _Tree.all(_Tree(""), tag, node)


def links(node) -> list:
    return [t[1]["href"] for t in every(node, "a") if "href" in t[1]]


# --------------------------------------------------------------------------- #
# without JavaScript
# --------------------------------------------------------------------------- #
SAYS = {
    "fine": ("Listening for 2 h", "To Lab-WiFi on channel 6, with the big antenna",
             "listened 99%", "New devices none heard", "Heard now at least 3 devices",
             "Camera Camera, 192.0.2.64 strong", "2 more hide their address", "Quiet now",
             "Laptop Camera, 192.0.2.80 3 h ago", "Alarms none heard", "Gaps 2, 9 min in all",
             "5 h ago 2 min The board was silent", "Not heard: 5 GHz", "about 40 addresses"),
    "new": ("New: Example device It uses your Wi-Fi. First heard 3 h ago, last heard just now, "
            "signal strong. 00:00:5E:00:53:99", "Change it at the router",
            "new, first heard 3 h ago"),
    "crowd": ("Many new at once not all are listed", "2 more new devices", "Whether it got in is not "
              "known.", "The list is not complete"),
    "nobody": ("No device of your Wi-Fi was heard", "Heard now no device heard",
               "Nothing heard so far.", "Neighbours: 4 addresses, only counted."),
    "nobody yet": ("Listening for 50 s", "Heard now no device heard",
                   "Nothing yet. The first list comes within a minute."),
    "just started": ("Listening for 2 h", "Heard now at least 3 devices"),
    "deaf for a minute": ("Listening", "Gaps 1, 70 s in all", "ongoing The board heard hardly any Wi-Fi"),
    "learning": ("Learning 4 of 24 hours done", "listened 4 of 24 hours", "Gaps none",
                 "Example device in no scan yet, 00:00:5E:00:53:99 strong Camera Example strong"),
    "first minute": ("Learning 0 of 24 hours done",
                     "Nothing yet. The first list comes within a minute.",
                     "Neighbours: none heard."),
    "basic": ("Listening for attacks only", words.NOT_INSTALLED, "Works already: attack reports",
              "Alarms not judged", "Hears now 69 Wi-Fi messages a second"),
    "off": ("Switched off for 2 h, on the panel", "New devices and attacks go unnoticed.",
            "Gaps 1, 2 h in all", "ongoing The radio guard was switched off."),
    "silent": ("Board silent for 2 h", "The reason.", "listened 99%", "Gaps 1, 2 h in all"),
    "starting": ("Starting", "The guard or its board has just started.", "Alarms not judged"),
    "which": ("Which Wi-Fi?", "Connect the Pi to it once."),
    "nothing": ("Hears nothing for 2 h", "Is its antenna plugged in?"),
    "channel": ("Wrong channel for 2 h", "Your Wi-Fi is on channel 11, the board listens on "
                "channel 6."),
    "unheard": ("Not heard for 2 h", "your Wi-Fi is not there now."),
    "never a board": ("No board", "The reason."),
    "error": ("Not working", "Something went wrong here."),
    "5 GHz too": ("on channel 6, with the big antenna of the sensor board, and on channel 36 "
                  "with the stick for 5 GHz.", "Last 24 hours on 2.4 GHz listened 99%",
                  "Last 24 hours on 5 GHz listened 97%", "192.0.2.64 strong, 5 GHz",
                  "On 5 GHz listening", "Gaps on 5 GHz 1, 30 min in all",
                  "A scan used the stick.", "Not heard: other channels, cables"),
    "5 GHz learns": ("On 5 GHz it still learns", "On 5 GHz 3 of 24 hours learned",
                     "New devices none heard"),
    "5 GHz gone": ("5 GHz is not heard any more. No ear for 5 GHz.", "Gaps on 5 GHz 1, 3 h in all",
                   "ongoing The stick for 5 GHz was not plugged in."),
    "only 5 GHz": ("The reason. So only 5 GHz is heard.", "on channel 36, with the stick for "
                   "5 GHz.", "Last 24 hours on 5 GHz listened 97%", "Not heard: 2.4 GHz, other"),
    "board gone, 5 GHz not": ("No board", "Last 24 hours on 5 GHz", "Gaps on 5 GHz"),
}


@pytest.mark.parametrize("name", VIEWS)
def test_every_state_is_told_without_javascript(site, name):  # noqa: F811
    text = drawn(site, VIEWS[name])
    assert [s for s in SAYS[name] if s not in text] == [], text
    assert "None" not in text and "Undefined" not in text
    assert "Turn o" not in text and "Do you know it?" not in text, "a button that does nothing"


@pytest.mark.parametrize("name", ["basic", "off", "silent", "starting", "which", "nothing",
                                  "channel", "unheard", "never a board", "error",
                                  "deaf for a minute"])
def test_what_it_cannot_know_it_does_not_claim(site, name):  # noqa: F811
    text = drawn(site, VIEWS[name])
    for claim in ("New devices none", "Heard now", "no device heard", "Neighbours"):
        assert claim not in text


def test_nothing_is_said_about_alarms_when_nobody_listens(site):  # noqa: F811
    assert "Alarms" not in drawn(site, VIEWS["off"])
    assert "Alarms" not in drawn(site, VIEWS["silent"], open=False)
    assert "Alarms" in drawn(site, VIEWS["silent"])
    learning = drawn(site, VIEWS["learning"])
    assert "New devices none" not in learning, "it reports none yet, which is not the same"


@pytest.mark.parametrize("name", ["just started", "first minute", "starting", "which", "off",
                                  "never a board"])
def test_no_share_of_the_day_before_it_is_known(site, name):  # noqa: F811
    text = drawn(site, VIEWS[name])
    assert "Last 24 hours" not in text and "Gaps none" not in text


def test_an_attack_stands_first_and_in_the_colour_of_danger(site):  # noqa: F811
    v = view(alarms_day={**FINE, "attack": 1, "unclear": 2, "last": NOW - 2 * HOUR})
    text = drawn(site, v)
    assert "Alarms 1 attack, last 2 h ago" in text and text.count("Alarms") == 1
    assert text.index("Alarms") < text.index("Heard now")
    assert "2 unclear" in drawn(site, view(alarms_day={**FINE, "unclear": 2}))
    unplugged = {**VIEWS["silent"], "alarms_day": v["alarms_day"]}
    assert "Alarms 1 attack" in drawn(site, unplugged, open=False), "a pulled cable hides nothing"


def test_the_strip_has_a_hole_for_every_gap_of_the_last_24_hours(site):  # noqa: F811
    gaps = [gap(600), gap(5 * HOUR, 60), gap(24.5 * HOUR, HOUR), gap(3 * DAY, HOUR)]
    tree = section(page(site, view(gaps=gaps)))
    assert by(tree, "data-holes")[1]["d"] == "M1430 0h10v16h-10zM1140 0h1v16h-1zM0 0h30v16h-30z"
    assert "Gaps 4, 2 h 11 min in all" in shown(tree)
    begun = section(page(site, VIEWS["learning"]))
    assert by(begun, "data-heard")[1]["x"] == str(1440 - 252), "grey before it began to listen"
    assert by(begun, "data-heard")[1]["width"] == "252"
    svg = next(t for t in every(begun, "svg") if t[1].get("role") == "img")
    assert svg[1]["aria-label"] == "Last 24 hours: listened 4 of 24 hours"


SHARES = [(1.0, 30 * DAY, "100%"), (.99, 30 * DAY, "99%"), (.9, 30 * DAY, "90%"),
          (.57, 30 * DAY, "13 of 24 hours"), (.02, 30 * DAY, "less than 1 hour"),
          (1.0, 13 * HOUR, "13 of 24 hours"),
          (1.0, 23.9 * HOUR, "99%")]


@pytest.mark.parametrize("heard, begun, expected", SHARES)
def test_a_short_day_is_told_in_hours(site, heard, begun, expected):  # noqa: F811
    text = drawn(site, view(heard_day=heard, begun=NOW - begun))
    assert f"listened {expected} " in text


@pytest.mark.parametrize("seconds", [5, 59, 60, 3599, 3600, 5000, 47 * HOUR, 2 * DAY, 200_000])
def test_lengths_are_worded_as_everywhere_else(site, seconds):  # noqa: F811
    v = view(gaps=[gap(6 * DAY, seconds)])
    said = f"Gaps 1, {words.length(seconds)} in all"
    assert said in drawn(site, v)


def test_names_from_the_air_are_only_words(site):  # noqa: F811
    bad = {"name": EVIL, "kind": EVIL, "ip": EVIL, "maker": EVIL, "near": EVIL, "signal": EVIL,
           "key": '"><script>x</script>'}
    v = view(net=EVIL, devices=[stranger(**bad), device(0x40, **bad), stranger(0x98, mac=EVIL)],
             gaps=[{**gap(600), "words": EVIL}])
    site.app.state.radio = _Engine(v, "find")
    html = site.get("/radio").text
    assert "<img" not in html and "<script>x" not in html
    assert drawn(site, v, "find").count("<img src=x") >= 8
    href = links(section(_Tree(html)))
    assert len(href) > 4 and not [h for h in href if re.search(r"[\"'<>]", h)]


def test_links_only_to_what_is_there(site):  # noqa: F811
    v = VIEWS["new"]
    alone, all_ = section(page(site, v)), section(page(site, v, "find", "proof", "ears"))
    assert "Find it" not in shown(alone) and "Ear check" not in shown(alone)
    assert "Find it" in shown(all_) and "How well it hears: Ear check" in shown(all_)
    assert "/radio?find=00%3A00%3A5e%3A00%3A53%3A99#radio-find" in links(all_)
    assert "#radio-proof" in links(all_) and "#radio-proof" not in links(alone)
    assert "/assets/00%3A00%3A5e%3A00%3A53%3A40" in links(alone)
    assert not [h for h in links(alone) if "assets" in h and "99" in h], "in no scan yet"


def test_a_device_that_no_scan_has_found_has_no_way_to_find_it(site):  # noqa: F811
    site.app.state.radio = engine = _Engine(VIEWS["new"], "find")
    engine.parts_["find"]["candidates"] = [{"key": "00:00:5e:00:53:01"}, {"key": None}]
    text = shown(section(_Tree(site.get("/radio").text)))
    assert "Find it" not in text and "See what it is: Quick look" in text


def test_a_read_only_page_offers_nothing_to_press(site):  # noqa: F811
    site.app.state.dash_config.readonly = True
    tree = section(page(site, VIEWS["crowd"], "find"))
    assert every(tree, "button") == every(tree, "input") == []
    text = shown(tree)
    assert "Read-only mode: nothing can be changed here." in text and "New: " in text
    assert "Find it" not in text and "Quick look" not in text


def test_the_suggested_names_are_those_of_the_panel(site):  # noqa: F811
    words_ = next(t for t in every(section(page(site, VIEWS["new"])), "datalist"))
    assert tuple(o[1]["value"] for o in every(words_, "option")) == KINDS


def test_the_view_of_the_real_guard_fits(site, tmp_path):  # noqa: F811
    lab = Lab(tmp_path / "lab", GuardPart, addition=True)
    lab.run(HOUR + 60, step=5)
    site.app.state.radio = engine = _Engine({})
    engine.live = lab.engine.live
    text = shown(section(_Tree(site.get("/radio").text)))
    assert "Learning" in text and "Lab-WiFi" in text and "listened" in text
    assert "lamp" in text and sim.NEIGHBOUR_NAME not in text and "None" not in text


# --------------------------------------------------------------------------- #
# with JavaScript
# --------------------------------------------------------------------------- #
_BROWSER_JS = r"""
const vm = require("vm"), input = JSON.parse(require("fs").readFileSync(0, "utf8"));
let changes = 0;
function one(part) {
  const m = /^([a-z]*)((?:\.[\w-]+)*)((?:\[[^\]]+\])*)$/.exec(part);
  if (!m) throw new Error("selector not known here: " + part);
  const classes = m[2].split(".").slice(1);
  const attrs = (m[3].match(/[\w-]+(="[^"]*")?(?=\])/g) || []).map(a => a.split("=")).map(([k, v]) => [k, v && JSON.parse(v)]);
  return e => (!m[1] || e.tag === m[1]) && attrs.every(([k, v]) => k in e.attrs && (v === undefined || e.attrs[k] === v)) &&
    classes.every(c => (e.attrs.class || "").split(" ").includes(c));
}
const selectors = {};                                                               // read once: there are thousands of questions
function matches(e, selector) {
  const parts = selectors[selector] = selectors[selector] || selector.split(" ").map(one);
  let n = parts.length - 1;
  if (!parts[n](e)) return false;
  for (let up = e.parentNode; n; up = up.parentNode) { if (!up) return false; if (parts[n - 1](up)) n--; }
  return true;
}
class Node {
  constructor(tag, attrs) { this.tag = tag; this.attrs = attrs || {}; this.kids = []; this.parentNode = null; this.heard = {}; this.value = ""; }
  get children() { return this.kids.filter(k => k.tag !== "#text"); }
  get firstChild() { return this.kids[0] || null; }
  get firstElementChild() { return this.children[0] || null; }
  get nextElementSibling() { const all = this.parentNode.children; return all[all.indexOf(this) + 1] || null; }
  get textContent() { return this.tag === "#text" ? this.text : this.kids.map(k => k.textContent).join(""); }
  set textContent(t) { changes++; this.kids.forEach(k => { k.parentNode = null; }); this.kids = []; if (String(t)) grow(String(t), this); }
  set innerHTML(v) { throw new Error("HTML written: " + v); }
  insertAdjacentHTML(at, v) { throw new Error("HTML written: " + v); }
  get hidden() { return "hidden" in this.attrs; }
  set hidden(on) {
    if (!on === !this.hidden) return;
    changes++;
    if (!on) return void delete this.attrs.hidden;
    this.attrs.hidden = "";
    if (this.contains(document.activeElement)) document.activeElement = null;       // as in a real browser
  }
  get disabled() { return "disabled" in this.attrs; }
  set disabled(on) { if (on) { this.attrs.disabled = ""; if (document.activeElement === this) document.activeElement = null; } else delete this.attrs.disabled; }
  get className() { return this.attrs.class || ""; }
  set className(v) { this.attrs.class = v; }
  get dataset() { return Object.fromEntries(Object.entries(this.attrs).filter(([k]) => k.startsWith("data-")).map(([k, v]) => [k.slice(5), v])); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  hasAttribute(k) { return k in this.attrs; }
  setAttribute(k, v) { changes++; this.attrs[k] = String(v); }
  removeAttribute(k) { if (k in this.attrs) { changes++; delete this.attrs[k]; } }
  removeChild(e) { changes++; if (e.contains(document.activeElement)) document.activeElement = null; this.kids.splice(this.kids.indexOf(e), 1); e.parentNode = null; return e; }
  insertBefore(e, before) { changes++; if (e.parentNode) e.parentNode.removeChild(e); this.kids.splice(before ? this.kids.indexOf(before) : this.kids.length, 0, e); e.parentNode = this; return e; }
  appendChild(e) { return this.insertBefore(e, null); }
  cloneNode() { const e = new Node(this.tag, { ...this.attrs }); if (this.tag === "#text") e.text = this.text; this.kids.forEach(k => e.appendChild(k.cloneNode())); return e; }
  contains(e) { for (; e; e = e.parentNode) if (e === this) return true; return false; }
  closest(s) { for (let e = this; e && e.tag !== "#document"; e = e.parentNode) if (matches(e, s)) return e; return null; }
  first(fits) { for (const k of this.kids) { if (k.tag === "#text") continue; const e = fits(k) ? k : k.first(fits); if (e) return e; } return null; }
  querySelector(s) { return this.first(e => matches(e, s)); }
  querySelectorAll(s) { const found = []; this.first(e => { if (matches(e, s)) found.push(e); }); return found; }
  getBoundingClientRect() { return { top: 0, bottom: 100 }; }
  addEventListener(name, act) { (this.heard[name] = this.heard[name] || []).push(act); }
  focus() { for (let e = this; e; e = e.parentNode) if (e.hidden || e.disabled) return; document.activeElement = this; }
  fire(type, more) {
    if (this.disabled) return;
    const e = { type, target: this, preventDefault() { e.stopped = true; }, ...more };
    for (let at = this; at; at = at.parentNode) (at.heard[type] || []).forEach(act => act(e));
    return e;
  }
  get visible() { for (let e = this; e; e = e.parentNode) if (e.hidden) return false; return true; }
}
function grow(t, parent) {
  let e;
  if (typeof t === "string") { e = new Node("#text"); e.text = t; }
  else {
    e = new Node(t[0], { ...t[1] });
    const inside = t[0] === "template" ? (e.content = new Node("#fragment")) : e;      // nobody finds what is in there
    t[2].forEach(k => grow(k, inside));
  }
  e.parentNode = parent; parent.kids.push(e);
  return e;
}
const document = new Node("#document");
Object.assign(document, { hidden: false, activeElement: null, createElement: t => new Node(t),
  getElementById: id => document.first(e => e.attrs.id === id) });
input.page.forEach(t => grow(t, document));
const streams = [], posts = [], timers = [];
let answer = { ok: true, words: "Done.", data: {} };
const world = { document, console, AbortController, URLSearchParams, Date, location: {}, setTimeout: () => 0, clearTimeout() {},
  setInterval: (act, every) => timers.push([act, every]), addEventListener() {}, innerHeight: 900,
  EventSource: class { constructor(url) { this.on = {}; streams.push(this); } addEventListener(n, act) { this.on[n] = act; } close() {} },
  fetch: (url, how) => { posts.push([url, JSON.parse(how.body.get("args"))]); return Promise.resolve({ status: 200, json: () => Promise.resolve(answer) }); } };
world.window = world;
vm.createContext(world);
input.scripts.forEach(s => vm.runInContext(s, world));

const guard = document.getElementById("radio-guard"), $ = s => guard.querySelector(s), all = s => guard.querySelectorAll(s);
const live = v => ({ ...input.live, parts: { ...input.live.parts, guard: v } });
const news = v => streams[streams.length - 1].on.live({ data: JSON.stringify(v.running === false ? v : live(v)) });
const done = async () => { for (let i = 0; i < 20; i++) await null; };
const words = e => { const walk = n => n.tag === "#text" ? n.text : n.hidden || ["template", "script", "datalist"].includes(n.tag) ? " " :
  n.kids.map(walk).join("") + (["i", "path", "rect"].includes(n.tag) ? "" : " "); return walk(e || guard).split(/\s+/).filter(Boolean).join(" ").replace(/ ([.,])/g, "$1"); };
const press = async s => { const b = typeof s === "string" ? $(s) : s; if (!b.visible) throw new Error("cannot be seen: " + s); b.focus(); b.fire("click"); await done(); };
const cards = () => all(".rg-new").map(c => c.attrs["data-key"].slice(-2));
const views = input.views, out = {};
"""


def browse(site, v: dict, steps: str, *others: str, views=(), **board) -> dict:  # noqa: F811
    """Opens the page and runs ``steps``: ``news(view)`` brings news from the box, ``out`` comes
    back to the test."""
    tree = page(site, v, *others, **board)
    if "find" in others:
        site.app.state.radio.parts_["find"]["candidates"] = _known(v, *views)
    data = {"page": tree.root[2], "live": {"running": True, "why": "", **site.app.state.radio.live()},
            "views": list(views), "scripts": [(STATIC / f).read_text(encoding="utf-8")
                                              for f in ("core.js", "guard.js")]}
    # The clock of this browser is wrong by some years: only the box's counts.
    js = _BROWSER_JS + "(async () => {" + steps + "\nconsole.log(JSON.stringify(out)); })()" \
        ".catch(e => { console.error(e); process.exit(1); });"
    ran = subprocess.run(["node", "-e", js], input=json.dumps(data), capture_output=True, text=True,
                         timeout=300, check=False, env={"PATH": "/usr/bin:/bin:/usr/local/bin",
                                                       "TZ": "UTC", "LC_ALL": "en_GB.UTF-8"})
    assert ran.returncode == 0 and not ran.stderr, ran.stderr[-3000:]
    return json.loads(ran.stdout)


def _timeless(text: str) -> str:
    """Without what only one of the two can say: ages here, times of day there."""
    length = r"(?:\d+ (?:s|min|h|days)(?: \d+ (?:min|h))?)"
    clock = r"(?:today )?(?:\d+ [A-Z][a-z]+ )?\d\d:\d\d"
    text = re.sub(r"new, first heard " + length + " ago|new since " + clock, "NEW", text)
    text = re.sub(r"(for " + length + r"|since " + clock + r")(?=,| )", "SINCE", text)
    return re.sub(length + " ago|(?:at )?" + clock, "THEN", text)


def _buttonless(text: str) -> str:
    for words_ in (r"Do you know it\? I know it", r"\bTurn on\b", r"\bTurn off( Start over)?$"):
        text = re.sub(words_, "", text)
    return " ".join(text.split())


@needs_node
@pytest.mark.parametrize("name", VIEWS)
def test_the_script_says_the_same_as_the_server(site, name):  # noqa: F811
    v = VIEWS[name]
    server = drawn(site, v)
    out = browse(site, v, "out.text = words(); out.d = $('[data-holes]').attrs.d;"
                 "out.x = $('[data-heard]').attrs.x; out.sign = $('[data-state]').attrs['data-sign'];")
    assert _timeless(_buttonless(out["text"])) == _timeless(server)
    tree = section(page(site, v))
    if v.get("begun") and v["on"]:
        assert out["d"] == by(tree, "data-holes")[1]["d"]
        assert out["x"] == by(tree, "data-heard")[1]["x"]
    assert out["sign"] == by(tree, "data-sign")[1]["data-sign"]


@needs_node
def test_from_any_state_to_any_other(site):  # noqa: F811
    """What a state leaves behind must not be seen in the next one."""
    n, walk = len(VIEWS), []                          # one walk in which each follows each once
    for a in range(n):
        walk += [a, *(i for b in range(a + 1, n) for i in (a, b))]
    assert len(set(zip(walk, walk[1:] + walk[:1]))) == len(walk) == n * n
    out = browse(site, VIEWS["fine"], f"""
      out.after = {walk}.map(i => {{ news(views[i]); return words(); }});
    """, views=VIEWS.values())
    for i, name in enumerate(VIEWS):
        came = {text for j, text in zip(walk, out["after"]) if i == j}
        assert len(came) == 1, (name, came)


@needs_node
def test_times_of_day_are_those_of_the_reader(site):  # noqa: F811
    v = view("ok", "note", "new", {"new": "1 new device"}, new_now=1, devices=[stranger()],
             alarms_day={**FINE, "attack": 2, "last": NOW - HOUR}, gaps=[gap(20 * HOUR, 300)])
    text = browse(site, v, "out.text = words();")["text"]
    for part in ("Listening since 10:00", "First heard today 09:00, last heard just now",
                 "2 attacks, last at 11:00", "14 Jan 16:00 5 min", "new since 09:00",
                 "12:00 18:00 00:00 06:00 now"):
        assert part in text, text


@needs_node
def test_news_without_a_change_touches_nothing(site):  # noqa: F811
    out = browse(site, VIEWS["crowd"], """
      news(views[0]); changes = 0;
      news({ ...views[0], at: views[0].at + 9 }); timers.forEach(t => t[1] === 30000 && t[0]());
      out.changes = changes; out.timers = timers.map(t => t[1]);
    """, views=[VIEWS["crowd"]])
    assert out["changes"] == 0 and 30000 in out["timers"], "a page that flickers"


@needs_node
def test_an_opened_row_stays_open_and_every_line_the_same_element(site):  # noqa: F811
    fewer = view(devices=[device(0x40, "Door camera")], devices_now=1, hidden_now=0)
    more = view(devices=[device(0x41, "Bell"), device(0x40, "Door camera")], devices_now=2)
    out = browse(site, VIEWS["fine"], """
      const row = $('[data-row="heard"]'), li = $("[data-here] li"); row.attrs.open = "";
      news(views[0]); news(views[1]);
      out.open = "open" in row.attrs && row === $('[data-row="heard"]');
      out.same = all("[data-here] li")[1] === li; out.text = words(row);
    """, views=[fewer, more])
    assert out["open"] and out["same"]
    assert "Bell" in out["text"] and "Door camera" in out["text"] and "Laptop" not in out["text"]


@needs_node
def test_a_field_somebody_writes_in_is_left_alone(site):  # noqa: F811
    one, newer = stranger(), stranger(0x98, HOUR)
    v, more = view(devices=[one], new_now=1), view(devices=[newer, one], new_now=2)
    out = browse(site, v, """
      const card = $(".rg-new"), field = card.querySelector("input");
      field.focus(); field.value = "hall la";
      const still = () => [card.parentNode !== null && $('[data-key="00:00:5E:00:53:99"]') === card,
                           field.value, document.activeElement === field, card.visible];
      news(views[0]); out.more = still(); out.order = cards();
      news({ running: false, why: "The radio features are not running.", at: 0, board: {}, parts: {}, titles: {} });
      out.down = $("[data-news]").hidden; out.word = words($("[data-state]")); news(views[0]); out.up = still();
      news(views[1]); out.gone = still(); out.text = words(card); out.button = card.querySelector("button").disabled;
      news(views[0]); out.back = still(); out.again = [words(card), card.querySelector("button").disabled];
      field.value = ""; document.activeElement = null; news(views[1]); out.left = cards();
    """, views=[more, view(devices=[], new_now=0)])
    assert out["more"] == [True, "hall la", True, True]
    assert out["up"] == out["back"] == out["gone"] == [True, "hall la", False, True]
    assert out["order"] == ["98", "99"], "the latest first"
    assert out["down"] and out["word"] == "Not running"
    assert out["button"], "there is nothing to answer any more"
    assert "It is not in the list any more." in out["text"]
    assert "It uses your Wi-Fi." in out["again"][0] and out["again"][1] is False
    assert out["left"] == []


@needs_node
def test_cards_never_change_their_place(site):  # noqa: F811
    old = [stranger(0x90 + i, HOUR * (i + 2)) for i in range(5)]
    out = browse(site, view(devices=old, new_now=5), """
      out.first = [cards(), all("[data-cards-more] .rg-new").length, $("[data-fold-count]").textContent];
      news(views[0]); out.later = [cards(), all("[data-cards-more] .rg-new").length];
      news(views[1]); out.end = [cards(), $("[data-fold-count]").textContent, $("[data-fold]").hidden];
      news(views[2]); out.none = [cards(), $("[data-news]").hidden];
    """, views=[view(devices=[stranger(0x99, HOUR), *old], new_now=6),
                view(devices=old[4:], new_now=1), view()])
    assert out["first"] == [["90", "91", "92", "93", "94"], 2, "2 more new devices"]
    assert out["later"] == [["99", "90", "91", "92", "93", "94"], 2]
    assert out["end"] == [["94"], "1 new device", False] and out["none"] == [[], True]


@needs_node
def test_i_know_it(site):  # noqa: F811
    out = browse(site, VIEWS["new"], """
      const card = $(".rg-new"), form = card.querySelector("form"), field = form.querySelector("input");
      out.seen = form.visible; field.value = "  hall lamp "; field.focus();
      answer = { ok: false, words: "That could not be saved. The disk may be full.", data: {} };
      out.kept = form.fire("submit").stopped; form.fire("submit"); await done();
      out.refused = [field.value, form.querySelector("button").disabled, document.activeElement === field,
                     document.getElementById("radio-said").textContent, posts.length];
      answer = { ok: true, words: 'Its name is "hall lamp" from now on.', data: {} };
      form.fire("submit"); await done(); out.said = document.getElementById("radio-said").textContent;
      out.posts = posts; out.focus = document.activeElement === $("[data-state]");
      news(views[0]); out.cards = cards();
    """, views=[view()])
    assert out["seen"] and out["kept"], "the browser must not send the form itself"
    assert out["refused"] == ["  hall lamp ", False, True,
                              "That could not be saved. The disk may be full.", 1]
    assert out["posts"] == 2 * [["/api/radio/guard/know",
                                 {"mac": "00:00:5E:00:53:99", "name": "hall lamp"}]]
    assert out["said"] == 'Its name is "hall lamp" from now on.' and out["focus"]
    assert out["cards"] == []


@needs_node
def test_turning_off_asks_first(site):  # noqa: F811
    out = browse(site, VIEWS["fine"], """
      const ask = $('[data-question="off"]'), here = e => document.activeElement === e;
      out.closed = ask.hidden; await press('[data-ask="off"]');
      out.open = [ask.visible, here(ask.querySelector("[data-no]")), $("[data-acts]").hidden, posts.length];
      ask.fire("keydown", { key: "Escape" }); out.escape = [ask.hidden, here($('[data-ask="off"]')), posts.length];
      await press('[data-ask="off"]'); await press(ask.querySelector("[data-no]")); out.no = [ask.hidden, posts.length];
      await press('[data-ask="off"]'); await press(ask.querySelector('[data-do="off"]'));
      out.yes = [ask.hidden, $("[data-acts]").hidden, $("[data-start]").hidden, here($("[data-state]"))];
      news(views[0]); await press('[data-do="on"]'); out.on = $("[data-start]").hidden; news(views[1]);
      await press('[data-ask="forget"]'); await press('[data-question="forget"] [data-do="forget"]');
      out.end = $("[data-acts]").visible; out.posts = posts.map(p => p[0].split("/").pop());
    """, views=[VIEWS["off"], VIEWS["fine"]])
    assert out["closed"] and out["open"] == [True, True, True, 0]
    assert out["escape"] == [True, True, 0] and out["no"] == [True, 0]
    assert out["yes"] == [True, True, False, True] and out["on"] and out["end"]
    assert out["posts"] == ["off", "on", "forget"]


@needs_node
def test_a_refused_button_can_be_pressed_again(site):  # noqa: F811
    out = browse(site, VIEWS["off"], """
      answer = { ok: false, words: "That could not be saved. The disk may be full.", data: {} };
      await press('[data-do="on"]'); const b = $('[data-do="on"]');
      out.after = [b.visible, b.disabled, document.activeElement === b];
    """)
    assert out["after"] == [True, False, True]


@needs_node
def test_only_the_buttons_that_can_do_something(site):  # noqa: F811
    look = """for (const s of ["again", "on"]) out[s] = $('[data-do="' + s + '"]').visible;
              for (const s of ["off", "forget"]) out[s] = $('[data-ask="' + s + '"]').visible;
              if (out.again) { await press('[data-do="again"]'); out.verb = posts[0][0]; }"""
    def can(name, **board):
        return browse(site, VIEWS[name], look, **board)
    assert can("fine") == {"again": False, "on": False, "off": True, "forget": True}
    assert can("basic") == {"again": False, "on": False, "off": True, "forget": False}
    assert can("off") == {"again": False, "on": True, "off": False, "forget": False}
    assert can("error") == {"again": False, "on": False, "off": False, "forget": False}
    assert can("basic", fault="The board restarts.") == {
        "again": True, "on": False, "off": True, "forget": False, "verb": "/api/radio/guard/on"}


@needs_node
def test_read_only_with_the_script(site):  # noqa: F811
    site.app.state.dash_config.readonly = True
    out = browse(site, view(), "news(views[0]); out.text = words(); out.n = all('button').length;",
                 "find", views=[VIEWS["crowd"]])
    assert out["n"] == 0 and "Read-only mode" in out["text"] and "New: Example" in out["text"]


@needs_node
def test_hostile_names_reach_the_page_as_words_only(site):  # noqa: F811
    bad = view(net=EVIL, devices=[stranger(name=EVIL, near=EVIL, key="javascript:x\"'"),
                                  device(0x41, EVIL, kind=EVIL, ip=EVIL, key="../../x?y#z")])
    out = browse(site, view(), """news(views[0]); out.text = words(); out.img = all("img").length;
      out.href = all("a").map(a => a.attrs.href || "");""", "find", views=[bad])
    assert out["img"] == 0 and out["text"].count(EVIL) >= 5
    assert "/assets/..%2F..%2Fx%3Fy%23z" in out["href"]
    assert "/radio?find=javascript%3Ax%22'#radio-find" in out["href"]


@needs_node
def test_an_empty_view_leaves_what_the_server_said(site):  # noqa: F811
    out = browse(site, VIEWS["fine"], "news({}); out.text = words();")
    assert "Listening" in out["text"] and "undefined" not in out["text"]


def test_the_script_never_writes_html():
    script = (STATIC / "guard.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", script)
