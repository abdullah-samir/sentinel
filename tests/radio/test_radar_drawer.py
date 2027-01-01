# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The drawer of the page Radar (templates/radar.html, js/radar/drawer.js): six buttons and their
views, the address of each of them, what lies over a view, and that nothing of the page is lost without them."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections import Counter

import pytest

from dashboard.radio import RADAR
from tests.radio.test_base_shown import site  # noqa: F401 - a fixture
from tests.radio.test_radar_page import (AGAIN, NO_BUTTON, RUNS, STATIC, _Tree, find, in_browser,
                                         section, text)  # noqa: F401 - section is a fixture

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
VIEWS = {"rooms": "Rooms", "history": "History", "devices": "Devices", "setup": "Set up", "details": "Details", "help": "Help"}
PARTS = {"details": "Now", "calc": "How it calculates", "exact": "How exact is it?"}
CHAIN = {"signals": {"state": "on", "say": "", "learned": 100}}


def whole(got):
    """The page with the description, which ``section`` takes out for the other tests."""
    return _Tree(got[2]).root


def every(node, name):
    """All values of an attribute in the page, in its order."""
    if isinstance(node, str):
        return []
    return ([node[1][name]] if name in node[1] else []) + [x for c in node[2] for x in every(c, name)]


def tagged(node, tag):
    if not isinstance(node, str):
        if node[0] == tag:
            yield node
        for child in node[2]:
            yield from tagged(child, tag)


# --------------------------------------------------------------------------- #
# what the server writes
# --------------------------------------------------------------------------- #
def test_every_button_has_its_view_and_every_view_its_button(section):  # noqa: F811
    for v in (RUNS["still"], AGAIN["off"], NO_BUTTON["error"]):
        part, tree, _ = section(v)
        [rail], [drawer] = find(part, mo="rail"), find(part, mo="drawer")
        opens = [n for n in tagged(rail, "button") if "data-open" in n[1]]
        assert [(n[1]["data-open"], text(n)) for n in opens] == list(VIEWS.items())
        assert all(n[1]["aria-controls"] == drawer[1]["id"] and "disabled" not in n[1] for n in opens)
        pages = [n for n in drawer[2] if not isinstance(n, str) and n[0] == "section"]
        assert [n[1]["data-name"] for n in pages] == list(VIEWS)
        for n in pages:                                      # its heading takes the focus and names it
            [title] = [h for h in tagged(n, "h2") if h[1].get("id") == n[1]["aria-labelledby"]]
            assert text(title) == VIEWS[n[1]["data-name"]] and title[1]["tabindex"] == "-1"
        details = [n for n in pages[list(VIEWS).index("details")][2] if not isinstance(n, str) and "data-name" in n[1]]
        assert [n[1]["data-name"] for n in details] == list(PARTS)
        for name, says in PARTS.items():
            [b] = find(part, mo="part-" + name)
            assert "".join(b[2]) == says


def test_nothing_is_there_twice_and_every_name_of_the_scripts_is_there(section):  # noqa: F811
    tree = whole(section({**RUNS["both bands"], **CHAIN}))
    [radar] = find(tree, part="motion")
    assert [k for k, n in Counter(every(radar, "data-mo")).items() if n > 1] == []
    assert [k for k, n in Counter(every(tree, "id")).items() if n > 1] == []
    source = "\n".join((STATIC / "js" / "radar" / f"{name}.js").read_text(encoding="utf-8") for name in RADAR)
    asked = {a or b for a, b in re.findall(r'(?<![\w.$])f(?:\.([a-z]\w*)|\["([\w-]+)"\])', source)}
    assert len(asked) > 150 and asked - {"readonly"} <= set(every(radar, "data-mo")), "readonly: the other page"
    for name in ("aria-labelledby", "aria-describedby", "aria-controls"):
        assert set(" ".join(every(radar, name)).split()) <= set(every(tree, "id")), name


def test_without_scripts_it_is_an_ordinary_page_with_all_its_views(section):  # noqa: F811
    _, tree, page = section(RUNS["moving"])
    [radar] = find(tree, part="motion")
    [drawer] = find(radar, mo="drawer")
    assert "data-view" not in radar[1] and "hidden" not in drawer[1], "only a script says which view is open"
    assert "Movement now" in text(radar) and "Last hour" in text(drawer) and "need JavaScript" in text(radar)
    css = (STATIC / "css" / "radar.css").read_text(encoding="utf-8")
    assert re.search(r"\.rd-live:not\(\[data-view\]\) :is\([^{]*\.rd-rail[^{]*\)\{display:none\}", css), "buttons that do nothing"


def test_a_read_only_page_has_no_drawer(section):  # noqa: F811
    got = section(RUNS["moving"], readonly=True)
    tree, page = whole(got), got[2]
    assert not list(find(tree, mo="drawer")) and not list(find(tree, mo="rail")) and "data-open" not in page
    [about] = [n for n in tagged(tree, "details") if n[1].get("id") == "about-motion"]
    assert "Good to know" in text(about)


# --------------------------------------------------------------------------- #
# the script
# --------------------------------------------------------------------------- #
DRAWER = """
      const el = load(D.page), at = n => mo(el, n), out = [], go = n => at("rail").querySelector(`[data-open="${n}"]`);
      const after = () => { const all = later; later = []; all.forEach(fn => fn && fn()); };
      const key = (k, target) => seen.keydown.forEach(fn => fn({ key: k, target: target || active, preventDefault() {} }));
      const now = () => [el.dataset.view, el.dataset.size, at("rail").children.filter(b => b.getAttribute("aria-expanded") === "true").map(b => b.dataset.open).join(),
        at("parts").children.filter(b => b.getAttribute("aria-pressed") === "true").map(b => b.dataset.mo).join()];
      const held = () => active === body ? "" : active.dataset.mo || active.dataset.open || active.attrs.id;
"""


@needs_node
def test_one_view_is_open_at_a_time_and_the_focus_goes_with_it(section):  # noqa: F811
    out = in_browser(DRAWER + """
      live(D.view); out.push(now());
      go("history").click(); out.push(now(), held());
      go("devices").click(); out.push(now(), held());
      go("devices").click(); out.push(now(), held());                     // the same button again
      go("help").click(); at("drawer-close").click(); out.push(now(), held());
      go("setup").click(); key("Escape"); out.push(now(), held());
      at("look").click(); out.push(at("look").closest("[hidden]") !== null);
      go("details").click(); out.push(now()); at("part-calc").click(); out.push(now()); at("part-exact").click(); out.push(now());
      go("details").click(); out.push(now());                             // also from another part of it
      return out;""", page=whole(section({**RUNS["still"], **CHAIN})), view={**RUNS["still"], **CHAIN})
    closed = ["", "", "", ""]
    assert out[0] == closed
    assert out[1:3] == [["history", "narrow", "history", ""], "rd-history"]
    assert out[3:5] == [["devices", "narrow", "devices", ""], "rd-devices"]
    assert out[5:7] == [closed, "history"], "back to the button that opened it"
    assert out[7:9] == [closed, "help"] and out[9:11] == [closed, "setup"]
    assert out[11] is False
    assert out[12:] == [["details", "narrow", "details", "part-details"], ["calc", "wide", "details", "part-calc"],
                        ["exact", "wide", "details", "part-exact"], closed]


@needs_node
def test_what_happened_stands_once_beside_the_picture_or_in_history(section):  # noqa: F811
    out = in_browser(DRAWER + """
      const where = () => at("what").up.dataset.mo;
      live(D.view); out.push(where()); go("history").click(); out.push(where()); go("setup").click(); out.push(where());
      return out;""", page=whole(section(RUNS["still"])), view=RUNS["still"])
    assert out == ["what-here", "what-all", "what-here"]


@needs_node
def test_a_dialogue_opens_in_set_up_and_afterwards_the_page_is_as_it_was(section):  # noqa: F811
    out = in_browser(DRAWER + """
      live(D.view); el.send("walk-open"); out.push(now()[0], el.dataset.guide); at("walk-close").click(); out.push(now()[0], held());
      go("details").click(); at("part-exact").click(); at("exact-test").click(); out.push(now()[0], el.dataset.guide); at("guide-end").click(); out.push(now()[0]);
      go("setup").click(); at("walk-start").click(); out.push(now()[0], el.dataset.guide); at("walk-close").click(); out.push(now()[0], held());
      at("teach").click(); out.push(now()[0], el.dataset.guide); key("Escape", at("guide")); out.push(now()[0], el.dataset.guide, held());        // it closes the dialogue and not the drawer
      el.send("look-open"); out.push(el.dataset.guide); at("guide-end").click(); out.push(now()[0], held());
      return out;""", page=whole(section(RUNS["still"])), view=RUNS["still"])
    assert out[:4] == ["setup", "walk", "", "setup"], "nobody has opened the drawer, so the focus goes to the button Set up"
    assert out[4:7] == ["setup", "test", "exact"] and out[7:11] == ["setup", "walk", "setup", "walk-start"]
    assert out[11:16] == ["setup", "teach", "setup", "", "teach"] and out[16:] == ["round", "setup", "look"]


@needs_node
def test_devices_are_ticked_in_the_list_also_on_a_phone_and_one_bar_says_what_becomes_of_them(section):  # noqa: F811
    """The rows have a box to tick since there are rooms, so the drawer stays open; closed, the bar stands below the picture."""
    page = whole(section(RUNS["still"]))
    for phone in (True, False):
        out = in_browser("phone = { matchMedia: () => ({ matches: D.phone }) };" + DRAWER + """
          const bars = () => [now()[0], at("chosen").hidden, at("pickbar").hidden];
          live(D.view); go("devices").click(); at("choose").click(); out.push(bars()); key("Escape"); out.push(bars(), held());
          at("choose").click(); at("drawer-close").click(); out.push(bars()); at("pick-end").click(); out.push(bars());
          return out;""", page=page, view=RUNS["still"], phone=phone)
        assert out == [["devices", False, True], ["devices", True, True], "choose", ["", False, False], ["", True, True]]


@needs_node
def test_a_part_that_has_nothing_to_say_is_not_there(section):  # noqa: F811
    """Off there are no numbers of now and no calculation: Details begins with what is known."""
    out = in_browser(DRAWER + """
      live(D.off); go("details").click(); out.push(now(), at("part-details").hidden, at("part-calc").hidden);
      live(D.view); at("part-calc").click(); out.push(now()[0]); live(D.off); out.push(now()[0]);
      live({ ...D.off, kept: { say: "What it has learned is kept." } }); at("part-details").click(); out.push(now()[0]);
      return out;""", page=whole(section(AGAIN["off"])), off=AGAIN["off"], view={**RUNS["still"], **CHAIN})
    assert out == [["exact", "wide", "details", "part-exact"], True, True, "calc", "exact", "details"]


ADDRESS = {"": ["", ""], "#rooms": ["rooms", "narrow"], "#history": ["history", "narrow"], "#devices": ["devices", "narrow"], "#setup": ["setup", "narrow"],
           "#details": ["details", "narrow"], "#exact": ["exact", "wide"], "#help": ["help", "narrow"],
           "#about-motion": ["help", "narrow"], "#ears-guide": ["help", "narrow"], "#rd-save": ["", ""], "#<b>": ["", ""]}


@needs_node
def test_the_address_opens_its_view_before_anything_is_drawn_and_the_script_agrees(section):  # noqa: F811
    tree = whole(section(RUNS["still"]))
    [radar] = find(tree, part="motion")
    [first] = [n for n in radar[2] if not isinstance(n, str) and n[0] == "script"]
    js = """const out = {}; for (const hash of D) { const radar = { dataset: {} };
      new Function("document", "location", CODE)({ getElementById: () => radar }, { hash }); out[hash] = [radar.dataset.view, radar.dataset.size]; }
      console.log(JSON.stringify(out));"""
    r = subprocess.run(["node", "-e", f"const D = {json.dumps(list(ADDRESS))}, CODE = {json.dumps(''.join(first[2]))};" + js],
                       capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 0 and json.loads(r.stdout) == ADDRESS, r.stderr[-500:]
    out = in_browser("""
      Node.prototype.scrollIntoView = function () { this.shown = true; };
      return D.all.map(hash => { place = { hash }; const el = load(D.page), to = hash && document.getElementById(hash.slice(1));
        return [el.dataset.view, el.dataset.size, !!to && !!to.shown]; });""", page=tree, all=list(ADDRESS))
    assert [x[:2] for x in out] == list(ADDRESS.values())
    assert [a for a, x in zip(ADDRESS, out) if x[2]] == ["#about-motion", "#ears-guide"]


@needs_node
def test_opening_is_one_step_of_the_browser_and_back_closes_it(section):  # noqa: F811
    out = in_browser("""
      const steps = [["", null]]; let gone = 0;
      place = { hash: "", pathname: "/radar", search: "" };
      const put = (state, url) => { place.hash = url.includes("#") ? url.slice(url.indexOf("#")) : ""; return [place.hash, state]; };
      phone = { history: { get state() { return steps.at(-1)[1]; }, pushState: (s, _, u) => { steps.push(put(s, u)); }, replaceState: (s, _, u) => { steps[steps.length - 1] = put(s, u); },
        back: () => { gone += 1; steps.pop(); place.hash = steps.at(-1)[0]; } } };
    """ + DRAWER + """
      const is = () => [el.dataset.view, steps.map(s => s[0]).join(" ")];
      go("history").click(); after(); out.push(is()); go("devices").click(); after(); out.push(is());         // another view is no new step
      steps.pop(); place.hash = ""; sensors.popstate(); out.push(is(), held());                              // the back gesture of a phone
      go("help").click(); after(); go("help").click(); after(); sensors.popstate(); out.push(is(), gone);
      go("setup").click(); after(); at("teach").click(); after(); out.push(is()); at("guide-end").click(); after(); sensors.popstate(); out.push(is());
      return out;""", page=whole(section(RUNS["still"])))
    assert out[:2] == [["history", " #history"], ["devices", " #devices"]]
    assert out[2:4] == [["", ""], "history"]
    assert out[4:6] == [["", ""], 1], "closing takes the step back that opened it"
    assert out[6:] == [["setup", " #setup #guide"], ["setup", " #setup"]], "a dialogue is a step of its own, and closing it takes it back"


@needs_node
def test_the_links_to_the_exactness_and_to_the_ears_lead_into_the_drawer(section):  # noqa: F811
    out = in_browser(DRAWER + """
      Node.prototype.scrollIntoView = function () { out.push(this.attrs.id); };
      let stopped = 0; const press = a => a.send("click", { preventDefault: () => { stopped += 1; } });
      live(D.view); press(at("exact-go")); out.push(now()[0], held()); go("setup").click(); press(at("ears-guide-go")); out.push(now()[0], held(), stopped);
      return out;""", page=whole(section({**RUNS["still"], **CHAIN})), view={**RUNS["still"], **CHAIN})
    assert out == ["exact", "rd-details", "ears-guide", "help", "ears-guide", 2]


@needs_node
def test_of_the_steps_and_of_what_is_known_one_is_open(section):  # noqa: F811
    out = in_browser(DRAWER + """
      const open = n => at(n).children.map(li => (li.className.includes("is-open") ? 1 : 0) + li.querySelector("button").getAttribute("aria-expanded").slice(0, 1)).join(" ");
      for (const n of ["calc-steps", "exact-rows"]) { out.push(open(n).slice(0, 8)); at(n).children[2].querySelector("button").click(); out.push(open(n).slice(0, 11), at(n).children.length); }
      return out;""", page=whole(section({**RUNS["still"], **CHAIN})))
    from core.radio.motion_sure import KNOWN
    assert out == ["1t 0f 0f", "0f 0f 1t 0f", 8, "1t 0f 0f", "0f 0f 1t 0f", len(KNOWN) + 3]
