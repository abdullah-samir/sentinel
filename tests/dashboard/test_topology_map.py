# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The map on the Topology page, in three parts: where things go (topology-layout.js, run
with node), what is said about a scan (dashboard.topology_data), and what the page and its
script make of both. All devices, names and addresses are made up."""
from __future__ import annotations

import itertools
import json
import os
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from xml.etree import ElementTree

import pytest
from fastapi.testclient import TestClient

from core import baseline, device_names
from core import scope as scope_mod
from core.config import Config
from core.device_kinds import KINDS
from dashboard import asset_view, assets, topology_data
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from reporting import risk
from reporting import topology as report_map

DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"
LAYOUT = DASHBOARD / "static" / "js" / "topology-layout.js"
SCRIPT = DASHBOARD / "static" / "js" / "topology-map.js"
CSS = DASHBOARD / "static" / "css" / "topology.css"
TEMPLATE = DASHBOARD / "templates" / "topology.html"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


class _Tree(HTMLParser):
    """The page as nested ``[tag, attributes, children]``; a text is a string."""
    VOID = {"meta", "link", "input", "br", "hr", "img", "wbr"}

    def __init__(self, page: str) -> None:
        super().__init__(convert_charrefs=True)
        self.root = ["#document", {}, []]
        self.path = [self.root]
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        node = [tag, {k: v or "" for k, v in attrs}, []]
        self.path[-1][2].append(node)
        if tag not in self.VOID:
            self.path.append(node)

    def handle_startendtag(self, tag, attrs):
        self.path[-1][2].append([tag, {k: v or "" for k, v in attrs}, []])

    def handle_endtag(self, tag):
        while len(self.path) > 1 and self.path.pop()[0] != tag:
            pass

    def handle_data(self, data):
        self.path[-1][2].append(data)

    def all(self, tag: str = "", node=None) -> list:
        out = []
        for child in (node or self.root)[2]:
            if not isinstance(child, str):
                out += [child] * (not tag or child[0] == tag) + self.all(tag, child)
        return out

    @classmethod
    def text(cls, node) -> str:
        return node if isinstance(node, str) else "".join(map(cls.text, node[2]))


class _Styled:
    """What the style sheets say about the page in a window ``width`` px wide: the value that
    wins for an element. WeasyPrint's CSS engine reads the selectors; the few it does not know
    (an empty search box, the scroll bar of Chrome) are left out, and nothing is in full screen."""

    def __init__(self, page: _Tree, width: int) -> None:
        self.css, self.select = pytest.importorskip("tinycss2"), pytest.importorskip("cssselect2")
        self.width, self.rules, self.elements = width, self.select.Matcher(), {}
        for name in ("sentinel.css", "topology.css"):
            text = (CSS.parent / name).read_text(encoding="utf-8").replace(":not(:fullscreen)", "")
            self._read(self.css.parse_stylesheet(text, True, True))
        made = {}
        root = self._grow(next(t for t in page.root[2] if t[0] == "html"), None, made)
        for e in self.select.ElementWrapper.from_html_root(root).iter_subtree():
            self.elements[made[e.etree_element]] = e

    def _grow(self, node, parent, made):
        e = ElementTree.Element(node[0], node[1]) if parent is None else ElementTree.SubElement(parent, node[0], node[1])
        made[e] = id(node)
        for child in node[2]:
            if not isinstance(child, str):
                self._grow(child, e, made)
        return e

    def _applies(self, query: str) -> bool:
        """Only what is said about the width; no print, no touch screen, no reduced motion."""
        def holds(part: str) -> bool:
            m = re.fullmatch(r"\((max|min)-width:\s*(\d+)px\)", part.strip())
            return bool(m) and (self.width <= int(m[2]) if m[1] == "max" else self.width >= int(m[2]))
        return any(all(map(holds, either.split(" and "))) for either in query.split(","))

    def _read(self, rules) -> None:
        for rule in rules:
            if rule.type == "at-rule" and rule.lower_at_keyword == "media":
                if self._applies(self.css.serialize(rule.prelude).strip()):
                    self._read(self.css.parse_rule_list(rule.content, True, True))
            elif rule.type == "qualified-rule":
                values = {d.lower_name: (self.css.serialize(d.value).strip(), d.important)
                          for d in self.css.parse_declaration_list(rule.content, True, True) if d.type == "declaration"}
                if "animation" in values:                   # the short form sets the parts as well
                    short, strong = values["animation"]
                    values = {"animation-name": (short.split()[0], strong), "animation-play-state": ("", strong), **values}
                try:
                    selectors = self.select.compile_selector_list(rule.prelude)
                except self.select.SelectorError:
                    continue
                for selector in selectors:
                    self.rules.add_selector(selector, values)

    def get(self, node, name: str, pseudo: str = "") -> str:
        value, strong = "", False
        for _specificity, _order, kind, values in self.rules.match(self.elements[id(node)]):
            if (kind or "") == pseudo and name in values and values[name][1] >= strong:
                value, strong = values[name]
        return value


def _canvas(window: int, bar: int = 0) -> int:
    """The width that the map has in a window (``bar``: with a scroll bar that takes some)."""
    page = _Tree('<html><body><div class="app"><aside class="sidebar"></aside><main class="main"><div class="topology-page">'
                 '<section class="tp-stage"></section></div></main></div></body></html>')
    styled, [aside], [main], [stage] = _Styled(page, window), page.all("aside"), page.all("main"), page.all("section")

    def px(node, name, n=0):
        return int(re.findall(r"(\d+)px", styled.get(node, name))[n])
    beside = 0 if styled.get(aside, "position") == "fixed" else px(aside, "width")
    return min(px(main, "max-width"), window - bar - beside) - 2 * px(main, "padding", 1) - 2 * px(stage, "border")


def _node(js: str, *args) -> object:
    r = subprocess.run(["node", "-e", js, *map(str, args)], capture_output=True, text=True,
                       timeout=400, check=False)          # half a minute of work; far more on a busy Pi
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout)


# --------------------------------------------------------------------------- #
# where things go
# --------------------------------------------------------------------------- #
_GROUPS_JS = r"""
  const L = require(process.argv[1]);
  const NAMES = [["network", "Network equipment", "Network"], ["computers", "Computers and servers", "Computers"],
                 ["smart_home", "Smart home and IoT", "Smart home"], ["personal", "Phones and tablets", "Phones"],
                 ["media", "Media and printers", "Media"], ["unknown", "Not identified", "Unknown"]];
  function groups(n, shares, wide) {                 // n devices in groups of uneven size, with names `wide` or LONG
    const sum = shares.reduce((a, b) => a + b), counts = shares.map(s => Math.floor(n * s / sum + 1e-9));
    for (let left = n - counts.reduce((a, b) => a + b), i = 0; left > 0; i = (i + 1) % 6) if (shares[i]) { counts[i]++; left--; }
    let id = 0;
    return NAMES.map((g, i) => ({ key: g[0], label: g[1], short: g[2],
      items: Array.from({ length: counts[i] }, () => ({ id: "d" + (++id), one: wide || LONG, two: (wide || LONG) * 0.55 })) })).filter(g => g.items.length);
  }
  const HOME = [1, 3, 14, 5, 2, 2], ONE_BIG = [1, 1, 1, 1, 1, 20], LONG = 11;     // LONG: a name of about 20 letters
  function plan(n, width, more) {
    return L.layout(Object.assign({ width: width, height: 750, groups: groups(n, HOME, (more || {}).wide) }, more));
  }
  // A home with the names that devices really get; `n`: as many of each group as it needs.
  const HOUSE = { network: ["Upstairs access point", "This appliance", "Ubiquiti access point"],
    computers: ["Storage", "OFFICE-PC", "Studio Mac", "Home Assistant", "Apple computer", "Synology storage", "Game console PC"],
    smart_home: ["Front door camera", "Garden camera", "Kitchen light", "Hall light", "Bedroom light", "Washing machine plug", "Garden pump",
                 "Balcony door sensor", "Heating", "Desk lamp", "Espressif smart device", "Christmas tree", "Attic sensor", "Garage door opener"],
    personal: ["Apple phone or tablet", "Tablet", "Phone or tablet", "Sam's phone", "Samsung phone or tablet", "Guest phone", "Work phone"],
    media: ["Living room TV", "Printer", "LG media device", "Bedroom TV"], unknown: ["Unknown device", "Intel network card"] };
  function house(n) {
    return groups(n, [3, 7, 14, 7, 4, 2]).map(g => Object.assign(g, { items: g.items.map((d, i) =>
      Object.assign(d, { name: HOUSE[g.key][i % HOUSE[g.key].length] }, L.nameWidths(HOUSE[g.key][i % HOUSE[g.key].length]))) }));
  }
  function cut(p, all) {                             // the names that are not whole on this map
    const names = [].concat(...all.map(g => g.items));
    return names.filter(d => p.tier.px && (p.tier.lines === 2 ? d.two : d.one) * p.tier.px > p.tier.w - 6).map(d => d.name);
  }
  function done(out) { console.log(JSON.stringify(out)); }
"""
WINDOWS = ((1440, 0), (1024, 0), (1024, 15), (768, 0), (390, 0), (320, 0))      # with a scroll bar or without

# A check of its own, so that the one inside the script is not trusted blindly.
_PLANS_JS = _GROUPS_JS + r"""
  function wrong(p) {
    const r = p.router, out = [], all = p.nodes.map(n => [n.id, n.box]).concat(p.chips.map(c => ["label " + c.key, c.box]), [
      ["internet", p.internet.box], ["router", { x: r.x - r.r, y: r.y - r.r, w: 2 * r.r, h: 2 * r.r }],
      ["name of the router", { x: r.box.x, y: r.y + r.r, w: r.box.w, h: r.box.y + r.box.h - r.y - r.r }]]);
    all.forEach(([name, b], i) => {
      if (b.x < 0 || b.y < 0 || b.x + b.w > p.width || b.y + b.h > p.height) out.push(name + " is outside");
      for (const [other, c] of all.slice(i + 1)) {
        if (b.x < c.x + c.w - 0.05 && c.x < b.x + b.w - 0.05 && b.y < c.y + c.h - 0.05 && c.y < b.y + b.h - 0.05) out.push(name + " on " + other);
      }
    });
    p.nodes.forEach(n => {                           // a disc lies in its box, so no two discs touch
      if (n.x - n.r < n.box.x || n.x + n.r > n.box.x + n.box.w || n.y - n.r < n.box.y || n.y + n.r > n.box.y + n.box.h) out.push(n.id + " is larger than its box");
    });
    return out;
  }
  if (process.argv[2] === '"planted"') {
    const p = plan(21, 1124), q = plan(21, 358), r = plan(21, 1124);
    p.nodes[3].box = Object.assign({}, p.nodes[4].box);
    q.chips[1].box.x = -4;
    r.nodes[0].box.x = r.chips[0].box.x;
    r.nodes[0].box.y = r.chips[0].box.y;
    done([p, q, r].map(x => [wrong(x), L.faults(x)]));
  } else {
    const out = [];
    for (const shares of [HOME, ONE_BIG]) for (const n of [0, 1, 5, 21, 60, 150, 254]) {     // 0: the router alone, or a search without a hit
      for (const width of JSON.parse(process.argv[2])) {
        const p = plan(n, width, { groups: groups(n, shares) });
        out.push({ n: n, width: width, mode: p.mode, drawn: p.nodes.length, links: p.links.length, wrong: wrong(p), faults: L.faults(p) });
      }
    }
    // Networks of any mix, on canvases of any size, and then with one device more and one less.
    let seed = 7;
    const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff, int = (a, b) => a + Math.floor(rnd() * (b - a + 1)), any = [];
    const mixes = [[740, 807, 84, [1, 1, 67, 14, 0, 1]]];                // small discs once moved up onto the word "Internet"
    while (mixes.length < 70) mixes.push([int(260, 1700), int(480, 1100), int(1, [9, 30, 90, 200][int(0, 3)]), NAMES.map(() => rnd() < 0.3 ? 0 : rnd() * rnd())]);
    for (const [width, height, n, shares] of mixes) {
      if (!shares.some(x => x)) continue;
      const all = groups(n, shares, int(5, 20)), size = { width: width, height: height, routerLines: int(1, 2) };
      let p = L.layout(Object.assign({ groups: all }, size));
      for (const change of [() => 0, () => all[0].items.push({ id: "new", one: 9, two: 5 }), () => all[all.length - 1].items.shift()]) {
        change();
        p = L.layout(Object.assign({ groups: all.filter(g => g.items.length), keep: L.places(p) }, size));
        any.push({ width: width, height: height, n: n, shares: shares, wrong: wrong(p).concat(L.faults(p)) });
      }
    }
    done([out, any.length, any.filter(a => a.wrong.length)]);
  }
"""


@needs_node
def test_nothing_overlaps_and_everything_fits():
    """1 to 254 devices in uneven groups, on five windows and the canvas widths they give."""
    # These were typed in before, and 738 px, "the map in a window of 768", was not one of them.
    widths = [1440, 1024, 768, 390, 320, *(_canvas(*w) for w in WINDOWS)]
    assert widths[5:] == [1122, 736, 721, 734, 356, 286]
    rows, tried, bad = _node(_PLANS_JS, LAYOUT, json.dumps(widths))
    assert tried > 180 and bad == []
    assert len(rows) == 2 * 7 * 11
    assert [r for r in rows if r["wrong"] or r["faults"]] == []
    assert [r for r in rows if r["drawn"] != r["n"] or r["links"] != r["n"]] == []
    assert {r["mode"] for r in rows if r["width"] >= 1024} == {"radial"}
    assert {r["mode"] for r in rows if r["width"] < 700} == {"stack"}


@needs_node
def test_the_check_for_overlaps_can_fail():
    for ours, theirs in _node(_PLANS_JS, LAYOUT, '"planted"'):
        assert ours and theirs


@needs_node
def test_the_same_scan_always_looks_the_same():
    out = _node(_GROUPS_JS + r"""
      const a = plan(40, 1124), names = groups(40, HOME).map(g => g.key), seen = {};
      a.nodes.forEach(n => { (seen[n.group] = seen[n.group] || []).push([n.phi, Number(n.id.slice(1))]); });
      done({ again: JSON.stringify(a) === JSON.stringify(plan(40, 1124)), names: names, chips: a.chips.map(c => c.key),
             chipsClockwise: a.chips.every((c, i) => !i || c.phi > a.chips[i - 1].phi),
             groups: names.map(k => [Math.min(...seen[k].map(x => x[0])), Math.max(...seen[k].map(x => x[0]))]),
             byAddress: names.every(k => seen[k].every((x, i) => !i || (x[0] >= seen[k][i - 1][0] && x[1] > seen[k][i - 1][1]))),
             inside: a.router.x === 562 && a.internet.x === 562 && a.internet.y < a.router.y, router: a.router.y });
    """, LAYOUT)
    assert out["again"] and out["chips"] == out["names"] and out["chipsClockwise"]
    assert out["byAddress"], "inside a group the devices follow their addresses"
    ends = out["groups"]                         # every group has a sector of its own
    assert all(a[1] < b[0] for a, b in zip(ends, ends[1:]))
    assert out["inside"] and 300 < out["router"] < 450


@needs_node
def test_a_usual_home_is_drawn_with_whole_names_and_clear_lines():
    out = _node(_GROUPS_JS + r"""
      const rows = [];
      for (const width of [1440, 1122, 1024]) for (const n of [2, 5, 9, 14, 21, 28, 34]) {
        const p = plan(n, width), low = Math.max(...p.nodes.map(d => d.box.y + d.box.h)), high = Math.min(...p.nodes.map(d => d.box.y));
        rows.push({ n: n, width: width, tier: p.tier.name, lines: p.tier.lines, room: p.tier.lines * p.tier.w - LONG * p.tier.px, behind: L.behind(p),
                    icons: p.chips.filter(c => c.form === 3).length, top: high, below: p.height - low, height: p.height });
      }
      const phone = plan(21, 356, { wide: 12.5 }), usual = plan(21, 356, { wide: 9 });
      done({ rows: rows, phone: phone.nodes[0].box.w, usual: usual.nodes[0].box.w, short: plan(21, 1122, { wide: 6 }).tier.lines,
             screen: plan(22, 734, { fixed: true }).height });
    """, LAYOUT)
    assert [r for r in out["rows"] if r["behind"]] == [], "a line behind a disc tells a wrong story"
    # On 1024 px, 34 devices get smaller discs with whole names now, not larger ones with cut names.
    assert {r["tier"] for r in out["rows"] if r["n"] < 34} == {"large", "full"}
    assert [r for r in out["rows"] if r["room"] < 40] == [], "a long name needs two lines"
    assert out["short"] == 1, "and short names need only one"
    # A label has a third form now, its name below the icon; only the last one (3) has no name.
    assert [r for r in out["rows"] if r["icons"]] == [], "every group label has its name"
    assert out["phone"] >= 100 > out["usual"], "long names get wider columns on a phone"
    assert out["screen"] <= 750, "a map in full screen is never higher than the screen"
    # The map uses the height it has: devices from top to bottom.
    assert [r for r in out["rows"] if r["n"] > 14 and (r["top"] > 90 or r["below"] > 20)] == []


@needs_node
def test_names_are_whole_in_every_window():
    """Real names, on the canvas that windows really give, at the heights they give. (This was
    checked at one height and at 738 px, a width that no window gives; at 734 names were cut.)"""
    wide = [_canvas(*w) for w in WINDOWS if w[0] > 700]
    rows = _node(_GROUPS_JS + r"""
      const out = [];
      for (const width of JSON.parse(process.argv[2])) for (const high of [900, 1000, 1024, 1133, 1200]) for (const n of [12, 18, 23, 30]) {
        const all = house(n), p = L.layout({ width: width, height: high - 250, screen: high, groups: all });
        out.push({ width: width, window: high, n: n, cut: cut(p, all), nameless: p.chips.filter(c => c.form === 3).length, faults: L.faults(p),
                   wan: p.router.y - p.router.r - p.internet.box.y - p.internet.box.h, empty: Math.min(...p.nodes.map(d => d.box.y)) });
      }
      for (const [width, high] of [[1122, 1000], [1122, 1080], [1658, 1384], [2500, 1384]]) {    // more devices, larger screens
        const all = house(37), p = L.layout({ width: width, height: Math.min(900, high - 250), screen: high, groups: all });
        out.push({ width: width, window: high, n: 37, cut: cut(p, all), nameless: p.chips.filter(c => c.form === 3).length, faults: L.faults(p), wan: 0, empty: 0 });
      }
      const costs = [1000, 1080, 1133].map(high => L.layout({ width: 1122, height: Math.min(900, high - 250), screen: high, groups: groups(51, [3, 7, 14, 7, 4, 2]) }).cost);
      done({ rows: out, costs: costs });""", LAYOUT, json.dumps(wide))
    rows, costs = rows["rows"], rows["costs"]
    assert costs == sorted(costs, reverse=True), "a higher window gives a map that is as good or better"
    assert len(rows) == 4 * 5 * 4 + 4
    assert [r for r in rows if r["cut"] or r["nameless"] or r["faults"]] == []
    # Without devices beside the line to the internet, the router moves up and the line is short.
    assert [r for r in rows if r["empty"] > 30 and r["wan"] > 130] == []


def _name_size(mode: str, tier: str, width: int) -> tuple:
    """(font size, padding on both sides) of a device's name, from the style sheets."""
    page = _Tree(f'<html><body><div class="topology-page"><section class="tp-stage" data-mode="{mode}"><div class="tp-nodes" '
                 f'data-tier="{tier}"><button class="tp-node"><span class="tp-name"></span></button></div></section></div></body></html>')
    styled, [name] = _Styled(page, width), page.all("span")
    return float(styled.get(name, "font-size")[:-2]), 2 * float(re.findall(r"(\d+)px", styled.get(name, "padding"))[0])


@needs_node
def test_the_layout_knows_the_sizes_of_the_style_sheet():
    """It works out which names fit; that is only right for the sizes that the page uses."""
    tiers = _node("console.log(JSON.stringify(require(process.argv[1]).TIERS))", LAYOUT)
    for tier in [t for t in tiers if t["px"]]:
        assert _name_size("radial", tier["name"], 1440) == (tier["px"], 6)
        px, padding = _name_size("stack", tier["name"], 390)
        assert px <= tier["px"] and padding <= 6


@needs_node
def test_phone_names_are_cut_only_when_there_is_no_room():
    sizes = {tier: _name_size("stack", tier, 390) for tier in ("large", "full", "compact")}
    rows = _node(_GROUPS_JS + r"""
      const sizes = JSON.parse(process.argv[2]), out = [];
      for (const width of [356, 286]) for (const n of [6, 12, 23, 37, 60]) {
        const all = house(n), p = L.layout({ width: width, height: 650, groups: all }), [px, padding] = sizes[p.tier.name];
        const names = [].concat(...all.map(g => g.items)), room = (p.tier.w - padding) / px;
        out.push({ width: width, n: n, cut: names.filter(d => (p.tier.lines === 2 ? d.two : d.one) > room).map(d => d.name),
                   columns: Math.round((width - 32) / (p.tier.w + 2)), faults: L.faults(p) });
      }
      done(out);""", LAYOUT, json.dumps(sizes))
    assert [r for r in rows if len(r["cut"]) > 0.06 * r["n"] or r["faults"]] == []
    assert not any(r["cut"] for r in rows if r["width"] == 356 and r["n"] < 35), "a usual home on a usual phone"
    assert all(r["columns"] >= 3 for r in rows), "and it stays a map, not a list"


@needs_node
def test_a_line_behind_words_is_known():
    """Lines run behind the words of other devices when many are on the map. Those words get a
    plate (CSS), so the layout has to say which they are."""
    rows = _node(_GROUPS_JS + r"""
      const out = [];
      for (const n of [30, 60]) {
        const p = plan(n, 1122), hit = {};
        p.links.forEach(l => { for (let i = 1; i < l.points.length; i++) for (let t = 0; t <= 1; t += 0.05) {
          const x = l.points[i - 1][0] * (1 - t) + l.points[i][0] * t, y = l.points[i - 1][1] * (1 - t) + l.points[i][1] * t;
          p.nodes.forEach(o => { if (o.id !== l.id && Math.abs(x - o.x) < o.box.w * 0.3 && y > o.y + o.r + 3 && y < o.box.y + o.box.h - 4) hit[o.id] = 1; });
        } });
        out.push({ n: n, hit: Object.keys(hit).length, missed: p.nodes.filter(d => hit[d.id] && !d.crossed).map(d => d.id),
                   plates: p.nodes.filter(d => d.crossed).length });
      }
      done(out);""", LAYOUT)
    assert rows[1]["hit"] >= 10, "else this checks nothing"
    assert [r["missed"] for r in rows] == [[], []], rows
    assert all(r["plates"] <= r["n"] * 0.7 for r in rows), rows


@needs_node
def test_more_devices_than_a_network_holds_fold_into_bubbles():
    out = _node(_GROUPS_JS + r"""
      const all = plan(300, 1124), one = plan(300, 1124, { open: "personal" }), phone = plan(300, 358), last = plan(260, 1124);
      done({ folded: all.folded, drawn: all.nodes.map(n => n.id), keys: groups(300, HOME).map(g => g.key), bubbles: all.bubbles, most: "smart_home",
             open: { groups: [...new Set(one.nodes.map(n => n.group))], drawn: one.nodes.length, chips: one.chips.length },
             size: groups(300, HOME).filter(g => g.key === "personal")[0].items.length, phone: phone.nodes.length, last: last.folded,
             faults: [all, one, phone].map(L.faults) });
    """, LAYOUT)
    assert out["folded"] and not out["last"]
    assert out["drawn"] == [f"group:{k}" for k in out["keys"]] and out["phone"] == len(out["keys"])
    assert max(out["bubbles"], key=out["bubbles"].get) == out["most"], "more devices, larger bubble"
    # The labels of the other groups used to stay (then: chips == len(keys)). They stood on the
    # ring of the open group, so its devices seemed to belong to them.
    assert out["open"] == {"groups": ["personal"], "drawn": out["size"], "chips": 1}
    assert out["faults"] == [[], [], []]


def _screen(value: str, z: float) -> float:
    """A length from the style sheet, in px on the screen, when the map is zoomed in `z` times."""
    px = float(re.search(r"(-?[\d.]+)px", value).group(1))
    return px if "/var(--z)" in value else px * z


def test_a_ring_never_lies_on_the_words_below_it():
    """Zoomed in, the words keep their size, but the ring of a finding grew with the map: with 60
    devices or more it covered the upper half of the name of every device that needs attention."""
    seen = set()
    for tier in ("large", "full", "compact", "numbers", "dots"):
        for z in (1, 1.6, 1.7, 2.2, 2.71, 4):
            near = " is-near" if z >= (2.2 if tier == "dots" else 1.7) else ""          # as the script has it
            page = _Tree(f'<html><body><div class="topology-page"><section class="tp-stage{near}" data-mode="radial"><div class="tp-nodes" '
                         f'data-tier="{tier}"><button class="tp-node sev-high"><span class="tp-disc"></span><span class="tp-name"></span>'
                         '<span class="tp-tail"></span></button></div></section></div></body></html>')
            styled, [disc, *words] = _Styled(page, 1440), page.all("span")
            shown = [t for t in words if styled.get(t, "display") != "none"]
            if not shown:
                continue                                    # dots: no words until one zooms in
            size = _screen(styled.get(shown[0], "font-size"), z)
            letters = _screen(styled.get(shown[0], "margin-top"), z) + size * (float(styled.get(shown[0], "line-height")) - 0.8) / 2
            assert letters >= -_screen(styled.get(disc, "inset", "before"), z) + 0.5, (tier, z)
            seen.add((tier, bool(near)))
    assert len(seen) == 9 and 'tier.name === "dots" ? 2.2 : 1.7' in SCRIPT.read_text(encoding="utf-8")


@needs_node
def test_devices_keep_their_places_when_one_comes_or_goes():
    """The places so far are handed to the next layout. When a device is not there any more, no
    other one moves (before, up to half of them could). A new one takes a free place beside its
    group; only when there is none do others make room."""
    out = _node(_GROUPS_JS + r"""
      const rows = [], mixed = p => p.chips.some((c, i) => i && Math.min(...p.nodes.filter(d => d.group === c.key).map(d => d.phi)) <=
                                                              Math.max(...p.nodes.filter(d => d.group === p.chips[i - 1].key).map(d => d.phi)));
      for (const width of [1122, 734]) for (const n of [7, 23, 28, 60, 100]) {
        const all = groups(n, HOME), first = plan(n, width), at = L.places(first);
        const moved = (rest, keep) => {
          const p = plan(n, width, { groups: rest, keep: keep }), now = L.places(p).at, want = [].concat(...rest.map(g => g.items.map(d => d.id)));
          if (L.faults(p).length || mixed(p) || want.sort().join() !== p.nodes.map(d => d.id).sort().join()) throw new Error("broken plan");
          return Object.keys(now).filter(id => at.at[id] && Math.hypot(now[id].x - at.at[id].x, now[id].y - at.at[id].y) > 0.5).length;
        };
        const without = id => all.map(g => Object.assign({}, g, { items: g.items.filter(d => d.id !== id) })).filter(g => g.items.length);
        const withOne = k => all.map((g, i) => Object.assign({}, g, { items: i === k ? g.items.concat({ id: "new", one: LONG, two: LONG * 0.55 }) : g.items }));
        rows.push({ n: n, width: width, gone: ["d2", "d5", "d" + (n - 2)].map(id => moved(without(id), at)), sorted: moved(without("d2"), null),
                    come: all.map((g, k) => moved(withOne(k), at)),
                    // the last of a large group goes, and comes back under the id of a device that was not seen
                    // while a new one comes: it does not take that place
                    twin: moved(all.map(g => Object.assign({}, g, { items: g.items.map(d => d.id === "d5" ? { id: "was-d5", twin: "d5", one: d.one, two: d.two } : d) })), at),
                    shadow: (() => { const k = all.findIndex(g => g.items.some(d => d.id === "d5")), p = plan(n, width, { keep: at, groups: all.map((g, i) => i !== k ? g :
                      Object.assign({}, g, { items: [{ id: "new", one: LONG, two: LONG * 0.55 }].concat(g.items.filter(d => d.id !== "d5"), { id: "was-d5", twin: "d5", one: LONG, two: LONG * 0.55 }) })) });
                      const now = L.places(p).at["was-d5"]; return Math.hypot(now.x - at.at.d5.x, now.y - at.at.d5.y); })() });
      }
      const p = plan(28, 1122), was = L.places(p), q = plan(28, 1122, { keep: was });
      done({ rows: rows, same: JSON.stringify(p) === JSON.stringify(q),
             half: L.layout({ width: 1122, height: 750, groups: groups(12, HOME), keep: was }).how.need });""", LAYOUT)
    assert out["same"], "nothing changed, so nothing moves"
    assert [r for r in out["rows"] if any(r["gone"]) or r["twin"]] == [], out["rows"]
    assert all(r["sorted"] > r["n"] * 0.4 for r in out["rows"] if r["n"] > 7), "without that, most would move"
    usual = [moved for r in out["rows"] if r["width"] == 1122 and r["n"] in (23, 28) for moved in r["come"]]
    assert len(usual) == 12 and max(usual) <= 6 and usual.count(0) >= 5, out["rows"]
    shadows = [r["shadow"] for r in out["rows"] if r["width"] == 1122 and r["n"] in (23, 28)]
    assert max(shadows) < 0.5, "a device that is not seen keeps its place, also when a new one comes"
    assert out["half"] == 12, "a map that is half empty is made anew"


@needs_node
def test_the_way_of_a_device_starts_at_the_internet():
    out = _node(_GROUPS_JS + r"""
      done([1124, 358].map(w => { const p = plan(21, w), n = p.nodes[7], way = L.route(p, n.id), at = o => [Math.round(o.x), Math.round(o.y)];
        return { way: way.map(q => q.map(Math.round)), ends: [at(p.internet), at(p.router), at(n)], line: p.links[7].id === n.id && p.links[7].way.startsWith("M") }; }));
    """, LAYOUT)
    for r in out:
        internet, router, device = r["ends"]
        assert r["way"][:2] == [internet, router] and r["line"]
        assert max(abs(a - b) for a, b in zip(r["way"][-1], device)) <= 1


# --------------------------------------------------------------------------- #
# what is said about a scan
# --------------------------------------------------------------------------- #
NET = "192.168.50."


def _mac(n: int) -> str:
    return f"02:00:5e:00:32:{n:02x}"


def _host(last: int, kind: str = "", ports=(), **more) -> dict:
    """One device as a scan saves it. Its hardware address ends in the same number."""
    return {"ip": f"{NET}{last}", "alive": True, "kind": "host", "mac": _mac(last), "vendor": "",
            "hostname": "", "device_type": kind, "device_confidence": "high" if kind else "low",
            "open_ports": list(ports), "extra": {}, "ports": [
                {"port": p, "proto": "tcp", "state": "open"} for p in ports], **more}


def _finding(last: int, severity: str, title: str = "Something", **more) -> dict:
    return {"finding_id": "f-0001", "module": "red.recon_nmap", "type": "vulnerability",
            "severity": severity, "target": f"{NET}{last}", "title": title, "detail": "",
            "evidence": "", "timestamp": "2026-12-20T10:20:00Z", "tags": [], **more}


def _run(hosts, findings=(), day: int = 20, *, gateway: str = f"{NET}1", me: str = f"{NET}99",
         target: str = f"{NET}0/24", workflow: str = "quick_recon", **more) -> dict:
    return {"schema_version": 1, "run_id": f"2026-12-{day}_10-00_{workflow}_made-up",
            "workflow": workflow, "target": target, "started_at": f"2026-12-{day}T10:00:00Z",
            "finished_at": f"2026-12-{day}T10:20:00Z", "findings": list(findings),
            "assets": list(hosts), "stats": {
                "hosts_up": len(hosts), "scope": [target],
                "network": {"gateway": gateway, "scanner_ips": [me] if me else []}}, **more}


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_mod, "local_ips", lambda: set())
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    return cfg


_CLOCK = itertools.count(1_766_000_000)


def _write(cfg, run_id: str, text: str) -> None:
    """Each file is newer than all before it: the newest file is the latest scan."""
    path = cfg.results_dir / f"{run_id}.json"
    path.write_text(text, encoding="utf-8")
    now = next(_CLOCK)
    os.utime(path, (now, now))


def _save(cfg, *runs) -> None:
    for run in runs:
        _write(cfg, run["run_id"], json.dumps(run))


def _only(cfg, *runs) -> None:
    """These scans and no others."""
    for file in cfg.results_dir.iterdir():
        file.unlink()
    _save(cfg, *runs)


@pytest.fixture(scope="module")
def _signed_in(tmp_path_factory):
    """Starting the dashboard takes a second on the Pi, so all page tests share one."""
    cfg, password = Config(root=tmp_path_factory.mktemp("site")), "correct-horse-battery-staple"
    cfg.results_dir.mkdir(parents=True)
    browser = TestClient(create_app(cfg, DashConfig(
        user="admin", password_hash=hash_password(password), secret="fixed-test-secret-0123456789abcdef",
        readonly=False, path=cfg.root / "data" / "dashboard.json")))
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', browser.get("/login").text).group(1)
    browser.post("/login", data={"username": "admin", "password": password, "csrf": csrf},
                 follow_redirects=False)
    return cfg, browser


@pytest.fixture
def web(_signed_in, monkeypatch):
    """(config, browser) of a dashboard without a single scan."""
    monkeypatch.setattr(scope_mod, "local_ips", lambda: set())
    for file in _signed_in[0].results_dir.iterdir():
        file.unlink()
    return _signed_in


def _map(cfg, *runs, ref: str = "latest", **more) -> dict:
    _save(cfg, *runs)
    return topology_data.payload(cfg, ref, **more)


def _by_ip(data: dict) -> dict:
    return {h["ip"][len(NET):]: h for h in data["hosts"] + data["extra"]}


ROUTER = _host(1, "Router / gateway", [53, 80], vendor="TP-Link Systems Inc.")


# --- the router ------------------------------------------------------------- #
@pytest.mark.parametrize("hosts, gateway, ip, how, assumed", [
    ([ROUTER, _host(7, "Router / gateway")], f"{NET}7", "7", "known", False),
    ([_host(1), _host(7, "Router / gateway"), _host(9, "Wi-Fi access point")], "", "7", "type", False),
    ([_host(1), _host(7, "Router / gateway", device_confidence="low")], "", "7", "weak-type", True),
    ([_host(1), _host(5), _host(7)], "", "1", "dot1", True),
    ([_host(5), _host(7, "Server")], "", "", "", True),
], ids=["recorded", "recognised", "unsure", "first address", "none"])
def test_the_router_is_the_one_of_the_report(config, hosts, gateway, ip, how, assumed):
    """Page and report choose by one rule, and both say when it is only a guess."""
    data = _map(config, _run(hosts, gateway=gateway))
    said = report_map.build_network_map(
        [{"target": h["ip"], "kind": "host", "device_type": h["device_type"], "alive": True,
          "device_confidence": h["device_confidence"], "has_asset": True} for h in hosts],
        f"{NET}0/24", gateway_ip=gateway)
    router = data["router"]
    assert (router["ip"], router["how"], router["assumed"]) == (ip and NET + ip, how, assumed)
    assert (said["gateway_ip"] or "") == router["ip"]
    assert said["gateway_assumed"] is (assumed and bool(ip))
    assert [h["ip"] for h in data["hosts"] if h["role"] == "gateway"] == ([NET + ip] if ip else [])
    if assumed and ip:
        assert router["why"].startswith("A guess") and "probably" in data["texts"]["devices"]
    if not ip:
        assert "No router was recognised" in data["texts"]["devices"]
        assert "through the router" not in data["texts"]["devices"] + data["texts"]["internet"]


def test_a_router_that_did_not_answer_is_drawn_but_not_counted(config):
    data = _map(config, _run([_host(20, "Server"), _host(21, "Phone")]))
    assert [h["ip"] for h in data["hosts"]] == [f"{NET}20", f"{NET}21"]
    drawn = {h["ip"]: h for h in data["extra"]}
    assert drawn[f"{NET}1"]["role"] == "gateway" and drawn[f"{NET}99"]["role"] == "core"
    assert all(not h["found"] and h["href"] == "" for h in drawn.values()), "they have no page"
    assert data["texts"]["devices"].startswith("2 devices were found on 192.168.50.0/24")
    assert "This scan got no answer from it" in data["router"]["why"]


def test_a_router_that_nobody_asked_did_not_fail_to_answer(config):
    """The scan of a single device does not look at the router. The page said that it had not
    answered, which sounds as if it was broken."""
    one = _map(config, _run([_host(20, "Server")], target=f"{NET}20"))
    [router] = [h for h in one["extra"] if h["role"] == "gateway"]
    assert "This scan did not look at it" in one["router"]["why"]
    assert router["checked_note"] == "This scan did not look at it."
    assert one["texts"]["devices"].startswith("1 device was found on 192.168.50.0/24, and it reaches the internet through")
    run = _run([_host(20, "Server")], day=21, finished_at="")
    soon = _map(config, run, active={"run_id": run["run_id"], "started_at": 0})
    assert "This scan has not seen it yet" in soon["router"]["why"]


def test_what_is_said_about_two_networks_is_true_for_both(config):
    """The way to the internet is known for the network of the router. It was said of all the
    devices, and all of them were said to be on that network."""
    second = "192.168.60."
    hosts = [ROUTER, *(_host(n, "Server") for n in range(20, 26)),
             *({**_host(n, "Printer"), "ip": f"{second}{n}", "mac": f"02:00:5e:00:3c:{n:02x}"} for n in range(4, 8))]
    data = _map(config, _run(hosts, target=f"{NET}0/24, {second}0/24"))
    assert data["texts"]["devices"].startswith(
        f"11 devices were found: 7 on {NET}0/24 and 4 on {second}0/24. Those on {NET}0/24 reach the internet "
        f"through the router at {NET}1; how the others do is not known.")
    assert "How the others do is not known." in data["texts"]["internet"]
    assert {h["ip"].startswith(second) for h in data["hosts"] if h["elsewhere"]} == {True}, "a dashed line on the map"
    # The router is on a network of which the scan found nothing.
    far = _map(config, _run(hosts[-4:], day=21, target=f"{second}0/24"))["texts"]["devices"]
    assert "through the router" not in far


def test_groups_are_described_as_they_are_drawn(config):
    """"The biggest group is computers (3)" beside a label that said 4: the text left out what
    the map counts. And with one group only there is no biggest one."""
    say = lambda *hosts, **more: _map(config, _run(hosts, **more))
    one = say(ROUTER, _host(20, "Phone"), _host(21, "Phone"), me="")
    assert "All of the others belong to one group: phones and tablets, and no finding" in one["texts"]["devices"]
    alone = say(_host(20, "Phone"), _host(21, "Phone"), me="", gateway="")
    assert "All of them belong to one group: phones and tablets, and no finding" in alone["texts"]["devices"]
    none = say(ROUTER, _host(20, mac="00:11:22:00:32:01"), _host(21, mac="00:11:22:00:32:02"), me="")
    assert "None of the others could be identified, and no finding" in none["texts"]["devices"]
    single = say(ROUTER, _host(20, "Phone"), me="")["texts"]["devices"]
    assert "group" not in single and single.endswith("No finding needs attention.")
    mixed = say(ROUTER, *(_host(n, "Wi-Fi access point") for n in (2, 3, 4)), _host(20, "Server"), _host(30, "Phone"))
    [network] = [g for g in mixed["groups"] if g["key"] == "network"]
    assert network["count"] == 4 and mixed["extra"], "three access points and the appliance, which the scan did not list"
    assert "The biggest group is network equipment (4)" in mixed["texts"]["devices"]
    # Of two that are equally big one was called the biggest. Of three there is nothing to say.
    pairs = [_host(n, kind) for n, kind in enumerate(["Server", "Server", "Phone", "Phone", "Printer", "Printer"], 20)]
    level = say(ROUTER, *pairs[:5], me="")["texts"]["devices"]
    assert "The biggest groups are computers and servers (2) and phones and tablets (2), and no finding" in level
    three = say(ROUTER, *pairs, me="")["texts"]["devices"]
    assert "group" not in three and three.endswith("No finding needs attention.")
    lost = say(ROUTER, *(_host(n, mac=f"00:11:22:00:32:{n}") for n in (20, 21)), _host(30, "Phone"), me="")
    assert "The biggest group is “not identified” (2)" in lost["texts"]["devices"], "it is the name of the group"


# --- links and names -------------------------------------------------------- #
def test_a_link_goes_by_the_hardware_address(config):
    """Addresses move between devices, so a link by address could open the wrong page."""
    hosts = [ROUTER, _host(20, "Server", mac="02:00:5E:00:32:AA"), _host(21, "Server", [22], mac=""),
             _host(99, "Raspberry Pi", [22], mac=""),
             # a repeater puts its own hardware address on two devices behind it
             _host(30, "Printer", hostname="printer", mac=_mac(77)),
             _host(31, "IP camera", hostname="camera", mac=_mac(77))]
    data = _map(config, _run(hosts))
    keys = {ip: h["key"] for ip, h in _by_ip(data).items()}
    assert keys == {"1": _mac(1), "20": "02:00:5e:00:32:aa", "21": f"{NET}21", "99": "self",
                    "30": f"{NET}30", "31": f"{NET}31"}
    assert all(h["href"] == "/assets/" + h["key"] for h in data["hosts"])


def test_links_and_names_are_those_of_the_assets_page(config):
    """Two pages, one device: the same name, kind and group, and the link opens it. (When an
    older scan knew more about a device, the Assets page says so; the map is about one scan.)"""
    old = [ROUTER, _host(20, "NAS / file server", [445]), _host(40, "Phone", hostname="old-phone")]
    new = [ROUTER, _host(20, "NAS / file server", [445], hostname="storage.local", vendor="Synology Incorporated"),
           _host(2, "Home-automation hub (Home Assistant)", [8123]), _host(21, "Phone", vendor="Samsung Electronics Co.,Ltd"),
           _host(22, "Smart TV"), _host(23, vendor="Intel Corporate"), _host(24, mac="00:11:22:00:32:18"),
           _host(25, "Printer", mac="", hostname="Printer"), _host(99, "Raspberry Pi", [22], mac=""),
           _host(26, os_guess="lwIP 1.4.1 (embedded)"),            # only its system shows what it is
           _host(27, "Phone", hostname="phone-27", extra={"identity": {"names": [
               {"name": "Kitchen tablet", "source": "mdns"}]}})]
    data = _map(config, _run(old, day=13), _run(new))
    inventory = assets.build(config)
    rows = {d["key"]: d for g in asset_view.page(inventory)["groups"] for d in g["devices"]}
    assert len(data["hosts"]) == len(new)
    for h in data["hosts"]:
        there = rows[h["key"]]
        assert (h["name"], h["href"], h["kind"], h["group"]) == \
               (there["title"], there["href"], there["kind"], there["group"])
        assert assets.find(inventory, h["key"])["key"] == h["key"], "the link opens this device"


def test_an_old_scan_without_hardware_addresses_has_the_owner_s_names_too(config):
    """Only the inventory knows from the other scans whose address it was."""
    config.root.joinpath("data", "state").mkdir(parents=True, exist_ok=True)
    device_names.save(config, _mac(20), "Media box")
    device_names.save(config, f"{NET}21", "Somebody else")       # another device, once there
    before = _run([ROUTER, _host(20, "Server", hostname="srv-20", mac=""),
                   _host(21, "Printer", hostname="lp", mac=""), _host(22, "Smart TV", [8009], mac="")],
                  day=13)
    _map(config, before, _run([ROUTER, *(_host(n, mac=_mac(n)) for n in (20, 21, 22))]))
    data = topology_data.payload(config, before["run_id"])
    assert _by_ip(data)["21"]["name"] == "Somebody else"
    devices = assets.build(config)["hosts"]
    rows = _by_ip(topology_data.with_keys(data, devices, device_names.load(config)))
    assert {ip: (rows[ip]["key"], rows[ip]["names"]) for ip in ("20", "21", "22")} == {
        "20": (_mac(20), ["Media box", "srv-20"]), "21": (_mac(21), ["lp"]), "22": (_mac(22), [])}
    assert [(rows[ip]["name"], rows[ip]["named"]) for ip in ("20", "21")] == [
        ("Media box", True), ("lp", True)]
    assert rows["22"]["name"] == _by_ip(data)["22"]["name"] and not rows["22"]["named"]


def test_the_name_the_owner_gave_comes_first_and_stays_with_the_device(config):
    config.root.joinpath("data", "state").mkdir(parents=True, exist_ok=True)
    device_names.save(config, _mac(20), "Media box")
    device_names.save(config, f"{NET}20", "Somebody else")       # given while it had no other key
    device_names.save(config, f"{NET}21", "Old plotter")
    hosts = [ROUTER, _host(20, "Server", hostname="srv-20"), _host(21, "Printer", [9100], mac="")]
    named = _by_ip(_map(config, _run(hosts)))
    assert named["20"]["name"] == "Media box" and named["20"]["names"] == ["Media box", "srv-20"]
    assert named["21"]["name"] == "Old plotter" and named["21"]["named"]
    # Later another device has the address .20: the name went with the hardware address.
    moved = [ROUTER, _host(20, "Phone", mac=_mac(50)), _host(60, "Server", mac=_mac(20))]
    later = _by_ip(_map(config, _run(moved, day=21)))
    assert later["60"]["name"] == "Media box"
    assert later["20"]["name"] == "Phone or tablet" and not later["20"]["named"]


# --- findings --------------------------------------------------------------- #
def test_medium_or_worse_needs_attention(config):
    hosts = [ROUTER, *(_host(n, "Server", [22]) for n in range(20, 26))]
    levels = {20: "info", 21: "low", 22: "medium", 23: "high", 24: "critical"}
    data = _map(config, _run(hosts, [_finding(n, s) for n, s in levels.items()]))
    assert {ip: h["worst"] for ip, h in _by_ip(data).items() if h["found"]} == \
        {"1": "", **{str(n): s for n, s in levels.items()}, "25": ""}
    assert "3 devices need attention" in data["texts"]["devices"]
    assert data["texts"]["risk"] == ("3 devices need attention (1 critical, 1 high, 1 medium). 2 have only minor "
                                     "findings and 2 have none.")
    # the page's script and the Assets page draw the line at the same place
    assert set(topology_data.ATTENTION) == {"critical", "high", "medium"}
    assert asset_view.ATTENTION_FROM == "medium"
    assert "var BAD = { critical: 1, high: 1, medium: 1 };" in SCRIPT.read_text(encoding="utf-8")


def test_the_worst_findings_come_first_and_all_are_counted(config):
    found = [_finding(20, s, f"Finding {n}") for n, s in enumerate(
        ["info", "low", "info", "critical", "low", "medium", "info"])]
    note = _finding(20, "high", "The port scan ran out of time", type="scan_timeout")
    row = _by_ip(_map(config, _run([ROUTER, _host(20, "Server")], [*found, note])))["20"]
    assert [f["severity"] for f in row["findings"]] == ["critical", "medium", "low", "low", "info"]
    assert row["findings_total"] == 7, "a note of the scan about itself is not a finding"


def test_an_unchecked_device_is_not_called_clean(config):
    """No finding on a device whose ports nobody could test proves nothing."""
    run = _run([ROUTER, _host(20, "Phone")])
    run["stats"]["recon"] = {"hosts_port_scanned": 1, "not_port_scanned": [f"{NET}20"]}
    data = _map(config, run)
    rows = _by_ip(data)
    assert rows["1"]["checked"] == "scanned" and rows["20"]["checked"] == "not_scanned"
    assert "did not answer the port scan" in rows["20"]["checked_note"]
    assert "The ports of 1 device could not be checked" in data["texts"]["risk"]

    # Something overheard about such a device tells as little about its ports. It was then counted
    # as one with "only minor findings", and not as one that nobody could check.
    heard = {"module": "blue.passive_intel", "type": "observed"}
    run = _run([ROUTER, *(_host(n, "Phone") for n in (20, 21, 22))], [
        _finding(1, "low"), _finding(21, "info", **heard), _finding(22, "medium", **heard)], day=21)
    run["stats"]["recon"] = {"hosts_port_scanned": 1, "not_port_scanned": [f"{NET}{n}" for n in (20, 21, 22)]}
    assert _map(config, run)["texts"]["risk"] == (
        "1 device needs attention (1 medium). 1 has only minor findings. The ports of 3 devices could not be "
        "checked; they may still have problems.")
    assert "3 hosts were not assessed" in risk.grade_run(run)["reason"], "the same number as in the report"

    # A scan that only listens or only looks for devices does not try to, and an old one does not
    # say why it has no result. One device that did not answer is enough for "could not be".
    heard, found = ({**_host(20, "Phone"), "extra": e} for e in ({"observed_by": "zeek"}, {"discovery": {"by": ["arp"]}}))
    silent, only_found = _host(21, "Phone"), {"recon": {"hosts_port_scanned": 0, "hosts_alive": 2}}
    failed = {"recon": {"hosts_port_scanned": 0, "not_port_scanned": [f"{NET}21"]}}
    for day, (hosts, stats, said) in enumerate([
            ([heard, {**silent, "extra": heard["extra"]}], {}, "This scan has no port results for 2 devices; they"),
            ([found, {**silent, "extra": found["extra"]}], only_found, "This scan has no port results for 2 devices; they"),
            ([heard], {}, "This scan has no port results for 1 device; it"),
            ([heard, silent], failed, "The ports of 2 devices could not be checked; they")], 22):
        run = _run(hosts, day=day)
        run["stats"].update(stats)
        assert _map(config, run)["texts"]["risk"] == \
            f"No device has a finding of medium severity or higher. {said} may still have problems."


def test_the_wifi_of_the_router_is_the_routers(config):
    """In the report an open Wi-Fi of the owner counts for the router. The map said "No device has a
    finding of medium severity or higher", because the radio has an address of its own."""
    neighbour = _own_wifi("high", target="02:00:5e:00:78:01", tags=["wireless"])
    before, now = _pair(found=[_finding(1, "low", "Old software"), _own_wifi("medium"), neighbour])
    data = _map(config, before, now)
    router = _by_ip(data)["1"]
    assert [f["title"] for f in router["findings"]] == ["Open Wi-Fi network: home", "Old software"]
    assert router["findings_total"] == len(risk.grade_run(now)["hosts"][f"{NET}1"]["findings"]) == 2
    assert data["texts"]["risk"].startswith("1 device needs attention (1 medium). 5 have none.")
    assert data["texts"]["changes"] == "1 known device has a new finding that needs attention."
    assert router["change"]["notes"][0] == "New medium finding: Open Wi-Fi network: home."
    # But it says nothing about the ports of the router.
    now["findings"], now["assets"][0] = [_own_wifi("medium")], _host(1, "Router / gateway")
    now["stats"]["recon"].update(hosts_port_scanned=5, not_port_scanned=[f"{NET}1"])
    assert "The ports of 1 device could not be checked" in _map(config, now)["texts"]["risk"]


def test_an_open_wifi_on_5_ghz_is_the_routers_and_new_only_when_somebody_had_listened(config):
    radio = {"ip": _own_wifi("medium")["target"], "kind": "wifi_ap", "alive": True, "ssid": "home",
             "channel": "36", "encryption": "OPEN"}
    before, now = _pair(found=[_own_wifi("medium")])
    now["assets"].append(radio)
    now["stats"]["wifi"] = {"bands": {"2.4": "listened", "5": "searched"}, "channels": {"5": [36, 40]}}
    data = _map(config, before, now)
    assert [f["title"] for f in _by_ip(data)["1"]["findings"]] == ["Open Wi-Fi network: home"]
    assert "new finding" not in data["texts"]["changes"]
    before["stats"]["wifi"] = now["stats"]["wifi"]
    assert _map(config, before, now)["texts"]["changes"] == \
        "1 known device has a new finding that needs attention."


# --- what changed ----------------------------------------------------------- #
def _two_scans() -> tuple:
    before = [ROUTER, _host(20, "NAS / file server", [22, 445]), _host(21, "Phone", hostname="tablet"),
              _host(22, "Printer", [9100]), _host(23, "IP camera", [80])]
    after = [ROUTER, _host(20, "NAS / file server", [22, 5000]), _host(90, "Phone", mac=_mac(21), hostname="tablet"),
             _host(23, "IP camera", [80]), _host(24, "Smart TV", [8008])]
    runs = _run(before, day=13), _run(after)
    for run in runs:             # a port that was not even tried is not "closed"
        run["stats"]["recon"] = {"hosts_port_scanned": len(run["assets"]), "ports": "all 65535 ports"}
    return runs


def test_changes_since_the_earlier_scan(config):
    data = _map(config, *_two_scans())
    changes = data["changes"]
    assert changes["available"] and changes["compared"]["run_id"].startswith("2026-12-13")
    # Findings are counted too now: a scan with a new critical one said "Nothing changed".
    assert changes["counts"] == {"new": 1, "finding": 0, "ports": 1, "moved": 1, "back": 0, "resolved": 0, "missing": 1}
    rows = {ip: h["change"]["state"] for ip, h in _by_ip(data).items() if h["found"]}
    assert rows == {"1": "same", "20": "ports", "23": "same", "24": "new", "90": "moved"}
    nas = _by_ip(data)["20"]
    assert nas["change"]["opened"] == ["5000"] and nas["change"]["closed"] == ["445"]
    assert [s["port"] for s in nas["services"] if s["change"] == "new"] == [5000]
    [ghost] = changes["missing"]
    assert ghost["ip"] == f"{NET}22" and ghost["id"] == f"was-{NET}22" and not ghost["found"]
    assert ghost["href"] == f"/assets/{_mac(22)}"
    assert "Not seen in this scan" in ghost["change"]["notes"][0]
    assert data["texts"]["changes"] == ("1 device is new, 1 device was not seen in this scan, 1 device has "
                                        "changes in its open ports and 1 device has a new address.")
    # A device that does not answer may only be asleep.
    said = json.dumps(data).lower()
    assert "gone" not in said and "removed" not in said and "disappeared" not in said


def _three_scans() -> tuple:
    """The phone and the camera were asleep during the second one."""
    tv = _host(40, "Smart TV", [8008])
    first = _run([ROUTER, tv, _host(41, "Phone", hostname="tablet"), _host(42, "IP camera", [80]),
                  _host(43, "Phone")], day=10)
    third = _run([ROUTER, tv, _host(51, "Phone", mac=_mac(41), hostname="tablet"), _host(42, "IP camera", [80, 23]),
                  _host(44, "Printer", [9100])])
    runs = first, _run([ROUTER, tv], day=15), third
    for run in runs:
        run["stats"]["recon"] = {"hosts_port_scanned": len(run["assets"]), "ports": "all 65535 ports"}
    return runs


def test_a_device_the_earlier_scan_missed_is_back_not_new(config):
    """The map and the report read this from the same change engine, with the same scans."""
    runs = _three_scans()
    data = _map(config, *runs)
    rows = {ip: h["change"] for ip, h in _by_ip(data).items() if h["found"]}
    assert data["changes"]["compared"]["run_id"] == runs[1]["run_id"], "still the scan just before it"
    assert {ip: c["state"] for ip, c in rows.items()} == {
        "1": "same", "40": "same", "42": "ports", "44": "new", "51": "back"}
    [said] = rows["51"]["notes"]
    assert "It is back" in said and "10 December" in said and f"at {NET}41" in said
    assert rows["42"]["opened"] == ["23"] and "It is back" in rows["42"]["notes"][0]
    # The camera is back with another open port. It has the mark of the ports, but it is counted
    # under both now: "1 device is back" was one too few.
    assert data["changes"]["counts"] == {"new": 1, "finding": 0, "ports": 1, "moved": 0, "back": 2, "resolved": 0, "missing": 0}
    assert data["texts"]["changes"] == ("1 device is new, 2 devices are back and 1 device has changes in its "
                                        "open ports.")
    report = baseline.compute_changes(runs[2], runs[1], [runs[0]])
    assert report["new_hosts"] == [f"{NET}44"]
    assert [h["host"] for h in report["returned_hosts"]] == [f"{NET}42", f"{NET}51"]


def test_other_software_on_a_port_is_a_change(config):
    runs = [_run([ROUTER, *(_host(n, "Server", [22]) for n in (20, 21))], day=day) for day in (13, 20)]
    for run, version in zip(runs, ("9.2p1", "10.0p2")):
        run["assets"][1]["ports"][0].update(product="OpenSSH", version=version)
    data = _map(config, *runs)
    change = _by_ip(data)["20"]["change"]
    assert change["state"] == "ports" and not change["opened"] and not change["closed"]
    assert change["notes"] == ["Port 22 now runs OpenSSH 10.0p2 (before: OpenSSH 9.2p1)."]
    assert data["texts"]["changes"] == "1 device has changes in its open ports."
    for port in runs[1]["assets"][2]["ports"]:
        port.update(product="OpenSSH")                         # only now recognised, not changed
    assert _by_ip(_map(config, runs[1]))["21"]["change"]["state"] == "same"


SIX = [ROUTER, *(_host(n, "Server", [22]) for n in range(20, 25))]


def _pair(after=SIX, found=(), before=(), earlier=SIX, **more) -> tuple:
    """Two scans that tried every port and made all their checks: one that saw `earlier` with the
    findings `before`, and a later one that saw `after` with the findings `found`."""
    runs = _run(earlier, before, day=13), _run(after, found, **more)
    for run in runs:
        run["stats"]["recon"] = {k: len(run["assets"]) for k in ("hosts_alive", "hosts_port_scanned")} | {"ports": "all 65535 ports"}
        run["stats"]["steps"] = [{"module": m, "status": "ran"} for m in ("red.recon_nmap", "red.detect", "red.wifi_scan")]
    return runs


def _on_port(last: int, severity: str, title: str = "Old software", port: int = 22) -> dict:
    """A finding about a port that both scans looked at. It stays as long as the port is open."""
    return _finding(last, severity, title, finding_id=f"f-{port}", type="risky_service", evidence=f"{port}/tcp open")


def _weak(last: int, severity: str, title: str = "Default password") -> dict:
    """A finding of the checks behind the port. It can go while the port stays open."""
    return {**_on_port(last, severity, title), "module": "red.detect", "type": "weak_login"}


def _cve(last: int, severity: str, *tags) -> dict:
    """How bad a known vulnerability is, and whether it is exploited, comes from lists that change."""
    return {**_on_port(last, severity, "CVE-2021-44142 in Samba 4.13.2"), "module": "blue.vuln_match", "type": "vuln",
            "tags": ["vuln", "cve:CVE-2021-44142", *tags]}


def _own_wifi(severity: str, **more) -> dict:
    """About the router's own Wi-Fi. Its radio has another hardware address than the router."""
    return {**_finding(1, severity, "Open Wi-Fi network: home"), "module": "red.wifi_scan", "type": "wifi_open",
            "target": "02:00:5e:00:77:01", "tags": ["wireless", "own_network"], **more}


def _active(run: dict) -> dict:
    """What the dashboard knows about a scan that runs right now."""
    return {"run_id": run["run_id"], "started_at": 0}


def test_nothing_changed_is_only_said_when_it_is_known(config):
    """It was said as well of a scan that had only begun, that was stopped, or that could not
    look at the ports."""
    same = _map(config, *_pair())
    assert same["texts"]["changes"] == "Nothing changed: the same devices with the same open ports."
    assert same["changes"]["notes"] == same["notes"] == []

    before, now = _pair(SIX[:3], finished_at="")
    del now["stats"]["recon"]                                  # that is written when it is done
    begun = _map(config, before, now, active=_active(now))
    assert begun["run"]["running"] and begun["changes"]["missing"] == [], "not seen yet is not missing"
    assert begun["texts"]["changes"] == "This scan is still running: no change so far on the 3 devices it has found."
    assert begun["changes"]["notes"] == ["This scan has not looked for 3 devices of the earlier one yet, so nothing is said about them."]
    assert "still running" in begun["notes"][0]
    now["assets"].append(_host(30, "Printer"))
    assert _map(config, now, active=_active(now))["texts"]["changes"] == "So far, 1 device is new."

    before, now = _pair(SIX[:3])
    now["stats"]["status"] = "stopped"
    stopped = _map(config, before, now)
    assert stopped["texts"]["changes"] == "No change was found on the 3 devices that both scans saw, but this scan is incomplete."
    assert stopped["notes"] == ["This scan is incomplete (was stopped early), so devices may be missing from the map."]
    assert not any("incomplete" in n for n in stopped["changes"]["notes"]), "once is enough"

    quiet = [*SIX[:2], _host(21, "Server")]
    before, now = _pair(quiet, earlier=quiet)
    now["stats"]["recon"].update(hosts_port_scanned=2, not_port_scanned=[f"{NET}21"], sweep_timed_out=[f"{NET}20"])
    blind = _map(config, before, now)
    assert blind["texts"]["changes"] == ("No change was found: the same devices, and the same open ports wherever they "
                                         "could be checked.")
    assert _by_ip(blind)["20"]["change"]["notes"] == ["No change is known, but not all of its ports were checked."]
    assert _by_ip(blind)["21"]["change"]["notes"] == ["No change is known, but this scan has no port results for it."]

    others = _map(config, *_pair([_host(n, "Server", [22]) for n in (70, 71)]))
    assert "Nothing changed" not in others["texts"]["changes"]


def test_a_new_finding_is_a_change(config):
    """"Nothing changed" was the headline above a new critical finding."""
    bad = _map(config, *_pair(found=[_on_port(20, "critical", "Anybody can log in")]))
    assert bad["texts"]["changes"] == "1 known device has a new finding that needs attention."
    change = _by_ip(bad)["20"]["change"]
    assert (change["state"], change["alarm"]) == ("finding", "critical") and bad["changes"]["counts"]["finding"] == 1
    assert change["notes"] == ["New critical finding: Anybody can log in."]

    # One that was there before is not news, however bad.
    known = [_on_port(20, "critical", "Anybody can log in")]
    old = _map(config, *_pair(found=known, before=known))
    assert old["texts"]["changes"].startswith("Nothing changed")
    assert _by_ip(old)["20"]["worst"] == "critical" and _by_ip(old)["20"]["change"]["alarm"] == ""

    before, now = _pair(before=[_weak(20, "critical", "Anybody can log in")])
    solved = _map(config, before, now)
    assert solved["texts"]["changes"] == "An earlier finding is no longer reported on 1 device."
    change = _by_ip(solved)["20"]["change"]
    assert change["state"] == "resolved" and change["notes"] == ["No longer reported (critical): Anybody can log in."]
    # "So far, An earlier finding ..." had a capital in the middle.
    now["finished_at"] = ""
    assert _map(config, now, active=_active(now))["texts"]["changes"] == \
        "So far, an earlier finding is no longer reported on 1 device."

    small = _map(config, *_pair(found=[_on_port(20, "info", "A remark")]))
    assert small["texts"]["changes"] == "The same devices with the same open ports. Only minor findings differ, on 1 device."
    assert _by_ip(small)["20"]["change"]["state"] == "same"

    # A new device that needs attention is said to.
    guest = _map(config, *_pair([*SIX, _host(30, "Server", [22])], found=[_on_port(30, "high")]))
    assert guest["texts"]["changes"] == "1 device is new (1 needs attention)."
    change = _by_ip(guest)["30"]["change"]
    assert change["state"] == "new" and change["alarm"] == "high" and "It needs attention" in change["notes"][1]


def test_a_finding_that_became_worse_is_a_change(config):
    """"Nothing changed" was said when a known vulnerability became critical and was exploited."""
    def since(before, found):
        data = _map(config, *_pair(before=before, found=found))
        return data["texts"]["changes"], _by_ip(data)["20"]["change"]

    said, change = since([_cve(20, "medium")], [_cve(20, "critical", "kev")])
    assert said == "1 known device has a finding that became worse."
    assert (change["state"], change["alarm"]) == ("finding", "critical")
    assert change["notes"] == ["This finding is critical now (before: medium): CVE-2021-44142 in Samba 4.13.2."]

    said, change = since([_cve(20, "high")], [_cve(20, "high", "kev")])
    assert said == "1 known device has a finding that became worse." and change["alarm"] == "high"
    assert change["notes"] == ["Now known to be exploited by attackers: CVE-2021-44142 in Samba 4.13.2."]

    said, _change = since([_cve(20, "medium")], [_cve(20, "high"), _on_port(21, "high")])
    assert said == "2 known devices have a new or worse finding that needs attention."
    said, change = since([_cve(20, "info")], [_cve(20, "low")])
    assert said == "The same devices with the same open ports. Only minor findings differ, on 1 device."
    assert change["state"] == "same" and change["notes"][0].startswith("This finding is low now (before: info)")
    low, high = ([_on_port(20, severity, port=n) for n in range(1, 7)] for severity in ("low", "high"))
    assert since(low, high)[1]["notes"][-1] == "And 2 more that became worse."
    assert since(low[:1], high)[1]["notes"][-1] == "And 1 more new finding and 1 more that became worse."
    assert since([_cve(20, "high", "kev")], [_cve(20, "high", "kev")])[0].startswith("Nothing changed")
    assert since([_cve(20, "high")], [_cve(20, "low")])[0].startswith("Nothing changed"), "it is less severe now"

    both = since([_cve(20, "low"), _on_port(20, "low")], [_on_port(20, "medium"), _cve(20, "critical")])[1]
    assert both["alarm"] == "critical", "the mark has the colour of the worst one"
    guest = _pair([*SIX, _host(30, "Server", [22])], [_cve(20, "high"), _on_port(30, "high")], [_cve(20, "low")])
    assert _map(config, *guest)["texts"]["changes"] == \
        "1 device is new (1 needs attention) and 1 known device has a finding that became worse."


def test_worse_than_when_it_was_last_checked(config):
    """The scan in between had not matched vulnerabilities. So the one that became critical was not
    new, and it was not worse either: "Nothing changed"."""
    first, now = _pair(before=[_cve(20, "high")], found=[_cve(20, "critical", "kev")])
    for run in (first, now):
        run["stats"]["steps"].append({"module": "blue.vuln_match", "status": "ran"})
    between = {**_pair()[0], "run_id": "2026-12-16_10-00_quick_recon_made-up", "started_at": "2026-12-16T10:00:00Z"}
    data = _map(config, first, between, now)
    assert data["changes"]["compared"]["run_id"] == between["run_id"]
    assert data["texts"]["changes"] == "1 known device has a finding that became worse."
    change = _by_ip(data)["20"]["change"]
    assert (change["state"], change["alarm"]) == ("finding", "critical")
    assert change["notes"] == ["This finding is critical now (before: high): CVE-2021-44142 in Samba 4.13.2."]


def test_a_wifi_that_is_safe_now_was_the_former_routers(config):
    radio = {"ip": "02:00:5e:00:77:01", "kind": "wifi_ap", "alive": True, "ssid": "home"}
    before, now = _pair(before=[_own_wifi("medium")])
    before["assets"].append({**radio, "encryption": "OPEN"})
    now["assets"].append({**radio, "encryption": "WPA2"})
    now["stats"]["network"]["gateway"] = f"{NET}20"                 # another router was put in
    data = _map(config, before, now)
    assert data["texts"]["changes"] == "An earlier finding is no longer reported on 1 device."
    assert _by_ip(data)["1"]["change"]["notes"] == ["No longer reported (medium): Open Wi-Fi network: home."]
    # It is still open, and only took for somebody else's this time.
    now["assets"][-1].update(encryption="OPEN", extra={"network": "neighbour"})
    data = _map(config, now)
    assert {h["change"]["state"] for h in data["hosts"]} == {"same"}


def test_open_problems_are_not_resolved_by_a_scan_that_has_not_reported_yet(config):
    """A scan saves its ports as it goes, and the findings about them at the end. While it ran, or
    after it had died, everything that the scan before it had found was "no longer reported"."""
    before, now = _pair(before=[_on_port(20, "critical"), _on_port(21, "high")], finished_at="")
    now["stats"]["steps"] = [{"module": "red.recon_nmap", "status": "running"}]
    running = _map(config, before, now, active=_active(now))
    assert running["texts"]["changes"] == "This scan is still running: no change so far on the 6 devices it has found."
    dead = _map(config, now)
    assert dead["texts"]["changes"] == "No change was found on the 6 devices that both scans saw, but this scan is incomplete."
    for data in (running, dead):
        assert {h["change"]["state"] for h in data["hosts"]} == {"same"} and data["changes"]["counts"]["resolved"] == 0
    del now["stats"]["recon"]                # cut off earlier: what it did is recorded at the end too
    now["assets"] = [{**a, "extra": {"discovery": {"by": ["arp"]}}} for a in now["assets"]]
    notes = _by_ip(_map(config, now))["22"]["change"]["notes"]
    assert notes == ["No change is known, but not all of its ports were checked."], "it has an open port"


def test_the_worst_new_finding_is_told_first(config):
    """The notes were in the order of the file and cut after four, so a critical finding behind
    seven remarks was not mentioned."""
    hosts = [ROUTER, _host(20, "Server", range(1, 10))]
    found = [*(_on_port(20, "info", f"Remark {n}", n) for n in range(1, 8)), _on_port(20, "critical", "Taken over", 9)]
    change = _by_ip(_map(config, *_pair(hosts, found, earlier=hosts)))["20"]["change"]
    assert change["notes"][0] == "New critical finding: Taken over." and change["alarm"] == "critical"
    assert change["notes"][1:] == [*(f"New finding: Remark {n}." for n in (1, 2, 3)), "And 4 more new findings."]


def test_the_appliance_is_never_new(config):
    """It does not scan itself, so that an earlier scan did not list it says nothing."""
    before, after = _two_scans()
    del before["stats"]["network"]               # an old scan, which did not say who made it
    after["assets"].append(_host(99, "Raspberry Pi", [22], mac=""))
    assert f"{NET}99" in baseline.compute_changes(after, before)["new_hosts"]
    data = _map(config, before, after)
    assert _by_ip(data)["99"]["role"] == "core" and _by_ip(data)["99"]["change"]["state"] == "same"
    assert data["changes"]["counts"]["new"] == 1


def test_the_scan_to_compare_with_is_chosen_by_time(config):
    """The last of the same kind before it, by the moment it started, however that is
    written; never one without a start. The report compares with the same one."""
    hosts = [ROUTER, _host(20, "Server")]
    runs = [_run(hosts, day=day) for day in (11, 12, 13)] + [_run(hosts, day=14, workflow="full_audit")]
    runs[0]["started_at"] = "2026-12-20T09:30:00+00:00"
    runs[1]["started_at"] = "2026-12-20T10:30:00+02:00"          # an hour earlier than that
    runs[2]["started_at"] = "not known"
    runs[3]["started_at"] = "2026-12-20T09:50:00+00:00"          # the last one, of another kind
    now = _run(hosts)
    assert not _map(config, runs[2], now)["changes"]["available"]
    assert _map(config, *runs, now)["changes"]["compared"]["run_id"] == runs[0]["run_id"]
    assert baseline.select_previous(now, runs)[0] is runs[0]


def test_a_scan_that_only_listened_is_no_measure(config):
    """It overheard two devices, so all others would look new to the next kind of scan."""
    heard = _run([{**_host(n, ""), "extra": {"observed_by": "zeek"}} for n in (20, 21)], day=19,
                 workflow="traffic_watch")
    data = _map(config, heard, _run([ROUTER, _host(20, "Server"), _host(22, "Printer")]))
    assert not data["changes"]["available"] and data["changes"]["counts"]["new"] == 0


def test_nothing_is_compared_without_an_earlier_scan_of_the_target(config):
    first = _map(config, _run([ROUTER, _host(20, "Server")]))
    other = _run([_host(1), _host(20)], day=12, target="10.20.30.0/24")
    stopped = _run([_host(1), _host(22)], day=13)
    stopped["stats"]["status"] = "stopped"
    second = _map(config, other, stopped, _run([ROUTER, _host(20, "Server")]))
    for data in (first, second):
        assert not data["changes"]["available"] and data["changes"]["missing"] == []
        assert "no earlier comparable scan" in data["texts"]["changes"]
        assert all(h["change"] is None for h in data["hosts"])


def test_another_kind_of_scan_is_compared_with_a_remark(config):
    before, after = _two_scans()
    before["workflow"] = "full_spectrum"
    changes = _map(config, before, after)["changes"]
    assert changes["available"] and not changes["compared"]["same_workflow"]
    assert any("different kinds" in n for n in changes["notes"])


# --- only what the scan really saw ------------------------------------------ #
def test_only_devices_of_this_network_are_drawn(config):
    data = _map(config, _run([
        ROUTER, _host(20, "Server"), {"ip": f"{NET}21", "alive": True},         # only marked "up"
        {"ip": "2001:db8::20", "alive": True, "mac": _mac(20)}, {"ip": "", "mac": _mac(30), "kind": "wifi_client"},
        {"ip": "203.0.113.9", "alive": True, "hostname": "elsewhere"}]))
    assert [h["ip"] for h in data["hosts"]] == [f"{NET}1", f"{NET}20"]
    notes = " ".join(data["notes"])
    assert "1 more address is listed" in notes and "1 address outside the scanned network" in notes


def test_ipv6_devices_are_counted_out_loud(config):
    """The map is about IPv4. A device that answered at an IPv6 address was left out in silence."""
    six = [{**_host(n, "Web server", [80]), "ip": f"fd00::{n}"} for n in (70, 71)]
    run = _run([ROUTER, _host(20, "Server"), six[0]], target=f"{NET}0/24,fd00::/120")
    alone = _run(six, day=21, target="fd00::/120", gateway="", me="")
    run["stats"]["scope"], alone["stats"]["scope"] = [f"{NET}0/24", "fd00::/120"], ["fd00::/120"]
    data = _map(config, run)
    assert [h["ip"] for h in data["hosts"]] == [f"{NET}1", f"{NET}20"]
    assert data["notes"] == ["1 more device has only an IPv6 address, which this map does not draw. The asset page lists it."]
    only = _map(config, alone, ref=alone["run_id"])
    assert only["empty"]["key"] == "ipv6" and "does not draw" in only["empty"]["text"]
    assert "without an IPv4 address" in topology_data.payload(config)["notes"][0], "the one before it is shown"


def test_kinds_have_a_group_an_icon_and_words(config):
    types = {"router": "Router / gateway", "camera": "IP camera", "phone": "Phone", "media": "Smart TV",
             "printer": "Printer", "server": "NAS / file server", "unknown": ""}
    data = _map(config, _run([_host(10 + n, t, mac=f"00:11:22:00:32:0{n}")
                              for n, t in enumerate(types.values())], gateway=""))
    assert [h["kind"] for h in data["hosts"]] == list(types)
    for h in data["hosts"]:
        about = data["kinds"][h["kind"]]
        assert about["icon"] and about["about"].endswith(".") and about["group"] == h["group"]
    drawn = {g["key"]: g["count"] for g in data["groups"]}
    assert sum(drawn.values()) + 1 == len(data["hosts"]) + len(data["extra"]), "all but the router"


# --- files that are not what they should be --------------------------------- #
ODD = ['{"cut": "of', "", "null", "[]", '"text"', "{}", '{"assets": {"a": 1}, "findings": 7, "stats": []}',
       '{"assets": [1, null, "x", [], {"ip": 5}, {"ip": "192.168.50.7", "ports": 9, "open_ports": "80", "extra": [1], '
       '"mac": 12, "hostname": {"a": 1}}], "findings": [3, {"target": ["x"], "severity": 9}], "finished_at": 5, "target": null}',
       '{"assets": [{"ip": "192.168.50.7", "hostname": "x", "ports": [{"port": "a"}, 3, {"port": 99999999}]}]}']


def test_an_odd_file_never_breaks_the_page(web):
    config, browser = web
    for text in ODD:
        _write(config, "2026-12-22_10-00_odd_made-up", text)
        page, data = browser.get("/topology"), browser.get("/api/topology").json()
        assert page.status_code == 200, text
        if "192.168.50.7" in text:
            assert [h["ip"] for h in data["hosts"]] == [f"{NET}7"], text
            continue
        assert data["hosts"] == [] and data["empty"]["title"] in page.text, text
        # With a good scan before it, that one is shown, and the page says so. One that does
        # not tell when it started still has the time in its name.
        _save(config, _run([ROUTER, _host(20, "Server")]))
        for start in ("{", '{"run_id": "2026-12-22_10-00_odd_made-up", "workflow": "odd", "target": "", '
                           '"started_at": "2026-12-22T10:00:00Z", '):
            dated = text.replace("{", start, 1)
            _write(config, "2026-12-22_10-00_odd_made-up", dated)
            page, data = browser.get("/topology"), browser.get("/api/topology").json()
            assert page.status_code == 200 and len(data["hosts"]) == 2, dated
            assert len(data["notes"]) == 1 and data["notes"][0] in page.text, dated
            assert data["notes"][0].startswith("The newest result file cannot be read" if start == "{"
                                               else "The newest"), dated
        _write(config, "2026-12-18_10-00_odd_made-up", text)      # an old one is no news
        (config.results_dir / "2026-12-22_10-00_odd_made-up.json").unlink()
        assert browser.get("/api/topology").json()["notes"] == [], text
        for file in config.results_dir.iterdir():
            file.unlink()


def test_half_a_character_does_not_cost_the_page(web):
    """JSON can hold one half of a character that takes two, and no browser can be sent that. In
    the name of the earlier scan or in the maker of one device, it was an error 500."""
    config, browser = web
    whole = {"ip", "mac", "target", "scope", "gateway", "scanner_ips", "started_at", "kind", "state", "proto", "severity"}

    def halved(value, key=""):
        if isinstance(value, dict):
            return {k: halved(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [halved(v, key) for v in value]
        return value + "\ud800" if isinstance(value, str) and key not in whole else value
    before, after = _home()
    before["stats"]["recon"]["ports"] = "top-100 ports"                          # there is a remark about that
    after["assets"][1].update(vendor="Synology Incorporated", hostname="")
    after["assets"][1]["ports"][0].update(service="ssh", product="OpenSSH", version="9.2p1")
    for run in (before, after):
        _write(config, run["run_id"], json.dumps(halved(run)))
    page, data = browser.get("/topology"), browser.get("/api/topology")
    assert page.status_code == data.status_code == 200
    assert data.json()["changes"]["available"] and data.json()["changes"]["notes"] and len(data.json()["hosts"]) == 10
    for field in ("run_id", "workflow", "started_at", "finished_at", "target"):
        for odd in (before, after):
            for run in (before, after):
                _write(config, run["run_id"], json.dumps({**run, field: run[field] + "\ud800" * (run is odd)}))
            assert browser.get("/topology").status_code == 200, field


def test_an_empty_map_says_why(config):
    assert topology_data.payload(config)["empty"]["key"] == "none"
    assert topology_data.payload(config, "2026-01-01_00-00_deleted")["empty"]["key"] == "missing"
    radio, nothing = _run([{"mac": _mac(5), "kind": "wifi_ap"}]), _run([], day=22)
    # Without an end, a scan is still running or it was cut off. "Devices appear here as soon as
    # it finds them" was said of both, so a file that a power cut left behind promised them for ever.
    cut, running = _run([], day=21, finished_at=""), _run([], day=23, finished_at="")
    for run, key in ((radio, "radio"), (cut, "cut"), (nothing, "nothing"), (running, "unfinished")):
        empty = _map(config, run, ref=run["run_id"], active=_active(running))["empty"]
        assert empty["key"] == key and empty["title"] and empty["text"]
    assert topology_data.payload(config)["empty"]["key"] == "cut"          # nobody runs it now
    _write(config, "2026-12-24_10-00_odd_made-up", "")
    assert topology_data.payload(config)["empty"]["key"] == "unreadable"


def test_a_scan_in_progress_does_not_empty_the_map(config):
    now = _run([], day=21, finished_at="")
    data = _map(config, _run([ROUTER, _host(20, "Server")]), now, active=_active(now))
    assert len(data["hosts"]) == 2 and "has not found any devices yet" in data["notes"][0]
    cut = topology_data.payload(config)
    assert len(cut["hosts"]) == 2 and "ended before it found any device" in cut["notes"][0]


def test_each_file_is_parsed_once_while_it_is_unchanged(config, monkeypatch):
    read, real = [], Path.read_text

    def counted(self, *args, **kw):
        if self.parent == config.results_dir:
            read.append(self.name[:10])
        return real(self, *args, **kw)
    monkeypatch.setattr(Path, "read_text", counted)
    before, after = _two_scans()
    first = _map(config, before, after)
    assert sorted(read) == ["2026-12-13", "2026-12-20"]
    assert topology_data.payload(config) is first and len(read) == 2, "nothing is read again"
    after["assets"] = after["assets"][:2]
    assert len(_map(config, after)["hosts"]) == 2, "a scan that goes on is read again"
    assert read[2:] == ["2026-12-20"], "and only that one"


# --------------------------------------------------------------------------- #
# the page
# --------------------------------------------------------------------------- #
NASTY = ['<img src=x onerror="alert(1)">', "</script><script>alert(2)</script>", "{{ 7*7 }}", "a\u202eevil"]


def test_a_hostile_name_stays_a_name(web):
    config, browser = web
    hosts = [ROUTER, *(_host(20 + n, "Server", hostname=name) for n, name in enumerate(NASTY))]
    _save(config, _run(hosts, [_finding(20, "high", NASTY[0], detail=NASTY[1])], workflow="quick_recon"))
    text, data = browser.get("/topology").text, browser.get("/api/topology").json()
    page = _Tree(text)
    assert "alert(1)" in text and not page.all("img"), "it is there, but not as markup"
    assert not [t for t in page.all("script") if "alert(2)" in _Tree.text(t) and t[1].get("id") != "tp-data"]
    [saved] = [t for t in page.all("script") if t[1].get("id") == "tp-data"]
    assert json.loads(_Tree.text(saved)) == data
    assert {h["hostname"] for h in data["hosts"]} >= {*NASTY[:3], "aevil"}, "marks that turn text around are dropped"
    assert "49" not in "".join(_Tree.text(t) for t in page.all("td"))
    script = SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|eval\(", script)


def test_the_page_follows_the_rules_of_the_others(web):
    config, browser = web
    _save(config, *_two_scans())
    page = _Tree(browser.get("/topology").text)
    for tag, attr in (("script", "src"), ("link", "href")):
        own = [t[1][attr] for t in page.all(tag) if "/static/" in t[1].get(attr, "") and "topology" in t[1][attr]]
        assert own and all(re.search(r"\?v=\w+$", u) and browser.get(u).status_code == 200 for u in own)
    main = next(t for t in page.all("div") if t[1].get("id") == "topology")
    assert not [t for t in page.all(node=main) for a in t[1] if a.startswith("on")], "no inline handlers"
    assert not [t for t in page.all(node=main) if t[0] == "a" and not t[1]["href"].startswith("/")]
    files = [TEMPLATE, SCRIPT, LAYOUT, CSS, DASHBOARD / "topology_data.py"]
    emoji = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF]")
    assert not [f.name for f in files if emoji.search(f.read_text(encoding="utf-8"))]


def test_every_icon_of_the_map_is_on_the_page(web):
    config, browser = web
    _save(config, *_two_scans())
    page = _Tree(browser.get("/topology").text)
    drawn = {t[1]["id"]: t[2] for t in page.all("symbol")}
    script = SCRIPT.read_text(encoding="utf-8")
    used = {k.icon for k in KINDS.values()} | {icon for icon, _word in topology_data.GROUP_LOOK.values()} \
        | set(re.findall(r'(?:icon|disc|top)\("([a-z]+)"', script)) | set(re.findall(r'link\([^"]*?"([a-z]+)", "[A-Z]', script)) \
        | set(re.findall(r'link\("[^)]*\), "([a-z]+)", "[A-Z]', script))
    assert {"globe", "network", "x", "server", "list"} <= used
    assert not [name for name in used if not drawn.get(f"ic-{name}")], "an icon without a shape"


def test_the_table_says_it_all_without_a_script(web):
    config, browser = web
    before, after = _two_scans()
    after["findings"] = [_finding(20, "high", "Old software")]
    _save(config, before, after)
    text, data = browser.get("/topology").text, browser.get("/api/topology").json()
    page = _Tree(text)
    [table] = [t for t in page.all("details") if t[1].get("id") == "tp-table"]
    assert "open" in table[1], "the script closes it, because the map shows the same"
    rows = {t[1]["data-ip"]: " ".join(_Tree.text(t).split()) for t in page.all("tr", table) if "data-ip" in t[1]}
    everyone = data["hosts"] + data["changes"]["missing"]
    assert set(rows) == {h["ip"] for h in everyone}
    for h in everyone:
        assert h["name"] in rows[h["ip"]] and all(n in rows[h["ip"]] for n in h["change"]["notes"])
    assert "High" in rows[f"{NET}20"] and "Not seen in this scan" in rows[f"{NET}22"]
    assert {t[1]["href"] for t in page.all("a", table)} == {h["href"] for h in everyone}
    hidden = _Tree.text(next(t for t in page.all("noscript") if "tp-stage" in _Tree.text(t)))
    assert ".tp-bar" in hidden and "#tp-table" not in hidden and data["texts"]["devices"] in text


def test_the_legend_explains_the_groups_that_are_drawn(web):
    config, browser = web
    data = _map(config, _run([ROUTER, _host(20, "Server"), _host(21, "Phone")]))
    page = _Tree(browser.get("/topology").text)
    legend = _Tree.text(next(t for t in page.all("section") if "tp-legend" in t[1].get("class", "")))
    for g in data["groups"]:
        assert g["label"] in legend and g["about"] in legend
    assert "Media and printers" not in legend
    # The router belongs to no group on the map; when it is alone, the legend explains it.
    for alone in ("Router / gateway", "Wi-Fi access point"):
        _save(config, _run([_host(1, alone)], me=""))
        only = _Tree(browser.get("/topology").text)
        text = _Tree.text(next(t for t in only.all("section") if "tp-legend" in t[1].get("class", "")))
        [about] = json.loads(browser.get("/api/topology").text)["kinds"].values()
        assert about["label"] in text and about["about"] in text
    for word in ("Critical", "Needs attention", "Not checked", "This appliance", "Arc", "Line", "Dashed line",
                 "Moving dots", "not measured traffic", "Radar sweep"):
        assert word in legend, word


def test_the_legend_explains_every_ring_and_word(web):
    """Fifteen of 24 discs had a grey ring that it did not mention, and on a map of many devices
    the words of the Changes view were dots, two of whose colours it did not show either."""
    config, browser = web
    _save(config, *_two_scans())
    page = _page(browser)
    legend = next(t for t in page.all("section") if "tp-legend" in t[1].get("class", ""))
    samples = [set(t[1].get("class", "").split()) for t in page.all(node=legend)]
    drawn = _Tree("""<html><body><div class="topology-page"><section class="tp-stage"><div class="tp-nodes" data-tier="numbers">
        <button class="tp-node sev-critical"><span class="tp-disc"></span></button><button class="tp-node sev-high"><span class="tp-disc"></span></button>
        <button class="tp-node sev-medium"><span class="tp-disc"></span></button><button class="tp-node sev-low"><span class="tp-disc"></span></button>
        <button class="tp-node sev-info"><span class="tp-disc"></span><i class="tp-tag is-new">N<span>ew</span></i></button></div></section></div></body></html>""")
    styled = _Styled(drawn, 1440)
    for button in drawn.all("button"):
        ring = styled.get(drawn.all("span", button)[0], "content", "before") not in ("", "none")
        [severity] = [c for c in button[1]["class"].split() if c.startswith("sev-")]
        assert ring == any({"tp-sample", severity} <= c for c in samples), severity
    assert "No ring" in _Tree.text(legend)
    assert _Tree.text(legend).count("is new or became worse") == 2, "for the word and for the mark"
    words = dict(re.findall(r'"?(\w+)"?: "(\w+)"', re.search(r"var TAGS = \{(.*?)\}", SCRIPT.read_text(encoding="utf-8")).group(1)))
    assert tuple(sorted(words)) == tuple(sorted(topology_data.MARKS))
    shown = {_Tree.text(t): set(t[1]["class"].split()) for t in page.all("i", legend) if "tp-tag" in t[1].get("class", "")}
    assert {word: f"is-{mark}" in shown.get(word, ()) for mark, word in words.items()} == dict.fromkeys(words.values(), True)
    # Many devices: the first letter stays, so that it is not only a colour.
    [tag] = drawn.all("i")
    assert styled.get(drawn.all("span", tag)[0], "display") == "none" and "only the first letter" in _Tree.text(legend)
    assert styled.get(tag, "font-size") not in ("0", "0px") and styled.get(tag, "color") not in ("", "transparent")


def test_the_controls_have_a_place_of_their_own(web):
    """They lay on the map: at 1024 px on the one device with a critical finding, and on every
    phone the note about a running scan covered the word "Internet"."""
    config, browser = web
    _save(config, _run([ROUTER, _host(20, "Server")]))
    page = _page(browser)
    room = _by_id(page, "tp-room")
    over = {t[1]["id"] for t in page.all(node=room) if t[1].get("id")}
    assert over == {"tp-canvas", "tp-view", "tp-lines", "tp-dots", "tp-nodes",
                    "tp-none", "tp-reset", "tp-hint", "tp-tip", "tp-dock", "tp-panel"}, "the map, and what is there for a moment"
    fixed = [t for t in page.all(node=_by_id(page, "tp-stage")) if t[1].get("id") not in over and t not in page.all(node=room) and t is not room]
    assert {"tp-bar", "tp-tools", "tp-strip", "tp-live", "tp-back", "tp-search"} <= {t[1].get("id") for t in fixed}
    for width in (1440, 1024, 768, 390, 320):
        styled = _Styled(page, width)
        for t in fixed:
            out_of_line = styled.get(t, "position") in ("absolute", "fixed", "sticky")
            assert not out_of_line or t[0] in ("svg", "input") or {"vh", "tp-found"} & set(t[1].get("class", "").split()), (width, t[1])
            assert "-" not in styled.get(t, "margin").replace("auto", ""), (width, t[1])
    # Zoomed in, the map can fill a small screen. Then the controls stay in the window.
    _by_id(page, "tp-stage")[1]["data-zoomed"] = ""
    for width, name in ((768, "tp-bar"), (390, "tp-tools"), (320, "tp-tools")):
        assert _Styled(page, width).get(_by_id(page, name), "position") == "sticky"
    assert _Styled(page, 1440).get(_by_id(page, "tp-bar"), "position") != "sticky"


def test_the_table_is_not_wider_than_its_page(web):
    """A rule of the whole site kept every cell on one line. The table ran out of its cards on a
    phone, and at 768 px it was three times as wide as the page, with nothing to show that."""
    config, browser = web
    _save(config, *_home())
    page = _page(browser)
    rows = _by_id(page, "tp-rows")
    assert "table-wrap" in str(page.all("div", _by_id(page, "tp-table"))[0][1]) and len(page.all("td", rows)) == 11 * 6
    for width in (1440, 1024, 768, 390, 320):
        styled = _Styled(page, width)
        for td in page.all("td", rows):
            short = td[1]["data-label"] in ("Address", "Worst finding")          # an address, a dot with its word
            assert (styled.get(td, "white-space") == "nowrap") == short, (width, td[1])
            for t in page.all("span", td):
                own = styled.get(t, "white-space")
                assert own != "nowrap" or "mono" in t[1].get("class", ""), (width, t[1])
        first = page.all("td", rows)[0]
        assert styled.get(first, "overflow-wrap") == "anywhere", "a host name of one long word breaks"
    # On small tablets, and where the menu takes a part of the window, six columns are too many:
    # without the maker they fit.
    for width, there in ((560, 6), (561, 5), (640, 5), (641, 6), (820, 6), (821, 5), (960, 5), (961, 6)):
        styled = _Styled(page, width)
        for cells in ("th", "td"):
            row = page.all(cells, _by_id(page, "tp-table"))[:6]
            assert sum(styled.get(cell, "display") != "none" for cell in row) == there, (width, cells)


def test_motion_is_light_and_can_be_stopped():
    css = re.sub(r"/\*.*?\*/", "", CSS.read_text(encoding="utf-8"), flags=re.S)
    frames = re.findall(r"@keyframes \w+\{((?:[^{}]*\{[^{}]*\})+)\}", css)
    moved = {p.split(":")[0].strip() for f in frames for block in re.findall(r"\{([^{}]*)\}", f)
             for p in block.split(";") if p.strip()}
    assert len(frames) >= 5 and moved == {"transform", "opacity"}, "nothing that makes the browser lay out again"
    script = SCRIPT.read_text(encoding="utf-8")
    assert "prefers-reduced-motion:reduce" in script and "sentinel_map_motion" in script
    assert "setInterval" not in script, "no polling of its own"


# Every element that moves, in a state in which it does.
_MOVING = """<html><body><div class="topology-page {state}"><section class="tp-stage is-opening">
  <svg class="tp-lines"><path class="tp-ground"></path><g class="tp-bundle"></g><path class="tp-wan"></path><path class="tp-alarm"></path></svg>
  <div class="tp-radar on"><i></i></div>
  <div class="tp-nodes"><button class="tp-node is-fresh is-alarm sev-high"><span class="tp-disc"></span><span class="tp-name"></span>
    <span class="tp-tail"></span><i class="tp-mark"></i><i class="tp-tag"></i></button>
    <button class="tp-node is-self"><span class="tp-disc"></span></button><button class="tp-chip is-fresh"></button></div>
  <aside class="tp-panel"></aside></section>
  <span class="tp-sample is-self"><span class="tp-disc"></span></span><span class="tp-sample is-radar"><i></i></span>
  <p class="tp-live"><span class="live-dot"></span></p></div></body></html>"""


def test_nothing_moves_in_a_hidden_tab_or_when_paused():
    """".is-away *" says nothing about ::before and ::after, and that is where the halos and the
    pulse of the appliance are: they went on in a hidden tab. The test only looked for the words
    of that rule in the style sheet."""
    def motion(state):
        page = _Tree(_MOVING.replace("{state}", state))
        styled = _Styled(page, 1440)
        for t in page.all(node=page.all("div")[0]):
            for part in ("", "before", "after"):
                name = styled.get(t, "animation-name", part)
                if name not in ("", "none"):
                    yield name, styled.get(t, "animation-play-state", part), f"{t[1].get('class')} {part}"
    moving = list(motion(""))
    used = set(re.findall(r"animation(?:-name)?:(\w+)", CSS.read_text(encoding="utf-8"))) - {"none"}
    assert {name for name, _state, _where in moving} >= used and len(used) >= 8, "the elements above are not all there are"
    assert {part.split()[-1] for _name, _state, part in moving} >= {"after"} and {state for _name, state, _part in moving} == {""}
    away = list(motion("is-away"))
    assert len(away) == len(moving) and [m for m in away if m[1] != "paused"] == []
    assert list(motion("is-still")) == []


def test_an_unknown_run_is_refused_or_explained(web):
    config, browser = web
    _save(config, _run([ROUTER]))
    assert browser.get("/api/topology?run=../../etc/passwd").status_code == 400
    gone = browser.get("/topology?run=2026-01-01_00-00_deleted")
    assert gone.status_code == 200 and "This scan is not there any more" in gone.text
    assert 'href="/topology"' in gone.text


# --------------------------------------------------------------------------- #
# the page and its script in a browser
# --------------------------------------------------------------------------- #
# As much of a browser as the script needs: the real page as a tree, a clock that only runs
# when told to, a window that scrolls, and boxes placed where the script puts them. The focus
# falls back to the page when the element that has it is taken out or hidden. Markup cannot be
# written at all: whoever tries gets an error, so a name can only ever arrive as text.
_BROWSER_JS = r"""
const vm = require("vm"), fs = require("fs");
const input = JSON.parse(fs.readFileSync(0, "utf8"));

/* A selector as a test: `tag.class[attr="value"]`, no more than the script uses. */
const tests = {};
function test(selector) {
  return tests[selector] = tests[selector] || (parts => e => parts.some(part => part(e)))(selector.split(",").map(one => {
    if (one === ":focus-visible") return e => e.doc.keyboard;
    if (one === ":hover") return () => false;
    const m = /^([a-z0-9]*)((?:\.[\w-]+)*)((?:\[[^\]]+\])*)(:not\(\[hidden\]\))?$/.exec(one);
    if (!m) throw new Error("selector not known here: " + one);
    const classes = m[2].split(".").slice(1), attrs = (m[3].match(/[\w-]+(="[^"]*")?/g) || []).map(a => a.split("="));
    return e => (!m[1] || e.tag === m[1]) && classes.every(c => e.classList.contains(c)) && !(m[4] && e.hidden) &&
      attrs.every(([k, v]) => k in e.attrs && (v === undefined || e.attrs[k] === JSON.parse(v)));
  }));
}
function* below(e) { for (const k of e.kids) if (k.tag !== "#text") { yield k; yield* below(k); } }

class ClassList {
  constructor(e) { this.e = e; }
  all() { return (this.e.attrs.class || "").split(/\s+/).filter(Boolean); }
  contains(c) { return this.all().includes(c); }
  add(c) { if (!this.contains(c)) this.e.attrs.class = this.all().concat(c).join(" "); }
  remove(c) { this.e.attrs.class = this.all().filter(x => x !== c).join(" "); }
  toggle(c, on) { if (on === undefined) on = !this.contains(c); on ? this.add(c) : this.remove(c); return on; }
}
class Node {
  constructor(tag, attrs, doc) {
    Object.assign(this, { tag: tag, attrs: attrs || {}, kids: [], parentNode: null, doc: doc, heard: {}, scrollTop: 0 });
    const own = this.vars = {};
    this.style = { setProperty(k, v) { own[k] = String(v); } };
    this.classList = new ClassList(this);
  }
  get tagName() { return this.tag.toUpperCase(); }
  get className() { return this.attrs.class || ""; }
  set className(v) { this.attrs.class = String(v); }
  get id() { return this.attrs.id || ""; }
  set id(v) { this.attrs.id = v; }
  get href() { return this.attrs.href; }
  set href(v) { this.attrs.href = v; }
  get hidden() { return "hidden" in this.attrs; }
  set hidden(on) { if (on) { this.attrs.hidden = ""; this.doc.lose(this); } else delete this.attrs.hidden; }
  get children() { return this.kids.filter(k => k.tag !== "#text"); }
  get options() { return this.kids.filter(k => k.tag === "option"); }
  get firstChild() { return this.kids[0] || null; }
  get lastChild() { return this.kids[this.kids.length - 1] || null; }
  get nextSibling() { const all = this.parentNode.kids; return all[all.indexOf(this) + 1] || null; }
  get isConnected() { for (let e = this; e; e = e.parentNode) if (e === this.doc.root) return true; return false; }
  get there() { for (let e = this; e; e = e.parentNode) if (e.hidden) return false; return this.isConnected; }
  get textContent() { return this.tag === "#text" ? this.text : this.kids.map(k => k.textContent).join(""); }
  set textContent(t) {
    this.kids.forEach(k => { this.doc.lose(k); k.parentNode = null; });
    this.kids = [];
    if (String(t)) this.appendChild(this.doc.createTextNode(t));
  }
  set innerHTML(v) { throw new Error("markup written: " + v); }
  insertAdjacentHTML() { throw new Error("markup written"); }
  appendChild(e) { return this.insertBefore(e, null); }
  insertBefore(e, before) {
    if (!(e instanceof Node)) throw new Error("not a node: " + e);
    e.remove();
    this.kids.splice(before ? this.kids.indexOf(before) : this.kids.length, 0, e);
    e.parentNode = this;
    return e;
  }
  remove() { if (this.parentNode) { this.doc.lose(this); const all = this.parentNode.kids; all.splice(all.indexOf(this), 1); this.parentNode = null; } }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  hasAttribute(k) { return k in this.attrs; }
  removeAttribute(k) { delete this.attrs[k]; }
  toggleAttribute(k, on) { if (on) this.attrs[k] = ""; else delete this.attrs[k]; }
  contains(e) { for (; e; e = e.parentNode) if (e === this) return true; return false; }
  matches(selector) { return test(selector)(this); }
  closest(selector) { for (let e = this; e; e = e.parentNode) if (e.tag !== "#text" && e.matches(selector)) return e; return null; }
  querySelectorAll(selector) { return [...below(this)].filter(test(selector)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  // -- sizes: a canvas of the given width, `top` px down the page, and what the script moved about in it
  get clientWidth() { return this.id === "tp-canvas" ? this.doc.width : 100; }
  get clientHeight() { return parseFloat(this.style.height) || 750; }
  get offsetWidth() { return this.id === "tp-panel" ? 340 : 100; }
  get offsetHeight() { return this.id === "tp-panel" ? 400 : 60; }
  get offsetLeft() { return 0; }
  get offsetTop() { return 0; }
  moved() { return (/translate\((-?[\d.e-]+)px, ?(-?[\d.e-]+)px\)(?: scale\(([\d.]+)\))?/.exec(this.style.transform || "") || [0, 0, 0]).slice(1).map(n => +(n || 1)); }
  getBoundingClientRect() {
    const view = this.doc.getElementById("tp-view"), w = parseFloat(this.style.width) || this.clientWidth, h = parseFloat(this.style.height) || this.clientHeight;
    let x = 0, y = this.doc.top - this.doc.win.scrollY, f = 1;
    if (this !== view && view.contains(this)) {
      const [a, b, k] = view.style.transform ? view.moved() : [0, 0, 1], at = this.style.transform ? this.moved() : [0, 0];
      f = k; x += a + at[0] * f; y += b + at[1] * f;
    }
    return { left: x, top: y, right: x + w * f, bottom: y + h * f, width: w * f, height: h * f };
  }
  getContext() { return { font: "", measureText: t => ({ width: t.length * 0.58 * parseFloat(/([\d.]+)px/.exec(this.font || "12px")[1]) }) }; }
  animate(frames) {
    const a = { frames: frames, state: "runs", pause() { a.state = "waits"; }, play() { a.state = "runs"; }, cancel() { a.state = "over"; } };
    this.doc.moves.push(a);
    return a;
  }
  // -- events
  addEventListener(name, act) { (this.heard[name] = this.heard[name] || []).push(act); }
  fire(name, more) {
    const e = Object.assign({ type: name, target: this, detail: 1, preventDefault() { e.prevented = true; }, pointerType: "mouse" }, more);
    const way = [];                  // settled before anybody hears of it: also up from what is replaced meanwhile
    for (let at = this; at; at = at.parentNode) way.push(at);
    way.concat(this.doc, this.doc.win).forEach(at => (at.heard[name] || []).slice().forEach(act => act(e)));
    return e;
  }
  focus() {
    const doc = this.doc, was = doc.activeElement;
    if (was === this || !this.there) return;          // what is not there cannot have it
    doc.activeElement = doc.body;
    if (was !== doc.body) was.fire("focusout");
    doc.activeElement = this;
    this.fire("focusin");
  }
}

/* What can be read and followed in an element, whoever wrote it: its words, classes, links and
 * data. Of an icon, its shapes: the server writes them out, the script points to them. */
function seen(e) {
  const out = [], words = t => { t = t.replace(/\s+/g, " "); if (typeof out[out.length - 1] === "string") out[out.length - 1] += t; else out.push(t); };
  (function walk(e) {
    if (e.tag === "#text") return words(e.text);
    if (e.tag === "svg") {
      const use = e.querySelector("use"), from = use ? e.doc.getElementById(use.attrs.href.slice(1)) : e;
      return out.push(["icon", e.attrs.class].concat([...below(from)].map(k => k.tag + JSON.stringify(k.attrs))));
    }
    const about = Object.keys(e.attrs).filter(k => /^(class|href|datetime|data-|aria-)/.test(k) && !/copyable/.test(k)).sort().map(k => k + "=" + e.attrs[k].trim());
    out.push([e.tag].concat(about));
    e.kids.forEach(walk);
    out.push(["/" + e.tag]);
  })(e);
  const kept = [];                                    // a gap between two blocks is no words
  out.forEach((x, i) => { if (typeof x !== "string") return kept.push(x.join(" "));
    const block = t => t && /^\/?(li|ul|td|th|tr|p|dt|dd|tbody)\b/.test(t[0]); if (block(out[i - 1])) x = x.trimStart(); if (block(out[i + 1])) x = x.trimEnd(); if (x) kept.push(x); });
  return kept;
}

/* Opens the page: {url, wide, width, top, narrow, calm, kept}. The map of a `wide` page has the
 * router in its middle; without that it is a list of groups, which takes far less time to work out.
 * `top`: how far down the page the map begins. */
function open(tree, how) {
  const doc = { heard: {}, hidden: false, keyboard: false, fullscreenEnabled: false, width: how.width || (how.wide ? 1122 : 640), top: how.top || 0, moves: [],
    lose(e) { if (doc.activeElement && e.contains(doc.activeElement)) doc.activeElement = doc.body; } };
  const grow = t => {
    if (typeof t === "string") return doc.createTextNode(t);
    const e = new Node(t[0], Object.assign({}, t[1]), doc);
    t[2].forEach(k => e.appendChild(grow(k)));
    if (e.tag === "input" || e.tag === "select") { e.value = e.attrs.value || ""; e.checked = "checked" in e.attrs; }
    if (e.tag === "details") e.open = "open" in e.attrs;
    return e;
  };
  Object.assign(doc, {
    createElement: tag => new Node(tag, {}, doc), createElementNS: (ns, tag) => new Node(tag, {}, doc),
    createTextNode: t => Object.assign(new Node("#text", {}, doc), { text: String(t) }),
    getElementById(id) { for (const e of below(doc.root)) if (e.attrs.id === id) return e; return null; },
    querySelector: q => doc.root.querySelector(q), querySelectorAll: q => doc.root.querySelectorAll(q),
    addEventListener: Node.prototype.addEventListener });
  doc.root = grow(["#document", {}, tree]);
  doc.body = doc.querySelector("body");
  doc.activeElement = doc.body;
  let now = 0, timers = [], ids = 0;
  const kept = Object.assign({}, how.kept), url = new URL("http://sentinel.test" + (how.url || "/topology"));
  const w = { document: doc, URLSearchParams, URL, console, Date, asked: [], answer: null, reloads: 0, innerHeight: 1000,
    location: { search: url.search, pathname: url.pathname, href: "", reload() { w.reloads++; } },
    history: { state: null, replaceState(s, t, to) { w.address = to; } },
    localStorage: { getItem: k => k in kept ? kept[k] : null, setItem(k, v) { kept[k] = String(v); } },
    matchMedia: q => ({ matches: /reduced-motion/.test(q) ? !!how.calm : !!how.narrow }),
    setTimeout(act, ms) { timers.push({ id: ++ids, at: now + (ms || 0), act }); return ids; },
    clearTimeout(id) { timers = timers.filter(t => t.id !== id); },
    requestAnimationFrame(act) { return w.setTimeout(act, 16); },
    fetch(to) { w.asked.push(to); return { then(a) { const r = a({ ok: true, json: () => w.answer });
      return { then(b) { b(r); return { catch() {} }; } }; } }; },
    heard: {}, addEventListener: Node.prototype.addEventListener, fire(name, more) { doc.root.fire.call({ doc: { heard: {}, win: w }, heard: {} }, name, more); },
    scrollY: 0, scrollBy(by) {                       // the page ends 900 px below the map
      const end = doc.top + doc.getElementById("tp-canvas").clientHeight + 900 - w.innerHeight;
      w.scrollY = Math.max(0, Math.min(Math.max(0, end), w.scrollY + by.top)); } };
  w.window = doc.win = w;
  vm.createContext(w);
  input.scripts.forEach(js => vm.runInContext(js, w));
  const $ = id => doc.getElementById(id), node = id => $("tp-nodes").children.filter(e => e.getAttribute("data-id") === id)[0];
  return { w, doc, $, node, kept,
    pass(ms) {                                     // lets time go by
      for (const end = now + ms; ;) {
        const due = timers.filter(t => t.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
        if (!due) { now = end; return this; }
        timers = timers.filter(t => t !== due);
        now = due.at;
        due.act();
      }
    },
    discs: () => $("tp-nodes").children.filter(e => !e.classList.contains("is-leaving")),
    ids() { return this.discs().map(e => e.getAttribute("data-id")).filter(id => !/^group:|^internet$/.test(id)).sort(); },
    at() { return Object.fromEntries(this.discs().map(e => [e.getAttribute("data-id"), e.style.transform])); },
    /* Where the keyboard is on the map: how many stops it has for the Tab key, whether the focus is on that one, and what it is on. */
    keys() {
      const stops = this.discs().filter(e => e.tabIndex === 0), on = doc.activeElement;
      return [stops.length, stops[0] === on, on === doc.body ? "nothing" : on.getAttribute("data-id") || on.id || on.tag];
    },
    look(name) { const r = $("tp-view-" + name); r.checked = true; r.fire("change"); return this.pass(900); },
    type(t) { $("tp-search").value = t; $("tp-search").fire("input"); return this.pass(900); },
    news(d, runs) { w.answer = d; doc.root.fire("sentinel:status", { detail: { active: false, runs: runs } }); return this.pass(900); },
    lit: () => $("tp-nodes").children.filter(e => e.classList.contains("is-lit")).map(e => e.getAttribute("data-id")).sort(),
    panel: () => $("tp-panel").hidden ? null : { title: $("tp-panel-title").textContent, text: $("tp-panel").textContent,
      links: $("tp-panel").querySelectorAll("a").map(a => a.href), sheet: $("tp-panel").parentNode.parentNode === doc.body },
    notes: () => $("tp-notes").hidden ? [] : $("tp-notes").children.map(e => e.textContent),
    address: () => w.address, view: () => $("topology").getAttribute("data-view") };
}
"""


def _browse(steps: str, *trees, **more) -> dict:
    """Runs `steps` with `open(page[n], {url, ...})`; what they put into `out` comes back."""
    js = _BROWSER_JS + "const page = input.pages, out = {};\n" + steps \
        + "\nprocess.stdout.write(JSON.stringify(out));"
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=120, check=False,
                       input=json.dumps({"pages": [t.root[2] for t in trees], **more, "scripts": [
                           LAYOUT.read_text(encoding="utf-8"), SCRIPT.read_text(encoding="utf-8")]}))
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout)


def _page(browser, url: str = "/topology") -> _Tree:
    return _Tree(browser.get(url).text)


def _by_id(page: _Tree, name: str) -> list:
    return next(t for t in page.all() if t[1].get("id") == name)


def _crowd() -> dict:
    """290 cameras and five servers: more than one picture holds, so the groups are folded."""
    many = [{**_host(1, "IP camera", [80]), "ip": f"10.9.{n // 250}.{n % 250 + 2}",
             "mac": f"02:00:5e:01:{n // 250:02x}:{n % 250:02x}"} for n in range(290)]
    many += [{**_host(1, "Server", [22]), "ip": f"10.9.2.{n + 2}", "mac": f"02:00:5e:02:00:{n:02x}"} for n in range(5)]
    return _run(many, target="10.9.0.0/22", gateway="", me="")


def _home() -> tuple:
    """A small home, eleven devices, with an earlier scan that differs."""
    before, after = _two_scans()
    after["assets"] += [_host(30, "IP camera", [80, 554], hostname="front-door"), _host(31, "Printer", [9100], mac=""),
                        _host(32, "Phone"), _host(33, "Phone"), _host(99, "Raspberry Pi", [22], mac="")]
    before["assets"] += [_host(n, "Phone") for n in (32, 33)]
    after["findings"] = [_finding(30, "high", "Default password")]
    return before, after


@needs_node
def test_a_link_from_another_page_opens_the_device(web):
    """/topology?device=<key>: its panel opens, and its way to the internet is lit."""
    config, browser = web
    _save(config, *_home())
    page = _Tree(browser.get("/topology").text)
    out = _browse("""
      for (const [name, key] of Object.entries(input.keys)) {
        const p = open(page[0], { url: "/topology?device=" + encodeURIComponent(key) }).pass(2000);
        out[name] = { panel: p.panel(), lit: p.lit(), address: p.address(), view: p.view(), notes: p.notes(),
                      quiet: p.$("tp-stage").classList.contains("has-lit"), chosen: p.$("tp-view-changes").checked,
                      line: p.doc.querySelector(".tp-way").classList.contains("on") && p.doc.querySelector(".tp-way").getAttribute("d") };
      }""", page, keys={
        "mac": _mac(30).upper(), "address": f"{NET}31", "self": "self", "router": _mac(1),
        "earlier": _mac(22), "nobody": "02:00:5e:00:99:99"})
    camera = out["mac"]
    assert camera["panel"]["title"] == "front-door" and camera["quiet"]
    assert "Default password" in camera["panel"]["text"] and "Video stream" in camera["panel"]["text"]
    assert camera["panel"]["links"][0] == f"/assets/{_mac(30)}"
    assert camera["lit"] == sorted(["internet", f"{NET}1", "group:smart_home", f"{NET}30"])
    assert camera["line"].count("M") == 2, "from the internet to the router, and from there to the device"
    assert out["router"]["line"].count("M") == 1 and out["nobody"]["line"] is False
    assert camera["address"] == "/topology?device=" + _mac(30).replace(":", "%3A"), "it can be shared"
    assert out["address"]["panel"]["links"][0] == f"/assets/{NET}31"
    assert out["self"]["panel"]["title"] == "This appliance"
    assert out["router"]["panel"]["title"] == "TP-Link router" and not out["router"]["quiet"], \
        "everything depends on the router, so nothing is dimmed for it"
    # A device that only the earlier scan saw: the view that shows such devices.
    earlier = out["earlier"]
    assert earlier["view"] == "changes" and earlier["chosen"] and "Not seen in this scan" in earlier["panel"]["text"]
    assert f"was-{NET}22" in earlier["lit"] and "view=changes" in earlier["address"]
    assert out["nobody"]["panel"] is None and "not in this scan" in out["nobody"]["notes"][0]
    assert not any("not in this scan" in n for o in (camera, earlier) for n in o["notes"])


@needs_node
def test_a_scan_without_hardware_addresses_shows_the_right_device(web, monkeypatch):
    """A scan without root rights records none, and the address has changed hands since. Whose
    it was then is known to the inventory, so links lead to and from the right device."""
    config, browser = web
    camera = _host(40, "IP camera", [80], hostname="front-door")
    first, plain = _run([ROUTER, camera], day=10), _run([ROUTER, {**camera, "mac": ""}], day=13)
    _save(config, first, plain)
    pages = [_Tree(browser.get(f"/topology?device={_mac(40)}").text)]
    refreshed = browser.get("/api/topology").json()
    _save(config, _run([ROUTER, _host(40, "Printer", [9100], mac=_mac(88)),
                        _host(55, "IP camera", [80], mac=_mac(40), hostname="front-door")]))
    older = f"/topology?run={plain['run_id']}&device={_mac(40)}"
    pages.append(_Tree(browser.get(older).text))
    out = _browse("""
      for (const [n, url] of input.urls.entries()) {
        const p = open(page[n], { url: url }).pass(2000);
        p.w.answer = input.refreshed;                   // the refresh has the keys of the map only
        p.doc.root.fire("sentinel:status", { detail: { active: false, runs: 1 } });
        out[n] = [p.panel().title, p.panel().links[0], p.notes().join(" "), p.w.asked.length];
      }""", *pages, urls=[f"/topology?device={_mac(40)}", older], refreshed=refreshed)
    assert refreshed["hosts"][1]["key"] == f"{NET}40"
    assert out["0"][0] == "front-door" and out["0"][3] == 1 and "not in this scan" not in out["0"][2]
    assert out["1"][:2] == ["front-door", f"/assets/{_mac(40)}"] and "not in this scan" not in out["1"][2]
    [row] = [h for h in browser.get(f"/api/topology?run={plain['run_id']}").json()["hosts"] if h["ip"] == f"{NET}40"]
    assert row["key"] == _mac(40) and "front-door" in browser.get(row["href"]).text

    def broken(*args):
        raise RuntimeError("no inventory")
    monkeypatch.setattr(assets, "inventory", broken)
    assert "front-door" in browser.get(older).text, "the map does not depend on it"


@needs_node
def test_a_link_opens_a_device_in_a_folded_group(web):
    config, browser = web
    _save(config, _crowd())
    out = _browse("""
      let p = open(page[0], {}).pass(2000);
      out.folded = p.ids();
      p = open(page[0], { url: "/topology?device=02:00:5e:01:00:07" }).pass(2000);
      out.title = p.panel().title;
      out.there = !!p.node("10.9.0.9") && p.lit().includes("10.9.0.9");
      out.others = p.ids().length;
      p.$("tp-back").fire("click");
      p.pass(2000);
      out.back = p.ids();""", _Tree(browser.get("/topology").text))
    assert len(out["folded"]) < 10, "a map of 295 devices starts with its groups"
    assert out["title"] == "Camera" and out["there"] and out["others"] >= 290
    assert out["back"] == out["folded"]


@needs_node
def test_a_hostile_name_is_only_ever_text_in_the_browser(web):
    config, browser = web
    hosts = [ROUTER, *(_host(20 + n, "Server", [22], hostname=name) for n, name in enumerate(NASTY))]
    _save(config, _run(hosts, [_finding(20 + n, "high", name, detail=name * 2) for n, name in enumerate(NASTY)]))
    out = _browse("""
      const p = open(page[0], {}).pass(2000);
      out.tags = [];
      for (let n = 0; n < 4; n++) {
        const e = p.node("192.168.50." + (20 + n));
        e.fire("pointerover");                                     // its hint
        e.fire("click");                                           // its panel
        out[n] = [e.querySelector(".tp-name").textContent, e.getAttribute("aria-label"), p.panel().title, p.panel().text];
      }
      p.node("group:computers").fire("click");                     // the list of its group
      out.list = p.panel().text;
      p.w.answer = JSON.parse(p.$("tp-data").textContent);         // the table after a new scan
      p.w.answer.run.run_id = "another";
      p.doc.root.fire("sentinel:status", { detail: { active: false, runs: 1 } });
      out.table = p.$("tp-rows").textContent;
      out.asked = p.w.asked;""", _Tree(browser.get("/topology").text))
    for n, name in enumerate(NASTY[:3]):
        assert all(name in text for text in out[str(n)]), name
        assert name in out["list"] and name in out["table"]
    assert out["asked"] == ["/api/topology"]


@needs_node
def test_search_filter_and_views(web):
    config, browser = web
    _save(config, *_home())
    out = _browse("""
      const p = open(page[0], { wide: true }).pass(2000);
      const type = t => { p.$("tp-search").value = t; p.$("tp-search").fire("input"); p.pass(900); };
      const say = () => ({ ids: p.ids(), text: p.$("tp-found").textContent, none: !p.$("tp-none").hidden, address: p.address() });
      out.all = say();
      type("camera 554"); out.camera = say();
      type("no such thing"); out.nothing = say();
      const box = p.node("192.168.50.1").getBoundingClientRect();
      out.below = parseFloat(p.$("tp-none").style.top) - box.bottom;          // not on top of the router
      p.$("tp-reset").fire("click"); p.pass(900); out.reset = say();
      p.node("group:personal").fire("click");
      out.group = p.panel(); out.lit = p.lit();
      p.$("tp-panel").querySelectorAll("button").filter(b => b.textContent === "Show only this group")[0].fire("click");
      p.pass(900); out.only = say();
      p.$("tp-back").fire("click"); p.pass(900);
      p.$("tp-view-changes").checked = true; p.$("tp-view-changes").fire("change"); p.pass(900);
      out.changes = say(); out.lead = p.$("tp-lead").textContent; out.tag = p.node("192.168.50.24").textContent;
      const q = open(page[0], { url: "/topology?view=risk&q=phone" }).pass(2000);
      out.opened = [q.view(), q.$("tp-search").value, q.ids().length];""", _Tree(browser.get("/topology").text))
    everyone = out["all"]["ids"]
    assert len(everyone) == 10 and out["all"]["text"] == ""
    assert out["camera"]["ids"] == [f"{NET}1", f"{NET}30"], "the router always stays"
    # "1 device found" ran into the words in the box on a phone.
    assert out["camera"]["text"] == "1 found" and "q=camera+554" in out["camera"]["address"]
    assert out["nothing"]["none"] and not out["camera"]["none"] and 10 < out["below"] < 40
    assert out["reset"] == {"ids": everyone, "text": "", "none": False, "address": "/topology"}
    assert out["group"]["title"] == "Phones and tablets" and "Phone or tablet" in out["group"]["text"]
    # The line to the internet is always bright, so the globe at its end is lit as well.
    assert set(out["lit"]) == {"internet", f"{NET}1", "group:personal", f"{NET}32", f"{NET}33", f"{NET}90"}
    assert out["only"]["ids"] == [f"{NET}{n}" for n in (1, 32, 33, 90)] and "group=personal" in out["only"]["address"]
    assert set(out["changes"]["ids"]) == {*everyone, f"was-{NET}22"}
    assert "not seen in this scan" in out["lead"] and "New" in out["tag"]
    assert out["opened"] == ["risk", "phone", 4]


@needs_node
def test_the_changes_view_marks_what_changed(web):
    """A word on every device that is not as before, and the legend explains each of them."""
    config, browser = web
    _save(config, *_three_scans())
    back = _page(browser)
    _only(config, *_pair(found=[_on_port(20, "critical", "Taken over"), _on_port(23, "high")],
                         before=[_weak(21, "high"), _on_port(23, "high")]))
    out = _browse("""
      const see = (n, list) => { const p = open(page[n], { url: "/topology?view=changes" }).pass(2000);
        return Object.fromEntries(list.map(n => { const e = p.node("192.168.50." + n), tag = e.querySelector(".tp-tag");
          return [n, [tag && tag.textContent, e.classList.contains("is-same"), e.querySelectorAll(".tp-mark").map(m => m.textContent + " " + m.className).join()]]; })); };
      out.hosts = see(0, [40, 42, 44, 51, 99]);
      out.findings = see(1, [20, 21, 23]);""", back, _page(browser))
    # Nothing to say about .40 and about .99, which the scan did not list.
    assert out["hosts"] == {"40": [None, True, ""], "42": ["Ports", False, ""], "44": ["New", False, ""],
                            "51": ["Back", False, ""], "99": [None, True, ""]}
    # A known device with a new critical finding stood there in grey, as if nothing had happened to it.
    assert out["findings"] == {"20": ["Finding", False, "! tp-mark is-bad sev-critical"], "21": ["Resolved", False, ""], "23": [None, True, ""]}
    css = CSS.read_text(encoding="utf-8")
    assert all(f".tp-nodes .is-{mark} .tp-disc" in css for mark in topology_data.MARKS), "each has a ring in its colour"


@needs_node
def test_the_panel_opens_and_closes_with_the_keyboard(web):
    config, browser = web
    _save(config, *_home())
    out = _browse("""
      const p = open(page[0], {}).pass(2000), camera = p.node("192.168.50.30");
      out.stops = p.$("tp-nodes").children.filter(e => e.tabIndex === 0).length;
      out.buttons = p.$("tp-nodes").children.every(e => e.tag === "button" && e.getAttribute("aria-label"));
      p.doc.keyboard = true;
      camera.focus(); out.focus = p.lit().includes("192.168.50.30");
      p.$("tp-nodes").heard.keydown[0]({ key: "ArrowDown", target: camera, preventDefault() {} });
      out.moved = p.doc.activeElement !== camera && p.doc.activeElement.tag === "button";
      camera.fire("click", { detail: 0 });
      out.open = [p.panel().title, p.doc.activeElement === p.$("tp-panel"), camera.getAttribute("aria-expanded")];
      p.doc.root.fire("keydown", { key: "Escape" });
      out.closed = [p.panel(), p.doc.activeElement === camera, p.address(), camera.getAttribute("aria-expanded")];
      camera.fire("click"); camera.fire("click"); out.again = p.panel();""", _Tree(browser.get("/topology").text))
    assert out["stops"] == 1, "the map is one stop for the Tab key"
    assert out["buttons"] and out["focus"] and out["moved"]
    assert out["open"] == ["front-door", True, "true"]
    assert out["closed"] == [None, True, "/topology", "false"], "and the focus is back on the device"
    assert out["again"] is None, "a second click closes it"


@needs_node
def test_a_newer_scan_arrives_while_the_page_is_open(web):
    """The page follows the scan of its own accord, but a scan that was chosen stays."""
    config, browser = web
    before, after = _home()
    _save(config, before, after)
    latest = _Tree(browser.get("/topology").text)
    chosen = _Tree(browser.get(f"/topology?run={after['run_id']}").text)
    newer = _run([*after["assets"], _host(40, "IP camera", hostname="garage")], day=21)
    _save(config, newer)
    out = _browse("""
      const status = (p, runs, active) => p.doc.root.fire("sentinel:status", { detail: { active: !!active, runs: runs } });
      let p = open(page[0], { url: "/topology?device=" + input.key }).pass(2000);
      out.before = p.notes()[0];
      p.w.answer = input.newer;
      status(p, p.$("topology").getAttribute("data-runs")); out.quiet = p.w.asked.length;
      status(p, 8); p.pass(2000);
      out.asked = p.w.asked.length; out.ids = p.ids(); out.count = p.$("topology-heading-count").textContent;
      out.notes = p.notes(); out.table = p.$("tp-rows").textContent;
      out.links = [p.$("tp-meta"), p.$("tp-compared")].map(e => e.querySelectorAll("a").map(a => a.href));
      out.says = [p.$("tp-meta").textContent, p.$("tp-compared").textContent];
      const link = p.$("tp-rows").querySelector("a");
      link.focus();                                   // somebody is in the table: it waits
      p.w.answer = JSON.parse(JSON.stringify(input.newer)); p.w.answer.hosts[0].name = "renamed";
      status(p, 9); out.waits = p.$("tp-rows").contains(link) && !p.$("tp-rows").textContent.includes("renamed");
      out.renamed = p.node("192.168.50.1").textContent.includes("renamed");
      status(p, 9, true); out.radar = p.doc.querySelector(".tp-radar").classList.contains("on");
      p = open(page[1], {}).pass(2000);
      status(p, 7); status(p, 8, true); out.pinned = p.w.asked.length;""",
                  latest, chosen, newer=browser.get("/api/topology").json(), key=_mac(40))
    assert "not in this scan" in out["before"]
    assert out["quiet"] == 0 and out["asked"] == 1, "it asks when the dashboard reports a new scan"
    assert f"{NET}40" in out["ids"] and out["count"] == str(len(newer["assets"])) and "garage" in out["table"]
    assert not any("not in this scan" in n for n in out["notes"]), "now it is"
    assert out["links"] == [[f"/run/{newer['run_id']}", "/assets"], [f"/topology?run={after['run_id']}"]]
    # The time it started, as in the list of scans and for the scan it is compared with.
    assert out["says"] == ["Quick recon, 2026-12-21 10:00 UTC · report · all devices",
                           "Compared with: Quick recon, 2026-12-20 10:00 UTC."]
    served = _Tree(browser.get("/topology").text)
    assert out["says"] == [" ".join(served.text(p).split()) for p in served.all("p")
                           if p[1].get("id") in ("tp-meta", "tp-compared")], "the page itself says the same"
    assert out["waits"] and out["renamed"]
    assert out["radar"] and out["pinned"] == 0


def test_a_scan_has_the_name_it_has_on_every_page(web):
    config, browser = web
    _save(config, _run([_host(10, "Computer")], day=11, workflow="wifi_scan"),
          _run([_host(10, "Computer")], day=12, workflow="wifi_scan"))
    data = browser.get("/api/topology").json()
    assert data["run"]["title"] == data["changes"]["compared"]["title"] == "Wi-Fi scan"
    page = browser.get("/topology").text
    assert "Wi-Fi scan, " in page and "Compared with: Wi-Fi scan, " in page and "wifi scan" not in page.lower()


@needs_node
def test_the_keyboard_never_loses_its_place(web):
    """The map is one stop for the Tab key. There was none, and the focus was gone, whenever the
    disc that had it left the map: by a search, by opening a folded group, with a newer scan."""
    config, browser = web
    before, after = _home()
    _save(config, before, after)
    pages = [_page(browser)]
    _save(config, _run([h for h in after["assets"] if h["ip"] != f"{NET}30"], day=21))
    newer = browser.get("/api/topology").json()
    _save(config, {**_crowd(), "run_id": "2026-12-22_10-00_quick_recon_made-up", "started_at": "2026-12-22T10:00:00Z"})
    out = _browse("""
      const CAMERA = "192.168.50.30";
      let p = open(page[0], {}).pass(2000);
      const enter = e => { e.focus(); e.fire("click", { detail: 0 }); p.pass(900); }, press = key => { p.doc.activeElement.fire("keydown", { key: key }); p.pass(900); };
      p.doc.keyboard = true;
      out.start = p.keys();
      enter(p.node(CAMERA)); press("Escape"); out.closed = p.keys();
      p.$("tp-search").focus(); p.type("phone"); out.searched = p.keys();
      p.type("no such thing"); enter(p.$("tp-reset")); out.reset = p.keys();
      p.look("changes"); p.node("was-192.168.50.22").focus(); out.ghost = p.keys();
      p.$("tp-view-changes").checked = false; p.$("tp-view-devices").checked = true; p.$("tp-view-devices").fire("change");
      const going = e => e.classList.contains("is-leaving"), discs = p.$("tp-nodes").children;    // it fades out: it is still there, but not for the keys
      out.going = [discs.filter(going).length, discs.filter(e => e.tabIndex === 0).length, 0];
      for (const e of p.discs()) for (const key of ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"]) { e.focus(); e.fire("keydown", { key: key }); out.going[2] += going(p.doc.activeElement); }
      p.node("192.168.50.1").focus(); p.pass(900); out.view = p.keys();
      p.node(CAMERA).focus(); p.news(input.newer, 1); out.newer = p.keys();
      p.node("group:media").focus(); out.label = p.keys();
      p.$("tp-search").focus(); p.type("phone"); out.nolabel = p.keys();
      p = open(page[1], {}).pass(2000);
      p.doc.keyboard = true;
      enter(p.node("group:smart_home")); out.unfolded = p.keys().concat(p.ids().length);
      enter(p.$("tp-back")); out.folded = p.keys();""", *pages, _page(browser), newer=newer)
    router = f"{NET}1"
    assert out["start"] == [1, False, "nothing"], "nobody has touched it yet"
    assert out["closed"] == [1, True, f"{NET}30"]
    assert out["searched"] == [1, False, "tp-search"], "Tab leads from the search to the map"
    assert out["reset"] == out["newer"] == out["view"] == [1, True, router], "what had the focus is not there any more"
    assert out["ghost"] == [1, True, f"was-{NET}22"] and out["label"] == [1, True, "group:media"]
    assert out["going"] == [1, 1, 0], "while a disc fades out, no key leads to it"
    assert out["nolabel"] == [1, False, "tp-search"]
    assert out["unfolded"] == [1, True, "10.9.0.2", 291] and out["folded"] == [1, True, "group:smart_home"]


@needs_node
def test_a_refresh_leaves_the_reader_alone(web):
    """Each refresh wrote the open panel anew: back to its top, and the focus was gone. Even when
    nothing was new, because page and API order the keys of their data differently."""
    config, browser = web
    before, after = _home()
    after["assets"][3].update(hostname="hallway")
    _save(config, before, after)
    page = _page(browser)
    _save(config, _run([h for h in after["assets"] if h["ip"] != f"{NET}30"], day=21))
    without = browser.get("/api/topology").json()                       # compared with the scan that saw it
    alone = {**without, "changes": {**without["changes"], "missing": []}}        # and with nothing
    out = _browse("""
      const p = open(page[0], { url: "/topology?device=" + input.key }).pass(2000), body = () => p.$("tp-panel").querySelector(".tp-panel-body");
      const at = () => { const on = p.doc.activeElement; return [body().scrollTop, on.textContent, p.$("tp-panel").contains(on)]; };
      const copy = act => { const d = JSON.parse(p.$("tp-data").textContent), camera = d.hosts.filter(h => h.key === input.key)[0]; act(d, camera); return d; };
      const first = body();
      first.scrollTop = 311;
      p.$("tp-panel").querySelectorAll("a")[0].focus();
      out.before = at();
      const turned = v => Array.isArray(v) ? v.map(turned) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, turned(x)])) : v;
      p.news(turned(copy(() => 0)), 1); out.same = [body() === first].concat(at());
      p.news(copy(d => { d.hosts[0].name = "Renamed"; }), 2); out.other = [body() === first, p.node("192.168.50.1").textContent.includes("Renamed")].concat(at());
      p.news(copy((d, c) => { c.findings.push({ severity: "low", title: "Another one", detail: "" }); c.findings_total++; }), 3);
      out.changed = [body() === first, p.panel().text.includes("Another one")].concat(at());
      p.news(input.without, 4);                       // the newer scan does not have it
      out.lost = p.panel(); out.focus = at()[2]; out.lit = p.lit(); p.look("risk"); out.address = p.address(); p.look("devices");
      p.news(copy(() => 0), 5); out.found = p.panel(); out.again = p.lit().includes("192.168.50.30");
      p.news(input.alone, 6); out.alone = p.panel(); out.notes = p.notes().join(" ");
      p.news(Object.assign({}, input.alone, { run: Object.assign({}, input.alone.run, { running: true }) }), 7); out.running = p.panel().text;
      p.news(input.without, 8); p.look("changes"); out.shadow = p.lit().includes("was-192.168.50.30");
      p.doc.root.fire("keydown", { key: "Escape" }); out.closed = [p.panel()].concat(p.keys());""",
                  page, without=without, alone=alone, key=_mac(30))
    asset = [311, "Asset page", True]
    assert out["before"] == asset and out["same"] == [True, *asset], "the same data: nothing is touched"
    assert out["other"] == [True, True, *asset], "another device: the map changes, the panel does not"
    assert out["changed"] == [False, True, *asset], "this device: new words, at the same place"
    # The panel closed without a word when the newer scan did not have its device.
    assert out["lost"]["title"] == out["alone"]["title"] == "front-door" and out["focus"]
    assert "Not seen in this scan" in out["lost"]["text"] and out["shadow"], "the Changes view shows where it was"
    assert "This device is not in the newer scan that the map shows now." in out["alone"]["text"]
    assert "The scan that is running has not found this device yet." in out["running"]
    assert "looking for" not in out["notes"], "the reader had found it, and may have moved on since"
    assert out["lost"]["links"] == [f"/assets/{_mac(30)}"], "the report of the newer scan says nothing about it"
    assert out["lit"] == [] and out["address"] == "/topology?view=risk&device=" + _mac(30).replace(":", "%3A")
    assert "Not seen" not in out["found"]["text"] and out["again"]
    assert out["closed"][0] is None and out["closed"][1:3] == [1, True]


@needs_node
def test_a_refresh_writes_what_a_reload_would(web):
    """The page was opened when there was one device. The next scan found ten: the map showed five
    colours, and the legend still explained one, the table had no column for the changes."""
    config, browser = web
    _save(config, _run([ROUTER], day=12, me="", target=f"{NET}1"))
    pages, data = [_page(browser)], [browser.get("/api/topology").json()]
    before, after = _home()
    del after["stats"]["recon"]
    after["findings"] += [_finding(23, "low", "A remark")]
    _save(config, before, after)
    out = _browse("""
      const PARTS = ["tp-legend-groups", "tp-rows", "tp-meta", "tp-compared", "tp-notes", "tp-lead", "topology-heading-count"];
      const read = p => Object.fromEntries(PARTS.map(id => [id, seen(p.$(id)).concat("hidden" in p.$(id).attrs ? "hidden" : [])])
        .concat([["head", seen(p.$("tp-table").querySelector("thead"))]]));
      for (const [from, to] of [[0, 1], [1, 0]]) {
        const p = open(page[from], {}).pass(2000), q = open(page[to], {}).pass(2000);
        out["old" + to] = read(p);
        for (const x of [p, q]) x.look("changes");
        p.news(input.data[to], 1);
        out["is" + to] = read(p); out["should" + to] = read(q);
      }""", *pages, _page(browser), data=[*data, browser.get("/api/topology").json()])
    for to in "10":
        for part, words in out["should" + to].items():
            assert out["is" + to][part] == words, part
            assert part in ("tp-notes", "tp-compared") or out["old" + to][part] != words, "else this checks nothing"
    assert sum(w.startswith("li") for w in out["is1"]["tp-legend-groups"]) == 5 and "Since the earlier scan" in out["is1"]["head"]


@needs_node
def test_an_open_group_is_left_when_nothing_is_folded(web):
    """"All groups" stayed, although the newer scan was small enough to show everything."""
    config, browser = web
    _save(config, *_home())
    home = browser.get("/api/topology").json()
    _save(config, {**_crowd(), "run_id": "2026-12-21_10-00_quick_recon_made-up"})
    crowd = browser.get("/api/topology").json()
    out = _browse("""
      const p = open(page[0], {}).pass(2000), way = () => [!p.$("tp-back").hidden, !p.$("tp-strip").hidden, p.$("tp-only").textContent, p.ids().length];
      p.node("group:smart_home").fire("click"); p.pass(900); out.open = way();
      p.news(input.home, 1); out.home = way();
      p.news(input.crowd, 2); out.crowd = way();""", _page(browser), home=home, crowd=crowd)
    assert out["open"] == [True, True, "Smart home and IoT: 290 devices", 291]
    assert out["home"][:2] == [False, False] and out["home"][3] == 10
    assert out["crowd"][:2] == [False, False] and out["crowd"][3] == 1, "all groups again, not the one that was open long ago"


@needs_node
def test_every_view_shows_a_device_at_the_same_place(web):
    """The places depended on the view that was opened first, and going from Devices to Changes
    moved every disc by up to 149 px."""
    config, browser = web
    before, after = _home()
    _save(config, before, after)
    page = _page(browser)
    rest = [h for h in after["assets"] if h["ip"] != f"{NET}30"]
    _save(config, _run(rest, day=21))
    newer = browser.get("/api/topology").json()
    _only(config, before, after, _run([*rest, _host(18, "IP camera", [80])], day=21))
    out = _browse("""
      const start = view => open(page[0], { width: 1122, url: "/topology?view=" + view }).pass(2000);
      const moved = (a, b, some) => Object.keys(a).filter(id => b[id] && a[id] !== b[id] && !(some && /^group:/.test(id)));
      let p = start("devices");
      const devices = p.at(), risk = p.look("risk").at(), changes = p.look("changes").at();
      out.known = Object.keys(devices).length; out.more = Object.keys(changes).filter(id => !devices[id]);
      out.views = moved(devices, risk).concat(moved(devices, changes), moved(devices, p.look("devices").at()));
      p = start("changes");
      out.first = moved(changes, p.at()).concat(moved(devices, p.look("devices").at()));
      // and a newer scan without the camera moves no device; in Changes its shadow stands where it
      // was, also when another camera came at the same time: that one gets a place of its own
      p = start("devices");
      p.news(input.newer, 1);
      out.newer = moved(devices, p.at(), true); out.gone = !p.node("192.168.50.30");
      out.shadow = p.look("changes").at()["was-192.168.50.30"] === devices["192.168.50.30"]; out.rest = moved(devices, p.at(), true);
      p = start("changes");
      p.news(input.another, 1);
      out.beside = [p.at()["was-192.168.50.30"] === devices["192.168.50.30"], !!p.node("192.168.50.18")];""",
                  page, newer=newer, another=browser.get("/api/topology").json())
    assert out["known"] >= 15 and out["more"] == [f"was-{NET}22"]
    assert out["views"] == out["first"] == []
    assert out["newer"] == out["rest"] == [] and out["gone"] and out["shadow"]
    assert out["beside"] == [True, True]


@needs_node
def test_a_zoomed_phone_reaches_all_of_the_map_and_the_page(web):
    """Zoomed in, the map takes every swipe. It kept them: the map stopped at its end, the page did
    not move, and eight of 24 devices stayed below the screen, out of reach."""
    config, browser = web
    _save(config, *_home())
    out = _browse("""
      const p = open(page[0], { width: 356, top: 340, narrow: true }).pass(2000), w = p.w, HIGH = w.innerHeight = 700, seen_ = {};
      const swipe = by => { const touch = (name, y) => (name === "pointerdown" ? p.$("tp-canvas") : w).fire(name, { pointerId: 1, pointerType: "touch", button: 0, clientX: 180, clientY: y });
        touch("pointerdown", 350); for (let i = 1; i <= 10; i++) touch("pointermove", 350 + by * i / 10); touch("pointerup", 350 + by); };
      const look = () => p.discs().forEach(e => { const r = e.getBoundingClientRect(); if (r.top >= 0 && r.bottom <= HIGH) seen_[e.getAttribute("data-id")] = 1; });
      p.$("tp-in").fire("click");
      out.zoom = +p.$("tp-stage").vars["--z"]; out.all = p.discs().length;
      look();
      out.start = Object.keys(seen_).length;
      for (let n = 0; n < 25; n++) { swipe(-300); look(); }
      out.seen = Object.keys(seen_).length; out.low = w.scrollY; out.end = 340 + p.$("tp-canvas").clientHeight + 900 - HIGH;
      for (let n = 0; n < 25; n++) swipe(300);
      out.top = [w.scrollY, p.node("internet").getBoundingClientRect().top > 0];
      // one swipe: down beyond the top, where nothing moves any more, and then up again
      const move = (name, y) => (name === "pointerdown" ? p.$("tp-canvas") : w).fire(name, { pointerId: 1, pointerType: "touch", button: 0, clientX: 180, clientY: y });
      const top = () => p.node("internet").getBoundingClientRect().top;
      move("pointerdown", 300); move("pointermove", 500); move("pointermove", 650); const down = top();
      move("pointermove", 600); out.turned = down - top(); move("pointerup", 600);""", _page(browser))
    assert out["zoom"] == 1.6 and out["start"] < out["all"] / 2
    assert out["seen"] == out["all"], "every disc can be brought into the window"
    assert out["low"] == out["end"] and out["top"] == [0, True], "and the page scrolls to its end and back"
    assert out["turned"] == pytest.approx(50, abs=1), "turning back works at once"


@needs_node
def test_a_notch_of_the_wheel_zooms_a_little(web):
    """With Ctrl, one notch went from 1 to 2.2 and the second one to the end, while the map itself
    says "hold Ctrl to zoom". That speed was meant for the small steps of a touchpad."""
    config, browser = web
    _save(config, *_home())
    out = _browse("""
      const p = open(page[0], { width: 1122 }).pass(2000), z = () => +p.$("tp-stage").vars["--z"];
      const turn = (by, more) => { const e = p.$("tp-canvas").fire("wheel", Object.assign({ deltaY: by, deltaMode: 0, clientX: 500, clientY: 300 }, more)); return [z(), !!e.prevented]; };
      out.idle = turn(-100).concat(p.$("tp-hint").classList.contains("on"));
      out.notch = turn(-100, { ctrlKey: true }); p.$("tp-fit").fire("click");
      out.lines = turn(-3, { ctrlKey: true, deltaMode: 1 }); p.$("tp-fit").fire("click");
      for (let n = 0; n < 12; n++) turn(-5, { ctrlKey: true });
      out.pad = z();
      out.out = turn(100);""", _page(browser))
    assert out["idle"] == [1, False, True], "the page scrolls on, and a hint says how to zoom"
    assert 1.15 < out["notch"][0] < 1.35 and out["notch"][1] and 1.08 < out["lines"][0] < 1.35
    assert 1.5 < out["pad"] < 1.8 and out["out"][0] < out["pad"]


@needs_node
def test_the_map_makes_room_for_the_panel(web):
    """It slid to the left as it was: "Living room TV" became "n TV", and a group and its devices
    were outside. Now it is drawn once more for the width beside the panel."""
    config, browser = web
    _save(config, *_home())
    out = _browse("""
      let p = open(page[0], { width: 1122 }).pass(2000);
      const was = p.at(), outside = to => p.discs().filter(e => { const r = e.getBoundingClientRect(); return r.left < 0 || r.right > to; }).length;
      p.node("192.168.50.30").fire("click"); p.pass(900);
      out.beside = outside(1122 - 340 - 24); out.shown = p.discs().length; out.moved = Object.keys(was).filter(id => p.at()[id] !== was[id]).length;
      p.doc.root.fire("keydown", { key: "Escape" }); p.pass(900);
      out.back = Object.keys(was).filter(id => p.at()[id] !== was[id]).length;
      p = open(page[0], { width: 736 }).pass(2000);                // a window of 1024 px: too little for two
      out.each = p.ids().map(id => { p.node(id).fire("click"); const r = p.node(id).getBoundingClientRect(), hub = p.node("192.168.50.1").getBoundingClientRect(), x = hub.left + hub.width / 2;
        const row = [r.left >= 0 && r.right <= 736 - 364, x - 30 >= 0 && x + 30 <= 736 - 364]; p.doc.root.fire("keydown", { key: "Escape" }); return row; });""",
                  _page(browser))
    assert out["shown"] == 16 and out["beside"] == 0 and out["moved"] > 0 and out["back"] == 0
    assert len(out["each"]) == 10 and all(chosen for chosen, _router in out["each"]), "the chosen device is never behind its panel"
    assert all(router for _chosen, router in out["each"]), "and the router, where its way leads, is in view as well"


@needs_node
def test_only_the_way_to_a_bad_device_is_red(web):
    """One critical camera painted the arc, the label and the line of ten devices red, so the
    whole group looked critical."""
    config, browser = web
    before, after = _home()
    after["findings"] = [_finding(30, "critical", "Default password"), _finding(20, "medium"), _finding(32, "info")]
    _save(config, before, after)
    out = _browse("""
      const p = open(page[0], { width: 1122, url: "/topology?view=risk" }).pass(2000), lines = p.$("tp-lines");
      out.ways = lines.querySelectorAll(".tp-alarm").map(e => [e.getAttribute("class"), e.getAttribute("d").split("M").length - 1]);
      out.others = [...below(lines)].filter(e => /sev-/.test(e.getAttribute("class") || "") && !e.classList.contains("tp-alarm")).length;
      out.labels = Object.fromEntries(p.discs().filter(e => e.classList.contains("tp-chip")).map(e => [e.getAttribute("data-id").slice(6),
        [e.querySelectorAll(".tp-mark").map(m => m.textContent).join(), e.getAttribute("aria-label").includes("attention")]]));""", _page(browser))
    assert out["ways"] == [["tp-alarm sev-medium", 1], ["tp-alarm sev-critical", 1]] and out["others"] == 0, "the worst lies on top"
    assert out["labels"]["smart_home"] == ["1", True] and out["labels"]["computers"] == ["1", True]
    assert out["labels"]["media"] == ["", False]
    drawn = _Tree("""<html><body><div class="topology-page" data-view="risk"><section class="tp-stage"><svg class="tp-lines"><g class="tp-bundle g-smart_home">
        <path class="tp-bus"></path></g><path class="tp-alarm sev-critical"></path></svg><div class="tp-nodes"><button class="tp-chip g-smart_home is-bad sev-critical">
        </button></div></section></div></body></html>""")
    styled, grey = _Styled(drawn, 1440), "#5A6A84"
    assert styled.get(drawn.all("g")[0], "--k") == styled.get(drawn.all("button")[0], "--k") == grey
    assert styled.get(drawn.all("path")[1], "display") == "inline"


@needs_node
def test_a_group_that_nobody_checked_has_one_question_mark(web):
    """44 phones with a "?" each hid a quarter of every small disc, and the "!" among them."""
    config, browser = web
    run = _run([ROUTER, *(_host(n, "Phone") for n in range(40, 45)), _host(20, "Server"), *(_host(n, "Server", [22]) for n in (21, 22))],
               [_finding(41, "high")])
    run["stats"]["recon"] = {"hosts_port_scanned": 3, "not_port_scanned": [f"{NET}{n}" for n in (*range(40, 45), 20)]}
    _save(config, run)
    out = _browse("""
      const p = open(page[0], {}).pass(2000);
      out.marks = Object.fromEntries(p.discs().map(e => [e.getAttribute("data-id"), e.querySelectorAll(".tp-mark").map(m => m.textContent).join()]).filter(a => a[1]));
      out.says = p.node("group:personal").getAttribute("aria-label");
      out.one = p.node("192.168.50.42").getAttribute("aria-label");""", _page(browser))
    assert out["marks"] == {"group:personal": "1,?", f"{NET}41": "!", f"{NET}20": "?"}
    assert "ports of 5 devices were not all checked" in out["says"] and "its ports were not checked" in out["one"], "still said of each"


@needs_node
def test_a_count_is_written_once_and_says_what_it_counts(web):
    """"5 devices" was said of a group with four and one that only the earlier scan saw, and a
    folded group had its number twice, on the label and in the bubble."""
    config, browser = web
    _save(config, *_home())
    pages = [_page(browser)]
    _save(config, {**_crowd(), "run_id": "2026-12-21_10-00_quick_recon_made-up"})
    out = _browse("""
      let p = open(page[0], {}).pass(2000);
      const label = key => { const e = p.discs().filter(e => e.classList.contains("tp-chip") && e.getAttribute("data-id") === "group:" + key)[0]; return [e.textContent, e.getAttribute("aria-label")]; };
      const group = () => { p.node("group:media").fire("click"); const n = p.$("tp-panel").querySelectorAll("h3").filter(h => h.textContent.startsWith("Devices"))[0].textContent; p.doc.root.fire("keydown", { key: "Escape" }); return n; };
      out.devices = label("media"); out.heads = [group()]; p.look("changes"); out.changes = label("media"); out.heads.push(group());
      p = open(page[1], {}).pass(2000);
      out.folded = label("smart_home"); out.bubble = p.discs().filter(e => e.classList.contains("is-bubble")).map(e => e.querySelector(".tp-disc").textContent);""",
                  *pages, _page(browser))
    assert out["devices"][0].endswith("2") and ", 2 devices." in out["devices"][1]
    assert out["changes"][0].endswith("2 +1") and ", 2 devices, and 1 not seen in this scan." in out["changes"][1]
    assert out["heads"] == ["Devices2", "Devices2 +1"], "its panel says the same as its label"
    assert not re.search(r"\d", out["folded"][0]) and "290 devices" in out["folded"][1] and sorted(out["bubble"]) == ["290", "5"]


@needs_node
def test_a_hidden_tab_stands_still(web):
    """The page is told when nobody sees it: the dots wait, and so does what CSS moves, also in
    the sheet, which has a place of its own on the page."""
    config, browser = web
    _save(config, *_home())
    out = _browse("""
      const p = open(page[0], { narrow: true, url: "/topology?device=self" }).pass(6000), sheet = p.$("tp-panel").parentNode;
      const see = () => [p.doc.moves.filter(a => a.state === "runs").length, p.doc.moves.filter(a => a.state === "waits").length,
                         p.$("topology").classList.contains("is-away"), sheet.classList.contains("is-away")];
      out.seen = see();
      p.doc.hidden = true; p.doc.root.fire("visibilitychange"); out.hidden = see(); p.pass(60000); out.later = see();
      p.news(JSON.parse(p.$("tp-data").textContent), 1); out.asked = p.w.asked.length;
      p.doc.hidden = false; p.doc.root.fire("visibilitychange"); out.back = see();
      out.moves = [...new Set([].concat(...p.doc.moves.map(a => a.frames.map(f => Object.keys(f).filter(k => k !== "offset").join()))))].sort();""", _page(browser))
    dots = out["seen"][0]
    assert dots >= 4 and out["seen"][1:] == [0, False, False]
    assert out["hidden"] == out["later"] == [0, dots, True, True] and out["asked"] == 0, "and nothing is fetched"
    assert out["back"] == [dots, 0, False, False] and out["moves"] == ["opacity", "transform"]


@needs_node
def test_phones_and_less_motion(web):
    config, browser = web
    _save(config, *_home())
    out = _browse("""
      const see = p => ({ ids: p.ids().length, still: p.$("topology").classList.contains("is-still"), pause: !p.$("tp-motion").hidden,
        opening: p.$("tp-stage").classList.contains("is-opening"), mode: p.$("tp-stage").getAttribute("data-mode") });
      let p = open(page[0], { wide: true }); out.first = see(p); p.pass(2000); out.later = see(p);
      p.$("tp-motion").fire("click"); out.paused = [see(p).still, p.kept.sentinel_map_motion, p.$("tp-motion").getAttribute("aria-label")];
      out.stays = see(open(page[0], { kept: p.kept }));
      out.calm = see(open(page[0], { calm: true }));
      p = open(page[0], { narrow: true, url: "/topology?device=self" }).pass(2000);
      out.phone = see(p); out.sheet = p.panel().sheet;""", _Tree(browser.get("/topology").text))
    assert out["first"] == {"ids": 10, "still": False, "pause": True, "opening": True, "mode": "radial"}
    assert out["later"]["opening"] is False
    assert out["paused"] == [True, "off", "Play motion"] and out["stays"]["still"], "the choice is kept"
    assert out["stays"]["pause"], "so that it can be played again"
    # Less motion: the whole map at once, and nothing left to pause.
    assert out["calm"] == {"ids": 10, "still": True, "pause": False, "opening": False, "mode": "stack"}
    assert out["phone"]["mode"] == "stack" and out["phone"]["ids"] == 10 and out["sheet"]


# --- one device at two addresses -------------------------------------------- #
def _twice() -> dict:
    """A phone that got a new address during the scan is in it at .40 and at .41."""
    return _run([ROUTER, _host(40, "Phone"), _host(41, "Phone", [46888], mac=_mac(40)), _host(42, "Phone"),
                 _host(20, "Server", [22])], [_finding(41, "high"), _finding(40, "medium")], me="")


def test_a_device_at_two_addresses_is_drawn_twice_and_counted_once(config):
    data = _map(config, _twice())
    assert len(data["hosts"]) == 5 and {f"{NET}40", f"{NET}41"} <= {h["ip"] for h in data["hosts"]}
    assert "4 devices were found" in data["texts"]["devices"]
    assert {g["key"]: g["count"] for g in data["groups"]}["personal"] == 2
    assert "1 device needs attention" in data["texts"]["risk"] or "One device" in data["texts"]["risk"]
    note, = [n for n in data["notes"] if "two addresses" in n]
    assert note.startswith("1 device had two addresses in this scan and is drawn at both, but counted once: ")
    assert f"{NET}40" in note and f"{NET}41" in note
    # three addresses: a repeater answers for the devices behind it, so each is one
    many = _run([ROUTER, *(_host(n, "Phone", mac=_mac(40)) for n in (40, 41, 42))], me="")
    data = _map(config, many)
    assert "4 devices were found" in data["texts"]["devices"]
    assert not any("two addresses" in n for n in data["notes"])


def test_new_devices_are_counted_once_each(config):
    before, after = _run([ROUTER, _host(20, "Server", [22])], day=19, me=""), _twice()
    assert _map(config, before, after)["changes"]["counts"]["new"] == 2


def test_a_known_device_with_another_address_is_marked_there(config):
    before = _run([ROUTER, _host(40, "Phone"), _host(42, "Phone"), _host(20, "Server", [22])],
                  day=19, me="")
    def moved(now):
        data = _map(config, before, now)
        assert data["changes"]["counts"]["new"] == 0 and data["changes"]["counts"]["moved"] == 1
        return {h["ip"]: " ".join(h["change"]["notes"]) for h in data["hosts"]
                if h["change"]["state"] == "moved"}
    (ip, said), = moved(_twice()).items()               # the new address has the open port
    assert ip == f"{NET}41" and f"It had the address {NET}40" in said
    now = _run([ROUTER, _host(40, "Phone", [46888]), _host(41, "Phone", mac=_mac(40)),
                _host(42, "Phone"), _host(20, "Server", [22])], me="")
    (ip, said), = moved(now).items()                    # the old one has it
    assert ip == f"{NET}41" and f"Probably the same device as {NET}40" in said


def test_the_list_of_scans_counts_devices():
    rows = [{"run_id": "a", "hosts_up": 5, "devices_up": 4}, {"run_id": "b", "hosts_up": 3}]
    assert [c["devices"] for c in topology_data.choices(rows)] == [4, 3]


@needs_node
def test_the_page_counts_a_device_at_two_addresses_once(web):
    config, browser = web
    _save(config, _twice())
    page = _page(browser)
    out = _browse("""
      const p = open(page[0], {}).pass(2000);
      out.says = p.node("group:personal").getAttribute("aria-label");
      out.ids = p.ids();""", page)
    assert ", 2 devices" in out["says"] and {f"{NET}40", f"{NET}41"} <= set(out["ids"])
    assert page.text(_by_id(page, "topology-heading-count")).strip() == "4"


def test_the_map_names_both_of_its_authors_and_the_other_pages_one(web):
    def rights(path):
        return re.search(r"&copy;[^<]*reserved\.", web[1].get(path).text).group()
    assert rights("/topology") == ("&copy; 2026 Malak Mohamed, Abdullah Samir &mdash; Sentinel. "
                                   "All rights reserved.")
    assert rights("/runs") == "&copy; 2026 Abdullah Samir &mdash; Sentinel. All rights reserved."
