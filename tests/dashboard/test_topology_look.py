# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the Topology map looks like in every window: no line behind a label, no label without
its name, nothing that touches a mark, no leftover of an arc, discs as large as there is room
for, and discs that look the way the legend says. The numbers come from the script that places things, run with node, and from the
style sheets. The networks are made up."""
from __future__ import annotations

import json
import re

import pytest

from core.device_kinds import GROUPS
from dashboard.topology_data import GROUP_LOOK
from tests.dashboard.test_topology_map import (  # noqa: F401 - web needs _signed_in
    _GROUPS_JS, LAYOUT, _by_id, _canvas, _home, _node, _page, _save, _signed_in, _Styled, _Tree, needs_node, web)

# Width, height and scroll bar of the windows that pictures were looked at in.
WINDOWS = ((390, 844, 0), (768, 1024, 0), (1024, 900, 0), (1024, 768, 15), (1280, 800, 0), (1366, 768, 0), (1440, 1000, 0),
           (1920, 1080, 0))
# How many devices each group has: 23, 39, 60, 150 and 254 in all.
NETWORKS = ([2, 4, 10, 4, 2, 1], [2, 9, 19, 7, 2, 0], [1, 10, 28, 18, 3, 0], [5, 34, 63, 36, 12, 0], [8, 57, 106, 61, 22, 0])
# Homes in which one label was wrong when it was looked for with less care. Each with its window.
HARDER = (([1, 3, 7, 3, 4, 1], 768, 1024),         # the discs would lie better with a line behind a label
          ([1, 4, 14, 12, 3, 1], 768, 1024),       # a line passes just beside the corner of a label
          ([1, 6, 23, 5, 1, 1], 768, 1024),        # there is one place, and only a close look finds it
          ([4, 7, 24, 14, 5, 2], 1366, 768),       # a lower map would cost a label its name
          ([2, 9, 28, 10, 3, 1], 1366, 768),       # the label of what is not identified was too long
          ([3, 8, 7, 10, 1, 2], 1366, 768))        # smaller discs would make a slightly better picture
# The same with names of different length: here a line behind a label would save a few pixels.
NAMED = (([3, 12, 12, 16, 1, 1], 1024, 900),)

_LOOK_JS = _GROUPS_JS + r"""
  const over = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
  const holds = (b, q) => q[0] > b.x && q[0] < b.x + b.w && q[1] > b.y && q[1] < b.y + b.h;
  const box = (x, y, w, h) => ({ x: x, y: y, w: w, h: h }), far = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1]);
  // A line as points no more than a pixel apart: straight parts, or a part of the ring of the groups.
  function points(d, hub) {
    const n = d.match(/-?[\d.]+/g).map(Number), out = [[n[0], n[1]]];
    if (/A/.test(d)) {
      const phi = (x, y) => Math.atan2((x - hub.x) / hub.a, (hub.y - y) / hub.b), from = phi(n[0], n[1]);
      let to = phi(n[7], n[8]);
      if (to < from) to += 2 * Math.PI;
      for (let i = 1, k = Math.ceil((to - from) * Math.max(hub.a, hub.b)); i <= k; i++) {
        const p = from + (to - from) * i / k;
        out.push([hub.x + hub.a * Math.sin(p), hub.y - hub.b * Math.cos(p)]);
      }
    } else for (let i = 2; i < n.length; i += 2) {
      const a = out[out.length - 1], k = Math.ceil(far(a, [n[i], n[i + 1]])) || 1;
      for (let s = 1; s <= k; s++) out.push([a[0] + (n[i] - a[0]) * s / k, a[1] + (n[i + 1] - a[1]) * s / k]);
    }
    return out;
  }
  // How long the parts of a line are that a box does not cover.
  function beside(line, b) {
    const parts = [];
    let run = 0;
    line.forEach((q, i) => {
      if (holds(b, q)) { if (run) parts.push(run); run = 0; } else if (i) run += far(q, line[i - 1]);
    });
    return run ? parts.concat(run) : parts;
  }
  /* What is wrong with a picture; `up`: how far a mark reaches above its label. */
  function look(p, up) {
    const out = { behind: [], nameless: [], touched: [], stubs: [], peeking: [], loose: [], shortcut: [], arcs: 0, bare: 0 }, r = p.router, arc = {}, end = {};
    const solid = p.nodes.map(d => [d.id, d.box]).concat(p.chips.map(c => [c.key, c.box]), [
      ["internet", p.internet.box], ["router", box(r.x - r.r, r.y - r.r, 2 * r.r, 2 * r.r)],
      ["router's name", box(r.box.x, r.y + r.r, r.box.w, r.box.y + r.box.h - r.y - r.r)]]);
    p.chips.forEach(c => {
      const marks = box(c.box.x, c.box.y - up, c.box.w, up);
      if (c.form === 3) out.nameless.push(c.key);
      if (marks.y < 0) out.touched.push(c.key + ": edge");
      solid.forEach(s => { if (over(marks, s[1])) out.touched.push(c.key + ": " + s[0]); });
    });
    if (p.mode !== "radial") return out;               // a phone: one block below the other, all of them on one line
    p.trunks.forEach(t => {
      const line = points(t.d);
      end[t.key] = line[line.length - 1];
      p.chips.forEach(c => { if (c.key !== t.key && line.some(q => holds(c.box, q))) out.behind.push(t.key + " behind " + c.key); });
    });
    p.buses.forEach(b => {
      arc[b.key] = points(b.d, p.hub);
      beside(arc[b.key], p.chips.find(c => c.key === b.key).box).forEach(n => { if (n < 24) out.stubs.push(b.key + " " + Math.round(n)); });
    });
    p.buses.forEach(b => {                             // the ends are round: at the very edge of a label they would show
      const own = p.chips.find(c => c.key === b.key).box, line = arc[b.key];
      [line[0], line[line.length - 1]].forEach(q => {
        if (holds(own, q) && !holds(box(own.x + 1, own.y + 1, own.w - 2, own.h - 2), q)) out.peeking.push(b.key);
      });
    });
    p.links.forEach(l => {
      const from = points(l.d.split("Q")[0].split("A")[0])[0], own = p.chips.find(c => c.key === l.group).box;
      if (!holds(own, from) && far(from, end[l.group]) > 1 && !(arc[l.group] || []).some(q => far(q, from) < 2)) out.loose.push(l.id);
      if (!l.way.startsWith(p.trunks.find(t => t.key === l.group).d)) out.shortcut.push(l.id);
    });
    out.arcs = p.buses.length;
    out.bare = p.chips.length - p.buses.length;
    return out;
  }
"""
_ALL_JS = _LOOK_JS + r"""
  const shares = JSON.parse(process.argv[2]), n = shares.reduce((a, b) => a + b), up = Number(process.argv[4]);
  const words = JSON.parse(process.argv[5]), named = process.argv[6] === "named";
  function home() {
    return groups(n, shares).map(g => Object.assign(g, words[g.key], { items: g.items.map((d, i) =>
      named ? Object.assign(d, L.nameWidths(HOUSE[g.key][i % HOUSE[g.key].length])) : d) }));
  }
  done(JSON.parse(process.argv[3]).map(([window, screen, width]) => {
    const p = L.layout({ width: width, height: Math.max(560, Math.min(900, screen - 250)), screen: screen, groups: home() });
    return Object.assign(look(p, up), { at: shares.join("+") + ", " + window + "x" + screen, n: n, window: window, mode: p.mode, discs: p.tier.name });
  }));
"""


def _px(value: str) -> float:
    return float(re.fullmatch(r"(-?[\d.]+)(?:px)?", value)[1])


def _marks(mode: str) -> tuple:
    """Where the number and the question mark of a label sit, in the Devices and the Risk view: how
    far from its left and its right end, and how far they reach above it with their ring."""
    page = _Tree("<html><body>" + "".join(
        f'<div class="topology-page" data-view="{view}"><section class="tp-stage" data-mode="{mode}"><div class="tp-nodes"><button class="tp-chip">'
        '<i class="tp-mark is-bad"></i><i class="tp-mark is-unsure"></i></button></div></section></div>'
        for view in ("devices", "risk")) + "</body></html>")
    styled, marks = _Styled(page, 390 if mode == "stack" else 1440), page.all("i")
    border = _px(styled.get(page.all("button")[0], "border").split()[0])
    ring = _px(styled.get(marks[0], "box-shadow").split()[3])
    ends = [_px(value) for m in marks for side in ("left", "right") if (value := styled.get(m, side)) not in ("", "auto")]
    bad, unsure = marks[2:]                            # in the Risk view both are there
    if mode == "stack":                                # and both at the right end
        assert _px(styled.get(unsure, "right")) >= _px(styled.get(bad, "right")) + _px(styled.get(bad, "min-width")) + ring, "side by side"
    return ends, max(ring - border - _px(styled.get(m, "top")) for m in marks)


@pytest.fixture(scope="module")
def pictures():
    """What is wrong with the maps of five networks in eight windows, and of a few more homes."""
    sizes = [(window, high, _canvas(window, bar)) for window, high, bar in WINDOWS]
    assert [s[2] for s in sizes] == [356, 734, 736, 721, 992, 1078, 1122, 1122]
    jobs = [(network, sizes, "") for network in NETWORKS]
    jobs += [(network, [(window, high, _canvas(window))], names) for homes, names in ((HARDER, ""), (NAMED, "named"))
             for network, window, high in homes]
    up, words = _marks("radial")[1], {k: {"label": g.label, "short": GROUP_LOOK[k][1]} for k, g in GROUPS.items()}
    out = [p for network, at, names in jobs
           for p in _node(_ALL_JS, LAYOUT, json.dumps(network), json.dumps(at), up, json.dumps(words), names)]
    assert len(out) == 47 and {p["mode"] for p in out} == {"radial", "stack"}
    return out


def _with(pictures: list, what: str) -> dict:
    return {p["at"]: p[what] for p in pictures if p[what]}


@needs_node
def test_no_line_to_a_group_runs_behind_another_label(pictures):
    """At 768 and 1024 px the line to the media ran behind the label of the phones: it looked as
    if they hung on it."""
    assert _with(pictures, "behind") == {}


@needs_node
def test_every_label_says_which_group_it_is(pictures):
    """With 60 devices one label at 1440 and 1920 px was an icon with a number, and in other homes
    the label of the devices that are not identified."""
    assert _with(pictures, "nameless") == {}


@needs_node
def test_nothing_touches_the_marks_of_a_label(pictures):
    """The question mark stuck out on the left and lay against the words of the next device, which
    then seemed to ask something. Now both marks end where the label ends, and the room above it
    is free, whether they are there or not."""
    for mode in ("radial", "stack"):
        ends, up = _marks(mode)
        assert len(ends) == 4 and min(ends) >= 0, (mode, ends)
        assert 5 < up < 14, "on the edge of the label, not on its words"
    assert _with(pictures, "touched") == {}


@needs_node
def test_an_arc_is_drawn_where_enough_of_it_can_be_seen(pictures):
    """The arc of a small group was hidden behind its label, but for a stub of a few pixels."""
    assert _with(pictures, "stubs") == {}
    assert _with(pictures, "peeking") == {}, "an end that stops under the label does not stick out"
    wide = [p for p in pictures if p["mode"] == "radial"]
    assert all(p["arcs"] >= (2 if p["n"] > 40 else 1) for p in wide) and any(p["bare"] for p in wide), "large groups have one, small ones may not"
    assert _with(pictures, "loose") == {}, "a line starts at its arc, or where the line from the router ends"
    assert _with(pictures, "shortcut") == {}, "the lit way of a device follows the line to its group"


@needs_node
def test_the_discs_do_not_shrink_for_the_labels(pictures):
    """The room for the marks of the labels cost some homes of up to 34 devices their large discs."""
    wide = [p for p in pictures if p["n"] <= 34 and p["window"] >= 1280]
    assert len(wide) == 5 and {p["discs"] for p in wide} == {"full"}, wide


@needs_node
def test_a_new_device_moves_nobody_when_a_close_look_finds_a_place_for_its_label():
    """Without that look the whole map was made anew, with smaller discs, for one more device."""
    out = _node(_GROUPS_JS + r"""
      const all = groups(16, [1, 2, 7, 3, 2, 1]), size = { width: 734, height: 774, screen: 1024 };
      const p = L.layout(Object.assign({ groups: all }, size)), at = {};
      p.nodes.forEach(d => { at[d.id] = [d.x, d.y]; });
      all[1].items.push({ id: "new", one: LONG, two: LONG * 0.55 });
      const q = L.layout(Object.assign({ groups: all, keep: L.places(p) }, size));
      done({ drawn: q.nodes.length, moved: q.nodes.filter(d => d.id !== "new" && String(at[d.id]) !== String([d.x, d.y])).length,
             discs: [p.tier.name, q.tier.name], nameless: q.chips.filter(c => c.form === 3).length, faults: L.faults(q) });
    """, LAYOUT)
    assert out == {"drawn": 17, "moved": 0, "discs": ["full", "full"], "nameless": 0, "faults": []}


@needs_node
def test_a_view_with_fewer_devices_draws_its_own_arcs():
    """The other views leave out the devices that were not seen. The labels stay where they are, an
    arc that has become too short goes, and the picture with all devices is not touched."""
    out = _node(_LOOK_JS + r"""
      const p = plan(40, 1122), before = JSON.stringify(p), gone = {}, all = p.links.filter(l => l.group === "smart_home");
      all.forEach((l, i) => { if (i !== all.length >> 1) gone[l.id] = 1; });
      const q = L.without(p, gone), few = look(q, 0);
      done({ same: JSON.stringify(p) === before, labels: JSON.stringify(q.chips) === JSON.stringify(p.chips),
             left: q.links.filter(l => l.group === "smart_home").length, arc: [p, q].map(x => x.buses.some(b => b.key === "smart_home")),
             wrong: few.stubs.concat(few.loose, few.behind) });
    """, LAYOUT)
    assert out == {"same": True, "labels": True, "left": 1, "arc": [True, False], "wrong": []}


@needs_node
def test_a_device_that_was_not_seen_is_a_dashed_disc_in_every_size():
    """In the smallest size it was as solid and bright as a new one; the legend promises dashes."""
    sizes = _node(_GROUPS_JS + "done(L.TIERS.map(t => t.name));", LAYOUT)
    page = _Tree('<html><body><div class="topology-page" data-view="changes"><section class="tp-stage">' + "".join(
        f'<div class="tp-nodes" data-tier="{size}"><button class="tp-node g-media is-ghost"><span class="tp-disc"></span></button>'
        '<button class="tp-node g-media is-new"><span class="tp-disc"></span></button></div>' for size in sizes)
        + '</section><i class="tp-sample is-ghost"><span class="tp-disc"></span></i></div></body></html>')
    styled, [*discs, legend] = _Styled(page, 1440), page.all("span")
    assert "dashed" in styled.get(legend, "border") and len(discs) == 2 * len(sizes) == 10
    for size, ghost, new in zip(sizes, discs[::2], discs[1::2]):
        assert "var(--k)" in styled.get(new, "background"), "in the colour of its group"
        assert "var(--k)" not in styled.get(ghost, "background"), size
        assert styled.get(ghost, "border") == styled.get(legend, "border"), size


def test_the_table_leaves_out_the_maker_only_where_it_needs_the_room(web):  # noqa: F811
    """From 821 px on the menu stands beside the page, and the last column, what has changed, was
    out of sight up to 930 px. Without an earlier scan there is no such column."""
    config, browser = web
    before, after = _home()
    every = ["Device", "Address", "Maker", "Open services", "Worst finding"]
    for scan, widths, there in ((after, (600, 821), every),
                                (before, (821, 960), every[:2] + every[3:] + ["Since the earlier scan"])):
        _save(config, scan)
        page = _page(browser)
        heads = page.all("th", _by_id(page, "tp-table"))
        for width in widths:
            styled = _Styled(page, width)
            assert [_Tree.text(t) for t in heads if styled.get(t, "display") != "none"] == there, width
            assert {styled.get(t, "padding-left") for t in heads} == {"8px"}, "narrow cells, or five columns do not fit either"
