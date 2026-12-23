# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How the Topology page behaves in a browser: clicks on labels, the room beside the panel, full
screen, the list of scans, and a scan that is running. The browser is the small one of
test_topology_map.py; the pages and the answers come from the real dashboard."""
from __future__ import annotations

import json
from contextlib import contextmanager

import pytest

from core import device_names, readiness
from dashboard import assets, topology_data
from tests.dashboard.test_topology_map import (  # noqa: F401 - web needs _signed_in
    NET, _browse, _by_id, _home, _host, _mac, _page, _run, _save, _signed_in, _Styled, _Tree, needs_node, web)

pytestmark = needs_node
HIDDEN = "hidden"
SO_FAR = 4                          # devices that a running scan has found; the map adds the appliance
# How large the map is drawn, the devices that are not all in view (`W`: the width beside the
# panel), and a press, a move of the pointer and what the browser makes of it: a click.
_LOOK_JS = """
      const size = p => p.$("tp-view").style.transform ? p.$("tp-view").moved()[2] : 1;
      const outside = (p, W, H) => p.discs().filter(e => { const r = e.getBoundingClientRect();
        return r.left < -1 || r.right > W + 1 || r.top < -1 || r.bottom > (H || p.$("tp-canvas").clientHeight) + 1; }).map(e => e.getAttribute("data-id"));
      const drag = (p, on, dx, dy) => { on.fire("pointerdown", { pointerId: 1, clientX: 300, clientY: 300, button: 0 });
        p.w.fire("pointermove", { pointerId: 1, clientX: 300 + dx, clientY: 300 + dy }); p.w.fire("pointerup", { pointerId: 1 }); on.fire("click"); p.pass(900); };
"""


@contextmanager
def _scanning(web, run: dict):
    """The scan `run` is going on: it holds the run slot, and its file has no end yet."""
    config, browser = web
    slot = browser.app.state.run_state
    _save(config, {**run, "finished_at": ""})
    assert slot.try_start(run["workflow"], run["target"], run["run_id"])
    try:
        yield
    finally:
        slot.finish()


def _json(browser, url: str):
    answer = browser.get(url)
    assert answer.status_code == 200, url
    return answer.json()


def _so_far(page):
    """The page as far as it is there when its script runs: the box about the running scan at
    the bottom of every page is written later."""
    def without(e):
        return e if isinstance(e, str) else [e[0], e[1], [without(k) for k in e[2]
                                                          if isinstance(k, str) or k[1].get("id") != "live-indicator"]]
    page.root = without(page.root)
    return page


# ------------------------------------------------------------ clicks and room --- #
def test_a_click_on_any_part_of_a_label_opens_its_panel(web):  # noqa: F811
    """Clicks on the name, the icon and the number of a label opened its panel and shut it again:
    beside the panel the map is drawn anew, and with it what had just been clicked."""
    config, browser = web
    _save(config, *_home())
    out = _browse("""
      const p = open(page[0], { width: 1122 }).pass(2000), title = () => (p.panel() || { title: "" }).title;
      const click = e => { e.fire("click"); p.pass(900); return title(); }, part = (id, what) => p.node(id).querySelector(what);
      out.label = ["svg", "span", "b"].map(what => {
        const e = part("group:personal", what), opened = click(e);
        return [opened, e.isConnected, click(part("group:personal", what))]; });
      out.device = [".tp-disc", ".tp-name"].map(what => [click(part("192.168.50.30", what)), click(part("192.168.50.30", what))]);
      out.next = [click(part("group:personal", "span")), click(part("192.168.50.30", ".tp-name"))];
      out.empty = click(p.$("tp-canvas"));""", _page(browser))
    assert out["label"] == [["Phones and tablets", False, ""]] * 3, "open, although the label was written anew; and shut"
    assert out["device"] == [["front-door", ""]] * 2 and out["next"] == ["Phones and tablets", "front-door"]
    assert out["empty"] == "", "a click beside everything shuts it"


def test_beside_the_panel_all_of_the_map_is_in_view(web):  # noqa: F811
    """With less than 700 px beside the panel (a window of 1280 or 1024 px) the map was moved
    aside: names were cut, and devices were outside."""
    config, browser = web
    _save(config, *_home())
    out = _browse(_LOOK_JS + """
      const press = (p, id, times) => { for (; times; times--) p.$(id).fire("click"); p.pass(900); return size(p); };
      out.all = [701, 736, 992, 1063].map(width => {
        const p = open(page[0], { width }).pass(2000), was = p.at(), high = p.$("tp-canvas").style.height, all = p.discs().length, row = {};
        row.each = p.ids().map(id => { p.node(id).fire("click"); p.pass(900); const lost = outside(p, width - 364); return [p.panel() && id, lost, size(p) < 1, p.discs().length === all]; });
        row.low = p.$("tp-out").disabled && !p.$("tp-stage").hasAttribute("data-zoomed");
        row.high = p.$("tp-canvas").style.height === high;
        p.doc.root.fire("keydown", { key: "Escape" }); p.pass(900);
        row.back = JSON.stringify(p.at()) === JSON.stringify(was) && size(p) === 1;
        return row; });
      const p = open(page[0], { width: 992 }).pass(2000);
      out.near = [press(p, "tp-in", 2)];                            // zoomed in, everything keeps its size
      p.node("192.168.50.30").fire("click"); p.pass(900); out.near.push(size(p));
      p.doc.root.fire("keydown", { key: "Escape" }); p.pass(900); out.near.push(size(p));
      p.node("192.168.50.30").fire("click"); p.pass(900);
      out.fit = [press(p, "tp-fit", 1), press(p, "tp-in", 9)];
      out.fit.push(press(p, "tp-out", 9)); out.whole = outside(p, 992 - 364);
      p.doc.root.fire("keydown", { key: "Escape" });
      out.behind = p.ids().filter(id => { p.node(id).fire("click"); press(p, "tp-fit", 1); press(p, "tp-in", 3); return outside(p, 992 - 364).includes(id); });""", _page(browser))
    for row in out["all"]:
        assert len(row["each"]) == 10
        assert all(shown and not lost and smaller and complete for shown, lost, smaller, complete in row["each"]), row
        assert row["low"] and row["high"] and row["back"], "that is the whole map; the page below it stays where it was"
    first, beside, after = out["near"]
    assert first == pytest.approx(2.56) and beside == first and after == first
    least, most, again = out["fit"]
    assert least == again < 1 and most == 4 and out["whole"] == [], "and the buttons lead there and back"
    assert out["behind"] == [], "what was chosen does not grow until it is behind the panel"


def test_a_small_map_beside_the_panel_can_be_used_like_any_other(web):  # noqa: F811
    """There all of the map is in view at less than its full size, and that size is what the
    buttons, the wheel, the search and a drag have to go by."""
    config, browser = web
    small = _home()[1]
    more = _run(small["assets"] + [_host(n, "Phone") for n in range(100, 112)], day=10)
    _save(config, more, *_home())
    out = _browse(_LOOK_JS + """
      const q = open(page[1], { width: 736 }).pass(2000);
      drag(q, q.node("192.168.50.30"), 0, 0);
      out.filled = [q.discs().length, parseFloat(q.$("tp-view").style.height) * size(q) / q.$("tp-canvas").clientHeight];
      const p = open(page[0], { width: 736 }).pass(2000), canvas = p.$("tp-canvas"), W = 736 - 364;
      const says = () => [(p.panel() || { title: "" }).title, +size(p).toFixed(3), outside(p, W).length === 0, !p.$("tp-out").disabled, p.$("tp-stage").hasAttribute("data-zoomed")];
      const press = id => { p.$(id).fire("click"); p.pass(900); return says(); };
      const wheel = by => { const e = canvas.fire("wheel", { deltaY: by, deltaMode: 0, clientX: 100, clientY: 100 }); p.pass(900); return [!!e.prevented].concat(says()); };
      const click = id => drag(p, p.node(id), 0, 0);
      click("192.168.50.30"); out.whole = says();
      drag(p, canvas, 80, 0); out.vain = says().concat(p.$("tp-hint").classList.contains("on"));
      drag(p, p.node("192.168.50.31"), 6, 0); out.shaky = p.panel().title;
      click("192.168.50.30");
      out.near = press("tp-in"); const was = p.$("tp-view").moved();
      drag(p, canvas, -40, 0); out.dragged = says(); out.moved = p.$("tp-view").moved()[0] - was[0];
      p.node("192.168.50.31").fire("click", { detail: 0 }); p.pass(900); out.enter = [p.panel().title];
      p.node("192.168.50.31").fire("click", { detail: 0 }); p.pass(900); out.enter.push((p.panel() || { title: "" }).title);
      p.node("192.168.50.30").fire("click", { detail: 0 }); p.pass(900);
      out.less = press("tp-out"); press("tp-in"); out.wheel = [wheel(240), wheel(240)];
      press("tp-in"); p.type("front"); out.search = says(); p.type(""); out.emptied = says();
      press("tp-in"); click("group:personal");
      p.$("tp-panel").querySelectorAll("button").filter(b => b.textContent === "Show only this group")[0].fire("click"); p.pass(900);
      click("192.168.50.32"); out.only = says();
      press("tp-in"); p.$("tp-back").fire("click"); p.pass(900); out.all = says();""", _page(browser), _page(browser, f"/topology?run={more['run_id']}"))
    title, least, *rest = out["whole"]
    assert title == "front-door" and least < 0.6 and rest == [True, False, False]
    assert out["filled"][0] > 23 and 0.9 < out["filled"][1] <= 1.01, "it is laid out as high as the space for it"
    assert out["vain"] == [*out["whole"], True], "a drag that moves nothing is explained, and shuts nothing"
    assert out["shaky"] == "Printer", "a click with an unsteady hand is a click"
    near = pytest.approx(1.6 * least, abs=0.002)
    assert out["near"][1] < 1 and out["near"][1] == near and out["near"][3:] == [True, True], "larger, though not its full size"
    assert out["dragged"][0] == title and out["dragged"][1] == near and out["moved"] == pytest.approx(-40)
    assert out["enter"] == ["Printer", "Printer"], "Enter opens a device after a drag too, and does not shut its panel"
    assert out["less"] == out["whole"] and out["wheel"] == [[True, *out["whole"]], [False, *out["whole"]]]
    for what in ("search", "emptied", "only", "all"):
        assert out[what][1] < 1 and out[what][2:] == [True, False, False], what


def test_full_screen_shows_the_whole_map_on_a_low_window(web):  # noqa: F811
    """No map is lower than 480 px, and nothing scrolls in full screen. On a phone held sideways
    the lower part of the map could not be reached, not even zoomed in."""
    config, browser = web
    many = [{**device, "ip": f"{NET}{n}", "mac": ""} for n in range(2, 254) for device in _home()[1]["assets"][-1:]]
    _save(config, _run(many, me="", day=10), *_home())
    out = _browse(_LOOK_JS + """
      input.rooms.forEach(([n, wide, high]) => {
        const p = open(page[n], { width: wide }).pass(2000), canvas = p.$("tp-canvas"), room = p.$("tp-room");
        const box = () => p.discs().map(e => e.getBoundingClientRect());
        p.doc.fullscreenElement = p.$("tp-stage"); room.style.height = high + "px"; p.w.fire("resize"); p.pass(3000);
        const all = box(), row = { canvas: canvas.clientHeight, discs: all.length, outside: all.filter(r => r.left < -1 || r.right > wide + 1 || r.top < -1 || r.bottom > high + 1).length };
        for (let i = 0; i < 3; i++) p.$("tp-in").fire("click");     // and zoomed in, down to its lowest device
        drag(p, canvas, 0, -9999); row.lowest = Math.max(...box().map(r => r.bottom)) <= high + 1; drag(p, canvas, 0, 9999); row.highest = Math.min(...box().map(r => r.top)) >= -1;
        p.$("tp-fit").fire("click"); drag(p, p.discs().slice(-1)[0], 0, 0);
        if (wide < 1000) row.beside = [!!p.panel(), outside(p, wide - 364, high)];
        out[[n, wide, high].join(" ")] = row; });""",
                  _page(browser), _page(browser, f"/topology?run={_run([], day=10)['run_id']}"),
                  rooms=[[0, 844, 326], [0, 915, 348], [0, 1280, 496], [0, 1920, 1016], [1, 844, 326]])
    assert len(out) == 5 and out["1 844 326"]["discs"] > 250
    for where, row in out.items():
        high = int(where.split()[2])
        assert 0.9 * min(high, 480) < row["canvas"] <= high + 1 and row["outside"] == 0, where
        assert row.get("beside", [True, []]) == [True, []], where
        assert row["lowest"] and row["highest"], where


def test_a_phone_that_is_turned_in_full_screen_keeps_its_room_for_the_map(web):  # noqa: F811
    """The parts of the bar are below each other there, and the search field grew in height."""
    _save(web[0], *_home())
    page = _page(web[1])
    [field] = [t for t in page.all("div") if t[1].get("class") == "tp-find"]
    for width, grows in ((390, False), (640, False), (641, True), (1440, True)):
        assert (_Styled(page, width).get(field, "flex") != "none") == grows, width


# ----------------------------------------------------------- the list of scans --- #
def test_after_back_the_list_names_the_scan_on_the_map(web):  # noqa: F811
    """The browser puts back what was chosen in the list last. It then named another scan than
    the one on the page, and choosing that one again did nothing."""
    config, browser = web
    earlier, latest = _home()
    _save(config, earlier, latest)
    pages = _page(browser), _page(browser, f"/topology?run={earlier['run_id']}")
    out = _browse("""
      out.lists = page.map(tree => {
        const p = open(tree, {}), list = p.$("topology-run"), first = list.value;
        list.value = input.other;                       // what the browser does, also with a page that it had only put aside
        p.w.fire("pageshow", { persisted: true });
        return [first, list.value, p.w.location.href]; });""", *pages, other=latest["run_id"])
    assert out["lists"] == [["latest", "latest", ""], [earlier["run_id"], earlier["run_id"], ""]]
    assert all(_by_id(page, "tp-run")[1]["autocomplete"] == "off" for page in pages)


def test_from_the_keyboard_only_enter_or_leaving_the_list_opens_a_scan(web):  # noqa: F811
    """Each arrow key opened the next scan at once, and on the new page the focus was gone."""
    config, browser = web
    earlier, latest = _home()
    _save(config, earlier, latest)
    out = _browse("""
      const after = act => {
        const p = open(page[0], {}), list = p.$("topology-run");
        p.doc.hasFocus = () => true;
        const to = id => { list.value = id; list.fire("change"); }, key = (name, id) => { list.fire("keydown", { key: name }); if (id) to(id); };
        list.focus(); act(key, to, p, list); return p.w.location.href; };
      const pass = key => { key("ArrowDown", input.ids[1]); key("ArrowDown", input.ids[0]); };
      out.keys = after(pass);
      out.enter = after(key => { pass(key); key("Enter"); });
      out.left = after((key, to, p, list) => { pass(key); list.fire("blur"); });
      out.away = after((key, to, p, list) => { pass(key); p.doc.hasFocus = () => false; list.fire("blur"); });      // another window
      out.same = after((key, to, p, list) => { pass(key); key("ArrowUp", "latest"); key("Enter"); list.fire("blur"); });
      out.open = after((key, to) => { key("ArrowDown"); key("Enter"); to(input.ids[0]); });                 // in the opened list
      out.mouse = after((key, to) => to(input.ids[0]));
      out.soon = after((key, to, p, list) => { const now = Date.now(); key("ArrowDown", input.ids[1]); p.w.Date = { now: () => now + 400 }; to(input.ids[0]); });
      out.view = after((key, to, p) => { p.look("risk"); to(input.ids[0]); });""", _page(browser), ids=[earlier["run_id"], latest["run_id"]])
    there = f"/topology?run={earlier['run_id']}"
    assert out["keys"] == out["away"] == out["same"] == "", "to pass a scan is not to choose it"
    assert out["enter"] == out["left"] == out["open"] == out["mouse"] == out["soon"] == there and out["view"] == there + "&view=risk"


def test_a_chosen_scan_is_opened_once(web):  # noqa: F811
    """Its page takes seconds. A click beside the list meanwhile asked for it again."""
    config, browser = web
    earlier, latest = _home()
    _save(config, earlier, latest)
    out = _browse("""
      const p = open(page[0], {}), list = p.$("topology-run"), went = () => { const to = p.w.location.href; p.w.location.href = ""; return to !== ""; };
      p.doc.hasFocus = () => true;
      list.value = input.ids[0]; list.fire("change"); out.once = [went()];
      list.fire("blur"); out.once.push(went());
      list.fire("keydown", { key: "Enter" }); out.again = went();       // the loading was stopped, for example
      list.value = input.ids[1]; list.fire("blur"); out.other = went();
      p.w.fire("pageshow", { persisted: true });
      list.value = input.ids[1]; list.fire("blur"); out.back = went();""", _page(browser), ids=[earlier["run_id"], latest["run_id"]])
    assert out["once"] == [True, False] and out["again"] and out["other"] and out["back"]


# ------------------------------------------------------------- a running scan --- #
def test_a_page_opened_during_a_scan_says_so_from_the_start(web):  # noqa: F811
    """It did only after eight seconds, and then its note pushed the map down."""
    config, browser = web
    earlier, now = _home()
    _save(config, earlier)

    def noted(page):
        return [HIDDEN not in _by_id(page, name)[1] for name in ("tp-strip", "tp-live")]

    assert noted(_page(browser)) == [False, False], "no scan is running"
    with _scanning(web, now):
        pages = [_so_far(_page(browser, url)) for url in
                 ("/topology", f"/topology?run={now['run_id']}", f"/topology?run={earlier['run_id']}")]
        status = _json(browser, "/api/status")
    assert [noted(page) for page in pages] == [[True, True], [True, True], [False, False]], "the last one was chosen, and is over"
    assert ".tp-strip" in "".join(map(_Tree.text, pages[0].all("noscript"))), "without scripts no device appears"
    out = _browse("""
      out.live = page.map(tree => {
        const p = open(tree, { wide: true }), live = () => [p.$("tp-strip").there, p.$("tp-live").there, p.doc.querySelector(".tp-radar").classList.contains("on")];
        const first = live(); p.pass(2000);
        p.doc.root.fire("sentinel:status", { detail: input.status }); p.pass(900);
        return [first, live(), p.w.asked.length]; });""", *pages, status=status)
    assert out["live"][:2] == [[[True] * 3, [True] * 3, 0]] * 2, "the first look at the status changes nothing"
    assert out["live"][2] == [[False] * 3, [False] * 3, 0]


def test_a_scan_that_ends_before_the_first_look_is_noticed(web):  # noqa: F811
    """The page took it for the way things were, and said "still running" for good."""
    config, browser = web
    earlier, now = _home()
    _save(config, earlier)
    with _scanning(web, {**now, "assets": now["assets"][:SO_FAR]}):
        page = _so_far(_page(browser))
    _save(config, now)
    ended = _json(browser, "/api/status")
    out = _browse("""
      const tell = (p, active) => { p.doc.root.fire("sentinel:status", { detail: { active: active, runs: input.ended.runs } }); p.pass(900); };
      const says = p => [p.$("tp-meta").textContent.includes("still running"), p.notes().some(n => n.includes("still running")), p.$("tp-live").there, p.ids().length];
      out.all = [null, { workflow: "wifi_scan", run_id: "" }].map(active => {         // the next one may be running already
        const p = open(page[0], {}).pass(2000), before = says(p);
        p.w.answer = JSON.parse(JSON.stringify(input.newer));
        tell(p, active); const after = says(p); tell(p, active);
        return [before, after, p.w.asked]; });""", page, ended=ended, newer=_json(browser, "/api/topology"))
    for running, (before, after, asked) in zip((False, True), out["all"]):
        assert before == [True, True, True, SO_FAR + 1] and after == [False, False, running, len(now["assets"])]
        assert asked == ["/api/topology"]


def test_a_scan_that_ends_while_the_page_is_made_is_noticed(web, monkeypatch):  # noqa: F811
    config, browser = web
    earlier, now = _home()
    _save(config, earlier)
    slot, read = browser.app.state.run_state, topology_data.payload

    def ends(*args):
        found = read(*args)
        _save(config, now)
        slot.finish()
        return found
    with _scanning(web, {**now, "assets": now["assets"][:SO_FAR]}):
        monkeypatch.setattr(topology_data, "payload", ends)
        page = _page(browser)
    assert "still running" in _Tree.text(_by_id(page, "tp-meta"))
    assert _by_id(page, "topology")[1]["data-runs"] != _json(browser, "/api/status")["runs"]


def test_a_device_does_not_change_its_name_back_and_forth(web, monkeypatch):  # noqa: F811
    """Only the inventory knows whose address it was in a scan without hardware addresses, and it
    is too slow for a running scan. The name came at first, went, and could stay away, because
    the run is still held for a while after its result is finished."""
    config, browser = web
    earlier, now = _home()
    now["assets"] = [{**a, "mac": ""} for a in now["assets"]]
    _save(config, earlier)
    config.root.joinpath("data", "state").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(device_names, "load", lambda _config: {_mac(32): "Kitchen tablet"})
    url = f"?run={now['run_id']}"

    def names():
        shown = json.loads(_Tree.text(_by_id(_page(browser, "/topology" + url), "tp-data")))
        return [next(h["name"] for h in d["hosts"] if h["ip"] == f"{NET}32") for d in (shown, _json(browser, "/api/topology" + url))]

    def follows():
        first = names()
        _save(config, now)
        assert first == ["Phone or tablet"] * 2 and names() == ["Kitchen tablet"] * 2
    with _scanning(web, now):
        follows()
    _save(config, {**now, "finished_at": ""})
    monkeypatch.setattr(readiness, "active_run", lambda _config: {          # started on the front panel
        "workflow": now["workflow"], "target": now["target"], "run_id": now["run_id"], "started_at": now["started_at"]})
    follows()


def test_a_chosen_scan_is_followed_to_its_end(web, monkeypatch):  # noqa: F811
    """A running scan that was chosen in the list, or by its report, stayed "still running"."""
    config, browser = web
    earlier, now = _home()
    _save(config, earlier)
    url, looked = f"?run={now['run_id']}", []
    monkeypatch.setattr(assets, "inventory", lambda *a, of=assets.inventory: looked.append(1) or of(*a))
    with _scanning(web, {**now, "assets": now["assets"][:SO_FAR]}):
        page, during = _page(browser, f"/topology{url}"), _json(browser, "/api/status")
        assert not looked
        for whose, times in (("", 0), (url, 0), (f"?run={earlier['run_id']}", 1)):
            looked.clear()
            _json(browser, "/api/topology" + whose)
            assert len(looked) == times, "a second of work, too much for a map that follows a scan"
        later = _run(now["assets"], day=21)
    _save(config, now, later)
    out = _browse("""
      const p = open(page[0], { url: "/topology" + input.url }).pass(2000), tell = d => { p.doc.root.fire("sentinel:status", { detail: d }); p.pass(900); };
      const says = () => [p.$("tp-meta").textContent, p.$("tp-live").there, p.ids().length];
      p.w.answer = JSON.parse(p.$("tp-data").textContent);
      for (let i = 0; i < 3; i++) tell(input.during);               // it grows: every third time is enough
      out.during = says().concat(p.w.asked.length);
      p.w.answer = input.newer;
      tell(input.after); out.after = says();
      tell(input.during); tell(Object.assign({}, input.after, { runs: "another" })); out.asked = p.w.asked;""",
                  page, url=url, during=during, after=_json(browser, "/api/status"), newer=_json(browser, "/api/topology" + url))
    assert "still running" in out["during"][0] and out["during"][1:] == [True, SO_FAR + 1, 1]
    assert out["after"] == ["Quick recon, 2026-12-20 10:00 UTC · report · all devices", False, len(now["assets"])]
    assert out["asked"] == ["/api/topology" + url] * 2, "a scan that is over does not change any more"


def test_a_first_scan_that_finds_nothing_says_so(web):  # noqa: F811
    """The empty page went on saying that the scan had not finished, because the page after it
    has no map either."""
    config, browser = web
    nothing = {**_home()[1], "assets": [], "findings": []}
    none = _page(browser)
    with _scanning(web, nothing):
        page, during, same = _page(browser), _json(browser, "/api/status"), _json(browser, "/api/topology")
    cut = _json(browser, "/api/topology")
    _save(config, nothing)
    over, empty = _json(browser, "/api/topology"), _page(browser)
    _save(config, {**nothing, "run_id": "2026-12-21_10-00_quick_recon_next"})
    next_one = _json(browser, "/api/topology")
    heard = {**nothing, "run_id": "2026-12-22_10-00_wifi_scan_made-up", "assets": [{"mac": _mac(5), "kind": "wifi_ap"}]}
    with _scanning(web, heard):
        radio = [_page(browser)]
    _save(config, heard)
    radio.append(_json(browser, "/api/topology"))
    out = _browse("""
      const asks = (tree, answer, active) => { const p = open(tree, {}); p.w.answer = answer;
        p.doc.root.fire("sentinel:status", { detail: { active: active, runs: "another" } }); return [p.w.asked.length, p.w.reloads]; };
      out.same = asks(page[1], input.same, input.during.active);
      out.ended = [asks(page[1], input.cut, null), asks(page[1], input.nothing, null)];
      out.begun = asks(page[0], input.same, input.during.active);
      out.over = asks(page[2], input.nothing, null);
      out.next = asks(page[2], input.next, null);
      out.radio = asks(page[3], input.radio, null);""", none, page, empty, radio[0], next=next_one, radio=radio[1],
                  during=during, same=same, cut=cut, nothing=over)
    assert [d["empty"]["key"] for d in (same, cut)] == ["unfinished", "cut"]
    assert out["next"] == [1, 1], "the page names the scan, and this is another one"
    assert out["radio"] == [1, 1], "and it says whether that one is running"
    assert out["ended"] == [[1, 1], [1, 1]] and out["begun"] == [1, 1], "another page altogether"
    assert out["same"] == out["over"] == [1, 0], "and it is not loaded over and over"


def test_an_answer_that_was_lost_is_asked_for_again(web):  # noqa: F811
    """One lost answer at the end of a scan, and its last state never came."""
    config, browser = web
    earlier, now = _home()
    _save(config, earlier)
    with _scanning(web, {**now, "assets": now["assets"][:SO_FAR]}):
        page = _page(browser)
    _save(config, now)
    out = _browse("""
      const kept = [], lost = {
        line(p) { p.w.fetch = to => { p.w.asked.push(to); return { then() { return { then() { return { catch(act) { act(); } }; } }; } }; }; },
        server(p) { p.w.fetch = to => { p.w.asked.push(to); return { then(a) { const r = a({ ok: false }); return { then(b) { b(r); return { catch() {} }; } }; } }; }; },
        hidden(p) { p.doc.hidden = true; },
        slow(p) { p.w.fetch = to => { p.w.asked.push(to); return { then(a) { return { then(b) { kept.push(() => b(a({ ok: true, json: () => JSON.parse(p.$("tp-data").textContent) }))); return { catch() {} }; } }; } }; }; } };
      Object.keys(lost).forEach(why => {
        const p = open(page[0], {}).pass(2000), good = p.w.fetch, tell = () => { p.doc.root.fire("sentinel:status", { detail: input.status }); p.pass(900); };
        const says = () => [p.$("tp-meta").textContent.includes("still running"), p.w.asked.length];
        p.w.answer = JSON.parse(JSON.stringify(input.newer));
        if (why === "slow") { lost.slow(p); p.doc.root.fire("sentinel:status", { detail: { active: true, runs: "another" } }); }
        lost[why](p); tell(); const first = says();
        p.w.fetch = good; p.doc.hidden = false; kept.splice(0).forEach(act => act());
        tell(); const then = says(); tell(); tell();
        out[why] = [first, then, says()]; });""", page, status=_json(browser, "/api/status"), newer=_json(browser, "/api/topology"))
    assert out["line"] == out["server"] == out["slow"] == [[True, 1], [False, 2], [False, 2]]
    assert out["hidden"] == [[True, 0], [False, 1], [False, 1]], "nobody sees it: it waits until somebody does"
