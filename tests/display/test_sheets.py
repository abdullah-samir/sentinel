# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a row opens: sheets over a page and over each other, the menu, choices, jobs beside
others, and what the end of a scan does to a dark screen."""
from __future__ import annotations

from dataclasses import replace

import pytest

from display import overlays, parts, prefs
from display.model import Plan, Prefs, Request, Running
from display.pages import Page
from display.sheets import Choice, Menu, Sheet, Text
from tests.display.fakes import NOW, Rig
from tests.display.test_pages import check

RUNNING = Running("Quick scan", "192.0.2.0/24", NOW, began="2026-03-14T14:07:00Z")


class Two(Sheet):
    title = "Two"

    def __init__(self, done):
        super().__init__()
        self.done = done

    def blocks(self, m, clock):
        return [parts.row("a", "Further", on_ok=lambda app: app.open(Text("In", lambda m, c: [
                    parts.text("t", "Words")]))),
                parts.hold("b", "Do it", about="b", ok="do", on_ok=lambda app: self.done.append(1))]


@pytest.fixture
def two(rig):
    done = []
    rig.app.open(Two(done))
    rig.wait(.1)
    return rig, done


def titles(rig):
    return [s.title for s in [*rig.app.under, rig.app.overlay] if s]


def test_ok_goes_in_and_left_comes_back_one_at_a_time(two):
    rig, _ = two
    rig.tap("ok")
    assert titles(rig) == ["Two", "In"]
    rig.tap("left")
    assert titles(rig) == ["Two"]
    rig.tap("right")                                    # the same as OK where nothing is held
    assert titles(rig) == ["Two", "In"]
    rig.tap("left", "left")
    assert rig.overlay == "" and rig.app.page.name == "system"


def test_holding_left_leaves_every_sheet(two):
    rig, _ = two
    rig.tap("ok")
    rig.down("left")
    rig.wait(1.2)
    assert rig.overlay == "" and not rig.app.under and rig.app.page.name == "system"


@pytest.mark.parametrize("how", ["short", "right", "held"])
def test_what_has_to_be_held_needs_ok_for_a_second_and_a_half(two, how):
    rig, done = two
    rig.tap("down")
    if how == "short":
        rig.tap("ok")
    else:
        rig.down("right" if how == "right" else "ok")
    rig.wait(2)
    assert done == ([1] if how == "held" else [])


def test_the_second_half_of_a_double_press_does_nothing_on_the_new_sheet(two):
    rig, _ = two
    rig.twice("ok")
    assert titles(rig) == ["Two", "In"]


def test_a_message_lies_over_the_sheet_and_the_sheet_comes_back(two):
    rig, _ = two
    rig.app.tell(overlays.Message("Not saved", ("Because.",)))
    assert rig.overlay == "Message"
    rig.app.tell(overlays.Message("Another", ("As well.",)))
    rig.wait(.1)
    rig.tap("ok")
    assert rig.app.overlay.title == "Another"
    rig.tap("ok")
    assert titles(rig) == ["Two"]


def test_the_menu_leads_to_every_page(rig):
    names = [p.name for p in rig.app.pages if p.name != "system"]
    for i, name in enumerate(names):
        rig.app.go_home()
        rig.wait(.1)
        rig.tap("ok")
        assert rig.overlay == "Menu"
        rig.tap(*["down"] * i)
        while rig.app.overlay.view.focus != name:       # a press may only have scrolled
            rig.tap("down")
        rig.tap("ok")
        assert (rig.app.page.name, rig.overlay) == (name, "")


def test_a_choice_starts_at_the_present_value_and_left_changes_nothing(rig):
    picked = []
    options = [("a", "Quick", "Fast"), ("b", "Deep", "A long line about it that has to wrap"),
               ("c", "Max", "")]
    for keys, want in ((["left"], []), (["ok"], ["b"]), (["down", "ok"], ["c"])):
        picked.clear()
        rig.app.open(Choice("Depth", options, "b", lambda app, value: picked.append(value)))
        rig.wait(.1)
        rig.tap(*keys)
        assert picked == want and rig.overlay == ""


@pytest.mark.parametrize("sheet", [
    lambda: Menu([type("P", (Page,), {"name": f"p{i}", "title": "W" * 40})() for i in range(20)]),
    lambda: Choice("W" * 40, [(i, "W" * 40, "Words " * 30) for i in range(5)], 3, print, "x " * 99),
    lambda: Text("Every part", lambda m, c: [
        parts.heading("h", "W" * 60), parts.row("r", "W" * 60, sub="W" * 60, icon="eye",
                                                value="999", lines=3, on_ok=print),
        parts.row("f", "", faint=True), parts.hold("x", "W" * 60, about="", ok="do", on_ok=print),
        parts.hold("y", "Start", about="", ok="do", on_ok=print, busy="Busy: " + "W" * 40),
        parts.pairs("p", [("Address", "255.255.255.255"), ("Label " * 9, "W" * 60, None, .5),
                          ("a", "b", (1, 2, 3))]), parts.pairs("none", []),
        parts.counts("c", {"critical": 10**9, "high": None, "low": "many"}), parts.waiting(),
        parts.warning("w", "Words " * 60, limit=4), parts.text("t", ""),
        *parts.some(range(9), 2, lambda i, n: parts.text(f"s{i}", str(n)))])])
def test_nothing_leaves_its_box(rig, sheet):
    rig.app.open(sheet())
    for _ in range(60):
        for held in (0.0, .5):
            check(rig.app.overlay.draw(rig.app.model(), rig_clock(rig), held))
        rig.tap("down")


def rig_clock(rig):
    from display.pages import Clock
    return Clock(NOW, rig.t)


def test_what_is_left_out_is_said():
    blocks = parts.some(range(9), 2, lambda i, n: parts.text(f"s{i}", str(n)))
    assert [b.name for b in blocks] == ["s0", "s1", "more"]
    assert len(parts.some(range(2), 2, lambda i, n: parts.text(f"s{i}", str(n)))) == 2


# --------------------------------------------------------------------------- #
# jobs, plans, settings, the end of a scan
# --------------------------------------------------------------------------- #
def test_one_job_at_a_time_and_long_ones_beside_it(rig):
    done = []
    assert rig.app.do("restart", lambda: 1, done.append)
    assert not rig.app.do("power", lambda: 2, done.append)
    assert rig.app.do("update", lambda: 1 / 0, done.append, background=True)
    assert not rig.app.do("update", lambda: 4, done.append, background=True)
    assert rig.app.model().job.what == "restart" and rig.app.model().background == ("update",)
    rig.finish_job()
    with pytest.raises(ZeroDivisionError):
        rig.finish_job()
    rig.app.step()
    assert done == [1, None] and rig.app.model().job is None and not rig.app.model().background


def test_no_job_on_a_read_only_panel_and_no_scan_beside_an_update(config, rig):
    assert not Rig(config, readonly=True).app.do("restart", lambda: 1, print)
    rig.app.do("update", lambda: 1, print, background=True)
    rig.app.start(Request("quick_recon"))
    assert len(rig.jobs) == 1


def test_a_plan_is_made_once_and_an_old_one_is_not_shown(rig, monkeypatch):
    from display import actions
    monkeypatch.setattr(actions, "plan", lambda config, request: Plan(request, effort="slow"))
    first, second = Request("quick_recon"), Request("quick_recon", depth="deep")
    rig.app.prepare(first)
    rig.app.prepare(first)
    assert len(rig.jobs) == 1 and rig.app.model().plan is None
    rig.app.prepare(second)
    rig.finish_job()
    assert rig.app.model().plan is None
    rig.finish_job()
    assert rig.app.model().plan == Plan(second, effort="slow")


def test_the_panels_own_settings_are_kept_and_damage_is_no_problem(config, rig):
    assert prefs.load(config) == Prefs()
    rig.app.set_prefs(sleep_s=0)
    rig.wait(4000)
    assert not rig.app.asleep and prefs.load(config).sleep_s == 0
    for text in ("{", "[]", '{"sleep_s": 7, "wake": "yes"}', '{"sleep_s": true}'):
        prefs.path(config).write_text(text)
        assert prefs.load(config) == Prefs()


def test_a_setting_that_cannot_be_saved_says_so(rig, monkeypatch):
    monkeypatch.setattr(prefs, "save", lambda *a: False)
    rig.app.set_prefs(wake=False)
    assert rig.overlay == "Message" and not rig.app.prefs.wake


@pytest.mark.parametrize("wake", [True, False])
def test_the_end_of_a_scan_lights_a_dark_screen_if_that_is_wanted(rig, wake):
    rig.app.set_prefs(wake=wake)
    rig.facts_are(running=RUNNING)
    rig.wait(200)
    assert rig.app.asleep
    rig.facts_are(running=replace(RUNNING, stopping=True))
    assert rig.app.asleep                               # it is still the same scan
    rig.facts_are(running=None)
    assert rig.app.asleep is not wake


def test_the_end_of_a_scan_moves_nothing_under_somebodys_fingers(rig):
    rig.facts_are(running=RUNNING)
    rig.go("hotspot")
    rig.facts_are(running=None)
    assert rig.app.page.name == "hotspot"


class News(Sheet):
    title = "News"
    news = ()

    def blocks(self, m, clock):
        return [*self.news, parts.row("next", "Further", on_ok=print), parts.text(
            "end", "Many words. " * 40)]


LONG = parts.text("burst", "Many hotspots at once. " * 14)


def test_news_above_a_highlight_that_nobody_moved_are_read_from_the_top(rig):
    sheet = News()
    rig.app.open(sheet)
    rig.wait(.1)
    assert sheet.view.focus == "next"
    sheet.news = (LONG,)
    rig.facts_are(name=rig.app.model().name + ".")
    assert (sheet.view.offset, sheet.view.focus) == (0, "")
    sheet.news = ()
    rig.facts_are(name=rig.app.model().name + ".")
    assert sheet.view.focus == "next"


@pytest.mark.parametrize("key", ["down", "up"])
def test_who_has_pressed_a_key_stays_at_the_highlight(rig, key):
    sheet = News()
    rig.app.open(sheet)
    rig.wait(.1)
    rig.tap(key)
    sheet.view.focus, sheet.view.offset = "next", 0
    rig.facts_are(name=rig.app.model().name + ".")
    sheet.news = (LONG,)
    rig.facts_are(name=rig.app.model().name + ".")
    assert sheet.view.focus == "next" and sheet.view.offset > 0
