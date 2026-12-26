# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An alarm of the radio features on System and Overview: a row that leads to its feature, and
nothing at all without one."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from core.radio import client
from core.radio.part_guard import GuardPart
from core.radio.words import Alarm
from display import alarms, idle
from display.facts_radio import gate
from display.gfx import text_width
from display.model import RadioNow
from display.pages import Clock, View, compose, discover
from display.preview_alarms import (AT, ATTACK, DOOR, HOT, JAM, LONG, OVER, QUIET, SECOND, SILENT,
                                    door, with_radio)
from display.preview_live import BOARD as HISTORY
from tests.display.fakes import MODEL, NOW, Rig
from tests.display.test_pages import check, everything_written
from tests.display.test_pi import words
from tests.radio.helpers import Lab

CLOCK = Clock(NOW, 0.0)
PAGES = {p.name: p for p in discover()}
ALL = (ATTACK, JAM, DOOR)


def names(page, m):
    return [b.name for b in PAGES[page].blocks(m, CLOCK)]


@pytest.mark.parametrize("page", ["system", "overview"])
def test_without_an_alarm_the_page_is_as_it_was(page):
    draw = lambda m: compose(PAGES[page], m, CLOCK, View()).img.tobytes()       # noqa: E731
    assert draw(with_radio(MODEL)) == draw(MODEL)
    assert not any(n.startswith("alarm") for n in names(page, with_radio(MODEL)))


def test_system_has_the_two_most_urgent_first_and_overview_one():
    m = with_radio(MODEL, *ALL)
    assert names("system", m)[:3] == ["alarm-attack", "alarm-jam", "pages"]
    assert names("overview", m)[:2] == ["alarm-attack", "scan"]
    both = replace(with_radio(MODEL, ATTACK), stuck=(13,))
    assert names("system", both)[:2] == ["stuck", "alarm-attack"]


def test_overview_has_no_row_for_what_is_only_amber():
    for change, board in ((SECOND, None), (SILENT, QUIET)):
        m = with_radio(MODEL, change, board=board)
        assert names("overview", m)[0] == "scan"
        assert names("system", m)[0].startswith("alarm-")


@pytest.mark.parametrize("change, board, sheet", [
    (ATTACK, None, "proof"), (JAM, None, "jam"), (DOOR, None, "doors"), (SECOND, None, "proof"),
    (SILENT, QUIET, "guard")])
def test_ok_opens_the_feature_and_left_leads_back(config, change, board, sheet):
    rig = Rig(config, with_radio(MODEL, change, board=board)).begin().go("system")
    row = next(b.name for b in rig.app.page.blocks(rig.app.model(), CLOCK)
               if b.name.startswith("alarm"))
    rig.app._shown().focus = row
    rig.tap("ok")
    assert rig.app.overlay.part.key == sheet
    rig.tap("left")
    assert rig.app.overlay is None and rig.app.page.name == "system"
    assert rig.app._shown().focus == row


def test_a_hot_board_leads_to_its_graph_which_says_what_to_do(config):
    """No radio feature is about the heat. How long it has been so, is what one wants to see."""
    m = replace(with_radio(MODEL, board=HOT, page="system"), live=HISTORY)
    assert names("overview", m)[0] == "scan"
    rig = Rig(config, m).begin().go("system")
    assert names("system", m)[0] == "alarm-hot" == rig.app._shown().focus
    assert "| Sensor is hot | 92 °C |" in everything_written(PAGES["system"], m)
    rig.tap("ok")
    assert rig.overlay == "GraphSheet" and rig.app.sheet.title == "Sensor board"
    assert rig.facts.looked_at[-1] == ("live", False)
    said = words(rig.app.sheet, m)
    assert "it is too hot: give the box more air." in said
    rig.tap("left")
    assert rig.app.overlay is None and rig.app.page.name == "system"


def test_overview_opens_the_alarm_and_afterwards_the_menu_again(config):
    rig = Rig(config, with_radio(MODEL, ATTACK)).begin().go("overview")
    rig.tap("ok")
    assert rig.app.overlay.part.key == "proof"
    rig.tap("left")
    rig.facts_are(radio=RadioNow())                     # it is over while its row is highlighted
    rig.tap("ok")
    assert rig.overlay == "Menu"


def test_every_word_fits_and_every_name_is_drawn_inside_the_row():
    for said in alarms.SHORT.values():
        assert text_width(said, "strong", 11) <= 86 and text_width(said, "strong", 12) <= 96
    for name in (LONG, "شبكة 😀 <b>", ""):
        for page in ("system", "overview"):
            m = with_radio(MODEL, {"doors": {"doors": [door(name)]}})
            check(compose(PAGES[page], m, CLOCK, View()))


def test_the_time_below_it():
    def alarm(since, until=None, kind="attack", name=""):
        return Alarm("proof", kind, "bad", "x", name, since, until)
    now = datetime.fromtimestamp(AT, timezone.utc)
    assert alarms.when(alarm(AT - 300), now) == "since 14:02"
    assert alarms.when(alarm(AT - 900, AT - 300), now) == "at 14:02"
    assert alarms.when(alarm(AT - 86400 * 2), now) == "since Thu 14:07"
    assert alarms.when(alarm(0.0), now) == "" == alarms.when(alarm(1e300), now)
    assert alarms.when(alarm(AT, kind="door", name="lamp"), now) == "lamp"
    assert alarms.when(alarm(AT - 300, kind="hot"), now, {"temp": 92}) == "92 °C"
    assert alarms.when(alarm(AT - 300, kind="hot"), now, {"temp": None}) == "since 14:02"


def test_the_alarms_that_were_over_say_when():
    row = next(b for b in PAGES["system"].blocks(with_radio(MODEL, OVER), CLOCK))
    assert row.name == "alarm-attack" and row.height == 31


def test_a_board_that_gets_hot_reaches_the_idle_screen_and_system(tmp_path):
    """From the line of a simulated board to the words on the panel."""
    lab = Lab(tmp_path, GuardPart, addition=True)
    for degrees, there in ((53, False), (91, True)):
        lab.board.temp = degrees
        lab.run(20)
        now = client.live(lab.config, lab.time)
        assert now.fresh and now.board["temp"] == degrees
        m = replace(MODEL, radio=gate(now, {}, "", lab.time))
        assert ("Sensor is hot" in [w.text for w in idle.warnings(m)]) is there
        on_system = replace(MODEL, radio=gate(now, {}, "system", lab.time))
        assert ("alarm-hot" in names("system", on_system)) is there
        assert (f"| {degrees} °C |" in everything_written(PAGES["system"], on_system)) is there
