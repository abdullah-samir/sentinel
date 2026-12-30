# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Tripwire on the front panel: an alarm lights up a dark screen and names the device, once;
the row, the sheet with the switch, and how it reads what the service has written."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core.radio import files
from core.tripwire import settings, view
from display import idle, tripwire
from display.facts import Facts, all_sources
from display.facts_tripwire import SOURCES, read_tripwire
from display.model import Prefs, Tripwire
from display.pages import Clock, View, compose, discover
from display.preview_tripwire import QUIET, SEARCHED, STATES, TRIED, with_tripwire
from tests.display.fakes import MODEL, NOW, Rig
from tests.display.test_pages import check
from tests.display.test_pi import hold
from tests.tripwire.test_view import case, running

CLOCK = Clock(NOW, 0.0)
PAGES = {p.name: p for p in discover()}


def dark(config, m=with_tripwire(MODEL, "quiet")):
    rig = Rig(config, m).begin()
    rig.wait(400)
    assert rig.app.asleep
    return rig


def news(rig, name):
    rig.facts.value = with_tripwire(rig.facts.value, name)
    rig.app.news()
    rig.app.step()


def test_an_alarm_lights_up_the_dark_screen_and_shows_itself(config):
    rig = dark(config)
    news(rig, "tried")
    assert not rig.app.asleep and isinstance(rig.app.overlay, tripwire.TripwireSheet)
    assert rig.app.page.name == "system"
    rig.wait(400)
    assert rig.app.asleep                               # and it goes dark again by itself
    news(rig, "tried")
    assert rig.app.asleep                               # the same alarm is not news


def test_it_does_not_when_it_should_stay_dark_or_was_there_at_the_start(config):
    rig = dark(config)
    rig.app.prefs = Prefs(wake=False)
    news(rig, "tried")
    assert rig.app.asleep
    rig = dark(config, with_tripwire(MODEL, "searched"))
    news(rig, "searched")
    assert rig.app.asleep
    news(rig, "tried")
    assert not rig.app.asleep


def test_nobody_is_interrupted(config):
    rig = Rig(config, with_tripwire(MODEL, "quiet")).begin()
    news(rig, "tried")
    assert rig.app.overlay is None
    names = [b.name for b in PAGES["system"].blocks(rig.facts.value, CLOCK)]
    assert names[0] == "alarm-tripwire" and "tripwire" in names


def test_the_first_look_that_knows_nothing_yet_is_no_state(config):
    rig = dark(config, MODEL)                           # not read yet
    news(rig, "tried")
    assert rig.app.asleep


def test_the_idle_screen_names_the_device():
    m = with_tripwire(MODEL, "tried")
    first = idle.warnings(m)[0]
    assert first.text == "Break-in tried" and first.below == "Lena's laptop"
    assert idle.signs(m) != idle.signs(MODEL)
    assert idle.warnings(with_tripwire(MODEL, "quiet")) == idle.warnings(MODEL)


@pytest.mark.parametrize("page", ["system", "overview"])
def test_a_panel_that_knows_nothing_of_it_is_as_it_was(page):
    def draw(m):
        return compose(PAGES[page], m, CLOCK, View()).img.tobytes()
    assert draw(replace(MODEL, tripwire=Tripwire())) == draw(MODEL)
    assert draw(with_tripwire(MODEL, "tried")) != draw(MODEL)


@pytest.mark.parametrize("name", STATES)
def test_the_sheet_fits_in_every_state(name):
    m = with_tripwire(MODEL, name)
    check(tripwire.TripwireSheet().draw(m, CLOCK, 0.0))
    blocks = [b.name for b in tripwire.TripwireSheet().blocks(m, CLOCK)]
    assert ("seen" in blocks) == bool(m.tripwire.alarms) and "switch" in blocks
    only = [b.name for b in tripwire.TripwireSheet().blocks(replace(m, readonly=True), CLOCK)]
    assert not {"seen", "switch"} & set(only)


def hold_ok(rig, row):
    rig.wait(1)                                         # not the press that woke it
    hold(rig, row)
    rig.finish_jobs()


def test_seen_and_the_switch_write_the_owners_choice(config):
    settings.switch(config, True)
    rig = dark(config)
    news(rig, "searched")
    hold_ok(rig, "seen")
    assert settings.load(config).seen > 0 and ("tripwire",) in rig.facts.refreshed
    hold_ok(rig, "switch")
    assert not settings.load(config).on
    news(rig, "off")
    hold_ok(rig, "switch")
    assert settings.load(config).on


def test_seen_on_the_panel_means_what_it_showed(config):
    settings.switch(config, True)
    rig = dark(config)
    news(rig, "searched")
    hold_ok(rig, "seen")
    assert settings.load(config).seen == max(t.at for t in STATES["searched"].alarms)


def test_a_new_search_behind_many_worse_alarms_lights_it_up_too(config):
    many = [case(f"aa{i:02d}", f"02:00:00:00:01:{i:02d}", doors=["ftp"], typed=True, ago=600)
            for i in range(9)]
    running(config, *many)
    seen = read_tripwire(Facts(config))["tripwire"]
    assert len(seen.alarms) == 9
    texts = [b.name for b in tripwire.TripwireSheet().blocks(replace(MODEL, tripwire=seen), CLOCK)]
    assert len([n for n in texts if n.startswith("trip ")]) == tripwire.MOST and "more" in texts
    rig = dark(config, replace(MODEL, tripwire=seen))
    running(config, *many, case("bbbb", asked=254))
    rig.facts.value = replace(MODEL, tripwire=read_tripwire(Facts(config))["tripwire"])
    rig.app.news()
    rig.app.step()
    assert not rig.app.asleep


def test_a_tripwire_that_cannot_hear_is_not_shown_as_well(config):
    running(config, ears={"ask": {"on": False, "why": "It cannot listen: no right."}})
    seen = read_tripwire(Facts(config))["tripwire"]
    assert seen.state == "on" and "no right" in seen.why
    m = replace(MODEL, tripwire=seen)
    def row(model):
        return compose(PAGES["system"], model, CLOCK, View(offset=125)).img.tobytes()
    assert row(m) != row(with_tripwire(MODEL, "quiet"))
    check(tripwire.TripwireSheet().draw(m, CLOCK, 0.0))


def test_a_full_card_is_said(config, monkeypatch):
    def full(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(files, "write_json", full)
    rig = dark(config)
    news(rig, "searched")
    hold_ok(rig, "switch")
    assert "No space left" in str(rig.app.overlay.texts)


def test_what_it_reads(config):
    assert SOURCES[0] in all_sources() and SOURCES[0].asleep <= 1
    facts = Facts(config)
    assert read_tripwire(facts)["tripwire"] == Tripwire("off")
    running(config, case(asked=254), case("bbbb", doors=["ftp"]))
    seen = read_tripwire(facts)["tripwire"]
    assert seen.state == "on" and seen.open == ("Camera page",)
    assert [(t.id, t.level) for t in seen.alarms] == [("aaaa", 2)]      # a note is no alarm
    assert read_tripwire(facts)["tripwire"] is seen     # nothing new: the same, no new picture
    files.write_json(view.names_path(config), {"aaaa": "Hall\x1b lamp"})
    assert "\x1b" not in read_tripwire(facts)["tripwire"].alarms[0].name
    assert read_tripwire(facts)["tripwire"].alarms[0].name.startswith("Hall")
    assert QUIET.alarms == () and TRIED.level > SEARCHED.level
