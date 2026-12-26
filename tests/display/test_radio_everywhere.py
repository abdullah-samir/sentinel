# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""All that the radio features add to the other pages, everything at once: without them the panel
is as it was, odd data stays in its boxes, looking starts nothing, and LEFT leads back."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core.radio import KEYS, client
from display import radio_parts
from display import report_sheets as S
from display.model import (Air, Change, Changes, Device, Dropout, Issue, Link, Model, Network, Past,
                           Port, Radio, RadioNote, RadioNow)
from display.pages import Clock, Layout, View, compose, discover
from display.preview_alarms import (DOOR, JAM, LAMP, ROUTER, case, door, radio)
from display.preview_report import report
from tests.display.fakes import MODEL, NOW, SCAN, Rig
from tests.display.test_pages import check

CLOCK = Clock(NOW, 0.0)
PAGES = {p.name: p for p in discover()}
EVIL = "\u202e<b>\"';\n\x00 " + "Wort" * 125
JUNK = (None, EVIL, 10 ** 400, float("nan"), [], {}, [None, 7, EVIL], {"a": EVIL}, True, -1)

LIGHT = Device(LAMP, "kitchen lamp", "192.0.2.30", LAMP.upper(), "Espressif", "Lamp",
               ports=(Port(80),))
GATE = Device(ROUTER, "Hall router", "192.0.2.1", ROUTER.upper(), "Zyxel", "Router")
FORGED = Issue("Forged disconnects", "high", "Lab-WiFi", ROUTER.upper(), "Words.", "Do this.",
               about="proof")
WHOLE = report(SCAN, issues=(FORGED,), devices=(LIGHT, GATE), radio=(
    RadioNote("doors", "1 open hotspot", "bad", look=True), RadioNote("guard", "Listened")),
    changes=Changes(NOW, (Change("gone", "fan", "192.0.2.44", why="heard on Wi-Fi"),)))
HEARD = Air("Wireless", NOW, (
    Radio("Lab-WiFi", ROUTER, "6", -47, "WPA2", True, 2),
    Radio("Lab-WiFi", "02:00:00:00:10:07", "11", -70, "OPEN", named=True),
    Radio("lamp-1234", "02:00:00:00:00:31", "1", -66, "OPEN", hotspot="kitchen lamp")),
    (FORGED,), 5, NOW, hearing=("bad", "We could not hear well enough."))
BASE = replace(
    MODEL, report=WHOLE, hosts=WHOLE, air=HEARD, fault="internet",
    dropouts=(Dropout(NOW, None, ("internet",)),),
    history=(Past("r1", "quick_recon", "quick", SCAN, 100, NOW, True),),
    network=Network("192.0.2.1", internet="no", links=(
        Link("wlan0", "Wi-Fi", "192.0.2.17", up=True, uplink=True, ssid="Lab-WiFi", signal=-82),)))
ALL = ({"proof": {"state": "ok", "level": "bad", "headline": "Attack on your Wi-Fi",
                  "incidents": [case(), case("second", title="x")]}}, JAM, DOOR,
       {"guard": {"new_now": 2, "devices": [{"key": LAMP, "now": True, "signal": "strong"}]},
        "rollcall": {"missing_n": 3}, "motion": {"now": "still"},
        "reach": {"level": "warn", "headline": "6 spots, 1 weak", "last": {
            "outside": False, "spots": [{"label": "Garage", "tone": "weak", "state": "ok",
                                         "word": "Weak"}]}},
        "find": {"active": True, "source": "adapter"}})


def full(page: str, *changes, base: Model = BASE) -> Model:
    return replace(base, radio=radio(*(changes or ALL), page=page, places={LAMP: "Garage"}))


def sheets(m: Model):
    return [S.DeviceSheet(LIGHT, WHOLE), S.DeviceSheet(GATE, WHOLE), S.IssueSheet(FORGED, WHOLE)]


def test_the_order_of_the_pages():
    assert list(PAGES) == ["system", "network", "scan", "hotspot", "provisioning", "live", "radio",
                           "overview", "results", "devices", "changes", "air", "history", "planned",
                           "data"]


# --- as before --------------------------------------------------------------------- #
@pytest.mark.parametrize("why", ["The dashboard is not running.", "The radio features are switched "
                                 "off (SENTINEL_RADIO=0)."])
@pytest.mark.parametrize("name", [n for n in PAGES if n != "radio"])
def test_without_an_engine_every_page_is_as_it_was(name, why):
    """The state before: a model that never heard of the features."""
    off = replace(MODEL, radio=RadioNow(False, why, {}, {k: {
        "state": "unavailable", "why": why, "headline": "Not running", "level": "none"}
        for k in KEYS}))
    for m in (MODEL, BASE):
        m, given = replace(m, radio=RadioNow()), replace(m, radio=off.radio)
        assert compose(PAGES[name], given, CLOCK, View()).img.tobytes() == \
            compose(PAGES[name], m, CLOCK, View()).img.tobytes()
        assert [b.name for b in PAGES[name].blocks(given, CLOCK)] == [
            b.name for b in PAGES[name].blocks(m, CLOCK)]
        assert not [b.name for b in PAGES[name].blocks(m, CLOCK) if b.name.startswith("alarm-")]


def test_a_panel_without_any_feature_file_shows_the_others_unharmed(monkeypatch):
    monkeypatch.setattr(radio_parts, "RADIO", {})
    for name, page in PAGES.items():
        if name != "radio":
            check(compose(page, full(name), CLOCK, View()))
    for sheet in sheets(BASE):
        check(sheet.draw(full("devices"), CLOCK, 0.0))
    radio_parts.open_part(None, "proof")                # nothing to open, nothing raises


# --- everything at once ------------------------------------------------------------ #
def walk(blocks, draw):
    names = [b.name for b in blocks]
    assert len(set(names)) == len(names), "a name is used twice"
    layout, view = Layout(blocks), View()
    for _ in range(200):
        check(draw(view))
        before = (view.focus, view.offset)
        layout.move(view, 1)
        if before == (view.focus, view.offset):
            return
    pytest.fail("it never comes to an end")


@pytest.mark.parametrize("name", PAGES)
def test_with_everything_on_each_page_stays_in_its_boxes(name):
    m = full(name)
    walk(PAGES[name].blocks(m, CLOCK), lambda v: compose(PAGES[name], m, CLOCK, v))


HOSTILE = {
    "proof": {"incidents": [case(title=EVIL), case("second", title=EVIL)], "headline": EVIL},
    "jam": {"level": "bad", "headline": EVIL, "since": 10 ** 400},
    "doors": {"doors": [door(EVIL)], "headline": EVIL, "level": "bad"},
    "guard": {"new_now": 10 ** 400, "headline": EVIL, "level": "warn",
              "devices": [{"key": LAMP, "now": True, "signal": EVIL}]},
    "rollcall": {"missing_n": 999999, "headline": EVIL}, "reach": {"headline": EVIL},
    "find": {"candidates": [{"key": LAMP, "name": EVIL, "ip": EVIL}], "active": EVIL}}


@pytest.mark.parametrize("name", PAGES)
def test_hostile_words_stay_in_their_boxes(name):
    m = replace(full(name, HOSTILE), radio=radio(HOSTILE, page=name, places={LAMP: EVIL[:60]}))
    walk(PAGES[name].blocks(m, CLOCK), lambda v: compose(PAGES[name], m, CLOCK, v))
    if name == "devices":
        for sheet in sheets(m):
            check(sheet.draw(m, CLOCK, 0.0))


@pytest.mark.parametrize("junk", JUNK, ids=lambda j: ascii(j)[:14])
def test_damaged_views_draw_every_page(junk):
    fields = ("incidents", "since", "doors", "devices", "new_now", "missing_n", "running", "last",
              "compare", "now", "candidates", "active", "source", "on")
    odd = {key: dict.fromkeys(fields, junk) for key in KEYS}
    for name, page in PAGES.items():
        check(compose(page, full(name, odd), CLOCK, View()))
    for sheet in sheets(BASE):
        check(sheet.draw(full("devices", odd), CLOCK, 0.0))


# --- looking starts nothing -------------------------------------------------------- #
def test_no_page_and_no_sheet_asks_for_anything(config, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("looking must not start anything")
    for name in ("ask", "watch"):
        monkeypatch.setattr(client, name, refuse)
    rig = Rig(config, full("devices")).begin()
    for name in PAGES:
        if name == "live":
            continue
        rig.facts_are(radio=full(name).radio)
        rig.go(name)
        for block in rig.app.page.blocks(rig.app.model(), CLOCK):
            if not block.on_ok or not block.name.startswith(("alarm-", "radio", "unknown",
                                                             "silent")):
                continue
            if block.name in ("radio-air", "air"):      # the one that listens while it is open
                continue
            rig.app._shown().focus = block.name
            rig.tap("ok")
            assert rig.overlay, block.name
            rig.tap("left")
    assert not [job for job in rig.jobs if "radio" in repr(job)]


@pytest.mark.parametrize("name", ["system", "network", "overview", "results", "devices", "air",
                                  "radio"])
def test_from_every_new_row_left_leads_back_to_the_same_place(config, monkeypatch, name):
    monkeypatch.setattr(client, "ask", lambda *a, **k: client.Answer(True))
    rig = Rig(config, full(name)).begin().go(name)
    new = [b.name for b in rig.app.page.blocks(rig.app.model(), CLOCK) if b.on_ok and
           b.name.startswith(("alarm-", "radio", "unknown", "silent", "check"))]
    assert new
    for row in new:
        rig.app._shown().focus = row
        rig.wait(.1)
        before = (rig.app._shown().focus, rig.app._layout().height)
        rig.tap("ok")
        assert rig.overlay, row
        rig.tap("left")
        assert rig.app.page.name == name and rig.overlay == ""
        assert (rig.app._shown().focus, rig.app._layout().height) == before


def test_nothing_of_movement_leaves_its_sheet():
    moves = {"motion": {"now": "moving", "headline": "Something moves", "why": "Near the box."}}
    for name, page in PAGES.items():
        if name == "radio":                             # there the feature itself says it
            continue
        frame = compose(page, full(name, moves), CLOCK, View())
        said = " ".join(what for c in frame.canvases for what, _, _ in c.ink).lower()
        assert "moves" not in said and "radar" not in said, name
