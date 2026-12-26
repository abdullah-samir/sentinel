# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The idle screen: with much and with little to tell, at every place it moves to, and how
seldom it is drawn."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from display import gfx, idle
from display.gfx import HEIGHT, WIDTH
from display.facts_pi import SERVICES
from display.model import (Dropout, Hotspot, Link, Model, Network, Planned, Repair, Running, Seen,
                           Service, Supply)
from display.net_sheets import SHORT
from display.pages import Clock
from display.preview_alarms import (ATTACK, BOARD, DOOR, JAM, LONG, OVER, QUIET, SECOND, SILENT, case,
                                    door, with_radio)
from display.preview_pi import NETWORK
from display.preview_scan import under_way
from tests.display.fakes import MGMT, MODEL, NOW, SCAN, SETUP, Rig
from tests.display.test_pages import MODELS, check

PLAN = Planned("Quick scan", "192.0.2.0/24", "every 6 hours", NOW + timedelta(minutes=48),
               "quick", key="a", workflow="quick_recon")
RUN = Running("Everything", "192.0.2.0/24", NOW - timedelta(minutes=12), began="x",
              steps=under_way(3, 60, 180, 240))
MUCH = replace(MODEL, network=NETWORK, planned=(PLAN,))
GONE = replace(MUCH, address="", online=False, network=Network(internet="no"))


def bits(m, value, **more):
    return replace(m, system=replace(m.system, throttled=value, **more))


LASTS = Dropout(NOW - timedelta(days=30), None, ("link",))              # with the longest time
ALL = {**MODELS, "much": MUCH, "much-running": replace(MUCH, running=RUN),
       **{f"without-{fault}": replace(MUCH, fault=fault, dropouts=(LASTS,)) for fault in SHORT},
       "reconnecting": bits(replace(GONE, running=RUN, repair=Repair(True, "driver"),
                                    dropouts=(LASTS,)), 0xF),
       "lost-often": replace(MUCH, dropouts=(Dropout(NOW, 60),) * 50),
       "much-wrong": bits(replace(GONE, running=RUN), 0xF000F, temperature=85.0, disk=.99,
                          memory=.99),
       "was-low": bits(MUCH, 0x50000), "no-numbers": bits(
           MUCH, None, temperature=None, disk_free=None, disk=None, memory=None)}


def text(m, minutes=0):
    now = Clock(NOW + timedelta(minutes=minutes), 0.0)
    return "| " + " | ".join(what[6:-1] for what, _, _ in idle.picture(m, now).canvases[0].ink
                             if what.startswith("text")) + " |"


@pytest.mark.parametrize("name", ALL)
def test_it_is_dark_wanders_and_stays_whole_at_every_place(name):
    """No text may leave the picture, lie over another or be cut off at any of the places."""
    places = set()
    for minute in range(60):
        frame = check(idle.picture(ALL[name], Clock(NOW + timedelta(minutes=minute), 0)))
        histogram = frame.img.convert("L").histogram()
        assert sum(histogram[:8]) > .75 * WIDTH * HEIGHT
        assert sum(histogram[170:]) == 0
        left, top, right, bottom = frame.img.getbbox()
        assert left >= 1 and top >= 1 and right <= WIDTH - 1 and bottom <= HEIGHT - 1
        places.add((left, top))
    assert len(places) >= 5


def test_every_place_is_used_and_the_hours_do_not_repeat():
    """With all 1440 minutes: the clock begins each hour at another place."""
    count = len(idle.SHIFTS)
    assert len(set(idle.SHIFTS)) == count and 60 % count


def test_much_is_told_at_once():
    said = text(MUCH)
    for word in ("14:07", "Sat 14 Mar", "C", "2 h ago", "12", "devices", "3", "to check",
                 "192.0.2.17", "online", "50 °C", "fine", "60 GB", "up, 2", "ready",
                 "Quick scan 14:55"):
        assert f"| {word} |" in said, word
    assert "…" not in said


@pytest.mark.parametrize("name", ["usual", "long-addresses", "over-an-hour", "thousands", "much",
                                  "much-running", "much-wrong", "was-low", "no-numbers",
                                  "reconnecting", "lost-often",
                                  *(n for n in ALL if n.startswith("without"))])
def test_ordinary_values_are_shown_whole(name):
    assert "…" not in text(ALL[name])


def test_a_running_scan_takes_the_place_of_the_last_one():
    said = text(replace(MUCH, running=RUN))
    assert "| Scanning | Everything | 12 min | Step 4 of 12 |" in said and "to check" not in said
    assert "| Stopping |" in text(replace(MUCH, running=replace(RUN, stopping=True)))
    assert "Step" not in text(replace(MUCH, running=replace(RUN, steps=())))


def test_little_is_shown_when_little_is_known():
    assert text(Model()) == "| 14:07 | Sat 14 Mar |"
    said = text(replace(MODEL, scan=None, mgmt=Hotspot(on=False, label="OFF", level="off"),
                        provisioning=Hotspot(on=False, label="OFF", level="off")))
    assert "ready" not in said and "up" not in said and "192.0.2.17" in said


@pytest.mark.parametrize("change, said", [
    (dict(at=NOW - timedelta(minutes=12)), "Wireless, 12 m ago"), (dict(at=None), "Wireless"),
    (dict(title="Wi-Fi", at=NOW - timedelta(minutes=12)), "Wi-Fi, 12 min ago"),
    (dict(status="error"), "Wireless, failed")])
def test_a_scan_without_a_grade_leaves_a_line(change, said):
    m = replace(MUCH, scan=replace(SCAN, **{"title": "Wireless", "grade": "–", **change}))
    assert f"| {said} |" in text(m)


@pytest.mark.parametrize("m, said", [
    (bits(MUCH, 0x50005), "Low voltage"), (bits(MUCH, 0x4), "Throttled"),
    (bits(MUCH, 0, temperature=82.4), "Hot: 82 °C"), (bits(MUCH, 0, disk=.97), "Disk nearly full"),
    (bits(MUCH, 0, memory=.97), "Memory low"), (GONE, "No network"),
    (replace(MUCH, network=replace(NETWORK, internet="no")), "No internet"),
    (replace(MUCH, network=replace(NETWORK, internet="sign in")), "Sign-in needed"),
])
def test_what_needs_somebody_stands_out(m, said):
    """Large and not grey, and the small line that would say the same is gone."""
    assert text(MUCH).count(said) == 0 and f"| {said} |" in text(m)
    assert idle.warnings(m)[0].colour in (gfx.WARN, gfx.DANGER)
    assert idle.warnings(MUCH) == []
    for small in {"Low voltage": ("fine", "low"), "Hot: 82 °C": ("82 °C",),
                  "No internet": ("online", "none")}.get(said, ()):
        assert f"| {small} |" not in text(m)


def test_a_service_that_is_down_is_named_and_several_are_counted():
    down = Service("a.service", "Dashboard", state="failed", wanted=True)
    assert "| Dashboard | not running |" in text(replace(MUCH, services=(down,)))
    both = replace(MUCH, services=(down, replace(down, title="Tunnel")))
    assert "| 2 services | not running |" in text(both)
    for _, title, _ in SERVICES:
        assert f"| {title} | not running |" in text(replace(MUCH, services=(
            replace(down, title=title),)))


def test_every_sign_stands_for_one_thing(monkeypatch):
    """The setup hotspot must not look like the Wi-Fi of the address above it."""
    signs, icon = [], idle.w.icon
    monkeypatch.setattr(idle.w, "icon", lambda c, name, *place, **style: (
        signs.append(name), icon(c, name, *place, **style)))
    text(MUCH)
    assert len(signs) >= 7 and len(set(signs)) == len(signs)


def test_the_longest_address_is_shown_whole():
    """It takes the place of the bars beside it, which are on the page Network as well."""
    for address in ("198.51.100.23", "198.51.100.234", "255.255.255.255"):
        assert f"| {address} |" in text(replace(MUCH, address=address))


def test_the_age_of_a_grade_reads_as_an_age():
    for minutes, said in ((0, "just now"), (12, "12 m ago"), (59, "59 m ago"), (61, "1 h ago"),
                          (1439, "23 h ago"), (8640, "6 d ago")):
        assert f"| {said} |" in text(replace(MUCH, scan=replace(
            SCAN, at=NOW - timedelta(minutes=minutes))))


def test_two_warnings_at_most_and_the_supply_comes_first():
    m = bits(GONE, 0x50005, temperature=85.0, disk=.99)
    assert [warning.text for warning in idle.warnings(m)] == [
        "Low voltage", "Hot: 85 °C", "No network", "Disk nearly full"]
    assert "Low voltage" in text(m) and "Hot" in text(m) and "Disk nearly" not in text(m)


def test_nothing_is_claimed_before_the_network_was_read():
    for m in (Model(), replace(GONE, failed=("network",))):
        assert not idle.warnings(m)


def test_what_was_low_since_the_start_stays_visible_as_a_word():
    assert "| was low |" in text(bits(MUCH, 0x50000)) and not idle.warnings(bits(MUCH, 0x50000))
    assert "| slowed |" in text(bits(MUCH, 0x40000))
    # Also after a start of the Pi, for a day, as on System.
    for sign, said in (("voltage", "was low"), ("throttled", "slowed")):
        for hours, there in ((2, True), (25, False)):
            m = replace(bits(MUCH, 0), supply=Supply(NOW - timedelta(days=9), {
                sign: Seen(3, 0, NOW - timedelta(hours=hours))}))
            assert (f"| {said} |" in text(m)) is there and ("| fine |" in text(m)) is not there


@pytest.mark.parametrize("change, said", [
    ({}, "Quick scan 14:55"), (dict(next=NOW + timedelta(days=1)), "Quick scan Sun"),
    (dict(title="Quick", next=NOW + timedelta(days=1)), "Quick Sun 14:07"),
    (dict(next=NOW + timedelta(days=30)), "Quick scan 13 Apr"),
    (dict(waiting="busy"), "Quick scan waiting"), (dict(paused=True), "Quick scan paused"),
    (dict(next=NOW - timedelta(minutes=2)), "Quick scan due")])
def test_when_the_next_planned_scan_starts(change, said):
    assert f"| {said} |" in text(replace(MUCH, planned=(replace(PLAN, **change),)))


def test_the_signal_is_drawn_only_when_there_is_one():
    wired = replace(MUCH, network=replace(NETWORK, links=(
        Link("eth0", "Wired", up=True, uplink=True),)))
    assert idle.picture(MUCH, Clock(NOW, 0)).img.tobytes() != \
        idle.picture(wired, Clock(NOW, 0)).img.tobytes()


# --------------------------------------------------------------------------- #
# how often it is drawn
# --------------------------------------------------------------------------- #
@pytest.fixture
def asleep(config):
    rig = Rig(config, MUCH).begin()
    rig.wait(rig.app.prefs.sleep_s + 61)
    assert rig.app.asleep
    return rig


def test_numbers_that_waver_wait_for_the_next_minute(asleep):
    before = len(asleep.panel.pictures)
    for i in range(60):
        asleep.facts_are(system=replace(MUCH.system, temperature=50.0 + i % 7, memory=.3 + i / 999,
                                        load=i / 10))
        asleep.wait(5)
    assert len(asleep.panel.pictures) - before <= 6           # five minutes


@pytest.mark.parametrize("change", [
    {"system": replace(MUCH.system, throttled=0x50005)}, {"address": "192.0.2.18"},
    {"running": RUN}, {"mgmt": replace(MGMT, on=False, label="OFF", level="off")},
    {"provisioning": replace(SETUP, label="NO HOTSPOT", level="warn")},
    {"network": replace(NETWORK, internet="no")}, {"scan": replace(SCAN, at=NOW, grade="A")},
    {"fault": "address"}, {"repair": Repair(True, "reconnect")}])
def test_what_matters_is_shown_at_once(asleep, change):
    before = len(asleep.panel.pictures)
    asleep.facts_are(**change)
    asleep.wait(1)
    assert len(asleep.panel.pictures) == before + 1


def test_a_dropout_from_its_beginning_to_its_end_takes_few_pictures(asleep):
    """Each change of what is missing is worth one, and the steps of a repair are not."""
    before = len(asleep.panel.pictures)
    asleep.facts_are(fault="link")
    asleep.facts_are(fault="address")
    for step in ("reconnect", "services", "driver", "hotspot"):
        asleep.facts_are(repair=Repair(True, step))
    asleep.facts_are(fault="", repair=Repair(True, helped="driver"), dropouts=(Dropout(NOW, 99),))
    assert len(asleep.panel.pictures) == before + 4


def test_a_running_scan_is_drawn_once_a_minute_and_at_each_step(asleep):
    asleep.facts_are(running=RUN)
    asleep.wait(1)
    before = len(asleep.panel.pictures)
    asleep.wait(180)
    assert len(asleep.panel.pictures) - before <= 3
    before = len(asleep.panel.pictures)
    asleep.facts_are(running=replace(RUN, steps=under_way(4, 60, 180, 240, 20)))
    asleep.wait(1)
    assert len(asleep.panel.pictures) == before + 1


def test_a_picture_that_fails_wakes_the_panel_instead_of_staying_dark(asleep, monkeypatch):
    def fail(m, clock):
        raise ValueError("broken")
    monkeypatch.setattr(idle, "picture", fail)
    asleep.wait(61)
    assert not asleep.app.asleep and asleep.app.page.name == "system"


# --------------------------------------------------------------------------- #
# the radio features
# --------------------------------------------------------------------------- #
ALL_AT_ONCE = ({"proof": {"incidents": [case(), case("second", title="x")]}}, JAM, DOOR)


@pytest.mark.parametrize("change, said, below, colour", [
    (ATTACK, "Wi-Fi attack", "since 14:02", gfx.DANGER),
    (OVER, "Wi-Fi attack", "at 14:03", gfx.DANGER),
    (JAM, "Wi-Fi disturbed", "since 13:55", gfx.DANGER),
    (DOOR, "Open hotspot", "kitchen lamp", gfx.DANGER),
    (SECOND, "Second Wi-Fi", "with your name", gfx.WARN)])
def test_an_alarm_of_the_radio_is_large_and_says_since_when(change, said, below, colour):
    m = with_radio(MUCH, change)
    assert f"| {said} | {below} |" in text(m)
    assert [(w.text, w.colour) for w in idle.warnings(m)] == [(said, colour)]


def test_a_silent_sensor_comes_last_and_only_when_the_board_is_silent():
    down = replace(MUCH, services=(Service("a.service", "Dashboard", state="failed"),))
    m = with_radio(down, SILENT, board=QUIET)
    assert [w.text for w in idle.warnings(m)] == ["Dashboard", "Sensor silent"]
    assert "| since 13:42 |" in text(m)
    assert idle.warnings(with_radio(MUCH, SILENT)) == []        # another trouble of the guard


def test_the_most_urgent_two_are_shown():
    """Supply, heat, attack, disturbed, internet, hotspot, second: the first two that are there."""
    hot = bits(GONE, 0x50005, temperature=85.0, disk=.99)
    m = with_radio(hot, *ALL_AT_ONCE)
    assert [w.what for w in idle.warnings(m)] == [
        "supply", "heat", "attack", "jam", "internet", "door", "second", "storage"]
    assert "Wi-Fi attack" not in text(m)
    low = with_radio(bits(GONE, 0x50005), ATTACK)
    assert "| Low voltage |" in text(low) and "| Wi-Fi attack |" in text(low)
    assert "No network" not in text(low)


def test_calm_radio_features_and_none_look_the_same():
    assert idle.picture(with_radio(MUCH), Clock(NOW, 0)).img.tobytes() == \
        idle.picture(MUCH, Clock(NOW, 0)).img.tobytes()


@pytest.mark.parametrize("changes", [(ATTACK,), (OVER, DOOR), ALL_AT_ONCE, (
    {"doors": {"doors": [door(LONG)]}},), ({"doors": {"doors": [door("شبكة 😀 <b>")]}},),
    ({"motion": {"now": "still"}},)])
@pytest.mark.parametrize("name", ["usual", "much", "much-running", "much-wrong", "was-low"])
def test_with_alarms_it_stays_whole_at_every_place(name, changes):
    for minute in range(len(idle.SHIFTS)):
        frame = check(idle.picture(with_radio(ALL[name], *changes),
                                   Clock(NOW + timedelta(minutes=minute), 0)))
        assert sum(frame.img.convert("L").histogram()[170:]) == 0


def test_the_radar_is_named_while_there_is_room_and_never_what_it_notices():
    off = replace(MUCH, mgmt=Hotspot(on=False, label="OFF", level="off"))       # five cells
    on = {"motion": {"now": "moving", "headline": "Something moves"}}
    assert "| radar on |" in text(with_radio(off, on))
    assert "radar on" not in text(with_radio(MUCH, on))                         # six
    assert "moves" not in text(with_radio(off, on))
    assert "radar" not in text(with_radio(off, {"motion": {"now": "off"}}))


def test_an_alarm_is_drawn_at_once_but_the_dark_screen_stays_dark(config):
    rig = Rig(config, MUCH).begin()
    rig.wait(200)
    assert rig.app.asleep
    before = len(rig.panel.pictures)
    rig.facts_are(radio=with_radio(MUCH, ATTACK).radio)
    rig.wait(.5)
    assert rig.app.asleep and len(rig.panel.pictures) == before + 1
    rig.wait(600)                                   # it goes on: once a minute, as always
    assert rig.app.asleep and len(rig.panel.pictures) <= before + 12
    rig.facts_are(radio=with_radio(MUCH).radio)
    rig.wait(.5)
    assert "attack" not in idle.signs(rig.app.model())[0]


# --------------------------------------------------------------------------- #
# the temperature of the sensor board
# --------------------------------------------------------------------------- #
FREE = replace(MUCH, planned=())                                # a line has nothing to say


def warm(m, degrees, *changes):
    return with_radio(m, *changes, board={**BOARD, "temp": degrees})


def test_the_two_temperatures_share_a_line_when_there_is_room():
    assert "| online | fine | 50 °C | ESP 53° | " in text(warm(FREE, 53))
    assert "ESP" not in text(warm(MUCH, 53))                    # six facts, and the next scan
    assert "ESP" not in text(warm(FREE, None)) and "ESP" not in text(with_radio(FREE))
    assert text(with_radio(FREE)) == text(FREE)


def test_the_radar_goes_before_the_temperature_of_the_board():
    """That it runs must be seen; how warm the board is, is only good to know."""
    on = {"motion": {"now": "still"}}
    five = replace(MUCH, mgmt=Hotspot(on=False, label="OFF", level="off"))
    assert "| radar on |" in text(warm(five, 53, on)) and "ESP" not in text(warm(five, 53, on))
    assert "radar on" in text(warm(FREE, 53, on)) and "ESP 53°" in text(warm(FREE, 53, on))


@pytest.mark.parametrize("degrees, said", [(-3, "ESP -3°"), (0, "ESP 0°"), (78, "ESP 78°"),
                                           (52.6, "ESP 53°")])
def test_the_temperature_of_the_board_is_never_cut(degrees, said):
    for minute in range(len(idle.SHIFTS)):
        check(idle.picture(warm(FREE, degrees), Clock(NOW + timedelta(minutes=minute), 0)))
    assert f"| {said} |" in text(warm(FREE, degrees))


@pytest.mark.parametrize("junk", ["53", True, [53], float("nan"), 10**400])
def test_a_damaged_temperature_is_left_out(junk):
    assert "ESP" not in text(warm(FREE, junk))


def test_a_hot_board_is_a_warning_with_its_temperature():
    m = warm(FREE, 101)
    assert [(w.text, w.colour) for w in idle.warnings(m)] == [("Sensor is hot", gfx.WARN)]
    assert "| Sensor is hot | 101 °C |" in text(m) and "ESP" not in text(m)
    assert idle.signs(m) != idle.signs(warm(FREE, 80)) == idle.signs(warm(FREE, 50))
    pressing = warm(bits(FREE, 0, disk=.99), 95, DOOR)
    assert [w.what for w in idle.warnings(pressing)] == ["door", "hot", "storage"]
