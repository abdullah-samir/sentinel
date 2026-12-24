# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The power supply: what is written down about it, the row on System and the sheet behind it."""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core import state
from display import facts as F
from display import facts_supply as S
from display import records, supply
from display.facts import Facts
from display.model import SIGNS, Model, Seen, Supply, System
from display.pages import Layout, View
from display.words import moment
from tests.display.fakes import MODEL, NOW, Rig
from tests.display.test_pages import CLOCK, check, edges, everything_written, written
from tests.display.test_pi import words

LOW, WAS_LOW = 0x50005, 0x50000
ONE = {"voltage": Seen(3, 1, NOW - timedelta(minutes=95))}


class Pi:
    """What the kernel and the firmware say, the time since the start, and the clock."""

    def __init__(self, config, folder, monkeypatch):
        self.config, self.up, self.now = config, 100.0, NOW
        self.alarm, self.boot = folder / "hwmon3" / "in0_lcrit_alarm", folder / "boot_id"
        self.alarm.parent.mkdir()
        (folder / "hwmon3" / "name").write_text("rpi_volt\n")
        self.low(False)
        self.boot.write_text("first\n")
        monkeypatch.setattr(S, "HWMON", folder)
        monkeypatch.setattr(state, "_BOOT_ID", self.boot)
        monkeypatch.setattr(S, "_now", lambda: self.now)
        self.bits = 0
        self.panel_starts()

    def panel_starts(self):
        self.facts = Facts(self.config, sources=[], clock=lambda: self.up)

    def pi_starts(self, boot="second"):
        self.boot.write_text(boot)
        self.up, self.bits = 20.0, 0
        self.low(False)
        self.panel_starts()

    def low(self, is_low):
        self.alarm.write_text(f"{int(is_low)}\n")

    def look(self, seconds=2.0):
        """Time goes by, and then the source is read."""
        self.up, self.now = self.up + seconds, self.now + timedelta(seconds=seconds)
        self.facts._state.setdefault("power", F._State()).values = {"throttled": self.bits}
        return S.read_supply(self.facts)["supply"].seen

    def dip(self):
        self.low(True)
        self.look()
        self.low(False)
        return self.look()

    @property
    def path(self):
        return records.path(self.config, "supply")

    @property
    def file(self):
        return json.loads(self.path.read_text())


@pytest.fixture
def pi(config, tmp_path, monkeypatch):
    folder = tmp_path / "sys"
    folder.mkdir()
    return Pi(config, folder, monkeypatch)


# --------------------------------------------------------------------------- #
# the record
# --------------------------------------------------------------------------- #
def test_nothing_happened_and_nothing_is_counted(pi):
    assert pi.look() == {} and pi.look() == {}
    assert pi.file["signs"] == {} and pi.file["since"].startswith("2026-03-14T14:07")


def test_every_dip_is_counted_with_its_time(pi):
    pi.look()
    for n in (1, 2, 3):
        pi.look(60)
        assert pi.dip() == {"voltage": Seen(n, n, pi.now.replace(microsecond=0))}


def test_one_long_dip_counts_once_and_so_do_two_close_together(pi):
    pi.look()
    pi.low(True)
    for _ in range(30):
        assert pi.look()["voltage"].times == 1
    pi.low(False)
    pi.look()
    assert pi.dip()["voltage"].times == 1               # four seconds later: it is the same one
    pi.look(30)
    assert pi.dip()["voltage"].times == 2


def test_the_firmware_is_asked_at_once_when_the_voltage_falls_or_rises(pi):
    pi.look()
    assert not pi.facts._soon
    for low in (True, False):
        pi.low(low)
        pi.look()
        assert pi.facts._soon == {"power"}
        pi.facts._soon.clear()
        pi.look()
        assert not pi.facts._soon


def test_what_happened_while_nobody_looked_counts_once(pi):
    """Before the panel had started, or between two looks: the firmware keeps it."""
    pi.bits = 0xF0000
    for _ in range(3):
        seen = pi.look(600)
    assert {sign: (s.times, s.here) for sign, s in seen.items()} == dict.fromkeys(SIGNS, (1, 1))
    pi.bits = 0xF0004                                    # throttled again
    assert pi.look()["throttled"].times == 2
    assert pi.look()["throttled"].times == 2


def test_a_dip_the_kernel_told_of_is_not_counted_again_when_the_firmware_does(pi):
    pi.look()
    pi.dip()
    pi.bits = WAS_LOW
    seen = pi.look(60)
    assert (seen["voltage"].times, seen["throttled"].times) == (1, 1)


def test_the_panel_starts_again_and_goes_on_counting(pi):
    pi.bits = WAS_LOW
    pi.look()
    before = pi.look(120)
    pi.panel_starts()
    assert pi.look() == before


def test_the_pi_starts_again_and_the_earlier_ones_are_kept(pi):
    pi.look()
    pi.dip()
    first = pi.look(120)["voltage"]
    pi.pi_starts()
    assert pi.look()["voltage"] == replace(first, here=0)
    pi.bits = WAS_LOW
    assert (pi.look()["voltage"].times, pi.look()["voltage"].here) == (2, 1)


def test_the_time_is_put_right_when_the_clock_is_set(pi):
    """The Pi starts with the time of its last shutdown, and that is when most dips come."""
    pi.look()
    pi.dip()
    pi.now += timedelta(days=2)                         # the internet is there
    seen = pi.look(60)
    assert seen["voltage"].last == (pi.now - timedelta(seconds=60)).replace(microsecond=0)
    assert pi.file["since"].startswith("2026-03-16")
    # what was before the last restart cannot be put right, and stays as it is
    pi.pi_starts()
    pi.now += timedelta(days=5)
    assert pi.look()["voltage"].last == seen["voltage"].last


def test_the_file_is_written_seldom_and_not_at_all_when_nothing_is_new(pi, monkeypatch):
    writes, replaced = [], records.os.replace
    monkeypatch.setattr(records.os, "replace", lambda a, b: (writes.append(pi.up),
                                                             replaced(a, b)))
    pi.look()
    assert len(writes) == 1
    for _ in range(300):                                # an hour of a supply that is too weak
        pi.dip()
        pi.look(8)
    assert len(writes) <= 61
    pi.look(61)
    told = len(writes)
    for _ in range(1000):
        pi.look()
    assert len(writes) == told


@pytest.mark.parametrize("text", [
    "", "{", "[]", "null", '{"signs": 5}', '{"since": 7, "signs": {"voltage": 3, "heat": null}}',
    '{"signs": {"voltage": {"times": "many", "here": [], "up": "x", "last": {}}}}',
    '{"boot": "first", "signs": {"voltage": {"times": -3, "up": true}}}', "[" * 100000,
    '{"boot": "first", "since": "0001-01-01", "signs": {"voltage": {"times": 1, "here": 1, '
    '"up": null, "last": "9999-12-31T23:59:59"}}}'])
def test_a_damaged_file_does_no_harm(pi, text):
    pi.path.parent.mkdir(parents=True, exist_ok=True)
    pi.path.write_text(text)
    pi.look()
    seen = pi.dip()["voltage"]
    assert seen.times in (1, 2) and seen.last == pi.now.replace(microsecond=0)
    pi.look(61)
    assert pi.file["version"] == 1 and pi.file["since"].startswith("2026-03-14")


def test_a_file_that_cannot_be_written_is_said_once_and_the_counting_goes_on(pi, caplog):
    pi.path.parent.mkdir(parents=True, exist_ok=True)
    pi.path.with_suffix(".new").mkdir()
    for n in range(1, 4):
        pi.look(100)
        assert pi.dip()["voltage"].times == n
    assert len([r for r in caplog.records if "cannot be saved" in r.message]) == 1


@pytest.mark.parametrize("name", [None, "cpu_thermal"])
def test_without_the_file_of_the_kernel_the_firmware_alone_counts(pi, name):
    where = pi.alarm.with_name("name")
    where.write_text(name) if name else where.unlink()
    pi.low(True)
    assert pi.look() == {}
    pi.bits = LOW
    assert {sign: s.times for sign, s in pi.look().items()} == {"voltage": 1, "throttled": 1}
    pi.bits = WAS_LOW
    pi.look(30)
    pi.bits = LOW
    assert pi.look(30)["voltage"].times == 2


def test_a_firmware_that_cannot_be_asked_counts_nothing(pi):
    pi.bits = None
    assert pi.look() == {}
    pi.dip()
    assert set(pi.look()) == {"voltage"}


def test_the_record_is_kept_while_the_panel_sleeps_too():
    source = next(s for s in F.all_sources() if s.name == "supply")
    assert source.every == source.asleep == 2           # as often as the kernel looks


# --------------------------------------------------------------------------- #
# what is shown
# --------------------------------------------------------------------------- #
def with_(bits, seen=None, m=MODEL):
    return replace(m, system=replace(m.system, throttled=bits),
                   supply=Supply(NOW - timedelta(days=11), seen or {}))


@pytest.mark.parametrize("bits, said", [
    (0, "Voltage, speed | fine"), (None, "Power supply | unknown"),
    (LOW, "Low voltage | now | Throttled | now"),
    (WAS_LOW, "Low voltage | earlier | Throttled | earlier"),
    (0xF000A, "Low voltage | earlier | Throttled | earlier | Speed limit | now | Heat limit | now"),
])
def test_the_row_on_system_says_now_and_since_the_start(bits, said):
    text = written("system", with_(bits))
    assert f"| {said} |" in text
    assert ("fine" in said) is (bits == 0)


@pytest.mark.parametrize("seen, said", [
    ({"voltage": Seen(3, 0, NOW - timedelta(minutes=22))}, "Low voltage | 13:45"),
    ({"voltage": Seen(3, 0, NOW - timedelta(hours=23)),
      "throttled": Seen(1, 0, NOW - timedelta(hours=2))},
     "Low voltage | 15:07 | Throttled | 12:07"),
    ({"voltage": Seen(3, 0, NOW - timedelta(hours=25))}, "Voltage, speed | fine"),
    ({"voltage": Seen(3, 0, None)}, "Voltage, speed | fine"),
    ({"voltage": Seen(3, 0, NOW + timedelta(hours=1))}, "Voltage, speed | fine")])
def test_the_row_still_says_it_when_the_pi_has_started_again(seen, said):
    """A Pi that goes off because of low voltage starts with a firmware that knows of nothing."""
    assert f"| {said} |" in written("system", with_(0, seen))
    text = written("system", with_(None, seen))
    assert "Power supply | unknown" in text and "13:45" not in text


def test_all_pages_comes_first_then_the_supply_and_it_opens(config):
    rig = Rig(config, with_(LOW, ONE)).begin()
    assert rig.app.page.name == "system" and rig.app.view().focus == "pages"
    rig.tap("down", "ok")
    assert rig.overlay == "SupplySheet" and rig.app.overlay.shows == "supply"
    rig.wait(.1)
    rig.tap("left")
    assert rig.overlay == "" and rig.app.page.name == "system"


def test_the_sheet_says_how_often_when_and_what_to_do():
    text = words(supply.SupplySheet(), with_(LOW, ONE))
    assert "Now: low voltage, throttled." in text
    assert "Charge the battery" in text and "case is hot" not in text
    assert "Since start once" in text and "Since 3 Mar 3 times" in text and "12:32" in text
    assert "not why" in text                            # no cause is claimed
    # the sign that is there comes before those that are not
    assert text.index("The supply fell") < text.index("The processor was so warm")


def test_what_was_before_the_last_restart_is_told_as_that():
    old = {"heat": Seen(1, 0, NOW - timedelta(days=6))}
    text = words(supply.SupplySheet(), with_(0, old))
    assert "Nothing has happened since the Pi has started." in text and "What to do" not in text
    assert "Since start not once" in text and "Since 3 Mar once" in text and "8 Mar" in text


def test_only_heat_gives_advice_about_heat():
    text = words(supply.SupplySheet(), with_(0x80008))
    assert "give it more air" in text and "battery" not in text


def test_nothing_is_claimed_when_the_firmware_does_not_answer():
    text = words(supply.SupplySheet(), with_(None))
    assert "cannot be asked" in text and "Nothing has happened" not in text and " no " not in text


EXTREME = {
    "nothing": Model(), "fine": with_(0, m=MODEL), "unknown": with_(None),
    "all-now": with_(0xF000F, {sign: Seen(10**9, 10**8, NOW - timedelta(days=4000))
                              for sign in SIGNS}),
    "all-earlier": with_(0xF0000, {sign: Seen(i, 0, NOW) for i, sign in enumerate(SIGNS, 1)}),
    "never-since": replace(with_(LOW, ONE), supply=Supply(None, ONE)),
    "no-time": with_(LOW, {"voltage": Seen(1, 1, None)}),
}


@pytest.mark.parametrize("name", EXTREME)
def test_no_line_is_cut_in_half_wherever_the_sheet_is_scrolled(name):
    sheet, m = supply.SupplySheet(), EXTREME[name]
    for way in (1, -1):
        for _ in range(60):
            frame = check(sheet.draw(m, CLOCK, 0.0))
            layout = Layout(sheet.blocks(m, CLOCK))
            assert not edges(frame.canvases[1], sheet.view.offset,
                             layout.end(sheet.view.offset))
            if not layout.can(sheet.view, way):
                break
            layout.move(sheet.view, way)
    text = words(sheet, m)
    assert "…" not in text


@pytest.mark.parametrize("name", EXTREME)
def test_the_row_is_shown_whole(name):
    from display.pages import discover
    page = next(p for p in discover() if p.name == "system")
    assert "…" not in everything_written(page, EXTREME[name])


def test_a_clock_in_another_zone_shows_its_own_day():
    late = datetime(2026, 3, 14, 23, 30, tzinfo=timezone.utc)
    east = timezone(timedelta(hours=2))
    assert moment(late, late.astimezone(east) + timedelta(hours=1)) == "01:30"
    assert moment(late, late + timedelta(hours=1)) == "Sat 23:30"
    assert moment(late, late + timedelta(days=7)) == "14 Mar 23:30"
    assert moment(late, late + timedelta(days=300)) == "14 Mar 2026"


def test_the_system_page_still_says_everything_when_nothing_is_known():
    text = written("system", replace(Model(ready=True), system=System(), failed=("health",)))
    assert "All pages" in text and "unknown" in text and "cannot be read" in text
    assert View().offset == 0
