# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check: the counting, the words and the check of a minute."""
import random

import pytest

from core import ear
from core.radio import hearing, protocol
from core.radio.beacons import Tally
from core.radio.ears_check import Check, better
from core.radio.ears_math import Ear, share, weaker, who_is_silent
from tests.radio import simboard as sim

LINE = 10_000


def long_tap(lab, heard: float, after=lambda seconds: None):
    """An adapter ear that listens in the Lab's own time and hears this share of the beacons:
    ``lab.tap = long_tap(lab, .8); lab.hold = {"adapter ears"}``, ask for the check, then
    ``lab.finish("adapter ears"); lab.run(1)``. The board goes on meanwhile."""
    chance = random.Random(3)

    def tap(_iface, each, stopping, *, senders=(), beacons=False, turn=lambda: None, **_more):
        due, began = {}, lab.steady
        while not stopping():
            lab.run(.25)
            after(lab.steady - began)
            for r in lab.air.heard(lab.tuned):
                if not r.ap:
                    continue
                due.setdefault(r.mac, lab.steady - .25 + chance.random() * .1)
                while due[r.mac] <= lab.steady:
                    if chance.random() < heard:
                        each(ear.Frame(due[r.mac], r.mac, sim.EVERYBODY, r.rssi - 6, ear.Beacon(
                            r.ssid, r.channel, .1024, not r.open, 0, 0)))
                    due[r.mac] += .1024
            turn()
    return tap


class Bench:
    """The simulated board and the counting, without an engine."""

    def __init__(self) -> None:
        self.air = sim.Air()
        self.board = sim.SimBoard(self.air, addition=True)
        self.board.command("guard on")
        self.ear, self.now = Ear(), 0.0

    def run(self, seconds: float, linked: bool = True, lose=()) -> "Bench":
        end = self.now + seconds
        for at, frame in self.board.until(end):
            said = protocol.parse(frame)
            if isinstance(said, protocol.Beacons) and not any(a < at <= b for a, b in lose):
                self.ear.feed(said, [sim.ROUTER], at)
                if linked and self.ear.silent_s(sim.ROUTER):
                    self.ear.was_on(sim.ROUTER)
        self.now = end
        return self

    def share(self, seconds: float = 300):
        return share(self.ear.count(sim.ROUTER, self.now, seconds))


def _line(up: int, *points, more: int = 0) -> protocol.Beacons:
    return protocol.parse({"t": "guard_beacons", "up": up, "ch": 6, "more": more, "aps": [
        {"b": sim.ROUTER, "iv": 100, "rssi": -53, **p} for p in points]})


def _fed(*lines) -> Ear:
    ears = Ear()
    for i, said in enumerate(lines):
        ears.feed(said, [sim.ROUTER], 10.0 * i)
    return ears


# --- counting --------------------------------------------------------------------------- #
def test_a_lost_line_is_time_without_measurement_not_loss():
    b = Bench().run(60)
    b.run(60, lose=[(b.now + 15, b.now + 25)])
    row = b.ear.count(sim.ROUTER, b.now, 60)
    assert share(row) > .95 and row.seconds == pytest.approx(40, abs=1)


@pytest.mark.parametrize("want", [None, 0, 5000, 4294967295])
def test_what_the_line_says_it_wanted_is_never_used(want):
    ears = _fed(*(_line(LINE * i, {"n": 98, "want": want}) for i in range(1, 8)))
    row = ears.count(sim.ROUTER, 60, 60)
    assert (row.heard, row.sent) == (588, 588)


def test_two_senders_under_one_address_give_no_number():
    ears = _fed(*(_line(LINE * i, {"n": 196}) for i in range(1, 8)))
    assert share(ears.count(sim.ROUTER, 60)) is None and ears.two_senders(sim.ROUTER, 60)


def test_a_forged_interval_of_one_does_not_make_the_ear_deaf():
    ears = _fed(*(_line(LINE * i, {"n": 98, "iv": 1 if i == 4 else 100}) for i in range(1, 8)))
    assert share(ears.count(sim.ROUTER, 60)) == 1.0


def test_a_full_list_without_the_router_is_not_measured():
    ears = _fed(*(_line(LINE * i, {"b": sim.NEIGHBOUR, "n": 98}, more=3) for i in range(1, 8)))
    assert ears.count(sim.ROUTER, 60).sent == 0


def test_an_ear_that_was_deaf_from_its_first_line_shows_it():
    b = Bench()
    b.air.deaf = 1.0
    b.run(90)
    assert b.share(60) == 0.0


def test_a_router_that_is_off_is_not_bad_hearing_also_afterwards():
    b = Bench().run(900)
    b.air.scene("router_off")
    b.run(900, linked=False)
    assert b.share(1800) > .95                             # still off: only what was measured
    assert b.ear.worst(sim.ROUTER, b.now, 1800).heard
    b.air.scene("router_back", b.board.now)
    assert b.run(60).share(1860) > .95                     # its clock began anew


def test_a_deaf_ear_is_seen_when_the_routers_clock_simply_went_on():
    b = Bench().run(900)
    b.air.deaf = 1.0
    b.run(900, linked=False)
    b.air.deaf = 0.0
    assert b.run(60).share(1860) == pytest.approx(.5, abs=.02)
    worst = b.ear.worst(sim.ROUTER, b.now, 1860)
    assert share(worst) == 0 and worst.seconds >= 300


def test_a_restart_of_the_board_changes_nothing():
    b = Bench().run(120)
    b.board.restart()
    b.run(3)
    b.board.command("guard on")
    assert b.run(120).share(120) > .95


def test_whose_silence_it_is():
    assert who_is_silent(10, 3, 3, False) == ""
    assert who_is_silent(20, 0, 3, True) == "ear"
    assert who_is_silent(20, 3, 3, False) == "router"
    assert who_is_silent(20, 0, 3, False) == who_is_silent(20, 0, 0, False) == "unclear"


def test_everything_weaker_is_the_ear_and_one_alone_is_not():
    usual = {"a": -50, "b": -60, "c": -70, "faint": -90}
    assert weaker({"a": -65, "b": -74}, usual) == 15       # c has vanished, faint says nothing
    assert weaker({"a": -80, "b": -61, "c": -70}, usual) is None
    assert weaker({"a": -65}, {"a": -50}) is None


# --- words ------------------------------------------------------------------------------- #
@pytest.mark.parametrize("bad", [None, True, "x", -1, 1.96, float("nan")])
def test_what_cannot_be_a_share_is_not_measured(bad):
    assert hearing.of_100(bad) is None and hearing.level(bad) == "none"
    assert hearing.can_say_nothing_heard(bad, 600) is None


def test_never_a_hundred_when_one_is_missing_and_never_none_when_one_came():
    assert (hearing.of_100(.999), hearing.of_100(.001), hearing.of_100(1)) == (99, 1, 100)
    assert hearing.about(.01) == "about 1 of 10" and hearing.about(0) == "about 0 of 10"


def _record(**board) -> dict:
    return {"since": 0, "until": 10800, "watched": "board", "ears": [
        {"key": "kismet", "share": .95, "seconds": 7}, {"key": "board", "channel": 6, **board}]}


def test_one_ear_never_vouches_for_another():
    may, words = hearing.said(_record(share=.2, seconds=10800))
    assert may is False and "only 20 of 100 calls" in words


def test_a_hole_is_named_and_takes_the_green_away():
    may, words = hearing.said(_record(share=.89, seconds=10800, worst={
        "from": 3600, "to": 4800, "share": 0.0}))
    assert may is None and "Except from" in words
    assert hearing.said(_record(share=.89, seconds=10800, worst={"share": None}))[0] is True


def test_no_record_leaves_the_words_of_before():
    assert hearing.said(None) is None and hearing.said({}) is None
    assert hearing.said(_record())[0] is False


def _sweep(scene: str = "", without: int = 0, passes: int = 12, **module) -> dict:
    air = sim.Air()
    if scene:
        air.scene(scene)
    board = sim.SimBoard(air)
    board.command(f"scan {passes}")
    frame = board._out[-1][1]
    if without:
        frame["modules"][without - 1].update(hits=[], **module)
    return frame


@pytest.mark.parametrize("told, kind", [
    ({"beacons": .97}, "everywhere"), ({"beacons": .02}, "disturbed"),
    ({"frames_s": 203, "usual": (40, 315)}, "everywhere"),
    ({"frames_s": 12, "usual": (40, 315)}, "disturbed"), ({"beacons": .7}, "unclear"),
    ({}, "unclear")])
def test_the_wifi_ear_decides_whether_energy_everywhere_is_real(told, kind):
    assert hearing.sweep([_sweep("ghost_energy")], **told).kind == kind


def test_a_jammer_is_never_called_not_believable():
    assert hearing.sweep([_sweep("jam")], beacons=.03).believe is True


def test_the_two_small_radios():
    assert hearing.sweep([_sweep()]).kind == "ok"
    assert hearing.sweep([_sweep(without=2, ok=False)]).words.startswith("Small radio 2 does not")
    assert hearing.sweep([_sweep("ghost_energy", without=1)], beacons=.97).kind == "differ"
    assert hearing.sweep([]).kind == hearing.sweep([{"t": "x"}, None]).kind == "none"


def test_the_usual_rate_needs_six_hours():
    rows = [{"frames": 600 * n, "heard_s": 600} for n in range(40, 80)]
    assert hearing.usual_rate(rows) == (42, 77) and hearing.usual_rate(rows[:35]) is None


# --- the check ------------------------------------------------------------------------------ #
def test_two_equal_ears_are_not_called_different():
    assert better([(97, 98)] * 6, [(92, 98)] * 6) == ""
    assert better([(97, 98)] * 6, [(80, 98)] * 6) == "a"
    assert better([(80, 98)] * 5 + [(98, 98)], [(97, 98)] * 6) == "b"
    assert better([(97, 98)] * 5, [(20, 98)] * 5) == ""    # cut short


def test_the_adapters_beacons_are_cut_where_the_boards_lines_came():
    c = Check(sim.ROUTER, 6, board=True, begun=0.0)
    for i in range(7):
        c.lines.append((3.0 + 10 * i, {sim.ROUTER: Tally(97, 98, -53)}))
    for i in range(int(65 / .1024)):
        if i % 5:                                          # four of five
            c._take(ear.Frame(i * .1024, sim.ROUTER, sim.EVERYBODY, -60,
                              ear.Beacon("Lab-WiFi", 6, .1024, True, 0, 0)))
    c.ended = 65.0
    big, usb = c.rows(65.0)
    assert (big["heard"], big["wanted"], big["signal"]) == (582, 588, -53)
    assert usb["share"] == pytest.approx(.8, abs=.01) and usb["signal"] == -60
    assert c.best() == "board"


def test_a_flood_of_invented_access_points_costs_little():
    c = Check(sim.ROUTER, 6, begun=0.0)
    for i in range(5000):
        c._take(ear.Frame(0.0, f"02:00:00:00:{i >> 8:02X}:{i & 255:02X}", sim.EVERYBODY, -50,
                          ear.Beacon("x", 6, .1024, False, 0, 0)))
    c._take(ear.Frame(.1, sim.ROUTER, sim.EVERYBODY, -60, ear.Beacon("", 6, .1024, True, 0, 0)))
    assert len(c._heard) == 301
