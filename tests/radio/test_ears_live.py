# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check: the counting, the words, the check of a minute, and the part in the engine."""
import json
import random
import statistics
import time
from dataclasses import replace

import pytest

from core import ear
from core.radio import files, hearing, protocol, settings
from core.radio.beacons import Tally
from core.radio.ears_check import Check, better
from core.radio.ears_checks import verdict
from core.radio.ears_math import Ear, Round, share, weaker, who_is_silent
from core.radio.ears_radios import Radios, judge
from core.radio.ears_usual import Usual
from core.radio.known import Point
from core.radio.link import Reading
from core.radio.part_ears import EarsPart
from core.radio.parts import HEADLINE_MAX, LEVELS, STATES, Part
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, home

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
    assert hearing.said({**_record(share=.9, seconds=10800), "alarms_s": None}) is None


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


@pytest.mark.parametrize("shares, best, deaf, on, words", [
    ((.97, .81), "board", False, True, "The big antenna hears your router better"),
    ((.98, .97), "", False, True, "equally well"), ((.2, .22), "", False, True, "equally badly"),
    ((.97, .8), "", False, True, "not clearly enough"), ((.8,), "", False, True, ""),
    ((.97, 0.0), "board", True, False, "not even neighbours"),
    ((0.0,), "", True, True, "not even neighbours"), ((0.0,), "", True, False, "Is it on?"),
    ((0.0, 0.0), "", False, False, "Is it on?"), ((0.0,), "", False, True, "but it is on"),
    ((None, .8), "", False, True, "")])
def test_one_sentence_says_what_came_of_a_check(shares, best, deaf, on, words):
    rows = [{"heard": round(586 * (s or 0)), "wanted": 0 if s is None else 586, "share": s}
            for s in shares]
    said = verdict(rows, best, deaf, on)
    assert words in said and bool(words) == bool(said)


# --- the part ---------------------------------------------------------------------------------- #
class _Lab(Lab):
    """In steps of a second: nothing here is quicker, and it takes a quarter of the time."""

    def run(self, seconds, step=1.0):
        return super().run(seconds, step)


def _lab(tmp_path, *parts, addition=True) -> Lab:
    return _Lab(tmp_path, EarsPart, *parts, addition=addition)


def _row(lab, key="board") -> dict:
    return next(e for e in lab.view("ears")["ears"] if e["key"] == key)


def _no_link(lab) -> None:
    """The Pi loses its connection."""
    lab.home = lab.engine.home = replace(lab.home, link=None)


def _window(lab, seconds: float) -> dict:
    a = lab.ask("ears", "window", since=lab.time - seconds, until=lab.time)
    assert a.ok
    return a.data["rows"][0]


class Jam(Part):
    key, title, order = "jam", "Jam", 80
    verdict = "clear"

    def view(self, now):
        return {"state": "ok", "verdict": self.verdict}


def test_it_counts_after_half_a_minute_and_says_what_no_alarm_is_worth(tmp_path):
    lab = _lab(tmp_path).run(5)
    assert lab.view("ears")["state"] == "learning"
    lab.run(40)
    v, big = lab.view("ears"), _row(lab)
    assert (v["state"], v["level"], v["main"], v["why"]) == ("ok", "good", "board", "")
    assert v["headline"] == f"Hears well: {big['of100']}\u00a0of\u00a0100" and big["of100"] >= 95
    assert v["say"] == "\u201cNo alarm\u201d means something here."
    assert big["heard"] <= big["wanted"] and big["seconds"] == pytest.approx(30, abs=11)
    assert "not proven yet" in big["words"] and big["signal"] == pytest.approx(-53, abs=2)


def test_an_ear_that_went_deaf_shows_it_and_an_unplugged_one_shows_no_old_number(tmp_path):
    lab = _lab(tmp_path).run(120)
    lab.air.deaf = 1.0
    lab.run(75)
    assert _row(lab)["share"] <= .05 and _row(lab)["level"] == lab.view("ears")["level"] == "warn"
    lab.plugged = False
    lab.run(40)
    v = lab.view("ears")
    assert _row(lab)["share"] is None and v["main"] is None and v["state"] == "unavailable"
    assert v["why"].endswith("The other ears still work.")


def test_a_board_that_hangs_says_since_when(tmp_path):
    lab = _lab(tmp_path).run(120)
    lab.board.silent = True
    lab.run(40)
    since = f"silent since {hearing.clock(START + 120)}"
    assert _row(lab)["small"] == _row(lab, "radios")["small"] == since


def test_a_router_that_is_off_is_not_blamed_on_the_ear(tmp_path):
    lab = _lab(tmp_path).run(300)
    lab.air.scene("router_off")
    _no_link(lab)
    lab.run(60)
    v = lab.view("ears")
    assert v["headline"] == f"Router not heard since {hearing.clock(START + 300)}"
    assert (v["level"], v["state"], _row(lab)["share"]) == ("none", "waiting", None)
    assert _window(lab, 360)["share"] > .95


def test_a_look_at_the_link_from_before_the_silence_proves_nothing(tmp_path):
    lab = _lab(tmp_path).run(300)
    lab.air.scene("router_off")
    lab.engine.watch("ears")                      # so the link is looked at every ten seconds
    for ago in range(0, 60):                      # the driver still says "connected" a while
        lab.reading = Reading(True, sim.ROUTER, signal=-53, inactive_ms=1000 * ago)
        lab.run(1)
    assert "not heard since" in lab.view("ears")["headline"]
    assert _window(lab, 360)["share"] > .95


def test_a_neighbour_that_comes_and_goes_does_not_change_the_story(tmp_path):
    lab = _lab(tmp_path).run(300)
    lab.air.scene("router_off")
    _no_link(lab)
    lab.run(60)
    headline = lab.view("ears")["headline"]
    lab.air.radios[sim.NEIGHBOUR].on = False
    lab.run(60)
    assert lab.view("ears")["headline"] == headline and "not heard since" in headline


def test_nobody_is_heard_and_nothing_proves_whose_silence_it_is(tmp_path):
    lab = _lab(tmp_path).run(120)
    lab.air.deaf = 1.0
    _no_link(lab)
    lab.run(60)
    v = lab.view("ears")
    assert (v["headline"], v["level"]) == ("Nothing to count now", "none")
    assert _row(lab)["share"] is None


def test_a_router_on_another_channel_is_named_with_both_numbers(tmp_path):
    lab = _lab(tmp_path).run(120)
    lab.air.scene("move_channel", 11)
    lab.home = lab.engine.home = home(channel=11)
    lab.run(30)
    v = lab.view("ears")
    assert v["headline"] == "Wrong channel: Wi-Fi 11, board 6" and v["level"] == "warn"
    assert "Set the router to channel 6" in v["why"]
    assert _row(lab)["share"] is None and v["busy"] is None        # the adapter can still count


def test_a_wifi_on_5_ghz_only_and_no_wifi_at_all(tmp_path):
    lab = _lab(tmp_path)
    five = replace(home().link, channel=None, mhz=5500)
    lab.home = replace(home(), points={sim.ROUTER: Point(sim.ROUTER, "Lab-WiFi", None)}, link=five)
    lab.run(40)
    assert lab.view("ears")["headline"] == "Your Wi-Fi is on 5 GHz only"
    assert lab.view("ears")["busy"]["short"] == "5 GHz only"
    lab.home = lab.engine.home = replace(home(), points={}, link=None)
    lab.run(5)
    assert lab.view("ears")["headline"] == "Which Wi-Fi is yours?"
    a = lab.ask("ears", "compare")
    assert not a.ok and "Connect the Pi to it once" in a.words and not lab.view("ears")["best"]


def _guard_off(lab) -> None:
    settings.save(lab.config, guard=False)


def _other_version(lab) -> None:
    said = lab.board.say
    lab.board.say = lambda **f: said(**{**f, **({"v": 2} if f["t"] == "guard_status" else {})})


@pytest.mark.parametrize("addition, change, state, small", [
    (False, lambda lab: setattr(lab, "plugged", False), "unavailable", "not "),
    (False, lambda lab: None, "not_installed", "needs the addition"),
    (True, _guard_off, "off", "guard is off"),
    (True, _other_version, "not_installed", "another version"),
    (True, lambda lab: None, "ok", "")])
def test_there_are_always_four_rows_and_a_missing_ear_is_never_a_zero(
        tmp_path, addition, change, state, small):
    lab = _lab(tmp_path, addition=addition)
    change(lab)
    lab.run(60)
    ears = lab.view("ears")["ears"]
    assert [e["key"] for e in ears] == ["board", "adapter", "link", "radios"]
    assert len({tuple(e) for e in ears}) == 1                    # the same fields in each
    assert ears[0]["state"] == state and small in ears[0]["small"]
    if state != "ok":
        assert [e["share"] for e in ears] == [None] * 4 and ears[0]["value"] == "–"
        assert ears[0]["words"]


def test_without_any_radio_every_row_says_why(tmp_path):
    lab = _lab(tmp_path, addition=False)
    lab.plugged, lab.adapter = False, ""
    _no_link(lab)
    lab.run(30)
    assert lab.ask("ears", "compare").ok
    lab.run(1)
    v = lab.view("ears")
    assert v["compare"]["cut"] == "There is no second USB Wi-Fi adapter." and not v["checks"]
    assert [e["of100"] for e in v["ears"]] == [None] * 4
    board, usb, link, radios = (e["small"] for e in v["ears"])
    assert (usb, link) == ("none is free", "not on Wi-Fi")
    assert board == radios and board in ("not plugged in", "not connected")
    lab.run(610)
    assert _row(lab, "adapter")["small"] == "not checked yet"


def test_a_full_list_of_strangers_gives_no_number(tmp_path):
    lab = _lab(tmp_path)
    crowd = {}
    for i in range(14):
        mac = f"00:00:5E:00:53:{0x60 + i:02X}"
        crowd[mac] = sim.Radio(mac, -50, 6, ssid="x", ap=True)
    lab.air.radios = {**crowd, **lab.air.radios}
    lab.run(300)
    v = lab.view("ears")
    assert _row(lab)["share"] is None and v["level"] == "none"
    assert v["headline"] == "Too many networks to count"


def test_a_round_in_two_lines_is_one_and_half_a_round_is_none():
    if "of" not in protocol.Beacons.__dataclass_fields__:
        pytest.skip("this base does not number the lines of a round yet")
    a, b, late = (replace(_line(up, {"b": mac, "n": 98}, more=1), part=i, of=2)
                  for up, mac, i in ((100, sim.ROUTER, 0), (100, sim.NEIGHBOUR, 1),
                                     (200, sim.NEIGHBOUR, 1)))
    rounds = Round()
    assert rounds.add(a) is None
    whole = rounds.add(b)
    assert [p.bssid for p in whole.points] == [sim.ROUTER, sim.NEIGHBOUR] and whole.more == 0
    assert rounds.add(a) is None and rounds.add(late) is None


def test_two_own_access_points_are_never_added_up(tmp_path):
    lab = _lab(tmp_path)
    lab.air.scene("second_point")
    lab.air.radios[sim.ROUTER_2].rssi = -93                      # heard to about a third
    lab.home = replace(home(), points={
        sim.ROUTER_2: Point(sim.ROUTER_2, sim.OWN_NAME, 6, "router"), **home().points})
    lab.run(90)
    big = _row(lab)
    assert big["of100"] >= 95 and "Your second access point: " in big["words"]
    rows = lab.ask("ears", "window", since=lab.time - 60, until=lab.time).data["rows"]
    assert [r["bssid"] for r in rows] == [sim.ROUTER, sim.ROUTER_2]
    assert rows[1]["share"] < .6 < rows[0]["share"]


def test_a_flood_of_calls_under_the_routers_address_gives_no_number(tmp_path):
    lab = _lab(tmp_path).run(60)
    said = lab.board.say
    lab.board.say = lambda **f: said(**{**f, "aps": [{**a, "n": 2 * a["n"]} for a in f["aps"]]}
                                     if f["t"] == "guard_beacons" else f)
    lab.run(70)
    v = lab.view("ears")
    assert v["headline"] == "Maybe two senders on one address" and _row(lab)["share"] is None
    lab.board.say = said
    lab.run(80)
    assert _row(lab)["of100"] >= 95


def test_an_addition_that_sends_no_counts_is_not_called_the_first_minute(tmp_path):
    lab = _lab(tmp_path)
    said = lab.board.say
    lab.board.say = lambda **f: None if f["t"] == "guard_beacons" else said(**f)
    lab.run(90)
    assert lab.view("ears")["headline"] == "No counts from the board"


@pytest.mark.parametrize("shift, carried, level", [(-25, False, "note"), (-6, False, "good"),
                                                   (-25, True, "good")])
def test_weaker_than_usual_is_said_although_every_call_is_heard(tmp_path, shift, carried, level):
    files.write_json(tmp_path / "data/state/radio/ears.json", {"v": 1, "checks": [], "usual": [
        {sim.ROUTER: -53, sim.NEIGHBOUR: -78}] * 36}, durable=True)            # six hours
    lab = _lab(tmp_path).run(60)
    lab.air.box_shift = shift
    if carried:
        lab.engine._carried_until = 1e9
    lab.run(25 * 60, step=10)
    v = lab.view("ears")
    assert _row(lab)["share"] > .9 and _row(lab)["usual"] == pytest.approx(-53, abs=1)
    assert v["level"] == level
    if level == "note":
        assert v["headline"] == "Weaker than usual" and "means less now" in v["say"]
        assert "−78, usually −53" in v["say"].replace("−77", "−78").replace("−79", "−78")
        lab.air.box_shift = 0
        assert lab.run(20 * 60, step=10).view("ears")["level"] == "good"


def test_what_is_usual_is_learned_and_outlasts_a_restart(tmp_path):
    lab = _lab(tmp_path).run(21 * 60, step=10)
    lab.restart_engine()
    lab.run(1)
    slots = list(lab.engine.parts["ears"].usual.slots)
    assert len(slots) == 2 and slots[0][sim.ROUTER] == pytest.approx(-53, abs=1)
    lab.engine._carried_until = 1e9                              # somebody walks around with it
    lab.run(21 * 60, step=10)
    assert len(lab.engine.parts["ears"].usual.slots) == 2


def test_another_router_forgets_what_was_usual():
    usual = Usual()
    for _ in range(40):
        usual.hear([protocol.Beacon("A", rssi=-50, heard=9)] * 10)
        usual.close("A")
    assert usual.each == {"A": -50}
    usual.hear([protocol.Beacon("B", rssi=-80, heard=9)] * 10)
    assert usual.close("B") is None and len(usual.slots) == 1 and not usual.each


def test_a_scan_gets_the_numbers_of_exactly_its_own_time(tmp_path):
    lab = _lab(tmp_path).run(500)
    lab.air.deaf = 1.0
    lab.run(120)
    lab.run(5)
    two, ten = _window(lab, 105), _window(lab, 600)
    assert two["share"] <= .1 and two["seconds"] == pytest.approx(100, abs=11)
    assert ten["share"] == pytest.approx(.79, abs=.03)
    assert ten["seconds"] == pytest.approx(600, abs=11)
    for bad in ({}, {"since": 5, "until": 5}, {"since": "x", "until": 9},
                {"since": float("nan"), "until": lab.time}):
        assert not lab.ask("ears", "window", **bad).ok
    assert lab.ask("ears", "window", since=-1e300, until=1e300).data["rows"][0]["seconds"] > 600


def test_the_worst_ten_minutes_are_named(tmp_path):
    lab = _lab(tmp_path).run(40 * 60, step=10)
    lab.air.deaf = 1.0
    lab.run(12 * 60, step=10)
    lab.air.deaf = 0.0
    lab.run(40 * 60, step=10)
    row = _window(lab, 92 * 60)
    assert row["share"] == pytest.approx(.86, abs=.02) and row["worst"]["share"] <= .05
    assert START + 39 * 60 <= row["worst"]["from"] < row["worst"]["to"] <= START + 53 * 60
    assert _window(lab, 130)["worst"] is None


@pytest.mark.parametrize("step", [-50, 128])
def test_a_clock_that_is_set_changes_no_number(tmp_path, step):
    lab = _lab(tmp_path).run(300)
    before = _row(lab)["share"]
    lab.set_clock(step)
    lab.run(5)
    assert _row(lab)["share"] == pytest.approx(before, abs=.01)
    assert _row(lab)["at"] == pytest.approx(lab.time, abs=15)
    assert _row(lab)["seconds"] >= 280


# --- what to do ------------------------------------------------------------------------------- #
@pytest.mark.parametrize("signal, jam, do", [
    (-53, "clear", "Check the antenna's plug."),
    (-80, "clear", "Put the box nearer to the router."),
    (-53, "strong", "See Jamming alarm."), (None, "unclear", "Put the box nearer to the router.")])
def test_bad_hearing_names_one_thing_to_do(tmp_path, monkeypatch, signal, jam, do):
    monkeypatch.setattr(Jam, "verdict", jam)
    lab = _lab(tmp_path, Jam)
    lab.air.deaf = .7
    lab.reading = Reading(True, sim.ROUTER, signal=signal, inactive_ms=20)
    lab.run(120)
    v = lab.view("ears")
    assert v["headline"].startswith("Hears badly: ") and v["why"] == do


# --- the small radios ------------------------------------------------------------------------- #
def _sweeps(lab, times: int, change=lambda modules: None) -> dict:
    for _ in range(times):
        lab.board.command("scan 12")
        change(lab.board._out[-1][1]["modules"])
        lab.run(11)
    return _row(lab, "radios")


def _hears(module: dict, channels: int) -> None:
    module["hits"] = [{"ch": n, "freq": 2400 + n, "hits": 1} for n in range(1, channels + 1)]


def test_small_radios_at_rest_are_not_broken(tmp_path):
    lab = _lab(tmp_path).run(40)
    assert _row(lab, "radios")["small"] == "not asked yet"
    lab.board.say(t="status_result", state="standby", modules=[
        {"id": i, "ok": False, "status": "module not ready"} for i in (1, 2)])
    lab.run(5)
    assert _row(lab, "radios")["small"] == "not asked yet" and lab.view("ears")["level"] == "good"

    def uneven(modules):
        _hears(modules[0], 24), _hears(modules[1], 33)
    assert _sweeps(lab, 4, uneven)["value"] == "answer"


def test_a_small_radio_is_deaf_after_three_sweeps_and_not_before(tmp_path):
    lab = _lab(tmp_path).run(40)

    def one_deaf(modules):
        _hears(modules[0], 30), _hears(modules[1], 0)
    assert _sweeps(lab, 2, one_deaf)["value"] == "answer"
    row, v = _sweeps(lab, 1, one_deaf), lab.view("ears")
    assert (row["value"], row["level"]) == ("1 deaf", "warn")
    assert v["headline"] == "A small radio hears nothing" and v["level"] == "warn"
    assert v["why"] == "Small radio 2 hears nothing. Check its antenna."
    assert v["say"] == "\u201cNo alarm\u201d means something here."
    assert _sweeps(lab, 1)["value"] == "answer"


def test_a_sweep_while_the_small_radios_work_is_not_theirs_to_answer_for(tmp_path):
    lab = _lab(tmp_path).run(40)
    lab.board.resting = False
    lab.board.command("status")
    lab.run(1)

    def silent(modules):
        for m in modules:
            m.update(ok=False)
    assert _sweeps(lab, 1, silent)["value"] == "in use"
    lab.board.resting = True
    lab.board.command("status")
    assert _sweeps(lab, 1, silent)["value"] == "silent"
    assert lab.view("ears")["headline"] == "The small radios do not answer"


def test_what_a_sweep_showed_of_the_air_is_over_after_an_hour(tmp_path):
    lab = _lab(tmp_path).run(60)
    lab.air.scene("ghost_energy")
    row = _sweeps(lab, 1)
    assert (row["value"], row["level"]) == ("unclear", "note") and "not used now" in row["words"]
    assert lab.view("ears")["level"] == "good"
    lab.run(3700, step=10)
    assert _row(lab, "radios")["value"] == "answer"


def test_a_sweep_that_says_nothing_about_the_radios_blames_nobody():
    for frame in ({"t": "scan_result"}, {"t": "scan_result", "modules": []},
                  {"t": "scan_result", "ok": False, "modules": [{"id": 1}]}):
        assert judge(frame, None, None, None) is None
    radios = Radios()
    for i, (up, seen) in enumerate(((5000, 100), (10000, 600), ("x", None), (5000, 40))):
        radios.beat({"uptime_ms": up, "frames_seen": seen}, 5.0 * i)
        assert radios.frames_s(5.0 * i) == (100 if i in (1, 2) else None)


# --- the check in the engine ------------------------------------------------------------------- #
def _check(lab, heard: float, after=lambda seconds: None) -> dict:
    """One check to its end, with an adapter that hears this share."""
    lab.hold = {"adapter ears"}
    a = lab.ask("ears", "compare")
    assert a.ok and a.words == "Started. It takes about a minute."
    assert lab.view("ears")["compare"]["running"] and lab.view("ears")["state"] == "ok"
    lab.tap = long_tap(lab, heard, after)
    lab.finish("adapter ears")
    lab.hold = set()
    lab.run(1.5)
    return lab.view("ears")


def test_both_ears_are_checked_in_the_same_minute(tmp_path):
    lab = _lab(tmp_path).run(65)
    v = _check(lab, .7)
    c = v["compare"]
    assert [r["key"] for r in c["rows"]] == ["board", "adapter"] and not c["running"]
    assert c["rows"][1]["share"] == pytest.approx(.7, abs=.06) and c["by"] == "test"
    assert c["best"] == v["best"] == "board"
    assert c["words"] == "The big antenna hears your router better here."
    assert v["checks"][0]["rows"] == c["rows"] and v["main"] == "board"
    usb = _row(lab, "adapter")
    assert usb["by"] == "check" and usb["level"] == "note" and usb["networks"] == 2
    assert usb["words"] == "The USB adapter misses some here."
    assert _row(lab, "radios")["value"] == "answer"              # one sweep belongs to it
    assert [c for c in lab.board.commands if c.startswith("scan")] == ["scan 8"]


def test_two_equal_ears_and_a_worse_board(tmp_path):
    lab = _lab(tmp_path).run(65)
    assert "equally well" in _check(lab, .98)["compare"]["words"]
    lab.air.deaf = .4
    v = _check(lab, .98)
    assert v["best"] == "adapter" and len(v["checks"]) == 2


def test_without_the_addition_the_adapter_counts_alone(tmp_path):
    lab = _lab(tmp_path, addition=False).run(65)
    assert lab.view("ears")["headline"] == "Not checked yet"
    v = _check(lab, .97)
    n = v["ears"][1]["of100"]
    assert v["headline"] == f"USB adapter hears well: {n}\u00a0of\u00a0100"
    assert v["main"] == "adapter"
    assert v["say"] == "The USB adapter hears well here." and "needs the radio addition" in v["why"]
    assert [r["key"] for r in v["compare"]["rows"]] == ["adapter"] and not v["compare"]["words"]
    lab.run(3700, step=10)
    v = lab.view("ears")
    assert v["headline"] == f"Last check: {n}\u00a0of\u00a0100" and v["level"] == "none"
    assert v["say"] == "The USB adapter heard well there."
    lab.restart_engine()
    lab.run(60)
    assert lab.view("ears")["checks"] == v["checks"]             # it outlasts a restart


def test_an_adapter_that_went_deaf_is_not_hidden_behind_its_last_good_check(tmp_path):
    lab = _lab(tmp_path, addition=False).run(65)
    _check(lab, .8)
    v = _check(lab, 0)                                           # the Pi is on this Wi-Fi
    assert v["headline"] == "USB adapter hears almost nothing" and v["level"] == "warn"
    assert "Unplug it" in v["compare"]["words"] and v["ears"][1]["of100"] == 0
    assert [r["share"] for c in v["checks"] for r in c["rows"]][0] == 0 and len(v["checks"]) == 2
    lab.restart_engine()
    assert lab.run(65).view("ears")["headline"] == "Last check: 0\u00a0of\u00a0100"


def test_no_call_at_all_says_nothing_about_the_ears_when_the_router_may_be_off(tmp_path):
    lab = _lab(tmp_path, addition=False).run(65)
    lab.reading = Reading(False)
    v = _check(lab, 0)
    assert v["compare"]["words"] == "No ear hears your router. Is it on?" and not v["checks"]
    assert v["headline"] == "Not checked yet"


def test_the_big_antenna_has_no_number_in_a_check_on_another_channel(tmp_path):
    lab = _lab(tmp_path).run(65)
    lab.air.move_channel(11)                             # it keeps its row in the board's list
    lab.home = home(channel=11)
    lab.run(35)
    assert lab.view("ears")["headline"] == "Wrong channel: Wi-Fi 11, board 6"
    c = _check(lab, .8)["compare"]
    assert [r["key"] for r in c["rows"]] == ["adapter"] and c["words"] == ""


def test_a_check_switches_the_addition_on_only_for_its_minute(tmp_path):
    lab, seen = _lab(tmp_path), []
    _guard_off(lab)
    lab.run(65)
    assert not lab.board.on
    v = _check(lab, .8, lambda seconds: seen.append(lab.board.on))
    assert seen[-1] and len(v["compare"]["rows"]) == 2
    lab.run(6)
    assert not lab.board.on and lab.view("ears")["main"] == "adapter"
    assert "Radio guard is switched off" in lab.view("ears")["why"]


def test_a_second_person_joins_the_check_that_runs(tmp_path):
    lab = _lab(tmp_path).run(65)
    answers = []

    def after(seconds):
        if seconds == 20:
            answers.append(lab.ask("ears", "compare"))
            answers.append(lab.watch("ears", .25)[-1])
    v = _check(lab, .8, after)
    assert answers[0].ok and answers[0].words == "Already running, 40 s left."
    assert answers[1]["left"] == 40 and [r["of100"] for r in answers[1]["rows"]][0] is None
    assert len(v["checks"]) == 1 and lab.watch("ears", 1) == []


@pytest.mark.parametrize("how, words", [
    ("scan", "Stopped after 24 s: a scan has begun."),
    ("stop", "Stopped after 23 s. Nothing was kept."),
    ("wanted", "Stopped after 23 s: somebody else needs the USB adapter.")])
def test_a_check_that_is_cut_short_leaves_no_number(tmp_path, monkeypatch, how, words):
    lab = _lab(tmp_path)
    _guard_off(lab)
    lab.run(65)

    def after(seconds):
        if seconds == 23 and how == "scan":
            lab.scan = {"id": "x"}
        elif seconds == 23 and how == "stop":
            assert lab.ask("ears", "stop").words == words
            assert not lab.view("ears")["compare"]["running"]
        elif seconds == 23:
            monkeypatch.setattr(lab.engine, "wanted_back", True)
            monkeypatch.setattr(lab.engine, "_look_around", lambda now, mono: None)
    began = lab.steady
    v = _check(lab, .8, after)
    assert lab.steady - began < 28
    assert v["compare"]["cut"] == words and not v["compare"]["rows"] and not v["checks"]
    assert v["best"] == "" and not v["compare"]["running"]
    if how == "scan":
        assert v["busy"]["short"] == "a scan is running"
        assert not lab.ask("ears", "compare").ok
    if how != "wanted":
        lab.run(6)
        assert not lab.board.on                                  # as it was before
    assert lab.ask("ears", "stop").words == "No check is running."


def test_an_adapter_that_fails_and_one_that_is_not_there(tmp_path):
    lab = _lab(tmp_path).run(65)

    def broken(*_args, **_more):
        raise RuntimeError("dumpcap ended by itself")
    lab.tap = broken
    assert lab.ask("ears", "compare").ok
    lab.run(1)
    assert lab.view("ears")["compare"]["cut"] == \
        "The USB adapter could not listen: dumpcap ended by itself."
    assert "ears" not in lab.engine._needs
    lab.adapter = ""
    lab.ask("ears", "compare")
    lab.run(1)
    assert lab.view("ears")["compare"]["cut"] == "There is no second USB Wi-Fi adapter."
    assert _row(lab, "adapter")["state"] == "unavailable"


def test_a_failure_of_the_part_gives_everything_back(tmp_path, monkeypatch):
    lab = _lab(tmp_path)
    _guard_off(lab)
    lab.run(65)

    def after(seconds):
        if seconds == 10:
            monkeypatch.setattr(EarsPart, "_find_own", lambda self: 1 / 0)
    v = _check(lab, .8, after)
    monkeypatch.undo()
    assert v["state"] == "error" and "ears" not in lab.engine._needs
    lab.run(70)
    assert not lab.board.on and not lab.view("ears")["compare"]["rows"]
    assert lab.view("ears")["compare"]["cut"].startswith("Stopped")


# --- scans and files ---------------------------------------------------------------------------- #
def _saved_run(lab, share: float, at: float) -> None:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))
    run = {"run_id": f"run-{at:.0f}", "workflow": "wireless_survey", "started_at": stamp,
           "finished_at": stamp, "target": "", "findings": [], "assets": [], "stats": {
               "radio": {"ears": {"state": "ok", "headline": "x", "level": "good", "ears": [
                   {"key": "board", "share": .97, "seconds": 90},
                   {"key": "adapter", "share": share, "heard": 125, "wanted": 156,
                    "seconds": 16, "signal": -61, "channel": 6}]}}}}
    folder = lab.config.results_dir
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{run['run_id']}.json").write_text(json.dumps(run))


def test_the_estimate_of_the_newest_scan_is_shown_as_one(tmp_path):
    lab = _lab(tmp_path, addition=False).run(5)
    lab.scan = {"id": "x"}
    lab.run(10)
    _saved_run(lab, .8, lab.time)
    lab.scan = None
    lab.run(10)
    usb = _row(lab, "adapter")
    assert (usb["of100"], usb["about"], usb["level"], usb["by"]) == (80, True, "none", "scan")
    assert "16 s" in usb["words"] and "experiment" in usb["words"]
    assert lab.view("ears")["main"] is None                      # an estimate is no headline
    v = _check(lab, .97)
    assert _row(lab, "adapter")["by"] == "check" and v["main"] == "adapter"
    lab.run(3700, step=10)
    _saved_run(lab, .5, lab.time)
    lab.run(3700, step=10)
    v = lab.view("ears")
    assert _row(lab, "adapter")["by"] == "scan" and v["headline"].startswith("Last check: ")
    assert v["main"] is None and v["say"] == ""


@pytest.mark.parametrize("kept", [
    "", "[]", '{"v": 1}', '{"v": 1, "usual": [{"x": -50}], "checks": []}',
    '{"v": 1, "usual": [{"00:00:5E:00:53:01": "loud"}], "checks": []}',
    '{"v": 1, "usual": [], "checks": [5]}', '{"v": 1, "usual": [], "checks": [{"rows": [1]}]}',
    '{"v": 1, "usual": [], "checks": [{"at": 1, "best": "", "channel": 6, "seconds": 60, "rows": '
    '[]}]}',
    '{"v": 1, "usual": [], "checks": [{"at": 1e17, "best": "", "channel": 6, "seconds": 60, '
    '"rows": [{"key": "adapter", "heard": 1, "wanted": 2, "share": 0.5, "signal": -50, '
    '"networks": 1}]}]}',
    '{"v": 1, "usual": [], "checks": [{"at": 1, "best": "", "channel": 6, "seconds": 60, "rows": '
    '[{"key": "adapter", "heard": 1, "wanted": 2, "share": 7, "signal": 1, "networks": 1}]}]}'])
def test_a_damaged_file_costs_only_what_was_in_it(tmp_path, kept):
    path = tmp_path / "data" / "state" / "radio" / "ears.json"
    path.parent.mkdir(parents=True)
    path.write_text(kept)
    lab = _lab(tmp_path).run(60)
    assert lab.view("ears")["state"] == "ok" and lab.view("ears")["checks"] == []


# --- all day ---------------------------------------------------------------------------------- #
def _shown(lab) -> str:
    return json.dumps({k: v for k, v in lab.view("ears").items() if k != "at"}, allow_nan=False)


def test_a_quiet_hour_moves_the_page_at_most_once_a_minute(tmp_path):
    lab, changes = _lab(tmp_path).run(120), 0
    before = _shown(lab)
    for _ in range(720):
        now = _shown(lab.run(5, step=5))
        changes, before = changes + (now != before), now
    assert changes <= 61


def test_every_word_that_can_be_shown(tmp_path):
    lab, texts = _lab(tmp_path, Jam), set()

    def note(seconds=0.0):
        v = lab.run(seconds).view("ears") if seconds else lab.view("ears")
        assert len(v["headline"]) <= HEADLINE_MAX and v["state"] in STATES
        assert v["level"] in LEVELS and v["level"] != "bad"
        assert v["why"] or v["state"] == "ok"
        json.dumps(v, allow_nan=False)
        texts.update([v["headline"], v["why"], v["say"], v["compare"]["cut"],
                      v["compare"]["words"], *(v["busy"] or {}).values(),
                      *(e[k] for e in v["ears"] for k in ("small", "words", "value"))])
    note(1), note(60)
    lab.air.scene("jam")
    for _ in range(12):
        note(10)
    lab.air.scene("router_off")
    _no_link(lab)
    note(60)
    lab.scan = {"id": "x"}
    note(5)
    lab.scan, lab.board.silent = None, True
    note(60)
    lab.plugged = False
    note(20)
    for words in texts:
        assert not any(bad in words.lower() for bad in ("safe", "all clear", "%", "beacon", "ok ",
                                                        "!")), words


def test_whatever_the_board_says_the_part_lives_on(tmp_path):
    lab, chance = _lab(tmp_path).run(40), random.Random(1)
    odd = [None, True, -1, 0, 1, 1e300, 2 ** 70, "", "x", "\u0000<b>", [], {}, [[]], sim.ROUTER,
           "ff:ff:ff:ff:ff:ff", float("inf")]
    pick = lambda: chance.choice(odd)                                           # noqa: E731
    for i in range(1500):
        aps = [{k: pick() for k in ("b", "ssid", "rssi", "n", "want", "iv", "seq", "tsf", "at")}
               for _ in range(chance.randrange(4))]
        for a in aps:
            a["b"] = chance.choice([sim.ROUTER, a["b"]])
        frame = chance.choice([
            {"t": "guard_beacons", "up": chance.choice([i * 10_000, pick()]), "ch": pick(),
             "aps": chance.choice([aps, pick()]), "more": pick(), "part": pick(), "of": pick()},
            {"t": "heartbeat", "uptime_ms": pick(), "frames_seen": pick(), "channel": 6},
            {"t": "scan_result", "passes": pick(), "modules": chance.choice(
                [pick(), [{"id": pick(), "ok": pick(), "hits": chance.choice(
                    [pick(), [{"ch": pick(), "freq": pick(), "hits": pick()}]])}]])}])
        lab.engine._waiting.append((lab.time, frame))
        lab.run(1, step=1)
        assert "ears" not in lab.engine._failing, frame
        json.dumps(lab.view("ears"), allow_nan=False)


def test_after_a_whole_day_nothing_has_become_slow_or_large(tmp_path):
    lab = _lab(tmp_path).run(60)
    part, up = lab.engine.parts["ears"], 10 ** 6

    def line(i: int, strangers: int) -> protocol.Beacons:
        return protocol.Beacons(tuple(protocol.Beacon(
            f"00:00:5E:00:{i % 250:02X}:{n:02X}" if n else sim.ROUTER, rssi=-60, heard=90)
            for n in range(1 + strangers)), 6, up + 10_000 * i)
    for i in range(8700):                      # a little more than a day, then ten minutes in
        lab.steady += 10                       # which somebody invents new addresses all the time
        part._count(line(i, 15 if i >= 8640 else 0), lab.steady)
    assert len(part.ear._rows) == 1 and len(part.ear._rows[sim.ROUTER]) == 8640
    line = line(8700, 0)
    for name, turn in (("view", lambda: part.view(lab.time)), ("tick", lambda: part.tick(lab.time)),
                       ("frame", lambda: part._count(line, lab.steady))):
        took = []
        for _ in range(60):
            began = time.thread_time()
            turn()
            took.append(time.thread_time() - began)
        assert statistics.median(took) < .002, name
