# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What Ear check says must not be more than the ears can know."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core.radio import ears_view, hearing, protocol
from core.radio.ears_math import Ear
from core.radio.ears_usual import GIVE_UP, Usual, Weaker
from core.radio.known import Home, Link, Point
from core.radio.link import Reading
from core.radio.part_ears import EarsPart
from display import preview_radio_ears as pictures
from tests.radio import simboard as sim
from tests.radio.helpers import Lab
from tests.radio.test_ears_live import _check
from tests.radio.test_ears_scan import _reported, _rf, _run, _scan, at_home  # noqa: F401


def test_a_run_in_which_no_step_read_the_alarms_does_not_say_there_were_none(
        tmp_path, monkeypatch, at_home):  # noqa: F811
    ctx = _scan(monkeypatch, tmp_path, .97)
    del ctx.store.run.stats["rf"]                          # workflow kismet_monitor
    _run(ctx)
    assert "No Wi-Fi attack was heard" not in _reported(ctx)[0]["lead"]


def test_alarms_of_five_minutes_do_not_speak_for_forty_two(
        tmp_path, monkeypatch, at_home):  # noqa: F811
    ctx = _scan(monkeypatch, tmp_path, .97, seconds=2520)
    ctx.store.annotate("rf", {**_rf(2520), "heard_seconds": 300})
    _run(ctx)
    assert "No Wi-Fi attack was heard on channel 6 in 42 minutes" not in _reported(ctx)[0]["lead"]


def test_todays_board_listens_all_day_and_is_not_said_to_listen_too_short(tmp_path):
    lab = Lab(tmp_path, EarsPart).run(65)
    may, words = hearing.said(lab.view("ears"))
    assert may is None and "No ear listened long enough" not in words
    assert hearing.shown(lab.view("ears")) is None           # every page keeps today's words


def test_a_router_that_starts_three_times_is_not_two_senders(tmp_path):
    lab = Lab(tmp_path, EarsPart, addition=True).run(100)
    lab.home, lab.reading = replace(lab.home, link=None), Reading(False)
    for _ in range(3):
        lab.air.scene("router_off")
        lab.run(35)
        lab.air.scene("router_back", lab.board.now)
        lab.run(35)
    assert lab.view("ears")["headline"] != "Two senders use one address"


def test_bad_hearing_without_the_time_of_the_last_call_is_not_two_senders():
    ear = Ear()
    for i in range(1, 31):                                 # 5 of 98 calls, the last one early
        ear.feed(protocol.parse({"t": "guard_beacons", "up": 10_000 * i, "ch": 6, "aps": [
            {"b": sim.ROUTER, "iv": 100, "rssi": -90, "n": 5,
             "tsf": str(10_000_000 * i - (7_000_000 if i % 2 else 1_000_000))}]}),
            [sim.ROUTER], 10.0 * i)
    assert not ear.two_senders(sim.ROUTER, 300.0)


def test_not_heard_is_not_called_gone(tmp_path):
    lab = Lab(tmp_path, EarsPart, addition=True).run(100)
    lab.home, lab.reading = replace(lab.home, link=None), Reading(False)     # on a cable
    lab.air.scene("move_channel", 11)                      # on all the time, only elsewhere
    lab.run(60)
    v = lab.view("ears")
    assert v["headline"].startswith("Router not heard since ")
    assert "off, on another channel or too far away" in v["why"]


def test_a_plug_that_stays_loose_is_still_named_the_next_day():
    usual, points = Usual(), (sim.ROUTER, sim.NEIGHBOUR, sim.FAR_NEIGHBOUR)

    def ten_minutes(dbm):
        for _ in range(60):
            usual.hear([protocol.Beacon(b, "", dbm - 8 * i, 97) for i, b in enumerate(points)])
        return usual.close(sim.ROUTER)
    for _ in range(144):
        ten_minutes(-53)
    assert all([ten_minutes(-73) for _ in range(GIVE_UP)])
    assert ten_minutes(-73) is None and len(usual.slots) == 1      # after a week it lives here


def test_the_panel_does_not_show_97_green_when_the_antenna_is_deaf_since():
    v = pictures.view(.04, advice=pictures.PLUG, check=pictures.result(.97, .81, "board"))
    from display.preview import CLOCK, MODEL
    from display.radio_ears import EarsPanel
    first = EarsPanel().blocks(v, replace(MODEL, radio=pictures.radio("well")), CLOCK)[0]
    assert first.name != "result"
    v = pictures.view(case=pictures.views.not_heard("14:02"),
                      check=pictures.result(.97, .81, "board"))
    assert EarsPanel().blocks(v, replace(MODEL, radio=pictures.radio("well")), CLOCK)[0].name \
        != "result"


def test_the_access_point_of_the_connection_is_not_called_not_heard(tmp_path):
    old = "00:00:5E:00:53:E1"                              # of an earlier run, not there any more
    lab = Lab(tmp_path, EarsPart, addition=True)
    lab.air.scene("move_channel", 11)
    lab.home = lab.engine.home = Home(
        {sim.ROUTER: Point(sim.ROUTER, sim.OWN_NAME, 11, "linked"),
         old: Point(old, "", 6, "router")},
        frozenset({sim.OWN_NAME}), ("192.0.2.1", sim.ROUTER), frozenset({sim.PI}),
        Link("wlan9", sim.ROUTER, sim.OWN_NAME, 11, 2462, -53, True), True)
    lab.run(120)
    assert lab.view("ears")["headline"] == "Wrong channel: Wi-Fi 11, board 6"


def test_a_check_does_not_speak_for_another_place(tmp_path):
    lab = Lab(tmp_path, EarsPart).run(65)
    _check(lab, .97)
    assert " here." in lab.view("ears")["say"]
    lab.walk((600, -38))                                   # so far that the Pi loses its Wi-Fi
    assert " here." not in lab.view("ears")["say"]


def test_a_check_does_not_speak_for_the_place_after_a_restart(tmp_path):
    lab = Lab(tmp_path, EarsPart).run(65)
    _check(lab, .97)
    lab.restart_engine()
    v = lab.run(60).view("ears")
    assert v["headline"].startswith("Last check: ") and v["level"] == "none"


def test_weaker_than_usual_with_misses_still_says_what_to_do():
    assert ears_view.of_board(.6, Weaker(True, -78, -53), "").why


def test_two_places_do_not_say_different_things_about_the_same_hearing(tmp_path):
    lab = Lab(tmp_path, EarsPart, addition=True).run(400)
    lab.engine.parts["ears"].weaker = Weaker(True, -78, -53)
    lab.run(2)
    v = lab.view("ears")
    assert "means less now" in v["say"]
    assert hearing.said(v)[0] is not True


def test_a_small_radio_that_never_hears_anything_is_named_in_the_report(
        tmp_path, monkeypatch, at_home):  # noqa: F811
    from tests.radio.test_ears_live import _sweep
    sweeps = []
    for _ in range(4):
        f = _sweep()
        f["modules"][0]["hits"] = [{"ch": c, "freq": 2400 + c, "hits": 2} for c in range(1, 34)]
        f["modules"][1]["hits"] = []
        sweeps.append(f)
    ctx = _scan(monkeypatch, tmp_path, .97)
    ctx.store.set("rf.sweeps", sweeps)
    _run(ctx)
    assert "hears nothing" in str(_reported(ctx)[0])


def test_an_unplugged_board_and_a_scan_without_the_antenna_say_so(tmp_path):
    lab = Lab(tmp_path, EarsPart, addition=True).run(65)
    lab.plugged = False
    may, words = hearing.said(lab.run(20).view("ears"))
    assert may is False and "not listening now" in words
    may, words = hearing.said({"alarms_s": 0, "ears": [{"key": "adapter", "seconds": 7}]})
    assert may is False and "did not listen" in words


@pytest.mark.parametrize("share, seconds, colour", [
    (.97, 2400, "well"), (.6, 2400, "well"), (.3, 2400, "bad"), (None, 2400, "open"),
    (None, 60, "open"), (.97, 60, "open"), (.3, 30, "open")])
def test_only_measured_bad_hearing_is_amber(share, seconds, colour):
    row = {"key": "board", "share": share, "seconds": seconds}
    assert hearing.shown({"since": 0, "until": 2400, "ears": [row]})[0] == colour
    assert hearing.shown({"ears": []}) is None and hearing.shown(None) is None


def test_the_second_own_access_point_is_somebody_who_is_heard(tmp_path):
    lab = Lab(tmp_path, EarsPart, addition=True)
    lab.home = lab.engine.home = replace(lab.home, points={
        **lab.home.points, sim.NEIGHBOUR: Point(sim.NEIGHBOUR, "", 6, "router")})
    lab.run(100)
    lab.home, lab.reading = replace(lab.home, link=None), Reading(False)
    lab.engine.home = lab.home
    lab.air.scene("router_off")
    lab.run(60)
    assert lab.view("ears")["headline"].startswith("Router not heard since ")


def test_four_deaf_minutes_of_a_long_scan_are_named(tmp_path):
    lab = Lab(tmp_path, EarsPart, addition=True).run(20 * 60, step=10)
    lab.air.deaf = 1.0
    lab.run(250, step=10)
    lab.air.deaf = 0.0
    lab.run(18 * 60, step=10)
    answer = lab.ask("ears", "window", since=lab.time - 2500, until=lab.time)
    worst = answer.data["rows"][0]["worst"]
    assert worst["share"] < .1 and 200 <= worst["to"] - worst["from"] <= 260


def test_hotspots_that_pass_by_are_not_written_down():
    usual = Usual()
    usual.hear([protocol.Beacon(b, "", -60, 97) for b in (sim.ROUTER, "02:00:00:00:00:01")] * 10)
    usual.close(sim.ROUTER)
    assert list(usual.slots) == [{sim.ROUTER: -60}]


def test_a_scan_with_a_weaker_antenna_is_not_green(tmp_path, monkeypatch, at_home):  # noqa: F811
    ctx = _scan(monkeypatch, tmp_path, .97, weaker=ears_view.weaker(Weaker(True, -78, -53)))
    got = _run(ctx)
    assert (got["headline"], got["level"]) == ("Weaker than usual", "note")
    lead = _reported(ctx)[0]["lead"]
    assert "check the antenna's plug" in lead and "means something" not in lead
