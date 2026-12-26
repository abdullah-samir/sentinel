# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The movement radar while it runs: when it may be switched on, what it says, and that every
way out ends the pings and the measuring. The board and the air are simulated, so nothing here
tells how well it notices a person in a real room."""
import json
import logging
import time
from dataclasses import replace

import pytest

from core.radio import files, history, protocol, settings
from core.radio import motion_math as maths
from core.radio import part_motion as motion
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab, home, sim

OTHER = "00:00:5E:00:53:77"                # an access point that is not the router
MEASURE, REST = f"guard motion on {sim.ROUTER}", "guard motion off"
FITS = "Nothing else is in the way, as far as the box can tell without it."
OWN = {"now", "can", "ended", "to", "hour", "place", "pinging", "fitted"}


def lab_(root, addition: bool = True, dropped: int = 0) -> Lab:
    lab = Lab(root, MotionPart, addition=addition)
    lab.board._listen = lambda passed: None    # the radar needs no frames counted: saves time
    if dropped:
        lab.board.dropped = dropped            # known from its heartbeat before all else
        lab.board._due["status"] += 5
    return lab.run(8)


def on(lab: Lab, seconds: float = 0) -> Lab:
    assert lab.ask("motion", "on").ok
    return lab.run(seconds)


@pytest.fixture
def lab(tmp_path) -> Lab:
    return lab_(tmp_path)


@pytest.fixture
def fitted(lab) -> Lab:
    """It has been on for a while, knows the place and sees no movement."""
    on(lab, 85)
    assert now(lab) == "still" and view(lab)["fitted"]
    return lab


def view(lab: Lab) -> dict:
    return lab.view("motion")


def now(lab: Lab) -> str:
    return view(lab)["now"]


def pulse(lab: Lab) -> dict:
    return lab.watch("motion", .25)[-1]


def facts(lab: Lab, **home_) -> Lab:
    """The own network is read again and looks like this."""
    lab.home = replace(lab.home, **home_)
    lab.engine._due["facts"] = 0
    return lab.run(1.5)


def link(lab: Lab, **more) -> Lab:
    return facts(lab, link=replace(lab.home.link, **more))


def pings(lab: Lab) -> str:
    return lab.engine.pinger.target("motion")


def asked(lab: Lab) -> list:
    """What the board was told about waves."""
    return [c for c in lab.board.commands if "motion" in c]


def is_off(lab: Lab, reason: str) -> bool:
    """Off for this reason, and nothing goes on behind it."""
    headline, why = motion.ENDED[reason]
    v = view(lab)
    assert (v["now"], v["headline"], v["why"]) == ("off", headline, why.format(to=v["to"]))
    assert v["can"] and v["ended"] == (reason != "off") and v["hour"] == []
    assert not pings(lab) and not v["pinging"] and "motion" not in lab.engine._needs
    lab.run(3)
    assert not lab.board.motion
    return True


# --------------------------------------------------------------------------- #
# the ordinary way
# --------------------------------------------------------------------------- #
def test_from_the_press_to_yes_and_no(lab):
    v = view(lab)
    assert (v["now"], v["state"], v["can"], v["ended"]) == ("off", "off", True, False)
    assert lab.watch("motion", 1) == [] and not pings(lab)

    answer = lab.ask("motion", "on")
    assert answer.ok and answer.words == "Switched on. The first answer comes in a few seconds."
    p = pulse(lab)
    assert (p["now"], p["lasts"], p["moved"], p["much"]) == ("begins", 0, None, False)
    v = view(lab)
    assert (v["state"], v["headline"], v["can"], v["fitted"]) == (
        "waiting", "Listening", False, False)
    assert v["hour"] == [None] * 60 and pings(lab) == "192.0.2.1" and lab.board.motion

    lab.run(4.5)                                              # nobody had to step away
    assert now(lab) == "still" and view(lab)["headline"] == "Quiet now"
    assert view(lab)["level"] == "none" and pulse(lab)["moved"] is None
    lab.air.scene("movement")
    lab.run(3)
    v, p = view(lab), pulse(lab)
    assert (v["now"], v["state"], v["level"], v["headline"]) == (
        "moving", "ok", "note", "Movement now")
    assert p["much"] and p["moved"] <= 1 and p["series"][-2] > .4         # above the dashed line
    lab.air.scene("still")
    lab.run(3)
    assert now(lab) == "moving"                               # it does not flicker
    lab.run(5)
    p = pulse(lab)
    assert now(lab) == "still" and p["lasts"] <= 5 and 5 <= p["moved"] <= 9 and not p["much"]
    assert not view(lab)["fitted"]
    lab.run(60)
    assert view(lab)["fitted"] and 65 <= pulse(lab)["moved"] <= 69


@pytest.mark.parametrize("scene, answer", [("movement", "moving"), ("still", "still")])
def test_the_first_answer_comes_within_five_seconds(tmp_path, scene, answer):
    for late in (0, .25, .5, .75):                            # wherever in a second it was pressed
        lab = lab_(tmp_path / f"{late}")
        lab.run(late)
        lab.air.scene(scene)
        assert now(on(lab, 5)) == answer


def test_a_little_movement_is_not_much(fitted):
    part, limit = fitted.engine.parts["motion"], fitted.engine.parts["motion"].run.fit.limit
    fitted.air.pings = -motion.RATE                           # the lines come from here instead
    for score, much in ((limit * 1.3, False), (limit * 3, True)):
        for _ in range(12):
            fitted.engine.feed({"t": "guard_motion", "b": sim.ROUTER, "n": 5, "score": int(score),
                                "rssi": -53})
            fitted.run(.25)
        assert part.pulse(fitted.time)["now"] == "moving"
        assert part.pulse(fitted.time)["much"] is much


def test_on_again_begins_anew_with_a_new_curve(fitted):
    fitted.run(130)
    before = fitted.engine.parts["motion"].run
    assert any(m is not None for m in view(fitted)["hour"])
    assert on(fitted) and now(fitted) == "begins" and not view(fitted)["fitted"]
    assert view(fitted)["hour"] == [None] * 60
    fitted.run(5)
    assert fitted.engine.parts["motion"].run.began > before.began and now(fitted) == "still"
    assert asked(fitted) == [MEASURE] and pings(fitted)       # both simply went on


def test_off_is_off_from_the_first_second_on(lab):
    on(lab, 2)
    assert lab.ask("motion", "off").words == "Switched off. The curve is deleted."
    assert is_off(lab, "off")
    assert lab.ask("motion", "off").ok                        # once more does no harm
    assert not lab.ask("motion", "learn").ok and not lab.ask("motion", "ON").ok


# --------------------------------------------------------------------------- #
# every way out
# --------------------------------------------------------------------------- #
def test_a_board_that_crashes_is_never_asked_again_by_itself(lab):
    on(lab, 60)
    lab.board.restart()
    lab.run(600, step=1)
    assert asked(lab).count(MEASURE) == 1 and not lab.engine.board.fault
    assert is_off(lab, "restarted")
    on(lab, 60)
    lab.board.restart()
    lab.run(40)
    assert view(lab)["headline"] == "Not today" and not view(lab)["can"]
    assert not lab.ask("motion", "on").ok and asked(lab).count(MEASURE) == 2
    lab.steady += motion.REST_S
    lab.run(5)
    assert view(lab)["can"] and lab.ask("motion", "on").ok


def test_two_crashes_rest_from_the_second_on_and_only_when_they_are_close(tmp_path):
    for name, between, headline in (("close", motion.REST_S - 400, "Not today"),
                                    ("far", motion.REST_S + 400, "Switched off")):
        lab = lab_(tmp_path / name)
        for pause in (between, 3600):
            on(lab, 30)
            lab.board.restart()
            lab.run(40)
            lab.steady += pause
            lab.run(6)
        assert view(lab)["headline"] == headline


def test_a_board_that_was_only_silent_is_not_said_to_have_restarted(fitted):
    fitted.board.silent = True
    fitted.run(20)
    fitted.board.silent = False
    fitted.run(40)
    assert fitted.engine.board.restarts == 0
    assert "was silent or restarted" in view(fitted)["why"]


def test_it_can_be_switched_on_before_the_first_heartbeat(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(2)     # its status has come by then
    lab.board.dropped = 400                                   # lost long before the radar
    assert lab.engine.board.dropped is None and lab.ask("motion", "on").ok
    lab.run(10)
    assert lab.engine.board.dropped == 400 and now(lab) == "still"


def test_what_was_not_measured_is_never_called_calm(fitted):
    fitted.air.scene("movement")
    fitted.run(5)
    assert now(fitted) == "moving"
    fitted.air.pings = 0                                     # the router answers no more
    seen = []
    for _ in range(100):
        fitted.run(1)
        seen.append(now(fitted))
    assert seen[:2] == ["moving", "moving"] and set(seen[4:]) == {"unsure"}
    v = view(fitted)
    assert v["state"] == "waiting" and v["why"] == \
        "Too little was heard, or it is not clear yet. It goes on by itself."
    assert pulse(fitted)["series"][-60:] == [None] * 60
    fitted.run(25)
    assert is_off(fitted, "lost")


def test_a_board_that_falls_silent_is_not_called_calm_either(fitted):
    fitted.board.silent = True
    seen = [now(fitted.run(1)) for _ in range(20)]
    assert seen[5] == "unsure" and seen[-1] == "off" and "moving" not in seen
    assert view(fitted)["headline"] == "The board is silent" and not pings(fitted)


def test_it_gives_up_when_the_board_cannot_read_the_answers(lab):
    lab.air.pings = -motion.RATE                              # so that no sample ever comes
    on(lab, 9)
    assert now(lab) == "begins"
    lab.run(19)
    assert now(lab) == "unsure"                               # and never "Quiet now"
    lab.run(3)
    assert is_off(lab, "unread")
    lab.run(600, step=1)
    assert not pings(lab) and asked(lab) == [MEASURE, REST]


def test_lines_of_another_access_point_are_no_samples(lab):
    lab.air.pings = -motion.RATE
    on(lab)
    for _ in range(4 * 31):
        lab.engine.feed({"t": "guard_motion", "b": OTHER, "n": 5, "score": 900, "rssi": -50})
        lab.run(.25)
    assert is_off(lab, "unread")


def test_another_access_point_or_channel_ends_it(tmp_path):
    for i, change in enumerate(({"bssid": OTHER}, {"channel": 11}, {"channel": None})):
        lab = on(lab_(tmp_path / str(i)), 90)
        link(lab, **change)
        assert view(lab)["ended"] and not pings(lab) and asked(lab)[-1] == REST
        facts(lab, link=home().link)
        assert is_off(lab, "moved")
    lab = on(lab_(tmp_path / "board"), 90)
    lab.board.channel = 1
    lab.run(6)
    assert view(lab)["headline"] == "Wrong channel" and lab.engine.parts["motion"].run is None


def test_it_ends_after_two_hours_whether_anybody_looks_or_not(tmp_path):
    for looks in (False, True):
        lab = on(lab_(tmp_path / str(looks)), 90)
        assert now(lab) == "still"
        lab.steady += motion.RUN_S - 90
        (lab.watch("motion", 1) if looks else lab.run(1))
        assert is_off(lab, "ended")


def test_a_box_that_is_carried_ends_it(tmp_path):
    lab = on(lab_(tmp_path / "walk"), 90)
    lab.walk((25, -12))
    assert is_off(lab, "moved")
    for i, others in enumerate(({"find": {"active": True}}, {"reach": {"running": {"id": 1}}})):
        lab = on(lab_(tmp_path / str(i)), 90)
        lab.engine.views.update(others)
        lab.run(1)
        assert view(lab)["headline"] == "Box is carried" and not pings(lab)
        assert lab.ask("motion", "on").words == view(lab)["why"]
        for key in others:
            del lab.engine.views[key]
        lab.run(1)
        assert is_off(lab, "moved")


def test_a_few_decibels_or_a_short_step_into_the_way_change_nothing(fitted):
    fitted.walk((25, -6), (15, -14), (10, 0), (15, -14), (5, 0))
    assert fitted.engine.parts["motion"].run is not None


def test_a_board_that_loses_frames_gets_rid_of_the_radar_first(tmp_path):
    lab = on(lab_(tmp_path / "loses"))
    for _ in range(7):
        lab.board.dropped += 2
        lab.run(5)
    assert is_off(lab, "overload") and not lab.engine.board.fault
    lab = on(lab_(tmp_path / "old", dropped=400), 90)         # lost long before the radar
    assert now(lab) == "still"


def test_frames_that_the_addition_skips_in_a_bunch_are_no_reason_to_stop(fitted):
    """The real board on 26 December 2026: 734 of 648,963 frames, and nobody missed them."""
    for _ in range(6):
        fitted.board.seen += 11_774
        fitted.board.skipped += 40                           # ten times as many as there
        fitted.run(30)
        assert now(fitted) == "still"


def test_an_addition_that_misses_every_fifth_frame_for_a_minute_gets_rid_of_the_radar(fitted):
    def half_a_minute(seen, skipped):
        fitted.board.seen += seen
        fitted.board.skipped += skipped
        fitted.run(30)
    fitted.run(30)
    half_a_minute(4000, 1500)                                 # once: a big download next door
    half_a_minute(4000, 10)
    assert now(fitted) == "still"
    half_a_minute(4000, 1500)
    half_a_minute(4000, 1500)
    fitted.run(1)
    assert is_off(fitted, "overload")


def test_a_pulled_cable_ends_the_pings_at_once(fitted):
    fitted.plugged = False
    fitted.run(1)
    v = view(fitted)
    assert (v["now"], v["headline"], v["can"]) == ("off", "No sensor board", False)
    assert not pings(fitted)
    fitted.plugged = True
    fitted.run(40)
    assert is_off(fitted, "restarted")


def test_a_lost_connection_or_a_network_cable_stops_the_pings(fitted):
    wifi = fitted.home.link
    facts(fitted, link=None)
    fitted.run(5)
    assert not pings(fitted) and now(fitted) == "unsure"
    facts(fitted, link=wifi)                                 # back soon enough: it goes on
    fitted.run(16)
    assert pings(fitted) and now(fitted) == "still"
    facts(fitted, link=None)
    fitted.run(121)
    assert view(fitted)["headline"] == "No Wi-Fi"
    facts(fitted, link=wifi)
    assert is_off(fitted, "unasked")                         # the place was not too far away
    on(fitted, 90)
    link(fitted, uplink=False)
    assert not pings(fitted)
    fitted.run(130)
    assert view(fitted)["headline"] == "On a cable" and view(fitted)["now"] == "off"


def test_who_walks_about_from_the_first_second_on_never_becomes_calm(lab):
    lab.air.scene("movement")
    on(lab, 5)
    assert {now(lab.run(1)) for _ in range(900)} == {"moving"}
    assert not view(lab)["fitted"] and lab.engine.parts["motion"].run.fit.limit <= maths.HIGH
    lab.air.scene("still")
    lab.run(7)
    assert now(lab) == "still"


def test_too_few_answers_are_no_answer(lab):
    on(lab, 40)
    lab.air.pings = 5                                         # of 20 pings a second
    lab.run(5)
    assert now(lab) == "unsure"
    lab.run(motion.LOST_S)
    assert is_off(lab, "lost")


def test_an_error_ends_the_pings_and_gives_the_addition_back(fitted, monkeypatch):
    def broken(*_a):
        raise ValueError("on purpose")
    monkeypatch.setattr(MotionPart, "_second", broken)
    fitted.run(2)
    assert view(fitted)["state"] == "error" and not pings(fitted)
    assert "motion" not in fitted.engine._needs and asked(fitted)[-1] == REST
    fitted.run(61)
    assert is_off(fitted, "broken")


# --------------------------------------------------------------------------- #
# scans
# --------------------------------------------------------------------------- #
def test_it_makes_room_for_a_scan_and_goes_on_after_it(fitted):
    fitted.run(60)
    fit = fitted.engine.parts["motion"].run.fit
    fitted.scan = {"id": 1}
    fitted.run(1)
    v = view(fitted)
    assert (v["now"], v["state"], v["headline"]) == ("paused", "waiting", "Paused by a scan")
    assert not pings(fitted) and not v["pinging"] and not fitted.board.motion
    answer = fitted.ask("motion", "on")
    assert not answer.ok and answer.words == motion.SCAN and now(fitted) == "paused"
    fitted.run(240, step=1)
    assert now(fitted) == "paused"
    assert view(fitted)["hour"][-3:] == [None] * 3           # a hole, not "no movement"
    fitted.scan = None
    fitted.run(3)
    assert pings(fitted) and fitted.board.motion and now(fitted) in ("begins", "still")
    fitted.run(5)
    assert now(fitted) == "still" and fitted.engine.parts["motion"].run.fit is fit


def test_the_hour_counts_the_movement_and_not_the_wait_for_the_answer(fitted):
    run = fitted.engine.parts["motion"].run
    part, high = fitted.engine.parts["motion"], maths.HIGH + 20
    run.hour = maths.Hour()
    for at, value in enumerate([5] * 54 + [high] * 4 + [5] * 62):   # the first is enough
        part._second(run, at, value, None)
    assert run.hour.minutes() == [pytest.approx(4 / 60), 0]
    for at, value in enumerate([5, None] * 30):
        part._second(run, at, value, None)
    assert run.hour.minutes()[-1] is None                     # too little was measured


def test_a_scan_in_the_first_seconds_is_a_pause_like_every_other(lab):
    on(lab, 1)
    lab.scan = {"id": 1}
    lab.run(200, step=1)
    assert now(lab) == "paused" and not pings(lab)
    lab.scan = None
    lab.run(6)
    assert now(lab) == "still"


# --------------------------------------------------------------------------- #
# what may be in the way
# --------------------------------------------------------------------------- #
def cannot(lab: Lab, headline: str, why: str, state: str) -> None:
    """It says so, refuses with the same words, and neither sends nor pings anything."""
    v = view(lab)
    assert (v["headline"], v["why"], v["state"]) == (headline, why, state)
    assert (v["now"], v["can"], v["ended"], v["hour"]) == ("off", False, True, [])
    answer = lab.ask("motion", "on")
    assert not answer.ok and answer.words == why
    lab.run(3)
    assert not asked(lab) and not pings(lab) and lab.engine.parts["motion"].run is None


def no_wave_data(lab):
    lab.board.csi = False
    lab.run(30)


def outside(lab):
    lab.engine._allowed = ["198.51.100.0/24"]
    lab.run(1)


@pytest.mark.parametrize("change, state, headline, why", [
    (no_wave_data, "unavailable", "No wave data",
     "The radar needs a radio addition that can measure waves."),
    (lambda lab: facts(lab, link=None), "unavailable", "No Wi-Fi",
     "The box is not on your Wi-Fi. Connect it first."),
    (lambda lab: link(lab, uplink=False), "unavailable", "On a cable",
     "The box reaches your router by cable. The radar needs Wi-Fi between the two."),
    (lambda lab: link(lab, channel=None), "unavailable", "Wi-Fi on 5 GHz",
     "The sensor board hears only 2.4 GHz. Connect the box to your Wi-Fi on 2.4 GHz."),
    (lambda lab: link(lab, channel=11), "unavailable", "Wrong channel",
     "Your Wi-Fi is on channel 11, the sensor board on 6. Set the router to channel 6."),
    (lambda lab: (setattr(lab, "scan", {"id": 1}), lab.run(1)), "waiting", "Switched off",
     "A scan is running. Try it again when it has ended."),
    (lambda lab: (lab.forget_device(sim.ROUTER), facts(lab)), "waiting", "Scan first",
     "The box pings only devices that a scan has found. Run a quick scan first."),
    (outside, "unavailable", "Out of scope",
     "Your router is outside the lab scope, so the box may not ping it."),
])
def test_it_says_what_is_in_the_way_and_does_nothing(lab, change, state, headline, why):
    change(lab)
    assert view(lab)["level"] == "none"                       # nobody uses it: no amber row
    cannot(lab, headline, why, state)


def test_the_router_of_another_place_is_not_pinged(lab):
    """It has the same address as the one at home, but no scan has found it."""
    lab.known = replace(lab.known, devices=tuple(replace(d, here=False)
                                                 for d in lab.known.devices))
    facts(link(lab, bssid=OTHER), router=("192.0.2.1", OTHER))
    cannot(lab, "Scan first", "The box pings only devices that a scan has found. Run a quick "
           "scan first.", "waiting")


def test_it_waits_until_the_network_and_the_address_book_are_read(tmp_path):
    for what in ("home", "known"):
        lab = lab_(tmp_path / what)
        setattr(lab, what, replace(getattr(lab, what), ready=False))
        facts(lab)
        cannot(lab, "Waiting", "The box has just started. Try it again in a minute.", "waiting")


def test_todays_firmware_gets_no_command_and_the_place_is_checked(tmp_path):
    lab = lab_(tmp_path, addition=False)
    assert view(lab)["state"] == "waiting" and not lab.ask("motion", "on").ok
    lab.run(60)
    v = view(lab)
    cannot(lab, "Addition not installed", "Needs the radio addition on the board.",
           "not_installed")
    assert v["place"] == FITS
    link(lab, channel=11)
    assert view(lab)["place"] == "Also in the way: Your Wi-Fi is on channel 11, the sensor " \
                                 "board on 6. Set the router to channel 6."
    link(lab, channel=6)
    lab.scan = {"id": 1}                                      # says nothing about the place
    lab.run(1)
    assert view(lab)["place"] == FITS
    lab.home = replace(lab.home, ready=False)
    facts(lab)
    assert view(lab)["place"] == ""                           # nothing read yet, nothing said
    assert lab.board.commands == [] and lab.watch("motion", 1) == []


@pytest.mark.parametrize("change", [
    lambda lab: setattr(lab, "plugged", False),
    lambda lab: setattr(lab.board, "silent", True),
    lambda lab: setattr(lab.engine.board, "fault", "The board restarts, so it stays off."),
    lambda lab: lab.engine.feed({"t": "guard_status", "v": 2, "on": True}),
])
def test_a_missing_board_or_addition_is_told_in_the_words_of_the_base(lab, change):
    change(lab)
    lab.run(18)
    said = lab.engine.parts["motion"].missing(addition=True)
    assert view(lab)["level"] == said["level"]
    cannot(lab, said["headline"], said["why"], said["state"])


def test_a_program_on_trial_is_left_alone(lab):
    lab.engine.feed({"t": "guard_status", "v": 1, "on": True, "csi": True, "trial": True})
    lab.run(.25)
    assert not lab.ask("motion", "on").ok and view(lab)["headline"] == "Waiting"
    assert not asked(lab)


def test_other_access_points_than_the_router_are_named_so(lab):
    assert view(lab)["to"] == "your router"
    link(lab, bssid=OTHER)
    assert view(lab)["to"] == "your access point"
    lab.air.radios[OTHER] = replace(lab.air.radios[sim.ROUTER], mac=OTHER)
    on(lab, 90)
    lab.air.pings = 0
    lab.run(5)
    facts(lab, link=None)                                     # still the one that was measured
    assert view(lab)["to"] == "your access point"


# --------------------------------------------------------------------------- #
# the board is told once, and what was borrowed is given back
# --------------------------------------------------------------------------- #
def test_a_board_that_still_measures_after_a_restart_is_told_once(fitted):
    fitted.restart_engine()
    fitted.run(3)
    assert now(fitted) == "off" and not view(fitted)["ended"]
    fitted.board.on, fitted.board.motion = True, sim.ROUTER     # its "off" was lost
    before = len(asked(fitted))
    really = fitted.board.command

    def deaf(line):
        if "motion" in line:
            fitted.board.commands.append(line)
            fitted.board._status()
        else:
            really(line)
    fitted.board.command = deaf
    fitted.run(300, step=1)
    assert asked(fitted)[before:] == [REST] and not pings(fitted)


def test_measuring_comes_back_when_the_addition_was_off_for_a_moment(fitted):
    for _ in range(2):
        fitted.board.on, fitted.board.motion = False, ""
        fitted.board._status()
        fitted.run(60)
        assert fitted.board.on and fitted.board.motion and now(fitted) == "still"
        assert fitted.engine.parts["motion"].run.fit.known


def test_the_addition_is_only_on_for_the_radar_when_nobody_else_wants_it(lab):
    settings.save(lab.config, guard=False)
    lab.run(5)
    assert not lab.board.on
    on(lab, 90)
    assert lab.board.on and now(lab) == "still"
    lab.ask("motion", "off")
    lab.run(5)
    assert not lab.board.on and not lab.board.motion


def test_pinging_is_told_exactly_while_pings_run(lab):
    def agree() -> bool:
        lab.run(1)
        return view(lab)["pinging"] is bool(pings(lab))
    assert agree() and not view(lab)["pinging"]
    on(lab)
    assert agree() and view(lab)["pinging"]
    lab.run(85)
    lab.scan = {"id": 1}
    assert agree() and not view(lab)["pinging"]
    lab.scan = None
    lab.run(5)
    assert agree() and view(lab)["pinging"]
    lab.ask("motion", "off")
    assert agree() and not view(lab)["pinging"]


def no_more_pings(lab) -> list:
    """The base has stopped them and refuses new ones, as after too many without an answer."""
    tries = []
    lab.engine.pinger.end("motion")
    lab.engine.ping = lambda key, ip, rate: (tries.append(ip), (False, "no"))[1]
    return tries


def test_it_does_not_begin_when_the_router_cannot_be_pinged(lab):
    no_more_pings(lab)
    answer = lab.ask("motion", "on")
    assert not answer.ok and answer.words == \
        "Too few pings to your router were answered. Try it again later."
    lab.run(3)
    assert now(lab) == "off" and not asked(lab) and "motion" not in lab.engine._needs


def test_pings_that_ended_are_not_blamed_on_the_board_or_the_place(tmp_path):
    lab = lab_(tmp_path / "at-once")
    lab.air.pings = -motion.RATE
    tries = no_more_pings(on(lab))
    lab.run(29)
    assert len(tries) <= 6                                    # not tried all the time
    lab.run(3)
    assert is_off(lab, "unasked")                             # not: "cannot read the answers"
    lab = on(lab_(tmp_path / "later"), 25)
    no_more_pings(lab)
    lab.run(motion.LOST_S)
    assert is_off(lab, "unasked")                             # not: "nearer to your router"


@pytest.mark.parametrize("answers", [True, False])
def test_a_command_that_was_lost_is_said_once_more(lab, answers):
    real, lost = lab.board.command, []

    def once(line):
        if line == MEASURE and not lost:
            lost.append(line)
            return lab.board._status() if answers else None
        return real(line)
    lab.board.command = once
    on(lab, 16)
    assert lost and now(lab) == "still"


# --------------------------------------------------------------------------- #
# no trace
# --------------------------------------------------------------------------- #
def test_nothing_about_movement_is_ever_written_down(fitted, caplog):
    with caplog.at_level(logging.DEBUG):
        for scene in ("movement", "still") * 3:
            fitted.air.scene(scene)
            fitted.run(15)
        fitted.scan = {"id": 1}
        fitted.run(5)
        fitted.scan = None
        fitted.run(20)
        fitted.ask("motion", "off")
        fitted.run(5)
        fitted.engine.close()
    assert caplog.records == []
    assert history.events(fitted.config, part="motion") == []
    live = files.live_dir(fitted.config)
    kept = [p for p in fitted.config.root.rglob("*") if p.is_file() and live not in p.parents]
    for path in kept:
        text = path.read_text(errors="replace")
        if path == settings.path(fitted.config):
            continue
        assert not any(word in text for word in ("motion", "moving", "score", "Movement"))


# --------------------------------------------------------------------------- #
# clocks, odd lines, cost
# --------------------------------------------------------------------------- #
def test_the_time_of_day_may_jump(lab):
    on(lab, 80)
    before = pulse(lab)
    assert before["now"] == "still"
    for jump in (201, -50):
        lab.set_clock(jump)
        after = pulse(lab)
        assert after["now"] == "still" and after["lasts"] - before["lasts"] <= 1
        assert after["series"].count(None) <= before["series"].count(None)     # no new hole


def test_lines_that_wait_for_a_late_engine_are_no_silence(fitted):
    """Another feature holds up the engine for four seconds."""
    fitted.run(60)
    for _ in range(16):
        fitted.time, fitted.steady = fitted.time + .25, fitted.steady + .25
        for _at, frame in fitted.board.until(fitted.board.now + .25, .25):
            fitted.engine.feed(frame)
    fitted.engine.step()
    assert None not in pulse(fitted)["series"] and now(fitted) == "still"


BAD = [{"score": float("nan")}, {"score": "37"}, {"score": True}, {"score": -1}, {"score": 1001},
       {"score": 1e400}, {"score": None}, {"score": [5]}, {"n": -5}, {"n": "x"}, {"n": None},
       {"n": 1e400}, {"b": 5}, {"b": "x"}, {"b": None}]


def test_odd_lines_are_no_samples_and_do_no_harm(lab, caplog):
    lab.air.pings = -motion.RATE                              # no good line comes from the board
    on(lab)
    for _ in range(4 * 31):
        for bad in BAD:
            lab.engine.feed({"t": "guard_motion", "b": sim.ROUTER, "n": 5, "score": 300, **bad})
        lab.run(.25)
    assert is_off(lab, "unread") and "failed" not in caplog.text


def test_a_flood_of_lines_does_not_change_the_answer(fitted):
    part = fitted.engine.parts["motion"]
    for score in (0, int(1.2 * part.run.fit.limit)):
        for _ in range(4000):
            fitted.engine.feed({"t": "guard_motion", "b": sim.ROUTER, "n": 5, "score": score,
                                 "rssi": -53})
        fitted.run(1)
        assert now(fitted) == "still"                        # one second is one second
    fitted.run(2)
    assert len(part.run.curve) <= 60


def test_the_view_rests_while_nothing_changes(fitted):
    before, turn = dict(view(fitted)), fitted.engine.turn
    while before["hour"] == [None] * 60:                      # its first minute is over
        fitted.run(1)
        before, turn = dict(view(fitted)), fitted.engine.turn
    fitted.run(30)
    after = view(fitted)
    assert {k: v for k, v in after.items() if k != "at"} == {
        k: v for k, v in before.items() if k != "at"} and fitted.engine.turn == turn
    assert set(after) == OWN | {"state", "why", "headline", "level", "at"}
    assert len(json.dumps(after)) < 2048
    assert len(after["hour"]) == 60 and after["hour"][-1] == 0
    p = pulse(fitted)
    assert set(p) == {"now", "lasts", "much", "moved", "series"} and len(p["series"]) == 60
    assert all(x is None or 0 <= x <= 1 for x in p["series"])


def test_headlines_fit_and_every_state_has_its_reason():
    for headline, why in motion.ENDED.values():
        assert 0 < len(headline) <= 34 and why.endswith(".")
    for name, (state, headline, why, _level) in motion.RUNNING.items():
        assert 0 < len(headline) <= 34 and (why or state == "ok"), name


def test_two_hours_of_lines_cost_little_and_leave_nothing_behind(fitted):
    part, engine = fitted.engine.parts["motion"], fitted.engine
    engine.board.last = float("inf")                          # it goes on talking

    def turns(many: int, step: float) -> float:
        line, began = protocol.Motion(12, 20, sim.ROUTER, -53), time.process_time()
        for _ in range(many):
            fitted.steady, fitted.time = fitted.steady + step, fitted.time + step
            engine.said = line
            part.frame({}, fitted.time)
            engine.said = None
            part.tick(fitted.time)
        return (time.process_time() - began) / many
    assert turns(4000, .25) < .001                            # it takes a tenth of that
    turns(int(motion.RUN_S) - 1100, 1)
    run = part.run
    assert run.now == "still" and part.view(fitted.time)["hour"] == [0] * 60
    assert (len(run.curve), len(run.hour.minutes())) == (60, 60)
    turns(30, 1)
    assert part.run is None and part.reason == "ended" and part.pulse(fitted.time) is None


def test_a_day_in_which_nobody_uses_it_costs_nothing(lab):
    part, began = lab.engine.parts["motion"], time.process_time()
    for _ in range(86400):
        lab.steady, lab.time = lab.steady + 1, lab.time + 1
        part.tick(lab.time)
    assert time.process_time() - began < 10 and part.run is None
    assert not asked(lab) and not pings(lab)
