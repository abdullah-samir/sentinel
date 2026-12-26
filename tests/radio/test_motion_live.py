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
OWN = {"now", "can", "ended", "to", "hour", "place", "pinging", "anew"}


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
def learned(lab) -> Lab:
    """It has learned and sees no movement."""
    on(lab, 85)
    assert now(lab) == "still"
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
    assert answer.ok and answer.words == "Step away now. In 20 seconds it begins to learn."
    p = pulse(lab)
    assert (p["now"], p["left"], p["series"]) == ("away", 20, [])
    assert view(lab)["state"] == "learning" and not view(lab)["can"]
    lab.run(20)
    p = pulse(lab)
    assert (p["now"], p["left"], p["lasts"]) == ("learning", 60, 0)
    assert view(lab)["hour"] == [] and pings(lab) == "192.0.2.1" and lab.board.motion

    lab.run(62)
    p = pulse(lab)                         # the last calm seconds of learning count
    assert (p["now"], p["left"], len(p["series"])) == ("still", None, 60)
    assert view(lab)["headline"] == "No movement noticed" and view(lab)["level"] == "none"
    lab.air.scene("movement")
    lab.run(5)
    v = view(lab)
    assert (v["now"], v["state"], v["level"], v["headline"]) == (
        "moving", "ok", "note", "Movement now")
    assert max(x for x in pulse(lab)["series"][-3:]) > .4     # above the dashed line
    lab.air.scene("still")
    lab.run(5)
    assert now(lab) == "moving"                               # it does not flicker
    lab.run(7)
    assert now(lab) == "still" and pulse(lab)["lasts"] <= 5


def test_on_again_is_a_new_run_with_a_new_curve(learned):
    learned.run(130)
    before = learned.engine.parts["motion"].run
    assert any(m is not None for m in view(learned)["hour"])
    assert on(learned) and now(learned) == "away" and view(learned)["hour"] == []
    learned.run(motion.AWAY_S + 1)
    assert learned.engine.parts["motion"].run.began > before.began
    assert asked(learned) == [MEASURE] and pings(learned)     # both simply went on


def test_a_second_person_cannot_disturb_the_learning_but_can_end_it(lab):
    on(lab, 18)
    answer = lab.ask("motion", "on")
    assert not answer.ok and answer.words == "It is learning already: 62 s left."
    lab.run(22)
    assert lab.ask("motion", "on").words == "It is learning already: 40 s left."
    assert pulse(lab)["left"] == 40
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


def test_a_board_that_was_only_silent_is_not_said_to_have_restarted(learned):
    learned.board.silent = True
    learned.run(20)
    learned.board.silent = False
    learned.run(40)
    assert learned.engine.board.restarts == 0
    assert "was silent or restarted" in view(learned)["why"]


def test_it_can_be_switched_on_before_the_first_heartbeat(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(2)     # its status has come by then
    lab.board.dropped = 400                                   # lost long before the radar
    assert lab.engine.board.dropped is None and lab.ask("motion", "on").ok
    lab.run(10)
    assert lab.engine.board.dropped == 400 and now(lab) == "away"


def test_what_was_not_measured_is_never_called_calm(learned):
    learned.air.scene("movement")
    learned.run(5)
    assert now(learned) == "moving"
    learned.air.pings = 0                                     # the router answers no more
    seen = []
    for _ in range(100):
        learned.run(1)
        seen.append(now(learned))
    assert seen[:2] == ["moving", "moving"] and set(seen[4:]) == {"unsure"}
    v = view(learned)
    assert v["state"] == "waiting" and v["why"] == \
        "Too little was heard, or it is not clear yet. It goes on by itself."
    assert pulse(learned)["series"][-60:] == [None] * 60
    learned.run(25)
    assert is_off(learned, "lost")


def test_a_board_that_falls_silent_is_not_called_calm_either(learned):
    learned.board.silent = True
    seen = [now(learned.run(1)) for _ in range(20)]
    assert seen[5] == "unsure" and seen[-1] == "off" and "moving" not in seen
    assert view(learned)["headline"] == "The board is silent" and not pings(learned)


def test_it_gives_up_when_the_board_cannot_read_the_answers(lab):
    lab.air.pings = -motion.RATE                              # so that no sample ever comes
    on(lab, 28)
    assert now(lab) == "learning"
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


def test_another_access_point_or_channel_ends_what_was_learned(tmp_path):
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


def test_a_few_decibels_or_a_short_step_into_the_way_change_nothing(learned):
    learned.walk((25, -6), (15, -14), (10, 0), (15, -14), (5, 0))
    assert learned.engine.parts["motion"].run is not None


def test_a_board_that_loses_frames_gets_rid_of_the_radar_first(tmp_path):
    lab = on(lab_(tmp_path / "loses"))
    for _ in range(7):
        lab.board.dropped += 2
        lab.run(5)
    assert is_off(lab, "overload") and not lab.engine.board.fault
    lab = on(lab_(tmp_path / "old", dropped=400), 90)         # lost long before the radar
    assert now(lab) == "still"


def test_frames_that_the_addition_skips_in_a_bunch_are_no_reason_to_stop(learned):
    """The real board on 26 December 2026: 734 of 648,963 frames, and nobody missed them."""
    for _ in range(6):
        learned.board.seen += 11_774
        learned.board.skipped += 40                           # ten times as many as there
        learned.run(30)
        assert now(learned) == "still"


def test_an_addition_that_misses_every_fifth_frame_for_a_minute_gets_rid_of_the_radar(learned):
    def half_a_minute(seen, skipped):
        learned.board.seen += seen
        learned.board.skipped += skipped
        learned.run(30)
    learned.run(30)
    half_a_minute(4000, 1500)                                 # once: a big download next door
    half_a_minute(4000, 10)
    assert now(learned) == "still"
    half_a_minute(4000, 1500)
    half_a_minute(4000, 1500)
    learned.run(1)
    assert is_off(learned, "overload")


def test_a_pulled_cable_ends_the_pings_at_once(learned):
    learned.plugged = False
    learned.run(1)
    v = view(learned)
    assert (v["now"], v["headline"], v["can"]) == ("off", "No sensor board", False)
    assert not pings(learned)
    learned.plugged = True
    learned.run(40)
    assert is_off(learned, "restarted")


def test_a_lost_connection_or_a_network_cable_stops_the_pings(learned):
    wifi = learned.home.link
    facts(learned, link=None)
    learned.run(5)
    assert not pings(learned) and now(learned) == "unsure"
    facts(learned, link=wifi)                                 # back soon enough: it goes on
    learned.run(16)
    assert pings(learned) and now(learned) == "still"
    facts(learned, link=None)
    learned.run(121)
    assert view(learned)["headline"] == "No Wi-Fi"
    facts(learned, link=wifi)
    assert is_off(learned, "unasked")                         # the place was not too far away
    on(learned, 90)
    link(learned, uplink=False)
    assert not pings(learned)
    learned.run(130)
    assert view(learned)["headline"] == "On a cable" and view(learned)["now"] == "off"


def test_who_is_still_about_only_makes_it_wait_for_a_calm_minute(lab):
    lab.air.scene("movement")
    on(lab, 150)
    v = view(lab)
    assert (v["now"], v["state"], v["level"], v["anew"]) == ("learning", "learning", "none", True)
    assert (v["headline"], v["why"]) == motion.ANEW and pulse(lab)["left"] >= 58
    assert pings(lab) and lab.ask("motion", "on").words.startswith("It is learning already: ")
    lab.air.scene("still")
    lab.run(30)
    assert now(lab) == "learning" and 28 <= pulse(lab)["left"] <= 32
    lab.run(33)
    assert now(lab) == "still" and not view(lab)["anew"]
    lab.air.scene("movement")
    lab.run(5)
    assert now(lab) == "moving"


def test_a_calm_minute_at_once_says_nothing_of_a_new_beginning(lab):
    on(lab, 50)
    assert view(lab)["headline"] == "Learning" and not view(lab)["anew"]
    assert view(lab)["why"] == motion.LEARNS


def test_after_ten_restless_minutes_it_gives_up(lab):
    lab.air.scene("movement")
    on(lab, motion.AWAY_S + motion.LEARN_MOST - 5)
    assert now(lab) == "learning"
    lab.run(8)
    assert is_off(lab, "restless") and "no calm minute in ten" in view(lab)["why"]


def test_learning_is_refused_when_too_little_was_heard(tmp_path):
    lab = on(lab_(tmp_path / "thin"), 40)
    lab.air.pings = 5                                         # of 20 pings a second
    lab.run(42)
    assert is_off(lab, "thin")


def test_an_error_ends_the_pings_and_gives_the_addition_back(learned, monkeypatch):
    def broken(*_a):
        raise ValueError("on purpose")
    monkeypatch.setattr(MotionPart, "_second", broken)
    learned.run(2)
    assert view(learned)["state"] == "error" and not pings(learned)
    assert "motion" not in learned.engine._needs and asked(learned)[-1] == REST
    learned.run(61)
    assert is_off(learned, "broken")


# --------------------------------------------------------------------------- #
# scans
# --------------------------------------------------------------------------- #
def test_it_makes_room_for_a_scan_and_goes_on_after_it(learned):
    learned.run(60)
    limit = learned.engine.parts["motion"].run.level.limit
    learned.scan = {"id": 1}
    learned.run(1)
    v = view(learned)
    assert (v["now"], v["state"], v["headline"]) == ("paused", "waiting", "Paused by a scan")
    assert not pings(learned) and not v["pinging"] and not learned.board.motion
    answer = learned.ask("motion", "on")
    assert not answer.ok and answer.words == motion.SCAN and now(learned) == "paused"
    learned.run(240, step=1)
    assert now(learned) == "paused"
    assert view(learned)["hour"][-3:] == [None] * 3           # a hole, not "no movement"
    learned.scan = None
    learned.run(3)
    assert pings(learned) and learned.board.motion and now(learned) == "unsure"
    learned.run(12)
    assert now(learned) == "still" and learned.engine.parts["motion"].run.level.limit == limit


def test_the_hour_counts_the_movement_and_not_the_wait_for_the_answer(learned):
    run = learned.engine.parts["motion"].run
    part, high = learned.engine.parts["motion"], run.level.limit + 20
    run.hour = maths.Hour()
    for at, value in enumerate([5] * 54 + [high] * 4 + [5] * 62):
        part._second(run, at, value, None)
    assert run.hour.minutes() == [pytest.approx(2 / 60), 0]   # from the third second on
    for at, value in enumerate([5, None] * 30):
        part._second(run, at, value, None)
    assert run.hour.minutes()[-1] is None                     # too little was measured


def test_a_scan_while_it_learns_ends_the_learning(lab):
    on(lab, 40)
    lab.scan = {"id": 1}
    lab.run(1)
    assert view(lab)["why"] == motion.SCAN and not pings(lab)
    lab.scan = None
    lab.run(1)
    assert is_off(lab, "cut")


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
def test_a_board_that_still_measures_after_a_restart_is_told_once(learned):
    learned.restart_engine()
    learned.run(3)
    assert now(learned) == "off" and not view(learned)["ended"]
    learned.board.on, learned.board.motion = True, sim.ROUTER     # its "off" was lost
    before = len(asked(learned))
    really = learned.board.command

    def deaf(line):
        if "motion" in line:
            learned.board.commands.append(line)
            learned.board._status()
        else:
            really(line)
    learned.board.command = deaf
    learned.run(300, step=1)
    assert asked(learned)[before:] == [REST] and not pings(learned)


def test_measuring_comes_back_when_the_addition_was_off_for_a_moment(learned):
    for _ in range(2):
        learned.board.on, learned.board.motion = False, ""
        learned.board._status()
        learned.run(60)
        assert learned.board.on and learned.board.motion and now(learned) == "still"
        assert learned.engine.parts["motion"].run.level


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
    lab = on(lab_(tmp_path / "while-it-learns"), 25)
    no_more_pings(lab)
    lab.run(60)
    assert is_off(lab, "unasked")                             # not: "nearer to your router"


@pytest.mark.parametrize("answers", [True, False])
def test_a_command_that_was_lost_is_said_once_more_before_it_learns(lab, answers):
    real, lost = lab.board.command, []

    def once(line):
        if line == MEASURE and not lost:
            lost.append(line)
            return lab.board._status() if answers else None
        return real(line)
    lab.board.command = once
    on(lab, 85)
    assert lost and now(lab) == "still"


# --------------------------------------------------------------------------- #
# no trace
# --------------------------------------------------------------------------- #
def test_nothing_about_movement_is_ever_written_down(learned, caplog):
    with caplog.at_level(logging.DEBUG):
        for scene in ("movement", "still") * 3:
            learned.air.scene(scene)
            learned.run(15)
        learned.scan = {"id": 1}
        learned.run(5)
        learned.scan = None
        learned.run(20)
        learned.ask("motion", "off")
        learned.run(5)
        learned.engine.close()
    assert caplog.records == []
    assert history.events(learned.config, part="motion") == []
    live = files.live_dir(learned.config)
    kept = [p for p in learned.config.root.rglob("*") if p.is_file() and live not in p.parents]
    for path in kept:
        text = path.read_text(errors="replace")
        if path == settings.path(learned.config):
            continue
        assert not any(word in text for word in ("motion", "moving", "score", "Movement"))


# --------------------------------------------------------------------------- #
# clocks, odd lines, cost
# --------------------------------------------------------------------------- #
def test_the_time_of_day_may_jump(lab):
    on(lab, 50)
    lab.set_clock(201)
    assert pulse(lab)["left"] == 30
    lab.set_clock(-50)
    lab.run(1)
    assert pulse(lab)["left"] == 29
    lab.run(34)
    before = pulse(lab)
    assert before["now"] == "still"
    for jump in (201, -50):
        lab.set_clock(jump)
        after = pulse(lab)
        assert after["now"] == "still" and after["lasts"] - before["lasts"] <= 1
        assert after["series"].count(None) <= before["series"].count(None)     # no new hole


def test_lines_that_wait_for_a_late_engine_are_no_silence(learned):
    """Another feature holds up the engine for four seconds."""
    learned.run(60)
    for _ in range(16):
        learned.time, learned.steady = learned.time + .25, learned.steady + .25
        for _at, frame in learned.board.until(learned.board.now + .25, .25):
            learned.engine.feed(frame)
    learned.engine.step()
    assert None not in pulse(learned)["series"] and now(learned) == "still"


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


def test_a_flood_of_lines_does_not_change_the_answer(learned):
    part = learned.engine.parts["motion"]
    for score in (0, 1000):
        for _ in range(4000):
            learned.engine.feed({"t": "guard_motion", "b": sim.ROUTER, "n": 5, "score": score,
                                 "rssi": -53})
        learned.run(1)
        assert now(learned) == "still"                        # one second is one second
    learned.run(2)
    assert len(part.run.curve) <= 60 and len(part.run.calm) == 60


def test_the_view_rests_while_nothing_changes(learned):
    before, turn = dict(view(learned)), learned.engine.turn
    while before["hour"] == [None] * 60:                      # its first minute is over
        learned.run(1)
        before, turn = dict(view(learned)), learned.engine.turn
    learned.run(30)
    after = view(learned)
    assert {k: v for k, v in after.items() if k != "at"} == {
        k: v for k, v in before.items() if k != "at"} and learned.engine.turn == turn
    assert set(after) == OWN | {"state", "why", "headline", "level", "at"}
    assert len(json.dumps(after)) < 2048
    assert len(after["hour"]) == 60 and after["hour"][-1] == 0
    p = pulse(learned)
    assert set(p) == {"now", "lasts", "left", "series"} and len(p["series"]) == 60
    assert all(x is None or 0 <= x <= 1 for x in p["series"])


def test_headlines_fit_and_every_state_has_its_reason():
    for headline, why in motion.ENDED.values():
        assert 0 < len(headline) <= 34 and why.endswith(".")
    for name, (state, headline, why, _level) in motion.RUNNING.items():
        assert 0 < len(headline) <= 34 and (why or state == "ok"), name


def test_two_hours_of_lines_cost_little_and_leave_nothing_behind(learned):
    part, engine = learned.engine.parts["motion"], learned.engine
    engine.board.last = float("inf")                          # it goes on talking

    def turns(many: int, step: float) -> float:
        line, began = protocol.Motion(12, 20, sim.ROUTER, -53), time.process_time()
        for _ in range(many):
            learned.steady, learned.time = learned.steady + step, learned.time + step
            engine.said = line
            part.frame({}, learned.time)
            engine.said = None
            part.tick(learned.time)
        return (time.process_time() - began) / many
    assert turns(4000, .25) < .001                            # it takes a tenth of that
    turns(int(motion.RUN_S) - 1100, 1)
    run = part.run
    assert run.now == "still" and part.view(learned.time)["hour"] == [0] * 60
    assert (len(run.curve), len(run.calm), len(run.hour.minutes())) == (60, 60, 60)
    turns(30, 1)
    assert part.run is None and part.reason == "ended" and part.pulse(learned.time) is None


def test_a_day_in_which_nobody_uses_it_costs_nothing(lab):
    part, began = lab.engine.parts["motion"], time.process_time()
    for _ in range(86400):
        lab.steady, lab.time = lab.steady + 1, lab.time + 1
        part.tick(lab.time)
    assert time.process_time() - began < 10 and part.run is None
    assert not asked(lab) and not pings(lab)
