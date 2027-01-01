# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The movement radar while it runs: it can be switched on in any place, says what would give more,
pauses by itself, and every way out ends the pings and the measuring. The board and the air are
simulated, so nothing here tells how well it notices a person in a real room."""
import logging
import time
from dataclasses import replace

import pytest

from core.radio import files, history, settings
from core.radio import motion_math as maths, motion_words as words
from core.radio import part_motion as motion
from core.radio.motion_map import Directions
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab, sim

OTHER = "00:00:5E:00:53:77"                # an access point that is not the router
MEASURE, REST = f"guard motion on {sim.ROUTER}", "guard motion off"
EVERYBODY, NOBODY = "guard waves on", "guard waves off"


def lab_(root, addition: bool = True, dropped: int = 0, everybody: bool = True) -> Lab:
    """``everybody``: False is the addition that measures the router alone."""
    lab = Lab(root, MotionPart, addition=addition)
    lab.board.everybody = everybody
    lab.board._listen = lambda passed: None    # the radar needs no frames counted: saves time
    if dropped:
        lab.board.dropped = dropped            # known from its heartbeat before all else
        lab.board._due["status"] += 5
    return lab.run(8)


def on(lab: Lab, seconds: float = 0) -> Lab:
    assert lab.ask("motion", "on").ok
    return lab.run(seconds)


@pytest.fixture(params=["everybody", "the router alone"])
def lab(tmp_path, request) -> Lab:
    return lab_(tmp_path, everybody=request.param == "everybody")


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


def part(lab: Lab) -> MotionPart:
    return lab.engine.parts["motion"]


def pings(lab: Lab) -> list:
    """Who gets pings now."""
    return [ip for _, ip, _ in part(lab).asker.wishes] if part(lab).asker.busy else []


def asked(lab: Lab) -> list:
    """What the board was told about waves."""
    return [c for c in lab.board.commands if "motion" in c]


def hint(lab: Lab) -> str:
    """Which of the hints is shown."""
    said = view(lab)["hint"]
    return next((k for k, v in words.HINTS.items() if v.split("{")[0] and said.startswith(
        v.split("{")[0])), "")


def is_off(lab: Lab) -> bool:
    """Off, and nothing goes on behind it."""
    headline, why = words.IS_OFF
    v = view(lab)
    assert (v["now"], v["headline"], v["why"]) == ("off", headline, why)
    assert v["can"] and not v["ended"] and v["hour"] == []
    assert not pings(lab) and not v["pinging"] and "motion" not in lab.engine._needs
    lab.run(3)
    assert not lab.board.motion and lab.board.waves_until <= lab.board.now
    assert "motion" not in lab.engine._quick
    return True


# --------------------------------------------------------------------------- #
# the ordinary way
# --------------------------------------------------------------------------- #
def test_from_the_press_to_yes_and_no(lab):
    v = view(lab)
    assert (v["now"], v["state"], v["can"], v["ended"]) == ("off", "off", True, False)
    assert lab.watch("motion", 1) == [] and not pings(lab)

    answer = lab.ask("motion", "on")
    assert answer.ok and answer.words == "Switched on. The first answer usually comes within half a minute."
    p = pulse(lab)
    assert (p["now"], p["lasts"], p["moved"], p["much"]) == ("begins", 0, None, False)
    v = view(lab)
    assert (v["state"], v["headline"], v["can"], v["fitted"]) == (
        "waiting", "Listening", False, False)
    assert v["hour"] == [None] * 60 and "192.0.2.1" in pings(lab)

    lab.run(6)                                                # nobody had to step away
    assert now(lab) == "still" and view(lab)["headline"] == "Quiet now" and lab.board.motion
    assert view(lab)["level"] == "none" and pulse(lab)["clouds"] == []
    lab.air.scene("movement")
    lab.run(4)
    v, p = view(lab), pulse(lab)
    assert (v["now"], v["state"], v["level"], v["headline"]) == (
        "moving", "ok", "note", "Movement now")
    assert p["moved"] <= 1 and max(x or 0 for x in p["series"][-3:]) > .4       # the dashed line
    assert p["clouds"] and v["places"] == v["least"] == 1 and "router" in v["where"]
    lab.air.scene("still")
    lab.run(3)
    assert now(lab) == "moving"                               # it does not flicker
    lab.run(6)
    p = pulse(lab)
    assert now(lab) == "still" and 5 <= p["moved"] <= 10 and not p["much"]
    assert p["clouds"] == [] and view(lab)["where"] == "" and not view(lab)["fitted"]
    lab.run(60)
    assert view(lab)["fitted"] and 64 <= pulse(lab)["moved"] <= 71


@pytest.mark.parametrize("scene, answer", [("movement", "moving"), ("still", "still")])
def test_the_first_answer_comes_within_five_seconds(tmp_path, scene, answer):
    for late in (0, .25, .5, .75):                            # wherever in a second it was pressed
        lab = lab_(tmp_path / f"{late}")
        lab.run(late)
        lab.air.scene(scene)
        assert now(on(lab, 5)) == answer


def test_on_while_it_is_on_changes_nothing(fitted):
    run = part(fitted).run
    assert fitted.ask("motion", "on").ok and part(fitted).run is run


def test_off_is_off_from_the_first_second_on(lab):
    on(lab, 2)
    assert lab.ask("motion", "off").words == words.OFF_NOTED
    assert is_off(lab)
    assert lab.ask("motion", "off").ok                        # once more does no harm
    assert not lab.ask("motion", "learn").ok and not lab.ask("motion", "ON").ok


def test_it_stays_on_until_somebody_switches_it_off(fitted):
    fitted.steady += 6 * 3600
    fitted.run(20)
    assert part(fitted).run is not None and now(fitted) == "still"


# --------------------------------------------------------------------------- #
# any place, any network
# --------------------------------------------------------------------------- #
def outside(lab):
    lab.engine._allowed = ["198.51.100.0/24"]
    lab.run(1)


PLACES = [
    (lambda lab: facts(lab, link=None), "none"),
    (lambda lab: link(lab, uplink=False), "cable"),
    (lambda lab: link(lab, channel=36, mhz=5180), "five"),
    (lambda lab: link(lab, channel=11), "channel"),
    (outside, "scope"),
]


@pytest.mark.parametrize("change, name", PLACES)
def test_without_its_own_wifi_it_works_with_what_it_hears(tmp_path, change, name):
    lab = lab_(tmp_path)
    change(lab)
    assert view(lab)["can"] and hint(lab) == name
    on(lab, 40)
    lab.air.radios[sim.NEIGHBOUR].rssi = -55                  # somebody else's, near and busy
    lab.air.radios[sim.NEIGHBOUR].rate = 40
    lab.run(40)
    v = view(lab)
    assert v["now"] == "still" and v["using"] >= 1 and hint(lab) == name
    assert not [ip for ip in pings(lab) if name != "scope" or ip]
    lab.air.scene("walk_near", sim.NEIGHBOUR)
    lab.air.place.people[-1].way = [(x / 2, y / 2) for x, y in lab.air.place.people[-1].way]
    lab.run(8)
    assert now(lab) == "moving"


def test_no_scan_is_needed(tmp_path):
    """The address book is empty: names and addresses come from the air and from the kernel."""
    lab = lab_(tmp_path)
    lab.known = replace(lab.known, devices=())
    lab.table = {"192.0.2.1": sim.ROUTER, "192.0.2.40": sim.CAMERA}
    facts(lab)
    on(lab, 30)
    names = {p["name"]: p["kind"] for p in view(lab)["map"]["points"]}
    assert names["Phone 1"] == "phone" and names["Router"] == "router"
    assert sum(k == "fixed" for k in names.values()) == 3     # lamp, camera, laptop
    assert "192.0.2.40" in pings(lab)
    looked = part(lab).asker.looked                           # the others are looked for, once
    assert len(looked) == len(set(looked)) == 252 and "192.0.2.40" not in looked
    lab.table["192.0.2.30"] = sim.LAMP                        # it has answered
    lab.run(12)
    assert "192.0.2.30" in pings(lab) and len(part(lab).asker.looked) == 252


def test_a_device_that_the_kernel_has_lost_is_asked_directly(tmp_path, monkeypatch, caplog):
    """The question to everybody by which the kernel looks for it may never arrive."""
    told, lab = [], lab_(tmp_path)

    class Kernel:
        def neigh_probe(self, adapter, pairs):
            told.append((round(lab.steady), adapter, sorted(pairs)))
            return (may, "a password is needed")
    may = True
    monkeypatch.setattr(motion.plan.hostdisc, "default_backend", Kernel)
    settings.save(lab.config, leave_alone=["192.0.2.40"])
    on(lab, 12)
    assert told == []                                         # it is in no network that it could see
    lab.table = {"192.0.2.1": sim.ROUTER, "192.0.2.20": sim.PHONE}
    lab.run(20)
    assert [x[1:] for x in told] == [("wlan9", [("192.0.2.30", sim.LAMP), ("192.0.2.50", sim.LAPTOP)])]
    lab.table["192.0.2.50"] = sim.LAPTOP                      # it has answered, the lamp has not
    may = False
    with caplog.at_level(logging.INFO, "sentinel.radio"):
        lab.run(80)
    assert [x[2] for x in told[1:]] == [[("192.0.2.30", sim.LAMP)]] * (len(told) - 1)
    assert 30 <= told[2][0] - told[1][0] <= 36 and len(told) in (3, 4)
    assert caplog.text.count("cannot be asked directly: a password is needed") == 1


def test_carried_to_another_network_it_goes_on_with_the_new_router(tmp_path):
    lab = on(lab_(tmp_path), 90)
    lab.air.radios[OTHER] = replace(lab.air.radios[sim.ROUTER], mac=OTHER)
    link(lab, bssid=OTHER)
    lab.run(15)
    assert now(lab) == "still" and asked(lab)[-1] == f"guard motion on {OTHER}"
    assert view(lab)["to"] == "your access point"
    assert view(lab)["map"]["points"][0]["kind"] == "router"


def test_whom_the_settings_leave_alone_never_gets_a_ping(tmp_path):
    lab = lab_(tmp_path)
    settings.save(lab.config, leave_alone=["192.0.2.40", sim.LAMP])
    lab.known = replace(lab.known, devices=tuple(
        replace(d, kind="hub") if d.mac == sim.LAPTOP else d for d in lab.known.devices))
    facts(lab)
    on(lab, 60)
    assert set(pings(lab)) == {"192.0.2.1", "192.0.2.20"}     # not the hub either
    assert {"lamp", "camera", "laptop"} <= {p["name"] for p in view(lab)["map"]["points"]}
    for bad in (["192.0.2.400"], ["lamp"], "192.0.2.1", [7]):
        with pytest.raises(ValueError):
            settings.save(lab.config, leave_alone=bad)


# --------------------------------------------------------------------------- #
# every way out, and every pause
# --------------------------------------------------------------------------- #
def test_after_a_restart_of_the_board_it_goes_on_and_knows_its_lines(fitted):
    before = {k: x.fit.limit for k, x in part(fitted).run.lines.all.items() if x.kind != "light"}
    run = part(fitted).run
    fitted.board.silent = True                                # it takes a moment to begin
    fitted.board.restart()
    fitted.board.silent = False
    fitted.board.say(t="boot", sensor="simulated")
    fitted.board._due["status"] = fitted.board.now + 3
    fitted.run(1.5)
    assert now(fitted) == "paused" and view(fitted)["headline"] == "The board restarted"
    fitted.run(9)
    assert now(fitted) in ("begins", "still") and part(fitted).run is run and view(fitted)["fitted"]
    fitted.run(20)
    assert now(fitted) == "still" and pings(fitted)
    after = {k: x.fit.limit for k, x in run.lines.all.items() if x.kind != "light"}
    assert set(after) == set(before) and all(abs(after[k] - before[k]) < before[k] for k in before)


def test_until_it_measures_again_it_says_that_the_board_restarted(fitted):
    """The addition speaks first after a restart, so nothing seems to be missing."""
    board = fitted.board
    board.on, board.began, board.motion = False, board.now, ""
    board.begins = board.now + 3.8                             # so long its own program hears nothing
    board._due.update(status=board.now + 30, heartbeat=board.now + 5, alarm=board.now + 5)
    board._status()
    fitted.run(1)
    assert (now(fitted), view(fitted)["headline"]) == ("paused", "The board restarted")
    fitted.run(9)
    assert now(fitted) in ("begins", "unsure", "still") and part(fitted).run.back is False


def test_when_the_board_refuses_after_a_fall_it_is_started_again_over_the_cable(fitted):
    """On 28 December 2026 it had fallen three times by half past five, and stayed off all day."""
    run, fitted.board.slow = part(fitted).run, True
    for n in range(1, 8):
        fitted.board.fall()
        fitted.run(2)
        assert now(fitted) == "paused" and view(fitted)["headline"] == "The board restarted"
        fitted.run(60)
        assert now(fitted) == "still" and fitted.resets == n
    assert part(fitted).run is run and not fitted.engine.board.fault


def test_falls_that_follow_each_other_closely_do_not_end_it_either(fitted):
    seen = []
    for _ in range(12):
        fitted.board.fall()
        fitted.run(5)
        seen.append(now(fitted))
    assert set(seen) <= {"paused", "begins", "unsure", "still"}
    fitted.run(100)
    assert now(fitted) == "still" and not fitted.engine.board.fault


def test_without_a_reset_line_it_goes_on_when_the_boards_rest_is_over(fitted):
    fitted.wired = False
    fitted.board.fall()
    fitted.run(50)
    assert now(fitted) == "paused"
    fitted.run(50)
    assert now(fitted) in ("begins", "still")


def test_it_can_be_switched_on_while_the_board_refuses(lab):
    lab.ask("motion", "on")
    lab.run(5)
    lab.ask("motion", "off")
    lab.engine.parts["motion"].box.need_addition("motion", True)
    lab.run(5)
    lab.board.fall()
    lab.run(1)
    assert lab.board.rests and view(lab)["can"] and lab.ask("motion", "on").ok
    lab.run(1)
    assert view(lab)["now"] in ("paused", "begins") and "motion" in lab.engine._needs
    lab.run(20)
    assert now(lab) in ("begins", "still") and lab.board.waves_until > lab.board.now \
        or not lab.board.everybody


def test_strangers_get_new_numbers_after_a_restart_and_nobody_is_mixed_up(tmp_path):
    lab = on(lab_(tmp_path), 60)
    names = {k: x.name for k, x in part(lab).run.lines.all.items() if x.kind != "light"}
    lab.board.restart()
    lab.board.numbers = {"02:00:00:00:99:99": 0, sim.LAMP: 1}  # it met others first this time
    lab.air.radios["02:00:00:00:99:99"] = sim.Radio("02:00:00:00:99:99", -80, bssid=sim.NEIGHBOUR)
    lab.run(30)
    lines = part(lab).run.lines
    assert {k: x.name for k, x in lines.all.items() if x.kind != "light"} == names
    numbers = [x.number for x in lines.all.values() if x.number is not None]
    assert len(numbers) == len(set(numbers)) and lines.with_number(1).name == "lamp"


def test_who_was_switched_off_stays_off_after_a_restart(lab):
    on(lab, 60)
    lab.ask("motion", "off")
    lab.board.restart()
    lab.run(60)
    assert is_off(lab) and asked(lab).count(MEASURE) == 1


def test_a_silent_board_is_a_pause_and_never_calm(fitted):
    fitted.board.silent = True
    seen = [now(fitted.run(1)) for _ in range(20)]
    # While everybody is measured a second of silence is a fall; else it only knows less and less.
    assert seen[5] == ("paused" if fitted.board.everybody else "unsure")
    assert seen[-1] == "paused" and "moving" not in seen
    assert view(fitted)["headline"] == "The board is silent" and not pings(fitted)
    fitted.board.silent = False
    fitted.run(45)
    assert now(fitted) == "still" and pings(fitted) and view(fitted)["fitted"]


def test_on_the_road_where_nobody_is_heard_it_does_not_give_up_asking(fitted):
    """An older addition that knows nothing of everybody's waves is left alone after four tries. This one has told them."""
    there = [r for r in fitted.air.radios.values() if r.on]
    for r in there:
        r.on = False
    assert now(fitted.run(60)) != "still"
    for r in there:
        r.on = True
    assert now(fitted.run(60)) == "still"


def test_a_pulled_cable_ends_the_pings_at_once_and_it_goes_on_when_it_is_back(fitted):
    fitted.plugged = False
    fitted.run(1)
    v = view(fitted)
    assert (v["now"], v["headline"]) == ("paused", "The board is silent")
    assert not pings(fitted)
    fitted.plugged = True
    fitted.run(45)
    assert now(fitted) == "still" and pings(fitted)


def test_it_can_be_switched_on_before_the_first_heartbeat(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(2)     # its status has come by then
    lab.board.dropped = 400                                   # lost long before the radar
    assert lab.engine.board.dropped is None and lab.ask("motion", "on").ok
    lab.run(10)
    assert lab.engine.board.dropped == 400 and now(lab) == "still"


def test_what_was_not_measured_is_never_called_calm(fitted):
    fitted.air.scene("movement")
    fitted.run(6)
    assert now(fitted) == "moving"
    fitted.air.deaf = 1.0                                     # nobody can be heard any more
    fitted.engine.pinger.lab.air.radios[sim.ROUTER].on = False
    seen = []
    for _ in range(90):
        fitted.run(1)
        seen.append(now(fitted))
    assert set(seen[5:]) == {"unsure"} and "still" not in seen
    v, p = view(fitted), pulse(fitted)
    assert v["state"] == "waiting" and v["why"] == \
        "Too little was heard, or it is not clear yet. It goes on by itself."
    assert p["series"][-60:] == [None] * 60 and p["clouds"] == [] and v["places"] is None


def test_lines_of_another_access_point_are_no_samples(tmp_path):
    lab = on(lab_(tmp_path, everybody=False))
    lab.air.radios[sim.ROUTER].on = False
    for _ in range(4 * 31):
        lab.engine.feed({"t": "guard_motion", "b": OTHER, "n": 5, "score": 900, "rssi": -50})
        lab.run(.25)
    assert now(lab) == "unsure"


@pytest.mark.parametrize("others", [{"find": {"active": True}}, {"reach": {"running": {"id": 1}}}])
def test_a_box_that_is_carried_is_a_pause(tmp_path, others):
    lab = on(lab_(tmp_path), 90)
    lab.engine.views.update(others)
    lab.run(1)
    v = view(lab)
    assert (v["now"], v["headline"]) == ("paused", "The box is carried") and not pings(lab)
    for key in others:
        del lab.engine.views[key]
    lab.run(12)
    assert now(lab) == "still" and pings(lab)


def test_when_the_board_loses_frames_the_pings_become_fewer_and_the_radar_goes_on(tmp_path):
    lab = on(lab_(tmp_path / "loses"))
    for _ in range(7):
        lab.board.dropped += 2
        lab.run(5)
    assert part(lab).asker.pace.now < 45 and now(lab) != "off"


def test_frames_that_the_addition_skips_in_a_bunch_are_no_reason_to_stop(fitted):
    """The real board on 26 December 2026: 734 of 648,963 frames, and nobody missed them."""
    for _ in range(6):
        fitted.board.seen += 11_774
        fitted.board.skipped += 40                           # ten times as many as there
        fitted.run(30)
        assert now(fitted) == "still"


def test_an_addition_that_misses_every_fifth_frame_for_a_minute_costs_pings_and_no_more(fitted):
    def half_a_minute(seen, skipped):
        fitted.board.seen += seen
        fitted.board.skipped += skipped
        fitted.run(30)
    fitted.run(30)
    half_a_minute(4000, 1500)                                 # once: a big download next door
    half_a_minute(4000, 10)
    assert now(fitted) == "still"
    before = part(fitted).asker.pace.now
    half_a_minute(4000, 1500)
    half_a_minute(4000, 1500)
    fitted.run(20)
    assert now(fitted) == "still" and part(fitted).asker.pace.now < before


def test_who_walks_about_from_the_first_second_on_never_becomes_calm(tmp_path):
    lab = lab_(tmp_path, everybody=False)
    lab.air.scene("movement")
    on(lab, 5)
    assert {now(lab.run(1)) for _ in range(900)} == {"moving"}
    router = part(lab).run.lines.all["router"]
    assert not view(lab)["fitted"] and router.fit.limit <= maths.HIGH
    lab.air.scene("still")
    lab.run(7)
    assert now(lab) == "still"


def test_an_error_ends_the_pings_and_gives_the_addition_back(fitted, monkeypatch):
    def broken(*_a):
        raise ValueError("on purpose")
    monkeypatch.setattr(MotionPart, "_second", broken)
    fitted.run(2)
    assert view(fitted)["state"] == "error" and not pings(fitted)
    assert "motion" not in fitted.engine._needs and asked(fitted)[-1] == REST
    fitted.run(59)
    monkeypatch.undo()
    fitted.ask("motion", "off")                            # else it goes on by itself
    fitted.run(3)
    if part(fitted).run:                                   # it was a moment quicker
        fitted.ask("motion", "off")
        fitted.run(2)
    assert is_off(fitted)


def test_it_makes_room_for_a_scan_and_goes_on_after_it(fitted):
    fitted.run(60)
    fit = part(fitted).run.lines.all["router"].fit
    fitted.scan = {"id": 1}
    fitted.run(1)
    v = view(fitted)
    assert (v["now"], v["state"], v["headline"]) == ("paused", "waiting", "Paused by a scan")
    assert not pings(fitted) and not v["pinging"] and not fitted.board.motion
    assert fitted.board.waves_until <= fitted.board.now
    fitted.run(240, step=1)
    assert now(fitted) == "paused"
    assert view(fitted)["hour"][-3:] == [None] * 3           # a hole, not "no movement"
    fitted.scan = None
    fitted.run(3)
    assert pings(fitted) and fitted.board.motion and now(fitted) in ("begins", "still")
    fitted.run(6)
    assert now(fitted) == "still" and part(fitted).run.lines.all["router"].fit is fit


def test_a_scan_in_the_first_seconds_is_a_pause_like_every_other(lab):
    lab.scan = {"id": 1}
    lab.run(1)
    assert lab.ask("motion", "on").words == "Switched on. It begins when the scan has ended."
    lab.run(200, step=1)
    assert now(lab) == "paused" and not pings(lab)
    lab.scan = None
    lab.run(8)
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
    assert not asked(lab) and not pings(lab) and part(lab).run is None


def test_an_addition_that_measures_no_waves_is_told(lab):
    lab.board.csi = False
    lab.run(30)
    assert view(lab)["level"] == "none"                       # nobody uses it: no amber row
    cannot(lab, "No wave data", "The radar needs a radio addition that can measure waves.",
           "unavailable")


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
    cannot(lab, "Addition not installed", "Needs the radio addition on the board.",
           "not_installed")
    assert view(lab)["hint"] == ""
    link(lab, channel=11)
    assert hint(lab) == "channel" and "channel 11" in view(lab)["hint"]
    assert lab.board.commands == [] and lab.watch("motion", 1) == []


@pytest.mark.parametrize("change", [
    lambda lab: setattr(lab, "plugged", False),
    lambda lab: setattr(lab.board, "silent", True),
    lambda lab: lab.engine.feed({"t": "guard_status", "v": 2, "on": True}),
])
def test_a_missing_board_or_addition_is_told_in_the_words_of_the_base(tmp_path, change):
    lab = lab_(tmp_path)
    change(lab)
    lab.run(18)
    said = part(lab).missing(addition=True)
    assert view(lab)["level"] == said["level"]
    cannot(lab, said["headline"], said["why"], said["state"])


def test_a_program_on_trial_is_left_alone(lab):
    lab.engine.feed({"t": "guard_status", "v": 1, "on": True, "csi": True, "trial": True})
    lab.run(.25)
    assert not lab.ask("motion", "on").ok and view(lab)["headline"] == "Waiting"
    assert not asked(lab)


# --------------------------------------------------------------------------- #
# the board is told once, and what was borrowed is given back
# --------------------------------------------------------------------------- #
def test_the_lines_of_everybody_are_asked_for_again_before_they_end(tmp_path):
    lab = on(lab_(tmp_path), 120)
    said = [c for c in lab.board.commands if "waves" in c]
    assert set(said) == {EVERYBODY} and 15 <= len(said) <= 18
    assert lab.board.waves_until > lab.board.now
    lab.ask("motion", "off")
    lab.run(2)
    assert lab.board.commands[-1] in (NOBODY, REST) and NOBODY in lab.board.commands


def test_an_older_addition_is_asked_for_them_four_times_and_then_left_alone(tmp_path):
    lab = on(lab_(tmp_path, everybody=False), 300)
    assert lab.board.commands.count(EVERYBODY) == motion.TRIES
    assert hint(lab) == "old" and now(lab) == "still"


def test_a_board_that_still_measures_after_a_restart_is_told_once(fitted):
    fitted.ask("motion", "off")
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
        fitted.board._guard(["off"])
        fitted.run(60)
        assert fitted.board.on and fitted.board.motion and now(fitted) == "still"
        assert view(fitted)["fitted"]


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
    lab.scan = {"id": 1}
    assert agree() and not view(lab)["pinging"]
    lab.scan = None
    lab.run(5)
    assert agree() and view(lab)["pinging"]
    lab.ask("motion", "off")
    assert agree() and not view(lab)["pinging"]


def test_where_the_kernel_lets_nobody_ping_the_program_asks_the_router(tmp_path):
    lab = on(lab_(tmp_path))
    part(lab).asker.broken = "The box cannot send pings: not permitted."
    lab.run(40)
    assert lab.engine.pinger.target("motion") == "192.0.2.1"
    assert now(lab) == "still" and view(lab)["pinging"] and hint(lab) == "pings"
    settings.save(lab.config, leave_alone=["192.0.2.1"])
    lab.run(5)
    assert not lab.engine.pinger.target("motion")             # also this way
    settings.save(lab.config, leave_alone=[])
    lab.run(5)
    lab.ask("motion", "off")
    assert not lab.engine.pinger.target("motion")


@pytest.mark.parametrize("answers", [True, False])
def test_a_command_that_was_lost_is_said_once_more(tmp_path, answers):
    lab = lab_(tmp_path, everybody=False)
    real, lost = lab.board.command, []

    def once(line):
        if line == MEASURE and not lost:
            lost.append(line)
            return lab.board._status() if answers else None
        return real(line)
    lab.board.command = once
    on(lab, 18)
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
    assert now(fitted) == "still"


BAD = [{"score": float("nan")}, {"score": "37"}, {"score": True}, {"score": -1}, {"score": 1001},
       {"score": 1e400}, {"score": None}, {"score": [5]}, {"n": -5}, {"n": "x"}, {"n": None},
       {"n": 1e400}, {"b": 5}, {"b": "x"}, {"b": None}]


def test_odd_lines_are_no_samples_and_do_no_harm(tmp_path, caplog):
    lab = lab_(tmp_path, everybody=False)
    lab.air.radios[sim.ROUTER].on = False                     # no good line comes from the board
    on(lab)
    for _ in range(4 * 31):
        for bad in BAD:
            lab.engine.feed({"t": "guard_motion", "b": sim.ROUTER, "n": 5, "score": 300, **bad})
        for kind in ("guard_lines", "guard_who", "guard_shape"):
            lab.engine.feed({"t": kind, "l": [[900, "x", None, {}], [0, 5]],
                             "w": [[1, 2, 3, 4, 5]]})
        lab.run(.25)
    assert now(lab) == "unsure" and "failed" not in caplog.text


def test_a_flood_of_lines_does_not_change_the_answer(tmp_path):
    lab = on(lab_(tmp_path, everybody=False), 85)
    limit = part(lab).run.lines.all["router"].fit.limit
    for score in (0, int(1.2 * limit)):
        for _ in range(4000):
            lab.engine.feed({"t": "guard_motion", "b": sim.ROUTER, "n": 5, "score": score,
                             "rssi": -53})
        lab.run(1)
        assert now(lab) == "still"                           # one second is one second


def test_headlines_fit_and_every_state_has_its_reason():
    for headline, why in [words.IS_OFF, *words.PAUSED.values()]:
        assert 0 < len(headline) <= 34 and why.endswith(".")
    for name, (state, headline, why, _level) in words.RUNNING.items():
        assert 0 < len(headline) <= 34 and (why or state == "ok"), name
    for text in words.HINTS.values():
        assert text.endswith(".") and len(text) < 200


def test_a_long_run_costs_little_and_keeps_little(tmp_path):
    lab = on(lab_(tmp_path), 60)
    began = time.process_time()
    lab.run(300)
    for _ in range(3700):                                     # an hour without lines
        lab.steady, lab.time = lab.steady + 1, lab.time + 1
        part(lab).tick(lab.time)
    assert time.process_time() - began < 60
    run = part(lab).run
    assert len(run.curve) == 60 and len(run.hour.minutes()) == 60
    assert set(run.lines.all) == {"router"}                   # all others have left


def test_a_day_in_which_nobody_uses_it_costs_nothing(tmp_path):
    lab = lab_(tmp_path)
    one, began = part(lab), time.process_time()
    for _ in range(86400):
        lab.steady, lab.time = lab.steady + 1, lab.time + 1
        one.tick(lab.time)
    assert time.process_time() - began < 10 and one.run is None
    assert not asked(lab) and not pings(lab)


# --------------------------------------------------------------------------- #
# whom it leaves alone, and another place
# --------------------------------------------------------------------------- #
UNSEEN = "192.0.2.77"


def test_who_is_left_alone_by_his_hardware_address_is_found_by_no_way(tmp_path):
    """No scan knows him, and he has got a new address since the last one."""
    lab = lab_(tmp_path)
    lab.known = replace(lab.known, devices=tuple(
        d for d in lab.known.devices if d.mac != sim.CAMERA))
    settings.save(lab.config, leave_alone=[sim.CAMERA, sim.LAMP])
    lab.table = {"192.0.2.1": sim.ROUTER, UNSEEN: sim.CAMERA, "192.0.2.78": sim.LAMP,
                 "192.0.2.79": sim.LAMP}
    facts(lab)
    on(lab, 30)
    looked = part(lab).asker.looked
    assert not {UNSEEN, "192.0.2.78", "192.0.2.79", "192.0.2.30"} & {*looked, *pings(lab)}
    assert "192.0.2.1" in pings(lab)


def test_no_address_is_tried_while_nobody_knows_where_he_is(tmp_path):
    lab = lab_(tmp_path)
    lab.known = replace(lab.known, devices=())
    settings.save(lab.config, leave_alone=[sim.CAMERA])
    lab.table = {"192.0.2.1": sim.ROUTER}
    facts(lab)
    on(lab, 30)
    assert part(lab).asker.looked == [] and pings(lab) == ["192.0.2.1"]
    lab.table[UNSEEN] = sim.CAMERA                            # now it is known
    lab.run(12)
    assert len(part(lab).asker.looked) > 200 and UNSEEN not in part(lab).asker.looked


def turned(lab):
    """As if somebody had looked round and taught."""
    p = part(lab)
    p.place.directions = Directions({x.ident: 90.0 for x in p.run.lines.all.values()}, looked=True)
    p.place.north, p.teacher.here = 10.0, True
    lab.run(1)
    assert view(lab)["looked"]
    return p


def test_in_another_network_nothing_of_the_old_place_is_said(tmp_path):
    lab = on(lab_(tmp_path), 60)
    p = turned(lab)
    lab.air.radios[OTHER] = replace(lab.air.radios[sim.ROUTER], mac=OTHER)
    facts(lab, link=replace(lab.home.link, bssid=OTHER), router=("192.0.2.1", OTHER))
    v = view(lab)
    assert not v["looked"] and p.place.north is None and p.teacher.here is None
    assert not any(q["known"] for q in v["map"]["points"])


def test_another_access_point_of_the_same_network_keeps_the_directions(tmp_path):
    lab = on(lab_(tmp_path), 60)
    p = turned(lab)
    lab.air.radios[OTHER] = replace(lab.air.radios[sim.ROUTER], mac=OTHER)
    link(lab, bssid=OTHER)
    assert view(lab)["looked"] and p.place.north == 10.0 and p.teacher.here is None


@pytest.mark.parametrize("db, kept", [(0, True), (-20, False)])
def test_a_box_that_was_moved_while_it_was_off_forgets_its_directions(tmp_path, db, kept):
    lab = on(lab_(tmp_path), 80)
    turned(lab)
    assert lab.ask("motion", "off").ok
    for radio in lab.air.radios.values():
        radio.rssi += db
    on(lab, 90)
    assert part(lab).place.directions.any is kept


def test_begin_anew_forgets_the_curve_and_not_the_place(fitted):
    """What is usual on each line is learned again. The box has not been carried by that, so the directions stay."""
    fitted.air.scene("movement")
    fitted.run(5)
    p, before = turned(fitted), part(fitted).run
    fitted.air.scene("still")
    assert fitted.ask("motion", "anew").ok and p.run is not before
    v = view(fitted)
    assert v["now"] == "begins" and p.teacher.here is None
    fitted.run(10)
    assert now(fitted) == "still" and pulse(fitted)["moved"] is None and fitted.board.motion
    assert view(fitted)["looked"] and p.place.north == 10.0
    fitted.ask("motion", "off")
    assert not fitted.ask("motion", "anew").ok                # it never starts it


def test_an_older_addition_can_look_round_for_the_router(tmp_path):
    lab = lab_(tmp_path, everybody=False)
    on(lab, 20)
    assert lab.ask("motion", "round").ok
    lab.run(30)
    assert view(lab)["round"]["of"] == 1
