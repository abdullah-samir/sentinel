# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The movement radar with both ears: the sensor board on 2.4 GHz and the Pi's own Wi-Fi chip on
5 GHz. Whatever happens to one of them, the other one goes on, and the chip comes back."""
from dataclasses import replace

import pytest

from core import airsearch
from core.radio import motion_words as words, settings
from core.radio.known import Link
from core.radio.measure import NOT_THERE
from core.radio.motion_sure import FIVE_ALONE, NO_FIVE
from core.radio.part_motion import MotionPart
from tests.radio import simboard as sim, simwaves
from tests.radio.helpers import Lab
from tests.radio.simfive import CHANNEL, HIGH, Radio, SimMeasurer, both
from tests.radio.simsignals import answer, line, real
from tests.radio.test_motion_stays import again


def lab_(root, *, there=True, **more) -> Lab:
    lab = Lab(root, MotionPart, addition=True, **more)
    lab.five.there = there
    lab.home = both(lab.home)
    lab.five.radios[sim.CAMERA] = Radio(20, -60)
    del lab.air.radios[sim.CAMERA]                             # it is on 5 GHz only
    lab.signals.says = calm
    return lab.run(8)


def calm(lab, **more) -> dict:
    """The chain knows every line that it gets waves of, and nothing moves but what is named."""
    rows = lab.signals.rows
    heard = {r.line for r in rows if r.t > rows[-1].t - 3}
    return answer({k: line() for k in lab.signals.told if k in heard} | more)


@pytest.fixture
def lab(tmp_path) -> Lab:
    lab = lab_(tmp_path)
    assert lab.ask("motion", "on").ok
    return lab.run(25)


def view(lab) -> dict:
    return lab.view("motion")


def lines(lab) -> dict:
    return lab.engine.parts["motion"].run.lines.all


def on(lab, band) -> set:
    return {x.name for x in lines(lab).values() if x.band == band and x.lately}


# --- both by default -----------------------------------------------------------------------------
def test_both_ears_join_by_themselves_and_each_line_knows_its_band(lab):
    v = view(lab)
    assert lab.five.wanted == [CHANNEL] and v["bands"]["of"] == "both"
    assert v["bands"]["five"]["state"] == "on"
    assert v["bands"]["five"]["say"] == "On 5 GHz it listens on channel 36: 30 measurements a second."
    assert {"camera", sim.OWN_NAME} <= on(lab, "5") and {"Router", "lamp"} <= on(lab, "2.4")
    bands = {p["name"]: p["band"] for p in v["map"]["points"]}
    assert bands["camera"] == "5" and bands["Router"] == "2.4"
    assert v["bands"]["lines"] == {b: sum(x == b for x in bands.values()) for b in ("2.4", "5")}
    assert "Built-in Wi-Fi on 5 GHz" in v["helping"]


def test_who_is_heard_on_5_ghz_is_asked_and_his_waves_reach_the_chain_with_their_length(lab):
    key = next(k for k, x in lines(lab).items() if x.name == "camera")
    assert lab.signals.told[key.upper()]["wave"] == pytest.approx(.0579, abs=1e-4)
    assert key not in lab.signals.told
    mine = [r for r in lab.signals.rows if r.line == key.upper()]
    assert len(mine) > 5 and all(b.t >= a.t for a, b in zip(mine, mine[1:]))
    others = [r for r in lab.signals.rows if r.line == "router"]
    assert abs(mine[-1].t - others[-1].t) < 1, "one clock for both"
    assert sim.CAMERA in lab.air.asked
    assert {r.how for r in mine} == {"t"}
    lab.five.radios[sim.CAMERA].wide = 80
    lab.run(3)
    assert [r.how for r in lab.signals.rows if r.line == key.upper()][-1] == "w", \
        "frames of another width are another kind of frame"


def test_what_is_said_of_a_line_of_5_ghz_comes_back_to_it(lab):
    key = next(k for k, x in lines(lab).items() if x.name == "camera")
    lab.signals.says = lambda lab: calm(lab, **{key.upper(): line(80, .99)})
    lab.run(3)
    v = view(lab)
    assert v["now"] == "moving" and lines(lab)[key].share > .5
    points = {p["key"]: p for p in v["map"]["points"]}
    assert points[key]["used"] and key.upper() not in points


def test_who_is_in_no_book_is_a_light_until_he_has_answered_the_pi(lab):
    new = sim.CAMERA[:-2] + "77"
    lab.five.radios[new] = Radio(20, -60)
    lab.run(5)
    assert [x.kind for x in lines(lab).values() if x.band == "5" and x.name.startswith("Light")]
    lab.engine.parts["motion"].neighbours = lambda: {"192.0.2.77": new}
    lab.run(70)
    [line] = [x for x in lines(lab).values() if x.ident == new.lower()]
    assert line.kind != "light" and line.band == "5" and line.ip == "192.0.2.77" and line.lately
    assert not [x for x in lines(lab).values() if x.band == "5" and x.kind == "light"]


# --- without it --------------------------------------------------------------------------------------
def test_without_the_program_the_radar_is_as_before_with_one_plain_sentence(tmp_path):
    lab = lab_(tmp_path, there=False)
    assert lab.ask("motion", "on").ok
    lab.run(20)
    v = view(lab)
    assert v["now"] in ("still", "unsure") and v["bands"]["five"]["say"] == NOT_THERE
    assert lab.five.wanted == [] and v["bands"]["lines"]["5"] == 0
    assert all(x["band"] == "2.4" for x in v["map"]["points"])


def test_the_channel_is_looked_for_when_nobody_knows_it(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(airsearch, "search", lambda config, channels, stopping: asked.append(
        channels) or setattr(lab, "home", both(lab.home)))
    lab = lab_(tmp_path)
    lab.home = replace(lab.home, points={sim.ROUTER: lab.home.points[sim.ROUTER]})
    lab.run(60)
    lab.hold = {"motion-five"}
    lab.ask("motion", "on")
    lab.run(3)
    assert view(lab)["bands"]["five"]["say"] == words.FIVE_SEARCHES and lab.five.wanted == []
    lab.finish("motion-five")
    lab.run(60)
    assert len(asked) == 1 and CHANNEL in asked[0] and 6 not in asked[0]
    assert lab.five.wanted == [CHANNEL] and view(lab)["bands"]["five"]["state"] == "on"


def test_a_router_that_has_moved_is_found_again(lab, monkeypatch):
    monkeypatch.setattr(airsearch, "search", lambda *a: setattr(lab, "home", both(lab.home, 149)))
    lab.five.channel = 149
    lab.run(60)
    assert lab.five.wanted == [CHANNEL, 149]
    assert view(lab)["bands"]["five"]["channel"] == 149 and "camera" in on(lab, "5")


def test_two_own_access_points_that_change_places_do_not_make_the_chip_start_again(lab):
    two = {**lab.home.points, "02:00:00:00:00:F5": replace(
        lab.home.points[HIGH], bssid="02:00:00:00:00:F5", channel=149)}
    turned = dict(reversed(two.items()))
    for n in range(12):
        lab.home = replace(lab.home, points=turned if n % 2 else two)
        lab.run(5)
    assert lab.five.wanted == [CHANNEL]
    lab.five.channel = 149
    lab.run(70)
    assert lab.five.wanted == [CHANNEL, 149], "but to one that stays the first it goes"


# --- one of them falls ------------------------------------------------------------------------------
def test_the_board_falls_and_the_radar_goes_on_with_5_ghz(lab):
    lab.plugged = False
    seen = [view(lab.run(1))["now"] for _ in range(40)]
    assert "paused" not in seen and lab.five.wanted == [CHANNEL]
    assert on(lab, "2.4") == set() and "camera" in on(lab, "5")
    assert sim.CAMERA in lab.air.asked, "and it is still asked"
    lab.plugged = True
    lab.run(30)
    assert "lamp" in on(lab, "2.4") and "camera" in on(lab, "5")


def test_the_board_restarts_and_nobody_notices(lab):
    seen = []
    for _ in range(3):
        lab.board.hang()
        seen += [view(lab.run(.5))["now"] for _ in range(16)]
    assert "paused" not in seen and lab.engine.parts["motion"].run.falls


def test_the_chip_falls_and_the_board_goes_on(lab):
    lab.five.why = "The built-in Wi-Fi went away while it measured."
    lab.run(16)
    v = view(lab)
    assert v["now"] != "paused" and {"Router", "lamp"} <= on(lab, "2.4") and not on(lab, "5")
    assert v["bands"]["five"]["state"] == "waits"
    assert v["bands"]["five"]["say"].startswith(lab.five.why)


def test_it_begins_without_the_board(tmp_path):
    lab = lab_(tmp_path)
    lab.plugged = False
    lab.run(3)
    assert view(lab)["can"], view(lab)
    assert lab.ask("motion", "on").ok
    lab.run(25)
    assert view(lab)["now"] != "paused" and "camera" in on(lab, "5")
    lab.plugged = True
    lab.run(40)
    assert "lamp" in on(lab, "2.4")


def test_without_the_board_and_without_the_chip_it_says_what_is_missing(tmp_path):
    lab = lab_(tmp_path, there=False)
    lab.plugged = False
    lab.run(3)
    assert not view(lab)["can"] and not lab.ask("motion", "on").ok


# --- the chip comes back ------------------------------------------------------------------------------
def test_a_scan_gets_the_chip_and_afterwards_it_goes_on(lab):
    lab.scan = {"id": "run-2"}
    lab.run(2)
    assert lab.five.wanted == [CHANNEL, None] and view(lab)["now"] == "paused"
    lab.scan = None
    lab.run(12)
    assert lab.five.wanted == [CHANNEL, None, CHANNEL] and "camera" in on(lab, "5")


def test_a_box_that_has_lost_its_connection_gets_the_chip_back(lab):
    home = lab.home
    lab.home, lab.engine._due["facts"] = replace(home, router=("", ""), link=None), 0
    lab.run(20)
    assert lab.five.wanted == [CHANNEL], "only for a moment: nothing changes"
    lab.run(40)
    assert lab.five.wanted == [CHANNEL, None]
    assert view(lab)["bands"]["five"]["say"] == words.FIVE_OFFLINE
    lab.home, lab.engine._due["facts"] = home, 0
    lab.run(30)
    assert lab.five.wanted == [CHANNEL, None, CHANNEL] and "camera" in on(lab, "5")


@pytest.mark.parametrize("end", ["off", "stop", "calm"])
def test_however_the_radar_ends_the_chip_goes_back(lab, end):
    part = lab.engine.parts["motion"]
    lab.ask("motion", "off") if end == "off" else getattr(part, end)()
    assert lab.five.wanted == [CHANNEL, None]


@pytest.mark.parametrize("power", [False, True])
def test_after_a_restart_of_the_program_or_the_box_both_ears_go_on(lab, power):
    keys = {x.name: k for k, x in lines(lab).items() if x.band == "5"}
    lab.run(90)
    if power:
        lab.five = SimMeasurer(lab)                          # nothing could say goodbye
        lab.five.there, lab.five.radios[sim.CAMERA] = True, Radio(20, -60)
    again(lab, power=power)
    lab.signals.says = calm
    lab.run(60)
    v = view(lab)
    assert v["now"] not in ("off", "paused") and lab.five.wanted[-1] == CHANNEL
    assert {"camera", sim.OWN_NAME} <= on(lab, "5") and "lamp" in on(lab, "2.4")
    assert {x.name: k for k, x in lines(lab).items() if x.band == "5"} == keys, "the same places"


# --- which bands count ----------------------------------------------------------------------------------
def test_the_switch(lab):
    assert not lab.ask("motion", "bands", of="6").ok and not lab.ask("motion", "bands").ok
    assert lab.ask("motion", "bands", of="2.4").words == words.BANDS["2.4"]
    lab.run(2)
    assert lab.five.wanted == [CHANNEL, None]
    assert {x.band for x in lines(lab).values()} == {"2.4"} and view(lab)["bands"]["of"] == "2.4"
    assert view(lab)["bands"]["five"]["say"] == ""
    assert lab.ask("motion", "bands", of="5").ok
    lab.run(14)
    assert {x.band for x in lines(lab).values()} == {"5"} and view(lab)["now"] != "paused"
    assert not lab.board.waves_until > lab.board.now, "the board measures for nobody"
    assert "Sensor board" not in view(lab)["helping"]
    assert settings.load(lab.config).radar_bands == "5"
    lab.ask("motion", "bands", of="both")
    lab.run(20)
    assert {x.band for x in lines(lab).values()} == {"2.4", "5"}


def test_another_band_does_not_forget_the_last_movement(lab):
    key = next(k for k, x in lines(lab).items() if x.name == "lamp")
    lab.signals.says = lambda lab: calm(lab, **{key: line(80, .99)})
    lab.run(4)
    lab.signals.says = calm
    lab.run(15)
    run = lab.engine.parts["motion"].run
    before = run.moved
    assert before is not None
    lab.ask("motion", "bands", of="5")
    lab.run(12)
    assert run.moved == before


def test_a_box_that_is_connected_on_5_ghz_measures_its_own_router_there(tmp_path):
    lab = lab_(tmp_path)
    lab.home = replace(lab.home, link=Link("wlan9", HIGH, sim.OWN_NAME, CHANNEL, 5180, -50, True))
    lab.run(60)
    lab.ask("motion", "on")
    lab.run(25)
    router = lines(lab)["router"]
    assert router.band == "5" and router.lately and router.ident == HIGH.lower()
    assert "5 GHz" not in view(lab)["hint"] and sim.CAMERA in lab.air.asked


# --- what is said ---------------------------------------------------------------------------------------
def test_a_microwave_oven_does_not_silence_5_ghz(lab):
    part = lab.engine.parts["motion"]
    part._low_disturbed = lambda run: words.DISTURBED
    lab.run(3)
    v = view(lab)
    assert v["disturbed"] == "" and v["bands"]["say"] == words.LOW_DISTURBED
    assert not any(x.counts for x in lines(lab).values() if x.band == "2.4")
    lab.five.why = "The built-in Wi-Fi went away while it measured."
    lab.run(16)
    assert view(lab)["disturbed"] == words.DISTURBED, "now nobody can tell"


def test_nobody_has_measured_how_often_5_ghz_is_right_so_it_has_no_percentage(lab):
    key = next(k for k, x in lines(lab).items() if x.name == "camera").upper()
    moves = answer({"router": line(), key: line(80, .99)})
    moves["movers"]["board"] = .4
    lab.signals.says = moves
    lab.run(4)
    v = view(lab)
    assert v["now"] == "moving" and v["sure"]["word"] is None and v["sure_say"] == NO_FIVE
    moves = answer({key: line(80, .99), "router": line(70, .99)})
    moves["movers"]["board"] = 45.0
    lab.signals.says = moves
    lab.run(4)
    assert view(lab)["sure"]["word"], "the board's line shows it, too"


def test_when_nothing_moves_it_names_5_ghz_only_when_nothing_else_counts(lab):
    lab.run(5)
    assert view(lab)["now"] == "still" and "5 GHz" not in view(lab)["sure_say"]
    board = {k: line(learned=.1) for k, x in lines(lab).items() if x.band == "2.4"}
    lab.signals.says = lambda lab: calm(lab, **board)          # the board's lines still learn
    lab.run(5)
    assert "5 GHz" not in view(lab)["sure_say"]
    lab.ask("motion", "bands", of="5")
    lab.run(20)
    v = view(lab)
    assert v["now"] == "still" and v["sure"]["word"] is None and v["sure_say"] == FIVE_ALONE


# --- the real arithmetic ----------------------------------------------------------------------------------
def test_real_waves_of_5_ghz_alone_show_who_comes_in(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True, simple=False)
    lab.five.there, lab.home = True, both(lab.home)
    lab.five.radios = {HIGH: Radio(20, -50, True), sim.CAMERA: Radio(20), sim.LAMP: Radio(20)}
    walker = simwaves.Walker(way=((1.0, 3.0), (4.2, 2.0)), begin=165, end=200)
    lab.five.place = simwaves.Place({
        HIGH: simwaves.Device((4.5, 3.4, 1.2), 6.0), sim.LAMP: simwaves.Device((4.0, .8, 1.0), 4.0),
        sim.CAMERA: simwaves.Device((.6, 3.5, 1.5), 4.0)}, [walker], seed=5, long=simwaves.FIVE)
    real(lab, simwaves.Place({}, seed=5))
    settings.save(lab.config, radar_bands="5")
    lab.run(8)
    assert lab.ask("motion", "on").ok
    seen = []
    while lab.steady < 190:
        lab.run(1)
        seen.append((lab.steady, view(lab)["now"]))
    assert not [t for t, now in seen if t < 164.5 and now == "moving"]
    assert [now for t, now in seen if t > 168].count("moving") > 10, seen
