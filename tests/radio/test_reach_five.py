# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The reach test on both bands: a second value for each spot, who measures it, and that nothing
changes where nobody can."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core import airsearch, bands, ear
from core.radio import reach_book, reach_five, reach_words as W
from core.radio.known import Point
from core.radio.link import Reading
from core.radio.part_reach import ReachPart
from core.radio.reach_five import Choice, Look
from core.radio.reach_listen import Listener, Order
from core.radio.reach_math import Ear, Tuner
from tests.core.iw_world import CHIP, NANO, STICK_24, World
from tests.radio import simboard as sim
from tests.radio import test_reach_live as live
from tests.radio.helpers import home
from tests.radio.reach_walk import WalkLab, walks_end  # noqa: F401
from tests.radio.test_reach_live import begin, no_board, points, running, spot, stored

HIGH, OTHER = "00:00:5E:00:53:05", "00:00:5E:00:53:99"     # our radio on 5 GHz; a stranger
POINT = Point(HIGH, sim.OWN_NAME, 36, "router")


class Air5:
    """What ``airsearch.search`` finds on 5 GHz at the moment, and what it was asked."""

    def __init__(self, monkeypatch) -> None:
        self.there = {HIGH: (36, -61), OTHER: (36, -40)}
        self.asked, self.works, self.ago = [], True, 0.1
        monkeypatch.setattr(airsearch, "search", self.search)
        monkeypatch.setattr(reach_five.time, "sleep", lambda s: None)

    def search(self, config, channels=(), stopping=lambda: False, **_more):
        self.asked.append(tuple(channels))
        if not self.works:
            return airsearch.Search((), "", (), "", "The adapter is in use.", ())
        rows = tuple(airsearch.Found(mac, sim.OWN_NAME if mac == HIGH else "Next door", c,
                                     bands.mhz(c), dbm, "WPA2", False, ago=self.ago)
                     for mac, (c, dbm) in self.there.items() if c in channels)
        return airsearch.Search(rows, "wlan0", ("5",), "", "", tuple(sorted(channels)))


@pytest.fixture
def air5(monkeypatch):
    return Air5(monkeypatch)


@pytest.fixture
def pi(tmp_path, monkeypatch):
    """The box is connected with a stick of its own; the test plugs in the rest."""
    world = World(tmp_path / "w", monkeypatch)
    world.plug("wlan9", STICK_24, linked=True)
    return world


def look(there=(POINT,), wide=False, ours=lambda h: [], **more):
    return reach_five.look(None, there, ours, wide, lambda: False, **more)


def walk(tmp_path, *, high=True, outside=False):
    """With a free USB adapter that hears 2.4 GHz, and whatever the test has plugged in."""
    lab = no_board(WalkLab(tmp_path, ReachPart).run(1))
    if high:
        points(lab, POINT)
    return begin(lab, outside=outside)


# --------------------------------------------------------------------------- who measures it
def test_who_measures_5_ghz(tmp_path, pi):
    config = live.Lab(tmp_path).config
    assert reach_five.choose(config, [6], [36], False) == Choice("", "none")
    pi.plug("wlan1", STICK_24)
    assert reach_five.choose(config, [6], [36], False) == Choice("", "none")
    assert reach_five.choose(config, [6], [36], True) == Choice("link")
    pi.plug("wlan2", NANO)                                 # an ear, which never searches
    assert reach_five.choose(config, [6], [36], False) == Choice("adapter")
    assert reach_five.choose(config, [6], [], False) == Choice("", "none")     # where is it?
    pi.plug("wlan0", CHIP)
    assert reach_five.choose(config, [6], [36], True) == Choice("search")
    assert reach_five.choose(config, [6], [], False) == Choice("search")


def test_an_adapter_that_carries_the_connection_does_not_search(tmp_path, pi):
    config = live.Lab(tmp_path).config
    pi.unplug("wlan9")
    pi.plug("wlan0", CHIP, linked=True)
    assert reach_five.choose(config, [6], [36], False) == Choice("", "busy")
    assert reach_five.choose(config, [6], [36], True) == Choice("link")


# --------------------------------------------------------------------------- one look
def test_only_our_own_access_points_count_and_only_their_channels_are_asked(air5):
    assert look() == Look(True, -61) and air5.asked == [(36,)] * 3


def test_what_was_heard_in_the_last_room_does_not_count_here(air5):
    air5.ago = 4.0
    assert look() == Look(True, None)


def test_a_search_that_did_not_work_says_nothing(air5):
    air5.works = False
    assert look() == Look(False)


def test_who_was_not_found_where_it_was_is_looked_for_everywhere(air5, monkeypatch):
    moved = replace(POINT, channel=100)
    air5.there = {HIGH: (100, -66)}
    monkeypatch.setattr(reach_five.known, "home", lambda config: "now")
    assert look() == Look(True, None)
    air5.asked.clear()
    assert look(wide=True, ours=lambda h: [moved, Point(sim.ROUTER, "", 6)]) \
        == Look(True, -66, (moved,))
    assert air5.asked == [tuple(bands.on("5")), (100,), (100,)]


def test_without_an_own_access_point_at_5_ghz_nobody_searches_for_one_at_every_spot(air5):
    assert look(()) == Look(False) and not air5.asked


# --------------------------------------------------------------------------- a walk
def test_every_spot_has_a_value_for_each_band(tmp_path, pi, air5):
    pi.plug("wlan0", CHIP)
    lab = walk(tmp_path)
    assert running(lab)["five"] and running(lab)["no_five"] == ""
    first = spot(lab)
    assert first["word"] == "Strong" and first["five"] == "strong, -61 dBm"
    air5.there[HIGH] = (36, -84)
    assert spot(lab)["five"] == "weak, -84 dBm"
    del air5.there[HIGH]
    last = spot(lab)
    assert (last["word"], last["five"]) == ("Strong", "not heard")
    answer = lab.ask("reach", "finish")
    assert answer.words == "Strong at all 3 spots"         # the word is that of 2.4 GHz
    lab.run(1)
    kept, = stored(lab)["tests"]
    assert [(s["five"], s["five_on"]) for s in kept["spots"]] == [
        (-61, True), (-84, True), (None, True)]
    assert (kept["five"], kept["high"], kept["channels"]) == ("search", [36], [6])
    done = lab.view("reach")["last"]
    assert done["bands"] == {"2.4": "listened", "5": "searched"}
    assert done["notes"][0] == "5 GHz was not heard at spot 3: devices there need 2.4 GHz. " \
                               "5 GHz is weak at spot 2."
    assert "compare each band only with itself" in " ".join(done["notes"])


def test_nothing_changes_where_nobody_hears_5_ghz(tmp_path, pi, air5):
    pi.plug("wlan1", STICK_24)
    lab = walk(tmp_path)
    assert running(lab)["no_five"] == W.WHY_5["none"] and not running(lab)["five"]
    assert spot(lab, 7)["five"] == ""                      # and it takes as long as ever
    lab.ask("reach", "finish")
    done = lab.view("reach")["last"]
    assert done["bands"] == {"2.4": "listened", "5": "none"} and not air5.asked
    assert "only at 2.4 GHz" in " ".join(done["notes"])


def test_where_ours_is_on_5_ghz_is_found_out_before_the_first_spot(tmp_path, pi, air5,
                                                                   monkeypatch):
    pi.plug("wlan0", CHIP)
    now = replace(home(), points={**home().points, HIGH: POINT})
    monkeypatch.setattr(reach_five.known, "home", lambda config: now)
    lab = walk(tmp_path, high=False)
    assert air5.asked == [tuple(bands.on("5"))]
    assert spot(lab)["five"] == "strong, -61 dBm"
    assert air5.asked[1:] == [(36,)] * 3 and lab.engine.parts["reach"]._test["high"] == [36]


def test_a_router_without_5_ghz_is_not_searched_for_at_every_spot(tmp_path, pi, air5,
                                                                  monkeypatch):
    pi.plug("wlan0", CHIP)
    air5.there = {OTHER: (36, -40)}
    monkeypatch.setattr(reach_five.known, "home", lambda config: home())
    lab = walk(tmp_path, high=False)
    assert running(lab)["no_five"] == "Your Wi-Fi was not found at 5 GHz so far."
    assert [spot(lab, 7)["five"] for _ in range(3)] == [""] * 3
    assert len(air5.asked) == 1


def test_a_look_that_hangs_costs_no_spot(tmp_path, pi, air5):
    pi.plug("wlan0", CHIP)
    lab = walk(tmp_path)
    lab.hold.add("reach look")
    assert lab.ask("reach", "spot").ok
    lab.run(12)
    assert running(lab)["listening"]                       # it still waits
    lab.run(8)
    shown = running(lab)["spots"][0]
    assert (shown["word"], shown["five"]) == ("Strong", "")


def test_a_scan_ends_the_spot_on_both_bands_at_once(tmp_path, pi, air5):
    pi.plug("wlan0", CHIP)
    lab = walk(tmp_path)
    lab.hold.add("reach look")
    assert lab.ask("reach", "spot").ok
    lab.run(1)
    lab.scan = live.SCAN
    lab.run(1)
    shown = running(lab)["spots"][0]
    assert (shown["state"], shown["five"]) == ("failed", "")


def test_a_late_look_does_not_count_for_the_next_spot(tmp_path, pi, air5):
    pi.plug("wlan0", CHIP)
    lab = walk(tmp_path)
    lab.hold.add("reach look")
    assert lab.ask("reach", "spot").ok
    lab.run(2)
    lab.ask("reach", "undo")
    assert lab.ask("reach", "spot").ok
    lab.run(.5)
    work, done = lab.held["reach look"]
    lab.engine._jobs.pop("reach look")
    done(Look(True, -30), None)
    assert lab.engine.parts["reach"]._now.five is None


# --------------------------------------------------------------------------- the own connection
def linked(tmp_path, *, adapter=True, signal=-58, **more):
    lab = no_board(WalkLab(tmp_path, ReachPart).run(1))
    points(lab, POINT, link=replace(lab.home.link, bssid=HIGH, channel=36, mhz=5180))
    lab.reading = Reading(True, HIGH, signal=signal, inactive_ms=5, mhz=5180)
    if not adapter:
        lab.adapter = ""
    return begin(lab, **more)


def test_the_own_connection_at_5_ghz_measures_beside_the_adapter(tmp_path):
    lab = linked(tmp_path)
    shown = spot(lab)
    assert shown["signal"] is not None and shown["five"] == "strong, -58 dBm"
    lab.reading = Reading(True, HIGH, signal=-86, inactive_ms=5, mhz=5180)
    assert spot(lab)["five"] == "weak, -86 dBm"
    lab.reading = Reading(False)                           # it was weak, now it is gone
    assert spot(lab)["five"] == "not heard"
    lab.reading = Reading(True, sim.ROUTER, signal=-50, inactive_ms=5, mhz=2437)
    assert spot(lab)["five"] == ""                         # it has changed to the other band
    lab.ask("reach", "finish")
    assert lab.view("reach")["last"]["bands"] == {"2.4": "listened", "5": "listened"}


def test_a_connection_that_is_the_only_ear_measures_the_band_it_is_on(tmp_path):
    lab = linked(tmp_path, adapter=False)
    shown = spot(lab, 8)
    assert (shown["state"], shown["word"], shown["about"]) == ("heard", "Strong", "only at 5 GHz")
    lab.reading = Reading(True, sim.ROUTER, signal=-71, inactive_ms=5, mhz=2437)
    lab.run(2)
    shown = spot(lab, 8)
    assert (shown["signal"], shown["five"]) == (-71, "")
    assert lab.ask("reach", "finish").ok


def test_a_connection_that_changes_to_5_ghz_on_the_way_goes_on_measuring(tmp_path):
    lab = no_board(live.alone(tmp_path))
    points(lab, POINT)
    assert spot(lab, 8)["signal"] == -61 and running(lab)["no_five"]
    lab.reading = Reading(True, HIGH, signal=-72, inactive_ms=5, mhz=5180)
    lab.run(2)
    shown = spot(lab, 8)
    assert (shown["signal"], shown["five"], shown["word"]) == (None, "fair, -72 dBm", "Fair")
    assert running(lab)["no_five"] == ""


# --------------------------------------------------------------------------- one ear, both bands
def test_one_adapter_goes_back_and_forth(monkeypatch):
    clock, tuned, sent = [100.0], [], {6: -60, 36: -73}
    monkeypatch.setattr("core.radio.adapter.tune",
                        lambda iface, c, width=20: tuned.append(c) or True)

    def tap(iface, each, stopping, *, beacons=False, turn=lambda: None, **_more):
        while not stopping():
            clock[0] += 0.1
            on = listener._channel
            if on in sent:
                mac = HIGH if on == 36 else sim.ROUTER
                each(ear.Frame(clock[0], mac, sim.EVERYBODY, sent[on],
                               ear.Beacon(sim.OWN_NAME, on, .1024, True, 0, 0), channel=on))
            turn()
    monkeypatch.setattr(ear, "tap", tap)
    own, name = {sim.ROUTER, HIGH}.__contains__, (sim.OWN_NAME,).__contains__
    listener = Listener(Ear(own, name), Tuner([6], 100.0), lambda: clock[0],
                        lambda: clock[0] > 112 and not listener._busy,
                        (Ear(own, name), Tuner([36], 100.0, bands.on("5"))))
    assert listener.seconds() == 6.0
    listener.order = Order(1, 104.0)
    listener.run("wlan1", 36)
    number, said = listener.said.get_nowait()
    assert number == 1 and (said["signal"], said["ap"], said["why"]) == (-60, sim.ROUTER, "")
    assert (said["five"], said["five_on"]) == (-73, True)
    assert {6, 36} == set(tuned)


def test_an_adapter_for_both_bands_does_the_whole_walk_alone(tmp_path, monkeypatch, pi):
    pi.plug("wlan1", NANO)
    lab = walk(tmp_path)
    assert running(lab)["five"] and lab.engine.parts["reach"]._listener.high is not None
    # The simulated air has only 2.4 GHz, so 5 GHz was not heard once: that is no result.
    assert spot(lab)["five"] == ""
    lab.ask("reach", "finish")
    assert lab.view("reach")["last"]["bands"] == {"2.4": "listened", "5": "none"}


# --------------------------------------------------------------------------- the book and the words
def test_a_walk_from_before_5_ghz_is_read_as_one_of_2_4():
    old = {"id": 3, "began": 5.0, "end": 9.0, "network": "Lab-WiFi", "channels": [6],
           "spots": [{"at": 6.0, "signal": -60, "ap": sim.ROUTER}]}
    test, = reach_book.clean({"next": 4, "tests": [old]})["tests"]
    assert (test["five"], test["five_why"], test["high"]) == ("", "", [])
    assert (test["spots"][0]["five"], test["spots"][0]["five_on"]) == (None, False)
    assert W.finished(test)["bands"] == {"2.4": "listened", "5": "none"}
    assert "only at 2.4 GHz" in " ".join(W.finished(test)["notes"])


@pytest.mark.parametrize("five", ["-60", 5, -500, True, 0])
def test_an_absurd_number_for_5_ghz_leaves_the_spot_out(five):
    bad = {"id": 3, "began": 5.0, "spots": [{"at": 6.0, "signal": -60, "five": five}]}
    assert reach_book.clean({"running": bad})["running"]["spots"] == []


def test_what_is_written_down_comes_back_and_nothing_strange():
    test = {"id": 3, "began": 5.0, "end": 9.0, "five": "search", "high": [100, 36, 6, "x", 36],
            "spots": [{"at": 6.0, "signal": -60, "five": -71}]}
    once = reach_book.clean({"tests": [test]})
    assert once["tests"][0]["high"] == [36, 100] and once["tests"][0]["spots"][0]["five_on"]
    assert reach_book.clean(once) == once
    assert reach_book.clean({"tests": [{**test, "five": "magic"}]})["tests"][0]["five"] == ""


def both(*pairs, **more):
    from tests.radio.test_reach_words import spots, walk as made
    rows = [{**s, "five": five, "five_on": True}
            for s, (_, five) in zip(spots(*(two for two, _ in pairs)), pairs)]
    return {**made(-60, **more), "five": "search", "high": [36], "spots": rows}


@pytest.mark.parametrize("pairs, said", [
    (((-50, -55), (-60, -66)), "5 GHz is not weak at any spot where it was measured."),
    (((-50, -55), (-60, None), (-70, None)),
     "5 GHz was not heard at spots 2 and 3: devices there need 2.4 GHz."),
    (((-50, -55), (-60, -80)), "5 GHz is weak at spot 2."),
    (((-50, -55), (None, None)), "")])
def test_what_a_walk_says_about_5_ghz(pairs, said):
    assert W.at_5(both(*pairs)) == said


def test_outside_it_only_says_where_it_was_heard():
    assert W.at_5(both((-50, -55), (-60, None), outside=True)) == \
        "At 5 GHz it was heard at 1 of 2 spots."


def test_a_spot_that_only_5_ghz_reaches_is_not_compared_with_the_others():
    test = both((-45, -50), ("high", -80), (-48, -55))
    assert W.headline(test) == "Weak at 1 of 3 spots"
    assert "falls" not in W.advice(test)
    assert "falls" in W.advice(both(("high", -45), ("high", -60), ("high", -82)))
