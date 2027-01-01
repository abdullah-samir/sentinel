# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radar's extra ears, wired up: whom they listen to, when they rest, whose line a wave belongs to,
and what the page is told. With real signed packets of invented ears (``simear.py``)."""
from __future__ import annotations

import threading

import pytest

from core import device_names
from core.radio import motion_ear_words as words, motion_lines, outpost_book as book_, settings
from core.radio.motion_lines import ROUTER
from core.radio.outpost_kit import Shown
from core.radio.part_motion import MotionPart
from tests.radio import simboard as sim
from tests.radio.earlab import EarLab, with_chain
from tests.radio.helpers import Lab
from tests.radio.simsignals import answer, line

EAR = "02:00:00:00:0B:01"
KITCHEN = {"b": "Kitchen"}


@pytest.fixture
def make(tmp_path, monkeypatch):
    with_chain(monkeypatch)

    def made(rooms=KITCHEN, on=True, seconds=20, deaf_to=(), **more) -> EarLab:
        """``deaf_to``: behind too many walls for the box."""
        lab = EarLab(tmp_path, rooms, **more)
        for mac in deaf_to:
            lab.air.radios[mac].on = False
        lab.run(5)
        if on:
            assert lab.ask("motion", "on").ok
            lab.run(seconds)
        return lab
    return made


def listened_to(lab: EarLab) -> set:
    return {mac for mac, _point in (lab.flat.outposts._who or {}).values()}


def heard(lab: EarLab, seconds: float = 3) -> set:
    """The keys of the lines whose waves come from the ears now."""
    lab.motion.signals.waves.clear()
    lab.run(seconds)
    return {key for key, _wave in lab.motion.signals.waves}


# --- without an ear -------------------------------------------------------------------------------
def test_without_an_ear_nothing_of_it_runs(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True).run(2)
    lab.ask("motion", "on")
    lab.run(20)                                    # the real signal chain here knows no ears
    part = lab.engine.parts["motion"]
    assert part.extra.out._thread is None and part.extra._who is None
    assert not any(t.name.startswith("radio-outposts") for t in threading.enumerate())
    view = lab.view("motion")
    assert view["ears"] == {"can": False, "full": False, "all": [], "box": None, "offer": [],
                            "leaving": [], "set": None}
    assert all("ear" not in p for p in view["map"]["points"])
    lab.engine.watch("motion")
    lab.run(1)
    assert "by_ear" not in lab.engine.pulses["motion"]


# --- whom they listen to ----------------------------------------------------------------------
def test_they_listen_to_what_stands_in_the_own_network_and_to_nobody_else(make):
    lab = make()
    assert listened_to(lab) == {sim.ROUTER, sim.LAMP, sim.CAMERA, EAR}
    assert dict(lab.flat.outposts._who.values())[sim.ROUTER] is True
    strangers = {r.mac for r in lab.air.radios.values()} - listened_to(lab)
    assert {sim.PHONE, sim.LAPTOP, sim.PI} <= strangers


def test_who_is_left_out_by_hand_is_not_listened_to(make):
    lab = make()
    lamp = lab.line(sim.LAMP)
    lab.ask("motion", "device", key=lamp.key, on=False)
    lab.run(3)
    assert sim.LAMP not in listened_to(lab)
    lab.ask("motion", "device", key=lamp.key, on=True)
    lab.run(3)
    assert sim.LAMP in listened_to(lab)


def test_a_number_belongs_to_one_device_for_good(make):
    lab = make()
    before = {mac: n for n, (mac, _point) in lab.flat.outposts._who.items()}
    lab.ask("motion", "off")
    lab.run(2)
    lab.table["192.0.2.77"] = "00:00:5E:00:53:77"          # somebody new has answered the box
    lab.ask("motion", "on")
    lab.run(20)
    after = {mac: n for n, (mac, _point) in lab.flat.outposts._who.items()}
    assert "00:00:5E:00:53:77" in after
    assert {mac: after[mac] for mac in before} == before


def test_a_line_that_the_chain_wants_closely_gets_a_beam_of_its_ear(make, monkeypatch):
    lab = make()
    lamp, chain = lab.line(sim.LAMP).key, lab.motion.signals
    monkeypatch.setattr(type(chain), "ear_beams", lambda self, lines: {"b": [lamp, "d99"], "x": [lamp]})
    lab.run(3)
    number = next(n for n, (mac, _p) in lab.flat.outposts._who.items() if mac == sim.LAMP)
    assert lab.flat.outposts._beams == {"b": [number]}


# --- whose line it is -----------------------------------------------------------------------------
def test_a_wave_goes_to_the_line_of_its_device(make):
    lab = make()
    assert {lab.line(sim.LAMP).key, lab.line(sim.CAMERA).key, ROUTER} == heard(lab)
    assert lab.motion.signals._ears == {"b": str(lab.ears.book["b"].id)}


def test_whom_only_an_ear_hears_is_a_line_too_and_lies_far_off(make, monkeypatch):
    monkeypatch.setattr(motion_lines, "LEAVE_S", 20)       # else it takes ten minutes
    lab = make(deaf_to=[sim.LAMP], seconds=30)
    lamp = lab.line(sim.LAMP)
    assert lamp.number is None and lamp.rssi is None and lamp.name == "lamp"
    assert (lamp.kind, lamp.ring, lamp.watched, lamp.counts) == ("fixed", 3, True, True)
    assert lamp.key in heard(lab)
    del lab.flat.ears["b"]
    lab.run(40)
    assert lab.line(sim.LAMP) is None                      # nobody hears it any more


def test_a_receipt_goes_to_its_access_point(make, monkeypatch):
    lab = make()
    number = next(n for n, (mac, _p) in lab.flat.outposts._who.items() if mac == sim.ROUTER)
    from core.radio.outposts import Heard
    wave = Heard("b", lab.steady, number, "n", -60, 0, 0, 11, b"\0" * 104, 0)
    monkeypatch.setattr(lab.flat.outposts, "take", lambda: [wave])
    lab.motion.signals.waves.clear()
    lab.run(1)
    assert set(lab.motion.signals.waves) <= {(ROUTER, wave)}


def test_an_ear_is_a_device_with_a_name_and_a_room(make):
    lab = make({"b": "Kitchen", "c": "Office"},
               rates={sim.ROUTER: 10, sim.LAMP: 6, EAR: 5, "02:00:00:00:0B:02": 5})
    line = lab.line(EAR)
    assert (line.name, line.kind) == ("Radar ear, Kitchen", "fixed")
    point = next(p for p in lab.view("motion")["map"]["points"] if p["key"] == line.key)
    assert (point["ear"], point["room"], point["name"]) == ("b", "Kitchen", "Radar ear, Kitchen")
    assert line.key in heard(lab)


# --- when they rest ------------------------------------------------------------------------------
def test_a_scan_makes_them_rest(make):
    lab = make()
    assert heard(lab)
    lab.scan = {"id": "scan-1"}
    lab.run(2)
    assert lab.flat.outposts._who is None and not heard(lab)
    sent = len([1 for _at, _ear, p in lab.flat.log if p[3:4] == b"w"])
    lab.run(10)
    assert len([1 for _at, _ear, p in lab.flat.log if p[3:4] == b"w"]) == sent     # not one wave
    lab.scan = None
    lab.run(5)
    assert heard(lab)


@pytest.mark.parametrize("why", ["off", "carried", "5"])
def test_they_rest_whenever_the_radar_does(make, monkeypatch, why):
    lab = make()
    if why == "off":
        lab.ask("motion", "off")
    elif why == "carried":
        monkeypatch.setattr(MotionPart, "_carried", lambda _self: True)
    else:
        settings.save(lab.config, radar_bands="5")
    lab.run(5)
    assert lab.flat.outposts._who is None and not lab.ears.hears


def test_the_radar_goes_on_with_the_ears_while_the_board_is_away(make):
    lab = make()
    lab.plugged = False
    lab.run(30)
    assert lab.view("motion")["now"] != "paused" and heard(lab)
    lab.flat.ears["b"].die()
    lab.run(30)
    assert lab.view("motion")["now"] == "paused"


def test_it_can_begin_without_the_board(make):
    lab = make(on=False)
    lab.plugged = False
    lab.run(5)
    assert lab.ask("motion", "on").ok
    lab.run(15)
    assert lab.view("motion")["now"] != "paused" and heard(lab)


def test_in_another_network_no_ear_is_there(make):
    lab = make()
    lab.flat.net = lab.flat.net._replace(router="02:00:00:00:99:01")
    lab.flat.outposts._wifi = lambda: "Another Wi-Fi"
    lab.run(20)
    row = lab.view("motion")["ears"]["all"][0]
    assert (row["state"], row["say"]) == ("silent", words.NOT_HERE)
    assert not heard(lab)


def test_the_end_of_the_program_ends_them(make):
    lab = make()
    lab.motion.stop()
    assert lab.flat.outposts._end and lab.kit.orders[-1] == ("stop",)


# --- one more, another room, none any more ------------------------------------------------------
def test_an_ear_gets_another_room(make):
    lab = make()
    assert not lab.ask("motion", "ears_place", letter="b", room=" ").ok
    assert not lab.ask("motion", "ears_place", letter="x", room="Office").ok
    answer = lab.ask("motion", "ears_place", letter="b", room="Office")
    assert answer.ok and "Office" in answer.words
    assert lab.view("motion")["ears"]["all"][0]["room"] == "Office"
    assert device_names.load(lab.config)[EAR.lower()] == lab.ears.names[EAR] == "Radar ear, Office"


def test_a_forgotten_ear_is_told_so_and_until_then_the_page_says_what_it_still_knows(make):
    lab = make()
    lab.flat.ears["b"].die()
    lab.run(30)
    answer = lab.ask("motion", "ears_forget", letter="b")
    assert answer.ok and "Kitchen" in answer.words and "password" in answer.words
    view = lab.view("motion")["ears"]
    assert view["all"] == [] and view["leaving"] == [words.leaving("Kitchen")]
    lab.run(3)
    assert lab.motion.signals._ears == {} and lab.flat.outposts._who is None
    lab.flat.ears["b"].begin(lab.steady)                   # it is plugged in once more
    lab.run(60)
    assert lab.flat.ears["b"].empty and lab.view("motion")["ears"]["leaving"] == []
    assert not lab.ask("motion", "ears_forget", letter="b").ok


def test_a_new_program_waits_until_all_is_well(make):
    lab = make()
    asked = []
    lab.ears._updates.turn = asked.append
    lab.run(3)
    assert set(asked) == {True}
    lab.kit.shown = Shown("writes", "It is being written.")
    asked.clear()
    lab.run(3)
    assert set(asked) == {False}
    lab.kit.shown, lab.scan = Shown("off", ""), {"id": "scan-1"}
    lab.run(1)
    asked.clear()
    lab.run(3)
    assert set(asked) == {False}


# --- the set-up ---------------------------------------------------------------------------------
def test_the_steps_come_from_the_kit_word_for_word(make):
    lab = make({}, on=False)
    assert lab.view("motion")["ears"]["set"] is None and lab.view("motion")["ears"]["can"]
    assert lab.ask("motion", "ears_add").ok
    lab.kit.shown = Shown("choose", "In which room?", "Lab-WiFi", "", "", (("Shop", "slow"),),
                          "ESP32-S3, 16 MB")
    lab.run(1)
    said = lab.view("motion")["ears"]["set"]
    assert (said["step"], said["say"], said["network"]) == ("choose", "In which room?", "Lab-WiFi")
    assert said["others"] == [["Shop", "slow"]] and said["place"] == ""
    lab.ask("motion", "ears_write", room="  Living   room ", network="Shop")
    assert lab.kit.orders[-1] == ("write", "Living room", "Shop")
    lab.kit.why = "This Wi-Fi cannot be used. Choose another one."
    answer = lab.ask("motion", "ears_write", room="Office", network=7)
    assert not answer.ok and answer.words == lab.kit.why
    assert lab.ask("motion", "ears_stop").ok and lab.kit.orders[-1] == ("stop",)
    assert not lab.ask("motion", "ears_nonsense").ok


def test_the_sensor_board_is_heard_by_the_kit(make, tmp_path):
    taps = []
    lab = Lab(tmp_path / "other", MotionPart)
    lab.engine.bridge.add_tap = taps.append
    lab.run(1)
    assert taps == [lab.engine.parts["motion"].extra.kit.sensor_said]


def test_is_the_place_good(make):
    lab = make(on=False)
    lab.kit.shown = Shown("there", "The ear in Kitchen is connected.", letter="b", room="Kitchen")
    lab.run(1)
    assert lab.view("motion")["ears"]["set"]["place"] == words.SWITCH_ON
    lab.ask("motion", "on")
    lab.run(20)
    assert lab.view("motion")["ears"]["set"]["place"] == words.IN_A_MINUTE
    lab.run(80)
    view = lab.view("motion")["ears"]
    assert view["set"]["good"] and view["set"]["place"].endswith("The place is good. " + words.WALK_NEXT)
    row = view["all"][0]
    # The laptop has not been moved for a while, so it counts as well; the ear does not hear it.
    assert (row["well"], row["of"], row["devices"]) == (3, 4, 3) and row["waves"] > 15


def test_a_bad_place_says_what_to_try(make):
    lab = make(rates={sim.ROUTER: 10}, seconds=90)
    row = lab.view("motion")["ears"]["all"][0]
    assert row["good"] is False and "Try another place" in row["place"]


def test_an_ear_without_power(make):
    lab = make()
    lab.flat.ears["b"].die()
    lab.run(60)
    row = lab.view("motion")["ears"]["all"][0]
    assert row["state"] == "silent" and row["say"].startswith("Nothing was heard of it for")
    assert row["since"] >= 45 and row["good"] is None


# --- what only an ear shows -----------------------------------------------------------------------
def test_the_page_says_which_ear_shows_it_and_gives_no_percentage(make):
    lab = make()
    ears, lines = lab.ears, lab.motion.run.lines.all
    said = ears.instead("moving", ["b"], lines, {})
    assert said.startswith("The ear in Kitchen shows it") and "no percentage" in said
    assert ears.instead("moving", [], lines, {}) == said, "calm again, and the word still stands"
    assert ears.instead("moving", ["b", ""], lines, {}) == "", "the box shows it, too"
    assert ears.instead("moving", [], lines, {}) == ""
    assert ears.instead("still", [], lines, {}) == ""
    assert ears.instead("moving", [], lines, {}) == "", "that was the movement before"
    for x in lines.values():
        x.share = 0.0
    assert ears.instead("still", [], lines, {k: "b" for k in lines}) == words.ONLY_EARS


def test_how_it_calculates_can_look_at_one_ear(make):
    lab = make()
    lamp, chain = lab.line(sim.LAMP).key, lab.motion.signals
    assert lab.ask("motion", "inside", key=lamp, ear="b").ok
    assert chain.worker.asked == "b" + lamp
    lab.ask("motion", "inside", key=lamp, ear="x")
    assert chain.worker.asked == lamp
    lab.signals.says = answer({ROUTER: line(), lamp: line(rate=0.0), "b" + lamp: line(rate=6.0)})
    lab.engine.watch("motion")
    lab.run(1)
    pulse = lab.engine.pulses["motion"]
    assert pulse["by_ear"] == {lamp: "b"} and pulse["heard_by"][lamp] == {"b": 6.0}
    assert "Ear in Kitchen" in lab.view("motion")["helping"]


def test_the_book_is_the_only_file_of_an_ear(make):
    """Nothing of an ear's key or of the Wi-Fi ever stands in what the page gets."""
    lab = make()
    key = book_.load(lab.config).ear("b").key
    text = repr(lab.view("motion"))
    assert key.hex() not in text and repr(key) not in text and EAR not in text


# --- a device of several lines -------------------------------------------------------------------
def test_an_ear_hears_lines_and_the_page_shows_devices(make):
    """What an ear hears is told for each line; how many devices it hears is counted as before, by line."""
    lab = make(seconds=70)
    lamp, camera = lab.line(sim.LAMP).key, lab.line(sim.CAMERA).key
    calm = lab.signals.says = answer({ROUTER: line(), lamp: line(), camera: line(rate=2.0), "b" + camera: line(rate=6.0)})
    before = lab.run(2).view("motion")["ears"]
    said = lab.ask("motion", "one", keys=[lamp, camera])
    assert said.ok
    lab.signals.says = answer({ROUTER: line(), lamp: line(), camera: line(rate=0.0), "b" + camera: line(60, .99, rate=6.0)})
    pulse = lab.watch("motion", 3)[-1]
    assert pulse["by_ear"] == {camera: "b"} and pulse["heard_by"][camera] == {"b": 6.0} and "" in pulse["heard_by"][lamp]
    assert pulse["chain"].keys() == {ROUTER, lamp} and pulse["chain"][lamp][0] == 60, "that line speaks for the device now"
    lab.signals.says = calm
    v = lab.run(2).view("motion")
    now = v["ears"]
    assert [(e["devices"], e["of"]) for e in now["all"]] == [(e["devices"], e["of"]) for e in before["all"]]
    assert now["box"]["devices"] == before["box"]["devices"]
    row = next(p for p in v["map"]["points"] if p["key"] == lamp)
    assert [x["key"] for x in row["one"]["lines"]] == [lamp, camera] and "ear" not in row
    assert listened_to(lab) >= {sim.LAMP, sim.CAMERA, sim.ROUTER}
    lab.ask("motion", "device", key=camera, on=False)
    lab.run(3)
    assert not listened_to(lab) & {sim.LAMP, sim.CAMERA}, "it is one device, so nobody listens to either"


def test_an_ear_that_is_bound_with_something_keeps_its_sign(make):
    lab = make({"b": "Kitchen", "c": "Study"}, rates={sim.ROUTER: 10, sim.LAMP: 6, EAR: 5, "02:00:00:00:0B:02": 5})
    ear = next(p["key"] for p in lab.view("motion")["map"]["points"] if p.get("ear") == "b")
    lamp = lab.line(sim.LAMP).key
    assert lab.ask("motion", "one", keys=[lamp, ear]).ok
    lab.run(1)
    row = next(p for p in lab.view("motion")["map"]["points"] if ear in [x["key"] for x in p.get("one", {}).get("lines", ())])
    assert row["ear"] == "b"
