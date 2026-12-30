# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radio guard with the stick for 5 GHz: what was learned stays, what is new is learned anew,
nobody is new because they changed the band, and what the guard says when one ear is deaf."""
from __future__ import annotations

import pytest

from core import adapters
from core.radio import guard_far, guard_words, history, settings
from core.radio.far_ear import Ear
from core.radio.guard_rules import LEARN_S, Newcomers
from core.radio.parts import NO_BOARD
from tests.radio import simboard as sim
from tests.radio.helpers import HIGH, START, Lab
from tests.radio.test_guard_live import DAY, HOUR, by_name, events, machine, make  # noqa: F401
from core.radio.part_guard import GuardPart

NEW = "00:00:5E:00:53:66"


def use(lab, *macs, on: bool = True) -> None:
    """These use the router's radio on 5 GHz, or (``on`` False) the other one."""
    for mac in macs:
        r = lab.air.radios.setdefault(mac, sim.Radio(mac, -60))
        r.channel, r.bssid, r.on = (36, HIGH, True) if on else (6, sim.ROUTER, True)


def test_without_the_stick_everything_is_as_it_was(tmp_path):
    v = make(tmp_path).run(600, 5).view("guard")
    assert v["far"] is None and v["bands"] == {"2.4": "listened", "5": "none"}
    assert v["not_heard"] == guard_words.NOT_HEARD and "5 GHz" in v["not_heard"]
    assert (v["level"], v["why"]) == ("good", "")


def test_who_is_on_5_ghz_is_named_as_well(tmp_path):
    lab = make(tmp_path)
    use(lab, sim.CAMERA)
    lab.run(300, 5)
    assert "camera" not in by_name(lab.view("guard"))
    lab.plug()
    v = lab.run(300, 5).view("guard")
    camera = by_name(v)["camera"]
    assert (camera["band"], camera["now"], camera["joined"]) == ("5", True, True)
    assert by_name(v)["lamp"]["band"] == "2.4" and v["devices_now"] == 4
    assert v["not_heard"].startswith("Not heard: other channels") and v["far"]["on"]
    assert v["far"]["channel"] == 36 and v["bands"]["5"] == "listened"
    # What was learned on 2.4 GHz stays: it is no beginner, and says what it still learns.
    assert v["state"] == "ok" and v["why"] == guard_words.STILL_LEARNS_5
    assert v["far"]["learned_h"] == 0 and v["learned_h"] is None


def test_nobody_is_new_on_5_ghz_before_that_is_learned_and_who_changes_the_band_never_is(tmp_path):
    lab = make(tmp_path, met={NEW: START - DAY})
    lab.plug()
    use(lab, sim.STRANGER, NEW)                            # NEW was met on 2.4 GHz long ago
    lab.run(600, 5)
    assert "new_device" not in events(lab)
    part = lab.engine.parts["guard"]
    part._newcomers.learned[HIGH] = LEARN_S
    lab.run(300, 5)
    assert "new_device" not in events(lab), "it was here while the guard learned"
    use(lab, "00:00:5E:00:53:67")
    lab.run(120, 5)
    [told] = [e for e in history.events(lab.config) if e["kind"] == "new_device"]
    assert told["data"]["mac"] == "00:00:5E:00:53:67"
    use(lab, "00:00:5E:00:53:67", on=False)
    lab.run(120, 5)
    assert events(lab).count("new_device") == 1


def test_a_stranger_on_2_4_ghz_is_told_also_when_5_ghz_met_them_while_it_learned(tmp_path):
    """Nothing gets worse there: without the stick it would have been told as well."""
    lab = make(tmp_path)
    lab.plug()
    use(lab, sim.STRANGER)
    lab.run(300, 5)
    assert "new_device" not in events(lab)
    lab.restart_engine()                                   # and that outlasts a restart
    lab.run(60, 5)
    use(lab, sim.STRANGER, on=False)
    lab.run(200, 5)
    assert events(lab).count("new_device") == 1


def test_the_rule_for_young_ones():
    n = Newcomers(learned={sim.ROUTER: LEARN_S})

    def look(mac, bssid, **more):
        return n.look(mac, bssid, 1.0, 1.0, joined=True, in_book=False, book=True, private=False,
                      keep=lambda m: False, **more)
    assert look(NEW, HIGH, far=True) == "" and n.young == {NEW: HIGH} and not n.met
    n.learned[HIGH] = LEARN_S
    assert look(NEW, HIGH, far=True) == "" and NEW in n.met and not n.young
    assert look(sim.STRANGER, HIGH, far=True) == "new"
    fresh = Newcomers()                                    # a box that is new altogether
    assert fresh.look(NEW, HIGH, 1.0, 1.0, joined=True, in_book=False, book=True, private=False,
                      keep=lambda m: False, far=True) == "" and NEW in fresh.met


def test_when_the_board_is_pulled_out_5_ghz_is_still_heard_and_the_alarm_stays(tmp_path):
    lab = make(tmp_path)
    use(lab, sim.CAMERA)
    lab.plug()
    lab.run(300, 5)
    lab.plugged = False
    v = lab.run(120, 5).view("guard")
    assert (v["state"], v["level"], v["headline"]) == ("unavailable", "warn", "No sensor board")
    assert v["why"].endswith(guard_words.ALSO_5) and v["bands"] == {"2.4": "none", "5": "listened"}
    assert [d["name"] for d in v["devices"]] == ["camera"], "of the others nothing is known now"
    assert v["devices_now"] == 1


def test_a_box_that_never_had_a_board_is_a_guard_with_the_stick_alone(tmp_path):
    lab = make(tmp_path, learned=False)
    lab.plugged = False
    use(lab, sim.CAMERA, sim.PHONE)
    lab.plug()
    v = lab.run(300, 5).view("guard")
    assert (v["state"], v["headline"]) == ("learning", "Learning, 0 of 24 hours done")
    lab.engine.parts["guard"]._newcomers.learned[HIGH] = LEARN_S
    v = lab.run(60, 5).view("guard")
    assert (v["state"], v["level"], v["mode"]) == ("ok", "note", "full")
    assert v["headline"] == "Listening, 2 devices heard" and v["since"]
    assert v["why"] == f"{NO_BOARD} So only 5 GHz is heard."
    assert v["not_heard"].startswith("Not heard: 2.4 GHz")
    lab.restart_engine()
    lab.run(60, 5)
    assert lab.view("guard")["learned_h"] is None, "what it has learned was written down"


def test_a_scan_that_takes_the_stick_changes_no_list_and_a_lost_stick_is_said(tmp_path):
    lab = make(tmp_path)
    use(lab, sim.CAMERA)
    lab.plug()
    lab.run(300, 5)
    lab.engine.parts["guard"]._newcomers.learned[HIGH] = LEARN_S
    assert lab.run(30, 5).view("guard")["level"] == "good"
    lab.unplug()
    v = lab.run(200, 5).view("guard")
    assert by_name(v)["camera"]["now"] and v["level"] == "good" and not v["far"]["on"]
    v = lab.run(1200, 5).view("guard")
    assert "camera" not in by_name(v), "nobody can say that it is quiet"
    assert v["level"] == "note" and v["why"] == guard_words.MISSED_5.format(
        why=adapters.NO_EAR["5"])
    assert [g["words"] for g in v["far"]["gaps"]] == [guard_words.GAPS_5["no_stick"]]
    assert not v["gaps"], "the board has listened all the time"


def test_switched_off_means_both(tmp_path):
    lab = make(tmp_path)
    lab.plug()
    lab.run(120, 5)
    assert lab.ask("guard", "off").ok
    v = lab.run(120, 5).view("guard")
    assert v["state"] == "off" and not v["far"]["on"] and v["devices_now"] is None
    settings.save(lab.config, guard=True, far_ear=False)
    v = lab.run(200, 5).view("guard")
    assert v["state"] == "ok" and not v["far"]["on"] and v["level"] == "good"
    assert "switched off" in v["far"]["said"]


@pytest.mark.parametrize("ear, said", [
    (Ear("5"), False), (Ear("5", begun=START - DAY, on=True, state="on"), False),
    (Ear("5", begun=START - DAY, state="none", gaps=({"from": START - 60, "to": None},)), False),
    (Ear("5", begun=START - DAY, state="none", gaps=({"from": START - HOUR, "to": None},)), True),
    (Ear("5", begun=START - DAY, state="scan", gaps=({"from": START - HOUR, "to": None},)), False),
    (Ear("5", begun=0.0, state="none", gaps=({"from": START - 9 * DAY, "to": None},)), False)])
def test_when_a_stick_is_missed(ear, said):
    assert guard_far.missed(ear, START) is said


def test_the_lab_can_do_without_a_board(tmp_path):
    lab = Lab(tmp_path, GuardPart)
    lab.plugged = False
    assert lab.run(5).view("guard")["headline"] == "No sensor board"
