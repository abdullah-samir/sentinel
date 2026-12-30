# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms with the stick for 5 GHz: what the own router sends there is one calm row as
well, a forger there is found, and nothing there is an alarm before 24 hours of listening. The
air is invented, and the real ear for 5 GHz listens to it."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core import deauth
from core.radio import files, proof_side, proof_words, protocol
from core.radio.known import Link, Point
from core.radio.link import Reading
from core.radio.part_guard import GuardPart
from core.radio.part_proof import ProofPart
from core.radio.proof_incidents import Book
from tests.radio import simboard as sim
from tests.radio.helpers import HIGH, START, Lab
from tests.radio.test_proof_live import cases, events, make, part, stored

DAY = 86400.0
OTHER = "00:00:5E:00:53:67"                # an access point that is nobody's


def lab_with_stick(tmp_path, *more, learned: bool = True, **how) -> Lab:
    lab = make(tmp_path, **how)
    if learned:
        files.write_json(files.folder(lab.config) / "ear5.json", {
            "v": 1, "begun": START - 9 * DAY, "alive": START, "why": "", "boot": "", "gaps": []},
            durable=True)
    lab.engine = lab._engine((ProofPart, *more))
    lab.plug()
    return lab


def attack(lab: Lab, forged: bool = True, dbm: int = -75, rate: float = 20.0) -> None:
    lab.air.kicks.append((HIGH, sim.EVERYBODY if forged else sim.PHONE, dbm, rate, forged))


def test_without_the_stick_nothing_is_said_about_it(tmp_path):
    v = make(tmp_path).run(60).view("proof")
    assert v["far"] is None and v["limits"].startswith("On channel 6 only.")


def test_the_router_on_5_ghz_is_a_calm_row_too(tmp_path):
    lab = lab_with_stick(tmp_path)
    lab.board._alarm = lambda *a: None                     # 2.4 GHz is quiet
    lab.run(60)
    strength = lab.air.radios[HIGH].rssi
    attack(lab, forged=False, dbm=strength, rate=12.0)
    lab.run(300)
    v = lab.view("proof")
    assert v["incidents"] == [] and events(lab) == []
    assert (v["router"]["verdict"], v["router"]["source"]) == ("own", HIGH)
    assert ["Proof", "stick"] in v["router"]["facts"]
    assert v["far"] == {"on": True, "channel": 36, "learning": False,
                        "heard_s": v["far"]["heard_s"],
                        "words": "5 GHz is watched too, on channel 36."}
    assert v["far"]["heard_s"] >= 60 and v["limits"].startswith("On channels 6 and 36 only.")


def test_a_forger_on_5_ghz_is_found_told_once_and_it_ends(tmp_path):
    lab = lab_with_stick(tmp_path)
    lab.run(60)
    attack(lab)
    lab.run(60)
    [c] = cases(lab)
    assert (c["kind"], c["verdict"], c["level"], c["band"]) == ("disconnect", "attack", "bad", "5")
    assert c["on"] and "on 5 GHz" in c["words"] and ["Band", "5 GHz"] in c["facts"]
    assert ["Proof", "stick"] in c["facts"]
    [told] = events(lab)
    assert (told["kind"], told["data"]["band"], told["data"]["source"]) == ("attack", "5", HIGH)
    lab.air.kicks.clear()
    lab.run(120)
    assert not cases(lab)[0]["on"] and len(events(lab)) == 1
    lab.restart_engine()
    lab.run(30)
    assert cases(lab)[0]["band"] == "5" and cases(lab)[0]["verdict"] == "attack"


def test_before_24_hours_nothing_there_is_an_alarm(tmp_path):
    lab = lab_with_stick(tmp_path, learned=False)
    lab.run(60)
    attack(lab)
    lab.air.radios[OTHER] = sim.Radio(OTHER, -60, channel=36, ssid=sim.OWN_NAME, ap=True)
    lab.run(180)
    v = lab.view("proof")
    assert v["incidents"] and {c["level"] for c in v["incidents"]} == {"note"}
    assert {c["verdict"] for c in v["incidents"]} == {"unclear"} and events(lab) == []
    assert v["far"]["learning"] and "listens for 24 hours" in v["far"]["words"]


def test_the_own_name_on_a_strange_address_and_the_answer_it_is_mine(tmp_path):
    lab = lab_with_stick(tmp_path)
    lab.run(60)
    lab.air.radios[OTHER] = sim.Radio(OTHER, -60, channel=36, ssid=sim.OWN_NAME, ap=True)
    lab.run(60)
    [c] = cases(lab, "second")
    assert (c["level"], c["source"], c["mine"], c["band"]) == ("warn", OTHER, OTHER, "5")
    assert ["Channel", "36"] in c["facts"]
    assert lab.ask("proof", "mine", id=c["id"]).ok
    lab.run(60)
    assert cases(lab) == []


def test_the_second_radio_of_the_own_router_is_never_a_stranger(tmp_path):
    """Its address is only beside the other one's, and nothing has said yet that it is ours."""
    lab = lab_with_stick(tmp_path)
    lab.home = replace(lab.home, points={b: p for b, p in lab.home.points.items() if b != HIGH})
    lab.engine._due["facts"] = 0
    lab.run(180)
    assert {c["level"] for c in cases(lab)} <= {"note"} and events(lab) == []


def test_a_flood_of_invented_access_points(tmp_path):
    lab = lab_with_stick(tmp_path)
    lab.run(60)
    side = protocol.Beacons(tuple(protocol.Beacon(f"02:00:00:00:01:{n:02X}", f"net {n}", heard=5)
                                  for n in range(32)), 36, int(lab.steady * 1000), 60)
    lab.engine.feed_ear("5", side, lab.time)
    lab.run(1)
    [c] = cases(lab)
    assert (c["kind"], c["band"]) == ("names", "5")


def test_the_other_band_still_heard_means_the_wifi_is_not_gone(tmp_path):
    lab = lab_with_stick(tmp_path)
    lab.reading = Reading(False)
    lab.run(180)
    lab.air.radios[sim.ROUTER].on = False
    lab.run(60)
    [c] = cases(lab, "gone")
    assert (c["level"], c["band"]) == ("note", "2.4") and events(lab) == []


def test_a_router_without_power_is_told_as_fast_as_without_the_stick(tmp_path):
    def gone_after(lab) -> float:
        lab.reading = Reading(False)
        lab.home = replace(lab.home, link=None)
        lab.run(180)
        for r in lab.air.radios.values():
            r.on = r.mac not in (sim.ROUTER, HIGH) and r.bssid not in (sim.ROUTER, HIGH)
        begin = lab.time
        while not events(lab) and lab.time - begin < 200:
            lab.run(1)
        [told] = events(lab)
        assert told["kind"] == "router_gone"
        return lab.time - begin
    alone = gone_after(make(tmp_path / "a"))
    assert gone_after(lab_with_stick(tmp_path / "b")) <= alone + 1


def test_a_stick_that_leaves_neither_ends_a_case_nor_makes_one(tmp_path):
    lab = lab_with_stick(tmp_path)
    lab.run(180)
    lab.unplug()
    lab.run(300)
    v = lab.view("proof")
    assert v["incidents"] == [] and events(lab) == []
    assert not v["far"]["on"] and v["far"]["words"].startswith("No ear for 5 GHz.")
    assert v["limits"].startswith("On channel 6 only.")


def test_a_box_with_the_stick_alone(tmp_path):
    lab = lab_with_stick(tmp_path, GuardPart)
    lab.plugged = False
    lab.run(900, 2)
    v = lab.view("proof")
    assert (v["state"], v["level"]) == ("ok", "note") and "So only 5 GHz is watched." in v["why"]
    assert v["headline"] == "No attack seen in 10 minutes"
    said = lab.ask("proof", "during", since=lab.time - 600, until=lab.time).data
    assert said["heard_s"] >= 590 and said["far"]["heard_s"] == said["heard_s"]


def test_a_wifi_that_is_known_on_5_ghz_only_is_watched_there(tmp_path):
    lab = lab_with_stick(tmp_path)
    lab.run(5)
    lab.home = replace(lab.home, points={HIGH: Point(HIGH, sim.OWN_NAME, 36, "linked")},
                       link=Link("wlan9", HIGH, sim.OWN_NAME, 36, 5180, -50, True))
    lab.air.radios[sim.ROUTER].on = False
    lab.engine._due["facts"] = 0
    lab.run(120)
    v = lab.view("proof")
    assert v["state"] == "ok" and v["why"] == proof_words.ONLY_5_HEARD


def test_what_a_scan_is_told_says_the_band(tmp_path):
    lab = lab_with_stick(tmp_path)
    begin = lab.time
    lab.run(60)
    attack(lab)
    lab.run(60)
    said = lab.ask("proof", "during", since=begin, until=lab.time).data
    [row] = [r for r in said["rows"] if r["source"] == HIGH]
    assert (row["band"], row["verdict"]) == ("5", "attack")
    assert said["far"]["channel"] == 36 and 100 <= said["far"]["heard_s"] <= 121
    assert said["cases"][0]["band"] == "5"


# --- pieces ---------------------------------------------------------------------------------------
def kick(at: float, sender: int):
    return at, -60, deauth.DLT_RAW, sim._frame(
        0xC0, f"02:00:00:00:00:{sender:02X}", sim.EVERYBODY, 1, 0) + b"\x07\x00"


@pytest.mark.parametrize("rows, said", [
    ([], []),
    ([kick(n / 9, 1) for n in range(9)], []),
    ([kick(n / 10, 1) for n in range(10)], ["02:00:00:00:00:01"]),
    ([kick(n / 5, 1) for n in range(30)], []),                    # never ten in one second
    ([kick(n / 25, n) for n in range(25)], [""]),                 # each names somebody else
    ([kick(n / 25, n % 2) for n in range(25)], ["02:00:00:00:00:00", "02:00:00:00:00:01"])])
def test_an_alarm_is_ten_messages_of_one_sender_in_a_second(rows, said):
    assert proof_side.alarms(rows) == said


def test_many_access_points_with_one_name_are_counted_on_each_band():
    """Three that nobody knows, each with two radios, are not yet a large network."""
    book = Book(lambda mac: "", lambda mac: False, lambda: {"Lab-WiFi"})
    for n in range(3):
        for band in ("2.4", "5"):
            book.alarm({"type": "evil_twin", "mac": f"02:00:00:00:0{n}:{band[:1]}0", "ssid":
                        "Lab-WiFi", "channel": 6 if band == "2.4" else 36}, 10.0, band=band)
    assert len(book.cases) == 6 and {c.level for c in book.cases} == {"warn"}
    assert {(c.band, c.channel) for c in book.cases} == {("2.4", 6), ("5", 36)}


def test_the_band_of_a_case_outlasts_a_restart_and_old_ones_have_none(tmp_path):
    lab = lab_with_stick(tmp_path)
    lab.run(60)
    attack(lab)
    lab.run(60)
    lab.engine.close()
    rows = stored(lab)["incidents"]
    assert [r["band"] for r in rows] == ["5"] and stored(lab)["habits5"].keys() <= {HIGH}
    book = Book(lambda mac: "own", lambda mac: False, lambda: ())
    book.load([{k: v for k, v in r.items() if k != "band"} for r in rows], 0.0, 0.0)
    assert [c.band for c in book.cases] == ["2.4"]
    assert part(lab).far.habits.keys() <= {HIGH}
