# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms: is it true? Sentences that said more than anybody knew: "normal" for hours that
nobody checked, "attack" for a router that restarts, "gone" for one that changed its channel."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core import deauth
from core.radio import proof_words as words
from core.radio.known import Link
from core.radio.link import Reading
from core.radio.proof_incidents import Book, Incident
from reporting.radio import proof as block
from tests.radio import proof_air as air
from tests.radio import simboard as sim
from tests.radio.test_proof_live import LOST, Kept, cases, events, make, part, say


def no_addition(lab):
    lab.board.has_addition = lab.board.on = False
    lab.board.restart()


def test_m1_hours_without_a_check_are_not_called_normal(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(130)
    no_addition(lab)
    lab.air.scene("attack")
    lab.run(3000, 5)
    v = lab.view("proof")
    assert v["router"]["verdict"] == "unclear" and v["level"] != "good", v["headline"]


def test_m1_one_check_does_not_clear_the_hours_before_it(tmp_path):
    lab = make(tmp_path, addition=False)
    Kept(lab)
    lab.air.scene("attack")
    lab.run(3000, 5)
    lab.air.kicks.pop()
    lab.board.has_addition = True
    lab.board.restart()
    lab.run(200, 1)
    assert lab.view("proof")["router"]["verdict"] == "unclear", lab.view("proof")["headline"]


@pytest.mark.parametrize("pause", [.5, 1, 2, 4])
@pytest.mark.parametrize("after", [0, 3, 10])
def test_m2_a_quick_restart_of_the_routers_wifi_is_no_attack(pause, after):
    rows = [(n * air.EVERY, -53, 105, air.frame(8, 2000 + n, clock=9e5 + n * air.EVERY))
            for n in range(60)]
    t = 60 * air.EVERY + pause
    rows += [(t + .02 * n, -53, 105, air.frame(12, n)) for n in range(12)]
    rows += [(t + .5 + n * air.EVERY, -53, 105, air.frame(8, 12 + n, clock=.3 + n * air.EVERY))
             for n in range(after)]
    v = deauth.judge(air.rings(rows), {sim.ROUTER: deauth.Usual(True, -53, 0)})[sim.ROUTER]
    assert v.verdict != deauth.FORGED, v.signs


def test_m3_the_wifi_is_not_gone_while_another_own_access_point_is_there(tmp_path):
    lab = make(tmp_path, two=True)
    Kept(lab)
    lab.run(130)
    lab.air.radios[sim.ROUTER_2].channel = 11              # the Pi stays connected to the first
    lab.run(60)
    v = lab.view("proof")
    assert not v["headline"].startswith("Your Wi-Fi is gone")
    assert all("probably switched off" not in c["words"] for c in v["incidents"])


def test_m4_alarms_in_the_name_of_an_own_device_are_no_good_news(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(700, 1)
    for _ in range(300):
        say(lab, air.alarm("kick", sim.CAMERA))
        lab.run(1, 1)
    lab.run(60)
    assert lab.view("proof")["level"] != "good", lab.view("proof")["headline"]


def test_m5_hours_in_which_the_router_was_not_heard_do_not_count(tmp_path):
    lab = make(tmp_path)
    lab.air.scene("router_off")
    lab.reading = LOST
    lab.run(2400, 5)
    assert not lab.view("proof")["headline"].startswith("No attack seen")


def test_m6_an_attack_ends_although_nobody_can_check_any_more(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab, kicks=0)
    lab.board._due["alarm"] = 1e12
    lab.run(100)
    kept.strike(20)
    for _ in range(20):
        say(lab, air.alarm("kick", sim.ROUTER))
        lab.run(1)
    assert cases(lab)[0]["on"]
    no_addition(lab)
    lab.board._due["alarm"] = 1e12
    for _ in range(80):                                    # 40 minutes of the router's own ones
        say(lab, air.alarm("kick", sim.ROUTER))
        lab.run(30, 1)
    assert not cases(lab)[0]["on"], lab.view("proof")["headline"]


def test_s1_the_report_does_not_clear_what_nobody_checked():
    row = {"source": sim.ROUTER, "name": "", "alarms": 1240, "verdict": "own", "checks": 1,
           "stretches": 7, "covered": 1, "by": "board"}
    data = {"until": 1.8e9, "heard_s": 4080, "channel": 6, "rows": [row], "cases": []}
    assert "Not all were checked" in block.view(data, {})["lead"]
    row.update(covered=7)
    assert "That is normal" in block.view(data, {})["lead"]
    row.update(by="Kismet")                                # it recorded a part of the scan
    assert "Not all were checked" in block.view(data, {})["lead"]


def test_s2_a_check_from_before_the_scan_is_not_one_during_it(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(200, 1)
    no_addition(lab)
    lab.run(60, 1)
    begun = lab.time
    lab.air.scene("attack")
    lab.run(150, 1)
    (row,) = lab.ask("proof", "during", since=begun, until=lab.time).data["rows"]
    assert row["verdict"] == "unclear" and row["checks"] == 0, row


def test_s3_weaker_messages_that_all_fit_are_no_warning(tmp_path):
    lab = make(tmp_path)
    kept = Kept(lab)

    def rows(up):
        begin = max(0., up - 10)
        return air.rings(air.router(begin, up - begin, 10, weaker=12, first=round(begin * 40),
                                    running=9e5 + begin))
    kept.rows = rows
    lab.run(700, 1)
    assert cases(lab) == [], cases(lab)[0]["words"]


def test_s4_the_router_of_the_connection_is_on_another_channel(tmp_path):
    lab = make(tmp_path, two=True)
    Kept(lab)
    lab.air.scene("move_channel", 11)
    lab.home = replace(lab.home, points={**lab.home.points, sim.ROUTER: replace(
        lab.home.points[sim.ROUTER], channel=11)}, link=Link(
            "wlan9", sim.ROUTER, sim.OWN_NAME, 11, 2462, -53, True))
    lab.engine._due["facts"] = 0
    lab.run(1300, 5)
    v = lab.view("proof")
    assert v["why"].startswith("Your router is on channel 11") and v["level"] == "note"


def test_s5_beside_yours_and_not_one_of_yours():
    a = words.Around(1000.0, 1.8e9)
    c = words.case(Incident(1, "second", sim.TWIN, 900, 999, 5, level="note",
                            judged={"beside": True}), a)
    assert "probably yours" in c["words"] and all(s["fits"] is not False for s in c["signs"])


def test_s6_nobody_looked_is_not_too_little_was_heard():
    c = words.case(Incident(2, "disconnect", "", 900, 999, 5), words.Around(1000.0, 1.8e9))
    assert ["Proof", "none"] in c["facts"] and "Too few" not in str(c["signs"]), c["signs"]
    assert "only counted" in c["words"] and c["signs"] == []


def test_the_checked_part_is_told_beside_the_rest(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(700, 1)
    assert lab.view("proof")["router"]["when"] == "normal"
    no_addition(lab)
    lab.run(3000, 5)
    own = lab.view("proof")["router"]
    assert own["words"].startswith("Checked in ") and "The rest is not proven." in own["words"]


def test_a_count_that_goes_on_after_the_last_beacon_still_fits():
    """Only a break says nothing then; an attack while beacons come is still found."""
    rows = air.router(0, 10, 10, first=100)
    rows = [r for r in rows if r[0] < 5 or r[3][0] >> 4 != 8]
    assert deauth.judge(rows)[sim.ROUTER].verdict == deauth.OWN
    rows = air.router(0, 10, 10, first=100, to=air.DEVICES[:3]) + air.forger(9, 20)
    usual = {sim.ROUTER: deauth.Usual(True, -53, 0)}
    assert deauth.judge(air.rings(rows), usual)[sim.ROUTER].verdict == deauth.FORGED


def test_one_of_two_goes_off_and_then_the_other(tmp_path):
    lab = make(tmp_path, two=True)
    Kept(lab)
    lab.run(130)
    lab.air.radios[sim.ROUTER].channel = 11                # the Pi roams to the second
    lab.reading = Reading(True, sim.ROUTER_2, signal=-60, inactive_ms=20)
    lab.run(60)
    (c,), v = cases(lab, "gone"), lab.view("proof")
    assert c["level"] == "note" and v["headline"] == "An access point is not heard"
    assert "another channel" in c["words"] and "on channel 6" in c["words"] and events(lab) == []
    lab.air.radios[sim.ROUTER_2].channel = 11
    lab.reading = LOST
    lab.run(90)
    assert lab.view("proof")["headline"].startswith("Your Wi-Fi is gone since ")
    assert [e["kind"] for e in events(lab)] == ["router_gone"]     # one, not one for each
    assert sorted(c["level"] for c in cases(lab, "gone")) == ["note", "warn"]


def test_what_a_flood_in_the_name_of_a_device_says(tmp_path):
    lab = make(tmp_path)
    Kept(lab)
    lab.run(30)
    for _ in range(100):
        say(lab, air.alarm("kick", sim.CAMERA), air.alarm("kick", sim.LAMP))
        lab.run(1, 1)
    lab.run(61, 1)
    (c,), v = cases(lab), lab.view("proof")
    assert (c["kind"], c["verdict"], c["level"]) == ("devices", "unclear", "note")
    assert "2 of your devices" in c["words"] and "not checked" in c["words"]
    assert v["headline"] == "Many alarms about your devices" and events(lab) == []
    lab.restart_engine()
    lab.run(5)
    assert [x["title"] for x in cases(lab)] == ["Many alarms about your devices"]
    lead = block.view({"until": 1.8e9, "heard_s": 600, "channel": 6, "rows": [], "cases": [],
                       "others": {"devices": 600}}, {})["lead"]
    assert "600 came in the name of your own devices. They were not checked." in lead


@pytest.mark.parametrize("addition", [True, False])
def test_a_router_that_is_not_heard_is_said(tmp_path, addition):
    lab = make(tmp_path, addition=addition)
    lab.air.scene("router_off")
    lab.board._due["alarm"] = 1e12
    lab.reading = LOST
    lab.run(1300, 5)
    v = lab.view("proof")
    assert (v["headline"], v["level"]) == ("Cannot say: heard too little", "note")
    assert v["why"].startswith("Your router is not heard on channel 6." if addition else
                               "Not known whether your router is heard.")


def test_hours_heard_too_little_do_not_count_later(tmp_path):
    lab = make(tmp_path)
    lab.board._due["alarm"] = 1e12
    lab.air.radios[sim.ROUTER].rssi = -93
    lab.run(3600, 5)
    lab.air.radios[sim.ROUTER].rssi = -50
    lab.run(900, 5)
    assert lab.view("proof")["headline"] == "No attack seen in 10 minutes"


def test_a_cleared_attack_is_remembered_for_a_day():
    book = Book(lambda mac: "own", lambda mac: False, lambda: set())
    attack = book._add("disconnect", sim.ROUTER, 0.0, verdict="attack", level="bad")
    for n in range(30):
        book._add("disconnect", "", 100.0 + n)
    book.turn(3600.0)
    book.clear(3600.0)
    book.turn(3601.0)
    assert attack in book.cases and len(book.cases) == 11
    assert book.today(3601.0)["attack"] == 1
    book.turn(90_000.0)
    assert attack not in book.cases


def test_only_disconnect_messages_were_sent_by_the_router(tmp_path):
    """That two own access points share a name is an alarm of its own."""
    lab = make(tmp_path, two=True)
    Kept(lab)
    lab.run(200, 1)
    part(lab)._due["numbers"] = 0
    own = part(lab).view(lab.time)["router"]
    facts = dict(own["facts"])
    assert own["count"] == sum(r.alarms for r in part(lab).book.ledger.rows(0))
    assert int(facts["Same name twice"]) > 0


def test_signs_do_not_contradict_the_words():
    unknown = words.signs({"compared": 32, "odd": 32, "weaker": 7}, ())
    assert unknown[0]["fits"] is None and "not known yet" in unknown[0]["long"]
    assert "7 dB quieter" in unknown[1]["long"]
    gone = Incident(1, "gone", sim.ROUTER, 900, 999, 0, level="warn", judged={"jam": "silent"})
    said = {s["key"]: s["long"] for s in words.case(gone, words.Around(1000.0, 1.8e9))["signs"]}
    assert "were still heard when" in said["others"] and "cannot be told" in said["jam"]
