# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors: nothing is said to be worse, better or more certain than what was heard.

Each test is a case in which the review found a sentence, a colour or an event that was not
true. They use the laboratories of the other tests: the live part, and the step of a scan."""
import json
import random
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from core.radio import doors_words as words
from core.radio import history, protocol
from core.radio.known import Device
from tests.radio import simboard as sim
from tests.radio.test_doors_live import ANSWERED, DAY, HOTSPOT_ROW, HOUR, LAMP_ROW, OPEN, OWN, \
    ROUTER_ROW, START, access_point, client, events, home, host, hotspots_of, lab_with, lamps, \
    result, rosters, save
from tests.radio.test_doors_page import BACK, GONE, NOW, OPEN_LAMP, PRINTER_DOOR
from tests.radio.test_doors_page import view as page_view
from tests.radio.test_doors_panel import said, sheet
from tests.radio.test_doors_scan import SECOND, scan  # noqa: F401 - a fixture

WIFI = {"wifi": {"role": "client", "ap": sim.ROUTER, "signal": "-70"}}


def doors(lab):
    return lab.view("doors")["doors"]


def cable(lab):
    lab.home = lab.engine.home = replace(lab.home, link=None)
    lab.engine._due["facts"] = 0
    return lab


def listened(at, *rows, seconds=120, channels="all", **more):
    run = result(at, *rows, **more)
    run["stats"]["radio"]["doors"]["checked"].update(seconds=seconds, channels=channels)
    return run


# --------------------------------------------------------------------------- how certain
def test_a_device_that_answered_and_was_also_heard_calling_is_not_surely_gone(scan):  # noqa: F811
    s = scan()
    s.host("192.0.2.30", sim.LAMP, extra={"wifi": {"role": "client", "signal": "-79"}})
    s.lamp().run()
    assert not s.doors[0]["sure"] and s.found[0].severity == "medium"
    assert "The device answered when the scan began." in s.doors[0]["why"]


def test_an_answer_without_a_hardware_address_is_an_answer(scan):  # noqa: F811
    s = scan()
    s.host("192.0.2.30", "")
    s.lamp().run()
    assert not s.doors[0]["sure"] and "did not answer" not in s.doors[0]["why"]


def test_a_connected_device_is_not_called_gone_because_of_an_older_scan(tmp_path):
    lab = lab_with(tmp_path, result(START - DAY, OWN, OPEN)).run(60)
    rosters(lab, 120, ROUTER_ROW, LAMP_ROW)
    rosters(lab, 300, ROUTER_ROW, LAMP_ROW, replace(HOTSPOT_ROW, channel=1, rssi=-45))
    door, = doors(lab)
    assert (door["sure"], door["where"], door["imitated"]) == (False, "beside", True)
    assert "opened" not in history.events(lab.config, part="doors")[0]["title"]


def test_a_device_that_was_back_and_left_again_is_judged_anew(tmp_path):
    lab = lab_with(tmp_path, result(START - DAY, OWN, OPEN)).run(60)
    rosters(lab, 120, ROUTER_ROW, LAMP_ROW)
    assert doors(lab) == []
    rosters(lab, 120, ROUTER_ROW, HOTSPOT_ROW)
    door, = doors(lab)
    assert not door["sure"] and "did not answer" not in door["why"] and door["seen"] == 1


def test_listening_again_does_not_forget_what_was_certain(tmp_path):
    lab = lab_with(tmp_path, result(START - 5 * HOUR, OWN, OPEN), gone=True,
                   addition=False).run(30)
    save(lab, result(lab.time - 400, OWN, OPEN, searched=False))
    v = lab.run(30).view("doors")
    door, = v["doors"]
    assert (v["level"], door["sure"], door["seen"]) == ("bad", True, 2)


def test_but_it_does_when_the_device_was_there_in_between(tmp_path):
    lab = lab_with(tmp_path, result(START - 5 * HOUR, OWN, OPEN), result(START - 3 * HOUR, OWN,
                   client(sim.LAMP, sim.ROUTER), searched=False),
                   result(START - HOUR, OWN, OPEN, searched=False), addition=False).run(30)
    assert [d["sure"] for d in doors(lab)] == [False]


def test_one_of_two_connected_devices_only_offers_it(scan):  # noqa: F811
    s = scan()
    for n in (0x71, 0x73):
        mac, ip = f"00:00:5E:00:53:{n:02X}", f"192.0.2.{n}"
        s.devices.append(Device(mac.lower(), mac, ip, f"camera {n}", "camera", here=True))
        s.host(ip, mac, extra=WIFI)
    s.router().point("00:00:5E:00:53:72", "xy", "OPEN")
    door = s.run().doors[0]
    assert door["title"].startswith("One of 2 devices offers its own hotspot")
    assert "one after the other" in door["todo"]


def test_one_hotspot_is_one_door(tmp_path):
    a, b = (Device(m.lower(), m, ip, name, "smart_device", "Beken", here=True, last_seen=START)
            for m, ip, name in (("00:00:5E:00:77:41", "192.0.2.61", "plug a"),
                                ("00:00:5E:00:77:3F", "192.0.2.62", "plug b")))
    ap = access_point("00:00:5E:00:77:40", "x", 1, "OPEN")
    lab = lab_with(tmp_path, result(START - 2 * DAY, OWN, ap, host(b.mac, b.ip)),
                   result(START - DAY, OWN, ap, searched=False), more=(a, b)).run(30)
    assert [d["device"]["name"] for d in doors(lab)] == ["plug a"]


def test_an_imitation_is_not_stated_as_a_fact(tmp_path):
    lab = lab_with(tmp_path, result(START - 2 * HOUR, OWN, ANSWERED)).run(60)
    lab.air.scene("false_door")
    v = lab.run(150).view("doors")
    assert v["doors"][0]["imitated"] and "maybe" in v["headline"]
    assert "maybe offers" in v["doors"][0]["title"]
    assert said(sheet(page_view([{**OPEN_LAMP, "sure": False, "where": "beside",
                                  "imitated": True}]))).startswith("Probably lamp")


def test_a_hidden_hotspot_is_not_looked_for_on_a_phone(scan):  # noqa: F811
    todo = scan().lamp(ssid="").run().doors[0]["todo"]
    assert "listen again" in todo and "watch the Wi-Fi list" not in todo


# --------------------------------------------------------------------------- none heard
def test_no_sentence_denies_the_question_about_an_access_point(scan):  # noqa: F811
    s = scan().router()
    s.point(SECOND, "Upstairs", channel="11")
    for mac in (sim.CAMERA, sim.LAMP, sim.LAPTOP):
        s.client(mac, SECOND)
    block = s.run().block()
    assert (s.record["headline"], s.record["level"]) == ("Is this access point yours?", "note")
    assert "another Wi-Fi" not in block["lead"]
    assert ["“Upstairs”, channel 11, " + SECOND] == [v for k, v in block["facts"]
                                                     if k == "Is this yours?"]
    assert any(n.endswith("Answer it in the dashboard, page Radio.") for n in block["notes"])
    assert block["notes"][-1] == "Other networks nearby, not listed: 0."


@pytest.mark.parametrize("seconds, level", [(3, "none"), (30, "good"), (None, "good")])
def test_a_look_that_was_cut_short_is_no_good_news(tmp_path, seconds, level):
    lab = lab_with(tmp_path, listened(START - HOUR, OWN, seconds=seconds), addition=False)
    assert lab.run(30).view("doors")["level"] == level


def test_a_hotspot_that_nobody_saw_closing_leaves_no_good_news(tmp_path):
    v = lab_with(tmp_path, result(START - 5 * HOUR, OWN, OPEN), *(
        result(START - i * HOUR, OWN) for i in (3, 2, 1)), addition=False).run(30).view("doors")
    assert v["doors"] == [] and not v["earlier"][0]["back"]
    assert (v["headline"], v["level"]) == ("Not heard again: lamp", "none")
    assert said(sheet(v)).startswith("Not heard again That does not prove")


def test_neither_does_the_report_of_a_scan_that_did_not_hear_it(scan):  # noqa: F811
    first = scan().lamp().run().saved()
    first.update(run_id="one", started_at="2027-01-10T08:00:00Z",
                 finished_at="2027-01-10T09:00:00Z")
    now = scan()
    (now.config.results_dir / "one.json").write_text(json.dumps(first))
    now.router().run()
    assert now.doors == [] and now.record["headline"] == "Not heard again: lamp"


@pytest.mark.parametrize("later", [
    {"channels": [6]}, {"rows": (access_point(sim.NEIGHBOUR, "Cafe", 1),)}])
def test_a_scan_of_another_channel_or_place_has_not_missed_the_hotspot(tmp_path, later):
    rows = later.get("rows", (OWN,))
    lab = lab_with(tmp_path, listened(START - 5 * HOUR, OWN, OPEN), *(
        listened(START - i * HOUR, *rows, channels=later.get("channels", "all"), searched=False)
        for i in (3, 2, 1)), addition=False)
    assert [d["looks"] for d in doors(lab.run(30))] == [1]


def test_a_deaf_scan_is_told_also_while_a_door_is_shown():
    v = page_view([OPEN_LAMP], networks=0, own_heard=False)
    assert "heard no Wi-Fi" in v["why"] and v["why"][:28] in said(sheet(v))
    assert v["headline"] == "Open hotspot: lamp" and v["level"] == "bad"


# --------------------------------------------------------------------------- now and earlier
def test_heard_now_ends_soon_after_the_device_was_unplugged(tmp_path):
    lab = lab_with(tmp_path, result(START - 2 * HOUR, OWN, ANSWERED)).run(60)
    lab.air.scene("lamp_hotspot")
    assert doors(lab.run(120))[0]["now"]
    lab.air.radios.pop(sim.LAMP_HOTSPOT)
    assert not doors(lab.run(3 * 60))[0]["now"]


def test_a_closed_door_stays_closed_after_a_restart(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN)).run(60)
    rosters(lab, 60, ROUTER_ROW, LAMP_ROW)
    assert doors(lab) == []
    lab.air.radios[sim.LAMP].on = False                        # it sleeps
    lab.restart_engine()
    assert doors(lab.run(600, 5)) == []


# --------------------------------------------------------------------------- events
@pytest.mark.parametrize("heard", [1.0, .9])
def test_a_plug_that_always_offers_a_hotspot_is_told_once(tmp_path, heard):
    """A day. The plug itself is heard in one roster of ten, its hotspot in nearly all."""
    lab = lab_with(tmp_path, result(START - HOUR, OWN)).run(60)
    part, dice, titles = lab.engine.parts["doors"], random.Random(3), []
    for _ in range(2880):
        rows = [ROUTER_ROW, *([HOTSPOT_ROW] if dice.random() < heard else []),
                *([LAMP_ROW] if dice.random() < .1 else [])]
        for passed, line in ((29, protocol.Roster(tuple(rows))), (1, None)):
            lab.time, lab.steady = lab.time + passed, lab.steady + passed
            lab.engine.said = line
            if line:
                part.frame({}, lab.time)
            part.tick(lab.time)
        lab.engine.board.last = lab.steady
        titles += [d["title"] for d in part.view(lab.time)["doors"]]
    kinds = Counter(e["kind"] for e in history.events(lab.config, part="doors", limit=5000))
    assert kinds == {"door_open": 1}
    assert sum(a != b for a, b in zip(titles, titles[1:])) < 10


def test_a_dropout_after_the_listening_does_not_swallow_the_alarm(tmp_path):
    lab = lab_with(tmp_path, result(START - DAY, OWN), addition=False).run(5000, 5)
    lab.home = replace(home(), link=None, router=("", ""))
    lab.run(300, 5)
    lab.home = home()
    lab.run(120, 5)
    ended = datetime.fromtimestamp(lab.time - 5, timezone.utc).isoformat()
    save(lab, {**result(lab.time - 5000, OWN, OPEN), "finished_at": ended})
    lab.run(60, 5)
    assert events(lab) == [("door_open", "bad")]


def test_a_router_that_changed_its_channel_is_not_away(tmp_path):
    lab = cable(lab_with(tmp_path, gone=True))
    lab.run(300).air.move_channel(11)
    lab.run(1200)
    save(lab, result(lab.time - 400, access_point(sim.ROUTER, sim.OWN_NAME, 11), OPEN))
    lab.run(1000)
    assert events(lab) == [("door_open", "bad")]


def test_a_router_is_not_away_for_ever(tmp_path):
    lab = cable(lab_with(tmp_path, result(START - HOUR, OWN), gone=True))
    lab.run(300).air.move_channel(11)
    lab.run(1900, 5)
    assert not lab.engine.parts["doors"]._watch.unsettled(lab.steady)


def test_a_burst_ends_when_all_are_back(tmp_path):
    more = lamps(5)
    lab = lab_with(tmp_path, result(START - HOUR, OWN), more=more).run(100)
    hotspots_of(lab, more)
    assert lab.run(300).view("doors")["burst"]["kind"] == "many"
    for d in more:
        lab.air.radios.pop(d.mac[:-2] + "11")
        lab.air.radios[d.mac] = sim.Radio(d.mac, -70, bssid=sim.ROUTER, rate=2)
    v = lab.run(300).view("doors")
    assert v["doors"] == [] and v["burst"] is None


@pytest.mark.parametrize("kind", ["router", "copies"])
def test_a_burst_does_not_make_an_open_hotspot_smaller(kind):
    burst = words.burst(kind, 5, NOW)
    v = page_view([OPEN_LAMP], burst=burst)
    assert (v["headline"], v["level"]) == ("Open hotspot: lamp", "bad")
    assert page_view([PRINTER_DOOR], burst=burst)["level"] == burst["level"]


def test_a_flood_of_forged_hotspots_is_one_finding(scan):  # noqa: F811
    s = scan().router()
    for i in range(12):
        mac, ip = f"00:00:5E:00:54:{2 * i:02X}", f"192.0.2.{100 + i}"
        s.devices.append(Device(mac.lower(), mac, ip, f"thing {i}", "smart_device", "Espressif",
                                here=True, last_seen=START))
        s.host(ip, mac, extra=WIFI)
        s.point(f"00:00:5E:00:54:{2 * i + 1:02X}", "x", "OPEN", channel="6", signal="-60")
    s.run()
    finding, = s.found
    assert (finding.severity, finding.target) == ("medium", "(wifi)")
    assert "somebody imitates your devices" in finding.detail and len(s.doors) == 12
    assert s.record["headline"] == "12 hotspots at once: imitation?"


def test_a_result_from_the_future_does_not_silence_the_scans(tmp_path):
    lab = lab_with(tmp_path, result(START - DAY, OWN), addition=False).run(30)
    save(lab, result(START + 30 * DAY, OWN, name="future"))
    lab.run(30)
    (lab.config.results_dir / "future.json").unlink()
    save(lab, result(lab.time - 300, OWN, OPEN))
    lab.run(60)
    assert events(lab) == [("door_open", "bad")]


def test_a_running_scan_may_have_pushed_the_device_off(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN)).run(100)
    lab.scan = {"run_id": "now"}
    lab.air.scene("lamp_hotspot")
    lab.run(120)
    event, = history.events(lab.config, part="doors")
    assert "may have pushed the device off" in event["detail"]


def test_what_is_long_over_does_not_spoil_the_good_news():
    assert page_view(earlier=[BACK, GONE])["level"] == "good"


@pytest.mark.parametrize("addition", [True, False])
def test_none_heard_is_not_said_of_a_scan_that_heard_one(tmp_path, addition):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN), addition=addition,
                   gone=True).run(60)
    assert len(doors(lab)) == 1
    if addition:                               # the board hears it, or a scan without an ear
        rosters(lab, 60, ROUTER_ROW, LAMP_ROW)
    else:
        save(lab, result(lab.time - 400, ANSWERED, steps=[]))
        lab.run(60)
    v = lab.view("doors")
    assert v["doors"] == [] and v["earlier"][0]["back"]
    assert (v["headline"], v["level"]) == ("Seen back: lamp", "good")
    text = said(sheet(v))
    assert "Seen back lamp is back in your network. Listened" in text
    assert "None heard" not in text and "No hotspot" not in text
    save(lab, result(lab.time - 310, OWN, ANSWERED))          # and a scan that hears none
    assert lab.run(60).view("doors")["headline"] == "None heard, all channels"


def test_a_door_that_only_the_board_heard_is_not_none_either(tmp_path):
    lab = lab_with(tmp_path).run(60)
    rosters(lab, 120, ROUTER_ROW, HOTSPOT_ROW)
    rosters(lab, 90, ROUTER_ROW, LAMP_ROW)
    v = lab.view("doors")
    assert (v["headline"], v["level"]) == ("Seen back: lamp", "none")
    text = said(sheet(v))
    assert "Seen back lamp is back in your network. No scan has listened" in text
