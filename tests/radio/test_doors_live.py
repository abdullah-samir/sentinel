# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors, day and night: what the saved scans and the board tell together, what becomes an
event and how often, and what stays on the screen when one of the two ears is gone."""
import json
import os
import time
import weakref
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from core.baseline import RunRecord
from core.radio import doors_runs, files, history, part_doors, protocol, settings
from core.radio.doors_rules import Door, Spot
from core.radio.doors_watch import KEEP, Watch
from core.radio.known import Device, Home, Known
from core.radio.part_doors import DoorsPart
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, devices, home

HOUR, DAY = 3600.0, 86400.0
DOOR = "h00005e00533400005e005335"         # the lamp's hotspot
LISTENED = [{"module": "red.wifi_scan", "status": "ran", "seconds": 60}]


# --------------------------------------------------------------------------- saved scans
def access_point(bssid, ssid="", channel=6, cipher="WPA2", signal=-60, by="airodump-ng"):
    return {"kind": "wifi_ap", "ip": bssid, "mac": bssid, "ssid": ssid, "channel": str(channel),
            "encryption": cipher, "signal": str(signal),
            "extra": {"observed_by": by, "beacons": 12}}


def host(mac, ip):
    return {"kind": "host", "ip": ip, "mac": mac, "alive": True, "open_ports": [80]}


def client(mac, bssid, packets=30):
    return {"kind": "wifi_client", "ip": mac, "mac": mac, "signal": "-60",
            "extra": {"bssid": bssid, "packets": packets, "observed_by": "airodump-ng"}}


OWN = access_point(sim.ROUTER, sim.OWN_NAME)
OPEN = access_point(sim.LAMP_HOTSPOT, "lamp fallback", 1, "OPEN", -80)
CLOSED = access_point(sim.LAMP_HOTSPOT, "lamp fallback", 1, "WPA2", -80)
ANSWERED = host(sim.LAMP, "192.0.2.30")


def result(at, *assets, name="", steps=LISTENED, searched=True, checked=True, **more):
    """A finished scan that began at ``at`` and took five minutes. ``searched``: it asked the
    whole network, so who is not among its hosts did not answer."""
    iso = [datetime.fromtimestamp(t, timezone.utc).isoformat() for t in (at, at + 300)]
    stats = {"steps": steps, "status": "complete"}
    if searched:
        stats["discovery"] = {"rounds": [{"round": 1}]}
    if checked:
        stats["radio"] = {"doors": {"checked": {"seconds": 60, "channels": "all"}}}
    return {"run_id": name or f"run-{at:.0f}", "workflow": "survey", "target": "192.0.2.0/24",
            "started_at": iso[0], "finished_at": iso[1], "findings": [], "assets": list(assets),
            "stats": stats, **more}


def save(lab, *runs):
    lab.config.results_dir.mkdir(parents=True, exist_ok=True)
    for run in runs:
        path = lab.config.results_dir / f"{run['run_id']}.json"
        path.write_text(json.dumps(run), "utf-8")
        os.utime(lab.config.results_dir, ns=(time.time_ns(), time.time_ns()))


def looks(*runs):
    return sorted(map(doors_runs.look_of, runs), key=lambda k: -k.end)


class Slow(Lab):
    """Nothing here happens within a second: a roster comes every 30."""

    def run(self, seconds, step=2.5):
        return super().run(seconds, step)


def lab_with(tmp_path, *runs, addition=True, more=(), gone=False) -> Lab:
    """``gone``: the lamp is not in the network now."""
    lab = Slow(tmp_path, DoorsPart, addition=addition)
    lab.air.radios[sim.LAMP].on = not gone
    lab.known = replace(lab.known, devices=(*lab.known.devices, *more))
    save(lab, *runs)
    return lab


def events(lab):
    return [(e["kind"], e["level"]) for e in history.events(lab.config, part="doors")]


def rosters(lab, seconds, *rows):
    """A long time, in which the board says every 30 seconds that it hears these. Without the
    engine around the part, so that a day takes no time."""
    part = lab.engine.parts["doors"]
    for _ in range(round(seconds / 30)):
        for passed, said in ((29, protocol.Roster(rows)), (1, None)):
            lab.time, lab.steady = lab.time + passed, lab.steady + passed
            lab.engine.said = said
            if said:
                part.frame({}, lab.time)
            part.tick(lab.time)
        lab.engine.board.last = lab.steady
    lab.engine._publish(lab.time, lab.steady)


ROUTER_ROW = protocol.Station(sim.ROUTER, True, -53, 6, "", sim.OWN_NAME, False, 290)
LAMP_ROW = protocol.Station(sim.LAMP, False, -72, 6, sim.ROUTER, "", None, 15, 12, 20)
HOTSPOT_ROW = protocol.Station(sim.LAMP_HOTSPOT, True, -70, 6, "", "lamp fallback", True, 280)


def lamps(many):
    """So many more devices of ours, far from each other in their addresses."""
    macs = [f"02:00:00:00:{i:02X}:10" for i in range(1, many + 1)]
    return [Device(m.lower(), m, f"192.0.2.{100 + i}", f"lamp {i + 1}", "smart_device",
                   "Espressif", here=True, last_seen=START) for i, m in enumerate(macs)]


def hotspots_of(lab, devices_, on=True, **more):
    for d in devices_:
        mac = d.mac[:-2] + "11"
        lab.air.radios[mac] = sim.Radio(mac, -70, ssid="x", ap=True, open=True, on=on, **more)


# --------------------------------------------------------------------------- the board alone
def test_a_lamp_opens_its_hotspot_and_gives_it_up_again(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(200).air.scene("lamp_hotspot")
    lab.run(25)
    assert events(lab) == []                                   # one roster is not enough
    lab.run(275)
    assert events(lab) == [("door_open", "warn")]
    view = lab.view("doors")
    door, = view["doors"]
    assert door["id"] == DOOR and door["now"] and door["open"] and not door["sure"]
    assert door["device"]["name"] == "lamp" and door["rssi"] < -60
    assert view["state"] == "ok" and view["headline"] == "Open hotspot, maybe lamp"
    assert view["level"] == "warn" and view["at"] == door["last"]

    lab.air.scene("lamp_back")
    lab.run(120)
    assert events(lab) == [("door_open", "warn"), ("door_closed", "good")]
    view = lab.view("doors")
    assert view["doors"] == [] and view["earlier"][0]["id"] == DOOR
    assert not view["earlier"][0]["now"]
    assert view["earlier"][0]["back"] >= view["earlier"][0]["last"]
    event = history.events(lab.config, part="doors")[-1]
    assert event["title"] == "lamp is back in your network"
    assert event["data"] == {"ids": [DOOR], "devices": [sim.LAMP.lower()]}


def test_a_door_that_the_board_heard_is_shown_for_a_day(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(60)
    rosters(lab, 120, ROUTER_ROW, HOTSPOT_ROW)
    assert lab.view("doors")["doors"][0]["now"] is True
    rosters(lab, 900, ROUTER_ROW)
    assert lab.view("doors")["doors"][0]["now"] is False
    rosters(lab, DAY - 1200, ROUTER_ROW)
    assert len(lab.view("doors")["doors"]) == 1
    rosters(lab, 900, ROUTER_ROW)
    assert lab.view("doors")["doors"] == [] and events(lab) == [("door_open", "warn")]


def test_a_hotspot_on_another_channel_is_not_heard_and_that_is_said(tmp_path):
    lab = lab_with(tmp_path)
    lab.air.scene("lamp_hotspot", 1)
    lab.run(300)
    view = lab.view("doors")
    assert view["doors"] == [] and events(lab) == []
    assert view["headline"] == "Channel 6: none" and view["level"] == "none"
    assert view["live"]["state"] == "on" and view["live"]["channel"] == 6
    assert "channel 1" in view["live"]["words"]


def test_an_imitated_hotspot_is_never_called_ours(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(100).air.scene("false_door")
    lab.run(600)
    assert events(lab) == [("door_open", "warn")]
    door, = lab.view("doors")["doors"]
    assert door["imitated"] and not door["sure"] and door["where"] == "beside"
    assert "opened" not in door["title"]
    assert "opened" not in history.events(lab.config, part="doors")[0]["title"]


def test_a_lamp_that_restarts_all_day_is_one_event_and_spares_the_card(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(60)
    part, stored = lab.engine.parts["doors"], []
    keep = part.box.store
    part.box.store = lambda name, value: stored.append(name) or keep(name, value)
    for _ in range(96):                                        # 13 minutes on, 2 minutes off
        rosters(lab, 780, ROUTER_ROW, HOTSPOT_ROW)
        rosters(lab, 120, ROUTER_ROW)
    assert events(lab) == [("door_open", "warn")]
    assert 1 <= len(stored) <= 30


def test_a_restart_and_a_new_time_of_day_tell_nothing_again(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(100).air.scene("lamp_hotspot")
    lab.run(200)
    lab.restart_engine()
    lab.run(20)
    lab.set_clock(6 * HOUR)
    lab.run(300)
    assert events(lab) == [("door_open", "warn")]
    door, = lab.view("doors")["doors"]
    assert 0 <= lab.time - door["last"] < 60 and lab.time - door["first"] < 400


def test_times_of_this_session_move_with_the_clock(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(100).air.scene("lamp_hotspot")
    lab.run(100)
    before = lab.view("doors")["doors"][0]
    lab.air.radios[sim.LAMP_HOTSPOT].on = False
    lab.set_clock(HOUR)
    lab.run(5)
    after = lab.view("doors")["doors"][0]
    assert after["last"] - before["last"] == pytest.approx(HOUR, abs=1)
    assert after["first"] - before["first"] == pytest.approx(HOUR, abs=1)


def test_a_device_that_comes_back_within_one_roster_has_closed_its_hotspot(tmp_path):
    """Its last beacons and its first data stand in the same roster: that is no copy."""
    lab = lab_with(tmp_path).run(60)
    rosters(lab, 300, ROUTER_ROW, HOTSPOT_ROW)
    rosters(lab, 30, ROUTER_ROW, HOTSPOT_ROW, LAMP_ROW)
    assert lab.view("doors")["doors"][0]["where"] == "unknown"
    rosters(lab, 60, ROUTER_ROW, LAMP_ROW)                     # one missing line is no proof
    assert events(lab) == [("door_open", "warn"), ("door_closed", "good")]
    assert lab.view("doors")["doors"] == [] and lab.view("doors")["earlier"][0]["back"]


def test_old_data_does_not_bring_a_device_back(tmp_path):
    lab = lab_with(tmp_path).run(60)
    rosters(lab, 30, ROUTER_ROW, LAMP_ROW)
    rosters(lab, 30, ROUTER_ROW, HOTSPOT_ROW)
    rosters(lab, 30, ROUTER_ROW)                               # it was too weak once
    assert len(lab.view("doors")["doors"]) == 1
    rosters(lab, 30, ROUTER_ROW, HOTSPOT_ROW)
    assert events(lab) == [("door_open", "warn")]


def test_both_at_the_same_time_for_good_is_beside_and_never_closed(tmp_path):
    lab = lab_with(tmp_path).run(60)
    rosters(lab, 300, ROUTER_ROW, HOTSPOT_ROW, LAMP_ROW)
    rosters(lab, 600, ROUTER_ROW, LAMP_ROW)
    assert events(lab) == [("door_open", "warn")]
    door, = lab.view("doors")["doors"]
    assert door["where"] == "beside" and not door["imitated"]
    assert history.events(lab.config, part="doors")[0]["title"] \
        == "lamp offers its own hotspot, without a password"


def test_a_strength_that_wavers_does_not_change_the_judgement(tmp_path):
    lab = lab_with(tmp_path).run(60)
    said = []
    for dbm in (-72, -71, -52, -48, -47, -55, -49, -56, -47):
        rosters(lab, 30, ROUTER_ROW, LAMP_ROW, replace(HOTSPOT_ROW, rssi=dbm))
        said.append(lab.view("doors")["doors"][0]["imitated"])
    assert said == [False] * said.index(True) + [True] * (len(said) - said.index(True))
    assert 3 < said.index(True) < 8                            # one odd value is not enough


# --------------------------------------------------------------------------- many at once
def test_the_router_is_away_and_five_lamps_open_their_hotspots(tmp_path):
    five = lamps(5)
    lab = lab_with(tmp_path, more=five)
    lab.run(200).air.scene("router_off")
    lab.home = replace(home(), link=None, router=("", ""))
    lab.run(90)
    hotspots_of(lab, five)
    lab.run(90)
    view = lab.view("doors")
    assert view["burst"]["kind"] == "router" and view["burst"]["count"] == 5
    assert view["headline"] == "5 hotspots, your router was away" and view["level"] == "note"
    lab.air.scene("router_back", lab.time)
    lab.home = home()
    lab.run(120)
    hotspots_of(lab, five, on=False)
    for d in five:
        lab.air.radios[d.mac] = sim.Radio(d.mac, -70, bssid=sim.ROUTER)
    lab.run(900, 10)
    assert events(lab) == [("doors_router_away", "note")]
    view = lab.view("doors")
    assert view["doors"] == [] and view["burst"] is None and len(view["earlier"]) == 5


def test_hotspots_that_stay_after_the_router_is_back_count_as_usual(tmp_path):
    five = lamps(5)
    lab = lab_with(tmp_path, more=five)
    lab.run(200).air.scene("router_off")
    lab.home = replace(home(), link=None, router=("", ""))
    lab.run(90)
    hotspots_of(lab, five)
    lab.run(120)
    lab.air.scene("router_back", lab.time)
    lab.home = home()
    lab.run(1200, 10)
    assert events(lab) == [("doors_router_away", "note"), ("doors_many", "warn")]
    burst = lab.view("doors")["burst"]
    assert (burst["kind"], burst["count"]) == ("many", 5)
    lab.run(HOUR, 60)
    assert lab.view("doors")["burst"] is None and len(lab.view("doors")["doors"]) == 5


def test_a_box_that_never_heard_an_own_access_point_tells_of_a_door_as_usual(tmp_path):
    lab = lab_with(tmp_path)
    lab.home = Home(ready=True)
    lab.air.scene("router_off")
    lab.air.scene("lamp_hotspot")
    lab.run(300)
    assert events(lab) == [("door_open", "warn")]


def test_a_board_that_is_unplugged_does_not_make_the_router_go_away(tmp_path):
    """The Pi hangs on a cable, only the board had heard the router."""
    lab = lab_with(tmp_path)
    lab.home = replace(home(), link=None)
    lab.run(200)
    lab.plugged = False
    lab.run(400)
    save(lab, result(lab.time - 300, OWN, OPEN))
    lab.run(20)
    assert events(lab) == [("door_open", "bad")]


def test_twenty_nine_copies_are_one_event(tmp_path):
    crowd = lamps(29)
    lab = lab_with(tmp_path, more=crowd)
    for d in crowd:
        lab.air.radios[d.mac] = sim.Radio(d.mac, -70, bssid=sim.ROUTER, rate=2)
    lab.board.room = 200
    lab.run(100)
    hotspots_of(lab, crowd)
    lab.run(900, 10)
    assert events(lab) == [("doors_many", "warn")]
    view = lab.view("doors")
    assert view["burst"]["kind"] == "copies" and view["burst"]["count"] == 29
    assert view["headline"] == "29 hotspots at once: imitation?"
    assert len(view["doors"]) == 29


def test_never_more_than_64_doors_in_the_view(tmp_path):
    crowd = lamps(90)
    lab = lab_with(tmp_path, result(START - HOUR, OWN, *(
        access_point(d.mac[:-2] + "11", "x", 1, "OPEN") for d in crowd)), more=crowd)
    lab.run(10)
    assert len(lab.view("doors")["doors"]) == 64
    assert len(json.dumps(lab.view("doors"))) < 120_000


# --------------------------------------------------------------------------- the scans
def test_a_scan_that_ends_now_tells_of_its_door_once(tmp_path):
    lab = lab_with(tmp_path, result(START - DAY, OWN, ANSWERED), addition=False)
    lab.run(30)
    assert events(lab) == [] and lab.view("doors")["level"] == "good"
    save(lab, result(lab.time - 300, OWN, OPEN))
    lab.run(30)
    view = lab.view("doors")
    assert events(lab) == [("door_open", "bad")]
    assert view["headline"] == "Open hotspot: lamp" and view["level"] == "bad"
    assert history.events(lab.config, part="doors")[0]["title"] == view["doors"][0]["title"]
    save(lab, result(lab.time - 300, OWN, OPEN, name="again"))
    lab.run(30)
    assert len(events(lab)) == 1 and lab.view("doors")["doors"][0]["seen"] == 2
    save(lab, result(lab.time + 1, OWN, ANSWERED, name="back"))
    lab.run(400)
    assert events(lab) == [("door_open", "bad"), ("door_closed", "good")]
    assert lab.view("doors")["doors"] == [] and lab.view("doors")["earlier"][0]["back"]


def test_what_was_heard_before_the_first_start_is_shown_but_is_no_news(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN), gone=True)
    lab.run(200)
    assert events(lab) == [] and lab.view("doors")["level"] == "bad"


def test_a_scan_that_ended_while_the_dashboard_was_down_is_told_at_the_next_start(tmp_path):
    lab = lab_with(tmp_path, result(START - DAY, OWN, ANSWERED), addition=False)
    lab.run(30)
    lab.engine.close()
    save(lab, result(START + 60, OWN, OPEN))
    lab.time += 2 * HOUR
    lab.restart_engine()
    lab.run(30)
    lab.restart_engine()
    lab.run(30)
    assert events(lab) == [("door_open", "bad")]


def test_first_only_probably_then_surely_ours_is_told_twice_and_not_more(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(100).air.scene("lamp_hotspot")
    lab.run(200)
    save(lab, result(lab.time - 200, OWN, OPEN))
    lab.run(900, 10)
    assert events(lab) == [("door_open", "warn"), ("door_open", "bad")]
    door, = lab.view("doors")["doors"]
    assert door["sure"] and door["now"] and door["seen"] == 1     # from both ears
    assert door["last"] > lab.time - 60


def test_an_answer_from_before_the_hotspot_does_not_close_it(tmp_path):
    """The lamp answered when the long scan began, then it lost the network."""
    lab = lab_with(tmp_path)
    lab.run(400).air.scene("lamp_hotspot")
    lab.run(200)
    save(lab, result(lab.time - 450, OWN, ANSWERED))
    lab.run(120)
    assert events(lab) == [("door_open", "warn")]
    assert [d["id"] for d in lab.view("doors")["doors"]] == [DOOR]


def _unplugged(lab):
    lab.plugged = False
    return "board"


def _silent(lab):
    lab.board.silent = True
    return "silent"


def _no_addition(lab):
    lab.board.has_addition = False
    lab.board.restart()
    return "none"


def _restarted(lab):
    lab.restart_engine()
    return "on"


def _scanning(lab):
    lab.scan = {"run_id": "now"}
    return "on"


def _fault(lab):
    lab.engine.board.fault, lab.engine._due["switch"] = "No room.", lab.steady + 90
    return "fault"


def _off(lab):
    settings.save(lab.config, guard=False)
    return "off"


def _other_version(lab):
    lab.engine.board.other_version = True
    return "version"


@pytest.mark.parametrize("what", [_unplugged, _silent, _no_addition, _restarted, _scanning,
                                  _fault, _off, _other_version])
def test_the_door_of_a_scan_stays_whatever_happens_to_the_board(tmp_path, what):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN), gone=True)
    lab.run(120)
    before = lab.view("doors")
    state = what(lab)
    lab.run(3)
    if what is _other_version:                                 # until its next line
        lab.engine.board.other_version = True
        lab.engine.parts["doors"]._view = None
        after = lab.engine.parts["doors"].view(lab.time)
    else:
        lab.run(57)
        after = lab.view("doors")
    for field in ("doors", "headline", "level", "state", "why", "checked", "at"):
        assert after[field] == before[field], field
    assert after["level"] == "bad" and after["live"]["state"] == state
    assert after["scanning"] is (what is _scanning)
    assert (after["live"]["channel"] == 6) is (state == "on")


@pytest.mark.parametrize("plugged, addition, state", [
    (False, False, "board"), (True, False, "new"), (True, True, "new")])
def test_who_listens_right_after_the_start(tmp_path, plugged, addition, state):
    lab = lab_with(tmp_path, addition=addition)
    lab.plugged = plugged
    lab.run(.5, .25)
    assert lab.view("doors")["live"]["state"] == state


@pytest.mark.parametrize("ago, level, headline", [
    (25 * HOUR, "good", "None heard, all channels"), (27 * HOUR, "none", "Channel 6: none"),
    (9 * DAY, "none", "Channel 6: none")])
def test_nothing_heard_is_only_good_when_a_scan_listened_lately(tmp_path, ago, level, headline):
    lab = lab_with(tmp_path, result(START - ago, OWN, ANSWERED))
    lab.run(100)
    view = lab.view("doors")
    assert (view["level"], view["headline"]) == (level, headline)
    lab.plugged = False
    lab.run(30)
    assert lab.view("doors")["headline"].startswith(
        "None heard" if level == "good" else "Listened ")


def test_good_runs_out_by_itself(tmp_path):
    lab = lab_with(tmp_path, result(START - 25 * HOUR, OWN, ANSWERED), addition=False)
    lab.run(60)
    assert lab.view("doors")["level"] == "good"
    lab.run(1.5 * HOUR, 60)
    assert lab.view("doors")["level"] == "none"


def test_without_any_scan_the_board_alone_is_never_good(tmp_path):
    lab = lab_with(tmp_path).run(100)
    assert lab.view("doors")["level"] == "none" and lab.view("doors")["state"] == "ok"
    lab = lab_with(tmp_path / "2", addition=False).run(100)
    view = lab.view("doors")
    assert (view["state"], view["headline"]) == ("waiting", "Not listened yet")
    assert view["checked"] is None and view["at"] == START + 2.5


def test_a_scan_that_could_not_listen_says_why(tmp_path):
    busy = [{"module": "red.wifi_scan", "status": "skipped", "reason": "the adapter is busy"}]
    failed = result(START - HOUR, steps=busy)
    lab = lab_with(tmp_path, failed, addition=False).run(20)
    view = lab.view("doors")
    assert view["state"] == "unavailable" and "the adapter is busy" in view["why"]
    save(lab, result(START - DAY, OWN, OPEN))                  # an older one did listen
    lab.run(20)
    view = lab.view("doors")
    assert view["state"] == "ok" and view["level"] == "bad"
    assert view["checked"]["problem"] == "the adapter is busy"
    assert view["checked"]["at"] == START - DAY


def test_before_the_address_book_is_read_nothing_is_judged(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN), gone=True)
    book, lab.known = lab.known, Known()
    lab.run(20)
    view = lab.view("doors")
    assert (view["state"], view["headline"]) == ("waiting", "Reading the scans")
    assert view["doors"] == [] and view["earlier"] == [] and view["known"] == 0
    lab.known = book
    lab.run(40)
    assert lab.view("doors")["level"] == "bad" and lab.view("doors")["known"] == 5


def test_a_device_that_enters_the_book_later_brings_its_history_but_no_event(tmp_path):
    lab = lab_with(tmp_path, result(START - 3 * DAY, OWN, OPEN))
    book = lab.known
    lab.forget_device(sim.LAMP)
    lab.run(40)
    assert lab.view("doors")["doors"] == [] and lab.view("doors")["known"] == 4
    save(lab, result(lab.time - 300, OWN, ANSWERED))
    lab.known = replace(book)
    lab.run(60)
    view = lab.view("doors")
    assert view["doors"] == [] and events(lab) == []
    assert (view["earlier"][0]["seen"], view["earlier"][0]["looks"]) == (1, 2)


def test_a_new_name_is_shown_at_once_and_a_device_taken_out_is_gone(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(100).air.scene("lamp_hotspot")
    lab.run(100)
    lab.air.radios[sim.LAMP_HOTSPOT].on = False
    lab.known = replace(lab.known, devices=tuple(
        replace(d, name="hall light") if d.mac == sim.LAMP else d for d in lab.known.devices))
    lab.run(40)
    assert lab.view("doors")["doors"][0]["device"]["name"] == "hall light"
    lab.forget_device(sim.LAMP)
    lab.run(40)
    assert lab.view("doors")["doors"] == []


def test_a_running_scan_is_not_read_before_it_ends(tmp_path):
    lab = lab_with(tmp_path, result(START - DAY, OWN, ANSWERED), addition=False)
    lab.run(20)
    lab.scan = {"run_id": "now"}
    lab.run(5)
    save(lab, result(lab.time - 300, OWN, OPEN))
    lab.run(30)
    assert lab.view("doors")["scanning"] and lab.view("doors")["doors"] == []
    lab.scan = None
    lab.run(10)
    assert lab.view("doors")["level"] == "bad" and not lab.view("doors")["scanning"]


# --------------------------------------------------------------------------- whose business
def test_the_name_that_a_laptop_looks_for_is_nowhere(tmp_path):
    lab = lab_with(tmp_path)
    lab.air.radios[sim.LAPTOP].on = False
    lab.run(60)
    for _ in range(10):
        lab.engine.feed({"t": "wifi_roster", "part": 0, "of": 1, "stations": [
            {"mac": sim.LAPTOP, "ap": False, "rssi": -50, "n": 40, "d": 30, "ssid": "Cafe",
             "bssid": sim.STRANGER}]})
        lab.run(30)
    save(lab, result(lab.time - 300, OWN, client(sim.LAPTOP, sim.STRANGER)))
    lab.run(30)
    assert events(lab) == [] and lab.view("doors")["doors"] == []
    everything = json.dumps(lab.view("doors")) + "".join(
        p.read_text("utf-8") for p in files.folder(lab.config).glob("*.json*"))
    assert "Cafe" not in everything and sim.STRANGER not in everything


def test_a_device_of_another_place_has_no_door_here(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN))
    lab.known = replace(lab.known, devices=tuple(
        replace(d, here=False) if d.mac == sim.LAMP else d for d in lab.known.devices))
    lab.air.scene("lamp_hotspot")
    lab.run(200)
    assert lab.view("doors")["doors"] == [] and events(lab) == []
    assert lab.view("doors")["known"] == 4


def test_the_part_sends_nothing_and_borrows_nothing(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN))
    lab.run(10)
    box = lab.engine.parts["doors"].box

    def never(*_args, **_more):
        raise AssertionError("side doors only listens")
    for name in ("sweep", "adapter", "ping", "track", "need_addition", "look_at_link",
                 "try_again", "may_ask"):
        assert hasattr(box, name)
        setattr(box, name, never)
    lab.engine.board.send = never
    lab.run(250)
    for verb in ("mine", "refresh", "start", "stop", "clear"):
        assert not lab.ask("doors", verb).ok
    lab.run(1)
    assert "doors" not in lab.engine._failing and lab.view("doors")["state"] == "ok"


def test_whose_is_this_access_point(tmp_path):
    many = lamps(5)
    run = result(START - HOUR, OWN, access_point(sim.NEIGHBOUR, sim.NEIGHBOUR_NAME),
                 *(client(d.mac, sim.NEIGHBOUR) for d in many))
    lab = lab_with(tmp_path, run, more=many).run(20)
    assert lab.view("doors")["unknown_point"] == {
        "bssid": sim.NEIGHBOUR, "count": 5, "ssid": sim.NEIGHBOUR_NAME, "channel": 6}
    assert lab.view("doors")["doors"] == []                    # a question, no accusation
    assert not lab.ask("doors", "mine", bssid=sim.TWIN, yes=True).ok
    assert not lab.ask("doors", "mine", bssid=sim.NEIGHBOUR, yes="yes").ok
    assert not lab.ask("doors", "mine", bssid=[sim.NEIGHBOUR], yes=True).ok
    assert settings.load(lab.config).mine == ()
    answer = lab.ask("doors", "mine", bssid=sim.NEIGHBOUR, yes=True)
    assert answer.ok and answer.words == "Noted: it is yours."
    assert settings.load(lab.config).mine == (sim.NEIGHBOUR,)
    assert lab.view("doors")["unknown_point"] is None
    save(lab, result(START - HOUR, OWN, name="other"))
    lab.run(20)
    assert lab.view("doors")["unknown_point"] is None
    again = lab.ask("doors", "mine", bssid=sim.NEIGHBOUR, yes=False)
    assert again.words == "This access point is not in question any more."


def test_no_it_is_not_ours(tmp_path):
    many = lamps(5)
    run = result(START - HOUR, OWN, access_point(sim.NEIGHBOUR, sim.NEIGHBOUR_NAME),
                 *(client(d.mac, sim.NEIGHBOUR) for d in many))
    lab = lab_with(tmp_path, run, more=many).run(20)
    assert lab.ask("doors", "mine", bssid=sim.NEIGHBOUR, yes=False).words \
        == "Noted: it is not yours."
    lab.home = replace(home(), not_mine=frozenset({sim.NEIGHBOUR}))
    lab.run(40)
    view = lab.view("doors")
    assert view["unknown_point"] is None and events(lab) == []
    assert {d["kind"] for d in view["doors"]} == {"elsewhere"} and len(view["doors"]) == 5


# --------------------------------------------------------------------------- how it runs
def test_a_crowd_and_a_thousand_devices_do_not_hold_the_engine_up(tmp_path, monkeypatch):
    many = [Device(m.lower(), m, "", f"thing {i}", "smart_device", "Espressif", here=True)
            for i in range(1000) for m in [f"02:00:00:{i >> 8:02X}:{i & 255:02X}:10"]]
    lab = lab_with(tmp_path, more=many)
    lab.board.room = 400
    lab.air.scene("crowd")
    lab.run(65)
    part, calls = lab.engine.parts["doors"], []
    real = part_doors.hotspots
    monkeypatch.setattr(part_doors, "hotspots", lambda *a, **k: calls.append(1) or real(*a, **k))
    frame = {"t": "wifi_roster", "part": 0, "of": 4, "stations": [
        {"mac": f"02:00:00:00:{i:02X}:11", "ap": True, "n": 9, "ssid": "x", "open": True,
         "rssi": -60, "channel": 6} for i in range(64)]}
    lab.engine.said = protocol.parse(frame)

    def cost(work) -> float:
        times = []
        for _ in range(30):
            began = time.thread_time()
            work()
            times.append(time.thread_time() - began)
        return sorted(times)[3]
    assert cost(lambda: part.frame(frame, lab.time)) < .001 and not calls
    part.tick(lab.time)
    assert not calls                                           # the roster is still coming in
    lab.engine.said = None
    assert cost(lambda: part.tick(lab.time)) < .001


def test_strangers_access_points_cost_nothing(tmp_path, monkeypatch):
    lab = lab_with(tmp_path).run(40)
    seen = []
    real = part_doors.hotspots
    monkeypatch.setattr(part_doors, "hotspots", lambda spots, *a, **k: seen.extend(
        s.bssid for s in spots) or real(spots, *a, **k))
    for i in range(60):
        mac = f"02:00:00:07:{i:02X}:01"
        lab.air.radios[mac] = sim.Radio(mac, -60, ssid=f"n{i}", ap=True)
    lab.run(60)
    assert sim.ROUTER in seen and not any(b.startswith("02:00:00:07") for b in seen)


def test_a_day_without_news_and_an_evening_with_some(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, ANSWERED))
    lab.run(60)
    began = time.thread_time()
    rosters(lab, DAY, ROUTER_ROW, LAMP_ROW)
    assert time.thread_time() - began < 5
    assert events(lab) == [] and lab.view("doors")["level"] == "good"
    rosters(lab, HOUR, ROUTER_ROW, HOTSPOT_ROW)
    rosters(lab, HOUR, ROUTER_ROW, LAMP_ROW)
    assert events(lab) == [("door_open", "warn"), ("door_closed", "good")]
    part = lab.engine.parts["doors"]
    assert list(part._live) == [DOOR] and not part._coming and len(part._joined) == 1


def test_the_view_does_not_change_without_news(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN), gone=True)
    lab.run(100)
    before = json.dumps(lab.view("doors"))
    lab.run(400)
    assert json.dumps(lab.view("doors")) == before
    assert lab.engine.parts["doors"].pulse(lab.time) is None


def test_an_endless_or_empty_roster_harms_nothing(tmp_path):
    lab = lab_with(tmp_path).run(40)
    part = lab.engine.parts["doors"]
    for i in range(40):                                        # one part after the other, 10 s
        lab.engine.feed({"t": "wifi_roster", "part": i, "of": 64, "stations": [
            {"mac": f"02:00:00:{i:02X}:{k:02X}:77", "n": 1} for k in range(64)]})
        lab.run(.25, .25)
        assert sum(len(c.rows) for c in part._coming.values()) <= 64 * 24
    for odd in ([], None, 5, [None, {}, {"mac": 5}, {"mac": sim.LAMP_HOTSPOT, "ap": "yes"}]):
        lab.engine.feed({"t": "wifi_roster", "stations": odd})
        lab.run(2)
    assert lab.view("doors")["state"] == "ok" and lab.view("doors")["doors"] == []


@pytest.mark.parametrize("kept", [
    "", "[1", "[]", "null", '{"v": 2, "cases": 5}', '{"v": 1, "looked": "x", "cases": {"a": 1}}',
    '{"v": 1, "looked": null, "cases": [5, {}, {"mac": "x"}, {"mac": "00:00:5E:00:53:34"},'
    ' {"mac": "00:00:5E:00:53:34", "first": 1, "last": true},'
    ' {"mac": "00:00:5E:00:53:34", "first": 1, "last": 2, "hits": "x", "more": 1}]}'])
def test_a_damaged_memory_costs_nothing_but_the_memory(tmp_path, kept):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN), gone=True)
    path = files.folder(lab.config) / "doors.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(kept, "utf-8")
    lab.run(100)
    assert lab.view("doors")["level"] == "bad" and lab.view("doors")["state"] == "ok"


def test_odd_results_do_not_cost_the_others(tmp_path):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN), gone=True)
    folder = lab.config.results_dir
    good = json.dumps(result(START - 60, OWN, OPEN))
    (folder / "cut.json").write_text(good[:len(good) // 2], "utf-8")
    (folder / "list.json").write_text("[]", "utf-8")
    (folder / "empty.json").write_text("", "utf-8")
    save(lab, result(START - 50, 5, None, {"kind": "wifi_ap"}, {"kind": "wifi_ap", "extra": 7},
                     {"kind": "wifi_client", "mac": sim.LAMP, "extra": {
                         "bssid": sim.NEIGHBOUR, "packets": "many"}}, name="odd",
                     findings=[1, {"type": "scan_side_effect", "evidence": 5}]),
         {**result(START - 40, OWN, name="odd2"), "stats": 5, "assets": 7},
         {**result(START - 30, OWN, name="odd3"), "started_at": "yesterday"})
    lab.run(30)
    assert lab.view("doors")["state"] == "ok"
    assert [d["id"] for d in lab.view("doors")["doors"]] == [DOOR]


def test_results_that_cannot_be_read_are_said_and_tried_again(tmp_path, monkeypatch):
    lab = lab_with(tmp_path, result(START - HOUR, OWN, OPEN), gone=True)
    real = part_doors.read_scans

    def fails(*_args):
        raise MemoryError("on purpose")
    monkeypatch.setattr(part_doors, "read_scans", fails)
    lab.run(30)
    assert lab.view("doors")["state"] == "error" and "again" in lab.view("doors")["why"]
    monkeypatch.setattr(part_doors, "read_scans", real)
    lab.run(70)
    assert lab.view("doors")["state"] == "ok" and lab.view("doors")["level"] == "bad"


def test_a_card_that_refuses_is_not_asked_all_the_time(tmp_path):
    lab = lab_with(tmp_path)
    lab.run(60)
    tries, part = [], lab.engine.parts["doors"]
    part.box.store = lambda *_: tries.append(1) and False
    lab.air.scene("lamp_hotspot")
    lab.run(1200, 10)
    assert 1 <= len(tries) <= 5 and events(lab) == [("door_open", "warn")]


# --------------------------------------------------------------------------- many scans, one story
BOOK = Known(tuple(devices()), ready=True)


def test_the_story_over_the_scans():
    runs = [result(START - i * DAY, OWN, CLOSED if i in (3, 4, 6) else ANSWERED)
            for i in range(1, 8)]
    (story,), newest = doors_runs.stories(looks(*runs), BOOK, home())
    assert (story.seen, story.looks, story.misses) == (3, 7, 2)
    assert (story.first, story.last) == (START - 6 * DAY, START - 3 * DAY)
    assert story.back == START - 2 * DAY and not story.current
    assert newest.look.at == START - DAY and newest.own_heard


@pytest.mark.parametrize("silent, current", [(2, True), (3, False)])
def test_a_door_is_an_earlier_one_after_three_scans_without_it(silent, current):
    runs = [result(START - i * DAY, OWN) for i in range(1, silent + 1)]
    (story,), _ = doors_runs.stories(looks(result(START - 9 * DAY, OWN, OPEN), *runs), BOOK,
                                     home())
    assert story.current is current and story.back is None


def test_a_scan_that_heard_no_network_at_all_has_missed_nothing():
    runs = [result(START - i * DAY) for i in range(1, 5)]
    (story,), newest = doors_runs.stories(looks(result(START - 9 * DAY, OWN, OPEN), *runs), BOOK,
                                          home())
    assert story.current and story.looks == 1
    assert doors_runs.checked_of(newest)["networks"] == 0      # and that is said


def test_old_results_make_no_doors_that_never_were():
    """Old runs listed clients as access points, without a name, a channel or a cipher."""
    bare = access_point(sim.CAMERA, "", "", "", "", "kismet")
    bare["extra"].pop("beacons")
    old = dict(steps=[], checked=False, searched=False)
    runs = [result(START - 3 * DAY, OWN, bare, **old), result(START - 2 * DAY, OWN, OPEN, **old),
            result(START - DAY, **old)]
    (story,), _ = doors_runs.stories(looks(*runs), BOOK, home())
    assert story.door.device.mac == sim.LAMP and (story.seen, story.looks) == (1, 2)


def test_what_is_known_about_how_a_scan_listened():
    def checked(*runs):
        return doors_runs.checked_of(doors_runs.stories(looks(*runs), BOOK, home())[1])
    assert checked() is None
    assert checked(result(START, OWN)) == {
        "at": START, "seconds": 60, "channels": "all", "five": [],
        "bands": {"2.4": "listened", "5": "none"}, "networks": 1, "own_heard": True,
        "problem": ""}
    old = checked(result(START, OWN, checked=False))
    assert old["seconds"] is None and old["channels"] == [6]   # only what is proven
    far = access_point(sim.NEIGHBOUR, "Next door", 11)
    assert checked(result(START, OWN, far, checked=False))["channels"] == "all"
    kismet = access_point(sim.NEIGHBOUR, "Next door", 6, by="kismet")
    assert checked(result(START, OWN, kismet, checked=False))["channels"] == "all"
    assert not checked(result(START, far))["own_heard"]


def test_when_it_listened_and_whom_the_scan_pushed_off():
    late = [{"module": "red.recon_nmap", "status": "ran", "seconds": 3900}, *LISTENED]
    run = result(START, OWN, ANSWERED, OPEN, steps=late, findings=[
        {"type": "scan_side_effect", "evidence": "stopped_answering=192.0.2.30,192.0.2.31"}])
    (story,), newest = doors_runs.stories(looks(run), BOOK, home())
    assert story.minutes == 65 and story.pushed and story.last == START + 3900
    assert doors_runs.checked_of(newest)["at"] == START + 3900
    assert not story.door.sure and "answered" in story.door.signs


def test_asked_once_more_by_the_roll_call():
    run = result(START, OWN, ANSWERED, OPEN)
    run["stats"]["radio"]["doors"]["asked"] = {sim.LAMP: False, "x": True, sim.CAMERA: "no"}
    look = doors_runs.look_of(run)
    assert look.asked == {sim.LAMP: False}
    assert doors_runs.judge(look, BOOK, home()).doors[0].sure


def test_a_look_answers_like_the_whole_result_and_does_not_keep_it():
    run = result(START, OWN, ANSWERED, host(sim.PI, "192.0.2.10"))
    run["stats"]["network"] = {"scanner_ips": ["192.0.2.10"]}
    run["stats"]["discovery"]["unasked"] = ["192.0.2.128/25"]
    record, look = RunRecord(run), doors_runs.look_of(run)
    said = {ip: look.searched(ip) for ip in ("192.0.2.30", "192.0.2.40", "192.0.2.10",
                                             "192.0.2.200", "192.0.2.255", "198.51.100.1")}
    assert said == {ip: record.searched(ip) for ip in said}
    assert said["192.0.2.40"] and not said["192.0.2.200"] and not said["192.0.2.10"]

    class Asset(dict):
        pass
    thing = Asset(host(sim.CAMERA, "192.0.2.40"))
    kept = weakref.ref(thing)
    look = doors_runs.look_of(result(START, OWN, thing))
    del thing
    assert kept() is None and look.hosts == {sim.CAMERA: True}


def test_every_file_is_read_once(tmp_path, monkeypatch):
    lab = lab_with(tmp_path, result(START - DAY, OWN), result(START - HOUR, OWN, OPEN),
                   {**result(START, OWN, name="running"), "finished_at": ""})
    read, real = [], doors_runs._load
    monkeypatch.setattr(doors_runs, "_load", lambda p: read.append(p) or real(p))
    reader = doors_runs.Looks(lab.config)
    assert [k.at for k in reader.read()] == [START - HOUR, START - DAY]
    assert len(read) == 3
    save(lab, result(START + DAY, OWN))
    assert len(reader.read()) == 3 and len(read) == 4


# --------------------------------------------------------------------------- what is news
def a_door(i, open_=True, where="left", sure=True, imitated=False):
    mac = f"02:00:00:00:{i:02X}:10"
    return Door("hotspot", Device(mac.lower(), mac), Spot(mac[:-2] + "11", "x", 1, open_), sure,
                where, imitated)


def mac_of(i):
    return f"02:00:00:00:{i:02X}:10"


def kinds(events_):
    return [(kind, level, len(macs)) for kind, level, macs in events_]


def played(watch, times, doors, connected=(), ear="board"):
    return kinds(e for t in times for e in watch.look(t, doors, connected, ear))


def test_the_board_needs_two_rosters_and_tells_once_until_the_device_is_back():
    w = Watch()
    assert w.look(0, [a_door(1)], [], "board") == []
    assert played(w, range(30, 40000, 30), [a_door(1)]) == [("door_open", "bad", 1)]
    assert played(w, [40100], []) == played(w, [40300], [a_door(1)]) == []
    again = Watch(json.loads(json.dumps(w.stored())))
    assert played(again, [41000], [a_door(1)]) == []
    assert played(again, [41030], [], [mac_of(1)]) == [("door_closed", "good", 1)]
    assert played(again, [41060], [], [mac_of(1)]) == []


def test_a_door_that_becomes_worse_is_told_once_more():
    w, maybe = Watch(), a_door(1, True, "unknown", False)
    assert played(w, [0], [maybe], ear="scan") == [("door_open", "warn", 1)]
    assert played(w, [60], [a_door(1)], ear="scan") == [("door_open", "bad", 1)]
    for t in range(120, 9000, 120):
        assert played(w, [t], [maybe]) == played(w, [t + 60], [a_door(1)]) == []


def test_the_worse_of_two_hotspots_of_one_device_counts():
    w, quiet = Watch(), a_door(1, False, "beside", False)
    assert played(w, [0], [a_door(1), quiet], ear="scan") == [("door_open", "bad", 1)]


def test_a_protected_hotspot_beside_the_network_is_no_news():
    w = Watch()
    assert played(w, range(0, 200000, 600), [a_door(2, False, "beside", False)], [mac_of(2)]) == []
    assert played(w, range(200000, 260000, 600), [a_door(3, True, "beside", False)],
                  [mac_of(3)]) == [("door_open", "warn", 1)]


def test_printers_do_not_make_a_crowd_of_one_lamp():
    w = Watch()
    printers = [a_door(i, False, "beside", False) for i in range(2, 8)]
    assert played(w, [0], [a_door(1), *printers], ear="scan") == [("door_open", "bad", 1)]


def test_while_the_router_is_away_all_doors_are_one_note():
    w, five = Watch(), [a_door(i) for i in range(1, 6)]
    w.router(-1, True)
    w.router(0, False)
    assert w.look(30, five, [], "scan") == []                  # silent for half a minute: wait
    w.router(200, False)
    assert played(w, [200], five, ear="scan") == [("doors_router_away", "note", 5)]
    assert played(w, [230], [a_door(i) for i in range(1, 9)], ear="scan") == []
    w.router(300, True)
    assert played(w, [330], [], [mac_of(i) for i in range(1, 7)]) == [] and len(w.cases) == 2
    assert played(w, [400], [a_door(9)], ear="scan") == []     # late, and still the same story
    w.router(420, False)
    w.router(500, False)
    assert played(w, [500], [a_door(10)], ear="scan") == []    # away again: still the same
    w.router(510, True)
    two = [a_door(7), a_door(8)]
    assert played(w, [1115], two) == [("door_open", "bad", 1)] * 2


def test_a_new_password_is_one_event_for_all_ten():
    w, ten = Watch(), [a_door(i) for i in range(1, 11)]
    w.router(-1, True)
    w.router(0, False)
    w.router(200, False)
    w.look(200, ten, [], "scan")
    w.router(300, True)
    assert played(w, range(330, 3000, 30), ten) == [("doors_many", "warn", 10)]


def test_stragglers_belong_to_the_crowd_and_a_later_one_counts_by_itself():
    w = Watch()
    assert played(w, [0], [a_door(1)], ear="scan") == [("door_open", "bad", 1)]
    assert played(w, [60], [a_door(i) for i in range(1, 6)], ear="scan") \
        == [("doors_many", "warn", 5)]
    assert played(w, [120], [a_door(i) for i in range(1, 8)], ear="scan") == []
    assert w.crowd("many", 0) == 6
    assert played(w, [9000], [a_door(9)], ear="scan") == [("door_open", "bad", 1)]


def test_an_imitation_stays_while_the_real_lamp_talks():
    w = Watch()
    copy = a_door(1, True, "beside", False, True)
    assert played(w, [0], [copy], [mac_of(1)], "scan") == [("door_open", "warn", 1)]
    assert played(w, [60], [], [mac_of(1)]) == [] and len(w.cases) == 1


def test_a_device_that_answered_when_it_was_asked_once_more_is_back():
    w = Watch()
    w.look(0, [a_door(1)], [], "scan")
    assert played(w, [900], [a_door(1, True, "back", False)], ear="scan") \
        == [("door_closed", "good", 1)]
    assert not w.cases


def test_a_door_that_nobody_heard_for_a_month_is_forgotten():
    w = Watch()
    w.look(0, [a_door(1)], [], "scan")
    w.look(KEEP + 60, [], [], "scan")
    assert not w.cases


def test_what_was_stored_grows_old_with_the_time_of_day():
    """The Pi starts with the time at which it was switched off, and learns the real one later."""
    w = Watch()
    w.look(500, [a_door(1)], [], "scan")
    kept = w.stored(offset=START)
    assert kept[0]["last"] == START + 500
    later = Watch(kept, offset=START + 400, began=100.0)
    assert later.cases[mac_of(1)].last == 100.0
    later.clock_moved(40 * DAY)
    later.look(130, [], [], "board")
    assert not later.cases
