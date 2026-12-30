# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radio guard inside the real engine, with a simulated board and a clock turned by hand."""
import json
import time
from dataclasses import replace

import pytest

from core import device_names, esp_link
from core.radio import files, guard_store, guard_words, history, part_guard, protocol, settings
from core.radio.guard_rules import LEARN_S
from core.radio.known import Device, Home, Known, Point
from core.radio.part_guard import GuardPart
from core.radio.parts import NO_BOARD, Part
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, devices, home

HOUR, DAY = 3600.0, 86400.0
STEP = 5.0


@pytest.fixture(autouse=True)
def machine(tmp_path, monkeypatch):
    """The time of day is right, the machine was not restarted, and there is one maker."""
    clock = tmp_path / "clock-is-set"
    clock.touch()
    monkeypatch.setattr(part_guard, "CLOCK_SET", str(clock))
    monkeypatch.setattr(part_guard, "boot_id", lambda: "boot-1")
    monkeypatch.setattr(part_guard, "maker_lists", lambda config: ["list"])
    monkeypatch.setattr(part_guard, "load_oui", lambda path: {"00005E": "Example Corp."})
    return clock


def make(tmp_path, *more, learned=True, addition=True, **kept) -> Lab:
    lab = Lab(tmp_path / "box", GuardPart, *more, addition=addition)
    if learned:
        write(lab, begun=START - 30 * DAY, learned={sim.ROUTER: LEARN_S, sim.ROUTER_2: LEARN_S},
              **kept)
    return lab


def write(lab, **kept) -> None:
    files.write_json(path(lab), guard_store.Kept(**kept).dump(), durable=True)


def path(lab):
    return files.folder(lab.config) / "guard.json"


def events(lab):
    return [e["kind"] for e in history.events(lab.config, limit=1000) if e["part"] == "guard"]


def go_home(lab, now: Home) -> None:
    lab.home, lab.engine._due["facts"] = now, 0


def book(lab, *found) -> None:
    lab.known = Known(tuple(found), {}, {}, ready=True)
    lab.engine._due["facts"] = 0


def by_name(view):
    return {d["name"]: d for d in view["devices"]}


def quick(lab, seconds, lines=True, frames_s=70, reports=0):
    """Hours in a moment: the engine's memory and the part, without everything else that the
    engine does. A heartbeat every 5 s, a list every 30 s if the addition listens, and as many
    raw reports of today's firmware with each heartbeat."""
    engine, board, part = lab.engine, lab.board, lab.engine.parts["guard"]

    def give(frame):
        engine.said = protocol.parse(frame)
        engine.board.frame(frame)
        if isinstance(engine.said, protocol.Roster):
            engine.presence.feed(engine.said, lab.steady)
        part.frame(frame, lab.time)

    for i in range(round(seconds / 5)):
        lab.time, lab.steady, board.now = lab.time + 5, lab.steady + 5, board.now + 5
        if lines:
            board.seen += 5 * frames_s
            give({"t": "heartbeat", "channel": 6, "uptime_ms": board.uptime,
                  "frames_seen": board.seen})
            for n in range(reports):
                give({"t": "detection", "type": "evil_twin", "severity": "high",
                      "mac": (sim.ROUTER, sim.ROUTER_2)[n % 2], "channel": 6})
            for radio in lab.air.heard(6) if board.on and frames_s else ():
                board.last[radio.mac] = board.now
                board.frames[radio.mac] = board.frames.get(radio.mac, 0) + round(5 * radio.rate + 1)
            if board.on and i % 6 == 5:
                board._roster()
                rows, board._out = board._out, []
                for _at, frame in rows:
                    give(frame)
        engine.said = None
        part.tick(lab.time)
    engine.views["guard"] = part.view(lab.time)
    return lab


def test_every_state_has_its_words():
    assert set(part_guard.STATES) == set(guard_words.STATES)


# --- an ordinary evening -------------------------------------------------------------
def test_it_names_the_devices_of_the_own_wifi(tmp_path):
    lab = make(tmp_path)
    lab.run(.5 * HOUR, STEP)
    v = lab.view("guard")
    assert (v["state"], v["level"], v["word"], v["mode"]) == ("ok", "good", "Listening", "full")
    assert v["headline"] == "Listening, 4 devices heard" and v["why"] == ""
    assert [d["name"] for d in v["devices"]] == ["camera", "lamp", "laptop", "Sam's phone"]
    lamp = by_name(v)["lamp"]
    assert lamp == {"mac": sim.LAMP, "key": sim.LAMP.lower(), "name": "lamp",
                    "kind": "Smart-home device", "ip": "192.0.2.30", "maker": "Espressif",
                    "known": True, "new": False, "joined": True, "near": "",
                    "rssi": lamp["rssi"], "signal": "fair", "now": True, "first": None,
                    "last": None, "band": "2.4"}
    assert (v["devices_now"], v["hidden_now"], v["new_now"], v["neighbours_now"]) == (4, 0, 0, 2)
    assert v["channel"] == v["own_channel"] == 6 and v["right_channel"] is True
    assert v["net"] == sim.OWN_NAME and v["heard_day"] == 1.0 and v["learned_h"] is None
    assert v["gaps"] == [] and v["alarms_day"] is None and v["frames_s"] is None
    assert v["since"] == START - 30 * DAY and v["on"] is True and events(lab) == []


def test_todays_firmware_counts_hours_and_names_nobody(tmp_path):
    lab = make(tmp_path, learned=False, addition=False)
    lab.run(.5 * HOUR, STEP)
    v = lab.view("guard")
    assert v["heard_day"] is None and v["headline"] == "Listening for attacks only"
    lab.run(HOUR, STEP)
    v = lab.view("guard")
    assert (v["state"], v["level"], v["mode"]) == ("ok", "note", "basic")
    assert v["why"] == "Needs the radio addition on the board to name devices."
    assert v["heard_day"] == 1.0 and v["since"] == v["begun"] == pytest.approx(START + 5, abs=6)
    assert v["devices"] == [] and v["devices_now"] is v["hidden_now"] is v["neighbours_now"] is None
    assert v["learned_h"] == 0 and 60 < v["frames_s"] < 200 and v["right_channel"] is True
    assert lab.board.commands == []


def test_a_day_of_raw_reports_is_no_attack(tmp_path):
    lab = make(tmp_path, learned=False, addition=False)
    lab.air.scene("second_point")
    lab.run(60, STEP)
    seen = set()
    for _ in range(24):
        quick(lab, HOUR, reports=4)
        v = lab.view("guard")
        seen.add((v["state"], v["level"], str(v["alarms_day"])))
    assert seen == {("ok", "note", "None")} and events(lab) == [] and v["heard_day"] == 1.0


def test_the_first_half_minute_says_nothing_wrong(tmp_path):
    """The addition reports itself after 29 seconds, and the clock is set before it."""
    lab = make(tmp_path)
    lab.board._due["status"] = lab.board.now + 29
    said = []
    for i in range(120):
        if i == 40:
            lab.set_clock(120)
        v = lab.run(.5).view("guard")
        said += [(v["state"], v["headline"], v["why"])]
    assert not any("Needs the radio addition" in why for _, _, why in said)
    assert said[0][:2] == ("waiting", "Starting") and said[-1][1] == "Listening, 4 devices heard"
    assert {s for s, _, _ in said} == {"waiting", "ok"}


def test_another_version_a_fault_and_a_trial_stay_basic(tmp_path):
    lab = make(tmp_path, addition=False)
    lab.run(60, STEP)
    lab.board.say(t="guard_status", v=2, on=False)
    v = lab.run(5).view("guard")
    assert v["mode"] == "basic" and "another version" in v["why"] and v["state"] == "ok"
    lab.board.say(t="guard_status", v=1, on=False, trial=True)
    v = lab.run(5).view("guard")
    assert v["mode"] == "basic" and v["why"] == "The radio addition is being switched on."
    lab.engine.board.fault, lab.engine._due["switch"] = "No room.", lab.steady + 60
    v = lab.run(5).view("guard")
    assert v["mode"] == "basic" and v["why"] == "No room."
    assert lab.ask("guard", "on").ok and lab.engine.board.fault == ""


# --- how long it listened -----------------------------------------------------------------
@pytest.mark.parametrize("deaf, reason, word", [
    (lambda lab: go_home(lab, home(channel=11)), "channel", "Wrong channel"),
    (lambda lab: setattr(lab.air, "deaf", 1.0), "nothing", "Hears nothing")])
def test_it_is_never_green_while_it_is_deaf(tmp_path, deaf, reason, word):
    lab = make(tmp_path)
    write(lab, begun=START, learned={sim.ROUTER: LEARN_S})
    lab.run(60, STEP)
    quick(lab, 12 * HOUR - 60)
    deaf(lab)
    levels = set()
    lab.run(300, STEP)
    for _ in range(24):
        quick(lab, HOUR / 2 - 15, frames_s=0 if reason == "nothing" else 70)
        levels.add(lab.view("guard")["level"])
    v = lab.view("guard")
    assert v["heard_day"] == pytest.approx(.5, abs=.02) and levels == {"warn"}
    assert v["word"] == word and v["since"] == pytest.approx(START + 12 * HOUR, abs=60)
    (gap,) = v["gaps"]
    assert gap["why"] == reason and gap["to"] is None and gap["words"]
    assert events(lab) == (["channel_moved"] if reason == "channel" else [])
    assert v["devices"] == [] and v["devices_now"] is None
    if reason == "channel":
        assert v["headline"] == "Wrong channel: Wi-Fi 11, board 6" and v["right_channel"] is False
        assert (v["channel"], v["own_channel"]) == (6, 11)


def test_the_router_comes_back_to_the_channel(tmp_path):
    lab = make(tmp_path)
    lab.run(600, STEP)
    lab.air.scene("move_channel", 11)
    go_home(lab, home(channel=11))
    lab.run(1200, STEP)
    lab.air.scene("move_channel", 6)
    go_home(lab, home(channel=6))
    lab.run(60, STEP)
    assert lab.view("guard")["word"] == "Listening"              # at once ...
    lab.run(300, STEP)
    moved, right = history.events(lab.config, part="guard")      # ... and told when it lasts
    assert moved["title"] == "Your Wi-Fi moved from channel 6 to 11"
    assert moved["data"] == {"channel": 11, "was": 6} and moved["level"] == "warn"
    assert right["title"] == "Your Wi-Fi is on channel 6 again"
    assert lab.view("guard")["devices_now"] == 4


def test_a_box_that_was_carried_elsewhere_has_not_moved_the_router(tmp_path):
    lab = make(tmp_path)
    lab.run(600, STEP)
    other = "00:00:5E:00:53:B1"
    there = home(channel=11)
    go_home(lab, replace(there, points={other: Point(other, "Elsewhere", 11)},
                         link=replace(there.link, bssid=other, ssid="Elsewhere")))
    lab.run(1200, STEP)
    v = lab.view("guard")
    assert events(lab) == [] and v["level"] == "warn"
    assert v["headline"] == "Wrong channel: Wi-Fi 11, board 6"


def test_a_restarting_router_that_tries_a_channel_is_no_news(tmp_path):
    lab = make(tmp_path)
    lab.run(600, STEP)
    go_home(lab, home(channel=11))
    lab.run(90, STEP)
    go_home(lab, home(channel=6))
    lab.run(600, STEP)
    assert events(lab) == [] and lab.view("guard")["level"] == "good"


def test_two_own_access_points_and_the_one_of_the_pi_moves(tmp_path):
    lab = make(tmp_path)
    lab.air.scene("second_point")
    lab.run(300, STEP)
    lab.air.scene("move_channel", 11)
    there = home(channel=11)
    go_home(lab, replace(there, points={**there.points, sim.ROUTER_2: Point(
        sim.ROUTER_2, sim.OWN_NAME, 6)}))
    lab.run(1200, STEP)
    v = lab.view("guard")
    assert events(lab) == [] and v["right_channel"] is True and v["level"] == "note"
    assert v["why"] == ("Another access point of yours is on channel 11: its devices are not "
                        "heard.")


def test_an_own_network_that_is_not_there_is_said(tmp_path):
    lab = make(tmp_path)
    lab.run(300, STEP)
    lab.air.scene("router_off")
    go_home(lab, replace(home(), link=None))
    lab.run(1200, STEP)
    v = lab.view("guard")
    assert (v["state"], v["level"], v["word"]) == ("unavailable", "warn", "Not heard")
    assert v["headline"] == "Your Wi-Fi is not on channel 6" and v["devices_now"] is None
    assert v["since"] == pytest.approx(START + 300, abs=40)
    # Today's firmware only names access points in its reports: none is no proof of anything.
    lab = make(tmp_path / "old", addition=False)
    lab.air.scene("router_off")
    go_home(lab, replace(home(), link=None))
    lab.run(1200, STEP)
    assert lab.view("guard")["word"] == "Listening"


def test_a_clock_that_is_set_changes_no_length(tmp_path):
    lab = make(tmp_path, learned=False)
    lab.run(60, STEP)
    quick(lab, 2 * HOUR)
    for jump in (201, -50, 90 * DAY):
        before = lab.view("guard")["heard_day"]
        lab.set_clock(jump)
        lab.run(300, STEP)
        v = lab.view("guard")
        assert v["heard_day"] == pytest.approx(before, abs=.01) and v["gaps"] == []
        assert v["learned_h"] == 2 or v["learned_h"] == 1
        assert v["begun"] == pytest.approx(lab.time - lab.steady + 105, abs=6)
    assert events(lab) == []


# --- the board falls silent ------------------------------------------------------------------
def test_a_board_that_falls_silent_and_comes_back(tmp_path):
    lab = make(tmp_path)
    lab.run(600, STEP)
    lab.board.silent = True
    lab.run(30, STEP)
    v = lab.view("guard")
    assert (v["state"], v["level"], v["word"]) == ("unavailable", "warn", "Board silent")
    assert v["since"] == pytest.approx(START + 600, abs=6) and events(lab) == []
    lab.run(60, STEP)
    lab.board.silent = False
    lab.run(5, STEP)
    v = lab.view("guard")                                        # it talks, but proves nothing yet
    assert (v["word"], v["since"], v["gaps"][0]["to"]) == ("Starting", None, None)
    lab.run(115, STEP)
    silent, back = history.events(lab.config, part="guard")
    assert (silent["kind"], silent["level"]) == ("board_silent", "warn")
    assert back["title"] == "The sensor board is back after 95 s"
    assert back["data"]["seconds"] == pytest.approx(92, abs=8)
    v = lab.view("guard")
    assert v["gaps"][0]["why"] == "silent" and v["gaps"][0]["to"] and v["devices_now"] == 4
    assert v["since"] == v["gaps"][0]["to"]


def test_a_loose_cable_is_not_a_hundred_messages(tmp_path):
    lab = make(tmp_path)
    lab.engine.bridge.port_state = lambda: (lab.plugged, "" if lab.plugged else NO_BOARD)
    lab.run(60, STEP)
    for _ in range(80):
        lab.plugged = not lab.plugged
        lab.run(90, STEP)
    assert 2 <= len(events(lab)) <= 4
    v = lab.view("guard")
    assert len(v["gaps"]) <= 64 and {g["why"] for g in v["gaps"]} == {"closed"}


def test_a_bridge_that_was_switched_off_is_no_fault(tmp_path):
    lab = make(tmp_path)
    why = "The ESP bridge is switched off. Switch it on in the dashboard: page ESP."
    lab.engine.bridge.port_state = lambda: (lab.plugged, "" if lab.plugged else why)
    lab.run(300, STEP)
    lab.plugged = False
    lab.run(HOUR, STEP)
    v = lab.view("guard")
    assert (v["state"], v["level"], v["word"], v["why"]) == (
        "unavailable", "none", "Not connected", why)
    lab.restart_engine()
    lab.plugged = True
    lab.run(300, STEP)
    assert events(lab) == [] and lab.view("guard")["level"] == "good"


def test_a_first_line_after_fifty_seconds_is_no_silence(tmp_path):
    lab = make(tmp_path)
    lab.board.silent = True
    lab.run(50, STEP)
    lab.board.silent = False
    lab.run(300, STEP)
    assert events(lab) == [] and lab.view("guard")["gaps"] == []


# --- before this start -----------------------------------------------------------------------
def test_the_time_without_sentinel_is_a_gap(tmp_path, monkeypatch):
    lab = make(tmp_path)
    lab.run(300, STEP)
    lab.restart_engine()
    lab.run(300, STEP)
    assert lab.view("guard")["gaps"] == []                       # a new start costs seconds
    for other, why in (("boot-1", "engine"), ("boot-2", "pi")):
        lab.engine.close()
        monkeypatch.setattr(part_guard, "boot_id", lambda b=other: b)
        lab.time, lab.steady = lab.time + 7 * HOUR, lab.steady + 7 * HOUR
        lab.board.now += 7 * HOUR
        lab.engine = lab._engine((GuardPart,))
        lab.run(300, STEP)
        gap = lab.view("guard")["gaps"][0]
        assert gap["why"] == why and gap["to"] - gap["from"] == pytest.approx(7 * HOUR, abs=15)
    v = lab.view("guard")
    assert v["heard_day"] == pytest.approx(1 - 14 / 24, abs=.02) and events(lab) == []
    assert v["since"] == gap["to"]


def test_after_a_power_cut_the_boards_record_knows_the_end(tmp_path, monkeypatch, machine):
    lab = make(tmp_path, alive=START - 9 * DAY, boot="boot-0")
    machine.unlink()                                             # the clock is not set yet
    rows = [{"at": START - 2 * HOUR + i, "seq": 500 + i} for i in range(20)] \
        + [{"at": START + i, "seq": 1 + i} for i in range(3)]
    spool = esp_link.link_dir(lab.config) / "frames.jsonl"
    spool.parent.mkdir(parents=True)
    spool.write_text("\n".join(json.dumps(r) for r in rows) + "\n\x00\x00")
    lab.run(120, STEP)
    assert lab.view("guard")["gaps"] == []
    machine.touch()
    lab.run(5, STEP)
    (gap,) = lab.view("guard")["gaps"]
    assert gap["why"] == "pi" and gap["from"] == START - 2 * HOUR + 19
    assert gap["to"] == pytest.approx(START + 5, abs=6)


def test_a_moment_between_two_starts_does_not_lose_the_gap(tmp_path):
    lab = make(tmp_path)
    spool = esp_link.link_dir(lab.config) / "frames.jsonl"
    spool.parent.mkdir(parents=True)
    spool.write_text(json.dumps({"at": START - 2 * HOUR, "seq": 9, "frame": {"t": "heartbeat"}}))
    lab.board.silent = True
    lab.run(5, STEP)
    lab.restart_engine()
    lab.board.silent = False
    lab.run(60, STEP)
    (gap,) = lab.view("guard")["gaps"]
    assert (gap["why"], gap["from"]) == ("engine", START - 2 * HOUR)


def test_a_silence_that_lasts_over_a_new_start_is_one_gap_and_one_message(tmp_path):
    lab = make(tmp_path)
    lab.run(600, STEP)
    lab.board.silent = True
    lab.run(300, STEP)
    quick(lab, HOUR - 300, lines=False)
    lab.restart_engine()
    lab.run(300, STEP)
    quick(lab, HOUR - 300, lines=False)
    v = lab.view("guard")
    assert events(lab) == ["board_silent"] and v["word"] == "Board silent"
    (gap,) = v["gaps"]
    assert gap["to"] is None and gap["from"] == v["since"] == pytest.approx(START + 600, abs=6)
    lab.board.silent = False
    lab.run(300, STEP)
    assert events(lab) == ["board_silent", "board_back"]
    (gap,) = lab.view("guard")["gaps"]
    assert gap["to"] - gap["from"] == pytest.approx(2 * HOUR, abs=15) and gap["why"] == "silent"


# --- somebody new --------------------------------------------------------------------------------
def test_a_new_device_is_told_once_and_waits_for_an_answer(tmp_path):
    lab = make(tmp_path)
    lab.run(300, STEP)
    lab.air.scene("stranger")
    lab.run(100, STEP)
    quick(lab, 100 * 30)
    (event,) = history.events(lab.config, part="guard")
    assert event["title"] == "New device: Example device" and event["level"] == "note"
    assert event["detail"] == ("It uses your Wi-Fi. It can be yours: compare the address on its "
                               "label.")
    assert event["data"] == {"mac": sim.STRANGER, "joined": True}
    v = lab.view("guard")
    assert (v["headline"], v["level"], v["new_now"]) == ("1 new device heard", "note", 1)
    new = v["devices"][0]
    assert (new["mac"], new["new"], new["known"], new["joined"], new["now"]) == (
        sim.STRANGER, True, False, True, True)
    assert new["first"] == pytest.approx(START + 300, abs=40) and new["name"] == "Example device"
    lab.restart_engine()
    lab.run(300, STEP)
    assert len(events(lab)) == 1 and lab.view("guard")["new_now"] == 1
    book(lab, *devices(), Device(sim.STRANGER.lower(), sim.STRANGER, "192.0.2.77", "esp-77",
                                 here=True))
    lab.run(120, STEP)
    new = lab.view("guard")["devices"][0]                        # a scan has found it meanwhile
    assert (new["name"], new["new"], new["known"], new["ip"]) == (
        "esp-77", True, True, "192.0.2.77")
    a = lab.ask("guard", "know", mac=sim.STRANGER.lower(), name="hall  lamp")
    assert a.ok and a.words == 'Its name is "hall lamp" from now on.'
    assert device_names.load(lab.config) == {sim.STRANGER.lower(): "hall lamp"}
    assert lab.view("guard")["new_now"] == 0
    lab.restart_engine()
    lab.run(300, STEP)
    v = lab.view("guard")
    assert len(events(lab)) == 1 and v["new_now"] == 0 and v["level"] == "good"


def test_a_name_from_the_owner_is_shown_without_any_scan(tmp_path):
    lab = make(tmp_path)
    lab.air.scene("stranger")
    lab.run(120, STEP)
    for name, words in (("x" * 41, "up to 40"), ("\x07\x00", "cannot be used"), (["a"], "cannot"),
                        ("y" * 1000, "cannot be used")):
        a = lab.ask("guard", "know", mac=sim.STRANGER, name=name)
        assert not a.ok and words in a.words
    assert lab.ask("guard", "know", mac=sim.STRANGER, name="Lamp").words == \
        'Its name is "Lamp 2" from now on.'                      # the book has a "lamp"
    lab.run(5, STEP)
    d = by_name(lab.view("guard"))["Lamp 2"]
    assert not d["new"] and not d["known"] and d["now"] and d["first"] is None
    assert not lab.ask("guard", "know", mac=sim.STRANGER, name="again").ok


def test_a_new_name_is_shown_at_once_for_a_device_that_a_scan_has_found(tmp_path):
    """The address book is read again only every half minute."""
    lab = make(tmp_path)
    lab.air.scene("stranger")
    lab.run(120, STEP)
    book(lab, *devices(), Device(sim.STRANGER.lower(), sim.STRANGER, "192.0.2.77",
                                 "Unidentified device", "unknown", here=True))
    lab.run(15, STEP)
    assert lab.ask("guard", "know", mac=sim.STRANGER, name="hall lamp").ok
    d = by_name(lab.view("guard"))["hall lamp"]
    assert d["known"] and not d["new"] and d["ip"] == "192.0.2.77"


def test_a_name_given_on_another_page_is_an_answer_too(tmp_path):
    lab = make(tmp_path)
    lab.air.scene("stranger")
    lab.run(120, STEP)
    device_names.save(lab.config, sim.STRANGER, "hall lamp")
    lab.run(60, STEP)
    v = lab.view("guard")
    assert v["new_now"] == 0 and by_name(v)["hall lamp"]["new"] is False


def test_known_without_a_name(tmp_path):
    lab = make(tmp_path)
    lab.air.scene("stranger")
    lab.run(120, STEP)
    a = lab.ask("guard", "know", mac=sim.STRANGER, name="")
    assert a.ok and a.words == "It counts as known from now on."
    assert not device_names.load(lab.config)
    lab.run(600, STEP)
    assert lab.view("guard")["new_now"] == 0 and events(lab) == ["new_device"]


def test_the_question_goes_away_after_a_week(tmp_path):
    lab = make(tmp_path, met={sim.STRANGER: START - 8 * DAY},
               new={sim.STRANGER: {"first": START - 8 * DAY, "joined": True, "ssid": ""}})
    lab.air.scene("stranger")
    lab.run(120, STEP)
    assert lab.view("guard")["new_now"] == 0 and events(lab) == []


def test_it_calls_nobody_new_while_it_learns(tmp_path):
    lab = make(tmp_path, learned=False)
    lab.air.scene("stranger")
    lab.run(60, STEP)
    quick(lab, HOUR + 60)
    v = lab.view("guard")
    assert (v["state"], v["level"], v["learned_h"]) == ("learning", "note", 1)
    assert v["headline"] == "Learning, 1 of 24 hours done"
    assert v["why"].startswith("It reports new devices after 24 hours. Who is here")
    assert v["devices_now"] == 5
    quick(lab, 24 * HOUR)
    v = lab.view("guard")
    assert v["state"] == "ok" and events(lab) == [] and v["learned_h"] is None


def test_without_an_address_book_and_at_a_new_access_point_nobody_is_new(tmp_path):
    lab = make(tmp_path)
    book(lab)                                                     # all scans were deleted
    lab.run(300, STEP)
    assert events(lab) == [] and lab.view("guard")["devices_now"] == 4
    lab = make(tmp_path / "second")
    write(lab, begun=START - 30 * DAY, learned={sim.ROUTER: LEARN_S})
    lab.run(300, STEP)
    lab.air.scene("second_point")
    for i in range(10):
        mac = f"00:00:5E:00:53:{0x60 + i:02X}"
        lab.air.radios[mac] = sim.Radio(mac, -60, bssid=sim.ROUTER_2)
    go_home(lab, replace(home(), points={**home().points, sim.ROUTER_2: Point(
        sim.ROUTER_2, sim.OWN_NAME, 6, "through")}))
    lab.run(300, STEP)
    assert events(lab) == [] and lab.view("guard")["devices_now"] == 14


def no_rosters(lab):
    lab.board._due["roster"] = lab.board.now + 1e9
    return lab.run(20, STEP)


def roster(lab, *rows, **more):
    """A list that says exactly this, in place of the simulated ones."""
    lab.board._due["roster"] = lab.board.now + 1e9
    router = {"mac": sim.ROUTER, "ap": True, "rssi": -53, "channel": 6, "n": 300, "ago": 0,
              "ssid": sim.OWN_NAME, "open": more.pop("open", False)}
    lab.board.say(t="wifi_roster", uptime_ms=lab.board.uptime, part=0, of=1,
                  stations=[router, *rows], **more)
    lab.run(30, STEP)


def test_one_frame_or_the_answers_of_the_router_are_no_device(tmp_path):
    lab = make(tmp_path)
    lab.run(60, STEP)
    one = {"mac": sim.STRANGER, "bssid": sim.ROUTER, "rssi": -66}
    for ago in range(0, 300, 30):
        roster(lab, {**one, "n": int(ago == 0), "d": 0, "to": 0, "ago": ago})
    for _ in range(10):
        roster(lab, {"mac": sim.UNINVITED, "bssid": sim.ROUTER, "n": 0, "to": 5, "ago": 9})
    for _ in range(20):                                          # a wrong password, all day
        roster(lab, {**one, "n": 9, "d": 0, "to": 20, "ago": 1})
    assert events(lab) == []
    assert not {sim.STRANGER, sim.UNINVITED} & {d["mac"] for d in lab.view("guard")["devices"]}
    roster(lab, {**one, "n": 9, "d": 3, "to": 9, "ago": 1})
    assert events(lab) == ["new_device"]


def test_a_board_that_does_not_count_encrypted_frames_needs_four_lists(tmp_path):
    for more in ({}, {"open": True}):
        lab = make(tmp_path / str(len(more)))
        lab.run(60, STEP)
        row = {"mac": sim.STRANGER, "bssid": sim.ROUTER, "rssi": -66, "n": 9, "ago": 1,
               **({"d": 0, "to": 9} if more else {})}
        for _ in range(3):
            roster(lab, row, **more)
        assert events(lab) == []
        roster(lab, row, **more)
        (e,) = history.events(lab.config, part="guard")
        assert e["detail"].startswith("It talks to your access point. Whether it got in is not")
        assert lab.view("guard")["devices"][0]["joined"] is None


def test_a_known_lamp_far_away_counts_without_encrypted_data(tmp_path):
    lab = no_rosters(make(tmp_path))
    roster(lab, {"mac": sim.LAMP, "bssid": sim.ROUTER, "n": 2, "d": 0, "ago": 3, "rssi": -92})
    v = lab.view("guard")
    lamp = by_name(v)["lamp"]
    assert v["devices_now"] == 1 and lamp["now"] and lamp["joined"] is None


def test_a_name_that_a_device_gives_itself_is_cleaned(tmp_path):
    lab = make(tmp_path)
    lab.run(5, STEP)
    book(lab, *(replace(d, name="\x1b[2J<b>\n" + "x" * 300 if d.mac == sim.LAMP else "\x00")
                for d in devices()))
    lab.run(60, STEP)
    names = {d["mac"]: d["name"] for d in lab.view("guard")["devices"]}
    assert names[sim.LAMP].startswith("[2J<b> xxx") and len(names[sim.LAMP]) == 64
    assert names[sim.CAMERA] == "Example camera"


def test_made_up_addresses_are_counted_and_never_told(tmp_path):
    lab = make(tmp_path)
    lab.air.scene("guest_phone")
    lab.run(600, STEP)
    v = lab.view("guard")
    assert events(lab) == [] and v["hidden_now"] == 1 and v["devices_now"] == 5
    assert sim.GUEST_PHONE not in json.dumps(v) + path(lab).read_text()
    assert by_name(v)["Sam's phone"]["now"]                      # made up, but in the book


def test_only_the_exact_address_gives_a_name(tmp_path):
    lab = make(tmp_path)
    beside = "00:00:5E:00:53:35"                                 # the lamp is ..:34
    lab.air.radios[beside] = sim.Radio(beside, -60, bssid=sim.ROUTER)
    lab.run(120, STEP)
    new = lab.view("guard")["devices"][0]
    assert (new["mac"], new["name"], new["known"], new["near"]) == (
        beside, "Example device", False, "lamp") and events(lab) == ["new_device"]


def test_a_flood_of_invented_addresses(tmp_path):
    lab = make(tmp_path)
    lab.run(60, STEP)
    slow = []
    ours = [{"mac": m, "bssid": sim.ROUTER, "n": 40, "d": 30, "ago": 0, "rssi": -60}
            for m in (sim.PHONE, sim.LAMP, sim.CAMERA, sim.LAPTOP)]
    part, real = lab.engine.parts["guard"], GuardPart.frame
    for i in range(0, 2000, 60):
        def timed(f, at):
            began = time.thread_time()                   # others keep this machine busy
            real(part, f, at)
            slow.append((time.thread_time() - began, f["t"]))
        part.frame = timed
        roster(lab, *[{"mac": f"00:00:5E:01:{n >> 8:02X}:{n & 255:02X}", "bssid": sim.ROUTER,
                       "n": 3, "d": 3, "ago": 1, "rssi": -70} for n in range(i, i + 59)], *ours)
    del part.frame
    v = lab.view("guard")
    assert events(lab) == ["new_device"] * 3 + ["new_crowd"]
    assert v["crowd"] is True and v["headline"] == "Many new devices at once"
    assert len(v["devices"]) == 64
    assert {"lamp", "camera", "laptop", "Sam's phone"} <= set(by_name(v))
    assert path(lab).stat().st_size < 100_000
    lists = sorted(t for t, kind in slow if kind == "wifi_roster")
    others = sorted(t for t, kind in slow if kind != "wifi_roster")
    assert lists[len(lists) // 2] < .015, "one list of 64 new addresses"
    assert others[len(others) // 2] < .001, "every other line"


def test_a_crowd_in_the_hall_is_a_number(tmp_path):
    lab = make(tmp_path)
    lab.board.room = 400
    lab.run(300, STEP)
    lab.air.scene("crowd", 200)
    lab.run(300, 10)
    v = lab.view("guard")
    assert events(lab) == [] and v["devices_now"] == 4 and v["neighbours_now"] in (190, 200)
    assert "DA:00" not in json.dumps(v)


def test_the_pi_and_its_own_hotspot_are_nobody(tmp_path):
    lab = no_rosters(make(tmp_path))
    roster(lab, {"mac": sim.PI, "bssid": sim.ROUTER, "n": 90, "d": 80, "ago": 0, "rssi": -20},
           {"mac": sim.STRANGER, "bssid": sim.PI, "n": 9, "d": 9, "ago": 0, "rssi": -40},
           {"mac": sim.LAMP, "bssid": sim.ROUTER, "n": 2, "d": 1, "ago": 3, "rssi": -70})
    v = lab.view("guard")
    assert events(lab) == [] and (v["devices_now"], v["neighbours_now"]) == (1, 0)


def test_who_walks_around_with_the_box_learns_nothing(tmp_path):
    class Walk(Part):
        key, title, order = "reach", "Reach test", 90

        def view(self, now):
            return {"state": "ok", "running": {"id": 1}}
    lab = make(tmp_path, Walk, learned=False)
    lab.air.scene("stranger")
    lab.run(60, STEP)
    quick(lab, 2 * HOUR)
    v = lab.view("guard")
    assert events(lab) == [] and v["learned_h"] == 0 and v["devices_now"] == 5
    assert sim.STRANGER not in guard_store.load(lab.config).met


def test_nothing_is_judged_before_the_address_book_was_read(tmp_path):
    lab = make(tmp_path)
    lab.known, there = Known(), lab.known
    lab.air.scene("stranger")
    lab.run(300, STEP)
    v = lab.view("guard")
    assert (v["state"], v["word"]) == ("waiting", "Starting") and events(lab) == []
    assert v["neighbours_now"] is None and v["devices"] == []
    book(lab, *there.devices)
    go_home(lab, Home(ready=True))
    lab.run(300, STEP)
    v = lab.view("guard")
    assert events(lab) == [] and v["headline"] == "Which Wi-Fi is yours?"
    assert v["why"].startswith("Sentinel does not know yet which Wi-Fi is yours.")


# --- the list is steady ---------------------------------------------------------------------------
def test_a_sleeper_stays_and_a_leaver_goes(tmp_path):
    lab = make(tmp_path)
    lab.air.radios[sim.LAMP].on = False
    lab.run(60, STEP)
    for i in range(8):
        lab.air.radios[sim.LAMP].on = True
        quick(lab, 30)
        lab.air.radios[sim.LAMP].on = False
        quick(lab, 450)
        assert by_name(lab.view("guard"))["lamp"]["now"], i
    quick(lab, HOUR)
    lamp = by_name(lab.view("guard"))["lamp"]
    assert not lamp["now"] and lamp["last"] == pytest.approx(lab.time - HOUR - 450, abs=60)
    assert lab.view("guard")["devices_now"] == 3


def test_lost_lines_and_a_restart_of_the_board_empty_nothing(tmp_path):
    lab = make(tmp_path)
    lab.run(300, STEP)
    lab.board.loses = 3
    lab.run(300, STEP)
    assert lab.view("guard")["devices_now"] == 4
    lab.air.radios[sim.LAMP].on = False
    lab.board.restart()
    lab.run(90, STEP)
    v = lab.view("guard")
    assert v["devices_now"] == 4 and by_name(v)["lamp"]["now"] and v["gaps"] == []
    lab.air.radios[sim.PHONE].on = lab.air.radios[sim.CAMERA].on = False
    lab.air.radios[sim.LAPTOP].on = False
    quick(lab, HOUR)
    v = lab.view("guard")
    assert (v["headline"], v["level"], v["devices_now"]) == (
        "Listening, no device heard", "note", 0)


def test_two_looks_without_news_are_equal(tmp_path):
    lab = make(tmp_path)
    lab.run(1200, STEP)
    part = lab.engine.parts["guard"]
    a = part.view(lab.time)
    lab.time, lab.steady = lab.time + 3.003, lab.steady + 3
    assert part.view(lab.time) == a
    turns = lab.engine.turn
    lab.run(1200, STEP)
    assert lab.engine.turn - turns < 40                          # strengths tremble, the list not


# --- on, off, forget, and odd questions ------------------------------------------------------
def test_off_means_off_whoever_else_listens(tmp_path):
    lab = make(tmp_path)
    lab.run(300, STEP)
    assert lab.engine._answer("guard", "off", {}, "panel").words == "The guard is switched off."
    lab.engine.need("find", True)
    lab.air.scene("stranger")
    lab.run(600, STEP)
    v = lab.view("guard")
    assert lab.board.on and (v["state"], v["level"], v["mode"]) == ("off", "none", "basic")
    assert v["on"] is False and v["by"] == "panel"
    assert v["since"] == pytest.approx(START + 300, abs=2)
    assert v["devices"] == [] and v["devices_now"] is None and events(lab) == []
    assert v["gaps"][0]["why"] == "off" and v["gaps"][0]["to"] is None
    lab.restart_engine()
    lab.run(60, STEP)
    v = lab.view("guard")
    assert v["by"] == "panel" and v["state"] == "off" and len(v["gaps"]) == 1
    assert lab.ask("guard", "on").words == "The guard is listening again."
    lab.run(120, STEP)
    v = lab.view("guard")
    assert v["on"] and v["by"] == "" and v["gaps"][0]["to"] and v["new_now"] == 1


def test_two_people_at_the_same_time(tmp_path):
    lab = make(tmp_path)
    lab.run(60, STEP)
    lab.engine._answer("guard", "off", {}, "panel")
    assert lab.engine.parts["guard"].view(lab.time)["on"] is False       # before it is read again
    lab.engine._answer("guard", "on", {}, "somebody")
    assert lab.engine.parts["guard"].view(lab.time)["on"] is True
    lab.run(60, STEP)
    assert lab.view("guard")["on"] and settings.load(lab.config).guard


def test_switched_off_in_the_settings_nobody_knows_when(tmp_path):
    lab = make(tmp_path)
    settings.save(lab.config, guard=False)
    lab.run(60, STEP)
    v = lab.view("guard")
    assert v["state"] == "off" and v["since"] is None and v["by"] == ""
    assert lab.ask("guard", "off").ok and lab.view("guard")["since"] is None    # it was off
    settings.save(lab.config, guard=True)
    lab.run(10, STEP)
    settings.save(lab.config, guard=False)
    lab.run(10, STEP)
    assert lab.view("guard")["since"] is None and lab.view("guard")["by"] == ""


def test_odd_requests_are_refused_and_the_next_line_arrives(tmp_path):
    lab = make(tmp_path)
    lab.run(60, STEP)
    for verb, args in (("know", {}), ("know", {"mac": 5}), ("know", {"mac": "x" * 1000}),
                       ("know", {"mac": sim.LAMP, "name": "mine"}), ("know", {"mac": None}),
                       ("know", {"mac": [], "name": {}}), ("dance", {}), ("toggle", {"on": 1})):
        a = lab.engine._answer("guard", verb, args, "test")
        assert not a.ok and a.words and a.words != "That did not work.", (verb, args)
    lab.run(30, STEP)
    assert lab.view("guard")["state"] == "ok"


def test_start_over(tmp_path):
    lab = make(tmp_path)
    lab.air.scene("stranger")
    lab.run(120, STEP)
    begun = lab.view("guard")["begun"]
    assert lab.ask("guard", "forget").words == \
        "It learns again. New devices are reported after 24 hours."
    lab.run(120, STEP)
    v = lab.view("guard")
    assert (v["state"], v["new_now"], v["learned_h"], v["begun"]) == ("learning", 0, 0, begun)
    lab.restart_engine()
    lab.run(120, STEP)
    assert lab.view("guard")["state"] == "learning"


def test_a_full_disk_refuses_in_words(tmp_path, monkeypatch):
    lab = make(tmp_path)
    lab.air.scene("stranger")
    lab.run(120, STEP)
    def full(*_args, **_more):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(files, "write_json", full)
    monkeypatch.setattr(device_names, "_write", full)
    for verb, args in (("know", {"mac": sim.STRANGER, "name": "hall lamp"}), ("off", {}),
                       ("know", {"mac": sim.STRANGER}), ("forget", {}), ("on", {})):
        a = lab.ask("guard", verb, **args)
        assert not a.ok and a.words == "That could not be saved. The disk may be full."
    v = lab.view("guard")
    assert v["on"] and v["new_now"] == 1 and v["state"] == "ok"


# --- the file --------------------------------------------------------------------------------
@pytest.mark.parametrize("raw", [b"", b"\x00" * 500, b"[]", b'{"v":1,"met":{"00:', b"null",
                                 b'{"v":2,"begun":1,"learned":{}}', b'{"v":1,"gaps":7,"new":[1]}'])
def test_a_damaged_file_only_makes_it_learn_again(tmp_path, raw):
    lab = make(tmp_path, learned=False)
    path(lab).parent.mkdir(parents=True)
    path(lab).write_bytes(raw)
    lab.air.scene("stranger")
    lab.run(300, STEP)
    assert lab.view("guard")["state"] == "learning" and events(lab) == []
    assert guard_store.load(lab.config).begun


def test_the_file_is_written_before_the_history(tmp_path, monkeypatch):
    lab, order = make(tmp_path), []
    box = type(lab.engine.parts["guard"].box)
    store, event = box.store, box.event
    monkeypatch.setattr(box, "store", lambda self, n, v: order.append(
        ("file", sim.STRANGER in v["new"])) or store(self, n, v))
    monkeypatch.setattr(box, "event", lambda self, *a, **k: order.append(a[1]) or event(
        self, *a, **k))
    lab.air.scene("stranger")
    lab.run(120, STEP)
    assert order.index(("file", True)) < order.index("new_device")


def test_an_ordinary_day_spares_the_card(tmp_path, monkeypatch):
    lab, writes = make(tmp_path), []
    box = type(lab.engine.parts["guard"].box)
    store = box.store
    monkeypatch.setattr(box, "store", lambda self, n, v: writes.append(n) or store(self, n, v))
    found = list(devices())
    for i in range(18):
        mac = f"00:00:5E:00:53:{0x60 + i:02X}"
        lab.air.radios[mac] = sim.Radio(mac, -60, bssid=sim.ROUTER, rate=1)
        found.append(Device(mac.lower(), mac, f"192.0.2.{100 + i}", f"thing {i}", here=True))
    book(lab, *found)
    lab.run(60, STEP)
    for hour in range(24):
        for i in range(18):
            lab.air.radios[f"00:00:5E:00:53:{0x60 + i:02X}"].on = (hour + i) % 6 > 0
        quick(lab, HOUR)
    assert 1 <= len(writes) <= 30 and events(lab) == []
    assert lab.view("guard")["heard_day"] == 1.0 and lab.view("guard")["devices_now"] == 19


def test_nobody_can_read_who_was_at_home_when(tmp_path):
    """A phone that is away from 8 to 17 h every day: no file knows it."""
    lab = make(tmp_path, met={sim.PHONE: START - 20 * DAY})
    away = set()
    lab.run(60, STEP)
    for _day in range(3):
        quick(lab, 8 * HOUR)
        lab.air.scene("phone_leaves")
        away.add(lab.time)
        quick(lab, 9 * HOUR)
        lab.air.radios[sim.PHONE].on = True
        away.add(lab.time)
        quick(lab, 7 * HOUR)
    lab.engine.close()
    kept = json.loads(path(lab).read_text())
    assert kept["met"][sim.PHONE] == START - 20 * DAY
    written = path(lab).read_text() + "".join(json.dumps(e) for e in history.events(
        lab.config, limit=1000))
    for moment in away:
        assert not any(str(int(moment) + s) in written for s in range(-1200, 1200))


def test_the_diary_has_the_beacons_and_a_number(tmp_path):
    lab = make(tmp_path)
    lab.run(1800, STEP)
    lab.engine.close()
    row = history.diary(lab.config, START)[1]
    heard, sent = row["own_beacons"]
    assert row["mode"] == "full" and row["stations"] == 4
    assert sent == pytest.approx(5860, abs=300) and heard / sent > .9


def test_alarms_are_those_that_proof_has_judged(tmp_path):
    class Proof(Part):
        key, title, order = "proof", "Alarm with proof", 30
        said = {"state": "ok", "today": {"attack": 1, "own": 300, "gone": "x", "last": 5.5}}

        def view(self, now):
            return self.said
    lab = make(tmp_path, Proof)
    lab.run(10, STEP)
    assert lab.view("guard")["alarms_day"] == {"attack": 1, "own": 300, "gone": 0, "unclear": 0,
                                               "last": 5.5}
    quiet = {"attack": 0, "own": 3, "gone": 0, "unclear": 1, "last": None}
    Proof.said = {"state": "unavailable", "today": quiet}
    lab.run(10, STEP)
    assert lab.view("guard")["alarms_day"] is None
    Proof.said = {"state": "unavailable", "today": {**quiet, "attack": 1}}
    lab.run(10, STEP)
    assert lab.view("guard")["alarms_day"]["attack"] == 1, "a pulled cable does not undo it"


def test_without_the_addition_nobody_has_judged_the_alarms(tmp_path):
    """"Wi-Fi alarms" counts them then, and calls all of them unclear."""
    class Proof(Part):
        key, title, order = "proof", "Wi-Fi alarms", 30

        def view(self, now):
            return {"state": "ok", "today": {"attack": 0, "own": 0, "gone": 0, "unclear": 1}}
    lab = make(tmp_path, Proof, addition=False)
    lab.run(120, STEP)
    v = lab.view("guard")
    assert v["mode"] == "basic" and v["alarms_day"] is None


def test_lines_of_nonsense_do_no_harm(tmp_path):
    lab = make(tmp_path)
    lab.run(60, STEP)
    for f in ({"t": "heartbeat"}, {"t": "heartbeat", "uptime_ms": "x", "frames_seen": []},
              {"t": "heartbeat", "uptime_ms": -1, "frames_seen": 1e300},
              {"t": "detection", "mac": 7}, {"t": "detection", "mac": "x" * 999}, {"t": None}, {},
              {"t": "wifi_roster"}, {"t": "wifi_roster", "stations": [1, {}, {"mac": sim.LAMP}]},
              {"t": "guard_beacons", "aps": [{"b": sim.ROUTER}]}, {"t": "guard_beacons"}):
        lab.engine._waiting.append((lab.time, f))
    lab.run(60, STEP)
    assert lab.view("guard")["state"] == "ok" and lab.view("guard")["devices_now"] == 4


# --- does it say only what it can know? ------------------------------------------------------
def begun_now(tmp_path) -> Lab:
    """A guard that has learned, and began a minute ago."""
    lab = make(tmp_path)
    write(lab, begun=START - 60, learned={sim.ROUTER: LEARN_S})
    return lab.run(120, STEP)


def plug(lab, mac, **more):
    lab.air.radios[mac] = sim.Radio(mac, -60, bssid=sim.ROUTER, **more)


def test_time_in_which_the_own_wifi_was_not_heard_is_a_gap(tmp_path):
    lab = make(tmp_path)
    go_home(lab, replace(home(), link=None))                     # the Pi is on a cable
    write(lab, begun=START - 60, learned={sim.ROUTER: LEARN_S})
    lab.run(120, STEP)
    quick(lab, 2 * HOUR)
    lab.air.scene("move_channel", 11)
    quick(lab, 6 * HOUR)
    v = lab.view("guard")
    (gap,) = v["gaps"]
    assert gap["words"] == "Your Wi-Fi was not heard." and gap["to"] is None
    assert gap["from"] == pytest.approx(v["since"], abs=6) == pytest.approx(
        START + 120 + 2 * HOUR, abs=40)
    assert v["heard_day"] == pytest.approx(.25, abs=.02)
    lab.air.scene("move_channel", 6)
    quick(lab, 60)
    v = lab.view("guard")
    assert v["level"] == "good" and v["gaps"][0]["to"]


def test_a_router_that_restarts_is_not_on_another_channel(tmp_path):
    lab = begun_now(tmp_path)
    quick(lab, HOUR)
    lab.air.scene("router_off")
    go_home(lab, replace(home(), link=None))
    lab.run(180, STEP)
    v = lab.view("guard")
    assert v["word"] == "Listening" and v["gaps"] == []


def test_many_new_devices_are_not_called_made_up(tmp_path):
    lab = begun_now(tmp_path)
    for i in range(6):
        plug(lab, f"00:00:5E:00:53:{0x60 + 4 * i:02X}")
    quick(lab, HOUR / 2)
    v = lab.view("guard")
    assert v["headline"] == "Many new devices at once" and v["why"] == guard_words.CROWD_WHY
    assert sum(d["new"] for d in v["devices"]) == 3
    assert sum(not d["new"] and not d["known"] for d in v["devices"]) == 3


def test_a_night_off_and_a_clock_that_comes_late(tmp_path, monkeypatch, machine):
    lab = begun_now(tmp_path)
    quick(lab, 2 * HOUR)
    lab.engine.close()
    monkeypatch.setattr(part_guard, "boot_id", lambda: "boot-2")
    machine.unlink()
    lab.time += 60                                               # it goes on where it stopped
    began = lab.time
    lab.engine = lab._engine((GuardPart,))
    lab.run(120, STEP)
    v = lab.view("guard")
    assert v["heard_day"] is None and v["begun"] == pytest.approx(began, abs=6)
    quick(lab, 900)
    lab.time += 8 * HOUR
    machine.touch()
    quick(lab, 600)
    v = lab.view("guard")
    assert v["heard_day"] < .4 and v["begun"] == START - 60
    assert v["gaps"][0]["why"] == "pi"
    assert v["gaps"][0]["to"] - v["gaps"][0]["from"] == pytest.approx(8 * HOUR, abs=120)
    assert files.read_json(path(lab))["gaps"][0]["why"] == "pi"  # at once, not ten minutes later


def test_every_gap_counts_also_when_they_are_too_many_to_show(tmp_path):
    lab = begun_now(tmp_path)
    for _ in range(144):
        quick(lab, 300)
        quick(lab, 300, lines=False)
    quick(lab, 60)
    v = lab.view("guard")
    assert v["heard_day"] == pytest.approx(.5, abs=.03) and len(v["gaps"]) == 64
    lab.engine.close()
    assert len(files.read_json(path(lab))["gaps"]) > 140
    assert path(lab).stat().st_size < 100_000


def test_a_second_own_access_point_that_is_still_learned_is_said(tmp_path):
    lab = begun_now(tmp_path)
    lab.air.scene("second_point")
    go_home(lab, replace(home(), points={**home().points, sim.ROUTER_2: Point(
        sim.ROUTER_2, sim.OWN_NAME, 6, "through")}))
    lab.run(120, STEP)
    v = lab.view("guard")
    assert (v["state"], v["level"], v["why"]) == ("ok", "note", guard_words.STILL_LEARNS)
    quick(lab, 24 * HOUR)
    assert lab.view("guard")["level"] == "good"


@pytest.mark.parametrize("why, gap", [("The bridge is switched off (ESP page).", "unlinked"),
                                      (NO_BOARD, "closed")])
def test_a_link_that_somebody_cut_is_no_fault_of_the_board(tmp_path, why, gap):
    lab = begun_now(tmp_path)
    board = lab.engine.board
    board.open, board.why = False, why
    quick(lab, HOUR, lines=False)
    board.open, board.why = True, ""
    quick(lab, 600)
    assert [g["why"] for g in lab.view("guard")["gaps"]] == [gap]


def test_the_diary_tells_when_the_addition_did_not_listen(tmp_path):
    lab = make(tmp_path, addition=False)
    lab.run(2 * HOUR, STEP)
    lab.board.has_addition = True
    lab.run(HOUR, STEP)
    lab.engine.close()
    modes = [row["mode"] for row in history.diary(lab.config)]
    assert modes[:11] == ["basic"] * 11 and modes[14:] == ["full"] * len(modes[14:])
    assert len(modes) > 16


def test_an_old_visitor_does_not_hide_that_nobody_is_heard(tmp_path):
    lab = begun_now(tmp_path)
    lab.air.scene("stranger")
    quick(lab, HOUR)
    assert lab.view("guard")["headline"] == "1 new device heard"
    for radio in lab.air.radios.values():
        radio.on = radio.ap
    quick(lab, HOUR)
    v = lab.view("guard")
    assert v["headline"] == "Listening, no device heard" and v["new_now"] == 1 and v["why"]


def test_who_is_only_spoken_to_has_no_strength(tmp_path):
    lab = begun_now(tmp_path)
    assert by_name(lab.view("guard"))["Sam's phone"]["signal"]
    lab.air.radios[sim.PHONE].on = False
    real = lab.board.say

    def say(**f):
        if f.get("t") == "wifi_roster" and f["part"] == 0:
            f["stations"] = [s for s in f["stations"] if s["mac"] != sim.PHONE] + [
                {"mac": sim.PHONE, "ap": False, "bssid": sim.ROUTER, "n": 0, "to": 9, "ago": 0}]
        real(**f)
    lab.board.say = say
    quick(lab, HOUR)
    phone = by_name(lab.view("guard"))["Sam's phone"]
    assert phone["now"] and phone["rssi"] is None and phone["signal"] == ""
