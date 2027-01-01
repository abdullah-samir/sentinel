# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The engine that runs the radio features: what it promises to each of them, and that a
fault in one stays there."""
import json
import threading
import time

import pytest

from core.config import Config
from core.radio import client, files, history, known, protocol, settings
from core.radio.engine import Engine, NoAdapter
from core.radio.parts import NO_BOARD, PARTS, Answer, Part, complete, discover
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, home


class Listener(Part):
    key, title, order = "guard", "Listener", 1

    def __init__(self, box):
        super().__init__(box)
        self.frames, self.ticks, self.stopped = [], 0, False

    def frame(self, f, at):
        self.frames.append((at, f["t"]))

    def tick(self, now):
        self.ticks += 1

    def act(self, verb, args, by):
        if verb == "track":
            sent = self.box.board.send(protocol.command("track", args.get("mac")))
            return Answer(sent, "It listens." if sent else "The addition is not there.")
        if verb == "echo":
            return Answer(True, "", {"args": args, "by": by})
        return super().act(verb, args, by)

    def view(self, now):
        return self.missing(addition=True) or {
            "state": "ok", "headline": f"{len(self.frames)} lines", "level": "good"}

    def pulse(self, now):
        return {"n": len(self.frames)}

    def stop(self):
        self.stopped = True


class Broken(Part):
    key, title, order = "jam", "Broken", 2
    healthy = False

    def tick(self, now):
        if not self.healthy:
            raise ValueError("on purpose")

    def view(self, now):
        return {"state": "ok", "headline": "fine", "level": "good"}


def test_every_line_reaches_the_parts_with_the_time_it_came(tmp_path):
    lab = Lab(tmp_path, Listener).run(12)
    part = lab.engine.parts["guard"]
    assert [t for t in part.frames if t[1] == "heartbeat"] == [
        (pytest.approx(START + 5, abs=.1), "heartbeat"),
        (pytest.approx(START + 10, abs=.1), "heartbeat")]
    assert part.ticks == 48
    assert lab.engine.board.talking and lab.engine.board.channel == 6


def test_todays_firmware_never_gets_a_command_of_the_addition(tmp_path):
    lab = Lab(tmp_path, Listener).run(120)
    lab.engine.need("guard", True)
    lab.run(20)
    assert lab.ask("guard", "track", mac=sim.LAMP) == Answer(False, "The addition is not there.")
    assert lab.board.commands == []
    view = lab.view("guard")
    assert view["state"] == "not_installed" and view["headline"] == "Addition not installed"


def test_the_addition_is_switched_on_once_it_has_reported_itself(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(3)
    first = ["guard on", f"guard own {sim.ROUTER}"]
    assert lab.board.commands == first and lab.engine.board.addition.on
    lab.run(60)
    assert lab.board.commands == first and lab.view("guard")["state"] == "ok"


def test_it_is_on_while_the_setting_or_a_part_needs_it(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True)
    settings.save(lab.config, guard=False)
    lab.run(10)
    assert lab.board.commands == []
    lab.engine.need("find", True)
    lab.run(.5)
    assert lab.board.on
    lab.engine.need("find", False)
    lab.run(6)
    assert not lab.board.on


def test_after_a_restart_the_board_has_to_report_itself_again(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(40)
    sent = len(lab.board.commands)
    lab.plugged = False                      # somebody puts the old firmware back
    lab.run(5)
    lab.board.has_addition, lab.plugged = False, True
    lab.board.restart()
    lab.run(1)
    assert lab.engine.board.addition is None
    assert lab.view("guard")["state"] == "waiting"
    lab.run(60)
    assert lab.view("guard")["state"] == "not_installed"
    assert not [c for c in lab.board.commands[sent:] if c.startswith("guard")]


def test_an_addition_that_stays_silent_after_a_restart_is_asked_three_times(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(40)
    sent, lab.board.has_addition = len(lab.board.commands), False
    lab.board.restart()
    lab.run(200)
    assert lab.board.commands[sent:] == ["guard status"] * 3


def test_an_addition_that_makes_the_board_restart_is_switched_on_again_and_again(tmp_path):
    """... after five seconds, ten, and at last after half a minute; never not at all."""
    lab = Lab(tmp_path, Listener, addition=True)
    lab.board.crashes = True                 # 20 s after it goes on
    lab.run(600)
    ons = lab.board.commands.count("guard on")
    assert 600 / 55 - 1 < ons < 600 / 22 and lab.engine.board.restarts == ons - lab.board.on
    assert not lab.engine.board.fault
    lab.board.crashes = False
    lab.run(40)
    assert lab.board.on and lab.view("guard")["state"] == "ok"


def test_a_board_that_was_blocked_for_good_by_an_older_version_is_free_again(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True)
    old = files.folder(lab.config) / "fault.json"
    old.parent.mkdir(parents=True, exist_ok=True)
    files.write_json(old, {"why": "The board restarts, so it stays off.", "at": 1.0})
    lab.run(5)
    assert lab.board.on and not old.exists()


def test_an_addition_beside_which_the_board_loses_frames_stays_on(tmp_path, caplog):
    lab = Lab(tmp_path, Listener, addition=True).run(30)
    lab.board.dropped = 5
    lab.run(30)
    assert "loses frames" not in caplog.text
    lab.board.dropped = 60
    lab.run(120)
    assert lab.board.on and lab.board.commands.count("guard on") == 1
    assert caplog.text.count("loses frames") == 1


def test_without_memory_it_is_tried_again_every_minute(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True)
    really, lab.board._guard = lab.board._guard, lambda words: lab.board.say(
        t="guard_status", v=1, on=False, why="memory", up=lab.board.uptime)
    lab.run(30)
    assert lab.board.commands == ["guard on"] and "memory" in lab.view("guard")["why"]
    lab.run(200)
    assert lab.board.commands.count("guard on") == 4
    lab.board._guard = really
    lab.run(70)
    assert lab.board.on and lab.view("guard")["state"] == "ok"


def _start_as_the_real_board(lab, lost=False):
    """Measured on 29 December 2026: the addition speaks 0.6 s after a reset, the board's own program
    3.7 s after it, and the addition's next line comes half a minute later."""
    board = lab.board
    board.on, board.began, board.boot = False, board.now, "power"
    board._due.update(status=board.now + 30, heartbeat=board.now + 5, alarm=board.now + 5)
    lab.run(.5, .1)
    if not lost:
        board._status()
    lab.run(3, .1)
    board.say(t="boot", sensor="simulated")


@pytest.mark.parametrize("lost", (False, True))
def test_a_restart_counts_once_and_the_addition_goes_on_within_seconds(tmp_path, lost):
    lab = Lab(tmp_path, Listener, addition=True).run(40)
    before, sent = lab.engine.board.restarts, len(lab.board.commands)
    _start_as_the_real_board(lab, lost)
    lab.run(9)
    assert lab.engine.board.restarts == before + 1 and lab.board.on
    assert lab.board.commands[sent:][:-1] == ["guard status"] * lost + ["guard on"]


def test_after_four_falls_the_reset_line_ends_the_boards_refusal(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(5)
    lab.board.falls = 3
    lab.board.fall()
    assert lab.board.refuses
    lab.run(20)
    assert lab.board.on and lab.resets == 1 and lab.board.boot == "power"


def test_a_reset_line_that_does_not_reach_the_board_is_not_pressed_all_the_time(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(5)
    pressed, lab.wired = [], False
    lab.engine.bridge.reset_board = lambda: pressed.append(lab.steady) or True
    lab.board.falls = 3
    lab.board.fall()
    lab.run(3000, step=1)
    assert 40 <= len(pressed) <= 53 and not lab.board.on      # at last once a minute ...
    assert lab.board.commands.count("guard on") <= 55
    lab.run(720, step=1)
    assert lab.board.on                                        # ... and after its hour it goes on


class Waver(Listener):
    """Has the board measure waves, as the radar does."""

    def tick(self, now):
        super().tick(now)
        said, n = self.box.board.addition, self.box.board.restarts
        if n != getattr(self, "restarts", n):
            self.due = 0.0
        self.restarts = n
        if said and said.on and self.box.mono() >= getattr(self, "due", 0.0):
            self.due = self.box.mono() + 7
            self.box.board.send(protocol.command("waves", "on"))
        elif said and said.fallen:
            self.box.wake_board()
        elif said is None:
            self.due = 0.0


def measures(lab):
    return lab.board.hangs_until is None and lab.board.now < lab.board.waves_until


def waver(tmp_path, seconds=5):
    lab = Lab(tmp_path, Waver, addition=True).run(seconds)
    lab.board.slow = True                                  # it begins as slowly as the real one
    assert measures(lab) and lab.engine.board.lively
    return lab


def test_a_second_of_silence_while_it_measures_waves_is_a_fall(tmp_path):
    """Left alone it would hang for 12 seconds and then refuse for a minute."""
    lab = waver(tmp_path)
    lab.board.hang()
    lab.run(1)
    assert lab.resets == 0
    lab.run(.75)
    assert lab.resets == 1 and lab.engine.board.restarts == 1
    lab.run(4.25)
    assert measures(lab) and lab.board.boot == "power" and lab.engine.board.restarts == 1
    lab.run(60)
    assert lab.resets == 1 and lab.engine.board.restarts == 1 and measures(lab)


def test_falls_at_every_moment_cost_six_seconds_each(tmp_path):
    lab = waver(tmp_path)
    for n in range(40):                                    # as in the evening of 29 December 2026
        lab.run(.25 + n * .5 % 7)
        assert measures(lab), n
        lab.board.hang(9 + n % 6)
        lab.run(6.25)
        assert measures(lab) and lab.resets == lab.engine.board.restarts == n + 1, n


def test_a_board_that_restarts_by_itself_goes_on_at_once_however_often(tmp_path):
    """Without a moment of silence there is nothing to press, and no reason to wait longer each time."""
    lab = waver(tmp_path)
    for n in range(20):
        lab.run(.25 + n * .5 % 7)
        assert measures(lab), n
        lab.board.restart()
        lab.run(6.25)
        assert measures(lab) and lab.engine.board.restarts == n + 1 and lab.resets == 0, n


def test_silence_is_no_fall_while_nobody_measures_waves(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(10)
    assert not lab.engine.board.lively
    lab.board.silent = True
    lab.run(60)
    assert lab.resets == 0


def test_a_box_that_was_too_busy_itself_does_not_take_that_for_a_fall(tmp_path):
    lab = waver(tmp_path)
    lab.engine.bridge.silent_for = lambda: 30.0            # one late turn after another
    lab.run(9, step=9)
    assert lab.resets == 0
    lab.engine.bridge.silent_for = lambda: 0.0             # ... and there is something to read
    lab.run(60)
    assert lab.resets == 0


@pytest.mark.parametrize("why", ("a scan", "the two small radios", "no silence known"))
def test_a_reset_disturbs_nobody_and_the_watchdog_is_still_there(tmp_path, monkeypatch, why):
    lab = waver(tmp_path)
    if why == "a scan":
        lab.scan = {"run_id": "x"}
        lab.run(1)
    elif why == "the two small radios":
        lab.board.resting = False
        lab.ask("guard", "track", mac=sim.LAMP)
        lab.engine.feed({"t": "status_result", "state": "running", "modules": []})
    else:
        monkeypatch.delattr(type(lab.engine.bridge), "silent_for")
    lab.board.hang(12)
    lab.run(11)
    assert lab.resets == 0
    lab.scan, lab.board.resting = None, True
    lab.run(12)                                            # after its restart they are at rest
    assert measures(lab) and lab.resets == 1


def test_a_fall_soon_after_a_start_is_seen_in_the_first_word_of_the_addition(tmp_path):
    """It says its time as it speaks: seven seconds less than before is no late line of a round.
    The "boot" of the board's own program comes three seconds after it."""
    lab = waver(tmp_path)
    lab.board.restart()
    lab.run(9)
    assert measures(lab) and lab.engine.board.restarts == 1 and lab.board.uptime < 10_000
    lab.board.fall()
    lab.run(1)
    assert lab.engine.board.restarts >= 2 and lab.resets == 1      # at once, not after a minute
    lab.run(6)
    assert measures(lab)


def test_a_line_of_before_the_reset_is_not_taken_for_a_new_one(tmp_path):
    lab = waver(tmp_path, 60)
    lab.board.hang()
    lab.run(1.5)
    late = {"t": "guard_status", "v": 1, "on": True, "ch": 6, "up": 59_000, "seen": 9, "lost": 0,
            "csi": True, "waves": True, "boot": "power"}
    assert lab.resets == 1
    lab.engine.feed(late)
    lab.run(.25)
    assert lab.engine.board.addition is None
    lab.run(4.75)
    assert measures(lab) and lab.engine.board.restarts == 1


def test_a_reset_that_does_not_reach_the_board_does_no_harm(tmp_path):
    lab = waver(tmp_path)
    lab.wired = False
    lab.board.hang(12)
    lab.run(16)
    assert lab.resets == 0 and lab.board.rests and not measures(lab)
    lab.run(70)
    assert measures(lab)                                   # when its rest was over


def test_what_the_board_says_about_its_fall_is_written_down(tmp_path, caplog):
    lab = Lab(tmp_path, Listener, addition=True).run(5)
    lab.board.say(t="guard_trace", v=1, step="made up")
    lab.run(1)
    assert "where the board fell" in caplog.text and "made up" in caplog.text


def test_what_the_board_gives_back_before_it_can_fall_is_counted_and_sometimes_written_down(tmp_path, caplog):
    lab = Lab(tmp_path, Listener, addition=True).run(5)
    board = lab.engine.board
    with caplog.at_level("INFO", "sentinel.radio"):
        for n, short in enumerate((1, 3, 3, 9)):
            lab.board.say(t="guard_blocks", short=short, odd=1, last=[1, "made up"])
            lab.run(30)
    assert board.caught == 9
    assert caplog.text.count("gave back blocks") == 1 and "made up" in caplog.text
    lab.plugged = False                                    # the cable is out for a moment: the board goes on
    lab.run(3)
    lab.plugged = True
    lab.run(600)
    lab.board.say(t="guard_blocks", short=10)
    lab.run(1)
    assert board.caught == 10 and not board.fault and board.addition.on
    lab.board.say(t="guard_blocks", short=2)               # fewer: it has begun again, and nobody saw it
    lab.run(1)
    assert board.caught == 12


def test_blocks_of_an_odd_length_alone_are_no_danger(tmp_path, caplog):
    lab = Lab(tmp_path, Listener, addition=True).run(5)
    with caplog.at_level("INFO", "sentinel.radio"):
        lab.board.say(t="guard_blocks", short=0, odd=123456)
        lab.run(1)
    assert "met blocks of an odd length" in caplog.text and "brought it down" not in caplog.text
    assert lab.engine.board.caught == 0


def test_frames_that_the_board_had_lost_before_are_not_blamed_on_the_addition(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True)
    lab.board.dropped = 400                                # a long life, before we came
    lab.run(60)
    assert lab.engine.board.dropped == 400 and not lab.engine.board.fault
    assert lab.engine.board.addition.on


def test_a_part_that_never_began_is_not_told_to_stop(tmp_path):
    lab = Lab(tmp_path, Listener)
    lab.engine.close()
    assert not lab.engine.parts["guard"].stopped


def test_a_part_that_rests_after_a_fault_says_so(tmp_path):
    lab = Lab(tmp_path, Listener).run(1)
    lab.engine.parts["guard"].tick = lambda now: 1 / 0
    lab.run(1)
    assert lab.ask("guard", "echo", key="an argument may be called key").words.startswith(
        "Something went wrong here.")


def test_asking_who_may_get_a_ping_starts_no_programs(tmp_path, monkeypatch):
    from core.radio import engine as engine_mod
    made = []
    real = engine_mod.HostFilter
    monkeypatch.setattr(engine_mod, "HostFilter", lambda allowed: made.append(1) or real(allowed))
    lab = Lab(tmp_path, Listener).run(1)
    before = len(made)
    for _ in range(50):
        lab.engine.may_ask("192.0.2.1")
    assert len(made) - before <= 1


def test_a_round_in_several_lines_with_others_between_is_no_restart(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(20)
    board, up = lab.engine.board, lab.board.uptime
    before = board.restarts
    for late, t in ((0, "wifi_roster"), (3000, "heartbeat"), (0, "wifi_roster"), (4000, "guard_motion"),
                    (0, "wifi_roster")):
        board._restarted({"t": t, "up": up + late})
    assert board._uptime == up + 4000 and board.restarts == before
    assert board._restarted({"t": "heartbeat", "uptime_ms": 900})          # this one is real


def test_it_is_told_to_stay_on(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(1000, step=1)
    assert 3 <= lab.board.commands.count("guard status") <= 4


def test_an_addition_of_another_version_is_not_used(tmp_path):
    lab = Lab(tmp_path, Listener).run(50)
    lab.board.say(t="guard_status", v=2, on=False)
    lab.run(1)
    assert lab.engine.board.addition is None and lab.board.commands == []
    assert lab.view("guard")["headline"] == "Another version"


def test_only_commands_of_the_addition_can_be_sent(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(3)
    for line in ("start", "guard on; start", "guard  on", "guard on\nstart", "", None, 7):
        assert not lab.engine.board.send(line)
    assert all(c.startswith("guard o") for c in lab.board.commands)
    with pytest.raises(ValueError):
        protocol.command("track", "everybody")


def test_the_board_can_be_unplugged_and_come_back(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(10)
    lab.plugged = False
    lab.run(2)
    assert lab.view("guard") == {**lab.view("guard"), "state": "unavailable",
                                 "why": NO_BOARD}
    lab.plugged = True
    lab.run(32)
    assert lab.view("guard")["state"] == "ok"


def test_a_silent_board_is_not_a_quiet_night(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(20)
    lab.board.silent = True
    lab.run(20)
    assert lab.view("guard")["why"].startswith("The sensor board says nothing.")


def test_a_broken_part_costs_only_itself_and_is_tried_again(tmp_path):
    lab = Lab(tmp_path, Listener, Broken).run(10)
    assert lab.view("jam")["state"] == "error" and lab.view("jam")["why"]
    assert lab.engine.parts["guard"].ticks == 40
    lab.engine.parts["jam"].healthy = True
    lab.run(65)
    assert lab.view("jam")["state"] == "ok"


def test_a_request_that_breaks_costs_only_its_answer(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(3)
    assert lab.ask("guard", "track", mac=5) == Answer(False, "That did not work.")
    before = len(lab.engine.parts["guard"].frames)
    lab.run(20)
    assert len(lab.engine.parts["guard"].frames) > before + 3


def test_a_clock_that_is_set_changes_nothing_but_the_time(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True)
    moved = []
    lab.engine.parts["guard"].clock_moved = moved.append
    lab.run(10)
    for jump in (201, -50):
        lab.set_clock(jump)
        lab.run(5)
        assert lab.view("guard")["state"] == "ok"
    assert moved == [pytest.approx(201), pytest.approx(-50)]


def test_nothing_is_known_before_it_was_read():
    assert not known.Known().ready and not known.Home().ready


def test_a_flood_of_events_becomes_one_line(tmp_path):
    lab = Lab(tmp_path, Listener)
    box = lab.engine.parts["guard"].box
    for i in range(100):
        box.event("guard", "new_device", "warn", f"Device {i}")
    box.event("jam", "jam", "bad", "Something else")
    kinds = [e["kind"] for e in history.events(lab.config)]
    assert kinds == ["new_device"] * 20 + ["more", "jam"]


def test_what_is_shown_is_complete_whatever_a_part_returns():
    for view in (None, {}, [], {"state": "?"}, {"state": "off"}, {"state": "ok", "level": 3}):
        full = complete(view, 5.0)
        assert full["state"] in ("ok", "off", "error") and full["headline"] and full["at"] == 5.0
        assert full["level"] in ("good", "note", "warn", "bad", "none")
        assert full["why"] or full["state"] == "ok"


def test_slow_work_comes_back_on_the_engines_turn_and_errors_with_it(tmp_path):
    lab, got = Lab(tmp_path, Listener), []
    box = lab.engine.parts["guard"].box
    assert box.job("one", lambda: 41 + 1, lambda r, e: got.append((r, e)))
    assert not box.job("one", lambda: 0, lambda r, e: None)      # it is not done yet
    assert box.job("two", lambda: 1 / 0, lambda r, e: got.append((r, type(e))))
    assert got == []
    lab.run(.25)
    assert got == [(42, None), (None, ZeroDivisionError)]


def test_a_sweep_brings_a_row_of_the_band(tmp_path):
    lab, got = Lab(tmp_path, Listener).run(6), []
    lab.air.scene("download")
    box = lab.engine.parts["guard"].box
    assert box.sweep(10, lambda frame, why: got.append((frame, why)), "air")
    assert not box.sweep(10, None, "jam")                        # one at a time ...
    lab.run(.75)
    frame, why = got[0]
    assert frame["t"] == "scan_result" and frame["passes"] == 10 and why == ""
    assert lab.board.commands == ["status", "scan 10"]           # it asks first if they rest
    assert not box.sweep(5, None, "air")                         # ... and in turns
    assert box.sweep(5, lambda frame, why: got.append((frame, why)), "jam")
    lab.run(1)
    assert box.sweep(5, lambda frame, why: got.append((frame, why)), "air")
    lab.board.resting = False                                    # somebody uses them by hand
    lab.board.command("status")
    lab.run(1)
    assert not box.sweep(5, None, "air")
    lab.scan = {"workflow": "quick_recon"}
    lab.run(.5)
    assert not box.sweep(10, lambda frame, why: None)            # the scan comes first
    assert box.stopping() and not box.adapter("find", lambda iface: 1, lambda r, e: None)


def test_a_borrowed_adapter_and_none(tmp_path):
    lab, got = Lab(tmp_path, Listener).run(1), []
    box = lab.engine.parts["guard"].box
    assert box.adapter("find", lambda iface: iface, lambda r, e: got.append((r, e)))
    lab.run(.25)
    lab.adapter = ""
    box.adapter("find", lambda iface: iface, lambda r, e: got.append((r, type(e))))
    lab.run(.25)
    assert got == [("wlan8", None), (None, NoAdapter)]


def test_quick_values_only_while_somebody_looks(tmp_path):
    lab = Lab(tmp_path, Listener).run(6)
    assert lab.engine.pulses == {}
    assert lab.watch("guard", 2)
    lab.run(20)
    assert lab.engine.pulses == {}


def test_files_of_a_part_survive_and_their_names_cannot_leave_the_folder(tmp_path):
    lab = Lab(tmp_path, Listener)
    box = lab.engine.parts["guard"].box
    assert box.load("things", []) == []
    assert box.store("things", {"a": float("nan"), "b": 1})
    assert box.load("things") == {"a": None, "b": 1}
    assert box.store("reach/one", [1]) and box.load("reach/one") == [1]
    for name in ("../x", "/etc/passwd", "a/b/c", "", "A"):
        with pytest.raises(ValueError):
            box.store(name, 1)


def test_settings_are_noticed_and_nonsense_is_refused(tmp_path):
    lab = Lab(tmp_path, Listener).run(1)
    assert lab.engine.settings.guard and not lab.engine.settings.quiet_hours
    settings.save(lab.config, quiet_hours="22:00-07:00")
    lab.run(3)
    assert lab.engine.settings.quiet_hours
    for wrong in ({"guard": "yes"}, {"keep_days": 0}, {"quiet_hours": "always"}, {"x": 1}):
        with pytest.raises(ValueError):
            settings.save(lab.config, **wrong)
    settings.path(lab.config).write_text("{damaged")
    assert settings.load(lab.config) == settings.Settings()


def test_a_day_of_listening_is_in_the_diary(tmp_path):
    lab = Lab(tmp_path, Listener).run(3600, step=5)
    lab.board.silent = True
    lab.run(1800, step=5)
    lab.engine.close()
    rows = history.diary(lab.config, START)
    assert [r["at"] for r in rows] == [START + i * 600 for i in range(10)][:len(rows)]
    assert all(r["heard_s"] > 590 for r in rows[1:6]) and all(r["frames"] > 1000 for r in rows[:6])
    assert len(rows) >= 9 and not any(r["heard_s"] for r in rows[7:])    # on, but deaf
    assert history.heard_share(rows, START, START + 5400) == pytest.approx(2 / 3, abs=.02)


def test_hours_on_the_wrong_channel_are_worth_nothing(tmp_path):
    lab = Lab(tmp_path, Listener)
    lab.home = home(channel=11)
    lab.run(1800, step=5)
    lab.engine.close()
    rows = history.diary(lab.config, START)
    assert history.heard_share(rows, START, START + 1800) == 0
    assert history.heard_share(rows, START, START + 1800, "heard_s") > .98


def test_events_are_kept_told_and_forgotten(tmp_path):
    lab, told = Lab(tmp_path, Listener), []
    lab.engine.on_event.append(told.append)
    box = lab.engine.parts["guard"].box
    box.event("guard", "new_device", "warn", "A new device", sim.STRANGER, mac="x")
    lab.run(86400 * 2, step=600)
    box.event("guard", "board_silent", "warn", "Silent")
    assert [e["kind"] for e in told] == ["new_device", "board_silent"]
    assert [e["kind"] for e in history.events(lab.config)] == ["new_device", "board_silent"]
    assert history.events(lab.config, since=START + 3600)[0]["kind"] == "board_silent"
    assert history.events(lab.config, part="jam") == []
    history.forget_before(lab.config, START + 86400)
    assert [e["kind"] for e in history.events(lab.config)] == ["board_silent"]


def test_a_cut_off_line_costs_only_itself(tmp_path):
    config = Config(root=tmp_path)
    history.add_event(config, 1.0, "guard", "one", "note", "One")
    path = files.folder(config) / "events.jsonl"
    path.write_bytes(path.read_bytes() + b'{"at": 2.0, "part": "gua')
    history.add_event(config, 3.0, "guard", "three", "note", "Three")
    assert [e["kind"] for e in history.events(config)] == ["one", "three"]


def test_features_are_found_by_their_files():
    assert [c.key for c in discover()] == [k for k in sorted(
        PARTS, key=lambda k: (PARTS[k].order, k))]


# --- from other processes, with the real thread -------------------------------
def _real(tmp_path):
    engine = Engine(Config(root=tmp_path), parts=[Listener])
    engine.start()
    end = time.monotonic() + 5
    while not client.live(engine.config).fresh and time.monotonic() < end:
        time.sleep(.02)
    return engine


def test_another_process_can_look_and_ask(tmp_path):
    engine = _real(tmp_path)
    try:
        now = client.live(engine.config)
        assert now.fresh and now.titles == {"guard": "Listener"}
        assert now.part("guard")["state"] == "unavailable"       # there is no board
        assert now.part("air")["state"] == "unavailable"
        a = client.ask(engine.config, "guard", "echo", {"x": "Ä\"<"}, "panel")
        assert a.ok and a.data == {"args": {"x": "Ä\"<"}, "by": "panel"}
        assert not client.ask(engine.config, "nothing", "echo").ok
        assert not client.ask(engine.config, "guard", "../../x").ok
        assert engine.ask("guard", "echo", {"y": 1}).data["args"] == {"y": 1}
        client.watch(engine.config, "guard")
        end = time.monotonic() + 5
        while not client.pulses(engine.config) and time.monotonic() < end:
            time.sleep(.05)
        assert client.pulses(engine.config) == {"guard": {"n": 0}}
    finally:
        engine.stop()
    assert engine.parts["guard"].stopped
    gone = client.live(engine.config)
    assert not gone.fresh and "not running" in gone.why
    assert client.ask(engine.config, "guard", "echo") == Answer(False, gone.why)


def test_a_folder_that_somebody_else_made_is_not_believed(tmp_path, monkeypatch):
    config = Config(root=tmp_path)
    folder = files.make_live(config)
    (folder / "live.json").write_bytes(files.dumps({"at": time.time(), "parts": {}}))
    monkeypatch.setattr(files, "ours", lambda path, config: False)
    assert not client.live(config).fresh and client.pulses(config) == {}


def test_the_folder_in_memory_is_private_and_not_shared_between_installations(monkeypatch,
                                                                              tmp_path):
    monkeypatch.setattr(files, "MEMORY", tmp_path / "shm")
    monkeypatch.setattr(files.tempfile, "gettempdir", lambda: "/nowhere")
    (tmp_path / "shm").mkdir()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a, b = (files.make_live(Config(root=tmp_path / n), "requests") for n in "ab")
    assert a != b and a.parent == b.parent == tmp_path / "shm"
    assert a.stat().st_mode & 0o777 == 0o700


def test_ten_thousand_lines_do_not_pile_up(tmp_path):
    lab = Lab(tmp_path, Listener)
    for i in range(10_000):
        lab.engine.feed({"t": "heartbeat", "uptime_ms": i})
    assert len(lab.engine._waiting) == 4000
    lab.engine.step()
    assert len(lab.engine._waiting) == 0


def test_the_thread_ends_with_the_dashboard(tmp_path):
    engine = _real(tmp_path)
    engine.stop()
    assert not any(t.name == "radio" for t in threading.enumerate() if t.is_alive())


def test_what_is_published_is_plain_json(tmp_path):
    lab = Lab(tmp_path, Listener, addition=True).run(12)
    raw = (files.live_dir(lab.config) / "live.json").read_text()
    data = json.loads(raw)
    assert data["board"]["addition"] and data["parts"]["guard"]["state"] == "ok"
    assert data["slot"]["heard_s"] > 5


def test_a_scene_of_each_kind_runs(tmp_path):
    for scene in ("quiet", "phone_leaves", "stranger", "attack", "router_kicks", "router_off",
                  "twin", "jam", "reserve", "lamp_hotspot", "bluetooth", "download",
                  "microwave", "movement", "false_door", "second_point", "move_channel",
                  "wrong_password", "crowd", "guest_phone", "false_door"):
        lab = Lab(tmp_path / scene, Listener, addition=True).run(3)
        lab.air.scene(scene)
        lab.run(31)
        kinds = {t for _, t in lab.engine.parts["guard"].frames}
        assert {"guard_status", "guard_count", "guard_beacons", "wifi_roster"} <= kinds, scene
        assert lab.view("guard")["state"] == "ok"
    assert sim.strength_at(1) > sim.strength_at(8)
