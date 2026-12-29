# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The cable that becomes faster while somebody looks (core/radio/cable.py).

The real bridge stands here before the simulated board, and both have a speed: what one says at a
speed that the other does not have arrives as rubbish, bit by bit as in the chip. Time is turned
by the test, so hundreds of evenings with late, lost and damaged lines pass in seconds. The last
tests take a pseudo-terminal and real time.
"""
from __future__ import annotations

import contextlib
import json
import os
import pty
import random
import termios
import threading
import time
import tty
from typing import Callable, List

import pytest
from serial import serialposix
from serial.serialposix import Serial      # the driver itself: no real port is behind these names

from core.config import Config
from core.radio import cable, protocol
from core.radio.cable import FAST, USUAL, Cable
from dashboard.esp_bridge import EspBridge
from tests.radio import simboard as sim


class Evening:
    """A bridge, a board and the cable between them. ``busy``: the old program says a line ten times
    a second, else only its heartbeat and what it detects."""

    def __init__(self, tmp_path, *, addition: bool = True, busy: bool = True, seed: int = 1,
                 late: float = 0.0, slow_reader: float = 0.0) -> None:
        self.now, self.random = 1000.0, random.Random(seed)
        air = sim.Air(seed)
        air.radios = {sim.ROUTER: air.radios[sim.ROUTER]}              # little air is quick
        self.board = sim.SimBoard(air, addition=addition, now=self.now)
        self.port = sim.SimPort(self.board, clock=lambda: self.now)
        self.port.late = lambda: self.random.uniform(0, late)
        self.slow_reader = slow_reader
        self.lines: List[tuple] = []       # (when, what everybody else sees of the board)
        self.typed: List[str] = []         # what the old console got
        self.speeds: List[tuple] = []      # (when, this side's speed)
        self.looks, self.frozen, self.busy, self.starts = False, 0.0, busy, 0
        self.engine_late, self._on_at = 0.0, 0.0       # before it knows that the addition is off
        self._due = self._chats = self.now
        self.said = 0                      # lines of the old program
        hear = self.board.command
        self.board.command = lambda line: (self.typed.append(line), hear(line))
        self.config = Config(root=tmp_path, esp_serial_port="/dev/fake")
        self.connect()

    def connect(self) -> None:
        """A dashboard that has just started."""
        self.bridge = EspBridge(self.config, clock=lambda: self.now)
        self.bridge.add_tap(lambda f: self.lines.append((self.now, f)))
        self.port._pull()
        self.port._buffer.clear()
        self.port.baudrate = USUAL
        self.bridge._serial = self.port
        self.bridge._cable.open()
        self.bridge._on_connect()

    def run(self, seconds: float, until: Callable[[], bool] = lambda: False) -> "Evening":
        end = self.now + seconds
        while self.now < end - 1e-9 and not until():
            self.now += .002 if self.bridge._cable.holding else .005 if self.port._line else .01
            if self.busy and self.now >= self._chats:
                self._chats += .1
                self.said += 1
                self.board.say(t="ack", n=self.said, text="é" * (self.said % 40))
            if self.now < self._due or self.now < self.frozen:
                continue
            self._due = self.now + self.random.uniform(0, self.slow_reader)
            on = self.board.on
            if on:
                self._on_at = self.now
            self.bridge.want_fast(self.looks and self.now - self._on_at <= self.engine_late,
                                  self.starts)
            waiting = self.port.in_waiting
            if waiting:
                self.bridge._feed(self.port.read(waiting))
            self.bridge._mind_cable()
            self.bridge._link.tick()
            if not self.speeds or self.speeds[-1][1] != self.port.baudrate:
                self.speeds.append((self.now, self.port.baudrate))
        return self

    def look(self, yes: bool = True) -> "Evening":
        """Somebody opens the live picture (the engine has switched the addition on)."""
        if yes and not self.board.on:
            self.bridge.send_command("guard on")
            self.run(1)
        self.looks = yes
        return self

    def fast(self) -> bool:
        """Both sides, and settled."""
        return self.port.baudrate == self.port.speaks == FAST and not self.bridge._cable.holding

    def usual(self) -> bool:
        return self.port.baudrate == self.port.speaks == USUAL and not self.bridge._cable.holding

    def read_since(self, at: float) -> int:
        """Lines that somebody could read since then."""
        return sum(t >= at for t, _ in self.lines)

    def numbers(self) -> List[int]:
        """Those lines of the old program that have come, in their order."""
        return [f["n"] for _, f in self.lines if f["t"] == "ack" and "n" in f]

    def rubbish_typed(self) -> List[str]:
        return [t for t in self.typed if t and not (t.isascii() and t.isprintable())]


def test_only_a_speed_is_a_speed():
    assert protocol.parse({"t": "guard_line", "up": 1234, "baud": 460800}) == \
        protocol.Speed(460800, 1234)
    told: List[object] = []
    for baud in (None, "460800", True, 0, -1, 1e300, 9e9, [], {}, [460800]):
        assert protocol.parse({"t": "guard_line", "baud": baud}) is None
        assert Cable(told.append, told.append, lambda: 1.0).heard(
            '{"t":"guard_line","baud":%s}' % json.dumps(baud)) is not None
    assert not told
    assert not any(protocol.is_command(c.decode().strip()) for c in cable.COMMANDS.values())


# --------------------------------------------------------------------------- #
# as it should be
# --------------------------------------------------------------------------- #
def test_the_line_is_fast_while_somebody_looks_and_usual_afterwards(tmp_path):
    e = Evening(tmp_path).run(3)
    assert e.usual() and not [t for t in e.typed if "fast" in t]       # nobody looks
    e.look().run(1, e.fast)
    assert e.fast()
    from_ = e.now
    e.run(30)
    assert e.fast() and not e.rubbish_typed()
    assert 7 <= sum(t == "guard fast" for t in e.typed) <= 10          # every four seconds
    assert e.read_since(from_) > 290                                   # ten a second and more
    e.look(False).run(1, e.usual)
    assert e.usual() and e.typed[-1] == "guard slow"
    e.run(20)
    assert e.usual() and [s for _, s in e.speeds] == [USUAL, FAST, USUAL]


@pytest.mark.parametrize("slow_reader", (0, .018))
def test_nothing_of_the_old_program_is_lost_at_a_change(tmp_path, slow_reader):
    """The board is silent for 25 ms, so this side has time, also when the Pi is busy."""
    e = Evening(tmp_path, slow_reader=slow_reader).look()
    for _ in range(40):
        e.look(not e.looks).run(1.3)
    e.run(1)
    assert len(e.speeds) == 40 and e.said > 500
    assert e.numbers() == list(range(1, len(e.numbers()) + 1)) and e.said - len(e.numbers()) <= 1


def test_commands_wait_for_the_change_and_keep_their_order(tmp_path):
    e = Evening(tmp_path).run(2).look()
    e.run(1, lambda: e.bridge._cable.holding)
    began, before = e.now, len(e.typed)
    for n in range(5):
        assert e.bridge.send_command(f"ch {n}")
    e.run(1, lambda: len(e.typed) >= before + 7)
    assert e.typed[before:] == ["guard fast", "guard fast", *(f"ch {n}" for n in range(5))]
    assert e.now - began < .2 and e.fast()


@pytest.mark.parametrize("moment", (0, .01, .05, 1))
def test_switching_the_addition_off_is_no_trouble_and_loses_no_command(tmp_path, moment):
    """The board goes back by itself then. What a person sends right after it must not meet that."""
    for n in range(4):                                     # more often than troubles are allowed
        e = e if n else Evening(tmp_path)
        e.engine_late = .5
        e.look()
        e.run(1, lambda: e.bridge._cable.holding)
        e.run(moment)
        before = len(e.typed)
        assert e.bridge.send_command("guard off")
        for k in range(20):                                # one every 5 ms
            assert e.bridge.send_command(f"ch {k}")
            e.run(.005)
        e.run(1.5)
        assert not e.board.on and e.usual() and not e.rubbish_typed()
        assert [t for t in e.typed[before:] if t.startswith("ch")] == [f"ch {k}" for k in range(20)]
        assert e.typed[before:].count("guard off") == 1
        e.look(False).run(2.5)
    e.look().run(3, e.fast)
    assert e.fast() and e.bridge._cable._troubles == 0


def test_a_board_that_does_not_answer_still_gets_the_off(tmp_path):
    e = Evening(tmp_path).look().run(1)
    e.board.can_be_fast = False                            # it no longer knows "guard slow"
    assert e.bridge.send_command("guard off") and e.bridge.send_command("status")
    e.run(1)
    assert [t for t in e.typed[-6:] if t in ("guard off", "status")] == ["guard off", "status"]


def test_a_question_that_comes_at_once_does_not_keep_the_line_slow(tmp_path):
    """The live picture asks again as soon as it has its answer: the change comes in between."""
    e = Evening(tmp_path).look(False)
    e.bridge.send_command("guard on")
    e.board.ballast, answers = 2500, []

    def ask(ok=True, _words="", _frame=None):
        answers.append(ok)
        e.bridge._link._pending = None
        assert e.bridge.ask("scan 1", ask)
    e.run(1)
    ask()
    e.run(3)
    assert e.usual()
    e.look().run(1, e.fast)
    assert e.fast() and all(answers)
    slow = len(answers)
    e.run(3)
    assert len(answers) - slow > 2 * slow and all(answers)
    asked = e.board.commands.count("scan 1")   # each one arrived once; the first answer was ours
    assert len(answers) - 1 <= asked <= len(answers)


def test_a_person_sees_nothing_of_it(tmp_path):
    from tests.dashboard.test_esp_bridge import FakeLoop
    import asyncio
    e, seen = Evening(tmp_path), asyncio.Queue()
    e.bridge.add_listener(FakeLoop(), seen)
    e.run(1).look()
    e.port.late = lambda: .1                                           # so there is rubbish
    for _ in range(10):
        e.look(not e.looks).run(2.2)
    shown = [seen.get_nowait()[1] for _ in range(seen.qsize())]
    assert shown and all(cable.frame_of(line) for line in shown)
    assert not [line for line in shown if "guard_" in line or "guard" in line]
    assert not [line for line in e.bridge.recent_logs() if "guard" in line]


# --------------------------------------------------------------------------- #
# boards that cannot, owners who do not want
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("busy", (True, False))
def test_a_board_without_this_version_is_asked_three_times(tmp_path, busy):
    e = Evening(tmp_path, busy=busy)
    e.board.can_be_fast = False
    e.look().run(60)
    assert e.typed.count("guard fast") == 3 and e.usual()
    assert e.speeds == [(e.speeds[0][0], USUAL)]
    e.connect()                                                        # the next connection
    e.run(60)
    assert e.typed.count("guard fast") == 6


def test_a_port_with_another_speed_of_the_owner_is_left_alone():
    told: List[object] = []
    c = Cable(told.append, told.append, lambda: 100.0, usable=False)
    c.want = True
    c.send(b"status\n", False)
    assert not c.turn(False) and not c.unsure
    assert c.heard('{"t":"guard_line","baud":460800}')[1] == {"t": "guard_line", "baud": 460800}
    assert c.heard("\x00\x01") == ("\x00\x01", None) and told == [b"status\n"]


def test_not_now_is_asked_again_later(tmp_path):
    e = Evening(tmp_path).run(2)
    speed, refused = e.board._speed, []

    def busy(fast):
        refused.append(fast)
        speed(fast) if len(refused) > 2 else e.board._say_speed(False)
    e.board._speed = busy
    e.look().run(9, e.fast)
    assert e.fast() and refused == [True, True, True]


# --------------------------------------------------------------------------- #
# everything that can go wrong
# --------------------------------------------------------------------------- #
EVENINGS = int(os.environ.get("CABLE_EVENINGS", 5))


def drop_speed(at_most: int, how: Callable[[bytes], bytes]) -> Callable[[bytes], bytes]:
    left = [at_most]

    def spoil(line: bytes) -> bytes:
        if b"guard_line" in line and left[0]:
            left[0] -= 1
            return how(line)
        return line
    return spoil


HOW = {"lost": lambda line: b"", "cut": lambda line: line[:9] + b"\n",
       "without its end": lambda line: line[:-1],
       "damaged": lambda line: line.replace(b"baud", b"ba\xffd")}


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("many", (1, 2, 3))
@pytest.mark.parametrize("looks", (True, False))
def test_a_lost_or_damaged_guard_line(tmp_path, how, many, looks):
    """On the way up and on the way down."""
    e = Evening(tmp_path).run(1)
    if not looks:
        e.look().run(1, e.fast)
    e.port.spoil = drop_speed(many, HOW[how])
    e.look(looks).run(3)
    from_ = e.now
    e.run(1)
    assert e.read_since(from_) >= 9
    e.run(20, e.fast if looks else e.usual)
    assert e.fast() if looks else e.usual()


@pytest.mark.parametrize("busy", (True, False))
def test_a_dashboard_that_was_killed_finds_the_board_again(tmp_path, busy):
    """The board stays fast for up to ten seconds; the new dashboard begins at the usual speed."""
    e = Evening(tmp_path, busy=busy).look().run(3)
    assert e.fast()
    e.looks = False
    e.connect()
    from_ = e.now
    e.run(3 if busy else 20)
    assert e.usual() and not e.rubbish_typed()
    if busy:
        assert e.read_since(from_ + 1) > 15


def test_the_reset_is_pressed_over_the_cable_also_while_the_line_is_fast(tmp_path):
    """RTS alone holds the board's reset down. With DTR as well nothing happens, and DTR alone would
    start its loader instead of its program."""
    e = Evening(tmp_path).look()
    e.run(2, e.fast)
    wires, port = [], e.port

    class Wired(type(port)):
        def __setattr__(self, name, value):
            object.__setattr__(self, name, value)
            if name in ("dtr", "rts"):
                wires.append((name, value))
                if wires[-2:] == [("dtr", False), ("rts", True)]:
                    e.board.restart()
    port.__class__ = Wired
    e.board.on = True
    before = e.board.began
    assert e.bridge.reset_board() and e.board.began > before
    assert wires == [("dtr", False), ("rts", True), ("rts", False)]
    e.looks = False
    e.run(8)
    assert e.usual() and any(f["t"] == "heartbeat" for t, f in e.lines if t > e.now - 6)
    e.bridge._serial = None
    assert not e.bridge.reset_board()


def test_how_long_the_board_has_been_silent(tmp_path):
    """Only silence of the board counts: not what waits to be read, not a change of the speed, and
    nothing without a port. The radar takes a second of it for a fall."""
    e = Evening(tmp_path).look()
    longest = 0.0
    for _ in range(600):                       # also over the change to the fast speed and back
        e.run(.01)
        longest = max(longest, e.bridge.silent_for())
    assert e.fast() and longest < .3
    e.looks = False
    for _ in range(600):
        e.run(.01)
        longest = max(longest, e.bridge.silent_for())
    assert e.usual() and longest < .3
    e.board.silent, from_ = True, e.now
    e.run(4)
    assert 3.5 < e.bridge.silent_for() <= 4.1 + .1 and e.now - from_ > 3.9
    e.frozen = e.now + 3                       # this side is too busy to read: that is no silence
    e.board.silent = False
    e.run(1)
    assert e.port.in_waiting and e.bridge.silent_for() == 0
    e.run(3)
    assert e.bridge.silent_for() < .3
    e.board.silent = True
    e.run(3)
    assert e.bridge.silent_for() > 2 and e.bridge.reset_board() and e.bridge.silent_for() < .2
    e.bridge._serial = None
    assert e.bridge.silent_for() == 0


def test_a_board_that_restarts_while_the_line_is_fast(tmp_path):
    e = Evening(tmp_path)
    for n in range(3):
        e.look().run(3, e.fast)
        assert e.fast(), n
        e.board.restart()
        e.run(.5)
        assert e.port.baudrate == USUAL
        from_ = e.now
        e.starts = n + 1                       # the engine has seen it too
        e.run(5)
        assert e.read_since(from_) >= 2 and e.usual()


@pytest.mark.parametrize("up", (True, False))
def test_a_restart_at_every_moment_of_a_change(tmp_path, up):
    for n in range(0, 120, 4):
        e = Evening(tmp_path, seed=n).run(.5)
        if not up:
            e.look().run(1, e.fast)
        e.look(up).run(n / 1000)
        e.board.restart()
        from_ = e.now
        e.run(3)
        assert e.read_since(e.now - 1) >= 9 and e.usual(), n
        assert e.read_since(from_) > 15, n
        assert e.bridge.send_command("status")
        e.run(.5)
        assert e.typed[-1] == "status", n


def test_after_two_troubles_the_line_stays_as_it_is(tmp_path):
    e = Evening(tmp_path).look()
    for n in range(2):
        e.run(5, e.fast)
        assert e.fast()
        e.port.spoil = lambda line: bytes(b ^ 0x85 for b in line[:-1]) + b"\n"     # a bad contact
        e.run(1)
        e.port.spoil = bytes
        e.run(13, e.usual)
    e.run(30)
    assert e.usual() and e.bridge._cable._troubles == 2


def test_a_board_that_does_not_hear_the_fast_speed(tmp_path):
    """The way there works, the way back does not: no endless up and down."""
    e = Evening(tmp_path)
    write = e.port.write
    e.port.write = lambda data: len(data) if e.port.speaks == FAST else write(data)
    e.look().run(40)
    assert e.usual() and [s for _, s in e.speeds] == [USUAL, FAST, USUAL, FAST, USUAL]
    assert e.bridge.send_command("status")                             # and it is as before
    e.run(1)
    assert e.typed[-1] == "status" and not e.rubbish_typed()


@pytest.mark.parametrize("closing", (True, False))
def test_a_quiet_board_is_told_to_go_back_at_once_when_nobody_needs_the_fast_speed(tmp_path, closing):
    """It has changed, what it said first at the new speed got lost, and then the port shall be
    given away: that must not take longer than somebody waits for it, nor cost a command."""
    e = Evening(tmp_path, busy=False).run(6).look()
    told = [0]

    def second_one_lost(line: bytes) -> bytes:
        told[0] += b"guard_line" in line
        return b"" if told[0] == 2 else line
    e.port.spoil = second_one_lost
    e.run(1, lambda: e.port.baudrate == FAST)
    e.bridge._cable.closing, e.looks = closing, False
    assert e.bridge.send_command("ch 7")
    e.run(.7, e.usual)
    assert told[0] >= 3 and e.usual()
    e.run(.05)
    assert e.typed[-1] == "ch 7" and not e.rubbish_typed()


def test_rubbish_right_after_a_change_is_no_reason_to_change_again():
    """The chip on the way may take the new speed a moment later than it was told to."""
    now, speeds = [100.0], []
    c = Cable(lambda _data: None, speeds.append, lambda: now[0])
    c.want = True
    c.turn(False)
    c.heard('{"t":"guard_line","up":1,"baud":460800}')
    c.heard('{"t":"guard_line","up":2,"baud":460800}')
    c.want = False
    now[0] += 5
    c.turn(False)
    c.heard('{"t":"guard_line","up":3,"baud":115200}')
    for _ in range(9):                                     # looked at every 4 ms
        c.turn(False)
        now[0] += .004
    assert not c.turn(False, b"\x00\xff" * 40) and speeds == [FAST, USUAL]
    now[0] += .4
    c.turn(False, b"\x00\xff" * 40)                        # the same, no more: it is known
    assert speeds == [FAST, USUAL] and not c.holding


def test_a_change_that_was_said_and_then_not_made(tmp_path):
    """The board's line was not out in time: it stays slow, and says so at once."""
    e = Evening(tmp_path, busy=False).run(2)
    speed = e.board._speed

    def not_made(_fast):
        e.board._say_speed(True)
        e.board._say_speed(False)
        e.board._speed = speed
    e.board._speed = not_made
    e.look().run(.5, lambda: e.port.baudrate == FAST)
    assert e.port.baudrate == FAST
    e.run(.1, lambda: e.port.baudrate == USUAL)
    assert e.port.baudrate == USUAL
    e.run(3, e.fast)
    assert e.fast()


def test_silence_at_the_fast_speed(tmp_path):
    e = Evening(tmp_path).look().run(2)
    assert e.fast()
    e.board.silent = True
    e.run(8.2)
    assert e.port.baudrate == USUAL


def test_a_pi_that_stops_in_the_middle(tmp_path):
    """It is frozen for a while, at every moment of a change, and then goes on."""
    for n in range(60):
        e = Evening(tmp_path, seed=n).run(1).look()
        e.run(n * .002)
        e.frozen = e.now + (.05, .3, 1.4, 1.6, 4, 12)[n % 6]
        e.run(e.frozen - e.now + 3)
        from_ = e.now
        e.run(1)
        assert e.read_since(from_) >= 9, n
        e.run(12, e.fast)
        assert e.fast(), n


@pytest.mark.parametrize("part", range(4))
def test_any_evening_heals_within_three_seconds(tmp_path, part):
    """Late sides, lost and damaged lines, restarts, killed and frozen dashboards, at any moment."""
    for seed in range(part * 1000, part * 1000 + EVENINGS):
        dice = random.Random(seed)
        e = Evening(tmp_path, seed=seed, late=dice.choice((0, .02, .1, .3)),
                    slow_reader=dice.choice((0, .01, .05, .3))).look()
        story: List[str] = []
        for _ in range(6):
            e.run(dice.uniform(0, 4))
            what = dice.choice(("lost", "cut", "damaged", "restart", "killed", "frozen", "look"))
            story.append(f"{e.now:.3f} {what}")
            if what in HOW:
                e.port.spoil = drop_speed(dice.randint(1, 3), HOW[what])
                e.look(not e.looks)
            elif what == "restart":
                e.board.restart()
            elif what == "killed":
                e.connect()
            elif what == "frozen":
                e.frozen = e.now + dice.uniform(0, 5)
            else:
                e.look(not e.looks)
            if not e.board.on:                 # the engine switches it on again in a moment
                e.run(.3)
                e.bridge.send_command("guard on")
            e.run(max(0.0, e.frozen - e.now))
            from_ = e.now
            e.run(3.4, lambda: e.now > from_ + 1.5 and e.read_since(e.now - .4) > 1)
            assert e.now <= from_ + 3.4 - .002, (seed, story, e.speeds[-6:])
        e.port.spoil = bytes
        e.connect()
        if not e.board.on:
            e.bridge.send_command("guard on")
        e.look(False).run(14)
        assert e.usual(), (seed, story)


# --------------------------------------------------------------------------- #
# the real port driver, the reader's own thread, real time
# --------------------------------------------------------------------------- #
class OnATerminal:
    """The simulated board at the other end of a pseudo-terminal. That one keeps the speed which
    the bridge has set, so the board's lines arrive as rubbish when it is not the board's."""

    def __init__(self, tmp_path) -> None:
        air = sim.Air()
        air.radios = {sim.ROUTER: air.radios[sim.ROUTER]}
        self.board = sim.SimBoard(air, addition=True, now=time.time())
        self.port = sim.SimPort(self.board)
        self.master, self.slave = pty.openpty()
        tty.setraw(self.slave)
        os.set_blocking(self.master, False)
        self.config = Config(root=tmp_path, esp_serial_port=os.ttyname(self.slave))
        self.ended, self.lines = threading.Event(), []
        self.thread = threading.Thread(target=self._pump, daemon=True)
        self.thread.start()

    def _pump(self) -> None:
        speeds = {termios.B115200: USUAL, termios.B460800: FAST}
        while not self.ended.wait(.002):
            self.port.baudrate = speeds.get(termios.tcgetattr(self.slave)[5], USUAL)
            with contextlib.suppress(BlockingIOError):
                if data := self.port.read(self.port.in_waiting) if self.port.in_waiting else b"":
                    os.write(self.master, data)
            with contextlib.suppress(BlockingIOError):
                self.port.write(os.read(self.master, 4096))

    def bridge(self) -> EspBridge:
        bridge = EspBridge(self.config, serial_factory=Serial, reconnect_delay=.05)
        bridge.add_tap(lambda f: self.lines.append(f))
        bridge.start()
        assert self.wait(lambda: bridge.port_state()[0])
        return bridge

    @staticmethod
    def wait(condition: Callable[[], bool], seconds: float = 8.0) -> bool:
        end = time.monotonic() + seconds
        while not (there := condition()) and time.monotonic() < end:
            time.sleep(.01)
        return bool(there)

    def close(self) -> None:
        self.ended.set()
        self.thread.join()
        os.close(self.master)
        os.close(self.slave)


@pytest.fixture
def terminal(tmp_path):
    t = OnATerminal(tmp_path)
    yield t
    t.close()


def test_the_real_bridge_on_a_terminal(terminal):
    t, bridge = terminal, terminal.bridge()
    try:
        assert bridge.send_command("guard on") and t.wait(lambda: t.board.on)
        bridge.want_fast(True)
        assert t.wait(lambda: t.port.speaks == FAST and t.board.commands.count("guard fast") > 1)
        answers: List[tuple] = []
        assert t.wait(lambda: bridge.ask("scan 1", lambda *said: answers.append(said)))
        assert t.wait(lambda: answers) and answers[0][0]
        bridge.want_fast(False)
        assert t.wait(lambda: t.port.speaks == USUAL and not bridge._cable.holding)
        assert bridge.send_command("status")
        assert t.wait(lambda: any(f["t"] == "status_result" for f in t.lines))
        bridge.want_fast(True)
        assert t.wait(lambda: t.port.speaks == FAST and not bridge._cable.holding)
    finally:
        began = time.monotonic()
        bridge.stop()
    assert time.monotonic() - began < 1.8                              # the board was told first
    assert t.port.speaks == USUAL and bridge._thread is None
    assert not [c for c in t.board.commands if c and not c.isascii()]


def test_a_program_that_wants_the_port_gets_it_at_the_usual_speed(terminal, monkeypatch):
    t, wanted = terminal, []
    monkeypatch.setattr("dashboard.esp_bridge.serial_wanted",
                        lambda _port, _config: "the installer" if wanted else "")
    bridge = t.bridge()
    try:
        assert bridge.send_command("guard on") and t.wait(lambda: t.board.on)
        bridge.want_fast(True)
        assert t.wait(lambda: t.port.speaks == FAST and not bridge._cable.holding)
        wanted.append(1)
        assert t.wait(lambda: not bridge.port_state()[0])
        assert t.port.speaks == USUAL and "installer" in bridge.port_state()[1]
        wanted.clear()                                                 # and afterwards it goes on
        assert t.wait(lambda: t.port.speaks == FAST and not bridge._cable.holding)
    finally:
        bridge.stop()


def test_the_port_driver_keeps_what_has_come_and_leaves_the_wires_alone(monkeypatch):
    """pyserial on an open port: a new speed drops no byte, and DTR and RTS, which can restart the
    board, are not touched."""
    master, slave = pty.openpty()
    tty.setraw(slave)
    port = Serial(os.ttyname(slave), USUAL, timeout=.5, exclusive=True)
    try:
        os.write(master, b"before")
        assert OnATerminal.wait(lambda: port.in_waiting == 6)
        calls = []
        monkeypatch.setattr(serialposix.fcntl, "ioctl", lambda *a: calls.append("a wire"))
        monkeypatch.setattr(serialposix.termios, "tcflush", lambda *a: calls.append("flush"))
        for speed in (FAST, USUAL, FAST):
            port.baudrate = speed
            assert termios.tcgetattr(slave)[4:6] == [getattr(termios, f"B{speed}")] * 2
        assert calls == [] and port.read(6) == b"before"
    finally:
        monkeypatch.undo()
        port.close()
        os.close(master)
        os.close(slave)
