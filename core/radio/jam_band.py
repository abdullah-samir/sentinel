# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: looks at the band with the two small nRF24 radios.

One look is made of 36 passes: a single short sweep can meet a microwave oven in step with its
pauses and would hear nothing, or energy all the time. The radios belong to everybody, so the
sweeps of others count as well (the live picture of the air makes one after the other), and
only what is missing is asked for.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from core.radio import band, jam_rules as rules

SWEEP = 12                                 # passes of one question, the most the engine lets
QUESTIONS = 3                              # are asked for one look at most, answered or not
GIVE_UP = 60.0                             # seconds: nobody lets us ask, so the look has failed
KEPT = 12                                  # sweeps
WAIT, WAIT_MOST = 3.0, 6.0                 # seconds for somebody else's sweeps, before we ask


class BandEye:
    def __init__(self, box) -> None:
        self.box = box
        self.energy: Optional[rules.Energy] = None     # of the last look, until it is taken
        self.seen: Optional[Tuple[float, rules.Energy]] = None     # ... and with its steady
        #                                                time, as long as no worse look follows
        self.looked_at: Optional[float] = None         # epoch of the last look that was good
        self.fault = ""                    # "broken" or "few": why the last look gave nothing
        self.failures = 0                  # looks in a row that gave nothing
        self.wanted = False                # a look is under way
        self._began = self._answered = 0.0
        self._answers = 0
        self._asking = False               # a question of ours is open
        self._foreign = -WAIT              # when somebody else's sweep came
        self._sweeps: List[Tuple[float, band.Sweep]] = []

    def want(self, mono: float) -> None:
        """Begin a look, unless one is under way."""
        if not self.wanted:
            self.wanted, self._began, self._answers, self._sweeps = True, mono, 0, []

    def drop(self) -> None:
        self.wanted, self._sweeps = False, []

    def forget(self) -> None:
        """The place or the board has changed: nothing of before counts."""
        self.energy = self.seen = self.looked_at = None
        self.fault, self.failures = "", 0

    def take(self) -> Optional[rules.Energy]:
        """The last look, once: a measurement must not count for two judgements."""
        energy, self.energy = self.energy, None
        return energy

    def frame(self, f: dict, mono: float) -> None:
        """A sweep, whoever asked for it. The radios must be at rest, or they hear themselves,
        and what a scan has asked for belongs to the scan."""
        if not self._asking:
            self._foreign = mono
        if self.wanted and self.box.board.resting is True and not self.box.scanning():
            sweep = band.read(f)
            if sweep is not None:
                self._sweeps = [*self._sweeps, (mono, sweep)][-KEPT:]

    def turn(self, mono: float, channel: int) -> bool:
        """At every tick: ask for what is missing. True when a look has just ended."""
        if not self.wanted:
            return False
        near = rules.newest(self._sweeps, mono)
        # The last answer and its sweep may come by two ways, one a moment after the other.
        if near or self._answers >= QUESTIONS and mono - self._answered >= 1.0 \
                or mono - self._began >= GIVE_UP:
            self._judge(near, mono, channel)
            self.drop()
            return True
        if not self._asking and self._answers < QUESTIONS and (
                mono - self._foreign >= WAIT or mono - self._began >= WAIT_MOST):
            self._asking = True            # before asking: a refusal can come at once
            if not self.box.sweep(SWEEP, self._come, "jam"):
                self._asking = False
        return False

    def _come(self, _frame: Optional[dict], _why: str) -> None:
        """Also "no answer" is one, or a silent board would be asked for ever."""
        self._asking = False
        self._answers += 1
        self._answered = self.box.mono()

    def _judge(self, near: list, mono: float, channel: int) -> None:
        energy = rules.energy(near, channel) if near else None
        if energy is not None:
            self.energy, self.seen, self.fault = energy, (mono, energy), ""
            self.looked_at, self.failures = self.box.now(), 0
            return
        self.energy, self.seen, self.failures = None, None, self.failures + 1
        got = [s for _, s in self._sweeps]
        if not got or any(len(s.working) < 2 for s in got):
            self.fault = "broken"
        elif not all(rules.covers(s, channel) for s in got):
            self.fault = "few"
