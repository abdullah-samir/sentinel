# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An invented evening on 5 GHz for a stick that goes from channel to channel: whole frames with the
header of a kernel driver, on a clock that the test moves. Nothing of it was recorded anywhere.

    world = World(); world.download(36, 80, .4)
    rounds = world.rounds(known, home); world.run(rounds, 12)

    five = FiveAir(lab, world, monkeypatch)            # ... or in the whole engine
    lab.ask("air", "five"); five.run(12); lab.view("air")["five"]
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List

from core import bands, ear
from core.radio import five_ear
from core.radio.air_five import Rounds, piece
from tests.radio import simboard as sim
from tests.radio.five_frames import beacon, data, radio
from tests.radio.simfar import HIGH

CHANNELS = tuple(c for c in bands.on("5") if 36 <= c <= 165 and c not in (68, 96))
STEP = .05
LONG = 9000                                # bytes in a data frame, so that a test has not too many
STRANGER = "02:00:00:00:77:01"


@dataclass
class Sender:
    """Somebody who uses ``share`` of the time with frames of one width."""
    channel: int
    width: int
    share: float
    mac: str
    to: str = HIGH
    streams: int = 1                       # more than the stick has antennas: it cannot read them
    until: float = 1e9
    since: float = 0.0


@dataclass
class World:
    now: float = 100.0
    day: float = 1_790_000_000.0           # the time of day at now = 0
    delay: float = .05                     # from the kernel to us
    antennas: int = 2
    widths: tuple = (20, 40, 80)
    channels: tuple = CHANNELS
    senders: List[Sender] = field(default_factory=list)
    points: Dict[str, tuple] = field(default_factory=dict)     # address -> channel, name, width
    refused: set = field(default_factory=set)                  # (channel, width)
    tuned: tuple = (0, 0)
    visited: List[int] = field(default_factory=list)
    took: float = .03                      # to change the channel
    _number: int = 0

    def network(self, mac: str = HIGH, channel: int = 36, name: str = sim.OWN_NAME,
                width: int = 80) -> "World":
        self.points[mac] = channel, name, width
        return self

    def sends(self, channel: int, width: int, share: float, mac: str = sim.PHONE,
              **more) -> "World":
        self.senders.append(Sender(channel, width, share, mac, **more))
        return self

    # --- the stick
    def tune(self, channel: int, width: int) -> bool:
        self.now += self.took
        if channel not in self.channels or (channel, width) in self.refused:
            return False
        self.tuned = channel, width
        self.visited.append(channel)
        return True

    def rounds(self, known, home, own=()) -> Rounds:
        rounds = Rounds(known, home, own)
        self.start(rounds)
        return rounds

    def start(self, rounds: Rounds) -> None:
        rounds.begin(self.channels, self.widths, self.tune, lambda: self.now)

    def run(self, rounds: Rounds, seconds: float) -> list:
        """What was heard, visit by visit."""
        out, end = [], self.now + seconds
        while self.now < end:
            self.play(rounds, self.now + STEP)
            out += rounds.ready(self.now)
        return out

    def play(self, rounds: Rounds, until: float) -> None:
        while self.now < until - 1e-6:
            rounds.turn()
            begin, self.now = self.now, self.now + STEP
            for packet, at in self._air(begin, self.now):
                rounds.raw(packet, at + self.delay, len(packet) + self._more(packet), self.day + at)

    @staticmethod
    def _more(packet: bytes) -> int:
        """Only the beginning of a data frame is handed over; its length is told."""
        start = struct.unpack_from("<H", packet, 2)[0]
        return LONG if packet[start] == 0x88 else 0

    def _air(self, begin: float, end: float) -> List[tuple]:
        """The frames that the stick gets between these two moments, in their order."""
        channel, width = self.tuned
        out = []
        for mac, (there, name, wide) in self.points.items():
            if there == channel:
                n = int(end / bands.BEACON_S) - int(begin / bands.BEACON_S)
                out += [(radio(channel, -50, rate=12) + beacon(mac, there, name.encode(),
                                                              width=wide), begin + .001)] * n
        for s in self.senders:
            hears = piece(channel, s.width) == piece(s.channel, s.width) \
                if s.width > 20 else channel == s.channel
            if not hears or not s.since <= begin < s.until:
                continue
            head = radio(channel, -60, ac=(s.width, 5, s.streams), number=0)
            frame = data(s.mac, s.to)
            packet = head + frame
            each = ear.frame(packet, 0, len(packet) + LONG, 0, True).air_us / 1e6
            n = max(1, round(s.share * (end - begin) / each))
            for i in range(n):
                at = begin + (i + .5) * (end - begin) / n
                self._number += 1
                if s.width <= width and s.streams <= self.antennas:
                    out.append((radio(channel, -60, ac=(s.width, 5, s.streams),
                                      number=self._number) + frame, at))
                if i % 4 == 3:                         # the receiver says that they have come
                    out.append((radio(channel, -50, rate=48) + _answer(s.to, s.mac), at + .0001))
        return sorted(out, key=lambda x: x[1])


def _answer(sender: str, to: str) -> bytes:
    raw = [bytes(int(x, 16) for x in mac.split(":")) for mac in (to, sender)]
    return b"\x94\x00\x00\x00" + raw[0] + raw[1] + bytes(14)


class FiveAir:
    """The stick in a ``helpers.Lab``: its loan stays open, and it hears the world while the time
    of the lab passes."""
    JOB = "adapter " + five_ear.KEY

    def __init__(self, lab, world: World, monkeypatch=None, there=("", "")) -> None:
        self.lab, self.world, self.there = lab, world, there
        self._rounds = None
        lab.hold.add(self.JOB)
        if monkeypatch is not None:
            monkeypatch.setattr(five_ear, "look", lambda config: self.there)

    def run(self, seconds: float, watched: bool = True) -> "FiveAir":
        for _ in range(round(4 * seconds)):
            if watched:
                self.lab.engine.watch("air")
            self.lab.run(.25)
            self._step()
        return self

    def _step(self) -> None:
        rounds = self.lab.engine.parts["air"].five._rounds
        if self.JOB not in self.lab.held or rounds is None:
            return
        if rounds is not self._rounds:
            self._rounds, self.world.now = rounds, self.lab.steady
            self.world.start(rounds)
        try:
            self.world.play(rounds, self.lab.steady)
            if rounds.over or self.lab.engine.scan is not None:
                self.leave()
        except RuntimeError as error:
            self.leave(error)

    def leave(self, error=None) -> None:
        """The adapter goes back, or was pulled out."""
        _work, done = self.lab.held.pop(self.JOB)
        self.lab.engine._finished.put((self.JOB, done, None, error))


__all__ = ["CHANNELS", "FiveAir", "STRANGER", "Sender", "World"]
