# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The ear for 5 GHz in the laboratory (``helpers.Lab``): the real one, but its stick hears the
simulated air, on the simulated clock and without a thread::

    lab.plug()                  # the router gets its radio on channel 36, and the box a stick
    lab.air.radios[sim.PHONE].channel = 36; lab.air.radios[sim.PHONE].bssid = HIGH
    lab.unplug()

Only the frames that count are made: every beacon and every disconnect message, but of a device
at most two frames a second.
"""
from __future__ import annotations

import struct
from functools import lru_cache
from typing import Dict

from core import adapters, bands
from core.radio.adapter import NoAdapter
from core.radio.far_ear import FarEar, Stay
from core.radio.far_lines import Lines
from tests.radio import simboard as sim
from tests.radio.five_frames import data, radio

HIGH = "00:00:5E:00:53:05"                 # the router's radio on 5 GHz, beside its other one
FIVE = tuple(c for c in bands.on("5") if 36 <= c <= 165 and c not in (68, 96))
SLICE = 0.1


@lru_cache(maxsize=4000)
def _header(channel: int, dbm: int) -> bytes:
    return radio(channel, dbm, rate=12)


@lru_cache(maxsize=400)
def _fields(name: str, channel: int) -> bytes:
    raw = name.encode()
    return b"\0" + bytes((len(raw),)) + raw + b"\x01\x08" + bytes(8) + b"\x2d\x1a" + bytes(26) \
        + b"\x3d\x16" + bytes((channel, 5)) + bytes(20)


class SimFar(FarEar):
    def __init__(self, lab, engine) -> None:
        super().__init__(engine)
        self.lab, self.at = lab, lab.steady
        self._owed: Dict[str, float] = {}
        self._forged = 1700

    # --- the job, without a thread
    def _start(self, mono: float) -> None:
        self.leave, self._running = "", True
        if not self.lab.stick:
            self._ended(None, NoAdapter(adapters.NO_EAR["5"]))
            return
        engine = self._e
        stay = Stay(FIVE, Lines(lambda line, at: engine.feed_ear("5", line, engine.now())),
                    lambda channel: True, self._learn, lambda: self.at)
        self._tell(stay)
        self.iface, self._stay, self.at = self.lab.stick, stay, mono

    def _learn(self, rows) -> list:
        """As the address book would say it: beside the router and with its name."""
        home = self.lab.home
        return [r.bssid for r in rows if r.bssid in home.points
                or r.ssid in home.names and home.tie(r.bssid) == "own"]

    def turn(self, mono: float) -> None:
        super().turn(mono)
        while self._stay is not None and self.at < mono - 1e-6:
            self.at = min(self.at + SLICE, mono)
            try:
                self._hear(self._stay)
                self._stay.turn()
            except RuntimeError as error:
                self._put_back(error)
        if self._stay is not None and (self.leave or self.lab.stick != self.iface):
            self._put_back(None if self.leave else RuntimeError("the stick is gone"))

    def _put_back(self, error) -> None:
        self._stretch += self._stay.stretch
        self.iface, self._stay = "", None
        self._ended(None, error)

    # --- the air
    def _hear(self, stay: Stay) -> None:
        air = self.lab.air
        channel = stay.channel if stay.mode == "stand" else stay._here or 36
        out = []
        for r in air.heard(channel):
            if r.ap:
                for _ in range(self._due_now(r.mac, 1 / .1024)):
                    r.number = (r.number + 1) % 4096
                    out.append((r, sim._frame(0x80, r.mac, sim.EVERYBODY, r.number, 0)
                                + struct.pack("<QHH", int((self.at - r.clock_from) * 1e6), 100,
                                              0x01 if r.open else 0x11)
                                + _fields(r.ssid, r.channel)))
            else:
                for _ in range(self._due_now(r.mac, min(r.rate, 2.0))):
                    r.number = (r.number + 1) % 4096
                    kind = data(r.mac, r.bssid or sim.EVERYBODY, r.number)
                    out.append((r, kind[:1] + b"\x41" + kind[2:]))
        for mac, to, dbm, rate, forged in air.kicks_on(channel):
            for _ in range(self._due_now(f"kick {mac} {to}", rate)):
                # The access point goes on with its own count, somebody else has another one.
                self._forged = (self._forged + 1) % 4096
                r = air.radios.get(mac)
                if r is not None and not forged:
                    r.number = (r.number + 1) % 4096
                number = self._forged if forged or r is None else r.number
                out.append((sim.Radio(mac, dbm),
                            sim._frame(0xC0, mac, to, number, 0) + b"\x07\x00"))
        for r, frame in out:
            packet = _header(channel, air.strength(r)) + frame
            stay.take(packet, self.at, len(packet), self.lab.time - self.lab.steady + self.at)

    def _due_now(self, what: str, a_second: float) -> int:
        owed = self._owed.get(what, .5) + a_second * SLICE
        self._owed[what] = owed - int(owed)
        return int(owed)


__all__ = ["FIVE", "HIGH", "SimFar"]
