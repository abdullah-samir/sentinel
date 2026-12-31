# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Stand-in for the Pi's own Wi-Fi chip as the radar's second ear, on the simulated clock of a Lab::

    lab.five.there = True                      # root's program is installed
    lab.home = both(lab.home)                  # the router has a 5 GHz radio, on channel 36
    lab.five.radios[MAC] = Radio(20, -55)      # somebody who talks there

``place``: a ``simwaves.Place`` on 5 GHz, its devices by address, when the waves are to be real ones."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Dict, List, Optional

import numpy as np

from core.radio.known import Home, Point
from core.radio.measure import NEW_WAY, NOT_THERE, OLD_WAY, Ear, Measured
from tests.radio import simboard as sim

HIGH = sim.ROUTER[:-2] + "FE"              # the router's radio on 5 GHz
CHANNEL = 36
STARTS_S = 6.0                             # so long the measuring firmware takes to load


@dataclass
class Radio:
    rate: float = 10.0
    dbm: int = -58
    point: bool = False
    wide: int = 20


def both(home: Home, channel: int = CHANNEL) -> Home:
    """The same network with a second radio."""
    return replace(home, points={**home.points,
                                 HIGH: Point(HIGH, sim.OWN_NAME, channel, "router")})


class SimMeasurer:
    """The same calls as ``core.radio.measure.Measurer``."""

    def __init__(self, lab) -> None:
        self.lab, self.there, self.why = lab, False, ""        # why: it cannot measure now
        self.wanted: List[Optional[int]] = []                  # every wish, one after the other
        self.radios: Dict[str, Radio] = {HIGH: Radio(10, -52, True)}
        self.channel = CHANNEL                                 # where these are
        self.place, self._random = None, np.random.default_rng(4)
        self._begun: Optional[float] = None
        self._to = 0.0

    def want(self, channel: Optional[int]) -> None:
        if channel != (self.wanted[-1] if self.wanted else None):
            self.wanted.append(channel)
            self._begun = self.lab.steady if channel else None

    @property
    def ear(self) -> Ear:
        channel = self.wanted[-1] if self.wanted else None
        if channel is None:
            return Ear("off")
        why = NOT_THERE if not self.there else self.why or (
            "" if channel == self.channel else f"Nothing was heard on channel {channel}.")
        if why:
            return Ear("waits", why, channel)
        if self.lab.steady - self._begun < STARTS_S:
            return Ear("starts", channel=channel)
        return Ear("on", "", channel, 80, round(sum(r.rate for r in self.radios.values())),
                   self._begun)

    def take(self) -> List[Measured]:
        since, self._to = max(self._to, self.lab.steady - 1), self.lab.steady
        if self.ear.state != "on":
            return []
        out: List[Measured] = []
        for mac, r in self.radios.items():
            many = self._random.poisson((r.rate + self.lab.air.asked.get(mac, 0))
                                        * (self._to - since))
            at = np.sort(self._random.uniform(since, self._to, many))
            iqs, dbm = [b"\1" * 104] * many, [r.dbm] * many
            if self.place is not None and many:
                device = self.place.devices[mac]
                iqs, dbm, _, _ = self.place.chip.measure(self.place.wave(device, at), device.sent,
                                                         self._random)
            out += [Measured(float(t), mac, int(d), OLD_WAY if r.point else NEW_WAY, r.point, iq,
                             r.wide)
                    for t, d, iq in zip(at, dbm, iqs)]
        return sorted(out, key=lambda x: x.at)


__all__ = ["CHANNEL", "HIGH", "Radio", "SimMeasurer", "both"]
