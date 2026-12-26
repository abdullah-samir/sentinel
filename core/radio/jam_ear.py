# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: what the board and the box's own connection say, put together to one look.

Everything is kept for fifteen seconds and then forgotten: an old value says nothing about
this moment, and what was not measured is None, never zero.
"""
from __future__ import annotations

import statistics
from collections import deque
from dataclasses import replace
from typing import Deque, Dict, Optional, Tuple

from core.radio import beacons, jam_rules as rules, protocol
from core.radio.link import Reading

YOUNG = 15.0                               # seconds
LINK = 8.0                                 # ... for a reading of the connection, one a second
ROUND = 15_000                             # ms; a round of beacons comes every ten seconds
UNLINKED = 99999                           # ms: no frame at all, the connection is lost


class Ear:
    def __init__(self, box) -> None:
        self.box = box
        self.own = ""                      # the own router's address, "" when there is none here
        self._beat: dict = {}              # the last heartbeat
        self._rates: Deque[Tuple[float, float]] = deque(maxlen=2)
        self._count: Tuple[float, Optional[tuple]] = (-YOUNG, None)
        self._tally: Tuple[float, Dict[str, beacons.Tally], bool] = (-YOUNG, {}, False)
        self._meter = beacons.Meter()
        self._up = 0                       # the board's time of the last whole round of beacons
        self.met = False                   # an own access point was heard, or connected, since
        #                                    the start: before that we may be anywhere
        self._intervals: Deque[int] = deque(maxlen=30)     # of the own router's beacons
        self._own_dbm: Optional[int] = None
        self._link: Deque[Tuple[float, Optional[int]]] = deque(maxlen=5)
        self._others = rules.Others()

    def begin_anew(self) -> None:
        """What was heard so far says nothing about what comes."""
        self._others = rules.Others()
        self._link.clear()
        self._rates.clear()

    def move(self, own: str) -> None:
        """Another router is the own one now."""
        self.own, self._own_dbm = own, None
        self._intervals.clear()

    def frame(self, f: dict, mono: float) -> None:
        said = self.box.said
        if f.get("t") == "heartbeat":
            rate, self._beat = rules.frames_per_s(self._beat, f), f
            if rate is not None:
                self._rates.append((mono, rate))
        elif isinstance(said, protocol.Count):
            self._count = mono, rules.reserved(said.ms, said.nav_ms, said.rts, said.cts,
                                               said.ctrl)
        elif isinstance(said, protocol.Beacons):
            points = self.box.home().points
            self.met = self.met or any(p.heard and p.bssid in points for p in said.points)
            tally = self._meter.feed(self._honest(said))
            if tally:                      # {} until all lines of a round are there
                late, self._up = said.uptime_ms - self._up > ROUND, said.uptime_ms
                if not late:               # else a round got lost, and its beacons with it
                    self._tally = mono, tally, said.more + len(said.points) > len(tally)

    def _honest(self, said: protocol.Beacons) -> protocol.Beacons:
        """With the own router's interval that was seen most often: one forged beacon with a
        short interval would make good hearing look bad."""
        points = []
        for p in said.points:
            if p.bssid == self.own:
                if p.heard:
                    self._intervals.append(p.interval)
                if self._intervals:
                    p = replace(p, interval=statistics.mode(self._intervals))
            points.append(p)
        return replace(said, points=tuple(points))

    def link(self, r: Reading) -> None:
        """The box's own connection. Only one through the own router on the board's channel can
        say that this channel works."""
        self._link.append((self.box.mono(), UNLINKED if not r.connected else
                           r.inactive_ms if self.own and r.bssid == self.own else None))

    def look(self, mono: float, usual: rules.Usual, energy: Optional[rules.Energy],
             calm: bool) -> rules.Look:
        """What was heard until now. ``calm``: nothing is odd, so the strength of the own router
        and the other networks may be remembered as they are."""
        rates = [r for t, r in self._rates if mono - t < YOUNG]
        at, tally, full = self._tally
        own = weaker = None
        if tally and mono - at < YOUNG:
            own = self._own_share(tally, full)
            mine = tally.get(self.own)
            if calm and mine and mine.rssi is not None:
                self._own_dbm = mine.rssi
            fair = own is not None and (usual.own or 0) >= rules.OWN_LEAST
            weaker = self._others.turn(
                {b: (t.heard, t.rssi) for b, t in tally.items() if b != self.own},
                self._own_dbm if fair else None, calm, full)
        return rules.Look(sum(rates) / len(rates) if rates else None, own, weaker,
                          self._count[1] if mono - self._count[0] < YOUNG else None, energy,
                          rules.works([ms for t, ms in self._link if mono - t <= LINK]))

    def _own_share(self, tally: Dict[str, beacons.Tally], full: bool) -> Optional[float]:
        """The share of the own router's beacons that was heard."""
        mine, link = tally.get(self.own), self.box.home().link
        if mine:
            return None if mine.double else mine.share
        # Not one beacon since the start, though the list has room. That is silence, unless the
        # box is connected through another access point: then this one may be gone for long.
        return 0.0 if self.own and not full and (link is None or link.bssid == self.own) \
            else None
