# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The ear of the reach test: what the borrowed USB adapter does from the first to the last spot.

It listens during the whole walk and not only at the spots: only so can it tell a router that
was switched off from a spot that is too far away, and only so does it notice on the way back
that the Wi-Fi is still there.

An adapter that is the only one here for both bands goes back and forth between them: every
second hop is for 5 GHz (``high``), with an ear and a tuner of its own.

``run`` lives on a thread of its own. Between it and the part there are no locks: the part
writes ``order`` and ``ended``, this thread writes everything else and hands results over
through ``said``.
"""
from __future__ import annotations

import queue
from typing import Callable, NamedTuple, Optional, Tuple

from core import bands
from core import ear as adapter_ear
from core.radio import adapter
from core.radio.reach_math import HOP_S, MORE_S, Ear, Tuner, by_adapter, spot_seconds


class Order(NamedTuple):
    """Measure a spot. ``id`` comes back with the result: a late one is thrown away."""
    id: int
    at: float                              # steady seconds: when OK was pressed


class Listener:
    def __init__(self, ear: Ear, tuner: Tuner, mono: Callable[[], float],
                 stopping: Callable[[], bool], high: Optional[Tuple[Ear, Tuner]] = None) -> None:
        self.ear, self.tuner, self.high = ear, tuner, high
        self._mono, self._stopping = mono, stopping
        # written by the part
        self.order: Optional[Order] = None
        self.ended = False
        # written here
        self.since: Optional[float] = None             # it listens since then, None: not (yet)
        self.heard_at: Optional[float] = None          # when one of ours was heard last
        self.said: "queue.SimpleQueue[Tuple[int, dict]]" = queue.SimpleQueue()
        self._iface, self._channel, self._hop = "", 0, 0.0
        self._doing: Optional[Order] = None            # the order it knows ...
        self._busy = False                             # ... and is still measuring
        self._start = self._end = 0.0
        self._longer = self._five_next = False

    def run(self, iface: str, channel: int) -> None:
        """The work for ``box.adapter``: ``iface`` listens on ``channel`` already. Returns when
        the part or the engine wants an end, raises ``RuntimeError`` when the ear fails."""
        self._iface, self._channel, self._doing, self._busy = iface, channel, None, False
        self.since = self._mono()
        self._hop = self.since + HOP_S
        self._tuned(self.since, channel)
        try:
            adapter_ear.tap(iface, self._add, lambda: self.ended or self._stopping(),
                            beacons=True, turn=self._turn)
        finally:
            self.since = None
            self._tuned(self._mono(), 0)

    def _add(self, frame) -> None:
        self._ear_of(frame.channel or self._channel).add(frame)

    def _ear_of(self, channel: int) -> Ear:
        return self.high[0] if self.high and bands.band(channel) == "5" else self.ear

    def _tuned(self, at: float, channel: int) -> None:
        for ear in (self.ear, *(self.high or ())[:1]):
            ear.tune(at, channel if channel and ear is self._ear_of(channel) else 0)

    def seconds(self) -> float:
        """How long a spot takes."""
        return self.tuner.seconds() if self.high is None else \
            spot_seconds(len(self.tuner.plan) + len(self.high[1].plan))

    def _result(self) -> dict:
        if self.high is None:
            return by_adapter(self.ear, self._start, self._end)
        low, high = len(self.tuner.plan), len(self.high[1].plan)
        two, five = (by_adapter(ear, self._start, self._end, n / (low + high))
                     for ear, n in ((self.ear, low), (self.high[0], high)))
        return {**two, "five": five["signal"],
                "five_on": five["signal"] is not None or not five["why"]}

    def _turn(self) -> None:
        now, order = self._mono(), self.order
        if order is not self._doing:                   # a new one, or it was withdrawn
            self._doing, self._busy, self._longer = order, order is not None, False
            if order is not None:
                self._start = max(order.at, self.since)
                self._end = self._start + self.seconds()
        if self._busy and now >= self._end:
            r = self._result()
            if r["signal"] is None and r["why"] in ("", "cut") and not self._longer:
                # Look twice for nothing. Also when changing the channel took too much of the time.
                self._end, self._longer = self._end + MORE_S, True
            else:
                self.said.put((self._doing.id, r))
                self._busy = False
        if now >= self._hop:
            self._hop = now + HOP_S
            last = self.ear.last(now + 1)
            self.heard_at = last[0] if last else None
            self._five_next = self.high is not None and not self._five_next
            ear, tuner = self.high if self._five_next else (self.ear, self.tuner)
            channel = tuner.next(ear, now, self._busy)
            if channel != self._channel:
                self._tuned(self._mono(), 0)
                ok = adapter.tune(self._iface, channel)
                self._channel = channel if ok else 0
                self._tuned(self._mono(), self._channel)
