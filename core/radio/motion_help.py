# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what the other radios of the box add.

* :class:`SecondEar`: the USB adapter, when it is free. It cannot measure waves, but it hears how
  strongly the same devices arrive. A body on the way makes that restless too, so it confirms a
  line or lets it count a little less. Only while somebody looks at the radar, and everybody else
  who wants the adapter gets it back within a second.
* :class:`Disturber`: the two small nRF24 radios. A microwave oven or strong Bluetooth spoils the
  waves of all lines at the same moment, and that looks like a movement everywhere. When all lines
  become restless at once, the two look whether the Wi-Fi channel is full of strong energy, and
  once a minute what is usual here. Then the radar says "disturbed", not "movement".
"""
from __future__ import annotations

import threading
import time
from collections import deque
from statistics import median
from typing import Callable, Deque, Dict, List, Optional, Sequence, Tuple

from core import ear
from core.radio import band
from core.radio.jam_rules import energy

SENDERS_MAX = 16                           # that the filter of core.ear takes
WINDOW_S, HEARD = 2.0, 8                   # seconds that are compared, and frames in them
USUAL_MIN, USUAL_S = 20, 300               # windows that say what is usual
RESTLESS, CALM = 1.6, 1.15                 # times the usual spread
CONFIRMS, DOUBTS = 1.1, .85                # what that makes of the line's level
EAR_REST_S = 60.0                          # before the adapter is asked for again

PASSES = 12                                # of one look at the band: half a second
LOOK_S, AGAIN_S = 60.0, 5.0                # a look a minute; the next one while it lasts
ALL, ALL_MIN = .8, 3                       # share of the lines, and how many there must be
FULL, MORE = .25, .15                      # share of the passes with energy; more than usual
HOLDS_S = 12.0                             # so long one look counts


class SecondEar:
    """The strengths that the USB adapter hears. Its frames come on a thread of their own."""

    def __init__(self, mono: Callable[[], float] = time.monotonic) -> None:
        self._mono, self._lock = mono, threading.Lock()
        self._heard: Dict[str, Deque[Tuple[float, int]]] = {}
        self._usual: Dict[str, Deque[float]] = {}
        self._judged: Dict[str, Optional[float]] = {}
        self.last = -1e9                   # when it heard something

    def listen(self, senders: Sequence[str], stopping: Callable[[], bool]
               ) -> Callable[[str], None]:
        """The work for ``box.adapter``."""
        def work(iface: str) -> None:
            ear.tap(iface, self._frame, stopping, senders=tuple(senders)[:SENDERS_MAX])
        return work

    def _frame(self, f: ear.Frame) -> None:
        if f.dbm is None:
            return
        with self._lock:
            self.last = f.at
            self._heard.setdefault(f.sender.lower(), deque(maxlen=400)).append((f.at, f.dbm))

    def second(self, at: float) -> None:
        """Once a second: how restless is everybody, against his usual self?"""
        with self._lock:
            heard = {k: [d for t, d in rows if at - t <= WINDOW_S]
                     for k, rows in self._heard.items()}
        self._judged = {}
        for mac, rows in heard.items():
            if len(rows) < HEARD:
                continue
            middle = median(rows)
            spread = sum(abs(d - middle) for d in rows) / len(rows)
            usual = self._usual.setdefault(mac, deque(maxlen=USUAL_S))
            if len(usual) >= USUAL_MIN:
                self._judged[mac] = (spread + .3) / (median(usual) + .3)
            usual.append(spread)

    def says(self, mac: str) -> float:
        """The factor for the level of this device's line: 1 when it cannot say anything."""
        ratio = self._judged.get(mac.lower())
        if ratio is None:
            return 1.0
        return CONFIRMS if ratio >= RESTLESS else DOUBTS if ratio <= CALM else 1.0

    @property
    def helps(self) -> bool:
        return self._mono() - self.last < 10


class Disturber:
    """Is the air so full of strong energy that the waves say nothing? Times are steady."""

    def __init__(self) -> None:
        self._usual: Deque[float] = deque(maxlen=30)
        self._due = 0.0
        self._full: Optional[float] = None         # when the last look found it full
        self._restless = False                     # are all lines so now?
        self.looked = -1e9

    def second(self, levels: Sequence[float], at: float) -> None:
        """``levels``: of all lines, each in its own limits."""
        hot = sum(x > 1 for x in levels)
        was, self._restless = self._restless, len(levels) >= ALL_MIN and hot >= ALL * len(levels)
        if self._restless and not was:
            self._due = min(self._due, at)

    def wants(self, at: float) -> bool:
        return at >= self._due

    def asked(self, at: float) -> None:
        self._due = at + (AGAIN_S if self._restless else LOOK_S)

    def refused(self, at: float) -> None:
        """The radios were not free: soon again, but not at every turn."""
        self._due = at + 1.0

    def frame(self, f: dict, channel: Optional[int], at: float) -> None:
        """Any sweep of the band, whoever asked for it."""
        sweep = band.read(f) if channel else None
        seen = energy([sweep], channel) if sweep and sweep.whole and sweep.passes >= 6 else None
        if seen is None:
            return
        self.looked = at
        usual = median(self._usual) if self._usual else 0.0
        if seen.share >= FULL and seen.share >= usual + MORE:
            self._full = at
        else:
            self._full = None
            if not self._restless:
                self._usual.append(seen.share)

    def disturbed(self, at: float) -> bool:
        return self._restless and self._full is not None and at - self._full < HOLDS_S

    @property
    def usual(self) -> List[float]:
        return list(self._usual)


__all__ = ["Disturber", "SecondEar"]
