# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: its second ear, for 5 GHz.

The sensor board hears 2.4 GHz only. The Pi's own Wi-Fi chip can measure on 5 GHz (``measure.py``),
while the box's connection runs over another adapter. Here is decided when it does so and on which
channel, and how it is, in one sentence.

The two ears never wait for each other. When the board restarts, the radar goes on with this one;
when this one is missing, falls silent or is lent to a scan, it goes on with the board as before.

The channel is the one of the own network on 5 GHz. When nobody knows it, or nothing is heard there
any more (routers move), the chip looks for it with an ordinary search, which sends nothing.
"""
from __future__ import annotations

import logging
from typing import Callable, List, Optional, Sequence

from core import bands
from core.radio import motion_words as words
from core.radio.measure import NOT_THERE, SILENT, Chip, Measured, Measurer

log = logging.getLogger("sentinel.radio")

SEARCH_S = 900.0                           # between two searches for the own channel
OFFLINE_S = 30.0                           # so long without a connection: the chip may bring one
STAYS_S = 60.0                             # two own access points on two channels: it follows the
#                                            first one only when that one stays the first so long
LATELY_S = 5.0                             # an ear that heard nothing for so long does not hear


class FiveEar:
    def __init__(self, box, make: Callable[..., Measurer]) -> None:
        self._box = box
        self._measurer = make(mono=box.mono, chip=Chip(box.config))
        self._online = box.mono()              # when the box had a connection last
        self.channel: Optional[int] = None     # where it listens or tries to; None: not wanted
        self._heard = self._searched = -1e9
        self._first = 0.0                      # when its channel was the first one of the own last
        self._searching = False

    def _offline(self) -> bool:
        """No way out of the box: then the chip may be the only adapter that finds one."""
        mono = self._box.mono()
        if self._box.home().router[0]:
            self._online = mono
        return mono - self._online > OFFLINE_S

    # --- what it does -------------------------------------------------------------------------
    def turn(self, wanted: bool) -> List[Measured]:
        """What was measured since the last time. ``wanted``: does the radar run and may use it?"""
        wanted = wanted and not self._offline()
        known = self._box.home().channels("5") if wanted and self._measurer.there else ()
        self.channel = self._choose(known)
        self._measurer.want(self.channel)
        if wanted and self._measurer.there and (not known or self._lost()):
            self._search()
        rows = self._measurer.take()
        if rows:
            self._heard = self._box.mono()
        return rows

    def _choose(self, known: Sequence[int]) -> Optional[int]:
        """Another channel costs a new start of the chip, some seconds, and all pictures."""
        mono = self._box.mono()
        if known and self.channel in known[1:] and mono - self._first < STAYS_S and self.hears:
            return self.channel
        self._first = mono
        return known[0] if known else None

    def _lost(self) -> bool:
        ear = self._measurer.ear
        return ear.state == "waits" and ear.why.startswith(SILENT)

    def _search(self) -> None:
        """On which channel is the own network now? What is found the address book of the own
        access points remembers by itself (``known.learn``)."""
        mono = self._box.mono()
        if self._searching or mono - self._searched < SEARCH_S or self._box.scanning():
            return

        def done(found, error) -> None:
            self._searching = False
            if error is not None:
                log.warning("movement radar: no search on 5 GHz: %s", error)
        from core import airsearch                     # it needs what only a search needs
        self._searching, self._searched = True, mono
        if not self._box.job("motion-five", lambda: airsearch.search(
                self._box.config, bands.on("5"), self._box.stopping), done):
            self._searching, self._searched = False, -1e9

    # --- how it is ----------------------------------------------------------------------------
    @property
    def hears(self) -> bool:
        return self.channel is not None and self._box.mono() - self._heard < LATELY_S

    @property
    def possible(self) -> bool:
        """Could the radar begin with this ear alone?"""
        return self._measurer.there and bool(self._box.home().channels("5"))

    def view(self, wanted: bool) -> dict:
        """``there``: is it installed? ``state``: "off", "starts", "on" or "waits"; ``say``: the
        same as a sentence."""
        ear, there = self._measurer.ear, self._measurer.there
        out = {"there": there, "state": "off", "channel": self.channel, "a_second": 0, "say": ""}
        if not wanted:
            return out
        if not there:
            return {**out, "state": "waits", "say": NOT_THERE}
        if self._offline():
            return {**out, "state": "waits", "say": words.FIVE_OFFLINE}
        if self.channel is None:
            return {**out, "state": "waits",
                    "say": words.FIVE_SEARCHES if self._searching else words.FIVE_WHERE}
        if ear.state == "on":
            return {**out, "state": "on", "a_second": ear.a_second,
                    "say": words.five_hears(self.channel, ear.a_second)}
        return {**out, "state": ear.state, "say": words.FIVE_STARTS if ear.state != "waits" else
                words.five_waits(ear.why)}


__all__ = ["FiveEar"]
