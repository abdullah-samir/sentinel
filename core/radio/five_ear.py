# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Borrows the USB adapter for the live picture of 5 GHz and gives it back.

A person starts it, on the page or on the panel. It ends when nobody looks any more, after 15
minutes, and when a scan or somebody else needs the adapter. That adapter is the one that otherwise
keeps watch on 5 GHz (``far_ear``), so the picture never runs by itself; the watch goes on by
itself afterwards. A recording keeps the picture going until it is full.

Without an adapter for 5 GHz nothing here runs, and one sentence says what is missing.
"""
from __future__ import annotations

import logging
from functools import partial
from typing import Any, Callable, Dict, List, Optional, Tuple

from core import adapters, bands, ears_words, ear          # called as ear.tap: the tests put
#                                                            another one there
from core.radio import adapter, air_five, air_five_words
from core.radio.adapter import NoAdapter
from core.radio.air_five import Picture, Rounds
from core.radio.air_five_record import Tape
from core.radio.parts import Answer

log = logging.getLogger("sentinel.radio")

KEY = "air-5"                              # "air" is the closer look: both may have an adapter
ANY = 36                                   # every adapter for 5 GHz can be put on this channel
LONGEST = 900.0                            # seconds
LOOK_EVERY = 30.0                          # between two looks for the adapter
LOAN_S = 20.0                              # until the last loan of the adapter is back
TOLD = 30.0                                # so long the reason of an end stands there
KEPT = 300.0                               # so long the last picture stays after that
WHO_MOST = 12
ROW_MS = 9600                              # about so long a round takes


def look(config) -> Tuple[str, str]:
    """(what is missing for ever, why it is not free now), "" each when nothing is. Runs
    programs: a job for a worker."""
    missing = ears_words.missing("listen", "5", config)
    return (missing, "") if missing else ("", adapter.free(config, KEY, (ANY,)).why)


class Five:
    def __init__(self, box, key: str) -> None:
        self.box, self.key = box, key
        self.active = False
        self.tape: Optional[Tape] = None               # the recording that wants the visits
        self.ended = ""                                # a key of air_five_words.ENDED
        self.on_end: Callable[[str], None] = lambda why: None
        self._there: Optional[Tuple[str, str]] = None  # what look() said; None: not looked yet
        self._look_due = 0.0
        self._until = self._over = 0.0
        self._rounds: Optional[Rounds] = None          # the adapter is asked for, or ours
        self._waits: Optional[float] = None            # since when the last loan is not back
        self._said = (0.0, "")                         # until when, why it has ended
        self.picture = Picture()
        self._senders: List[Dict[str, str]] = []
        self._found: Tuple[int, ...] = ()              # own channels that it has heard itself
        self._first = self._newest = 0                 # numbers of the rows: they never go back

    # --- a person ----------------------------------------------------------------
    def refuses(self) -> str:
        """Why it cannot begin now, "" when it can."""
        if self.box.scanning():
            return air_five_words.SCANNING
        missing, busy = self._there or ("", "")
        return missing or ("" if self.active else busy)

    def begin(self) -> Answer:
        why = self.refuses()
        if why:
            return Answer(False, why)
        mono = self.box.mono()
        self._until, self._said = mono + LONGEST, (0.0, "")
        if not self.active:
            self.active, self.ended, self.picture = True, "", Picture()
            self._first = max(self._newest + 2, int(1000 * mono / ROW_MS))
            self._keep(mono)
        return Answer(True) if self.active else Answer(False, self._said[1])

    def end(self, why: str = "") -> None:
        """``why``: a key of ``ENDED``, or a sentence; "" when somebody wanted it so."""
        if not self.active:
            return
        self.active, self.ended, self._over = False, why, self.box.mono()
        self._waits = None
        if self._rounds is not None:
            self._hand_out(self.box.mono())
            self._rounds.over = True
        if why:
            self._said = self.box.mono() + TOLD, air_five_words.ENDED.get(why, why)
        self.on_end(why)

    # --- the engine ----------------------------------------------------------------
    def turn(self, mono: float) -> None:
        watched = self.box.watched(self.key)
        if watched and mono >= self._look_due and not self.box.scanning() and self.box.job(
                "air-five", partial(look, self.box.config), self._looked):
            self._look_due = mono + LOOK_EVERY
        if self.active and self.box.scanning():
            self.end("scan")
        elif self.active and self.tape is None and not watched:
            self.end()
        elif self.active and self.tape is None and mono >= self._until:
            self.end("long")
        if self.active:
            self._hand_out(mono)
            self._keep(mono)
        elif self.picture.visits and mono - self._over > KEPT:
            self.picture = Picture()                   # it is kept nowhere

    def _looked(self, result: Any, error: Optional[Exception]) -> None:
        self._there = None if error else result

    def own(self) -> Tuple[int, ...]:
        """The channels of the own network on 5 GHz, as far as anybody knows them."""
        stands = self.box.ears()["5"].channel
        found = (*self.box.home().channels("5"), stands, *self._found)
        return tuple(dict.fromkeys(c for c in found if bands.band(c) == "5"))

    def _keep(self, mono: float) -> None:
        if self._rounds is not None:
            if self._rounds.over:
                self._wait(mono)
            return
        rounds = Rounds(self.box.known(), self.box.home(), self.own())
        self._rounds = rounds
        if self.box.adapter(KEY, lambda iface: listen(rounds, iface, self.box),
                            partial(self._returned, rounds), channel=ANY):
            self._waits = None
            return
        self._rounds = None
        if self.box.scanning():
            self.end("scan")
        else:
            self._wait(mono)

    def _wait(self, mono: float) -> None:
        """The last loan is not back yet."""
        self._waits = mono if self._waits is None else self._waits
        if mono - self._waits > LOAN_S:
            self.end("back")

    def _returned(self, rounds: Rounds, _result: Any, error: Optional[Exception]) -> None:
        """The adapter was given back. While somebody still wants it, that needs a reason."""
        if self._rounds is not rounds:
            return
        self._hand_out(self.box.mono() + air_five.BEHIND)
        self._rounds = None
        if rounds.over or not self.active:             # as it was meant to be; the next turn
            return                                     # begins again when it is wanted again
        if isinstance(error, NoAdapter):
            self._look_due = 0.0
            self.end(str(error))
        elif error is not None:
            log.warning("radio: the picture of 5 GHz cannot listen: %s", error)
            self.end("deaf")
        else:
            self.end("scan" if self.box.scanning() else "wanted")

    def _hand_out(self, mono: float) -> None:
        rounds = self._rounds
        if rounds is None or rounds.over:              # the next one numbers its senders anew
            return
        visits = rounds.ready(mono)
        if not visits:
            return
        if self._senders is not rounds.senders:        # a new loan: the numbers begin again
            self._senders = rounds.senders
            for v in self.picture.visits:
                v.who = {}
        self.picture.add(visits)
        self._found = tuple(sorted(rounds.own))
        if self.tape is not None:
            self.tape.add(visits, rounds.senders, self.picture.networks())

    # --- what is shown -------------------------------------------------------------
    def view(self) -> Dict[str, Any]:
        mono, (until, why) = self.box.mono(), self._said
        missing, busy = self._there or ("", air_five_words.NOT_LOOKED)
        free = self._there is not None and not missing and not busy
        return {"active": self.active, "missing": missing, "free": free or self.active,
                "why": why if mono < until else "" if self.active else busy,
                "left": max(0, round(self._until - mono)) if self.active else 0,
                "own": list(self.own()),
                "headline": air_five_words.headline(self.picture.columns())
                if self.active or self.picture.visits else "",
                "looked": self._there is not None}

    def pulse(self) -> Dict[str, Any]:
        """``five``: the picture of the last half minute. ``five_rows``: one row for each round,
        in 100ths, with a gap (null) for a channel that was not visited (``core.radio.flow``)."""
        if not self.active and not self.picture.visits:
            return {}
        rounds, networks = self._rounds, self.picture.networks()
        channels = list(rounds.channels) if rounds and rounds.channels else []
        channels = channels or sorted({v.channel for v in self.picture.visits})
        columns, own = self.picture.columns(), self.own()
        rows = self.picture.rows
        self._newest = self._first + (rows[0][0] if rows else -1)
        return {"five": {
            "channels": channels, "round": rounds.done if rounds else 0,
            "here": self.picture.visits[-1].channel if self.active and self.picture.visits
            else None,
            "columns": [drawn(c) for c in columns],
            "networks": [{"channel": c, "words": air_five_words.network(n), "own": bool(n["own"]),
                          "width": n["width"]} for c, n in sorted(networks.items())],
            "who": self.picture.who(self._senders, own)[:WHO_MOST],
            "said": air_five_words.said(columns, own) if columns
            else air_five_words.FIRST if self.active else ""},
            "five_rows": {"n": self._newest, "ms": ROW_MS,
                          "rows": [row_of(row, channels) for _, row in rows]}}


def drawn(c: air_five.Column) -> list:
    """[channel, [share by width: 20, 40, 80, 160 MHz], was more there?, frames a second]"""
    return [c.channel, list(c.shares), c.more, c.frames]


def row_of(columns: List[air_five.Column], channels: List[int]) -> List[Optional[int]]:
    busy = {c.channel: round(100 * c.busy) for c in columns}
    return [busy.get(c) for c in channels]


def listen(rounds: Rounds, iface: str, box) -> None:
    """On the adapter's thread, until it is over."""
    can = adapters.abilities().get(iface)
    rounds.begin(can.channels if can else (), can.widths if can else (20,),
                 partial(adapter.tune, iface), box.mono)
    ear.tap(iface, rounds.take, lambda: rounds.over or box.stopping(), everything=True,
            beacons=True, turn=rounds.turn, raw=rounds.raw)


__all__ = ["Five", "KEY", "drawn", "listen", "look", "row_of"]
