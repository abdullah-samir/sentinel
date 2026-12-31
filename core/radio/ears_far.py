# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The stick for 5 GHz as an ear that counts all day, beside the big antenna on 2.4 GHz.

The ruler is the same: the calls of the own router, here of its radio on 5 GHz. What is usual is
learned for this ear alone. The counting is that of the big antenna (``ears_math.py``), but nobody
has to find out whose silence it is: when the router is not heard any more, the ear itself goes
looking for it (``far_ear.py``) and says so. ``part_ears.py`` asks this file and shows the row.
"""
from __future__ import annotations

from typing import List, NamedTuple, Optional

from core.adapters import ONLY_SEARCHED
from core.radio import ears_view as views, hearing, protocol
from core.radio.ears_checks import TWO_SENDERS
from core.radio.ears_math import SILENT_S, Ear, Row, share, shown
from core.radio.ears_usual import Usual, Weaker
from core.radio.far_ear import own_channels

BAND = "5"
WINDOW, LINES_S = 300.0, 60.0              # as for the big antenna
OWN_MAX, STEP = 8, 3
# Its state, while it does not stand on the channel of the router -> (that of the row, small).
_AWAY = {"none": ("not_installed", "no ear"), "off": ("off", "switched off"),
         "busy": ("waiting", "a scan uses it"), "scan": ("waiting", "a scan uses it"),
         "lent": ("waiting", "in use"), "nowhere": ("waiting", "router not heard"),
         "search": ("waiting", "looks for your Wi-Fi"), "error": ("unavailable", "does not listen")}


class _Case(NamedTuple):
    """Why there is no number."""
    state: str
    small: str
    words: str


class FarCount:
    def __init__(self, box) -> None:
        self._box = box
        self.ear, self.usual = Ear(), Usual()
        self.weaker: Optional[Weaker] = None
        self.main = ""                             # whose calls make the number
        self.own: List[str] = []                   # the own ones on its channel
        self.channel: Optional[int] = None
        self._line: Optional[float] = None         # when the last line came
        self._case: Optional[_Case] = None
        self._row: Optional[Row] = None
        self.shown: Optional[dict] = None          # the row; None: 5 GHz is nobody's business here

    # --- what arrives -----------------------------------------------------------------
    def feed(self, said: protocol.Beacons, mono: float) -> None:
        self._line = mono
        self._find_own(said)
        self.ear.feed(said, self.own, mono)
        self.usual.hear(said.points)

    def _find_own(self, said: protocol.Beacons) -> None:
        """Those that are noted on this channel, and those that call here and are certainly ours:
        a router moves, and one that its owner has marked as theirs has no channel yet."""
        home = self._box.home()
        here = [p.bssid for p in home.points_on(BAND) if p.channel == said.channel]
        here += [p.bssid for p in said.points if home.tie(p.bssid) == "own"]
        self.own = [b for b in dict.fromkeys(here) if b not in home.own][:OWN_MAX]
        main = self.own[0] if self.own else ""
        if main != self.main:
            self.weaker = None
        self.main, self.channel = main, said.channel

    def ten_minutes(self, carried: bool) -> None:
        if self._row is None or not self.main or carried:
            self.usual.skip()
            self.weaker = None
        else:
            self.weaker = self.usual.close(self.main)

    # --- what is shown ------------------------------------------------------------------
    @property
    def number(self) -> Optional[float]:
        return share(self._row) if self._row else None

    def take_over(self, mono: float, turn: bool, at) -> None:
        """A new number when it is time (``turn``), or at once when it says something else.
        ``at``: from steady seconds to the time of day."""
        case, row = self._look(mono)
        n, old = hearing.of_100(share(row)) if row else None, hearing.of_100(self.number)
        if turn or case != self._case or (n is not None and old is not None
                                          and abs(n - old) >= STEP):
            self._case, self._row = case, row
            self.shown = self._shown(at)

    def _look(self, mono: float):
        """(why there is no number, None) or (None, what was counted)."""
        now = self._box.ears()[BAND]
        if now.state != "on":
            state, small = _AWAY.get(now.state, ("waiting", "one moment"))
            if now.why == ONLY_SEARCHED[BAND]:
                small = "only searched"
            return _Case(state, small, now.why), None
        if not self.main or self._line is None or mono - self._line >= LINES_S \
                or self.channel != now.channel:
            return _Case("waiting", "nothing to count" if now.why else "first minute",
                         now.why), None
        bssid = self.main
        if self.ear.two_senders(bssid, mono):
            return _Case("ok", "two senders", TWO_SENDERS), None
        if self.ear.silent_s(bssid) >= SILENT_S:
            return _Case("waiting", "router not heard", ""), None
        row = self.ear.count(bssid, mono, WINDOW)
        return (_Case("learning", "first minute", ""), None) if share(row) is None else (None, row)

    def _shown(self, at) -> Optional[dict]:
        case, row = self._case, self._row
        if case is not None and case.state in ("not_installed", "off") \
                and not own_channels(self._box):
            return None                                # no stick, and nothing there to hear
        if case is not None:
            return views.row("far", state=case.state, small=case.small, words=case.words,
                             channel=self.channel,
                             level="warn" if case.words == TWO_SENDERS else "none")
        heard = share(row)
        return views.row("far", state="ok", level=hearing.level(heard),
                         of100=hearing.of_100(heard), value="", small=views.dbm(row.signal),
                         words=f"{hearing.words(heard)}. {views.UNPROVEN}", heard=shown(row),
                         wanted=row.sent, share=round(heard, 3), seconds=round(row.seconds),
                         signal=row.signal, usual=self.usual.each.get(self.main),
                         channel=self.channel, at=at(row.mono),
                         weaker=views.weaker(None if self._box.carried() else self.weaker))


__all__ = ["BAND", "FarCount"]
