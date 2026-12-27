# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what the signal chain hears in the waves, as the radar uses it.

The arithmetic (``core/radio/signals``) runs in a process of its own. This file hands it the raw
waves of every line that stands somewhere, takes its answers twice a second, and says what they
mean here: how restless a line is, on the same scale as the board's score; who keeps still and
breathes; what only turns steadily; how quickly somebody goes; which lines should get more waves.

Without it everything is as before. It is silent when the board sends no raw waves (an older
addition, the slow cable), when numpy is missing, and when its process has fallen too often. An
answer that is older than three seconds is none.

Nobody has to teach it anything. What it says of a person's breath is only the last minute, in
memory, and gone when the radar is switched off.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional

from core.radio import protocol
from core.radio.motion_lines import EDGE, Heard, Line, Lines
from core.radio.signals.pipe import Row
from core.radio.signals.worker import Worker

ENOUGH, LEARNED = 10.0, .9                 # waves a second, share of its noise that is known: from
#                                            there on the chain is surer of a line than the score
SCALE = .084                               # a wave that changes by so much of itself: three limits
DB_FROM, DB_EACH = -60.0, 50 / 99          # what its 0 to 99 for "how much" mean (movers.py)
BREATH_S = 64                              # seconds of calm that a breath is looked for in
SILENT_S = 10.0                            # without raw waves for so long: they do not come
WHO_S = 1.0                                # between two looks at who is a line
BEAM = 60                                  # a line that wants more than that gets a beam
INSIDE_S = 10.0                            # so long after the last question somebody looks inside
KEYS = 3                                   # breaths that are shown


@dataclass(frozen=True)
class Breath:
    """Somebody who keeps still, near these lines, the surest first."""
    keys: List[str]
    rate: float
    sure: float
    swing: List[float]


class Signals:
    def __init__(self, worker: Worker) -> None:
        self.worker = worker
        self._forget()

    def _forget(self) -> None:
        self.said: Dict[str, Any] = {}     # the newest answer, {}: none
        self._who: Dict[str, dict] = {}    # the lines that the process was told of
        self._due = -1e9
        self._first: Optional[float] = None        # since when raw waves come without a pause
        self._last = -1e9
        self._asked, self._until = "", 0.0

    # --- on and off ---------------------------------------------------------------------
    def begin(self) -> None:
        self._forget()
        self.worker.begin()

    def end(self) -> None:
        self.worker.end()
        self._forget()

    # --- waves in -------------------------------------------------------------------------
    def hear(self, raw: protocol.Raw, lines: Lines, at: float) -> None:
        """A line of the board with raw waves."""
        rows = []
        for ago, number, how, rssi, agc, fft, _rate, iq in raw.rows:
            line = lines.with_number(number)
            if line is not None and line.key in self._who and how:
                rows.append(Row(raw.uptime_ms / 1000 - ago / 10_000, line.key, how, rssi, agc, fft,
                                iq))
        if at - self._last > SILENT_S:
            self._first = at
        self._last = at
        self.worker.feed(rows)

    @property
    def raw(self) -> bool:
        """Does the board send raw waves at all?"""
        return self._first is not None

    def _tell(self, lines: Lines) -> None:
        """Who is a line: everybody who stands somewhere. A phone that is carried changes its own
        waves all the time, so it is none."""
        who = {k: {"kind": x.kind, "point": x.point} for k, x in lines.all.items() if x.counts}
        news: Dict[str, Optional[Mapping[str, Any]]] = {
            k: v for k, v in who.items() if self._who.get(k) != v}
        news.update({k: None for k in self._who if k not in who})
        self._who = who
        if news:
            self.worker.who(news)

    # --- answers out ----------------------------------------------------------------------
    def turn(self, lines: Lines, at: float, listens: bool) -> None:
        """Four times a second. ``listens``: not paused, and nobody turns round with the box."""
        if at - self._last > SILENT_S:
            self._first = None
        if at >= self._due or at < self._due - 2 * WHO_S:
            self._due = at + WHO_S
            self._tell(lines)
        if self._asked and at > self._until:
            self._asked = ""
            self.worker.inside("")
        self.worker.turn()
        self.said = (self.worker.answer() or {}) if listens and self.raw else {}
        all_ = self.said.get("lines") or {}
        for key, line in lines.all.items():
            line.hears(_heard(all_.get(key)) if line.counts else None)

    @property
    def moving(self) -> bool:
        """Is it sure that something moves? False says nothing: it may only know too little."""
        return bool((self.said.get("movers") or {}).get("least"))

    @property
    def least(self) -> int:
        """So many people at least, by movement and breath together."""
        return self.said.get("least") or 0

    @property
    def why(self) -> str:
        """"move", "still", "move+still" or "": what ``least`` was counted from."""
        return self.said.get("why") or ""

    def breaths(self, lines: Mapping[str, Line]) -> List[Breath]:
        out = []
        for b in self.said.get("still") or ():
            keys = [k for k in b["lines"] if k in lines]
            if keys:
                out.append(Breath(keys, b["rate"], b["sure"], b["swing"]))
        return out[:KEYS]

    def turning(self, lines: Mapping[str, Line]) -> List[str]:
        """The lines near which something turns or swings steadily, like a fan."""
        return [k for k, x in (self.said.get("lines") or {}).items() if x["machine"] and k in lines]

    @property
    def speed(self) -> Optional[str]:
        """"slow", "walk" or "quick", by the line that shows the movement best. None: not known,
        because no line gets enough waves for it."""
        if not self.moving:
            return None
        known = [x for x in self.said["lines"].values() if x["speed"] and x["sure"] > .5]
        return max(known, key=lambda x: x["move"])["speed"] if known else None

    # --- what it wishes for ------------------------------------------------------------------
    @property
    def wants(self) -> Dict[str, float]:
        """Lines that should get more waves now, and how many a second."""
        return {w["line"]: w["rate"] for w in self.said.get("ask") or ()}

    def beams(self, lines: Lines) -> List[int]:
        """The board's numbers of the lines that it should not thin out."""
        keys = [k for k, rate in self.wants.items() if rate >= BEAM]
        numbers = [lines.all[k].number for k in keys if k in lines.all]
        return [n for n in numbers if n is not None][:protocol.BEAMS_MAX]

    # --- how far it is ---------------------------------------------------------------------------
    def state(self, at: float) -> dict:
        """"none" (the board sends no raw waves), "learns", "on", "waits" (its process has fallen
        and comes back) or "cannot"."""
        now = self.worker.state
        left = max(0, round(BREATH_S - (at - self._first))) if self._first is not None else None
        name = now if now in ("waits", "cannot") else "none" if left is None else \
            "learns" if left or not self.said else "on"
        return {"state": name, "breath_in": left if name == "learns" else None,
                "learned": round(100 * (self.said.get("learned") or 0))}

    # --- how it calculates, for a page that shows it ------------------------------------------------
    def look_inside(self, key: str, at: float) -> None:
        """Somebody looks at how it calculates on this line. To be said again every few seconds."""
        self._asked, self._until = key, at + INSIDE_S
        self.worker.inside(key)

    @property
    def inside(self) -> Optional[dict]:
        got = self.said.get("inside")
        return got if got and got.get("line") == self._asked else None

    def shown(self) -> Optional[Dict[str, list]]:
        """All lines in short: how much moves (0 to 99), how sure (0 to 100), speed, machine (0 or
        1), waves a second."""
        lines = self.said.get("lines")
        return None if lines is None else {
            k: [x["move"], round(100 * x["sure"]), x["speed"], int(x["machine"]), round(x["rate"])]
            for k, x in lines.items()}


def _heard(x: Optional[Mapping[str, Any]]) -> Optional[Heard]:
    """One line of an answer on the radar's scale. How much moves is the strength of the changed
    part of the wave; the board's score is just that, too."""
    if not x or not x["rate"]:
        return None
    knows = x["learned"] >= LEARNED and x["rate"] >= ENOUGH or x["machine"]
    if x["sure"] <= .5:
        return Heard(0.0, knows, x["machine"])
    much = 10 ** ((DB_FROM + DB_EACH * x["move"]) / 20) / SCALE
    return Heard(min(1.0, max(1.05 * EDGE, much)), knows, x["machine"])


__all__ = ["Breath", "Signals"]
