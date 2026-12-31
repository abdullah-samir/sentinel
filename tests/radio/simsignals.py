# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Stand-ins for the process of the signal chain, on the simulated clock of a Lab::

    lab.signals.says = invented                # what a chain that misses nothing would say ...
    lab.signals.says = {"lines": ..., ...}     # ... or just this; None: it says nothing
    real(lab, place)                           # the real arithmetic, on waves made by physics

``invented`` knows the people of ``simplace.py`` and tells the truth, so it shows only what the radar
and its page make of an answer. ``real`` is the chain itself with the rooms of ``simwaves.py``."""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

from core.radio.motion_past import LETTERS
from core.radio.signals.pipe import Row, parted

FULL_S = 40.0                              # so long until invented lines know their noise


class SimWorker:
    """The same calls as ``core.radio.signals.worker.Worker``."""

    def __init__(self, lab) -> None:
        self.lab, self.says = lab, None
        self.state, self.lost = "off", 0
        self.rows: List[Row] = []
        self.pings: List[tuple] = []
        self.told: Dict[str, dict] = {}
        self.asked, self.begun, self.since = "", 0, 0.0
        self.out: set = set()              # lines that nobody watches
        self.wanted: set = set()           # what else it shall say
        self.chain: Any = None             # the real one, see ``real``
        self._said: Optional[dict] = None
        self._due = 0.0
        self._newest = self._came = 0.0    # as in signals/__main__.py
        self.place: Optional[dict] = None  # where it keeps what it learns
        self.places: List[Optional[dict]] = []             # ... each time that this was told

    def begin(self) -> None:
        self.state, self.begun, self.since = "on", self.begun + 1, self.lab.steady
        self.told, self.rows, self._said, self.out = {}, [], None, set()

    def end(self) -> None:
        self.state, self.asked, self._said = "off", "", None

    def keep(self, place) -> None:
        self.place = place
        self.places.append(place)

    def turn(self) -> None:
        if self.state != "on" or self.lab.steady < self._due:
            return
        self._due = self.lab.steady + .5
        if self.chain is None:
            self._said = self.says(self.lab) if callable(self.says) else self.says
        else:
            if self.rows:
                self._newest, self._came = max(r.t for r in self.rows), self.lab.steady
            if self._came:
                self.chain.asked, self.chain.aside = self.asked, frozenset(self.out)
                self.chain.more = frozenset(self.wanted)
                now = self._newest + self.lab.steady - self._came
                self._said = self.chain.look(sorted(self.rows, key=lambda r: r.t), now)
                self.rows = []
        if self.chain is None:
            self.rows = self.rows[-500:]

    def feed(self, rows) -> None:
        self.rows += rows

    def who(self, news) -> None:
        for key, what in news.items():
            self.told.pop(key, None) if what is None else self.told.__setitem__(key, what)
        if self.chain is not None:
            self.chain.who(news)

    def aside(self, keys) -> None:
        self.out = set(keys)

    def more(self, what) -> None:
        self.wanted = set(what)

    def answered(self, pings, lag: Optional[float], to: float,
                 ears: Optional[float] = None) -> None:
        self.pings += pings
        if self.chain is not None:
            self.chain.pings({"asked": [list(p) for p in pings], "lag": lag, "to": to,
                              **({} if ears is None else {"ears": ears})})

    def inside(self, line: str) -> None:
        self.asked = line

    def answer(self) -> Optional[dict]:
        return self._said if self.state == "on" else None


def line(move: int = 0, sure: float = 0.0, **more) -> dict:
    """One line of an answer: calm, well known, enough waves."""
    return {"move": move, "sure": sure, "speed": None, "machine": False, "learned": 1.0, "good": .8,
            "rate": 28.0, "heard": 0, **more}


def looks(key: str) -> str:
    """An invented picture of a device's 52 carriers, always the same one for the same line."""
    a, b, c = (int.from_bytes(key.encode(), "big") // n % 97 / 97 for n in (1, 97, 9409))
    return "".join(LETTERS[round(30 + 14 * math.sin(6.28 * (a + (1 + 2 * b) * i / 51))
                                 + 14 * math.sin(6.28 * (c + (3 + 2 * a) * i / 51)))]
                   for i in range(52))


def answer(lines: Dict[str, dict], still=(), least: Optional[int] = None, ask=()) -> dict:
    """A whole answer. ``still``: (rate, line) of everybody who breathes."""
    moves = [k for k, x in lines.items() if x["sure"] > .5 and not x["machine"]]
    count = int(bool(moves)) or len(still)
    swing = [round(math.sin(i / 2.5), 2) for i in range(80)]
    return {"at": 1.0, "lines": lines, "learned": 1.0,
            "still": [{"rate": rate, "sure": .97, "lines": [key], "swing": swing}
                      for rate, key in still],
            "prints": {k: looks(k) for k in lines},
            "movers": {"least": int(bool(moves)), "sure": .99 if moves else 0.0,
                       "groups": [moves] if moves else [],
                       "evidence": 40.0 if moves else 0.0},
            "least": count if least is None else least,
            "why": "move+still" if moves and least == 2 else "move" if moves else
            "still" if still else "", "ask": [{"line": k, "rate": r} for k, r in ask]}


def invented(lab) -> Optional[dict]:
    """The truth about the people of ``lab.air.place``: who rests keeps still and breathes. A device
    in ``place.fans`` (addresses) has a fan beside it, and an extra ear stands at ``place.ears``
    (letter -> metres from the box), or 3 m to its right."""
    run, place = lab.engine.parts["motion"].run, lab.air.place
    if run is None:
        return None
    known, lines, near = min(1.0, (lab.steady - lab.signals.since) / FULL_S), {}, {}
    for name in (k for k in lab.signals.told if k not in lab.signals.out):
        ear, key = parted(name)
        ex, ey = getattr(place, "ears", {}).get(ear, (3.0, 0.0)) if ear else (0.0, 0.0)
        x = run.lines.all.get(key)
        mac = next((r for r in lab.air.radios if r.lower() == (x.ident if x else "").lower()), "")
        mac = mac or next((d.mac for d in lab.known.devices if x and d.key == x.ident), "")
        if not mac:
            continue
        d, moved = place.spot(mac), 0.0
        far = max(.3, math.dist((ex, ey), d))
        for i, p in enumerate(place.people):
            here = math.dist((ex, ey), (p.x, p.y))
            longer = here + math.dist((p.x, p.y), d) - far
            if p.moving:
                moved = math.hypot(moved, 85 * math.exp(-longer / .45) + 14 * math.exp(
                    -min(here, math.dist((p.x, p.y), d)) / 2.5))
            elif longer < near.get(i, (9e9, ""))[0]:
                near[i] = longer, name
        fan = mac in getattr(place, "fans", ())
        sure = moved > 12 and not fan
        db = 20 * math.log10(max(moved, .1) / 1000)
        lines[name] = line(max(0, min(99, round(99 * (db + 60) / 50))) if sure else 0,
                          .99 if sure else .01, speed="walk" if moved > 40 and sure else None,
                          machine=fan, learned=round(known, 2),
                          heard=int(28 * (lab.steady - lab.signals.since)))
    long = lab.steady - lab.signals.since > 64
    still = [(15.0 + 2 * i, key) for i, (_, key) in near.items()] if long else []
    seen = any(x["sure"] > .5 for x in lines.values()) and any(p.moving for p in place.people)
    return answer(lines, still, 1 + len(still) if seen else None,
                  [(k, 90) for k, x in lines.items() if x["speed"]][:2])


def real(lab, place) -> None:
    """From now on the board of ``lab`` measures the waves of ``place`` (``simwaves.Place``, its
    devices by address), and the real chain makes the answers."""
    import numpy as np

    from core.radio.signals.mind import Chain
    random = np.random.default_rng(3)
    lab.signals.chain = Chain()

    def waves(mac: str, t: List[float]) -> List[tuple]:
        if mac not in place.devices:
            return []
        device, at = place.devices[mac], np.array(t)
        iq, dbm, agc, fft = place.chip.measure(place.wave(device, at), device.sent, random)
        return [(raw, int(a), int(b), int(c)) for raw, a, b, c in zip(iq, dbm, agc, fft)]
    lab.board.physics = waves


__all__ = ["SimWorker", "answer", "invented", "line", "real"]
