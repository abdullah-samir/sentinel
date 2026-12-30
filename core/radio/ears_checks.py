# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The checks of Ear check: the one that runs, what came of it, and the last five.

A check borrows the free USB adapter for a minute and has the addition of the board switched on
for that time. Whatever happens (somebody stops it, a scan begins, the adapter fails, this
feature itself fails), both are given back, and a check that was cut short leaves no numbers.
``ears_check.py`` does the counting.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core import bands
from core.radio import hearing, protocol
from core.radio.adapter import NoAdapter
from core.radio.beacons import Tally
from core.radio.ears_check import AHEAD, SECONDS, Check
from core.radio.files import number
from core.radio.known import Point
from core.radio.link import Reading
from core.radio.parts import Answer

KEEP = 5
FRESH_S = 3600.0                           # so long a check speaks about here and now
REFUSED_S = 600.0                          # so long it is said why no adapter was free
SWEEP_PASSES, SWEEP_WITHIN = 8, 20.0       # one sweep of the small radios belongs to a check
SURE = 100                                 # calls that were due before a number is shown
NOT_FREE = "The USB adapter is not free now. Try again in a moment."
TWO_SENDERS = "These calls cannot all come from one router: two senders may use its address. " \
              "See Wi-Fi alarms."
ELSEWHERE_DB = 10                          # the link's strength moved so far: another place
NO_CHECK = {"running": False, "at": 0, "clock": "", "by": "", "rows": [], "best": "", "cut": "",
            "words": ""}


class Checks:
    def __init__(self, box, key: str, router_talks: Callable[[str], bool],
                 kept: Callable[[], None], link: Callable[[], Optional[Reading]]) -> None:
        """``router_talks``: does the Pi's own connection prove that this access point sends?
        ``kept``: there is a new check to store. ``link``: the Pi's connection as last read."""
        self._box, self._key = box, key
        self._router_talks, self._kept, self._link = router_talks, kept, link
        self.now: Optional[Check] = None
        self.compare: dict = NO_CHECK      # the last one, or that one runs
        self.last: List[dict] = []         # the complete ones, the newest first
        self._made: Optional[float] = None         # steady: when the newest was, if since the start
        self._place: Optional[Reading] = None      # ... and the connection at that moment
        self._refused: Tuple[float, str] = (-REFUSED_S, "")
        self._sweep_by = 0.0
        self._quick: Tuple[int, List[dict]] = (-1, [])

    @property
    def running(self) -> bool:
        return self.now is not None and not self.now.stop

    # --- beginning and ending ---------------------------------------------------
    def begin(self, target: Point, board: bool, by: str) -> Answer:
        """``board``: the big antenna counts along."""
        mono = self._box.mono()
        if self.now:
            left = self.now.left(mono)
            return Answer(False, NOT_FREE) if self.now.stop else Answer(
                True, f"Already running, {left} s left." if left else
                "Already running, almost done.")
        check = Check(target.bssid, target.channel, protocol.text(by, 40), board)
        self._box.need_addition(self._key, True)
        if not self._box.adapter(self._key, lambda iface: check.listen(iface, self._box),
                                 self._done, channel=target.channel):
            self._box.need_addition(self._key, False)
            return Answer(False, NOT_FREE)
        self.now, self._sweep_by, self._quick = check, mono + SWEEP_WITHIN, (-1, [])
        self.compare = {**NO_CHECK, "running": True, "at": round(self._box.now(), 1),
                        "by": check.by}
        return Answer(True, "Started. It takes about a minute.")

    def stop(self) -> Answer:
        if not self.running:
            return Answer(True, "No check is running.")
        check = self.now
        check.stop = True
        words = _cut(self._box.mono() - check.begun if check.begun is not None else 0)
        self._ended(check, cut=words)
        return Answer(True, words)

    def drop(self) -> None:
        """The feature has failed, or the engine ends."""
        if self.now:
            self.now.stop = True
        self._box.need_addition(self._key, False)

    def _done(self, _result: Any, error: Optional[Exception]) -> None:
        """The adapter is back where it belongs, whatever became of the check."""
        check, self.now = self.now, None
        self._box.need_addition(self._key, False)
        if check is None:
            return
        took = check.ended - check.begun if check.ended is not None else 0
        if check.stop:
            if self.compare["running"]:            # else the one who stopped it was told already
                self._ended(check, cut=_cut(took))
        elif isinstance(error, NoAdapter):
            self._refused = self._box.mono(), str(error)
            self._ended(check, cut=str(error))
        elif error is not None:
            why = protocol.text(str(error), 120).rstrip(".")
            self._ended(check, cut=f"The USB adapter could not listen: {why}.")
        elif took < SECONDS:
            self._ended(check, cut=_cut(took, "a scan has begun" if self._box.scanning() else
                                        "somebody else needs the USB adapter"))
        else:
            self._keep(check)

    def _ended(self, check: Check, **result: Any) -> None:
        now = self._box.now()
        self.compare = {**NO_CHECK, "at": round(now, 1), "clock": hearing.clock(now),
                        "by": check.by, **result}

    def _keep(self, check: Check) -> None:
        rows, best = check.rows(self._box.mono()), check.best()
        router_on = self._router_talks(check.bssid)
        self._ended(check, rows=rows, best=best, words=verdict(
            rows, best, check.deaf_adapter, router_on))
        self._refused = -REFUSED_S, ""
        # no call at all says something about the ears only when the router was certainly on
        if router_on or any(r["share"] for r in rows):
            self._made, self._place = self._box.mono(), self._link()
            self.last = [{"at": self.compare["at"], "rows": rows, "best": best,
                          "channel": check.channel,
                          "seconds": round(check.ended - check.begun)}, *self.last][:KEEP]
            self._kept()

    # --- while it runs ------------------------------------------------------------
    def feed(self, mono: float, tallies: Dict[str, Tally], full: bool) -> None:
        """A line of the board: what the big antenna has heard since the one before. On another
        channel than the router's it cannot hear it, and that says nothing about the ear."""
        if self.now and self._box.board.channel == self.now.channel:
            self.now.lines.append((mono, tallies))
            self.now.full = self.now.full or full

    def tick(self, mono: float) -> None:
        """One sweep belongs to a check. When the small radios are not free, ask again. The
        result comes to every part as a line of the board."""
        if self._sweep_by and (not self.running or mono > self._sweep_by or self._box.sweep(
                SWEEP_PASSES, lambda frame, why: None, self._key)):
            self._sweep_by = 0.0

    def pulse(self) -> Optional[dict]:
        if not self.running:
            return None
        mono = self._box.mono()
        left = self.now.left(mono)
        if left != self._quick[0]:                 # the rows are worked out once a second
            rows = [(r, hearing.of_100(r["share"]) if r["wanted"] >= SURE else None)
                    for r in self.now.rows(mono)]
            self._quick = left, [{**r, "of100": n, "level": "none" if n is None else
                                  hearing.level(r["share"])} for r, n in rows]
        return {"left": left, "rows": self._quick[1]}

    # --- the last ones --------------------------------------------------------------
    def adapter(self) -> Tuple[Optional[dict], bool]:
        """The adapter's row in the newest check, and whether it still speaks about here and
        now."""
        check = self.last[0] if self.last else {"rows": []}
        row = next((r for r in check["rows"] if r["key"] == "adapter"), None)
        if row is None or row["share"] is None:
            return None, False
        # after a restart nobody knows where the box has been since
        here = self._made is not None and self._box.mono() - self._made <= FRESH_S \
            and not self._box.carried() and not self._moved()
        return {**row, **{k: check[k] for k in ("at", "channel", "seconds")}}, here

    def _moved(self) -> bool:
        """Does the Pi's connection say that the box is not where it was checked? Without one at
        that time it cannot tell."""
        then, now = self._place, self._link()
        return bool(then and then.connected and now) and (
            not now.connected or now.bssid != then.bssid
            or abs((now.signal or 0) - (then.signal or 0)) >= ELSEWHERE_DB)

    @property
    def refused(self) -> str:
        """Why there was no free adapter a moment ago."""
        return self._refused[1] if self._box.mono() - self._refused[0] < REFUSED_S else ""

    def load(self, kept: Any) -> None:
        """What :attr:`last` was before the last restart. ``ValueError``, ``TypeError`` or
        ``KeyError`` when it is damaged."""
        if not isinstance(kept, list) or len(kept) > KEEP:
            raise ValueError("not the last checks")
        self.last = [_whole(check) for check in kept]


def _whole(check: dict) -> dict:
    rows = []
    for r in check["rows"]:
        counted = {k: protocol.whole(r[k]) for k in ("heard", "wanted")}
        if r["key"] not in ("board", "adapter") or None in counted.values() \
                or (r["share"] is not None and hearing.of_100(r["share"]) is None):
            raise ValueError("not the row of an ear")
        rows.append({"key": r["key"], **counted, "share": r["share"],
                     "signal": protocol.strength(r["signal"]),
                     "networks": protocol.whole(r["networks"])})
    at, seconds = number(check["at"]), protocol.whole(check["seconds"])
    if at is None or not 0 <= at < 4e9 or seconds is None or len(rows) not in (1, 2) \
            or check["best"] not in ("", "board", "adapter"):
        raise ValueError("not a check")
    return {"at": at, "rows": rows, "best": check["best"],
            "channel": check["channel"] if bands.valid(check["channel"]) else None,
            "seconds": seconds}


def _cut(took: float, why: str = "") -> str:
    """``why``: "a scan has begun"; without one somebody has stopped it."""
    after = f"Stopped after {round(took)} s" if took >= 1 else "Stopped"
    return f"{after}: {why}." if why else f"{after}. Nothing was kept."


def verdict(rows: Sequence[dict], best: str, deaf_adapter: bool, router_on: bool) -> str:
    """One sentence about a complete check. ``deaf_adapter``: it has heard nobody at all."""
    shares = [r["share"] for r in rows]
    heard = any(r["heard"] for r in rows)
    if deaf_adapter and (router_on or heard):
        return "The USB adapter heard nothing at all, not even neighbours. Unplug it and plug it " \
               "in again."
    if not heard:
        return "No ear hears your router, but it is on. Put the box nearer to it." if router_on \
            else "No ear hears your router. Is it on?"
    if None in shares:
        return TWO_SENDERS if any(r["heard"] > r["wanted"] > 0 for r in rows) else ""
    if len(rows) < 2:
        return ""
    if best:
        return f"The {'big antenna' if best == 'board' else 'USB adapter'} hears your router " \
               "better here."
    if abs(shares[0] - shares[1]) >= AHEAD:
        return "One ear was ahead, but not clearly enough. Check again."
    if hearing.of_100(max(shares)) < hearing.HALF:
        return "Both hear the router equally badly here. Put the box nearer and check again."
    return "Both hear the router equally well here. Check again farther from it."
