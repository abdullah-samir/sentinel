# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Invented air for the live picture: ``scan_result`` frames as the board would send them.

``simboard`` draws every look by chance. That is enough for most features, but it has no oven (its
tube follows the mains, so every row of ten passes counts nearly the same), no radio that is
broken and no other mode of the board. With ``at`` an oven follows the mains look by look: then
single sweeps meet its beat at moments that nobody planned, and ten of them scatter like chance::

    air = Air(seed=3)
    air.frame(download=11, music=True)      # one frame of ten passes
    play(lab, oven=True)                    # from now on the board of this lab answers so
    play(lab)                               # ... and now with an ordinary evening again

The numbers follow the six ordinary sweeps that were saved (Wi-Fi on channel 6 in about 3 % of
the looks, the three announcing places of Bluetooth in 2 %). Nobody has recorded a known sender
yet: music, oven and the rest are guesses, good enough to test logic.
"""
from __future__ import annotations

import random
from bisect import bisect
from functools import lru_cache
from math import comb
from typing import Any, Dict, List, Optional, Tuple

ANNOUNCING = (1, 2, 3, 4, 24, 25, 26, 27, 28, 78, 79, 80)
MAINS = .02                                # seconds of one period: 50 Hz
LOOK = .000594                             # ... for one channel with both radios
NAMES = {"r": "random bluetooth odd/even", "f": "full spectrum", "b": "ble advertising"}


@lru_cache(maxsize=None)
def _chances(share: float, passes: int) -> Tuple[float, ...]:
    """Up to which number of the dice 0, 1, 2 ... of the passes are hits."""
    total, out = 0.0, []
    for k in range(passes + 1):
        total += comb(passes, k) * share ** k * (1 - share) ** (passes - k)
        out.append(total)
    return tuple(out[:-1])


class Air:
    def __init__(self, seed: int = 7) -> None:
        self.random = random.Random(seed)

    def _hits(self, share: float, passes: int) -> int:
        return bisect(_chances(round(min(1.0, share), 4), passes), self.random.random())

    def frame(self, passes: int = 10, *, download: Optional[int] = None, music: bool = False,
              share: float = .6, oven: bool = False, steady: Optional[int] = None,
              full: Optional[float] = None, quiet: bool = False, one_dead: bool = False,
              stuck: bool = False, deaf: bool = False, narrow: bool = False, wide: bool = False,
              own_wifi: bool = True, at: Optional[float] = None,
              **damage: Any) -> Dict[str, Any]:
        """One sweep (begun at the second ``at``) of an ordinary evening, and with it: a big
        ``download`` on this Wi-Fi channel in this ``share`` of the looks, ``music`` over
        Bluetooth, an ``oven``, a ``steady`` sender at so many MHz, energy on the ``full`` band
        in this share of the looks. ``quiet``: not even the evening.
        The radios: ``one_dead`` does not answer, one is ``stuck`` at "yes", both are ``deaf``.
        The board's setting: ``narrow`` (three channels) or ``wide`` (100 channels). Anything
        else replaces a field of the finished frame."""
        busy = {ch: 0.0 if quiet else .02 if ch in ANNOUNCING else .001 for ch in range(1, 101)}
        for on, middle, reach, more in ((own_wifi and not quiet, 37, 9, .03),
                                         (download, 7 + 5 * (download or 0), 9, share),
                                         (steady, (steady or 2400) - 2400, 1, 1.0)):
            for ch in range(middle - reach, middle + reach + 1) if on else ():
                if ch in busy:
                    busy[ch] = min(1.0, busy[ch] + more)
        for ch in busy:
            busy[ch] += .0055 if music and 2 <= ch <= 80 else 0
            busy[ch] = max(busy[ch], full or 0)
        mode = "b" if narrow else "f" if wide else "r"
        channels: List[int] = [2, 26, 80] if narrow else list(range(1, 101 if wide else 81))
        modules = []
        for number in (1, 2):
            hits = {ch: self._hits(busy[ch], passes) for ch in channels}
            if oven:
                hits.update({ch: max(hits[ch], n) for i, ch in enumerate(channels)
                             if (n := self._beat(ch, passes) if at is None else
                                 self._burns(ch, passes, at + i * LOOK, len(channels) * LOOK))})
            if stuck and number == 2:
                hits = dict.fromkeys(channels, passes)
            dead = one_dead and number == 2
            found = [] if dead or deaf else [{"ch": ch, "freq": 2400 + ch, "hits": n}
                                             for ch, n in hits.items() if n]
            modules.append({"id": number, "name": f"radio {number}", "ok": not dead,
                            "status": "no answer" if dead else "ok",
                            "active_count": len(found), "hits": found})
        return {"t": "scan_result", "passes": passes, "channels_total": len(channels),
                "dwell_us": 220, "mode": mode, "mode_name": NAMES[mode], "modules": modules,
                **damage}

    def _beat(self, ch: int, passes: int) -> int:
        """An oven: strongest at 2455 MHz, in a bell from about 2440 to 2470, on for a bit less
        than half of every period of the mains. Ten passes meet ten moments of that beat, so
        the count is the same in every row but for its fraction."""
        exact = passes * max(0.0, .47 * (1 - ((ch - 55) / 18) ** 2))
        return int(exact) + (self.random.random() < exact - int(exact))


    def _burns(self, ch: int, passes: int, at: float, every: float) -> int:
        """The same oven, look by look: its tube is on in the middle of every period, the longer
        the nearer to its middle, and some looks miss it."""
        half = .5 * .47 * (1 - ((ch - 55) / 18) ** 2)
        return sum(abs((at + k * every) % MAINS / MAINS - .5) < half and self.random.random() < .97
                   for k in range(passes)) if half > 0 else 0


def play(lab, **scene: Any) -> Air:
    """From now on the board of this ``helpers.Lab`` answers every sweep with this air. The
    board is asked at any moment of the mains' beat."""
    air = Air(lab.air.random.randrange(10 ** 6))
    lab.board.channels = 100 if scene.get("wide") else 80

    def sweep(verb: str, passes: int) -> None:
        at = lab.board.now + air.random.random() * MAINS
        lab.board.say(**{**air.frame(passes, at=at, **scene), "t": f"{verb}_result"})
    lab.board._sweep = sweep
    return air


def damaged() -> List[Any]:
    """Frames that no row may be made of, and nothing may stumble over."""
    good = Air(1).frame()
    broken = [{**good, "passes": n} for n in (0, -3, "8", 1e30, True, None)]
    broken += [{**good, "modules": m} for m in (None, 7, [], ["x"], [1, 2], {"id": 1})]
    broken += [{}, {**good, "ok": False}, {**good, "dwell_us": 100},
               {**good, "channels_total": "80"}, {**good, "mode": None}]
    return broken


def absurd() -> Dict[str, Any]:
    """A frame whose numbers cannot be, but whose rest is sound: a row without them."""
    good = Air(1).frame(quiet=True)
    good["modules"][0]["hits"] = [
        {"ch": 6, "hits": 99_999}, {"ch": 7, "hits": -7}, {"ch": 8, "hits": 1e30},
        {"ch": 9, "hits": None}, {"ch": 10, "hits": 10 ** 9}, {"ch": -1, "hits": 3},
        {"ch": "6", "hits": 1}, {"ch": 82, "hits": 2}, 7]
    return good
