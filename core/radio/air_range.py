# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One Wi-Fi channel or a range of the 2.4 GHz band, and how busy exactly that is.

The board always listens to the whole band, so nothing changes there: a choice only says which
places of a row count. A place is n = 2400 + n MHz, 0 to 83, as in the rows of the live picture
(``air_watch.text``): one letter for each MHz, 0 to K for 0 to 20 of 20 looks, ``-`` where nobody
listened.

The 17 places of a Wi-Fi channel are looked at one after the other. So one pass of both radios
sees 34 moments, and hits / looks over all of them is an honest number for the channel.

The page does the same in JavaScript, and a test holds the two against each other.
"""
from __future__ import annotations

import math
import re
from statistics import fmean, stdev
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

PLACES = 84                                # 2400 to 2483 MHz
WIFI = range(1, 14)
HALF = 8                                   # MHz from the middle of a Wi-Fi channel to its edge
FEWEST = 6                                 # parts that a comparison needs
IN_500, IN_2000 = (2.9, 6.0, 18.0), (3.3, 11.0, 35.0)      # see beyond_chance
APART = (1, 6, 11)                         # the three that do not overlap: one of them to choose
# Bluetooth LE devices call at 2402, 2426 and 2480 MHz, each time 2 MHz wide.
BLE = tuple(n + d for n in (2, 26, 80) for d in (-1, 0, 1))
CHOICES: Tuple[Tuple[str, str], ...] = (
    ("all", "Whole band"), ("own", "Your Wi-Fi channel"),
    *((f"wifi-{ch}", f"Channel {ch}") for ch in WIFI),
    ("ble", "Bluetooth's announcing places"))

_VALUE = {letter: i / 20 for i, letter in enumerate("0123456789ABCDEFGHIJK")}
_WIFI = re.compile(r"wifi-([1-9]|1[0-3])")
_MHZ = re.compile(r"(24[0-9]{2})-(24[0-9]{2})")


def wifi_spots(channel: int) -> range:
    """The 17 places that a Wi-Fi channel of 20 MHz fills."""
    middle = 7 + 5 * channel
    return range(middle - HALF, middle + HALF + 1)


def spots(choice: str, own_channel: Optional[int] = None) -> Tuple[int, ...]:
    """The places of a choice: ``all``, ``own``, ``wifi-1`` to ``wifi-13``, ``ble`` or a range as
    ``2412-2437`` (MHz, both ends count). () for anything else, and for ``own`` while the own
    channel is not known."""
    if choice == "own" and own_channel in WIFI:
        choice = f"wifi-{own_channel}"
    if choice == "all":
        return tuple(range(PLACES))
    if choice == "ble":
        return BLE
    if not isinstance(choice, str):
        return ()
    if found := _WIFI.fullmatch(choice):
        return tuple(wifi_spots(int(found[1])))
    if found := _MHZ.fullmatch(choice):
        low, high = int(found[1]) - 2400, int(found[2]) - 2400
        return tuple(range(low, high + 1)) if low <= high < PLACES else ()
    return ()


def busy(row: str, places: Sequence[int]) -> Optional[float]:
    """The share of the looks at these places that met something strong, 0 to 1. None when nobody
    listened to any of them in this row."""
    found = [_VALUE[row[n]] for n in places if n < len(row) and row[n] in _VALUE]
    return sum(found) / len(found) if found else None


# --------------------------------------------------------------------------- which is calmer
class Calmest(NamedTuple):
    channel: Optional[int]                 # the calmest of 1, 6 and 11; None: no clear one
    busier: Tuple[int, ...]                # those that are clearly busier than the calmest ones
    mean: Dict[int, float]                 # how busy each was


def differs(a: Sequence[Optional[float]], b: Sequence[Optional[float]],
            least: float = .015) -> bool:
    """Is ``b`` clearly busier than ``a``? Both are parts of some seconds, one after the other,
    and those of the same time stand side by side.

    Clear means: by ``least`` at least, half as much again, and far more than the difference
    wobbles from part to part (Student's t; chance does that once in about 500 cases)."""
    pairs = [(x, y) for x, y in zip(a, b) if x is not None and y is not None]
    if len(pairs) < FEWEST:
        return False
    low, high = fmean(x for x, _ in pairs), fmean(y for _, y in pairs)
    if high - low < least or high < 1.5 * low:
        return False
    return beyond_chance(high - low, stdev(y - x for x, y in pairs) / math.sqrt(len(pairs)),
                         len(pairs) - 1, IN_500)


def beyond_chance(difference: float, error: float, free: float,
                  limit: Tuple[float, float, float]) -> bool:
    """Is it so much larger than its own error that chance does it once in 500 (:data:`IN_500`) or
    2,000 cases at most? ``free``: degrees of freedom. The limits are those of Student's t."""
    a, b, c = limit
    return abs(difference) > error * (a + b / free + c / free ** 2)


def calmest(parts: Dict[int, Sequence[Optional[float]]]) -> Calmest:
    """``parts``: how busy the channels 1, 6 and 11 were in the parts of a recording, or of the
    last minute."""
    mean = {ch: fmean(known) for ch in APART
            if (known := [v for v in parts.get(ch, ()) if v is not None])}
    order: List[int] = sorted(mean, key=mean.get)
    if len(order) < len(APART):
        return Calmest(None, (), mean)
    first, *others = order
    busier = tuple(sorted(ch for ch in others if differs(parts[first], parts[ch])))
    return Calmest(first if len(busier) == len(others) else None, busier, mean)
