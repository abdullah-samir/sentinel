# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The channels of both Wi-Fi bands, in one place.

2.4 GHz has the channels 1 to 14, 5 GHz the channels 32 to 177. The numbers do not overlap, so a
channel number alone says which band is meant, and old records stay readable. 6 GHz counts from 1
again: nobody here listens there, so such a frequency has a band but no channel number, and is
never mixed up with the others.

``None`` as a channel means "not known", nothing else. It never means "5 GHz".

The board (ESP32-S3) can only do 2.4 GHz. What it says is checked by ``core.radio.protocol`` and
``core.esp_link``, which stay as narrow as they are. Everything else asks here.
"""
from __future__ import annotations

from typing import Any, Collection, Dict, List, NamedTuple, Optional, Sequence, Tuple

BANDS = ("2.4", "5")

_TWO: Dict[int, int] = {**{c: 2407 + 5 * c for c in range(1, 14)}, 14: 2484}
_FIVE: Dict[int, int] = {c: 5000 + 5 * c for c in (*range(32, 69, 4), *range(96, 145, 4),
                                                   *range(149, 178, 4))}
_MHZ: Dict[int, int] = {**_TWO, **_FIVE}
_NUMBER: Dict[int, int] = {f: c for c, f in _MHZ.items()}

# Shared with weather and flight radar: a router has to leave them at once when it hears one.
# Here they are only ever listened to: no hotspot, no active search.
RADAR = frozenset(c for c in _FIVE if 52 <= c <= 144)

BEACON_S = 0.1024                          # an access point says "I am here" this often
SHORTEST = 0.12                            # a visit has to last longer than one of these pauses
VISIT = 0.25                               # and usually lasts for two


def valid(channel: Any) -> bool:
    """Is this the number of a 20 MHz channel on 2.4 or 5 GHz?"""
    return type(channel) is int and channel in _MHZ


def mhz(channel: Any) -> Optional[int]:
    """The middle of a 20 MHz channel."""
    return _MHZ[channel] if valid(channel) else None


def _whole(frequency: Any) -> Optional[int]:
    try:
        return round(float(frequency))
    except (TypeError, ValueError, OverflowError):
        return None


def channel(frequency: Any) -> Optional[int]:
    """The channel in the middle of which this frequency (MHz) lies. ``None`` for 6 GHz and for
    everything between the channels."""
    return _NUMBER.get(_whole(frequency))


def band(number: Any = None, *, frequency: Any = None) -> Optional[str]:
    """"2.4" or "5" for a channel; for a frequency (MHz) also "6". ``None``: neither."""
    if number is not None:
        return ("2.4" if number in _TWO else "5") if valid(number) else None
    f = _whole(frequency)
    if f is None:
        return None
    if 2400 <= f <= 2500:
        return "2.4"
    if 5150 <= f <= 5900:
        return "5"
    return "6" if 5925 < f <= 7125 else None


def on(which: str) -> Tuple[int, ...]:
    """All channels of a band."""
    return tuple({"2.4": _TWO, "5": _FIVE}.get(which, ()))


def split(channels: Collection[Any]) -> Dict[str, List[int]]:
    """Channels by band, in order. Both bands are always there; what is no channel is left out."""
    return {b: sorted(c for c in set(channels) if band(c) == b) for b in BANDS}


def radar(number: Any) -> bool:
    return valid(number) and number in RADAR


def block(number: Any, width: int) -> Optional[int]:
    """The middle (MHz) of the 40 or 80 MHz wide piece of 5 GHz that this channel belongs to.
    ``None`` on 2.4 GHz, where the pieces are not fixed, and for channels without such a piece."""
    size = {40: 2, 80: 4}.get(width)
    if size is None or number not in _FIVE:
        return None
    for first, last in ((36, 64), (100, 144), (149, 177)):
        if first <= number <= last:
            begin = first + (number - first) // 4 // size * size * 4
            end = begin + 4 * (size - 1)
            return (_FIVE[begin] + _FIVE[end]) // 2 if end <= last else None
    return None


def words(number: Any) -> str:
    """"channel 36 (5 GHz)" for a sentence."""
    return f"channel {number} ({band(number)} GHz)" if valid(number) else "an unknown channel"


def short(number: Any = None, *, frequency: Any = None) -> str:
    """"36 (5 GHz)" for a table or the small screen, also for 6 GHz; "" when it is neither."""
    if number is None:
        which, f = band(frequency=frequency), _whole(frequency)
        if which == "6":
            return f"{round((f - 5950) / 5)} (6 GHz)"
        number = channel(f)
    return f"{number} ({band(number)} GHz)" if valid(number) else ""


class Visit(NamedTuple):
    channel: int
    seconds: float


def plan(channels: Sequence[int], own: Collection[int] = (), seconds: float = 30.0) -> List[Visit]:
    """How one ear that can only be in one place divides ``seconds`` among channels.

    The own channels come first and get half of the time, because the owner's devices are there.
    Every other channel gets one visit of the same length, never shorter than two beacons. When the
    time is too short for that, channels at the end are left out: whoever asks sees from the answer
    which ones were visited, and must not call the others silent."""
    wanted = list(dict.fromkeys(c for c in channels if valid(c)))
    first = [c for c in wanted if c in own]
    rest = [c for c in wanted if c not in own]
    if not wanted or not seconds >= SHORTEST:
        return []
    if not first or not rest:
        fit = max(1, min(len(wanted), int(seconds / VISIT)))
        return [Visit(c, seconds / fit) for c in wanted[:fit]]
    fit = min(len(rest), int(seconds / 2 / VISIT))
    if not fit:                                        # hardly any time: only where it matters
        return plan(first, (), seconds)
    share = seconds / 2
    return ([Visit(c, share / len(first)) for c in first]
            + [Visit(c, share / fit) for c in rest[:fit]])


__all__ = ["BANDS", "BEACON_S", "RADAR", "SHORTEST", "VISIT", "Visit", "band", "block", "channel",
           "mhz", "on", "plan", "radar", "short", "split", "valid", "words"]
