# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""All words of the live picture on 5 GHz, once: for the page, the panel, recordings and reports.
Those that both bands share stand in ``air_words``."""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Sequence, Tuple

from core import bands
from core.radio.air_five import WIDTHS, piece
from core.radio.air_words import HEADLINE_MAX

NB = "\u00a0"                              # no line break between a number and its sign

ABOUT = ("Each column is a channel. The higher it is, the more of the time somebody was sending "
         "there. It is as wide as what was sent: up to 160 MHz fill eight channels.")
AT_LEAST = "Always read \"at least\": what the adapter cannot read is not counted."
ONLY_WIFI = ("On 5 GHz the picture comes from Wi-Fi frames only. The two small radios of the board "
             "hear 2.4 GHz, so other senders do not show here.")
NOT_LOOKED = "It is not known yet whether an adapter for 5 GHz is there."
AWAY = "Meanwhile nobody keeps watch on 5 GHz: the adapter does this instead."
MORE = "More than that"
MORE_LONG = ("More was sent there than the adapter can read: devices confirmed frames that it did "
             "not hear.")
NOTHING = "Nothing was heard on any channel yet."
FIRST = "The first round over all channels takes about ten seconds."

ENDED = {                                  # why it is over, when nobody has pressed Stop
    "long": "Ended after 15 minutes, so that the adapter keeps watch on 5 GHz again.",
    "scan": "Ended: a scan began and needs the adapter.",
    "wanted": "Ended: somebody else needed the USB Wi-Fi adapter.",
    "deaf": "The USB Wi-Fi adapter hears nothing on 5 GHz. Unplug it and plug it in again, best "
            "into a black USB port.",
    "back": "The USB Wi-Fi adapter is still in use. Try again in a moment.",
    "stopped": "",
}
SCANNING = "A scan is running. Show 5 GHz after it."
CUT_SHORT = {
    "scan": "Ended early: a scan began.",
    "wanted": "Ended early: somebody else needed the USB Wi-Fi adapter.",
    "stopped": "Ended early: the picture was stopped.",
    "deaf": "Ended early: the USB Wi-Fi adapter could not listen any more.",
    "ended": "Ended early: the dashboard was stopped.",
    "broken": "Ended early: something went wrong in the live picture.",
}
NOTHING_HEARD = "Not saved: the adapter has heard nothing meanwhile."


def percent(share: float) -> str:
    """"at least" is said beside it, so nothing is rounded up."""
    whole = int(100 * share + 1e-6)
    return (f"{whole}" if whole else "under 1" if share > 0 else "0") + NB + "%"


def span(channels: Sequence[int]) -> str:
    """[36, 40, 44, 48] -> "channels 36 to 48"."""
    return f"channel {channels[0]}" if len(channels) == 1 \
        else f"channels {channels[0]} to {channels[-1]}"


def pieces(columns: Sequence[Any]) -> List[Tuple[List[int], float]]:
    """Neighbours that carry the same wide frames are one place: (its channels, how busy the
    busiest of them is), the busiest first. ``columns``: of ``air_five``."""
    groups: Dict[int, List[Any]] = {}
    for c in columns:
        wide = max((w for w, s in zip(WIDTHS, c.shares) if s >= .01), default=20)
        groups.setdefault(piece(c.channel, wide), []).append(c)
    out = [([c.channel for c in g], max(c.busy for c in g)) for g in groups.values()]
    return sorted(out, key=lambda x: (-x[1], x[0]))


def headline(columns: Sequence[Any]) -> str:
    """The one line for the panel and the top of the page."""
    first = pieces(columns)[:1]
    if not first:
        return "Listening"
    channels, busy = first[0]
    if busy < .01:
        return "Almost nothing heard"
    where = str(channels[0]) if len(channels) == 1 else f"{channels[0]} to {channels[-1]}"
    return f"Busiest: {where}, {percent(busy)}"[:HEADLINE_MAX]


def said(columns: Sequence[Any], own: Sequence[int]) -> str:
    """Two sentences about the last half minute: where the most is, and the own channel."""
    there = pieces(columns)
    if not there or all(busy < .01 for _, busy in there):
        return NOTHING if not there else "Hardly anything was sent on 5 GHz in the last half minute."
    channels, busy = there[0]
    out = f"Most was sent on {span(channels)}: at least {percent(busy)} of the time."
    if set(own) & set(channels):
        return f"{out} Your Wi-Fi is there."
    mine = next((c for c in columns if c.channel in own), None)
    return out if mine is None else \
        f"{out} On your channel {mine.channel} it was at least {percent(mine.busy)}."


def network(row: Mapping[str, Any]) -> str:
    """Whose access points a channel has: "Lab-WiFi and 2 others"."""
    own, others = list(row.get("own") or ()), int(row.get("others") or 0)
    if own and others:
        return f"{', '.join(own)} and {others} other{'' if others == 1 else 's'}"
    if own:
        return ", ".join(own)
    return f"{others} other network{'' if others == 1 else 's'}" if others else ""


def no_channel(channel: Any) -> str:
    return f"The adapter cannot listen on {bands.words(channel)}."


__all__ = ["ABOUT", "AT_LEAST", "AWAY", "CUT_SHORT", "ENDED", "FIRST", "MORE", "MORE_LONG",
           "NOTHING", "NOTHING_HEARD", "NOT_LOOKED", "ONLY_WIFI", "SCANNING", "headline",
           "network", "percent", "pieces", "said", "span"]
