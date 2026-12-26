# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what it says. Plain words, and never more than was measured: a cloud is where
the waves change, not a person, and who sits still is not noticed."""
from __future__ import annotations

from typing import Dict, Mapping, Sequence, Tuple

from core.radio.motion_cloud import Cloud
from core.radio.motion_lines import ROUTER, Line
from core.radio.motion_map import Spot, angle_of, apart

STARTED = "Switched on."
ALREADY = "It is on already."
SCAN = "It begins when the scan has ended."
NOT_NOW = "That device is not there now."
# Why it is off: headline, why. "{to}" is "your router" or "your access point".
ENDED = {
    "off": ("Switched off", "It is off until you switch it on."),
    "restarted": ("Switched off", "The sensor board restarted, so the radar is off."),
    "overload": ("Switched off", "The sensor board could not keep up. Try it again later."),
    "broken": ("Switched off", "Something went wrong, so the radar is off."),
}
# What is shown while it runs: state, headline, why, level.
RUNNING = {
    "begins": ("waiting", "Listening", "The first answer comes in a few seconds.", "none"),
    "still": ("ok", "Quiet now", "", "none"),
    "moving": ("ok", "Movement now", "", "note"),
    "unsure": ("waiting", "Cannot tell now",
               "Too little was heard, or it is not clear yet. It goes on by itself.", "none"),
    "paused": ("waiting", "Paused", "The radar goes on by itself.", "none"),
}
PAUSED = {
    "scan": ("Paused by a scan", "The radar goes on by itself when the scan has ended."),
    "board": ("The board is silent", "The radar goes on by itself when the sensor board speaks "
              "again."),
    "carried": ("The box is carried", "Find it or Reach test is running. The radar goes on by itself "
                "afterwards."),
}
# The one thing that would give more.
HINTS = {
    "none": "The box is not on a Wi-Fi, so it only listens. Connect it to one on channel {on}: "
            "then it can ask the devices there and hears much more.",
    "cable": "The box is connected by cable, so it only listens. On a Wi-Fi on channel {on} it can "
             "ask the devices there and hears much more.",
    "five": "The Wi-Fi of the box is on 5 GHz, which the sensor board cannot hear. On 2.4 GHz your "
            "devices help, too.",
    "channel": "The Wi-Fi of the box is on channel {own}, the sensor board on {on}. Set the router "
               "to channel {on}, and your devices help, too.",
    "scope": "Your router is outside the lab scope, so the box only listens. Add this network to the "
             "scope, and your devices help, too.",
    "pings": "The box cannot ask all devices by itself, so only the router is asked.",
    "old": "The radio addition on the board measures only the router. With the newer one all "
           "devices help.",
    "alone": "Only the router is heard. Every other device on this Wi-Fi that is switched on helps.",
    "round": "Press \"Look round\" once and turn with the box: then the radar knows the directions.",
}
_SIDES = ("in front of the box", "in front, to the right", "to the right", "behind, to the right",
          "behind the box", "behind, to the left", "to the left", "in front, to the left")


def side(angle: float) -> str:
    return _SIDES[round(angle / 45) % 8]


def _named(x: Line) -> str:
    """"lamp (Kitchen)"."""
    name = "the router" if x.key == ROUTER else x.name
    return f"{name} ({x.room})" if x.room else name


def direction(clouds: Sequence[Cloud], fixed: Mapping[str, Tuple[Line, Spot]]) -> str:
    """Where something moves, in one sentence. Left and right only when somebody has turned round
    with the box; else only near whose line it is."""
    known: Dict[str, Tuple[Line, Spot]] = {k: v for k, v in fixed.items() if v[1].known}
    if not known:
        hot = sorted((v[0] for v in fixed.values() if v[0].share and v[0].share > 1 / 3),
                     key=lambda x: -(x.share or 0))[:2]
        return f"Between the box and {' or '.join(_named(x) for x in hot)}." if hot else ""
    said = []
    for c in clouds:
        angle = angle_of(c.x, c.y)
        x, s = min(known.values(), key=lambda v: apart(angle, angle_of(v[1].x, v[1].y)))
        near = "" if apart(angle, angle_of(s.x, s.y)) > 30 else f", towards {_named(x)}"
        said.append("around the box" if (c.x ** 2 + c.y ** 2) ** .5 < .15 else side(angle) + near)
    text = "; ".join(dict.fromkeys(said))
    return text[:1].upper() + text[1:] + "."
