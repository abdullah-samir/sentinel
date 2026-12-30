# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The words of the radio guard that more than one place shows: panel, page, report, history.

One word for one thing: sensor board, listen, heard, gap, new device, hides its address. The
guard says what it heard and how long it listened, never that a house is free of strangers.
"""
from __future__ import annotations

from typing import Collection, Dict, Tuple

# --------------------------------------------------------------------------- #
# why it was deaf
# --------------------------------------------------------------------------- #
GAPS: Dict[str, str] = {
    "pi": "The Pi was off or restarted.",
    "engine": "Sentinel was not running.",
    "silent": "The board was silent: cable or power.",
    "closed": "The sensor board was not connected.",
    "restart": "The board restarted.",
    "unlinked": "The link to the board was switched off.",
    "nothing": "The board heard hardly any Wi-Fi.",
    "channel": "Your Wi-Fi was on another channel.",
    "unheard": "Your Wi-Fi was not heard.",
    "off": "The radio guard was switched off.",
    "other": "The reason is not known.",
}


# The same for the stick that listens on 5 GHz, where it has other words.
GAPS_5: Dict[str, str] = {
    "no_stick": "The stick for 5 GHz was not plugged in.",
    "scan": "A scan used the stick.",
    "lent": "Another radio feature used the stick.",
    "stick": "The stick had stopped.",
    "silent": "The stick had stopped.",
    "restart": "The stick had stopped.",
    "nothing": "The stick heard hardly any Wi-Fi.",
    "unheard": "Your Wi-Fi was not heard on 5 GHz.",
    "off": "Listening on 5 GHz was switched off.",
}


def gap(why: str, band: str = "2.4") -> str:
    return (GAPS_5.get(why) if band == "5" else None) or GAPS.get(why, GAPS["other"])


# --------------------------------------------------------------------------- #
# the states: the word on the card, the headline (34 letters at most), the reason
# --------------------------------------------------------------------------- #
CROWD_WHY = "Not all of them are listed. They can be yours, guests or made-up addresses."
STATES: Dict[str, Tuple[str, str, str]] = {
    "off": ("Switched off", "Switched off", "New devices and attacks go unnoticed."),
    "no_board": ("No board", "No sensor board", "{why}"),
    "not_connected": ("Not connected", "The link to the board is off", "{why}"),
    "silent": ("Board silent", "The board is silent", "{why}"),
    "starting": ("Starting", "Starting", "The guard or its board has just started."),
    "which": ("Which Wi-Fi?", "Which Wi-Fi is yours?", "Sentinel does not know yet which "
              "Wi-Fi is yours. Connect the Pi to it once."),
    "nothing": ("Hears nothing", "The board hears hardly any Wi-Fi",
                "The board works but hears hardly any Wi-Fi. Is its antenna plugged in?"),
    "channel": ("Wrong channel", "Wrong channel: Wi-Fi {own}, board {channel}",
                "It hears little now, and goes on when your Wi-Fi is on channel {channel} again."),
    "unheard": ("Not heard", "Your Wi-Fi is not on channel {channel}", "The board hears only "
                "channel {channel} on 2.4 GHz, and your Wi-Fi is not there now."),
    "basic": ("Listening", "Listening for attacks only", "{why}"),
    "learning": ("Learning", "Learning, {hours} of 24 hours done",
                 "It reports new devices after 24 hours. Who is here until then is not reported: "
                 "look through \"Heard now\"."),
    "crowd": ("Listening", "Many new devices at once", CROWD_WHY),
    "new": ("Listening", "{new} heard", ""),
    "nobody": ("Listening", "Listening, no device heard",
               "No device of your Wi-Fi was heard for 15 minutes."),
    "nobody_yet": ("Listening", "Listening, no device heard yet", ""),
    "listening": ("Listening", "Listening, {devices} heard", ""),
}
NOT_INSTALLED = "Needs the radio addition on the board to name devices."
SWITCHING = "The radio addition is being switched on."
# Why a guard that listens does not hear or report everybody.
ELSEWHERE = "Another access point of yours is on channel {channel}: its devices are not heard."
STILL_LEARNS = ("It still learns one of your access points: new devices there are not reported "
                "yet.")

STILL_LEARNS_5 = "On 5 GHz it still learns: new devices there are reported after 24 hours."
MISSED_5 = "5 GHz is not heard any more. {why}"
ALSO_5 = "5 GHz is still heard."              # after the reason why the board is deaf
ONLY_5 = "{why} So only 5 GHz is heard."      # no board was ever here

# Below every list of devices.
def not_heard(heard: Collection[str] = ("2.4",)) -> str:
    """``heard``: the bands on which somebody listens."""
    away = [f"{band} GHz" for band in ("2.4", "5") if band not in heard]
    return (f"Not heard: {', '.join([*away, 'other channels', 'cables'])} and sleeping devices. "
            "Most phones hide their address: a stranger's is counted, not reported.")


NOT_HEARD = not_heard()
ONLY_LISTENS = "The guard only listens and cannot stop anybody."
QUIET = ("Nothing heard for 15 minutes: asleep, switched off, out of reach or on another "
         "channel.")
NO_SCAN = "in no scan yet"


def state(name: str, **values) -> Dict[str, str]:
    """``{"word", "headline", "why"}`` for one of :data:`STATES`."""
    word, headline, why = STATES[name]
    return {"word": word, "headline": headline.format(**values), "why": why.format(**values)}


def many(n: int, one: str) -> str:
    """"1 new device", "3 new devices"."""
    return f"{n} {one}" if n == 1 else f"{n} {one}s"


def neighbours(n: int) -> str:
    """What is counted are addresses: a phone that looks for networks uses many."""
    if not n:
        return "none heard"
    return (f"{'about ' if n >= 10 else ''}{n} address{'' if n == 1 else 'es'}, only counted. "
            "One phone can use many")


# --------------------------------------------------------------------------- #
# answers to a person
# --------------------------------------------------------------------------- #
ON = "The guard is listening again."
ON_DEAF = "The guard is switched on, but the board cannot be heard now."
OFF = "The guard is switched off."
KNOWN = "It counts as known from now on."
FORGOTTEN = "It learns again. New devices are reported after 24 hours."
NOT_THERE = "This device is not in the list any more."
BAD_NAME = "That name cannot be used. It may have up to 40 letters."
NOT_SAVED = "That could not be saved. The disk may be full."


def named(name: str) -> str:
    return f'Its name is "{name}" from now on.'


# --------------------------------------------------------------------------- #
# events: (title, detail)
# --------------------------------------------------------------------------- #
JOINED = "It uses your Wi-Fi."
TALKS = "It talks to your access point. Whether it got in is not known."
CROWD = ("Many new devices at once", CROWD_WHY)
SILENT = ("The sensor board fell silent", "Check its cable.")


def new_device(name: str, joined: bool) -> Tuple[str, str]:
    return (f"New device: {name}", f"{JOINED if joined else TALKS} It can be yours: compare "
                                   "the address on its label.")


def back(seconds: float = 0.0) -> Tuple[str, str]:
    """``seconds``: how long it was silent, 0 when that is not certain."""
    return "The sensor board is back" + (f" after {length(seconds)}" if seconds else ""), ""


def moved(was, now, board) -> Tuple[str, str]:
    return (f"Your Wi-Fi moved from channel {was} to {now}",
            f"The board listens on {board} and hears little now.")


def right_again(channel) -> Tuple[str, str]:
    return f"Your Wi-Fi is on channel {channel} again", ""


def length(seconds: float) -> str:
    """"117 s", "7 min", "3 h 10 min", "2 days 4 h"."""
    s = max(0, int(seconds))
    if s < 120:                            # as on the panel; "1 min" for 117 s would be half
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min"
    if s < 2 * 86400:
        return f"{s // 3600} h" + (f" {s % 3600 // 60} min" if s % 3600 >= 60 else "")
    return f"{s // 86400} days" + (f" {s % 86400 // 3600} h" if s % 86400 >= 3600 else "")
