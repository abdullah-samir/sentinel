# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What Find it says. The panel and the page only print these words, so they cannot differ.

Two rules: a silence never gets a temperature, because a device can be asleep, on a cable or
on another channel as well as far away; and "found" is for the person to say.
"""
from __future__ import annotations

from typing import Optional, Tuple

from core import bands
from core.radio.find_math import STEP_DB, WORD_S, WORDS, Meter, Reading

GOOD, TROUBLE = "good", "trouble"
NOT_YET_S = 20.0                           # so long it is "Listening", then "Not heard yet"

# Why a search does not begin; "Not started: " stands before it.
ODD = "this request cannot be understood."
NOT_READ = "the list of devices is being read. Try again in a moment."
NOT_LISTED = "this device is not in the list."
PHONE = "Find it does not follow phones, and the scans take this device for one."
MADE_UP = "this device uses a made-up address, which can change at any time."
NO_DOOR = "nobody knows for sure that this device has opened a hotspot. See Side doors."
NO_CHANNEL = "nobody knows yet on which Wi-Fi channel this device is. Scan the network first."
FOLLOWING = "the sensor board follows something for another radio feature. Look again when " \
            "that is over."

# Why nothing can listen, or only half.
NOTHING = "Nothing can listen now"
SCANNING = "A scan is using the USB Wi-Fi adapter. Look again when it is over."
NO_ADDITION = "The radio addition is not on the sensor board, and no USB Wi-Fi adapter is free."
BOARD_FAULT = "The radio addition on the sensor board cannot be used now, and no USB Wi-Fi " \
              "adapter is free."
BOARD_STARTS = "The sensor board has just started. Try again in half a minute."
BOARD_SILENT = "The sensor board says nothing, and no USB Wi-Fi adapter is free. Check the " \
               "cable of the board."
ROUTER_ONLY = "Only the router can be looked for now. The others need the radio addition on " \
              "the sensor board, or a free USB Wi-Fi adapter."
POINTS_ONLY = "Only access points can be looked for now. The others need the radio addition on " \
              "the sensor board, or a free USB Wi-Fi adapter."

# Why a place is not written down; "Not saved: " stands before it.
NO_ADDRESS = "this device has no hardware address yet. Scan the network first."
EMPTY = "the text is empty."
DISK = "the disk is full or takes no changes."

# Why it ended.
TIME_UP = "Stopped after 10 minutes."
NOBODY = "Stopped: nobody was looking."
SCAN = "Stopped: a scan needs the USB Wi-Fi adapter. Look again when it is over."
WANTED = "Stopped: something else needs the USB Wi-Fi adapter."
SILENT = "Stopped: the sensor board is silent."
SAYS_NOTHING = "Stopped: the sensor board says nothing about this device."
FAULT = "Stopped: the radio addition on the sensor board was switched off after a fault."
DEAF = "Stopped: the USB Wi-Fi adapter does not listen. Is it plugged in? The dashboard's log " \
       "says why."
IN_USE = "Not started. The USB Wi-Fi adapter is still in use."
NO_SEARCH = "Stopped: the box cannot look for networks now."
BROKEN = "Stopped by a fault. The dashboard's log says why."
STOPPED = {"panel": "Stopped on the front panel.", "dashboard": "Stopped in the dashboard.",
           "": "Stopped."}
WHO = {"panel": "the front panel", "dashboard": "the dashboard", "": "somebody"}

# What is good to know about the ear that would listen.
EARS = {
    "board": "The sensor board listens with its big antenna.",
    "adapter": "The USB Wi-Fi adapter listens, so a scan ends the search. With the radio "
               "addition on the sensor board it would go on.",
    "link": "The Pi's own Wi-Fi listens, about 6 seconds late.",
    "search": "The box can only look for networks now: one value every 3 seconds.",
    "": ""}
BOTH = "Devices on 5 GHz can be followed too."
NOT_THERE = "It was last on 5 GHz, where nothing can listen now. The box hears it when it comes " \
            "to 2.4 GHz."
NOW_ON = {"2.4": "Nothing was heard, so the box tries 2.4 GHz now.",
          "5": "Nothing was heard, so the box tries 5 GHz now."}
# ... and why nobody asks the device to answer; "The box only listens now. " stands before it.
MOVED = "Another device has its address now."
NO_IP = "Its address in the network is not known."
PINGS_OFF = "Pings are switched off in the settings."
OTHER_POINT = "The box is now connected to your other access point."

# Never heard: what it can be, or that nobody asks the device to speak.
UNHEARD = "It may sleep, be far away, or use a cable, 5 GHz or another channel."
UNHEARD_BOTH = "It may sleep, be far away, or use a cable or another channel."
CANNOT_ASK = "The box cannot ask it now, it only listens. Walk on, or try later."

Moment = Tuple[str, Optional[int], str, str, str]


def lasted(seconds: float) -> str:
    return f"{int(seconds)} s" if seconds < 120 else f"{int(seconds // 60)} min"


def moment(meter: Meter, reading: Reading, mono: float, *, silent: Optional[float],
           waited: float, link: bool, offline: bool, restarted: bool, asks: bool,
           five: bool = False) -> Moment:
    """(word, step, sentence, small line, mood) for now. ``silent``: seconds since its last
    sign, None = never one; ``waited``: since the ear was opened; ``link``: the ear is slow, the
    Pi's own Wi-Fi or a search for networks; ``offline``: the Pi has lost that; ``restarted``: the board has, and has not
    said anything about the device since; ``asks``: the device is asked to speak, or speaks
    without that; ``five``: the box has listened on 5 GHz too."""
    if meter.two_senders(mono):
        return "Unclear", None, "Two strengths", "Perhaps two devices.", TROUBLE
    if reading.step is None:
        return _without(meter, mono, silent, waited, offline, restarted, asks, five)
    step, word = reading.step, WORDS[reading.step]
    if meter.seldom(mono):
        return word, step, "It speaks seldom", "Wait at each spot.", TROUBLE
    if step == len(WORDS) - 1:
        return word, step, "Look around here", "Also behind the wall.", GOOD
    if not meter.can_tell(mono):
        return word, step, f"Stand still for {10 if link else 5} s", "Then try the next spot.", ""
    said = {1: "Getting warmer", -1: "Getting colder", 0: "About the same"}[reading.way]
    return word, step, said, _warmest(meter, reading, mono), GOOD if reading.way > 0 else ""


def _without(meter: Meter, mono: float, silent: Optional[float], waited: float, offline: bool,
             restarted: bool, asks: bool, five: bool) -> Moment:
    if silent is None:
        if waited < NOT_YET_S:
            return "Listening", None, "", "Walk slowly. Stand still now and then.", ""
        return "Not heard yet", None, "", CANNOT_ASK if not asks else \
            UNHEARD_BOTH if five else UNHEARD, ""
    if silent <= WORD_S:
        return "Heard", None, "Strength unknown", "Go to another spot.", TROUBLE
    if restarted:
        return "Quiet", None, "Board restarted", "It goes on by itself.", TROUBLE
    if offline:
        return ("Quiet", None, "Box has no Wi-Fi",
                "Go back a little." if asks else "It cannot ask now.", TROUBLE)
    return ("Quiet", None, f"Not heard for {lasted(silent)}",
            "It speaks seldom." if meter.seldom(mono) else
            "Stand still and wait." if asks else "The box cannot ask it.", TROUBLE)


def _warmest(meter: Meter, reading: Reading, mono: float) -> str:
    """Where to go back to, when a spot behind us was stronger by the width of a step. The best
    of many values is always a little stronger, also when nobody has moved."""
    best, ago = meter.strongest(mono) or (reading.rssi, 0.0)
    return f"Warmest {lasted(ago)} ago" if best - reading.rssi >= STEP_DB and ago >= 5 else ""


def busy(who: str) -> str:
    return f"The USB Wi-Fi adapter is busy ({who}). Look again when it is free."


def other(by: str) -> str:
    return f"{WHO[by]} is looking for another device. Stop that search first."


def other_channel(device: int, board: Optional[int]) -> str:
    return (f"this device is on channel {device}, the sensor board hears channel {board}. No "
            "USB Wi-Fi adapter is free.")


def not_heard_on(channel: int, point: bool, why: str) -> str:
    return f"this {'access point' if point else 'device'} is on {bands.words(channel)}. {why}"


def headline(name: str) -> str:
    return f"Looking for {name}"[:34].rstrip()


def with_place(placed: int) -> str:
    """Nobody searches. Never the warmth: "camera: very hot" would sound like a fire."""
    if not placed:
        return "Choose a device and walk"
    return "1 device has a place" if placed == 1 else f"{placed} devices have a place"
