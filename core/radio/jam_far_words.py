# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm on 5 GHz: its words, once, for the page, the panel and the report. What both
bands have in common stands in ``jam_words``."""
from __future__ import annotations

NB = "\u00a0"

NO_ENERGY = ("No radio here can measure strong signals on 5 GHz. So a silence is told, but not "
             "what caused it.")
# name: (state, level, headline, why). With "On 5 GHz: " before it, a headline has to fit on two
# lines of the panel's page Radio.
STATES = {
    "none": ("unavailable", "none", "Not watched", "{ear}"),
    "away": ("waiting", "none", "Paused", "{ear}"),
    "scan": ("waiting", "none", "Paused by a scan", "It goes on by itself after the scan."),
    "carried": ("waiting", "none", "Paused: carried",
                "The box is being carried, or was until some minutes ago."),
    "guess": ("waiting", "none", "Waits for your answer", "{ear}"),
    "start": ("waiting", "none", "Waiting for the first numbers", "This takes about a minute."),
    "learning": ("learning", "none", "Learning: {n} of {need}" + NB + "h",
                 "It learns what is usual on channel {ch}. Nothing is told before that."),
    "day": ("learning", "none", "Learning: a day",
            "The stick for 5 GHz has to listen for a day before anything there is told."),
    "nothing": ("ok", "none", "Nothing noticed", "Channel {ch}, for {h}."),
    "partly": ("ok", "note", "Partly disturbed",
               "Many of your router's calls on channel {ch} are lost."),
    "router_off": ("ok", "warn", "Your router is silent", "since {at}"),
    "reserved": ("ok", "warn", "Wi-Fi is kept waiting", "since {at}"),
    "unclear": ("ok", "warn", "Nothing heard, unclear why", "since {at}"),
    "again": ("ok", "warn", "Wi-Fi is heard again",
              "Something was wrong from {at} on. It counts as over after a good minute."),
}
ALONE = "On 5 GHz: {headline}"              # where no other word says which band is meant
WHAT = {"router_off": "Your router was silent", "unclear": "Nothing was heard",
        "reserved": "Something kept the Wi-Fi waiting", "strong": "Nothing was heard"}
LAST = "{at}, for {took}. {what} on 5 GHz."
TODO = {
    "router_off": ("Look at your router. It may have switched its 5 GHz off, or moved to another "
                   "channel after it heard a radar.",
                   "Other Wi-Fi is still heard there, so nothing seems to disturb the radio."),
    "unclear": ("Either the 5 GHz of your router is off, or something disturbs it. " + NO_ENERGY,
                "Is the router on? Carry the box closer to it and look again."),
    "reserved": ("Something keeps asking all devices to be quiet. A faulty device does that, too.",
                 "Restart the router. If it goes on, switch your devices off one by one and look "
                 "again."),
}
REPORT = {
    "nothing": "On 5 GHz nothing was noticed either, on channel {ch}.",
    "learning": "On 5 GHz the box still learned what is usual, so nothing could be told there.",
    "silent": "On 5 GHz your Wi-Fi was silent for {took} while this scan ran. Why cannot be told.",
    "silent_before": "Before this scan your Wi-Fi was silent on 5 GHz for {took}. Why cannot be "
                     "told.",
    "reserved": "On 5 GHz something kept the Wi-Fi waiting for {took} while this scan ran.",
    "nobody": "Nobody listened on 5 GHz during this scan.",
}

__all__ = ["ALONE", "LAST", "NO_ENERGY", "REPORT", "STATES", "TODO", "WHAT"]
