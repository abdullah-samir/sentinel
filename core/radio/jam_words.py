# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: every word that a person reads, once. The part puts finished sentences into
its view; the panel, the page, the report and the finding take them from there or from here, so
that all of them say the same. No word here accuses anybody or says that all is well: the box
hears that something disturbs, never what or who.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional, Sequence

NB = "\u00a0"                               # keeps "6 h" on one line

LEARN = "It learns what is usual here. No alarm can come before that."
# name: (state, level, headline, why)
STATES = {
    "nothing": ("ok", "none", "Nothing noticed", "Channel {ch}, for {h}. {look}"),
    "only_box": ("ok", "none", "Nothing noticed",
                 "Only this box has lost its connection. Channel {ch}, for {h}. {look}"),
    "partly": ("ok", "note", "Partly disturbed",
               "Many of your router's calls are lost. Often it is a microwave oven."),
    "over": ("ok", "note", "Was disturbed {day}",
             "{cause}, for {took}. Nothing noticed since. {look}"),
    "over_cut": ("ok", "note", "Was disturbed {day}",
                 "{cause}. The end is not known: the box did not listen all the time."),
    "deaf": ("ok", "warn", "The board hears no Wi-Fi",
             "But this box is connected. Is the big antenna screwed on?"),
    "channel": ("ok", "warn", "Your Wi-Fi is on channel {own}",
                "Set the router to channel {ch}: there the sensor board listens."),
    "strong": ("ok", "bad", "Strong signals disturb the Wi-Fi", "since {at}"),
    "reserved": ("ok", "warn", "Something keeps the Wi-Fi waiting", "since {at}"),
    "router_off": ("ok", "warn", "Your router seems to be off", "since {at}"),
    "unclear": ("ok", "warn", "Nothing heard, reason unclear", "since {at}"),
    "learning": ("learning", "none", "Learning: {n} of {need}" + NB + "h", LEARN),
    "new_place": ("learning", "none", "New place: {n} of {need}" + NB + "h", LEARN),
    "start": ("waiting", "none", "Waiting for the first numbers",
              "The board has just started. This takes about 2 minutes."),
    "scan": ("waiting", "none", "Paused by a scan",
             "A scan needs the radio. The alarm goes on by itself when it has ended."),
    "scan_alarm": ("waiting", "warn", "Paused by a scan",
                   "The Wi-Fi was disturbed from {at} on. The scan needs the radio now."),
    "carried": ("waiting", "none", "Paused: carried",
                "The box is being carried, or was until some minutes ago."),
    "used": ("unavailable", "note", "No alarm possible now",
             "The two small receivers are in use on the ESP page."),
    "broken": ("unavailable", "warn", "No alarm possible now",
               "The two small receivers do not both answer. Ear check says more."),
    "few": ("unavailable", "note", "No alarm possible now",
            "The small receivers listen to a few channels only. That is set on the ESP page."),
    "no_sweeps": ("unavailable", "note", "No alarm possible now",
                  "The two small receivers are switched off in the settings."),
    "off": ("off", "none", "Switched off", "Switch it on in the dashboard: Settings, Radio."),
}
CAUSE = {"strong": "Strong signals", "reserved": "Reserved air"}

# What to do. The panel shows the first two sentences, the page all of them as steps.
TODO = {
    "strong": ("Was a microwave oven or a baby monitor just switched on? Switch it off and look "
               "again.",
               "If that is not it, look in other rooms: near the source, more signals should be "
               "strong.",
               "If it stays and nobody knows why, the telecom authority of your country can "
               "search for the source. Use a cable or 5 GHz for what must not drop out."),
    "reserved": ("One device keeps asking all others to be quiet. A faulty one does that, too.",
                 "Restart the router. If it goes on, switch your devices off one by one and look "
                 "again.",
                 "Use a cable or 5 GHz for what must not drop out."),
    "router_off": ("Look at its lights and its plug. If it is on, restart it.",
                   "Other networks are heard as usual, so nothing seems to disturb the radio."),
    "unclear": ("Either all is switched off, or a disturbance is too weak to be measured.",
                "Is the router on? Carry the box closer to it and look again."),
}

# key: (name, what it is)
SIGNS = {
    "heard": ("Wi-Fi heard", "Messages a second on channel {ch}, of all networks."),
    "router": ("Router heard", "Your router calls ten times a second. This share is heard."),
    "strong": ("Strong signals", "Time in which something strong or near sends on channel {ch}."),
    "reserved": ("Reserved air", "Time in which devices ask all others to be quiet."),
}
# key: (short value, the same as a sentence for page, report and finding)
VALUE = {
    "heard": ("{n}/s", "{n} messages a second on channel {ch}, of all networks."),
    "router": ("{n}%", "{n}% of its calls are heard."),
    "strong": ("{n}%", "Strong signals {n}% of the time on channel {ch}."),
    "narrow": ("{n} MHz", "Strong signals all the time on {n} MHz of channel {ch}."),
    "reserved": ("{n}%", "{n}% of the time is reserved."),
}
USUAL = {"heard": "Usually {n} or more.", "router": "Usually {n}% or more.",
         "strong": "Usually up to {n}%.", "narrow": "Usually up to {n} MHz.",
         "reserved": "Half of the time or more is unusual."}
ALONE = "Wi-Fi is heard as usual, so this alone does not count."
USUAL_IS = "Usual: what was heard here on ordinary days."

# Why two signs are missing (one sentence, or "")
NO_ADDITION = ("Needs the radio addition on the board: Router heard, Reserved air. Without it, "
               "only an almost total loss of Wi-Fi is noticed.")
ADDITION_OFF = ("Router heard and Reserved air are not measured: listening all day is switched "
                "off. So only an almost total loss of Wi-Fi is noticed.")
TOO_FAR = "Your router is heard too badly here to count. Move the box closer to it."

LAST = "{at}, for {took}. {cause}."
LAST_CUT = "{at}. {cause}. The end is not known."
LIMITS = ("Only 2.4 GHz, and only where the box stands. It can tell that something disturbs, "
          "not what or who.")

ANSWERS = {
    "ok": "Looking. The result comes in about 15 seconds.",
    "already": "It is looking already.",
    "scan": "A scan is running and needs the radio. Look again when it has ended.",
    "used": "The two small receivers are in use on the ESP page. Look again when they are at "
            "rest.",
    "no_sweeps": "The two small receivers are switched off in the settings.",
    "off": "The jamming alarm is switched off. Switch it on in the dashboard: Settings, Radio.",
}
JAM_OVER = "The Wi-Fi was disturbed for {took}"
JAM_OVER_CUT = "The Wi-Fi was disturbed, the end is not known"

FINDING = {
    "title": "The Wi-Fi was disturbed for {took}",
    "title_cut": "The Wi-Fi was disturbed {day}",
    "title_many": "The Wi-Fi was disturbed {n} times",
    "title_lasts": "The Wi-Fi has been disturbed since {at}",
    "detail": "From {at} to {to} the box heard almost no Wi-Fi. {signs} Many things do that, "
              "often an ordinary device near the box, such as a microwave oven or a video "
              "sender. What or who it was cannot be told.",
    "during": "These steps ran meanwhile: {steps}. Devices on 2.4 GHz Wi-Fi may be missing in "
              "this report, and an attack may have gone unnoticed.",
    "before": "That was before this scan, so its results are not affected.",
}

REPORT = {
    "nothing": "No disturbance of the Wi-Fi was noticed since the last scan.",
    "during": "The Wi-Fi was disturbed for {took} while this scan ran. Devices on 2.4 GHz Wi-Fi "
              "may be missing in this report, and an attack may have gone unnoticed. Repeat the "
              "scan to be sure.",
    "before": "The Wi-Fi was disturbed {n} since the last scan, but not while this scan ran.",
    "silent": "For {took} almost no Wi-Fi was heard while this scan ran. Whether something "
              "disturbed it or all was switched off cannot be told. Repeat the scan to be sure.",
    "learning": "The box had listened here for {n} of {need} hours, so no alarm could come yet.",
    "nobody": "Nobody listened during this scan, so it cannot say whether the Wi-Fi was "
              "disturbed.",
    "energy": "The finding about strong energy in this report is about energy only: as far as "
              "the box could hear, the Wi-Fi went on.",
}
NOTES = (
    "Only 2.4 GHz was watched, and only where the box stood.",
    "It can tell that something disturbed the Wi-Fi, not what or who, and not whether it was "
    "done on purpose.",
    "While a scan runs, only the silence of the Wi-Fi is noticed, not its cause.",
    "Tried with made-up disturbances only: nobody knows yet how many it notices.",
)


def took(seconds: float) -> str:
    """How long: "under 1 min", "5 min", "2 h 11 min". Never seconds: a look takes ten."""
    minutes = int(max(0.0, seconds) // 60)
    if minutes < 1:
        return f"under 1{NB}min"
    if minutes < 60:
        return f"{minutes}{NB}min"
    if minutes < 2880:
        return f"{minutes // 60}{NB}h" + (f" {minutes % 60}{NB}min" if minutes % 60 else "")
    return f"{minutes // 1440}{NB}days"


def quiet_for(seconds: float) -> str:
    """How long nothing was noticed, in steps that hardly ever change: "a few minutes",
    "40 min", "5 h"."""
    if seconds < 600:
        return "a few minutes"
    if seconds < 3600:
        return f"{int(seconds // 600) * 10}{NB}min"
    return f"{int(seconds // 3600)}{NB}h" if seconds < 172800 else \
        f"{int(seconds // 86400)}{NB}days"


def clock(at: float, now: float, today: str = "") -> str:
    """ "14:02", "Thu 22:10" in the last days, "21 Dec 19:32" before. ``today``: a word in front
    of a time of this day."""
    then, here = datetime.fromtimestamp(at), datetime.fromtimestamp(now)
    if then.date() == here.date():
        return f"{today} {then:%H:%M}".strip()
    return f"{then:%a %H:%M}" if 0 <= (here.date() - then.date()).days < 6 else \
        f"{then.day} {then:%b %H:%M}"


def look(at: Optional[float], now: float) -> str:
    return f"Last look at {clock(at, now)}." if at else "The first look is on its way."


def times(n: int) -> str:
    return "once" if n == 1 else f"{n} times"


def summary(words: Sequence[str]) -> str:
    """One line about all signs, from the word of each ("" = not compared with the usual)."""
    n, odd = len(words), sum(w not in ("", "usual") for w in words)
    compared = sum(w != "" for w in words)
    signs = f"{n} sign" + ("s" if n != 1 else "")
    if not n:
        return ""
    if odd:
        return f"{odd} of {signs} {'is' if odd == 1 else 'are'} unusual"
    if not compared:
        return f"{signs}, not compared yet"
    if compared < n:
        return f"{compared} of {signs} {'is' if compared == 1 else 'are'} usual"
    return f"{signs}, all usual" if n > 1 else f"{signs}, usual"
