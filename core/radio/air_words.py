# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""All words of the live picture of the air, once.

The part, the scan module, the panel, the page and the report print what stands here, so they
never say two things about the same rows. Nothing that came from the air or out of a file is
ever printed: a kind that is not known becomes "Unknown sender".
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from core import bands

HEADLINE_MAX = 34                          # letters; more does not fit on the panel
LABELS_MAX = 8
_SURE = {3: "sure", 2: "likely", 1: "maybe"}

# kind -> (name, short name for the panel, what it means). The order is the order on the screen:
# names never change places because a number wobbles.
_NAMES: Dict[str, Tuple[str, str, str]] = {
    "wifi": ("Wi-Fi, channel {ch}", "Wi-Fi, ch {ch}", "A block as wide as Wi-Fi sends."),
    "beacons": ("Bluetooth in the background", "Bluetooth",
                "Three fixed spots. Nearly every phone, watch and lamp calls there."),
    "hopping": ("Bluetooth in use", "Bluetooth",
                "Short signals that jump over the whole band. Speakers, headsets and game pads "
                "do this, some mice too."),
    "oven": ("Microwave oven", "Microwave",
             "A broad patch, {where}, on and off all the time. An oven in use does this, and a "
             "video over Wi-Fi can look like it. Wi-Fi there can be slower meanwhile."),
    "steady": ("Steady signal", "Steady signal",
               "A spot that never stops, {where}. The box does not know what it is."),
    "new": ("Something new", "Something new",
            "Busier than in the first 20 seconds, {where}. The box does not know what it is."),
    "unknown": ("Unknown sender", "Unknown",
                "Strong, but it fits nothing that the box knows."),
}
_ORDER = list(_NAMES)
_ONE_SPOT = ("One of the three spots where nearly every phone, watch and lamp calls. Something "
             "else can send there too.")
_WITH_BOX = " Your network is on it, with this box, and maybe others."
_YOURS = " Your network is on it, and maybe others."
_NOT_YOURS = " Your network is not on it."

# What the owner can save an example of: kind, name, hint.
EXAMPLES: Tuple[Tuple[str, str, str], ...] = (
    ("quiet", "Nothing special", "What is usual here."),
    ("download", "Big download", "Over Wi-Fi, on a phone or PC."),
    ("music", "Bluetooth music", "A speaker or headset that plays."),
    ("oven", "Microwave oven", "It runs, with a cup of water in it."),
    ("other", "Something else", "Strong, but none of these."),
)
EXAMPLES_MAX = 200


# --------------------------------------------------------------------------- where
def channels_text(low: int, high: int) -> str:
    """MHz as Wi-Fi channels: those whose middle lies in between, else the nearest one."""
    inside = [ch for ch in range(1, 14) if low <= 2407 + 5 * ch <= high]
    if not inside:
        inside = [min(range(1, 14), key=lambda ch: abs(2 * (2407 + 5 * ch) - low - high))]
    return f"channel {inside[0]}" if len(inside) == 1 else \
        f"channels {inside[0]} to {inside[-1]}"


def where(label: Dict[str, Any]) -> str:
    """Where one label of :func:`shown` lies, for the table of the report."""
    if label["kind"] == "beacons":
        return "one or two fixed spots" if label.get("sure") == "maybe" else "three fixed spots"
    if label["kind"] == "hopping":
        return "the whole band"
    return channels_text(label["from"], label["to"])


# --------------------------------------------------------------------------- names
def shown(labels: Sequence[Any], own_channel: Optional[int],
          new: Optional[Tuple[int, int]] = None, *, ours: Sequence[int] = (),
          linked: Optional[int] = None) -> List[Dict[str, Any]]:
    """The labels of ``air_rules`` as everybody shows them, in their fixed order. ``new``: the
    first and last channel (2400 + n MHz) that are busier than at the start. ``ours``: all
    channels of the own network. ``linked``: the one on which this box itself is."""
    ours = {*ours, own_channel} - {None}
    rows = [(x.kind if x.kind in _NAMES else "unknown", x.wifi, x.sure, x.lo, x.hi)
            for x in labels]
    if new:
        rows.append(("new", 0, 0, *new))
    rows.sort(key=lambda r: (_ORDER.index(r[0]), r[1] != own_channel, r[1]))
    out: List[Dict[str, Any]] = []
    for kind, wifi, sure, low, high in rows:
        name, short, about = (t.format(ch=wifi, where=channels_text(2400 + low, 2400 + high))
                              for t in _NAMES[kind])
        if kind == "wifi" and ours:
            about += _WITH_BOX if wifi == linked else _YOURS if wifi in ours else _NOT_YOURS
        elif kind == "beacons" and sure == 1:
            about = _ONE_SPOT
        if all(name != old["name"] for old in out):
            out.append({"kind": kind, "name": name, "short": short,
                        "sure": "" if kind in ("new", "unknown") else _SURE.get(sure, "maybe"),
                        "from": 2400 + low, "to": 2400 + high, "about": about})
    return out[:LABELS_MAX]


def _joined(shorts: Sequence[str]) -> str:
    """["Wi-Fi, ch 6", "Wi-Fi, ch 11", "Bluetooth"] -> "Wi-Fi 6 and 11, Bluetooth"."""
    wifi = [s.rsplit(" ", 1)[1] for s in shorts if s.startswith("Wi-Fi")]
    parts = [s for s in shorts if not s.startswith("Wi-Fi")]
    if wifi:
        parts.insert(0, "Wi-Fi " + " and ".join(filter(None, (", ".join(wifi[:-1]), wifi[-1]))))
    return ", ".join(parts)


def _maybe(label: Dict[str, Any]) -> str:
    name = label["name"]
    return f"Maybe {'a microwave oven' if label['kind'] == 'oven' else name}"


def headline(shown: Sequence[Dict[str, Any]], reason: str = "", signals: bool = False) -> str:
    """The one line of the whole feature. ``reason``: the word of ``air_rules.verdict``.
    ``signals``: something strong was heard, with a name or without."""
    if reason == "few":
        return "Listening"
    if reason == "full":
        return "The band is full"
    if reason not in ("", "one"):
        return "No names now"
    if not shown:
        return "No names now" if signals else "Nothing strong"
    if len(shown) == 1:
        return _maybe(shown[0]) if shown[0]["sure"] == "maybe" else shown[0]["name"]
    firm = {x["short"] for x in shown if x["sure"] != "maybe"}
    shorts = [s if s in firm else f"{s}?"                       # "Bluetooth" only once
              for s in dict.fromkeys(x["short"] for x in shown)]
    for n in range(len(shorts), 0, -1):
        left = len(shorts) - n
        text = _joined(shorts[:n]) + (f" and {left} more" if left else "")
        if len(text) <= HEADLINE_MAX:
            break
    return text


# --------------------------------------------------------------------------- instead of names
_SAY = {                                   # reason -> level, line, remark, about
    "full": ("note", "The band is full", "We cannot say why",
             "Every channel is busy at once, so no sender can be told from another. This box "
             "itself can cause it, or a Bluetooth sender close by, or a fault."),
    "own": ("note", "No names now", "This box sends a lot",
            "This box is sending much itself, centimetres beside the radios. The picture may "
            "show only the box."),
    "disagree": ("warn", "No names now", "The radios disagree",
                 "One radio hears much more than the other. One of them may be broken."),
    "deaf": ("warn", "No names now", "Radios may be broken",
             "The radios do not even hear this box. They may be broken."),
    "slow": ("note", "No names now", "The board is too slow",
             "The sensor board answers too slowly for names."),
    "one": ("warn", "", "One radio is silent",
            "One of the two radios does not answer. The other one hears the whole band, so the "
            "names are less certain."),
    "": ("none", "Nothing strong", "in the last 15 s",
         "Nothing strong was heard in the last 15 seconds. Weak and distant senders do not show "
         "here."),
    "nameless": ("none", "No names now", "Signals, but no pattern",
                 "Strong signals were heard, but too few or too short to say what sends them."),
}


def say(reason: str, labels: bool, new: bool = False,
        signals: bool = False) -> Optional[Dict[str, str]]:
    """What stands there instead of names, None when the names speak for themselves (or it is
    too early for them: reason "few"). ``labels``: are there any? ``new``: is something new?
    ``signals``: was anything strong heard at all?"""
    if reason not in _SAY or not reason and labels:
        return None
    _level, line, remark, about = _SAY["nameless" if not reason and signals else reason]
    if reason == "one" and not labels:
        line = _SAY["nameless" if signals else ""][1]
    return {"line": line, "remark": "Something new" if reason == "full" and new else remark,
            "about": about}


def level(reason: str) -> str:
    return _SAY[reason][0] if reason in _SAY else "none"


# --------------------------------------------------------------------------- when it does not run
STATES: Dict[str, Tuple[str, str, str, str]] = {        # state, level, headline, why
    "left": ("off", "none", "Runs while open",
             "The picture runs only while somebody looks at it."),
    "hour": ("off", "none", "Stopped", "Stopped after an hour, to give the radios a rest."),
    "stopped": ("off", "none", "Stopped", "Somebody has stopped it."),
    "lost": ("off", "warn", "Stopped", "Stopped, because the attack detection lost frames."),
    "restarts": ("off", "warn", "Stopped",
                 "Stopped, because the sensor board has restarted twice."),
    "late": ("off", "warn", "Stopped", "Stopped, because the sensor board could not keep up."),
    "hot": ("off", "warn", "Stopped", "Stopped, because the sensor board is hot."),
    "sweeps off": ("unavailable", "none", "Sweeps switched off",
                   "The sweeps of the 2.4 GHz band are switched off "
                   "(SENTINEL_ESP_ACTIVE_SWEEP=0)."),
    "scan": ("waiting", "none", "Paused by a scan",
             "A scan is running. The picture goes on after it."),
    "in use": ("waiting", "none", "Radios in use",
               "The radios are in use. Press Stop on the page ESP."),
    "restarted": ("waiting", "none", "Board restarted",
                  "The sensor board has restarted. The picture goes on soon."),
    "no answer": ("unavailable", "warn", "No answer",
                  "The sensor board does not answer. Trying again."),
    "few": ("unavailable", "warn", "Few channels set",
            "The board is set to a few channels only. Choose \"random bluetooth odd/even\" "
            "on the page ESP."),
    "silent": ("unavailable", "warn", "Radios are silent",
               "The two radios on the sensor board do not answer. Check their wires."),
}


PACE = {                                   # why the picture is not as quick as it can be
    "oven": "Looking closer for some seconds: this could be a microwave oven.",
    "lost": "Slower for ten minutes: the board was losing frames.",
    "late": "Slower for ten minutes: the board could not keep up.",
    "hot": "Slower for ten minutes: the sensor board got hot.",
    "full": "Slower: the whole band is busy, and long answers take their time.",
    "others": "Slower: another check needs the radios as well.",
}
NO_OVEN = "In this setting of the board a microwave oven cannot be recognised."


def state(reason: str) -> Tuple[str, str, str, str]:
    """(state, level, headline, why) for a key of ``STATES`` or the title of the feature that
    has the radios now."""
    return STATES.get(reason) or (
        "waiting", "none", f"Waits: {reason}", f"{reason} is running. The picture goes on after "
                                               "it.")


# --------------------------------------------------------------------------- examples
DAMAGED = "That request was damaged."
CANCELLED, NOTHING_SAVED = "Cancelled.", "Nothing is being saved."
NONE_THERE, NOT_DELETED = "There are none.", "They could not be deleted."
TOO_MANY = f"Not saved: {EXAMPLES_MAX} examples are the limit. Delete some first."
NOT_SAVED = {
    "scan": "Not saved: a scan began. Try again when it has ended.",
    "ended": "Not saved: the picture was stopped.",
    "silent": "Not saved: the sensor board fell silent.",
    "radios": "Not saved: the two radios on the sensor board do not answer.",
    "few": "Not saved: the board is set to a few channels only.",
    "in use": "Not saved: something else needed the radios.",
    "slow": "Not saved: the sensor board was too busy. Try again.",
    "changed": "Not saved: the board was set to other channels meanwhile.",
    "disk": "Not saved: the disk is full.",
    "file": "Not saved: the file could not be written.",
}


def example_name(kind: str) -> str:
    return next(name for k, name, _hint in EXAMPLES if k == kind)


def _count(n: int, thing: str) -> str:
    return f"{n} {thing}" if n == 1 else f"{n} {thing}s"


def saved(kind: str, total: int) -> str:
    return f"Saved: {example_name(kind)}, {_count(total, 'example')} now."


def deleted(kind: str, number: int) -> str:
    return f"{_count(number, 'example')} deleted: {example_name(kind)}."


def already(seconds: int) -> str:
    return f"An example is being saved already, {_count(seconds, 'second')} left."


# --------------------------------------------------------------------------- recordings
NO_RECORDING = "There is no such recording."
STILL_SAVING = "It is still being saved. Try again in a moment."
RECORDING_DELETED = "Deleted."
SHELF_FULL = "30 recordings are the limit. Delete one first."
NOTHING_HEARD = "Not saved: the board has said nothing about the air meanwhile."
NOT_STUDIED = "The box could not study it. The recording itself is there."
NOT_RECORDING = "Nothing is being recorded."
WHILE_RECORDING = "A recording is running. Save an example after it."
WHILE_SAVING = "An example is being saved. Record after it."
CHANNEL_UNKNOWN = "The box does not know the channel of your Wi-Fi. Choose one."
CUT_SHORT = {                              # why a recording ended before its time
    "scan": "Ended early: a scan began.",
    "stopped": "Ended early: the picture was stopped.",
    "lost": "Ended early: the board was losing frames.",
    "late": "Ended early: the sensor board could not keep up.",
    "hot": "Ended early: the sensor board is hot.",
    "restarts": "Ended early: the sensor board has restarted twice.",
    "changed": "Ended early: the board was set to other channels.",
    "ended": "Ended early: the dashboard was stopped.",
    "broken": "Ended early: something went wrong in the live picture.",
}


def recording_already(seconds: int) -> str:
    return f"A recording is running already, {_count(seconds, 'second')} left at most."


# --------------------------------------------------------------------------- the USB adapter
NO_CHANNEL = "Choose a Wi-Fi channel from 1 to 13."
NO_SUCH = "Choose a Wi-Fi channel from 1 to 13, or one on 5 GHz."
NEAR = {
    "scan": "The USB Wi-Fi adapter is in use: a scan is running.",
    "wanted": "Ended: somebody else needed the USB Wi-Fi adapter.",
    "back": "The USB Wi-Fi adapter is still in use. Try again in a moment.",
    "deaf": "The USB Wi-Fi adapter could not listen. Unplug it and plug it in again.",
    "long": "Ended after five minutes, to give the adapter back.",
    "nothing": "Nothing at all was heard for ten seconds. Nobody sends on this channel, or the "
               "adapter does not hear it.",
}


def near_recording(channel: int) -> str:
    on = f"channel {channel}" if bands.band(channel) == "2.4" else bands.words(channel)
    return f"The USB Wi-Fi adapter listens on {on} for the recording."


def near_unknown(unknown: int, frames: int) -> str:
    return f"Of {unknown} of {_count(frames, 'frame')} the length is not known. They are left " \
           "out."
