# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The words of a study: one sentence for the top, up to five below it, and one for every mark in
the picture.

It says what was heard and never why somebody did it. "In 5 of 100 looks" is what the two small
radios really counted: a share of looks, not of time. Names of networks do not occur, those of
devices only when they belong to the own network, and nothing here comes from the air.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.radio import air_words
from core.radio.air_range import Calmest, wifi_spots

MORE_MAX = 5
SHORT = 15                                 # seconds that say little about a room
CROWDED = .2                               # of the looks: from here on the whole band is "busy"
MUCH = 10                                  # seconds that are worth a sentence
_WHOLE = "the whole time"


# --------------------------------------------------------------------------- small pieces
def of_100(share: float) -> str:
    """0.123 -> "12 of 100 looks"."""
    n = round(100 * share)
    return f"{n} of 100 looks" if n else "less than 1 of 100 looks" if share else "no look"


def clock(ms: float) -> str:
    return f"{int(ms) // 60000}:{int(ms) // 1000 % 60:02d}"


def _long(ms: float, whole: float) -> str:
    if ms >= .93 * whole:
        return _WHOLE
    seconds = round(ms / 1000)
    return f"for {seconds} seconds" if seconds < 120 else f"for {round(seconds / 60)} minutes"


def _place(lo: int, hi: int) -> str:
    return f"at {lo} MHz" if lo == hi else f"between {lo} and {hi} MHz"


def _list(channels: Sequence[int]) -> str:
    """[7, 8, 9] -> "channels 7 to 9"."""
    if len(channels) == 1:
        return f"channel {channels[0]}"
    if channels[-1] - channels[0] == len(channels) - 1 and len(channels) > 2:
        return f"channels {channels[0]} to {channels[-1]}"
    return "channels " + ", ".join(map(str, channels[:-1])) + f" and {channels[-1]}"


# --------------------------------------------------------------------------- the calmest channel
def calmest(calm: Calmest, enough: bool) -> str:
    if not enough:
        return "Too little was heard to say which channel was the calmest."
    if calm.channel is not None:
        a, b = calm.busier
        return (f"Channel {calm.channel} was the calmest of 1, 6 and 11 here: busy in "
                f"{of_100(calm.mean[calm.channel])}, channel {a} in {of_100(calm.mean[a])}, "
                f"channel {b} in {of_100(calm.mean[b])}.")
    alike = [ch for ch in sorted(calm.mean) if ch not in calm.busier]
    if calm.busier:
        return (f"Channels {alike[0]} and {alike[1]} were about alike, and calmer than channel "
                f"{calm.busier[0]}.")
    return "None of the channels 1, 6 and 11 was clearly calmer than the others."


# --------------------------------------------------------------------------- a study
def told(out: Dict[str, Any], recording: Dict[str, Any]) -> Dict[str, Any]:
    """The study with all its words."""
    for r in out["repeats"]:
        r["words"] = _repeat(r, recording["own_channel"])
    for e in out["events"]:
        e["words"] = _event(e)
    loud = _loud(out, recording["own_channel"])
    more = [*loud[1:3]] if loud else []
    if loud:
        more.append(out["busy"]["calmest"]["words"])
    top = loud[0] if loud else _ordinary(out, recording["own_channel"])
    if not loud:
        more.append(out["busy"]["calmest"]["words"])
    more += [r["words"] for r in out["repeats"][:1]]
    if out["air"]:
        more.append(_users(out["air"]))
    note = recording["note"]
    more = more[:MORE_MAX - 1 - bool(note)] + [_looked(out)] + ([note] if note else [])
    level = "note" if sum(b - a for a, b in out["full"]) >= 1000 * MUCH else "none"
    return {**out, "sentence": top, "more": more, "level": level}


def _loud(out: Dict[str, Any], own: Optional[int]) -> List[str]:
    """What stands out, the most important first."""
    whole, said = 1000 * out["looked"]["seconds"], []
    full = sum(b - a for a, b in out["full"])
    if full >= 1000 * MUCH and out["band"]:
        said.append(_all_over(out, _long(full, whole)))
    ovens = [x for x in out["names"] if x["kind"] == "oven"]
    if ovens:
        ran = sum(x["to_ms"] - x["from_ms"] for x in ovens)
        lo, hi = min(x["lo"] for x in ovens), max(x["hi"] for x in ovens)
        likely = any(x["sure"] == "likely" for x in ovens)
        there = own is not None and sum(lo <= 2400 + n <= hi for n in wifi_spots(own)) >= 5
        said.append(f"{'Probably' if likely else 'Maybe'} a microwave oven ran "
                    f"{_long(ran, whole)}, around {air_words.channels_text(lo, hi)}."
                    + (" Your Wi-Fi is there as well." if there else ""))
    there = [x for x in out["names"] if x["kind"] == "steady"]
    if there:
        ran = sum(x["to_ms"] - x["from_ms"] for x in there)
        said.append(f"A signal that never pauses was there {_long(ran, whole)}, "
                    f"{_place(there[0]['lo'], there[0]['hi'])}.")
    # with nearly everything busy they would say the same again, in the name of Wi-Fi
    if 2 * full < whole or not out["band"] or out["band"]["share"] < CROWDED:
        said += _busy_channels(out, own, ovens + there)
    there = [x for x in out["names"] if x["kind"] == "hopping"]
    if there:
        ran = sum(x["to_ms"] - x["from_ms"] for x in there)
        said.append(f"Bluetooth was in use, or something like it, {_long(ran, whole)}.")
    return said


def _all_over(out: Dict[str, Any], long: str) -> str:
    """The whole band at once. A bit everywhere is enough for that, so it says how much."""
    share, full = out["band"]["share"], out["full"]
    what = f"The whole band was busy {long}." if share >= CROWDED else \
        f"Something was heard all over the band {long}, in {of_100(share)}."
    jumps = sum(max(0, min(b, x["to_ms"]) - max(a, x["from_ms"])) for a, b in full
                for x in out["names"] if x["kind"] == "hopping")
    why = "This box itself was sending much then." if out["band"]["own"] else \
        "It may have been Bluetooth." if 2 * jumps >= sum(b - a for a, b in full) else \
        "We cannot say why."
    return f"{what} {why}"


def _busy_channels(out: Dict[str, Any], own: Optional[int],
                   other: Sequence[Dict[str, Any]]) -> List[str]:
    """The Wi-Fi channels with much on them. They overlap, so of neighbours only the busiest; and
    none where something else was named."""
    listened, told, said = out["looked"]["seconds"] - out["looked"]["silent"], [], []
    for row in sorted(out["busy"]["wifi"], key=lambda r: (-r["seconds"], -r["busy"])):
        channel, ran = row["channel"], round(row["seconds"] * listened)
        spots = [2400 + n for n in wifi_spots(channel)]
        covered = max((sum(x["lo"] <= n <= x["hi"] for n in spots) / len(spots)
                       for x in other), default=0.0)
        if ran < MUCH or any(abs(channel - x) < 4 for x in told) \
                or covered >= .5 or covered and row["busy"] < covered + .1:
            continue
        told.append(channel)
        said.append(f"{'Your Wi-Fi channel' if channel == own else 'Wi-Fi channel'} {channel} was "
                    f"busy in {ran} of {listened} seconds.")
    return said


def _ordinary(out: Dict[str, Any], own: Optional[int]) -> str:
    named = {x["name"] for x in out["names"] if x["kind"] == "wifi"}
    there = [r for r in out["busy"]["wifi"] if f"Wi-Fi, channel {r['channel']}" in named]
    if not there:
        return "Hardly anything strong was heard" + (
            ", but the recording is very short." if out["looked"]["seconds"] < SHORT else ".")
    top = max(there, key=lambda r: r["busy"])
    your = "your Wi-Fi channel" if top["channel"] == own else "Wi-Fi on channel"
    return (f"Nothing stood out. The busiest was {your} {top['channel']}, in "
            f"{of_100(top['busy'])}.")


def _repeat(r: Dict[str, Any], own: Optional[int]) -> str:
    every = f"{r['every_s']:.2f}".rstrip("0").rstrip(".")
    words = (f"Something came every {every} seconds {_place(r['lo'], r['hi'])}. It was heard "
             f"{r['met']} of {r['rounds']} times.")
    if r["met"] < .8 * r["rounds"]:
        words += " It is so short that many looks miss it, so it may come more often."
    if own is not None:
        spots = wifi_spots(own)
        inside = sum(r["lo"] <= 2400 + n <= r["hi"] for n in spots)
        if inside >= 11 and r["hi"] - r["lo"] <= 24:
            words += " That is the place of your Wi-Fi: it can be a device of yours, or this box."
    return words


def _event(e: Dict[str, Any]) -> str:
    how = "busier" if e["after"] > e["before"] else "calmer"
    return (f"{clock(e['ms'])}: {how} {_place(e['lo'], e['hi'])} "
            f"({air_words.channels_text(e['lo'], e['hi'])}), from "
            f"{round(100 * e['before'])} to {of_100(e['after'])}.")


def _users(air: Dict[str, Any]) -> str:
    def points(share: float) -> str:
        n = round(100 * share)
        return str(n) if n else "less than 1"
    parts = [f"{points(x['share'])} for {x['name']}" for x in air["own"][:3]]
    parts.append(f"{points(air['others'])} for others")
    parts[0] = parts[0].replace(" for", " of 100 parts for", 1)
    words = (f"Of the time on channel {air['channel']} the USB adapter counted "
             f"{', '.join(parts[:-1])}{' and ' if parts[1:] else ''}{parts[-1]}. In "
             f"{points(air['free'])} nobody was heard.")
    if air["untimed"]:
        words += f" The length of {air['untimed']} of {air['frames']} frames is not known."
    return words


def _looked(out: Dict[str, Any]) -> str:
    looked = out["looked"]
    words = f"The box looked {looked['rate']:g} times a second" if looked["rate"] else \
        "The box looked about once a second"
    if looked["silent"]:
        words += f", but not for {looked['silent']} of {looked['seconds']} seconds" \
            + ("," if looked["longest_s"] and not out["repeats"] else "")
    if out["repeats"]:
        return f"{words}. Weak and far senders do not show."
    if looked["longest_s"] is None:
        return f"{words}: too few looks in all to find something that comes back regularly."
    return (f"{words} and found nothing that comes back regularly every {looked['shortest_s']:g} "
            f"to {looked['longest_s']} seconds. Weak, far and very short senders do not show.")


# --------------------------------------------------------------------------- two recordings
def compared(out: Dict[str, Any], first: Dict[str, Any], second: Dict[str, Any]) -> Dict[str, Any]:
    """The words of ``air_study.compare``."""
    said: List[str] = []
    a, b = first["own_channel"], second["own_channel"]
    if a and b and a != b:
        said.append(f"Your Wi-Fi was on channel {a} in the first recording and on channel {b} in "
                    "the second.")
    for busier, how in ((True, "busier"), (False, "calmer")):
        rows = [r for r in out["wifi"] if r["clear"] and (r["after"] > r["before"]) == busier]
        for group in _groups(rows):
            top = max(group, key=lambda r: abs(r["after"] - r["before"]))
            channels = _list([r["channel"] for r in group])
            said.append(
                f"{channels[0].upper()}{channels[1:]} {'was' if len(group) == 1 else 'were'} "
                f"clearly {how} in the second recording: channel {top['channel']} went from "
                f"{round(100 * top['before'])} to {of_100(top['after'])}.")
    if not any(r["clear"] for r in out["wifi"]):
        said.append("No Wi-Fi channel was clearly busier or calmer in the second recording.")
    lengths = [round(x["seconds"]) for x in (first, second)]
    more = said[1:MORE_MAX] + [
        f"This compares {lengths[0]} and {lengths[1]} seconds. Other minutes can be different."]
    return {"sentence": said[0], "more": more}


def _groups(rows: Sequence[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    """Neighbouring channels together: they overlap, so one sender changes several."""
    out: List[List[Dict[str, Any]]] = []
    for r in rows:
        if out and r["channel"] == out[-1][-1]["channel"] + 1:
            out[-1].append(r)
        else:
            out.append([r])
    return out


__all__: Tuple[str, ...] = ("calmest", "clock", "compared", "of_100", "told")
