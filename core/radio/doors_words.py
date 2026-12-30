# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors: every sentence about them, in one place.

The live part, the scan module, its findings, the report, the panel and the page all say the
same thing about a hotspot, because none of them writes a sentence: they take the entry that
:func:`entry` makes and draw it. What stands here never sends anybody into a hotspot and never
speaks of typing a password: whoever imitates a device waits for exactly that. The name of a
hotspot is foreign text; it stands in its own field and in no sentence.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, List, Mapping, Optional, Sequence

from core import adapters, bands, ears_words
from core.device_kinds import called
from core.radio import files
from core.radio.doors_rules import FORMER, LEVELS, PEOPLE, Door
from core.radio.doors_runs import key_of
from core.radio.protocol import text

HEADLINE = 34                              # letters that a headline may have
GOOD_FOR = 26 * 3600.0                     # so long a look stands: a nightly scan, some slack
ROUND = 2                                  # seconds that an ear should stay on each channel
OFTEN = 3                                  # heard in so many scans: it is no accident
SHARERS = PEOPLE[:2]                       # phones and computers: their owner opens it

SMART = "Smart devices do this by themselves when they cannot reach the Wi-Fi."
SHARED = "Phones and laptops do this when somebody shares their internet."
OPEN = {True: "Without a password, anybody nearby can get at the device, past your router.",
        False: "It asks for a password. Whether that is still the factory's cannot be heard.",
        None: "Whether it asks for a password was not heard."}
UNPLUG = ("Unplug it and watch the Wi-Fi list on your phone. Its hotspot goes away? Plug it in "
          "again, nearer to the router. It stays? Then it is not from this device: leave it "
          "alone.")
UNPLUG_EACH = ("Unplug them one after the other and watch the Wi-Fi list on your phone. The "
               "hotspot goes away? Then it was from the last one: plug that in again, nearer to "
               "the router. It stays? Then it is from none of them: leave it alone.")
# A phone shows no hidden name, so there it would always seem to be away.
UNPLUG_HIDDEN = ("Its name is hidden, so a phone does not show it. Unplug {} and listen again. "
                 "Is the hotspot still heard? Then it is not from {}: leave it alone.")
SWITCH_OFF = ("Not needed? Switch the hotspot off in the device's settings. To rule out an "
              "imitation, unplug the device: its hotspot must go away from the Wi-Fi list on "
              "your phone.")
CHOOSE_AGAIN = "Choose your Wi-Fi again in its app or settings, and let it forget the other one."
_MADE = "Its radio address is made from the one of this device."
SIGNS = {                                  # the signs of core.radio.doors_rules
    "next": _MADE, "marked": _MADE, "before": _MADE,
    "same": "It uses the address of this device.",
    "named": "It is named like the device.",
    "missing": "The device did not answer that scan of your network.",
    "silent": "It was asked once more and did not answer.",
    "answers": "It answered when it was asked once more.",
    "searching": "The device was heard looking for a Wi-Fi.",
    "joined": "The device was in your network at the same time.",
    "answered": "The device answered that scan as well.",
    "channel": "The device has one radio, and this hotspot is on another channel than your "
               "Wi-Fi: it cannot be on both.",
    "strength": "The hotspot and the device were heard with very different strength: they "
                "hardly stand in one place.",
    "other": "The device was heard exchanging data with that access point."}
_LOOKED = {"missing", "silent", "answers", "searching", "joined", "answered", "other"}
_NOBODY = "Between scans nobody listens"
_BETWEEN = {
    "none": f"{_NOBODY}. Needs the radio addition on the board.",
    "version": f"{_NOBODY}. The radio addition on the board belongs to another version of "
               "Sentinel.",
    "silent": f"{_NOBODY}: the board is silent.",
    "board": f"{_NOBODY}: no sensor board.",
    "off": f"{_NOBODY}: switched off in the settings.",
    "fault": f"{_NOBODY}: the addition was switched off because the board restarted.",
    "new": "The board was just connected. It begins to listen in a moment."}


def cut(name: Any, room: int = 40) -> str:
    """One line of printable letters, at most ``room`` of them."""
    line = text(str(name or ""), 400)
    return line if len(line) <= room else line[:room - 1].rstrip() + "…"


def name_of(device: Any) -> str:
    """What to call a device. One without a name of its own is called after its kind, like all
    its brothers: there the end of its address tells which one it is."""
    name = getattr(device, "name", "")
    if not getattr(device, "named", False) and name == called(device.kind, device.vendor):
        end = f" .{device.ip.rpartition('.')[2]}" if "." in device.ip else \
            f" {device.mac[-5:]}" if device.mac else ""
        return cut(name, 40 - len(end)) + end
    return cut(name) or "A device"


def day(at: float, now: Optional[float] = None) -> str:
    """"12 Nov", with the year when it is not this one. The box's own time."""
    try:
        then = datetime.fromtimestamp(at)
        year = (datetime.fromtimestamp(now) if now else datetime.now()).year
    except (ValueError, OverflowError, OSError):
        return "a day that is not known"
    return f"{then.day} {then:%b}" + ("" if then.year == year else f" {then.year}")


# --------------------------------------------------------------------------- one door
def entry(door: Door, *, first: float, last: float, seen: int = 0, looks: int = 0,
          now: bool = False, back: Optional[float] = None, minutes: int = 0,
          pushed: bool = False) -> dict:
    """A door as the view, the record of a scan and the report carry it, with its texts."""
    device, spot = door.device, door.spot
    one_of = [name_of(d) for d in door.one_of]
    return {
        "id": key_of(door), "kind": door.kind, "where": door.where, "sure": door.sure,
        "open": spot.open, "imitated": door.imitated, "level": door.level,
        "device": {"key": device.key, "name": name_of(device), "mac": device.mac,
                   "ip": device.ip, "kind": device.kind} if device else None,
        "one_of": one_of, "ssid": text(spot.ssid), "bssid": spot.bssid,
        "channel": spot.channel or None, "rssi": spot.rssi, "now": now, "first": first,
        "last": last, "seen": seen, "looks": looks, "back": back, "users": door.users,
        "title": _title(door, one_of), "means": _means(door, last), "todo": _todo(door, seen),
        "why": _why(door, one_of, minutes, pushed), "guests": _guests(door.users, now)}


def _title(door: Door, one_of: Sequence[str]) -> str:
    if door.kind == "elsewhere":
        return f"{name_of(door.device)} was heard on another Wi-Fi"
    tail = ", without a password" if door.spot.open else ""
    who = f"One of {len(one_of)} devices" if one_of else name_of(door.device)
    verb = "offers" if door.where == "beside" else "opened" if door.sure else "probably opened"
    if door.imitated and door.where == "beside":
        verb = "maybe offers"
    return f"{who} {verb} its own hotspot{tail}"


def _means(door: Door, last: float) -> str:
    if door.kind == "elsewhere":
        return "What it sends goes through a Wi-Fi that is not known to be yours."
    beside = door.where == "beside"
    if door.imitated:
        said = "Either it always offers a hotspot, or somebody imitates it." if beside else \
            "Either it cannot reach the Wi-Fi, or somebody imitates it."
    elif getattr(door.device, "kind", "") in SHARERS:
        said = SHARED
    elif beside:
        said = "Printers, TVs and some switches always offer a hotspot. Or somebody imitates it."
    else:
        said = SMART
    # A printer's "DIRECT-..." is beside the Wi-Fi by its name, also while the printer sleeps.
    if beside and {"joined", "answers"} & set(door.signs):
        said = f"It was in your network at the same time. {said}"
    said = f"{said} {OPEN[door.spot.open]}"
    if door.where == "back":
        said += " It answers in your network again."
    if door.former:
        said += f" It was last in your network on {day(door.device.last_seen, last)}. Does " \
                "somebody else have it now?"
    return said


def _todo(door: Door, seen: int) -> str:
    if door.kind == "elsewhere":
        return CHOOSE_AGAIN
    if getattr(door.device, "kind", "") in SHARERS:
        return "Not wanted? Switch the hotspot off on the device."
    if not door.spot.ssid:
        return UNPLUG_HIDDEN.format(*("them one after the other", "them") if door.one_of else
                                    ("the device", "this device"))
    if door.one_of:
        return UNPLUG_EACH
    if door.where == "beside":
        return SWITCH_OFF
    often = " It happens often: the Wi-Fi may be too weak in its place." if seen >= OFTEN else ""
    return UNPLUG + often


def _why(door: Door, one_of: Sequence[str], minutes: int, pushed: bool) -> str:
    if one_of:
        names = " or ".join((", ".join(one_of[:-1]), one_of[-1]))
        return f"Which one? {names}: their addresses are too much alike."
    said = [f"The device answered when the scan began. Its hotspot was heard {minutes} min later."
            if s == "answered" and minutes else SIGNS[s] for s in door.signs if s in SIGNS]
    if not _LOOKED & set(door.signs):
        said.append("This time nobody has looked whether the device is still in your "
                    "network.")
    if pushed:
        said.append("The device stopped answering while the scan checked its ports. The scan "
                    "may have pushed it off.")
    return " ".join(dict.fromkeys(said))


def _guests(users: int, now: bool) -> str:
    """How many use the hotspot, never who. In the past, unless the board hears it now."""
    if not users:
        return ""
    return f"1 device {'is' if now else 'was'} using it." if users == 1 else \
        f"{users} devices {'are' if now else 'were'} using it."


# --------------------------------------------------------------------------- all of them
def headline(doors: Sequence[Mapping]) -> str:
    """For one door or more. The panel's list shows only the first 15 letters: they say it."""
    if len(doors) > 1:
        n = sum(d["open"] is True for d in doors)
        if n:
            return f"{n} open hotspot{'s' if n > 1 else ''}, {len(doors)} in all"
        return f"{len(doors)} side doors" if any(d["kind"] == "elsewhere" for d in doors) \
            else f"{len(doors)} hotspots of your devices"
    d = doors[0]
    head = "On another Wi-Fi" if d["kind"] == "elsewhere" else \
        "Open hotspot" if d["open"] else "Hotspot"
    if d["one_of"]:
        return f"{head}: one of {len(d['one_of'])} devices"
    head += ": " if certain(d) else ", maybe "
    return head + cut(d["device"]["name"], HEADLINE - len(head))


def certain(d: Mapping) -> bool:
    """May the name of the device stand there without a "probably"?"""
    return d["kind"] == "elsewhere" or d["sure"] or d["where"] == "beside" and not d["imitated"]


def _worst(doors: Sequence[Mapping]) -> str:
    return min((d["level"] for d in doors), key=LEVELS.index, default="warn")


def _could_not(problem: str, scan: str = "The last scan") -> str:
    """Why a scan did not listen: the step's own reason, up to its first full stop."""
    reason = cut(problem.split(". ")[0], 120).rstrip(".")
    return f"{scan} could not listen: {reason}." if reason else f"{scan} could not listen."


def not_checked(problem: str) -> str:
    """The same for a scan that speaks about itself. ``problem`` "": none of its steps listens."""
    return _could_not(problem, "This scan") if problem else \
        "No step of this scan could listen to Wi-Fi."


def _on_one_channel(checked: Mapping) -> Optional[int]:
    channels, five = checked.get("channels"), checked.get("five") or []
    been = [*channels, *five] if isinstance(channels, list) else []
    return been[0] if len(been) == 1 else None


def _thorough(checked: Mapping) -> bool:
    """Did it listen to every channel of 2.4 GHz, and long enough on each? When it was on 5 GHz
    too, its time was divided among more of them. A search alone is too short a look."""
    seconds, state = checked["seconds"], ears_words.of(checked)
    count = 13 + (len(checked.get("five") or ()) if state["5"] == ears_words.LISTENED else 0)
    return checked["channels"] == "all" and state["2.4"] == ears_words.LISTENED \
        and (seconds is None or seconds >= ROUND * count)


def _only_searched(checked: Mapping) -> bool:
    return ears_words.LISTENED not in ears_words.of(checked).values()


def picture(doors: List[dict], checked: Optional[Mapping], known: int, *, ready: bool = True,
            listened: bool = True, problem: str = "", live: Optional[Mapping] = None,
            burst: Optional[Mapping] = None, earlier: Sequence[Mapping] = (),
            question: Optional[Mapping] = None, now: float) -> dict:
    """{state, why, headline, level}: the one thing to know. ``checked``, ``live``, ``earlier``
    and ``question`` (``unknown_point``) as in the view; ``problem``: why no scan could listen,
    when none ever did (``listened`` False)."""
    def say(head: str, level: str = "none", why: str = "", state: str = "ok") -> dict:
        return {"state": state, "why": why, "headline": head, "level": level}

    if not ready:
        return say("Reading the scans", why="The saved scans are being read.", state="waiting")
    if not known:
        return say("No known devices yet", state="waiting",
                   why="No scan has found your devices yet. Scan your network first: then the "
                       "box can tell which hotspots are yours.")
    deaf = _deaf(checked) if checked else ""
    # Many at once are one story, but no story makes a door smaller that is surely open.
    if burst and (burst["kind"] == "many" or _worst(doors) != "bad"):
        n, kind = burst["count"], burst["kind"]
        many = f"{n} hotspot{'' if n == 1 else 's'}"
        return say(f"{many}, your router was away", "note") if kind == "router" else \
            say(f"{many} at once: imitation?", "warn", deaf) if kind == "copies" else \
            say(f"{many} of your devices", _worst(doors), deaf)
    if doors:
        return say(headline(doors), _worst(doors), deaf)
    if question:
        return say("Is this access point yours?", "note", deaf)
    board = (live.get("channel") if live.get("state") == "on" else None) or live.get("five") \
        if live else None
    if not listened or not checked:
        if back := just_back(checked, earlier):
            return say(_seen_back(back), why="No scan has listened to Wi-Fi yet.")
        if board:
            return say(f"Channel {board}: none", why="No scan has listened to Wi-Fi yet.")
        if problem:
            return say("Not checked", why=_could_not(problem), state="unavailable")
        return say("Not listened yet", why="No scan has listened to Wi-Fi yet.", state="waiting")
    if deaf:
        return say("Not at home? Own Wi-Fi not heard", why=deaf) if checked["networks"] else \
            say("Heard no Wi-Fi at all", "warn", deaf)
    return _nothing(checked, board, now, earlier, say)


def _deaf(checked: Mapping) -> str:
    """Why the newest scan proves nothing about the hotspots here, "" when it does."""
    if not checked["networks"]:
        return "The last search found no Wi-Fi network at all." if _only_searched(checked) else \
            "The last scan heard no Wi-Fi. Unplug the USB adapter and plug it in again."
    return "" if checked["own_heard"] else \
        "Your own Wi-Fi was not heard. Is the router on, and the box at home?"


def _nothing(checked: Mapping, board: Optional[int], now: float, earlier: Sequence[Mapping],
             say) -> dict:
    """No door: how much that means depends on how well the newest scan listened."""
    problem, one = checked["problem"], _on_one_channel(checked)
    if problem:
        return say("Not checked", why=_could_not(problem))
    silent = [d for d in earlier if d["kind"] == "hotspot" and d["level"] != "note"
              and not d["back"] and now - d["last"] <= FORMER]
    if silent:                                   # nobody has seen its device back since
        name = silent[0]["device"]["name"] if silent[0]["device"] else \
            f"one of {len(silent[0]['one_of'])}"
        head = "Not heard again: "
        return say(head + cut(name, HEADLINE - len(head)),
                   why="That does not prove that its hotspot is closed.")
    # A clock that is wrong by days must not make an old look a new one: abs().
    good = _thorough(checked) and abs(now - checked["at"]) <= GOOD_FOR
    if back := just_back(checked, earlier):
        return say(_seen_back(back), "good" if good else "none")
    if good:
        return say("None heard, all channels", "good")
    if board or one:
        return say(f"Channel {board or one}: none")
    verb = "Searched" if _only_searched(checked) else "Listened"
    return say(f"{verb} {day(checked['at'], now)}")


def just_back(checked: Optional[Mapping], earlier: Sequence[Mapping]) -> Optional[Mapping]:
    """The door that the newest scan, or the board after it, did hear, and whose device came
    back since. Then "none heard" would be wrong. ``earlier``: the newest first."""
    d = earlier[0] if earlier else None
    return d if d and d["back"] and d["device"] and (
        not checked or d["last"] >= checked["at"]) else None


def _seen_back(d: Mapping) -> str:
    head = "Seen back: "
    return head + cut(d["device"]["name"], HEADLINE - len(head))


def none_words(checked: Optional[Mapping], known: int) -> str:
    """The sentence when nothing was heard: for how many devices, how long and where. "" when
    no scan has listened."""
    if not checked:
        return ""
    none = "" if not checked["networks"] or not known else \
        f"No hotspot of your {'one' if known == 1 else known} known " \
        f"device{'' if known == 1 else 's'} was heard. "
    return f"{none}{how(checked)}."


def how(checked: Mapping) -> str:
    """"Listened for 2 min 30 s over all 2.4 GHz channels": as much of it as is known, and where
    it only looked for networks."""
    seconds, state = files.number(checked.get("seconds")), ears_words.of(checked)
    two, five = checked.get("channels"), checked.get("five") or []
    ears = []
    if two == "all":
        ears.append("over all 2.4 GHz channels")
    elif isinstance(two, list) and two:
        ears.append(f"on {_channels(two)}")
    if five and state["5"] == ears_words.LISTENED:
        ears.append(f"on {_channels(five)}" + ("" if len(five) == 1 else " of 5 GHz"))
    only = " only" if len(ears) == 1 and two != "all" else ""
    looked = " and ".join(b for b in bands.BANDS if state[b] == ears_words.SEARCHED)
    if _only_searched(checked):
        return f"Looked for networks on {looked or 'no band'} GHz, but could not listen"
    return "Listened" + (f" for {_long(seconds)}" if seconds else "") \
        + (f" {' and '.join(ears)}{only}" if ears else "") \
        + (f", and looked for networks on {looked} GHz" if looked else "")


def _channels(channels: Sequence[int]) -> str:
    """"channel 6", "channels 1, 6 and 11", "25 channels"."""
    if len(channels) == 1:
        return channel_words(channels[0])
    if len(channels) > 6:
        return f"{len(channels)} channels"
    names = [str(c) for c in channels]
    return f"channels {', '.join(names[:-1])} and {names[-1]}"


def channel_words(number: int) -> str:
    """"channel 6" as ever, and "channel 36 (5 GHz)"."""
    return bands.words(number) if bands.band(number) == "5" else f"channel {number}"


def _long(seconds: float) -> str:
    minutes, rest = divmod(round(seconds), 60)
    return " ".join(([f"{minutes} min"] if minutes else [])
                    + ([f"{rest} s"] if rest or not minutes else []))


# --------------------------------------------------------------------------- around the doors
def burst(kind: str, count: int, at: float) -> dict:
    """Many hotspots at once are one story: ``router`` (it was away), ``copies``, ``many``."""
    level = "note" if kind == "router" else "warn"
    one = count == 1
    title, means, todo = {
        "router": (f"{count} device{'' if one else 's'} opened "
                   f"{'a hotspot' if one else 'hotspots'} while your router was away",
                   "Most close by themselves.", ""),
        "copies": (f"{count} hotspots with addresses of your devices",
                   "So many at once is not normal: probably somebody imitates your devices.",
                   "Leave these hotspots alone."),
        "many": (f"{count} of your devices opened their own hotspots",
                 "They probably cannot reach your Wi-Fi.",
                 "Was the name or the password of your Wi-Fi changed?")}[kind]
    return {"kind": kind, "count": count, "at": at, "level": level, "title": title,
            "means": means, "todo": todo}


def question(count: int) -> str:
    """Several of ours use an access point that nobody has called ours."""
    who = "1 of your devices uses" if count == 1 else f"{count} of your devices use"
    return f"{who} an access point that is not known as yours. Is it yours?"


def between(state: str, channel: Optional[int] = None, five: Optional[int] = None,
            why: str = "") -> str:
    """Who listens between two scans. ``state``: the ``live.state`` of the view. ``five``: the
    channel of 5 GHz on which an adapter listens all the time; without one ``why`` says what is
    in the way."""
    if state == "on":
        where = f"channel {channel}" if channel else "one channel"
        said = f"Between scans the board listens on {where} only."
        if channel != 1:
            said += " Small devices often open their hotspot on channel 1: only a scan hears that."
    else:
        said = _BETWEEN.get(state, f"{_NOBODY}.")
    if five:
        return f"{said.replace(_NOBODY, _NOBODY + ' on 2.4 GHz')} On 5 GHz a USB adapter " \
               f"listens on channel {five} only."
    return f"{said} {why or adapters.NO_EAR['5']}"
