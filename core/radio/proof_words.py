# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every sentence of the feature "Wi-Fi alarms", for the panel, the dashboard, the report and the
history. They stand only here, so that no two places tell the same thing differently.

What the words must keep: the address in a disconnect message can be forged, so it is never
called the sender ("in the name of your router"). A name from the air never stands in a
headline, a title or a sentence, only as a fact of its own, cleaned. An attack is "probable",
and "nothing seen" always stands beside how long and where the board listened.

Pure functions: they turn an :class:`Incident` of ``proof_incidents`` into what the screens
draw. Times go in as steady seconds and come out as times of day (``Around.offset``).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, replace
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

from core import deauth
from core.radio import protocol
from core.radio.proof_incidents import (ATTACK, AWAY, DEVICES, DISCONNECT, FEW, NAMES, OWN,
                                        SECOND, UNCLEAR, Incident)

YOUR_ROUTER, YOUR_POINT = "your router", "your access point"
DISTURBED = ("strong", "reserved", "unclear")      # of the jamming alarm: hardly any Wi-Fi
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

FITS, IS_IT, HEARS = "Does it fit your router?", "Is it your router?", "What the box hears"
A_SCAN = "A scan was running then. It can cause this itself."
WHY_ROUTERS = ("A router tells a device to leave when it does not accept it or when it uses "
               "another access point. The board raises an alarm from 10 such messages a second "
               "on.")
TWO_OWN = ("Two access points of yours share one name. The board reports that too. It is "
           "normal.")
NO_ROW = ("Your router numbers its messages in a way that proves nothing. Its alarms stay "
          "unproven.")

# What is in the way, or only half there.
NOT_READY = "Reading which Wi-Fi is yours."
WHICH = "The box does not know yet. Connect it to your Wi-Fi once, then it knows."
ONLY_5_GHZ = ("The board hears only 2.4 GHz. Whether your router uses that too, and on which "
              "channel, is not known.")
ONLY_5_HEARD = ("Your Wi-Fi is known on 5 GHz only, and is watched there. Whether your router uses "
                "2.4 GHz too is not known.")
NEEDS_ADDITION = ("Needs the radio addition on the board. Then alarms are checked day and "
                  "night, without a scan.")
JUST_CONNECTED = "The board was just connected."
SWITCHED_OFF = ("Alarms are only counted, because listening day and night is off. Settings, "
                "Radio, switches it on.")
NOT_ON = "The radio addition on the board is not switched on now. So alarms are only counted."
TEN_MINUTES = "The first answer needs ten minutes of listening."

# What the part answers.
CLEARED = "Cleared. What still goes on stays."
NOTHING_TO_CLEAR = "There is nothing to clear."
NOTED = "Noted. It counts as yours now. Its alarms are still checked."
NOT_IN_LIST = "This alarm is not in the list any more."
NOT_SAVED = "That could not be saved. Try again."


@dataclass(frozen=True)
class Around:
    """What a sentence needs to know besides the case."""
    now: float                             # steady seconds
    offset: float                          # the time of day minus the steady seconds
    talking: bool = True                   # can the board be heard?
    channel: Optional[int] = None          # the board's
    own_channel: Optional[int] = None      # the own network's
    jam: str = ""                          # verdict of the jamming alarm, "" = there is none
    scanning: bool = False
    whose: Callable[[str], str] = lambda mac: YOUR_ROUTER      # or YOUR_POINT
    ssid: Callable[[str], str] = lambda mac: ""                # the name of an own access point
    device: Callable[[str], str] = lambda mac: ""              # the name of an own device
    since: float = 0.0                     # when the listening began ...
    calm: float = 0.0                      # ... and when the last attack ended, if later
    not_mine: Collection[str] = ()         # access points of which the owner has said so
    # The stick for 5 GHz: is it heard, its channel, and that of the own network there
    far: Tuple[bool, Optional[int], Optional[int]] = (False, None, None)

    def epoch(self, at: float) -> int:
        return int(at + self.offset)

    def of(self, band: str) -> "Around":
        """The same for the ear of this band."""
        if band != "5":
            return self
        talking, channel, own = self.far
        return replace(self, talking=talking, channel=channel, own_channel=own)


# --------------------------------------------------------------------------- #
# numbers and times
# --------------------------------------------------------------------------- #
def stamp(epoch: float, now: float) -> str:
    """ "14:02"; on another day "Thu 22:10"; older than six days "22 Dec"."""
    try:
        then, today = time.localtime(epoch), time.localtime(now)
    except (OverflowError, ValueError, OSError):
        return "?"
    clock = f"{then.tm_hour:02d}:{then.tm_min:02d}"
    if then[:3] == today[:3]:
        return clock
    if abs(now - epoch) < 6 * 86400:
        return f"{_DAYS[then.tm_wday]} {clock}"
    return f"{then.tm_mday} {_MONTHS[then.tm_mon - 1]}"


def _seconds(epoch: float) -> str:
    then = time.localtime(epoch)
    return f"{then.tm_hour:02d}:{then.tm_min:02d}:{then.tm_sec:02d}"


def lasted(seconds: float) -> str:
    """ "40 s", "4 min", "1 h 12 min"."""
    seconds = max(1, int(seconds))
    if seconds < 60:
        return f"{seconds} s"
    hours, minutes = divmod(seconds // 60, 60)
    return f"{minutes} min" if not hours else f"{hours} h {minutes} min" if minutes and \
        hours < 24 else f"{hours} h"


def number(n: int) -> str:
    """ "412", and from a thousand on "63k"."""
    return str(n) if n < 1000 else f"{n // 1000}k"


def _big(word: str) -> str:
    return word[:1].upper() + word[1:]


def _short(at: float, a: Around) -> str:
    return stamp(at + a.offset, a.now + a.offset)


# --------------------------------------------------------------------------- #
# signs
# --------------------------------------------------------------------------- #
def _sign(key: str, fits: Optional[bool], short: str, long: str) -> Dict[str, Any]:
    return {"key": key, "fits": fits, "short": short, "long": long}


def signs(judged: Mapping[str, Any], names: Sequence[str], whose: str = YOUR_ROUTER
          ) -> List[Dict[str, Any]]:
    """What the kept messages show: does it fit the own access point? ``judged``: the numbers
    of a verdict; ``names``: the signs of ``core.deauth`` that speak against it."""
    compared, odd = judged.get("compared") or 0, judged.get("odd") or 0
    weaker, out = judged.get("weaker"), []
    row = "Every radio numbers its messages. "
    if deauth.NUMBERS in names and odd < 5:         # one number again and again, or too many
        out.append(_sign("numbers", False, "Numbers: wrong",
                         f"{row}These numbers do not continue {whose}'s count."))
    elif compared < 5:
        out.append(_sign("numbers", None, "Numbers: too few",
                         "Too few messages to compare their numbers."))
    else:
        fitting = compared - odd
        rest = f", {odd} do not" if odd else ""
        if odd >= 5 and deauth.NUMBERS not in names:
            out.append(_sign("numbers", None, "Numbers: not known",
                             f"How {whose} numbers its messages is not known yet."))
        else:
            out.append(_sign("numbers", odd < 5 and deauth.NUMBERS not in names,
                             f"Numbers: {fitting} of {compared}",
                             f"{row}{fitting} of {compared} continue {whose}'s count{rest}."))
    if weaker is None:
        out.append(_sign("strength", None, "Strength unknown",
                         "Their strength could not be compared."))
    elif deauth.STRENGTH in names:
        gap = _louder(weaker)
        out.append(_sign("strength", False, gap, f"They arrived {gap} than {whose}."))
    elif 5 <= abs(weaker) < 10:
        gap = _louder(weaker)
        out.append(_sign("strength", True, gap, f"They arrived only {gap} than {whose}."))
    elif abs(weaker) < 5:
        out.append(_sign("strength", True, "Same strength",
                         f"They arrived about as strong as {whose}."))
    else:
        out.append(_sign("strength", True, "Usual strength",
                         f"They arrived as strong as such messages of {whose} usually do."))
    return out + _two_senders(names, whose)


def _louder(weaker: int) -> str:
    return f"{abs(weaker)} dB {'quieter' if weaker > 0 else 'louder'}"


def _two_senders(names: Sequence[str], whose: str) -> List[Dict[str, Any]]:
    out = []
    if deauth.EVERYBODY in names:
        out.append(_sign("everybody", False, "Sent to all at once",
                         "They were sent to all devices at once."))
    if deauth.CLOCKS in names:
        out.append(_sign("clocks", False, "Two clocks at once",
                         f"Two clocks run under {whose}'s address."))
    if deauth.TOO_MANY in names:
        out.append(_sign("too_many", False, "Too many calls",
                         "More calls came than one access point sends."))
    return out


def reasons(judged: Mapping[str, Any], names: Sequence[str]) -> str:
    """What does not fit, for the middle of a sentence: "10 of 32 do not continue its count,
    they arrived 17 dB louder"."""
    odd, weaker, out = judged.get("odd") or 0, judged.get("weaker"), []
    if deauth.NUMBERS in names:
        out.append(f"{odd} of {judged.get('compared') or odd} do not continue its count"
                   if odd >= 5 else "their numbers do not continue its count")
    if deauth.STRENGTH in names and weaker is not None:
        out.append(f"they arrived {_louder(weaker)}")
    if deauth.EVERYBODY in names:
        out.append("they were sent to all devices at once")
    if deauth.CLOCKS in names:
        out.append("two clocks run under its address")
    if deauth.TOO_MANY in names:
        out.append("more calls came than one access point sends")
    return ", ".join(out)


# --------------------------------------------------------------------------- #
# the cases
# --------------------------------------------------------------------------- #
_NO_PASSWORD_NOW = "Do not type your Wi-Fi password anywhere now."
_LATER = "WPA3 or PMF in the router: most devices then ignore this."


def case(i: Incident, a: Around) -> dict:
    """The case as the screens show it."""
    a = a.of(i.band)
    on = i.running(a.now) and a.talking
    plain = a.whose(i.source) if i.source else YOUR_ROUTER
    whose = f"{plain} on 5 GHz" if i.band == "5" else plain
    title, sheet, words, do = {DISCONNECT: _disconnect, SECOND: _second, AWAY: _gone,
                               NAMES: _names, DEVICES: _devices}[i.kind](i, a, on, whose)
    runs = on and i.kind == DISCONNECT and i.verdict == ATTACK
    asks, rows = _asks(i, a, plain)
    # A scan makes the own router send such messages; it copies no router and forges nothing.
    notes = [A_SCAN] if i.scan and i.kind == DISCONNECT and i.verdict != ATTACK else []
    if i.lost:
        notes.append(f"We stopped hearing at {_short(i.last, a)}.")
    return {"id": i.id, "kind": i.kind, "verdict": i.verdict, "level": i.level, "on": on,
            "runs": runs, "first": a.epoch(i.first), "last": a.epoch(i.last), "count": i.count,
            "source": i.source, "band": i.band,
            "title": title, "when": "" if runs else _when(i, a, on),
            "sheet": sheet, "words": words, "do": do, "asks": asks, "signs": rows,
            "facts": _facts(i, a, on), "notes": notes,
            "mine": i.source if i.kind == SECOND and not i.how and i.source not in a.not_mine
            else ""}


def title(i: Incident) -> str:
    """Its name in a list; it never changes with the time."""
    if i.kind == DISCONNECT:
        return "Probably an attack on your Wi-Fi" if i.verdict == ATTACK else "Unclear alarm"
    if i.kind == SECOND:
        return "Your Wi-Fi name is used by many" if i.how == "many" else \
            "Second Wi-Fi with your name"
    if i.kind == NAMES:
        return "Many new Wi-Fi names at once"
    if i.kind == DEVICES:
        return "Many alarms about your devices"
    # "rest": the others are there, or the Pi is connected. The Pi may be back a few seconds before
    # the board hears it: what the history called "Your Wi-Fi is gone" keeps that name.
    if i.judged.get("rest") and not (i.ended is not None and i.told):
        return "An access point is not heard" if i.ended is None else "Access point was gone"
    return "Your Wi-Fi is gone" if i.ended is None else "Your Wi-Fi was gone"


def _when(i: Incident, a: Around, on: bool) -> str:
    first = _short(i.first, a)
    if i.kind == AWAY and i.ended is None:
        return f"since {first}"
    if on:
        return f"since {first}" if i.how == "many" else f"now, since {first}"
    if i.ended is None and not a.talking:  # nobody knows whether it is over
        return f"last heard {_short(i.last, a)}"
    return f"{first}, {lasted(i.last - i.first)}"


def _disconnect(i: Incident, a: Around, on: bool, whose: str) -> Tuple[str, str, str, str]:
    if i.verdict == ATTACK and on:
        return title(i), "Attack", (
            f"Probably somebody throws devices off your Wi-Fi, in the name of {whose}. The box "
            "cannot say who or where."), (
            f"{_NO_PASSWORD_NOW} Later switch on WPA3 or PMF in the router: most devices then "
            "ignore this.")
    if i.verdict == ATTACK:
        return title(i), "Attack", (
            f"Probably somebody threw devices off your Wi-Fi, in the name of {whose}. The box "
            "cannot say who or where."), (
            f"Did a page ask for your Wi-Fi password then? Change it. {_LATER}")
    if i.apart:
        odd = i.judged.get("odd") or 0
        some = f"{odd} of {i.judged.get('compared') or odd}" if odd >= 5 else "Some"
        return title(i), "Unclear", (
            f"{some} messages in the name of {whose} do not fit it. That can be an attack, but "
            "it is not proven."), (
            "If devices lost the Wi-Fi then, check with a scan when it happens again.")
    return title(i), "Unclear", ("Too little was heard to say who it was." if _looked(i) else
                                 "The board only counted these messages, so nobody can say who "
                                 "sent them."), \
        "Nothing now. If it comes again, check with a scan."


def _looked(i: Incident) -> bool:
    """Did anybody look at the messages themselves, or try to?"""
    return bool(i.judged) or i.asked_too_late or i.tried > 0


def _devices(i: Incident, a: Around, on: bool, whose: str) -> Tuple[str, str, str, str]:
    whom = f"{i.many} of your devices" if i.many > 1 else "one of your devices"
    return title(i), "Your devices", (
        f"Many disconnect messages came in the name of {whom}. Devices send some when they leave, "
        "but seldom so many. Who sent these was not checked."), \
        "Look whether your devices are still connected."


def _second(i: Incident, a: Around, on: bool, whose: str) -> Tuple[str, str, str, str]:
    sheet = "Second Wi-Fi"
    if i.how == "same_address":
        surely = "Probably" if i.verdict == ATTACK else "Perhaps"
        return title(i), sheet, f"{surely} somebody copies {whose}: same name, same address.", \
            f"{_NO_PASSWORD_NOW} Look who set it up."
    if i.how == "many":
        return title(i), sheet, (
            f"{max(i.many, 4)} unknown access points use the name of your Wi-Fi. In a large "
            "network that is normal."), ""
    if i.verdict == ATTACK:
        return title(i), sheet, (
            "An unknown access point uses the name of your Wi-Fi and wants no password."), \
            "Do not join it, and tell the others. Look who set it up."
    if i.judged.get("beside"):
        return title(i), sheet, (
            "An access point beside yours uses the name of your Wi-Fi. It is probably yours."), \
            "Say so in the dashboard, page Radio, then it is quiet."
    return title(i), sheet, "An unknown access point uses the name of your Wi-Fi.", (
        "A repeater of yours? Say so in the dashboard, page Radio. If not: look who set it up, "
        "and use a cable for important things until then.")


def _gone(i: Incident, a: Around, on: bool, whose: str) -> Tuple[str, str, str, str]:
    sheet, big = "Wi-Fi gone", _big(whose)
    if i.ended is not None and i.lost:
        return title(i), sheet, (f"{big} was not heard any more. Then the box stopped listening "
                                 "to it, so nobody knows when it came back."), ""
    if i.ended is not None:
        new = " Its clock began anew: it was restarted, or it is another device." \
            if i.how in ("restarted", "other") else ""
        return title(i), sheet, f"{big} was away and is back.{new}", ""
    if i.judged.get("copy"):
        return title(i), sheet, (
            f"{big} is not heard, and an unknown access point uses its name."), \
            f"{_NO_PASSWORD_NOW} Look whether {whose} has power."
    if i.judged.get("jam") in DISTURBED:
        return title(i), sheet, (
            f"{big} is not heard. Something disturbs the Wi-Fi here, so the box cannot say "
            "whether it is switched off."), "See \"Jamming alarm\" on the page Radio."
    if i.judged.get("rest"):
        where = f" on channel {a.channel}" if a.channel else ""
        return title(i), "Not heard", (f"{big} is not heard any more{where}. It is switched off, "
                                       "or it uses another channel now."), \
            "Look whether it has power, if you miss it."
    return title(i), sheet, (f"{big} is not heard any more. It is probably switched off, or it "
                             "uses another channel now."), "Look whether it has power."


def _names(i: Incident, a: Around, on: bool, whose: str) -> Tuple[str, str, str, str]:
    return title(i), "Many names", "Many new Wi-Fi names at once, probably invented.", \
        "Join only networks that you know."


def _asks(i: Incident, a: Around, whose: str) -> Tuple[str, List[Dict[str, Any]]]:
    if i.kind == DISCONNECT:
        rows = signs(i.judged, i.signs, whose) if _looked(i) else []
        return FITS if rows else "", rows
    if i.kind == AWAY and i.ended is None:
        jam = i.judged.get("jam") or ""
        return HEARS, [
            _sign("own", None, f"{_big(whose)}: silent", f"{_big(whose)} is not heard."),
            _sign("others", None, "Others: were heard",
                  "Others on this channel were still heard when it fell silent."),
            _sign("jam", None, "Disturbance: yes", "Something disturbs the Wi-Fi here.")
            if jam in DISTURBED else
            _sign("jam", None, "Disturbance: no",
                  "Nothing seems to disturb the Wi-Fi here.") if jam == "clear" else
            _sign("jam", None, "Disturbance: ?",
                  "Whether something disturbs the Wi-Fi cannot be told.")]
    if i.kind != SECOND or i.how == "many":
        return "", []
    if i.how == "same_address":
        out = _two_senders(i.signs, whose)
        if deauth.NUMBERS in i.signs:
            out.append(_sign("numbers", False, "Two counts at once",
                             "Every radio numbers its messages. Here two counts run at once."))
        if deauth.STRENGTH in i.signs:
            out.append(_sign("strength", False, "Two strengths",
                             "Its calls arrive with two different strengths."))
        return IS_IT, out
    out = []
    if i.source:
        out.append(
            _sign("address", None, "Used by yours", "Your devices use it.")
            if i.judged.get("used") else
            _sign("address", None, "Address beside yours", "Its address is next to one of yours.")
            if i.judged.get("beside") else
            _sign("address", False, "Unknown address", "Its address is not one of yours."))
    if i.open is not None:
        out.append(_sign("open", False if i.verdict == ATTACK else None, "No password",
                         "It wants no password, your Wi-Fi does." if i.verdict == ATTACK
                         else "It wants no password.") if i.open else
                   _sign("open", None, "Has a password", "It has a password, like yours."
                         if i.judged.get("own_open") is False else "It has a password."))
    return IS_IT if out else "", out


def _facts(i: Incident, a: Around, on: bool) -> List[List[str]]:
    first = _short(i.first, a)
    out = [["Since", first]] if i.ended is None else [
        ["Began", first], ["Lasted", lasted(i.last - i.first)]]
    if i.band == "5":
        out.append(["Band", "5 GHz"])
    if i.kind == DISCONNECT and i.verdict == ATTACK:
        out.append(["Sender", "unknown"])
    if i.kind == DEVICES and i.many <= 1 and a.device(i.source):
        out.append(["Device", a.device(i.source)])
    name = protocol.text(i.ssid or (a.ssid(i.source) if i.source else ""))
    if name and i.kind not in (NAMES, DEVICES):
        out.append(["Network", name])
    if i.kind == SECOND and i.channel and i.how != "many":
        own = a.own_channel
        out.append(["Channel", f"{i.channel}, yours is {own}" if own and own != i.channel
                    else str(i.channel)])
    if i.kind == SECOND and i.source:
        out.append(["Address", i.source])
    if i.count and i.kind != AWAY:
        out.append(["Alarms", number(i.count)])
    if i.kind == DISCONNECT:
        out += _proof(i.checked, i.by, i.asked_too_late, a)
    return out


def _proof(checked: Optional[Tuple[float, float, int]], by: str, late: bool, a: Around
           ) -> List[List[str]]:
    if not checked:
        return [["Proof", "asked too late" if late else "none"]]
    at = checked[1]
    proof = f"scan, {_short(at, a)}" if by == "scan" else "stick" if by == "stick" else "board"
    day = stamp(at + a.offset, a.now + a.offset)
    when = _seconds(at + a.offset) if day[:1].isdigit() and ":" in day else day
    return [["Checked", f"{checked[2]} messages, {when}"], ["Proof", proof]]


# --------------------------------------------------------------------------- #
# the one row for everything the own access points sent themselves
# --------------------------------------------------------------------------- #
def router(rows: Sequence[Any], checked: Optional[Incident], scan_at: Optional[float],
           most: str, twins: int, proves_nothing: bool, a: Around, *, late: bool = False,
           judging: bool = False) -> dict:
    """``rows``: the ledger's rows of the last 24 hours (``proof_incidents.Sum``); ``checked``:
    the newest proof that an access point had sent them itself; ``scan_at``: when a scan
    proved that; ``most``: the address that most of them went to; ``twins``: alarms because two
    own access points share a name; ``late``: the board had kept nothing of the last alarm;
    ``judging``: the board keeps frames, so alarms are checked."""
    main = max(rows, key=lambda r: r.alarms - r.apart)
    whose, count = a.whose(main.source), sum(r.alarms - r.apart for r in rows)
    normal = any(r.proven for r in rows) and all(r.proven for r in rows
                                                 if r.alarms - r.apart >= FEW)
    seen, stretches = sum(r.covered for r in rows), sum(r.stretches for r in rows)
    first, last = min(r.first for r in rows), max(r.last for r in rows)
    if normal:
        name, when = _big(whose), "normal"
        words = f"{_big(whose)} sent these itself. That is normal."
    else:
        name = f"Probably {whose}"
        when = "not proven" if scan_at is None else f"a scan checked it at {_short(scan_at, a)}"
        words = f"Checked in {seen} of {stretches} ten-minute stretches: there {whose} sent " \
            "them itself. The rest is not proven." if 0 < seen < stretches else \
            f"Probably {whose} sent these itself, which is normal. " + (
            "Not all of them could be checked, so it is not proven." if judging else
            "The board only counts, and an attacker would use the same address, so it is not "
            "proven.")
    day = a.now - a.since >= 86400
    facts = [["Alarms, 24 h" if day else f"Alarms since {_short(a.since, a)}", number(count)]]
    if twins:
        facts.append(["Same name twice", number(twins)])
    if checked is None and scan_at is not None:
        facts.append(["Proof", f"scan, {_short(scan_at, a)}"])
    else:
        facts += _proof(checked.checked if checked else None, "stick" if checked
                        and checked.band == "5" else "board", late, a)
    notes, name_of = [], a.device(most) if most else ""
    if name_of:
        notes.append(f"Most went to \"{name_of}\". Perhaps it has trouble staying connected: is "
                     "its signal weak, or its password old?")
    notes.append(WHY_ROUTERS)
    if twins:
        notes.append(TWO_OWN)
    if proves_nothing and not normal:
        notes.append(NO_ROW)
    return {"id": 0, "kind": "router", "verdict": OWN if normal else UNCLEAR,
            "level": "good" if normal else "note", "on": a.talking and a.now - last <= 60,
            "runs": False, "first": a.epoch(first), "last": a.epoch(last), "count": count,
            "source": main.source, "title": name, "when": when, "sheet": _big(whose),
            "words": words, "do": "", "asks": FITS if checked else "",
            "signs": signs(checked.judged, (), whose) if checked else [], "facts": facts,
            "notes": notes, "mine": ""}


# --------------------------------------------------------------------------- #
# the one thing to know
# --------------------------------------------------------------------------- #
def headline(cases: Sequence[Mapping[str, Any]], router_: Optional[Mapping[str, Any]],
             heard_s: float, state: Mapping[str, Any], a: Around) -> Tuple[str, str]:
    """(words, level); the first that applies. ``cases`` in the order of the list; ``state``:
    ``headline`` and ``level`` of what is in the way, empty when nothing is."""
    def first(kind: str, *levels: str) -> Optional[Mapping[str, Any]]:
        return next((c for c in cases if c["kind"] == kind and c["level"] in levels), None)

    now = a.now + a.offset
    attack = first(DISCONNECT, "bad")
    if attack:
        return (attack["title"] if attack["on"] else
                f"Probably an attack, {stamp(attack['first'], now)}"), "bad"
    second, gone = first(SECOND, "bad", "warn"), first(AWAY, "warn")
    if second:
        return second["title"], second["level"]
    if gone:
        return f"Your Wi-Fi is gone since {stamp(gone['first'], now)}", "warn"
    if state.get("headline"):
        return state["headline"], state["level"]
    warn = sum(c["level"] == "warn" for c in cases)
    if warn:
        return _unclear(warn), "warn"
    if cases:
        c = cases[0]
        same = sum(x["kind"] == DISCONNECT for x in cases)
        return (_unclear(same) if c["kind"] == DISCONNECT else
                f"{c['title']}, {stamp(c['first'], now)}" if c["kind"] == AWAY and not c["on"] else
                c["title"]), "note"
    if router_ and router_["verdict"] != OWN:
        return "Probably your router, not proven", "note"
    if heard_s < 600:
        return f"Listening since {_short(max(a.since, a.calm), a)}", "none"
    hours = int(heard_s // 3600)
    return "No attack seen in " + ("1 hour" if hours == 1 else f"{min(hours, 24)} hours" if hours
                                   else f"{int(heard_s // 600) * 10} minutes"), \
        state.get("level") or "good"


def _unclear(n: int) -> str:
    return "1 unclear alarm" if n == 1 else f"{n} unclear alarms"


def heard_little(share: float) -> Dict[str, str]:
    """Too few of the router's calls arrive to say anything about attacks."""
    return {"headline": "Cannot say: heard too little", "level": "note",
            "why": f"Only {round(share * 100)} of 100 calls of your router were heard. An attack "
                   "could be missed. Put the box nearer to the router."}


def not_heard(channel: Optional[int]) -> Dict[str, str]:
    where = f" on channel {channel}" if channel else ""
    return {"headline": "Cannot say: heard too little", "level": "note",
            "why": f"Your router is not heard{where}. An attack could be missed."}


def nobody_knows(why: str) -> Dict[str, str]:
    return {"headline": "Cannot say: heard too little", "level": "note",
            "why": f"Not known whether your router is heard. {why}".strip()}


def other_channel(own: int) -> str:
    return f"Your router is on channel {own} and is not heard. Only your other access point is " \
        "watched."


def wrong_channel(own: int, board: Optional[int]) -> Dict[str, str]:
    return {"headline": f"Wrong channel: Wi-Fi {own}, board {board}", "level": "warn",
            "why": f"Your router is on channel {own}. The board hears only channel {board}, so "
                   "an attack is not noticed."}


def far(ear: Any) -> str:
    """What is watched on 5 GHz (``Ear`` of ``far_ear.py``), in a sentence."""
    if not ear.on:
        return ear.said
    if not ear.learned:
        return ("On 5 GHz it first listens for 24 hours. Until then what it finds there is a note "
                "and no alarm.")
    return f"5 GHz is watched too, on channel {ear.channel}." if ear.channel else \
        "5 GHz is watched too."


def only_5(why: str) -> str:
    return f"{why} So only 5 GHz is watched."


def limits(channel: Optional[int], far: Optional[int] = None) -> str:
    """``far``: the channel on which the stick listens now."""
    both = [str(c) for c in (channel, far) if c]
    where = f"On channel{'s' if len(both) > 1 else ''} {' and '.join(both)} only" if both else \
        "On one channel only"
    return f"{where}. A slow or careful attack can go unnoticed."


# --------------------------------------------------------------------------- #
# the history
# --------------------------------------------------------------------------- #
def event(i: Incident, a: Around) -> Tuple[str, str, str, str]:
    """(kind, level, title, detail) of the line in the history."""
    whose = (a.whose(i.source) if i.source else YOUR_ROUTER) + (
        " on 5 GHz" if i.band == "5" else "")
    if i.kind == DISCONNECT:
        why = reasons(i.judged, i.signs)
        return "attack", "bad", title(i), \
            f"Messages in the name of {whose} do not fit it: {why}."
    if i.kind == SECOND:
        where = f"Address {i.source}" if i.source else "Its address was not heard"
        return "twin", i.level, title(i), where + (f", channel {i.channel}." if i.channel
                                                   else ".")
    if i.ended is None:
        return "router_gone", "warn", title(i), f"{_big(whose)} is not heard any more."
    return "router_back", "note", "Your Wi-Fi is back", \
        f"It was gone for {lasted(i.last - i.first)}."


# --------------------------------------------------------------------------- #
# the whole view
# --------------------------------------------------------------------------- #
VIEW_CASES, VIEW_BYTES = 20, 9000


def view(cases: Sequence[dict], router_: Optional[dict], *, others: Mapping[str, int],
         cleared: Sequence[Incident], today: Mapping[str, Any], heard_s: float,
         hindrance: Mapping[str, Any], why: str, can_clear: bool, a: Around) -> dict:
    """What every screen reads (designs/proof.md, 2.1). ``hindrance``: state, why, headline and
    level of what is in the way, {} for nothing; ``why``: what is only half there."""
    words, level = headline(cases, router_, heard_s, hindrance, a)
    state = hindrance.get("state") or "ok"
    if state == "ok" and level == "none" and words.startswith("Listening"):
        why = why or TEN_MINUTES
    shown, room = [], VIEW_BYTES
    for c in cases[:VIEW_CASES]:           # every open page gets the whole view
        room -= _size(c)
        if shown and room < 0:
            break
        shown.append(c)
    unsure = [router_] if router_ else []
    unsure += [c for c in shown if c["kind"] in (DISCONNECT, SECOND)]
    return {"state": state, "why": hindrance.get("why") or why, "headline": words,
            "level": level, "at": a.epoch(a.now), "incidents": shown,
            "more": len(cases) - len(shown), "router": router_,
            "others": {"devices": others.get("devices", 0),
                       "networks": others.get("networks", 0)},
            "cleared": [{"id": i.id, "title": title(i), "level": i.level,
                         "when": f"{_short(i.first, a)}, {lasted(i.last - i.first)}"}
                        for i in cleared[:10]],
            "today": dict(today), "limits": limits(
                a.channel, a.far[1] if a.far[0] else None) if state == "ok" else "",
            "can_clear": can_clear,
            "can_scan": any(c["verdict"] == UNCLEAR for c in unsure),
            "scanning": a.scanning}


def _size(c: Mapping[str, Any]) -> int:
    """About how many bytes it takes; letters beyond ASCII travel as six."""
    return 420 + sum(len(ascii(x)) for x in (c["words"], c["do"], c["facts"], c["notes"],
                                             c["signs"]))


__all__ = ["Around", "case", "event", "far", "headline", "lasted", "limits", "number", "reasons",
           "router", "signs", "stamp", "title", "view"]
