# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What Ear check shows: the four ears, always in this order, after them the stick for 5 GHz where
there is one or the own network is on 5 GHz, and the one thing to know.

Pure: the part hands in what it has kept. The sentences are written here and in
``hearing.py`` only, so that the panel, the page and the report cannot say different things.
A router's beacon is a "call of your router" here, and an ear without a number says why.
"""
from __future__ import annotations

import time
from typing import NamedTuple, Optional

from core.adapters import NO_EAR
from core.radio import hearing
from core.radio.ears_checks import TWO_SENDERS
from core.radio.ears_radios import HEADLINES, SHOWN
from core.radio.ears_usual import Weaker
from core.radio.link import Reading
from core.radio.words import signal_word

NAMES = {"board": "Big antenna", "adapter": "USB adapter", "link": "Pi's own Wi-Fi",
         "radios": "Small radios", "far": "Stick for 5\u00a0GHz",
         "adapter5": "USB adapter, 5\u00a0GHz"}
UNPROVEN = "This count is new and not proven yet."
OTHERS = " The other ears still work."
WITHOUT = " The USB adapter counts in a check without it."


# --------------------------------------------------------------------------- #
# why the big antenna has no number
# --------------------------------------------------------------------------- #
class Case(NamedTuple):
    key: str
    small: str                             # under its name; the rest is for the whole view
    headline: str
    why: str
    level: str = "none"
    state: str = "waiting"
    row: str = "waiting"                   # the state of the ear itself
    aside: str = ""                        # the reason where the headline does not stand above

    @property
    def words(self) -> str:
        return self.aside or self.why


START = Case("start", "", "Waiting", "Finding out which Wi-Fi is yours.")
NO_ROUTER = Case("no_router", "", "Which Wi-Fi is yours?", "Sentinel does not know yet which "
                 "Wi-Fi is yours. Connect the Pi to it once.")
FIVE_GHZ = Case("5ghz", "nothing to count", "Your Wi-Fi is on 5 GHz only", "Your Wi-Fi is on "
                f"5 GHz only. {NO_EAR['5']}")
FIVE_ONLY = Case("five_only", "nothing to count", "Your Wi-Fi is on 5 GHz only", "Your Wi-Fi is "
                 "on 5 GHz only. The big antenna hears 2.4 GHz.")
NEEDS = Case("needs", "needs the addition", "Not checked yet", "The big antenna needs the radio "
             "addition on the board." + WITHOUT, row="not_installed")
VERSION = Case("version", "another version", "Not checked yet", "The radio addition on the board "
               "belongs to another version of Sentinel. Install it again." + WITHOUT,
               row="not_installed")
CONNECTED = Case("connected", "just connected", "Not checked yet", "The board was just "
                 "connected." + WITHOUT)
TRIAL = Case("trial", "on trial", "Not checked yet", "The board is trying out a new program "
             "and is left alone meanwhile." + WITHOUT)
OFF = Case("off", "guard is off", "Radio guard is switched off", "The big antenna counts only in "
           "a check then.", state="off", row="off", aside="Radio guard is switched off, so the "
           "big antenna counts only in a check.")
NO_LINES = Case("no_lines", "no counts come", "No counts from the board", "The board sends no "
                "counts." + WITHOUT)
TWO = Case("two", "two senders", "Maybe two senders on one address",
           TWO_SENDERS, "warn", row="ok")
NOTHING = Case("nothing", "nothing to count", "Nothing to count now", "Neither your router nor "
               "another network is heard. See Jamming alarm.")
FULL = Case("full", "channel too full", "Too many networks to count", "The board cannot count "
            "your router's calls among so many networks.")
FIRST = Case("first", "first minute", "Counting the first minute", "The first number comes in "
             "half a minute.", state="learning", row="learning")
# These say more than an old number does. The others make room for the number of a check.
LOUD = ("no_router", "5ghz", "unplugged", "silent", "channel", "two", "not_heard",
        "nothing")


def not_heard(since: str) -> Case:
    """``since``: a time of day, "" when it has not been heard at all."""
    why = "It is off, on another channel or too far away. See Wi-Fi alarms."
    return Case("not_heard", "nothing to count", f"Router not heard since {since}" if since else
                "Router not heard", why, aside=(f"Your router was last heard at {since}. "
                                                if since else "Your router is not heard. ") + why)


def channel(router: Optional[int], board: Optional[int]) -> Case:
    return Case("channel", "on another channel", f"Wrong channel: Wi-Fi {router}, board {board}",
                f"Your router is on channel {router}. The big antenna hears only channel "
                f"{board}. Set the router to channel {board}, or use the check.", "warn")


def no_ear(why: str) -> Case:
    """The own network is on 5 GHz only, and nobody can listen there."""
    return FIVE_GHZ._replace(why=f"Your Wi-Fi is on 5 GHz only. {why}") if why else FIVE_GHZ


def broken(key: str, small: str, base: dict) -> Case:
    """The board is not there, silent, or its addition had to be left off: the words that
    every radio feature has for it (``base``: :meth:`Part.missing`)."""
    return Case(key, small, base["headline"], base["why"] + OTHERS, base["level"], base["state"],
                base["state"], base["why"])


def busy(nowhere: Optional[Case], ready: bool, scanning: bool) -> Optional[dict]:
    """Why no check can be started now. ``nowhere``: there is no access point to count."""
    if scanning:
        return {"short": "a scan is running", "words": "A scan is running. Check again "
                "when it has ended."}
    if not ready:
        return {"short": "one moment", "words": f"{START.why} Try again in a moment."}
    if nowhere:
        return {"short": "5 GHz only" if nowhere.key == FIVE_GHZ.key else "which Wi-Fi?",
                "words": nowhere.why}
    return None


# --------------------------------------------------------------------------- #
# the four ears
# --------------------------------------------------------------------------- #
def row(key: str, **more) -> dict:
    return {"key": key, "name": NAMES[key], "state": "waiting", "level": "none", "of100": None,
            "about": False, "value": "–", "small": "", "words": "", "heard": None,
            "wanted": None, "share": None, "seconds": None, "signal": None, "usual": None,
            "channel": None, "at": None, "by": "", "networks": None, "weaker": "", **more}


def dbm(n: Optional[int]) -> str:
    return "" if n is None else f"{n}\u00a0dBm".replace("-", "−")


def stamp(at: float, now: float) -> str:
    """The time of day, or the day when it was another one."""
    then, today = time.localtime(at), time.localtime(now)
    return time.strftime("%H:%M", then) if then[:3] == today[:3] else \
        f"{then.tm_mday} {time.strftime('%b', then)}"


# In a check it stands still on the router's channel. In a scan it is there for seconds only, so
# nothing here may sound as if a scan heard as much.
_CHECK = {"Hears well": ("The USB adapter hears well here.", "The USB adapter heard well there."),
          "Misses some": ("The USB adapter misses some here.",
                          "The USB adapter missed some there."),
          "Hears badly": ("The USB adapter hears badly here. Put the box nearer.",
                          "The USB adapter heard badly there."),
          "Hears almost nothing": ("The USB adapter hears almost nothing here.",
                                   "The USB adapter heard almost nothing there.")}


def adapter(check: Optional[dict], fresh: bool, scan: Optional[dict], refused: str,
            now: float) -> dict:
    """``check``, ``fresh``: from ``Checks.adapter``; ``scan``: the estimate of the newest run
    that has one; ``refused``: why no adapter was free a moment ago."""
    last = check if check and fresh else max((x for x in (check, scan) if x),
                                             key=lambda x: x["at"], default=None)
    if last is None:
        return row("adapter", state="unavailable" if refused else "waiting", words=refused,
                   small="none is free" if refused else "not checked yet")
    share, by = last["share"], "check" if last is check else "scan"
    told = {k: last.get(k) for k in ("heard", "wanted", "share", "seconds", "signal", "channel",
                                     "at", "networks")}
    if by == "scan":
        words, level = f"An estimate from only {round(last['seconds'])} s on your channel, an " \
                       "experiment.", "none"
    else:
        words = _CHECK[hearing.words(share)][0 if fresh else 1]
        level = hearing.level(share) if fresh else "none"
    return row("adapter", state="ok", level=level, of100=hearing.of_100(share), value="",
               about=by == "scan", small=f"{by} {stamp(last['at'], now)}", words=words, by=by,
               **told)


def link(reading: Optional[Reading], at: Optional[float]) -> dict:
    if reading is None:
        return row("link", small="not asked yet")
    if not reading.connected:
        return row("link", state="unavailable", small="not on Wi-Fi", at=at,
                   words="The Pi uses a cable, or has no connection.")
    word = signal_word(reading.signal).replace("very ", "")
    return row("link", state="ok", value=word or "–", signal=reading.signal, at=at,
               level="good" if word == "strong" else "note" if word else "none",
               small=dbm(reading.signal) or "strength not known",
               words="Shows only the strength, it cannot count.")


def radios(kind: str, words: str, at: Optional[float], resting: Optional[bool],
           board: Optional[Case]) -> dict:
    """``board``: they sit on it, so its silence is theirs."""
    if board is not None and board.key in ("unplugged", "silent"):
        return row("radios", state=board.row, small=board.small, words="They sit on the sensor "
                   "board.")
    if resting is False:
        return row("radios", value="in use", small="asked when they rest", at=at)
    if not kind:
        return row("radios", small="not asked yet", words="They are asked in scans and checks.")
    value, small, level = SHOWN[kind]
    return row("radios", state="ok", level=level, value=value, small=small, words=words, at=at)


# --------------------------------------------------------------------------- #
# the one thing to know
# --------------------------------------------------------------------------- #
class Front(NamedTuple):
    state: str
    headline: str
    level: str
    why: str = ""
    say: str = ""                          # what the number is worth
    main: Optional[str] = None             # whose number it is


def _of_case(case: Case) -> Front:
    return Front(case.state, case.headline, case.level, case.why)


WEAKER = "Weaker than usual"


def weaker(less: Optional[Weaker]) -> str:
    return "" if less is None else (
        "Everything arrives weaker than usual. If the box was not moved, check the antenna's plug."
        if less.everything else "Your router arrives weaker than usual. Was the box moved?")


def of_board(share: float, less: Optional[Weaker], advice: str) -> Front:
    n = hearing.of_100(share)
    if less and n >= hearing.WELL:
        numbers = f"{dbm(less.now)}, usually {dbm(less.usual)}".replace("\u00a0dBm,", ",", 1)
        return Front("ok", WEAKER, "note", weaker(less),
                     f"“No alarm” means less now: {numbers}.", "board")
    return Front("ok", hearing.headline(share), hearing.level(share),
                 weaker(less) or (advice if n < hearing.HALF else ""), hearing.meaning(share),
                 "board")


def on_five(share: float) -> str:
    told = hearing.headline(share).replace(":", ",")
    return f"On 5\u00a0GHz: {told[0].lower()}{told[1:]}"


def of_far(e: dict) -> Front:
    """The stick speaks: the big antenna has no number, or nothing to hear."""
    worth = hearing.meaning(e["share"])
    return Front("ok", on_five(e["share"]), e["level"], e["weaker"],
                 worth.replace("”", "” on 5\u00a0GHz"), "far")


def front(case: Optional[Case], number: Optional[Front], checked: Optional[dict], fresh: bool,
          ear: dict, kind: str, words: str, far: Optional[dict] = None) -> Front:
    """``number``: from :func:`of_board` when there is no ``case``; ``checked``, ``fresh``: as
    for :func:`adapter`, which made ``ear``; ``kind`` and ``words``: of the small radios;
    ``far``: the row of the stick for 5 GHz. What is first here is what a person has to know
    first."""
    far = far if far and far["of100"] is not None else None
    if case is not None and case.key == FIVE_ONLY.key and far:
        return of_far(far)
    if case is not None and case.key in LOUD:
        return _of_case(case)
    if number is not None:
        if kind in HEADLINES and number.level != "warn":
            return number._replace(headline=HEADLINES[kind], level="warn", why=words)
        if far and far["level"] == "warn" and number.level != "warn":
            return number._replace(
                headline=f"{hearing.words(far['share'])} on 5\u00a0GHz", level="warn",
                why=f"The stick for 5\u00a0GHz heard {far['of100']} of 100 calls there. Put the "
                    "box nearer to the router.")
        return number
    if far and not (checked is not None and fresh):
        return of_far(far)._replace(why=case.words)
    if checked is not None and (fresh or case.key not in ("start", "first")):
        share, shown = checked["share"], ear["by"] == "check"      # else its row tells of a
        told = hearing.headline(share)                             # scan that was made since
        return Front("ok", f"USB adapter {told[0].lower()}{told[1:]}" if fresh else
                     f"Last check: {hearing.of_100(share)}\u00a0of\u00a0100",
                     hearing.level(share) if fresh else "none", case.words,
                     ear["words"] if shown else "", "adapter" if shown else None)
    return _of_case(case)


def running(before: Front) -> Front:
    """While a check of all ears runs."""
    return before._replace(state="ok", headline="Checking all ears", level="none",
                           why="Keep the box still.")
