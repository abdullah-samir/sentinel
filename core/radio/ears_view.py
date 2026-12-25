# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What Ear check shows: the four ears, always in this order, and the one thing to know.

Pure: the part hands in what it has kept. The sentences are written here and in
``hearing.py`` only, so that the panel, the page and the report cannot say different things.
A router's beacon is a "call of your router" here, and an ear without a number says why.
"""
from __future__ import annotations

import time
from typing import NamedTuple, Optional, Sequence, Tuple

from core.radio import hearing
from core.radio.ears_radios import HEADLINES, SHOWN
from core.radio.ears_usual import Weaker
from core.radio.link import Reading
from core.radio.words import signal_word

NAMES = {"board": "Big antenna", "adapter": "USB adapter", "link": "Pi's own Wi-Fi",
         "radios": "Small radios"}
FRESH_S = 3600.0                           # so long a check speaks about here and now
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


START = Case("start", "", "Waiting", "Reading which Wi-Fi is yours.")
NO_ROUTER = Case("no_router", "", "Which Wi-Fi is yours?", "Sentinel does not know yet which "
                 "Wi-Fi is yours. Connect the Pi to it once.")
FIVE_GHZ = Case("5ghz", "nothing to count", "Your Wi-Fi is on 5 GHz only", "Your Wi-Fi is on "
                "5 GHz only. The ears of the box hear 2.4 GHz.")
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
           "a check then.", state="off", row="off")
TWO = Case("two", "two senders", "Two senders use one address", "More calls came than one router "
           "can send: two senders use its address. See Wi-Fi alarms.", "warn", row="ok")
NOTHING = Case("nothing", "nothing to count", "Nothing to count now", "Neither your router nor "
               "another network is heard. See Jamming alarm.")
FULL = Case("full", "channel too full", "Too many networks to count", "The board cannot count "
            "your router's calls among so many networks.")
FIRST = Case("first", "first minute", "Counting the first minute", "The first number comes in "
             "half a minute.", state="learning", row="learning")
# These say more than an old number does. The others make room for the number of a check.
LOUD = ("no_router", "5ghz", "unplugged", "silent", "channel", "two", "gone", "nothing")


def gone(since: str) -> Case:
    """``since``: a time of day, "" when it has not been heard at all."""
    return Case("gone", "nothing to count", f"Your Wi-Fi is gone since {since}" if since else
                "Your Wi-Fi is not heard", "So there is nothing to count. See Wi-Fi alarms.")


def channel(router: Optional[int], board: Optional[int]) -> Case:
    return Case("channel", "on another channel", f"Wrong channel: Wi-Fi {router}, board {board}",
                f"Your router is on channel {router}. The big antenna hears only channel "
                f"{board}.", "warn")


def broken(key: str, small: str, base: dict) -> Case:
    """The board is not there, silent, or its addition had to be left off: the words that
    every radio feature has for it (``base``: :meth:`Part.missing`)."""
    return Case(key, small, base["headline"], base["why"] + OTHERS, base["level"], base["state"],
                base["state"])


def busy(nowhere: Optional[Case], ready: bool, scanning: bool) -> Optional[dict]:
    """Why no check can be started now. ``nowhere``: there is no access point to count."""
    if scanning:
        return {"short": "a scan is running", "words": "A scan is running and needs the USB "
                "adapter. Check again when it has ended."}
    if not ready:
        return {"short": "one moment", "words": f"{START.why} Try again in a moment."}
    if nowhere:
        return {"short": "5 GHz only" if nowhere is FIVE_GHZ else "which Wi-Fi?",
                "words": nowhere.why}
    return None


# --------------------------------------------------------------------------- #
# the four ears
# --------------------------------------------------------------------------- #
def row(key: str, **more) -> dict:
    return {"key": key, "name": NAMES[key], "state": "waiting", "level": "none", "of100": None,
            "about": False, "value": "–", "small": "", "words": "", "heard": None,
            "wanted": None, "share": None, "seconds": None, "signal": None, "usual": None,
            "channel": None, "at": None, "by": "", "networks": None, **more}


def dbm(n: Optional[int]) -> str:
    return "" if n is None else f"{n}\u00a0dBm".replace("-", "−")


def stamp(at: float, now: float) -> str:
    """The time of day, or the day when it was another one."""
    then, today = time.localtime(at), time.localtime(now)
    return time.strftime("%H:%M", then) if then[:3] == today[:3] else \
        f"{then.tm_mday} {time.strftime('%b', then)}"


_SCAN = {"Hears well": ("A scan hears well here.", "A scan heard well there."),
         "Misses some": ("A scan misses some here.", "A scan missed some there."),
         "Hears badly": ("A scan hears badly here. Put the box nearer.",
                         "A scan heard badly there."),
         "Hears almost nothing": ("A scan hears almost nothing here. Is the router on?",
                                  "A scan heard almost nothing there.")}


def adapter(check: Optional[dict], fresh: bool, scan: Optional[dict], refused: str,
            now: float) -> dict:
    """``check``: its row of the last check with ``at`` and ``channel``; ``scan``: the row of
    the newest run that has one; ``refused``: why none was free a moment ago."""
    last = max((x for x in (check, scan) if x), key=lambda x: x["at"], default=None)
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
        words = _SCAN[hearing.words(share)][0 if fresh else 1]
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


def of_board(share: float, less: Optional[Weaker], advice: str) -> Front:
    n = hearing.of_100(share)
    if less and n >= hearing.WELL:
        numbers = f"{dbm(less.now)}, usually {dbm(less.usual)}".replace("\u00a0dBm,", ",", 1)
        return Front("ok", "Weaker than usual", "note",
                     f"Everything arrives weaker: your router {numbers}. If the box was not "
                     "moved, check the antenna's plug." if less.everything else
                     f"Your router arrives weaker: {numbers}. Was the box moved?",
                     "“No alarm” means less than usual here.", "board")
    return Front("ok", hearing.headline(share), hearing.level(share),
                 advice if n < hearing.HALF else "", hearing.meaning(share), "board")


def front(case: Optional[Case], number: Optional[Front], checked: Optional[dict], fresh: bool,
          kind: str, words: str) -> Front:
    """``number``: from :func:`of_board` when there is no ``case``; ``checked``: the adapter's
    row of the last check, ``fresh`` while it speaks about here and now; ``kind`` and
    ``words``: of the small radios. What is first here is what a person has to know first."""
    if case is not None and case.key in LOUD:
        return _of_case(case)
    if number is not None:
        if kind in HEADLINES and number.level != "warn":
            return number._replace(headline=HEADLINES[kind], level="warn", why=words)
        return number
    if checked is not None:
        share, why = checked["share"], "Radio guard is switched off, so the big antenna counts " \
            "only in a check." if case is OFF else case.why
        told, name = hearing.headline(share), hearing.words(share)
        if fresh:
            return Front("ok", f"A scan {told[0].lower()}{told[1:]}", hearing.level(share), why,
                         _SCAN[name][0], "adapter")
        if case.key not in ("start", "first"):
            return Front("ok", f"Last check: {hearing.of_100(share)}\u00a0of\u00a0100", "none",
                         why, _SCAN[name][1], "adapter")
    return _of_case(case)


def running(before: Front) -> Front:
    """While a check of all ears runs."""
    return before._replace(state="ok", headline="Checking all ears", level="none",
                           why="Keep the box still.")


# --------------------------------------------------------------------------- #
# what came of a check
# --------------------------------------------------------------------------- #
NO_CHECK = {"running": False, "at": 0, "by": "", "rows": [], "best": "", "cut": "", "words": ""}
_EQUAL = 0.10                              # as in ears_check: less is no difference


def verdict(rows: Sequence[dict], best: str, deaf_adapter: bool, router_on: bool) -> str:
    """One sentence about the rows of a check. ``deaf_adapter``: it heard nobody at all;
    ``router_on``: the Pi's own connection proves that the router sends."""
    shares = [r["share"] for r in rows]
    if deaf_adapter and (router_on or any(r["heard"] for r in rows)):
        return "The USB adapter heard nothing at all, not even neighbours. Unplug it and plug it " \
               "in again."
    if not any(r["heard"] for r in rows):
        return "No ear hears your router. Is it on?"
    if None in shares:
        return TWO.why if any(r["heard"] > r["wanted"] for r in rows) else ""
    if len(rows) < 2:
        return ""
    if best:
        return f"The {'big antenna' if best == 'board' else 'USB adapter'} hears your router " \
               "better here."
    if abs(shares[0] - shares[1]) >= _EQUAL:
        return "One ear was ahead, but not all the time. Check again."
    if max(shares) * 100 < hearing.HALF:
        return "Both hear the router equally badly here. Put the box nearer and check again."
    return "Both hear the router equally well here. Check again farther from it."


def cut_short(took: Optional[float], why: str = "") -> str:
    """``why``: "a scan has begun"; without one somebody has stopped it."""
    after = f"Stopped after {round(took)} s" if took else "Stopped"
    return f"{after}: {why}." if why else f"{after}. Nothing was kept."


def judged(rows: Sequence[dict]) -> Tuple[dict, ...]:
    """The rows of a check that still runs, with the number that people see."""
    return tuple({**r, "of100": n, "level": hearing.level(r["share"]) if n is not None else
                  "none"} for r in rows
                 for n in [hearing.of_100(r["share"]) if r["wanted"] >= 100 else None])
