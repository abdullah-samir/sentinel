# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every sentence of the reach test, as pure functions of a test. Panel, page, report and
module only draw what comes from here, so they cannot disagree.

A test is stored as {"id", "outside", "began", "end", "network", "router", "points", "ear":
"adapter" | "link", "open", "more", "alone", "spots"}, a spot as {"n", "label", "at", "signal",
"ap", "why", "sure", "big", "big_on"} (docs in ``reach_book``). Sentences call a spot by its
number: the list with the names stands right below, and a name can be changed, hostile, or
written from right to left.
"""
from __future__ import annotations

from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from core.radio.places import OUTSIDE, ROOMS       # one list for all features
from core.radio.reach_math import advice as judge
from core.radio.words import signal_word

EDGE = -90                                 # below it only the best beacons arrive: no number
NOTHING = ("Your Wi-Fi was not heard at any spot. Is it switched on, and at 2.4 GHz? "
           "Nothing was kept.")
OFFLINE = ("The box has lost its connection. Back in reach it connects by itself, that can take "
           "6 min. The test goes on.")
BY_LINK = "This test listens with the box's own connection, which is less exact."
_BARS = {"very strong": 4, "strong": 3, "fair": 2, "weak": 1, "": 0}
_ABOUT = ("not by this box", "devices may drop out", "usually enough",
          "nothing to do here", "nothing to do here")
# why a spot was not measured: (21 letters for its card, what to do, later in the result). A
# scan, a busy adapter and a lost connection pass by themselves: a spot must not go on saying
# "a scan is running". The view says it, as long as it is so ("blocked" and "why").
PASSING = ("scan", "busy", "offline")
WHY: Dict[str, Tuple[str, str, str]] = {
    "scan": ("a scan has started", "A scan is running. Your spots are kept: go on when it is "
             "over.", "a scan had started"),
    "busy": ("the adapter was busy", "Something else needs the USB Wi-Fi adapter now. Measure "
             "here again in a minute.", "the USB Wi-Fi adapter was needed elsewhere"),
    "gone": ("the adapter is gone", "The USB Wi-Fi adapter does not answer. Is it plugged in?",
             "the USB Wi-Fi adapter did not answer"),
    "router": ("your Wi-Fi went quiet", "Your Wi-Fi was strong when it was last heard, now it "
               "is silent. Either the router has restarted, or something here blocks it. Go back "
               "to a good spot, then try again.",
               "your Wi-Fi was strong when it was last heard, and then silent"),
    "unheard": ("not heard so far", "Your Wi-Fi was not heard yet. Is it on, and at 2.4 GHz? "
                "Begin beside the router.", "your Wi-Fi had not been heard yet"),
    "high": ("connected at 5 GHz", "The box is connected at 5 GHz, and this test hears only "
             "2.4 GHz. It needs the USB Wi-Fi adapter.", "the box was connected at 5 GHz"),
    "offline": ("the box was offline", OFFLINE, "the box had lost its connection"),
}


def bars(dbm: Optional[int]) -> int:
    return _BARS[signal_word(dbm)]


def state(spot: dict) -> str:
    return "failed" if spot["why"] else \
        "silent" if spot["signal"] is None and spot["big"] is None else "heard"


def shown(spot: dict, outside: bool, finished: bool) -> dict:
    """One spot as every screen draws it."""
    how, small = state(spot), spot["signal"]
    lit = 0 if how == "failed" else bars(small if small is not None else spot["big"])
    unsure = how == "silent" and finished and not spot["sure"]
    word = "Not measured" if how == "failed" else "Not sure" if unsure else \
        signal_word(small if small is not None else spot["big"]).capitalize() or "Nothing heard"
    if how == "failed":
        about, why = WHY.get(spot["why"], WHY["gone"])[:2]
        why = "" if spot["why"] in PASSING else why
    else:
        about, why = _ABOUT[lit], ""
        if outside:
            about = "not by this antenna" if how == "silent" else \
                "only the big antenna" if small is None else "can be heard here"
    return {"n": spot["n"], "label": spot["label"], "state": how, "bars": lit, "word": word,
            "tone": "weak" if how == "failed" or lit < 2 and not outside else
                    "plain" if outside or lit == 2 else "good",
            "about": about, "why": why, "signal": small, "strength": _strength(small),
            "big": (_strength(spot["big"]) or "nothing") if spot["big_on"] else ""}


def weak_places(last: Any) -> FrozenSet[str]:
    """The names of the spots where the last walk inside found the Wi-Fi weak, in small letters.
    ``last``: a finished walk as :func:`finished` makes it (``last`` of the view, ``walk`` of a
    scan's record). A spot that was not measured, or of which we are not sure, is not weak."""
    if not isinstance(last, dict) or last.get("outside") is not False:
        return frozenset()
    spots = last.get("spots")
    return frozenset(
        s["label"].casefold() for s in (spots if isinstance(spots, (list, tuple)) else ())
        if isinstance(s, dict) and isinstance(s.get("label"), str) and s["label"]
        and s.get("tone") == "weak" and s.get("state") != "failed" and s.get("word") != "Not sure")


def listening(n: int, label: str) -> dict:
    """The spot that is being measured, in the same shape."""
    return {"n": n, "label": label, "state": "listening", "bars": 0, "word": "", "tone": "plain",
            "about": "", "why": "", "signal": None, "strength": "", "big": ""}


def _strength(dbm: Optional[int]) -> str:
    return "" if dbm is None else f"{dbm} dBm" if dbm >= EDGE else f"below {EDGE} dBm"


def _seen(test: dict) -> List[dict]:
    return [s for s in test["spots"] if state(s) != "failed"]


def _unsure(test: dict) -> List[int]:
    return [s["n"] for s in test["spots"] if state(s) == "silent" and not s["sure"]]


def so_far(n: int) -> str:
    return "No spot yet" if not n else "1 spot so far" if n == 1 else f"{n} spots so far"


def headline(test: dict) -> str:
    """Of a finished test."""
    seen, unsure = _seen(test), _unsure(test)
    lit = [bars(s["signal"]) for s in seen if s["n"] not in unsure]
    if test["outside"]:
        word, n = "Heard", sum(state(s) == "heard" for s in seen)
    else:
        weak, fair = sum(b < 2 for b in lit), sum(b == 2 for b in lit)
        word, n = ("Weak", weak) if weak else ("Fair", fair) if fair else ("Strong", len(lit))
    of = len(test["spots"])                # also those that could not be measured
    if n < of:
        return f"{word} at {n} of {of} spots"
    return f"{word} at " + ("1 spot" if of == 1 else "both spots" if of == 2 else
                            f"all {of} spots")


def level(test: dict) -> str:
    """Never "warn" or "bad": those colours stay for alarms. "good" only when every spot was
    measured, and when we believe it."""
    strong = all(not s["why"] and bars(s["signal"]) > 2 for s in test["spots"])
    return "good" if strong and not test["outside"] and not _alike(test) else "note"


def _alike(test: dict) -> bool:
    """The same strength everywhere: the box probably stood still."""
    seen = [s["signal"] for s in _seen(test)]
    return len(seen) > 2 and None not in seen and max(seen) - min(seen) <= 3


def advice(test: dict) -> str:
    """One or two sentences below the headline."""
    seen, unsure = _seen(test), _unsure(test)
    if test["outside"]:
        return "Your Wi-Fi has no password: anybody can use it there." if test["open"] else \
            "A stranger with an antenna like the box's can hear your Wi-Fi there, too. Getting " \
            "in is another matter: that depends on your password."
    if _alike(test):
        return "All spots are alike. Did you carry the box?"
    a = judge([dict(s, why="unsure") if s["n"] in unsure else s for s in test["spots"]])
    if unsure and a["kind"] in ("few", "fine", "fair"):
        return f"Nothing was heard at spot {unsure[0]}, and nothing after it. Next time walk " \
               "back towards the router before you finish."
    if a["kind"] == "fall":
        up, down = (next(s for s in seen if s["n"] == a[k]) for k in ("from", "to"))
        return f"From spot {up['n']} to spot {down['n']} it falls from " \
               f"{signal_word(up['signal'])} to {signal_word(down['signal']) or 'nothing'}. If " \
               f"spot {up['n']} is on the way, an access point there may help."
    return {"few": "One spot only. More spots show where it falls.",
            "fine": "The signal is strong enough for calls and video chat at every spot you "
                    "measured.",
            "fair": f"None of the spots you measured is weak. The lowest is spot {a['to']}.",
            "nowhere": "None of the spots is strong enough for a second access point. Begin "
                       "beside the router next time.",
            "gap": f"Spot {a['to']} is weak. Measure one or two spots on the way there: they show "
                   "where a second access point may help."}[a["kind"]]


def notes(test: dict) -> List[str]:
    """The small print below the list, the most important first."""
    out, unsure, big = [], _unsure(test), any(s["big"] for s in test["spots"])
    if test["more"]:                       # it can turn the advice round
        out.append(("1 more access point has the name of your Wi-Fi, but is not known to be yours. "
                    "If it is" if test["more"] == 1 else f"{test['more']} more access points have "
                    "the name of your Wi-Fi, but are not known to be yours. If they are") +
                   " yours, a spot may be better than shown here.")
    if unsure:
        out.append(f"{_named(unsure, 'is', 'are')} not sure: your Wi-Fi was not heard again "
                   "afterwards.")
    for why, (_, _, later) in WHY.items():
        ns = [s["n"] for s in test["spots"] if s["why"] == why]
        if ns:
            out.append(f"{_named(ns, 'was', 'were')} not measured: {later}.")
    if test["outside"] and any(state(s) == "silent" for s in test["spots"]):
        out.append("Nothing heard means: not with this antenna. A better one hears farther.")
    ear = "the box's own Wi-Fi connection" if test["ear"] == "link" else \
        "the small antenna of the USB Wi-Fi adapter"
    out.append(f"Heard with {ear}{' and the big antenna' if big else ''}, only at 2.4 GHz.")
    if not test["outside"]:
        out.append("Strong is not the same as fast: a busy channel can still be slow.")
    elif not any(s["big_on"] for s in test["spots"]):
        out.append("The big antenna may hear farther. This test has nothing from it: that needs "
                   "the radio addition on the board, and your Wi-Fi on the board's channel.")
    if test["alone"]:
        out.append("It ended by itself after 30 min without a key.")
    return out


def _named(ns: Sequence[int], one: str, many: str) -> str:
    if len(ns) == 1:
        return f"Spot {ns[0]} {one}"
    some = [*map(str, ns)] if len(ns) < 5 else [*map(str, ns[:4]), "more"]
    return f"Spots {', '.join(some[:-1])} and {some[-1]} {many}"


def names(before: Sequence[str], used: Sequence[str], outside: bool) -> List[str]:
    """Ready names for the next spot: those of the last walk of this kind in its order, then
    the usual ones; a word that is used already comes last, with a number."""
    words = list(dict.fromkeys([*(b for b in before if b), *(OUTSIDE if outside else ROOMS)]))
    free = [name for name in words if name not in used]
    again = [f"{name} {i}" for name in words if name in used and name[-1:].isalpha()
             for i in [next(i for i in range(2, 99) if f"{name} {i}" not in used)]]
    return list(dict.fromkeys(free + again))[:24]


def finished(test: dict) -> dict:
    """What a screen or a report shows of a finished test."""
    return {"id": test["id"], "outside": test["outside"], "at": test["began"],
            "end": test["end"], "network": test["network"], "ear": test["ear"],
            "headline": headline(test), "level": level(test), "advice": advice(test),
            "notes": notes(test),
            "spots": [shown(s, test["outside"], True) for s in test["spots"]]}
