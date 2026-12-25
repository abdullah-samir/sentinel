# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: from the numbers of one look to the signs that a person sees.

A sign is what was measured, beside what is usual here: ``{"key", "name", "word", "value",
"text", "usual", "about", "bad"}``. What was not measured is left out, never shown as zero.
``usual`` names the limit, so that word and number never contradict each other; it and ``word``
are "" while there is nothing to compare with. ``bad`` is what speaks for a disturbance; strong
signals alone do not, as long as Wi-Fi is heard.
"""
from __future__ import annotations

from typing import List, Optional

from core.radio import jam_rules as rules, jam_words as W

# From which share of the usual on a sign gets this word.
_HEARD = ((rules.LOST, "usual"), (.10, "little"), (0.0, "none"))
_ROUTER = ((rules.WORSE, "usual"), (rules.LOST, "half"), (.05, "badly"), (0.0, "none"))


def make(look: rules.Look, usual: rules.Usual, seen: Optional[rules.Energy], channel: int,
         compared: bool) -> List[dict]:
    """``seen``: the last look at the band, which may be older than this look. ``compared``:
    False while it still learns, or when nothing is judged."""
    heard = rules.hearing(look, usual) if compared else None
    out = []

    def add(key: str, n: str, was: str = "", word: str = "", bad: bool = False,
            words: str = "") -> None:
        name, about = W.SIGNS[key]
        short, text = W.VALUE[words or key]
        if n == "1":
            text = text.replace("messages", "message")
        out.append({"key": key, "name": name, "word": word, "value": short.format(n=n),
                    "text": text.format(n=n, ch=channel),
                    "usual": W.USUAL[words or key].format(n=was) if word else "",
                    "about": W.ALONE if key in ("strong", "reserved") and heard == "fine"
                    and word not in ("", "usual") else about.format(ch=channel), "bad": bad})

    if look.frames is not None:
        word = _word(look.frames, usual.frames, rules.FEW_FRAMES, _HEARD) if compared else ""
        add("heard", _number(look.frames), _number(rules.LOST * (usual.frames or 0)), word,
            word in ("little", "none"))
    if look.own is not None:
        word = _word(look.own, usual.own, rules.OWN_LEAST, _ROUTER) if compared else ""
        add("router", _percent(look.own), _percent(rules.WORSE * (usual.own or 0)), word,
            word not in ("", "usual"))
    if seen is not None:
        many = compared and rules.strong(seen, usual)
        word = "" if not compared or usual.energy is None else "many" if many else "usual"
        if many and not rules.filled(seen, usual):
            add("strong", str(seen.steady), str(usual.steady + 2), word, heard == "lost", "narrow")
        else:
            free = 1 - (usual.energy or 0)
            add("strong", _percent(seen.share), _percent(1 - free * (1 - rules.FILLED)), word,
                many and heard == "lost")
    if look.reserved is not None:
        much = compared and rules.much(look.reserved)
        add("reserved", _percent(look.reserved[0]), "",
            "" if not compared else "much" if much else "usual", much)
    return out


def _word(now: float, usual: Optional[float], least: float, words: tuple) -> str:
    if usual is None or usual < least:
        return ""                              # too little even on ordinary days
    return next(word for share, word in words if now / usual >= share)


def _number(n: Optional[float]) -> str:
    return "" if n is None else "999+" if n > 999 else str(round(n))


def _percent(share: Optional[float]) -> str:
    return "" if share is None else str(round(100 * min(1.0, max(0.0, share))))
