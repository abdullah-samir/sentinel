# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a scan is told: the cases since the scan before, and how long somebody really listened.

``since_last`` returns the record that ``blue.tripwire`` stores as ``stats["tripwire"]`` and
``reporting/tripwire.py`` prints. Until when the last scan has heard about it stands in a small
file of its own, so that a deleted scan does not bring old cases back.
"""
from __future__ import annotations

from typing import Any, List, Optional, Tuple

from core.radio import files
from core.radio.files import number
from core.tripwire import limits, settings, shelf, view, words
from core.tripwire.who import who

DAYS = 7                                   # a first scan, or one after a long time, looks back
CASES_MOST = 20                            # the record names this many; it counts all of them


def path(config):
    return settings.folder(config) / "reported.json"


def begins(config, until: float) -> float:
    """Up to when the scan before has told it; at most a week ago, and not before the Tripwire
    has listened for the first time."""
    data = files.read_json(path(config))
    told_ = number(data.get("until"), 0.0) if isinstance(data, dict) else 0.0
    if until - DAYS * limits.DAY <= told_ <= until:
        return told_
    first = next((a for a, _b, _why in _spans(config)), 0.0)
    return min(until, max(until - DAYS * limits.DAY, first))


def told(config, until: float) -> None:
    """Raises nothing: at worst the next scan tells the same cases again."""
    try:
        files.write_json(path(config), {"until": until})
    except OSError:
        pass


def available(config, at: float) -> Tuple[bool, str]:
    now, since = view.live(config, at), begins(config, at)
    if _cases(config, now, since, at) or now.settings.on and _heard(config, since, at) > 0:
        return True, ""
    if not now.settings.on:
        return False, "the Tripwire is switched off (page Tripwire)"
    return (True, "") if now.state == "on" else (False, now.why or "the Tripwire does not listen")


def since_last(config, until: float, book: Optional[Any] = None) -> dict:
    """The time that nobody has told yet. ``cases``: the worst first, without tests and what
    the owner has called all right; those are a number."""
    now, since = view.live(config, until), begins(config, until)
    met = [c for c in _cases(config, now, since, until) if not c["test"]]
    told_ = sorted((c for c in met if not view.is_expected(c, now.settings)),
                   key=lambda c: (-c["level"], -c["last"]))
    heard = _heard(config, since, until)
    _ip, doors = view.own_doors(config)
    return {"since": since, "until": until, "on": now.settings.on, "listens": now.state == "on",
            "heard_s": round(heard), "window_s": round(until - since), "deaf": bool(view.deaf(now)),
            "doors": [doors[p] for p in sorted(doors)],
            "expected_n": len(met) - len(told_), "cases_n": len(told_),
            "by_level": {str(n): sum(c["level"] == n for c in told_) for n in words.LEVELS},
            "cases": [_row(config, book, c) for c in told_[:CASES_MOST]]}


def _cases(config, now: view.Live, since: float, until: float) -> List[dict]:
    return [c for c in view.all_cases(config, now, until) if c["last"] > since]


def _spans(config) -> List[list]:
    return shelf.read_spans(files.read_json(settings.folder(config) / "listened.json"))


def _heard(config, since: float, until: float) -> float:
    return sum(max(0.0, min(b, until) - max(a, since)) for a, b, _why in _spans(config))


def _row(config, book: Any, case: dict) -> dict:
    visitor = who(config, book, case["ip"], case["mac"])
    name = "Many addresses" if case["crowd"] else visitor["name"]
    return {"id": case["id"], "level": case["level"], "name": name, "ip": case["ip"],
            "mac": case["mac"], "known": visitor["known"], "crowd": bool(case["crowd"]),
            "router": visitor["router"], "first": case["first"], "last": case["last"],
            "title": words.title(case, name), "did": words.did(case), "why": words.why(case),
            "means": words.means(case, visitor["router"]),
            "todo": words.todo(case, visitor["known"])}
