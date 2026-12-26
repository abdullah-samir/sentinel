# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""``sentinel radio``: what the radio features show, as lines for a terminal.

The sentences are those of the features; nothing is worded here a second time. Names and texts
can come from the air, so every line is cleaned before it is printed: no control character
reaches the terminal. Without a running engine the newest scan's records are shown, and the
exit status then says "cannot tell", so that a script never reads silence as good news.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, List, Mapping, NamedTuple, Optional

from core.radio import KEYS, NAMES, client, hearing, record
from core.radio.protocol import text
from core.radio.words import needs_look

NOTHING, LOOK, UNKNOWN = 0, 1, 2           # the exit status
WORDS = {"alarms": "proof"}                # as people type it -> the key
CHOICES = tuple("alarms" if k == "proof" else k for k in KEYS)
VERBS = {("guard", "on"), ("guard", "off"), ("jam", "check"), ("ears", "compare"),
         ("motion", "on"), ("motion", "off")}
LATER = "The check takes a minute. `sentinel radio ears` shows it."
ROWS_MAX, WIDTH = 20, 300


class Shown(NamedTuple):
    lines: List[str]
    data: dict                             # the same for --json
    status: int


def key_of(word: str) -> str:
    """The feature that is meant, "" for none."""
    word = WORDS.get(word, word)
    return word if word in KEYS else ""


def show(config, key: str = "") -> Shown:
    """One feature with its rows, or all of them with one line each."""
    live = client.live(config)
    if getattr(config, "radio_enabled", True) is False:
        return Shown([live.why], {"running": False, "why": live.why, "features": {}}, UNKNOWN)
    keys = (key,) if key else KEYS
    lines, views = ([] if live.fresh else [live.why]), {}
    for k in keys:
        view, when = (live.part(k), "") if live.fresh else _from_a_scan(config, k)
        if view is None:
            lines += [f"{NAMES[k]}: no scan has a record of it"] if key else []
            continue
        views[k] = view
        lines += _head(k, view, when) + (rows(k, view) if key else [])
    return Shown([_line(x) for x in lines],
                 {"running": live.fresh, "why": live.why, "features": views},
                 _status(live, key, views))


def _status(live: client.Live, key: str, views: Mapping[str, dict]) -> int:
    """Without the board nearly every feature has a warning, and none of them means what it
    warns of: then nobody can tell."""
    known = live.fresh and (views[key].get("state") in ("ok", "learning") if key
                            else live.board.get("talking") is True)
    if not known:
        return UNKNOWN
    return LOOK if any(needs_look(k, v) for k, v in views.items()) else NOTHING


def _from_a_scan(config, key: str) -> tuple:
    found = record.newest(config, key)
    if not found:
        return None, ""
    then = datetime.fromtimestamp(found[1])
    return found[2], f"From the scan of {then.day} {then:%b}, {then:%H:%M}"


def _head(key: str, view: dict, when: str) -> List[str]:
    out = [f"{NAMES[key]}: {_text(view.get('headline'))}"]
    return out + [f"  {t}" for t in (when, _text(view.get("why"))) if t]


def ask(config, key: str, verb: str) -> Shown:
    """Have a feature do something. Only what needs no look at the page can be asked here."""
    if (key, verb) not in VERBS:
        there = ", ".join(sorted(f"{k} {v}" for k, v in VERBS))
        return Shown([f"This cannot be asked here. Possible: {there}."], {"ok": False}, UNKNOWN)
    said = client.ask(config, key, verb, by="command line")
    words = said.words or ("Done." if said.ok else "It was refused.")
    if said.ok and verb == "compare":
        words = LATER
    return Shown([_line(words)], {"ok": said.ok, "words": words},
                 NOTHING if said.ok else UNKNOWN)


# --------------------------------------------------------------------------- the rows
def rows(key: str, view: dict) -> List[str]:
    make = _ROWS.get(key)
    try:
        found = make(view) if make else []
    except (TypeError, ValueError, KeyError, AttributeError):    # a record of another version
        found = []
    more = [f"    and {len(found) - ROWS_MAX} more"] if len(found) > ROWS_MAX else []
    return [f"    {line}" for line in found[:ROWS_MAX]] + more


def _guard(view: dict) -> List[str]:
    here = [f"{_text(d.get('name'))}  {_text(d.get('ip'))}"
            for d in _list(view.get("devices")) if d.get("now")]
    return [*here, *(_text(g.get("words")) for g in _list(view.get("gaps")))]


def _proof(view: dict) -> List[str]:
    cases = _list(view.get("incidents")) or _list(view.get("cases"))
    return [_joined(c.get("title"), c.get("when"), c.get("words")) for c in cases]


def _reach(view: dict) -> List[str]:
    walk = view.get("last") or view.get("walk") or {}
    return [_joined(s.get("label"), s.get("word"), s.get("strength"))
            for s in _list(walk.get("spots"))]


_ROWS = {
    "guard": _guard, "proof": _proof, "reach": _reach,
    "rollcall": lambda v: [_joined(r.get("name"), r.get("why")) for r in _list(v.get("missing"))],
    "ears": lambda v: [_joined(e.get("name"), e.get("value"), e.get("words"))
                       for e in _list(v.get("ears"))],
    "doors": lambda v: [_joined(d.get("title"), d.get("todo")) for d in _list(v.get("doors"))],
    "air": lambda v: [_joined(x.get("name"), x.get("about")) for x in _list(v.get("labels"))],
    "jam": lambda v: [_joined(s.get("text"), s.get("usual")) for s in _list(v.get("signs"))]}


def _joined(*parts: Any) -> str:
    return ": ".join(t for t in map(_text, parts) if t)


def _list(value: Any) -> List[dict]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, (list, tuple)) else []


def _text(value: Any) -> str:
    return text(value, WIDTH)


def _line(line: str) -> str:
    """Clean, with its indentation."""
    return " " * (len(line) - len(line.lstrip(" "))) + text(line, WIDTH)


# --------------------------------------------------------------------------- other commands
def of_run(run: dict) -> List[str]:
    """What a finished scan says besides its counts: who was silent, and what needs a look."""
    return [_line(f"{NAMES[k]}: {_text(r.get('headline'))}") for k, r in record.of(run).items()
            if k == "rollcall" or needs_look(k, r)]


def adapter_heard(config) -> Optional[str]:
    """How well the USB adapter heard the own router when it last listened in a scan."""
    found = record.newest(config, "ears")
    for e in _list(found[2].get("ears")) if found else ():
        said = hearing.about(e.get("share")) if e.get("key") == "adapter" else ""
        if said:
            then = datetime.fromtimestamp(found[1])
            return f"last heard with it: {said} calls of your router ({then.day} {then:%b})"
    return None

