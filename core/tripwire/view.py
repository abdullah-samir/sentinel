# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the Tripwire shows: for the dashboard, the front panel, a scan and the command line.

Reads what the service has written, gives the visitors their names, and applies what the owner
has said since. Nothing here changes anything, and nothing raises.
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from core.radio import files
from core.radio.files import number
from core.state import owner_alive
from core.tripwire import cases, limits, settings, shelf, words
from core.tripwire.cases import SEARCHES
from core.tripwire.table import DOORS
from core.tripwire.who import who

STALE = 15.0                                # seconds; the service writes at least every 5
UNIT = "sentinel-tripwire"
NOT_RUNNING = f"Its service does not run. Start it on the box: sudo systemctl enable --now {UNIT}"
_DOOR = {"open": "", "taken": "Another program of this box uses this port. The other doors work.",
         "failed": "This door could not be opened. The other doors work.", "off": ""}


class Live(NamedTuple):
    """``state``: "off", "on", "waiting" (switched on, but there is no home network) or
    "stopped" (the service does not run)."""
    state: str
    why: str
    now: dict                               # what the service says, {} when it does not run
    settings: settings.Settings


def live(config, at: Optional[float] = None) -> Live:
    chosen, folder = settings.load(config), shelf.live_dir(config)
    data = files.read_json(folder / "live.json") if files.ours(folder, config) else None
    at = time.time() if at is None else at
    if not isinstance(data, dict) or data.get("root") != str(config.root) \
            or not owner_alive(data) or abs(at - number(data.get("at"), 0.0)) > STALE:
        return Live("stopped" if chosen.on else "off", NOT_RUNNING, {}, chosen)
    if not chosen.on:
        return Live("off", "", data, chosen)
    if not data.get("home"):
        why = data.get("why") if isinstance(data.get("why"), str) else ""
        return Live("waiting", why or "It is just starting.", data, chosen)
    return Live("on", "", data, chosen)


def deaf(now: Live) -> List[str]:
    """Why it does not hear everything, although it is on: the false doors work, but a search of
    the network goes unnoticed. [] when it does."""
    ears = now.now.get("ears") if now.state == "on" else None
    why = [ears.get(k) for k in ("ask", "knock")] if isinstance(ears, dict) else []
    return list(dict.fromkeys(str(e["why"]) for e in why if isinstance(e, dict) and e.get("why")))


def sign(config) -> tuple:
    """Changes whenever there is something new to show."""
    out = []
    for path in (shelf.live_dir(config) / "live.json", settings.path(config),
                 names_path(config)):
        try:
            st = os.stat(path)
            out.append((st.st_ino, st.st_mtime_ns))
        except OSError:
            out.append(None)
    return tuple(out)


# --------------------------------------------------------------------------- the cases
_shelves: Dict[str, Dict[str, Tuple[tuple, List[dict]]]] = {}   # root -> day -> (sign, cases)
_lock = threading.Lock()


def _stored(config) -> List[dict]:
    """The stored cases. Only the file of a day that has changed is read again."""
    with _lock:
        had, now = _shelves.get(str(config.root), {}), {}
        for path in shelf.day_files(config):
            try:
                st = os.stat(path)
            except OSError:
                continue
            sign = st.st_ino, st.st_mtime_ns, st.st_size
            known = had.get(path.name)
            now[path.name] = known if known and known[0] == sign else (sign, shelf.read_day(path))
        _shelves[str(config.root)] = now
        return [case for _sign, those in now.values() for case in those]


def fresh(now: Live) -> List[dict]:
    """The newest cases, as the service has them in memory."""
    rows = now.now.get("cases")
    return [c for row in (rows if isinstance(rows, list) else ()) if (c := cases.clean(row))]


def all_cases(config, now: Live, at: float) -> List[dict]:
    """Every case of the last 30 days, the newest first. What the service has in memory is
    newer than the card."""
    found = {c["id"]: c for c in _stored(config)}
    found.update((c["id"], c) for c in fresh(now))
    return sorted((c for c in found.values() if at - c["last"] < limits.KEEP_DAYS * limits.DAY),
                  key=lambda c: (c["last"], c["id"]), reverse=True)


def is_expected(case: dict, chosen: settings.Settings) -> bool:
    return case["test"] or cases.expected(case, chosen.allows(case["mac"]))


def is_alarm(case: dict, chosen: settings.Settings, at: float) -> bool:
    """Is it worth a message, and has nobody seen it yet? One that goes on after somebody has
    seen it is an alarm again only when it gets worse."""
    seen = chosen.seen if chosen.seen < at + limits.MINUTE else 0.0     # the clock was set back
    return case["level"] >= SEARCHES and not is_expected(case, chosen) \
        and case["rose"] > seen and at - case["last"] < limits.ALARM_FOR


def alarms(config, at: Optional[float] = None, now: Optional[Live] = None) -> List[dict]:
    """The cases that wait for somebody, the worst first and of those the newest. None while the
    Tripwire is switched off: whoever does that has seen them."""
    at = time.time() if at is None else at
    now = live(config, at) if now is None else now
    if not now.settings.on:
        return []
    found = [c for c in all_cases(config, now, at) if is_alarm(c, now.settings, at)]
    return sorted(found, key=lambda c: (-c["level"], -c["last"]))


def names_path(config) -> Path:
    return shelf.live_dir(config) / "names.json"


def names(config) -> Dict[str, str]:
    """case -> name of the visitor, for the alarms: the dashboard has looked them up
    (:mod:`core.tripwire.notices`), and the front panel has no address book."""
    data = files.read_json(names_path(config))
    return {str(k): v for k, v in data.items() if isinstance(v, str)} \
        if isinstance(data, dict) else {}


def news(config, at: Optional[float] = None) -> List[dict]:
    """The alarms for the bar on every page and for the front panel, the worst first:
    ``id, title, name, level, last, rose``. Cheap: no address book is read."""
    at = time.time() if at is None else at
    found = alarms(config, at)
    known = names(config) if found else {}
    out = []
    for c in found:
        name = known.get(c["id"]) or who(config, None, c["ip"], c["mac"])["name"]
        out.append({"id": c["id"], "title": words.title(c, name), "name": name,
                    "level": c["level"], "last": c["last"], "rose": c["rose"]})
    return out


# --------------------------------------------------------------------------- for the page
def _shown(case: dict, chosen: settings.Settings, config, book: Any, at: float) -> dict:
    visitor = who(config, book, case["ip"], case["mac"])
    if case["crowd"]:
        visitor = {**visitor, "name": "Many addresses", "plain": "Many addresses", "hint": "",
                   "key": ""}
    elif case["test"]:
        visitor = {**visitor, "name": "This box", "plain": "This box", "hint": "", "key": "",
                   "about": ""}
    title = words.title(case, visitor["name"])
    return {"id": case["id"], "level": case["level"], "look": words.SHOWN[case["level"]],
            "kind": words.LEVELS[case["level"]], "title": title,
            "at": words.moment(case["last"], at), "last": case["last"], "first": case["first"],
            "going_on": not case["over"] and at - case["last"] < 60, "test": case["test"],
            "expected": is_expected(case, chosen), "who": visitor, "ip": case["ip"],
            "mac": case["mac"], "lines": words.lines(case, at), "why": words.why(case),
            "means": words.means(case, visitor["router"]),
            "todo": words.todo(case, visitor["known"]),
            "new": is_alarm(case, chosen, at),
            "may": [{"key": w, "text": words.allowed(w)} for w in _may(case)]}


def _may(case: dict) -> List[str]:
    """What the owner can call all right about this case: what it did, or everything."""
    if not case["mac"] or case["test"] or case["crowd"]:
        return []
    did = sorted(cases.does(case), key=lambda w: (w != settings.SEARCH, w))
    return [*(did if len(did) <= 3 else ()), settings.ALL]


def _suggestions(found: List[dict], chosen: settings.Settings, config, book: Any,
                 at: float) -> List[dict]:
    """A known device that searches again and again and never tried a door: ask whether that is
    its work."""
    times: Dict[str, List[dict]] = {}
    for c in found:
        if at - c["last"] < limits.SUGGEST_DAYS * limits.DAY and c["mac"] \
                and not is_expected(c, chosen):
            times.setdefault(c["mac"], []).append(c)
    out = []
    for mac, those in times.items():
        visitor = who(config, book, those[0]["ip"], mac)
        if len(those) >= limits.SUGGEST and visitor["known"] \
                and all(c["asked"] and cases.does(c) == {"search"} for c in those):
            out.append({"id": those[0]["id"], "name": visitor["name"], "n": len(those)})
    return out


def headline(now: Live, found: List[dict], at: float) -> Tuple[str, str]:
    """(the one sentence, its level). ``found``: shown cases, the newest first."""
    if now.state == "off":
        return "The Tripwire is switched off", "off"
    if now.state == "stopped":
        return "The Tripwire does not run", "warn"
    if now.state == "waiting":
        return "The Tripwire has no home network to listen to", "warn"
    real = [c for c in found if not c["expected"]]
    worst = max((c for c in real if c["new"]), key=lambda c: (c["level"], c["last"]),
                default=None)
    if worst is None and deaf(now):
        return "The Tripwire does not hear everything", "warn"
    if worst is None and real and at - real[0]["last"] < limits.DAY:
        worst = real[0]
    if worst is not None:
        return f"{worst['at']} {worst['title']}", worst["look"]
    since = number(now.now.get("since"), at)
    since = max(since, real[0]["last"]) if real else since
    if at - since < limits.MINUTE:
        return "It has begun to listen", "good"
    return f"Nobody has touched it for {words.length(at - since)}", "good"


def view(config, book: Any = None, at: Optional[float] = None) -> dict:
    """Everything the page shows. ``book``: the address book (``core.radio.known.known``)."""
    at = time.time() if at is None else at
    now = live(config, at)
    chosen, home = now.settings, now.now.get("home") if now.state == "on" else None
    raw = all_cases(config, now, at)
    found = [_shown(c, chosen, config, book, at) for c in raw]
    title, level = headline(now, found, at)
    states = now.now.get("doors") if isinstance(now.now.get("doors"), dict) else {}
    doors = [{**d._asdict(), "on": chosen.door(k), "state": states.get(k, "off"),
              "why": _DOOR.get(states.get(k, "off"), "") if chosen.door(k) else ""}
             for k, d in DOORS.items()]
    spans = shelf.read_spans(files.read_json(settings.folder(config) / "listened.json"))
    old = at - limits.KEEP_DAYS * limits.DAY
    since = number(now.now.get("since")) if now.state == "on" else None
    return {
        "state": now.state, "why": now.why, "on": chosen.on, "headline": title, "level": level,
        "at": at, "home": home, "doors": doors, "open": sum(d["state"] == "open" for d in doors),
        "ears": deaf(now), "askers": int(number(now.now.get("askers"), 0)),
        "learning": int(number(now.now.get("learning"), 0)),
        "trouble": str(now.now.get("trouble") or ""),
        "since": words.moment(since, at) if since else "",
        "holes": [words.hole(h, at) for h in shelf.holes(spans, old)][::-1],
        "new": sum(c["new"] for c in found), "notify": chosen.notify,
        # "I have seen it" means these, and none that comes while the page is on its way.
        "newest": max((c["rose"] for c in raw if is_alarm(c, chosen, at)), default=0.0),
        "cases": [c for c in found if not c["expected"]],
        "fine": [c for c in found if c["expected"]],
        "suggest": _suggestions(raw, chosen, config, book, at),
        "expected": [{**row, "name": who(config, book, "", row["mac"])["name"]
                      if book and book.exact(row["mac"]) else row["name"] or row["mac"],
                      "may": [{"key": w, "text": words.allowed(w)} for w in row["what"]]}
                     for row in settings.as_rows(chosen)],
        "silence": words.SILENCE}


def find_case(config, id_: str, at: Optional[float] = None) -> Optional[dict]:
    at = time.time() if at is None else at
    return next((c for c in all_cases(config, live(config, at), at) if c["id"] == id_), None)


def own_doors(config) -> Tuple[str, Dict[int, str]]:
    """(the address of the false doors, port -> title) while they are open: a scan must not
    take them for services of this box. ("", {}) when there are none."""
    now = live(config)
    home = now.now.get("home") if now.state == "on" else None
    if not isinstance(home, dict):
        return "", {}
    states = now.now.get("doors") if isinstance(now.now.get("doors"), dict) else {}
    return str(home.get("ip") or ""), {
        DOORS[k].port: DOORS[k].title for k, s in states.items() if s == "open" and k in DOORS}
