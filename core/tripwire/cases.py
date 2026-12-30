# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Stories, not lines: everything that one device does in one go is one case.

A case is a plain dict, as it is stored and shown::

    {"id", "mac", "ip", "first", "last",      who, and from when to when (time of day)
     "level": 1 | 2 | 3, "rose",              see level(), and when it became that
     "doors": {door: {"n", "spoke", "name", "password", "with"}},
     "asked": {"n", "s"}, "ports": {"n", "s"},  addresses of the network, ports of this box
     "steps": [{"at", "last", "do", "door", "n", "s"}],
     "usual", "test", "crowd", "over"}

Nothing in it is text that a visitor has sent. Pure: :class:`Book` is told what happened and
when (``t``: a steady clock, ``wall``: the time of day), and says which cases have changed.
"""
from __future__ import annotations

import secrets
from typing import Any, Callable, Dict, List, Optional

from core.oui import mac_key
from core.radio.files import number
from core.tripwire import limits
from core.tripwire.table import DOORS

NOTE, SEARCHES, TRIES = 1, 2, 3
WITH = ("browser", "nmap", "curl", "script")        # what a visitor's program calls itself
DOES = ("asked", "ports", "knock", "open", "spoke", "name", "password", "refused")
CROWD_MOST = 10_000
STEPS_MOST = 2 + 6 * len(DOORS)


def level(case: dict) -> int:
    """How serious it is, from what was observed and nothing else:

    3 it tries to get in: a name or a password was typed, or it searched and then talked to a
      false door;
    2 it searches: it asked for many addresses, tried many ports, or several false doors;
    1 a note: one or two false doors were touched, or it asks for many on its first day here."""
    doors = case["doors"].values()
    searched = bool(case["asked"] and not case["usual"]) or bool(case["ports"])
    if any(d["name"] or d["password"] for d in doors) or \
            searched and any(d["spoke"] for d in doors):
        return TRIES
    if searched or len(case["doors"]) >= limits.DOORS or case["crowd"]:
        return SEARCHES
    return NOTE


def does(case: dict) -> frozenset:
    """What it did, in the words of ``settings.Expected.what``: doors, and "search"."""
    search = {"search"} if case["asked"] or case["ports"] else set()
    return frozenset(search | set(case["doors"]))


def expected(case: dict, allowed: frozenset) -> bool:
    """Has the owner said that all of it is all right?"""
    if case["crowd"] or not allowed:
        return False
    return "all" in allowed or does(case) <= allowed


def clean(data: Any) -> Optional[dict]:
    """A stored case in that shape, whatever the file held; None when it is none."""
    if not isinstance(data, dict) or not isinstance(data.get("id"), str) \
            or not 4 <= len(data["id"]) <= 40 or not data["id"].replace("-", "").isalnum():
        return None
    first, last = number(data.get("first")), number(data.get("last"))
    if first is None or last is None:
        return None
    out = _new(data["id"], first, _ip(data.get("ip")), mac_key(data.get("mac")))
    out["last"] = max(first, last)
    out["rose"] = min(out["last"], max(first, number(data.get("rose"), first)))
    for key, d in data["doors"].items() if isinstance(data.get("doors"), dict) else ():
        if key in DOORS and isinstance(d, dict):
            out["doors"][key] = {"n": _count(d.get("n")), **{k: d.get(k) is True for k in (
                "spoke", "name", "password")}, "with": d["with"] if d.get("with") in WITH else ""}
    for what in ("asked", "ports"):
        d = data.get(what)
        if isinstance(d, dict):
            out[what] = {"n": _count(d.get("n")), "s": max(0.0, number(d.get("s"), 0.0))}
    for s in data["steps"][:STEPS_MOST] if isinstance(data.get("steps"), list) else ():
        if isinstance(s, dict) and s.get("do") in DOES and number(s.get("at")) is not None:
            out["steps"].append({"at": s["at"], "last": max(s["at"], number(s.get("last"), 0.0)),
                                 "do": s["do"], "door": s["door"] if s.get("door") in DOORS else "",
                                 "n": _count(s.get("n")), "s": max(0.0, number(s.get("s"), 0.0))})
    out["crowd"] = _count(data.get("crowd"))
    for flag in ("usual", "test", "over"):
        out[flag] = data.get(flag) is True
    out["level"] = level(out)
    return out


def _count(value: Any) -> int:
    n = number(value, 0)
    return int(n) if 0 < n < 1e9 else 0


def _ip(value: Any) -> str:
    text = str(value or "")
    return text if len(text) <= 15 and text.replace(".", "").isdigit() else ""


def _new(id_: str, wall: float, ip: str, mac: str) -> dict:
    return {"id": id_, "mac": mac, "ip": ip, "first": wall, "last": wall, "level": NOTE,
            "rose": wall,
            "doors": {}, "asked": None, "ports": None, "steps": [],
            "usual": False, "test": False, "crowd": 0, "over": False}


class Book:
    """The cases that go on. ``token`` is for tests."""

    def __init__(self, token: Callable[[], str] = lambda: secrets.token_hex(3)) -> None:
        self._token = token
        self.open: Dict[str, dict] = {}                 # id -> case
        self._t: Dict[str, float] = {}                  # id -> steady time of its last event
        self._begun: List[float] = []                   # when the cases of this hour began
        self._changed: Dict[str, dict] = {}

    # --- what happened ------------------------------------------------------
    def knock(self, t: float, wall: float, ip: str, mac: str, door: str) -> None:
        """Somebody asked for a false door to be opened. Whether they came in is told by
        :meth:`opened`, a moment later or, on a busy box, a moment earlier."""
        case = self._case(t, wall, ip, mac)
        if not self._door(case, door)["n"]:
            self._step(case, wall, "knock", door)
        self._note(case, t, wall)

    def opened(self, t: float, wall: float, ip: str, mac: str, door: str,
               test: bool = False) -> None:
        case = self._case(t, wall, ip, mac, test)
        d, knocked = self._door(case, door), self._line(case, "knock", door)
        d["n"] += 1
        if knocked is not None:
            knocked.update(do="open", n=1, last=wall)
        else:
            self._step(case, wall, "open", door)
        self._note(case, t, wall)

    def spoke(self, t: float, wall: float, ip: str, mac: str, door: str, with_: str = "",
              test: bool = False) -> None:
        """It answered the greeting: more than a look whether the door is open."""
        case = self._case(t, wall, ip, mac, test)
        d = self._door(case, door)
        d["spoke"], d["with"] = True, with_ if with_ in WITH else d["with"]
        self._step(case, wall, "spoke", door)
        self._note(case, t, wall)

    def typed(self, t: float, wall: float, ip: str, mac: str, door: str, name: bool,
              password: bool, test: bool = False) -> None:
        case = self._case(t, wall, ip, mac, test)
        d = self._door(case, door)
        d["name"], d["password"] = d["name"] or name, d["password"] or password
        self._step(case, wall, "password" if password else "name", door)
        self._note(case, t, wall)

    def refused(self, t: float, wall: float, ip: str, mac: str, door: str) -> None:
        """More connections at once than the door takes."""
        case = self._case(t, wall, ip, mac)
        self._door(case, door)
        self._step(case, wall, "refused", door)
        self._note(case, t, wall)

    def asked(self, t: float, wall: float, ip: str, mac: str, found: Any) -> None:
        """It asked for many addresses of the network."""
        case = self._case(t, wall, ip, mac)
        case["usual"] = found.usual and (case["asked"] is None or case["usual"])
        self._search(case, wall, "asked", found)
        self._note(case, t, wall)

    def ports(self, t: float, wall: float, ip: str, mac: str, found: Any) -> None:
        """It tried many ports of this box."""
        case = self._case(t, wall, ip, mac)
        self._search(case, wall, "ports", found)
        self._note(case, t, wall)

    # --- which case -----------------------------------------------------------
    def _case(self, t: float, wall: float, ip: str, mac: str, test: bool = False) -> dict:
        found = None
        for id_, case in self.open.items():
            if t - self._t[id_] > limits.GAP or case["test"] != test:
                continue
            if case["crowd"]:
                continue
            if mac and case["mac"] == mac or ip and case["ip"] == ip and not (
                    mac and case["mac"]):
                found = case
                break
        if found is None:
            self._begun = [at for at in self._begun if t - at < limits.HOUR]
            crowded = not test and (len(self._begun) >= limits.CASES_HOUR
                                    or len(self.open) >= limits.OPEN_MOST)
            if crowded:
                return self._crowd(t, wall)
            self._begun.append(t)
            found = _new(f"{int(max(0, wall)):x}-{self._token()}", wall, ip, mac)
            found["test"] = test
            self.open[found["id"]] = found
            self._t[found["id"]] = t
        found["mac"], found["ip"] = found["mac"] or mac, ip or found["ip"]
        return found

    def _crowd(self, t: float, wall: float) -> dict:
        """So many different addresses in an hour are no home. They become one case."""
        case = next((c for id_, c in self.open.items()
                     if c["crowd"] and t - self._t[id_] <= limits.GAP), None)
        if case is None:
            case = _new(f"{int(max(0, wall)):x}-{self._token()}", wall, "", "")
            self.open[case["id"]] = case
            self._t[case["id"]] = t
        case["crowd"] = min(CROWD_MOST, case["crowd"] + 1)
        return case

    def _door(self, case: dict, door: str) -> dict:
        return case["doors"].setdefault(
            door, {"n": 0, "spoke": False, "name": False, "password": False, "with": ""})

    # --- the time line --------------------------------------------------------
    @staticmethod
    def _line(case: dict, do: str, door: str) -> Optional[dict]:
        return next((s for s in case["steps"] if s["do"] == do and s["door"] == door), None)

    def _step(self, case: dict, wall: float, do: str, door: str = "", n: int = 1,
              s: float = 0.0) -> None:
        """One line for each thing at each door; the same again only counts. So the longest
        time line has room on a screen, however long somebody tries."""
        line = self._line(case, do, door)
        if line is None:
            case["steps"].append({"at": wall - s, "last": wall, "do": do, "door": door, "n": n,
                                  "s": s})
        else:
            line["n"], line["last"] = line["n"] + n, max(wall, line["last"])

    def _search(self, case: dict, wall: float, what: str, found: Any) -> None:
        had, new = case[what], {"n": found.n, "s": round(found.seconds, 1)}
        if had is None:
            self._step(case, wall, what, "", found.n, new["s"])
            case["first"] = min(case["first"], wall - new["s"])   # before it was a search
        if had is None or found.n >= had["n"]:
            case[what] = new
        line = self._line(case, what, "")
        line.update(case[what], last=max(wall, line["last"]))

    def _note(self, case: dict, t: float, wall: float) -> None:
        self._t[case["id"]] = t
        case["last"] = max(wall, case["last"])
        was, case["level"] = case["level"], level(case)
        if case["level"] > was:
            case["rose"] = wall
        self._changed[case["id"]] = case

    # --- for the service ------------------------------------------------------
    def tick(self, t: float) -> None:
        """What has been quiet for long enough is over, and so is what has gone on for a day:
        whoever never stops is a new case each day."""
        for id_ in [i for i, at in self._t.items() if t - at > limits.GAP or
                    self.open[i]["last"] - self.open[i]["first"] > limits.DAY]:
            case = self.open.pop(id_)
            del self._t[id_]
            case["over"] = True
            self._changed[id_] = case

    def changed(self) -> List[dict]:
        """The cases that are new or different since the last call."""
        out, self._changed = list(self._changed.values()), {}
        return out

    def go_on(self, case: dict, t: float, wall: float, same_boot: bool = True) -> None:
        """After a restart of the service: a case that was not over yet. When the whole box was
        restarted it is over: until the clock is set nobody knows how long that took."""
        since = wall - case["last"]
        if same_boot and 0 <= since <= limits.GAP and len(self.open) < limits.OPEN_MOST:
            self.open[case["id"]] = case
            self._t[case["id"]] = t - since
        else:
            case["over"] = True
            self._changed[case["id"]] = case

    def shift(self, by: float) -> None:
        """The clock was set while cases go on: their times move with it."""
        for case in self.open.values():
            for key in ("first", "last", "rose"):
                case[key] += by
            for s in case["steps"]:
                s["at"] += by
                s["last"] += by
            self._changed[case["id"]] = case
