# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The book: adds up what the witness counts, second by second, and writes the receipt.

Nothing here reads a file, a clock or the network. Seconds are those since the start of the
machine, as the witness counts them; only :meth:`Book.record` turns them into times of day.

A line of the witness::

    {"second": 812, "heard": {"192.0.2.7": 3}, "cards": {"wlan0": 5210}, "blind": [],
     "sent": [[address, kind, port, packets, bytes, card, group, program, for_scan, name], ...]}

``group`` is the number of the sender's control group. ``for_scan``: a packet that the kernel sent
by itself, to an address that the scan was asking at that time. ``name``: a question for a name.
The record is described in deploy/RECEIPT.md.
"""
from __future__ import annotations

import json
import math
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from core.receipt.places import EVERYBODY, INSIDE, Places
from core.receipt.silence import Silence

VERSION = 1
KINDS = ("who_has", "ping", "knock", "tcp", "udp", "other")
KERNEL = "the system itself"                # stands for a program, where none has sent it

# How much a record holds. All packets are counted; what goes beyond this has no line of its own.
DEVICES, OUTSIDE_ROWS, SILENT, OWN, PROGRAMS, STEPS = 1024, 40, 20, 12, 12, 600
ROOM = 150_000                              # bytes of JSON
_ADDRESSES = 70_000                         # of the network, while adding up: a /16 has 65,536
_ELSEWHERE = 2_000                          # rows for other places, while adding up


class Address:
    """What went to one address of the network, and what came from it."""

    __slots__ = ("packets", "bytes", "kinds", "busiest", "busiest_at", "heard", "last_heard",
                 "others", "silence")

    def __init__(self) -> None:
        self.packets = self.bytes = self.busiest = self.busiest_at = 0
        self.heard = self.last_heard = self.others = 0
        self.kinds = dict.fromkeys(KINDS, 0)
        self.silence: Optional[Silence] = None


class Book:
    def __init__(self, places: Places, group: int, start: float, *,
                 routers: Callable[[], Iterable[str]] = lambda: (),
                 sender: Callable[[int], Tuple[str, str]] = lambda n: (f"group:{n}", f"group {n}"),
                 modules: Optional[List[Tuple[float, str]]] = None,
                 external: bool = False) -> None:
        """``group``: the scan's. ``start``: since when it is counted. ``sender`` names another
        group. ``modules``: (since when, which one is at work), in their order; whoever knows
        adds to it. ``external``: the run may ask services on the internet (nmap's scripts)."""
        self._places, self._group, self._start = places, group, start
        self._routers, self._sender, self._external = routers, sender, external
        self._modules = modules if modules is not None else []
        self._seconds: Dict[int, int] = {}                  # packets of the scan
        self._top = int(start)                              # the busiest of them
        self._until = int(start)
        self._addresses: Dict[str, Address] = {}
        self._elsewhere: Dict[Optional[tuple], Dict[str, int]] = {}
        self._own: Dict[str, Dict[str, Any]] = {}
        self._kinds = dict.fromkeys(KINDS, 0)
        self._programs: Counter = Counter()
        self._cards_counted: Counter = Counter()
        self._cards: Dict[str, int] = {}
        self._devices = 0                                   # asked, and heard
        self._ways: Optional[set] = None                    # the routers, read once a second
        self.packets = self.bytes = self.everybody = self.lookups = self.outside = self.lost = 0
        self.blind: List[str] = []

    def add(self, line: Dict[str, Any]) -> None:
        """One second, as the witness tells it."""
        second = int(line["second"])
        self._until, self._ways = max(self._until, second), None
        self._cards.update(line["cards"])
        self.blind = list(line["blind"])
        asked: Counter = Counter()
        before = self.packets
        full = bool(line["heard"].get("")) or any(not row[1] for row in line["sent"])
        for (address, kind, port, packets, size, card, group, program, for_scan,
             name) in line["sent"]:
            self._cards_counted[card] += packets
            if group == self._group or for_scan:
                self._scan_sent(address, kind, port, packets, size,
                                "" if for_scan else program, name, second)
                asked[address] += packets
            else:
                self._other_sent(address, packets, size, group)
        self._seconds[second] = self._seconds.get(second, 0) + self.packets - before
        if self._seconds[second] > self._seconds.get(self._top, 0):
            self._top = second
        self._answers(second, asked, line["heard"], full)

    def _scan_sent(self, address: str, kind: str, port: int, packets: int, size: int,
                   program: str, name: int, second: int) -> None:
        self.packets += packets
        self.bytes += size
        self._programs[_clean(program) or KERNEL] += packets
        if not kind:                                        # the table was full
            self._kinds["other"] += packets
            self.lost += packets
            return
        self._kinds[kind if kind in KINDS else "other"] += packets
        place = self._places.of(address)
        if place == EVERYBODY:
            self.everybody += packets
        elif place == INSIDE:
            entry = self._address(address)
            if entry is None:
                self.lost += packets
                return
            if entry.heard and not entry.packets:
                self._devices += 1
            entry.packets += packets
            entry.bytes += size
            entry.kinds[kind if kind in KINDS else "other"] += packets
        elif name or (kind == "who_has" and self._is_router(address)):
            self.lookups += packets
        else:
            self._went_out(address, kind, port, _clean(program), packets, second)

    def _is_router(self, address: str) -> bool:
        if self._ways is None:
            self._ways = set(self._routers())
        return address in self._ways

    def _address(self, address: str) -> Optional[Address]:
        entry = self._addresses.get(address)
        if entry is None and len(self._addresses) < _ADDRESSES:
            entry = self._addresses[address] = Address()
        return entry

    def _went_out(self, address: str, kind: str, port: int, program: str, packets: int,
                  second: int) -> None:
        self.outside += packets
        key: Optional[tuple] = (address, kind, port, program)
        if key not in self._elsewhere and len(self._elsewhere) >= _ELSEWHERE:
            key = None                                      # one row for all the rest
        self._elsewhere.setdefault(key, {"packets": 0, "first": second})["packets"] += packets

    def _other_sent(self, address: str, packets: int, size: int, group: int) -> None:
        key, label = self._sender(group)
        row = self._own.setdefault(key, {"key": key, "label": label, "packets": 0, "bytes": 0})
        row["packets"] += packets
        row["bytes"] += size
        if address and self._places.of(address) == INSIDE:
            entry = self._address(address)
            if entry is not None:
                entry.others += packets

    def _answers(self, second: int, asked: Counter, heard: Dict[str, int],
                 full: bool) -> None:
        """``full``: the table had no more room, so an answer may be there without its address.
        A device that seems to say nothing in such a second did not fall silent."""
        for address in {*asked, *heard}:
            if self._places.of(address) != INSIDE:
                continue
            entry = self._address(address)
            if entry is None:
                continue
            sent, came = asked.get(address, 0), int(heard.get(address, 0))
            if sent > entry.busiest:
                entry.busiest, entry.busiest_at = sent, second
            if came:
                if entry.packets and not entry.heard:
                    self._devices += 1
                entry.heard += came
                entry.last_heard = second
                entry.silence = entry.silence or Silence()
            if entry.silence and (came or not full):
                entry.silence.add(second, sent, came)

    def _span(self) -> range:
        return range(int(self._start), self._until + 1)

    def _module_of(self) -> Dict[int, str]:
        """For every second the module that was at work for the longest part of it."""
        found: Dict[int, str] = {}
        marks = [(-math.inf, ""), *self._modules]
        at = 0
        for second in self._span():
            while at + 1 < len(marks) and marks[at + 1][0] <= second:
                at += 1
            times: Counter = Counter()
            here, since = at, float(second)
            while True:
                until = marks[here + 1][0] if here + 1 < len(marks) else math.inf
                times[marks[here][1]] += min(until, second + 1.0) - since
                if until >= second + 1:
                    break
                here, since = here + 1, until
            found[second] = max(times, key=times.__getitem__)
        return found

    def now(self) -> Dict[str, int]:
        """The numbers that count along while the scan runs."""
        return {"packets": self.packets, "devices": self._devices,
                "now": self._seconds.get(self._until, 0),
                "busiest": self._seconds.get(self._top, 0),
                "outside": self.outside, "lookups": self.lookups}

    def counted_for(self) -> float:
        """Seconds."""
        return self._until + 1 - self._start

    def record(self, offset: float, end: float = math.inf, state: str = "ok",
               why: str = "") -> Dict[str, Any]:
        """The receipt. ``end``: when the counting ended, if the last second is not a whole one.
        ``offset``: what to add to a second for the time of day. One number for the whole
        record: the clock can be set while a scan runs, and the times in here still fit each
        other."""
        def at(second: float) -> str:
            try:
                return datetime.fromtimestamp(second + offset, timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")
            except (OverflowError, ValueError, OSError):
                return ""

        module, top = self._module_of(), self._top
        most, end = self._seconds.get(top, 0), min(end, self._until + 1)
        asked = [(a, e) for a, e in self._addresses.items() if e.packets]
        devices = [self._device(a, e, at, module) for a, e in asked if e.heard]
        devices.sort(key=lambda d: -d["packets"])
        rows = _most_telling(devices, DEVICES)
        empty = [e for _a, e in asked if not e.heard]
        for row in _silent(rows)[SILENT:]:
            row["points"] = []
        elsewhere = self._elsewhere_rows(at, module)
        own = sorted(self._own.values(), key=lambda row: -row["packets"])
        record = {
            "version": VERSION, "state": state, "why": why,
            "from": at(self._start), "to": at(end), "seconds": max(1, round(end - self._start)),
            "verdict": ("outside" if self.outside else "lookups" if self.lookups else
                        "inside" if self.packets else "listened"),
            "total": {"packets": self.packets, "bytes": self.bytes,
                      "to_devices": sum(d["packets"] for d in devices),
                      "to_empty": sum(e.packets for e in empty), "to_all": self.everybody,
                      "lookups": self.lookups, "outside": self.outside,
                      "busiest": {"packets": most, "at": at(top) if most else "",
                                  "module": module.get(top, "") if most else ""}},
            "kinds": dict(self._kinds),
            "programs": [{"name": name, "packets": n}
                         for name, n in self._programs.most_common(PROGRAMS)],
            "steps": self._steps(module),
            "devices": rows, "devices_more": len(devices) - len(rows),
            "empty": {"addresses": len(empty), "packets": sum(e.packets for e in empty)},
            "outside": elsewhere[:OUTSIDE_ROWS],
            "outside_more": max(0, len(elsewhere) - OUTSIDE_ROWS),
            "own": [dict(row) for row in own[:OWN]],
            "timeline": self._timeline(module),
            "cards": [{"iface": name, "counted": self._cards_counted[name], "card": n}
                      for name, n in sorted(self._cards.items())
                      if n or self._cards_counted[name]],
            "lost": self.lost}
        return _fitting(record)

    @staticmethod
    def _device(address: str, e: Address, at: Callable[[float], str],
                module: Dict[int, str]) -> Dict[str, Any]:
        silent = e.silence.worst() if e.silence else None
        if silent:
            silent["from"] = at(silent["from"])
        return {"ip": address, "packets": e.packets, "bytes": e.bytes, "busiest": e.busiest,
                "busiest_at": at(e.busiest_at), "busiest_module": module.get(e.busiest_at, ""),
                "kinds": dict(e.kinds), "heard": e.heard, "last_heard": at(e.last_heard),
                "others": e.others, "silent": silent}

    def _elsewhere_rows(self, at: Callable[[float], str],
                        module: Dict[int, str]) -> List[Dict[str, Any]]:
        rows = []
        for key, row in sorted(self._elsewhere.items(), key=lambda kv: -kv[1]["packets"]):
            address, kind, port, program = key or ("", "other", 0, "")
            by = module.get(row["first"], "")
            asked_for = self._external and by == "red.nse_enum" and program == "nmap"
            rows.append({"address": address, "port": port, "kind": kind, "program": program,
                         "module": by, "packets": row["packets"], "first": at(row["first"]),
                         "why": "external_checks" if asked_for else ""})
        return rows

    def _steps(self, module: Dict[int, str]) -> List[Dict[str, Any]]:
        """What was sent while each module was at work, in the order in which they began."""
        steps: Dict[str, Dict[str, Any]] = {}
        for second in self._span():
            name = module[second]
            if name:
                row = steps.setdefault(name, {"module": name, "packets": 0, "seconds": 0,
                                              "busiest": 0})
                packets = self._seconds.get(second, 0)
                row["packets"] += packets
                row["seconds"] += 1
                row["busiest"] = max(row["busiest"], packets)
        return list(steps.values())

    def _timeline(self, module: Dict[int, str]) -> Dict[str, Any]:
        span = self._span()
        step = max(1, math.ceil(len(span) / STEPS))
        names, packets, which = [""], [], []
        for begin in range(span.start, span.stop, step):
            part = range(begin, min(begin + step, span.stop))
            packets.append(sum(self._seconds.get(s, 0) for s in part))
            name = Counter(module[s] for s in part).most_common(1)[0][0]
            if name not in names:
                names.append(name)
            which.append(names.index(name))
        return {"step": step, "packets": packets, "modules": names, "module": which}


def _clean(name: str) -> str:
    """The name of a program, which can call itself what it likes."""
    return "".join(c for c in str(name) if c.isprintable())[:40]


def _silent(devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The silences among them, the longest first."""
    return sorted((d["silent"] for d in devices if d["silent"]), key=lambda s: -s["seconds"])


def _most_telling(devices: List[Dict[str, Any]], keep: int) -> List[Dict[str, Any]]:
    """At most ``keep`` of them, in the same order: those that fell silent, and those that got
    the most packets."""
    first = sorted(range(len(devices)),
                   key=lambda i: (devices[i]["silent"] is None, -devices[i]["packets"]))
    return [devices[i] for i in sorted(first[:keep])]


def _fitting(record: Dict[str, Any]) -> Dict[str, Any]:
    """The record within ``ROOM``: first the pictures of all but five silent devices go, then
    lines of the devices that got the least."""
    size = len(json.dumps(record))
    if size > ROOM:
        for row in _silent(record["devices"])[5:]:
            row["points"] = []
        size = len(json.dumps(record))
    while size > ROOM and record["devices"]:
        there = record["devices"]
        record["devices"] = _most_telling(there, min(len(there) - 1, len(there) * ROOM // size))
        record["devices_more"] += len(there) - len(record["devices"])
        size = len(json.dumps(record))
    return record
