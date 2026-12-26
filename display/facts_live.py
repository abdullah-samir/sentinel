# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the graphs show: how busy the processor is, its temperature, the memory in use, what
goes over the network and to the disk, and what the sensor board says of itself.

It is measured every two seconds, whatever the panel shows, and every second while a graph is on
the screen. So a graph has its past when it is opened. For each length of time that a graph can
show there are 120 columns, and only a few more are kept: a day takes no more memory than two
minutes, and nothing is written to the SD card.
"""
from __future__ import annotations

import os
from collections import deque
from pathlib import Path
from typing import Callable, Deque, Dict, Mapping, Optional, Tuple

from core.provisioning_iface import SYS_NET
from core.radio.files import number
from core.resources import read_resources
from display.facts import Facts, Source
from display.facts_radio import heard
from display.model import COLUMNS, HOLE_S, SPANS, Live, Slot

STAT = Path("/proc/stat")
DEVICES = Path("/sys/dev/block")
PAGES = ("system", "live")
SOONEST_S = .5                                  # over less time than this a rate says little
SECTOR = 512                                    # bytes; the kernel always counts in these
BOARD = {"board": "temp", "frames": "frames_s"}     # a graph's name, and the engine's name for it
BOARD_S = 2.0                                   # the engine's file is not read more often for it


def _numbers(path: Path) -> Tuple[int, ...]:
    try:
        return tuple(int(n) for n in path.read_text(encoding="ascii").split())
    except (OSError, ValueError):
        return ()


def _processor() -> Dict[str, Tuple[int, int]]:
    """``{"cpu": (time idle, time in all), "cpu0": ...}`` since the start. Waiting for the disk is
    idle time, as in the dashboard."""
    out = {}
    try:
        lines = STAT.read_text(encoding="ascii").splitlines()
    except OSError:
        return out
    for name, *said in (line.split() for line in lines if line.startswith("cpu")):
        times = [int(n) for n in said if n.isdigit()]
        if len(times) >= 5:
            out[name] = (times[3] + times[4], sum(times))
    return out


def disk_file(root) -> Optional[Path]:
    """Where the kernel counts what goes to and from the whole disk that ``root`` is on."""
    try:
        at = os.stat(root).st_dev
        part = (DEVICES / f"{os.major(at)}:{os.minor(at)}").resolve(strict=True)
    except OSError:
        return None
    return (part.parent if (part / "partition").exists() else part) / "stat"


class Recorder:
    """The columns of every graph, and the counters as they were at the last look."""

    def __init__(self, disk: Optional[Path]) -> None:
        self.disk = disk
        self.at: Optional[float] = None         # when it was last looked at
        self.counted: Dict[str, int] = {}
        self.times: Dict[str, Tuple[int, int]] = {}
        self.now: Dict[str, float] = {}
        self.cores: Tuple[float, ...] = ()
        self.memory: Optional[Tuple[int, int]] = None
        self.board: Dict[str, float] = {}       # what the sensor board said last ...
        self.asked: Optional[float] = None      # ... and when that was read
        # a few more than are shown: a hole at the left edge is closed with them
        self.slots: Dict[int, Deque[Slot]] = {step: deque(maxlen=COLUMNS + HOLE_S)
                                              for step in SPANS}
        self._sums: Dict[int, dict] = {step: {} for step in SPANS}
        self.newest = self.shown = Live()       # shown: what the pages were given last

    def look(self, t: float, interface: str, board: Callable[[], Mapping[str, object]]) -> None:
        """``board``: reads what the engine knows of the sensor board."""
        if self.at is not None and t - self.at < SOONEST_S:
            return
        said = read_resources(cpu_interval=0)
        self.now = {name: value for name, value in (
            ("temperature", said["temp_c"]),
            ("memory", said["mem_percent"] and said["mem_percent"] / 100)) if value is not None}
        self.memory = (said["mem_used"], said["mem_total"]) if "memory" in self.now else None
        if self.asked is None or t - self.asked >= BOARD_S:
            self.asked, said = t, board()
            self.board = {name: float(value) for name, field in BOARD.items()
                          if (value := number(said.get(field))) is not None}
        self.now.update(self.board)
        self._busy()
        self._rates(t, interface)
        self.at = t
        self._keep(t)
        self.newest = Live(self.now, {step: tuple(slots) for step, slots in self.slots.items()},
                           self.cores, self.memory)

    def _busy(self) -> None:
        times, before = _processor(), self.times
        busy = {name: 1 - (idle - before[name][0]) / (total - before[name][1])
                for name, (idle, total) in times.items()
                if name in before and total > before[name][1]}
        # the kernel's idle time can go back by a moment
        busy = {name: min(1.0, max(0.0, share)) for name, share in busy.items()}
        self.times = times
        if "cpu" in busy:
            self.now["processor"] = busy.pop("cpu")
        self.cores = tuple(busy[name] for name in sorted(busy, key=lambda n: int(n[3:])))

    def _rates(self, t: float, interface: str) -> None:
        """What the counters have grown by. One that is new, or that began again, says nothing
        yet: that of another interface has another name here."""
        counted = {}
        for what, way in (("received", "rx"), ("sent", "tx")) if interface else ():
            count = _numbers(SYS_NET / interface / "statistics" / f"{way}_bytes")
            if count:
                counted[f"{what} {interface}"] = count[0]
        disk = _numbers(self.disk) if self.disk else ()
        if len(disk) > 6:
            counted["disk"] = (disk[2] + disk[6]) * SECTOR
        for name, count in counted.items():
            before = self.counted.get(name)
            if before is not None and count >= before:
                self.now[name.split()[0]] = (count - before) / (t - self.at)
        self.counted = counted

    def _keep(self, t: float) -> None:
        for step, slots in self.slots.items():
            number, sums = int(t // step), self._sums[step]
            if slots and slots[-1].number == number:
                slots.pop()
            else:
                sums.clear()
            for name, value in self.now.items():
                low, total, times, high = sums.get(name, (value, 0.0, 0, value))
                sums[name] = (min(low, value), total + value, times + 1, max(high, value))
            slots.append(Slot(number, {name: (low, total / times, high)
                                       for name, (low, total, times, high) in sums.items()}))


def _board(facts: Facts) -> Mapping[str, object]:
    now = heard(facts)
    return now.board if now.fresh else {}


def read_live(facts: Facts) -> dict:
    """What it returns only changes while somebody can see it: with every change the panel draws
    a picture."""
    if "live" not in facts.cache:
        facts.cache["live"] = Recorder(disk_file(facts.config.root))
    recorder = facts.cache["live"]
    recorder.look(facts.clock(), facts.values("network").get("interface", ""),
                  lambda: _board(facts))
    if facts.page in PAGES:
        recorder.shown = recorder.newest
    return {"live": recorder.shown}


def newest(facts: Facts) -> dict:
    """For a page that opens: without this, its first picture would be of the last time."""
    recorder = facts.cache.get("live")
    if recorder is None:
        return {}
    recorder.shown = recorder.newest
    return {"live": recorder.shown}


SOURCES = (Source("live", read_live, 2, 2, PAGES, 1, direct=True, at_once=newest),)
