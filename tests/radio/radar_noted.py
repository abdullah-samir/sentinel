# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Invented notes of the movement radar, for the tests of its files and of their pages, and a box
without an engine that turns a :class:`core.radio.motion_record.Records`."""
from __future__ import annotations

import random
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.radio import files, motion_book as book
from core.radio.motion_past import LETTERS
from tests.radio import simboard as sim

NET = sim.ROUTER.lower()
NOON = time.mktime((2026, 12, 29, 12, 0, 0, 0, 0, -1))       # on the box's own clock
NAMES = ("router", "lamp", "camera", "Sam's phone")
IDS = (NET, sim.LAMP.lower(), sim.CAMERA.lower(), sim.PHONE.lower())


def config(root: Path) -> Any:
    return SimpleNamespace(root=root)


def points(names: Sequence[str] = NAMES, ids: Sequence[str] = IDS) -> List[Dict[str, Any]]:
    out = []
    for i, name in enumerate(names):
        id_ = ids[i] if i < len(ids) else f"02:00:00:00:01:{i:02x}"
        out.append({"key": f"d{i}" if i else "router", "id": id_, "name": name,
                    "kind": "router" if not i else "phone" if "phone" in name else "fixed",
                    "x": round(.1 * i, 2), "y": .6, "known": i == 1, "ring": 2,
                    "band": "2.4"})
    return out


def rows(n: int, moves: Sequence[Tuple[int, int]] = (), much: bool = False, lines: int = 4,
         seed: int = 1) -> List[list]:
    """Seconds as the radar tells them: quiet lines tremble a little, others when it moves."""
    luck = random.Random(seed)
    out: List[list] = []
    for s in range(n):
        moving = any(a <= s < b for a, b in moves)
        letters = "".join(LETTERS[min(61, int(abs(luck.gauss(28 if moving and i % 3 else 6, 4))))]
                          for i in range(lines))
        if moving:
            cloud = [round(luck.uniform(-.6, .6), 2) for _ in range(2)] + [.21, .12, 34.5, .8]
            out.append(["M" if much else "m", letters, [cloud], "walk", []])
        else:
            out.append(["s", letters])
    return out


def note(config_: Any, at: float, seconds: Sequence[list], run: str = "a1b2c3", net: str = NET,
         scene: Optional[List[dict]] = None, begin: bool = True, end: str = "",
         events: Sequence[dict] = (), rooms: Optional[Sequence[Sequence[str]]] = None) -> None:
    """Write a run (or a piece of one) as the box does it: a line for each minute. ``rooms``: those that were lit
    in each second; without them the lines are as the program wrote them before rooms were noted."""
    scene = points() if scene is None else scene
    lines: List[Dict[str, Any]] = []
    if begin:
        lines += [{"k": "on", "at": at, "run": run, "net": net, "wifi": "Lab-WiFi"},
                  {"k": "map", "at": at, "run": run, "points": scene}]
    keys = [p["key"] for p in scene]
    for i in range(0, len(seconds), 60):
        lines.append(book.rows_line(int(at) + i, run, keys, seconds[i:i + 60], rooms and rooms[i:i + 60]))
    lines += [{"k": "event", "run": run, "much": False, "speed": "walk", "lines": ["d1", "router"],
               "on": False, **e} for e in events]
    if end:
        lines.append({"k": "off", "at": at + len(seconds), "run": run, "why": end})
    book.append(config_, lines)


def text(config_: Any) -> str:
    """Everything that is on the card, as text."""
    return "".join(p.read_text("utf-8") for _, p, _ in book.days(config_))


class Box:
    """What :class:`Records` needs of the engine. ``run`` lets time pass; jobs run at once, unless
    their name is in ``hold``."""

    def __init__(self, root: Path, at: float = NOON, seconds: float = 100.0) -> None:
        self.config, self.time, self.steady = config(root), at, seconds
        self.hold: set = set()
        self.held: List[Tuple[str, Callable, Callable]] = []
        self.done: List[Callable] = []
        self.stores = 0

    def now(self) -> float:
        return self.time

    def mono(self) -> float:
        return self.steady

    def load(self, name: str, default: Any = None) -> Any:
        return files.read_json(files.folder(self.config) / f"{name}.json", default)

    def store(self, name: str, value: Any) -> bool:
        self.stores += 1
        files.write_json(files.folder(self.config) / f"{name}.json", value, durable=True)
        return True

    def job(self, name: str, work: Callable, done: Callable) -> bool:
        if any(n == name for n, *_ in self.held):
            return False
        self.held.append((name, work, done))
        if name not in self.hold:
            self.release(name)
        return True

    def release(self, name: str) -> None:
        for job in [j for j in self.held if j[0] == name]:
            result, error = None, None
            try:
                result = job[1]()
            except Exception as e:  # noqa: BLE001 - as the engine does it
                error = e
            self.held.remove(job)
            self.done.append(lambda d=job[2], r=result, e=error: d(r, e))

    def turn(self) -> None:
        """What jobs have brought comes at the next turn."""
        done, self.done = self.done, []
        for tell in done:
            tell()
