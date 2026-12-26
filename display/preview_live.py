# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the graphs: a Pi on which a scan has begun 70 seconds ago, and a sensor board that
has had more to do since."""
from __future__ import annotations

import math
import random
from dataclasses import replace
from typing import Callable, Dict

from display import graphs
from display.model import COLUMNS, SPANS, Live, Model, Slot, System

MEMORY = 8 * 2**30


def scanning(t: float) -> Dict[str, float]:
    """What was measured ``t`` seconds ago."""
    noise = random.Random(int(t * 10))
    wave = math.sin(t / 700) + math.sin(t / 5300)
    if t > 70:
        return {"processor": .06 + .02 * wave + .05 * noise.random() ** 3,
                "temperature": 47 + 1.5 * wave + .6 * noise.random(), "memory": .31 + .008 * wave,
                "received": 9e3 * noise.random(), "sent": 5e3 * noise.random(),
                "disk": 9e5 * noise.random() ** 9}
    since = 70 - t
    return {"processor": .52 + .13 * math.sin(since / 6) + .16 * noise.random(),
            "temperature": 62.6 - 15 * math.exp(-since / 28) + .7 * noise.random(),
            "memory": .31 + .07 * min(1.0, since / 45),
            "received": 1.9e5 + 9e5 * noise.random() ** 2,
            "sent": 1.5e5 + 5e5 * noise.random() ** 2, "disk": 7e6 * noise.random() ** 5}


def recorded(measured: Callable[[float], Dict[str, float]] = scanning, *,
             seconds: float = 86400.0) -> Live:
    """The columns of every graph, for a panel that has run for so long."""
    spans = {}
    for step in SPANS:
        slots = []
        for back in range(min(COLUMNS, int(seconds // step)) - 1, -1, -1):
            looks = [measured((back + part / 6) * step) for part in range(6 if step > 1 else 1)]
            slots.append(Slot(10**6 - back, {name: (
                min(look[name] for look in looks), sum(look[name] for look in looks) / len(looks),
                max(look[name] for look in looks)) for name in looks[0]}))
        spans[step] = tuple(slots)
    now = measured(0)
    return Live(now, spans, (.97, .41, .66, .58),
                (int(now["memory"] * MEMORY), MEMORY) if "memory" in now else None)


def with_board(t: float) -> Dict[str, float]:
    """The same with a sensor board that has the radio addition."""
    noise = random.Random(int(t * 10) + 1)
    warmer = 5 * (1 - math.exp(-max(0, 90 - t) / 30))
    return {**scanning(t), "board": round(48 + 1.5 * math.sin(t / 900) + warmer),
            "frames": 140 + 60 * noise.random() + (900 * noise.random() if t < 70 else 0)}


LIVE = recorded()
BOARD = recorded(with_board)


def add(show, over) -> None:
    from display.preview import MODEL

    def without(*names: str) -> Callable[[float], Dict[str, float]]:
        return lambda t: {k: v for k, v in scanning(t).items() if k not in names}

    def hot(t: float) -> Dict[str, float]:
        return {**scanning(t), "temperature": 83 - 24 * min(1.0, t / 110), "memory": .97,
                "processor": 1.0}

    def sheet(name: str, step: int = 1) -> graphs.GraphSheet:
        out = graphs.GraphSheet(graphs.BY_NAME[name])
        out.step = step
        return out

    def board(degrees: float, frames: float) -> Model:
        now = {"board": degrees, "frames": frames}
        return replace(MODEL, live=recorded(lambda t: {**scanning(t), **now}))

    both = replace(MODEL, live=BOARD)
    show("live-board", "live", both, offset=999)
    show("system-board", "system", both)
    for name, degrees, frames in (("cold", -3, 0), ("warm", 78, 4800), ("hot", 101, 12400)):
        show(f"system-board-{name}", "system", board(degrees, frames))
        show(f"live-board-{name}", "live", board(degrees, frames), offset=999)
    over("live-board-sheet", lambda: sheet("board"), both)
    over("live-board-sheet-hot", lambda: sheet("board"), board(101, 4800))
    over("live-board-sheet-one-day", lambda: sheet("board", 720), both)
    over("live-frames-sheet", lambda: sheet("frames"), both)
    over("live-frames-sheet-many", lambda: sheet("frames", 30), board(50, 12400))

    burning = replace(MODEL, live=recorded(hot), system=replace(
        MODEL.system, temperature=83.0, memory=.97))
    show("live", "live")
    show("live-end", "live", offset=999)
    show("live-hot", "live", burning)
    show("live-just-started", "live", replace(MODEL, live=recorded(seconds=25)))
    show("live-without-network", "live", replace(MODEL, live=recorded(without(
        "received", "sent"))), offset=999)
    show("system-hot", "system", burning)
    show("system-without-graphs", "system", replace(MODEL, live=Live()))
    show("system-nothing-known", "system", replace(MODEL, live=Live(), system=System()))
    over("live-processor", lambda: sheet("processor"))
    over("live-processor-one-hour", lambda: sheet("processor", 30))
    over("live-temperature", lambda: sheet("temperature"))
    over("live-temperature-hot", lambda: sheet("temperature"), burning)
    over("live-memory-ten-minutes", lambda: sheet("memory", 5))
    over("live-received", lambda: sheet("received"))
    over("live-disk-one-day", lambda: sheet("disk", 720))
    over("live-sent-nothing-known", lambda: sheet("sent"), replace(MODEL, live=Live()))
