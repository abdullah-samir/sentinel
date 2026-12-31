# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The signal chain as a program: ``python -m core.radio.signals``. Started by ``worker.py``.

Waves come in at stdin (``pipe.py``), an answer goes out at stdout as one line of JSON, twice a
second. It ends when stdin ends or somebody asks it to (SIGTERM, as at the end of the dashboard's
service), and then what it has learned goes to the card first (``shelf.py``), if it was told where.
It takes as much of the processor as good answers need; only its
priority is lower than that of the dashboard, which must read the board in time. When an answer
took longer than half a second, the next one begins at once with all waves that came meanwhile.
"""
from __future__ import annotations

import json
import os
import select
import signal
import sys
import time
from typing import Any, Callable, Dict, List

for _name in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS"):
    os.environ.setdefault(_name, "1")      # before numpy is loaded: one thread is enough

EACH_S = .5                                # an answer
NO_NUMPY = 3


def run(source: int, sink: int, stopped: Callable[[], bool] = lambda: False) -> int:
    try:
        from core.radio.signals.mind import Chain
        from core.radio.signals.pipe import Reader, Row
        from core.radio.signals.shelf import Keeper
    except ImportError as e:
        print(f"the arithmetic of the radar cannot be loaded: {e}", file=sys.stderr)
        return NO_NUMPY
    reader, chain = Reader(), Chain()
    keeper = Keeper(chain)
    rows: List[Row] = []
    newest = came = 0.0                    # the board's clock, and when it was told
    due = time.monotonic() + EACH_S
    while not stopped():
        wait = max(0.0, due - time.monotonic())
        if select.select([source], [], [], wait)[0]:
            data = os.read(source, 1 << 16)
            if not data:
                break
            for got in reader.feed(data):
                if isinstance(got, Row):
                    rows.append(got)
                else:
                    chain.who(got.get("who"))
                    chain.pings(got)
                    if isinstance(got.get("aside"), list):
                        chain.aside = frozenset(got["aside"])
                    if isinstance(got.get("more"), list):
                        chain.more = frozenset(got["more"])
                    if isinstance(got.get("inside"), str):
                        chain.asked = got["inside"]
                    if "keep" in got:
                        keeper.enter(got["keep"], time.monotonic())
        if time.monotonic() < due:
            continue
        begin = time.monotonic()
        if rows:
            newest, came = max(r.t for r in rows), begin
        if came:
            said: Dict[str, Any] = chain.look(rows, newest + begin - came)
            said["kept"], rows = keeper.shown(), []
            keeper.turn(begin)
            try:
                os.write(sink, json.dumps(said, separators=(",", ":")).encode() + b"\n")
            except BrokenPipeError:
                break
        due = begin + EACH_S
    keeper.end()
    return 0


def main() -> int:
    try:
        os.nice(5)
    except OSError:
        pass
    asked: List[int] = []
    signal.signal(signal.SIGTERM, lambda number, frame: asked.append(number))
    try:
        return run(sys.stdin.fileno(), sys.stdout.fileno(), lambda: bool(asked))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
