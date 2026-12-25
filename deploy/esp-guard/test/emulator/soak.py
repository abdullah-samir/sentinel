# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An hour without a pause: floods, long answers, every command, both streams of the old
program. Afterwards nothing may be missing, and the memory must be what it was."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List, Tuple

import compare
import tape as air
from chip import LINE, Chip, lines
from scenes import COMMANDS

OLD = (b"status", b"search 10", b"scan 5", b"nonsense", b"flood 9000 1500", b"diag")
ENDS = {b"status": b'"status_result"', b"search 10": b"]}]}", b"scan 5": b"]}]}",
        b"nonsense": b'"cmd_error"', b"flood 9000 1500": b'"flood"', b"diag": b'"diag_result"'}


def run(flash: Path, minutes: float) -> Tuple[Dict[str, int], List[str]]:
    bad: List[str] = []
    guard = [c.strip() for c in COMMANDS if b"off" not in c.split()[1]]
    asked = silent = 0
    frees: List[int] = []
    with Chip(flash, "beat=1000 det=300", air.tape(air.crowd(12000)), LINE) as chip:
        chip.boot().turn(2)
        end = time.monotonic() + 60 * minutes
        while time.monotonic() < end:
            old, ours = OLD[asked % len(OLD)], guard[asked % len(guard)]
            asked += 1
            silent += not chip.ask(old, ENDS[old])
            silent += not chip.ask(ours, b'"t":"guard_', 60)
            if asked % 20 == 0:                # off and on again, now and then
                silent += not chip.ask(b"guard off", b'"on":false', 60)
                silent += not chip.ask(b"guard on", b'"on":true', 60)
        chip.ask(b"quiet 1", b'"quiet"')
        chip.turn(2)
        finished = chip.ask(b"end", b'"write_us"', 240)
        chip.turn(1)
        out = chip.stop()
        starts, changed = chip.starts, chip.changed()
    body = out[out.find(b'{"t":"boot"'):]
    ours = compare.OURS.findall(body)
    rest = compare.streams(compare.without_ours(body))
    for raw in ours:
        try:
            line = json.loads(raw)
            if line["t"] == "guard_status" and line["on"]:
                frees.append(line["free"])
        except (ValueError, KeyError):
            bad.append(f"broken: {raw[:100]!r}")
    if not finished or starts != 1 or changed or silent:
        bad.append(f"finished {finished}, starts {starts}, flash changed {changed}, "
                   f"no answer {silent} times")
    if not compare.heartbeats(9000).startswith(rest["heartbeat"]) or not rest["heartbeat"]:
        bad.append("the heartbeats are not what they must be")
    if not compare.detections(40000).startswith(rest["detection"]) or not rest["detection"]:
        bad.append("the detections are not what they must be")
    if compare.INSIDE.search(compare.without_ours(body)):
        bad.append("a line of the addition lies inside an old one")
    sums = lines(out, "sums")
    if not sums or not json.loads(sums[-1])["heap_ok"]:
        bad.append("the heap is damaged, or no sums")
    quarter = max(1, len(frees) // 4)
    first, last = (sorted(part)[len(part) // 2] if part else 0
                   for part in (frees[quarter:2 * quarter], frees[-quarter:]))
    if first - last > 1024:
        bad.append(f"free memory goes down: {first} -> {last}")
    return {"questions": asked, "bytes": len(out), "lines of the addition": len(ours),
            "frames": json.loads(sums[-1])["frames"] if sums else 0,
            "heartbeats": rest["heartbeat"].count(b"\n"), "free then": first,
            "free at the end": last}, bad
