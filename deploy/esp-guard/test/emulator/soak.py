# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An hour without a pause: floods, long answers, every command, both streams of the old
program. Afterwards nothing may be missing, and the memory must be what it was.

It can also run without the addition: then it shows what the emulator does by itself.
"""
from __future__ import annotations

import json
import time
import zlib
from pathlib import Path
from typing import Dict, List, Tuple

import compare
import tape as air
from chip import LINE, Chip, lines
from scenes import COMMANDS

OLD = (b"status", b"search 10", b"scan 5", b"nonsense", b"flood 9000 1500", b"diag")
ENDS = {b"status": b'"status_result"', b"search 10": b"]}]}", b"scan 5": b"]}]}",
        b"nonsense": b'"cmd":"nonsense"', b"flood 9000 1500": b'"flood"',
        b"diag": b'"diag_result"'}


class _Talk:
    """Types questions and keeps account of the bytes and of the answers."""

    def __init__(self, chip: Chip) -> None:
        self.chip, self.typed = chip, b""
        self.held: List[str] = []          # answered only after one more byte
        self.silent: List[str] = []        # not answered at all

    def ask(self, line: bytes, until: bytes, seconds: float = 30.0) -> None:
        self.typed += line + b"\n"
        at = len(self.chip.out)
        if self.chip.ask(line, until, seconds):
            return
        # The emulator sometimes keeps the end of what was typed until the next byte comes.
        # An empty line means nothing to the console; if the answer comes now, that was it.
        self.typed += b"\n"
        self.chip.say(b"\n")
        came = self.chip.turn(seconds, until, at)
        (self.held if came else self.silent).append(line.decode())


def run(flash: Path, minutes: float, joined: bool = True) -> Tuple[Dict[str, object], List[str]]:
    bad: List[str] = []
    guard = [c.strip() for c in COMMANDS if c != b"guard off\n"]
    asked = 0
    frees: List[int] = []
    with Chip(flash, "beat=1000 det=300", air.tape(air.crowd(12000)), LINE) as chip:
        chip.boot().turn(2)
        talk = _Talk(chip)
        end = time.monotonic() + 60 * minutes
        while time.monotonic() < end:
            old, ours = OLD[asked % len(OLD)], guard[asked % len(guard)]
            asked += 1
            talk.ask(old, ENDS[old])
            talk.ask(ours, b'"t":"guard_' if joined else b'"cmd":"guard"')
            if asked % 20 == 0 and joined:     # off and on again, now and then
                talk.ask(b"guard off", b'"on":false')
                talk.ask(b"guard on", b'"on":true')
        talk.ask(b"quiet 1", b'"quiet"')
        chip.turn(2)
        talk.ask(b"end", b'"write_us"', 240)
        chip.turn(1)
        out = chip.stop()
        out = out[:out.rfind(b"\n") + 1]
        starts, changed = chip.starts, chip.changed()
    body = out[out.find(b'{"t":"boot"'):]
    ours = compare.OURS.findall(body)
    rest = compare.streams(compare.without_ours(body))
    late = 0
    for raw in ours:
        try:
            line = json.loads(raw)
            if line["t"] == "guard_status":
                late = line["late"]
                if line["on"]:
                    frees.append(line["free"])
        except (ValueError, KeyError):
            bad.append(f"broken: {raw[:100]!r}")
    if starts != 1 or changed or talk.silent:
        bad.append(f"starts {starts}, flash changed {changed}, not answered {talk.silent[:6]}")
    if not compare.heartbeats(90 * int(minutes) + 9000).startswith(rest["heartbeat"]) \
            or not rest["heartbeat"]:
        bad.append("the heartbeats are not what they must be")
    if not compare.detections(300 * int(minutes) + 9000).startswith(rest["detection"]) \
            or not rest["detection"]:
        bad.append("the detections are not what they must be")
    if compare.INSIDE.search(compare.without_ours(body)):
        bad.append("a line of the addition lies inside an old one")
    said = lines(out, "sums")
    sums = json.loads(said[-1]) if said else {}
    if not sums.get("heap_ok") or sums.get("wrong_writes"):
        bad.append(f"the heap is damaged, a write gave back a wrong number, or no sums: {sums}")
    elif (sums["rx"], int(sums["rx_crc"], 16)) != (len(talk.typed), zlib.crc32(talk.typed)):
        bad.append(f"the old console got other bytes: {sums['rx']} instead of {len(talk.typed)}")
    quarter = max(1, len(frees) // 4)
    first, last = (sorted(part)[len(part) // 2] if part else 0
                   for part in (frees[quarter:2 * quarter], frees[-quarter:]))
    if first - last > 1024:
        bad.append(f"free memory goes down: {first} -> {last}")
    return {"questions": asked, "typed bytes": len(talk.typed), "bytes said": len(out),
            "lines of the addition": len(ours), "dropped": late, "frames": sums.get("frames", 0),
            "heartbeats": rest["heartbeat"].count(b"\n"), "free then": first,
            "free at the end": last, "held back by the emulator": len(talk.held)}, bad
