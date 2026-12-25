# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the addition takes from the old program: memory, and room on the stacks of its tasks.

The old program keeps running on the same chip with the same memory; whatever we take, it does
not have. Limits: design, sections 3 and 4.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Tuple

import tape as air
from build import Joined, picture, sizes
from chip import NO_BRAKE, Chip, lines

FIXED = (".dram0.data", ".dram0.bss", ".noinit", ".iram0.text", ".iram0.bss")
FIXED_MOST = 5632
TABLES_MOST = 20 * 1024                    # the one block of the first "guard on"
UNDER_OLD_CODE = 64                        # stack that lies under a call of the old program
IN_WIFI_TASK = 350 + 64
OWN_LEAST = 700                            # what must stay free of our own task's stack

ROUTER = air.ROUTER.encode()


def fixed(joined: Joined) -> Tuple[int, int, List[str]]:
    """(bytes of fixed memory, bytes of program, what is wrong)."""
    a, b = sizes(joined.plain / "firmware.elf"), sizes(joined.folder / "firmware.elf")
    more = sum(b.get(s, 0) - a.get(s, 0) for s in FIXED)
    code = sum(b.get(s, 0) - a.get(s, 0) for s in (".flash.text", ".flash.rodata"))
    return more, code, [f"{more} bytes of fixed memory, at most {FIXED_MOST} are allowed"] \
        if more > FIXED_MOST else []


def _numbers(chip: Chip) -> dict:
    at = len(chip.out)
    chip.ask(b"end", b'"write_us"')
    chip.turn(0.5)
    found = lines(bytes(chip.out[at:]), "x")
    return json.loads(found[-1]) if found else {}


def _work(chip: Chip) -> None:
    for line, end in ((b"search 10", b"]}]}"), (b"scan 5", b"]}]}"), (b"diag", b"diag_result"),
                      (b"flood 8000 1500", b'"flood"'), (b"wait", b'"wait","arg"'),
                      (b"nonsense", b"cmd_error")):
        chip.ask(line, end)


def heap_and_stacks(joined: Joined, read: str, voice: str) -> Tuple[Dict[str, int], List[str]]:
    """The free memory in each state and the free stack of every task, with and without."""
    bad: List[str] = []
    out: Dict[str, int] = {}
    left: Dict[str, Dict[str, int]] = {}
    scene = f"beat=700 det=100 read={read} voice={voice}"
    crowd = air.tape(air.crowd(9000))
    for name, folder in (("without", joined.plain), ("with", joined.folder)):
        with Chip(picture(folder), scene, crowd, speed=NO_BRAKE) as chip:
            chip.boot().turn(3)
            out[f"free, {name}"] = _numbers(chip).get("free", 0)
            if name == "with":
                chip.ask(b"guard on", b'"on":true')
                for more in (b"guard track " + ROUTER, b"guard motion on " + ROUTER):
                    chip.ask(more, b'"t":"guard_status"')
                    chip.turn(0.3)
            _work(chip)
            chip.turn(6)                   # some lines of every kind
            if name == "with":
                chip.ask(b"guard proof", b'"t":"guard_proof"')
                out["free, on"] = _numbers(chip).get("free", 0)
                for _ in range(100):
                    chip.ask(b"guard off", b'"on":false')
                    chip.ask(b"guard on", b'"on":true')
                chip.ask(b"guard off", b'"on":false')
                chip.turn(2)
                out["free, off after 100 times on"] = _numbers(chip).get("free", 0)
            at = len(chip.out)
            chip.ask(b"stacks", b'"task":""')
            left[name] = {k.decode(): int(v) for k, v in re.findall(
                rb'"task":"([^"]+)","prio":\d+,"left":(\d+)', bytes(chip.out[at:]))}
    if out["free, without"] - out["free, with"] > FIXED_MOST + 1024:
        bad.append(f"{out['free, without'] - out['free, with']} bytes less memory while it is off")
    if out["free, with"] - out["free, on"] > TABLES_MOST:
        bad.append(f"{out['free, with'] - out['free, on']} bytes for the tables")
    if abs(out["free, on"] - out["free, off after 100 times on"]) > 512:
        bad.append(f"memory is lost: {out['free, on']} -> {out['free, off after 100 times on']}")
    for task, before in left["without"].items():
        less = before - left["with"].get(task, 0)
        out[f"stack of {task}"] = -less
        if less > (IN_WIFI_TASK if task == "wifi" else UNDER_OLD_CODE):
            bad.append(f"the task {task} has {less} bytes of stack less")
    own = {t: v for t, v in left["with"].items() if t not in left["without"]}
    out.update({f"own task {t}, free": v for t, v in own.items()})
    if not own or min(own.values()) < OWN_LEAST:
        bad.append(f"the stack of our own task: {own}")
    return out, bad
