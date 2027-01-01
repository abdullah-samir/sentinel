# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the addition takes from the old program: memory, and room on the stacks of its tasks.

The old program keeps running on the same chip with the same memory; whatever we take, it does
not have. Limits: design, sections 3 and 4.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

import tape as air
from build import Joined, picture, sizes
from chip import NO_BRAKE, Chip, lines

FIXED = (".dram0.data", ".dram0.bss", ".noinit", ".iram0.text", ".iram0.bss")
FIXED_MOST = 12544
TABLES_MOST = 20 * 1024                    # the one block of the first "guard on"
WAVES_MOST = 44 * 1024                     # and that of "guard waves on", given back with "off"
# Under a call of the old program lie at most 64 bytes of ours: join/check.py proves that from the
# finished program (48). What is measured here is the lowest mark of a task's stack, and in it is
# also how deep an old writer goes when it waits for the end of a line of ours (up to 84 bytes more
# than its write alone needs, nothing while the addition is off) and how deep an old reader goes when
# it wakes our task because a command has come. An interrupt just there adds its own part, with and
# without us: so one pair of runs can differ by 256, but the lowest marks of all runs differ by 112
# at most, and the best ones by 128 (fifteen pairs). That is why several runs are compared.
LOWEST_MARK = 128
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
    if chip.ask(b"end", b'"write_us"'):
        chip.turn(60, b"}", chip.out.find(b'"write_us"', at))      # the whole line, on a busy Pi too
    chip.turn(0.5)
    found = lines(bytes(chip.out[at:]), "x")
    return json.loads(found[-1]) if found else {}


def _work(chip: Chip) -> None:
    for line, end in ((b"search 10", b"]}]}"), (b"scan 5", b"]}]}"), (b"diag", b"diag_result"),
                      (b"flood 8000 1500", b'"flood"'), (b"wait", b'"wait","arg"'),
                      (b"nonsense", b"cmd_error")):
        chip.ask(line, end)


def _one(folder: Path, joined: bool, read: str,
         voice: str) -> Tuple[Dict[str, int], Dict[str, int]]:
    """One run with much to do: (free memory in each state, free stack of every task). The program
    without the addition gets the same commands: whether an interrupt comes at the deepest moment
    of a reader is chance, and both must have the same chances."""
    free: Dict[str, int] = {}
    with Chip(picture(folder), f"beat=700 det=100 read={read} voice={voice}",
              air.tape(air.crowd(9000)), speed=NO_BRAKE) as chip:
        chip.boot().turn(3)
        free["off" if joined else "without"] = _numbers(chip).get("free", 0)

        def ask(line: bytes, end: bytes) -> None:
            chip.ask(line, end if joined else b"cmd_error")

        def count(state: str) -> None:
            if joined:
                free[state] = _numbers(chip).get("free", 0)

        def times(line: bytes, word: bytes) -> None:
            for _ in range(100):
                ask(line + b" off", b'"%s":false' % word)
                ask(line + b" on", b'"%s":true' % word)

        ask(b"guard on", b'"on":true')
        for more in (b"guard track " + ROUTER, b"guard motion on " + ROUTER):
            ask(more, b'"t":"guard_status"')
            chip.turn(0.3)
        _work(chip)
        chip.turn(6)                       # some lines of every kind
        ask(b"guard proof", b'"t":"guard_proof"')
        count("on")
        for command in (b"guard waves on", b"guard fast", b"guard fast"):
            ask(command, b'"t":"guard_')
        _work(chip)
        chip.turn(1)                       # the three lines about everybody's waves, all of them
        ask(b"guard waves on", b'"waves":true')
        count("everybody's waves")
        times(b"guard waves", b"waves")
        ask(b"guard waves off", b'"waves":false')
        count("on after 100 times waves")
        times(b"guard", b"on")
        ask(b"guard off", b'"on":false')
        chip.turn(2)
        count("off after 100 times on")
        at = len(chip.out)
        chip.ask(b"stacks", b'"task":""')
        said = bytes(chip.out[at:])
    return free, {k.decode(): int(v) for k, v in re.findall(
        rb'"task":"([^"]+)","prio":\d+,"left":(\d+)', said)}


def heap_and_stacks(joined: Joined, read: str, voice: str) -> Tuple[Dict[str, int], List[str]]:
    """What the old program loses when it reads and writes in this way."""
    bad: List[str] = []
    free, before = _one(joined.plain, False, read, voice)
    more, after = _one(joined.folder, True, read, voice)
    free.update(more)

    def too_much() -> List[str]:
        return [f"the task {t} has {before[t] - after.get(t, 0)} bytes of stack less "
                f"({after.get(t, 0)} left)" for t in before
                if before[t] - after.get(t, 0) > (IN_WIFI_TASK if t == "wifi" else LOWEST_MARK)]

    # An interrupt also lies on the stack of the task that it interrupts. Whether one came at the
    # deepest moment is chance: what several runs say at best is what the program itself needs.
    for _ in range(2):
        if not too_much():
            break
        for folder, with_us, seen in ((joined.plain, False, before), (joined.folder, True, after)):
            for task, left in _one(folder, with_us, read, voice)[1].items():
                seen[task] = max(left, seen.get(task, 0))
    bad += too_much()
    if free["without"] - free["off"] > FIXED_MOST + 1024:
        bad.append(f"{free['without'] - free['off']} bytes less memory while it is off")
    if free["off"] - free["on"] > TABLES_MOST:
        bad.append(f"{free['off'] - free['on']} bytes for the tables")
    if free["on"] - free["everybody's waves"] > WAVES_MOST:
        bad.append("{} bytes for everybody's waves".format(
            free["on"] - free["everybody's waves"]))
    if abs(free["on"] - free["on after 100 times waves"]) > 512:
        bad.append("the memory for everybody's waves is not given back: "
                   f"{free['on']} -> {free['on after 100 times waves']}")
    if abs(free["on"] - free["off after 100 times on"]) > 512:
        bad.append(f"memory is lost: {free['on']} -> {free['off after 100 times on']}")
    own = {t: left for t, left in after.items() if t not in before}
    if not own or min(own.values()) < OWN_LEAST:
        bad.append(f"the stack of our own task: {own}")
    out = {f"free {k}": v for k, v in free.items()}
    out["most stack taken from an old task"] = max(before[t] - after.get(t, 0) for t in before)
    out.update({f"own task {t}, stack free": v for t, v in own.items()})
    return out, bad
