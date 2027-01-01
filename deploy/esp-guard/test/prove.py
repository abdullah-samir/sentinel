#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Proves on this Pi, without the board, that the addition changes nothing for a program that it
does not know, and prints one table.

    prove.py [--quick | --long [MINUTES]] [--faults] [--beside N] [STEP ...]

STEP: host, joints, real, blocks, way, compare, room, restarts, faults, soak. Without a name all but the
last two run. ``--quick`` compares five scenes instead of all, ``--faults`` also plants the known
mistakes on a copy (each must be found), ``--long`` adds the endurance run, ``--beside`` says how
many scenes run at the same time (each has a board of its own). Exit 0: every step is as it must
be; 1: something is wrong; 2: something needed is missing.

The first call compiles the stand-in (some minutes). Nothing here touches the serial port, the
owner's project or the network.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, List, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "emulator"))

import blocks                                                 # noqa: E402
import build                                                  # noqa: E402
import chip                                                   # noqa: E402
import compare                                                # noqa: E402
import faults                                                 # noqa: E402
import restarts                                               # noqa: E402
import room                                                   # noqa: E402
import soak                                                   # noqa: E402
import way                                                    # noqa: E402
from scenes import QUICK, scenes                              # noqa: E402

Row = Tuple[str, List[str], str]                              # name, what is wrong, a remark
Tell = Callable[[str, List[str], str], None]


def host(tell: Tell, _: argparse.Namespace) -> None:
    done = subprocess.run([str(HERE / "host/run.sh")], capture_output=True, text=True)
    said = [line for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    tell("host tests", [] if done.returncode == 0 else said[-12:],
         "; ".join(line for line in said if " checks, " in line))


def joints(tell: Tell, _: argparse.Namespace) -> build.Joined:
    joined = build.Plain().joined()
    # In this build the stand-in brings the Wi-Fi functions itself (the invented radio), and the
    # proof rightly calls that a hole. With the real library, in the step "real", it must not.
    # The same goes for the words of the temperature sensor (SENS), and for the look at the library's
    # blocks: there is no such library in this build (the step "blocks" has it).
    bad = [line.strip() for line in joined.said.splitlines() if line.strip().startswith("OPEN")
           and not ((" esp_wifi_" in line or " lmacProcessRxSucData:" in line)
                    and "brings its own function of this name" in line)
           and not line.strip().endswith("part asks the system for: SENS")
           and "Nobody can look at the blocks" not in line]
    if joined.code not in (0, 1):
        bad = joined.said.strip().splitlines()
    if not joined.untouched:
        bad.append("the project's folder is not as before")
    in_map = (joined.plain / "firmware.map").read_text(errors="replace")
    if "libnet80211.a(ieee80211_api.o)" in in_map.split("Cross Reference Table")[0]:
        bad.append("the emulator's program holds the real Wi-Fi library: the invented radio "
                   "lacks a function")
    more, code, wrong = room.fixed(joined)
    tell("joined from outside, every joint holds", bad + wrong,
         f"{more} bytes of fixed memory, {code} bytes of program")
    return joined


def real(tell: Tell, _: argparse.Namespace) -> None:
    joined = build.Plain(air=False).joined()
    tell("the same with the real Wi-Fi library",
         [] if joined.code == 0 else joined.said.strip().splitlines(),
         "linked and looked through, not run")


def short_blocks(tell: Tell, asked: argparse.Namespace) -> None:
    flash = build.picture(blocks.program())
    with ThreadPoolExecutor(asked.beside) as side_by_side:
        for kind, (bad, said) in zip(blocks.KINDS, side_by_side.map(
                lambda k: blocks.with_the_look(flash, k), blocks.KINDS)):
            tell(f"the library and a wrong block: {blocks.KINDS[kind]}", bad, said)
        for kind, (fell, said) in zip(blocks.FALLS, side_by_side.map(
                lambda k: blocks.without_it(flash, k), blocks.FALLS)):
            tell(f"... without our look the board falls ({kind})", [] if fell else ["it did not"], said)


def ways(tell: Tell, _: argparse.Namespace, joined: build.Joined) -> None:
    kinds = [(kind, frames, ()) for kind, frames in way.usual().items()]
    kinds.append(("everybody's waves", way.with_waves(), way.WAVES))
    for kind, frames, ask in kinds:
        w = way.of(joined.folder, frames, ask=ask)
        tell(f"no waiting for the flash: {kind}", [f"runs in the flash: {n}" for n in w.in_flash],
             f"{w.frames} frames, {w.instructions[0]} instructions, at most {w.instructions[1]}; "
             f"lines of flash {w.flash_lines[0]}, at most {w.flash_lines[1]}")


def comparison(tell: Tell, asked: argparse.Namespace, joined: build.Joined) -> None:
    plain, other = build.picture(joined.plain), build.picture(joined.folder)
    every = scenes()

    def look(name: str) -> Row:
        from_ = time.monotonic()
        try:
            v = compare.compare(plain, other, every[name])
        except chip.NoStart as fault:
            return f"compared: {name}", [str(fault)], ""
        ours = v.joined.ours if v.joined else []
        return (f"compared: {name}", v.bad,
                f"{len(v.plain.out) if v.plain else 0} bytes the same, {len(ours)} lines of the "
                f"addition, {time.monotonic() - from_:.0f} s")

    with ThreadPoolExecutor(asked.beside) as side_by_side:
        for row in side_by_side.map(look, QUICK if asked.quick else every):
            tell(*row)
    v = faults.impatient(joined)
    tell("compared: old writes that do not wait for us", v.bad,
         f"{len(v.joined.ours)} lines of the addition")


def rooms(tell: Tell, _: argparse.Namespace, joined: build.Joined) -> None:
    for read, voice in (("r", "sss"), ("c", "spu"), ("d", "uuu")):
        numbers, bad = room.heap_and_stacks(joined, read, voice)
        tell(f"memory and stacks (reads {read}, writes {voice})", bad,
             ", ".join(f"{k} {v}" for k, v in numbers.items()))


def starts(tell: Tell, _: argparse.Namespace, joined: build.Joined) -> None:
    tell("on trial, then kept", restarts.trial(joined.plain, joined.folder),
         "two programs on the chip")
    tell("restarts and crashes", restarts.memory_of_crashes(joined.folder), "")
    tell("what is told after a crash", restarts.what_is_told(joined.folder), "")
    tell("the temperature sensor never answers", restarts.silent_sensor(joined.folder), "")
    tell("the chip's own word is overwritten", restarts.overwritten_word(joined.folder), "")
    wrong = faults.when_our_task_dies(joined)
    tell("our task stops in the middle of a line", [wrong] if wrong else [],
         "the old program goes on")


def planted(tell: Tell, asked: argparse.Namespace, joined: build.Joined) -> None:
    for fault in faults.FAULTS:
        found, how = faults.look_for(fault, joined)
        tell(f"planted: {fault.name}", [] if found else ["not found"], how)
    how = faults.when_our_task_dies(joined, wait_for_ever=True)
    tell("planted: an old write waits for ever", [] if how else ["not found"], how)
    how = faults.the_sensor_is_waited_for(joined)
    tell("planted: we wait for the sensor with the interrupts off", [] if how else ["not found"],
         "; ".join(how))


def endurance(tell: Tell, asked: argparse.Namespace, joined: build.Joined) -> None:
    numbers, bad = soak.run(build.picture(joined.folder), asked.long)
    tell(f"{asked.long:g} minutes without a pause", bad,
         ", ".join(f"{k} {v}" for k, v in numbers.items()))


def main() -> int:
    parser = argparse.ArgumentParser(description="Proves the addition without the board.")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--faults", action="store_true")
    parser.add_argument("--long", type=float, nargs="?", const=60.0, default=0.0, metavar="MINUTES")
    parser.add_argument("--beside", type=int, default=2, metavar="N")
    parser.add_argument("steps", nargs="*", metavar="STEP")
    asked = parser.parse_args()
    steps: Dict[str, Callable] = {
        "host": host, "joints": joints, "real": real, "blocks": short_blocks, "way": ways,
        "compare": comparison,
        "room": rooms, "restarts": starts, "faults": planted, "soak": endurance}
    wanted = asked.steps or ["host", "joints", "real", "blocks", "way", "compare", "room", "restarts"]
    wanted += ["faults"] * (asked.faults and "faults" not in wanted)
    wanted += ["soak"] * (bool(asked.long) and "soak" not in wanted)
    asked.long = asked.long or 60.0
    if unknown := [s for s in wanted if s not in steps]:
        parser.error(f"no such step: {', '.join(unknown)}")
    if chip.ready() and set(wanted) - {"host", "joints", "real"}:
        print(chip.ready())
        return 2
    chip.end_cleanly()
    rows: List[Row] = []

    def tell(name: str, bad: List[str], remark: str = "") -> None:
        rows.append((name, bad, remark))
        print(f"{'WRONG' if bad else 'ok':5}  {name:44} {remark}", flush=True)
        for line in bad:
            print(f"         {line[:600]}", flush=True)

    joined = None
    for name in steps:                                        # always in this order
        if name not in wanted:
            continue
        if name in ("host", "real", "blocks"):
            steps[name](tell, asked)
            continue
        if joined is None:
            joined = joints(tell, asked)
        if name != "joints":
            steps[name](tell, asked, joined)
    wrong = sum(bool(bad) for _, bad, _ in rows)
    print(f"\n{len(rows)} points, " + (f"{wrong} wrong." if wrong else "all as they must be."))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
