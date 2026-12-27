# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What happens at a restart: on trial the old program comes back, afterwards the new one
stays; and the addition remembers for a while that it was on when the board crashed.

The emulated chip runs Espressif's real start program (bootloader) with two programs on it:
the stand-in alone in the first place, the stand-in with the addition in the second one, as
the kit leaves the owner's board.
"""
from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path
from typing import List

import tape as air
from build import PARTITIONS, SWITCH, picture
from chip import NO_BRAKE, Chip, lines

SCENE = "beat=700 det=100000"
START = b"ESP-ROM:"
PATIENCE = 45.0                            # seconds; the Pi may be busy
CRASH_RECORD = range(0x7F0000, 0x800000, 4096)      # the chip's own system writes it at a crash
ON_TRIAL = 0                               # "new": the first restart without "keep" ends it


def switch(state: int = ON_TRIAL) -> bytes:
    """The block that says which program starts: the second place, in this state."""
    first = (PARTITIONS / "boot_app0.bin").read_bytes()[:4096]
    number = struct.pack("<I", 2)
    check = zlib.crc32(number, 0xFFFFFFFF)
    return first + (number + b"\xff" * 20 + struct.pack("<II", state, check)).ljust(4096, b"\xff")


def _status(chip: Chip, since: int = 0) -> dict:
    said = lines(bytes(chip.out[since:]), "guard_status")
    return json.loads(said[-1]) if said else {}


def _ask(chip: Chip, line: bytes) -> dict:
    """Type a guard command; the status that answers it, {} for none."""
    at = len(chip.out)
    chip.ask(line, b'"t":"guard_status"', PATIENCE)
    chip.turn(0.3)
    return _status(chip, at)


def _speeds(chip: Chip) -> bool:
    """Make the line fast, slow and fast again; it stays fast. The board says each change twice. When
    the Pi is busy it may say "not now": then it is asked once more."""
    for line, baud in ((b"guard fast", 460800), (b"guard slow", 115200), (b"guard fast", 460800)):
        text = b'"baud":%d}' % baud
        for _ in range(4):
            at = len(chip.out)
            if chip.ask(line, text, 8) and chip.turn(8, text, chip.out.find(text, at) + len(text)):
                break
        else:
            return False
    return True


def _again(chip: Chip, how: bytes, joined: bool = True) -> dict:
    """Restart the board this way; the first status after it, {} when nobody says one.
    ``joined``: a program with the addition is expected, so wait for its status."""
    at = len(chip.out)
    chip.say(how + b"\n")
    if not chip.turn(90, START, at) or not chip.turn(90, b'"fw":"stand-in"}', at):
        return {"none": "it did not start again"}
    if joined:
        chip.turn(PATIENCE, b'"t":"guard_status"', at)
    chip.turn(0.3 if joined else 6)
    return _status(chip, at)


def _first(chip: Chip) -> dict:
    chip.boot().turn(PATIENCE, b'"t":"guard_status"', 0)
    chip.turn(0.3)
    return _status(chip)


def _written(chip: Chip) -> List[str]:
    """Places of the flash that nobody but the kit or the addition can have changed."""
    chip.stop()
    allowed = {SWITCH, SWITCH + 4096, *CRASH_RECORD}
    return [f"the flash changed at {hex(at)}" for at in chip.changed() if at not in allowed]


def trial(plain: Path, joined: Path) -> List[str]:
    """Two programs, the new one on trial. Everything that is wrong."""
    bad: List[str] = []
    flash = picture(plain, joined, switch())
    for how in (b"restart", b"crash"):
        with Chip(flash, SCENE, speed=NO_BRAKE) as chip:
            first = _first(chip)
            if first.get("trial") is not True or first.get("on"):
                bad.append(f"first start: {first} instead of on trial and off")
            if not _ask(chip, b"guard on").get("on"):
                bad.append("on trial it does not go on")
            if not _speeds(chip):              # and the restart comes while the line is fast
                bad.append("on trial the speed of the line does not change as it should")
            after = _again(chip, how, joined=False)
            if after:
                bad.append(f"after a {how.decode()} on trial the old program does not run: {after}")
            at = len(chip.out)
            chip.ask(b"guard status", b"cmd_error", PATIENCE)
            if b'"t":"guard_' in chip.out[at:]:
                bad.append(f"after a {how.decode()} on trial the addition still answers")
            bad += _written(chip)
    with Chip(flash, SCENE, speed=NO_BRAKE) as chip:
        _first(chip)
        kept = _ask(chip, b"guard keep")
        if not kept or kept.get("trial"):
            bad.append(f"after 'guard keep' it is still on trial: {kept}")
        for how in (b"restart", b"crash"):
            after = _again(chip, how)
            if not after or after.get("trial") or after.get("on"):
                bad.append(f"after 'guard keep' and a {how.decode()}: {after}, not there and off")
        bad += _written(chip)
    return bad


def memory_of_crashes(joined: Path) -> List[str]:
    """One crash while waves were measured: no more waves. Two while it was on: it stays off.
    An ordinary restart and a crash while it was off count for nothing."""
    bad: List[str] = []
    router = air.ROUTER.encode()
    frames = air.home(10)
    with Chip(picture(joined), SCENE, air.tape(frames), speed=NO_BRAKE) as chip:
        first = _first(chip)
        if first.get("boot") != "power":
            bad.append(f"first start: {first}, not boot:power")
        for how, wants in ((b"crash", "crash"), (b"restart", "soft")):
            after = _again(chip, how)
            if after.get("boot") != wants:
                bad.append(f"after a {how.decode()}: {after}, not boot:{wants}")
            if not _ask(chip, b"guard on").get("on") \
                    or _ask(chip, b"guard off").get("on") is not False:
                bad.append(f"after a {how.decode()} while it was off it does not work")
        _ask(chip, b"guard on")
        if not _speeds(chip):                  # so the crash comes while the line is fast
            bad.append("after a restart the speed of the line does not change")
        if not _ask(chip, b"guard motion on " + router).get("motion"):
            bad.append("no measuring of waves before the crash")
        _again(chip, b"crash")
        if not _ask(chip, b"guard on").get("on"):
            bad.append("after one crash it refuses to go on at all")
        if not _speeds(chip):
            bad.append("after a crash at the fast speed the speed of the line does not change")
        waves = _ask(chip, b"guard motion on " + router)
        if waves.get("motion") or waves.get("why") != "crashed":
            bad.append(f"after a crash with waves they are not refused: {waves}")
        _again(chip, b"crash")
        after = _ask(chip, b"guard on")
        if after.get("on") or after.get("why") != "crashed":
            bad.append(f"after two crashes while it was on it does not refuse: {after}")
        if not chip.ask(b"status", b'"status_result"', PATIENCE):
            bad.append("the old console does not answer after the crashes")
    return bad

