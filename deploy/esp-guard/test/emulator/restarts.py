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
    """One crash while waves were measured: no waves for a minute, and it says how long. Four while
    it was on: it stays off. An ordinary restart and a crash while it was off count for nothing."""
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
        if waves.get("motion") or waves.get("why") != "crashed" or not 0 < waves.get("rest", 0) <= 60:
            bad.append(f"after a crash with waves they are not refused for a minute: {waves}")
        for crashes in (2, 3):
            _again(chip, b"crash")
            after = _ask(chip, b"guard on")
            if not after.get("on") or not after.get("rest", 0) > (500, 3000)[crashes - 2]:
                bad.append(f"after {crashes} crashes: {after}")
        _again(chip, b"crash")
        after = _ask(chip, b"guard on")
        if after.get("on") or after.get("why") != "crashed":
            bad.append(f"after four crashes while it was on it does not refuse: {after}")
        if not chip.ask(b"status", b'"status_result"', PATIENCE):
            bad.append("the old console does not answer after the crashes")
    return bad


def _told(chip: Chip, since: int) -> dict:
    """What the board tells about its life before the restart, {} for nothing."""
    chip.turn(PATIENCE, b'"t":"guard_trace"', since)
    chip.turn(0.3)
    said = lines(bytes(chip.out[since:]), "guard_trace")
    return json.loads(said[-1]) if said else {}


# How it is brought down; what the chip says about it (guard_trace.h); on how many cores it is noted.
ENDS = ((b"crash", 1, (28, 29), 1),        # a fault: somebody reads or writes where nothing is
        (b"stuck", 2, (6,), 2))            # an alarm: core 1 hears no interrupt any more


def what_is_told(joined: Path) -> List[str]:
    """After a crash one line says what was going on, and once more with the first `guard on`. After a
    restart that somebody wanted there is none."""
    bad: List[str] = []
    with Chip(picture(joined), SCENE, air.tape(air.home(10)), speed=NO_BRAKE) as chip:
        _first(chip)
        for how, kind, causes, cores in ENDS:
            _ask(chip, b"guard on")
            chip.turn(1)
            at = len(chip.out)
            after, told = _again(chip, how), _told(chip, at)
            fell = {f[0]: f for f in told.get("fell", [])}
            if after.get("boot") not in ("crash", "watchdog") or len(fell) != cores:
                bad.append(f"after '{how.decode()}': {after}, told: {told}")
                continue
            core, what, cause, _, where, _, task, callers = fell[1]       # the console's core
            if what != kind or cause not in causes or task != "loopTask" \
                    or not where.startswith("42") or callers[0] == "00000000":
                bad.append(f"after '{how.decode()}' it is told wrongly where it happened: {fell[1]}")
            if not told["steps"] or told["ms"] < 1000 or not 100 <= told["khz"] <= 200:
                bad.append(f"after '{how.decode()}' the last steps are missing: {told}")
            at = len(chip.out)
            _ask(chip, b"guard on")
            if _told(chip, at).get("fell") != told["fell"]:
                bad.append("with the first 'guard on' it is not told again")
            at = len(chip.out)
            _ask(chip, b"guard on")
            chip.turn(2)
            if b"guard_trace" in chip.out[at:]:
                bad.append("it is told a third time")
        at = len(chip.out)
        _again(chip, b"restart")
        chip.turn(2)
        if b"guard_trace" in chip.out[at:]:
            bad.append("it tells something after a restart that was wanted")
    return bad


def overwritten_word(joined: Path) -> List[str]:
    """The word by which the chip finds the way of each frame is overwritten: with 0, and with what
    stood there on the real board on 27 December 2026. Without the addition's look the chip falls at
    the next frame. With it every frame gets through, and the next status tells it."""
    bad: List[str] = []
    with Chip(picture(joined), SCENE, air.tape(air.home(10)), speed=NO_BRAKE) as chip:
        _first(chip)
        _ask(chip, b"guard on")
        for times, value in enumerate((0, 0x01833136, 0), 1):
            at = len(chip.out)
            chip.ask(b"hand %d" % value, b'"cmd":"hand","arg":6}', PATIENCE)
            if START in chip.out[at:] or b'"cmd":"hand","arg":6}' not in chip.out[at:]:
                bad.append(f"overwritten with {value:#x}: not all six frames got through")
                break
            said = _ask(chip, b"guard status")
            mended = (said or {}).get("mended") or []
            if mended[:3] != [times, 0, f"{value:08X}"] or len(mended) != 7:
                bad.append(f"overwritten with {value:#x} for the {times}. time, it says {mended}")
    return bad


def silent_sensor(joined: Path) -> List[str]:
    """The temperature sensor never says "ready" again, as it was seen on real boards while Wi-Fi was
    on. The board goes on, only without a temperature, and has one again when the sensor has."""
    bad: List[str] = []
    with Chip(picture(joined), SCENE, air.tape(air.home(10)), speed=NO_BRAKE) as chip:
        _first(chip)
        _ask(chip, b"guard on")
        for how, wants in ((b"heat 41", 41), (b"cold", None), (b"heat 43", 43)):
            at = len(chip.out)
            chip.ask(how, b'"t":"ack"', PATIENCE)
            for _ in range(12):            # it is read every five seconds of the board's clock
                chip.turn(3)
                said = _ask(chip, b"guard status")
                temp = said.get("temp") if said else "nothing at all, no"
                if not said or temp == wants or START in chip.out[at:]:
                    break
            if START in chip.out[at:]:
                bad.append(f"after '{how.decode()}' the board has started anew")
                break
            if temp != wants:
                bad.append(f"after '{how.decode()}' it says {temp} degrees, not {wants}")
            if not said:
                break
    return bad
