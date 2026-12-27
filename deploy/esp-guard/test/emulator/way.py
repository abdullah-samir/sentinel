# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The way of a frame through our part of the callback, seen in the running program.

A program lies in the flash. Its code comes to the processor in lines of 32 bytes through a small
cache that it shares with everything else, and a line that is not there takes about a
microsecond. On the real board (26 December 2026) that was nearly all of our time: also with only
some ten frames between two reports the longest took more than 62 µs. So the way of a frame has to
lie in the internal memory.

join/check.py proves that by reading the finished program. This is the second witness: the emulator
notes every piece of code that it runs, and here the pieces of each frame are put together.
"""
from __future__ import annotations

import re
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Sequence, Set, Tuple

import tape as air
from build import picture, tool
from chip import MEMORY, NO_BRAKE, Chip

LINE_OF_FLASH = 32
FLASH = ((0x3C000000, 0x3E000000), (0x42000000, 0x44000000))      # as data, as code
START = "on_frame"
OURS = re.compile(r"Radio::|Crowd::|Stopwatch::"
                  r"|::(on_frame|on_wave|look|same|device|carriers)\(")
SHORT = re.compile(r".*?(\w+)\(.*")
BY_WAVE = ("carriers", "wave", "waves_in", "find", "key", "same", "took")   # what on_wave calls
WAVES = (f"guard own {air.ROUTER}".encode(), b"guard waves on")
_PIECE = re.compile(r"^Trace \d+: \S+ \[[0-9a-f]+/([0-9a-f]+)/", re.M)
_CODE = re.compile(r"^0x([0-9a-f]+):\s+(\S.*)$", re.M)
# It says a piece, then sees that an interrupt comes first, and says the piece once more later.
_NOT_YET = re.compile(r"^Trace .*\nStopped execution of TB chain before .*\n", re.M)


@dataclass
class Ways:
    """Of the frames of one kind: how many there were, and what a usual (the middle one) and the
    longest one needed."""
    frames: int
    instructions: Tuple[int, int]
    flash_lines: Tuple[int, int]
    in_flash: List[str]                    # our functions there, the ones that ran at all


def in_flash(address: int) -> bool:
    return any(start <= address < end for start, end in FLASH)


def _pieces(log: str) -> Dict[int, List[Tuple[int, int]]]:
    """Start of a piece of code -> (address of an instruction, constant that it loads or 0)."""
    out: Dict[int, List[Tuple[int, int]]] = {}
    for block in log.split("IN: ")[1:]:
        rows = []
        for at, text in _CODE.findall(block.partition("\nTrace ")[0]):
            constant = re.search(r"\bl32r\b.*?0x([0-9a-f]+)", text)
            rows.append((int(at, 16), int(constant[1], 16) if constant else 0))
        if rows:
            out[rows[0][0]] = rows
    return out


def _ours(elf: Path) -> List[Tuple[int, int, str]]:
    """(start, end, name) of the functions of the addition's object that a frame may run through:
    those of the listening part and our two callbacks."""
    out = []
    for row in tool("nm", "-SC", "--defined-only", elf).splitlines():
        found = re.match(r"([0-9a-f]{8}) ([0-9a-f]{8}) [tTwW] (.*)", row)
        if found and OURS.search(found[3]):
            start = int(found[1], 16)
            out.append((start, start + int(found[2], 16), found[3]))
    return sorted(out)


def of(folder: Path, frames: Sequence[air.Frame], warm: int = 200,
       ask: Sequence[bytes] = ()) -> Ways:
    """Play these frames to the program in ``folder``. The first ``warm`` ones do not count: in
    them the tables are filled. ``ask``: commands before that."""
    places = _ours(folder / "firmware.elf")
    entry = next(start for start, _, name in places if f"::{START}(" in name)
    ranges = ",".join(f"{a:#x}..{b - 1:#x}" for a, b, _ in places)
    with tempfile.TemporaryDirectory(prefix="esp-guard-", dir=MEMORY) as room:
        log = Path(room) / "log"
        with Chip(picture(folder), "beat=5000 det=100000", air.tape(frames), speed=NO_BRAKE,
                  options=("-d", "in_asm,exec,nochain", "-dfilter", ranges, "-D",
                           str(log))) as chip:
            chip.boot().turn(1)
            chip.ask(b"guard on", b'"on":true')
            for command in ask:
                chip.ask(command, b'"t":"guard_status"')
            chip.ask(b"play %d" % len(frames), b'"play"')
            chip.ask(b"wait", b'"wait","arg"', 200)
        text = _NOT_YET.sub("", log.read_text(errors="replace"))
    pieces, ways = _pieces(text), []
    inside = ""                            # the callback that runs; "": something of our task,
    for found in _PIECE.finditer(text):    # which uses a few of the same functions
        at = int(found[1], 16)
        name = next((SHORT.sub(r"\1", n) for a, b, n in places if a <= at < b), "")
        if at == entry:
            ways.append([])
        inside = (name if name in (START, "look", "on_wave") else
                  "" if inside == "on_wave" and name not in BY_WAVE else inside)
        if inside and ways:
            ways[-1].append(at)
        if name == START and at != entry:
            inside = ""                    # it goes back to the driver, or calls look() now
    ran: Set[int] = set()
    numbers = []
    for way in ways[warm:]:
        lines: Set[int] = set()
        many = 0
        for start in way:
            for at, constant in pieces.get(start, [(start, 0)]):
                many += 1
                ran.add(at)
                lines |= {a // LINE_OF_FLASH for a in (at, constant) if in_flash(a)}
        numbers.append((many, len(lines)))
    if not numbers:
        raise RuntimeError("the emulator noted no frame")
    many, lines = (sorted(n[k] for n in numbers) for k in (0, 1))
    names = Counter(name.partition("(")[0].rpartition("::")[2] or name
                    for a, b, name in places if any(a <= at < b and in_flash(at) for at in ran))
    return Ways(len(numbers), (many[len(many) // 2], many[-1]),
                (lines[len(lines) // 2], lines[-1]), sorted(names))


def usual(frames: int = 600) -> Dict[str, List[air.Frame]]:
    """The kinds of frames that an ordinary home has most of, each kind alone: from access points
    and devices that are all known already."""
    points, devices = air.POINTS[:2], air.DEVICES[:5]
    beacons, data, control = [], [], []
    for k in range(frames):
        p, d = points[k % len(points)], devices[k % len(devices)]
        beacons.append(air.beacon(p.mac, p.name, k, (k + 1) * 102_400, rssi=p.rssi, gap_us=2000))
        by, to = (d.mac, air.PI) if k % 2 else (air.ROUTER, d.mac)
        data.append(air.data(by, to, air.ROUTER, k, size=300, rssi=d.rssi, gap_us=2000))
        control.append((air.rts(d.mac, d.ap, 500, rssi=d.rssi, gap_us=2000),
                        air.cts(d.mac, 400, gap_us=2000),
                        air.block_ack(d.mac, d.ap, rssi=d.rssi, gap_us=2000))[k % 3])
    return {"beacons": beacons, "data": data, "control": control}


def with_waves(frames: int = 1000) -> List[air.Frame]:
    """For ``of(..., ask=WAVES)``: a channel on which nearly every frame brings a wave. What the
    callback for a wave does counts for the frame before it."""
    return air.everybody(10)[:frames]
