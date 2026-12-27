#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Brings the radio addition onto the board: one command, one question.

    python3 ~/sentinel/deploy/esp-guard/guard-kit.py

Start the same command again to see a running one, or to go on after an accident. The way back is
~/sentinel-board/back (back.py). README.md beside this file tells the owner everything else.

How it is kept safe:
* The owner's program stays on the chip. The new one is written into the free second place, and one
  block of 4 KB chooses which one starts. Until the new one has passed its trial, every restart
  brings the old one back, without this program and without the Pi.
* Before that, the project is built as it is and must give exactly the program that runs on the
  board. So the only difference between the two is the addition.
* The build works in a layer over the project's folder: whatever it writes lands in the layer. It
  has no network and sees no port.
* The work is done by a process of its own, which goes on when the window is closed. What the owner
  sees only shows its progress.
* Nothing of the project or of the copy of the board is ever shown. ~/sentinel-board is private.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import signal
import statistics
import struct
import subprocess
import sys
import termios
import time
import traceback
import zlib
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import back as b  # noqa: E402  (the pieces that the way back needs, too)

ROOT = HERE.parents[1]                     # the Sentinel folder
COMMAND = "python3 ~/sentinel/deploy/esp-guard/guard-kit.py"
PARTS = ("guard-kit.py", "back.py", "join/join.py", "join/check.py", "join/names.txt",
         "join/known.json", "src/guard.cpp")
NOT_HERE = {"deploy", "venv", "data", "captures", "node_modules"}      # no project of the owner
SPACE = 300 << 20
STEPS = 7

SAME_AS_BOARD = ("Write your project to the board in your usual way, see that it works, then start "
                 "this again.")
NOT_YOURS = "Your project gives another program than the one on your board. " + SAME_AS_BOARD
ONE_PLACE = ("Your board has room for one program only. This kit does not replace your program, so "
             "it stops here.")
QUIET = "The panel and the dashboard do not hear the board meanwhile: that is normal."
QUESTION = f"""I have made a complete copy of your board and checked it.
Your own program stays on the board; the new one goes beside it and is tried for eight minutes.
If anything is not as before, your old program comes back by itself.
Leave the cable in and the box on its charger. {QUIET}
To go back later, at any time: {b.BACK}"""
OLDER = "An older program in the second place will be replaced; it is in the copy."
ASK = "Type yes to begin. Anything else stops, and nothing is changed."
DONE = ("Done. Your program works as before, and the radio addition is there. It is off until "
        "Sentinel switches it on.\nTo go back at any time: ~/sentinel-board/back")
READ_ME = """This folder belongs to the radio addition of Sentinel. Keep it, and keep it private:
it holds a complete copy of your board, with everything the board has stored.

  back                 starts your own program again, as before the addition.
                       Works at any time and without the rest of Sentinel:
                           ~/sentinel-board/back
  back --everything    writes the whole copy back, with all settings of that day.
                       Asks for "yes" first.
  copies/              one folder for each copy: chip.bin is the whole memory of the board.
  board.json           which board it was, and what was written where.
  esptool              Espressif's program that talks to the board. Runs alone.
  log.txt              what was done, step by step. Private.
  trial.txt            what the board said during the last trial. Private.

If the board does not answer: hold its button BOOT, press RESET, let go of both, try again.
A second copy of this folder on your own computer helps on the day this card dies.
"""


# --------------------------------------------------------------------------- #
# what lies on the chip
# --------------------------------------------------------------------------- #
TABLE_AT, TABLE_SIZE = 0x8000, 0xC00
BLOCK = b.BLOCK
_APP, _DATA, _OTADATA = 0, 1, 0            # kinds of places in the table
_NEW, _GOOD, _INVALID, _ABORTED, _UNSET = 0, 2, 3, 4, 0xFFFFFFFF       # states of the switch
_MONTHS = b"Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_TIMES = re.compile(rb"(?:" + _MONTHS + rb") [ 0-3]\d 20\d\d|[0-2]\d:[0-5]\d:[0-5]\d")


class Place(NamedTuple):
    kind: int
    sub: int
    at: int
    size: int
    flags: int


def program_size(data: bytes, at: int = 0) -> int:
    """The length of the program that begins here, 0 when there is no whole one. The chip looks at
    the same things before it starts a program."""
    head = data[at:at + 24]
    if len(head) < 24 or head[0] != 0xE9 or not 1 <= head[1] <= 16 or head[23] != 1 \
            or struct.unpack_from("<H", head, 12)[0] != 9:             # 9: ESP32-S3
        return 0
    end = at + 24
    for _ in range(head[1]):
        if end + 8 > len(data):
            return 0
        end += 8 + struct.unpack_from("<I", data, end + 4)[0]
    end = at + ((end - at) // 16 + 1) * 16
    if end + 32 > len(data) or hashlib.sha256(data[at:end]).digest() != data[end:end + 32]:
        return 0
    return end + 32 - at


def same_program(one: bytes, other: bytes) -> bool:
    """The same but for what differs between two builds of the same files: checksums, date, time."""
    def bare(program: bytes) -> bytes:
        p = bytearray(program)
        p[0xB0:0xD0] = bytes(0x20)
        p[-33:] = bytes(33)
        return _TIMES.sub(lambda m: b"#" * len(m[0]), bytes(p))
    return len(one) == len(other) > 0xD0 and bare(one) == bare(other)


def same_loader(one: bytes, other: bytes) -> bool:
    """Bytes 2 and 3 name the kind of memory: whoever writes the loader to a chip sets them."""
    def bare(loader: bytes) -> bytes:
        return loader[:2] + loader[4:-32]
    return len(one) == len(other) > 64 and bare(one) == bare(other)


def places(chip: bytes) -> List[Place]:
    """The chip's own table of places; [] when it is not whole."""
    table, out = chip[TABLE_AT:TABLE_AT + TABLE_SIZE], []
    for i in range(0, len(table) - 31, 32):
        row = table[i:i + 32]
        if row[:2] == b"\xaa\x50":
            out.append(Place(*struct.unpack_from("<BBII", row, 2),
                             struct.unpack_from("<I", row, 28)[0]))
        elif row[:2] == b"\xeb\xeb" and row[16:] != hashlib.md5(table[:i]).digest():
            return []
        else:
            break
    return out


def switch_row(count: int, state: int) -> bytes:
    """One of the two rows that say which program starts: the higher count wins."""
    return struct.pack("<I20sII", count, b"\xff" * 20, state,
                       zlib.crc32(struct.pack("<I", count), 0xFFFFFFFF))


def read_switch(switch: bytes) -> Tuple[int, int, int]:
    """(count, state, block) of the row that counts, or (0, unset, 1) when none does."""
    rows = []
    for block in (0, 1):
        count, _, state, check = struct.unpack_from("<I20sII", switch, block * BLOCK)
        if count not in (0, 0xFFFFFFFF) and state not in (_INVALID, _ABORTED) \
                and check == zlib.crc32(struct.pack("<I", count), 0xFFFFFFFF):
            rows.append((count, state, block))
    return max(rows, default=(0, _UNSET, 1))


class Plan(NamedTuple):
    """Where everything is, and what will be written."""
    old: bytes                             # the program that runs on the board now
    old_at: int
    loader: bytes
    table: bytes
    place: Place                           # the second place
    before: str                            # what is in it: "empty", "program", "ours"
    switch_at: int
    switch: bytes                          # the 8 KB as they are now
    new_row_at: int
    new_row: bytes                         # the 4 KB that choose the second place, on trial


def plan(chip: bytes, half_written: Optional[int] = None) -> Plan:
    """Read the copy of the chip. ``half_written``: the place where an earlier try of this kit
    may have been cut off. Whatever is not understood is a reason to stop."""
    unknown = b.Stop("I do not understand how the memory of your board is laid out, so I stop "
                     "here.")
    found = places(chip)
    if any(p.flags & 1 for p in found):
        raise b.Stop("The memory of your board is locked (encrypted), so I stop here.")
    loader = chip[:program_size(chip)]
    rows = [p for p in found if (p.kind, p.sub) == (_DATA, _OTADATA)]
    slots = {p.sub - 0x10: p for p in found if p.kind == _APP and 0x10 <= p.sub < 0x20}
    if not found or not loader or any(p.at + p.size > len(chip) for p in found):
        raise unknown
    if len(rows) != 1 or rows[0].size != 2 * BLOCK or len(slots) < 2:
        raise b.Stop(ONE_PLACE)
    if sorted(slots) != list(range(len(slots))):
        raise unknown
    switch = chip[rows[0].at:rows[0].at + 2 * BLOCK]
    count, state, block = read_switch(switch)
    if state not in (_GOOD, _UNSET):
        raise b.Stop("Your board is about to change its program by itself. Restart it, wait a "
                     "minute, then start this again.")
    factory = [p for p in found if (p.kind, p.sub) == (_APP, 0)]
    if count:
        runs = slots[(count - 1) % len(slots)]
    else:
        runs = factory[0] if factory else slots[0]
    old = chip[runs.at:runs.at + program_size(chip[:runs.at + runs.size], runs.at)]
    if not old:
        raise unknown
    index = next(i for i in sorted(slots) if slots[i] != runs)
    place = slots[index]
    inside = chip[place.at:place.at + place.size]
    if inside.count(0xFF) == len(inside):
        before = "empty"
    elif program_size(inside):
        before = "program"
    elif half_written == place.at:
        before = "ours"
    else:
        raise b.Stop("In the second place of your board lies something that I do not know, so I "
                     "stop here.")
    new = next(n for n in range(count + 1, count + 1 + len(slots))
               if (n - 1) % len(slots) == index)
    return Plan(old, runs.at, loader, chip[TABLE_AT:TABLE_AT + TABLE_SIZE], place, before,
                rows[0].at, switch, rows[0].at + (1 - block) * BLOCK,
                switch_row(new, _NEW).ljust(BLOCK, b"\xff"))


# --------------------------------------------------------------------------- #
# how the old program behaves
# --------------------------------------------------------------------------- #
QUESTIONS = ("help", "status", "diag", "scan 1", "sentinelkit")   # the last: a word nobody knows
LATE = 50                                  # ms that a heartbeat may be later than usual
LATE_QUICK = 1000                          # ... while the addition says ten lines more a second
USUAL, FAST = 115200, 460800               # the speeds of the line
FAST_FOR = 10                              # seconds
HEAP_LESS, HEAP_LEAST = 13824, 65536       # bytes that the old program may lose, and must keep
# How long our part may work on one frame. The longest single time says little: whatever interrupt
# falls into it counts as ours. So the usual frames are judged: how many are slow (40 us or more),
# and the mean. A longest one of half a millisecond is too much, whatever its reason.
FRAMES_TO_JUDGE, SLOW_ONE_IN, MEAN_MOST, LONGEST_MOST = 200, 50, 20.0, 500
TOO_BUSY = "the line of the board is too busy for both"
_BY_ITSELF = {"heartbeat", "detection"}    # lines that come without a question
_START = re.compile(r"ESP-ROM:|rst:0x")
_CRASH = re.compile(r"Guru Meditation|abort\(\) was called|assert failed|Backtrace:|Stack canary"
                    r"|stack overflow|wdt timeout|Rebooting\.\.\.")


def of_the_addition(said: b.Said) -> bool:
    return said.kind.startswith("guard_") or said.kind == "wifi_roster"


def fields(value, name: str = "") -> Tuple[Set[str], Set[str]]:
    """(the names of all fields, the fields that are empty: nobody knows what else they can hold).
    Of a list only what all its rows have counts."""
    if isinstance(value, dict):
        rows = [fields(v, f"{name}.{k}") for k, v in value.items()]
        return ({f"{name}.{k}" for k in value}.union(*(r[0] for r in rows)),
                set().union(*(r[1] for r in rows)))
    if isinstance(value, list) and value:
        rows = [fields(v, name + "[]") for v in value]
        return set.intersection(*(r[0] for r in rows)), set().union(*(r[1] for r in rows))
    return set(), {name} if value in (None, [], {}) else set()


def lacks(must: Set[str], answers: Sequence[b.Said]) -> bool:
    """Is one of these fields missing in one of the answers?"""
    for said in answers:
        names, empty = fields(said.frame or {})
        if any(m not in names and not any(m.startswith((e + ".", e + "[")) for e in empty)
               for m in must):
            return True
    return False


def ask(talk: b.Talk, question: str, usual: Set[str]) -> List[b.Said]:
    """All lines that answer this question: they end when nothing more comes for a moment."""
    talk.line.send(question)
    answers, end = [], b.now() + 4
    while b.now() < end:
        more = [s for s in talk.hear(0.8) if s.kind not in usual and not of_the_addition(s)]
        if answers and not more:
            break
        answers += more
    return answers


def number(frame: Optional[dict], name: str) -> Optional[int]:
    value = (frame or {}).get(name)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class Time(NamedTuple):
    """How long the addition worked on each frame of a turn, from all its reports in it."""
    looked: Optional[int]                  # frames; None: it does not say
    slow: int                              # of them 40 us or longer
    mean: float                            # us
    longest: int                           # us

    @classmethod
    def of(cls, reports: Sequence[dict]) -> "Time":
        told = [r for r in reports if number(r, "looked") is not None]
        looked = sum(r["looked"] for r in told)
        tenths = sum((number(r, "avg") or 0) * r["looked"] for r in told)
        return cls(looked if told else None, sum(number(r, "slow") or 0 for r in told),
                   tenths / looked / 10 if looked else 0.0,
                   max((number(r, "cb") or 0 for r in reports), default=0))

    @property
    def too_long(self) -> bool:
        if self.looked is None:            # who does not say it cannot be judged: no way around
            return True
        many = self.looked >= FRAMES_TO_JUDGE and self.slow * SLOW_ONE_IN > self.looked
        return many or self.mean >= MEAN_MOST or self.longest >= LONGEST_MOST

    def __str__(self) -> str:
        return (f"{self.looked} frames, {self.slow} of them 40 us or longer, mean "
                f"{self.mean:.1f} us, longest {self.longest} us"
                + (": too long" if self.too_long else ""))


def free_heap(answers: Dict[str, List[b.Said]]) -> Optional[int]:
    for said in answers.get("status", []) + answers.get("diag", []):
        for part in (said.frame or {}, *(v for v in (said.frame or {}).values()
                                         if isinstance(v, dict))):
            if number(part, "free_heap") is not None:
                return number(part, "free_heap")
    return None


@dataclass
class Habits:
    """What the old program does, seen from outside: kinds and fields of its lines, never what is
    in them."""
    period: int = 5000                     # ms between two heartbeats
    late_asked: int = 0                    # ms, the latest one while it answered questions
    usual: Set[str] = field(default_factory=lambda: set(_BY_ITSELF))
    text: bool = False                     # it also says lines that are no JSON
    answers: Dict[str, Dict[str, Set[str]]] = field(default_factory=dict)
    heap: Optional[int] = None
    starts_in: float = 5.0                 # seconds from a restart to the first heartbeat

    def learn(self, question: str, rounds: Sequence[List[b.Said]]) -> None:
        kinds = [{s.kind for s in one} for one in rounds]
        self.text = self.text or any("" in k for k in kinds)
        self.answers[question] = {
            kind: set.intersection(*(fields(s.frame or {})[0] for one in rounds for s in one
                                     if s.kind == kind))
            for kind in set.intersection(*kinds)}

    def differs(self, question: str, answers: List[b.Said]) -> bool:
        return any(not (rows := [s for s in answers if s.kind == kind]) or lacks(must, rows)
                   for kind, must in self.answers[question].items())


class Told(b.Stop):
    """The sentence says all there is to say about the board."""


class Red(b.Stop):
    """Something in the trial is not as before; the text goes on after "...as it should: "."""


class Watch:
    """Looks at every line of the board, and at every silence."""

    def __init__(self, habits: Habits, record) -> None:
        self.habits, self.record = habits, record
        self.begun = False                 # the start is over: from now on it must stay up
        self.asking = False
        self.heart: Optional[dict] = None  # the newest heartbeat
        self.heart_at = b.now()
        self.guard: Optional[dict] = None  # the newest guard_status
        self.rounds: List[dict] = []       # guard_beacons
        self.reports: List[dict] = []      # every guard_status
        self.quick = False                 # ten lines more a second were asked for
        self.live = 0                      # ... and so many have come
        self.latest = 0                    # ms, of the old heartbeats meanwhile
        self.waves: List[dict] = []        # what it says about the waves of everybody
        self.raw: List[dict] = []          # ... and the waves themselves, on the faster line
        self.fast = False                  # the line is tried at another speed: what cannot be
        self.missed = False                # read is no fault, and a heartbeat may have been lost

    def begin(self) -> None:
        self.begun, self.heart, self.heart_at = True, None, b.now()

    def another_speed(self, fast: bool) -> None:
        self.fast, self.missed, self.heart_at = fast, True, b.now()

    def line(self, said: b.Said) -> None:
        self.record.write(f"{said.at:.2f} {said.text}\n")
        starts = said.kind == "boot" or said.frame is None and _START.search(said.text)
        if starts and self.begun:
            raise Red("it restarted by itself")
        if starts:                         # once more: what was said before does not count
            self.heart = self.guard = None
        if said.frame is None:
            if _CRASH.search(said.text):
                raise Red("it crashed")
            if self.begun and not self.habits.text and not self.fast:
                raise Red("the board said something that it never says")
        elif said.kind == "heartbeat":
            self._heartbeat(said)
        elif said.kind == "guard_status":
            up, before = number(said.frame, "up"), number(self.guard, "up")
            if self.begun and up is not None and before is not None and up < before:
                raise Red("it restarted by itself")
            self.guard = said.frame
            self.reports.append(said.frame)
        elif said.kind == "guard_live":
            self.live += 1
        elif said.kind in ("guard_who", "guard_lines"):
            self.waves.append(said.frame)
        elif said.kind == "guard_raw":
            self.raw.append(said.frame)
        elif said.kind == "guard_beacons":
            self.rounds.append(said.frame)

    def _heartbeat(self, said: b.Said) -> None:
        old, self.heart, self.heart_at = self.heart, said.frame, said.at
        if not self.begun or old is None:
            return
        up, before = number(said.frame, "uptime_ms"), number(old, "uptime_ms")
        if up is None or before is None:
            return
        if up < before:
            raise Red("it restarted by itself")
        late = abs(up - before - self.habits.period)
        missed, self.missed = self.missed, False
        if self.fast or missed:
            late = 0                           # one before it may be lost: no use to compare them
        if self.quick:
            self.latest = max(self.latest, late)
            if late > LATE_QUICK:
                raise Red(TOO_BUSY)
        if not self.quick and late > LATE + (self.habits.late_asked if self.asking else 0):
            raise Red("its heartbeat did not come on time")
        if (number(said.frame, "dropped") or 0) > (number(old, "dropped") or 0):
            raise Red("your program lost frames")

    def silence(self) -> None:
        if self.quick and b.now() - self.heart_at > (self.habits.period + LATE_QUICK) / 1000 + 0.5:
            raise Red(TOO_BUSY)            # half a second for the way to us
        if self.begun and b.now() - self.heart_at > self.habits.period / 1000 + 10:
            raise Red("it fell silent")


# --------------------------------------------------------------------------- #
# the build
# --------------------------------------------------------------------------- #
# As root of a name space of its own: a layer over the project, a /dev without any port, no network.
# Then the command, as the ordinary user again. "set -e": without the layer nothing runs at all. The
# text is fixed; paths and the command come in as variables and arguments, never as text of it.
_LAYER = r"""set -e
mount -t overlay overlay -o "userxattr,lowerdir=$P,upperdir=$U/new,workdir=$U/work" "$P"
mount -t tmpfs -o mode=755 tmpfs "$U/dev"
for n in null zero full random urandom; do : > "$U/dev/$n"; mount --bind "/dev/$n" "$U/dev/$n"; done
mkdir "$U/dev/shm"; chmod 1777 "$U/dev/shm"; ln -s /proc/self/fd "$U/dev/fd"
mount --rbind "$U/dev" /dev
cd "$P"
exec env -u P -u U -u ME -u MINE unshare -U --map-user="$ME" --map-group="$MINE" -- "$@"
"""


class Layer:
    """The project as the build sees it. The real folder cannot be changed from in here."""

    def __init__(self, room: Path, project: Path) -> None:
        self.room, self.project = room, project

    def make(self) -> None:
        self.remove()
        for name in ("new", "work", "dev"):
            (self.room / name).mkdir(mode=0o700, parents=True)

    def remove(self) -> None:
        if self.room.is_dir():
            for path in (self.room / "work").glob("*"):
                path.chmod(0o700)          # the kernel leaves a folder there without any rights
        shutil.rmtree(self.room, ignore_errors=True)

    def run(self, args: Sequence, seconds: float, stopping=lambda: False, **settings: str
            ) -> Tuple[int, str]:
        env = {**os.environ, "P": str(self.project), "U": str(self.room), "ME": str(os.getuid()),
               "MINE": str(os.getgid()), "PYTHONDONTWRITEBYTECODE": "1", **settings}
        return b.run(["nice", "-n", "15", "unshare", "-Urmn", "sh", "-c", _LAYER, "sh", *args],
                     seconds, stopping, env=env, cwd="/")

    def finished(self, below: Path) -> Dict[str, Path]:
        """The finished programs: {build folder, seen from the project: the program}."""
        return {str(p.parent.relative_to(below)): p for p in sorted(below.rglob("firmware.bin"))
                if "libdeps" not in p.parts}

    def before(self) -> Dict[str, Path]:
        return self.finished(self.project)

    def written(self) -> Dict[str, Path]:
        return self.finished(self.room / "new")


def try_the_layer(folder: b.Folder) -> bool:
    """Does the layer hold on this Pi? Tried with a folder of our own, never with the project."""
    room, probe = folder / "layer-try", folder / "layer-try/project"
    layer = Layer(room, probe)
    layer.make()
    probe.mkdir()
    (probe / "old").write_text("old")
    code, _ = layer.run(["sh", "-c", "echo new > old && echo new > more && test ! -e /dev/pts "
                                     "&& test -z \"$(ls /dev/tty* 2>/dev/null)\""], 30)
    held = code == 0 and (probe / "old").read_text() == "old" and not (probe / "more").exists() \
        and (room / "new/more").exists()
    layer.remove()
    return held


def find_projects(root: Path) -> List[Path]:
    """The folders below Sentinel that hold a PlatformIO project."""
    found = []
    for folder, below, files in os.walk(root):
        depth = len(Path(folder).relative_to(root).parts)
        below[:] = [] if depth >= 3 else [d for d in below
                                          if d not in NOT_HERE and not d.startswith(".")]
        if "platformio.ini" in files:
            found.append(Path(folder))
            below[:] = []
    return found


def own_usb(port: str, tree: str = "/sys/class/tty") -> bool:
    """Does the cable sit in the USB socket of the chip itself? The addition never speaks there."""
    device = os.path.basename(os.path.realpath(port))
    try:
        maker = Path(f"{tree}/{device}/device/../idVendor").read_text(encoding="ascii")
    except (OSError, ValueError):
        return False
    return maker.strip() == "303a"         # Espressif


def tool(*names: str) -> str:
    for name in names:
        path = os.path.expanduser(name) if "/" in name else shutil.which(name)
        if path and os.access(path, os.X_OK):
            return path
    return ""


# --------------------------------------------------------------------------- #
# the work
# --------------------------------------------------------------------------- #
class Work:
    """All steps, in the process of its own. What it says and asks goes through progress.json."""

    def __init__(self, folder: b.Folder, run_id: str = "") -> None:
        self.folder, self.run_id = folder, run_id
        self.progress = {"run": run_id, "pid": os.getpid(), "said": [], "question": None,
                         "end": None}
        self.board = folder.read("board.json")
        self.habits = Habits()
        self.ended_from_outside = self.ending = False
        self.lent: Optional[b.Lent] = None
        self.chip: Optional[b.Chip] = None
        self.layer: Optional[Layer] = None
        self.in_loader = False             # the chip waits for esptool: the board is silent
        self.reached = ""                  # how far this try has come with the board

    # --- talking to the owner ---------------------------------------------------------
    def save(self) -> None:
        self.folder.write("progress.json", self.progress)

    def say(self, text: str) -> None:
        self.folder.log("kit: " + text)
        self.progress["said"].append(text)
        self.save()

    def step(self, n: int, text: str) -> None:
        self.say(f"Step {n} of {STEPS}: {text}")
        self.power()

    def ask_owner(self, text: str, wait: float = 1800.0) -> bool:
        """The answer comes from the window of a person; see show()."""
        name = f"{self.run_id}-{len(self.progress['said'])}"
        self.folder.log("kit asks: " + text)
        self.progress["question"] = {"id": name, "text": text}
        self.save()
        end = time.monotonic() + wait
        try:
            while time.monotonic() < end:
                self.may_go_on()
                answer = self.folder.read("answer.json")
                if answer.get("id") == name:
                    return answer.get("yes") is True
                time.sleep(0.3)
        finally:
            self.progress["question"] = None
            self.save()
        raise b.Stop("Nobody has answered for half an hour, so I stop here.")

    def stopping(self) -> bool:
        """Somebody wants this to end: ~/sentinel-board/back, the Stop button for scans, or the
        system. Never while the old program is being put back."""
        return not self.ending and (self.ended_from_outside or (self.folder / "stop").exists()
                                    or self.readiness.stop_asked(self.config))

    def may_go_on(self) -> None:
        if self.stopping():
            raise b.Stop("You asked me to stop.")

    def note(self, stage: str, **more) -> None:
        """On the card before it is done: after a power cut the next start must know."""
        self.reached = stage
        self.board.update(more, stage=stage)
        self.folder.write("board.json", self.board)

    # --- the frame around the steps ----------------------------------------------------
    def run(self) -> bool:
        """True when the addition is on the board and stays there."""
        good = False
        os.umask(0o077)
        try:
            self.prepare()
            with self.readiness.run_lock(self.config, "radio addition"):
                try:
                    self.after_an_accident()
                    self.steps()
                    good = True
                except Exception as e:  # noqa: BLE001  (the board must be in order whatever it was)
                    self.put_in_order(e)
                finally:
                    self.lent.give()
                    if self.layer is not None:
                        self.layer.remove()
        except b.Stop as e:
            self.say(str(e))
        except Exception as e:  # noqa: BLE001
            self.folder.log(traceback.format_exc())
            busy = type(e).__name__ == "RunBusy"
            self.say("A scan is running at the moment, or a tool is being updated. Start this "
                     "again when that has ended." if busy
                     else "Something went wrong that I did not expect; it stands in "
                          "~/sentinel-board/log.txt. Nothing was changed.")
        if good:
            self.say(DONE)
        self.progress["end"] = {"good": good}
        self.save()
        return good

    def prepare(self) -> None:
        """What needs the rest of Sentinel. All of it is loaded now: the trial must not depend on
        files that somebody changes meanwhile."""
        sys.path.insert(0, str(ROOT))
        from core import esp_link, readiness
        from core.config import Config, load_env_file
        from core.radio import beacons, protocol  # noqa: F401
        self.RadioWatch = esp_link.RadioWatch
        load_env_file(ROOT)
        self.readiness = readiness
        self.config = replace(Config.from_env(), root=ROOT)
        self.port = b.lasting_name(self.config.esp_serial_port)
        self.lent = b.Lent(ROOT, self.config.esp_serial_port, self.say, self.stopping)

    def steps(self) -> None:
        self.check()
        self.look()
        self.copy()
        self.build()
        self.prove()
        self.ask()
        self.write()
        self.trial()

    def put_in_order(self, error: Exception) -> None:
        """Whatever happened: the owner's own program runs, and he reads why nothing went on."""
        self.ending = True
        reason = str(error)
        if not isinstance(error, b.Stop):
            self.folder.log("".join(traceback.format_exception(error)))
            reason = b.NO_BOARD if not os.path.exists(self.port) else \
                "Something went wrong that I did not expect; it stands in ~/sentinel-board/log.txt."
        if isinstance(error, Told):
            self.say(reason)
        elif self.reached in ("trial", "keep"):
            if isinstance(error, Red):
                reason = f"The new program did not work as it should: {reason}."
            runs = b.switch_back(self.chip, self.folder, self.board)
            self.say(f"{reason} Your old one is running again. Nothing else was changed." if runs
                     else f"{reason} I do not hear your board now. {b.CABLE}")
        else:
            runs = not self.in_loader or b.runs_again(self.port, self.habits.starts_in + 15)
            self.say(reason + ("" if reason.endswith("\n") else " ")
                     + ("Your old program is still there" if self.reached == "write" else
                        "Nothing was changed on your board")
                     + (" and running." if self.reached == "write" and runs else ".")
                     + ("" if runs else " I do not hear it at the moment: pull its cable and plug "
                                        "it in again."))

    def after_an_accident(self) -> None:
        """The last try ended in the middle: power, a cable, a dead process."""
        stage = self.board.get("stage")
        if stage == "write":
            self.say("Last time it stopped while writing. Your old program is still there. I begin "
                     "again from the start.")
        elif stage in ("trial", "keep"):
            self.say("Last time it stopped in the middle of the trial. First I put your old "
                     "program back.")
            self.lent.take()
            chip = b.Chip(self.folder / "esptool", self.port, self.folder)
            if chip.look().address != self.board.get("address"):
                b.runs_again(self.port, 10)
                raise Told(b.OTHER_BOARD)
            if not b.switch_back(chip, self.folder, self.board):
                raise Told(f"I do not hear your board now. {b.CABLE}")
            self.lent.give(for_good=False)

    # --- step 1 -------------------------------------------------------------------------
    def power(self) -> None:
        try:
            _, text = b.run(["vcgencmd", "get_throttled"], 10)
        except OSError:
            return                         # not a Raspberry Pi: nobody can say
        found = re.search(r"throttled=0x([0-9a-fA-F]+)", text)
        if found and int(found[1], 16) & 1:
            raise b.Stop("The box gets too little power at the moment. Put it on its charger, then "
                         "start this again.")

    def kit_is_whole(self) -> None:
        """Only files that were tested and put into the repository may go to the board."""
        git = ["git", "--no-optional-locks", "-C", ROOT]
        names = [f"deploy/esp-guard/{name}" for name in PARTS]
        try:
            changed, text = b.run([*git, "status", "--porcelain", "--", "deploy/esp-guard"], 60)
            missing, _ = b.run([*git, "ls-files", "--error-unmatch", "--", *names], 60)
        except OSError:
            changed, missing, text = 1, 1, ""
        if changed or missing or text.strip():
            raise b.Stop("The files of this kit are not the tested ones: something in "
                         "deploy/esp-guard was changed or is missing.")

    def check(self) -> None:
        self.step(1, "looking whether everything is ready. Nothing is changed.")
        self.kit_is_whole()
        if shutil.disk_usage(self.folder.path).free < SPACE:
            raise b.Stop("There is too little room on the card: 300 MB must be free.")
        self.pio = tool("~/.local/bin/pio", "~/.platformio/penv/bin/pio", "pio")
        esptool = tool("~/.platformio/packages/tool-esptool/esptool")
        if not self.pio or not esptool:
            raise b.Stop("PlatformIO is not complete on this Pi. Build your project once in your "
                         "usual way, then start this again.")
        projects = find_projects(ROOT)
        if len(projects) != 1:
            raise b.Stop("There is no PlatformIO project in the Sentinel folder." if not projects
                         else "There is more than one PlatformIO project in the Sentinel folder.")
        self.project = projects[0]
        around = (self.project, self.project / ".pio", self.project / ".pio/build")
        if any(p.is_symlink() for p in around) or re.search(r"[:,\\]", str(self.project)) \
                or not try_the_layer(self.folder):
            raise b.Stop("I cannot protect your project folder from the build on this Pi, so I do "
                         "not build.")
        self.rescue_folder(esptool)
        self.port = b.find_port([self.port])
        if not os.access(self.port, os.R_OK | os.W_OK):
            raise b.Stop("You may not use the port of the board. Start this as the user that "
                         "Sentinel runs as.")
        if own_usb(self.port):
            raise b.Stop("The cable is in the USB socket of the chip itself, and the addition "
                         "speaks only on the other one (often marked COM or UART). Plug it in "
                         "there, then start this again.")

    def rescue_folder(self, esptool: str) -> None:
        """All that the way back needs, before anything can go wrong; and it has to answer."""
        mine = self.folder / "esptool"
        for source, target in ((esptool, mine), (HERE / "back.py", self.folder / "back")):
            if not target.is_file() or b.checksum(target) != b.checksum(source):
                self.folder.write(target.name, Path(source).read_bytes())
            target.chmod(0o700)
        self.folder.write("READ-ME.txt", READ_ME.encode())
        code, text = b.run([mine, "version"], 60, cwd=self.folder.path)
        if code or "esptool" not in text:
            raise b.Stop("The program that writes to the board (esptool) does not run.")

    # --- step 2 -------------------------------------------------------------------------
    def heartbeats(self, talk: b.Talk, seconds: float) -> List[b.Said]:
        """Listen in peace. The old program must be as it always is, or nothing can be compared."""
        heard = talk.hear(seconds)
        status = next((s.frame for s in heard if s.kind == "guard_status"), None)
        if status is not None:
            raise b.Stop(f"The radio addition (version {number(status, 'v')}) is already on your "
                         "board. To build it anew, go back first: ~/sentinel-board/back")
        self.habits.usual |= {s.kind for s in heard}
        self.habits.text = self.habits.text or any(s.frame is None for s in heard)
        return [s for s in heard if s.kind == "heartbeat"]

    def intervals(self, beats: Sequence[b.Said]) -> List[int]:
        ups = [number(s.frame, "uptime_ms") for s in beats]
        dropped = [number(s.frame, "dropped") or 0 for s in beats]
        steps = [y - x for x, y in zip(ups, ups[1:]) if x is not None and y is not None]
        if len(steps) < 2 or min(steps) < 0 or max(steps) - min(steps) > 2 * LATE \
                or dropped[-1] > dropped[0]:
            raise b.Stop("Your board was not at ease while I listened: its heartbeat did not come "
                         "evenly, or it lost frames. Start this again in a few minutes.")
        return steps

    def at_rest(self, talk: b.Talk) -> None:
        """A restart would end what its two radios are doing."""
        radios = self.RadioWatch()
        for said in ask(talk, "status", self.habits.usual):
            radios.feed(said.frame or {})
        if radios.idle is False:
            raise b.Stop("The two small radios of your board are at work. Stop them first (page "
                         "ESP in the dashboard), then start this again.")

    def look(self) -> None:
        self.step(2, f"asking your board how it works today. {QUIET}")
        self.lent.take()
        with b.Line(self.port) as line:
            talk = b.Talk(line, self.stopping)
            if not talk.heartbeat(20):
                line.restart()             # a kit that was killed may have left it in its loader
                if not talk.heartbeat(60):
                    raise b.Stop("I do not hear your board: no heartbeat for a minute. Pull its "
                                 "cable, plug it in again, wait a minute, then start this again.")
            steps = self.intervals(self.heartbeats(talk, 32))
            self.habits.period = round(statistics.median(steps))
            beats: List[b.Said] = []
            talk.watch = lambda said: beats.append(said) if said.kind == "heartbeat" else None
            self.at_rest(talk)
            rounds = [{q: ask(talk, q, self.habits.usual) for q in QUESTIONS} for _ in range(2)]
            for q in QUESTIONS:
                self.habits.learn(q, [one[q] for one in rounds])
            self.knows_no_guard(talk, rounds[0]["help"])
            self.settle(talk)
        ups = [number(s.frame, "uptime_ms") or 0 for s in beats]
        if ups != sorted(ups):
            raise b.Stop("Your board restarted while I asked it. Start this again in a few "
                         "minutes.")
        self.habits.late_asked = max((abs(y - x - self.habits.period)
                                      for x, y in zip(ups, ups[1:])), default=0)
        self.habits.heap = free_heap(rounds[1])

    def settle(self, talk: b.Talk) -> None:
        """A long answer can make one heartbeat late and the next one early: wait for both."""
        for _ in range(2):
            talk.heartbeat(self.habits.period / 1000 + 10)

    def knows_no_guard(self, talk: b.Talk, help_lines: List[b.Said]) -> None:
        talk.line.send("guard status")
        answers = [s for s in talk.hear(3) if s.kind not in self.habits.usual]
        if any(s.kind == "guard_status" for s in answers):
            raise b.Stop("The radio addition is already on your board. To build it anew, go back "
                         "first: ~/sentinel-board/back")
        known = set(self.habits.answers[QUESTIONS[-1]])
        if any(re.search(r"\bguard\b", s.text) for s in help_lines) \
                or {s.kind for s in answers} - known:
            raise b.Stop("The program on your board already uses the word guard for something "
                         "else, so I stop here.")

    # --- step 3 -------------------------------------------------------------------------
    def copy(self) -> None:
        self.chip = b.Chip(self.folder / "esptool", self.port, self.folder, self.stopping)
        self.in_loader = True
        seen = self.chip.look()
        minutes = 1 + round(seen.size * 10 / b.SPEEDS[0] / 60 * 1.3)
        self.step(3, f"making a complete copy of your board. About {minutes} minutes.")
        _, text = self.chip.call("get-security-info")
        if not re.search(r"^Secure Boot: Disabled$", text, re.M) \
                or not re.search(r"^Flash Encryption: Disabled$", text, re.M):
            raise b.Stop("Your board is locked (secure start or encryption), so I stop here.")
        self.made = self.new_copy_folder()
        path = self.folder / self.made / "chip.bin"
        self.chip.call("read-flash", "--no-progress", "0", hex(seen.size), path, size=seen.size)
        if path.stat().st_size != seen.size or not self.chip.same([(0, path)]):
            raise b.Stop("The copy of your board is not right. Start this again; if it happens "
                         "again, try another cable.")
        b.settle(path)
        copy = path.read_bytes()
        last = self.board if self.board.get("address") == seen.address else {}
        self.plan = plan(copy, last.get("place_at") if last.get("written") else None)
        total = hashlib.sha256(copy).hexdigest()
        self.folder.write(f"{self.made}/chip.bin.sha256", f"{total}  chip.bin\n".encode())
        self.folder.write(f"{self.made}/old-switch.bin", self.plan.switch)
        self.habits.starts_in = self.starts_in()
        self.board = {
            "address": seen.address, "size": seen.size, "port": self.port,
            "sentinel_port": self.config.esp_serial_port, "sentinel": str(ROOT),
            "copied_at": time.strftime("%Y-%m-%d %H:%M"),
            "copy": f"{self.made}/chip.bin", "copy_sha256": total,
            "switch_at": self.plan.switch_at, "new_row_at": self.plan.new_row_at,
            "old_switch": f"{self.made}/old-switch.bin",
            "old_switch_sha256": hashlib.sha256(self.plan.switch).hexdigest(),
            "place_at": self.plan.place.at, "place_size": self.plan.place.size,
            "written": self.plan.before == "ours", "starts_in": self.habits.starts_in}
        self.note("")
        self.lent.give(for_good=False)
        self.say("The copy is complete and checked.")

    def new_copy_folder(self) -> str:
        """Every copy has a folder of its own: none is ever written over."""
        copies, day = self.folder / "copies", time.strftime("%Y-%m-%d-%H%M%S")
        copies.mkdir(mode=0o700, exist_ok=True)
        others = len(list(copies.glob(day + "*")))
        name = f"{day}-{others + 1}" if others else day
        (copies / name).mkdir(mode=0o700)
        return f"copies/{name}"

    def starts_in(self) -> float:
        """Start the board again, and see how long it takes to its first heartbeat."""
        with b.Line(self.port) as line:
            talk = b.Talk(line, self.stopping)
            b.start(talk)
            began = b.now()
            if not talk.heartbeat(90):
                raise b.Stop("Your board does not speak after the copy.")
            self.in_loader = False
            return round(b.now() - began, 1)

    # --- step 4 -------------------------------------------------------------------------
    def pio_run(self, name: str, seconds: float = 3600, **settings: str) -> int:
        """Always with a target: a project may say "upload" for itself. Always with its build folder
        inside the layer. Never with flags: they would compile the owner's files anew."""
        code, text = self.layer.run(
            [self.pio, "run", *(["-e", name] if name else []), "-t", "buildprog",
             "--disable-auto-clean", "-j", "2"], seconds, self.stopping,
            PLATFORMIO_SETTING_ENABLE_TELEMETRY="no", PLATFORMIO_NO_ANSI="true",
            PLATFORMIO_DISABLE_PROGRESSBAR="true", PLATFORMIO_DISABLE_UPGRADE_CHECK="true",
            PLATFORMIO_UPLOAD_PORT="/nonexistent",
            PLATFORMIO_BUILD_DIR=str((self.project / self.where).parent), **settings)
        self.folder.log(f"build: exit {code}\n{text}")
        return code

    def is_on_the_board(self, program: Path) -> bool:
        return same_program(program.read_bytes(), self.plan.old)

    def out_of_the_layer(self, *names: str) -> Path:
        """Copy files of the build to a folder of ours."""
        out = self.folder / "build"
        out.mkdir(mode=0o700, exist_ok=True)
        for name in names:
            (out / name).unlink(missing_ok=True)
        self.layer.run(["cp", *(f"{self.where}/{name}" for name in names), out], 60)
        return out

    def build(self) -> None:
        self.step(4, "building. Your project folder is not changed. This can take 15 minutes; your "
                     "board works as always meanwhile.")
        self.layer = Layer(self.folder / "layer", self.project)
        self.layer.make()
        known = [w for w, p in self.layer.before().items() if self.is_on_the_board(p)]
        self.where = known[0] if known else ".pio/build/(default)"
        if self.pio_run(os.path.basename(self.where) if known else ""):
            raise b.Stop("Your project does not build here at the moment. Build it once in your "
                         "usual way, then start this again.")
        if not known:
            fits = [w for w, p in self.layer.written().items() if self.is_on_the_board(p)]
            if not fits:
                raise b.Stop(NOT_YOURS)
            self.where = fits[0]
        out = self.out_of_the_layer("firmware.bin", "bootloader.bin", "partitions.bin")
        same = [(out / n).is_file() for n in ("firmware.bin", "bootloader.bin", "partitions.bin")]
        if not all(same) or not self.is_on_the_board(out / "firmware.bin"):
            raise b.Stop(NOT_YOURS)
        if not same_loader((out / "bootloader.bin").read_bytes(), self.plan.loader) \
                or (out / "partitions.bin").read_bytes().ljust(TABLE_SIZE, b"\xff") \
                != self.plan.table:
            raise b.Stop("The start program or the table on your board is not the one of your "
                         "project. " + SAME_AS_BOARD)
        self.inspect("parts", self.folder / "build/parts.json")
        if self.pio_run(os.path.basename(self.where),
                        PLATFORMIO_EXTRA_SCRIPTS=f"post:{HERE / 'join/join.py'}"):
            raise b.Stop("The addition could not be joined to your program.")

    def inspect(self, what: str, *args) -> str:
        """join/check.py looks at the build; its words name nothing of the project."""
        code, text = self.layer.run([sys.executable, HERE / "join/check.py", what,
                                     self.project / self.where, *args], 900, self.stopping)
        self.folder.log(f"check.py {what}: exit {code}\n{text}")
        if code:
            words = [t.strip() for t in text.splitlines() if t.strip()] if code in (1, 2) else []
            why = [t for t in words if t.startswith("OPEN")][:4] + words[-1:]
            raise b.Stop("\n  ".join(["I cannot prove that the addition leaves your program as it "
                                      "is, so I do not write it.", *why]) + "\n")
        return text

    # --- step 5 -------------------------------------------------------------------------
    def prove(self) -> None:
        self.step(5, "checking that nothing of your program was changed.")
        text = self.inspect("prove", "--before", self.folder / "build/parts.json", "--private",
                            self.folder / "build/proof.txt")
        for line in text.splitlines():
            if line.strip().startswith("Note:"):
                self.say(line.strip())
        out = self.out_of_the_layer("firmware.bin")
        self.layer.remove()
        self.take_over(out / "firmware.bin")

    def take_over(self, path: Path) -> None:
        """The new program, if it is whole and fits, goes beside the copy of the board."""
        new = path.read_bytes() if path.is_file() else b""
        code, _ = b.run([self.folder / "esptool", "image-info", path], 60, cwd=self.folder.path)
        if code or program_size(new) != len(new) or same_program(new, self.plan.old):
            raise b.Stop("The new program is not whole, so I do not write it.")
        if len(new) > self.plan.place.size:
            raise b.Stop("The new program is too big for the second place on your board.")
        self.folder.write(f"{self.made}/new.bin", new)
        self.board.update(new=f"{self.made}/new.bin", new_sha256=hashlib.sha256(new).hexdigest())

    # --- step 6 -------------------------------------------------------------------------
    def ask(self) -> None:
        older = f"\n{OLDER}" if self.plan.before == "program" else ""
        if not self.ask_owner(f"{QUESTION}{older}\n{ASK}"):
            raise b.Stop("You did not say yes, so I stop here.")

    def write(self) -> None:
        self.step(6, "writing the new program beside yours.")
        self.kit_is_whole()
        self.lent.take()
        self.well_a_minute_ago()
        self.in_loader = True
        if self.chip.look().address != self.board["address"]:
            b.runs_again(self.port, 10)
            raise Told(b.OTHER_BOARD)
        new = b.checked(self.folder, self.board, "new")
        if not self.chip.same(self.untouched()):
            raise b.Stop("Your board has changed since the copy was made. Start this again.")
        self.note("write", written=True)
        self.chip.write([(self.plan.place.at, new)])

    def well_a_minute_ago(self) -> None:
        with b.Line(self.port) as line:
            talk = b.Talk(line, self.stopping)
            if not talk.heartbeat(60):
                raise b.Stop("I do not hear your board any more. Pull its cable, plug it in again, "
                             "wait a minute, then start this again.")
            self.intervals(self.heartbeats(talk, 17))
            self.at_rest(talk)

    def untouched(self) -> List[Tuple[int, Path]]:
        """All that the plan rests on, as files to compare the chip with. Not the place where the
        old program keeps its settings: they may change every day."""
        copy = b.checked(self.folder, self.board, "copy").read_bytes()
        plan_, out = self.plan, []
        for at, size in ((0, len(plan_.loader)), (TABLE_AT, TABLE_SIZE),
                         (plan_.switch_at, 2 * BLOCK), (plan_.old_at, len(plan_.old)),
                         (plan_.place.at, plan_.place.size)):
            out.append((at, self.folder.write(f"build/part-{at:x}.bin", copy[at:at + size])))
        return out

    # --- step 7 -------------------------------------------------------------------------
    def trial(self) -> None:
        self.step(7, "trying it for eight minutes. If anything is not as before, your old program "
                     "comes back by itself.")
        record = os.open(self.folder / "trial.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(record, "w", encoding="utf-8") as self.record:
            for _ in range(3):
                talk = self.start_on_trial()
                if talk is not None:
                    break
            else:
                raise Red("the board always went back to your old program")
            with talk.line:
                self.compare(talk)

    def start_on_trial(self) -> Optional[b.Talk]:
        """Choose the new program and start it. None: the old one runs, because opening the port
        has restarted the board once more. The line stays open: opening it again could end the
        trial."""
        row = self.folder.write("build/new-switch.bin", self.plan.new_row)
        self.note("trial")
        self.in_loader = True
        self.chip.write([(self.plan.new_row_at, row)], may_stop=False)
        line = b.Line(self.port)
        try:
            talk = b.Talk(line, self.stopping)
            self.watch = Watch(self.habits, self.record)
            talk.watch, talk.idle = self.watch.line, self.watch.silence
            b.start(talk)
            self.in_loader = False
            if self.comes_up(talk, trial=True):
                return talk
        except BaseException:
            line.close()
            raise
        line.close()
        return None

    def comes_up(self, talk: b.Talk, trial: bool) -> bool:
        """The start, up to the first heartbeat and guard_status. False: the old program runs."""
        self.watch.begun, self.watch.heart, self.watch.guard = False, None, None
        limit = max(15.0, self.habits.starts_in + 10)
        talk.hear(limit, lambda said: self.watch.heart is not None and self.watch.guard is not None)
        if self.watch.heart is None:
            raise Red("it did not start")
        if self.watch.guard is None:
            talk.line.send("guard status")
            talk.hear(3, of_the_addition)
        if self.watch.guard is None:
            return False
        if (self.watch.guard.get("trial") is True) != trial:
            raise Red("the board did not start it on trial" if trial else
                      "it is still on trial after a restart")
        if self.watch.guard.get("on") is not False:
            raise Red("the addition was on without being asked")
        self.watch.begin()
        return True

    def command(self, talk: b.Talk, text: str, right=lambda status: True) -> dict:
        """One command for the addition, answered by its guard_status. One that comes by itself at
        the same moment may still say the old state, so wait for the one that is ``right``."""
        said: List[dict] = []
        for _ in range(2):
            talk.line.send(text)
            said += [s.frame for s in talk.hear(3, lambda s: s.kind == "guard_status"
                                                and right(s.frame)) if s.kind == "guard_status"]
            if said and right(said[-1]):
                break
        if not said:
            raise Red("the addition did not answer")
        return said[-1]

    def questions(self, talk: b.Talk) -> Dict[str, List[b.Said]]:
        """The old program must answer as it did in step 2."""
        self.watch.asking = True
        answers = {q: ask(talk, q, self.habits.usual) for q in QUESTIONS}
        self.settle(talk)
        self.watch.asking = False
        for q in QUESTIONS:
            if self.habits.differs(q, answers[q]):
                word = "an unknown word" if q == QUESTIONS[-1] else f"the question {q}"
                raise Red(f"your program answers {word} in another way")
        return answers

    def compare(self, talk: b.Talk) -> None:
        talk.hear(35)
        heap = free_heap(self.questions(talk))
        self.folder.log(f"free memory of the old program: {self.habits.heap} before, {heap} now")
        if heap is not None and self.habits.heap is not None \
                and heap < self.habits.heap - HEAP_LESS:
            raise Red("your program has less memory than before")
        if heap is not None and heap < HEAP_LEAST:
            raise Red("your program would have too little free memory")
        status = self.command(talk, "guard on", lambda s: s.get("on") is True)
        if status.get("on") is not True:
            raise Red("the addition could not be switched on"
                      + (", there is too little free memory" if status.get("why") == "memory"
                         else ""))
        self.listening(talk, wide=status.get("wide") is not False)
        if self.command(talk, "guard off", lambda s: s.get("on") is False).get("on") is not False:
            raise Red("the addition could not be switched off")
        talk.hear(15)
        self.questions(talk)
        self.may_go_on()
        self.note("keep")
        if self.command(talk, "guard keep", lambda s: not s.get("trial")).get("trial") is True:
            raise Red("the board does not keep it")
        talk.line.restart()
        if not self.comes_up(talk, trial=False):
            raise Red("the board went back to your old program")
        self.note("kept")

    def listening(self, talk: b.Talk, wide: bool) -> None:
        """Four minutes with the addition on. In turns it listens as widely as it wants to and as
        narrowly as the old program does: does the wider way cost the old program frames?"""
        seen = number(self.watch.guard, "seen") or 0
        frames = number(self.watch.heart, "frames_seen") or 0
        turns, slow = [], 0
        for command in ("guard narrow", "guard on") * 2:
            self.command(talk, command)
            self.watch.rounds, self.watch.reports = [], []
            talk.hear(70)
            turns.append(share_heard(self.watch.rounds))
            status = self.command(talk, "guard status")
            self.fit(status)
            took = Time.of(self.watch.reports)
            slow += took.too_long
            self.folder.log(f"turn {len(turns)}, {command}: {took}; core 0 idle "
                            f"{number(status, 'idle')} %, chip {number(status, 'temp')} degrees")
        if slow >= 3:                      # one alone can be another part of the chip in between
            raise Red("the addition takes too much time")
        if (number(self.watch.guard, "seen") or 0) <= seen \
                and (number(self.watch.heart, "frames_seen") or 0) > frames:
            raise Red("the addition hears nothing")
        self.folder.log(f"beacons heard, narrow and wide in turns: {[len(t) for t in turns]}")
        lost = [share_lost(turns, narrow) for narrow in (0, 2)]
        self.folder.log(f"share that the wider way loses: {lost}")
        if wide and all(x is not None and x > 0.05 for x in lost):
            raise Red("with it your program would hear fewer frames")
        self.quickly(talk)
        self.everybody(talk)
        self.faster(talk)

    def quickly(self, talk: b.Talk) -> None:
        """Twenty seconds in which the addition says ten lines more a second, as for a picture that
        moves. The old program's heartbeat must still come in time; the lines are only counted."""
        self.watch.quick, self.watch.live, self.watch.latest = True, 0, 0
        self.command(talk, "guard quick", lambda s: s.get("on") is True)
        talk.hear(20)
        live = self.watch.live
        self.settle(talk)
        self.folder.log(f"{live} live lines in 20 seconds, the old heartbeat at most "
                        f"{self.watch.latest} ms late")
        self.watch.quick = False

    def everybody(self, talk: b.Talk) -> None:
        """Fifteen seconds with the waves of everybody, as for the Movement radar. Here a crash costs
        nothing: the old program comes back. How much comes of it is only noted."""
        self.watch.quick, self.watch.latest, self.watch.waves = True, 0, []
        status = self.command(talk, "guard waves on", lambda s: s.get("waves") is True)
        if status.get("waves") is not True:
            text = f"no ({status.get('why') or 'it says nothing about them'})"
        else:
            talk.hear(15)
            status = self.command(talk, "guard waves off", lambda s: s.get("waves") is False)
            said = self.watch.waves
            rows = [(row[0], row[2]) for f in said if f["t"] == "guard_lines"
                    for row in f.get("l") or () if isinstance(row, list) and len(row) == 4
                    and isinstance(row[0], int) and isinstance(row[2], int)]
            how = [f["how"] for f in said if f["t"] == "guard_who" and "how" in f]
            text = (f"{sum(f['t'] == 'guard_lines' for f in said)} lines, "
                    f"{len({who for who, _ in rows})} senders, {sum(n for _, n in rows)} waves, "
                    f"how they were told: {how[-1] if how else None}; {Time.of([status])}")
        self.settle(talk)
        self.folder.log(f"the waves of everybody for 15 seconds: {text}; the old heartbeat at most "
                        f"{self.watch.latest} ms late")
        self.watch.quick = False

    def faster(self, talk: b.Talk) -> None:
        """Ten seconds in which the line is four times as fast, as for a picture that moves, then
        back. The old program's heartbeat must come through before, meanwhile and afterwards. If the
        fast line does not work here, that is only noted: the board goes back by itself, and
        Sentinel finds out by itself as well. The raw waves of everybody come here, too."""
        lines = beats = 0
        self.watch.raw = []
        if "waves" in (self.watch.guard or {}):
            self.command(talk, "guard waves on")
        why = "the addition did not change the speed"
        self.watch.another_speed(True)
        if self.other_speed(talk, "guard fast", FAST):
            lines, beats = self.at_the_new_speed(talk)
            talk.line.send("guard waves off")          # without it they end after 20 seconds
            why = ("nothing could be read at the new speed" if not lines else
                   "" if beats else "no heartbeat of your program came through")
            if not self.other_speed(talk, "guard slow", USUAL):
                why = why or "the addition did not go back when it was told to"
                set_speed(talk.line, USUAL)
        if why:
            talk.hear(12)                              # by then it has gone back by itself
        self.watch.another_speed(False)
        self.settle(talk)
        self.folder.log(f"the raw waves on it: {raw_waves(self.watch.raw)}")
        self.folder.log(f"the line four times as fast for {FAST_FOR} seconds: "
                        + (f"no, {why}. Sentinel then stays at the usual speed" if why else
                           f"works, {lines} lines, {beats} of them heartbeats of the old program"))

    def at_the_new_speed(self, talk: b.Talk) -> Tuple[int, int]:
        """(lines that could be read, heartbeats among them). The board speaks first: what the kit
        said before that could arrive at the wrong speed. In the second half the busiest line gets a
        beam: more raw waves than the others."""
        heard = [s for s in talk.hear(1, lambda s: s.frame is not None) if s.frame is not None]
        lines, beats, end = 0, 0, b.now() + FAST_FOR
        while heard and b.now() < end:
            if self.watch.raw and end - b.now() < FAST_FOR / 2:
                talk.line.send(f"guard beam {busiest(self.watch.raw)}")
            talk.line.send("guard fast")               # each one is answered; without it the board
            heard = [s for s in talk.hear(1) if s.frame is not None]           # soon goes back
            lines += len(heard)
            beats += sum(s.kind == "heartbeat" for s in heard)
        return lines, beats

    def other_speed(self, talk: b.Talk, command: str, baud: int) -> bool:
        """The board says guard_line at the old speed, changes, and keeps silent for 25 ms: so look
        often, and follow at once."""
        talk.line.send(command)
        end = b.now() + 1
        while b.now() < end:
            if any(s.kind == "guard_line" and number(s.frame, "baud") == baud
                   for s in talk.hear(0)):
                set_speed(talk.line, baud)
                return True
            b.rest(0.004)
        return False

    def fit(self, status: dict) -> None:
        """What the addition says about itself."""
        if (number(status, "late") or 0) >= 5:
            raise Red(TOO_BUSY)
        if (number(status, "stack") or 9999) <= 700:
            raise Red("the addition has too little memory for its own work")


def set_speed(line: b.Line, baud: int) -> None:
    """On the open line. What has come is kept, and the wires that restart the board stay."""
    a = termios.tcgetattr(line.fd)
    a[4] = a[5] = getattr(termios, f"B{baud}")
    termios.tcsetattr(line.fd, termios.TCSANOW, a)


def raw_rows(raw: Sequence[dict]) -> List[Tuple[float, list]]:
    """(seconds since the board's start, row) of every raw wave, see core/radio/protocol.py."""
    return [((number(f, "up") or 0) / 1000, row) for f in raw for row in f.get("w") or ()
            if isinstance(row, list) and len(row) == 8]


def busiest(raw: Sequence[dict]) -> int:
    """The line of which most has come. A number below 0 is no line: a receipt without a name."""
    many = Counter(row[1] for _, row in raw_rows(raw) if isinstance(row[1], int) and row[1] >= 0)
    return many.most_common(1)[0][0] if many else 0


def raw_waves(raw: Sequence[dict]) -> str:
    """How many came, how many of the line with the beam, and whether the chip says its gains."""
    rows = raw_rows(raw)
    if not rows:
        return "none"
    start, end, line = rows[0][0], rows[-1][0], busiest(raw)
    half = (start + end) / 2
    first, second = ([row for at, row in rows if (at >= half) is later] for later in (False, True))
    each = [f"{len(part)} ({sum(row[1] == line for row in part)} of the busiest line)"
            for part in (first, second)]
    gains = [sorted({row[k] for _, row in rows if isinstance(row[k], int)}) for k in (4, 5)]
    said = " and ".join(f"{g[0]} to {g[-1]}" for g in gains if g) or "not said by the chip"
    return (f"{each[0]} in the first {half - start:.1f} seconds, {each[1]} in the next, with a beam "
            f"on that line; {sum(row[2] == 'n' for _, row in rows)} receipts without a name; "
            f"gains {said}")


def share_heard(rounds: Sequence[dict]) -> Dict[str, Tuple[int, int, int]]:
    """{access point: (beacons heard, beacons sent, strength)} over the whole rounds of a turn.
    The first round began before the turn did, so only the ones after it count."""
    from core.radio import protocol
    from core.radio.beacons import Meter
    meter, out = Meter(), {}
    for frame in rounds:
        said = protocol.parse(frame)
        if isinstance(said, protocol.Beacons):
            for bssid, t in meter.feed(said).items():
                heard, sent, _ = out.get(bssid, (0, 0, 0))
                out[bssid] = heard + t.heard, sent + t.sent, t.rssi if t.rssi is not None else -99
    return out


def share_lost(turns: Sequence[Dict[str, Tuple[int, int, int]]], narrow: int) -> Optional[float]:
    """How much smaller the share of beacons is in the wide turn after this narrow one, of the three
    strongest access points that were there all the time. None: there was none."""
    always = set(turns[0]).intersection(*turns[1:])
    best = sorted(always, key=lambda bssid: turns[0][bssid][2], reverse=True)[:3]
    shares = []
    for turn in (turns[narrow], turns[narrow + 1]):
        sent = sum(turn[x][1] for x in best)
        if not sent:
            return None
        shares.append(sum(turn[x][0] for x in best) / sent)
    return shares[0] - shares[1]


# --------------------------------------------------------------------------- #
# the window
# --------------------------------------------------------------------------- #
def private_folder() -> b.Folder:
    path = Path.home() / "sentinel-board"
    if path.is_symlink() or any((p / ".git").exists() for p in (path, *path.parents)):
        raise b.Stop("The folder ~/sentinel-board must be private: not a link, and not inside a "
                     "git folder.")
    path.mkdir(mode=0o700, exist_ok=True)
    path.chmod(0o700)
    return b.Folder(path)


def begin(folder: b.Folder, lock: int) -> None:
    """Start the work in a process of its own: a page that closes must not end it. The lock goes
    along with it, so there is never a moment in which a second one could begin."""
    for name in ("stop", "answer.json"):
        (folder / name).unlink(missing_ok=True)
    work = Work(folder, run_id=time.strftime("%Y%m%d%H%M%S"))
    work.save()
    sys.stdout.flush()
    child = os.fork()
    if child:
        os.waitpid(child, 0)
        os.close(lock)
        return
    code = 1
    try:
        os.setsid()
        if os.fork():
            os._exit(0)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

        def end(*_) -> None:
            work.ended_from_outside = True
        signal.signal(signal.SIGTERM, end)
        nothing = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(nothing, fd)
        work.progress["pid"] = os.getpid()
        code = 0 if work.run() else 1
    finally:
        os._exit(code)


def show(folder: b.Folder) -> int:
    """Print what the work says, and carry the answer of the person back to it."""
    shown, answered, minute = 0, "", time.monotonic()
    while True:
        ended = folder.lock()              # taken by us: nobody works any more
        if ended is not None:
            os.close(ended)
        progress = folder.read("progress.json")
        for text in progress.get("said", [])[shown:]:
            print(text, flush=True)
            shown, minute = shown + 1, time.monotonic()
        question = progress.get("question")
        if question and question["id"] != answered and ended is None:
            b.forget_typing()
            print("\n" + question["text"], flush=True)
            yes = b.says_yes(lambda: input("> "))
            answered, minute = question["id"], time.monotonic()
            folder.write("answer.json", {"id": answered, "yes": yes})
        if progress.get("end"):
            return 0 if progress["end"]["good"] else 1
        if ended is not None:
            print("The work has stopped in the middle. Start the same command again: it looks what "
                  "is to be done.", flush=True)
            return 1
        if time.monotonic() - minute > 60:
            minute = time.monotonic()
            print("  ... still at work", flush=True)
        time.sleep(0.4)


def main(args: Sequence[str]) -> int:
    if args:
        print(f"Start it without anything behind it:\n    {COMMAND}")
        return 2
    if not b.at_a_terminal():
        print("Please start this by hand, at a terminal. Nothing was changed.")
        return 2
    if os.geteuid() == 0:
        print("Please start this as the ordinary user, without sudo.")
        return 2
    venv = ROOT / "venv"
    if (venv / "bin/python").exists() and Path(sys.prefix).resolve() != venv.resolve():
        os.execv(venv / "bin/python", [str(venv / "bin/python"), str(HERE / "guard-kit.py")])
    try:
        folder = private_folder()
        lock = folder.lock()
        if lock is not None:
            begin(folder, lock)
        elif folder.read("progress.json").get("end"):
            print("The way back (~/sentinel-board/back) is at work. Start this again in some "
                  "minutes.")
            return 1
        else:
            print("It is already at work. So far:")
        return show(folder)
    except b.Stop as e:
        print(e)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nThis window only shows the work, and the work goes on. To see it again, start the "
              f"same command:\n    {COMMAND}\nTo stop it and go back: {b.BACK}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
