# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The kit that brings the radio addition onto the board, and the way back.

No board, no real esptool, no real PlatformIO: a small invented board behind a pseudo-terminal,
with a memory that is a file. It starts programs the way the chip's own loader does (two places, a
switch, a trial that ends with the next restart), and it can do everything that may go wrong. Its
clock is turned by whoever waits, so eight minutes pass in a second. The invented programs say
nothing about the owner's firmware.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
import tty
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import esp_link, readiness, state  # noqa: F401  (from this tree, not from a laboratory)
from core.radio import beacons, protocol  # noqa: F401
from tests.radio.simboard import FAST, USUAL, misread

TREE = Path(__file__).resolve().parents[2]
KIT = TREE / "deploy" / "esp-guard"
SECRET = "marker-that-nobody-may-see"      # in the invented project and on the invented chip
ADDRESS = "02:00:00:00:00:01"

LOADER_AT, TABLE_AT, SWITCH_AT, OLD_AT, NEW_AT = 0, 0x8000, 0xE000, 0x10000, 0x50000
ROOM, SIZE = 0x40000, 1 << 20


# --------------------------------------------------------------------------- #
# what lies on the invented chip
# --------------------------------------------------------------------------- #
def image(text: str, size: int = 3000, date: str = "Dec 01 2026", clock: str = "10:11:12") -> bytes:
    """A program as the chip wants it: head, one piece, checksum."""
    inside = (f"{text} {SECRET} built {date} {clock} ".encode()).ljust(size, b"\x5a")
    head = struct.pack("<BBBBI4BHBHHI", 0xE9, 1, 2, 0x3F, 0x40370000, 0, 0, 0, 0, 9, 0, 0, 0, 0)
    head = head[:23].ljust(23, b"\0") + b"\x01"
    body = head + struct.pack("<II", 0x3C000020, len(inside)) + inside
    body = body.ljust((len(body) // 16 + 1) * 16, b"\0")
    return body + hashlib.sha256(body).digest()


def table(*rows) -> bytes:
    out = b"".join(struct.pack("<2sBBII16sI", b"\xaa\x50", *row[:4], b"", *row[4:] or (0,))
                   for row in rows)
    out += b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(out).digest()
    return out.ljust(0xC00, b"\xff")


TWO_PLACES = ((1, 2, 0x9000, 0x5000), (1, 0, SWITCH_AT, 0x2000), (0, 0x10, OLD_AT, ROOM),
              (0, 0x11, NEW_AT, ROOM))
OLD, NEW, LOADER = image("OLD-PROGRAM"), image("NEW-PROGRAM", 3400), image("LOADER", 900)


def row(count: int, state: int = 0xFFFFFFFF) -> bytes:
    return struct.pack("<I20sII", count, b"\xff" * 20, state,
                       zlib.crc32(struct.pack("<I", count), 0xFFFFFFFF)).ljust(0x1000, b"\xff")


def memory(old: bytes = OLD, second: bytes = b"", rows=TWO_PLACES,
           switch: bytes = row(1) + b"\xff" * 0x1000) -> bytes:
    chip = bytearray(b"\xff" * SIZE)
    for at, data in ((LOADER_AT, LOADER), (TABLE_AT, table(*rows)), (0x9000, SECRET.encode()),
                     (SWITCH_AT, switch), (OLD_AT, old), (NEW_AT, second)):
        chip[at:at + len(data)] = data
    return bytes(chip)


# --------------------------------------------------------------------------- #
# invented tools: small programs of their own, as the real ones are
# --------------------------------------------------------------------------- #
ESPTOOL = r'''#!/usr/bin/python3 -IS
import fcntl, json, os, sys, time
world = os.environ["KIT_WORLD"]
rules = json.load(open(world + "/rules.json"))
a, o = sys.argv[1:], {}
while a and a[0].startswith("--"): o[a[0]] = a[1]; a = a[2:]
name, a = a[0], a[1:]
if name == "version": print("esptool v5.4.0"); sys.exit(rules.get("esptool_broken", 0))
if name == "image-info": sys.exit(0 if open(a[0], "rb").read(1) == b"\xe9" else 2)
with open(world + "/esptool.log", "a") as f: f.write(json.dumps([o["--baud"], name, a]) + "\n")
def fail(text): print("A fatal error occurred: " + text); sys.exit(2)
def blocks(data): return data.ljust((len(data) + 4095) // 4096 * 4096, b"\xff")
port = os.path.realpath(o["--port"])
if not os.path.exists(port): fail("Could not open it, the port is busy or doesn't exist.")
line = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
try: fcntl.flock(line, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError: fail("Could not open it, the port is busy or doesn't exist.")
if o["--chip"] != "esp32s3" or o["--before"] != "default-reset": fail("wrong call")
if rules.get("chip"): fail("This chip is %s, not ESP32-S3. Wrong chip argument?" % rules["chip"])
def state(mode):
    with open(world + "/state.new", "w") as f: json.dump({"mode": mode, "n": time.time_ns()}, f)
    os.replace(world + "/state.new", world + "/state.json")
state("loader")
bad = rules.get("esptool", {}).get(name)
if bad == "never" or isinstance(bad, list) and int(o["--baud"]) in bad:
    fail("No serial data received.")
flash = open(world + "/flash.bin", "r+b"); chip = bytearray(flash.read())
print("MAC:                " + rules.get("address", "02:00:00:00:00:01").lower())
pairs = lambda a: [(int(a[i], 0), open(a[i + 1], "rb").read()) for i in range(0, len(a), 2)]
while a and a[0].startswith("--"): a = a[1:] if a[0] == "--no-progress" else a[2:]
if name == "flash-id": print("Detected flash size: %dMB" % (len(chip) >> 20))
elif name == "get-security-info":
    print("Secure Boot: " + rules.get("secure", "Disabled")); print("Flash Encryption: Disabled")
elif name == "read-flash":
    data = bytes(chip[int(a[0], 0):int(a[0], 0) + int(a[1], 0)])
    if bad == "wrong": data = data[:77] + bytes([data[77] ^ 1]) + data[78:]
    open(a[2], "wb").write(data)
elif name == "verify-flash":
    if any(bytes(chip[at:at + len(d)]) != d for at, d in pairs(a)): fail("Verification failed.")
elif name == "write-flash":
    for at, data in pairs(a):
        if bad == "half": data = data[:len(data) // 2]
        if bad == "power cut" and at < 0x10000:        # it goes when one block of 4 KB is written
            done = 4096 if len(data) > 4096 else 0
            data = data[:done] + b"\xff" * (len(data) - done)
        chip[at:at + len(blocks(data))] = blocks(data)
        flash.seek(0); flash.write(chip); flash.flush()
    if bad in ("half", "power cut"): fail("Lost connection")
    if bad == "lies": chip[at] ^= 1; flash.seek(0); flash.write(chip)
else: fail("unknown command")
state("loader" if o["--after"] == "no-reset" else "boot")
'''

PIO = r'''#!/usr/bin/python3 -I
import json, os, sys
world = os.environ["KIT_WORLD"]
rules = json.load(open(world + "/rules.json"))
a, joined = sys.argv[1:], "PLATFORMIO_EXTRA_SCRIPTS" in os.environ
seen = {"args": a, "joined": os.environ.get("PLATFORMIO_EXTRA_SCRIPTS", ""),
        "dev": sorted(os.listdir("/dev")), "net": open("/proc/net/dev").read().count(":"),
        "flags": "PLATFORMIO_BUILD_FLAGS" in os.environ,
        "build": os.path.relpath(os.environ["PLATFORMIO_BUILD_DIR"])}
with open(world + "/pio.log", "a") as f: f.write(json.dumps(seen) + "\n")
print("compiling marker-that-nobody-may-see.cpp")
if rules.get("pio") == ("fails joined" if joined else "fails"): sys.exit(1)
env = a[a.index("-e") + 1] if "-e" in a else "main"
out = ".pio/build/" + env; os.makedirs(out, exist_ok=True)
open("counter-of-the-owner", "w").write("changed by his own script")
source = world + ("/new.image" if joined else "/built.image")
def copy(source, to): open(out + "/" + to, "wb").write(open(source, "rb").read())
copy(source, "firmware.bin")
for name in ("bootloader.bin", "partitions.bin"): copy(world + "/" + name, name)
'''

CHECK = r'''#!/usr/bin/env python3
import json, os, sys
rules = json.load(open(os.environ["KIT_WORLD"] + "/rules.json"))
what = sys.argv[1]
assert os.path.exists(sys.argv[2] + "/firmware.bin")
if what == "parts": open(sys.argv[3], "w").write("{}")
else:
    assert sys.argv[3] == "--before" and open(sys.argv[4]).read() == "{}"
    assert sys.argv[5] == "--private"
    open(sys.argv[6], "w").write("marker-that-nobody-may-see")
    print("  ok    a joint holds\n  Note: single lines may get mixed.")
if rules.get("check", {}).get(what): print("  OPEN  one joint does not hold.\nDo not write it.")
sys.exit(rules.get("check", {}).get(what, 0))
'''

VCGENCMD = '#!/bin/sh\ncat "$KIT_WORLD/throttled"\n'


# --------------------------------------------------------------------------- #
# the invented board
# --------------------------------------------------------------------------- #
class Program:
    """A program that runs on the board: the old one, or the same with the addition."""

    def __init__(self, board: "Board", new: bool, began: float, trial: bool) -> None:
        self.board, self.new, self.began, self.trial = board, new, began, trial
        self.rules = {**board.rules.get("both", {}), **board.rules.get("new" if new else "old", {})}
        self.on = self.narrow = False
        self.beats, self.seen, self.guards, self.rounds = 0, 0, 0, 0
        self.on_at = self.wide_at = began
        self.live_from, self.lives = -1e9, 0
        self.waves, self.told = 1e9, 0         # since when the waves of everybody are asked for
        self.raws, self.beam = 0, -1           # lines with raw waves; the line that gets more
        self.next_speed = (1e9, USUAL)         # the line gets this speed then
        self.fast_until = 1e9
        self.alive, self.turns = True, -1      # the kit's turns: it switches on once before them

    def say(self, frame) -> None:
        self.board.say(frame if isinstance(frame, str) else json.dumps(frame))

    def up(self) -> float:
        return self.board.t - self.began

    def turn(self) -> None:
        up, r = self.up(), self.rules
        if not self.alive:
            return
        if up > r.get("hangs_at", 1e9):
            return
        if up > r.get("crashes_at", 1e9):
            self.say("Guru Meditation Error: Core  0 panic'ed (LoadProhibited).")
            self.board.boot()
            return
        if up > r.get("restarts_at", 1e9):
            self.board.boot()
            return
        if "mumbles_at" in r and up > r["mumbles_at"]:
            self.say("xx{half a li")
            del r["mumbles_at"]
        if self.board.t >= self.next_speed[0]:
            self.board.speed = self.next_speed[1]
            self.next_speed = (1e9, USUAL)
            self.say({"t": "guard_line", "up": round(up * 1000), "baud": self.board.speed})
            if r.get("restarts_fast") and self.board.speed == FAST:
                self.board.boot()
                return
        if self.board.speed == FAST and self.board.t >= self.fast_until:
            self.change(USUAL)
        first = r.get("first_beat", 5.0)
        while up >= first + 5 * self.beats and not r.get("no_heartbeat"):
            self.beats += 1
            at = round(1000 * (first + 5 * (self.beats - 1))) + self.beats % 2
            late = r.get("late_ms", 0) if at > 1000 * r.get("late_at", 1e9) else 0
            r = self.rules = {**r, "late_ms": 0} if late else r
            if self.board.t - self.live_from < 20:
                late = r.get("late_quick", 0)
            self.say({"t": "heartbeat", "mode": "sniffer", "channel": 6, "uptime_ms": at + late,
                      "frames_seen": 0 if r.get("nothing_heard") else 70 * int(up),
                      "dropped": 1 if up > r.get("drops_at", 1e9) else 0,
                      "wifi_connected": False, "detections_total": self.beats // 4})
            if self.beats % 4 == 0:
                self.say({"t": "detection", "type": "beacon_flood", "ssid": SECRET})
        if self.new and not r.get("no_addition"):
            self._addition(up)

    def _addition(self, up: float) -> None:
        while self.on and self.lives < min(self.board.t - self.live_from, 20) * 10 \
                and not self.rules.get("no_live"):
            self.lives += 1
            self.say({"t": "guard_live", "up": round(up * 1000), "ms": 100, "m": 3, "d": 12, "c": 5,
                      "b": 8123})
        while self.on and self.told < (self.board.t - self.waves) * 4:
            self.told += 1
            if self.told % 40 == 1:
                self.say({"t": "guard_who", "how": [10 * self.told, 0, 9, 8, 7, 1, 9, 8],
                          "l": [[0, SECRET, 0, 1]]})
            self.say({"t": "guard_lines", "up": round(up * 1000),
                      "l": [[0, 9, 6, -55], [24 + self.told % 2, 41, 2, -78]]})
            if self.rules.get("crashes_with_waves"):
                self.say("Guru Meditation Error: Core  0 panic'ed (LoadProhibited).")
                self.board.boot()
                return
        while self.on and self.board.speed == FAST and self.waves < 1e9 \
                and self.raws < (self.board.t - self.waves) * 10:
            self.raws += 1
            wave = "A" * 139 + "="
            self.say({"t": "guard_raw", "up": round(up * 1000),
                      "w": [[12, 24, "d", -61, 40, -3, 11, wave],
                            [9, 24 if self.beam == 24 else self.raws % 5, "t", -55, 44, 2, 23,
                             wave]]})
        if up >= 0.4 + 30 * self.guards and not (self.rules.get("no_answer") and self.guards):
            self.guards += 1
            self.status()
        if self.on and self.board.t >= self.on_at + 10 * (self.rounds + 1):
            self.rounds += 1
            heard = 97 - (self.rules.get("loses", 0) if not self.narrow else 0)
            rows = [{"b": f"02:00:00:00:00:A{i}", "ssid": SECRET, "rssi": -50 - 9 * i, "n": heard,
                     "want": 98, "iv": 100, "seq": 1, "tsf": "1"} for i in range(4)]
            for part in (0, 1):
                self.say({"t": "guard_beacons", "up": round(up * 1000), "ch": 6, "part": part,
                          "of": 2, "aps": rows[2 * part:2 * part + 2], "more": 2})

    def status(self) -> None:
        r = self.rules
        self.seen += 0 if r.get("deaf") else 50
        bad = self.on and self.turns not in r.get("quick_at", [])
        times = {"cb": 9, "avg": 32, "slow": 0, "looked": 300}
        times.update(r.get("times", {}) if bad else {})
        frame = {"t": "guard_status", "v": 1, "on": self.on, "ch": 6, "up": round(self.up() * 1000),
                 "seen": self.seen if self.on else 0, "lost": 0, "track": "", "motion": False,
                 "wide": self.on and not self.narrow and not r.get("never_wide"),
                 "waves": self.waves < 1e9, "late": r.get("late", 0),
                 "stack": r.get("stack", 1200), "temp": 53}
        if r.get("no_waves"):
            frame.pop("waves")
        if self.on:
            frame.update({k: v for k, v in times.items() if v is not None})
        if self.trial and not r.get("hides_trial"):
            frame["trial"] = True
        if r.get("why") and not self.on:
            frame["why"] = r["why"]
        self.say(frame)

    def change(self, speed: int) -> None:
        if speed == self.board.speed or self.next_speed[0] < 1e9:
            return
        self.say({"t": "guard_line", "up": round(self.up() * 1000), "baud": speed})
        self.next_speed, self.fast_until = (self.board.t + .02, speed), self.board.t + 1.5

    def hear(self, text: str) -> None:
        r, word = self.rules, text.split()[0] if text.split() else ""
        if not self.alive or self.up() > r.get("hangs_at", 1e9) or r.get("mute"):
            return
        state = {"state": r.get("state", "standby"), "free_heap": r.get("heap", 170000)}
        hits = [{"ch": 7, "freq": 2407, "hits": 1}] if self.beats % 2 else []
        both = [{"id": 0, "ok": True}, {"id": 1, "ok": True}]
        answers = {
            "help": {"t": "help", "commands": ["help", "status", *r.get("more_words", [])]},
            "status": {"t": "status_result", **state},
            "diag": {"t": "diag_result", **state, "modules": both},
            "scan": {"t": "scan_result", "passes": 1, "modules": [{"id": 0, "hits": hits}]}}
        if word in r.get("forgets", []):
            answers[word].popitem()
        if word in r.get("silent_about", []):
            return
        if word == "guard" and r.get("own_guard"):
            self.say({"t": "ack", "cmd": "guard", "arg": ""})
            return
        self.say(answers.get(word) or {"t": "cmd_error", "cmd": word, "msg": "unknown " + SECRET})
        if word == "guard" and self.new and not r.get("no_addition") and not r.get("no_answer"):
            self.obey(text.split()[1:])

    def obey(self, words) -> None:
        what, r = words[0] if words else "", self.rules
        self.turns += what in ("on", "narrow")
        if r.get("chatty"):                # its regular status comes at the same moment
            self.status()
        if what in ("on", "narrow"):
            if not self.on:
                self.on_at, self.rounds = self.board.t, 0
            self.on, self.narrow = not r.get("why"), what == "narrow"
        elif what == "off":
            self.on = bool(r.get("stays_on"))
        elif what == "quick" and self.on:
            self.live_from, self.lives = self.board.t, 0
        elif what == "waves" and self.on and not r.get("no_waves"):
            self.waves, self.told = self.board.t if words[1:] == ["on"] else 1e9, 0
            self.raws = 0
        elif what == "beam":
            self.beam = int(words[1])
        elif what in ("fast", "slow") and not r.get("one_speed"):
            if what == "fast" and self.board.speed == FAST:
                self.fast_until = self.board.t + 10
            self.change(FAST if what == "fast" else USUAL)
            return
        elif what == "keep" and not r.get("keeps_not"):
            self.trial = False
            self.board.confirm()
        self.status()


class Board:
    """The chip, its loader and its line. All it is lies in two files, so that it lives on when
    the kit is killed: flash.bin and state.json."""

    def __init__(self, world: Path) -> None:
        self.world = world
        self.rules = json.loads((world / "rules.json").read_text())
        self.master, self.slave = pty.openpty()
        tty.setraw(self.slave)
        os.set_blocking(self.master, False)
        link = world / "port.new"
        link.unlink(missing_ok=True)
        link.symlink_to(os.ttyname(self.slave))
        link.rename(world / "port")
        self.t, self.typed, self.in_reset, self.listener = 5000.0, b"", False, False
        self.speed = USUAL                 # of its side of the line
        self.out = b""
        self.opened = 0
        self.known, self.program = 0, None
        self.state = str(world / "state.json")
        self.look()

    # --- the seams of the kit ---------------------------------------------------------
    def now(self) -> float:
        return self.t

    def rest(self, seconds: float) -> None:
        self.t += seconds
        self.look()
        try:
            self.typed += misread(os.read(self.master, 4096), self.other_side(), self.speed)
        except (BlockingIOError, OSError):
            pass
        *lines, self.typed = self.typed.split(b"\n")
        for line in lines:
            if self.program:
                self.program.hear(line.decode("utf-8", "replace"))
        waiting = len(self.out)
        if self.program:
            self.program.turn()
        # Lines come in pieces, as on a real line: the last bytes of the newest one come later.
        self.send(len(self.out) - 7 if len(self.out) > waiting else len(self.out))

    def send(self, count: int) -> None:
        if self.listener and count > 0:
            with contextlib.suppress(BlockingIOError):
                self.out = self.out[os.write(self.master, self.out[:count]):]

    def wires(self, line, reset: bool) -> None:
        if not getattr(line, "known", False):
            line.known = self.listener = True
            self.out = b""
            self.opened += 1
            if self.opened in self.rules.get("opening_restarts", []):
                self.boot()
        if self.in_reset and not reset:
            self.boot()
        elif reset:
            self.program = None
        self.in_reset = reset

    # --- the chip ------------------------------------------------------------------------
    def look(self) -> None:
        """Has esptool been here?"""
        stamp = os.stat(self.state).st_mtime_ns
        if stamp == self.known:
            return
        self.known = stamp
        mode = json.loads(Path(self.state).read_text())["mode"]
        self.program = None
        if mode == "boot":
            self.boot()
        elif mode in ("old", "new", "trial"):      # it has been running for a while
            self.program = Program(self, mode != "old", self.t - 1000.2, mode == "trial")
            self.program.beats = self.program.guards = 200

    def put(self, mode: str) -> None:
        Path(self.state).write_text(json.dumps({"mode": mode}))
        self.known = os.stat(self.state).st_mtime_ns

    def boot(self) -> None:
        """What the chip's loader does at every start."""
        self.speed = USUAL
        flash = bytearray((self.world / "flash.bin").read_bytes())
        rows = []
        for i in (0, 1):
            at = SWITCH_AT + 0x1000 * i
            count, _, state, check = struct.unpack_from("<I20sII", flash, at)
            if count == 0xFFFFFFFF or check != zlib.crc32(struct.pack("<I", count), 0xFFFFFFFF):
                continue
            if state == 1:                         # it was on trial and nobody has kept it
                state = 4
                struct.pack_into("<I", flash, at + 24, 4)
            if state not in (3, 4):
                rows.append((count, state, at))
        count, state, at = max(rows, default=(1, 0xFFFFFFFF, SWITCH_AT))
        if state == 0 and not self.rules.get("loader_forgets_trials"):
            struct.pack_into("<I", flash, at + 24, 1)
        place = (OLD_AT, NEW_AT)[(count - 1) % 2]
        whole = b"PROGRAM" in flash[place:place + 80]
        if not whole:
            place = OLD_AT if place == NEW_AT else NEW_AT
        (self.world / "flash.bin").write_bytes(flash)
        self.say("ESP-ROM:esp32s3-20210327")
        self.say("rst:0x1 (POWERON),boot:0x8 (SPI_FAST_FLASH_BOOT)")
        new, trial = b"NEW-PROGRAM" in flash[place:place + 80], state == 0
        self.program = Program(self, new, self.t, trial)
        self.put(("trial" if trial else "new") if new else "old")

    def confirm(self) -> None:
        flash = bytearray((self.world / "flash.bin").read_bytes())
        for i in (0, 1):
            if struct.unpack_from("<I", flash, SWITCH_AT + 0x1000 * i + 24)[0] == 1:
                struct.pack_into("<I", flash, SWITCH_AT + 0x1000 * i + 24, 2)
        (self.world / "flash.bin").write_bytes(flash)
        self.put("new")

    def say(self, text: str) -> None:
        if self.listener:
            line = text.encode() + b"\r\n"
            if self.speed == FAST and self.rules.get("new", {}).get("bad_cable"):
                line = bytes(b ^ 0x91 for b in line)
            self.out += misread(line, self.speed, self.other_side())

    def other_side(self) -> int:
        """The speed that the kit has given to its side."""
        return {termios.B115200: USUAL, termios.B460800: FAST}.get(
            termios.tcgetattr(self.slave)[5], USUAL)

    def close(self) -> None:
        os.close(self.master)
        os.close(self.slave)


# --------------------------------------------------------------------------- #
# the laboratory
# --------------------------------------------------------------------------- #
def load_back(private: Path) -> SimpleNamespace:
    """The way back alone, from the private folder: that is all the owner may have left."""
    loader = importlib.machinery.SourceFileLoader("way_back", str(private / "back"))
    back = importlib.util.module_from_spec(importlib.util.spec_from_loader("way_back", loader))
    loader.exec_module(back)
    return SimpleNamespace(back=back)


def load(home: Path) -> SimpleNamespace:
    """The kit and the way back as fresh modules."""
    sys.modules.pop("back", None)
    path = home / "sentinel/deploy/esp-guard/guard-kit.py"
    spec = importlib.util.spec_from_file_location("guard_kit", path)
    kit = importlib.util.module_from_spec(spec)
    sys.modules["guard_kit"] = kit
    old = list(sys.path)
    try:
        spec.loader.exec_module(kit)
    finally:
        sys.path[:] = old
    return SimpleNamespace(kit=kit, back=kit.b)


def attach(mods, board: Board, patch=setattr) -> None:
    """Put the invented board where the kit meets the real one: the clock, and the two wires."""
    patch(mods.back, "PAUSE", 0.2)
    patch(mods.back, "now", board.now)
    patch(mods.back, "rest", board.rest)
    patch(mods.back.Line, "wires", lambda line, reset: board.wires(line, reset))
    really = mods.back.Line.close

    def close(line) -> None:
        board.listener = False
        really(line)
    patch(mods.back.Line, "close", close)


_ESPTOOL = compile(ESPTOOL, "esptool", "exec")


def without_a_process(run):
    """The invented esptool inside this process: the same source, but it need not be started."""
    def quick(args, seconds, *rest, **more):
        if os.path.basename(str(args[0])) != "esptool":
            return run(args, seconds, *rest, **more)
        said, argv, code = io.StringIO(), sys.argv, 0
        sys.argv = [str(a) for a in args]
        names: dict = {"__name__": "esptool"}
        try:
            with contextlib.redirect_stdout(said):
                exec(_ESPTOOL, names)  # noqa: S102  (our own text from above)
        except SystemExit as e:
            code = e.code or 0
        finally:
            sys.argv = argv
            for name in ("line", "flash"):
                if name in names:
                    os.close(names[name]) if name == "line" else names[name].close()
        return code, said.getvalue()
    return quick


def without_the_build(mods, world: Path, patch=setattr) -> None:
    """For tests that are not about the build: it costs the most time."""
    patch(mods.kit, "try_the_layer", lambda folder: True)
    patch(mods.kit.Work, "build", lambda work: None)
    patch(mods.kit.Work, "prove", lambda work: work.take_over(world / "new.image"))


class Killed(BaseException):
    """The process is gone at this very moment."""


class Lab:
    def __init__(self, home: Path, monkeypatch) -> None:
        self.home, self.patch = home, monkeypatch
        self.quick = False                 # without the build, and without a process for esptool
        self.world, self.root = home / "world", home / "sentinel"
        self.private = home / "sentinel-board"
        self.guard = self.root / "deploy/esp-guard"
        self.project = self.root / "his-board"
        for folder in (self.world, self.guard / "join", self.guard / "src", self.project / "src",
                       self.root / "data/state", home / "bin", home / ".local/bin",
                       home / ".platformio/packages/tool-esptool"):
            folder.mkdir(parents=True)
        for name in ("guard-kit.py", "back.py"):
            shutil.copy(KIT / name, self.guard / name)
        for name in ("join.py", "names.txt", "known.json"):
            (self.guard / "join" / name).write_text("# invented\n")
        (self.guard / "src/guard.cpp").write_text("// invented\n")
        (self.root / "core").symlink_to(TREE / "core")
        (self.root / "venv").symlink_to(sys.prefix)
        (self.root / "deploy/sentinel.env").write_text(
            f"SENTINEL_ESP_SERIAL_PORT={self.world}/port\n")
        (self.project / "platformio.ini").write_text(f"[env:main]\n; {SECRET}\n")
        (self.project / "src/main.cpp").write_text(f"// {SECRET}\n")
        for path, text in ((home / ".platformio/packages/tool-esptool/esptool", ESPTOOL),
                           (home / ".local/bin/pio", PIO), (home / "bin/vcgencmd", VCGENCMD),
                           (self.guard / "join/check.py", CHECK)):
            path.write_text(text)
            path.chmod(0o755)
        self.flash(memory())
        (self.world / "throttled").write_text("throttled=0x50000\n")
        (self.world / "state.json").write_text('{"mode": "old"}')
        for name, data in (("built.image", image("OLD-PROGRAM", clock="23:59:01")),
                           ("new.image", NEW), ("bootloader.bin", LOADER),
                           ("partitions.bin", table(*TWO_PLACES))):
            (self.world / name).write_bytes(data)
        self.rules()
        (self.root / ".gitignore").write_text("__pycache__/\n")     # as in the real project
        self.commit()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("KIT_WORLD", str(self.world))
        monkeypatch.setenv("PATH", f"{home}/bin:{os.environ['PATH']}")
        monkeypatch.delenv("SENTINEL_ESP_SERIAL_PORT", raising=False)
        self.before = self.real_files()
        self.asked, self.boards, self.answer = [], [], True

    # --- the world ----------------------------------------------------------------------
    def rules(self, **rules) -> None:
        (self.world / "rules.json").write_text(json.dumps(rules))

    def flash(self, data: bytes) -> None:
        (self.world / "flash.bin").write_bytes(data)

    def chip(self) -> bytes:
        return (self.world / "flash.bin").read_bytes()

    def mode(self) -> str:
        return json.loads((self.world / "state.json").read_text())["mode"]

    def calls(self, name: str) -> list:
        path = self.world / name
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def writes(self) -> list:
        """Every range that was written to the chip: (place, file)."""
        return [(int(a[i], 0), Path(a[i + 1])) for _, name, a in self.calls("esptool.log")
                if name == "write-flash" for i in range(a.index("--flash-size") + 2, len(a), 2)]

    def commit(self) -> None:
        git = ["git", "-C", str(self.root), "-c", "user.name=lab", "-c", "user.email=lab@lab"]
        for args in (["init", "-q"], ["add", "deploy/esp-guard"], ["commit", "-qm", "kit"]):
            subprocess.run([*git, *args], check=True, capture_output=True)

    def real_files(self) -> dict:
        return {str(p): p.read_bytes() for p in self.project.rglob("*") if p.is_file()}

    # --- the programs --------------------------------------------------------------------
    def modules(self, back_alone: bool = False) -> SimpleNamespace:
        mods = load_back(self.private) if back_alone else load(self.home)
        board = Board(self.world)
        self.boards.append(board)
        attach(mods, board, self.patch.setattr)
        if self.quick:
            self.patch.setattr(mods.back, "run", without_a_process(mods.back.run))
            if not back_alone:
                without_the_build(mods, self.world, self.patch.setattr)
        return mods

    def work(self, mods=None):
        """The work, ready to run, with a yes to its question."""
        mods = mods or self.modules()
        work = mods.kit.Work(mods.kit.private_folder(), "run")
        work.ask_owner = lambda text: self.asked.append(text) or self.answer
        return work

    def run(self, die_at: str = "", **rules) -> list:
        """The whole kit, without its window. Returns what the owner reads. ``die_at``: the process
        is gone as soon as this stage stands on the card."""
        if rules:
            self.rules(**rules)
        work = self.work()
        if die_at:
            note = work.note

            def dying(stage: str, **more) -> None:
                note(stage, **more)
                if stage == die_at:
                    raise Killed
            work.note = dying
            with pytest.raises(Killed):
                work.run()
            for board in self.boards:
                board.program = None
        else:
            self.good = work.run()
        said = work.progress["said"]
        if any("did not expect" in s for s in said):       # every stop must have a reason
            raise AssertionError((self.private / "log.txt").read_text()[-3000:])
        return said

    def back(self, *args: str, typed=()) -> tuple:
        """~/sentinel-board/back: (exit code, what it said). ``typed``: by a person who sits at
        a terminal."""
        mods, said, answers = self.modules(back_alone=True), Screen(bool(typed)), iter(typed)
        with self.patch.context() as patch, contextlib.redirect_stdout(said):
            patch.setattr(sys, "stdin", said)
            patch.setattr("builtins.input", lambda prompt="": next(answers))
            code = mods.back.main(args)
        return code, said.getvalue().strip()

    def close(self) -> None:
        for board in self.boards:
            board.close()


class Screen(io.StringIO):
    def __init__(self, person: bool) -> None:
        super().__init__()
        self.isatty = lambda: person


@pytest.fixture(scope="session")
def layer_works(tmp_path_factory) -> bool:
    folder = tmp_path_factory.mktemp("layer")
    sys.path.insert(0, str(KIT))
    try:
        spec = importlib.util.spec_from_file_location("guard_kit_probe", KIT / "guard-kit.py")
        kit = importlib.util.module_from_spec(spec)
        sys.modules["guard_kit_probe"] = kit
        spec.loader.exec_module(kit)
        return kit.try_the_layer(kit.b.Folder(folder))
    finally:
        sys.path.remove(str(KIT))
        sys.modules.pop("back", None)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """Everything but the build: that needs lab_with_build."""
    mask = os.umask(0o022)
    lab = Lab(tmp_path, monkeypatch)
    lab.quick = True
    yield lab
    lab.close()
    os.umask(mask)


@pytest.fixture
def lab_with_build(lab, layer_works):
    if not layer_works:
        pytest.skip("this computer does not allow name spaces of one's own")
    lab.quick = False
    return lab


# --------------------------------------------------------------------------- #
# the whole way
# --------------------------------------------------------------------------- #
def test_whole_way_and_back_twice(lab_with_build):
    lab = lab_with_build
    before = lab.chip()
    said = lab.run()
    assert lab.good, said
    assert said[-1].startswith("Done. Your program works as before")
    assert [s.split(":")[0] for s in said if s.startswith("Step")] \
        == [f"Step {n} of 7" for n in range(1, 8)]
    # the new program lies beside the old one, which nobody has touched, nor its settings
    chip = lab.chip()
    assert chip[NEW_AT:NEW_AT + len(NEW)] == NEW
    assert chip[:SWITCH_AT] == before[:SWITCH_AT] and chip[OLD_AT:NEW_AT] == before[OLD_AT:NEW_AT]
    assert {at for at, _ in lab.writes()} == {NEW_AT, SWITCH_AT + 0x1000}
    assert lab.mode() == "new"
    # the copy is the chip of before, and all is private
    copies = list((lab.private / "copies").glob("*/chip.bin"))
    assert len(copies) == 1 and copies[0].read_bytes() == before
    assert (copies[0].parent / "chip.bin.sha256").read_text().split()[0] \
        == hashlib.sha256(before).hexdigest()
    assert lab.private.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o077 == 0 for p in lab.private.rglob("*"))
    # the port is given back, and no scan is kept away any longer
    assert not (lab.root / "data/state/serial_wanted.json").exists()
    for end in ("Your old program runs again", "The board already starts your own program"):
        code, said = lab.back()
        assert code == 0 and said.endswith(f"{end}: heartbeat seen.")
        assert lab.mode() == "old"
        assert lab.chip()[SWITCH_AT:SWITCH_AT + 0x2000] == before[SWITCH_AT:SWITCH_AT + 0x2000]


def test_the_build_touches_nothing_and_sees_no_port(lab_with_build):
    lab = lab_with_build
    lab.run()
    assert lab.good
    assert lab.real_files() == lab.before
    first, second = lab.calls("pio.log")
    for call in (first, second):
        assert call["args"][call["args"].index("-t") + 1] == "buildprog"
        assert "--disable-auto-clean" in call["args"] and "upload" not in call["args"]
        assert call["dev"] == ["fd", "full", "null", "random", "shm", "urandom", "zero"]
        assert call["net"] == 1 and not call["flags"]      # only "lo"
        assert call["build"] == ".pio/build"               # whatever the project says
    assert not first["joined"] and second["joined"].endswith("/esp-guard/join/join.py")
    assert not (lab.private / "layer").exists() and not (lab.private / "layer-try").exists()
    assert "PLATFORMIO_EXTRA_SCRIPTS" not in os.environ


def test_nothing_private_on_the_screen(lab_with_build):
    lab = lab_with_build
    said = lab.run()
    shown = "\n".join(said + lab.asked) + (lab.private / "progress.json").read_text()
    for word in (SECRET, "his-board", "OLD-PROGRAM", ADDRESS, "platformio.ini"):
        assert word not in shown
    assert SECRET in (lab.private / "log.txt").read_text()


def test_the_right_environment_is_found_among_several(lab_with_build):
    lab = lab_with_build
    for name, text in (("first", "OTHER"), ("second", "OLD-PROGRAM"), ("third", "THIRD")):
        folder = lab.project / ".pio/build" / name
        folder.mkdir(parents=True)
        (folder / "firmware.bin").write_bytes(image(text))
    lab.run()
    assert lab.good
    assert all(c["args"][c["args"].index("-e") + 1] == "second" for c in lab.calls("pio.log"))


def test_the_question_names_an_older_program_in_the_second_place(lab):
    lab.run()
    assert "older program" not in lab.asked[0] and "~/sentinel-board/back" in lab.asked[0]
    lab.back()
    lab.run()
    assert lab.good and "An older program in the second place will be replaced" in lab.asked[1]


def test_works_the_other_way_round_too(lab):
    """The owner's program runs from the second place: the first one is the free one."""
    chip = bytearray(memory(old=b"", switch=row(1) + row(2)))
    chip[NEW_AT:NEW_AT + len(OLD)] = OLD
    lab.flash(bytes(chip))
    said = lab.run()
    assert lab.good, said
    assert {at for at, _ in lab.writes()} == {OLD_AT, SWITCH_AT}
    assert lab.mode() == "new"
    assert lab.back()[0] == 0 and lab.mode() == "old"


def test_a_slow_line_is_tried_slower(lab):
    said = lab.run(esptool={"write-flash": [460800, 230400]})
    assert lab.good, said
    assert {c[0] for c in lab.calls("esptool.log") if c[1] == "write-flash"} \
        == {"460800", "230400", "115200"}


# --------------------------------------------------------------------------- #
# stops before anything is written
# --------------------------------------------------------------------------- #
def stops(lab, sentence: str, **rules) -> str:
    """It stops with this sentence; the chip is as it was, and the old program runs."""
    before = lab.chip()
    said = lab.run(**rules)
    assert not lab.good
    assert sentence in said[-1], said
    assert "Nothing was changed" in said[-1] or "still there and running" in said[-1]
    assert lab.chip() == before and not lab.writes()
    assert lab.mode() == "old"
    assert not (lab.root / "data/state/serial_wanted.json").exists()
    assert not (lab.private / "layer").exists()
    return said[-1]


def test_stops_when_the_answer_is_not_yes(lab):
    lab.answer = False
    stops(lab, "You did not say yes")


@pytest.mark.parametrize("change", ["changed", "missing", "extra"])
def test_stops_when_the_kit_is_not_the_tested_one(lab, change):
    path = lab.guard / "src/guard.cpp"
    if change == "missing":
        path.unlink()
    elif change == "extra":
        (lab.guard / "src/more.h").write_text("new")
    else:
        path.write_text("changed")
    stops(lab, "not the tested ones")


def test_stops_without_a_project_and_with_two(lab):
    (lab.root / "second").mkdir()
    (lab.root / "second/platformio.ini").write_text("")
    stops(lab, "more than one PlatformIO project")
    (lab.root / "second/platformio.ini").unlink()
    (lab.project / "platformio.ini").unlink()
    for folder in ("deploy/x", "venv-x/a/b/c/d", ".hidden"):
        (lab.root / folder).mkdir(parents=True)
        (lab.root / folder / "platformio.ini").write_text("")
    stops(lab, "no PlatformIO project")


def test_stops_with_too_little_power_or_room(lab, monkeypatch):
    (lab.world / "throttled").write_text("throttled=0x50005\n")
    stops(lab, "Put it on its charger")
    (lab.world / "throttled").write_text("throttled=0x0\n")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: SimpleNamespace(free=200 << 20))
    stops(lab, "300 MB must be free")


def test_stops_without_tools(lab):
    (lab.home / ".local/bin/pio").unlink()
    lab.patch.setenv("PATH", f"{lab.home}/bin:/usr/bin:/bin")
    stops(lab, "PlatformIO is not complete")


def test_stops_when_the_layer_does_not_hold(lab_with_build, monkeypatch):
    lab = lab_with_build
    mods = lab.modules()
    monkeypatch.setattr(mods.kit, "_LAYER", 'cd "$P"\nexec "$@"\n')
    work = lab.work(mods)
    assert not work.run()
    assert "cannot protect your project folder" in work.progress["said"][-1]
    assert lab.real_files() == lab.before and not lab.calls("pio.log")


def test_stops_when_the_build_folder_leads_out_of_the_project(lab_with_build):
    """What is behind a link lies outside of the layer: there the build would really write."""
    lab = lab_with_build
    (lab.home / "elsewhere").mkdir()
    (lab.project / ".pio").symlink_to(lab.home / "elsewhere")
    stops(lab, "cannot protect your project folder")


def test_stops_while_a_scan_runs(lab):
    held = os.open(lab.root / "data/state/run.lock", os.O_RDWR | os.O_CREAT)
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        said = lab.run()
    finally:
        os.close(held)
    assert not lab.good and "A scan is running" in said[-1]
    assert not lab.calls("esptool.log")


@pytest.mark.parametrize("sentence, rules", [
    ("no heartbeat for a minute", {"old": {"no_heartbeat": True}}),
    ("not at ease", {"old": {"late_at": 1010, "late_ms": 400}}),
    ("not at ease", {"old": {"drops_at": 1012}}),
    ("small radios of your board are at work", {"old": {"state": "running"}}),
    ("already uses the word guard", {"old": {"own_guard": True}}),
    ("already uses the word guard", {"old": {"more_words": ["guard <x>"]}}),
    ("The board does not answer", {"esptool": {"flash-id": "never"}}),
    ("not an ESP32-S3", {"chip": "ESP32-C3"}),
    ("is locked", {"secure": "Enabled"}),
    ("The copy of your board is not right", {"esptool": {"read-flash": "wrong"}}),
    ("(esptool) does not run", {"esptool_broken": 1}),
])
def test_stops_and_says_why(lab, sentence, rules):
    text = stops(lab, sentence, **rules)
    assert SECRET not in text


@pytest.mark.parametrize("sentence, rules", [
    ("does not build here", {"pio": "fails"}),
    ("could not be joined", {"pio": "fails joined"}),
    ("I cannot prove", {"check": {"parts": 2}}),
    ("one joint does not hold", {"check": {"prove": 1}})])
def test_stops_when_the_build_is_not_right(lab_with_build, sentence, rules):
    assert SECRET not in stops(lab_with_build, sentence, **rules)
    assert lab_with_build.real_files() == lab_with_build.before


def test_stops_when_the_board_is_not_there(lab):
    mods = lab.modules()
    (lab.world / "port").unlink()
    lab.patch.setattr(mods.back.glob, "glob", lambda pattern: [])
    work = lab.work(mods)
    assert not work.run()
    assert "Is its cable plugged in?" in work.progress["said"][-1]


def test_stops_when_the_cable_is_in_the_other_socket(lab, tmp_path):
    mods = lab.modules()
    port = os.path.basename(os.path.realpath(lab.world / "port"))
    usb = tmp_path / "usb/1-1"
    (usb / "1-1:1.0").mkdir(parents=True)
    (tmp_path / "tty" / port).mkdir(parents=True)
    (tmp_path / "tty" / port / "device").symlink_to(usb / "1-1:1.0")
    for maker, own in (("1a86\n", False), ("303a\n", True)):
        (usb / "idVendor").write_text(maker)
        assert mods.kit.own_usb(str(lab.world / "port"), str(tmp_path / "tty")) is own
    assert not mods.kit.own_usb(str(lab.world / "port"))
    lab.patch.setattr(mods.kit, "own_usb", lambda port: True)
    work = lab.work(mods)
    assert not work.run() and "the other one" in work.progress["said"][-1]


def test_stops_when_the_addition_is_there_already(lab):
    lab.run()
    assert lab.good
    writes = lab.writes()
    said = lab.run()
    assert not lab.good and "already on your board" in said[-1]
    assert lab.writes() == writes and lab.mode() == "new"


NOT_HIS = "Your project gives another program than the one on your board"


def test_stops_when_the_project_is_not_what_runs_on_the_board(lab_with_build):
    lab = lab_with_build
    (lab.world / "built.image").write_bytes(image("OLD-PROGRAM with a change"))
    stops(lab, NOT_HIS)
    folder = lab.project / ".pio/build/main"         # the finished one fits, a file changed since
    folder.mkdir(parents=True)
    (folder / "firmware.bin").write_bytes(OLD)
    stops(lab, NOT_HIS)


@pytest.mark.parametrize("name", ["bootloader.bin", "partitions.bin"])
def test_stops_when_loader_or_table_are_others(lab_with_build, name):
    lab = lab_with_build
    (lab.world / name).write_bytes(image("ANOTHER", 900) if name == "bootloader.bin"
                                   else table(*TWO_PLACES[:3]))
    stops(lab, "The start program or the table on your board is not the one")


def test_loader_may_differ_where_the_memory_kind_stands(lab_with_build):
    lab = lab_with_build
    other = bytearray(LOADER)
    other[2:4] = b"\x01\x4f"
    (lab.world / "bootloader.bin").write_bytes(
        bytes(other[:-32]) + hashlib.sha256(other[:-32]).digest())
    lab.run()
    assert lab.good


@pytest.mark.parametrize("new, sentence", [
    (NEW[:-40], "not whole"), (image("OLD-PROGRAM"), "not whole"),
    (image("NEW-PROGRAM", ROOM), "too big")], ids=["cut off", "nothing joined", "large"])
def test_stops_when_the_new_program_is_not_right(lab, new, sentence):
    (lab.world / "new.image").write_bytes(new)
    stops(lab, sentence)


ONE = (*TWO_PLACES[:3], (1, 0x82, NEW_AT, ROOM))
LOCKED = (*TWO_PLACES[:3], (*TWO_PLACES[3], 1))


@pytest.mark.parametrize("chip, sentence", [
    (memory(rows=ONE), "room for one program only"),
    (memory(rows=TWO_PLACES[:1] + TWO_PLACES[2:]), "room for one program only"),
    (memory(rows=LOCKED), "encrypted"),
    (memory(second=b"something else"), "something that I do not know"),
    (memory()[:TABLE_AT] + b"\xff" * 0xC00 + memory()[TABLE_AT + 0xC00:], "laid out"),
    (memory()[:0x8000 + 40] + b"\x01" + memory()[0x8000 + 41:], "laid out"),
    (memory(old=b"OLD-PROGRAM" + OLD), "laid out"),
], ids=["one place", "no switch", "encrypted", "strange second place", "no table",
        "broken table", "no program"])
def test_stops_at_a_chip_that_it_does_not_understand(lab, chip, sentence):
    lab.flash(chip)
    stops(lab, sentence)


def test_stops_when_the_board_is_about_to_change_its_own_program(lab):
    lab.flash(memory(second=image("HIS-NEXT-PROGRAM"), switch=row(1) + row(2, 0)))
    said = lab.run()
    assert not lab.good and "about to change its program by itself" in said[-1]
    assert not lab.writes()


def test_stops_when_the_board_changes_before_the_write(lab):
    """While the question is open the owner writes another program to his board."""
    other = memory(old=image("OLD-PROGRAM 2"))
    work = lab.work()
    work.ask_owner = lambda text: lab.flash(other) or True
    assert not work.run()
    assert "has changed since the copy was made" in work.progress["said"][-1]
    assert lab.chip() == other and not lab.writes()


@pytest.mark.parametrize("what, sentence", [
    ("copy", "damaged or gone"), ("new", "damaged or gone"), ("another board", "another board"),
    ("charger", "charger"), ("kit", "not the tested ones"), ("silent", "do not hear your board")])
def test_looks_at_everything_once_more_before_it_writes(lab, what, sentence):
    before, work = lab.chip(), lab.work()

    def meanwhile(text: str) -> bool:
        if what in ("copy", "new"):
            with open(lab.private / work.board[what], "r+b") as f:
                f.write(b"x")
        elif what == "another board":
            lab.rules(address="02:00:00:00:00:02")
        elif what == "charger":
            (lab.world / "throttled").write_text("throttled=0x1\n")
        elif what == "kit":
            (lab.guard / "join/names.txt").write_text("other")
        else:
            lab.boards[-1].program.alive = False
        return True
    work.ask_owner = meanwhile
    assert not work.run()
    assert sentence in work.progress["said"][-1]
    assert lab.chip() == before and not lab.writes()


# --------------------------------------------------------------------------- #
# writing and the trial
# --------------------------------------------------------------------------- #
def comes_back(lab, sentence: str, **rules) -> None:
    """The new program is refused: the old one runs, chosen by the old switch."""
    before = lab.chip()
    said = lab.run(**rules)
    assert not lab.good
    assert sentence in said[-1], said
    assert "Your old one is running again. Nothing else was changed." in said[-1]
    chip = lab.chip()
    assert lab.mode() == "old"
    assert chip[:NEW_AT] == before[:NEW_AT]                  # with the 8 KB of the switch
    assert not (lab.root / "data/state/serial_wanted.json").exists()


@pytest.mark.parametrize("sentence, rules", [
    ("it crashed", {"crashes_at": 1}),
    ("it crashed", {"crashes_at": 100}),
    ("it did not start", {"hangs_at": 1}),
    ("it fell silent", {"hangs_at": 60}),
    ("it restarted by itself", {"restarts_at": 30}),
    ("it restarted by itself", {"restarts_at": 200}),
    ("did not come on time", {"late_at": 20, "late_ms": 70}),
    ("lost frames", {"drops_at": 30}),
    ("never says", {"mumbles_at": 30}),
    ("answers the question diag in another way", {"forgets": ["diag"]}),
    ("answers the question help in another way", {"silent_about": ["help"]}),
    ("less memory than before", {"heap": 170000 - 13825}),
    ("it crashed", {"crashes_with_waves": True}),
    ("the board always went back", {"no_addition": True}),
    ("did not start it on trial", {"hides_trial": True}),
    ("could not be switched on, there is too little free memory", {"why": "memory"}),
    ("could not be switched off", {"stays_on": True}),
    ("the addition did not answer", {"no_answer": True}),
    ("hear fewer frames", {"loses": 12}),
    ("the addition hears nothing", {"deaf": True}),
    ("too busy for both", {"late": 5}),
    ("too busy for both", {"late_quick": 1001}),
    ("too much time", {"times": {"cb": 500}}),
    ("too much time", {"times": {"slow": 7}}),               # of 300: more than 1 in 50
    ("too much time", {"times": {"avg": 200}}),
    ("too much time", {"times": {"looked": None}}),          # it does not say
    # As the real board was on 26 December: nearly every frame waited for the flash.
    ("too much time", {"times": {"cb": 73, "avg": 620, "slow": 9, "looked": 10}}),
    ("too little memory for its own work", {"stack": 700}),
    ("does not keep it", {"keeps_not": True}),
])
def test_whatever_is_not_as_before_brings_the_old_program_back(lab, sentence, rules):
    comes_back(lab, sentence, new=rules)
    assert (lab.private / "trial.txt").stat().st_size > 0


def test_a_loader_that_knows_no_trial_is_noticed(lab):
    comes_back(lab, "did not start it on trial", loader_forgets_trials=True,
               new={"hides_trial": True})


def test_small_differences_are_no_reason(lab):
    said = lab.run(new={"loses": 4, "late_at": 30, "late_ms": 45, "heap": 170000 - 13824, "late": 4,
                        "chatty": True, "late_quick": 900})
    assert lab.good, said
    late = re.search(r"the old heartbeat at most (\d+) ms late", (lab.private / "log.txt").read_text())
    assert late and 899 <= int(late[1]) <= 901


def test_long_single_calls_are_no_reason(lab):
    """The longest call may have been interrupted by another part of the chip: 90 us alone, or one
    slow frame in 50, say nothing about our own work. And two bad turns are not three."""
    said = lab.run(new={"times": {"cb": 90, "slow": 6}})
    assert lab.good, said


def test_two_slow_turns_are_not_three(lab):
    said = lab.run(new={"times": {"cb": 900, "avg": 700, "slow": 300}, "quick_at": [2, 4]})
    assert lab.good, said


def test_the_old_program_keeps_enough_memory_in_any_case(lab):
    """Little less than before, but there was not much before."""
    comes_back(lab, "too little free memory", old={"heap": 70000}, new={"heap": 65535})


def test_the_numbers_of_every_turn_are_noted(lab):
    lab.run()
    assert lab.good
    log = (lab.private / "log.txt").read_text()
    turns = [line for line in log.splitlines() if " turn " in line]
    assert [t.split(" turn ")[1].split(":")[0] for t in turns] == [
        "1, guard narrow", "2, guard on", "3, guard narrow", "4, guard on"]
    for turn in turns:
        frames = int(turn.split(": ")[1].split(" frames")[0])
        assert frames >= 600 and "0 of them 40 us or longer, mean 3.2 us, longest 9 us" in turn
        assert "chip 53 degrees" in turn
    waves = next(line for line in log.splitlines() if "the waves of everybody" in line)
    assert "3 senders, " in waves and "how they were told: [410, 0, 9, 8, 7, 1, 9, 8]" in waves
    assert SECRET not in log and "live lines in 20 seconds" in log and "free memory of the old program: 170000" in log


def test_live_lines_that_do_not_come_are_only_noted(lab):
    lab.run(new={"no_live": True})
    assert lab.good and "0 live lines in 20 seconds" in (lab.private / "log.txt").read_text()


def of_the_log(lab, words: str) -> str:
    return next(line for line in (lab.private / "log.txt").read_text().splitlines() if words in line)


def test_waves_that_cannot_be_measured_are_only_noted(lab):
    lab.run(new={"no_waves": True})
    assert lab.good
    assert "no (it says nothing about them)" in of_the_log(lab, "the waves of everybody")


def test_the_faster_line_is_tried_and_noted(lab):
    said = lab.run()
    assert lab.good, said
    line = of_the_log(lab, "the line four times as fast for 10 seconds")
    lines, beats = map(int, re.search(r"works, (\d+) lines, (\d+) of them heartbeats", line).groups())
    assert beats in (2, 3) and lines > beats
    trial = (lab.private / "trial.txt").read_text()
    assert trial.count('"baud": 460800') >= 2 and trial.count('"baud": 115200') == 2
    assert lab.boards[-1].speed == USUAL


def test_the_raw_waves_on_the_faster_line_are_noted(lab):
    said = lab.run()
    assert lab.good, said
    line = of_the_log(lab, "the raw waves on it")
    first, of_it, second, of_it_then = map(int, re.search(
        r"(\d+) \((\d+) of the busiest line\) in the first [\d.]+ seconds, "
        r"(\d+) \((\d+) of the busiest line\) in the next", line).groups())
    assert first > 50 and of_it / first < .65 and of_it_then / second > .75
    assert "gains 40 to 44 and -3 to 2" in line


def test_no_raw_waves_are_only_noted(lab):
    lab.run(new={"no_waves": True})
    assert lab.good and "the raw waves on it: none" in of_the_log(lab, "the raw waves")


@pytest.mark.parametrize("rules, why", [
    ({"one_speed": True}, "the addition did not change the speed"),
    ({"bad_cable": True}, "nothing could be read at the new speed")])
def test_a_faster_line_that_does_not_work_is_only_noted(lab, rules, why):
    said = lab.run(new=rules)
    assert lab.good, said
    assert f"no, {why}. Sentinel then stays at the usual speed" in of_the_log(lab, "four times as fast")
    assert lab.boards[-1].speed == USUAL


def test_a_restart_at_the_faster_speed_brings_the_old_program_back(lab):
    comes_back(lab, "it restarted by itself", new={"restarts_fast": True})


def test_an_addition_that_never_widens_is_not_compared(lab):
    said = lab.run(new={"never_wide": True, "loses": 30})
    assert lab.good, said


def test_old_words_on_the_line_are_not_taken_for_a_start(lab):
    """What the board said before belongs to somebody else: it must not hide that it waits."""
    mods = lab.modules()
    os.write(lab.boards[-1].master, b"something old\r\n")
    lab.boards[-1].put("loader")
    lab.boards[-1].program = None
    assert mods.back.runs_again(str(lab.world / "port"), 20)


def test_opening_the_port_may_restart_the_board(lab):
    """It starts by itself when the line is opened: then nobody restarts it a second time."""
    said = lab.run(opening_restarts=[4])
    assert lab.good, said


def test_a_trial_that_a_restart_has_ended_is_begun_again(lab):
    said = lab.run()
    assert lab.good, said
    lab.back()
    mods = lab.modules()
    work = lab.work(mods)
    start, times = mods.back.start, []

    def twice(talk):                       # the board starts twice, so the trial is over
        first = start(talk)
        if work.reached == "trial" and len(times) < 2:
            times.append(1)
            talk.line.restart()
        return first
    lab.patch.setattr(mods.back, "start", twice)
    assert work.run(), work.progress["said"]
    assert len(times) == 2


def test_a_write_that_breaks_off_leaves_the_old_program_alone(lab):
    before = lab.chip()
    said = lab.run(esptool={"write-flash": "half"})
    assert "does not answer" in said[-1] and "still there and running" in said[-1]
    assert lab.chip()[:NEW_AT] == before[:NEW_AT] and lab.mode() == "old"
    said = lab.run(both={})                # the half program is ours: it may be replaced
    assert any("stopped while writing" in s for s in said) and lab.good, said


def test_a_write_that_is_not_kept_by_the_chip(lab):
    said = lab.run(esptool={"write-flash": "lies"})
    assert "did not keep what was written" in said[-1] and lab.mode() == "old"


@pytest.mark.parametrize("second_place", [False, True])
def test_a_power_cut_while_switching_back_leaves_the_old_program(lab, second_place):
    """The block that names the old program is never erased, so it starts without the Pi, too."""
    if second_place:
        chip = bytearray(memory(old=b"", switch=row(1) + row(2)))
        chip[NEW_AT:NEW_AT + len(OLD)] = OLD
        lab.flash(bytes(chip))
    lab.run()
    assert lab.good and lab.mode() == "new"
    before = len(lab.writes())
    lab.rules(esptool={"write-flash": "power cut"})
    lab.back()
    assert len(lab.writes()) > before
    lab.boards[-1].boot()                  # the power is back
    assert lab.mode() == "old"
    lab.boards[-1].program = None
    lab.rules()
    code, said = lab.back()
    assert code == 0 and lab.mode() == "old", said


def test_a_switch_that_somebody_else_has_changed_is_written_whole(lab):
    before = lab.chip()
    lab.run()
    chip = bytearray(lab.chip())
    chip[SWITCH_AT:SWITCH_AT + 0x1000] = b"\xff" * 0x1000
    lab.flash(bytes(chip))
    code, said = lab.back()
    assert code == 0 and lab.mode() == "old", said
    assert lab.chip()[SWITCH_AT:SWITCH_AT + 0x2000] == before[SWITCH_AT:SWITCH_AT + 0x2000]


def test_the_cable_is_pulled_in_the_trial(lab):
    work = lab.work()
    listening = work.listening

    def pulled(talk, wide):
        (lab.world / "port").unlink()
        lab.boards[-1].program.alive = False
        listening(talk, wide)
    work.listening = pulled
    assert not work.run()
    assert "I do not hear your board now. Pull the cable" in work.progress["said"][-1]
    lab.boards[-1].program = None
    code, said = lab.back()
    assert code == 0 and lab.mode() == "old", said


# --------------------------------------------------------------------------- #
# killed in the middle
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("stage", ["", "write", "trial", "keep", "kept"])
def test_killed_at_any_step_and_brought_back(lab, stage):
    before = lab.chip()
    if stage:
        lab.run(die_at=stage)
        code, said = lab.back()
        assert code == 0, said
        assert "heartbeat seen" in said
    assert lab.mode() == "old" and lab.chip()[:NEW_AT] == before[:NEW_AT]


@pytest.mark.parametrize("stage", ["write", "trial", "keep"])
def test_killed_at_any_step_and_started_again(lab, stage):
    lab.run(die_at=stage)
    said = lab.run()
    assert lab.good, said
    assert said[0].startswith("Last time it stopped")
    assert lab.mode() == "new"


def test_killed_before_the_copy_is_noted(lab):
    lab.run(die_at="")                     # a whole one first, so that board.json is not empty
    lab.back()
    work = lab.work()

    def dead(*_) -> None:
        raise Killed
    work.starts_in = dead
    with pytest.raises(Killed):
        work.run()
    lab.boards[-1].program = None
    code, said = lab.back()
    assert code == 0 and lab.mode() == "old", said


def test_no_copy_is_ever_written_over(lab, monkeypatch):
    mods = lab.modules()
    monkeypatch.setattr(mods.kit.time, "strftime", lambda form: "2026-12-25-120000")
    work = lab.work(mods)
    names = [work.new_copy_folder() for _ in range(3)]
    assert len(set(names)) == 3 and all((lab.private / name).is_dir() for name in names)


def test_killed_while_it_copies_and_started_again(lab):
    """The board then still waits in its loader, silent, and nothing has been noted yet."""
    work = lab.work()

    def dead(*_) -> None:
        raise Killed
    work.starts_in = dead
    with pytest.raises(Killed):
        work.run()
    assert lab.mode() == "loader"
    said = lab.run()
    assert lab.good, said


def test_an_accident_with_another_board_changes_nothing(lab):
    lab.run(die_at="trial")
    chip = lab.chip()
    said = lab.run(address="02:00:00:00:00:02")
    assert not lab.good and "another board" in said[-1] and lab.chip() == chip


# --------------------------------------------------------------------------- #
# the way back
# --------------------------------------------------------------------------- #
def test_back_without_anything_to_bring_back(lab):
    lab.answer = False
    lab.run()
    code, said = lab.back()
    assert code == 1 and "nothing to bring back" in said and not lab.writes()


def test_back_needs_nothing_of_sentinel(lab):
    lab.run()
    shutil.rmtree(lab.root)
    shutil.rmtree(lab.home / ".platformio")
    code, said = lab.back()
    assert code == 0 and lab.mode() == "old", said


@pytest.mark.parametrize("what, sentence", [
    ("another board", "another board"), ("newer program", "already another program"),
    ("damaged", "damaged or gone"), ("no board", "Is its cable plugged in?"),
    ("silent", "does not answer")])
def test_back_changes_nothing_when_something_is_wrong(lab, what, sentence):
    lab.run()
    mods_rules = {}
    if what == "another board":
        mods_rules = {"address": "02:00:00:00:00:02"}
    elif what == "newer program":          # it lies where the kit has written
        chip = bytearray(lab.chip())
        chip[NEW_AT:NEW_AT + ROOM] = image("OLD-PROGRAM 3").ljust(ROOM, b"\xff")
        lab.flash(bytes(chip))
    elif what == "damaged":
        next((lab.private / "copies").glob("*/old-switch.bin")).write_bytes(b"x")
    elif what == "silent":
        mods_rules = {"esptool": {"flash-id": "never"}}
    lab.rules(**mods_rules)
    chip = lab.chip()
    if what == "no board":
        lab.patch.setattr(Board, "__init__", lambda self, world, really=Board.__init__:
                          really(self, world) or (world / "port").unlink())
        lab.patch.setattr("glob.glob", lambda pattern: [])
    code, said = lab.back()
    assert code == 1 and sentence in said
    assert lab.chip()[NEW_AT:] == chip[NEW_AT:] and lab.chip()[:SWITCH_AT] == chip[:SWITCH_AT]


@pytest.mark.parametrize("what", ["old_switch", "new", "copy", "copy gone"])
def test_back_starts_the_board_again_when_a_file_is_damaged(lab, what):
    lab.run()
    board = json.loads((lab.private / "board.json").read_text())
    file = lab.private / board[what.split()[0]]
    if what == "copy gone":
        file.unlink()
    else:
        data = bytearray(file.read_bytes())
        data[5] ^= 1
        file.write_bytes(data)
    chip = lab.chip()
    everything = what.startswith("copy")
    code, said = lab.back(*["--everything"] * everything, typed=["yes"] * everything)
    assert code == 1 and "damaged or gone" in said and "in your usual way" in said
    assert lab.mode() == "new" and lab.chip() == chip      # not in its loader


def test_back_after_the_owners_own_upload(lab):
    """He has written his next version in his usual way: that resets the switch, too."""
    lab.run()
    chip = bytearray(lab.chip())
    chip[OLD_AT:OLD_AT + 4096] = image("OLD-PROGRAM 4").ljust(4096, b"\xff")
    chip[SWITCH_AT:SWITCH_AT + 0x2000] = row(1) + b"\xff" * 0x1000
    lab.flash(bytes(chip))
    code, said = lab.back()
    assert code == 0 and "already starts your own program" in said and "old" not in said
    assert lab.chip()[OLD_AT:OLD_AT + 4096] == bytes(chip[OLD_AT:OLD_AT + 4096])


def test_back_with_everything_asks_a_person(lab):
    before = lab.chip()
    lab.run()
    chip = bytearray(lab.chip())
    chip[0x9000:0x9004] = b"soil"          # settings that were changed since
    lab.flash(bytes(chip))
    code, said = lab.back("--everything")
    assert code == 1 and "Only a person at a terminal" in said and lab.chip() == bytes(chip)
    code, said = lab.back("--everything", typed=["y", "no"])
    assert code == 1 and "whole word yes" in said and lab.chip() == bytes(chip)
    code, said = lab.back("--everything", typed=[" Yes "])
    assert code == 0 and "as it was on the day of the copy" in said
    assert lab.chip() == before and lab.mode() == "old"


def test_back_knows_only_one_word(lab):
    lab.run()
    code, said = lab.back("--yes")
    assert code == 2 and "--everything" in said


# --------------------------------------------------------------------------- #
# the port and the dashboard
# --------------------------------------------------------------------------- #
HOLD = """import json, os, sys, time
sys.path.insert(0, sys.argv[2])
fd = os.open(sys.argv[1], os.O_RDWR | os.O_NOCTTY)
print("open", flush=True)
while not (len(sys.argv) > 3 and os.path.exists(sys.argv[3])): time.sleep(0.02)
os.close(fd); print("closed", flush=True); time.sleep(30)
"""


def hold(lab, port: Path, name: str, until: str = "") -> subprocess.Popen:
    path = lab.home / name
    path.write_text(HOLD)
    p = subprocess.Popen([sys.executable, str(path), str(port), str(TREE),
                          *([until] if until else [])], stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    return p


BRIDGE = """import sys, time
from dataclasses import replace
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from core.config import Config
from dashboard.esp_bridge import EspBridge
config = replace(Config(), root=Path(sys.argv[3]), esp_serial_port=sys.argv[1])
bridge = EspBridge(config, reconnect_delay=0.1)
bridge.start()
print("open", flush=True)
time.sleep(120)
"""


def test_the_real_bridge_of_the_dashboard_gives_the_port_and_takes_it_back(lab):
    mods = lab.modules()
    port, wish = lab.world / "port", lab.root / "data/state/serial_wanted.json"
    path = lab.home / "dashboard_bridge.py"
    path.write_text(BRIDGE)
    p = subprocess.Popen([sys.executable, str(path), str(port), str(TREE), str(lab.root)],
                         stdout=subprocess.PIPE, text=True)

    def held(wanted: bool) -> bool:
        end = time.monotonic() + 60
        while bool(mods.back.holders(str(port))) != wanted and time.monotonic() < end:
            time.sleep(0.05)
        return bool(mods.back.holders(str(port)))
    said = []
    lent = mods.back.Lent(lab.root, str(port), said.append)
    try:
        assert held(True)
        lent.take()
        assert not held(False) and json.loads(wish.read_text())[str(port)]["pid"] == os.getpid()
        with mods.back.Line(str(port)):
            time.sleep(0.5)                # it does not come back while we need the port
        assert not held(False)
        lent.give()
        assert held(True) and not wish.exists() and not said
    finally:
        p.kill()
        p.wait()


def test_with_an_older_dashboard_the_owner_presses_the_button(lab, monkeypatch):
    mods = lab.modules()
    pressed = lab.home / "pressed"
    p = hold(lab, lab.world / "port", "dashboard.py", str(pressed))
    clock = SimpleNamespace(t=0.0)
    monkeypatch.setattr(mods.back.time, "monotonic", lambda: clock.t)
    monkeypatch.setattr(mods.back.time, "sleep", lambda s, really=time.sleep:
                        (really(0.01), setattr(clock, "t", clock.t + 1)))
    said = []

    def say(text: str) -> None:
        said.append(text)
        pressed.touch()
    lent = mods.back.Lent("", str(lab.world / "port"), say)
    try:
        lent.take()
        assert "press Turn off beside Serial bridge" in said[0]
        lent.give(for_good=False)
        assert len(said) == 1
        lent.give()
        assert "Turn on beside Serial bridge" in said[1]
    finally:
        p.kill()
        p.wait()


def test_another_program_on_the_port_is_named(lab, monkeypatch):
    mods = lab.modules()
    p = hold(lab, lab.world / "port", "minicom.py")
    clock = SimpleNamespace(t=0.0)
    monkeypatch.setattr(mods.back.time, "monotonic", lambda: clock.t)
    monkeypatch.setattr(mods.back.time, "sleep", lambda s: setattr(clock, "t", clock.t + 2))
    try:
        with pytest.raises(mods.back.Stop, match="Another program uses the port of the board: py"):
            mods.back.Lent(lab.root, str(lab.world / "port"), print).take()
    finally:
        p.kill()
        p.wait()


# --------------------------------------------------------------------------- #
# small pieces
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def pieces():
    sys.path.insert(0, str(KIT))
    try:
        spec = importlib.util.spec_from_file_location("guard_kit_pieces", KIT / "guard-kit.py")
        kit = importlib.util.module_from_spec(spec)
        sys.modules["guard_kit_pieces"] = kit
        spec.loader.exec_module(kit)
        yield kit
    finally:
        sys.path.remove(str(KIT))
        sys.modules.pop("back", None)


def test_programs_are_measured_and_compared(pieces):
    assert pieces.program_size(OLD) == len(OLD)
    assert pieces.program_size(b"\xff" * 9 + OLD + b"\xff" * 99, 9) == len(OLD)
    for wrong in (OLD[:-1], b"\xff" * 300, b"", OLD[:100] + b"\0" + OLD[101:]):
        assert pieces.program_size(wrong) == 0
    assert pieces.same_program(OLD, image("OLD-PROGRAM", date="Jan  2 2027", clock="00:00:00"))
    assert not pieces.same_program(OLD, image("OLD-PROGRAN"))
    assert not pieces.same_program(OLD, OLD + b"\0" * 16) and not pieces.same_program(b"", b"")


def test_the_switch_is_read_and_written_as_the_loader_does(pieces):
    blank = b"\xff" * 0x1000
    assert pieces.read_switch(blank * 2)[0] == 0
    assert pieces.read_switch(row(1) + blank) == (1, 0xFFFFFFFF, 0)
    assert pieces.read_switch(row(3, 2) + row(4, 4)) == (3, 2, 0)         # 4: tried and refused
    assert pieces.read_switch(row(3) + row(4)[:10].ljust(0x1000, b"\xff"))[0] == 3   # torn
    plan = pieces.plan(memory())
    assert (plan.place.at, plan.new_row_at) == (NEW_AT, SWITCH_AT + 0x1000)
    assert plan.new_row == row(2, 0) and plan.before == "empty"
    plan = pieces.plan(memory(second=NEW, switch=row(5, 2) + row(4, 2)))
    assert plan.new_row == row(6, 0) and plan.before == "program" and plan.old == OLD


def test_a_program_of_its_own_place_beside_two_others(pieces):
    """A table with a third program outside of the switch: it runs while the switch is blank."""
    rows = ((1, 0, SWITCH_AT, 0x2000), (0, 0, OLD_AT, ROOM), (0, 0x10, NEW_AT, ROOM),
            (0, 0x11, NEW_AT + ROOM, ROOM))
    plan = pieces.plan(memory(rows=rows, switch=b"\xff" * 0x2000))
    assert plan.old_at == OLD_AT and plan.place.at == NEW_AT and plan.new_row == row(1, 0)


def test_answers_are_compared_by_their_fields(pieces):
    said = lambda **frame: pieces.b.Said(0.0, json.dumps(frame), frame)          # noqa: E731
    habits = pieces.Habits()
    full = said(t="r", a=1, rows=[{"id": 1, "hits": [{"ch": 1}]}, {"id": 2, "hits": [{"ch": 3}]}])
    habits.learn("scan 1", [[full], [full]])
    assert not habits.differs("scan 1", [full])
    assert not habits.differs("scan 1", [said(t="r", a=9, more=1, rows=[])])
    assert not habits.differs("scan 1", [said(t="r", a=9, rows=[{"id": 1, "hits": []}])])
    assert habits.differs("scan 1", [said(t="r", rows=[])])
    assert habits.differs("scan 1", [said(t="r", a=1, rows=[{"hits": []}])])
    assert habits.differs("scan 1", [said(t="other", a=1, rows=[])])
    assert habits.differs("scan 1", [])


def test_only_the_whole_word_yes_counts(pieces, capsys):
    for words, right in ((["yes"], True), ([" YES "], True), (["y", "yes"], True),
                         (["y", "y"], False), ([""], False), (["yes please"], False),
                         (["no"], False)):
        answers = iter(words)
        assert pieces.b.says_yes(lambda: next(answers)) is right
    assert "whole word yes" in capsys.readouterr().out


def test_the_private_folder_is_never_in_a_repository(pieces, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".git").mkdir()
    with pytest.raises(pieces.b.Stop, match="private"):
        pieces.private_folder()
    (tmp_path / ".git").rmdir()
    (tmp_path / "sentinel-board").symlink_to(tmp_path)
    with pytest.raises(pieces.b.Stop, match="private"):
        pieces.private_folder()


# --------------------------------------------------------------------------- #
# with a window, in processes of their own
# --------------------------------------------------------------------------- #
WINDOW = """import os, sys
from pathlib import Path
sys.path.insert(0, {tree!r})
from tests.radio import test_firmware_kit as t
mods = t.load(Path({home!r}))
t.without_the_build(mods, Path({home!r}) / "world")
work_run = mods.kit.Work.run
def run(work):
    t.attach(mods, t.Board(Path({home!r}) / "world"))
    if {die!r}:
        note = work.note
        def dying(stage, **more):
            note(stage, **more)
            if stage == {die!r}: os.kill(os.getpid(), 9)
        work.note = dying
    return work_run(work)
mods.kit.Work.run = run
sys.exit(mods.kit.main(sys.argv[1:]))
"""


class Window:
    """The page of the web terminal: a terminal with the kit in it."""

    def __init__(self, lab, die: str = "", program: Path | None = None, args=()) -> None:
        script = program or lab.home / f"window{die}.py"
        if not program:
            script.write_text(WINDOW.format(tree=str(TREE), home=str(lab.home), die=die))
        self.text = ""
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execv(sys.executable, [sys.executable, str(script), *args])

    def until(self, words: str, seconds: float = 60.0) -> str:
        end = time.monotonic() + seconds
        while words not in self.text:
            assert time.monotonic() < end, self.text
            if select.select([self.fd], [], [], 0.2)[0]:
                try:
                    data = os.read(self.fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                self.text += data.decode("utf-8", "replace").replace("\r\n", "\n")
        assert words in self.text, self.text
        return self.text

    def type(self, text: str) -> None:
        os.write(self.fd, text.encode())

    def close(self) -> None:
        """The page is closed: the terminal is gone."""
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def end(self) -> int:
        code = os.waitstatus_to_exitcode(os.waitpid(self.pid, 0)[1])
        self.close()
        return code


def worker(lab) -> int:
    return json.loads((lab.private / "progress.json").read_text())["pid"]


def gone(pid: int, seconds: float = 60.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if not Path(f"/proc/{pid}").exists():
            return True
        time.sleep(0.05)
    return False


def test_the_window_asks_shows_and_ends(lab):
    window = Window(lab)
    window.until("Type yes to begin.")
    window.type("y\n")
    window.until("whole word yes")
    window.type("yes\n")
    text = window.until("Done. Your program works as before")
    assert window.end() == 0 and lab.mode() == "new"
    assert SECRET not in text and "his-board" not in text


def test_what_was_typed_before_the_question_is_no_answer(lab):
    window = Window(lab)
    window.until("Step 1 of 7")
    window.type("\nno\n")
    window.until("Type yes to begin.")
    window.type("yes\n")
    window.until("Done. Your program works as before")
    assert window.end() == 0
    back = Window(lab, program=lab.private / "back", args=["--everything"])
    back.type("\n")                        # before it has asked
    back.until("Type yes to begin.")
    back.type("y\n")
    back.until("whole word yes")
    back.type("no\n")
    back.until("Nothing was changed.")
    assert back.end() == 1


def test_a_closed_page_does_not_end_the_work_and_a_second_window_goes_on(lab):
    first = Window(lab)
    first.until("Step 2 of 7")
    pid = worker(lab)
    first.close()                          # SIGHUP to everybody in that terminal
    first.end()
    second = Window(lab)
    second.until("It is already at work. So far:")
    second.until("Type yes to begin.")
    assert worker(lab) == pid              # never a second one
    second.type("yes\n")
    second.until("Done.")
    assert second.end() == 0


def test_no_answer_through_a_pipe_and_no_yes_in_the_command(lab):
    script = [sys.executable, str(lab.guard / "guard-kit.py")]
    p = subprocess.run(script, input="yes\n", capture_output=True, text=True, timeout=60)
    assert p.returncode == 2 and "at a terminal" in p.stdout
    p = subprocess.run([*script, "--yes"], capture_output=True, text=True, timeout=60)
    assert p.returncode == 2 and not lab.private.exists() and not lab.calls("esptool.log")


def test_killed_for_real_in_the_trial(lab):
    window = Window(lab, die="trial")
    window.until("Type yes to begin.")
    window.type("yes\n")
    window.until("The work has stopped in the middle.")
    assert window.end() == 1
    window = Window(lab)
    window.until("Last time it stopped in the middle of the trial.")
    window.until("Type yes to begin.")
    window.type("no\n")
    window.until("You did not say yes")
    assert window.end() == 1 and lab.mode() == "old"


def test_back_ends_a_running_kit(lab):
    window = Window(lab)
    window.until("Type yes to begin.")
    pid = worker(lab)
    p = subprocess.run([sys.executable, str(lab.private / "back")], capture_output=True, text=True,
                       timeout=120)
    assert "I ask it to stop" in p.stdout and "nothing to bring back" in p.stdout
    assert gone(pid)
    window.type("yes\n")                   # too late
    window.until("You asked me to stop.")
    assert window.end() == 1 and not lab.writes() and lab.mode() == "old"


def test_the_end_of_the_system_ends_it_in_order(lab):
    window = Window(lab)
    window.until("Type yes to begin.")
    os.kill(worker(lab), signal.SIGTERM)
    window.type("no\n")
    window.until("You asked me to stop. Nothing was changed on your board.")
    assert window.end() == 1
