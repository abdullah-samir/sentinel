# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An emulated board and the invented home around it: access point, addresses, and the box.

Espressif's emulator runs the ear's real program (``deploy/esp-guard/test/emulator/get-emulator.sh``
brings it once): both cores, the system, the network, the flash, the watchdogs, restarts. The radio
is invented (``wifi.cpp``); its packets come over the board's second serial line to this file, which
answers them like a home does. Nothing here opens a real port or sends anything into a network.

Judge what a run says by content and order. Its times say little: the emulated clock runs slower
with the load of the Pi.
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
EAR = HERE.parents[1]
for folder in (EAR.parent / "esp-guard/test/emulator", EAR.parents[1], HERE.parent):
    sys.path.insert(0, str(folder))

import air as invented  # noqa: E402
import chip  # noqa: E402  (of esp-guard: where the emulator is and how it is started)
from box import Box, Got, settings  # noqa: E402
from core.radio import outpost  # noqa: E402

ROUTER_IP, EAR_IP, NET = bytes((192, 0, 2, 1)), bytes((192, 0, 2, 50)), bytes((255, 255, 255, 0))
ROUTER_MAC, EVERYBODY = bytes.fromhex("020000000001"), b"\xff" * 6
FLASH_BYTES = 4 * 1024 * 1024
TAPE_AT, TAPE_ROOM = 0x320000, 0x0E0000
BOOK_AT = outpost.SETTINGS_AT + 4096


def flash(folder: Path, sector: bytes = b"", tape: bytes = b"") -> bytearray:
    """What is on a board after it was set up with the files of this folder."""
    out = bytearray(b"\xff" * FLASH_BYTES)
    for at, name in ((0, "boot.bin"), (0x8000, "table.bin"), (0x9000, "start.bin"),
                     (0x10000, "ear.bin")):
        data = (folder / name).read_bytes()
        out[at:at + len(data)] = data
    out[outpost.SETTINGS_AT:outpost.SETTINGS_AT + len(sector)] = sector
    if len(tape) > TAPE_ROOM:
        raise ValueError("the recording is too long")
    out[TAPE_AT:TAPE_AT + len(tape)] = tape
    return out


def _sum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    n = sum(struct.unpack(f">{len(data) // 2}H", data))
    while n >> 16:
        n = (n & 0xFFFF) + (n >> 16)
    return ~n & 0xFFFF


def udp(source: Tuple[bytes, int], to: Tuple[bytes, int], data: bytes, mac: bytes) -> bytes:
    """A whole packet on its way to the board."""
    body = struct.pack(">HHHH", source[1], to[1], 8 + len(data), 0) + data
    head = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, 17, 0, source[0], to[0])
    head = head[:10] + struct.pack(">H", _sum(head)) + head[12:]
    return mac + ROUTER_MAC + b"\x08\x00" + head + body


class Ear:
    """One board in its home. Use it with ``with``: the emulator must not outlive a failed test.

    ``box``: whoever answers; None: nobody does. What it wants is in ``wants`` (a Rate's words).
    """

    def __init__(self, image: bytes, box: Optional[Box] = None) -> None:
        self.box = box or Box()
        self.answers = box is not None
        self.wants: Dict[str, object] = {"on": True, "most": 400, "step": 30, "beams": ()}
        self.list = list(invented.LIST)
        self.said = ""                         # on the first serial line, everything
        self.lines: List[dict] = []            # ... and of it what the ear itself says
        self.got: List[Got] = []               # what the box was told, opened; ms: when
        self.waves: List[Got] = []
        self.count: Counter = Counter()        # packets of the network, by kind
        self.totals: List[int] = []
        self.version = 1
        self.update: Optional[Tuple[outpost.Update, bytes]] = None
        self.lose = 0.0
        self.air = "air 1"                     # what the radio is told whenever the board begins
        self.chance = random.Random(1)
        self.on_line: Callable[[dict], None] = lambda line: None
        self.folder = Path(tempfile.mkdtemp(prefix="ear-", dir=chip.MEMORY))
        self.image = self.folder / "flash"
        self.image.write_bytes(image)

    # ------------------------------------------------------------------ the emulator
    def __enter__(self) -> "Ear":
        self.start()
        return self

    def start(self) -> None:
        pairs = [socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM) for _ in range(2)]
        more: List[str] = []
        for k, (ours, theirs) in enumerate(pairs):
            ours.setblocking(False)
            more += ["-chardev", f"socket,id=u{k},fd={theirs.fileno()}", "-serial", f"chardev:u{k}"]
        self.errors = (self.folder / "errors").open("ab")
        self.process = subprocess.Popen(
            chip.command(self.image, *more), env=chip.environment(), stdin=subprocess.DEVNULL,
            pass_fds=[theirs.fileno() for _, theirs in pairs], stdout=self.errors,
            stderr=self.errors)
        for _, theirs in pairs:
            theirs.close()
        (self.text, self.line), self.begun = (ours for ours, _ in pairs), time.monotonic()
        self.half, self.words, self.out = b"", "", bytearray()
        self.rate_at = 0.0

    def stop(self) -> None:
        """The power goes, in the middle of whatever it does."""
        self.process.kill()
        self.process.wait()
        for s in (self.text, self.line):
            s.close()
        self.errors.close()

    def __exit__(self, *_: object) -> None:
        if self.process.poll() is None:
            self.stop()
        shutil.rmtree(self.folder)

    # ------------------------------------------------------------------ time goes on
    def turn(self, seconds: float, until: Optional[Callable[[], object]] = None) -> bool:
        """Let it run. True: ``until`` has become true, or nothing was asked."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            busy = self._words() | self._packets() | self._write()
            if until and until():
                return True
            if self.answers and self.box.ours and time.monotonic() >= self.rate_at:
                self.tell(self._rate())
            if not busy:
                time.sleep(.002)
        return until is None

    def _words(self) -> bool:
        try:
            new = self.text.recv(65536).decode(errors="replace")
        except BlockingIOError:
            return False
        self.said += new
        *lines, self.words = (self.words + new).split("\n")
        for line in lines:
            found = re.search(r'\{"t":"ear".*\}', line)
            if found:
                self.lines.append(json.loads(found.group()))
                self.on_line(self.lines[-1])
        return True

    def _write(self) -> bool:
        if not self.out:
            return False
        try:
            del self.out[:self.line.send(self.out[:4096])]
        except BlockingIOError:
            return False
        return True

    def _packets(self) -> bool:
        try:
            self.half += self.line.recv(65536)
        except BlockingIOError:
            return False
        while len(self.half) >= 4:
            if self.half[0] != 0xC5:           # the board fell in the middle of a packet
                at = self.half.find(b"\xc5", 1)
                self.half = self.half[at:] if at > 0 else b""
                continue
            n = struct.unpack_from("<H", self.half, 2)[0]
            if len(self.half) < 4 + n:
                break
            kind, data, self.half = self.half[1:2], self.half[4:4 + n], self.half[4 + n:]
            if kind == b"E":
                self._packet(data)
            elif kind == b"T":
                self.totals = [int(x) for x in data.split()]
            elif kind == b"B":
                self.order(self.air)           # begun anew
        return True

    def order(self, words: str) -> None:
        """A command for the invented radio, see ``wifi.cpp``."""
        self.out += b"\xc5C" + struct.pack("<H", len(words)) + words.encode()

    def counts(self) -> List[int]:
        """Frames played, waves, waits for memory, packets sent, refused; free memory: now, the
        least there was, the largest piece."""
        self.totals = []
        self.order("totals")
        assert self.turn(60, lambda: self.totals), f"no answer: {self.lines[-6:]}"
        return self.totals

    # ------------------------------------------------------------------ the home's network
    def _packet(self, p: bytes) -> None:
        to, by, what = p[:6], p[6:12], p[12:14]
        self.mac = by
        if what == b"\x08\x06":
            self.count["arp"] += 1
            asked = p[38:42]
            if p[20:22] == b"\0\1" and asked == ROUTER_IP:
                self.give(by + ROUTER_MAC + p[12:20] + b"\0\2" + ROUTER_MAC + asked + p[22:32])
            return
        assert what == b"\x08\x00" and p[23] == 17, f"a packet that nobody expects: {p[:40].hex()}"
        source, target = struct.unpack_from(">HH", p, 34)
        data = p[42:34 + struct.unpack_from(">H", p, 38)[0]]
        if target == 67:
            self.count["dhcp"] += 1
            self._address(data)
            return
        assert source == target == outpost.PORT, "it speaks only with the box"
        self.count["ear"] += 1
        whom = ".".join(str(b) for b in p[30:34])
        self._ear(data, whom)
        assert to == (EVERYBODY if whom == "192.0.2.255" else ROUTER_MAC)

    def _address(self, ask: bytes) -> None:
        kind = ask[ask.index(b"\x35\x01") + 2]
        if kind not in (1, 3):
            return
        reply = (b"\2\1\6\0" + ask[4:8] + bytes(8) + EAR_IP + ROUTER_IP + bytes(4)
                 + ask[28:44] + bytes(192) + b"\x63\x82\x53\x63"
                 + bytes((53, 1, 2 if kind == 1 else 5)) + b"\x36\x04" + ROUTER_IP
                 + b"\x33\x04" + struct.pack(">I", 86400) + b"\x01\x04" + NET
                 + b"\x03\x04" + ROUTER_IP + b"\xff")
        self.give(udp((ROUTER_IP, 67), (b"\xff" * 4, 68), reply, EVERYBODY))

    def give(self, packet: bytes) -> None:
        self.out += b"\xc5E" + struct.pack("<H", len(packet)) + packet

    def tell(self, packet: bytes, by: Tuple[bytes, int] = (ROUTER_IP, outpost.PORT)) -> None:
        """The box sends this to the ear."""
        if self.chance.random() >= self.lose:
            self.give(udp(by, (EAR_IP, outpost.PORT), packet, getattr(self, "mac", EVERYBODY)))

    # ------------------------------------------------------------------ the box
    def _rate(self) -> bytes:
        self.rate_at = time.monotonic() + 5
        return self.box.rate(**self.wants)     # type: ignore[arg-type]

    def _ear(self, data: bytes, whom: str) -> None:
        got = self.box.opens(data, round((time.monotonic() - self.begun) * 1000), whom)
        (self.waves if got.head.kind == outpost.WAVES else self.got).append(got)
        if not self.answers:
            return
        if got.head.kind == outpost.HELLO:
            if not self.box.ours:              # the same hello may have gone to two places
                self.tell(self.box.welcome())
                self.tell(self._rate())
                self._lists()
        elif got.head.kind == outpost.STATE and got.says.list != self.version:
            self._lists()
        elif got.head.kind == outpost.STATE and self.update and \
                got.says.program != self.update[0].program:
            self.tell(self.box.says(outpost.UPDATE, self.update[0]))
        elif got.head.kind == outpost.GIVE and self.update:
            u, data = self.update
            assert got.says.program == u.program
            for k in range(got.says.first, got.says.first + got.says.many):
                self.tell(self.box.says(outpost.PIECE, outpost.Piece(
                    u.program, k, data[k * u.piece:(k + 1) * u.piece])))

    def _lists(self) -> None:
        for part in self.box.lists(self.version, self.list):
            self.tell(part)

    # ------------------------------------------------------------------ what one wants to know
    def says(self, what: str) -> int:
        return sum(line["say"].startswith(what) for line in self.lines)

    def states(self) -> List[outpost.State]:
        return [g.says for g in self.got if g.head.kind in (outpost.HELLO, outpost.STATE)]

    def talks(self, seconds: float = 90) -> "Ear":
        """Wait until waves come."""
        n = len(self.waves)
        assert self.turn(seconds, lambda: len(self.waves) > n), \
            f"no waves: {self.lines[-5:]} {self.said[-600:]}"
        return self


def recording(seconds: float = 12.0, **more) -> Sequence["invented.tape.Frame"]:
    return invented.tape.everybody(seconds, **{"asked": 60, **more})


__all__ = ["Box", "Ear", "flash", "invented", "outpost", "recording", "settings"]
