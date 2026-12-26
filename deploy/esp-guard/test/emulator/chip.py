# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The emulated board, behind a line that is as slow as the real one.

Espressif's emulator runs the real program of the chip: both cores, FreeRTOS, the UART driver,
flash, restarts, crash reports. It has no radio, no native USB and no real time. Its UART keeps
a byte back while nobody takes it; so a reader that takes 11.52 bytes a millisecond makes the
chip feel 115200 baud: a full queue and waiting tasks. Without that brake nothing ever waits.

Judge what a run says by content and order, never by its time: the emulated clock runs slower
or faster with the load of the Pi.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, List, Optional, Sequence

from build import BENCH, FLASH_SIZE

EMULATOR = BENCH / "emulator"
QEMU = EMULATOR / "qemu/bin/qemu-system-xtensa"
LINE = 11520.0                         # bytes a second at 115200 baud
NO_BRAKE = 1e9
SCENE_AT, SCENE_ROOM = 0x7E0000, 256
TAPE_AT, TAPE_ROOM = 0x670000, 0x170000
BOOTED = b'"fw":"stand-in"}'

# Files that change all the time belong into memory and not onto the SD card.
MEMORY = "/dev/shm" if os.access("/dev/shm", os.W_OK) else None


class NoStart(RuntimeError):
    pass


def end_cleanly() -> None:
    """When this program is stopped (SIGTERM), the emulator ends too and its folder goes."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))


def ready() -> str:
    """Why the emulator cannot be used, "" when it can."""
    return "" if QEMU.exists() else f"no emulator in {EMULATOR}: run get-emulator.sh first"


def command(image: Path, *more: str) -> List[str]:
    return [*(["nice", "-n", "11"] if os.nice(0) < 11 else []), str(QEMU), "-M", "esp32s3",
            "-nic", "none", "-display", "none", "-monitor", "none", "-drive",
            f"file={image},if=mtd,format=raw", *more]


def environment() -> dict:
    return dict(os.environ, LD_LIBRARY_PATH=str(EMULATOR / "lib"))


def prepared(flash: Path, folder: Path, scene: str, tape: bytes) -> Path:
    """A copy of the flash picture with this scene and this recording in it."""
    if len(scene) + 8 > SCENE_ROOM or len(tape) > TAPE_ROOM:
        raise ValueError("the scene or the recording is too long")
    image = folder / "flash"
    shutil.copyfile(flash, image)
    with image.open("r+b") as f:
        f.seek(SCENE_AT)
        f.write((f"scene {scene} ".encode() if scene else b"").ljust(SCENE_ROOM, b"\0"))
        if tape:
            f.seek(TAPE_AT)
            f.write(tape)
    return image


class Chip:
    """One board. Use it with ``with``: the emulator must not outlive a test that fails."""

    def __init__(self, flash: Path, scene: str = "", tape: bytes = b"", speed: float = LINE,
                 options: Sequence[str] = ()) -> None:
        self.speed, self.options = speed, list(options)
        self.out = bytearray()             # everything the board has said
        self.waiting = bytearray()         # typed, not yet taken by the board
        self.folder = Path(tempfile.mkdtemp(prefix="esp-guard-", dir=MEMORY))
        self.image = prepared(flash, self.folder, scene, tape)
        self.before = self.image.read_bytes()
        self.process: Optional[subprocess.Popen] = None

    def __enter__(self) -> "Chip":
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        theirs.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        ours.setblocking(False)
        self.sock = ours
        self.errors = (self.folder / "errors").open("wb")
        self.process = subprocess.Popen(
            command(self.image, "-chardev", f"socket,id=u0,fd={theirs.fileno()}", "-serial",
                    "chardev:u0", *self.options),
            env=environment(), pass_fds=[theirs.fileno()], stdin=subprocess.DEVNULL,
            stdout=self.errors, stderr=self.errors)
        theirs.close()
        self.last, self.credit = time.monotonic(), 0.0
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()
        shutil.rmtree(self.folder)

    # ----------------------------------------------------------------------- #
    def turn(self, seconds: float, until: bytes = b"", since: Optional[int] = None) -> bool:
        """Let it run: take what the line could carry in this time. Ends early when ``until``
        was said (after byte ``since``, else from now on). True: said, or nothing was asked."""
        end = time.monotonic() + seconds
        start = max(0, len(self.out) - len(until)) if since is None else since
        while time.monotonic() < end:
            now = time.monotonic()
            # an idle line saves nothing up
            self.credit = min(self.credit + (now - self.last) * self.speed, 256.0)
            self.last = now
            if self.credit >= 1:
                try:
                    data = self.sock.recv(int(self.credit) if self.speed < NO_BRAKE else 65536)
                    if not data:
                        return False       # the emulator has ended
                    self.out += data
                    self.credit -= len(data)
                except BlockingIOError:
                    self.credit = min(self.credit, 12.0)
            if self.waiting:
                try:
                    del self.waiting[:self.sock.send(self.waiting[:16])]
                except BlockingIOError:
                    pass
            if until and self.out.find(until, start) >= 0:
                return True
            time.sleep(0.001)
        return not until

    def say(self, data: bytes) -> None:
        self.waiting += data

    def ask(self, line: bytes, until: bytes, seconds: float = 60.0) -> bool:
        """Type a line and wait for these words."""
        at = len(self.out)
        self.say(line + b"\n")
        return self.turn(seconds, until, at)

    def boot(self, seconds: float = 90.0) -> "Chip":
        if not self.turn(seconds, BOOTED, 0):
            raise NoStart(f"no start: {bytes(self.out[-300:])!r} {self.complaints()[-300:]}")
        return self

    def stop(self) -> bytes:
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None
            self.sock.close()
            self.errors.close()
        return bytes(self.out)

    # ----------------------------------------------------------------------- #
    def complaints(self) -> str:
        return (self.folder / "errors").read_text(errors="replace")

    @property
    def starts(self) -> int:
        return self.out.count(b"ESP-ROM:")

    def changed(self) -> List[int]:
        """Which 4 KB blocks of the flash are not as before the start (after ``stop``)."""
        now = self.image.read_bytes()
        return [at for at in range(0, FLASH_SIZE, 4096)
                if now[at:at + 4096] != self.before[at:at + 4096]]


@contextmanager
def on_a_port(flash: Path, scene: str, tape: bytes = b"") -> Iterator[str]:
    """The board behind a serial port of its own (a pseudo-terminal): its name. For programs
    that open a port themselves, as Sentinel's bridge does. No brake in this one."""
    with tempfile.TemporaryDirectory(prefix="esp-guard-", dir=MEMORY) as folder:
        image = prepared(flash, Path(folder), scene, tape)
        board = subprocess.Popen(command(image, "-serial", "pty"), env=environment(),
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True)
        try:
            for line in board.stdout:          # "char device redirected to /dev/pts/3 ..."
                found = re.search(r"/dev/pts/\d+", line)
                if found:
                    yield found.group()
                    return
            raise NoStart("the emulator names no port")
        finally:
            board.terminate()
            board.wait(10)


def lines(text: bytes, kind: str) -> List[bytes]:
    """The whole lines of this kind."""
    return re.findall(rb'^\{"t":"' + kind.encode() + rb'"[^\n]*\}(?=\r?\n)', text, re.M)
