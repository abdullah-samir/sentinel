# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Builds the stand-in, alone and with the addition, and makes flash pictures for the emulator.

PlatformIO builds the plain stand-in once and says every command it used. The variants (with
the addition, with a planted fault) are made with exactly these commands: the finished objects
of the plain build are linked again, so the "old firmware" in both programs is the same, byte
for byte, and a variant takes seconds. The way in from outside, through PlatformIO, is proven
separately (prove.py, "way in").

Everything is written into one folder outside of the project: ``ESP_GUARD_BENCH``, or
``~/.cache/esp-guard-bench``.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional, Sequence

HERE = Path(__file__).resolve().parent
STANDIN = HERE.parent / "standin"
GUARD = HERE.parents[1]                                      # deploy/esp-guard
BENCH = Path(os.environ.get("ESP_GUARD_BENCH") or Path.home() / ".cache/esp-guard-bench")
PACKAGES = Path(os.environ.get("PLATFORMIO_CORE_DIR") or Path.home() / ".platformio") / "packages"
TOOLS = PACKAGES / "toolchain-xtensa-esp-elf/bin"
LIBS = PACKAGES / "framework-arduinoespressif32-esp32s3-libs"
PARTITIONS = PACKAGES / "framework-arduinoespressif32/tools/partitions"
ESPTOOL = PACKAGES / "tool-esptool/esptool"

FLASH_SIZE = 8 * 1024 * 1024
APP0, APP1, SWITCH = 0x10000, 0x340000, 0xE000


def tool(name: str, *args: object) -> str:
    """A program of the chip's compiler; its text."""
    return subprocess.run([str(TOOLS / f"xtensa-esp32s3-elf-{name}"), *map(str, args)], check=True,
                          capture_output=True, text=True, errors="replace").stdout


def run(command: Sequence[str], log: Path, **kw) -> None:
    """Run it with low priority, keep what it says in ``log``, stop with its end on a fault."""
    with log.open("w") as out:
        done = subprocess.run(["nice", "-n", "15", *command], stdout=out,
                              stderr=subprocess.STDOUT, **kw)
    if done.returncode:
        raise SystemExit(f"{Path(command[0]).name} failed, see {log}:\n"
                         + "\n".join(log.read_text(errors="replace").splitlines()[-25:]))


# --------------------------------------------------------------------------- #
# the plain stand-in, through PlatformIO
# --------------------------------------------------------------------------- #
class Plain:
    """The stand-in as PlatformIO builds it. ``air``: with the invented radio (for the
    emulator), else with the real Wi-Fi library (to look at, not to run)."""

    def __init__(self, air: bool = True) -> None:
        self.air = air
        self.folder = BENCH / ("air" if air else "real")
        self.out = self.folder / "build/standin"

    def environment(self, **more: str) -> Dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PLATFORMIO_")
               or k == "PLATFORMIO_CORE_DIR"}
        env.update(PLATFORMIO_WORKSPACE_DIR=str(self.folder), PLATFORMIO_NO_ANSI="true",
                   PLATFORMIO_BUILD_DIR=str(self.folder / "build"),
                   PLATFORMIO_SETTING_ENABLE_TELEMETRY="no",
                   PLATFORMIO_DISABLE_UPGRADE_CHECK="true", PYTHONDONTWRITEBYTECODE="1")
        if self.air:
            env["PLATFORMIO_BUILD_SRC_FLAGS"] = "-DBENCH_AIR=1"
        env.update(more)
        return env

    def pio(self, log: str, **more: str) -> str:
        """One ``pio run`` of the stand-in; the text it wrote."""
        self.folder.mkdir(parents=True, exist_ok=True)
        pio = shutil.which("pio") or str(Path.home() / ".local/bin/pio")
        run([pio, "run", "-v", "-d", str(STANDIN), "-e", "standin", "-t", "buildprog", "-j", "2",
             "--disable-auto-clean"], self.folder / log, env=self.environment(**more))
        return (self.folder / log).read_text(errors="replace")

    def build(self) -> "Plain":
        """Up to date afterwards. The first time it takes some minutes."""
        self.folder.mkdir(parents=True, exist_ok=True)
        with (self.folder / "lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            known = self.folder / "commands.json"
            if not known.exists():             # the commands are said only for what is made anew
                for old in [*self.out.glob("src/*.o"), self.out / "firmware.elf"]:
                    old.unlink(missing_ok=True)
            said = self.pio("plain.log")
            if not known.exists():
                compiled = re.search(r"^xtensa-esp32s3-elf-g\+\+ -o \S*/src/main\.cpp\.o .*$",
                                     said, re.M)
                linked = re.search(r"^xtensa-esp32s3-elf-g\+\+ -o \S*firmware\.elf .*$", said, re.M)
                if not compiled or not linked:
                    raise SystemExit("PlatformIO did not say its commands, see "
                                     f"{self.folder}/plain.log")
                known.write_text(json.dumps({"compile": shlex.split(compiled.group()),
                                             "link": shlex.split(linked.group())}))
            self.commands = json.loads(known.read_text())
        return self

    def kept(self, name: str) -> Path:
        """A copy of the program that was just built: the next build overwrites it."""
        folder = self.folder / name
        folder.mkdir(parents=True, exist_ok=True)
        for file in ("firmware.elf", "firmware.map", "firmware.bin"):
            shutil.copyfile(self.out / file, folder / file)
        return folder

    def joined(self) -> "Joined":
        """The same project once more in the same build folder, joined with the addition the way
        the kit does it: from outside, through PlatformIO, with the proof before and after."""
        before = _digest(STANDIN)
        if (self.out / "guard").exists():      # ours from the last time: "before" is without it
            shutil.rmtree(self.out / "guard")
        plain = self.build().kept("plain")
        check = [sys.executable, "-B", str(GUARD / "join/check.py")]
        notes = self.folder / "parts.json"
        run([*check, "parts", str(self.out), str(notes)], self.folder / "parts.log")
        self.pio("joined.log", PLATFORMIO_EXTRA_SCRIPTS=f"post:{GUARD / 'join/join.py'}")
        proof = subprocess.run([*check, "prove", str(self.out), "--before", str(notes)],
                               capture_output=True, text=True)
        folder = self.kept("joined")
        shutil.copytree(self.out / "guard", folder / "guard", dirs_exist_ok=True)
        return Joined(self, plain, folder, proof.returncode, proof.stdout + proof.stderr,
                      _digest(STANDIN) == before)

    # ----------------------------------------------------------------------- #
    def compile(self, source: Path, to: Path, flags: Iterable[str] = ()) -> Path:
        """One more file, with the very options that the stand-in's own files got."""
        to.parent.mkdir(parents=True, exist_ok=True)
        words = list(self.commands["compile"])
        words[0] = str(TOOLS / words[0])
        words[words.index("-o") + 1] = str(to)
        words[-1] = str(source)
        run([*words[:-1], "-fstack-usage", *flags, words[-1]], to.with_suffix(".log"), cwd=STANDIN)
        return to

    def link(self, to: Path, objects: Sequence[Path] = (), wrapped: Sequence[str] = ()) -> Path:
        """The same objects of the stand-in and the framework, and ours."""
        to.mkdir(parents=True, exist_ok=True)
        words = list(self.commands["link"])
        words[0] = str(TOOLS / words[0])
        words[words.index("-o") + 1] = str(to / "firmware.elf")
        words = [f"-Wl,-Map={to / 'firmware.map'}" if w.startswith("-Wl,-Map=") else w
                 for w in words]
        words += [f"-Wl,--wrap={n}" for n in wrapped] + [str(o) for o in objects]
        run(words, to / "link.log", cwd=STANDIN)
        return to / "firmware.elf"


@dataclass
class Joined:
    """The stand-in with the addition, and what the proof of the joints said about it."""
    base: Plain
    plain: Path                        # folder of the program without the addition
    folder: Path                       # ... and with it
    code: int                          # check.py: 0 = every joint holds
    said: str
    untouched: bool                    # the project's folder is byte for byte as before

    def variant(self, name: str, source: Path) -> Path:
        """The same program with another ``guard.cpp`` (a planted fault): its folder."""
        to = self.base.folder / "variants" / name
        to.mkdir(parents=True, exist_ok=True)
        part = to / "guard.o"
        flags = "@" + str(self.folder / "guard/flags")
        run([str(TOOLS / "xtensa-esp32s3-elf-g++"), "-c", "-o", str(part), flags,
             "-Wno-error", str(source)], to / "compile.log")
        self.base.link(to, [part], (GUARD / "join/names.txt").read_text().split())
        return to


def _digest(folder: Path) -> str:
    whole = hashlib.sha256()
    for file in sorted(folder.rglob("*")):
        whole.update(str(file.relative_to(folder)).encode())
        if file.is_file():
            whole.update(file.read_bytes())
    return whole.hexdigest()


# --------------------------------------------------------------------------- #
# flash pictures
# --------------------------------------------------------------------------- #
def _image(elf: Path, out: Path, *more: str) -> bytes:
    run([str(ESPTOOL), "--chip", "esp32s3", "elf2image", "--flash-mode", "dio", "--flash-freq",
         "80m", "--flash-size", "8MB", *more, "-o", str(out), str(elf)], out.with_suffix(".log"))
    return out.read_bytes()


def picture(folder: Path, second: Optional[Path] = None, switch: Optional[bytes] = None) -> Path:
    """What is on an 8 MB chip with this program (and, if given, a second one in the second
    place). ``switch``: another ``otadata`` block than the usual "start the first one"."""
    elf = folder / "firmware.elf"
    flash = bytearray(b"\xff" * FLASH_SIZE)
    boot = _image(LIBS / "bin/bootloader_dio_80m.elf", folder / "boot.bin")
    run([sys.executable, "-I",
         str(PACKAGES / "framework-arduinoespressif32/tools/gen_esp32part.py"), "-q",
         str(PARTITIONS / "default_8MB.csv"), str(folder / "table.bin")], folder / "table.log")
    parts = {0: boot, 0x8000: (folder / "table.bin").read_bytes(),
             SWITCH: switch or (PARTITIONS / "boot_app0.bin").read_bytes(),
             APP0: _image(elf, folder / "program.bin", "--elf-sha256-offset", "0xb0")}
    if second:
        parts[APP1] = _image(second / "firmware.elf", folder / "second.bin",
                             "--elf-sha256-offset", "0xb0")
    for at, data in parts.items():
        flash[at:at + len(data)] = data
    out = folder / "firmware.flash"
    out.write_bytes(flash)
    return out


def sizes(elf: Path) -> Dict[str, int]:
    """Bytes per section of the finished program."""
    rows = (line.split() for line in tool("size", "-A", elf).splitlines())
    return {r[0]: int(r[1]) for r in rows if len(r) == 3 and r[1].isdigit()}


def stack_use(folder: Path) -> Dict[str, int]:
    """Our functions and the stack each one takes for itself."""
    out: Dict[str, int] = {}
    for file in folder.glob("**/*.su"):
        for line in file.read_text().splitlines():
            where, size, _ = line.rsplit("\t", 2)
            name = where.split(":", 3)[-1]
            out[name] = max(out.get(name, 0), int(size))
    return out


