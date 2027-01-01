#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The proof that the addition was joined rightly, read from the finished program.

    check.py parts BUILD_DIR OUT.json                            the project was built as it is
    check.py prove BUILD_DIR --before OUT.json [--private FILE]  it was built again with join.py

Exit 0: every joint holds, the program may be written to the board. 1: something does not hold.
2: could not look. 1 and 2 both mean: do not write it. Whatever is not understood here ends as
1 or 2, never as 0.

Standard output names only our own functions and numbers. Everything that names a file or a
function of the project goes into the --private file; OUT.json is private too.

How a joint is proven. The linker's option --wrap sends every use of a function to us, but it says
nothing when it misses one. So two witnesses that know nothing of each other must agree:
  the words   the linker's cross reference table: which file names which function;
  the code    every call, jump, stored address and data word of the finished program that leads to
              the real function must lie inside our own object.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from bisect import bisect_right
from collections.abc import Iterator
from pathlib import Path

HERE = Path(__file__).resolve().parent
MEMORY_MOST = 12544         # bytes of fixed memory that the addition may take: half of it is the
#                             code that has to lie in the internal memory
JOINT_STACK_MOST = 64       # bytes that lie under the old program's own call
CALLBACK_STACK_MOST = 350   # bytes on the deepest way through our part inside the Wi-Fi task
CALLBACKS = ("on_frame", "on_wave")
# These run when the system gives up. The flash may be switched off then.
FALLEN, GIVES_UP = "fell", ("__wrap_panicHandler", "__wrap_xt_unhandled_exception")
IN_THE_INTERRUPT = "__wrap_lmacProcessRxSucData"    # of Wi-Fi, for each frame
# Stands in the library's table and sees every block before the library does. It hands it on to the
# first of these or gives it back with the second, and waits a moment with the third.
LOOK, HANDS_TO = "before_it_is_taken", ("wDev_ProcessRxSucData", "wDev_DiscardFrame", "esp_rom_delay_us")
# A frame must never wait for the flash. The one way that may lead there: a flood, and the brake.
RARE = "brake"
ROM_CODE = ("memcpy", "memset")     # of the chip's own code; it lies in the chip itself
INSIDE = ((0x40000000, 0x40060000), (0x40370000, 0x403E0000))   # code: the chip's own, internal
FLASH = ((0x3C000000, 0x3E000000), (0x42000000, 0x44000000))    # seen as data, seen as code
OTHER_JOINTS = ("file_write",)  # stands in the system's table of files, so it has no __wrap_ name
# Without these two the addition never starts or never hears a command.
MUST_BE_USED = ("app_main", "uart_read_bytes")
FIXED = (".dram0.data", ".dram0.bss", ".noinit", ".iram0.text", ".iram0.data", ".iram0.bss")
UNWIND = (".eh_frame", ".eh_frame_hdr", ".gcc_except_table")  # name every function, call none
# What our object must not ask for: memory by the way, printing, ending things, sending, changing
# the radio, writing to the flash.
NEVER = re.compile(
    r"malloc|calloc|realloc|free|strdup|_Zn[aw].*|_Zd[al].*"
    r"|\w*printf\w*|puts|putchar|fputs|fwrite|write|esp_log\w*|ets_\w*"
    r"|vTaskDelete|abort|exit|esp_restart\w*|esp_deep_sleep\w*"
    r"|esp_wifi_(?!get_)\w*|esp_now_\w*|esp_netif_\w*|esp_event_\w*|lwip_\w*"
    r"|uart_(?!is_|get_|(?:wait_tx_done|set_baudrate)$)\w*|spi_\w*|gpio_\w*"
    r"|nvs_\w*|esp_partition_(write|erase)\w*|esp_flash_\w*"
    r"|esp_ota_(begin|write|end|abort|set_boot|mark_app_invalid)\w*"
    # waits without an end, with the interrupts off, for a sensor that may never answer
    r"|temp_sensor_get_raw_value|temperature_sensor_(?!power_)\w*")
LTO = "the project uses link time optimisation, with it calls can pass our joints without a trace"
Places = dict[str, list[tuple[int, str]]]   # function -> (address, name of what lies there)


class CannotLook(Exception):
    """Something needed for the proof is missing or is not what was examined."""


class Program:
    """The finished program (ELF, 32 bit, little endian): its sections and its names."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.raw = path.read_bytes()
        if self.raw[:6] != b"\x7fELF\x01\x01":
            raise CannotLook("this is not a program for the board")
        table, = struct.unpack_from("<I", self.raw, 32)
        size, count, names = struct.unpack_from("<HHH", self.raw, 46)
        heads = [struct.unpack_from("<10I", self.raw, table + i * size) for i in range(count)]
        self.sections = {self._text(heads[names][4] + h[0]): h for h in heads}
        self.names: dict[str, tuple[int, int]] = {}  # global: address, 1 variable or 2 function
        self.functions: list[tuple[int, str]] = []   # address, name: those of one file only too
        self.labels: list[int] = []     # every other named place: some are code, some only marks
        self.needs: list[str] = []      # global names that somebody else must bring
        symbols = self.sections.get(".symtab")
        if not symbols:
            raise CannotLook("the program has no table of names")
        letters = heads[symbols[6]][4]
        for at, value, _, info, _, where in struct.iter_unpack("<IIIBBH", self._body(symbols)):
            name, everybody, kind = self._text(letters + at), info >> 4, info & 15
            if not where:
                if everybody:
                    self.needs.append(name)
                continue
            if everybody:
                self.names[name] = (value, kind)
            if kind == 2:
                self.functions.append((value, name))
            else:
                self.labels.append(value)
        self.functions.sort()

    def _text(self, at: int) -> str:
        return self.raw[at:self.raw.index(b"\0", at)].decode("utf-8", "replace")

    def _body(self, head: tuple[int, ...]) -> bytes:
        # Kind 8 takes room on the chip and has no bytes in the file.
        return b"" if head[1] == 8 else self.raw[head[4]:head[4] + head[5]]

    def bodies(self, code: bool) -> Iterator[tuple[str, int, bytes]]:
        """(name, address, bytes) of what is loaded onto the chip: the code, or all the rest."""
        for name, head in self.sections.items():
            if head[2] & 2 and bool(head[2] & 4) == code and name not in UNWIND:
                yield name, head[3], self._body(head)

    def function_at(self, address: int) -> str:
        i = bisect_right(self.functions, (address, "\uffff")) - 1
        return self.functions[i][1] if i >= 0 else ""

    def fixed_memory(self) -> int:
        return sum(self.sections[n][5] for n in FIXED if n in self.sections)


class LinkMap:
    """What the linker wrote about its work: what it read, where each piece went, who names what."""

    def __init__(self, path: Path) -> None:
        self.files: list[str] = []                      # in the order of the linker
        self.places: list[tuple[int, int, str]] = []    # start, end, file
        self.table: dict[str, list[str]] = {}           # name -> files, the one that has it first
        self.lto = False
        part = name = ""
        with path.open(encoding="utf-8", errors="replace") as lines:
            for line in lines:
                self.lto = self.lto or ".ltrans" in line or "symbol from plugin" in line
                if line.startswith(("Linker script and memory map", "Cross Reference Table")):
                    part = line[0]
                elif part == "L":
                    self._place(line)
                elif part == "C" and line.strip() and not line.startswith("Symbol "):
                    if line[0] != " ":
                        name, _, line = line.partition(" ")
                        name = name.strip()
                        self.table.setdefault(name, [])
                    if line.strip():
                        self.table[name].append(line.strip())
        if not self.places or not self.table:
            raise CannotLook("the linker's report is not complete")
        self.places.sort()
        self._starts = [p[0] for p in self.places]

    def _place(self, line: str) -> None:
        if line.startswith("LOAD "):
            self.files.append(line[5:].strip())
            return
        found = re.match(r"\s(?:\S+)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+) (\S.*)$", line)
        if not found:
            return
        start, size = int(found[1], 16), int(found[2], 16)
        if size and start >= 0x3C000000:  # what lies below are notes for a debugger
            self.places.append((start, start + size, found[3].strip()))

    def owner(self, address: int) -> str:
        """The file whose piece lies at this address, "" for none."""
        return self.piece(address)[2]

    def piece(self, address: int) -> tuple[int, int, str]:
        """(start, end, file) of what lies at this address."""
        i = bisect_right(self._starts, address) - 1
        return self.places[i] if i >= 0 and address < self.places[i][1] else (0, 0, "")


# --- the code ---------------------------------------------------------------------------------
# The disassembler is no witness here: behind filling bytes it loses its step and shows real calls
# as something else, and it takes whole libraries for data. In a small program of 690 KB it showed
# 4,590 of 11,000 calls, jumps and loads. So the code is read here, for one question only: who
# leads to a wanted address?

# Length of an instruction by the last four bits of its first byte.
LENGTH = (3, 3, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 4, 4)


def signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) else value


def jump_target(word: int, at: int) -> int | None:
    """Where the jump inside a function that begins with these three bytes goes; None: no jump."""
    kind, form, more = word & 15, word >> 4 & 3, word >> 6 & 3
    if kind == 6 and form == 0:                             # j
        return at + 4 + signed(word >> 6, 18)
    if kind == 6 and form == 1:                             # beqz, bnez, bltz, bgez
        return at + 4 + signed(word >> 12, 12)
    if kind == 6 and form == 3 and more == 1 and word >> 12 & 15 > 1:
        return at + 4 + (word >> 16)                        # loop, loopnez, loopgtz: only forward
    if kind == 7 or kind == 6 and (form == 2 or more > 0):  # all that compare; bt, bf
        return at + 4 + signed(word >> 16, 8)
    if kind == 12 and word & 128:                           # beqz.n, bnez.n: only forward
        return at + 4 + (word & 48) + (word >> 12 & 15)
    return None


def ends_here(word: int) -> bool:
    """j, jx, ret, retw, ret.n, retw.n: what comes next is reached from elsewhere."""
    return (word & 63 == 6 or word & 0xFFFF in (0xF00D, 0xF01D)
            or word & 0xFFF00F == 0 and word >> 6 & 3 == 2)


def instructions(program: Program, base: int, data: bytes) -> bytearray:
    """For each byte: 2 = an instruction begins here, whoever follows a function from its start
    comes by; 1 = one may begin here: read on behind an end, perhaps behind filling bytes, or from
    another mark (nobody is seen to come by, or it is no code at all); 0 = none."""
    seen = bytearray(len(data))
    todo = [a - base for a, _ in program.functions if 0 <= a - base < len(data)]
    ends = [a - base for a in program.labels if 0 <= a - base < len(data)]
    for mark in (2, 1):
        while todo:
            i = todo.pop()
            while i + 2 < len(data) and not seen[i]:
                seen[i] = mark
                word = data[i] | data[i + 1] << 8 | data[i + 2] << 16
                target = jump_target(word, base + i)
                if target is not None and 0 <= target - base < len(data):
                    todo.append(target - base)
                i += LENGTH[word & 15]
                if ends_here(word):
                    ends.append(i)
                    if mark == 2:
                        break
        todo = [i + fill for i in ends for fill in range(4) if data[i:i + fill] == bytes(fill)]
    return seen


def words(base: int, data: bytes) -> Iterator[tuple[int, int]]:
    """(address, value) of every whole word."""
    first = -base % 4
    whole = struct.iter_unpack("<I", data[first:first + (len(data) - first) // 4 * 4])
    return ((base + first + 4 * i, word) for i, (word,) in enumerate(whole))


def pointers(program: Program, wanted: dict[int, str]) -> tuple[Places, Places]:
    """Wanted function -> the places that lead to it, twice: the sure ones, and those whose bytes
    read as a call while nobody is seen to come by there."""
    sure: Places = {n: [] for n in wanted.values()}
    perhaps: Places = {n: [] for n in wanted.values()}
    code = [(base, data, instructions(program, base, data))
            for _, base, data in program.bodies(code=True)]
    # Words between the code that hold a wanted address. Where a 2 stands are instructions.
    constants = {at: wanted[word] for base, data, seen in code for at, word in words(base, data)
                 if word in wanted and 2 not in seen[at - base:at - base + 4]}
    loaded = set()
    for base, data, seen in code:
        for i in range(len(data) - 2):
            kind, at = data[i] & 15, base + i
            if kind != 5 and kind != 1 and data[i] & 63 != 6:
                continue
            word = data[i] | data[i + 1] << 8 | data[i + 2] << 16
            constant = (at + 3 & ~3) + ((word >> 8) - 65536) * 4
            if kind == 1:                                   # l32r: loads a constant
                name = constants.get(constant)
            elif kind == 5:                                 # call0, call4, call8, call12
                name = wanted.get((at & ~3) + 4 + signed(word >> 6, 18) * 4)
            else:                                           # j
                name = wanted.get(at + 4 + signed(word >> 6, 18))
            if name:
                (sure if seen[i] == 2 else perhaps)[name].append((at, program.function_at(at)))
                if kind == 1 and seen[i]:
                    loaded.add(constant)
    for at, name in constants.items():
        if at not in loaded:  # nobody seems to load it: then somebody does whom we do not see
            sure[name].append((at, "a constant in the code"))
    for section, base, data in program.bodies(code=False):
        for at, word in words(base, data):
            if word in wanted:
                sure[wanted[word]].append((at, "data " + section))
    return sure, perhaps


# --- the way of a frame -------------------------------------------------------------------------

def within(address: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(start <= address < end for start, end in ranges)


def plain(name: str) -> str:
    """on_frame, whatever the compiler made of it: _ZN12_GLOBAL__N_18on_frameEPv27wifi..."""
    found = re.search(r"\d([a-z_]+)E", name)
    return found[1] if found else name.partition("$")[0].partition(".")[0]


class Way:
    """Every instruction that can run when the driver calls one of our callbacks, followed from
    its start through all jumps and calls. `faults` says what would wait for the flash, `details`
    the same with the names of everybody else."""

    def __init__(self, program: Program, link: LinkMap, ours: str, starts: list[int],
                 rare: list[int]) -> None:
        self.program, self.link, self.ours, self.rare = program, link, ours, rare
        self.code = [(base, data) for _, base, data in program.bodies(code=True)]
        # A project may bring its own memcpy: then that name leads elsewhere, and is followed.
        self.own_rom = {program.names[n][0] for n in ROM_CODE if n in program.names
                        and within(program.names[n][0], INSIDE[:1])}
        self.seen: set[int] = set()
        self.functions = set(starts)        # where each function begins that is called
        self.blind: set[int] = set()        # functions with a call whose goal is in a register
        self.faults: list[str] = []
        self.details: list[str] = []
        self.todo = [(at, at) for at in starts]
        while self.todo:
            self._follow(*self.todo.pop())

    def _name(self, at: int) -> str:
        """Only what is ours has a name here."""
        if self.link.owner(at) == self.ours:
            return plain(self.program.function_at(at))
        return "something that is not ours"

    def _fault(self, start: int, does: str, at: int) -> None:
        self.faults.append(f"{self._name(start)} {does}")
        self.details.append(f"{self.program.function_at(start)} {does}: {at:#x} "
                            f"{self.program.function_at(at)}")

    def _word(self, at: int, least: int) -> int:
        """Four bytes from there on. At least so many of them must exist, for the others zeros
        stand in: a piece of code may end with an instruction of two bytes."""
        for base, data in self.code:
            if base <= at and at + least <= base + len(data):
                return int.from_bytes(data[at - base:at - base + 4], "little")
        raise CannotLook("the way of a frame leaves the program")

    def _goes_to(self, at: int, start: int) -> None:
        """A call, or the address of a function: it will be called."""
        if at in self.rare or at in self.own_rom:
            return
        if not within(at, INSIDE[1:]):
            where = "the flash" if within(at, FLASH) else "a place that was not examined"
            self._fault(start, f"goes to {self._name(at)} in {where}", at)
        elif at not in self.functions:
            self.functions.add(at)
            self.todo.append((at, at))

    def _follow(self, at: int, start: int) -> None:
        while at not in self.seen:
            self.seen.add(at)
            if not within(at, INSIDE):
                self._fault(start, "lies in the flash", at)
                return
            word = self._word(at, 2) & 0xFFFFFF
            kind = word & 15
            if kind == 5:                                   # call0, call4, call8, call12
                self._goes_to((at & ~3) + 4 + signed(word >> 6, 18) * 4, start)
            elif kind == 1:                                 # l32r: loads a constant
                self._constant((at + 3 & ~3) + ((word >> 8) - 65536) * 4, start)
            elif word & 0xFFF0CF == 0xC0 or word & 0xFFF0FF == 0xA0:    # callx..., jx
                self.blind.add(start)
            target = jump_target(word, at)
            if target is not None:
                self.todo.append((target, start))
            if ends_here(word):
                return
            at += LENGTH[kind]

    def _constant(self, at: int, start: int) -> None:
        if not within(at, INSIDE):
            self._fault(start, "loads a constant that lies in the flash", at)
            return
        value = self._word(at, 4)
        if within(value, (*INSIDE, FLASH[1])):
            self._goes_to(value, start)
        elif within(value, FLASH):
            self._fault(start, "uses something in the flash", value)
        elif self.link.owner(value) == self.ours:
            first, end, _ = self.link.piece(value)      # a variable: does it name the flash?
            for _, base, data in self.program.bodies(code=False):
                for _, word in words(first, data[first - base:end - base] if first >= base else b""):
                    if within(word, FLASH):
                        self._fault(start, "uses a variable that leads into the flash", word)


# --- our own object ---------------------------------------------------------------------------

def stacks(graph: str) -> tuple[dict[str, int], dict[str, int], list[str]]:
    """From the compiler's own drawing of our object: (function -> its stack, function -> the
    deepest way from it through our part, functions whose stack has no fixed size)."""
    own: dict[str, int] = {}        # by the full title, which exists once
    short: dict[str, str] = {}
    unknown = []
    for title, label in re.findall(r'node: \{ title: "([^"]+)" label: "([^"]*)"', graph):
        size = re.search(r"\\n(\d+) bytes \(([^)]*)\)", label)
        if not size:
            continue                # a function of the system
        own[title] = int(size[1])
        # "void {anonymous}::on_frame(void*, int)\nguard.cpp:..."; in C only the bare name
        short[title] = (re.findall(r"\w+(?=\()", label) or [label.partition("\\n")[0]])[0]
        if size[2] != "static":
            unknown.append(short[title])
    ways: dict[str, set[str]] = {}
    for start, end in re.findall(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', graph):
        ways.setdefault(start, set()).add(end)
    deep: dict[str, int] = {}

    def depth(title: str, above: tuple[str, ...]) -> int:
        if title in above:
            unknown.append(f"{short.get(title, 'one')} calls itself")
            return 0
        if title not in deep:
            below = [depth(t, (*above, title)) for t in ways.get(title, ())]
            deep[title] = own.get(title, 0) + max(below, default=0)
        return deep[title]

    one: dict[str, int] = {}
    whole: dict[str, int] = {}
    for title, name in short.items():       # two functions of one name: the bigger one counts
        one[name] = max(one.get(name, 0), own[title])
        whole[name] = max(whole.get(name, 0), depth(title, ()))
    return one, whole, unknown


def goes_blindly(graph: str, starts: tuple[str, ...] = CALLBACKS) -> set[str]:
    """Our functions on the way of a frame that call something whose address stands only in a
    register, by the compiler's drawing: it has one box for all of these goals, and a line to it
    for each call. One such call is right: on_frame hands the frame to the old program's own
    callback."""
    ways: dict[str, set[str]] = {}
    calls: list[str] = []
    for start, end in re.findall(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', graph):
        ways.setdefault(start, set()).add(end)
        if end == "__indirect_call":
            calls.append(start)

    def name(title: str) -> str:            # "...guard.cpp:_ZN12_GLOBAL__N_18on_frameE..."
        return plain(title.rpartition(":")[2])

    todo = [t for t in ways if name(t) in starts]
    seen: set[str] = set()
    while todo:
        title = todo.pop()
        if title not in seen and name(title) != RARE:
            seen.add(title)
            todo += ways.get(title, ())
    return {name(t) for t in seen if calls.count(t) > (name(t) == CALLBACKS[0])}


# --- the files --------------------------------------------------------------------------------

def checksum(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def real_path(build: Path, name: str) -> Path:
    """The linker names files from the project's folder: that is the build folder or above it."""
    for base in (build, *build.parents):
        if (base / name).exists():
            return base / name
    raise CannotLook("a file that the linker read is gone")


def objects(build: Path) -> dict[str, str]:
    return {str(p.relative_to(build)): checksum(p) for p in sorted(build.rglob("*"))
            if p.suffix in (".o", ".a") and p.is_file()}


def linked(build: Path, link: LinkMap) -> dict[str, str]:
    """What the program is made of besides the build folder: the framework's libraries."""
    paths = {Path(os.path.normpath(real_path(build, f))) for f in link.files}
    return {str(p): checksum(p) for p in sorted(paths) if not p.is_relative_to(build)}


def homes(program: Program, link: LinkMap) -> dict[str, str]:
    """Each global function and variable -> the file it was taken from."""
    return {n: link.owner(value) for n, (value, kind) in program.names.items() if kind in (1, 2)}


def parts(build: Path) -> dict:
    """Everything about the program as it is without us that `prove` compares with."""
    programs = [p for p in build.glob("*.elf") if p.with_suffix(".map").exists()]
    if not programs:
        raise CannotLook("there is no finished program in this folder")
    path = max(programs, key=lambda p: p.stat().st_mtime)
    program, link = Program(path), LinkMap(path.with_suffix(".map"))
    if link.lto:
        raise CannotLook(LTO)
    return {"objects": objects(build), "linked": linked(build, link), "files": link.files,
            "homes": homes(program, link), "memory": program.fixed_memory()}


# --- the proof --------------------------------------------------------------------------------

class Proof:
    """Collects what was found: sentences for everybody, details for the private file."""

    def __init__(self) -> None:
        self.open = 0
        self.lines: list[str] = []
        self.private: list[str] = []

    def good(self, text: str) -> None:
        self.lines.append(f"  ok    {text}")

    def note(self, text: str) -> None:
        self.lines.append(f"  Note: {text}")

    def bad(self, text: str, *details: object) -> None:
        self.open += 1
        self.lines.append(f"  OPEN  {text}")
        self.private += [text, *(f"    {d}" for d in details)]

    def check(self, right: bool, good: str, bad: str, *details: object) -> None:
        if right:
            self.good(good)
        else:
            self.bad(bad, *details)


def count(number: int, thing: str) -> str:
    return f"{number} {thing}{'' if number == 1 else 's'}"


def prove(build: Path, before: dict, known: dict, names: list[str], proof: Proof) -> None:
    note = build / "guard" / "join.json"
    if not note.exists():
        proof.bad("The addition is not in this program: join.py was not loaded.")
        return
    joined = json.loads(note.read_text("utf-8"))
    path = Path(joined["program"])
    if not path.exists() or not path.with_suffix(".map").exists():
        raise CannotLook("the finished program or the linker's report is missing")
    program, link = Program(path), LinkMap(path.with_suffix(".map"))
    if link.lto or joined["lto"]:
        proof.bad(f"No joint can be proven: {LTO}.")
        return
    proof.good("No optimisation across files: the linker's table can be trusted.")
    part = Path(joined["object"])
    ours = [f for f in link.files if os.path.normpath(real_path(build, f)) == str(part)]
    if len(ours) != 1 or joined["names"] != names:
        proof.bad("Our object is not in this program, or it was joined by other names.", *ours)
        return
    known_tools(build, link, joined, known, names)
    prove_joints(program, link, ours[0], known, names, proof)
    prove_object(Program(part), link, ours[0], names, proof)
    prove_system(build, program, link, known, proof)
    prove_stacks(part.with_suffix(".ci"), names, proof)
    prove_way(program, link, ours[0], part.with_suffix(".ci"), proof)
    prove_rest(build, before, program, link, ours[0], str(part.relative_to(build)), proof)
    prove_ways_around(build, link, known, ours[0], proof)


def known_tools(build: Path, link: LinkMap, joined: dict, known: dict, names: list[str]) -> None:
    """Stops when the framework is not the one whose machine code was read: what we know about
    calls inside its libraries is true only for that one."""
    other = [n for n, v in known["packages"].items() if joined["versions"].get(n) != v]
    paths = {os.path.basename(f): f for f in link.files}
    for library, about in known["libraries"].items():
        # The framework brings some libraries in several makes, one for each kind of memory.
        read = [about["sha256"]] if isinstance(about["sha256"], str) else about["sha256"]
        if library not in paths or checksum(real_path(build, paths[library])) not in read:
            other.append(library)
    if other:
        raise CannotLook("this was examined for another version of the building tools "
                         f"({', '.join(other)})")
    held = {n for about in known["libraries"].values() for n in about["names"]}
    if set(names) - {"app_main"} != held:
        raise CannotLook("names.txt and known.json do not name the same functions")


def prove_joints(program: Program, link: LinkMap, ours: str, known: dict, names: list[str],
                 proof: Proof) -> None:
    sure, perhaps = pointers(program, {program.names[n][0]: n for n in names if n in program.names})
    library = {n: file for file, about in known["libraries"].items() for n in about["names"]}
    in_use = 0
    for name in names:
        wrapped = f"__wrap_{name}"
        used = wrapped in program.names
        in_use += used
        users = [f for f in link.table.get(wrapped, []) if f != ours]
        home, *others = link.table.get(name) or [""]        # where the real function lies
        speakers = [f for f in others if f != ours]
        # Bytes that only look like a call can be one only in the file that holds the function:
        # any other file has to name it for that, and then it stands in the table.
        near = [(at, who) for at, who in perhaps.get(name, []) if link.owner(at) == home]
        past = [(at, who) for at, who in sure.get(name, []) + near
                if link.owner(at) != ours and who not in known["inside"].get(name, [])]
        if used and link.owner(program.names[wrapped][0]) != ours:
            proof.bad(f"{name}: the function that stands in for it is not ours.", *users)
        elif home and os.path.basename(home.partition("(")[0]) != library.get(name, "") \
                and name in library:
            proof.bad(f"{name}: the project brings its own function of this name.", home)
        elif speakers or past:
            proof.bad(f"{name}: the old program can still reach it without us "
                      f"({count(len(speakers), 'file')}, {count(len(past), 'place')} in the code).",
                      *speakers, *(f"{at:#x} {who}" for at, who in past))
        elif used and not any(link.owner(at) == ours for at, _ in sure.get(name, [])):
            proof.bad(f"{name}: the look through the code does not find our own call of it. Either "
                      "it is blind, or the old program's call goes no further.")
        elif name in MUST_BE_USED and not (used and users):
            proof.bad(f"{name}: the old program never uses it, so the addition would not start or "
                      "not hear a command.")
        elif used:
            proof.good(f"{name}: used by {count(len(users), 'part')} of the program, "
                       "always through us.")
        proof.private.append(f"{name}: used by {users}, "
                             f"looks like a call at {[hex(at) for at, _ in perhaps.get(name, [])]}")
    proof.good(f"{in_use} of {len(names)} joints are in use, the program never uses the others.")


def prove_object(part: Program, link: LinkMap, ours: str, names: list[str], proof: Proof) -> None:
    plain = [n for n in part.needs if n in names]
    proof.check(not plain, "Our part calls no joined function by its plain name.",
                "Our part calls a joined function by its plain name: " + ", ".join(plain))
    never = [n for n in part.needs if n not in names and NEVER.fullmatch(n)]
    proof.check(not never, "Our part asks for nothing that sends, prints, writes to the flash or "
                "takes memory by the way.",
                "Our part asks for something it must not use: " + ", ".join(never))
    own = set(part.names) - {f"__wrap_{n}" for n in names}
    shared = [n for n in sorted(own) if any(f != ours for f in link.table.get(n, []))]
    proof.check(not shared, "No name of ours is also a name of the old program.",
                f"{len(shared)} of our names also exist in the old program.", *shared)
    early = [n for n in part.sections if n.startswith((".init_array", ".ctors", ".preinit_array"))]
    proof.check(not early, "Nothing of ours runs before the old program starts.",
                "Our part brings code that runs before the old program starts.")


def prove_system(build: Path, program: Program, link: LinkMap, known: dict, proof: Proof) -> None:
    """What our part calls in the system is what was read there, not something of the project."""
    paths = {os.path.basename(f.partition("(")[0]): f.partition("(")[0] for f in link.files}
    other = []
    for library, about in known["used"].items():
        for name in about["names"]:
            home = link.owner(program.names[name][0]) if name in program.names else ""
            if home and os.path.basename(home.partition("(")[0]) != library:
                other.append(name)
        if library in paths and checksum(real_path(build, paths[library])) not in about["sha256"]:
            raise CannotLook(f"this was examined for another version of {library}")
    other += [n for n, at in known["registers"].items()
              if program.names.get(n, (int(at, 16),))[0] != int(at, 16)]
    proof.check(not other, "What our part asks the system for is what was examined.",
                "The project brings its own function or variable of a name that our part asks the "
                "system for: " + ", ".join(other))


def prove_way(program: Program, link: LinkMap, ours: str, drawing: Path, proof: Proof) -> None:
    """No frame waits for the flash. Two witnesses again: the finished program, and for calls whose
    goal stands only in a register the compiler's drawing."""
    def called(name: str) -> list[int]:
        return [at for at, who in program.functions
                if plain(who) == name and link.owner(at) == ours]

    starts = {name: called(name) for name in CALLBACKS}
    missing = [name for name, at in starts.items() if not at]
    if missing:
        proof.bad("These functions of ours are not in the program: " + ", ".join(missing))
        return
    way = Way(program, link, ours, [at for found in starts.values() for at in found],
              called(RARE))
    # In our own functions every other call by a register is one of a constant, followed above.
    blind = goes_blindly(drawing.read_text("utf-8", "replace"))
    if any(link.owner(at) != ours for at in way.blind):
        blind.add("something that is not ours")
    faults = [*dict.fromkeys(way.faults),
              *(f"{who} calls something that cannot be seen" for who in sorted(blind))]
    proof.check(not faults,
                f"No frame waits for the flash: {len(way.functions)} functions on its way, all in "
                "the internal memory.",
                "A frame would have to wait for the flash: " + "; ".join(faults[:4]) + ".",
                *way.details)

    noted = Way(program, link, ours, called(FALLEN), [])
    outside = [n for n in GIVES_UP if n in program.names
               and not within(program.names[n][0], INSIDE[1:])]
    proof.check(bool(called(FALLEN)) and not noted.faults and not outside
                and not goes_blindly(drawing.read_text("utf-8", "replace"), (FALLEN,)),
                "What is noted when the system gives up needs no flash either.",
                "What is noted when the system gives up would need the flash: "
                + "; ".join([*dict.fromkeys(noted.faults), *outside][:4] or [FALLEN]) + ".",
                *noted.details)

    missing = [name for name in HANDS_TO if name not in program.names]
    look = Way(program, link, ours, called(LOOK),
               [program.names[name][0] for name in HANDS_TO if name not in missing])
    if missing:
        proof.bad("Nobody can look at the blocks: the library that was read is not in this program.",
                  *missing)
    else:
        proof.check(bool(called(LOOK)) and not look.faults
                    and not goes_blindly(drawing.read_text("utf-8", "replace"), (LOOK,)),
                    "Every block is looked at before the library takes it, without the flash.",
                    "What looks at every block would wait for the flash, or hands it to somebody else: "
                    + "; ".join([*dict.fromkeys(look.faults)][:4] or [LOOK]) + ".", *look.details)

    # The chip's own function behind it (in the chip) calls by a register: that way is not ours.
    handed = [at for at, who in program.functions if who == IN_THE_INTERRUPT]
    proof.check(all(within(at, INSIDE[1:]) for at in handed),
                "What each frame passes in the interrupt lies in the internal memory.",
                "What each frame passes in the interrupt lies in the flash: " + IN_THE_INTERRUPT)


def prove_stacks(drawing: Path, names: list[str], proof: Proof) -> None:
    if not drawing.exists():
        raise CannotLook("the compiler's report about our stack is missing")
    own, deep, unknown = stacks(drawing.read_text("utf-8", "replace"))
    joints = [f"__wrap_{n}" for n in names] + [*OTHER_JOINTS, LOOK]
    missing = [n for n in (*joints, *CALLBACKS) if n not in own]
    if missing:
        proof.bad("The stack of these functions of ours is not known: " + ", ".join(missing))
        return
    joint, call = max(joints, key=own.__getitem__), max(CALLBACKS, key=deep.__getitem__)
    proof.check(own[joint] <= JOINT_STACK_MOST,
                f"A joint needs at most {own[joint]} bytes of the old program's stack.",
                f"{joint} needs {own[joint]} bytes of the old program's stack, "
                f"{JOINT_STACK_MOST} are allowed.")
    proof.check(deep[call] <= CALLBACK_STACK_MOST,
                f"Our part in the Wi-Fi task needs at most {deep[call]} bytes of stack.",
                f"{call} needs {deep[call]} bytes of the Wi-Fi task's stack, "
                f"{CALLBACK_STACK_MOST} are allowed.")
    proof.check(not unknown, "Every stack of ours has a fixed size.",
                "The stack of some functions of ours has no fixed size: "
                + ", ".join(sorted(set(unknown))))


def prove_rest(build: Path, before: dict, program: Program, link: LinkMap, ours: str, new: str,
               proof: Proof) -> None:
    """Everything that is not ours is what it was."""
    def differing(old: dict[str, str], now: dict[str, str]) -> list[str]:
        return sorted(n for n in old.keys() | now.keys() if old.get(n) != now.get(n))

    now, outside = objects(build), linked(build, link)
    joined = now.pop(new, None) is not None and new not in before["objects"]
    changed = differing(before["objects"], now) + differing(before["linked"], outside)
    order = [f for f in link.files if f != ours]
    proof.check(joined and not changed and order == before["files"],
                f"All {len(now)} parts of the project and {len(outside)} of the framework are as "
                "before, one is new: ours.",
                f"{count(len(changed), 'part')} of the program changed, or other parts were taken.",
                *changed, *sorted(set(order) ^ set(before["files"])))

    moved = differing(before["homes"], {n: home for n, home in homes(program, link).items()
                                        if n in before["homes"]})
    proof.check(not moved, f"All {len(before['homes'])} functions and variables of the old program "
                "are there and come from the same files.",
                f"{len(moved)} functions or variables of the old program are missing or come from "
                "another file.", *(f"{n}, before from {before['homes'][n]}" for n in moved))

    more = program.fixed_memory() - before["memory"]
    proof.check(more <= MEMORY_MOST,
                f"The addition takes {more} bytes of fixed memory, {MEMORY_MOST} are allowed.",
                f"The addition takes {more} bytes of fixed memory, only {MEMORY_MOST} are allowed.")

    # The tool that makes the file for the board writes the program's checksum into it.
    image = program.path.with_suffix(".bin")
    proof.check(image.exists()
                and image.read_bytes()[0xB0:0xD0] == hashlib.sha256(program.raw).digest(),
                "The file for the board was made from the program that was looked at.",
                "The file for the board was not made from the program that was looked at.")


def prove_ways_around(build: Path, link: LinkMap, known: dict, ours: str, proof: Proof) -> None:
    """Names that only somebody uses who goes to the radio or to the line without the functions
    that we stand in for."""
    def of_the_project(file: str) -> bool:
        return (file != ours and "libFrameworkArduino" not in file
                and real_path(build, file.partition("(")[0]).is_relative_to(build))

    def users(names: list[str]) -> list[str]:
        return [f"{n}: {f}" for n in names for f in link.table.get(n, []) if of_the_project(f)]

    radio, line = users(known["around_the_radio"]), users(known["around_the_line"])
    proof.check(not radio, "The project uses the radio only through the usual functions.",
                "The project goes to the radio in a way that our joints do not see.", *radio)
    if line:
        proof.note("The old program also writes to the line in a way we cannot see: single lines "
                   "may get mixed.")
        proof.private += ["ways to the line past us:", *(f"    {f}" for f in line)]


# --- the command ------------------------------------------------------------------------------

def write_private(path: Path, text: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    with open(os.open(path, flags, 0o600), "w", encoding="utf-8") as file:
        file.write(text)


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Proves that the addition was joined rightly.")
    todo = parser.add_subparsers(dest="what", required=True)
    first = todo.add_parser("parts", help="note the program as it is without the addition")
    first.add_argument("build", type=Path)
    first.add_argument("out", type=Path)
    second = todo.add_parser("prove", help="prove the program with the addition")
    second.add_argument("build", type=Path)
    second.add_argument("--before", type=Path, required=True, help="what 'parts' wrote")
    second.add_argument("--private", type=Path, help="file for all that names parts of the project")
    second.add_argument("--known", type=Path, default=HERE / "known.json", help=argparse.SUPPRESS)
    asked = parser.parse_args(arguments)
    build, proof, result = asked.build.resolve(), Proof(), 2
    never = "Do not write this program to the board."
    try:
        if asked.what == "parts":
            write_private(asked.out, json.dumps(parts(build), indent=1))
            print("Noted: the program as it is without the addition.")
            return 0
        prove(build, json.loads(asked.before.read_text("utf-8")),
              json.loads(asked.known.read_text("utf-8")),
              (HERE / "names.txt").read_text("utf-8").split(), proof)
        result = 1 if proof.open else 0
        last = (f"Not proven: {count(proof.open, 'point')} open. {never}" if proof.open
                else "Every joint holds. This program may be written to the board.")
    except CannotLook as reason:
        last = f"Could not look: {reason}. {never}"
    except Exception as error:  # noqa: BLE001  who stumbles has proven nothing
        proof.private.append(f"{type(error).__name__}: {error}")    # it may name files
        last = f"Could not look: the check itself failed. {never}"
    print("\n".join([*proof.lines, last]))
    if asked.what == "prove" and asked.private:
        write_private(asked.private, "\n".join([*proof.private, last, ""]))
    return result


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
