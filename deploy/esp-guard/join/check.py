#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The proof that the addition was joined rightly, read from the finished program.

    check.py parts BUILD_DIR OUT.json                          after the project was built as it is
    check.py prove BUILD_DIR --before OUT.json [--private FILE]  after it was built with join.py

Exit 0: every joint holds, the program may be written to the board. 1: something does not hold. 2: could not
look. 1 and 2 both mean: do not write it. Whatever is not understood here ends as 1 or 2, never as 0.

Standard output names only our own functions and numbers. Everything that names a file or a function of the
project goes into the --private file; OUT.json is private too.

How a joint is proven. The linker's option --wrap sends every use of a function to us, but it says nothing when
it misses one. So two witnesses that know nothing of each other must agree:
  the words   the linker's cross reference table: which file names which function;
  the code    every call, jump, stored address and data word of the finished program that leads to the real
              function must lie inside our own object.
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
MEMORY_MOST = 5632          # bytes of fixed memory that the addition may take
JOINT_STACK_MOST = 64       # bytes that lie under the old program's own call
CALLBACK_STACK_MOST = 350   # bytes on the deepest way through our part inside the Wi-Fi task
CALLBACKS = ("on_frame", "on_wave")
OTHER_JOINTS = ("file_write",)  # stands in for the write of the file table, so it has no __wrap_ name
MUST_BE_USED = ("app_main", "uart_read_bytes")  # without these the addition never starts or never hears a command
FIXED = (".dram0.data", ".dram0.bss", ".noinit", ".iram0.text", ".iram0.data", ".iram0.bss")
UNWIND = (".eh_frame", ".eh_frame_hdr", ".gcc_except_table")  # these name every function and call none
# What our object must not ask for: memory by the way, printing, ending things, sending, writing to the flash.
NEVER = re.compile(
    r"malloc|calloc|realloc|free|strdup|_Zn[aw].*|_Zd[al].*|\w*printf\w*|puts|putchar|fputs|fwrite|write|esp_log\w*"
    r"|ets_\w*|vTaskDelete|abort|exit|esp_restart\w*|esp_deep_sleep\w*|nvs_\w*|esp_partition_(write|erase)\w*"
    r"|esp_flash_\w*|spi_\w*|gpio_\w*|esp_ota_(begin|write|end|abort|set_boot|mark_app_invalid)\w*"
    r"|esp_wifi_(?!get_)\w*|esp_now_\w*|esp_netif_\w*|esp_event_\w*|lwip_\w*|uart_(?!is_|get_)\w*")
# Length of an instruction by the last four bits of its first byte (looked up in the disassembler's output).
LENGTH = (3, 3, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 4, 4)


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
        self.names: dict[str, tuple[int, int]] = {}     # global name -> address, kind (1 variable, 2 function)
        self.functions: list[tuple[int, str]] = []      # address, name: also those that only their own file knows
        self.labels: list[int] = []                     # every other named place: some are code, some are only marks
        symbols = self.sections.get(".symtab")
        if not symbols:
            raise CannotLook("the program has no table of names")
        letters = heads[symbols[6]][4]
        for name, value, _, info, _, where in struct.iter_unpack("<IIIBBH", self._body(symbols)):
            if not where:
                continue
            if info >> 4:
                self.names[self._text(letters + name)] = (value, info & 15)
            if info & 15 == 2:
                self.functions.append((value, self._text(letters + name)))
            else:
                self.labels.append(value)
        self.functions.sort()

    def _text(self, at: int) -> str:
        return self.raw[at:self.raw.index(b"\0", at)].decode("utf-8", "replace")

    def _body(self, head: tuple[int, ...]) -> bytes:
        return b"" if head[1] == 8 else self.raw[head[4]:head[4] + head[5]]  # 8: takes room, has no bytes

    def bodies(self, code: bool) -> Iterator[tuple[str, int, bytes]]:
        """(name, address, bytes) of what is loaded onto the chip: the code, or everything else."""
        for name, head in self.sections.items():
            if head[2] & 2 and bool(head[2] & 4) == code and name not in UNWIND:
                yield name, head[3], self._body(head)

    def function_at(self, address: int) -> str:
        i = bisect_right(self.functions, (address, "\uffff")) - 1
        return self.functions[i][1] if i >= 0 else ""

    def fixed_memory(self) -> int:
        return sum(self.sections[n][5] for n in FIXED if n in self.sections)


class LinkMap:
    """What the linker wrote about its work: the files it read, where each piece went, who names what."""

    def __init__(self, path: Path) -> None:
        self.files: list[str] = []                      # in the order of the linker
        self.places: list[tuple[int, int, str]] = []    # start, end, file
        self.table: dict[str, list[str]] = {}           # name -> the files that name it, those that define it first
        self.lto = False
        part = name = ""
        with path.open(encoding="utf-8", errors="replace") as lines:
            for line in lines:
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
                self.lto = self.lto or ".ltrans" in line or "symbol from plugin" in line
        if not self.places or not self.table:
            raise CannotLook("the linker's report is not complete")
        self.places.sort()
        self._starts = [p[0] for p in self.places]

    def _place(self, line: str) -> None:
        if line.startswith("LOAD "):
            self.files.append(line[5:].strip())
            return
        found = re.match(r"\s(?:\S+)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+) (\S.*)$", line)
        if found and int(found[2], 16) and int(found[1], 16) >= 0x3C000000:  # below: notes for a debugger
            start = int(found[1], 16)
            self.places.append((start, start + int(found[2], 16), found[3].strip()))

    def owner(self, address: int) -> str:
        """The file whose piece lies at this address, "" for none."""
        i = bisect_right(self._starts, address) - 1
        return self.places[i][2] if i >= 0 and address < self.places[i][1] else ""


# --- the code ------------------------------------------------------------------------------------------------
# The disassembler is no witness here: behind filling bytes it loses its step and shows real calls as something else,
# and it takes whole libraries for data. In a small program of 690 KB it showed 4,590 of 11,000 calls, jumps and
# loads. So the code is read here, for one question only: who leads to a wanted address?

def jump_target(word: int, at: int) -> int | None:
    """Where the jump inside a function that begins with these three bytes goes to; None: it is no jump."""
    kind, form = word & 15, word >> 4 & 3
    near = (word >> 16 & 255) - ((word >> 16 & 128) << 1)
    if kind == 6 and form == 0:                                         # j
        return at + 4 + (word >> 6) - ((word >> 6 & 0x20000) << 1)
    if kind == 6 and form == 1:                                         # beqz, bnez, bltz, bgez
        return at + 4 + (word >> 12) - ((word >> 12 & 0x800) << 1)
    if kind == 6 and form == 3 and word >> 6 & 3 == 1:                  # loop, loopnez, loopgtz, bt, bf
        return at + 4 + (word >> 16 & 255 if word >> 12 & 15 > 1 else near)
    if kind == 7 or kind == 6 and (form == 2 or word >> 6 & 3 > 1):     # all that compare two values
        return at + 4 + near
    if kind == 12 and word & 128:                                       # beqz.n, bnez.n
        return at + 4 + (word & 48) + (word >> 12 & 15)
    return None


def ends_here(word: int) -> bool:
    """j, jx, ret, retw, ret.n, retw.n: what comes next is reached from elsewhere, perhaps behind filling bytes."""
    return word & 63 == 6 or word & 0xFFFF in (0xF00D, 0xF01D) or word & 0xFFF00F == 0 and word >> 6 & 3 == 2


def instructions(program: Program, base: int, data: bytes) -> bytearray:
    """For each byte: 2 = an instruction begins here, whoever follows a function from its start comes by; 1 = one may
    begin here: read on behind an end or from another mark (nobody is seen to come by, or it is no code); 0 = none."""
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
                last, i = ends_here(word), i + LENGTH[word & 15]
                if last:
                    ends.append(i)
                    if mark == 2:
                        break
        todo = [i + fill for i in ends for fill in range(4) if data[i:i + fill] == bytes(fill)]
    return seen


def pointers(program: Program, wanted: dict[int, str]) -> tuple[dict[str, list[tuple[int, str]]], dict[str, list[tuple[int, str]]]]:
    """Two lists: wanted function -> the places that lead to it, as (address, function or section). In the first one
    are the sure ones; in the second one places whose bytes read as a call, but nobody is seen to come by there."""
    sure: dict[str, list[tuple[int, str]]] = {n: [] for n in wanted.values()}
    perhaps: dict[str, list[tuple[int, str]]] = {n: [] for n in wanted.values()}
    constants: dict[int, str] = {}      # words between the code that hold a wanted address
    for _, base, data in program.bodies(code=True):
        constants.update({at: wanted[word] for at, word in words(base, data) if word in wanted})
    loaded = set()
    for _, base, data in program.bodies(code=True):
        seen = instructions(program, base, data)
        for i in range(len(data) - 2):
            kind = data[i] & 15
            if kind != 5 and kind != 1 and data[i] & 63 != 6:
                continue
            word, at = data[i] | data[i + 1] << 8 | data[i + 2] << 16, base + i
            far = (word >> 6) - ((word >> 6 & 0x20000) << 1)
            constant = (at + 3 & ~3) + ((word >> 8) - 65536) * 4
            if kind == 1:                                               # l32r: loads a constant
                name = constants.get(constant)
            else:                                                       # call0, call4, call8, call12; j
                name = wanted.get((at & ~3) + 4 + far * 4 if kind == 5 else at + 4 + far)
            if name:
                (sure if seen[i] == 2 else perhaps)[name].append((at, program.function_at(at)))
                if kind == 1 and seen[i]:
                    loaded.add(constant)
    for at, name in constants.items():  # nobody seems to load it: then somebody does whom we do not see
        if at not in loaded:
            sure[name].append((at, "a constant in the code"))
    for section, base, data in program.bodies(code=False):
        for at, word in words(base, data):
            if word in wanted:
                sure[wanted[word]].append((at, "data " + section))
    return sure, perhaps


def words(base: int, data: bytes) -> Iterator[tuple[int, int]]:
    """(address, value) of every whole word."""
    first = -base % 4
    whole = data[first:first + (len(data) - first) // 4 * 4]
    return zip(range(base + first, base + len(data), 4), (w for w, in struct.iter_unpack("<I", whole)))


# --- our own object -------------------------------------------------------------------------------------------

def stacks(graph: str) -> tuple[dict[str, int], dict[str, int], list[str]]:
    """From the compiler's own drawing of our object: (function -> its stack, function -> the deepest way from it
    through our part, functions whose stack has no fixed size)."""
    own: dict[str, int] = {}
    short: dict[str, str] = {}
    open_end = []
    for title, label in re.findall(r'node: \{ title: "([^"]+)" label: "([^"]*)"', graph):
        size = re.search(r"\\n(\d+) bytes \(([^)]*)\)", label)
        if not size:
            continue  # not ours: a function of the system
        own[title] = int(size[1])
        named = re.findall(r"\w+(?=\()", label) or [label.partition("\\n")[0]]  # "void {anonymous}::on_frame(void*, int)"
        short[title] = named[0]
        if size[2] != "static":
            open_end.append(short[title])
    ways: dict[str, set[str]] = {}
    for start, end in re.findall(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', graph):
        ways.setdefault(start, set()).add(end)
    deep: dict[str, int] = {}

    def depth(title: str, above: tuple[str, ...]) -> int:
        if title in above:
            open_end.append(f"{short.get(title, 'one')} calls itself")
            return 0
        if title not in deep:
            deep[title] = own.get(title, 0) + max((depth(t, (*above, title)) for t in ways.get(title, ())), default=0)
        return deep[title]

    one: dict[str, int] = {}
    whole: dict[str, int] = {}
    for title, name in short.items():  # two functions of one name: the bigger one counts
        one[name] = max(one.get(name, 0), own[title])
        whole[name] = max(whole.get(name, 0), depth(title, ()))
    return one, whole, open_end


def asked_for(path: Path) -> tuple[list[str], list[str], bool]:
    """(names our object needs, global names it brings, does it bring code that runs before the program?)"""
    part = Program(path)
    symbols, letters = part.sections[".symtab"], part.sections[".strtab"][4]
    needs = [part._text(letters + name) for name, _, _, info, _, where
             in struct.iter_unpack("<IIIBBH", part._body(symbols)) if info >> 4 and not where]
    early = any(n.startswith((".init_array", ".ctors", ".preinit_array")) for n in part.sections)
    return needs, list(part.names), early


# --- the files -----------------------------------------------------------------------------------------------

def checksum(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def real_path(build: Path, name: str) -> Path:
    """The linker names files from the folder of the project, which is the build folder or one above it."""
    for base in (build, *build.parents):
        if (base / name).exists():
            return base / name
    raise CannotLook("a file that the linker read is gone")


def objects(build: Path) -> dict[str, str]:
    return {str(p.relative_to(build)): checksum(p) for p in sorted(build.rglob("*")) if p.suffix in (".o", ".a") and p.is_file()}


def linked(build: Path, link: LinkMap) -> dict[str, str]:
    """The files from outside of the build folder that the program is made of: the framework's libraries."""
    paths = {os.path.normpath(real_path(build, f)) for f in link.files}
    return {p: checksum(Path(p)) for p in sorted(paths) if not Path(p).is_relative_to(build)}


def homes(program: Program, link: LinkMap) -> dict[str, str]:
    """Each global function and variable -> the file it was taken from."""
    return {name: link.owner(value) for name, (value, kind) in program.names.items() if kind in (1, 2)}


def parts(build: Path) -> dict:
    """Everything about the program as it is without us that `prove` compares with."""
    programs = [p for p in build.glob("*.elf") if p.with_suffix(".map").exists()]
    if not programs:
        raise CannotLook("there is no finished program in this folder")
    path = max(programs, key=lambda p: p.stat().st_mtime)
    program, link = Program(path), LinkMap(path.with_suffix(".map"))
    return {"objects": objects(build), "linked": linked(build, link), "files": link.files,
            "homes": homes(program, link), "memory": program.fixed_memory()}


# --- the proof ----------------------------------------------------------------------------------------------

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
    ours = [f for f in link.files if os.path.normpath(real_path(build, f)) == joined["object"]]
    if len(ours) != 1 or joined["names"] != names:
        proof.bad("Our object is not in this program, or it was joined by another list of names.", *ours)
        return
    known_tools(build, link, joined, known, names)
    prove_joints(program, link, ours[0], known, names, proof)
    proof.check(not (link.lto or joined["lto"]), "No optimisation across files.",
                "The project uses link time optimisation: calls can pass our joints without a trace.")
    prove_object(Path(joined["object"]), link, ours[0], names, proof)
    prove_rest(build, before, program, link, ours[0], joined, proof)
    prove_ways_around(build, link, known, ours[0], proof)


def known_tools(build: Path, link: LinkMap, joined: dict, known: dict, names: list[str]) -> None:
    """Stops when the framework is not the one whose machine code was read: then the exceptions may be wrong."""
    other = [n for n, v in known["packages"].items() if joined["versions"].get(n) != v]
    paths = {os.path.basename(f): f for f in link.files}
    for library, about in known["libraries"].items():
        if library not in paths or checksum(real_path(build, paths[library])) != about["sha256"]:
            other.append(library)
    if other:
        raise CannotLook("this was examined for another version of the building tools (" + ", ".join(other) + ")")
    held = {n for about in known["libraries"].values() for n in about["names"]}
    if set(names) - {"app_main"} != held:
        raise CannotLook("names.txt and known.json do not name the same functions")


def prove_joints(program: Program, link: LinkMap, ours: str, known: dict, names: list[str], proof: Proof) -> None:
    sure, perhaps = pointers(program, {program.names[n][0]: n for n in names if n in program.names})
    library = {n: file for file, about in known["libraries"].items() for n in about["names"]}
    in_use = 0
    for name in names:
        wrapped = f"__wrap_{name}"
        used = wrapped in program.names
        in_use += used
        files = link.table.get(name, [])                    # the first one is where the function itself lies
        speakers = [f for f in files[1:] if f != ours]
        # A place that only looks like a call can be one only in the file that holds the function: any other
        # file would have to name it, and then it stands in the table.
        near = [(at, who) for at, who in perhaps.get(name, []) if files and link.owner(at) == files[0]]
        past = [(at, who) for at, who in sure.get(name, []) + near
                if link.owner(at) != ours and who not in known["inside"].get(name, [])]
        own_call = any(link.owner(at) == ours for at, _ in sure.get(name, []))
        others = [f for f in link.table.get(wrapped, []) if f != ours]
        if used and link.owner(program.names[wrapped][0]) != ours:
            proof.bad(f"{name}: the function that stands in for it is not ours.", link.owner(program.names[wrapped][0]))
        elif files and name in library and os.path.basename(files[0].partition("(")[0]) != library[name]:
            proof.bad(f"{name}: the project brings its own function of this name.", files[0])
        elif speakers or past:
            proof.bad(f"{name}: the old program can still reach it without us ({count(len(speakers), 'file')}, "
                      f"{count(len(past), 'place')} in the code).", *speakers, *(f"{at:#x} {who}" for at, who in past))
        elif used and not own_call:
            proof.bad(f"{name}: the look through the code does not find our own call of it: either it is blind, or the "
                      "old program's call goes no further.")
        elif name in MUST_BE_USED and not (used and others):
            proof.bad(f"{name}: the old program never uses it, so the addition would not start or not hear a command.")
        elif used:
            proof.good(f"{name}: used by {count(len(others), 'part')} of the program, always through us.")
        proof.private.append(f"{name}: used by {others}, looks like a call at {[hex(at) for at, _ in perhaps.get(name, [])]}")
    proof.good(f"{in_use} of {len(names)} joints are in use, the program never uses the others.")


def count(number: int, thing: str) -> str:
    return f"{number} {thing}{'' if number == 1 else 's'}"


def prove_object(path: Path, link: LinkMap, ours: str, names: list[str], proof: Proof) -> None:
    needs, brings, early = asked_for(path)
    plain = [n for n in needs if n in names]
    proof.check(not plain, "Our part calls no joined function by its plain name.",
                "Our part calls a joined function by its plain name: " + ", ".join(plain))
    never = [n for n in needs if n not in names and NEVER.fullmatch(n)]
    proof.check(not never, "Our part asks for nothing that sends, prints, writes to the flash or takes memory by the way.",
                "Our part asks for something it must not use: " + ", ".join(never))
    shared = [n for n in brings if n not in [f"__wrap_{x}" for x in names] and any(f != ours for f in link.table.get(n, []))]
    proof.check(not shared, "No name of ours is also a name of the old program.",
                f"{len(shared)} of our names also exist in the old program.", *shared)
    proof.check(not early, "Nothing of ours runs before the old program starts.",
                "Our part brings code that runs before the old program starts.")

    drawing = path.with_suffix(".ci")
    if not drawing.exists():
        raise CannotLook("the compiler's report about our stack is missing")
    own, deep, open_end = stacks(drawing.read_text("utf-8", "replace"))
    joints = [f"__wrap_{n}" for n in names] + list(OTHER_JOINTS)
    missing = [n for n in (*joints, *CALLBACKS) if n not in own]
    if missing:
        proof.bad("The stack of these functions of ours is not known: " + ", ".join(missing))
        return
    widest = max(joints, key=lambda n: own[n])
    proof.check(own[widest] <= JOINT_STACK_MOST, f"A joint needs at most {own[widest]} bytes of the old program's stack.",
                f"{widest} needs {own[widest]} bytes of the old program's stack, {JOINT_STACK_MOST} are allowed.")
    deepest = max(CALLBACKS, key=lambda n: deep[n])
    proof.check(deep[deepest] <= CALLBACK_STACK_MOST, f"Our part in the Wi-Fi task needs at most {deep[deepest]} bytes of stack.",
                f"{deepest} needs {deep[deepest]} bytes of the Wi-Fi task's stack, {CALLBACK_STACK_MOST} are allowed.")
    proof.check(not open_end, "Every stack of ours has a fixed size.",
                "The stack of some functions of ours has no fixed size: " + ", ".join(sorted(set(open_end))))


def prove_rest(build: Path, before: dict, program: Program, link: LinkMap, ours: str, joined: dict, proof: Proof) -> None:
    """Everything that is not ours is what it was."""
    now, new = objects(build), str(Path(joined["object"]).relative_to(build))
    changed = sorted(n for n in before["objects"].keys() | now.keys() - {new} if before["objects"].get(n) != now.get(n))
    outside = linked(build, link)
    changed += sorted(n for n in before["linked"].keys() | outside.keys() if before["linked"].get(n) != outside.get(n))
    order = [f for f in link.files if f != ours]
    proof.check(new in now and new not in before["objects"] and not changed and order == before["files"],
                f"All {len(before['objects'])} parts of the project and {len(outside)} of the framework are as before, one is new: ours.",
                f"{len(changed)} parts of the program are not as before, or other parts were taken.",
                *changed, *sorted(set(order) ^ set(before["files"])))
    after = homes(program, link)
    moved = sorted(n for n, home in before["homes"].items() if after.get(n) != home)
    proof.check(not moved, f"All {len(before['homes'])} functions and variables of the old program are there and come from the same files.",
                f"{len(moved)} functions or variables of the old program are missing or come from another file.",
                *(f"{n}: {before['homes'][n]} -> {after.get(n)}" for n in moved))
    more = program.fixed_memory() - before["memory"]
    proof.check(more <= MEMORY_MOST, f"The addition takes {more} bytes of fixed memory, {MEMORY_MOST} are allowed.",
                f"The addition takes {more} bytes of fixed memory, only {MEMORY_MOST} are allowed.")
    image = program.path.with_suffix(".bin")
    proof.check(image.exists() and image.read_bytes()[0xB0:0xD0] == hashlib.sha256(program.raw).digest(),
                "The file for the board was made from the program that was looked at.",
                "The file for the board was not made from the program that was looked at.")


def prove_ways_around(build: Path, link: LinkMap, known: dict, ours: str, proof: Proof) -> None:
    """Names that only somebody uses who goes to the radio or to the line without the functions we stand in for."""
    def project_files(names: list[str]) -> list[str]:
        return sorted({f"{n}: {f}" for n in names for f in link.table.get(n, []) if f != ours
                       and "libFrameworkArduino" not in f and real_path(build, f.partition("(")[0]).is_relative_to(build)})

    radio = project_files(known["around_the_radio"])
    proof.check(not radio, "The project uses the radio only through the usual functions.",
                "The project goes to the radio in a way that our joints do not see.", *radio)
    line = project_files(known["around_the_line"])
    if line:
        proof.note("The old program also writes to the line in a way we cannot see: single lines may get mixed.")
        proof.private += ["ways to the line past us:", *(f"    {f}" for f in line)]


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Proves that the addition was joined rightly.")
    todo = parser.add_subparsers(dest="what", required=True)
    first = todo.add_parser("parts", help="note the program as it is without the addition")
    first.add_argument("build", type=Path)
    first.add_argument("out", type=Path)
    second = todo.add_parser("prove", help="prove the program with the addition")
    second.add_argument("build", type=Path)
    second.add_argument("--before", type=Path, required=True, help="what 'parts' wrote")
    second.add_argument("--private", type=Path, help="file for everything that names parts of the project")
    second.add_argument("--known", type=Path, default=HERE / "known.json", help=argparse.SUPPRESS)
    asked = parser.parse_args(arguments)
    build, proof, result = asked.build.resolve(), Proof(), 2
    try:
        if asked.what == "parts":
            write_private(asked.out, json.dumps(parts(build), indent=1))
            print("Noted: the program as it is without the addition.")
            return 0
        prove(build, json.loads(asked.before.read_text("utf-8")), json.loads(asked.known.read_text("utf-8")),
              (HERE / "names.txt").read_text("utf-8").split(), proof)
        result = 1 if proof.open else 0
        last = ("Every joint holds. This program may be written to the board." if not proof.open else
                f"{proof.open} of these points {'is' if proof.open == 1 else 'are'} open: do not write this program to the board.")
    except CannotLook as reason:
        last = f"Could not look: {reason}. Do not write this program to the board."
    except Exception as error:  # noqa: BLE001  a proof that stumbles has proven nothing; the reason may name files
        proof.private.append(f"{type(error).__name__}: {error}")
        last = "Could not look: the check itself failed. Do not write this program to the board."
    print("\n".join([*proof.lines, last]))
    if asked.what == "prove" and asked.private:
        write_private(asked.private, "\n".join([*proof.private, last, ""]))
    return result


def write_private(path: Path, text: str) -> None:
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as file:
        file.write(text)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
