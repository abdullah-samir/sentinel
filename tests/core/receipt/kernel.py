# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A tiny kernel for the programs of the witness: it runs their instructions one by one.

The ordinary tests have no root, so they cannot load a program into the real kernel. This one
knows the instructions and the functions that ours use, and stops at everything else. The real
one is asked in trial.sh.
"""
from __future__ import annotations

import socket
import struct
from typing import Any, Dict, List

FRAME = 1 << 32                             # where the memory of a program is said to end
U64 = (1 << 64) - 1
SIZES = {0x00: 4, 0x08: 2, 0x10: 1, 0x18: 8}


class Table:
    """A table of the kernel; ``room``: how many lines it holds."""

    def __init__(self, room: int = 100) -> None:
        self.room, self.lines = room, {}


class Packet:
    """What the kernel knows about a packet beside its bytes."""

    def __init__(self, data: bytes, protocol: int, *, card=2, pieces=0, group=0, cookie=0,
                 family=None, came_from=0) -> None:
        self.data, self.group, self.cookie, self.family = data, group, cookie, family
        self.fields = {16: socket.htons(protocol), 36: came_from, 40: card, 160: len(data), 164: pieces}


class Machine:
    def __init__(self, tables: Dict[int, Table], *, second=1000, program=b"nmap") -> None:
        self.tables, self.second, self.program = tables, second, program

    def run(self, lines: List[list], packet: Packet) -> int:
        """Runs the program on a packet; its answer, as a number with a sign."""
        self.memory = bytearray(512)
        self.values: Dict[int, tuple] = {}                  # addresses of lines of tables
        reg: List[Any] = [None] * 10 + [FRAME]
        reg[1] = "packet"
        at = 0
        for _step in range(5000):
            code, to, source, offset, number = lines[at]
            number = number - (1 << 32) if number >> 31 else number
            at += 1
            other = reg[source] if code & 0x08 else number & U64
            kind = code & 0x07
            if code == 0x18:                                # a number of 64 bits, or a table
                high = lines[at][4]
                reg[to] = ("table", number) if source == 1 else (number & 0xffffffff) | high << 32
                at += 1
            elif code == 0xdc:
                reg[to] = socket.ntohs(reg[to] & 0xffff)
            elif code == 0x85:
                reg[0] = self.call(number, reg, packet)
                reg[1:6] = [None] * 5
            elif code == 0x95:
                return reg[0] - (1 << 64) if reg[0] >> 63 else reg[0]
            elif code == 0x05:
                at += offset
            elif kind == 0x05:
                a, b = (0 if x is None else x for x in (reg[to], other))
                signed = [x - (1 << 64) if isinstance(x, int) and x >> 63 else x for x in (a, b)]
                if {0x10: a == b, 0x50: a != b}.get(code & 0xf0, None if code & 0xf0 != 0x60
                                                    else signed[0] > signed[1]):
                    at += offset
            elif kind == 0x07:
                a, op = reg[to], code & 0xf0
                reg[to] = (other if op == 0xb0 else {
                    0x00: lambda: a + other, 0x10: lambda: a - other, 0x30: lambda: a // other,
                    0x40: lambda: a | other, 0x50: lambda: a & other,
                    0x60: lambda: a << other}[op]())
                if isinstance(reg[to], int):
                    reg[to] &= U64
            elif kind == 0x01:
                reg[to] = self.load(reg[source], offset, SIZES[code & 0x18], packet)
            elif code & 0xe0 == 0xc0:                       # add in place
                self.store(reg[to], offset, 8,
                           self.load(reg[to], offset, 8, packet) + reg[source])
            else:
                self.store(reg[to], offset, SIZES[code & 0x18],
                           reg[source] if kind == 0x03 else number)
        raise AssertionError("the program does not end")

    def _place(self, base, offset: int, size: int):
        if isinstance(base, tuple) and base[0] == "line":
            line = base[1]
            assert 0 <= offset and offset + size <= len(line), "beyond the line of a table"
            return line, offset
        start = base + offset - (FRAME - 512)
        assert 0 <= start and start + size <= 512 and start % size == 0, "beyond its memory"
        return self.memory, start

    def load(self, base, offset: int, size: int, packet: Packet):
        if base == "packet":
            return ("socket" if packet.family else 0) if offset == 168 else packet.fields[offset]
        if base == "socket":
            assert offset == 4
            return packet.family
        where, start = self._place(base, offset, size)
        return int.from_bytes(where[start:start + size], "little")

    def store(self, base, offset: int, size: int, value: int) -> None:
        assert base not in ("packet", "socket"), "a program that changes a packet"
        where, start = self._place(base, offset, size)
        where[start:start + size] = (value & ((1 << 8 * size) - 1)).to_bytes(size, "little")

    def bytes_at(self, pointer: int, size: int) -> bytes:
        start = pointer - (FRAME - 512)
        assert 0 <= start and start + size <= 512
        return bytes(self.memory[start:start + size])

    def call(self, function: int, reg, packet: Packet):
        if function in (1, 2):
            number = reg[1][1]
            table, (key_size, value_size) = self.tables[number], self.sizes[number]
            key = self.bytes_at(reg[2], key_size)
            if function == 1:
                line = table.lines.get(key)
                return 0 if line is None else ("line", line)
            if key in table.lines and reg[4] == 1:
                return -17 & U64
            if key not in table.lines and len(table.lines) >= table.room:
                return -7 & U64
            table.lines[key] = bytearray(self.bytes_at(reg[3], value_size))
            return 0
        if function == 26:                                  # read from the packet
            at, size = reg[2], reg[4]
            if at + size > len(packet.data):
                return -14 & U64
            start = reg[3] - (FRAME - 512)
            assert 0 <= start and start + size <= 512
            self.memory[start:start + size] = packet.data[at:at + size]
            return 0
        if function == 16:
            start = reg[1] - (FRAME - 512)
            self.memory[start:start + 16] = self.program.ljust(16, b"\0")
            return 0
        return {46: lambda: packet.cookie, 79: lambda: packet.group, 95: lambda: reg[1],
                125: lambda: self.second * 1_000_000_000 + 5}[function]()

    sizes: Dict[int, tuple] = {}


def ip4(source: str, to: str, protocol: int, payload: bytes, *, options=b"", fragment=0) -> bytes:
    size = 20 + len(options)
    return struct.pack(">BBHHHBBH4s4s", 0x40 | size // 4, 0, size + len(payload), 1, fragment, 64,
                       protocol, 0, socket.inet_aton(source), socket.inet_aton(to)) \
        + options + payload


def ip6(source: str, to: str, protocol: int, payload: bytes) -> bytes:
    return struct.pack(">IHBB", 6 << 28, len(payload), protocol, 64) \
        + b"".join(socket.inet_pton(socket.AF_INET6, a) for a in (source, to)) + payload


def tcp(port: int, flags: int) -> bytes:
    return struct.pack(">HHIIBBHHH", 40000, port, 0, 0, 0x50, flags, 1024, 0, 0)


def udp(port: int) -> bytes:
    return struct.pack(">HHHH", 40000, port, 8, 0)


def arp(asks: bool, source: str, target: str) -> bytes:
    return struct.pack(">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1 if asks else 2, b"\x02" * 6,
                       socket.inet_aton(source), b"\0" * 6, socket.inet_aton(target))
