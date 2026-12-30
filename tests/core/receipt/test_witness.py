# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Root's part of the receipt: ``deploy/sentinel-witness`` and its units, without root.

Its programs run in a small kernel of our own (kernel.py), on packets made up here.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import re
import socket
import subprocess
import threading
from pathlib import Path

import pytest

from core.receipt import run as run_mod
from tests.core.receipt.kernel import Machine, Packet, Table, arp, ip4, ip6, tcp, udp

DEPLOY = Path(__file__).parents[3] / "deploy"
PROGRAM = DEPLOY / "sentinel-witness"
SCAN, OTHER, TOP = (7 << 32) + 5, 900, 1
BOX, A = "192.0.2.10", "192.0.2.7"
HEAD = b"\x02" * 12 + b"\x08\x00"


@pytest.fixture(scope="module")
def w():
    loader = importlib.machinery.SourceFileLoader("sentinel_witness", str(PROGRAM))
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_loader("sentinel_witness", loader))
    loader.exec_module(module)
    return module


class Kernel:
    """The tables, and each program as the witness would have loaded it."""

    def __init__(self, w, monkeypatch, room: int = 100) -> None:
        self.w, self.loaded = w, {}
        tables = {}
        sizes = {}

        def new_table(kind, key, value, entries, name):
            number = len(tables) + 10
            tables[number] = Table({b"receipt_counts": room, b"receipt_rest": room}.get(name, 9999))
            sizes[number] = (key, value)
            if kind == w.ARRAY:
                tables[number].lines[b"\0" * key] = bytearray(value)
            return number

        def load(program, name, _kind, _place=0):
            for at, label in program.jumps:
                program.lines[at][3] = program.labels[label] - at - 1
            self.loaded[name.decode()] = program.lines
            return len(self.loaded)
        monkeypatch.setattr(w, "new_table", new_table)
        monkeypatch.setattr(w.Program, "load_into_kernel", load)
        self.tables = w.Tables()
        self.machine = Machine(tables)
        self.machine.sizes = sizes
        self.all = tables

    def out(self, packet, head=14):
        self.w.count_out(self.tables, head, SCAN, TOP)
        return self.machine.run(self.loaded["receipt_out"], packet)

    def came(self, packet, head=14):
        self.w.count_in(self.tables, head)
        return self.machine.run(self.loaded["receipt_in"], packet)

    def asks(self, packet):
        self.w.note_asked(self.tables)
        return self.machine.run(self.loaded["receipt_asks"], packet)

    def rows(self, table=None):
        """[(address, kind, port, packets, bytes, card, group, program, marks, second)]"""
        out = []
        for key, value in self.all[table or self.tables.counts].lines.items():
            address, program, group, second, card, kind, marks = self.w.KEY.unpack(key)
            packets, size, port, ports = self.w.VALUE.unpack(value)
            out.append((self.w.address_text(address), self.w.KIND_NAMES[kind],
                        "several" if ports else port, packets, size, card, group,
                        program.rstrip(b"\0").decode(), marks, second))
        return out


@pytest.fixture
def kernel(w, monkeypatch):
    return Kernel(w, monkeypatch)


def scans(data, protocol=0x0800, **more):
    return Packet(data, protocol, group=more.pop("group", SCAN), cookie=5, **more)


V6, LINK = "2001:db8::7", "2001:db8::10"


@pytest.mark.parametrize("data, protocol, address, kind, port, marks", [
    (ip4(BOX, A, 6, tcp(443, 0x02)), 0x0800, A, "knock", 443, 0),
    (ip4(BOX, A, 6, tcp(443, 0x12)), 0x0800, A, "tcp", 443, 0),
    (ip4(BOX, A, 6, tcp(443, 0x10)), 0x0800, A, "tcp", 443, 0),
    (ip4(BOX, A, 6, tcp(53, 0x02)), 0x0800, A, "knock", 53, 4),
    (ip4(BOX, A, 6, tcp(8080, 0x02), options=b"\1" * 24), 0x0800, A, "knock", 8080, 0),
    (ip4(BOX, A, 17, udp(161)), 0x0800, A, "udp", 161, 0),
    (ip4(BOX, A, 17, udp(53)), 0x0800, A, "udp", 53, 4),
    (ip4(BOX, A, 17, udp(65535)), 0x0800, A, "udp", 65535, 0),
    (ip4(BOX, A, 1, b"\x08\0\0\0"), 0x0800, A, "ping", 0, 0),
    (ip4(BOX, A, 1, b"\x03\x03\0\0"), 0x0800, A, "other", 0, 0),
    (ip4(BOX, A, 47, b"\x03\x03\0\0"), 0x0800, A, "other", 0, 0),
    # pieces: the first of a small one ends before the flags, a later one has no head at all
    (ip4(BOX, A, 6, tcp(80, 2)[:8], fragment=0x2000), 0x0800, A, "tcp", 0, 0),
    (ip4(BOX, A, 6, tcp(53, 2), fragment=0x0001), 0x0800, A, "tcp", 0, 0),
    (ip4(BOX, A, 17, b""), 0x0800, A, "udp", 0, 0),
    (arp(True, BOX, A), 0x0806, A, "who_has", 0, 0),
    (arp(False, BOX, A), 0x0806, A, "other", 0, 0),
    (ip6(LINK, V6, 6, tcp(443, 0x02)), 0x86dd, V6, "knock", 443, 0),
    (ip6(LINK, V6, 17, udp(53)), 0x86dd, V6, "udp", 53, 4),
    (ip6(LINK, V6, 58, b"\x80\0\0\0"), 0x86dd, V6, "ping", 0, 0),
    (ip6(LINK, "ff02::1:ff00:7", 58, b"\x87\0\0\0" + b"\0" * 4 + socket.inet_pton(10, V6)),
     0x86dd, V6, "who_has", 0, 0),
    (ip6(LINK, "ff02::16", 0, b"\x3a\0\0\0"), 0x86dd, "ff02::16", "other", 0, 0),
    (b"\0" * 40, 0x888e, "", "other", 0, 0), (b"", 0x0800, "", "other", 0, 0),
    (b"\x45", 0x0800, "", "other", 0, 0), (b"\0\1", 0x0806, "", "other", 0, 0),
    (b"\x60" + b"\0" * 20, 0x86dd, "", "other", 0, 0)])
def test_what_a_packet_is(kernel, data, protocol, address, kind, port, marks):
    for head in (14, 0):                                    # a network card, and a VPN
        kernel.all[kernel.tables.counts].lines.clear()
        assert kernel.out(scans(HEAD[:head] + data, protocol), head) == -1
        size = head + len(data)
        assert kernel.rows() == [(address, kind, port, 1, size, 2, SCAN, "", marks, 1000)]


def test_a_card_whose_packets_cannot_be_read(kernel):
    assert kernel.out(scans(b"\0" * 60, 0x0800), None) == -1
    assert kernel.rows() == [("", "other", 0, 1, 60, 2, SCAN, "", 0, 1000)]


def test_packets_of_a_second_are_added_up(kernel):
    for port in (80, 80, 80):
        kernel.out(scans(HEAD + ip4(BOX, A, 6, tcp(port, 2))))
    assert kernel.rows()[0][1:5] == ("knock", 80, 3, 3 * 54)
    kernel.out(scans(HEAD + ip4(BOX, A, 6, tcp(81, 2)), pieces=10))
    assert kernel.rows()[0][1:5] == ("knock", "several", 13, 4 * 54)
    kernel.machine.second += 1
    kernel.out(scans(HEAD + ip4(BOX, A, 6, tcp(81, 2))))
    assert len(kernel.rows()) == 2


def test_the_name_of_the_program(kernel):
    kernel.w.note_name(kernel.tables)
    kernel.machine.program = b"httpx"
    assert kernel.machine.run(kernel.loaded["receipt_name"], Packet(b"", 0, cookie=5)) == 1
    kernel.machine.program = b"somebody else"               # whoever is at work just then
    kernel.out(scans(HEAD + ip4(BOX, A, 6, tcp(80, 2))))
    assert kernel.rows()[0][7] == "httpx"


def test_nmaps_address_questions_have_its_name_too(kernel):
    kernel.out(scans(HEAD + arp(True, BOX, A), 0x0806, family=17))
    assert kernel.rows()[0][7] == "nmap"
    kernel.out(scans(HEAD + ip4(BOX, A, 6, tcp(80, 2)), family=2))      # an ordinary socket
    assert kernel.rows()[1][7] == ""


def test_others_are_not_the_scan(kernel):
    for group in (OTHER, SCAN & 0xffffffff, 0, TOP):
        kernel.out(scans(HEAD + ip4(BOX, A, 17, udp(9)), group=group))
    assert [(r[6], r[8]) for r in kernel.rows()] == [(OTHER, 0), (5, 0), (0, 0), (TOP, 0)]


@pytest.mark.parametrize("later, its", [(0, 2), (10, 2), (11, 0), (-1, 2)])
def test_what_the_kernel_sends_for_the_scan(kernel, later, its):
    """"Who has 192.0.2.7?" belongs to whoever wanted to send there a moment ago. (-1: another
    processor was a moment ahead when the second changed.)"""
    question = Packet(HEAD + arp(True, BOX, A), 0x0806, group=0)
    assert kernel.asks(Packet(ip4(BOX, A, 6, tcp(80, 2)), 0x0800)) == 1
    kernel.machine.second += later
    kernel.out(question)
    assert kernel.rows()[0][8] == its
    kernel.out(Packet(HEAD + arp(True, BOX, "192.0.2.99"), 0x0806, group=0))
    assert kernel.rows()[1][8] == 0


def test_what_the_box_only_passes_on_is_never_the_scans(kernel):
    """Somebody on the hotspot talks to a device that is being scanned."""
    kernel.asks(Packet(ip4(BOX, A, 6, tcp(80, 2)), 0x0800))
    kernel.out(Packet(HEAD + ip4("192.0.3.9", A, 6, tcp(80, 2)), 0x0800, came_from=3))
    assert kernel.rows()[0][8] == 0


def test_a_refused_connection_after_nmap_knocked_through_a_packet_socket(kernel):
    kernel.out(scans(HEAD + ip4(BOX, A, 6, tcp(80, 2)), family=17))
    kernel.out(Packet(HEAD + ip4(BOX, A, 6, tcp(80, 4)), 0x0800, group=TOP))
    assert [r[8] for r in kernel.rows()] == [0, 2]


@pytest.mark.parametrize("data, protocol", [
    (b"", 0x0800), (b"\x45", 0x0800), (b"\x60", 0x86dd), (b"\0" * 60, 0x0806)])
def test_the_program_in_the_scans_way_lets_everything_pass(kernel, data, protocol):
    assert kernel.asks(Packet(data, protocol)) == 1


def test_what_comes_in(kernel):
    for data, protocol in ((ip4(A, BOX, 6, tcp(80, 0x12)), 0x0800), (arp(False, A, BOX), 0x0806),
                           (ip6(V6, LINK, 17, udp(9)), 0x86dd), (b"\1", 0x0800), (b"", 0x888e)):
        assert kernel.came(Packet(HEAD + data, protocol)) == -1
        assert kernel.came(Packet(data, protocol), 0) == -1
    assert [(r[0], r[3], r[8]) for r in kernel.rows()] == [(A, 4, 1), (V6, 2, 1)]


def test_a_full_table_loses_details_but_no_packet(w, monkeypatch):
    kernel = Kernel(w, monkeypatch, room=3)
    for i in range(1, 10):
        kernel.out(scans(HEAD + ip4(BOX, f"192.0.2.{i}", 17, udp(9))))
    assert len(kernel.rows()) == 3
    ((address, kind, _port, packets, *_more),) = kernel.rows(kernel.tables.rest)
    assert (address, kind, packets) == ("", "", 6)
    kernel.all[kernel.tables.rest].room = 1
    kernel.out(scans(HEAD + ip4(BOX, A, 17, udp(9)), card=3, pieces=4))
    assert kernel.all[kernel.tables.missed].lines[b"\0" * 4] == (4).to_bytes(8, "little")


def test_the_programs_only_look(kernel, w):
    """They call nothing but functions that read, and there is no way back up: they end."""
    kernel.out(scans(HEAD))
    kernel.came(Packet(HEAD, 0x0800))
    kernel.asks(Packet(b"", 0x0800))
    w.note_name(kernel.tables)
    looks = {w.TABLE_FIND, w.TABLE_SET, w.PROGRAM_NAME, w.READ_PACKET, w.SOCKET_NUMBER,
             w.GROUP_OF_PACKET, w.FULL_SOCKET, w.NOW}
    assert set(kernel.loaded) == {"receipt_out", "receipt_in", "receipt_asks", "receipt_name"}
    for name, lines in kernel.loaded.items():
        assert {line[4] for line in lines if line[0] == 0x85} <= looks, name
        assert all(line[3] >= 0 for line in lines if line[0] & 7 == 5), name
        assert len(lines) < 400 and [line[0] for line in lines].count(0x95) == 1


# --- the conversation -----------------------------------------------------------------------------
def asked(w, said: bytes):
    here, there = socket.socketpair(socket.AF_UNIX)
    with here, there:
        there.sendall(said)
        there.shutdown(socket.SHUT_WR)
        return w.Witness(here).asked_for()


def test_it_accepts_a_thread_of_the_process_that_asks(w):
    me = threading.get_native_id()
    assert asked(w, b'{"thread": %d}\n' % me) == (os.getpid(), me)


@pytest.mark.parametrize("said", [
    b"", b"\n", b"{}\n", b"[]\n", b"null\n",
    b'{"thread": 1}\n', b'{"thread": -1}\n', b'{"thread": 0}\n',
    b'{"thread": true}\n', b'{"thread": "1/../2"}\n', b'{"thread": 1.0}\n', b'{"thread": 1e999}\n',
    b'{"thread": 99999999999999999999}\n', b"[" * 190 + b"\n", b"\xff\xfe\n", b"x" * 5000,
    b'{"thread": %d' % os.getpid()])
def test_everything_else_is_refused(w, said):
    with pytest.raises(w.NoReceipt):
        asked(w, said)


def test_a_thread_of_somebody_else_is_refused(w):
    other = subprocess.Popen(["sleep", "5"])
    try:
        with pytest.raises(w.NoReceipt):
            asked(w, b'{"thread": %d}\n' % other.pid)
    finally:
        other.kill()
        other.wait()


def test_a_refusal_is_said_in_words(w, monkeypatch):
    here, there = socket.socketpair(socket.AF_UNIX)
    monkeypatch.setattr(w.socket, "socket", lambda fileno: here)
    monkeypatch.setattr(w.sys, "argv", ["sentinel-witness"])
    monkeypatch.setattr(w.signal, "signal", lambda *_a: None)
    there.sendall(b"hello\n")
    assert w.main() == 0
    assert json.loads(there.recv(500)) == {"version": run_mod.WITNESS,
                                           "no": "The question was not understood."}


# --- the units ------------------------------------------------------------------------------------
def unit(name: str) -> dict:
    out: dict = {}
    for key, value in re.findall(r"(?m)^(\w+)=(.*)$", (DEPLOY / "systemd" / name).read_text()):
        out.setdefault(key, []).append(value)
    return out


def test_the_way_in_is_the_one_the_scan_knows_and_only_for_the_group():
    door = unit("sentinel-witness.socket")
    assert door["ListenStream"] == [run_mod.SOCKET] and door["Accept"] == ["yes"]
    assert (door["SocketUser"], door["SocketGroup"], door["SocketMode"]) == (
        ["root"], ["sentinel"], ["0660"])
    assert int(door["MaxConnections"][0]) <= 4 and door["TriggerLimitIntervalSec"] == ["0"]


def test_the_service_runs_roots_copy_with_few_rights():
    service = unit("sentinel-witness@.service")
    assert service["ExecStart"] == ["/usr/local/libexec/sentinel-witness"]
    assert service["ExecStopPost"] == ["/usr/local/libexec/sentinel-witness sweep"]
    assert service["User"] == ["root"] and service["CollectMode"] == ["inactive-or-failed"]
    assert set(service["CapabilityBoundingSet"][0].split()) == {
        "CAP_BPF", "CAP_PERFMON", "CAP_NET_ADMIN", "CAP_DAC_OVERRIDE"}
    for switch in ("NoNewPrivileges", "ProtectHome", "PrivateTmp", "PrivateDevices",
                   "ProtectKernelModules", "ProtectKernelTunables", "RestrictSUIDSGID"):
        assert service[switch] == ["yes"]
    assert service["ProtectSystem"] == ["strict"] and "ProtectControlGroups" not in service
    assert service["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert not {"EnvironmentFile", "Environment", "Restart"} & set(service)


def test_the_program_uses_nothing_of_the_sentinel_folder():
    text = PROGRAM.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/python3 -I\n") and os.access(PROGRAM, os.X_OK)
    assert not re.search(r"(?m)^\s*(from|import) (core|plugins|dashboard)", text)
    assert "/home/" not in text and "subprocess" not in text and "os.system" not in text
