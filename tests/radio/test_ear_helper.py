# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Root's helper that writes a new ear: it must meet the new board and no other one, it gives the
password to the board and to nobody else, and it says in words why it does not go on. The boards
are invented (simusb.py); esptool, the USB tree and NetworkManager stand in a folder."""
from __future__ import annotations

import base64
import json
import os
import random
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from core.radio import outpost as o
from tests.radio.simusb import (BOX, CH340, CH343, CP210, ITSELF, OTHER, SCRIPT, SECRET, SENSOR,
                                Board, Usb, Wifi, load)

KEY = bytes(range(32))
PROGRAM = {0x0: b"\xe9" + bytes(11) + b"\x09\0" + bytes(9000), 0x8000: b"table" * 300,
           0x9000: b"\xff" * 0x7000, 0x10000: b"\xe9" + bytes(11) + b"\x09\0" + b"ear" * 40000}
NEW = Board("new", serial="5A00000002")
DESKS = 5000                             # 50,000 others were tried once, on 31 December 2026


@pytest.fixture
def usb(tmp_path):
    usb = Usb(tmp_path)
    usb.plug(Board("hub", "2109:3431", ports=0, hub=True), "1-1")
    usb.plug(SENSOR, "1-1.4")
    usb.read_by_dashboard("1-1.4")
    yield usb
    usb.close()


class Talk:
    """The dashboard's end of the line, and the helper at work in a thread."""

    def __init__(self, usb: Usb, kit=None, speaks=True, **sensor) -> None:
        self.usb, self.kit = usb, kit or usb.kit()
        ours, theirs = socket.socketpair()
        self.sock, self.said = ours, []
        self.sock.settimeout(20)
        self.lines = ours.makefile("rb")
        self.work = threading.Thread(target=lambda: (self.kit.serve(self.kit.Line(theirs)),
                                                     theirs.close()))
        self.work.start()
        self.speaks = speaks                               # does the dashboard hear the sensor?
        self.order(do="look", sensor={"name": "/dev/ttyACM0", "must": True, **sensor})

    def order(self, **said) -> None:
        self.sock.sendall(json.dumps(said).encode() + b"\n")

    def until(self, what: str) -> dict:
        """The next line that says ``what``."""
        while True:
            line = self.lines.readline()
            if not line:
                raise AssertionError(f"it ended without {what}: {self.said}")
            self.said.append(json.loads(line))
            if "listen" in self.said[-1] and self.speaks:
                self.order(do="speaks", since=self.said[-1]["listen"])
            if what in self.said[-1]:
                return self.said[-1]
            if "no" in self.said[-1]:
                raise AssertionError(self.said[-1]["no"])

    def plug(self, board: Board, socket: str) -> None:
        """What is plugged in before it has looked for the first time was there already."""
        while not any(x.get("look") in (self.kit.WAITS, self.kit.NOTHING) for x in self.said):
            self.until("look")
        self.usb.plug(board, socket)

    def write(self, key=KEY, files=None, **more) -> None:
        files = PROGRAM if files is None else files
        self.order(do="write", key=base64.b64encode(key).decode(),
                   files=[[at, len(data)] for at, data in files.items()], **more)
        try:
            for data in files.values():
                self.sock.sendall(data)
        except BrokenPipeError:                            # it has refused, and is gone
            pass

    def end(self) -> None:
        self.lines.close()
        self.sock.close()
        self.work.join(20)
        assert not self.work.is_alive()


@pytest.fixture
def talk(usb):
    made = []

    def make(**more):
        made.append(Talk(usb, **more))
        return made[-1]
    yield make
    for t in made:
        t.end()


# --- a set-up from the beginning to the end --------------------------------------------------
def test_a_new_board_is_written(usb, talk):
    t = talk()
    first = t.until("network")
    assert (first["network"], first["why"], first["hint"], first["others"]) \
        == ("Example Wi-Fi", "", "", [])
    assert first["sensor"] == {"usb": "1-1.4", "kind": CH343, "serial": "5A00000001"}
    assert _look(t, "WAITS")
    t.plug(NEW, "1-1.3")
    t.until("asks")
    assert t.until("board")["board"] == {"name": "ESP32-S3", "flash": 16,
                                         "mac": "02:00:00:00:0B:01"}
    t.write()
    assert t.until("done") == {"done": True, "mac": "02:00:00:00:0B:01"}
    memory = usb.memory(NEW)
    for at, data in PROGRAM.items():
        assert memory[at:at + len(data)] == data
    assert o.settings_of(memory[o.SETTINGS_AT:o.SETTINGS_AT + 4096]) == o.Settings(
        KEY, socket.inet_aton(BOX), b"Example Wi-Fi", SECRET.encode(), b"EG")
    percent = [x["writes"] for x in t.said if "writes" in x]
    assert percent == sorted(set(percent)) and percent[0] == 0 and percent[-1] > 90
    assert [x["board"] for x in usb.touched] == ["new", "new"]
    words = usb.touched[1]["words"]
    assert [w for w in words if w.startswith("0x")] == ["0x0", "0x8000", "0x9000", "0x10000",
                                                         "0x310000"]
    assert "keep" in words and "--no-stub" in words


def test_the_password_is_said_to_nobody(usb, talk, capfd):
    usb.wifis["u2"] = Wifi("Lab-WiFi", password=OTHER)
    usb.sight.append(("Lab-WiFi", 2412))
    t = talk()
    assert t.until("network")["others"] == [["Lab-WiFi", ""]]
    t.plug(NEW, "1-1.3")
    t.until("board")
    t.write(network="Lab-WiFi")
    t.until("done")
    everything = json.dumps(t.said) + json.dumps(usb.touched) + str(usb.asked) + "".join(
        capfd.readouterr())
    for secret in (SECRET, OTHER, base64.b64encode(KEY).decode(), KEY.hex()):
        assert secret not in everything
    assert OTHER not in repr(t.kit.Net("a", "", "", OTHER))
    assert o.settings_of(usb.memory(NEW)[o.SETTINGS_AT:]).password == OTHER.encode()
    kept = [p for p in usb.root.rglob("*") if p.is_file() and not p.name.startswith("flash-")]
    assert not any(OTHER.encode() in p.read_bytes() for p in kept)


@pytest.mark.parametrize("n", range(12))
def test_the_settings_are_what_the_language_says(n):
    r, kit = random.Random(n), load()
    name = "".join(r.choices("abcäöشبكة wifi", k=r.randint(1, 12)))
    net = kit.Net(name, "", "", "x" * r.choice([0, 8, 63, 64]))
    key, box = r.randbytes(32), r.randbytes(4)
    assert kit.settings(key, net, box, b"EG") == o.settings_image(o.Settings(
        key, box, name.encode(), net.password.encode(), b"EG"))
    assert (kit.SETTINGS_AT, kit.SETTINGS_BYTES, kit.EAR_PORT) \
        == (o.SETTINGS_AT, o.SETTINGS_BYTES, o.PORT)


def test_a_cable_that_is_weak_gets_a_second_try_at_a_lower_speed(usb, talk):
    t = talk()
    t.plug(Board("new", serial="2", mood="slow"), "1-1.3")
    t.until("board")
    t.write()
    t.until("done")
    speeds = [x["words"][x["words"].index("--baud") + 1] for x in usb.touched[1:]]
    assert speeds == ["460800", "115200"]


def test_a_board_that_fails_has_no_password_on_it(usb, talk):
    t, weak = talk(), Board("new", serial="2", mood="weak")
    t.plug(weak, "1-1.3")
    t.until("board")
    t.write()
    assert t.until("no")["no"] == t.kit.NOT_WRITTEN
    assert SECRET.encode() not in usb.memory(weak)


def test_who_hangs_up_while_it_writes_leaves_no_half_written_board(usb, talk):
    t = talk()
    t.plug(NEW, "1-1.3")
    t.until("board")
    t.write()
    t.until("writes")
    t.end()
    assert o.settings_of(usb.memory(NEW)[o.SETTINGS_AT:]) is not None


# --- the box's own sensor board --------------------------------------------------------------
def nothing_touched(usb, t):
    t.end()
    assert usb.touched == [] or {x["board"] for x in usb.touched} == {"new"}


@pytest.mark.parametrize("name", ["/dev/ttyACM0", "/dev/serial/by-path/usb-0:1-1.4:1.0",
                                  f"/dev/serial/by-id/usb-{CH343.replace(':', '_')}_none-if00"])
def test_a_twin_without_a_serial_number(usb, talk, name):
    """Both boards say exactly the same of themselves."""
    usb.unplug("1-1.4")
    usb.plug(Board("sensor"), "1-1.4")
    usb.read_by_dashboard("1-1.4")
    t = talk(name=name)
    t.until("look")
    t.plug(Board("new"), "1-1.3")
    if "by-id" in name:                                    # the new one has taken this name
        assert _look(t, "SENSORS_NAME") and usb.touched == []
        return
    t.until("board")
    assert {x["board"] for x in usb.touched} == {"new"}


def _look(t, name):
    want = getattr(t.kit, name)
    while t.until("look")["look"] != want:
        pass
    return True


def test_the_sensor_board_that_is_pulled_out_ends_it(usb, talk):
    t = talk()
    t.until("look")
    usb.unplug("1-1.4")
    assert t.until("no")["no"] == t.kit.SENSOR_GONE
    usb.plug(SENSOR, "1-1.3")                              # in another socket
    t = talk(name="/dev/serial/by-path/usb-0:1-1.4:1.0")
    assert t.until("no")["no"] == t.kit.SENSOR_SILENT
    assert usb.touched == []


def test_even_when_it_was_so_quick_that_nobody_saw_it(usb, talk):
    kit = usb.kit()
    kit.TURN_S = .4
    t = talk(kit=kit)
    t.until("look")
    t.plug(SENSOR, "1-1.4")                                # out and in again
    assert t.until("no")["no"] == kit.SENSOR_GONE


def test_a_swap_after_the_board_was_asked(usb, talk):
    t = talk()
    t.plug(NEW, "1-1.3")
    t.until("board")
    usb.unplug("1-1.3"), usb.unplug("1-1.4")
    t.plug(SENSOR, "1-1.3")
    try:
        t.write()
    except BrokenPipeError:                    # on a busy Pi it has said no before it was asked
        pass
    assert t.until("no")["no"] in (t.kit.SENSOR_GONE, "The board was pulled out. Begin again.")
    nothing_touched(usb, t)
    assert len(usb.touched) == 1


@pytest.mark.parametrize("mood", ["good", "dumb"])
def test_a_cable_in_the_second_socket_of_the_sensor_board(usb, talk, mood):
    """It looks like a new board. It is asked what it is, and then nobody hears the sensor."""
    kit = usb.kit()
    kit.PROOF_S = .6
    t = talk(kit=kit)
    t.until("look")
    t.plug(Board("sensor", ITSELF, "02:00:00:00:0A:01", mood=mood), "1-1.3")
    t.until("asks")
    t.speaks = False
    assert t.until("no")["no"] == kit.SECOND_SOCKET
    assert not any("board" in x for x in t.said)
    assert all("flash_id" in x["words"] for x in usb.touched)
    assert usb.touched[-1]["words"][-2:] == ["hard_reset", "flash_id"]      # it starts anew


def test_the_first_word_is_not_taken_for_the_second_one(usb, talk):
    kit = usb.kit()
    kit.PROOF_S = .6
    t = talk(kit=kit)
    t.plug(NEW, "1-1.3")
    t.until("asks")
    t.speaks = False
    t.order(do="speaks", since=1)                          # it was late
    assert t.until("no")["no"] == kit.SECOND_SOCKET


def test_the_other_way_round_the_address_tells_it(usb, talk):
    """The box uses the chip's own socket. The new one is the converter of the same board."""
    usb.plug(Board("sensor", ITSELF, "02:00:00:00:0A:01"), "1-1.4")
    usb.read_by_dashboard("1-1.4")
    t = talk()
    t.plug(Board("sensor", CH343, "5A1", mac="02:00:00:00:0a:01"), "1-1.3")
    assert t.until("no")["no"] == t.kit.SECOND_SOCKET


def test_a_sensor_board_that_is_silent_is_nobody_to_compare_with(usb, talk):
    kit = usb.kit()
    kit.PROOF_S = .5
    t = talk(kit=kit, speaks=False)
    assert t.until("look")["look"] == kit.PROVES
    usb.plug(NEW, "1-1.3")
    assert t.until("no")["no"] == kit.SENSOR_SILENT
    (usb.root / "proc/1000/fd/7").unlink()                 # nobody reads from its port
    t = talk()
    assert t.until("no")["no"] == t.kit.SENSOR_SILENT
    assert usb.touched == []


def test_a_port_that_somebody_uses_is_left_alone(usb, talk):
    kit = usb.kit()
    kit.CALM_S = 1.0
    t = talk(kit=kit)
    t.plug(NEW, "1-1.3")
    held = usb.root / "proc/4242/fd"
    held.mkdir(parents=True)
    (held / "3").symlink_to(os.readlink(usb.root / "dev" / usb.port("1-1.3")))
    assert _look(t, "IN_USE")
    assert usb.touched == []


def test_a_port_whose_users_nobody_can_see_is_left_alone(usb, monkeypatch):
    kit = usb.kit()
    (usb.root / "proc/77").mkdir()
    (usb.root / "proc/77/fd").mkdir(mode=0)
    if os.geteuid() == 0 or os.access(usb.root / "proc/77/fd", os.R_OK):
        pytest.skip("this user can see everything")
    assert kit.used_by_somebody(5)
    (usb.root / "proc/77/fd").chmod(0o700)


def test_a_name_that_belongs_to_another_board_by_now(usb):
    kit = usb.kit()
    usb.plug(NEW, "1-1.3")
    thing = next(t for t in kit.things().values() if t.usb == "1-1.3")
    usb.plug(Board("third", serial="3"), "1-1.3")          # the same port, the same socket
    with pytest.raises(kit.NoKit):
        kit.Pinned(thing)


# --- any order of plugs ----------------------------------------------------------------------
class Desk:
    """Boards with one or two sockets that somebody plugs in and out at random; the kernel's
    names. No files: this is for many thousand tries."""

    def __init__(self, r: random.Random, kit) -> None:
        self.r, self.kit, self.number = r, kit, 1
        self.serials = r.choice([["", "", "", ""], ["0001"] * 4, list("abcd"), ["", "a", "a", ""]])
        kinds = r.choice([[CH343] * 4, [CP210] * 4, [CH343, CH340, CH343, ITSELF]])
        self.kinds, self.second = kinds, r.random() < .5
        self.places = {}                                   # socket -> (board, Thing)
        self.ports = {}                                    # name -> socket

    def plug(self, board: int, socket: str) -> None:
        if any(b == board for b, _ in self.places.values()):
            return
        self.unplug(socket)
        self.number += 1
        kind, serial = self.kinds[board], self.serials[board]
        if self.second and self.r.random() < .3:           # the chip's own USB socket
            kind, serial = ITSELF, f"02:00:00:00:00:0{board}"
        stem = "ttyACM" if kind in (ITSELF, CH343) else "ttyUSB"
        name = next(f"{stem}{n}" for n in range(9) if f"{stem}{n}" not in self.ports)
        self.ports[name] = socket
        self.places[socket] = board, self.kit.Thing(socket, self.number, kind, serial, (name,),
                                                    False)

    def unplug(self, socket: str) -> None:
        if self.places.pop(socket, None):
            self.ports = {n: s for n, s in self.ports.items() if s != socket}

    def something(self) -> None:
        socket = self.r.choice(["1-1.1", "1-1.2", "1-1.3", "1-1.4"])
        if self.r.random() < .4:
            self.unplug(socket)
        else:
            self.plug(self.r.randrange(4), socket)

    def named(self, name: str):
        """As port_named(): a port, or the socket of one."""
        if name.startswith("tty"):
            return name if name in self.ports else None
        if name == "by-id":                                # the last one that says the same
            alike = [t for _b, t in self.places.values() if t[2:4] == self.alike]
            return max(alike, key=lambda t: t.number).ports[0] if alike else None
        return next((n for n, s in self.ports.items() if s == name), None)

    def seen(self) -> dict:
        return {t.key: t for _b, t in self.places.values()}

    def whose(self, thing) -> int:
        return next(b for b, t in self.places.values() if t.key == thing.key)


def test_no_order_of_plugs_leads_to_the_sensor_board():
    """Many desks: the board 0 is the sensor. Whatever is chosen is never that one."""
    kit, chosen, refused = load(), 0, 0
    for seed in range(DESKS):
        r = random.Random(seed)
        desk = Desk(r, kit)
        kit.port_named = desk.named
        desk.plug(0, "1-1.4")
        first = desk.places["1-1.4"][1]
        name = r.choice([first.ports[0], "1-1.4", "by-id"])
        desk.alike = first[2:4]
        read = desk.named(name)                            # the port that the dashboard has open
        kit.held = lambda port, desk=desk: port == read
        reads = desk.ports[read]
        was = {"usb": first.usb, "kind": first.kind, "serial": first.serial}
        for _ in range(r.randrange(4)):
            desk.something()
            if desk.ports.get(read) != reads or r.random() < .1:
                read = desk.named(name)                    # it opens the port once more
                reads = desk.ports.get(read)
        try:
            watch = kit.Watch(desk.seen(), {"name": name, "must": True, "was": was}, 0.0)
            open_ = desk.places.get(reads)                 # what it reads from, plugged in as now
            for turn in range(1, 30):
                for _ in range(r.choice([0, 0, 0, 1, 1, 3])):
                    desk.something()
                    if open_ is None or desk.places.get(open_[1].usb) != open_:
                        open_ = desk.places.get(desk.ports.get(desk.named(name)))
                    if open_ and open_[0] == 0:
                        watch.speaks()
                if open_ and open_[0] == 0:
                    watch.speaks()
                one, text = watch.look(desk.seen(), turn * 1.0)
                assert text or one
                if one:
                    assert desk.whose(one) != 0, (seed, turn)
                    chosen += 1
                    break
        except kit.NoKit:
            refused += 1
    print(f"{chosen} chosen, {refused} refused")
    assert chosen > 700 and refused > 700


def test_with_the_sensor_switched_off_its_marks_still_count():
    """Then nobody can say for certain which one it is. What was plugged in before is not touched,
    nor what looks like the board that once was the sensor."""
    kit, chosen = load(), 0
    for seed in range(DESKS):
        r = random.Random(seed)
        desk = Desk(r, kit)
        desk.second = False                                # in its other socket nobody knows it
        kit.port_named = desk.named
        desk.plug(0, "1-1.4")
        first = desk.places["1-1.4"][1]
        for _ in range(r.randrange(5)):
            desk.something()
        before = {b for b, _t in desk.places.values()}
        watch = kit.Watch(desk.seen(), {"name": "ttyACM0", "must": False, "was": {
            "usb": first.usb, "kind": first.kind, "serial": first.serial}}, 0.0)
        for turn in range(1, 30):
            for _ in range(r.choice([0, 0, 0, 1, 1, 3])):
                desk.something()
            one, _text = watch.look(desk.seen(), turn * 1.0)
            if one:
                board = desk.whose(one)
                assert board != 0, (seed, turn)
                assert board not in before or desk.serials[board] != "", (seed, turn)
                chosen += 1
                break
    assert chosen > 500


# --- what is new -----------------------------------------------------------------------------
@pytest.mark.parametrize("board, text", [
    (Board("phone", "18d1:4ee7", "x", ports=0), "not a board that can be an ear"),
    (Board("stick", "0951:1666", "x", ports=0), "(USB number 0951:1666)"),
    (Board("modem", "1a86:55d4", ports=1), "not a board that can be an ear"),
    (Board("new", CH340, ports=0), "cannot talk to it"),
    (Board("new", CP210, "0001", "ESP32"), "This is an ESP32. An ear has to be an ESP32-S3."),
    (Board("new", ITSELF, "02:..", "ESP32-C3"), "This is an ESP32-C3."),
    (Board("new", flash="2MB"), "too small"),
    (Board("new", flash="512KB"), "too small"),
    (Board("new", mood="octal"), "eight data lines"),
    (Board("new", mood="dumb"), "Hold down its button BOOT"),
    (Board("new", mood="locked"), "locked"),
], ids=lambda x: "" if isinstance(x, str) else f"{x.name}-{x.kind}-{x.chip}-{x.flash}-{x.mood}")
def test_what_is_no_ear_is_told_and_not_written(usb, talk, board, text):
    t = talk()
    t.plug(board, "1-1.3")
    while text not in t.until("look")["look"]:
        pass
    assert not any("write_flash" in x["words"] for x in usb.touched)
    # The right one can be plugged in afterwards.
    usb.unplug("1-1.3")
    t.plug(NEW, "1-1.2")
    assert t.until("board")


def test_a_hub_with_the_new_board_on_it(usb, talk):
    t = talk()
    t.plug(Board("second hub", "05e3:0608", ports=0, hub=True), "1-1.3")
    t.plug(NEW, "1-1.3.2")
    assert t.until("board")


def test_two_new_boards_are_one_too_many(usb, talk):
    kit = usb.kit()
    kit.CALM_S = .4
    t = talk(kit=kit)
    t.until("look")
    t.plug(NEW, "1-1.3")
    t.plug(Board("third", serial="3"), "1-1.2")
    _look(t, "TWO")
    assert usb.touched == []
    usb.unplug("1-1.2")
    t.until("board")
    assert [x["board"] for x in usb.touched] == ["new"]


def test_a_board_that_was_there_before_has_to_be_plugged_in_again(usb, talk, monkeypatch):
    usb.plug(NEW, "1-1.3")
    kit = usb.kit()
    kit.SLOW_S = .1
    t = talk(kit=kit)
    _look(t, "NOTHING")
    assert usb.touched == []
    t.plug(NEW, "1-1.3")
    t.until("board")


def test_a_chip_with_its_own_usb_that_starts_anew_is_still_the_same(usb, talk):
    t, new = talk(), Board("new", ITSELF, "02:00:00:00:0B:01")
    t.plug(new, "1-1.3")
    t.until("board")
    t.plug(new, "1-1.3")
    time.sleep(.3)
    t.write()
    t.until("done")
    assert not any("gone" in x for x in t.said) and len(usb.touched) == 2


def test_the_board_is_pulled_out_before_the_owner_says_yes(usb, talk):
    t = talk()
    t.plug(NEW, "1-1.3")
    t.until("board")
    usb.unplug("1-1.3")
    t.until("gone")
    t.plug(NEW, "1-1.2")
    t.until("board")


# --- orders ----------------------------------------------------------------------------------
@pytest.mark.parametrize("change", [
    lambda f: f.pop(0x9000), lambda f: f.update({0x310000: b"mine"}),
    lambda f: f.update({0x0: b"x" * 5000}), lambda f: f.update({0x8000: b"x" * 5000}),
    lambda f: f.update({0x10000: b"\xe9" + bytes(11) + b"\x05\0" + bytes(5000)}),
    lambda f: f.update({0x9000: b""})],
    ids=["one-missing", "own-settings", "no-program", "too-long", "another-chip", "empty"])
def test_only_a_program_for_an_ear_is_written(usb, talk, change):
    t, files = talk(), dict(PROGRAM)
    change(files)
    t.plug(NEW, "1-1.3")
    t.until("board")
    t.write(files=files)
    assert "no program for" in t.until("no")["no"]
    assert len(usb.touched) == 1


@pytest.mark.parametrize("raw", [b"\n", b"5\n", b"{\n", b'{"do": "write"}\n', b"[" * 9000 + b"\n",
                                 b"x" * 9000, b'{"do": "look", "sensor": 5}\n', b""])
def test_orders_that_make_no_sense(usb, raw):
    kit = usb.kit()
    kit.ORDER_S, kit.LOOKS_S = .3, .3
    ours, theirs = socket.socketpair()
    ours.sendall(raw)
    kit.serve(kit.Line(theirs))
    ours.close(), theirs.close()
    assert usb.touched == []


@pytest.mark.parametrize("name", ["\0", "\ud800", "/dev/" + "a" * 5000, "/etc/shadow", ["x"], 5,
                                  "/dev/../etc/shadow"])
def test_the_name_of_a_port_is_looked_for_in_dev_and_nowhere_else(usb, talk, name):
    t = talk(name=name, must=False)
    assert t.until("no")["no"] == t.kit.NO_NAME and len(t.said) == 1


def test_a_wifi_that_is_no_word_is_refused(usb, talk):
    t = talk()
    t.plug(NEW, "1-1.3")
    t.until("board")
    t.write(network=["Example Wi-Fi"])
    assert t.until("no")["no"] == "This Wi-Fi cannot be used for an ear."
    assert len(usb.touched) == 1


def test_one_board_after_the_other(usb, talk):
    first = talk()
    first.until("look")
    second = talk()
    assert second.until("no")["no"] == "Another board is being set up already."


def test_without_esptool(usb, talk):
    (usb.root / "usr/lib/python3/dist-packages/esptool/__main__.py").unlink()
    t = talk()
    assert "Debian's package esptool" in t.until("no")["no"]


# --- the Wi-Fi -------------------------------------------------------------------------------
@pytest.mark.parametrize("wifi, why, hint", [
    (Wifi(), "", ""), (Wifi(how="sae"), "", ""), (Wifi(password="a" * 64), "", ""),
    (Wifi(how="", password=""), "", "no password"), (Wifi(hidden="yes"), "", "hides its name"),
    (Wifi(how="wpa-eap", password=""), "user name", ""), (Wifi(how="none"), "WPA2 or WPA3", ""),
    (Wifi(how="owe", password=""), "WPA2 or WPA3", ""),
    (Wifi(password="", flags="1"), "not saved", ""), (Wifi(password=""), "could not be read", ""),
    (Wifi(password="short", how="sae"), "length", ""), (Wifi("x" * 33), "signs", ""),
    (Wifi("bad \ufffd"), "signs", "")])
def test_which_wifi_an_ear_can_use(usb, wifi, why, hint):
    usb.wifis, usb.sight = {"u1": wifi}, [(wifi.name, 2412)]
    own, others = usb.kit().networks()
    assert why in own.why and bool(why) == bool(own.why) and hint in own.hint and others == {}


def test_a_wifi_on_5_ghz_only_and_its_second_name(usb):
    usb.wifis["u2"], usb.wifis["u3"] = Wifi("Example 2.4", password=OTHER), Wifi("Far away")
    usb.sight = [("Example Wi-Fi", 5180), ("Example 2.4", 2462)]
    own, others = usb.kit().networks()
    assert "not heard on 2.4 GHz" in own.why and list(others) == ["Example 2.4"]
    usb.late = [("Example Wi-Fi", 2462)]                   # it was heard at the second look
    assert usb.kit().networks()[0].why == ""


def test_over_a_cable_the_owner_chooses(usb, talk):
    usb.own = "u7"
    t = talk()
    first = t.until("network")
    assert (first["network"], first["others"]) == ("", [["Example Wi-Fi", ""]])
    assert "on a cable" in first["why"]
    t.plug(NEW, "1-1.3")
    t.until("board")
    t.write()
    assert t.until("no")["no"] == "This Wi-Fi cannot be used for an ear."


def test_a_box_in_no_network(usb, talk):
    (usb.root / "proc/net/route").write_text("Iface\n")
    assert talk().until("no")["no"] == "The box is in no network now."


@pytest.mark.parametrize("land, want", [("country EG: DFS-ETSI", b"EG"), ("country 00: x", b"01"),
                                        ("", b"01"), ("country US: DFS-FCC", b"US")])
def test_the_country(usb, land, want):
    usb.land = land
    assert usb.kit().country() == want


# --- from a terminal -------------------------------------------------------------------------
@pytest.mark.parametrize("ask", [False, True])
def test_try_only_looks(usb, capsys, monkeypatch, ask):
    kit = usb.kit()
    monkeypatch.setattr(kit.os, "geteuid", lambda: 0)
    timer = threading.Timer(.3, lambda: usb.plug(NEW, "1-1.3"))
    timer.start()
    assert kit.look_only(["ask"] if ask else []) == 0
    timer.join()
    said = capsys.readouterr().out
    assert "sensor board hangs at USB 1-1.4 (1a86:55d3). It is not touched." in said
    assert "Nothing was written." in said and "0x310000" in said and SECRET not in said
    assert "Example" not in said
    assert [x["board"] for x in usb.touched] == (["new"] if ask else [])
    assert all("hard_reset" in x["words"] for x in usb.touched)
    assert not any("write_flash" in x["words"] for x in usb.touched)


def test_the_script_by_itself():
    """As root would start it: with the system's Python, and nothing of the project in reach."""
    done = subprocess.run(["/usr/bin/python3", "-I", str(SCRIPT), "try"], capture_output=True,
                          text=True, timeout=60, cwd="/")
    assert done.returncode == 1 and "Only root can do this" in done.stdout
    text = Path(SCRIPT).read_text()
    assert text.startswith("#!/usr/bin/python3 -I\n") and "import core" not in text
    assert "from core" not in text and os.access(SCRIPT, os.X_OK)
