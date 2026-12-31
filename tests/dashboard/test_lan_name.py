# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The box says its name by itself where no question for it arrives (dashboard.lan_name).

The network of these tests is the loopback network, with a group and ports of its own. Nothing
leaves the machine, and the real service for names hears nothing of it.
"""
from __future__ import annotations

import asyncio
import socket
import struct
from types import SimpleNamespace

import pytest

from core.config import Config
from core.radio import settings
from dashboard import lan, lan_name
from dashboard.lan_name import Name

BOX, OTHER, THIRD = "127.0.0.2", "127.0.0.3", "127.0.0.4"
GROUP = "239.77.77.77"


def ear(ip, group, port):
    """What another program does that listens for the same."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((group, port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                 socket.inet_aton(group) + socket.inet_aton(ip))
    s.settimeout(2)
    return s


def tell(ip, group, port, data=b"x"):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((ip, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
        s.sendto(data, (group, port))


@pytest.fixture
def groups(monkeypatch):
    """Two groups that nobody else uses, and a machine whose only address is BOX."""
    ports = []
    for name in ("NAMES", "OFFERS"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((GROUP, 0))
            ports.append(s.getsockname()[1])
        monkeypatch.setattr(lan_name, name, (GROUP, ports[-1]))
    monkeypatch.setattr(lan_name, "is_own", lambda ip: ip == THIRD)
    return ports


def test_it_hears_others_but_not_the_box_itself(groups):
    names, offers = groups
    here = Name(BOX, 100.0)
    beside = ear(BOX, GROUP, names)                             # Avahi loses nothing by it
    try:
        assert here.silent(130.0) == 30
        tell(BOX, GROUP, names)
        tell(THIRD, GROUP, names)                               # another address of the machine
        here.listen(130.0)
        assert here.silent(130.0) == 30 and beside.recvfrom(9)[1][0] == BOX
        tell(OTHER, GROUP, offers)
        here.listen(131.0)
        assert here.silent(135.0) == 4
        tell(OTHER, GROUP, names)
        here.listen(140.0)
        assert here.silent(140.0) == 0
        assert [beside.recvfrom(9)[1][0] for _ in range(2)] == [THIRD, OTHER]
    finally:
        beside.close()
        here.close()


def test_what_it_says_is_an_answer_that_the_others_understand(groups):
    here, other = Name(BOX, 0.0), ear(BOX, GROUP, groups[0])
    try:
        here.say("sentinel-2.local")
        data, (who, port) = other.recvfrom(500)
    finally:
        other.close()
        here.close()
    assert (who, port) == (BOX, groups[0])                      # not from the port for names: no answer
    assert struct.unpack("!6H", data[:12]) == (0, 0x8400, 0, 1, 0, 0)
    assert data[12:30] == b"\x0asentinel-2\x05local\x00"
    kind, cls, ttl, length = struct.unpack("!HHIH", data[30:40])
    assert (kind, cls & 0x7FFF, cls >> 15, ttl, length) == (1, 1, 1, 120, 4)
    assert socket.inet_ntoa(data[40:]) == BOX


def test_a_name_that_no_packet_can_hold_ends_nothing(groups):
    here = Name(BOX, 0.0)
    here.say("x" * 300 + ".local")
    here.close()
    here.say("sentinel.local")                                  # the network has gone
    assert here.silent(1000.0) == 0


def test_where_it_cannot_listen_it_keeps_quiet(monkeypatch):
    monkeypatch.setattr(lan_name, "NAMES", ("203.0.113.1", 1))  # no group, and not ours
    here = Name(BOX, 0.0)
    here.listen(5000.0)
    here.say("sentinel.local")
    assert here.silent(5000.0) == 0


def test_which_addresses_are_the_boxs_own():
    assert lan_name.is_own("127.0.0.9") and not lan_name.is_own("192.0.2.77")


TABLE = """IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         00:00:5e:00:53:01     *        wlan9
192.0.2.30       0x1         0x0         00:00:5e:00:53:34     *        wlan9
192.0.2.31       0x1         0x0         00:00:00:00:00:00     *        wlan9
192.0.2.40       0x1         0x2         00:00:5e:00:53:40     *        wlan9
192.0.2.50       0x1         0x2         00:00:5e:00:53:50     *        wlan9
198.51.100.7     0x1         0x2         00:00:5e:00:53:77     *        eth9
"""


@pytest.fixture
def table(tmp_path, monkeypatch):
    path = tmp_path / "arp"
    path.write_text(TABLE, encoding="ascii")
    monkeypatch.setattr(lan_name, "ARP", path)
    monkeypatch.setattr(lan_name.socket, "if_nameindex", lambda: [(1, "lo"), (2, "wlan9"), (3, "eth9")])
    monkeypatch.setattr(lan_name, "address_of", {
        "lo": ("127.0.0.1", ""), "wlan9": ("192.0.2.9", ""), "eth9": ("198.51.100.9", "")}.get)
    return path


def test_whom_it_has_had_to_do_with(table):
    """Of this network only, and not who is to be left alone, by either of his addresses."""
    assert lan_name.in_touch("192.0.2.9") == ["192.0.2.1", "192.0.2.30", "192.0.2.40", "192.0.2.50"]
    assert lan_name.in_touch("192.0.2.9", ("192.0.2.40", "00:00:5E:00:53:50")) == ["192.0.2.1", "192.0.2.30"]
    assert lan_name.in_touch("198.51.100.9") == ["198.51.100.7"]
    assert lan_name.in_touch("203.0.113.9") == []
    table.unlink()
    assert lan_name.in_touch("192.0.2.9") == []


def test_each_of_them_gets_one_empty_packet(groups, monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as there:
        there.bind((OTHER, 0))
        there.settimeout(2)
        monkeypatch.setattr(lan_name, "DISCARD", there.getsockname()[1])
        asked = []
        monkeypatch.setattr(lan_name, "in_touch", lambda ip, alone: (asked.append((ip, alone)), [
            "no address", OTHER])[1])
        here = Name(BOX, 0.0)
        here.remind(("192.0.2.40",), 500.0)
        here.close()
        assert here.due == 500 + lan_name.REMIND_S
        assert there.recvfrom(9)[0] == b"" and asked == [(BOX, ("192.0.2.40",))]
        assert here.others == ["no address", OTHER]


class Heard:
    """A network in which somebody was heard last at the second ``heard``."""

    def __init__(self, heard=0.0, others=("192.0.2.1", "192.0.2.30")):
        self.heard, self.others, self._there, self.said, self.alone = heard, [], list(others), [], []
        self.due = 0.0

    def listen(self, now): pass

    def silent(self, now): return now - self.heard

    def say(self, name): self.said.append(name)

    def remind(self, alone, now):
        self.due, self.others = now + lan_name.REMIND_S, self._there
        self.alone.append(alone)


def at(door, *times):
    for now in times:
        asyncio.run(door._aloud(now))


def test_it_says_its_name_only_while_nobody_is_heard(tmp_path, monkeypatch):
    config = Config(root=tmp_path)
    settings.save(config, leave_alone=["192.0.2.40"])
    asked = []
    monkeypatch.setattr(lan, "name", lambda: (asked.append(1), "sentinel.local")[1])
    door, wifi, cable, hotspot = lan.Lan(80, config), Heard(), Heard(50.0), Heard(others=())
    door.names = {"192.0.2.9": wifi, "198.51.100.9": cable, "10.42.1.1": hotspot}
    at(door, 80.0)
    assert not (wifi.said or wifi.alone or asked)               # that may be chance
    at(door, 90.0, 91.5, 93.0)
    assert wifi.said == ["sentinel.local"] * 3 and not cable.said and not cable.alone
    assert wifi.alone == [("192.0.2.40",)] and len(asked) == len(hotspot.alone) == 1
    assert not hotspot.said                                     # nobody is there
    at(door, 149.9)
    assert len(wifi.alone) == 1 and len(cable.said) == len(cable.alone) == 1     # each has its own time
    at(door, 151.0)
    assert len(wifi.alone) == 2 and len(cable.said) == 2 and len(cable.alone) == 1
    wifi.heard = 151.0
    at(door, 152.0, 230.0)
    assert len(wifi.said) == 5
    monkeypatch.setattr(lan, "name", lambda: "")                # nobody announces a name
    at(door, 400.0)
    assert len(wifi.said) == 5 and len(wifi.alone) == 3         # the number needs the reminder, too


@pytest.mark.parametrize("silent,others,named,said", [
    ([599], 2, True, ""), ([600], 2, True, "for 10 minutes "), ([7199], 5, True, "for 119 minutes "),
    ([7200], 5, True, "for 2 hours "), ([90000], 5, True, "for 25 hours "),
    ([9000], 1, True, ""),                                      # the router alone: who should speak?
    ([9000], 2, False, ""),                                     # there is no name to miss
    ([9000, 5], 2, True, ""), ([9000, 700], 2, True, "for 11 minutes ")])
def test_health_says_that_the_name_may_not_be_found(monkeypatch, silent, others, named, said):
    monkeypatch.setattr(lan, "name", lambda: "sentinel.local" if named else "")
    monkeypatch.setattr(lan, "time", SimpleNamespace(monotonic=lambda: 100_000.0))
    door = lan.Lan(80)
    for i, s in enumerate(silent, 9):
        door.open[f"192.0.2.{i}"] = lambda: None
        door.names[f"192.0.2.{i}"] = x = Heard(100_000.0 - s, ["192.0.2.1"] * others)
        x.remind((), 0.0)
    words = door.words()
    assert (words["level"] == "warn") == bool(said)
    if said:
        assert said in words["note"] and "http://192.0.2.9" in words["note"]
        assert "http://sentinel.local, may not be found" in words["note"]
        assert "{" not in words["note"]
    else:
        assert "may not" not in words["note"]


def test_a_network_that_is_left_is_no_longer_listened_to(monkeypatch):
    made, here = [], ["127.0.0.2"]

    class Kept(Heard):
        def __init__(self, ip, now):
            super().__init__()
            made.append(self)

        def close(self): self.closed = True

    async def listen(sock):
        return sock.close
    monkeypatch.setattr(lan, "Name", Kept)
    monkeypatch.setattr(lan, "addresses", lambda config: list(here))
    door = lan.Lan(0)
    asyncio.run(door.look(listen))
    assert door.names == {"127.0.0.2": made[0]}
    here.clear()
    asyncio.run(door.look(listen))
    assert door.names == {} and made[0].closed


def test_a_fault_in_it_does_not_stop_the_looks_at_the_addresses(monkeypatch):
    looks = []

    class Broken(Heard):
        def listen(self, now): raise RuntimeError("anything")

    async def look(self, listen):
        looks.append(1)

    async def main():
        task = asyncio.create_task(door.run(None))
        while len(looks) < 3:
            await asyncio.sleep(0.01)
        assert not task.done()
        task.cancel()
    monkeypatch.setattr(lan, "LOOK_EVERY", 0.01)
    monkeypatch.setattr(lan.Lan, "look", look)
    door = lan.Lan(80)
    door.names = {"192.0.2.9": Broken()}
    asyncio.run(asyncio.wait_for(main(), 20))
