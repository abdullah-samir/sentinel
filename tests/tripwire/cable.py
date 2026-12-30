"""Run by test_ears.py in a network namespace of its own: a pretended network card with
invented devices at the other end. ``python -m tests.tripwire.cable ROOT`` prints JSON.

Here the real parts work together: the kernel's filters, /proc/net, the real ports.
"""
import asyncio
import fcntl
import json
import os
import socket
import struct
import subprocess
import sys

from core.config import Config
from core.tripwire import settings
from core.tripwire.service import Service

BOX = "192.0.2.10"


def cable() -> int:
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH22x", b"home0", 0x1002))      # a network card
    subprocess.run("ip link set lo up && ip addr add 192.0.2.10/24 dev home0 && "
                   "ip link set home0 address 02:00:00:00:00:99 && ip link set home0 up && "
                   "ip route add default via 192.0.2.1", shell=True, check=True)
    return fd


def mac(n: int) -> bytes:
    return bytes([2, 0, 0, 0, 0, n])


def ask(n: int, target: str, what: int = 1, sender: str = "") -> bytes:
    """Device n asks who has this address."""
    return b"\xff" * 6 + mac(n) + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x800, 6, 4, what) \
        + mac(n) + socket.inet_aton(sender or f"192.0.2.{n}") + bytes(6) + socket.inet_aton(target)


def tcp(n: int, port: int, flags: int = 2, to: str = BOX, more: int = 0) -> bytes:
    """Device n wants to open this port."""
    a, b = socket.inet_aton(f"192.0.2.{n}"), socket.inet_aton(to)
    options = b"\1" * more
    head = struct.pack("!BBHHHBBH4s4s", 0x45 + more // 4, 0, 40 + more, 1, 0, 64, 6, 0, a, b) \
        + options
    head = head[:10] + struct.pack("!H", total(head)) + head[12:]
    body = struct.pack("!HHIIBBHHH", 40000, port, 1, 0, 0x50, flags, 1024, 0, 0)
    body = body[:16] + struct.pack("!H", total(a + b + struct.pack("!HH", 6, 20) + body)) \
        + body[18:]
    return mac(0x99) + mac(n) + b"\x08\0" + head + body


def total(data: bytes) -> int:
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


async def main(root: str) -> dict:
    fd, config, out = cable(), Config(root=root), {}
    settings.switch(config, True)
    real = socket.create_server((BOX, 9100))            # a real service of the box
    service = Service(config)
    task = asyncio.create_task(service.run())
    while list(service.doors.state.values()).count("open") < 5:
        await asyncio.sleep(.05)
    out["doors"], out["why"] = dict(service.doors.state), service._ear_why

    async def send(*frames):
        for frame in frames:
            os.write(fd, frame)
        await asyncio.sleep(.6)
        found = {c["ip"]: c for c in service._recent.values()}
        return found

    # What a home does all day: nothing of it is worth a line.
    quiet = await send(
        *(ask(20, f"192.0.2.{i}") for i in range(1, 10)),       # a phone asks for some
        *(ask(21, "192.0.2.21") for _ in range(30)),            # one tells of itself
        *(ask(22, f"192.0.2.{i}", 2) for i in range(1, 200)),   # answers, not questions
        *(ask(23, "192.0.2.23", 1, "0.0.0.0") for _ in range(3)),       # is it free?
        *(ask(23, f"198.51.100.{i}") for i in range(1, 200)),   # of another network
        *(tcp(24, 23, flags) for flags in (0x10, 0x12, 4, 1)),  # no beginning of anything
        *(tcp(24, port, to="192.0.2.99") for port in range(1, 50)),
        tcp(24, 9100), tcp(24, 80))
    out["quiet"] = list(quiet)
    out["search"] = (await send(*(ask(30, f"192.0.2.{i}") for i in range(1, 255)))).get("192.0.2.30")
    out["nameless"] = (await send(*(ask(33, f"192.0.2.{i}", 1, "0.0.0.0") for i in range(1, 255))
                                  )).get("")
    out["ports"] = (await send(*(tcp(31, p, more=4 * (p % 3)) for p in (80, 443, 22, 25, 110, 9100)))
                    ).get("192.0.2.31")
    out["knock"] = (await send(tcp(32, 23))).get("192.0.2.32")
    flood = [tcp(n, 23) for n in range(40, 240)] * 100
    before = os.times()
    for i in range(0, len(flood), 200):
        for frame in flood[i:i + 200]:
            os.write(fd, frame)
        await asyncio.sleep(.01)
    found = await send()
    after = os.times()
    out["flood"] = {"frames": len(flood), "cases": len(found), "open": len(service.book.open),
                    "cpu": after.user + after.system - before.user - before.system}
    subprocess.run("ip addr flush dev home0", shell=True, check=True)
    while service.home:
        await asyncio.sleep(.05)
    await asyncio.sleep(.3)
    out["gone"] = [service.why, sorted(set(service.doors.state.values())), len(service._ears)]
    subprocess.run("ip addr add 192.0.2.77/24 dev home0 && ip route add default via 192.0.2.1",
                   shell=True, check=True)
    end = asyncio.get_running_loop().time() + 10     # the ears open just after the doors
    while not (service.home and service.doors.state["ftp"] == "open" and service._ears) \
            and asyncio.get_running_loop().time() < end:
        await asyncio.sleep(.05)
    await asyncio.sleep(.05)
    out["moved"] = [service.home.ip, len(service._ears)]
    service.stop()
    await task
    real.close()
    return out


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(sys.argv[1]))))
