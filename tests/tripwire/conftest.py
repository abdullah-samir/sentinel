"""The Tripwire on localhost, for tests: its doors stand on high ports, "home" is 127.0.0.1, and
every other address of 127.0.0.0/8 is a device of its own (a client can choose one)."""
import asyncio
import contextlib
import ipaddress
import socket
import time

import pytest

from core.config import Config
from core.tripwire import service as service_mod, settings, table
from core.tripwire.home import Home

LAPTOP, PHONE = "127.0.0.21", "127.0.0.22"
HOME = Home("127.0.0.1", "lo", ipaddress.IPv4Network("127.0.0.0/8"), "127.0.0.254")


@pytest.fixture
def config(tmp_path):
    return Config(root=tmp_path)


@pytest.fixture
def ports(monkeypatch):
    """Free ports instead of the real ones, which a test may not open."""
    held, out = [], {}
    for key, door in list(table.DOORS.items()):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        held.append(s)
        out[key] = s.getsockname()[1]
        monkeypatch.setitem(table.DOORS, key, door._replace(port=out[key]))
        monkeypatch.setitem(table.BY_PORT, out[key], table.DOORS[key])
    for s in held:
        s.close()
    return out


class Client:
    """A device of the home network that opens a door."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    async def until(self, end: bytes) -> bytes:
        return await asyncio.wait_for(self.reader.readuntil(end), 5)

    async def rest(self) -> bytes:
        return await asyncio.wait_for(self.reader.read(), 5)

    async def say(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    def close(self) -> None:
        self.writer.close()


class Box:
    """A running service and what it shows."""

    def __init__(self, service, ports):
        self.service, self.ports = service, ports

    async def visit(self, door: str, who: str = LAPTOP) -> Client:
        return Client(*await asyncio.open_connection("127.0.0.1", self.ports[door],
                                                     local_addr=(who, 0)))

    @property
    def cases(self):
        return list(self.service._recent.values())

    async def until(self, true, seconds: float = 5.0):
        """Wait until this is so."""
        end = time.monotonic() + seconds
        while True:
            said = true()
            if said:
                return said
            assert time.monotonic() < end, f"never: {self.cases}"
            await asyncio.sleep(.01)


@pytest.fixture
def running(config, ports, monkeypatch):
    """``async with running() as box``: switched on, all doors open."""
    monkeypatch.setattr("core.tripwire.faces.WRONG_AFTER", 0)

    @contextlib.asynccontextmanager
    async def run(doors=tuple(table.DOORS), find=lambda: (HOME, ""), **how):
        settings.switch(config, True)
        for key in table.DOORS:
            settings.switch_door(config, key, key in doors)
        service = service_mod.Service(config, find=find, **how)
        task = asyncio.create_task(service.run())
        box = Box(service, ports)
        try:
            if find()[0]:
                await box.until(lambda: all(service.doors.state[k] == "open" for k in doors))
            yield box
        finally:
            service.stop()
            await asyncio.wait_for(task, 10)
    return run
