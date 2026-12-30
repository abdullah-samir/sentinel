# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Opens the false doors at one address and looks after the visits.

The limits are hard: so many visits at once, so many from one address, so many bytes and
seconds each. Whoever wants more is turned away before anything is read. Half-open connections
stay in the kernel, which holds a few for each door and forgets the rest. Only devices of the
home network are talked to: who comes any other way (a hotspot of the box, a VPN, through the
router) finds a door that closes at once.
"""
from __future__ import annotations

import asyncio
import errno
import logging
import socket
from typing import Any, Callable, Dict, Iterable, Optional

from core.tripwire import limits
from core.tripwire.faces import FACES, Enough, Talk
from core.tripwire.home import Home
from core.tripwire.table import DOORS

log = logging.getLogger("sentinel.tripwire")

OPEN, TAKEN, FAILED, OFF = "open", "taken", "failed", "off"


class Doors:
    """``tell(what, ip, door, **more)`` hears "opened", "spoke", "typed" and "refused".
    ``testing()``: may the box itself come in just now (:mod:`core.tripwire.tryout`)?"""

    def __init__(self, tell: Callable[..., None], testing: Callable[[], bool]) -> None:
        self._tell, self._testing = tell, testing
        self._home: Optional[Home] = None
        self._servers: Dict[str, asyncio.Server] = {}
        self._visits: Dict[asyncio.StreamWriter, str] = {}      # who is in now
        self.state: Dict[str, str] = {key: OFF for key in DOORS}

    async def set(self, home: Optional[Home], wanted: Iterable[str]) -> None:
        """Open these doors at this address, and no others."""
        wanted = set(wanted) if home else set()
        moved = (home and home.ip) != (self._home and self._home.ip)
        self._home = home
        for key in [k for k in self._servers if moved or k not in wanted]:
            server = self._servers.pop(key)
            server.close()
        if moved or not wanted:
            for writer in list(self._visits):
                writer.transport.abort()
        for key in DOORS:
            if key not in wanted:
                self.state[key] = OFF
            elif key not in self._servers:
                self.state[key] = await self._open(key, home.ip)

    async def _open(self, key: str, ip: str) -> str:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setblocking(False)
            sock.bind((ip, DOORS[key].port))        # this address only, never all of them
            self._servers[key] = await asyncio.start_server(
                lambda reader, writer: self._visit(key, reader, writer), sock=sock,
                backlog=limits.WAITING, limit=limits.TALK_BYTES)
            return OPEN
        except OSError as e:
            sock.close()
            if self.state[key] not in (TAKEN, FAILED):
                log.warning("the door %s cannot be opened: %s", key, e.strerror)
            return TAKEN if e.errno == errno.EADDRINUSE else FAILED

    @property
    def visits(self) -> int:
        return len(self._visits)

    async def _visit(self, key: str, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter) -> None:
        ip, home = str((writer.get_extra_info("peername") or ("",))[0]), self._home
        test = home is not None and ip == home.ip
        if home is None or not (self._testing() if test else home.has(ip)):
            writer.transport.abort()
            return
        if len(self._visits) >= limits.TALKS or \
                sum(who == ip for who in self._visits.values()) >= limits.TALKS_EACH:
            writer.transport.abort()
            self._tell("refused", ip, key)
            return
        self._visits[writer] = ip

        def tell(what: str, **more: Any) -> None:
            self._tell(what, ip, key, test=test, **more)
        try:
            tell("opened")
            async with asyncio.timeout(limits.TALK_SECONDS):
                await FACES[key](Talk(reader, writer, tell))
        except (Enough, TimeoutError, OSError):
            pass                                        # said enough, or went away
        except Exception as e:  # noqa: BLE001 - its text could hold what was typed: only its kind
            log.warning("the door %s failed: %s", key, type(e).__name__)
        finally:
            self._visits.pop(writer, None)
            # What a visitor does not take from us must not keep the connection open.
            writer.transport.abort() if writer.transport.get_write_buffer_size() else \
                writer.close()
