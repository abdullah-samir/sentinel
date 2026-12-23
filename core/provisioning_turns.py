# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A saved network gets its turn on an adapter that a hotspot has left (Phase P1/P2).

A radio that serves a hotspot cannot join a network, and NetworkManager starts nothing by
itself on an adapter that is in use. So a hotspot steps aside from time to time. This class
then starts the saved networks that are in range, one after the other, and tells when there
is nothing left to wait for. Both hotspot services use it.
"""
from __future__ import annotations

from typing import Callable, Optional

RETRY_WINDOW_SECONDS = 45.0        # how long the adapter is left alone at most


class Turns:
    def __init__(self, backend, now_fn: Callable[[], float]):
        self.backend = backend
        self._now = now_fn
        self.ifname = ""
        self._until: Optional[float] = None
        self._queue: Optional[list] = None      # UUIDs; None: NetworkManager picks
        self._last: list = []                   # UUIDs, the one tried last at the end

    @property
    def running(self) -> bool:
        return self._until is not None

    def begin(self, ifname: str, known=(), heard=()) -> bool:
        """``known`` as ``known_networks()`` gives it, ``heard``: the names on the air
        there. False when none of the known ones is here: no need to wait."""
        self.ifname, self._queue = ifname, None     # heard nothing: leave it to NetworkManager
        if heard:
            self._queue = sorted(
                (n["uuid"] for n in known if n.get("hidden") or n["ssid"] in heard),
                key=lambda u: self._last.index(u) if u in self._last else -1)
            if not self._next():
                return False
        self._until = self._now() + RETRY_WINDOW_SECONDS
        return True

    def going_on(self) -> bool:
        """Is there anything left to wait for? Starts the next network after a failure."""
        if self.running and (self._now() >= self._until or not (
                self._queue is None or self.backend.client_link_reason(self.ifname)
                or self._next())):
            self.end()
        return self.running

    def end(self) -> None:
        self._until = None

    def _next(self) -> bool:
        """Start joining the next one. Asked for by name, because NetworkManager itself
        always takes its favourite, and no profile that was once disconnected. The one that
        had its turn last is the last to get another."""
        while self._queue:
            uuid = self._queue.pop(0)
            self._last = [u for u in self._last if u != uuid] + [uuid]
            if self.backend.connect(uuid, self.ifname):
                return True
        return False
