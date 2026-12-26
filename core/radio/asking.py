# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Gentle pings, so that a quiet device says something and can be heard.

The only thing the radio features ever send, and all of it goes through here: small, few, only
to devices in the network that may be checked, never while a scan runs, and only while the part
that wants them says so. They go out in pieces of ten seconds at most, so they end by
themselves when this process dies. Some routers lock out who pings too much: if most answers stay away twice in
a row, there are no more for this part for some minutes.
"""
from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Callable, Dict, Optional

RATE_MAX = 25                              # a second
PIECE = 10                                 # seconds
GENTLE = 4                                 # so few a second lock nobody out: never a rest
REST = 300.0                               # after two pieces that were hardly answered
UNANSWERED = "Too many pings stay without an answer."


@dataclass
class _Row:
    ip: str
    rate: int
    proc: Optional[subprocess.Popen]
    bad: int = 0


class Pinger:
    def __init__(self, start: Callable[..., subprocess.Popen] = subprocess.Popen,
                 mono: Callable[[], float] = time.monotonic) -> None:
        self._start, self._mono = start, mono
        self._rows: Dict[str, _Row] = {}
        self._rest: Dict[str, float] = {}  # part -> until when it gets none

    def _piece(self, row: _Row) -> bool:
        """With both limits ping ends when so many *answers* came, and with code 1 when the
        time was over first. Half of what fits into the time: a busy Pi sends a little slower
        than it was told, and that must not look like a router that does not answer."""
        args = ["ping", "-n", "-q", "-i", f"{1 / row.rate:.3f}", "-s", "8", "-c",
                str(max(1, row.rate * PIECE // 2)), "-w", str(PIECE), row.ip]
        try:
            row.proc = self._start(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
            return True
        except OSError:
            return False

    def begin(self, key: str, ip: str, rate: int) -> str:
        """``rate`` small pings a second to ``ip`` for this part, in place of its last ones.
        "" or why not."""
        rate = max(1, min(RATE_MAX, int(rate)))
        if self._mono() < self._rest.get(key, 0.0):
            return UNANSWERED
        old = self._rows.get(key)
        if old and (old.ip, old.rate) == (ip, rate):
            return ""
        self.end(key)
        row = _Row(ip, rate, None)
        if not self._piece(row):
            return "The program for pings cannot be started."
        self._rows[key] = row
        return ""

    def turn(self, mono: float) -> None:
        """Start the next piece where one has ended."""
        for key, row in list(self._rows.items()):
            code = row.proc.poll() if row.proc else 0
            if code is None:
                continue
            # 1: less than half was answered in time
            row.bad = row.bad + 1 if code and row.rate > GENTLE else 0
            if row.bad >= 2:
                self._rest[key] = mono + REST
                del self._rows[key]
            elif not self._piece(row):
                del self._rows[key]

    def end(self, key: Optional[str] = None) -> None:
        """Of this part, or of all."""
        for k in [key] if key else list(self._rows):
            row = self._rows.pop(k, None)
            if row is not None and row.proc is not None and row.proc.poll() is None:
                row.proc.terminate()
                try:
                    row.proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    row.proc.kill()

    def target(self, key: str) -> str:
        """Who is being asked for this part, "" for nobody."""
        row = self._rows.get(key)
        return row.ip if row else ""
