# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Gentle pings, so that a quiet device says something and can be heard.

The only thing the radio features ever send, and all of it goes through here: small, few, only
to devices in the network that may be checked, never while a scan runs, and only while the part
that wants them says so. The program ends by itself after some minutes, also if this process
dies.
"""
from __future__ import annotations

import subprocess
from typing import Callable, Dict, Optional, Tuple

RATE_MAX = 25                              # a second
_MINUTES = 15


class Pinger:
    def __init__(self, start: Callable[..., subprocess.Popen] = subprocess.Popen) -> None:
        self._start = start
        self._running: Dict[str, Tuple[str, int, subprocess.Popen]] = {}

    def begin(self, key: str, ip: str, rate: int) -> bool:
        """``rate`` small pings a second to ``ip`` for this part, in place of its last ones."""
        rate = max(1, min(RATE_MAX, int(rate)))
        old = self._running.get(key)
        if old and old[:2] == (ip, rate) and old[2].poll() is None:
            return True
        self.end(key)
        args = ["ping", "-n", "-q", "-i", f"{1 / rate:.3f}", "-s", "8", "-w",
                str(60 * _MINUTES), ip]
        try:
            self._running[key] = (ip, rate, self._start(
                args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL))
        except OSError:
            return False
        return True

    def end(self, key: Optional[str] = None) -> None:
        """Of this part, or of all."""
        for k in [key] if key else list(self._running):
            _ip, _rate, proc = self._running.pop(k, ("", 0, None))
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def target(self, key: str) -> str:
        """Who is being asked for this part, "" for nobody."""
        held = self._running.get(key)
        return held[0] if held and held[2].poll() is None else ""
