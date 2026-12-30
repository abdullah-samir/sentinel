# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A witness that is only a thread with a socket: it says what a test tells it to say."""
from __future__ import annotations

import json
import os
import socket
import threading

import pytest

from core.config import Config
from core.receipt import run as run_mod

GROUP = 77


class FakeWitness:
    """``rows``: what the scan sends in the first second. The rest are ways to misbehave."""

    def __init__(self, path) -> None:
        self.path = str(path)
        self.rows, self.heard = [], {}
        self.hello = {}                                     # what is different in its first line
        self.delay = 0.0                                    # before it is ready
        self.instead = None                                 # bytes, instead of everything else
        self.dies = self.deaf = False                       # leaves early; does not see the end
        self.asked, self.talks, self.ended = [], 0, threading.Event()
        self.go = threading.Event()
        self.door = socket.socket(socket.AF_UNIX)
        self.door.bind(self.path)
        self.door.listen(4)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                line, _ = self.door.accept()
            except OSError:
                return
            self.talks += 1
            try:
                self._talk(line)
            except OSError:
                pass
            finally:
                line.close()
                self.ended.set()

    def _talk(self, line) -> None:
        self.asked.append(json.loads(line.recv(200)))
        self.go.wait(self.delay)
        if self.instead is not None:
            line.sendall(self.instead)
            return

        def say(what):
            line.sendall(json.dumps(what).encode() + b"\n")
        now = run_mod.boot_clock()
        say({"version": 1, "ready": now, "group": GROUP,
             "network": os.readlink("/proc/self/ns/net"), **self.hello})
        say({"second": int(now), "sent": self.rows, "heard": self.heard,
             "cards": {"wlan0": sum(r[3] for r in self.rows)}, "blind": []})
        if self.dies:
            return
        while line.recv(100):                               # until the scan hangs up
            pass
        if self.deaf:
            threading.Event().wait(5)
            return
        say({"second": int(now) + 1, "sent": [], "heard": {}, "cards": {}, "blind": []})
        say({"end": True, "missed": 0})


@pytest.fixture
def witness(tmp_path, monkeypatch):
    fake = FakeWitness(tmp_path / "w.sock")
    monkeypatch.setenv("SENTINEL_WITNESS_SOCKET", fake.path)
    monkeypatch.setattr(run_mod, "Senders", lambda: lambda n: ("dashboard", "Its own pages"))
    yield fake
    fake.go.set()
    fake.door.close()


@pytest.fixture
def config(tmp_path):
    return Config(root=tmp_path)
