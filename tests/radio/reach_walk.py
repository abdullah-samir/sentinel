# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A laboratory for walks: ``Lab`` with an adapter that listens for as long as the walk goes on.

The work of the borrowed adapter runs on a thread of its own, as in reality, but in lock-step:
it hears a quarter of a second whenever ``lab.run`` lets one pass, and nothing happens at the
same time. So a walk of an hour takes seconds and always ends the same way.
"""
from __future__ import annotations

import threading

import pytest

from core import airodump, ear
from core.radio import adapter
from core.radio.engine import NoAdapter
from tests.radio import simboard as sim
from tests.radio.helpers import Lab, LabEngine


MADE: list = []                            # the laboratories of the test that runs


@pytest.fixture(autouse=True)
def walks_end():
    """Every walk ends with its test. Its thread has put false ears in the place of the real
    ones, and the next test would take them for real. Import this where walks are made."""
    yield
    while MADE:
        lab = MADE.pop()
        lab.engine.ended.set()
        lab.breathe()


class _WalkEngine(LabEngine):
    def job(self, name, work, done):
        if not name.startswith("adapter "):
            return super().job(name, work, done)
        if name in self._jobs:
            return False
        self._jobs[name] = True

        def run() -> None:
            result, error = None, None
            try:
                result = work()
            except Exception as e:  # noqa: BLE001 - as the engine does it
                error = e
            self._finished.put((name, done, result, error))
            self.lab.over = True
            self.lab.theirs.set()
        self.lab.over = False
        threading.Thread(target=run, daemon=True).start()
        self.lab.wait()
        return True

    def _borrow(self, key, work, channel=None):
        if not self.lab.adapter:
            raise NoAdapter("There is no second USB Wi-Fi adapter.")
        lab, real = self.lab, (airodump.listen, ear.tap, adapter.tune)
        lab.tuned = channel
        airodump.listen, ear.tap, adapter.tune = lab.listen, lab.tap, lab.tune
        try:
            return work(lab.adapter)
        finally:
            airodump.listen, ear.tap, adapter.tune = real

    def step(self) -> None:
        self.lab.breathe()
        super().step()


class WalkLab(Lab):
    over = True                            # no adapter job runs

    def _engine(self, parts):
        import tests.radio.helpers as helpers
        self.mine, self.theirs = threading.Event(), threading.Event()
        MADE.append(self)
        real, helpers.LabEngine = helpers.LabEngine, _WalkEngine
        try:
            return super()._engine(parts)
        finally:
            helpers.LabEngine = real

    def wait(self) -> None:
        assert self.theirs.wait(10), "the listening thread hangs"
        self.theirs.clear()

    def breathe(self) -> None:
        """Let the listening thread hear what was sent since the last time."""
        if not self.over:
            self.mine.set()
            self.wait()

    def restart_engine(self) -> None:
        parts = tuple(type(p) for p in self.engine.parts.values())
        self.engine.close()
        self.breathe()                                 # its listening thread sees that and ends
        self.engine = self._engine(parts)

    def tune(self, iface: str, channel: int) -> bool:
        self.tuned = channel
        return True

    def tap(self, iface, each, stopping, *, senders=(), beacons=False, turn=lambda: None,
            **_more) -> None:
        heard_to = self.steady
        while not stopping():
            self.theirs.set()                          # the test goes on ...
            assert self.mine.wait(60)                  # ... until time has passed
            self.mine.clear()
            if not self.adapter:
                raise RuntimeError("dumpcap ended by itself")
            for r in self.air.heard(self.tuned):
                if not r.ap or senders and r.mac not in senders:
                    continue
                about = ear.Beacon(r.ssid, r.channel, .1024, not r.open, 0, 0)
                for i in range(int(heard_to / .1024) + 1, int(self.steady / .1024) + 1):
                    dbm = self.air.strength(r) - 6
                    clear = max(0.0, min(1.0, (dbm + 97) / 8)) * (1 - self.air.deaf)
                    if self.air.random.random() < clear:
                        each(ear.Frame(i * .1024, r.mac, sim.EVERYBODY, dbm, about))
            heard_to = self.steady
            turn()
