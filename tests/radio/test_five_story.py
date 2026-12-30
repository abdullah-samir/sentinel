# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The whole story of the stick for 5 GHz in one go, with threads, pipes and the real register of
adapters: a box without it, plugged in while the engine runs, wanted by everybody at the same time,
pulled out while somebody uses it, and an engine that starts again."""
from __future__ import annotations

import threading
import time

from core.radio import adapter
from core.state import get_interface_registry, interface_safety_check
from tests.core.iw_world import NANO
from tests.radio import simboard as sim
from tests.radio.far_world import holders, until
from tests.radio.test_far_ear import Bridge, Deaf, Hearing, TestEngine, ear5, engine, pi  # noqa: F401


class Users:
    """People and features that hold the stick, and whether two ever did at once."""

    def __init__(self) -> None:
        self.lock, self.now, self.most, self.order = threading.Lock(), 0, 0, []

    def use(self, name: str, seconds: float = .3, wanted=lambda: False) -> None:
        with self.lock:
            self.now, self.order = self.now + 1, [*self.order, name]
            self.most = max(self.most, self.now)
        end = time.monotonic() + seconds
        while time.monotonic() < end and not wanted():
            time.sleep(.01)
        with self.lock:
            self.now -= 1


def scan(config, users: Users, said: list) -> None:
    ok, why = interface_safety_check("wlan2", "run-1", config=config, wait=20,
                                     route_fn=lambda: None, ssh_fn=lambda: "")
    registry = get_interface_registry(config)
    ok = ok and registry.claim("wlan2", "run-1", label="Wi-Fi scan")[0]
    if ok:
        users.use("scan")
        registry.release("wlan2", "run-1")
    said.append((ok, why))


def test_everybody_wants_the_stick_at_the_same_time(pi, engine):  # noqa: F811
    until(lambda: ear5(engine).state == "none")
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    config, users, said, results = engine.config, Users(), [], []

    def feature(name):
        def work(iface):
            users.use(name, 5.0, lambda: adapter.wanted_back(config))
            return iface
        return work
    box = engine.parts["guard"].box
    for name in ("find", "air"):                       # a device is looked for, and a recording
        box.adapter(name, feature(name), lambda r, e: results.append((r, e)), channel=36)
    until(lambda: users.order)
    engine.a_scan = {"id": "scan"}
    threading.Thread(target=scan, args=(config, users, said), daemon=True).start()
    until(lambda: said, 40)
    assert said == [(True, "")], "the scan got it, although two features wanted it as well"
    engine.a_scan = None
    until(lambda: len(results) == 2)
    assert users.most == 1, "never two at once"
    until(lambda: ear5(engine).on)
    assert holders(config) == {"wlan2": "radio-ear5"} and pi.mode("wlan2") == "monitor"


def test_it_is_pulled_out_while_somebody_uses_it_and_the_engine_starts_again(pi, engine):  # noqa: F811
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    results, gone = [], threading.Event()
    engine.parts["guard"].box.adapter("find", lambda iface: gone.wait(20),
                                      lambda r, e: results.append((r, e)), channel=36)
    until(lambda: holders(engine.config) == {"wlan2": "radio-find"})
    pi.unplug("wlan2")
    gone.set()
    until(lambda: results)
    until(lambda: ear5(engine).state == "none")
    assert "plug in a USB stick" in ear5(engine).why and not holders(engine.config)
    pi.plug("wlan2", NANO)
    until(lambda: ear5(engine).on)
    begun = ear5(engine).begun
    engine.stop()
    assert not holders(engine.config) and pi.mode("wlan2") == "managed"
    again = TestEngine(engine.config, Bridge(), parts=(Deaf, Hearing))
    again.start()
    try:
        until(lambda: ear5(again).on)
        assert ear5(again).begun == begun, "it knows since when it has listened"
        until(lambda: sim.PHONE in again.presence.seen)
    finally:
        again.stop()
