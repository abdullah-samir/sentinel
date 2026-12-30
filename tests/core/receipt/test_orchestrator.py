# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The receipt in a run: there at every end, in time, and never in the way."""
from __future__ import annotations

import time

import pytest

from core import orchestrator, receipt
from core.events import EventBus
from core.receipt import run as run_mod
from tests.core.receipt.test_book import FAR, sent
from tests.core.test_v5_chain import PROBE_RULE, host, lab, opts  # noqa: F401

DEVICE = "10.0.0.7"


def counted(witness):
    """Wait, inside a module, until the first line of the witness has arrived."""
    def module(_ctx):
        end = time.monotonic() + 5
        while time.monotonic() < end and not receipt_of.book_has_packets():
            time.sleep(.005)
    return module


class _Now:
    """The receipt that was begun last, for a look at its book while the run goes on."""
    last = None

    def book_has_packets(self):
        return bool(self.last and self.last._book and self.last._book.packets)


receipt_of = _Now()


@pytest.fixture(autouse=True)
def _remember(monkeypatch):
    real = receipt.begin

    def begin(*args, **more):
        receipt_of.last = real(*args, **more)
        return receipt_of.last
    monkeypatch.setattr(orchestrator._receipt, "begin", begin)
    yield
    receipt_of.last = None


def test_a_run_that_is_complete_has_its_receipt(lab, witness):                      # noqa: F811
    witness.rows, witness.heard = [sent(DEVICE, packets=30), sent(FAR, "tcp", 2)], {DEVICE: 30}
    lab.on("red.one", counted(witness))
    run = lab.run(["red.one"]).run
    record = run.stats["receipt"]
    assert run.stats["status"] == "complete" and record["state"] == "ok"
    assert record["total"]["to_devices"] == 30 and record["total"]["outside"] == 2
    assert record["steps"][0]["module"] in ("", "red.one") and witness.talks == 1
    assert lab.saved()["stats"]["receipt"] == record


def test_a_run_without_a_witness_is_as_before_and_says_why(lab):                    # noqa: F811
    lab.on("red.one")
    run = lab.run(["red.one"]).run
    assert run.stats["status"] == "complete" and lab.ran("red.one")
    assert run.stats["receipt"] == {"version": 1, "state": "none", "why": run_mod.MISSING}


def test_a_run_that_is_stopped(lab, witness):                                       # noqa: F811
    witness.rows = [sent(DEVICE, packets=3)]
    lab.on("red.one", counted(witness)).on("red.two")
    run = lab.run(["red.one", "red.two"], should_stop=lambda: bool(lab.calls)).run
    assert run.stats["status"] == "stopped" and not lab.ran("red.two")
    assert run.stats["receipt"]["total"]["packets"] == 3


def test_ctrl_c_in_the_middle_of_a_module(lab, witness):                            # noqa: F811
    witness.rows = [sent(DEVICE, packets=3)]
    wait = counted(witness)

    def pressed(ctx):
        wait(ctx)
        raise KeyboardInterrupt
    lab.on("red.one", pressed)
    with pytest.raises(KeyboardInterrupt):
        lab.run(["red.one"])
    stats = lab.saved()["stats"]
    assert stats["status"] == "stopped" and stats["receipt"]["total"]["packets"] == 3
    assert witness.ended.wait(5)


def test_a_run_that_breaks(lab, witness):                                           # noqa: F811
    witness.rows = [sent(DEVICE, packets=3)]
    lab.on("red.one", counted(witness))

    class Broken(EventBus):
        def publish(self, topic, data=None):
            if topic == "step.done":
                raise MemoryError("none left")
            super().publish(topic, data)
    with pytest.raises(MemoryError):
        lab.run(["red.one"], events=Broken())
    stats = lab.saved()["stats"]
    assert stats["status"] == "error" and stats["receipt"]["total"]["packets"] == 3
    assert witness.ended.wait(5)


def test_the_module_of_a_follow_up_has_its_own_packets(lab, witness):               # noqa: F811
    seen = []
    lab.rules(PROBE_RULE)
    lab.on("red.one", lambda ctx: host(ctx, DEVICE, 80))
    lab.on("red.probe", lambda ctx: seen.append(receipt_of.last._modules[-1][1]))
    lab.run(["red.one"], options=opts("active_safe", "intrusive", "passive"))
    assert set(seen) == {"red.probe"}


def test_the_receipt_knows_the_scope_of_the_run(lab, witness):                      # noqa: F811
    """A run on a part of the network: its neighbour next door is outside."""
    witness.rows = [sent("10.0.0.7"), sent("10.0.0.200", packets=5)]
    lab.on("red.one", counted(witness))
    record = lab.run(["red.one"], target="10.0.0.0/26").run.stats["receipt"]
    assert record["total"]["outside"] == 5 and record["verdict"] == "outside"


def test_the_alert_after_the_run_is_not_the_scans(lab, witness, monkeypatch):       # noqa: F811
    """What tells the owner about the run is sent after the receipt was closed."""
    order = []
    real = receipt.Receipt.finish
    monkeypatch.setattr(receipt.Receipt, "finish",
                        lambda self: (order.append("receipt"), real(self))[1])
    monkeypatch.setattr(orchestrator, "run_alerts",
                        lambda *_a, **_k: order.append("alert") or [])
    lab.on("red.one")
    lab.run(["red.one"])
    assert order[0] == "receipt" and order.index("receipt") < order.index("alert")


def test_a_receipt_that_breaks_does_not_break_the_run(lab, witness, monkeypatch):   # noqa: F811
    monkeypatch.setattr(run_mod, "Places", lambda *_a: 1 / 0)
    lab.on("red.one")
    run = lab.run(["red.one"]).run
    assert run.stats["status"] == "complete"
    assert run.stats["receipt"]["why"] == run_mod.BROKEN
