# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The trial of the box itself: does it say when a number is wrong? (That it is right with the
real witness is shown by trial.sh.) Nothing is sent here."""
from __future__ import annotations

import pytest

from core.receipt import run as run_mod
from core.receipt import tryout
from tests.core.receipt.test_book import sent

ROUTER = "198.51.100.1"


@pytest.fixture(autouse=True)
def _nothing_is_sent(monkeypatch):
    sending = []
    monkeypatch.setattr(tryout, "routers", lambda: {ROUTER, "fe80::1"})
    monkeypatch.setattr(tryout, "_send", lambda to, n: sending.append((to, n)) or n)

    class Done:
        stdout = f"{tryout.STARTED}\n"
    monkeypatch.setattr(tryout.subprocess, "run",
                        lambda argv, **_k: sending.append((argv[-3], int(argv[-1]))) or Done())
    return sending


def rows(router=120, nowhere=1, *more):
    out = [sent(ROUTER, "udp", router, port=9), sent(ROUTER, "who_has", 1, port=0, group=0, program="", for_scan=1)]
    return out + ([sent(tryout.NOWHERE, "udp", nowhere, port=9)] if nowhere else []) + list(more)


@pytest.mark.parametrize("answers", [0, 100])
def test_every_number_is_right(config, witness, _nothing_is_sent, answers):
    """Also with a router that says nothing about packets that it throws away."""
    witness.rows, witness.heard = rows(), {ROUTER: answers} if answers else {}
    said = tryout.run(config)
    assert said["ok"] and said["lines"][-1] == "The receipt is right."
    assert _nothing_is_sent == [(ROUTER, 100), (ROUTER, 20), (tryout.NOWHERE, 1)]
    assert "120 packets sent" in said["lines"][0] and "120 counted" in said["lines"][0]
    assert "left the network" in said["lines"][1]
    assert run_mod.live(config) is None


@pytest.mark.parametrize("wrong", [
    rows(router=119), rows(router=121), rows(nowhere=0), rows(nowhere=2),
    rows(120, 1, sent("203.0.113.9", "tcp")), rows(120, 1, sent("224.0.0.251", "udp")),
    rows(120, 1, sent(ROUTER, "tcp", 2)), []])
def test_a_wrong_number_is_said(config, witness, wrong):
    witness.rows = wrong
    said = tryout.run(config)
    assert not said["ok"] and said["lines"][-1] == "The receipt is WRONG."


def test_without_a_witness_it_says_why(config):
    assert tryout.run(config) == {"ok": False, "lines": [run_mod.MISSING]}


def test_a_witness_that_leaves_early_is_no_success(config, witness):
    witness.rows, witness.dies = rows(), True
    said = tryout.run(config)
    assert not said["ok"] and "The witness stopped" in said["lines"][0]


def test_without_a_router_nothing_is_sent(config, monkeypatch, _nothing_is_sent):
    monkeypatch.setattr(tryout, "routers", lambda: {"fe80::1"})
    said = tryout.run(config)
    assert not said["ok"] and "no way to a router" in said["lines"][0] and not _nothing_is_sent


def test_a_network_that_is_down(config, witness, monkeypatch):
    def down(*_a):
        raise OSError(101, "Network is unreachable")
    monkeypatch.setattr(tryout, "_send", down)
    said = tryout.run(config)
    assert not said["ok"] and "Network is unreachable" in said["lines"][0]
    assert witness.ended.wait(5)
