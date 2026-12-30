# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An extra ear is a new device in the owner's network. Wherever the box would tell of a stranger,
it is the ear of its room, from the first moment on."""
from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from core.baseline import run_baseline
from core.radio import history, outpost_book, part_guard
from core.schema import RunResult
from core.store import Store
from core.tripwire import who
from tests.radio import simboard as sim
from tests.radio.helpers import START
from tests.radio.simear import key_of
from tests.radio.test_guard_live import make


def add(config, mac=sim.STRANGER, room="Kitchen"):
    return outpost_book.add(config, key_of(1), room, mac=mac, network=sim.ROUTER, now=START)


@pytest.fixture
def config(tmp_path):
    from core.config import Config
    return Config(root=tmp_path)


def test_the_tripwire_knows_it_before_any_scan(config):
    add(config)
    said = who.who(config, None, "192.0.2.44", sim.STRANGER)
    assert (said["name"], said["plain"], said["known"]) == (
        "Radar ear, Kitchen", "Radar ear, Kitchen", True)
    assert "stranger" not in str(said).lower() and "unknown" not in str(said).lower()
    outpost_book.forget(config, "b")
    assert who.who(config, None, "192.0.2.44", sim.STRANGER)["known"] is False


def test_the_radio_guard_does_not_report_it(tmp_path, monkeypatch):
    monkeypatch.setattr(part_guard, "maker_lists", lambda config: ["list"])
    monkeypatch.setattr(part_guard, "load_oui", lambda path: {})
    lab = make(tmp_path)
    add(lab.config)
    lab.run(60, 5.0)
    lab.air.scene("stranger")
    lab.run(300, 5.0)
    v = lab.view("guard")
    assert v["new_now"] == 0 and history.events(lab.config, part="guard") == []
    assert "Radar ear, Kitchen" in {d["name"] for d in v["devices"]}


def test_a_scan_that_finds_it_says_what_it_is(config, tmp_path):
    add(config)
    config.results_dir.mkdir(parents=True)

    def scan(n, *assets):
        store = Store(RunResult(run_id=f"r{n}", workflow="quick_recon", target="192.0.2.0/24",
                                started_at=f"2026-01-0{n}T00:00:00Z",
                                finished_at=f"2026-01-0{n}T00:09:00Z"),
                      config.results_dir / f"r{n}.json")
        for asset in assets:
            store.add_asset(alive=True, kind="host", **asset)
        run_baseline(SimpleNamespace(config=config, store=store, log=logging.getLogger("t")))
        store.save()
        return [f for f in store.findings() if f.type.startswith("change_")]
    lamp = {"ip": "192.0.2.5", "mac": "02:00:00:00:00:05", "open_ports": [80]}
    ear = {"ip": "192.0.2.44", "mac": sim.STRANGER, "vendor": "Example"}
    other = {"ip": "192.0.2.45", "mac": "02:00:00:00:00:45", "vendor": "Example"}
    scan(1, lamp)
    titles = {f.title for f in scan(2, lamp, ear, other)}
    assert titles == {"New host since last run: 192.0.2.44 (Radar ear, Kitchen)",
                      "New host since last run: 192.0.2.45"}
    scan(3, lamp)
    assert "Host is back: 192.0.2.44 (Radar ear, Kitchen)" in {
        f.title for f in scan(4, lamp, ear)}
