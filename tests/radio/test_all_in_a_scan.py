# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The seven radio steps in whole scans, one after the other as the shipped workflows have them:
with an engine, without one, with the leftovers of a dead one, and without any radio. The steps
that listen or ask are stand-ins; the radio steps, the orchestrator and the engine are real."""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import hostdisc, registry
from core.config import Config
from core.orchestrator import run_workflow
from core.radio import adapter, client, files, known, link, record
from core.radio.known import Link
from core.workflows import steps_for
from tests.radio import helpers
from tests.radio import simboard as sim

ROOT = Path(__file__).resolve().parents[2]
NET = "192.0.2.0/24"
BOXES = ("engine", "none", "dead", "deaf")
STAND_INS = ("red.recon_nmap", "red.wifi_scan", "blue.kismet_monitor", "blue.esp_sensor",
             "red.detect", "blue.vuln_match")
RECORD_MAX = 12_000


def _recon(ctx) -> None:
    ctx.store.annotate("network", {"gateway": "192.0.2.1", "lans": [NET]})
    ctx.store.annotate("recon", {"hosts_alive": 2, "stages": {"discovery": 30}})
    if ctx.target == NET:
        ctx.store.add_asset("192.0.2.1", mac=sim.ROUTER, alive=True, open_ports=[53])
    ctx.store.add_asset("192.0.2.40", mac=sim.CAMERA, alive=True, open_ports=[80])


def _wifi(ear: str):
    def run(ctx) -> None:
        ctx.store.add_asset(sim.ROUTER, kind="wifi_ap", mac=sim.ROUTER, ssid=sim.OWN_NAME,
                            channel="6", encryption="WPA2", signal="-53",
                            extra={"observed_by": ear, "network": "own", "beacons": 40})
        for mac in (sim.LAMP, sim.STRANGER):
            ctx.store.add_asset(mac, kind="wifi_client", mac=mac, ssid=sim.OWN_NAME, signal="-60",
                                extra={"observed_by": ear, "bssid": sim.ROUTER, "packets": 30})
    return run


def _board(ctx) -> None:
    ctx.store.annotate("rf", {"window_seconds": 30, "heard_seconds": 30, "wifi_frames_seen": 2000,
                              "wifi_channels_heard": [6], "sweep": "done"})
    ctx.store.set("rf.sweeps", [])


WORK = {"red.recon_nmap": _recon, "red.wifi_scan": _wifi("airodump-ng"),
        "blue.kismet_monitor": _wifi("kismet"), "blue.esp_sensor": _board}


@pytest.fixture
def scan(tmp_path, monkeypatch):
    """scan(box, workflow, target) -> the finished run, as it was saved."""
    monkeypatch.setattr(helpers, "START", float(int(time.time())))
    mods = registry.discover()
    here = {"links": [Link("wlan9", sim.ROUTER, sim.OWN_NAME, 6, 2437, -53, True)]}
    monkeypatch.setattr(known, "links", lambda: here["links"])
    monkeypatch.setattr(known, "_router", lambda: ("192.0.2.1", sim.ROUTER))
    monkeypatch.setattr(known, "own_macs", lambda: {sim.PI})
    monkeypatch.setattr(link, "_ask", lambda *words: "")
    monkeypatch.setattr(hostdisc, "default_backend", lambda: SimpleNamespace(
        local_networks=lambda: []))
    laps = []

    def borrow(config, key, title, work, *a, **k):
        laps.append(key)                      # a minute of the adapter on the own channel
        return ([{"bssid": sim.ROUTER, "essid": sim.OWN_NAME, "channel": "6", "signal": "-53",
                  "encryption": "WPA2", "beacons": 500}],
                [{"mac": m, "bssid": sim.ROUTER, "signal": "-60", "packets": 90}
                 for m in (sim.LAMP, sim.STRANGER)])
    monkeypatch.setattr(adapter, "borrow", borrow)

    def run(box: str, workflow: str, target: str = "") -> dict:
        root = tmp_path / box
        shutil.copytree(ROOT / "workflows", root / "workflows", dirs_exist_ok=True)
        config = Config(root=root, triggers_enabled=False, esp_serial_port="/nonexistent",
                        scope=[NET])
        for name in STAND_INS:
            there = box != "deaf" or name not in WORK or name == "red.recon_nmap"
            monkeypatch.setattr(mods[name], "is_available", lambda self, ctx, ok=there: (
                ok, "" if ok else "there is no radio"))
            monkeypatch.setattr(mods[name], "run",
                                lambda self, ctx, do=WORK.get(name): do(ctx) if do else None)
        if box == "deaf":
            here["links"] = []
        if box == "engine":
            lab = helpers.Lab(root, config=config, addition=True)
            lab.time -= 200                           # so that it is now when the scan begins
            lab.run(200, 1)
            monkeypatch.setattr(client, "ask", lambda config, key, verb, args=None, **k: (
                lab.engine._answer(key, verb, args or {}, "scan")))
            lab.engine._publish(lab.time, lab.steady)
        elif box == "dead":
            files.make_live(config)
            files.write_json(files.live_dir(config) / "live.json", {
                "at": time.time() - 9000, "pid": 2 ** 22 + 5, "boot": "gone",
                "parts": {"jam": {"state": "ok", "level": "bad"}, "guard": 7}})
        store = run_workflow(workflow, target or None, config)
        saved = json.loads(Path(store.path).read_text())
        saved["laps"] = laps
        return saved
    return run


def _by_module(run: dict) -> dict:
    return {s["module"]: s for s in run["stats"]["steps"]}


@pytest.mark.parametrize("box", BOXES)
@pytest.mark.parametrize("workflow, target", [
    ("radio_check", ""), ("wireless_survey", ""), ("vuln_audit", NET)])
def test_the_scan_ends_well(scan, box, workflow, target):
    run = scan(box, workflow, target)
    assert run["stats"]["status"] == "complete"
    assert [f for f in run["findings"] if f["type"] == "module_error"] == []
    assert list(_by_module(run)) == steps_for(Config(), workflow)
    for key, said in record.of(run).items():
        assert len(files.dumps(said)) < RECORD_MAX, key
        assert said["state"] and said["headline"], key
    # a step that could not run is one line with a reason
    for name, step in _by_module(run).items():
        lines = [f for f in run["findings"] if f["module"] == name and f["type"] == "skipped"]
        assert len(lines) <= 1, name
        assert step["status"] != "skipped" or step["reason"], name


@pytest.mark.parametrize("box", ("engine", "none"))
def test_a_check_that_listened_is_not_called_empty(scan, box):
    run = scan(box, "radio_check")
    assert "empty_reason" not in run["stats"]
    assert run["target"] == "" and not run["laps"]


def test_without_any_radio_the_scan_says_that_nothing_was_assessed(scan):
    assert scan("deaf", "wireless_survey")["stats"]["empty_reason"].startswith("nothing assessed")


@pytest.mark.parametrize("box", ("engine", "none"))
def test_a_scan_of_one_address_names_no_other_device(scan, box):
    """Nobody has asked the others, so none of them was silent. And no minute is spent."""
    scan(box, "vuln_audit", NET)
    run = scan(box, "vuln_audit", "192.0.2.40")
    assert len(run["laps"]) == 1                      # that of the first scan
    assert [f for f in run["findings"] if f["module"] == "blue.roll_call"] == []


def test_a_scan_of_the_whole_network_takes_the_lap_and_names_who_was_silent(scan):
    scan("none", "vuln_audit", NET)                   # before the first one nobody is known
    run = scan("none", "vuln_audit", NET)
    assert run["laps"] == ["rollcall"] * 2
    assert [f["target"] for f in run["findings"] if f["module"] == "blue.roll_call"
            and f["type"] == "radio_new_device"]
