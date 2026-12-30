# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The minute of trial on the real chip (deploy/measure/try.sh), on a made-up Pi. The real chip is
only for the person who runs it."""
from __future__ import annotations

import hashlib
import importlib.util
import re
import struct
import subprocess
import threading
import time
from pathlib import Path

import pytest

from core.radio.signals import pipe
from tests.radio import simmeasure as sim

FOLDER = Path(__file__).resolve().parents[2] / "deploy/measure"
SCAN = """BSS 02:00:00:00:00:01(on wlan2)
\tfreq: 5180.0
\tsignal: -47.00 dBm
\tSSID: Lab-WiFi
BSS 02:00:00:00:00:09(on wlan2)
\tfreq: 5745
\tsignal: -80.00 dBm
\tSSID: Other
BSS 02:00:00:00:00:08(on wlan2)
\tfreq: 2437
\tsignal: -30.00 dBm
\tSSID: Lab-WiFi
"""
LINK = "Connected to 02:00:00:00:00:08 (on wlan0)\n\tSSID: Lab-WiFi\n\tfreq: 2437.0\n"


@pytest.fixture
def trial(monkeypatch):
    spec = importlib.util.spec_from_file_location("trial", FOLDER / "trial.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "wanted_sum",
                        lambda: hashlib.sha256(sim.OURS.encode()).hexdigest())
    monkeypatch.setattr(module, "iw", lambda *a: SCAN if a[2] == "scan" else
                        LINK if a[1] == "wlan0" else "Not connected.\n")
    return module


@pytest.fixture
def pi(tmp_path):
    m = sim.load()
    m.ADAPTER_BACK = .05
    (tmp_path / "pi").mkdir()
    pi = sim.Pi(m, tmp_path / "pi").build()

    def packets(name, real=pi.packets):
        air = real(name)

        def speak():                                           # until the helper has ended
            for n in range(100000):
                for sender, first, how, of in ((sim.ROUTER, 0x80, 1, 10), (sim.PHONE, 0x88, 3, 2)):
                    if n % of == 0:
                        try:
                            air.chip.send(sim.packet(sender, first=first, how=how))
                        except BlockingIOError:
                            pass
                time.sleep(.01)
        threading.Thread(target=speak, daemon=True).start()
        return air
    m.packets = packets
    (tmp_path / "firmware").write_text(sim.OURS)
    return pi


def test_one_minute(trial, pi, tmp_path, capsys):
    kept = tmp_path / "kept"
    assert trial.main([str(tmp_path / "firmware"), "", str(kept)], pi.m, 1.5) == 0
    said = capsys.readouterr().out
    assert "The chip is free. Channel 36." in said and "channel 36, 80 MHz wide" in said
    assert re.search(r"^A  device .* 802\.11ac 100%$", said, re.M), said
    assert re.search(r"^B  the router .* old way 100%$", said, re.M), said
    assert re.search(r"Put back in \d+\.\d seconds", said) and "All is as before." in said
    assert pi.as_before() and not (pi.root / "run/sentinel-measure-trial").exists()
    assert "02:00" not in said and "Lab-WiFi" not in said
    waves = pipe.Reader().feed(kept.read_bytes())
    assert {w.line for w in waves} == {"five0", "five1"} and len(waves) > 20
    assert waves[0].t == 0 and "02:00" not in repr(waves)


def test_a_channel_can_be_named(trial, pi, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(trial, "iw", lambda *a: pytest.fail("it need not look"))
    assert trial.main([str(tmp_path / "firmware"), "36"], pi.m, .5) == 0
    assert "B  access point" in capsys.readouterr().out


def test_without_the_own_name_it_says_what_was_heard(trial, pi, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(trial, "iw", lambda *a: SCAN if a[2] == "scan" else "Not connected.\n")
    assert trial.main([str(tmp_path / "firmware")], pi.m, .5) == 1
    said = capsys.readouterr().err
    assert "channel 36 at -47 dBm, channel 149 at -80 dBm" in said and "Other" not in said
    assert pi.did() == [] and pi.as_before()


def test_a_chip_that_is_used_is_not_touched(trial, pi, tmp_path, capsys):
    pi.note(state=100)
    assert trial.main([str(tmp_path / "firmware")], pi.m, .5) == 1
    assert "carries a connection. Nothing was changed." in capsys.readouterr().err
    assert pi.did() == []


def test_another_file_is_not_loaded(trial, pi, tmp_path):
    (tmp_path / "firmware").write_text("something else")
    assert trial.main([str(tmp_path / "firmware")], pi.m, .5) == 1
    assert pi.did() == []


def test_a_chip_that_does_not_measure_comes_back_too(trial, pi, tmp_path, capsys):
    pi.refuse = [0xe02a, 0xd826, 0xd024]
    assert trial.main([str(tmp_path / "firmware"), "36"], pi.m, .5) == 1
    said = capsys.readouterr().out
    assert "cannot listen on channel 36" in said and "All is as before." in said


def test_the_script_wants_root_and_knows_the_firmware():
    run = subprocess.run([str(FOLDER / "try.sh"), "x"], capture_output=True, text=True, timeout=20)
    assert run.returncode == 1 and "sudo" in run.stderr
    subprocess.run(["bash", "-n", str(FOLDER / "build-firmware.sh")], check=True, timeout=20)
    said = (FOLDER / "build-firmware.sh").read_text()
    assert re.search(r"^EXPECTED=[0-9a-f]{64}\b", said, re.M)
    assert len(re.findall(r"^[0-9a-f]{64} (?:now|old) \S+\.deb$", said, re.M)) == 14
