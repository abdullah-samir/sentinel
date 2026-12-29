# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""No test here may touch the real screen or the real buttons, or start a program.

The panel's hardware is on the machine the tests run on, and may be in use. So importing a
library that can open the bus or a pin fails at once, with an exception that no "except
Exception" in the code can hide. The same goes for starting a program: the panel asks
nmcli, systemctl and iw, and can start a scan. And no test may reach the provisioning service
of this machine, which could take its Wi-Fi away.
"""
from __future__ import annotations

import subprocess
import sys

import pytest

from core.config import Config
from tests.display import fakes

HARDWARE = {"spidev", "gpiozero", "lgpio", "_lgpio", "rgpio", "RPi", "pigpio", "gpiod", "smbus",
            "smbus2"}


class Forbidden(BaseException):
    pass


class _Guard:
    """First in the import system: refuses the hardware libraries."""
    tried: list = []

    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in HARDWARE:
            self.tried.append(name)
            raise Forbidden(f"a test tried to load the real library {name}")
        return None


sys.meta_path.insert(0, _Guard())


@pytest.fixture(autouse=True)
def _no_hardware_no_programs(monkeypatch):
    def refuse(argv, *args, **kwargs):
        raise Forbidden(f"a test tried to start {argv}")
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setenv("SENTINEL_PROV_SOCKET", "/nonexistent/provisioning.sock")
    _Guard.tried.clear()
    yield
    assert not _Guard.tried, f"the real hardware was asked for: {_Guard.tried}"


@pytest.fixture
def config(tmp_path):
    """A Sentinel folder of its own: nothing here reads or writes the real state."""
    (tmp_path / "data" / "state").mkdir(parents=True)
    (tmp_path / "data" / "results").mkdir()
    return Config(root=tmp_path)


@pytest.fixture
def rig(config):
    return fakes.Rig(config).begin()
