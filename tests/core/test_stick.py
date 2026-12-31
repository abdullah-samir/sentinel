# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A stick for 5 GHz gets its driver last, and only a stick for 5 GHz (deploy/sentinel-stick)."""
from __future__ import annotations

import configparser
import importlib.machinery
import importlib.util
import re
from pathlib import Path

import pytest

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
ETC = DEPLOY / "stick"
CONFIG = ETC / "modprobe.d" / "sentinel-stick.conf"


def _program():
    loader = importlib.machinery.SourceFileLoader("sentinel_stick", str(DEPLOY / "sentinel-stick"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


stick = _program()
DRIVERS = stick.drivers(CONFIG)


def _device(ids: str, kind: str = "icFFiscFFipFFin00") -> str:
    vendor, product = ids.upper().split(":")
    return f"usb:v{vendor}p{product}d0200dc00dsc00dp00{kind}"


MU6H, MU6H_TOO, MA32H = _device("2c4e:0105"), _device("0bda:c811"), _device("0bda:b812")
ADAPTER = _device("2357:010c")                                # the box's own two
BOARD = _device("1a86:55d3", "ic02isc02ip01in00")             # its sensor board
KNOWN = {"rtw88_8821cu": ["usb:v2C4Ep0105d*dc*dsc*dp*icFFiscFFipFFin*",
                          "usb:v0BDApC811d*dc*dsc*dp*icFFiscFFipFFin*"],
         "rtw88_8822bu": ["usb:v0BDApB812d*dc*dsc*dp*icFFiscFFipFFin*"]}


def test_only_what_has_no_driver_yet_is_looked_at(tmp_path):
    for n, (alias, bound) in enumerate(((ADAPTER, True), (MU6H, False), (BOARD, True))):
        place = tmp_path / f"1-1.{n + 1}:1.0"
        place.mkdir()
        (place / "modalias").write_text(alias + "\n")
        if bound:
            (place / "driver").mkdir()
    (tmp_path / "1-1.4:1.0").mkdir()                          # pulled out while it looks
    (tmp_path / "1-1").mkdir()
    assert stick.waiting(tmp_path) == [MU6H]


@pytest.mark.parametrize("plugged, wanted", [
    ([MU6H], ["rtw88_8821cu"]), ([MU6H_TOO], ["rtw88_8821cu"]),
    ([MA32H, MU6H], ["rtw88_8821cu", "rtw88_8822bu"]), ([ADAPTER, BOARD], []), ([], [])])
def test_each_stick_gets_its_driver_and_nobody_else_gets_one(plugged, wanted):
    assert stick.fitting(plugged, DRIVERS, lambda name: KNOWN.get(name, [])) == wanted


def test_without_a_stick_nobody_is_asked():
    assert stick.fitting([], DRIVERS, lambda name: pytest.fail(name)) == []


def test_nothing_but_plain_names_of_drivers_is_taken_from_the_list(tmp_path):
    odd = tmp_path / "odd.conf"
    odd.write_text("blacklist ../evil\nblacklist a b\noptions rtw88_usb x=1\nblacklist -r\n"
                   "#blacklist rtw88_8821cu\nblacklist good_one\n")
    assert stick.drivers(odd) == ["good_one"]


@pytest.mark.parametrize("done, code", [(0, 0), (1, 1)])
def test_it_loads_what_fits_and_says_when_it_cannot(monkeypatch, capsys, done, code):
    ran = []

    def run(args, **_):
        ran.append(args)
        return type("Done", (), {"returncode": done, "stdout": ""})()
    monkeypatch.setattr(stick, "CONFIG", CONFIG)
    monkeypatch.setattr(stick, "waiting", lambda usb: [MA32H])
    monkeypatch.setattr(stick, "fitting", lambda devices, names: ["rtw88_8822bu"])
    monkeypatch.setattr(stick.subprocess, "run", run)
    assert stick.main() == code and ran == [["/usr/sbin/modprobe", "rtw88_8822bu"]]
    assert ("loaded" if code == 0 else "could not") in capsys.readouterr().out


def test_without_the_list_it_does_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(stick, "CONFIG", tmp_path / "none")
    monkeypatch.setattr(stick.subprocess, "run", lambda *a, **k: pytest.fail("it ran something"))
    assert stick.main() == 0


def test_all_four_settings_speak_of_the_same_drivers():
    """The one that keeps the system from loading them, the name, and NetworkManager's."""
    network = (ETC / "NetworkManager" / "conf.d" / "sentinel-stick.conf").read_text()
    assert re.findall(r"driver:(\w+)", network) == DRIVERS and "\nmanaged=0\n" in network
    link = configparser.ConfigParser()
    link.optionxform = str
    link.read(ETC / "systemd" / "network" / "70-sentinel-stick.link")
    assert link["Match"]["Driver"].split() == DRIVERS and dict(link["Link"]) == {"Name": "wlan5"}
    assert "options rtw88_usb switch_usb_mode=N" in CONFIG.read_text().splitlines()
    assert "sentinel-stick.service" in (ETC / "udev/rules.d/90-sentinel-stick.rules").read_text()


def test_the_drivers_of_the_boxs_own_adapters_are_never_held_back():
    assert not {"8188eu", "r8188eu", "rtl8xxxu", "brcmfmac"} & set(DRIVERS)
    assert len(DRIVERS) == len(set(DRIVERS)) >= 3


@pytest.mark.skipif(not Path(stick.MODINFO).exists(), reason="no modinfo here")
def test_the_guides_sticks_are_known_to_this_kernel():
    """What deploy/FIVE-GHZ.md recommends, asked of the real drivers of this machine."""
    if not stick.aliases("rtw88_8821cu"):
        pytest.skip("this kernel does not have the drivers")
    table = (DEPLOY / "FIVE-GHZ.md").read_text(encoding="utf-8").split("## Which stick", 1)[1]
    rows = re.findall(r"(?m)^\|.*`(\w+)`.*?\|(.+)$", table.split("\n## ", 1)[0])
    assert rows
    for driver, about in rows:
        assert driver in DRIVERS
        for ids in re.findall(r"`([0-9a-f]{4}:[0-9a-f]{4})`", about):
            assert stick.fitting([_device(ids)], DRIVERS) == [driver], ids
    assert stick.fitting([ADAPTER, BOARD], DRIVERS) == []
