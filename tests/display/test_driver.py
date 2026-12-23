# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The ST7735 driver against a stand-in that rebuilds the picture from the bus."""
from __future__ import annotations

import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

from core.hardware import base, st7735
from core.hardware.base import HardwareBusy, HardwareMissing
from core.hardware.st7735 import CHUNK, HEIGHT, ST7735, WIDTH, rgb565
from display.gfx import Image, ImageDraw
from display.preview import scenes
from tests.display.conftest import Forbidden, _Guard
from tests.display.fakes import Screen

FULL_PICTURE = WIDTH * HEIGHT * 2


class Time:
    def __init__(self):
        self.t, self.slept = 100.0, []

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.t += seconds


@pytest.fixture
def screen():
    return Screen()


@pytest.fixture
def time():
    return Time()


@pytest.fixture
def panel(screen, time):
    return ST7735(spi=screen, dc=screen.dc, rst=screen.rst, sleep=time.sleep,
                  clock=lambda: time.t).open()


def picture(colour=(10, 20, 30)):
    return Image.new("RGB", (WIDTH, HEIGHT), colour)


def by_hand(img) -> bytes:
    """RGB565, big-endian, one pixel at a time: slow, and easy to check by eye."""
    out = bytearray()
    raw = img.tobytes()
    for r, g, b in zip(raw[0::3], raw[1::3], raw[2::3]):
        value = (r >> 3) << 11 | (g >> 2) << 5 | b >> 3
        out += value.to_bytes(2, "big")
    return bytes(out)


# --- the guard itself -----------------------------------------------------------
def test_the_guard_stops_real_hardware_and_programs():
    with pytest.raises(Forbidden):
        ST7735().open()
    with pytest.raises(Forbidden):
        subprocess.run(["true"])
    assert _Guard.tried
    _Guard.tried.clear()


# --- pixels ----------------------------------------------------------------------
def test_every_value_of_every_channel_is_converted_like_by_hand():
    img = Image.new("RGB", (256, 3))
    for v in range(256):
        img.putpixel((v, 0), (v, 0, 0))
        img.putpixel((v, 1), (0, v, 0))
        img.putpixel((v, 2), (255 - v, v, v ^ 0x55))
    assert rgb565(img) == by_hand(img)


def test_the_panel_ends_up_with_exactly_the_picture(panel, screen):
    for name, draw in scenes():
        img = draw().img
        assert panel.show_image(img) is True
        assert bytes(screen.memory) == by_hand(img), name


# --- the start -------------------------------------------------------------------
# What worked on the bench on 2026-12-22, copied by hand from deploy/hwtest.py: command,
# parameters. Do not take it from the driver: then a mistake there would be right here too.
PROVEN = """
01:  11:
B1: 01 2C 2D    B2: 01 2C 2D    B3: 01 2C 2D 01 2C 2D    B4: 07
C0: A2 02 84    C1: C5    C2: 0A 00    C3: 8A 2A    C4: 8A EE    C5: 0E
20:    36: C0    3A: 05
E0: 02 1C 07 12 37 32 29 2D 29 25 2B 39 00 01 03 10
E1: 03 1D 07 06 2E 2C 29 2D 2E 2E 37 3F 00 00 02 10
13:    29:
"""


def test_the_start_is_the_full_proven_sequence(panel, screen, time):
    """The bench showed that a shorter start leaves this panel white."""
    proven = [(int(command, 16), tuple(bytes.fromhex(data))) for command, data in
              re.findall(r"(\w\w):((?: \w\w(?!:))*)", PROVEN)]
    assert len(proven) == 19
    assert [(command, tuple(data)) for command, data in screen.log] == proven
    assert screen.on and screen.awake
    # reset high, low, high; then after 01, 11, 13 and 29
    assert time.slept == [.12, .12, .2, .15, .5, .01, .1]


# --- only what changed -----------------------------------------------------------
def test_the_first_picture_is_sent_whole_and_the_same_one_not_again(panel, screen):
    img = picture()
    assert panel.show_image(img) is True
    assert screen.windows() == [(0, 0, WIDTH, HEIGHT)]
    count = len(screen.writes)
    assert panel.show_image(img.copy()) is True         # it is what the panel shows
    assert len(screen.writes) == count


def test_a_small_change_sends_only_its_rectangle(panel, screen):
    img = picture()
    panel.show_image(img)
    before = sum(screen.writes)
    ImageDraw.Draw(img).rectangle((30, 40, 49, 47), fill=(255, 0, 0))
    panel.show_image(img)
    assert screen.windows()[-1] == (30, 40, 50, 48)
    assert sum(screen.writes) - before == 20 * 8 * 2 + 3 + 8    # pixels, commands, corners
    assert bytes(screen.memory) == by_hand(img)


def test_a_picture_that_is_changed_after_it_was_shown_is_noticed(panel, screen):
    img = picture()
    panel.show_image(img)
    img.putpixel((127, 159), (255, 255, 255))
    panel.show_image(img)
    assert screen.windows()[-1] == (127, 159, 128, 160)


def test_no_write_is_larger_than_spidev_accepts(panel, screen):
    panel.show_image(picture())
    assert max(screen.writes) == CHUNK
    assert FULL_PICTURE == 40960


def test_a_picture_of_another_size_is_refused(panel):
    with pytest.raises(ValueError):
        panel.show_image(Image.new("RGB", (160, 128)))


# --- errors on the bus -----------------------------------------------------------
def test_after_an_error_the_panel_is_started_again_and_gets_everything(panel, screen, caplog):
    panel.show_image(picture())
    screen.log.clear()
    screen.fail = 1
    img = picture((0, 90, 0))
    img.putpixel((3, 3), (1, 2, 3))
    assert panel.show_image(img) is True
    assert screen.log[0][0] == 0x01 or screen.log[1][0] == 0x01
    assert screen.windows()[-1] == (0, 0, WIDTH, HEIGHT) and screen.on
    assert bytes(screen.memory) == by_hand(img)
    assert len(caplog.records) == 1


def test_a_dead_bus_is_tried_less_and_less_often_and_not_logged_every_time(
        panel, screen, time, caplog):
    screen.fail = 10**9
    tries, times = 0, []
    for _ in range(600):                                # ten minutes, a picture a second
        before = screen.fail
        assert panel.show_image(picture()) is False
        if screen.fail != before:
            tries += 1
            times.append(time.t)
        time.t += 1
    gaps = [b - a for a, b in zip(times, times[1:])]
    assert tries < 20 and gaps[0] < 5 and gaps[-1] >= 60
    assert len(caplog.records) == 2
    screen.fail = 0
    time.t += 61
    img = picture((9, 9, 200))
    assert panel.show_image(img) is True
    assert bytes(screen.memory) == by_hand(img)
    assert "works again" in caplog.records[-1].message


def test_restart_brings_back_a_panel_that_lost_its_settings(panel, screen):
    img = picture((200, 100, 0))
    panel.show_image(img)
    screen.blank()                                      # a dip in the supply: white
    panel.restart()
    assert screen.on and bytes(screen.memory) == by_hand(img)


# --- the end ---------------------------------------------------------------------
def test_close_draws_black_before_it_lets_go(panel, screen):
    panel.show_image(picture((250, 250, 250)))
    dc, rst = screen.dc, screen.rst
    assert not dc.closed and not rst.closed             # else the panel turns white
    panel.close()
    assert bytes(screen.memory) == bytes(FULL_PICTURE)
    assert dc.closed and rst.closed and screen.closed
    panel.close()                                       # twice does no harm
    assert not panel.available()


def test_the_backlight_cannot_be_switched_and_that_is_no_error(panel, screen):
    count = len(screen.writes)
    panel.set_backlight(False)
    panel.set_backlight(True)
    assert len(screen.writes) == count


# --- settings and missing hardware -------------------------------------------------
@pytest.mark.parametrize("value, speed", [
    (None, 4_000_000), ("", 4_000_000), ("8000000", 8_000_000), ("fast", 4_000_000),
    ("-1", 4_000_000), ("99", 4_000_000), ("400000000", 4_000_000)])
def test_the_speed_comes_from_the_environment_when_it_makes_sense(monkeypatch, value, speed):
    monkeypatch.delenv(st7735.SPEED_SETTING, raising=False)
    if value is not None:
        monkeypatch.setenv(st7735.SPEED_SETTING, value)
    assert st7735.speed_from_env() == speed


@pytest.fixture
def fake_libraries(monkeypatch, screen):
    """gpiozero and spidev as modules of stand-ins; returns what the driver asked for."""
    asked = {"pins": []}

    def output(pin, pin_factory):
        asked["pins"].append(pin)
        return {25: screen.dc, 24: screen.rst}[pin]

    class Spi:
        writebytes, writebytes2 = screen.writebytes, screen.writebytes2
        close = staticmethod(screen.close)

        def open(self, bus, device):
            if "error" in asked:
                raise asked["error"]
            asked["bus"], asked["spi"] = (bus, device), self
    monkeypatch.setitem(sys.modules, "gpiozero",
                        types.SimpleNamespace(DigitalOutputDevice=output))
    monkeypatch.setitem(sys.modules, "spidev", types.SimpleNamespace(SpiDev=Spi))
    monkeypatch.setattr(st7735, "gpio_factory", lambda: "the factory")
    return asked


def test_open_claims_the_documented_bus_and_pins(fake_libraries, time):
    ST7735(sleep=time.sleep).open()
    assert fake_libraries["bus"] == (0, 0) and fake_libraries["pins"] == [25, 24]
    assert fake_libraries["spi"].max_speed_hz == 4_000_000 and fake_libraries["spi"].mode == 0


@pytest.mark.parametrize("error, kind, words", [
    (FileNotFoundError(2, "No such file"), HardwareMissing, "enable SPI"),
    (RuntimeError("GPIO busy"), HardwareBusy, "")])
def test_what_is_wrong_is_said_and_everything_is_let_go(
        fake_libraries, screen, time, monkeypatch, error, kind, words):
    monkeypatch.setattr(st7735.os.path, "exists", lambda path: True)
    fake_libraries["error"] = error
    with pytest.raises(HardwareMissing) as caught:
        ST7735(sleep=time.sleep).open()
    assert type(caught.value) is kind and words in str(caught.value)
    assert screen.dc.closed and screen.rst.closed


def test_debians_packages_are_used_only_when_the_environment_has_none(monkeypatch):
    """... and they go to the END of the search path, where they replace nothing."""
    path, asked, debian = ["/venv"], [], base.SYSTEM_PACKAGES

    def load(name):
        asked.append(list(path))
        if debian in path:
            return "Debian's"
        raise ImportError(name)
    monkeypatch.setattr(base.sys, "path", path)
    monkeypatch.setattr(base.importlib, "import_module", load)
    assert base.import_library("spidev") == "Debian's"
    assert asked == [["/venv"], ["/venv", debian]]
    monkeypatch.setattr(base, "SYSTEM_PACKAGES", "/nowhere")
    path[:] = ["/venv"]
    with pytest.raises(HardwareMissing, match="python3-spidev"):
        base.import_library("spidev")


def test_loading_lgpio_leaves_no_pipe_behind(monkeypatch, tmp_path):
    """The real library creates .lgd-nfy0 in the current directory when it is imported."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(base, "_gpio", None)
    seen = []

    def load(name):
        seen.append(str(Path.cwd()))
        (Path.cwd() / ".lgd-nfy0").touch()
        return types.SimpleNamespace(LGPIOFactory=lambda: "a factory")
    monkeypatch.setattr(base, "import_library", load)
    assert base.gpio_factory() == "a factory" and base.gpio_factory() == "a factory"
    assert len(seen) == 1 and seen[0] != str(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_plugins_still_get_mocks(config):
    """A scan must never grab the panel's pins, whatever the setting says."""
    from core.hardware import build_hardware
    for mock in (True, False):
        config.use_mock_hardware = mock
        hw = build_hardware(config)
        assert type(hw.display).__name__.startswith("Null")
        assert type(hw.buttons).__name__.startswith("Null")
        assert hw.display.show_image(None) is False and hw.buttons.is_down(5) is False
