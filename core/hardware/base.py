# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Hardware abstraction.

All physical hardware (ST7735 display, nRF24 radios, GPIO buttons) sits behind
these ABCs. Modules use `ctx.hw.display / ctx.hw.radio / ctx.hw.buttons` and
never care whether the backend is a real driver or a logging mock. Real drivers
land later; the mocks in `mock.py` let everything run on the Pi today.
"""
from __future__ import annotations

import contextlib
import importlib
import os
import sys
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import List, Optional, Sequence


class DisplayBackend(ABC):
    """A tiny character/line-oriented view of the 1.8" ST7735 screen."""

    @abstractmethod
    def available(self) -> bool:
        """True if a real panel is wired and initialized."""

    @abstractmethod
    def clear(self) -> None:
        ...

    @abstractmethod
    def show_lines(self, lines: Sequence[str]) -> None:
        """Render a few short lines of status text (the common case)."""

    @abstractmethod
    def set_backlight(self, on: bool) -> None:
        ...

    def show_image(self, img) -> bool:
        """Show a Pillow image of the panel's size. True when the panel shows it now; a
        backend without a panel ignores it."""
        return False


class RadioBackend(ABC):
    """An nRF24L01+ transceiver (or a pair of them). Lab-gated features build
    on top of this later; the interface stays hardware-agnostic."""

    @abstractmethod
    def available(self) -> bool:
        ...

    @abstractmethod
    def open(self) -> None:
        ...

    @abstractmethod
    def close(self) -> None:
        ...

    @abstractmethod
    def scan_channels(self, channels: Sequence[int]) -> dict:
        """Return {channel: activity_count}. Empty dict when unavailable."""


@dataclass(frozen=True)
class ButtonEvent:
    """One change of one button: ``pin`` (BCM) went down or came up, ``at`` seconds on
    the clock of ``time.monotonic()``."""

    pin: int
    pressed: bool
    at: float


class ButtonBackend(ABC):
    """The 5 front-panel buttons, polled or event-driven."""

    @abstractmethod
    def available(self) -> bool:
        ...

    @abstractmethod
    def poll(self) -> List[str]:
        """Return the names of buttons pressed since the last poll."""

    @abstractmethod
    def wait(self, timeout: Optional[float] = None) -> Optional[str]:
        """Block for a single button press; return its name or None on timeout."""

    def is_down(self, pin: int) -> bool:
        """Is this button held down right now? Read from the pin, not from past events."""
        return False


@dataclass
class Hardware:
    """Bundle handed to modules as `ctx.hw`."""

    display: DisplayBackend
    radio: RadioBackend
    buttons: ButtonBackend


# --------------------------------------------------------------------------- #
# what the real drivers share (st7735.py, gpio_buttons.py)
# --------------------------------------------------------------------------- #
# Debian installs spidev, gpiozero and lgpio for its own Python; a virtual environment of
# the same Python version can use them from there.
SYSTEM_PACKAGES = "/usr/lib/python3/dist-packages"


class HardwareMissing(RuntimeError):
    """The device, or a library that drives it, is not there or may not be used. The text
    says what is wrong and what to do about it."""


class HardwareBusy(HardwareMissing):
    """It is there, but another program is using it: worth another try later."""


def unusable(text: str, error: Exception) -> HardwareMissing:
    """The exception to raise for an ``error`` of a hardware library, saying ``text``."""
    return (HardwareBusy if "busy" in str(error).lower() else HardwareMissing)(text)


def describe(error: Exception) -> str:
    """An error of a hardware library for the log, with the usual cause of a busy pin."""
    text = f"{type(error).__name__}: {error}"
    if "busy" in text.lower():
        text += "; another program holds the pins, for example deploy/hwtest.py"
    return text


def import_library(name: str):
    """Import a library of the optional ``hw`` group. When the virtual environment does
    not have it, Debian's packages join the END of the search path, where they replace
    nothing, and it is tried once more. HardwareMissing when it is not there either."""
    try:
        return importlib.import_module(name)
    except ImportError:
        pass
    if SYSTEM_PACKAGES not in sys.path:
        sys.path.append(SYSTEM_PACKAGES)
    importlib.invalidate_caches()
    try:
        return importlib.import_module(name)
    except ImportError as e:
        package = name.split(".")[0].lower()
        raise HardwareMissing(f"the Python library {package} is not installed ({e}); on "
                              f"Debian: sudo apt install python3-{package}") from e


@contextlib.contextmanager
def _scratch_directory():
    """lgpio opens a named pipe in the current directory the moment it is imported. Let it
    do that in a directory of its own; once open, the pipe needs no name any more."""
    before = os.getcwd()
    setting = os.environ.get("LG_WD")               # where lgpio's C half creates it
    with tempfile.TemporaryDirectory(prefix="sentinel-gpio-") as scratch:
        os.chdir(scratch)
        os.environ["LG_WD"] = scratch
        try:
            yield
        finally:
            os.chdir(before)
            if setting is None:
                os.environ.pop("LG_WD", None)
            else:
                os.environ["LG_WD"] = setting


_gpio = None


def gpio_factory():
    """This process's one gpiozero pin factory (lgpio): the panel's two control lines and
    the buttons share it. HardwareMissing when the pins cannot be used."""
    global _gpio
    if _gpio is None:
        with _scratch_directory():
            library = import_library("gpiozero.pins.lgpio")
        try:
            _gpio = library.LGPIOFactory()
        except Exception as e:  # noqa: BLE001 - lgpio.error is not an OSError
            raise HardwareMissing(f"the GPIO pins cannot be used ({describe(e)}): the user "
                                  "must be in the gpio group") from e
    return _gpio
