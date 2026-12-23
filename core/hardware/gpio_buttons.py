# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Driver for the front panel's five push buttons.

Each connects one GPIO pin to ground; the Pi's own pull-up holds the pin high, so
"pressed" reads low. Which button sits on which pin is not known here: a button is named
by its pin (``GPIO5``), and the front panel asks its user once (display/README.md).

The pins report every change to :meth:`GpioButtons.sink` on a thread of the GPIO
library. Contacts bounce for a few milliseconds, so a change counts once it has held for
30 ms.
"""
from __future__ import annotations

import logging
import queue
import time
from functools import partial
from typing import Callable, Dict, List, Optional, Sequence

from core.hardware.base import (ButtonBackend, ButtonEvent, HardwareMissing, describe,
                                gpio_factory, import_library, unusable)

log = logging.getLogger("sentinel.hardware.buttons")

PINS = (5, 6, 13, 19, 21)                   # BCM; HARDWARE-WIRING.md
BOUNCE_S = 0.03


def pin_name(pin: int) -> str:
    return f"GPIO{pin}"


def _gpiozero_input(pin: int):
    """gpiozero's plain input: its Button adds a thread per button that this does not need."""
    return import_library("gpiozero").DigitalInputDevice(
        pin, pull_up=True, bounce_time=BOUNCE_S, pin_factory=gpio_factory())


class GpioButtons(ButtonBackend):
    """The buttons, from :meth:`open` to :meth:`close`.

    ``sink`` gets every :class:`ButtonEvent`, on the library's own thread: it must return
    at once and never raise. Without one the events wait for :meth:`poll` / :meth:`wait`.
    ``device`` makes the input for one pin (tests pass a stand-in)."""

    def __init__(self, pins: Sequence[int] = PINS, *,
                 sink: Optional[Callable[[ButtonEvent], None]] = None,
                 device: Callable[[int], object] = _gpiozero_input,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.pins = tuple(pins)
        self._events: "queue.SimpleQueue[ButtonEvent]" = queue.SimpleQueue()
        self.sink = sink or self._events.put
        self._device, self._clock = device, clock
        self._inputs: Dict[int, object] = {}

    def open(self) -> "GpioButtons":
        """Claim the pins. HardwareMissing when that is impossible."""
        try:
            for pin in self.pins:
                line = self._device(pin)
                self._inputs[pin] = line
                line.when_activated = partial(self._changed, pin, True)
                line.when_deactivated = partial(self._changed, pin, False)
        except HardwareMissing:
            self.close()
            raise
        except Exception as e:  # noqa: BLE001 - lgpio and gpiozero have their own errors
            self.close()
            raise unusable(f"the buttons cannot be used ({describe(e)})", e) from e
        return self

    def _changed(self, pin: int, pressed: bool) -> None:
        try:
            self.sink(ButtonEvent(pin, pressed, self._clock()))
        except Exception as e:  # noqa: BLE001 - an error here would end the library's thread
            log.error("a button event was lost (%s)", type(e).__name__)

    def is_down(self, pin: int) -> bool:
        line = self._inputs.get(pin)
        return bool(line is not None and line.is_active)

    def available(self) -> bool:
        return bool(self._inputs)

    def poll(self) -> List[str]:
        names = []
        while True:
            try:
                event = self._events.get_nowait()
            except queue.Empty:
                return names
            if event.pressed:
                names.append(pin_name(event.pin))

    def wait(self, timeout: Optional[float] = None) -> Optional[str]:
        end = None if timeout is None else self._clock() + timeout
        while True:
            left = None if end is None else max(0.0, end - self._clock())
            try:
                event = self._events.get(timeout=left)
            except queue.Empty:
                return None
            if event.pressed:
                return pin_name(event.pin)

    def close(self) -> None:
        for line in self._inputs.values():
            try:
                line.close()
            except Exception as e:  # noqa: BLE001
                log.debug("closing a button: %s", e)
        self._inputs = {}
