# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Driver for the front panel's 1.8 inch ST7735R screen, 128 x 160 pixels, portrait.

The start-up sequence and the wiring are the ones proven on the bench:

  * SPI0 with chip select CE0 (/dev/spidev0.0), mode 0, 4 MHz; DC = GPIO25, RST = GPIO24.
  * The FULL ST7735R start-up is needed. With a shorter one the screen stays white.
  * DC and RST must stay driven for as long as the picture is wanted: a released RST
    resets the panel, which then shows white. So does stopping this program.
  * The backlight is wired to 3.3 V: software cannot dim it. "Off" means drawing black.

:meth:`ST7735.show_image` sends only the rectangle that changed since the last picture.
A full one is 40,960 bytes, about 82 ms at 4 MHz.

Plugins never get this driver: ``build_hardware()`` hands them mocks, because the pins
belong to the front panel service (``python -m display``).
"""
from __future__ import annotations

import logging
import os
import time
from typing import Callable, Optional, Sequence

from core.hardware.base import (DisplayBackend, HardwareMissing, describe, gpio_factory,
                                import_library, unusable)

log = logging.getLogger("sentinel.hardware.st7735")

WIDTH, HEIGHT = 128, 160
FULL = (0, 0, WIDTH, HEIGHT)

DC_PIN, RST_PIN = 25, 24                    # BCM
SPI_BUS, SPI_DEVICE = 0, 0                  # /dev/spidev0.0, chip select on GPIO8
SPEED_HZ = 4_000_000
SPEED_SETTING = "SENTINEL_TFT_SPEED_HZ"
SPEED_LIMITS = (100_000, 32_000_000)
CHUNK = 4096                                # spidev takes no more than this in one write

RETRY_S = (2.0, 60.0)                       # pause after a failed restart: first, longest

# (command, parameters, pause in ms). 0x36 = 0xC0 is this module's RGB colour order.
STARTUP: tuple = (
    (0x01, (), 150),                                            # software reset
    (0x11, (), 500),                                            # leave sleep
    (0xB1, (0x01, 0x2C, 0x2D), 0),                              # frame rate, normal
    (0xB2, (0x01, 0x2C, 0x2D), 0),                              # frame rate, idle
    (0xB3, (0x01, 0x2C, 0x2D, 0x01, 0x2C, 0x2D), 0),            # frame rate, partial
    (0xB4, (0x07,), 0),                                         # inversion control
    (0xC0, (0xA2, 0x02, 0x84), 0),                              # power control 1..5
    (0xC1, (0xC5,), 0),
    (0xC2, (0x0A, 0x00), 0),
    (0xC3, (0x8A, 0x2A), 0),
    (0xC4, (0x8A, 0xEE), 0),
    (0xC5, (0x0E,), 0),                                         # VCOM
    (0x20, (), 0),                                              # inversion off
    (0x36, (0xC0,), 0),                                         # memory access, RGB
    (0x3A, (0x05,), 0),                                         # 16 bits per pixel
    (0xE0, (0x02, 0x1C, 0x07, 0x12, 0x37, 0x32, 0x29, 0x2D,
            0x29, 0x25, 0x2B, 0x39, 0x00, 0x01, 0x03, 0x10), 0),    # gamma +
    (0xE1, (0x03, 0x1D, 0x07, 0x06, 0x2E, 0x2C, 0x29, 0x2D,
            0x2E, 0x2E, 0x37, 0x3F, 0x00, 0x00, 0x02, 0x10), 0),    # gamma -
    (0x13, (), 10),                                             # normal display mode
    (0x29, (), 100),                                            # display on
)
CASET, RASET, RAMWR = 0x2A, 0x2B, 0x2C

# RGB888 to big-endian RGB565 with table lookups: the first byte is RRRRRGGG, the second
# GGGBBBBB. Each half comes from one colour channel, and the two never share a bit.
_R_HIGH = [v & 0xF8 for v in range(256)]
_G_HIGH = [v >> 5 for v in range(256)]
_G_LOW = [(v & 0x1C) << 3 for v in range(256)]
_B_LOW = [v >> 3 for v in range(256)]


def rgb565(img) -> bytes:
    """The pixels of a Pillow RGB image as the panel takes them, two bytes each."""
    image, chops = import_library("PIL.Image"), import_library("PIL.ImageChops")
    r, g, b = img.split()
    high = chops.add(r.point(_R_HIGH), g.point(_G_HIGH))
    low = chops.add(g.point(_G_LOW), b.point(_B_LOW))
    return image.merge("LA", (high, low)).tobytes()


def speed_from_env() -> int:
    """The SPI clock: SENTINEL_TFT_SPEED_HZ, else the proven 4 MHz."""
    raw = os.environ.get(SPEED_SETTING, "").strip()
    if not raw:
        return SPEED_HZ
    try:
        wanted = int(raw)
    except ValueError:
        wanted = 0
    if not SPEED_LIMITS[0] <= wanted <= SPEED_LIMITS[1]:
        log.warning("%s=%s is not a clock between %d and %d Hz; using %d", SPEED_SETTING,
                    raw, *SPEED_LIMITS, SPEED_HZ)
        return SPEED_HZ
    return wanted


class ST7735(DisplayBackend):
    """The panel. :meth:`open` claims the bus and both control lines and starts it up;
    they stay claimed until :meth:`close`."""

    def __init__(self, *, speed_hz: Optional[int] = None, spi=None, dc=None, rst=None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        # spi, dc and rst: stand-ins for tests; the real ones are made in open()
        self._spi, self._dc, self._rst = spi, dc, rst
        self._speed = speed_hz or speed_from_env()
        self._sleep, self._clock = sleep, clock
        self._shown = None                  # the picture the panel shows, None = unknown
        self._ready = False                 # started up, and no error since
        self._failing = False               # the last picture could not be shown
        self._retry_at, self._pause, self._warned_at = 0.0, RETRY_S[0], float("-inf")

    # --- life cycle -------------------------------------------------------
    def open(self) -> "ST7735":
        """Claim the hardware and start the panel up (about a second). HardwareMissing
        with a sentence for the log when that is impossible."""
        try:
            if self._dc is None:
                out = import_library("gpiozero").DigitalOutputDevice
                self._dc = out(DC_PIN, pin_factory=gpio_factory())
                self._rst = out(RST_PIN, pin_factory=gpio_factory())
            if self._spi is None:
                self._spi = import_library("spidev").SpiDev()
                self._spi.open(SPI_BUS, SPI_DEVICE)
                self._spi.max_speed_hz = self._speed
                self._spi.mode = 0
            self._start()
        except HardwareMissing:
            self._release()
            raise
        except Exception as e:  # noqa: BLE001 - lgpio and gpiozero have their own errors
            self._release()
            raise unusable(self._why(e), e) from e
        return self

    @staticmethod
    def _why(error: Exception) -> str:
        device = f"/dev/spidev{SPI_BUS}.{SPI_DEVICE}"
        if isinstance(error, FileNotFoundError) or not os.path.exists(device):
            return (f"the screen's bus {device} is not there: enable SPI (sudo raspi-config "
                    "nonint do_spi 0) and restart the Pi")
        if isinstance(error, PermissionError):
            return f"no permission for {device}: the user must be in the groups spi and gpio"
        return f"the screen cannot be started ({describe(error)})"

    def close(self) -> None:
        """Draw black and let go of the hardware. Without the reset line held the panel
        turns white a moment later; no program can prevent that."""
        if self._ready:
            try:
                self._send(rgb565(self._black()), FULL)
            except Exception as e:  # noqa: BLE001 - going away either way
                log.debug("the last picture was not sent: %s", e)
        self._release()

    def _release(self) -> None:
        for part in (self._spi, self._dc, self._rst):
            try:
                if part is not None:
                    part.close()
            except Exception as e:  # noqa: BLE001
                log.debug("closing the screen: %s", e)
        self._spi = self._dc = self._rst = self._shown = None
        self._ready = False

    # --- the interface ----------------------------------------------------
    def available(self) -> bool:
        return self._ready

    def set_backlight(self, on: bool) -> None:
        """Does nothing: the backlight is wired to 3.3 V. Draw black to darken the panel."""

    def clear(self) -> None:
        self.show_image(self._black())

    def show_lines(self, lines: Sequence[str]) -> None:
        """A few lines of plain text, for whoever has the driver but no page to draw."""
        img = self._black()
        draw = import_library("PIL.ImageDraw").Draw(img)
        font = import_library("PIL.ImageFont").load_default(size=12)
        for i, line in enumerate(list(lines)[:10]):
            draw.text((4, 4 + 15 * i), str(line), font=font, fill=(234, 241, 251))
        self.show_image(img)

    def show_image(self, img) -> bool:
        """Show a 128 x 160 picture by sending the part that changed. True when the panel
        shows it now. After a bus error the panel is started again and gets the whole
        picture; while that fails too, pictures are dropped (False) and it is tried now
        and then."""
        if img.size != (WIDTH, HEIGHT):
            raise ValueError(f"the picture must be {WIDTH} x {HEIGHT}, not {img.size}")
        if self._failing and self._clock() < self._retry_at:
            return False
        img = img.convert("RGB")                             # a copy, also of an RGB one
        box = FULL
        if self._shown is not None:
            box = import_library("PIL.ImageChops").difference(img, self._shown).getbbox()
            if box is None:
                return True
        try:
            self._put(img, box)
        except Exception as e:  # noqa: BLE001 - whatever the bus or the pins raise
            if not self._recover(img, e):
                return False
        if self._failing:
            self._failing = False
            log.warning("the screen works again")
        self._shown = img
        return True

    def restart(self) -> None:
        """Start the panel up again (about a second) and send the whole picture anew. For
        a panel that lost its settings: a dip in the supply voltage resets it, and the bus
        cannot tell."""
        shown, self._ready, self._shown = self._shown, False, None
        if shown is not None:
            self.show_image(shown)

    # --- the bus ----------------------------------------------------------
    def _recover(self, img, error: Exception) -> bool:
        """After an error, start the panel again and send the whole picture. False when
        that fails too: the next attempt then comes after a pause that gets longer."""
        self._ready, self._shown = False, None
        if self._failing:
            self._pause = min(self._pause * 2, RETRY_S[1])
        else:
            if self._clock() - self._warned_at > 60:         # a loose wire fails all the time
                self._warned_at = self._clock()
                log.warning("the screen did not take a picture (%s); starting it again", error)
            try:
                self._put(img, FULL)
                return True
            except Exception as again:  # noqa: BLE001
                self._ready, self._failing, self._pause = False, True, RETRY_S[0]
                log.error("the screen does not work (%s); trying again now and then", again)
        self._retry_at = self._clock() + self._pause
        return False

    def _put(self, img, box: Sequence[int]) -> None:
        if not self._ready:
            self._start()
            box = FULL
        self._send(rgb565(img if box == FULL else img.crop(box)), box)

    def _start(self) -> None:
        for level, pause in ((True, .12), (False, .12), (True, .2)):       # hardware reset
            (self._rst.on if level else self._rst.off)()
            self._sleep(pause)
        for command, parameters, pause in STARTUP:
            self._command(command, parameters)
            if pause:
                self._sleep(pause / 1000)
        self._shown, self._ready = None, True   # what its memory holds now is anyone's guess

    def _command(self, command: int, parameters: Sequence[int] = ()) -> None:
        self._dc.off()                                       # DC low: this is a command
        self._spi.writebytes([command])
        if parameters:
            self._dc.on()                                    # DC high: this belongs to it
            self._spi.writebytes(list(parameters))

    def _send(self, pixels: bytes, box: Sequence[int]) -> None:
        x0, y0, x1, y1 = box
        self._command(CASET, (0, x0, 0, x1 - 1))
        self._command(RASET, (0, y0, 0, y1 - 1))
        self._command(RAMWR)
        self._dc.on()
        for i in range(0, len(pixels), CHUNK):
            self._spi.writebytes2(pixels[i:i + CHUNK])

    @staticmethod
    def _black():
        return import_library("PIL.Image").new("RGB", (WIDTH, HEIGHT))
