#!/usr/bin/env python3
"""Front panel wiring test — ST7735R 1.8" TFT + 5 buttons.

For the moment when the screen stays dark or white, or a button does nothing: it uses
none of Sentinel's own code (that is `display/`), so it tells a wiring fault from a fault
in the program. The panel holds the same pins, so stop it first:

    sudo systemctl stop sentinel-panel
    python3 hwtest.py              # display test card + interactive buttons
    python3 hwtest.py --buttons    # buttons only (no SPI needed)
    python3 hwtest.py --watch 21   # one button, by its GPIO number
    python3 hwtest.py --display    # display only (holds image until Enter)

It needs spidev, gpiozero, lgpio and PIL, which Debian installs for the SYSTEM python3.

CONFIRMED WORKING on the bench 2026-12-22 (ST7735R red module w/ SD slot):
    Panel power:  VCC -> 5V (pin 2/4)     LED -> 3.3V (pin 1/17)   GND -> GND
    Signals (BCM / physical):
        SCK  GPIO11 pin23   SDA/MOSI GPIO10 pin19
        DC   GPIO25 pin22   RST      GPIO24 pin18   CS GPIO8/CE0 pin24
    SPI0, mode 0, 4 MHz. FULL ST7735R init (minimal init -> white screen).
    MADCTL 0xC0 = RGB colour order. Pins must stay driven for the process
    lifetime (releasing RST clears the panel to white).
"""
from __future__ import annotations

import argparse
import os
import time

# --- pin map (BCM) ---------------------------------------------------------
DC_PIN, RST_PIN = 25, 24
SPI_BUS, SPI_DEV = 0, 0                       # spidev0.0 == CE0 == GPIO8 (CS)
BUTTON_PINS = {5: "GPIO5", 6: "GPIO6", 13: "GPIO13", 19: "GPIO19", 21: "GPIO21"}
WIDTH, HEIGHT = 128, 160                      # 1.8" ST7735, portrait

try:
    from gpiozero import Device
    from gpiozero.pins.lgpio import LGPIOFactory
    Device.pin_factory = LGPIOFactory()
except Exception as e:  # noqa: BLE001
    print(f"[warn] could not set lgpio pin factory: {e}")


# ===========================================================================
#  ST7735R driver — full init, RGB, pins held for the object's lifetime
# ===========================================================================
class ST7735:
    def __init__(self, madctl=0xC0, speed_hz=4_000_000):
        import spidev
        from gpiozero import DigitalOutputDevice
        self._madctl = madctl
        self.dc = DigitalOutputDevice(DC_PIN)
        self.rst = DigitalOutputDevice(RST_PIN)
        self.spi = spidev.SpiDev()
        self.spi.open(SPI_BUS, SPI_DEV)
        self.spi.max_speed_hz = speed_hz
        self.spi.mode = 0

    def _cmd(self, c, data=None, delay=0):
        self.dc.off()
        self.spi.writebytes([c & 0xFF])
        if data:
            self.dc.on()
            self.spi.writebytes(list(data))
        if delay:
            time.sleep(delay / 1000.0)

    def init(self):
        self.rst.on(); time.sleep(.12)
        self.rst.off(); time.sleep(.12)
        self.rst.on(); time.sleep(.2)
        self._cmd(0x01, delay=150)                 # SWRESET
        self._cmd(0x11, delay=500)                 # SLPOUT
        self._cmd(0xB1, [0x01, 0x2C, 0x2D])        # FRMCTR1
        self._cmd(0xB2, [0x01, 0x2C, 0x2D])        # FRMCTR2
        self._cmd(0xB3, [0x01, 0x2C, 0x2D, 0x01, 0x2C, 0x2D])  # FRMCTR3
        self._cmd(0xB4, [0x07])                    # INVCTR
        self._cmd(0xC0, [0xA2, 0x02, 0x84])        # PWCTR1
        self._cmd(0xC1, [0xC5])                    # PWCTR2
        self._cmd(0xC2, [0x0A, 0x00])              # PWCTR3
        self._cmd(0xC3, [0x8A, 0x2A])              # PWCTR4
        self._cmd(0xC4, [0x8A, 0xEE])              # PWCTR5
        self._cmd(0xC5, [0x0E])                    # VMCTR1
        self._cmd(0x20)                            # INVOFF
        self._cmd(0x36, [self._madctl])            # MADCTL (0xC0 = RGB)
        self._cmd(0x3A, [0x05])                    # COLMOD 16-bit/565
        self._cmd(0xE0, [0x02, 0x1C, 0x07, 0x12, 0x37, 0x32, 0x29, 0x2D,
                         0x29, 0x25, 0x2B, 0x39, 0x00, 0x01, 0x03, 0x10])  # GMCTRP1
        self._cmd(0xE1, [0x03, 0x1D, 0x07, 0x06, 0x2E, 0x2C, 0x29, 0x2D,
                         0x2E, 0x2E, 0x37, 0x3F, 0x00, 0x00, 0x02, 0x10])  # GMCTRN1
        self._cmd(0x13, delay=10)                  # NORON
        self._cmd(0x29, delay=100)                 # DISPON

    def _window(self, x0, y0, x1, y1):
        self._cmd(0x2A, [0, x0, 0, x1])            # CASET
        self._cmd(0x2B, [0, y0, 0, y1])            # RASET
        self._cmd(0x2C)                            # RAMWR

    def show(self, img):
        """Blit a PIL RGB image (WIDTH x HEIGHT) to the panel."""
        img = img.convert("RGB")
        if img.size != (WIDTH, HEIGHT):
            img = img.resize((WIDTH, HEIGHT))
        self._window(0, 0, WIDTH - 1, HEIGHT - 1)
        raw = img.tobytes()
        buf = bytearray(len(raw) // 3 * 2)
        j = 0
        for i in range(0, len(raw), 3):
            r, g, b = raw[i], raw[i + 1], raw[i + 2]
            v = ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3)
            buf[j] = v >> 8; buf[j + 1] = v & 0xFF; j += 2
        self.dc.on()
        for k in range(0, len(buf), 4096):
            self.spi.writebytes(list(buf[k:k + 4096]))

    def close(self):
        try: self.spi.close()
        except Exception: pass
        for p in (self.dc, self.rst):
            try: p.close()
            except Exception: pass


def _test_card(pressed_label=""):
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (WIDTH, HEIGHT), (0, 0, 0))
    d = ImageDraw.Draw(img)
    bars = [("RED", (255, 0, 0)), ("GREEN", (0, 255, 0)),
            ("BLUE", (0, 0, 255)), ("WHITE", (255, 255, 255))]
    bh = 26
    for i, (name, col) in enumerate(bars):
        d.rectangle([0, i * bh, WIDTH - 1, i * bh + bh - 1], fill=col)
        d.text((4, i * bh + 7), name, fill=(0, 0, 0))
    d.rectangle([0, 0, WIDTH - 1, HEIGHT - 1], outline=(255, 255, 255))
    d.text((6, bh * 4 + 8), "SENTINEL", fill=(0, 255, 255))
    d.text((6, bh * 4 + 22), "ST7735 OK", fill=(255, 255, 255))
    d.text((6, bh * 4 + 40), "btn:", fill=(180, 180, 180))
    d.text((40, bh * 4 + 40), pressed_label or "-", fill=(255, 255, 0))
    return img


def test_buttons(dev=None, seconds=60):
    from gpiozero import Button
    print(f"\n[buttons] press each of the 5 buttons (watching for {seconds}s, Ctrl-C to stop).")
    btns = {}
    for gpio, name in BUTTON_PINS.items():
        try:
            btns[gpio] = Button(gpio, pull_up=True, bounce_time=0.03)
        except Exception as e:  # noqa: BLE001
            print(f"   [FAIL] GPIO{gpio}: {e}")
    seen, last = set(), {g: False for g in btns}
    t_end = time.time() + seconds
    try:
        while time.time() < t_end and len(seen) < len(btns):
            for gpio, b in btns.items():
                now = b.is_pressed
                if now and not last[gpio]:
                    seen.add(gpio)
                    label = BUTTON_PINS[gpio]
                    print(f"   PRESSED  {label}   ({len(seen)}/{len(btns)} seen)")
                    if dev is not None:
                        try: dev.show(_test_card(label))
                        except Exception: pass
                last[gpio] = now
            time.sleep(0.02)
    except KeyboardInterrupt:
        print("\n[buttons] stopped.")
    missing = [BUTTON_PINS[g] for g in btns if g not in seen]
    print(f"\n[buttons] result: {len(seen)}/{len(btns)} registered.")
    print(f"          NOT seen: {', '.join(missing)}" if missing else "          all 5 buttons OK.")
    for b in btns.values():
        try: b.close()
        except Exception: pass


def main():
    ap = argparse.ArgumentParser(description="Sentinel TFT + buttons bring-up test")
    ap.add_argument("--buttons", action="store_true", help="buttons only")
    ap.add_argument("--display", action="store_true", help="display only (hold until Enter)")
    ap.add_argument("--watch", type=int, metavar="GPIO",
                    help="live-monitor one button GPIO (e.g. --watch 21 for pin 40)")
    ap.add_argument("--madctl", type=lambda s: int(s, 0), default=0xC0,
                    help="MADCTL byte (0xC0=RGB default; 0xC8=BGR; add/clear 0x08 to swap R/B)")
    ap.add_argument("--speed", type=int, default=4_000_000)
    ap.add_argument("--seconds", type=int, default=60)
    a = ap.parse_args()

    if a.watch is not None:
        from gpiozero import Button
        g = a.watch
        b = Button(g, pull_up=True, bounce_time=0.03)
        print(f"[watch] monitoring GPIO{g} for {a.seconds}s — press that button a few "
              f"times (Ctrl-C to stop).")
        print(f"        rest state now: {'PRESSED?!' if b.is_pressed else 'released (ok)'}")
        last, count = b.is_pressed, 0
        t_end = time.time() + a.seconds
        try:
            while time.time() < t_end:
                now = b.is_pressed
                if now != last:
                    if now:
                        count += 1
                        print(f"   PRESSED  (press #{count})")
                    else:
                        print("   released")
                    last = now
                time.sleep(0.02)
        except KeyboardInterrupt:
            pass
        print(f"[watch] GPIO{g}: {count} press(es) detected -> "
              f"{'WIRING/BUTTON OK' if count else 'NOTHING — check this button wiring'}")
        b.close()
        return

    dev = None
    try:
        if not a.buttons:
            if os.path.exists(f"/dev/spidev{SPI_BUS}.{SPI_DEV}"):
                print("[display] init ST7735R (full init, RGB, pins held) ...")
                dev = ST7735(madctl=a.madctl, speed_hz=a.speed)
                dev.init()
                dev.show(_test_card())
                print("[display] test card up: RED/GREEN/BLUE/WHITE bars, white border, "
                      "cyan SENTINEL text.")
            else:
                print(f"[SKIP display] /dev/spidev{SPI_BUS}.{SPI_DEV} missing — SPI off.")
                print("   Enable:  sudo raspi-config nonint do_spi 0   then reboot.")
        if not a.display:
            test_buttons(dev=dev, seconds=a.seconds)   # process stays alive -> image persists
        elif dev is not None:
            input("\n[display] showing test card — press Enter to finish...\n")
    finally:
        if dev is not None:
            dev.close()
    print("\n[done]")


if __name__ == "__main__":
    main()
