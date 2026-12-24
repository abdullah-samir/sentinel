# Sentinel — Hardware Wiring Guide

Complete connection map for the **Raspberry Pi 4** and the **ESP32-S3** detector node, as they
are built today.

> **Architecture note:** the two **nRF24L01+PA+LNA** radios are driven by the
> **ESP32-S3**, not the Pi (see `esp32/src/nrf_scanner.cpp`, which uses the S3's two
> hardware SPI buses). So in the real build the **Pi only drives the display + buttons**,
> and its SPI0 is display-only — the "shared SPI0 bus timing" concern in `CLAUDE.md`'s
> proposed pin-map no longer applies. The nRF lines still shown in `CLAUDE.md` are the
> original plan and are superseded by this file.

All pins are **BCM GPIO** numbers; the Pi tables also give the **physical 40-pin header**
position (what you actually plug a jumper onto). ESP pins match the **GPIO numbers
silk-screened on the ESP32-S3-DevKitC-1**.

---

## RASPBERRY PI 4

### 1 · TFT ST7735 1.8" display (SPI0)

| Display pin (common labels) | Pi signal | BCM GPIO | Physical pin |
|---|---|---|---|
| VCC | **5 V** power | — | 2 (or 4) |
| GND | Ground | — | 6 (or 9/14/20/25) |
| SCK / SCL / CLK | SPI0 clock | GPIO11 | 23 |
| SDA / MOSI / DIN | SPI0 data in | GPIO10 | 19 |
| CS / CE | Chip select | GPIO8 (CE0) | 24 |
| DC / A0 / RS | Data/command | GPIO25 | 22 |
| RST / RES | Reset | GPIO24 | 18 |
| BL / LED / LITE | Backlight: **3.3 V** power | — | 1 (or 17) |

- **MISO (GPIO9, pin 21): leave unconnected** — the ST7735 is write-only and most 1.8"
  modules don't break it out.
- **VCC goes to 5 V.** This module takes 3.3 to 5 V and has its own regulator and level
  shifters. On 3.3 V the light came on, but the controller did not work reliably (bench
  test of 22 December 2026).
- **The backlight goes straight to 3.3 V and is always on.** GPIO18 was tried first and
  stayed dark: a GPIO pin cannot supply enough current for it. To dim it or switch it off
  by software, put a transistor between a free GPIO and the LED pin.
- **A lit but white screen** means that the controller got no valid data: check SCK, SDA,
  CS, DC and RST. The screen also turns white when the program that drives it ends, because
  the reset line is let go. That is normal.
- **Enable SPI** first: `sudo raspi-config` → Interface Options → SPI → enable (or add
  `dtparam=spi=on` to `/boot/firmware/config.txt`), then reboot. The display is on **CE0**.

### 2 · Five front-panel buttons

Each button: one leg → the GPIO, the other leg → any GND pin. The panel's software uses the Pi's
**internal pull-ups**, so an idle input reads HIGH and **pressed = LOW**. No resistors needed.

Which button is which does not matter for the wiring: the front panel asks for each one
at its first start (System page, "Set up buttons", to do it again). In the present case, with
the screen upright and the buttons to its left, they are UP 19, LEFT 13, DOWN 21, RIGHT 6 and
OK 5.

`python3 deploy/hwtest.py` tests the screen and every button without any of Sentinel's own
code: colour bars on the screen, and the name of each button that is pressed.

| Button | BCM GPIO | Physical pin | Nearest GND pin |
|---|---|---|---|
| 1 | GPIO5 | 29 | 30 |
| 2 | GPIO6 | 31 | 34 |
| 3 | GPIO13 | 33 | 34 |
| 4 | GPIO19 | 35 | 39 |
| 5 | GPIO21 | 40 | 39 |

### 3 · USB (no GPIO)

- 2× USB Wi-Fi adapters → USB-A ports.
- ESP32-S3 → **USB-C cable to a Pi USB port** — this carries **both power and serial data**
  for the ESP, appearing as `/dev/ttyACM0` (CH343 may expose two serial interfaces; the
  dashboard owns exactly one reader).

---

## ESP32-S3 (DevKitC-1) — 2× nRF24L01+PA+LNA

Pins are fixed in firmware (`esp32/src/nrf_scanner.cpp`). Each nRF module's 8-pin
(2×4) header is laid out: `GND · VCC · CE · CSN · SCK · MOSI · MISO · IRQ`.

### Radio 1 — SPI2 / FSPI

| nRF pin | ESP GPIO |
|---|---|
| CE | GPIO5 |
| CSN | GPIO6 |
| SCK | GPIO12 |
| MISO | GPIO13 |
| MOSI | GPIO11 |
| VCC | 3V3 |
| GND | GND |
| IRQ | — (not used) |

### Radio 2 — SPI3 / HSPI

| nRF pin | ESP GPIO |
|---|---|
| CE | GPIO7 |
| CSN | GPIO15 |
| SCK | GPIO16 |
| MISO | GPIO17 |
| MOSI | GPIO18 |
| VCC | 3V3 |
| GND | GND |
| IRQ | — (not used) |

- Onboard RGB LED is **GPIO48** (WS2812) — not wired externally. `STATUS_LED_PIN` and
  `SUPPLY_SENSE_PIN` are both `-1` (disabled) in `esp32/config.h`.
- The SPI bus runs at a conservative **4 MHz** (`RF_SPI_SPEED_HZ`) for clean edges over
  DuPont leads.

### Power for the PA+LNA modules

The **PA+LNA** variants draw current spikes the ESP's 3.3 V regulator can struggle with.
For **each** radio:

- Solder a **10 µF electrolytic + 100 nF ceramic across VCC↔GND** right at the module
  header, **or** feed the radios from a small **3.3 V adapter board** (5 V in → 3.3 V out),
  the same approach used for the Pi-side adapters in the original plan.
- Keep SPI jumper leads short.

---

## Notes

1. **Same BCM numbers, different chips.** Pi GPIO5/6/13 (buttons) and ESP GPIO5/6/13
   (radio 1) are unrelated — different boards, no conflict.
2. **What has been tried** (December 2026): the display and the five buttons work on the
   appliance as wired above, and the front panel runs on them. A WN722N Wi-Fi adapter captures in
   monitor mode with the driver that `deploy/wifi-monitor-setup.sh` installs. The ESP32-S3 has
   delivered its detections over USB. A scan never touches the display or the buttons: modules
   still get the mock backend of `core/hardware/`.
3. **Where the pins are written down:** display — `core/hardware/st7735.py`; buttons —
   `core/hardware/gpio_buttons.py`; ESP radios — `esp32/src/nrf_scanner.cpp`. The map in
   `CLAUDE.md` is the first plan: its nRF lines are out of date, and the backlight is not on
   GPIO18.
