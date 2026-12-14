# Sentinel — Hardware Wiring Guide

Complete connection map for the **Raspberry Pi 4** and the **ESP32-S3** detector node.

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
| VCC / 3V3 | 3.3 V power | — | 1 (or 17) |
| GND | Ground | — | 6 (or 9/14/20/25) |
| SCK / SCL / CLK | SPI0 clock | GPIO11 | 23 |
| SDA / MOSI / DIN | SPI0 data in | GPIO10 | 19 |
| CS / CE | Chip select | GPIO8 (CE0) | 24 |
| DC / A0 / RS | Data/command | GPIO25 | 22 |
| RST / RES | Reset | GPIO24 | 18 |
| BL / LED / LITE | Backlight | GPIO18 | 12 |

- **MISO (GPIO9, pin 21): leave unconnected** — the ST7735 is write-only and most 1.8"
  modules don't break it out.
- **Power from 3.3 V, not 5 V** (the panel logic is 3.3 V; no level shifting needed).
- **Backlight:** GPIO18 is hardware-PWM capable (software brightness), or tie LED straight
  to 3.3 V for always-on.
- **Enable SPI** first: `sudo raspi-config` → Interface Options → SPI → enable (or add
  `dtparam=spi=on` to `/boot/firmware/config.txt`), then reboot. The display is on **CE0**.

### 2 · Five front-panel buttons

Each button: one leg → the GPIO, the other leg → any GND pin. Firmware uses the Pi's
**internal pull-ups**, so an idle input reads HIGH and **pressed = LOW**. No resistors needed.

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

### ⚠️ Power for the PA+LNA modules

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
2. **Current project state:** per `CLAUDE.md`, the display, buttons, Wi-Fi adapters, and
   nRF radios have **not physically arrived yet**; all hardware sits behind the
   mock/null backend in `core/hardware/`. This file is the wiring plan for when they land,
   and matches the pins the firmware/display backend expect.
3. **Pin-map sources of truth:** Pi display/buttons — `CLAUDE.md` proposed map; ESP radios
   — `esp32/src/nrf_scanner.cpp` (authoritative over `CLAUDE.md`'s superseded nRF-on-Pi lines).
