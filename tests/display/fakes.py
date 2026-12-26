# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Stand-ins for everything outside the front panel: the bus, the pins, the buttons, the
data and the time."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

from core.hardware.base import ButtonBackend, ButtonEvent, DisplayBackend
from core.hardware.st7735 import CASET, CHUNK, HEIGHT, RAMWR, RASET, WIDTH
from display.app import NEWS_S, App
from display.keys import KEYS, save_mapping
from display.model import UP, Hotspot, Model, Scan, System
from display.preview_scan import PRESETS
from display.scan_setup import open_setup

NOW = datetime(2026, 3, 14, 14, 7, 0, tzinfo=timezone.utc)
PINS = dict(zip(KEYS, (13, 5, 21, 6, 19)))          # any order: nobody knows the real one


class Line:
    """An output pin."""

    def __init__(self, on_change=lambda value: None):
        self.value, self.closed, self._on_change = False, False, on_change

    def on(self):
        self._set(True)

    def off(self):
        self._set(False)

    def _set(self, value):
        assert not self.closed, "the pin was used after it had been let go"
        self.value = value
        self._on_change(value)

    def close(self):
        self.closed = True


class Screen:
    """The bus end of an ST7735: rebuilds the picture from what is written to it."""

    def __init__(self):
        self.dc, self.rst = Line(), Line(self._reset)
        self.log, self.writes, self.fail, self.closed = [], [], 0, False
        self.blank()

    def blank(self):
        self.memory = bytearray(b"\xff" * (WIDTH * HEIGHT * 2))
        self.on, self.awake, self.settings = False, False, {}

    def _reset(self, level):
        if not level:
            self.blank()

    def writebytes(self, values):
        self._write(bytes(values))

    def writebytes2(self, data):
        self._write(bytes(data))

    def close(self):
        self.closed = True

    def _write(self, data):
        assert not self.closed and self.rst.value
        assert 0 < len(data) <= CHUNK, "spidev refuses this"
        if self.fail:
            self.fail -= 1
            raise OSError(5, "Input/output error")
        self.writes.append(len(data))
        if not self.dc.value:
            assert len(data) == 1
            self.log.append((data[0], bytearray()))
            self._command(data[0])
            return
        self.log[-1][1].extend(data)
        command, all_of_it = self.log[-1]
        if command == RAMWR:
            self._pixels(data)
        elif command in (CASET, RASET) and len(all_of_it) == 4:
            assert all_of_it[0] == all_of_it[2] == 0
            self.settings[command] = (all_of_it[1], all_of_it[3])
        else:
            self.settings[command] = tuple(all_of_it)

    def _command(self, command):
        if command == 0x01:
            self.blank()
        self.awake |= command == 0x11
        self.on |= command == 0x29
        if command == RAMWR:
            (x0, x1), (y0, y1) = self.settings[CASET], self.settings[RASET]
            assert 0 <= x0 <= x1 < WIDTH and 0 <= y0 <= y1 < HEIGHT
            self.cells = iter([2 * (y * WIDTH + x) for y in range(y0, y1 + 1)
                               for x in range(x0, x1 + 1)])

    def _pixels(self, data):
        assert len(data) % 2 == 0
        for i in range(0, len(data), 2):
            at = next(self.cells)                   # StopIteration: more than the box holds
            self.memory[at:at + 2] = data[i:i + 2]

    def windows(self):
        """The boxes written so far, as (left, top, right, bottom)."""
        out, now = [], {}
        for command, data in self.log:
            now[command] = data
            if command == RAMWR:
                x, y = now[CASET], now[RASET]
                out.append((x[1], y[1], x[3] + 1, y[3] + 1))
        return out


class FakePanel(DisplayBackend):
    def __init__(self):
        self.pictures, self.works, self.restarts, self.on_show = [], True, 0, lambda: None

    def available(self):
        return self.works

    def show_lines(self, lines):
        raise NotImplementedError

    def clear(self):
        raise NotImplementedError

    def set_backlight(self, on):
        raise NotImplementedError

    def show_image(self, img):
        self.on_show()
        if self.works:
            self.pictures.append(img)
        return self.works

    def restart(self):
        self.restarts += 1


class FakeButtons(ButtonBackend):
    def __init__(self):
        self.low = set()

    def available(self):
        return True

    def poll(self):
        return []

    def wait(self, timeout=None):
        return None

    def is_down(self, pin):
        return pin in self.low


class FakeFacts:
    """Facts that change only when a test says so."""

    def __init__(self, model):
        self.value, self.looked_at, self.refreshed, self.on_refresh = model, [], [], None

    def model(self):
        return self.value

    def look_at(self, page, asleep=False):
        self.looked_at.append((page, asleep))

    def refresh(self, *names):
        self.refreshed.append(names)
        if self.on_refresh:
            self.on_refresh()


SETUP = Hotspot(on=True, label="READY", level="ok", ssid="Lab-Setup", address="10.42.0.1",
                adapter="wlan0", password_set=True, grace=45)
MGMT = Hotspot(on=True, label=UP, level="ok", ssid="Lab-Panel", address="10.42.1.1",
               adapter="wlan1", password_set=True, clients=2)
SCAN = Scan("Quick scan", "192.0.2.0/24", NOW - timedelta(hours=2), 12, 3, "C",
            {"high": 1, "medium": 4}, "complete")
MODEL = Model("192.0.2.17", "wlan0", True, SETUP, MGMT, {}, SCAN, None,
              System((("wlan0", "192.0.2.17"),), 50.0, .4, 4, .4, .5, 60 * 10**9, 7200, 0,
                     "active"), ready=True, presets=PRESETS, target="192.0.2.0/24")


class Rig:
    """The panel with a clock the test moves. Time passes only in :meth:`wait`, which goes
    from one thing that is due to the next, as the real loop does."""

    def __init__(self, config, model=MODEL, *, mapped=True, buttons=True, **more):
        if mapped:
            assert save_mapping(config, PINS)
        self.t, self.jobs = 1000.0, []
        self.config, self.panel, self.facts = config, FakePanel(), FakeFacts(model)
        self.buttons = FakeButtons() if buttons else None
        self.app = App(config, self.panel, self.buttons, self.facts, clock=lambda: self.t,
                       now=lambda: NOW + timedelta(seconds=self.t - 1000.0),
                       spawn=self.jobs.append, **more)

    def begin(self):
        self.app.begin()
        self.app.news()                 # Facts has read everything for the first time
        self.app.step()
        self.t += .1
        return self

    def wait(self, seconds):
        end = self.t + seconds
        while True:
            due = self.t + self.app.step()
            if due >= end:
                break
            self.t = due
        self.t = end
        self.app.step()

    # --- buttons ------------------------------------------------------------
    def pin(self, pin, down, lost=False):
        """``lost``: the button moves, but no event says so."""
        (self.buttons.low.add if down else self.buttons.low.discard)(pin)
        if not lost:
            self.app.queue.put(ButtonEvent(pin, down, self.t))
        self.app.step()

    def down(self, key):
        self.pin(PINS[key], True)

    def up(self, key, lost=False):
        self.pin(PINS[key], False, lost)

    def tap(self, *keys):
        for key in keys:
            self.down(key)
            self.wait(.1)
            self.up(key)
            self.wait(.1)

    def twice(self, key):
        """A double press. The second one comes before the picture that the first one asked
        for is complete."""
        def slow():
            self.panel.on_show = lambda: None
            self.t += .05
            self.app.queue.put(ButtonEvent(PINS[key], False, self.t - .02))
            self.app.queue.put(ButtonEvent(PINS[key], True, self.t))
            self.t += .05
        self.panel.on_show = slow
        self.tap(key)

    # --- everything else ------------------------------------------------------
    def facts_are(self, **changes):
        """New data has arrived, and the picture that comes of it is there."""
        self.facts.value = replace(self.facts.value, **changes)
        self.app.news()
        if self.app.step() < NEWS_S + .01:  # not sooner than so long after the one before
            self.wait(NEWS_S + .01)

    def finish_job(self):
        """Run the worker's job to its end, as its thread would."""
        self.jobs.pop(0)()
        self.app.step()

    def finish_jobs(self):
        while self.jobs:
            self.finish_job()

    def set_up(self, workflow="quick_recon", **chosen):
        """Open the sheet of a kind of scan and work out its plan. The highlight is on the row
        that starts it."""
        self.go("scan")
        open_setup(self.app, workflow, **chosen)
        self.wait(.1)
        self.finish_jobs()
        return self

    @property
    def starting(self):
        """Has the panel started a scan that is not running yet?"""
        return self.app.job is not None and self.app.job.what == "scan"

    def go(self, page):
        """Open a page with the RIGHT key."""
        while self.app.page.name != page:
            self.tap("right")
        return self

    def beside(self, page, way=1):
        """The page that RIGHT (or LEFT, -1) leads to from there: pages come and go."""
        names = [p.name for p in self.app.pages]
        return names[(names.index(page) + way) % len(names)]

    @property
    def overlay(self):
        return type(self.app.overlay).__name__ if self.app.overlay else ""
