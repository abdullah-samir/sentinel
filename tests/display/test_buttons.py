# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The button driver with stand-in pins, and what the panel makes of the events."""
from __future__ import annotations

import json
import logging

import pytest

from core.hardware.base import ButtonEvent, HardwareBusy, HardwareMissing
from core.hardware.gpio_buttons import BOUNCE_S, PINS, GpioButtons
from display.keys import KEYS, Keys, load_mapping, mapping_path, save_mapping, valid
from tests.display.fakes import PINS as MAPPING


class Input:
    """gpiozero's DigitalInputDevice, as far as the driver uses it."""

    def __init__(self, pin):
        self.pin, self.is_active, self.closed = pin, False, False
        self.when_activated = self.when_deactivated = None

    def move(self, down):
        self.is_active = down
        (self.when_activated if down else self.when_deactivated)()

    def close(self):
        self.closed = True


@pytest.fixture
def made():
    return {}


@pytest.fixture
def driver(made):
    def device(pin):
        made[pin] = Input(pin)
        return made[pin]
    return GpioButtons(device=device, clock=lambda: 7.5).open()


# --- the driver --------------------------------------------------------------------
def test_every_change_of_every_pin_reaches_the_sink(driver, made):
    got = []
    driver.sink = got.append
    for pin in PINS:
        made[pin].move(True)
        assert driver.is_down(pin)
        made[pin].move(False)
        assert not driver.is_down(pin)
    assert got == [ButtonEvent(pin, down, 7.5) for pin in PINS for down in (True, False)]


def test_an_error_in_the_sink_does_not_reach_the_gpio_thread(driver, made, caplog):
    def broken(event):
        raise RuntimeError("no")
    driver.sink = broken
    made[5].move(True)
    assert "RuntimeError" in caplog.text


def test_poll_and_wait_name_the_presses(driver, made):
    made[6].move(True)
    made[6].move(False)
    made[21].move(True)
    assert driver.poll() == ["GPIO6", "GPIO21"] and driver.poll() == []
    made[5].move(True)
    assert driver.wait(0) == "GPIO5" and driver.wait(0) is None


def test_the_pins_are_opened_as_the_wiring_needs(monkeypatch):
    """To ground with the Pi's own pull-up, and 30 ms for the contacts to settle."""
    import types
    from core.hardware import gpio_buttons
    calls = []
    library = types.SimpleNamespace(DigitalInputDevice=lambda pin, **how: calls.append(
        (pin, how)) or Input(pin))
    monkeypatch.setattr(gpio_buttons, "import_library", lambda name: library)
    monkeypatch.setattr(gpio_buttons, "gpio_factory", lambda: "the factory")
    GpioButtons().open()
    assert calls == [(pin, {"pull_up": True, "bounce_time": .03, "pin_factory": "the factory"})
                     for pin in (5, 6, 13, 19, 21)]
    assert BOUNCE_S == .03


@pytest.mark.parametrize("error, kind", [(RuntimeError("GPIO busy"), HardwareBusy),
                                         (OSError("no such chip"), HardwareMissing)])
def test_a_pin_that_cannot_be_used_lets_the_others_go(made, error, kind):
    def device(pin):
        if pin == 13:
            raise error
        made[pin] = Input(pin)
        return made[pin]
    with pytest.raises(HardwareMissing) as caught:
        GpioButtons(device=device).open()
    assert type(caught.value) is kind
    assert made and all(line.closed for line in made.values())


# --- which button is which --------------------------------------------------------
def test_the_mapping_survives_a_restart(config):
    assert load_mapping(config) is None
    assert save_mapping(config, MAPPING) is True
    assert load_mapping(config) == MAPPING
    stored = json.loads(mapping_path(config).read_text())
    assert stored == {"version": 1, "keys": MAPPING}
    assert mapping_path(config) == config.root / "data" / "state" / "front_panel.json"
    assert [p.name for p in mapping_path(config).parent.iterdir()] == ["front_panel.json"]


@pytest.mark.parametrize("content", [
    "", "{", "[]", "null", '{"keys": null}', '{"version": 1}',
    json.dumps({"keys": {**MAPPING, "ok": MAPPING["left"]}}),           # one pin twice
    json.dumps({"keys": {**MAPPING, "ok": 25}}),                        # the screen's pin
    json.dumps({"keys": {**MAPPING, "ok": "19"}}),
    json.dumps({"keys": {**MAPPING, "ok": True}}),
    json.dumps({"keys": {k: v for k, v in MAPPING.items() if k != "ok"}}),
    json.dumps({"keys": {**MAPPING, "menu": 5}}), "\udcff"])
def test_a_file_that_makes_no_sense_means_set_up_again(config, content, caplog):
    mapping_path(config).write_text(content, encoding="utf-8", errors="surrogateescape")
    assert load_mapping(config) is None
    assert "set up again" in caplog.text


def test_a_mapping_is_stored_whole_or_not_at_all(config, monkeypatch):
    save_mapping(config, MAPPING)
    other = dict(zip(KEYS, PINS))
    with pytest.raises(ValueError):
        save_mapping(config, {**other, "ok": other["up"]})
    from display import keys

    def full(*args):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(keys.os, "replace", full)
    assert save_mapping(config, other) is False
    assert load_mapping(config) == MAPPING and not valid({})


# --- presses, and buttons that are stuck --------------------------------------------
def test_a_button_that_is_down_at_the_start_is_ignored_until_it_has_been_released(caplog):
    keys, low = Keys(), {13}
    keys.begin(low.__contains__)
    assert keys.stuck == (13,) and "GPIO13" in caplog.text
    assert keys.event(ButtonEvent(13, True, 1.0)) == ""
    assert keys.event(ButtonEvent(5, True, 1.0)) == "press"     # the others work
    low.clear()
    assert keys.event(ButtonEvent(13, False, 2.0)) == ""
    assert keys.event(ButtonEvent(13, True, 3.5)) == "press"
    assert keys.stuck == ()


def test_ten_seconds_down_is_stuck(caplog):
    caplog.set_level(logging.INFO)
    keys, low = Keys(), {5}
    assert keys.event(ButtonEvent(5, True, 100.0)) == "press"
    assert keys.next_check() == 110.0
    assert keys.tick(109.9, low.__contains__) is False and keys.stuck == ()
    assert keys.tick(110.0, low.__contains__) is True and keys.stuck == (5,)
    assert keys.next_check() is None                            # and nothing to poll for
    low.clear()
    keys.event(ButtonEvent(5, False, 200.0))
    assert keys.next_check() == 201.0
    keys.tick(201.0, low.__contains__)
    assert keys.stuck == () and "free again" in caplog.text


def test_a_bad_contact_is_not_a_new_press():
    """A shorted button that lets go for a moment stays stuck."""
    keys, low = Keys(), {5}
    keys.begin(low.__contains__)
    for i in range(20):
        t = 10.0 + i
        assert keys.event(ButtonEvent(5, False, t)) == ""
        assert keys.event(ButtonEvent(5, True, t + .2)) == ""
        keys.tick(t + .5, low.__contains__)
    assert keys.stuck == (5,)


def test_a_release_nobody_told_about_is_found():
    keys = Keys()
    keys.event(ButtonEvent(5, True, 0.0))
    assert keys.tick(10.0, lambda pin: False) is True
    assert keys.stuck == () and not keys.down
    assert keys.event(ButtonEvent(5, False, 11.0)) == ""
