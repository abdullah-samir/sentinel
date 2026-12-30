# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The live picture on 5 GHz on the panel: every state can be read to its end, nothing starts
without a press, and what is drawn is what the engine has sent."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core.radio import air_five_words as F
from display import radio_air_five as five
from display.gfx import CARD
from display.preview_radio_air import CHANNELS_5, MISSING, PULSE_5, STATES_5, model_5
from display.radio_air import AirPanel
from display.radio_parts import RadioSheet
from tests.display.fakes import MODEL
from tests.radio.test_air_panel import CLOCK, first_screen, walk

SHOWN = {name: model_5(MODEL, *state) for name, state in STATES_5.items()}


def sheet(part=five.FivePanel):
    return RadioSheet(part())


def rows_of(m, part=five.FivePanel):
    return [b.name for b in part().blocks(m.radio.part("air"), m, CLOCK)]


@pytest.mark.parametrize("name", STATES_5)
def test_every_state_can_be_read_to_the_end(name):
    text = " ".join(walk(sheet(), SHOWN[name]))
    assert "Wi-Fi frames only" in text
    assert not any(word in text for word in ("Bluetooth", "oven", "None"))


def test_without_a_stick_it_says_what_is_missing_and_offers_nothing():
    assert " ".join(first_screen(sheet(), SHOWN["no-stick"])).startswith(MISSING[:18])
    assert rows_of(SHOWN["no-stick"]) == ["missing", "only"]
    low = " ".join(walk(sheet(AirPanel), SHOWN["no-stick"]))
    assert "needs a USB stick" in low


def test_the_row_stands_below_the_picture_of_2_4_ghz():
    assert rows_of(SHOWN["running"], AirPanel)[-1] == "five"
    old = replace(SHOWN["running"].radio, parts={"air": {
        k: v for k, v in STATES_5["running"][0].items() if k != "five"}})
    assert "five" not in rows_of(replace(MODEL, radio=old), AirPanel)


def test_it_only_starts_when_somebody_wants_it():
    assert "five" in rows_of(SHOWN["not-started"]) and "five" not in rows_of(SHOWN["scan"])
    text = " ".join(walk(sheet(), SHOWN["not-started"]))
    assert "Show 5 GHz" in text and " ".join(F.AWAY.split()[:3]) in text
    readonly = replace(SHOWN["not-started"], readonly=True)
    assert "five" not in rows_of(readonly) and "record" not in rows_of(replace(
        SHOWN["running"], readonly=True))


def test_what_is_drawn_is_what_was_heard():
    it = five.seen(PULSE_5)
    frame = sheet().draw(SHOWN["running"], CLOCK, 0.0)
    column = frame.canvases[1]
    block = five.picture(it, [36])
    where = five.places(CHANNELS_5, 120)
    floor = 12 + five.HIGH
    img = column.img if hasattr(column, "img") else frame.img
    assert block.height == 12 + five.HIGH + five.FALL + 18 and img is not None
    assert where[8][0] - sum(where[7]) == five.HOLE                 # 64 and 100 are far apart
    assert it.more == (116, 120) and it.shares[36] == (.01, 0, .33, 0) and floor == 58


def test_the_columns_have_the_right_height():
    from display.gfx import Canvas
    from display.pages import Look
    it = five.seen(PULSE_5)
    block, c = five.picture(it, [36]), Canvas(128, 110)
    block.paint(c, (3, 0, 125, block.height), Look())
    img, where, floor = c.img, five.places(CHANNELS_5, 120), 12 + five.HIGH

    def at(channel, up):
        x, wide = where[CHANNELS_5.index(channel)]
        return img.getpixel((4 + x + wide // 2 - 1, floor - up))
    assert at(36, 2) == five.TONES[2] and at(36, 30) == five.TONES[2]          # 33 of 50 %
    assert at(36, 38) == CARD and at(48, 34) == five.TONES[0]
    assert at(52, 2) == CARD and at(104, 5) == five.TONES[3]


@pytest.mark.parametrize("bad", [{}, {"five": 5}, {"five": {"channels": [36, "x", 6, 1e9]}}, {
    "five": {"channels": [36], "columns": [None, [36], [36, "x", True], [36, [9, -1, None, "x"], 1]]},
    "five_rows": {"rows": [None, ["x"], [1, 2], [-5]]}}])
def test_damaged_values_break_nothing(bad):
    m = model_5(MODEL, STATES_5["running"][0], bad)
    walk(sheet(), m)
    for f in (None, 5, {}, {"own": 5, "left": "x", "active": True}, {"own": ["x"], "free": True}):
        walk(sheet(), model_5(MODEL, {**STATES_5["running"][0], "five": f}, bad))
        walk(sheet(AirPanel), model_5(MODEL, {**STATES_5["running"][0], "five": f}, bad))


def test_the_presses_ask_for_what_they_say(monkeypatch):
    asked = []
    part = five.FivePanel()
    monkeypatch.setattr(part, "ask", lambda app, verb, done=None, **a: asked.append((verb, a)))
    for name in ("not-started", "running", "recording"):
        m = SHOWN[name]
        for block in part.blocks(m.radio.part("air"), m, CLOCK):
            if block.on_ok:
                block.on_ok(None)
    assert asked == [("five", {}), ("record", {"band": "5", "minutes": 1, "name": ""}),
                     ("five_stop", {}), ("record_stop", {}), ("five_stop", {})]
    assert part.awake(SHOWN["running"].radio.part("air"))
    assert not part.awake(SHOWN["ended"].radio.part("air"))
