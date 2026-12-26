# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The board's three lines about the waves of everybody on its channel: who has which number, how
much each one's waves changed, and the waves themselves. All of it comes from the air, so every odd
or hostile row must cost nothing but itself."""
import base64

import pytest

from core import esp_link
from core.radio import protocol
from core.radio.protocol import Sender, Shapes, Wave, Waves, Who, parse

LAMP, POINT = "02:00:00:00:00:01", "02:00:00:00:00:0A"
SHAPE = bytes(range(52))
TEXT = base64.b64encode(SHAPE).decode()


def test_who_has_which_number():
    said = parse({"t": "guard_who", "l": [[0, POINT, 0, 1], [3, LAMP.lower(), 0, 1],
                                          [7, "", 5, 0]]})
    assert said == Who((Sender(0, POINT, 0, True), Sender(3, LAMP, 0, True),
                        Sender(7, "", 5, False)))
    assert [r.ap for r in said.rows] == [True, False, False]


def test_how_much_the_waves_of_everybody_changed():
    said = parse({"t": "guard_lines", "up": 65092, "l": [[0, 9, 6, -55], [3, 41, 2, -78],
                                                         [4, 0, 0, None]]})
    assert said == Waves((Wave(0, 9, 6, -55), Wave(3, 41, 2, -78), Wave(4, 0, 0, None)), 65092)


def test_the_waves_themselves():
    said = parse({"t": "guard_shape", "up": 65092, "w": [[12, 3, "d", -78, TEXT]]})
    assert said == Shapes(((12, 3, "d", -78, SHAPE),), 65092)


@pytest.mark.parametrize("kind, field, good, bad", [
    ("guard_who", "l", [1, LAMP, 0, 1], [
        [1, LAMP, 0], [-1, LAMP, 0, 1], [256, LAMP, 0, 1], ["1", LAMP, 0, 1], {"n": 1}, None,
        [True, LAMP, 0, 1]]),
    ("guard_lines", "l", [1, 9, 6, -55], [
        [1, 9, 6], [1, 1001, 6, -55], [1, -1, 6, -55], [1, float("nan"), 6, -55],
        [1, "9", 6, -55], "9", [None, 9, 6, -55]]),
    ("guard_shape", "w", [1, 1, "t", -55, TEXT], [
        [1, 1, "t", -55, TEXT[:-4]], [1, 1, "t", -55, "<" * 72], [1, 1, "t", -55, None],
        [-1, 1, "t", -55, TEXT], [1, 1, "t", -55], [1, 1, "t", -55, TEXT + "AAAA"]]),
])
def test_an_odd_row_costs_only_itself(kind, field, good, bad):
    assert len(parse({"t": kind, field: [*bad, good]}).rows) == 1
    for whole in (None, 7, "x", {}, bad):
        assert parse({"t": kind, field: whole}).rows == ()
    assert parse({"t": kind}).rows == ()


def test_odd_values_inside_a_good_row_are_left_out():
    who = parse({"t": "guard_who", "l": [[1, "FF:FF:FF:FF:FF:FF", "x", "yes"]]}).rows[0]
    assert who == Sender(1, "", None, False) and not who.ap
    line = parse({"t": "guard_lines", "l": [[1, 9, -3, 40]]}).rows[0]
    assert (line.samples, line.rssi) == (0, None)
    assert parse({"t": "guard_shape", "w": [[1, 1, 7, 0, TEXT]]}).rows == ((1, 1, "", None, SHAPE),)


def test_a_flood_of_rows_is_cut():
    rows = [[1, 9, 6, -55]] * 5000
    assert len(parse({"t": "guard_lines", "l": rows}).rows) == protocol.LINES_MAX


@pytest.mark.parametrize("value, told", [(True, True), (False, False), (None, None), (1, None)])
def test_the_addition_says_whether_it_can_do_it(value, told):
    said = {"t": "guard_status", "v": 1, **({} if value is None else {"waves": value})}
    assert parse(said).waves is told


def test_the_command_and_nothing_beside_it():
    assert protocol.command("waves", "on") == "guard waves on"
    assert protocol.command("waves", "off") == "guard waves off"
    assert all(protocol.is_command(f"guard waves {x}") for x in ("on", "off"))
    for wrong in (("waves", ""), ("waves", "all"), ("waves", "on", LAMP)):
        with pytest.raises(ValueError):
            protocol.command(*wrong)


def test_the_lines_are_never_recorded():
    assert {"guard_who", "guard_lines", "guard_shape"} <= esp_link.PASSING
