# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The board's line with the waves as the chip measured them, and what is made of it for those who
want only the shape. All of it comes from the air: an odd row costs nothing but itself."""
import base64
import math
import random

import pytest

from core import esp_link
from core.radio import protocol
from core.radio.protocol import Raw, Shapes, parse, shape_of

IQ = bytes(range(104))
TEXT = base64.b64encode(IQ).decode()


def line(*rows, up=65092):
    return {"t": "guard_raw", "up": up, "w": list(rows)}


def of(*pairs):
    """104 bytes out of pairs of signed numbers; what is missing is (3, 4)."""
    pairs = [*pairs, *[(3, 4)] * (52 - len(pairs))]
    return bytes(n & 255 for pair in pairs for n in pair)


def test_nothing_that_the_chip_measured_gets_lost():
    said = parse(line([123, 3, "d", -78, 41, -7, 9, TEXT], [0, 0, "t", -40, 0, 0, 23, TEXT]))
    assert said.raw == Raw(((123, 3, "d", -78, 41, -7, 9, IQ), (0, 0, "t", -40, 0, 0, 23, IQ)),
                           65092)


def test_a_row_without_the_rate_is_read_as_well():
    assert parse(line([123, 3, "d", -78, 41, -7, TEXT])).raw.rows == (
        (123, 3, "d", -78, 41, -7, None, IQ),)


def test_a_receipt_without_a_name_stands_only_in_raw():
    said = parse(line([5, -1, "n", -70, 41, -7, 9, TEXT], [9, 3, "d", -78, 41, -7, 9, TEXT],
                      [7, -24, "n", None, None, None, None, TEXT]))
    assert [row[1:4] for row in said.raw.rows] == [(-1, "n", -70), (3, "d", -78), (-24, "n", None)]
    assert said.rows == ((0, 3, "d", -78, shape_of(IQ)),)


@pytest.mark.parametrize("row", [[1, -1, "t"], [1, 3, "n"], [1, 0, "n"], [1, -300, "n"],
                                 [1, None, "n"], [1, "-1", "n"], [1, True, "n"]])
def test_nor_is_there_one_without_its_access_point(row):
    assert parse(line([*row, -70, 41, -7, 9, TEXT])).raw.rows == ()


def test_whoever_reads_shapes_reads_them_as_before():
    said = parse(line([123, 3, "d", -78, 41, -7, 9, TEXT],
                      [9, 0, "r", None, None, None, None, TEXT]))
    assert isinstance(said, Shapes) and said.uptime_ms == 65092
    assert said.rows == ((12, 3, "d", -78, shape_of(IQ)), (0, 0, "r", None, shape_of(IQ)))
    old = parse({"t": "guard_shape", "up": 1, "w": [[12, 3, "d", -78, base64.b64encode(
        bytes(52)).decode()]]})
    assert old == Shapes(((12, 3, "d", -78, bytes(52)),), 1) and old.raw is None


def test_a_shape_is_the_strength_of_each_carrier_with_80_as_the_mean():
    assert shape_of(of()) == bytes([80] * 52)
    # One carrier of 50 among those of 5: the mean is (50 + 51 * 5) / 52.
    got = shape_of(of((-30, 40)))
    assert got[0] == 255 and set(got[1:]) == {round(5 * 80 * 52 / 305)}
    assert shape_of(of((-6, 8)))[0] == round(10 * 80 * 52 / 265)
    assert shape_of(bytes(104)) == bytes(52)                       # nothing measured: no division
    assert shape_of(bytes([128] * 104)) == bytes([80] * 52)        # the largest that can be


def test_a_shape_does_not_know_how_strong_the_waves_were():
    rng = random.Random(5)
    weak = [(rng.randint(-40, 40), rng.randint(-40, 40)) for _ in range(52)]
    one, three = shape_of(of(*weak)), shape_of(of(*[(3 * x, 3 * y) for x, y in weak]))
    assert max(abs(a - b) for a, b in zip(one, three)) <= 1
    mean = sum(math.hypot(x, y) for x, y in weak) / 52
    assert all(abs(got - min(255, 80 * math.hypot(x, y) / mean)) <= 1
               for got, (x, y) in zip(one, weak))


@pytest.mark.parametrize("bad", [
    [1, 1, "t", -55, 1, 1, TEXT[:-4]], [1, 1, "t", -55, 1, 1, TEXT + "AAAA"],
    [1, 1, "t", -55, 1, 1, "<" * 140], [1, 1, "t", -55, 1, 1, None], [1, 1, "t", -55, 1, 1, 7],
    [-1, 1, "t", -55, 1, 1, TEXT], [600_001, 1, "t", -55, 1, 1, TEXT],
    [1, 256, "t", -55, 1, 1, TEXT], [1, "1", "t", -55, 1, 1, TEXT],
    [float("nan"), 1, "t", -55, 1, 1, TEXT], [True, 1, "t", -55, 1, 1, TEXT],
    [1, 1, "t", -55, TEXT], [1, 1, "t", -55, 1, 1, TEXT, 0], {"w": 1}, None, "x", [],
    [1, 1, "t", -55, 1, 1, 9, 9, TEXT],
])
def test_an_odd_row_costs_only_itself(bad):
    said = parse(line(bad, [1, 1, "t", -55, 1, 1, TEXT]))
    assert len(said.rows) == len(said.raw.rows) == 1


@pytest.mark.parametrize("rows", [None, 7, "x", {}, [[]], [None]])
def test_a_line_without_a_good_row_is_an_empty_one(rows):
    said = parse({"t": "guard_raw", "w": rows})
    assert said == Shapes((), 0, Raw((), 0))
    assert parse({"t": "guard_raw"}) == said


def test_odd_values_inside_a_good_row_are_left_out():
    said = parse(line([1, 1, 7, 0, 256, 128, 24, TEXT], [1, 1, "x", "5", "7", 1.5e300, "9", TEXT],
                      [1, 1, "t", -20, -1, float("inf"), -1, TEXT]))
    assert [row[2:7] for row in said.raw.rows] == [
        ("", None, None, None, None), ("", None, None, None, None), ("t", -20, None, None, None)]


def test_a_flood_of_rows_is_cut():
    said = parse(line(*[[1, 1, "t", -55, 1, 1, TEXT]] * 5000))
    assert len(said.raw.rows) == protocol.LINES_MAX


def test_a_limit_for_the_receipts_without_a_name():
    assert protocol.command("waves", "on", "-40") == "guard waves on -40"
    assert protocol.is_command("guard waves on -40") and protocol.is_command("guard waves on")
    for wrong in ("0", "-0", "40", "-128", "-4 0", "x", "-040"):
        assert not protocol.is_command(f"guard waves on {wrong}")
    assert not protocol.is_command("guard waves off -40")


def test_more_samples_can_be_asked_for_and_nothing_beside_it():
    for numbers in ("0", "12", "12,3", "87,0,24"):
        assert protocol.command("beam", numbers) == f"guard beam {numbers}"
        assert protocol.is_command(f"guard beam {numbers}")
    for wrong in ("", "1,2,3,4", "1,1", "256", "-1", "01", "1,", ",", "1, 2", "x", "٣", "1\n",
                  "1;reboot", "on"):
        assert not protocol.is_command(f"guard beam {wrong}")
        with pytest.raises(ValueError):
            protocol.command("beam", wrong)
    with pytest.raises(ValueError):
        protocol.command("beam", "1", "02:00:00:00:00:01")


def test_the_lines_are_never_recorded():
    assert "guard_raw" in esp_link.PASSING
