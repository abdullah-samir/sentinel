"""The two ears: with a real kernel and a pretended network card (cable.py), and what they do
with messages that are broken."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.tripwire import ears, limits
from core.tripwire.cases import NOTE, SEARCHES

from . import cable

ALONE = ["unshare", "-rn"]


def _can() -> bool:
    try:
        return os.access("/dev/net/tun", os.R_OK | os.W_OK) and subprocess.run(
            [*ALONE, "true"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.fixture(scope="module")
def heard(tmp_path_factory):
    if not _can():
        pytest.skip("this system makes no network of its own for a test")
    p = subprocess.run([*ALONE, sys.executable, "-m", "tests.tripwire.cable",
                        str(tmp_path_factory.mktemp("box"))], capture_output=True, text=True,
                       timeout=100, cwd=Path(__file__).parents[2])
    assert p.returncode == 0, p.stderr[-2000:]
    return json.loads(p.stdout)


def test_the_doors_stand_on_their_real_ports(heard):
    assert [k for k, s in heard["doors"].items() if s == "open"] == \
        ["camera", "telnet", "ftp", "files", "stream"]
    assert heard["why"] == {"ask": "", "knock": ""}


def test_what_a_home_does_all_day_is_not_noted(heard):
    assert heard["quiet"] == []


def test_a_search_is_heard_although_nobody_touched_the_box(heard):
    c = heard["search"]
    assert c["mac"] == "02:00:00:00:00:1E" and c["asked"]["n"] == 254 - 1     # not its own
    assert c["level"] == SEARCHES and not c["doors"]


def test_a_search_that_does_not_say_its_address_is_heard_too(heard):
    c = heard["nameless"]
    assert (c["mac"], c["ip"], c["level"]) == ("02:00:00:00:00:21", "", SEARCHES)
    assert c["asked"]["n"] == 254


def test_closed_ports_are_counted_and_a_real_service_is_not(heard):
    assert heard["ports"]["ports"]["n"] == 5 and heard["ports"]["level"] == SEARCHES


def test_who_only_knocks_is_noted_with_the_door(heard):
    c = heard["knock"]
    assert c["level"] == NOTE and [s["do"] for s in c["steps"]] == ["knock"]
    assert c["doors"]["telnet"]["n"] == 0


def test_a_flood_costs_little_and_makes_no_heap_of_cases(heard):
    f = heard["flood"]
    assert f["frames"] == 20_000 and f["cases"] <= 40 and f["open"] <= limits.CASES_HOUR + 1
    assert f["cpu"] < 6


def test_it_moves_along_with_the_address(heard):
    assert heard["gone"][1:] == [["off"], 0] and heard["gone"][0]
    assert heard["moved"] == ["192.0.2.77", 2]


@pytest.mark.parametrize("n", range(0, 60, 3))
def test_a_message_that_is_cut_off_is_no_message(n):
    assert ears.read_ask(cable.ask(5, "192.0.2.9")[:min(n, 41)]) is None
    assert ears.read_knock(bytes(12) + b"\x08\0\x4f" + bytes(n)) is None


def test_a_group_or_nobody_is_no_device():
    frame = bytearray(cable.ask(5, "192.0.2.9"))
    assert ears.read_ask(bytes(frame)) == ("02:00:00:00:00:05", "192.0.2.5", "192.0.2.9")
    for mac in (b"\xff" * 6, bytes(6), b"\x01\0\x5e\0\0\1"):
        frame[6:12] = mac
        assert ears.read_ask(bytes(frame)) is None
