# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The small parts of the receipt: where an address lies, who sent a packet, and when a device
fell silent."""
from __future__ import annotations

import pytest

from core.receipt.places import EVERYBODY, INSIDE, OUTSIDE, Places, routers
from core.receipt.senders import GONE, SYSTEM, Senders, sender
from core.receipt.silence import Silence


# --- places ------------------------------------------------------------------------------------
@pytest.mark.parametrize("address, place", [
    ("192.0.2.7", INSIDE), ("192.0.2.0", EVERYBODY), ("192.0.2.255", EVERYBODY),
    ("255.255.255.255", EVERYBODY), ("224.0.0.251", EVERYBODY), ("ff02::fb", EVERYBODY),
    ("0.0.0.0", EVERYBODY), ("", EVERYBODY), ("not an address", EVERYBODY),
    ("198.51.100.1", OUTSIDE), ("192.0.3.7", OUTSIDE), ("fe80::1", OUTSIDE)])
def test_where_an_address_lies(address, place):
    places = Places(["192.0.2.0/24"], ["192.0.2.0/24"])
    assert places.of(address) == places.of(address) == place


def test_the_ends_of_a_piece_of_a_network_are_ordinary_devices():
    """A /26 cut out of the network the box is plugged into, as core/triggers.py sees it."""
    places = Places(["192.0.2.64/26"], ["192.0.2.0/24"])
    assert places.of("192.0.2.64") == places.of("192.0.2.127") == INSIDE
    assert places.of("192.0.2.128") == OUTSIDE and places.of("192.0.2.255") == EVERYBODY


def test_a_scope_of_single_addresses_and_a_name():
    places = Places(["lamp.example", "192.0.2.7/32"], ["192.0.2.0/24"])
    assert places.of("192.0.2.7") == INSIDE and places.of("192.0.2.8") == OUTSIDE


def test_without_a_scope_the_networks_the_box_is_on_count_as_allowed():
    places = Places([], ["192.0.2.0/24"])
    assert places.of("192.0.2.7") == INSIDE and places.of("198.51.100.1") == OUTSIDE


def test_the_routers_come_from_the_kernels_own_table(tmp_path):
    (tmp_path / "route").write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "wlan0\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\n"
        "wlan0\t000200C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\n")
    assert routers(tmp_path) == {"192.0.2.1"}
    (tmp_path / "route").write_text("head\nx y zz q\n")
    assert routers(tmp_path) == set()
    assert routers(tmp_path / "none") == set()


# --- senders -----------------------------------------------------------------------------------
@pytest.mark.parametrize("path, key", [
    ("/system.slice/cloudflared.service", "tunnel"),
    ("/system.slice/tailscaled.service", "remote"),
    ("/system.slice/sentinel-dashboard.service", "dashboard"),
    ("/system.slice/sentinel-dashboard.service/sentinel-scan-812", "dashboard"),
    ("/system.slice/sentinel-tripwire.service", "tripwire"),
    ("/system.slice/systemd-timesyncd.service", "time"),
    ("/user.slice/user-1000.slice/session-3.scope", "person"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/x.service", "person"),
    ("/system.slice/docker-0123456789abcdef.scope", "container"),
    ("/system.slice/system-getty.slice/getty@tty1.service", "unit:getty"),
    ("/system.slice/mosquitto.service", "unit:mosquitto"),
    ("/init.scope", "unit:init"), ("/", "system"), ("", "system")])
def test_who_else_was_sending(path, key):
    assert sender(path)[0] == key and sender(path)[1]


def test_an_unknown_service_has_its_own_name_but_no_control_characters():
    assert sender("/system.slice/a\x1b[31mb.service") == ("unit:a[31mb", "a[31mb")


def test_a_group_is_found_by_its_number(tmp_path):
    service = tmp_path / "system.slice" / "tailscaled.service"
    service.mkdir(parents=True)
    names = Senders(tmp_path)
    assert names(service.stat().st_ino)[0] == "remote"
    assert names(0) == SYSTEM == names(tmp_path.stat().st_ino)
    later = tmp_path / "system.slice" / "cloudflared.service"
    later.mkdir()
    names._looked = -1e9                                    # a second later
    assert names(later.stat().st_ino)[0] == "tunnel"
    assert names(4) == GONE                                 # it had ended before anybody looked


# --- silence -----------------------------------------------------------------------------------
def fed(rows):
    silence = Silence()
    for row in rows:
        silence.add(*row)
    return silence.worst()


ANSWERS = [(s, 5, 5) for s in range(100, 161)]


def test_a_device_that_stops_answering_and_comes_back():
    found = fed([*ANSWERS, *((s, 6, 0) for s in range(161, 200)), (200, 6, 2),
                 *((s, 1, 1) for s in range(201, 260))])
    points = found.pop("points")
    assert found == {"from": 160, "seconds": 40, "back": True, "asked": 39 * 6, "before": 61 * 5}
    assert points[0] == [-60, 5, 5] and [0, 5, 5] in points and [1, 6, 0] in points
    assert [40, 6, 2] in points and points[-1] == [55, 1, 1]            # and 15 seconds more


def test_a_device_that_does_not_come_back():
    found = fed([*ANSWERS, *((s, 10, 0) for s in range(161, 700))])
    assert (found["back"], found["seconds"], found["asked"]) == (False, 539, 5390)
    assert len(found["points"]) == 180 and found["points"][-1][0] == 119


@pytest.mark.parametrize("rows, why", [
    ([(s, 5, 0) for s in range(100, 200)], "it never answered"),
    (ANSWERS, "it always answered"),
    ([*ANSWERS, (161, 500, 0)], "one second is no silence"),
    ([*ANSWERS, *((s, 1, 0) for s in range(161, 180))], "19 questions"),
    ([*ANSWERS, (161, 100, 0), (181, 0, 0), (300, 0, 0)], "nobody asked any more"),
    ([*((s, 500, 0) for s in range(100, 130)), (130, 500, 1),
      *((s, 500, 0) for s in range(131, 170))], "one answer in thousands: a firewall")])
def test_what_is_no_silence(rows, why):
    assert fed(rows) is None, why


def test_the_longest_silence_counts():
    rows = [*ANSWERS, *((s, 2, 0) for s in range(161, 190)), *((s, 5, 5) for s in range(190, 230)),
            *((s, 2, 0) for s in range(230, 330)), *((s, 5, 5) for s in range(330, 400)),
            *((s, 2, 0) for s in range(400, 440))]
    found = fed(rows)
    assert (found["from"], found["seconds"], found["back"]) == (229, 101, True)
