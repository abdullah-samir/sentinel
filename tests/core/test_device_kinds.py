"""core/device_kinds.py — one way to sort devices, for every page."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from core import device_kinds
from core.device_kinds import (GROUPS, KINDS, describe, group_of, judge, kind_of, maker,
                               system_name)


@pytest.mark.parametrize("text,kind", [
    ("Router / gateway", "router"), ("Router / IoT gateway", "router"),
    ("Router / access point", "router"), ("Wireless access point", "access_point"),
    ("Home-automation hub (Home Assistant)", "hub"), ("IoT device (ESPHome)", "smart_device"),
    ("NAS / file server", "server"), ("Web server / appliance", "server"),
    ("Windows computer", "computer"), ("Windows host", "computer"),
    ("Computer / general-purpose host", "computer"), ("Computer (shares a printer)", "computer"),
    ("Single-board computer (Raspberry Pi)", "computer"), ("IP camera", "camera"),
    ("Printer", "printer"), ("Phone", "phone"), ("Apple mobile device", "phone"),
    ("Media device (AirPlay)", "media"), ("Speaker (Sonos)", "media"),
    ("Host", "unknown"), ("Networked host", "unknown"), ("", "unknown"), (None, "unknown"),
])
def test_every_wording_the_scans_use_has_its_place(text, kind):
    assert kind_of(text) == kind


def test_a_conclusion_beats_a_port_and_a_port_beats_the_maker():
    assert kind_of("Windows computer", "Espressif Inc.", [6053]) == "computer"
    assert kind_of("Host", "TP-Link", [6053, 80]) == "smart_device"
    assert kind_of("Networked host", "Espressif Inc.", [80]) == "smart_device"
    assert kind_of("Host", "", ["62078"]) == "phone"
    assert kind_of("Host", "Intel Corporate", [56800]) == "smart_device"      # an appliance


def test_a_general_impression_gives_way_to_something_specific():
    vague = "Computer / general-purpose host"
    assert kind_of(vague, "Espressif Inc.") == "smart_device"
    assert kind_of(vague, "", [6053, 8266]) == "smart_device"
    assert kind_of("NAS / file server", "Raspberry Pi Trading", [22, 111, 8123]) == "hub"
    assert kind_of(vague, "Intel Corporate", [22]) == "computer"        # nothing better
    # nmap files the software of tiny devices under "general purpose" too
    assert judge(vague, os_guess="lwIP 1.4.0 or earlier.") == (
        "smart_device", "It answers like lwIP 1.4.0 or earlier, which small devices run.")
    assert judge("Host", os_guess="Philips Hue Bridge (lwIP 1.4.1)")[1] == (
        "It answers like lwIP 1.4.1, which small devices run.")
    assert kind_of(vague, os_guess="Linux 5.4") == "computer"
    assert kind_of("Host", "TP-Link", os_guess="lwIP 2.0") == "router"           # the maker first


@pytest.mark.parametrize("guess, vendor, name", [
    ("Philips Hue Bridge (lwIP 1.4.1)", "Qingdao HaierTechnology Co.,Ltd", "lwIP 1.4.1"),
    ("Philips Hue Bridge (lwIP 1.4.1)", "", "lwIP 1.4.1"),
    ("Philips Hue Bridge (lwIP 1.4.1)", "Philips Lighting BV", "Philips Hue Bridge (lwIP 1.4.1)"),
    ("TP Link HS200 smart switch (lwIP 2.0 or later)", "TP-Link Corporation Limited",
     "TP Link HS200 smart switch (lwIP 2.0 or later)"),
    ("Eve Cam (lwIP 2.1.0 - 2.2.0)", "E Co., Ltd.", "lwIP 2.1.0 - 2.2.0"),
    ("lwIP 1.4.0 or earlier", "", "lwIP 1.4.0 or earlier"),
    ("Android 10 - 12 (Linux 4.14 - 4.19)", "", "Android 10 - 12 (Linux 4.14 - 4.19)"),
    ("ESPHome 2026.6.5 (ESP8266)", "", "ESPHome 2026.6.5 (ESP8266)"), (None, None, "")])
def test_a_borrowed_product_name_is_left_out(guess, vendor, name):
    assert system_name(guess, vendor) == name


def test_the_appliance_and_the_gateway_are_what_they_are():
    assert kind_of("Computer", is_self=True, is_gateway=True) == "appliance"
    assert kind_of("Host", is_gateway=True) == "router"
    assert kind_of("Wireless access point", is_gateway=True) == "access_point"


def test_a_made_up_hardware_address_is_a_phones():
    assert kind_of("Host", mac="da:11:22:33:44:55") == "phone"
    assert kind_of("Host", "", [80], mac="da:11:22:33:44:55") == "unknown"     # it serves something


@pytest.mark.parametrize("vendor, short, kind", [
    ("Qingdao HaierTechnology Co.,Ltd", "Haier", "smart_device"),
    ("GD Midea Air-Conditioning Equipment Co.,Ltd.", "Midea", "smart_device"),
    ("zte corporation", "ZTE", "unknown"),                       # routers and phones alike
    ("Huawei Technologies Co.,Ltd", "Huawei", "router"),
    ("Huawei Device Co., Ltd.", "Huawei", "phone"), ("Honor Device Co., Ltd.", "Honor", "phone"),
    ("Motorola Mobility LLC, a Lenovo Company", "Motorola", "phone"),
    ("Synology Incorporated", "Synology", "server"), ("Hewlett Packard", "HP", "unknown"),
    ("Miele & Cie. KG", "Miele", "smart_device"), ("Ericsson AB", "Ericsson", "unknown"),
    ("TCL King Electrical Appliances(Huizhou)Co.,Ltd", "TCL", "media"),
    ("BroadLink (Hangzhou) Technology Co., Ltd.", "BroadLink", "smart_device"),
    ("Raspberry Pi (Trading) Ltd", "Raspberry Pi", "computer"),
    ("Intel Corporate", "Intel", "computer"), ("Vantiva - Connected Home", "Vantiva", "router"),
    ("China Mobile Group Device Co.,Ltd.", "China Mobile", "unknown"),
    ("Cloud Network Technology Singapore Pte. Ltd.", "Cloud Network", "unknown"),
    ("SonoSite, Inc.", "SonoSite", "unknown"), ("Carlo Gavazzi, Inc.", "Carlo Gavazzi", "unknown"),
    ("Nokia Solutions and Networks GmbH & Co. KG", "Nokia", "unknown"),
    ("Technology", "Technology", "unknown"), ("Ltd.", "Ltd", "unknown"), ("", "", "unknown")])
def test_a_maker_has_a_short_name_and_often_one_kind_of_product(vendor, short, kind):
    assert maker(vendor) == short and kind_of("Host", vendor) == kind


def test_garbage_is_unknown_not_an_error():
    assert kind_of(5, object(), ["x", None, 70000]) == "unknown"
    assert describe("nope") is KINDS["unknown"] and group_of("nope").key == "unknown"


def test_the_table_is_complete_and_every_icon_exists():
    icons = (Path(__file__).parents[2] / "dashboard/templates/_icons.html").read_text()
    names = set(re.findall(r"^\s*'([a-z0-9-]+)':", icons, re.M))
    for key, k in KINDS.items():
        assert k.key == key and k.group in GROUPS and k.icon in names, key
        assert k.about.endswith(".") and k.label and k.plural
    assert sorted(g.order for g in GROUPS.values()) == list(range(len(GROUPS)))


def test_a_radio_belongs_to_the_device_with_nearly_the_same_address():
    m = "a4:00:00:00:00:10"
    assert device_kinds.same_device(m, m) and device_kinds.same_device("a6:00:00:00:00:12", m)
    # 0f and 14 are in the blocks of the neighbouring boards of the batch
    for other in ("a4:00:00:00:00:14", "a4:00:00:00:00:0f", "a4:00:00:00:01:10",
                  "b4:00:00:00:00:10", "", None, "x:y"):
        assert not device_kinds.same_device(other, m), other


def test_a_router_numbers_its_radios_more_freely():
    m = "64:00:00:00:00:14"
    for own in ("64:00:00:00:00:12", "64:00:00:00:00:1c", "66:00:00:00:00:14",
                "6a:00:00:00:00:14", "6e:00:00:00:00:13"):
        assert device_kinds.same_device(own, m, router=True), own
        assert device_kinds.radio_owner(own, [("r", m)], routers=["r"]) == "r"
    for other in ("64:00:00:00:00:1d", "68:00:00:00:00:14", "66:00:00:00:01:14"):
        assert not device_kinds.same_device(other, m, router=True), other
    assert not device_kinds.same_device("6a:00:00:00:00:14", m)          # a phone does not
    # a board next to the router keeps its own hotspot
    near = [("r", m), ("board", "64:00:00:00:00:18")]
    assert device_kinds.radio_owner("64:00:00:00:00:19", near, routers=["r"]) == "board"


def test_boards_of_one_batch_keep_their_own_radios():
    batch = [("first", "a4:00:00:00:00:10"), ("second", "a4:00:00:00:00:14"),
             ("third", "a4:00:00:00:00:18")]
    for devices in (batch, batch[::-1]):
        got = [device_kinds.radio_owner(f"a4:00:00:00:00:{n:02x}", devices)
               for n in (0x11, 0x14, 0x15, 0x19)]
        assert got == ["first", "second", "second", "third"]
        assert device_kinds.radio_owner("a4:00:00:00:00:12", devices) == "first"   # counts upwards
    assert device_kinds.radio_owner("b0:00:00:00:00:11", batch) == ""
    assert device_kinds.radio_owner(None, []) == ""


def test_what_a_device_shows_outranks_a_guess_from_its_network_stack():
    guess = "nmap OS fingerprint classified this device as 'webcam'"
    def kind(typ, ports=(), vendor="", why=guess):
        return kind_of(typ, vendor, ports, reasoning=why)
    assert kind("IP camera", [6053]) == "smart_device"             # an ESPHome board
    assert kind("IP camera", [6053], why="names itself") == "camera"
    assert kind("IP camera", [80], "Espressif Inc.") == "camera"   # nothing contradicts it
    assert kind("Router / access point", [22, 53, 80]) == "router"
    assert [device_kinds.certainty(*a) for a in (
        ("Host",), ("", guess), ("IP camera", guess), ("Specialized device",), ("IP camera",),
        ("Windows computer", "it exposes Windows services"))] == [0, 0, 1, 1, 2, 2]


@pytest.mark.parametrize("facts, kind, why", [
    (dict(device_type="Windows computer", reasoning="it exposes Windows services (heuristic)",
          confidence="High"), "computer", "It exposes Windows services. Confidence: high."),
    (dict(device_type="Printer"), "printer", "The scan described it as \u201cPrinter\u201d."),
    (dict(device_type="Host", vendor="Realme Mobile Co.", open_ports=[10150],
          reasoning="no open ports observed (heuristic)", confidence="low"),
     "phone", "Judged by its maker, Realme Mobile Co."),
    (dict(device_type="IP camera", open_ports=[80, 6053],
          reasoning="nmap OS fingerprint classified this device as 'webcam'"),
     "smart_device", "Port 6053 is open: ESPHome devices are controlled there."),
    (dict(device_type="IP camera", vendor="Espressif Inc.", confidence="high",
          reasoning="nmap OS fingerprint classified this device as 'webcam'"),
     "camera", "Nmap OS fingerprint classified this device as 'webcam'. Confidence: high."),
    (dict(device_type="Server / host (SSH)", reasoning="2 open port(s): SSH"),
     "server", "2 open ports: SSH."),
    (dict(mac="da:11:22:33:44:55"), "phone",
     "It uses a made-up hardware address, as phones do, and no open port is known."),
    (dict(is_gateway=True), "router", "Traffic from this network to the outside goes through it."),
    (dict(is_self=True, open_ports=[445]), "appliance", "It is the device that runs the scans."),
    (dict(vendor=None, open_ports=None, mac=None, reasoning=None, confidence=None),
     "unknown", "Nothing it said shows what it is."),
])
def test_the_reason_names_the_evidence_that_decided(facts, kind, why):
    assert device_kinds.judge(**facts) == (kind, why)
    assert device_kinds.kind_of(**facts) == kind


def test_specific_types():
    assert device_kinds.is_specific("Router / gateway") and device_kinds.is_specific("Printer")
    for vague in ("", None, "Specialized device", "Computer / general-purpose host"):
        assert not device_kinds.is_specific(vague), vague


def test_the_stylesheet_has_the_same_colours():
    css = (Path(__file__).parents[2] / "dashboard/static/css/sentinel.css").read_text()
    assert dict(re.findall(r"--kind-([a-z_]+):(#[0-9A-F]{6})", css)) == {
        key: g.color for key, g in GROUPS.items()}


@pytest.mark.parametrize("name, short", [
    ("nas.local", "nas"), ("Hall-lamp.fritz.box", "Hall-lamp"), ("nas.example.org", "nas"),
    ("Hall lamp 1.1", "Hall lamp 1.1"), ("room.1", "room.1"), (".local", ".local"),
    ("", ""), (None, ""),
])
def test_a_name_without_what_the_network_adds(name, short):
    assert device_kinds.short_name(name) == short


def test_a_device_without_a_name_is_called_by_what_is_known():
    called = device_kinds.called
    assert called("router", "TP-Link Technologies Co.") == "TP-Link router"
    assert called("phone", "Apple, Inc.") == "Apple phone or tablet"
    assert called("unknown", "ACME Ltd") == "ACME device" and called("media") == "Media device"
    assert called("unknown") == called("nope") == "Unidentified device"
    assert called("hub", "Raspberry Pi Trading") == "Home Assistant"
    assert called("appliance", "Raspberry Pi Trading") == "This appliance"


def test_the_scans_wording_is_kept_when_it_says_more():
    wording = device_kinds.wording
    assert wording("router", "Router / IoT gateway") == "Router / IoT gateway"
    assert wording("smart_device", "Computer / general-purpose host") == "Smart-home device"
    assert wording("smart_device", "IP camera") == "Smart-home device"      # it was overruled
    assert wording("unknown", "Host") == "" and wording("printer") == "Printer"
