# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page Interfaces says in plain words what each Wi-Fi adapter can do and who has it now."""
from __future__ import annotations

import html
import re

import pytest
from fastapi.testclient import TestClient

from core.state import LOAN
from dashboard import interfaces
from tests.core.iw_world import CHIP, CHIP_LISTENS, NANO, NO_COUNTRY, STICK_24, World
from tests.dashboard.test_interfaces_panel import login, make_env, stub_host


@pytest.fixture
def box(tmp_path, monkeypatch):
    """The page, and the invented Pi behind it."""
    stub_host(monkeypatch)
    pi = World(tmp_path, monkeypatch)
    pi.plug("wlan0", STICK_24, linked=True)
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan2", CHIP)
    config, _, app = make_env(tmp_path)
    client = TestClient(app)
    login(client)
    pi.config, pi.registry, pi.client = config, app.state.iface_registry, client
    return pi


def rows(pi) -> dict:
    return {a["iface"]: a for a in pi.client.get("/api/interfaces").json()["adapters"]}


def test_every_adapter_in_plain_words(box):
    said = {i: (a["words"], a["now"]) for i, a in rows(box).items()}
    assert said == {
        "wlan0": ("2.4 GHz: listens to everything in the air, searches for networks and can open "
                  "a hotspot.", "Carries the box's own connection."),
        "wlan1": ("2.4 GHz: listens to everything in the air, searches for networks and can open "
                  "a hotspot.", "Free."),
        "wlan2": ("2.4 and 5 GHz: searches for networks and can open a hotspot, also on 5 GHz. "
                  "It cannot listen.", "Free.")}


def test_the_page_shows_the_same_and_what_is_missing(box):
    page = html.unescape(box.client.get("/interfaces").text)
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))
    assert "What each Wi-Fi adapter can do" in text
    for a in rows(box).values():
        assert a["words"] in text and a["now"] in text
    assert "5 GHz is only searched for networks. To listen there, plug in a USB stick" in text
    box.plug("wlan3", NANO)
    assert box.client.get("/api/interfaces").json()["missing"] == ""
    assert re.search(r'id="ad-missing"[^>]* hidden>', box.client.get("/interfaces").text)


def test_a_stick_that_is_plugged_in_shows_up_by_itself(box):
    box.plug("wlan3", NANO)
    a = rows(box)["wlan3"]
    assert a["words"] == ("2.4 and 5 GHz: listens to everything in the air. "
                          "It is kept for that alone and never sends.")
    box.unplug("wlan3")
    assert "wlan3" not in rows(box)


def test_who_has_it_now(box):
    box.registry.claim("wlan1", f"{LOAN}find", label="Find it")
    box.registry.claim("wlan2", "mgmt-ap", mode="ap", label="Management hotspot")
    said = {i: a["now"] for i, a in rows(box).items()}
    assert said["wlan1"] == "In use by Find it, gives it back when a scan starts."
    assert said["wlan2"] == "In use by Management hotspot."


def test_without_a_country_no_hotspot_on_5_ghz(box):
    box.country = NO_COUNTRY
    assert "also on 5 GHz" not in rows(box)["wlan2"]["words"]


def test_words_for_the_other_kinds(box):
    box.plug("wlan4", CHIP_LISTENS)
    assert rows(box)["wlan4"]["words"].startswith(
        "2.4 and 5 GHz: listens to everything in the air, searches for networks and can open a")
    box._phys.clear()                                      # the kernel says nothing about it
    box.plug("wlan5", STICK_24)
    box._phys.clear()
    assert rows(box)["wlan5"]["words"] == "The system does not say what it can do."


def test_no_adapter_at_all(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    World(tmp_path, monkeypatch)
    _, _, app = make_env(tmp_path)
    client = TestClient(app)
    login(client)
    page = client.get("/interfaces").text
    assert 'id="ad-none">No Wi-Fi adapter found.' in page and "No ear for 5 GHz." in page


def test_who_can_listen_is_asked_in_one_place(tmp_path, monkeypatch):
    pi = World(tmp_path, monkeypatch)                      # without stub_host: the real function
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan2", CHIP)
    assert interfaces.supports_monitor("wlan1") and not interfaces.supports_monitor("wlan2")
    assert not interfaces.supports_monitor("wlan9")


def test_the_ear_for_5_ghz_is_no_choice_for_a_hotspot(box, monkeypatch):
    """Its driver offers it, and NetworkManager says yes. It would no longer listen."""
    box.plug("wlan3", NANO)
    monkeypatch.setattr(interfaces, "present_interfaces", lambda: ["wlan1", "wlan2", "wlan3"])
    monkeypatch.setattr(interfaces, "_sys_net", lambda: box.net)
    choice = {c["iface"]: c for c in interfaces.mgmt_ap_interface_choices(
        box.config, box.registry, iface_info={
            i: {"ap_capable": True} for i in ("wlan1", "wlan2", "wlan3")})}
    assert choice["wlan1"]["selectable"] and choice["wlan2"]["selectable"]
    assert not choice["wlan3"]["selectable"]
    assert choice["wlan3"]["note"] == "kept for listening on 5 GHz"
