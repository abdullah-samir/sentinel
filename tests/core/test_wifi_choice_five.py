# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Choosing a Wi-Fi on both bands: the box is connected with a stick for 2.4 GHz, and its built-in
chip, which nobody uses, can do both. Whole stories, as in test_wifi_choice.py."""
from __future__ import annotations

import pytest

from core import wifi_choice as W
from tests.core.iw_world import CHIP, NANO, STICK_24, World
from tests.core.wifi_world import NEVER, PSK, Box, Wifi


@pytest.fixture
def box(tmp_path, monkeypatch):
    """On Home with the stick wlan0. Fast has only 5 GHz; Work has both bands."""
    def make(nets=None, saved=("Work", "Home"), second=CHIP, **kw):
        pi = World(tmp_path / "world", monkeypatch)
        pi.plug("wlan0", STICK_24, linked=True)
        pi.plug("wlan2", second)
        nets = nets or {"Home": Wifi(signal=60, five=35), "Work": Wifi(signal=80, five=50),
                        "Fast": Wifi(signal=0, five=65, only="5"), "Cafe": Wifi(signal=40)}
        b = Box(tmp_path, monkeypatch, nets, saved=[(s, "wlan0") if isinstance(s, str) else s
                                                    for s in saved], wifi=("wlan0", "wlan2"), **kw)
        b.nm.high = {"wlan2"}
        b.nm.tick(20)
        b.pi = pi
        return b
    return make


def shown(b, name):
    return next((n for n in b.view()["networks"] if n["ssid"] == name), None)


# ── the list ───────────────────────────────────────────────────────────────────
def test_every_network_is_one_row_with_the_strength_on_each_band(box):
    b = box()
    b.look()
    assert {n["ssid"]: (n["signal"], n["bands"], n["iface"]) for n in b.view()["networks"]} == {
        "Work": (80, {"2.4": 80, "5": 50}, ""), "Home": (60, {"2.4": 60, "5": 35}, ""),
        "Fast": (65, {"5": 65}, "wlan2"), "Cafe": (40, {"2.4": 40}, "")}
    assert shown(b, "Fast")["with"] == "the built-in Wi-Fi chip (wlan2)"
    assert shown(b, "Work")["with"] == "" and b.nm.links_lost == [] and b.on() == "Home"


def test_an_ear_for_5_ghz_is_never_asked_to_look(box):
    b = box(second=NANO)
    b.nm.asked.clear()
    b.look()
    assert not any("wlan2" in a for a in b.nm.asked) and shown(b, "Fast") is None


def test_without_a_second_adapter_everything_is_as_before(box):
    b = box()
    b.pi.unplug("wlan2")
    b.nm.asked.clear()
    b.look()
    assert not any("wlan2" in a for a in b.nm.asked)
    assert b.names() == ["Work", "Home", "Cafe"] and shown(b, "Work")["bands"] == {"2.4": 80}


def test_an_adapter_that_a_scan_has_is_left_alone(box):
    b = box()
    assert b.registry.claim("wlan2", "run-1", mode="monitor", label="a scan")[0]
    b.nm.asked.clear()
    b.look()
    assert not any("wlan2" in a for a in b.nm.asked) and shown(b, "Fast") is None


class Radar:
    """It has the built-in chip, and NetworkManager leaves that alone for so long and some seconds
    more."""

    def __init__(self, b) -> None:
        self.b, self.seconds = b, 0
        rows, tick = b.be.wifi_devices, b.nm.tick

        def sleep(seconds):
            tick(seconds)
            if b.registry.reservations().get("wlan2", {}).get("wanted"):
                b.registry.release("wlan2", "radio-measure")
            elif self.seconds:
                self.seconds -= 1
        b.svc.wifi._sleep = sleep
        b.be.wifi_devices = lambda: [
            {**r, "state": "unmanaged"} if r["ifname"] == "wlan2" and self.seconds else r
            for r in rows()]

    def measures(self) -> None:
        self.seconds = 2
        assert self.b.registry.claim("wlan2", "radio-measure", mode="monitor",
                                     label="Movement radar")[0]


def test_the_chip_that_the_radar_has_is_given_back_for_a_look_and_for_a_change(box):
    b = box()
    radar = Radar(b)
    radar.measures()
    b.look()
    assert shown(b, "Fast")["iface"] == "wlan2" and not radar.seconds
    radar.measures()
    assert shown(b, "Fast"), "it can still be joined"
    change = b.use(ssid="Fast", password=PSK)
    assert change["result"] == "ok" and b.on("wlan2") == "Fast" and not radar.seconds


def test_without_a_connection_the_radar_does_not_keep_the_box_from_a_new_one(box):
    b = box()
    b.nm._free("wlan0")
    b.nm.resting.add("wlan0")
    b.adapters["wlan0"]["usb"], b.adapters["wlan2"]["usb"] = True, False
    radar = Radar(b)
    radar.measures()
    assert not b.view().get("why")
    b.look()
    assert shown(b, "Cafe") and shown(b, "Fast") and not radar.seconds
    assert b.registry.claim("wlan2", "run-1")[0], "a look gives it back"
    b.registry.release("wlan2", "run-1")
    radar.measures()
    assert b.use(ssid="Fast", password=PSK)["result"] == "ok" and b.on("wlan2") == "Fast"


def test_what_nobody_can_join_any_more_is_not_offered(box):
    b = box()
    b.look()
    assert b.registry.claim("wlan2", "run-1", mode="monitor", label="a scan")[0]
    assert shown(b, "Fast") is None
    assert shown(b, "Work")["bands"] == {"2.4": 80, "5": 50}             # that is still so


# ── a change ───────────────────────────────────────────────────────────────────
def test_a_network_that_only_the_other_adapter_hears_is_joined_with_that_one(box):
    b = box()
    b.look()
    answer = b.svc.handle({"action": "wifi_use", "ssid": "Fast", "password": PSK,
                           "hidden": False, "stay": False})
    assert answer["ok"]
    assert b.view()["change"]["words"] == \
        "Connecting to Fast with the built-in Wi-Fi chip (wlan2)."
    b.work()
    change = b.view()["change"]
    assert (change["result"], change["back"], change["from"]) == ("ok", None, "Home")
    assert b.on("wlan2") == "Fast" and b.on("wlan0") == ""
    b.nm.tick(300)
    assert b.on("wlan0") == "" and b.saved() == ["Fast", "Home", "Work"]  # nothing is forgotten
    seen = b.view()
    assert seen["iface"] == "wlan2" and seen["now"]["ssid"] == "Fast"
    assert b.registry.reservations() == {}


def test_the_link_before_stays_up_until_the_new_one_works(box):
    b = box()
    b.look()
    during = []
    probe = b.be.probe
    b.be.probe = lambda ifname="": during.append((ifname, b.on("wlan0"))) or probe(ifname)
    b.use(ssid="Fast", password=PSK)
    assert during and all(on == "Home" for _, on in during)


@pytest.mark.parametrize("net, password, result", [
    (Wifi(signal=0, five=65, only="5"), "not the password", "password"),
    (Wifi(signal=0, five=65, only="5", dhcp=NEVER), PSK, "address"),
    (Wifi(signal=0, five=65, only="5", wan=NEVER), PSK, "internet")])
def test_when_it_does_not_work_nothing_has_moved(box, net, password, result):
    b = box({"Home": Wifi(signal=60), "Fast": net}, saved=["Home"])
    b.look()
    change = b.use(ssid="Fast", password=password)
    assert (change["result"], change["back"]) == (result, None)
    assert change["words"].endswith("The box stayed on Home.")
    assert b.on() == "Home" and b.nm.links_lost.count("Home") == 0
    assert b.saved() == ["Home"] and b.nm.dev["wlan2"] == ""


def test_a_saved_network_on_5_ghz_is_offered_and_joined(box):
    b = box(saved=[("Fast", "wlan2"), "Home"], nets={
        "Home": Wifi(signal=60), "Fast": Wifi(signal=0, five=65, only="5", air=100)})
    b.nm.resting.add("wlan2")                                           # it was let go before
    b.nm.tick(100)
    b.look()
    assert shown(b, "Fast")["saved"] == b.uuid("Fast")
    assert b.use(b.uuid("Fast"))["result"] == "ok" and b.on("wlan2") == "Fast"
    # ... and back, now with the chip, which has both bands
    b.look()
    assert shown(b, "Home")["iface"] == ""


def test_an_adapter_that_was_taken_meanwhile_changes_nothing(box):
    b = box()
    b.look()
    assert b.svc.handle({"action": "wifi_use", "ssid": "Fast", "password": PSK, "hidden": False,
                         "stay": False})["ok"]
    assert b.registry.claim("wlan2", "run-1", mode="monitor", label="a scan")[0]
    b.work()
    change = b.view()["change"]
    assert change["result"] == "error" and "wlan2 is not free any more" in change["words"]
    assert change["words"].endswith("Nothing was changed.") and b.on() == "Home"


def test_the_change_that_a_power_cut_ended_is_finished_on_the_other_adapter(box, monkeypatch):
    b = box()
    b.look()
    monkeypatch.setattr(b.svc.wifi, "_check", lambda *a: (_ for _ in ()).throw(SystemExit()))
    assert b.svc.handle({"action": "wifi_use", "ssid": "Fast", "password": PSK, "hidden": False,
                         "stay": False})["ok"]
    with pytest.raises(SystemExit):
        b.work()
    b.start()
    assert b.svc.wifi.unfinished
    b.svc.wifi.recover()
    change = b.view()["change"]
    assert change["result"] == "ok" and b.on("wlan2") == "Fast" and b.on("wlan0") == ""


def test_an_old_note_of_a_change_still_ends(box):
    """The service was replaced by this one in the middle of a change: no "beside" in its notes."""
    b = box()
    b.look()
    b.use(b.uuid("Work"))
    b.svc.wifi._notes = {"ifname": "wlan0", "mac": "", "old": b.uuid("Home"),
                         "uuid": b.uuid("Work"), "before": [], "internet": True}
    b.svc.wifi._change["state"] = "checking"
    b.svc.wifi.recover()
    assert b.view()["change"]["result"] == "ok" and b.on() == "Work"
