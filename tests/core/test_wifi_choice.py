# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Choosing the Wi-Fi by hand, as whole stories: which networks are listed, what a change does,
and above all that the box goes back to the network before when the new one is no good."""
from __future__ import annotations

import json
import logging
import subprocess
import threading

import pytest

from core import mgmt_ap
from core import provisioning_ipc as ipc
from core import provisioning_net as N
from core import readiness, wifi_choice as W
from core.provisioning_backend import JoinResult, MockBackend
from core.provisioning_service import ProvisioningService
from core.wifi_nmcli import WifiBackend, why_not_joined
from tests.core.wifi_world import EPOCH, NEVER, PSK, Box, Wifi


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A box on Home, with Work saved as well and Cafe in reach."""
    def make(nets=None, saved=("Work", "Home"), **kw):
        nets = nets if nets is not None else {
            "Home": Wifi(signal=60), "Work": Wifi(signal=80), "Cafe": Wifi(signal=40)}
        b = Box(tmp_path, monkeypatch, nets, saved=saved, **kw)
        b.nm.tick(20)
        return b
    return make


# ── the list ───────────────────────────────────────────────────────────────────
def test_what_the_box_is_on_and_what_is_in_reach(box):
    b = box({"Home": Wifi(signal=60), "Work": Wifi(signal=80, security="WPA2 WPA3"),
             "Campus": Wifi(signal=75, security="WPA2 802.1X"),
             "Free": Wifi(signal=30, security=""), "Quiet": Wifi(hidden=True),
             "Better open": Wifi(signal=20, security="OWE")})
    assert b.view()["looked_at"] is None and b.names() == ["Home"]     # nobody has looked yet
    assert b.svc.handle({"action": "wifi_look"}) == {"ok": True, "state": "looking"}
    assert b.view()["busy"] == "looking"
    b.work()
    seen = b.view()
    assert (seen["ok"], seen["iface"], seen["busy"], seen["blocked"]) == (True, "wlan0", "", "")
    assert seen["now"] == {"ssid": "Home", "uuid": b.uuid("Home"), "signal": 60}
    assert seen["looked_at"] == int(EPOCH + b.nm.t) and seen["change"] is None
    assert [(n["ssid"], n["signal"], n["security"], n["open"], n["saved"], n["now"], n["login"])
            for n in seen["networks"]] == [
        ("Work", 80, "WPA2 WPA3", False, b.uuid("Work"), False, False),
        ("Campus", 75, "WPA2 802.1X", False, "", False, True),
        ("Home", 60, "WPA2", False, b.uuid("Home"), True, False),
        ("Free", 30, "", True, "", False, False),
        ("Better open", 20, "OWE", True, "", False, False)]
    json.dumps(seen)
    assert b.nm.links_lost == [] and b.on() == "Home"                   # looking drops nothing


def test_asking_never_scans_and_an_old_list_is_not_shown_as_now(box):
    b = box()
    b.look()
    scans = b.nm.scans
    b.nm.tick(W.OLD_LIST - 60)
    assert b.names() == ["Work", "Home", "Cafe"]
    b.nm.tick(120)
    assert b.names() == ["Home"] and b.view()["looked_at"] and b.nm.scans == scans
    b.svc.wifi._clock = lambda: EPOCH - 5000                            # the clock was wrong
    assert b.names() == ["Home"]


def test_the_list_is_there_at_once_after_the_look(box):
    b = box()
    for part_of_a_second in (0.1, 0.5, 0.9):
        b.svc.wifi._clock = lambda: EPOCH + part_of_a_second            # it does not go on
        b.look()
        assert len(b.names()) == 3


def test_the_boxs_own_hotspots_and_unusable_names_are_left_out(box, monkeypatch):
    nets = {"Home": Wifi(), "Sentinel-Setup": Wifi(), "Sentinel": Wifi(), "bad\x07name": Wifi()}
    b = box(nets, saved=["Home"])
    b.look()
    assert set(b.names()) == {"Home", "Sentinel-Setup", "Sentinel"}     # both are switched off
    b.settings["provisioning_enabled"] = True
    monkeypatch.setattr(W, "load_mgmt_ap", lambda c: dict(mgmt_ap.DEFAULTS, mgmt_ap_enabled=True))
    assert b.names() == ["Home"]
    assert "itself" in b.use(ssid="Sentinel", password="plum-tea-otter")


def test_two_profiles_for_one_name_the_one_used_last_counts(box):
    b = box(saved=["Work", "Work", "Home"])
    old, new = [u for u, p in b.nm.profiles.items() if p["ssid"] == "Work"]
    b.look()
    assert {n["ssid"]: n["saved"] for n in b.view()["networks"]}["Work"] == new
    b.nm.profiles[old]["used"] = 9999
    assert {n["ssid"]: n["saved"] for n in b.view()["networks"]}["Work"] == old
    b.nm.profiles[new]["psk"] = "replaced meanwhile"
    assert b.use(new)["result"] == "password" and b.on() == "Home"
    assert b.use(old)["result"] == "ok" and b.on() == "Work"
    assert b.saved() == ["Home", "Work", "Work"]                        # both are still there


def test_an_open_network_with_the_name_of_a_saved_one_is_not_that_one(box):
    b = box({"Home": Wifi(), "Work": Wifi(security="")})
    b.look()
    assert {n["ssid"]: n["saved"] for n in b.view()["networks"]}["Work"] == ""


# ── a change that works ────────────────────────────────────────────────────────
def test_change_to_a_saved_network_and_back(box):
    b = box()
    change = b.use(b.uuid("Work"))
    assert (change["to"], change["from"], change["result"], change["back"]) == (
        "Work", "Home", "ok", None)
    assert b.on() == "Work" and b.view()["now"]["ssid"] == "Work" and b.nm.changed == set()
    assert b.use(b.uuid("Home"))["result"] == "ok" and b.on() == "Home"
    assert b.registry.reservations() == {}


def test_change_to_a_new_network_keeps_it(box):
    b = box()
    before = b.view()
    change = b.use(ssid="Cafe", password=PSK)
    assert change["result"] == "ok" and b.on() == "Cafe" and "Cafe" in change["words"]
    assert change["at"] >= change["since"] >= EPOCH and before["change"] is None
    assert b.saved() == ["Cafe", "Home", "Work"]
    assert b.view()["change"]["id"] == 1 and b.use(b.uuid("Home"))["id"] == 2


def test_the_answer_comes_before_the_link_goes(box):
    b = box()
    b.nm.asked.clear()
    answer = b.svc.handle({"action": "wifi_use", "uuid": b.uuid("Work"), "stay": False})
    assert answer == {"ok": True, "state": "changing", "id": 1}
    assert not any("up" in a or "connect" in a for a in b.nm.asked) and b.on() == "Home"
    seen = b.view()
    assert seen["busy"] == "changing" and seen["change"]["state"] == "trying"
    assert seen["change"]["result"] == "" and seen["change"]["back"] is None
    start, slept = b.nm.t, []
    b.svc.wifi._sleep = lambda s: slept.append(s) or b.nm.tick(s)
    b.be.scan = lambda ifn, want=(): [{"ssid": "Work"}]                 # takes no time at all
    b.work()
    assert slept[0] == pytest.approx(W.ANSWER_FIRST, abs=0.51) and b.nm.t > start


NAMES = ['Joe\'s "Bar"', "5:6::7", "back\\slash\\", "شبكة البيت", "café ☕", "ends with space ",
         " begins with one", "-dash", "--ask", "uuid", "id", "$(reboot)", "x" * 32]


@pytest.mark.parametrize("name", NAMES)
def test_names_and_passwords_of_every_kind(box, name):
    b = box({"Home": Wifi(), name: Wifi()})
    b.nm.profiles[b.uuid("Work")]["ssid"] = "Home"
    b.look()
    assert name in b.names()
    ok, error, req = ipc.validate_request({"action": "wifi_use", "ssid": name,
                                           "password": "-p '\"\\: x"})
    assert ok, error
    refused = b.use(**{k: v for k, v in req.items() if k != "action"})
    sent = next(a for a in b.nm.asked if "connect" in a)
    assert sent[4:6] == ["connect", name] and sent[sent.index("password") + 1] == "-p '\"\\: x"
    assert refused["result"] == "password" and b.on() == "Home" and b.saved() == ["Home", "Work"]
    assert b.use(ssid=name, password=PSK)["result"] == "ok"
    assert b.on() == name and b.view()["now"]["ssid"] == name
    assert [n["ssid"] for n in b.view()["networks"] if n["now"]] == [name]


def test_hidden_network(box):
    b = box({"Home": Wifi(), "Work": Wifi(), "Quiet": Wifi(hidden=True)})
    assert b.use(ssid="Quiet", password=PSK)["result"] == "gone" and b.nm.links_lost == []
    assert b.use(ssid="Quiet", password=PSK, hidden=True)["result"] == "ok"
    assert b.on() == "Quiet"
    b.use(b.uuid("Home"))
    assert b.use(b.uuid("Quiet"))["result"] == "ok"        # it does not show up in a list


def test_open_network(box):
    b = box({"Home": Wifi(), "Work": Wifi(), "Free": Wifi(security="")})
    assert b.use(ssid="Free")["result"] == "ok" and b.on() == "Free"
    assert not any("password" in a for a in b.nm.asked)


def test_a_saved_name_without_a_password_means_the_saved_network(box):
    b = box()
    assert b.use(ssid="Work")["result"] == "ok"
    assert b.on() == "Work" and b.saved() == ["Home", "Work"]


# ── a change that does not work ────────────────────────────────────────────────
def test_wrong_password(box, caplog):
    b = box()
    with caplog.at_level(logging.DEBUG):
        change = b.use(ssid="Cafe", password="a-typing-mistake")
    assert (change["result"], change["back"]) == ("password", True) and b.on() == "Home"
    assert "Cafe did not let the box in" in change["words"] and "back on Home" in change["words"]
    assert b.saved() == ["Home", "Work"]                    # what it had made is gone again
    files = "".join(p.read_text() for p in b.folder.rglob("*.json"))
    for place in (caplog.text, files, json.dumps(b.view())):
        assert "a-typing-mistake" not in place


def test_wrong_password_for_a_network_that_is_saved(box):
    """The saved one is not touched, neither by the mistake nor afterwards."""
    b = box()
    assert b.use(ssid="Work", password="a-typing-mistake")["result"] == "password"
    assert b.on() == "Home" and b.nm.profile("Work")["psk"] == PSK
    assert b.use(b.uuid("Work"))["result"] == "ok"


def test_network_out_of_reach_costs_no_link(box):
    b = box({"Home": Wifi(), "Work": Wifi(air=NEVER)})
    for change in (b.use(b.uuid("Work")), b.use(ssid="Nowhere", password=PSK)):
        assert (change["result"], change["back"]) == ("gone", None)
        assert "not in reach" in change["words"] and "stayed on Home" in change["words"]
    assert b.nm.links_lost == [] and b.saved() == ["Home", "Work"]


@pytest.mark.parametrize("new", [True, False])
def test_address_never_comes(box, new):
    b = box({"Home": Wifi(), "Work": Wifi(dhcp=NEVER), "Cafe": Wifi(dhcp=NEVER)})
    change = b.use(ssid="Cafe", password=PSK) if new else b.use(b.uuid("Work"))
    assert (change["result"], change["back"]) == ("address", True) and b.on() == "Home"
    assert "no address" in change["words"] and b.saved() == ["Home", "Work"]


@pytest.mark.parametrize("lack", [{"wan": NEVER}, {"page": True}], ids=["no line", "sign-in page"])
@pytest.mark.parametrize("new", [True, False])
def test_no_internet_there(box, lack, new):
    b = box({"Home": Wifi(), "Work": Wifi(**lack), "Cafe": Wifi(**lack)})
    how = {"ssid": "Cafe", "password": PSK} if new else {"uuid": b.uuid("Work")}
    change = b.use(**how)
    assert (change["result"], change["back"]) == ("internet", True) and b.on() == "Home"
    assert ("sign in" in change["words"]) is ("page" in lack)
    assert b.saved() == ["Home", "Work"]
    change = b.use(**how, stay=True)                        # the person wants it all the same
    assert change["result"] == "ok" and b.on() == ("Cafe" if new else "Work")


def test_without_internet_before_the_new_network_may_lack_it_too(box):
    b = box({"Home": Wifi(wan=NEVER), "Cafe": Wifi(wan=NEVER), "Work": Wifi()})
    change = b.use(ssid="Cafe", password=PSK)
    assert change["result"] == "ok" and "no internet" in change["words"].lower()
    assert b.on() == "Cafe"


def test_internet_that_takes_a_moment_counts(box):
    b = box({"Home": Wifi(), "Work": Wifi()})
    answers = iter([True, False, False, True])
    b.be.probe = lambda ifn="": next(answers)
    assert b.use(b.uuid("Work"))["result"] == "ok"


def test_one_lost_answer_does_not_mean_there_was_no_internet_before(box):
    """Else the box would stay on a network without internet, and be out of reach from afar."""
    b = box({"Home": Wifi(), "Work": Wifi(wan=NEVER)})
    real, asked = b.be.probe, []
    b.be.probe = lambda ifn="": bool(asked.append(ifn) or len(asked) > 1 and real(ifn))
    change = b.use(b.uuid("Work"))
    assert (change["result"], change["back"]) == ("internet", True) and b.on() == "Home"


def test_a_saved_network_without_internet_and_nothing_to_go_back_to(box):
    b = box({"Dead": Wifi(wan=NEVER)}, saved=["Dead"], cable=Wifi())
    b.nm.dev["wlan0"] = ""
    b.nm.profiles[b.uuid("Dead")]["auto"] = False
    change = b.use(b.uuid("Dead"))
    assert (change["result"], change["back"]) == ("internet", None)
    assert b.on() == "Dead" and "still on Dead" in change["words"]


def test_going_back_fails(box):
    b = box({"Home": Wifi(), "Cafe": Wifi(wan=NEVER)}, saved=["Home"])
    real = b.be.join

    def join(*a, **k):                                      # the router at home is switched off
        b.nm.nets["Home"].air = NEVER
        return real(*a, **k)

    b.be.join = join
    change = b.use(ssid="Cafe", password=PSK)
    assert (change["result"], change["back"]) == ("internet", False)
    assert "could not get back to Home" in change["words"] and "setup hotspot" not in change["words"]
    assert b.saved() == ["Home"] and b.nm.t < 400
    b.nm.nets["Home"].air = 0
    b.nm.tick(5)
    b.nm.tick(20)
    assert b.on() == "Home"                                 # NetworkManager does its usual work


def test_the_setup_hotspot_comes_when_going_back_fails(box):
    b = box({"Home": Wifi(), "Cafe": Wifi()}, saved=["Home"])
    b.settings["provisioning_enabled"] = True
    assert b.svc.monitor.step()["action"] == "online_idle"
    b.be.scan = lambda ifn, want=(): b.nm.nets["Home"].__setattr__("air", NEVER) or []
    change = b.use(ssid="Cafe", password="a-typing-mistake")
    assert change["back"] is False and "setup hotspot" in change["words"]
    start = b.nm.t
    while not b.nm.hotspot():
        b.svc.monitor.step()
        b.nm.tick(5)
        assert b.nm.t < start + 90                          # after the usual grace period
    assert b.nm.t > start + 40


def test_the_present_network_again(box):
    b = box()
    b.nm.asked.clear()
    for change in (b.use(b.uuid("Home")), b.use(ssid="Home")):
        assert (change["result"], change["back"]) == ("ok", None)
        assert "already" in change["words"]
    assert not any("up" in a or "connect" in a for a in b.nm.asked) and b.nm.links_lost == []
    # with a password it is meant: the one that is saved may be about to change
    assert b.use(ssid="Home", password=PSK)["result"] == "ok"
    assert b.saved() == ["Home", "Home 2", "Work"] and b.on() == "Home"


def test_refusals_that_touch_nothing(box):
    b = box({"Home": Wifi(), "Work": Wifi(), "Cafe": Wifi(), "Campus": Wifi(security="WPA2 802.1X")})
    b.look()
    b.nm.asked.clear()
    assert "not saved" in b.use("u-gone")
    assert "needs a password" in b.use(ssid="Cafe")
    assert "user name" in b.use(ssid="Campus", password=PSK)
    assert b.view()["change"] is None and b.jobs == []
    assert not any("up" in a or "connect" in a or "delete" in a for a in b.nm.asked)
    assert b.svc._radio.acquire(blocking=False)             # and the next request is welcome
    b.svc._radio.release()


# ── who else uses the radio ────────────────────────────────────────────────────
SCAN = {"workflow": "quick_recon", "pid": 1}


def test_not_while_a_scan_runs(box, monkeypatch):
    b = box()
    monkeypatch.setattr(readiness, "active_run", lambda config: SCAN)
    assert "scan is running" in b.view()["blocked"]
    assert "scan is running" in b.look()["error"] and "scan is running" in b.use(b.uuid("Work"))
    assert b.nm.scans == 0 and b.nm.links_lost == [] and b.view()["change"] is None


def test_a_scan_that_begins_before_the_link_goes(box, monkeypatch):
    b = box()
    assert b.svc.handle({"action": "wifi_use", "uuid": b.uuid("Work"), "stay": False})["ok"]
    monkeypatch.setattr(readiness, "active_run", lambda config: SCAN)
    b.work()
    change = b.view()["change"]
    assert (change["result"], change["back"]) == ("error", None) and b.nm.links_lost == []
    assert "scan has started" in change["words"]


def test_a_scan_that_begins_in_the_middle_does_not_get_the_adapter(box, monkeypatch):
    b = box({"Home": Wifi(), "Work": Wifi(wan=NEVER)})
    real, got = b.be.activate, []

    def activate(*a):
        monkeypatch.setattr(readiness, "active_run", lambda config: SCAN)
        got.append(b.registry.claim("wlan0", "r1", "monitor", label="Wi-Fi scan"))
        return real(*a)

    b.be.activate = activate
    change = b.use(b.uuid("Work"))
    assert not got[0][0] and "change of the Wi-Fi" in got[0][1]
    assert (change["result"], change["back"]) == ("internet", True) and b.on() == "Home"
    assert b.registry.claim("wlan0", "r1")[0]               # free again afterwards


def test_one_thing_at_a_time(box):
    b = box()
    b.settings["provisioning_enabled"] = True
    assert b.svc.handle({"action": "wifi_use", "uuid": b.uuid("Work"), "stay": False})["ok"]
    for req in ({"action": "wifi_use", "uuid": b.uuid("Home")}, {"action": "wifi_look"},
                {"action": "join", "ssid": "Cafe", "password": PSK}, {"action": "rescan"}):
        assert b.svc.handle(req)["ok"] is False
    assert b.view()["change"]["id"] == 1
    b.work()
    assert b.on() == "Work" and b.look()["ok"]


def test_the_monitor_keeps_still_during_a_change(box):
    """It neither raises a hotspot nor prefers another route while the link is away."""
    b = box({"Home": Wifi(), "Work": Wifi(wan=NEVER)}, wifi=("wlan0", "wlan1"))
    b.settings.update(provisioning_enabled=True, grace_seconds=0)
    b.svc.monitor.step()
    real, said = b.nm.nmcli, []

    def nmcli(args, timeout=20.0):                          # the loop of the monitor goes on
        if b.svc._busy and not b.svc._busy.startswith("in"):
            b.svc._busy = "in a step"
            said.append(b.svc.monitor.step()["action"])
            b.svc._busy = "changing"
        return real(args, timeout)

    b.be._nmcli = nmcli
    assert b.use(b.uuid("Work"))["back"] is True
    asked = [a for a in b.nm.asked if "sentinel-ap" in a or "modify" in a]
    assert set(said) == {"paused"} and len(said) > 5 and asked == [] and not b.nm.hotspot()


def test_look_does_not_put_off_the_setup_hotspot(box):
    b = box({"Home": Wifi(air=NEVER)}, saved=["Home"])
    b.settings["provisioning_enabled"] = True
    for _ in range(14):                                     # somebody presses it all the time
        b.svc.monitor.step()
        if b.nm.hotspot():
            break
        b.look()
        b.nm.tick(5)
    assert b.nm.hotspot() == "wlan0"


# ── which adapter ──────────────────────────────────────────────────────────────
def test_a_cable_and_a_second_link_are_left_alone(box):
    b = box({"Home": Wifi(), "Work": Wifi(wan=NEVER), "Cafe": Wifi()}, saved=["Work", "Home"],
            cable=Wifi())
    assert b.nm.first() == "eth0"
    change = b.use(b.uuid("Work"))                          # the cable's internet does not count
    assert (change["result"], change["back"]) == ("internet", True)
    assert b.use(ssid="Cafe", password=PSK)["result"] == "ok"
    assert b.on() == "Cafe" and b.nm.first() == "eth0" and "Wired" not in b.nm.links_lost
    assert not any("modify" in a or "eth0" in a for a in b.nm.asked)


def test_only_a_cable_so_far(box):
    b = box({"Cafe": Wifi(), "Dead": Wifi(wan=NEVER)}, saved=(), cable=Wifi())
    seen = b.view()
    assert (seen["iface"], seen["now"], seen["blocked"]) == ("wlan0", None, "")
    change = b.use(ssid="Dead", password=PSK)
    assert (change["result"], change["back"], change["from"]) == ("internet", None, "")
    assert b.saved() == ["Wired"] and b.on() == ""
    assert b.use(ssid="Cafe", password=PSK)["result"] == "ok" and b.nm.first() == "eth0"


def test_the_adapter_with_the_link_is_the_one(box):
    b = box({"Home": Wifi(), "Work": Wifi()}, saved=[("Work", "wlan1"), ("Home", "wlan1")],
            wifi=("wlan0", "wlan1"))
    assert b.view()["iface"] == "wlan1" and b.view()["now"]["ssid"] == "Home"
    assert b.use(b.uuid("Work"))["result"] == "ok" and b.on("wlan1") == "Work"
    assert b.nm.dev["wlan0"] == ""


def test_no_adapter_that_may_be_used(box):
    b = box(saved=(), wifi=("wlan0", "wlan1"))
    b.nm.dev["wlan0"] = mgmt_ap.MGMT_AP_CON_NAME
    for change, words in ((lambda: None, "management hotspot"),
                          (lambda: b.nm.dev.update(wlan0=""), ""),
                          (lambda: b.registry.claim("wlan0", "r1", "monitor", "Wi-Fi scan"),
                           "in use by Wi-Fi scan"),
                          (b.adapters.clear, "no Wi-Fi adapter")):
        change()
        seen = b.view()
        assert words in seen["blocked"] and bool(seen["blocked"]) is bool(words)
        assert (seen["iface"], bool(words)) in (("", True), ("wlan0", False))
        if words:
            assert seen["networks"] == [] and words in b.look()["error"]
            assert words in b.use(ssid="Cafe", password=PSK)
    assert b.nm.dev["wlan1"] == ""


@pytest.mark.parametrize("state,words", [("unmanaged", "does not manage"),
                                         ("unavailable", "switched off")])
def test_an_adapter_networkmanager_cannot_use(box, state, words):
    b = box(saved=())
    b.be.wifi_devices = lambda: [{"ifname": "wlan0", "state": state, "uuid": "", "name": ""}]
    assert words in b.view()["blocked"] and b.view()["iface"] == ""


def test_an_adapter_that_a_radio_feature_has_borrowed(box):
    """It gives it back as soon as somebody else asks."""
    b = box(saved=())
    b.registry.claim("wlan0", "radio-find", "monitor", "Find it")
    assert b.view()["blocked"] == ""
    real = b.svc.wifi._sleep

    def sleep(seconds):
        if b.registry.reservations().get("wlan0", {}).get("wanted"):
            b.registry.release("wlan0", "radio-find")
        real(seconds)

    b.svc.wifi._sleep = sleep
    assert b.use(ssid="Cafe", password=PSK)["result"] == "ok"


def test_networkmanager_is_silent(box):
    b = box()
    b.nm.silent = True
    start = b.nm.t
    seen = b.view()
    assert "does not answer" in seen["blocked"] and seen["ok"] and seen["now"] is None
    assert b.nm.t - start <= 4                              # the page waits for this
    assert "does not answer" in b.use(b.uuid("Work")) and "does not answer" in b.look()["error"]


@pytest.mark.parametrize("new", [True, False])
def test_networkmanager_falls_silent_in_the_middle(box, new):
    b = box()
    real = b.be._nmcli

    def nmcli(args, timeout=20.0):
        b.nm.silent = b.nm.silent or "connect" in args or "up" in args
        return real(args, timeout)

    b.be._nmcli = nmcli
    start = b.nm.t
    change = b.use(ssid="Cafe", password=PSK) if new else b.use(b.uuid("Work"))
    assert (change["result"], change["back"]) == ("error", False)
    assert b.nm.t - start < 400 and b.svc._radio.acquire(blocking=False)


# ── the setup hotspot on the same adapter ──────────────────────────────────────
@pytest.fixture
def setup_hotspot(box):
    def make(nets, **kw):
        b = box(nets, saved=kw.pop("saved", ()), **kw)
        b.settings.update(provisioning_enabled=True, grace_seconds=0)
        assert b.svc.monitor.step()["action"] == "ap_raised" and b.nm.hotspot() == "wlan0"
        return b
    return make


def test_the_setup_hotspot_makes_way(setup_hotspot):
    b = setup_hotspot({"Cafe": Wifi()})
    assert b.names() == ["Cafe"]                            # heard before the hotspot came up
    assert b.use(ssid="Cafe", password=PSK)["result"] == "ok"
    assert b.on() == "Cafe" and not b.nm.hotspot() and not b.svc.monitor.ap_active
    assert b.registry.reservations() == {}
    b.nm.tick(5)
    assert b.svc.monitor.step()["action"] == "online_idle"


@pytest.mark.parametrize("net,password,result", [
    (Wifi(), "a-typing-mistake", "password"), (Wifi(wan=NEVER), PSK, "internet"),
    (Wifi(page=True), PSK, "internet"), (Wifi(air=NEVER), PSK, "gone")])
def test_the_setup_hotspot_comes_back(setup_hotspot, net, password, result):
    b = setup_hotspot({"Cafe": net})
    change = b.use(ssid="Cafe", password=password)
    assert (change["result"], change["back"]) == (result, None)
    assert b.nm.hotspot() == "wlan0" and "setup hotspot is on again" in change["words"]
    assert b.saved() == [] and b.svc.monitor.step()["action"] == "offline_ap_up"


def test_looking_with_the_setup_hotspot_on_the_adapter(setup_hotspot):
    b = setup_hotspot({"Cafe": Wifi()})
    b.nm.nets["New"] = Wifi()
    assert b.look()["ok"] and set(b.names()) == {"Cafe", "New"} and b.nm.hotspot() == "wlan0"


def test_a_look_that_is_refused_late_leaves_the_monitor_as_it_was(setup_hotspot, monkeypatch):
    """The hotspot is not on loan then: a later link on its adapter is not to be cut for it."""
    b = setup_hotspot({"Cafe": Wifi()})
    assert b.svc.handle({"action": "wifi_look"})["ok"]
    real = b.be.wifi_devices
    b.be.wifi_devices = lambda: None
    b.work()
    b.be.wifi_devices = real
    assert b.nm.hotspot() == "wlan0" and b.svc.monitor._lent == ""


# ── cut off in the middle ──────────────────────────────────────────────────────
class PowerCut(BaseException):
    pass


@pytest.mark.parametrize("cafe,ends_on", [
    (Wifi(), "Cafe"), (Wifi(wan=NEVER), "Home"), (Wifi(page=True), "Home"),
    (Wifi(dhcp=NEVER), "Home"), (Wifi(air=NEVER), "Home")])
def test_power_cut_right_after_the_new_network_was_joined(box, cafe, ends_on):
    """NetworkManager joins the one used last by itself after the start, whether anybody has
    checked it or not."""
    b = box({"Home": Wifi(), "Cafe": Wifi()}, saved=["Home"])
    real = b.be.join

    def join(*a, **k):
        real(*a, **k)
        raise PowerCut

    b.be.join = join
    assert b.svc.handle({"action": "wifi_use", "ssid": "Cafe", "password": PSK, "hidden": False,
                         "stay": False})["ok"]
    with pytest.raises(PowerCut):
        b.work()
    b.nm.nets["Cafe"] = cafe
    b.nm.dev["wlan0"] = ""                                  # everything starts anew
    b.start()
    seen = b.view()                                         # before the service has looked
    assert seen["change"]["state"] == "done" and "restarted" in seen["change"]["words"]
    assert b.svc.wifi.unfinished
    b.svc._busy = "changing"
    b.svc.wifi.recover()
    change = b.view()["change"]
    assert change["state"] == "done" and b.on() == ends_on and not b.svc.wifi.unfinished
    assert change["result"] == "ok" if ends_on == "Cafe" else change["result"] != "ok"
    assert b.saved() == sorted({"Home", ends_on})           # an unproven one does not stay
    b.start()
    assert not b.svc.wifi.unfinished                        # and only once


def test_power_cut_before_anything_was_touched(box):
    b = box()
    b.svc.handle({"action": "wifi_use", "uuid": b.uuid("Work"), "stay": False})
    b.start()
    b.nm.asked.clear()
    b.svc.wifi.recover()
    assert "Nothing was changed" in b.view()["change"]["words"] and b.nm.asked[0][-2:] == [
        "device", "status"]


def test_the_service_finishes_a_change_at_its_start_and_then_serves(box, tmp_path):
    b = box()
    b.svc.handle({"action": "wifi_use", "uuid": b.uuid("Work"), "stay": False})
    b.start()
    b.svc._spawn = lambda fn, *a: fn(*a)
    b.svc.stop()
    b.svc.run(socket_path=str(tmp_path / "p.sock"))
    assert not b.svc.wifi.unfinished and b.svc._radio.acquire(blocking=False)


def test_a_damaged_state_file_is_an_empty_one(box):
    b = box()
    b.look()
    for text in ("", "{", "[]", '{"looked_at": 5}', '{"networks": 3, "looked_at": 1}'):
        W.state_file(b.cfg).write_text(text)
        b.start()
        assert b.view()["looked_at"] is None and b.look()["ok"]


@pytest.mark.parametrize("change", [5, "x", [1], {}, {"state": "trying"}, {"id": "1", "state": 3}])
def test_a_damaged_change_does_not_stop_the_service(box, tmp_path, change):
    """It would not start again, and with it the setup hotspot would be gone."""
    b = box()
    W.state_file(b.cfg).parent.mkdir(parents=True, exist_ok=True)
    W.state_file(b.cfg).write_text(json.dumps(
        {"looked_at": None, "networks": [], "change": change, "notes": {}}))
    b.start()
    b.svc._spawn = lambda fn, *a: fn(*a)
    b.svc.stop()
    b.svc.run(socket_path=str(tmp_path / "p.sock"))
    assert b.view()["change"] is None and b.use(b.uuid("Work"))["result"] == "ok"


def test_the_outcome_can_be_read_after_a_restart(box):
    b = box()
    b.use(ssid="Cafe", password="a-typing-mistake")
    b.look()
    before = b.view()
    b.start()
    assert b.view() == before and b.use(b.uuid("Work"))["id"] == 2


def test_a_crash_ends_the_change_and_frees_the_radio(box, caplog):
    b = box()

    def join(*a, **k):
        raise ValueError(f"cannot run {a}")                 # the password is in there

    b.be.join = join
    change = b.use(ssid="Cafe", password="plum-tea-otter-9")
    assert change["result"] == "error" and b.on() == "Home" and not b.svc.monitor._paused
    assert "ValueError" in caplog.text and "plum-tea-otter-9" not in caplog.text
    assert b.look()["ok"]


# ── nmcli ──────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("said,state,why", [
    ("Error: Connection activation failed: Secrets were required, but not provided.", "",
     "password"),
    ("Error: Connection activation failed: 802.1X supplicant took too long to authenticate", "",
     "password"),
    ("Error: Failed to add/activate new connection: 802-11-wireless-security.psk: property is "
     "invalid", "", "password"),
    ("Error: No network with SSID 'Secrets of DHCP client' found.", "", "gone"),
    ("Error: Connection activation failed: The Wi-Fi network could not be found", "", "gone"),
    ("Error: Connection activation failed: IP configuration could not be reserved (no available "
     "address, timeout, etc.)", "", "address"),
    ("Error: Timeout 30 sec expired.", "connecting (getting IP configuration)", "address"),
    ("Error: Timeout 30 sec expired.", "connecting (need authentication)", "password"),
    ("Error: Timeout 30 sec expired.", "disconnected", ""),
    ("Error: Connection activation failed: Unknown error", "", "")])
def test_why_a_network_could_not_be_joined(said, state, why):
    assert why_not_joined(said, state) == why


def test_commands_to_networkmanager(monkeypatch):
    asked = []
    be = WifiBackend(lambda: {})
    monkeypatch.setattr(be, "_nmcli", lambda args, timeout=20.0: asked.append(args)
                        or subprocess.CompletedProcess(args, 0, "", ""))
    be.activate("u-home", "wlan0", 30)
    be.forget("u-new")
    be.heard("wlan0")
    assert be.leave("wlan2")
    assert asked == [
        ["--wait", "30", "connection", "up", "uuid", "u-home", "ifname", "wlan0"],
        ["connection", "delete", "uuid", "u-new"],
        ["-t", "-f", "SSID,SIGNAL,SECURITY,IN-USE,FREQ", "dev", "wifi", "list", "ifname", "wlan0",
         "--rescan", "no"], ["device", "disconnect", "wlan2"]]
    assert be.saved_wifi("wlan0") == [] and be.profiles() == set()


def test_an_address_of_the_link_alone_is_none(monkeypatch):
    be = WifiBackend(lambda: {})
    monkeypatch.setattr(N, "_own_addresses", lambda: {"fe80::1": "wlan0", "192.0.2.5": "eth0"})
    assert be.has_address("eth0") and not be.has_address("wlan0")

    def fails():
        raise OSError

    monkeypatch.setattr(N, "_own_addresses", fails)
    assert be.has_address("wlan0")                          # unsure: do not call it a failure


# ── the dashboard's and the panel's side, over a real socket ───────────────────
@pytest.fixture
def served(tmp_path, monkeypatch):
    """The whole service, with MockBackend, on a socket in a temporary folder."""
    from core import provisioning as P
    from core.config import Config
    monkeypatch.setattr(W.iface_mod, "wifi_adapters", lambda: {"wlan0": {"usb": False}})
    be = MockBackend(client_links={"wlan0": "u-home"}, route="wlan0", saved=[
        {"uuid": "u-home", "ssid": "Home", "hidden": False, "key": "wpa-psk"},
        {"uuid": "u-work", "ssid": "Work", "hidden": False, "key": "wpa-psk"}],
        scan_networks=[{"ssid": "Home", "signal": 70, "security": "WPA2", "in_use": True},
                       {"ssid": "Work", "signal": 50, "security": "WPA2", "in_use": False}])
    svc = ProvisioningService(Config(root=tmp_path), backend=be,
                              settings_fn=lambda: dict(P.DEFAULTS))
    svc.wifi._sleep = lambda s: None
    sock = str(tmp_path / "p.sock")
    t = threading.Thread(target=svc.run, args=(sock,), kwargs={"poll_interval": 0.05})
    t.start()
    while not W.state(sock)["ok"]:
        pass
    yield sock, be
    svc.stop()
    t.join(10)


def _outcome(sock, change_id):
    for _ in range(500):
        seen = W.state(sock)
        if seen["change"]["id"] == change_id and seen["change"]["state"] == "done" \
                and not seen["busy"]:            # it takes the next request only then
            return seen
        threading.Event().wait(0.01)
    raise AssertionError("no outcome")


def test_the_client_side_against_the_service(served):
    sock, be = served
    seen = W.state(sock)
    assert set(seen) == {"ok", "error", "old", "iface", "now", "networks", "looked_at", "busy",
                         "blocked", "change"}
    assert seen["now"] == {"ssid": "Home", "uuid": "u-home", "signal": 70}
    assert W.look(sock)["state"] == "looking"
    while W.state(sock)["busy"]:
        pass
    answer = W.use("u-work", socket_path=sock)
    assert answer["ok"] and answer["state"] == "changing"
    seen = _outcome(sock, answer["id"])
    assert seen["change"]["result"] == "ok" and seen["now"]["ssid"] == "Work"
    be.join_results = [JoinResult(rc=4, reason="no", why="password")]
    answer = W.use(ssid="Cafe", password="plum-tea-otter", socket_path=sock)
    seen = _outcome(sock, answer["id"])
    assert (seen["change"]["result"], seen["change"]["back"]) == ("password", None)
    assert W.use(ssid="Cafe", password="short", socket_path=sock)["error"].startswith("A Wi-Fi")
    assert "ap_up" not in be.names() and "ap_down" not in be.names()    # the switch is off


def test_an_older_service_and_none_at_all(tmp_path, monkeypatch):
    sock, stop = str(tmp_path / "old.sock"), threading.Event()
    nothing = W.state(str(tmp_path / "none.sock"))
    assert not nothing["ok"] and not nothing["old"] and nothing["blocked"] == W.SILENT
    assert (nothing["networks"], nothing["now"], nothing["change"]) == ([], None, None)
    # what validate_request says in a service from before
    monkeypatch.setattr(ipc, "ACTIONS", frozenset({"status", "rescan", "join", "ping"}))
    t = threading.Thread(target=ipc.serve, args=(sock, lambda r: {}),
                         kwargs={"stop_event": stop}, daemon=True)
    t.start()
    while not ipc.send_request(sock, {"action": "ping"}, timeout=5)["ok"]:
        pass
    monkeypatch.setenv("SENTINEL_PROV_SOCKET", sock)
    for answer in (W.state(), W.look(), W.use("u-home")):
        assert not answer["ok"] and answer["old"] and "restarted once" in answer["error"]
    stop.set()
    t.join(5)
