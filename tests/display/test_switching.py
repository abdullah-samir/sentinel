# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The two master switches: the real save functions, on settings in a temporary folder,
with made-up adapters and networks. And what the question says before one moves."""
from __future__ import annotations

import errno
import logging
import os
import re
import sys
from dataclasses import replace

import pytest

from core import mgmt_ap, provisioning
from dashboard import provisioning_discovery as discovery
from display import actions, overlays
from display.actions import WHERE, Answer, NoCode, question
from display.gfx import NBSP, wrap
from display.model import ABSENT, IN_USE, Model
from display.preview_alarms import with_radio
from tests.display.fakes import MGMT, MODEL, SETUP, Rig

SECRET = "orange-Tractor-4711"
MACS = {"wlan0": "02:00:00:00:00:0a", "wlan1": "02:00:00:00:00:0b"}
RUNNING = {unit: {"installed": True, "active": True} for unit in actions.UNITS.values()}


def adapters(**macs):
    return {name: {"exists": True, "ap_capable": True, "reserved_reason": "", "mac": mac}
            for name, mac in macs.items()}


@pytest.fixture
def lab(config, monkeypatch):
    """Both hotspots set up and off, wlan1 free for the management hotspot. ``lab`` holds
    what the discovery finds; the tests change it."""
    lab = {"adapters": adapters(**MACS), "shared": [], "uplink": "eth0", "asked": []}

    def settings_discovery(config=None, exclude_names=()):
        lab["asked"].append(list(exclude_names))
        return dict(lab["adapters"]), list(lab["shared"])
    monkeypatch.setattr(discovery, "settings_discovery", settings_discovery)
    monkeypatch.setattr(actions, "default_route_iface", lambda: lab["uplink"])
    info = lab["adapters"]
    assert provisioning.save_provisioning(config, {
        "ap_ssid": "Lab-Setup", "ap_password": SECRET, "ap_ifname": "wlan0",
        "grace_seconds": 60}, iface_info=info)[0]
    assert mgmt_ap.save_mgmt_ap(config, {
        "mgmt_ap_ssid": "Lab-Panel", "mgmt_ap_password": SECRET, "mgmt_ap_ifname": "wlan1",
        "share_internet": True}, iface_info=info)[0]
    return lab


def saved(config):
    return {"provisioning": provisioning.load_provisioning(config),
            "mgmt": mgmt_ap.load_mgmt_ap(config)}


KEY = {"provisioning": "provisioning_enabled", "mgmt": "mgmt_ap_enabled"}


# --------------------------------------------------------------------------- #
# switching
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("which", KEY)
def test_on_and_off_change_the_switch_and_nothing_else(config, lab, which):
    before = saved(config)
    for state in (True, False, True):
        assert actions.switch(config, which, state).ok
        before[which][KEY[which]] = state
        assert saved(config) == before


@pytest.mark.parametrize("which", KEY)
def test_the_checks_are_those_of_the_dashboards_route(config, lab, monkeypatch, which):
    """Post the settings page's form and use the panel's switch: the save function gets the
    same facts from both. A check that is added to a route and not here fails this."""
    from fastapi.testclient import TestClient
    from dashboard import app as app_mod
    from dashboard.auth import hash_password
    from dashboard.config import DashConfig
    module, name = {"provisioning": (provisioning, "save_provisioning"),
                    "mgmt": (mgmt_ap, "save_mgmt_ap")}[which]
    lab["shared"] = ["10.99.0.0/24"]
    calls = []
    real = getattr(module, name)

    def save(config, updates, **facts):
        calls.append((updates, facts))
        return real(config, updates, **facts)
    monkeypatch.setattr(module, name, save)
    monkeypatch.setattr(app_mod, "default_route_iface", lambda: lab["uplink"])
    app = app_mod.create_app(config, DashConfig(
        user="admin", password_hash=hash_password("a-long-test-pass"), secret="s" * 32,
        readonly=False, path=config.root / "data" / "dashboard.json"))
    client = TestClient(app)
    csrf = client.get("/login").text.split('name="csrf" value="')[1].split('"')[0]
    client.post("/login", data={"username": "admin", "password": "a-long-test-pass",
                                "csrf": csrf}, follow_redirects=False)
    route = {"provisioning": "/settings/provisioning", "mgmt": "/settings/mgmt_ap"}[which]
    lab["asked"].clear()
    answer = client.post(route, data={"csrf": client.cookies.get("sentinel_csrf"),
                                      KEY[which]: "1"}, follow_redirects=False)
    assert answer.status_code == 303 and "invalid" not in answer.headers["location"]
    actions.switch(config, which, True)
    (_, by_route), (updates, by_panel) = calls
    assert by_panel == by_route
    assert set(by_panel) >= {"iface_info", "shared_subnets"}
    assert lab["asked"][0] == lab["asked"][1] and len(lab["asked"]) == 2
    assert updates == {KEY[which]: True}


# what the checks say to somebody at a keyboard. One of these on the screen means that the
# text of a check has changed: display/words.py (_PLAIN) has to learn the new one
SHOP_TALK = re.compile(r"default route|lockout|SSH|Errno|AP-capable|\bAP\b|clash|PSK|/2\d|"
                       r"reserved|Interface '")


def refused(config, which, words):
    """Switching on is refused with these words, it says where to put that right, and
    nothing changes."""
    before = saved(config)
    answer = actions.switch(config, which, True)
    assert not answer.ok and any(words in line for line in answer.lines), answer
    assert answer.lines[-1] == WHERE and not SHOP_TALK.search(" ".join(answer.lines)), answer
    assert saved(config) == before


def test_the_hotspot_may_not_take_the_uplink(config, lab):
    lab["uplink"] = "wlan1"
    refused(config, "mgmt", "uses this Wi-Fi adapter for its own network")


def test_the_two_hotspots_may_not_share_a_subnet(config, lab):
    address = saved(config)["provisioning"]["ap_ip"]
    assert mgmt_ap.save_mgmt_ap(config, {"mgmt_ap_ip": address})[0]     # allowed while off
    refused(config, "mgmt", "already uses its addresses")


@pytest.mark.parametrize("which", KEY)
def test_a_subnet_that_is_in_use_or_an_adapter_that_cannot(config, lab, which):
    lab["shared"] = ["10.42.0.0/16"]
    refused(config, which, "already uses its addresses")
    lab["shared"] = []
    for name in lab["adapters"]:
        lab["adapters"][name]["ap_capable"] = False
    refused(config, which, "cannot open a hotspot")
    lab["adapters"] = {}
    lab["adapters"].update(adapters(wlan9="02:00:00:00:00:99"))
    refused(config, which, "not plugged in")


def test_without_a_password_or_an_adapter(config, lab):
    provisioning.provisioning_path(config).unlink()             # nobody has set anything yet
    refused(config, "provisioning", "no password")
    mgmt_ap.mgmt_ap_path(config).unlink()
    refused(config, "mgmt", "No Wi-Fi adapter is chosen")


@pytest.mark.parametrize("which", KEY)
@pytest.mark.parametrize("number, words", [
    (errno.ENOSPC, "The disk is full, so nothing was saved."),
    (errno.EROFS, "The SD card takes no changes any more, so nothing was saved."),
    (errno.EACCES, "The settings file cannot be written, so nothing was saved.")])
def test_a_file_that_cannot_be_written_is_said_in_plain_words(config, lab, monkeypatch, which,
                                                              number, words):
    """And nobody is sent to the settings page, which could not save it either."""
    def broken(*args):
        raise OSError(number, os.strerror(number))
    monkeypatch.setattr(os, "replace", broken)
    assert actions.switch(config, which, True) == Answer(False, (words,))


@pytest.mark.parametrize("which", KEY)
def test_a_warning_of_the_checks_is_in_plain_words_as_well(config, lab, which):
    """With the reasons that the project itself gives for an adapter."""
    from core.state import InterfaceRegistry, self_link_reason
    name = {"provisioning": "wlan0", "mgmt": "wlan1"}[which]
    taken = InterfaceRegistry(config.root / "adapters.json")
    assert taken.claim(name, "20260314T140000_wireless_check_0a1b2c", label="Wireless check")[0]
    after = {"provisioning": "needs another free adapter",
             "mgmt": "opens only when that is gone"}[which]
    for words, reason in (
            (after, self_link_reason(name, lambda: name, lambda: "")),              # its uplink
            (after, self_link_reason(name, lambda: "eth0", lambda: name)),          # SSH
            ("in use by Wireless check", taken.busy_reason(name)),
            ("another use", f"{name} has a second job")):
        assert reason
        lab["adapters"][name]["reserved_reason"] = reason
        answer = actions.switch(config, which, True)
        said = " ".join(answer.lines)
        assert answer.ok and words in said and name in said, said
        assert not SHOP_TALK.search(said) and "Choose" not in said, said    # it IS saved
        assert actions.switch(config, which, False).ok


@pytest.mark.parametrize("which", KEY)
def test_off_always_works(config, lab, which):
    """Also when every check would refuse: off is the safe direction."""
    assert actions.switch(config, which, True).ok
    lab.update(adapters={}, shared=["10.42.0.0/16"], uplink="wlan1")
    answer = actions.switch(config, which, False)
    assert answer == Answer(True) and saved(config)[which][KEY[which]] is False


@pytest.mark.parametrize("which", KEY)
@pytest.mark.parametrize("today", [
    {"wlan0": MACS["wlan1"], "wlan1": MACS["wlan0"]},   # the names changed places
    {"wlan0": "02:00:00:00:00:77", "wlan1": "02:00:00:00:00:78"},       # others have them
    {"wlan7": MACS["wlan0"], "wlan8": MACS["wlan1"]}])  # new names
@pytest.mark.parametrize("turn_on", [True, False])
def test_the_switch_never_moves_the_hotspot_to_another_adapter(config, lab, which, today,
                                                               turn_on):
    """wlan0, wlan1, ... are handed out anew at every start. The stored MAC says which
    adapter is meant, and a switch must not store another one."""
    mac_key = {"provisioning": "ap_iface_mac", "mgmt": "mgmt_ap_iface_mac"}[which]
    if not turn_on:
        assert actions.switch(config, which, True).ok
    before = saved(config)[which]
    assert before[mac_key] == MACS[{"provisioning": "wlan0", "mgmt": "wlan1"}[which]]
    lab["adapters"] = adapters(**today)
    actions.switch(config, which, turn_on)
    after = saved(config)[which]
    assert after[mac_key] == before[mac_key]


def test_an_error_in_a_check_is_a_refusal(config, lab, monkeypatch, caplog):
    def broken(*args, **kwargs):
        raise OSError(f"nmcli said {SECRET}")
    monkeypatch.setattr(discovery, "settings_discovery", broken)
    before = saved(config)
    answer = actions.switch(config, "mgmt", True)
    assert not answer.ok and "OSError" in answer.lines[0] and SECRET not in str(answer)
    assert saved(config) == before and SECRET not in caplog.text


@pytest.mark.parametrize("which", KEY)
@pytest.mark.parametrize("state", [True, False])
def test_read_only_changes_nothing(config, lab, which, state):
    before = saved(config)
    assert not actions.switch(config, which, state, readonly=True).ok
    assert saved(config) == before and lab["asked"] == []


@pytest.mark.parametrize("value, readonly", [
    (None, False), ("", False), ("0", False), ("no", False), ("False", False),
    ("1", True), ("yes", True), ("ture", True), ("readonly", True)])
def test_a_typing_mistake_does_not_unlock_the_switches(monkeypatch, value, readonly):
    monkeypatch.delenv(actions.READONLY_SETTING, raising=False)
    if value is not None:
        monkeypatch.setenv(actions.READONLY_SETTING, value)
    assert actions.readonly_from_env() is readonly


# --------------------------------------------------------------------------- #
# from the key to the file
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("which, page", [("provisioning", "provisioning"), ("mgmt", "hotspot")])
def test_from_the_key_to_the_file_both_ways(config, lab, which, page):
    model = replace(MODEL, units=RUNNING, provisioning=replace(SETUP, on=False, label="OFF"),
                    mgmt=replace(MGMT, on=False, label="OFF"))
    rig = Rig(config, model).begin()
    rig.go(page)
    for state in (True, False):
        rig.tap("ok")
        assert rig.app.overlay.question.turn_on is state
        rig.down("ok")
        rig.wait(1.6)
        rig.up("ok")
        assert saved(config)[which][KEY[which]] is not state    # the worker has not run yet
        rig.wait(8)                                             # a slow check
        assert rig.app.model().job.what == which
        rig.facts.on_refresh = lambda: setattr(rig.facts, "value", replace(
            rig.facts.value, **{which: replace(rig.facts.value.hotspot(which), on=saved(
                config)[which][KEY[which]])}))
        rig.finish_job()
        assert saved(config)[which][KEY[which]] is state
        assert rig.app.model().job is None and rig.overlay == ""
        assert rig.app.model().hotspot(which).on is state


@pytest.mark.parametrize("which, page", [("provisioning", "provisioning"), ("mgmt", "hotspot")])
@pytest.mark.parametrize("other", ["left", "right", "up", "down"])
@pytest.mark.parametrize("after", [.2, .7, 1.2, 1.45])
def test_a_change_of_mind_during_the_hold_leaves_the_file_alone(config, lab, which, page, other,
                                                                after):
    """OK is down and the bar fills; then LEFT, which says "cancel", or any other key. OK
    stays down long after the time that confirms."""
    assert actions.switch(config, which, True).ok
    before = saved(config)
    rig = Rig(config, replace(MODEL, units=RUNNING, online=False)).begin()
    rig.go(page).tap("ok")
    assert rig.app.overlay.question.turn_on is False
    rig.down("ok")
    rig.wait(after)
    rig.down(other)
    rig.wait(3)
    rig.up(other)
    rig.up("ok")
    rig.wait(1)
    assert not rig.jobs and saved(config) == before
    assert rig.overlay == ("" if other == "left" else "Dialog")


def test_a_warning_is_shown_when_switching_on_only(config, lab):
    lab["adapters"]["wlan1"]["reserved_reason"] = "used for listening"
    rig = Rig(config, replace(MODEL, mgmt=replace(MGMT, on=False, label="OFF"))).begin()
    rig.app.do_switch("mgmt", True)
    rig.finish_job()
    assert rig.overlay == "Message" and "used for listening" in rig.app.overlay.texts[0]
    rig.wait(.1)
    rig.tap("ok")
    rig.app.do_switch("mgmt", False)
    rig.finish_job()
    assert rig.overlay == ""


# --------------------------------------------------------------------------- #
# what the question says
# --------------------------------------------------------------------------- #
OFF = {"provisioning": replace(SETUP, on=False, label="OFF", level="off"),
       "mgmt": replace(MGMT, on=False, label="OFF", level="off", clients=None)}


ON = {"provisioning": SETUP, "mgmt": MGMT}


def says(which, **facts):
    """The question, and all that it says: the warning, then the text."""
    q = question(which, replace(MODEL, **{"units": RUNNING, **facts}))
    return q, " ".join((q.warning, *q.text)).replace(NBSP, " ").strip()


@pytest.mark.parametrize("which", KEY)
@pytest.mark.parametrize("clients, words", [
    (None, "Phones on it lose access."), (0, "Nobody is connected"),
    (1, "1 device loses access."), (4, "4 devices lose access.")])
def test_switching_off_a_hotspot_that_is_up(which, clients, words):
    q, text = says(which, **{which: replace(ON[which], label="HOTSPOT UP", clients=clients)})
    assert not q.turn_on and not q.blocked and not q.warning
    assert text.startswith("Stops the hotspot.") and words in text


@pytest.mark.parametrize("size", [12, 11, 10])
def test_a_number_stays_beside_what_it_counts(size):
    """Not "... 2" at the end of one line and "devices" at the start of the next."""
    for q in (says("mgmt", mgmt=replace(MGMT, clients=2))[0],
              says("provisioning", provisioning=OFF["provisioning"])[0]):
        for width in range(60, 117):
            assert not any(line[-1].isdigit() for line in wrap(q.text[0], width, "text", size))


def test_switching_off_the_last_way_in_is_a_warning():
    """Not one more sentence in the same grey as the others."""
    assert "cable" in says("mgmt", online=False)[0].warning
    assert "cable" in says("provisioning", online=False,
                           mgmt=replace(MGMT, label="NO HOTSPOT"))[0].warning
    assert not says("provisioning", online=False)[0].warning            # the other is up
    assert not says("mgmt")[0].warning


@pytest.mark.parametrize("label", ["NO HOTSPOT", "ON, BUT NOT INSTALLED"])
def test_switching_off_what_is_certainly_not_on_the_air(label):
    assert "no longer open a hotspot" in says("provisioning")[1]        # READY: it waits
    assert "no longer open a hotspot" in says("provisioning", provisioning=replace(
        SETUP, label=label))[1]
    assert "not on the air" in says("mgmt", mgmt=replace(MGMT, label=label, clients=None))[1]


@pytest.mark.parametrize("which", KEY)
@pytest.mark.parametrize("label", ["", "ON, STATE UNKNOWN", "ON, NOT ANSWERING",
                                   "ON, BUT NOT RUNNING", "A WORD OF TOMORROW"])
def test_what_is_not_known_is_not_stated_as_a_fact(which, label):
    """The status file is empty, or systemd did not answer in time: there may well be
    somebody on that hotspot."""
    q, text = says(which, **{which: replace(ON[which], label=label, clients=None)})
    assert "not known" in text and "lose access" in text and "not on the air" not in text
    assert not q.blocked


def test_a_hotspot_that_pauses_to_try_a_network_is_not_called_off_the_air():
    _, text = says("provisioning", provisioning=replace(SETUP, label="HOTSPOT PAUSED"))
    assert "paused for a moment" in text and "will not come back" in text


def test_switching_on_says_when_the_hotspot_opens():
    q, text = says("provisioning", provisioning=OFF["provisioning"])
    assert q.turn_on and "45 s" in text and "opens the hotspot Lab-Setup" in text
    _, text = says("provisioning", provisioning=OFF["provisioning"], online=False)
    assert "In about 45 s it opens" in text
    _, text = says("mgmt", mgmt=OFF["mgmt"])
    assert "opens on wlan1" in text and "internet" not in text
    assert "internet" in says("mgmt", mgmt=replace(OFF["mgmt"], share=True))[1]


def test_a_default_route_is_no_promise_that_nothing_happens():
    """The service asks the internet, not the routing table. Behind a router that has lost
    its line, or a login page, the hotspot opens although the Pi "has a network"."""
    _, text = says("provisioning", provisioning=OFF["provisioning"], online=True)
    assert "If the internet cannot be reached" in text and "Nothing changes" not in text


@pytest.mark.parametrize("which", KEY)
def test_an_adapter_in_use_is_a_warning_and_no_promise(which):
    q, text = says(which, **{which: replace(OFF[which], adapter_note=IN_USE)})
    assert not q.blocked and OFF[which].adapter in q.warning and "refused" in q.warning
    assert not says(which, **{which: OFF[which]})[0].warning


@pytest.mark.parametrize("which", KEY)
def test_an_adapter_that_a_radio_feature_has_borrowed_comes_back(which):
    busy = with_radio(MODEL, {"find": {"active": True, "source": "adapter"}}).radio
    used = {which: replace(OFF[which], adapter_note=IN_USE)}
    q, _ = says(which, radio=busy, **used)
    assert not q.blocked and q.warning == (
        "The USB adapter is lent to Find it now. It gives it back for the hotspot, which can take "
        "half a minute.")
    assert not says(which, radio=busy, **{which: OFF[which]})[0].warning      # another adapter
    assert "refused" in says(which, radio=with_radio(MODEL).radio, **used)[0].warning


@pytest.mark.parametrize("which", KEY)
@pytest.mark.parametrize("units, words", [
    ({}, "not known whether its service runs"),
    ({"another.service": {}}, "until its service is installed"),
    ({unit: {"installed": True, "active": False} for unit in RUNNING},
     "until its service runs")])
def test_switching_on_without_a_service_says_that_nothing_happens(which, units, words):
    q, text = says(which, units=units, **{which: OFF[which]})
    assert not q.blocked and words in text


@pytest.mark.parametrize("which", KEY)
@pytest.mark.parametrize("change, words", [
    ({"password_set": False}, "no password"), ({"adapter": ""}, "No Wi-Fi adapter"),
    ({"adapter_note": ABSENT}, "not plugged in")])
def test_what_is_known_to_be_missing_is_not_even_asked(config, which, change, words):
    m = replace(MODEL, units=RUNNING, **{which: replace(OFF[which], **change)})
    q = question(which, m)
    assert q.blocked and words in q.text[0] and WHERE in q.text and "opens" not in str(q.text)
    rig = Rig(config, m).begin()
    rig.app.ask_switch(which)
    rig.wait(.1)
    rig.down("ok")                                      # closes it, and holding does nothing
    rig.wait(3)
    assert not rig.jobs and rig.overlay == ""


def test_nothing_is_asked_about_a_switch_that_was_not_read_yet():
    assert question("mgmt", Model()).blocked


# --------------------------------------------------------------------------- #
# the password
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("which", KEY)
def test_the_join_code_holds_what_a_phone_needs(config, lab, which):
    with pytest.raises(NoCode, match="on and has a password"):          # off
        actions.join_code(config, which)
    assert actions.switch(config, which, True).ok
    code = actions.join_code(config, which)
    import segno.helpers
    expected = segno.helpers.make_wifi(ssid=code.ssid, password=SECRET, security="WPA")
    assert code.rows == tuple(tuple(bool(v) for v in row) for row in expected.matrix)


@pytest.mark.parametrize("which", KEY)
def test_there_is_no_code_without_all_that_a_phone_needs(config, monkeypatch, which):
    stored, whole = {}, {"provisioning_enabled": True, "mgmt_ap_enabled": True, "ap_ssid": "Lab",
                         "mgmt_ap_ssid": "Lab", "ap_password": SECRET, "mgmt_ap_password": SECRET}
    monkeypatch.setattr(provisioning, "load_provisioning", lambda config: stored)
    monkeypatch.setattr(mgmt_ap, "load_mgmt_ap", lambda config: stored)
    with pytest.raises(NoCode):
        actions.join_code(config, which)
    stored.update(whole)
    assert actions.join_code(config, which).ssid == "Lab"
    for part in ("enabled", "ssid", "password"):
        stored.update(whole)
        stored.update({key: None for key in whole if key.endswith(part)})
        with pytest.raises(NoCode):
            actions.join_code(config, which)


def test_without_the_qr_library_the_screen_says_so(config, lab, monkeypatch):
    """One feature less, and a way to do without it."""
    assert actions.switch(config, "mgmt", True).ok
    for name in ("segno", "segno.helpers"):
        monkeypatch.setitem(sys.modules, name, None)
    rig = Rig(config).begin()
    rig.app.show_code("mgmt")
    text = " ".join(rig.app.overlay.texts)
    assert rig.overlay == "Message" and "segno" in text and "type its password" in text


def test_a_hidden_network_is_marked_as_hidden(config, lab):
    assert provisioning.save_provisioning(config, {"ap_hidden": True,
                                                   "provisioning_enabled": True})[0]
    import segno.helpers
    expected = segno.helpers.make_wifi(ssid="Lab-Setup", password=SECRET, security="WPA",
                                       hidden=True)
    assert actions.join_code(config, "provisioning").rows == tuple(
        tuple(bool(v) for v in row) for row in expected.matrix)


def test_the_password_appears_nowhere(config, lab, monkeypatch, caplog):
    """Not in a log at any level, a message, the model, a repr, or a text on a picture."""
    from display import facts as facts_mod
    from display.facts import Facts
    from display.gfx import Canvas
    from display.pages import discover
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(facts_mod, "read_status", lambda facts: {"status": {}, "units": {}})
    texts = []
    note = Canvas._note
    monkeypatch.setattr(Canvas, "_note", lambda self, what, a, b: (
        texts.append(what), note(self, what, a, b)))
    # a check that quotes the password, which none does today
    real = mgmt_ap.validate_settings
    monkeypatch.setattr(mgmt_ap, "validate_settings", lambda s, **k: (
        [f"bad: {s['mgmt_ap_password']}"] if s["mgmt_ap_enabled"] else [], real(s, **k)[1]))
    answer = actions.switch(config, "mgmt", True)
    assert not answer.ok and "bad: ***" in answer.lines and WHERE in answer.lines
    assert actions.switch(config, "provisioning", True).ok

    facts = Facts(config, sources=[s for s in facts_mod.SOURCES
                                   if s.name in ("switches", "network", "health", "scan")])
    facts.refresh("switches", "network", "health", "scan")
    model = replace(facts.model(), ready=True)
    assert model.provisioning.password_set and model.provisioning.on
    rig = Rig(config, model).begin()
    for _ in discover():
        rig.tap("down", "up", "ok", "left", "right", "right")
    rig.app.open(overlays.Message("Not changed", answer.lines))
    rig.app.step()
    code = actions.join_code(config, "provisioning")
    import segno.helpers

    def broken(**network):
        raise ValueError(f"cannot code {network}")
    monkeypatch.setattr(segno.helpers, "make_wifi", broken)
    with pytest.raises(NoCode) as why:
        actions.join_code(config, "provisioning")
    texts.append(repr(why.value))
    assert "ValueError" in caplog.text and "ValueError" in str(why.value)
    rig.app.show_code("provisioning")
    rig.app.step()
    everything = "\n".join([caplog.text, repr(model), repr(answer), repr(code), str(code),
                            repr(vars(rig.app)), *texts])
    assert "Lab-Setup" in everything and len(texts) > 200
    assert SECRET not in everything
