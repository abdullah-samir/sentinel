# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The settings page tells what the two hotspot switches amount to on this Pi: whether a
service acts on them, and why there is no hotspot. systemd, nmcli and the root service
are stand-ins; nothing real is asked."""
from __future__ import annotations

import inspect
import re
import subprocess
from pathlib import Path

import pytest
from jinja2 import ChoiceLoader, DictLoader, Environment, FileSystemLoader

import core.state as cstate
from core import mgmt_ap as M
from core import provisioning as P
from core import provisioning_state as pstate
from core.config import Config
from dashboard import cli as dash_cli
from dashboard import health
from dashboard import provisioning_discovery as PD

PSK = "plum-tea-otter"
OK = {"installed": True, "active": True, "at_boot": True, "listen": ""}
GONE = {"installed": False, "active": False, "at_boot": False, "listen": ""}


@pytest.fixture
def cfg(tmp_path):
    c = Config(root=tmp_path)
    (tmp_path / "data" / "state").mkdir(parents=True)
    return c


@pytest.fixture
def pi(monkeypatch):
    """A Pi where everything is in order; tests break one thing at a time."""
    class Pi:
        units = {PD.PROV_UNIT: OK, PD.PORTAL_UNIT: OK, PD.MGMT_UNIT: OK,
                 PD.MGMT_PROXY_UNIT: dict(OK, listen="10.42.1.1:8000")}
        answer = {"ok": True, "phase": {"phase": "idle"}}
        port80 = False
        connections = ["lo", "Home"]            # what NetworkManager has up

    def nmcli(args, timeout=5.0):
        assert args == ["-f", "NAME", "connection", "show", "--active"]
        return list(Pi.connections)
    monkeypatch.setattr(PD, "_nmcli", nmcli)
    monkeypatch.setattr(PD, "unit_states", lambda: dict(Pi.units))
    monkeypatch.setattr(PD.ipc, "send_request", lambda path, req, timeout: dict(Pi.answer))
    monkeypatch.setattr(PD, "port80_taken", lambda: Pi.port80)
    Pi.units = dict(Pi.units)
    return Pi


def _prov_on(cfg):
    ok, errors, _, _ = P.save_provisioning(cfg, {"provisioning_enabled": True,
                                                 "ap_password": PSK})
    assert ok, errors


def _mgmt_on(cfg):
    ok, errors, _, _ = M.save_mgmt_ap(cfg, {"mgmt_ap_enabled": True, "mgmt_ap_ifname": "wlan1",
                                            "mgmt_ap_password": PSK})
    assert ok, errors


def test_off_is_off_and_nobody_is_asked(cfg, monkeypatch):
    for ask in ("unit_states", "_nmcli"):
        monkeypatch.setattr(PD, ask, lambda *a: pytest.fail("asked while both are off"))
    st = PD.service_status(cfg)
    assert [st[k]["label"] for k in ("provisioning", "mgmt")] == ["OFF", "OFF"]


def test_switch_without_a_service_is_not_called_on(cfg, pi):
    """The reported case: ON in Settings, no unit installed."""
    _prov_on(cfg)
    pi.units[PD.PROV_UNIT] = GONE
    st = PD.service_status(cfg)["provisioning"]
    assert st["level"] == "warn" and "NOT INSTALLED" in st["label"]
    assert "not installed" in st["notes"][0] and PD.PROV_UNIT in st["notes"][0]


def test_ready_only_when_everything_is(cfg, pi):
    _prov_on(cfg)
    assert PD.service_status(cfg)["provisioning"] == {"label": "READY", "level": "ok",
                                                      "notes": [], "iface": ""}
    breaks = [
        (lambda: pi.units.update({PD.PROV_UNIT: dict(OK, active=False)}), "not running"),
        (lambda: pi.units.update({PD.PORTAL_UNIT: dict(OK, at_boot=False)}), "after a reboot"),
        (lambda: pi.units.update({PD.PORTAL_UNIT: GONE}), "setup page is missing"),
        (lambda: setattr(pi, "port80", True), "port 80"),
        (lambda: setattr(pi, "answer", {"ok": False, "error": "Permission denied"}),
         "Permission denied"),
        (lambda: setattr(pi, "answer", {"ok": True, "phase": {
            "phase": "no_hotspot", "detail": "wlan0 is busy"}}), "wlan0 is busy"),
    ]
    units = dict(pi.units)
    for break_it, text in breaks:
        break_it()
        st = PD.service_status(cfg)["provisioning"]
        assert st["level"] == "warn" and text in " ".join(st["notes"]), text
        pi.units.update(units)
        pi.port80, pi.answer = False, {"ok": True, "phase": {"phase": "idle"}}


def test_hotspot_that_is_up_or_only_pauses_is_no_trouble(cfg, pi):
    _prov_on(cfg)
    for phase, label in (("ap_up", "HOTSPOT UP"), ("retrying", "HOTSPOT PAUSED")):
        pi.answer = {"ok": True, "phase": {"phase": phase}}
        assert PD.service_status(cfg)["provisioning"] == {"label": label, "level": "ok",
                                                          "notes": [], "iface": ""}


def _notes(cfg, which="provisioning"):
    return " ".join(PD.service_status(cfg)[which]["notes"])


def test_an_enabled_setup_page_starts_the_hotspot_service_again(cfg, pi):
    """Its unit wants the service, so taking only that one out of the boot changes nothing."""
    units = Path(PD.__file__).parents[1] / "deploy" / "systemd"
    assert f"\nWants={PD.PROV_UNIT}\n" in (units / PD.PORTAL_UNIT).read_text("utf-8")
    _prov_on(cfg)
    for running in (True, False):
        pi.units[PD.PROV_UNIT] = dict(OK, at_boot=False, active=running)
        pi.units[PD.PORTAL_UNIT] = OK
        said = _notes(cfg)
        assert "whenever the Pi starts" in said and "disable both" in said, running
        assert "gone after a reboot" not in said
        pi.units[PD.PORTAL_UNIT] = dict(OK, at_boot=False)
        assert "disable both" not in _notes(cfg)
    pi.units[PD.PROV_UNIT] = dict(OK, at_boot=False)
    assert f"{PD.PROV_UNIT} is not enabled, so it will be gone after a reboot." in _notes(cfg)


def test_who_gets_port_80_after_a_restart(cfg, pi):
    """The setup page does not wait for lighttpd at the start of the Pi. It is usually the
    first, and then lighttpd does not start."""
    _prov_on(cfg)
    web = {"installed": True, "active": True, "at_boot": True, "listen": ""}
    pi.units[PD.WEB_UNIT], pi.port80 = web, True
    said = _notes(cfg)
    assert "the setup page cannot open" in said and "lighttpd does not start" in said
    assert "give it another port" in said and said.count(PD._NO_WEB) == 1
    # the other way round: the setup page has the port, and lighttpd has already failed
    pi.units[PD.WEB_UNIT], pi.port80 = dict(web, active=False), False
    said = _notes(cfg)
    assert "lighttpd does not start" in said and "cannot open" not in said
    # lighttpd on another port, or out of the boot: nothing to say about it
    for quiet in (web, dict(web, at_boot=False, active=False), GONE):
        pi.units[PD.WEB_UNIT] = quiet
        assert PD.service_status(cfg)["provisioning"]["level"] == "ok", quiet
    # some other web server: only what is known about it
    pi.units[PD.WEB_UNIT], pi.port80 = GONE, True
    assert "If it is an unused lighttpd" in _notes(cfg) and "does not start" not in _notes(cfg)


def test_the_adapter_is_named_while_the_hotspot_is_up(cfg, pi):
    """Another free adapter than the chosen one may carry it."""
    _prov_on(cfg)
    _mgmt_on(cfg)
    pi.answer = {"ok": True, "phase": {"phase": "ap_up", "detail": "AP on wlan2",
                                       "iface": "wlan2"}}
    M.set_status(cfg, "up", "on wlan1", iface="wlan1")
    st = PD.service_status(cfg)
    assert (st["provisioning"]["iface"], st["mgmt"]["iface"]) == ("wlan2", "wlan1")
    html = _page(cfg, hotspot_services=st)
    assert ">HOTSPOT UP on wlan2</span>" in html and ">HOTSPOT UP on wlan1</span>" in html
    assert [r["label"] for r in health.services(None, st)[2:4]] == \
        ["hotspot up on wlan2", "hotspot up on wlan1"]
    # not up: whatever the record still says about an adapter is old
    pi.answer = {"ok": True, "phase": {"phase": "retrying", "iface": "wlan2"}}
    M.set_status(cfg, "down", "wlan1 is busy", iface="wlan1")
    st = PD.service_status(cfg)
    assert (st["provisioning"]["iface"], st["mgmt"]["iface"]) == ("", "")
    # services from before they named it
    pi.answer = {"ok": True, "phase": {"phase": "ap_up", "detail": "AP on wlan2"}}
    assert ">HOTSPOT UP</span>" in _page(cfg, hotspot_services=PD.service_status(cfg))


@pytest.mark.parametrize("which", ["provisioning", "mgmt"])
def test_switched_off_but_still_on_the_air(cfg, pi, which):
    unit = {"provisioning": PD.PROV_UNIT, "mgmt": PD.MGMT_UNIT}[which]

    def says(state, iface="wlan1"):
        if which == "mgmt":
            M.set_status(cfg, state, "", iface=iface)
        else:
            pstate.set_phase(cfg, {"up": "ap_up"}.get(state, state), "", iface=iface)
        return PD.service_status(cfg)

    st = says("teardown_failed")
    row = st[which]
    assert (row["label"], row["level"], row["iface"]) == ("OFF, BUT STILL ON THE AIR", "warn",
                                                          "wlan1")
    assert "phones can still join it" in row["notes"][0] and "tries again" in row["notes"][0]
    # not the service: a new process of it can do no more than this one
    assert "restart the Pi" in row["notes"][0] and "systemctl" not in row["notes"][0]
    assert ">OFF, BUT STILL ON THE AIR on wlan1</span>" in _page(cfg, hotspot_services=st)
    shown = [r for r in health.services(None, st) if "still on the air" in r["label"]]
    assert len(shown) == 1 and shown[0]["level"] == "warn" and shown[0]["notes"]
    # just switched off: the service has not looked at the switch yet, and that is no trouble
    for state in ("up", "down", "off", "idle"):
        assert says(state)[which]["label"] == "OFF", state


@pytest.mark.parametrize("which, unit, profile, other", [
    ("provisioning", PD.PROV_UNIT, "sentinel-ap", "sentinel-mgmt-ap"),
    ("mgmt", PD.MGMT_UNIT, "sentinel-mgmt-ap", "sentinel-ap")])
@pytest.mark.parametrize("runs", [False, None])
def test_the_last_word_of_a_service_that_has_ended_can_be_an_old_one(cfg, pi, which, unit, profile,
                                                                     other, runs):
    """It may have been stopped with the hotspot on the air, or the Pi was restarted since.
    None: systemd does not say whether it runs."""
    pstate.set_phase(cfg, "teardown_failed", "", iface="wlan1")
    M.set_status(cfg, "teardown_failed", "", iface="wlan1")
    pi.units = {} if runs is None else {**pi.units, unit: dict(OK, active=runs)}
    pi.connections = ["lo", "Home", other]
    assert PD.service_status(cfg)[which] == {"label": "OFF", "level": "off", "notes": [],
                                             "iface": ""}
    for pi.connections in (["lo", profile], []):                # it is up; no answer
        row = PD.service_status(cfg)[which]
        assert (row["label"], row["iface"]) == ("OFF, BUT STILL ON THE AIR", "wlan1")
        assert "restart the Pi" in row["notes"][0] and "tries again" not in row["notes"][0]


@pytest.mark.parametrize("which", ["provisioning", "mgmt"])
def test_switched_on_and_an_old_hotspot_that_does_not_go_down(cfg, pi, which):
    """With new settings the old one has to go first. It is on the air, but as it was."""
    _prov_on(cfg)
    _mgmt_on(cfg)
    pi.answer = {"ok": True, "phase": {"phase": "teardown_failed", "iface": "wlan1"}}
    M.set_status(cfg, "teardown_failed", "", iface="wlan1")
    row = PD.service_status(cfg)[which]
    assert (row["label"], row["level"], row["iface"]) == ("HOTSPOT UP", "warn", "wlan1")
    assert "should have been taken down" in row["notes"][0] and "systemctl" not in row["notes"][0]


def test_blocked_test_address_is_offered_as_an_explanation(cfg, pi):
    """Nobody reads this page over the internet on a Pi that is offline."""
    _prov_on(cfg)
    pi.answer = {"ok": True, "phase": {"phase": "no_hotspot", "detail": "wlan0 is busy"}}
    assert "that address is blocked" in PD.service_status(cfg)["provisioning"]["notes"][0]


def test_management_hotspot_that_reaches_too_far_is_not_simply_up(cfg, pi):
    _mgmt_on(cfg)
    M.set_status(cfg, "up", "on wlan1", "its devices can use the Pi's internet link")
    st = PD.service_status(cfg)["mgmt"]
    assert (st["label"], st["level"]) == ("HOTSPOT UP", "warn")
    assert "is up, but its devices can use" in st["notes"][0]


def test_management_service_from_before_it_reported_is_not_called_down(cfg, pi):
    """It keeps running with its old code until it is restarted, hotspot and all."""
    _mgmt_on(cfg)
    st = PD.service_status(cfg)["mgmt"]
    assert st["label"] == "ON, STATE UNKNOWN" and st["level"] == "warn"
    assert f"systemctl restart {PD.MGMT_UNIT}" in st["notes"][0]


def test_management_hotspot_says_why_it_is_down(cfg, pi):
    _mgmt_on(cfg)
    M.set_status(cfg, "down", "wlan1 is busy")
    st = PD.service_status(cfg)["mgmt"]
    assert st["label"] == "NO HOTSPOT" and "wlan1 is busy" in st["notes"][0]
    M.set_status(cfg, "up", "on wlan1")
    assert PD.service_status(cfg)["mgmt"] == {"label": "HOTSPOT UP", "level": "ok", "notes": [],
                                              "iface": ""}


def test_a_dashboard_offered_elsewhere_is_said_with_the_line_to_add(cfg, pi):
    _mgmt_on(cfg)
    M.set_status(cfg, "up", "on wlan1", iface="wlan1")
    pi.units[PD.MGMT_PROXY_UNIT] = dict(OK, listen="10.42.9.1:8001 10.42.8.1:8001")
    said = _notes(cfg, "mgmt")
    assert "offered on 10.42.9.1:8001 and 10.42.8.1:8001, not on the hotspot's address " \
           "10.42.1.1." in said
    assert "ListenStream=10.42.1.1:8001" in said and PD.MGMT_PROXY_UNIT in said
    for fine in ("10.42.9.1:8000 10.42.1.1:8000", "0.0.0.0:8000", "[::]:8000", ""):
        pi.units[PD.MGMT_PROXY_UNIT] = dict(OK, listen=fine)
        assert _notes(cfg, "mgmt") == "", fine


@pytest.mark.parametrize("listen,ip,at", [
    ("10.42.1.1:8000", "10.42.1.1", "10.42.1.1:8000"),
    ("10.42.1.1:8000", "10.42.1.11", ""),
    ("10.42.1.10:8000", "10.42.1.1", ""),
    ("110.42.1.1:8000", "10.42.1.1", ""),
    ("10.42.1.1:8000 10.42.7.1:8001", "10.42.7.1", "10.42.7.1:8001"),
    ("0.0.0.0:8000", "10.42.7.1", "10.42.7.1:8000"),
    ("[::]:8000", "10.42.7.1", "10.42.7.1:8000"),
    ("127.0.0.1:8000", "10.42.7.1", ""),
    ("/run/some.sock", "10.42.7.1", ""),
    ("", "10.42.7.1", "")])
def test_where_a_hotspot_finds_the_dashboard(monkeypatch, listen, ip, at):
    monkeypatch.setattr(PD, "unit_states",
                        lambda: {PD.MGMT_PROXY_UNIT: dict(OK, listen=listen)})
    assert PD.offered_at(ip, PD.forwarder_addresses()) == at
    # one that does not run offers nothing, whatever its file says
    monkeypatch.setattr(PD, "unit_states",
                        lambda: {PD.MGMT_PROXY_UNIT: dict(OK, listen=listen, active=False)})
    assert PD.forwarder_addresses() == []
    monkeypatch.setattr(PD, "unit_states", lambda: {})
    assert PD.forwarder_addresses() == []


def test_a_failing_check_never_breaks_the_page(cfg, monkeypatch):
    _prov_on(cfg)
    monkeypatch.setattr(PD, "unit_states", lambda: 1 / 0)
    assert PD.service_status(cfg) == {}


def test_unit_states_are_parsed(monkeypatch):
    out = ("Id=sentinel-provisioning.service\nLoadState=not-found\nActiveState=inactive\n"
           "UnitFileState=\n\n"
           "Listen=10.42.1.1:8000 (Stream)\nListen=10.42.7.1:8000 (Stream)\n"
           "Id=sentinel-mgmt-proxy.socket\nLoadState=loaded\n"
           "ActiveState=active\nUnitFileState=enabled\n")
    asked = []
    monkeypatch.setattr(PD.subprocess, "run", lambda args, **k: asked.append(args)
                        or subprocess.CompletedProcess(args, 0, out, ""))
    st = PD.unit_states()
    assert st["sentinel-provisioning.service"] == GONE
    assert st["sentinel-mgmt-proxy.socket"] == dict(OK, listen="10.42.1.1:8000 10.42.7.1:8000")
    assert asked[0][:2] == ["systemctl", "show"]            # it asks and does nothing else


def test_port_80_conflict_is_seen(tmp_path):
    head = "  sl  local_address rem_address   st\n"
    tcp = tmp_path / "tcp"
    tcp.write_text(head + "   0: 01002A0A:0050 00000000:0000 0A\n"      # our own address
                        + "   1: 00000000:0016 00000000:0000 0A\n")
    assert PD.port80_taken(tmp_path) is False
    tcp.write_text(head + "   0: 00000000:0050 00000000:0000 0A\n")
    assert PD.port80_taken(tmp_path) is True


# ── adapters ────────────────────────────────────────────────────────────────────
def test_adapters_carry_identity_and_reservations(cfg, monkeypatch):
    def nmcli(args, timeout=5.0):
        if "status" in args:
            return ["wlan0:wifi:connected", "wlan1:wifi:disconnected", "eth0:ethernet:connected"]
        return ["WIFI-PROPERTIES.AP:yes"]
    monkeypatch.setattr(PD, "_nmcli", nmcli)
    monkeypatch.setattr(PD.iface_mod, "wifi_adapters", lambda: {
        "wlan1": {"mac": "02:00:00:00:00:0b", "driver": "dongle", "usb": True, "path": "1-1"}})
    monkeypatch.setattr(cstate, "self_link_reason",
                        lambda n: "carries the default route" if n == "wlan0" else "")
    cstate.get_interface_registry(cfg).claim("wlan1", "r1", label="Wi-Fi scan")
    got = PD.ap_capable_interfaces(cfg)
    assert set(got) == {"wlan0", "wlan1"}
    assert got["wlan1"]["mac"] == "02:00:00:00:00:0b" and got["wlan1"]["usb"] is True
    assert got["wlan0"]["mac"] == ""
    # both used to come back empty: the registry was built from the wrong argument
    assert "default route" in got["wlan0"]["reserved_reason"]
    assert "Wi-Fi scan" in got["wlan1"]["reserved_reason"]


# ── the page itself ─────────────────────────────────────────────────────────────
A, B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"


def _page(cfg, *, ifaces=None, busy=(), **ctx):
    templates = Path(PD.__file__).parent / "templates"
    env = Environment(autoescape=True, trim_blocks=True, lstrip_blocks=True, loader=ChoiceLoader([
        DictLoader({"base.html": "{% block content %}{% endblock %}"}),
        FileSystemLoader(str(templates))]))
    ifaces = ifaces or {}
    mgmt = M.redacted(M.load_mgmt_ap(cfg))
    rows = [{"iface": n, "mac": i["mac"], "selectable": n not in busy,
             "selected": n == mgmt["mgmt_ap_ifname"]} for n, i in ifaces.items()]
    return env.get_template("settings.html").render(
        prov=P.redacted(P.load_provisioning(cfg)), mgmt=mgmt, prov_ifaces=ifaces,
        mgmt_ifaces=rows, info={}, cfg={}, pins={}, discovery={}, csrf_token="t", **ctx)


def _section(html, name):
    return html.split(f'name="{name}"', 1)[1].split("</select>", 1)[0]


def _chosen(html, name):
    return [o.split('"', 1)[0] for o in _section(html, name).split('<option value="')[1:]
            if " selected" in o.split(">", 1)[0]]


def test_page_shows_the_service_state(cfg, pi):
    _prov_on(cfg)
    pi.units[PD.PROV_UNIT] = GONE
    html = _page(cfg, hotspot_services=PD.service_status(cfg))
    assert "ON, BUT NOT INSTALLED" in html and "nothing on this Pi acts on it" in html
    # without that answer the page claims no more than it knows
    html = _page(cfg)
    assert "SWITCHED ON" in html and "has to be installed and running" in html
    assert ">ON</span>" not in html


def test_page_hints_at_a_weak_stored_password(cfg):
    P.provisioning_path(cfg).write_text('{"ap_password": "24681357"}')
    html = _page(cfg)
    assert html.count('class="pw-weak"') == 1 and "24681357" not in html
    P.save_provisioning(cfg, {"ap_password": PSK})
    assert 'class="pw-weak"' not in _page(cfg)


def test_page_selects_the_adapter_and_not_the_name(cfg):
    def ifaces(**names):
        return {n: {"exists": True, "ap_capable": True, "reserved_reason": "", "mac": m,
                    "driver": "drv", "usb": True} for n, m in names.items()}
    P.save_provisioning(cfg, {"ap_ifname": "wlan0"}, iface_info=ifaces(wlan0=A, wlan1=B))
    M.save_mgmt_ap(cfg, {"mgmt_ap_ifname": "wlan1"}, iface_info=ifaces(wlan0=A, wlan1=B))
    html = _page(cfg, ifaces=ifaces(wlan0=B, wlan1=A))            # swapped by a reboot
    assert _chosen(html, "ap_ifname") == ["wlan1"]
    assert _chosen(html, "mgmt_ap_ifname") == ["wlan0"]
    html = _page(cfg, ifaces=ifaces(wlan0="02:00:00:00:00:0c", wlan1="02:00:00:00:00:0d"))
    assert _chosen(html, "ap_ifname") == [P.KEEP_SECRET]          # unplugged: keep, not adopt
    assert _chosen(html, "mgmt_ap_ifname") == [P.KEEP_SECRET]


@pytest.mark.parametrize("pinned", [True, False])
def test_adapter_that_carries_the_hotspot_stays_the_one_that_is_saved(cfg, pinned):
    """It is busy, with this very hotspot. A disabled option is not sent by a browser, so
    the choice could not be pinned to the adapter while the hotspot is on."""
    ifaces = {n: {"exists": True, "ap_capable": True, "reserved_reason": "", "mac": m,
                  "driver": "drv", "usb": True}
              for n, m in (("wlan1", A), ("wlan2", B))}
    M.save_mgmt_ap(cfg, {"mgmt_ap_ifname": "wlan2"}, iface_info=ifaces if pinned else None)
    html = _section(_page(cfg, ifaces=ifaces, busy=("wlan1", "wlan2")), "mgmt_ap_ifname")
    tags = {t.split('"', 1)[0]: t.split(">", 1)[0] for t in html.split('<option value="')[1:]}
    assert " selected" in tags["wlan2"] and " disabled" not in tags["wlan2"]
    assert " disabled" in tags["wlan1"] and P.KEEP_SECRET not in tags
    assert ("saved by name only" in _page(cfg, ifaces=ifaces)) is not pinned


def test_page_names_the_address_that_really_answers(cfg):
    M.save_mgmt_ap(cfg, {"mgmt_ap_ip": "10.42.7.1", "mgmt_ap_hostname": "box.local"})

    def line(**ctx):
        return " ".join(re.sub(r"<[^>]+>", "", _page(cfg, **ctx).split('name="mgmt_ap_prefix"')[1]
                               .split("</p>")[0].split("<p ")[1]).split())
    said = line(forwarder=["10.42.7.1:8001"], dashboard_at="10.42.7.1:8001")
    assert "http://10.42.7.1:8001 or http://box.local:8001 once connected." in said
    said = line(forwarder=["10.42.1.1:8000"], dashboard_at="")
    assert "cannot be opened at this address: it is offered on 10.42.1.1:8000." in said
    assert "http://" not in said
    said = line()                                       # no forwarder, or nobody could be asked
    assert "only while sentinel-mgmt-proxy.socket runs" in said and "http://" not in said


@pytest.mark.parametrize("on", [True, False])
def test_page_tells_how_the_switches_stood(cfg, on):
    if on:
        _prov_on(cfg)
        _mgmt_on(cfg)
    html = _page(cfg)
    for name in ("provisioning_enabled", "mgmt_ap_enabled"):
        assert f'<input type="hidden" name="{name}_was" value="{int(on)}">' in html
        box = html.split(f'type="checkbox" name="{name}"')[1].split(">")[0]
        assert ("checked" in box) is on
        assert f"this.form.{name}_was.value = ''" in box        # touching it always counts


def test_page_describes_the_toggles_as_they_work(cfg):
    html = _page(cfg)
    assert "a client link at the same time" not in " ".join(html.split())   # with two adapters
    assert "all interfaces" not in html and "never selectable" not in html.split("uplink/SSH")[0]
    assert "10.42.0.1:8000" in html and "The web terminal is not passed on" in html
    # not "never touches a working connection": that one ends when there is no other way
    assert "on another network, that link ends only when no other adapter is free" in \
        " ".join(html.split())


def test_the_browser_can_use_the_patterns(cfg):
    """In the mode it reads them in, a bare hyphen at the end of a class is an error, and a
    pattern with an error checks nothing."""
    patterns = re.findall(r'pattern="([^"]*)"', _page(cfg))
    assert len(patterns) == 5 and not [p for p in patterns if re.search(r"[^\\]-\]", p)]
    for p in patterns:
        assert bool(re.fullmatch(p, "box-1.local")) is ("A-Z" in p) and not re.fullmatch(p, "a b")


# ── the unit files that go with it ──────────────────────────────────────────────
def test_shipped_units_fit_the_defaults(monkeypatch):
    """The proxy once pointed at a port that the dashboard does not open by default."""
    monkeypatch.delenv("SENTINEL_DASH_DIRECT_PORT", raising=False)
    units = Path(PD.__file__).parents[1] / "deploy" / "systemd"
    dashboard = inspect.signature(dash_cli.dashboard).parameters
    proxy = (units / PD.MGMT_PROXY_UNIT.replace(".socket", ".service")).read_text("utf-8")
    target = re.search(r"^ExecStart=.* (\S+)$", proxy, re.M)[1]
    assert target == f"{dashboard['host'].default}:{dashboard['port'].default}"
    assert P.DEFAULTS["dashboard_port"] == dashboard["port"].default
    socket = (units / PD.MGMT_PROXY_UNIT).read_text("utf-8")
    assert f"\nListenStream={M.DEFAULTS['mgmt_ap_ip']}:" in socket
    portal = (units / PD.PORTAL_UNIT).read_text("utf-8")
    assert "\nRestart=on-failure\n" in portal                 # it waits by itself; no loop
