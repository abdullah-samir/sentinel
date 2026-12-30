# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P2 — the dashboard management-hotspot SETTINGS route (auth + CSRF + readonly).

Discovery (nmcli, systemd) is monkeypatched so no real networking happens; the route only
persists config and never changes the Pi. The default-route lookup is also patched so
the uplink self-lockout check is deterministic.
"""
from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from core import mgmt_ap as M
from dashboard import app as app_mod
from dashboard import provisioning_discovery as PD
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "hunter2-correct-horse"
SECRET = "fixed-test-secret-0123456789abcdef"
IFACE_OK = {"wlan1": {"exists": True, "ap_capable": True, "reserved_reason": "",
                      "state": "disconnected"}}


def make_env(tmp_path, *, readonly=False, monkeypatch=None, iface_info=None,
             shared=None, uplink="eth0"):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    app = create_app(cfg, dc)
    if monkeypatch is not None:
        info = dict(iface_info or IFACE_OK)
        monkeypatch.setattr(PD, "ap_capable_interfaces", lambda config=None: dict(info))
        monkeypatch.setattr(PD, "settings_discovery",
                            lambda config=None, exclude_names=(): (dict(info), list(shared or [])))
        # uplink is live; pin it so the self-lockout check is deterministic.
        monkeypatch.setattr(app_mod, "default_route_iface", lambda: uplink)
        forwarder_on(monkeypatch, "")
    return cfg, app


def forwarder_on(monkeypatch, listen):
    """What offers the dashboard to the hotspot, "" = it does not run."""
    monkeypatch.setattr(PD, "unit_states", lambda units=(): {PD.MGMT_PROXY_UNIT: {
        "installed": True, "active": bool(listen), "at_boot": True, "listen": listen}})


def login(client):
    r = client.get("/login")
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', r.text).group(1)
    r = client.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
                    follow_redirects=False)
    assert r.status_code == 303


def _csrf(client):
    return client.cookies.get("sentinel_csrf")


def _valid_form(csrf, **over):
    f = {"csrf": csrf, "mgmt_ap_ssid": "Sentinel", "mgmt_ap_password": "correct horse 8+",
         "mgmt_ap_ifname": "wlan1", "mgmt_ap_ip": "10.42.1.1", "mgmt_ap_prefix": "24",
         "mgmt_ap_hostname": "sentinel.local"}
    f.update(over)
    return f


def test_settings_page_shows_mgmt_off_by_default(tmp_path, monkeypatch):
    _, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    body = c.get("/settings").text
    assert 'id="mgmt-ap"' in body and "Management hotspot" in body
    assert "master switch" in body and "Ships disabled" in body
    # enable checkbox is disabled until a PSK is set
    assert "set a password first" in body


def test_save_mgmt_persists_but_stays_off(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/mgmt_ap", data=_valid_form(_csrf(c)), follow_redirects=False)
    assert r.status_code == 303 and "mgmtsaved" in r.headers["location"]
    s = M.load_mgmt_ap(cfg)
    assert s["mgmt_ap_password"] == "correct horse 8+"
    assert s["mgmt_ap_ifname"] == "wlan1"
    assert s["mgmt_ap_enabled"] is False               # not enabled unless ticked


def test_enable_requires_password_present(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    # enable with blank password and none stored -> rejected
    r = c.post("/settings/mgmt_ap",
               data=_valid_form(_csrf(c), mgmt_ap_enabled="1", mgmt_ap_password=""),
               follow_redirects=False)
    assert r.status_code == 303 and "mgmtinvalid" in r.headers["location"]
    assert M.mgmt_ap_enabled(cfg) is False
    # set a password, then enable with a blank field (keeps the stored PSK)
    c.post("/settings/mgmt_ap", data=_valid_form(_csrf(c)))
    r = c.post("/settings/mgmt_ap",
               data=_valid_form(_csrf(c), mgmt_ap_enabled="1", mgmt_ap_password=""),
               follow_redirects=False)
    assert "mgmtsaved" in r.headers["location"]
    assert M.mgmt_ap_enabled(cfg) is True


def test_wlan0_rejected_when_enabling(tmp_path, monkeypatch):
    # wlan0 is refused when ENABLING (a disable is never blocked — see below).
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/mgmt_ap",
               data=_valid_form(_csrf(c), mgmt_ap_enabled="1", mgmt_ap_ifname="wlan0"),
               follow_redirects=False)
    assert "mgmtinvalid" in r.headers["location"]


def test_uplink_iface_rejected_when_enabling(tmp_path, monkeypatch):
    # The chosen NIC currently carries the default route -> self-lockout, refused on enable.
    info = {"wlan1": {"exists": True, "ap_capable": True, "reserved_reason": ""}}
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch, iface_info=info,
                        uplink="wlan1")
    c = TestClient(app)
    login(c)
    r = c.post("/settings/mgmt_ap", data=_valid_form(_csrf(c), mgmt_ap_enabled="1"),
               follow_redirects=False)
    assert "mgmtinvalid" in r.headers["location"]


def test_subnet_clash_with_p1_rejected_when_enabling(tmp_path, monkeypatch):
    # P1's default AP subnet is 10.42.0.0/24; the route folds it into the clash check.
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/mgmt_ap",
               data=_valid_form(_csrf(c), mgmt_ap_enabled="1", mgmt_ap_ip="10.42.0.5"),
               follow_redirects=False)
    assert "mgmtinvalid" in r.headers["location"]


def test_disable_succeeds_even_when_iface_busy(tmp_path, monkeypatch):
    # Repro of the reported bug: the AP is running on a dedicated adapter, so live
    # discovery reports it busy / not-AP-capable. Turning the master switch OFF must
    # still go through — the save is persisted as disabled, not refused.
    busy = {"wlan2": {"exists": True, "ap_capable": False, "reserved_reason":
                      "in use by management AP"}}
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch, iface_info=busy,
                        shared=["10.42.1.0/24"], uplink="eth0")
    c = TestClient(app)
    login(c)
    r = c.post("/settings/mgmt_ap",
               data=_valid_form(_csrf(c), mgmt_ap_enabled="", mgmt_ap_ifname="wlan2"),
               follow_redirects=False)
    assert r.status_code == 303
    assert "mgmtinvalid" not in r.headers["location"]   # NOT refused
    assert M.mgmt_ap_enabled(cfg) is False              # persisted OFF


def test_form_without_the_adapter_keeps_it_by_its_mac(tmp_path, monkeypatch):
    """The stored name belongs to the uplink since the last boot. Changing the password must
    neither be refused for that nor make the uplink the hotspot's adapter."""
    now = {"wlan1": "02:00:00:00:00:0b", "wlan2": "02:00:00:00:00:0a"}
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch, uplink="wlan2", iface_info={
        n: dict(IFACE_OK["wlan1"], mac=m) for n, m in now.items()})
    M.save_mgmt_ap(cfg, {"mgmt_ap_ifname": "wlan2", "mgmt_ap_password": "plum-tea-otter"},
                   iface_info={"wlan2": dict(IFACE_OK["wlan1"], mac=now["wlan1"])})
    c = TestClient(app)
    login(c)
    form = _valid_form(_csrf(c), mgmt_ap_enabled="1", mgmt_ap_password="walnut-river-blue-7")
    del form["mgmt_ap_ifname"]
    r = c.post("/settings/mgmt_ap", data=form, follow_redirects=False)
    s = M.load_mgmt_ap(cfg)
    assert "mgmtinvalid" not in r.headers["location"]
    assert s["mgmt_ap_enabled"] and s["mgmt_ap_password"] == "walnut-river-blue-7"
    assert (s["mgmt_ap_ifname"], s["mgmt_ap_iface_mac"]) == ("wlan1", now["wlan1"])


def test_readonly_blocks_save(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, readonly=True, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/mgmt_ap", data=_valid_form(_csrf(c)), follow_redirects=False)
    assert r.status_code == 303 and "readonly" in r.headers["location"]
    assert not M.mgmt_ap_path(cfg).exists()             # nothing written


def test_save_requires_csrf_and_auth(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    assert c.post("/settings/mgmt_ap",
                  data=_valid_form("deadbeef")).status_code == 403
    nc = TestClient(app)
    r = nc.post("/settings/mgmt_ap", data=_valid_form("x"), follow_redirects=False)
    assert r.status_code in (303, 401) and "/login" in r.headers.get("location", "/login")


# ── a new address needs the forwarder there first ───────────────────────────────
def _running(tmp_path, monkeypatch, listen):
    """A hotspot that is switched on at 10.42.1.1, and somebody at its Settings page."""
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/mgmt_ap", data=_valid_form(_csrf(c), mgmt_ap_enabled="1"),
               follow_redirects=False)
    assert "mgmtsaved" in r.headers["location"]
    forwarder_on(monkeypatch, listen)

    def save(**over):
        form = _valid_form(_csrf(c), **{"mgmt_ap_enabled": "1", "mgmt_ap_password": "", **over})
        return c.post("/settings/mgmt_ap", data=form,
                      follow_redirects=False).headers["location"]
    return cfg, c, save


def test_an_address_where_the_dashboard_is_not_offered_is_refused(tmp_path, monkeypatch):
    """Saved, it would take the dashboard from whoever changed it over the hotspot."""
    cfg, c, save = _running(tmp_path, monkeypatch, "10.42.1.1:8000")
    at = save(mgmt_ap_ip="10.42.7.1", mgmt_ap_ssid="Renamed")
    s = M.load_mgmt_ap(cfg)
    assert "msg=mgmtforward" in at
    assert (s["mgmt_ap_ip"], s["mgmt_ap_ssid"], s["mgmt_ap_enabled"]) == \
        ("10.42.1.1", "Sentinel", True)

    def banner():
        return c.get(at).text.split('class="banner err"')[1].split("</div>")[0]
    said = banner()
    assert "not saved" in said and "did not listen on the new hotspot address" in said
    assert "ListenStream=&lt;new address&gt;:8000" in said and PD.MGMT_PROXY_UNIT in said
    # with the second line the refusal does not contradict itself when it is loaded again, ...
    forwarder_on(monkeypatch, "10.42.1.1:8000 10.42.7.1:8000")
    assert banner() == said
    # ... the address is accepted, and the page names the one that works now
    assert "mgmtsaved" in save(mgmt_ap_ip="10.42.7.1")
    assert M.load_mgmt_ap(cfg)["mgmt_ap_ip"] == "10.42.7.1"
    assert "http://10.42.7.1:8000" in c.get("/settings").text


@pytest.mark.parametrize("was, change", [
    ({}, {"mgmt_ap_ifname": "wlan0"}),                          # the first set-up, ...
    ({}, {"mgmt_ap_ifname": "wlan0", "mgmt_ap_enabled": "1"}),
    ({}, {"mgmt_ap_ssid": "x" * 33}),                           # ... where this is saved, too
    ({}, {"mgmt_ap_ip": "10.77.7.0", "mgmt_ap_prefix": "16"}),  # no network, with this prefix
    ({"mgmt_ap_ifname": "wlan1", "mgmt_ap_enabled": True},      # moved to another adapter
     {"mgmt_ap_ifname": "wlan2", "mgmt_ap_enabled": "1"})])
def test_no_other_field_gets_an_address_past_the_forwarder(tmp_path, monkeypatch, was, change):
    adapters = {f"wlan{i}": dict(IFACE_OK["wlan1"], mac=f"02:00:00:00:00:0{i}") for i in range(3)}
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch, iface_info=adapters)
    forwarder_on(monkeypatch, "10.42.1.1:8000")
    assert M.save_mgmt_ap(cfg, {"mgmt_ap_password": "plum-tea-otter", **was},
                          iface_info=adapters)[0]
    before = M.load_mgmt_ap(cfg)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/mgmt_ap", follow_redirects=False,
               data=_valid_form(_csrf(c), **{"mgmt_ap_ip": "10.42.7.1", **change}))
    assert "mgmtforward" in r.headers["location"] and M.load_mgmt_ap(cfg) == before


@pytest.mark.parametrize("listen,change", [
    ("10.42.9.1:8000", {"mgmt_ap_ssid": "Renamed"}),            # another setting
    ("10.42.7.1:8000", {"mgmt_ap_ip": "10.42.7.1"}),            # the forwarder is there already
    ("0.0.0.0:8000", {"mgmt_ap_ip": "10.42.7.1"}),
    ("", {"mgmt_ap_ip": "10.42.7.1"}),                          # nothing is offered anywhere
    ("10.42.1.1:8000", {"mgmt_ap_ip": "10.42.7.1", "mgmt_ap_enabled": ""})])     # going off
def test_the_forwarder_holds_up_nothing_else(tmp_path, monkeypatch, listen, change):
    cfg, _, save = _running(tmp_path, monkeypatch, listen)
    assert "mgmtsaved" in save(**change)
    s = M.load_mgmt_ap(cfg)
    assert all(s[k] == v for k, v in change.items() if k != "mgmt_ap_enabled")
    assert s["mgmt_ap_enabled"] is ("mgmt_ap_enabled" not in change)


@pytest.mark.parametrize("bad", ["10.42.7", "10.42.0.5", "10.42.7.0"])
def test_a_wrong_address_is_not_sent_to_the_forwarder_first(tmp_path, monkeypatch, bad):
    """Not an address, in the other hotspot's network, the network itself."""
    cfg, _, save = _running(tmp_path, monkeypatch, "10.42.1.1:8000")
    assert "mgmtinvalid" in save(mgmt_ap_ip=bad)
    assert M.load_mgmt_ap(cfg)["mgmt_ap_ip"] == "10.42.1.1"


# ── a page that was loaded before the switch was moved elsewhere ────────────────
def _was(page):
    return re.search(r'name="mgmt_ap_enabled_was" value="([01]?)"', page).group(1)


@pytest.mark.parametrize("on", [True, False])
def test_an_old_page_leaves_the_switch_where_it_is_now(tmp_path, monkeypatch, on):
    cfg, c, _ = _running(tmp_path, monkeypatch, "")
    M.save_mgmt_ap(cfg, {"mgmt_ap_enabled": on})
    was = _was(c.get("/settings").text)
    M.save_mgmt_ap(cfg, {"mgmt_ap_enabled": not on})             # at the front panel
    form = _valid_form(_csrf(c), mgmt_ap_password="", mgmt_ap_ssid="Renamed",
                       mgmt_ap_enabled_was=was, **({"mgmt_ap_enabled": "1"} if on else {}))
    r = c.post("/settings/mgmt_ap", data=form, follow_redirects=False)
    s = M.load_mgmt_ap(cfg)
    assert "mgmtsaved" in r.headers["location"] and s["mgmt_ap_ssid"] == "Renamed"
    assert s["mgmt_ap_enabled"] is not on


@pytest.mark.parametrize("on", [True, False])
@pytest.mark.parametrize("was", ["as it stood", "", None])
def test_moving_the_switch_on_the_page_moves_it(tmp_path, monkeypatch, on, was):
    """"" is what the page sends once the box was touched, None a form without the field."""
    cfg, c, _ = _running(tmp_path, monkeypatch, "")
    M.save_mgmt_ap(cfg, {"mgmt_ap_enabled": not on})
    form = _valid_form(_csrf(c), mgmt_ap_password="", **({"mgmt_ap_enabled": "1"} if on else {}))
    if was is not None:
        form["mgmt_ap_enabled_was"] = was and _was(c.get("/settings").text)
    c.post("/settings/mgmt_ap", data=form)
    assert M.load_mgmt_ap(cfg)["mgmt_ap_enabled"] is on


# ── the band ────────────────────────────────────────────────────────────────────
def test_the_band_is_a_setting_with_2_4_ghz_as_it_ships(tmp_path, monkeypatch):
    info = {"wlan1": {**IFACE_OK["wlan1"], "five": False}, "wlan2": {
        **IFACE_OK["wlan1"], "five": True}}
    monkeypatch.setattr(app_mod.interfaces_mod, "mgmt_ap_interface_choices",
                        lambda *a, **k: [{"iface": n, "mac": "", "usb_path": "", "note": "",
                                          "selectable": True, "five": i["five"]}
                                         for n, i in info.items()])
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch, iface_info=info)
    c = TestClient(app)
    login(c)
    page = c.get("/settings").text
    assert '<option value="2.4" selected>' in page and "wlan2 can do 5 GHz now." in page
    form = _valid_form(_csrf(c), mgmt_ap_band="5", mgmt_ap_enabled="1", mgmt_ap_enabled_was="0")
    r = c.post("/settings/mgmt_ap", data=form, follow_redirects=False)
    assert "msg=mgmtwarn" in r.headers["location"]
    assert M.load_mgmt_ap(cfg)["mgmt_ap_band"] == "5"
    page = c.get("/settings").text
    assert '<option value="5" selected>' in page
    assert "<b>wlan1 may not, so the hotspot is on 2.4 GHz.</b>" in page
    r = c.post("/settings/mgmt_ap", data={**form, "mgmt_ap_ifname": "wlan2"},
               follow_redirects=False)
    assert "msg=mgmtsaved" in r.headers["location"]
    assert "so the hotspot is on 2.4 GHz.</b>" not in c.get("/settings").text


def test_an_older_page_without_the_band_keeps_it(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    c.post("/settings/mgmt_ap", data=_valid_form(_csrf(c), mgmt_ap_band="5"))
    c.post("/settings/mgmt_ap", data=_valid_form(_csrf(c)))
    assert M.load_mgmt_ap(cfg)["mgmt_ap_band"] == "5"
