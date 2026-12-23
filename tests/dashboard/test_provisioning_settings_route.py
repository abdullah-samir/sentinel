# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P1 — the dashboard provisioning SETTINGS route (auth + CSRF + readonly).

Discovery (nmcli, systemd) is monkeypatched so no real networking happens; the route only
persists config and never changes the Pi.
"""
from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from core import provisioning as P
from dashboard import provisioning_discovery as PD
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "hunter2-correct-horse"
SECRET = "fixed-test-secret-0123456789abcdef"
IFACE_OK = {"wlan0": {"exists": True, "ap_capable": True, "reserved_reason": "", "state": "disconnected"}}


def make_env(tmp_path, *, readonly=False, monkeypatch=None, iface_info=None, shared=None):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    app = create_app(cfg, dc)
    if monkeypatch is not None:
        monkeypatch.setattr(PD, "ap_capable_interfaces",
                            lambda config=None: dict(iface_info or IFACE_OK))
        monkeypatch.setattr(PD, "settings_discovery",
                            lambda config=None, exclude_names=(): (dict(iface_info or IFACE_OK), list(shared or [])))
        monkeypatch.setattr(PD, "unit_states", lambda units=(): {})
    return cfg, app


def login(client):
    r = client.get("/login")
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', r.text).group(1)
    r = client.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
                    follow_redirects=False)
    assert r.status_code == 303


def _csrf(client):
    return client.cookies.get("sentinel_csrf")


def _valid_form(csrf, **over):
    f = {"csrf": csrf, "ap_ssid": "Sentinel-Setup", "ap_password": "correct horse 8+",
         "ap_ifname": "wlan0", "ap_ip": "10.42.0.1", "ap_prefix": "24",
         "grace_seconds": "45", "join_timeout": "30", "probe_timeout": "5",
         "probe_url": "http://connectivitycheck.gstatic.com/generate_204",
         "friendly_hostname": "sentinel.local", "dashboard_port": "8000"}
    f.update(over)
    return f


def test_settings_page_shows_provisioning_off_by_default(tmp_path, monkeypatch):
    _, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    body = c.get("/settings").text
    assert 'id="provisioning"' in body and "Network / Provisioning" in body
    assert "master switch" in body and "Ships disabled" in body
    # enable checkbox is disabled until a PSK is set
    assert "set an AP password first" in body


def test_save_provisioning_persists_but_stays_off(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/provisioning", data=_valid_form(_csrf(c)),
               follow_redirects=False)
    assert r.status_code == 303 and "provsaved" in r.headers["location"]
    s = P.load_provisioning(cfg)
    assert s["ap_password"] == "correct horse 8+"
    assert s["provisioning_enabled"] is False          # not enabled unless ticked


def test_enable_requires_password_present(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    # try to enable while sending a blank password and none stored -> rejected
    r = c.post("/settings/provisioning",
               data=_valid_form(_csrf(c), provisioning_enabled="1", ap_password=""),
               follow_redirects=False)
    assert r.status_code == 303 and "provinvalid" in r.headers["location"]
    assert P.provisioning_enabled(cfg) is False
    # set a password first, then enable
    c.post("/settings/provisioning", data=_valid_form(_csrf(c)))
    r = c.post("/settings/provisioning",
               data=_valid_form(_csrf(c), provisioning_enabled="1", ap_password=""),
               follow_redirects=False)
    assert "provsaved" in r.headers["location"]
    assert P.provisioning_enabled(cfg) is True          # blank kept the stored PSK


def test_blank_password_keeps_stored_secret(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    c.post("/settings/provisioning", data=_valid_form(_csrf(c)))
    c.post("/settings/provisioning", data=_valid_form(_csrf(c), ap_ssid="Renamed",
                                                      ap_password=""))
    s = P.load_provisioning(cfg)
    assert s["ap_ssid"] == "Renamed" and s["ap_password"] == "correct horse 8+"


def test_subnet_clash_rejected(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch, shared=["10.42.0.0/24"])
    c = TestClient(app)
    login(c)
    r = c.post("/settings/provisioning", data=_valid_form(_csrf(c), ap_ip="10.42.0.1"),
               follow_redirects=False)
    assert "provinvalid" in r.headers["location"]


def test_page_shows_what_the_services_really_do(tmp_path, monkeypatch):
    _, app = make_env(tmp_path, monkeypatch=monkeypatch)
    monkeypatch.setattr(PD, "service_status", lambda config=None: {
        "provisioning": {"label": "ON, BUT NOT INSTALLED", "level": "warn", "notes": ["n-1"]},
        "mgmt": {"label": "NO HOTSPOT", "level": "warn", "notes": ["n-2"]}})
    c = TestClient(app)
    login(c)
    body = c.get("/settings").text
    first, second = body.split('id="provisioning"')[1].split('id="mgmt-ap"')
    assert "ON, BUT NOT INSTALLED" in first and "n-1" in first
    assert "NO HOTSPOT" in second and "n-2" in second


def test_form_without_the_adapter_keeps_it_by_its_mac(tmp_path, monkeypatch):
    """The numbers were dealt out anew: the stored name is another adapter's by now."""
    now = {"wlan0": "02:00:00:00:00:0b", "wlan1": "02:00:00:00:00:0a"}
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch, iface_info={
        n: dict(IFACE_OK["wlan0"], mac=m) for n, m in now.items()})
    P.save_provisioning(cfg, {"ap_ifname": "wlan1"}, iface_info={
        "wlan1": dict(IFACE_OK["wlan0"], mac=now["wlan0"])})
    c = TestClient(app)
    login(c)
    form = _valid_form(_csrf(c), ap_ssid="Renamed")
    del form["ap_ifname"]
    r = c.post("/settings/provisioning", data=form, follow_redirects=False)
    s = P.load_provisioning(cfg)
    assert "provsaved" in r.headers["location"] and s["ap_ssid"] == "Renamed"
    assert (s["ap_ifname"], s["ap_iface_mac"]) == ("wlan0", now["wlan0"])


def test_weak_new_password_is_refused(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/provisioning", data=_valid_form(_csrf(c), ap_password="Password2026!"),
               follow_redirects=False)
    assert "provinvalid" in r.headers["location"]
    assert P.load_provisioning(cfg)["ap_password"] == ""


def test_readonly_blocks_save(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, readonly=True, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    r = c.post("/settings/provisioning", data=_valid_form(_csrf(c)),
               follow_redirects=False)
    assert r.status_code == 303 and "readonly" in r.headers["location"]
    assert not P.provisioning_path(cfg).exists()        # nothing written


def test_save_requires_csrf_and_auth(tmp_path, monkeypatch):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    assert c.post("/settings/provisioning",
                  data=_valid_form("deadbeef")).status_code == 403
    nc = TestClient(app)
    r = nc.post("/settings/provisioning", data=_valid_form("x"), follow_redirects=False)
    assert r.status_code in (303, 401) and "/login" in r.headers.get("location", "/login")


# ── a page that was loaded before the switch was moved elsewhere ────────────────
def _was(page):
    return re.search(r'name="provisioning_enabled_was" value="([01]?)"', page).group(1)


def _saved_with(cfg, on):
    ok, errors, _, _ = P.save_provisioning(cfg, {"provisioning_enabled": on,
                                                 "ap_password": "plum-tea-otter"})
    assert ok, errors


@pytest.mark.parametrize("on", [True, False])
def test_an_old_page_leaves_the_switch_where_it_is_now(tmp_path, monkeypatch, on):
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    _saved_with(cfg, on)
    was = _was(c.get("/settings").text)
    _saved_with(cfg, not on)                                     # at the front panel
    form = _valid_form(_csrf(c), ap_password="", ap_ssid="Renamed", provisioning_enabled_was=was,
                       **({"provisioning_enabled": "1"} if on else {}))
    r = c.post("/settings/provisioning", data=form, follow_redirects=False)
    s = P.load_provisioning(cfg)
    assert "provsaved" in r.headers["location"] and s["ap_ssid"] == "Renamed"
    assert s["provisioning_enabled"] is not on


@pytest.mark.parametrize("on", [True, False])
@pytest.mark.parametrize("was", ["as it stood", "", None])
def test_moving_the_switch_on_the_page_moves_it(tmp_path, monkeypatch, on, was):
    """"" is what the page sends once the box was touched, None a form without the field."""
    cfg, app = make_env(tmp_path, monkeypatch=monkeypatch)
    c = TestClient(app)
    login(c)
    _saved_with(cfg, not on)
    form = _valid_form(_csrf(c), ap_password="", **({"provisioning_enabled": "1"} if on else {}))
    if was is not None:
        form["provisioning_enabled_was"] = was and _was(c.get("/settings").text)
    c.post("/settings/provisioning", data=form)
    assert P.load_provisioning(cfg)["provisioning_enabled"] is on
