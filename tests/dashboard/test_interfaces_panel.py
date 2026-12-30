"""Read-only interfaces panel + startup reservation reset (FastAPI TestClient).

The host (sysfs / iw / lsusb / ip) is fully stubbed so these are deterministic
and never touch a real adapter."""
from __future__ import annotations

import json
import os
import re
import subprocess

from fastapi.testclient import TestClient

from core import state as core_state
from core.config import Config
from core.state import InterfaceRegistry
from dashboard import interfaces as interfaces_mod
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def make_env(tmp_path, readonly=False):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text("wifi_scan: { steps: [red.wifi_scan] }\n",
                                       encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def login(client):
    r = client.get("/login")
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', r.text).group(1)
    client.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
                follow_redirects=False)


def stub_host(monkeypatch, forbid_iw_on=None):
    """Three interfaces: eth0 (built-in uplink), wlan0 (built-in Wi-Fi),
    wlan1 (USB Wi-Fi monitor adapter). iw must never be probed on a busy iface."""
    monkeypatch.setattr(interfaces_mod, "present_interfaces",
                        lambda: ["eth0", "lo", "wlan0", "wlan1"])
    monkeypatch.setattr(interfaces_mod, "is_wifi", lambda i: i.startswith("wlan"))
    monkeypatch.setattr(interfaces_mod, "is_usb", lambda i: i == "wlan1")
    monkeypatch.setattr(interfaces_mod, "iface_driver",
                        lambda i: {"eth0": "bcmgenet", "wlan0": "brcmfmac",
                                   "wlan1": "8188eu"}.get(i, ""))
    monkeypatch.setattr(interfaces_mod, "operstate", lambda i: "up")

    def _iw(i):
        if forbid_iw_on and i == forbid_iw_on:
            raise AssertionError(f"iw must NOT be run against busy interface {i}")
        return "managed"

    monkeypatch.setattr(interfaces_mod, "iw_mode", _iw)
    monkeypatch.setattr(interfaces_mod, "supports_monitor", lambda i: True)
    monkeypatch.setattr(core_state, "default_route_iface", lambda: "eth0")
    monkeypatch.setattr(core_state, "ssh_iface", lambda: "")


def login_csrf(client):
    """Log in and return a usable CSRF token (for POST routes)."""
    r = client.get("/login")
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', r.text).group(1)
    client.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
                follow_redirects=False)
    return csrf


def test_interfaces_requires_auth(tmp_path):
    _, _, app = make_env(tmp_path)
    r = TestClient(app).get("/interfaces", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_api_interfaces_requires_auth(tmp_path):
    _, _, app = make_env(tmp_path)
    assert TestClient(app).get("/api/interfaces").status_code == 401


def test_interfaces_panel_renders_free_state(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    r = c.get("/interfaces")
    assert r.status_code == 200
    body = r.text
    assert "wlan1" in body and "8188eu" in body         # the USB monitor adapter
    assert "USB" in body and "built-in" in body
    assert "uplink" in body                             # eth0 flagged default-route
    assert "free" in body                               # nothing reserved
    assert "lo" not in re.findall(r"<td class=\"mono\">(\w+)", body)  # loopback skipped


def test_interfaces_panel_shows_busy_reservation(tmp_path, monkeypatch):
    # wlan1 is reserved in monitor mode -> panel must label it from the
    # reservation and must NOT probe it with iw.
    stub_host(monkeypatch, forbid_iw_on="wlan1")
    _, _, app = make_env(tmp_path)
    # busy attribution: the friendly holder label is shown, never the raw run_id
    app.state.iface_registry.claim("wlan1", "run-xyz-123", "monitor",
                                   label="Wi-Fi scan / Full Audit")
    c = TestClient(app)
    login(c)
    r = c.get("/interfaces")
    assert r.status_code == 200
    body = r.text
    assert "busy" in body
    assert "Wi-Fi scan / Full Audit" in body            # friendly holder name
    assert "run-xyz-123" not in body                    # raw run_id never surfaced
    assert "monitor" in body                            # mode from the reservation


def test_interfaces_panel_is_read_only(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    reg = app.state.iface_registry
    reg.claim("wlan1", "run-abc", "monitor")
    before = reg.reservations()
    c = TestClient(app)
    login(c)
    # both the page and the JSON poll are pure reads
    assert c.get("/interfaces").status_code == 200
    assert c.get("/api/interfaces").status_code == 200
    after = reg.reservations()
    assert set(before) == set(after)                    # panel never claimed/released
    assert after["wlan1"]["run_id"] == "run-abc"


def test_api_interfaces_returns_rows(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    data = c.get("/api/interfaces").json()
    names = {row["iface"] for row in data["interfaces"]}
    assert names == {"eth0", "wlan0", "wlan1"}          # lo excluded
    wlan1 = next(r for r in data["interfaces"] if r["iface"] == "wlan1")
    assert wlan1["usb"] is True and wlan1["wifi"] is True and wlan1["driver"] == "8188eu"
    eth0 = next(r for r in data["interfaces"] if r["iface"] == "eth0")
    assert eth0["default_route"] is True


# --- startup reservation reset is wired into create_app -------------------
def test_startup_reset_frees_dead_keeps_live(tmp_path):
    # Pre-seed the persisted registry BEFORE the app starts: one reservation
    # from a dead process, one from this (live) process.
    dead = subprocess.Popen(["true"]); dead.wait()
    path = tmp_path / "data" / "state" / "interfaces.json"
    seed = InterfaceRegistry(path)
    with seed.lock:
        seed._res["wlan1"] = {"mode": "monitor", "run_id": "dead-run",
                              "pid": dead.pid, "ts": "t"}
        seed._res["wlan2"] = {"mode": "monitor", "run_id": "live-run",
                              "pid": os.getpid(), "ts": "t"}
        seed._save()

    _, _, app = make_env(tmp_path)                       # create_app -> reset_dead()
    res = app.state.iface_registry.reservations()
    assert "wlan1" not in res                            # dead run's reservation freed
    assert "wlan2" in res                                # live run's reservation kept


# --- Part B COMMIT 1: scan interface picker -------------------------------
def test_scan_picker_lists_free_and_disables_busy(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    # wlan1 is held by a named task -> shown but not selectable
    app.state.iface_registry.claim("wlan1", "run-7", "monitor",
                                   label="Wi-Fi scan / Full Audit")
    c = TestClient(app)
    login(c)
    body = c.get("/scan?workflow=wifi_scan").text
    assert 'name="wifi_iface"' in body                   # it's a <select> picker now
    assert "Automatic (by what they can do)" in body
    # wlan0 (free, safe) is a normal selectable option
    assert re.search(r'<option value="wlan0"(?![^>]*disabled)', body)
    # wlan1 (busy) is disabled and attributed to the holder
    assert re.search(r'<option value="wlan1"[^>]*disabled', body)
    assert "Wi-Fi scan / Full Audit" in body
    # eth0 is not Wi-Fi -> not a monitor choice at all
    assert 'value="eth0"' not in body


def test_scan_picker_selection_reaches_run_config(tmp_path, monkeypatch):
    """Choosing an interface flows into the per-run config, which wifi_scan then
    claims through the registry (claim path covered by the wifi_scan tests)."""
    stub_host(monkeypatch)
    from core import orchestrator as orch
    seen = {}

    def fake_run(wf, target, config=None, authorized=False, events=None, run_id=None,
                 should_stop=None, **kwargs):
        seen["wifi_iface"] = getattr(config, "wifi_iface", None)

    monkeypatch.setattr(orch, "run_workflow", fake_run)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/run/wifi_scan",
               data={"csrf": csrf, "target": "", "wifi_iface": "wlan0",
                     "wifi_scan_seconds": "5", "wifi_scan_channel": ""},
               follow_redirects=False)
    assert r.status_code == 303
    assert seen.get("wifi_iface") == "wlan0"             # selection reached the run


# --- Part B COMMIT 1: mode-assignment control -----------------------------
def test_mode_set_refuses_default_route(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    called = {}
    monkeypatch.setattr(interfaces_mod, "set_interface_mode",
                        lambda i, m: called.setdefault("hit", (i, m)) or (True, "ok"))
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/interfaces/mode", data={"csrf": csrf, "iface": "eth0",
               "mode": "monitor"}, follow_redirects=False)
    assert r.status_code == 200
    assert "Refused" in r.text and "default route" in r.text
    assert "hit" not in called                           # never operated on it


def test_mode_set_refuses_ssh(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    monkeypatch.setattr(core_state, "ssh_iface", lambda: "wlan1")
    called = {}
    monkeypatch.setattr(interfaces_mod, "set_interface_mode",
                        lambda i, m: called.setdefault("hit", True) or (True, "ok"))
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/interfaces/mode", data={"csrf": csrf, "iface": "wlan1",
               "mode": "managed"}, follow_redirects=False)
    assert "Refused" in r.text and "SSH" in r.text
    assert "hit" not in called


def test_mode_set_refuses_busy(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    called = {}
    monkeypatch.setattr(interfaces_mod, "set_interface_mode",
                        lambda i, m: called.setdefault("hit", True) or (True, "ok"))
    _, _, app = make_env(tmp_path)
    app.state.iface_registry.claim("wlan1", "run-9", "monitor", label="Wi-Fi scan")
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/interfaces/mode", data={"csrf": csrf, "iface": "wlan1",
               "mode": "managed"}, follow_redirects=False)
    assert "Refused" in r.text and "busy" in r.text and "Wi-Fi scan" in r.text
    assert "hit" not in called


def test_mode_set_success_claims_then_releases(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    monkeypatch.setattr(interfaces_mod, "set_interface_mode",
                        lambda i, m: (True, f"{i} set to {m} mode"))
    _, _, app = make_env(tmp_path)
    reg = app.state.iface_registry
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/interfaces/mode", data={"csrf": csrf, "iface": "wlan1",
               "mode": "monitor"}, follow_redirects=False)
    assert r.status_code == 200 and "wlan1 set to monitor mode" in r.text
    # the brief mode-set reservation is released afterwards (no leak)
    assert "wlan1" not in reg.reservations()


def test_mode_set_blocked_in_readonly(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path, readonly=True)
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/interfaces/mode", data={"csrf": csrf, "iface": "wlan1",
               "mode": "monitor"}, follow_redirects=False)
    assert r.status_code == 403


def test_mode_set_requires_csrf(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    r = c.post("/interfaces/mode", data={"iface": "wlan1", "mode": "monitor"},
               follow_redirects=False)
    assert r.status_code == 403


# --- Part B COMMIT 1: default monitor interface persisted via settings -----
def test_settings_default_wifi_iface_persists(tmp_path):
    import pytest
    from types import SimpleNamespace
    from dashboard import settings as settings_mod

    cfg = Config(root=tmp_path)
    dc = SimpleNamespace(readonly=False)
    assert cfg.wifi_iface == "wlan1"                      # built-in default
    settings_mod.update(cfg, dc, {"wifi_iface": "wlan2"})
    assert cfg.wifi_iface == "wlan2"

    # simulate a restart: a fresh config re-applies the stored default
    cfg2 = Config(root=tmp_path)
    assert cfg2.wifi_iface == "wlan1"                     # default before apply
    settings_mod.apply_to(cfg2, SimpleNamespace(readonly=False))
    assert cfg2.wifi_iface == "wlan2"                     # stored default restored

    with pytest.raises(ValueError):
        settings_mod.update(cfg, dc, {"wifi_iface": "bad name!!"})


# --- Part B COMMIT 2: smart target selection ------------------------------
def test_scan_page_shows_discovery_panel(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    body = c.get("/scan?workflow=wifi_scan").text
    assert "Smart target selection" in body
    assert "Scan for Wi-Fi targets" in body
    assert "nmap" in body.lower()


def test_discover_wifi_route_passes_duration(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    from dashboard import discovery as disc
    seen = {}

    def fake(cfg, reg, seconds):
        seen["seconds"] = seconds
        return {"ok": True, "iface": "wlan1", "seconds": seconds, "error": "",
                "targets": [{"kind": "ap", "value": "AA:BB", "display": "Net · AA:BB"}]}

    monkeypatch.setattr(disc, "discover_wifi", fake)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/discover/wifi", data={"csrf": csrf, "seconds": "20"})
    assert r.status_code == 200
    j = r.json()
    assert j["ok"] and j["targets"][0]["value"] == "AA:BB"
    assert seen["seconds"] == "20"                    # per-use duration passed through


def test_discover_wifi_readonly_blocked(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path, readonly=True)
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/discover/wifi", data={"csrf": csrf, "seconds": "10"})
    assert r.status_code == 403


def test_discover_wifi_requires_csrf(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    r = c.post("/discover/wifi", data={"seconds": "10"})
    assert r.status_code == 403


def test_discover_nmap_route(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    from dashboard import discovery as disc
    monkeypatch.setattr(disc, "discover_hosts",
                        lambda subnet, seconds, **kw: {"ok": True, "subnet": subnet,
                            "error": "",
                            "targets": [{"kind": "host", "value": "10.0.0.5",
                                         "display": "10.0.0.5"}]})
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/discover/nmap", data={"csrf": csrf, "subnet": "10.0.0.0/24",
               "seconds": "10"})
    assert r.status_code == 200 and r.json()["targets"][0]["value"] == "10.0.0.5"


def test_discover_targets_poll_on_demand_with_one_adapter(tmp_path, monkeypatch):
    stub_host(monkeypatch)                            # single monitor adapter (wlan1)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login_csrf(c)
    j = c.get("/discover/targets").json()
    assert j["active"] is False and j["mode"] == "on_demand"


def test_background_mode_falls_back_on_scan_page_with_one_adapter(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from dashboard import settings as settings_mod
    stub_host(monkeypatch)
    # only wlan1 (USB) is monitor-capable; wlan0 (built-in) is not -> ONE adapter
    monkeypatch.setattr(interfaces_mod, "supports_monitor", lambda i: i == "wlan1")
    cfg, _, app = make_env(tmp_path)
    settings_mod.update(cfg, SimpleNamespace(readonly=False),
                        {"target_discovery_mode": "background"})
    c = TestClient(app)
    login(c)
    body = c.get("/scan?workflow=wifi_scan").text
    assert "second monitor adapter" in body          # fallback note shown
    assert "on_demand" in body                        # effective mode fell back


# --- COMMIT 2: force-release a stuck reservation ---------------------------
def test_force_release_frees_reservation(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    reg = app.state.iface_registry
    reg.claim("wlan1", "run-stuck", "monitor", label="Wi-Fi scan / Full Audit")
    c = TestClient(app)
    csrf = login_csrf(c)
    # the busy interface is offered in the force-release control
    assert "Force-release" in c.get("/interfaces").text
    r = c.post("/interfaces/release", data={"csrf": csrf, "iface": "wlan1"},
               follow_redirects=False)
    assert r.status_code == 200 and "Released wlan1" in r.text
    assert reg.busy_reason("wlan1", "anyone") == ""        # reservation gone


def test_force_release_blocked_in_readonly(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path, readonly=True)
    app.state.iface_registry.claim("wlan1", "run-stuck", "monitor")
    c = TestClient(app)
    csrf = login_csrf(c)
    r = c.post("/interfaces/release", data={"csrf": csrf, "iface": "wlan1"},
               follow_redirects=False)
    assert r.status_code == 403
    assert app.state.iface_registry.busy_reason("wlan1", "x") != ""   # still held


def test_force_release_requires_csrf(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    app.state.iface_registry.claim("wlan1", "run-stuck", "monitor")
    c = TestClient(app)
    login_csrf(c)
    r = c.post("/interfaces/release", data={"iface": "wlan1"}, follow_redirects=False)
    assert r.status_code == 403


# --- COMMIT 2: ESP sensor row in the hardware panel -----------------------
def _seed_esp(cfg, alive=True, run_id="2026-01-01_00-00_esp-monitor_hw1"):
    run = {
        "schema_version": 1, "run_id": run_id, "workflow": "esp_monitor", "target": "",
        "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:30Z",
        "findings": [],
        "assets": [{"ip": "esp:/dev/ttyACM0", "kind": "esp_sensor", "alive": alive,
                    "hostname": "ESP32-S3 Wi-Fi detection sensor", "vendor": "Espressif",
                    "extra": {"transport": "serial", "source": "/dev/ttyACM0",
                              "alive": alive, "busy": False, "mode": "sniffer"}}],
        "stats": {"hosts_up": 0, "assets_total": 1, "findings_total": 0,
                  "findings_by_severity": {"info": 0, "low": 0, "medium": 0,
                                           "high": 0, "critical": 0}}}
    (cfg.results_dir / f"{run_id}.json").write_text(json.dumps(run), encoding="utf-8")


def test_esp_row_renders_alive_from_status(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    cfg, _, app = make_env(tmp_path)
    _seed_esp(cfg, alive=True)
    c = TestClient(app)
    login(c)
    body = c.get("/interfaces").text
    assert "Attached hardware" in body
    assert "ESP32-S3" in body and "/dev/ttyACM0" in body
    assert "alive" in body


def test_esp_row_not_seen_without_data(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    body = c.get("/interfaces").text
    assert "ESP32-S3" in body and "not seen" in body
