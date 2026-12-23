# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The interactive /topology dashboard page + /api/topology: auth, one row per
L3 host, server-authoritative role derivation (core/gateway/endpoint via the
shared core.topology_roles helper, no hardcoded gateway IP), no FontAwesome
dependency, and a graceful empty-state. What the map shows and how it is drawn:
test_topology_map.py."""
from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from core import scope as scope_mod
from core.config import Config
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def _env(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=False, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def _login(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)


def _seed(cfg, assets, run_id="2026-01-01_00-00_full-spectrum_10-77-1-0-24_abc123"):
    run = {"schema_version": 1, "run_id": run_id, "workflow": "full_spectrum",
           "target": "10.77.1.0/24", "started_at": "2026-01-01T00:00:00Z",
           "finished_at": "2026-01-01T00:01:00Z", "findings": [], "assets": assets,
           "stats": {"hosts_up": len(assets)}}
    (cfg.results_dir / f"{run_id}.json").write_text(json.dumps(run), encoding="utf-8")


_ASSETS = [
    {"ip": "10.77.1.1", "device_type": "Router / DNS gateway", "vendor": "Acme"},
    {"ip": "10.77.1.50", "device_type": "server", "open_ports": [22, 80], "hostname": "nas"},
    {"ip": "10.77.1.99", "device_type": "Raspberry Pi", "vendor": "RPi"},   # the appliance
    {"ip": "192.168.1.8", "device_type": "", "vendor": ""},                 # not in the target
    {"ip": "", "mac": "aa:bb:cc:dd:ee:ff"},                                 # MAC-only -> dropped
]


# --- auth -----------------------------------------------------------------
def test_topology_requires_login(tmp_path):
    _, _, app = _env(tmp_path)
    with TestClient(app) as c:
        r = c.get("/topology", follow_redirects=False)
    assert r.status_code == 303 and "/login" in r.headers.get("location", "")


def test_api_topology_requires_login(tmp_path):
    _, _, app = _env(tmp_path)
    with TestClient(app) as c:
        r = c.get("/api/topology")
    assert r.status_code == 401


# --- rendering + roles ----------------------------------------------------
def test_topology_renders_one_node_per_l3_host(tmp_path, monkeypatch):
    cfg, dc, app = _env(tmp_path)
    _seed(cfg, _ASSETS)
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {"10.77.1.99"})
    with TestClient(app) as c:
        _login(c)
        html = c.get("/topology").text
    # The script draws the map now, so the server's own list of the devices is what can be
    # counted here: 3 hosts of the scanned network (it was 4, with an address outside it that
    # only turned up in the traffic; that one is a note now). The MAC-only row is dropped.
    assert re.findall(r'<tr data-ip="([\d.]+)"', html) == ["10.77.1.1", "10.77.1.50", "10.77.1.99"]
    assert 'id="topology-heading-count">3</span>' in html
    assert "1 address outside the scanned network" in html


def test_role_derivation_no_hardcoded_gateway(tmp_path, monkeypatch):
    cfg, dc, app = _env(tmp_path)
    _seed(cfg, _ASSETS)
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {"10.77.1.99"})
    with TestClient(app) as c:
        _login(c)
        html = c.get("/topology").text
    def role_of(ip):
        m = re.search(r'data-ip="' + re.escape(ip) + r'"[^>]*data-role="([a-z]+)"', html)
        return m.group(1) if m else None
    assert role_of("10.77.1.1") == "gateway"       # router device_type
    assert role_of("10.77.1.99") == "core"         # appliance (scanner_ips)
    assert role_of("10.77.1.50") == "endpoint"
    assert role_of("192.168.1.8") is None          # outside the target: not a device of the map
    # no hardcoded gateway in the route, nor in what it calls
    root = Path(__file__).resolve().parents[2]
    for name in ("dashboard/app.py", "dashboard/topology_data.py", "core/topology_roles.py"):
        assert "192.168.1.8" not in (root / name).read_text(encoding="utf-8")


def test_topology_has_no_fontawesome(tmp_path, monkeypatch):
    cfg, dc, app = _env(tmp_path)
    _seed(cfg, _ASSETS)
    monkeypatch.setattr(scope_mod, "local_ips", lambda: set())
    with TestClient(app) as c:
        _login(c)
        html = c.get("/topology").text
    assert "fa-" not in html and 'class="fas' not in html
    assert "<svg" in html                          # the self-hosted icon macro


# --- empty / bad-run resilience -------------------------------------------
def test_topology_empty_state_without_runs(tmp_path):
    _, dc, app = _env(tmp_path)
    with TestClient(app) as c:
        _login(c)
        r = c.get("/topology")
    assert r.status_code == 200 and "topology-empty" in r.text
    assert 'data-empty="1"' in r.text


def test_topology_bad_run_falls_back(tmp_path, monkeypatch):
    cfg, dc, app = _env(tmp_path)
    _seed(cfg, _ASSETS)
    monkeypatch.setattr(scope_mod, "local_ips", lambda: set())
    with TestClient(app) as c:
        _login(c)
        r = c.get("/topology?run=not-a-real-run-id")
    assert r.status_code == 200          # falls back to latest, no 500


def test_topology_corrupt_run_degrades_not_500(tmp_path, monkeypatch):
    cfg, dc, app = _env(tmp_path)
    (cfg.results_dir / "2026-01-02_00-00_full-spectrum_x_bad999.json").write_text(
        "{this is not valid json", encoding="utf-8")   # the only (newest) run
    monkeypatch.setattr(scope_mod, "local_ips", lambda: set())
    with TestClient(app) as c:
        _login(c)
        r = c.get("/topology")
        j = c.get("/api/topology")
    assert r.status_code == 200 and "topology-empty" in r.text   # not a 500
    assert j.status_code == 200 and j.json()["hosts"] == []


def test_topology_pins_live_refresh_to_specific_run(tmp_path, monkeypatch):
    cfg, dc, app = _env(tmp_path)
    rid = "2026-01-01_00-00_full-spectrum_10-77-1-0-24_abc123"
    _seed(cfg, _ASSETS, run_id=rid)
    monkeypatch.setattr(scope_mod, "local_ips", lambda: set())
    with TestClient(app) as c:
        _login(c)
        pinned = c.get(f"/topology?run={rid}").text
        latest = c.get("/topology").text
    # The page says which run was chosen (it was a script variable, pinnedRun). A chosen run is
    # refreshed only while it is running; test_topology_behaviour.py runs the script to see that.
    assert f'id="topology" data-run="{rid}"' in pinned
    # The latest view follows live (no run named).
    assert 'id="topology" data-run=""' in latest


# --- API contract ---------------------------------------------------------
def test_api_topology_contract(tmp_path, monkeypatch):
    cfg, dc, app = _env(tmp_path)
    _seed(cfg, _ASSETS)
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {"10.77.1.99"})
    with TestClient(app) as c:
        _login(c)
        data = c.get("/api/topology").json()
    assert "hosts" in data and len(data["hosts"]) == 3     # 4 before: see the first test
    h = data["hosts"][0]
    for key in ("ip", "vendor", "hostname", "mac", "role", "subnet", "open_ports"):
        assert key in h
    assert {x["role"] for x in data["hosts"]} == {"core", "gateway", "endpoint"}


# --- run picker (view any past scan) --------------------------------------
def test_topology_run_picker_selects_pinned_run(tmp_path, monkeypatch):
    # The picker must show a <selected> option for the pinned run even when it is NOT
    # among the newest 50 listed — else it would mislabel the view as 'Latest run (live)'
    # while actually showing a pinned historical scan.
    cfg, dc, app = _env(tmp_path)
    monkeypatch.setattr(scope_mod, "local_ips", lambda: set())
    # 55 runs, identical started_at -> run_rows sorts by run_id desc; r000 sorts LAST.
    for i in range(55):
        _seed(cfg, _ASSETS,
              run_id=f"2026-02-01_00-00_full-spectrum_10-77-1-0-24_r{i:03d}")
    old = "2026-02-01_00-00_full-spectrum_10-77-1-0-24_r000"   # outside the newest 50
    with TestClient(app) as c:
        _login(c)
        pinned = c.get(f"/topology?run={old}").text
        latest = c.get("/topology").text
    # pinned view: exactly the pinned run's option is selected (not 'Latest')
    assert re.search(rf'<option value="{re.escape(old)}"[^>]*selected', pinned)
    assert re.search(r'<option value="latest"\s*>', pinned)      # Latest NOT selected
    # latest view: the 'Latest run (live)' option is the selected one
    assert re.search(r'<option value="latest"\s+selected', latest)


def test_topology_run_picker_latest_selected_with_blank_run_ids(tmp_path, monkeypatch):
    # A parseable run JSON missing run_id must not steal the 'selected' from Latest.
    cfg, dc, app = _env(tmp_path)
    monkeypatch.setattr(scope_mod, "local_ips", lambda: set())
    _seed(cfg, _ASSETS, run_id="2026-03-01_00-00_full-spectrum_10-77-1-0-24_good01")
    # a run file whose JSON has an empty run_id (filename differs so it still loads)
    bad = {"schema_version": 1, "run_id": "", "workflow": "full_spectrum",
           "target": "10.77.1.0/24", "started_at": "2026-03-02T00:00:00Z",
           "finished_at": "2026-03-02T00:01:00Z", "findings": [], "assets": _ASSETS,
           "stats": {"hosts_up": 1}}
    (cfg.results_dir / "2026-03-02_00-00_blank.json").write_text(json.dumps(bad), "utf-8")
    with TestClient(app) as c:
        _login(c)
        latest = c.get("/topology").text
    assert re.search(r'<option value="latest"\s+selected', latest)
    assert '<option value="" selected' not in latest     # the blank-id row never wins
