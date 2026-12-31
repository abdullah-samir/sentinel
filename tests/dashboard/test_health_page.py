"""The Health page: a page for people, the same short JSON as ever for everything else."""
from __future__ import annotations

import subprocess

import pytest
from fastapi.testclient import TestClient

from core import readiness
from core.config import Config
from core.readiness import ProbeResult
from dashboard import health
from tests.dashboard.test_interfaces_panel import login_csrf, make_env, stub_host

RES = {"cpu_percent": 12.4, "cpu_count": 4, "temp_c": 51.2, "mem_total": 8e9, "mem_used": 2e9,
       "disk_total": 32e9, "disk_used": 16e9}


def test_meters_in_words():
    m = health.meters(RES)
    assert (m["cpu"]["value"], m["cpu"]["note"]) == ("12%", "of all 4 cores in use")
    assert (m["temp"]["value"], m["temp"]["note"], m["temp"]["pct"]) == ("51 °C", "normal", 60)
    assert (m["mem"]["value"], m["mem"]["note"]) == ("25%", "6.0 GB of 8.0 GB free")
    assert (m["disk"]["pct"], m["disk"]["note"]) == (50, "16.0 GB of 32.0 GB free")
    assert {x["level"] for x in m.values()} == {"ok"}


@pytest.mark.parametrize("change,key,level", [
    ({"cpu_percent": 95}, "cpu", "warn"), ({"temp_c": 72}, "temp", "warn"),
    ({"temp_c": 83.5}, "temp", "bad"), ({"mem_used": 7e9}, "mem", "warn"),
    ({"mem_used": 7.8e9}, "mem", "bad"), ({"disk_used": 28e9}, "disk", "warn"),
    ({"disk_used": 31.5e9}, "disk", "bad")])
def test_meters_warn(change, key, level):
    assert health.meters({**RES, **change})[key]["level"] == level


@pytest.mark.parametrize("res", [None, {}, {"cpu_percent": None, "temp_c": "hot", "mem_total": 0,
                                            "mem_used": 0, "disk_total": None}])
def test_what_cannot_be_read_is_unknown(res):
    assert {(m["value"], m["pct"]) for m in health.meters(res).values()} == {("unknown", 0)}


def test_services():
    rows = {r["name"]: r for r in health.services(False, {
        "provisioning": {"label": "ON, BUT NOT INSTALLED", "level": "warn", "notes": ["why"]},
        "mgmt": {"label": "OFF", "level": "off", "notes": []}})}
    assert rows["Wi-Fi set-up hotspot"] == {"name": "Wi-Fi set-up hotspot", "level": "warn",
                                            "label": "on, but not installed", "notes": ["why"]}
    assert rows["Management hotspot"]["level"] == ""            # off on purpose: no problem
    assert [r["label"] for r in health.services(None, {})] == ["running"] + ["unknown"] * 6


@pytest.mark.parametrize("answer,public", [
    ("inactive\nactive\n", True), ("active\ninactive\n", True), ("activating\nactive\n", True),
    ("inactive\ninactive\n", False), ("inactive\nfailed\n", False),
    ("inactive\nactivating\n", None), ("inactive\n", None), ("", None), (OSError("gone"), None)])
def test_either_tunnel_puts_the_dashboard_on_the_internet(tmp_path, monkeypatch, answer, public):
    """And that none runs is said only when both services have answered."""
    asked = []

    def systemctl(argv, **options):
        asked.append(argv)
        if isinstance(answer, Exception):
            raise answer
        return subprocess.CompletedProcess(argv, 3, answer, "")
    monkeypatch.setattr(readiness, "_which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(readiness.subprocess, "run", systemctl)
    assert readiness.system_health(Config(root=tmp_path))["tunnel_active"] is public
    assert [set(argv[2:]) for argv in asked] == [{"sentinel-tunnel.service",
                                                  "cloudflared.service"}]


def test_what_a_tunnel_means_in_words():
    row = {state: next(r for r in health.services(state, {}) if "tunnel" in r["name"])
           for state in (True, False, None)}
    assert [r["label"] for r in row.values()] == ["on", "off", "unknown"]
    assert "from the internet" in row[True]["notes"][0]
    assert "nobody can open the dashboard from the internet" in row[False]["notes"][0]
    assert "on the Pi itself only" in health.services(False, {})[0]["notes"][0]
    assert health.services(True, {})[0]["notes"] == []              # the tunnel's row says how
    assert "could not be read" in row[None]["notes"][0]


@pytest.mark.parametrize("state,said", [
    ({"installed": True, "active": True}, [("running", "ok"), ("on", "ok"), ("ready", "ok")]),
    ({"installed": True, "active": False}, [("installed, but not running", "warn")] * 3),
    ({"installed": False, "active": False}, [("not installed", "")] * 3)])
def test_the_panel_the_daily_update_and_the_witness_are_listed(state, said):
    rows = health.services(None, {}, {u: state for u in health.UNITS})[-3:]
    assert [r["name"] for r in rows] == ["Front panel", "Daily data update", "Scan witness"]
    assert [(r["label"], r["level"]) for r in rows] == said
    assert all(bool(r["notes"]) != state["active"] for r in rows)


@pytest.fixture
def client(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    import dashboard.app as app_mod
    monkeypatch.setattr(app_mod, "read_resources", lambda: dict(RES))
    monkeypatch.setattr(app_mod.readiness_mod, "probe_module", lambda cfg, name, contact=False: {
        "red.recon_nmap": ProbeResult(name, True, "", "limited: no root, so slower scans"),
        "red.wifi_scan": ProbeResult(name, False, "airodump-ng not installed"),
    }.get(name, ProbeResult(name, True)))
    return TestClient(make_env(tmp_path)[2])


HTML = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}


def test_a_monitor_still_gets_json_without_signing_in(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert set(r.json()) == {"status", "version", "modules", "runs", "free_disk_bytes"}


def test_a_browser_gets_the_page_once_signed_in(client):
    r = client.get("/health", headers=HTML, follow_redirects=False)
    assert r.status_code in (302, 303) and "/login" in r.headers["location"]
    assert client.get("/api/health/meters").status_code == 401
    login_csrf(client)
    page = client.get("/health", headers=HTML)
    assert page.status_code == 200 and "51 °C" in page.text
    assert "airodump-ng not installed" in page.text and "no root, so slower scans" in page.text
    assert "CVE records (NVD)" in page.text and ">missing<" in page.text      # none downloaded here
    assert 'id="do-data"' in page.text and "Update with:" not in page.text    # there is a button
    assert client.get("/api/health/meters").json()["disk"]["pct"] == 50


def test_cloudflares_tunnel_is_named_on_the_health_and_the_scan_page(client, monkeypatch):
    monkeypatch.setattr(readiness, "_service_active", lambda units: "cloudflared.service" in units)
    login_csrf(client)
    assert "can open the sign-in page from the internet" in client.get("/health", headers=HTML).text
    assert ">up<" in client.get("/scan").text.split("Tunnel:")[1][:120]


def test_the_modules_page_says_what_is_limited(client):
    login_csrf(client)
    text = client.get("/modules").text
    assert "limited: no root, so slower scans" in text and "airodump-ng not installed" in text
