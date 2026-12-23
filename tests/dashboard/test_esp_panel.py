"""Dashboard ESP panel tests (FastAPI TestClient; deterministic, no hardware)."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from dashboard.esp_bridge import EspBridge

PW = "hunter2-correct-horse"
SECRET = "fixed-test-secret-0123456789abcdef"


def make_env(tmp_path, readonly=False):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / "workflows.yaml").write_text(
        "quick_recon: { steps: [red.recon_nmap] }\n"
        "esp_monitor: { steps: [blue.esp_sensor] }\n", encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def login(client):
    r = client.get("/login")
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', r.text).group(1)
    client.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
                follow_redirects=False)


def seed_esp_run(cfg, run_id="2026-01-01_00-00_esp-monitor_abc123"):
    run = {
        "schema_version": 1, "run_id": run_id, "workflow": "esp_monitor", "target": "",
        "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:30Z",
        "findings": [{
            "finding_id": "f-0001", "module": "blue.esp_sensor", "type": "evil_twin",
            "severity": "high", "target": "AA:BB:CC:00:11:22",
            "title": "ESP: Evil twin (duplicate SSID) — AA:BB:CC:00:11:22",
            "detail": "1 occurrence(s). SSID=CampusWiFi, channel=6.",
            "evidence": "1x type=evil_twin mac=AA:BB:CC:00:11:22 ch=6",
            "timestamp": "2026-01-01T00:00:10Z", "tags": ["wireless", "esp"]}],
        "assets": [{"ip": "esp:/dev/ttyACM0", "kind": "esp_sensor", "alive": True,
                    "hostname": "ESP32-S3 Wi-Fi detection sensor", "vendor": "Espressif",
                    "extra": {"transport": "serial", "source": "/dev/ttyACM0",
                              "alive": True, "busy": False, "heartbeats": 5,
                              "mode": "sniffer", "channel": 6, "frames_seen": 1234,
                              "detections_total": 3}}],
        "stats": {"hosts_up": 0, "assets_total": 1, "findings_total": 1,
                  "findings_by_severity": {"info": 0, "low": 0, "medium": 0,
                                           "high": 1, "critical": 0}}}
    (cfg.results_dir / f"{run_id}.json").write_text(json.dumps(run), encoding="utf-8")


def test_esp_panel_requires_auth(tmp_path):
    _, _, app = make_env(tmp_path)
    r = TestClient(app).get("/esp", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_esp_panel_empty_state(tmp_path):
    _, _, app = make_env(tmp_path)
    client = TestClient(app)
    login(client)
    r = client.get("/esp")
    assert r.status_code == 200
    assert "No ESP data yet" in r.text
    # esp_monitor is a known workflow + not readonly -> a run button is offered
    assert 'action="/run/esp_monitor"' in r.text


def test_esp_panel_shows_status_and_detections(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_esp_run(cfg)
    client = TestClient(app)
    login(client)
    r = client.get("/esp")
    assert r.status_code == 200
    assert "ALIVE" in r.text
    assert "evil_twin" in r.text
    assert "AA:BB:CC:00:11:22" in r.text
    assert "sniffer" in r.text               # mode from status
    assert "/dev/ttyACM0" in r.text          # source


def test_esp_panel_readonly_hides_run_button(tmp_path):
    cfg, _, app = make_env(tmp_path, readonly=True)
    seed_esp_run(cfg)
    client = TestClient(app)
    login(client)
    r = client.get("/esp")
    assert r.status_code == 200
    assert 'action="/run/esp_monitor"' not in r.text


# --- the 2.4 GHz table ------------------------------------------------------
FIX = Path(__file__).parent / "fixtures"


def fixture(name):
    return json.loads((FIX / f"{name}_sample.json").read_text(encoding="utf-8"))


def scan_result(passes=4, hits=3, **over):
    return {"t": "scan_result", "ok": True, "passes": passes, "channels_total": 80, "mode": "r",
            "modules": [{"id": 1, "ok": True, "hits": [{"ch": 26, "freq": 2426, "hits": hits}]}],
            **over}


@pytest.fixture
def live_page(tmp_path):
    """live_page(frame, ...): the /esp page once a real bridge has heard these frames."""
    _, _, app = make_env(tmp_path)
    app.state.esp_bridge = EspBridge(Config(root=tmp_path, esp_serial_port="/dev/fake"))
    client = TestClient(app)
    login(client)

    def show(*frames):
        for frame in (fixture("heartbeat"), *frames):
            app.state.esp_bridge._route_line(json.dumps(frame))
        return client.get("/esp").text
    return show


STANDBY, START, STOP = (fixture(n) for n in ("status_result", "ctrl_result_start",
                                             "ctrl_result_stop"))
SURVEY = "2.4 GHz channels in use"


def test_live_panel_shows_the_latest_sweep(live_page):
    assert SURVEY not in live_page()
    html = live_page(STANDBY, scan_result())
    assert "2426 MHz" in html and "75.0%" in html and "BLE advertising 38" in html
    assert "channels only" not in html
    assert 'href="/run/"' not in html                # there is no run behind live data


@pytest.mark.parametrize("before", [(START,), (STANDBY, START), (STANDBY, fixture("boot")), ()])
def test_live_panel_never_shows_the_sensors_own_signal(live_page, before):
    """A sweep made while the radios transmit, or while nobody knows whether they do."""
    html = live_page(*before, scan_result(50, 50))
    assert SURVEY not in html
    html = live_page(STOP, scan_result(4, 1))
    assert "25.0%" in html and "100.0%" not in html
    assert "25.0%" in live_page(START, scan_result(50, 50))    # the last good one stays


def test_live_panel_does_not_mix_modes(live_page):
    few = scan_result(200, 200, mode="b", mode_name="ble <i>advertising</i>", channels_total=3)
    html = live_page(STANDBY, few)
    assert "100.0%" in html and "3 channels only" in html
    assert "ble &lt;i&gt;advertising" in html and "<i>advertising" not in html
    html = live_page(STANDBY, few, scan_result(4, 1, t="search_result"))
    assert "of 4 listening passes" in html and "25.0%" in html and "channels only" not in html


def test_recorded_panel_shows_the_runs_survey_escaped(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_esp_run(cfg)
    path = next(cfg.results_dir.glob("*.json"))
    run = json.loads(path.read_text())
    run["stats"]["rf"] = {"sweep_passes": 70, "band": "busy", "busiest_channels": [
        {"mhz": 2437, "busy_pct": 41.5, "nearby": "<script>x</script>"}, "junk"]}
    path.write_text(json.dumps(run))
    client = TestClient(app)
    login(client)
    html = client.get("/esp").text
    assert "2437 MHz" in html and "41.5%" in html and "(busy)" in html
    assert "<script>x</script>" not in html


def test_panel_survives_a_malformed_summary(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_esp_run(cfg)
    path = next(cfg.results_dir.glob("*.json"))
    client = TestClient(app)
    login(client)
    for bad in (None, "x", [], {"sweep_passes": 5, "busiest_channels": "x"}, {"band": 3}):
        run = json.loads(path.read_text())
        run["stats"]["rf"] = bad
        path.write_text(json.dumps(run))
        assert client.get("/esp").status_code == 200


# --- launch options ---------------------------------------------------------
def test_launcher_offers_and_applies_the_sensor_options(tmp_path):
    from dashboard import launcher
    cfg, _, _ = make_env(tmp_path)
    cfg.esp_scan_sweeps = 80                         # a stored setting is the form's default
    groups = dict(launcher.workflow_option_groups(cfg, "esp_monitor"))
    defaults = {s["key"]: s["default"] for s in groups["blue.esp_sensor"]}
    assert defaults == {"esp_listen_seconds": 30, "esp_active_sweep": "", "esp_scan_sweeps": 80,
                        "esp_search_sweeps": 20, "esp_lookback_seconds": 0}

    def launched(**form):
        opts = launcher.parse_options(cfg, "esp_monitor", form)
        return launcher.config_from_options(cfg, opts)
    run = launched(esp_listen_seconds="120", esp_active_sweep="off", esp_scan_sweeps="0",
                   esp_search_sweeps="200", esp_lookback_seconds="3600")
    assert (run.esp_listen_seconds, run.esp_active_sweep, run.esp_scan_sweeps,
            run.esp_search_sweeps, run.esp_lookback_seconds) == (120, False, 0, 200, 3600)
    untouched = launched()
    assert untouched.esp_active_sweep is True and untouched.esp_scan_sweeps == 80
    cfg.esp_active_sweep = False                     # switched off in the environment ...
    assert launched().esp_active_sweep is False      # ... stays off unless asked for
    assert launched(esp_active_sweep="on").esp_active_sweep is True


@pytest.mark.parametrize("key,value", [("esp_scan_sweeps", "201"), ("esp_search_sweeps", "-1"),
                                       ("esp_scan_sweeps", "5; start"),
                                       ("esp_listen_seconds", "99999"),
                                       ("esp_active_sweep", "start")])
def test_launcher_rejects_values_the_console_would_not_take(tmp_path, key, value):
    from dashboard import launcher
    cfg, _, _ = make_env(tmp_path)
    with pytest.raises(ValueError):
        launcher.parse_options(cfg, "esp_monitor", {key: value})


def test_scan_page_renders_the_options(tmp_path):
    _, _, app = make_env(tmp_path)
    client = TestClient(app)
    login(client)
    html = client.get("/scan?workflow=esp_monitor").text
    for key in ("esp_listen_seconds", "esp_active_sweep", "esp_scan_sweeps",
                "esp_search_sweeps", "esp_lookback_seconds"):
        assert f'name="{key}"' in html
