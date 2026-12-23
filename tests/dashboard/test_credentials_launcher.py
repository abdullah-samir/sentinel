# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Launcher inputs for the input-driven skips: the capture-interface / pcap options of
blue.passive_intel and blue.ids_monitor. There is no field for credentials, because no check
logs in to a device: what an older page still sends is dropped, never stored."""
from __future__ import annotations

import re

from fastapi.testclient import TestClient

from core.config import Config
from dashboard import launcher
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "correct-horse-battery-staple"
SECRET = "fixed-test-secret-0123456789abcdef"


def _env(tmp_path, steps="red.recon_nmap, blue.passive_intel"):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    cfg.reports_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(
        f"vuln_audit: {{ profile: deep, steps: [{steps}] }}\n", encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=False, path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc)


def _login(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
           follow_redirects=False)
    return csrf


# --- passive_intel launcher options ---------------------------------------
def test_passive_intel_option_group_present(tmp_path):
    cfg, _, _ = _env(tmp_path)
    groups = dict(launcher.workflow_option_groups(cfg, "vuln_audit"))
    assert "blue.passive_intel" in groups
    keys = {s["key"] for s in groups["blue.passive_intel"]}
    assert {"passive_intel_interface", "passive_intel_pcap"} <= keys


def test_passive_intel_options_flow_to_config(tmp_path):
    cfg, _, _ = _env(tmp_path)
    opts = launcher.parse_options(cfg, "vuln_audit",
                                  {"passive_intel_interface": "wlan0",
                                   "passive_intel_pcap": "/data/cap.pcap",
                                   "passive_intel_scope": "10.77.1.0/24"})
    run_cfg = launcher.config_from_options(cfg, opts)
    assert run_cfg.passive_intel_interface == "wlan0"
    assert run_cfg.passive_intel_pcap == "/data/cap.pcap"
    assert run_cfg.passive_intel_scope == "10.77.1.0/24"


def test_ids_monitor_options_flow_to_config(tmp_path):
    cfg, _, _ = _env(tmp_path, steps="red.recon_nmap, blue.ids_monitor")
    groups = dict(launcher.workflow_option_groups(cfg, "vuln_audit"))
    assert "blue.ids_monitor" in groups
    opts = launcher.parse_options(cfg, "vuln_audit",
                                  {"ids_interface": "eth0", "ids_pcap": "/data/ids.pcap",
                                   "ids_scope": "10.77.1.0/24"})
    run_cfg = launcher.config_from_options(cfg, opts)
    assert run_cfg.ids_interface == "eth0"
    assert run_cfg.ids_pcap == "/data/ids.pcap"
    assert run_cfg.ids_scope == "10.77.1.0/24"


# --- the scan page -----------------------------------------------------------
def test_scan_page_renders_the_passive_panel_and_no_credentials_field(tmp_path):
    cfg, dc, app = _env(tmp_path)
    with TestClient(app) as c:
        _login(c)
        html = c.get("/scan?workflow=vuln_audit").text
    assert 'name="passive_intel_interface"' in html
    assert 'name="passive_intel_pcap"' in html
    assert "scan_credentials" not in html and 'type="password"' not in html


def test_credentials_sent_by_an_older_page_are_dropped(tmp_path):
    cfg, _, _ = _env(tmp_path)
    form = {"scan_credentials": "svc:not-a-real-one", "nmap_timeout": "300"}
    options = launcher.parse_options(cfg, "vuln_audit", form)
    assert options["nmap_timeout"] == 300 and "not-a-real-one" not in str(options)
