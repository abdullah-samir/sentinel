# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Launcher inputs for the input-driven skips: a per-run CREDENTIALS secret that
unblocks credentialed checks (and is never persisted anywhere), and the
blue.passive_intel capture-interface / pcap options.

The security contract: the credentials value must never enter the options dict,
the launch sidecar, the schedule store, the run JSON, or the report — it rides a
separate path straight onto the in-memory per-run Config."""
from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from core.credentials import has_credentials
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


# --- credentials_from_form validation -------------------------------------
def test_credentials_from_form_valid():
    assert launcher.credentials_from_form({"scan_credentials": "root:toor"}) == "root:toor"


def test_credentials_from_form_blank_is_empty():
    assert launcher.credentials_from_form({}) == ""
    assert launcher.credentials_from_form({"scan_credentials": "   "}) == ""


def test_credentials_from_form_requires_user_pass_shape():
    with pytest.raises(ValueError):
        launcher.credentials_from_form({"scan_credentials": "noColonHere"})
    with pytest.raises(ValueError):
        launcher.credentials_from_form({"scan_credentials": ":onlypass"})


def test_credentials_from_form_length_capped():
    with pytest.raises(ValueError):
        launcher.credentials_from_form({"scan_credentials": "u:" + "x" * 300})


# --- apply_credentials ----------------------------------------------------
def test_apply_credentials_sets_only_on_the_copy(tmp_path):
    base = Config(root=tmp_path)
    assert base.scan_credentials == ""
    run_cfg = launcher.apply_credentials(base, "admin:hunter2")
    assert run_cfg.scan_credentials == "admin:hunter2"
    assert base.scan_credentials == ""          # original untouched
    assert has_credentials(run_cfg) is True
    # blank leaves it unchanged (same object identity is fine)
    assert launcher.apply_credentials(base, "").scan_credentials == ""


# --- the secret never reaches the options dict or the launch sidecar ------
def test_scan_credentials_not_an_option(tmp_path):
    cfg, _, _ = _env(tmp_path)
    groups = dict(launcher.workflow_option_groups(cfg, "vuln_audit"))
    all_keys = {s["key"] for specs in groups.values() for s in specs}
    assert "scan_credentials" not in all_keys
    opts = launcher.parse_options(cfg, "vuln_audit",
                                  {"scan_credentials": "root:toor"})
    assert "scan_credentials" not in opts


def test_save_launch_scrubs_secret_even_if_passed_in_options(tmp_path):
    cfg, _, _ = _env(tmp_path)
    # Even a buggy caller that folds the secret into options can't leak it.
    launcher.save_launch(cfg, "2026-01-01_00-00_vuln-audit_10-0-0-0-24_abc123",
                         "vuln_audit", "10.0.0.0/24",
                         {"nmap_timeout": 300, "scan_credentials": "root:toor"})
    written = (cfg.reports_dir /
               "2026-01-01_00-00_vuln-audit_10-0-0-0-24_abc123.launch.json").read_text()
    assert "root:toor" not in written and "scan_credentials" not in written
    assert json.loads(written)["options"]["nmap_timeout"] == 300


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
                                   "passive_intel_scope": "10.10.1.0/24"})
    run_cfg = launcher.config_from_options(cfg, opts)
    assert run_cfg.passive_intel_interface == "wlan0"
    assert run_cfg.passive_intel_pcap == "/data/cap.pcap"
    assert run_cfg.passive_intel_scope == "10.10.1.0/24"


def test_ids_monitor_options_flow_to_config(tmp_path):
    cfg, _, _ = _env(tmp_path, steps="red.recon_nmap, blue.ids_monitor")
    groups = dict(launcher.workflow_option_groups(cfg, "vuln_audit"))
    assert "blue.ids_monitor" in groups
    opts = launcher.parse_options(cfg, "vuln_audit",
                                  {"ids_interface": "eth0", "ids_pcap": "/data/ids.pcap",
                                   "ids_scope": "10.10.1.0/24"})
    run_cfg = launcher.config_from_options(cfg, opts)
    assert run_cfg.ids_interface == "eth0"
    assert run_cfg.ids_pcap == "/data/ids.pcap"
    assert run_cfg.ids_scope == "10.10.1.0/24"


# --- the scan page renders the masked field + passive panel ---------------
def test_scan_page_renders_masked_credentials_field(tmp_path):
    cfg, dc, app = _env(tmp_path)
    with TestClient(app) as c:
        _login(c)
        html = c.get("/scan?workflow=vuln_audit").text
    assert 'type="password"' in html and 'name="scan_credentials"' in html
    assert "never stored" in html
    # passive_intel options show up too
    assert 'name="passive_intel_interface"' in html
    assert 'name="passive_intel_pcap"' in html
