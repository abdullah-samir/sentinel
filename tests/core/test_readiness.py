# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine L2 — real readiness probes + appliance health.

Deterministic: every host primitive (which, euid, caps, adapter detect, file
presence, service state, free disk/mem) is monkeypatched. No scan/network.
Covers available / missing / adapter-busy per probe, the resolve_plan adapter,
and system_health shape.
"""
from __future__ import annotations

import core.readiness as R
from core.config import Config


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


# --- binary-backed probes ---------------------------------------------------
def test_recon_and_nse_follow_nmap(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_which", lambda p: "/usr/bin/nmap" if p == "nmap" else None)
    assert R.probe_module(cfg, "red.recon_nmap").ok
    assert R.probe_module(cfg, "red.nse_enum").ok
    monkeypatch.setattr(R, "_which", lambda p: None)
    r = R.probe_module(cfg, "red.recon_nmap")
    assert not r.ok and "nmap not installed" in r.reason


def test_vhost_follows_httpx(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_which", lambda p: "/x/httpx" if p == "httpx" else None)
    assert R.probe_module(cfg, "red.vhost_enum").ok
    monkeypatch.setattr(R, "_which", lambda p: None)
    assert not R.probe_module(cfg, "red.vhost_enum").ok


# --- cve_verify / pd_scan: binary + templates ------------------------------
def test_cve_verify_needs_nuclei_and_templates(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_which", lambda p: "/x/nuclei" if p == "nuclei" else None)
    monkeypatch.setattr(R, "templates_present", lambda c: True, raising=False)
    import core.projectdiscovery as pd
    monkeypatch.setattr(pd, "templates_present", lambda c: True)
    assert R.probe_module(cfg, "red.cve_verify").ok
    monkeypatch.setattr(pd, "templates_present", lambda c: False)
    r = R.probe_module(cfg, "red.cve_verify")
    assert not r.ok and "templates" in r.reason
    monkeypatch.setattr(R, "_which", lambda p: None)
    r = R.probe_module(cfg, "red.cve_verify")
    assert not r.ok and "nuclei not installed" in r.reason


def test_pd_scan_disabled_flag(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path, pd_enabled=False)
    r = R.probe_module(cfg, "red.pd_scan")
    assert not r.ok and "disabled" in r.reason


# --- device_enrich: OUI file ------------------------------------------------
def test_device_enrich_needs_oui_file(monkeypatch, tmp_path):
    oui = tmp_path / "oui.txt"
    oui.write_text("00-11-22  Cisco\n", encoding="utf-8")
    cfg = _cfg(tmp_path, oui_db_path=str(oui))
    assert R.probe_module(cfg, "blue.device_enrich").ok
    cfg2 = _cfg(tmp_path, oui_db_path="")
    r = R.probe_module(cfg2, "blue.device_enrich")
    assert not r.ok and "OUI" in r.reason


# --- vuln_match: cache present ----------------------------------------------
def test_vuln_match_reports_missing_db(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path, vuln_db_path="data/state/nope.sqlite")
    import core.vuln as vuln
    monkeypatch.setattr(vuln, "open_db", lambda p: None)
    r = R.probe_module(cfg, "blue.vuln_match")
    assert not r.ok and "vulnerability database" in r.reason


# --- passive_intel / ids_monitor: binary + capability + ruleset -------------
def test_passive_intel_binary_and_capability(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_which", lambda p: "/opt/zeek/bin/zeek")
    monkeypatch.setattr(R, "_euid", lambda: 0)             # root -> capture permitted
    assert R.probe_module(cfg, "blue.passive_intel").ok
    monkeypatch.setattr(R, "_euid", lambda: 1000)
    monkeypatch.setattr(R, "has_cap_net_raw", lambda p: False)
    r = R.probe_module(cfg, "blue.passive_intel")
    assert not r.ok and "cap_net_raw" in r.reason
    monkeypatch.setattr(R, "_which", lambda p: None)
    assert "zeek not installed" in R.probe_module(cfg, "blue.passive_intel").reason


def test_ids_monitor_needs_ruleset(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_which", lambda p: "/usr/bin/suricata")
    monkeypatch.setattr(R, "_euid", lambda: 0)
    import core.suricata as suri
    monkeypatch.setattr(suri, "ruleset_present", lambda c: False)
    monkeypatch.setattr(suri, "ruleset_meta", lambda c: {})
    r = R.probe_module(cfg, "blue.ids_monitor")
    assert not r.ok and "ruleset missing" in r.reason
    monkeypatch.setattr(suri, "ruleset_present", lambda c: True)
    assert R.probe_module(cfg, "blue.ids_monitor").ok


# --- kismet / wifi_scan: a FREE monitor adapter (point-in-time) -------------
def test_kismet_needs_binary_and_free_adapter(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_which", lambda p: "/usr/bin/kismet")
    import plugins.blue.kismet_monitor as km
    monkeypatch.setattr(km, "detect_adapter", lambda c: "wlan1")
    r = R.probe_module(cfg, "blue.kismet_monitor")
    assert r.ok and r.detail == "wlan1"
    monkeypatch.setattr(km, "detect_adapter", lambda c: None)       # adapter busy/absent
    r = R.probe_module(cfg, "blue.kismet_monitor")
    assert not r.ok and "monitor-capable adapter" in r.reason
    monkeypatch.setattr(R, "_which", lambda p: None)
    assert "kismet not installed" in R.probe_module(cfg, "blue.kismet_monitor").reason


def test_wifi_scan_needs_free_adapter(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    import plugins.blue.kismet_monitor as km
    monkeypatch.setattr(km, "detect_adapter", lambda c: None)
    assert not R.probe_module(cfg, "red.wifi_scan").ok


# --- esp: serial port or url ------------------------------------------------
def test_esp_serial_presence(monkeypatch, tmp_path):
    port = tmp_path / "ttyACM0"
    port.write_text("", encoding="utf-8")
    cfg = _cfg(tmp_path, esp_serial_port=str(port), esp_url="")
    assert R.probe_module(cfg, "blue.esp_sensor").ok
    cfg2 = _cfg(tmp_path, esp_serial_port=str(tmp_path / "absent"), esp_url="")
    assert not R.probe_module(cfg2, "blue.esp_sensor").ok
    cfg3 = _cfg(tmp_path, esp_serial_port="", esp_url="http://10.10.1.50")
    assert R.probe_module(cfg3, "blue.esp_sensor").ok


# --- capture privilege ------------------------------------------------------
def test_capture_privilege(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_which", lambda p: "/usr/bin/tshark")
    monkeypatch.setattr(R, "_euid", lambda: 0)
    assert R.probe_module(cfg, "blue.capture_tshark").ok
    monkeypatch.setattr(R, "_euid", lambda: 1000)
    monkeypatch.setattr(R, "has_cap_net_raw", lambda p: False)
    monkeypatch.setattr(R, "_in_group", lambda g: False)
    r = R.probe_module(cfg, "blue.capture_tshark")
    assert not r.ok and "wireshark group" in r.reason
    monkeypatch.setattr(R, "_in_group", lambda g: True)
    assert R.probe_module(cfg, "blue.capture_tshark").ok
    monkeypatch.setattr(R, "_which", lambda p: None)
    assert "tshark not installed" in R.probe_module(cfg, "blue.capture_tshark").reason


# --- detect is a pure analyzer ----------------------------------------------
def test_detect_always_operational(tmp_path):
    assert R.probe_module(_cfg(tmp_path), "red.detect").ok


def test_unknown_module_assumed_runnable(tmp_path):
    assert R.probe_module(_cfg(tmp_path), "red.not_a_module").ok


def test_probe_exception_degrades(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    def boom(_name, _cfg):
        raise RuntimeError("kaboom")
    monkeypatch.setitem(R._PROBES, "red.recon_nmap", boom)
    assert R.probe_module(cfg, "red.recon_nmap").ok    # never breaks the UI


# --- resolve_plan adapter ---------------------------------------------------
def test_readiness_probe_adapter_feeds_resolve_plan(monkeypatch, tmp_path):
    from core.goals import resolve_plan
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text(
        "vuln_audit: { profile: deep, steps: [red.recon_nmap, red.detect, blue.vuln_match] }\n",
        encoding="utf-8")
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_which", lambda p: "/usr/bin/nmap" if p == "nmap" else None)
    import core.vuln as vuln
    monkeypatch.setattr(vuln, "open_db", lambda p: None)      # no vuln db
    plan = resolve_plan(cfg, "assess", scope=["10.10.1.0/24"],
                        readiness=R.readiness_probe(cfg))
    by = {s.module: s for s in plan.steps}
    assert by["red.recon_nmap"].available is True
    assert by["blue.vuln_match"].available is False


# --- appliance health -------------------------------------------------------
def test_system_health_shape(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(R, "_free_disk_bytes", lambda root: 5_000_000_000)
    monkeypatch.setattr(R, "_free_mem_bytes", lambda: 1_200_000_000)
    monkeypatch.setattr(R, "_service_active", lambda n: True)
    h = R.system_health(cfg)
    assert h["free_disk_bytes"] == 5_000_000_000
    assert h["free_mem_bytes"] == 1_200_000_000
    assert h["dashboard_active"] is True and h["tunnel_active"] is True
    assert "caches" in h
