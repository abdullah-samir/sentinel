# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine L4 — authorized scope (the one boundary).

Pure: scope parsing/validation, the "this network" preset excluding the uplink,
fail-closed membership, the guardrails' list-aware scope-lock, and the
orchestrator empty-run reason. No scan/network.
"""
from __future__ import annotations

import pytest

from core import scope as S
from core.config import Config


# --- parse / validate -------------------------------------------------------
def test_parse_scope_normalizes_and_dedups():
    out = S.parse_scope("10.10.1.0/24, 10.10.1.0/24 10.10.2.5\nhost.lab")
    assert out == ["10.10.1.0/24", "10.10.2.5/32", "host.lab"]


def test_parse_scope_accepts_list():
    assert S.parse_scope(["10.10.1.5", "lab.local"]) == ["10.10.1.5/32", "lab.local"]


def test_parse_scope_empty():
    assert S.parse_scope("") == [] and S.parse_scope(None) == []


def test_parse_scope_rejects_invalid():
    for bad in ("999.999.1.1", "10.10.1.0/99", "bad host"):
        with pytest.raises(ValueError):
            S.parse_scope(bad)


# --- "this network" preset --------------------------------------------------
def test_this_network_excludes_uplink_subnet():
    ifaces = [("eth0", "10.10.1.0/24"), ("wlan0", "192.168.1.0/24")]
    assert S.this_network(None, interfaces=ifaces, uplink_iface="wlan0") == ["10.10.1.0/24"]
    # uplink is eth0 instead -> the other subnet is the lab
    assert S.this_network(None, interfaces=ifaces, uplink_iface="eth0") == ["192.168.1.0/24"]


def test_this_network_honors_pin(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.lab_subnet = "172.16.0.0/16"
    assert S.this_network(cfg, interfaces=[("eth0", "10.10.1.0/24")], uplink_iface="") \
        == ["172.16.0.0/16"]


# --- membership (fail-closed) -----------------------------------------------
def test_in_scope_and_multi():
    scope = ["10.10.1.0/24", "10.10.2.5"]
    assert S.in_scope("10.10.1.99", scope) is True
    assert S.in_scope("10.10.2.5", scope) is True
    assert S.in_scope("8.8.8.8", scope) is False
    ok, reason = S.scope_lock_ok_multi("8.8.8.8", scope)
    assert not ok and "outside declared scope" in reason


def test_multi_empty_scope_rejects():
    ok, reason = S.scope_lock_ok_multi("10.10.1.9", [])
    assert not ok and "no scope declared" in reason


# --- guardrails use the scope list ------------------------------------------
def test_guardrails_scope_list_any_match():
    from core.triggers import TriggerGuardrails, TriggerTask
    g = TriggerGuardrails(
        launch_target="10.10.9.0/24",            # different from scope on purpose
        max_tasks=100, max_depth=10, wall_clock_seconds=0,
        authorized_run=True, authorized_lab=True, is_offensive=lambda n: False,
        scope=["10.10.1.0/24", "10.10.2.0/24"])
    in_task = TriggerTask(rule_id="r", module="red.detect", target="10.10.2.9",
                          port=80, options={}, depth=1, fact_key="f1")
    out_task = TriggerTask(rule_id="r", module="red.detect", target="10.10.9.9",
                           port=80, options={}, depth=1, fact_key="f2")
    ok, _ = g.check(in_task)
    assert ok is True                             # inside scope entry #2
    ok2, reason = g.check(out_task)
    assert ok2 is False and "scope" in reason     # launch_target ignored; scope wins


def test_guardrails_no_scope_falls_back_to_launch_target():
    from core.triggers import TriggerGuardrails, TriggerTask
    g = TriggerGuardrails(
        launch_target="10.10.1.0/24", max_tasks=100, max_depth=10,
        wall_clock_seconds=0, authorized_run=True, authorized_lab=True,
        is_offensive=lambda n: False)            # no scope -> pre-L4 behavior
    t = TriggerTask(rule_id="r", module="red.detect", target="10.10.1.5",
                    port=80, options={}, depth=1, fact_key="f")
    assert g.check(t)[0] is True


# --- orchestrator empty-run reason ------------------------------------------
def test_empty_run_reason():
    from core.orchestrator import _empty_run_reason

    class _Run:
        assets = []
        findings = []

    r = _Run()
    assert "no scope was declared" in _empty_run_reason(r, [])
    assert "no live, in-scope hosts" in _empty_run_reason(r, ["10.10.1.0/24"])

    class _F:
        def __init__(self, sev, typ="", title=""):
            self.severity, self.type, self.title = sev, typ, title

    r.findings = [_F("info", "skipped", "skipped: nmap not installed")]
    assert "every module skipped" in _empty_run_reason(r, ["10.10.1.0/24"])
    r.findings = [_F("high", "open_service", "telnet open")]
    assert _empty_run_reason(r, ["10.10.1.0/24"]) == ""      # substantive -> no reason
    r.findings = []
    r.assets = [{"ip": "10.10.1.5"}]
    assert _empty_run_reason(r, ["10.10.1.0/24"]) == ""      # asset found -> no reason


# --- config env -------------------------------------------------------------
def test_config_scope_env(monkeypatch):
    monkeypatch.setenv("SENTINEL_SCOPE", "10.10.1.0/24, 10.10.2.5")
    cfg = Config.from_env()
    assert cfg.scope == ["10.10.1.0/24", "10.10.2.5/32"]
    monkeypatch.setenv("SENTINEL_SCOPE", "garbage/99")
    assert Config.from_env().scope == []                     # invalid -> empty (fail-closed)


# --- local_ips: the appliance's own addresses (so recon never scans itself) -
def test_local_ips_parses_v4_v6_excludes_loopback(monkeypatch):
    import types
    v4 = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
          "2: wlan0    inet 10.10.1.99/24 brd 10.10.1.255 scope global wlan0\n")
    v6 = ("1: lo    inet6 ::1/128 scope host \n"
          "2: wlan0    inet6 fe80::1234/64 scope link \n")

    def fake_run(args, **kw):
        return types.SimpleNamespace(stdout=v4 if "-4" in args else v6)

    monkeypatch.setattr(S.subprocess, "run", fake_run)
    ips = S.local_ips()
    assert "10.10.1.99" in ips and "fe80::1234" in ips
    assert "127.0.0.1" not in ips and "::1" not in ips


def test_local_ips_empty_on_failure(monkeypatch):
    def boom(*a, **k):
        raise OSError("no ip tool")
    monkeypatch.setattr(S.subprocess, "run", boom)
    assert S.local_ips() == set()                            # fail-open: never raises
