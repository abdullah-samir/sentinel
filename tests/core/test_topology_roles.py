# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core.topology_roles — the shared L3 role/subnet derivation used by both the
dashboard topology page and the PDF report map, so the two never disagree."""
from __future__ import annotations

from core.topology_roles import GW_WORDS, slash24, topology_hosts


def test_slash24():
    assert slash24("10.10.1.99") == "10.10.1.0/24"
    assert slash24("not-an-ip") == ""


def test_gateway_from_device_type():
    rows = topology_hosts([
        {"ip": "10.10.1.50", "device_type": "server"},
        {"ip": "10.10.1.1", "device_type": "Router / DNS gateway"},
    ])
    by_ip = {r["ip"]: r["role"] for r in rows}
    assert by_ip["10.10.1.1"] == "gateway" and by_ip["10.10.1.50"] == "endpoint"


def test_gateway_falls_back_to_dot1():
    rows = topology_hosts([
        {"ip": "10.10.1.1"}, {"ip": "10.10.1.2"}, {"ip": "10.10.1.3"},
    ])
    assert {r["ip"]: r["role"] for r in rows}["10.10.1.1"] == "gateway"


def test_no_gateway_when_no_dot1_and_no_router():
    rows = topology_hosts([{"ip": "10.10.1.50"}, {"ip": "10.10.1.60"}])
    assert all(r["role"] == "endpoint" for r in rows)


def test_core_is_scanner_ip():
    rows = topology_hosts(
        [{"ip": "10.10.1.1", "device_type": "router"}, {"ip": "10.10.1.99"}],
        scanner_ips=frozenset({"10.10.1.99"}))
    assert {r["ip"]: r["role"] for r in rows}["10.10.1.99"] == "core"


def test_mac_only_and_bad_ip_dropped():
    rows = topology_hosts([
        {"ip": "10.10.1.5"}, {"ip": "", "mac": "aa:bb:cc:dd:ee:ff"}, {"ip": "garbage"},
    ])
    assert [r["ip"] for r in rows] == ["10.10.1.5"]


def test_deterministic_sorted_by_ip():
    rows = topology_hosts([{"ip": "10.10.1.200"}, {"ip": "10.10.1.3"}, {"ip": "10.10.1.50"}])
    assert [r["ip"] for r in rows] == ["10.10.1.3", "10.10.1.50", "10.10.1.200"]


def test_accepts_objects_not_only_dicts():
    class A:
        ip = "10.10.1.7"; vendor = "Acme"; hostname = "h"; mac = ""; device_type = ""; open_ports = [80]
    rows = topology_hosts([A()])
    assert rows[0]["ip"] == "10.10.1.7" and rows[0]["open_ports"] == [80]


def test_gw_words_shared_with_report():
    # The report map imports this same tuple, so the two views agree.
    from reporting.topology import _GW_WORDS
    assert _GW_WORDS is GW_WORDS
