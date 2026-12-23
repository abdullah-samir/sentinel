# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core.topology_roles — the shared L3 role/subnet derivation used by both the
dashboard topology page and the PDF report map, so the two never disagree."""
from __future__ import annotations

from core.topology_roles import (host_rows, pick_gateway, primary_network, slash24,
                                 topology_hosts)


def test_slash24():
    assert slash24("10.77.1.99") == "10.77.1.0/24"
    assert slash24("not-an-ip") == ""


def test_gateway_from_device_type():
    rows = topology_hosts([
        {"ip": "10.77.1.50", "device_type": "server"},
        {"ip": "10.77.1.1", "device_type": "Router / DNS gateway"},
    ])
    by_ip = {r["ip"]: r["role"] for r in rows}
    assert by_ip["10.77.1.1"] == "gateway" and by_ip["10.77.1.50"] == "endpoint"


def test_gateway_falls_back_to_dot1():
    rows = topology_hosts([
        {"ip": "10.77.1.1"}, {"ip": "10.77.1.2"}, {"ip": "10.77.1.3"},
    ])
    assert {r["ip"]: r["role"] for r in rows}["10.77.1.1"] == "gateway"


def test_no_gateway_when_no_dot1_and_no_router():
    rows = topology_hosts([{"ip": "10.77.1.50"}, {"ip": "10.77.1.60"}])
    assert all(r["role"] == "endpoint" for r in rows)


def test_core_is_scanner_ip():
    rows = topology_hosts(
        [{"ip": "10.77.1.1", "device_type": "router"}, {"ip": "10.77.1.99"}],
        scanner_ips=frozenset({"10.77.1.99"}))
    assert {r["ip"]: r["role"] for r in rows}["10.77.1.99"] == "core"


def test_mac_only_and_bad_ip_dropped():
    rows = topology_hosts([
        {"ip": "10.77.1.5"}, {"ip": "", "mac": "aa:bb:cc:dd:ee:ff"}, {"ip": "garbage"},
    ])
    assert [r["ip"] for r in rows] == ["10.77.1.5"]


def test_deterministic_sorted_by_ip():
    rows = topology_hosts([{"ip": "10.77.1.200"}, {"ip": "10.77.1.3"}, {"ip": "10.77.1.50"}])
    assert [r["ip"] for r in rows] == ["10.77.1.3", "10.77.1.50", "10.77.1.200"]


def test_accepts_objects_not_only_dicts():
    class A:
        ip = "10.77.1.7"; vendor = "Acme"; hostname = "h"; mac = ""; device_type = ""; open_ports = [80]
    rows = topology_hosts([A()])
    assert rows[0]["ip"] == "10.77.1.7" and rows[0]["open_ports"] == [80]


def test_the_report_finds_the_router_by_the_same_rule():
    from core import topology_roles
    from reporting import topology
    assert topology.pick_gateway is topology_roles.pick_gateway


def test_primary_network():
    """The network a map is about: the target, else where most of the hosts are."""
    hosts = ["10.20.1.4", "10.20.1.5", "192.168.7.9"]
    assert str(primary_network(hosts, "10.20.0.0/22")) == "10.20.0.0/22"
    assert str(primary_network(hosts, "192.168.7.9")) == "192.168.7.0/24"      # one host: its /24
    assert str(primary_network(hosts, "lab.example")) == "10.20.1.0/24"
    # As many in each: the one the scan was meant for, then a private one, then the lower one.
    tie = ["203.0.113.4", "192.168.7.9", "10.20.1.4"]
    assert str(primary_network(tie, scope=["192.168.7.0/24"])) == "192.168.7.0/24"
    assert str(primary_network(tie)) == "10.20.1.0/24"
    assert primary_network([]) is None and primary_network(["", "x"]) is None


def test_the_best_evidence_for_the_router_wins():
    net = primary_network([], "10.20.1.0/24")
    rows = host_rows([
        {"ip": "10.20.1.1"}, {"ip": "10.20.1.7", "device_type": "Wi-Fi access point"},
        {"ip": "10.20.1.8", "device_type": "Router", "device_confidence": "low"},
        {"ip": "10.20.1.9", "device_type": "Router / gateway", "device_confidence": "high"},
        {"ip": "10.20.1.12", "device_type": "Router"},             # as sure as the access point
        {"ip": "10.20.2.1", "device_type": "Router", "device_confidence": "high"}])
    found = []
    while rows:
        row, how = pick_gateway(rows, net)
        if row is None:
            break
        found.append((row["ip"][len("10.20.1."):], how))
        rows = [r for r in rows if r is not row]
    assert found == [("9", "type"), ("12", "type"), ("7", "type"), ("8", "weak-type"), ("1", "dot1")]
    assert [r["ip"] for r in rows] == ["10.20.2.1"], "a router of another network is not ours"
    # What the run recorded as its way out beats every sign.
    rows = host_rows([{"ip": "10.20.1.5"}, {"ip": "10.20.1.9", "device_type": "Router"}])
    assert pick_gateway(rows, net, "10.20.1.5")[1] == "known"
    assert pick_gateway(rows, None) == (None, "")


def test_nobody_takes_the_place_of_a_recorded_router_that_gave_no_answer():
    net = primary_network([], "10.20.1.0/24")
    rows = host_rows([{"ip": "10.20.1.1"}, {"ip": "10.20.1.7", "device_type": "Router"}])
    assert pick_gateway(rows, net, "10.20.1.254") == (None, "")
    for other in ("198.51.100.1", "", "no address"):         # says nothing about this network
        assert pick_gateway(rows, net, other)[1] == "type"


def test_the_first_address_means_nothing_in_half_a_network():
    half = primary_network([], "10.20.1.128/25")
    assert pick_gateway(host_rows([{"ip": "10.20.1.129"}]), half) == (None, "")
