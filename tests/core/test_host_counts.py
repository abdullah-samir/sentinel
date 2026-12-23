# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""One host count everywhere: core.schema.host_counts and what compute_stats stores."""
from __future__ import annotations

import dataclasses
import json

import pytest

from core.schema import (Asset, HostBounds, RunResult, host_assets, host_counts, is_up,
                         run_bounds)

AP, STA = "02:00:00:00:00:a1", "02:00:00:00:00:b1"


def _mixed(target="10.0.0.0/24"):
    return RunResult(run_id="r", workflow="w", target=target, started_at="t", assets=[
        Asset(ip="10.0.0.5", alive=True), Asset(ip="10.0.0.6", alive=True),
        Asset(ip="10.0.0.7", alive=False),
        Asset(ip="10.0.0.255", alive=True),                       # broadcast
        Asset(ip="224.0.0.251", alive=True),                      # multicast
        Asset(ip="203.0.113.9", alive=True),                      # not in the target
        Asset(ip=AP, kind="wifi_ap", alive=True), Asset(ip=STA, kind="wifi_client", alive=True),
        Asset(ip="02:00:00:00:00:b2", kind="wifi_client", alive=True),
        Asset(ip="esp:/dev/ttyX", kind="esp_sensor", alive=True),
        Asset(ip="something", kind="bluetooth", alive=True)])


EXPECTED = {"hosts_up": 2, "hosts_total": 3, "wifi_aps": 1, "wifi_clients": 2, "sensors": 1,
            "other": 4, "assets_total": 11}


def test_only_live_ip_hosts_of_the_network_are_hosts_up():
    run = _mixed()
    assert host_counts(run) == EXPECTED
    assert [a.ip for a in host_assets(run)] == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]


def test_every_asset_is_in_exactly_one_group():
    c = host_counts(_mixed())
    assert (c["hosts_total"] + c["wifi_aps"] + c["wifi_clients"] + c["sensors"]
            + c["other"]) == c["assets_total"]


def test_compute_stats_stores_the_same_numbers():
    run = _mixed()
    run.stats = {"recon": {"ports": "x"}, "wifi_aps": 99, "sensors": 99}      # stale counters
    run.compute_stats()
    assert run.stats["hosts_up"] == 2 and run.stats["assets_total"] == 11
    assert {k: run.stats[k] for k in ("wifi_aps", "wifi_clients", "sensors", "other")} == {
        k: EXPECTED[k] for k in ("wifi_aps", "wifi_clients", "sensors", "other")}
    assert run.stats["recon"] == {"ports": "x"}
    run.assets = [a for a in run.assets if a.kind == "host"]
    run.compute_stats()
    assert "wifi_aps" not in run.stats and "sensors" not in run.stats


def test_an_old_result_file_is_recounted_from_its_assets():
    old = json.loads(json.dumps(dataclasses.asdict(_mixed())))
    old["stats"] = {"hosts_up": 10}                              # every live asset, as it was
    for a in old["assets"]:
        a.pop("discovered_by")
    assert host_counts(old) == EXPECTED


@pytest.mark.parametrize("run, up", [
    ({"stats": {"hosts_up": 5}, "assets": []}, 5),                # nothing to count from
    ({"stats": {"hosts_up": 5}, "assets": [{"ip": "10.0.0.5"}]}, 5),      # liveness unknown
    ({"stats": {"hosts_up": 5}, "assets": [{"ip": AP, "kind": "wifi_ap"}]}, 0),
    ({"stats": {"hosts_up": "junk"}}, 0), ({"stats": None, "assets": None}, 0), ({}, 0),
    ({"assets": [None, "x", {"alive": True}, {"ip": None, "alive": True}]}, 0),
])
def test_sparse_and_odd_records(run, up):
    assert host_counts(run)["hosts_up"] == up


def test_an_open_port_is_an_answer_too():
    """Not every module that finds a port marks the host alive. What is stored, what is
    counted again later and what is compared must still be the same hosts."""
    from core.baseline import present_hosts
    run = RunResult(run_id="r", workflow="w", target="10.0.0.0/24", started_at="t", assets=[
        Asset(ip="10.0.0.5", alive=False, open_ports=[80]), Asset(ip="10.0.0.6", alive=False),
        Asset(ip="10.0.0.7", alive=True)])
    assert [is_up(a) for a in run.assets] == [True, False, True]
    run.compute_stats()
    saved = json.loads(json.dumps(dataclasses.asdict(run)))
    assert run.stats["hosts_up"] == host_counts(saved)["hosts_up"] == 2
    assert list(present_hosts(saved)) == ["10.0.0.5", "10.0.0.7"]


@pytest.mark.parametrize("target, stats, up", [
    ("", {}, 3),                                                  # no boundary
    ("10.0.0.5", {}, 1),
    ("10.0.0.5-6", {}, 2),
    ("10.0.0.5, 10.0.0.6", {}, 2),
    ("10.0.0.5", {"scope": ["10.0.0.0/24"]}, 2),                  # declared scope is wider
    ("lab.example", {}, 3),                                       # an unresolved name
    ("lab.example", {"target_ips": ["10.0.0.6"]}, 1),
    ("192.0.2.0/24", {}, 3),                                      # describes none of them
])
def test_the_target_decides_which_addresses_count(target, stats, up):
    run = {"target": target, "stats": stats, "assets": [
        {"ip": ip, "alive": True} for ip in ("10.0.0.5", "10.0.0.6", "203.0.113.9")]}
    assert host_counts(run)["hosts_up"] == up


def test_where_an_address_belongs():
    place = run_bounds({"target": "10.0.0.0/24"}).place
    assert place("10.0.0.1") == place(" 10.0.0.254 ") == "host"
    assert place("10.0.1.1") == place("2001:db8::1") == "outside"
    for edge in ("10.0.0.0", "10.0.0.255", "224.0.0.1", "0.0.0.0", "255.255.255.255"):
        assert place(edge) == "edge", edge
    for junk in (AP, "", None, "host", 7):
        assert place(junk) == "", junk
    # a /31 has no broadcast address; a single host is itself; no target = no boundary
    assert run_bounds({"target": "10.0.0.0/31"}).place("10.0.0.0") == "host"
    assert run_bounds({"target": "127.0.0.1"}).place("127.0.0.1") == "host"
    assert HostBounds().place("10.0.0.255") == "host"


# --- a range or a piece of a network: its first and last address are ordinary hosts ----
def _live(target, last, **stats):
    return {"target": target, "stats": stats, "assets": [
        {"ip": f"10.0.0.{i}", "alive": True} for i in last]}


@pytest.mark.parametrize("target, last, up", [
    ("10.0.0.1-50", range(1, 51), 50),                 # summarised, that is 8 networks
    ("10.0.0.1-10.0.0.254", range(1, 255), 254),
    ("10.0.0.1-50", range(40, 60), 11),                # the ones after .50 are outside
])
def test_every_address_of_a_range_is_a_host(target, last, up):
    from reporting.risk import grade_run
    run = _live(target, last)
    assert host_counts(run)["hosts_up"] == up
    graded = grade_run(run)                            # the report uses the same rule
    assert len(graded["hosts"]) == up and graded["ignored"] == []
    assert len(graded["outside"]) == len(last) - up


def test_a_range_in_the_scope_counts_the_same_way():
    run = _live("10.0.0.15", [15, 16, 31, 32], scope=["10.0.0.0/28", "10.0.0.16-31"])
    # .15 is the target itself, .32 is beyond both
    assert [a["ip"] for a in host_assets(run)] == ["10.0.0.15", "10.0.0.16", "10.0.0.31"]


def test_a_part_of_a_connected_network_has_no_network_address_of_its_own():
    ends = [64, 70, 127]
    lan = {"network": {"lans": ["10.0.0.0/24"]}}
    assert host_counts(_live("10.0.0.64/26", ends, **lan))["hosts_up"] == 3
    # without that record (an older run) a CIDR is taken for a network of its own
    assert host_counts(_live("10.0.0.64/26", ends))["hosts_up"] == 1
    # the ends of the connected network never count, however the target is written
    for target in ("10.0.0.0/24", "10.0.0.0-255", "10.0.0.0/25,10.0.0.128/25"):
        assert host_counts(_live(target, [0, 1, 127, 128, 255], **lan))["hosts_up"] == 3, target


def test_the_worst_host_of_a_range_sets_the_grade():
    from reporting.risk import grade_run
    run = _live("10.0.0.1-50", [5, 15])
    run["assets"][1]["open_ports"] = [80]
    run["findings"] = [{"module": "red.detect", "type": "x", "severity": "critical",
                        "target": "10.0.0.15", "title": "t", "tags": []}]
    assert grade_run(run)["host"] == "10.0.0.15"       # was dropped as a "broadcast address"
