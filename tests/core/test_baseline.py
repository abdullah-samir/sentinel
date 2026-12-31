"""Baseline + change detection (S5): compute_changes diffs + the terminal pass
over fixture runs. Offline; deterministic."""
from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest

from core.baseline import (LOOK_BACK, MAX_ROWS, Comparison, RunRecord, compute_changes,
                           finding_key, present_hosts, run_baseline, select_previous)
from core.config import Config
from core.enrichment import PROFILE_PRESETS
from core.schema import RunResult, host_counts
from core.store import Store


def _asset(ip, open_ports=None, ports=None):
    a = {"ip": ip, "open_ports": open_ports or []}
    if ports:
        a["ports"] = ports
    return a


def _finding(module, type, target, title="t", tags=None, severity="high"):
    return {"module": module, "type": type, "target": target, "title": title,
            "severity": severity, "evidence": "", "tags": tags or []}


def _run(run_id, started, *, assets=None, findings=None, workflow="vuln_audit",
         target="10.77.1.0/24", finished=True, stats=None):
    return {"run_id": run_id, "workflow": workflow, "target": target,
            "started_at": started, "finished_at": started if finished else "",
            "assets": assets or [], "findings": findings or [], "stats": stats or {}}


def _recon(ports="top-1000 ports", **over):
    """The record recon leaves in stats: every host scanned, over `ports`."""
    return {"recon": {"ports": ports, "techniques": ["SYN"], "hosts_alive": 5,
                      "hosts_port_scanned": 5, "not_port_scanned": [], "timed_out": [],
                      **over}}


def _steps(*modules):
    """The record the orchestrator leaves of the steps that ran."""
    return {"steps": [{"module": m, "status": "ran"} for m in modules]}


def _host(ip, mac="", ports=(), **over):
    """A scanned host as recon records it."""
    return {"ip": ip, "alive": True, "mac": mac, "kind": "host",
            "open_ports": [p if isinstance(p, int) else p["port"] for p in ports],
            "ports": [{"port": p, "proto": "tcp", "state": "open", "service": "", "product": "",
                       "version": "", "banner": ""} if isinstance(p, int) else
                      {"proto": "tcp", "state": "open", "banner": "", **p} for p in ports],
            "device_reasoning": "test", "discovered_by": ["arp-sweep"], **over}


def _cve(cve, target="10.77.1.5", port=443, tags=(), module="blue.vuln_match", type="vuln"):
    return _finding(module, type, target, f"{cve} — httpd ({port}/tcp)",
                    tags=["vuln", f"cve:{cve}", f"port:{port}", *tags])


# --- pure diff -------------------------------------------------------------
def test_first_run_has_no_changes():
    cur = _run("r2", "2026-01-02", assets=[_asset("10.77.1.5", [80])])
    s = compute_changes(cur, None)
    assert s["has_previous"] is False
    assert s["new_hosts"] == [] and s["new_services"] == []


def test_new_host_and_service():
    prev = _run("r1", "2026-01-01", assets=[_asset("10.77.1.5", [80])])
    cur = _run("r2", "2026-01-02",
               assets=[_asset("10.77.1.5", [80, 443]), _asset("10.77.1.9", [22])])
    s = compute_changes(cur, prev)
    assert s["new_hosts"] == ["10.77.1.9"]
    assert {"host": "10.77.1.5", "port": "443"} in s["new_services"]
    assert {"host": "10.77.1.9", "port": "22"} in s["new_services"]


def test_changed_version():
    prev = _run("r1", "2026-01-01",
                assets=[_asset("10.77.1.5", [80], ports=[{"port": 80, "product": "Apache", "version": "2.4.49"}])])
    cur = _run("r2", "2026-01-02",
               assets=[_asset("10.77.1.5", [80], ports=[{"port": 80, "product": "Apache", "version": "2.4.58"}])])
    s = compute_changes(cur, prev)
    assert len(s["changed_versions"]) == 1
    cv = s["changed_versions"][0]
    assert cv["from"] == "Apache 2.4.49" and cv["to"] == "Apache 2.4.58"


def test_new_vuln_kev_chain_and_resolved():
    # .7 answers again and its port was checked: only then is the old CVE "resolved"
    # (a host that is simply absent proves nothing, see the not-checked tests).
    prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.7", ports=[80])], findings=[
        _finding("blue.vuln_match", "vuln", "10.77.1.7", "old CVE",
                 tags=["vuln", "cve:CVE-2019-0001", "port:80"])])
    cur = _run("r2", "2026-01-02", assets=[_host("10.77.1.7")], stats=_recon(), findings=[
        _finding("blue.vuln_match", "vuln", "10.77.1.5", "KEV CVE",
                 tags=["vuln", "kev", "cve:CVE-2021-41773"]),
        _finding("core.correlate", "kev_exposed_service", "10.77.1.5",
                 "chain", tags=["chain", "rule:kev_exposed_service"], severity="critical")])
    s = compute_changes(cur, prev)
    assert len(s["new_vulns"]) == 1 and s["new_vulns"][0]["kev"] is True
    assert len(s["new_kev"]) == 1
    assert len(s["new_chains"]) == 1
    assert len(s["resolved_vulns"]) == 1 and "old CVE" in s["resolved_vulns"][0]["title"]


# --- terminal pass ---------------------------------------------------------
def _ctx(tmp_path, cfg, run, **over):
    store = Store(run, tmp_path / f"{run.run_id}.json")
    ctx = SimpleNamespace(config=cfg, store=store, log=logging.getLogger("t.bl"), **over)
    return ctx, store


def _write_prior(cfg, tmp_path):
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    prior = _run("r1", "2026-01-01T00:00:00Z", assets=[_asset("10.77.1.5", [80])])
    (cfg.results_dir / "r1.json").write_text(json.dumps(prior), encoding="utf-8")


def test_terminal_pass_emits_changes(tmp_path):
    cfg = Config(root=tmp_path)
    _write_prior(cfg, tmp_path)
    run = RunResult(run_id="r2", workflow="vuln_audit", target="10.77.1.0/24",
                    started_at="2026-01-02T00:00:00Z")
    ctx, store = _ctx(tmp_path, cfg, run)
    # current has a new host
    store.add_asset(ip="10.77.1.5", open_ports=[80])
    store.add_asset(ip="10.77.1.9", open_ports=[22])
    run_baseline(ctx)
    types = {f.type for f in store.findings()}
    assert "change_new_host" in types
    assert all(f.severity == "info" for f in store.findings()
               if f.type.startswith("change_"))
    assert store.get("baseline")["has_previous"] is True


def test_first_run_emits_nothing(tmp_path):
    cfg = Config(root=tmp_path)
    run = RunResult(run_id="r1", workflow="vuln_audit", target="10.77.1.0/24",
                    started_at="2026-01-01T00:00:00Z")
    ctx, store = _ctx(tmp_path, cfg, run)
    store.add_asset(ip="10.77.1.5", open_ports=[80])
    run_baseline(ctx)
    assert [f for f in store.findings() if f.type.startswith("change_")] == []


def test_disabled_is_noop(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.baseline_enabled = False
    _write_prior(cfg, tmp_path)
    run = RunResult(run_id="r2", workflow="vuln_audit", target="10.77.1.0/24",
                    started_at="2026-01-02T00:00:00Z")
    ctx, store = _ctx(tmp_path, cfg, run)
    store.add_asset(ip="10.77.1.9", open_ports=[22])
    run_baseline(ctx)
    assert store.findings() == []
    assert store.get("baseline") is None


# --- which run is comparable ------------------------------------------------
def _pick(cur, *runs):
    prev, passed = select_previous(cur, runs)
    return (prev or {}).get("run_id"), [(p["run_id"], p["reason"]) for p in passed]


def test_unfinished_stopped_and_failed_runs_are_passed_over():
    hosts = [_host("10.77.1.5", ports=[80])]
    good = _run("good", "2026-01-01", assets=hosts)
    killed = _run("killed", "2026-01-02", assets=hosts, finished=False)
    stopped = _run("stopped", "2026-01-03", assets=hosts, stats={"status": "stopped"})
    old_stop = _run("old-stop", "2026-01-04", assets=hosts, findings=[
        _finding("orchestrator", "module_status", "", tags=["orchestrator", "stopped"])])
    failed = _run("failed", "2026-01-05", assets=[_host("10.77.1.5")], findings=[
        _finding("red.recon_nmap", "module_error", "10.77.1.0/24")])
    crashed = _run("crashed", "2026-01-06", assets=hosts, stats={"status": "error"})
    cur = _run("now", "2026-01-07", assets=hosts)
    prev, passed = _pick(cur, good, killed, stopped, old_stop, failed, crashed)
    assert prev == "good"
    assert [p[0] for p in passed] == ["crashed", "failed", "old-stop", "stopped", "killed"]
    assert dict(passed)["killed"] == "it did not finish"


def test_only_the_same_workflow_and_target_and_only_earlier_runs():
    hosts = [_host("10.77.1.5")]
    cur = _run("now", "2026-01-05", assets=hosts)
    assert _pick(cur, _run("wf", "2026-01-04", assets=hosts, workflow="quick_recon"),
                 _run("net", "2026-01-04", assets=hosts, target="10.77.2.0/24"),
                 _run("later", "2026-01-06", assets=hosts), cur) == (None, [])


def test_a_run_without_a_usable_start_is_never_the_previous_one():
    hosts = [_host("10.77.1.5")]
    cur = _run("now", "2026-01-05", assets=hosts)
    odd = [_run(f"odd{n}", start, assets=hosts) for n, start in enumerate((None, "", "soon", 7))]
    assert _pick(cur, *odd, _run("good", "2026-01-01", assets=hosts))[0] == "good"
    prev, passed = _pick(cur, *odd)
    assert prev is None and {why for _id, why in passed} == {"its start time is unknown"}


def test_a_run_without_hosts_is_only_a_last_resort():
    cur = _run("now", "2026-01-05", assets=[_host("10.77.1.5", ports=[80])])
    empty = _run("empty", "2026-01-04")
    radio_only = _run("radio", "2026-01-03", assets=[
        {"ip": "02:00:00:00:00:99", "kind": "wifi_ap", "alive": True}])
    full = _run("full", "2026-01-02", assets=[_host("10.77.1.5", ports=[80])])
    assert _pick(cur, empty, radio_only, full)[0] == "full"
    prev, passed = select_previous(cur, [empty])
    assert prev is empty and passed == []
    s = compute_changes(cur, empty)                      # everything is unknown, not new
    assert s["new_hosts"] == [] and s["new_services"] == [] and s["notes"]


# --- hosts -------------------------------------------------------------------
M1, M2, M3 = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"


def test_wifi_stations_sensors_and_broadcast_are_never_hosts():
    prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.5", M1)])
    cur = _run("r2", "2026-01-02", assets=[
        _host("10.77.1.5", M1), {"ip": M2, "kind": "wifi_client", "alive": True, "mac": M2},
        {"ip": "esp:/dev/ttyX", "kind": "esp_sensor", "alive": True},
        _host("10.77.1.255", M3), _host("203.0.113.9")])
    s = compute_changes(cur, prev)
    assert s["new_hosts"] == [] and s["missing_hosts"] == []


def test_a_silent_host_is_missing_and_its_ports_are_not_closed():
    prev = _run("r1", "2026-01-01", stats=_recon(), assets=[
        _host("10.77.1.5", M1, [80]), _host("10.77.1.9", M2, [22, 443], hostname="nas"),
        _host("10.77.1.10", M3, [23])],
        findings=[_finding("red.recon_nmap", "open_service", "10.77.1.10", "telnet (23/tcp) open"),
                  _cve("CVE-2020-0001", "10.77.1.10", 23)])
    cur = _run("r2", "2026-01-02", assets=[_host("10.77.1.5", M1, [80])], stats={
        **_recon(), "discovery": {"known_unresponsive": [{"ip": "10.77.1.9", "mac": M2}]}})
    s = compute_changes(cur, prev)
    assert [h["host"] for h in s["missing_hosts"]] == ["10.77.1.9", "10.77.1.10"]   # numeric
    nas = s["missing_hosts"][0]
    assert nas["probed_directly"] is True and nas["ports"] == ["22", "443"]
    assert s["missing_hosts"][1]["probed_directly"] is False
    assert s["closed_services"] == [] and s["resolved_vulns"] == []
    assert [v["target"] for v in s["not_checked_vulns"]] == ["10.77.1.10"]


def test_absence_means_nothing_when_the_run_never_looked():
    prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.5", M1), _host("10.77.1.6", M2)])
    failed = _run("r2", "2026-01-02", assets=[_host("10.77.1.5", M1)], findings=[
        _finding("red.recon_nmap", "module_error", "10.77.1.0/24")])
    s = compute_changes(failed, prev)
    assert s["missing_hosts"] == [] and s["not_checked_hosts"] == ["10.77.1.6"]
    assert any("incomplete" in n for n in s["notes"])
    # ... nor for a host that never answered a probe in the first place
    prev = _run("r1", "2026-01-01", assets=[
        _host("10.77.1.5", M1), _host("10.77.1.6", M2, discovered_by=["passive"])])
    s = compute_changes(_run("r2", "2026-01-02", assets=[_host("10.77.1.5", M1)]), prev)
    assert s["missing_hosts"] == [] and s["not_checked_hosts"] == ["10.77.1.6"]


def test_a_search_that_ended_while_it_was_still_finding_hosts_is_said():
    def notes(still_finding, *now):
        prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.5", M1)], stats={
            **_recon(), "discovery": {"rounds": [{"new": 1}], "still_finding": still_finding}})
        s = compute_changes(_run("r2", "2026-01-02", stats=_recon(), assets=list(now)), prev)
        assert s["new_hosts"] == [a["ip"] for a in now[1:]]
        return s["notes"]

    same, more = _host("10.77.1.5", M1), _host("10.77.1.6", M2)
    assert notes(0, same, more) == [] == notes(3, same)     # nothing new: nothing to doubt
    (said,) = notes(3, same, more)
    assert "still finding hosts" in said and "may have been there before" in said


_BARE = {"alive": True, "kind": "host"}               # it answered, and that is all


def test_a_host_that_answered_is_there_whatever_else_is_known():
    prev = _run("r1", "2026-01-01", stats=_recon(), assets=[
        _host("10.77.1.5", "", [22, 80]), {"ip": "10.77.1.6", **_BARE}])
    cur = _run("r2", "2026-01-02", stats=_recon(), assets=[
        {"ip": "10.77.1.5", **_BARE, "device_reasoning": "nothing open"},
        {"ip": "10.77.1.6", **_BARE}])
    s = compute_changes(cur, prev)
    assert s["missing_hosts"] == [] and s["new_hosts"] == []
    assert [x["port"] for x in s["closed_services"]] == ["22", "80"]


def test_the_hosts_compared_are_the_hosts_counted():
    run = _run("r1", "2026-01-01", stats=_recon(), assets=[
        _host("10.77.1.5", M1, [80]), {"ip": "10.77.1.6", **_BARE},
        {"ip": "10.77.1.7", "alive": False}, {"ip": "10.77.1.8", "alive": False, "open_ports": [80]},
        {"ip": M2, "kind": "wifi_client", "alive": True}, _host("10.77.1.255"), _host("203.0.113.9")])
    assert sorted(present_hosts(run)) == ["10.77.1.5", "10.77.1.6", "10.77.1.8"]
    assert host_counts(run)["hosts_up"] == 3


def test_an_old_scan_that_called_the_whole_network_up_proves_no_host():
    # told not to ping, it wrote down every address; three of them really answered
    sweep = _run("r1", "2026-01-01", assets=[{"ip": f"10.77.1.{n}", **_BARE} for n in range(4, 255)]
                 + [_host(f"10.77.1.{n}", ports=[80]) for n in (1, 2, 3)])
    assert sorted(present_hosts(sweep)) == ["10.77.1.1", "10.77.1.2", "10.77.1.3"]
    real = _run("r2", "2026-01-02", stats=_recon(), assets=[
        *(_host(f"10.77.1.{n}", ports=[80]) for n in (1, 2, 3)), _host("10.77.1.9", M1)])
    s = compute_changes(real, sweep)
    assert s["missing_hosts"] == [] and s["not_checked_hosts"] == []
    assert s["new_hosts"] == [] and s["first_checked_hosts"] == ["10.77.1.9"]
    # sixty quiet hosts in a /24 are sixty hosts, unless the scan saw hardware addresses:
    # then it would have seen theirs too
    some = {**sweep, "assets": sweep["assets"][:60]}
    assert len(present_hosts(some)) == 60
    with_mac = {**some, "assets": [*some["assets"], _host("10.77.1.250", M1)]}
    assert list(present_hosts(with_mac)) == ["10.77.1.250"]
    assert len(present_hosts({**with_mac, "stats": _recon()})) == 61      # v5 asks for an answer


def _down(target="10.77.1.0/24", findings=(), **stats):
    """What is said of .5, .6 and .9, all there last time, when only .5 answers now."""
    prev = _run("r1", "2026-01-01", target=target, assets=[
        _host("10.77.1.5", M1), _host("10.77.1.6", M2), _host("10.77.1.9", M3)])
    cur = _run("r2", "2026-01-02", target=target, assets=[_host("10.77.1.5", M1)],
               findings=list(findings), stats=stats)
    s = compute_changes(cur, prev)
    return [h["host"] for h in s["missing_hosts"]], s["not_checked_hosts"]


def test_a_scan_that_was_stopped_early_did_not_look_for_the_others():
    stopped = _recon(stopped=True, hosts_alive=0, hosts_port_scanned=0)
    assert _down(**stopped, discovery={"rounds": []}) == ([], ["10.77.1.6", "10.77.1.9"])
    assert _down(**stopped, discovery={"rounds": [{"method": "arp-sweep"}]})[0] == []
    # ... except for one that it had asked directly by then
    assert _down(**stopped, discovery={"rounds": [], "known_unresponsive": [
        {"ip": "10.77.1.9", "mac": M3}]}) == (["10.77.1.9"], ["10.77.1.6"])


def test_no_host_is_missing_from_a_network_whose_search_failed():
    note = {**_finding("red.recon_nmap", "module_status", "10.77.1.0/24", "Host discovery incomplete",
                       tags=["recon", "coverage"]), "evidence": "discovery_failed=10.77.1.8/30"}
    ran = {**_recon(), "discovery": {"rounds": [{"method": "arp-sweep"}]}}
    assert _down(**ran) == (["10.77.1.6", "10.77.1.9"], [])
    assert _down(**ran, findings=[note]) == (["10.77.1.6"], ["10.77.1.9"])


def test_a_single_target_that_is_down_did_not_respond():
    # for one address recon keeps no discovery record, only the stages it went through
    def scan(**recon):
        return compute_changes(
            _run("r2", "2026-01-02", target="10.77.1.5", stats=_recon(
                hosts_alive=0, hosts_port_scanned=0, **recon)),
            _run("r1", "2026-01-01", target="10.77.1.5", assets=[_host("10.77.1.5", M1, [80])]))
    s = scan(stages={"discovery": 1.2, "port_sweep": 4.0})
    assert [(h["host"], h["ports"]) for h in s["missing_hosts"]] == [("10.77.1.5", ["80"])]
    assert s["closed_services"] == []
    assert scan(stages={})["not_checked_hosts"] == ["10.77.1.5"]          # it never began


def test_hosts_are_not_new_when_the_previous_run_did_not_look_for_any():
    heard = _host("10.77.1.5", M1, discovered_by=["passive"], extra={"observed_by": "passive_intel"})
    prev = _run("r1", "2026-01-01", assets=[heard], stats={
        "steps": [{"module": "red.recon_nmap", "status": "skipped"},
                  {"module": "blue.passive_intel", "status": "ran"}]})
    cur = _run("r2", "2026-01-02", stats=_recon(), assets=[_host("10.77.1.5", M1), _host("10.77.1.6", M2)])
    s = compute_changes(cur, prev)
    assert s["new_hosts"] == [] and s["first_checked_hosts"] == ["10.77.1.6"]
    assert any("did not search" in n for n in s["notes"])


def test_a_host_that_was_only_overheard_is_new_unless_nobody_listened_before():
    heard = _host("10.77.1.6", M2, discovered_by=["passive"], extra={"observed_by": "passive_intel"})
    def new_after(**stats):
        s = compute_changes(_run("r2", "2026-01-02", assets=[_host("10.77.1.5", M1), heard]),
                            _run("r1", "2026-01-01", assets=[_host("10.77.1.5", M1)], stats=stats))
        assert s["new_hosts"] + s["first_checked_hosts"] == ["10.77.1.6"]
        return s["new_hosts"] != []
    assert not new_after(**_recon(), **_steps("red.recon_nmap"))
    assert new_after(**_recon(), **_steps("red.recon_nmap", "blue.passive_intel"))
    assert new_after()                                   # a run from before v5 does not say


def test_addresses_the_scan_leaves_out_are_not_missing():
    own = {"network": {"scanner_ips": ["10.77.1.9"]}}
    assert _down(**_recon(excluded=["10.77.1.6"]), **own) == ([], [])
    # nor new, when a later scan includes them
    s = compute_changes(_run("r2", "2026-01-02", stats=_recon(), assets=[
        _host(f"10.77.1.{n}", f"02:00:00:00:00:{n:02}") for n in (5, 6, 7)]),
        _run("r1", "2026-01-01", assets=[_host("10.77.1.5", "02:00:00:00:00:05")],
             stats=_recon(excluded=["10.77.1.6"])))
    assert s["new_hosts"] == ["10.77.1.7"] and s["first_checked_hosts"] == ["10.77.1.6"]


def test_the_address_recon_itself_found_a_silent_device_at():
    # the device had shown no MAC last time, so only recon's memory connects the two
    prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.5", "", [80])])
    cur = _run("r2", "2026-01-02", assets=[_host("10.77.1.77", M1, [80])], stats={
        **_recon(), "discovery": {"rounds": [{}], "known_unresponsive": [
            {"ip": "10.77.1.5", "mac": M1, "now_at": "10.77.1.77"}]}})
    s = compute_changes(cur, prev)
    assert s["moved_hosts"] == [{"host": "10.77.1.77", "from": "10.77.1.5", "mac": M1}]
    assert s["missing_hosts"] == [] and s["new_hosts"] == [] and s["new_services"] == []


def test_a_device_is_followed_by_mac_when_its_address_changes():
    prev = _run("r1", "2026-01-01", stats=_recon(), assets=[_host("10.77.1.5", M1, [80])],
                findings=[_cve("CVE-2020-0001", "10.77.1.5", 80)])
    cur = _run("r2", "2026-01-02", stats=_recon(),
               assets=[_host("10.77.1.77", M1.upper(), [80, 443])],
               findings=[_cve("CVE-2020-0001", "10.77.1.77", 80)])
    s = compute_changes(cur, prev)
    assert s["moved_hosts"] == [{"host": "10.77.1.77", "from": "10.77.1.5", "mac": M1}]
    assert s["new_hosts"] == [] and s["missing_hosts"] == []
    assert s["new_services"] == [{"host": "10.77.1.77", "port": "443"}]
    assert s["new_vulns"] == [] and s["resolved_vulns"] == []       # the same CVE


def test_another_device_on_a_known_address():
    prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.5", M1)])
    s = compute_changes(_run("r2", "2026-01-02", assets=[_host("10.77.1.5", M2)]), prev)
    assert s["replaced_hosts"] == [{"host": "10.77.1.5", "from_mac": M1, "to_mac": M2}]
    assert s["new_hosts"] == [] and s["missing_hosts"] == []


def test_a_repeater_mac_does_not_identify_a_device():
    # one MAC answering for two addresses: a repeater. Losing one is a missing host, not
    # a host that "moved" to the other address.
    prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.5", M1), _host("10.77.1.6", M1)])
    cur = _run("r2", "2026-01-02", assets=[_host("10.77.1.5", M2), _host("10.77.1.8", M1)])
    s = compute_changes(cur, prev)
    assert s["moved_hosts"] == [] and s["replaced_hosts"] == []
    assert s["new_hosts"] == ["10.77.1.8"]
    assert [h["host"] for h in s["missing_hosts"]] == ["10.77.1.6"]


def test_a_script_result_is_the_same_whichever_step_ran_the_script():
    host = [_host("10.77.1.5", M1, [80])]
    for tags in (["port:80"], ["port:80", "cve:CVE-2007-6750"]):
        runs = [_run(r, d, assets=host, stats=_recon("ports 80"), findings=[
            _finding(module, "nse_vuln", "10.77.1.5", "http-slowloris-check on 10.77.1.5", tags)])
            for r, d, module in (("r1", "2026-01-01", "red.nse_enum"),
                                 ("r2", "2026-01-02", "red.recon_nmap"))]
        s = compute_changes(runs[1], runs[0])
        assert s["new_vulns"] == s["resolved_vulns"] == []


def _seen(ip, mac, ports=(), at=1.0, late=False):
    return _host(ip, mac, ports, extra={"discovery": {"late": late, "first_seen_s": at}})


def test_a_device_that_changed_its_address_during_the_run_is_reported_once(tmp_path):
    # .57 has the ports; .104 is the address the same device got while the scan went on
    lamp = [_seen("10.77.1.57", M1, [6053]), _seen("10.77.1.104", M1, at=7942.7, late=True)]
    gateway = _host("10.77.1.1", M3, [80])
    older = _run("r1", "2026-01-01", assets=[gateway, _host("10.77.1.57", M1, [3232, 6053])],
                 stats=_recon("ports 80"))
    asleep = _run("r2", "2026-01-02", assets=[gateway], stats=_recon())
    now = _run("r3", "2026-01-03", assets=[gateway, *lamp], stats=_recon("ports 80"))
    s = compute_changes(now, asleep, [older])
    assert s["new_hosts"] == [] and [h["host"] for h in s["returned_hosts"]] == ["10.77.1.57"]
    assert {x["host"] for x in s["not_checked_services"]} == {"10.77.1.57"}
    assert s["second_addresses"] == {"10.77.1.104": "10.77.1.57"}
    # one that nobody knew is one new host, and the other address is named
    ctx, store = _pass(tmp_path, [_run("r1", "2026-01-01T00:00:00Z", assets=[gateway],
                                       stats=_recon())], [gateway, *lamp])
    run_baseline(ctx)
    new, = [f for f in store.findings() if f.type == "change_new_host"]
    assert new.target == "10.77.1.57" and "also had the address 10.77.1.104" in new.detail


def test_a_second_address_of_a_known_device_is_not_passed_over_in_silence(tmp_path):
    lamp = [_seen("10.77.1.57", M1, [6053]), _seen("10.77.1.104", M1, at=7942.7, late=True)]
    before = _run("r1", "2026-01-01T00:00:00Z", assets=[_host("10.77.1.57", M1, [6053])],
                  stats=_recon())
    ctx, store = _pass(tmp_path, [before], lamp)
    run_baseline(ctx)
    said, = [f for f in store.findings() if f.type.startswith("change_") and "host" not in f.type
             and f.type != "change_not_checked"]
    assert (said.type, said.target) == ("change_second_address", "10.77.1.104")
    assert "10.77.1.57 also answers at 10.77.1.104" in said.title and "repeater" in said.detail
    # it had both before: no change
    both = _run("r1", "2026-01-01", assets=lamp, stats=_recon())
    assert compute_changes(_run("r2", "2026-01-02", assets=lamp, stats=_recon()),
                           both)["added_addresses"] == []


def test_a_port_that_only_the_second_address_has_is_still_reported():
    snmp = {"port": 161, "proto": "udp"}
    lamp = [_seen("10.77.1.57", M1, [80, 6053]), _seen("10.77.1.104", M1, [80, snmp], late=True)]
    scope = {"stats": _recon("ports 80,6053 + UDP 161")}
    known = _run("r1", "2026-01-01", assets=[_host("10.77.1.57", M1, [80, 6053])], **scope)
    other = _run("r1", "2026-01-01", assets=[_host("10.77.1.1", M3, [80])], **scope)
    now = _run("r2", "2026-01-02", assets=lamp, **scope)
    s = compute_changes(now, known)
    assert [(x["host"], x["port"]) for x in s["new_services"] + s["first_checked_services"]] \
        == [("10.77.1.104", "161")]
    assert s["closed_services"] == s["not_checked_services"] == []
    # a new device: all under the one address that is reported
    s = compute_changes(now, other)
    assert s["new_hosts"] == ["10.77.1.57"]
    assert {(x["host"], x["port"]) for x in s["new_services"]} == {
        ("10.77.1.57", p) for p in ("80", "6053", "161")}


def test_a_changed_address_does_not_match_the_device_that_was_there_before():
    # the phone was at .100; in the last run that has .105, another device was there
    phone = [_seen("10.77.1.102", M1), _seen("10.77.1.105", M1, at=9674.2, late=True)]
    gateway = _host("10.77.1.1", M3, [80])
    runs = [_run("r3", "2026-01-03", assets=[gateway], stats=_recon()),
            _run("r2", "2026-01-02", assets=[gateway, _host("10.77.1.105", M2)], stats=_recon()),
            _run("r1", "2026-01-01", assets=[gateway, _host("10.77.1.100", M1)], stats=_recon())]
    now = _run("r4", "2026-01-04", assets=[gateway, *phone], stats=_recon())
    s = compute_changes(now, runs[0], runs[1:])
    assert s["new_hosts"] == []
    assert [(h["host"], h["from"], h["last_run"]) for h in s["returned_hosts"]] == [
        ("10.77.1.105", "10.77.1.100", "r1")]
    # The other way round: a later device at .102 is not that phone.
    later = _run("r5", "2026-01-05", assets=[gateway, _host("10.77.1.102", M2)], stats=_recon())
    s = compute_changes(later, {**runs[0], "run_id": "r4b"}, [now, runs[1]])
    assert [(h["from"], h["last_run"]) for h in s["returned_hosts"]] == [("10.77.1.105", "r2")]


def test_the_old_one_of_two_addresses_is_not_a_missing_host():
    gateway = _host("10.77.1.1", M3, [80])
    def lost(late, stays=M1):
        prev = _run("r1", "2026-01-01", stats=_recon(), assets=[
            gateway, _seen("10.77.1.102", M1), _seen("10.77.1.105", M1, at=900, late=late)])
        cur = _run("r2", "2026-01-02", stats=_recon(),
                   assets=[gateway, _host("10.77.1.105", stays)])
        return [h["host"] for h in compute_changes(cur, prev)["missing_hosts"]]
    assert lost(True) == []
    # Nobody saw the change, or another device is there now: a repeater may have spoken for two.
    assert lost(False) == lost(True, M2) == ["10.77.1.102"]


def test_two_devices_behind_a_repeater_are_two_hosts():
    behind = [_seen("10.77.1.57", M1, [22]), _seen("10.77.1.104", M1, [443], late=True)]
    prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.5", M2)], stats=_recon())
    cur = _run("r2", "2026-01-02", assets=[_host("10.77.1.5", M2), *behind], stats=_recon())
    s = compute_changes(cur, prev)
    assert s["new_hosts"] == ["10.77.1.57", "10.77.1.104"] and not s["second_addresses"]


def test_the_appliance_at_the_address_it_always_had_is_not_a_new_host():
    others = [_host(f"10.77.1.{n}", f"02:00:00:00:03:{n:02x}", [80]) for n in (1, 2, 3)]
    itself = _host("10.77.1.99", "", [22])
    stats = {**_recon(), "network": {"scanner_ips": ["10.77.1.99"]}}
    now = _run("r3", "2026-01-03", assets=[*others, itself], stats=stats)
    for then in (_recon(), stats):               # worked out, or said by the run itself
        s = compute_changes(now, _run("r1", "2026-01-01", assets=[*others, itself], stats=then))
        assert not any(s[k] for k in ("new_hosts", "first_checked_hosts", "missing_hosts",
                                      "not_checked_hosts", "new_services"))


def test_the_appliances_former_address_says_nothing_about_who_has_it_now():
    others = [_host(f"10.77.1.{n}", f"02:00:00:00:03:{n:02x}", [80]) for n in (1, 2, 3)]
    itself = _host("10.77.1.101", "", [22, 80])            # a scanner never sees its own MAC
    service = _finding("red.recon_nmap", "open_service", "10.77.1.101", "ssh (22/tcp) open")
    first = _run("r1", "2026-01-01", assets=[*others, itself], findings=[service], stats=_recon())
    asleep = _run("r2", "2026-01-02", assets=others, stats=_recon())
    now = _run("r3", "2026-01-03", assets=[*others, _host("10.77.1.101", M1)], stats=_recon())
    for before in ([first], [asleep, first]):
        s = compute_changes(now, before[0], before[1:])
        assert s["new_hosts"] == ["10.77.1.101"]
        assert s["closed_services"] == s["not_checked_services"] == s["missing_hosts"] == []
        assert s["findings"]["resolved"] == []
    # it is not missing either, wherever it is now
    assert compute_changes(asleep, first)["missing_hosts"] == []
    # but in a run that does not say where it is, a host without a MAC may still be it
    s = compute_changes({**first, "run_id": "r4", "started_at": "2026-01-04"}, first)
    assert s["new_hosts"] == [] and s["findings"]["new"] == []


def test_the_appliance_that_was_only_overheard_is_not_a_host_nobody_looked_for():
    others = [_host(f"10.77.1.{n}", f"02:00:00:00:03:{n:02x}", [80]) for n in (1, 2, 3)]
    scanned = _run("r1", "2026-01-01", assets=[*others, _host("10.77.1.80", "", [22])],
                   stats=_recon())
    overheard = _run("r2", "2026-01-02", stats=_recon(), assets=[*others, {
        "ip": "10.77.1.80", "alive": True, "discovered_by": ["passive"],
        "extra": {"observed_by": "ids_monitor"}}])
    now = _run("r3", "2026-01-03", assets=others, stats=_recon())
    assert compute_changes(now, overheard, [scanned])["not_checked_hosts"] == []
    assert compute_changes(now, overheard)["not_checked_hosts"] == ["10.77.1.80"]


# --- ports ---------------------------------------------------------------------
def test_a_port_is_closed_only_when_it_was_checked():
    prev = _run("r1", "2026-01-01", stats=_recon("all 65535 ports"),
                assets=[_host("10.77.1.5", M1, [80, 22, 41999])])
    def after(**stats):
        cur = _run("r2", "2026-01-02", assets=[_host("10.77.1.5", M1, [80])], stats=stats)
        s = compute_changes(cur, prev)
        return ([x["port"] for x in s["closed_services"]],
                [x["port"] for x in s["not_checked_services"]], s["notes"])
    closed, unchecked, notes = after(**_recon("top-1000 ports"))
    assert closed == ["22"] and unchecked == ["41999"]
    assert any("fewer ports" in n for n in notes)
    assert after(**_recon("all 65535 ports")) == (["22", "41999"], [], [])
    assert after(**_recon("ports 80,443"))[:2] == ([], ["22", "41999"])
    # nothing is closed on a host whose scan was cut short, skipped, or not recorded
    assert after(**_recon(sweep_timed_out=["10.77.1.5"]))[0] == []
    assert after(**_recon(failed_sweep_calls=1))[0] == []
    assert after(**_recon(hosts_port_scanned=0))[0] == []
    # the record may say whose scan failed, or that only the long rest ran out of time
    every = "all 65535 ports"
    failed = {"failed_sweep_calls": 1, "failed_sweep_hosts": ["10.77.1.9"]}
    assert after(**_recon(every, **failed))[0] == ["22", "41999"]
    assert after(**_recon(every, **{**failed, "failed_sweep_hosts": ["10.77.1.5"]}))[0] == []
    assert after(**_recon(every, **{**failed, "failed_sweep_hosts": None}))[0] == []
    late = {"sweep_timed_out": ["10.77.1.5"], "long_sweep_timed_out": ["10.77.1.5"]}
    assert after(**_recon(every, **late))[:2] == (["22"], ["41999"])
    assert after()[0] == []


def test_a_port_the_previous_run_did_not_check_is_not_new():
    prev = _run("r1", "2026-01-01", stats=_recon("top-100 ports"),
                assets=[_host("10.77.1.5", M1, [80]), _host("10.77.1.6", M2)])
    prev["stats"]["recon"]["not_port_scanned"] = ["10.77.1.6"]
    cur = _run("r2", "2026-01-02", stats=_recon("all 65535 ports"),
               assets=[_host("10.77.1.5", M1, [80, 443, 41999]), _host("10.77.1.6", M2, [22])])
    s = compute_changes(cur, prev)
    assert s["new_services"] == [{"host": "10.77.1.5", "port": "443"}]
    assert s["first_checked_services"] == [{"host": "10.77.1.5", "port": "41999"},
                                           {"host": "10.77.1.6", "port": "22"}]
    assert any("more ports" in n for n in s["notes"])


def test_a_version_scan_that_ran_out_of_time_had_all_the_open_ports():
    # timed_out is about the second look at each open port, after the port scan
    prev = _run("r1", "2026-01-01", stats=_recon(), assets=[_host("10.77.1.5", M1, [80, 22])])
    cur = _run("r2", "2026-01-02", stats=_recon(timed_out=["10.77.1.5"]),
               assets=[_host("10.77.1.5", M1, [80])])
    assert compute_changes(cur, prev)["closed_services"] == [{"host": "10.77.1.5", "port": "22"}]


def test_a_host_that_only_got_the_important_ports_checked():
    prev = _run("r1", "2026-01-01", stats=_recon("all 65535 ports"),
                assets=[_host("10.77.1.5", M1, [80, 22, 41999])])
    cur = _run("r2", "2026-01-02", stats=_recon("all 65535 ports", stopped_answering=["10.77.1.5"]),
               assets=[_host("10.77.1.5", M1, [80])])
    s = compute_changes(cur, prev)
    assert s["closed_services"] == [{"host": "10.77.1.5", "port": "22"}]
    assert s["not_checked_services"] == [{"host": "10.77.1.5", "port": "41999"}]


def test_udp_is_its_own_port_and_never_called_closed():
    udp = {"port": 53, "proto": "udp"}
    a = _run("r1", "2026-01-01", stats=_recon(techniques=["SYN", "UDP"]),
             assets=[_host("10.77.1.5", M1, [53, udp])])
    b = _run("r2", "2026-01-02", stats=_recon(), assets=[_host("10.77.1.5", M1, [53])])
    s = compute_changes(b, a)
    assert s["closed_services"] == []
    assert s["not_checked_services"] == [{"host": "10.77.1.5", "port": "53", "proto": "udp"}]
    # an open UDP port may just not answer, so a scan that asked again proves nothing either
    asked = compute_changes({**b, "stats": a["stats"]}, a)
    assert asked["closed_services"] == [] and asked["not_checked_services"] == s["not_checked_services"]
    assert compute_changes({**a, "started_at": "2026-01-03"}, b)["first_checked_services"] == [
        {"host": "10.77.1.5", "port": "53", "proto": "udp"}]


def test_overheard_client_ports_are_ignored():
    heard = {"extra": {"observed_by": "passive_intel"}}
    prev = _run("r1", "2026-01-01", stats=_recon("all 65535 ports"),
                assets=[_host("10.77.1.5", M1, [80])])
    asset = _host("10.77.1.5", M1, [80], **heard)
    asset["open_ports"] += [57621, 8123]
    asset["ports"] += [{"port": 57621, "proto": "tcp"}, {"port": 8123, "proto": "tcp"}]
    s = compute_changes(_run("r2", "2026-01-02", stats=_recon(), assets=[asset]), prev)
    assert s["new_services"] == [{"host": "10.77.1.5", "port": "8123"}]
    # a high port that recon itself confirmed is a service like any other
    asset = _host("10.77.1.5", M1, [80, 57621])
    s = compute_changes(_run("r2", "2026-01-02", stats=_recon(), assets=[asset]), prev)
    assert s["new_services"] == [{"host": "10.77.1.5", "port": "57621"}]


def _heard_first(run_id, day, heard, scanned, findings=(), **port):
    """A run in which a passive module heard `heard` before recon found `scanned` open,
    through the real store (which never lets an empty value overwrite)."""
    store = Store(RunResult(run_id=run_id, workflow="vuln_audit", target="10.77.1.0/24",
                            started_at=day, finished_at=day), "unused.json")
    store.add_asset("10.77.1.5", alive=True, mac=M1, extra={"observed_by": "passive_intel"},
                    discovered_by=["passive"], open_ports=list(heard),
                    ports=[{"port": p, "proto": "tcp", "state": "open", "service": "http"}
                           for p in heard])
    store.add_asset("10.77.1.5", alive=True, discovered_by=["arp-sweep"], open_ports=list(scanned),
                    ports=[{"port": p, "proto": "tcp", "state": "open", "service": "", "product": "",
                            "version": "", "banner": "", **port} for p in scanned])
    for f in findings:
        store.add_finding(**f)
    store.annotate("recon", _recon("all 65535 ports")["recon"])
    return store.to_dict()


def _open(port):
    return {**_finding("red.recon_nmap", "open_service", "10.77.1.5", f"unknown ({port}/tcp) open",
                       severity="info"), "evidence": f"nmap -> {port}/tcp open"}


def test_a_port_that_was_overheard_and_then_confirmed_is_a_service():
    quiet = _heard_first("r1", "2026-01-01", [80], [80], method="table")
    for loud in (_heard_first("r2", "2026-01-02", [80, 50050], [80, 50050], method="table"),
                 # nmap has no name for the port, so its record says nothing: recon's finding does
                 _heard_first("r2", "2026-01-02", [80, 50050], [80, 50050], [_open(50050)])):
        assert compute_changes(loud, quiet)["new_services"] == [{"host": "10.77.1.5", "port": "50050"}]
        after = compute_changes({**quiet, "run_id": "r3", "started_at": "2026-01-03"}, loud)
        assert after["closed_services"] == [{"host": "10.77.1.5", "port": "50050"}]
    # heard only: the caller's end of a connection
    heard = _heard_first("r2", "2026-01-02", [80, 50050], [80], method="table")
    assert compute_changes(heard, quiet)["new_services"] == []


def test_a_port_that_was_only_overheard_does_not_vanish_silently():
    prev = _heard_first("r1", "2026-01-01", [80, 8080], [80], method="table")
    cur = _heard_first("r2", "2026-01-02", [80], [80], method="table")
    cur["stats"]["recon"]["ports"] = "ports 80"
    s = compute_changes(cur, prev)
    assert s["not_checked_services"] == [{"host": "10.77.1.5", "port": "8080"}]


def test_a_version_that_was_not_read_is_not_a_change():
    def one(**port):
        return _run("r", "2026-01-01", assets=[_host("10.77.1.5", M1, [{"port": 80, **port}])])
    known = one(product="Apache", version="2.4.49")
    assert compute_changes(one(), known)["changed_versions"] == []
    assert compute_changes(one(product="Apache"), known)["changed_versions"] == []
    # nor one that nmap was less sure about, or that only says more
    for version in ("2.X - 3.X", "2.4.49 (Unix)"):
        assert compute_changes(one(product="Apache", version=version), known)["changed_versions"] == []
    assert len(compute_changes(one(product="Apache", version="2.4.4"), known)["changed_versions"]) == 1
    assert len(compute_changes(one(product="nginx"), known)["changed_versions"]) == 1
    # the same software by another name: nmap's own, and the one in the server's header
    nmap = one(product="Apache httpd", version="2.4.49")
    assert compute_changes(known, nmap)["changed_versions"] == []
    assert compute_changes(one(product="Apache", product_source="http-header"), one(
        product="nginx"))["changed_versions"] == []
    assert len(compute_changes(one(product="Apache", version="2.4.51"), nmap)["changed_versions"]) == 1


# --- vulnerabilities -------------------------------------------------------------
def test_a_second_cve_on_the_same_service_is_new():
    host = [_host("10.77.1.5", M1, [{"port": 443, "product": "httpd", "version": "2.4"}])]
    prev = _run("r1", "2026-01-01", assets=host, findings=[_cve("CVE-2020-0001")])
    cur = _run("r2", "2026-01-02", assets=host, findings=[
        _cve("CVE-2020-0001"), _cve("CVE-2021-0002", tags=["kev"])])
    s = compute_changes(cur, prev)
    assert ["CVE-2021-0002" in v["title"] for v in s["new_vulns"]] == [True]
    assert len(s["new_kev"]) == 1 and s["resolved_vulns"] == []


def test_a_known_cve_put_on_the_exploited_list_is_a_new_kev_only():
    host = [_host("10.77.1.5", M1, [443])]
    prev = _run("r1", "2026-01-01", assets=host, findings=[_cve("CVE-2020-0001")])
    cur = _run("r2", "2026-01-02", assets=host, findings=[_cve("CVE-2020-0001", tags=["kev"])])
    s = compute_changes(cur, prev)
    assert s["new_vulns"] == [] and len(s["new_kev"]) == 1


def test_confirming_a_known_cve_is_not_a_second_vulnerability():
    host = [_host("10.77.1.5", M1, [443])]
    prev = _run("r1", "2026-01-01", assets=host, findings=[_cve("CVE-2020-0001")])
    cur = _run("r2", "2026-01-02", assets=host, findings=[
        _cve("CVE-2020-0001"),
        _cve("CVE-2020-0001", module="red.cve_verify", type="vuln_confirmed"),
        _cve("CVE-2020-0001", module="red.cve_verify", type="exploit_available")])
    assert compute_changes(cur, prev)["new_vulns"] == []


def test_a_status_note_is_not_a_vulnerability():
    note = _finding("blue.vuln_match", "module_status", "10.77.1.0/24",
                    "CVE matching had no service versions", tags=["vuln", "no-version"])
    host = [_host("10.77.1.5", M1, [80])]
    plain = _run("r1", "2026-01-01", assets=host)
    noted = _run("r2", "2026-01-02", assets=host, findings=[note])
    assert compute_changes(noted, plain)["new_vulns"] == []
    s = compute_changes(plain, noted)
    assert s["resolved_vulns"] == [] and s["not_checked_vulns"] == []


def test_the_line_that_only_counts_further_cves_is_not_compared():
    more = _finding("blue.vuln_match", "vuln_rollup", "10.77.1.5",
                    "12 additional lower-priority CVE(s) — httpd (443/tcp)",
                    tags=["vuln", "vuln-rollup", "port:443"], severity="info")
    for before, now in (([], [more]), ([more], [])):
        s = compute_changes(_web("2.4.51", now, day=2), _web("2.4.49", before))
        assert not any(s["findings"].values())


def test_a_cve_is_resolved_only_when_it_was_matched_again():
    def run(version, cves, **stats):
        return _run("r", "2026-01-01", findings=[_cve(c) for c in cves], assets=[
            _host("10.77.1.5", M1, [{"port": 443, "product": "httpd", "version": version}])],
            stats={**_recon(), **stats})
    prev = run("2.4.1", ["CVE-2020-0001"], vuln_data={"cves": 100})
    fixed = compute_changes(run("2.4.9", [], vuln_data={"cves": 100}), prev)
    assert len(fixed["resolved_vulns"]) == 1 and fixed["not_checked_vulns"] == []
    for later in (run("", [], vuln_data={"cves": 100}),       # no version to match on
                  run("2.4.9", []),                           # matching did not run
                  run("2.4.9", [], vuln_data={"cves": 7})):   # a smaller CVE database
        s = compute_changes(later, prev)
        assert s["resolved_vulns"] == [] and len(s["not_checked_vulns"]) == 1


@pytest.mark.parametrize("why, stats, version, more", [
    ("the matcher never got to this port",
     {"chain": {"ran": 1, "tasks": [{"module": "blue.vuln_match", "target": "10.77.1.6",
                                     "port": "443", "status": "ran"}],
                "not_run": [{"module": "blue.vuln_match", "target": "10.77.1.5", "port": "443"}]}},
     "2.4.9", []),
    ("only its score moved: now one of the lines that are just counted", {}, "2.4.1", ["rollup"]),
    ("the same version cannot have lost it", {}, "2.4.1", []),
    ("other version, but cut off by the limit per service", {}, "2.4.9", ["rollup", *range(10)]),
    ("the matcher could not settle it", {}, "2.4.9", ["undecided"]),
])
def test_a_cve_that_is_not_listed_any_more_is_not_always_resolved(why, stats, version, more):
    def run(version, findings, **stats):
        return _run("r", "2026-01-01", findings=findings, assets=[
            _host("10.77.1.5", M1, [{"port": 443, "product": "httpd", "version": version}])],
            stats={**_recon(), "vuln_data": {"cves": 9}, **stats})
    notes = {"rollup": {**_finding("blue.vuln_match", "vuln_rollup", "10.77.1.5",
                                   "12 additional lower-priority CVE(s) — httpd (443/tcp)",
                                   tags=["vuln", "vuln-rollup", "port:443"], severity="info"),
                        "detail": "Low EPSS, or beyond the per-service cap of 10 (raise it)."},
             "undecided": {**_finding("blue.vuln_match", "module_status", "10.77.1.5",
                                      tags=["vuln", "vuln-undecided", "port:443"], severity="info"),
                           "evidence": "443/tcp undecided: CVE-2020-0001"}}
    prev = run("2.4.1", [_cve("CVE-2020-0001")])
    cur = run(version, [notes[m] if m in notes else _cve(f"CVE-2020-1{m:03}") for m in more], **stats)
    s = compute_changes(cur, prev)
    assert s["resolved_vulns"] == [], why
    assert ["CVE-2020-0001" in v["title"] for v in s["not_checked_vulns"]] == [True]
    # with another version, and nothing that says otherwise, it is gone
    assert len(compute_changes(run("2.4.9", []), prev)["resolved_vulns"]) == 1


# --- what a module left out ----------------------------------------------------------
NET = "10.77.1.0/24"
_EXPOSED = {**_finding("red.detect", "http-git-head-exposed", "10.77.1.5", "Exposed .git/HEAD"),
            "evidence": "443/tcp GET /.git/HEAD -> 200"}
_SCRIPT = {**_finding("red.nse_enum", "nse_vuln", "10.77.1.5", "smb-vuln-ms17-010 on 10.77.1.5",
                      tags=["nse", "vuln"]), "evidence": "nmap --script smb-vuln-ms17-010"}
_NUCLEI = {**_finding("red.pd_scan", "vuln", "10.77.1.5", "CVE-2021-41773 - apache",
                      tags=["vuln", "cve:CVE-2021-41773", "port:443"]),
           "evidence": "nuclei id=CVE-2021-41773 tags=cve"}


def _note(module, type, title, *tags, target=NET, detail="", evidence=""):
    return {"module": module, "type": type, "target": target, "title": title, "severity": "info",
            "detail": detail, "evidence": evidence, "tags": list(tags)}


def _again(found, *notes, steps=None, web_scanned=True, **stats):
    """``(resolved, not checked)``: what becomes of `found` on .5 when the next run does not
    report it, its module ran, and left `notes`."""
    hosts = [_host(ip, m, [80, 443, 445], extra={"pd_scanned": True} if web_scanned else {})
             for ip, m in (("10.77.1.5", M1), ("10.77.1.6", M2))]
    prev = _run("r1", "2026-01-01", assets=hosts, findings=[found], stats=_recon())
    cur = _run("r2", "2026-01-02", assets=hosts, findings=list(notes), stats={
        **_recon(), **(steps or _steps(found["module"])), **stats})
    changes = Comparison(cur, prev).finding_changes()
    assert changes["new"] == changes["first_checked"] == []
    return len(changes["resolved"]), len(changes["not_checked"])


@pytest.mark.parametrize("found, note", [
    (_EXPOSED, lambda ip: _note("red.detect", "skipped", "Detection probe skipped (443/tcp)",
                                "detect", "skipped", target=ip, evidence="443/tcp")),
    (_EXPOSED, lambda ip: _note("red.detect", "skipped", "Detection incomplete: 2 web/TLS "
                                "service(s) not (fully) checked", "detect", "skipped", "coverage",
                                evidence=f"10.77.1.9:80, {ip}:443")),
    (_SCRIPT, lambda ip: _note("red.nse_enum", "module_error", "NSE enumeration incomplete", "nse",
                               "timeout", target=ip, evidence="host_timeout=300s; script_timeout=60s")),
    (_SCRIPT, lambda ip: _note("red.nse_enum", "module_error", "NSE enumeration budget reached",
                               "nse", "budget", evidence=f"{ip}:445, 10.77.1.9:80")),
    (_SCRIPT, lambda ip: _note("red.nse_enum", "module_error", "NSE vulnerability check not done",
                               "nse", "timeout", target=ip,
                               detail="smb-vuln-ms17-010 did not finish. Whether the vulnerability "
                                      "is there is not known.")),
    (_NUCLEI, lambda ip: _note("red.pd_scan", "scan_timeout", f"Nuclei was cut short on {ip}", "pd",
                               "nuclei", "coverage", target=ip, evidence=f"nuclei http://{ip}:443")),
    (_NUCLEI, lambda ip: _note("red.pd_scan", "module_error", "pd_scan errored (triggered)",
                               "trigger", target=f"10.77.1.9 {ip}")),
], ids=["detect-probe", "detect-budget", "nse-timeout", "nse-budget", "nse-script", "nuclei", "crash"])
def test_what_a_module_did_not_get_to_is_not_resolved(found, note):
    assert _again(found) == (1, 0)
    assert _again(found, note("10.77.1.5")) == (0, 1)
    assert _again(found, note("10.77.1.6")) == (1, 0)             # said of another host


def test_a_gap_of_one_script_or_port_says_nothing_of_the_others():
    other_port = _note("red.detect", "skipped", "Detection probe skipped (80/tcp)", "detect",
                       "skipped", target="10.77.1.5", evidence="80/tcp")
    assert _again(_EXPOSED, other_port) == (1, 0)
    other_script = _note("red.nse_enum", "module_error", "NSE vulnerability check not done", "nse",
                         "timeout", target="10.77.1.5", detail="http-vuln-cve2017-5638 did not finish.")
    assert _again(_SCRIPT, other_script) == (1, 0)


@pytest.mark.parametrize("note", [
    _note("red.detect", "skipped", "Detection skipped (no service/port)", "detect", "skipped"),
    _note("red.detect", "skipped", "red.detect skipped", "orchestrator", "skipped"),
    _note("red.detect", "skipped", "red.detect skipped (triggered)", "trigger", "skipped",
          target="10.77.1.9"),                                  # its tool is missing, for every host
    _note("red.detect", "module_status", "Nothing could be checked", "detect", "skipped"),
    _note("red.detect", "refused", "red.detect refused (not authorized)", "orchestrator", "refused"),
    _note("red.detect", "skipped", "Detection incomplete: 90 web/TLS service(s) not (fully) checked",
          "detect", "skipped", "coverage", evidence="10.77.1.9:80, 10.77.1.9:81, ..."),
], ids=["no-input", "orchestrator", "trigger", "tag-only", "refused", "list-cut-short"])
def test_a_module_that_says_it_was_skipped_did_not_run(note):
    assert _again(_EXPOSED, note) == (0, 1)                      # though its step "ran"
    assert _again({**_EXPOSED, "target": "a.example"}, note) == (0, 1)


_ON_443 = {**_SCRIPT, "tags": ["nse", "vuln", "cve:CVE-2099-0001", "port:443"]}


@pytest.mark.parametrize("found, then, now, rows", [
    (_SCRIPT, [445], {"10.77.1.5": [445]}, (1, 0)),            # it answered again: not there
    (_SCRIPT, [139, 445], {"10.77.1.5": [445]}, (1, 0)),       # about the host, on any port
    (_SCRIPT, [445], {}, (0, 1)),                              # no word, and 445 is still open
    (_SCRIPT, [445], {"10.77.1.6": [445]}, (0, 1)),            # another host's
    (_SCRIPT, [139], {}, (1, 0)),                              # closed since: nothing to ask
    (_ON_443, [443], {"10.77.1.5": [443]}, (1, 0)),
    (_ON_443, [80, 443], {"10.77.1.5": [80]}, (0, 1)),         # about another port
    (_ON_443, None, {"10.77.1.5": [443]}, (1, 0)),
    (_ON_443, None, {}, (1, 0)),       # the earlier run kept no record: its module ran, as ever
])
def test_an_nse_script_that_gave_no_verdict_resolves_nothing(found, then, now, rows):
    # nmap does not say when a script did not run. So the run keeps where scripts gave one.
    def run(day, findings, verdicts):
        record = {} if verdicts is None else {"nse": {"verdicts": {"smb-vuln-ms17-010": verdicts}}}
        return _run(f"r{day}", f"2026-01-0{day}", assets=[_host("10.77.1.5", M1, [80, 443, 445])],
                    findings=findings, stats={**_recon(), **_steps("red.nse_enum"), **record})
    changes = Comparison(run(2, [], now), run(
        1, [found], None if then is None else {"10.77.1.5": then})).finding_changes()
    assert (len(changes["resolved"]), len(changes["not_checked"])) == rows


def test_an_nse_finding_is_known_by_its_script_not_by_its_cves():
    tagged = {**_SCRIPT, "tags": ["nse", "vuln", "cve:CVE-2017-0143", "cve:CVE-2017-0144"]}
    assert finding_key(tagged) == finding_key(_SCRIPT)
    stopped = _note("red.nse_enum", "module_error", "NSE vulnerability check not done", "nse",
                    "timeout", target="10.77.1.5", detail="smb-vuln-ms17-010 gave no answer.")
    assert _again(tagged, stopped) == (0, 1) and _again(tagged) == (1, 0)


def test_a_follow_up_task_that_was_dropped_is_not_a_check():
    row = {"module": "red.nse_enum", "target": "10.77.1.5 10.77.1.9", "port": ""}
    assert _again(_SCRIPT, chain={"ran": 0, "tasks": [], "not_run": [row]}) == (0, 1)
    only_triggered = {"steps": [{"module": "red.recon_nmap", "status": "ran"}]}
    assert _again(_SCRIPT, steps=only_triggered) == (0, 1)
    assert _again(_SCRIPT, steps=only_triggered, chain={
        "ran": 1, "tasks": [{**row, "status": "ran"}], "not_run": []}) == (1, 0)
    # the record of the tasks is limited: what is not in it may still have run
    assert _again(_SCRIPT, steps=only_triggered, chain={"ran": 999, "tasks": []}) == (0, 1)


@pytest.mark.parametrize("ftype, heard, group", [
    ("wifi_open", {"encryption": "WPA2"}, "resolved"),
    ("wifi_open", {"encryption": "OPEN"}, "not_checked"),
    ("wifi_open", {"encryption": ""}, "not_checked"),              # it was not read
    ("wifi_open", None, "not_checked"),                            # out of range
    ("wifi_wep", {"encryption": "WPA2"}, "resolved"),
    ("wifi_wep", {"encryption": "WEP"}, "not_checked"),
    ("wifi_wps", {"encryption": "WPA2"}, "resolved"),
    ("wifi_wps", {"encryption": "WPA2", "extra": {"wps": "locked"}}, "not_checked"),
])
def test_a_wifi_network_is_safe_when_it_was_heard_to_be(ftype, heard, group):
    # The scan reports nothing about a network it takes for a neighbour's, also when it is open.
    radio = {"ip": "02:00:00:00:00:99", "kind": "wifi_ap", "alive": True, "encryption": "OPEN"}
    found = _finding("red.wifi_scan", ftype, radio["ip"], tags=["wireless", "own_network"])

    def run(day, radios, findings=()):
        return _run(f"r{day}", f"2026-01-0{day}", assets=[_host("10.77.1.5", M1), *radios],
                    findings=list(findings), stats=_steps("red.recon_nmap", "red.wifi_scan"))
    before, now = run(1, [radio], [found]), run(2, [{**radio, **heard}] if heard else [])
    assert [g for g, rows in Comparison(now, before).finding_changes().items() if rows] == [group]
    if not heard:                                    # it may be off: the run cannot tell
        assert RunRecord(now).settles(found, "", RunRecord(before)) is None
    # and the other way round: one that was open before was only not assessed
    if heard and heard["encryption"]:
        changes = Comparison(run(3, [radio], [found]), now).finding_changes()
        assert [g for g, rows in changes.items() if rows] == [
            "new" if group == "resolved" else "first_checked"]


def test_a_web_scanner_that_left_no_trace_on_the_host_did_not_check_it():
    # pd_scan is silent when its tools are missing or the server gave no answer
    assert _again(_NUCLEI) == (1, 0)
    assert _again(_NUCLEI, web_scanned=False) == (0, 1)


def test_scripts_the_gate_withheld_this_time_resolve_nothing():
    note = _note("red.nse_enum", "refused", "Intrusive NSE refused", "nse", "refused",
                 detail="refused (not authorized): needs authorized_lab=True: intrusive, vuln")
    assert _again(_SCRIPT, note) == (0, 1)


@pytest.mark.parametrize("module, ftype, target, untick, standing", [
    ("red.vhost_enum", "vhost_fingerprint", "10.77.1.5", "vhost", (0, 1)),
    ("red.vhost_enum", "vhost_fingerprint", "a.example", "vhost", (0, 1)),
    ("red.name_discovery", "cert_grabbed", "10.77.1.5", "cert_discovery", (0, 1)),
    ("red.vhost_enum", "vhost_fingerprint", "10.77.1.5", "nse", (1, 0)),      # another module's
    ("red.vhost_enum", "vhost_fingerprint", "10.77.1.5", "", (1, 0)),
])
def test_what_was_switched_off_this_time_resolves_nothing(module, ftype, target, untick, standing):
    """Although its step ran, for the other things it does, and reported some of them."""
    found = _finding(module, ftype, target, "made up")
    other = _finding(module, "another", target, "made up as well")
    ticked = sorted(PROFILE_PRESETS["max"].categories - {untick})
    prev = _run("r1", "2026-01-01", assets=[_host("10.77.1.5", M1, [80])],
                findings=[found, other], stats=_recon())
    cur = _run("r2", "2026-01-02", assets=[_host("10.77.1.5", M1, [80])], findings=[other], stats={
        **_recon(), **_steps(module),
        "enrichment": {"profile": "max", "enabled_categories": ticked}})
    changes = Comparison(cur, prev).finding_changes()
    assert (len(changes["resolved"]), len(changes["not_checked"])) == standing
    # and a run at a depth that never had the category switched nothing off
    cur["stats"]["enrichment"] = {"profile": "standard", "enabled_categories": sorted(
        PROFILE_PRESETS["standard"].categories)}
    assert len(Comparison(cur, prev).finding_changes()["resolved"]) == 1
    # switched off in both scans: then the finding is of a part that ran both times
    off = {"profile": "max", "enabled_categories": ticked}
    cur["stats"]["enrichment"], both = off, {**prev, "stats": {**prev["stats"], "enrichment": off}}
    assert len(Comparison(cur, both).finding_changes()["resolved"]) == 1
    # what was off in the first of two scans is not new in the second
    prev["started_at"] = prev["finished_at"] = "2026-01-03"
    later = Comparison(prev, cur).finding_changes()
    assert (len(later["new"]), len(later["first_checked"])) == standing


def test_a_finding_without_a_port_needs_every_port_of_that_time():
    # smb-vuln-ms17-010 was about 445, but does not say so
    prev = _run("r1", "2026-01-01", stats=_recon("all 65535 ports"), findings=[_SCRIPT],
                assets=[_host("10.77.1.5", M1, [80, 41999])])
    def after(ports):
        return Comparison(_run("r2", "2026-01-02", assets=[_host("10.77.1.5", M1, [80])], stats={
            **_recon(ports), **_steps("red.nse_enum")}), prev).finding_changes()
    assert len(after("top-100 ports")["resolved"]) == 0
    assert len(after("all 65535 ports")["resolved"]) == 1
    # and where no port was known, the scan must at least have got to the host
    bare = [_host("10.77.1.5", M1)]
    for left_out, rows in ((["10.77.1.5"], (0, 1)), ([], (1, 0))):
        changes = Comparison(
            _run("r2", "2026-01-02", assets=bare, stats={
                **_recon(not_port_scanned=left_out), **_steps("red.nse_enum")}),
            _run("r1", "2026-01-01", assets=bare, findings=[_SCRIPT], stats=_recon())).finding_changes()
        assert (len(changes["resolved"]), len(changes["not_checked"])) == rows


def test_a_service_nobody_recognised_this_time_was_not_checked_like_before():
    # the version scan gave up on the host, so detect did not know it was a web server
    def run(**port):
        return _run("r", "2026-01-01", stats={**_recon(), **_steps("red.detect")},
                    assets=[_host("10.77.1.5", M1, [{"port": 443, **port}])])
    prev = {**run(service="https", product="nginx"), "findings": [_EXPOSED]}
    assert len(Comparison(run(), prev).finding_changes()["not_checked"]) == 1
    assert len(Comparison(run(service="https"), prev).finding_changes()["resolved"]) == 1
    # nor by a module that takes the host as a whole and had something to say on another port
    script = {**_SCRIPT, "tags": ["nse", "vuln", "port:443"]}
    other = {**_SCRIPT, "tags": ["nse", "vuln", "port:22"], "evidence": "nmap --script ssh-x"}
    for given_up, rows in ((["10.77.1.5"], (0, 1)), ([], (1, 0))):
        cur = {**run(service="https"), "findings": [other], "stats": {
            **_recon(service_detail_failed=given_up), **_steps("red.nse_enum")}}
        changes = Comparison(cur, {**prev, "findings": [script, other]}).finding_changes()
        assert (len(changes["resolved"]), len(changes["not_checked"])) == rows


@pytest.mark.parametrize("step, finished", [("running", False), ("stopped", False), ("stopped", True)],
                         ids=["running", "died", "died-and-marked"])
def test_a_port_that_is_open_proves_no_finding_about_it_gone(step, finished):
    # recon saves its ports as it goes, and writes the findings about them at the end
    def run(day, ports, reported, **over):
        return _run(f"r{day}", f"2026-01-0{day}", assets=[_host("10.77.1.5", M1, ports)],
                    findings=[_open(p) for p in reported], **over)
    done = {**_recon(), **_steps("red.recon_nmap")}
    prev = run(1, [23, 80], [23, 80], stats=done)
    half = run(2, [23, 80], [], finished=finished,
               stats={"steps": [{"module": "red.recon_nmap", "status": step}]})
    changes = Comparison(half, prev).finding_changes()
    assert (len(changes["resolved"]), len(changes["not_checked"])) == (0, 2)
    # closed since, and the scan looked: that one is gone
    changes = Comparison(run(2, [80], [80], stats=done), prev).finding_changes()
    assert [f["title"] for _key, f in changes["resolved"]] == ["unknown (23/tcp) open"]


# --- what rests on other findings -------------------------------------------------------
_KEV = _cve("CVE-2021-41773", tags=["kev"])
_EXPLOIT = _finding("red.cve_verify", "exploit_available", "10.77.1.5",
                    "Public exploit available for CVE-2021-41773 on 10.77.1.5",
                    tags=["cve:CVE-2021-41773", "exploit"])
_CHAIN = {**_finding("correlate", "kev_exposed_service", "10.77.1.5", "KEV service exposed — 10.77.1.5",
                     tags=["chain"], severity="critical"),
          "evidence": "Chain: KEV service exposed\n"
                      "- blue.vuln_match|vuln|10.77.1.5|443/tcp — on the KEV list (and 2 more)\n"
                      "- fact:service/10.77.1.5/443 — reachable"}
_CHAIN_OF_TWO = {**_CHAIN, "evidence": "Chain: exploitable\n"
                 "- blue.vuln_match|vuln|10.77.1.5|443/tcp — matched CVE\n"
                 "- red.detect|http-git-head-exposed|10.77.1.5|443/tcp — exposed"}


def _web(version, findings=(), day=1, **stats):
    return _run(f"r{day}", f"2026-01-{day:02}", findings=list(findings), assets=[
        _host("10.77.1.5", M1, [{"port": 443, "product": "httpd", "version": version}])],
        stats={**_recon(), **_steps("blue.vuln_match", "red.cve_verify"), "vuln_data": {"cves": 9},
               **stats})


def _types(rows):
    return sorted(f["type"] for _key, f in rows)


def test_a_chain_and_an_exploit_note_are_resolved_with_the_cve_they_rest_on():
    prev = _web("2.4.49", [_KEV, _EXPLOIT, _CHAIN])
    all_three = ["exploit_available", "kev_exposed_service", "vuln"]
    fixed = Comparison(_web("2.4.51", day=2), prev).finding_changes()
    assert _types(fixed["resolved"]) == all_three
    unscanned = _web("", day=2, **_recon(not_port_scanned=["10.77.1.5"]))
    unscanned["assets"][0].update(open_ports=[], ports=[])
    dropped = _web("2.4.51", day=2, chain={"ran": 0, "tasks": [], "not_run": [
        {"module": "blue.vuln_match", "target": "10.77.1.5", "port": "443"}]})
    for cur in (unscanned, dropped, _web("", day=2)):
        changes = Comparison(cur, prev).finding_changes()
        assert changes["resolved"] == [] and _types(changes["not_checked"]) == all_three


def test_a_chain_may_still_stand_on_a_port_that_was_not_checked():
    # its evidence names one port "and 2 more": the same CVE elsewhere keeps it possible
    prev = _web("2.4.49", [_KEV, _cve("CVE-2021-41773", port=41999, tags=["kev"]), _CHAIN],
                **_recon("all 65535 ports"))
    prev["assets"] = [_host("10.77.1.5", M1, [
        {"port": n, "product": "httpd", "version": "2.4.49"} for n in (443, 41999)])]
    changes = Comparison(_web("2.4.51", day=2), prev).finding_changes()
    assert _types(changes["resolved"]) == ["vuln"]
    assert _types(changes["not_checked"]) == ["kev_exposed_service", "vuln"]
    changes = Comparison(_web("2.4.51", day=2, **_recon("all 65535 ports")), prev).finding_changes()
    assert _types(changes["resolved"]) == ["kev_exposed_service", "vuln", "vuln"]


def test_a_confirmed_cve_is_resolved_by_a_test_that_no_longer_succeeds():
    confirmed = _cve("CVE-2021-41773", module="red.cve_verify", type="vuln_confirmed")
    prev = _web("2.4.49", [_KEV, confirmed])
    def after(outcome):
        return _types(Comparison(_web("2.4.49", [_KEV], day=2, cve_verify={"results": [
            {"host": "10.77.1.5", "port": "443", "cve": "CVE-2021-41773", "outcome": outcome}]}),
            prev).finding_changes()["resolved"])
    assert after("not-confirmed") == ["vuln_confirmed"] and after("error") == []


def test_a_chain_is_as_new_as_the_newest_thing_it_rests_on():
    unmatched = _web("2.4.49", day=1, steps=[{"module": "red.recon_nmap", "status": "ran"}])
    s = compute_changes(_web("2.4.49", [_KEV, _CHAIN], day=2), unmatched)
    assert s["new_chains"] == [] and len(s["first_checked_chains"]) == 1
    s = compute_changes(_web("2.4.49", [_KEV, _CHAIN], day=2), _web("2.4.1", day=1))
    assert len(s["new_chains"]) == 1 and s["first_checked_chains"] == []
    # one part is new, for the other nobody had looked
    changes = Comparison(_web("2.4.49", [_KEV, _EXPOSED, _CHAIN_OF_TWO], day=2),
                         _web("2.4.1")).finding_changes()
    assert _types(changes["first_checked"]) == ["http-git-head-exposed"]
    assert _types(changes["new"]) == ["kev_exposed_service", "vuln"]


def test_a_chain_is_held_against_the_newest_run_that_could_see_all_of_it():
    def run(day, version, *found, **stats):
        return _web(version, found, day=day,
                    **{**_steps("blue.vuln_match", "red.detect"), **stats})
    then, now = (run(day, "2.4.49", _KEV, _EXPOSED, _CHAIN_OF_TWO) for day in (1, 4))
    blind = run(3, "", _EXPOSED)                     # no version, so nothing to match
    assert compute_changes(now, blind, [then])["new_chains"] == []
    closed = run(2, "2.4.49", _KEV)                  # the path was not exposed any more
    assert len(compute_changes(now, blind, [closed, then])["new_chains"]) == 1
    del closed["stats"]["steps"]                     # does not say what ran: not "did not look"
    assert len(compute_changes(now, blind, [closed, then])["new_chains"]) == 1
    # each of the last two missed another part; the newer one also left ports of it out
    half = run(3, "2.4.49", _KEV, **_steps("blue.vuln_match"),
               **_recon(sweep_timed_out=["10.77.1.5"]))
    s = compute_changes(now, half, [run(2, "", _EXPOSED), then])
    assert not any(s["findings"].values())


def test_an_exploit_note_is_new_only_when_exploits_had_been_looked_up():
    def run(day, version, *found, modules=("blue.vuln_match", "red.cve_verify")):
        return _web(version, found, day=day, **_steps(*modules))
    now, blind = run(3, "2.4.49", _KEV, _EXPLOIT), run(2, "")
    for modules, group in ((["blue.vuln_match"], "first_checked"),
                           (["blue.vuln_match", "red.cve_verify"], "new")):
        first = run(1, "2.4.49", _KEV, modules=modules)
        for previous, older in ((first, []), (blind, [first])):
            changes = Comparison(now, previous, older).finding_changes()
            assert {g: _types(rows) for g, rows in changes.items() if rows} == {
                group: ["exploit_available"]}


def test_a_repair_is_said_once_and_an_exposure_that_is_back_is_news():
    """Also when the scans since then did not get to all ports of the device."""
    def run(day, version, *found, **stats):
        return _web(version, found, day=day, **_steps("blue.vuln_match", "red.detect"), **stats)
    exposed, cut = (_KEV, _EXPOSED, _CHAIN_OF_TWO), _recon(sweep_timed_out=["10.77.1.5"])
    first, repaired = run(1, "2.4.49", *exposed), run(2, "2.4.51", **cut)
    assert len(compute_changes(repaired, first)["findings"]["resolved"]) == 3
    s = compute_changes(run(3, "2.4.51", **cut), repaired, [first])
    assert not any(s["findings"].values())
    back = run(3, "2.4.49", *exposed, **cut)
    s = compute_changes(back, repaired, [first])
    assert len(s["findings"]["new"]) == 3 and len(s["new_chains"]) == 1
    # the newest scan that can tell decides, not the one that saw the repair
    asleep = run(4, "", **_recon(not_port_scanned=["10.77.1.5"]))
    asleep["assets"][0].update(open_ports=[], ports=[])
    s = compute_changes(run(5, "2.4.51"), asleep, [back, repaired, first])
    assert len(s["findings"]["resolved"]) == 3


# --- new needs proof as well --------------------------------------------------------------
def test_a_finding_where_the_previous_run_had_not_looked_is_not_called_new():
    prev = _run("r1", "2026-01-01", stats=_recon("top-100 ports"), assets=[_host("10.77.1.5", M1, [80])])
    cur = _run("r2", "2026-01-02", stats=_recon("all 65535 ports"),
               assets=[_host("10.77.1.5", M1, [80, 443, 41999])],
               findings=[_cve("CVE-2020-0001", port=41999), _cve("CVE-2020-0002", port=443)])
    s = compute_changes(cur, prev)
    assert ["(443/tcp)" in v["title"] for v in s["new_vulns"]] == [True]
    assert ["(41999/tcp)" in v["title"] for v in s["first_checked_vulns"]] == [True]
    assert [len(s["findings"][g]) for g in ("new", "first_checked")] == [1, 1]


@pytest.mark.parametrize("found, missed, group", [
    (_cve("CVE-2021-41773", module="red.cve_verify", type="vuln_confirmed"),
     "CVE-2021-41773", "new"),
    (_EXPLOIT, "CVE-2020-1000, CVE-2021-41773", "first_checked"),
    (_EXPLOIT, "CVE-2020-1000", "new")], ids=["cve-confirmed", "same-cve", "other-cve"])
def test_a_failed_exploit_lookup_is_only_about_the_exploits_of_those_cves(found, missed, group):
    note = _note("red.cve_verify", "module_status", "Public exploits not looked up for 2 CVEs",
                 "cve-verify", "exploit-lookup", "incomplete", evidence=missed)
    changes = Comparison(_web("2.4.49", [_KEV, found], day=2),
                         _web("2.4.49", [_KEV, note])).finding_changes()
    assert {g: _types(rows) for g, rows in changes.items() if rows} == {group: [found["type"]]}


def test_an_exploited_cve_is_announced_also_where_nobody_had_looked():
    prev = _web("2.4.49", day=1, steps=[{"module": "blue.vuln_match", "status": "skipped"}])
    s = compute_changes(_web("2.4.49", [_KEV], day=2), prev)
    assert s["new_vulns"] == [] and [v["first_checked"] for v in s["new_kev"]] == [True]
    s = compute_changes(_web("2.4.49", [_KEV], day=2), _web("2.4.1", day=1))
    assert [v["first_checked"] for v in s["new_kev"]] == [False] and len(s["new_vulns"]) == 1


def test_what_the_previous_run_missed_is_held_against_the_one_before():
    seen = _web("2.4.49", [_KEV, _CHAIN], day=1)
    missed = _web("", day=2, **_recon(not_port_scanned=["10.77.1.5"]))
    missed["assets"][0].update(open_ports=[], ports=[])
    again = _web("2.4.49", [_KEV, _CHAIN], day=3)
    s = compute_changes(again, missed, [seen])
    assert not any(s["findings"].values()) and s["new_kev"] == [] and s["first_checked_services"] == []
    # and what had been there before the gap is noticed when it is gone
    s = compute_changes(_web("2.4.51", day=3), missed, [seen])
    assert len(s["resolved_vulns"]) == 1
    assert [v["to"] for v in s["changed_versions"]] == ["httpd 2.4.51"]


def test_a_known_finding_is_worse_than_when_it_was_last_reported():
    def run(day, severity="", **stats):
        cve = {**_cve("CVE-2020-0001"), "severity": severity}
        return _web("2.4.49", [cve] if severity else [], day=day, **stats)

    def worse(now, previous, *older):
        rows = Comparison(now, previous, older).worse_findings()
        return [(f["severity"], was) for f, was in rows]
    blind = run(3, **_steps("red.recon_nmap"))                  # it matched no vulnerabilities
    assert worse(run(4, "high"), run(2, "medium"), run(1, "low")) == [("high", "medium")]
    assert worse(run(4, "high"), blind, run(2, "medium"), run(1, "low")) == [("high", "medium")]
    for now, before in (("high", "high"), ("low", "high")):
        assert worse(run(4, now), run(2, before)) == worse(run(4, now), blind, run(2, before)) == []
    # New, or new again: that is another change.
    assert worse(run(4, "high"), blind) == worse(run(4, "high"), run(2), run(1, "low")) == []


def test_a_cve_is_not_new_because_the_earlier_run_had_no_cve_data():
    def run(n, cves=(), data=None, version="2012.55", ports=(22,), tags=()):
        host = _host("10.77.1.5", M1, [{"port": p, "service": "ssh", "product": "Dropbear sshd",
                                        "version": version} for p in ports])
        return _run(f"r{n}", f"2026-01-0{n}", assets=[host], stats={
            **_recon(), **_steps("red.recon_nmap", "blue.vuln_match"),
            **({"vuln_data": data} if data else {})},
            findings=[_cve(c, port=22, tags=tags) for c in cves])

    def standing(before, now):
        s = compute_changes(now, before)
        return len(s["new_vulns"]), len(s["first_checked_vulns"])
    full, cve = {"cves": 400000, "complete": True}, ["CVE-2016-7406"]
    now = run(5, cve, full, tags=["kev"])
    assert standing(run(1), now) == (0, 1)                      # the same software, no data then
    assert standing(run(1, data={"cves": 0}), now) == (0, 1)
    assert standing(run(1, data={"cves": 90, "complete": False}), now) == (0, 1)
    s = compute_changes(now, run(1))
    assert [v["first_checked"] for v in s["new_kev"]] == [True]
    # Data that has only grown since: the CVE was published meanwhile.
    assert standing(run(1, data={"cves": 399000, "complete": True}), now) == (1, 0)
    # Another version, or a port that was closed: that is new whatever was known then.
    assert standing(run(1, version="2011.54"), now) == (1, 0)
    assert standing(run(1, ports=()), now) == (1, 0)
    # Neither run says anything about its data.
    assert standing(run(1), run(5, cve)) == (1, 0)


def test_a_host_that_was_away_for_a_run_is_back_not_new():
    there = [_host("10.77.1.5", M1), _host("10.77.1.9", M2, [22])]
    cve = _cve("CVE-2020-0001", "10.77.1.9", 22)
    first = _run("r1", "2026-01-01", assets=there, findings=[cve], stats=_recon())
    without = _run("r2", "2026-01-02", assets=there[:1], stats=_recon())
    now = _run("r3", "2026-01-03", stats=_recon(), assets=[there[0], _host("10.77.1.12", M2, [22, 80])],
               findings=[_cve("CVE-2020-0001", "10.77.1.12", 22)])
    s = compute_changes(now, without, [first])
    assert s["returned_hosts"] == [{"host": "10.77.1.12", "from": "10.77.1.9", "last_run": "r1",
                                    "last_seen": "2026-01-01"}]
    assert s["new_hosts"] == [] and s["new_vulns"] == []
    assert s["new_services"] == [{"host": "10.77.1.12", "port": "80"}]
    assert compute_changes(now, without)["new_hosts"] == ["10.77.1.12"]    # nothing older is known


def test_older_runs_are_only_read_when_they_are_needed():
    def older(read):
        for n in range(LOOK_BACK * 2):
            read.append(n)
            yield _run(f"o{n}", "2025-12-01", assets=[_host("10.77.1.7", M3)], stats=_recon())
    hosts = [_host("10.77.1.5", M1, [80])]
    prev = _run("r1", "2026-01-01", assets=hosts, stats=_recon())
    read: list = []
    compute_changes(_run("r2", "2026-01-02", assets=hosts, stats=_recon()), prev, older(read))
    assert read == []
    stranger = _run("r2", "2026-01-02", assets=[*hosts, _host("10.77.1.9", M2)], stats=_recon())
    assert compute_changes(stranger, prev, older(read))["new_hosts"] == ["10.77.1.9"]
    assert len(read) == LOOK_BACK


def test_an_absent_device_is_not_mistaken_for_the_one_at_its_address():
    # .5 is away and .6 got its address, with a CVE that only the absent one had before
    web = {"port": 443, "product": "httpd", "version": "2.4.49"}
    stats = {**_recon(), **_steps("blue.vuln_match")}
    prev = _run("r1", "2026-01-01", stats=stats, findings=[_cve("CVE-2020-0001")],
                assets=[_host("10.77.1.5", M1, [web]), _host("10.77.1.6", M2, [web])])
    cur = _run("r2", "2026-01-02", stats=stats, findings=[_cve("CVE-2020-0001")],
               assets=[_host("10.77.1.5", M2, [web])])
    changes = Comparison(cur, prev).finding_changes()
    assert [len(changes[g]) for g in ("new", "resolved", "not_checked")] == [1, 0, 1]


# --- the pass ----------------------------------------------------------------------
def _pass(tmp_path, prior, assets, **ctx_over):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    for run in prior:
        (cfg.results_dir / f"{run['run_id']}.json").write_text(json.dumps(run), encoding="utf-8")
    run = RunResult(run_id="now", workflow="vuln_audit", target="10.77.1.0/24",
                    started_at="2026-02-01T00:00:00Z")
    ctx, store = _ctx(tmp_path, cfg, run, **ctx_over)
    for a in assets:
        store.add_asset(**a)
    return ctx, store


def test_pass_reports_a_missing_host_in_plain_words(tmp_path):
    prior = _run("r1", "2026-01-01T00:00:00Z", assets=[
        _host("10.77.1.5", M1, [80]), _host("10.77.1.9", M2, [22], hostname="nas")])
    ctx, store = _pass(tmp_path, [prior], [
        _host("10.77.1.5", M1, [80]), {"ip": M2, "kind": "wifi_client", "alive": True}])
    run_baseline(ctx)
    (f,) = [f for f in store.findings() if f.type == "change_host_missing"]
    assert f.target == "10.77.1.9" and f.severity == "info"
    assert "did not respond" in f.title and "nas" in f.title
    assert "22" in f.detail and "Wi-Fi radio was heard" in f.detail
    assert "change_service_closed" not in {f.type for f in store.findings()}
    saved = store.annotation("changes")
    assert saved["previous_run_id"] == "r1" and saved["missing_hosts"] == ["10.77.1.9"]
    assert saved["counts"]["missing_hosts"] == 1 and saved["counts"]["new_hosts"] == 0
    json.dumps(saved)


def test_pass_skips_the_aborted_run_and_its_own_notices(tmp_path):
    hosts = [_host("10.77.1.5", M1, [80]), _host("10.77.1.9", M2, [22])]
    good = _run("r1", "2026-01-01T00:00:00Z", assets=hosts, findings=[
        _finding("core.baseline", "change_new_host", "10.77.1.9", severity="info")])
    killed = _run("r2", "2026-01-02T00:00:00Z", finished=False)
    ctx, store = _pass(tmp_path, [good, killed], hosts)
    run_baseline(ctx)
    assert store.findings() == []                        # nothing changed: nothing said
    s = store.get("baseline")
    assert s["previous_run_id"] == "r1" and s["passed_over"][0]["run_id"] == "r2"


def test_pass_writes_one_row_per_host_and_one_for_what_was_not_checked(tmp_path):
    prior = _run("r1", "2026-01-01T00:00:00Z", assets=[_host("10.77.1.5", M1, [80, 23])])
    ctx, store = _pass(tmp_path, [prior], [
        _host("10.77.1.5", M1, [80, 443, 8443]), _host("10.77.1.9", M2, [22, 80])])
    run_baseline(ctx)
    rows = {}
    for f in store.findings():
        rows.setdefault(f.type, []).append(f)
    assert {t: len(v) for t, v in rows.items()} == {
        "change_new_host": 1, "change_new_service": 1, "change_not_checked": 1}
    assert "22, 80" in rows["change_new_host"][0].detail
    assert "443, 8443" in rows["change_new_service"][0].title
    assert {"port:443", "port:8443"} <= set(rows["change_new_service"][0].tags)
    assert "10.77.1.5: 23" in rows["change_not_checked"][0].detail
    from reporting.report_engine import build_context            # the report counts these rows
    assert build_context(store.to_dict())["exec_summary"]["change_text"] == (
        "1 new host, 2 new open ports")


def test_pass_caps_the_rows_and_names_the_rest(tmp_path):
    many = [_host(f"10.77.1.{i}", f"02:00:00:00:01:{i:02x}") for i in range(10, 70)]
    prior = _run("r1", "2026-01-01T00:00:00Z", assets=[_host("10.77.1.5", M1)])
    ctx, store = _pass(tmp_path, [prior], [_host("10.77.1.5", M1), *many])
    run_baseline(ctx)
    rows = [f for f in store.findings() if f.type == "change_new_host"]
    assert len(rows) == MAX_ROWS + 1
    assert rows[-1].title.startswith("20 more") and "10.77.1.69" in rows[-1].detail
    assert len(store.get("baseline")["new_hosts"]) == 60
    from reporting.report_engine import build_context            # the report counts them all
    assert build_context(store.to_dict())["exec_summary"]["change_text"] == "60 new hosts"


def test_pass_and_report_diff_agree(tmp_path):
    from reporting import history
    # (another version: the same one could not have lost CVE-2020-0001)
    before, now = ({"port": 443, "product": "httpd", "version": v} for v in ("2.4", "2.5"))
    prior = _run("r1", "2026-01-01T00:00:00Z", stats={**_recon(), "vuln_data": {"cves": 9}},
                 assets=[_host("10.77.1.5", M1, [before])],
                 findings=[_cve("CVE-2020-0001"), _cve("CVE-2020-0002")])
    ctx, store = _pass(tmp_path, [prior], [_host("10.77.1.5", M1, [now])],
                       scope=["10.77.1.0/24"])
    for name, value in {**_recon(), "vuln_data": {"cves": 9}}.items():
        store.annotate(name, value)
    for cve in ("CVE-2020-0002", "CVE-2021-0003"):
        store.add_finding(**_cve(cve))
    run_baseline(ctx)
    store.run.finished_at = "2026-02-01T00:10:00Z"
    store.run.compute_stats()
    current = store.to_dict()
    prev = history.previous_run(current, ctx.config)
    diff, s = history.diff_runs(current, prev), store.get("baseline")
    assert prev["run_id"] == s["previous_run_id"] == diff["previous_run_id"]
    assert [v["key"] for v in s["new_vulns"]] == diff["new_keys"] != []
    assert [v["key"] for v in s["resolved_vulns"]] == diff["resolved_keys"] != []
    assert diff["not_rechecked"] == diff["first_checked"] == 0
    del current["stats"]["changes"]                      # a run from before the result was saved
    assert history.diff_runs(current, prev) == diff


def _day(tmp_path, day, assets, findings=(), **stats):
    """One scan through the real pass, saved like any other. What it says and alerts on."""
    from core.notify import _alert_items
    ctx, store = _ctx(tmp_path, Config(root=tmp_path), RunResult(
        run_id=f"r{day}", workflow="vuln_audit", target="10.77.1.0/24",
        started_at=f"2026-01-{day:02}T00:00:00Z"))
    for a in assets:
        store.add_asset(**a)
    for f in findings:
        store.add_finding(**f)
    for name, value in {**_recon(), **_steps("blue.vuln_match"), "vuln_data": {"cves": 9},
                        **stats}.items():
        store.annotate(name, value)
    run_baseline(ctx)
    store.run.finished_at = f"2026-01-{day:02}T01:00:00Z"
    path = ctx.config.results_dir / f"r{day}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(store.to_dict()), encoding="utf-8")
    return {f.type for f in store.findings()}, [i["kind"] for i in _alert_items(ctx)]


def test_a_known_exposure_is_announced_once(tmp_path):
    web = _host("10.77.1.5", M1, [{"port": 443, "product": "httpd", "version": "2.4.49"}])
    other, quiet = _host("10.77.1.6", M2, [80]), _host("10.77.1.5", M1)
    found = [_KEV, _CHAIN]
    assert _day(tmp_path, 1, [web, other], found)[1] == ["critical-chain", "kev"]
    assert _day(tmp_path, 2, [quiet, other], **_recon(not_port_scanned=["10.77.1.5"]))[1] == []
    said, alerts = _day(tmp_path, 3, [web, other], found)          # scanned again
    assert alerts == [] and not {"change_new_vuln", "change_new_kev", "change_new_chain"} & said
    said, alerts = _day(tmp_path, 4, [other])                      # asleep
    assert alerts == [] and "change_host_missing" in said and "change_resolved_vuln" not in said
    said, alerts = _day(tmp_path, 5, [web, other], found)          # awake
    assert alerts == [] and "change_host_returned" in said
    assert not {"change_new_host", "change_new_vuln", "change_new_kev"} & said
    said, alerts = _day(tmp_path, 6, [web, other], [*found, _cve("CVE-2021-42013", tags=["kev"])])
    assert alerts == ["new-kev"] and {"change_new_vuln", "change_new_kev"} <= said


@pytest.mark.parametrize("ports, stats", [
    ([{"port": 443, "service": "https"}], _recon(service_detail_failed=["10.77.1.5"])),
    ([80], _recon("ports 80"))], ids=["service-details-not-read", "fewer-ports"])
def test_a_known_chain_that_one_scan_could_not_see_is_not_announced_again(tmp_path, ports, stats):
    def web(version):
        return _host("10.77.1.5", M1, [{"port": 443, "service": "https", "product": "httpd",
                                        "version": version}])
    found = [_KEV, _CHAIN]
    assert _day(tmp_path, 1, [web("2.4.49")], found)[1] == ["critical-chain", "kev"]
    assert _day(tmp_path, 2, [_host("10.77.1.5", M1, ports)], **stats)[1] == []
    said, alerts = _day(tmp_path, 3, [web("2.4.49")], found)
    assert alerts == [] and "change_new_chain" not in said
    # repaired, and then open again: that is news
    assert "change_resolved_vuln" in _day(tmp_path, 4, [web("2.4.51")])[0]
    said, alerts = _day(tmp_path, 5, [web("2.4.49")], found)
    assert "new-critical-chain" in alerts and "change_new_chain" in said


def test_pass_says_when_a_host_is_back_and_what_was_first_looked_at(tmp_path):
    nas = _host("10.77.1.9", M2, [22], hostname="nas")
    prior = [_run("r1", "2026-01-01T09:30:00Z", stats=_recon("top-100 ports"),
                  assets=[_host("10.77.1.5", M1, [80]), nas]),
             _run("r2", "2026-01-02T09:30:00Z", stats=_recon("top-100 ports"),
                  assets=[_host("10.77.1.5", M1, [80])])]
    ctx, store = _pass(tmp_path, prior, [_host("10.77.1.5", M1, [80, 41999]), nas])
    store.annotate("recon", _recon("all 65535 ports")["recon"])
    store.add_finding(**_cve("CVE-2020-0001", port=41999))
    run_baseline(ctx)
    said = {f.type: f for f in store.findings()}
    assert set(said) == {"vuln", "change_host_returned", "change_not_checked"}
    assert "nas" in said["change_host_returned"].title
    assert said["change_host_returned"].detail == (
        "The previous scan of this kind did not see it. The last scan of this kind that did was "
        "on 2026-01-01 09:30 UTC.")
    left = said["change_not_checked"].detail
    assert "10.77.1.5: 41999" in left and "CVE-2020-0001" in left and "not known to be new" in left
    assert store.annotation("changes")["counts"]["returned_hosts"] == 1


def test_pass_over_a_range_counts_its_first_and_last_addresses(tmp_path):
    # ctx.scope holds the range cut into networks: .15, .16 and .31 are edges of those only
    hosts = [_host(f"10.77.1.{n}", f"02:00:00:00:02:{n:02x}", [80]) for n in (1, 15, 16, 31, 50)]
    prior = _run("r1", "2026-01-01T00:00:00Z", target="10.77.1.1-50", assets=hosts[:1],
                 stats=_recon())
    ctx, store = _pass(tmp_path, [prior], hosts, scope=[
        "10.77.1.1/32", "10.77.1.2/31", "10.77.1.4/30", "10.77.1.8/29", "10.77.1.16/28",
        "10.77.1.32/28", "10.77.1.48/31", "10.77.1.50/32"])
    store.run.target = "10.77.1.1-50"
    run_baseline(ctx)
    assert store.get("baseline")["new_hosts"] == ["10.77.1.15", "10.77.1.16", "10.77.1.31", "10.77.1.50"]


def test_garbage_runs_do_not_raise():
    odd = {"run_id": None, "findings": [None, {"tags": None}], "assets": [None, {}, {"ip": 7}],
           "stats": {"recon": "x", "discovery": 3, "steps": [None], "chain": [], "network": 1,
                     "vuln_data": [], "cve_verify": {"results": [None]}, "enrichment": ""}}
    for a, b in ((odd, odd), (odd, _run("r", "1")), (_run("r", "1", assets=[_host("10.77.1.5")]), odd)):
        assert compute_changes(a, b)["has_previous"] is True
    assert select_previous(odd, [None, 3, odd]) == (None, [])


# --- what the radio features know ---------------------------------------------
def _away(tmp_path, *macs, new=(), before=None, **radio):
    """The findings about hosts of a run in which the devices with these MACs are missing."""
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    hosts = [_host("10.77.1.5", M1, [80])]
    (cfg.results_dir / "r1.json").write_text(json.dumps(_run(
        "r1", "2026-01-01T00:00:00Z", stats={**_recon(), **_steps("red.recon_nmap"),
                                             **(before or {})},
        assets=hosts + [_host(f"10.77.1.{20 + i}", mac) for i, mac in enumerate(macs)])))
    cur = _run("r2", "2026-01-02T00:00:00Z", assets=hosts + list(new), stats={
        **_recon(), **_steps("red.recon_nmap"), **({"radio": radio} if radio else {})})
    run = RunResult(run_id="r2", workflow="vuln_audit", target="10.77.1.0/24",
                    started_at=cur["started_at"])
    store = Store(run, cfg.results_dir / "r2.json")
    for a in cur["assets"]:
        store.add_asset(**a)
    run.stats = cur["stats"]
    run_baseline(SimpleNamespace(config=cfg, store=store, log=logging.getLogger("t"),
                                 scope=["10.77.1.0/24"]))
    return {f.target: f for f in store.findings()}, store.get("baseline")


def _hotspot(mac):
    return {"doors": [{"kind": "hotspot", "sure": True, "imitated": False, "where": "away",
                       "device": {"mac": mac.upper()}}]}


ASLEEP = "It may be switched off, asleep or gone."


def test_a_missing_device_gets_the_best_reason_there_is(tmp_path):
    found, told = _away(
        tmp_path, M2, M3, "02:00:00:00:00:44", doors=_hotspot(M2), jam={"disturbed_s": 240},
        rollcall={"missing": [{"mac": M2.upper()}, {"mac": M3.upper()}]})
    lamp, plug, other = (found[f"10.77.1.{n}"] for n in (20, 21, 22))
    assert "It has opened its own hotspot." in lamp.detail and "own-hotspot" in lamp.tags
    assert "it is switched on and in range" in plug.detail and "heard-on-wifi" in plug.tags
    assert "The radio was disturbed for a part of that time." in other.detail
    assert all("host-missing" in f.tags for f in (lamp, plug, other))
    assert not any(ASLEEP in f.detail for f in (lamp, plug, other))
    assert [h["own_hotspot"] for h in told["missing_hosts"]] == [True, False, False]
    assert told["notes"] == [
        "The radio was disturbed for 4 min while this run searched the network, so a missing "
        "device may only have been cut off."]


def test_without_the_radio_the_words_are_the_ones_of_before(tmp_path):
    found, told = _away(tmp_path, M2)
    assert ASLEEP in found["10.77.1.20"].detail and told["notes"] == []
    assert not {"heard-on-wifi", "own-hotspot"} & set(found["10.77.1.20"].tags)


def test_a_disturbance_counts_only_from_a_minute_and_for_a_run_that_searched(tmp_path):
    found, told = _away(tmp_path / "a", M2, jam={"disturbed_s": 59})
    assert ASLEEP in found["10.77.1.20"].detail and told["notes"] == []
    _found, told = _away(tmp_path / "b", M2, before={"radio": {"jam": {"disturbed_s": 90}}})
    assert told["notes"][0].startswith("The radio was disturbed for 2 min while the previous run")
    quiet = {"steps": [{"module": "red.wifi_scan"}], "radio": {"jam": {"disturbed_s": 90}}}
    notes = Comparison(_run("b", "2026-01-02", stats=quiet), _run("a", "2026-01-01")).notes()
    assert not any("disturbed" in n for n in notes)


def test_a_new_host_says_since_when_its_radio_is_known(tmp_path):
    first = 1_768_446_720                                 # 15 January 2026
    found, _ = _away(tmp_path, new=[_host("10.77.1.9", M2)],
                     guard={"new": [{"mac": M2.upper(), "first": first}, {"mac": M3}, 7]})
    assert "Its radio was first heard on 15 January at " in found["10.77.1.9"].detail


def test_the_notes_of_the_sensor_board_are_no_changes():
    def esp(severity, *tags):
        return _finding("blue.esp_sensor", "deauth_flood_src", M1, tags=["asset:10.77.1.5", *tags],
                        severity=severity)
    kept = RunRecord(_run("r", "2026-01-01", findings=[
        esp("info"), esp("high", "deauth:own"), esp("high", "deauth:forged"),
        _finding("blue.kismet_monitor", "wireless_alert", M1, severity="info",
                 tags=["asset:10.77.1.5"])])).diffable
    assert all(f["module"] != "blue.esp_sensor" or "deauth:forged" in f["tags"] for f in kept)
    assert any("deauth:forged" in f["tags"] for f in kept)


def test_an_open_hotspot_ends_when_its_device_is_back():
    """Opened, not heard, heard again, the lamp is back: new, nothing, nothing, resolved."""
    door = _finding("blue.side_doors", "own_device_hotspot", "02:00:00:00:00:99", tags=[
        "radio", "doors", "wireless", "asset:10.77.1.1", f"own_device:{M2}", "door:away"])
    router, lamp = _host("10.77.1.1", M1, [53]), _host("10.77.1.9", M2)
    steps = {**_recon(), **_steps("red.recon_nmap", "red.wifi_scan", "blue.side_doors")}
    spot = {"ip": "02:00:00:00:00:99", "kind": "wifi_ap", "ssid": "lamp"}
    runs = [_run("r0", "2026-01-01", assets=[router, lamp], stats=steps),
            _run("r1", "2026-01-02", assets=[router, spot], findings=[door], stats=steps),
            _run("r2", "2026-01-03", assets=[router], stats=steps),
            _run("r3", "2026-01-04", assets=[router, spot], findings=[door], stats=steps),
            _run("r4", "2026-01-05", assets=[router, lamp], stats=steps)]
    said = []
    for i in range(1, 5):
        changes = compute_changes(runs[i], runs[i - 1], reversed(runs[:i - 1]))["findings"]
        said.append([k for k in ("new", "resolved") if any(
            "own_device_hotspot" in key for key in changes.get(k, ()))])
    assert said == [["new"], [], [], ["resolved"]]


# --- two bands ---------------------------------------------------------------
_WIFI_24 = {"bands": {"2.4": "listened", "5": "none"}, "channels": {"2.4": [1, 6, 11], "5": []}}
_WIFI_BOTH = {"bands": {"2.4": "listened", "5": "searched"},
              "channels": {"2.4": [1, 6, 11], "5": [36, 40, 44, 48, 149]}}
_NEAR = {"ip": "02:00:00:00:00:24", "kind": "wifi_ap", "channel": "6", "encryption": "WPA2"}


def _radio_run(day, *radios, findings=(), wifi=None, others=()):
    stats = _steps("red.recon_nmap", "red.wifi_scan", "blue.side_doors")
    return _run(f"r{day}", f"2026-01-0{day}", findings=list(findings), stats={
        **stats, **({"wifi": wifi} if wifi else {})}, assets=[
            _host("10.77.1.5", M1), _NEAR, *others, *radios])


def _open_on(channel):
    who = "02:00:00:00:00:99"
    return ({"ip": who, "kind": "wifi_ap", "channel": channel, "encryption": "OPEN"},
            _finding("red.wifi_scan", "wifi_open", who, tags=["wireless", "own_network"]))


def _groups(now, before, older=()):
    return [g for g, rows in Comparison(now, before, older).finding_changes().items() if rows]


@pytest.mark.parametrize("channel", ["36", "149", "36HT80"])
@pytest.mark.parametrize("then", [None, _WIFI_24, {"bands": "?"}])
def test_the_first_run_that_hears_5_ghz_finds_nothing_new_there(then, channel):
    """The network was always there. Only nobody could hear it."""
    radio, found = _open_on(channel)
    before = _radio_run(1, wifi=then)
    now = _radio_run(2, radio, findings=[found], wifi=_WIFI_BOTH)
    assert _groups(now, before) == ["first_checked"]
    assert Comparison(now, before).notes() == ["The previous run did not hear 5 GHz, so a "
                                               "network there is not known to be new."]
    # a run before that one had heard the band, and the network was not there
    heard = _radio_run(1, wifi=_WIFI_BOTH)
    assert _groups(_radio_run(3, radio, findings=[found], wifi=_WIFI_BOTH),
                   _radio_run(2, wifi=then), [heard]) == ["new"]


def test_a_band_that_nobody_heard_does_not_make_a_network_go_away():
    radio, found = _open_on("36")
    before, now = _radio_run(1, radio, findings=[found], wifi=_WIFI_BOTH), _radio_run(2)
    assert _groups(now, before) == ["not_checked"]
    assert RunRecord(now).settles(found, "", RunRecord(before)) is False
    assert Comparison(now, before).notes() == [
        "This run did not hear 5 GHz, so a network that is missing there may still be there."]


def test_a_channel_of_5_ghz_that_was_not_visited_is_as_good_as_not_heard():
    radio, found = _open_on("60")
    now = _radio_run(2, radio, findings=[found], wifi={
        **_WIFI_BOTH, "channels": {"5": [36, 60]}})
    assert _groups(now, _radio_run(1, wifi=_WIFI_BOTH)) == ["first_checked"]
    everywhere = {"bands": _WIFI_BOTH["bands"]}              # it does not say on which channels
    assert _groups(now, _radio_run(1, wifi=everywhere)) == ["new"]


@pytest.mark.parametrize("then", [None, _WIFI_24, _WIFI_BOTH])
def test_on_2_4_ghz_all_is_as_it_was(then):
    # Channel 3 is heard on 1 and on 6 as well, so there the visits prove nothing.
    for channel in ("3", "11", "", "7"):
        radio, found = _open_on(channel)
        now = _radio_run(2, radio, findings=[found], wifi=_WIFI_24)
        assert _groups(now, _radio_run(1, wifi=then)) == ["new"]
        safe = {**radio, "encryption": "WPA2"}
        assert _groups(_radio_run(3, safe, wifi=then), now) == ["resolved"]
        assert Comparison(now, _radio_run(1, wifi=then)).notes() == []


def test_a_network_that_changed_the_band_was_heard():
    radio, found = _open_on("36")
    before = _radio_run(1, radio, findings=[found], wifi=_WIFI_BOTH)
    now = _radio_run(2, {**radio, "channel": "6", "encryption": "WPA2"}, wifi=_WIFI_24)
    assert _groups(now, before) == ["resolved"]


def test_a_side_door_on_5_ghz_is_not_closed_by_a_run_that_could_not_hear_it():
    """A printer in the network can have its own hotspot at the same time."""
    door = _finding("blue.side_doors", "own_device_hotspot", "02:00:00:00:00:99", tags=[
        "radio", "doors", "wireless", "asset:10.77.1.5", f"own_device:{M2}"])
    spot = {"ip": "02:00:00:00:00:99", "kind": "wifi_ap", "ssid": "printer", "channel": "44"}
    printer = [_host("10.77.1.9", M2)]
    open_ = _radio_run(2, spot, findings=[door], wifi=_WIFI_BOTH, others=printer)
    for wifi, new, gone in ((None, "first_checked", "not_checked"),
                            (_WIFI_BOTH, "new", "resolved")):
        assert _groups(open_, _radio_run(1, wifi=wifi, others=printer)) == [new]
        assert _groups(_radio_run(3, wifi=wifi, others=printer), open_) == [gone]
