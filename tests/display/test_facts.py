# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the panel's data comes from, on made-up files and with made-up answers."""
from __future__ import annotations

import json
import os
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core import (cli, device_names, mgmt_ap, provisioning, provisioning_iface,
                  provisioning_state, readiness)
from dashboard import provisioning_discovery as discovery
from dashboard import topology_data
from display import facts as F
from display.actions import question
from display.facts import Facts, Source
from display.model import UP, Model
from reporting import risk

MAC = "02:00:00:00:00:0a"


@pytest.fixture
def asked(monkeypatch):
    """What commands would have been run, and what they answer: ``{first words: text}``."""
    answers = {}
    asked = []

    def ask(argv, timeout=4.0):
        asked.append(argv)
        line = " ".join(str(a) for a in argv)
        return next((text for words, text in answers.items() if words in line), "")
    monkeypatch.setattr(F, "_ask", ask)
    asked_answers = type("Asked", (), {"argv": asked, "answers": answers})
    return asked_answers


@pytest.fixture
def sysfs(tmp_path, monkeypatch):
    """/sys/class/net with adapters of our own: ``sysfs(wlan0=(mac, type))``."""
    root = tmp_path / "sys"
    root.mkdir()

    def fill(**adapters):
        for name, (mac, kind) in adapters.items():
            (root / name / "phy80211").mkdir(parents=True)
            (root / name / "phy80211" / "macaddress").write_text(mac)
            (root / name / "type").write_text(kind)
    monkeypatch.setattr(provisioning_iface, "SYS_NET", root)
    return fill


# --------------------------------------------------------------------------- #
# network, the switches
# --------------------------------------------------------------------------- #
ROUTES = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
usb0\t00000000\t010200C0\t0002\t0\t0\t10\t00000000\t0\t0\t0
eth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
"""


def test_the_address_is_that_of_the_uplink(config, tmp_path, monkeypatch):
    (tmp_path / "route").write_text(ROUTES)
    monkeypatch.setattr(F, "PROC_NET", tmp_path)
    monkeypatch.setattr(F.socket, "if_nameindex", lambda: list(enumerate(
        ("lo", "docker0", "vethabc", "wlan0", "wlan1", "eth0", "usb0"))))
    addresses = {"wlan0": "192.0.2.17", "eth0": "192.0.2.9", "docker0": "172.17.0.1",
                 "lo": "127.0.0.1"}
    monkeypatch.setattr(F, "_address", lambda name: addresses.get(name, ""))
    got = F.read_network(Facts(config))
    assert got == {"addresses": (("eth0", "192.0.2.9"), ("wlan0", "192.0.2.17")),
                   "interface": "eth0", "address": "192.0.2.9", "online": True}
    unreachable = "*\t00000000\t00000000\t0201\t0\t0\t50\t00000000\t0\t0\t0"
    (tmp_path / "route").write_text(ROUTES.splitlines()[0] + "\n" + unreachable)
    got = F.read_network(Facts(config))
    assert not got["online"] and got["address"] == "192.0.2.9"     # a hotspot has one too


@pytest.mark.parametrize("adapters, name, note", [
    ({"wlan0": (MAC, "1")}, "wlan0", ""),
    ({"wlan3": (MAC, "1"), "wlan0": ("02:00:00:00:00:99", "1")}, "wlan3", ""),
    ({"wlan0": (MAC, "803")}, "wlan0", "in use"),                       # monitor mode
    ({"wlan0": ("02:00:00:00:00:99", "803")}, "wlan0", "absent"),
    ({}, "wlan0", "absent")])
def test_the_adapter_is_followed_by_its_mac(config, sysfs, adapters, name, note):
    provisioning.save_provisioning(config, {"ap_ifname": "wlan0", "ap_ssid": "Lab",
                                            "ap_password": "long-enough-12"},
                                   iface_info={"wlan0": {"exists": True, "ap_capable": True,
                                                         "mac": MAC}})
    sysfs(**adapters)
    h = F.read_switches(Facts(config))["provisioning"]
    assert (h.adapter, h.adapter_note) == (name, note)


def test_the_settings_and_the_last_join(config, sysfs):
    provisioning.save_provisioning(config, {"ap_ssid": "Lab-Setup", "grace_seconds": 75,
                                            "ap_password": "long-enough-12"})
    provisioning_state.set_last_result(config, "wrong_credentials", "Cafe", "no")
    got = F.read_switches(Facts(config))
    h = got["provisioning"]
    assert (h.on, h.ssid, h.grace, h.password_set) == (False, "Lab-Setup", 75, True)
    assert (h.join.kind, h.join.ssid) == ("wrong_credentials", "Cafe") and h.join.at.tzinfo
    assert got["mgmt"].on is False and got["mgmt"].adapter == ""
    assert "long-enough-12" not in repr(got)


def test_a_setting_that_is_not_there_costs_only_its_own_line(config, sysfs, monkeypatch):
    """The settings files change with the hotspots' code. An unknown switch is not "off"."""
    monkeypatch.setattr(provisioning, "load_provisioning", lambda config: {
        "ap_ssid": "Lab-Setup", "provisioning_enabled": True})
    monkeypatch.setattr(mgmt_ap, "load_mgmt_ap", lambda config: {})
    facts = Facts(config)
    facts.refresh("switches")
    m = facts.model()
    assert (m.failed, m.provisioning.on, m.provisioning.ssid) == ((), True, "Lab-Setup")
    assert (m.provisioning.address, m.provisioning.grace, m.provisioning.adapter) == ("", 0, "")
    assert m.mgmt.on is None and not m.mgmt.password_set


def switched(config, **on):
    if "provisioning" in on:
        assert provisioning.save_provisioning(config, {
            "ap_ssid": "Lab", "ap_password": "long-enough-12",
            "provisioning_enabled": on["provisioning"]})[0]
    if "mgmt" in on:
        assert mgmt_ap.save_mgmt_ap(config, {
            "mgmt_ap_ssid": "Lab2", "mgmt_ap_password": "long-enough-12",
            "mgmt_ap_ifname": "wlan1", "mgmt_ap_enabled": on["mgmt"]})[0]


def test_the_services_words_are_those_of_the_dashboard(config, monkeypatch):
    switched(config, mgmt=True)
    monkeypatch.setattr(discovery, "unit_states", lambda: {
        discovery.MGMT_UNIT: {"installed": True, "active": True, "at_boot": True, "listen": ""},
        discovery.MGMT_PROXY_UNIT: {"installed": True, "active": True, "at_boot": True,
                                    "listen": "10.42.1.1:80"}})
    monkeypatch.setattr(mgmt_ap, "get_status", lambda config=None: {"state": "up"})
    facts = Facts(config)
    facts.refresh("switches", "status")
    m = facts.model()
    shown = discovery.service_status(config)
    assert m.mgmt.label == shown["mgmt"]["label"] == UP and m.mgmt.level == "ok"
    assert m.provisioning.label == "OFF" and m.units[discovery.MGMT_UNIT]["active"]


def test_a_hotspot_that_does_not_go_down_is_shown_and_not_asked_about_forever(config,
                                                                              monkeypatch):
    """The words begin with OFF, so they do fit the switch."""
    switched(config, mgmt=False)
    monkeypatch.setattr(discovery, "unit_states", lambda: {
        discovery.MGMT_UNIT: {"installed": True, "active": True, "at_boot": True, "listen": ""}})
    mgmt_ap.set_status(config, "teardown_failed", "", iface="wlan2")
    facts = Facts(config)
    facts.refresh("switches", "status")
    h = facts.model().mgmt
    assert (h.on, h.label, h.level, h.iface) == (False, "OFF, BUT STILL ON THE AIR", "warn",
                                                 "wlan2")
    assert h.lingers and h.notes and not facts._hurry
    assert facts.model().units                                  # the question still needs them
    mgmt_ap.set_status(config, "off", "switched off")
    facts.refresh("status")
    h = facts.model().mgmt
    assert (h.label, h.level, h.iface, h.lingers, h.notes) == ("OFF", "off", "", False, ())


@pytest.mark.parametrize("which, unit, says, words", [
    ("provisioning", {}, {"phase": "ap_up"}, "Stops the hotspot. "),
    ("provisioning", {}, {"phase": "retrying"}, "The hotspot is paused for a moment. "),
    ("provisioning", {}, {"phase": "no_hotspot"}, "The Pi will no longer open a hotspot "),
    ("provisioning", {}, {"phase": "online"}, "The Pi will no longer open a hotspot "),
    ("provisioning", {"installed": False}, {}, "The Pi will no longer open a hotspot "),
    ("provisioning", {"active": False}, {}, "It is not known whether the hotspot is up. "),
    ("mgmt", {}, {"state": "up"}, "Stops the hotspot. "),
    ("mgmt", {}, {"state": "down", "detail": "x"}, "The hotspot is not on the air now, "),
    ("mgmt", {}, {}, "It is not known whether the hotspot is up. "),
    ("mgmt", {"installed": False}, {}, "The hotspot is not on the air now, "),
    ("mgmt", {"active": False}, {}, "It is not known whether the hotspot is up. ")])
def test_the_question_understands_what_the_services_say(config, monkeypatch, which, unit, says,
                                                        words):
    """From the services' own answers to the sentence on the screen. The panel goes by the
    words of service_status: when one of them changes, this must fail, not the question."""
    switched(config, **{which: True})
    running = {"installed": True, "active": True, "at_boot": True, "listen": ""}
    monkeypatch.setattr(discovery, "unit_states", lambda: {
        u: {**running, **unit} for u in (discovery.PROV_UNIT, discovery.PORTAL_UNIT,
                                         discovery.MGMT_UNIT, discovery.MGMT_PROXY_UNIT)})
    monkeypatch.setattr(discovery.ipc, "send_request",
                        lambda *a, **k: {"ok": True, "phase": says})
    monkeypatch.setattr(mgmt_ap, "get_status", lambda config=None: says)
    facts = Facts(config)
    facts.refresh("switches", "status")
    assert facts.model().failed == ()
    asked_now = question(which, replace(facts.model(), online=True))
    assert not asked_now.turn_on and asked_now.text[0].startswith(words)


@pytest.mark.parametrize("answer", [{}, {"mgmt": {}}, {"mgmt": None, "provisioning": None}])
def test_when_nothing_can_be_asked_the_state_is_unknown_and_not_fine(config, monkeypatch, answer):
    switched(config, mgmt=True)
    monkeypatch.setattr(discovery, "service_status", lambda config: answer)
    monkeypatch.setattr(discovery, "unit_states", lambda: {})
    facts = Facts(config)
    facts.refresh("switches", "status", "clients")
    assert facts.model().failed == ()
    assert facts.model().mgmt.label == "ON, STATE UNKNOWN" and facts.model().mgmt.level == "warn"


@pytest.mark.parametrize("label, station, info, count", [
    (UP, "Station 02:00:00:00:00:01 (on wlan1)\n\trx: 5\nStation 02:00:00:00:00:02 (on wlan1)\n",
     "", 2),
    (UP, "", "Interface wlan1", 0), (UP, "", "", None),
    ("NO HOTSPOT", "Station 02:00:00:00:00:01", "", None)])
def test_connected_devices_are_counted_only_when_that_is_known(config, asked, label, station,
                                                               info, count):
    switched(config, mgmt=True)
    asked.answers.update({"station dump": station, "wlan1 info": info})
    facts = Facts(config, sources=[
        F.Source("switches", F.read_switches, 3, 3),
        F.Source("status", lambda f: {"status": {"mgmt": {"label": label}}}, 3, 3),
        F.Source("clients", F.read_clients, 3, 3)])
    facts.refresh("switches", "status", "clients")
    assert facts.model().mgmt.clients == count


def test_devices_are_counted_on_the_adapter_the_hotspot_is_on(config, asked):
    """Another one was chosen, and the hotspot has not left the old one yet."""
    switched(config, mgmt=True)                                 # chosen: wlan1
    asked.answers.update({"dev wlan2 station dump": "Station 02:00:00:00:00:01 (on wlan2)",
                          "wlan1 info": "Interface wlan1"})
    facts = Facts(config, sources=[
        F.Source("switches", F.read_switches, 3, 3),
        F.Source("status", lambda f: {"status": {"mgmt": {"label": UP, "iface": "wlan2"}}}, 3, 3),
        F.Source("clients", F.read_clients, 3, 3)])
    facts.refresh("switches", "status", "clients")
    assert facts.model().mgmt.clients == 1 and facts.model().mgmt.iface == "wlan2"


# --------------------------------------------------------------------------- #
# scans
# --------------------------------------------------------------------------- #
def a_run(name="quick_recon", finished="2026-03-14T10:05:00+00:00", **more):
    return {"schema_version": 1, "run_id": "x", "workflow": name, "target": "192.0.2.0/24",
            "started_at": "2026-03-14T10:00:00+00:00", "finished_at": finished,
            "findings": [{"finding_id": "f-1", "module": "red.recon_nmap", "severity": "high",
                          "type": "open_service", "target": "192.0.2.8", "tags": [],
                          "title": "Telnet open", "detail": "", "evidence": "",
                          "timestamp": ""}],
            "assets": [{"ip": "192.0.2.8", "open_ports": [23], "alive": True},
                       {"ip": "192.0.2.9", "open_ports": [80], "alive": True},
                       {"ip": "192.0.2.10", "open_ports": [], "alive": False}],
            "stats": {"findings_by_severity": {"high": 1, "info": 2}, "status": "complete"},
            **more}


def test_a_device_at_two_addresses_is_one_device_on_the_screen():
    run = a_run()
    for a in run["assets"][:2]:
        a.update(mac="02:00:00:00:00:01", open_ports=[])
    run["findings"].append({**run["findings"][0], "finding_id": "f-2", "target": "192.0.2.9"})
    s = F.summary(run)
    assert s.devices == 1 and s.attention == 1


def put(config, name, run, mtime=None):
    """As core.store writes a result: complete, then into its place."""
    path, new = config.results_dir / f"{name}.json", config.results_dir / ".new"
    new.write_text(run if isinstance(run, str) else json.dumps(run))
    if mtime:
        os.utime(new, (mtime, mtime))
    os.replace(new, path)
    return path


def test_the_last_scan_is_graded_and_counted_as_everywhere_else(config):
    note = {"module": "red.recon_nmap", "type": "module_status", "severity": "info",
            "target": "192.0.2.0/24", "title": "Host discovery: 2 live host(s) found"}
    run = a_run()
    run["findings"] += [note, note]                         # about the scan, not the network
    put(config, "2026-03-14_10-00_quick-recon_192.0.2.0-24_aaaaaa", run)
    s = F.read_scan(Facts(config))["scan"]
    graded = risk.grade_run(run)
    assert s.grade == graded["grade"]
    assert s.attention == 1
    assert s.devices == 2 and s.severities == risk.severity_counts(run["findings"])
    assert s.severities["high"] == 1 and s.severities["info"] == 0
    assert s.title == "Quick scan" and s.status == "complete"
    assert s.target == "192.0.2.0/24"
    assert s.at == datetime(2026, 3, 14, 10, 5, tzinfo=timezone.utc)


def test_a_device_needs_attention_for_the_reason_it_does_on_the_dashboard(config):
    """A finding of medium severity or worse. The panel went by the grade instead, and a device
    whose ports nobody could check has none, whatever else was found about it."""
    radio = "02:00:00:00:77:01"
    run = a_run()
    run["assets"][2].update(alive=True, mac="02:00:00:00:00:0a")
    run["stats"].update(recon={"hosts_port_scanned": 2, "not_port_scanned": ["192.0.2.10"]},
                        network={"gateway": "192.0.2.9"})
    alert = {**run["findings"][0], "module": "blue.ids_monitor", "type": "ids_alert",
             "severity": "medium", "target": "192.0.2.10", "title": "A password in the clear"}
    # the router's own Wi-Fi; its radio has another address than the router
    wifi = {**alert, "module": "red.wifi_scan", "type": "wifi_open", "target": radio,
            "title": "Open Wi-Fi network: home", "tags": ["wireless", "own_network"]}
    minor = {**alert, "severity": "low", "target": "192.0.2.9", "title": "An old certificate"}

    def attention(*findings):
        run["findings"] = list(findings)
        path = put(config, "2026-03-14_10-00_quick-recon_192.0.2.0-24_aaaaaa", run)
        rows = topology_data.payload(config, path.stem)["hosts"]
        assert sum(h["worst"] in topology_data.ATTENTION for h in rows) == F.summary(run).attention
        return F.summary(run).attention
    telnet = a_run()["findings"][0]
    assert attention(telnet) == attention(telnet, minor) == 1
    assert risk.grade_run(run)["hosts"]["192.0.2.10"]["grade"] == risk.NOT_GRADED
    assert attention(telnet, alert) == 2 and attention(telnet, alert, wifi, minor) == 3


def test_newest_means_started_last_not_written_last(config):
    """Old results are written again now and then (a mark, a clean-up). Both name formats."""
    put(config, "20260312T101500_full_audit_a1b2c3", a_run("full_audit"), 3000)
    put(config, "2026-03-14_10-00_wifi-scan_cccccc", a_run("wifi_scan"), 1000)
    put(config, "2026-03-13_10-00_quick-recon_bbbbbb", a_run(), 2000)
    put(config, "sample", a_run("sample"), 9000)
    assert F.read_scan(Facts(config))["scan"].title == "Wi-Fi scan"


def test_an_unfinished_or_broken_file_is_passed_over(config, caplog):
    put(config, "2026-03-14_12-00_x_aaaaaa", a_run(finished=""))
    put(config, "2026-03-14_11-59_x_aaaaaa", "{ half a fi")
    put(config, "2026-03-14_11-58_x_aaaaaa", "[1, 2]")
    put(config, "2026-03-14_11-57_x_aaaaaa", {"finished_at": "yes", "stats": 5, "assets": "?"})
    put(config, "2026-03-14_11-00_good_aaaaaa", a_run("good"))
    facts = Facts(config)
    for _ in range(5):
        found = F.read_scan(facts)["scan"]
    assert found.title in ("Good", "Scan")
    assert len([r for r in caplog.records if "cannot be read" in r.message]) == 1


def test_a_result_is_read_once_until_it_changes(config, monkeypatch):
    name = "2026-03-14_10-00_quick-recon_aaaaaa"
    put(config, name, a_run(), 1000)
    reads, real = [], F.json.loads
    monkeypatch.setattr(F.json, "loads", lambda raw: reads.append(1) or real(raw))
    facts = Facts(config)
    for _ in range(4):
        F.read_scan(facts)
    assert len(reads) == 1
    put(config, name, a_run("full_audit"))
    assert F.read_scan(facts)["scan"].title == "Full audit" and len(reads) == 2


def test_a_folder_of_many_results_is_gone_through_only_when_it_changed(config, monkeypatch):
    """Else an idle panel would spend its time asking about a thousand old files."""
    for i in range(30):
        put(config, f"2026-03-13_10-{i:02d}_quick-recon_aaaaaa", a_run())
    asked, real, t = [], F._stamp, [5.0]
    monkeypatch.setattr(F, "_stamp", lambda name: asked.append(name) or real(name))
    facts = Facts(config, clock=lambda: t[0])
    for _ in range(19):                                     # a minute, less three seconds
        F.read_scan(facts)
        t[0] += 3
    assert len(asked) == 30
    path = put(config, "2026-03-14_10-00_full-audit_bbbbbb", a_run("full_audit"))
    assert F.read_scan(facts)["scan"].title == "Full audit" and len(asked) == 61
    path.unlink()
    assert F.read_scan(facts)["scan"].title == "Quick scan" and len(asked) == 91
    t[0] += F.RELIST_S                                      # just in case, but not more often
    F.read_scan(facts)
    F.read_scan(facts)
    assert len(asked) == 121


# --- scans that did not do all they were asked to ----------------------------------
@pytest.mark.parametrize("stats, trouble, words", [
    ({}, "", ""), ({"status": "complete"}, "", ""), ({"status": 5, "steps": 5}, "", ""),
    ({"status": "complete", "status_reason": "stopped by the operator"}, "", ""),
    ({"status": "stopped"}, "cut short", "Stopped before it was done."),
    ({"status": "stopped", "status_reason": None}, "cut short", "Stopped before it was done."),
    ({"status": "stopped", "status_reason": "stopped by the operator before red.x; 2 step(s) "
      "not run"}, "cut short", "Stopped by hand before it was done."),
    ({"status": "error", "status_reason": "KeyError: 'hosts'"}, "failed",
     "Ended by an error. The dashboard has the details."),
    ({"status": "complete", "steps": [
        {"module": "red.x", "status": "skipped", "reason": ""}, None,
        {"module": "red.y", "status": "error", "reason": "nmap: no such option --foo"},
        {"module": "red.z", "status": "refused", "reason": "lab authorization is off; use -i"}]},
     "failed", "Nothing was scanned: lab authorization is off."),
    ({"status": "complete", "steps": [{"status": "skipped"}]}, "failed", "Nothing was scanned."),
    ({"status": "complete", "steps": [{"status": "error", "assets": 3, "reason": "'NoneType'"}]},
     "failed", F.BROKEN),
    ({"status": "complete", "steps": [{"status": "skipped", "reason": "no radio"},
                                      {"status": "ran"}]}, "", "")])
def test_why_a_scan_is_not_all_that_was_asked_for(stats, trouble, words):
    s = F.summary(a_run(stats=stats))
    assert (s.trouble, s.reason) == (trouble, words)


def test_a_scan_that_lost_the_power_is_shown_once_the_dashboard_has_noticed(config):
    """Its file never got an end. The dashboard marks it when it starts again."""
    from dashboard.app import _mark_cut_off_runs
    put(config, "2026-03-14_09-00_quick-recon_aaaaaa", a_run())
    put(config, "2026-03-14_10-00_full-audit_bbbbbb", a_run("full_audit", finished="", stats={}))
    facts = Facts(config)
    assert F.read_scan(facts)["scan"].title == "Quick scan"
    assert _mark_cut_off_runs(config) == 1
    s = F.read_scan(facts)["scan"]
    assert (s.title, s.trouble, s.severities["high"]) == ("Full audit", "failed", 1)
    assert s.reason == "Cut off before it was done, maybe by a loss of power."
    assert s.at == datetime(2026, 3, 14, 10, 0, tzinfo=timezone.utc)        # when it began


def test_the_file_of_the_running_scan_is_left_alone(config, monkeypatch):
    """It can be megabytes, and it is written again after every step."""
    put(config, "2026-03-14_10-00_quick-recon_aaaaaa", a_run())
    put(config, "2026-03-14_12-30_full-audit_bbbbbb", a_run("full_audit", finished=""))
    monkeypatch.setattr(F, "active_run", lambda config: {
        "pid": 1, "workflow": "full_audit", "target": "192.0.2.0/24",
        "started_at": "2026-03-14T12:30:05+00:00"})
    opened, real = [], F.json.loads
    monkeypatch.setattr(F.json, "loads", lambda raw: opened.append(1) or real(raw))
    got = F.read_scan(Facts(config))
    assert got["running"].title == "Full audit" and got["scan"].title == "Quick scan"
    assert len(opened) == 1


def test_a_scan_that_really_holds_the_run_slot_is_seen(config):
    with readiness.run_lock(config, "quick_recon", "192.0.2.0/24"):
        now = F.read_scan(Facts(config))["running"]
        assert now.title == "Quick scan" and now.since.tzinfo and now.target == "192.0.2.0/24"
        # the dashboard's button does this; the engine stops after the tool that is running
        assert not now.stopping
        readiness.ask_to_stop(config)
        assert F.read_scan(Facts(config))["running"].stopping
    assert F.read_scan(Facts(config))["running"] is None


def test_the_same_scan_has_the_same_name_on_its_button_and_in_its_record(config):
    from display.preview_scan import PRESETS
    from tests.display.test_pages import SCAN_PAGE, everything_written
    put(config, "2026-03-14_10-00_quick-recon_aaaaaa", a_run("quick_recon"))
    scan = F.read_scan(Facts(config))["scan"]
    text = everything_written(SCAN_PAGE, Model(ready=True, scan=scan, presets=PRESETS))
    assert scan.title == next(p.title for p in PRESETS if p.workflow == "quick_recon")
    assert "Quick scan" in text and "recon" not in text


@pytest.mark.parametrize("odd", ["Infinity", "-Infinity", "NaN", "1e999", '"many"', "null", "[]",
                                 "-5"])
def test_a_count_that_is_no_number_is_a_zero(config, odd):
    """json accepts these, and int() has a different error for each."""
    run = json.dumps(a_run(stats={"status": "complete", "steps": [
        {"status": "error", "assets": 7, "reason": "no radio"}]})).replace("7,", f"{odd},")
    put(config, "2026-03-14_10-00_quick-recon_aaaaaa", run)
    assert F.read_scan(Facts(config))["scan"].reason == "Nothing was scanned: no radio."


@pytest.mark.parametrize("year", ["0001-01-01T00:00:00+00:00", "0001-01-01T00:00:00+14:00",
                                  "9999-12-31T23:59:59+00:00", "9999-12-31T23:59:59-12:00"])
def test_the_first_and_the_last_day_there_is(config, year):
    """Local time would lie outside of what a date can be. The page is shown all the same."""
    from tests.display.test_pages import written
    put(config, "2026-03-14_10-00_quick-recon_aaaaaa", a_run(finished=year))
    m = Model(ready=True, scan=F.read_scan(Facts(config))["scan"])
    for zone in (-11, 0, 13):
        for page in ("overview", "scan"):
            text = written(page, m, now=datetime(2026, 3, 14, 14, 7,
                                                 tzinfo=timezone(timedelta(hours=zone))))
            assert "attention" in text and "2" in text


# --------------------------------------------------------------------------- #
# what a quick scan would look at
# --------------------------------------------------------------------------- #
def test_the_network_of_the_next_scan_is_asked_for_again_when_the_pi_is_moved(config, monkeypatch):
    """That can mean looking up a name, so an idle panel must not do it every few seconds."""
    asked, w = [], Wired(config)
    found = {"target": "192.0.2.0/24"}

    def default_target(config):
        asked.append(1)
        if not found["target"]:
            raise ValueError("the appliance is on several networks (...); name one with --target")
        return found["target"]
    monkeypatch.setattr(cli, "_default_target", default_target)
    w.facts._sources = tuple(s if s.name != "target" else next(
        real for real in F.SOURCES if real.name == "target") for s in w.facts._sources)
    w.values["network"] = {"address": "192.0.2.17", "addresses": (("eth0", "192.0.2.17"),)}
    w.run(F.AIM_S / 2)
    assert w.facts.model().target == "192.0.2.0/24" and len(asked) <= 2
    found["target"] = "198.51.100.0/24"
    before = len(asked)
    w.values["network"] = {"address": "198.51.100.17", "addresses": (("eth0", "198.51.100.17"),)}
    w.run(12)
    assert w.facts.model().target == "198.51.100.0/24" and len(asked) == before + 1
    found["target"] = ""                                # and in time also without such a sign
    w.run(F.AIM_S + 10)
    assert w.facts.model().target == "" and w.facts.model().failed == ()


# --------------------------------------------------------------------------- #
# the Pi
# --------------------------------------------------------------------------- #
def test_the_owners_name_for_the_pi(config):
    facts = Facts(config)
    facts.refresh("name")
    assert facts.model().name == ""
    device_names.save(config, "self", "Lab box")
    device_names.save(config, "02:00:00:00:00:01", "Somebody's phone")
    facts.refresh("name")
    assert facts.model().name == "Lab box"


def test_health_is_rounded_to_what_can_be_seen(config, monkeypatch):
    from types import SimpleNamespace
    real = F.read_resources(root=str(config.root), cpu_interval=0)
    monkeypatch.setattr(F, "read_resources", lambda **k: {
        **real, "temp_c": 51.62, "load1": .4349, "cpu_count": 4, "mem_percent": 37.6,
        "disk_percent": 33.3})
    monkeypatch.setattr(F.shutil, "disk_usage",
                        lambda path: SimpleNamespace(free=61_234_567_890))
    got = F.read_health(Facts(config))
    up = got.pop("uptime")
    assert up is None or up % 60 == 0
    assert got == {"temperature": 52.0, "load": .4, "cpus": 4, "memory": .38, "disk": .33,
                   "disk_free": 61_200_000_000}
    monkeypatch.setattr(F, "read_resources", lambda **k: dict.fromkeys(real))
    got = F.read_health(Facts(config))
    assert got["memory"] is got["disk"] is got["temperature"] is got["load"] is None


def test_the_real_reading_works_here_and_starts_nothing(config):
    """/proc and the free space of a folder: no command (the guard would stop it)."""
    got = F.read_health(Facts(config))
    assert 0 <= got["disk"] <= 1 and 0 < got["memory"] < 1 and got["cpus"] >= 1
    assert got["disk_free"] is not None
    F.read_network(Facts(config))


@pytest.mark.parametrize("said, bits, words", [
    ("throttled=0x0\n", 0, {}),
    ("throttled=0x50005\n", 0x50005, {"voltage": "now", "throttled": "now"}),
    ("throttled=0x50000", 0x50000, {"voltage": "earlier", "throttled": "earlier"}),
    ("throttled=0xA0002", 0xA0002, {"capped": "now", "heat": "earlier"}),
    ("error", None, {}), ("", None, {})])
def test_what_the_firmware_says_about_the_supply(config, asked, monkeypatch, said, bits, words):
    from display.model import System
    monkeypatch.setattr(F.shutil, "which", lambda name: f"/usr/bin/{name}")
    asked.answers.update({"get_throttled": said, "is-active": "active\n"})
    got = F.read_power(Facts(config))
    assert got == {"throttled": bits, "dashboard": "active"}
    assert System(throttled=bits).signs == words


# --------------------------------------------------------------------------- #
# how often, and what happens when something fails
# --------------------------------------------------------------------------- #
class Wired:
    """Facts with counters in place of the real sources, and a clock."""

    def __init__(self, config, **sources):
        self.t, self.reads, self.told = 0.0, [], 0
        self.values = {}

        def reader(name):
            def read(facts):
                self.reads.append(name)
                value = self.values.get(name, {})
                if isinstance(value, Exception):
                    raise value
                return dict(value)
            return read
        real = {s.name: s for s in F.SOURCES}
        self.facts = Facts(config, clock=lambda: self.t, notify=self._tell, sources=[
            Source(n, reader(n), s.every, s.asleep, s.pages, s.open) for n, s in real.items()])

    def _tell(self):
        self.told += 1

    def run(self, seconds):
        end, self.reads[:] = self.t + seconds, []
        while self.t < end:
            self.facts.read_due()
            self.t += self.facts.idle_time()
        return {name: self.reads.count(name) for name in set(self.reads)}


def test_what_a_page_shows_is_read_more_often_while_it_is_open(config):
    w = Wired(config)
    w.run(1)
    w.facts.look_at("overview")
    n = w.run(60)
    assert n["status"] == 2 and n["power"] == 2 and n["switches"] >= 20 and n["scan"] >= 19
    w.facts.look_at("hotspot")
    n = w.run(60)
    assert 11 <= n["status"] <= 13 and n["power"] <= 3
    w.facts.look_at("", asleep=True)
    n = w.run(60)
    assert n["status"] <= 3 and n["switches"] <= 7 and n["scan"] <= 7 and n["network"] <= 3


def test_a_source_that_fails_is_logged_once_and_keeps_nothing_old(config, caplog):
    w = Wired(config)
    w.values["network"] = {"address": "192.0.2.17", "online": True}
    w.run(6)
    assert w.facts.model().address == "192.0.2.17" and w.facts.model().ready
    w.values["network"] = PermissionError("no")
    w.values["scan"] = {"scan": None}
    w.run(60)
    m = w.facts.model()
    assert m.failed == ("network",) and m.address == "" and not m.online
    assert len([r for r in caplog.records if "network" in r.message]) == 1
    w.values["network"] = {"address": "192.0.2.18", "online": True}
    w.run(10)
    assert w.facts.model().address == "192.0.2.18" and w.facts.model().failed == ()


def test_the_panel_is_told_only_when_something_changed(config):
    w = Wired(config)
    w.run(1)
    first = w.told
    w.run(120)
    assert first == w.told == 1
    w.values["network"] = {"address": "192.0.2.17"}
    w.run(10)
    assert w.told == 2


def test_a_switch_that_somebody_else_moved_is_asked_about_soon_but_not_all_the_time(config):
    from display.model import Hotspot
    w = Wired(config)
    w.values["switches"] = {"mgmt": Hotspot(on=False)}
    w.values["status"] = {"status": {"mgmt": {"label": "OFF", "level": "off"}}}
    w.facts.look_at("overview")
    w.run(4)
    w.values["switches"] = {"mgmt": Hotspot(on=True)}
    n = w.run(10)                                       # the service still says OFF
    assert 5 <= n["status"] <= 11
    assert w.facts.model().mgmt.on is True and w.facts.model().mgmt.label == ""
    w.values["status"] = {"status": {"mgmt": {"label": UP, "level": "ok"}}}
    w.run(2)
    assert w.facts.model().mgmt.up
    assert w.run(60)["status"] <= 3


def test_nothing_is_ready_before_everything_was_read(config):
    w = Wired(config)
    assert w.facts.model() == Model() and not w.facts.model().ready
    w.facts.refresh("network")
    assert not w.facts.model().ready
    w.run(1)
    assert w.facts.model().ready


def test_the_thread_starts_reads_and_ends(config):
    import threading
    seen = threading.Event()
    facts = Facts(config, notify=seen.set, sources=[
        Source("network", lambda f: {"address": "192.0.2.17"}, 5, 5)])
    facts.start()
    assert seen.wait(5) and facts.model().address == "192.0.2.17"
    facts.stop()
    assert not facts._thread.is_alive()
