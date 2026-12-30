# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The table of things to do: complete, checked loudly, and fitting what the modules report."""
from __future__ import annotations

import copy

import pytest
import yaml

from core.config import Config
from core.device_kinds import KINDS
from core.registry import all_modules, discover
from core.workflows import load_workflows, steps_for, workflow
from plugins.red.recon_nmap import _classify
from reporting.repairs import rules
from tests.repairs.world import cve, finding

RAW = yaml.safe_load(rules.FILE.read_text(encoding="utf-8"))


def _service(port, name, blob=""):
    severity, reason = _classify(port, name, blob or name)
    return finding("red.recon_nmap", "open_service", "192.0.2.20", severity.value,
                   f"{name} ({port}/tcp) open", detail=reason)


@pytest.mark.parametrize("port, name, blob, action", [
    (23, "telnet", "", "telnet"), (21, "ftp", "", "ftp"), (513, "login", "", "remote_shell"),
    (445, "microsoft-ds", "smbv1", "smb1"), (445, "microsoft-ds", "", "file_sharing"),
    (3389, "ms-wbt-server", "", "remote_desktop"), (5900, "vnc", "", "screen_sharing"),
    (7070, "anydesk", "", "remote_access"), (3306, "mysql", "", "database"),
    (1883, "mqtt", "", "mqtt"), (161, "snmp", "", "snmp"), (69, "tftp", "", "tftp"),
    (8266, "esp-ota", "", "ota"), (5355, "llmnr", "", "name_lookup"),
    (80, "http", "", "plain_web")])
def test_every_weak_service_that_recon_reports_has_its_deed(port, name, blob, action):
    f = _service(port, name, blob)
    table = rules.load()
    assert not table.why_left_out(f) and table.action_for(f).id == action


@pytest.mark.parametrize("module, kind, action", [
    ("blue.vuln_match", "vuln", "update"), ("red.cve_verify", "vuln_confirmed", "update"),
    ("red.cve_verify", "exploit_available", "update"), ("red.detect", "tls-self-signed",
                                                        "certificate"),
    ("red.pd_scan", "tls_expired", "certificate"), ("red.detect", "tls-weak-cipher",
                                                    "old_encryption"),
    ("red.detect", "http-missing-hsts", "web_headers"), ("red.detect",
                                                         "http-git-head-exposed", "hidden_files"),
    ("blue.capture_tshark", "mail_cred", "clear_logins"),
    ("some.new_module", "something_new", "other")])
def test_what_the_other_modules_report(module, kind, action):
    f = finding(module, kind, "192.0.2.20", "medium")
    table = rules.load()
    assert not table.why_left_out(f) and table.action_for(f).id == action


def test_what_nobody_can_repair_is_left_out_with_a_reason():
    why = rules.load().why_left_out
    assert why(finding("blue.ids_monitor", "ids_alert", "192.0.2.20", "low")) == "events"
    assert why(finding("red.recon_nmap", "arp_anomaly", "192.0.2.20", "low")) == "events"
    assert why(finding("red.wifi_scan", "wifi_open", "02:00:00:00:00:77")) == "neighbours"
    assert why(finding("correlate", "kev_exposed", "192.0.2.20", "high",
                       tags=["chain"])) == "conclusions"
    assert why(finding("red.recon_nmap", "open_service", "192.0.2.20", "info")) == "notes"
    assert why(finding("red.recon_nmap", "module_error", "192.0.2.0/24", "low")) == "notes"
    # the own Wi-Fi is a thing to do
    assert not why(finding("red.wifi_scan", "wifi_wps", "02:00:00:00:00:77", "low",
                           tags=["own_network"]))


def test_every_deed_says_what_to_do_on_every_kind_of_device():
    for action in rules.load().actions:
        for kind in KINDS:
            assert action.steps(kind), (action.id, kind)
        said = " ".join([action.title, action.wrong, action.who, *action.otherwise,
                         *(s for steps in action.do.values() for s in steps)])
        assert "!" not in said and "—" not in said, action.id


def test_programs_with_two_names_are_one():
    table = rules.load()
    assert table.program("pupnp_project:pupnp") == table.program("libupnp_project:libupnp")
    assert table.program("lab:httpd") == "lab:httpd"


def _broken(change):
    data = copy.deepcopy(RAW)
    change(data)
    return data


@pytest.mark.parametrize("change, says", [
    (lambda d: d["actions"][0].update(titel="x"), "unknown: titel"),
    (lambda d: d["actions"][0].pop("wrong"), "telnet, wrong"),
    (lambda d: d["actions"][0].update(per="port"), "per is one of"),
    (lambda d: d["actions"][0].update(title="Switch {software} off"), "does not fit per"),
    (lambda d: d["actions"][0]["do"].pop("any"), "steps under any"),
    (lambda d: d["actions"][0].update(match=[{}]), "fit every finding"),
    (lambda d: d["actions"][0].update(match=[{"typ": "vuln"}]), "unknown: typ"),
    (lambda d: d["actions"][0].update(also_ports=[70000]), "port numbers"),
    (lambda d: d["actions"][1].update(id="telnet"), "an id of its own"),
    (lambda d: d["actions"].pop(), "the last action must be other"),
    (lambda d: d["software"]["same"].append(["a:b", "a:b"]), "each name once"),
    (lambda d: d["software"]["ports"].update(http=["80"]), "software, ports, http: needs port"),
    (lambda d: d.update(more=1), "unknown: more"),
])
def test_a_fault_in_the_table_is_an_error_that_names_the_place(change, says):
    with pytest.raises(rules.RepairRulesError, match=says):
        rules.parse(_broken(change))


def test_the_workflow_of_a_check_exists_and_no_list_offers_it():
    config = Config()
    discover()
    assert steps_for(config, "recheck") and "recheck" not in load_workflows(config)
    assert set(steps_for(config, "recheck")) <= set(all_modules())
    assert workflow(config, "recheck")["hidden"] and workflow(config, "nothing") == {}


def test_a_cve_of_any_module_is_an_update():
    f = dict(cve("CVE-2026-0001", 80), module="red.pd_scan", type="vuln")
    assert rules.load().action_for(f).id == "update"
