# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a check scans, and what people decided."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from core.config import Config
from dashboard import launcher
from reporting.repairs import cases, check, decisions
from tests.repairs.world import (MEDIA, NEW_MAC, PC, SSH, TELNET, TV, TV_MAC, WEB,
                                 check as fault, cve, finding, host, recheck, scan)

WAS = host(ports={22: SSH, 23: TELNET, 80: WEB, 443: {"service": "https"}})


def _case(run, action):
    story = cases.build(run if isinstance(run, list) else [run])
    case = next(c for c in story.cases if c.action.id == action)
    return case, story.devices[case.device]


def _plan(run, action, **over):
    return check.plan(*_case(run, action), **{"root": True, **over})


# --- what is scanned -------------------------------------------------------------------------
def test_a_check_asks_one_device_for_a_few_ports_and_runs_nothing_else():
    plan = _plan(scan(0, WAS), "telnet")
    assert plan.target == TV and not plan.why_not
    assert plan.options["nmap_port_spec"] == "23,2323,22,80,443"       # the last three: control
    assert plan.options["enabled_categories"] == [] and not plan.options["pd_enabled"]


@pytest.mark.parametrize("found, needs, pd", [
    (cve("CVE-2026-0001", 80), ["cve_match"], False),
    (finding("red.cve_verify", "vuln_confirmed", TV, "high", tags=["cve:CVE-2026-0001",
                                                                  "port:80"]),
     ["cve_match", "cve_verify", "exploit_lookup"], False),
    (fault("tls-self-signed", 443), ["detect"], False),
    (finding("red.pd_scan", "tls_expired", TV, "high", tags=["port:443"]), ["detect"], True),
    (finding("red.nse_enum", "nse_vuln", TV, "high", evidence="nmap --script lab-check",
             tags=["nse", "port:80"]), ["nse"], False)])
def test_only_the_checks_that_found_something_run_again(found, needs, pd):
    case, device = max(((c, d) for d in cases.build([scan(0, WAS, found=[found])]).devices.values()
                        for c in d.cases.values()), key=lambda x: found["type"] in str(
                            [f["type"] for f in x[0].reports()]))
    plan = check.plan(case, device, root=True)
    assert plan.options["enabled_categories"] == needs and plan.options["pd_enabled"] is pd


def test_the_other_usual_ports_of_such_a_service_are_asked_too():
    """A server that only moved is not repaired, so the check looks where it may be now."""
    def ports(service, port):
        run = scan(0, host(ports={port: service}), found=[cve("CVE-2026-0001", port)])
        return _plan(run, "update").options["nmap_port_spec"]
    assert ports(WEB, 80) == ports(dict(WEB, service="http-proxy"), 80) \
        == "80,443,8000,8080,8443,8888"
    assert ports({"service": "http", "tunnel": "ssl"}, 9443) == "9443,80,443,8000,8080,8443,8888"
    assert ports(SSH, 22) == "22,2222"
    assert ports({"service": "rtsp", "product": "Lab rtspd", "version": "1"}, 554) == "554"


def test_a_service_that_moves_needs_every_port():
    run = scan(0, host(ports={40001: MEDIA}), found=[cve("CVE-2026-0001", 40001,
                                                         program="lab:upnp:1.2")])
    plan = _plan(run, "update")
    assert plan.every_port and plan.options["nmap_all_ports"] and plan.seconds > 90


def test_udp_needs_full_rights():
    named = host(ports={80: WEB, 137: {"service": "netbios-ns", "proto": "udp"}})
    assert "root" in _plan(scan(0, named), "name_lookup", root=False).why_not
    plan = _plan(scan(0, named), "name_lookup")
    assert plan.options["nmap_port_spec"] == "T:5355,80,U:137"
    assert plan.options["nmap_scan_type"] == "syn,udp"


def test_the_options_become_the_scan_that_was_meant(tmp_path):
    config = Config()
    plan = _plan(scan(0, WAS), "telnet")
    run = launcher.config_from_options(config, plan.options, plan.target, plan.workflow)
    assert run.nmap_port_spec == plan.options["nmap_port_spec"] and not run.nmap_all_ports
    assert run.nmap_version is True and not run.nmap_os and run.pd_enabled is False
    assert run.scope == [TV]                                  # nothing outside this address
    assert launcher.steps_to_run(config, "recheck", plan.options) == ["red.recon_nmap"]
    plan = _plan(scan(0, WAS, found=[cve("CVE-2026-0001", 80)]), "update")
    assert launcher.steps_to_run(config, "recheck", plan.options) == [
        "red.recon_nmap", "blue.vuln_match"]


def test_the_scope_that_somebody_set_is_not_lifted():
    config = Config(scope=["192.0.2.64/26"])
    plan = _plan(scan(0, WAS), "telnet")
    assert launcher.config_from_options(config, plan.options, plan.target).scope \
        == ["192.0.2.64/26"]


def test_the_present_address_is_looked_up_by_the_hardware_address():
    def at(neighbours):
        plan = _plan(scan(0, WAS), "telnet", neighbours=neighbours)
        return plan.target, plan.why_not[:29]
    assert at({TV: TV_MAC}) == (TV, "") == at({})
    assert at({PC: TV_MAC}) == (PC, "")                       # it has a new address
    assert at({TV: NEW_MAC, PC: TV_MAC.upper()}) == (PC, "")
    assert at({TV: NEW_MAC}) == ("", "Another device has the addres")
    # without a hardware address of its own there is nothing to compare
    bare = scan(0, host(mac="", ports={23: TELNET}))
    assert _plan(bare, "telnet", neighbours={TV: NEW_MAC}).target == TV


def test_what_can_only_be_heard_has_no_check_but_a_reason():
    login = finding("blue.capture_tshark", "mail_cred", TV, "high", "Mail login",
                    tags=["imap", "credentials"])
    plan = _plan(scan(0, WAS, found=[login]), "clear_logins")
    assert not plan.target and "no button" in plan.why_not


def test_a_check_is_running():
    run = scan(0, WAS)
    case, _device = _case(run, "telnet")
    data = {"accepted": {}, "done": {}, "checks": {case.id: {"run_id": "r1"}}}
    story = cases.build([run])
    assert check.verdict(case, story, data, running="r1").value == "running"
    assert check.verdict(case, story, data).value == "not_checked"        # its file is not there


# --- what people decided ---------------------------------------------------------------------
NOW = datetime(2026, 3, 2, tzinfo=timezone.utc)


@pytest.fixture
def config(tmp_path):
    return SimpleNamespace(root=tmp_path)


def test_left_as_it_is_until_a_day(config):
    case, _ = _case(scan(0, WAS), "telnet")
    decisions.accept(config, case, 30, "  The old\nprinter needs it ", now=NOW)
    data = decisions.load(config)

    def state(days):
        return decisions.accepted(data, case, (NOW + timedelta(days=days)).timestamp())
    assert state(1).state == "on" and state(1).reason == "The old printer needs it"
    assert state(29.9).state == "on" and state(30).state == "over"
    decisions.accept(config, case, None, "For good", now=NOW)
    data = decisions.load(config)
    assert state(5000).state == "on" and state(1).until == ""
    decisions.take_back(config, case)
    assert decisions.accepted(decisions.load(config), case) is None


def test_it_needs_a_reason_and_a_span_that_is_offered(config):
    case, _ = _case(scan(0, WAS), "telnet")
    for days, reason in ((30, "  "), (31, "why not")):
        with pytest.raises(ValueError):
            decisions.accept(config, case, days, reason)
    assert not decisions.path(config).exists()


def test_what_got_worse_was_not_accepted(config):
    old = scan(0, WAS, found=[cve("CVE-2026-0001", 80)])
    case, _ = _case(old, "update")
    decisions.accept(config, case, None, "No update", now=NOW)
    now, _ = _case([old, scan(1440, WAS, found=[
        cve("CVE-2026-0001", 80), cve("CVE-2026-0002", 80, tags=["kev"])])], "update")
    assert now.id == case.id
    assert decisions.accepted(decisions.load(config), now, NOW.timestamp()).state == "worse"


def test_a_decision_follows_a_device_that_gets_its_hardware_address_known(config):
    bare = scan(0, host(mac="", ports={23: TELNET, 80: WEB}))
    case, device = _case(bare, "telnet")
    assert device.key == TV
    decisions.accept(config, case, None, "Known", now=NOW)
    later, device = _case([bare, scan(60, host(ports={23: TELNET, 80: WEB}))], "telnet")
    assert device.key == TV_MAC and later.id != case.id
    assert decisions.accepted(decisions.load(config), later).reason == "Known"


def test_done_holds_until_it_is_heard_again(config):
    login = finding("blue.capture_tshark", "mail_cred", TV, "high", "Mail login", tags=["imap"])
    runs = [scan(0, WAS, found=[login])]
    case, _ = _case(runs, "clear_logins")
    decisions.say_done(config, case, now=NOW)
    data = decisions.load(config)
    assert decisions.said_done(data, case)
    later = (NOW - datetime(2026, 3, 1, 12, tzinfo=timezone.utc)).total_seconds() / 60 + 60
    again, _ = _case([*runs, scan(later, WAS, found=[login])], "clear_logins")
    assert decisions.said_done(data, again) == ""


def test_a_damaged_file_is_no_decision(config):
    decisions.path(config).parent.mkdir(parents=True)
    for text in ("", "[]", '{"accepted": 3, "checks": {"x": 1}}'):
        decisions.path(config).write_text(text)
        assert decisions.load(config) == {"accepted": {}, "done": {}, "checks": {}}


def test_a_check_without_an_answer_from_the_device_says_so():
    runs = [scan(0, WAS), recheck(60)]
    case, _ = _case(runs, "telnet")
    story = cases.build(runs)
    case = story.find(case.id)
    said = check.verdict(case, story, {"accepted": {}, "done": {}, "checks": {
        case.id: {"run_id": runs[1]["run_id"]}}})
    assert (said.value, said.why) == ("not_proven", "no_answer")
