# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the pages Results, Devices and Changes read out of the result files: the same numbers
as Overview, one line for one thing, and a comparison made by the real core/baseline.py."""
from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, replace
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from core import device_names
from core.baseline import run_baseline
from core.schema import RunResult
from core.store import Store
from display import facts_report as R
from display.facts import Facts, read_scan, summary
from display.model import Running

CAMERA, PRINTER, PHONE = "192.0.2.40", "192.0.2.23", "192.0.2.52"
TELNET = {"module": "red.recon_nmap", "type": "open_service", "severity": "high",
          "detail": "Telnet service exposed", "tags": ["network", "service:telnet"]}


def host(ip, last, ports=(), **more):
    return {"ip": ip, "mac": f"02:00:00:00:00:{last}", "kind": "host", "alive": True,
            "device_reasoning": "open ports", "discovered_by": ["arp-sweep"],
            "vendor": "Example Corp", "hostname": "", "open_ports": [p for p, *_ in ports],
            "ports": [{"port": p, "proto": "tcp", "state": "open", "service": service,
                       "product": product, "version": version}
                      for p, service, product, version in ports], **more}


def telnet(ip, port=23):
    return {**TELNET, "target": ip, "title": f"telnet open ({port}/tcp)"}


def cve(number, ip=CAMERA, severity="high", tags=(), software="Dropbear sshd", port=22):
    return {"module": "blue.vuln_match", "type": "vuln", "severity": severity, "target": ip,
            "title": f"{number} — {software} ({port}/tcp)", "evidence": "",
            "detail": "Potential match to verify, based on the reported version only. "
                      "A flaw lets anyone in.",
            "tags": ["vuln", f"cve:{number}", f"port:{port}", *tags]}


def a_run(run_id="2026-03-14_10-00_vuln-audit_aaaaaa", **more):
    return {"schema_version": 1, "run_id": run_id, "workflow": "vuln_audit",
            "started_at": "2026-03-14T10:00:00+00:00", "finished_at": "2026-03-14T10:12:00+00:00",
            "target": "192.0.2.0/24",
            "assets": [host(CAMERA, "40", [(22, "ssh", "Dropbear sshd", "2012.55"),
                                           (23, "telnet", "", "")]),
                       host(PRINTER, "23", [(23, "telnet", "", "")])],
            "findings": [telnet(CAMERA), telnet(PRINTER)],
            "stats": {"status": "complete", "steps": [
                {"module": m, "status": "ran"} for m in ("red.recon_nmap", "blue.vuln_match")],
                "recon": {
                "ports": "ports 22,23,80,2222", "techniques": ["SYN"], "hosts_alive": 2,
                          "hosts_port_scanned": 2, "not_port_scanned": [], "timed_out": []}},
            **more}


def put(config, run):
    path = config.results_dir / f"{run['run_id']}.json"
    path.write_text(json.dumps(run))
    return path


def build(config, run, **more):
    return R.build(run, config, {}, **more)


# --------------------------------------------------------------------------- #
# issues
# --------------------------------------------------------------------------- #
def test_the_numbers_are_those_of_home(config):
    run = a_run()
    run["findings"] += [cve("CVE-2016-7406", severity="critical", tags=["kev"]),
                        {**telnet(PRINTER), "severity": "info"}]
    r = build(config, run)
    assert r.scan == summary(run, bool(config.correlate_risk_escalation))
    assert len(r.devices) == r.scan.devices == 2
    assert sum(d.worst in ("critical", "high", "medium") for d in r.devices) == r.scan.attention
    assert r.took == 720 and r.run_id == run["run_id"]


def test_the_same_thing_on_two_ports_is_one_and_on_two_devices_one_line(config):
    run = a_run(findings=[telnet(CAMERA), telnet(CAMERA, 2323), telnet(PRINTER)])
    r = build(config, run)
    only, = r.issues
    assert only.devices == (PRINTER, CAMERA) and only.where == "2 devices" and not only.address
    assert "23" not in only.title and only.fix and only.detail
    camera = next(d for d in r.devices if d.address == CAMERA)
    assert [i.address for i in camera.issues] == [CAMERA]


def test_the_cves_of_one_software_are_one_line_that_names_them(config):
    run = a_run(findings=[cve("CVE-2016-7406", severity="critical"), cve("CVE-2016-7407"),
                          cve("CVE-2016-7407", port=2222), cve("CVE-2020-0001", software="Other"),
                          {**cve("CVE-2016-7407"), "type": "exploit_available", "severity": "low",
                           "title": "Public exploit code exists for CVE-2016-7407",
                           "tags": ["cve:CVE-2016-7407", "exploit-available"]}])
    both, one = build(config, run).issues
    assert both.title == "2 vulnerabilities in Dropbear sshd" and both.severity == "critical"
    for said in ("The worst is CVE-2016-7406.", "version number alone", "2016-7407",
                 "Attack code is public for CVE-2016-7407."):
        assert said in both.detail
    assert "Potential match" not in both.detail
    assert one.title == "CVE-2020-0001 in Other"


def test_a_hole_that_is_only_used_against_client_programs(config):
    found = cve("CVE-2016-7406", tags=["kev", "client-only"])
    only, = build(config, a_run(findings=[found])).issues
    assert not only.exploited and R.ON_CLIENTS in only.detail


def test_a_service_is_named_by_its_detail_also_when_a_remark_makes_it_long(config):
    long = {**telnet(CAMERA, 3232), "title": "esp-ota (3232/tcp) open", "detail":
            "Over-the-air firmware update service exposed (service recognised by its port "
            "number, not verified)"}
    only, = build(config, a_run(findings=[long])).issues
    assert only.title == "Over-the-air firmware update service exposed"
    assert "not verified" in only.detail


def test_what_is_used_in_attacks_and_a_way_in_come_first_among_equals(config):
    chain = {"module": "core.correlate", "type": "kev_exposed_service", "severity": "high",
             "target": CAMERA, "title": "A way in", "detail": "Two findings.",
             "tags": ["chain", "rule:kev_exposed_service"]}
    run = a_run(findings=[telnet(PRINTER), cve("CVE-2021-1", tags=["kev"], software="A"), chain])
    issues = build(config, run).issues
    assert [(i.path, i.exploited) for i in issues] == [(True, issues[0].exploited), (False, True),
                                                       (False, False)]


def test_notes_are_only_counted_and_many_issues_are_capped(config):
    many = [{**telnet(CAMERA), "type": "odd", "title": f"Thing number {chr(65 + i % 26)}{i}"}
            for i in range(R.ISSUES + 5)]
    r = build(config, a_run(findings=[*many, {**telnet(CAMERA), "severity": "info"}]))
    assert len(r.issues) == R.ISSUES and r.more == 5


# --------------------------------------------------------------------------- #
# devices
# --------------------------------------------------------------------------- #
def test_a_device_is_called_as_everywhere_else(config):
    run = a_run()
    asset = run["assets"][0]
    key = device_names.key_of(CAMERA, asset, False, set())
    run["assets"].append(host(PHONE, "52", hostname="my-phone.lan"))
    r = R.build(run, config, {key: "Garage camera"})
    named = {d.address: d for d in r.devices}
    assert named[CAMERA].name == "Garage camera" and named[CAMERA].key == key
    assert named[PRINTER].name == "" and named[PHONE].name.startswith("my-phone")
    assert named[CAMERA].ports[0].service == "SSH"
    assert named[CAMERA].ports[0].product == "Dropbear sshd 2012.55"
    assert {i.where for i in named[CAMERA].issues} == {"Garage camera"}


def test_the_worst_come_first_and_not_checked_is_not_none(config):
    run = a_run(findings=[telnet(PRINTER)])
    run["assets"].append(host(PHONE, "52"))
    run["stats"]["recon"].update(not_port_scanned=[PHONE], hosts_alive=3)
    devices = build(config, run).devices
    assert devices[0].address == PRINTER
    gaps = {d.address: d.gap for d in devices}
    assert gaps[PHONE] and not gaps[PRINTER]


def test_only_what_is_open_counts_as_open(config):
    """As in the dashboard: not what is closed, nor the caller's end of an overheard
    connection."""
    run = a_run(findings=[])
    camera, printer = run["assets"]
    camera["ports"][1]["state"] = "closed"
    printer.update(extra={"observed_by": "passive_intel"}, open_ports=[9100, 51000], ports=[
        {"port": 9100, "proto": "tcp"}, {"port": 51000, "proto": "tcp"}])
    ports = {d.address: [p.number for p in d.ports] for d in build(config, run).devices}
    assert ports == {CAMERA: [22], PRINTER: [9100]}


def test_a_name_that_was_overheard_is_a_name(config):
    run = a_run()
    run["assets"][0]["extra"] = {"passive": {"names": ["", "porch-cam.local"]}}
    assert {d.address: d.name for d in build(config, run).devices}[CAMERA] == "porch-cam"


def test_a_device_at_two_addresses_is_one(config):
    run = a_run(findings=[telnet(CAMERA)])
    run["assets"].append({**host("192.0.2.99", "40"), "open_ports": [], "ports": []})
    r = build(config, run)
    assert len(r.devices) == r.scan.devices == 2


# --------------------------------------------------------------------------- #
# changes, as core/baseline.py records them
# --------------------------------------------------------------------------- #
@pytest.fixture
def compare(config):
    """``compare(before, now)``: the second scan as it is saved after the real comparison."""
    def go(before, now):
        put(config, before)
        run = RunResult(run_id=now["run_id"], workflow=now["workflow"], target=now["target"],
                        started_at=now["started_at"])
        run.stats.update(now["stats"])
        store = Store(run, config.results_dir / f"{now['run_id']}.json")
        for a in now["assets"]:
            store.add_asset(**a)
        for f in now["findings"]:
            store.add_finding(f["module"], f["type"], f["severity"], f["target"], f["title"],
                              f["detail"], tags=f["tags"])
        run_baseline(SimpleNamespace(config=config, store=store, log=logging.getLogger("t")))
        saved = json.loads(json.dumps(asdict(run), default=str))
        return {**saved, "finished_at": now["finished_at"]}
    return go


def test_changes_say_what_the_comparison_has_recorded(config, compare):
    before = a_run("2026-03-13_10-00_vuln-audit_bbbbbb", started_at="2026-03-13T10:00:00+00:00",
                   finished_at="2026-03-13T10:12:00+00:00")
    before["assets"].append(host("192.0.2.77", "77", [(80, "http", "", "")],
                                 hostname="old-radio"))
    now = a_run(findings=[telnet(CAMERA), cve("CVE-2016-7406", severity="critical")])
    now["assets"] = [host(CAMERA, "40", [(22, "ssh", "Dropbear sshd", "2012.55"),
                                         (23, "telnet", "", ""), (80, "http", "", "")]),
                     host(PRINTER, "23"), host(PHONE, "52")]
    now["stats"]["recon"].update(hosts_alive=3, hosts_port_scanned=3)
    r = build(config, compare(before, now))
    c = r.changes
    assert c.before == datetime(2026, 3, 13, 10, tzinfo=timezone.utc) and not c.reason
    said = {(i.kind, i.address) for i in c.items}
    assert ("device", PHONE) in said and next(d for d in r.devices if d.address == PHONE).new
    problem, = [i for i in c.items if i.kind == "problem"]
    assert problem.title == "CVE-2016-7406 in Dropbear sshd" and problem.severity == "critical"
    solved, = [i for i in c.items if i.kind == "solved"]
    assert solved.good and solved.address == PRINTER
    ports = {i.title: i.good for i in c.items if i.kind == "port"}
    assert ports["Now open: 80 Web"] is False and ports["Closed: 23"] is True
    gone, = [i for i in c.items if i.kind == "gone"]
    assert gone.title.startswith("old-radio") and gone.where == "192.0.2.77"


def test_nothing_new_is_an_empty_list_with_a_time(config, compare):
    before = a_run("2026-03-13_10-00_vuln-audit_bbbbbb", started_at="2026-03-13T10:00:00+00:00")
    c = build(config, compare(before, a_run())).changes
    assert c.before and not c.items and not c.reason


def test_solved_is_told_from_the_note_when_the_earlier_file_is_gone(config, compare):
    before = a_run("2026-03-13_10-00_vuln-audit_bbbbbb", started_at="2026-03-13T10:00:00+00:00",
                   findings=[cve("CVE-2016-7406")])
    before["assets"][0]["ports"] = before["assets"][0]["ports"][:1]
    now = a_run(findings=[])
    now["assets"][0].update(open_ports=[], ports=[])
    run = compare(before, now)
    (config.results_dir / f"{before['run_id']}.json").unlink()
    solved = [i for i in build(config, run).changes.items if i.kind == "solved"]
    assert [i.good for i in solved] == [True] and "CVE-2016-7406" in solved[0].title


def earlier_run(day, **more):
    return a_run(f"2026-03-{day}_10-00_vuln-audit_bbbbbb", started_at=f"2026-03-{day}T10:00:00"
                 "+00:00", finished_at=f"2026-03-{day}T10:12:00+00:00", **more)


def test_solved_since_a_scan_before_the_last_one_is_named_too(config, compare):
    """The scan before missed the camera, so it is held against the one before that."""
    put(config, earlier_run("12", findings=[telnet(CAMERA)]))
    missed = earlier_run("13", findings=[])
    missed["assets"] = missed["assets"][1:]
    now = a_run(findings=[])
    now["assets"][0].update(open_ports=[22], ports=now["assets"][0]["ports"][:1])
    run = compare(missed, now)
    assert run["stats"]["changes"]["findings"]["resolved"]["count"] == 1
    c = build(config, run).changes
    assert [(i.title, i.address) for i in c.items if i.kind == "solved"] == [
        ("Telnet service exposed", CAMERA)]
    assert not any("Also gone" in n for n in c.notes)
    (config.results_dir / "2026-03-12_10-00_vuln-audit_bbbbbb.json").unlink()
    assert "Also gone: 1 finding of earlier scans." in build(config, run).changes.notes


def test_what_is_left_on_another_port_is_not_solved(config, compare):
    before = earlier_run("13", findings=[telnet(CAMERA), telnet(CAMERA, 2323)])
    before["assets"][0]["ports"].append({**before["assets"][0]["ports"][1], "port": 2323})
    before["assets"][0]["open_ports"].append(2323)
    before["stats"]["recon"]["ports"] = "ports 22,23,80,2323"
    now = a_run(findings=[telnet(CAMERA)])
    now["stats"]["recon"]["ports"] = "ports 22,23,80,2323"
    run = compare(before, now)
    assert run["stats"]["changes"]["findings"]["resolved"]["count"] == 1
    items = build(config, run).changes.items
    assert "solved" not in {i.kind for i in items}
    assert ["Closed: 2323"] == [i.title for i in items if i.kind == "port"]


def test_a_change_that_is_not_understood_is_counted(config):
    old = {"module": "core.baseline", "type": "change_new_service", "severity": "info",
           "target": CAMERA, "title": f"New open port 80 on {CAMERA}", "detail": "", "tags": []}
    c = build(config, a_run(findings=[old, {**old, "type": "change_of_tomorrow"}])).changes
    assert not c.items and c.notes == ("2 more changes in the dashboard.",)


@pytest.mark.parametrize("enabled, status, reason", [
    (True, "complete", R.NO_EARLIER), (False, "complete", R.SWITCHED_OFF),
    (True, "stopped", R.CUT_OFF)])
def test_why_nothing_can_be_compared(config, enabled, status, reason):
    run = a_run()
    run["stats"]["status"] = status
    config.baseline_enabled = enabled
    assert build(config, run).changes.reason == reason


# --------------------------------------------------------------------------- #
# which scans, and how often they are read
# --------------------------------------------------------------------------- #
def stamped(day, tail="vuln-audit_aaaaaa", **more):
    return a_run(f"2026-03-{day}_10-00_{tail}", started_at=f"2026-03-{day}T10:00:00+00:00", **more)


def test_the_newest_scan_and_the_newest_with_devices(config):
    facts = Facts(config)
    assert R.read_report(facts) == {"report": None, "hosts": None}
    put(config, stamped(12))
    put(config, stamped(13, "wifi-scan_cccccc", target="", assets=[], findings=[]))
    found = R.read_report(facts)
    assert found["report"].run_id.endswith("cccccc") and found["hosts"].run_id.endswith("aaaaaa")
    put(config, stamped(14))
    found = R.read_report(facts)
    assert found["report"] is found["hosts"]


def test_a_scan_of_one_device_does_not_replace_the_list_of_all(config):
    put(config, stamped(12))
    put(config, stamped(13, "vuln-audit_dddddd", target=CAMERA, assets=a_run()["assets"][:1]))
    found = R.read_report(Facts(config))
    assert found["report"].run_id.endswith("dddddd") and len(found["hosts"].devices) == 2


def test_a_check_after_a_repair_is_never_the_last_scan(config):
    put(config, stamped(12))
    put(config, stamped(13, "recheck_dddddd", workflow="recheck", target=CAMERA))
    found = R.read_report(Facts(config))
    assert found["report"].run_id.endswith("aaaaaa") and found["hosts"] is found["report"]
    assert read_scan(Facts(config))["scan"].title == "Vulnerabilities"


def test_the_first_things_to_do_are_named(config):
    device_names.save(config, "02:00:00:00:00:23", "Printer")
    repairs = build(config, a_run()).repairs
    assert ("Switch off Telnet", "Printer") in [(r.title, r.where) for r in repairs]
    assert len(repairs) == 2 and all(r.effect.startswith("Ends ") for r in repairs)


def test_the_running_scan_is_left_alone(config):
    put(config, stamped(12))
    put(config, stamped(14, "quick-recon_eeeeee"))
    facts = Facts(config)
    facts.values = lambda name: {"running": Running(
        "Quick scan", "", datetime(2026, 3, 14, 10, 0, 30, tzinfo=timezone.utc))}
    assert R.read_report(facts)["report"].run_id.endswith("aaaaaa")


def test_a_file_is_read_again_only_when_it_or_a_name_has_changed(config, monkeypatch):
    put(config, stamped(12))
    read = []
    real = R._read
    monkeypatch.setattr(R, "_read", lambda p, *more: read.append(p.name) or real(p, *more))
    facts = Facts(config)
    first = R.read_report(facts)["report"]
    assert R.read_report(facts)["report"] is first and len(read) == 1
    again = config.results_dir / ".new"             # as core/store.py writes: into its place
    again.write_text(json.dumps(stamped(12, target="198.51.100.0/24")))
    os.replace(again, config.results_dir / f"{first.run_id}.json")
    R.read_report(facts)
    assert len(read) == 2
    monkeypatch.setattr(device_names, "load", lambda config: {"x": "y"})
    R.read_report(facts)
    assert len(read) == 3


ODD = [None, "", "text", 7, [], {}, [None, 3, "x", {}], {"a": None}]


@pytest.mark.parametrize("odd", ODD, ids=repr)
@pytest.mark.parametrize("field", ["assets", "findings", "stats", "target", "started_at",
                                   "workflow"])
def test_a_damaged_result_costs_itself_at_most(config, field, odd):
    """Whatever stands in one of its fields: it is shown as far as it goes, or left out."""
    put(config, stamped(12))
    put(config, {**stamped(13, "vuln-audit_ffffff"), field: odd})
    found = R.read_report(Facts(config))
    assert found["report"] is not None


@pytest.mark.parametrize("field", ["ports", "open_ports", "mac", "vendor", "hostname", "extra",
                                   "os_guess", "device_type"])
def test_odd_fields_of_a_device(config, field):
    for odd in ODD:
        run = a_run()
        run["assets"][0][field] = odd
        assert len(build(config, run).devices) == 2


@pytest.mark.parametrize("field", ["title", "detail", "target", "tags", "severity", "type",
                                   "module"])
def test_odd_fields_of_a_finding(config, field):
    for odd in ODD:
        run = a_run()
        run["findings"][0][field] = odd
        assert build(config, run) is not None


def test_only_a_file_of_the_results_folder_can_be_opened(config):
    run = a_run()
    put(config, run)
    (config.root / "data" / "secret.json").write_text(json.dumps(run))
    assert R.read_one(config, run["run_id"]).run_id == run["run_id"]
    for wrong in ("../secret", "/etc/passwd", "", None, "missing", "a/b", "..", "x\x00"):
        assert R.read_one(config, wrong) is None
    put(config, {**run, "run_id": "running", "finished_at": "", "stats": {}})
    assert R.read_one(config, "running") is None


def test_the_panel_gets_it_from_its_background_thread(config):
    put(config, stamped(12))
    source, = R.SOURCES
    assert source.late and source.direct
    found = source.read(Facts(config))
    m = replace(Facts(config).model(), **found)
    assert m.report is m.hosts and m.report.scan.title


# --------------------------------------------------------------------------- #
# the radio features
# --------------------------------------------------------------------------- #
def _tagged(kind, *tags, target="02:00:00:00:00:01", severity="medium"):
    return {"module": "x", "type": kind, "severity": severity, "target": target,
            "title": f"A thing called {kind}", "detail": "", "tags": list(tags)}


@pytest.mark.parametrize("f, feature", [
    (_tagged("radio_new_device", "radio", "guard", "wireless"), "guard"),
    (_tagged("radio_missing_in_scan", "radio", "rollcall"), "rollcall"),
    (_tagged("radio_jam", "radio", "jam", "channel:6"), "jam"),
    (_tagged("own_device_hotspot", "radio", "doors"), "doors"),
    (_tagged("radio_weak_spot", "radio", "reach"), "reach"),
    (_tagged("radio_hearing", "radio", "ears", "coverage"), "ears"),
    (_tagged("evil_twin", "wireless"), "proof"), (_tagged("deauth_flood_src"), "proof"),
    (_tagged("deauth_flood_aggregate", "wireless"), "proof"), (_tagged("wireless_alert"), "proof"),
    (_tagged("odd", "radio"), ""), (_tagged("odd", "guard"), ""), (telnet(CAMERA), ""),
    ({"type": None, "tags": "x"}, "")])
def test_a_finding_knows_the_feature_that_knows_more(f, feature):
    assert R.about(f) == feature


def test_the_feature_stays_when_several_devices_share_a_line(config):
    found = [_tagged("own_device_hotspot", "radio", "doors", f"asset:{ip}", target=ip)
             for ip in (CAMERA, PRINTER)]
    found = [{**f, "title": "It has opened its own hotspot"} for f in found]
    line, = build(config, a_run(findings=found)).issues
    assert line.about == "doors" and len(line.devices) == 2 and line.address == ""


def _noted(**radio):
    run = a_run()
    return {**run, "stats": {**run["stats"], "radio": radio}}


def _rec(headline="Fine", level="none", state="ok", **more):
    return {"state": state, "why": "", "headline": headline, "level": level, "at": 0, **more}


def test_a_scan_keeps_what_the_radio_features_noted(config):
    r = build(config, _noted(
        guard=_rec("Listened 3 of 24 hours", why="It was off."),
        rollcall=_rec("1 did not answer", missing_n=1, apart=False, missing=[
            {"name": "hall\nlamp", "why": "Heard on Wi-Fi."}, "junk"]),
        doors=_rec("1 open hotspot", "bad", doors=[{"title": "lamp opened its hotspot"}, None]),
        jam=_rec("No sensor board", "warn", "unavailable")))
    assert [(n.key, n.look, n.silent) for n in r.radio] == [
        ("doors", True, 0), ("guard", False, 0), ("rollcall", False, 1), ("jam", False, 0)]
    assert r.radio[0].lines == ("lamp opened its hotspot",)
    assert r.radio[2].lines == ("hall lamp: Heard on Wi-Fi.",)


@pytest.mark.parametrize("radio", [
    None, [], "x", {"guard": "x"}, {"guard": {"headline": 7}}, {"guard": {}},
    {"nonsense": {"headline": "x"}}])
def test_a_run_of_before_or_a_damaged_record_adds_nothing(config, radio):
    run = a_run()
    old = build(config, run)
    assert build(config, {**run, "stats": {**run["stats"], "radio": radio}}) == old
    assert old.radio == ()


def test_odd_lists_in_a_record_cost_only_themselves(config):
    r = build(config, _noted(rollcall=_rec(missing=7, missing_n=10**400, level=[]),
                             doors=_rec(doors={"a": 1}, why=5)))
    assert [n.lines for n in r.radio] == [(), ()]


@pytest.mark.parametrize("tags, why", [
    (["host-missing"], ""), (["host-missing", "heard-on-wifi"], "heard on Wi-Fi"),
    (["host-missing", "own-hotspot"], "opened a hotspot")])
def test_a_device_that_is_gone_says_what_the_radio_knows(config, tags, why):
    gone = {"module": "baseline", "type": "change_host_missing", "severity": "info",
            "target": "192.0.2.44", "title": "Host did not respond: 192.0.2.44 (hall lamp)",
            "detail": "", "tags": ["change", *tags]}
    run = a_run(findings=[gone])
    change, = [c for c in build(config, run).changes.items if c.kind == "gone"]
    assert (change.title, change.where, change.why) == ("hall lamp", "192.0.2.44", why)


def test_an_own_hotspot_is_called_after_its_device(config):
    run = a_run(findings=[{**_tagged("own_device_hotspot", "radio", "doors", "wireless",
                                     "own_network", target="02:00:00:00:40:01")}])
    run["assets"].append({"ip": "02:00:00:00:40:01", "kind": "wifi_ap", "ssid": "lamp-1234",
                          "extra": {"hotspot_of": "hall lamp"}})
    line, = build(config, run).issues
    assert line.where == "hall lamp"
