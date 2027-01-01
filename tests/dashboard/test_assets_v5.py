# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The device inventory: one row per device, hosts apart from radios and sensors, and an
asset page that shows what is stored about the device."""
from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from core.config import Config
from core.hostdisc import METHOD_LABELS
from dashboard import asset_view
from dashboard import assets as assets_mod
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from reporting import risk

PW = "correct-horse-battery-staple"
PW_HASH = hash_password(PW)
M1, M2, M3 = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"


@pytest.fixture
def env(tmp_path):
    cfg = Config(root=tmp_path)
    for d in (cfg.results_dir, cfg.reports_dir, cfg.captures_dir, tmp_path / "workflows"):
        Path(d).mkdir(parents=True, exist_ok=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "quick_recon: { steps: [red.recon_nmap] }\n", encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=PW_HASH, secret="fixed-test-secret-0123456789", readonly=False,
                    path=tmp_path / "data" / "dashboard.json")
    client = TestClient(create_app(cfg, dc))
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', client.get("/login").text).group(1)
    assert client.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
                       follow_redirects=False).status_code == 303
    return cfg, client


def seed(cfg, day, assets, findings=(), target="10.0.0.0/24", stats=None):
    run_id, started = f"run-{day}", f"2026-01-{day:02d}T00:00:00Z"
    (cfg.results_dir / f"{run_id}.json").write_text(json.dumps({
        "schema_version": 1, "run_id": run_id, "workflow": "quick_recon", "target": target,
        "started_at": started, "finished_at": started, "assets": list(assets),
        "findings": list(findings), "stats": stats or {}}), encoding="utf-8")
    return run_id


def host(ip, mac="", ports=(), **over):
    return {"ip": ip, "alive": True, "mac": mac, "kind": "host",
            "open_ports": [p["port"] if isinstance(p, dict) else p for p in ports],
            "ports": [p if isinstance(p, dict) else
                      {"port": p, "proto": "tcp", "state": "open", "banner": ""} for p in ports],
            "device_reasoning": "x", "discovered_by": ["arp-sweep"], **over}


def finding(target, title, severity="low", type="exposure", module="red.detect", **over):
    return {"module": module, "type": type, "severity": severity, "target": target,
            "title": title, "detail": "", "evidence": "", "tags": [], **over}


# --- one row per device --------------------------------------------------------
def test_a_sighting_without_a_mac_joins_the_device_at_that_address(env):
    cfg, _ = env
    seed(cfg, 1, [host("10.0.0.5", "", [22])])
    seed(cfg, 2, [host("10.0.0.5", M1.upper(), [22, 80])])
    seed(cfg, 3, [host("10.0.0.7", M1, [80])])
    (row,) = assets_mod.compute(cfg)
    assert row["key"] == row["mac"] == M1 and row["ip"] == "10.0.0.7"      # newest wins
    assert row["ips"] == ["10.0.0.5", "10.0.0.7"] and row["times_seen"] == 3
    assert row["current_ports"] == [80] and row["earlier_ports"] == [22]
    assert row["first_seen"] < row["last_seen"]


def test_an_address_without_mac_goes_to_whoever_held_it_then(env):
    cfg, _ = env
    seed(cfg, 1, [host("10.0.0.5", M1)])
    seed(cfg, 2, [host("10.0.0.5", "", [23])])
    seed(cfg, 8, [host("10.0.0.40", M3)])
    seed(cfg, 9, [host("10.0.0.5", M2)])
    rows = {r["mac"]: r for r in assets_mod.compute(cfg)}
    assert set(rows) == {M1, M2, M3}
    assert rows[M1]["open_ports"] == [23] and rows[M2]["open_ports"] == []


def test_a_repeater_mac_does_not_merge_two_devices(env):
    cfg, _ = env
    seed(cfg, 1, [host("10.0.0.5", M1, [22]), host("10.0.0.6", M1, [80])])
    assert [r["ip"] for r in assets_mod.compute(cfg)] == ["10.0.0.5", "10.0.0.6"]


def test_only_real_hosts_of_the_network_are_listed_in_numeric_order(env):
    cfg, client = env
    ghosts = [{"ip": f"10.0.0.{i}", "alive": True, "open_ports": []} for i in range(100, 120)]
    seed(cfg, 1, [host("10.0.0.10", M1), host("10.0.0.9", M2), host("10.0.0.100", M3),
                  host("10.0.0.255", "02:00:00:00:00:ff"), host("203.0.113.7", "", [443]),
                  *ghosts[1:],
                  {"ip": "02:00:00:00:00:a1", "kind": "wifi_ap", "alive": True, "ssid": "lab"},
                  {"ip": "esp:/dev/ttyX", "kind": "esp_sensor", "alive": True}])
    inv = assets_mod.build(cfg)
    assert [h["ip"] for h in inv["hosts"]] == ["10.0.0.9", "10.0.0.10", "10.0.0.100"]
    assert [w["key"] for w in inv["wireless"]] == ["02:00:00:00:00:a1"]
    assert [s["key"] for s in inv["sensors"]] == ["esp:/dev/ttyX"]
    page = client.get("/assets").text
    assert page.count('<li class="dev ') == 3
    tabs = re.findall(r'<a href="(/assets[^"]*)"[^>]*>.*?<span class="n">(\d+)</span>', page)
    assert tabs == [("/assets", "3"), ("/assets?view=wifi", "1"), ("/assets?view=sensors", "1")]
    assert "lab" in client.get("/assets?view=wifi").text
    assert "/dev/ttyX" in client.get("/assets?view=sensors").text
    assert client.get("/assets?view=<x>").text.count('<li class="dev ') == 3
    overview = client.get("/").text
    assert '<b>3</b><span>devices</span>' in overview


def test_an_unscanned_newer_sighting_keeps_the_last_port_scan(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, [22])])
    seed(cfg, 2, [host("10.0.0.5", M1, device_reasoning="")],
         stats={"recon": {"ports": "top-100 ports", "hosts_port_scanned": 0}})
    (row,) = assets_mod.compute(cfg)
    assert row["current_ports"] == [22] and row["scan"]["run_id"] == "run-1"
    assert row["last_seen"].startswith("2026-01-02") and row["latest_run"] == "run-1"
    # a newer scan that found nothing open replaces it
    seed(cfg, 3, [host("10.0.0.5", M1)], stats={"recon": {
        "ports": "top-100 ports", "hosts_port_scanned": 1}})
    (row,) = assets_mod.compute(cfg)
    assert row["current_ports"] == [] and row["earlier_ports"] == [22]
    assert "No open port was found" in client.get(row["href"]).text


def heard(ip, ports=(), module="passive_intel", **over):
    """A host a sensor only overheard."""
    return {"ip": ip, "alive": True, "mac": "", "kind": "host", "open_ports": list(ports),
            "ports": [{"port": p, "proto": "tcp", "state": "open"} for p in ports],
            "extra": {"observed_by": module}, "discovered_by": ["passive"], **over}


RECON = {"recon": {"ports": "top-100 ports", "hosts_port_scanned": 5}}


def test_what_was_only_heard_adds_to_the_port_scan_and_never_replaces_it(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, [22, 80])], stats=RECON)
    seed(cfg, 2, [heard("10.0.0.5", [80, 445])], [
        finding("10.0.0.5", "Attack seen", "critical", module="blue.ids_monitor", type="ids_alert")])
    (row,) = assets_mod.compute(cfg)
    assert [(s["port"], s["heard"]) for s in row["services"]] == [(22, False), (80, False), (445, True)]
    assert row["scan"]["run_id"] == "run-1" and not row["earlier_ports"]
    # an alert since the port scan is news, not history
    assert row["current_worst"] == "critical" and row["earlier_findings"] == []
    text = client.get(row["href"]).text
    assert "Marked \u201cheard\u201d" in text and text.count('tag-heard">heard</span>') == 1
    # a device nobody has scanned yet says so instead of naming a port scan
    seed(cfg, 3, [heard("10.0.0.6", [443])])
    text = client.get("/assets/10.0.0.6").text
    assert "No scan has checked the ports of this device yet" in text
    assert "From the port scan of" not in text and "443/tcp" in text
    assert "heard only, not scanned yet" in client.get("/assets").text


def work(ports="top-100 ports", *modules):
    """What a scan records of its work: the ports it covered and the steps that ran."""
    return {"recon": {"ports": ports, "techniques": ["SYN"], "hosts_port_scanned": 5},
            "steps": [{"module": m, "status": "ran"} for m in ("red.recon_nmap", *modules)]}


DEEP = work("all 65535 ports", "red.detect", "blue.vuln_match")
ADMIN = finding("10.0.0.5", "Admin page without a password", "high", tags=["port:34727"])


def test_a_quick_scan_does_not_close_what_only_a_deep_one_checks(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, [80, 34727])], [
        ADMIN, finding("10.0.0.5", "A certificate", "info", type="tls_cert", tags=["port:34727"])], stats=DEEP)
    seed(cfg, 2, [host("10.0.0.7", M1, [80])], stats=work())         # it has a new address
    (row,) = assets_mod.compute(cfg)
    assert [(s["port"], s["unchecked"][:10]) for s in row["services"]] == [
        (80, ""), (34727, "2026-01-01")]
    assert [f["title"] for f in row["findings"]] == [ADMIN["title"]] and row["earlier_ports"] == []
    assert row["current_worst"] == "high"
    assert [f["title"] for f in row["earlier_findings"]] == ["A certificate"]     # no news now
    text = client.get(row["href"]).text
    assert "not checked since <time" in text and "not checked again since" in text
    # the next deep scan looks at that port again, and finds it closed
    seed(cfg, 3, [host("10.0.0.7", M1, [80])], stats=DEEP)
    (row,) = assets_mod.compute(cfg)
    assert [s["port"] for s in row["services"]] == [80] and row["earlier_ports"] == [34727]
    assert row["findings"] == [] and row["current_worst"] == "info"
    assert {f["title"]: f["gone_at"][:10] for f in row["earlier_findings"]} == {
        ADMIN["title"]: "2026-01-03", "A certificate": "2026-01-03"}
    text = client.get(row["href"]).text
    assert "gone by <time" in text and "not checked" not in text


def test_a_scan_that_does_not_say_what_it_checked_fixes_nothing(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, [80, 34727])], [ADMIN])
    seed(cfg, 2, [host("10.0.0.5", M1, [80])])                       # both from before v5
    (row,) = assets_mod.compute(cfg)
    assert row["earlier_ports"] == [34727] and row["findings"] == []
    assert [f["gone_at"] for f in row["earlier_findings"]] == [""]
    text = client.get(row["href"]).text
    assert "not necessarily fixed" in text and "gone by" not in text


def test_an_attack_chain_stands_as_long_as_what_it_rests_on(env):
    cfg, _ = env
    chain = finding("10.0.0.5", "Way in", "critical", type="way_in", module="correlate",
                    tags=["chain"], evidence="Chain: way in\n- red.detect|exposure|10.0.0.5|34727/tcp \u2014 x")
    seed(cfg, 1, [host("10.0.0.5", M1, [80, 34727])], [chain, ADMIN], stats=DEEP)
    seed(cfg, 2, [host("10.0.0.5", M1, [80])], stats=work())
    (row,) = assets_mod.compute(cfg)
    assert [f["title"] for f in row["findings"]] == ["Way in", ADMIN["title"]]
    seed(cfg, 3, [host("10.0.0.5", M1, [80])], stats=DEEP)
    (row,) = assets_mod.compute(cfg)
    assert row["findings"] == [] and len(row["earlier_findings"]) == 2


def test_a_cve_of_the_same_software_is_not_cured_by_other_data(env):
    cfg, _ = env
    web = {"port": 80, "proto": "tcp", "state": "open", "service": "http", "product": "Apache",
           "version": "2.4.49"}
    cve = finding("10.0.0.5", "CVE-2021-41773", "critical", type="vuln", module="blue.vuln_match",
                  tags=["vuln", "cve:CVE-2021-41773", "port:80"])
    seed(cfg, 1, [host("10.0.0.5", M1, [web])], [cve], stats=DEEP)
    seed(cfg, 2, [host("10.0.0.5", M1, [web])], stats=DEEP)          # the CVE data shrank
    (row,) = assets_mod.compute(cfg)
    assert row["current_worst"] == "critical"
    seed(cfg, 3, [host("10.0.0.5", M1, [dict(web, version="2.4.62")])], stats=DEEP)
    (row,) = assets_mod.compute(cfg)
    assert row["findings"] == [] and row["earlier_findings"][0]["gone_at"].startswith("2026-01-03")


def test_a_port_scan_cut_short_says_so(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, [22])], stats={"recon": {
        "ports": "all ports", "hosts_port_scanned": 1, "sweep_timed_out": ["10.0.0.5"]}})
    (row,) = assets_mod.compute(cfg)
    assert row["scan"]["partial"] and "did not get to the end" in client.get(row["href"]).text
    seed(cfg, 2, [host("10.0.0.5", M1, [22])], stats=RECON)
    (row,) = assets_mod.compute(cfg)
    assert not row["scan"]["partial"]
    assert "did not get to the end" not in client.get(row["href"]).text


def test_a_message_number_is_no_port_and_one_port_is_listed_once(env):
    cfg, _ = env
    mdns = {"port": 5353, "proto": "udp", "state": "open", "service": "mdns", "banner": ""}
    seed(cfg, 1, [host("10.0.0.5", M1, [mdns])], [
        finding("10.0.0.5", "Open service 5353/udp (mdns)", "info", type="open_service")])
    seed(cfg, 2, [host("10.0.0.5", M1, [{**mdns, "service": "zeroconf"},
                                        {"port": 3, "proto": "icmp", "state": "open"}])],
         [finding("10.0.0.5", "Open service 5353/udp (zeroconf)", "info", type="open_service")])
    (row,) = assets_mod.compute(cfg)
    assert [(s["port"], s["service"]) for s in row["services"]] == [(5353, "zeroconf")]
    assert row["current_ports"] == row["open_ports"] == [5353]
    assert len(row["findings"]) == 1 and not row["earlier_findings"]


@pytest.mark.parametrize("over, stats, counts", [
    ({}, RECON, True), ({}, {}, True),                       # an old run recorded no more
    ({"finished_at": None}, RECON, False),                   # still running
    ({}, {**RECON, "status": "stopped"}, False),
    ({}, {"steps": [{"module": "blue.passive_intel", "status": "ran"}]}, False)])
def test_which_runs_can_tell_that_a_device_is_gone(env, over, stats, counts):
    cfg, _ = env
    path = cfg.results_dir / f"{seed(cfg, 1, [host('10.0.0.5', M1, [22])], stats=stats)}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **over}))
    scans = assets_mod.build(cfg)["scans"]
    assert [s["networks"] for s in scans] == ([["10.0.0.0/24"]] if counts else [])


def test_a_run_that_only_listened_makes_nobody_absent(env):
    cfg, client = env
    seed(cfg, 1, [host(f"10.0.0.{i}", f"02:00:00:00:00:{i:02x}", [22]) for i in range(1, 5)])
    seed(cfg, 2, [heard("10.0.0.1", [53]), heard("10.0.0.2")])
    assert [s["run_id"] for s in assets_mod.build(cfg)["scans"]] == ["run-1"]
    assert client.get("/assets").text.count("Here when last checked") == 4


@pytest.mark.parametrize("workflow", ["quick_recon", "recheck"])
def test_a_scan_of_one_device_makes_no_other_absent_whatever_scope_was_declared(env, workflow):
    cfg, client = env
    four = [host(f"10.0.0.{i}", f"02:00:00:00:00:{i:02x}", [22]) for i in range(1, 5)]
    seed(cfg, 1, four)
    run = cfg.results_dir / f"{seed(cfg, 2, four[:1], target='10.0.0.1', stats={**RECON, 'scope': ['10.0.0.0/24']})}.json"
    run.write_text(json.dumps({**json.loads(run.read_text()), "workflow": workflow}))
    assert [s["networks"] for s in assets_mod.build(cfg)["scans"]] == [
        ["10.0.0.1/32"], ["10.0.0.0/24"]]
    assert client.get("/assets").text.count("Here when last checked") == 4


def test_a_scan_that_was_stopped_is_not_said_to_have_found_them_all(env):
    """It got to one of four devices, and the pages said "in the last scan" of each of them."""
    cfg, client = env
    four = [host(f"10.0.0.{i}", f"02:00:00:00:00:{i:02x}", [22]) for i in range(1, 5)]
    seed(cfg, 1, four)
    seed(cfg, 2, four[:1], stats={**RECON, "status": "stopped"})
    pages = [client.get(url).text for url in ("/", "/assets", f"/assets/{M2}")]
    assert "4 here when last checked" in pages[0] and pages[1].count("Here when last checked") == 4
    assert "</i>not here when last checked</span>" in pages[1] and "· here when last checked" in pages[2]
    assert not any("in the last scan" in page.lower() for page in pages)


# --- the router ----------------------------------------------------------------
def test_the_router_is_the_one_the_scan_recorded(env):
    """Its maker is unknown and it tells nothing about itself. The report and the map called it
    the router; here it was an "Unidentified device"."""
    cfg, client = env
    def titles():
        return {d["ip"]: d["title"] for g in asset_view.page(assets_mod.build(cfg))["groups"] for d in g["devices"]}
    first, second = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
    seed(cfg, 1, [host("10.0.0.1", device_reasoning="")], stats={**RECON, "network": {"gateway": "10.0.0.1"}})
    assert titles() == {"10.0.0.1": "Router"}, "also when its hardware address was not read"
    two = [host("10.0.0.1", first, device_reasoning=""), host("10.0.0.2", second, device_reasoning="")]
    seed(cfg, 1, two, stats={**RECON, "network": {"gateway": "10.0.0.1"}})
    assert titles() == {"10.0.0.1": "Router", "10.0.0.2": "Unidentified device"}
    assert "Nothing it said shows what it is" not in client.get(f"/assets/{first}").text
    seed(cfg, 2, [heard("10.0.0.9", mac=first), heard("10.0.0.2")])      # only listened: it takes nothing back
    assert titles()["10.0.0.9"] == "Router"
    seed(cfg, 3, two, stats={**RECON, "network": {"gateway": "10.0.0.2"}})      # another router was put in
    assert titles() == {"10.0.0.1": "Unidentified device", "10.0.0.2": "Router"}


def test_the_wifi_of_the_router_is_the_routers(env):
    """In the report an open Wi-Fi of the owner counts for the router. Here it counted for no
    device, because the radio has an address of its own: "0 need a look"."""
    cfg, client = env
    radio, theirs = "02:00:00:00:77:01", "02:00:00:00:78:01"
    def wifi(target, *tags):
        return finding(target, "Open Wi-Fi network: home", "medium", "wifi_open", "red.wifi_scan", tags=["wireless", *tags])
    def scan(day, found, *modules):
        hosts = [host("10.0.0.1", M1, [53]), host("10.0.0.2", M2, [22]),
                 {"ip": radio, "mac": radio, "kind": "wifi_ap", "alive": True, "ssid": "home",
                  "encryption": "OPEN" if found else "WPA2"}]
        return seed(cfg, day, hosts, found, stats={**RECON, "network": {"gateway": "10.0.0.1"}, "steps": [
            {"module": m, "status": "ran"} for m in ("red.recon_nmap", *modules)]})
    def router():
        return next(r for r in assets_mod.compute(cfg) if r["ip"] == "10.0.0.1")
    run = scan(1, [wifi(radio, "own_network"), wifi(theirs), finding("10.0.0.1", "Old", "low")], "red.wifi_scan")
    graded = risk.grade_run(json.loads((cfg.results_dir / f"{run}.json").read_text()))["hosts"]
    assert [f["title"] for f in router()["findings"]] == ["Open Wi-Fi network: home", "Old"]
    assert len(graded["10.0.0.1"]["findings"]) == 2 and router()["current_worst"] == "medium"
    page = client.get("/").text
    assert "<b>1</b><span>needs a look</span>" in page and "Open Wi-Fi network: home</small>" in page
    assert 'aria-label="2 open findings"' in page, "each counts once"
    [ap] = assets_mod.build(cfg)["wireless"]
    assert ap["current_worst"] == "medium", "the access point keeps it on its own page"

    scan(2, [])                                      # nobody looked at the Wi-Fi
    assert router()["current_worst"] == "medium"
    scan(3, [], "red.wifi_scan")
    assert "Open Wi-Fi network: home" not in [f["title"] for f in router()["findings"]]


RADIO, RADIO_2 = "02:00:00:00:77:01", "02:00:00:00:77:02"


def wifi_scan(cfg, day, *networks, full=False):
    """What a Wi-Fi scan leaves about the `networks` it heard: (radio, encryption, whose). One
    it does not know to be the owner's is listed and not assessed. A `full` scan lists the
    router as well."""
    seed(cfg, day, [*[host("10.0.0.1", M1, [53])] * full, *(
        {"ip": mac, "mac": mac, "kind": "wifi_ap", "alive": True, "ssid": "home",
         "encryption": encryption, "extra": {"network": whose}} for mac, encryption, whose in networks)],
        [finding(mac, "Open Wi-Fi network: home", "medium", "wifi_open", "red.wifi_scan",
                 tags=["wireless", "own_network"])
         for mac, encryption, whose in networks if (encryption, whose) == ("OPEN", "own")],
        target="10.0.0.0/24" if full else "",
        stats={**({**RECON, "network": {"gateway": "10.0.0.1"}} if full else {}), "steps": [
            {"module": m, "status": "ran"} for m in ["red.recon_nmap"] * full + ["red.wifi_scan"]]})


def test_an_open_wifi_counts_until_a_scan_hears_that_it_is_safe(env):
    """A Wi-Fi scan by itself does not list the router. So it could not end an "Open Wi-Fi", and
    the router needed a look for good after the repair; nor did one count that it found."""
    cfg, client = env
    OPEN, SAFE, UNREAD, OPEN_2, SAFE_2 = (
        (radio, encryption, "own") for radio, encryption in (
            (RADIO, "OPEN"), (RADIO, "WPA2"), (RADIO, ""), (RADIO_2, "OPEN"), (RADIO_2, "WPA2")))
    THEIRS, THEIRS_SAFE = ((RADIO, e, "neighbour") for e in ("OPEN", "WPA2"))   # so it thought
    # a full scan, Wi-Fi scans after it: the days of the reports that count, and of the all-clear
    for full, later, count, clear in (
            ([OPEN], [[SAFE]], [], [2]),
            ([OPEN], [[THEIRS_SAFE]], [], [2]),
            ([OPEN], [[THEIRS]], [1], []),
            ([OPEN], [[]], [1], []),                       # out of range is not repaired
            ([OPEN], [[UNREAD]], [1], []),
            ([OPEN], [[OPEN]], [2], []),
            ([OPEN], [[SAFE], [OPEN]], [3], []),
            ([OPEN], [[SAFE], [THEIRS]], [1], []),
            ([SAFE], [[OPEN]], [2], []),
            ([SAFE], [[OPEN], [SAFE]], [], [3]),
            ([SAFE], [[OPEN_2]], [], []),                  # of a device that no scan knows
            ([OPEN, OPEN_2], [], [1, 1], []),              # two, as in the report
            ([OPEN, OPEN_2], [[OPEN, SAFE_2]], [2], [2])):
        for file in cfg.results_dir.iterdir():
            file.unlink()
        wifi_scan(cfg, 1, *full, full=True)
        for day, networks in enumerate(later, 2):
            wifi_scan(cfg, day, *networks)
        (row,) = assets_mod.compute(cfg)
        case = f"{full}, then {later}"
        assert [int(f["started_at"][8:10]) for f in row["findings"]] == count, case
        assert [int(f["gone_at"][8:10]) for f in row["earlier_findings"]] == clear, case
        assert row["current_worst"] == ("medium" if count else "info"), case
        assert row["worst"] == ("medium" if count or clear else "info"), case
        assert not any(f["unchecked"] for f in row["findings"]), case
    assert "<b>1</b><span>needs a look</span>" in client.get("/").text
    pages = [client.get(f"/assets/{radio}").text for radio in (RADIO, RADIO_2)]
    assert ["gone by" in page for page in pages] == [False, True]

    def reported():
        (row,) = assets_mod.compute(cfg)
        return [(int(f["started_at"][8:10]), f["unchecked"]) for f in row["findings"]]
    seed(cfg, 3, [host("10.0.0.1", M1, [53])], stats={      # a scan that did not look at the Wi-Fi
        **RECON, "steps": [{"module": "red.recon_nmap", "status": "ran"}]})
    assert reported() == [(2, True)]
    wifi_scan(cfg, 4, OPEN)
    assert reported() == [(4, False)]
    seed(cfg, 5, [{"ip": RADIO, "kind": "wifi_ap", "alive": True, "encryption": "OPEN", "extra": {"wps": "locked"}}],
         [finding(RADIO, "WPS enabled: home (locked)", "info", "wifi_wps", "red.wifi_scan", tags=["wireless", "own_network"])],
         target="", stats={"steps": [{"module": "red.wifi_scan", "status": "ran"}]})
    assert reported() == [(4, False), (5, False)], "a note is news until the next scan"


def test_an_access_point_is_what_said_so(env):
    cfg, _ = env
    def radio(mac, kind, **over):
        return {"ip": mac, "mac": mac, "kind": kind, "alive": True, **over}
    seed(cfg, 1, [radio(M1, "wifi_client"), radio(M2, "wifi_ap", ssid="home", channel="6"),
                  radio(M3, "wifi_ap")])
    seed(cfg, 2, [radio(M1, "wifi_ap"), radio(M2, "wifi_client"), radio(M3, "wifi_ap")])
    kinds = {r["key"]: (r["kind"], r["label"]) for r in assets_mod.build(cfg)["wireless"]}
    assert kinds == {M1: ("wifi_client", "Wi-Fi client"), M2: ("wifi_ap", "Wi-Fi access point"),
                     M3: ("wifi_ap", "Wi-Fi access point")}


def test_odd_values_cost_no_device(env):
    cfg, client = env
    odd = [host("10.0.0.5", M1, [{"port": None, "proto": 5}, {"port": "80", "proto": "tcp"}],
                hostname=["x"], names=7, extra=[1], discovered_by="arp"),
           host("10.0.0.6", "\udce9\udce9", [22], vendor={"a": 1}, extra={"identity": {"names": 3}}),
           host("10.0.0.7", None, [22], extra={"wifi": "yes", "passive": {"names": [None, {}, 4]}})]
    seed(cfg, 1, odd, [finding("10.0.0.5", None, None, tags=None), "x",
                       finding(None, "Nobody's", "high")], stats={"recon": 5, "network": []})
    assert {r["ip"] for r in assets_mod.compute(cfg)} == {"10.0.0.5", "10.0.0.6", "10.0.0.7"}
    assert client.get("/assets").status_code == 200
    for r in assets_mod.compute(cfg):
        assert client.get(r["href"]).status_code == 200, r["href"]


# --- the asset page --------------------------------------------------------------
def test_the_page_shows_what_is_known_about_the_host(env):
    cfg, client = env
    asset = host("10.0.0.5", M1, hostname="nas.example", vendor="Acme", os_guess="Linux 6",
                 device_type="Storage", device_confidence="high", device_reasoning="names itself",
                 ports=[
                     {"port": 80, "proto": "tcp", "state": "open", "service": "http",
                      "product": "lighttpd", "version": "1.4.76", "banner": "x"},
                     {"port": 53, "proto": "udp", "state": "open", "service": "domain", "banner": ""}],
                 extra={"identity": {"names": [{"name": "NASBOX", "source": "netbios"}]}})
    seed(cfg, 1, [host("10.0.0.5", M1)], [finding("10.0.0.5", "Old weakness", "high"),
                                          finding("10.0.0.5", "Same thing", "low")])
    seed(cfg, 2, [asset], [finding("10.0.0.5", "Same thing", "medium", detail="<b>why</b>"),
                           finding("10.0.0.5", "skipped x", type="skipped", module="red.vhost_enum"),
                           finding("10.0.0.5", "New host", type="change_new_host"),
                           finding("10.0.0.6", "Elsewhere", "high")])
    page = client.get(f"/assets/{M1}")
    assert page.status_code == 200
    text = page.text
    for shown in ("nas.example", "NASBOX", "netbios", "Acme", "Linux 6", "Storage", "Names itself",
                  "80/tcp", "53/udp", "lighttpd 1.4.76", METHOD_LABELS["arp-sweep"], "Same thing",
                  "&lt;b&gt;why&lt;/b&gt;"):
        assert shown in text, shown
    for hidden in ("skipped x", "New host", "Elsewhere", "<b>why</b>"):
        assert hidden not in text, hidden
    (row,) = [r for r in assets_mod.compute(cfg) if r["mac"] == M1]
    assert [f["severity"] for f in row["findings"]] == ["medium"]      # the newest wording
    assert row["current_worst"] == "medium" and row["worst"] == "high"
    assert [f["title"] for f in row["earlier_findings"]] == ["Old weakness"]
    assert "not necessarily fixed" in text and "gone by" in text


def test_the_device_page_names_checks_as_the_report_does_and_hides_an_empty_column(env):
    cfg, client = env
    port = {"port": 80, "proto": "tcp", "state": "open", "service": "http", "banner": ""}
    for day, known in ((1, {}), (2, {"product": "nginx", "version": "1.2"})):
        seed(cfg, day, [host("10.0.0.5", M1, ports=[{**port, **known}])],
             [finding("10.0.0.5", "http open", "low", module="red.recon_nmap")])
        body = client.get(f"/assets/{M1}").text
        assert ("Software and version" in body) is bool(known)
        assert "Network scan (nmap)" in body and ">red.recon_nmap<" not in body


def test_links_work_for_every_kind_of_asset(env):
    cfg, client = env
    AP = "02:00:00:00:0a:02"
    seed(cfg, 1, [host("10.0.0.5", M1, [80]),
                  {"ip": "esp:/dev/ttyACM0", "kind": "esp_sensor", "alive": True,
                   "hostname": "Detector", "extra": {"mode": "scan", "frames_seen": 12}},
                  {"ip": M1.upper(), "kind": "wifi_client", "alive": True, "signal": "-40"},
                  {"ip": AP, "kind": "wifi_ap", "alive": True, "ssid": "lab<net>"}],
         [finding(AP, "Open network", "medium", type="wifi_open", module="red.wifi_scan")])
    listing = "".join(client.get("/assets" + v).text for v in ("", "?view=wifi", "?view=sensors"))
    links = set(re.findall(r'href="(/assets/[^"]+)"', listing))
    assert len(links) == 3 and "/assets/esp:/dev/ttyACM0" in links
    for link in links:
        assert client.get(link).status_code == 200, link
    sensor = client.get("/assets/esp:/dev/ttyACM0").text
    assert "Detector" in sensor and "Frames seen" in sensor
    assert "Open network" in client.get(f"/assets/{AP}").text
    # a host and its own radio are one device: listed once, with the radio on its page
    page = client.get(f"/assets/{M1}").text
    assert "Heard on Wi-Fi as:" in page and f'href="/assets/wifi/{M1.upper()}"' in page
    assert f'This is the Wi-Fi radio of <a href="/assets/{M1}">' in client.get(
        f"/assets/wifi/{M1.upper()}").text


def test_an_address_finds_its_device_and_an_unknown_one_is_404(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1)])
    seed(cfg, 2, [host("10.0.0.6", M1)])
    for key in (M1, M1.upper(), "10.0.0.6", "10.0.0.5"):
        assert "10.0.0.6" in client.get(f"/assets/{key}").text, key
    r = client.get("/assets/<script>x")
    assert r.status_code == 404 and "<script>x" not in r.text
    assert TestClient(client.app).get(f"/assets/{M1}", follow_redirects=False).status_code == 303


def test_the_run_list_counts_hosts_like_the_schema(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1), {"ip": M2, "kind": "wifi_client", "alive": True}],
         stats={"hosts_up": 2})                                  # an old file's inflated number
    assert '<td class="col-opt">1</td>' in client.get("/runs").text


def test_an_odd_run_file_does_not_empty_the_page(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1)])
    seed(cfg, 2, [None, 7, {"ip": 5}, {"ip": M2, "kind": "wifi_ap", "extra": "x"},
                  {"ip": "10.0.0.8", "alive": True, "ports": "x", "open_ports": ["y", 22],
                   "extra": [1]}], [None, {"target": None}])
    (cfg.results_dir / "broken.json").write_text("{", encoding="utf-8")
    assert client.get("/assets").status_code == 200
    assert {h["ip"] for h in assets_mod.compute(cfg)} >= {"10.0.0.5"}


# --- the same thing never twice --------------------------------------------------
def test_the_appliance_is_one_row_whatever_address_it_had(env, monkeypatch):
    """It cannot see its own MAC, so each of its addresses used to be a device of its own."""
    cfg, client = env
    around = [host("10.0.0.1", M1, [80]), host("10.0.0.2", M2, [22]), host("10.0.0.3", M3, [22])]
    seed(cfg, 1, [*around, host("10.0.0.99", "", [22, 8000])])
    seed(cfg, 2, [*around, host("10.0.0.80", "", [22, 8000])])
    seed(cfg, 3, [host("127.0.0.1", "", [8000])], target="127.0.0.1")
    seed(cfg, 4, [*around, host("10.0.0.99", "02:00:00:00:00:09", [445])])   # someone else now
    rows = {r["key"]: r for r in assets_mod.compute(cfg)}
    assert set(rows) == {assets_mod.SELF, M1, M2, M3, "02:00:00:00:00:09"}
    me = rows[assets_mod.SELF]
    assert me["is_self"] and me["times_seen"] == 3 and me["href"] == "/assets/self"
    assert set(me["ips"]) == {"10.0.0.80", "10.0.0.99", "127.0.0.1"}
    assert rows["02:00:00:00:00:09"]["open_ports"] == [445] and not rows[M1]["is_self"]
    monkeypatch.setattr("dashboard.app.scope_mod.local_ips", lambda: {"10.0.0.77", "fe80::1"})
    listing = client.get("/assets").text
    assert listing.count("This appliance") == 1 and "10.0.0.77" in listing
    assert "This appliance" in client.get("/assets/self").text


def test_a_device_seen_by_mac_then_only_by_address_stays_one(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.1", M1), host("10.0.0.2", M2), host("10.0.0.3", M3, [80])])
    seed(cfg, 2, [host("10.0.0.3", "", [80, 443])], target="10.0.0.3")       # one host, no MAC
    rows = assets_mod.compute(cfg)
    assert [(r["key"], r["ip"]) for r in rows] == [(M1, "10.0.0.1"), (M2, "10.0.0.2"), (M3, "10.0.0.3")]
    assert rows[2]["open_ports"] == [80, 443]
    assert client.get("/assets").text.count('<li class="dev ') == 3


def test_a_vague_newer_type_does_not_replace_a_specific_one(env):
    cfg, _ = env
    seed(cfg, 1, [host("10.0.0.5", M1, device_type="Printer", device_confidence="high")])
    seed(cfg, 2, [host("10.0.0.5", M1, device_type="Specialized device", device_confidence="low")])
    (row,) = assets_mod.compute(cfg)
    assert (row["device_type"], row["device_confidence"]) == ("Printer", "high")
    seed(cfg, 3, [host("10.0.0.5", M1, device_type="IP camera", device_confidence="medium")])
    assert assets_mod.compute(cfg)[0]["device_type"] == "IP camera"          # newest of two


def test_an_old_guess_does_not_replace_a_newer_impression(env):
    """nmap calls ESP modules webcams; "Host" on the other hand says nothing at all."""
    cfg, client = env
    guess = "nmap OS fingerprint classified this device as 'webcam'"
    seed(cfg, 1, [host("10.0.0.5", M1, [6053], device_type="IP camera", device_reasoning=guess)])
    seed(cfg, 2, [host("10.0.0.5", M1, [6053], device_type="Specialized device")])
    (row,) = assets_mod.compute(cfg)
    assert row["device_type"] == "Specialized device"
    assert "Smart-home device" in client.get(row["href"]).text
    # ... nor does a newer guess replace what the device itself once said
    seed(cfg, 3, [host("10.0.0.7", M3, device_type="IoT device (ESPHome)",
                       device_reasoning="the device advertises ESPHome over mDNS")])
    seed(cfg, 4, [host("10.0.0.7", M3, device_type="IP camera", device_reasoning=guess)])
    assert {r["mac"]: r["device_type"] for r in assets_mod.compute(cfg)}[M3] == "IoT device (ESPHome)"
    seed(cfg, 3, [host("10.0.0.6", M2, device_type="IP camera", device_reasoning=guess)])
    seed(cfg, 4, [host("10.0.0.6", M2, device_type="Host")])
    assert {r["mac"]: r["device_type"] for r in assets_mod.compute(cfg)}[M2] == "IP camera"


def test_only_a_guessed_system_is_called_a_guess(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, os_guess="Linux 5.0 - 6.2", os_accuracy=96),
                  host("10.0.0.6", M2, os_guess="ESPHome 2026.6.5 (ESP32)", os_accuracy=None)])
    guessed, said = (client.get(f"/assets/{m}").text for m in (M1, M2))
    assert "Linux 5.0 - 6.2" in guessed and "(96% match)" in guessed
    assert "ESPHome 2026.6.5 (ESP32)" in said and "guess" not in said


def test_wifi_connection_and_overheard_names(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, extra={
        "wifi": {"role": "client", "ap": M2, "ssid": "lab<net>", "channel": "6", "signal": "-58"},
        "passive": {"names": ["old-style", {"name": "tablet", "source": "dhcp"}]}})])
    (row,) = assets_mod.compute(cfg)
    assert {(n["name"], n["source"]) for n in row["names"]} == {
        ("old-style", "heard on the network"), ("tablet", "dhcp")}
    page = client.get(row["href"]).text
    assert "network lab&lt;net&gt;, channel 6, signal -58 dBm" in page


# --- names given by the owner ----------------------------------------------------
def _csrf(client):
    client.get("/assets")
    return client.cookies.get("sentinel_csrf")


def test_naming_a_device(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, [80]), host("10.0.0.6", M2, [80])])
    def name(key, text, **form):
        return client.post("/assets/name", data={"key": key, "name": text, **form},
                           follow_redirects=False)
    assert name(M1, "Desk <b>").status_code == 403                    # no CSRF token
    token = _csrf(client)
    r = name(M1, "Desk <b>", csrf=token)
    assert r.status_code == 303 and r.headers["location"] == f"/assets/{M1}"
    for page in ("/assets", f"/assets/{M1}"):
        assert "Desk &lt;b&gt;" in client.get(page).text
    assert client.get("/assets").text.count("Desk &lt;b&gt;") >= 1
    seed(cfg, 2, [host("10.0.0.77", M1, [80])])                       # new address, same device
    assert "Desk &lt;b&gt;" in client.get(f"/assets/{M1}").text
    assert name("10.0.0.200", "Ghost", csrf=token).status_code == 404
    seed(cfg, 3, [host("10.0.0.77", M1, [80]), {"ip": "02:00:00:00:0A:09", "kind": "wifi_ap",
                                                "alive": True, "ssid": "next door"}])
    assert name("02:00:00:00:0A:09", "Mine", csrf=token).status_code == 404      # not a device
    assert name(M1, "", csrf=token).status_code == 303
    assert "Desk" not in client.get(f"/assets/{M1}").text


def test_names_need_a_login_and_a_writable_dashboard(env, monkeypatch):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1)])
    token = _csrf(client)
    client.cookies.delete("sentinel_session")
    r = client.post("/assets/name", data={"key": M1, "name": "x", "csrf": token},
                    follow_redirects=False)
    assert r.status_code in (302, 303, 307) and "/login" in r.headers["location"]
    from core import device_names
    assert device_names.load(cfg) == {}


def test_a_name_stays_with_its_device_when_its_mac_becomes_known(env):
    from core import device_names
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", "", [80]), host("10.0.0.6", M2, [80])])
    r = client.post("/assets/name", data={"key": "10.0.0.5", "name": "Hall lamp",
                                          "csrf": _csrf(client)}, follow_redirects=False)
    assert r.status_code == 303 and device_names.load(cfg) == {"10.0.0.5": "Hall lamp"}
    seed(cfg, 2, [host("10.0.0.5", M1, [80]), host("10.0.0.6", M2, [80])])
    assert "Hall lamp" in client.get(f"/assets/{M1}").text
    assert device_names.load(cfg) == {M1: "Hall lamp"}
    seed(cfg, 3, [host("10.0.0.9", M1, [80]), host("10.0.0.5", M3, [80])])    # a new lease
    assert "Hall lamp" in client.get(f"/assets/{M1}").text
    assert "Hall lamp" not in client.get(f"/assets/{M3}").text


def test_all_that_was_said_of_it_goes_along_when_its_mac_becomes_known(env, monkeypatch):
    """What it is one device with, and in the radar whether it counts and is asked more often."""
    from core import device_bonds
    from core.device_bonds import Bonds
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", "", [80]), host("10.0.0.6", M2, [80])])
    device_bonds.change(cfg, Bonds.bind, ["10.0.0.5", M3])
    device_bonds.change(cfg, Bonds.never, ["10.0.0.5", M2])
    told = []
    monkeypatch.setattr(client.app.state, "radio", SimpleNamespace(tell=lambda *a: told.append(a), running=False),
                        raising=False)
    client.get("/assets")
    assert told == [] and device_bonds.load(cfg).of(M3) == ("10.0.0.5", M3), "nothing has changed yet"
    seed(cfg, 2, [host("10.0.0.5", M1, [80]), host("10.0.0.6", M2, [80])])
    assert client.get("/assets").status_code == 200
    b = device_bonds.load(cfg)
    assert b.of(M3) == (M1, M3) and not b.may([M1, M2]) and b.may([M1, M3])
    assert told == [("motion", "entries_moved", {"10.0.0.5": M1})]


def test_the_map_shows_the_device_in_the_scan_that_saw_it(env):
    cfg, client = env
    seed(cfg, 1, [host("10.0.0.5", M1, [80]), host("10.0.0.6", M2, [80])])
    seed(cfg, 2, [host("10.0.0.6", M2, [80])], stats=RECON)
    q = M1.replace(":", "%3A"), M2.replace(":", "%3A")
    gone, here = (client.get(f"/assets/{m}").text for m in (M1, M2))
    assert f'href="/topology?run=run-1&amp;device={q[0]}"' in gone
    assert f'href="/topology?device={q[1]}"' in here


def test_the_sensors_page_lists_what_it_detected(env):
    cfg, client = env
    sensor = {"ip": "esp:/dev/ttyACM0", "kind": "esp_sensor", "alive": True, "extra": {"busy": False}}
    seed(cfg, 1, [sensor, host("10.0.0.5", M1)], [
        finding(M2.upper(), "Deauth flood", "high", module="blue.esp_sensor", type="deauth_flood"),
        finding("esp:/dev/ttyACM0", "Port busy", "info", module="blue.esp_sensor", type="esp_sensor_busy"),
        finding("10.0.0.5", "Something else", "high")])
    (row,) = assets_mod.build(cfg)["sensors"]
    assert "Deauth flood" in [f["title"] for f in row["findings"]] and row["worst"] == "high"
    text = client.get(row["href"]).text
    assert "Reported by this sensor" in text and "Deauth flood" in text
    assert "Something else" not in text


def test_the_columns_of_a_device_row_fit_into_every_window_that_shows_them():
    """The last one was cut off in windows between 821 and 1333 pixels."""
    folder = Path(assets_mod.__file__).parent / "static" / "css"
    css, rest = (folder / "assets.css").read_text(encoding="utf-8"), []
    base = (folder / "sentinel.css").read_text(encoding="utf-8")
    assert ".sidebar{width:230px" in base and ".main{flex:1;min-width:0;padding:26px 28px" in base
    beside = 230 + 2 * 28 + 2                              # the menu, the margins, the card's border
    for block in re.finditer(r"@media \(max-width:(\d+)px\)\{\n(.*?)\n\}", css, re.S):
        rest += [(int(block[1]), m) for m in re.findall(r"^  \.dev\{(.*?)\}", block[2], re.S | re.M)]
    first = re.search(r"^\.dev\{(.*?)\}", css, re.S | re.M)[1]
    shapes = [(None, first), *sorted(rest, reverse=True)]
    assert [width for width, _ in shapes] == [None, 1340, 1140]
    for (_, rules), (smaller, _) in zip(shapes, shapes[1:]):
        columns = re.search(r"grid-template-columns:([^;}]+)", rules)[1]
        widths = [int(w) for w in re.findall(r"(?:minmax\(|\b)(\d+)px", columns)]
        needs = beside + 2 * 16 + sum(widths) + 16 * (len(widths) - 1)
        assert len(widths) >= 6 and needs <= smaller + 1, (columns, needs)
    # Beside the name in the last shape: "not here when last checked" in one line took its room.
    [seen] = re.findall(r"^  \.dev>\.dev-seen\{(.*?)\}", css, re.S | re.M)
    assert "max-width:112px" in seen and "nowrap" not in seen


def test_a_device_at_two_addresses_in_one_scan_is_shown_at_the_main_one(env):
    """A phone got a new address during the scan. The page showed the one it had left."""
    def at(ip, when, ports=()):
        return host(ip, M1, ports, extra={"discovery": {"first_seen_s": when}})
    cfg, _ = env
    pair = [at("10.0.0.7", 15.8), at("10.0.0.5", 7942.7, [46888])]
    admin = finding("10.0.0.5", "Admin page without a password", "high", tags=["port:46888"])
    for hosts in (pair, pair[::-1]):
        seed(cfg, 1, hosts, [admin], stats=DEEP)
        (row,) = assets_mod.compute(cfg)
        assert row["ip"] == "10.0.0.5" and row["ips"] == ["10.0.0.5", "10.0.0.7"]
        assert row["current_ports"] == [46888] and row["earlier_ports"] == []
        assert row["current_worst"] == "high", "its other address does not settle it"
    # without ports it is the address it got last
    seed(cfg, 1, [at("10.0.0.5", 9000.0), at("10.0.0.7", 15.8)])
    assert assets_mod.compute(cfg)[0]["ip"] == "10.0.0.5"


def test_an_unknown_signal_is_not_shown_as_one(env):
    cfg, client = env
    wifi = {"role": "client", "ap": M2, "ssid": "LabNet", "channel": "6", "signal": "-1"}
    seed(cfg, 1, [host("10.0.0.5", M1, extra={"wifi": wifi}),
                  {"ip": M3, "kind": "wifi_client", "alive": True, "signal": "-1"}])
    rows = {r["key"]: r for r in assets_mod.compute(cfg)}
    assert rows[M1]["on_wifi"]["signal"] == "" and rows[M1]["on_wifi"]["channel"] == "6"
    page = client.get(rows[M1]["href"]).text
    assert "channel 6" in page and "-1 dBm" not in page
    assert "-1 dBm" not in client.get(f"/assets/{M3}").text
