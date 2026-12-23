# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The report, the Topology page, the asset list and the overview are made from the same
scans. What one of them says about a device the others have to say too."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import time

import pytest
from starlette.testclient import TestClient

from core import device_names, scope
from core.config import Config
from core.device_kinds import short_name
from dashboard import asset_view, assets, overview, topology_data
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from reporting import history
from reporting import report_engine as eng

NET = "10.77.1."
RECON = {"recon": {"ports": "top-1000 ports", "techniques": ["SYN"], "hosts_alive": 3,
                   "hosts_port_scanned": 3}, "discovery": {"rounds": [{}]}}


def host(last, *ports, mac=None, **more):
    return {"ip": f"{NET}{last}", "mac": f"02:00:00:00:00:{last:02x}" if mac is None else mac,
            "alive": True, "kind": "host", "open_ports": list(ports), "discovered_by": ["arp-sweep"],
            "ports": [{"port": p, "proto": "tcp", "state": "open"} for p in ports], **more}


def scan(hosts, day=20, *, findings=(), finished=True, **stats):
    return {"schema_version": 1, "run_id": f"2026-12-{day}_10-00_quick-recon_made-up",
            "workflow": "quick_recon", "target": f"{NET}0/24",
            "started_at": f"2026-12-{day}T10:00:00Z",
            "finished_at": f"2026-12-{day}T10:20:00Z" if finished else None,
            "assets": list(hosts), "findings": list(findings), "stats": stats}


def open_port(last, port, service, severity):
    return {"finding_id": f"f-{last}-{port}", "module": "red.recon_nmap", "type": "open_service",
            "severity": severity, "target": f"{NET}{last}", "title": f"{service} ({port}/tcp) open",
            "detail": "", "evidence": f"{port}/tcp {service}", "tags": ["network", "open_service"],
            "timestamp": "2026-12-20T10:10:00Z"}


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "local_ips", lambda: set())
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    return cfg


def save(config, run):
    (config.results_dir / f"{run['run_id']}.json").write_text(json.dumps(run), encoding="utf-8")


def asset_page(config):
    inv = assets.build(config)
    return inv, asset_view.page(inv, now=dt.datetime(2026, 12, 21, 12, tzinfo=dt.timezone.utc),
                                names=device_names.load(config))


def pages(config, run):
    """``(cards, the report's map, Topology, Assets)``; the devices of each by the last
    number of their address."""
    save(config, run)
    report = eng.build_context(run, own_names=device_names.load(config))
    topo = topology_data.payload(config, run["run_id"], scope.local_ips())
    listed = [d for g in asset_page(config)[1]["groups"] for d in g["devices"]]

    def by_last(rows, key="ip"):
        return {int(r[key].rpartition(".")[2]): r for r in rows}
    rows = by_last(report["topology"]["fallback_rows"])
    return (by_last(report["hosts"], "target"), {**report["topology"], "rows": rows},
            {**topo, "rows": by_last(topo["hosts"] + topo["extra"])}, by_last(listed))


# --- what a device is called ------------------------------------------------ #
def test_a_device_has_one_name_everywhere(config):
    """Its host name before what it announces, the owner's name before both. A repeater
    puts its own hardware address on everything behind it, so a name kept under that
    address belongs to none of those, and the appliance never sees its own."""
    behind = "02:00:00:00:00:aa"
    run = scan([
        host(1), host(20, 80, hostname="esp-livingroom.lan", extra={
            "identity": {"names": [{"name": "Living room", "source": "mdns"}]}}),
        host(21, 80, mac=behind), host(22, 22, mac=behind), host(23, 443, mac=behind),
        host(24, 80, hostname="tab-7.lan"), host(99, 22, mac="", hostname="sentinel")])
    for key, name in {"self": "Pi in the hall", behind: "Repeater", f"{NET}22": "Hall lamp",
                      "02:00:00:00:00:18": "Sam's tablet"}.items():
        device_names.save(config, key, name)
    cards, drawn, topo, listed = pages(config, run)
    for last, name in {20: "esp-livingroom", 22: "Hall lamp", 24: "Sam's tablet",
                       99: "Pi in the hall"}.items():
        assert [short_name(cards[last]["names"][0]["name"]), drawn["rows"][last]["name"],
                topo["rows"][last]["name"], listed[last]["title"]] == [name] * 4
    for last in (21, 23):
        assert not cards[last]["names"] and not drawn["rows"][last]["name"]
        assert not topo["rows"][last]["named"] and "Repeater" not in listed[last]["title"]


def test_a_missing_device_is_named_by_the_scan_that_saw_it(config):
    """That one saw three devices behind the repeater, the newer one a single device."""
    behind = "02:00:00:00:00:aa"
    hosts = [host(1), *(host(n, 80, mac=behind) for n in (21, 22, 23))]
    save(config, scan(hosts, 20, **RECON))
    for key, name in {behind: "Repeater", f"{NET}22": "Hall lamp"}.items():
        device_names.save(config, key, name)
    _cards, _drawn, topo, _listed = pages(config, scan(hosts[:2], 21, **RECON))
    lamp, other = topo["changes"]["missing"]
    assert (lamp["name"], lamp["href"]) == ("Hall lamp", f"/assets/{NET}22")
    assert not other["named"] and other["href"] == f"/assets/{NET}23"


# --- which one is the router ------------------------------------------------ #
KNOWS_ITSELF = {"device_type": "Router / gateway", "device_confidence": "high",
                "device_reasoning": "it answers UPnP as an Internet gateway device"}
MAY_BE = {"device_type": "Router / DNS gateway", "device_confidence": "low",
          "device_reasoning": "DNS service open (53)"}


@pytest.mark.parametrize("hosts, recorded, router, card", [
    ([host(1), host(7, **KNOWS_ITSELF)], "1", 1, "Router"),
    ([host(1), host(7, **KNOWS_ITSELF)], "", 7, "Router / gateway"),
    ([host(1), host(7, 53, **MAY_BE)], "", 7, "Probably the router"),
    ([host(1), host(7)], "", 1, "Probably the router"),
    ([host(5), host(7)], "", 0, ""),
    ([host(7, 53, **MAY_BE), host(8)], "1", 1, None),
], ids=["recorded", "says so", "unsure", "first address", "none", "recorded but silent"])
def test_the_router_is_the_same_everywhere(config, hosts, recorded, router, card):
    """And whoever only assumes it says so. A recorded one that gave no answer is still the
    router; then no other device is taken for it."""
    run = scan(hosts, network={"gateway": recorded and NET + recorded, "scanner_ips": [f"{NET}99"]})
    cards, drawn, topo, _listed = pages(config, run)
    address = f"{NET}{router}" if router else ""
    assert topo["router"]["ip"] == address == (drawn["gateway_ip"] or "")
    guessed = card == "Probably the router"
    assert topo["router"]["assumed"] is (guessed or not router)
    assert drawn["gateway_assumed"] is guessed
    for last, h in cards.items():
        assert drawn["rows"][last]["device"] == (h["device"]["text"] or "Not identified")
        if last == router:
            assert h["device"]["text"] == card and h["device"]["why"]
        else:
            assert "Probably" not in h["device"]["text"]
    if card is None:
        assert address in drawn["caption"] and "Router / DNS gateway" == cards[7]["device"]["text"]
        assert "no gateway" not in drawn["caption"] + drawn["aria"]
    md = eng.render_markdown(eng.build_context(run))
    assert ("(assumed)" in md) is guessed


def test_the_router_may_be_in_another_part_of_the_network_than_the_devices(config):
    """The whole network that was scanned counts, not the /24 with most of the devices."""
    run = {**scan([host(1, 53, ip="10.77.0.1", **MAY_BE), *(host(n) for n in range(20, 26))]),
           "target": "10.77.0.0/23"}
    cards, drawn, topo, _listed = pages(config, run)
    assert cards[1]["device"]["text"] == "Probably the router"
    assert topo["router"]["ip"] == drawn["gateway_ip"] == "10.77.0.1"
    assert topo["router"]["assumed"] and drawn["gateway_assumed"]


def test_a_guess_does_not_hide_what_the_scan_found(config):
    """The first address is a weak sign: the card also says what the scan took it for."""
    run = scan([host(1, 3389, device_type="Windows computer", device_reasoning="it says so"), host(5)])
    device = pages(config, run)[0][1]["device"]
    assert device["text"] == "Probably the router" and "first address" in device["why"]
    assert "“Windows computer”" in device["why"]


# --- which one is the appliance --------------------------------------------- #
@pytest.mark.parametrize("neighbours, mac, now, is_self", [
    (4, "", set(), True), (2, "", {f"{NET}99"}, True), (4, "02:00:00:00:00:63", {f"{NET}99"}, False),
], ids=["the only one without a MAC", "it has the address now", "another device had it then"])
def test_the_appliance_is_the_same_everywhere_in_an_old_scan(config, monkeypatch, neighbours, mac,
                                                            now, is_self):
    """A scan from before v5 did not record who made it."""
    monkeypatch.setattr(scope, "local_ips", lambda: now)
    run = scan([*(host(n, 80) for n in range(2, 2 + neighbours)),
                host(99, 22, mac=mac, device_type="Computer / general-purpose host")])
    cards, drawn, topo, _listed = pages(config, run)
    said = {last for last, h in cards.items() if h["device"]["text"] == "This appliance"}
    assert said == ({99} if is_self else set())
    assert said == {n for n, r in drawn["rows"].items() if r["device"] == "This appliance"}
    assert said == {n for n, r in topo["rows"].items() if r["role"] == "core"}
    assert drawn["appliance_ip"] == (f"{NET}99" if is_self else None)


# --- what a scan that did not finish may say -------------------------------- #
@pytest.mark.parametrize("running", [True, False], ids=["running", "cut off"])
def test_a_scan_that_has_only_saved_its_ports_changes_nothing(config, running):
    """A scan saves the open ports as it goes and the findings about them at the end. Until
    then the findings of the scan before stand, on every page."""
    hosts = [host(10, 23, 80, hostname="files"), host(11, 21), host(12, 22)]
    before = scan(hosts, 20, **RECON, steps=[{"module": "red.recon_nmap", "status": "ran"}],
                  findings=[open_port(10, 23, "telnet", "high"), open_port(10, 80, "http", "low"),
                            open_port(11, 21, "ftp", "medium"), open_port(12, 22, "ssh", "info")])
    save(config, before)

    def now():
        inv, listed = asset_page(config)
        first = overview.page(listed, inv["hosts"], [])
        # A mere note is listed for as long as it is news, but it is not called gone either.
        assert not [f["title"] for h in inv["hosts"] for f in h["earlier_findings"] if f["gone_at"]]
        return ({h["ip"]: sorted(f["title"] for f in h["findings"] if f["severity"] != "info")
                 for h in inv["hosts"]}, first["open_total"],
                [(d["ip"], d["worst"], d["wrong"]) for d in first["look"]])
    known = now()
    assert known[1] == 3 and [worst for _ip, worst, _wrong in known[2]] == ["high", "medium"]
    half = scan(hosts, 21, finished=False,
                steps=[{"module": "red.recon_nmap", "status": "running" if running else "stopped"}])
    save(config, half)
    assert now() == known
    diff = history.diff_runs(half, before)
    assert diff["resolved"] == 0 and diff["not_rechecked"] == 4
    topo = topology_data.payload(config, half["run_id"],
                                 active={"result_id": half["run_id"]} if running else None)
    assert {(r["change"]["state"], *r["change"]["notes"]) for r in topo["hosts"]} == {("same",)}
    assert ("still running: no change so far" if running else "No change was found") \
        in topo["changes"]["text"]


# --- a report that is kept in a file ---------------------------------------- #
def test_a_name_given_while_the_pdf_is_being_made_is_in_the_next_one(config, monkeypatch):
    made = []

    def write_pdf(html, path):
        made.append(path)
        if len(made) == 1:
            device_names.save(config, "02:00:00:00:00:14", "Hall lamp")
        path.write_text(html, encoding="utf-8")
        return ""
    monkeypatch.setattr(eng, "write_pdf", write_pdf)
    password = "correct-horse-battery-staple"
    browser = TestClient(create_app(config, DashConfig(
        user="admin", password_hash=hash_password(password), secret="fixed-test-secret-0123456789",
        readonly=False, path=config.root / "data" / "dashboard.json")))
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', browser.get("/login").text).group(1)
    browser.post("/login", data={"username": "admin", "password": password, "csrf": csrf})
    run = scan([host(20, 80)])
    save(config, run)
    pdfs = [browser.get(f"/run/{run['run_id']}/export/pdf").text for _ in range(3)]
    assert ["Hall lamp" in pdf for pdf in pdfs] == [False, True, True]
    assert len(made) == 2                                   # and the good one is used again


def test_a_pdf_follows_the_names_of_the_devices(config, monkeypatch):
    """Making one takes a while, so the file is used again; not after a device got a name,
    another one or none: the page and the Markdown show it at once."""
    made = []

    def write_pdf(html, path):                          # its library is not on every machine
        made.append(path)
        path.write_text(html, encoding="utf-8")
        return ""
    monkeypatch.setattr(eng, "write_pdf", write_pdf)
    password = "correct-horse-battery-staple"
    browser = TestClient(create_app(config, DashConfig(
        user="admin", password_hash=hash_password(password), secret="fixed-test-secret-0123456789",
        readonly=False, path=config.root / "data" / "dashboard.json")))
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', browser.get("/login").text).group(1)
    browser.post("/login", data={"username": "admin", "password": password, "csrf": csrf})
    run = scan([host(20, 80)])
    save(config, run)

    def export(kind):
        answer = browser.get(f"/run/{run['run_id']}/export/{kind}")
        assert answer.status_code == 200
        return answer.text
    assert "Hall lamp" not in export("pdf") and export("pdf") and len(made) == 1
    for n, name in enumerate(("Hall lamp", "Porch lamp", ""), start=2):
        device_names.save(config, "02:00:00:00:00:14", name)
        later = time.time() + n
        os.utime(device_names.path(config), (later, later))
        for kind in ("html", "md", "pdf"):
            text = export(kind)
            assert ("Hall lamp" in text, "Porch lamp" in text) == (
                name == "Hall lamp", name == "Porch lamp"), kind
        assert len(made) == n
