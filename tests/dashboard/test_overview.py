# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The first page: the network as it stands now, in the numbers of the Assets page.

It used to add up every saved scan: the same open port counted once per scan, "Hosts seen"
disagreed with the Assets page, and "Findings (c/h/m/l/i)" left out the zeros, so nine high
findings stood where the critical ones belong. Synthetic data only."""
from __future__ import annotations

import json
import math
import re

import pytest
from fastapi.testclient import TestClient

from dashboard import overview
from tests.dashboard.test_dashboard import login, make_env


def seed(cfg, n, hosts=(), findings=(), workflow="quick_recon", status="complete", **more):
    """Scan number ``n``: one a day in the last days."""
    from datetime import datetime, timedelta, timezone
    at = (datetime.now(timezone.utc) - timedelta(days=60 - n)).strftime("%Y-%m-%dT%H:%M:%SZ")
    by_sev = {s: sum(f["severity"] == s for f in findings)
              for s in ("critical", "high", "medium", "low", "info")}
    run = {"schema_version": 1, "run_id": f"r{n:03d}", "workflow": workflow,
           "started_at": at, "finished_at": at, "target": "10.0.0.0/24",
           "assets": [dict({"alive": True, "kind": "host", "open_ports": []}, **h) for h in hosts],
           "findings": [dict({"finding_id": f"f-{i}", "module": "red.recon_nmap",
                              "type": "open_service", "timestamp": at, "tags": []}, **f)
                        for i, f in enumerate(findings)],
           "stats": {"findings_by_severity": by_sev, "status": status}, **more}
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    (cfg.results_dir / f"r{n:03d}.json").write_text(json.dumps(run), encoding="utf-8")


def finding(ip, severity, title, port=80):
    return {"target": ip, "severity": severity, "title": title, "tags": [f"port:{port}"]}


@pytest.fixture
def env(tmp_path):
    cfg, _, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    return cfg, c


NAS = {"ip": "10.0.0.5", "mac": "02:00:00:00:00:05", "hostname": "nas"}
LAMP = {"ip": "10.0.0.6", "mac": "02:00:00:00:00:06", "hostname": "lamp"}


def tiles(html):
    return re.findall(r'<div class="ov-num"><b>(\d+)</b><span>([^<]+)</span>', html)


def test_the_same_open_port_counts_once_however_often_it_was_seen(env):
    cfg, c = env
    for n in range(1, 6):
        seed(cfg, n, [NAS, LAMP], [finding("10.0.0.5", "high", "Telnet open", 23),
                                   finding("10.0.0.6", "info", "Device", 80)])
    page = c.get("/").text
    assert re.search(r'c-critical none"><i></i>Critical<b>0</b>', page)
    assert re.search(r'c-high"><i></i>High<b>1</b>', page)
    assert 'aria-label="1 open finding"' in page and "1 note needs no action" in page


def test_the_devices_are_those_of_the_assets_page(env):
    cfg, c = env
    # one device that changed its address between two scans is one device
    seed(cfg, 1, [NAS, LAMP])
    seed(cfg, 2, [dict(NAS, ip="10.0.0.77"), LAMP])
    assert tiles(c.get("/").text)[0] == ("2", "devices")
    assert re.search(r'Devices <span class="n">2</span>', c.get("/assets").text)


def test_what_needs_a_look_is_named_with_its_worst_finding(env):
    cfg, c = env
    seed(cfg, 1, [NAS, LAMP], [
        # the same thing on two ports, named by its meaning and not by its port
        dict(finding("10.0.0.5", "medium", "netbios-ssn (139/tcp) open", 139), detail="File sharing"),
        dict(finding("10.0.0.5", "medium", "microsoft-ds (445/tcp) open", 445), detail="File sharing"),
        finding("10.0.0.5", "medium", "Remote desktop open", 3389),
        finding("10.0.0.5", "high", "Telnet <b>open</b>", 23),
        finding("10.0.0.6", "low", "Web page open", 80)])
    page = c.get("/").text
    look = page[page.index("Needs a look"):page.index("</section>", page.index("Needs a look"))]
    assert ">nas</a>" in look and "10.0.0.5" in look and "lamp" not in look
    assert "<small>Telnet &lt;b&gt;open&lt;/b&gt;; File sharing; 1 more</small>" in look
    assert ">High<" in look and "netbios" not in look
    assert ("1", "needs a look") in tiles(page) and 'href="/assets#attention"' in page


def test_nothing_serious_says_so(env):
    cfg, c = env
    seed(cfg, 1, [NAS], [finding("10.0.0.5", "low", "Web page open")])
    page = c.get("/").text
    assert "Nothing medium or worse is open on any device." in page
    assert ("0", "need a look") in tiles(page) and "/assets#attention" not in page


def test_before_the_first_scan_there_is_only_the_invitation(env):
    page = env[1].get("/").text
    assert "No scans yet" in page and "ov-tile" not in page and "Open findings" not in page


def test_a_scan_that_found_no_devices_is_no_empty_chart(env):
    cfg, c = env
    seed(cfg, 1, workflow="wifi_scan")
    page = c.get("/").text
    assert "No scan has found one yet" in page and "Open findings" not in page
    assert "Wi-Fi scan" in page


def test_every_scan_is_a_column_that_leads_to_it(env):
    cfg, c = env
    for n in range(1, 35):
        seed(cfg, n, [NAS], [finding("10.0.0.5", "low", f"p{i}", i) for i in range(n % 3)],
             status="stopped" if n == 34 else "complete")
    page = c.get("/").text
    cols = re.findall(r'<a class="ov-col( cut)?" href="/run/(r\d+)"', page)
    assert [r for _, r in cols] == [f"r{n:03d}" for n in range(5, 35)]       # oldest first
    assert [bool(cut) for cut, _ in cols] == [False] * 29 + [True]
    assert page.count('class="ov-bar nil"') == sum(n % 3 == 0 for n in range(5, 35))
    assert "Findings of the last 30 scans" in page


def test_the_list_names_the_scan_not_its_file(env):
    cfg, c = env
    seed(cfg, 1, workflow="full_spectrum")
    page = c.get("/runs").text
    assert re.search(r'<td class="scan"><a href="/run/r001" title="r001">Full spectrum</a>', page)
    assert 'data-id="r001"' in page                    # the filter still finds it by its id
    assert "Open findings" not in page                 # that belongs to the overview


# --- the drawing -------------------------------------------------------------
def test_the_ring_is_full_and_every_part_visible():
    around = 2 * math.pi * 52
    one = overview._ring({"critical": 0, "high": 0, "medium": 0, "low": 7, "info": 3})
    assert [(p["severity"], p["start"]) for p in one] == [("low", 0.0)]
    assert one[0]["length"] == pytest.approx(around, abs=0.1)
    many = overview._ring({"critical": 1, "high": 0, "medium": 2, "low": 900, "info": 0})
    assert [p["severity"] for p in many] == ["critical", "medium", "low"]
    assert all(p["length"] >= 2 for p in many)
    ends = [p["start"] + p["length"] for p in many]
    assert all(end < later["start"] for end, later in zip(ends, many[1:]))
    assert ends[-1] < around
    assert overview._ring({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 5}) == []


@pytest.mark.parametrize("peak, top", [(0, 4), (4, 4), (5, 10), (52, 60), (999, 1000), (2300, 3000)])
def test_the_top_line_is_a_round_number_above_the_highest_column(peak, top):
    assert overview._top(peak) == top


def test_an_unknown_severity_is_a_note():
    assert overview._count([{"severity": "strange"}, {}])["info"] == 2


def test_a_device_at_two_addresses_is_one_device_in_its_column(env):
    cfg, client = env
    seed(cfg, 1, [{"ip": f"10.0.0.{n}", "mac": "02:00:00:00:00:01"} for n in (5, 6)])
    (row,) = client.get("/api/runs").json()["runs"]
    assert (row["hosts_up"], row["devices_up"]) == (2, 1)
    (column,) = overview._chart([row])["scans"]
    assert column["hosts"] == 1
    assert "(1 device)" in client.get("/").text
