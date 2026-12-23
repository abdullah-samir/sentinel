"""Tests for reporting Pass 2: safe JS data embedding, run diffing, and the
newest-first history index. No real network or browser is involved."""
from __future__ import annotations

import copy
import json
import os
import re

import pytest

from core.config import Config
from reporting import history
from reporting import report_engine as eng


def mkrun(run_id, started, findings, workflow="full_audit", target="10.0.0.0/24", hosts=None):
    """`hosts`: ip -> open ports of the hosts this run scanned (top-1000 TCP ports).
    "Resolved" needs that proof; without it a vanished finding is "not re-checked"."""
    bys = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    for f in findings:
        bys[f["severity"]] = bys.get(f["severity"], 0) + 1
    run = {
        "schema_version": 1, "run_id": run_id, "workflow": workflow, "target": target,
        "started_at": started, "finished_at": started,
        "findings": findings, "assets": [],
        "stats": {"hosts_up": 0, "assets_total": 0, "findings_total": len(findings),
                  "findings_by_severity": bys},
    }
    if hosts is not None:
        run["assets"] = [{"ip": ip, "alive": True, "open_ports": list(ports),
                          "device_reasoning": "x", "discovered_by": ["arp-sweep"]} for ip, ports in hosts.items()]
        run["stats"]["recon"] = {"ports": "top-1000 ports", "techniques": ["SYN"],
                                 "hosts_alive": len(hosts), "hosts_port_scanned": len(hosts)}
    return run


def svc(sev, target, port, module="red.recon_nmap", evidence=None):
    return {
        "finding_id": f"f-{target}-{port}", "module": module, "type": "open_service",
        "severity": sev, "target": target, "title": f"svc ({port}/tcp) open", "detail": "",
        "evidence": evidence if evidence is not None else f"{port}/tcp svc", "tags": [],
    }


# --- safe JS embedding ----------------------------------------------------
def test_script_evidence_safely_embedded():
    run = mkrun("r-xss", "2026-01-01T00:00:00Z", [{
        "finding_id": "f-1", "module": "m", "type": "open_service", "severity": "high",
        "target": "10.0.0.1", "title": "t", "detail": "d",
        "evidence": "before </script><script>alert(1)</script> after", "tags": [],
    }])
    html = eng.render_html(eng.build_context(run))

    m = re.search(r'<script[^>]*id="sentinel-data"[^>]*>(.*?)</script>', html, re.S)
    assert m, "data blob script tag not found"
    blob = m.group(1)
    assert "</script>" not in blob                 # cannot break out of the <script>
    data = json.loads(blob)                         # still valid JSON
    assert any("</script>" in f["evidence"] for f in data["findings"])  # round-trips


@pytest.mark.parametrize("tags", [5, "kev", {"a": 1}, None, [None, 3]])
def test_a_damaged_finding_does_not_stop_the_comparison(tags):
    bad = {"module": "red.recon_nmap", "type": "open_service", "severity": "high",
           "target": "10.0.0.5", "title": "x", "tags": tags}
    run = {"run_id": "r2", "workflow": "w", "target": "10.0.0.0/24", "findings": [bad, None, 7]}
    assert history.diff_runs(run, {**run, "run_id": "r1"})["has_previous"] is True


# --- diff math ------------------------------------------------------------
def test_finding_key_ignores_version_evidence():
    a = svc("medium", "10.0.0.7", 445, evidence="445/tcp microsoft-ds Samba 4.1")
    b = svc("medium", "10.0.0.7", 445, evidence="445/tcp microsoft-ds Samba 4.9")
    assert history.finding_key(a) == history.finding_key(b)


def test_diff_new_resolved_and_grade_delta():
    prev = mkrun("prev", "2026-01-01T00:00:00Z", [
        svc("critical", "10.0.0.5", 23),                                # telnet
        svc("medium", "10.0.0.7", 445, evidence="445/tcp microsoft-ds Samba 4.1"),
    ], hosts={"10.0.0.5": [23], "10.0.0.7": [445]})
    cur = mkrun("cur", "2026-01-02T00:00:00Z", [
        svc("medium", "10.0.0.7", 445, evidence="445/tcp microsoft-ds Samba 4.9"),  # unchanged
        svc("low", "10.0.0.6", 80),                                     # new
        # telnet (10.0.0.5:23) is gone, and the port was scanned again -> resolved
    ], hosts={"10.0.0.5": [], "10.0.0.7": [445], "10.0.0.6": [80]})
    d = history.diff_runs(cur, prev)
    assert d["new"] == 1          # only the http low finding
    assert d["resolved"] == 1     # only the telnet critical finding
    # the smb finding changed version/evidence only -> NOT counted as new or resolved
    assert d["new"] + d["resolved"] == 2
    # grade delta: prev 16+4=20 -> F ; cur 4+1=5 -> C
    assert d["grade_from"] == "F"
    assert d["grade_to"] == "C"
    assert d["grade_changed"] is True


def test_diff_baseline_when_no_previous():
    d = history.diff_runs(mkrun("solo", "2026-01-01T00:00:00Z", [svc("low", "10.0.0.6", 80)]), None)
    assert d["has_previous"] is False
    assert d["new"] == 0 and d["resolved"] == 0
    assert d["grade_from"] is None and d["grade_to"] == "B"


# --- history index --------------------------------------------------------
def test_index_lists_runs_newest_first(tmp_path):
    cfg = Config(root=tmp_path)
    res = cfg.results_dir
    res.mkdir(parents=True)
    plan = [
        ("run_a", "2026-01-01T00:00:00Z", [svc("low", "10.0.0.6", 80)],
         {"10.0.0.6": [80]}),
        ("run_b", "2026-01-02T00:00:00Z", [svc("low", "10.0.0.6", 80), svc("high", "10.0.0.5", 23)],
         {"10.0.0.6": [80], "10.0.0.5": [23]}),
        ("run_c", "2026-01-03T00:00:00Z", [svc("high", "10.0.0.5", 23)],
         {"10.0.0.6": [], "10.0.0.5": [23]}),
    ]
    for rid, started, finds, hosts in plan:
        (res / f"{rid}.json").write_text(json.dumps(mkrun(rid, started, finds, hosts=hosts)),
                                         encoding="utf-8")

    index_path, rows = eng.generate_index(cfg)
    assert [r["run_id"] for r in rows] == ["run_c", "run_b", "run_a"]    # newest first

    html = index_path.read_text(encoding="utf-8")
    assert html.index("run_c.html") < html.index("run_a.html")          # newest rendered first

    # newest (run_c) diffs against run_b: http (10.0.0.6:80) resolved, nothing new
    c_diff = rows[0]["diff"]
    assert c_diff["has_previous"] is True
    assert c_diff["resolved"] == 1 and c_diff["new"] == 0
    # oldest (run_a) is the baseline
    assert rows[-1]["diff"]["has_previous"] is False


def test_previous_run_matches_same_workflow_and_target(tmp_path):
    cfg = Config(root=tmp_path)
    res = cfg.results_dir
    res.mkdir(parents=True)
    runs = [
        mkrun("w1-a", "2026-01-01T00:00:00Z", [], workflow="quick_recon", target="10.0.0.0/24"),
        mkrun("w2-a", "2026-01-02T00:00:00Z", [], workflow="full_audit", target="10.0.0.0/24"),
        mkrun("w1-b", "2026-01-03T00:00:00Z", [], workflow="quick_recon", target="10.0.0.0/24"),
        mkrun("w1-other", "2026-01-02T12:00:00Z", [], workflow="quick_recon", target="10.9.9.0/24"),
    ]
    for r in runs:
        (res / f"{r['run_id']}.json").write_text(json.dumps(r), encoding="utf-8")

    cur = next(r for r in runs if r["run_id"] == "w1-b")
    prev = history.previous_run(cur, cfg)
    assert prev is not None and prev["run_id"] == "w1-a"   # same wf+target, not w2-a/other


# --- what identifies a finding ----------------------------------------------
def _f(type, title="t", evidence="", tags=(), module="m", target="10.0.0.5"):
    return {"module": module, "type": type, "target": target, "title": title,
            "evidence": evidence, "tags": list(tags), "severity": "info"}


def test_finding_key_tells_findings_on_one_service_apart():
    pairs = [
        (_f("vuln", tags=["cve:CVE-2020-0001", "port:80"]),
         _f("vuln", tags=["cve:CVE-2020-0002", "port:80"])),
        (_f("ids_alert", tags=["sid:1"]), _f("ids_alert", tags=["sid:2"])),
        (_f("nse_info", evidence="nmap --script http-title", tags=["port:80"]),
         _f("nse_info", evidence="nmap --script http-headers", tags=["port:80"])),
        (_f("pd_finding", evidence="nuclei id=waf-detect tags=waf", tags=["port:80"]),
         _f("pd_finding", evidence="nuclei id=tech-detect tags=tech", tags=["port:80"])),
        (_f("vhost_discovered", tags=["vhost:a.example"]),
         _f("vhost_discovered", tags=["vhost:b.example"])),
        (_f("cleartext_cred", module="blue.capture_tshark", tags=["capture", "cleartext", "ftp"]),
         _f("cleartext_cred", module="blue.capture_tshark", tags=["capture", "cleartext", "http"])),
        (_f("open_service", "domain (53/tcp) open"), _f("open_service", "domain (53/udp) open")),
    ]
    for a, b in pairs:
        assert history.finding_key(a) != history.finding_key(b), a["type"]
        assert history.finding_key(a) == history.finding_key(dict(a, detail="other words"))


def test_finding_key_leaves_out_what_varies_between_runs():
    a = _f("vuln", "CVE-2020-0001 (80/tcp)", tags=["cve:CVE-2020-0001", "epss:0.1", "port:80"])
    b = _f("vuln", "CVE-2020-0001 [KEV] (80/tcp)", tags=["cve:CVE-2020-0001", "epss:0.9", "kev",
                                                         "port:80"])
    assert history.finding_key(a) == history.finding_key(b)
    # overheard traffic: the port is the client's, different every time
    x, y = (_f("ids_alert", module="blue.ids_monitor", tags=["sid:7", f"port:{p}"])
            for p in (46509, 51022))
    assert history.finding_key(x) == history.finding_key(y)


# --- resolved needs proof -----------------------------------------------------
def test_an_absent_host_or_unscanned_port_is_not_rechecked():
    prev = mkrun("prev", "2026-01-01T00:00:00Z",
                 [svc("high", "10.0.0.5", 23), svc("low", "10.0.0.6", 41999), svc("low", "10.0.0.6", 80)],
                 hosts={"10.0.0.5": [23], "10.0.0.6": [80, 41999]})
    cur = mkrun("cur", "2026-01-02T00:00:00Z", [], hosts={"10.0.0.6": []})
    d = history.diff_runs(cur, prev)
    assert d["resolved_keys"] == ["red.recon_nmap|open_service|10.0.0.6|80|"]
    assert (d["new"], d["resolved"], d["not_rechecked"]) == (0, 1, 2)


def test_a_module_that_did_not_run_resolves_nothing():
    found = {"module": "red.detect", "type": "http-missing-csp", "severity": "low",
             "target": "10.0.0.5", "title": "Missing header", "evidence": "80/tcp HTTP 200",
             "tags": []}
    prev = mkrun("prev", "2026-01-01T00:00:00Z", [found], hosts={"10.0.0.5": [80]})
    cur = mkrun("cur", "2026-01-02T00:00:00Z", [], hosts={"10.0.0.5": [80]})
    assert history.diff_runs(cur, prev)["not_rechecked"] == 1
    cur["stats"]["steps"] = [{"module": "red.detect", "status": "skipped"}]
    assert history.diff_runs(cur, prev)["not_rechecked"] == 1
    cur["stats"]["steps"] = [{"module": "red.detect", "status": "ran"}]
    assert history.diff_runs(cur, prev)["resolved"] == 1


def test_notices_and_change_findings_are_never_counted():
    hosts = {"10.0.0.5": [80]}
    noise = [_f("change_new_host", module="core.baseline"), _f("alert_sent"), _f("skipped"),
             _f("module_error"), _f("host_discovery"),
             _f("known_host_moved", module="red.recon_nmap"), _f("known_host_silent")]
    a = mkrun("a", "2026-01-01T00:00:00Z", noise, hosts=hosts)
    b = mkrun("b", "2026-01-02T00:00:00Z", [], hosts=hosts)
    for cur, prev in ((a, b), (b, a)):
        d = history.diff_runs(cur, prev)
        assert (d["new"], d["resolved"], d["not_rechecked"]) == (0, 0, 0)


def test_other_peoples_wifi_is_neither_new_nor_resolved():
    """The report leaves it out of its findings, so its comparison does too."""
    def wifi(ap, *tags):
        return dict(_f("open_wifi", module="red.wifi_scan", target=f"02:00:00:00:00:0{ap}",
                       tags=("wireless", *tags)), severity="medium")
    before = mkrun("a", "2026-01-01T00:00:00Z", [wifi(1), wifi(2), wifi(3, "own_network")])
    after = mkrun("b", "2026-01-02T00:00:00Z", [wifi(2), wifi(4), wifi(5, "own_network")])
    diff = history.diff_runs(after, before)
    assert [key.split("|")[2][-1] for key in diff["new_keys"]] == ["5"]
    assert [key.split("|")[2][-1] for key in diff["resolved_keys"] + diff["not_rechecked_keys"]] == ["3"]
    assert diff["first_checked"] == 0
    assert eng.build_context(after)["stats"]["by_severity"]["medium"] == 1


def test_overheard_events_are_not_resolved_by_silence():
    alert = _f("ids_alert", module="blue.ids_monitor", tags=["sid:1"])
    other = _f("ids_alert", module="blue.ids_monitor", tags=["sid:2"])
    hosts = {"10.0.0.5": [80]}
    d = history.diff_runs(mkrun("b", "2", [other], hosts=hosts), mkrun("a", "1", [alert], hosts=hosts))
    assert (d["new"], d["resolved"], d["not_rechecked"]) == (1, 0, 1)


def test_a_finding_on_a_port_nobody_had_scanned_is_first_checked():
    prev = mkrun("a", "2026-01-01T00:00:00Z", [], hosts={"10.0.0.5": [80]})
    cur = mkrun("b", "2026-01-02T00:00:00Z", [svc("low", "10.0.0.5", 41999), svc("low", "10.0.0.5", 443)],
                hosts={"10.0.0.5": [80, 443, 41999]})
    cur["stats"]["recon"]["ports"] = "all 65535 ports"
    d = history.diff_runs(cur, prev)
    assert (d["new"], d["first_checked"]) == (1, 1)
    assert d["first_checked_keys"] == ["red.recon_nmap|open_service|10.0.0.5|41999|"]
    assert any("more ports" in n for n in d["notes"])
    solo = history.diff_runs(cur, None)
    assert solo["first_checked"] == 0 and solo["first_checked_keys"] == solo["notes"] == []


def test_the_result_saved_with_a_run_is_the_one_shown():
    # change detection had the older runs to go by; two runs alone would say "1 new"
    prev = mkrun("a", "2026-01-01T00:00:00Z", [], hosts={"10.0.0.5": [80]})
    cur = mkrun("b", "2026-01-02T00:00:00Z", [svc("low", "10.0.0.5", 443)], hosts={"10.0.0.5": [80, 443]})
    groups = {g: {"count": 0, "keys": []} for g in ("new", "first_checked", "resolved", "not_checked")}
    cur["stats"]["changes"] = {"previous_run_id": "a", "notes": ["n"], "findings": {
        **groups, "resolved": {"count": 120, "keys": ["k"] * 100}}}
    d = history.diff_runs(cur, prev)
    assert (d["new"], d["resolved"], len(d["resolved_keys"]), d["notes"]) == (0, 120, 100, ["n"])
    # not when it is about another run, or was saved by an earlier version of this
    assert history.diff_runs(cur, dict(prev, run_id="older"))["new"] == 1
    for odd in ({"previous_run_id": "a"}, {"previous_run_id": "a", "findings": {"new": 1}}, "x"):
        cur["stats"]["changes"] = odd
        assert history.diff_runs(cur, prev)["new"] == 1


def test_previous_run_passes_over_an_aborted_one(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    good = mkrun("good", "2026-01-01T00:00:00Z", [], hosts={"10.0.0.5": [80]})
    killed = dict(mkrun("killed", "2026-01-02T00:00:00Z", []), finished_at="")
    cur = mkrun("cur", "2026-01-03T00:00:00Z", [], hosts={"10.0.0.5": [80]})
    for run in (good, killed, cur):
        (cfg.results_dir / f"{run['run_id']}.json").write_text(json.dumps(run), encoding="utf-8")
    (cfg.results_dir / "list.json").write_text("[1, 2]", encoding="utf-8")
    assert history.previous_run(cur, cfg)["run_id"] == "good"
    assert history.previous_run(good, cfg) is None


# --- the result files ---------------------------------------------------------------
@pytest.fixture
def folder(tmp_path):
    """``(config, save)``; ``save(run)`` writes a run the way the store does."""
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)

    def save(run, name=""):
        path = cfg.results_dir / f"{name or run['run_id']}.json"
        first = {k: run.get(k) for k in ("run_id", "workflow", "target", "started_at")}
        tmp = path.with_name(".tmp-" + path.name)
        tmp.write_text(json.dumps({**first, **run}, indent=2), encoding="utf-8")
        os.replace(tmp, path)
        return path
    return cfg, save


@pytest.fixture
def parsed(monkeypatch):
    """The names of the files that were read in full, in order."""
    names, read = [], history._read
    monkeypatch.setattr(history, "_read", lambda path: names.append(path.stem) or read(path))
    return names


def test_a_run_without_a_usable_start_is_the_oldest(folder):
    cfg, save = folder
    save(mkrun("dated", "2026-01-01T00:00:00Z", []))
    save(mkrun("later", "2026-01-02T00:00:00+02:00", []))
    for name, start in (("null", None), ("text", "soon"), ("empty", ""), ("number", 9e9), ("list", [1])):
        save(mkrun(name, start, []))
    missing = mkrun("missing", "", [])
    del missing["started_at"]
    (cfg.results_dir / "missing.json").write_text(json.dumps(missing), encoding="utf-8")
    ids = [r["run_id"] for r in history.load_all_runs(cfg)]
    assert ids[:2] == ["later", "dated"]
    assert ids[2:] == sorted(ids[2:], reverse=True) and len(ids) == 8
    # and none of them is what a new scan is compared with
    cur = mkrun("cur", "2026-01-03T00:00:00Z", [])
    assert history.previous_run(cur, cfg)["run_id"] == "later"


def test_starts_are_compared_as_moments_not_as_text(folder):
    cfg, save = folder
    save(mkrun("noon", "2026-01-01T12:00:00Z", []))
    save(mkrun("morning", "2026-01-01T13:00:00+02:00", []))        # 11:00 UTC
    save(mkrun("day", "2026-01-01", []))
    assert [r["run_id"] for r in history.load_all_runs(cfg)] == ["noon", "morning", "day"]


def test_an_unchanged_file_is_read_once(folder, parsed):
    cfg, save = folder
    for n in range(4):
        save(mkrun(f"r{n}", f"2026-01-0{n + 1}T00:00:00Z", []))
    (cfg.results_dir / "bad.json").write_text("{ not json", encoding="utf-8")
    (cfg.results_dir / ".tmp-r9.json").write_text("{}", encoding="utf-8")
    first = history.load_all_runs(cfg)
    assert [r["run_id"] for r in first] == ["r3", "r2", "r1", "r0"]
    assert sorted(parsed) == ["bad", "r0", "r1", "r2", "r3"]
    parsed.clear()
    first.clear()                                       # the caller's own list
    assert len(history.load_all_runs(cfg)) == 4 and parsed == []
    # a run that was saved again, one that is new, one that is gone
    save(mkrun("r1", "2026-01-02T00:00:00Z", [svc("low", "10.0.0.6", 80)]))
    save(mkrun("r7", "2026-01-07T00:00:00Z", []))
    (cfg.results_dir / "r3.json").unlink()
    again = history.load_all_runs(cfg)
    assert [r["run_id"] for r in again] == ["r7", "r2", "r1", "r0"] and sorted(parsed) == ["r1", "r7"]
    assert len(again[2]["findings"]) == 1
    save(mkrun("bad", "2026-01-08T00:00:00Z", []))      # repaired
    assert history.load_all_runs(cfg)[0]["run_id"] == "bad"


def test_only_so_many_runs_are_kept_in_memory(folder, parsed, monkeypatch):
    cfg, save = folder
    size = max(save(mkrun(f"r{n}", f"2026-01-0{n + 1}T00:00:00Z", [])).stat().st_size for n in range(5))
    monkeypatch.setattr(history, "KEEP_BYTES", 2 * size)
    history.load_all_runs(cfg)
    parsed.clear()
    assert len(history.load_all_runs(cfg)) == 5
    assert sorted(parsed) == ["r0", "r1", "r2"]         # the newest stay


def test_the_previous_run_is_found_without_reading_the_others(folder, parsed):
    cfg, save = folder
    for n in range(1, 8):
        save(mkrun(f"r{n}", f"2026-01-0{n}T00:00:00Z", [], hosts={"10.0.0.5": [80]}))
        save(mkrun(f"q{n}", f"2026-01-0{n}T00:00:00Z", [], workflow="quick_recon"))
        save(mkrun(f"t{n}", f"2026-01-0{n}T00:00:00Z", [], target="10.0.9.0/24"))
    cur = mkrun("cur", "2026-01-06T12:00:00Z", [], hosts={"10.0.0.5": [80]})
    save(cur)
    assert history.previous_run(cur, cfg)["run_id"] == "r6" and parsed == ["r6"]
    older = history.earlier_runs(cur, cfg)
    assert [next(older)["run_id"] for _ in range(3)] == ["r6", "r5", "r4"]
    assert parsed == ["r6", "r6", "r5", "r4"]           # each when it is its turn


def test_a_file_laid_out_in_another_way_still_counts(folder):
    cfg, save = folder
    old = mkrun("r1", "2026-01-01T00:00:00Z", [], hosts={"10.0.0.5": [80]})
    path = cfg.results_dir / "r1.json"
    cur = mkrun("cur", "2026-01-03T00:00:00Z", [], hosts={"10.0.0.5": [80]})
    for text in (json.dumps(dict(sorted(old.items()))),                    # other order
                 json.dumps({"note": "x" * 5000, **old}),                  # far into the file
                 json.dumps({**{k: old[k] for k in ("run_id", "workflow", "target", "started_at")},
                             **old}, separators=(",", ":"))):              # no spaces
        path.write_text(text, encoding="utf-8")
        assert history.previous_run(cur, cfg)["run_id"] == "r1"
    named = dict(old, run_id='a "quoted" \\ id', target="10.0.0.0/24")
    save(named, "r1")
    assert history.previous_run(cur, cfg)["run_id"] == named["run_id"]


def test_no_reader_changes_the_runs_they_all_share(folder, monkeypatch):
    from core.baseline import compute_changes
    from dashboard import assets, esp
    cfg, save = folder
    asset = {"ip": "10.0.0.5", "alive": True, "mac": "02:00:00:00:00:05", "open_ports": [80],
             "ports": [{"port": 80, "proto": "tcp", "state": "open", "service": "http"}],
             "extra": {"observed_by": "passive_intel", "discovery": {}}, "device_reasoning": "x"}
    radio = [{"ip": "02:00:00:00:00:a1", "kind": "wifi_ap", "alive": True, "ssid": "lab"},
             {"ip": "esp:/dev/ttyX", "kind": "esp_sensor", "alive": True, "extra": {"alive": True}}]
    vuln = dict(_f("vuln", "CVE-2020-0001 (80/tcp)", tags=["vuln", "kev", "cve:CVE-2020-0001", "port:80"]),
                severity="high", module="blue.vuln_match")
    chain = dict(_f("kev_exposed_service", "chain", "Chain: x\n- blue.vuln_match|vuln|10.0.0.5|80/tcp - y",
                    ["chain"], "correlate"), severity="critical")
    for n, findings in enumerate(([svc("low", "10.0.0.5", 80)], [vuln, chain], [_f("skipped"), vuln]), 1):
        save(dict(mkrun(f"r{n}", f"2026-01-0{n}T00:00:00Z", findings, hosts={}), assets=[asset, *radio]))
    runs = history.load_all_runs(cfg)
    before = copy.deepcopy(runs)
    assets.build(cfg)
    esp.esp_panel(cfg)
    eng.generate_index(cfg)
    compute_changes(runs[0], runs[1], runs[2:])
    assert runs == before
    assert all(a is b for a, b in zip(runs, history.load_all_runs(cfg)))     # they were the shared ones
