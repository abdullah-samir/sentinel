# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The report of a Scan Engine v5 run: coverage first, honest grades, hosts with
everything the engine learned, the engine's own notes kept apart from findings, and
Markdown that hostile names cannot break. All data here is synthetic."""
from __future__ import annotations

import copy
import json
import re
import sys
import time

import pytest

from core.config import Config
from core.hostdisc import METHOD_LABELS
from reporting import report_engine as eng
from reporting import risk
from reporting.provenance import build_coverage, duration_text, reason_text
from reporting.remediation import remediation_for, split_remediation
from reporting.topology import build_network_map, known_facts


def finding(fid, ftype, sev, target, title, *, module="red.recon_nmap", detail="",
            evidence="", tags=()):
    return {"finding_id": fid, "module": module, "type": ftype, "severity": sev,
            "target": target, "title": title, "detail": detail, "evidence": evidence,
            "timestamp": "2026-01-01T00:01:00Z", "tags": list(tags)}


def asset(ip, mac, *, ports=(), methods=("arp-sweep",), **kw):
    a = {"ip": ip, "alive": True, "mac": mac, "kind": "host", "open_ports":
         [p["port"] for p in ports], "ports": list(ports), "discovered_by": list(methods),
         "extra": {"discovery": {"methods": list(methods), "confirmed": True, "late": False}}}
    a["extra"].update(kw.pop("extra", {}))
    a.update(kw)
    return a


def port(number, service, *, proto="tcp", method="probed", **kw):
    p = {"port": number, "proto": proto, "state": "open", "service": service, "product": "",
         "version": "", "extrainfo": "", "banner": "", "conf": 10 if method == "probed" else 3,
         "method": method}
    p.update(kw)
    return p


V5 = {
    "schema_version": 1, "run_id": "2026-01-01_00-00_quick-recon_10.0.0.0-24_aaaaaa",
    "workflow": "quick_recon", "target": "10.0.0.0/24",
    "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:06:00Z",
    "assets": [
        asset("10.0.0.20", "02:00:00:00:00:20", methods=("arp-unicast", "passive"), ports=[
            port(445, "microsoft-ds", method="table"),
            port(139, "netbios-ssn", product="Samba smbd", version="4.6"),
            port(8443, "http", tunnel="ssl", product="nginx", version="1.24",
                 cpe="cpe:/a:nginx:nginx:1.24", hint="Admin page", service_nmap="pcsync-https"),
        ], hostname="files", os_guess="Linux 5.x", os_accuracy=96, device_type="File server",
            device_confidence="high", device_reasoning="it announces SMB",
            extra={"identity": {"names": [{"name": "files", "source": "mdns"},
                                          {"name": "FILES-SRV", "source": "netbios"}],
                                "facts": {"workgroup": "LAB"}}}),
        # swept, nothing open: recon records every host its port scan reached
        asset("10.0.0.3", "02:00:00:00:00:03", device_type="Host", device_confidence="low",
              device_reasoning="no open ports observed"),
        asset("10.0.0.100", "02:00:00:00:00:64"),             # answered, never swept
    ],
    "findings": [
        finding("f-1", "open_service", "medium", "10.0.0.20", "netbios-ssn (139/tcp) open",
                detail="SMB file sharing exposed", evidence="139/tcp netbios-ssn"),
        finding("f-2", "open_service", "medium", "10.0.0.20", "microsoft-ds (445/tcp) open",
                detail="SMB file sharing exposed", evidence="445/tcp microsoft-ds"),
        finding("f-3", "host_discovery", "info", "10.0.0.0/24", "Host discovery: 3 live host(s)"),
        finding("f-4", "module_status", "low", "10.0.0.0/24",
                "1 live host(s) could not be port-scanned", evidence="not_port_scanned=10.0.0.100",
                tags=["recon", "coverage"]),
        finding("f-5", "change_new_host", "info", "10.0.0.3", "New host since last run: 10.0.0.3",
                module="core.baseline"),
    ],
    "stats": {
        "hosts_up": 3, "assets_total": 3, "findings_total": 5,
        "findings_by_severity": {"info": 2, "low": 1, "medium": 2, "high": 0, "critical": 0},
        "status": "complete",
        "discovery": {
            "plan": "standard", "hosts": 3, "elapsed_s": 40.0, "onlink_addresses": 253,
            "rounds": [{"label": "round 1 (ARP sweep)", "method": "arp-sweep", "probed": 250,
                        "new": 2, "total": 3, "seconds": 19.2}],
            "methods_used": ["arp-unicast", "arp-sweep"], "methods_skipped":
                {"passive": "tshark is not installed"},
            "by_method": {"arp-sweep": 2, "arp-unicast": 1},
            "first_by_method": {"arp-sweep": 2, "arp-unicast": 1}, "single_source": ["10.0.0.3"],
            "late": [], "unconfirmed": [], "known_unresponsive": [
                {"ip": "10.0.0.77", "mac": "02:00:00:00:00:77", "vendor": "Acme",
                 "last_seen": "2025-12-30T10:00:00Z"}], "mac_conflicts": [], "notes": []},
        "recon": {
            "target": "10.0.0.0/24", "seconds": 300.0, "stages": {
                "discovery": 40.0, "port_sweep": 200.0, "services": 60.0},
            "ports": "top-1000 ports", "techniques": ["SYN"], "discovery_plan": "standard",
            "hosts_alive": 3, "hosts_port_scanned": 2, "hosts_with_service_detail": 1,
            "open_services": 3, "not_port_scanned": ["10.0.0.100"], "timed_out": [],
            "gently_paced": [], "late": [], "failed_sweep_calls": 0, "restored_ports": 0,
            "wireless": False, "interfaces": ["eth0"], "rescans": []},
        "steps": [
            {"module": "red.recon_nmap", "status": "ran", "reason": "", "seconds": 300.0,
             "findings": 4, "assets": 3, "triggered": 2, "chain_seconds": 12.0},
            {"module": "red.nse_enum", "status": "skipped", "reason": "nmap has no scripts",
             "seconds": 0.0, "findings": 0, "assets": 0, "triggered": 0}],
        "chain": {"ran": 2, "skipped": {"dedup": 4}, "stopped_reason": "",
                  "by_rule": {"detect-web": 2}, "seconds": 12.0},
    },
}


def run(**changes):
    r = copy.deepcopy(V5)
    r.update(changes)
    return r


def plain(html):
    """The page's visible text."""
    body = re.sub(r"<(script|style).*?</\1>", " ", html, flags=re.S)
    return " ".join(re.sub(r"<[^>]+>", " ", body).split())


def _host(ctx, ip):
    return next(h for h in ctx["hosts"] if h["target"] == ip)


# --- 1. scan coverage ------------------------------------------------------- #
def test_coverage_section_shows_the_funnel_methods_and_time():
    ctx = eng.build_context(run())
    cov = ctx["coverage"]
    assert [r["n"] for r in cov["funnel"]] == [3, 2, 1]
    assert {r["token"]: r["n"] for r in cov["methods"]} == {"arp-sweep": 2, "arp-unicast": 1}
    text = plain(eng.render_html(ctx))
    assert "2 of 3 hosts found were port-scanned" in text
    assert METHOD_LABELS["arp-sweep"] in text and "arp-sweep" not in text      # in plain words
    assert "Checking ports" in text and "3m 20s" in text        # stage timing
    assert "Round 1: calling every address" in text and "ARP sweep" not in text
    assert "tshark is not installed" in text                    # method not used, and why


def test_the_owners_name_for_a_device_comes_first(tmp_path):
    from core import device_names
    known = asset("192.0.2.5", "00:00:5E:00:53:05", hostname="android-7f")
    no_mac = asset("192.0.2.6", "")
    doc = {"schema_version": 1, "run_id": "20260101T000000_quick_recon_abcdef",
           "workflow": "quick_recon", "target": "192.0.2.0/24", "findings": [],
           "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:01:00Z",
           "stats": {}, "assets": [known, no_mac]}
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    (cfg.results_dir / f"{doc['run_id']}.json").write_text(json.dumps(doc), encoding="utf-8")
    device_names.save(cfg, "00:00:5e:00:53:05", "Sam <phone>")
    device_names.save(cfg, "192.0.2.6", "Lamp")
    eng.generate_index(cfg)
    index_copy = (cfg.reports_dir / f"{doc['run_id']}.html").read_text(encoding="utf-8")
    paths, _ = eng.generate_report(doc["run_id"], cfg)
    single = paths["html"].read_text(encoding="utf-8")
    for html in (single, index_copy):
        assert "<strong>Sam &lt;phone&gt;</strong>" in html and "<strong>Lamp</strong>" in html
        assert "named by you" in html and "via named by you" not in html
        assert "android-7f" in html                               # what it calls itself stays
    hosts = eng.build_context(doc)["hosts"]                           # without names: as before
    assert [n["name"] for n in hosts[0]["names"]] == ["android-7f"] and hosts[1]["names"] == []


def test_the_host_name_comes_before_what_a_device_announces():
    """As on the Topology page and in the asset list; who else reported it is still said."""
    r = run()
    r["assets"][1].update(hostname="esp-1")
    r["assets"][1]["extra"]["identity"] = {"names": [
        {"name": "Living room", "source": "mdns"}, {"name": "ESP-1", "source": "dhcp"}]}
    r["assets"][2]["hostname"] = "tab-7"
    ctx = eng.build_context(r)
    assert [n["name"] for n in _host(ctx, "10.0.0.3")["names"]] == ["esp-1", "Living room"]
    assert [bool(n["source"]) for n in _host(ctx, "10.0.0.3")["names"]] == [True, True]
    assert _host(ctx, "10.0.0.100")["names"] == [{"name": "tab-7", "source": ""}]


def test_a_port_that_is_open_on_tcp_and_udp_is_two_ports():
    """The number above the table is the number of its rows. A report from before the ports
    had records of their own has no table, only the numbers."""
    r = run()
    dns = [port(53, "domain"), port(53, "domain", proto="udp"), port(80, "http")]
    r["assets"] += [asset("10.0.0.7", "02:00:00:00:00:07", ports=dns, open_ports=[53, 80]),
                    asset("10.0.0.8", "02:00:00:00:00:08", open_ports=[22, 80, 443, 8080]),
                    asset("10.0.0.9", "02:00:00:00:00:09", ports=dns[2:], open_ports=[22, 80])]
    ctx = eng.build_context(r)
    for ip, rows in (("10.0.0.7", 3), ("10.0.0.9", 1)):
        assert _host(ctx, ip)["port_count"] == len(_host(ctx, ip)["port_rows"]) == rows
    assert _host(ctx, "10.0.0.8")["port_count"] == 4 and not _host(ctx, "10.0.0.8")["port_rows"]
    text = plain(eng.render_html(ctx))
    assert re.search(r"10\.0\.0\.7 [^.]*?alive 3 ports", text)
    assert re.search(r"10\.0\.0\.8 [^.]*?alive 4 ports", text)


def test_coverage_comes_before_the_findings():
    html = eng.render_html(eng.build_context(run()))
    assert html.index('id="coverage"') < html.index('id="hosts"')


def test_gaps_name_the_hosts_and_the_reason():
    gaps = {g["key"]: g for g in eng.build_context(run())["coverage"]["gaps"]}
    assert gaps["not_port_scanned"]["items"] == ["10.0.0.100"]
    assert "10.0.0.77" in gaps["known_silent"]["items"][0]
    assert "2025-12-30" in gaps["known_silent"]["items"][0]
    assert gaps["modules"]["items"] == ["NSE service enumeration: nmap has no scripts"]


def test_poor_coverage_and_a_stop_raise_a_banner():
    clean = eng.build_context(run(assets=V5["assets"][:2], findings=[]))
    assert clean["banners"] == []                               # nothing to warn about
    poor = eng.build_context(run())                             # 2 of 3 scanned
    assert any("Coverage is poor" in b["title"] for b in poor["banners"])

    r = run()
    r["stats"].update(status="stopped", status_reason="stopped by the operator before x")
    html = eng.render_html(eng.build_context(r))
    text = plain(html)
    assert "This run was stopped before it finished." in text
    assert "Stopped by the operator before x" in text
    assert html.index("stopped before it finished") < html.index('data-grade=')   # on top

    r["stats"].update(status="error", status_reason="disk full")
    assert "This run ended with an error." in plain(eng.render_html(eng.build_context(r)))


def test_budget_stop_is_reported_with_the_work_left_out():
    r = run()
    r["stats"]["chain"] = {
        "ran": 12, "skipped": {"time-budget": 3, "dedup": 9}, "not_run_total": 3,
        "stopped_reason": "time budget used up (600 s)", "by_rule": {"x": 12}, "seconds": 600.0,
        "not_run": [{"rule": "x", "module": "blue.vuln_match", "target": "10.0.0.20",
                     "port": 139, "reason": "time-budget"}]}
    ctx = eng.build_context(r)
    gap = next(g for g in ctx["coverage"]["gaps"] if g["key"] == "budget")
    assert "12 follow-up checks ran and 3 were left out" in gap["text"]    # not 12: dedup
    assert gap["items"] == ["CVE matching on 10.0.0.20:139"]
    assert any("Follow-up checks stopped early" in b["title"] for b in ctx["banners"])


def test_duplicate_follow_ups_are_not_missing_work():
    cov = eng.build_context(run())["coverage"]
    assert not [g for g in cov["gaps"] if g["key"] in ("budget", "fanout")]


@pytest.mark.parametrize("skipped,key,title,says", [
    ({"not-authorized": 12}, "chain_not_authorized", "12 follow-up checks not authorised",
     "authorization was switched off"),
    ({"module-unavailable": 7}, "chain_module_unavailable",       # or the owner chose none
     "7 follow-up checks did not run", "was missing or its checks were switched off"),
    ({"fanout-limit": 5}, "fanout", "5 follow-up checks left out", "per-rule limit"),
    ({"other": 1}, "fanout", "1 follow-up check left out", "no reason was recorded"),
])
def test_follow_ups_left_out_name_their_real_cause(skipped, key, title, says):
    r = run()
    r["stats"]["chain"] = {"enabled": True, "ran": 3, "skipped": {**skipped, "dedup": 9},
                           "stopped_reason": "", "by_rule": {"x": 3}, "seconds": 3.0,
                           "not_run_total": 0, "not_run": []}
    gaps = {g["key"]: g for g in eng.build_context(r)["coverage"]["gaps"]}
    assert gaps[key]["title"] == title and says in gaps[key]["text"]
    assert ("per-rule" in gaps[key]["text"]) == ("fanout-limit" in skipped)
    assert not {"budget", "fanout", "chain_not_authorized",
                "chain_module_unavailable"} & set(gaps) - {key}


def test_left_out_list_counts_what_the_run_did_not_name():
    r = run()
    r["stats"]["chain"] = {"ran": 1, "skipped": {"time-budget": 300}, "not_run_total": 300,
                           "stopped_reason": "time budget used up (60 s)",
                           "not_run": [{"module": "red.detect", "target": "10.0.0.20",
                                        "port": 80}]}
    gap = next(g for g in eng.build_context(r)["coverage"]["gaps"] if g["key"] == "budget")
    assert gap["items"] == ["Detection templates on 10.0.0.20:80"] and gap["more"] == 299


def test_complete_run_with_a_failed_batch_is_not_called_interrupted():
    r = run(assets=V5["assets"][:2], findings=[
        finding("f-p", "module_status", "low", "10.0.0.0/24",
                "Port sweep incomplete — 1 nmap call(s) did not finish",
                evidence="failed_sweep_calls=1; tiers=ports", tags=["recon", "partial"])])
    r["stats"]["recon"].update(not_port_scanned=[], failed_sweep_calls=1)
    ctx = eng.build_context(r)
    assert ctx["interrupted"] is False
    assert [b["title"] for b in ctx["banners"]] == ["Part of the port scan did not finish."]
    status = r["stats"].pop("status")                 # a run from before stats.status
    assert eng.build_context(r)["interrupted"] is False
    r["stats"]["status"] = status
    # the whole port scan failed, the run went on: also not an interrupted RUN
    r["findings"][0].update(title="Partial recon — nmap interrupted", evidence="nmap -sS",
                            detail="kept 3 live host(s) already discovered")
    r["stats"]["recon"].update(failed_sweep_calls=0)
    assert [b["title"] for b in eng.build_context(r)["banners"]] == \
        ["The port scan was interrupted."]


def test_failed_module_is_a_banner():
    r = run()
    r["stats"]["steps"].append({"module": "red.pd_scan", "status": "error",
                                "reason": "boom", "seconds": 1.0})
    assert any("ProjectDiscovery scan failed" in b["title"]
               for b in eng.build_context(r)["banners"])


def test_discovery_only_run_is_not_called_poor():
    r = run()
    r["stats"]["recon"].update(hosts_port_scanned=0, hosts_with_service_detail=0,
                               stages={"discovery": 40.0}, not_port_scanned=[])
    r["findings"] = []
    for a in r["assets"]:
        a.update(ports=[], open_ports=[], os_guess="")
    ctx = eng.build_context(r)
    assert ctx["coverage"]["level"] == "discovery"
    assert "only looked for live hosts" in ctx["coverage"]["headline"]
    assert ctx["overall"]["grade"] == risk.NOT_GRADED and not ctx["banners"]


@pytest.mark.parametrize("junk", [
    {"discovery": "x", "recon": [], "steps": {}, "chain": 3, "rf": "y", "scope": "z"},
    {"discovery": {"rounds": [1], "by_method": {"arp-sweep": "many"}, "known_unresponsive": [2],
                   "methods_skipped": None, "late": 5},
     "recon": {"stages": {"x": "slow", "y": float("nan")}, "rescans": [None], "timed_out": "a"},
     "steps": [None, {}], "chain": {"skipped": {"a": None}, "by_rule": []}},
])
def test_malformed_stats_never_break_the_report(junk):
    r = run()
    r["stats"].update(junk)
    ctx = eng.build_context(r)
    assert eng.render_html(ctx) and eng.render_markdown(ctx)


def test_a_report_survives_any_single_damaged_value():
    def places(value, at=()):                      # every key, and the first item of each list
        for key in (value if isinstance(value, dict) else range(min(1, len(value)))):
            yield (*at, key)
            if isinstance(value[key], (dict, list)):
                yield from places(value[key], (*at, key))
    junk = [None, "x", -1, 3.5, True, [], {}, [None], {"a": None}, ["x", 1], [[]], {"x": [1]}]
    for i, place in enumerate(places(V5)):
        damaged = whole = run()
        for key in place[:-1]:
            damaged = damaged[key]
        damaged[place[-1]] = junk[i % len(junk)]
        try:
            ctx = eng.build_context(whole)
            eng.render_html(ctx), eng.render_markdown(ctx)
        except Exception as e:  # noqa: BLE001 - say which value it was
            pytest.fail(f"{place} = {junk[i % len(junk)]!r}: {type(e).__name__}: {e}")


def test_old_run_gets_a_derived_coverage_block():
    r = run()
    r["stats"] = {k: V5["stats"][k] for k in ("hosts_up", "findings_by_severity")}
    r["findings"].append(finding("f-9", "skipped", "info", "10.0.0.0/24", "x skipped",
                                 module="red.nse_enum", detail="skipped: no nmap"))
    for a in r["assets"]:
        a.pop("extra"), a.pop("discovered_by")
    ctx = eng.build_context(r)
    cov = ctx["coverage"]
    assert "did not record whether its port scan reached it" in \
        _host(ctx, "10.0.0.3")["assessed"]["reason"]
    assert cov["detailed"] is False and [x["n"] for x in cov["funnel"]] == [3, 1, 1]
    assert "did not record its scan coverage" in cov["headline"]
    assert "NSE service enumeration: no nmap" in [
        i for g in cov["gaps"] for i in g["items"]]


# --- 2. hosts --------------------------------------------------------------- #
def test_hosts_are_in_numeric_order_everywhere():
    ctx = eng.build_context(run())
    want = ["10.0.0.3", "10.0.0.20", "10.0.0.100"]              # text order puts .100 first
    assert [h["target"] for h in ctx["hosts"]] == want
    assert [a["ip"] for a in ctx["inventory"]] == want
    assert re.findall(r'data-host="([^"]+)"', eng.render_html(ctx)) == want


def test_unscanned_host_is_not_assessed_never_grade_a():
    ctx = eng.build_context(run())
    by_ip = {h["target"]: h for h in ctx["hosts"]}
    assert by_ip["10.0.0.3"]["grade"] == "A"                    # scanned, nothing open
    assert by_ip["10.0.0.100"]["grade"] == risk.NOT_GRADED
    card = eng.render_html(ctx).split('data-host="10.0.0.100"')[1].split("</section>")[0]
    assert "not assessed" in card and "ports are unknown" in card and ">A<" not in card


def test_passively_seen_host_is_not_assessed_even_with_observed_ports():
    r = run()
    r["assets"].append({"ip": "10.0.0.80", "alive": True, "open_ports": [53480],
                        "ports": [{"port": 53480, "proto": "tcp", "state": "open", "service": ""}],
                        "extra": {"observed_by": "ids_monitor"}})
    h = next(h for h in eng.build_context(r)["hosts"] if h["target"] == "10.0.0.80")
    assert h["grade"] == risk.NOT_GRADED and "never probed" in h["assessed"]["reason"]
    assert h["port_rows"][0]["certainty"] == "seen in traffic"


def test_service_timeout_is_not_called_a_port_scan_gap():
    # recon.timed_out is filled by the service / OS / script pass: the ports are complete
    r = run()
    r["stats"]["recon"]["timed_out"] = ["10.0.0.20"]
    ctx = eng.build_context(r)
    h = next(h for h in ctx["hosts"] if h["target"] == "10.0.0.20")
    assert h["assessed"]["status"] == "scanned" and h["grade"] == "C"
    gap = next(g for g in ctx["coverage"]["gaps"] if g["key"] == "service_detail")
    text = plain(eng.render_html(ctx))
    assert "open ports are complete" in gap["text"] and "ran out of time on this host" in text
    assert "ports were not checked" not in text and "Partly scanned" not in text


def test_unscanned_host_never_sets_the_grade_but_its_finding_is_announced():
    r = run()
    r["assets"].append({"ip": "10.0.0.80", "alive": True, "extra": {"observed_by": "ids_monitor"}})
    r["findings"].append(finding("f-i", "ids_alert", "high", "10.0.0.80", "IDS alert",
                                 module="blue.ids_monitor"))
    ctx = eng.build_context(r)
    h = next(h for h in ctx["hosts"] if h["target"] == "10.0.0.80")
    assert h["grade"] == risk.NOT_GRADED and h["assessed"]["status"] == "not_scanned"
    assert ctx["overall"]["host"] == "10.0.0.20" and ctx["overall"]["grade"] == "C"
    assert "Host grades: 1 × C, 1 × A. 2 hosts were not assessed." in ctx["overall"]["reason"]
    assert "Not part of the grade: 1 finding of medium severity" in ctx["overall"]["reason"]
    assert ctx["exec_summary"]["ungraded"] == 1
    assert ctx["exec_summary"]["top_risks"][0]["label"] == "IDS alert"      # still on top
    card = plain(eng.render_html(ctx).split('data-host="10.0.0.80"')[1].split("</section>")[0])
    assert "not part of the grade" in card and "ports unknown" in card


def test_active_check_on_an_unscanned_host_makes_it_partly_scanned():
    # nobody swept 10.0.0.100, but a targeted check proved a problem there
    r = run()
    r["findings"].append(finding("f-s", "snmp_community", "high", "10.0.0.100",
                                 "SNMP default community", module="red.detect"))
    ctx = eng.build_context(r)
    h = next(h for h in ctx["hosts"] if h["target"] == "10.0.0.100")
    assert h["assessed"]["status"] == "partial" and h["grade"] == "D"
    assert ctx["overall"]["host"] == "10.0.0.100"
    assert ctx["coverage"]["scanned"] == 2                       # it still had no port scan
    assert "10.0.0.100" in next(g for g in ctx["coverage"]["gaps"]
                                if g["key"] == "not_port_scanned")["items"]
    # an offline exploit lookup talked to nobody
    r["findings"][-1] = finding("f-s", "exploit_available", "high", "10.0.0.100", "x",
                                module="red.cve_verify")
    assert risk.grade_run(r)["hosts"]["10.0.0.100"]["grade"] == risk.NOT_GRADED


# The report's idea of "scanned" checked against what the REAL recon module writes, on the
# simulated LAN of its own tests: hand-written run data agreed with a wrong idea before.
def _recon_run(ctx):
    ctx.store.run.started_at, ctx.store.run.finished_at = "2026-01-01T00:00:00Z", \
        "2026-01-01T00:06:00Z"
    ctx.store.run.stats["status"] = "complete"
    return json.loads(json.dumps(ctx.store.to_dict(), default=str))


def test_recon_host_that_only_named_itself_is_not_assessed(tmp_path, monkeypatch):
    from tests.red.test_recon_v5 import NET3, _lan_hosts, _open, _run
    net = dict(NET3)
    net["10.0.0.12"] = {"hide": {"sweep", "services"}, "udp": {5353: _open("mdns")}}
    rctx, _, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), net, nmap_privileged=True)
    ctx = eng.build_context(_recon_run(rctx))
    h = _host(ctx, "10.0.0.12")
    assert h["port_rows"] and h["grade"] == risk.NOT_GRADED        # an mDNS port is no scan
    assert "Only a UDP service answered" in h["assessed"]["reason"]
    gap = next(g for g in ctx["coverage"]["gaps"] if g["key"] == "not_port_scanned")
    assert gap["items"] == ["10.0.0.12"]
    assert ctx["coverage"]["headline"].startswith("3 of 4 hosts found were port-scanned")
    assert _host(ctx, "10.0.0.10")["grade"] == "A"


def test_recon_follow_up_scans_count_only_when_the_host_answered(tmp_path, monkeypatch):
    import dataclasses

    from plugins.red.recon_nmap import ReconNmap
    from tests.red.test_recon_v5 import NET3, _lan_hosts, _run
    net = dict(NET3)
    net["10.0.0.81"] = {}                                         # up, nothing open
    rctx, _, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), net)
    for n in (60, 80, 81):
        rctx.store.add_asset(ip=f"10.0.0.{n}", alive=True,
                             extra={"observed_by": "passive_intel", "in_scope": True})
    ReconNmap().run(dataclasses.replace(rctx, target="10.0.0.60"))
    ReconNmap().run(dataclasses.replace(rctx, target="10.0.0.80 10.0.0.81"))   # one batch
    d = _recon_run(rctx)
    # one row per host, also for a batch, and whether the port scan reached it
    assert [(r["target"], r["services"], r["swept"]) for r in d["stats"]["recon"]["rescans"]] == [
        ("10.0.0.60", 0, False), ("10.0.0.80", 0, False), ("10.0.0.81", 0, True)]
    ctx = eng.build_context(d)
    assert [_host(ctx, f"10.0.0.{n}")["grade"] for n in (60, 80, 81)] == \
        [risk.NOT_GRADED, risk.NOT_GRADED, "A"]
    # each is named as a gap exactly once: .60 never answered at all, .80 was handed over
    # as a host seen earlier in the run and then could not be port-scanned
    named = [i for g in ctx["coverage"]["gaps"] if g["key"] in ("no_answer", "not_port_scanned")
             for i in g["items"]]
    assert sorted(named) == ["10.0.0.60", "10.0.0.80"]
    assert "did not answer the port scan" in _host(ctx, "10.0.0.80")["assessed"]["reason"]


def test_recon_service_timeout_leaves_a_scanned_host(tmp_path, monkeypatch):
    from tests.red.test_recon_v5 import _TIMEDOUT_XML, NET3, _lan_hosts, _run
    calls = []

    def prep(_ctx, _lan, net):
        def on(kind, _hosts, _args):
            if kind == "services":
                calls.append(kind)
                return _TIMEDOUT_XML
        net.on_call = on
    rctx, _, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep,
                      nmap_fast=False)
    d = _recon_run(rctx)
    slow = d["stats"]["recon"]["timed_out"]
    assert slow and len(calls) > 1                        # the second try failed as well
    ctx = eng.build_context(d)
    assert all(_host(ctx, ip)["assessed"]["status"] == "scanned" for ip in slow)
    assert "All 4 hosts found were port-scanned" in ctx["coverage"]["headline"]


def test_port_sweep_timeout_is_a_partly_scanned_host(tmp_path, monkeypatch):
    # nmap gives up on a host and reports none of the ports of that sweep
    from tests.red.test_recon_v5 import NET3, _lan_hosts, _run
    raw = """<nmaprun><host timedout="true"><status state="up" reason="user-set"/>
        <address addr="10.0.0.11" addrtype="ipv4"/></host></nmaprun>"""

    def prep(_ctx, _lan, net):
        net.on_call = lambda kind, hosts, _args: (
            raw if kind == "sweep" and "10.0.0.11" in hosts.split() else None)
    net_hosts = dict(NET3)
    net_hosts["10.0.0.11"] = {}
    rctx, _, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), net_hosts, prep=prep)
    d = _recon_run(rctx)
    assert d["stats"]["recon"]["sweep_timed_out"] == ["10.0.0.11"]
    ctx = eng.build_context(d)
    h = _host(ctx, "10.0.0.11")
    assert (h["assessed"]["status"], h["grade"]) == ("partial", risk.NOT_GRADED)
    assert "some ports were not checked" in h["assessed"]["reason"]
    gap = next(g for g in ctx["coverage"]["gaps"] if g["key"] == "sweep_timed_out")
    assert gap["items"] == ["10.0.0.11"] and gap["warn"]
    assert "1 was scanned in part." in ctx["coverage"]["headline"]
    assert "1 host was scanned only in part" in ctx["overall"]["reason"]
    # labelled the same way everywhere, and in words
    text, md = plain(eng.render_html(ctx)), eng.render_markdown(ctx)
    assert "10.0.0.11 partly scanned" in text and "### 10.0.0.11 — partly scanned" in md
    assert "partly scanned" in ctx["topology"]["topology_svg"]
    # a follow-up scan only leaves the notice
    d["stats"]["recon"].pop("sweep_timed_out")
    assert _host(eng.build_context(d), "10.0.0.11")["assessed"]["status"] == "partial"
    # with a problem found in the part that was scanned it does get its letter
    d["findings"].append(finding("f-t", "open_service", "high", "10.0.0.11", "telnet (23/tcp) open"))
    assert _host(eng.build_context(d), "10.0.0.11")["grade"] == "D"


def test_a_host_no_port_of_which_replied_is_unknown_not_clean(tmp_path, monkeypatch):
    # told not to ping, nmap calls a sleeping phone "up" with every port filtered
    from tests.red.test_recon_v5 import NET3, _lan_hosts, _run
    raw = """<nmaprun><host><status state="up" reason="user-set"/>
        <address addr="10.0.0.11" addrtype="ipv4"/><ports><extraports state="filtered"
        count="1000"><extrareasons reason="no-response" count="1000"/></extraports></ports>
        </host></nmaprun>"""

    def prep(_ctx, _lan, net):
        net.on_call = lambda kind, hosts, _args: raw if kind == "sweep" else None
    net_hosts = dict(NET3)
    net_hosts["10.0.0.11"] = {}
    rctx, _, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), net_hosts, prep=prep)
    d = _recon_run(rctx)
    assert d["stats"]["recon"]["no_port_answer"] == ["10.0.0.11"]
    ctx = eng.build_context(d)
    h = _host(ctx, "10.0.0.11")
    assert h["grade"] == risk.NOT_GRADED and "unknown, not closed" in h["assessed"]["reason"]
    assert _host(ctx, "10.0.0.10")["grade"] == "A"
    assert "1 answered none of the port probes" in ctx["coverage"]["headline"]
    assert not [b for b in ctx["banners"] if "none of the port probes" in b["title"]]
    d["stats"]["recon"].pop("no_port_answer")                # a follow-up leaves its notice
    assert _host(eng.build_context(d), "10.0.0.11")["grade"] == risk.NOT_GRADED


def test_only_a_real_coverage_warning_of_recon_is_a_banner():
    def note(sev, title, evidence):
        return finding("f-" + sev, "module_status", sev, "10.0.0.20", title,
                       evidence=evidence, tags=["recon", "coverage"])
    r = run(assets=V5["assets"][:2], findings=[
        note("info", "900 TCP ports appear open", "open_tcp=900"),
        note("low", "TCP discovery may be incomplete", "up_zero_tcp=3/4")])
    r["stats"]["recon"]["not_port_scanned"] = []
    assert [b["title"] for b in eng.build_context(r)["banners"]] == \
        ["TCP discovery may be incomplete"]


def test_silent_phones_do_not_make_the_coverage_poor():
    r = run(findings=[])
    r["stats"]["recon"].update(not_port_scanned=[], no_port_answer=["10.0.0.3", "10.0.0.100"])
    ctx = eng.build_context(r)
    assert ctx["coverage"]["scanned"] == 1 and ctx["coverage"]["level"] == "partial"
    assert not ctx["banners"]


def test_missing_service_and_udp_detail_is_listed():
    r = run()
    r["stats"]["recon"].update(service_detail_failed=["10.0.0.20"], timed_out=["10.0.0.3"],
                               versions_only=["10.0.0.100"], not_port_scanned=[],
                               udp_incomplete=["10.0.0.20"], udp_ports="top-80 ports",
                               excluded=["10.0.0.0", "10.0.0.255"])
    ctx = eng.build_context(r)
    gaps = {g["key"]: g for g in ctx["coverage"]["gaps"]}
    assert gaps["service_detail"]["items"] == ["10.0.0.3 · ran out of time",
                                               "10.0.0.20 · nmap failed",
                                               "10.0.0.100 · versions only, no OS detection "
                                               "or scripts"]
    assert gaps["udp_incomplete"]["items"] == ["10.0.0.20"]
    note = _host(ctx, "10.0.0.20")["assessed"]["note"]
    assert "could not be determined" in note and "UDP scan did not finish" in note
    assert ("UDP ports", "top-80 ports") in ctx["coverage"]["facts"]
    assert ("Left out on purpose", "10.0.0.0, 10.0.0.255") in ctx["coverage"]["facts"]


def test_full_range_remembered_from_an_earlier_scan_is_said_not_alarmed():
    r = run(assets=V5["assets"][:2], findings=[
        finding("f-m", "module_status", "info", "10.0.0.0/24",
                "Full port range not repeated on 1 small device(s)",
                evidence="full_range_from_memory=10.0.0.3", tags=["recon", "coverage"])])
    r["stats"]["recon"].update(not_port_scanned=[], full_range_from_memory={
        "10.0.0.3": "2025-12-28T09:00:00Z"})
    ctx = eng.build_context(r)
    h = _host(ctx, "10.0.0.3")
    assert h["grade"] == "A" and "last swept on 2025-12-28" in h["assessed"]["note"]
    gap = next(g for g in ctx["coverage"]["gaps"] if g["key"] == "full_range")
    assert gap["items"] == ["10.0.0.3 · 2025-12-28"] and not gap["warn"]
    assert ctx["banners"] == []


def test_overheard_host_is_not_scanned_because_nmap_was_told_not_to_ping():
    # under -Pn nmap reports every address as up, and recon then records "no open ports"
    r = run()
    r["stats"]["discovery"]["unconfirmed"] = ["10.0.0.3"]
    ctx = eng.build_context(r)
    assert _host(ctx, "10.0.0.3")["grade"] == risk.NOT_GRADED
    assert "only overheard" in next(g for g in ctx["coverage"]["gaps"]
                                    if g["key"] == "unconfirmed")["title"]
    r["assets"][1].update(ports=[port(80, "http")], open_ports=[80])        # it did answer
    ctx = eng.build_context(r)
    assert _host(ctx, "10.0.0.3")["grade"] == "A"
    assert "unconfirmed" not in [g["key"] for g in ctx["coverage"]["gaps"]]


def test_recon_cut_short_grades_nobody(tmp_path, monkeypatch):
    # recon saves the ports of each call but writes its findings last: a run that dies in
    # between holds open ports and no findings, which used to read as grade A
    from tests.red.test_recon_v5 import NET3, _lan_hosts, _open, _run

    class PowerCut(BaseException):
        pass

    seen = {}

    def prep(rctx, _lan, net):
        seen["ctx"] = rctx

        def on(kind, _hosts, _args):
            if kind == "services":
                raise PowerCut
        net.on_call = on
    net_hosts = dict(NET3)
    net_hosts["10.0.0.10"] = {"tcp": {23: _open("telnet")}, "udp": {5353: _open("mdns")}}
    with pytest.raises(PowerCut):
        _run(tmp_path, monkeypatch, _lan_hosts(10), net_hosts, prep=prep, nmap_fast=False,
             nmap_privileged=True)
    d = _recon_run(seen["ctx"])
    d["finished_at"] = ""
    d["stats"] = {"steps": [{"module": "red.recon_nmap", "status": "running"}]}
    ctx = eng.build_context(d)
    assert _host(ctx, "10.0.0.10")["open_ports"]                  # the interim save
    assert {h["grade"] for h in ctx["hosts"]} == {risk.NOT_GRADED}
    assert ctx["overall"]["grade"] == risk.NOT_GRADED
    assert "2 hosts found, 2 with open ports so far" in ctx["coverage"]["headline"]
    assert ctx["banners"][0]["title"] == "This run has not finished."
    assert "Network scan (nmap)" in ctx["banners"][0]["text"]


def test_broadcast_and_foreign_addresses_are_not_hosts():
    r = run()
    for ip in ("10.0.0.255", "198.51.100.7"):
        r["assets"].append({"ip": ip, "alive": True, "open_ports": [23]})
        r["findings"].append(finding(f"f-{ip}", "ids_alert", "high", ip, "IDS alert",
                                     module="blue.ids_monitor"))
    ctx = eng.build_context(r)
    assert not {"10.0.0.255", "198.51.100.7"} & {h["target"] for h in ctx["hosts"]}
    assert ctx["overall"]["host"] == "10.0.0.20" and ctx["overall"]["grade"] == "C"
    # their findings are still shown, and the reader is told they are not graded
    assert [g["count"] for g in ctx["scan_groups"] if g["module"] == "blue.ids_monitor"] == [2]
    assert ctx["exec_summary"]["ungraded"] == 2
    assert [(o["ip"], o["services"]) for o in ctx["coverage"]["outside"]] == \
        [("198.51.100.7", ["23"])]


def test_host_card_shows_identity_and_port_detail():
    ctx = eng.build_context(run())
    card = plain(eng.render_html(ctx).split('data-host="10.0.0.20"')[1].split("</section>")[0])
    for expected in ("files", "via mDNS", "FILES-SRV (NetBIOS)", "File server",
                     "(high confidence)", "why: it announces SMB", "(96% accuracy)",
                     METHOD_LABELS["arp-unicast"], "Workgroup LAB",
                     "guessed from port number", "identified", "TLS", "Admin page",
                     "cpe:/a:nginx:nginx:1.24", "nmap calls it pcsync-https"):
        assert expected in card, expected
    rows = next(h for h in ctx["hosts"] if h["target"] == "10.0.0.20")["port_rows"]
    assert [p["port"] for p in rows] == [139, 445, 8443]


# --- 3. grading ------------------------------------------------------------- #
def test_many_low_findings_do_not_reach_f():
    fs = [finding(f"f-{i}", "ids_alert", "low", "10.0.0.3", f"alert {i}") for i in range(43)]
    assert risk.score(fs) == 3 and risk.grade_for_score(risk.score(fs)) == "B"
    fs = [finding(f"f-{i}", "x", "medium", "10.0.0.3", f"m {i}") for i in range(43)]
    assert risk.grade_for_score(risk.score(fs)) == "D"
    # but two highs, or one critical, are an F
    assert risk.grade_for_score(risk.score(["high", "high"])) == "F"
    assert risk.grade_for_score(risk.score(["critical"])) == "F"


def test_one_exposure_on_two_ports_counts_once():
    assert risk.score(V5["findings"][:2]) == 4
    other = dict(V5["findings"][1], detail="Remote Desktop (RDP) exposed")
    assert risk.score([V5["findings"][0], other]) == 8


def test_overall_is_the_worst_host_not_the_sum():
    r = run()
    r["assets"] = [asset(f"10.0.0.{i}", f"02:00:00:00:01:{i:02x}", ports=[port(80, "http")])
                   for i in range(1, 41)]
    r["findings"] = [finding(f"f-{i}", "open_service", "low", f"10.0.0.{i}", "http (80/tcp) open",
                             detail="Plaintext HTTP (no TLS)") for i in range(1, 41)]
    r["stats"]["recon"].update(not_port_scanned=[], hosts_port_scanned=40)
    ctx = eng.build_context(r)
    assert ctx["overall"]["grade"] == "B" and ctx["overall"]["score"] == 1


def test_wifi_and_bookkeeping_never_set_the_grade():
    r = run(findings=[
        finding(f"f-{i}", "wifi_open", "medium", f"02:aa:00:00:00:{i:02x}",
                "Open Wi-Fi network: <hidden>", module="red.wifi_scan", tags=["wireless", "open"])
        for i in range(9)] + [
        finding("f-e", "module_error", "low", "10.0.0.3", "x errored"),
        finding("f-k", "change_new_kev", "info", "10.0.0.3", "New KEV", tags=["kev", "change"])])
    assert eng.build_context(r)["overall"]["grade"] == "A"
    assert risk.score(r["findings"]) == 0


def test_own_access_point_does_count():
    r = run(findings=[finding("f-w", "wifi_open", "medium", "02:00:00:00:00:03",
                              "Open Wi-Fi network: lab", module="red.wifi_scan")])
    ctx = eng.build_context(r)
    assert ctx["overall"]["grade"] == "C" and ctx["overall"]["host"] == "10.0.0.3"
    assert not ctx["wireless"]["groups"]                        # listed once, on the host
    # its Wi-Fi was checked directly, so it counts even where the port scan got no answer
    r["findings"][0]["target"] = "02:00:00:00:00:64"
    h = _host(eng.build_context(r), "10.0.0.100")
    assert (h["assessed"]["status"], h["grade"]) == ("partial", "C")


def test_own_wifi_counts_for_the_router_even_under_another_address():
    """The router's radio has its own address, close to that of its network port or not."""
    def graded(bssid, tags, gateway="10.0.0.3"):
        r = run(findings=[finding("f-w", "wifi_open", "medium", bssid, "Open Wi-Fi network: lab",
                                  module="red.wifi_scan", tags=["wireless", *tags])])
        r["stats"]["network"] = {"gateway": gateway}
        ctx = eng.build_context(r)
        where = [ip for ip, h in risk.grade_run(r)["hosts"].items()
                 if any(f["type"] == "wifi_open" for f in h["findings"])]
        return ctx["overall"]["grade"], "".join(where), len(ctx["wireless"]["groups"])

    far, near = "02:cc:00:00:00:01", "02:00:00:00:00:6a"       # 10.0.0.100 has ...:64
    assert graded(far, ["own_network"]) == ("C", "10.0.0.3", 0)
    assert graded(near, ["own_network"]) == ("C", "10.0.0.100", 0)
    assert graded(far, []) == ("A", "", 1) == graded(near, [])            # a neighbour's
    assert graded(far, ["own_network"], gateway="10.0.0.254") == ("A", "", 1)  # not scanned


def test_changes_are_counted_and_named_in_words():
    def text(**counts):
        return eng.build_context(run(stats={**V5["stats"], "changes": {"counts": counts}}))[
            "exec_summary"]["change_text"]

    assert text(closed_services=1, missing_hosts=1, new_hosts=2, new_services=3, new_vulns=0,
                not_checked_vulns=7) == (
        "2 new hosts, 1 host did not respond, 3 new open ports, 1 port no longer open")
    assert text(moved_hosts=1, replaced_hosts=1, first_checked_services=4) == (
        "1 host with a new address, 1 address now used by another device")
    assert text(new_hosts="many", new_kev=None) == ""


def test_the_list_of_changes_is_not_counted():
    # the list ends with one line for the rest, and scans from before v5 list a device every
    # time it woke up
    ctx = eng.build_context(run())
    assert [f["type"] for f in V5["findings"]].count("change_new_host") == 1
    assert not ctx["exec_summary"]["has_changes"]
    assert "Changes since last run" not in eng.render_html(ctx) + eng.render_markdown(ctx)


def test_grade_reason_names_the_host_and_the_problem():
    reason = eng.build_context(run())["overall"]["reason"]
    assert reason.startswith("Set by the worst host, 10.0.0.20: 2 medium findings")
    assert "SMB file sharing exposed" in reason
    assert "1 × C, 1 × A" in reason and "1 host was not assessed" in reason
    assert reason in eng.render_html(eng.build_context(run()))


def test_wifi_only_run_is_not_graded():
    r = {"run_id": "w", "workflow": "wireless_survey", "target": "", "started_at": "a",
         "finished_at": "b", "assets": [{"ip": "02:aa:00:00:00:01", "kind": "wifi_ap"}],
         "findings": [], "stats": {"hosts_up": 1}}
    ctx = eng.build_context(r)
    assert ctx["overall"]["grade"] == risk.NOT_GRADED
    assert ctx["stats"]["hosts_up"] == 0 and not ctx["banners"]


def test_index_and_diff_use_the_same_grade_as_the_report(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    old = run(run_id="r1", started_at="2025-12-01T00:00:00Z", findings=[], assets=[],
              stats={"hosts_up": 0})
    for r in (old, run(run_id="r2")):
        (cfg.results_dir / f"{r['run_id']}.json").write_text(json.dumps(r), encoding="utf-8")
    _, ctx = eng.generate_report("r2", cfg)
    assert ctx["diff"]["grade_to"] == ctx["overall"]["grade"] == "C"
    assert ctx["diff"]["grade_from"] == risk.NOT_GRADED         # an empty run is not an "A"
    _, rows = eng.generate_index(cfg)
    assert [r["grade"] for r in rows] == ["C", risk.NOT_GRADED]
    assert [r["ended"] for r in rows] == ["", ""]


def test_the_comparison_names_the_other_run_by_its_date_and_says_what_it_rests_on(
        tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "Africa/Cairo")
    time.tzset()
    try:
        cfg = Config(root=tmp_path)
        cfg.results_dir.mkdir(parents=True)
        old = run(run_id="r1", started_at="2025-12-01T21:30:00Z")
        old["findings"] = old["findings"][:1]
        new = run(run_id="r2")
        new["stats"]["changes"] = {
            "previous_run_id": "r1", "notes": ["This run checked *fewer* ports than before."],
            "findings": {"new": {"count": 2, "keys": []}, "resolved": {"count": 0, "keys": []},
                         "first_checked": {"count": 3, "keys": []},
                         "not_checked": {"count": 4, "keys": []}}}
        for r in (old, new):
            (cfg.results_dir / f"{r['run_id']}.json").write_text(json.dumps(r), encoding="utf-8")
        path, ctx = eng.generate_report("r2", cfg)
        html, md = eng.render_html(ctx), eng.render_markdown(ctx)
        text = " ".join(re.sub(r"<[^>]+>", " ", html).split())
        assert "2 new · 0 resolved · 3 checked for the first time · 4 not checked again · grade" \
               in text
        assert "Compared with the Quick recon run of 1 Dec 2025, 23:30 EET." in text
        assert "This run checked *fewer* ports than before." in text
        assert "Compared with the run of 1 Dec 2025, 23:30 EET (`r1`): 2 new, 0 resolved, " \
               "3 checked for the first time, 4 not checked again" in md
        assert "- This run checked \\*fewer\\* ports than before.\n\n| Field" in md
        assert "| Started | 1 Jan 2026, 02:00 EET |" in md
        index = eng.generate_index(cfg)[0].read_text(encoding="utf-8")
        assert "3 checked for the first time" in index and "1 Jan 2026, 02:00 EET" in index
    finally:
        monkeypatch.undo()
        time.tzset()


def test_index_marks_runs_that_did_not_complete(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    cut = run(run_id="cut", stats=dict(V5["stats"], status="stopped"))
    for r in (cut, run(run_id="dead", finished_at="")):
        (cfg.results_dir / f"{r['run_id']}.json").write_text(json.dumps(r), encoding="utf-8")
    path, _ = eng.generate_index(cfg)
    text = plain(path.read_text(encoding="utf-8"))
    assert "cut stopped early" in text and "dead not finished" in text


# --- 4. notes, top risks, CVEs ---------------------------------------------- #
def test_bookkeeping_has_its_own_section_and_is_not_counted():
    ctx = eng.build_context(run())
    assert ctx["stats"]["risks_total"] == 2
    assert {f["type"] for f in ctx["all_findings"]} == {"open_service"}
    assert [g["key"] for g in ctx["notes"]] == ["notice", "change"]
    html = eng.render_html(ctx)
    before, notes = html.split('id="notes"')
    assert "New host since last run" in notes and "New host since last run" not in before
    # a script that failed to run is not a finding either
    assert risk.finding_class({"type": "nse_info", "detail": "ERROR: Script execution failed"}) \
        == "notice"


def test_two_reasons_for_the_same_gap_are_two_notes():
    def note(fid, why):
        return finding(fid, "skipped", "info", "10.0.0.0/24", "Checks incomplete: 2 service(s)",
                       detail=f"skipped: {why}")
    r = run(findings=[note("f-1", "the limit. Not checked: 10.0.0.3:80, 10.0.0.3:81"),
                      note("f-2", "the run was stopped. Not checked: 10.0.0.4:80, 10.0.0.4:81"),
                      note("f-3", "the limit. Not checked: 10.0.0.3:80, 10.0.0.3:81")])
    ctx = eng.build_context(r)
    (group,) = ctx["notes"]
    assert [n["count"] for n in group["rows"]] == [2, 1] and group["count"] == 3
    for text in (eng.render_html(ctx), eng.render_markdown(ctx)):
        assert "10.0.0.3:81" in plain(text) and "10.0.0.4:81" in plain(text)


def test_unknown_finding_types_stay_visible_and_graded():
    r = run(findings=[finding("f-n", "brand_new_type", "high", "10.0.0.3", "Something new")])
    ctx = eng.build_context(r)
    assert ctx["overall"]["grade"] == "D"
    assert ctx["exec_summary"]["top_risks"][0]["label"] == "Something new"


def test_top_risks_merge_duplicates_and_rank_the_network_first():
    r = run()
    r["findings"] += [
        finding(f"f-w{i}", "wifi_open", "medium", f"02:aa:00:00:00:{i:02x}",
                "Open Wi-Fi network: <hidden>", module="red.wifi_scan", tags=["wireless"])
        for i in range(5)] + [
        finding("f-c", "cleartext_cred", "high", "(capture)", "Cleartext credentials",
                module="blue.capture_tshark"),
        finding("f-v", "vuln", "medium", "10.0.0.20", "CVE-2020-0001 — nginx",
                module="blue.vuln_match", tags=["vuln", "cve:CVE-2020-0001", "cvss:5.0"])]
    top = eng.build_context(r)["exec_summary"]["top_risks"]
    assert [t["label"] for t in top] == [
        "Cleartext credentials", "CVE-2020-0001", "SMB file sharing exposed",
        "Open Wi-Fi network"]                 # a CVE no longer hides the other risks
    smb, wifi = top[2], top[3]
    assert smb["count"] == 1 and smb["ports"] == ["139/tcp", "445/tcp"]
    assert wifi["count"] == 5 and "nearby networks" in wifi["target"]


def test_verified_cve_is_one_row_marked_verified():
    cve = "CVE-2021-41773"
    r = run(findings=[
        finding("f-1", "vuln", "high", "10.0.0.20", f"{cve} — nginx (8443/tcp)",
                module="blue.vuln_match", tags=["vuln", f"cve:{cve}", "conf:high", "cvss:7.5",
                                                "cvssv:3.1", "epss:0.9", "port:8443"]),
        finding("f-2", "vuln_confirmed", "high", "10.0.0.20", f"{cve} CONFIRMED",
                module="red.cve_verify", tags=["vuln", "cve-verified", "confirmed", f"cve:{cve}"]),
        finding("f-3", "exploit_available", "high", "10.0.0.20", f"Public exploit for {cve}",
                module="red.cve_verify", tags=["vuln", "exploit-available", f"cve:{cve}",
                                               "edb:50383"])])
    ctx = eng.build_context(r)
    assert len(ctx["prioritized"]) == 1
    row = ctx["prioritized"][0]
    assert row["verified"] and row["exploit"] and row["edb"] == "50383"
    assert row["cvss_label"] == "7.5 (3.1)" and row["confidence"] == "high"
    assert len(ctx["exec_summary"]["top_risks"]) == 1
    assert ctx["overall"]["score"] == 8                          # counted once, not 24
    section = plain(eng.render_html(ctx)).split("Prioritized exposures")[1]
    assert "verified" in section and "public exploit · EDB 50383" in section


def test_verified_needs_a_real_check_and_names_the_port():
    def cve(fid, ftype, p, *tags):
        return finding(fid, ftype, "high", "10.0.0.20", "CVE-2021-1 x", module="m",
                       tags=["vuln", "cve:CVE-2021-1", f"port:{p}", *tags])
    # a generic nuclei hit may only have read the version
    rows = eng._cve_rows([cve("a", "vuln", 80, "nuclei")])
    assert rows[0]["verified"] is False and rows[0]["status"] == "reported by nuclei"
    rows = eng._cve_rows([cve("a", "vuln", 80, "backport-possible"), cve("b", "vuln", 8080),
                          cve("c", "vuln_confirmed", 8080, "cve-verified")])
    assert len(rows) == 1 and rows[0]["ports"] == ["80", "8080"]
    assert rows[0]["status"] == "verified on port 8080"
    rows = eng._cve_rows([cve("a", "vuln", 80, "backport-possible")])
    assert "may have fixed it already" in rows[0]["status"]


def test_holes_in_the_cve_data_are_a_coverage_gap():
    r = run()
    r["stats"].update(
        vuln_data={"complete": False, "reasons": ["the years 2015-2020 are missing"],
                   "as_of": {"nvd": "2026-01-01"}, "services_matched": 1,
                   "services_without_match": 2, "services_without_version": 4},
        cve_verify={"status": "unavailable", "reason": "nuclei is not installed",
                    "candidates": 3})
    cov = eng.build_context(r)["coverage"]
    gaps = {g["key"]: g for g in cov["gaps"]}
    assert "years 2015-2020 are missing" in gaps["cve_data"]["text"]
    assert gaps["no_version"]["title"] == "4 services not checked for CVEs"
    assert "Nuclei is not installed" in gaps["cve_verify"]["text"]
    assert ("CVE data as of", "NVD 2026-01-01") in cov["facts"]
    assert "3 candidates stay unconfirmed" in gaps["cve_verify"]["text"]
    assert "part_version" not in gaps
    r["stats"]["vuln_data"]["services_inconclusive"] = 2
    r["stats"]["cve_verify"]["candidates"] = 1
    gaps = {g["key"]: g for g in eng.build_context(r)["coverage"]["gaps"]}
    assert gaps["part_version"]["title"] == "2 services with an incomplete version"
    assert "1 candidate stays unconfirmed" in gaps["cve_verify"]["text"]


def test_the_listening_sensors_say_how_long_and_how_well_they_listened():
    r = run()
    r["stats"]["passive_sensors"] = {
        "zeek": {"ok": True, "failure": "", "seconds": 60, "connections": 312, "hosts": 1,
                 "services": 4},
        "suricata": {"ok": True, "failure": "", "seconds": 75, "packets": 900, "alerts": 0,
                     "packets_lost": 100, "rules": 45210},
        "capture": {"ok": True, "packets": 8000, "bytes": 1_240_000, "filter": "net 10.0.0.0/24",
                    "filter_source": "scope", "stop": "duration"}}
    ctx = eng.build_context(r)
    cov = ctx["coverage"]
    facts, gaps = dict(cov["facts"]), {g["key"]: g for g in cov["gaps"]}
    assert facts["Zeek"] == "1m 0s, 312 connections, 1 host"
    assert facts["Suricata"] == "1m 15s, 900 packets, 45210 rules, 0 alerts"
    assert facts["Capture"] == "8000 packets, 1.2 MB"
    assert facts["Capture filter"] == "the scope of this scan"
    assert gaps["sensor_suricata_lost"]["title"] == "Suricata missed 10 % of the traffic"
    assert not {"sensor_zeek", "sensor_suricata", "sensor_capture"} & set(gaps)
    assert "312 connections" in eng.render_html(ctx) and "312 connections" in eng.render_markdown(ctx)

    r["stats"]["passive_sensors"] = {
        "zeek": {"ok": False, "failure": "it crashed after 2 s", "seconds": 2},
        "suricata": {"ok": False, "failure": "", "packets": None, "alerts": 0, "rules": 9},
        "capture": {"ok": False, "packets": 0, "bytes": 0, "filter": "port 80",
                    "filter_source": "config"}}
    cov = eng.build_context(r)["coverage"]
    facts, gaps = dict(cov["facts"]), {g["key"]: g for g in cov["gaps"]}
    assert facts["Zeek"] == "did not finish" and facts["Capture filter"] == "port 80"
    assert gaps["sensor_zeek"]["warn"] and "It crashed after 2 s" in gaps["sensor_zeek"]["text"]
    assert gaps["sensor_suricata"]["title"] == "Suricata did not say what it inspected"
    assert gaps["sensor_capture"]["title"] == "Capture heard no traffic"


def test_a_name_heard_in_the_traffic_is_listed_with_its_source():
    r = run()
    a = next(x for x in r["assets"] if x["ip"] == "10.0.0.20")
    a["extra"]["passive"] = {"names": [{"name": "FILES", "source": "ntlm"},
                                       {"name": "files.lab.test", "source": "http-host"}]}
    a["extra"]["observed_by"] = "capture"
    host = next(h for h in eng.build_context(r)["hosts"] if h["target"] == "10.0.0.20")
    names = {n["name"]: n["source"] for n in host["names"]}
    assert names["files"] == "mDNS" and "FILES" not in names            # known already
    assert names["files.lab.test"] == "name its visitors use"
    assert "Network traffic (capture)" in host["found_by"]


# --- 5. Wi-Fi and the radio sensor ------------------------------------------ #
def test_wifi_and_rf_sections():
    r = run()
    r["assets"] += [
        {"ip": "02:aa:00:00:00:01", "kind": "wifi_ap", "alive": True, "ssid": "neighbour",
         "channel": "6", "encryption": "WPA2", "signal": "-71"},
        {"ip": "02:00:00:00:00:03", "kind": "wifi_ap", "alive": True, "ssid": "lab",
         "channel": "1", "encryption": "WPA3", "signal": "-80"},
        {"ip": "02:bb:00:00:00:01", "kind": "wifi_client", "alive": True, "signal": "-1"}]
    r["stats"]["rf"] = {"seconds": 30, "busiest_channel": 11,
                        "channels": [{"channel": 1, "frames": 5}, {"channel": 11, "frames": 90}]}
    ctx = eng.build_context(r)
    assert [a["ssid"] for a in ctx["wireless"]["aps"]] == ["lab", "neighbour"]   # own first
    assert ctx["wireless"]["aps"][0]["host"] == "10.0.0.3"
    assert ctx["wireless"]["clients"][0]["signal"] is None       # -1 is "unknown"
    r["assets"][-3]["extra"] = {"network": "own"}
    r["assets"][0].setdefault("extra", {})["private_mac"] = True
    mine = eng.build_context(r)
    assert [(a["ssid"], a["own"]) for a in mine["wireless"]["aps"]] == [
        ("neighbour", True), ("lab", False)]                     # stronger, and both ours
    assert "yours" in plain(eng.render_html(mine)) and "| yours |" in eng.render_markdown(mine)
    assert "made up by the device" in plain(eng.render_html(mine))
    text = plain(eng.render_html(ctx))
    assert "Wi-Fi networks in range" in text and "-71 dBm" in text
    assert "2.4 GHz radio sensor" in text and "Busiest channel 11" in text
    md = eng.render_markdown(ctx)
    assert "| 11 | 90 |" in md and "| neighbour |" in md
    assert "listened on 2.4" not in text and "listened on 2.4" not in md    # not written down
    r["stats"]["wifi"] = {"bands": {"2.4": "listened", "5": "none"}}
    ctx = eng.build_context(r)
    for said in (plain(eng.render_html(ctx)), eng.render_markdown(ctx)):
        assert "Nobody listened on 5\u00a0GHz" in said.replace("5 GHz", "5\u00a0GHz")


RF = {                                              # the record of blue.esp_sensor
    "transport": "bridge", "window_start": "2026-01-01T00:00:00Z",
    "window_end": "2026-01-01T00:06:00Z", "window_seconds": 360, "heard_seconds": 340,
    "wifi_channels_heard": [6], "wifi_channel_hopping": False, "wifi_frames_seen": 1200,
    "sensor_restarts": 0, "sweep": "done", "sweep_reason": "", "sweep_passes": 70,
    "sweeps_ignored": 0, "band": "light use", "band_busy_pct": 4.2, "active_channels": 31,
    "swept_channels": 80,
    "wifi_channels": [{"wifi_channel": 1, "mhz": 2412, "busy_pct": 3.0, "lab": False},
                      {"wifi_channel": 6, "mhz": 2437, "busy_pct": 41.5, "lab": True}],
    "busiest_channels": [{"channel": 37, "mhz": 2437, "hits": 40, "busy_pct": 57.1,
                          "nearby": "Wi-Fi channel 6"}],
    "lab_wifi": {"channel": 6, "busy_pct": 41.5, "network": "<b>lab</b>"},
    "radios": [{"id": 1, "name": "NRF-A", "ok": True, "status": ""}],
    "detections": [{"type": "evil_twin", "severity": "medium", "relation": "ambient",
                    "source": "02:cc:00:00:00:01", "channel": 6, "count": 3}],
    "stations": [{"mac": "02:cc:00:00:00:02", "kind": "client", "ssid": "", "rssi": -60}],
    "notes": ["Wi-Fi attacks were watched for on channel 6 only."]}


def test_rf_section_reads_the_sensor_record():
    r = run()
    r["stats"]["rf"] = copy.deepcopy(RF)
    r["findings"] += [
        finding("f-o", "rf_wideband_activity", "medium", "esp:x", "Most of the band is busy",
                module="blue.esp_sensor", tags=["wireless", "esp", "rf"]),
        finding("f-q", "esp_radio_fault", "low", "esp:x", "ESP nRF24 radio not working",
                module="blue.esp_sensor", tags=["esp", "rf", "coverage"])]
    ctx = eng.build_context(r)
    html, md = eng.render_html(ctx), eng.render_markdown(ctx)
    section = plain(html.split('id="rf"')[1].split("<!-- All findings -->")[0])
    for text in ("light use (energy in 4.2% of the passes on average; 31 of 80 channels active)",
                 "channel 6, busy in 41.5% of the passes", "5m 40s of 6m 0s",
                 "Channel 6 (your network) 41.5%", "watched for on channel 6 only",
                 "02:cc:00:00:00:01", "not tied to yours", "NRF-A", "Most of the band is busy", "jammer"):
        assert text in section, text
    assert "Window start" not in section and "<b>lab" not in html
    assert "busy in 41.5% of the passes" in md and "watched for on channel 6 only" in md
    assert "### ESP32 RF sensor" in md
    # listed once, in its own section; a broken radio is a note, not a finding or an alarm
    assert not ctx["wireless"]["present"] and 'id="wifi"' not in html
    assert risk.finding_class(r["findings"][-1]) == "notice"
    assert not [b for b in ctx["banners"] if "radio" in b["title"]]
    assert ctx["overall"]["host"] == "10.0.0.20" and ctx["overall"]["grade"] == "C"


def test_every_field_the_real_sensor_module_records_is_shown(tmp_path, monkeypatch):
    # a silent sensor, read by the real module: the record has its real field names
    from contextlib import contextmanager

    from plugins.blue import esp_sensor as mod
    from tests.red.test_recon_nmap import make_ctx
    now = [1000.0]

    class Quiet:
        def readline(self):
            now[0] += 0.5
            return b""

        def write(self, data):
            return len(data)

    @contextmanager
    def opened(*_a, **_kw):
        yield Quiet()
    monkeypatch.setattr(mod, "_open_serial", opened)
    monkeypatch.setattr(mod, "_monotonic", lambda: now[0])
    monkeypatch.setattr(mod, "_now", lambda: now[0])
    monkeypatch.setattr(mod, "_wifi_links", lambda: [])
    monkeypatch.setattr(mod, "_own_macs", lambda: set())
    monkeypatch.setattr(mod, "_router", lambda: ("", ""))
    rctx = make_ctx(tmp_path)
    mod.EspSensor().run(rctx)
    rf = rctx.store.annotation("rf")
    assert eng._RF_TOLD - {"band_busy_pct", "active_channels", "swept_channels", "lab_wifi",
                           "wifi_channels"} <= set(rf)
    view = eng._rf_view({"rf": rf}, [], [])
    rows = {r["k"]: r["v"] for r in view["rows"]}
    assert rows["2.4 GHz band"] == rf["band"] and rf["sweep"] in rows["Channel sweep"]
    assert "Listened for" in rows and view["present"]


def test_wifi_and_rf_sections_absent_without_data():
    html = eng.render_html(eng.build_context(run()))
    assert 'id="wifi"' not in html and 'id="rf"' not in html


# --- 6. remediation, Markdown, multi-line text, PDF ------------------------- #
@pytest.mark.parametrize("ftype,tags,word", [
    ("wifi_open", ["wireless", "open"], "WPA3"),
    ("deauth_flood_src", ["wireless"], "802.11w"),
    ("evil_twin", ["wireless"], "access point"),
    ("arp_anomaly", ["recon"], "MAC"),
    ("mail_cred", ["pop3"], "TLS for mail"),
    ("snmp_community", ["snmp"], "SNMPv3"),
    ("tls-cert-expired", ["tls"], "Renew"),
    ("tls-self-signed", ["tls"], "trusted CA"),
])
def test_remediation_matches_the_finding_type(ftype, tags, word):
    assert word in remediation_for({"type": ftype, "severity": "medium", "tags": tags})["fix"]


def test_no_service_advice_for_findings_that_are_not_about_a_service():
    # "http" in the tags or "login" in the title used to pull in unrelated fixes
    git = {"type": "http-git-head-exposed", "severity": "high", "tags": ["http", "exposure"],
           "title": "Exposed .git repository", "detail": "x\n\nRemediation: Block  /.git/\n  paths."}
    assert remediation_for(git) == {"fix": "Block /.git/ paths.", "risk": ""}
    assert remediation_for({"type": "something_new", "severity": "high", "title": "login http",
                            "tags": ["http"]}) is None
    svc = {"type": "open_service", "severity": "low", "title": "oddsvc (4711/tcp) open"}
    assert remediation_for(svc)["general"] is True               # labelled as general advice
    assert split_remediation("no advice here") == ("no advice here", "")


def test_multiline_details_keep_their_line_breaks():
    out = "algorithms:\n  kex: (2)\n    curve25519\n    dh-group14"
    r = run(findings=[finding("f-s", "nse_info", "info", "10.0.0.3", "NSE ssh2-enum-algos",
                              module="red.nse_enum", detail=out)])
    ctx = eng.build_context(r)
    html = eng.render_html(ctx)
    assert 'class="f-detail pre">algorithms:\n  kex: (2)\n    curve25519' in html
    assert re.search(r"\.f-detail\{[^}]*white-space:pre-wrap", html)
    assert "    kex: (2)\n      curve25519" in eng.render_markdown(ctx)     # fenced + indented


HOSTILE = "<img src=x onerror=alert(1)> [x](http://203.0.113.9) `code` | *b* ![i](http://e/)"


def test_markdown_neutralises_hostile_names():
    r = run()
    r["assets"][0]["extra"]["identity"]["names"][0]["name"] = HOSTILE
    r["assets"].append({"ip": "02:aa:00:00:00:01", "kind": "wifi_ap", "ssid": HOSTILE})
    r["findings"].append(finding("f-h", "x", "high", "10.0.0.20", HOSTILE, detail=HOSTILE,
                                 evidence="a ``` b ` <img src=x> | c"))
    ctx = eng.build_context(r)
    ctx["console_lines"] = ["line", "```", "<img src=y>"]
    md = eng.render_markdown(ctx)
    # drop code (inert) and look at what is left
    fenced = re.sub(r"(?ms)^\s*(`{3,})\n.*?^\s*\1$", "", md)
    prose = re.sub(r"(`+)(?!`).+?(?<!`)\1(?!`)", "", fenced.replace("\\`", "'"))
    assert "<img" not in prose and not re.search(r"(?<!\\)\]\(http", prose)
    assert "&lt;img" in prose
    assert "\n````\nline\n```\n<img src=y>\n````\n" in md        # longer fence than the text
    # and the HTML stays escaped
    assert "<img src=x" not in eng.render_html(ctx)


@pytest.mark.parametrize("brk", ["\r", "\r\n", "\n", "\u2028", "\x0b", "\x85"])
@pytest.mark.parametrize("field", ["evidence", "detail"])
def test_no_line_break_escapes_a_markdown_block(brk, field):
    # CommonMark ends a line at a bare \r too: the next line then had no indent, which
    # closed the list item and its fence and let <img> through as live HTML
    markdown_it = pytest.importorskip("markdown_it")
    text = f"HTTP/1.1 200\nServer: a{brk}<img src=x onerror=alert(1)>\nX: y\nZ: ```"
    r = run(findings=[finding("f-r", "nse_info", "info", "10.0.0.3", "NSE http-headers",
                              module="red.nse_enum", **{field: text})])
    r["assets"][1]["scripts"] = {"http-headers": text}
    ctx = eng.build_context(r)
    ctx["console_lines"] = text.split("\n")
    md = eng.render_markdown(ctx)
    html = markdown_it.MarkdownIt("commonmark", {"html": True}).enable("table").render(md)
    assert "&lt;img src=x" in html and "<img" not in html
    assert "\r" not in md


def test_markdown_carries_the_host_and_discovery_detail_of_the_html():
    r = run()
    r["assets"][0].update(scripts={"ssl-cert": "Subject: CN=files\nIssuer: Lab CA"},
                          tls={"issuer": "Lab CA"}, http={"title": "File portal"})
    r["assets"].append({"ip": "198.51.100.7", "alive": True, "open_ports": [4444],
                        "ports": [{"port": 4444, "proto": "tcp", "service": "odd-svc",
                                   "product": "ProdX"}],
                        "extra": {"observed_by": "passive_intel"}})
    r["stats"]["recon"]["rescans"] = [{"target": "10.0.0.20", "seconds": 5, "services": 1}]
    ctx = eng.build_context(r)
    html, md = plain(eng.render_html(ctx)), eng.render_markdown(ctx)
    for text in ("Subject: CN=files", "Lab CA", "File portal", "198.51.100.7",
                 "4444/tcp odd-svc ProdX", "Round 1: calling every address", "tshark is not installed",
                 "Port scans of selected hosts", "nmap calls it pcsync-https"):
        assert text in html, text
        assert text in md, text


def test_markdown_lists_and_tables_are_well_formed():
    r = run()
    r["findings"] += [finding(f"f-r{i}", "x", "high", "10.0.0.3", f"Risk {i}") for i in range(4)]
    r["assets"][0]["scripts"] = {"ssl-cert": "a\nb"}
    r["assets"].append({"ip": "198.51.100.7", "alive": True, "open_ports": [4444]})
    r["stats"]["recon"]["rescans"] = [{"target": "10.0.0.20", "seconds": 5, "services": 1}]
    md = eng.render_markdown(eng.build_context(r))
    for i in range(1, 6):                       # one numbered item per line
        assert len(re.findall(rf"(?m)^{i}\. \[", md)) == 1
    assert not re.search(r"\S\d\. \[(?:high|medium)\]", md)
    lines = md.splitlines()
    for n, line in enumerate(lines):
        if line.startswith("#"):
            assert lines[n - 1] == "" if n else True             # nothing fused to a heading
        if re.fullmatch(r"\|(?:-+\|)+", line):
            cols = line.count("|")
            row = n + 1
            assert len(re.findall(r"(?<!\\)\|", lines[n - 1])) == cols
            while row < len(lines) and lines[row].startswith("|"):
                assert len(re.findall(r"(?<!\\)\|", lines[row])) == cols, lines[row]
                row += 1


def test_markdown_has_the_same_key_sections():
    md = eng.render_markdown(eng.build_context(run()))
    for title in ("## Executive summary", "## Scan coverage", "## Findings by host",
                  "## All findings", "## Asset inventory", "## Scan notes"):
        assert title in md
    assert "What was not covered" in md and "10.0.0.77" in md


def test_pdf_failure_says_what_to_do(tmp_path, monkeypatch):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    (cfg.results_dir / "r.json").write_text(json.dumps(run(run_id="r")), encoding="utf-8")

    class Broken:                               # the import error of missing pango
        def find_spec(self, name, path=None, target=None):
            if name == "weasyprint":
                print("WeasyPrint could not import some external libraries")
                raise OSError("cannot load library 'libpango-1.0-0'")
            return None
    monkeypatch.delitem(sys.modules, "weasyprint", raising=False)
    monkeypatch.setattr(sys, "meta_path", [Broken(), *sys.meta_path])
    out, ctx = eng.generate_report("r", cfg, want_pdf=True)
    assert "pdf" not in out and out["html"].exists()
    assert "libpango" in ctx["pdf_error"] and "apt install" in ctx["pdf_error"]


# --- 7. topology ------------------------------------------------------------ #
def _node(ip, device="", confidence="", grade="A"):
    return {"target": ip, "kind": "host", "grade": grade, "score": 0, "alive": True,
            "has_asset": True, "port_count": 0, "open_ports": [], "device_type": device,
            "device_confidence": confidence, "findings": []}


def test_recorded_gateway_beats_every_guess():
    hosts = [_node("10.0.0.1", "Router / gateway", "high"), _node("10.0.0.9")]
    m = build_network_map(hosts, "10.0.0.0/24", gateway_ip="10.0.0.9")
    assert m["gateway_ip"] == "10.0.0.9" and m["gateway_assumed"] is False


def test_router_beats_access_point_and_weak_guesses_are_marked():
    hosts = [_node("10.0.0.10", "Wireless access point"), _node("10.0.0.254", "Router / gateway")]
    assert build_network_map(hosts, "10.0.0.0/24")["gateway_ip"] == "10.0.0.254"
    weak = build_network_map([_node("10.0.0.7", "Router / DNS gateway", "low"),
                              _node("10.0.0.8")], "10.0.0.0/24")
    assert weak["gateway_assumed"] is True and "GW?" in weak["topology_svg"]


def test_dot1_rule_needs_a_dot1_address():
    hosts = [_node("10.0.0.129"), _node("10.0.0.130")]
    assert build_network_map(hosts, "10.0.0.128/25")["gateway_ip"] is None


def test_run_facts_reach_the_map():
    assert known_facts({"network": {"gateway": "10.0.0.20", "scanner_ips": ["10.0.0.3", "x"]}}) \
        == ("10.0.0.20", frozenset({"10.0.0.3"}))
    r = run()
    r["stats"]["network"] = {"gateway": "10.0.0.20", "scanner_ips": ["10.0.0.3"]}
    topo = eng.build_context(r)["topology"]
    assert topo["gateway_ip"] == "10.0.0.20" and topo["appliance_ip"] == "10.0.0.3"


def test_unassessed_host_is_labelled_on_the_map():
    topo = eng.build_context(run())["topology"]
    assert "10.0.0.100 - Phone or tablet - not assessed" in topo["topology_svg"]
    assert {r["ip"]: r["grade"] for r in topo["fallback_rows"]}["10.0.0.100"] == "not assessed"


def test_a_device_the_scan_did_not_name_is_told_by_what_it_shows():
    """The same words as on the Assets page, with the evidence; the scan's own conclusion
    keeps its reason and how sure it was."""
    r = run()
    r["stats"]["network"] = {"gateway": "10.0.0.20", "scanner_ips": []}
    r["assets"].append(asset("10.0.0.7", "24:6f:28:00:00:07", vendor="Espressif Inc.",
                             ports=[port(6053, "unknown")]))
    r["assets"].append(asset("10.0.0.8", "24:6f:28:00:00:08", vendor="ACME Widgets Ltd"))
    ctx = eng.build_context(r)
    device = {h["target"]: h["device"] for h in ctx["hosts"]}
    assert device["10.0.0.7"] == {"text": "Smart-home device", "confidence": "",
                                  "why": "Port 6053 is open: ESPHome devices are controlled there."}
    assert device["10.0.0.20"]["text"] == "Router"              # the run's own way out
    assert device["10.0.0.8"] == {"text": "", "why": "", "confidence": ""}
    html, md = eng.render_html(ctx), eng.render_markdown(ctx)
    for page in (html, md):
        assert "ESPHome devices are controlled there" in page and "Smart-home device" in page
    assert {a["ip"]: a["device"] for a in ctx["inventory"]}["10.0.0.7"] == "Smart-home device"


# --- charts and page weight ------------------------------------------------- #
def test_charts_carry_text_and_survive_print_and_light_mode():
    html = eng.render_html(eng.build_context(run()))
    # every bar prints its number next to it
    bars = re.findall(r'<div class="bar">(.*?)</div>', html, flags=re.S)
    assert bars and all(re.search(r'<span class="bn">[^<]+</span>', b) for b in bars)
    assert "@media print" in html and "prefers-color-scheme:light" in html
    # light text in the donut sits on its own dark disc
    assert re.search(r'<circle cx="90" cy="90" r="54" fill="#111826"/>', html)


def test_page_stays_light_with_many_long_findings():
    r = run()
    r["findings"] += [finding(f"f-x{i}", "nse_info", "info", "10.0.0.20", f"NSE s{i}",
                              module="red.nse_enum", detail="y" * 4000) for i in range(100)]
    html = eng.render_html(eng.build_context(r))
    assert html.count("y" * 4000) == 100                         # in full, once each
    assert len(html) < 700_000


def test_small_helpers():
    assert [duration_text(x) for x in (0.6, 44.3, 242.6, 3700, 200000, None, "x")] == \
        ["0.6s", "44s", "4m 3s", "1h 1m", "2d 7h", "", ""]
    assert reason_text("budget: chain_wall_clock_seconds=600 exceeded") == \
        "the follow-up time budget of 10m 0s ran out"
    assert reason_text("something new") == "something new"
    assert build_coverage({}, {})["present"] is False


# --------------------------------------------------------------------------- #
# one fact, one row; and what the scan itself did to the network
# --------------------------------------------------------------------------- #
def _with(recon=None, findings=()):
    run = copy.deepcopy(V5)
    run["stats"].setdefault("recon", {}).update(recon or {})
    run["findings"] = list(run["findings"]) + list(findings)
    return run


def test_the_same_finding_on_many_hosts_is_one_row_naming_them_all():
    many = [finding(f"m-{n}", "open_service", "low", f"10.0.0.{n}", "esp-ota (3232/tcp) open",
                    evidence="3232/tcp esp-ota") for n in (9, 100, 30)]
    other = finding("m-x", "open_service", "low", "10.0.0.31", "esp-ota (3232/tcp) open",
                    evidence="3232/tcp esp-ota ESPHome 1.2")            # says something else
    ctx = eng.build_context(_with(findings=many + [other]))
    rows = [r for r in ctx["finding_rows"] if r["title"].startswith("esp-ota")]
    assert [(r["hosts"], r["host_count"]) for r in rows] == [
        (["10.0.0.9", "10.0.0.30", "10.0.0.100"], 3), (["10.0.0.31"], 1)]
    assert sum(len(r["ids"]) for r in ctx["finding_rows"]) == len(ctx["all_findings"])
    page = eng.render_html(ctx)
    assert page.count('data-fid="m-9 m-100 m-30"') == 1 and "<strong>3 hosts</strong>" in page
    assert "3 hosts: 10.0.0.9, 10.0.0.30, 10.0.0.100" in eng.render_markdown(ctx)


def test_a_long_host_list_is_cut_and_says_so():
    many = [finding(f"m-{n}", "open_service", "low", f"10.0.0.{n}", "x (1/tcp) open")
            for n in range(1, 61)]
    row, = [r for r in eng.build_context(_with(findings=many))["finding_rows"]
            if r["title"].startswith("x (1")]
    assert row["host_count"] == 60 and len(row["hosts"]) == 40 and row["more_hosts"] == 20


def test_a_scan_that_took_devices_offline_says_so_before_anything_else():
    run = _with({"stopped_answering": ["10.0.0.20", "10.0.0.3"],
                 "long_sweep_unfinished": ["10.0.0.100"]},
                [finding("s-1", "scan_side_effect", "medium", "10.0.0.0/24",
                         "Long port sweep ended early: 2 device(s) stopped answering",
                         tags=["coverage", "side-effect"])])
    ctx = eng.build_context(run)
    first = ctx["banners"][0]
    assert first["warn"] and first["title"].startswith("2 devices stopped answering")
    assert "10.0.0.3, 10.0.0.20" in first["text"] and "ended early" in first["text"]
    # it is about the scan, not about the network's security: listed, never graded
    assert "scan_side_effect" not in {f["type"] for f in ctx["all_findings"]}
    assert risk.finding_class(run["findings"][-1]) == "notice"
    gap, = [g for g in ctx["coverage"]["gaps"] if g["key"] == "sweep_unfinished"]
    assert gap["items"] == ["10.0.0.100"] and gap["warn"]


def test_small_devices_left_out_of_the_long_sweep_are_named_without_alarm():
    ctx = eng.build_context(_with({"small_devices_spared": ["10.0.0.20"]}))
    gap, = [g for g in ctx["coverage"]["gaps"] if g["key"] == "small_devices"]
    assert gap["items"] == ["10.0.0.20"] and not gap["warn"]
    assert not any("small device" in b["title"].lower() for b in ctx["banners"])


def test_a_scan_without_version_detection_does_not_claim_zero_service_details():
    run = _with({"services_requested": False, "hosts_with_service_detail": 0})
    for a in run["assets"]:
        for p in a["ports"]:
            p.update(product="", version="", method="table")
    cov = eng.build_context(run)["coverage"]
    assert "did not ask what runs" in cov["headline"] and "gave service" not in cov["headline"]
    assert [f["label"] for f in cov["funnel"]] == ["Hosts found", "Port-scanned"]
    asked = eng.build_context(_with({"services_requested": True}))["coverage"]
    assert len(asked["funnel"]) == 3


def test_one_method_is_not_described_as_luck():
    run = copy.deepcopy(V5)
    run["stats"]["discovery"].update(single_source=["10.0.0.3"],
                                     by_method={"arp-sweep": 2, "passive": 1})
    notes = " ".join(eng.build_context(run)["coverage"]["notes"])
    assert "could have missed" not in notes and "confirmed by one method" in notes


# --------------------------------------------------------------------------- #
# one device at two addresses
# --------------------------------------------------------------------------- #
PHONE = "02:00:00:00:00:77"


def _moved(**recon):
    """A phone that got a new address during the scan: .7 first, .5 at the end, where its
    ports answered."""
    r = _with({"hosts_port_scanned": 4, **recon})
    for ip, when, late, ports in (("10.0.0.7", 15.8, False, []),
                                  ("10.0.0.5", 7942.7, True, [port(46888, "")])):
        a = asset(ip, PHONE, ports=ports, device_type="Phone", device_reasoning="x")
        a["extra"]["discovery"].update(first_seen_s=when, late=late)
        r["assets"].append(a)
    return r


def test_a_device_at_two_addresses_is_counted_once_and_named():
    ctx = eng.build_context(_moved(late=["10.0.0.5"], long_sweep_no_answer=["10.0.0.7"]))
    assert (ctx["stats"]["hosts_up"], ctx["stats"]["devices_up"]) == (5, 4)
    html, md = plain(eng.render_html(ctx)), eng.render_markdown(ctx)
    assert "Hosts up (4 devices)" in html and "| Hosts up | 5 (4 devices, some at two" in md
    note, = [n for n in ctx["coverage"]["notes"] if "hardware address" in n]
    assert note.startswith("10.0.0.5 and 10.0.0.7 have") and "probably one device" in note \
        and "ARP spoofing" in note                 # it can also be an attack
    gaps = {g["key"]: g["items"] for g in ctx["coverage"]["gaps"]}
    assert gaps["late"] == ["10.0.0.5 · the same device as 10.0.0.7"]
    assert gaps["sweep_no_answer"] == ["10.0.0.7 · the same device as 10.0.0.5"]
    for ip, other in (("10.0.0.5", "10.0.0.7"), ("10.0.0.7", "10.0.0.5")):
        said, = [f["v"] for f in _host(ctx, ip)["facts"] if f["k"] == "Same device as"]
        assert said == f"{other} (probably: it has the same hardware address)"
    phones, = [c for c in ctx["topology"]["composition_legend"] if c["name"].startswith("Phones")]
    assert phones["count"] == 3                                 # two others, and this one once
    # nothing to add when every address is a device of its own
    usual = eng.build_context(run())
    assert usual["stats"]["devices_up"] == 3 and "Hosts up (" not in plain(eng.render_html(usual))


def test_addresses_behind_a_repeater_stay_separate_devices():
    r = _moved()
    r["assets"].append(asset("10.0.0.8", PHONE))
    ctx = eng.build_context(r)
    assert ctx["stats"]["devices_up"] == ctx["stats"]["hosts_up"] == 6
    note, = [n for n in ctx["coverage"]["notes"] if "hardware address" in n]
    assert "10.0.0.5, 10.0.0.7 and 10.0.0.8" in note and "repeater" in note
    assert not any(f["k"] == "Same device as" for h in ctx["hosts"] for f in h["facts"])


def test_a_radio_is_linked_to_the_main_address_of_its_device():
    r = _moved()
    r["assets"].reverse()                                       # whatever the order
    r["assets"].append({"ip": PHONE, "mac": PHONE, "kind": "wifi_client", "signal": "-60"})
    r["findings"].append(finding("w-1", "deauth_flood_src", "low", PHONE, "Deauth",
                                 module="blue.esp_sensor", tags=["wireless", "asset:10.0.0.5"]))
    assert eng.build_context(r)["wireless"]["clients"][0]["host"] == "10.0.0.5"
    assert risk.wifi_owner(r)(r["findings"][-1]) == "10.0.0.5"


@pytest.mark.parametrize("key", ["long_sweep_no_answer", "long_sweep_unfinished"])
def test_a_host_the_long_sweep_did_not_reach_is_partly_scanned(key):
    ctx = eng.build_context(_with({key: ["10.0.0.3", "10.0.0.20"]}))
    quiet, files = _host(ctx, "10.0.0.3"), _host(ctx, "10.0.0.20")
    assert quiet["assessed"]["status"] == "partial" and not quiet["graded"]
    assert "other ports are unknown" in quiet["assessed"]["reason"]
    assert files["assessed"]["status"] == "partial" and files["grade"] == "C"    # what was found
    cov = ctx["coverage"]
    assert cov["scanned"] == 0 and "2 were scanned in part" in cov["headline"]
    assert "1 was not, so its open ports" in cov["headline"]
    # not the same as a sweep that ran out of time
    assert "sweep_timed_out" not in {g["key"] for g in cov["gaps"]}
    assert "open ports: unknown" in eng.render_markdown(ctx)


def test_phones_that_left_the_long_sweep_do_not_make_the_coverage_poor():
    r = _with({"long_sweep_no_answer": ["10.0.0.3"], "not_port_scanned": []}, ())
    r["findings"] = [f for f in r["findings"] if f["finding_id"] != "f-4"]
    r["assets"] = r["assets"][:2]
    ctx = eng.build_context(r)
    assert ctx["coverage"]["level"] == "partial" and not any(
        "poor" in b["title"] for b in ctx["banners"])


# --------------------------------------------------------------------------- #
# whose Wi-Fi, and how it reads
# --------------------------------------------------------------------------- #
def test_a_repeaters_wifi_is_not_put_on_the_router():
    """The router's own radio was heard too, so the other access point is another device."""
    far = "02:cc:00:00:00:01"
    wps = finding("f-w", "wifi_wps", "low", far, "WPS enabled: LabNet", module="red.wifi_scan",
                  tags=["wireless", "wps", "wifi_ap", "own_network"])

    def owner(*radios):
        r = run(findings=[wps])
        r["stats"]["network"] = {"gateway": "10.0.0.3"}
        r["assets"] += [{"ip": m, "mac": m, "kind": "wifi_ap", "ssid": "LabNet"} for m in radios]
        return risk.wifi_owner(r)(wps)
    assert owner() == owner(far) == "10.0.0.3"                  # nothing says otherwise
    assert owner(far, "02:00:00:00:00:03") == ""                # its network port's address
    assert owner(far, "02:00:00:00:00:05") == ""                # or one next to it


def test_the_wifi_of_a_host_is_a_sentence_without_an_unknown_signal():
    def says(**wifi):
        r = run()
        r["assets"][0]["extra"]["wifi"] = wifi
        return [f["v"] for f in _host(eng.build_context(r), "10.0.0.20")["facts"]
                if f["k"] == "Wi-Fi"]
    ap = "02:cc:00:00:00:01"
    assert says(role="client", ap=ap, ssid="LabNet", channel="6", signal="-61", seen_by="kismet") \
        == [f"client of LabNet ({ap}), channel 6, -61 dBm, heard by Kismet"]
    assert says(role="client", ap=ap, ssid="LabNet", channel="6", signal="-1",
                seen_by="airodump-ng") == [f"client of LabNet ({ap}), channel 6, heard by airodump-ng"]
    assert says(role="access point", ssid="LabNet") == ["access point of LabNet"]
    assert says(signal="-1") == []


def test_the_headline_counts_what_the_host_cards_show():
    """A finding about the radio of a scanned host is on its card and in its grade."""
    ours, theirs = "02:00:00:00:00:20", "02:cc:00:00:00:09"
    tags = ["wireless", "esp", "detection"]
    r = _with(findings=[
        finding("e-1", "deauth_flood_src", "high", ours, "Deauth", module="blue.esp_sensor",
                tags=[*tags, "asset:10.0.0.20"]),
        finding("e-2", "deauth_flood_src", "high", theirs, "Deauth", module="blue.esp_sensor",
                tags=tags)])
    ctx = eng.build_context(r)
    cards = sum(f["severity"] == "high" for h in ctx["hosts"] for f in h["findings"])
    assert ctx["stats"]["by_severity"]["high"] == cards == 1


# --------------------------------------------------------------------------- #
# what is said about a CVE match
# --------------------------------------------------------------------------- #
def _cve(cve, number, *tags, epss="0.5", host="10.0.0.20"):
    return finding(f"{cve}-{number}", "vuln", "high", host, f"{cve} — x ({number}/tcp)",
                   module="blue.vuln_match",
                   tags=["vuln", f"cve:{cve}", f"port:{number}", f"epss:{epss}", *tags])


def test_cve_rows_say_what_limits_a_match():
    def status(*findings):
        row, = eng._cve_rows(list(findings))
        return row["status"]
    one = "CVE-2021-1"
    assert status(_cve(one, 22)) == "to verify"
    assert status(_cve(one, 22, "conditional")) \
        == "to verify; only on specific platforms or configurations"
    assert "client program" in status(_cve(one, 22, "client-only"))
    assert status(_cve(one, 22, "tested-negative")) == "tested, not confirmed"
    # one row covers all ports of the host: a remark about some of them names them
    assert status(_cve(one, 22, "tested-negative"), _cve(one, 80)) \
        == "to verify; tested, not confirmed (port 22)"
    assert status(_cve(one, 22, "tested-negative"), _cve(one, 80, "tested-negative")) \
        == "tested, not confirmed"
    confirmed = finding("c", "vuln_confirmed", "high", "10.0.0.20", f"{one} CONFIRMED",
                        module="red.cve_verify",
                        tags=["vuln", "cve-verified", f"cve:{one}", "port:80"])
    assert status(_cve(one, 22, "tested-negative"), _cve(one, 80), confirmed) \
        == "verified on port 80"


def test_a_cve_that_was_tested_and_not_confirmed_ranks_below_the_untested():
    r = run(findings=[_cve("CVE-2021-1", 22, "tested-negative", epss="0.94"),
                      _cve("CVE-2021-2", 22, epss="0.1"),
                      _cve("CVE-2021-3", 22, "tested-negative", "kev", "conditional", epss="0.2")])
    ctx = eng.build_context(r)
    assert [v["cve"] for v in ctx["prioritized"]] == ["CVE-2021-3", "CVE-2021-2", "CVE-2021-1"]
    assert all(v["severity"] == "high" for v in ctx["prioritized"])         # not cleared
    top = ctx["exec_summary"]["top_risks"]
    assert [t["label"] for t in top] == ["CVE-2021-3", "CVE-2021-2", "CVE-2021-1"]
    assert top[0]["note"] == ("Tested, not confirmed; only on specific platforms or "
                              "configurations") and top[1]["note"] == ""
    for text in (plain(eng.render_html(ctx)), eng.render_markdown(ctx)):
        assert "only on specific platforms or configurations" in text


def test_a_negative_test_on_one_host_does_not_clear_the_others():
    one, two = _cve("CVE-2021-1", 22, "tested-negative"), _cve("CVE-2021-1", 22, host="10.0.0.21")

    def note(*fs):
        top = eng.build_context(run(findings=list(fs)))["exec_summary"]["top_risks"]
        assert len(top) == 1
        return top[0]["note"]

    assert note(one, two) == note(two, one) == "10.0.0.20: tested, not confirmed"
    assert note(one, dict(two, tags=one["tags"])) == "Tested, not confirmed"
    proof = finding("c", "vuln_confirmed", "high", "10.0.0.21", "CVE-2021-1 CONFIRMED",
                    module="red.cve_verify", tags=["vuln", "cve-verified", "cve:CVE-2021-1", "port:22"])
    assert note(one, two, proof) == "10.0.0.20: tested, not confirmed"


def test_what_nuclei_reported_is_not_ranked_down_by_another_check():
    r = run(findings=[_cve("CVE-2021-1", 22, "tested-negative", epss="0.94"),
                      finding("n", "nuclei_finding", "high", "10.0.0.20", "CVE-2021-1", module="red.pd_scan",
                              tags=["vuln", "nuclei", "cve:CVE-2021-1", "port:22"]),
                      _cve("CVE-2021-2", 22, epss="0.1")])
    rows = eng.build_context(r)["prioritized"]
    assert [v["cve"] for v in rows] == ["CVE-2021-1", "CVE-2021-2"]
    assert rows[0]["status"] == "reported by nuclei; tested, not confirmed"


# --------------------------------------------------------------------------- #
# wording
# --------------------------------------------------------------------------- #
def test_a_title_that_names_the_address_is_not_followed_by_it():
    title = "Known hole on an exposed service — 10.0.0.20"
    r = run(findings=[
        finding("c-1", "chain_x", "critical", "10.0.0.20", title, module="correlate", tags=["chain"]),
        finding("p-1", "ids_alert", "high", "203.0.113.2", "Alert for 203.0.113.21", module="blue.ids_monitor"),
        finding("p-2", "ids_alert", "high", "203.0.113.2", "Alert for 203.0.113.2.", module="blue.ids_monitor")])
    ctx = eng.build_context(r)
    html, md = plain(eng.render_html(ctx)), eng.render_markdown(ctx)
    assert f"{title} · 10.0.0.20" not in html and f"{title} — 10.0.0.20" not in md and title in md
    assert "Alert for 203.0.113.21 (203.0.113.2)" in md and "Alert for 203.0.113.21 · 203.0.113.2" in html
    assert "Alert for 203.0.113.2. (" not in md


def test_one_is_written_in_the_singular():
    ctx = eng.build_context(run())
    svg = "".join(str(ctx["topology"][k]) for k in ("topology_svg", "composition_svg",
                                                    "exposure_svg", "caption", "aria"))
    assert not re.search(r"\b1 (?:ports|hosts|devices)\b", svg)
    assert "1 host" in svg and "3 ports" in svg


def test_a_port_kept_from_the_port_check_is_not_blamed_on_a_timeout():
    for n, words in ((1, "did not return it"), (3, "did not return them")):
        note, = [x for x in eng.build_context(_with({"restored_ports": n}))["coverage"]["notes"]
                 if "kept from the port check" in x]
        assert words in note and "timed out" not in note


def test_the_sensor_card_calls_findings_findings():
    r = run()
    r["assets"].append({"ip": "esp:/dev/ttyX", "kind": "esp_sensor", "alive": True,
                        "extra": {"findings_emitted": 7}})
    rows = eng.build_context(r)["rf"]["sensors"][0]["rows"]
    assert {"k": "Findings in this run", "v": "7"} in rows
