"""Tests for the reporting module (Pass 1): rendering, grading, grouping,
escaping, and graceful PDF fallback. No real WeasyPrint is exercised."""
from __future__ import annotations

import json
import os
import sys

import pytest

from core.config import Config
from reporting import report_engine as eng
from reporting import risk


# A rich run with every severity incl. high + critical, and an XSS attempt in
# device-controlled fields (title + evidence).
RICH = {
    "schema_version": 1,
    "run_id": "20260101T000000_full_audit_abc123",
    "workflow": "full_audit",
    "target": "10.0.0.0/24",
    "started_at": "2026-01-01T00:00:00Z",
    "finished_at": "2026-01-01T00:02:30Z",
    "findings": [
        {"finding_id": "f-1", "module": "red.recon_nmap", "type": "open_service",
         "severity": "critical", "target": "10.0.0.5",
         "title": "<script>alert(1)</script> telnet (23/tcp) open",
         "detail": "cleartext", "evidence": "23/tcp telnet <script>alert('x')</script>",
         "timestamp": "2026-01-01T00:01:00Z", "tags": ["network", "telnet"]},
        {"finding_id": "f-2", "module": "red.recon_nmap", "type": "open_service",
         "severity": "high", "target": "10.0.0.5", "title": "ftp (21/tcp) open",
         "detail": "cleartext", "evidence": "21/tcp ftp",
         "timestamp": "2026-01-01T00:01:01Z", "tags": ["network", "ftp"]},
        {"finding_id": "f-3", "module": "red.recon_nmap", "type": "open_service",
         "severity": "low", "target": "10.0.0.6", "title": "http (80/tcp) open",
         "detail": "no TLS", "evidence": "80/tcp http",
         "timestamp": "2026-01-01T00:01:02Z", "tags": ["network", "http"]},
        {"finding_id": "f-4", "module": "red.recon_nmap", "type": "open_service",
         "severity": "info", "target": "10.0.0.6", "title": "ssh (22/tcp) open",
         "detail": "", "evidence": "22/tcp ssh",
         "timestamp": "2026-01-01T00:01:03Z", "tags": ["network", "ssh"]},
    ],
    "assets": [
        {"ip": "10.0.0.5", "alive": True, "mac": "AA:BB:CC:DD:EE:FF", "vendor": "Acme",
         "hostname": "h5", "open_ports": [21, 23], "os_guess": "Linux"},
        {"ip": "10.0.0.6", "alive": True, "mac": "", "vendor": "", "hostname": "",
         "open_ports": [22, 80], "os_guess": ""},
    ],
    "stats": {"hosts_up": 2, "assets_total": 2, "findings_total": 4,
              "findings_by_severity": {"info": 1, "low": 1, "medium": 0,
                                       "high": 1, "critical": 1}},
}

EMPTY = {
    "schema_version": 1, "run_id": "20260101T010000_quick_recon_empty0",
    "workflow": "quick_recon", "target": "10.0.0.0/24",
    "started_at": "2026-01-01T01:00:00Z", "finished_at": "2026-01-01T01:00:01Z",
    "findings": [], "assets": [],
    "stats": {"hosts_up": 0, "assets_total": 0, "findings_total": 0,
              "findings_by_severity": {"info": 0, "low": 0, "medium": 0,
                                       "high": 0, "critical": 0}},
}


# --- risk scoring ---------------------------------------------------------
def test_risk_weights_and_grades():
    assert risk.score(RICH["findings"]) == 16 + 8 + 1 + 0        # = 25
    assert risk.grade_for_score(0) == "A"
    assert risk.grade_for_score(3) == "B"
    assert risk.grade_for_score(4) == "C"
    assert risk.grade_for_score(8) == "D"
    assert risk.grade_for_score(16) == "F"
    assert risk.grade_for_score(25) == "F"


# --- rich render: grade, grouping, ordering, remediation, escaping --------
def test_rich_context_grading_and_grouping():
    ctx = eng.build_context(RICH)
    # The run is graded by its WORST HOST (24), no longer by the sum over all hosts
    # (25): adding hosts up made every larger network an F.
    assert ctx["overall"]["grade"] == "F"
    assert ctx["overall"]["score"] == 24 and ctx["overall"]["host"] == "10.0.0.5"

    # one card per host, in address order
    targets = [h["target"] for h in ctx["hosts"]]
    assert targets == ["10.0.0.5", "10.0.0.6"]
    h5 = ctx["hosts"][0]
    assert h5["grade"] == "F" and h5["score"] == 24
    assert [f["severity"] for f in h5["findings"]] == ["critical", "high"]  # sorted
    assert ctx["hosts"][1]["grade"] == "B"           # low+info -> 1

    # all findings sorted critical -> info
    assert [f["severity"] for f in ctx["all_findings"]] == \
        ["critical", "high", "low", "info"]

    # inventory carries per-host grade
    inv = {a["ip"]: a for a in ctx["inventory"]}
    assert inv["10.0.0.5"]["grade"] == "F"
    assert inv["10.0.0.6"]["grade"] == "B"


def test_rich_html_render_and_escaping():
    html = eng.render_html(eng.build_context(RICH))

    # grade rendered in hero, hosts grouped into sections
    assert 'data-grade="F"' in html
    assert 'data-host="10.0.0.5"' in html and 'data-host="10.0.0.6"' in html

    # remediation text present
    assert "Disable Telnet" in html
    assert "SFTP" in html                             # ftp remediation

    # formula in footer
    assert "Risk score =" in html

    # attacker payloads from title/evidence never appear raw in the document...
    assert "<script>alert(1)</script>" not in html
    assert "<script>alert('x')</script>" not in html
    # ...and the visible (HTML body) copies are entity-escaped
    assert "&lt;script&gt;" in html


def test_rich_markdown_render():
    md = eng.render_markdown(eng.build_context(RICH))
    assert md.startswith("# Sentinel report")
    assert "Overall grade: F" in md
    assert "Disable Telnet" in md
    assert "| Severity | Host | Title | Module | Evidence |" in md


_MAP_RUN = {
    "schema_version": 1, "run_id": "20260101T000000_full_audit_map000",
    "workflow": "full_audit", "target": "10.77.1.0/24",
    "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:02:00Z",
    "findings": [
        {"finding_id": "f-1", "module": "red.recon_nmap", "type": "open_service",
         "severity": "critical", "target": "10.77.1.9", "title": "telnet (23/tcp) open",
         "detail": "cleartext", "evidence": "23/tcp telnet", "tags": ["port:23"]},
    ],
    "assets": [
        {"ip": "10.77.1.1", "alive": True, "kind": "host", "open_ports": [53, 80],
         "device_type": "Router / IoT gateway", "vendor": "TP-Link", "hostname": "gw"},
        {"ip": "10.77.1.9", "alive": True, "kind": "host", "open_ports": [23],
         "device_type": ""},
        {"ip": "AA:BB:CC:DD:EE:FF", "alive": True, "kind": "wifi_ap", "vendor": "x"},
    ],
    "stats": {"hosts_up": 2, "scope": ["10.77.1.0/24"],
              "findings_by_severity": {"critical": 1, "high": 0, "medium": 0,
                                       "low": 0, "info": 0}},
}


def test_network_map_in_html_and_markdown():
    ctx = eng.build_context(_MAP_RUN)
    assert ctx["topology"] and ctx["topology"]["present"]
    html = eng.render_html(ctx)
    assert "Network map" in html
    assert "10.77.1.1" in html                         # gateway IP surfaced
    assert "Host list (text)" in html
    assert "planned for a future release" not in html  # dead copy replaced
    md = eng.render_markdown(ctx)
    assert "## Network map" in md
    assert "| IP | Name | Device | Vendor | Grade | Ports |" in md


def test_empty_run_has_no_network_map():
    ctx = eng.build_context(EMPTY)
    assert ctx["topology"] is None
    assert "Network map" not in eng.render_html(ctx)
    assert "## Network map" not in eng.render_markdown(ctx)


def test_topology_shortcut_gated_on_network_map():
    # The report's 'View topology' shortcut(s) appear only when the run has a drawable
    # map — both the header button and the in-section link are gated the same way, so a
    # map-less report never dangles a button that leads to an empty topology page.
    present = eng.render_html(eng.build_context(_MAP_RUN))
    assert "View interactive network topology" in present     # header button present
    assert present.count("/topology?run=") >= 2               # header + beside the map
    empty = eng.render_html(eng.build_context(EMPTY))
    assert "/topology?run=" not in empty                      # gated out, no dangling link


# --- report-audit fixes ----------------------------------------------------
_AUDIT_RUN = {
    "schema_version": 1, "run_id": "20260101T010000_full_spectrum_audit0",
    "workflow": "full_spectrum", "target": "10.77.1.0/24",
    "started_at": "2026-01-01T01:00:00Z", "finished_at": "2026-01-01T01:05:00Z",
    "findings": [
        {"finding_id": "f-1", "module": "red.recon_nmap", "type": "open_service",
         "severity": "high", "target": "10.77.1.5", "title": "SMB exposed",
         "detail": "file sharing reachable", "evidence": "139/tcp netbios-ssn",
         "tags": ["port:139"]},
    ],
    "assets": [
        {"ip": "10.77.1.5", "alive": True, "kind": "host", "open_ports": [139]},
        {"ip": "10.77.1.6", "alive": True, "kind": "host", "open_ports": [80]},
        {"ip": "AA:BB:CC:DD:EE:01", "alive": True, "kind": "wifi_ap", "vendor": "x"},
        {"ip": "AA:BB:CC:DD:EE:02", "alive": True, "kind": "wifi_client", "vendor": "y"},
        {"ip": "esp:/dev/ttyACM0", "alive": True, "kind": "esp_sensor"},
    ],
    # stats.hosts_up inflated to ALL kinds (2 host + 3 non-host) — the report must
    # reconcile the KPI to the 2 alive host-kind assets.
    "stats": {"hosts_up": 5, "scope": ["10.77.1.0/24"],
              "enrichment": {"profile": "max", "max_depth": 10, "max_total_tasks": 100,
                             "wall_clock_seconds": 1000,
                             "enabled_categories": ["detect", "cve_match", "nse"],
                             "nse_categories": ["default", "vuln"],
                             "credentialed": True},
              "findings_by_severity": {"critical": 0, "high": 1, "medium": 0,
                                       "low": 0, "info": 0}},
}


def test_hosts_up_counts_alive_host_kind_only():
    # KPI reconciled with the host inventory (2), not stats.hosts_up (5, all kinds).
    ctx = eng.build_context(_AUDIT_RUN)
    assert ctx["stats"]["hosts_up"] == 2
    assert len(ctx["inventory"]) == 2                 # inventory agrees


def test_network_map_counts_link_layer_devices():
    # The 3 non-host (no-IP) assets feed the map's maconly count + caption.
    ctx = eng.build_context(_AUDIT_RUN)
    assert ctx["topology"]["maconly_count"] == 3
    assert "link-layer" in ctx["topology"]["caption"]
    assert "+3 link-layer" in ctx["topology"]["caption"]


def test_pill_badge_css_present_in_html():
    # .pill badges (severity/KEV/device tags) must be styled in the self-contained
    # report; the class lived only in the dashboard CSS, which the report never links.
    html = eng.render_html(eng.build_context(_AUDIT_RUN))
    assert ".pill{" in html


def test_enrichment_and_scope_section_rendered():
    ctx = eng.build_context(_AUDIT_RUN)
    html = eng.render_html(ctx)
    assert "Enrichment &amp; scope" in html
    assert "Enrichment profile" in html and "max" in html
    assert "10.77.1.0/24" in html                     # authorized scope shown
    md = eng.render_markdown(ctx)
    assert "## Enrichment & scope" in md
    assert "Enrichment profile" in md


def test_enrichment_section_absent_when_no_enrichment_stats():
    run = {**_AUDIT_RUN, "stats": {k: v for k, v in _AUDIT_RUN["stats"].items()
                                   if k != "enrichment"}}
    html = eng.render_html(eng.build_context(run))
    assert "Enrichment &amp; scope" not in html


def test_markdown_finding_detail_not_glued_to_evidence():
    # trim_blocks strips the newline after a block tag; the detail must render inline
    # (not via {% if %}) so the evidence sub-bullet stays on its own line.
    md = eng.render_markdown(eng.build_context(_AUDIT_RUN))
    title_lines = [ln for ln in md.splitlines()
                   if ln.lstrip().startswith("- **[") and "SMB exposed" in ln]
    assert title_lines, "finding title line not found"
    for ln in title_lines:
        assert "- evidence:" not in ln                # not glued onto the title
        assert "file sharing reachable" in ln         # detail folded inline (intended)
    # the evidence is present as its own nested bullet
    assert any(ln.strip().startswith("- evidence:") and "139/tcp" in ln
               for ln in md.splitlines())


def test_persisted_enrichment_option_labels_resolve():
    # the launcher persists these NORMALIZED keys; each must have a real label
    # (not the ugly lowercased k.replace fallback).
    for k in ("enabled_categories", "nse_categories", "max_depth", "max_total_tasks",
              "wall_clock_seconds", "goal"):
        assert k in eng._OPTION_LABELS, k
        assert eng._OPTION_LABELS[k] != k.replace("_", " ")


# --- empty states ---------------------------------------------------------
def test_empty_run_renders_cleanly():
    ctx = eng.build_context(EMPTY)
    # Nothing was assessed, so there is no grade. (It used to be "A", which presented a
    # run that found no host at all as a clean bill of health.)
    assert ctx["overall"]["grade"] == risk.NOT_GRADED
    assert ctx["empty"]["no_findings"] and ctx["empty"]["no_hosts_up"]

    html = eng.render_html(ctx)
    assert 'data-grade="A"' not in html and "Not graded" in html
    assert "No findings were recorded" in html
    assert "No hosts to report" in html
    assert "No hosts were found up" in html


def test_all_skipped_banner():
    run = dict(EMPTY)
    run["findings"] = [
        {"finding_id": "f-1", "module": "blue.capture_tshark", "type": "skipped",
         "severity": "info", "target": "10.0.0.0/24", "title": "capture skipped",
         "detail": "skipped: tshark not installed", "evidence": "", "timestamp": "x", "tags": []},
    ]
    run["stats"] = {**EMPTY["stats"], "findings_total": 1,
                    "findings_by_severity": {**EMPTY["stats"]["findings_by_severity"],
                                             "info": 1}}
    ctx = eng.build_context(run)
    assert ctx["empty"]["all_skipped"] is True
    html = eng.render_html(ctx)
    assert "All modules were skipped" in html


# --- file generation + graceful PDF fallback ------------------------------
def test_generate_report_writes_files_and_skips_pdf(tmp_path, monkeypatch):
    # Force WeasyPrint import to fail so --pdf is a clean no-op (never fatal).
    monkeypatch.setitem(sys.modules, "weasyprint", None)

    cfg = Config(root=tmp_path)
    results = cfg.results_dir
    results.mkdir(parents=True)
    (results / f"{RICH['run_id']}.json").write_text(json.dumps(RICH), encoding="utf-8")

    out, ctx = eng.generate_report(RICH["run_id"], cfg, want_pdf=True, want_md=True)
    assert out["html"].exists()
    assert out["md"].exists()
    assert "pdf" not in out                           # gracefully skipped, no raise
    assert ctx["overall"]["grade"] == "F"
    assert 'data-grade="F"' in out["html"].read_text(encoding="utf-8")


def test_latest_resolves_newest_run(tmp_path):
    cfg = Config(root=tmp_path)
    results = cfg.results_dir
    results.mkdir(parents=True)
    (results / "a.json").write_text(json.dumps({**EMPTY, "run_id": "a"}), encoding="utf-8")
    (results / "b.json").write_text(json.dumps({**EMPTY, "run_id": "b"}), encoding="utf-8")
    os.utime(results / "a.json", (1000, 1000))
    os.utime(results / "b.json", (2000, 2000))
    assert eng.load_run("latest", cfg)["run_id"] == "b"
    check = {**EMPTY, "run_id": "c", "workflow": "recheck"}      # one device, after a repair
    (results / "c.json").write_text(json.dumps(check), encoding="utf-8")
    assert eng.load_run("latest", cfg)["run_id"] == "b"


def test_missing_run_raises(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    with pytest.raises(FileNotFoundError):
        eng.load_run("nope", cfg)


# --- report completeness: new features are visible ------------------------
def _run(findings, assets=None, stats=None, **extra):
    r = {"schema_version": 1, "run_id": "r", "workflow": "full_spectrum",
         "target": "10.0.0.0/24", "started_at": "2026-01-01T00:00:00Z",
         "finished_at": "2026-01-01T00:05:00Z",
         "findings": findings, "assets": assets or [],
         "stats": stats if stats is not None else {}}
    r.update(extra)
    return r


def test_non_host_assets_are_not_rendered_as_host_cards(tmp_path):
    # Wi-Fi AP / ESP-sensor assets (kind != host) must not get per-host cards,
    # inventory rows, or heat cells (regression: they showed as "grade A, 0 ports").
    findings = [
        {"finding_id": "f-1", "module": "red.recon_nmap", "type": "open_service",
         "severity": "high", "target": "10.0.0.5", "title": "telnet", "detail": "",
         "evidence": "", "tags": []},
    ]
    assets = [
        {"ip": "10.0.0.5", "alive": True, "open_ports": [23], "kind": "host"},
        {"ip": "AA:BB:CC:DD:EE:FF", "alive": True, "kind": "wifi_ap", "vendor": "Acme"},
        {"ip": "esp:/dev/ttyACM0", "alive": True, "kind": "esp_sensor"},
    ]
    ctx = eng.build_context(_run(findings, assets))
    assert [h["target"] for h in ctx["hosts"]] == ["10.0.0.5"]
    assert [row["ip"] for row in ctx["inventory"]] == ["10.0.0.5"]
    # the wireless/ESP ids never appear as host targets anywhere
    blob = " ".join(h["target"] for h in ctx["hosts"]) + " " + \
           " ".join(r["ip"] for r in ctx["inventory"])
    assert "AA:BB:CC:DD:EE:FF" not in blob and "esp:/dev/ttyACM0" not in blob


def test_scan_groups_group_non_host_findings_by_module(tmp_path):
    findings = [
        {"finding_id": "f-1", "module": "red.wifi_scan", "type": "open_wifi",
         "severity": "medium", "target": "AA:BB:CC:00:11:22",
         "title": "Open Wi-Fi network", "detail": "", "evidence": "", "tags": ["wifi"]},
        {"finding_id": "f-2", "module": "blue.capture_tshark", "type": "capture_summary",
         "severity": "info", "target": "capture:wlan0", "title": "1375 packets",
         "detail": "", "evidence": "", "tags": ["capture"]},
        {"finding_id": "f-3", "module": "red.nse_enum", "type": "module_status",
         "severity": "info", "target": "10.0.0.0/24", "title": "skipped",
         "detail": "", "evidence": "", "tags": []},
        {"finding_id": "f-4", "module": "red.recon_nmap", "type": "open_service",
         "severity": "high", "target": "10.0.0.5", "title": "telnet", "detail": "",
         "evidence": "", "tags": []},
    ]
    assets = [{"ip": "10.0.0.5", "alive": True, "open_ports": [23]}]
    ctx = eng.build_context(_run(findings, assets))
    # the real host stays a host card; non-host findings do NOT
    assert [h["target"] for h in ctx["hosts"]] == ["10.0.0.5"]
    labels = [g["label"] for g in ctx["scan_groups"]]
    assert "Wireless scan" in labels and "Traffic capture" in labels
    # real-signal group (wifi medium) before the pure-notice group (nse skipped)
    assert labels.index("Wireless scan") < labels.index("NSE service enumeration")
    nse = next(g for g in ctx["scan_groups"] if g["label"] == "NSE service enumeration")
    assert nse["notices_only"] is True
    # rendered section is present and labelled
    html = eng.render_html(ctx)
    assert "Scan-level findings" in html and "Wireless scan" in html


def test_exec_top_risks_fallback_surfaces_severe_findings(tmp_path):
    # No CVEs, no chains — but 2 medium findings must still rank in the summary.
    findings = [
        {"finding_id": "f-1", "module": "red.wifi_scan", "type": "open_wifi",
         "severity": "medium", "target": "AA:BB:CC:00:11:22",
         "title": "Open Wi-Fi network", "detail": "", "evidence": "", "tags": ["wifi"]},
        {"finding_id": "f-2", "module": "red.recon_nmap", "type": "open_service",
         "severity": "info", "target": "10.0.0.5", "title": "ssh", "detail": "",
         "evidence": "", "tags": []},
    ]
    ctx = eng.build_context(_run(findings, [{"ip": "10.0.0.5", "alive": True}]))
    top = ctx["exec_summary"]["top_risks"]
    assert top and top[0]["severity"] == "medium"
    assert top[0]["kind"] == "finding"
    # the info finding is NOT promoted (medium+ only)
    assert all(t["severity"] == "medium" for t in top)
    html = eng.render_html(ctx)
    assert "No ranked CVE exposures this run." not in html


def test_by_severity_fallback_when_stats_missing(tmp_path):
    # An interrupted run never finalized stats -> count findings directly.
    findings = [
        {"finding_id": "f-1", "module": "red.recon_nmap", "type": "open_service",
         "severity": "high", "target": "10.0.0.5", "title": "telnet", "detail": "",
         "evidence": "", "tags": []},
        {"finding_id": "f-2", "module": "red.recon_nmap", "type": "open_service",
         "severity": "low", "target": "10.0.0.6", "title": "http", "detail": "",
         "evidence": "", "tags": []},
    ]
    ctx = eng.build_context(_run(findings, stats={}))        # empty stats block
    assert ctx["stats"]["by_severity"]["high"] == 1
    assert ctx["stats"]["by_severity"]["low"] == 1


def test_interrupted_flag_from_partial_tag_and_banner(tmp_path):
    findings = [{"finding_id": "f-1", "module": "red.recon_nmap", "type": "module_status",
                 "severity": "info", "target": "10.0.0.0/24",
                 "title": "Partial recon — nmap interrupted", "detail": "",
                 "evidence": "", "tags": ["recon", "partial"]}]
    ctx = eng.build_context(_run(findings))
    assert ctx["interrupted"] is True and ctx["run"]["interrupted"] is True
    assert "interrupted before it finished" in eng.render_html(ctx)


def test_interrupted_flag_from_missing_finish(tmp_path):
    run = _run([], [])
    run["finished_at"] = ""                                  # never finished
    assert eng.build_context(run)["interrupted"] is True


# --- what the radio features add outside of their own section -------------------------------
_AP, _LAMP_AP, _TWIN_AP, _NEXT_DOOR = (f"02:00:00:00:00:0{n}" for n in "1234")
_LAMP, _GUEST, _STRANGER = (f"02:00:00:00:01:0{n}" for n in "123")
_EVIL = "<img src=x>|`"


def _air_run(assets=(), findings=(), radio=None, **stats) -> dict:
    return {"run_id": "r1", "workflow": "wireless_survey", "target": "",
            "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:09:00+00:00",
            "findings": list(findings), "assets": list(assets),
            "stats": {"status": "complete", "radio": radio or {}, **stats}}


def _notice(type_="skipped", **more) -> dict:
    return {"finding_id": "f-1", "module": "blue.x", "type": type_, "severity": "info",
            "target": "", "title": "A note", "detail": "The long text.", "evidence": "",
            "tags": [], **more}


def _both(run, **kw):
    context = eng.build_context(run, **kw)
    return context, eng.render_html(context), eng.render_markdown(context)


def test_a_scan_that_only_listened_is_not_called_skipped():
    heard = {"guard": {"state": "ok", "heard_s": 600, "window_s": 600}}
    nothing = {"guard": {"state": "unavailable", "heard_s": 0}, "reach": {"state": "ok"}}
    context, page, _text = _both(_air_run(findings=[_notice()], radio=heard))
    assert not any("skipped" in b["title"] for b in context["banners"])
    assert context["banners"] == []
    assert context["coverage"]["headline"] == "This scan only listened: it looked for no hosts."
    searched = _air_run(findings=[_notice()], radio=heard, recon={"hosts_alive": 0})
    assert "No live host was found" in _both(searched)[0]["coverage"]["headline"]
    assert "<h2>Per-host risk" not in page                          # nobody has a cell in it
    context, _page, _text = _both(_air_run(findings=[_notice()], radio=nothing))
    assert any("All modules were skipped" in b["title"] for b in context["banners"])


def test_every_access_point_is_called_what_it_is():
    def ap(mac, **extra):
        return {"ip": mac, "mac": mac, "kind": "wifi_ap", "ssid": f"net-{mac[-1]}",
                "channel": "6", "encryption": "WPA2", "signal": "-60", "extra": extra}
    run = _air_run([ap(_AP, network="own", own_by="address"),
                    ap(_LAMP_AP, network="own", own_by="address", hotspot_of="hall lamp" + _EVIL),
                    ap(_TWIN_AP, network="own", own_by="name"), ap(_NEXT_DOOR, own_by="")])
    context, page, text = _both(run)
    assert {a["mac"]: a["own"] for a in context["wireless"]["aps"]} == {
        _AP: True, _LAMP_AP: False, _TWIN_AP: False, _NEXT_DOOR: False}
    assert page.count('<span class="pill">yours</span>') == 1 and "<img src=x>" not in page
    assert "hotspot of hall lamp" in page and "hotspot of hall lamp" in text
    assert "network&#39;s name" in page or "network's name" in page
    assert "has your network's name" in text
    old = _air_run([ap(_AP, network="own")])                    # it did not say how it knew
    assert _both(old)[0]["wireless"]["aps"][0]["own"] is True


def test_devices_that_nobody_can_name_are_a_number_and_not_called_other_peoples():
    def client(mac, **extra):
        return {"ip": mac, "mac": mac, "kind": "wifi_client", "signal": "-60", "extra": extra}
    own = {"ip": _AP, "mac": _AP, "kind": "wifi_ap", "ssid": "Lab-WiFi",
           "extra": {"network": "own", "own_by": "address"}}
    run = _air_run([own, client(_LAMP, bssid=_AP), client(_GUEST, network="own"),
                    client(_STRANGER, bssid=_NEXT_DOOR), client("02:00:00:00:01:04"),
                    client("02:00:00:00:01:05", known_as="192.0.2.77")])
    context, page, text = _both(run)
    assert context["wireless"]["clients_other"] == 2 and len(context["wireless"]["clients"]) == 5
    for shown in (page, text):
        assert _LAMP in shown and _GUEST in shown and _STRANGER not in shown
        assert "02:00:00:00:01:04" not in shown and "of other people" not in shown
        assert "02:00:00:00:01:05" in shown and "is not known" in shown


def test_notes_that_the_radio_section_explains_only_point_there():
    called = {"rollcall": {"state": "ok", "answered": 1, "heard": 2, "both": 1, "unheard": 0,
                           "missing_n": 1, "listened": {"seconds": 60, "by": "adapter"}}}
    findings = [_notice("radio_missing_in_scan"), _notice("known_host_silent"),
                _notice("radio_guard_gap")]

    def details(radio):
        notes = _both(_air_run(findings=findings, radio=radio))[0]["notes"]
        return {r["type"]: r["detail"] for g in notes for r in g["rows"]}
    told = details(called)
    assert told["radio_missing_in_scan"] == "See Radio, Roll call."
    assert told["known_host_silent"] == ("The long text. The roll call (section Radio) says which "
                                         "of them were heard.")
    assert told["radio_guard_gap"] == "The long text."
    assert set(details({}).values()) == {"The long text."}      # no block, no pointer to it


def test_the_place_of_a_device_stands_on_its_card():
    from datetime import datetime
    host = {"ip": "192.0.2.5", "mac": "00:00:5E:00:53:05", "alive": True, "open_ports": [80]}
    at = datetime(2026, 1, 25, 12).timestamp()
    places = {"00:00:5e:00:53:05": {"place": "Kitchen" + _EVIL, "at": at}}
    context, page, text = _both(_air_run([host]), places=places)
    assert context["hosts"][0]["facts"][0] == {
        "k": "Place", "v": f"Kitchen{_EVIL} (written down 25 Jan 2026)"}
    assert '<span class="pill">Kitchen&lt;img' in page and "<img src=x>" not in page
    assert "written down 25 Jan 2026" in text
    without = _both(_air_run([host]))
    assert without[1:] == _both(_air_run([host]), places={"other": places.popitem()[1]})[1:]
    assert "written down" not in without[1]


def test_the_sensors_raw_alarms_are_folded_when_the_radio_section_explains_them():
    rf = {"band": "quiet", "band_busy_pct": 1, "detections": [
        {"type": "deauth_flood_src", "severity": "critical", "count": 45}]}
    _context, page, text = _both(_air_run(rf=rf))
    assert "<h3>Attack patterns heard</h3>" in page and "Raw alarms" not in page + text
    assert "little strong energy" in page and "quiet (energy" not in page
    proof = {"proof": {"state": "ok", "heard_s": 60, "rows": [], "cases": []},
             "air": {"state": "ok", "looks": 1, "seconds": 1, "labels": [{"name": "Bluetooth"}]}}
    _context, page, text = _both(_air_run(rf=rf, radio=proof))
    assert "<summary>Raw alarms (1 kind)</summary>" in page and "Raw alarms (1 kind)" in text
    assert "What probably sent there is in the section Radio." in page
