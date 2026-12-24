"""reporting/provenance.py (E8): discovery chains + asset relationships + the
additive report section (renders only with data; existing sections unchanged)."""
from __future__ import annotations

from reporting.provenance import (build_discovery, provenance_chain,
                                   relationships)
from reporting.report_engine import build_context, render_html, render_markdown


def test_provenance_chain_by_type_and_tags():
    assert "nuclei verification" in provenance_chain({"type": "vuln_confirmed"})
    assert "Exploit-DB" in provenance_chain({"type": "exploit_available"})
    # a DNS-sourced vhost refines the chain wording
    dns = provenance_chain({"type": "vhost_fingerprint", "tags": ["vhost", "dns"]})
    assert "DNS name" in dns and "cert SAN" not in dns
    assert provenance_chain({"type": "open_service"})            # non-empty
    assert provenance_chain({"type": "something_routine"}) == ""


def test_relationships_name_subnet_vendor():
    findings = [{"type": "vhost_fingerprint", "target": "10.77.1.7",
                 "tags": ["vhost", "vhost:www.lab.test"]}]
    assets = [{"ip": "10.77.1.7", "vendor": "Acme"}, {"ip": "10.77.1.8", "vendor": "Acme"},
              {"ip": "10.77.2.9", "vendor": "Other"}]
    rel = relationships(assets, findings)
    assert {"name": "www.lab.test", "ip": "10.77.1.7"} in rel["name_to_ip"]
    assert any(s["subnet"] == "10.77.1.0/24" for s in rel["subnets"])
    assert any(v["vendor"] == "Acme" and len(v["hosts"]) == 2 for v in rel["vendors"])


def test_build_discovery_empty_is_absent():
    d = build_discovery([], [])
    assert d["present"] is False and d["provenance"] == [] and d["relationships"] == {}


def test_build_discovery_ranks_by_severity():
    findings = [
        {"type": "vuln", "title": "low cve", "target": "10.0.0.1", "severity": "low"},
        {"type": "vuln_confirmed", "title": "crit", "target": "10.0.0.2", "severity": "critical"},
    ]
    d = build_discovery(findings, [])
    assert d["present"] and d["provenance"][0]["severity"] == "critical"


# --- report integration: additive, existing sections unchanged -------------
_BASE_RUN = {
    "schema_version": 1, "run_id": "20260101T000000_quick_recon_abcdef",
    "workflow": "quick_recon", "target": "10.77.1.0/24",
    "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:00+00:00",
    "findings": [{"finding_id": "f-0001", "module": "red.recon_nmap", "type": "open_service",
                  "severity": "high", "target": "10.77.1.8", "title": "Telnet open",
                  "detail": "", "evidence": "", "timestamp": "2026-01-01T00:00:30+00:00",
                  "tags": ["network"]}],
    "assets": [{"ip": "10.77.1.8", "open_ports": [23]}],
    "stats": {"hosts_up": 1, "findings_by_severity": {"high": 1}},
}


def test_report_plain_recon_omits_section():
    # a routine open_service recon run isn't "interesting" -> section stays absent.
    html = render_html(build_context(_BASE_RUN))
    assert "Discovery &amp; relationships" not in html      # additive: nothing to show
    assert "Executive summary" in html                      # existing section intact


def test_report_shows_section_for_interesting_finding():
    run = dict(_BASE_RUN,
               findings=[{"finding_id": "f-9", "module": "red.cve_verify",
                          "type": "vuln_confirmed", "severity": "critical",
                          "target": "10.77.1.8", "title": "CVE-2024-1 confirmed",
                          "detail": "", "evidence": "", "timestamp": "t", "tags": []}])
    html = render_html(build_context(run))
    assert "Discovery &amp; relationships" in html and "How we found this" in html
    assert "nuclei verification" in html


def test_report_truly_empty_run_omits_discovery():
    run = dict(_BASE_RUN, findings=[], assets=[],
               stats={"hosts_up": 0, "findings_by_severity": {}})
    html = render_html(build_context(run))
    assert "Discovery &amp; relationships" not in html      # nothing to show
    assert "Executive summary" in html                      # existing sections still render


def test_report_shows_relationships_when_present():
    run = dict(_BASE_RUN,
               findings=[{"finding_id": "f-1", "module": "red.vhost_enum",
                          "type": "vhost_fingerprint", "severity": "info",
                          "target": "10.77.1.7", "title": "vhost www.lab.test",
                          "detail": "", "evidence": "", "timestamp": "t",
                          "tags": ["vhost", "vhost:www.lab.test"]}],
               assets=[{"ip": "10.77.1.7"}, {"ip": "10.77.1.8"}])
    html = render_html(build_context(run))
    assert "Asset relationships" in html and "www.lab.test" in html


def test_the_list_starts_with_exploited_cves_and_says_what_it_leaves_out():
    rows = [{"finding_id": f"f-{n}", "module": "blue.vuln_match", "type": "vuln",
             "title": f"cve {n}", "target": "10.77.1.1", "severity": "critical", "tags": []}
            for n in range(14)]
    kev = dict(rows[0], finding_id="f-99", title="exploited", target="10.77.1.20",
               severity="high", tags=["kev"])
    d = build_discovery([*rows, kev], [])
    assert len(d["provenance"]) == 12 and d["provenance_more"] == 3
    assert d["provenance"][0]["title"] == "exploited"
    ctx = build_context(dict(_BASE_RUN, findings=[*rows, kev]))
    for text in (render_html(ctx), render_markdown(ctx)):
        assert "And 3 more, listed under each host." in text
    assert build_discovery(rows[:2], [])["provenance_more"] == 0
