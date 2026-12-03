"""Additive 'Prioritized exposures' report section: renders only when vuln
findings exist, ordered KEV -> EPSS -> CVSS, with the honesty + attribution line;
a run with no vuln findings is unchanged."""
from __future__ import annotations

from core.vuln.match import VulnMatch, vuln_finding_tags
from reporting.report_engine import build_context, render_html

DATES = {"nvd": "2026-12-01", "epss": "2026-11-30", "kev": "2026-11-30"}


def _finding(fid, cve, *, kev=False, epss=None, cvss=None, sev="info", host="10.0.0.5",
             port=443, conf="high", rank=1, ransom=False):
    m = VulnMatch(cve=cve, cvss_base=cvss, cvss_version="3.1" if cvss else "",
                  cvss_severity=sev if cvss else "", epss=epss,
                  epss_percentile=(epss or 0) * 0.9 if epss is not None else None,
                  kev=kev, ransomware=ransom, confidence=conf, rank=rank,
                  matched_cpe="apache:http_server:2.4.49")
    return {"finding_id": fid, "module": "blue.vuln_match", "type": "vuln",
            "severity": sev, "target": host, "title": f"{cve} — Apache ({port}/tcp)",
            "detail": "potential", "evidence": "x", "timestamp": "t",
            "tags": vuln_finding_tags(m, port, DATES)}


def _run(findings):
    return {"run_id": "r", "workflow": "vuln_audit", "target": "10.0.0.0/24",
            "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:01:00Z",
            "schema_version": 1, "findings": findings, "assets": [],
            "stats": {"findings_by_severity": {"info": len(findings)}}}


def test_section_absent_without_vuln_findings():
    run = _run([{"finding_id": "f-1", "module": "red.recon_nmap", "type": "open_service",
                 "severity": "low", "target": "10.0.0.5", "title": "http (80/tcp) open",
                 "detail": "", "evidence": "", "timestamp": "t", "tags": ["network"]}])
    ctx = build_context(run)
    assert ctx["prioritized"] == []
    html = render_html(ctx)
    assert "Prioritized exposures" not in html
    # the section collapses cleanly: heat strip joins straight to the controls
    assert "</div>\n\n  <!-- Interactive controls" in html


def test_section_renders_and_orders_kev_first():
    findings = [
        _finding("f-1", "CVE-HI", epss=0.9, cvss=10.0, sev="critical", rank=2),
        _finding("f-2", "CVE-KEV", kev=True, epss=0.05, cvss=7.5, sev="high", rank=1,
                 ransom=True),
    ]
    ctx = build_context(_run(findings))
    prio = ctx["prioritized"]
    assert [p["cve"] for p in prio] == ["CVE-KEV", "CVE-HI"]   # KEV first
    assert prio[0]["prio"] == 1 and prio[1]["prio"] == 2
    html = render_html(ctx)
    assert "Prioritized exposures" in html
    assert "CVE-KEV" in html and "CVE-HI" in html
    assert "KEV" in html and "ransomware" in html
    assert "Vulnerability data as of" in html
    assert "NVD 2026-12-01" in html and "EPSS 2026-11-30" in html
    assert "first.org" in html                                 # EPSS attribution
    assert "not confirmed-exploitable" in html
    # KEV row appears before the higher-EPSS/CVSS non-KEV row in the document
    assert html.index("CVE-KEV") < html.index("CVE-HI")


def test_unknown_cvss_shown_as_unknown():
    findings = [_finding("f-1", "CVE-NOSCORE", epss=0.5, cvss=None, sev="info", rank=1)]
    ctx = build_context(_run(findings))
    assert ctx["prioritized"][0]["cvss_label"] == "unknown"
    assert "unknown" in render_html(ctx)
