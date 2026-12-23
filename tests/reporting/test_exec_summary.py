"""Executive summary report section (S7): content from a fixture result, existing
sections preserved, and safe rendering for empty/simple runs. Pure render; offline."""
from __future__ import annotations

from core.vuln.match import VulnMatch, vuln_finding_tags
from reporting.report_engine import build_context, render_html, render_markdown


def _run(findings, assets=None, workflow="vuln_audit", target="10.77.1.0/24"):
    return {"run_id": "20260101T000000_demo_abc123", "workflow": workflow,
            "target": target, "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:01:00Z", "schema_version": 1,
            "findings": findings, "assets": assets or [],
            "stats": {"findings_by_severity": _by_sev(findings),
                      "findings_total": len(findings),
                      "assets_total": len(assets or []),
                      "hosts_up": sum(1 for a in (assets or []) if a.get("alive"))}}


def _by_sev(findings):
    out = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    for f in findings:
        s = f.get("severity", "info")
        out[s] = out.get(s, 0) + 1
    return out


def _vuln_finding(cve, sev, host, *, kev, epss, cvss):
    m = VulnMatch(cve=cve, cvss_base=cvss, cvss_version="3.1", cvss_severity=sev,
                  epss=epss, kev=kev, confidence="high", rank=1)
    tags = vuln_finding_tags(m, 443, {"nvd": "2026-01-01", "epss": "2026-01-02",
                                      "kev": "2026-01-03"})
    return {"finding_id": f"f-{cve}", "module": "blue.vuln_match", "type": "vuln",
            "severity": sev, "target": host, "title": f"{cve} on {host}",
            "detail": "", "evidence": "", "tags": tags}


def _chain_finding():
    return {"finding_id": "f-chain", "module": "core.correlate",
            "type": "kev_exposed_service", "severity": "critical",
            "target": "10.77.1.5", "title": "KEV-listed service exposed",
            "detail": "A KEV CVE sits on an exposed service.",
            "evidence": "- vuln CVE-2021-41773\n- service 443/tcp",
            "tags": ["chain", "rule:kev_exposed_service", "chain-sev:critical",
                     "kev-backed"]}


def _rich_run():
    findings = [
        _vuln_finding("CVE-2021-41773", "critical", "10.77.1.5",
                      kev=True, epss=0.97, cvss=9.8),
        _vuln_finding("CVE-2020-0001", "medium", "10.77.1.6",
                      kev=False, epss=0.10, cvss=5.0),
        _chain_finding(),
        {"finding_id": "f-ch1", "module": "core.baseline", "type": "change_new_kev",
         "severity": "info", "target": "10.77.1.5", "title": "New KEV", "tags":
         ["baseline", "change", "new-kev"]},
        {"finding_id": "f-ch2", "module": "core.baseline", "type": "change_new_host",
         "severity": "info", "target": "10.77.1.9", "title": "New host", "tags":
         ["baseline", "change", "new-host"]},
    ]
    assets = [{"ip": "10.77.1.5", "alive": True, "open_ports": [443]},
              {"ip": "10.77.1.6", "alive": True, "open_ports": [80]}]
    run = _run(findings, assets)
    run["stats"]["changes"] = {"counts": {"new_hosts": 1, "new_kev": 1, "missing_hosts": 0}}
    return run


def test_exec_summary_renders_content():
    html = render_html(build_context(_rich_run()))
    assert "Executive summary" in html
    assert "KEV exposures" in html
    assert "Top risks" in html
    # the KEV critical CVE ranks first
    i_kev = html.index("CVE-2021-41773")
    i_other = html.index("CVE-2020-0001")
    assert i_kev < i_other
    # change summary + data-as-of present
    assert "Changes since last run" in html
    assert "Vulnerability data as of" in html
    assert "NVD 2026-01-01" in html


def test_exec_summary_counts():
    ctx = build_context(_rich_run())
    es = ctx["exec_summary"]
    assert es["kev_count"] == 1
    assert es["chain_count"] == 1
    assert len(es["top_risks"]) <= 5
    assert es["top_risks"][0]["kev"] is True
    assert es["change_text"] == "1 new host, 1 new CVE with known attacks (KEV)"


def test_existing_sections_preserved():
    html = render_html(build_context(_rich_run()))
    # the pre-existing sections still render alongside the new block
    assert "Attack chains" in html            # P5 section header
    assert "Prioritized exposures" in html    # P4 section header
    assert "Per-host risk" in html


def test_empty_run_renders_safely():
    run = _run([], [])
    html = render_html(build_context(run))
    assert "Executive summary" in html
    assert "No ranked CVE exposures this run." in html
    assert "Changes since last run" not in html
    assert "Vulnerability data as of" not in html


def test_simple_recon_run_renders():
    findings = [{"finding_id": "f-1", "module": "red.recon_nmap", "type": "open_service",
                 "severity": "low", "target": "10.0.0.5", "title": "ssh 22/tcp",
                 "detail": "", "evidence": "", "tags": ["network"]}]
    assets = [{"ip": "10.0.0.5", "alive": True, "open_ports": [22]}]
    ctx = build_context(_run(findings, assets))
    html = render_html(ctx)
    md = render_markdown(ctx)
    assert ctx["exec_summary"]["kev_count"] == 0
    assert ctx["exec_summary"]["chain_count"] == 0
    assert "Executive summary" in html and "Executive summary" in md


def test_markdown_exec_summary():
    md = render_markdown(build_context(_rich_run()))
    assert "## Executive summary" in md
    assert "KEV exposures" in md
    assert "Top risks" in md
