"""Additive 'Attack chains' report section: renders only when chain findings
exist; a report with none is byte-identical to before."""
from __future__ import annotations

from reporting.report_engine import build_context, render_html


def _chain(rule, target, sev, *, kev=False, narrative="because X", evidence_lines=None):
    ev = "\n".join(["Chain: " + rule] + [f"- {ln}" for ln in (evidence_lines or [])])
    tags = ["chain", f"rule:{rule}", f"chain-sev:{sev}"]
    if kev:
        tags.append("kev-backed")
    return {"finding_id": "c", "module": "correlate", "type": rule, "severity": sev,
            "target": target, "title": f"{rule} — {target}", "detail": narrative,
            "evidence": ev, "tags": tags}


def _run(findings):
    return {"run_id": "r", "workflow": "w", "target": "10.0.0.0/24",
            "started_at": "s", "finished_at": "e", "schema_version": 1,
            "findings": findings, "assets": [], "stats": {"findings_by_severity": {}}}


def test_section_absent_without_chains():
    run = _run([{"finding_id": "f-1", "module": "red.recon_nmap", "type": "open_service",
                 "severity": "low", "target": "10.0.0.5", "title": "x", "detail": "",
                 "evidence": "", "tags": ["network"]}])
    ctx = build_context(run)
    assert ctx["chains"] == []
    html = render_html(ctx)
    assert "Attack chains" not in html
    # heat strip joins straight to the next section (no stray markup)
    assert "</div>\n\n  " in html


def test_section_renders_and_orders():
    findings = [
        _chain("kev_exposed_service", "10.0.0.9", "critical", kev=True,
               narrative="KEV on service",
               evidence_lines=["blue.vuln_match|vuln|10.0.0.9 — KEV CVE",
                               "fact:service:10.0.0.9|80|tcp — live service"]),
        _chain("exploitable_web_service", "10.0.0.5", "high",
               narrative="CVE + weak header"),
    ]
    ctx = build_context(_run(findings))
    assert [c["rule"] for c in ctx["chains"]] == ["kev_exposed_service",
                                                  "exploitable_web_service"]
    html = render_html(ctx)
    assert "Attack chains" in html
    assert "KEV on service" in html
    assert "KEV-backed" in html
    assert "blue.vuln_match|vuln|10.0.0.9 — KEV CVE" in html
    assert "fact:service:10.0.0.9|80|tcp" in html
    # critical chain before high chain in the document
    assert html.index("kev_exposed_service") < html.index("exploitable_web_service")
