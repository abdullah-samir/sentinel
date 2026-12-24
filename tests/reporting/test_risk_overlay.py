"""P5 risk overlay: KEV floors at D, high/critical chains bump one worse (capped
F), chains excluded from the base sum; no-KEV/no-chain grades byte-identically."""
from __future__ import annotations

from reporting import risk
from reporting.report_engine import build_context, render_html


def _f(sev, *, tags=None, target="10.0.0.5", type="x"):
    return {"finding_id": "f", "module": "m", "type": type, "severity": sev,
            "target": target, "title": "t", "detail": "", "evidence": "",
            "tags": list(tags or [])}


# --- risk.py unit ---------------------------------------------------------- #
def test_kev_floors_at_d():
    assert risk.apply_overlay("A", [_f("low", tags=["kev"])])[0] == "D"
    assert risk.apply_overlay("C", [_f("high", tags=["kev"])])[0] == "D"
    # already worse than D -> unchanged, no factor
    g, fac = risk.apply_overlay("F", [_f("critical", tags=["kev"])])
    assert g == "F" and fac == []


def test_kev_backed_tag_also_counts():
    assert risk.apply_overlay("B", [_f("info", tags=["kev-backed"])])[0] == "D"


def test_a_hole_in_a_client_program_does_not_count_against_the_service():
    assert risk.apply_overlay("B", [_f("low", tags=["kev", "client-only"])]) == ("B", [])


def test_high_chain_bumps_one_worse_capped_f():
    assert risk.apply_overlay("C", [_f("high", tags=["chain"])])[0] == "D"
    assert risk.apply_overlay("D", [_f("critical", tags=["chain"])])[0] == "F"
    g, fac = risk.apply_overlay("F", [_f("critical", tags=["chain"])])
    assert g == "F" and fac                      # capped, but factor recorded


def test_low_chain_does_not_bump():
    g, fac = risk.apply_overlay("B", [_f("low", tags=["chain"])])
    assert g == "B" and fac == []


def test_kev_and_chain_compound():
    # base C, KEV floors to D, high chain bumps to F
    g, fac = risk.apply_overlay("C", [_f("high", tags=["kev"]),
                                      _f("high", tags=["chain"])])
    assert g == "F" and len(fac) == 2


def test_chains_excluded_from_base_score():
    fs = [_f("low", type="open_service"), _f("critical", tags=["chain"])]
    assert risk.score(risk.base_findings(fs)) == risk.finding_weight("low")


def test_overlay_disabled_is_passthrough():
    assert risk.apply_overlay("A", [_f("critical", tags=["kev"])], enabled=False) == ("A", [])


# --- build_context integration -------------------------------------------- #
def _run(findings):
    return {"run_id": "r", "workflow": "w", "target": "10.0.0.0/24",
            "started_at": "s", "finished_at": "e", "schema_version": 1,
            "findings": findings, "assets": [],
            "stats": {"findings_by_severity": {}}}


def test_no_kev_no_chain_grades_byte_identically():
    findings = [_f("medium", type="open_service"), _f("low", type="open_service")]
    ctx = build_context(_run(findings))
    base = risk.grade_for_score(risk.score(findings))
    assert ctx["overall"]["grade"] == base
    assert ctx["overlay_factors"] == []
    assert "Active escalation factors" not in render_html(ctx)


def test_pre_p4_fixture_unchanged():
    # a pre-P4 result (no kev, no chains) must grade exactly as the base formula
    findings = [_f("high", type="open_service"), _f("info", type="open_service")]
    ctx = build_context(_run(findings))
    assert ctx["overall"]["grade"] == risk.grade_for_score(risk.score(findings))
    assert ctx["overlay_factors"] == []


def test_kev_escalation_shows_in_footer():
    findings = [_f("low", tags=["vuln", "kev", "cve:CVE-1"], type="vuln")]
    ctx = build_context(_run(findings))
    assert ctx["overall"]["grade"] == "D"        # floored up from B(low)
    assert ctx["overlay_factors"]
    html = render_html(ctx)
    assert "Active escalation factors" in html
    assert "KEV-listed exposure" in html


def test_disabled_flag_passthrough_in_context():
    findings = [_f("low", tags=["vuln", "kev", "cve:CVE-1"], type="vuln")]
    ctx = build_context(_run(findings), risk_escalation=False)
    assert ctx["overall"]["grade"] == risk.grade_for_score(risk.score(findings))
    assert ctx["overlay_factors"] == []
