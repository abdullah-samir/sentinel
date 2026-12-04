"""Remediation enrichment (S8): per-type guidance + CVE upgrade/NVD link, and the
backward-compatible {fix, risk} structure. Offline; no network fetch."""
from __future__ import annotations

from reporting.remediation import NVD_DETAIL_BASE, remediation_for


def _f(ftype, severity="high", *, tags=None, title="", evidence=""):
    return {"type": ftype, "severity": severity, "title": title,
            "evidence": evidence, "tags": tags or []}


def test_structure_is_fix_risk():
    r = remediation_for(_f("tls_expired"))
    assert set(r.keys()) == {"fix", "risk"}


def test_type_specific_entries():
    assert "TLS 1.2" in remediation_for(_f("tls_deprecated_protocol"))["fix"]
    assert "self-signed" in remediation_for(_f("tls_self_signed"))["fix"].lower()
    assert "ROTATE" in remediation_for(_f("cleartext_cred"))["fix"]
    assert "signature" in remediation_for(_f("ids_alert"))["risk"].lower()
    assert "wireless" in remediation_for(_f("wireless_alert"))["risk"].lower()


def test_cve_finding_gets_upgrade_and_nvd_link():
    f = _f("vuln", tags=["vuln", "kev", "cve:CVE-2021-41773",
                         "cpe:apache:http_server:2.4.49"],
           title="CVE-2021-41773 on 10.10.1.5")
    r = remediation_for(f)
    assert "Upgrade" in r["fix"]
    assert "apache http server" in r["fix"].lower()
    assert f"{NVD_DETAIL_BASE}CVE-2021-41773" in r["fix"]
    assert "Known-Exploited" in r["risk"]           # KEV wording


def test_cve_from_title_without_tag():
    f = _f("vuln", tags=["vuln"], title="Apache flaw CVE-2017-5638 present")
    r = remediation_for(f)
    assert "CVE-2017-5638" in r["fix"]
    assert r["fix"].startswith("Upgrade")


def test_non_kev_cve_wording():
    f = _f("vuln", tags=["vuln", "cve:CVE-2020-1111"], title="x")
    r = remediation_for(f)
    assert "exploitable" in r["risk"] and "Known-Exploited" not in r["risk"]


def test_backward_compatible_service_lookup():
    # a telnet open_service still resolves to the original service remediation
    r = remediation_for(_f("open_service", title="Telnet (23/tcp) open",
                           tags=["network", "cleartext"]))
    assert "SSH" in r["fix"]


def test_orchestration_types_have_no_remediation():
    assert remediation_for(_f("skipped", severity="info")) is None
    assert remediation_for(_f("module_error", severity="low")) is None


def test_change_findings_have_no_remediation():
    # S5 info-level change findings carry no service/type remediation
    assert remediation_for(_f("change_new_host", severity="info",
                              tags=["baseline", "change"])) is None
