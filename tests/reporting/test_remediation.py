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
           title="CVE-2021-41773 on 10.77.1.5")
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


def test_a_cve_fix_names_the_product_once_or_not_at_all():
    def fix(*tags):
        r = remediation_for({"type": "vuln", "title": "CVE-2021-1", "tags": [
            "vuln", "cve:CVE-2021-1", *tags]})
        return r["fix"], r["risk"]
    for cpe, name in (("lamp_ssh_project:lamp_ssh:1.2", "lamp ssh"), ("acme:acme", "acme"),
                      ("acme:web_server:1", "acme web server")):
        text, risk = fix(f"cpe:{cpe}")
        assert text.startswith(f"Upgrade {name} to a fixed version.")
        assert risk == f"CVE-2021-1 affects {name}; unpatched it may be exploitable."
    text, risk = fix()
    assert text.startswith("Upgrade the affected software") and "affects" not in risk
    assert risk == "It may be exploitable while unpatched."
    assert fix("kev")[1].startswith("It is on CISA's Known-Exploited list")


# --- the radio features ------------------------------------------------------------------
def test_every_radio_finding_has_an_advice_or_is_only_a_note():
    """Read from the modules, so that a new finding type cannot be forgotten here."""
    import re
    from pathlib import Path

    import core
    from core.findings import finding_class
    from core.radio import STEPS
    root, seen = Path(core.__file__).parents[1] / "plugins", set()
    for step in STEPS:
        code = (root / (step.replace(".", "/") + ".py")).read_text()
        seen |= set(re.findall(r'type="(\w+)"', code))
        seen |= set(re.findall(r'_add\(ctx, "(\w+)"', code))
    assert {"radio_new_device", "radio_attack", "radio_jam", "own_device_hotspot",
            "radio_air_disturber", "radio_weak_spot", "radio_hearing", "radio_guard_gap",
            "radio_missing_in_scan"} <= seen
    for ftype in sorted(seen):
        f = _f(ftype, "low", tags=["radio", "wireless"])
        if finding_class(f) == "notice":
            assert remediation_for(f) is None, ftype
        else:
            assert remediation_for(f)["fix"] and remediation_for(f)["risk"], ftype


def test_disconnect_alarms_get_the_advice_that_fits_their_sender():
    for ftype in ("deauth_flood_src", "deauth_flood_aggregate", "wireless_alert"):
        own = remediation_for(_f(ftype, "info", tags=["deauth:own"]))
        forged = remediation_for(_f(ftype, tags=["deauth:forged"]))
        assert "Nothing has to be done" in own["fix"] and "802.11w" in forged["fix"]
        assert "transmitter" not in own["fix"] + forged["fix"]
        # "Use 5 GHz" would be wrong for an attack that was heard there.
        assert "the other band (2.4 or 5 GHz)" in forged["fix"]
        assert remediation_for(_f(ftype, tags=["deauth:unclear"])) == remediation_for(_f(ftype))
    assert remediation_for(_f("evil_twin", tags=["deauth:own"])) == remediation_for(
        _f("evil_twin"))


def test_the_advice_that_the_radio_guard_brings_wins():
    f = {**_f("radio_new_device"), "detail": "It is new.\nRemediation: Look at its label."}
    assert remediation_for(f)["fix"] == "Look at its label."
