"""The SHIPPED workflows/correlations.yaml: it validates, and each rule fires on
crafted cross-module fixtures."""
from __future__ import annotations

from pathlib import Path

from core.config import Config
from core.correlate import evaluate, load_rules
from core.kb import Fact

ROOT = Path(__file__).resolve().parents[2]


def _rules():
    rules = load_rules(Config(root=ROOT))
    assert rules, "shipped correlations.yaml should load rules"
    return rules


def _by_id(rules):
    return {r.id: r for r in rules}


def _finding(module, type, target, *, severity="info", tags=None, evidence="", title=""):
    return {"finding_id": "f", "module": module, "type": type, "target": target,
            "severity": severity, "title": title, "evidence": evidence,
            "tags": list(tags or [])}


def test_shipped_rules_validate_and_expected_ids():
    ids = set(_by_id(_rules()))
    assert {"esp_wifi_active_attack", "kev_exposed_service",
            "exploitable_web_service", "cleartext_creds_exposure"} <= ids


def test_esp_wifi_active_attack_fires():
    rules = _rules()
    findings = [_finding("blue.esp_sensor", "deauth_flood_src", "AA:BB:CC:DD:EE:FF",
                         severity="high", tags=["deauth:forged"],
                         evidence="18x type=deauth_flood_src mac=AA:BB:CC:DD:EE:FF ch=6")]
    facts = [Fact(run_id="r", kind="wifi_ap", key="AA:BB:CC:DD:EE:FF",
                  attributes={"bssid": "AA:BB:CC:DD:EE:FF", "ssid": "CorpWiFi"})]
    chains = [c for c in evaluate(rules, findings, facts)
              if c.rule_id == "esp_wifi_active_attack"]
    assert len(chains) == 1
    c = chains[0]
    assert c.target == "AA:BB:CC:DD:EE:FF"
    assert c.severity == "critical"              # escalate from high
    assert "CorpWiFi" in c.narrative and "look forged" in c.narrative
    for tags in ([], ["deauth:own"], ["deauth:unclear"]):    # their number alone is no attack
        findings[0]["tags"] = tags
        assert evaluate(rules, findings, facts) == []


def test_esp_rule_requires_matching_ap():
    rules = _rules()
    findings = [_finding("blue.esp_sensor", "deauth_flood_src", "AA:BB:CC:DD:EE:FF",
                         severity="high", tags=["deauth:forged"],
                         evidence="mac=AA:BB:CC:DD:EE:FF ch=6")]
    # AP with a DIFFERENT bssid -> no chain
    facts = [Fact(run_id="r", kind="wifi_ap", key="11:22:33:44:55:66",
                  attributes={"bssid": "11:22:33:44:55:66", "ssid": "Other"})]
    assert [c for c in evaluate(rules, findings, facts)
            if c.rule_id == "esp_wifi_active_attack"] == []


def test_kev_exposed_service_fires():
    rules = _rules()
    findings = [_finding("blue.vuln_match", "vuln", "10.0.0.8", severity="high",
                         tags=["vuln", "kev", "cve:CVE-2021-41773", "port:80"])]
    facts = [Fact(run_id="r", kind="service", key="10.0.0.8|80|tcp",
                  attributes={"host": "10.0.0.8", "port": 80, "name": "http"})]
    chains = [c for c in evaluate(rules, findings, facts) if c.rule_id == "kev_exposed_service"]
    assert len(chains) == 1
    assert chains[0].severity == "critical"
    assert chains[0].target == "10.0.0.8"
    assert "CVE-2021-41773" in chains[0].narrative
    assert chains[0].kev is True


def _kev_on(port, *more):
    return _finding("blue.vuln_match", "vuln", "10.0.0.8", severity="high",
                    evidence=f"{port}/tcp cve=CVE-2024-{port:04}",
                    tags=["vuln", "kev", f"cve:CVE-2024-{port:04}", f"port:{port}", *more])


def _services(*ports):
    return [Fact(run_id="r", kind="service", key=f"10.0.0.8|{p}|tcp",
                 attributes={"host": "10.0.0.8", "port": p}) for p in ports]


def test_kev_chain_names_the_service_the_cve_is_about():
    chains = evaluate(_rules(), [_kev_on(22), _kev_on(443)], _services(111, 22, 443))
    assert [c.rule_id for c in chains] == ["kev_exposed_service"] * 2
    for c, port in zip(chains, (22, 443)):
        assert f"port {port} of 10.0.0.8" in c.narrative and f"CVE-2024-{port:04}" in c.narrative
        assert c.evidence_lines[1].startswith(f"fact:service:10.0.0.8|{port}|tcp")
        assert "more)" not in c.evidence_lines[1]
    assert evaluate(_rules(), [_kev_on(22)], _services(111)) == []


def test_a_kev_cve_for_certain_platforms_only_is_no_critical_chain():
    alert = _finding("blue.ids_monitor", "ids_alert", "10.0.0.8", severity="medium")
    chain, = evaluate(_rules(), [_kev_on(22, "conditional"), alert], _services(22, 111))
    assert (chain.rule_id, chain.severity) == ("kev_exposed_service_conditional", "high")
    assert "certain platforms or configurations" in chain.narrative and "port 22" in chain.narrative
    for doubt in ("backport-possible", "client-only"):
        assert evaluate(_rules(), [_kev_on(22, "conditional", doubt), alert], _services(22)) == []
        assert evaluate(_rules(), [_kev_on(22, doubt), alert], _services(22)) == []


def test_kev_rule_needs_kev_tag():
    rules = _rules()
    findings = [_finding("blue.vuln_match", "vuln", "10.0.0.8",
                         tags=["vuln", "cve:CVE-1"])]        # not KEV
    facts = [Fact(run_id="r", kind="service", key="10.0.0.8|80|tcp",
                  attributes={"host": "10.0.0.8", "port": 80})]
    assert [c for c in evaluate(rules, findings, facts)
            if c.rule_id == "kev_exposed_service"] == []


def test_exploitable_web_service_needs_something_exposed_on_the_same_port():
    cve = _finding("blue.vuln_match", "vuln", "10.0.0.8", severity="high",
                   tags=["vuln", "kev", "cve:CVE-2021-41773", "port:443"])
    exposed = _finding("red.detect", "http-git-exposed", "10.0.0.8", severity="high",
                       tags=["http", "exposure", "source-leak", "detect"],
                       evidence="443/tcp HTTP 200 /.git/HEAD")
    header = _finding("red.detect", "http-missing-hsts", "10.0.0.8", severity="low",
                      tags=["http", "headers", "hardening", "detect"], evidence="443/tcp HTTP 200 /")

    def chains(*findings):
        return [c for c in evaluate(_rules(), list(findings), [])
                if c.rule_id == "exploitable_web_service"]
    (chain,) = chains(cve, exposed)
    assert chain.severity == "critical"          # escalate from high
    assert "CVE-2021-41773" in chain.narrative
    assert not chains(cve, header)               # no step towards exploiting a CVE
    assert not chains({**cve, "severity": "medium"}, exposed)


def test_a_package_that_may_be_patched_makes_no_critical_chain():
    """Debian keeps the upstream version number when it fixes a CVE."""
    cve = _finding("blue.vuln_match", "vuln", "10.0.0.8", severity="high",
                   tags=["vuln", "kev", "cve:CVE-2024-0001", "port:22"])
    alert = _finding("blue.ids_monitor", "ids_alert", "10.0.0.8", severity="medium")
    facts = [Fact(run_id="r", kind="service", key="10.0.0.8|22|tcp",
                  attributes={"host": "10.0.0.8", "port": 22})]

    def ids(*findings):
        return {c.rule_id for c in evaluate(_rules(), list(findings), facts)}
    assert ids(cve, alert) == {"kev_exposed_service", "ids_alert_on_kev_host"}
    assert ids({**cve, "tags": cve["tags"] + ["backport-possible"]}, alert) == set()
    assert ids(cve, {**alert, "severity": "info"}) == {"kev_exposed_service"}      # chatter


def test_exploitable_web_service_port_must_match():
    rules = _rules()
    findings = [
        _finding("blue.vuln_match", "vuln", "10.0.0.8", severity="high",
                 tags=["vuln", "kev", "cve:CVE-X", "port:443"]),
        _finding("red.detect", "http-git-exposed", "10.0.0.8", severity="high",
                 tags=["exposure", "detect"], evidence="8080/tcp HTTP 200 /"),
    ]
    assert [c for c in evaluate(rules, findings, [])
            if c.rule_id == "exploitable_web_service"] == []


def test_cleartext_creds_exposure_fires():
    rules = _rules()
    findings = [
        _finding("blue.capture_tshark", "cleartext_cred", "10.0.0.8", severity="high",
                 tags=["capture", "cleartext", "http"]),
        _finding("red.detect", "http-git-head-exposed", "10.0.0.8", severity="high",
                 tags=["http", "exposure", "source-leak", "detect"],
                 evidence="443/tcp HTTP 200 /.git/HEAD"),
    ]
    chains = [c for c in evaluate(rules, findings, [])
              if c.rule_id == "cleartext_creds_exposure"]
    assert len(chains) == 1
    assert chains[0].severity == "critical"
    assert chains[0].target == "10.0.0.8"
