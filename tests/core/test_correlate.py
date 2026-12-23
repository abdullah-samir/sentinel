"""Correlation engine (P5): rule load/validation + join/matching + chain shape."""
from __future__ import annotations

import pytest

from core.config import Config
from core.correlate import (CorrelationConfigError, evaluate, load_rules,
                            finding_identity)
from core.kb import Fact


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _write(tmp_path, text):
    p = tmp_path / "correlations.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def _cfg(tmp_path):
    return Config(root=tmp_path)


def _finding(module, type, target, *, severity="info", tags=None, title="", evidence=""):
    return {"finding_id": "f", "module": module, "type": type, "target": target,
            "severity": severity, "title": title, "evidence": evidence,
            "tags": list(tags or [])}


def _svc(host, port, **attrs):
    a = {"host": host, "port": port, **attrs}
    return Fact(run_id="r", kind="service", key=f"{host}|{port}|tcp", attributes=a)


# --------------------------------------------------------------------------- #
# load + validate (fail loud)
# --------------------------------------------------------------------------- #
def test_missing_file_is_no_chains(tmp_path):
    assert load_rules(_cfg(tmp_path), tmp_path / "nope.yaml") == []


def test_empty_file_is_no_chains(tmp_path):
    assert load_rules(_cfg(tmp_path), _write(tmp_path, "")) == []
    assert load_rules(_cfg(tmp_path), _write(tmp_path, "rules: []")) == []


def test_unknown_fact_kind_fails_loud(tmp_path):
    y = """
rules:
  - id: r1
    join: host
    target_from: host
    clauses:
      - {select: fact, kind: not_a_kind, key: {host: host}}
      - {select: finding, type: x, key: {host: target}}
"""
    with pytest.raises(CorrelationConfigError):
        load_rules(_cfg(tmp_path), _write(tmp_path, y))


def test_unknown_finding_source_fails_loud(tmp_path):
    y = """
rules:
  - id: r1
    join: host
    target_from: host
    clauses:
      - {select: finding, type: x, key: {host: bogus_field}}
      - {select: fact, kind: service, key: {host: host}}
"""
    with pytest.raises(CorrelationConfigError):
        load_rules(_cfg(tmp_path), _write(tmp_path, y))


def test_bad_regex_source_fails_loud(tmp_path):
    y = r"""
rules:
  - id: r1
    join: host
    target_from: host
    clauses:
      - {select: finding, type: x, key: {host: "regex:evidence:(unterminated"}}
      - {select: fact, kind: service, key: {host: host}}
"""
    with pytest.raises(CorrelationConfigError):
        load_rules(_cfg(tmp_path), _write(tmp_path, y))


def test_join_part_not_provided_fails_loud(tmp_path):
    y = """
rules:
  - id: r1
    join: host|port
    target_from: host
    clauses:
      - {select: fact, kind: service, key: {host: host}}
      - {select: finding, type: x, key: {host: target, port: port}}
"""
    with pytest.raises(CorrelationConfigError):
        load_rules(_cfg(tmp_path), _write(tmp_path, y))


def test_target_from_must_be_join_part(tmp_path):
    y = """
rules:
  - id: r1
    join: host
    target_from: nope
    clauses:
      - {select: fact, kind: service, key: {host: host}}
      - {select: finding, type: x, key: {host: target}}
"""
    with pytest.raises(CorrelationConfigError):
        load_rules(_cfg(tmp_path), _write(tmp_path, y))


def test_duplicate_ids_fail_loud(tmp_path):
    y = """
rules:
  - id: r1
    join: host
    target_from: host
    clauses:
      - {select: fact, kind: service, key: {host: host}}
      - {select: finding, type: x, key: {host: target}}
  - id: r1
    join: host
    target_from: host
    clauses:
      - {select: fact, kind: service, key: {host: host}}
      - {select: finding, type: y, key: {host: target}}
"""
    with pytest.raises(CorrelationConfigError):
        load_rules(_cfg(tmp_path), _write(tmp_path, y))


def test_single_clause_fails_loud(tmp_path):
    y = """
rules:
  - id: r1
    join: host
    target_from: host
    clauses:
      - {select: fact, kind: service, key: {host: host}}
"""
    with pytest.raises(CorrelationConfigError):
        load_rules(_cfg(tmp_path), _write(tmp_path, y))


# --------------------------------------------------------------------------- #
# join / matching
# --------------------------------------------------------------------------- #
HOST_RULE = """
rules:
  - id: kev_exposed_service
    name: KEV on exposed service
    join: host
    severity: critical
    target_from: host
    narrative: "Host {host} runs a KEV-listed service ({cve})."
    clauses:
      - {select: finding, type: vuln, tags_all: [kev], key: {host: target}, bind: {cve: "tag:cve"}}
      - {select: fact, kind: service, key: {host: host}}
"""


def test_rule_fires_once_per_binding(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, HOST_RULE))
    findings = [_finding("blue.vuln_match", "vuln", "10.0.0.5",
                         severity="high", tags=["vuln", "kev", "cve:CVE-2021-1"])]
    facts = [_svc("10.0.0.5", 443, name="https")]
    chains = evaluate(rules, findings, facts)
    assert len(chains) == 1
    c = chains[0]
    assert c.rule_id == "kev_exposed_service"
    assert c.target == "10.0.0.5"
    assert c.severity == "critical"
    assert "CVE-2021-1" in c.narrative
    assert c.kev is True


def test_partial_match_no_chain(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, HOST_RULE))
    # vuln finding present but no service fact on that host -> no chain
    findings = [_finding("blue.vuln_match", "vuln", "10.0.0.5", tags=["vuln", "kev", "cve:CVE-1"])]
    assert evaluate(rules, findings, [_svc("10.0.0.9", 80)]) == []


def test_non_kev_vuln_no_chain(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, HOST_RULE))
    findings = [_finding("blue.vuln_match", "vuln", "10.0.0.5", tags=["vuln", "cve:CVE-1"])]
    assert evaluate(rules, findings, [_svc("10.0.0.5", 443)]) == []


HOSTPORT_RULE = """
rules:
  - id: exploitable_web
    name: Exploitable web service
    join: host|port
    severity: escalate
    target_from: host
    narrative: "{host}:{port} is exploitable."
    clauses:
      - {select: finding, type: vuln, tags_any: [kev], key: {host: target, port: port}}
      - {select: finding, module: red.detect, type: [missing_security_header, exposed_path],
         key: {host: target, port: port}}
"""


def test_hostport_join(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, HOSTPORT_RULE))
    findings = [
        _finding("blue.vuln_match", "vuln", "10.0.0.5", severity="high",
                 tags=["vuln", "kev", "port:443"]),
        _finding("red.detect", "missing_security_header", "10.0.0.5", severity="medium",
                 tags=["port:443"]),
        # a detect finding on a DIFFERENT port must not join
        _finding("red.detect", "exposed_path", "10.0.0.5", severity="low", tags=["port:8080"]),
    ]
    chains = evaluate(rules, findings, [])
    assert len(chains) == 1
    assert chains[0].target == "10.0.0.5"
    # escalate: max constituent sev (high) -> one band worse = critical
    assert chains[0].severity == "critical"


BSSID_RULE = """
rules:
  - id: esp_wifi_active_attack
    name: Active Wi-Fi attack against observed AP
    join: bssid
    severity: high
    target_from: bssid
    narrative: "Active {type} against AP {ssid} ({bssid})."
    clauses:
      - {select: finding, module: blue.esp_sensor, type: [deauth_flood_src, evil_twin],
         key: {bssid: "regex:evidence:mac=([0-9A-Fa-f:]{17})"}, bind: {type: type}}
      - {select: fact, kind: wifi_ap, key: {bssid: bssid}, bind: {ssid: ssid}}
"""


def test_bssid_join_esp(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, BSSID_RULE))
    findings = [_finding("blue.esp_sensor", "deauth_flood_src", "AA:BB:CC:DD:EE:FF",
                         severity="high",
                         evidence="12x type=deauth_flood_src mac=AA:BB:CC:DD:EE:FF ch=6")]
    facts = [Fact(run_id="r", kind="wifi_ap", key="AA:BB:CC:DD:EE:FF",
                  attributes={"bssid": "AA:BB:CC:DD:EE:FF", "ssid": "CorpWiFi"})]
    chains = evaluate(rules, findings, facts)
    assert len(chains) == 1
    assert chains[0].target == "AA:BB:CC:DD:EE:FF"
    assert "CorpWiFi" in chains[0].narrative
    assert "deauth_flood_src" in chains[0].narrative


def test_bssid_no_match_without_ap(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, BSSID_RULE))
    findings = [_finding("blue.esp_sensor", "deauth_flood_src", "AA:BB:CC:DD:EE:FF",
                         evidence="mac=AA:BB:CC:DD:EE:FF ch=6")]
    assert evaluate(rules, findings, []) == []


# --------------------------------------------------------------------------- #
# caps + determinism + narrative safety
# --------------------------------------------------------------------------- #
def test_max_chains_cap(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, HOST_RULE))
    findings, facts = [], []
    for i in range(10):
        h = f"10.0.0.{i}"
        findings.append(_finding("blue.vuln_match", "vuln", h, tags=["vuln", "kev", f"cve:CVE-{i}"]))
        facts.append(_svc(h, 443))
    chains = evaluate(rules, findings, facts, max_chains=3)
    assert len(chains) == 3


def test_deterministic_order_sev_then_entity(tmp_path):
    two = """
rules:
  - id: a_host
    name: A
    join: host
    severity: high
    target_from: host
    narrative: ""
    clauses:
      - {select: finding, type: vuln, key: {host: target}}
      - {select: fact, kind: service, key: {host: host}}
  - id: b_host
    name: B
    join: host
    severity: critical
    target_from: host
    narrative: ""
    clauses:
      - {select: finding, type: open_service, key: {host: target}}
      - {select: fact, kind: service, key: {host: host}}
"""
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, two))
    findings = [_finding("m", "vuln", "10.0.0.5"), _finding("m", "open_service", "10.0.0.5")]
    facts = [_svc("10.0.0.5", 443)]
    chains = evaluate(rules, findings, facts)
    # critical (b_host) sorts before high (a_host)
    assert [c.rule_id for c in chains] == ["b_host", "a_host"]


def test_narrative_missing_var_degrades(tmp_path):
    # a narrative var that NO clause binds degrades to '?', never crashes;
    # a bound-but-absent var (cve tag missing) degrades to empty.
    y = """
rules:
  - id: r1
    name: R1
    join: host
    severity: high
    target_from: host
    narrative: "Host {host} — {totally_unbound} — ({cve})"
    clauses:
      - {select: finding, type: vuln, key: {host: target}, bind: {cve: "tag:cve"}}
      - {select: fact, kind: service, key: {host: host}}
"""
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, y))
    findings = [_finding("blue.vuln_match", "vuln", "10.0.0.5", tags=["vuln"])]
    chains = evaluate(rules, findings, [_svc("10.0.0.5", 443)])
    assert len(chains) == 1
    assert "?" in chains[0].narrative              # unbound -> '?'
    assert chains[0].narrative.endswith("()")      # bound-but-absent -> empty


def test_chain_findings_not_recorrelated(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, HOST_RULE))
    # a prior chain finding (tag 'chain') with type vuln must be ignored as input
    findings = [_finding("correlate", "vuln", "10.0.0.5", tags=["chain", "kev", "cve:X"])]
    assert evaluate(rules, findings, [_svc("10.0.0.5", 443)]) == []


def test_finding_identity_includes_port():
    f = _finding("red.detect", "missing_security_header", "10.0.0.5",
                 title="Missing header (443/tcp)")
    assert finding_identity(f) == "red.detect|missing_security_header|10.0.0.5|443/tcp"


def test_a_clause_can_leave_findings_out_by_tag(tmp_path):
    text = """
rules:
  - id: r1
    join: host
    severity: high
    target_from: host
    clauses:
      - {select: finding, type: vuln, tags_none: [maybe, rumour], key: {host: target}}
      - {select: fact, kind: service, key: {host: host}}
"""
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, text))
    findings = [_finding("m", "vuln", "10.0.0.1", tags=["vuln", "maybe"]),
                _finding("m", "vuln", "10.0.0.2", tags=["vuln"]),
                _finding("m", "vuln", "10.0.0.3")]
    facts = [_svc(f"10.0.0.{i}", 22) for i in (1, 2, 3)]
    assert [c.target for c in evaluate(rules, findings, facts)] == ["10.0.0.2", "10.0.0.3"]
    with pytest.raises(CorrelationConfigError):              # facts have no tags
        load_rules(_cfg(tmp_path), _write(tmp_path, text.replace(
            "select: finding, type: vuln", "select: fact, kind: host")))


def test_the_strongest_evidence_speaks_for_its_clause(tmp_path):
    rules = load_rules(_cfg(tmp_path), _write(tmp_path, """
rules:
  - id: r1
    join: host
    severity: escalate
    target_from: host
    narrative: "{cve}"
    clauses:
      - {select: finding, type: vuln, key: {host: target}, bind: {cve: "tag:cve"}, reason: CVE}
      - {select: fact, kind: service, key: {host: host}, reason: live}
"""))
    findings = [_finding("a", "vuln", "10.0.0.1", severity="low", tags=["cve:CVE-1"]),
                _finding("m", "vuln", "10.0.0.1", severity="medium", tags=["cve:CVE-2"]),
                _finding("z", "vuln", "10.0.0.1", severity="medium", tags=["kev", "cve:CVE-3"])]
    for order in (findings, findings[::-1]):
        (chain,) = evaluate(rules, order, [_svc("10.0.0.1", 22)])
        assert chain.narrative == "CVE-3, CVE-2, CVE-1"          # every one is named
        assert (chain.severity, chain.kev, chain.target) == ("high", True, "10.0.0.1")
        assert chain.evidence_lines[0].endswith("CVE (and 2 more)")
        assert chain.evidence_lines[1].endswith("live")
    many = [_finding("m", "vuln", "10.0.0.1", tags=[f"cve:CVE-{n}"]) for n in (1, 2, 3, 4, 5, 5)]
    (chain,) = evaluate(rules, many, [_svc("10.0.0.1", 22)])
    assert chain.narrative == "CVE-1, CVE-2, CVE-3 and 2 more"
