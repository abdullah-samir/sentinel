"""Detection matcher evaluation (core/detect/match.py) — every matcher type,
negative matchers, and/or conditions, extractors, and template selection.
Pure; no network."""
from __future__ import annotations

from core.detect.match import Response, evaluate_matchers, extract, select_templates
from core.detect.schema import parse_template


def _tmpl(matchers, *, condition="or", protocol="http", severity="info",
          extractors=None, **match):
    raw = {
        "id": "t-x", "info": {"name": "X", "severity": severity},
        "match": {"protocol": protocol, **match},
        "matchers": matchers, "matchers_condition": condition,
    }
    if extractors:
        raw["extractors"] = extractors
    return parse_template(raw)


# --- status / header / word / regex ---------------------------------------
def test_status_matcher():
    t = _tmpl([{"type": "status", "values": [200, 301]}])
    assert evaluate_matchers(Response("http", status=200), t)
    assert evaluate_matchers(Response("http", status=301), t)
    assert not evaluate_matchers(Response("http", status=404), t)


def test_header_presence_and_regex():
    present = _tmpl([{"type": "header", "part": "server"}])
    assert evaluate_matchers(Response("http", headers={"server": "nginx"}), present)
    assert not evaluate_matchers(Response("http", headers={}), present)
    rx = _tmpl([{"type": "header", "part": "server", "pattern": r"(?i)nginx/([\d.]+)"}])
    assert evaluate_matchers(Response("http", headers={"server": "nginx/1.25"}), rx)
    assert not evaluate_matchers(Response("http", headers={"server": "apache"}), rx)


def test_negative_header_absence():
    # "missing HSTS": header absent -> template matches
    t = _tmpl([{"type": "header", "part": "strict-transport-security", "negative": True}])
    assert evaluate_matchers(Response("http", headers={}), t)                 # absent -> match
    assert not evaluate_matchers(
        Response("http", headers={"strict-transport-security": "max-age=1"}), t)


def test_word_and_or_conditions():
    any_t = _tmpl([{"type": "word", "part": "body", "values": ["ref:", "HEAD"],
                    "condition": "or"}])
    assert evaluate_matchers(Response("http", body="ref: refs/heads/main"), any_t)
    all_t = _tmpl([{"type": "word", "part": "body", "values": ["ref:", "nope"],
                    "condition": "and"}])
    assert not evaluate_matchers(Response("http", body="ref: only"), all_t)


def test_regex_matcher_on_body():
    t = _tmpl([{"type": "regex", "part": "body", "pattern": r"Apache Server Status"}])
    assert evaluate_matchers(Response("http", body="<h1>Apache Server Status</h1>"), t)
    assert not evaluate_matchers(Response("http", body="nothing"), t)


# --- tls -------------------------------------------------------------------
def test_tls_protocol_negotiated_and_enabled():
    neg = _tmpl([{"type": "tls_protocol", "values": ["TLSv1.0"]}], protocol="tls")
    assert evaluate_matchers(Response("tls", tls_protocol="TLSv1.0"), neg)
    enabled = _tmpl([{"type": "tls_protocol", "part": "enabled",
                      "values": ["TLSv1", "TLSv1.1"]}], protocol="tls")
    assert evaluate_matchers(Response("tls", tls_versions={"TLSv1": "enabled"}), enabled)
    # not_testable must NOT be a false positive
    assert not evaluate_matchers(
        Response("tls", tls_versions={"TLSv1": "not_testable"}), enabled)


def test_tls_cipher_weak():
    t = _tmpl([{"type": "tls_cipher", "pattern": r"(?i)(rc4|_des_|3des|null|export|md5)"}],
              protocol="tls")
    assert evaluate_matchers(Response("tls", tls_cipher="ECDHE-RSA-RC4-SHA"), t)
    assert not evaluate_matchers(Response("tls", tls_cipher="ECDHE-RSA-AES256-GCM-SHA384"), t)


def test_tls_cipher_accepted_looks_at_what_the_server_would_take():
    t = _tmpl([{"type": "tls_cipher", "part": "accepted", "pattern": "."}], protocol="tls")
    strong = "ECDHE-RSA-AES256-GCM-SHA384"
    assert not evaluate_matchers(Response("tls", tls_cipher=strong), t)
    assert evaluate_matchers(Response("tls", tls_cipher=strong,
                                      tls_weak_ciphers=["TLS_RSA_WITH_RC4_128_SHA"]), t)


def test_cert_field_self_signed_and_expiry():
    ss = _tmpl([{"type": "cert_field", "part": "self_signed", "values": [True]}],
               protocol="tls")
    assert evaluate_matchers(Response("tls", cert={"self_signed": True}), ss)
    assert not evaluate_matchers(Response("tls", cert={"self_signed": False}), ss)
    expired = _tmpl([{"type": "cert_field", "part": "days_to_expiry",
                      "comparison": "le", "values": [0]}], protocol="tls")
    assert evaluate_matchers(Response("tls", cert={"days_to_expiry": -3}), expired)
    assert not evaluate_matchers(Response("tls", cert={"days_to_expiry": 40}), expired)


def test_banner_matcher():
    t = _tmpl([{"type": "banner", "values": ["SSH-2.0"]}], protocol="tcp")
    assert evaluate_matchers(Response("tcp", banner="SSH-2.0-OpenSSH_9.6"), t)
    assert not evaluate_matchers(Response("tcp", banner="220 smtp"), t)


# --- combination + failed capture -----------------------------------------
def test_matchers_condition_and():
    t = _tmpl([{"type": "status", "values": [200]},
               {"type": "word", "part": "body", "values": ["ref:"]}], condition="and")
    assert evaluate_matchers(Response("http", status=200, body="ref: x"), t)
    assert not evaluate_matchers(Response("http", status=200, body="no"), t)


def test_failed_capture_never_matches():
    t = _tmpl([{"type": "status", "values": [200]}])
    assert not evaluate_matchers(Response("http", ok=False, error="timeout"), t)


# --- extractors ------------------------------------------------------------
def test_extractors():
    t = _tmpl([{"type": "header", "part": "server"}],
              extractors=[{"name": "server", "part": "header:server"},
                          {"name": "ver", "part": "header:server",
                           "pattern": r"nginx/([\d.]+)"}])
    out = extract(Response("http", headers={"server": "nginx/1.25.1"}), t)
    assert out["server"] == "nginx/1.25.1" and out["ver"] == "1.25.1"


# --- selection -------------------------------------------------------------
def test_select_by_protocol_and_port_hint():
    http_any = _tmpl([{"type": "status", "values": [200]}])         # no hints -> any http
    http_443 = _tmpl([{"type": "status", "values": [200]}], port_hints=[443])
    tls_t = _tmpl([{"type": "cert_field", "part": "self_signed", "values": [True]}],
                  protocol="tls")
    pool = [http_any, http_443, tls_t]
    got = select_templates(pool, protocol="http", port=80, service="http")
    assert http_any in got and http_443 not in got and tls_t not in got
    got443 = select_templates(pool, protocol="http", port=443, service="https")
    assert http_any in got443 and http_443 in got443


def test_select_by_service_hint():
    t = _tmpl([{"type": "status", "values": [200]}], service_hints=["https"])
    assert select_templates([t], protocol="http", port=9999, service="https") == [t]
    assert select_templates([t], protocol="http", port=9999, service="ssh") == []


def test_select_by_derived_name():
    web = _tmpl([{"type": "status", "values": [200]}], service_hints=["http", "https"])
    tls = _tmpl([{"type": "cert_field", "part": "self_signed", "values": [True]}],
                protocol="tls", service_hints=["tls"])
    assert select_templates([web, tls], protocol="http", port=8006, service="http-proxy",
                            also=["https", "tls"]) == [web]
    assert select_templates([web, tls], protocol="tls", port=993, service="imaps",
                            also=["", "tls"]) == [tls]
    assert select_templates([web, tls], protocol="tls", port=80, service="http",
                            also=["http"]) == []
