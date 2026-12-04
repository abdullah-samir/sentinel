"""Zeek JSON-log parser (S1): per-log parsing, redaction, severity map, scope,
and record caps — driven from committed fixtures."""
from __future__ import annotations

from pathlib import Path

from core.zeek import in_scope, load_zeek_logs, parse_zeek_logs

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "zeek"
SCOPE = ["10.10.1.0/24"]


def _parse(scope=SCOPE, max_records=5000):
    return parse_zeek_logs(load_zeek_logs(FIX), scope=scope, max_records=max_records)


def test_in_scope_empty_is_false():
    assert in_scope("10.10.1.5", []) is False
    assert in_scope("10.10.1.5", ["10.10.1.0/24"]) is True
    assert in_scope("8.8.8.8", ["10.10.1.0/24"]) is False
    assert in_scope("not-an-ip", ["10.10.1.0/24"]) is False


def test_conn_hosts_and_services():
    r = _parse()
    ips = {h["ip"] for h in r.hosts}
    assert {"10.10.1.5", "10.10.1.9", "8.8.8.8"} <= ips
    svc = {(s["host"], str(s["port"]), s["proto"]): s for s in r.services}
    assert ("10.10.1.5", "80", "tcp") in svc
    assert svc[("10.10.1.5", "80", "tcp")]["name"] == "http"
    assert ("10.10.1.5", "443", "tcp") in svc


def test_scope_marking():
    r = _parse()
    by_ip = {h["ip"]: h for h in r.hosts}
    assert by_ip["10.10.1.5"]["in_scope"] is True
    assert by_ip["8.8.8.8"]["in_scope"] is False       # out-of-scope observed host
    svc = {(s["host"], str(s["port"])): s for s in r.services}
    assert svc[("10.10.1.5", "80")]["in_scope"] is True


def test_dns_sets_hostname():
    r = _parse()
    by_ip = {h["ip"]: h for h in r.hosts}
    assert by_ip["10.10.1.5"]["hostname"] == "shop.example.com"


def test_http_webapp_redacts_secrets():
    r = _parse()
    webs = [w for w in r.web_apps if w["host"] == "10.10.1.5" and str(w["port"]) == "80"]
    assert webs
    w = webs[0]
    blob = " ".join(str(v) for v in w.values())
    assert "hunter2secret" not in blob          # password never copied
    assert "deadbeefcookie" not in blob          # cookie never copied
    assert "YWRtaW46" not in blob                # basic-auth header never copied
    assert w["server"].startswith("Apache")      # non-secret fields preserved


def test_ssl_tls_cert_and_findings():
    r = _parse()
    assert any(t["host"] == "10.10.1.5" and str(t["port"]) == "443" for t in r.tls_certs)
    ftypes = {f["type"] for f in r.findings}
    assert "tls_deprecated_protocol" in ftypes   # TLSv10
    assert "tls_self_signed" in ftypes           # validation_status
    dep = next(f for f in r.findings if f["type"] == "tls_deprecated_protocol")
    assert dep["severity"] == "medium"


def test_software_enriches_service_version():
    r = _parse()
    svc = next(s for s in r.services if s["host"] == "10.10.1.5" and str(s["port"]) == "80")
    assert svc["product"] == "Apache"
    assert svc["version"] == "2.4.49"
    assert svc["product_confidence"] == "medium"


def test_notice_severity_map():
    r = _parse()
    notices = {f["title"]: f for f in r.findings if f["type"] == "ids_notice"}
    port_scan = next(f for f in r.findings
                     if f["type"] == "ids_notice" and "Port_Scan" in f["title"])
    assert port_scan["severity"] == "medium"
    unmapped = next(f for f in r.findings
                    if f["type"] == "ids_notice" and "Unmapped" in f["title"])
    assert unmapped["severity"] == "low"          # documented default


def test_weird_observation():
    r = _parse()
    assert any(o["type"] == "protocol_weird" and "dns_unmatched_reply" in o["title"]
               for o in r.observations)


def test_max_records_cap():
    # per-log cap: conn.log has 3 rows; load capped to 1 reads only 1.
    logs = load_zeek_logs(FIX, max_records=1)
    assert len(logs["conn"]) == 1
    # and the parser's own cap is independent + also enforced
    full = load_zeek_logs(FIX)
    assert len(parse_zeek_logs({"conn": full["conn"]}, max_records=1).services) <= 1
    assert len(parse_zeek_logs({"conn": full["conn"]}).services) >= 2


def test_x509_observation():
    r = _parse()
    assert any(o["type"] == "tls_certificate" for o in r.observations)
