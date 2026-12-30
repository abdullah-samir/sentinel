"""Detection runner (core/detect/runner.py): finding emission, fact writes,
intrusive gate, per-host rate cap, per-run budget, and failure isolation.
All network mocked via FakeTransport."""
from __future__ import annotations

import dataclasses

import pytest

from core.baseline import _Gap, _gaps_in
from core.config import Config
from core.detect import runner as runner_mod
from core.detect.match import Response
from core.detect.runner import DetectRunner
from core.detect.schema import parse_template
from core.detect.targets import classify
from core.detect.transport import FakeTransport
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from core.vuln.match import service_lookups


def _store(tmp_path):
    run = RunResult(run_id="r1", workflow="w", target="10.77.1.5", started_at="t")
    return Store(run, tmp_path / "r1.json")


def _kb(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    return kb, RunKB(kb, "r1")


def _t(raw):
    return parse_template(raw)


HSTS_TMPL = {
    "id": "http-missing-hsts", "info": {"name": "Missing HSTS", "severity": "low"},
    "match": {"protocol": "http", "port_hints": [443]},
    "request": {"method": "GET", "path": "/"},
    "matchers": [{"type": "status", "values": [200]},
                 {"type": "header", "part": "strict-transport-security", "negative": True}],
    "matchers_condition": "and",
}
TLS_TMPL = {
    "id": "tls-self-signed", "info": {"name": "Self-signed", "severity": "medium"},
    "match": {"protocol": "tls", "port_hints": [443]},
    "matchers": [{"type": "cert_field", "part": "self_signed", "values": [True]}],
}


def test_emit_finding_type_is_template_id_and_severity(tmp_path):
    store = _store(tmp_path)
    kb, run_kb = _kb(tmp_path)
    fake = FakeTransport(responses={
        ("http", "10.77.1.5", 443, "/"): Response("http", status=200, headers={})})
    r = DetectRunner([_t(HSTS_TMPL)], fake, Config(), gate_ok=False)
    r.probe_service("10.77.1.5", 443, "https", store=store, kb=run_kb)
    fs = [f for f in store.findings() if f.type == "http-missing-hsts"]
    assert len(fs) == 1
    assert fs[0].severity == "low" and fs[0].module == "red.detect"
    assert fs[0].target == "10.77.1.5" and "443/tcp" in fs[0].evidence
    kb.close()


def test_writes_web_app_and_tls_cert_and_observation_facts(tmp_path):
    store = _store(tmp_path)
    kb, run_kb = _kb(tmp_path)
    fake = FakeTransport(responses={
        ("http", "10.77.1.5", 443, "/"): Response("http", status=200,
                                                   headers={"server": "nginx"}),
        ("tls", "10.77.1.5", 443): Response("tls", ok=True, tls_protocol="TLSv1.2",
                                            tls_cipher="AES",
                                            cert={"self_signed": True, "subject_cn": "x",
                                                  "issuer": "x", "days_to_expiry": 5})})
    r = DetectRunner([_t(HSTS_TMPL), _t(TLS_TMPL)], fake, Config(), gate_ok=False)
    r.probe_service("10.77.1.5", 443, "https", store=store, kb=run_kb)
    assert run_kb.get_facts("web_app") and run_kb.get_facts("web_app")[0].attributes["server"] == "nginx"
    tls_facts = run_kb.get_facts("tls_cert")
    assert tls_facts and tls_facts[0].attributes["self_signed"] is True
    assert run_kb.get_facts("observation")           # at least one matched observation
    kb.close()


def test_intrusive_template_refused_without_gate(tmp_path):
    store = _store(tmp_path)
    intrusive = dict(HSTS_TMPL, id="intrusive-check", intrusive=True)
    fake = FakeTransport(responses={
        ("http", "10.77.1.5", 443, "/"): Response("http", status=200, headers={})})
    # gate closed -> refused, not executed
    r = DetectRunner([_t(intrusive)], fake, Config(), gate_ok=False)
    r.probe_service("10.77.1.5", 443, "https", store=store)
    assert "intrusive-check" in r.stats.gate_refused
    assert not [f for f in store.findings() if f.type == "intrusive-check"]
    assert fake.calls == []                           # no request even made
    # gate open -> executed
    store2 = _store(tmp_path)
    r2 = DetectRunner([_t(intrusive)], fake, Config(), gate_ok=True)
    r2.probe_service("10.77.1.5", 443, "https", store=store2)
    assert [f for f in store2.findings() if f.type == "intrusive-check"]


def test_per_host_rate_cap_sleeps_between_requests(tmp_path):
    store = _store(tmp_path)
    clock = {"t": 100.0}
    slept = []
    # two templates with DIFFERENT requests -> two groups -> two requests, same host
    t1 = dict(HSTS_TMPL, id="a")
    t2 = dict(HSTS_TMPL, id="b", request={"method": "GET", "path": "/other"})
    fake = FakeTransport(default=Response("http", status=200, headers={}))
    cfg = Config()
    cfg.detect_per_host_interval_seconds = 0.5
    r = DetectRunner([_t(t1), _t(t2)], fake, cfg, gate_ok=False,
                     sleep=lambda s: (slept.append(s), clock.__setitem__("t", clock["t"] + s)),
                     monotonic=lambda: clock["t"])
    r.probe_service("10.77.1.5", 443, "https", store=store)
    assert len(fake.calls) == 2
    assert slept and abs(slept[0] - 0.5) < 1e-6       # waited the interval before #2


def test_per_run_request_budget(tmp_path):
    store = _store(tmp_path)
    t1 = dict(HSTS_TMPL, id="a")
    t2 = dict(HSTS_TMPL, id="b", request={"method": "GET", "path": "/other"})
    fake = FakeTransport(default=Response("http", status=200, headers={}))
    cfg = Config()
    cfg.detect_max_requests = 1
    cfg.detect_per_host_interval_seconds = 0
    r = DetectRunner([_t(t1), _t(t2)], fake, cfg, gate_ok=False)
    r.probe_service("10.77.1.5", 443, "https", store=store)
    assert len(fake.calls) == 1 and r.stats.budget_hit
    assert any(f.type == "skipped" and "budget" in f.detail for f in store.findings())


def test_failed_probe_is_skip_with_reason(tmp_path):
    store = _store(tmp_path)
    fake = FakeTransport(responses={
        ("http", "10.77.1.5", 443, "/"): Response("http", ok=False, error="timeout")})
    r = DetectRunner([_t(HSTS_TMPL)], fake, Config(), gate_ok=False)
    r.probe_service("10.77.1.5", 443, "https", store=store)
    assert any(f.type == "skipped" and "timeout" in f.detail for f in store.findings())


def test_one_template_error_does_not_abort(tmp_path, monkeypatch):
    store = _store(tmp_path)
    # two templates share the SAME request (one group); make eval raise for 'b'
    good = dict(HSTS_TMPL, id="good")
    bad = dict(HSTS_TMPL, id="bad")
    real_eval = runner_mod.evaluate_matchers

    def flaky(resp, t):
        if t.id == "bad":
            raise RuntimeError("boom")
        return real_eval(resp, t)
    monkeypatch.setattr(runner_mod, "evaluate_matchers", flaky)
    fake = FakeTransport(responses={
        ("http", "10.77.1.5", 443, "/"): Response("http", status=200, headers={})})
    r = DetectRunner([_t(good), _t(bad)], fake, Config(), gate_ok=False)
    r.probe_service("10.77.1.5", 443, "https", store=store)   # must not raise
    assert [f for f in store.findings() if f.type == "good"]


# --- which protocol, which port -------------------------------------------
def _web(tid, path="/", hints=("http", "https")):
    return _t(dict(HSTS_TMPL, id=tid, match={"protocol": "http", "service_hints": list(hints)},
                   request={"method": "GET", "path": path},
                   matchers=[{"type": "status", "values": [200]}]))


TLS_ANY = _t(dict(TLS_TMPL, match={"protocol": "tls", "service_hints": ["tls"]}))


def _probe(tmp_path, fake, templates, *a, cfg=None, store=None, kb=None, **kw):
    store = store or _store(tmp_path)
    cfg = cfg or Config(detect_per_host_interval_seconds=0)
    r = DetectRunner(templates, fake, cfg, gate_ok=False)
    r.probe_service(*a, store=store, kb=kb, **kw)
    return store, r


def test_https_on_any_port_is_asked_over_https(tmp_path):
    fake = FakeTransport(default=Response("http", status=200))
    store, _ = _probe(tmp_path, fake, [_web("page"), TLS_ANY], "10.0.0.5", 8006, "http",
                      scheme="https", tls=True, sure=True)
    http = [c for c in fake.calls if c["protocol"] == "http"]
    assert [c["request"]["scheme"] for c in http] == ["https"]
    assert [c for c in fake.calls if c["protocol"] == "tls"]
    assert [f.title for f in store.findings() if f.type == "page"] == ["Missing HSTS (8006/tcp)"]


def test_a_service_that_is_not_a_web_server_gets_no_http(tmp_path):
    fake = FakeTransport(default=Response("tls", cert={"self_signed": True}))
    any_http = _t({k: v for k, v in HSTS_TMPL.items() if k != "match"})   # no hints at all
    _probe(tmp_path, fake, [any_http, _web("page"), TLS_ANY], "10.0.0.5", 993, "imaps")
    assert {c["protocol"] for c in fake.calls} == {"tls"}
    fake.calls.clear()
    _probe(tmp_path, fake, [any_http, _web("page"), TLS_ANY], "10.0.0.5", 22, "ssh")
    assert fake.calls == []


def test_a_guessed_web_port_is_settled_with_one_request(tmp_path):
    fake = FakeTransport(default=Response("http", status=200, body="<title> Hub\n1 </title>"))
    kb, run_kb = _kb(tmp_path)
    store, r = _probe(tmp_path, fake, [_web("page"), _web("git", "/.git/HEAD")],
                      "10.0.0.5", 8123, kb=run_kb, scheme="http", sure=False)
    # the page that settled it is the page the templates read: "/" is fetched once
    assert [c["request"]["path"] for c in fake.calls] == ["/", "/.git/HEAD"]
    assert {f.type for f in store.findings()} == {"page", "git"}
    page = next(f for f in run_kb.get_facts("web_app") if f.attributes["path"] == "/")
    assert page.attributes["title"] == "Hub 1" and page.attributes["scheme"] == "http"
    kb.close()


def test_a_guess_that_speaks_tls_is_followed_there(tmp_path):
    def answer(req):
        if req["scheme"] == "http":
            return Response("http", status=400,
                            body="The plain HTTP request was sent to HTTPS port")
        return Response("http", status=200)
    fake = FakeTransport({("http",): answer, ("tls",): Response("tls", cert={"self_signed": True})})
    store, _ = _probe(tmp_path, fake, [_web("page"), TLS_ANY], "10.0.0.5", 8888,
                      scheme="http", sure=False)
    assert {f.type for f in store.findings()} == {"page", "tls-self-signed"}


WRONG_SCHEME = {
    "nginx": (400, "<center>The plain HTTP request was sent to HTTPS port</center>"),
    "go": (400, "Client sent an HTTP request to an HTTPS server."),
    "apache": (400, "Reason: You're speaking plain HTTP to an SSL-enabled server port."),
    "tomcat": (400, "Bad Request\nThis combination of host and port requires TLS."),
    "no reason given": (400, "<h1>Bad Request</h1>"),
    "upgrade": (426, "This service requires use of TLS")}


@pytest.mark.parametrize("server", WRONG_SCHEME)
def test_a_tls_port_that_answers_plain_http_is_not_recorded_as_clear_text(tmp_path, server):
    status, body = WRONG_SCHEME[server]
    fake = FakeTransport({
        ("http",): lambda req: Response("http", status=status, body=body)
        if req["scheme"] == "http" else Response("http", status=200),
        ("tls",): Response("tls", cert={"self_signed": True})})
    store = _store(tmp_path)
    store.add_asset(ip="10.0.0.5", ports=[{"port": 8081, "proto": "tcp", "method": "table",
                                           "service": "blackice-icecap"}])
    _probe(tmp_path, fake, [_web("page"), TLS_ANY], "10.0.0.5", 8081, scheme="http",
           sure=False, store=store)
    assert {f.type for f in store.findings()} == {"page", "tls-self-signed"}
    port = store.assets()[0].ports[0]
    assert (port["service"], port["tunnel"], port["method"]) == ("http", "ssl", "probed")


def test_a_redirect_to_https_on_the_same_port_is_followed_there(tmp_path):
    def answer(to):
        def reply(req):
            if req["scheme"] == "https":
                return Response("http", status=200)
            return Response("http", status=301, headers={"location": to})
        return FakeTransport({("http",): reply, ("tls",): Response("tls", cert={})})
    # the port itself wants https; a redirect to 443 only says that 443 does
    for to, scheme in (("https://nas.lab.example:8006/login", "https"),
                       ("https://10.0.0.5/", "http"), ("/login", "http")):
        fake = answer(to)
        _probe(tmp_path, fake, [_web("page"), _web("git", "/.git/HEAD")], "10.0.0.5", 8006,
               scheme="http", sure=False)
        git = next(c["request"] for c in fake.calls if c["request"]["path"] == "/.git/HEAD")
        assert git["scheme"] == scheme, to


def test_a_plain_web_server_that_says_400_stays_one(tmp_path):
    fake = FakeTransport({("http",): lambda req: Response(
        "http", ok=req["scheme"] == "http", status=400, error="not TLS")})
    store = _store(tmp_path)
    store.add_asset(ip="10.0.0.5", ports=[{"port": 8080, "proto": "tcp", "method": "table",
                                           "service": "http-proxy"}])
    bad = _t(dict(HSTS_TMPL, id="says-400", matchers=[{"type": "status", "values": [400]}],
                  match={"protocol": "http", "service_hints": ["http"]}))
    _probe(tmp_path, fake, [bad, TLS_ANY], "10.0.0.5", 8080, scheme="http", sure=False,
           store=store)
    assert [f.type for f in store.findings()] == ["says-400"]
    assert [c["request"].get("scheme") for c in fake.calls] == ["http", "https"]
    port = store.assets()[0].ports[0]
    assert port["service"] == "http" and port["method"] == "probed" and "tunnel" not in port


@pytest.mark.parametrize("server", ["nginx", "go", "apache", "tomcat"])
def test_a_port_that_demands_tls_gets_the_tls_checks_even_if_no_page_comes(tmp_path, server):
    # it asks for a client certificate, say: no page for us, but its own certificate counts
    fake = FakeTransport({
        ("http",): lambda req: Response("http", status=400, body=WRONG_SCHEME[server][1])
        if req["scheme"] == "http" else Response("http", ok=False, error="handshake failure"),
        ("tls",): Response("tls", cert={"self_signed": True})})
    for first in ("http", "https"):
        store, _ = _probe(tmp_path, fake, [_web("page"), TLS_ANY], "10.0.0.5", 8443,
                          scheme=first, sure=False)
        assert {f.type for f in store.findings()} == {"tls-self-signed", "skipped"}, first
        assert "handshake failure" in next(f.detail for f in store.findings()
                                           if f.type == "skipped")


def test_a_wrong_guess_is_not_a_failure(tmp_path):
    fake = FakeTransport(default=Response("http", ok=False, error="reset"))
    store, _ = _probe(tmp_path, fake, [_web("page"), TLS_ANY], "10.0.0.5", 3000,
                      scheme="http", sure=False)
    assert store.findings() == [] and len(fake.calls) == 2      # http, then https


def test_a_dead_web_server_is_asked_once_not_once_per_path(tmp_path):
    fake = FakeTransport(default=Response("http", ok=False, error="timeout"))
    store, r = _probe(tmp_path, fake, [_web("a", "/a"), _web("b", "/b"), _web("c", "/c")],
                      "10.0.0.5", 80, "http")
    assert len(fake.calls) == 1 and r.stats.skipped == 1
    assert [f.title for f in store.findings()] == ["Detection probe skipped (80/tcp)"]


@pytest.mark.parametrize("status", [500, 503, 429])
def test_an_error_of_the_server_is_no_answer_to_a_check(tmp_path, status):
    """One that is starting or overloaded says nothing about its pages: a fault that is not
    seen then must not pass for a repaired one."""
    def page(path, code):
        return {("http", "10.0.0.5", 80, path): Response("http", status=code)}
    fake = FakeTransport({**page("/a", 200), **page("/b", status), **page("/c", status)})
    store, r = _probe(tmp_path, fake, [_web("a", "/a"), _web("b", "/b"), _web("c", "/c")],
                      "10.0.0.5", 80, "http")
    assert [f.type for f in store.findings()] == ["a", "skipped"] and r.stats.skipped == 1
    note = dataclasses.asdict(store.findings()[1])
    assert f"HTTP {status}" in note["detail"] and note["evidence"] == "80/tcp not checked: b, c"
    assert _gaps_in(note) == [_Gap("10.0.0.5", "80", frozenset({"b", "c"}))]


def test_a_page_that_is_not_there_is_an_answer(tmp_path):
    fake = FakeTransport(default=Response("http", status=404))
    store, _ = _probe(tmp_path, fake, [_web("a", "/a")], "10.0.0.5", 80, "http")
    assert store.findings() == []


def test_a_template_naming_the_port_is_reason_to_ask(tmp_path):
    fake = FakeTransport(default=Response("http", status=200))
    tmpl = _t(dict(HSTS_TMPL, id="custom", match={"protocol": "http", "port_hints": [7000]},
                   matchers=[{"type": "status", "values": [200]}]))
    store, _ = _probe(tmp_path, fake, [tmpl], "10.0.0.5", 7000)
    assert [f.type for f in store.findings()] == ["custom"]


def test_same_weakness_on_two_ports_is_two_findings(tmp_path):
    fake = FakeTransport(default=Response("http", status=200))
    store, _ = _probe(tmp_path, fake, [_web("page")], "10.0.0.5", 80, "http")
    _probe(tmp_path, fake, [_web("page")], "10.0.0.5", 8123, "http", store=store)
    found = store.findings()
    assert [f.title for f in found] == ["Missing HSTS (80/tcp)", "Missing HSTS (8123/tcp)"]
    assert "port:8123" in found[1].tags


def test_tls_templates_share_one_probe(tmp_path):
    fake = FakeTransport(default=Response("tls", tls_versions={"TLSv1": "enabled"},
                                          tls_weak_ciphers=["TLS_RSA_WITH_RC4_128_SHA"],
                                          tls_inconclusive=True))
    old = _t({"id": "old", "info": {"name": "Old", "severity": "medium"},
              "match": {"protocol": "tls", "service_hints": ["tls"]},
              "request": {"probe_versions": ["TLSv1"]},
              "matchers": [{"type": "tls_protocol", "part": "enabled", "values": ["TLSv1"]}]})
    weak = _t({"id": "weak", "info": {"name": "Weak", "severity": "medium"},
               "match": {"protocol": "tls", "service_hints": ["tls"]},
               "request": {"probe_ciphers": "weak"},
               "matchers": [{"type": "tls_cipher", "part": "accepted", "pattern": "."}]})
    store, _ = _probe(tmp_path, fake, [TLS_ANY, old, weak], "10.0.0.5", 443, "https")
    assert [c["request"] for c in fake.calls] == [{"probe_versions": ["TLSv1"],
                                                   "probe_ciphers": "weak"}]
    by_type = {f.type: f for f in store.findings()}
    assert "TLS_RSA_WITH_RC4_128_SHA" in by_type["weak"].evidence and "old" in by_type
    assert "prove nothing" in by_type["skipped"].detail       # an unanswered offer is said


def test_server_header_fills_a_missing_version_but_never_replaces_one(tmp_path):
    fake = FakeTransport(default=Response("http", status=200,
                                          headers={"server": "nginx/1.18.0 (Ubuntu)"}))
    store = _store(tmp_path)
    store.add_asset(ip="10.0.0.5", ports=[
        {"port": 80, "proto": "tcp", "service": "http"},
        {"port": 8080, "proto": "tcp", "service": "http", "product": "Apache httpd",
         "version": "2.4.58"}])
    for port in (80, 8080):
        _probe(tmp_path, fake, [_web("page")], "10.0.0.5", port, "http", store=store)
    ports = {p["port"]: p for p in store.assets()[0].ports}
    assert (ports[80]["product"], ports[80]["version"]) == ("nginx", "1.18.0")
    assert (ports[8080]["product"], ports[8080]["version"]) == ("Apache httpd", "2.4.58")


@pytest.mark.parametrize("header,product,version,extra,nvd", [
    ("Microsoft-IIS/6.0", "Microsoft IIS httpd", "6.0", "", "internet_information_services"),
    ("GoAhead-Webs/2.5.0", "GoAhead WebServer", "2.5.0", "", "goahead_webserver"),
    ("Apache/2.4.49 (Ubuntu) OpenSSL/3.0.2", "Apache httpd", "2.4.49", "Ubuntu", "http_server"),
    ("Boa/0.94.13", "Boa httpd", "0.94.13", "", "boa"),
    ("Jetty(9.4.43.v20210629)", "Jetty", "9.4.43.v20210629", "", "jetty"),
    ("openresty/1.19.3.1", "openresty", "1.19.3.1", "", "openresty")])
def test_a_learned_server_carries_the_name_cve_matching_knows(tmp_path, header, product,
                                                              version, extra, nvd):
    fake = FakeTransport(default=Response("http", status=200, headers={"server": header}))
    store = _store(tmp_path)
    store.add_asset(ip="10.0.0.5", ports=[{"port": 80, "proto": "tcp", "service": "http"}])
    _probe(tmp_path, fake, [_web("page")], "10.0.0.5", 80, "http", store=store)
    port = store.assets()[0].ports[0]
    assert (port["product"], port["version"], port.get("extrainfo", "")) == \
        (product, version, extra)
    assert port["product_source"] == "http-header"
    lookup, = service_lookups(port["product"], port["version"])
    assert lookup.version == version
    assert nvd in {name[1] for group in lookup.names for name in group}


def test_a_language_runtime_in_the_server_header_is_not_the_product(tmp_path):
    fake = FakeTransport(default=Response("http", status=200,
                                          headers={"server": "Python/3.13 aiohttp/3.11"}))
    store = _store(tmp_path)
    store.add_asset(ip="10.0.0.5", ports=[{"port": 8123, "proto": "tcp", "service": "http"}])
    _probe(tmp_path, fake, [_web("page")], "10.0.0.5", 8123, "http", store=store)
    assert "product" not in store.assets()[0].ports[0]


def test_a_table_name_that_turned_out_wrong_is_corrected(tmp_path):
    fake = FakeTransport({("http",): lambda req: Response(
        "http", ok=req["scheme"] == "https", status=200, error="reset")})
    store = _store(tmp_path)
    store.add_asset(ip="10.0.0.5", ports=[
        {"port": 3000, "proto": "tcp", "service": "ppp", "method": "table", "conf": 3},
        {"port": 8123, "proto": "tcp", "service": "http", "method": "table",
         "hint": "Home Assistant"}])
    for port in (3000, 8123):
        _probe(tmp_path, fake, [_web("page")], "10.0.0.5", port, scheme="http", sure=False,
               store=store)
    ports = {p["port"]: p for p in store.assets()[0].ports}
    assert ports[3000] == {"port": 3000, "proto": "tcp", "service": "http", "tunnel": "ssl",
                           "method": "probed", "conf": 10, "service_nmap": "ppp"}
    # this name was right, so what the port number suggests besides still stands
    assert ports[8123] == {"port": 8123, "proto": "tcp", "service": "http", "tunnel": "ssl",
                           "method": "probed", "conf": 10, "hint": "Home Assistant"}


@pytest.mark.parametrize("record,after", [
    # HTTP-like in nmap's table, HTTPS in fact: whoever comes next has to know
    ({"service": "http-proxy", "method": "table", "conf": 3}, "http-proxy"),
    ({"service": "https-alt", "method": "table", "conf": 3}, "https-alt"),
    ({"service": "http", "method": "table", "conf": 3}, None),
    ({}, None),                                                     # a bare open port
    ({"service": "unknown", "tunnel": "ssl", "method": "probed"}, "unknown")])
def test_a_port_that_turned_out_to_speak_https_is_recorded_as_such(tmp_path, record, after):
    fake = FakeTransport({("http",): lambda req: Response(
        "http", ok=req["scheme"] == "https", status=200, error="reset")})
    store = _store(tmp_path)
    store.add_asset(ip="10.0.0.5", ports=[{"port": 8080, "proto": "tcp", **record}])
    _probe(tmp_path, fake, [_web("page")], "10.0.0.5", 8080, scheme="http", sure=False,
           store=store)
    port = store.assets()[0].ports[0]
    assert (port["service"], port["tunnel"], port["method"], port["conf"]) == \
        ("http", "ssl", "probed", 10)
    assert port.get("service_nmap") == after
    assert classify(8080, port["service"], tunnel=port["tunnel"], method=port["method"]) == \
        ("https", True, True)


def test_what_nmap_heard_itself_is_not_overwritten(tmp_path):
    fake = FakeTransport(default=Response("http", status=200))
    store = _store(tmp_path)
    record = {"port": 7000, "proto": "tcp", "service": "rtsp", "method": "probed", "conf": 10}
    store.add_asset(ip="10.0.0.5", ports=[dict(record)])
    _probe(tmp_path, fake, [_web("page")], "10.0.0.5", 7000, scheme="http", sure=False,
           store=store)
    assert store.assets()[0].ports == [record]


# --- the operator's stop --------------------------------------------------
def test_a_stop_takes_effect_before_the_next_request(tmp_path):
    fake = FakeTransport(default=Response("http", status=200))
    store = _store(tmp_path)
    r = DetectRunner([_web("a", "/a"), _web("b", "/b"), _web("c", "/c")], fake,
                     Config(detect_per_host_interval_seconds=0), gate_ok=False,
                     should_stop=lambda: len(fake.calls) >= 2)
    r.probe_service("10.0.0.5", 80, "http", store=store)
    assert [c["request"]["path"] for c in fake.calls] == ["/a", "/b"]
    assert r.stats.stopped and {f.type for f in store.findings()} == {"a", "b"}
    # the same while a guessed port is being settled
    fake.calls.clear()
    silent = FakeTransport(default=Response("http", ok=False, error="reset"))
    r = DetectRunner([_web("a", "/a")], silent, Config(detect_per_host_interval_seconds=0),
                     gate_ok=False, should_stop=lambda: len(silent.calls) >= 1)
    r.probe_service("10.0.0.5", 3000, store=store, scheme="http", sure=False)
    assert len(silent.calls) == 1 and r.stats.stopped


def test_a_stopped_tls_probe_is_not_blamed_on_the_server(tmp_path):
    pressed = []

    def probe(_req):
        pressed.append(1)                    # the operator's stop comes during the probe
        return Response("tls", tls_versions={"TLSv1": "enabled"}, tls_inconclusive=True)
    old = _t({"id": "old", "info": {"name": "Old", "severity": "medium"},
              "match": {"protocol": "tls", "service_hints": ["tls"]},
              "request": {"probe_versions": ["TLSv1", "TLSv1.1"]},
              "matchers": [{"type": "tls_protocol", "part": "enabled", "values": ["TLSv1"]}]})
    store = _store(tmp_path)
    r = DetectRunner([old], FakeTransport({("tls",): probe}), Config(), gate_ok=False,
                     should_stop=lambda: bool(pressed))
    r.probe_service("10.0.0.5", 993, "imaps", store=store)
    assert [f.type for f in store.findings()] == ["old"] and r.stats.stopped


def test_a_port_that_is_no_web_server_keeps_its_record(tmp_path):
    fake = FakeTransport(default=Response("http", ok=False, error="reset"))
    store = _store(tmp_path)
    record = {"port": 3000, "proto": "tcp", "service": "ppp", "method": "table"}
    store.add_asset(ip="10.0.0.5", ports=[dict(record)])
    _probe(tmp_path, fake, [_web("page")], "10.0.0.5", 3000, scheme="http", sure=False,
           store=store)
    assert store.assets()[0].ports == [record]


@pytest.mark.parametrize("host, error, said", [
    ("10.0.0.5", "http error: [Errno 111] Connection refused",
     "10.0.0.5:3000 refused the connection"),
    ("fd00::5", "http error: [Errno 111] Connection refused",
     "[fd00::5]:3000 refused the connection"),
    ("10.0.0.5", "http error: timed out", "http probe of 10.0.0.5:3000 failed: timed out")])
def test_a_probe_that_fails_names_the_service(tmp_path, host, error, said):
    store = _store(tmp_path)
    fake = FakeTransport(default=Response("http", ok=False, error=error))
    _probe(tmp_path, fake, [_web("page")], host, 3000, scheme="http", store=store)
    note, = store.findings()
    assert note.type == "skipped" and note.detail == f"skipped: {said}"
