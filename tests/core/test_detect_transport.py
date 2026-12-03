"""Transport layer (core/detect/transport.py). HTTP via httpx.MockTransport,
TLS cert parsing via an openssl-generated cert, TCP via a loopback socket, plus
the injectable FakeTransport. No external network."""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading

import httpx
import pytest

from core.detect.match import Response
from core.detect.transport import (
    FakeTransport,
    Limits,
    RealTransport,
    classify_probe,
    parse_cert,
)


# --- FakeTransport --------------------------------------------------------
def test_fake_transport_records_and_returns_canned():
    canned = Response("http", status=200, headers={"server": "nginx"})
    fake = FakeTransport(responses={("http", "10.0.0.1", 80, "/"): canned})
    out = fake.probe("http", "10.0.0.1", 80, {"path": "/"}, Limits())
    assert out.status == 200
    assert fake.calls[0]["host"] == "10.0.0.1" and fake.calls[0]["port"] == 80
    # unmatched -> default / error
    miss = fake.probe("http", "9.9.9.9", 80, {"path": "/x"}, Limits())
    assert miss.ok is False


def test_fake_transport_key_fallback_and_callable():
    fake = FakeTransport(responses={("tls",): lambda req: Response("tls", ok=True,
                                                                   tls_protocol="TLSv1.3")})
    out = fake.probe("tls", "h", 443, {}, Limits())
    assert out.tls_protocol == "TLSv1.3"


# --- HTTP (MockTransport) -------------------------------------------------
def _real(handler):
    return RealTransport(http_transport=httpx.MockTransport(handler))


def test_http_capped_body_read():
    big = b"A" * 200000
    rt = _real(lambda req: httpx.Response(200, headers={"server": "nginx"}, content=big))
    out = rt.probe("http", "10.0.0.1", 80, {"path": "/"}, Limits(max_body=1024))
    assert out.ok and out.status == 200
    assert len(out.body) <= 1024                       # capped
    assert out.headers["server"] == "nginx"


def test_http_same_host_redirect_followed_bounded():
    def handler(req):
        p = req.url.path
        if p == "/a":
            return httpx.Response(302, headers={"location": "http://10.0.0.1:80/b"})
        if p == "/b":
            return httpx.Response(302, headers={"location": "http://10.0.0.1:80/c"})
        return httpx.Response(200, content=b"final")
    rt = _real(handler)
    out = rt.probe("http", "10.0.0.1", 80, {"path": "/a"}, Limits(max_redirects=2))
    assert out.ok and out.status == 200 and out.body == "final" and out.redirects == 2


def test_http_offhost_redirect_not_followed():
    def handler(req):
        if req.url.path == "/a":
            return httpx.Response(302, headers={"location": "http://evil.example/b"})
        return httpx.Response(200, content=b"should-not-reach")
    rt = _real(handler)
    out = rt.probe("http", "10.0.0.1", 80, {"path": "/a"}, Limits(max_redirects=5))
    # off-host redirect is NOT followed -> the 302 itself is the final response
    assert out.ok and out.status == 302 and out.redirects == 0


def test_http_redirect_bound_respected():
    def handler(req):
        n = int(req.url.path.strip("/") or "0")
        return httpx.Response(302, headers={"location": f"http://10.0.0.1:80/{n+1}"})
    rt = _real(handler)
    out = rt.probe("http", "10.0.0.1", 80, {"path": "/0"}, Limits(max_redirects=2))
    assert out.status == 302 and out.redirects == 2    # stops at the bound


def test_http_timeout_is_skip_not_crash():
    def handler(req):
        raise httpx.TimeoutException("timed out")
    rt = _real(handler)
    out = rt.probe("http", "10.0.0.1", 80, {"path": "/"}, Limits())
    assert out.ok is False and "error" in out.error or not out.ok


# --- TLS cert parsing (openssl-generated; no network) ---------------------
@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl CLI not present")
def test_parse_cert_self_signed_fields():
    d = tempfile.mkdtemp()
    key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
                    "-out", crt, "-days", "30", "-nodes", "-subj", "/CN=box.lab"],
                   capture_output=True, check=True)
    der = ssl.PEM_cert_to_DER_cert(open(crt).read())
    cert = parse_cert(der)
    assert cert["subject_cn"] == "box.lab" and cert["issuer_cn"] == "box.lab"
    assert cert["self_signed"] is True
    assert cert["not_after"] and isinstance(cert["days_to_expiry"], int)
    assert 0 < cert["days_to_expiry"] <= 31


def test_parse_cert_bad_der_is_empty():
    assert parse_cert(b"not-a-cert") == {}


# --- deprecated-version probe classification (pure) -----------------------
def test_classify_probe_paths():
    assert classify_probe(False, "handshake_ok") == "not_testable"   # can't pin version
    assert classify_probe(True, "handshake_ok") == "enabled"
    assert classify_probe(True, "refused") == "disabled"
    assert classify_probe(True, "unsupported") == "not_testable"
    assert classify_probe(True, "neterror") == "not_testable"        # never a false verdict


# --- TCP banner (loopback socket; deterministic, no external network) -----
def test_tcp_banner_read_loopback():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        out = RealTransport().probe("tcp", "127.0.0.1", port, {"read_bytes": 64}, Limits())
        assert out.ok and out.banner.startswith("SSH-2.0-OpenSSH_9.6")
    finally:
        srv.close()


def test_tcp_connect_refused_is_skip():
    # nothing listening on this ephemeral port -> ok=False, no crash
    out = RealTransport().probe("tcp", "127.0.0.1", 1, {}, Limits(timeout=1))
    assert out.ok is False
