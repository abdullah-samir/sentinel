"""Transport layer (core/detect/transport.py). HTTP via httpx.MockTransport,
TLS cert parsing via an openssl-generated cert, TCP via a loopback socket, plus
the injectable FakeTransport. No external network."""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import warnings
from contextlib import contextmanager

import httpx
import pytest

from core.detect import tlsprobe
from core.detect.loader import load_templates
from core.detect.match import Response, evaluate_matchers
from core.detect.transport import (
    FakeTransport,
    Limits,
    RealTransport,
    parse_cert,
)

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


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


def test_http_page_that_never_ends_is_left_when_the_run_is_stopped():
    sent = []

    def drip():
        while len(sent) < 1000:
            sent.append(1)
            yield b"x"
    out = _real(lambda req: httpx.Response(200, content=drip())).probe(
        "http", "10.0.0.1", 80, {"path": "/"}, Limits(should_stop=lambda: len(sent) >= 5))
    assert out.ok and len(sent) < 1000 and out.body == "x" * len(sent)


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


def test_http_redirect_to_another_port_is_the_answer():
    # port 80 that only sends browsers to https: what 443 serves is checked as 443
    def handler(req):
        if req.url.scheme == "https":
            return httpx.Response(200, content=b"the other service")
        return httpx.Response(301, headers={"location": "https://10.0.0.1/"})
    out = _real(handler).probe("http", "10.0.0.1", 80, {"path": "/"}, Limits())
    assert out.status == 301 and out.headers["location"] == "https://10.0.0.1/"


def test_http_scheme_comes_from_the_request_not_the_port():
    seen = []

    def handler(req):
        seen.append(str(req.url))
        return httpx.Response(200)
    rt = _real(handler)
    rt.probe("http", "10.0.0.1", 8006, {"path": "/", "scheme": "https"}, Limits())
    rt.probe("http", "fd00::5", 8123, {"path": "/", "scheme": "http"}, Limits())
    assert seen == ["https://10.0.0.1:8006/", "http://[fd00::5]:8123/"]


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


# --- obsolete versions and weak ciphers -----------------------------------
# Two kinds of loopback server: a real OpenSSL one, and a scripted one that knows suites
# no current OpenSSL still contains (which is why the probe does not use OpenSSL).
@contextmanager
def _serving(handle):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    hits = []

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            hits.append(1)
            with conn:
                conn.settimeout(3)
                try:
                    handle(conn)
                except OSError:
                    pass
    threading.Thread(target=loop, daemon=True).start()
    try:
        yield srv.getsockname()[1], hits
    finally:
        srv.close()


@pytest.fixture(scope="module")
def cert_files(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI not present")
    d = tmp_path_factory.mktemp("tls")
    key, crt = str(d / "k.pem"), str(d / "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
                    "-out", crt, "-days", "30", "-nodes", "-subj", "/CN=box.lab"],
                   capture_output=True, check=True)
    return crt, key


def _openssl_server(cert_files, low, high, ciphers="ALL:@SECLEVEL=0", page=b""):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*cert_files)
    ctx.set_ciphers(ciphers)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version, ctx.maximum_version = low, high

    def handle(conn):
        with ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(4096)
            tls.sendall(page)
    return _serving(handle)


def _scripted_server(version, suites, *, intolerant=False, refusal="alert"):
    """Answers a ClientHello offering one of ``suites`` with a ServerHello for it, at
    ``version`` or the client's own if lower, and refuses anything else: with an "alert",
    by hanging up ("close") or with a TCP "reset". ``intolerant``: also refuses a client
    that offers a higher version than it knows."""
    def refuse(conn):
        if refusal == "alert":
            conn.sendall(b"\x15\x03\x01\x00\x02\x02\x28")
        elif refusal == "reset":
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

    def handle(conn):
        head = conn.recv(5)
        body = b""
        while len(body) < struct.unpack("!H", head[3:5])[0]:
            body += conn.recv(4096)
        offered = struct.unpack("!H", body[4:6])[0]
        at = 39 + body[38]
        n = struct.unpack("!H", body[at:at + 2])[0]
        theirs = struct.unpack(f"!{n // 2}H", body[at + 2:at + 2 + n])
        pick = next((s for s in suites if s in theirs), None)
        if pick is None or (intolerant and offered > version):
            return refuse(conn)
        hello = struct.pack("!H", min(version, offered)) + b"\x00" * 32 + b"\x00" \
            + struct.pack("!H", pick) + b"\x00"
        msg = b"\x02" + struct.pack("!I", len(hello))[1:] + hello
        conn.sendall(struct.pack("!BHH", 22, 0x0301, len(msg)) + msg)
    return _serving(handle)


_TLS_REQUEST = {"probe_versions": ["SSLv3", "TLSv1", "TLSv1.1"], "probe_ciphers": "weak"}


def _shipped(template_id):
    return next(t for t in load_templates(os.path.join(REPO, "detections"))
                if t.id == template_id)


def test_server_with_tls10_is_caught_with_the_systems_openssl(cert_files):
    v = ssl.TLSVersion
    with _openssl_server(cert_files, v.TLSv1, v.TLSv1_2) as (port, _):
        out = RealTransport().probe("tls", "127.0.0.1", port, _TLS_REQUEST, Limits(timeout=3))
    assert out.ok and out.tls_versions["TLSv1"] == out.tls_versions["TLSv1.1"] == "enabled"
    assert out.tls_versions["SSLv3"] == "disabled"
    assert out.cert["subject_cn"] == "box.lab" and not out.tls_inconclusive
    assert evaluate_matchers(out, _shipped("tls-deprecated-protocol"))


def test_device_that_only_speaks_tls10_is_still_examined(cert_files):
    # a default client context cannot even shake hands with it
    v = ssl.TLSVersion
    with _openssl_server(cert_files, v.TLSv1, v.TLSv1) as (port, _):
        out = RealTransport().probe("tls", "127.0.0.1", port, _TLS_REQUEST, Limits(timeout=3))
    assert out.ok and out.tls_protocol == "TLSv1" and out.cert["self_signed"] is True
    assert out.tls_versions["TLSv1"] == "enabled" and out.tls_versions["TLSv1.1"] == "disabled"


def test_modern_server_is_clean(cert_files):
    v = ssl.TLSVersion
    with _openssl_server(cert_files, v.TLSv1_2, v.TLSv1_3, "DEFAULT") as (port, _):
        out = RealTransport().probe("tls", "127.0.0.1", port, _TLS_REQUEST, Limits(timeout=3))
    assert set(out.tls_versions.values()) == {"disabled"} and out.tls_weak_ciphers == []
    assert out.tls_protocol == "TLSv1.3" and not out.tls_inconclusive
    for template in ("tls-deprecated-protocol", "tls-weak-cipher"):
        assert not evaluate_matchers(out, _shipped(template))


def test_null_cipher_is_caught_on_a_real_server(cert_files):
    v = ssl.TLSVersion
    with _openssl_server(cert_files, v.TLSv1_2, v.TLSv1_2, "ALL:eNULL:@SECLEVEL=0") as (port, _):
        found, conclusive = tlsprobe.weak_suites("127.0.0.1", port, 3)
    assert conclusive and any("NULL" in name for name in found)
    assert any("_anon_" in name for name in found)


def test_rc4_and_3des_are_caught_though_openssl_no_longer_has_them():
    rc4, triple_des, strong = 0x0005, 0x000A, 0xC02F
    with _scripted_server(0x0303, [strong, rc4, triple_des]) as (port, _):
        out = RealTransport().probe("tls", "127.0.0.1", port, _TLS_REQUEST, Limits(timeout=3))
    # OpenSSL gets nowhere with this server; what it accepts was still established
    assert out.ok and out.cert == {}
    assert sorted(out.tls_weak_ciphers) == ["TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                                            "TLS_RSA_WITH_RC4_128_SHA"]
    assert evaluate_matchers(out, _shipped("tls-weak-cipher"))
    assert not evaluate_matchers(out, _shipped("tls-self-signed"))


@pytest.mark.parametrize("refusal", ["alert", "close", "reset"])
def test_an_old_server_is_examined_however_it_refuses_a_modern_client(refusal):
    # SSLv3/TLS 1.0 with RC4 only: our own handshake is refused, one way or another
    rc4 = 0x0005
    with _scripted_server(0x0301, [rc4], intolerant=True, refusal=refusal) as (port, _):
        out = RealTransport().probe("tls", "127.0.0.1", port, _TLS_REQUEST, Limits(timeout=3))
    assert out.ok and out.cert == {}
    assert out.tls_versions == {"SSLv3": "enabled", "TLSv1": "enabled", "TLSv1.1": "disabled"}
    assert out.tls_weak_ciphers == ["TLS_RSA_WITH_RC4_128_SHA"] and not out.tls_inconclusive
    for template in ("tls-deprecated-protocol", "tls-weak-cipher"):
        assert evaluate_matchers(out, _shipped(template))


def test_a_connection_that_breaks_off_is_a_refusal(monkeypatch):
    def aborted(*_a):
        raise ConnectionAbortedError
    monkeypatch.setattr(tlsprobe, "_read", aborted)
    with _serving(lambda conn: conn.recv(4096)) as (port, _):
        assert tlsprobe.offer("127.0.0.1", port, 0x0301, [0x0005], 2).outcome == "refused"


def test_a_port_nobody_listens_on_is_not_asked_again(monkeypatch):
    monkeypatch.setattr(tlsprobe, "offer", lambda *a: pytest.fail("asked a closed port"))
    out = RealTransport().probe("tls", "127.0.0.1", 1, _TLS_REQUEST, Limits(timeout=1))
    assert out.ok is False and out.error.startswith("tls error") and out.tls_versions == {}


def test_a_stop_ends_the_questions_of_one_probe(cert_files):
    v, asked = ssl.TLSVersion, []

    def stop():                       # pressed after the first of the version questions
        asked.append(1)
        return len(asked) > 1
    with _openssl_server(cert_files, v.TLSv1, v.TLSv1_2) as (port, hits):
        out = RealTransport().probe("tls", "127.0.0.1", port, _TLS_REQUEST,
                                    Limits(timeout=3, should_stop=stop))
        assert len(hits) == 2                                 # the handshake and one offer
    # what was learned is kept, and what is missing is not passed off as "disabled"
    assert out.cert["subject_cn"] == "box.lab" and out.tls_versions == {"SSLv3": "disabled"}
    assert out.tls_weak_ciphers == [] and out.tls_inconclusive


def test_a_page_of_a_device_that_only_speaks_tls10_can_be_read(cert_files):
    v = ssl.TLSVersion
    page = b"HTTP/1.1 200 OK\r\nServer: Boa/0.94\r\nContent-Length: 3\r\n\r\nhub"
    with _openssl_server(cert_files, v.TLSv1, v.TLSv1, page=page) as (port, _):
        out = RealTransport().probe("http", "127.0.0.1", port, {"path": "/", "scheme": "https"},
                                    Limits(timeout=3))
    assert out.ok, out.error
    assert (out.status, out.body, out.headers["server"]) == (200, "hub", "Boa/0.94")


def test_export_cipher_of_a_server_that_refuses_tls12_clients_is_found():
    with _scripted_server(0x0301, [0x0003], intolerant=True) as (port, _):
        found, _ok = tlsprobe.weak_suites("127.0.0.1", port, 3)
    assert found == ["TLS_RSA_EXPORT_WITH_RC4_40_MD5"]


def test_a_lower_version_in_the_answer_does_not_count_as_support():
    with _scripted_server(0x0301, [0x002F]) as (port, _):
        assert tlsprobe.version_state("127.0.0.1", port, "TLSv1", 3) == "enabled"
        assert tlsprobe.version_state("127.0.0.1", port, "TLSv1.1", 3) == "disabled"


def test_hanging_up_is_a_refusal_but_silence_proves_nothing():
    with _serving(lambda conn: conn.recv(4096)) as (port, _):       # reads, hangs up
        assert tlsprobe.version_state("127.0.0.1", port, "TLSv1", 2) == "disabled"
    stop = threading.Event()
    with _serving(lambda conn: stop.wait(2)) as (port, _):          # accepts, says nothing
        assert tlsprobe.version_state("127.0.0.1", port, "TLSv1", 0.3) == "not_testable"
        found, conclusive = tlsprobe.weak_suites("127.0.0.1", port, 0.3)
        stop.set()
    assert found == [] and conclusive is False
    assert tlsprobe.version_state("127.0.0.1", 1, "TLSv1", 0.3) == "not_testable"   # closed
    assert tlsprobe.version_state("127.0.0.1", 1, "TLSv9", 0.3) == "not_testable"


def test_plain_http_port_is_not_mistaken_for_tls():
    with _serving(lambda conn: (conn.recv(4096),
                                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n"))) as (port, _):
        out = RealTransport().probe("tls", "127.0.0.1", port, _TLS_REQUEST, Limits(timeout=2))
    assert out.ok is False and out.tls_weak_ciphers == []
    assert "enabled" not in out.tls_versions.values()


@pytest.mark.parametrize("payload", [b"", b"\x02", b"\x02" + b"\x00" * 37,
                                     b"\x02" + b"\x00" * 37 + b"\xff"])
def test_truncated_server_hello_is_no_answer(payload):
    assert tlsprobe.parse_answer(22, payload).outcome == "unknown"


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
