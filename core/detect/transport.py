# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Transport layer for the detection engine (Scan Engine v2, Phase P2).

A single injectable :class:`Transport` interface performs the (mockable) network
I/O for one probe and returns a captured :class:`Response`. Tests inject
:class:`FakeTransport` so there is ZERO real network in the test suite.

Only stdlib + httpx (an existing dependency) are used — httpx for HTTP, stdlib
``ssl``/``socket`` for TLS and TCP. No new dependency, no shelling out. Each
probe obeys a per-request timeout; the per-host rate cap and per-run request
budget are enforced one level up, in the runner.
"""
from __future__ import annotations

import logging
import os
import socket
import ssl
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

from core.detect import tlsprobe
from core.detect.match import Response

log = logging.getLogger("sentinel.detect.transport")

_REDIRECT_CODES = {301, 302, 303, 307, 308}
_HTTPS_PORTS = {443, 8443, 9443, 4443}
_USER_AGENT = "Sentinel-Detect/2.0"


def _never() -> bool:
    return False


@dataclass
class Limits:
    timeout: float = 7.0          # per-request connect+read seconds
    max_redirects: int = 2        # redirects within the same service followed
    max_body: int = 65536         # bytes of body captured (~64KB)
    should_stop: Callable[[], bool] = _never    # asked within a probe that takes several
                                                # connections or reads


class Transport(ABC):
    """One method: probe one service once and capture the result. Protocol is
    http | tls | tcp. Never raises — a failure returns Response(ok=False)."""

    @abstractmethod
    def probe(self, protocol: str, host: str, port: int, request: Dict,
              limits: Limits) -> Response:
        raise NotImplementedError


# --------------------------------------------------------------------------- #
# certificate parsing (stdlib only; pure except a temp file — no network)
# --------------------------------------------------------------------------- #
def _name_dict(name) -> Dict[str, str]:
    """((('commonName','x'),),) -> {'commonName':'x'} (last wins)."""
    out: Dict[str, str] = {}
    for rdn in name or ():
        for pair in rdn:
            if isinstance(pair, (tuple, list)) and len(pair) == 2:
                out[str(pair[0])] = str(pair[1])
    return out


def parse_cert(der: bytes) -> Dict:
    """Parse a DER certificate into the fields matchers use, using only stdlib
    ssl (DER->PEM then ssl's own decoder). Returns {} if it can't be parsed."""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem", prefix="sentinel-cert-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(pem)
            info = ssl._ssl._test_decode_cert(path)   # stdlib decoder (file in)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
    except Exception as e:  # noqa: BLE001 — cert parsing must never raise
        log.debug("parse_cert failed: %s", e)
        return {}
    subject_raw = info.get("subject", ())
    issuer_raw = info.get("issuer", ())
    subject = _name_dict(subject_raw)
    issuer = _name_dict(issuer_raw)
    not_after = info.get("notAfter", "")
    days = None
    if not_after:
        try:
            days = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
        except Exception:  # noqa: BLE001
            days = None
    san = [v for (_k, v) in info.get("subjectAltName", ())]
    return {
        "subject_cn": subject.get("commonName", ""),
        "issuer_cn": issuer.get("commonName", ""),
        "issuer": issuer.get("commonName", "") or (issuer.get("organizationName", "")),
        "subject_alt_names": san,
        "not_after": not_after,
        "not_before": info.get("notBefore", ""),
        "days_to_expiry": days,
        "self_signed": bool(subject_raw) and subject_raw == issuer_raw,
    }


# --------------------------------------------------------------------------- #
# the TLS client: takes whatever the server speaks, so its certificate can be read
# --------------------------------------------------------------------------- #
def _any_server_context() -> ssl.SSLContext:
    """A client context for INSPECTING a server, not for trusting it: it verifies
    nothing and also accepts the old versions and ciphers a default context refuses, so
    a device that speaks only TLS 1.0 is examined instead of failing the handshake."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:!aNULL:@SECLEVEL=0")      # listed strongest first
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ssl.SSLError, ValueError) as e:            # a hardened build: keep its default
        log.debug("legacy TLS settings refused by this OpenSSL: %s", e)
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0)
    return ctx


# --------------------------------------------------------------------------- #
# the real transport
# --------------------------------------------------------------------------- #
def _cap_decode(raw: bytes, cap: int) -> str:
    return (raw or b"")[:cap].decode("utf-8", "replace")


def _same_service(url_a: str, url_b: str) -> bool:
    """Same scheme, host and port. A redirect to anything else (https on another port,
    another machine) is an answer in itself: what lives there is checked as itself."""
    def origin(url):
        u = urlsplit(url)
        return u.scheme, u.hostname, u.port or {"http": 80, "https": 443}.get(u.scheme)
    try:
        return origin(url_a) == origin(url_b)
    except ValueError:
        return False


def _to_bytes(send) -> bytes:
    if not send:
        return b""
    s = str(send)
    if s.startswith("hex:"):
        try:
            return bytes.fromhex(s[4:])
        except ValueError:
            return b""
    return s.encode("utf-8", "replace")


class RealTransport(Transport):
    """Live transport: httpx for HTTP, stdlib ssl/socket for TLS/TCP.

    ``http_transport`` is an optional httpx transport to mount (tests pass an
    ``httpx.MockTransport`` so the HTTP path runs with zero real network); left
    None, a normal networked client is used."""

    def __init__(self, http_transport=None) -> None:
        self._http_transport = http_transport

    def probe(self, protocol: str, host: str, port: int, request: Dict,
              limits: Limits) -> Response:
        try:
            if protocol == "http":
                return self._http(host, port, request or {}, limits)
            if protocol == "tls":
                return self._tls(host, port, request or {}, limits)
            if protocol == "tcp":
                return self._tcp(host, port, request or {}, limits)
        except Exception as e:  # noqa: BLE001 — probe must never raise
            return Response(protocol=protocol, ok=False, error=f"{protocol} error: {e}")
        return Response(protocol=protocol, ok=False, error=f"unknown protocol {protocol!r}")

    # --- http -------------------------------------------------------------
    def _http(self, host: str, port: int, request: Dict, limits: Limits) -> Response:
        import httpx

        method = str(request.get("method", "GET")).upper()
        path = request.get("path", "/") or "/"
        scheme = request.get("scheme") or ("https" if int(port) in _HTTPS_PORTS else "http")
        url = f"{scheme}://{f'[{host}]' if ':' in host else host}:{port}{path}"
        extra = dict(request.get("headers") or {})
        redirects = 0
        client_kw = dict(timeout=limits.timeout, verify=_any_server_context(),
                         follow_redirects=False,
                         headers={"User-Agent": _USER_AGENT})
        if self._http_transport is not None:
            client_kw["transport"] = self._http_transport
        try:
            with httpx.Client(**client_kw) as client:
                while True:
                    with client.stream(method, url, headers=extra) as r:
                        status = r.status_code
                        headers = {k.lower(): v for k, v in r.headers.items()}
                        loc = headers.get("location")
                        if status in _REDIRECT_CODES and loc \
                                and redirects < limits.max_redirects:
                            nxt = urljoin(url, loc)
                            if _same_service(url, nxt):
                                url = nxt
                                redirects += 1
                                continue        # closes this stream, follows
                            # redirect elsewhere: do not follow, treat as final
                        if method == "HEAD":
                            body = ""
                        else:
                            total, chunks = 0, []
                            for chunk in r.iter_bytes():
                                chunks.append(chunk)
                                total += len(chunk)
                                if total >= limits.max_body or limits.should_stop():
                                    break
                            body = _cap_decode(b"".join(chunks), limits.max_body)
                        return Response(protocol="http", ok=True, status=status,
                                        headers=headers, body=body,
                                        final_url=str(r.url), redirects=redirects)
        except Exception as e:  # noqa: BLE001
            return Response(protocol="http", ok=False, error=f"http error: {e}")

    # --- tls --------------------------------------------------------------
    def _tls(self, host: str, port: int, request: Dict, limits: Limits) -> Response:
        """The certificate and negotiated parameters, plus, when the request asks for
        them, the obsolete versions (``probe_versions``) and weak ciphers
        (``probe_ciphers``) the server still accepts.

        A server that takes the connection but not our handshake, whether it says so in an
        alert or just resets the line, is exactly the kind those two questions are for."""
        resp = Response(protocol="tls")
        sock = socket.create_connection((host, port), timeout=limits.timeout)
        try:
            with sock, _any_server_context().wrap_socket(sock, server_hostname=host) as ss:
                resp.tls_protocol = ss.version() or ""
                resp.tls_cipher = (ss.cipher() or ("",))[0] or ""
                der = ss.getpeercert(binary_form=True)
            resp.cert = parse_cert(der) if der else {}
        except (ssl.SSLError, ConnectionError) as e:
            resp.ok, resp.error = False, f"tls error: {e}"

        conclusive = True
        for name in request.get("probe_versions") or []:
            if limits.should_stop():
                conclusive = False
                break
            state = tlsprobe.version_state(host, port, str(name), limits.timeout)
            resp.tls_versions[str(name)] = state
            conclusive = conclusive and state != "not_testable"
        if request.get("probe_ciphers"):
            resp.tls_weak_ciphers, answered = tlsprobe.weak_suites(
                host, port, limits.timeout, should_stop=limits.should_stop)
            conclusive = conclusive and answered
        resp.tls_inconclusive = not conclusive
        if not resp.ok and (resp.tls_weak_ciphers or "enabled" in resp.tls_versions.values()):
            resp.ok = True      # no common ground with OpenSSL, yet plainly a TLS server
        return resp

    # --- tcp --------------------------------------------------------------
    def _tcp(self, host: str, port: int, request: Dict, limits: Limits) -> Response:
        data = _to_bytes(request.get("send", ""))
        read_bytes = min(int(request.get("read_bytes", 256) or 256), 8192)
        try:
            with socket.create_connection((host, port), timeout=limits.timeout) as s:
                s.settimeout(limits.timeout)
                if data:
                    s.sendall(data)
                buf = s.recv(read_bytes)
        except Exception as e:  # noqa: BLE001
            return Response(protocol="tcp", ok=False, error=f"tcp error: {e}")
        return Response(protocol="tcp", ok=True,
                        banner=buf.decode("utf-8", "replace").strip())


# --------------------------------------------------------------------------- #
# fake transport for tests (zero real network)
# --------------------------------------------------------------------------- #
class FakeTransport(Transport):
    """Returns canned responses and records calls. Key a response by
    (protocol, host, port, path), (protocol, host, port), or (protocol,); a
    value may be a Response or a callable(request)->Response."""

    def __init__(self, responses: Optional[Dict] = None,
                 default: Optional[Response] = None) -> None:
        self.responses = dict(responses or {})
        self.default = default
        self.calls: List[Dict] = []

    def probe(self, protocol: str, host: str, port: int, request: Dict,
              limits: Limits) -> Response:
        req = dict(request or {})
        self.calls.append({"protocol": protocol, "host": host, "port": port,
                           "request": req})
        path = req.get("path", "")
        for key in ((protocol, host, port, path), (protocol, host, port), (protocol,)):
            if key in self.responses:
                val = self.responses[key]
                return val(req) if callable(val) else val
        if self.default is not None:
            return self.default
        return Response(protocol=protocol, ok=False, error="no canned response")
