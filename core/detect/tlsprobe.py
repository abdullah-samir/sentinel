# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ask a TLS server which obsolete protocol versions and ciphers it still accepts.

The system's OpenSSL cannot answer this: a current build no longer contains RC4, DES,
3DES or EXPORT ciphers, and refuses to offer TLS 1.0/1.1 at its default security level,
so a check built on it can only ever say "fine". What a server ACCEPTS is visible in its
very first answer though: this module sends one ClientHello offering exactly the version
and ciphers in question, reads the ServerHello (or the alert) and hangs up. No handshake
is completed, no key is exchanged, nothing is sent to the application behind it.
"""
from __future__ import annotations

import os
import socket
import struct
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Tuple

VERSIONS: Dict[str, int] = {"SSLv3": 0x0300, "TLSv1": 0x0301, "TLSv1.0": 0x0301,
                            "TLSv1.1": 0x0302, "TLSv1.2": 0x0303}

# Suites no server should accept, by family: id -> IANA name.
WEAK_SUITES: Dict[str, Dict[int, str]] = {
    "NULL": {
        0x0001: "TLS_RSA_WITH_NULL_MD5", 0x0002: "TLS_RSA_WITH_NULL_SHA",
        0x003B: "TLS_RSA_WITH_NULL_SHA256", 0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
        0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA"},
    "anonymous": {
        0x0018: "TLS_DH_anon_WITH_RC4_128_MD5", 0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
        0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA", 0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
        0x006C: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
        0x006D: "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
        0x00A6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
        0x00A7: "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
        0xC015: "TLS_ECDH_anon_WITH_NULL_SHA", 0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
        0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
        0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
        0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"},
    "EXPORT": {
        0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", 0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
        0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
        0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
        0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
        0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
        0x0062: "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA",
        0x0064: "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA"},
    "DES": {
        0x0009: "TLS_RSA_WITH_DES_CBC_SHA", 0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
        0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA", 0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA"},
    "RC4": {
        0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
        0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", 0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA"},
    "3DES": {
        0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
        0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"},
}

# What an old client would offer: something every TLS 1.0-1.2 server can pick from.
_COMMON_SUITES: Tuple[int, ...] = (
    0xC014, 0xC00A, 0xC013, 0xC009, 0x0039, 0x0038, 0x0033, 0x0032, 0x0035, 0x002F,
    0x0088, 0x0084, 0x0045, 0x0041, 0xC012, 0xC008, 0x0016, 0x0013, 0x000A,
    0xC011, 0xC007, 0x0005, 0x0004)

ACCEPTED, REFUSED, UNKNOWN = "accepted", "refused", "unknown"


@dataclass(frozen=True)
class Answer:
    """The server's reaction to one ClientHello."""

    outcome: str                 # accepted | refused | unknown (no usable answer)
    version: int = 0             # what the server chose, when accepted
    suite: int = 0


def client_hello(version: int, suites: Iterable[int], random: bytes = b"") -> bytes:
    """One TLS record holding a ClientHello for exactly ``version`` and ``suites``."""
    offered = [*suites, 0x00FF]                       # + "I support safe renegotiation"
    suite_bytes = b"".join(struct.pack("!H", s) for s in offered)
    body = (struct.pack("!H", version) + (random or os.urandom(32)) + b"\x00"
            + struct.pack("!H", len(suite_bytes)) + suite_bytes + b"\x01\x00")
    if version > VERSIONS["SSLv3"]:
        curves = struct.pack("!5H", 8, 0x001D, 0x0017, 0x0018, 0x0019)
        ext = struct.pack("!HH", 0x000A, len(curves)) + curves
        ext += struct.pack("!HH", 0x000B, 2) + b"\x01\x00"
        if version >= VERSIONS["TLSv1.2"]:
            algs = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
                    0x0402, 0x0203, 0x0201, 0x0202, 0x0101)
            packed = struct.pack(f"!{len(algs)}H", *algs)
            ext += struct.pack("!HHH", 0x000D, len(packed) + 2, len(packed)) + packed
        body += struct.pack("!H", len(ext)) + ext
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return struct.pack("!BHH", 22, min(version, 0x0301), len(handshake)) + handshake


def parse_answer(record_type: int, payload: bytes) -> Answer:
    """Read the first record a server sent back."""
    if record_type == 21 and len(payload) >= 2:                   # alert
        return Answer(REFUSED)
    if record_type != 22 or len(payload) < 39 or payload[0] != 2:  # not a ServerHello
        return Answer(UNKNOWN)
    version = struct.unpack("!H", payload[4:6])[0]
    at = 39 + payload[38]                                         # after the session id
    if len(payload) < at + 2:
        return Answer(UNKNOWN)
    return Answer(ACCEPTED, version, struct.unpack("!H", payload[at:at + 2])[0])


def _read(sock, count: int, deadline: float) -> bytes:
    data = b""
    while len(data) < count:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        chunk = sock.recv(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def offer(host: str, port: int, version: int, suites: Iterable[int],
          timeout: float) -> Answer:
    """Send one ClientHello and report the reaction. Never raises. Hanging up on the
    offer counts as a refusal (many servers do not bother with an alert); silence, or
    no connection at all, proves nothing."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return Answer(UNKNOWN)
    try:
        with sock:
            deadline = time.monotonic() + timeout
            sock.sendall(client_hello(version, suites))
            head = _read(sock, 5, deadline)
            if not head:
                return Answer(REFUSED)
            if len(head) < 5:
                return Answer(UNKNOWN)
            kind, _record_version, length = struct.unpack("!BHH", head)
            if kind not in (21, 22):
                return Answer(UNKNOWN)                 # not TLS at all
            return parse_answer(kind, _read(sock, min(length, 512), deadline))
    except ConnectionError:                            # reset, aborted, broken pipe
        return Answer(REFUSED)
    except (OSError, struct.error):                    # includes timeouts
        return Answer(UNKNOWN)


def version_state(host: str, port: int, name: str, timeout: float) -> str:
    """Does the server still speak this protocol version? ``enabled`` | ``disabled`` |
    ``not_testable``. A server that answers with a LOWER version does not speak this one."""
    version = VERSIONS.get(name)
    if version is None:
        return "not_testable"
    answer = offer(host, port, version, _COMMON_SUITES, timeout)
    if answer.outcome == ACCEPTED:
        return "enabled" if answer.version == version else "disabled"
    return "disabled" if answer.outcome == REFUSED else "not_testable"


def weak_suites(host: str, port: int, timeout: float, *,
                versions: Iterable[str] = ("TLSv1.2", "TLSv1"),
                should_stop: Optional[Callable[[], bool]] = None) -> Tuple[List[str], bool]:
    """``(accepted, conclusive)``: one accepted suite of every weak family the server
    takes. Each hello offers ONLY weak suites, so any acceptance is a finding; the family
    found is then left out and the rest offered again. ``conclusive`` is False when some
    offer got no usable answer or the operator stopped the run in between, i.e. an empty
    list then proves nothing."""
    found: List[str] = []
    left = dict(WEAK_SUITES)
    conclusive = True
    for name in versions:
        while left:
            if should_stop is not None and should_stop():
                return found, False
            answer = offer(host, port, VERSIONS[name],
                           [s for family in left.values() for s in family], timeout)
            if answer.outcome == UNKNOWN:
                return found, False
            family = next((f for f, suites in left.items() if answer.suite in suites), None)
            if answer.outcome != ACCEPTED or family is None:
                break
            found.append(left.pop(family)[answer.suite])
    return found, conclusive
