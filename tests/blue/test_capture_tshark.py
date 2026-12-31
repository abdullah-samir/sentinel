"""Tests for blue.capture_tshark.

Deterministic and offline: pcaps are generated programmatically with scapy
(synthetic, obviously-fake data) as REALISTIC TCP streams — handshake, server
responses, and credentials spread across multiple packets, as real traffic does.
analyze() runs real tshark against them; a capture is played by a stand-in (never
a live one); is_available's permission check is injected.
"""
from __future__ import annotations

import base64
import ipaddress
import os
import shutil
import sys
import time
from pathlib import Path

import pytest
from scapy.all import (ARP, DNS, DNSQR, Ether, ICMP, IP, Raw, SNMP, SNMPget, TCP, UDP,
                       wrpcap)

from core import scope as scope_mod
from core.config import Config
from core.context import RunContext
from core.events import EventBus
from core.hardware import build_hardware
from core.log import get_logger
from core.schema import RunResult, utcnow_iso
from core.sensor import EngineRun
from core.store import Store
from plugins.blue import capture_tshark as cap
from plugins.blue.capture_tshark import CaptureTshark

pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")


OWN = "10.0.0.99"


@pytest.fixture(autouse=True)
def _this_machine(monkeypatch):
    """The appliance is 10.0.0.99 on 10.0.0.0/24, wherever the tests run."""
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {OWN})
    monkeypatch.setattr(scope_mod, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


def make_ctx(tmp_path, **cfg_over):
    cfg = Config(root=tmp_path)
    for k, v in cfg_over.items():
        setattr(cfg, k, v)
    run = RunResult(run_id="cap-test", workflow="capture_only", target="(capture)",
                    started_at=utcnow_iso())
    store = Store(run, tmp_path / "r.json")
    return RunContext(target="(capture)", workflow="capture_only", config=cfg, store=store,
                      log=get_logger("sentinel.test"), hw=build_hardware(cfg), events=EventBus())


def _coverage(store):
    """How the capture did, as the saved run tells it."""
    store.run.compute_stats()
    return store.run.stats["passive_sensors"]["capture"]


def _blob(ctx):
    return " ".join(f"{f.evidence} {f.detail}" for f in ctx.store.findings())


def _eth():
    # Explicit addresses: with a bare Ether() scapy asks the real network who has the IP.
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


# --- realistic TCP stream builder (handshake + segments) ------------------
def _tcp_stream(cli, sport, srv, dport, segs):
    """segs: list of ("c"|"s", payload_str). Builds a plausible TCP stream with
    a 3-way handshake so credentials genuinely span separate packets."""
    pkts = []
    c, s = 1000, 5000
    pkts.append(_eth() / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="S", seq=c)); c += 1
    pkts.append(_eth() / IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="SA", seq=s, ack=c)); s += 1
    pkts.append(_eth() / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c, ack=s))
    for who, payload in segs:
        b = payload.encode()
        if who == "c":
            pkts.append(_eth() / IP(src=cli, dst=srv) /
                        TCP(sport=sport, dport=dport, flags="PA", seq=c, ack=s) / Raw(load=b))
            c += len(b)
        else:
            pkts.append(_eth() / IP(src=srv, dst=cli) /
                        TCP(sport=dport, dport=sport, flags="PA", seq=s, ack=c) / Raw(load=b))
            s += len(b)
    return pkts


def _ftp_login(cli="10.0.0.6", sport=40003, user="admin", pw="s3cr3tftp"):
    return _tcp_stream(cli, sport, "10.0.0.21", 21, [
        ("s", "220 FTP ready\r\n"), ("c", f"USER {user}\r\n"),
        ("s", "331 need password\r\n"), ("c", f"PASS {pw}\r\n"), ("s", "230 ok\r\n")])


def _ftp_user_only(cli="10.0.0.16", sport=40004, user="orphan"):
    return _tcp_stream(cli, sport, "10.0.0.21", 21, [
        ("s", "220 FTP ready\r\n"), ("c", f"USER {user}\r\n"), ("s", "331 need password\r\n")])


def _http_basic(cli="10.0.0.5", sport=40010, user="admin", pw="secret123", srv="10.0.0.80"):
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    req = f"GET /secret HTTP/1.1\r\nHost: web.lab\r\nAuthorization: Basic {tok}\r\n\r\n"
    return _tcp_stream(cli, sport, srv, 80, [("c", req), ("s", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])


def _http_post_split(cli="10.0.0.5", sport=40011, pw="hunter2", srv="10.0.0.80"):
    body = f"user=admin&password={pw}"
    headers = ("POST /login HTTP/1.1\r\nHost: web.lab\r\n"
               "Content-Type: application/x-www-form-urlencoded\r\n"
               f"Content-Length: {len(body)}\r\n\r\n")
    # headers and body in SEPARATE client packets (same stream)
    return _tcp_stream(cli, sport, srv, 80,
                       [("c", headers), ("c", body), ("s", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])


def _pop3(cli="10.0.0.7", sport=40020, user="alice", pw="popsecret"):
    return _tcp_stream(cli, sport, "10.0.0.110", 110, [
        ("s", "+OK POP3\r\n"), ("c", f"USER {user}\r\n"), ("s", "+OK\r\n"),
        ("c", f"PASS {pw}\r\n"), ("s", "+OK\r\n")])


def _imap(cli="10.0.0.8", sport=40030, user="bob", pw="imapsecret"):
    return _tcp_stream(cli, sport, "10.0.0.143", 143, [
        ("s", "* OK IMAP\r\n"), ("c", f"a1 LOGIN {user} {pw}\r\n"), ("s", "a1 OK\r\n")])


def _write(p, pkts):
    wrpcap(str(p), pkts)


def _nxdomain(client, n, name="h{}.lab"):
    """``n`` lookups of names that do not exist: each question, then its answer."""
    pkts = []
    for i in range(n):
        q = DNSQR(qname=name.format(i))
        pkts.append(_eth() / IP(src=client, dst="10.0.0.53") / UDP(sport=50000 + i, dport=53) /
                    DNS(id=i, rd=1, qd=q))
        pkts.append(_eth() / IP(src="10.0.0.53", dst=client) / UDP(sport=53, dport=50000 + i) /
                    DNS(id=i, qr=1, rd=1, ra=1, rcode=3, qd=q))
    return pkts


def _dns_pcap(p):
    _write(p, _nxdomain("10.0.0.5", 10, "x{}chunk.tunnel.example.com"))


def _unreachable(pkt):
    """The ICMP error for a packet nobody was listening for: it quotes that packet."""
    ip = pkt[IP]
    return _eth() / IP(src=ip.dst, dst=ip.src) / ICMP(type=3, code=3) / Raw(bytes(ip))


def _arp_pcap(p):
    _write(p, [Ether(src="aa:aa:aa:aa:aa:aa") / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa", pdst="10.0.0.9"),
               Ether(src="bb:bb:bb:bb:bb:bb") / ARP(op=2, psrc="10.0.0.1", hwsrc="bb:bb:bb:bb:bb:bb", pdst="10.0.0.9")])


def _empty_pcap(p):
    wrpcap(str(p), [], linktype=1)


# =========================================================================
# Regression: the reported FTP bug — USER in packet 1, PASS in packet 2
# =========================================================================
def test_ftp_cred_across_packets_regression(tmp_path):
    pcap = tmp_path / "ftp.pcap"
    _write(pcap, _ftp_login(user="admin", pw="s3cr3tftp"))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)

    ftp = [f for f in ctx.store.findings()
           if f.type == "cleartext_cred" and "FTP" in f.title]
    assert ftp, "FTP cleartext credential finding was not emitted"
    assert ftp[0].severity == "high"
    assert "user=admin" in ftp[0].evidence
    assert "s3cr3tftp" not in _blob(ctx)          # raw password never written
    assert "•" in ftp[0].evidence                 # masked
    # Filed under the server that accepts cleartext logins; the client is evidence.
    assert ftp[0].target == "10.0.0.21" and "from 10.0.0.6" in ftp[0].evidence


def test_ftp_user_without_pass_still_reported(tmp_path):
    pcap = tmp_path / "ftp_user.pcap"
    _write(pcap, _ftp_user_only(user="orphan"))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)

    ftp = [f for f in ctx.store.findings()
           if f.type == "cleartext_cred" and "FTP" in f.title]
    assert ftp and ftp[0].severity == "high"
    assert "user=orphan" in ftp[0].evidence
    assert "not captured" in ftp[0].evidence.lower()


# =========================================================================
# Each protocol spread across packets: detected AND redacted
# =========================================================================
def test_http_basic_detected_and_redacted(tmp_path):
    pcap = tmp_path / "hb.pcap"
    _write(pcap, _http_basic(pw="secret123"))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    hb = [f for f in ctx.store.findings() if "HTTP Basic" in f.title]
    assert hb and hb[0].severity == "high"
    assert "user=admin" in hb[0].evidence
    assert "secret123" not in _blob(ctx)
    assert base64.b64encode(b"admin:secret123").decode() not in _blob(ctx)


def test_http_post_form_across_packets(tmp_path):
    pcap = tmp_path / "hp.pcap"
    _write(pcap, _http_post_split(pw="hunter2"))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    hp = [f for f in ctx.store.findings() if "HTTP POST form" in f.title]
    assert hp and hp[0].severity == "high"
    assert "user=admin" in hp[0].evidence
    assert "hunter2" not in _blob(ctx)
    assert "password=" in hp[0].evidence and "•" in hp[0].evidence


def _post(body, cli="10.0.0.5", sport=40040, uri="/login", srv="10.0.0.80", charset=""):
    req = (f"POST {uri} HTTP/1.1\r\nHost: web.lab\r\n"
           f"Content-Type: application/x-www-form-urlencoded{charset}\r\n"
           f"Content-Length: {len(body)}\r\n\r\n{body}")
    return _tcp_stream(cli, sport, srv, 80,
                       [("c", req), ("s", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])


def test_http_post_unusual_field_names_and_values(tmp_path):
    pcap = tmp_path / "forms.pcap"
    _write(pcap,
           # a prefixed name, a comma before the secret, and an innocent-looking field
           _post("server=a%2Cb&pma_username=root&pma_password=Tr0ub4dor&note=myPinIs9911")
           # camelCase name; the query string holds a token of its own
           + _post("loginEmail=ann%40web.lab&userPwd=hunter2", sport=40041,
                   uri="/auth?session=abcdef123")
           # no login at all
           + _post("csrf_token=deadbeef&passenger_count=3&comment=hello", sport=40042)
           # the appliance's own login check
           + _post("user=admin&password=admin", cli=OWN, sport=40043))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    posts = [f for f in ctx.store.findings() if "HTTP POST form" in f.title]
    # One exposed server, one finding, and both logins are in it.
    assert [f.target for f in posts] == ["10.0.0.80"]         # an address, not a Host header
    blob = _blob(ctx)
    for secret in ("Tr0ub4dor", "hunter2", "myPinIs9911", "abcdef123", "a,b"):
        assert secret not in blob, secret
    assert "pma_username=root" in blob and "pma_password=T•" in blob
    assert "loginEmail=ann@web.lab" in blob


# Bodies in which a form parser takes the secret for a field name, or a part of one.
_ODD_LOGINS = [
    '{"password":"hunter2-SECRET"}',                       # JSON labelled as a form
    '{"username":"admin","password":"hunter2-SECRET"}',
    '{"pwd":"hunter2-SECRET==","x":1}',                    # cut in two at the "="
    '{"auth":{"user":"admin","passwd":"Tr0ub&SECRET"}}',   # and at the "&"
    '{"token":"SECRET-abc123","x":"y"}',
    "<login><password>SECRET99</password></login>",
    "user=admin&password=Tr0ub&4dor-SECRET",               # an "&" nobody encoded
]


def test_a_secret_in_place_of_a_field_name_is_never_shown(tmp_path):
    pcap = tmp_path / "odd.pcap"
    pkts = []
    for i, body in enumerate(_ODD_LOGINS):
        pkts += _post(body, sport=41000 + i, srv=f"10.0.0.{101 + i}",
                      uri="/login?my-SECRET&next=SECRET", charset="; charset=UTF-8" if i % 2 else "")
    _write(pcap, pkts)
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    logins = {f.target: f.evidence for f in ctx.store.findings() if f.type == "cleartext_cred"}
    assert set(logins) == {f"10.0.0.{101 + i}" for i in range(len(_ODD_LOGINS))}  # none missed
    assert "SECRET" not in str(ctx.store.to_dict())
    assert "user=admin password=T••••• (1 field not shown)" in logins["10.0.0.107"]


@pytest.mark.parametrize("pairs,shown", [
    ([("user", "bob"), ("password", "hunter2")], "user=bob password=h•••••"),
    ([("user", "bob"), ("pw", "12ab"), ("4dor-secret", ""), ("next", "x1")],
     "user=bob pw=••••• (2 fields not shown)"),
    # a value that does not read like a user name is masked like any other
    ([("user", '{"a":"x1"}'), ("password", "x1")], "user={••••• password=•••••"),
    ([("user", ""), ("password", "")], "(2 fields not shown)"),    # values that did not pair up
    ([("my old password was x1", "yes")], "(1 field not shown)"),
    ([('{"password":"x1"}', "")], "(contents not shown)"),
    ([('<user name', '"bob" pass="x1"/>')], "(contents not shown)"),
    ([('{"note":"the pwd is x1"}', "")], ""),                      # no field of that name
    ([("q", "password"), ("csrf_token", "x1")], ""),
    ([("A1" * 40 + "_pw_", "")], ""),                              # an upload, not a field
])
def test_what_is_shown_of_a_form(pairs, shown):
    assert cap._login_form(pairs) == shown


@pytest.mark.parametrize("uri,shown", [
    ("/login?user=bob&pass=hunter2&next=/x", "/login?user=bob&pass=h•••••&•••••"),
    ("/login?user%5Bname%5D=bob", "/login?user[name]=bob"),
    ("/x?Tr0ub-secret", "/x?•••••"), ('/x?{"pwd":"Tr0ub"}=1', "/x?•••••"),
    ("/plain", "/plain"), ("", "")])
def test_what_is_shown_of_a_query_string(uri, shown):
    assert cap._safe_uri(uri) == shown


def test_an_api_key_sent_as_the_user_name_is_masked(tmp_path):
    pcap = tmp_path / "key.pcap"
    _write(pcap, _http_basic(user="sk_live_0123456789abcdef", pw="")
           + _http_basic(user="guest", pw="", sport=40012))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    assert "0123456789" not in _blob(ctx) and "user=s•" in _blob(ctx)
    assert "user=guest" in _blob(ctx)


@pytest.mark.parametrize("name,secret", [
    ("password", True), ("login_password", True), ("userPwd", True), ("wifi-psk", True),
    ("pass1", True), ("newpass", True), ("PIN", True), ("apiKey", True), ("wpa_key", True),
    ("token", True), ("passenger_count", False), ("bypass", False), ("shipping", False),
    ("csrf_token", False), ("author", False), ("username", False), ("comment", False)])
def test_secret_field_names(name, secret):
    assert cap._is_secret_field(name) is secret
    shown = cap._shown(name, "value-1234")
    assert ("value-1234" in shown) is (name == "username")    # masked unless a user name


def test_short_secret_gives_nothing_away():
    assert "1" not in cap._mask("1234") and cap._mask("longsecret").startswith("l")


def test_a_sign_in_at_the_dashboard_is_no_weakness_of_the_network(tmp_path):
    """Whoever follows a scan at http://sentinel.local would else find a serious finding about
    the box in the report. That the file holds the password is worth a line."""
    pcap = tmp_path / "own.pcap"
    _write(pcap, _http_post_split(srv=OWN) + _http_post_split(srv=OWN, sport=40013, pw="other-one")
           + _http_basic(cli="10.0.0.6", srv=OWN) + _http_post_split(sport=40014, pw="of-a-device"))
    ctx, module = make_ctx(tmp_path), CaptureTshark()
    module.analyze(pcap, ctx)
    logins = [f for f in ctx.store.findings() if f.type == "cleartext_cred"]
    assert [f.target for f in logins] == ["10.0.0.80"]             # a device's is one, as ever
    own, = (f for f in ctx.store.findings() if f.type == "capture_own_pages")
    assert (own.severity, own.target) == ("info", "(appliance)")
    assert set(own.evidence.removeprefix("from ").split(", ")) == {"10.0.0.5", "10.0.0.6"}
    assert not any(secret in _blob(ctx) for secret in ("hunter2", "other-one", "secret123"))
    module.analyze(tmp_path / "gone.pcap", again := make_ctx(tmp_path))
    assert "capture_own_pages" not in {f.type for f in again.store.findings()}


def test_who_a_login_is_filed_under(tmp_path):
    m = CaptureTshark()
    m._hosts = scope_mod.HostFilter(["10.0.0.0/24"], own=[OWN], networks=[])
    ftp = dict(tags=["ftp"], type="cleartext_cred", severity="high", title="FTP", detail="d")
    for i in range(7):
        m._note_login(client=f"10.0.0.{i + 1}", server="10.0.0.21", evidence="user=a", **ftp)
    m._note_login(client="10.0.0.1", server="10.0.0.21", evidence="user=a", **ftp)  # again
    m._note_login(client="10.0.0.7", server="8.8.8.8", evidence="user=b", **ftp)
    m._note_login(client=OWN, server="10.0.0.22", evidence="user=c", **ftp)
    m._note_login(client="10.0.0.8", server=OWN, evidence="user=d", **ftp)
    ctx = make_ctx(tmp_path)
    m._emit_logins(ctx)
    ev = {f.target: f.evidence for f in ctx.store.findings()}
    assert set(ev) == {"10.0.0.21", "10.0.0.7", "(appliance)"} and m._own_logins == 1
    assert ev["(appliance)"] == "user=d from 10.0.0.8"   # the appliance is not a scanned host
    assert ev["10.0.0.7"] == "user=b to 8.8.8.8"         # the server is not ours to fix
    assert [f.target for f in ctx.store.findings() if "login:outside" in f.tags] == ["10.0.0.7"]
    assert "from 10.0.0.5" in ev["10.0.0.21"] and "and 2 more" in ev["10.0.0.21"]


def test_telnet_and_snmp_are_filed_under_the_server(tmp_path):
    def snmp(src, dst, sport, dport):
        return _eth() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / SNMP(
            community="s3cretcomm", PDU=SNMPget())
    pcap = tmp_path / "t.pcap"
    _write(pcap, _tcp_stream("10.0.0.7", 40050, "10.0.0.23", 23,
                             [("s", "login: "), ("c", "admin\r\n")])
           + _tcp_stream(OWN, 40051, "10.0.0.24", 23, [("s", "login: ")])
           + [snmp("10.0.0.7", "10.0.0.30", 50000, 161), snmp("10.0.0.30", "10.0.0.7", 161, 50000),
              snmp(OWN, "10.0.0.31", 50001, 161)])
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    got = {(f.type, f.target) for f in ctx.store.findings() if "cleartext" in f.tags}
    # What the appliance itself sent (10.0.0.24, .31) is not reported as a leak.
    assert got == {("cleartext_cred", "10.0.0.23"), ("snmp_community", "10.0.0.30")}
    assert "s3cretcomm" not in _blob(ctx) and "from 10.0.0.7" in _blob(ctx)


def test_an_error_that_quotes_a_message_is_not_another_one(tmp_path):
    ask = _eth() / IP(src="10.0.0.7", dst="10.0.0.30") / UDP(sport=50000, dport=161) / SNMP(
        community="s3cretcomm", PDU=SNMPget())
    dns = _nxdomain("10.0.0.5", cap.NX_BURST_THRESHOLD)
    pcap = tmp_path / "icmp.pcap"
    # The polled device has no agent any more, and the client had stopped waiting.
    _write(pcap, [ask, _unreachable(ask)] + dns + [_unreachable(p) for p in dns[1::2]])
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    got = {f.type: f for f in ctx.store.findings() if f.type != "capture_summary"}
    assert set(got) == {"snmp_community", "suspicious_dns"}
    assert got["snmp_community"].target == "10.0.0.30"
    assert got["snmp_community"].evidence.endswith("from 10.0.0.7")
    assert got["suspicious_dns"].target == "10.0.0.5"
    assert f"{cap.NX_BURST_THRESHOLD} NXDOMAIN" in got["suspicious_dns"].title
    assert len(ctx.store.findings()) == 3
    assert "," not in " ".join(f.target for f in ctx.store.findings())


def test_pop3_cred_across_packets(tmp_path):
    pcap = tmp_path / "pop.pcap"
    _write(pcap, _pop3(user="alice", pw="popsecret"))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    pop = [f for f in ctx.store.findings() if "POP3" in f.title]
    assert pop and pop[0].severity == "medium"
    assert "user=alice" in pop[0].evidence
    assert "popsecret" not in _blob(ctx)


def test_imap_login_detected_and_redacted(tmp_path):
    pcap = tmp_path / "imap.pcap"
    _write(pcap, _imap(user="bob", pw="imapsecret"))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    im = [f for f in ctx.store.findings() if "IMAP" in f.title]
    assert im and im[0].severity == "medium"
    assert "user=bob" in im[0].evidence
    assert "imapsecret" not in _blob(ctx)


def test_all_creds_combined_detected_and_masked(tmp_path):
    pcap = tmp_path / "creds.pcap"
    _write(pcap, _ftp_login() + _http_basic() + _http_post_split() + _pop3() + _imap())
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)

    titles = " ".join(f.title for f in ctx.store.findings())
    for needle in ("FTP login", "HTTP Basic", "HTTP POST form", "POP3", "IMAP"):
        assert needle in titles, f"missing detection: {needle}"
    # no raw secret anywhere in any finding
    blob = _blob(ctx)
    for secret in ("s3cr3tftp", "secret123", "hunter2", "popsecret", "imapsecret"):
        assert secret not in blob, f"raw secret leaked: {secret}"


# =========================================================================
# Non-credential analysis (unchanged behavior)
# =========================================================================
def test_dns_heuristic_fires(tmp_path):
    pcap = tmp_path / "dns.pcap"
    _dns_pcap(pcap)
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    dns = [f for f in ctx.store.findings() if f.type == "suspicious_dns"]
    assert dns and any("NXDOMAIN" in f.title and "10.0.0.5" in f.title for f in dns)
    assert all(f.severity == "medium" for f in dns)


def test_the_appliances_own_lookups_are_not_suspicious(tmp_path):
    # It resolves every name it finds, many of which do not exist (or end in .top).
    pcap = tmp_path / "own.pcap"
    _write(pcap, _nxdomain(OWN, 10, "h{}.top") + _nxdomain("10.0.0.5", 2, "q{}.zip"))
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    dns = [f for f in ctx.store.findings() if f.type == "suspicious_dns"]
    assert [f.target for f in dns] == ["(capture)"]
    assert "2 queries" in dns[0].title and "q0.zip" in dns[0].evidence
    assert OWN not in " ".join(f"{f.target} {f.title} {f.evidence}" for f in dns)


def test_arp_anomaly_flagged_possible(tmp_path):
    pcap = tmp_path / "arp.pcap"
    _arp_pcap(pcap)
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    arp = [f for f in ctx.store.findings() if f.type == "arp_anomaly"]
    assert arp and arp[0].severity == "medium" and "10.0.0.1" in arp[0].title
    text = (arp[0].title + " " + arp[0].detail).lower()
    assert "possible" in text and "investigate" in text


def test_arp_senders_become_hosts(tmp_path):
    def who_has(ip, mac):
        return Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=ip, hwsrc=mac,
                                                             pdst="10.0.0.1")
    m = "02:00:00:00:00:0"
    pcap = tmp_path / "who.pcap"
    _write(pcap, [who_has("10.0.0.7", m + "7"), who_has("10.0.0.8", m + "8"),
                  who_has(OWN, m + "9"), who_has("10.9.0.5", m + "5"),
                  # two devices asking whether an address is free: nobody claims 0.0.0.0
                  who_has("0.0.0.0", m + "7"), who_has("0.0.0.0", m + "8")])
    ctx = make_ctx(tmp_path)
    ctx.scope = ["10.0.0.0/24"]
    ctx.store.add_asset("10.0.0.8", alive=True, mac="02:00:00:00:00:AA",
                        discovered_by=["arp-sweep"])
    CaptureTshark().analyze(pcap, ctx)
    by_ip = {a.ip: a for a in ctx.store.assets()}
    assert set(by_ip) == {"10.0.0.7", "10.0.0.8"}
    assert by_ip["10.0.0.7"].mac == "02:00:00:00:00:07"
    assert by_ip["10.0.0.7"].discovered_by == ["passive"]
    assert by_ip["10.0.0.8"].mac == "02:00:00:00:00:AA"         # already established
    assert by_ip["10.0.0.8"].discovered_by == ["arp-sweep"]
    assert not [f for f in ctx.store.findings() if f.type == "arp_anomaly"]


def test_summary_finding(tmp_path):
    pcap = tmp_path / "ftp.pcap"
    _write(pcap, _ftp_login())
    ctx = make_ctx(tmp_path)
    ctx.store.set("capture.iface", "eth0")
    ctx.store.set("capture.stop_reason", "duration")
    ctx.store.set("capture.filter", "net 10.0.0.0/24")
    ctx.store.set("capture.filter_source", "scope")
    CaptureTshark().analyze(pcap, ctx)
    summ = [f for f in ctx.store.findings() if f.type == "capture_summary"]
    assert len(summ) == 1 and summ[0].severity == "info"
    assert "eth0" in summ[0].detail and "packets=" in summ[0].detail
    assert "filter=net 10.0.0.0/24 (the run's scope)" in summ[0].detail
    assert _coverage(ctx.store)["filter"] == "net 10.0.0.0/24"


def test_zero_packet_clean_noop(tmp_path):
    pcap = tmp_path / "empty.pcap"
    _empty_pcap(pcap)
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(pcap, ctx)
    fs = ctx.store.findings()
    assert len(fs) == 1 and fs[0].type == "capture_summary" and "No packets" in fs[0].title
    assert "filter: unknown (saved capture)" in fs[0].detail
    assert not [f for f in fs if f.type in ("cleartext_cred", "suspicious_dns", "arp_anomaly")]


def test_missing_tshark_field_skips_not_crash(tmp_path):
    pcap = tmp_path / "ftp.pcap"
    _write(pcap, _ftp_login())
    ctx = make_ctx(tmp_path)
    assert CaptureTshark()._stream(ctx, pcap, ["totally.bogus.field"], lambda r: None) is False


def test_analyze_bad_path_clean_error(tmp_path):
    ctx = make_ctx(tmp_path)
    CaptureTshark().analyze(tmp_path / "does-not-exist.pcap", ctx)
    errs = [f for f in ctx.store.findings() if f.type == "capture_error"]
    assert errs and "not found" in errs[0].title.lower()


# =========================================================================
# is_available (injected permission) + capture (played by a stand-in)
# =========================================================================
def test_is_available_permission_branches(tmp_path, monkeypatch):
    monkeypatch.setattr(cap, "which", lambda n: "/usr/bin/tshark")
    ctx = make_ctx(tmp_path, capture_iface="eth0")
    monkeypatch.setattr(cap, "_capture_permitted", lambda c: (True, ""))
    ok, why = CaptureTshark().is_available(ctx)
    assert ok and why == ""
    monkeypatch.setattr(cap, "_capture_permitted", lambda c: (False, "nope"))
    ok, why = CaptureTshark().is_available(ctx)
    assert not ok and why == "nope"


def test_is_available_no_interface(tmp_path, monkeypatch):
    monkeypatch.setattr(cap, "which", lambda n: "/usr/bin/tshark")
    monkeypatch.setattr(cap, "_select_iface", lambda cfg: None)
    ok, why = CaptureTshark().is_available(make_ctx(tmp_path))
    assert not ok and "interface" in why


def _fake_capture(seen, **end):
    """Stands in for one run of tshark: it writes a file and ends the way ``end`` says."""
    def run(args, seconds, should_stop=None):
        seen.update(args=args, seconds=seconds)
        Path(args[args.index("-w") + 1]).write_bytes(b"\xd4\xc3\xb2\xa1")
        return EngineRun(**{"returncode": 0, "seconds": seconds, **end})
    return run


def test_capture_builds_args_and_records_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(cap, "_select_iface", lambda cfg: "eth0")
    monkeypatch.setattr(cap, "_pcap_packet_count", lambda p: 5)
    captured = {}
    monkeypatch.setattr(cap, "_run_capture", _fake_capture(captured))
    ctx = make_ctx(tmp_path, capture_seconds=5, capture_max_packets=100,
                   capture_max_filesize_kb=1024, capture_filter="not port 22")
    given = []
    monkeypatch.setattr(cap, "hand_over", given.append)
    pcap = CaptureTshark().capture(ctx)
    assert pcap is not None and pcap.exists()
    assert given == [pcap]                             # to the dashboard, after a root run
    a = captured["args"]
    assert a[0] == "tshark" and a[a.index("-i") + 1] == "eth0" and "-w" in a
    assert "duration:5" in a and a[a.index("-c") + 1] == "100" and "filesize:1024" in a
    assert a[a.index("-f") + 1] == "not port 22"
    assert captured["seconds"] == 5
    assert ctx.store.get("capture.pcap") == str(pcap)
    assert ctx.store.get("capture.iface") == "eth0"
    assert ctx.store.get("capture.stop_reason") == "duration"


def _captured_filter(tmp_path, monkeypatch, *, scope=None, target="(capture)", **cfg):
    monkeypatch.setattr(cap, "_select_iface", lambda cfg: "eth0")
    monkeypatch.setattr(cap, "_pcap_packet_count", lambda p: 1)
    captured = {}
    monkeypatch.setattr(cap, "_run_capture", _fake_capture(captured))
    ctx = make_ctx(tmp_path, capture_seconds=2, **cfg)
    ctx.target, ctx.scope = target, scope
    # What recon left behind. It used to become the filter, so a single-host rescan
    # reduced the capture of a whole-network run to that one host.
    ctx.store.set("recon.hosts", ["10.0.0.8"])
    CaptureTshark().capture(ctx)
    a = captured["args"]
    return (a[a.index("-f") + 1] if "-f" in a else None), ctx


def test_capture_covers_the_run_scope(tmp_path, monkeypatch):
    bpf, ctx = _captured_filter(tmp_path, monkeypatch,
                                scope=["10.0.0.0/24", "nas.lab", "10.5.0.7", "10.0.0.0/24"])
    assert bpf == "net 10.0.0.0/24 or host 10.5.0.7"
    assert ctx.store.get("capture.filter") == bpf
    assert ctx.store.get("capture.filter_source") == "scope"
    # no declared scope: the launch target is the scope
    assert _captured_filter(tmp_path, monkeypatch, target="10.0.0.0/24")[0] == "net 10.0.0.0/24"
    assert _captured_filter(tmp_path, monkeypatch, scope=["fd00::/64"])[0] == "net fd00::/64"


def test_a_range_is_captured_like_the_network_it_is(tmp_path, monkeypatch):
    # The run's scope lists a range as the networks it consists of, plus the hosts at
    # their ends. That used to be too many entries, and the capture took everything.
    pieces = list(ipaddress.summarize_address_range(
        ipaddress.IPv4Address("10.0.0.1"), ipaddress.IPv4Address("10.0.0.254")))
    scope = ["10.0.0.1-254", *map(str, pieces),
             *(str(end) for net in pieces for end in (net[0], net[-1]))]
    assert len(scope) > cap._MAX_FILTER_ENTRIES
    bpf, ctx = _captured_filter(tmp_path, monkeypatch, scope=scope)
    assert ctx.store.get("capture.filter_source") == "scope"
    nets = [ipaddress.ip_network(part.split()[1]) for part in bpf.split(" or ")]
    assert set(ip for net in nets for ip in net) == set(
        ipaddress.ip_network("10.0.0.0/24").hosts())


def test_adjoining_networks_are_joined_before_they_are_counted(tmp_path, monkeypatch):
    scope = [f"10.0.{i}.0/24" for i in range(40)]
    assert len(scope) > cap._MAX_FILTER_ENTRIES
    bpf, ctx = _captured_filter(tmp_path, monkeypatch, scope=scope)
    assert bpf == "net 10.0.0.0/19 or net 10.0.32.0/21"          # 10.0.0.0 to 10.0.39.255
    assert ctx.store.get("capture.filter_source") == "scope"


def test_capture_explicit_filter_beats_scope(tmp_path, monkeypatch):
    bpf, ctx = _captured_filter(tmp_path, monkeypatch, scope=["10.0.0.0/24"],
                                capture_filter="not port 22")
    assert bpf == "not port 22" and ctx.store.get("capture.filter_source") == "config"


@pytest.mark.parametrize("scope", [None, [], ["nas.lab"], ["x; drop"],
                                   # apart: neighbouring networks would become one
                                   [f"10.{i}.0.0/24" for i in range(40)]])
def test_capture_without_an_expressible_scope_is_unfiltered(tmp_path, monkeypatch, scope):
    bpf, ctx = _captured_filter(tmp_path, monkeypatch, scope=scope)
    assert bpf is None and ctx.store.get("capture.filter") == ""


def test_capture_timeout_saves_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(cap, "_select_iface", lambda cfg: "eth0")
    monkeypatch.setattr(cap, "_pcap_packet_count", lambda p: 3)
    monkeypatch.setattr(cap, "_run_capture", _fake_capture({}, timed_out=True, seconds=31))
    ctx = make_ctx(tmp_path, capture_seconds=1)
    pcap = CaptureTshark().capture(ctx)
    assert pcap is not None and pcap.exists()
    assert ctx.store.get("capture.stop_reason") == "hard-timeout"
    (issue,) = [f for f in ctx.store.findings() if f.type == "capture_issue"]
    assert "did not finish in time" in issue.detail


# --- the operator's stop, and a tshark that fails: a real process, not a capture -------
def _install_tshark(tmp_path, monkeypatch, body):
    """Put a script called tshark first on the PATH. Returns the file in which it notes
    every time it is started, before it does anything else that matters."""
    calls, script = tmp_path / "calls", tmp_path / "bin" / "tshark"
    script.parent.mkdir()
    script.write_text(f"#!{sys.executable}\nimport shutil, signal, sys, time\n"
                      f"out = sys.argv[sys.argv.index('-w') + 1] if '-w' in sys.argv else ''\n"
                      f"def note():\n"
                      f"    open({str(calls)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
                      f"{body}\n", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{script.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(cap, "_select_iface", lambda cfg: "eth0")
    return calls


def test_a_stop_ends_the_capture_and_keeps_what_was_recorded(tmp_path, monkeypatch):
    recorded = tmp_path / "recorded.pcap"
    _write(recorded, _ftp_login())
    # Like the real one it writes its file out when it is interrupted, not when it is killed.
    calls = _install_tshark(tmp_path, monkeypatch, f"""
def interrupted(*_):
    shutil.copy({str(recorded)!r}, out)
    sys.exit(0)
signal.signal(signal.SIGINT, interrupted)
note()
time.sleep(60)""")
    ctx = make_ctx(tmp_path, capture_seconds=60)
    ctx.should_stop = calls.exists                # pressed once tshark is listening
    begun = time.monotonic()
    CaptureTshark().run(ctx)
    assert time.monotonic() - begun < 45
    assert len(calls.read_text().splitlines()) == 1       # nor is the file read after that
    pcap = Path(ctx.store.get("capture.pcap"))
    assert pcap.read_bytes() == recorded.read_bytes()
    got = {f.type: f for f in ctx.store.findings()}
    assert set(got) == {"capture_summary", "skipped"}     # no error, no "ended abnormally"
    assert "8 packets" in got["capture_summary"].title
    assert "stop=the run was stopped" in got["capture_summary"].detail
    # A report without the FTP login in that file must not read as "there was none".
    assert "the run was stopped" in got["skipped"].detail
    assert f"sentinel analyze {pcap}" in got["skipped"].detail
    for words in (got["skipped"].evidence, got["skipped"].detail):
        assert "FTP logins" in words and "Telnet" in words
    sensor = _coverage(ctx.store)
    assert sensor["ok"] and sensor["packets"] == 8 and "stopped" in sensor["stop"]


def test_a_stop_ends_the_analysis_after_the_check_it_is_in(tmp_path, monkeypatch):
    pcap = tmp_path / "x.pcap"
    _write(pcap, _http_basic() + _http_post_split() + _ftp_login())
    pressed = []
    check = CaptureTshark._check_http_basic
    monkeypatch.setattr(CaptureTshark, "_check_http_basic",
                        lambda self, *args: (check(self, *args), pressed.append(True)))
    ctx = make_ctx(tmp_path)
    ctx.should_stop = lambda: bool(pressed)
    CaptureTshark().analyze(pcap, ctx)
    found = [f.title for f in ctx.store.findings() if f.type == "cleartext_cred"]
    assert found == ["Cleartext credentials — HTTP Basic auth"]         # not lost
    (note,) = [f for f in ctx.store.findings() if f.type == "skipped"]
    assert "web form logins" in note.evidence and "FTP logins" in note.evidence
    # What was looked for, or is known not to be in the file, is not on the list.
    assert "HTTP Basic" not in note.evidence and "Telnet" not in note.evidence


def test_a_stop_before_anything_was_recorded_is_no_error(tmp_path, monkeypatch):
    monkeypatch.setattr(cap, "_select_iface", lambda cfg: "eth0")
    monkeypatch.setattr(cap, "_run_capture",
                        lambda *a, **k: EngineRun(returncode=-2, stopped=True))
    ctx = make_ctx(tmp_path)
    CaptureTshark().run(ctx)
    (note,) = ctx.store.findings()
    assert note.type == "skipped" and "the run was stopped" in note.detail
    assert ctx.store.get("capture.pcap") is None


def test_a_tshark_that_fails_says_why(tmp_path, monkeypatch):
    calls = _install_tshark(tmp_path, monkeypatch, """
note()
sys.exit("tshark: Invalid capture filter for that link type")""")
    ctx = make_ctx(tmp_path, capture_seconds=2)
    CaptureTshark().run(ctx)
    assert calls.exists()
    (error,) = ctx.store.findings()               # once, and not "partial saved" as well
    assert error.type == "capture_error" and "Invalid capture filter" in error.detail
    assert ctx.store.get("capture.stop_reason") == "tshark-exit-1"
    # Zeek and Suricata read the file of an earlier capture. There is none to read.
    assert ctx.store.get("capture.pcap") is None


def test_a_capture_leaves_no_working_files_behind(tmp_path, monkeypatch):
    monkeypatch.setattr(cap.tempfile, "tempdir", str(tmp_path / "tmp"))
    (tmp_path / "tmp").mkdir()
    _install_tshark(tmp_path, monkeypatch, "note(); print('Capturing on eth0'); open(out, 'wb')")
    ctx = make_ctx(tmp_path, capture_seconds=2)
    pcap = CaptureTshark().capture(ctx)
    assert pcap is not None and [f.name for f in pcap.parent.iterdir()] == ["cap-test.pcap"]
    assert list((tmp_path / "tmp").iterdir()) == []
