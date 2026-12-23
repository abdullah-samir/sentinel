"""Zeek JSON-log parser (S1): per-log parsing, redaction, severity map, scope,
record caps, and what may count as a host or a service. The committed fixtures have the
field names and shapes Zeek 8 writes with the policy scripts Sentinel loads."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.scope import HostFilter
from core.zeek import (ZEEK_SCRIPTS, in_scope, load_zeek_logs, parse_zeek_logs,
                       zeek_scripts)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "zeek"
SCOPE = ["10.0.0.0/24"]
OWN = "10.0.0.99"


def _parse(scope=SCOPE, max_records=5000):
    return parse_zeek_logs(load_zeek_logs(FIX), scope=scope, max_records=max_records)


def _filter(scope=SCOPE):
    return HostFilter(scope, own=[OWN], networks=["10.0.0.0/24"])


def _flow(orig, resp, *, proto="tcp", state="SF", hist="ShADadFf", svc="", **over):
    (oh, op), (rh, rp) = orig, resp
    row = {"id.orig_h": oh, "id.orig_p": op, "id.resp_h": rh, "id.resp_p": rp,
           "proto": proto, "conn_state": state, "history": hist,
           "orig_pkts": sum(c.isupper() for c in hist),
           "resp_pkts": sum(c.islower() for c in hist)}
    if svc:
        row["service"] = svc
    return {**row, **over}


def _conn(*rows, **logs):
    return parse_zeek_logs({"conn": list(rows), **logs}, scope=SCOPE, hosts=_filter(),
                           networks=["10.0.0.0/24"])


def _ips(r):
    return [h["ip"] for h in r.hosts]


def _svc(r):
    return {(s["host"], s["port"], s["proto"]): s.get("name", "") for s in r.services}


def test_in_scope_empty_is_false():
    assert in_scope("10.0.0.5", []) is False
    assert in_scope("10.0.0.5", ["10.0.0.0/24"]) is True
    assert in_scope("8.8.8.8", ["10.0.0.0/24"]) is False
    assert in_scope("not-an-ip", ["10.0.0.0/24"]) is False


# --- fixtures: a normal exchange --------------------------------------------
def test_conn_hosts_and_services():
    r = _parse()
    # An external server is seen but is not part of this network's inventory.
    assert _ips(r) == ["10.0.0.5", "10.0.0.9"]
    assert r.ignored["out-of-scope"] == 1
    assert _svc(r) == {("10.0.0.5", 80, "tcp"): "http", ("10.0.0.5", 443, "tcp"): "ssl"}
    assert r.connections == 3


def test_scope_marking():
    r = _parse()
    assert all(h["in_scope"] is True for h in r.hosts)
    # The marker (may be followed up actively) is separate from what may be recorded.
    r = parse_zeek_logs(load_zeek_logs(FIX), scope=(), hosts=_filter())
    assert _ips(r) == ["10.0.0.5", "10.0.0.9"]
    assert not any(x["in_scope"] for x in r.hosts + r.services)


def test_without_any_scope_only_private_addresses_are_recorded():
    assert _ips(_parse(scope=())) == ["10.0.0.5", "10.0.0.9"]


def test_dns_sets_hostname():
    by_ip = {h["ip"]: h for h in _parse().hosts}
    assert by_ip["10.0.0.5"]["hostname"] == "shop.example.com"


def test_http_webapp_redacts_secrets():
    r = _parse()
    (w,) = r.web_apps
    blob = " ".join(str(v) for v in w.values())
    for secret in ("hunter2secret", "deadbeefcookie", "YWRtaW46", "querysecret1"):
        assert secret not in blob
    assert w["path"] == "/login"                  # the query string is dropped
    assert w["server"].startswith("Apache")       # non-secret fields preserved


def test_ssl_tls_cert_and_findings():
    r = _parse()
    (cert,) = r.tls_certs
    assert (cert["host"], cert["port"]) == ("10.0.0.5", 443)
    # Zeek logs the certificate in x509.log only; it is joined by fingerprint.
    assert cert["subject"] == "CN=shop.example.com"
    assert cert["san"] == ["shop.example.com", "www.example.com"]
    assert cert["not_after"] == "2020-09-13"
    by_type = {f["type"]: f for f in r.findings}
    assert by_type["tls_deprecated_protocol"]["severity"] == "medium"
    assert by_type["tls_self_signed"]["target"] == "10.0.0.5"    # OpenSSL 3 spelling


def test_software_enriches_service_version():
    svc = next(s for s in _parse().services if s["port"] == 80)
    # X-Powered-By (PHP) is logged first but does not name the web server.
    assert (svc["product"], svc["version"]) == ("Apache", "2.4.49")
    assert svc["product_confidence"] == "medium"


@pytest.mark.parametrize("row,version", [
    ({"unparsed_version": "OpenSSH_9.2p1 Debian-2"}, "9.2p1"),
    ({"unparsed_version": "nginx", "version.major": 1, "version.minor": 22}, "1.22"),
    ({"unparsed_version": "nginx"}, None),        # a name is not a version
])
def test_software_version_forms(row, version):
    r = _conn(_flow(("10.0.0.9", 50000), ("10.0.0.5", 22)),
              software=[{"host": "10.0.0.5", "host_p": 22, "software_type": "SSH::SERVER",
                         "name": "X", **row}])
    assert r.services[0]["product"] == "X" and r.services[0].get("version") == version


def test_client_software_is_not_a_service():
    r = _conn(software=[
        {"host": "10.0.0.7", "host_p": 68, "software_type": "DHCP::CLIENT", "name": "MSFT"},
        {"host": "10.0.0.7", "software_type": "HTTP::BROWSER", "name": "Firefox"}])
    assert r.services == [] and r.hosts == []


def test_notice_severity_map():
    notices = [f for f in _parse().findings if f["type"] == "ids_notice"]
    port_scan = next(f for f in notices if "Port_Scan" in f["title"])
    assert port_scan["severity"] == "medium" and port_scan["target"] == "10.0.0.9"
    unmapped = next(f for f in notices if "Unmapped" in f["title"])
    assert unmapped["severity"] == "low"          # documented default


def test_weird_observation():
    assert any(o["type"] == "protocol_weird" and "dns_unmatched_reply" in o["title"]
               for o in _parse().observations)


def test_x509_observation_names_the_server():
    (o,) = [o for o in _parse().observations if o["type"] == "tls_certificate"]
    assert o["target"] == "10.0.0.5" and "shop.example.com" in o["title"]


def test_max_records_cap_is_reported():
    logs = load_zeek_logs(FIX, max_records=1)
    assert len(logs["conn"]) == 1
    full = load_zeek_logs(FIX)
    capped = parse_zeek_logs({"conn": full["conn"]}, max_records=1)
    assert len(capped.services) == 1 and capped.capped == ["conn"]
    whole = parse_zeek_logs({"conn": full["conn"]})
    assert len(whole.services) == 2 and whole.capped == []


# --- what is a host ----------------------------------------------------------
def test_special_and_own_addresses_are_never_hosts():
    me, peer = (OWN, 40000), ("10.0.0.7", 40001)
    r = _conn(
        _flow(peer, ("10.0.0.255", 137), proto="udp", state="S0", hist="D", svc="dns"),
        _flow(peer, ("224.0.0.251", 5353), proto="udp", state="S0", hist="D", svc="dns"),
        _flow(("0.0.0.0", 68), ("255.255.255.255", 67), proto="udp", state="S0", hist="D"),
        _flow(("fe80::7", 5353), ("ff02::fb", 5353), proto="udp", state="S0", hist="D"),
        _flow(peer, (OWN, 8000)), _flow(me, ("8.8.8.8", 443), svc="ssl"))
    assert _ips(r) == ["10.0.0.7"]
    assert r.services == []
    assert r.ignored["own-address"] == 1 and r.ignored["out-of-scope"] == 1
    assert r.ignored["not-a-host"] >= 5


def test_an_address_that_never_answered_is_not_a_host():
    """A sweep mentions every address of the network; only the ones that reply exist."""
    r = _conn(_flow((OWN, 40000), ("10.0.0.50", 22), state="S0", hist="S"),
              _flow((OWN, 40001), ("10.0.0.51", 22), state="REJ", hist="Sr"),
              dns=[{"query": "gone.lan", "answers": ["10.0.0.52"]}])
    assert _ips(r) == ["10.0.0.51"]               # it refused, so it is there
    assert r.services == []                       # but nothing listens on 22
    assert r.ignored["not-open"] == 2


# --- what is a service -------------------------------------------------------
@pytest.mark.parametrize("flow,expected", [
    # the responder accepted the connection
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 8883)), {("10.0.0.5", 8883, "tcp"): ""}),
    # refused / unanswered
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 23), state="REJ", hist="Sr"), {}),
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 23), state="S0", hist="S"), {}),
    # a port in the client range counts only when a protocol was recognised there
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 49152)), {}),
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 49152), svc="http"),
     {("10.0.0.5", 49152, "tcp"): "http"}),
    # joined mid-stream: the direction is a guess, so the ports must agree with it
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 1883), state="OTH", hist="DadA"),
     {("10.0.0.5", 1883, "tcp"): ""}),
    (_flow(("10.0.0.5", 22), ("10.0.0.7", 53480), state="OTH", hist="DadA"), {}),
    (_flow(("10.0.0.5", 443), ("10.0.0.7", 2050), state="OTH", hist="DadA"), {}),
    # UDP: a reply is needed, and the answering side must be the server side
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 53), proto="udp", hist="Dd", svc="dns"),
     {("10.0.0.5", 53, "udp"): "dns"}),
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 53), proto="udp", state="S0", hist="D"), {}),
    (_flow(("10.0.0.5", 53), ("10.0.0.7", 58846), proto="udp", hist="Dd", svc="dns"), {}),
    (_flow(("10.0.0.5", 67), ("10.0.0.7", 68), proto="udp", hist="Dd", svc="dhcp"), {}),
    # Zeek decodes NetBIOS names with its DNS analyzer; it is not a DNS server
    (_flow(("10.0.0.7", 137), ("10.0.0.5", 137), proto="udp", hist="Dd", svc="dns"),
     {("10.0.0.5", 137, "udp"): "netbios-ns"}),
    # ICMP "ports" are message types; an FTP data socket is a one-off
    (_flow(("10.0.0.7", 8), ("10.0.0.5", 0), proto="icmp", state="OTH", hist=""), {}),
    (_flow(("10.0.0.7", 3), ("10.0.0.5", 3), proto="icmp", state="OTH", hist=""), {}),
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 20001), svc="ftp-data"), {}),
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 445), svc="gssapi,ntlm,smb"),
     {("10.0.0.5", 445, "tcp"): "smb"}),
    (_flow(("10.0.0.7", 40000), ("10.0.0.5", 443), svc="-ssl"), {("10.0.0.5", 443, "tcp"): ""}),
])
def test_what_counts_as_a_service(flow, expected):
    assert _svc(_conn(flow)) == expected


def test_logs_without_history_fall_back_to_conn_state():
    row = {"id.orig_h": "10.0.0.7", "id.orig_p": 40000, "id.resp_h": "10.0.0.5",
           "id.resp_p": 22, "proto": "tcp"}
    assert _svc(_conn({**row, "conn_state": "SF"})) == {("10.0.0.5", 22, "tcp"): ""}
    for state in ("S0", "REJ", ""):
        assert _svc(_conn({**row, "conn_state": state})) == {}


def test_unanswered_application_requests_are_not_services():
    at = {"id.orig_h": "10.0.0.7", "id.orig_p": 40000, "id.resp_h": "10.0.0.5"}
    r = _conn(http=[{**at, "id.resp_p": 80, "method": "GET", "uri": "/"}],
              ssl=[{**at, "id.resp_p": 443, "established": False}])
    assert r.services == [] and r.web_apps == [] and r.tls_certs == []


# --- TLS: whose handshake is it, and over what -------------------------------
CLIENT = ("10.0.0.7", 50001)
X509 = [{"fingerprint": "f1", "certificate.subject": "CN=gw.lan", "san.dns": ["gw.lan"],
         "certificate.issuer": "CN=gw.lan"}]
SELF_SIGNED = {"cert_chain_fps": ["f1"], "validation_status": "self-signed certificate"}


def _tls(uid, resp, *, version="DTLSv12", **over):
    return {"uid": uid, "id.orig_h": CLIENT[0], "id.orig_p": CLIENT[1], "id.resp_h": resp[0],
            "id.resp_p": resp[1], "version": version, "established": True, **over}


@pytest.mark.parametrize("in_conn_log", [True, False])
def test_a_dtls_server_is_a_udp_service(in_conn_log):
    """ssl.log does not name the transport: 5684/udp used to be listed as 5684/tcp too."""
    gateway = ("10.0.0.20", 5684)
    flows = [_flow(CLIENT, gateway, proto="udp", hist="Dd", svc="dtls", uid="C1")]
    r = _conn(*flows[:in_conn_log], ssl=[_tls("C1", gateway, **SELF_SIGNED)], x509=X509)
    assert _svc(r) == {("10.0.0.20", 5684, "udp"): "dtls"}
    assert [f["title"] for f in r.findings] == ["Self-signed certificate (5684/udp)"]
    assert "5684/udp" in r.observations[0]["title"] and r.tls_certs[0]["proto"] == "udp"


@pytest.mark.parametrize("name", ["quic,ssl", ""])
def test_http3_is_a_udp_service(name):
    server = ("10.0.0.5", 443)
    r = _conn(_flow(CLIENT, server, proto="udp", hist="Dd", svc=name, uid="C1"),
              ssl=[_tls("C1", server, version="TLSv13")])
    assert _svc(r) == {("10.0.0.5", 443, "udp"): "quic"}


def test_a_video_call_is_not_a_server_with_a_bad_certificate():
    """WebRTC: both ends show a certificate they made up, on a port of the moment."""
    peer = ("10.0.0.8", 61234)
    notice = {"uid": "C2", "src": CLIENT[0], "dst": peer[0], "p": peer[1], "proto": "udp"}
    r = _conn(_flow(CLIENT, peer, proto="udp", hist="Dd", svc="dtls", uid="C2"),
              ssl=[_tls("C2", peer, **SELF_SIGNED)], x509=X509,
              notice=[{**notice, "note": "SSL::Invalid_Server_Cert"},
                      {**notice, "note": "SSL::Weak_Key"}])
    assert _ips(r) == ["10.0.0.7", "10.0.0.8"]
    assert r.services == r.tls_certs == r.findings == r.observations == []
    assert r.ignored == {"client-port": 1}


def test_a_certificate_shown_by_the_side_that_called_is_not_the_other_sides():
    # "^": the responder sent the ClientHello, so the certificate is the originator's.
    relay = ("10.0.0.8", 10000)
    r = _conn(_flow(CLIENT, relay, proto="udp", hist="Dd", uid="C3"),
              ssl=[_tls("C3", relay, ssl_history="^CSXKRNYGIFIF", **SELF_SIGNED)], x509=X509,
              notice=[{"note": "SSL::Invalid_Server_Cert", "uid": "C3", "src": CLIENT[0],
                       "dst": relay[0], "p": relay[1]}])
    assert r.tls_certs == r.findings == r.observations == []


def test_a_certificate_nobody_saw_is_not_recorded():
    """TLS 1.3 encrypts it. The record without it kept red.name_discovery from fetching
    the certificate, so a server heard by Zeek ended up with fewer names than others."""
    server = ("10.0.0.5", 443)
    r = _conn(_flow(CLIENT, server, svc="ssl", uid="C1"),
              ssl=[_tls("C1", server, version="TLSv13", server_name="nas.lab")])
    assert r.tls_certs == [] and _svc(r) == {("10.0.0.5", 443, "tcp"): "ssl"}
    host = next(h for h in r.hosts if h["ip"] == "10.0.0.5")
    assert host["names"] == [{"name": "nas.lab", "source": "sni"}]


def test_a_certificate_without_a_subject_is_known_by_its_names():
    server = ("10.0.0.5", 443)
    r = _conn(ssl=[_tls("C1", server, version="TLSv12", cert_chain_fps=["f1"])],
              x509=[{**X509[0], "certificate.subject": "", "san.dns": ["nas.lab", "nas.lan"]}])
    assert r.tls_certs[0]["san"] == ["nas.lab", "nas.lan"]
    assert r.observations[0]["title"] == "TLS certificate seen on 443/tcp: nas.lab, nas.lan"


# --- proxies -----------------------------------------------------------------
def _http(uid, resp, uri, host, *, method="GET", status=200, **over):
    return {"uid": uid, "id.orig_h": CLIENT[0], "id.orig_p": CLIENT[1], "id.resp_h": resp[0],
            "id.resp_p": resp[1], "method": method, "uri": uri, "host": host,
            "status_code": status, **over}


def _banner(server, name, version):
    return {"host": server[0], "host_p": server[1], "software_type": "HTTP::SERVER",
            "name": name, "unparsed_version": f"{name}/{version}"}


@pytest.mark.parametrize("uids", [True, False])
def test_a_proxy_is_not_the_sites_fetched_through_it(uids):
    """It used to be named after a web site somebody visited, and to be given the
    certificate and the web server version (so also the CVEs) of that site."""
    proxy, socks = ("10.0.0.8", 3128), ("10.0.0.8", 1080)
    rows = {
        "http": [_http("C1", proxy, "mail.example.com:443", "mail.example.com:443",
                       method="CONNECT"),
                 _http("C2", proxy, "http://news.example.net/x", "news.example.net",
                       server="nginx/1.18.0")],
        "software": [_banner(proxy, "nginx", "1.18.0")]}
    flows = [_flow(CLIENT, proxy, svc="http,ssl", uid="C1"),
             _flow(CLIENT, proxy, svc="http", uid="C2")]
    if uids:                               # what happens inside is tied to the proxy by uid
        rows["ssl"] = [_tls("C1", proxy, version="TLSv10", server_name="mail.example.com",
                            **SELF_SIGNED)]
        rows["notice"] = [{"note": "SSL::Weak_Key", "uid": "C1", "src": CLIENT[0],
                           "dst": proxy[0], "p": proxy[1]}]
        rows["http"].append(_http("C3", socks, "/cart", "shop.example.org"))
        rows["software"].append(_banner(socks, "Apache", "2.4.49"))
        flows.append(_flow(CLIENT, socks, svc="socks,http", uid="C3"))
    else:
        for row in rows["http"] + flows:
            del row["uid"]
    r = _conn(*flows, x509=X509, **rows)
    assert _svc(r) == {("10.0.0.8", 3128, "tcp"): "http",
                       **({("10.0.0.8", 1080, "tcp"): "socks"} if uids else {})}
    assert not any("product" in x or "version" in x for x in r.services)
    assert not any("names" in h for h in r.hosts)
    assert r.web_apps == r.tls_certs == r.findings == r.observations == []


def test_a_web_server_that_is_only_asked_to_proxy_keeps_its_details():
    server = ("10.0.0.5", 80)
    r = _conn(http=[
        _http("C1", server, "x.example:443", "x.example:443", method="CONNECT", status=405),
        _http("C2", server, "http://10.0.0.5/setup.xml", "10.0.0.5"),   # itself, in full
        _http("C3", server, "/go?to=http://x.example/", "nas.lan")],
        software=[_banner(server, "Apache", "2.4.49")])
    assert [(s["product"], s["version"]) for s in r.services] == [("Apache", "2.4.49")]
    assert r.hosts[0]["names"] == [{"name": "nas.lan", "source": "http-host"}]
    assert len(r.web_apps) == 2


# --- MAC addresses and names -------------------------------------------------
def test_mac_and_names_from_the_logs():
    at = {"id.orig_h": "10.0.0.7", "id.resp_h": "10.0.0.5"}
    r = _conn(
        _flow(("10.0.0.7", 40000), ("10.0.0.5", 445), svc="smb",
              orig_l2_addr="02:00:00:00:00:07", resp_l2_addr="02:00:00:00:00:05"),
        _flow(("10.0.0.8", 5353), ("224.0.0.251", 5353), proto="udp", state="S0", hist="D",
              svc="dns", orig_l2_addr="02:00:00:00:00:08", resp_l2_addr="01:00:5e:00:00:fb"),
        dhcp=[{"mac": "02:00:00:00:00:07", "assigned_addr": "10.0.0.7",
               "host_name": "laptop-7", "msg_types": ["REQUEST", "ACK"],
               "client_software": "MSFT 5.0"}],
        ntlm=[{**at, "hostname": "LAPTOP-SEVEN", "server_dns_computer_name": "files.lab.lan"}],
        dns=[{"query": "speaker.local", "answers": ["10.0.0.8"]},
             {"query": "5.0.0.10.in-addr.arpa", "answers": ["nas.lan"]}])
    by_ip = {h["ip"]: h for h in r.hosts}
    assert by_ip["10.0.0.7"]["mac"] == "02:00:00:00:00:07"
    assert by_ip["10.0.0.7"]["hostname"] == "laptop-7"      # what it calls itself wins
    assert by_ip["10.0.0.7"]["names"] == [{"name": "laptop-7", "source": "dhcp"},
                                          {"name": "LAPTOP-SEVEN", "source": "ntlm"}]
    assert by_ip["10.0.0.7"]["dhcp_vendor_class"] == "MSFT 5.0"
    assert [n["source"] for n in by_ip["10.0.0.5"]["names"]] == ["ntlm", "ptr"]
    assert by_ip["10.0.0.8"]["hostname"] == "speaker.local"
    assert by_ip["10.0.0.8"]["mac"] == "02:00:00:00:00:08"


def test_dhcp_request_without_ack_only_names_a_host_seen_otherwise():
    want = {"mac": "02:00:00:00:00:07", "requested_addr": "10.0.0.7",
            "host_name": "phone", "msg_types": ["REQUEST"]}
    assert _conn(dhcp=[want]).hosts == []
    r = _conn(_flow(("10.0.0.7", 40000), ("8.8.8.8", 443)), dhcp=[want])
    assert r.hosts[0]["hostname"] == "phone" and r.hosts[0]["mac"] == "02:00:00:00:00:07"
    assert _conn(dhcp=[{**want, "assigned_addr": "10.0.0.7",
                        "msg_types": ["REQUEST", "NAK"]}]).hosts == []


def test_dhcp_request_for_an_address_another_device_holds():
    """A phone asks for the address it had last week; somebody else has it today."""
    want = {"mac": "02:00:00:00:00:55", "requested_addr": "10.0.0.7",
            "host_name": "phone", "msg_types": ["REQUEST"]}
    flow = _flow(("10.0.0.7", 40000), ("8.8.8.8", 443), orig_l2_addr="02:00:00:00:00:07")
    (h,) = _conn(flow, dhcp=[want]).hosts
    assert h["mac"] == "02:00:00:00:00:07" and "hostname" not in h
    (h,) = _conn(flow, dhcp=[{**want, "mac": "02:00:00:00:00:07"}]).hosts
    assert h["mac"] == "02:00:00:00:00:07" and h["hostname"] == "phone"


def test_a_routers_mac_is_not_given_to_the_hosts_behind_it():
    gw = {"orig_l2_addr": "02:00:00:00:00:01"}
    rows = [_flow(("10.1.0.7", 40000), ("10.0.0.5", 80), **gw),
            _flow(("10.1.0.8", 40000), ("10.0.0.5", 80), **gw)]
    r = parse_zeek_logs({"conn": rows}, scope=["10.0.0.0/8"], networks=["10.0.0.0/24"])
    assert {h["ip"] for h in r.hosts} == {"10.0.0.5", "10.1.0.7", "10.1.0.8"}
    assert not any("mac" in h for h in r.hosts)


@pytest.mark.parametrize("name", ["<script>alert(1)</script>", "a b", "10.0.0.9", "-x",
                                  "localhost", "", None, "x" * 300])
def test_hostile_or_meaningless_names_are_dropped(name):
    r = _conn(_flow(("10.0.0.7", 40000), ("10.0.0.5", 80)),
              dhcp=[{"client_addr": "10.0.0.7", "host_name": name}])
    assert "hostname" not in next(h for h in r.hosts if h["ip"] == "10.0.0.7")


# --- who a notice is about ---------------------------------------------------
def _notice(**n):
    return _conn(notice=[n]).findings


def test_certificate_notice_is_about_the_server():
    (f,) = _notice(note="SSL::Weak_Key", src="10.0.0.7", dst="10.0.0.5", p=443)
    assert f["target"] == "10.0.0.5" and "port:443" in f["tags"] and f["severity"] == "high"
    (f,) = _notice(note="SSL::Weak_Key", src=OWN, dst="10.0.0.5", p=443)   # we connected
    assert f["target"] == "10.0.0.5"


def test_notice_repeating_a_certificate_finding_is_dropped():
    logs = load_zeek_logs(FIX)
    logs["notice"] = [{"note": "SSL::Invalid_Server_Cert", "src": "10.0.0.9",
                       "dst": "10.0.0.5", "p": 443, "msg": "validation failed"},
                      {"note": "SSL::Invalid_Server_Cert", "src": "10.0.0.9",
                       "dst": "10.0.0.6", "p": 443, "msg": "validation failed"}]
    r = parse_zeek_logs(logs, scope=SCOPE)
    assert [f["target"] for f in r.findings if f["type"] == "ids_notice"] == ["10.0.0.6"]


def test_our_own_scan_is_not_reported_as_an_attack():
    r = _conn(notice=[{"note": "Scan::Port_Scan", "src": OWN, "dst": "10.0.0.5"}])
    assert r.findings == [] and r.ignored["findings"] == 1


def test_outsider_guessing_passwords_is_filed_under_the_victim():
    (f,) = _notice(note="SSH::Password_Guessing", src="8.8.8.8",
                   sub="Sampled servers:  8.8.4.4, 10.0.0.5")
    assert f["target"] == "10.0.0.5" and f["severity"] == "high" and "8.8.8.8" in f["evidence"]


# --- the scripts Zeek is started with ---------------------------------------
def test_scripts_never_ask_a_third_party():
    # Every policy script that resolves names, geolocates or sends hashes out.
    for bad in ("local", "MHR", "geo-data", "interesting-hostnames", "vulnerable",
                "detect-suspicious-orig", "extend-email", "blocklists", "active-http"):
        assert not any(bad in s for s in ZEEK_SCRIPTS), bad
    for needed in ("protocols/http/software", "protocols/ssh/software",
                   "protocols/ssl/validate-certs", "protocols/conn/mac-logging"):
        assert needed in ZEEK_SCRIPTS


def test_only_installed_scripts_are_loaded(tmp_path):
    binary = tmp_path / "bin" / "zeek"
    binary.parent.mkdir()
    binary.write_text("")
    assert zeek_scripts(str(binary)) == []
    script = tmp_path / "share" / "zeek" / "policy" / "protocols" / "ssh" / "software.zeek"
    script.parent.mkdir(parents=True)
    script.write_text("")
    assert zeek_scripts(str(binary)) == ["protocols/ssh/software"]
