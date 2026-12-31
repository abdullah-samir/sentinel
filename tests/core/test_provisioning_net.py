# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P1 — network helpers: scan parse, AP profile builder, the guards against taking
the uplink, what a hotspot's name server is told and who may reach a hotspot. No command
is run and nothing real is touched."""
from __future__ import annotations

import logging
import os
import socket
import ssl
import struct
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import core.state as cstate
from core import provisioning_net as N
from core.mgmt_ap import MGMT_DNS_PATH
from core.mgmt_ap_service import MgmtApBackend
from core.provisioning_backend import MockBackend

ssh_session_ifaces = N.ssh_session_ifaces       # the real one, see no_ssh_sessions


def test_parse_wifi_scan_dedupe_sort_escape_and_drop_hidden():
    out = "\n".join([
        "HomeWifi:72:WPA2:*",          # strongest + in-use
        "HomeWifi:40:WPA2:",           # weaker dup -> dropped, but keep in_use
        r"Cafe\:Net:55:WPA1 WPA2:",    # escaped colon in SSID
        ":30:WPA2:",                   # hidden/empty SSID -> dropped
        "Open:48::",                   # open network, empty security
    ])
    nets = N.parse_wifi_scan(out)
    assert [n["ssid"] for n in nets] == ["HomeWifi", "Cafe:Net", "Open"]  # strongest-first
    assert nets[0]["signal"] == 72 and nets[0]["in_use"] is True
    assert nets[1]["ssid"] == "Cafe:Net" and nets[1]["security"] == "WPA1 WPA2"
    assert nets[2]["security"] == "--"                                   # open -> placeholder


def test_a_name_on_both_bands_is_one_network_with_a_strength_for_each():
    out = "\n".join(["Home:70:WPA2:*:2437 MHz", "Home:45:WPA2::5180 MHz", "Home:52:WPA2::5500 MHz",
                     "Far:30:WPA2::5180 MHz", "New:20:WPA3::5955 MHz", "Old:60:WPA2:", "Odd:9:::x"])
    nets = {n["ssid"]: n for n in N.parse_wifi_scan(out)}
    assert nets["Home"] == {"ssid": "Home", "signal": 70, "security": "WPA2", "in_use": True,
                            "bands": {"2.4": 70, "5": 52}}
    assert [nets[s]["bands"] for s in ("Far", "New", "Old", "Odd")] == [
        {"5": 30}, {"6": 20}, {}, {}]


def test_parse_wifi_scan_tolerates_junk():
    assert N.parse_wifi_scan("") == []
    assert N.parse_wifi_scan("\n::::\n:\n") == []      # empty-SSID lines dropped


def test_build_ap_profile_args_pins_everything():
    s = {"ap_ifname": "wlan0", "ap_ssid": "Sentinel-Setup",
         "ap_password": "a-strong-psk-123", "ap_ip": "10.42.0.1", "ap_prefix": 24,
         "ap_hidden": False}
    args = N.build_ap_profile_args(s)
    assert args["con_name"] == "sentinel-ap"
    assert args["add"][:6] == ["connection", "add", "type", "wifi", "ifname", "wlan0"]
    assert "Sentinel-Setup" in args["add"]
    m = args["modify"]
    # critical pins present as adjacent key/value pairs
    def val(key):
        return m[m.index(key) + 1]
    assert val("802-11-wireless.mode") == "ap"
    assert val("802-11-wireless.band") == "bg"
    assert val("ipv4.method") == "shared"
    assert val("ipv4.addresses") == "10.42.0.1/24"
    assert val("wifi-sec.key-mgmt") == "wpa-psk"
    assert val("wifi-sec.psk") == "a-strong-psk-123"      # arg, never shell-interpolated
    assert val("wifi-sec.pmf") == "disable"
    assert "802-11-wireless.channel" not in m
    assert val("802-11-wireless.hidden") == "no"
    assert val("connection.autoconnect") == "no"


def test_build_ap_profile_args_hidden():
    args = N.build_ap_profile_args({"ap_hidden": True})
    m = args["modify"]
    assert m[m.index("802-11-wireless.hidden") + 1] == "yes"


@pytest.fixture(autouse=True)
def no_ssh_sessions(monkeypatch):
    """The guard also looks for live SSH logins; the test machine's own do not count."""
    monkeypatch.setattr(N, "ssh_session_ifaces", lambda: set())


def _backend():
    # self_link_reason runs no nmcli, so a backend with no real settings is fine.
    return N.NmcliBackend(settings_fn=lambda: {}, config=None)


def test_self_link_guard_fails_closed_on_exception(monkeypatch, caplog):
    def boom(ifname):
        raise RuntimeError("route lookup blew up")
    monkeypatch.setattr(cstate, "self_link_reason", boom)
    with caplog.at_level(logging.ERROR, logger="sentinel.provisioning.net"):
        reason = _backend().self_link_reason("wlan0")
    assert reason != ""                               # FAIL CLOSED — never permit on error
    assert "wlan0" in reason and "fail-closed" in reason
    assert any(r.levelno == logging.ERROR for r in caplog.records)


def test_self_link_guard_passes_the_answer_through(monkeypatch):
    monkeypatch.setattr(cstate, "self_link_reason",
                        lambda ifname, **kw: "" if ifname == "wlan1" else f"{ifname}: no")
    assert _backend().self_link_reason("wlan1") == ""
    assert _backend().self_link_reason("wlan0") == "wlan0: no"


# ── the uplink, as the kernel tells it ─────────────────────────────────────────
ROUTES = ["Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
          "wlan0\t000200C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0",      # its network
          "wlan0\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0"]


def test_default_route_is_the_one_with_the_lowest_metric(tmp_path):
    cable = ROUTES[2].replace("wlan0", "eth0").replace("600", "100")
    dead = ROUTES[2].replace("wlan0", "*").replace("0003", "0201").replace("600", "50")
    for lines, uplink in ((ROUTES, "wlan0"), (ROUTES + [cable, dead], "eth0"),
                          ([ROUTES[0], cable, *ROUTES[1:]], "eth0"),
                          (ROUTES[:2], ""), ([], "")):
        (tmp_path / "route").write_text("".join(ln + "\n" for ln in lines))
        assert N.default_route(tmp_path) == uplink
    with pytest.raises(OSError):
        N.default_route(tmp_path / "none")


def test_self_link_guard_does_not_depend_on_a_command_that_can_be_late(tmp_path, monkeypatch):
    """On a busy Pi `ip` can take too long, which must not look like "no default route"."""
    def late(args, **kw):
        raise subprocess.TimeoutExpired(args, 5)

    route = N.default_route
    monkeypatch.setattr(subprocess, "run", late)
    monkeypatch.setattr(N, "default_route", lambda: route(tmp_path))
    (tmp_path / "route").write_text("\n".join(ROUTES))
    assert "default route" in _backend().self_link_reason("wlan0")
    assert _backend().self_link_reason("wlan1") == ""
    (tmp_path / "route").unlink()                        # nobody knows
    assert "fail-closed" in _backend().self_link_reason("wlan1")


def test_self_link_guard_refuses_when_a_login_cannot_be_placed(monkeypatch):
    def fails(args, check=False, **kw):
        done = subprocess.CompletedProcess(args, 1, "", "")
        if check:
            done.check_returncode()
        return done

    monkeypatch.setattr(subprocess, "run", fails)
    monkeypatch.setattr(N, "default_route", lambda: "")
    monkeypatch.setattr(N, "ssh_session_ifaces", ssh_session_ifaces)
    monkeypatch.setattr(N, "ssh_session_ips", lambda: {"192.0.2.10"})
    assert "fail-closed" in _backend().self_link_reason("wlan1")
    monkeypatch.setattr(N, "ssh_session_ips", lambda: set())
    assert _backend().self_link_reason("wlan1") == ""


# ── what a hotspot's name server is told ───────────────────────────────────────
CAPTIVE = N.captive_dns_conf("10.42.0.1", "sentinel.local")


def test_captive_dns_conf_answers_every_name_and_ends_with_the_pis_own():
    assert [ln for ln in CAPTIVE.splitlines() if ln[0] != "#"] == [
        "address=/#/10.42.0.1", "address=/sentinel.local/10.42.0.1"]


class Starting(MockBackend):
    """Notes what lies in the directory when "up" begins, and when dnsmasq answers."""
    def look(self, what):
        self.calls.append((what, sorted(p.name for p in self.folder.iterdir())))

    def ap_up(self, settings):
        self.look("up")
        return super().ap_up(settings)

    def dns_ready(self, name, ip):
        self.look(f"{name} is {ip}")
        return True


@pytest.mark.parametrize("starts", [True, False])
def test_names_are_only_there_while_the_hotspot_starts(tmp_path, starts):
    be = Starting(ap_up_ok=starts)
    be.folder = tmp_path / "shared.d"
    be.folder.mkdir()
    (be.folder / "owner.conf").write_text("server=192.0.2.53\n")
    (be.folder / "sentinel-mgmt.conf").write_text("address=/box.local/10.42.1.1\n")   # old
    own = be.folder / "sentinel-captive.conf"
    assert N.start_hotspot(be, {"ap_ifname": "wlan1"}, own, CAPTIVE) is starts
    there = ["owner.conf", "sentinel-captive.conf"]
    assert be.calls == [("up", there), ("ap_up", "wlan1")] + [
        ("sentinel.local is 10.42.0.1", there)] * starts
    assert [p.name for p in be.folder.iterdir()] == ["owner.conf"]


def test_two_hotspots_do_not_start_at_the_same_time(tmp_path, monkeypatch):
    monkeypatch.setattr(N, "START_PATIENCE", 0)
    be = Starting()
    be.folder = tmp_path
    other = N._directory_lock(tmp_path)
    (tmp_path / "sentinel-mgmt.conf").write_text("address=/box.local/10.42.1.1\n")
    assert N.start_hotspot(be, {}, tmp_path / "sentinel-captive.conf", CAPTIVE) is False
    assert be.calls == [] and (tmp_path / "sentinel-mgmt.conf").exists()   # still being read
    os.close(other)
    assert N.start_hotspot(be, {}, tmp_path / "sentinel-captive.conf", CAPTIVE) is True


def test_hotspot_starts_also_when_its_names_cannot_be_written(tmp_path):
    (tmp_path / "file").write_text("")
    be = MockBackend()
    assert N.start_hotspot(be, {}, tmp_path / "file" / "sentinel-captive.conf", CAPTIVE)
    assert be.names() == ["ap_up"]


@pytest.fixture
def name_server():
    """Answers every question with the address in ``say``, and notes the names."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        server = type("Server", (), {"port": s.getsockname()[1], "say": None, "names": []})

        def serve():
            while server.port:
                try:
                    question, asker = s.recvfrom(512)
                except OSError:
                    return
                end = question.index(b"\0", 12) + 5
                server.names.append(question[12:end])
                if server.say:
                    s.sendto(question[:2] + struct.pack(">HHHHH", 0x8580, 1, 1, 0, 0)
                             + question[12:end] + struct.pack(">HHHIH", 0xC00C, 1, 1, 0, 4)
                             + socket.inet_aton(server.say), asker)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        yield server
        server.port = 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as last:
            last.sendto(bytes(17), s.getsockname())
        thread.join(5)


def test_name_server_is_ready_once_it_gives_the_hotspots_address(name_server):
    def ready():
        return N.dns_answers("sentinel.local", "127.0.0.1", name_server.port, timeout=0.2)

    assert ready() is False                              # no answer yet
    name_server.say = "192.0.2.1"
    assert ready() is False                              # what the other hotspot would say
    name_server.say = "127.0.0.1"
    assert ready() is True
    assert set(name_server.names) == {b"\x08sentinel\x05local\0\0\1\0\1"}      # type A, class IN


def test_waiting_for_the_name_server_ends(monkeypatch):
    be, answers, pauses = _backend(), [True, False, False], []
    be._sleep = pauses.append
    monkeypatch.setattr(N, "dns_answers", lambda name, ip: answers.pop())
    assert be.dns_ready("sentinel.local", "10.42.0.1") is True and len(pauses) == 2
    monkeypatch.setattr(N, "dns_answers", lambda name, ip: False)
    assert be.dns_ready("sentinel.local", "10.42.0.1") is False and sum(pauses) <= 10


# ── who may reach a hotspot ────────────────────────────────────────────────────
@pytest.mark.parametrize("share", [False, True])
def test_only_the_hotspots_own_clients_reach_its_address(share):
    rules = N.nft_ruleset("sentinel_mgmt_ap", "wlan1", "10.42.7.1", share)
    others = 'ip daddr 10.42.7.1 iifname != { "wlan1", "lo" }'
    assert f"{others} meta l4proto tcp reject with tcp reset\n" in rules
    assert f"{others} reject\n" in rules and "hook input" in rules
    # and they reach the box there only, not the dashboard at its address in another network
    assert 'iifname "wlan1" ip daddr != 10.42.7.1 meta l4proto tcp reject' in rules
    limited = 'iifname "wlan1" drop' in rules and 'oifname "wlan1" drop' in rules
    assert limited is not share and ("hook forward" in rules) is not share
    assert "policy drop" not in rules                    # nothing else on the Pi is affected


@pytest.mark.parametrize("ifname,ip", [('x" accept; flush ruleset #', "10.42.1.1"),
                                       ("wlan1", "10.42.1.1 accept #"), ("wlan1", "")])
def test_nothing_else_gets_into_the_rules(ifname, ip):
    be = _backend()
    be._nft = None                                       # must not be reached
    assert be.set_limits(ifname, ip, False) is False
    with pytest.raises(ValueError):
        N.nft_ruleset("sentinel_mgmt_ap", ifname, ip, False)


def test_each_hotspot_has_a_table_of_its_own():
    tables = set()
    for be in (_backend(), MgmtApBackend(lambda: {})):
        run = []
        be._nft = lambda args, text="": run.append((args, text)) or True
        assert be.set_limits("wlan1", "10.42.1.1", True) and be.lift_limits()
        (load, rules), (delete, _) = run
        assert load == ["-f", "-"] and delete[:3] == ["delete", "table", "inet"]
        assert rules.splitlines()[:3] == [f"table inet {delete[3]}",         # replaces its own
                                          f"delete table inet {delete[3]}",
                                          f"table inet {delete[3]} {{"]
        tables.add(delete[3])
    assert len(tables) == 2


@pytest.mark.parametrize("backend,unit,snippet", [
    (N.NmcliBackend, "sentinel-provisioning.service", N.CAPTIVE_DNS_PATH),
    (MgmtApBackend, "sentinel-mgmt-ap.service", MGMT_DNS_PATH)])
def test_systemd_tidies_up_after_a_killed_service(backend, unit, snippet):
    text = (Path(N.__file__).parents[1] / "deploy" / "systemd" / unit).read_text(encoding="utf-8")
    assert [ln for ln in text.splitlines() if ln.startswith("ExecStopPost=")] == [
        f"ExecStopPost=-/usr/bin/nmcli connection down {backend.CON_NAME}",
        f"ExecStopPost=-/usr/sbin/nft delete table inet {backend.NFT_TABLE}",
        f"ExecStopPost=-/bin/rm -f {snippet}"]


def test_captive_dns_conf_lets_no_other_directive_in():
    conf = N.captive_dns_conf("10.42.0.1\nserver=9.9.9.9", "x\naddn-hosts=/etc/shadow")
    lines = [ln for ln in conf.splitlines() if not ln.startswith("#")]
    assert len(lines) == 2 and all(ln.startswith("address=/") for ln in lines)
    assert "9.9.9.9" not in conf


def test_scan_keeps_the_spaces_of_a_name():
    assert N.parse_wifi_scan("Cafe :40:WPA2:")[0]["ssid"] == "Cafe "


# ── is this the internet? ──────────────────────────────────────────────────────
@pytest.mark.parametrize("url,status,verdict", [
    ("http://check.example/generate_204", 204, N.ONLINE),
    ("http://check.example/generate_204", 200, N.SIGN_IN),      # the network's own page
    ("http://check.example/generate_204", 302, N.SIGN_IN),
    ("http://check.example/generate_204", 511, N.SIGN_IN),
    ("http://check.example/generate_204", 503, N.NO_ANSWER),
    ("http://check.example/ok.txt", 200, N.ONLINE),             # another address: 2xx will do
    ("http://check.example/ok.txt", 302, N.SIGN_IN),
])
def test_probe_verdict(url, status, verdict):
    assert N.probe_verdict(url, status) == verdict


@pytest.fixture
def web():
    """A one-page web server on loopback; ``answer`` is (status, Location)."""
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            hits.append(self.path)
            status, where = srv.answer if self.path != "/landed" else (200, "")
            self.send_response(status)
            if where:
                self.send_header("Location", where)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    srv.base, srv.hits = f"http://127.0.0.1:{srv.server_port}", hits
    threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_probe_is_not_fooled_by_a_sign_in_page(web):
    web.answer = (204, "")
    assert N.run_probe(web.base + "/generate_204", 3) == N.ONLINE
    # redirect to a page that answers 200: that used to count as online
    web.answer = (302, web.base + "/landed")
    assert N.run_probe(web.base + "/generate_204", 3) == N.SIGN_IN
    assert "/landed" not in web.hits                            # not even fetched


@pytest.mark.parametrize("url, https, verdict, asked", [
    ("http://check.test/generate_204", N.ONLINE, N.ONLINE, 2),
    ("http://check.test/generate_204", N.SIGN_IN, N.SIGN_IN, 2),
    ("http://check.test/generate_204", N.NO_ANSWER, N.SIGN_IN, 2),     # a forged certificate
    ("http://check.test:8080/generate_204", N.ONLINE, N.SIGN_IN, 1),
    ("https://check.test/generate_204", N.SIGN_IN, N.SIGN_IN, 1)])
def test_a_network_that_only_diverts_plain_http_has_internet(monkeypatch, url, https, verdict,
                                                             asked):
    """It raised the setup hotspot again and again on a Pi that was online."""
    calls = []

    def fetch(address, timeout, ifname):
        calls.append((address, ifname))
        return N.SIGN_IN if len(calls) == 1 else https
    monkeypatch.setattr(N, "_fetch", fetch)
    assert N.run_probe(url, 3, "wlan0") == verdict and len(calls) == asked
    assert {i for _, i in calls} == {"wlan0"}
    assert asked == 1 or calls[1][0] == "https://check.test/generate_204"


def test_probe_follows_a_chosen_address_to_its_other_name(web):
    """example.org sends everybody on to www.example.org. That is internet: taking it for a
    sign-in page would call a working Pi offline."""
    web.answer = (301, f"http://localhost:{web.server_port}/landed")
    assert N.run_probe(web.base + "/", 3) == N.ONLINE and web.hits == ["/", "/landed"]


def test_probe_without_an_answer(web):
    web.answer = (500, "")
    assert N.run_probe(web.base + "/generate_204", 3) == N.NO_ANSWER
    assert N.run_probe("http://127.0.0.1:1/generate_204", 1) == N.NO_ANSWER


def test_probe_through_one_adapter(web):
    web.answer = (204, "")
    assert N.run_probe(web.base + "/generate_204", 3, "lo") == N.ONLINE
    web.hits.clear()                                            # never by another way instead
    assert N.run_probe(web.base + "/generate_204", 3, "wlan99") == N.NO_ANSWER
    assert web.hits == []


@pytest.mark.parametrize("ifname,hello", [("lo", b"\x16\x03"), ("wlan99", b"")])
def test_probe_through_one_adapter_with_https(ifname, hello):
    got = []
    with socket.create_server(("127.0.0.1", 0)) as srv:
        srv.settimeout(20)

        def answer():
            con, _ = srv.accept()
            with con:
                got.append(con.recv(2))

        t = threading.Thread(target=answer)
        t.start()
        url = f"https://127.0.0.1:{srv.getsockname()[1]}/generate_204"
        assert N.run_probe(url, 10, ifname) == N.NO_ANSWER
        if not hello:                                           # then this is the first to call
            socket.create_connection(srv.getsockname()).close()
        t.join()
    assert got == [hello]                                       # the start of a TLS greeting


def test_probe_checks_certificates_but_reads_them_once(monkeypatch):
    """It runs every few seconds, on a battery."""
    made = []
    real = ssl.create_default_context
    for name in ("create_default_context", "_create_default_https_context"):
        monkeypatch.setattr(ssl, name, lambda *a, **k: made.append(real(*a, **k)) or made[-1])
    N._tls.cache_clear()
    for url in ("http://127.0.0.1:1/generate_204", "https://127.0.0.1:1/generate_204"):
        for ifname in ("", "lo"):
            assert N.run_probe(url, 1, ifname) == N.NO_ANSWER
    assert len(made) == 1
    assert made[0].verify_mode == ssl.CERT_REQUIRED and made[0].check_hostname


# ── SSH logins as the kernel sees them ─────────────────────────────────────────
def test_ssh_sessions_are_read_from_the_kernel(tmp_path):
    head = "  sl  local_address rem_address   st tx_queue\n"
    (tmp_path / "tcp").write_text(
        head
        + "   0: 0A0200C0:0016 140200C0:C350 01 00000000:00000000\n"     # 192.0.2.10:22, live
        + "   1: 0B0200C0:0016 140200C0:C351 0A 00000000:00000000\n"     # only listening
        + "   2: 0C0200C0:01BB 140200C0:C352 01 00000000:00000000\n")    # not SSH
    (tmp_path / "tcp6").write_text(
        head + "   0: 0000000000000000FFFF00000D0200C0:0016 "
               "0000000000000000FFFF0000140200C0:C353 01 0:0\n")          # ::ffff:192.0.2.13
    assert N.ssh_session_ips(tmp_path) == {"192.0.2.10", "192.0.2.13"}


def test_traffic_is_what_programs_have_open_to_the_internet(tmp_path, monkeypatch):
    """8.8.8.8 and 2001:4860:4860::8888 stand for any public address."""
    lan, public = "0A0200C0:C001 140200C0:01BB", "0A0200C0:C002 08080808:01BB"
    six = "B80D0120000000000000000005000000:C003 60480120000060480000000088880000:01BB"
    (tmp_path / "tcp").write_text(f"head\n 0: {lan} 01 0:0\n 1: {public} 01 0:0\n"
                                  " 2: 0A0200C0:C004 08080404:01BB 06 0:0\n")   # closing
    (tmp_path / "tcp6").write_text(f"head\n 0: {six} 01 0:0\n")
    real = N.tcp_connections
    monkeypatch.setattr(N, "tcp_connections", lambda: real(tmp_path))
    monkeypatch.setattr(N, "_own_addresses", lambda: {"192.0.2.10": "wlan0",
                                                      "2001:db8::5": "eth0"})
    be = _backend()
    assert sorted(str(c[2]) for c in be.traffic()) == ["2001:4860:4860::8888", "8.8.8.8"]
    assert [str(c[2]) for c in be.traffic("wlan0")] == ["8.8.8.8"]
    assert be.traffic("wlan1") == set()
    monkeypatch.setattr(N, "tcp_connections", lambda: real(tmp_path / "none"))
    assert be.traffic() == set()


def test_self_link_guard_sees_ssh_without_the_environment(monkeypatch):
    monkeypatch.setattr(cstate, "self_link_reason", lambda ifname, **kw: "")
    monkeypatch.setattr(N, "ssh_session_ifaces", lambda: {"wlan1"})
    assert "SSH" in _backend().self_link_reason("wlan1")
    assert _backend().self_link_reason("wlan0") == ""


# ── what nmcli is asked to do (a recording stand-in, never the real one) ────────
class Nm(N.NmcliBackend):
    def __init__(self, *answers, settings=None):
        super().__init__(lambda: settings or {})
        self.asked, self.answers, self._sleep = [], list(answers), lambda s: None

    def _nmcli(self, args, timeout=20.0):
        self.asked.append(args)
        for want, rc, out in self.answers:
            if want in " ".join(args):
                return subprocess.CompletedProcess(args, rc, out, out if rc else "")
        return subprocess.CompletedProcess(args, 0, "", "")


def test_join_waits_until_the_network_is_seen():
    be = Nm(("wifi list", 0, "AT&T Wifi:70:WPA2:"))
    res = be.join("AT&T Wifi", "plum-tea-otter", "wlan0", 30)
    assert (res.rc, res.profile) == (0, "AT&T Wifi")
    assert "list" in be.asked[-2] and be.asked[-2][-2:] == ["--rescan", "yes"]
    assert be.asked[-1] == ["--wait", "30", "dev", "wifi", "connect", "AT&T Wifi", "ifname",
                            "wlan0", "name", "AT&T Wifi", "password", "plum-tea-otter"]


def test_hidden_join_asks_for_the_name():
    be = Nm()
    be.join("Quiet", "", "wlan0", 30, hidden=True)
    assert be.asked[-1] == ["--wait", "30", "dev", "wifi", "connect", "Quiet",
                            "ifname", "wlan0", "name", "Quiet", "hidden", "yes"]
    assert not any("list" in a for a in be.asked)


def test_join_never_writes_into_a_saved_profile():
    """nmcli reuses a profile that fits the network and stores the password just typed in
    it. With a name that is not taken it has to make a new one."""
    be = Nm(("-f NAME connection show", 0, "Home\nHome 2\nWired"), ("wifi connect", 4, "no"))
    res = be.join("Home", "a-typing-mistake", "wlan0", 5)
    assert res.rc == 4 and res.profile == "Home 3"
    assert be.asked[-1][be.asked[-1].index("name") + 1] == "Home 3"
    silent = Nm(("-f NAME connection show", 8, "not running"))    # cannot tell: do not try
    assert silent.join("Home", "a-typing-mistake", "wlan0", 5).rc != 0
    assert not any("connect" in a for a in silent.asked) and silent.profile_exists("Home")


def test_scan_tries_again_while_the_adapter_wakes_up():
    be = Nm()
    seen = iter(["", "", "Home:50:WPA2:"])
    be._nmcli = lambda args, timeout=20.0: subprocess.CompletedProcess(args, 0, next(seen), "")
    assert [n["ssid"] for n in be.scan("wlan0")] == ["Home"]


def test_passwords_stay_out_of_errors_and_log(caplog):
    be = Nm(("connection modify", 2, "Error: 'plum-tea-otter' is not a valid PSK."))
    with caplog.at_level(logging.DEBUG):
        assert be.ap_up({"ap_password": "plum-tea-otter"}) is False
    assert "not a valid PSK" in caplog.text and "plum-tea-otter" not in caplog.text
    be = Nm(("wifi connect", 4, "Error: bad 'plum-tea-otter'"))
    assert "plum-tea-otter" not in be.join("Home", "plum-tea-otter", "wlan0", 5).reason


def test_ap_down_and_ap_is_up_report_the_truth():
    down_fails = ("connection down", 10, "Error")
    assert Nm(down_fails, ("--active", 0, "sentinel-ap\nHome")).ap_down() is False
    assert Nm(down_fails, ("--active", 0, "Home")).ap_down() is True      # was not up
    assert Nm(("--active", 0, "Home")).ap_is_up() is False
    assert Nm(("--active", 0, "sentinel-ap")).ap_is_up() is True
    # NetworkManager does not answer: neither "it is down" nor a reason to raise it again
    silent = Nm(down_fails, ("--active", 8, "not running"))
    assert silent.ap_down() is False and silent.ap_is_up() is True


def test_links_of_the_pi_and_of_its_hotspots():
    status = ("DEVICE,TYPE,STATE,CON-UUID,CONNECTION device status", 0, "\n".join([
        "eth0:ethernet:connected:u-cable:Wired",
        "wlan0:wifi:connected:u-home:Home",
        "wlan1:wifi:connecting (getting IP configuration):u-lab:Lab",
        "wlan2:wifi:connected:u-ap:sentinel-mgmt-ap", "wlan3:wifi:disconnected::",
        "lo:loopback:connected (externally):u-lo:lo"]))
    be = Nm(status)
    assert be.client_link("wlan0") == "u-home" and be.client_link("wlan1") == "u-lab"
    assert be.client_link_reason("wlan0") and be.client_link_reason("wlan1")
    assert be.client_link("wlan2") == be.client_link("wlan3") == ""
    assert be.client_link_reason("wlan2") == "" and be.client_link_reason("wlan3") == ""
    assert be.links() == ["eth0", "wlan0"] and be.idle_wifi() == ["wlan3"]
    silent = Nm(("device status", 8, "not running"))
    assert silent.client_link_reason("wlan3") and silent.links() == []       # fail closed
    assert silent.idle_wifi() == []


@pytest.mark.parametrize("answer,clients", [
    ("Station 02:00:00:00:00:01 (on wlan1)\n\tinactive time:\t10 ms\n"
     "Station 02:00:00:00:00:02 (on wlan1)\n", 2), ("", 0),
    (subprocess.TimeoutExpired("iw", 5), 1), (FileNotFoundError("iw"), 0)])
def test_clients_of_a_hotspot(monkeypatch, answer, clients):
    def iw(args, **kw):
        if isinstance(answer, Exception):
            raise answer
        return subprocess.CompletedProcess(args, 0, answer, "")

    monkeypatch.setattr(subprocess, "run", iw)
    assert _backend().ap_clients("wlan1") == clients


def test_known_networks_best_first(monkeypatch):
    monkeypatch.setattr(N.iface_mod, "stable_mac", lambda ifname: "02:00:00:00:00:0a")
    rows = ["u-ap:802-11-wireless:no:0:9::sentinel-ap",
            "u-mgmt:802-11-wireless:yes:0:9:wlan2:sentinel-mgmt-ap",
            "u-wired:802-3-ethernet:yes:0:9:eth0:Wired",
            "u-manual:802-11-wireless:no:0:9::Never by itself",
            "u-old:802-11-wireless:yes:0:100::Old",
            "u-new:802-11-wireless:yes:0:200::New",
            "u-liked:802-11-wireless:yes:5:1::Liked",
            "u-other:802-11-wireless:yes:0:300:wlan3:Other",      # wlan3 is on it already
            "u-bound:802-11-wireless:yes:0:400::Bound",
            "u-chip:802-11-wireless:yes:0:90::Chip",
            "u-stick:802-11-wireless:yes:0:80::Stick",
            "u-share:802-11-wireless:yes:0:500::Share"]

    def profile(uuid, ssid, ifn="", mode="infrastructure", hidden="no", mac=""):
        return (f"connection show uuid {uuid}", 0,
                f"connection.interface-name:{ifn}\n802-11-wireless.ssid:{ssid}\n"
                f"802-11-wireless.mode:{mode}\n802-11-wireless.hidden:{hidden}\n"
                f"802-11-wireless.mac-address:{mac}")

    answers = [profile("u-old", "Old", hidden="yes"), profile("u-new", "New \\: 5G"),
               profile("u-liked", "Liked", ifn="wlan0"), profile("u-bound", "Bound", ifn="wlan1"),
               profile("u-chip", "Chip", mac="02\\:00\\:00\\:00\\:00\\:0A"),
               profile("u-stick", "Stick", mac="02\\:00\\:00\\:00\\:00\\:0B"),
               profile("u-share", "Share", mode="ap"), ("connection show", 0, "\n".join(rows))]
    assert Nm(*answers).known_networks("wlan0") == [
        {"uuid": "u-liked", "ssid": "Liked", "hidden": False, "bound": True},
        {"uuid": "u-new", "ssid": "New : 5G", "hidden": False, "bound": False},
        {"uuid": "u-old", "ssid": "Old", "hidden": True, "bound": False},
        {"uuid": "u-chip", "ssid": "Chip", "hidden": False, "bound": True}]     # by its address
    # "no answer" is not "none": a hotspot would then take the adapter one of them needs
    assert Nm(("connection show", 8, "not running")).known_networks("wlan0") is None
    assert Nm(("uuid u-new", 8, ""), *answers).known_networks("wlan0") is None


def test_a_known_network_is_asked_for_by_its_uuid_and_not_waited_for():
    be = Nm()
    assert be.connect("u-home", "wlan0") is True
    assert be.asked[-1] == ["--wait", "0", "connection", "up", "uuid", "u-home",
                            "ifname", "wlan0"]
    there = Nm(("device status", 0, "wlan0:wifi:connecting (prepare):u-home:Home"))
    assert there.connect("u-home", "wlan0") is True                # do not start it over
    assert len(there.asked) == 1
    assert Nm(("connection up", 4, "Error")).connect("u-home", "wlan0") is False


def test_the_latest_preferred_link_goes_first():
    be = Nm()
    assert be.prefer("wlan0") and be.prefer("eth0") and be.prefer("wlan0")
    metrics = [int(a[a.index("ipv4.route-metric") + 1]) for a in be.asked]
    assert metrics[0] > metrics[1] > metrics[2] > 0 and metrics[0] < 100      # cable: 100
    assert all(a[:2] == ["device", "modify"] for a in be.asked)     # never a saved profile


def test_profiles_are_named_and_not_read_as_keywords():
    be = Nm()
    be.delete_profile("path")
    assert be.asked == [["connection", "delete", "id", "path"]]


@pytest.mark.parametrize("nm,probe,online", [
    ("full", True, True), ("full", False, False), ("limited", True, True),
    ("portal", True, False), ("none", True, False)])
def test_online_needs_a_passing_probe(monkeypatch, nm, probe, online):
    be = Nm(("CONNECTIVITY", 0, nm))
    monkeypatch.setattr(be, "probe", lambda: probe)
    assert be.is_online() is online
