# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The box's own scans do not take its false doors for services of this box."""
from core.tripwire import settings, view
from plugins.blue.capture_tshark import CaptureTshark
from plugins.red import pd_scan
from plugins.red.recon_nmap import ReconNmap
from tests.blue import test_capture_tshark as recorded
from tests.red.test_recon_nmap import FakeHost, FakeScanner, make_ctx

from .test_view import running

BOX = "192.0.2.10"                          # as in ``running``


def _open(*ports):
    return {p: {"state": "open", "name": "x", "product": "", "version": ""} for p in ports}


def test_own_doors_are_the_open_ones_only(config):
    running(config)
    assert view.own_doors(config) == (BOX, {8080: "Camera page"})       # Telnet is "taken"
    settings.switch(config, False)
    assert view.own_doors(config) == ("", {})


def test_a_scan_of_the_box_itself_leaves_them_out(tmp_path):
    ctx = make_ctx(tmp_path, target=BOX)
    running(ctx.config)
    host = {"tcp": _open(22, 23, 8080, 8000),
            "hostscript": [{"id": "smb-os-discovery", "output": "OS: invented"}]}
    base = FakeScanner({h: FakeHost(protocols={"tcp": _open(8080)}) for h in (BOX, "192.0.2.11")})
    scanner = FakeScanner({h: FakeHost(protocols=host) for h in (BOX, "192.0.2.11")})
    own = ReconNmap()._collect(ctx, scanner, BOX, base)
    assert own["open_ports"] == [22, 23, 8000]           # 23 belongs to a real program
    assert not own["scripts"] and not any("8080" in str(f) for f in own["pending"])
    other = ReconNmap()._collect(ctx, scanner, "192.0.2.11", base)
    assert 8080 in other["open_ports"] and other["scripts"]


def test_nor_does_the_quick_port_search_of_the_web_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(pd_scan, "run_naabu", lambda host, config, should_stop: [8080, 8000])
    ctx = make_ctx(tmp_path, target=BOX)
    running(ctx.config)
    found = [pd_scan.make_service(BOX, 80), pd_scan.make_service("192.0.2.11", 80)]
    more = pd_scan.PdScan()._naabu_targets(ctx, found, lambda: False)
    assert {(s.host, s.port) for s in more} == {
        (BOX, 8000), ("192.0.2.11", 8000), ("192.0.2.11", 8080)}


def test_a_sign_in_at_a_false_door_is_no_password_in_the_open(tmp_path):
    pcap = tmp_path / "x.pcap"
    form = ("POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 22\r\nContent-Type: "
            "application/x-www-form-urlencoded\r\n\r\nuser=admin&password=ab")
    recorded._write(pcap, [
        *recorded._tcp_stream("192.0.2.30", 40001, BOX, 8080, [("c", form)]),
        *recorded._tcp_stream("192.0.2.31", 40002, "192.0.2.40", 8080, [("c", form)])])
    ctx = recorded.make_ctx(tmp_path)
    running(ctx.config)
    CaptureTshark().analyze(pcap, ctx)
    logins = [f for f in ctx.store.findings() if f.type == "cleartext_cred"]
    assert len(logins) == 1 and "192.0.2.31" in logins[0].evidence
