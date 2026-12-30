# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a scan writes down about the ports that are not open any more: "closed" is an answer,
"filtered" is silence. The page Repairs rests its proofs on the difference."""
from __future__ import annotations

from core import nmap_xml
from tests.red.test_recon_v5 import _lan_hosts, _open, _run

XML = """<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap"><host><status state="up"/>
<address addr="10.0.0.10" addrtype="ipv4"/><ports>
<extraports state="closed" count="3"><extrareasons reason="reset" count="3" proto="tcp" ports="21,23-24"/></extraports>
<extraports state="filtered" count="1"><extrareasons reason="no-response" count="1" proto="tcp" ports="8080"/></extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/></port>
<port protocol="udp" portid="161"><state state="closed" reason="port-unreach"/></port></ports></host>
<runstats><finished elapsed="1" exit="success"/></runstats></nmaprun>"""
HOSTS = {"10.0.0.10": {"tcp": {22: _open("ssh", "OpenSSH", "9.2")}}}


def test_the_state_of_a_port_is_known_also_when_nmap_only_counted_it():
    host = nmap_xml.parse(XML).hosts["10.0.0.10"]
    assert [host.state_of(p) for p in (21, 22, 23, 24, 8080, 25)] \
        == ["closed", "open", "closed", "closed", "filtered", ""]
    assert host.state_of(161, "udp") == "closed" and host.state_of(161) == ""


def _scan(tmp_path, monkeypatch, **options):
    def prep(ctx, lan, net):
        net.raw["sweep"] = XML
    ctx, *_ = _run(tmp_path, monkeypatch, _lan_hosts(10), HOSTS, prep=prep, **options)
    return ctx.store.annotation("recon")["not_open"]


def test_a_short_list_of_ports_is_told_port_by_port(tmp_path, monkeypatch):
    said = _scan(tmp_path, monkeypatch, nmap_port_spec="22,23,8080,9999")
    assert said == {"10.0.0.10": {"23/tcp": "closed", "8080/tcp": "filtered"}}


def test_a_long_scan_tells_only_about_ports_that_were_open_before(tmp_path, monkeypatch):
    from plugins.red.recon_nmap import ReconNmap
    assert _scan(tmp_path, monkeypatch, nmap_top_ports=1000) == {}
    monkeypatch.setattr(ReconNmap, "_remembered_ports", lambda self: {"10.0.0.10": [22, 23]})
    assert _scan(tmp_path, monkeypatch, nmap_top_ports=1000) == {
        "10.0.0.10": {"23/tcp": "closed"}}
