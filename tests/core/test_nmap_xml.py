# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/nmap_xml.py — the parts of nmap's XML that python-nmap throws away.

Every document here is synthetic (written in nmap 7.9x's XML dialect): three live
hosts, one that timed out, one that is down. No nmap, no network.
"""
from __future__ import annotations

import time

import pytest

from core import nmap_xml as nx
from core.nmap_xml import HostExtra, NmapRun, PortExtra, best_cpe

HEAD = '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.95 scan initiated as: nmap -sS -sV -O -oX - 10.0.0.0/29 -->
<nmaprun scanner="nmap" args="nmap -sS -sV -O -oX - 10.0.0.0/29" start="1766400000" version="7.95" xmloutputversion="1.05">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
<verbose level="0"/>
<debugging level="0"/>
<prescript><script id="broadcast-ping" output="&#xa;  IP: 10.0.0.9  MAC: 02:00:00:00:00:09&#xa;"/><script id="silent-one" output="  "/><script output="has no id"/></prescript>
<hosthint><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="10.0.0.99" addrtype="ipv4"/>
<address addr="02:00:00:00:00:99" addrtype="mac" vendor="Acme"/>
<hostnames>
</hostnames>
</hosthint>
'''

# A NAS-like host: several CPEs on one port, a TLS-wrapped service, a port nmap
# could only guess from its table, names of several kinds, OS classes, uptime.
HOST_A = '''<host starttime="1766400001" endtime="1766400031"><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="10.0.0.5" addrtype="ipv4"/>
<address addr="02:00:00:00:0a:05" addrtype="mac" vendor="Acme Devices"/>
<hostnames>
<hostname name="nas.lab.example" type="user"/>
<hostname name="nas.lab.example" type="PTR"/>
<hostname name="nas.lab.example" type="PTR"/>
<hostname name="storage.lab.example" type="PTR"/>
<hostname name="   " type="PTR"/>
</hostnames>
<ports><extraports state="closed" count="990">
<extrareasons reason="reset" count="990" proto="tcp" ports="1-21"/>
</extraports>
<extraports state="filtered" count="5"><extrareasons reason="no-response" count="5"/></extraports>
<extraports state="closed" count="1"/>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ssh" product="Dropbear sshd" version="2012.55" extrainfo="protocol 2.0" ostype="Linux" method="probed" conf="10"><cpe>cpe:/o:linux:linux_kernel</cpe><cpe>cpe:/a:matt_johnston:dropbear_ssh_server:2012.55</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="http" product="nginx" version="1.18.0" tunnel="ssl" hostname="nas.lab.example" devicetype="storage-misc" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service><script id="ssl-cert" output="Subject: commonName=nas.lab.example"/></port>
<port protocol="tcp" portid="6053"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="x11" method="table" conf="3"/></port>
<port protocol="tcp" portid="9999"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="abyss" servicefp="SF-Port9999-TCP:V=7.95%I=7%D=12/22%Time=0%P=aarch64" method="table" conf="3"/></port>
<port protocol="udp" portid="161"><state state="open|filtered" reason="no-response" reason_ttl="0"/><service name="snmp" method="table" conf="3"/></port>
<port protocol="tcp" portid="8080"><state state="closed" reason="reset" reason_ttl="64"/></port>
<port protocol="tcp" portid="not-a-port"><state state="open"/></port>
<port protocol="tcp"><state state="open"/></port>
</ports>
<os><portused state="open" proto="tcp" portid="22"/>
<osmatch name="Linux 5.4 - 5.15" accuracy="100" line="12345">
<osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="100"><cpe>cpe:/o:linux:linux_kernel:5</cpe></osclass>
<osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="4.X" accuracy="95"><cpe>cpe:/o:linux:linux_kernel:4</cpe><cpe>cpe:/o:linux:linux_kernel:5</cpe></osclass>
</osmatch>
<osmatch name="Android 11" accuracy="94" line="12346"><osclass type="phone" vendor="Google" osfamily="Android" osgen="11.X" accuracy="94"><cpe>cpe:/o:google:android:11</cpe></osclass></osmatch>
</os>
<uptime seconds="864000" lastboot="Sat Dec 12 10:00:00 2026"/>
<distance value="1"/>
<hostscript><script id="nbstat" output="NetBIOS name: NAS, NetBIOS user: &lt;unknown&gt;"/></hostscript>
<times srtt="1234" rttvar="567" to="100000"/>
</host>
'''

# nmap gave up on this one: its ports are simply absent from the document.
HOST_B = '''<host starttime="1766400001" endtime="1766400091" timedout="true"><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="02:00:00:00:0A:06" addrtype="mac"/>
<address addr="10.0.0.6" addrtype="ipv4"/>
<hostnames>
</hostnames>
<times srtt="1000" rttvar="5000" to="100000"/>
</host>
'''

# A routed host behind a firewall: alive (echo reply) but every port filtered.
HOST_C = '''<host starttime="1766400002" endtime="1766400012"><status state="up" reason="echo-reply" reason_ttl="63"/>
<address addr="10.0.0.7" addrtype="ipv4"/>
<hostnames><hostname name="printer.lab.example" type="PTR"/></hostnames>
<ports><extraports state="filtered" count="1000"><extrareasons reason="no-response" count="1000"/></extraports></ports>
<distance value="2"/>
</host>
'''

HOST_DOWN = '''<host><status state="down" reason="no-response" reason_ttl="0"/>
<address addr="10.0.0.3" addrtype="ipv4"/>
</host>
'''

TAIL = '''<postscript><script id="ssh-hostkey" output="&#xa;Possible duplicate hosts&#xa;"/></postscript>
<runstats><finished time="1766400100" timestr="Tue Dec 22 10:01:40 2026" summary="Nmap done" elapsed="99.87" exit="success"/><hosts up="3" down="5" total="8"/>
</runstats>
</nmaprun>
'''

HOSTS = (("10.0.0.5", HOST_A), ("10.0.0.6", HOST_B), ("10.0.0.7", HOST_C), ("10.0.0.3", HOST_DOWN))
FULL = HEAD + "".join(xml for _ip, xml in HOSTS) + TAIL


@pytest.fixture(scope="module")
def run() -> NmapRun:
    return nx.parse(FULL)


def _doc(*hosts: str, tail: str = TAIL) -> str:
    return HEAD + "".join(hosts) + tail


# --------------------------------------------------------------------------- #
# a complete run
# --------------------------------------------------------------------------- #
def test_run_level_facts(run):
    assert run.complete is True and run.error == ""
    assert run.elapsed_s == pytest.approx(99.87)
    assert run.args == "nmap -sS -sV -O -oX - 10.0.0.0/29"
    assert list(run.hosts) == ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.3"]   # document order
    # only scripts that have an id AND said something; output is trimmed
    assert run.prescripts == {"broadcast-ping": "IP: 10.0.0.9  MAC: 02:00:00:00:00:09"}
    assert run.postscripts == {"ssh-hostkey": "Possible duplicate hosts"}


def test_a_hosthint_is_not_a_scan_result(run):
    # nmap writes <hosthint> the moment an ARP reply arrives; it carries no ports
    assert "10.0.0.99" not in run.hosts
    assert "10.0.0.99" not in nx.parse(HEAD + HOST_A + "<host><status").hosts   # truncated too


def test_host_addresses_status_and_timing(run):
    a, b, c, down = (run.hosts[ip] for ip in ("10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.3"))
    assert (a.ip, a.status, a.reason) == ("10.0.0.5", "up", "arp-response")
    assert (a.mac, a.vendor) == ("02:00:00:00:0A:05", "Acme Devices")       # MAC upper-cased
    assert a.seconds == 30 and a.timedout is False
    # the MAC may come before the IP in the record; no vendor is ""
    assert (b.ip, b.mac, b.vendor) == ("10.0.0.6", "02:00:00:00:0A:06", "")
    assert (c.mac, c.vendor, c.reason, c.seconds) == ("", "", "echo-reply", 10)
    assert (down.status, down.reason, down.seconds) == ("down", "no-response", None)
    assert down.ports == {} and down.responded() is False


def test_every_hostname_is_kept_once_with_its_type(run):
    a = run.hosts["10.0.0.5"]
    assert a.hostnames == [("nas.lab.example", "user"), ("nas.lab.example", "PTR"),
                           ("storage.lab.example", "PTR")]
    assert run.hosts["10.0.0.7"].hostnames == [("printer.lab.example", "PTR")]
    assert run.hosts["10.0.0.6"].hostnames == []


def test_ports_are_keyed_by_protocol_and_number(run):
    ports = run.hosts["10.0.0.5"].ports
    # the two <port> elements without a usable portid are dropped, the rest kept
    assert set(ports) == {("tcp", 22), ("tcp", 443), ("tcp", 6053), ("tcp", 9999),
                          ("udp", 161), ("tcp", 8080)}
    assert all(isinstance(p, PortExtra) for p in ports.values())
    assert (ports[("tcp", 22)].state, ports[("tcp", 22)].reason) == ("open", "syn-ack")
    assert (ports[("tcp", 8080)].state, ports[("tcp", 8080)].reason) == ("closed", "reset")
    assert ports[("udp", 161)].state == "open|filtered"


def test_every_cpe_of_a_port_is_kept_in_order_without_duplicates(run):
    ssh = run.hosts["10.0.0.5"].ports[("tcp", 22)]
    # python-nmap keeps only the LAST one (here the OS CPE): the application CPE
    # the vulnerability matcher needs would be lost
    assert ssh.cpes == ["cpe:/o:linux:linux_kernel",
                        "cpe:/a:matt_johnston:dropbear_ssh_server:2012.55"]
    assert ssh.app_cpe == "cpe:/a:matt_johnston:dropbear_ssh_server:2012.55"
    assert run.hosts["10.0.0.5"].ports[("tcp", 443)].cpes == ["cpe:/a:igor_sysoev:nginx:1.18.0"]
    assert run.hosts["10.0.0.5"].ports[("tcp", 6053)].cpes == []
    assert run.hosts["10.0.0.5"].ports[("tcp", 6053)].app_cpe == ""


def test_service_attributes_python_nmap_drops(run):
    ports = run.hosts["10.0.0.5"].ports
    https, ssh, guess, closed = (ports[("tcp", 443)], ports[("tcp", 22)],
                                 ports[("tcp", 6053)], ports[("tcp", 8080)])
    assert (https.tunnel, https.hostname, https.devicetype) == ("ssl", "nas.lab.example",
                                                                 "storage-misc")
    assert (ssh.tunnel, ssh.ostype, ssh.hostname, ssh.devicetype) == ("", "Linux", "", "")
    # probed = -sV matched the service; table = a guess from the port number
    assert (ssh.method, ssh.conf) == ("probed", 10)
    assert (guess.method, guess.conf) == ("table", 3)
    assert guess.servicefp is False and ports[("tcp", 9999)].servicefp is True
    # a port with no <service> at all: every extra is empty, conf unknown (not 0)
    assert (closed.method, closed.conf, closed.tunnel, closed.cpes, closed.servicefp) \
        == ("", None, "", [], False)


def test_extraports_are_summed_per_state(run):
    assert run.hosts["10.0.0.5"].extraports == {"closed": 991, "filtered": 5}
    assert run.hosts["10.0.0.7"].extraports == {"filtered": 1000}
    assert run.hosts["10.0.0.6"].extraports == {}


def test_os_cpes_of_the_best_match_uptime_and_distance(run):
    a, c = run.hosts["10.0.0.5"], run.hosts["10.0.0.7"]
    assert a.os_cpes == ["cpe:/o:linux:linux_kernel:5", "cpe:/o:linux:linux_kernel:4"]
    assert (a.uptime_s, a.distance) == (864000, 1)
    assert (c.os_cpes, c.uptime_s, c.distance) == ([], None, 2)


def test_timed_out_host_is_flagged_and_listed(run):
    assert run.timed_out() == ["10.0.0.6"]
    b = run.hosts["10.0.0.6"]
    assert b.timedout is True and b.status == "up" and b.seconds == 90
    # its ports are ABSENT, not "nothing open": callers must look at timedout
    assert b.ports == {} and b.responded() is False
    assert NmapRun().timed_out() == []


@pytest.mark.parametrize("attr, expected", [
    ('timedout="true"', True), ('timedout="TRUE"', True), ('timedout="True"', True),
    ('timedout="false"', False), ('timedout=""', False), ('timedout="1"', False), ("", False)])
def test_timedout_attribute_values(attr, expected):
    host = (f'<host starttime="5" endtime="9" {attr}><status state="up" reason="arp-response"/>'
            '<address addr="10.0.0.8" addrtype="ipv4"/></host>')
    got = nx.parse(_doc(host))
    assert got.hosts["10.0.0.8"].timedout is expected
    assert got.timed_out() == (["10.0.0.8"] if expected else [])


def test_responded_means_an_open_port_or_a_reset(run):
    assert run.hosts["10.0.0.5"].responded() is True          # open ports + closed (reset)
    assert run.hosts["10.0.0.7"].responded() is False         # alive, but all 1000 filtered
    assert HostExtra().responded() is False
    assert HostExtra(ports={("tcp", 80): PortExtra(state="open")}).responded() is True
    assert HostExtra(ports={("tcp", 81): PortExtra(state="closed")}).responded() is True
    for silent in ("filtered", "open|filtered", "closed|filtered", "unknown", ""):
        assert HostExtra(ports={("udp", 161): PortExtra(state=silent)}).responded() is False, silent
    assert HostExtra(extraports={"closed": 1}).responded() is True
    assert HostExtra(extraports={"closed": 0, "filtered": 65535}).responded() is False
    assert HostExtra(extraports={"filtered": 1000}).responded() is False
    # "unfiltered" is what an ACK scan calls a port that sent a reset
    assert HostExtra(ports={("tcp", 80): PortExtra(state="unfiltered")}).responded() is True
    assert HostExtra(extraports={"unfiltered": 1000}).responded() is True


# --------------------------------------------------------------------------- #
# odd, partial and hostile hosts
# --------------------------------------------------------------------------- #
def test_ipv6_host_and_numeric_garbage_in_one_host():
    host = ('<host starttime="50" endtime="20"><status state="up" reason="nd-response"/>'
            '<address addr="fe80::200:ff:fe00:9" addrtype="ipv6"/>'
            '<ports><extraports state="closed" count="lots"/><extraports count="7"/>'
            '<port protocol="tcp" portid="80"><state state="open"/>'
            '<service name="http" conf="high"><cpe>  </cpe><cpe/></service></port></ports>'
            '<distance value="near"/><uptime seconds=""/></host>')
    hx = nx.parse(_doc(host)).hosts["fe80::200:ff:fe00:9"]
    assert hx.seconds is None                              # end before start: unknown, not -30
    assert hx.extraports == {"closed": 0}                  # unreadable count -> 0; no state -> skipped
    assert hx.responded() is True                          # (the open port)
    assert (hx.distance, hx.uptime_s) == (None, None)
    port = hx.ports[("tcp", 80)]
    assert port.conf is None and port.cpes == []           # blank <cpe> elements are not CPEs


def test_a_host_without_an_address_is_skipped_and_costs_nothing_else():
    nameless = '<host><status state="up" reason="arp-response"/><hostnames/></host>\n'
    mac_only = ('<host><status state="up"/><address addr="02:00:00:00:00:77" addrtype="mac"/>'
                '</host>\n')
    got = nx.parse(_doc(nameless, HOST_A, mac_only, HOST_C))
    assert list(got.hosts) == ["10.0.0.5", "10.0.0.7"] and got.complete is True


def test_first_ip_address_names_the_host():
    host = ('<host><status state="up"/><address addr="10.0.0.20" addrtype="ipv4"/>'
            '<address addr="10.0.0.21" addrtype="ipv4"/></host>')
    assert list(nx.parse(_doc(host)).hosts) == ["10.0.0.20"]


def test_a_complete_document_with_one_unparseable_host_keeps_the_others():
    # nmap escapes a control byte in a banner as a numeric character reference
    # that XML 1.0 forbids: the document as a whole is then not well-formed.
    poisoned = ('<host><status state="up"/><address addr="10.0.0.66" addrtype="ipv4"/>'
                '<ports><port protocol="tcp" portid="23"><state state="open"/>'
                '<service name="telnet" product="odd&#x1b;banner"/></port></ports></host>\n')
    got = nx.parse(_doc(HOST_A, poisoned, HOST_C))
    assert sorted(got.hosts) == ["10.0.0.5", "10.0.0.7"]
    assert got.hosts["10.0.0.5"].ports[("tcp", 22)].method == "probed"


# --------------------------------------------------------------------------- #
# a killed nmap: the document stops mid-way
# --------------------------------------------------------------------------- #
def test_truncated_mid_host_keeps_the_complete_hosts():
    cut = FULL[:FULL.index('<distance value="2"')]         # inside the third host
    got = nx.parse(cut)
    assert list(got.hosts) == ["10.0.0.5", "10.0.0.6"]
    assert got.complete is False and got.elapsed_s is None
    # what survived is parsed exactly as it would be in a complete run
    assert got.hosts["10.0.0.5"] == nx.parse(FULL).hosts["10.0.0.5"]
    assert got.timed_out() == ["10.0.0.6"]


@pytest.mark.parametrize("marker, kept", [
    ("<nmaprun", []),                                       # before the root element opens
    ('<address addr="10.0.0.5"', []),                       # inside the first host
    ('reason_ttl="64"/><service name="ssh"', []),           # ... in the middle of its ports
    ('<address addr="02:00:00:00:0A:06"', ["10.0.0.5"]),
    ('printer.lab.exam', ["10.0.0.5", "10.0.0.6"]),         # mid-attribute
    ("<postscript>", ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.3"]),
    ("</nmaprun>", ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.3"]),
])
def test_truncation_points(marker, kept):
    got = nx.parse(FULL[:FULL.index(marker) + len(marker) // 2])
    assert list(got.hosts) == kept
    assert got.complete is False


def test_every_possible_cut_point_is_survivable_and_never_invents_a_host():
    ends = {}                                                # ip -> offset just past its </host>
    pos = len(HEAD)
    for ip, xml in HOSTS:
        pos += len(xml)
        ends[ip] = pos - 1                                  # (each fixture ends "</host>\n")
    whole = FULL.rindex("</nmaprun>") + len("</nmaprun>")
    for cut in range(0, len(FULL) + 1, 3):
        got = nx.parse(FULL[:cut])
        assert list(got.hosts) == [ip for ip, _x in HOSTS if ends[ip] <= cut], cut
        assert got.complete is (cut >= whole), cut
    assert nx.parse(FULL[:whole]).complete is True


def test_truncated_bytes_are_handled_like_text():
    cut = FULL[:FULL.index('<distance value="2"')].encode("utf-8")
    for raw in (cut, bytearray(cut)):
        got = nx.parse(raw)
        assert list(got.hosts) == ["10.0.0.5", "10.0.0.6"] and got.complete is False


# --------------------------------------------------------------------------- #
# input types, garbage, size
# --------------------------------------------------------------------------- #
def test_bytes_input_gives_the_same_result_as_text(run):
    assert nx.parse(FULL.encode("utf-8")) == run
    assert nx.parse(bytearray(FULL.encode("utf-8"))) == run


def test_non_ascii_text_survives_and_invalid_utf8_does_not_raise():
    host = ('<host><status state="up"/><address addr="10.0.0.30" addrtype="ipv4"/>'
            '<address addr="02:00:00:00:00:30" addrtype="mac" vendor="Société Générique"/>'
            '<hostnames><hostname name="büro-drucker.lab.example" type="PTR"/></hostnames></host>')
    got = nx.parse(_doc(host).encode("utf-8"))
    assert got.hosts["10.0.0.30"].vendor == "Société Générique"
    assert got.hosts["10.0.0.30"].hostnames == [("büro-drucker.lab.example", "PTR")]
    # bytes that are not UTF-8 at all (a raw Latin-1 vendor string): replaced, kept
    raw = _doc(host).encode("utf-8").replace("Société".encode("utf-8"), b"Soci\xe9t\xe9")
    got = nx.parse(raw)
    assert got.complete is True and "10.0.0.30" in got.hosts
    assert got.hosts["10.0.0.30"].vendor.startswith("Soci")


def test_lone_surrogates_in_text_do_not_raise_and_do_not_cost_the_run():
    # text decoded with errors="surrogateescape" carries characters expat cannot
    # even be handed (UnicodeEncodeError, not a ParseError)
    dirty = FULL.replace("Acme Devices", "Acme \udcff\ud800 Devices")
    got = nx.parse(dirty)
    assert got.complete is True and list(got.hosts) == [ip for ip, _x in HOSTS]
    assert got.hosts["10.0.0.5"].vendor.startswith("Acme ")
    assert got.hosts["10.0.0.5"].ports[("tcp", 443)].tunnel == "ssl"
    cut = dirty[:dirty.index('<distance value="2"')]         # and through the salvage path
    assert list(nx.parse(cut).hosts) == ["10.0.0.5", "10.0.0.6"]


@pytest.mark.parametrize("garbage", [
    None, "", "   ", 0, 12345, 3.14, [], {}, ["<nmaprun>"], {"a": 1}, object(),
    b"", b"\x00\xff\xfe", "not xml at all", "<html><body>nope</body></html>",
    "<nmaprun", "<nmaprun>", "<nmaprun <<<>>> &&& ", "</nmaprun>", "<nmaprun>\x00</nmaprun>",
    "<nmaprun><host></nmaprun>", "<nmaprun><host><address/></host>",
    "<host><address addr='10.0.0.1' addrtype='ipv4'/></host>",   # hosts, but not an nmap run
    "<?xml version='1.0'?><nmaprun>" + "<a>" * 5000,
    "<nmaprun>" + "&" * 1000 + "</nmaprun>", "\ud800<nmaprun>", "<nmaprun>" + "\x1b" * 50,
])
def test_garbage_never_raises_and_yields_an_empty_run(garbage):
    got = nx.parse(garbage)
    assert isinstance(got, NmapRun)
    assert got.hosts == {} and got.timed_out() == []
    assert got.prescripts == {} and got.postscripts == {}


def test_a_run_without_runstats_is_not_complete():
    got = nx.parse(HEAD + HOST_A + "</nmaprun>")             # well-formed, but nmap never finished
    assert list(got.hosts) == ["10.0.0.5"] and got.complete is False and got.elapsed_s is None
    odd = nx.parse(_doc(HOST_A, tail='<runstats><finished elapsed="soon"/></runstats></nmaprun>'))
    assert odd.complete is True and odd.elapsed_s is None    # finished, duration unreadable


@pytest.mark.parametrize("attrs,error", [
    ('exit="error" errormsg="pcap_open_live failed"', "pcap_open_live failed"),
    ('exit="ERROR" errormsg="  out of sockets "', "out of sockets"),
    ('exit="error" errormsg=""', "nmap reported an error"), ('exit="error"', "nmap reported an error"),
    ('exit="success"', ""), ('exit=""', ""), ("", ""),
])
def test_a_run_nmap_quit_with_an_error_is_not_complete(attrs, error):
    # nmap closes its XML properly even on a fatal error; only this attribute tells
    got = nx.parse(_doc(HOST_A, HOST_C, tail=f'<runstats><finished elapsed="3.5" {attrs}/>'
                                             "</runstats></nmaprun>"))
    assert (got.error, got.complete) == (error, not error)
    assert list(got.hosts) == ["10.0.0.5", "10.0.0.7"] and got.elapsed_s == 3.5     # kept


def test_results_do_not_share_state():
    a, b = nx.parse(FULL), nx.parse(FULL)
    assert a == b and a.hosts is not b.hosts
    a.hosts["10.0.0.5"].ports.clear()
    a.hosts["10.0.0.5"].hostnames.append(("x", "user"))
    assert ("tcp", 22) in b.hosts["10.0.0.5"].ports and len(b.hosts["10.0.0.5"].hostnames) == 3
    assert nx.parse("").hosts is not nx.parse("").hosts      # no shared default containers
    assert PortExtra().cpes is not PortExtra().cpes


def _many_hosts(n: int) -> str:
    out = []
    for i in range(n):
        ip = f"10.{i // 62500}.{(i // 250) % 250}.{i % 250 + 1}"
        out.append(
            f'<host starttime="1" endtime="2"><status state="up" reason="arp-response"/>'
            f'<address addr="{ip}" addrtype="ipv4"/>'
            '<ports><extraports state="closed" count="997"/>'
            '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" '
            'method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:9.2</cpe></service></port>'
            '<port protocol="tcp" portid="80"><state state="open"/><service name="http" '
            'method="table" conf="3"/></port></ports></host>\n')
    return "".join(out)


def test_a_large_run_parses_completely_whole_and_truncated():
    n = 3000
    body = _many_hosts(n)
    t0 = time.process_time()
    whole = nx.parse(HEAD + body + TAIL)
    assert len(whole.hosts) == n and whole.complete is True
    assert all(h.ports[("tcp", 22)].app_cpe == "cpe:/a:openbsd:openssh:9.2"
               for h in whole.hosts.values())
    killed = nx.parse(HEAD + body + '<host starttime="1"><status state="up"/><addr')
    assert len(killed.hosts) == n and killed.complete is False
    assert set(killed.hosts) == set(whole.hosts)
    assert time.process_time() - t0 < 30.0                  # linear work, generous bound


# --------------------------------------------------------------------------- #
# best_cpe()
# --------------------------------------------------------------------------- #
def test_best_cpe_prefers_a_versioned_application():
    os_cpe, app, app_v = "cpe:/o:linux:linux_kernel", "cpe:/a:apache:http_server", \
        "cpe:/a:php:php:8.1.2"
    assert best_cpe([os_cpe, app, app_v]) == app_v          # versioned app, wherever it sits
    assert best_cpe([app_v, os_cpe, app]) == app_v
    assert best_cpe([os_cpe, app]) == app                   # else any application
    assert best_cpe(["cpe:/o:linux:linux_kernel:5.4", app]) == app   # an OS version does not count
    assert best_cpe([os_cpe, "cpe:/h:acme:router"]) == os_cpe        # else the first of any kind
    assert best_cpe([app_v, "cpe:/a:other:thing:2.0"]) == app_v      # ties: nmap's order


def test_best_cpe_placeholders_are_not_versions():
    assert best_cpe(["cpe:/a:x:y:*", "cpe:/a:x:y:-", "cpe:/a:x:y:", "cpe:/a:z:w:2"]) \
        == "cpe:/a:z:w:2"
    assert best_cpe(["cpe:/a:x:y:*", "cpe:/a:x:y:-"]) == "cpe:/a:x:y:*"


def test_best_cpe_reads_the_version_field_of_cpe_2_3_strings():
    bare = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
    dash = "cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*"
    versioned = "cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*"
    assert best_cpe([bare, versioned]) == versioned         # field 5 is the version, not field 4
    assert best_cpe([dash, versioned]) == versioned
    assert best_cpe([bare, "cpe:/a:php:php:8.1.2"]) == "cpe:/a:php:php:8.1.2"
    assert best_cpe([bare, dash]) == bare
    assert best_cpe(["cpe:2.3:o:linux:linux_kernel:5.4:*:*:*:*:*:*:*", bare]) == bare
    assert best_cpe(["cpe:2.3:a:x:y"]) == "cpe:2.3:a:x:y"   # too short to carry a version


def test_best_cpe_tolerates_junk():
    assert best_cpe(None) == "" and best_cpe([]) == "" and best_cpe(()) == ""
    assert best_cpe(["", None, "notacpe", 5, "CPE:/A:UPPER:CASE:1"]) == ""
    assert best_cpe(["", None, "notacpe", 5, "  cpe:/a:x:y:1.0  "]) == "cpe:/a:x:y:1.0"
    assert best_cpe(("cpe:/o:a:b", "cpe:/a:c:d:1")) == "cpe:/a:c:d:1"
    assert best_cpe(c for c in ["cpe:/o:a:b", "cpe:/a:c:d:1"]) == "cpe:/a:c:d:1"
    # python-nmap hands over ONE cpe as a bare string: it is one CPE, not characters
    assert best_cpe("cpe:/a:x:y:1.0") == "cpe:/a:x:y:1.0"
    assert best_cpe("garbage") == ""
    for not_iterable in (5, 1.5, object(), True):
        assert best_cpe(not_iterable) == ""


def test_app_cpe_is_best_cpe_of_the_ports_cpes():
    assert PortExtra(cpes=["cpe:/o:linux:linux_kernel", "cpe:/a:x:y:1"]).app_cpe == "cpe:/a:x:y:1"
    assert PortExtra(cpes=["cpe:/o:linux:linux_kernel"]).app_cpe == "cpe:/o:linux:linux_kernel"
    assert PortExtra().app_cpe == ""


# --------------------------------------------------------------------------- #
# from_scanner()
# --------------------------------------------------------------------------- #
class _Scanner:
    def __init__(self, raw):
        self._raw = raw

    def get_nmap_last_output(self):
        if isinstance(self._raw, Exception):
            raise self._raw
        return self._raw


def test_from_scanner_parses_the_scanners_raw_output(run):
    assert nx.from_scanner(_Scanner(FULL)) == run
    assert nx.from_scanner(_Scanner(FULL.encode("utf-8"))) == run


def test_from_scanner_without_raw_output_is_an_empty_run():
    # a test double (or anything else) that has no get_nmap_last_output at all
    for double in (object(), None, "a string", 42, {"scan": {}}):
        got = nx.from_scanner(double)
        assert isinstance(got, NmapRun) and got == NmapRun()
    assert nx.from_scanner(_Scanner(None)) == NmapRun()
    assert nx.from_scanner(_Scanner("")) == NmapRun()
    assert nx.from_scanner(_Scanner("PortScanner has not scanned yet")) == NmapRun()


def test_from_scanner_survives_a_getter_that_raises():
    for boom in (RuntimeError("no scan yet"), AttributeError("_nmap_last_output"),
                 KeyError("x"), OSError("gone"), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")):
        assert nx.from_scanner(_Scanner(boom)) == NmapRun()

    class NotCallable:
        get_nmap_last_output = "<nmaprun></nmaprun>"         # an attribute, not a method
    assert nx.from_scanner(NotCallable()) == NmapRun()
