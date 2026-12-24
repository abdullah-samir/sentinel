# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/identity.py — who is this host?

The script outputs below are synthetic, written in the format nmap's scripts
really produce (as python-nmap hands them over: the XML ``output`` attribute, no
"| " prefixes; ``as_nmap_prints`` spells non-ASCII text the way nmap does). Script
output is text a device on the network chose — so beside the happy paths this file
feeds the module garbage, hostile text and huge input.
"""
from __future__ import annotations

import copy
import json
import re
import time

import pytest

from core import identity as idn
from core.identity import KNOWN_SERVICES, identify, parse_dns_sd, parse_nbstat

RESULT_KEYS = {"hostname", "names", "device_type", "device_confidence", "device_reasoning",
               "os", "facts", "services"}
SERVICE_KEYS = {"service", "product", "version", "hint", "source"}

# --- nbstat (host script) ----------------------------------------------------
NBSTAT = ("NetBIOS name: LAB-PC-01, NetBIOS user: <unknown>, "
          "NetBIOS MAC: 02:00:00:00:00:21 (unknown)\n"
          "Names:\n"
          "  LAB-PC-01<00>        Flags: <unique><active>\n"
          "  LABGROUP<00>         Flags: <group><active>\n"
          "  LAB-PC-01<20>        Flags: <unique><active>\n"
          "  LABGROUP<1e>         Flags: <group><active>\n")

# --- dns-service-discovery (5353/udp): the _esphomelib._tcp record of an ESPHome
# node, as nmap prints it ("<port>/<proto> <service>" then the TXT keys) --------
DNS_SD_ESPHOME = ("\n"
                  "  80/tcp http\n"
                  "    Address=10.0.0.31 fe80::200:ff:fe00:31\n"
                  "  6053/tcp esphomelib\n"
                  "    friendly_name=Living Room Sensor\n"
                  "    version=2026.11.3\n"
                  "    mac=020000000031\n"
                  "    platform=ESP32\n"
                  "    board=esp32dev\n"
                  "    network=wifi\n"
                  "    api_encryption=Noise_NNpsk0_25519_ChaChaPoly_SHA256\n"
                  "    Address=10.0.0.31 fe80::200:ff:fe00:31\n")
DNS_SD_HA = ("\n"
             "  8123/tcp home-assistant\n"
             "    location_name=Lab Home\n"
             "    uuid=0123456789abcdef0123456789abcdef\n"
             "    version=2026.12.1\n"
             "    external_url=\n"
             "    internal_url=http://10.0.0.20:8123\n"
             "    base_url=http://10.0.0.20:8123\n"
             "    requires_api_password=True\n"
             "    Address=10.0.0.20\n")
DNS_SD_CAST = ("\n"
               "  8009/tcp googlecast\n"
               "    id=0123456789abcdef0123456789abcdef\n"
               "    md=Chromecast\n"
               "    fn=Living Room TV\n"
               "    rs=\n"
               "    Address=10.0.0.40\n")
DNS_SD_PRINTER = ("\n"
                  "  631/tcp ipp\n"
                  "    txtvers=1\n"
                  "    ty=Example LaserPrinter 400\n"
                  "    note=Office\n"
                  "    Address=10.0.0.50\n"
                  "  9100/tcp pdl-datastream\n"
                  "    ty=Example LaserPrinter 400 (raw)\n")
DNS_SD_TXT_ONLY = ("\n"                                   # no "port/proto name" header at all
                   "    friendly_name=Porch Light\n"
                   "    version=2026.10.0\n"
                   "    platform=ESP8266\n"
                   "    board=d1_mini\n"
                   "    Address=10.0.0.32\n")
# A service whose reply had no SRV record is headed by its bare record name, and
# _device-info._tcp always by a title of its own (nselib/dnssd.lua, decodeRecords).
DNS_SD_NO_SRV = ("\n"
                 "  80/tcp http\n"
                 "    Address=10.0.0.32\n"
                 "  _esphomelib._tcp.local\n"
                 "    friendly_name=Porch Light\n"
                 "    version=2026.10.0\n"
                 "    platform=ESP8266\n"
                 "    board=d1_mini\n"
                 "    Address=10.0.0.32\n"
                 "  Device Information\n"
                 "    model=Example-1\n")

# --- upnp-info (1900/udp) ----------------------------------------------------
UPNP_ROUTER = ("\n"
               "10.0.0.1\n"
               "    Server: Linux/3.10 UPnP/1.0 ExampleRouter/1.0\n"
               "    Location: http://10.0.0.1:1900/gatedesc.xml\n"
               "      Webserver: Linux/3.10 UPnP/1.0 ExampleRouter/1.0\n"
               "      Name: Example Wireless Router\n"
               "      Manufacturer: Example Networks\n"
               "      Model Descr: AC1200 Wireless Dual Band Router\n"
               "      Model Name: EX-R1200\n"
               "      Model Version: 2.0\n"
               "      Name: WAN Device\n"
               "      Manufacturer: Example Networks\n")
UPNP_TV = ("\n"
           "10.0.0.40\n"
           "    Server: Linux UPnP/1.0 ExampleTV/3.1\n"
           "    Location: http://10.0.0.40:8080/description.xml\n"
           "      Name: Den TV\n"
           "      Manufacturer: ExampleTV\n"
           "      Model Name: TV-55\n")

# --- snmp-sysdescr (161/udp) -------------------------------------------------
SNMP = ("Linux labswitch 4.19.0 #1 SMP armv7l\n"
        "  System uptime: 3d02h14m11.00s (26645100 timeticks)")

# --- ssl-cert ----------------------------------------------------------------
SSL_ANYDESK = ("Subject: commonName=AnyDesk Client\n"
               "Issuer: commonName=AnyDesk Client\n"
               "Public Key type: rsa\n"
               "Public Key bits: 2048\n"
               "Signature Algorithm: sha256WithRSAEncryption\n"
               "Not valid before: 2026-01-01T00:00:00\n"
               "Not valid after:  2076-01-01T00:00:00")
SSL_HOST = ("Subject: commonName=nas.lab.example/organizationName=Lab\n"
            "Subject Alternative Name: DNS:nas.lab.example, DNS:files.lab.example\n"
            "Issuer: commonName=Lab Root CA\n"
            "Public Key type: rsa\n"
            "Not valid before: 2026-01-01T00:00:00\n"
            "Not valid after:  2027-01-01T00:00:00")

# --- smb-os-discovery / rdp-ntlm-info ----------------------------------------
SMB_OS = ("\n"
          "  OS: Windows 10 Pro 19045 (Windows 10 Pro 6.3)\n"
          "  OS CPE: cpe:/o:microsoft:windows_10::-\n"
          "  Computer name: LAB-PC-01\n"
          "  NetBIOS computer name: LAB-PC-01\\x00\n"
          "  Workgroup: LABGROUP\\x00\n"
          "  System time: 2026-12-22T10:00:00+02:00\n")
RDP_NTLM = ("\n"
            "  Target_Name: LAB-PC-01\n"
            "  NetBIOS_Domain_Name: LAB-PC-01\n"
            "  NetBIOS_Computer_Name: LAB-PC-01\n"
            "  DNS_Domain_Name: lab-pc-01\n"
            "  DNS_Computer_Name: lab-pc-01.lab.example\n"
            "  Product_Version: 10.0.19041\n"
            "  System_Time: 2026-12-22T08:00:00+00:00")


def as_nmap_prints(text: str) -> str:
    """Script output the way nmap writes it, on screen and in its XML: every byte that is
    not printable ASCII, a tab or a newline becomes a literal ``\\xNN``."""
    return "".join(chr(b) if b in b"\t\n" or 0x20 <= b <= 0x7e else f"\\x{b:02X}"
                   for b in text.encode("utf-8"))


def guess(port: int, proto: str = "tcp", service: str = "unknown") -> dict:
    """A port nmap could only label from its port table (python-nmap + XML extras)."""
    return {"port": port, "proto": proto, "state": "open", "service": service,
            "product": "", "version": "", "extrainfo": "", "banner": "",
            "method": "table", "conf": 3}


def probed(port: int, service: str, product: str = "", proto: str = "tcp") -> dict:
    """A port -sV positively identified."""
    return {"port": port, "proto": proto, "state": "open", "service": service,
            "product": product, "version": "", "extrainfo": "", "banner": product,
            "method": "probed", "conf": 10}


def _assert_shape(res: dict) -> None:
    assert set(res) == RESULT_KEYS
    for key in ("hostname", "device_type", "device_confidence", "device_reasoning", "os"):
        assert isinstance(res[key], str), key
    assert res["device_confidence"] in ("", "low", "medium", "high")
    assert bool(res["device_type"]) == bool(res["device_confidence"]) == bool(res["device_reasoning"])
    assert isinstance(res["names"], list)
    for n in res["names"]:
        assert set(n) == {"name", "source"} and n["name"] and isinstance(n["name"], str)
        assert n["source"] in idn._NAME_RANK
    assert res["hostname"] == (res["names"][0]["name"] if res["names"] else "")
    assert isinstance(res["facts"], dict) and isinstance(res["services"], dict)
    for label, svc in res["services"].items():
        assert re.fullmatch(r"\d{1,5}/(tcp|udp)", label), label
        assert set(svc) == SERVICE_KEYS, label
        assert all(isinstance(v, str) for v in svc.values()), label
        assert svc["service"] and svc["source"] in ("mdns", "tls", "port-table")
        if svc["source"] == "port-table":
            assert svc["product"] == "" and svc["version"] == ""   # a guess invents nothing
    json.dumps(res)                                          # stored on the asset as JSON


# --------------------------------------------------------------------------- #
# parse_dns_sd()
# --------------------------------------------------------------------------- #
def test_parse_dns_sd_reads_service_blocks_and_their_txt_records():
    blocks = parse_dns_sd(DNS_SD_ESPHOME)
    assert [(b["port"], b["proto"], b["service"]) for b in blocks] == [
        (80, "tcp", "http"), (6053, "tcp", "esphomelib")]
    assert blocks[0]["txt"] == {}                           # Address= lines are not TXT keys
    assert blocks[1]["txt"] == {
        "friendly_name": "Living Room Sensor", "version": "2026.11.3", "mac": "020000000031",
        "platform": "ESP32", "board": "esp32dev", "network": "wifi",
        "api_encryption": "Noise_NNpsk0_25519_ChaChaPoly_SHA256"}
    assert all(set(b) == {"port", "proto", "service", "txt", "addresses"} for b in blocks)


def test_parse_dns_sd_tolerates_a_block_without_a_header():
    (blk,) = parse_dns_sd(DNS_SD_TXT_ONLY)
    assert (blk["port"], blk["proto"], blk["service"]) == (None, "", "")
    assert blk["txt"] == {"friendly_name": "Porch Light", "version": "2026.10.0",
                          "platform": "ESP8266", "board": "d1_mini"}
    # TXT keys that come before the first header do not leak into the block after it
    mixed = parse_dns_sd("  stray=1\n  22/tcp ssh\n    k=v\n")
    assert [(b["service"], b["txt"]) for b in mixed] == [("", {"stray": "1"}), ("ssh", {"k": "v"})]


def test_parse_dns_sd_reads_the_headers_of_services_without_a_port():
    # regression: these lines were skipped, and their TXT records went to the service above
    blocks = parse_dns_sd(DNS_SD_NO_SRV)
    assert [(b["port"], b["proto"], b["service"]) for b in blocks] == [
        (80, "tcp", "http"), (None, "tcp", "esphomelib"), (None, "tcp", "device-info")]
    assert [b["txt"] for b in blocks] == [
        {}, {"friendly_name": "Porch Light", "version": "2026.10.0", "platform": "ESP8266",
             "board": "d1_mini"}, {"model": "Example-1"}]
    (udp,) = parse_dns_sd("  _Sleep-Proxy._UDP.local\r\n    k=v\r\n")       # DNS ignores case
    assert (udp["port"], udp["proto"], udp["service"], udp["txt"]) == (
        None, "udp", "sleep-proxy", {"k": "v"})
    # a TXT record that only mentions such a name is still a TXT record
    for txt in ("alias=_http._tcp.local", "_http._tcp.local=x"):
        (blk,) = parse_dns_sd(f"  80/tcp http\n    {txt}\n")
        assert blk["service"] == "http" and blk["txt"] == dict([txt.split("=")])


def test_parse_dns_sd_details():
    out = ("  9/TCP Workstation\r\n"                          # case + CRLF line ends
           "    KEY=first\r\n"
           "    key=second\r\n"                              # first value wins
           "    url=http://10.0.0.9/a?b=c=d\r\n"             # only the first '=' splits
           "    empty=\r\n"
           "    Machine Name=two words in the key\r\n"       # not key=value: ignored
           "  this line is neither a header nor key=value\r\n"
           "  5353/udp   mdns  \r\n"
           "    fn=" + as_nmap_prints("Salon — télé 客厅 \U0001d518") + "\r\n")
    assert out.isascii()                                     # nmap prints nothing else
    a, b = parse_dns_sd(out)
    assert (a["port"], a["proto"], a["service"]) == (9, "tcp", "workstation")
    assert a["txt"] == {"key": "first", "url": "http://10.0.0.9/a?b=c=d", "empty": ""}
    assert (b["port"], b["proto"], b["service"]) == (5353, "udp", "mdns")
    assert b["txt"] == {"fn": "Salon — télé 客厅 \U0001d518"}


def test_parse_dns_sd_cleans_and_caps_txt_values():
    (blk,) = parse_dns_sd("80/tcp http\n  a=one\x1b[31m\x00two\x07\tthree\n  b=" + "x" * 5000 + "\n")
    assert blk["txt"]["a"] == "one[31mtwo three"            # control bytes gone, tab -> space
    assert blk["txt"]["b"] == "x" * 200
    for header in ("  80/tcp %s\n", "  _%s._tcp.local\n"):   # a DNS label has 63 characters
        (blk,) = parse_dns_sd(header % ("S" * 500))
        assert blk["service"] == "s" * 63


@pytest.mark.parametrize("junk", [None, "", "   \n\n", 0, 5, 1.5, b"6053/tcp esphomelib",
                                  ["6053/tcp esphomelib"], {"a": 1}, object(),
                                  "no structure here", "=====", "/tcp x", "99999999/tcp x",
                                  "80/sctp x", "80/tcp", "80/tcp two words"])
def test_parse_dns_sd_garbage_is_an_empty_list(junk):
    assert parse_dns_sd(junk) == []


# --------------------------------------------------------------------------- #
# parse_nbstat()
# --------------------------------------------------------------------------- #
def test_parse_nbstat_reads_the_computer_name_and_the_workgroup():
    assert parse_nbstat(NBSTAT) == {"name": "LAB-PC-01", "workgroup": "LABGROUP"}


def test_parse_nbstat_unknown_or_absent_values_are_empty():
    assert parse_nbstat("NetBIOS name: <unknown>, NetBIOS user: <unknown>") \
        == {"name": "", "workgroup": ""}
    assert parse_nbstat("Names:\n  LAB-PC-01<00>  Flags: <unique><active>\n") \
        == {"name": "", "workgroup": ""}                    # a <unique> <00> entry is no group
    assert parse_nbstat("Names:\n  LABGROUP<1e>  Flags: <group><active>\n")["workgroup"] == ""
    assert parse_nbstat("Names:\n  WG<00> Flags: <group><active>\n") \
        == {"name": "", "workgroup": "WG"}
    assert parse_nbstat("NetBIOS name: SOLO") == {"name": "SOLO", "workgroup": ""}


def test_parse_nbstat_takes_the_first_group_and_cleans_the_name():
    two = ("NetBIOS name: \x1b[31mEVIL\x07BOX\x1b[0m   , NetBIOS user: x\nNames:\n"
           "  FIRST<00>  Flags: <group><active>\n  SECOND<00>  Flags: <group><active>\n")
    got = parse_nbstat(two)
    assert got == {"name": "[31mEVILBOX[0m", "workgroup": "FIRST"}
    assert len(parse_nbstat("NetBIOS name: " + "N" * 500)["name"]) == 32


def test_parse_nbstat_blank_name_does_not_swallow_the_next_line():
    # regression: "NetBIOS name:" with nothing after it named the host "Names:"
    blank = "NetBIOS name: \nNames:\n  LABGROUP<00>  Flags: <group><active>\n"
    for out in (blank, blank.replace("\n", "\r\n"), blank.replace("name: ", "name:")):
        assert parse_nbstat(out) == {"name": "", "workgroup": "LABGROUP"}
        res = identify({"nbstat": out})
        assert res["names"] == [] and res["device_type"] == ""
    assert parse_nbstat("NetBIOS name: , NetBIOS user: x")["name"] == ""


def test_parse_nbstat_keeps_a_workgroup_name_with_spaces():
    # regression: Windows allows "HOME OFFICE"; it was dropped, or the NEXT group taken
    out = ("NetBIOS name: LAB-PC-01, NetBIOS user: <unknown>\nNames:\n"
           "  LAB-PC-01<00>        Flags: <unique><active>\n"
           "  HOME OFFICE<00>      Flags: <group><active>\n"
           "  OTHER<00>            Flags: <group><active>\n")
    assert parse_nbstat(out) == {"name": "LAB-PC-01", "workgroup": "HOME OFFICE"}


@pytest.mark.parametrize("junk", [None, "", 0, 12345, 1.5, b"NetBIOS name: X", ["x"], {}, object()])
def test_parse_nbstat_garbage_never_raises(junk):
    got = parse_nbstat(junk)
    assert set(got) == {"name", "workgroup"} and got["workgroup"] == ""
    assert isinstance(got["name"], str)


# --------------------------------------------------------------------------- #
# identify(): result shape
# --------------------------------------------------------------------------- #
def test_empty_input_returns_every_key_empty():
    for res in (identify({}), identify({}, []), identify(None, None, None, None),
                identify({}, (), "", ())):
        _assert_shape(res)
        assert res == {"hostname": "", "names": [], "device_type": "", "device_confidence": "",
                       "device_reasoning": "", "os": "", "facts": {}, "services": {}}


def test_rich_input_keeps_the_documented_shape():
    res = identify(
        {"dns-service-discovery (5353/udp)": DNS_SD_ESPHOME, "nbstat": NBSTAT,
         "upnp-info (1900/udp)": UPNP_ROUTER, "snmp-sysdescr (161/udp)": SNMP,
         "ssl-cert (7070/tcp)": SSL_ANYDESK, "ssl-cert (443/tcp)": SSL_HOST,
         "http-title (80/tcp)": "Home Assistant", "smb-os-discovery": SMB_OS,
         "rdp-ntlm-info (3389/tcp)": RDP_NTLM},
        [guess(6053, service="x11"), guess(1883), guess(7070, service="realserver"),
         probed(443, "http", "nginx"), guess(5353, "udp", "zeroconf")],
        vendor="Acme Devices", hostnames=["lab-pc-01.lab.example"])
    _assert_shape(res)
    assert {s["source"] for s in res["services"].values()} == {"mdns", "tls", "port-table"}
    assert {n["source"] for n in res["names"]} == {"mdns", "netbios", "dns", "upnp", "tls"}


def test_results_are_deterministic_and_inputs_are_not_mutated():
    scripts = {"dns-service-discovery (5353/udp)": DNS_SD_HA, "nbstat": NBSTAT}
    ports = [guess(8123, service="polipo"), guess(6053)]
    names = ["a.lab.example"]
    before = copy.deepcopy((scripts, ports, names))
    first = identify(scripts, ports, "Acme", names)
    assert identify(scripts, ports, "Acme", names) == first
    assert (scripts, ports, names) == before
    first["facts"]["x"] = 1
    first["names"].append({"name": "x", "source": "dns"})
    assert "x" not in identify(scripts, ports, "Acme", names)["facts"]       # no shared state


# --------------------------------------------------------------------------- #
# mDNS
# --------------------------------------------------------------------------- #
def test_esphome_node_is_named_typed_and_versioned_from_its_mdns_record():
    res = identify({"dns-service-discovery (5353/udp)": DNS_SD_ESPHOME},
                   [guess(6053, service="x11"), probed(80, "http")])
    assert res["hostname"] == "Living Room Sensor"
    assert res["names"] == [{"name": "Living Room Sensor", "source": "mdns"}]
    assert (res["device_type"], res["device_confidence"]) == ("IoT device (ESPHome)", "high")
    assert "mDNS" in res["device_reasoning"] and "ESP32 esp32dev" in res["device_reasoning"]
    assert res["os"] == "ESPHome 2026.11.3 (ESP32)"
    assert res["facts"]["esphome"] == {
        "friendly_name": "Living Room Sensor", "version": "2026.11.3", "platform": "ESP32",
        "board": "esp32dev", "network": "wifi",
        "api_encryption": "Noise_NNpsk0_25519_ChaChaPoly_SHA256"}
    assert res["facts"]["mdns_services"] == ["http", "esphomelib"]
    # the HOST said what 6053 is: the label carries a product and a version
    assert res["services"] == {"6053/tcp": {
        "service": "esphome-api", "product": "ESPHome", "version": "2026.11.3",
        "hint": "ESPHome native API", "source": "mdns"}}


def test_esphome_is_recognised_from_txt_records_alone():
    res = identify({"dns-service-discovery (5353/udp)": DNS_SD_TXT_ONLY}, [guess(6053)])
    assert res["device_type"] == "IoT device (ESPHome)" and res["device_confidence"] == "high"
    assert res["hostname"] == "Porch Light" and res["os"] == "ESPHome 2026.10.0 (ESP8266)"
    assert res["services"]["6053/tcp"]["source"] == "mdns"   # the API's default port
    assert "mdns_services" not in res["facts"]               # there was no service name
    # ... but a "platform" that is not an ESP chip is not ESPHome
    other = identify({"dns-service-discovery": "  platform=linux\n  board=generic\n"})
    assert other["device_type"] == "" and other["services"] == {}


def test_an_mdns_record_without_a_port_does_not_describe_the_service_above_it():
    # regression: the web server on port 80 was relabelled "ESPHome native API"
    res = identify({"dns-service-discovery (5353/udp)": DNS_SD_NO_SRV},
                   [probed(80, "http"), guess(6053, service="x11")], address="10.0.0.32")
    assert res["services"] == {"6053/tcp": {
        "service": "esphome-api", "product": "ESPHome", "version": "2026.10.0",
        "hint": "ESPHome native API", "source": "mdns"}}
    assert (res["device_type"], res["hostname"]) == ("IoT device (ESPHome)", "Porch Light")
    assert res["os"] == "ESPHome 2026.10.0 (ESP8266)"
    assert res["facts"]["mdns_services"] == ["http", "esphomelib", "device-info"]
    # the model is the device's own, not a detail of whichever service was listed last
    assert res["facts"]["model"] == "Example-1"


def test_home_assistant_is_identified_from_its_mdns_record():
    res = identify({"dns-service-discovery (5353/udp)": DNS_SD_HA}, [guess(8123, service="polipo")])
    assert res["names"] == [{"name": "Home Assistant (Lab Home)", "source": "mdns"}]
    assert (res["device_type"], res["device_confidence"]) == (
        "Home-automation hub (Home Assistant)", "high")
    assert res["facts"]["home_assistant"] == {
        "location_name": "Lab Home", "version": "2026.12.1",
        "internal_url": "http://10.0.0.20:8123", "base_url": "http://10.0.0.20:8123"}
    assert res["services"] == {"8123/tcp": {
        "service": "http", "product": "Home Assistant", "version": "2026.12.1",
        "hint": "Home Assistant", "source": "mdns"}}
    assert res["os"] == ""                                   # an application version is no OS


def test_generic_mdns_services_type_the_device_and_name_it():
    cast = identify({"dns-service-discovery (5353/udp)": DNS_SD_CAST})
    assert (cast["device_type"], cast["device_confidence"]) == ("Media device (Google Cast)", "high")
    assert "'googlecast'" in cast["device_reasoning"]
    assert cast["names"] == [{"name": "Living Room TV", "source": "mdns"}]
    assert cast["facts"]["model"] == "Chromecast" and cast["services"] == {}
    printer = identify({"dns-service-discovery (5353/udp)": DNS_SD_PRINTER})
    assert (printer["device_type"], printer["device_confidence"]) == ("Printer", "high")
    assert printer["facts"]["model"] == "Example LaserPrinter 400"       # the first model wins
    assert printer["names"] == []                            # a model is not a hostname
    assert printer["facts"]["mdns_services"] == ["ipp", "pdl-datastream"]


def test_the_strongest_mdns_service_decides_whatever_the_order():
    weak_first = "  22/tcp ssh\n  445/tcp smb\n  631/tcp ipp\n"
    strong_first = "  631/tcp ipp\n  445/tcp smb\n  22/tcp ssh\n"
    for out in (weak_first, strong_first):
        res = identify({"dns-service-discovery": out})
        # a machine with ssh and file sharing that offers a printer is a computer
        assert (res["device_type"], res["device_confidence"]) == (
            "Computer (shares a printer)", "low")
    real = identify({"dns-service-discovery": "  631/tcp ipp\n"}, [probed(9100, "jetdirect")])
    assert (real["device_type"], real["device_confidence"]) == ("Printer", "high")
    maybe = identify({"dns-service-discovery": "  631/tcp ipp\n"})
    assert (maybe["device_type"], maybe["device_confidence"]) == ("Printer", "medium")
    only_weak = identify({"dns-service-discovery": "  22/tcp ssh\n  9/tcp workstation\n"})
    assert only_weak["device_confidence"] == "low"
    assert only_weak["device_type"] == "Computer / server"   # the first of two equal answers
    assert identify({"dns-service-discovery": "  4242/tcp never-heard-of-it\n"})["device_type"] == ""


# --------------------------------------------------------------------------- #
# service labels: what the host said vs. a port-number guess
# --------------------------------------------------------------------------- #
def test_known_services_table_is_well_formed():
    assert KNOWN_SERVICES[("tcp", 6053)][0] == "esphome-api"
    assert KNOWN_SERVICES[("tcp", 1883)][0] == "mqtt"
    assert {KNOWN_SERVICES[("tcp", 8266)][0], KNOWN_SERVICES[("tcp", 3232)][0]} == {"esp-ota"}
    for (proto, port), (name, hint) in KNOWN_SERVICES.items():
        assert proto in ("tcp", "udp") and isinstance(port, int) and 1 <= port <= 65535
        assert re.fullmatch(r"[a-z0-9][a-z0-9-]*", name), name
        assert hint and hint == hint.strip()


@pytest.mark.parametrize("key", sorted(KNOWN_SERVICES))
def test_a_guessed_well_known_port_is_relabelled_without_inventing_a_product(key):
    proto, port = key
    name, hint = KNOWN_SERVICES[key]
    res = identify({}, [guess(port, proto, service="whatever-nmap-guessed")])
    assert res["services"] == {f"{port}/{proto}": {
        "service": name, "product": "", "version": "", "hint": hint, "source": "port-table"}}
    _assert_shape(res)


def test_port_table_relabel_is_per_protocol_and_only_for_known_ports():
    res = identify({}, [guess(6053, "udp"), guess(5353, "tcp"), guess(9999), guess(22, service="ssh")])
    assert res["services"] == {}                             # 6053/udp is not the ESPHome API
    assert identify({}, [guess(5353, "udp", "zeroconf")])["services"]["5353/udp"]["service"] == "mdns"
    # no protocol given means TCP
    assert "6053/tcp" in identify({}, [{"port": 6053}])["services"]
    assert "6053/tcp" in identify({}, [{"port": "6053", "proto": None}])["services"]


def test_a_port_nmap_positively_identified_is_never_relabelled():
    for port in (probed(8123, "http", "aiohttp"),            # -sV matched, with a product
                 probed(8123, "http"),                       # -sV matched, no product string
                 {"port": 8123, "proto": "tcp", "service": "http", "method": "probed"},
                 {"port": 8123, "proto": "tcp", "service": "http", "method": "probed", "conf": 3},
                 {"port": 8123, "proto": "tcp", "service": "http", "product": "nginx"},
                 {"port": 8123, "proto": "tcp", "service": "http", "conf": 10},
                 {"port": 8123, "proto": "tcp", "service": "http", "conf": "8"}):
        assert identify({}, [port])["services"] == {}, port
    for port in (guess(8123),                                # table guess
                 {"port": 8123, "proto": "tcp", "service": "polipo", "conf": 7},
                 {"port": 8123, "proto": "tcp", "service": "polipo", "conf": "low"},
                 {"port": 8123, "proto": "tcp", "service": "polipo", "product": "   "},
                 {"port": 8123, "proto": "tcp"}):            # python-nmap alone: nothing known
        assert identify({}, [port])["services"]["8123/tcp"]["source"] == "port-table", port


def test_what_the_host_said_beats_the_port_table():
    res = identify({"dns-service-discovery (5353/udp)": DNS_SD_ESPHOME + DNS_SD_HA},
                   [guess(6053, service="x11"), guess(8123, service="polipo"), guess(1883)])
    assert res["services"]["6053/tcp"]["source"] == "mdns"
    assert res["services"]["6053/tcp"]["product"] == "ESPHome"
    assert res["services"]["8123/tcp"]["source"] == "mdns"
    assert res["services"]["8123/tcp"]["product"] == "Home Assistant"
    assert res["services"]["1883/tcp"] == {"service": "mqtt", "product": "", "version": "",
                                           "hint": "MQTT broker", "source": "port-table"}


# --------------------------------------------------------------------------- #
# TLS / HTTP
# --------------------------------------------------------------------------- #
def test_anydesk_certificate_labels_the_remote_desktop_port():
    res = identify({"ssl-cert (7070/tcp)": SSL_ANYDESK},
                   [guess(7070, service="realserver"), guess(7680, service="pando-pub")])
    assert res["services"]["7070/tcp"] == {
        "service": "anydesk", "product": "AnyDesk", "version": "",
        "hint": "AnyDesk remote access", "source": "tls"}
    assert res["services"]["7680/tcp"]["source"] == "port-table"
    assert res["facts"]["remote_access"] == "AnyDesk"
    assert res["facts"]["tls_subjects"] == ["AnyDesk Client"]
    assert res["names"] == []                                # a product name is no hostname
    # as a host-level script there is no port to label, but the fact stands
    hostwide = identify({"ssl-cert": SSL_ANYDESK})
    assert hostwide["services"] == {} and hostwide["facts"]["remote_access"] == "AnyDesk"


def test_certificate_subject_is_weak_naming_evidence():
    res = identify({"ssl-cert (443/tcp)": SSL_HOST})
    assert res["names"] == [{"name": "nas.lab.example", "source": "tls"}]
    assert res["facts"]["tls_subjects"] == ["nas.lab.example"]
    assert res["device_type"] == "" and res["services"] == {}
    for cn in ("*.lab.example", "Lab Appliance", "localhost", "router", "-bad.lab.example",
               "a" * 70 + ".example"):
        out = f"Subject: commonName={cn}/organizationName=Lab\nIssuer: commonName=Lab Root CA"
        got = identify({"ssl-cert (443/tcp)": out})
        assert got["names"] == [], cn                        # not a plausible host name
        assert got["facts"]["tls_subjects"] == [idn.clean_text(cn, 80)]
    two = identify({"ssl-cert (443/tcp)": SSL_HOST, "ssl-cert (8443/tcp)": SSL_HOST,
                    "ssl-cert (993/tcp)": SSL_HOST.replace("nas.", "mail.")})
    assert two["facts"]["tls_subjects"] == ["nas.lab.example", "mail.lab.example"]


def test_the_issuer_of_a_certificate_never_names_the_host():
    # a subject without a commonName: the first commonName in the output is the CA's
    out = ("Subject: organizationName=Lab/countryName=XX\n"
           "Subject Alternative Name: DNS:nas.lab.example\n"
           "Issuer: commonName=ca.lab.example/organizationName=Lab PKI\n")
    res = identify({"ssl-cert (443/tcp)": out})
    assert res["names"] == [] and res["hostname"] == ""
    assert "tls_subjects" not in res["facts"]
    issuer_is_anydesk = ("Subject: commonName=files.lab.example\n"
                         "Issuer: commonName=AnyDesk Client\n")
    res = identify({"ssl-cert (7070/tcp)": issuer_is_anydesk}, [guess(7070)])
    assert res["services"] == {} and "remote_access" not in res["facts"]
    assert res["names"] == [{"name": "files.lab.example", "source": "tls"}]


def test_http_titles_are_context_and_can_reveal_home_assistant():
    res = identify({"http-title (8123/tcp)": "Home Assistant",
                    "http-title (80/tcp)": "\n  Printer Console \n second line",
                    "http-title (8080/tcp)": "Printer Console",
                    "http-title (81/tcp)": "Site doesn't have a title (text/html).",
                    "http-title (82/tcp)": "Did not follow redirect to https://10.0.0.5/",
                    "http-title (83/tcp)": "   "})
    assert res["facts"]["http_titles"] == ["Home Assistant", "Printer Console"]
    assert (res["device_type"], res["device_confidence"]) == (
        "Home-automation hub (Home Assistant)", "medium")
    assert res["names"] == []                                # a page title is not a hostname
    plain = identify({"http-title (80/tcp)": "Welcome"})
    assert plain["device_type"] == "" and plain["facts"] == {"http_titles": ["Welcome"]}
    assert identify({"http-title (80/tcp)": "x" * 400})["facts"]["http_titles"] == ["x" * 100]


# --------------------------------------------------------------------------- #
# Windows: NetBIOS / SMB / RDP
# --------------------------------------------------------------------------- #
def test_nbstat_names_a_host_and_means_windows_only_with_corroboration():
    # Samba, NAS boxes and printers answer NetBIOS too.
    alone = identify({"nbstat": NBSTAT})
    assert alone["hostname"] == "LAB-PC-01"
    assert (alone["device_type"], alone["device_confidence"]) == (
        "Computer or appliance (NetBIOS)", "low")
    samba = identify({"nbstat": NBSTAT}, [
        {"port": 445, "proto": "tcp", "service": "netbios-ssn", "product": "Samba smbd"},
        {"port": 3389, "proto": "tcp", "service": "ms-wbt-server", "product": "xrdp"}])
    assert "Windows" not in samba["device_type"]
    res = identify({"nbstat": NBSTAT}, [guess(135)])
    assert res["names"] == [{"name": "LAB-PC-01", "source": "netbios"}]
    assert (res["device_type"], res["device_confidence"]) == ("Windows computer", "medium")
    assert "LAB-PC-01" in res["device_reasoning"]
    assert res["facts"] == {"workgroup": "LABGROUP"} and res["os"] == ""
    silent = identify({"nbstat": "NetBIOS name: <unknown>, NetBIOS user: <unknown>"})
    assert silent["device_type"] == "" and silent["names"] == []


def test_smb_os_discovery_gives_the_edition_and_outranks_nbstat():
    res = identify({"smb-os-discovery": SMB_OS, "nbstat": NBSTAT})
    assert res["os"] == "Windows 10 Pro 19045 (Windows 10 Pro 6.3)"      # "OS:", not "OS CPE:"
    assert res["facts"]["smb_os"] == res["os"]
    assert (res["device_type"], res["device_confidence"]) == ("Windows computer", "high")
    assert "SMB reports" in res["device_reasoning"]
    assert res["names"] == [{"name": "LAB-PC-01", "source": "netbios"}]  # same name, said twice
    alone = identify({"smb-os-discovery": SMB_OS})
    assert alone["names"] == [{"name": "LAB-PC-01", "source": "smb"}]
    assert alone["facts"]["workgroup"] == "LABGROUP"         # nmap's literal "\x00" is dropped
    samba = identify({"smb-os-discovery": "\n  OS: Unix (Samba 4.17.12)\n"
                                          "  NetBIOS computer name: FILER\\x00\n"})
    assert samba["device_type"] == "File server (Samba)" and samba["hostname"] == "FILER"
    # Samba poses as Windows; its banner must not become the operating system
    disguised = identify({"smb-os-discovery": "\n  OS: Windows 6.1 (Samba 4.9.5-Debian)\n"})
    assert disguised["device_type"] == "File server (Samba)" and disguised["os"] == ""


@pytest.mark.parametrize("os_line", ["OS:  ()", "OS: Unknown", "OS:  (NQ 4.32)", "OS: - (-)", "OS:"])
def test_nmaps_placeholder_for_an_unstated_smb_os_is_no_os(os_line):
    # smb-os-discovery.nse prints "OS: <system> (<LAN manager>)": "OS:  ()" when the server
    # sent both strings empty, "OS: Unknown" when it sent neither.
    # regression: "()" replaced what nmap had fingerprinted, as did a sure "File server (SMB)"
    out = (f"\n  {os_line}\n  NetBIOS computer name: PRN-01\\x00\n"
           "  Workgroup: LABGROUP\\x00\n  System time: Unknown\n")
    res = identify({"smb-os-discovery": out})
    assert res["os"] == "" and res["device_type"] == ""
    assert res["names"] == [{"name": "PRN-01", "source": "smb"}]         # it did say that
    assert res["facts"] == {"workgroup": "LABGROUP"}
    # ... and what other evidence says still stands
    rdp = identify({"smb-os-discovery": out, "rdp-ntlm-info (3389/tcp)": RDP_NTLM})
    assert rdp["os"] == "Windows (build 10.0.19041)"
    samba = identify({"smb-os-discovery": out}, [probed(445, "netbios-ssn", "Samba smbd")])
    assert samba["device_type"] == "File server (Samba)" and samba["os"] == ""


def test_an_smb_server_that_is_not_windows_is_only_probably_a_file_server():
    # printers and scanners speak SMB as well: nmap's fingerprint of one must be able to win
    res = identify({"smb-os-discovery": "\n  OS: ExampleOS 4 (ExampleSMB 1.0)\n"})
    assert res["os"] == res["facts"]["smb_os"] == "ExampleOS 4 (ExampleSMB 1.0)"
    assert (res["device_type"], res["device_confidence"]) == ("File server (SMB)", "medium")


def test_samba_is_recognised_by_its_banner_not_by_the_name_of_a_workgroup():
    windows = SMB_OS.replace("LABGROUP", "SAMBA")
    res = identify({"smb-os-discovery": windows})
    assert res["device_type"] == "Windows computer" and res["facts"]["workgroup"] == "SAMBA"
    no_system = identify({"smb-os-discovery": "\n  OS:  (Samba 4.17.12)\n"})
    assert no_system["device_type"] == "File server (Samba)"
    assert no_system["os"] == "" and no_system["facts"] == {}


def test_the_edition_smb_states_beats_the_build_rdp_states():
    smb, rdp = ("smb-os-discovery", SMB_OS), ("rdp-ntlm-info (3389/tcp)", RDP_NTLM)
    for order in ((smb, rdp), (rdp, smb)):
        res = identify(dict(order))
        assert res["os"] == "Windows 10 Pro 19045 (Windows 10 Pro 6.3)"
        assert res["facts"]["windows_build"] == "10.0.19041"                 # kept, as a fact
        assert (res["device_type"], res["device_confidence"]) == ("Windows computer", "high")


@pytest.mark.parametrize("header", ["6053/tcp esphomelib", "_esphomelib._tcp.local"])
def test_records_an_mdns_proxy_gives_for_another_device_are_not_this_hosts(header):
    out = ("  80/tcp http\n    Address=10.0.0.9 fe80::1\n"
           f"  {header}\n    friendly_name=Somebody Else\n    Address=10.0.0.77\n")
    res = identify({"dns-service-discovery": out}, address="10.0.0.9")
    assert res["names"] == [] and res["device_type"] == "" and res["services"] == {}
    assert res["facts"]["mdns_proxy"] is True
    own = identify({"dns-service-discovery": out}, address="10.0.0.77")
    assert own["hostname"] == "Somebody Else" and "ESPHome" in own["device_type"]


@pytest.mark.parametrize("model,kind", [("MacBookPro18,1", "Apple computer"),
                                        ("AppleTV11,1", "Media device (Apple TV)"),
                                        ("iPhone15,2", "Apple mobile device")])
def test_an_apple_model_beats_the_airplay_service(model, kind):
    res = identify({"dns-service-discovery": f"  7000/tcp airplay\n    model={model}\n"})
    assert (res["device_type"], res["device_confidence"]) == (kind, "high")
    # nmap leaves the header out when the device does not repeat the question
    assert identify({"dns-service-discovery": f"    model={model}\n"})["device_type"] == kind


def test_a_samba_server_that_poses_as_a_mac_is_not_an_apple_computer():
    # "MacSamba" is the model Samba advertises to get an icon in the macOS Finder; its
    # administrator can put a real Mac's there. Apple's own always end in "<n>,<n>".
    out = ("  445/tcp smb\n    Address=10.0.0.60\n"
           "  Device Information\n    model=%s\n    Address=10.0.0.60\n")
    samba = [probed(445, "netbios-ssn", "Samba smbd")]
    for model, ports in (("MacSamba", samba), ("MacSamba", []), ("MacPro7,1", samba),
                         ("Macintosh", []), ("iMac", []), ("MacPro7,1@ECOLOR=226,226,224", [])):
        res = identify({"dns-service-discovery (5353/udp)": out % model}, ports)
        assert "Apple" not in res["device_type"], model
        assert res["facts"]["model"] == model                                # said, so kept
    mac = identify({"dns-service-discovery (5353/udp)": out % "MacPro7,1"})
    assert (mac["device_type"], mac["device_confidence"]) == ("Apple computer", "high")


def test_rdp_ntlm_info_gives_the_dns_name_and_the_build():
    res = identify({"rdp-ntlm-info (3389/tcp)": RDP_NTLM})
    assert res["names"] == [{"name": "lab-pc-01.lab.example", "source": "rdp"}]
    assert res["facts"]["windows_build"] == "10.0.19041"
    assert res["os"] == "Windows (build 10.0.19041)"
    assert (res["device_type"], res["device_confidence"]) == ("Windows computer", "high")
    # fallbacks, in order: DNS name, NetBIOS name, target name
    no_dns = RDP_NTLM.replace("  DNS_Computer_Name: lab-pc-01.lab.example\n", "")
    assert identify({"rdp-ntlm-info": no_dns})["hostname"] == "LAB-PC-01"
    only_target = "\n  Target_Name: KIOSK\n"
    got = identify({"rdp-ntlm-info": only_target})
    assert got["hostname"] == "KIOSK" and got["os"] == "" and got["device_type"] == ""


def test_an_empty_field_does_not_swallow_the_next_line():
    # "DNS_Computer_Name:" is blank: the name must come from the NEXT LABEL in the
    # preference list, never from whatever line follows the blank one
    out = ("\n  Target_Name: KIOSK\n  DNS_Computer_Name: \n  Product_Version: 10.0.19041\n"
           "  NetBIOS_Computer_Name: KIOSK-NB\n")
    res = identify({"rdp-ntlm-info (3389/tcp)": out})
    assert res["names"] == [{"name": "KIOSK-NB", "source": "rdp"}]
    assert res["facts"]["windows_build"] == "10.0.19041"
    upnp = ("\n10.0.0.1\n    Server: Linux UPnP/1.0 Thing/1.0\n      Name: \n"
            "      Manufacturer: Example Networks\n      Model Name:\n      Model Version: 7\n")
    res = identify({"upnp-info (1900/udp)": upnp})
    assert res["names"] == []                                # not "Manufacturer: Example Networks"
    assert res["facts"]["upnp_model"] == "Example Networks 7"


def test_field_labels_match_whole_labels_case_insensitively():
    out = ("\n  os cpe: cpe:/o:x:y\n  OS : Windows 11\n  model NAME: EX-1\n  Name: Box\n"
           "  Names: plural\n  Nameless\n")
    assert idn._field(out, "OS") == "Windows 11"             # not the "os cpe" line
    assert idn._field(out, "Name") == "Box"                  # not "model NAME", not "Names"
    assert idn._field(out, "Model Name") == "EX-1"
    assert idn._field(out, "Missing", "name") == "Box"       # labels are tried in order
    assert idn._field(out, "Missing") == "" and idn._field("", "OS") == ""
    assert idn._field(None, "OS") == "" and idn._field(12345, "OS") == ""
    # nmap's normal-output prefixes are tolerated too
    assert idn._field("|   OS: Windows 10\n|_  System time: late", "System time") == "late"


# --------------------------------------------------------------------------- #
# UPnP / SNMP
# --------------------------------------------------------------------------- #
def test_upnp_gateway_is_a_router_with_its_model_and_name():
    res = identify({"upnp-info (1900/udp)": UPNP_ROUTER})
    assert (res["device_type"], res["device_confidence"]) == ("Router / gateway", "high")
    assert "Example Networks EX-R1200 2.0" in res["device_reasoning"]
    assert res["facts"] == {"upnp_server": "Linux/3.10 UPnP/1.0 ExampleRouter/1.0",
                            "upnp_model": "Example Networks EX-R1200 2.0"}
    assert res["names"] == [{"name": "Example Wireless Router", "source": "upnp"}]  # root device
    by_description = UPNP_TV.replace("Model Name: TV-55", "Model Name: Travel Router 3")
    assert identify({"upnp-info": by_description})["device_type"] == "Router / gateway"
    by_urn = UPNP_TV + "      urn:schemas-upnp-org:device:InternetGatewayDevice:1\n"
    assert identify({"upnp-info": by_urn})["device_type"] == "Router / gateway"


def test_other_upnp_devices_are_only_weakly_typed():
    res = identify({"upnp-info (1900/udp)": UPNP_TV})
    assert (res["device_type"], res["device_confidence"]) == ("UPnP device", "low")
    assert "ExampleTV/3.1" in res["device_reasoning"]
    assert res["facts"]["upnp_model"] == "ExampleTV TV-55"
    assert res["hostname"] == "Den TV"
    nothing = identify({"upnp-info (1900/udp)": "\n10.0.0.40\n    Location: http://10.0.0.40/d.xml\n"})
    assert nothing["device_type"] == "" and nothing["facts"] == {}


def test_snmp_sysdescr_is_kept_as_a_fact():
    res = identify({"snmp-sysdescr (161/udp)": SNMP, "snmp-info (161/udp)": "\n  enterprise: x\n"})
    assert res["facts"] == {"snmp_sysdescr": "Linux labswitch 4.19.0 #1 SMP armv7l"}
    assert res["names"] == [] and res["device_type"] == ""
    long = identify({"snmp-sysdescr": "\n\n   " + "d" * 900 + "\nsecond"})
    assert long["facts"]["snmp_sysdescr"] == "d" * 200


# --------------------------------------------------------------------------- #
# names, confidence, port-only heuristics
# --------------------------------------------------------------------------- #
def test_names_are_ranked_by_how_directly_the_host_said_them():
    res = identify(
        {"ssl-cert (443/tcp)": "Subject: commonName=tls-name.lab.example\n",
         "upnp-info (1900/udp)": "\n    Server: x\n      Name: Upnp Name\n",
         "rdp-ntlm-info (3389/tcp)": "\n  DNS_Computer_Name: rdp-name.lab.example\n",
         "smb-os-discovery": "\n  Computer name: SMB-NAME\n",
         "nbstat": "NetBIOS name: NB-NAME, NetBIOS user: <unknown>",
         "dns-service-discovery (5353/udp)": "  8009/tcp googlecast\n    fn=Mdns Name\n"},
        hostnames=["dns-name.lab.example"])
    assert [(n["source"], n["name"]) for n in res["names"]] == [
        ("mdns", "Mdns Name"), ("netbios", "NB-NAME"), ("smb", "SMB-NAME"),
        ("rdp", "rdp-name.lab.example"), ("dns", "dns-name.lab.example"),
        ("upnp", "Upnp Name"), ("tls", "tls-name.lab.example")]
    assert res["hostname"] == "Mdns Name"


def test_names_are_deduplicated_ignoring_case_and_junk_names_are_dropped():
    res = identify({"nbstat": "NetBIOS name: LAB-PC-01, x", "smb-os-discovery": "\n  Computer name: lab-pc-01\n"},
                   hostnames=["Lab-PC-01", "lab-pc-01", "other.lab.example", "other.lab.example"])
    assert res["names"] == [{"name": "Lab-PC-01", "source": "dns"},
                            {"name": "other.lab.example", "source": "dns"}]
    for junk in ("", "   ", "localhost", "LOCALHOST", "unknown", "<unknown>", "None", "null"):
        assert identify({}, hostnames=[junk])["names"] == [], junk
    long = identify({}, hostnames=["h" * 300, "tab\tand\nnewline", "esc\x1b[0m\x00ape"])
    assert [n["name"] for n in long["names"]] == ["h" * 80, "tab and newline", "esc[0mape"]


def test_a_stronger_answer_replaces_a_weaker_one_never_the_reverse():
    weak_then_strong = identify({"nbstat": NBSTAT, "rdp-ntlm-info (3389/tcp)": RDP_NTLM})
    assert weak_then_strong["device_confidence"] == "high"
    assert "Remote Desktop" in weak_then_strong["device_reasoning"]
    # an ESPHome node whose web page happens to say "Home Assistant" stays an ESPHome node
    res = identify({"dns-service-discovery (5353/udp)": DNS_SD_ESPHOME,
                    "http-title (80/tcp)": "Home Assistant", "nbstat": NBSTAT})
    assert (res["device_type"], res["device_confidence"]) == ("IoT device (ESPHome)", "high")
    # two equally strong answers: the first evidence examined (mDNS) is kept
    res = identify({"smb-os-discovery": SMB_OS, "dns-service-discovery (5353/udp)": DNS_SD_CAST})
    assert res["device_type"] == "Media device (Google Cast)"


def test_open_ports_alone_can_suggest_esphome_or_home_assistant():
    esp8266 = identify({}, [guess(6053), guess(8266)])
    assert (esp8266["device_type"], esp8266["device_confidence"]) == ("IoT device (ESPHome)", "medium")
    assert "ESP8266" in esp8266["device_reasoning"]
    esp32 = identify({}, [probed(6053, "esphome"), probed(3232, "ota")])       # labels do not matter
    assert esp32["device_type"] == "IoT device (ESPHome)" and "ESP32" in esp32["device_reasoning"]
    hub = identify({}, [guess(8123), guess(4357)])
    assert (hub["device_type"], hub["device_confidence"]) == (
        "Home-automation hub (Home Assistant)", "medium")
    for not_enough in ([guess(6053)], [guess(8266), guess(3232)], [guess(8123)], [guess(4357)],
                       [guess(6053, "udp"), guess(8266, "udp")], []):
        assert identify({}, not_enough)["device_type"] == "", not_enough
    # a port pair never overrides something the host actually said
    said = identify({"nbstat": NBSTAT}, [guess(6053), guess(8266), guess(135)])
    assert said["device_type"] == "Windows computer"


# --------------------------------------------------------------------------- #
# text that is not ASCII: nmap prints it as \xNN
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", ["Sam’s TV", "Küche", "Salon — télé", "Łazienka", "تلفاز",
                                  "客厅 灯", "\U0001d518 TV", "’", "50% \\ off’"])
def test_a_name_that_is_not_ascii_is_read_back_from_nmaps_escapes(name):
    # regression: the asset was called "Sam\xE2\x80\x99s TV"
    assert as_nmap_prints(name).isascii() and "\\x" in as_nmap_prints(name)
    for sid, out, source in (
            ("dns-service-discovery (5353/udp)", f"\n  8009/tcp googlecast\n    fn={name}\n", "mdns"),
            ("nbstat", f"NetBIOS name: {name}, NetBIOS user: <unknown>", "netbios"),
            ("smb-os-discovery", f"\n  Computer name: {name}\n", "smb"),
            ("rdp-ntlm-info (3389/tcp)", f"\n  DNS_Computer_Name: {name}", "rdp"),
            ("upnp-info (1900/udp)", f"\n    Server: x\n      Name: {name}\n", "upnp")):
        res = identify({sid: as_nmap_prints(out)})
        assert res["names"] == [{"name": name, "source": source}]
    res = identify({"http-title (80/tcp)": as_nmap_prints(name),
                    "ssl-cert (443/tcp)": as_nmap_prints(f"Subject: commonName={name}/countryName=XX\n"),
                    "snmp-sysdescr (161/udp)": as_nmap_prints(f"{name}\r\nsecond line\r\n")})
    assert res["facts"] == {"http_titles": [name], "tls_subjects": [name], "snmp_sysdescr": name}


def test_escapes_that_are_not_utf8_stay_visible():
    def title(text):
        return identify({"http-title (80/tcp)": text})["facts"]["http_titles"][0]
    assert title(r"K\x9ACHE") == r"K\x9aCHE"                 # a DOS code page: no telling which
    assert title(r"Caf\xC3\xA9 \xFF") == r"Café \xff"        # only the byte that is wrong
    assert title(r"\xE5\xAE\xA2\xE5\x8E") == r"客\xe5\x8e"   # cut off inside a character
    assert title(r"\x9A") == title(title(r"\x9A"))          # cleaning twice changes nothing
    # nmap never escapes a printable character: this is the page's own text
    for own in (r"C:\x41\xZZ", r"\x5C\x20", r"100\xe2", r"\x", "\\"):
        assert title(own) == own


def test_control_characters_are_dropped_in_their_escaped_form_too():
    res = identify({"nbstat": r"NetBIOS name: \x1B[31mNB\x07\x00\x7F, NetBIOS user: x",
                    "http-title (80/tcp)": r"two\x0D\x0Alines\xC2\xA0here\x00"})
    assert res["names"] == [{"name": "[31mNB", "source": "netbios"}]
    assert res["facts"]["http_titles"] == ["two lines here"]
    # the limits count characters, not the four that nmap spends on each byte
    long = identify({"nbstat": as_nmap_prints("NetBIOS name: " + "é" * 15 + ", x"),
                     "http-title (80/tcp)": as_nmap_prints("客" * 150)})
    assert long["hostname"] == "é" * 15 and long["facts"]["http_titles"] == ["客" * 100]


# --------------------------------------------------------------------------- #
# garbage, hostile and huge input
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("scripts", [
    "garbage", ["a", "b"], 5, 1.5, object(), b"bytes", ("nbstat", NBSTAT), True,
    {"nbstat": None, "upnp-info": 5, "ssl-cert (443/tcp)": ["x"], 7: "y", None: "z",
     "dns-service-discovery": b"6053/tcp esphomelib", "http-title": {"a": 1},
     "smb-os-discovery": object(), "rdp-ntlm-info": 3.5, "snmp-sysdescr": False},
    {"": "", " (": "x", "()": "y", "nbstat (": NBSTAT, "ssl-cert (/)": SSL_ANYDESK,
     "ssl-cert (abc/tcp)": SSL_ANYDESK, "ssl-cert ()": SSL_ANYDESK},
])
def test_garbage_scripts_never_raise(scripts):
    _assert_shape(identify(scripts))
    _assert_shape(identify(scripts, [guess(6053)], "v", ["h.lab.example"]))


def test_scripts_that_are_not_a_mapping_are_ignored_not_guessed_at():
    for scripts in ("garbage", ["nbstat", NBSTAT], 5, object()):
        res = identify(scripts, [guess(6053)], hostnames=["h.lab.example"])
        assert res["names"] == [{"name": "h.lab.example", "source": "dns"}]
        assert set(res["services"]) == {"6053/tcp"}          # the rest still works
        assert res["facts"] == {}


@pytest.mark.parametrize("ports", [
    5, 1.5, "abc", b"abc", object(), True, {"port": 6053}, {6053: "x"},
    [None, 5, "x", [], (), {}, {"port": "abc"}, {"port": None}, {"port": [1]}, {"port": {}},
     {"port": float("nan")}, {"port": float("inf")}, {"port": -float("inf")}, {"port": ""},
     {"port": 6053, "conf": float("inf")}, {"port": 8266, "conf": [1]}, {"port": 1883, "conf": "x"},
     {"port": 3232, "proto": 5}, {"port": 8123, "proto": ["tcp"]}, {"port": 0}, {"port": -1},
     {"port": 10 ** 30}, {"port": 6053, "product": 5, "method": 7}],
])
def test_garbage_ports_never_raise(ports):
    _assert_shape(identify({}, ports))
    _assert_shape(identify({"nbstat": NBSTAT, "ssl-cert (443/tcp)": SSL_HOST}, ports))


def test_usable_ports_survive_among_garbage_ones():
    res = identify({}, [None, {"port": float("inf")}, {"port": "x"}, guess(6053), "junk",
                        {"port": "8266"}, {"port": 1883.0, "proto": "tcp"}])
    assert set(res["services"]) == {"6053/tcp", "8266/tcp", "1883/tcp"}
    assert res["device_type"] == "IoT device (ESPHome)"      # 6053 + 8266 were both understood


@pytest.mark.parametrize("hostnames", [5, 1.5, object(), True, b"host",
                                       [None, 5, 1.5, [], {}, b"x", object()]])
def test_garbage_hostnames_never_raise_and_name_nothing(hostnames):
    res = identify({}, [], "", hostnames)
    _assert_shape(res)
    assert res["names"] == []


def test_one_hostname_given_as_a_string_is_one_name():
    # not six one-letter names
    assert identify({}, hostnames="myhost")["names"] == [{"name": "myhost", "source": "dns"}]
    assert identify({}, hostnames=("a.lab.example", "b.lab.example"))["hostname"] == "a.lab.example"
    assert identify({}, hostnames=(h for h in ["gen.lab.example"]))["hostname"] == "gen.lab.example"


@pytest.mark.parametrize("vendor", [None, 5, "", "Acme", ["x"], object()])
def test_vendor_of_any_kind_is_accepted(vendor):
    _assert_shape(identify({"nbstat": NBSTAT}, [guess(6053)], vendor, ["h.lab.example"]))


@pytest.mark.parametrize("printed", [str, as_nmap_prints])
def test_hostile_text_cannot_smuggle_control_characters_or_unbounded_strings(printed):
    esc = "\x1b[2J\x1b[31mPWNED\x00\x07"
    scripts = {
        "nbstat": f"NetBIOS name: {esc}NB, NetBIOS user: x\nNames:\n  {esc}WG<00>  Flags: <group>\n",
        "dns-service-discovery": f"  6053/tcp esphomelib\n    friendly_name={esc}{'F' * 900}\n"
                                 f"    version={esc}{'9' * 900}\n    platform=ESP32{esc}\n",
        "upnp-info": f"\n    Server: {esc}{'S' * 900}\n      Name: {esc}{'N' * 900}\n",
        "snmp-sysdescr": esc + "D" * 900,
        "ssl-cert (443/tcp)": f"Subject: commonName={esc}{'c' * 900}.example\n",
        "http-title (80/tcp)": esc + "T" * 900,
        "smb-os-discovery": f"\n  OS: {esc}{'O' * 900}\n  Computer name: {esc}{'C' * 900}\n",
        "rdp-ntlm-info": f"\n  DNS_Computer_Name: {esc}{'R' * 900}\n  Product_Version: {esc}10\n",
    }
    res = identify({k: printed(v) for k, v in scripts.items()}, [guess(6053)],
                   hostnames=[esc + "H" * 900])
    _assert_shape(res)
    assert "\\x" not in json.dumps(res)                     # every escape was read back

    def strings(obj):
        if isinstance(obj, str):
            yield obj
        elif isinstance(obj, dict):
            for k, v in obj.items():
                yield from strings(k)
                yield from strings(v)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                yield from strings(v)

    for s in strings(res):
        assert s.isprintable(), repr(s[:40])                 # no ESC, NUL, BEL, CR, LF
        assert len(s) <= 450, len(s)                         # every value is capped
    assert all(len(n["name"]) <= 80 for n in res["names"])


def test_blank_line_runs_do_not_stall_the_field_parser():
    # Regression: the label regex went CUBIC on a run of blank lines — a device
    # answering UPnP / SMB / RDP with a few hundred newlines stalled the scan for
    # minutes (600 of them: ~6 s per script here; 2000 fit in a stored script).
    for filler in ("\n" * 600, " \n" * 600, "\t\n \r\n" * 300, " " * 600 + "\n"):
        for sid in ("upnp-info (1900/udp)", "smb-os-discovery", "rdp-ntlm-info (3389/tcp)"):
            t0 = time.process_time()
            res = identify({sid: filler + "  Name: late\n  OS: Late OS\n  Target_Name: LATE\n"})
            assert time.process_time() - t0 < 1.0, (sid, len(filler))
            _assert_shape(res)
    # ... and the values after the blank run are still found
    assert identify({"smb-os-discovery": "\n" * 600 + "  OS: Late OS\n"})["os"] == "Late OS"


def test_huge_outputs_are_processed_in_linear_time():
    big = {
        "dns-service-discovery (5353/udp)": "  6053/tcp esphomelib\n" + "".join(
            f"    key{i}=value{i}\n" for i in range(20000)),
        "nbstat": "NetBIOS name: " + "A" * 400_000 + "\nNames:\n" + "  X<20>  Flags: <unique>\n" * 5000,
        "upnp-info (1900/udp)": " " * 200_000 + "Server: x\n" + "      Name: n\n" * 20000,
        "smb-os-discovery": "\n" * 200_000 + "  OS: Windows\n",
        "rdp-ntlm-info (3389/tcp)": ("  Junk_Label: " + "j" * 50 + "\n") * 20000,
        "snmp-sysdescr (161/udp)": "s" * 1_000_000,
        "ssl-cert (443/tcp)": "Subject: commonName=" + "a." * 300_000 + "\n" + "Issuer: x\n" * 20000,
        "http-title (80/tcp)": ("t" * 80 + "\n") * 20000,
        "unknown-script (1/tcp)": "u" * 1_000_000,
    }
    ports = [{"port": p, "proto": "tcp"} for p in range(1, 65536)]
    t0 = time.process_time()
    res = identify(big, ports, hostnames=["h%d.lab.example" % i for i in range(500)])
    assert time.process_time() - t0 < 30.0
    _assert_shape(res)
    assert res["device_type"] == "IoT device (ESPHome)"
    assert res["facts"]["upnp_server"] == "x" and res["os"] == "Windows"
    assert len(res["names"]) >= 500
    # only the well-known ports were relabelled, out of all 65535 guesses
    table = {f"{port}/{proto}" for proto, port in KNOWN_SERVICES if proto == "tcp"}
    assert {k for k, v in res["services"].items() if v["source"] == "port-table"} == table - {"6053/tcp"}


def test_an_add_on_does_not_name_the_machine_it_runs_on():
    out = ("\n  6052/tcp esphomebuilder\n    friendly_name=0a1b2c3d-esphome\n    ha_addon=1\n"
           "    Address=10.0.0.2\n")
    for text in (out, out.replace("    ha_addon=1\n", ""),
                 out.replace("esphomebuilder", "zz-tool")):
        got = identify({"dns-service-discovery (5353/udp)": text}, address="10.0.0.2")
        assert got["hostname"] == "" and got["names"] == []
        assert got["facts"]["mdns_services"]                       # what it runs is still known
    plain = out.replace("esphomebuilder", "zz-tool").replace("    ha_addon=1\n", "")
    assert identify({"dns-service-discovery (5353/udp)": plain},
                    address="10.0.0.2")["hostname"] == "0a1b2c3d-esphome"
