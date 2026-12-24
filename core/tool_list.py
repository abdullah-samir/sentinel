# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The tools of this appliance, as data: what they are for, how to read their version, and how
they are updated. core/tools.py does the reading and the checking, core/tool_update.py the
updating; the Health page and `sentinel tools` show the result.

ADDING A TOOL = adding an entry to TOOLS. The kinds:

* ``apt``      from the system's packages. Updated by root's own program, which has a list of
               its own: an entry here needs the same one in deploy/sentinel-tool-update, and its
               name in deploy/polkit/51-sentinel-tool-update.rules.
* ``release``  one program file from the releases of a GitHub project (``repo``), in a folder of
               ours. Where it is: the setting ``<name>_path`` (core.projectdiscovery.find_tool).
* ``git``      a checkout of a repository.
* ``manual``   only shown. ``by_hand`` says why there is no button and what to do instead.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

_SCAN_DOC = "How to install it is described in deploy/SCAN-ENGINE-V3.md."

GROUPS = (
    ("scan", "Used by scans"),
    ("security", "Other security tools on this Pi"),
    ("connection", "Connection and services"),
)


@dataclass(frozen=True)
class Tool:
    name: str                             # as in `sentinel tools --update NAME`
    title: str
    purpose: str                          # what Sentinel, or its owner, uses it for
    group: str                            # a key of GROUPS
    kind: str                             # apt | release | git | manual
    # Debian packages: the one whose version counts (the first that is installed) ...
    packages: Tuple[str, ...] = ()
    # ... and the source packages whose installed parts are updated together with it. "x*" stands
    # for all whose names begin with x.
    sources: Tuple[str, ...] = ()
    series: str = ""                      # the package that follows the newest series
    service: str = ""                     # the systemd unit that runs it
    # It may capture without root (file capabilities). To know which ones to look at: root's
    # program gives such rights back to every tool that had them.
    keeps_rights: bool = False
    commands: Tuple[str, ...] = ()        # its programs, by the names in Manifest.requires_tools
    used_by: Tuple[str, ...] = ()         # modules that use it without naming it there
    repo: str = ""                        # owner/name on GitHub, whose releases are looked at
    url: str = ""                         # git: where it is fetched from
    api: str = ""                         # git: the address that names its newest commit
    # Where else a version is read: from the answer of a command, from a file, or from dkms.
    ask: Tuple[str, ...] = ()
    file: str = ""
    dkms: str = ""
    pattern: str = r"[Vv]ersion:? v?(\d[\w.]*)"
    by_hand: str = ""
    command: str = ""                     # the command for the terminal, "" when there is none
    install: str = ""                     # how to get it, when Debian itself does not have it

    @property
    def asked(self) -> bool:
        """Is there a source that says which version is the newest?"""
        return bool(self.packages or self.repo or self.api)


TOOLS: Tuple[Tool, ...] = (
    # --- used by scans ------------------------------------------------------------------
    Tool("nmap", "Nmap", "finds devices, open ports, services and operating systems",
         "scan", "apt", packages=("nmap",), sources=("nmap",), commands=("nmap",)),
    Tool("tshark", "TShark", "records and reads network traffic",
         "scan", "apt", packages=("tshark",), sources=("wireshark",), keeps_rights=True,
         commands=("tshark", "dumpcap", "capinfos")),
    Tool("suricata", "Suricata", "recognises attacks in the traffic",
         "scan", "apt", packages=("suricata",), sources=("suricata",),
         service="suricata.service", keeps_rights=True, commands=("suricata",)),
    Tool("suricata-update", "Suricata-Update", "fetches the rules for Suricata",
         "scan", "apt", packages=("suricata-update",), sources=("suricata-update",),
         commands=("suricata-update",)),
    Tool("zeek", "Zeek", "lists devices, services and names by listening",
         "scan", "apt",
         packages=("zeek-8.0-core", "zeek-9.0-core", "zeek-lts-core", "zeek-core"),
         sources=("zeek-8.0", "zeek-9.0", "zeek-lts", "zeek"), series="zeek-core",
         keeps_rights=True, commands=("zeek",), install=_SCAN_DOC),
    Tool("kismet", "Kismet", "finds Wi-Fi access points and devices by listening",
         "scan", "apt", packages=("kismet-core", "kismet"), sources=("kismet*",),
         service="kismet.service", keeps_rights=True, commands=("kismet",), install=_SCAN_DOC),
    Tool("aircrack-ng", "Aircrack-ng", "lists Wi-Fi networks and checks their protection",
         "scan", "apt", packages=("aircrack-ng",), sources=("aircrack-ng",),
         commands=("airodump-ng", "airmon-ng", "aireplay-ng", "aircrack-ng")),
    Tool("iw", "iw", "switches a Wi-Fi adapter to listening",
         "scan", "apt", packages=("iw",), sources=("iw",), commands=("iw",),
         used_by=("red.wifi_scan",)),
    Tool("httpx", "httpx", "finds out what a web server runs",
         "scan", "release", repo="projectdiscovery/httpx", commands=("httpx",),
         ask=("-version", "-disable-update-check"), install=_SCAN_DOC),
    Tool("tlsx", "tlsx", "reads TLS certificates, and the names in them",
         "scan", "release", repo="projectdiscovery/tlsx", commands=("tlsx",),
         ask=("-version", "-disable-update-check"),
         used_by=("red.pd_scan", "red.name_discovery"), install=_SCAN_DOC),
    Tool("nuclei", "Nuclei", "tests web services, and confirms possible CVEs",
         "scan", "release", repo="projectdiscovery/nuclei", commands=("nuclei",),
         ask=("-version", "-disable-update-check"), used_by=("red.cve_verify",),
         install=_SCAN_DOC),
    Tool("exploitdb", "Exploit-DB", "says offline whether an exploit for a CVE is public",
         "scan", "git", commands=("searchsploit",), used_by=("red.cve_verify",),
         url="https://gitlab.com/exploit-database/exploitdb.git",
         api="https://gitlab.com/api/v4/projects/exploit-database%2Fexploitdb/"
             "repository/commits/main",
         install="How to install it is described in deploy/SCAN-ENGINE-V4.md."),
    Tool("wifi-driver", "Wi-Fi monitor driver", "lets the TP-Link WN722N listen to Wi-Fi",
         "scan", "manual", dkms="realtek-rtl8188eus", used_by=("red.wifi_scan",),
         by_hand="It is compiled on this Pi for its kernel: see \"Wi-Fi monitor adapter\" in "
                 "deploy/README.md."),
    # --- other security tools -------------------------------------------------------------
    Tool("p0f", "p0f", "guesses operating systems by listening",
         "security", "apt", packages=("p0f",), sources=("p0f",), keeps_rights=True),
    Tool("tcpdump", "tcpdump", "shows and records network traffic in the terminal",
         "security", "apt", packages=("tcpdump",), sources=("tcpdump",)),
    Tool("bettercap", "bettercap", "examines Wi-Fi, Bluetooth and local networks by hand",
         "security", "apt", packages=("bettercap",), sources=("bettercap",)),
    Tool("ettercap", "Ettercap", "tests a local network against man-in-the-middle attacks",
         "security", "apt", packages=("ettercap-text-only", "ettercap-graphical"),
         sources=("ettercap",)),
    Tool("mdk4", "MDK4", "tests how Wi-Fi equipment bears disturbances",
         "security", "apt", packages=("mdk4",), sources=("mdk4",)),
    Tool("reaver", "Reaver", "tests the WPS of Wi-Fi access points",
         "security", "apt", packages=("reaver",), sources=("reaver",)),
    Tool("bully", "Bully", "tests the WPS of Wi-Fi access points, in another way",
         "security", "apt", packages=("bully",), sources=("bully",)),
    Tool("pixiewps", "Pixiewps", "finds weak WPS numbers offline",
         "security", "apt", packages=("pixiewps",), sources=("pixiewps",)),
    Tool("hcxdumptool", "hcxdumptool", "records Wi-Fi handshakes",
         "security", "apt", packages=("hcxdumptool",), sources=("hcxdumptool",)),
    Tool("hcxtools", "hcxtools", "converts Wi-Fi handshakes for hashcat",
         "security", "apt", packages=("hcxtools",), sources=("hcxtools",)),
    Tool("hashcat", "hashcat", "tests how strong passwords are",
         "security", "apt", packages=("hashcat",), sources=("hashcat",)),
    Tool("john", "John the Ripper", "tests how strong passwords are",
         "security", "apt", packages=("john",), sources=("john",)),
    Tool("crunch", "Crunch", "makes word lists for password tests",
         "security", "apt", packages=("crunch",), sources=("crunch",)),
    Tool("macchanger", "MAC Changer", "changes the hardware address of an adapter",
         "security", "apt", packages=("macchanger",), sources=("macchanger",)),
    Tool("lighttpd", "lighttpd", "serves the web pages of an airgeddon test",
         "security", "apt", packages=("lighttpd",), sources=("lighttpd",),
         service="lighttpd.service"),
    Tool("airgeddon", "airgeddon", "leads through Wi-Fi tests in the terminal",
         "security", "manual", repo="v1s1t0r1sh3r3/airgeddon",
         file="~/airgeddon/airgeddon.sh", pattern=r'(?m)^airgeddon_version="([\d.]+)"',
         by_hand="It is a checkout of its repository.",
         command="git -C ~/airgeddon pull --ff-only"),
    Tool("hostapd-mana", "hostapd-mana", "plays a false access point in a test",
         "security", "manual", repo="sensepost/hostapd-mana", ask=("hostapd-mana", "-v"),
         pattern=r"hostapd-mana v(\d[\w.]*)",
         by_hand="It is compiled on this Pi from its source code."),
    Tool("beef", "BeEF", "shows what a web page can do to a browser",
         "security", "manual", repo="beefproject/beef", file="~/pentest-tools/beef/VERSION",
         pattern=r"(?m)^(\d+(?:\.\d+)+)\s*$",
         by_hand="It runs from its source code, with libraries that were fitted to this Pi."),
    # --- what carries the connection ------------------------------------------------------
    Tool("dnsmasq", "dnsmasq", "gives addresses and names to devices on a hotspot",
         "connection", "apt", packages=("dnsmasq-base",), sources=("dnsmasq",)),
    Tool("kea", "Kea", "gives addresses to devices, for airgeddon",
         "connection", "apt", packages=("kea-dhcp4-server",), sources=("isc-kea",),
         service="kea-dhcp4-server.service"),
    Tool("hostapd", "hostapd", "opens a Wi-Fi access point, for airgeddon",
         "connection", "manual", packages=("hostapd",),
         by_hand="It can only be updated together with wpa_supplicant, which carries the "
                 "Wi-Fi connection of this Pi.",
         command="sudo apt update && sudo apt install --only-upgrade hostapd wpasupplicant"),
    Tool("wpasupplicant", "wpa_supplicant", "signs this Pi in to Wi-Fi networks",
         "connection", "manual", packages=("wpasupplicant",),
         by_hand="It carries the Wi-Fi connection of this Pi, which an update interrupts.",
         command="sudo apt update && sudo apt install --only-upgrade wpasupplicant"),
    Tool("network-manager", "NetworkManager", "keeps the network connections and the hotspots",
         "connection", "manual", packages=("network-manager",),
         by_hand="It carries every connection of this Pi.",
         command="sudo apt update && sudo apt install --only-upgrade network-manager"),
    Tool("nftables", "nftables", "sets which network traffic may pass",
         "connection", "manual", packages=("nftables",),
         by_hand="It holds the network rules of this Pi and of its hotspots.",
         command="sudo apt update && sudo apt install --only-upgrade nftables"),
    Tool("openssh-server", "OpenSSH", "signs you in to the terminal of this Pi over the network",
         "connection", "manual", packages=("openssh-server",),
         by_hand="It may carry the connection you are using right now.",
         command="sudo apt update && sudo apt install --only-upgrade openssh-server"),
    Tool("rpi-connect-lite", "Raspberry Pi Connect", "reaches this Pi through a website",
         "connection", "manual", packages=("rpi-connect-lite",),
         by_hand="It may carry the connection you are using right now.",
         command="sudo apt update && sudo apt install --only-upgrade rpi-connect-lite"),
    Tool("tailscale", "Tailscale", "reaches this Pi over a private network",
         "connection", "manual", packages=("tailscale",),
         by_hand="It may carry the connection you are using right now.",
         command="sudo apt update && sudo apt install --only-upgrade tailscale"),
    Tool("cloudflared", "cloudflared", "brings the dashboard to its public address",
         "connection", "manual", repo="cloudflare/cloudflared", ask=("cloudflared", "--version"),
         service="cloudflared.service",
         by_hand="It may carry the connection you are using right now.",
         command="sudo cloudflared update; sudo systemctl restart cloudflared"),
    Tool("ngrok", "ngrok", "a second way to a public address",
         "connection", "manual", ask=("ngrok", "--version"),
         by_hand="It may carry the connection you are using right now.",
         command="sudo ngrok update"),
)

BY_NAME: Dict[str, Tool] = {tool.name: tool for tool in TOOLS}
