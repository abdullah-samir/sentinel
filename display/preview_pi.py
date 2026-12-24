# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the pages Network, Data and System and of what they open."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from display import actions_pi, pi_sheets
from display.facts_pi import FEEDS, SERVICES
from display.model import About, Feed, Link, Network, Running, Service, Tool
from display.overlays import Message
from display.pages import Layout

LINKS = (
    Link("wlan0", "Wi-Fi", "192.0.2.17", "02:00:00:00:00:01", True, True, "Workshop-WiFi", -57,
         "72 Mbit/s", "6 (2.4 GHz)", 1_200_000_000, 318_000_000, driver="brcmfmac"),
    Link("tailscale0", "VPN", "100.64.0.9", up=True, received=4_000_000, sent=2_000_000),
    Link("wlan1", "Wi-Fi", "10.42.1.1", "02:00:00:00:00:02", True, ssid="Sentinel", use="hotspot",
         channel="1 (2.4 GHz)", received=18_000_000, sent=95_000_000, driver="8188eu"),
    Link("wlan2", "Wi-Fi", "", "02:00:00:00:00:03", True, use="listening: Wi-Fi scan",
         received=0, sent=0, driver="8188eu"),
    Link("eth0", "Cable", "", "02:00:00:00:00:04", received=0, sent=0, driver="bcmgenet"))
NETWORK = Network("192.0.2.1", ("192.0.2.1", "198.51.100.53"), "yes", LINKS)
AGES = {"nvd": (1, 428_000), "epss": (1, 433_000), "kev": (0, 1_867), "ids": (0, 53_793),
        "nuclei": (3, None), "makers": (41, None)}
TOOLS = tuple(Tool(title) for title in (
    "Device enrichment", "IDS monitor (Suricata)", "Nmap recon", "Passive intel (Zeek)",
    "Template detection", "Tshark capture", "Virtual-host discovery"))
LOST = (Tool("Wi-Fi scan (airodump-ng)", False, "Airodump-ng is not installed."),
        Tool("Wireless monitor (Kismet)", False, "No free monitor-capable Wi-Fi adapter "
             "detected."))
ABOUT = About((("Sentinel", "0.1.0"), ("Commit", "0a1b2c3"), ("From", "12 Mar 2026"),
               ("Host name", "sentinel"), ("Model", "Raspberry Pi 4 Model B Rev 1.4"),
               ("Memory", "8 GB"), ("Disk", "61 GB"), ("Debian", "13.7 trixie"),
               ("Kernel", "6.12.47+rpt-rpi-v8"), ("Python", "3.13.5")))


def feeds(**ages) -> tuple:
    """All of the data; ``ages``: days for some of it, None for what is missing."""
    out = []
    for key, (title, about) in FEEDS.items():
        age, count = AGES[key]
        age = ages.get(key, age)
        out.append(Feed(title, "2026-03-13", age, age is not None and age > (
            180 if key == "makers" else 14), age is not None, count, "", about))
    return tuple(out)


def add(show, over) -> None:
    from display.preview import CLOCK, MODEL, NOW
    since = NOW - timedelta(days=2, hours=4)
    services = tuple(Service(unit, title, "active", True, since, True, about)
                     for unit, title, about in SERVICES)
    services = (*services[:7], replace(services[7], state="inactive", wanted=False, since=None),
                services[8], replace(services[9], state="inactive", installed=False, since=None))
    fine = replace(MODEL, services=services, feeds=feeds(), tools=LOST + TOOLS, about=ABOUT,
                   powers=("dashboard", "restart", "off"))
    scanning = Running("Full audit", "192.0.2.0/24", NOW - timedelta(minutes=12), began="x")
    busy = replace(fine, running=scanning)
    broken = replace(fine, services=(services[0], services[1], replace(
        services[2], state="failed", since=NOW - timedelta(minutes=5)), *services[3:]))

    def scrolled(sheet, downs, m):
        """The sheet after DOWN was pressed so often."""
        for _ in range(downs):
            Layout(sheet.blocks(m, CLOCK)).move(sheet.view, 1)
        return sheet

    def network(internet: str, *links, **more):
        return replace(fine, network=replace(NETWORK, internet=internet, links=links or LINKS),
                       **more)

    show("network", "network", fine)
    show("network-interfaces", "network", fine, offset=999)
    show("network-sign-in", "network", network("sign in"))
    show("network-not-known", "network", network(
        "", provisioning=replace(MODEL.provisioning, on=False)))
    show("network-offline", "network", replace(fine, online=False, network=Network(
        internet="no", links=tuple(replace(n, up=False, uplink=False, address="", ssid="", use="")
                                   for n in LINKS))))
    show("network-weak-cable", "network", network("yes", replace(LINKS[0], signal=-84)))
    show("network-cable", "network", network("yes", Link(
        "eth0", "Cable", "192.0.2.17", "02:00:00:00:00:04", True, True, speed="1000 Mbit/s",
        received=32 * 10**9, sent=5_100_000_000)))
    over("network-wifi", lambda: pi_sheets.LinkSheet("wlan0"), fine)
    over("network-wifi-end", lambda: scrolled(pi_sheets.LinkSheet("wlan0"), 9, fine), fine)
    over("network-listening", lambda: pi_sheets.LinkSheet("wlan2"), fine)

    show("data", "data", fine)
    show("data-end", "data", fine, offset=999)
    show("data-old", "data", replace(fine, feeds=feeds(nvd=23, ids=61)))
    show("data-missing", "data", replace(fine, feeds=feeds(nuclei=None), tools=TOOLS))
    show("data-holding", "data", fine, held=.6)
    show("data-updating", "data", replace(fine, updating=NOW - timedelta(minutes=8)))
    show("data-while-scanning", "data", busy, offset=999)
    show("data-first-look", "data", replace(MODEL, late=("feeds", "tools")))
    over("data-what-for", pi_sheets.FeedsSheet, fine)
    over("data-tools", pi_sheets.ToolsSheet, fine)
    over("data-tools-end", lambda: scrolled(pi_sheets.ToolsSheet(), 9, fine), fine)
    over("data-updated", lambda: Message("Data updated", actions_pi._updated(0, []).lines,
                                         good=True))
    over("data-not-all-updated", lambda: Message("Not all updated", actions_pi._updated(
        1, ["CVE list", "IDS rules"]).lines))

    show("system-fine", "system", fine)
    show("system-rows", "system", fine, offset=95)
    show("system-service-failed", "system", broken)
    over("system-services", pi_sheets.ServicesSheet, fine)
    over("system-services-end", lambda: scrolled(pi_sheets.ServicesSheet(), 12, fine), fine)
    over("system-services-failed", pi_sheets.ServicesSheet, broken)
    over("system-service", lambda: pi_sheets.ServiceSheet("sentinel-provisioning.service"), broken)
    over("system-screen", pi_sheets.ScreenSheet, fine)
    over("system-about", pi_sheets.about_sheet, fine)
    over("system-about-end", lambda: scrolled(pi_sheets.about_sheet(), 9, fine), fine)
    over("system-power", pi_sheets.Power, fine)
    over("system-power-off", lambda: scrolled(pi_sheets.Power(), 9, fine), fine, held=.6)
    over("system-power-dashboard-scan", pi_sheets.Power, busy)
    over("system-power-scan", lambda: scrolled(pi_sheets.Power(), 9, busy), busy)
    over("system-power-not-set-up", pi_sheets.Power, replace(fine, powers=()))
    over("system-shutting-down", lambda: pi_sheets.GOING["off"], fine)
    over("system-dashboard-restarted", lambda: Message("Restarted", (
        actions_pi.ANSWERS_SOON,), good=True), fine)
