# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scenes of the pages Results, Devices and Changes and of the sheets they open."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from display.model import Change, Changes, Device, FirstThing, Issue, Port, Report, Running

SSH = Issue(
    "4 vulnerabilities in Dropbear sshd", "high", "Garage camera", "192.0.2.40",
    "Judged by the version number alone: check it first. The worst is CVE-2016-7406. Format "
    "string vulnerability in Dropbear SSH before 2016.74 allows remote attackers to execute "
    "arbitrary code. CVE numbers: 2016-7406, 2016-7407, 2016-7408, 2017-9078.",
    "Upgrade dropbear ssh to a fixed version.")
WAY_IN = Issue(
    "KEV-listed vulnerability on an exposed service", "critical", "Garage camera", "192.0.2.40",
    "A service on 192.0.2.40 reports a version that is listed as open to CVE-2021-36260, and "
    "attackers are known to use that hole. Only the version was compared, so check this one "
    "first: update the service, or keep it off the network until you have.", "", True, True)
TELNET = Issue(
    "Telnet service exposed", "high", "2 devices", "",
    "Telnet sends everything unencrypted, passwords too.",
    "Turn Telnet off and use SSH instead.", devices=("192.0.2.23", "192.0.2.40"))
SHARE = Issue("SMB file sharing exposed", "medium", "Office PC", "192.0.2.31",
              "Exposed SMB shares widen the attack and data-theft surface.",
              "Limit SMB to trusted subnets, require signing, and patch.")
HEADER = Issue("Missing X-Frame-Options header", "low", "Router", "192.0.2.1",
               "The page can be framed by another one.", "Send X-Frame-Options DENY.")
WPS = Issue("WPS enabled: Workshop-WiFi", "low", "Workshop-WiFi", "",
            "The WPS PIN can be brute-forced to obtain the Wi-Fi password.",
            "Disable WPS (at least PIN mode) in the access point.")


def _on(issue: Issue, name: str, address: str) -> Issue:
    return replace(issue, where=name, address=address, devices=())


CAMERA = Device(
    "mac:02:00:00:00:00:40", "Garage camera", "192.0.2.40", "02:00:00:00:00:40", "Hikvision",
    "Camera", "Linux 3.2 - 4.9",
    (Port(22, "tcp", "SSH", "Dropbear sshd 2012.55"), Port(23, "tcp", "Telnet"),
     Port(80, "tcp", "Web", "Hikvision web"), Port(554, "tcp", "Video stream"),
     Port(5353, "udp", "Discovery")),
    (WAY_IN, SSH, _on(TELNET, "Garage camera", "192.0.2.40")), new=True)
PRINTER = Device("mac:02:00:00:00:00:23", "", "192.0.2.23", "02:00:00:00:00:23", "Brother",
                 "Printer", "", (Port(23, "tcp", "Telnet"), Port(9100, "tcp", "Printing")),
                 (_on(TELNET, "192.0.2.23", "192.0.2.23"),))
OFFICE = Device("mac:02:00:00:00:00:31", "Office PC", "192.0.2.31", "02:00:00:00:00:31", "Intel",
                "Windows computer", "Microsoft Windows 11 21H2",
                (Port(135, "tcp", "Windows RPC"), Port(445, "tcp", "File sharing")), (SHARE,))
ROUTER = Device("mac:02:00:00:00:00:01", "Router", "192.0.2.1", "02:00:00:00:00:01", "TP-Link",
                "Router / gateway", "", (Port(53, "udp", "DNS"), Port(80, "tcp", "Web")),
                (HEADER,))
OWN = Device("self", "This appliance", "192.0.2.17", "02:00:00:00:00:17", "Raspberry Pi",
             "This appliance", "", (Port(22, "tcp", "SSH", "OpenSSH 10.0"),), own=True)
PHONE = Device("mac:02:00:00:00:00:52", "", "192.0.2.52", "02:00:00:00:00:52", "",
               "Phone or tablet", new=True, gap="It was overheard on the network but did not "
                                                "answer a direct probe.")
LIGHT = Device("mac:02:00:00:00:00:60", "Desk light", "192.0.2.60", "02:00:00:00:00:60",
               "Espressif", "IoT device (ESPHome)", "ESPHome 2026.2.1 (ESP32)",
               (Port(6053, "tcp", "ESPHome", "ESPHome 2026.2.1"),))
DEVICES = (CAMERA, PRINTER, OFFICE, ROUTER, LIGHT, OWN, PHONE)

CHANGES = Changes(None, (
    Change("problem", WAY_IN.title, "Garage camera", "critical", address="192.0.2.40"),
    Change("problem", SSH.title, "Garage camera", "high", address="192.0.2.40"),
    Change("device", "Garage camera", "192.0.2.40", address="192.0.2.40"),
    Change("device", "192.0.2.52", address="192.0.2.52"),
    Change("gone", "Kitchen radio", "192.0.2.44"),
    Change("solved", "Remote Desktop (RDP) exposed", "Office PC", good=True,
           address="192.0.2.31"),
    Change("port", "Now open: 9100 Printing", "192.0.2.23", address="192.0.2.23"),
    Change("port", "Closed: 3389", "Office PC", good=True, address="192.0.2.31"),
    Change("back", "Desk light", "was at 192.0.2.61", address="192.0.2.60")),
    notes=("Not checked again, so not known to be gone: 1 device, 7 ports.",))


FIRST = (FirstThing("Update the software of this device", "Garage camera",
                    "Ends 14 findings, one of them is used by real attackers. This device goes "
                    "from F to C.", "critical"),
         FirstThing("Switch off Telnet", "Printer", "Ends 1 finding. This device goes from D to B.",
                    "high"),
         FirstThing("Switch off the old file sharing (SMB 1)", "Office PC",
                    "Ends 2 findings. This device stays at C, with 6 instead of 9 points.",
                    "medium"))


def report(scan, **more) -> Report:
    """A usual scan of a small network. ``scan``: its summary, as on Overview."""
    values = {"run_id": "2026-03-14_11-56_quick-scan_a1b2c3", "workflow": "quick_scan",
              "depth": "standard", "took": 754, "issues": (WAY_IN, SSH, TELNET, SHARE, HEADER, WPS),
              "devices": DEVICES, "air": 4, "repairs": FIRST,
              "changes": replace(CHANGES, before=scan.at and scan.at - timedelta(days=1))}
    return Report(scan=scan, **{**values, **more})


def add(show, over) -> None:
    from display.preview import MODEL, NOW, SCAN
    from display.report_sheets import (DevicesSheet, DeviceSheet, IssueSheet, RepairsSheet,
                                       ReportSheet)
    from display.sheets import Choice

    scan = replace(SCAN, devices=len(DEVICES), attention=3, grade="F",
                   severities={"critical": 1, "high": 6, "medium": 1, "low": 2, "info": 30})
    r = report(scan)
    m = replace(MODEL, scan=scan, report=r, hosts=r)
    down = {"b": 126, "c": 252, "d": 999}

    show("results", "results", m)
    for part, offset in down.items():
        show(f"results-{part}", "results", m, offset=offset)
    show("results-reading", "results", replace(MODEL, late=("report",)))
    show("results-none", "results", MODEL)
    running = Running("Full audit", "192.0.2.0/24", NOW - timedelta(minutes=12))
    show("results-while-scanning", "results", replace(m, running=running))
    good = replace(scan, grade="A", attention=0, severities={"info": 12})
    calm = report(good, issues=(), devices=(LIGHT, OWN), air=0, repairs=(),
                  changes=Changes(NOW - timedelta(2)))
    show("results-all-good", "results", replace(m, report=calm, hosts=calm))
    show("results-all-good-b", "results", replace(m, report=calm, hosts=calm), offset=999)
    cut = report(replace(scan, status="stopped", reason="Stopped early: the disk is nearly full."))
    show("results-cut-short", "results", replace(m, report=cut))
    nothing = report(replace(scan, grade="–", devices=0, attention=0, severities={}, status="error",
                             reason="Nothing was scanned: the target is outside the allowed "
                                    "scope."), issues=(), devices=(), air=0, repairs=())
    show("results-nothing-scanned", "results", replace(m, report=nothing))
    air = report(replace(scan, title="Wi-Fi survey", target="", grade="–", devices=0, attention=0,
                         severities={"low": 1, "info": 9}), issues=(WPS,), devices=(), depth="",
                 repairs=(),
                 changes=Changes(NOW - timedelta(days=1)))
    show("results-wifi-survey", "results", replace(m, report=air))
    show("results-wifi-survey-b", "results", replace(m, report=air), offset=999)

    over("repairs-first", lambda: RepairsSheet(r), m)
    show("devices", "devices", m)
    show("devices-b", "devices", m, offset=120)
    show("devices-c", "devices", m, offset=999)
    long = replace(r, devices=tuple(replace(
        d, name=name, address=f"192.168.178.{n}", ports=(Port(80),) * ports)
        for d, name, n, ports in ((CAMERA, "Camera above the garage door", 234, 12),
                                  (PRINTER, "", 123, 2), (OFFICE, "Office PC", 31, 9),
                                  (LIGHT, "Desk light", 160, 0), (PHONE, "", 52, 0))))
    show("devices-long-addresses", "devices", replace(m, hosts=long))
    show("devices-none", "devices", replace(MODEL, report=air))
    over("devices-choice", lambda: Choice("Show", [
        ("all", "All", "7 that answered"),
        ("attention", "Need attention", "3 with medium, high or critical problems"),
        ("new", "New", "2 that the scan before did not have")], "all", None), m)

    show("changes", "changes", m)
    for part, offset in down.items():
        show(f"changes-{part}", "changes", m, offset=offset)
    show("changes-nothing", "changes", replace(m, report=calm, hosts=calm))
    first = report(scan, changes=Changes(reason="There is no earlier scan of the same kind and "
                                                "target to compare it with."))
    show("changes-first-scan", "changes", replace(m, report=first, hosts=first))

    def scrolled(sheet, offset: int):
        sheet.view.offset = offset
        return sheet

    for name, make in {
            "issue-way-in": lambda: IssueSheet(WAY_IN, r),
            "issue-cve": lambda: IssueSheet(SSH, r),
            "issue-two-devices": lambda: IssueSheet(TELNET, r),
            "issue-wifi": lambda: IssueSheet(WPS, r),
            "device": lambda: DeviceSheet(CAMERA, r),
            "device-unnamed": lambda: DeviceSheet(PRINTER, r),
            "device-not-checked": lambda: DeviceSheet(PHONE, r),
            "device-own": lambda: DeviceSheet(OWN, r)}.items():
        over(f"sheet-{name}", make, m)
        over(f"sheet-{name}-b", lambda make=make: scrolled(make(), 126), m)
    over("sheet-device-c", lambda: scrolled(DeviceSheet(CAMERA, r), 999), m)
    later = report(replace(scan, title="Vulnerability audit", at=NOW - timedelta(minutes=5)),
                   run_id="later", devices=(CAMERA,))
    over("sheet-device-newer-result", lambda: scrolled(DeviceSheet(CAMERA, r), 126),
         replace(m, report=later))
    over("sheet-devices", lambda: DevicesSheet(r), m)

    def earlier(found) -> ReportSheet:
        sheet = ReportSheet()
        sheet.show(found)
        return sheet
    over("sheet-earlier-reading", ReportSheet, m)
    over("sheet-earlier", lambda: earlier(r), m)
    over("sheet-earlier-end", lambda: scrolled(earlier(r), 999), m)
    over("sheet-earlier-gone", lambda: earlier(None), m)
