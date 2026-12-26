# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the scans: what can be started, the sheet that puts one together, and one that
is running. The texts of the five goals are the dashboard's own."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

from core.goals import GOALS
from display.actions import SMALL_DEVICES
from display.facts import TITLES
from display.facts_scan import ICONS, SIGNS
from display.model import Device, Job, Outcome, Past, Plan, Preset, Report, Request, Running, Step

WHERE = {"assess": "scan", "watch": "heard", "quick": "scan", "everything": "scan"}
PRESETS = tuple(Preset(
    g.key, TITLES[g.workflow], g.description, ICONS[g.key], g.workflow, g.profile,
    WHERE.get(g.key) == "scan", g.key in ("watch", "wireless", "everything"), True,
    WHERE.get(g.key, "")) for g in GOALS.values()) + (
    Preset("capture_only", "Capture only", "Records network traffic for a set time and sums up "
           "what was in it.", "play", "capture_only", "standard", False, True, False, "traffic"),
    Preset("web_audit", "Web audit", "Finds hosts and services, then checks the web and TLS ones "
           "for weak settings.", "play", "web_audit", "standard", True, False, False, "scan"),
    Preset("kismet_monitor", "Kismet monitor", "Listens for Wi-Fi networks and devices with "
           "Kismet on a monitor adapter.", "play", "kismet_monitor", "standard", False, True),
    Preset("roll_call", "Roll call", "Listens to your Wi-Fi, asks who is here, and compares the "
           "two lists.", SIGNS["roll_call"], "roll_call", "quick", True, True,
           False, "scan"),
    Preset("radio_check", "Radio check", "Only listens, about a minute: what the sensor board "
           "heard, how well it hears, what sends on 2.4 GHz.", SIGNS["radio_check"], "radio_check",
           "standard", False, True))

STEPS = ("Passive intel (Zeek)", "IDS monitor (Suricata)", "Recon (nmap)", "Device enrichment",
         "Detection engine", "NSE deep enumeration", "Virtual-host discovery",
         "Vuln match (CVE)", "CVE verify + exploit lookup", "Wireless monitor (Kismet)",
         "Wi-Fi scan (airodump-ng)", "Capture (tshark)")
NO_ADAPTER = "no free monitor-capable Wi-Fi adapter detected"
SAID = ("14:01 Step: Recon (nmap)",
        "14:03 23 live hosts found in 94s",
        "14:03 Asking 23 hosts to name themselves (NetBIOS / SNMP / UPnP / mDNS)",
        "14:04 Port sweep of 8 hosts: priority ports first (part 1/2)",
        "14:05 The long sweep: 8 hosts in 4 calls, up to about 11 min",
        "14:07 Port sweep of 2 hosts: the full selection — all 65535 ports (part 2/4)")


def planned(**skipped: str) -> tuple:
    return tuple(Step(t, "skipped" if t.split()[0] in skipped else "",
                      reason=skipped.get(t.split()[0], "")) for t in STEPS)


def under_way(at: int, *seconds: int) -> tuple:
    """The steps while number ``at`` (from 0) is running."""
    return tuple(Step(t, "ran", s) if i < at else Step(t, "running") if i == at else Step(t)
                 for i, (t, s) in enumerate(zip(STEPS, (*seconds, *([None] * len(STEPS))))))


def opened(act, m):
    """The sheet that this action of a row opens."""
    app = SimpleNamespace(model=lambda: m, open=lambda sheet: setattr(app, "sheet", sheet))
    act(app)
    return app.sheet


def add(show, over) -> None:
    from display import preview as p
    from display.scan_setup import (DEPTHS, PORTS, DeviceList, MoreScans, SetupSheet, _what,
                                    preset_for, settled)
    from display.page_scan import _log, _open_steps, _steps
    from display.sheets import Choice, Text

    near = replace(p.MODEL, presets=PRESETS, networks=("192.0.2.0/24", "198.51.100.0/24"),
                   history=(Past("x", "vuln_audit", "standard", p.SCAN, 1900),
                            Past("y", "full_spectrum", "max", p.SCAN, 11640)))
    found = tuple(Device(f"02:00:00:00:00:0{i}", name, f"192.0.2.{20 + i}", maker=maker)
                  for i, (name, maker) in enumerate((
                      ("Router", "TP-Link"), ("Living room camera", "Hikvision"), ("", "Espressif"),
                      ("Printer", "HP"), ("Workshop server", "Intel"))))
    near = replace(near, hosts=Report("x", "vuln_audit", "standard", p.SCAN, devices=found))
    nobody = replace(near, history=(), scan=None)

    def with_plan(m, workflow, chosen=None, **about):
        """The model once the engine has worked out this request."""
        r = settled(preset_for(m, workflow), chosen or Request(workflow), m)
        return replace(m, plan=Plan(r, **about))

    def setup(name, workflow, m=near, *, held=0.0, focus="", offset=0, chosen=None, **about):
        def sheet():
            made = SetupSheet({workflow: chosen or Request(workflow)}, workflow)
            made.view.focus, made.view.offset = focus, offset
            return made
        over(name, sheet, with_plan(m, workflow, chosen, **about) if about else m, held)

    # --- the page -------------------------------------------------------------
    show("scan-kinds", "scan", near)
    show("scan-kinds-end", "scan", near, offset=999)
    show("scan-finished", "scan", replace(near, outcome=Outcome(True, "Finished.")))
    show("scan-kinds-refused", "scan", replace(near, outcome=Outcome(
        False, "Not started: the appliance is not connected to a local network.")))
    show("scan-kinds-unread", "scan", replace(near, presets=(), late=("presets",)))
    over("scan-more", MoreScans, near)

    # --- one that is running ----------------------------------------------------
    running = Running("Everything", "192.0.2.0/24", p.NOW - timedelta(minutes=12, seconds=34),
                      began="2026-03-14T13:54:46Z", steps=under_way(2, 65, 86),
                      stage="Port sweep, 2 of 4", said=SAID, devices=23,
                      severities={"high": 1, "medium": 2, "low": 4, "info": 21})
    late = replace(running, since=p.NOW - timedelta(hours=2, minutes=43), stage="",
                   steps=(*under_way(9, 65, 86, 9820, 1, 6, 201, 0, 1, 30)[:6],
                          Step(STEPS[6], "skipped", reason="no name to try on a web server"),
                          Step(STEPS[7], "error", 1, "the database cannot be read"),
                          *under_way(9, 65, 86, 9820, 1, 6, 201, 0, 1, 30)[8:]))
    busy = replace(near, running=running)
    show("scan-progress", "scan", busy)
    show("scan-progress-found", "scan", busy, offset=999)
    show("scan-progress-more", "scan", busy, offset=80)
    show("scan-progress-stop-held", "scan", busy, held=.6)
    show("scan-progress-hours", "scan", replace(near, running=late))
    show("scan-progress-stopping", "scan", replace(near, running=replace(running, stopping=True)))
    over("scan-steps", lambda: opened(_open_steps, replace(near, running=late)),
         replace(near, running=late))
    follow = replace(running, steps=tuple(replace(s, status="ran", seconds=4254)
                                          if s.status == "running" else s for s in running.steps),
                     stage="Active web recon")
    over("scan-steps-follow-up", lambda: Text("Steps", _steps), replace(near, running=follow))
    over("scan-log", lambda: Text("Log", _log), busy)
    show("overview-progress", "overview", busy)
    show("overview-progress-hours", "overview", replace(near, running=late))

    # --- putting one together ---------------------------------------------------
    can = {"steps": tuple(Step(STEPS[i]) for i in (2, 4, 7)), "effort": "slow", "ports": "100",
           "speed": "4"}
    all_of_it = {"steps": planned(Wireless=NO_ADAPTER), "effort": "very-slow", "ports": "all",
                 "speed": "4", "listen": 180, "notes": (
                     SMALL_DEVICES["priority and IoT ports only"],)}
    listening = {"steps": tuple(Step(STEPS[i]) for i in (0, 1, 11)), "effort": "slow",
                 "listen": 150}
    setup("scan-setup", "vuln_audit", **can)
    setup("scan-setup-held", "vuln_audit", held=.55, **can)
    setup("scan-setup-heavy", "full_spectrum", **all_of_it)
    setup("scan-setup-heavy-rows", "full_spectrum", focus="what", **all_of_it)
    setup("scan-setup-never-done", "full_spectrum", nobody, **all_of_it)
    setup("scan-setup-first-look", "quick_recon")
    setup("scan-setup-listen", "watch", **listening)
    setup("scan-setup-wireless", "wireless_survey", **{**listening, "steps": (
        Step(STEPS[9], "skipped", reason=NO_ADAPTER), Step(STEPS[10]))})
    device = Request("vuln_audit", target="192.0.2.21", depth="deep", ports="all", speed="2",
                     no_ping=True)
    setup("scan-setup-device", "vuln_audit", chosen=device, **{**can, "ports": "1000",
                                                               "speed": "2"})
    setup("scan-setup-all-ports", "quick_recon", nobody, **{**can, "ports": "all"})
    setup("scan-setup-no-network", "quick_recon", replace(near, target="", networks=()), **{
        **can, "problem": "the appliance is not connected to a local network"})
    setup("scan-setup-refused", "vuln_audit", **{**can, "problem": "target 192.0.2.0/24 refused: "
                                                 "it is outside the declared scope "
                                                 "(198.51.100.0/24)"})
    setup("scan-setup-busy", "vuln_audit", replace(near, job=Job("mgmt", 0)), **can)
    setup("scan-setup-while-running", "vuln_audit", busy, **can)
    setup("scan-setup-read-only", "vuln_audit", replace(near, readonly=True), **can)

    over("scan-depth", lambda: Choice("Depth", DEPTHS, "standard", print))
    over("scan-ports", lambda: Choice("Ports", (
        ("", "As set", "The dashboard's setting. Now: all 65535."),
        *PORTS), "", print))
    over("scan-one-device", lambda: DeviceList(print), near)
    everything = with_plan(near, "full_spectrum", **all_of_it)
    kind = preset_for(near, "full_spectrum")
    what = Text("What it does", lambda m, clock: _what(m, kind, everything.plan.request))
    over("scan-what", lambda: what, everything)

    def further(offset=140):
        sheet = Text("What it does", lambda m, clock: _what(m, kind, everything.plan.request))
        sheet.view.offset = offset
        return sheet
    over("scan-what-steps", further, everything)
    over("scan-what-end", lambda: further(999), everything)
