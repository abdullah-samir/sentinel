# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every page and state as a picture, for looking at the design without a panel:
``python -m display --preview DIR``. The data is made up: the addresses are from the
ranges reserved for documentation, and no file of the Pi is read. The files ``preview_*.py``
add scenes of their own: each has a function ``add(show, over)``."""
from __future__ import annotations

import importlib
import pkgutil
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, List, Tuple

import display
from display import actions, overlays
from display.facts import shortfall
from display.gfx import HEIGHT, WIDTH, Canvas, Image
from display.keys import KEYS
from display.model import (ABSENT, IN_USE, UP, Hotspot, Job, Join, Model, Outcome, Running, Scan,
                           System)
from display.pages import Clock, Frame, Page, View, compose, discover
from display.preview_live import LIVE
from display.preview_pi import NETWORK
from display.preview_scan import PRESETS
from display.words import plain

SCALE = 4
NOW = datetime(2026, 3, 14, 14, 7, 20, tzinfo=timezone.utc)
CLOCK = Clock(NOW, 0.9)

SETUP = Hotspot(on=True, label="READY", level="ok", ssid="Sentinel-Setup", address="10.42.0.1",
                adapter="wlan0", password_set=True, grace=45,
                join=Join("success", "Workshop-WiFi", NOW - timedelta(days=2)))
MGMT = Hotspot(on=True, label=UP, level="ok", ssid="Sentinel", address="10.42.1.1",
               adapter="wlan1", password_set=True, clients=2)
SCAN = Scan("Quick scan", "192.0.2.0/24", NOW - timedelta(hours=2, minutes=11), 12, 3, "C",
            {"critical": 0, "high": 1, "medium": 4, "low": 7, "info": 30}, "complete")
SYSTEM = System((("wlan0", "192.0.2.17"), ("wlan1", "10.42.1.1"), ("tailscale0", "100.64.0.9")),
                52.0, .4, 4, .38, .47, 61 * 10**9, 273000, 0, "active")
UNITS = {unit: {"installed": True, "active": True} for unit in actions.UNITS.values()}
KEY_PINS = dict(zip(KEYS, (5, 6, 13, 19, 21)))
MODEL = Model("192.0.2.17", "wlan0", True, SETUP, MGMT, UNITS, SCAN, None, SYSTEM, ready=True,
              target="192.0.2.0/24", keys=KEY_PINS, presets=PRESETS, networks=("192.0.2.0/24",),
              network=NETWORK, live=LIVE)
NOTE = ("The switch is saved, but nothing on this Pi acts on it: sentinel-provisioning.service "
        "is not installed, so no hotspot will appear. deploy/README.md says how to install it.")


def _off(h: Hotspot, **more) -> Hotspot:
    return replace(h, on=False, label="OFF", level="off", clients=None, **more)


def _ended(**stats) -> Scan:
    """The last scan, when it ended in another way than it should."""
    return replace(SCAN, status=stats["status"], reason=shortfall(stats))


def scenes() -> List[Tuple[str, Callable[[], Frame]]]:
    """``[(name, draw)]`` for every picture."""
    pages = discover()
    out: List[Tuple[str, Callable[[], Frame]]] = []

    def show(name: str, page: str, m: Model = MODEL, *, offset: int = 0, held: float = 0.0,
             t: float = CLOCK.t) -> None:
        index = next(i for i, p in enumerate(pages) if p.name == page)
        chosen: Page = pages[index]
        out.append((name, lambda: compose(chosen, m, Clock(NOW, t), View("", offset),
                                          place=(index, len(pages)), held=held)))

    def over(name: str, overlay: Callable[[], overlays.Overlay], m: Model = MODEL,
             held: float = 0.0) -> None:
        out.append((name, lambda: overlay().draw(m, CLOCK, held)))

    def ask(name: str, which: str, m: Model, held: float = 0.0) -> None:
        over(name, lambda: overlays.Dialog(actions.question(which, m)), m, held)

    def say(name: str, title: str, *texts: str) -> None:
        over(name, lambda: overlays.Message(title, [plain(text) for text in texts]))

    off = replace(MODEL, provisioning=_off(SETUP), mgmt=_off(MGMT, share=True))
    scanning = Running("Full audit", "192.0.2.0/24", NOW - timedelta(minutes=12, seconds=34),
                       began="2026-03-14T13:54:46Z")
    quick = replace(scanning, title="Quick scan")
    long = replace(quick, target="192.168.178.0/24", since=NOW - timedelta(minutes=72))
    cut_short = _ended(status="stopped", status_reason="free disk below its floor")
    big = replace(SCAN, title="Full spectrum scan", target="192.168.178.0/24", devices=254,
                  attention=142, grade="D", at=NOW - timedelta(hours=23),
                  severities={"critical": 12, "high": 142, "medium": 1254, "low": 0,
                              "info": 23456})

    def mgmt(**more) -> Model:
        return replace(MODEL, mgmt=replace(MGMT, **more))

    out.append(("splash", lambda: overlays.splash(CLOCK)))
    show("overview", "overview")
    show("radio", "radio")
    show("overview-scanning", "overview", replace(MODEL, running=scanning))
    show("overview-over-an-hour", "overview", replace(MODEL, running=long))
    show("overview-large-numbers", "overview", replace(MODEL, scan=big, address="192.168.178.234"))
    show("overview-first-start", "overview", replace(off, needs_setup=True, keys={}, scan=None))
    show("overview-button-stuck", "overview", replace(
        MODEL, needs_setup=True, setup_left=True, keys={}, stuck=(21,)))
    show("overview-no-buttons", "overview", replace(
        MODEL, buttons=False, keys={}, provisioning=Hotspot(), mgmt=Hotspot()))
    show("overview-offline", "overview", replace(
        MODEL, address="", interface="", online=False, system=replace(SYSTEM, throttled=0x50005),
        provisioning=replace(SETUP, label="NO HOTSPOT", level="warn")))
    show("overview-named-cut-short", "overview", replace(MODEL, name="Lab box", scan=cut_short))

    show("provisioning-ready", "provisioning")
    show("provisioning-off", "provisioning", off)
    show("provisioning-hotspot-up", "provisioning", replace(
        MODEL, provisioning=replace(SETUP, label=UP)))
    show("provisioning-wrong-password", "provisioning", replace(MODEL, provisioning=replace(
        SETUP, join=Join("wrong_credentials", "Workshop-WiFi", NOW - timedelta(minutes=4)))),
        offset=999)
    missing = replace(MODEL, provisioning=replace(SETUP, label="ON, BUT NOT INSTALLED",
                                                  level="warn", notes=(NOTE,)))
    show("provisioning-not-installed", "provisioning", missing)
    show("provisioning-note", "provisioning", missing, offset=999)
    show("provisioning-working", "provisioning", replace(off, job=Job("provisioning", 0)))

    show("hotspot-up", "hotspot")
    show("hotspot-off", "hotspot", off)
    show("hotspot-moving", "hotspot", replace(MODEL, slide=("mgmt", 0.0)), t=.11)
    show("hotspot-no-adapter", "hotspot", mgmt(label="NO HOTSPOT", level="warn", clients=None,
                                               adapter_note=ABSENT))
    show("hotspot-long-values", "hotspot", mgmt(ssid="شبكة المختبر", clients=14,
                                                address="192.168.178.234"))
    show("hotspot-busy", "hotspot", replace(MODEL, job=Job("provisioning", 0)))
    show("hotspot-read-only", "hotspot", replace(MODEL, readonly=True))

    show("scan", "scan")
    show("scan-starting", "scan", replace(MODEL, job=Job("scan", 0)))
    show("scan-running", "scan", replace(MODEL, running=quick))
    show("scan-stop-holding", "scan", replace(MODEL, running=quick), held=.6)
    show("scan-over-an-hour", "scan", replace(MODEL, running=long))
    show("scan-stopping", "scan", replace(MODEL, running=replace(quick, stopping=True)))
    show("scan-large-numbers", "scan", replace(MODEL, scan=big, target="192.168.178.0/24"),
         offset=999)
    show("scan-refused", "scan", replace(MODEL, outcome=Outcome(
        False, "Another scan was running, so none was started.")))
    show("scan-not-started", "scan", replace(MODEL, target="", outcome=Outcome(
        False, "Not started: the appliance is not connected to a local network.")))
    show("scan-cut-short", "scan", replace(MODEL, scan=cut_short), offset=999)
    show("scan-failed", "scan", replace(MODEL, scan=_ended(status="error")), offset=999)
    show("scan-none-yet", "scan", replace(MODEL, scan=None), offset=999)

    show("system", "system")
    show("system-end", "system", offset=999)
    show("system-warnings", "system", replace(
        MODEL, stuck=(13,), system=replace(SYSTEM, throttled=0x50005, temperature=81.0)))
    show("system-two-stuck", "system", replace(MODEL, stuck=(13, 21)))
    show("system-long-addresses", "system", replace(MODEL, system=replace(
        SYSTEM, addresses=(("eth0", "192.168.178.234"), ("tailscale0", "100.101.102.103")))),
        offset=999)

    ask("ask-turn-off", "mgmt", MODEL)
    ask("ask-holding", "mgmt", MODEL, held=.55)
    ask("ask-last-way-in", "mgmt", replace(MODEL, online=False))
    ask("ask-state-unknown", "mgmt", mgmt(label="ON, BUT NOT RUNNING", level="warn"))
    ask("ask-turn-on", "mgmt", off)
    ask("ask-adapter-in-use", "mgmt", replace(off, mgmt=replace(off.mgmt, adapter_note=IN_USE)))
    ask("ask-adapter-absent", "mgmt", replace(off, mgmt=replace(off.mgmt, adapter_note=ABSENT)))
    ask("ask-provisioning", "provisioning", off)
    ask("ask-provisioning-off", "provisioning", MODEL)
    ask("ask-not-installed", "provisioning", replace(off, units={"other": {}}))
    ask("ask-no-password", "provisioning", replace(
        MODEL, provisioning=_off(SETUP, password_set=False)))
    say("refused", "Not changed", "Interface 'wlan1' currently carries the default route (the "
        "Pi's uplink); refusing to avoid self-lockout.", actions.WHERE)
    say("disk-full", "Not changed", "could not write settings file: [Errno 28] No space left on "
        "device")
    say("saved-but", "Saved, but", "Interface 'wlan0' is reserved: wlan0 carries the default route "
        "(the Pi's uplink). The AP only rises when offline.", "No friendly hostname set.")
    over("join-code", lambda: overlays.Code(_code(), "mgmt"))
    over("join-code-not-up", lambda: overlays.Code(_code(), "provisioning"))

    done = KEY_PINS
    for name, found, more, stuck, held in (
            ("setup-1", {}, {}, (), 0.0), ("setup-3", dict(list(done.items())[:2]), {}, (), 0.0),
            ("setup-same-button", dict(list(done.items())[:2]), {"refused": "right"}, (), 0.0),
            ("setup-button-stuck", dict(list(done.items())[:4]), {}, (21,), 0.0),
            ("setup-try", done, {"lit": "down"}, (), 0.0),
            ("setup-saving", done, {"lit": "ok"}, (), .5)):
        over(name, lambda found=found, more=more: _setup(found, **more),
             replace(MODEL, stuck=stuck), held)
    scan = next(i for i, p in enumerate(pages) if p.name == "scan")
    out.append(("broken-page", lambda: overlays.broken("Scan", (scan, len(pages)))))
    for info in pkgutil.iter_modules(display.__path__):
        if info.name.startswith("preview_"):
            importlib.import_module(f"display.{info.name}").add(show, over)
    return out


def _code() -> actions.JoinCode:
    import segno.helpers                        # as in actions.py: only the code needs it
    code = segno.helpers.make_wifi(ssid="Sentinel", password="only-an-example", security="WPA")
    return actions.JoinCode("Sentinel", tuple(tuple(bool(v) for v in r) for r in code.matrix))


def _setup(found: dict, refused: str = "", lit: str = "") -> overlays.Setup:
    overlay = overlays.Setup()
    overlay.found, overlay.refused, overlay.lit = dict(found), refused, lit
    return overlay


def _sheet(pictures: List[tuple], columns: int = 8, scale: int = 2) -> object:
    """All of them side by side, each with its name."""
    wide, high, gap, label = WIDTH * scale, HEIGHT * scale, 16, 20
    rows = (len(pictures) + columns - 1) // columns
    c = Canvas(gap + columns * (wide + gap), gap + rows * (high + label + gap), (58, 64, 76))
    for i, (name, picture) in enumerate(pictures):
        x, y = gap + i % columns * (wide + gap), gap + i // columns * (high + label + gap)
        c.paste(picture.resize((wide, high), Image.Resampling.NEAREST), x, y)
        c.text(x, y + high + 15, name, width=wide, size=13)
    return c.img


def write(folder: Path) -> List[Path]:
    """Write ``NN-name.png`` for every scene and ``contact-sheet.png``. Returns the paths."""
    folder.mkdir(parents=True, exist_ok=True)
    pictures = [(name, draw().img) for name, draw in scenes()]
    paths = []
    for i, (name, picture) in enumerate(pictures, 1):
        path = folder / f"{i:02d}-{name}.png"
        picture.resize((WIDTH * SCALE, HEIGHT * SCALE), Image.Resampling.NEAREST).save(path)
        paths.append(path)
    sheet = folder / "contact-sheet.png"
    _sheet(pictures).save(sheet)
    return paths + [sheet]
