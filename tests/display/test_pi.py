# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The pages Network, Data and System: what they read, how they look with odd data, and what
they can change."""
from __future__ import annotations

import ast
import json
import re
import subprocess
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core import bands, cli, provisioning_iface, provisioning_state, readiness
from core import state as core_state
from core import suricata
from core.vuln import sync as vuln_sync
from display import actions_pi, facts as F
from display import facts_pi as P
from display import pi_sheets, prefs
from display.actions import Answer
from display.facts import Facts
from display.gfx import WIDTH, Canvas
from display.model import (About, Feed, Job, Link, Network, Running, Service, Tool)
from display.overlays import Message
from display.pages import Clock, Layout, Look, View, compose, discover
from display.supply import SupplySheet
from tests.display.fakes import MODEL, NOW, Rig
from tests.display.test_facts import asked, sysfs  # noqa: F401 - fixtures
from tests.display.test_pages import check, edges, everything_written

ROOT = Path(__file__).resolve().parents[2]
CLOCK = Clock(NOW, 5.0)
SINCE = NOW - timedelta(days=2, hours=4)
RUNNING = Running("Full audit", "192.0.2.0/24", NOW, began="2026-03-14T14:07:00Z")

UPLINK = Link("wlan0", "Wi-Fi", "192.0.2.17", "02:00:00:00:00:01", True, True, "Workshop", -57,
              "72 Mbit/s", "6 (2.4 GHz)", 10**9, 3 * 10**8, driver="brcmfmac")
LISTENS = Link("wlan1", "Wi-Fi", mac="02:00:00:00:00:02", up=True, use="listening: Wi-Fi scan")
SERVICES = tuple(Service(unit, title, "active", True, SINCE, True, about)
                 for unit, title, about in P.SERVICES)
FEEDS = tuple(Feed(title, "2026-03-13", 1, False, True, 5000, "", about)
              for title, about in P.FEEDS.values())
TOOLS = (Tool("Wi-Fi scan", False, "No adapter."), Tool("Nmap recon"),
         Tool("CVE match", True, "The CVE data is incomplete."))
USUAL = replace(MODEL, network=Network("192.0.2.1", ("192.0.2.1",), "yes", (UPLINK, LISTENS)),
                services=SERVICES, feeds=FEEDS, tools=TOOLS, powers=("dashboard", "restart", "off"),
                about=About((("Sentinel", "0.1.0"), ("Model", "A board with a very long name"))))
LONG = "W" * 32
FULL = replace(
    MODEL, network=Network("255.255.255.255", ("fd00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",) * 3,
                           "sign in", tuple(Link(
                               f"enxb827eb1234{i:02}", "Wi-Fi", "255.255.255.255",
                               "ff:ff:ff:ff:ff:ff", True, i == 0, LONG, -120, "99999 Mbit/s",
                               "233 (6 GHz)", 10**16, 10**16, f"listening: {LONG * 3}", LONG)
                               for i in range(40))),
    services=tuple(Service(f"{LONG}{i}.service", LONG, "failed", True, SINCE, True, "Words " * 60)
                   for i in range(20)),
    feeds=tuple(Feed(f"{LONG}{i}", "2001-01-01", 99999, True, True, 10**12, "gap " * 30, "a " * 40)
                for i in range(7)),
    tools=tuple(Tool(f"{LONG} {LONG}{i}", bool(i % 3), "Reason " * (15 * (i % 2)))
                for i in range(12)),
    powers=("dashboard", "restart", "off"), running=RUNNING, updating=NOW - timedelta(days=9),
    about=About(tuple((f"{LONG}{i}", LONG * 4) for i in range(9))))
MODELS = {
    "empty": MODEL, "usual": USUAL, "full": FULL,
    "odd": replace(
        USUAL, network=Network(internet="?", links=(
            Link(""), Link("wlan0", uplink=True, up=True, ssid="مقهى \U0001F4F6\x00", signal=0))),
        services=(Service("x", "", "reloading", since=NOW + timedelta(days=9)), Service("y", "")),
        feeds=(Feed("", present=False), Feed("a", age=None)), tools=(Tool("", False),),
        updating=NOW + timedelta(days=1), about=About((("", ""), ("a", ""))), powers=("off",)),
    "read-only": replace(USUAL, readonly=True), "not-allowed": replace(USUAL, powers=()),
    "late": replace(MODEL, late=("feeds", "tools")), "busy": replace(USUAL, job=Job("mgmt", 0.0)),
    "background": replace(USUAL, background=("update",)),
}
SHEETS = {
    "link": lambda: pi_sheets.LinkSheet("wlan0"), "gone": lambda: pi_sheets.LinkSheet("wlan9"),
    "long-link": lambda: pi_sheets.LinkSheet("enxb827eb123400"),
    "feeds": pi_sheets.FeedsSheet, "tools": pi_sheets.ToolsSheet,
    "services": pi_sheets.ServicesSheet, "about": pi_sheets.about_sheet,
    "service": lambda: pi_sheets.ServiceSheet(P.PROV_UNIT),
    "long-service": lambda: pi_sheets.ServiceSheet(f"{LONG}0.service"),
    "screen": pi_sheets.ScreenSheet, "power": pi_sheets.Power,
}
PAGES = [p for p in discover() if p.name in ("network", "data", "system")]


def page(name):
    return next(p for p in PAGES if p.name == name)


def words(sheet, m):
    """Every text of a sheet, also what is out of view, with the lines joined."""
    layout = Layout(sheet.blocks(m, CLOCK))
    c = Canvas(WIDTH, layout.height)
    for block, top in layout.spots:
        block.paint(c, (3, top, WIDTH - 3, top + block.height), Look())
    return " ".join(what[6:-1] for what, _, _ in c.ink if what.startswith("text"))


def shown(name, m):
    return everything_written(page(name), m).replace(" | ", " ")


# --------------------------------------------------------------------------- #
# how they look, whatever the data is
# --------------------------------------------------------------------------- #
def walk(blocks, draw, view):
    """Down to the end: nothing leaves its box, no line is cut, no name is used twice."""
    names = [b.name for b in blocks()]
    assert len(names) == len(set(names))
    for _ in range(400):
        for held in (0.0, .5):
            frame = check(draw(held))
        layout = Layout(blocks())
        assert not edges(frame.canvases[1], view.offset, layout.end(view.offset))
        if not layout.can(view, 1):
            return
        layout.move(view, 1)
    pytest.fail("DOWN never comes to an end")


@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("chosen", PAGES, ids=lambda p: p.name)
def test_the_pages_keep_everything_in_its_box(chosen, name):
    m, view = MODELS[name], View()
    walk(lambda: chosen.blocks(m, CLOCK),
         lambda held: compose(chosen, m, CLOCK, view, place=(2, 13), held=held), view)


@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("which", SHEETS)
def test_the_sheets_keep_everything_in_their_box(which, name):
    m, sheet = MODELS[name], SHEETS[which]()
    walk(lambda: sheet.blocks(m, CLOCK), lambda held: sheet.draw(m, CLOCK, held), sheet.view)


@pytest.mark.parametrize("chosen", PAGES, ids=lambda p: p.name)
def test_ordinary_data_is_shown_whole(chosen):
    assert "…" not in shown(chosen.name, USUAL)


@pytest.mark.parametrize("which", ["link", "feeds", "tools", "services", "service", "about",
                                   "screen", "power"])
def test_ordinary_details_are_shown_whole(which):
    assert "…" not in words(SHEETS[which](), USUAL)


# --------------------------------------------------------------------------- #
# Network
# --------------------------------------------------------------------------- #
LINK = """Connected to 02:00:00:00:00:99 (on wlan0)
\tSSID: Caf\\xc3\\xa9 Lab
\tfreq: 2437.0
\tsignal: -57 dBm
\ttx bitrate: 72.2 MBit/s MCS 7 short GI
"""
HOTSPOT = """Interface wlan1
\tssid Sentinel
\ttype AP
\tchannel 36 (5180 MHz), width: 20 MHz, center1: 5180 MHz
"""


@pytest.fixture
def machine(tmp_path, monkeypatch, asked, sysfs):  # noqa: F811
    """A Pi of made-up files: wlan0 is the uplink, wlan1 carries a hotspot, wlan2 listens,
    eth0 has no cable, tun0 is a VPN."""
    sysfs(wlan0=("02:00:00:00:00:01", "1"), wlan1=("02:00:00:00:00:02", "1"),
          wlan2=("02:00:00:00:00:03", "803"))
    net = provisioning_iface.SYS_NET
    for name in ("eth0", "tun0", "lo", "docker0"):
        (net / name).mkdir()
        (net / name / "type").write_text("1")
    (net / "eth0" / "device").mkdir()
    (net / "tun0" / "tun_flags").write_text("0x1001")
    (net / "bonding_masters").write_text("")                    # a file, not an interface
    for name, state, received in (("wlan0", "up", 1_234_567_890), ("wlan1", "up", 98_765_432),
                                  ("wlan2", "unknown", 0), ("eth0", "down", 0),
                                  ("tun0", "unknown", 5)):
        (net / name / "operstate").write_text(state)
        (net / name / "address").write_text("02:00:00:00:00:aa\n")
        (net / name / "statistics").mkdir()
        for way in ("rx", "tx"):
            (net / name / "statistics" / f"{way}_bytes").write_text(f"{received}\n")
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "wlan0\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "wlan0\t000200C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n")
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "resolv.conf").write_text("# made by hand\nnameserver 192.0.2.1\nsearch lab\n")
    monkeypatch.setattr(F, "PROC_NET", proc / "net")
    monkeypatch.setattr(P, "PROC", proc)
    monkeypatch.setattr(P, "ETC", etc)
    monkeypatch.setattr(P, "NM_DNS", tmp_path / "nm.conf")
    monkeypatch.setattr(F, "_address", lambda name: {
        "wlan0": "192.0.2.17", "wlan1": "10.42.1.1", "tun0": "100.64.0.9"}.get(name, ""))
    asked.answers.update({"wlan0 link": LINK, "wlan1 link": "Not connected.",
                          "wlan1 info": HOTSPOT})
    return tmp_path


def links(config, began=None):
    """``began``: since when Provisioning runs, None when it does not."""
    facts = Facts(config, sources=[s for s in P.SOURCES if s.name == "links"])
    facts.cache["provisioning began"] = began
    facts.refresh("links")
    assert not facts.model().failed
    return facts.model().network


@pytest.mark.parametrize("freq, shown", [
    ("2484.0", "14 (2.4 GHz)"), ("5500.0", "100 (5 GHz)"), ("5825", "165 (5 GHz)"),
    ("5955.0", "1 (6 GHz)")])
def test_a_channel_is_shown_with_its_band(config, machine, asked, freq, shown):  # noqa: F811
    asked.answers["wlan0 link"] = LINK.replace("2437.0", freq)
    assert bands.short(frequency=freq) == shown            # the same words as everywhere else
    assert links(config).links[0].channel == shown


def test_what_every_interface_is_doing(config, machine, asked):  # noqa: F811
    n = links(config)
    assert (n.gateway, n.dns) == ("192.0.2.1", ("192.0.2.1",))
    by = {link.name: link for link in n.links}
    assert [link.name for link in n.links] == ["wlan0", "tun0", "wlan1", "wlan2", "eth0"]
    up = by["wlan0"]
    assert up.uplink and up.up and up.ssid == "Café Lab" and up.signal == -57
    assert (up.speed, up.channel) == ("72 Mbit/s", "6 (2.4 GHz)")
    assert up.received == 1_200_000_000 and by["wlan1"].received == 98_000_000      # rounded
    assert (by["wlan1"].use, by["wlan1"].ssid, by["wlan1"].channel) == (
        "hotspot", "Sentinel", "36 (5 GHz)")
    assert by["wlan2"].use == "monitor mode" and by["wlan2"].up
    assert (by["eth0"].kind, by["eth0"].up) == ("Cable", False)
    assert (by["tun0"].kind, by["tun0"].up) == ("VPN", True)
    assert not any("wlan2" in " ".join(argv) for argv in asked.argv)


def test_an_adapter_that_a_scan_holds_is_not_asked(config, machine, asked,  # noqa: F811
                                                   monkeypatch):
    monkeypatch.setattr(core_state, "owner_alive", lambda record: record["pid"] == 1)
    held = {"mode": "monitor", "label": "Wi-Fi scan / Full Audit", "run_id": "x", "pid": 1}
    path = Path(config.root) / "data" / "state" / "interfaces.json"
    path.write_text(json.dumps({"wlan1": held}))
    by = {link.name: link for link in links(config).links}
    assert by["wlan1"].use == "listening: Wi-Fi scan"
    assert not any("wlan1" in " ".join(argv) for argv in asked.argv)
    path.write_text(json.dumps({"wlan1": {**held, "label": "kismet_monitor full_audit"}}))
    assert "listening: Kismet monitor" in [link.use for link in links(config).links]
    path.write_text(json.dumps({"wlan1": {**held, "pid": 2}}))          # left by a dead scan
    assert "hotspot" in [link.use for link in links(config).links]


def test_the_name_servers_behind_tailscale_are_named_too(config, machine):
    (machine / "etc" / "resolv.conf").write_text("nameserver 100.100.100.100\n")
    (machine / "nm.conf").write_text("nameserver 192.0.2.53\n")
    assert links(config).dns == ("100.100.100.100", "192.0.2.53")
    (machine / "etc" / "resolv.conf").unlink()
    assert links(config).dns == ()


@pytest.mark.parametrize("phase, detail, internet", [
    ("online", "connected", "yes"), ("ap_up", "AP on wlan1", "no"),
    ("no_hotspot", "the chosen Wi-Fi adapter is not there", "no"),
    ("no_hotspot", "the Pi seems to have internet although the test address does not answer",
     "yes"),
    ("idle", "offline; waiting before the hotspot starts", "no"),
    ("idle", "switched off", ""), ("attempting", "Lab", ""), ("retrying", "looking", "no")])
def test_the_internet_is_what_the_provisioning_service_found(config, machine, phase, detail,
                                                             internet):
    now = datetime.now(timezone.utc)
    provisioning_state.set_phase(config, phase, detail)
    assert links(config, now - timedelta(days=3)).internet == internet
    # written before the service began, or it does not run: nobody knows
    assert links(config, now + timedelta(hours=1)).internet == ""
    assert links(config).internet == ""


def test_a_sign_in_page_is_known_from_the_last_join(config, machine):
    provisioning_state.set_last_result(
        config, provisioning_state.NO_INTERNET, "Hotel", "Hotel shows a page of its own instead "
        "of the internet, usually to sign in")
    provisioning_state.set_phase(config, "ap_up", "re-raised after attempt")
    assert links(config, datetime.now(timezone.utc)).internet == "sign in"


def test_without_a_route_there_is_no_internet(config, machine):
    (machine / "proc" / "net" / "route").write_text("Iface\tDestination\n")
    n = links(config)
    assert (n.internet, n.gateway) == ("no", "") and not any(link.uplink for link in n.links)
    assert "not connected to any network" in shown("network", replace(
        MODEL, online=False, network=n))


def test_why_nobody_knows_whether_there_is_internet():
    m = replace(USUAL, network=replace(USUAL.network, internet=""))
    assert "unknown" in shown("network", m) and "Provisioning" not in shown("network", m)
    off = replace(m, provisioning=replace(m.provisioning, on=False))
    assert "Only Provisioning checks the internet" in shown("network", off)
    dead = replace(m, services=(Service(P.PROV_UNIT, "", "failed"),))
    assert "its service does not run" in shown("network", dead)


def test_an_interface_opens_and_says_so_when_it_goes(config):
    rig = Rig(config, USUAL).begin()
    rig.go("network")
    while rig.app.view().focus != "link wlan1":
        rig.tap("down")
    rig.tap("ok")
    assert rig.overlay == "LinkSheet"
    assert "listening For Wi-Fi scan" in words(rig.app.overlay, USUAL)
    rig.facts_are(network=Network())
    assert "not there any more" in words(rig.app.overlay, rig.app.model())


# --------------------------------------------------------------------------- #
# Data
# --------------------------------------------------------------------------- #
def test_the_age_of_the_data_comes_from_the_engine(config, monkeypatch):
    def feed(key, present=True, age=1):
        return readiness.Feed(key, key, present, "2026-03-13" if present else "", age, "", ())
    monkeypatch.setattr(readiness, "feeds", lambda config: [
        feed("nvd"), feed("kev", age=15), feed("ids", False, None), feed("makers", age=15),
        feed("new one")])
    monkeypatch.setattr(readiness, "cve_gaps", lambda config: ("no records for 2025", "x"))
    monkeypatch.setattr(P, "_counts", lambda config: {"nvd": 12, "ids": 0})
    got = P.read_feeds(Facts(config, sources=[]))["feeds"]
    assert [f.title for f in got] == ["CVE list", "Exploited", "IDS rules", "Makers", "new one"]
    assert (got[0].count, got[0].gaps, got[1].gaps) == (12, "no records for 2025", "")
    monkeypatch.undo()
    assert [pi_sheets.feed_age(f)[0] for f in got[:3]] == ["incomplete", "15 days", "missing"]


def test_a_pi_without_any_data_has_it_all_missing(config):
    got = P.read_feeds(Facts(config, sources=[]))["feeds"]
    assert len(got) == len(P.FEEDS) and not any(f.present for f in got)
    assert "Some of it is missing" in shown("data", replace(MODEL, feeds=got))


@pytest.mark.parametrize("argv, counts", [
    (["python", "-m", "core.cli", "feeds", "--update"], True),
    (["/venv/bin/python", "/venv/bin/sentinel", "feeds", "--update", "--older-than", "6"], True),
    (["/venv/bin/python", "/venv/bin/sentinel", "vuln-sync", "--missing"], True),
    (["/venv/bin/python", "/venv/bin/sentinel", "feeds"], False),
    (["python", "-m", "core.cli", "run", "quick_recon"], False),
    (["grep", "vuln-sync"], False), ([""], False)])
def test_an_update_is_seen_whoever_started_it(config, tmp_path, monkeypatch, argv, counts):
    monkeypatch.setattr(P, "PROC", tmp_path)
    (tmp_path / "stat").write_text("cpu 1 2\nbtime 1773490000\n")
    for pid, line, ticks in ((7, argv, 12_345), (8, ["sleep", "9"], 1)):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "cmdline").write_bytes("\0".join(line).encode() + b"\0")
        (tmp_path / str(pid) / "stat").write_text(
            f"{pid} (a) b) S {' '.join(['0'] * 18)} {ticks} 0")
    (tmp_path / "9").mkdir()                                    # ended a moment ago
    got = P.read_updating(Facts(config, sources=[]))["updating"]
    assert got == (datetime.fromtimestamp(1773490123, timezone.utc) if counts else None)


@pytest.mark.parametrize("reason, said", [
    ("zeek not installed, or not on PATH (set SENTINEL_ZEEK_PATH)", "Zeek is not installed."),
    ("airodump-ng not installed (apt install aircrack-ng)", "Airodump-ng is not installed."),
    ("no local vulnerability database — run `sentinel vuln-sync`",
     "No local vulnerability database."), ("", "The dashboard says why.")])
def test_reasons_without_advice_for_a_keyboard(reason, said):
    assert P._why(reason) == said


def test_tools_that_cannot_run_come_first(config, monkeypatch):
    from core import registry
    registry.discover()
    monkeypatch.setattr(readiness, "all_module_readiness", lambda config: {
        "red.recon_nmap": readiness.ProbeResult("red.recon_nmap", True),
        "blue.vuln_match": readiness.ProbeResult("blue.vuln_match", True, "", "limited: old data "
                                                 "(run `x`)"),
        "blue.passive_intel": readiness.ProbeResult("x", False, "zeek not installed"),
        "red.gone": readiness.ProbeResult("x", False, "no such module")})
    got = P.read_tools(Facts(config, sources=[]))["tools"]
    assert [t.ready for t in got] == [False, False, True, True]
    assert "Old data." in [t.reason for t in got] and "red.gone" in [t.title for t in got]
    text = words(pi_sheets.ToolsSheet(), replace(MODEL, tools=got, running=RUNNING))
    assert text.index("A scan is running") < text.index("Cannot run now") < text.index("Ready")


@pytest.fixture
def updates(monkeypatch):
    said = []
    monkeypatch.setattr(actions_pi, "update", lambda config: said.pop(0))
    return said


def hold(rig, row):
    for _ in range(40):
        view = rig.app.sheet.view if rig.app.sheet else rig.app.view()
        if view.focus == row:
            break
        rig.tap("down")
    assert view.focus == row
    rig.down("ok")
    rig.wait(1.7)
    rig.up("ok")


def test_an_update_runs_beside_the_panel_and_says_how_it_went(config, updates):
    rig = Rig(config, USUAL).begin()
    rig.go("data")
    hold(rig, "update")
    assert rig.app.background and rig.app.job is None
    text = shown("data", rig.app.model())
    assert "Updating" in text and "Update now" not in text
    rig.tap("right")                                            # everything else still works
    assert rig.app.page.name == rig.beside("data")
    updates.append(Answer(False, ("Not refreshed: IDS rules.",)))
    rig.finish_job()
    assert rig.app.overlay.title == "Not all updated" and not rig.app.background
    assert ("feeds", "updating", "tools") in rig.facts.refreshed


def test_an_update_that_breaks_is_no_success(config, monkeypatch):
    def broken(config):
        raise RuntimeError
    monkeypatch.setattr(actions_pi, "update", broken)
    rig = Rig(config, USUAL).begin()
    rig.go("data")
    hold(rig, "update")
    with pytest.raises(RuntimeError):
        rig.finish_job()
    rig.app.step()
    assert rig.app.overlay.title == "Not all updated"


@pytest.mark.parametrize("more, why", [
    ({"running": RUNNING}, "A scan is running"), ({"job": Job("scan", 0.0)}, "Busy"),
    ({"online": False}, "No network now"), ({"readonly": True}, ""),
    ({"updating": NOW}, "Updating")])
def test_when_no_update_can_start(more, why):
    m = replace(USUAL, **more)
    assert not any(b.hold and b.on_ok for b in page("data").blocks(m, CLOCK))
    assert why in shown("data", m)


def test_a_scan_that_begins_under_the_finger_stops_the_update(config, updates):
    rig = Rig(config, USUAL).begin()
    rig.go("data")
    while rig.app.view().focus != "update":
        rig.tap("down")
    rig.down("ok")
    rig.wait(1)
    rig.facts_are(running=RUNNING)
    rig.wait(2)
    assert not rig.jobs and not rig.app.background


class Child:
    """In the place of subprocess.Popen: prints ``said`` and ends with ``code``."""

    def __init__(self, code=0, said=""):
        self.code, self.said, self.calls = code, said, []

    def __call__(self, argv, **more):
        self.calls.append((argv, more))
        more["stdout"].write(self.said.encode())
        return self

    def wait(self, timeout):
        if self.code is None:
            raise subprocess.TimeoutExpired("x", timeout)
        return self.code


def test_the_update_is_the_command_line_in_a_session_of_its_own(config, monkeypatch):
    child = Child()
    monkeypatch.setattr(actions_pi.subprocess, "Popen", child)
    assert actions_pi.update(config).ok
    argv, more = child.calls[0]
    assert argv[1:] == ["-m", "core.cli", "feeds", "--update"]
    assert more["start_new_session"] and more["cwd"] == str(config.root)
    assert cli.build_parser().parse_args(argv[3:]).update
    assert P._updates(argv)


@pytest.mark.parametrize("code, said, word", [
    (3, "not refreshed: a scan is running", "A scan has started"), (-9, "", "memory"),
    (-15, "", "stopped"), (130, "", "stopped"), (1, "", "still old"), (2, "", "code 2"),
    (None, "", "six hours")])
def test_how_an_update_ends_in_plain_words(config, monkeypatch, code, said, word):
    monkeypatch.setattr(actions_pi.subprocess, "Popen", Child(code, said))
    answer = actions_pi.update(config)
    assert not answer.ok and word in " ".join(answer.lines)


def test_an_update_that_had_to_leave_something_out(config, monkeypatch):
    """The command line ends well when only a program for some of the data is missing."""
    monkeypatch.setattr(actions_pi.subprocess, "Popen", Child(
        0, "sentinel pd-update: skipped, nuclei is not installed\n"))
    answer = actions_pi.update(config)
    assert answer.ok and "not: Web checks" in answer.lines[0]
    assert "up to date" not in answer.lines[0]


def test_an_update_that_cannot_be_started(config, monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError(12, "no memory")
    monkeypatch.setattr(actions_pi.subprocess, "Popen", refuse)
    assert "could not be started" in actions_pi.update(config).lines[0]


def test_what_was_not_refreshed_is_read_from_the_real_output(config, monkeypatch, capsys):
    """The command line itself, with an internet that is not there."""
    monkeypatch.setattr(cli.Config, "from_env", classmethod(lambda cls: config))
    monkeypatch.setattr(vuln_sync, "sync", lambda *a, **k: {
        "nvd": {"status": "error", "error": "no route"}, "epss": {"status": "ok", "count": 3},
        "kev": {"status": "ok", "count": 1}, "coverage": {}})
    monkeypatch.setattr(vuln_sync, "fetch_http", lambda *a, **k: 1 / 0)
    monkeypatch.setattr(suricata, "update_ruleset", lambda config: {
        "status": "error", "error": "no route", "kept_prior": False})
    monkeypatch.setattr(cli.shutil, "which", lambda tool: None if tool == "nuclei" else tool)
    config.nuclei_path = "nuclei"
    assert cli._update_feeds(config, 0) == 1
    said = capsys.readouterr().out
    assert actions_pi.not_updated(said) == ["CVE list", "IDS rules", "Web checks", "Makers"]
    answer = actions_pi._updated(1, actions_pi.not_updated(said))
    assert answer.lines == ("Not refreshed: CVE list, IDS rules, Web checks, Makers.",
                            actions_pi.updates.KEPT)
    assert "Nothing could be refreshed" in actions_pi._updated(1, list(P.FEEDS)).lines[0]


# --------------------------------------------------------------------------- #
# System
# --------------------------------------------------------------------------- #
SAID = """Id=sentinel-dashboard.service
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled
StateChangeTimestamp=@1773300000
StateChangeTimestampMonotonic=20626881

Id=sentinel-panel.service
LoadState=loaded
ActiveState=failed
SubState=failed
UnitFileState=enabled
StateChangeTimestamp=@1773300000
StateChangeTimestampMonotonic=20626881

Id=sentinel-tunnel.service
LoadState=loaded
ActiveState=inactive
SubState=dead
UnitFileState=disabled
StateChangeTimestamp=
StateChangeTimestampMonotonic=0

Id=suricata.service
LoadState=not-found
ActiveState=inactive
SubState=dead
UnitFileState=
StateChangeTimestamp=
StateChangeTimestampMonotonic=0
"""


@pytest.fixture
def started(tmp_path, monkeypatch):
    """The Pi has started at 1773489980, by the clock as it is now."""
    monkeypatch.setattr(P, "PROC", tmp_path)
    (tmp_path / "stat").write_text("cpu 1 2\nbtime 1773489980\n")


def test_the_services_and_which_of_them_should_run(config, asked, started):  # noqa: F811
    """The Pi was off for two days, and the clock stood still until it reached the internet: what
    systemd noted by it at the start is two days too early."""
    asked.answers["systemctl show"] = SAID
    got = {s.title: s for s in P.read_services(Facts(config, sources=[]))["services"]}
    assert len(got) == len(P.SERVICES) and len(asked.argv) == 1
    assert got["Dashboard"].since == datetime.fromtimestamp(1773490000, timezone.utc)
    assert [pi_sheets.trouble(got[t]) for t in ("Dashboard", "This panel", "Second tunnel",
                                                "Suricata", "Hotspot")] == [
        False, True, False, False, False]
    text = words(pi_sheets.ServicesSheet(), replace(MODEL, services=tuple(got.values())))
    assert text.startswith("This panel failed") and "Not installed: Suricata." in text
    assert "switched off" in text and "not known" in text           # systemd did not say
    assert "down" in shown("system", replace(MODEL, services=tuple(got.values())))
    asked.answers.clear()
    m = replace(MODEL, services=P.read_services(Facts(config, sources=[]))["services"])
    text = shown("system", m).split("Services")[1]          # nobody knows
    assert "fine" not in text and "down" not in text


def test_what_provisioning_noted_is_compared_by_the_clock_of_that_time(
        config, machine, asked):  # noqa: F811
    """Both the start of the service and its note are from before the clock was set."""
    asked.answers["systemctl show"] = SAID.replace("sentinel-dashboard", "sentinel-provisioning")
    path = provisioning_state.phase_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    facts = Facts(config, sources=[s for s in P.SOURCES if s.name in ("services", "links")])
    for seconds, internet in ((10, "yes"), (-60, "")):
        at = datetime.fromtimestamp(1773300000 + seconds, timezone.utc)
        path.write_text(json.dumps({"phase": "online", "ts": at.strftime("%Y-%m-%dT%H:%M:%SZ")}))
        facts.refresh("services", "links")
        assert facts.model().network.internet == internet
    asked.answers.clear()                       # nobody knows any more whether it runs
    facts.refresh("services", "links")
    assert facts.model().network.internet == ""


def test_a_service_that_crashes_again_and_again_is_not_fine(config, asked,  # noqa: F811
                                                            started):
    asked.answers["systemctl show"] = SAID.replace("ActiveState=active\nSubState=running",
                                                   "ActiveState=activating\nSubState=auto-restart")
    got = P.read_services(Facts(config, sources=[]))["services"]
    assert got[0].state == "failed" and pi_sheets.trouble(got[0])


def test_a_service_that_is_down_is_in_the_first_view():
    down = (replace(SERVICES[0], state="failed"), *SERVICES[1:])
    for m in (USUAL, replace(USUAL, services=down)):
        layout = Layout(page("system").blocks(m, CLOCK))
        assert [b.name for b, _ in layout.spots].count("services") == 1
        assert ("services" in layout.usable(0)) is (m is not USUAL)


def test_a_service_that_has_just_begun():
    s = Service("x", "X", "active", since=NOW - timedelta(seconds=20))
    assert pi_sheets.service_words(s, NOW)[0] == "has just started"
    assert pi_sheets.service_words(s, NOW + timedelta(minutes=2))[0] == "running for 2 min"


@pytest.mark.parametrize("cli_says, rows", [
    ("0a1b2c3 2026-03-12T10:00:00+02:00\n", ("0a1b2c3", "12 Mar 2026")), ("", ("unknown",) * 2)])
def test_about(config, machine, asked, monkeypatch, cli_says, rows):  # noqa: F811
    asked.answers["git"] = cli_says
    (machine / "etc" / "os-release").write_text('VERSION_CODENAME=trixie\nVERSION_ID="13"\n')
    (machine / "proc" / "meminfo").write_text("MemTotal:        8000000 kB\n")
    (machine / "model").write_bytes(b"Some Board 4\0")
    monkeypatch.setattr(P, "BOARD", machine / "model")
    facts = Facts(config, sources=[])
    got = dict(P.read_about(facts)["about"].rows)
    assert (got["Commit"], got["From"]) == rows
    assert (got["Debian"], got["Memory"], got["Model"]) == ("13 trixie", "8 GB", "Some Board 4")
    P.read_about(facts)
    # what runs does not change with the next commit; what was not found is looked for again
    assert len(asked.argv) == (1 if cli_says else 2)


@pytest.mark.parametrize("restart, off, powers", [
    ('s "yes"', 's "yes"', ("dashboard", "restart", "off")), ('s "challenge"', 's "no"', ()),
    ('s "yes"', 's "challenge"', ("restart",)), ("", "", ())])
def test_what_is_allowed_is_asked_of_the_system(config, asked, restart, off, powers):  # noqa: F811
    asked.answers.update(CanReboot=restart, CanPowerOff=off)
    assert P.read_powers(Facts(config, sources=[]))["powers"] == powers


def test_the_screen_settings_are_kept(config):
    rig = Rig(config, USUAL).begin()
    rig.go("system")
    while rig.app.view().focus != "screen":
        rig.tap("down")
    rig.tap("ok", "ok", "down", "ok")                           # 3 min -> 10 min
    assert rig.overlay == "ScreenSheet" and prefs.load(config).sleep_s == 600
    rig.tap("down", "ok", "down", "ok")
    assert prefs.load(config).wake is False
    assert "after 10 min" in words(rig.app.overlay, rig.app.model())
    assert "stays dark" in words(pi_sheets.ScreenSheet(), rig.app.model())


@pytest.fixture
def power(config, monkeypatch):
    """The Power sheet, open; ``power.done`` has what was asked of the system."""
    rig = Rig(config, USUAL).begin()
    rig.done, rig.answer = [], Answer(True, ("Good.",))
    monkeypatch.setattr(actions_pi, "power", lambda what: rig.done.append(what) or rig.answer)
    monkeypatch.setattr(actions_pi, "restart_dashboard",
                        lambda: rig.done.append("dashboard") or rig.answer)
    rig.go("system")
    rig.app.open(pi_sheets.Power())
    rig.wait(.1)
    return rig


@pytest.mark.parametrize("what", ["restart", "off"])
def test_a_shutdown_says_first_what_to_wait_for(power, what):
    hold(power, what)
    assert power.app.overlay is pi_sheets.GOING[what] and not power.done
    assert power.app.model().job.busy.startswith("Busy")
    power.finish_job()
    assert power.done == [what] and power.app.overlay is pi_sheets.GOING[what]


def test_a_refused_shutdown_does_not_look_like_one(power):
    power.answer = Answer(False, ("No.",))
    hold(power, "off")
    power.finish_job()
    assert power.app.overlay.title == "Not done"
    power.wait(.1)
    power.tap("ok")
    assert power.overlay == "Power"


def test_the_dashboard_is_restarted(power):
    hold(power, "dashboard")
    power.finish_job()
    assert power.done == ["dashboard"] and power.app.overlay.title == "Restarted"
    assert ("services", "power") in power.facts.refreshed


def test_every_title_of_a_message_is_whole():
    """It has one line of its own beside the sign. Those that are put together of other parts
    are not looked at here."""
    titles = set()
    for path in (ROOT / "display").glob("*.py"):
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(call, ast.Call) and call.args and \
                    getattr(call.func, "id", getattr(call.func, "attr", "")) == "Message":
                titles |= {part.value for part in ast.walk(call.args[0])
                           if isinstance(part, ast.Constant) and isinstance(part.value, str)}
    assert {"Restarted", "Online again", "Not all updated"} <= titles
    for title in titles:
        c = Message(title, ("",)).draw(MODEL, CLOCK, 0.0).canvases[0]
        assert any(what == f"text {title!r}" for what, _, _ in c.ink), title


def test_a_short_press_or_right_restarts_nothing(power):
    power.tap("ok", "right")
    power.wait(3)
    assert not power.jobs and power.overlay == "Power"


@pytest.mark.parametrize("change", [{"running": RUNNING}, {"updating": NOW}])
def test_what_would_be_lost_is_said_and_agreed_to(power, change):
    assert "cut off" not in words(pi_sheets.Power(), power.app.model())
    while power.app.overlay.view.focus != "off":
        power.tap("down")
    power.down("ok")
    power.wait(1)
    power.facts_are(**change)                                   # it begins under the finger
    power.wait(2)
    assert not power.jobs
    assert words(pi_sheets.Power(), power.app.model()).count("cut off") == 2
    power.up("ok")
    power.wait(.1)
    hold(power, "off")
    assert len(power.jobs) == 1


def test_restarting_the_dashboard_says_that_a_scan_is_running(power):
    assert "A scan is running." not in words(pi_sheets.Power(), power.app.model())
    while power.app.overlay.view.focus != "dashboard":
        power.tap("down")
    power.down("ok")
    power.wait(1)
    power.facts_are(running=RUNNING)
    power.wait(2)
    assert not power.jobs
    assert "A scan is running. The dashboard" in words(pi_sheets.Power(), power.app.model())


def test_nothing_is_offered_that_would_be_refused():
    for m, said in ((replace(USUAL, powers=()), "50-sentinel-panel.rules"),
                    (replace(USUAL, readonly=True), "read-only"),
                    (replace(USUAL, job=Job("scan", 0.0)), "Busy")):
        assert not any(b.on_ok for b in pi_sheets.Power().blocks(m, CLOCK))
        assert said in words(pi_sheets.Power(), m).replace("panel. ", "panel.")


@pytest.mark.parametrize("code, said, words_", [
    (0, "", ""), (1, "Call failed: Interactive authentication required.", "does not allow"),
    (1, "Call failed: Access denied", "does not allow"),
    (1, "Call failed: Operation denied due to active block inhibitor", "keeps the Pi on"),
    (1, "Something else", "log has it")])
def test_the_system_is_asked_for_exactly_one_thing(monkeypatch, code, said, words_):
    calls = []

    def run(argv, **more):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, code, "", said)
    monkeypatch.setattr(actions_pi.subprocess, "run", run)
    for answer in (actions_pi.power("off", read_s=0), actions_pi.power("restart", read_s=0),
                   actions_pi.restart_dashboard()):
        assert answer.ok is (code == 0) and words_ in " ".join(answer.lines)
    assert [argv[-3:] for argv in calls] == [
        ["PowerOff", "b", "false"], ["Reboot", "b", "false"],
        ["--no-ask-password", "restart", "sentinel-dashboard.service"]]


def test_the_rule_allows_the_panel_these_three_things_and_nothing_else():
    text = (ROOT / "deploy" / "polkit" / "50-sentinel-panel.rules").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.startswith("//"))
    assert set(re.findall(r'"([^"]+)"', code)) == {
        "sentinel-panel.service", "sentinel", "org.freedesktop.login1.reboot",
        "org.freedesktop.login1.power-off", "org.freedesktop.systemd1.manage-units", "unit",
        "sentinel-dashboard.service", "verb", "restart"}
    assert not re.search(r"indexOf|match|test\(|startsWith|isInGroup", code)    # whole names only
    unit = (ROOT / "deploy" / "systemd" / "sentinel-panel.service").read_text(encoding="utf-8")
    assert "User=sentinel\n" in unit
    assert actions_pi.RULES.replace(" ", "") == "deploy/polkit/50-sentinel-panel.rules"


def test_the_new_sources_are_read_when_their_page_is_open():
    by = {s.name: s for s in F.all_sources()}
    for chosen in (p for p in PAGES if p.source):
        assert by[chosen.source].open and chosen.name in by[chosen.source].pages
    # what the sheets on System show, which say so with ``shows``
    for name, sheet in (("supply", SupplySheet), ("off", pi_sheets.Power),
                        ("services", pi_sheets.ServicesSheet)):
        assert sheet.shows == name and [s for s in by.values() if name in s.pages and s.open]
    # the traffic changes all the time, and what the tools say takes seconds
    assert "off" in by["updating"].pages        # "Restart or off" says that it would be cut off
    # when the screen is off, the signal and whether there is internet stay on it
    assert by["links"].every >= 600 and by["links"].asleep <= 60
    assert by["tools"].every >= 600 and by["tools"].late
