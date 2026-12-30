# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the pages Network, Data and System show about the Pi: its links, the data that scans
rely on, what the engine could run now, the services, the software.

Nothing here sends a packet: links come from /sys, /proc and ``iw``, and whether there is
internet is what the provisioning service has found out.
"""
from __future__ import annotations

import platform
import re
import shutil
import socket
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from importlib import metadata
from pathlib import Path
from typing import List, Optional, Tuple

from core import provisioning_iface, provisioning_state, readiness
from core.schema import workflow_title
from core.state import InterfaceRegistry
from dashboard.provisioning_discovery import MGMT_UNIT, PORTAL_UNIT, PROV_UNIT
from display import facts as F
from display.facts import DASHBOARD_UNIT, SKIP_INTERFACES, Facts, Source
from display.model import About, Feed, Link, Network, Service, Tool
from display.words import first_clause, size

PROC, ETC = Path("/proc"), Path("/etc")
NM_DNS = Path("/run/NetworkManager/no-stub-resolv.conf")
BOARD = Path("/proc/device-tree/model")
TAILSCALE_DNS = "100.100.100.100"
MONITOR = "803"                                 # ARPHRD_IEEE80211_RADIOTAP


def _read(path: Path) -> str:
    """A small text file, "" when it is not there."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip("\0\n ")
    except OSError:
        return ""


def _since_start(seconds: float) -> Optional[datetime]:
    """The time ``seconds`` after the Pi has started. The kernel keeps the start in step with
    the clock; a time that somebody noted before the clock was set is wrong by as long as the
    Pi had been switched off, because it has no clock of its own."""
    boot = re.search(r"^btime (\d+)", _read(PROC / "stat"), re.MULTILINE)
    return datetime.fromtimestamp(int(boot[1]) + int(seconds), timezone.utc) if boot else None


# --------------------------------------------------------------------------- #
# the network
# --------------------------------------------------------------------------- #
def _gateway(uplink: str) -> str:
    """The router's address: the kernel writes it as hexadecimal digits, the last byte first."""
    for line in _read(F.PROC_NET / "route").splitlines()[1:]:
        cols = line.split()
        if len(cols) > 7 and cols[0] == uplink and cols[1] == cols[7] == "00000000" \
                and int(cols[3], 16) & 2:
            return socket.inet_ntoa(bytes.fromhex(cols[2])[::-1])
    return ""


def _name_servers() -> Tuple[str, ...]:
    """Those the Pi asks: the first three that are listed. Tailscale puts itself in front of the
    network's own, which are then named as well."""
    def listed(path: Path) -> List[str]:
        return re.findall(r"^\s*nameserver\s+(\S+)", _read(path), re.MULTILINE)[:3]
    found = listed(ETC / "resolv.conf")
    return tuple(dict.fromkeys(found + (listed(NM_DNS) if TAILSCALE_DNS in found else [])))


def _internet(facts: Facts, uplink: str) -> str:
    """What the provisioning service has found out: it tries the internet every few seconds.
    It writes only when something changes, so its word holds for as long as it runs."""
    if not uplink:
        return "no"
    began = facts.cache.get("provisioning began")
    said = provisioning_state.get_phase(facts.config)
    at = F._time(said.get("ts"))
    if began is None or at is None or at < began - timedelta(seconds=5):
        return ""
    phase, detail = said.get("phase"), str(said.get("detail") or "")
    if phase == "online" or "seems to have internet" in detail:
        return "yes"
    waiting = phase == "idle" and detail.startswith("offline")
    if not waiting and phase not in ("ap_up", "retrying", "no_hotspot"):
        return ""
    last = provisioning_state.get_last_result(facts.config) or {}
    asks = last.get("kind") == provisioning_state.NO_INTERNET \
        and "page of its own" in str(last.get("message"))
    tried = F._time(last.get("ts"))
    return "sign in" if asks and tried and abs(at - tried) < timedelta(minutes=1) else "no"


def _channel(mhz: float) -> str:
    """"6 (2.4 GHz)" for a frequency."""
    if 2400 < mhz < 2500:
        return f"{14 if mhz == 2484 else round((mhz - 2407) / 5)} (2.4 GHz)"
    if 5000 < mhz < 5925:
        return f"{round((mhz - 5000) / 5)} (5 GHz)"
    return f"{round((mhz - 5950) / 5)} (6 GHz)" if 5925 <= mhz < 7200 else ""


def _ssid(name: str) -> str:
    r"""``iw`` writes every byte outside plain ASCII as \xNN."""
    raw = re.sub(rb"\\x([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), name.encode())
    return raw.decode("utf-8", "replace")


def _radio(name: str) -> dict:
    """What a Wi-Fi adapter is connected to, or the hotspot it carries."""
    iw = shutil.which("iw") or "/usr/sbin/iw"
    link = F._ask([iw, "dev", name, "link"])

    def find(pattern: str, said: str) -> str:
        return (re.search(pattern, said, re.MULTILINE) or ("", ""))[1]
    if link.startswith("Connected"):
        speed = find(r"^\s*tx bitrate: ([\d.]+) MBit/s", link)
        signal, mhz = find(r"^\s*signal: (-\d+)", link), find(r"^\s*freq: ([\d.]+)", link)
        return {"ssid": _ssid(find(r"^\s*SSID: (.*)$", link)),
                "signal": int(signal) if signal else None,
                "speed": f"{float(speed):.0f} Mbit/s" if speed else "",
                "channel": _channel(float(mhz)) if mhz else ""}
    info = F._ask([iw, "dev", name, "info"])
    if find(r"^\s*type (\S+)", info) != "AP":
        return {}
    mhz = find(r"^\s*channel \d+ \((\d+) MHz", info)
    return {"ssid": _ssid(find(r"^\s*ssid (.*)$", info)), "use": "hotspot",
            "channel": _channel(float(mhz)) if mhz else ""}


def _kind(folder: Path) -> str:
    if (folder / "phy80211").exists() or (folder / "wireless").exists():
        return "Wi-Fi"
    if (folder / "tun_flags").exists() or "wireguard" in _read(folder / "uevent"):
        return "VPN"
    return "Cable" if (folder / "device").exists() else ""


def _holder(held: Optional[dict], kind: str) -> str:
    """What a program has taken the adapter for."""
    if held is None:
        return "monitor mode" if kind == MONITOR else ""
    if held.get("mode") == "ap":
        return "hotspot"
    # "Wi-Fi scan / Full Audit", "kismet_monitor full_audit"
    who = str(held.get("label") or "").split(" / ")[0]
    who = who.split()[0] if "_" in who else who
    return f"listening: {workflow_title(who)}" if who else "listening"


def _traffic(folder: Path, way: str) -> Optional[int]:
    """Bytes since the start, rounded as they are shown: they change all the time."""
    said = _read(folder / "statistics" / f"{way}_bytes")
    if not said.isdigit():
        return None
    n = int(said)
    step = 10**9 if n >= 10**10 else 10**8 if n >= 10**9 else 10**6
    return n // step * step


def _link(name: str, uplink: str, held: Optional[dict]) -> Link:
    folder = provisioning_iface.SYS_NET / name
    kind, form, state = _kind(folder), _read(folder / "type"), _read(folder / "operstate")
    address, busy = F._address(name), _holder(held, form)
    out = Link(name, kind, address, _read(folder / "address"), uplink=name == uplink, use=busy,
               # a VPN never says "up"
               up=state == "up" or state == "unknown" and bool(address or busy),
               received=_traffic(folder, "rx"), sent=_traffic(folder, "tx"))
    try:
        out = replace(out, driver=(folder / "device" / "driver").readlink().name)
    except OSError:
        pass
    if kind == "Wi-Fi" and form != MONITOR and (held or {}).get("mode") != "monitor":
        return replace(out, **_radio(name))     # one that listens is not even asked
    speed = _read(folder / "speed") if out.up and kind == "Cable" else ""
    return replace(out, speed=f"{speed} Mbit/s") if speed.isdigit() else out


def read_links(facts: Facts) -> dict:
    uplink = F._uplink()
    held = {name: r for name, r in InterfaceRegistry(
        Path(facts.config.root) / "data" / "state" / "interfaces.json").reservations().items()
        if r["alive"]}
    names = [p.name for p in provisioning_iface.SYS_NET.iterdir()
             if (p / "type").exists() and not p.name.startswith(SKIP_INTERFACES)]
    links = [_link(name, uplink, held.get(name)) for name in names]
    links.sort(key=lambda n: (not n.uplink, not n.up, n.name))
    return {"network": Network(_gateway(uplink), _name_servers(), _internet(facts, uplink),
                               tuple(links))}


# --------------------------------------------------------------------------- #
# the data that scans rely on
# --------------------------------------------------------------------------- #
# by the key in core.readiness.feeds: (name, what it is for)
FEEDS = {
    "nvd": ("CVE list", "Every known weakness. Scans compare the software they find with it."),
    "epss": ("Risk odds", "How likely each weakness is to be used in an attack."),
    "kev": ("Exploited", "Weaknesses that attackers are known to use. They come first in "
            "a report."),
    "ids": ("IDS rules", "What Suricata knows about suspicious network traffic."),
    "nuclei": ("Web checks", "Templates that test web pages and devices for weaknesses."),
    "makers": ("Makers", "Tells from its address who made a device."),
}


def _counts(config) -> dict:
    """How many records there are, by the feed's key; none for what does not say."""
    from core.suricata import ruleset_meta
    from core.vuln import open_db
    out = {"ids": (ruleset_meta(config) or {}).get("count")}
    db = open_db(readiness._resolve_under_root(config, config.vuln_db_path))
    if db is not None:
        try:
            out.update({key: row.get("record_count") for key, row in db.meta().items()})
        finally:
            db.close()
    return out


def read_feeds(facts: Facts) -> dict:
    counts, gaps = _counts(facts.config), readiness.cve_gaps(facts.config)[0]
    out = []
    for f in readiness.feeds(facts.config):
        title, about = FEEDS.get(f.key, (f.label, ""))
        out.append(Feed(title, f.date, f.age_days, f.old, f.present, counts.get(f.key) or None,
                        gaps if f.key == "nvd" else "", about))
    return {"feeds": tuple(out)}


UPDATES = ("vuln-sync", "ids-update", "pd-update", "oui-update")


def _updates(argv: List[str]) -> bool:
    """Is this the command line of a refresh? Whoever started it: the panel, the daily timer
    or somebody at a keyboard."""
    for i, word in enumerate(argv[:4]):
        if word == "core.cli" or word.endswith("/sentinel"):
            rest = argv[i + 1:]
            return bool(set(UPDATES) & set(rest[:1])) or \
                rest[:1] == ["feeds"] and "--update" in rest
    return False


def read_updating(facts: Facts) -> dict:
    """Since when the data is being refreshed, None when it is not."""
    started = []
    for folder in PROC.iterdir():
        if folder.name.isdigit() and _updates(_read(folder / "cmdline").split("\0")):
            ticks = _read(folder / "stat").rpartition(")")[2].split()
            if len(ticks) > 19:
                started.append(int(ticks[19]) / 100)            # seconds after the start
    return {"updating": _since_start(min(started)) if started else None}


# --------------------------------------------------------------------------- #
# what the engine could run now
# --------------------------------------------------------------------------- #
def _why(reason: str) -> str:
    """The engine's reason without the advice for somebody at a keyboard."""
    text = re.sub(r"\s*\([^)]*\)", "", reason.partition(" — ")[0])
    text = first_clause(text.replace(", or not on PATH", "").replace(
        "not installed", "is not installed").replace("is is ", "is "))
    return f"{text[:1].upper()}{text[1:]}." if text else "The dashboard says why."


def read_tools(facts: Facts) -> dict:
    from core import registry
    found = readiness.all_module_readiness(facts.config)
    out = []
    for name, state in found.items():
        cls = registry.get(name)
        limited = state.detail.startswith("limited:")
        why = _why(state.reason) if not state.ok else \
            _why(state.detail.removeprefix("limited:").strip()) if limited else ""
        out.append(Tool(cls.manifest.title if cls else name, state.ok, why))
    return {"tools": tuple(sorted(out, key=lambda t: (t.ready, t.title.lower())))}


# --------------------------------------------------------------------------- #
# the services, the software, and what the panel may do to the Pi
# --------------------------------------------------------------------------- #
SERVICES = (
    (DASHBOARD_UNIT, "Dashboard", "The web page with everything Sentinel has found."),
    ("sentinel-panel.service", "This panel", "The screen and the five buttons."),
    (PROV_UNIT, "Provisioning", "Checks the internet, and opens a setup hotspot when there is "
     "none. It runs, but only waits, while the switch on its page is off."),
    (PORTAL_UNIT, "Setup page", "The page a phone sees on the setup hotspot."),
    (MGMT_UNIT, "Hotspot", "The Wi-Fi network that brings a phone to the dashboard. "
     "Its program also runs while that network is off: see the page Hotspot."),
    ("sentinel-mgmt-proxy.socket", "Hotspot page", "Offers the dashboard on the hotspot."),
    ("sentinel-tripwire.service", "Tripwire", "Listens for devices that search the network, and "
     "keeps false doors. It runs, but only waits, while its switch is off."),
    ("sentinel-witness.socket", "Scan witness", "Counts what a scan sends, for its receipt. It "
     "waits, and works only while a scan runs."),
    ("cloudflared.service", "Web tunnel", "Makes the dashboard reachable from the internet, "
     "through Cloudflare."),
    ("sentinel-tunnel.service", "Second tunnel", "The same through ngrok."),
    ("suricata.service", "Suricata", "Watches the network traffic for attacks."),
    ("sentinel-feeds.timer", "Daily update", "Looks once a day for data that has become old."),
)


def read_services(facts: Facts) -> dict:
    said = F._ask(["systemctl", "show", "--no-pager", "--timestamp=unix", "--property=Id,LoadState,"
                   "ActiveState,SubState,UnitFileState,StateChangeTimestamp,"
                   "StateChangeTimestampMonotonic", *(s[0] for s in SERVICES)])
    states = {}
    for part in said.split("\n\n"):
        values = dict(line.split("=", 1) for line in part.splitlines() if "=" in line)
        states[values.get("Id")] = values
    out = []
    for unit, title, about in SERVICES:
        now = states.get(unit)
        if now is None:                         # systemd could not be asked
            out.append(Service(unit, title, about=about))
            continue
        state, after = now.get("ActiveState", ""), now.get("StateChangeTimestampMonotonic", "")
        if now.get("SubState", "").startswith("auto-restart"):
            state = "failed"                    # it has crashed; systemd is about to try again
        out.append(Service(
            unit, title, state, now.get("LoadState") == "loaded",
            _since_start(int(after) / 10**6) if after.isdigit() and int(after) else None,
            now.get("UnitFileState", "").startswith("enabled"), about))
    facts.cache["provisioning began"] = _began(states.get(PROV_UNIT, {}))
    return {"services": tuple(out)}


def _began(unit: dict) -> Optional[datetime]:
    """Since when a service runs by the clock of that moment, to compare with what the service
    itself has noted since. None when it does not run."""
    at = unit.get("StateChangeTimestamp", "").removeprefix("@")
    return datetime.fromtimestamp(int(at), timezone.utc) \
        if unit.get("ActiveState") == "active" and at.isdigit() and int(at) else None


def _software(root: Path) -> List[Tuple[str, str]]:
    """Version and commit."""
    try:
        version = metadata.version("sentinel")
    except metadata.PackageNotFoundError:
        version = ""
    said = F._ask(["git", "-C", str(root), "log", "-1", "--format=%h %cI"]).split()
    at = F._time(said[1]) if len(said) == 2 else None
    return [("Sentinel", version), ("Commit", said[0] if at else ""),
            ("From", at.strftime("%-d %b %Y") if at else "")]


def read_about(facts: Facts) -> dict:
    if not all(value for _, value in facts.cache.get("software", (("", ""),))):
        facts.cache["software"] = _software(Path(facts.config.root))
    # what was found stays: a later commit does not run before a restart
    release = dict(line.split("=", 1) for line in _read(ETC / "os-release").splitlines()
                   if "=" in line)
    debian = _read(ETC / "debian_version") or release.get("VERSION_ID", "").strip('"')
    memory = re.search(r"^MemTotal:\s+(\d+) kB", _read(PROC / "meminfo"), re.MULTILINE)
    rows = [*facts.cache["software"],
            ("Host name", socket.gethostname()), ("Model", _read(BOARD)),
            ("Memory", f"{round(int(memory[1]) / 2**20)} GB" if memory else ""),
            ("Disk", size(shutil.disk_usage(facts.config.root).total)),
            ("Debian", " ".join(filter(None, (debian, release.get("VERSION_CODENAME", ""))))),
            ("Kernel", platform.release()), ("Python", platform.python_version())]
    return {"about": About(tuple((label, value or "unknown") for label, value in rows))}


def read_powers(facts: Facts) -> dict:
    """What the panel may do, asked of logind for this very process. Whether it may restart the
    dashboard cannot be asked, but the one rule file allows all three
    (deploy/polkit/50-sentinel-panel.rules)."""
    def allowed(what: str) -> bool:
        return F._ask(["busctl", "call", "org.freedesktop.login1", "/org/freedesktop/login1",
                       "org.freedesktop.login1.Manager", what]).split() == ["s", '"yes"']
    restart, off = allowed("CanReboot"), allowed("CanPowerOff")
    return {"powers": (("dashboard",) if restart and off else ())
            + (("restart",) if restart else ()) + (("off",) if off else ())}


SOURCES = (
    # "links" needs to know since when Provisioning runs
    Source("services", read_services, 60, 300, ("network", "services"), 10, direct=True),
    # the idle screen shows the signal, and whether there is internet
    Source("links", read_links, 900, 60, ("network",), 5, direct=True),
    Source("feeds", read_feeds, 300, 1800, ("data",), 30, late=True, direct=True),
    # for "Restart or off" and for "Restart network" as well: these would cut it off
    Source("updating", read_updating, 30, 600, ("data", "off", "network"), 3, direct=True),
    Source("tools", read_tools, 1800, 7200, ("data",), 60, late=True, direct=True),
    Source("about", read_about, 3600, 7200, direct=True),
    Source("powers", read_powers, 300, 3600, ("off",), 15, direct=True),
)
