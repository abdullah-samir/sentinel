# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.wifi_scan — passive Wi-Fi reconnaissance with airodump-ng (Phase 1).

**PASSIVE / OBSERVE-ONLY.** This module listens for 802.11 beacons/probes and
lists the networks and clients in range. It never transmits, deauthenticates,
injects, or attacks — airodump-ng is invoked without any `--deauth`/injection
option, and no `aireplay`/`airmon-ng` is used.

WHOSE network is it? An assessment covers the lab, not the street. A network is the
lab's own when its access point is one of the scanned hosts, when the appliance itself is
connected to it, or when it is listed in ``wifi_own_networks``; only those get findings
with a severity. Everybody else's networks are listed as surroundings and summed up in
one informational note.

A Wi-Fi client whose MAC belongs to a host recon found IS that host: the host is annotated
(``extra["wifi"]``: access point, network, signal) instead of being listed a second time.

Both bands: each gets an adapter that can listen there, if there is one (``core/listening.py``
decides, by what the adapters can do, never by a name). Two of them listen at the same time, one
that hears both takes turns. A band on which none can listen is only searched for networks
(``core/airsearch.py``, passive as well): then its networks are listed, but not the devices.
What was done where is written down in ``stats["wifi"]`` (``core/ears_words.py``).
`deploy/wifi-monitor-setup.sh` installs the driver of the 2.4 GHz stick, `sentinel wifi-check`
says which adapters can listen.

Safety:
  * We enable monitor mode with `iw`/`ip` on those adapters only. We do **not** run
    `airmon-ng check kill` or otherwise touch NetworkManager/wpa_supplicant, so
    the Pi's own networking and your SSH session are never dropped.
  * We refuse to use the interface that carries the default route or the active
    SSH connection (self-lockout guard).
  * Each adapter is restored to managed mode on finish AND on any error, and the
    temporary airodump capture files are always deleted (even on error). The frame
    capture is only read for the WPS announcement in access points' own beacons.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from shutil import which
from typing import Dict, List, Optional, Sequence, Tuple

from core import adapters, airsearch, bands, ears_words, listening, state as _state
from core.airodump import ears, essid as _essid, parse_csv as _parse_airodump_csv, strength
from core.device_kinds import same_device
from core.module import Module, Manifest
from core.oui import hosts_by_mac, is_private_mac, mac_key, maker_for
from core.radio import settings
from core.registry import register
from core.schema import Severity
from core.state import interface_safety_check

# Drivers known to provide monitor mode for the WN722N v2/v3: the out-of-tree
# `rtl8188eus` (what the setup helper installs on older kernels) AND the in-kernel
# `rtl8xxxu`, which supports monitor mode on kernel 6.13+ where the out-of-tree
# driver no longer builds. This set is ADVISORY (used only for clearer messaging);
# availability is decided by what the kernel says that an adapter can do
# (``core/adapters.py``), not by a driver name.
MONITOR_DRIVERS = {"rtl8188eus", "rtl8xxxu"}

# The frame capture is a temporary file on the SD card: a long scan of a busy channel
# ends early rather than filling it.
_MAX_CAPTURE_BYTES = 200 * 1024 * 1024


# --------------------------------------------------------------------------- #
# low-level helpers (module-level so tests can monkeypatch them)
# --------------------------------------------------------------------------- #
def _priv(args: List[str]) -> List[str]:
    """Prefix `sudo -n` to a privileged command when we are NOT already root.

    The app/dashboard runs as the unprivileged `sentinel` user, but putting the
    adapter into monitor mode (iw/ip) and capturing (airodump-ng) need root.
    `sudo -n` never prompts — a missing sudoers rule fails fast (rc 1) with a
    clear message instead of hanging. The tightly-scoped rule (iw, ip,
    airodump-ng, and nmap for the scan) lives in deploy/sudoers.d/sentinel-wifi."""
    if os.geteuid() == 0:
        return list(args)
    return ["sudo", "-n", *args]


def _run_cmd(args: List[str], timeout: int = 10) -> Tuple[int, str]:
    """Run a command with an explicit arg list (never shell=True). Returns
    (returncode, stdout+stderr). Never raises — a missing binary yields (127, "")."""
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=timeout, check=False)
        return p.returncode, ((p.stdout or "") + (p.stderr or ""))
    except Exception:  # noqa: BLE001 — detection/cleanup must never crash a run
        return 127, ""


def _sys_net() -> Path:
    return Path("/sys/class/net")


def _wifi_interfaces() -> List[str]:
    """Names of 802.11 interfaces (those with a wireless/phy80211 sysfs node)."""
    out = []
    try:
        for d in sorted(_sys_net().iterdir()):
            if (d / "wireless").exists() or (d / "phy80211").exists():
                out.append(d.name)
    except OSError:
        return []
    return out


def _iface_driver(iface: str) -> str:
    """The kernel driver module bound to `iface` (basename of the driver
    symlink), lowercased; "" if unknown."""
    try:
        link = os.readlink(str(_sys_net() / iface / "device" / "driver"))
        return os.path.basename(link).lower()
    except OSError:
        return ""


# Default-route / SSH interface detection lives ONCE in core.state so the
# self-lockout guard here and the central interface-safety check share a single
# implementation. These module-level aliases keep the historic names (and keep
# them monkeypatchable in this module's tests); everything below calls them via
# the module global, so a test that rebinds them is honored.
_default_route_iface = _state.default_route_iface
_ssh_iface = _state.ssh_iface


def _self_link_reason(iface: str) -> str:
    """Non-empty reason to REFUSE `iface` because using it would drop the Pi's
    own connectivity (default route or active SSH).

    Delegates to the shared guard in core.state, passing this module's
    (patchable) detectors so there is one implementation, not two."""
    return _state.self_link_reason(iface, route_fn=_default_route_iface,
                                   ssh_fn=_ssh_iface)


def _radio(config) -> bool:
    return getattr(config, "radio_enabled", True) is not False


def _wanted(config) -> List[int]:
    return listening.wanted(config, getattr(config, "wifi_scan_channel", ""))


def _nobody(config, held: listening.Held) -> str:
    """Why nobody can listen, and what to do about it."""
    deaf = "" if held.failed else _deaf_adapter(config)
    if deaf:
        return (f"{deaf} (driver '{_iface_driver(deaf) or 'unknown'}') does not support "
                "monitor mode — run deploy/wifi-monitor-setup.sh "
                "(and reboot if it says to), then `sentinel wifi-check`")
    why = held.missing.get("2.4") or next(iter(held.missing.values()), "")
    if held.failed or " in use" in why:
        return why
    return f"{why.rstrip('.')} (run `sentinel wifi-check`)"


def _check(iface: str, **how) -> Tuple[bool, str]:
    return interface_safety_check(iface, route_fn=_default_route_iface, ssh_fn=_ssh_iface, **how)


def _run_id(ctx) -> str:
    return getattr(getattr(ctx.store, "run", None), "run_id", "") or "wifi_scan"


def _stop(ctx):
    return getattr(ctx, "should_stop", None) or (lambda: False)


def _scan_label(ctx) -> str:
    """Human-readable holder label for busy attribution in the UI (the workflow
    this scan runs under), e.g. 'Wi-Fi scan / Full Audit'."""
    wf = (getattr(ctx, "workflow", "") or "").replace("_", " ").replace("-", " ").strip()
    wf = wf.title() if wf else ""
    return f"Wi-Fi scan / {wf}" if wf else "Wi-Fi scan"


# --- driver diagnostics (for `sentinel wifi-check`) ------------------------ #
def _module_loaded() -> str:
    """Which RTL8188EUS driver is loaded: "rtl8188eus" (new), "r8188eu" (old
    in-kernel), or "" (none)."""
    try:
        text = Path("/proc/modules").read_text()
    except OSError:
        return ""
    names = {ln.split()[0] for ln in text.splitlines() if ln.split()}
    if "rtl8188eus" in names:
        return "rtl8188eus"
    if "r8188eu" in names or "8188eu" in names:
        return "r8188eu"
    return ""


def _dkms_has_rtl() -> bool:
    if which("dkms") is None:
        return False
    rc, out = _run_cmd(["dkms", "status"], timeout=8)
    return "rtl8188eus" in out.lower()


def _deaf_adapter(config) -> str:
    """A USB adapter that could be used, if its driver let it listen; "" when there is none."""
    there = adapters.abilities()
    own = adapters.taken(config, there, in_use=False)
    return next((i for i, a in sorted(there.items()) if a.usb and not a.listen and i not in own),
                "")


def wifi_check(config) -> dict:
    """Diagnostics for the Wi-Fi monitor adapters (driver / module / interface /
    monitor capability). Pure data; the CLI formats it."""
    default_if = _default_route_iface() or ""
    held = listening.expected(config, listening.wanted(config))
    who = {b: p.iface for p in held.posts for b in p.bands}
    adapter = who.get("2.4") or who.get("5") or _deaf_adapter(config)
    # The driver actually bound to the detected adapter is the precise signal of
    # readiness (more reliable than scanning /proc/modules).
    bound = _iface_driver(adapter) if adapter else ""
    monitor_ok = bool(held.posts)
    known_driver = bound in MONITOR_DRIVERS
    notes: List[str] = []
    if adapter and not monitor_ok:
        notes.append(f"the '{bound or 'unknown'}' driver on the adapter does not "
                     "advertise monitor mode — run deploy/wifi-monitor-setup.sh "
                     "(and reboot if it says to)")
    if adapter and adapter == default_if:
        notes.append(f"{adapter} is the default-route interface — it will be refused "
                     "as a scan target (self-lockout guard)")
    # Readiness is driven by ACTUAL monitor capability (iw), not the driver name.
    ready = monitor_ok and adapter != default_if
    return {
        "driver_dkms": _dkms_has_rtl(),
        "module_loaded": bound or _module_loaded(),
        "known_driver": known_driver,
        "wifi_interfaces": _wifi_interfaces(),
        "default_iface": default_if,
        "adapter_iface": adapter,
        "monitor_ok": monitor_ok,
        "ears": {b: who.get(b) or held.missing.get(b, "") for b in bands.BANDS},
        "ready": ready,
        "notes": notes,
    }


# --------------------------------------------------------------------------- #
# WPS: only the access points' own beacons say whether it is on
# --------------------------------------------------------------------------- #
_PCAP_ENDIAN = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
                b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}
_LINK_80211, _LINK_RADIOTAP = 105, 127
_WPS_ELEMENT = b"\x00\x50\xf2\x04"
_WPS_STATE, _WPS_LOCKED = 0x1044, 0x1057


def _wps_of_frame(frame: bytes) -> Optional[Tuple[str, dict]]:
    """``(bssid, {"locked": bool})`` when an 802.11 beacon or probe response announces
    WPS, else None."""
    if len(frame) < 36 or (frame[0] >> 2) & 3 != 0 or frame[0] >> 4 not in (5, 8):
        return None
    at = 36                                          # header 24 + fixed fields 12
    while at + 2 <= len(frame):
        element, size = frame[at], frame[at + 1]
        data = frame[at + 2:at + 2 + size]
        at += 2 + size
        if element != 221 or data[:4] != _WPS_ELEMENT:
            continue
        attrs, pos = {}, 4
        while pos + 4 <= len(data):
            kind, length = struct.unpack("!HH", data[pos:pos + 4])
            attrs[kind] = data[pos + 4:pos + 4 + length]
            pos += 4 + length
        if attrs.get(_WPS_STATE, b"\x00")[:1] in (b"\x01", b"\x02"):
            return (":".join(f"{b:02X}" for b in frame[16:22]),
                    {"locked": attrs.get(_WPS_LOCKED, b"\x00")[:1] == b"\x01"})
    return None


def _wps_from_capture(path: Path, max_bytes: int = _MAX_CAPTURE_BYTES) -> Dict[str, dict]:
    """``{BSSID: {"locked": bool}}`` for every access point in a pcap of 802.11 frames
    that announces WPS. Only beacons and probe responses are looked at. An absent, cut-off
    or foreign file yields what was readable; never raises."""
    out: Dict[str, dict] = {}
    try:
        with open(path, "rb") as fh:
            head = fh.read(24)
            order = _PCAP_ENDIAN.get(head[:4])
            if order is None or len(head) < 24:
                return out
            link = struct.unpack(order + "I", head[20:24])[0]
            if link not in (_LINK_80211, _LINK_RADIOTAP):
                return out
            while fh.tell() < max_bytes:
                record = fh.read(16)
                if len(record) < 16:
                    break
                size = struct.unpack(order + "IIII", record)[2]
                if size > 262144:                    # no frame is that long: damaged file
                    break
                frame = fh.read(size)
                if link == _LINK_RADIOTAP and len(frame) >= 4:
                    frame = frame[struct.unpack("<H", frame[2:4])[0]:]
                seen = _wps_of_frame(frame)
                if seen:
                    out[seen[0]] = seen[1]
    except (OSError, struct.error):
        pass
    return out


# --------------------------------------------------------------------------- #
# which networks belong to the lab
# --------------------------------------------------------------------------- #
def _own_macs() -> set:
    """The appliance's own interface addresses."""
    out = set()
    try:
        for d in _sys_net().iterdir():
            try:
                out.add(mac_key((d / "address").read_text()))
            except OSError:
                continue
    except OSError:
        pass
    return out - {"", "00:00:00:00:00:00"}


def _iw_text(value: str) -> str:
    """A network name as `iw` prints it, turned back into the name: a backslash and every
    byte outside plain ASCII come as \\xNN, and airodump writes the name as it is."""
    raw = re.sub(rb"\\x([0-9A-Fa-f]{2})", lambda m: bytes.fromhex(m.group(1).decode()),
                 value.encode("utf-8", errors="replace"))
    return _essid(raw.decode("utf-8", errors="replace"))


def _associated(exclude: Sequence[str] = ()) -> List[Tuple[str, str]]:
    """``[(BSSID, SSID)]`` the appliance's other Wi-Fi interfaces are connected to."""
    out = []
    for iface in _wifi_interfaces():
        if iface in exclude:
            continue
        _rc, text = _run_cmd(["iw", "dev", iface, "link"], timeout=8)
        bssid = re.search(r"Connected to ([0-9A-Fa-f:]{17})", text or "")
        ssid = re.search(r"^\s*SSID: (.+)$", text or "", re.M)
        if bssid:
            out.append((mac_key(bssid.group(1)), _iw_text(ssid.group(1)) if ssid else ""))
    return out


class OwnNetworks:
    """Decides whether an access point is part of the lab, and why. ``mine`` and ``not_mine``
    are what its owner has answered on the page Radio. Anybody can give his access point our
    name, so one of ``not_mine`` is never the lab's by its name."""

    def __init__(self, configured: str = "", associated=(), hosts: Optional[dict] = None,
                 mine=(), not_mine=()) -> None:
        entries = [e.strip() for e in (configured or "").split(",") if e.strip()]
        self._bssids = {mac_key(e): "listed in wifi_own_networks" for e in entries if mac_key(e)}
        self._ssids = {e: "listed in wifi_own_networks" for e in entries if not mac_key(e)}
        self._not_mine = {mac_key(b) for b in not_mine}
        for bssid in mine:
            self._bssids.setdefault(mac_key(bssid), "you have marked it as yours")
        for bssid, ssid in associated:
            self._bssids.setdefault(bssid, "the appliance is connected to it")
            if ssid:
                self._ssids.setdefault(ssid, "the appliance is connected to this network")
        self._hosts = hosts or {}

    def why(self, bssid: str, essid: str) -> str:
        """The reason the network counts as the lab's own, '' when it does not."""
        return self.by(bssid, essid)[1]

    def by(self, bssid: str, essid: str) -> Tuple[str, str]:
        """("address", "host" or "name", the reason in words), ("", "") when it is not the
        lab's. Only the first two prove that it is; by its name alone it may be an impostor."""
        mac = mac_key(bssid)
        if mac in self._bssids:
            return "address", self._bssids[mac]
        host = self.host(mac)
        if host:
            return "host", f"its access point is the scanned host {host}"
        why = self._ssids.get(essid, "") if essid and mac not in self._not_mine else ""
        return ("name", why) if why else ("", "")

    def host(self, bssid: str) -> str:
        """The scanned host whose access point this is, "" when there is none."""
        mac = mac_key(bssid)
        # a router numbers its LAN port and its radios in a row
        return next((assets[0].ip for host_mac, assets in self._hosts.items()
                     if same_device(mac, host_mac, router=True)), "")


# --------------------------------------------------------------------------- #
# what each adapter has heard
# --------------------------------------------------------------------------- #
@dataclass
class _Heard:
    """What one adapter heard at its post."""
    post: listening.Post
    seconds: float = 0.0
    aps: List[dict] = field(default_factory=list)
    clients: List[dict] = field(default_factory=list)
    wps: Dict[str, dict] = field(default_factory=dict)
    ended: str = ""                        # why airodump-ng ended by itself
    error: str = ""

    @property
    def listened(self) -> bool:
        """Is it certain that it could hear? One that has heard nobody at all may be deaf."""
        return bool(self.aps or self.clients)


def _joined(heard: Sequence[_Heard]) -> Tuple[List[dict], List[dict], Dict[str, dict]]:
    """The tables of all adapters as one. An access point that several have heard counts as the
    one that heard more of its calls says; a device as the one says that knows its access point,
    then the one that heard more of it: it may have changed the band in the meantime."""
    aps: Dict[str, dict] = {}
    clients: Dict[str, dict] = {}
    wps: Dict[str, dict] = {}
    for h in heard:
        for ap in h.aps:
            bssid = mac_key(ap["bssid"]) or ap["bssid"]
            if bssid not in aps or (ap["beacons"] or 0) > (aps[bssid]["beacons"] or 0):
                aps[bssid] = ap
        for c in h.clients:
            mac = mac_key(c["mac"]) or c["mac"]
            if mac not in clients or _worth(c) > _worth(clients[mac]):
                clients[mac] = c
        wps.update(h.wps)
    return list(aps.values()), list(clients.values()), wps


def _worth(client: dict) -> tuple:
    return bool(mac_key(client["bssid"])), strength(client["signal"]) is not None, \
        client["packets"] or 0


# --------------------------------------------------------------------------- #
# the module
# --------------------------------------------------------------------------- #
@register
class WifiScan(Module):
    manifest = Manifest(
        name="red.wifi_scan",
        category="red",
        title="Wi-Fi scan (airodump-ng)",
        description="Passive 802.11 reconnaissance: list APs and clients in range "
                    "(observe only — never transmits, deauths, or injects).",
        requires_tools=["airodump-ng"],
        requires_hw=["wifi_monitor"],
        provides=["wifi_aps", "wifi_clients"],
        phase="1",
        display="Wi-Fi scan (airodump-ng)",
    )

    # --- availability -----------------------------------------------------
    def is_available(self, ctx) -> Tuple[bool, str]:
        if which("airodump-ng") is None:
            return (False, "airodump-ng not installed (apt install aircrack-ng)")
        try:
            held = listening.expected(ctx.config, _wanted(ctx.config))
            reasons = [_self_link_reason(p.iface) for p in held.posts]
            if not all(reasons) or adapters.pick(ctx.config, "search", in_use=True)[0]:
                return (True, "")
            return (False, reasons[0] if reasons else _nobody(ctx.config, held))
        except Exception as e:  # noqa: BLE001 — probe must never raise
            return (False, f"adapter detection failed: {e}")

    # --- monitor-mode control (iw/ip via sudo -n; NEVER airmon-ng) --------
    def _enable_monitor(self, ctx, iface: str) -> None:
        ctx.log.info("wifi_scan: enabling monitor mode on %s via iw/ip "
                     "(NOT airmon-ng; the Pi's networking is untouched)", iface)
        _run_cmd(_priv(["ip", "link", "set", iface, "down"]))
        rc, out = _run_cmd(_priv(["iw", "dev", iface, "set", "type", "monitor"]))
        _run_cmd(_priv(["ip", "link", "set", iface, "up"]))
        if rc != 0:
            hint = ("needs root — the sudoers rule for iw/ip is missing "
                    "(see deploy/sudoers.d/sentinel-wifi)") if os.geteuid() != 0 \
                else "iw rejected the mode change"
            raise RuntimeError(f"could not set {iface} to monitor mode (rc={rc}; {hint})"
                               + (f": {out.strip()}" if out.strip() else ""))

    def _set_channel(self, ctx, iface: str, channel: str) -> None:
        rc, _out = _run_cmd(_priv(["iw", "dev", iface, "set", "channel", channel]))
        if rc != 0:
            raise RuntimeError(f"{iface} cannot be put on channel {channel}")

    def _take_post(self, ctx, post: listening.Post) -> None:
        self._enable_monitor(ctx, post.iface)
        if len(post.channels) == 1:
            self._set_channel(ctx, post.iface, str(post.channels[0]))

    def _restore_managed(self, ctx, iface: str) -> None:
        """Guaranteed cleanup — return the adapter to managed mode. Defensive:
        never raises, so it is safe to call from a finally block."""
        try:
            _run_cmd(_priv(["ip", "link", "set", iface, "down"]))
            _run_cmd(_priv(["iw", "dev", iface, "set", "type", "managed"]))
            _run_cmd(_priv(["ip", "link", "set", iface, "up"]))
            ctx.log.info("wifi_scan: restored %s to managed mode", iface)
        except Exception as e:  # noqa: BLE001
            ctx.log.error("wifi_scan: failed to restore %s to managed: %s", iface, e)

    def _run_airodump(self, ctx, iface: str, outdir: Path, duration: int,
                      channel: str) -> str:
        """Run airodump-ng PASSIVELY for `duration` seconds, writing its CSV and the
        frames it heard to `outdir`. No injection/deauth options are ever passed. Ends
        early when the operator stops the run or the capture grows too large. Returns
        why airodump ended by itself, '' when it ran until it was told to stop."""
        prefix = str(outdir / "scan")
        args = ["airodump-ng", "--output-format", "pcap,csv", "--write-interval", "1",
                "-w", prefix]
        if channel:
            args += ["-c", channel]
        args.append(iface)
        args = _priv(args)            # airodump needs root to capture on the monitor iface
        try:
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        except FileNotFoundError:
            raise RuntimeError("airodump-ng not found")
        stop = getattr(ctx, "should_stop", None) or (lambda: False)
        started = time.monotonic()
        while True:
            left = duration - (time.monotonic() - started)
            if left <= 0 or stop() or self._capture_size(outdir) > _MAX_CAPTURE_BYTES:
                break                            # normal end: it runs until told to stop
            try:
                rc = proc.wait(timeout=min(1.0, left))
            except subprocess.TimeoutExpired:
                continue
            return (f"airodump-ng ended by itself after "
                    f"{time.monotonic() - started:.0f}s of {duration}s (exit code {rc})")
        # SIGINT (not SIGTERM/SIGKILL): airodump handles it, writes a final CSV,
        # and exits cleanly. Under `sudo` this is forwarded to airodump, so the
        # root process does not linger holding the interface in monitor mode.
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGINT)  # second nudge, then give up gracefully
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
        return ""

    @staticmethod
    def _capture_size(outdir: Path) -> int:
        try:
            return sum(p.stat().st_size for p in outdir.glob("*.cap"))
        except OSError:
            return 0

    def _read_wps(self, outdir: Path) -> Dict[str, dict]:
        out: Dict[str, dict] = {}
        for p in sorted(outdir.glob("*.cap")):
            out.update(_wps_from_capture(p))
        return out

    def _read_csv(self, outdir: Path) -> str:
        """Return the airodump AP/station CSV text (not the .kismet/.log CSVs)."""
        best = ""
        try:
            for p in sorted(outdir.glob("*.csv")):
                if ".kismet" in p.name or ".log" in p.name:
                    continue
                txt = p.read_text(encoding="utf-8", errors="replace")
                if "BSSID," in txt and len(txt) >= len(best):
                    best = txt
        except OSError:
            return best
        return best

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        if which("airodump-ng") is None:
            self._skip(ctx, "airodump-ng not installed")
            return
        outdir = None
        try:
            channels = _wanted(ctx.config)
            if not channels:
                self._skip(ctx, f"there is no Wi-Fi channel {ctx.config.wifi_scan_channel}")
                return
            outdir = self._make_outdir(ctx.config)
            self._scan(ctx, channels, outdir)
        except Exception as e:  # noqa: BLE001 — a scan failure must not crash the run
            ctx.log.error("wifi_scan failed: %s", e)
            self._error(ctx, "(wifi)", str(e))
        finally:
            if outdir is not None:
                self._cleanup(outdir)                # guaranteed temp cleanup

    def _scan(self, ctx, channels: List[int], outdir: Path) -> None:
        """Listen with every adapter there is for it, search where none can, tell."""
        # ``hold`` claims each adapter with a friendly label, for who else wants it, after
        # refusing the default-route / active-SSH interface and a busy one; a radio feature
        # gives a borrowed one back as soon as a scan runs. Both are undone on finish AND error.
        with listening.hold(
                ctx.config, channels, module=self.manifest.name, run_id=_run_id(ctx),
                label=_scan_label(ctx), on=lambda post: self._take_post(ctx, post),
                off=lambda iface: self._restore_managed(ctx, iface), log=ctx.log,
                check=_check) as held:
            heard, found = self._hear(ctx, held, channels, outdir)
        aps, clients, wps = _joined(heard)
        for f in found.rows if found else ():
            aps.append({**f.row(), "by": "search"})
            if f.wps:
                wps[f.bssid] = {"locked": f.locked}
        if aps or clients or not all(h.error for h in heard):
            self._emit(ctx, aps, clients, wps=wps, listeners=[p.iface for p in held.posts])
        self._note(ctx, heard, found)
        if not held.posts:
            self._nobody_listened(ctx, held, found)
        for h in heard:
            self._doubts(ctx, h, alone=len(heard) == 1)
        ctx.log.info("wifi_scan: complete — %d AP(s), %d client(s)", len(aps), len(clients))

    def _hear(self, ctx, held: listening.Held, channels: List[int], outdir: Path
              ) -> Tuple[List[_Heard], Optional[airsearch.Search]]:
        """All at the same time, so that a second band costs the first one nothing."""
        there = bands.split(channels)
        # What an earlier step of this run has listened to needs no search any more.
        before = ears_words.of(ctx.store.annotation("wifi") or {"bands": {}})
        left = [c for b in held.missing if before[b] != ears_words.LISTENED for c in there[b]]
        for band, why in held.missing.items():
            ctx.log.info("wifi_scan: nobody listens on %s GHz: %s", band, why)
        seconds = listening.seconds(ctx.config, self.manifest.name, held.posts)
        with ThreadPoolExecutor(len(held.posts) + 1, "wifi-scan") as pool:
            looks = pool.submit(airsearch.search, ctx.config, left, _stop(ctx),
                                first=True) if left else None
            ears_ = [pool.submit(self._listen, ctx, p, outdir / p.iface, seconds)
                     for p in held.posts]
            return [e.result() for e in ears_], looks.result() if looks else None

    def _listen(self, ctx, post: listening.Post, outdir: Path, seconds: int) -> _Heard:
        """One adapter at its post. Never raises: the others go on."""
        out, began = _Heard(post), time.monotonic()
        try:
            outdir.mkdir(parents=True, exist_ok=True)
            fixed = bool(str(ctx.config.wifi_scan_channel or "").strip())
            # Without a list airodump-ng hops over 2.4 GHz by itself, and never leaves it.
            channel = ",".join(map(str, post.channels)) if fixed or "5" in post.bands else ""
            ctx.log.info("wifi_scan: capturing on %s for %ds (%s)", post.iface, seconds,
                         f"channel {channel}" if fixed else "channel-hopping on "
                         + " and ".join(f"{b} GHz" for b in post.bands))
            out.ended = self._run_airodump(ctx, post.iface, outdir, seconds, channel) or ""
            out.aps, out.clients = _parse_airodump_csv(self._read_csv(outdir))
            out.wps = self._read_wps(outdir)
        except Exception as e:  # noqa: BLE001
            ctx.log.error("wifi_scan failed: %s", e)
            out.error = str(e) or type(e).__name__
        cut = out.ended or out.error or _stop(ctx)()
        out.seconds = min(time.monotonic() - began, seconds) if cut else seconds
        return out

    def _note(self, ctx, heard: List[_Heard], found: Optional[airsearch.Search]) -> None:
        """Where this run has been, for whoever compares it with another one."""
        sure = [h for h in heard if h.listened]
        ears_words.note(ctx.store, [c for h in sure for c in h.post.channels],
                        ears_words.LISTENED, max((h.seconds for h in sure), default=0.0),
                        listening.each([(h.post, h.seconds) for h in sure]))
        ears_words.note(ctx.store, found.channels if found else (), ears_words.SEARCHED)

    # --- what the reader of the report has to know about the scan itself ---
    def _error(self, ctx, iface: str, why: str, where: str = "") -> None:
        ctx.store.add_finding(
            module=self.manifest.name, type="module_status" if where else "module_error",
            severity=Severity.LOW, target=iface, title=f"Wi-Fi scan{where} failed",
            detail=why, evidence="airodump-ng",
            tags=["wireless", "diagnostic" if where else "error"])

    def _nobody_listened(self, ctx, held: listening.Held,
                         found: Optional[airsearch.Search]) -> None:
        why = _nobody(ctx.config, held)
        if held.failed:
            ctx.log.error("wifi_scan failed: %s", why)
            self._error(ctx, "(wifi)", why)
        elif not found or not found.channels:
            self._skip(ctx, why)
        if found and found.channels:
            where = " and ".join(f"{b} GHz" for b in found.bands)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target="(wifi)", title="Wi-Fi scan only searched for networks",
                detail=f"No adapter could listen: {why.rstrip('.')}. So the networks on {where} "
                       "are listed, but no devices.",
                evidence=f"searched with {found.iface}", tags=["wireless", "searched"])

    def _doubts(self, ctx, h: _Heard, alone: bool) -> None:
        """An adapter that failed, gave up, or heard nobody at all. Where another one has listened
        on 2.4 GHz, its result stands: a doubt about 5 GHz must not spoil that."""
        gap = alone or "2.4" in h.post.bands
        where = "" if gap else " on 5 GHz"
        if h.error:
            self._error(ctx, h.post.iface, h.error, where)
        elif h.ended:
            ctx.log.warning("wifi_scan: %s", h.ended)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error" if gap else "module_status",
                severity=Severity.LOW, target=h.post.iface,
                title=f"Wi-Fi scan{where} ended early",
                detail=f"{h.ended}. The adapter may have been unplugged, or airodump-ng may "
                       "not be allowed to capture. What it had heard until then is "
                       "listed; a short or empty list does not mean nothing is on air.",
                evidence="airodump-ng", tags=["wireless", "error" if gap else "diagnostic"])
        elif not h.listened and not _stop(ctx)():
            # Monitor mode was accepted but airodump saw nothing. In a populated
            # area this usually means the driver's monitor RX does not actually
            # deliver frames — a known limitation of the in-kernel rtl8xxxu for
            # the RTL8188EU/EUS (iw advertises monitor, but no packets arrive).
            drv = _iface_driver(h.post.iface)
            text = ("If networks are in range this points to the driver not delivering monitor "
                    "frames — the in-kernel rtl8xxxu does not capture for this chip; "
                    "install the out-of-tree rtl8188eus driver (see "
                    "deploy/wifi-monitor-setup.sh).") if "2.4" in h.post.bands else \
                "Either no network on 5 GHz is in range, or the driver does not deliver what " \
                "the adapter hears. So this run says nothing about 5 GHz."
            ctx.store.add_finding(
                module=self.manifest.name, type="module_status",
                severity=Severity.INFO, target=h.post.iface,
                title=f"Wi-Fi scan captured no frames{where}",
                detail=f"Monitor mode enabled on {h.post.iface} (driver '{drv or '?'}') but "
                       f"airodump-ng captured 0 APs/clients in {h.seconds:.0f}s. {text}",
                evidence=f"0 APs after {h.seconds:.0f}s on driver {drv or '?'}",
                tags=["wireless", "diagnostic", *(["incomplete"] if gap else [])])

    # --- helpers ----------------------------------------------------------
    def _make_outdir(self, config) -> Path:
        base = getattr(config, "captures_dir", None)
        try:
            base = Path(base)
            base.mkdir(parents=True, exist_ok=True)
        except Exception:  # noqa: BLE001
            base = Path(tempfile.gettempdir())
        return Path(tempfile.mkdtemp(prefix="wifiscan-", dir=str(base)))

    def _cleanup(self, outdir: Path) -> None:
        shutil.rmtree(outdir, ignore_errors=True)    # removes csv/cap/netxml droppings

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("wifi_scan: skipped (%s)", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="module_status",
            severity=Severity.INFO, target="(wifi)",
            title="Wi-Fi scan skipped", detail=reason,
            evidence="", tags=["wireless", "skipped"],
        )

    def _emit(self, ctx, aps: List[dict], clients: List[dict], *,
              wps: Optional[Dict[str, dict]] = None, listeners: Sequence[str] = ()) -> None:
        hosts = hosts_by_mac(ctx.store.assets())
        # With SENTINEL_RADIO=0 nobody has been asked, and nobody could change an answer.
        said = settings.load(ctx.config) if _radio(ctx.config) else settings.Settings()
        own = OwnNetworks(getattr(ctx.config, "wifi_own_networks", "") or "",
                          _associated(listeners), hosts, said.mine, said.not_mine)
        wps = wps or {}
        by_bssid = {mac_key(ap["bssid"]) or ap["bssid"]: ap for ap in aps}
        neighbours = []
        for bssid, ap in by_bssid.items():
            ap["own_by"], ap["own"] = own.by(bssid, ap["essid"])
            ap["host"] = own.host(bssid)
            self._emit_ap(ctx, bssid, ap, wps.get(bssid), maker_for(bssid, ctx.config))
            for host in hosts.get(bssid, []):
                self._annotate(ctx, host.ip, bssid, ap, ap["signal"], role="access point")
            if not ap["own"]:
                neighbours.append(ap)
        self._neighbour_note(ctx, neighbours)
        self._emit_clients(ctx, clients, by_bssid, hosts)

    def _emit_ap(self, ctx, bssid: str, ap: dict, wps: Optional[dict], vendor: str) -> None:
        enc = ap["encryption"]
        extra = {"observed_by": ap.get("by", "airodump-ng"),
                 "network": "own" if ap["own"] else "neighbour"}
        if ap["own"]:
            extra["own_because"] = ap["own"]
            extra["own_by"] = ap["own_by"]
        if ap["beacons"] is not None:            # how much the entry is worth
            extra["beacons"] = ap["beacons"]
        if wps is not None:
            extra["wps"] = "locked" if wps.get("locked") else "on"
        ctx.store.add_asset(
            ip=bssid, kind="wifi_ap", mac=bssid, alive=True, vendor=vendor,
            hostname=ap["essid"], ssid=ap["essid"], channel=ap["channel"],
            encryption=enc, signal=ap["signal"], extra=extra)
        if not ap["own"]:
            return                               # somebody else's: listed, not assessed
        label = ap["essid"] or "<hidden>"
        ev = f"BSSID {bssid} ch {ap['channel'] or '?'} enc {enc or 'unknown'}"
        why = f" It is one of the lab's networks: {ap['own']}."
        whose = [f"asset:{ap['host']}"] if ap["host"] else []
        if enc == "OPEN":
            ctx.store.add_finding(
                module=self.manifest.name, type="wifi_open",
                severity=Severity.MEDIUM, target=bssid,
                title=f"Open Wi-Fi network: {label}",
                detail="No encryption — any client's traffic is observable." + why,
                evidence=ev, tags=["wireless", "open", "wifi_ap", "own_network", *whose],
            )
        elif "WEP" in enc:
            ctx.store.add_finding(
                module=self.manifest.name, type="wifi_wep",
                severity=Severity.MEDIUM, target=bssid,
                title=f"WEP Wi-Fi network: {label}",
                detail="WEP is broken/legacy encryption and trivially cracked." + why,
                evidence=ev, tags=["wireless", "wep", "wifi_ap", "own_network", *whose],
            )
        if wps is not None:
            locked = bool(wps.get("locked"))
            ctx.store.add_finding(
                module=self.manifest.name, type="wifi_wps",
                severity=Severity.INFO if locked else Severity.LOW, target=bssid,
                title=f"WPS enabled: {label}" + (" (locked)" if locked else ""),
                detail="The access point announces Wi-Fi Protected Setup. Where it accepts a "
                       "PIN, the PIN can be guessed and gives away the Wi-Fi password."
                       + (" It reports that it is locked, i.e. it refuses PINs at the "
                          "moment." if locked else "") + why,
                evidence=ev + " WPS", tags=["wireless", "wps", "wifi_ap", "own_network", *whose],
            )

    def _neighbour_note(self, ctx, neighbours: List[dict]) -> None:
        """One line about everybody else's networks: context, not a weakness of the lab."""
        if not neighbours:
            return
        weak = sum(1 for ap in neighbours
                   if ap["encryption"] == "OPEN" or "WEP" in ap["encryption"])
        ctx.store.add_finding(
            module=self.manifest.name, type="wifi_neighbours", severity=Severity.INFO,
            target="(wifi)",
            title=f"{len(neighbours)} Wi-Fi network(s) in range belong to others",
            detail=f"They are listed as surroundings and not assessed; {weak} of them use no "
                   "or WEP encryption. If one is yours, add its name or BSSID to "
                   "wifi_own_networks (SENTINEL_WIFI_OWN_NETWORKS) to have it assessed.",
            evidence=f"{len(neighbours)} network(s), {weak} open or WEP",
            tags=["wireless", "neighbour"])

    def _annotate(self, ctx, ip: str, bssid: str, ap: Optional[dict], signal: str,
                  role: str = "client") -> None:
        wifi = {"role": role, "ap": bssid, "ssid": (ap or {}).get("essid", ""),
                "channel": (ap or {}).get("channel", ""), "signal": signal,
                "seen_by": (ap or {}).get("by", "airodump-ng")}
        # When Kismet has heard it before in this run, the strength of each ear is kept, and
        # when it was first and last heard: airodump's table does not say that.
        before = next((a.extra.get("wifi") for a in ctx.store.assets() if a.ip == ip), None)
        if several := ears(before, wifi["seen_by"], signal):
            wifi.update(heard=several, first=before.get("first"), last=before.get("last"))
        ctx.store.add_asset(ip=ip, extra={"wifi": {k: v for k, v in wifi.items() if v}})

    def _emit_clients(self, ctx, clients, by_bssid, hosts) -> None:
        mine = _own_macs()
        silent = self._silent_hosts(ctx)
        on_air = []
        for cl in clients:
            mac = mac_key(cl["mac"]) or cl["mac"]
            if mac in mine:
                continue                         # the appliance's own Wi-Fi connection
            joined = mac_key(cl["bssid"])        # '' = "(not associated)"
            if mac in by_bssid:                  # a repeater: an access point that is also
                if joined:                       # connected to another one
                    ctx.store.add_asset(ip=mac, extra={"uplink": joined})
                continue
            ap = by_bssid.get(joined)
            owners = hosts.get(mac, [])
            if len(owners) == 1:
                self._annotate(ctx, owners[0].ip, joined, ap, cl["signal"])
                continue
            extra = {"observed_by": "airodump-ng"}
            if cl["packets"] is not None:
                extra["packets"] = cl["packets"]
            if joined:
                extra["bssid"] = joined
            if ap:
                extra["network"] = "own" if ap["own"] else "neighbour"
            if owners:                           # one radio answering for several hosts
                extra["answers_for"] = [a.ip for a in owners]
            vendor = maker_for(mac, ctx.config)
            if not vendor and is_private_mac(mac):
                extra["private_mac"] = True
            if mac in silent:
                extra["known_as"] = silent[mac]
                on_air.append((silent[mac], mac, cl["signal"]))
            ctx.store.add_asset(
                ip=mac, kind="wifi_client", mac=mac, alive=True, signal=cl["signal"],
                vendor=vendor, ssid=(ap or {}).get("essid", ""),
                channel=(ap or {}).get("channel", ""), extra=extra)
        # The roll call says the same with names and reasons.
        if on_air and not _radio(ctx.config):
            ctx.store.add_finding(
                module=self.manifest.name, type="wifi_known_host_on_air",
                severity=Severity.INFO, target=ctx.target or "(wifi)",
                title=f"{len(on_air)} known device(s) are on Wi-Fi but did not answer the scan",
                detail="Their radios were heard, so they are switched on, yet nothing at the "
                       "address they last used answered. They were not scanned: run the scan "
                       "again, or target them directly.",
                evidence="; ".join(f"{ip} ({mac}, {signal} dBm)"
                                   for ip, mac, signal in sorted(on_air)[:40]),
                tags=["wireless", "coverage"])

    @staticmethod
    def _silent_hosts(ctx) -> Dict[str, str]:
        """``{mac: last address}`` of the hosts recon remembers but got no answer from."""
        found = ctx.store.annotation("discovery") if hasattr(ctx.store, "annotation") else None
        silent = found.get("known_unresponsive") if isinstance(found, dict) else None
        return {mac_key(k.get("mac")): str(k.get("ip") or "") for k in silent or []
                if isinstance(k, dict) and mac_key(k.get("mac")) and k.get("ip")}
