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

Hardware: a monitor-capable USB adapter — the Alfa/TP-Link WN722N v2/v3
(Realtek RTL8188EUS). The adapter is found by **driver/chipset**, never by
interface name (we never assume `wlan1`). See `deploy/wifi-monitor-setup.sh` to
install the out-of-tree `rtl8188eus` DKMS driver and `sentinel wifi-check` to
verify it.

Safety:
  * We enable monitor mode with `iw`/`ip` on that ONE adapter. We do **not** run
    `airmon-ng check kill` or otherwise touch NetworkManager/wpa_supplicant, so
    the Pi's own networking and your SSH session are never dropped.
  * We refuse to use the interface that carries the default route or the active
    SSH connection (self-lockout guard).
  * The adapter is restored to managed mode on finish AND on any error, and the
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
from pathlib import Path
from shutil import which
from typing import Dict, List, Optional, Tuple

from core import state as _state
from core.device_kinds import same_device
from core.module import Module, Manifest
from core.oui import hosts_by_mac, is_private_mac, mac_key, maker_for
from core.registry import register
from core.schema import Severity
from core.state import get_interface_registry, interface_safety_check

# RTL8188EUS presents under one of these driver module names (new out-of-tree
# `rtl8188eus`, or the legacy in-kernel `r8188eu`) and these USB ids.
RTL_DRIVERS = {"rtl8188eus", "r8188eu", "8188eu"}
RTL_USB_IDS = {("0bda", "8179"), ("0bda", "0179"), ("2357", "010c"), ("0bda", "f179")}

# The Config default for wifi_iface (CLAUDE.md). It is NOT treated as an explicit
# pin — otherwise a stray `wlan1` would be assumed by name, which is exactly what
# this module must avoid. Only a deliberate override (env, or the dashboard/CLI
# option) counts as a pin.
_DEFAULT_WIFI_IFACE = "wlan1"

# Drivers known to provide monitor mode for the WN722N v2/v3: the out-of-tree
# `rtl8188eus` (what the setup helper installs on older kernels) AND the in-kernel
# `rtl8xxxu`, which supports monitor mode on kernel 6.13+ where the out-of-tree
# driver no longer builds. This set is ADVISORY (used only for clearer messaging);
# availability is decided by whether monitor mode actually works — verified live
# via `iw` supported-interface-modes (`_supports_monitor`) — not by a driver name.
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
    clear message instead of hanging. The tightly-scoped rule (exactly iw, ip,
    airodump-ng) lives in deploy/sudoers.d/sentinel-wifi."""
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


def _iface_usb_id(iface: str) -> Tuple[str, str]:
    """(idVendor, idProduct) for a USB-attached iface, walking up to the USB
    device node; ("", "") when not determinable."""
    dev = _sys_net() / iface / "device"
    for _ in range(5):                 # climb a few parents to the USB device
        try:
            vid = (dev / "idVendor").read_text().strip().lower()
            pid = (dev / "idProduct").read_text().strip().lower()
            if vid and pid:
                return vid, pid
        except OSError:
            pass
        try:
            dev = dev.resolve().parent
        except OSError:
            break
    return "", ""


def _is_rtl8188eus(iface: str) -> bool:
    if _iface_driver(iface) in RTL_DRIVERS:
        return True
    return _iface_usb_id(iface) in RTL_USB_IDS


# Default-route / SSH interface detection lives ONCE in core.state so the
# self-lockout guard here and the central interface-safety check share a single
# implementation. These module-level aliases keep the historic names (and keep
# them monkeypatchable in this module's tests); everything below calls them via
# the module global, so a test that rebinds them is honored.
_default_route_iface = _state.default_route_iface
_ssh_iface = _state.ssh_iface


def _iface_phy(iface: str) -> str:
    try:
        return (_sys_net() / iface / "phy80211" / "name").read_text().strip()
    except OSError:
        return ""


def _supports_monitor(iface: str) -> bool:
    """True if the adapter's phy advertises monitor mode (via `iw`)."""
    phy = _iface_phy(iface)
    args = ["iw", "phy", phy, "info"] if phy else ["iw", "list"]
    rc, out = _run_cmd(args, timeout=8)
    if rc != 0 and not out:
        return False
    return "monitor" in out.lower()


def _explicit_pin(config) -> str:
    """A deliberately-chosen interface override, or "". Honors env
    SENTINEL_WIFI_IFACE and a dashboard/CLI `config.wifi_iface` that was set to
    something other than the baked-in default — but never the default itself, so
    we don't assume `wlan1` by name."""
    env = (os.environ.get("SENTINEL_WIFI_IFACE") or "").strip()
    if env:
        return env
    cfgif = (getattr(config, "wifi_iface", "") or "").strip()
    if cfgif and cfgif != _DEFAULT_WIFI_IFACE:
        return cfgif
    return ""


def detect_adapter(config) -> Optional[str]:
    """The USB RTL8188EUS interface to scan with, found by **driver/chipset**,
    not by name. A deliberate operator override (`_explicit_pin`) wins when it
    names a present interface; otherwise auto-detect by chipset, skipping the
    default-route (built-in) interface so we never target the Pi's own uplink.
    Returns None if none found."""
    wifis = _wifi_interfaces()
    pin = _explicit_pin(config)
    if pin and pin in wifis:
        return pin
    default_if = _default_route_iface()
    for iface in wifis:
        if iface == default_if:
            continue
        if _is_rtl8188eus(iface):
            return iface
    return None


def _self_link_reason(iface: str) -> str:
    """Non-empty reason to REFUSE `iface` because using it would drop the Pi's
    own connectivity (default route or active SSH).

    Delegates to the shared guard in core.state, passing this module's
    (patchable) detectors so there is one implementation, not two."""
    return _state.self_link_reason(iface, route_fn=_default_route_iface,
                                   ssh_fn=_ssh_iface)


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


def wifi_check(config) -> dict:
    """Diagnostics for the Wi-Fi monitor adapter (driver / module / interface /
    monitor capability). Pure data; the CLI formats it."""
    wifis = _wifi_interfaces()
    default_if = _default_route_iface() or ""
    adapter = detect_adapter(config)
    # The driver actually bound to the detected adapter is the precise signal of
    # readiness (more reliable than scanning /proc/modules).
    bound = _iface_driver(adapter) if adapter else ""
    monitor_ok = bool(adapter) and _supports_monitor(adapter)
    known_driver = bound in MONITOR_DRIVERS
    notes: List[str] = []
    if adapter and not monitor_ok:
        if bound == "r8188eu":
            notes.append("the legacy r8188eu owns the adapter and does not support "
                         "monitor mode — run deploy/wifi-monitor-setup.sh then reboot")
        else:
            notes.append(f"the '{bound or 'unknown'}' driver on the adapter does not "
                         "advertise monitor mode — run deploy/wifi-monitor-setup.sh "
                         "(and reboot if it says to)")
    elif adapter and monitor_ok and not known_driver:
        notes.append(f"monitor mode works via the '{bound}' driver (not a recognised "
                     "name, but accepted because it supports monitor mode)")
    if adapter and adapter == default_if:
        notes.append(f"{adapter} is the default-route interface — it will be refused "
                     "as a scan target (self-lockout guard)")
    # Readiness is driven by ACTUAL monitor capability (iw), not the driver name.
    ready = bool(adapter) and adapter != default_if and monitor_ok
    return {
        "driver_dkms": _dkms_has_rtl(),
        "module_loaded": bound or _module_loaded(),
        "known_driver": known_driver,
        "wifi_interfaces": wifis,
        "default_iface": default_if,
        "adapter_iface": adapter or "",
        "monitor_ok": monitor_ok,
        "ready": ready,
        "notes": notes,
    }


# --------------------------------------------------------------------------- #
# airodump CSV parsing (pure function — easy to unit-test)
# --------------------------------------------------------------------------- #
def _norm_enc(privacy: str) -> str:
    """The encryption as shown. '' = not known: airodump leaves the column empty for a
    network it only overheard traffic of. That is not the same as an open one."""
    p = (privacy or "").strip().upper()
    if p in ("OPN", "OPEN", "NONE"):
        return "OPEN"
    return p


def _essid(value: str) -> str:
    """A network name as one printable line ('' when hidden). Anyone in range chooses it."""
    return "".join(c for c in (value or "") if c.isprintable()).strip()


def _parse_airodump_csv(text: str) -> Tuple[List[dict], List[dict]]:
    """Parse an airodump-ng CSV into (access_points, clients).

    The file has an AP table (header starts "BSSID,") then a blank line then a
    station table (header starts "Station MAC,"). Columns are matched by name so
    minor airodump version differences are tolerated. Nothing is quoted in this format,
    so a network name containing commas spreads over several columns and is put together
    again. (WPS is not in this file; see _wps_from_capture.)"""
    lines = [ln.rstrip("\r") for ln in (text or "").splitlines()]
    ap_hdr = next((i for i, ln in enumerate(lines) if ln.lstrip().startswith("BSSID,")), None)
    st_hdr = next((i for i, ln in enumerate(lines)
                   if ln.lstrip().startswith("Station MAC,")), None)

    def section(start: int, name_column: str) -> List[dict]:
        if start is None:
            return []
        header = [h.strip().lower() for h in lines[start].split(",")]
        rows = []
        for ln in lines[start + 1:]:
            if not ln.strip():
                break                  # blank line terminates the table
            vals = ln.split(",")
            extra = len(vals) - len(header)
            if extra > 0 and name_column in header:
                at = header.index(name_column)
                vals[at:at + extra + 1] = [",".join(vals[at:at + extra + 1])]
            vals = [v.strip() for v in vals] + [""] * (len(header) - len(vals))
            rows.append(dict(zip(header, vals)))
        return rows

    aps = []
    for r in section(ap_hdr, "essid"):
        bssid = r.get("bssid", "")
        if not bssid:
            continue
        aps.append({
            "bssid": bssid,
            "essid": _essid(r.get("essid", "")),
            "channel": (r.get("channel", "") or "").strip(),
            "encryption": _norm_enc(r.get("privacy", "")),
            "cipher": r.get("cipher", ""),
            "auth": r.get("authentication", ""),
            "signal": _power(r.get("power")),
        })

    clients = []
    for r in section(st_hdr, "probed essids"):
        mac = r.get("station mac", "")
        if not mac:
            continue
        clients.append({
            "mac": mac,
            "bssid": r.get("bssid", ""),
            "signal": _power(r.get("power")),
        })
    return aps, clients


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
def _power(value) -> str:
    """A signal in dBm as text, "" when unknown (airodump writes -1)."""
    text = str(value or "").strip()
    return "" if text == "-1" else text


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


def _associated(exclude: str = "") -> List[Tuple[str, str]]:
    """``[(BSSID, SSID)]`` the appliance's other Wi-Fi interfaces are connected to."""
    out = []
    for iface in _wifi_interfaces():
        if iface == exclude:
            continue
        _rc, text = _run_cmd(["iw", "dev", iface, "link"], timeout=8)
        bssid = re.search(r"Connected to ([0-9A-Fa-f:]{17})", text or "")
        ssid = re.search(r"^\s*SSID: (.+)$", text or "", re.M)
        if bssid:
            out.append((mac_key(bssid.group(1)), _iw_text(ssid.group(1)) if ssid else ""))
    return out


class OwnNetworks:
    """Decides whether an access point is part of the lab, and why."""

    def __init__(self, configured: str = "", associated=(), hosts: Optional[dict] = None) -> None:
        entries = [e.strip() for e in (configured or "").split(",") if e.strip()]
        self._bssids = {mac_key(e): "listed in wifi_own_networks" for e in entries if mac_key(e)}
        self._ssids = {e: "listed in wifi_own_networks" for e in entries if not mac_key(e)}
        for bssid, ssid in associated:
            self._bssids.setdefault(bssid, "the appliance is connected to it")
            if ssid:
                self._ssids.setdefault(ssid, "the appliance is connected to this network")
        self._hosts = hosts or {}

    def why(self, bssid: str, essid: str) -> str:
        """The reason the network counts as the lab's own, '' when it does not."""
        mac = mac_key(bssid)
        if mac in self._bssids:
            return self._bssids[mac]
        for host_mac, assets in self._hosts.items():
            # a router numbers its LAN port and its radios in a row
            if same_device(mac, host_mac, router=True):
                return f"its access point is the scanned host {assets[0].ip}"
        return self._ssids.get(essid, "") if essid else ""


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
            iface = detect_adapter(ctx.config)
        except Exception as e:  # noqa: BLE001 — probe must never raise
            return (False, f"adapter detection failed: {e}")
        if not iface:
            return (False, "no RTL8188EUS monitor adapter detected "
                           "(run `sentinel wifi-check`)")
        reason = _self_link_reason(iface)
        if reason:
            return (False, reason)
        # Availability is decided by whether monitor mode ACTUALLY works (checked
        # live via `iw` supported-interface-modes), not by a hardcoded driver
        # name — so both the out-of-tree `rtl8188eus` and the in-kernel `rtl8xxxu`
        # (monitor-capable on kernel 6.13+) are accepted.
        if not _supports_monitor(iface):
            drv = _iface_driver(iface)
            return (False, f"{iface} (driver '{drv or 'unknown'}') does not support "
                           "monitor mode — run deploy/wifi-monitor-setup.sh "
                           "(and reboot if it says to), then `sentinel wifi-check`")
        return (True, "")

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
        _run_cmd(_priv(["iw", "dev", iface, "set", "channel", channel]))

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
        cfg = ctx.config

        if which("airodump-ng") is None:
            self._skip(ctx, "airodump-ng not installed")
            return
        try:
            iface = detect_adapter(cfg)
        except Exception as e:  # noqa: BLE001
            self._skip(ctx, f"adapter detection failed: {e}")
            return
        if not iface:
            self._skip(ctx, "no RTL8188EUS monitor adapter detected")
            return
        reg = get_interface_registry(cfg)
        run_id = getattr(getattr(ctx.store, "run", None), "run_id", "") or "wifi_scan"
        # Central safety gate for this monitor-mode operation: refuse the
        # default-route / active-SSH interface and a busy interface (with the
        # holder's friendly name), before we touch the adapter.
        ok, reason = interface_safety_check(iface, run_id=run_id, reg=reg,
                                            route_fn=_default_route_iface,
                                            ssh_fn=_ssh_iface)
        if not ok:
            ctx.log.warning("wifi_scan: %s", reason)
            self._skip(ctx, reason)
            return
        # Atomically reserve it (friendly label for busy attribution in the UI).
        # The reservation is released in the finally below, on finish AND error.
        claimed, busy = reg.claim(iface, run_id, mode="monitor", label=_scan_label(ctx))
        if not claimed:
            ctx.log.warning("wifi_scan: %s", busy)
            self._skip(ctx, busy)
            return

        stop = getattr(ctx, "should_stop", None) or (lambda: False)
        duration = max(1, int(getattr(cfg, "wifi_scan_seconds", 30) or 30))
        channel = (getattr(cfg, "wifi_scan_channel", "") or "").strip()
        outdir = self._make_outdir(cfg)
        attempted = False
        try:
            self._enable_monitor(ctx, iface)
            attempted = True
            if channel:
                self._set_channel(ctx, iface, channel)
            ctx.log.info("wifi_scan: capturing on %s for %ds (%s)", iface, duration,
                         f"channel {channel}" if channel else "channel-hopping")
            ended = self._run_airodump(ctx, iface, outdir, duration, channel) or ""
            aps, clients = _parse_airodump_csv(self._read_csv(outdir))
            self._emit(ctx, aps, clients, wps=self._read_wps(outdir), iface=iface)
            if ended:
                ctx.log.warning("wifi_scan: %s", ended)
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_error", severity=Severity.LOW,
                    target=iface, title="Wi-Fi scan ended early",
                    detail=f"{ended}. The adapter may have been unplugged, or airodump-ng may "
                           "not be allowed to capture. What it had heard until then is "
                           "listed; a short or empty list does not mean nothing is on air.",
                    evidence="airodump-ng", tags=["wireless", "error"])
            elif not aps and not clients and not stop():
                # Monitor mode was accepted but airodump saw nothing. In a populated
                # area this usually means the driver's monitor RX does not actually
                # deliver frames — a known limitation of the in-kernel rtl8xxxu for
                # the RTL8188EU/EUS (iw advertises monitor, but no packets arrive).
                drv = _iface_driver(iface)
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_status",
                    severity=Severity.INFO, target=iface,
                    title="Wi-Fi scan captured no frames",
                    detail=(f"Monitor mode enabled on {iface} (driver '{drv or '?'}') but "
                            f"airodump-ng captured 0 APs/clients in {duration}s. If networks "
                            "are in range this points to the driver not delivering monitor "
                            "frames — the in-kernel rtl8xxxu does not capture for this chip; "
                            "install the out-of-tree rtl8188eus driver (see "
                            "deploy/wifi-monitor-setup.sh)."),
                    evidence=f"0 APs after {duration}s on driver {drv or '?'}",
                    tags=["wireless", "diagnostic", "incomplete"])
            ctx.log.info("wifi_scan: complete — %d AP(s), %d client(s)",
                         len(aps), len(clients))
        except Exception as e:  # noqa: BLE001 — a scan failure must not crash the run
            ctx.log.error("wifi_scan failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error",
                severity=Severity.LOW, target=iface, title="Wi-Fi scan failed",
                detail=str(e), evidence="airodump-ng", tags=["wireless", "error"],
            )
        finally:
            if attempted:
                self._restore_managed(ctx, iface)   # guaranteed restore
            reg.release(iface, run_id)               # guaranteed release
            self._cleanup(outdir)                    # guaranteed temp cleanup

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
              wps: Optional[Dict[str, dict]] = None, iface: str = "") -> None:
        hosts = hosts_by_mac(ctx.store.assets())
        own = OwnNetworks(getattr(ctx.config, "wifi_own_networks", "") or "",
                          _associated(iface), hosts)
        wps = wps or {}
        by_bssid = {mac_key(ap["bssid"]) or ap["bssid"]: ap for ap in aps}
        neighbours = []
        for bssid, ap in by_bssid.items():
            ap["own"] = own.why(bssid, ap["essid"])
            self._emit_ap(ctx, bssid, ap, wps.get(bssid), maker_for(bssid, ctx.config))
            for host in hosts.get(bssid, []):
                self._annotate(ctx, host.ip, bssid, ap, ap["signal"], role="access point")
            if not ap["own"]:
                neighbours.append(ap)
        self._neighbour_note(ctx, neighbours)
        self._emit_clients(ctx, clients, by_bssid, hosts)

    def _emit_ap(self, ctx, bssid: str, ap: dict, wps: Optional[dict], vendor: str) -> None:
        enc = ap["encryption"]
        extra = {"observed_by": "airodump-ng",
                 "network": "own" if ap["own"] else "neighbour"}
        if ap["own"]:
            extra["own_because"] = ap["own"]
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
        if enc == "OPEN":
            ctx.store.add_finding(
                module=self.manifest.name, type="wifi_open",
                severity=Severity.MEDIUM, target=bssid,
                title=f"Open Wi-Fi network: {label}",
                detail="No encryption — any client's traffic is observable." + why,
                evidence=ev, tags=["wireless", "open", "wifi_ap", "own_network"],
            )
        elif "WEP" in enc:
            ctx.store.add_finding(
                module=self.manifest.name, type="wifi_wep",
                severity=Severity.MEDIUM, target=bssid,
                title=f"WEP Wi-Fi network: {label}",
                detail="WEP is broken/legacy encryption and trivially cracked." + why,
                evidence=ev, tags=["wireless", "wep", "wifi_ap", "own_network"],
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
                evidence=ev + " WPS", tags=["wireless", "wps", "wifi_ap", "own_network"],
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
                "seen_by": "airodump-ng"}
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
        if on_air:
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
