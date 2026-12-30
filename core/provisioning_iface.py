# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which physical Wi-Fi adapter is meant (Phase P1/P2).

The kernel hands out ``wlan0``, ``wlan1``, ... in probe order, so after a reboot or a
replug the same name can belong to a different adapter. The hotspot settings therefore
remember the adapter's permanent MAC as well, and this module turns that MAC back into
whatever the adapter is called right now.

Read-only: everything comes from ``/sys/class/net``; no command is run and nothing is
changed. A settings file from before the MAC was stored still works by name.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

SYS_NET = Path("/sys/class/net")

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_IFNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_ETHERNET, _MONITOR = "1", "803"            # the type of an ordinary interface, and in monitor mode


def valid_ifname(name) -> bool:
    return bool(_IFNAME_RE.match(str(name or "")))


def norm_mac(value) -> str:
    """Lower-case MAC, or "" for anything that does not identify one adapter."""
    mac = str(value or "").strip().lower()
    if not _MAC_RE.match(mac) or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return ""
    return mac


def read(path: Path) -> str:
    """What a file of the kernel says, "" when it is not there."""
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return ""


def stable_mac(ifname: str, sys_net: Optional[Path] = None) -> str:
    """The adapter's permanent MAC, "" when it cannot be known.

    ``address`` is only what the interface uses at the moment (NetworkManager and the
    monitor-mode tools may randomise it), so the radio's own address comes first."""
    d = Path(sys_net or SYS_NET) / ifname
    mac = norm_mac(read(d / "phy80211" / "macaddress"))
    if mac:
        return mac
    if read(d / "addr_assign_type") == "0":        # 0 = burnt in, not set by software
        return norm_mac(read(d / "address"))
    return ""


def _device(ifname: str, sys_net: Path) -> tuple[bool, str]:
    """(is it USB, the port it hangs on) from the device's place in sysfs."""
    dev = sys_net / ifname / "device"
    try:
        node = dev.resolve(strict=True)
    except (OSError, RuntimeError):
        return False, ""
    for parent in (node, *node.parents[:5]):
        if (parent / "idVendor").exists():
            return True, parent.name
    return False, node.name


def wifi_adapters(sys_net: Optional[Path] = None) -> dict:
    """``{ifname: {"mac", "driver", "usb", "path"}}`` for every Wi-Fi interface that can
    carry a normal link now. One in monitor mode is left out: it is being used to listen
    and may be a second interface on the same radio."""
    return _look(Path(sys_net or SYS_NET), ("", _ETHERNET))


def wifi_radios(sys_net: Optional[Path] = None) -> dict:
    """The same for all of them, also those that listen, with ``"phy"`` (interfaces with the
    same one are one radio) and ``"index"`` (new each time an adapter is plugged in)."""
    root = Path(sys_net or SYS_NET)
    out = _look(root, ("", _ETHERNET, _MONITOR))
    for name, about in out.items():
        about["phy"], about["index"] = (read(root / name / "phy80211" / what)
                                        for what in ("name", "index"))
    return out


def _look(root: Path, types: tuple) -> dict:
    out: dict = {}
    try:
        names = sorted(p.name for p in root.iterdir())
    except OSError:
        return out
    for name in names:
        d = root / name
        if not (d / "phy80211").exists() and not (d / "wireless").exists():
            continue
        if read(d / "type") not in types:
            continue
        try:
            driver = os.path.basename(os.readlink(d / "device" / "driver"))
        except OSError:
            driver = ""
        usb, path = _device(name, root)
        out[name] = {"mac": stable_mac(name, root), "driver": driver,
                     "usb": usb, "path": path}
    return out


def resolve(ifname: str, mac: str, adapters: dict) -> str:
    """The name the chosen adapter has now, "" when it is not there.

    Without a stored MAC the name is all there is, so it is returned as it stands. With
    one, the name alone is never enough: another adapter may have it by now. Two cheap
    dongles can share a MAC; then the stored name decides, and if it matches neither the
    answer is "" rather than a guess."""
    pinned = norm_mac(mac)
    if not pinned:
        return str(ifname or "").strip()
    names = [n for n, a in adapters.items() if norm_mac(a.get("mac")) == pinned]
    if len(names) == 1:
        return names[0]
    return ifname if ifname in names else ""


def pin(settings: dict, current: dict, name_key: str, mac_key: str,
        iface_info: Optional[dict], keep: str) -> None:
    """Store the MAC beside the adapter name that is being saved (in ``settings``).

    ``iface_info`` is what the settings page was built from, so its names are today's.
    ``keep`` as the name means "the adapter I had", also while it is unplugged."""
    info = iface_info or {}
    name = str(settings.get(name_key, "") or "").strip()
    stored_mac = norm_mac(current.get(mac_key))
    if name == keep:
        live = resolve(str(current.get(name_key, "") or ""), stored_mac, info)
        settings[name_key] = live or current.get(name_key, "")
        settings[mac_key] = stored_mac
        return
    settings[name_key] = name
    mac = norm_mac((info.get(name) or {}).get("mac"))
    if mac:
        settings[mac_key] = mac
    elif name == str(current.get(name_key, "") or ""):
        settings[mac_key] = stored_mac              # nothing known today: keep the pin
    else:
        settings[mac_key] = ""


def find_info(settings: dict, name_key: str, mac_key: str, iface_info: dict) -> Optional[dict]:
    """The live facts about the chosen adapter, None when it is not there."""
    pinned = norm_mac(settings.get(mac_key))
    name = str(settings.get(name_key, "") or "").strip()
    if pinned and any(norm_mac(i.get("mac")) for i in iface_info.values()):
        name = resolve(name, pinned, iface_info)
    return iface_info.get(name) if name else None
