# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/oui.py — offline MAC -> vendor -> device-type enrichment (Scan Engine v4,
Phase E6).

Pure + dependency-free. Loads an IEEE/Wireshark OUI database (config-pointed,
gitignored, absent-tolerant), resolves a MAC's vendor, maps the vendor (and an
optional hostname hint) to a coarse device type, and flags a vendor that is not
on an expected allow-list as a possible rogue device. All heuristics are local
and deterministic; a missing DB simply yields no vendor (never an error).
"""
from __future__ import annotations

import logging
import re
from typing import Dict, Iterable, Optional

log = logging.getLogger("sentinel.oui")

_HEX = re.compile(r"[0-9A-Fa-f]")


def normalize_oui(mac: str) -> str:
    """First 3 octets of a MAC as 6 uppercase hex chars ('' if < 6 hex digits)."""
    hexs = "".join(c for c in (mac or "") if _HEX.match(c))
    return hexs[:6].upper() if len(hexs) >= 6 else ""


def load_oui(path) -> Dict[str, str]:
    """Parse an OUI file -> {6-hex-prefix: vendor}. Accepts the Wireshark 'manuf'
    format (``00:11:22<TAB>Short<TAB>Long``) and IEEE ``oui.txt`` style
    (``00-11-22   (hex)  Vendor``). Tolerant: comments/blank/short lines skipped;
    a missing/unreadable file -> {} (absent-tolerant)."""
    db: Dict[str, str] = {}
    if not path:
        return db
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = re.split(r"\t|\s{2,}| ", line, maxsplit=1)
                if len(parts) < 2:
                    continue
                prefix = normalize_oui(parts[0])
                if not prefix:
                    continue
                vendor = parts[1].strip()
                vendor = vendor.replace("(hex)", "").strip()
                # Wireshark manuf: short<TAB>long — prefer the longer descriptive name.
                if "\t" in vendor:
                    bits = [b.strip() for b in vendor.split("\t") if b.strip()]
                    vendor = bits[-1] if bits else vendor
                vendor = vendor.lstrip("# ").strip()
                if vendor and prefix not in db:
                    db[prefix] = vendor
    except OSError as e:
        log.debug("oui: could not read %s: %s", path, e)
    return db


def vendor_for(mac: str, db: Dict[str, str]) -> str:
    return db.get(normalize_oui(mac), "") if db else ""


# vendor / hostname keyword -> coarse device type (first match wins, ordered).
_DEVICE_HINTS = [
    ("router", ("cisco", "juniper", "mikrotik", "tp-link", "netgear", "ubiquiti",
                "d-link", "zyxel", "aruba", "fortinet", "router", "gateway", "edgerouter")),
    ("printer", ("hewlett", "hp inc", "lexmark", "canon", "epson", "brother", "xerox",
                 "printer", "kyocera")),
    ("camera", ("hikvision", "dahua", "axis communications", "foscam", "camera", "ipcam",
                "reolink", "amcrest")),
    ("voip", ("polycom", "yealink", "grandstream", "avaya", "voip", "sip")),
    ("phone", ("apple", "samsung", "huawei", "xiaomi", "oneplus", "google", "pixel",
               "iphone", "android", "oppo", "vivo")),
    ("iot", ("espressif", "raspberry", "arduino", "tuya", "sonos", "nest", "ring",
             "shelly", "tasmota", "smartthings", "iot")),
    ("nas", ("synology", "qnap", "western digital", "netgear readynas", "nas", "drobo")),
    ("tv", ("lg electronics", "sony", "vizio", "roku", "samsung tv", "smart-tv", "appletv")),
    ("virtual", ("vmware", "virtualbox", "qemu", "xen", "parallels", "proxmox",
                 "microsoft corp")),
    ("pc", ("dell", "lenovo", "asus", "acer", "intel corp", "realtek", "micro-star",
            "gigabyte", "workstation")),
]


def device_type_for(vendor: str, hostname: str = "") -> str:
    """Coarse device class from vendor + hostname hints ('' if unknown)."""
    hay = f"{vendor} {hostname}".lower()
    if not hay.strip():
        return ""
    for dtype, keys in _DEVICE_HINTS:
        if any(k in hay for k in keys):
            return dtype
    return ""


def is_rogue(vendor: str, expected: Optional[Iterable[str]]) -> bool:
    """True when an allow-list is configured and this vendor is not on it. An
    empty/absent allow-list means 'no expectation' -> never rogue."""
    allow = [e.strip().lower() for e in (expected or []) if e and e.strip()]
    if not allow:
        return False
    v = (vendor or "").strip().lower()
    if not v:
        return False
    return not any(a in v or v in a for a in allow)
