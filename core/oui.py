# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/oui.py — offline MAC -> vendor -> device-type enrichment (Scan Engine v4,
Phase E6).

Dependency-free. Loads the lists of makers on this appliance (IEEE, Wireshark or nmap
format), resolves a MAC's vendor, maps the vendor (and an optional hostname hint) to a
coarse device type, and flags a vendor that is not on an expected allow-list as a possible
rogue device. All heuristics are local and deterministic; without a list there simply is no
vendor (never an error).

:func:`maker_for` is the lookup every module uses. It asks the list that `sentinel
oui-update` downloads (:func:`save_list`), then the one set in SENTINEL_OUI_DB_PATH, then
nmap's: the packaged ones are years old, and a maker registered since then is not in them.

A MAC with the "locally administered" bit set was made up by the device itself (phones
and laptops do it per network, virtual machines and containers always): it names no
manufacturer and may change. :func:`is_private_mac` tells; do not guess a vendor for one.

:func:`is_small_device` is the one definition of a device that must be treated gently: a
microcontroller, whose network stack an ordinary scan can knock over.
"""
from __future__ import annotations

import gzip
import io
import logging
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

log = logging.getLogger("sentinel.oui")

_HEX = re.compile(r"[0-9A-Fa-f]")
_MAC_RE = re.compile(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}")
# A registry prefix as the first word of a line: "00:11:22", "00-11-22", "001122",
# "0055DA0" (28 bit), "001BC5000" (36 bit), "00:1B:C5:00:00:00/36".
_PREFIX_RE = re.compile(r"((?:[0-9A-Fa-f]{2}[:\-.]){2,5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{6,9})"
                        r"(?:/(\d{2}))?")
# The registry's own name stands on blocks it sold in smaller pieces: it made nothing.
# "Private" is a maker that did not want to be named.
_NOT_A_MAKER = ("ieee registration authority", "private")


def normalize_oui(mac: str) -> str:
    """First 3 octets of a MAC as 6 uppercase hex chars ('' if < 6 hex digits)."""
    hexs = "".join(c for c in (mac or "") if _HEX.match(c))
    return hexs[:6].upper() if len(hexs) >= 6 else ""


def mac_key(mac) -> str:
    """A MAC in one spelling ("02:00:00:00:00:01") for comparing, '' if it is not one."""
    text = str(mac or "").strip().upper().replace("-", ":")
    return text if _MAC_RE.fullmatch(text) else ""


def is_private_mac(mac) -> bool:
    """True for a unicast MAC the device assigned itself (locally administered bit)."""
    key = mac_key(mac)
    return bool(key) and int(key[:2], 16) & 0x03 == 0x02


def hosts_by_mac(assets: Iterable) -> Dict[str, List]:
    """``{mac: [host assets holding it]}`` over the IP hosts among ``assets``. More than
    one host for a MAC means something answers on their behalf (a Wi-Fi repeater)."""
    out: Dict[str, List] = {}
    for a in assets or ():
        key = mac_key(getattr(a, "mac", ""))
        if key and (getattr(a, "kind", "") or "host") == "host":
            out.setdefault(key, []).append(a)
    return out


_CACHE: Dict[str, Tuple[tuple, Dict[str, str]]] = {}
_CACHE_LOCK = threading.Lock()


def load_oui(path) -> Dict[str, str]:
    """Parse an OUI file -> {hex-prefix: vendor} (6, 7 or 9 hex digits: the registry
    also sells 28 and 36 bit blocks). Accepts the Wireshark 'manuf' format
    (``00:11:22<TAB>Short<TAB>Long``), IEEE ``oui.txt`` style
    (``00-11-22   (hex)  Vendor``) and nmap's ``nmap-mac-prefixes`` (``001122 Vendor``).
    Tolerant: comments/blank/short/continuation lines skipped; a missing/unreadable
    file -> {} (absent-tolerant).

    The file is read once per process (again only when it changed): parsing takes seconds
    on the Pi. The returned dict is shared, so treat it as read-only."""
    if not path:
        return {}
    try:
        st = os.stat(path)
    except OSError as e:
        log.debug("oui: could not read %s: %s", path, e)
        return {}
    stamp = (st.st_mtime_ns, st.st_size)
    with _CACHE_LOCK:                         # a second caller waits for the first parse
        cached = _CACHE.get(str(path))
        if cached is None or cached[0] != stamp:
            cached = _CACHE[str(path)] = (stamp, _parse_oui(path))
    return cached[1]


def _parse_oui(path) -> Dict[str, str]:
    db: Dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                # an indented line is the address of the entry above it
                if line[:1] in ("#", "\t", " ", "\r", "\n", ""):
                    continue
                parts = line.split(None, 1)
                m = _PREFIX_RE.fullmatch(parts[0])
                if m is None or len(parts) < 2:
                    continue
                digits = re.sub(r"[^0-9A-Fa-f]", "", m.group(1)).upper()
                if m.group(2):
                    digits = digits[:int(m.group(2)) // 4]
                vendor = parts[1].replace("(hex)", "").replace("(base 16)", "").strip()
                # Wireshark manuf: short<TAB>long — prefer the longer descriptive name.
                if "\t" in vendor:
                    bits = [b.strip() for b in vendor.split("\t") if b.strip()]
                    vendor = bits[-1] if bits else vendor
                vendor = vendor.lstrip("# ").strip()
                if len(digits) in (6, 7, 9) and vendor and digits not in db \
                        and vendor.lower() not in _NOT_A_MAKER:
                    db[digits] = vendor
    except OSError as e:
        log.debug("oui: could not read %s: %s", path, e)
    return db


def vendor_for(mac: str, db: Dict[str, str]) -> str:
    """The maker registered for a MAC ('' when unknown), by its longest known prefix."""
    if not db:
        return ""
    hexs = "".join(c for c in (mac or "") if _HEX.match(c)).upper()
    return next((db[hexs[:n]] for n in (9, 7, 6) if len(hexs) >= n and hexs[:n] in db), "")


# --- the lists on this appliance -------------------------------------------------
# Wireshark publishes the whole registry, with the small blocks, as one file. It changes
# once a week, and its header asks not to be fetched more often.
LIST_URL = "https://www.wireshark.org/download/automated/data/manuf.gz"
LIST_REST_DAYS = 7
_NMAP_LIST = "/usr/share/nmap/nmap-mac-prefixes"
_LEAST_ENTRIES, _MOST_BYTES = 30_000, 64 << 20        # of 59,000 and 3 MB (December 2026)
# What virtual machines use says more than who registered it, if anybody did.
_VIRTUAL = {"080027": "Oracle VirtualBox virtual NIC", "525400": "QEMU virtual NIC"}


def list_path(config) -> Path:
    """Where the downloaded list is kept."""
    return Path(config.root) / "data" / "state" / "makers.txt"


def maker_lists(config) -> List[str]:
    """The lists of makers there are on this appliance, the best one first."""
    paths = (str(list_path(config)), getattr(config, "oui_db_path", "") or "", _NMAP_LIST)
    return [p for p in paths if p and os.path.isfile(p) and os.path.getsize(p)]


def maker_for(mac, config) -> str:
    """The maker registered for a MAC, '' when unknown. A MAC the device made up belongs to
    nobody, whatever block it happens to fall into. An older list is read only for what the
    better ones do not know."""
    virtual = _VIRTUAL.get(normalize_oui(mac))
    if virtual or is_private_mac(mac):
        return virtual or ""
    return next(filter(None, (vendor_for(mac, load_oui(p)) for p in maker_lists(config))), "")


def save_list(config, payload: bytes) -> int:
    """Keep a downloaded list (plain or gzip) and return how many address blocks it has.
    ``ValueError`` when it is not such a list; then the one from before stays."""
    if payload[:2] == b"\x1f\x8b":
        try:
            payload = gzip.GzipFile(fileobj=io.BytesIO(payload)).read(_MOST_BYTES + 1)
        except (OSError, EOFError) as e:
            raise ValueError(f"the download is damaged ({e})") from e
    if len(payload) > _MOST_BYTES:
        raise ValueError("the download is far too large")
    target = list_path(config)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".makers-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        count = len(_parse_oui(tmp))
        if count < _LEAST_ENTRIES:
            raise ValueError(f"the download is no list of makers ({count} entries)")
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return count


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
    ("virtual", ("vmware", "virtualbox", "qemu", "xen", "xensource", "parallels", "proxmox",
                 "microsoft corp")),
    ("pc", ("dell", "lenovo", "asus", "asustek", "acer", "intel corp", "realtek", "micro-star",
            "gigabyte", "workstation")),
]


# Whole words, so "nas" is not found in "Panasonic" nor "ring" in "Manufacturing"; a word
# of five letters or more may also start a longer one ("printer" in "printer2").
_DEVICE_RES = [(dtype, re.compile("|".join(
    rf"(?<![a-z0-9]){re.escape(k)}" + ("" if len(k) >= 5 else r"(?![a-z])") for k in keys)))
    for dtype, keys in _DEVICE_HINTS]


def device_type_for(vendor: str, hostname: str = "") -> str:
    """Coarse device class from vendor + hostname hints ('' if unknown)."""
    hay = f"{vendor} {hostname}".lower()
    return next((dtype for dtype, rx in _DEVICE_RES if rx.search(hay)), "")


# Makers of the Wi-Fi microcontrollers in smart plugs, lights and sensors, brands that
# build nothing else, and the firmware's own name.
_SMALL_WORDS = ("espressif", "esp8266", "esp32", "esphome", "tuya", "shelly", "allterco",
                "itead", "sonoff", "bouffalo", "beken", "ai-thinker", "wiznet",
                "particle industries")
# TCP ports only such firmware opens: the ESPHome API, updates over the air, the local
# control of Tuya devices and of Haier appliances.
_SMALL_PORTS = frozenset({6053, 8266, 3232, 6668, 56800})


def is_small_device(vendor: str = "", device_type: str = "", open_ports: Iterable = (),
                    facts: Optional[Dict] = None) -> bool:
    """True for a microcontroller: few connections, little memory, and often somebody's
    light switch. A normal scan rate makes one drop packets, stall or reboot, so whatever
    talks to it has to go slowly.

    THE definition, shared by the port scan and everything that follows it. One sign is
    enough: its maker, its device type, an open TCP port (``open_ports`` holds numbers) that
    only such firmware uses, or the ``facts`` a device told recon about itself
    (``asset.extra["identity"]["facts"]``)."""
    if isinstance(facts, dict) and facts.get("esphome"):
        return True
    text = f"{vendor or ''} {device_type or ''}".lower()
    return any(word in text for word in _SMALL_WORDS) \
        or not _SMALL_PORTS.isdisjoint(open_ports or ())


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
