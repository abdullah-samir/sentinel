# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/identity.py — who is this host? (Scan Engine v5)

nmap rarely names a LAN device: reverse DNS is empty on a home network, and a
port table says "6053/tcp open x11?" about an ESPHome node. But the devices name
THEMSELVES, in the output of a handful of NSE scripts that were being stored and
never read:

    dns-service-discovery  mDNS: service names + TXT records (ESPHome advertises
                           friendly name, board, platform and firmware version;
                           Home Assistant its version and URLs; printers, casts…)
    nbstat                 the Windows computer name and workgroup
    smb-os-discovery       Windows edition + computer name
    rdp-ntlm-info          computer name + Windows build
    upnp-info              the router's UPnP server string / model
    snmp-sysdescr          the device's own description
    ssl-cert               the certificate subject (a name the host claims)
    http-title             the admin page title

``identify()`` reads an asset's script output + ports and returns one coherent
answer: the best name, a device type with its reasoning, an OS/firmware string
when a script states one, and corrected service labels for ports nmap could only
guess from the port number. Pure and deterministic: no I/O, never raises.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Tuple

# name sources, best first: a name the machine itself uses on the network beats a
# name found in a certificate or a web page title.
_NAME_RANK = ("mdns", "netbios", "smb", "rdp", "dns", "snmp", "upnp", "tls", "http")

# mDNS service type -> (device type, confidence). First match wins, in this order.
_MDNS_DEVICE: Tuple[Tuple[str, str, str], ...] = (
    ("esphomelib", "IoT device (ESPHome)", "high"),
    ("home-assistant", "Home-automation hub (Home Assistant)", "high"),
    ("hap", "Smart-home accessory (HomeKit)", "medium"),
    ("matter", "Smart-home device (Matter)", "medium"),
    ("googlecast", "Media device (Google Cast)", "high"),
    ("airplay", "Media device (AirPlay)", "medium"),
    ("raop", "Media device (AirPlay audio)", "medium"),
    ("spotify-connect", "Media device", "medium"),
    ("sonos", "Speaker (Sonos)", "high"),
    ("ipp", "Printer", "medium"),        # a PC that shares its printer says this too
    ("ipps", "Printer", "medium"),
    ("printer", "Printer", "medium"),
    ("pdl-datastream", "Printer", "high"),
    ("scanner", "Scanner", "medium"),
    ("uscan", "Scanner", "medium"),
    ("companion-link", "Apple device", "medium"),
    ("apple-mobdev2", "Apple mobile device", "high"),
    ("rdlink", "Apple device", "medium"),
    ("smb", "File server / computer", "low"),
    ("afpovertcp", "File server (Apple)", "medium"),
    ("nfs", "File server", "medium"),
    ("workstation", "Computer", "low"),
    ("ssh", "Computer / server", "low"),
)

_WINDOWS_ONLY_PORTS = frozenset({135, 3389, 5357, 5985, 7680})
_APPLE_MODELS: Tuple[Tuple[str, str], ...] = (
    ("Mac", "Apple computer"), ("iMac", "Apple computer"), ("iPhone", "Apple mobile device"),
    ("iPad", "Apple mobile device"), ("AppleTV", "Media device (Apple TV)"),
    ("AudioAccessory", "Speaker (HomePod)"))
# "MacBookPro18,1": Samba's "MacSamba" only borrows the first three letters
_APPLE_MODEL = re.compile(r"[A-Za-z]+\d+,\d+")

# What well-known IoT ports really are when nmap can only guess from its table
# ("6053/tcp x11?"). Applied ONLY to ports nmap did not positively identify.
KNOWN_SERVICES: Dict[Tuple[str, int], Tuple[str, str]] = {
    ("tcp", 6053): ("esphome-api", "ESPHome native API"),
    ("tcp", 8266): ("esp-ota", "ESP8266 over-the-air update (Arduino OTA)"),
    ("tcp", 3232): ("esp-ota", "ESP32 over-the-air update (Arduino OTA)"),
    ("tcp", 8123): ("http", "Home Assistant"),
    ("tcp", 4357): ("http", "Home Assistant observer"),
    ("tcp", 1883): ("mqtt", "MQTT broker"),
    ("tcp", 8883): ("secure-mqtt", "MQTT broker (TLS)"),
    ("tcp", 6668): ("tuya", "Tuya local control"),
    ("tcp", 56800): ("haier-uhome", "Haier appliance local control"),
    ("tcp", 7680): ("ms-do", "Windows Delivery Optimization"),
    ("tcp", 5357): ("wsdapi", "Windows Web Services for Devices"),
    ("tcp", 62078): ("lockdown", "Apple iDevice lockdown service"),
    ("udp", 5353): ("mdns", "Multicast DNS responder"),
}

_SVC_HEADER = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+(\S+)\s*$", re.I)
_SVC_RECORD = re.compile(r"^\s*_([^\s.=]+)\._(tcp|udp)\.[^\s=]+\s*$", re.I)
_KV = re.compile(r"^\s*([A-Za-z0-9_.\-]+)=(.*)$")
# nmap prints each byte that is not printable ASCII, a tab or a line feed as \xNN
_ESCAPED_BYTES = re.compile(r"(?:\\x(?:[0189A-F][0-9A-F]|7F))+")


def _unescape(text: str) -> str:
    """The characters nmap's ``\\xNN`` escapes stand for: a television named "Sam’s TV"
    arrives as ``Sam\\xE2\\x80\\x99s TV``. A byte that is not UTF-8 stays an escape."""
    return _ESCAPED_BYTES.sub(
        lambda m: bytes.fromhex(m.group().replace("\\x", "")).decode("utf-8", "backslashreplace"),
        text)


def clean_text(value, limit: int = 120) -> str:
    """One printable line, trimmed — script output is attacker-influenced text.
    nmap's escapes are undone first, so what they spell is held to the same rules:
    whitespace (tab, newline, no-break space…) becomes a single space so words are
    not fused; every other non-printable character is dropped."""
    s = "".join(ch if ch.isprintable() else " " if ch.isspace() else ""
                for ch in _unescape(str(value or "")))
    return re.sub(r"\s+", " ", s).strip()[:limit]


def _svc_title(line: str) -> Optional[Tuple[Optional[int], str, str]]:
    """``(port, proto, service)`` when `line` is the title nmap gives an mDNS service:
    ``80/tcp http``; the bare record name, ``_http._tcp.local``, when the answer had no
    SRV record and so no port; ``Device Information`` for ``_device-info._tcp``."""
    m = _SVC_HEADER.match(line)
    if m:
        return int(m.group(1)), m.group(2).lower(), clean_text(m.group(3), 63).lower()
    m = _SVC_RECORD.match(line)
    if m:
        return None, m.group(2).lower(), clean_text(m.group(1), 63).lower()
    return (None, "tcp", "device-info") if line.strip() == "Device Information" else None


def parse_dns_sd(output: str) -> List[Dict]:
    """``dns-service-discovery`` output -> ``[{port, proto, service, txt{}, addresses[]}]``;
    `port` is None when the host did not say. nmap prints no title at all for a host that
    does not repeat the question in its answer: that block gets ``service=""``."""
    blocks: List[Dict] = []
    cur: Optional[Dict] = None
    for line in str(output or "").splitlines():
        title = _svc_title(line)
        if title:
            cur = {"port": title[0], "proto": title[1], "service": title[2],
                   "txt": {}, "addresses": []}
            blocks.append(cur)
            continue
        kv = _KV.match(line)
        if kv:
            if cur is None:
                cur = {"port": None, "proto": "", "service": "", "txt": {},
                       "addresses": []}
                blocks.append(cur)
            key = kv.group(1).strip().lower()
            if key == "address":
                cur["addresses"] += clean_text(kv.group(2), 400).split()
            else:
                cur["txt"].setdefault(key, clean_text(kv.group(2), 200))
    return blocks


def parse_nbstat(output: str) -> Dict[str, str]:
    """``nbstat`` -> ``{name, workgroup}`` ('' when absent or ``<unknown>``)."""
    out = {"name": "", "workgroup": ""}
    text = str(output or "")
    # the value sits on the label's own line: a blank name must not take the next one
    m = re.search(r"NetBIOS name:[ \t]*([^,\r\n]+)", text)
    if m and "<unknown>" not in m.group(1):
        out["name"] = clean_text(m.group(1), 32)
    for line in text.splitlines():
        # (a workgroup name may contain spaces: "HOME OFFICE<00>  Flags: <group>")
        g = re.match(r"(.+?)<00>\s+Flags:\s*<group>", line.strip())
        if g:
            out["workgroup"] = clean_text(g.group(1), 32)
            break
    return out


def _field(output: str, *labels: str) -> str:
    """The value of the first non-empty ``label: value`` line of a script's output,
    for the first of `labels` that has one ('' when none does).

    Read line by line on purpose. The value must sit on the label's OWN line: an
    empty ``Name:`` must not swallow the line after it. And the cost stays linear
    on hostile output — one regex with ``\\s*`` on both sides of the label goes
    cubic on a run of blank lines (a few hundred of them stall a scan)."""
    lines = [ln.strip() for ln in str(output or "").splitlines()]
    for label in labels:
        want = label.lower()
        for line in lines:
            if line.startswith("|"):            # nmap's normal-output prefixes
                line = line[1:]
            if line.startswith("_"):
                line = line[1:]
            line = line.lstrip()
            if line[:len(want)].lower() != want:
                continue
            rest = line[len(want):].lstrip()
            if rest.startswith(":"):
                value = clean_text(rest[1:])
                if value:
                    return value
    return ""


def _cert_subject_cn(output: str) -> str:
    """The commonName of the certificate SUBJECT in ``ssl-cert`` output ('' when
    the subject has none). Never the issuer's: that names the CA, not this host."""
    for line in str(output or "").splitlines():
        line = line.strip().lstrip("|_").lstrip()
        if line[:8].lower() == "subject:":
            m = re.search(r"commonName=([^/,]+)", line)
            return clean_text(m.group(1), 80) if m else ""
    return ""


def _states_os(smb_os: str) -> bool:
    """False for what smb-os-discovery prints when the server named no system. The line is
    ``OS: <system> (<LAN manager>)``: a server that sends both empty, as some printers and
    NAS boxes do, gets ``OS:  ()``, and one that sends neither ``OS: Unknown``."""
    system = smb_os.partition("(")[0].strip()
    return system.lower() != "unknown" and any(ch.isalnum() for ch in system)


def _scripts_by_id(scripts: Dict) -> Dict[str, List[Tuple[str, str]]]:
    """Asset scripts are keyed ``"id (port/proto)"`` for port scripts and ``"id"``
    for host scripts -> ``{id: [(where, output), ...]}``."""
    out: Dict[str, List[Tuple[str, str]]] = {}
    if not isinstance(scripts, dict):
        return out
    for key, value in scripts.items():
        sid, _, where = str(key).partition(" (")
        out.setdefault(sid.strip(), []).append((where.rstrip(")"), str(value or "")))
    return out


def _is_guess(port: Dict) -> bool:
    """True when nmap did not positively identify the service on this port."""
    if str(port.get("product") or "").strip():
        return False
    method = str(port.get("method") or "")
    conf = port.get("conf")
    if method == "probed":
        return False
    try:
        if conf is not None and int(conf) >= 8:
            return False
    except (TypeError, ValueError, OverflowError):
        pass
    return True


def identify(scripts: Dict, ports: Iterable[Dict] = (), vendor: str = "",
             hostnames: Iterable[str] = (), address: str = "") -> Dict:
    """One coherent identity from everything the host said about itself.

    Returns ``{"hostname", "names": [{name, source}], "device_type",
    "device_confidence", "device_reasoning", "os", "facts": {...},
    "services": {"<port>/<proto>": {service, product, version, hint, source}}}`` —
    every key present, empty when unknown. A service entry's ``source`` says how
    it is known: ``mdns`` / ``tls`` (the host said so) or ``port-table`` (a
    well-known port, a guess).

    `address` is the host's own IPv4 address: an mDNS reflector or sleep proxy
    answers for OTHER devices too, and their records must not name this one."""
    by_id = _scripts_by_id(scripts)
    try:
        ports = [p for p in (ports or ()) if isinstance(p, dict)]
    except TypeError:                           # not iterable
        ports = []
    if isinstance(hostnames, str):
        hostnames = [hostnames]                 # one name, not a sequence of characters
    try:
        hostnames = [h for h in (hostnames or ()) if isinstance(h, str)]
    except TypeError:
        hostnames = []
    names: List[Dict[str, str]] = []
    facts: Dict[str, object] = {}
    services: Dict[str, Dict[str, str]] = {}
    device: Tuple[str, str, str] = ("", "", "")
    os_str = ""

    def add_name(name: str, source: str) -> None:
        name = clean_text(name, 80)
        if not name or name.lower() in ("localhost", "unknown", "<unknown>", "none", "null"):
            return
        if not any(n["name"].lower() == name.lower() for n in names):
            names.append({"name": name, "source": source})

    def set_device(label: str, conf: str, why: str) -> None:
        nonlocal device
        rank = {"high": 3, "medium": 2, "low": 1, "": 0}
        if rank.get(conf, 0) > rank.get(device[1], 0):
            device = (label, conf, why)

    open_tcp = set()
    for p in ports:
        try:
            if str(p.get("proto") or "tcp") == "tcp":
                open_tcp.add(int(p.get("port")))
        except (TypeError, ValueError, OverflowError):
            continue
    looks_samba = any("samba" in str(p.get(k) or "").lower()
                      for p in ports for k in ("product", "extrainfo", "banner"))

    for h in hostnames or ():
        add_name(h, "dns")

    # --- mDNS / DNS-SD ---------------------------------------------------
    mdns_services: List[str] = []
    for _where, out in by_id.get("dns-service-discovery", []):
        for blk in parse_dns_sd(out):
            svc, txt = blk["service"], blk["txt"]
            v4 = [a for a in blk.get("addresses") or [] if re.fullmatch(r"[\d.]{7,15}", a)]
            if address and v4 and address not in v4:
                facts["mdns_proxy"] = True        # it speaks for somebody else
                continue
            if svc and svc not in mdns_services:
                mdns_services.append(svc)
            esphome = svc == "esphomelib" or ("platform" in txt and "board" in txt
                                              and txt.get("platform", "").upper().startswith("ESP"))
            if esphome:
                info = {k: txt[k] for k in ("friendly_name", "version", "platform", "board",
                                            "network", "api_encryption", "project_name",
                                            "project_version") if txt.get(k)}
                facts["esphome"] = {**dict(facts.get("esphome") or {}), **info}
                add_name(txt.get("friendly_name", ""), "mdns")
                bits = " ".join(x for x in (txt.get("platform", ""), txt.get("board", "")) if x)
                set_device("IoT device (ESPHome)", "high",
                           "the device advertises ESPHome over mDNS"
                           + (f" ({bits})" if bits else ""))
                if txt.get("version"):
                    os_str = os_str or ("ESPHome " + txt["version"]
                                        + (f" ({txt['platform']})" if txt.get("platform") else ""))
                port = blk["port"] or 6053
                services[f"{port}/tcp"] = {"service": "esphome-api", "product": "ESPHome",
                                           "version": txt.get("version", ""),
                                           "hint": "ESPHome native API", "source": "mdns"}
                continue
            if svc == "home-assistant":
                info = {k: txt[k] for k in ("location_name", "version", "internal_url",
                                            "external_url", "base_url") if txt.get(k)}
                facts["home_assistant"] = info
                add_name(txt.get("location_name", "") and
                         f"Home Assistant ({txt['location_name']})", "mdns")
                set_device("Home-automation hub (Home Assistant)", "high",
                           "the host advertises Home Assistant over mDNS")
                if blk["port"]:
                    services[f"{blk['port']}/{blk['proto'] or 'tcp'}"] = {
                        "service": "http", "product": "Home Assistant",
                        "version": txt.get("version", ""),
                        "hint": "Home Assistant", "source": "mdns"}
                continue
            for key, label, conf in _MDNS_DEVICE:
                if svc == key or svc == "_" + key:
                    set_device(label, conf, f"the host advertises the '{svc}' service over mDNS")
                    break
            # A Home Assistant add-on announces its own name, not that of the machine.
            program = svc == "esphomebuilder" or bool(txt.get("ha_addon"))
            for key in ("fn", "name", "friendly_name", "ty", "model", "md"):
                if txt.get(key):
                    if key in ("ty", "model", "md"):
                        facts.setdefault("model", txt[key])
                    elif not program:
                        add_name(txt[key], "mdns")
    model = str(facts.get("model") or "")
    if _APPLE_MODEL.fullmatch(model) and not looks_samba:     # (Samba can pose as any Mac)
        for prefix, label in _APPLE_MODELS:       # an exact model beats a service type
            if model.startswith(prefix):
                set_device(label, "high", f"it advertises itself as '{model}'")
                break
    if mdns_services:
        facts["mdns_services"] = mdns_services
        if device[0] == "Printer":
            if open_tcp & {9100, 515}:
                set_device("Printer", "high", device[2] + ", and its print port is open")
            elif {"workstation", "ssh", "smb"} & set(mdns_services) or open_tcp & {22, 445, 3389}:
                device = ("Computer (shares a printer)", "low", device[2]
                          + ", but it also runs general-purpose services")

    # --- NetBIOS / SMB / RDP (Windows identity) -------------------------
    for _where, out in by_id.get("nbstat", []):
        nb = parse_nbstat(out)
        add_name(nb["name"], "netbios")
        if nb["workgroup"]:
            facts["workgroup"] = nb["workgroup"]
        if nb["name"]:
            # Samba servers, NAS boxes and printers answer NetBIOS as well: it is a name,
            # and only together with a Windows-only service does it mean Windows.
            why = f"it answers NetBIOS name queries as '{nb['name']}'"
            if not looks_samba and open_tcp & _WINDOWS_ONLY_PORTS:
                set_device("Windows computer", "medium",
                           why + " and exposes Windows services")
            else:
                set_device("Computer or appliance (NetBIOS)", "low", why)
    for _where, out in by_id.get("smb-os-discovery", []):
        add_name(_field(out, "Computer name", "NetBIOS computer name"), "smb")
        osv = _field(out, "OS")
        stated = _states_os(osv)
        if stated:
            facts["smb_os"] = osv
        if looks_samba or "samba" in osv.lower():
            # Samba introduces itself as "Windows 6.1": the banner is a disguise
            set_device("File server (Samba)", "medium", "the SMB service is Samba")
        elif stated:
            os_str = os_str or osv
            why = f"SMB reports its operating system as '{osv}'"
            if "windows" in osv.lower():
                set_device("Windows computer", "high", why)
            else:                                 # printers and scanners speak SMB too
                set_device("File server (SMB)", "medium", why)
        wg = _field(out, "Workgroup", "Domain name")
        if wg:
            facts.setdefault("workgroup", wg)
    for _where, out in by_id.get("rdp-ntlm-info", []):
        add_name(_field(out, "DNS_Computer_Name", "NetBIOS_Computer_Name", "Target_Name"), "rdp")
        ver = _field(out, "Product_Version")
        if ver:
            facts["windows_build"] = ver
            os_str = os_str or f"Windows (build {ver})"
            set_device("Windows computer", "high",
                       f"Remote Desktop reports Windows build {ver}")

    # --- UPnP / SNMP -----------------------------------------------------
    for _where, out in by_id.get("upnp-info", []):
        server = _field(out, "Server")
        if server:
            facts["upnp_server"] = server
        model = " ".join(x for x in (_field(out, "Manufacturer"), _field(out, "Model Name"),
                                     _field(out, "Model Version")) if x)
        if model:
            facts["upnp_model"] = model
        add_name(_field(out, "Name"), "upnp")
        if "gatedesc" in out.lower() or "internetgateway" in out.lower() \
                or "router" in (model + " " + _field(out, "Model Descr")).lower():
            set_device("Router / gateway", "high",
                       "it answers UPnP as an Internet gateway device"
                       + (f" ({model})" if model else ""))
        elif server:
            set_device("UPnP device", "low", f"it answers UPnP discovery ({server})")
    for sid in ("snmp-sysdescr", "snmp-info"):
        for _where, out in by_id.get(sid, []):
            first = next((ln.strip() for ln in out.splitlines() if ln.strip()), "")
            if first and sid == "snmp-sysdescr":
                facts.setdefault("snmp_sysdescr", clean_text(first, 200))

    # --- TLS / HTTP (weak naming evidence, good context) ----------------
    for where, out in by_id.get("ssl-cert", []):
        name = _cert_subject_cn(out)
        if name:
            facts.setdefault("tls_subjects", [])
            if name not in facts["tls_subjects"]:
                facts["tls_subjects"].append(name)                   # type: ignore[union-attr]
            if "anydesk" in name.lower():
                facts["remote_access"] = "AnyDesk"
                port = where.split("/")[0]
                if port.isdigit():
                    services[f"{port}/tcp"] = {"service": "anydesk", "product": "AnyDesk",
                                               "version": "", "hint": "AnyDesk remote access",
                                               "source": "tls"}
            elif re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]{1,62}", name) and "." in name:
                add_name(name, "tls")
    titles: List[str] = []
    for _where, out in by_id.get("http-title", []):
        title = clean_text(next((ln for ln in out.splitlines() if ln.strip()), ""), 100)
        if title and "doesn't have a title" not in title and "did not follow redirect" not in title.lower():
            if title not in titles:
                titles.append(title)
    if titles:
        facts["http_titles"] = titles
        if any("home assistant" in t.lower() for t in titles):
            set_device("Home-automation hub (Home Assistant)", "medium",
                       "its web interface is titled 'Home Assistant'")

    # --- service labels for ports nmap could only guess -----------------
    for p in ports:
        try:
            key = (str(p.get("proto") or "tcp"), int(p.get("port")))
        except (TypeError, ValueError, OverflowError):
            continue
        label = f"{key[1]}/{key[0]}"
        if label in services or not _is_guess(p):
            continue
        known = KNOWN_SERVICES.get(key)
        if known:
            # A better GUESS than nmap's port table, still a guess: the name and a
            # hint are offered, never a product (nothing was observed).
            services[label] = {"service": known[0], "product": "", "version": "",
                               "hint": known[1], "source": "port-table"}
    if not device[0]:
        open_keys = set()
        for p in ports:
            try:
                open_keys.add((str(p.get("proto") or "tcp"), int(p.get("port"))))
            except (TypeError, ValueError, OverflowError):
                continue
        if ("tcp", 6053) in open_keys and (("tcp", 8266) in open_keys or ("tcp", 3232) in open_keys):
            chip = "ESP8266" if ("tcp", 8266) in open_keys else "ESP32"
            set_device("IoT device (ESPHome)", "medium",
                       f"the ESPHome API port (6053) and the {chip} update port are open")
        elif ("tcp", 8123) in open_keys and ("tcp", 4357) in open_keys:
            set_device("Home-automation hub (Home Assistant)", "medium",
                       "Home Assistant's web (8123) and observer (4357) ports are open")

    names.sort(key=lambda n: _NAME_RANK.index(n["source"]) if n["source"] in _NAME_RANK else 99)
    return {
        "hostname": names[0]["name"] if names else "",
        "names": names,
        "device_type": device[0], "device_confidence": device[1],
        "device_reasoning": device[2],
        "os": os_str,
        "facts": facts,
        "services": services,
    }
