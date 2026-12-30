# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the Assets page shows: the inventory (``dashboard.assets``), put in order.

``page`` sorts the devices into groups people recognise, gives every one a title, says
whether it was there when last looked for, and keeps what is not a device of this network
(neighbours' Wi-Fi, old sightings) out of the way without hiding that it exists.

Two rules keep one device from appearing twice:

* an address belongs to the device that had it last; a device that moved on shows the
  address as a former one, never as its own;
* a Wi-Fi radio that is part of a listed device (same hardware address, or the next one
  or two, as routers and ESP modules number their radios) is shown with that device.

Pure: rows in, plain data out. Never raises on odd rows.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional

from core import bands
from core.device_kinds import (GROUPS, ROUTERS, called, describe, judge, maker,
                               radio_owner, short_name, wording)
from core.oui import is_private_mac
from core.schema import SEVERITY_RANK, moment
from core.radio.words import signal_word
from core.vantage import is_loopback

ATTENTION_FROM = "medium"         # this severity and above needs somebody to look at it
_STALE_DAYS = 14                  # not seen for this long: listed apart
_NEW_DAYS = 7
_WIFI_RECENT_DAYS = 7
_CHIPS = 3                        # services shown on a row before "+3"

# nmap's service name, or the port, in words. The number stays visible beside it.
_SERVICE_WORDS = {
    "ssh": "SSH", "telnet": "Telnet", "ftp": "FTP", "http": "Web", "https": "Web (secure)",
    "http-alt": "Web", "http-proxy": "Web", "https-alt": "Web (secure)", "domain": "DNS",
    "microsoft-ds": "File sharing", "netbios-ssn": "File sharing", "msrpc": "Windows RPC",
    "ms-wbt-server": "Remote Desktop", "vnc": "Screen sharing", "nfs": "File sharing",
    "rpcbind": "RPC", "upnp": "UPnP", "ipp": "Printing", "jetdirect": "Printing",
    "printer": "Printing", "rtsp": "Video stream", "mqtt": "MQTT", "mysql": "MySQL",
    "postgresql": "PostgreSQL", "redis": "Redis", "smtp": "Mail", "imap": "Mail",
    "pop3": "Mail", "snmp": "SNMP", "mdns": "Discovery", "zeroconf": "Discovery",
    "llmnr": "Discovery", "ntp": "Time", "dhcps": "DHCP", "ldap": "Directory",
}
# Ports nmap names after something else entirely.
_PORT_WORDS = {
    (6053, "tcp"): "ESPHome", (8123, "tcp"): "Home Assistant", (62078, "tcp"): "Apple sync",
    (8266, "tcp"): "ESP update", (3232, "tcp"): "ESP update", (4357, "tcp"): "HA observer",
    (1883, "tcp"): "MQTT", (7680, "tcp"): "Windows Update", (5353, "udp"): "Discovery",
    (5355, "udp"): "Discovery", (5355, "tcp"): "Discovery", (137, "udp"): "NetBIOS name",
    (1900, "udp"): "UPnP", (23, "tcp"): "Telnet", (22, "tcp"): "SSH", (80, "tcp"): "Web",
    (443, "tcp"): "Web (secure)", (8080, "tcp"): "Web", (445, "tcp"): "File sharing",
    (32400, "tcp"): "Plex", (554, "tcp"): "Video stream", (9100, "tcp"): "Printing",
}
# Shown first: what lets somebody in, then what serves something; background chatter last.
_FIRST = ("Telnet", "FTP", "Remote Desktop", "Screen sharing", "File sharing", "SSH", "Web",
          "Web (secure)", "Home Assistant", "ESPHome", "MQTT", "Video stream", "Printing",
          "Plex", "DNS")
_BACKGROUND = ("Discovery", "NetBIOS name", "Time")
_LAST = (*_BACKGROUND, "")


def _rank(severity) -> int:
    return SEVERITY_RANK.get(str(severity or "").lower(), 0)


def _when(text) -> Optional[_dt.datetime]:
    try:
        t = _dt.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


def _age_days(text, now: _dt.datetime) -> float:
    t = _when(text)
    return (now - t).total_seconds() / 86400 if t else float("inf")


def _ip(value):
    try:
        return ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None


def service_word(service: dict) -> str:
    """A service in a word or two, "" when all that is known is a number."""
    port, proto = service.get("port"), str(service.get("proto") or "tcp")
    return _PORT_WORDS.get((port, proto)) or _SERVICE_WORDS.get(
        str(service.get("service") or "").lower(), "")


def _chips(services: Iterable[dict]) -> tuple:
    """``(shown, more)``: one chip per kind of service with its ports, the telling ones
    first, plus how many more ports are open. Background chatter (names, time) is only
    mentioned when it is all there is."""
    by_word: Dict[str, dict] = {}
    for s in services or ():
        if str(s.get("proto") or "tcp") not in ("tcp", "udp"):
            continue
        word = service_word(s)
        chip = by_word.setdefault(word or f"#{s.get('port')}", {"word": word, "ports": []})
        if s.get("port") not in chip["ports"]:
            chip["ports"].append(s.get("port"))

    def order(chip: dict) -> tuple:
        w = chip["word"]
        return (0, _FIRST.index(w)) if w in _FIRST else (2, 0) if w in _LAST else (1, 0)
    chips = sorted(by_word.values(), key=lambda c: (order(c), c["ports"][0] or 0))
    shown = [c for c in chips if c["word"] not in _LAST][:_CHIPS] or chips[:_CHIPS]
    return shown, sum(len(c["ports"]) for c in chips
                      if c not in shown and c["word"] not in _BACKGROUND)


def _title(row: dict, kind) -> str:
    """What to call it: its own name, else what it is and who made it."""
    if row.get("is_self"):
        return "This appliance"
    name = short_name(row.get("hostname") or next(
        (n["name"] for n in row.get("names") or () if n.get("name")), ""))
    return name or called(kind.key, row.get("vendor"))


class _Searches:
    """The scans that searched networks for hosts (``dashboard.assets``: ``scans``). Only
    they can tell that a device is NOT there; a listener or a scan of one host cannot."""

    def __init__(self, scans: Iterable[dict]) -> None:
        self._all = []                                   # newest first
        for scan in scans or ():
            nets = []
            for n in scan.get("networks") or ():
                try:
                    nets.append(ipaddress.ip_network(str(n), strict=False))
                except ValueError:
                    continue
            if nets:
                self._all.append((scan, nets))
        wide = [x for x in self._all if any(n.num_addresses > 1 for n in x[1])]
        self.newest: Optional[dict] = wide[0][0] if wide else None
        # Where the appliance is: the networks of the newest scan, with every scan that
        # took in the same addresses (a part of the network, or a larger piece of it).
        self.home = list(wide[0][1]) if wide else []
        rest, grew = wide[1:], True
        while grew:
            near = [x for x in rest if any(self._overlap(n, h) for n in x[1] for h in self.home)]
            grew = bool(near)
            self.home += [n for _scan, nets in near for n in nets if n not in self.home]
            rest = [x for x in rest if x not in near]

    @staticmethod
    def _overlap(a, b) -> bool:
        return a.version == b.version and a.overlaps(b)

    @staticmethod
    def _began(searches, ip, never: float) -> float:
        ip = _ip(ip)
        return next((moment(scan.get("started_at")) for scan, nets in searches
                     if ip and any(ip.version == n.version and ip in n for n in nets)), never)

    def last_look(self, ip) -> float:
        """When the newest search that took in this address began; -inf for never."""
        return self._began(self._all, ip, float("-inf"))

    def first_look(self, ip) -> float:
        """... the oldest one; +inf for never."""
        return self._began(reversed(self._all), ip, float("inf"))

    def elsewhere(self, ip) -> bool:
        """An address of another network than the one the appliance is in now."""
        ip = _ip(ip)
        return bool(self.home and ip and ip.version == 4 and not self.at_home(ip))

    def at_home(self, ip) -> bool:
        ip = _ip(ip)
        return bool(ip) and any(ip.version == n.version and ip in n for n in self.home)


def _owners(rows: List[dict]) -> Dict[str, str]:
    """address -> key of the device that was seen there last."""
    last: Dict[str, tuple] = {}
    for r in rows:
        for h in r.get("history") or ():
            stamp = (moment(h.get("started_at")) if h.get("when") is None else h["when"], r["key"])
            if h.get("ip") and (h["ip"] not in last or stamp > last[h["ip"]]):
                last[h["ip"]] = stamp
    return {ip: key for ip, (_t, key) in last.items()}


def _newest(rows: Iterable[dict], now: _dt.datetime) -> _dt.datetime:
    """When anything was last seen. "Lately" is measured from here: an appliance that was
    switched off for a month has not lost sight of every device."""
    seen = [w for w in (_when(r.get("last_seen")) for r in rows) if w]
    return min(max(seen, default=now), now)


def _state(row: dict, searches: _Searches, newest: _dt.datetime) -> str:
    """"here" | "away" | "old". A device that a search did not find is away; one that was
    not searched for since it was last seen is where it was."""
    if row.get("is_self"):
        return "here"
    if _age_days(row.get("last_seen"), newest) > _STALE_DAYS:
        return "old"
    if searches.elsewhere(row.get("ip")):
        return "away"
    looked = searches.last_look(row.get("ip"))
    if looked == float("-inf"):
        looked = newest.timestamp()                 # nobody searched: only the newest news counts
    return "here" if moment(row.get("last_seen")) >= looked else "away"


def _device(row: dict, owners: Dict[str, str], searches: _Searches,
            now: _dt.datetime, newest: _dt.datetime, given: str = "", stands: Any = None,
            on_air: str = "") -> dict:
    ip = str(row.get("ip") or "")
    mac = str(row.get("mac") or "")
    ports = [s.get("port") for s in row.get("services") or ()]
    key, why = judge(row.get("device_type"), row.get("vendor"), row.get("open_ports") or ports,
                     mac=mac, reasoning=row.get("device_reasoning"),
                     confidence=row.get("device_confidence"), os_guess=row.get("os_guess"),
                     is_self=bool(row.get("is_self")), is_gateway=bool(row.get("is_gateway")))
    kind = describe(key)
    mine = owners.get(ip, row["key"]) == row["key"]
    state = _state(row, searches, newest)
    worst = str(row.get("current_worst") or "info")
    chips, more = _chips(row.get("services"))
    kind_text = wording(key, row.get("device_type"))
    title = _title(row, kind)
    if title.lower().endswith(kind_text.lower()):
        # The title says it already: say something else, or nothing. (For small devices
        # the system guess is a guess at some other product.)
        kind_text = str(row.get("os_guess") or "") if kind.group == "computers" else ""
    elif f"({title.lower()})" in kind_text.lower():
        kind_text = kind_text.split("(")[0].strip()
    if key == "appliance":
        kind_text = "Runs the scans"
    elif key == "unknown":
        kind_text = "Nothing it said shows what it is"
    first = row.get("first_seen")
    out = {
        "key": row["key"], "href": row["href"], "title": title,
        "kind": key, "kind_label": kind.label, "icon": kind.icon, "group": kind.group,
        "about": kind.about, "why": why,
        "what": kind_text,
        "ip": ip, "ip_now": mine,
        "former_ips": [i for i in row.get("ips") or () if i != ip and not is_loopback(i)],
        "mac": mac, "private_mac": is_private_mac(mac), "maker": maker(row.get("vendor")),
        "vendor": str(row.get("vendor") or ""),
        "chips": chips, "more_ports": more, "scanned": bool(row.get("scan")),
        "worst": worst, "attention": _rank(worst) >= _rank(ATTENTION_FROM),
        "state": state, "elsewhere": state == "away" and searches.elsewhere(ip),
        # new = an earlier search of the same network did not find it
        "new": bool(not row.get("is_self") and _age_days(first, now) <= _NEW_DAYS
                    and searches.first_look(ip) < moment(first)),
        "last_seen": row.get("last_seen"), "times_seen": row.get("times_seen") or 0,
        "wifi": row.get("wifi"), "twin": None, "given": given,
        # where the owner found it, when he wrote that down, and how strong it is heard now
        "place": stands["place"] if stands else "", "place_at": stands["at"] if stands else 0.0,
        "on_air": on_air,
    }
    if given:
        # What the scans call it stays visible below the owner's name for it.
        out["title"] = given
        if title.lower() != given.lower():
            out["what"] = " · ".join(x for x in (title, kind_text) if x)
    services = [x for v in row.get("services") or () for x in (
        service_word(v), v.get("service"), v.get("version"), v.get("port"))]
    out["search"] = " ".join(str(x) for x in (
        out["title"], title, out["place"], out["what"], kind.label, GROUPS[kind.group].label, ip,
        *out["former_ips"], mac, mac.replace(":", "-"), mac.replace(":", ""), out["vendor"],
        worst if worst != "info" else "", *(n.get("name", "") for n in row.get("names") or ()),
        *services) if x not in (None, "")).lower()
    return out


# "Hall Lamp Fallback Hotspot": what a small device calls the network it opens when it
# cannot reach the Wi-Fi it was set up for.
_HOTSPOT_WORDS = re.compile(r"[\s_-]*(fallback|hotspot|setup|config|ap)\b.*$", re.I)


def _add_radios(d: dict, radios: List[dict], named: bool) -> None:
    """The device's own radios, and what they tell about it: the network it provides, or
    (a small device's emergency hotspot carries its name) what it is called."""
    d["radios"] = radios
    own = [r["ssid"] for r in radios if r["ap"] and r["ssid"]]
    named = named or bool(d["given"])
    d["provides"] = sorted(set(own)) if d["kind"] in ROUTERS else []
    if own and not named and d["kind"] == "smart_device":
        name = _HOTSPOT_WORDS.sub("", own[0]).strip()
        if name:
            d["title"], d["what"] = name, d["kind_label"]
            d["search"] += " " + name.lower()


def _mark_twins(devices: List[dict]) -> None:
    """Two rows with the same name of their own: often one computer with a cable and a
    Wi-Fi adapter. Say so rather than merge them, because two phones can share a name."""
    by_title: Dict[str, List[dict]] = {}
    for d in devices:
        if not d["given"] and d["kind"] != "appliance":
            by_title.setdefault(d["title"].lower(), []).append(d)
    for same in by_title.values():
        named = [d for d in same if d["title"].lower() not in (
            d["kind_label"].lower(), f"{d['maker']} {d['kind_label']}".lower(),
            f"{d['maker']} device".lower(), "unidentified device")]
        if len(named) == 2:
            why = "its second network adapter" if all(d["mac"] for d in named) \
                else "the same device at another address"
            for d, other in ((named[0], named[1]), (named[1], named[0])):
                d["twin"] = {"ip": other["ip"], "href": other["href"], "why": why}


# ── Wi-Fi ──────────────────────────────────────────────────────────────────────────
def _signal(value) -> Optional[int]:
    try:
        n = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return None
    return n if -120 <= n < -1 else None             # airodump writes -1 for "unknown"


def _radio(row: dict, now: _dt.datetime) -> dict:
    dbm, status = _signal(row.get("signal")), row.get("status") or {}
    return {"hotspot_of": str(status.get("hotspot_of") or ""),
            "hotspot_key": str(status.get("hotspot_of_key") or ""),
            "bssid": str(status.get("bssid") or "").upper(), "key": row["key"], "ap": row.get("kind") == "wifi_ap", "href": row["href"],
            "label": row.get("label") or "",
            "name": str(row.get("hostname") or ""), "maker": maker(row.get("vendor")),
            "private_mac": is_private_mac(row["key"]), "ssid": str(row.get("ssid") or ""),
            "channel": str(row.get("channel") or ""),
            "security": str(row.get("encryption") or ""), "signal": dbm,
            "signal_word": signal_word(dbm), "last_seen": row.get("last_seen"),
            "times_seen": row.get("times_seen") or 0,
            "recent": _age_days(row.get("last_seen"), now) <= _WIFI_RECENT_DAYS}


def _band(channel: str) -> str:
    """Where a network was heard; without a channel on 2.4 GHz, as long as nobody knows better."""
    number = re.match(r"\d{1,3}(?!\d)", channel)
    return (bands.band(int(number.group())) if number else None) or "2.4"


def _wifi(rows: List[dict], hosts: List[dict], now: _dt.datetime,
          own_macs: Iterable[str] = (), routers: Iterable[str] = (),
          own_points: Iterable[str] = ()) -> dict:
    """Networks and stations heard on the air that are not one of the listed devices;
    radios that are, are handed back by device in ``radios``. The appliance hears its own
    radios too (`own_macs`). `routers`: the keys of the devices that are one; they have
    several radios, and one of them may be heard as somebody's client. `own_points`: the
    addresses of the own access points; who talks to one of them is no neighbour (``ours``)."""
    routers, points = set(routers), {str(p).upper() for p in own_points}
    listed = {h["key"] for h in hosts}
    me = next((h["key"] for h in hosts if h.get("is_self")), "(this appliance)")
    macs = [(h["key"], h["mac"]) for h in hosts if h.get("mac")] + [(me, m) for m in own_macs]
    networks: Dict[str, dict] = {}
    hidden, clients, ours = [], [], []
    radios: Dict[str, List[dict]] = {}
    joined = 0
    newest = _newest(rows, now)
    for row in rows:
        r = _radio(row, newest)
        ap = r["ap"]
        owner = next((k for k, m in macs if m.lower() == r["key"].lower()), "") or radio_owner(
            r["key"], macs if ap else [x for x in macs if x[0] in routers], routers)
        if owner:
            joined += owner in listed
            radios.setdefault(owner, []).append(r)
        elif not ap:
            (ours if r["bssid"] in points else clients).append(r)
        elif not r["ssid"]:
            hidden.append(r)
        else:
            net = networks.setdefault(r["ssid"], {"ssid": r["ssid"], "radios": []})
            net["radios"].append(r)
    for net in networks.values():
        rs = net["radios"]
        best = max(rs, key=lambda r: r["signal"] if r["signal"] is not None else -999)
        # A router has an address of its own on each band, so only those on one band are counted.
        by_band = Counter(_band(r["channel"]) for r in rs)
        net.update(
            bands=[b for b in bands.BANDS if by_band[b]] if by_band["5"] else [],
            points=max(by_band.values()),
            href=best["href"], signal=best["signal"], signal_word=best["signal_word"],
            security=next((r["security"] for r in rs if r["security"]), ""),
            hotspot=next(({"of": r["hotspot_of"], "key": r["hotspot_key"]}
                          for r in rs if r["hotspot_of"]), None),
            channels=sorted({r["channel"] for r in rs if r["channel"]},
                            key=lambda c: (len(c), c)),
            last_seen=max(str(r["last_seen"] or "") for r in rs),
            recent=any(r["recent"] for r in rs))

    def strongest(r: dict) -> tuple:
        return (not r["recent"], -(r["signal"] if r["signal"] is not None else -999))
    return {"networks": sorted(networks.values(), key=strongest),
            "hidden": sorted(hidden, key=strongest),
            **{name: sorted(some, key=lambda r: str(r["last_seen"] or ""), reverse=True)
               for name, some in (("clients", clients), ("ours", ours))},
            "joined": joined, "radios": radios,
            "count": len(networks) + len(hidden) + len(clients) + len(ours)}


# ── the page ───────────────────────────────────────────────────────────────────────
def _order(d: dict) -> tuple:
    ip = _ip(d["ip"])
    return (d["kind"] != "appliance", d["kind"] != "router", ip is None,
            (ip.version, int(ip)) if ip else (), d["title"].lower())


def _at_current_address(row: dict, current: List[str], searches: _Searches) -> dict:
    """The appliance as it is now: its address may have changed since the last scan."""
    ip = next((i for i in current if searches.at_home(i)), "") or next(iter(current), "")
    if not row.get("is_self") or not ip or ip == row.get("ip"):
        return row
    return dict(row, ip=ip, ips=[ip, *(i for i in row.get("ips") or () if i != ip)])


def page(inv: dict, now: Optional[_dt.datetime] = None, current_ips: Iterable[str] = (),
         own_macs: Iterable[str] = (), names: Optional[Dict[str, str]] = None,
         stands: Optional[Dict[str, dict]] = None, heard: Optional[Dict[str, str]] = None,
         own_points: Iterable[str] = ()) -> dict:
    """Everything ``assets.html`` draws, from :func:`dashboard.assets.build`'s result.
    ``current_ips`` and ``own_macs``: the addresses the appliance has at this moment, so
    that it is shown where it is and its own radios are not taken for a neighbour's.
    ``names``: what the owner calls a device, by its key (``core.device_names``). ``stands``:
    where he found it (``core.radio.places``). ``heard``: which are on the Wi-Fi now
    (``radio_shown.on_air``). ``own_points``: the addresses of the own access points."""
    names, stands, heard = names or {}, stands or {}, heard or {}
    now = now or _dt.datetime.now(_dt.timezone.utc)
    rows = inv.get("hosts") or []
    searches = _Searches(inv.get("scans"))
    own = [str(i) for i in current_ips or () if _ip(i)]
    rows = [_at_current_address(r, own, searches) for r in rows] if own else rows
    owners, newest_seen = _owners(rows), _newest(rows, now)
    devices = sorted((_device(r, owners, searches, now, newest_seen, *(
        known.get(str(r["key"]).lower()) or "" for known in (names, stands, heard)))
        for r in rows), key=_order)
    wifi = _wifi(inv.get("wireless") or [], rows, now, own_macs,
                 [d["key"] for d in devices if d["kind"] in ROUTERS], own_points)
    named = {r["key"] for r in rows if r.get("hostname") or r.get("names")}
    for d in devices:
        _add_radios(d, wifi["radios"].get(d["key"], []), d["key"] in named)
    _mark_twins(devices)
    current = [d for d in devices if d["state"] != "old"]
    groups = []
    for g in sorted(GROUPS.values(), key=lambda g: g.order):
        members = [d for d in current if d["group"] == g.key]
        if members:
            groups.append({"key": g.key, "label": g.label, "about": g.about,
                           "icon": members[-1]["icon"], "devices": members,
                           "attention": sum(d["attention"] for d in members)})
    old = sorted((d for d in devices if d["state"] == "old"),
                 key=lambda d: str(d["last_seen"] or ""), reverse=True)
    newest = searches.newest
    return {
        "groups": groups, "old": old, "wifi": wifi, "sensors": inv.get("sensors") or [],
        "scan": {"run_id": newest["run_id"], "started_at": newest["started_at"]}
        if newest else None,
        "counts": {"devices": len(current), "here": sum(d["state"] == "here" for d in current),
                   "attention": sum(d["attention"] for d in current),
                   "new": sum(d["new"] for d in current), "old": len(old),
                   "all": len(devices)},
    }


def detail(row: dict, inv: dict, now: Optional[_dt.datetime] = None, **about_us) -> dict:
    """For the page of one entry: ``dev``, the device as the list describes it (None for a
    radio or sensor), and ``owner``, the device a radio belongs to. `about_us` as in
    :func:`page`."""
    p = page(inv, now, **about_us)
    every = [d for g in p["groups"] for d in g["devices"]] + p["old"]
    if row.get("kind") == "host":
        return {"dev": next((d for d in every if d["key"] == row["key"]), None), "owner": None}
    return {"dev": None, "owner": next(
        (d for d in every if any(r["key"] == row["key"] for r in d["radios"])), None)}
