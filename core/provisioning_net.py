# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Provisioning network layer (Phase P1).

Two parts:
  * PURE helpers — ``parse_wifi_scan``, ``build_ap_profile_args``,
    ``captive_dns_conf``, ``nft_ruleset`` — unit-tested, no I/O.
  * ``NmcliBackend`` — the ONLY place that runs nmcli / writes NetworkManager config.
    It is exercised solely in the supervised live test, never in the suite and never
    during this build (it would drop the session). Every method is fail-safe: explicit
    nmcli arg lists (never shell=True), SSID/PSK passed as arguments, and no raising.

Discovery facts baked in as defaults: NM 1.52, the onboard chip is AP-capable and used
at 2.4 GHz (band=bg), NM shared subnet default 10.42.0.0/24, no existing shared conn.
"""
from __future__ import annotations

import fcntl
import functools
import ipaddress
import logging
import os
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from core import bands
from core import provisioning_iface as iface_mod
from core.provisioning_backend import JoinResult, NetworkBackend

log = logging.getLogger("sentinel.provisioning.net")

AP_CON_NAME = "sentinel-ap"     # our dedicated AP profile; we own it exclusively
OUR_CON_NAMES = (AP_CON_NAME, "sentinel-mgmt-ap")   # the second is core.mgmt_ap's


# ── pure helpers ────────────────────────────────────────────────────────────────
def _split_terse(line: str) -> list:
    """Split an `nmcli -t` line on unescaped ':' and unescape each field."""
    fields, cur, i = [], [], 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            cur.append(line[i + 1])
            i += 2
            continue
        if ch == ":":
            fields.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    fields.append("".join(cur))
    return fields


SCAN_FIELDS = "SSID,SIGNAL,SECURITY,IN-USE,FREQ"


def parse_wifi_scan(output: str) -> list:
    """Parse `nmcli -t -f SCAN_FIELDS dev wifi list` into
    ``[{ssid, signal, security, in_use, bands}]``: drop empty/hidden SSIDs, de-dupe keeping
    the STRONGEST signal per SSID, sort strongest-first. Tolerant of short lines. An
    SSID is kept exactly as announced: a space at its end belongs to the name. ``bands``: the
    strongest signal on each band where it was heard, {"2.4": 70, "5": 45}."""
    best: dict = {}
    on: dict = {}
    for raw in (output or "").splitlines():
        if not raw.strip():
            continue
        f = _split_terse(raw)
        ssid = f[0] if len(f) > 0 else ""
        if not ssid:                                  # empty == hidden; skip in list
            continue
        try:
            signal = int(f[1]) if len(f) > 1 and f[1] != "" else 0
        except ValueError:
            signal = 0
        security = (f[2] if len(f) > 2 else "").strip()
        in_use = (f[3] == "*") if len(f) > 3 else False
        mhz = (f[4] if len(f) > 4 else "").split(" ")[0]
        band = bands.band(frequency=int(mhz)) if mhz.isdecimal() else None
        if band:
            there = on.setdefault(ssid, {})
            there[band] = max(signal, there.get(band, 0))
        prev = best.get(ssid)
        if prev is None or signal > prev["signal"]:
            best[ssid] = {"ssid": ssid, "signal": signal,
                          "security": security or "--", "in_use": in_use}
        elif in_use:
            best[ssid]["in_use"] = True
    return sorted(({**n, "bands": on.get(n["ssid"], {})} for n in best.values()),
                  key=lambda n: n["signal"], reverse=True)


def build_ap_profile_args(settings: dict, con_name: str = AP_CON_NAME) -> dict:
    """The nmcli ARG LISTS to (re)create the dedicated AP profile. mode=ap, band=bg (or
    ``ap_channel``, a number on 5 GHz), ipv4.method=shared with the PINNED gateway, WPA2
    PSK, hidden per settings, autoconnect=no. Returns ``{add, modify, up}`` arg lists. The
    PSK is an argument, never shell-interpolated. Disturbs no other connection."""
    ifn = str(settings.get("ap_ifname", "wlan0"))
    ssid = str(settings.get("ap_ssid", "Sentinel-Setup"))
    psk = str(settings.get("ap_password", ""))
    ap_ip = str(settings.get("ap_ip", "10.42.0.1"))
    prefix = int(settings.get("ap_prefix", 24))
    hidden = "yes" if settings.get("ap_hidden") else "no"
    channel = int(settings.get("ap_channel") or 0)
    add = ["connection", "add", "type", "wifi", "ifname", ifn,
           "con-name", con_name, "autoconnect", "no", "ssid", ssid]
    modify = ["connection", "modify", con_name,
              "802-11-wireless.mode", "ap",
              *(("802-11-wireless.band", "a", "802-11-wireless.channel", str(channel))
                if channel else ("802-11-wireless.band", "bg")),
              "802-11-wireless.ssid", ssid,
              "802-11-wireless.hidden", hidden,
              "ipv4.method", "shared",
              "ipv4.addresses", f"{ap_ip}/{prefix}",
              "wifi-sec.key-mgmt", "wpa-psk",
              "wifi-sec.psk", psk,
              # Protected management frames, which NetworkManager offers by default: the USB
              # adapters' driver cannot do them and then refuses to start the hotspot at all.
              # On 5 GHz as well: with them on offer some phones fail to join the built-in chip.
              "wifi-sec.pmf", "disable",
              "connection.autoconnect", "no"]
    up = ["connection", "up", con_name]
    return {"con_name": con_name, "add": add, "modify": modify, "up": up}


def captive_dns_conf(ap_ip: str, friendly_hostname: str = "sentinel.local") -> str:
    """What the setup hotspot's dnsmasq is to know: resolve ALL names from AP clients to
    the portal so the OS captive popup fires, and the friendly hostname to the portal too
    (last, see ``start_hotspot``)."""
    # Written verbatim into a dnsmasq config: let nothing but a name and an address in.
    friendly_hostname = re.sub(r"[^A-Za-z0-9.-]", "",
                               str(friendly_hostname or ""))[:253] or "sentinel.local"
    try:
        ap_ip = str(ipaddress.ip_address(str(ap_ip).strip()))
    except ValueError:
        ap_ip = "10.42.0.1"
    return (
        "# Sentinel captive portal — generated; only here while the hotspot starts.\n"
        "# Every DNS query from an AP client resolves to the portal at the gateway.\n"
        f"address=/#/{ap_ip}\n"
        f"address=/{friendly_hostname}/{ap_ip}\n"
    )


CAPTIVE_DNS_PATH = "/etc/NetworkManager/dnsmasq-shared.d/sentinel-captive.conf"
OUR_SNIPPETS = "sentinel-*.conf*"    # the files of both hotspots in that directory
START_PATIENCE = 20.0                # how long one hotspot waits while the other one starts


def remove_dns(path) -> bool:
    """Remove a dnsmasq snippet. True if removed or already absent; never raises."""
    try:
        Path(path).unlink()
        return True
    except FileNotFoundError:
        return True
    except OSError as e:
        log.warning("dnsmasq snippet remove failed (%s): %s", path, e)
        return False


def _directory_lock(folder: Path) -> Optional[int]:
    """The only one to start a hotspot now, or None. A lock of the kernel's: it ends when
    the file is closed, at the latest with the process."""
    fd, give_up = os.open(folder, os.O_RDONLY | os.O_DIRECTORY), time.monotonic() + START_PATIENCE
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= give_up:
                os.close(fd)
                return None
            time.sleep(0.5)


def start_hotspot(backend: NetworkBackend, settings: dict, snippet, text: str) -> bool:
    """``backend.ap_up()``, with ``text`` for the hotspot's dnsmasq to read (its last line is
    the Pi's own name). ``snippet`` is the file for it, None for none.

    NetworkManager gives the dnsmasq of every shared connection the same directory, and each
    reads it once, at its start. So a snippet only lies there while its own hotspot starts,
    and the two hotspots do that one after the other: neither ever learns the other's names."""
    if not snippet:
        return backend.ap_up(settings)
    path, lock, written = Path(snippet), None, False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        lock = _directory_lock(path.parent)
        if lock is None:
            log.warning("the other hotspot is still being started; this one has to wait")
            return False
        for old in path.parent.glob(OUR_SNIPPETS):       # what a power cut has left behind
            old.unlink(missing_ok=True)
        path.write_text(text, encoding="utf-8")
        written = True
    except OSError as e:
        log.warning("the hotspot starts without names for its clients (%s): %s", path, e)
    try:
        up = backend.ap_up(settings)
        if up and written:                               # it is "up" before dnsmasq has read it
            backend.dns_ready(*text.split()[-1].split("/")[1:3])
        return up
    finally:
        remove_dns(path)
        if lock is not None:
            os.close(lock)


def dns_answers(name: str, ip: str, port: int = 53, timeout: float = 0.5) -> bool:
    """Does the name server on ``ip``, an address of the Pi's own, answer ``name`` with that
    address? Asked from the same address, so that the question cannot leave the Pi."""
    number = os.urandom(2)
    question = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".") if p)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.bind((ip, 0))
            s.connect((ip, port))
            s.send(number + b"\1\0\0\1\0\0\0\0\0\0" + question + b"\0\0\1\0\1")
            answer = s.recv(2048)
        except OSError:
            return False
    return answer[:2] == number and b"\0\4" + socket.inet_aton(ip) in answer


# ── who may reach a hotspot's address, and where its clients may go ─────────────
def nft_ruleset(table: str, ifname: str, ap_ip: str, share: bool) -> str:
    """nftables input that closes the hotspot's address to everybody but its own clients and
    the Pi itself: the kernel would take a packet to it on any adapter. For the same reason
    those clients reach the Pi at this address only: at its others it may offer what this
    hotspot does not, such as the dashboard. Unless the internet is shared, they reach
    nothing behind the Pi either.

    A table of our own: a refusal in any table is final, so NetworkManager's rules for the
    shared connection stay as they are and nothing else on the Pi is affected. The first two
    lines make it replace an older one."""
    if not iface_mod.valid_ifname(ifname):
        raise ValueError(f"not an interface name: {ifname!r}")
    here = ipaddress.IPv4Address(ap_ip)
    others = f"ip daddr {here} iifname != {{ \"{ifname}\", \"lo\" }}"
    return (f"table inet {table}\n"
            f"delete table inet {table}\n"
            f"table inet {table} {{\n"
            "  chain input {\n"
            "    type filter hook input priority -10; policy accept;\n"
            f"    {others} meta l4proto tcp reject with tcp reset\n"
            f"    {others} reject\n"
            f"    iifname \"{ifname}\" ip daddr != {here} meta l4proto tcp reject with tcp reset\n"
            "  }\n"
            + ("" if share else
               "  chain forward {\n"
               "    type filter hook forward priority -10; policy accept;\n"
               f"    iifname \"{ifname}\" drop\n"
               f"    oifname \"{ifname}\" drop\n"
               "  }\n")
            + "}\n")


# ── the connectivity probe ──────────────────────────────────────────────────────
ONLINE, SIGN_IN, NO_ANSWER = "online", "sign_in", "no_answer"


def wants_204(url: str) -> bool:
    """Is this one of the usual "answers with an empty 204" check addresses?"""
    return urlsplit(str(url)).path.rstrip("/").endswith(("generate_204", "gen_204"))


def probe_verdict(url: str, status: int) -> str:
    """What the final HTTP answer to the probe says about the network.

    A network with a sign-in page answers EVERY address, with a redirect or with its
    own page, so for a 204 address nothing but a 204 counts as internet. For any other
    address chosen in Settings a plain success has to do."""
    if status == 204 or (not wants_204(url) and 200 <= status < 300):
        return ONLINE
    if 200 <= status < 400 or status == 511:         # 511: Network Authentication Required
        return SIGN_IN
    return NO_ANSWER


@functools.lru_cache(maxsize=1)
def _tls():
    """The usual certificate checks. Kept, because reading all the certificates takes the
    Pi longer than the rest of a probe, and the monitor probes every few seconds."""
    import ssl
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    return context


def _through(ifname: str) -> list:
    """urllib handlers whose connections leave through one adapter, whatever the routes
    say. (Names are looked up as always.)"""
    import http.client
    import urllib.request

    def dial(address, timeout=None, source_address=None):
        error = OSError(f"no address for {address[0]}")
        for family, kind, proto, _, addr in socket.getaddrinfo(*address,
                                                               type=socket.SOCK_STREAM):
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(timeout)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                ifname.encode() + b"\0")
                sock.connect(addr)
                return sock
            except OSError as e:
                sock.close()
                error = e
        raise error

    def connection(cls):
        def make(host, **kw):
            con = cls(host, **kw)
            con._create_connection = dial
            return con
        return make

    class _Http(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(connection(http.client.HTTPConnection), req)

    class _Https(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(connection(http.client.HTTPSConnection), req,
                                context=self._context)

    return [_Http(), _Https(context=_tls())]


def run_probe(url: str, timeout: float, ifname: str = "") -> str:
    """Is there internet, through ``ifname`` when one is given?

    Some networks answer plain http with their sign-in page although everything else gets
    through. A page cannot imitate the same address over https, with its certificate, so that
    answer settles it."""
    verdict = _fetch(url, timeout, ifname)
    parts = urlsplit(str(url))
    if verdict == SIGN_IN and wants_204(url) and parts.scheme == "http" and ":" not in parts.netloc \
            and _fetch(parts._replace(scheme="https").geturl(), timeout, ifname) == ONLINE:
        return ONLINE
    return verdict


def _fetch(url: str, timeout: float, ifname: str) -> str:
    """Fetch a probe address once.

    At a 204 address a redirect is the answer: it is the sign-in page of the network.
    Any other address may send the request on, to another host as well, which is what
    most web sites do (example.org to www.example.org)."""
    import urllib.error
    import urllib.request

    class _StayHere(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    try:
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "sentinel-portal"})
        opener = urllib.request.build_opener(
            *([_StayHere] if wants_204(url) else []),
            *(_through(ifname) if ifname else [urllib.request.HTTPSHandler(context=_tls())]))
        with opener.open(req, timeout=timeout) as r:
            return probe_verdict(url, r.status)
    except urllib.error.HTTPError as e:
        e.close()
        return probe_verdict(url, e.code)
    except Exception:  # noqa: BLE001 — no answer, whatever the reason
        return NO_ANSWER


# ── who is connected to the Pi, and what it is connected to ─────────────────────
def _kernel_address(field: str) -> tuple:
    """(address, port) from a column of /proc/net/tcp."""
    addr, _, port = field.partition(":")
    raw = bytes.fromhex(addr)                        # each 32-bit word is little-endian
    ip = ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4)))
    return getattr(ip, "ipv4_mapped", None) or ip, int(port, 16)


def tcp_connections(proc_net: Path = Path("/proc/net")) -> set:
    """Established TCP connections: ``(own address, own port, other address, its port)``.
    Read from the kernel: a service started by systemd has no SSH_CONNECTION to look at."""
    found = set()
    for table in ("tcp", "tcp6"):
        try:
            lines = (proc_net / table).read_text(encoding="ascii").splitlines()[1:]
        except FileNotFoundError:                    # IPv6 may be switched off
            continue
        for line in lines:
            cols = line.split()
            if len(cols) > 3 and cols[3] == "01":    # 01 = ESTABLISHED
                found.add(_kernel_address(cols[1]) + _kernel_address(cols[2]))
    return found


def ssh_session_ips(proc_net: Path = Path("/proc/net"), port: int = 22) -> set:
    """The Pi's own addresses that carry an established SSH login."""
    return {str(c[0]) for c in tcp_connections(proc_net) if c[1] == port}


def default_route(proc_net: Path = Path("/proc/net")) -> str:
    """The adapter with the default route, "" without one. Read from the kernel: on a busy
    Pi `ip route` can take too long, and then it looks as if there were none. Raises OSError
    when it cannot be read."""
    best = (1 << 32, "")
    for line in (proc_net / "route").read_text(encoding="ascii").splitlines()[1:]:
        cols = line.split()
        if len(cols) > 7 and cols[1] == cols[7] == "00000000" \
                and int(cols[3], 16) & 0x201 == 1:           # up, and not "unreachable"
            best = min(best, (int(cols[6]), cols[0]), key=lambda r: r[0])
    return best[1]


def _own_addresses() -> dict:
    """``{address: ifname}`` of the Pi. Raises when they cannot be read."""
    out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True,
                         timeout=5, check=True).stdout
    rows = [ln.split() for ln in out.splitlines()]
    return {r[3].split("/")[0]: r[1] for r in rows if len(r) >= 4}


def ssh_session_ifaces() -> set:
    """Interfaces somebody is logged in through right now."""
    ips = ssh_session_ips()
    return {ifn for ip, ifn in _own_addresses().items() if ip in ips} if ips else set()


# ── real backend (LIVE ONLY — never run in the suite) ───────────────────────────
class NmcliBackend(NetworkBackend):
    """Runs nmcli for real. Constructed by the root services only."""

    CON_NAME = AP_CON_NAME
    NFT_TABLE = "sentinel_setup_ap"

    def __init__(self, settings_fn, config=None):
        # settings_fn() -> current provisioning settings dict (fresh each use)
        self._settings_fn = settings_fn
        self._config = config
        self._sleep = time.sleep
        self._metric = 50                            # see prefer()

    def _nmcli(self, args: list, timeout: float = 20.0) -> subprocess.CompletedProcess:
        # C.UTF-8: untranslated states to compare with, and network names left intact.
        return subprocess.run(["nmcli"] + args, capture_output=True, text=True,
                             errors="replace", timeout=timeout, check=False,
                             env={**os.environ, "LC_ALL": "C.UTF-8"})

    def _ask(self, args: list, timeout: float = 8.0) -> Optional[list]:
        """The lines nmcli prints; None when it fails or gives no answer."""
        try:
            out = self._nmcli(args, timeout=timeout)
        except (OSError, subprocess.SubprocessError):
            return None
        return [ln for ln in out.stdout.splitlines() if ln] if out.returncode == 0 else None

    # ── is there internet? ─────────────────────────────────────────────────────
    def _nm_connectivity(self) -> str:
        """none | portal | limited | full | unknown; "" when NetworkManager is silent."""
        return "".join(self._ask(["-t", "-f", "CONNECTIVITY", "general", "status"]) or "")

    def nm_connectivity_full(self) -> bool:
        return self._nm_connectivity() == "full"

    def is_online(self) -> bool:
        """The probe decides. NetworkManager only gets a say when it is sure there is
        nothing, or a sign-in page: its own check can be blocked on a network that works
        ("limited"), and that must not raise a hotspot."""
        return self._nm_connectivity() not in ("none", "portal") and self.probe()

    def _probe(self, ifname: str = "") -> str:
        s = self._settings_fn()
        return run_probe(s.get("probe_url", "http://connectivitycheck.gstatic.com/generate_204"),
                         int(s.get("probe_timeout", 5)), ifname)

    def probe(self, ifname: str = "") -> bool:
        return self._probe(ifname) == ONLINE

    def behind_sign_in_page(self, ifname: str = "") -> bool:
        return self._probe(ifname) == SIGN_IN

    # ── what an adapter is being used for ──────────────────────────────────────
    def self_link_reason(self, ifname: str) -> str:
        # Whatever core.state.self_link_reason returns is passed through (non-empty =
        # refuse, "" = permit). It is given a look at the default route that raises instead
        # of answering "none", because this must FAIL CLOSED: if the one guard against
        # self-lockout can't run, refuse to raise the AP rather than assume it is safe.
        try:
            from core.state import self_link_reason
            reason = self_link_reason(ifname, route_fn=default_route) or ""
            if not reason and ifname in ssh_session_ifaces():
                reason = (f"{ifname} carries an active SSH connection; refusing to avoid "
                          "self-lockout")
            return reason
        except Exception as e:  # noqa: BLE001
            log.error("self-link check errored for %s: %s — refusing (fail-closed)",
                      ifname, e)
            return f"self-link check errored for {ifname} — refusing (fail-closed)"

    def ssh_session_on(self, ifname: str) -> bool:
        try:
            return ifname in ssh_session_ifaces()
        except Exception:  # noqa: BLE001 — unsure means yes
            return True

    def traffic(self, ifname: str = "") -> set:
        try:
            own = _own_addresses() if ifname else {}
            return {c for c in tcp_connections()
                    if c[2].is_global and own.get(str(c[0]), "") == ifname}
        except (OSError, ValueError, subprocess.SubprocessError):
            return set()

    def uplink(self) -> str:
        return default_route()

    def _devices(self) -> Optional[list]:
        """``[(ifname, type, state, uuid, connection)]``; None when NetworkManager does not
        say."""
        lines = self._ask(["-t", "-f", "DEVICE,TYPE,STATE,CON-UUID,CONNECTION",
                           "device", "status"])
        return None if lines is None else [(_split_terse(ln) + [""] * 4)[:5] for ln in lines]

    def idle_wifi(self) -> list:
        return [dev for dev, kind, state, _, _ in self._devices() or ()
                if kind == "wifi" and state == "disconnected"]

    def _client_links(self) -> Optional[dict]:
        """``{ifname: (type, state, uuid)}`` of the links of the Pi's own that are up or
        coming up; None when NetworkManager does not say."""
        rows = self._devices()
        return None if rows is None else {
            dev: (kind, state, uuid) for dev, kind, state, uuid, con in rows
            if state.startswith("connect") and con not in OUR_CON_NAMES}

    def client_link(self, ifname: str) -> str:
        return ((self._client_links() or {}).get(ifname) or ("", "", ""))[2]

    def client_link_reason(self, ifname: str) -> str:
        links = self._client_links()
        if links is None:
            return f"could not check whether {ifname} is in use; refusing (fail-closed)"
        return f"{ifname} is being used for the Pi's own Wi-Fi link" if ifname in links else ""

    def links(self) -> list:
        return [dev for dev, (kind, state, _) in (self._client_links() or {}).items()
                if kind in ("wifi", "ethernet") and state.startswith("connected")]

    def prefer(self, ifname: str) -> bool:
        # The lowest metric goes first. NetworkManager gives cable 100 and Wi-Fi 600, and
        # the latest choice has to beat an earlier one. "device modify" changes the link
        # that is up now, not its saved profile.
        self._metric = max(1, self._metric - 1)
        return self._ask(["device", "modify", ifname,
                          "ipv4.route-metric", str(self._metric),
                          "ipv6.route-metric", str(self._metric)], timeout=15) is not None

    def spare_ap_ifaces(self) -> list:
        adapters = iface_mod.wifi_adapters()
        return [name for name in sorted(adapters, key=lambda n: (adapters[n]["usb"], n))
                if self._ask(["-g", "WIFI-PROPERTIES.AP", "device", "show", name]) == ["yes"]]

    # ── networks the Pi knows ──────────────────────────────────────────────────
    def known_networks(self, ifname: str) -> Optional[list]:
        lines = self._ask(["-t", "-f", "UUID,TYPE,AUTOCONNECT,AUTOCONNECT-PRIORITY,"
                           "TIMESTAMP,DEVICE,NAME", "connection", "show"], timeout=10)
        if lines is None:
            return None
        rows = []
        for line in lines:
            uuid, kind, auto, priority, used, dev, name = (_split_terse(line) + [""] * 6)[:7]
            if kind == "802-11-wireless" and auto == "yes" and name not in OUR_CON_NAMES \
                    and dev in ("", ifname):
                rows.append((int(priority or 0), int(used or 0), uuid))
        found, own_mac = [], iface_mod.stable_mac(ifname)
        for _, _, uuid in sorted(rows, reverse=True):
            show = self._ask(["-t", "-f", "connection.interface-name,802-11-wireless.ssid,"
                              "802-11-wireless.mode,802-11-wireless.hidden,"
                              "802-11-wireless.mac-address",
                              "connection", "show", "uuid", uuid], timeout=10)
            if show is None:
                return None
            p = dict((_split_terse(ln) + [""])[:2] for ln in show)
            name = p.get("connection.interface-name", "")
            mac = iface_mod.norm_mac(p.get("802-11-wireless.mac-address"))
            if name in ("", ifname) and mac in ("", own_mac) \
                    and p.get("802-11-wireless.mode", "") in ("", "infrastructure") \
                    and p.get("802-11-wireless.ssid"):
                found.append({"uuid": uuid, "ssid": p["802-11-wireless.ssid"],
                              "hidden": p.get("802-11-wireless.hidden") == "yes",
                              "bound": bool(name or mac)})
        return found

    def connect(self, uuid: str, ifname: str) -> bool:
        if self.client_link(ifname) == uuid:
            return True                              # NetworkManager was faster
        return self._ask(["--wait", "0", "connection", "up", "uuid", uuid,
                          "ifname", ifname], timeout=15) is not None

    def ap_clients(self, ifname: str) -> int:
        try:
            out = subprocess.run(["iw", "dev", ifname, "station", "dump"],
                                 capture_output=True, text=True, errors="replace",
                                 timeout=5, check=False)
            return sum(1 for ln in out.stdout.splitlines() if ln.startswith("Station "))
        except subprocess.TimeoutExpired:
            return 1                                 # the Pi is busy, maybe for that one
        except (OSError, subprocess.SubprocessError):
            return 0

    def scan(self, ifname: str, want=()) -> list:
        """List what is on the air, waiting for a fresh scan. The adapter needs a moment
        after it stops being a hotspot, and until then the list comes back empty, so ask
        again a few times (until a name in ``want`` is seen, when some are wanted)."""
        nets: list = []
        for attempt in range(3):
            if attempt:
                self._sleep(2)
            nets = parse_wifi_scan("\n".join(self._ask(
                ["-t", "-f", SCAN_FIELDS, "dev", "wifi", "list",
                 "ifname", ifname, "--rescan", "yes"], timeout=30) or ())) or nets
            if any(n["ssid"] in want for n in nets) if want else nets:
                break
        return nets

    # ── the hotspot ────────────────────────────────────────────────────────────
    def ap_up(self, settings: dict) -> bool:
        args = build_ap_profile_args(settings, con_name=self.CON_NAME)
        psk = str(settings.get("ap_password", ""))
        try:
            if self.profile_exists(args["con_name"]):
                self._nmcli(["connection", "delete", args["con_name"]], timeout=10)
            for step, timeout in (("add", 15), ("modify", 15), ("up", 25)):
                out = self._nmcli(args[step], timeout=timeout)
                if out.returncode != 0:
                    why = (out.stderr or out.stdout or "").strip()
                    # nmcli repeats a value it does not like, and that may be the PSK
                    log.error("hotspot %s: nmcli %s failed: %s", self.CON_NAME, step,
                              why.replace(psk, "***") if psk else why)
                    return False
            return True
        except subprocess.TimeoutExpired as e:
            # str(e) holds the whole command line, PSK included
            log.error("hotspot %s: nmcli gave no answer within %s s", self.CON_NAME, e.timeout)
            return False
        except (OSError, subprocess.SubprocessError) as e:
            log.error("hotspot %s: cannot run nmcli: %s", self.CON_NAME, type(e).__name__)
            return False

    def _names(self, *which) -> Optional[set]:
        """Names of the connection profiles; None when NetworkManager does not say."""
        lines = self._ask(["-t", "-f", "NAME", "connection", "show", *which], timeout=10)
        return None if lines is None else {_split_terse(ln)[0] for ln in lines}

    def ap_down(self) -> bool:
        if self._ask(["connection", "down", self.CON_NAME], timeout=15) is not None:
            return True
        active = self._names("--active")             # nmcli also fails when it was not up
        return active is not None and self.CON_NAME not in active

    def ap_is_up(self, con_name: str = "") -> bool:
        active = self._names("--active")
        return True if active is None else (con_name or self.CON_NAME) in active

    def dns_ready(self, name: str, ip: str) -> bool:
        for _ in range(10):
            if dns_answers(name, ip):
                return True
            self._sleep(0.5)
        log.warning("hotspot %s: its name server does not know %s", self.CON_NAME, name)
        return False

    def _nft(self, args: list, text: str = "") -> bool:
        try:
            out = subprocess.run(["nft", *args], input=text, capture_output=True, text=True,
                                 timeout=10, check=False)
        except (OSError, subprocess.SubprocessError) as e:
            log.error("cannot run nft: %s", e)
            return False
        if out.returncode != 0:
            log.debug("nft %s: %s", args, (out.stderr or "").strip())
        return out.returncode == 0

    def set_limits(self, ifname: str, ap_ip: str, share: bool) -> bool:
        try:
            rules = nft_ruleset(self.NFT_TABLE, ifname, ap_ip, share)
        except ValueError as e:
            log.error("no limits for hotspot %s: %s", self.CON_NAME, e)
            return False
        return self._nft(["-f", "-"], rules)

    def lift_limits(self) -> bool:
        return self._nft(["delete", "table", "inet", self.NFT_TABLE])

    # ── joining a new network ──────────────────────────────────────────────────
    def profile_exists(self, name: str) -> bool:
        names = self._names()
        return True if names is None else name in names

    def join(self, ssid: str, password: str, ifname: str, timeout: int,
             hidden: bool = False) -> JoinResult:
        taken = self._names()
        if taken is None:
            return JoinResult(rc=8, reason="NetworkManager does not answer", profile=ssid)
        # Without a name of its own, nmcli would write the password into a profile that
        # exists for this network, and a typing mistake would ruin that one.
        name, n = ssid, 1
        while name in taken:
            n += 1
            name = f"{ssid} {n}"
        args = ["--wait", str(timeout), "dev", "wifi", "connect", ssid,
                "ifname", ifname, "name", name]
        if password:
            args += ["password", password]
        if hidden:
            args += ["hidden", "yes"]                # nmcli then asks for it by name
        else:
            self.scan(ifname, want=(ssid,))          # nmcli only joins what it has seen
        try:
            out = self._nmcli(args, timeout=timeout + 10)
        except subprocess.TimeoutExpired:
            return JoinResult(rc=124, reason="join timed out", profile=name)
        except (OSError, subprocess.SubprocessError) as e:
            return JoinResult(rc=1, reason=f"cannot run nmcli ({type(e).__name__})",
                              profile=name)
        if out.returncode == 0:
            return JoinResult(rc=0, profile=name)
        reason = (out.stderr or out.stdout or "association failed").strip().splitlines()
        last = reason[-1] if reason else "association failed"
        return JoinResult(rc=out.returncode,
                          reason=last.replace(password, "***") if password else last,
                          profile=name)

    def delete_profile(self, name: str) -> bool:
        # "id": without it a network called "id", "uuid" or "path" is read as a keyword
        return self._ask(["connection", "delete", "id", name], timeout=10) is not None
