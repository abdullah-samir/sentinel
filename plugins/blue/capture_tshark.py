# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.capture_tshark — passive packet capture + offline analysis (Phase 1).

PASSIVE / read-only: this module only *listens*. tshark/dumpcap receive packets;
nothing is ever transmitted, and the analysis runs entirely against the saved
pcap. Two separable stages:

    capture(ctx)            -> writes a pcap under captures/, returns its path
    analyze(pcap_path, ctx) -> reads the pcap with tshark, emits findings
    run(ctx) = capture then analyze

Keeping them separate lets a pcap be re-analyzed (`sentinel analyze <pcap>`) and
lets future modules reuse `analyze`.

SECRET REDACTION: credentials are evidence of a weakness, but the secret itself
is never written to a finding or a log. Identifiers (usernames, hosts, SNMP
"community" label) are shown; the secret is masked to its first character plus
fixed bullets, e.g. ``user=admin pass=a•••••``. `_mask()` enforces this and is
applied to every password / community / token before it reaches the store. Of a web
form only the login fields are quoted, with every value masked except the user name.
What a form parser takes for a field name can be the secret itself (see `_login_form`),
so a name is quoted only when it reads like one.

WHAT IS CAPTURED: an explicit ``capture_filter`` wins; otherwise the capture is limited
to the run's scope. The filter in force is named in the summary finding, so an empty
capture is never mistaken for a quiet network.

WHEN THE OPERATOR STOPS THE RUN: the capture ends at once and is kept, but not read any
more, because every pass over a big one takes a while. An analysis under way ends after the
pass it is in, with what it has found. Both say what was not looked for.

WHO A FINDING IS ABOUT: a cleartext login is filed under the SERVER that accepts it
(that is what needs fixing) with the client named in the evidence, or under the client
when the server is outside the scope. Logins and lookups made by the appliance itself are
its own checks: they are counted, not reported. Somebody who signs in at the appliance's own
web pages (http://sentinel.local) shows no weakness of the network either. That is noted,
because the recording then holds the password.

Interface selection order: config.capture_iface, else the default-route
interface, else the first non-loopback up interface.

STREAM CORRELATION: protocols that spread a login over multiple packets (FTP and
POP3 send USER then PASS in separate packets; an HTTP POST's headers and form
body can split across segments) are correlated by ``tcp.stream`` — not ip.src,
which collides across concurrent sessions from one host and is empty for IPv6.
A USER seen without a following PASS is still reported as a cleartext login
attempt (password marked "not captured").
"""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from shutil import which
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote_plus

from core.hostdisc import PASSIVE, norm_mac
from core.module import Module, Manifest
from core.registry import register
from core.schema import Severity
from core.scope import HostFilter, recording_boundary, sensor_filter
from core.sensor import EngineRun, record_coverage, run_engine
from core.state import hand_over
from core.tripwire.view import own_doors

# --- analysis thresholds / tables ----------------------------------------
NX_BURST_THRESHOLD = 5            # NXDOMAIN responses to one host -> suspicious
TOP_TALKERS = 5
# A form field that carries a login secret, by the words in its name ("login_password",
# "userPwd", "wifi-psk", "pass1"); "passenger", "bypass" or "shipping" are not.
_SECRET_FIELD_RE = re.compile(
    r"passw|passphrase|passcode|pwd|pswd|secret|credential|"
    r"(?:api|wpa|wep|wifi|network|security|shared|private|access)_?key|"
    r"(?:^|_)(?:[a-z0-9]*(?<!com)(?<!by)pass|pw|psw|psk|pin|otp|token|auth)\d*(?:$|_)")
# A page's own anti-forgery value: random, not a credential.
_NOT_A_LOGIN_RE = re.compile(r"csrf|xsrf|authenticity|verification|nonce|captcha")
_USER_FIELD_RE = re.compile(
    r"(?:^|_)(?:user|usr|login|log|email|mail|account|acct|uname|uid|member)"
    r"(?:_?(?:name|id))?\d*$")
# How a field name and a user name are written. Anything else in their place is data.
_FIELD_NAME_RE = re.compile(r"[\w.$:\[\]-]{1,40}", re.ASCII)
_USER_NAME_RE = re.compile(r"[\w.@+\\ -]{1,64}")
# The names in a JSON or XML body: <password>…, "password": …, password="…
_BODY_NAME_RE = re.compile(
    r"""<([A-Za-z_][\w.:-]{0,39})|([A-Za-z_][\w.-]{0,39})["']?\s*[:=]""", re.ASCII)
# An API key is often sent as the user name, with no password.
_KEY_LENGTH = 16
_BAD_TLDS = {"tk", "gq", "ml", "cf", "ga", "top", "xyz", "zip", "mov", "su"}


_FORM_SEP = "\x1f"                 # joins form fields: cannot occur in a typed value


# --- small helpers (module-level so tests can inject) ---------------------
def _mask(secret: str) -> str:
    """Mask a secret: first char + fixed bullets, never the real length. Of a very short
    one (a PIN) even the first character would give too much away."""
    secret = str(secret)
    return (secret[:1] if len(secret) > 4 else "") + "•••••"


def _words(key: str) -> str:
    """A field name as lowercase words joined by "_": "loginPwd" -> "login_pwd"."""
    key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key))
    return re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_")


def _is_secret_field(key: str) -> bool:
    words = _words(key)
    return bool(_SECRET_FIELD_RE.search(words)) and not _NOT_A_LOGIN_RE.search(words)


def _shown(key: str, value: str) -> str:
    """``key=value`` of a login field for a finding; '' when it is no login field, has no
    value, or its name does not read like one. Only a user name is shown; every other
    value is masked, because a form can hold a secret under any name."""
    words = _words(key[:64])
    is_user = _USER_FIELD_RE.search(words) and not _SECRET_FIELD_RE.search(words)
    if not value or not _FIELD_NAME_RE.fullmatch(key) \
            or not (is_user or _is_secret_field(key)):
        return ""
    return f"{key}={value if is_user and _USER_NAME_RE.fullmatch(value) else _mask(value)}"


def _login_form(pairs: List[Tuple[str, str]]) -> str:
    """What a finding may say about a submitted form, '' when it holds no login secret.

    The names are as untrusted as the values. JSON or XML labelled as a form (jQuery does
    that by default) arrives as one long "name" with the password inside, and so does the
    rest of a password that has an "&" in it. So a name is quoted only as `_shown` allows,
    the other fields are counted, and of a body that is no form nothing is quoted."""
    if any(set(k) & set('{<"') for k, _ in pairs):
        body = "&".join(f"{k}={v}" for k, v in pairs)
        names = [a or b for a, b in _BODY_NAME_RE.findall(body)]
        return "(contents not shown)" if any(map(_is_secret_field, names)) else ""
    # A long "name" is data; by chance it would hold a "pw" or a "pin" somewhere.
    if not any(len(k) <= 64 and _is_secret_field(k) for k, _ in pairs):
        return ""
    shown = [text for text in (_shown(k, v) for k, v in pairs) if text]
    hidden = len(pairs) - len(shown)
    if hidden:
        shown.append(f"({hidden} field{'s' if hidden > 1 else ''} not shown)")
    return " ".join(shown)


def _safe_uri(uri: str) -> str:
    """A request path; of the query string only what `_shown` allows."""
    path, mark, query = str(uri or "").partition("?")
    if not mark:
        return path
    pairs = [part.partition("=") for part in query.split("&") if part]
    return path + "?" + "&".join(
        _shown(unquote_plus(k), unquote_plus(v)) or "•••••" for k, _eq, v in pairs)


def _last(values: str) -> str:
    """The last value of a field that a packet holds more than once. A packet that carries
    another (a tunnel, an ICMP error quoting what it is about) lists its own value first:
    the last one belongs to the conversation that was read."""
    return re.split(f"[,{_FORM_SEP}]", values)[-1]


def _ends(src: str, dst: str, src6: str = "", dst6: str = "") -> Tuple[str, str]:
    """Source and destination address of the conversation in a packet."""
    return _last(src or src6), _last(dst or dst6)


def _capture_permitted(ctx) -> Tuple[bool, str]:
    """Whether this process may capture. Injectable: tests monkeypatch this so
    the result never depends on the test machine's real groups/privileges."""
    if os.geteuid() == 0:
        return (True, "")
    try:
        import grp
        groups = {grp.getgrgid(g).gr_name for g in os.getgroups()}
        if groups & {"wireshark", "pcap"}:
            return (True, "")
    except Exception:  # noqa: BLE001
        pass
    return (False, "no capture permission (add user to the 'wireshark' group or run as root)")


def _default_route_iface() -> Optional[str]:
    try:
        out = subprocess.run(["ip", "route"], capture_output=True, text=True,
                             timeout=5, check=False).stdout
    except Exception:  # noqa: BLE001
        return None
    for line in out.splitlines():
        if line.startswith("default"):
            parts = line.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    return None


def _first_up_nonloopback() -> Optional[str]:
    try:
        out = subprocess.run(["ip", "-o", "link"], capture_output=True, text=True,
                             timeout=5, check=False).stdout
    except Exception:  # noqa: BLE001
        return None
    for line in out.splitlines():
        parts = line.split(": ")
        if len(parts) < 3:
            continue
        name = parts[1].split("@")[0]
        if name == "lo":
            continue
        flags = parts[2][parts[2].find("<") + 1:parts[2].find(">")]
        if "UP" in flags.split(","):
            return name
    return None


def _select_iface(config) -> Optional[str]:
    """config.capture_iface -> default-route iface -> first up non-loopback."""
    iface = getattr(config, "capture_iface", "") or ""
    if iface:
        return iface
    return _default_route_iface() or _first_up_nonloopback()


def _pcap_packet_count(pcap: Path) -> Optional[int]:
    if which("capinfos") is None:
        return None
    try:
        out = subprocess.run(["capinfos", "-c", "-M", str(pcap)],
                             capture_output=True, text=True, timeout=30, check=False).stdout
    except Exception:  # noqa: BLE001
        return None
    m = re.search(r"Number of packets\D*(\d+)", out)
    return int(m.group(1)) if m else None


_MAX_FILTER_ENTRIES = 25          # keep the derived BPF bounded + valid


def _scope_filter(ctx) -> str:
    """A BPF limiting the capture to the run's scope ("net 10.0.0.0/24 or host …"), so a
    whole-network run records the whole network however many single-host scans happened
    before it. "" (capture everything) when the run has no network scope or one that
    cannot be expressed: too many entries, or a name nobody resolved."""
    nets = []
    for entry in recording_boundary(ctx):
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            # The effective scope lists a host name beside its addresses, and a range
            # beside the networks it consists of.
            continue
    # Neighbours are joined first: a range alone is written in some thirty entries.
    joined = [net for version in (4, 6) for net in
              ipaddress.collapse_addresses(n for n in nets if n.version == version)]
    if not 0 < len(joined) <= _MAX_FILTER_ENTRIES:
        return ""
    return " or ".join(f"host {net.network_address}" if net.num_addresses == 1
                       else f"net {net}" for net in joined)


def _run_capture(args: List[str], seconds: int, should_stop=None) -> EngineRun:
    """One capture: tshark ends by itself at the first limit it reaches. The operator's stop
    ends it earlier, and if it hangs it is ended half a minute after its time; both with
    SIGINT, on which it writes out what it has. Module-level so tests replace it."""
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-capture-",
                                         ignore_cleanup_errors=True) as workdir:
            return run_engine(args, workdir, seconds=seconds, live=False,
                              should_stop=should_stop)
    except OSError as e:
        return EngineRun(error=str(e))


def _decode_basic(auth: str) -> Tuple[str, str]:
    try:
        token = auth.split(None, 1)[1]
        raw = base64.b64decode(token).decode("utf-8", "replace")
        user, _, pw = raw.partition(":")
        return user, pw
    except Exception:  # noqa: BLE001
        return "", ""


@register
class CaptureTshark(Module):
    manifest = Manifest(
        name="blue.capture_tshark",
        category="blue",
        title="Tshark capture",
        description="Passive packet capture to pcap + offline traffic analysis",
        requires_tools=["tshark"],
        provides=["capture", "pcap"],
        phase="1",
        display="Capture (tshark)",
    )

    # --- availability -----------------------------------------------------
    def is_available(self, ctx) -> Tuple[bool, str]:
        if which("tshark") is None:
            return (False, "tshark not installed")
        if _select_iface(ctx.config) is None:
            return (False, "no capture interface")
        ok, why = _capture_permitted(ctx)
        if not ok:
            return (False, why)
        return (True, "")

    def run(self, ctx) -> None:
        pcap = self.capture(ctx)
        if pcap is not None:
            self.analyze(pcap, ctx)

    # ======================================================================
    # Stage 1: capture (passive)
    # ======================================================================
    def capture(self, ctx) -> Optional[Path]:
        cfg = ctx.config
        iface = _select_iface(cfg)
        if not iface:
            ctx.store.add_finding(
                module=self.manifest.name, type="capture_error", severity=Severity.INFO,
                target="(capture)", title="Capture skipped — no interface",
                detail="No capture interface could be selected.", tags=["capture"])
            return None

        cfg.captures_dir.mkdir(parents=True, exist_ok=True)
        pcap = (cfg.captures_dir / f"{ctx.store.run.run_id}.pcap").absolute()
        secs = int(cfg.capture_seconds)
        maxpkts = int(cfg.capture_max_packets)
        maxkb = int(cfg.capture_max_filesize_kb)

        # An explicit filter wins; otherwise the capture covers the run's scope.
        explicit = (cfg.capture_filter or "").strip()
        bpf = explicit or _scope_filter(ctx)
        filter_source = "config" if explicit else ("scope" if bpf else "")

        args = ["tshark", "-i", iface, "-w", str(pcap), "-q",
                "-a", f"duration:{secs}", "-c", str(maxpkts),
                "-a", f"filesize:{maxkb}"]
        if bpf:
            args += ["-f", bpf]

        ctx.store.set("capture.iface", iface)
        ctx.store.set("capture.filter", bpf)
        ctx.store.set("capture.filter_source", filter_source)
        ctx.log.info("capture: starting on %s (<=%ss, <=%d pkts, <=%dKB)%s",
                     iface, secs, maxpkts, maxkb,
                     f", filter={bpf!r} (from {filter_source})" if bpf else "")

        engine = _run_capture(args, secs, getattr(ctx, "should_stop", None))
        if engine.error:
            ctx.log.error("capture: tshark failed to start: %s", engine.error)
            ctx.store.add_finding(
                module=self.manifest.name, type="capture_error", severity=Severity.INFO,
                target=f"capture:{iface}", title="Capture failed to start",
                detail=engine.error, tags=["capture", "error"])
            return None

        size_kb = (pcap.stat().st_size // 1024) if pcap.exists() else 0
        pkts = _pcap_packet_count(pcap) if pcap.exists() else 0

        if engine.stopped:
            stop = "the run was stopped"
        elif engine.timed_out:
            stop = "hard-timeout"
        elif engine.returncode not in (0, None):
            stop = f"tshark-exit-{engine.returncode}"
        elif pkts is not None and pkts >= maxpkts:
            stop = "max-packets"
        elif size_kb >= maxkb:
            stop = "max-filesize"
        elif engine.seconds >= secs - 1:
            stop = "duration"
        else:
            stop = "completed"
        ctx.store.set("capture.stop_reason", stop)

        ctx.log.info("capture: done — iface=%s packets=%s bytes=%d duration=%.1fs stop=%s",
                     iface, pkts if pkts is not None else "?",
                     pcap.stat().st_size if pcap.exists() else 0, engine.seconds, stop)

        problem = engine.describe()       # "" after a normal end and after an operator's stop
        if not pcap.exists():
            if engine.stopped:
                ctx.store.add_finding(
                    module=self.manifest.name, type="skipped", severity=Severity.INFO,
                    target=f"capture:{iface}", title="Capture stopped before it recorded anything",
                    detail="skipped: the run was stopped", tags=["capture", "skipped"])
            else:
                ctx.store.add_finding(
                    module=self.manifest.name, type="capture_error", severity=Severity.INFO,
                    target=f"capture:{iface}", title="No pcap produced",
                    detail="tshark wrote no capture file" + (f": {problem}" if problem else "."),
                    tags=["capture"])
            return None
        hand_over(pcap)                               # the dashboard offers it for download
        ctx.store.set("capture.pcap", str(pcap))      # Zeek and Suricata read it as well
        if problem:
            ctx.store.add_finding(
                module=self.manifest.name, type="capture_issue", severity=Severity.INFO,
                target=f"capture:{iface}", title="Capture ended abnormally (partial saved)",
                detail=f"stop reason: {stop}; whatever was written is analyzed. tshark did not "
                       f"end normally: {problem}", tags=["capture"])
        return pcap

    # ======================================================================
    # Stage 2: analyze (defensive, offline)
    # ======================================================================
    def analyze(self, pcap_path, ctx) -> None:
        pcap = Path(pcap_path)
        if not pcap.exists() or not pcap.is_file():
            ctx.store.add_finding(
                module=self.manifest.name, type="capture_error", severity=Severity.INFO,
                target=str(pcap), title="Analysis skipped — pcap not found",
                detail=f"No file at {pcap}.", tags=["capture", "error"])
            return
        try:
            with open(pcap, "rb") as fh:
                fh.read(1)
        except Exception as e:  # noqa: BLE001
            ctx.store.add_finding(
                module=self.manifest.name, type="capture_error", severity=Severity.INFO,
                target=str(pcap), title="Analysis skipped — pcap not readable",
                detail=str(e), tags=["capture", "error"])
            return
        if which("tshark") is None:
            ctx.store.add_finding(
                module=self.manifest.name, type="capture_error", severity=Severity.INFO,
                target=str(pcap), title="Analysis skipped — tshark unavailable",
                detail="tshark is required to read the pcap.", tags=["capture", "error"])
            return

        iface = ctx.store.get("capture.iface") or "n/a"
        stop = ctx.store.get("capture.stop_reason") or "n/a"

        stopped = getattr(ctx, "should_stop", None) or (lambda: False)
        if stopped():
            summ = {"packets": _pcap_packet_count(pcap), "bytes": None, "proto": None,
                    "talkers": Counter()}
        else:
            summ = self._summarize(ctx, pcap)
        if summ is None:
            ctx.store.add_finding(
                module=self.manifest.name, type="capture_error", severity=Severity.INFO,
                target=str(pcap), title="Analysis failed — tshark could not read pcap",
                detail="tshark returned an error reading the capture.", tags=["capture", "error"])
            return
        record_coverage(
            ctx.store, "capture", ok=bool(summ["packets"]), packets=summ["packets"],
            bytes=summ["bytes"], filter=ctx.store.get("capture.filter"),
            filter_source=ctx.store.get("capture.filter_source") or "", stop=stop)
        if summ["packets"] == 0:
            ctx.store.add_finding(
                module=self.manifest.name, type="capture_summary", severity=Severity.INFO,
                target=f"capture:{iface}", title="No packets captured",
                detail=f"The capture on {iface} contained no packets (stop: {stop}; "
                       f"filter: {self._filter_text(ctx)}).",
                tags=["capture"])
            return

        self._emit_summary(ctx, summ, iface, stop)

        # Which addresses may be named as hosts, resolved once for the whole analysis.
        hosts = sensor_filter(ctx)
        self._hosts, self._own_logins, self._logins, self._own_pages = hosts, 0, {}, []
        # Who signs in at a false door of the Tripwire is a case of its own, not a password
        # that this network sends in the open.
        ip, doors = own_doors(ctx.config)
        self._not_these = f"not (ip.addr == {ip} and tcp.port in {{{','.join(map(str, doors))}}})" \
            if doors else ""

        # Each check is independently guarded: a missing tshark field only skips
        # that one check (never crashes the analysis).
        checks = [("HTTP Basic logins", self._check_http_basic),
                  ("web form logins", self._check_http_post),
                  ("FTP logins", self._check_ftp),
                  ("mail logins", self._check_mail),
                  ("SNMP community strings", self._check_snmp),
                  ("suspicious DNS lookups", self._check_dns),
                  ("hosts and conflicts in ARP", self._check_arp)]
        # Telnet is a cleartext terminal protocol — presence alone is exposure.
        if summ["proto"] is None or any(p.upper() == "TELNET" for p in summ["proto"]):
            checks.insert(0, ("Telnet sessions", self._check_telnet))
        for i, (_what, check) in enumerate(checks):
            if stopped():
                self._cut_short(ctx, pcap, [what for what, _check in checks[i:]])
                break
            check(ctx, pcap)
        self._emit_logins(ctx)
        self._emit_own_pages(ctx)
        if self._own_logins:
            ctx.log.info("capture: %d cleartext login(s) sent by this appliance itself "
                         "were not reported", self._own_logins)

    def _cut_short(self, ctx, pcap: Path, left_out: List[str]) -> None:
        """Name what a stopped run did not look for: a report that merely lacks it reads as
        if there were none."""
        ctx.log.info("capture: the run was stopped; %d check(s) not made",
                     len(left_out))
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target="(capture)",
            title=f"Traffic analysis incomplete: {len(left_out)} check(s) not made",
            detail=f"skipped: the run was stopped. Not looked for: {', '.join(left_out)}. The "
                   f"recorded traffic is kept: `sentinel analyze {pcap}` makes all the checks.",
            evidence="not looked for: " + ", ".join(left_out),
            tags=["capture", "skipped", "coverage"])

    # --- who a finding is about -------------------------------------------
    _MAX_LOGINS_SHOWN = 5

    def __init__(self) -> None:
        # State of one analysis; analyze() starts it afresh.
        self._hosts: Optional[HostFilter] = None
        self._logins: Dict[tuple, Dict] = {}
        self._own_logins = 0
        self._own_pages: List[str] = []                # who signed in at the dashboard
        self._not_these = ""                           # a display filter

    def _is_own(self, ip: str) -> bool:
        return self._hosts is not None and self._hosts.problem(ip) == "own-address"

    def _note_login(self, *, client: str, server: str, evidence: str, tags: List[str],
                    **finding) -> None:
        """Remember one cleartext login under the server that accepts it, or, when that
        is somebody else's machine out on the internet, under the client that uses it (with
        the tag ``login:outside``: no service of the client is at fault then)."""
        if client and self._is_own(client):
            self._own_logins += 1
            return
        if "http" in tags and self._is_own(server):
            if client not in self._own_pages:
                self._own_pages.append(client)
            return
        target, text = server, evidence + (f" from {client}" if client else "")
        if self._is_own(server):           # somebody signing in to the appliance
            target = "(appliance)"
        if self._hosts is not None and self._hosts.problem(server) == "out-of-scope" \
                and self._hosts(client):
            target, text, tags = client, f"{evidence} to {server}", [*tags, "login:outside"]
        entry = self._logins.setdefault(
            (finding["type"], target or "(capture)", finding["title"], "login:outside" in tags),
            {"finding": finding, "tags": tags, "seen": []})
        if text not in entry["seen"]:
            entry["seen"].append(text)

    def _emit_logins(self, ctx) -> None:
        """One finding per server and protocol, naming every login: the exposure is the
        server's, and a second user of it must not disappear as a duplicate."""
        for (_type, target, *_), e in self._logins.items():
            more = len(e["seen"]) - self._MAX_LOGINS_SHOWN
            ctx.store.add_finding(
                module=self.manifest.name, target=target,
                evidence="; ".join(e["seen"][:self._MAX_LOGINS_SHOWN])
                         + (f"; and {more} more" if more > 0 else ""),
                tags=["capture", "cleartext", *e["tags"]], **e["finding"])

    def _emit_own_pages(self, ctx) -> None:
        if not self._own_pages:
            return
        ctx.store.add_finding(
            module=self.manifest.name, type="capture_own_pages", severity=Severity.INFO,
            target="(appliance)", title="A sign-in at this appliance's own pages was recorded",
            detail="Somebody signed in at the dashboard over http while the traffic was being "
                   "recorded. That says nothing about the network. But the password can be read "
                   "in the recorded file, so think of it before you pass the file on.",
            evidence="from " + ", ".join(c or "?" for c in self._own_pages[:self._MAX_LOGINS_SHOWN]),
            tags=["capture"])

    @staticmethod
    def _filter_text(ctx) -> str:
        bpf = ctx.store.get("capture.filter")
        if bpf is None:
            return "unknown (saved capture)"
        source = {"config": "set by the operator", "scope": "the run's scope"}.get(
            ctx.store.get("capture.filter_source") or "", "")
        return f"{bpf} ({source})" if bpf and source else (bpf or "none, all traffic")

    # --- tshark streaming helper -----------------------------------------
    def _stream(self, ctx, pcap: Path, fields: List[str], on_row,
                display_filter: Optional[str] = None, timeout: int = 180,
                two_pass: bool = False, aggregator: str = ",") -> bool:
        """Run `tshark -r pcap -T fields ...` and call on_row(list) per packet.
        Streams stdout (the pcap is never loaded whole into memory). Returns
        False — without raising — if tshark errors (e.g. an unknown field), so
        the caller cleanly skips that check.

        `two_pass` adds `-2`: tshark builds full conversation state before
        dissecting, which is required to reliably label stateful app-layer
        protocols (FTP/POP3/HTTP) whose single-pass dissection can miss packets
        in a real capture (reordering, retransmits, mid-stream start).

        `aggregator` joins a field that occurs several times in one packet; pass a
        character that cannot appear in the values when they are free text."""
        args = ["tshark", "-r", str(pcap), "-n"]
        if two_pass:
            args.append("-2")
        args += ["-T", "fields", "-E", "separator=\t", "-E", "occurrence=a",
                 "-E", f"aggregator={aggregator}"]
        display_filter = " and ".join(filter(None, (
            f"({display_filter})" if display_filter and self._not_these else display_filter,
            self._not_these)))
        if display_filter:
            args += ["-Y", display_filter]
        for f in fields:
            args += ["-e", f]
        # stderr -> a temp FILE, never a PIPE. tshark on a noisy/lossy pcap can emit
        # >64KB of dissector warnings; a PIPE drained only AFTER the stdout loop
        # would fill its buffer, block tshark's stderr write, stall stdout, and hang
        # the read forever (the wait()-timeout is never reached). A file can't fill.
        try:
            errf = tempfile.TemporaryFile(mode="w+")
        except Exception:  # noqa: BLE001
            errf = None
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                                    stderr=(errf or subprocess.DEVNULL), text=True)
        except Exception as e:  # noqa: BLE001
            if errf is not None:
                errf.close()
            ctx.log.warning("capture: tshark spawn failed: %s", e)
            return False
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                on_row(line.rstrip("\n").split("\t"))
            proc.wait(timeout=timeout)
            if proc.returncode != 0:
                err = ""
                if errf is not None:
                    try:
                        errf.seek(0)
                        err = errf.read().strip()
                    except Exception:  # noqa: BLE001
                        err = ""
                ctx.log.debug("capture: field pass skipped (%s): %s", fields, err[:160])
                return False
            return True
        except subprocess.TimeoutExpired:
            proc.kill()
            ctx.log.warning("capture: tshark read timed out")
            return False
        except Exception as e:  # noqa: BLE001
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
            ctx.log.warning("capture: tshark read failed: %s", e)
            return False
        finally:
            if errf is not None:
                errf.close()

    # --- summary ----------------------------------------------------------
    def _summarize(self, ctx, pcap: Path) -> Optional[Dict]:
        proto: Counter = Counter()
        talkers: Counter = Counter()
        totals = {"packets": 0, "bytes": 0}

        def row(r):
            totals["packets"] += 1
            try:
                totals["bytes"] += int(r[0]) if r and r[0] else 0
            except ValueError:
                pass
            p = r[1] if len(r) > 1 else ""
            if p:
                proto[p] += 1
            # The first address is that of the packet itself (see _last).
            src = (r[2].split(",")[0] if len(r) > 2 else "") or (r[4] if len(r) > 4 else "")
            dst = (r[3].split(",")[0] if len(r) > 3 else "") or (r[5] if len(r) > 5 else "")
            if src or dst:
                try:
                    talkers[(src, dst)] += int(r[0]) if r and r[0] else 0
                except ValueError:
                    pass

        ok = self._stream(ctx, pcap,
                          ["frame.len", "_ws.col.Protocol", "ip.src", "ip.dst",
                           "eth.src", "eth.dst"], row, two_pass=True)
        if not ok:
            return None
        return {"packets": totals["packets"], "bytes": totals["bytes"],
                "proto": proto, "talkers": talkers}

    def _emit_summary(self, ctx, summ: Dict, iface: str, stop: str) -> None:
        """What was recorded. None in ``summ`` = not known, the capture was not read."""
        proto_txt = "not looked at" if summ["proto"] is None else (
            ", ".join(f"{p}:{c}" for p, c in summ["proto"].most_common(8)) or "none")
        packets = "?" if summ["packets"] is None else summ["packets"]
        size = "" if summ["bytes"] is None else f"bytes={summ['bytes']}; "
        talk_lines = [f"{(s or '?')}→{(d or '?')}: {b} B"
                      for (s, d), b in summ["talkers"].most_common(TOP_TALKERS)]
        detail = (f"iface={iface}; stop={stop}; filter={self._filter_text(ctx)}; "
                  f"packets={packets}; {size}protocols: {proto_txt}")
        if talk_lines:
            detail += "; top talkers: " + " | ".join(talk_lines)
        ctx.store.add_finding(
            module=self.manifest.name, type="capture_summary", severity=Severity.INFO,
            target=f"capture:{iface}",
            title=f"Capture summary — {packets} packets on {iface}",
            detail=detail, evidence=f"protocols={proto_txt}", tags=["capture", "summary"])

    # --- cleartext credential checks (HIGH) -------------------------------
    def _check_telnet(self, ctx, pcap: Path) -> None:
        sessions: Counter = Counter()

        def row(r):
            src, dst, sport, src6, dst6 = (r + [""] * 5)[:5]
            src, dst = _ends(src, dst, src6, dst6)
            sessions[(dst, src) if _last(sport) == "23" else (src, dst)] += 1

        if not self._stream(ctx, pcap, ["ip.src", "ip.dst", "tcp.srcport", "ipv6.src",
                                        "ipv6.dst"], row,
                            display_filter="telnet", two_pass=True):
            return
        for (client, server), n in sorted(sessions.items()):
            self._note_login(
                client=client, server=server, type="cleartext_cred",
                severity=Severity.HIGH, title="Cleartext credentials — Telnet session",
                detail="Telnet carries the whole session, including the login, in cleartext.",
                evidence=f"{n} Telnet packet(s) observed", tags=["telnet"])

    def _check_http_basic(self, ctx, pcap: Path) -> None:
        found = []

        def row(r):
            auth, host, uri, src, dst, src6, dst6 = (r + [""] * 7)[:7]
            if auth.lower().startswith("basic"):
                user, pw = _decode_basic(auth)
                if not pw and len(user) >= _KEY_LENGTH:
                    user = _mask(user)
                found.append((host, uri, user, pw, *_ends(src, dst, src6, dst6)))

        if not self._stream(ctx, pcap, ["http.authorization", "http.host",
                                        "http.request.uri", "ip.src", "ip.dst",
                                        "ipv6.src", "ipv6.dst"], row, two_pass=True):
            return
        for host, uri, user, pw, client, server in found:
            uri = _safe_uri(uri)
            where = f"http://{host}{uri}" if host else (uri or "(unknown)")
            self._note_login(
                client=client, server=server, type="cleartext_cred",
                severity=Severity.HIGH, title="Cleartext credentials — HTTP Basic auth",
                detail="HTTP Basic sends credentials base64-encoded (not encrypted) over "
                       "plaintext HTTP.",
                evidence=f"HTTP Basic {where} user={user or '?'} pass={_mask(pw)}",
                tags=["http"])

    def _check_http_post(self, ctx, pcap: Path) -> None:
        # The POST request line/headers and the urlencoded body can land in
        # different packets; correlate the method and form fields by tcp.stream
        # rather than assuming they share one row.
        streams: Dict[str, Dict] = {}

        def row(r):
            method, uri, host, keys, vals, sid, src, dst, src6, dst6 = (r + [""] * 10)[:10]
            st = streams.setdefault(sid, {"post": False, "pairs": [], "host": "", "uri": "",
                                          "client": "", "server": ""})
            if method.upper() == "POST":
                client, server = _ends(src, dst, src6, dst6)
                st.update(post=True, host=host or st["host"], uri=uri or st["uri"],
                          client=client or st["client"], server=server or st["server"])
            if keys:
                keys, vals = keys.split(_FORM_SEP), vals.split(_FORM_SEP)
                # Unequal counts would pair a value with the wrong name. The names alone
                # still tell that a login was sent.
                if len(vals) != len(keys):
                    vals = [""] * len(keys)
                st["pairs"] += [(k, v) for k, v in zip(keys, vals) if k]

        if not self._stream(ctx, pcap, ["http.request.method", "http.request.uri",
                                        "http.host", "urlencoded-form.key",
                                        "urlencoded-form.value", "tcp.stream",
                                        "ip.src", "ip.dst", "ipv6.src", "ipv6.dst"], row,
                            two_pass=True, aggregator=_FORM_SEP):
            return
        for st in streams.values():
            shown = _login_form(st["pairs"]) if st["post"] else ""
            if not shown:
                continue
            uri = _safe_uri(st["uri"])
            where = f"http://{st['host']}{uri}" if st["host"] else (uri or "(unknown)")
            self._note_login(
                client=st["client"], server=st["server"], type="cleartext_cred",
                severity=Severity.HIGH, title="Cleartext credentials — HTTP POST form",
                detail="A login form was submitted over plaintext HTTP.",
                evidence=f"HTTP POST {where} {shown}"[:300], tags=["http"])

    def _check_ftp(self, ctx, pcap: Path) -> None:
        # FTP sends USER and PASS in SEPARATE packets of the same control
        # connection, so correlate on tcp.stream (not ip.src — which collides
        # across concurrent sessions from one host and is empty for IPv6).
        streams: Dict[str, Dict] = {}

        def row(r):
            cmd, arg, sid, src, dst, src6, dst6 = (r + [""] * 7)[:7]
            if cmd:
                self._login_command(streams, cmd, arg, sid, *_ends(src, dst, src6, dst6))

        if not self._stream(ctx, pcap, ["ftp.request.command", "ftp.request.arg",
                                        "tcp.stream", "ip.src", "ip.dst", "ipv6.src",
                                        "ipv6.dst"], row, two_pass=True):
            return
        for st in streams.values():
            user = st["user"] if st["user"] is not None else "?"
            # USER-without-PASS is still a reportable cleartext login attempt.
            if st["pw"] is not None:
                ev = f"FTP login user={user} pass={_mask(st['pw'])}"
            else:
                ev = f"FTP login attempt user={user} pass=(not captured)"
            self._note_login(
                client=st["client"], server=st["server"], type="cleartext_cred",
                severity=Severity.HIGH, title="Cleartext credentials — FTP login",
                detail="FTP transmits USER/PASS in cleartext.", evidence=ev, tags=["ftp"])

    @staticmethod
    def _login_command(streams: Dict[str, Dict], cmd: str, arg: str, sid: str,
                       client: str, server: str) -> None:
        """Collect a USER or PASS command into its TCP stream's record."""
        cmd = cmd.upper()
        if cmd not in ("USER", "PASS"):
            return
        st = streams.setdefault(sid, {"user": None, "pw": None, "client": client,
                                      "server": server})
        st["user" if cmd == "USER" else "pw"] = arg

    # --- mail credential checks (MEDIUM) ----------------------------------
    def _check_mail(self, ctx, pcap: Path) -> None:
        # POP3 USER/PASS span two packets (like FTP) -> correlate on tcp.stream.
        # IMAP LOGIN carries user+pass in one request line (single packet).
        pop: Dict[str, Dict] = {}
        imap_events = []

        def row(r):
            pcmd, pparam, ireq, sid, src, dst, src6, dst6 = (r + [""] * 8)[:8]
            if not (pcmd or ireq):
                return
            client, server = _ends(src, dst, src6, dst6)
            self._login_command(pop, pcmd, pparam, sid, client, server)
            if ireq and "login" in ireq.lower():
                toks = ireq.split()            # "<tag> LOGIN <user> <pass>"
                if len(toks) >= 4 and toks[1].lower() == "login":
                    imap_events.append((client, server, toks[2], toks[3]))

        if not self._stream(ctx, pcap, ["pop.request.command", "pop.request.parameter",
                                        "imap.request", "tcp.stream", "ip.src", "ip.dst",
                                        "ipv6.src", "ipv6.dst"], row, two_pass=True):
            return
        for st in pop.values():
            user = st["user"] if st["user"] is not None else "?"
            pwtxt = _mask(st["pw"]) if st["pw"] is not None else "(not captured)"
            self._note_login(
                client=st["client"], server=st["server"], type="mail_cred",
                severity=Severity.MEDIUM, title="Cleartext credentials — POP3 login",
                detail="POP3 USER/PASS without TLS exposes mailbox credentials.",
                evidence=f"POP3 user={user} pass={pwtxt}", tags=["pop3"])
        for client, server, user, pw in imap_events:
            self._note_login(
                client=client, server=server, type="mail_cred",
                severity=Severity.MEDIUM, title="Cleartext credentials — IMAP login",
                detail="IMAP LOGIN without TLS exposes mailbox credentials.",
                evidence=f"IMAP user={user} pass={_mask(pw)}", tags=["imap"])

    def _check_snmp(self, ctx, pcap: Path) -> None:
        comms = set()

        def row(r):
            comm, src, dst, sport, dport, src6, dst6 = (r + [""] * 7)[:7]
            if not comm:
                return
            src, dst = _ends(src, dst, src6, dst6)
            if _last(dport) == "161":
                comms.add((comm, src, dst))      # a manager asking an agent
            elif _last(sport) == "161":
                comms.add((comm, dst, src))      # the agent answering
            else:
                comms.add((comm, "", src))       # a trap: the agent speaks first

        if not self._stream(ctx, pcap, ["snmp.community", "ip.src", "ip.dst",
                                        "udp.srcport", "udp.dstport", "ipv6.src",
                                        "ipv6.dst"], row):
            return
        for comm, client, server in sorted(comms):
            self._note_login(
                client=client, server=server, type="snmp_community",
                severity=Severity.MEDIUM, title="SNMP community string exposed",
                detail="SNMP v1/v2c community strings travel in cleartext and act as passwords.",
                evidence=f"SNMP community={_mask(comm)}", tags=["snmp"])

    # --- suspicious DNS (MEDIUM) ------------------------------------------
    def _check_dns(self, ctx, pcap: Path) -> None:
        nx: Counter = Counter()
        bad_tld = []
        own = Counter()

        def row(r):
            rcode, qname, src, dst, src6, dst6 = (r + [""] * 6)[:6]
            src, dst = _ends(src, dst, src6, dst6)
            client = dst if rcode else src         # only an answer has a result code
            if self._is_own(client):
                own[client] += 1
                return
            if rcode == "3" and client:            # NXDOMAIN
                nx[client] += 1
            if qname and not rcode:
                tld = qname.rstrip(".").rsplit(".", 1)[-1].lower()
                if tld in _BAD_TLDS:
                    bad_tld.append((qname, src))

        # An ICMP error quotes the message it is about; that is not one more message.
        if not self._stream(ctx, pcap, ["dns.flags.rcode", "dns.qry.name", "ip.src", "ip.dst",
                                        "ipv6.src", "ipv6.dst"], row,
                            display_filter="dns and not icmp and not icmpv6"):
            return
        if own:
            ctx.log.info("capture: %d DNS message(s) of this appliance itself were left out",
                         sum(own.values()))
        for client, count in nx.items():
            if count >= NX_BURST_THRESHOLD:
                ctx.store.add_finding(
                    module=self.manifest.name, type="suspicious_dns", severity=Severity.MEDIUM,
                    target=client, title=f"Suspicious DNS — {count} NXDOMAIN responses to {client}",
                    detail="A burst of NXDOMAIN answers to one host can indicate DNS tunneling, "
                           "DGA malware, or misconfiguration. Investigate.",
                    evidence=f"{count} NXDOMAIN responses to {client} within the capture window",
                    tags=["capture", "dns"])
        if bad_tld:
            sample = ", ".join(sorted({q for q, _ in bad_tld})[:5])
            ctx.store.add_finding(
                module=self.manifest.name, type="suspicious_dns", severity=Severity.MEDIUM,
                target="(capture)", title=f"Suspicious DNS — {len(bad_tld)} queries to high-risk TLDs",
                detail="Queries to TLDs frequently abused for malware C2/phishing. Investigate.",
                evidence=f"examples: {sample}", tags=["capture", "dns"])

    # --- ARP: who is here, and is anyone impersonating? -------------------
    def _check_arp(self, ctx, pcap: Path) -> None:
        ip2mac: Dict[str, set] = defaultdict(set)

        def row(r):
            ip = r[0] if r else ""
            mac = r[1] if len(r) > 1 else ""
            # 0.0.0.0 is a device asking whether an address is free, not a claim to it.
            if ip and mac and ip != "0.0.0.0":
                ip2mac[ip].add(mac.lower())

        if not self._stream(ctx, pcap, ["arp.src.proto_ipv4", "arp.src.hw_mac"], row):
            return
        self._record_arp_hosts(ctx, ip2mac)
        for ip, macs in ip2mac.items():
            if len(macs) >= 2:
                ctx.store.add_finding(
                    module=self.manifest.name, type="arp_anomaly", severity=Severity.MEDIUM,
                    target=ip, title=f"Possible ARP spoofing — {ip} claimed by {len(macs)} MACs",
                    detail="Within the capture window one IP was announced by multiple MAC "
                           "addresses. This can indicate ARP spoofing / MITM, or a legitimate "
                           "failover (VRRP/HSRP). Investigate — not confirmed.",
                    evidence=f"{ip} claimed by MACs: {', '.join(sorted(macs))}",
                    tags=["capture", "arp", "possible"])

    def _record_arp_hosts(self, ctx, ip2mac: Dict[str, set]) -> None:
        """Every in-scope ARP sender is a live host with a known MAC. It fills gaps in
        the inventory and replaces nothing already recorded."""
        known = {a.ip: a for a in ctx.store.assets()}
        for ip, macs in sorted(ip2mac.items()):
            if self._hosts is None or not self._hosts(ip):
                continue
            before = known.get(ip)
            fields: Dict = {"alive": True}
            mac = norm_mac(next(iter(macs))) if len(macs) == 1 else ""
            if mac and not getattr(before, "mac", ""):
                fields["mac"] = mac.upper()
            if before is None:
                fields.update(discovered_by=[PASSIVE], extra={"observed_by": "capture"})
            ctx.store.add_asset(ip=ip, **fields)
