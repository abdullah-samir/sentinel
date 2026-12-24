# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/nse.py — Nmap Scripting Engine helpers (Scan Engine v4, Phase E3).

A curated service-type -> NSE-script registry, an nmap XML parser, and the rules for
reading what a script said (:func:`verdicts`, :func:`says_nothing`), which ``red.nse_enum``
and ``red.recon_nmap`` share. Nothing here starts nmap; everything is unit-tested from
canned output.

The curated catalog covers the safe / default / discovery / vuln categories, and offers
only the subset the run enabled (``nse_categories``). A script flagged ``intrusive`` is
withheld unless the EXISTING offensive gate is open. Scripts of every other category come
from nmap's own database, as explicit ids (:func:`resolve_scripts`).
"""
from __future__ import annotations

import fnmatch
import logging
import os
import re
import xml.etree.ElementTree as ET
from collections import OrderedDict
from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Tuple

from core.schema import Severity
from core.vuln import db_path_for, open_db

log = logging.getLogger("sentinel.nse")

# The curated, service-aware catalog below only vets these four "safe-ish" categories.
# The scripts of all others are resolved from nmap's script database, and the gated ones
# need the offensive (lab-authorization) gate — see plugins/red/nse_enum.
NSE_CATEGORIES: FrozenSet[str] = frozenset({"safe", "default", "discovery", "vuln"})
CURATED_NSE_CATEGORIES: FrozenSet[str] = NSE_CATEGORIES

# The FULL standard nmap NSE category set, with launcher metadata + a safety model.
#   danger: "" (safe) | "caution" | "danger"
#   gated : requires the offensive gate before it will actually run
# Ordered safe -> dangerous so the picker reads top-to-bottom by risk.
NSE_CATEGORY_META: "OrderedDict[str, dict]" = OrderedDict([
    ("safe",      {"desc": "Read-only checks that won't crash targets or flood bandwidth.",
                   "danger": "", "gated": False}),
    ("default",   {"desc": "The -sC default set: useful, safe, and reasonably quick.",
                   "danger": "", "gated": False}),
    ("discovery", {"desc": "Actively query services for more info (shares, dirs, SNMP, DNS).",
                   "danger": "", "gated": False}),
    ("version",   {"desc": "Extensions that refine service/version detection (runs under -sV).",
                   "danger": "", "gated": False}),
    ("broadcast", {"desc": "Find more hosts/services by broadcasting on the local network.",
                   "danger": "", "gated": False}),
    ("malware",   {"desc": "Detect malware, backdoors, and already-compromised hosts.",
                   "danger": "caution", "gated": False}),
    ("vuln",      {"desc": "Check for known vulnerabilities; a few probes are intrusive.",
                   "danger": "caution", "gated": False}),
    ("auth",      {"desc": "Test authentication: anonymous access and default/guessable creds.",
                   "danger": "caution", "gated": True}),
    ("external",  {"desc": "Look things up at other companies on the internet: sends them software "
                           "versions and sometimes addresses. Needs internet.",
                   "danger": "caution", "gated": True}),
    ("intrusive", {"desc": "May crash services, use heavy resources, or look hostile to an IDS.",
                   "danger": "caution", "gated": True}),
    ("brute",     {"desc": "Brute-force credential guessing — noisy and can lock accounts.",
                   "danger": "danger", "gated": True}),
    ("fuzzer",    {"desc": "Send malformed/random input to find bugs — can crash services; slow.",
                   "danger": "danger", "gated": True}),
    ("exploit",   {"desc": "Actively exploit vulnerabilities — can compromise or alter targets.",
                   "danger": "danger", "gated": True}),
    ("dos",       {"desc": "Denial-of-service checks — can crash or hang the target service.",
                   "danger": "danger", "gated": True}),
])
ALL_NSE_CATEGORIES: FrozenSet[str] = frozenset(NSE_CATEGORY_META)
# Categories that reach OUTSIDE the declared scope — inappropriate for an isolated
# lab appliance: `external` sends target data to THIRD-PARTY INTERNET services (DNS
# blacklists, Shodan, whois…) and `broadcast` sprays L2 discovery beyond the
# authorized subnet. Kept out of the default-on set so the "max"/full_spectrum
# profile no longer silently enables them.
SCOPE_LEAKY_NSE_CATEGORIES: FrozenSet[str] = frozenset({"external", "broadcast"})
# Internet/third-party categories: they run only for their own tick, with the gate open,
# and only in red.nse_enum. No default, profile or other category ever brings them in, and
# :func:`resolve_scripts` leaves them out unless its caller says ``external=True``.
EXTERNAL_NSE_CATEGORIES: FrozenSet[str] = frozenset({"external"})
# Categories safe to enable by default: everything NOT in the crash/compromise
# ("danger") tier and NOT scope-leaky. The dangerous ones — dos/exploit/brute/
# fuzzer — stay selectable but OFF by default, even in the "max"/full_spectrum
# profile; the operator opts in (external likewise).
DEFAULT_ON_NSE_CATEGORIES: FrozenSet[str] = frozenset(
    c for c, m in NSE_CATEGORY_META.items()
    if m["danger"] != "danger" and c not in SCOPE_LEAKY_NSE_CATEGORIES)


def nse_category_meta_public() -> List[dict]:
    """Ordered ``[{name, desc, danger, gated}]`` for the launcher's NSE picker."""
    return [{"name": k, **v} for k, v in NSE_CATEGORY_META.items()]


def permitted_categories(categories, *, gate_ok: bool) -> List[str]:
    """The selected categories allowed to actually run: gated (dangerous/intrusive)
    categories, ``external`` among them, are dropped unless the offensive gate is
    open. Sorted + validated."""
    cats = frozenset(categories or ()) & ALL_NSE_CATEGORIES
    return sorted(c for c in cats if gate_ok or not NSE_CATEGORY_META[c]["gated"])


# --------------------------------------------------------------------------- #
# nmap's own script database: resolve a category selection to EXPLICIT script ids
# --------------------------------------------------------------------------- #
# Handing nmap a raw category is not a safe way to select scripts: a script carries
# SEVERAL categories, so ``--script safe,discovery`` also runs the scripts tagged
# ``external`` (vulners / whois / dns-blacklist send target data to third parties)
# and ``--script intrusive`` also runs the ones tagged ``dos`` / ``fuzzer`` /
# ``brute`` (smb-flood, dns-fuzz). nmap's boolean selector cannot express a long
# exclusion list either (its grammar overflows: "too many pending calls/choices").
# So the selection is resolved here, against nmap's script.db, into an explicit
# list of script ids with every unwanted category and script removed.
_SCRIPT_DB_PATHS: Tuple[str, ...] = (
    "/usr/share/nmap/scripts/script.db",
    "/usr/local/share/nmap/scripts/script.db",
    "/opt/homebrew/share/nmap/scripts/script.db",
)
_ENTRY_RE = re.compile(
    r'Entry\s*\{\s*filename\s*=\s*"([^"]+?)\.nse"\s*,\s*categories\s*=\s*\{([^}]*)\}')
_script_db_cache: Dict[Tuple[str, float], Dict[str, FrozenSet[str]]] = {}

# The crash / compromise tier: never selected implicitly by another category.
CRASH_TIER_NSE_CATEGORIES: FrozenSet[str] = frozenset({"dos", "fuzzer", "brute", "exploit"})

# What a per-host ENRICHMENT pass (recon stage 4) must not pull in by accident when
# it asks for "default / safe / discovery": third-party lookups, L2 broadcasts
# (those belong to one run-level pass, not one per host), and anything that can
# disturb the target.
RECON_EXCLUDED_NSE_CATEGORIES: FrozenSet[str] = (
    EXTERNAL_NSE_CATEGORIES | CRASH_TIER_NSE_CATEGORIES | frozenset({"broadcast", "intrusive"}))

# Scripts that are "safe" by category but wrong for a bounded per-host pass:
# slow statistical probes, pre-rule scripts that hunt for NEW targets, spiders with
# little signal, and output that only restates what the port table already says.
RECON_DENIED_SCRIPTS: Tuple[str, ...] = (
    "qscan", "firewalk", "path-mtu", "ipidseq", "fcrdns", "port-states",
    "reverse-index", "resolveall", "url-snarf", "eap-info", "ip-forwarding",
    "http-fetch", "http-useragent-tester", "http-referer-checker",
    "http-mobileversion-checker", "http-comments-displayer", "http-grep",
    "targets-*", "broadcast-*", "multicast-*", "lltd-discovery", "mrinfo",
    "knx-gateway-discover", "llmnr-resolve", "ipv6-node-info", "ipv6-multicast-mld-list",
)


def script_db(path: str = "") -> Dict[str, FrozenSet[str]]:
    """``{script id: categories}`` from nmap's ``script.db``. Looks in the usual
    install locations (or `path`); cached per file version; ``{}`` when nmap's
    scripts are not installed — callers then fall back to a category expression."""
    candidates = [path] if path else list(_SCRIPT_DB_PATHS)
    for cand in candidates:
        try:
            mtime = os.path.getmtime(cand)
        except OSError:
            continue
        key = (cand, mtime)
        if key not in _script_db_cache:
            db: Dict[str, FrozenSet[str]] = {}
            try:
                with open(cand, "r", encoding="utf-8", errors="replace") as fh:
                    for sid, cats in _ENTRY_RE.findall(fh.read()):
                        db[sid] = frozenset(c.strip().strip('"').lower()
                                            for c in cats.split(",") if c.strip())
            except OSError:
                db = {}
            _script_db_cache.clear()
            _script_db_cache[key] = db
        return _script_db_cache[key]
    return {}


def _words(value: Iterable[str]) -> FrozenSet[str]:
    """The trimmed, lower-case words of an exclusion or deny list. One bare string is the
    comma- or space-separated list it spells: read letter by letter it would exclude
    nothing, and exactly what the caller meant to keep out would run."""
    if isinstance(value, str):
        value = value.replace(",", " ").split()
    return frozenset(str(v).strip().lower() for v in value or ()) - {""}


def _denied(sid: str, deny: Iterable[str]) -> bool:
    return any(sid == d or (("*" in d or "?" in d) and fnmatch.fnmatchcase(sid, d))
               for d in deny)


def resolve_scripts(selection: Iterable[str], *, exclude_categories: Iterable[str] = (),
                    deny: Iterable[str] = (),
                    db: Optional[Dict[str, FrozenSet[str]]] = None,
                    external: bool = False) -> List[str]:
    """Explicit, sorted script ids for a `selection` of NSE categories and/or script
    ids (``*`` wildcards allowed), with every script that carries an excluded
    category — or matches the `deny` list — removed.

    A category the caller put in the selection is never also excluded (asking for
    ``vuln`` runs vuln scripts), and a script named outright bypasses the
    exclusions and the deny list (it is an explicit choice) — EXCEPT the scripts
    that ask third parties on the internet (``external``): however they were asked for,
    they are left out unless the caller passes ``external=True``, which it may only do
    when the operator ticked that category. Returns ``[]`` when the script database is unavailable, and for
    a `selection` that is one bare string: its letters would be the tokens, and the
    ``*`` of ``"http-*"`` alone selects every script."""
    db = script_db() if db is None else db
    if not db or isinstance(selection, str):
        return []
    tokens = [str(t).strip().lower() for t in (selection or []) if str(t).strip()]
    wanted_cats = {t for t in tokens if t in ALL_NSE_CATEGORIES}
    names = [t[:-4] if t.endswith(".nse") else t for t in tokens if t not in wanted_cats]
    blocked = frozenset() if external else EXTERNAL_NSE_CATEGORIES
    excluded = (_words(exclude_categories) - wanted_cats) | blocked
    deny = _words(deny)
    exact = {n for n in names if "*" not in n and "?" not in n}
    globs = [n for n in names if n not in exact]
    out = set()
    for sid, cats in db.items():
        if cats & blocked:
            continue
        if sid in exact:
            out.add(sid)          # named outright: the operator's explicit choice
            continue
        if cats & excluded or _denied(sid, deny):
            continue
        if cats & wanted_cats or "all" in tokens \
                or any(fnmatch.fnmatchcase(sid, g) for g in globs):
            out.add(sid)
    return sorted(out)


def category_expression(selection: Iterable[str], exclude_categories: Iterable[str]) -> str:
    """Fallback when script.db cannot be read: an nmap boolean selector
    ``(a or b) and not (x or y)``. Kept short on purpose — nmap's selector grammar
    overflows on long expressions — so it can only exclude by CATEGORY."""
    cats = sorted({str(t).strip().lower() for t in (selection or [])} & ALL_NSE_CATEGORIES)
    if not cats:
        return ""
    # Only real category words may reach the expression: anything else would make
    # nmap reject the whole selector — or, if crafted, change what it selects.
    excluded = sorted(((_words(exclude_categories) & ALL_NSE_CATEGORIES) - set(cats))
                      | EXTERNAL_NSE_CATEGORIES)
    expr = "(" + " or ".join(cats) + ")"
    return f"{expr} and not ({' or '.join(excluded)})" if excluded else expr


@dataclass(frozen=True)
class NseScript:
    id: str
    categories: FrozenSet[str]
    intrusive: bool = False


def _s(sid: str, cats: str, intrusive: bool = False) -> NseScript:
    return NseScript(sid, frozenset(cats.split()), intrusive)


# Curated service-key -> candidate scripts. Keys are coarse service families; a
# service name/port resolves to one or more families via ``service_keys``.
_SERVICE_SCRIPTS: Dict[str, List[NseScript]] = {
    "http": [
        _s("http-title", "safe default discovery"),
        _s("http-headers", "safe discovery"),
        _s("http-methods", "safe default"),
        _s("http-server-header", "safe discovery"),
        _s("http-enum", "discovery", intrusive=True),
    ],
    "ssl": [
        _s("ssl-cert", "safe default discovery"),
        _s("ssl-enum-ciphers", "safe discovery"),
    ],
    "ssh": [
        _s("ssh2-enum-algos", "safe discovery"),
        _s("ssh-hostkey", "safe default discovery"),
    ],
    "smb": [
        _s("smb-os-discovery", "safe default discovery"),
        _s("smb-security-mode", "safe default discovery"),
        _s("smb2-security-mode", "safe default discovery"),
        _s("smb-vuln-ms17-010", "vuln", intrusive=True),
    ],
    "dns": [
        _s("dns-nsid", "safe default discovery"),
        _s("dns-recursion", "safe default discovery"),
    ],
    "snmp": [
        _s("snmp-info", "safe default discovery"),
        _s("snmp-sysdescr", "default discovery"),
    ],
    "ftp": [
        _s("ftp-anon", "safe default"),
        _s("ftp-syst", "safe default discovery"),
    ],
    "smtp": [
        _s("smtp-commands", "safe default discovery"),
    ],
    "mysql": [
        _s("mysql-info", "safe default discovery"),
    ],
    "ms-sql": [
        _s("ms-sql-info", "safe default discovery"),
    ],
    "rdp": [
        _s("rdp-ntlm-info", "safe default discovery"),
    ],
}

# Coarse port -> service-family fallback when the service name is unknown.
_PORT_FAMILIES: Dict[int, List[str]] = {
    80: ["http"], 8080: ["http"], 8000: ["http"], 8008: ["http"], 8888: ["http"],
    8081: ["http"], 3000: ["http"], 5000: ["http"], 8443: ["http", "ssl"],
    443: ["http", "ssl"], 9443: ["http", "ssl"], 4443: ["http", "ssl"],
    993: ["ssl"], 995: ["ssl"], 465: ["ssl"], 636: ["ssl"], 990: ["ssl"], 989: ["ssl"],
    22: ["ssh"], 445: ["smb"], 139: ["smb"], 53: ["dns"], 161: ["snmp"],
    21: ["ftp"], 25: ["smtp"], 587: ["smtp"], 3306: ["mysql"], 1433: ["ms-sql"],
    3389: ["rdp"],
}

# Service-name token -> family (name wins over port when known).
_NAME_FAMILIES = {
    "http": ["http"], "http-proxy": ["http"], "http-alt": ["http"],
    "http-mgmt": ["http"], "webcache": ["http"], "www": ["http"],
    "https": ["http", "ssl"], "https-alt": ["http", "ssl"], "ssl/http": ["http", "ssl"],
    "ssl": ["ssl"], "imaps": ["ssl"], "pop3s": ["ssl"], "smtps": ["ssl", "smtp"],
    "ldaps": ["ssl"], "ftps": ["ssl", "ftp"],
    "ssh": ["ssh"], "microsoft-ds": ["smb"], "netbios-ssn": ["smb"], "smb": ["smb"],
    "domain": ["dns"], "dns": ["dns"], "snmp": ["snmp"], "ftp": ["ftp"],
    "smtp": ["smtp"], "mysql": ["mysql"], "ms-sql-s": ["ms-sql"], "ms-sql": ["ms-sql"],
    "mssql": ["ms-sql"], "rdp": ["rdp"], "ms-wbt-server": ["rdp"],
}


def service_keys(name: str, port: Optional[int]) -> List[str]:
    """Resolve a service name/port to curated script families (ordered, unique)."""
    out: List[str] = []
    n = (name or "").strip().lower()
    for fam in _NAME_FAMILIES.get(n, []):
        if fam not in out:
            out.append(fam)
    if not out:
        try:
            p = int(port) if port not in (None, "") else None
        except (TypeError, ValueError):
            p = None
        if p is not None:
            for fam in _PORT_FAMILIES.get(p, []):
                if fam not in out:
                    out.append(fam)
    return out


# The ports on which nmap starts a family's scripts by itself. Anywhere else it goes by the
# service name, and without -sV that is only a guess from the port number ("ppp" for a web
# server on 3000). Not listed: families whose scripts ask the port (ssl) or go to fixed
# ports whatever they are told (smb, ms-sql, snmp).
_HOME_PORTS: Dict[str, FrozenSet[int]] = {
    "http": frozenset({80, 443, 631, 3872, 5800, 7080, 8000, 8080, 8088, 8180, 8443}),
    "ssh": frozenset({22}), "ftp": frozenset({21, 990}), "smtp": frozenset({25, 465, 587}),
    "mysql": frozenset({3306}), "rdp": frozenset({3389}), "dns": frozenset({53}),
}


def must_be_forced(script_id: str, port: Optional[int]) -> bool:
    """Would nmap leave this curated script out on `port`, although the service there was
    recognised as one of its kind? Then only ``--script +<id>`` runs it."""
    homes = [_HOME_PORTS[fam] for fam, scripts in _SERVICE_SCRIPTS.items()
             if fam in _HOME_PORTS and any(s.id == script_id for s in scripts)]
    return bool(homes) and not any(port in ports for ports in homes)


def select_scripts(name: str, port: Optional[int], categories, *, gate_ok: bool,
                   tls: bool = False) -> List[str]:
    """NSE script ids for a service, restricted to the enabled ``categories``
    (intersected with the allowed set). Intrusive scripts are withheld unless
    ``gate_ok``. ``tls``: the service is known to speak it, whatever it is called.
    Deterministic (sorted, de-duplicated)."""
    cats = frozenset(categories or ()) & NSE_CATEGORIES
    if not cats:
        return []
    picked: List[str] = []
    seen = set()
    for fam in service_keys(name, port) + (["ssl"] if tls else []):
        for sc in _SERVICE_SCRIPTS.get(fam, []):
            if sc.intrusive and not gate_ok:
                continue
            if not (sc.categories & cats):
                continue
            if sc.id not in seen:
                seen.add(sc.id)
                picked.append(sc.id)
    return sorted(picked)


def script_is_vuln(script_id: str) -> bool:
    sc = _SCRIPT_INDEX.get(script_id)
    return bool(sc and "vuln" in sc.categories)


def checks_vuln(script_id: str) -> bool:
    """Is it one of nmap's vulnerability checks, curated or not?"""
    return script_is_vuln(script_id) or "vuln" in script_db().get(script_id, ())


_SCRIPT_INDEX: Dict[str, NseScript] = {
    sc.id: sc for scs in _SERVICE_SCRIPTS.values() for sc in scs
}


@dataclass
class NseResult:
    host: str
    port: Optional[int]
    proto: str
    script_id: str
    output: str = ""


def parse_nmap_xml(xml_text: str) -> List[NseResult]:
    """Parse nmap ``-oX`` output into per-script results (host + port scripts).
    Tolerant: malformed XML or missing fields -> []. Deterministic order."""
    if not xml_text or not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out: List[NseResult] = []
    for host in root.iter("host"):
        addr = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6") or not addr:
                addr = a.get("addr", addr)
        # port-level scripts
        for port in host.iter("port"):
            try:
                pid = int(port.get("portid"))
            except (TypeError, ValueError):
                pid = None
            proto = port.get("protocol", "tcp")
            for sc in port.findall("script"):
                out.append(NseResult(addr, pid, proto,
                                     sc.get("id", ""), (sc.get("output", "") or "").strip()))
        # host-level scripts (hostscript)
        for hs in host.findall("hostscript"):
            for sc in hs.findall("script"):
                out.append(NseResult(addr, None, "",
                                     sc.get("id", ""), (sc.get("output", "") or "").strip()))
    return out


# --------------------------------------------------------------------------- #
# what a script said
# --------------------------------------------------------------------------- #
# How these scripts begin when they found nothing, or could not look (the texts are
# nmap 7.95's). It is no finding: an operator would read past it, and because a finding
# is identified by its script, "appears to be clean" would keep last run's "appears to
# be infected" alive. Only a known text is dropped; anything else a script says stays.
NOTHING_FOUND: Dict[str, Tuple[str, ...]] = {
    # Silent when nmap selects them by category. Naming a script raises its verbosity
    # (nse_main.lua), and then these say so.
    "http-iis-webdav-vuln": (
        "Could not determine vulnerability", "WebDAV is DISABLED",
        "WebDAV is ENABLED. Folder is NOT vulnerable", "WebDAV is ENABLED. Could not determine",
        "WebDAV is ENABLED. Protected folder found but could not be exploited",
        "WebDAV is ENABLED. No protected folder found"),
    "http-malware-host": ("Host appears to be clean",),
    "pjl-ready-message": ("No response from printer", "Error reading printer response"),
    "smb-psexec": ("Can't find the service file",),
    # Said however they were selected, most of them about nearly every host, web or SSH
    # server.
    "amqp-info": ("Unable to open connection", "ERROR: AMQP:handshake"),
    "dns-brute": ("Can't guess domain", "DNS Brute-force hostnames: No results."),
    "dns-nsec-enum": ("Can't determine domain", "No NSEC records found"),
    "dns-nsec3-enum": ("Can't determine domain", "DNSSEC NSEC3 not supported"),
    "http-csrf": ("Couldn't find any",),
    "http-devframework": ("Couldn't determine the underlying framework",),
    "http-dombased-xss": ("Couldn't find any",),
    "http-errors": ("Couldn't find any",),
    "http-feed": ("Couldn't find any",),
    "http-server-header": ("<empty>",),            # it hides its banner, as it should
    "http-stored-xss": ("Couldn't find any",),
    "smb-enum-users": ("Couldn't find any",),
    "sniffer-detect": ("Unknown (tests:",),
    "ssh-auth-methods": ("Failed to connect",),
    "ssh-publickey-acceptance": ("Accepted Public Keys: No public keys accepted",),
    "ssh-run": ("Failed to specify credentials", "Failed to connect"),
}
# nmap's own words for a script that crashed.
SCRIPT_CRASHED = "ERROR: Script execution failed"
_NEEDS_SV = "depends on Nmap's service/version detection (-sV)"
# These repeat the host's own words, and a page may well be titled "ERROR: ...".
_ECHOES: FrozenSet[str] = frozenset({"banner", "http-title"})
_VERDICT_RE = re.compile(
    r"^[ \t]*(\S.*?)[ \t]*\n[ \t]*State: ((?:LIKELY |NOT )?VULNERABLE\b.*?|UNKNOWN\b.*?)[ \t]*$",
    re.M)
_CLEARED = "NOT VULNERABLE"
_RISK_RE = re.compile(r"^[ \t]*Risk factor: (\w+)", re.M | re.I)
_IDS_RE = re.compile(r"^[ \t]*IDs:(.*)$", re.M)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_LEVELS = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


@dataclass(frozen=True)
class Verdict:
    """What a script says about one vulnerability, through nmap's vulns library."""
    name: str
    state: str           # "VULNERABLE", "VULNERABLE (Exploitable)", "LIKELY VULNERABLE", ...
    risk: str            # "high" | "medium" | "low" | "" (not stated)
    cves: Tuple[str, ...]

    @property
    def bad(self) -> bool:
        return self.state.startswith(("VULNERABLE", "LIKELY"))

    @property
    def given(self) -> bool:
        return self.bad or self.state.startswith(_CLEARED)


def verdicts(output: str) -> List[Verdict]:
    text = output or ""
    starts = list(_VERDICT_RE.finditer(text))
    out = []
    for m, following in zip(starts, starts[1:] + [None]):
        part = text[m.start():following.start() if following else len(text)]
        risk, ids = _RISK_RE.search(part), _IDS_RE.search(part)
        out.append(Verdict(m[1], m[2], risk[1].lower() if risk else "", tuple(sorted(
            {c.upper() for c in _CVE_RE.findall(ids[1])})) if ids else ()))
    return out


def says_nothing(script_id: str, output: str) -> bool:
    """True when a script's output reports no result at all (see NOTHING_FOUND), or
    verdicts of which none is bad (nmap prints those with ``vulns.showall``)."""
    text = (output or "").strip()
    found = verdicts(text)
    return (text in ("", "false") or text.startswith(NOTHING_FOUND.get(script_id, ()))
            or bool(found) and not any(v.bad for v in found))


def script_failed(script_id: str, output: str) -> bool:
    """True when the output only says that the script could not do its work."""
    text = (output or "").strip()
    if script_id in _ECHOES:
        return text.startswith(SCRIPT_CRASHED)
    return text.startswith(("ERROR:", "Could not negotiate a connection")) or _NEEDS_SV in text


def _level(verdict: Verdict, ratings: Iterable[str], exploited: bool) -> int:
    """How bad it is that a script calls the host vulnerable, as an index of _LEVELS: the
    risk it states or the CVSS `ratings` of its CVEs, whichever is worse, and medium
    without either. "Likely" counts one step less; a hole that the script proved, or that
    is `exploited` in the wild, is high at least."""
    known = {verdict.risk, *ratings}
    level = max((i for i, s in enumerate(_LEVELS) if s.value in known), default=1)
    if verdict.state.startswith("LIKELY"):
        return max(0, level - 1)
    return max(level, 2) if exploited or "Exploitable" in verdict.state else level


def judge(config, bad: List[Verdict], port: Optional[int],
          proto: str = "tcp") -> Tuple[Severity, str, List[str]]:
    """(severity, title, tags) for what one script calls vulnerable, the worst first."""
    ratings: Dict[str, str] = {}
    exploited = set()
    try:
        db = open_db(db_path_for(config))
        if db is not None:
            with db:
                for cve in {c for v in bad for c in v.cves}:
                    info = db.cve_info(cve)
                    ratings[cve] = str(info["cvss_severity"] or "").lower() if info else ""
                    exploited |= {cve} if db.kev_for(cve) else set()
    except Exception as e:  # noqa: BLE001 — the script's own word is enough
        log.warning("nse: no lookup in the vulnerability database: %s", e)
    ranked = sorted(((_level(v, [ratings.get(c, "") for c in v.cves],
                             bool(exploited & set(v.cves))), v) for v in bad),
                    key=lambda pair: -pair[0])
    level, worst = ranked[0]
    title = (("Likely: " if worst.state.startswith("LIKELY") else "") + worst.name[:150]
             + (f", and {len(bad) - 1} more" if len(bad) > 1 else "")
             + (f" ({port}/{proto})" if port is not None else ""))
    cves = list(dict.fromkeys(c for _, v in ranked for c in v.cves))
    return (_LEVELS[level], title,
            ["vuln"] + (["kev"] if exploited else []) + [f"cve:{c}" for c in cves])


def record_verdict(store, script_id: str, host: str, ports: Iterable[int]) -> None:
    """Keep on record (``stats["nse"]["verdicts"]``) that a script gave its verdict there,
    whatever it was: only that tells "no longer vulnerable" from "did not run" in the next
    comparison."""
    record = store.annotation("nse") or {}
    hosts = record.setdefault("verdicts", {}).setdefault(script_id, {})
    hosts[host] = sorted({*hosts.get(host, ()), *ports})
    store.annotate("nse", record)


def already_reported(store, host: str, port, script_id: str) -> bool:
    """Is there a finding from this script about this host (and port) already? Recon and
    nse_enum may both have run it."""
    return any(f.target == host and script_id in (f.tags or [])
               and (port in (None, "") or f"port:{port}" in (f.tags or []))
               for f in store.findings())
