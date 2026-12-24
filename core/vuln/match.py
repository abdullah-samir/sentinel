# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Offline CVE matching + prioritization (Scan Engine v2, Phase P4).

Given a service's product/version (and, preferably, its nmap CPE) this maps it to
CVEs in the local cache (core.vuln.db) and ranks them by real-world risk. CVSS and
EPSS are kept as SEPARATE signals and NEVER multiplied; ranking is KEV-listed
first, then EPSS descending, then CVSS descending.

Which product is looked up (nmap prints several CPEs for one port):
  * only APPLICATION CPEs count. The operating system (``cpe:/o:``) and the language
    runtime ("aiohttp on Python 3.14") are not the service, and the service's version
    is never applied to them, nor to a CPE that names something else;
  * a CPE that agrees with the -sV product is the service itself; another application
    CPE with a version of its own is a COMPONENT the service announced;
  * a CPE's product is also looked up under every other vendor: NVD files later CVEs
    under a new vendor when a product changes hands, and nmap keeps the old name;
  * without a usable CPE, the -sV product name is translated to NVD's name for it.

Every match carries a confidence (high = the service's own CPE + an explicit version
range; medium = matched on the product name, on a component, only for specific
platforms, or on a distribution's package, which may carry a backported fix; low = no
version constraint at all). When a version is ambiguous/unparseable the row is
SKIPPED, not guessed — the engine prefers a miss over a false positive — but it is not
forgotten: ``check_service`` lists the CVEs the reported version could not settle, so
that "nothing found" never stands for "could not tell". All lookups are local SQLite; no
network is possible here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from core.schema import SEVERITY_RANK
from core.vuln.cpe import Cpe, split_cpe
from core.vuln.db import VulnDB
from core.vuln.version import (clean_version, compare, in_range, is_beginning_of,
                               is_vague, parse_version, release_of, with_update)

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}

# EPSS asks for attribution wherever its scores are published (reports included).
EPSS_ATTRIBUTION = ("EPSS scores courtesy of the FIRST.org EPSS project "
                    "(https://www.first.org/epss/).")

# Language runtimes / frameworks nmap names NEXT TO the service that runs on them.
RUNTIME_PRODUCTS = {
    "python", "php", "perl", "ruby", "node.js", "nodejs", "go", "lua", "tcl", "mono",
    "rust", "erlang", "erlang/otp", "jre", "jdk", "java", "java_se", "openjdk",
    ".net", ".net_core", ".net_framework", "asp.net", "v8",
}

# Software that only exists inside another program: a CVE in the WordPress plugin
# "redis" says nothing about a Redis server.
_PLUGIN_HOSTS = {"wordpress", "joomla", "joomla!", "drupal", "jenkins", "magento",
                 "prestashop", "typo3", "moodle", "android", "iphone_os", "ipados",
                 "chrome", "firefox", "visual_studio_code"}
# Platforms NVD restricts some CVEs to; the host may well run something else.
_PLATFORMS = {"windows", "macos", "mac_os", "mac_os_x", "solaris", "aix", "cygwin"}

# (vendor, product) pairs as NVD spells them; vendor '' = any vendor.
Names = Tuple[Tuple[str, str], ...]
_DROPBEAR: Names = (("", "dropbear_ssh"), ("", "dropbear_ssh_server"))
_GOAHEAD: Names = (("embedthis", "goahead"), ("", "goahead_webserver"),
                   ("embedthis", "goahead_web_server"))
_IIS: Names = (("microsoft", "internet_information_services"),
               ("microsoft", "internet_information_server"), ("microsoft", "iis"))
_UPNP: Names = (("", "libupnp"), ("", "portable_sdk_for_upnp"), ("", "pupnp"))
# nmap's name for a product (its CPE product, or its -sV text without words such as
# "httpd") -> NVD's. Only where they differ, or where the bare name is ambiguous.
NVD_NAMES: Dict[str, Names] = {
    "apache": (("apache", "http_server"),),
    "apache tomcat": (("apache", "tomcat"),),
    "bind": (("isc", "bind"),),
    "isc bind": (("isc", "bind"),),
    "dropbear": _DROPBEAR,
    "dropbear_ssh_server": _DROPBEAR,
    "goahead webserver": _GOAHEAD,
    "goahead_webserver": _GOAHEAD,
    "microsoft iis": _IIS,
    "internet_information_services": _IIS,
    "miniupnp": (("", "miniupnpd"),),
    "mysql": (("mysql", "mysql"), ("oracle", "mysql")),
    "nginx": (("", "nginx"),),
    "openssh": (("openbsd", "openssh"),),
    "portable sdk for upnp devices": _UPNP,
}

# Words in a -sV product that say what a program does, not which one it is.
_GENERIC_WORDS = {
    "httpd", "http", "https", "sshd", "ssh", "ftpd", "ftp", "smtpd", "smtp", "imapd",
    "imap", "pop3d", "pop3", "smbd", "nmbd", "netbios-ns", "netbios-ssn", "telnetd",
    "server", "service", "daemon", "proxy", "db", "database", "key-value", "store",
    "web", "upnpd", "admin", "config", "project", "software", "the", "for", "sdk",
}

# Ordinary words several vendors use as the name of DIFFERENT software: Kerio, Adobe and
# RStudio Connect; Roundcube, IceWarp and Axigen Webmail; Apache Spark and the Spark
# messenger; the Mongoose web server and the Node.js library. A product name made of
# nothing else is only trusted together with its vendor.
_ORDINARY_NAMES = {
    "access", "agent", "antivirus", "api", "application", "assistant", "authentication",
    "automation", "backup", "broker", "business", "calendar", "center", "client", "cloud",
    "commerce", "communications", "connect", "connector", "console", "control",
    "controller", "dashboard", "data", "desktop", "device", "director", "directory",
    "dns", "email", "endpoint", "enterprise", "explorer", "file", "filemanager",
    "firewall", "gallery", "gateway", "gui", "horizon", "host", "hotspot", "identity",
    "infrastructure", "kerberos", "license", "line", "mail", "management", "manager",
    "media", "messaging", "mobile", "mongoose", "monitor", "network", "notes", "office",
    "origin", "password", "platform", "portal", "print", "remote", "repeater", "rocket",
    "router", "secure", "security", "services", "spark", "standard", "storage",
    "streaming", "suite", "support", "system", "telnet", "terminal", "tftp", "toolkit",
    "unified", "universal", "vault", "virtual", "webclient", "webmail", "workbench",
}

# Signs of a distribution's package in a version string, banner or CPE. Those
# packages get security fixes without a new upstream version number.
_DISTRIBUTIONS = tuple((name, re.compile(pattern)) for name, pattern in (
    ("Raspberry Pi OS", r"raspbian|[+~]rpt\d"),
    ("Ubuntu", r"ubuntu"),
    ("Debian", r"debian|[+~]deb\d|~bpo\d"),
    ("CentOS", r"centos"),
    ("Rocky Linux", r"rocky[ _]?linux"),
    ("AlmaLinux", r"alma[ _]?linux"),
    ("Red Hat", r"red ?hat|enterprise_linux|\brhel|\.el\d"),
    ("Amazon Linux", r"\bamzn|amazon[ _]linux"),
    ("Fedora", r"fedora|\.fc\d"),
    ("SUSE", r"suse|\bsles"),
    ("FreeBSD", r"freebsd"),
    ("Gentoo", r"gentoo"),
))


# An SSH package is more than its server: NVD files CVEs of the client and of tools such as
# ssh-agent under the same product, and none of those is behind the open port. Only texts
# that name such a part count, and not when they name the server as well. (Plain "scp in
# OpenSSH" is left out: its CVE-2020-15778 runs commands on the server.)
_SSH_PRODUCTS = {"openssh", "dropbear_ssh", "dropbear_ssh_server"}
_SSH_CLIENT_PART = re.compile(
    r"\bclient[- ]side\b|\bclient in OpenSSH\b|\bdownloaded by scp\b"
    r"|^(?:The )?(?:dbclient|dropbearconvert)\b|^scp\.c in Dropbear\b"
    r"|^(?:In )?(?:ssh|sftp|ssh-add|ssh-keygen) in OpenSSH\b"
    r"|\bssh-(?:agent|keysign) in OpenSSH\b", re.I)
_SSH_SERVER_PART = re.compile(
    r"\bsshd\b|\b(?:and|or) server\b|\bserver (?:and|or) client\b|\bserver[- ]side\b", re.I)


def distribution(*texts) -> str:
    """The distribution whose package this is, judging by version/banner/CPE text;
    '' when nothing says so."""
    blob = " ".join(str(t) for t in texts if t).lower()
    return next((name for name, rx in _DISTRIBUTIONS if rx.search(blob)), "")


@dataclass
class VulnMatch:
    cve: str
    cvss_version: str = ""
    cvss_base: Optional[float] = None
    cvss_severity: str = ""              # "" => unknown (CVE has no CVSS)
    description: str = ""
    epss: Optional[float] = None
    epss_percentile: Optional[float] = None
    kev: bool = False
    kev_date: str = ""
    ransomware: bool = False
    confidence: str = "low"
    matched_cpe: str = ""                # vendor:product[:version] we matched on
    rank: int = 0                        # 1-based priority (set by rank_matches)
    distro: str = ""                     # distribution package -> fix may be backported
    component: str = ""                  # matched on a component, not the service itself
    conditional: bool = False            # NVD ties it to a platform/configuration
    listed_as: str = ""                  # vendor:product in the CVE, when only the name fits
    client_only: bool = False            # about a client or local tool, not the service

    def severity_label(self) -> str:
        return self.cvss_severity or "unknown"

    @property
    def severity(self) -> str:
        """How serious to call it. A patched distribution package keeps its upstream
        version number, so there the version proves little: medium at most, high when the
        CVE is known to be exploited. (An active check that confirms it says so itself.)
        A hole in the client or a local tool cannot be reached through the port: low."""
        severity = self.cvss_severity or "info"
        if self.client_only:
            limit = "low"
        elif self.distro:
            limit = "high" if self.kev else "medium"
        else:
            return severity
        return min(severity, limit, key=lambda s: SEVERITY_RANK.get(s, 0))

    def caveats(self) -> List[str]:
        """Plain sentences on why this may NOT apply (empty for a clean match)."""
        out = []
        if self.client_only:
            out.append("Affects the client or a local tool of this package, not the service "
                       "on this port.")
        if self.distro:
            out.append(f"The host runs a {self.distro} package: distributions fix "
                       "vulnerabilities without changing the upstream version number, "
                       "so it may already be patched - check the package version.")
        if self.component:
            out.append(f"Matched on {self.component}, a component the service announced.")
        if self.listed_as:
            out.append(f"Matched by product name: the CVE lists it as {self.listed_as}.")
        if self.conditional:
            out.append("Listed only for specific platforms or configurations.")
        return out


def _norm(s) -> str:
    return (str(s or "")).strip().lower()


def _as_list(value) -> List[str]:
    items = value if isinstance(value, (list, tuple)) else [value]
    return [str(v) for v in items if v]


# --------------------------------------------------------------------------- #
# which product + version does this service stand for?
# --------------------------------------------------------------------------- #
# (vendor, product, is it the service's own CPE?); vendor '' = any vendor.
Name = Tuple[str, str, bool]


@dataclass(frozen=True)
class Lookup:
    """One product to look up. The names of a group are looked up together; the first
    group the cache knows decides, so a loose name never dilutes an exact one."""
    names: Tuple[Tuple[Name, ...], ...]
    version: str
    component: str = ""


def application_cpes(cpe=None, cpes=None) -> List[Cpe]:
    """The usable CPEs among all a port carries: applications only, no language
    runtimes, and no bare duplicate of one that has a version."""
    out: List[Cpe] = []
    for raw in _as_list(cpe) + _as_list(cpes):
        c = split_cpe(raw)
        if c and c.part == "a" and c.product and c.product not in RUNTIME_PRODUCTS \
                and c not in out:
            out.append(c)
    return [c for c in out if c.version or not any(
        o.version and (o.vendor, o.product) == (c.vendor, c.product) for o in out)]


def service_cpe(attrs: Dict) -> Optional[Tuple[str, str, str]]:
    """(vendor, product, version) of a service's application CPE, or None. ``attrs``
    is a port record / service fact with ``cpe`` and/or ``cpes``."""
    found = application_cpes(attrs.get("cpe"), attrs.get("cpes"))
    product = attrs.get("product", "")
    own = [c for c in found if _names_product(c, product)] or found
    return (own[0].vendor, own[0].product, with_update(own[0].version, own[0].update)) \
        if own else None


def _core_name(product: str) -> str:
    """'Exim smtpd' -> 'exim', 'Apache httpd' -> 'apache': the name without the words
    that only say what the program does. '' when nothing else is left."""
    return " ".join(w for w in _norm(product).split() if w not in _GENERIC_WORDS)


def _text_names(product: str) -> List[Names]:
    """NVD name groups for a free-form -sV product string, best first."""
    full, core = _norm(product), _core_name(product)
    if not core:
        return []                                    # "HTTP server" names no product
    groups: List[Names] = [NVD_NAMES[k] for k in (full, core) if k in NVD_NAMES][:1]
    plain = ["_".join(full.split())]
    if " " not in core:
        plain.append(core)
    groups.append(tuple(("", p) for p in dict.fromkeys(plain)))
    return groups


def _name_parts(cpe_product: str) -> set:
    """The words of a CPE product that identify it ('http_server' has none)."""
    return {w for w in re.split(r"[^a-z0-9.+]+", cpe_product) if w} - _GENERIC_WORDS


def _ordinary(cpe_product: str) -> bool:
    """Is this a name other vendors use for something else ('connect')?"""
    words = _name_parts(cpe_product)
    return bool(words) and words <= _ORDINARY_NAMES


def _names_product(c: Cpe, product: str) -> bool:
    """Does this CPE name the same program as the -sV product text?"""
    if not _norm(product):
        return True                                  # nothing to contradict it
    known = {p for group in _text_names(product) for _, p in group}
    if c.product in known or known & {p for _, p in NVD_NAMES.get(c.product, ())}:
        return True
    words = {w for w in re.split(r"[^a-z0-9.+]+", _core_name(product)) if w}
    return bool(words & _name_parts(c.product))


def _cpe_names(c: Cpe) -> Tuple[Name, ...]:
    """What NVD may call a service's CPE: the pair itself, its known other names, and the
    same product under any vendor, unless that name could be anybody's ('http_server',
    'connect'). Together, because a product that changed hands has CVEs under BOTH names:
    elasticsearch:elasticsearch up to 2015, elastic:elasticsearch since."""
    own = dict.fromkeys(((c.vendor, c.product), *NVD_NAMES.get(c.product, ())))
    names = [(vendor, product, True) for vendor, product in own]
    if _name_parts(c.product) and not _ordinary(c.product):
        names.append(("", c.product, False))
    return tuple(names)


def _same_version(a: str, b: str) -> bool:
    va, vb = parse_version(a), parse_version(b)
    return va.ok and vb.ok and compare(va, vb) == 0


def _more_precise(cpe_version: str, reported: str) -> str:
    """The -sV version when it spells out the CPE's ('7.4' -> '7.4p1'), else the
    CPE's own."""
    vc, vr = parse_version(cpe_version), parse_version(reported)
    if vr.ok and len(vr.parts) > len(vc.parts) and vr.parts[:len(vc.parts)] == vc.parts \
            and release_of(vr)[:vc.release_len] == release_of(vc):    # 3.5 is not a 3.0
        return reported
    return cpe_version


def service_lookups(product: str = "", version: str = "", cpe=None, cpes=None,
                    vendor: str = "") -> List[Lookup]:
    """The product lookups one service stands for; [] when nothing it reported can be
    compared with a version range (no product or CPE, or no single version)."""
    vague, reported = is_vague(version), clean_version(version)
    found = application_cpes(cpe, cpes)
    own = next((c for c in found if _names_product(c, product)), None)
    text = [group for group in (
        tuple((v or _norm(vendor), p, False) for v, p in names
              if v or vendor or not _ordinary(p)) for names in _text_names(product)) if group]
    lookups: List[Lookup] = []

    if own is not None:
        # An own version is the CPE's. A CPE without one takes the reported version,
        # unless another CPE shows that version belongs to something else.
        cpe_version = clean_version(with_update(own.version, own.update))
        if cpe_version:
            use = "" if vague else _more_precise(cpe_version, reported)
        elif any(c is not own and _same_version(c.version, reported) for c in found):
            use = ""
        else:
            use = reported
        if use:
            lookups.append(Lookup(names=(_cpe_names(own), *text), version=use))
    elif text and reported:
        lookups.append(Lookup(names=tuple(text), version=reported))

    if not vague:
        for c in found:
            use = clean_version(with_update(c.version, c.update))
            if use and c is not own and (own is None or c.product != own.product):
                lookups.append(Lookup(names=(_cpe_names(c),), version=use,
                                      component=f"{c.product} {use}"))
    return lookups


# --------------------------------------------------------------------------- #
# matching
# --------------------------------------------------------------------------- #
def _col(row, name: str, default=""):
    """A column that caches written by an older version may not have."""
    try:
        value = row[name]
    except (IndexError, KeyError):
        return default
    return default if value is None else value


def _known_rows(db: VulnDB, lookup: Lookup) -> List[Tuple]:
    """(applicability row, found under the service's own CPE?) for the first group of
    names the cache knows. Rows about an OS/device or a plugin never qualify."""
    for group in lookup.names:
        rows, done = [], set()
        for vendor, product, own in group:
            found = [r for r in db.cpe_rows(vendor, product)
                     if (r["vendor"], r["product"]) not in done]
            done.update((r["vendor"], r["product"]) for r in found)
            rows += [(r, own) for r in found if _col(r, "part") in ("", "a")
                     and _col(r, "target_sw") not in _PLUGIN_HOSTS]
        if rows:
            return rows
    return []


_BOUNDS = ("version_start", "version_end", "exact_version")


def _confidence(own_cpe: bool, has_bounds: bool, doubtful: bool) -> str:
    if not has_bounds:
        return "low"             # "every version" says nothing about THIS version
    return "high" if own_cpe and not doubtful else "medium"


@dataclass
class ServiceCheck:
    """What the cache says about one service. ``undecided`` are the CVEs of its product
    that the reported version leaves open: neither found nor ruled out."""
    matches: List[VulnMatch] = field(default_factory=list)
    undecided: List[VulnMatch] = field(default_factory=list)
    cut_short: str = ""          # the version, if "2.4" may be all it said of a 2.4.52
    compared: int = 0            # affected ranges the version could be compared with

    @property
    def inconclusive(self) -> bool:
        """Nothing was found, and that does not mean there is nothing."""
        return not self.matches and bool(self.undecided) \
            and (bool(self.cut_short) or not self.compared)


def check_service(db: VulnDB, *, product: str = "", version: str = "",
                  cpe=None, cpes=None, vendor: str = "", extrainfo: str = "",
                  min_confidence: str = "medium") -> ServiceCheck:
    """Compare one service with the cache: de-duplicated CVE matches of at least the
    given confidence, and the CVEs its version left open. ``cpe``/``cpes`` are the port
    record's CPEs (preferred over the product text); ``extrainfo`` is only read for signs
    of a distribution package."""
    min_rank = CONFIDENCE_RANK.get(_norm(min_confidence), 1)
    distro = distribution(version, extrainfo, *_as_list(cpe), *_as_list(cpes))
    result = ServiceCheck()
    best: Dict[str, VulnMatch] = {}        # cve -> best-confidence match
    unsettled: Dict[str, VulnMatch] = {}   # ... the reported version cannot decide
    unusable: Dict[str, VulnMatch] = {}    # ... NVD states no version for ("enterprise")

    for lookup in service_lookups(product, version, cpe, cpes, vendor):
        for row, own_cpe in _known_rows(db, lookup):
            conditional = bool(_col(row, "conditional", 0)
                               or _col(row, "target_sw") in _PLATFORMS)
            has_bounds = any(row[c] for c in _BOUNDS)
            conf = _confidence(own_cpe, has_bounds,
                               bool(distro or conditional or lookup.component))
            if CONFIDENCE_RANK[conf] < min_rank:
                continue
            affected = in_range(
                lookup.version,
                start=row["version_start"], start_incl=bool(row["vs_incl"]),
                end=row["version_end"], end_incl=bool(row["ve_incl"]),
                exact=row["exact_version"], exact_update=_col(row, "exact_update"))
            result.compared += affected is not None
            if affected is False:
                continue
            listed = f"{row['vendor']}:{row['product']}".strip(":")
            match = VulnMatch(
                cve=row["cve"], confidence=conf, distro=distro,
                component=lookup.component, conditional=conditional,
                matched_cpe=f"{listed}:{lookup.version}",
                listed_as="" if own_cpe else listed)
            if affected is None:           # undecidable -> never guess, but remember it
                bounds = [parse_version(row[c]) for c in _BOUNDS if row[c]]
                if not all(b.ok for b in bounds):
                    unusable.setdefault(row["cve"], match)
                    continue
                unsettled.setdefault(row["cve"], match)
                if any(is_beginning_of(parse_version(lookup.version), b) for b in bounds):
                    result.cut_short = result.cut_short or lookup.version
                continue
            prev = best.get(row["cve"])
            if prev is None or (CONFIDENCE_RANK[conf], not conditional) > \
                    (CONFIDENCE_RANK[prev.confidence], not prev.conditional):
                best[row["cve"]] = match
    if not result.compared:
        unsettled.update(unusable)         # nothing at all was checked: say so. Otherwise
        # one odd record among many is NVD's problem, not worth a note on every scan
    result.matches = [_enrich(db, m) for m in best.values()]
    result.undecided = [_enrich(db, m) for cve, m in unsettled.items() if cve not in best]
    return result


def match_service(db: VulnDB, **service) -> List[VulnMatch]:
    """The CVE matches of ``check_service`` (same arguments)."""
    return check_service(db, **service).matches


def _client_only(m: VulnMatch) -> bool:
    """Is this CVE of an SSH package clearly not about its server?"""
    return bool(_SSH_PRODUCTS & set(m.matched_cpe.split(":"))) \
        and bool(_SSH_CLIENT_PART.search(m.description)) \
        and not _SSH_SERVER_PART.search(m.description)


def _enrich(db: VulnDB, m: VulnMatch) -> VulnMatch:
    info = db.cve_info(m.cve)
    if info is not None:
        m.cvss_version = info["cvss_version"] or ""
        m.cvss_base = info["cvss_base"]
        m.cvss_severity = (info["cvss_severity"] or "")
        m.description = info["description"] or ""
        m.client_only = _client_only(m)
    ep = db.epss_for(m.cve)
    if ep is not None:
        m.epss = ep["epss"]
        m.epss_percentile = ep["percentile"]
    kv = db.kev_for(m.cve)
    if kv is not None:
        m.kev = True
        m.kev_date = kv["date_added"] or ""
        m.ransomware = bool(kv["ransomware"])
    return m


def _priority_key(m: VulnMatch):
    """KEV first, then EPSS desc, then CVSS desc, then CVE id for determinism.
    (CVSS and EPSS stay separate signals — never multiplied.) What does not affect the
    service itself comes last, so it never takes the place of something that does."""
    return (
        m.client_only,
        0 if m.kev else 1,
        -(m.epss if m.epss is not None else -1.0),
        -(m.cvss_base if m.cvss_base is not None else -1.0),
        m.cve,
    )


def rank_matches(matches: List[VulnMatch]) -> List[VulnMatch]:
    """Sort by real-world priority and stamp a 1-based ``rank`` on each."""
    ordered = sorted(matches, key=_priority_key)
    for i, m in enumerate(ordered, start=1):
        m.rank = i
    return ordered


# --------------------------------------------------------------------------- #
# finding tag <-> struct (shared by blue.vuln_match and the report so the
# machine-readable vuln metadata rides in tags — additive, no schema change)
# --------------------------------------------------------------------------- #
def asof_tag(dates: Dict[str, str]) -> str:
    return "asof:" + ";".join(f"{k}={dates.get(k, '') or '-'}"
                              for k in ("nvd", "epss", "kev"))


def vuln_finding_tags(m: VulnMatch, port, dates: Dict[str, str]) -> List[str]:
    """Build the tag list carrying a vuln finding's machine-readable fields."""
    tags = ["vuln", f"cve:{m.cve}", f"conf:{m.confidence}", f"rank:{m.rank}"]
    if port not in (None, ""):
        tags.append(f"port:{port}")
    tags.append(f"cvss:{'' if m.cvss_base is None else m.cvss_base}")
    if m.cvss_version:
        tags.append(f"cvssv:{m.cvss_version}")
    tags.append(f"epss:{'' if m.epss is None else format(m.epss, '.5f')}")
    if m.epss_percentile is not None:
        tags.append(f"epsspct:{format(m.epss_percentile, '.5f')}")
    if m.kev:
        tags.append("kev")
    if m.ransomware:
        tags.append("ransomware")
    if m.matched_cpe:
        tags.append(f"cpe:{m.matched_cpe}")
    if m.distro:
        tags.append("backport-possible")
    if m.conditional:
        tags.append("conditional")
    if m.client_only:
        tags.append("client-only")
    tags.append(asof_tag(dates))
    return tags


def parse_vuln_finding(finding: Dict) -> Optional[Dict]:
    """Decode an individual vuln finding (dict with tags/target) back into a row
    for the report. Returns None for non-vuln or rollup findings (no ``cve:``)."""
    tags = finding.get("tags")
    tags = [str(t) for t in tags] if isinstance(tags, (list, tuple)) else []
    if "vuln" not in tags or "vuln-rollup" in tags:
        return None
    kv: Dict[str, str] = {}
    flags = set()
    for t in tags:
        if ":" in t:
            k, _, v = t.partition(":")
            kv[k] = v
        else:
            flags.add(t)
    if "cve" not in kv:
        return None

    def num(key):
        v = kv.get(key, "")
        try:
            return float(v) if v not in ("", None) else None
        except ValueError:
            return None

    dates = {}
    for part in (kv.get("asof", "")).split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            dates[k] = "" if v == "-" else v
    return {
        "cve": kv.get("cve", ""),
        "host": finding.get("target", ""),
        "port": kv.get("port", ""),
        "cvss": num("cvss"),
        "cvss_version": kv.get("cvssv", ""),
        "epss": num("epss"),
        "epss_percentile": num("epsspct"),
        "kev": "kev" in flags,
        "ransomware": "ransomware" in flags,
        "backport_possible": "backport-possible" in flags,
        "conditional": "conditional" in flags,
        "client_only": "client-only" in flags,
        "tested_negative": "tested-negative" in flags,       # added by red.cve_verify
        "confidence": kv.get("conf", ""),
        "rank": int(kv["rank"]) if kv.get("rank", "").isdigit() else 0,
        "cpe": kv.get("cpe", ""),
        "severity": str(finding.get("severity", "") or "info"),
        "dates": dates,
    }
