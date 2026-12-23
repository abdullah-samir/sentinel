# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.nse_enum — service-type NSE deep enumeration (Scan Engine v4, Phase E3;
made safe, bounded and batched in v5).

For each IN-SCOPE service fact, maps the service type to a curated set of Nmap
Scripting Engine scripts and runs them against that host:port, turning the script
output into observation facts + findings. The run's ``nse_categories`` selects
which categories are offered; any intrusive script (e.g. http-enum, smb-vuln-*) is
withheld unless the EXISTING offensive gate is open (see core.gating).

SELECTION. nmap is never handed a raw category token. A script carries SEVERAL
categories, so ``--script intrusive`` also runs the scripts tagged ``dos`` /
``brute`` / ``external``. Every selection is resolved against nmap's own script
database (core.nse.resolve_scripts) into an EXPLICIT list of script ids, and the
policy is checked once more here, on the final list:
  * ``external`` (third-party / internet lookups) runs only for its own tick with the gate
    open, never on a small device, and is never implied by another category;
  * the crash tier (dos / fuzzer / brute / exploit) runs only for a category the
    operator ticked AND the gate allows — it is never implied by another category;
  * with the gate CLOSED, a script tagged with any gated category (``intrusive`` /
    ``auth``) is not pulled in by a non-gated one (``version`` / ``malware``);
  * ``broadcast`` (pre-scan L2 discovery, bound to no target) likewise runs only on
    its own tick, once per run instead of once per host, and never with a
    crash-tier script (it could not be scope-locked).
Without a script database the same policy is expressed as a short nmap boolean
selector (core.nse.category_expression). FAIL CLOSED: an empty resolved set means
nmap is not started at all — never an unrestricted selector.

BOUNDS. Every nmap call carries --script-timeout and --host-timeout and runs under
a subprocess timeout, so neither a stuck script nor a hung nmap can hang the run.
The operator's stop button is honoured between two nmap calls.

HONESTY. A check that was due and did not happen (nmap gave up on the host or failed,
the budget or the operator cut the work short) is recorded as a ``module_error``, at
info so that it moves no grade. The type matters: change detection (core.baseline)
takes it as "not checked this time", whereas it would read a plain status note as
"checked again, and the vulnerability is gone". So every vulnerability check the ticked
categories ask for either gives an answer (see _SHOW_VERDICTS) or is on record as not
done, also when the gate or nmap's script database kept it from running, the port was no
longer open, or the script crashed, gave up or ran out of time. What else a closed gate
withheld is named in a ``refused`` note. The other way round, output that only says
"nothing found" is no finding (see _NOTHING_FOUND). Whichever script calls a host
vulnerable makes an ``nse_vuln`` finding, one for the host if it judged the host as a
whole; how serious it is, see _level. Where a script gave its verdict, good or bad, is on
record in ``stats["nse"]["verdicts"]``: {script: {host: [ports]}}.

SMALL DEVICES. A microcontroller (core.oui.is_small_device) has room for a handful of
connections and is often somebody's light switch: http-enum alone would ask it for 2,200
pages. It gets the light curated scripts only, and a note says so. The setting that lets
the full port sweep run on such devices lifts this too (nmap_full_sweep_small_devices).

UNUSUAL PORTS. nmap starts a web script on port 80, not on 3000: without -sV it goes by
the port number. Where recon recognised the service on such a port, the curated scripts for
it are forced (``+http-title``), in a call with only the ports of that kind, since nmap then
runs them on every port it is given (core.nse.must_be_forced). A service
known to speak TLS also gets the TLS scripts. UDP services are left to recon: asked over
TCP, as this module asks, they cannot answer.

VERSIONS. A script that looks a version up (vulners) needs nmap to have found one, so it gets
a call of its own with -sV: that probing is slow, and running out of time there must not cost
the host its other results.

EFFICIENCY. ONE nmap per host covers all of that host's services (the per-port
design started one process per port), and a (host, port, script) is offered at
most once per run, whether the module ran as a workflow step or as a triggered
follow-up: the first triggered task for a host enumerates every service the KB
already knows on it, and the later tasks for that host find nothing left to do.

Triggered by ``service`` facts under the ``nse`` enrichment category (deep/
paranoid profiles, or an explicit launcher toggle), scope-locked fail-closed,
bounded (nse_max_targets / nse_max_scripts / nse_timeout_seconds), and
failure-isolated — a script/nmap error on one host never crashes the run or
costs another host its results. Does NOT rewrite recon: it is a separate,
additive module. is_available() gates on the nmap binary. The subprocess layer
(``_exec``) is module-level so tests inject canned nmap XML with zero network.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, replace
from shutil import which
from typing import Dict, FrozenSet, Iterable, List, Optional, Tuple

from core.detect.targets import known_services
from core.gating import offensive_gate_ok
from core.module import Manifest, Module
from core.nse import (ALL_NSE_CATEGORIES, CRASH_TIER_NSE_CATEGORIES,
                      CURATED_NSE_CATEGORIES, EXTERNAL_NSE_CATEGORIES,
                      category_expression, must_be_forced, parse_nmap_xml,
                      permitted_categories, resolve_scripts, script_db, script_is_vuln,
                      select_scripts)
from core.registry import register
from core.schema import Severity
from core.vuln import db_path_for, open_db

log = logging.getLogger("sentinel.red.nse_enum")

_DEFAULT_CATEGORIES = frozenset({"safe", "default"})
_NOTHING_SELECTED = "no NSE script category is selected for this run"

# Categories whose scripts are bound to no target: they probe the whole L2 segment
# in nmap's pre-scan phase, before any host is touched. Selected only by their own
# tick (never implied by another category) and launched ONCE per run.
_RUN_LEVEL_CATEGORIES: FrozenSet[str] = frozenset({"broadcast"})

# One nmap call covers at most this many services of a host. Everything a host
# exposes normally fits in one call; a host answering on hundreds of ports is
# split, so one --host-timeout cannot cost it ALL of its results.
_MAX_PORTS_PER_CALL = 32
# nse_timeout_seconds is the budget for ONE service. A call that batches n
# services gets n budgets, up to this multiple — never more than the per-port
# design would have spent, and never unbounded.
_BUDGET_MULTIPLE = 4
_NEEDS_VERSION: FrozenSet[str] = frozenset({"vulners"})      # says nothing without -sV
_WALL_MARGIN_SECONDS = 30            # nmap start-up + output, on top of its own timeouts
_MAX_SELECTOR_CHARS = 100_000        # one argv string may not exceed 128 KiB on Linux
_RC_TIMEOUT = 124                    # the subprocess wall clock ran out (as timeout(1))
_RC_LAUNCH = 127                     # nmap could not be started at all
_ERR_TAIL = 300                      # characters of nmap's stderr kept for a finding

# What may reach the nmap command line. A script id: plain token, never a wildcard,
# a path, a forced (+id) rule, or a word nmap's selector grammar gives a meaning.
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}")
_RESERVED_WORDS: FrozenSet[str] = ALL_NSE_CATEGORIES | {"all", "and", "or", "not"}
# The DB-less selector, exactly as core.nse.category_expression builds it.
_EXPR_RE = re.compile(r"\(([a-z]+(?: or [a-z]+)*)\) and not \(([a-z]+(?: or [a-z]+)*)\)")
_HOST_CHARS_RE = re.compile(r"[A-Za-z0-9_.:%\-]{1,255}")
_HOSTNAME_RE = re.compile(
    r"(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*")
# A "name" whose last label reads as a number is no name: nmap expands 10.0.0.1-254 to
# a range, and the resolver takes 0, 167772165 or 0x0a000005 for an address.
_NUMERIC_LABEL_RE = re.compile(r"[0-9-]+|0[xX][0-9A-Fa-f]*")

# How these scripts begin when they found nothing, or could not look (the texts are
# nmap 7.95's). It is no finding: an operator would read past it, and because a finding
# is identified by its script, "appears to be clean" would keep last run's "appears to
# be infected" alive. Only a known text is dropped; anything else a script says stays.
_NOTHING_FOUND: Dict[str, Tuple[str, ...]] = {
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
    "http-stored-xss": ("Couldn't find any",),
    "smb-enum-users": ("Couldn't find any",),
    "sniffer-detect": ("Unknown (tests:",),
    "ssh-auth-methods": ("Failed to connect",),
    "ssh-publickey-acceptance": ("Accepted Public Keys: No public keys accepted",),
    "ssh-run": ("Failed to specify credentials", "Failed to connect"),
}
# nmap's own words for a script that crashed.
_SCRIPT_CRASHED = "ERROR: Script execution failed"
# Makes nmap's vulns library, which the vulnerability scripts report through, print its
# verdict also when that is "NOT VULNERABLE". Otherwise a clean host and a script that nmap
# stopped at --script-timeout look the same: no output, and no word about it.
_SHOW_VERDICTS = ("--script-args", "vulns.showall")
_VERDICT_RE = re.compile(
    r"^[ \t]*(\S.*?)[ \t]*\n[ \t]*State: ((?:LIKELY |NOT )?VULNERABLE\b.*?|UNKNOWN\b.*?)[ \t]*$",
    re.M)
_CLEARED = "NOT VULNERABLE"
_RISK_RE = re.compile(r"^[ \t]*Risk factor: (\w+)", re.M | re.I)
_IDS_RE = re.compile(r"^[ \t]*IDs:(.*)$", re.M)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_LEVELS = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
# The only ports nmap's SMB scripts try, wherever recon found the service (smb.lua, get_port).
_SMB_PORTS = frozenset({139, 445})

_GATE_CLOSED = ("intrusive work is switched off (SENTINEL_AUTHORIZED_LAB=0 or "
                "SENTINEL_AUTHORIZED=0)")
# What became of a vulnerability check that was never handed to nmap, and the tag for it.
_WITHHELD = (f"was not run: {_GATE_CLOSED}", "refused")
_LEFT_OUT = ("was not run on every service it applies to: nmap's script database does not "
             "offer it, or nse_max_scripts left it out", "unavailable")

# Per-run state in the store's scratch space (shared by every call of one run).
_KEY_OFFERED = "nse_enum.offered"            # {(host, port): {script terms offered}}
_KEY_USED = "nse_enum.services_used"         # services handed to nmap so far
_KEY_RUN_LEVEL = "nse_enum.run_level_done"   # the run-level scripts were launched
_KEY_NOTES = "nse_enum.notes"                # notes already made
_KEY_SPARED = "nse_enum.spared"              # ({services of small devices}, the note on them)
_MAX_NAMED = 40                              # left-out services named in one note


def _gate_ok(ctx) -> bool:
    """The shared offensive gate (see core.gating): governs intrusive NSE scripts
    only. Open under the max/full_spectrum profile in scope — without this,
    full_spectrum logged 'gate closed' and withheld all intrusive NSE."""
    return offensive_gate_ok(ctx)


def _exec(args: List[str], *, timeout: int) -> Tuple[int, str, str]:
    """Run nmap, return (rc, stdout XML, stderr tail). Module-level so tests
    monkeypatch it to serve canned XML (a fake may return just ``(rc, xml)``).
    Never raises: a wall-clock timeout is rc 124 and a failure to start nmap is
    rc 127, both with empty output."""
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                           encoding="utf-8", errors="replace", timeout=timeout,
                           check=False)
        return p.returncode, p.stdout or "", (p.stderr or "")[-_ERR_TAIL:]
    except subprocess.TimeoutExpired:
        return _RC_TIMEOUT, "", f"no result within {timeout}s"
    except Exception as e:  # noqa: BLE001 — missing binary, E2BIG, permissions, …
        return _RC_LAUNCH, "", str(e)[-_ERR_TAIL:]


def _call(args: List[str], wall: int) -> Tuple[int, str, str]:
    """``_exec`` normalised to (rc, xml, error text), whatever a fake returns."""
    res = _exec(args, timeout=wall)
    rc = int(res[0])
    out = res[1] if len(res) > 1 else ""
    if isinstance(out, (bytes, bytearray)):
        out = bytes(out).decode("utf-8", "replace")
    err = res[2] if len(res) > 2 else ""
    return rc, out if isinstance(out, str) else "", " ".join(str(err or "").split())[-_ERR_TAIL:]


def _bin(config) -> str:
    return (getattr(config, "nmap_path", "") or "nmap").strip() or "nmap"


def _cfg_int(config, name: str, default: int, *, lo: int = 1, hi: Optional[int] = None) -> int:
    """A positive integer knob. Unset / zero / negative / garbage -> `default` (how
    this module has always read its knobs), then clamped to [lo, hi]."""
    try:
        value = int(getattr(config, name, default) or 0)
    except (TypeError, ValueError):
        value = 0
    if value <= 0:
        value = default
    value = max(lo, value)
    return min(value, hi) if hi else value


def _timeouts(config, n_ports: int) -> Tuple[int, int, int]:
    """(--script-timeout, --host-timeout, subprocess timeout) in seconds for one
    nmap call that covers `n_ports` services of one host.

    * host: ``nse_timeout_seconds`` per service batched, up to _BUDGET_MULTIPLE.
    * script: ``nmap_script_timeout`` (0 = "no limit of its own"), but never more
      than HALF the host budget — when nmap abandons a host it discards everything
      that host produced, so a stuck script has to be stopped (and only its own
      output lost) well before that happens.
    * subprocess: both, plus a margin — the pre-scan phase and nmap's start-up are
      outside --host-timeout. It is the backstop for an nmap that honours neither."""
    base = _cfg_int(config, "nse_timeout_seconds", 120, lo=5, hi=3600)
    host_t = base * max(1, min(int(n_ports or 1), _BUDGET_MULTIPLE))
    try:
        script_t = int(getattr(config, "nmap_script_timeout", 60) or 0)
    except (TypeError, ValueError):
        script_t = 60
    if script_t <= 0:
        script_t = host_t
    script_t = max(1, min(script_t, host_t // 2))
    return script_t, host_t, host_t + script_t + _WALL_MARGIN_SECONDS


def _safe_id(sid) -> bool:
    """True for a token that can only ever name ONE script on the nmap command line."""
    s = str(sid or "")
    return bool(_ID_RE.fullmatch(s)) and s.lower() not in _RESERVED_WORDS


def _vetted(ids: Iterable[str], db: Dict[str, FrozenSet[str]],
            never: FrozenSet[str]) -> List[str]:
    """This module's own last word on a resolved id list, so the policy holds even
    if the resolver is handed (or returns) something it should not: an id survives
    only if it is command-line safe, present in nmap's script database, and
    carries none of the `never` categories. Order kept, duplicates dropped."""
    out: List[str] = []
    for sid in ids or []:
        sid = str(sid)
        if sid in out or not _safe_id(sid):
            continue
        cats = db.get(sid)
        if cats is None or frozenset(cats) & never:
            continue
        out.append(sid)
    return out


def _read_expression(expr) -> Optional[Tuple[FrozenSet[str], FrozenSet[str]]]:
    """(selected, excluded) categories of a DB-less selector, or None unless it is
    exactly ``(a or b) and not (x or y)`` over real category names, selects no
    forbidden category, excludes every forbidden one, and does not contradict
    itself. ``all`` is not a category: a selector for "everything" never passes."""
    m = _EXPR_RE.fullmatch(str(expr or ""))
    if not m:
        return None
    selected = frozenset(m.group(1).split(" or "))
    excluded = frozenset(m.group(2).split(" or "))
    if not selected <= (ALL_NSE_CATEGORIES - EXTERNAL_NSE_CATEGORIES) \
            or not EXTERNAL_NSE_CATEGORIES <= excluded or selected & excluded:
        return None
    return selected, excluded


def _expression(cats: Iterable[str], exclude: Iterable[str],
                required: FrozenSet[str]) -> List[str]:
    """DB-less fallback: ONE nmap boolean selector ``(a or b) and not (x or y)``
    for `cats`, as a one-element list — or [] when there is nothing to select, and
    also when the built selector does not visibly (1) select only `cats` and (2)
    exclude every `required` category. Fail closed rather than trust it."""
    cats = [c for c in cats or []]
    if not cats:
        return []
    try:
        expr = category_expression(cats, exclude)
    except Exception:  # noqa: BLE001
        return []
    parts = _read_expression(expr)
    if parts is None or not parts[0] <= frozenset(cats) or not required <= parts[1]:
        return []
    return [expr]


def _selector(terms: Iterable[str]) -> str:
    """The value of nmap's --script option: boolean selectors first (the shape
    recon uses), then script ids, sorted. Anything that is neither is dropped."""
    exprs: List[str] = []
    ids: List[str] = []
    for t in terms or []:
        t = str(t)
        if _safe_id(t):
            if t not in ids:
                ids.append(t)
        elif _read_expression(t) is not None and t not in exprs:
            exprs.append(t)
    return ",".join(exprs + sorted(ids))


def _ip_version(host: str) -> int:
    try:
        return ipaddress.ip_address(host).version
    except ValueError:
        return 0


def _safe_host(host) -> bool:
    """A scan target that is safe as an argv element and names ONE host: an IP literal
    or an RFC-1123 hostname. Anything else — a leading '-', whitespace, a URL, a CIDR,
    an address range — is refused, so a fact can neither smuggle an nmap option onto
    the command line nor widen the scan beyond the host it is about."""
    h = str(host or "")
    if h.startswith("-") or not _HOST_CHARS_RE.fullmatch(h):
        return False
    if _ip_version(h):
        return True
    return (bool(_HOSTNAME_RE.fullmatch(h))
            and not _NUMERIC_LABEL_RE.fullmatch(h.rsplit(".", 1)[-1]))


def _service_name(host: str, port: Optional[int]) -> str:
    if port is None:
        return host
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _service_names(host: str, ports: Iterable[Optional[int]]) -> str:
    return ", ".join(_service_name(host, p) for p in ports)


def _port_num(port) -> Optional[int]:
    """A usable TCP/UDP port number, or None (absent, garbage, out of range)."""
    if port in (None, "") or isinstance(port, bool):
        return None
    if isinstance(port, float):
        if not port.is_integer():
            return None
        port = int(port)
    try:
        n = int(str(port).strip())
    except (TypeError, ValueError):
        return None
    return n if 0 < n <= 65535 else None


def build_args(config, host: str, ports: List[int], selector: str,
               script_timeout: int, host_timeout: int, held: bool = False,
               versions: bool = False) -> List[str]:
    """The nmap argv for one host. Explicit arg list, never shell=True. -Pn (host
    already known live). ``held``: the run keeps the host's address valid (ctx.hold), so
    --send-ip makes a privileged nmap use it instead of asking for it by broadcast, which
    Wi-Fi loses most. The selector is ONE argv element passed verbatim: it may
    be thousands of characters of script ids, or a boolean expression with spaces
    and parentheses, and it is never quoted, split or truncated (there is no shell
    and no shlex pass between here and nmap)."""
    args = [_bin(config), "-Pn"]
    if held:
        args.append("--send-ip")
    if _ip_version(host) == 6:
        args.append("-6")
    if versions:
        args.append("-sV")
    args += ["-oX", "-", "--script", selector, *_SHOW_VERDICTS,
             "--script-timeout", f"{int(script_timeout)}s",
             "--host-timeout", f"{int(host_timeout)}s",
             "-p", ",".join(str(int(p)) for p in ports), host]
    return args


@dataclass(frozen=True)
class _Meta:
    """What one nmap XML document says about the call itself."""
    parsed: bool = False                         # well-formed XML
    hosts: int = 0                               # <host> records present
    timed_out: bool = False                      # nmap gave up on a host
    open_ports: FrozenSet[int] = frozenset()     # nmap runs no script on any other port
    prescan: Tuple[Tuple[str, str], ...] = ()    # run-level (pre-scan) script output
    # (port, or None for a host-level result; script id):
    records: FrozenSet[Tuple[Optional[int], str]] = frozenset()    # said anything at all
    declined: FrozenSet[Tuple[Optional[int], str]] = frozenset()   # see _declined


def _declined(script) -> bool:
    """True for a <script> element whose script returned ``false``, NSE's way to say
    that it found nothing or could not look. nmap writes that value into the element,
    and as its output either "false" or the reason ("NT_STATUS_ACCESS_DENIED")."""
    return len(script) == 0 and (script.text or "").strip() == "false"


@dataclass(frozen=True)
class _Verdict:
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


def _verdicts(output: str) -> List[_Verdict]:
    text = output or ""
    starts = list(_VERDICT_RE.finditer(text))
    out = []
    for m, following in zip(starts, starts[1:] + [None]):
        part = text[m.start():following.start() if following else len(text)]
        risk, ids = _RISK_RE.search(part), _IDS_RE.search(part)
        out.append(_Verdict(m[1], m[2], risk[1].lower() if risk else "", tuple(sorted(
            {c.upper() for c in _CVE_RE.findall(ids[1])})) if ids else ()))
    return out


def _level(verdict: _Verdict, ratings: Iterable[str], exploited: bool) -> int:
    """How bad it is that a script calls the host vulnerable, as an index of _LEVELS: the
    risk it states or the CVSS `ratings` of its CVEs, whichever is worse, and medium
    without either. "Likely" counts one step less; a hole that the script proved, or that
    is `exploited` in the wild, is high at least."""
    known = {verdict.risk, *ratings}
    level = max((i for i, s in enumerate(_LEVELS) if s.value in known), default=1)
    if verdict.state.startswith("LIKELY"):
        return max(0, level - 1)
    return max(level, 2) if exploited or "Exploitable" in verdict.state else level


def _says_nothing(script_id: str, output: str) -> bool:
    """True when a script's output reports no result at all (see _NOTHING_FOUND), or
    verdicts of which none is bad (see _SHOW_VERDICTS)."""
    text = (output or "").strip()
    verdicts = _verdicts(text)
    return (text in ("", "false") or text.startswith(_NOTHING_FOUND.get(script_id, ()))
            or bool(verdicts) and not any(v.bad for v in verdicts))


def _meta(xml_text) -> _Meta:
    if not xml_text or not str(xml_text).strip():
        return _Meta()
    try:
        root = ET.fromstring(xml_text)
    except Exception:  # noqa: BLE001 — truncated / garbage output is "not parsed"
        return _Meta()
    hosts = list(root.iter("host"))
    timed = any((h.get("timedout", "") or "").lower() == "true" for h in hosts)
    pre = [((sc.get("id", "") or "").strip(), (sc.get("output", "") or "").strip())
           for sc in root.findall("prescript/script") if not _declined(sc)]
    open_ports = {_port_num(port.get("portid")) for port in root.iter("port")
                  for state in port.findall("state")
                  if state.get("state") in ("open", "open|filtered")} - {None}
    scripts = [(_port_num(port.get("portid")), sc)
               for port in root.iter("port") for sc in port.findall("script")]
    scripts += [(None, sc) for sc in root.findall("host/hostscript/script")]
    return _Meta(
        parsed=True, hosts=len(hosts), timed_out=timed, open_ports=frozenset(open_ports),
        prescan=tuple(p for p in pre if p[0] and not _says_nothing(*p)),
        records=frozenset((port, sc.get("id", "")) for port, sc in scripts),
        declined=frozenset((port, sc.get("id", "")) for port, sc in scripts if _declined(sc)))


@dataclass(frozen=True)
class _Plan:
    """What this run may execute — resolved once per call, before any target."""
    cats: FrozenSet[str]                         # categories the operator ticked
    gate: bool                                   # offensive gate (intrusive opt-in)
    db: Dict[str, FrozenSet[str]]                # nmap's script.db; {} -> selector fallback
    never: FrozenSet[str]                        # categories no script may carry
    host_terms: Tuple[str, ...] = ()             # non-curated selection, offered per service
    run_terms: Tuple[str, ...] = ()              # run-level selection: one call per run
    refused: Tuple[str, ...] = ()                # ticked, but not allowed to run

    @property
    def curated_on(self) -> bool:
        return bool(self.cats & CURATED_NSE_CATEGORIES)


@register
class NseEnum(Module):
    manifest = Manifest(
        name="red.nse_enum", category="red",
        title="NSE deep enumeration",
        description="Service-type -> curated Nmap NSE scripts (safe/default/"
                    "discovery/vuln); intrusive gated; scope-locked fail-closed.",
        requires_tools=["nmap"],
        consumes=["service"], provides=["nse_enum"],
        produces=["observation"],
        offensive=False, phase="E3", display="NSE deep enumeration")

    def is_available(self, ctx) -> Tuple[bool, str]:
        # Said here, not only in run(): a follow-up that returns without having looked
        # counts as a host that was checked.
        try:
            if not bool(getattr(ctx.config, "nse_enum_enabled", True)):
                return (False, "nse_enum disabled (nse_enum_enabled=false)")
            if not self._categories(ctx):
                return (False, _NOTHING_SELECTED)
            return (which(_bin(ctx.config)) is not None, "nmap not installed")
        except Exception:  # noqa: BLE001 — never raises
            return (False, "nmap not installed")

    # --- categories for this run -----------------------------------------
    def _categories(self, ctx) -> frozenset:
        """What the run selected, which may be nothing; the default set only when the run
        does not say."""
        cats = getattr(getattr(ctx, "enrichment", None), "nse_categories", None)
        return _DEFAULT_CATEGORIES if cats is None else frozenset(cats)

    # --- script selection (the policy lives here) -------------------------
    def _plan(self, ctx) -> _Plan:
        cats = frozenset(self._categories(ctx))
        gate = _gate_ok(ctx)
        # Gated categories are dropped unless the gate is open.
        permitted = permitted_categories(cats, gate_ok=gate)
        extra = [c for c in permitted if c not in CURATED_NSE_CATEGORIES]
        host_cats = [c for c in extra if c not in _RUN_LEVEL_CATEGORIES]
        run_cats = [c for c in extra if c in _RUN_LEVEL_CATEGORIES]
        external = "external" in permitted
        # A crash-tier or internet category nobody ticked (or the gate refused) is off
        # for EVERY script this run, by whatever route the script was selected.
        never = ((EXTERNAL_NSE_CATEGORIES | CRASH_TIER_NSE_CATEGORIES)
                 - frozenset(permitted))
        try:
            db = dict(script_db() or {})
        except Exception:  # noqa: BLE001 — an unreadable database is "no database"
            db = {}
        # Gate closed: a gated category (intrusive, auth, ...) must not come in through
        # a non-gated one either ("version" alone also selects an intrusive script).
        # The curated catalog keeps its own per-script intrusive flag (select_scripts).
        withheld = frozenset() if gate else ALL_NSE_CATEGORIES - frozenset(
            permitted_categories(ALL_NSE_CATEGORIES, gate_ok=False))
        host_exclude = CRASH_TIER_NSE_CATEGORIES | _RUN_LEVEL_CATEGORIES | withheld
        run_exclude = CRASH_TIER_NSE_CATEGORIES | withheld
        per_host_never = never | _RUN_LEVEL_CATEGORIES | withheld
        # A run-level script acts on whatever answers a broadcast, in scope or not,
        # so the crash tier is never part of it — not even when ticked: a dos /
        # exploit script that cannot be scope-locked does not run from here.
        # Nor is a script that would tell a third party about them.
        run_level_never = EXTERNAL_NSE_CATEGORIES | run_exclude
        if db:
            host_terms = _vetted(
                resolve_scripts(host_cats, db=db, exclude_categories=host_exclude,
                                external=external),
                db, per_host_never) if host_cats else []
            run_terms = _vetted(
                resolve_scripts(run_cats, db=db, exclude_categories=run_exclude),
                db, run_level_never) if run_cats else []
        else:
            # An expression cannot name the scripts, so none that asks third parties.
            host_terms = _expression([c for c in host_cats if c not in EXTERNAL_NSE_CATEGORIES],
                                     host_exclude, per_host_never | EXTERNAL_NSE_CATEGORIES)
            run_terms = _expression(run_cats, run_exclude, run_level_never)
        refused = tuple(sorted(c for c in cats if c not in permitted))
        return _Plan(cats=cats, gate=gate, db=db, never=never,
                     host_terms=tuple(host_terms), run_terms=tuple(run_terms),
                     refused=refused)

    def _curated(self, plan: _Plan, name: str, port: int, cap: int,
                 tls: bool = False) -> Tuple[List[str], bool]:
        """(curated script ids for one service, blocked). `blocked` is True when
        the catalog offered scripts for the service but vetting left none."""
        ids = select_scripts(name, port, plan.cats, gate_ok=plan.gate, tls=tls)[:cap]
        if not ids:
            return [], False
        if plan.db:
            allowed = set(resolve_scripts(ids, db=plan.db))
            kept = _vetted([s for s in ids if s in allowed], plan.db,
                           plan.never | _RUN_LEVEL_CATEGORIES)
        else:
            kept = [s for s in ids if _safe_id(s)]     # the fixed catalog; nothing to vet against
        return kept, not kept

    @staticmethod
    def _withheld(plan: _Plan, name: str, port: int) -> List[str]:
        """The curated scripts only a closed gate keeps from running on this service."""
        if plan.gate:
            return []
        runs = select_scripts(name, port, plan.cats, gate_ok=False)
        return [s for s in select_scripts(name, port, plan.cats, gate_ok=True)
                if s not in runs]

    @staticmethod
    def _undone(plan: _Plan, name: str, port: int, runs: List[str]) -> Dict[str, Tuple[str, str]]:
        """The vulnerability checks the ticked categories ask for on this service that are
        not among the scripts it `runs`, each with what became of it (_WITHHELD ...)."""
        allowed = select_scripts(name, port, plan.cats, gate_ok=plan.gate)
        return {s: _LEFT_OUT if s in allowed else _WITHHELD
                for s in select_scripts(name, port, plan.cats, gate_ok=True)
                if script_is_vuln(s) and s not in runs}

    # --- target resolution (scope-locked) --------------------------------
    def _targets(self, ctx, mine: Optional[set] = None) -> List[Tuple[str, Optional[int], str]]:
        trig = getattr(ctx, "trigger", None)
        kb = getattr(ctx, "kb", None)
        if mine is None:
            mine = self._local_ips()
        out: List[Tuple[str, Optional[int], str]] = []
        seen = set()

        def add(host: str, port, name: str) -> None:
            if self._drop_target(host, port, name, mine):
                return
            k = (host, str(port))
            if k in seen:
                return
            seen.add(k)
            out.append((host, port, name))

        if trig:
            # scope-lock already gated this task against the launch target.
            trig = trig if isinstance(trig, dict) else {}
            port = trig.get("port")
            opts = trig.get("options") or {}
            name = str(opts.get("service", "") or "") if isinstance(opts, dict) else ""
            host = (ctx.target or "").strip()
            if not host:
                return []
            facts = []
            if kb is not None:
                try:
                    facts = list(kb.get_facts("service", host=host))
                except Exception:  # noqa: BLE001 — a KB hiccup costs the batch, not the task
                    facts = []
            here = [f.attributes for f in facts
                    if port not in (None, "") and str(f.attributes.get("port", "")) == str(port)]
            tcp = [a for a in here if a.get("proto") != "udp"]
            if not name and tcp:                      # resolve the service name from the KB
                name = str(tcp[0].get("name", "") or "")
            if tcp or not here:
                add(host, port, name)
            # Batch: every other service the KB already knows on this SAME host rides
            # along in the one nmap call. The host is the one the trigger guardrails
            # just admitted, and each service passes the same checks as a step run.
            for f in facts:
                a = f.attributes
                if str(a.get("host", "") or "") != host or a.get("proto") == "udp" \
                        or not self._host_allowed(ctx, host, a):
                    continue
                add(host, a.get("port"), str(a.get("name", "") or ""))
            return out

        if kb is not None:
            for f in kb.get_facts("service"):
                a = f.attributes
                host = str(a.get("host", "") or "")
                port = a.get("port")
                if not host or a.get("proto") == "udp":
                    continue
                if not self._host_allowed(ctx, host, a):
                    continue
                add(host, port, str(a.get("name", "") or ""))
        return out

    _EPHEMERAL_FLOOR = 32768          # Linux default ip_local_port_range floor

    @staticmethod
    def _local_ips() -> set:
        """The appliance's own addresses. Fail-open, as before: a detection miss
        must never drop real hosts."""
        try:
            from core.scope import local_ips
            return set(local_ips() or ())
        except Exception:  # noqa: BLE001
            return set()

    def _drop_target(self, host: str, port, name: str, mine: Optional[set] = None) -> bool:
        """True if (host, port, name) must NOT be NSE-enumerated:
        - host is the appliance itself (never enumerate our own sockets), or
        - an UNNAMED ephemeral port (>= 32768): a transient client socket with no
          service name maps to no curated scripts, so only noisy host-level category
          scripts (dns-brute/dns-blacklist) would run. A NAMED high port (e.g. Plex
          32400) still carries a name and is kept, so no real service is dropped.
        `mine` is the appliance's address set when the caller already has it."""
        if mine is None:
            mine = self._local_ips()
        if host in mine:
            return True
        if not (name or "").strip():
            try:
                if port is not None and int(port) >= self._EPHEMERAL_FLOOR:
                    return True
            except (TypeError, ValueError):
                pass
        return False

    def _host_allowed(self, ctx, host: str, attrs: dict) -> bool:
        from core.triggers import scope_lock_ok
        ok, _ = scope_lock_ok(host, (ctx.target or "").strip())
        return ok or bool(attrs.get("in_scope"))

    def _group(self, ctx, targets) -> Dict[str, Dict[int, str]]:
        """host -> {port: service name}, in first-seen host order. A target nmap
        could not be given safely (no usable port, a host that is not an address
        or a hostname) is left out: nmap never runs without an explicit -p list."""
        groups: Dict[str, Dict[int, str]] = {}
        for host, port, name in targets:
            n = _port_num(port)
            if n is None or not _safe_host(host):
                ctx.log.debug("nse_enum: not enumerable, skipped: %r port %r", host, port)
                continue
            ports = groups.setdefault(host, {})
            if not ports.get(n):
                ports[n] = name or ""
        return groups

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        try:
            self._run(ctx)
        except Exception as e:  # noqa: BLE001 — a plugin's run() never raises
            self._crashed(ctx, e)

    def _run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        if not bool(getattr(cfg, "nse_enum_enabled", True)):
            if not triggered:
                self._skip(ctx, "nse_enum disabled (nse_enum_enabled=false)")
            return
        if which(_bin(cfg)) is None:
            if not triggered:
                self._skip(ctx, "nmap not installed")
            return

        plan = self._plan(ctx)
        self._log_plan(ctx, plan)
        if not (plan.curated_on or plan.host_terms or plan.run_terms):
            # FAIL CLOSED. Nothing the run selected may execute (no category or only
            # forbidden or gated ones ticked, or nothing left after vetting): nmap is not
            # started — in particular never with an empty or unrestricted selector.
            self._skip(ctx, _NOTHING_SELECTED if not plan.cats else
                       "no permitted NSE script for the selected categories ("
                       + ", ".join(sorted(plan.cats)) + ")"
                       + ("; not allowed to run: " + ", ".join(plan.refused)
                          if plan.refused else ""))
            return

        targets = self._targets(ctx, self._local_ips())
        if not targets:
            if not triggered:
                self._skip(ctx, "no in-scope service to enumerate")
            return
        groups = self._group(ctx, targets)

        max_targets = _cfg_int(cfg, "nse_max_targets", 200)
        max_scripts = _cfg_int(cfg, "nse_max_scripts", 20)
        offered = self._offered(ctx)
        secured, small = self._known(ctx, groups)
        light = replace(plan, gate=False, host_terms=())
        spared: List[str] = []

        # Plan the work: per host, the services that still have scripts to be offered.
        work: List[Tuple[str, Dict[int, List[str]], Dict[str, List[int]]]] = []
        applicable = blocked = 0
        withheld = set() if plan.gate else set(plan.refused)
        undone: Dict[str, Tuple[str, str]] = {}
        for host, ports in groups.items():
            pending: Dict[int, List[str]] = {}
            askers: Dict[str, List[int]] = {}    # curated script -> services that selected it
            for port in sorted(ports):
                tls = (host, port) in secured
                curated, was_blocked = self._curated(plan, ports[port], port, max_scripts, tls)
                wanted = curated + [t for t in plan.host_terms if t not in curated]
                withheld.update(self._withheld(plan, ports[port], port))
                undone.update(self._undone(plan, ports[port], port, curated))
                if host in small:
                    everything = set(wanted)
                    wanted = curated = self._curated(light, ports[port], port, max_scripts,
                                                     tls)[0]
                    if everything - set(wanted):
                        spared.append(_service_name(host, port))
                for sid in curated:
                    askers.setdefault(sid, []).append(port)
                if not wanted:
                    blocked += int(was_blocked)
                    continue                 # no script maps to this service: a no-op
                applicable += 1
                done = offered.get((host, port), ())
                missing = [t for t in wanted if t not in done]
                if missing:
                    pending[port] = missing
            if pending:
                work.append((host, pending, askers))

        # The run-level scripts need one nmap call to ride in; if no service has
        # anything left to run, the first in-scope service carries them.
        carry = list(plan.run_terms) if not ctx.store.get(_KEY_RUN_LEVEL) else []
        if carry and not work:
            for host, ports in groups.items():
                work.append((host, {min(ports): []}, {}))
                break

        if spared:
            self._spare(ctx, spared)
        if blocked:
            self._skip(ctx, "NSE scripts were selected for one or more in-scope services, "
                            "but none of them is both present in nmap's script database "
                            "and allowed to run")
        if work or applicable or triggered:  # otherwise the step reports itself as skipped
            self._refused(ctx, withheld - set(undone))
            for sid, (what, tag) in sorted(undone.items()):
                if self._once(ctx, "undone:" + sid):
                    self._no_answer(ctx, self._run_target(ctx), sid, what, tag)
        if not work:
            if not applicable and not blocked and not triggered:
                self._skip(ctx, "no NSE script applies to the in-scope services"
                           + (" (not authorized: " + ", ".join(sorted(withheld)) + ")"
                              if withheld else ""))
            else:
                ctx.log.debug("nse_enum: nothing left to enumerate (%d service(s) "
                              "already covered this run)", applicable)
            return

        calls = [call for host, pending, askers in work
                 for call in self._calls(host, pending, askers)]
        if carry and all(call[4] for call in calls):      # they must not be forced as well
            host, ports = calls[0][:2]
            calls.append((host, ports[:1], {ports[0]: []}, {}, False))
        stop = getattr(ctx, "should_stop", None) or (lambda: False)
        used = self._used(ctx)
        n_findings = n_calls = n_services = 0
        hosts = set()
        stopped = False
        left_out: List[str] = []             # due, but the budget or the operator said stop
        for host, ports, pending, askers, forced in calls:
            stopped = stopped or bool(stop())
            # The budget counts services: a second call about one of them costs nothing.
            new = [p for p in ports if (host, p) not in offered]
            late = set(ports if stopped else new[max(0, max_targets - used):])
            left_out += [name for p in sorted(late)
                         if (name := _service_name(host, p)) not in left_out]
            ports = [p for p in ports if p not in late]
            if not ports:
                continue
            terms = list(dict.fromkeys(t for p in ports for t in pending[p]))
            if carry and not forced:
                terms += [t for t in carry if t not in terms]
                carry = []
                ctx.store.set(_KEY_RUN_LEVEL, True)
            # Recorded BEFORE the call: a (host, port, script) is attempted once per
            # run whatever the outcome, so a host that keeps failing cannot be retried
            # by every later trigger for one of its ports.
            used += len(set(new) - late)
            ctx.store.set(_KEY_USED, used)
            for p in ports:
                offered.setdefault((host, p), set()).update(terms)
            n_calls += 1
            n_services += len(set(new) - late)
            hosts.add(host)
            due = {sid: here for sid, at in askers.items()
                   if (here := [p for p in at if p in ports and sid in pending[p]])}
            try:
                n_findings += self._scan(ctx, host, ports, terms, due, forced)
            except Exception as e:  # noqa: BLE001 — one host never costs another
                self._failed(ctx, host, str(e), Severity.LOW)

        if left_out:
            self._cut_short(ctx, left_out, stopped, max_targets)
        if n_calls:
            ctx.log.info("nse_enum: %d service(s) on %d host(s) in %d nmap run(s) -> "
                         "%d finding(s)", n_services, len(hosts), n_calls, n_findings)

    @staticmethod
    def _calls(host: str, pending: Dict[int, List[str]],
               askers: Dict[str, List[int]]) -> List[tuple]:
        """The nmap calls for one host: (host, ports, port -> terms, askers, forced). Forced
        scripts run on every port of their call, so ports share one only if they need the
        same ones."""
        force = {p: [t for t in terms if p in askers.get(t, ()) and must_be_forced(t, p)]
                 for p, terms in pending.items()}
        looked_up = {p: [t for t in terms if t in _NEEDS_VERSION and t not in force[p]]
                     for p, terms in pending.items()}
        plain = {p: [t for t in terms if t not in force[p] and t not in looked_up[p]]
                 for p, terms in pending.items()}
        # (a port without any terms carries the run-level scripts)
        parts = [([p for p in sorted(pending) if plain[p] or not pending[p]], plain, False)]
        parts.append(([p for p in sorted(pending) if looked_up[p]], looked_up, False))
        kinds: Dict[Tuple[str, ...], List[int]] = {}
        for p in sorted(pending):
            if force[p]:
                kinds.setdefault(tuple(sorted(force[p])), []).append(p)
        parts += [(ports, force, True) for ports in kinds.values()]
        return [(host, ports[i:i + _MAX_PORTS_PER_CALL], terms, askers, forced)
                for ports, terms, forced in parts
                for i in range(0, len(ports), _MAX_PORTS_PER_CALL)]

    def _known(self, ctx, hosts: Iterable[str]) -> Tuple[set, set]:
        """({(host, port) that speak TLS}, {hosts to be treated gently})."""
        try:
            services = [s for s in known_services(ctx) if s.host in hosts]
        except Exception as e:  # noqa: BLE001 — costs the extras, not the scripts
            log.warning("nse_enum: could not read the known services: %s", e)
            services = []
        spare = not getattr(ctx.config, "nmap_full_sweep_small_devices", False)
        return ({(s.host, s.port) for s in services if s.tls},
                {s.host for s in services if s.fragile and spare})

    def _scan(self, ctx, host: str, ports: List[int], terms: List[str],
              askers: Dict[str, List[int]], forced: bool = False) -> int:
        """One nmap call for one host; returns the findings it produced. `askers`: curated
        script -> the `ports` it is due on. `forced`: nmap would not start these scripts on
        these ports by itself. Reports a call that failed or was cut short instead of passing
        it off as 'nothing found'."""
        cfg = ctx.config
        selector = _selector(terms)
        if not selector:
            return 0                  # belt and braces: never nmap without a selection
        if len(selector) > _MAX_SELECTOR_CHARS:
            self._failed(ctx, host, "the script selection is too large for one nmap "
                                    f"argument ({len(selector)} characters); nmap was not started")
            return 0
        if forced:
            selector = "+" + selector.replace(",", ",+")
        script_t, host_t, wall = _timeouts(cfg, len(ports))
        versions = bool(_NEEDS_VERSION & set(terms))
        hold = getattr(ctx, "hold", None)
        args = build_args(cfg, host, ports, selector, script_t, host_t,
                          held=bool(hold and hold.mac(host)), versions=versions)
        ctx.log.info("nse_enum: %s port(s) %s — %d script term(s), script-timeout %ds, "
                     "host-timeout %ds", host, ",".join(str(p) for p in ports),
                     selector.count(",") + 1, script_t, host_t)
        rc, xml, err = _call(args, wall)
        meta = _meta(xml)
        n = (self._emit(ctx, host, xml, meta, ports, askers,
                        only=frozenset(terms) if versions else None)
             + self._emit_prescan(ctx, meta.prescan))
        where = "port(s) " + ",".join(str(p) for p in ports)
        if rc == _RC_TIMEOUT:
            self._not_done(ctx, host, "NSE enumeration incomplete",
                           f"nmap did not finish within {wall}s on {host} and was stopped; "
                           f"the NSE results for {where} are missing.", "timeout",
                           evidence=f"subprocess_timeout={wall}s; host_timeout={host_t}s; "
                                    f"script_timeout={script_t}s")
        elif rc != 0:
            self._failed(ctx, host, f"nmap exited with status {rc}" + (f": {err}" if err else ""))
        elif not meta.parsed:
            self._failed(ctx, host, "nmap returned no parseable XML")
        elif meta.timed_out:
            self._not_done(ctx, host, "NSE enumeration incomplete",
                           f"nmap gave up on {host} after its {host_t}s --host-timeout; the "
                           f"NSE results for {where} are missing. Raise nse_timeout_seconds "
                           "(SENTINEL_NSE_TIMEOUT) for slow hosts.", "timeout",
                           evidence=f"host_timeout={host_t}s; script_timeout={script_t}s")
        elif not meta.hosts:
            self._failed(ctx, host, "nmap returned no record for the host (it could not "
                                    "be resolved or scanned)")
        else:
            self._silent(ctx, host, meta, {sid: askers[sid] for sid in askers if sid in terms},
                         script_t)
        return n

    def _silent(self, ctx, host: str, meta: _Meta, askers: Dict[str, List[int]],
                script_t: int) -> None:
        """nmap finished, so every vulnerability script that finished has stated its verdict
        (_SHOW_VERDICTS). One that left no record did not: say so."""
        for sid, at in askers.items():
            if not script_is_vuln(sid) or (None, sid) in meta.records:
                continue
            silent = [p for p in at if (p, sid) not in meta.records]
            still_open = [p for p in silent if p in meta.open_ports]
            if still_open and sid.startswith("smb") and not _SMB_PORTS & meta.open_ports:
                self._no_answer(ctx, host, sid, f"cannot look at "
                                f"{_service_names(host, still_open)}: nmap's SMB scripts only "
                                "try ports 445 and 139", "unavailable")
            elif still_open:
                self._no_answer(ctx, host, sid, f"gave no answer on "
                                f"{_service_names(host, still_open)} within its {script_t}s limit "
                                "(--script-timeout)", "timeout")
            elif silent:
                self._no_answer(ctx, host, sid, f"could not run on "
                                f"{_service_names(host, silent)}: no longer open when nmap got "
                                "there", "unreachable")

    def _emit(self, ctx, host: str, xml: str, meta: _Meta, ports: List[int],
              askers: Dict[str, List[int]], only: Optional[FrozenSet[str]] = None) -> int:
        """Script results -> observation facts + findings. A HOST-level result makes one
        finding without a port: an SMB hole is one hole, whether Windows was reached on 139,
        on 445 or on both. A script that found nothing (it returned false, or its text says
        so) leaves no finding and no fact. `only`: -sV also starts nmap's own version scripts;
        what they say is recon's business."""
        n = 0
        for r in parse_nmap_xml(xml):
            sid = r.script_id
            if not sid or (only is not None and sid not in only):
                continue
            at = [r.port] if r.port is not None else (askers.get(sid) or ports)
            vuln = script_is_vuln(sid)
            verdicts = _verdicts(r.output)
            given = any(v.given for v in verdicts)
            declined = (r.port, sid) in meta.declined
            crashed = r.output.startswith(_SCRIPT_CRASHED)
            if vuln and (crashed or (declined and r.output not in ("", "false"))):
                self._no_answer(ctx, host, sid,
                                f"crashed on {_service_names(host, at)}" if crashed else
                                f"gave up on {_service_names(host, at)} ({r.output[:200]})",
                                "error", evidence=f"nmap --script {sid}: {r.output[:200]}")
                continue
            if vuln and verdicts and not given:           # "UNKNOWN (unable to test)"
                self._no_answer(ctx, host, sid,
                                f"could not test {_service_names(host, at)}", "error")
                continue
            if given:
                self._answered(ctx, sid, host, at)
            if declined or _says_nothing(sid, r.output):
                ctx.log.debug("nse_enum: %s: %s found nothing: %r", host, sid, r.output[:120])
                continue
            self._fact(ctx, {"host": host, "port": r.port, "type": "nse_script",
                             "script": sid, "hash": f"{host}:{r.port}:{sid}"}, 0.6)
            if self._dup(ctx, host, r.port, sid):
                continue
            bad = [v for v in verdicts if v.bad]
            if bad:
                kind, (severity, title, tags) = "nse_vuln", self._judge(ctx, bad, r.port)
            else:
                # (a vulnerability script that gives no verdict is worth a look, not more)
                kind, severity = (("nse_vuln", Severity.LOW) if vuln
                                  else ("nse_info", Severity.INFO))
                title = f"NSE {sid} on {_service_name(host, r.port)}"
                tags = ["vuln"] if vuln else []
            ctx.store.add_finding(
                module=self.manifest.name, type=kind, severity=severity, target=host,
                title=title, detail=(r.output or "")[:1500], evidence=f"nmap --script {sid}",
                tags=["nse", sid, *tags]
                     + ([f"port:{r.port}"] if r.port is not None else []))
            n += 1
        return n

    @staticmethod
    def _answered(ctx, sid: str, host: str, ports: Iterable[int]) -> None:
        """Keep on record that a script gave its verdict there, whatever it was: only that
        tells "no longer vulnerable" from "did not run" in the next comparison."""
        record = ctx.store.annotation("nse") or {}
        hosts = record.setdefault("verdicts", {}).setdefault(sid, {})
        hosts[host] = sorted({*hosts.get(host, ()), *ports})
        ctx.store.annotate("nse", record)

    @staticmethod
    def _judge(ctx, bad: List[_Verdict], port: Optional[int]) -> Tuple[Severity, str, List[str]]:
        """(severity, title, tags) for what one script calls vulnerable, the worst first."""
        ratings: Dict[str, str] = {}
        exploited = set()
        try:
            db = open_db(db_path_for(ctx.config))
            if db is not None:
                with db:
                    for cve in {c for v in bad for c in v.cves}:
                        info = db.cve_info(cve)
                        ratings[cve] = str(info["cvss_severity"] or "").lower() if info else ""
                        exploited |= {cve} if db.kev_for(cve) else set()
        except Exception as e:  # noqa: BLE001 — the script's own word is enough
            log.warning("nse_enum: no lookup in the vulnerability database: %s", e)
        ranked = sorted(((_level(v, [ratings.get(c, "") for c in v.cves],
                                 bool(exploited & set(v.cves))), v) for v in bad),
                        key=lambda pair: -pair[0])
        level, worst = ranked[0]
        title = (("Likely: " if worst.state.startswith("LIKELY") else "") + worst.name[:150]
                 + (f", and {len(bad) - 1} more" if len(bad) > 1 else "")
                 + (f" ({port}/tcp)" if port is not None else ""))
        cves = list(dict.fromkeys(c for _, v in ranked for c in v.cves))
        return (_LEVELS[level], title,
                ["vuln"] + (["kev"] if exploited else []) + [f"cve:{c}" for c in cves])

    def _emit_prescan(self, ctx, results) -> int:
        """Run-level (pre-scan) script output — what the ``broadcast`` category
        produces. It belongs to no host, so it is reported once against the run."""
        if not results:
            return 0
        target = self._run_target(ctx)
        n = 0
        for sid, output in results:
            self._fact(ctx, {"type": "nse_script", "script": sid, "target": target,
                             "hash": f"{target}::{sid}"}, 0.6)
            if self._dup(ctx, target, None, sid):
                continue
            ctx.store.add_finding(
                module=self.manifest.name, type="nse_info", severity=Severity.INFO,
                target=target, title=f"NSE {sid} (network)",
                detail=(output or "")[:1500], evidence=f"nmap --script {sid}",
                tags=["nse", sid, "prescan"])
            n += 1
        return n

    # --- helpers ----------------------------------------------------------
    def _spare(self, ctx, services: List[str]) -> None:
        """One note for the run on the small devices that got the light scripts only,
        updated as the follow-ups reach more of them. As a "skipped" note with their
        address:port pairs it also keeps core.baseline from reading "gone" into it."""
        known, note = ctx.store.get(_KEY_SPARED) or ([], None)
        known = known + [s for s in services if s not in known]
        hosts = {s.rpartition(":")[0] for s in known}
        text = {
            "title": f"Only light NSE scripts ran on {len(hosts)} small device(s)",
            "detail": "Microcontrollers (ESP, Tuya and the like) have room for a handful of "
                      "connections, so page searches and intrusive scripts were left out. "
                      'Switch on "Full port sweep on small devices" to run everything.',
            "evidence": ", ".join(known[:_MAX_NAMED]) + (", ..." if len(known) > _MAX_NAMED
                                                         else "")}
        if note is None:
            note = ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=self._run_target(ctx), tags=["nse", "skipped", "small-devices"], **text)
        for key, value in text.items():
            setattr(note, key, value)
        ctx.store.set(_KEY_SPARED, (known, note))

    def _offered(self, ctx) -> dict:
        offered = ctx.store.get(_KEY_OFFERED)
        if not isinstance(offered, dict):
            offered = {}
            ctx.store.set(_KEY_OFFERED, offered)
        return offered

    def _used(self, ctx) -> int:
        try:
            return max(0, int(ctx.store.get(_KEY_USED, 0) or 0))
        except (TypeError, ValueError):
            return 0

    def _once(self, ctx, key: str) -> bool:
        """True the first time `key` is seen this run. A run-level note is made
        once, not once per triggered task."""
        seen = ctx.store.get(_KEY_NOTES)
        if not isinstance(seen, set):
            seen = set()
            ctx.store.set(_KEY_NOTES, seen)
        if key in seen:
            return False
        seen.add(key)
        return True

    def _log_plan(self, ctx, plan: _Plan) -> None:
        if not self._once(ctx, "plan"):
            return
        if plan.refused:
            ctx.log.info("nse_enum: categories selected but not run: %s",
                         ", ".join(plan.refused))
        if not plan.db:
            ctx.log.info("nse_enum: nmap script database not found — selecting by a "
                         "category expression; curated scripts cannot be vetted")

    def _fact(self, ctx, attrs, conf) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            kb.add_fact("observation", {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=self.manifest.name, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    def _dup(self, ctx, host, port, script_id) -> bool:
        for f in ctx.store.findings():
            if (f.target == host and script_id in (f.tags or [])
                    and (port in (None, "") or f"port:{port}" in (f.tags or []))):
                return True
        return False

    def _run_target(self, ctx) -> str:
        """The RUN's target — for a triggered task ``ctx.target`` is one host."""
        run = getattr(getattr(ctx, "store", None), "run", None)
        return getattr(run, "target", "") or getattr(ctx, "target", "") or "(none)"

    def _skip(self, ctx, reason: str) -> None:
        if not self._once(ctx, "skip:" + reason):
            return
        ctx.log.info("nse_enum: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=self._run_target(ctx), title="NSE enumeration skipped",
            detail=f"skipped: {reason}", tags=["nse", "skipped"])

    def _refused(self, ctx, names: Iterable[str]) -> None:
        """Say once what the closed gate withheld: a script that did not run has not
        cleared anything."""
        new = [n for n in sorted(names) if self._once(ctx, "refused:" + n)]
        if not new:
            return
        ctx.log.info("nse_enum: not authorized, not run: %s", ", ".join(new))
        ctx.store.add_finding(
            module=self.manifest.name, type="refused", severity=Severity.INFO,
            target=self._run_target(ctx), title="Intrusive NSE scripts refused",
            detail=f"refused (not authorized): {_GATE_CLOSED}. These NSE scripts and "
                   "categories did not run, so nothing is known about what they check: "
                   + ", ".join(new),
            tags=["nse", "refused"])

    def _cut_short(self, ctx, services: List[str], stopped: bool, budget: int) -> None:
        """Services that were due and never handed to nmap, by name: recorded against the
        run, or against the host when a triggered task (about one host) was cut. The store
        drops an exact repeat, so asking again adds nothing unless more was left out."""
        target = (getattr(ctx, "target", "") if getattr(ctx, "trigger", None) else "") \
            or self._run_target(ctx)
        title, tag, why = (
            ("NSE enumeration stopped", "stop", "the run was stopped")
            if stopped else
            ("NSE enumeration budget reached", "budget",
             f"the per-run service budget (nse_max_targets={budget}) is used up. Raise it "
             "(SENTINEL_NSE_MAX_TARGETS) to cover them"))
        self._not_done(ctx, target, title,
                       f"{len(services)} in-scope service(s) not enumerated: {why}. No "
                       "result for them does not mean there is nothing to find.", tag,
                       evidence=", ".join(services[:_MAX_NAMED])
                                + (", ..." if len(services) > _MAX_NAMED else ""))

    def _no_answer(self, ctx, target: str, sid: str, what: str, tag: str, *,
                   evidence: str = "") -> None:
        """A vulnerability check the run asked for did not give one, whatever the reason."""
        self._not_done(ctx, target, "NSE vulnerability check not done",
                       f"{sid} {what}. Whether the vulnerability is there is not known.", tag,
                       evidence=evidence)

    def _failed(self, ctx, host: str, reason: str, severity=Severity.INFO) -> None:
        """nmap did not deliver for this host. (LOW is kept for the one case that was
        already reported before v5: an unexpected error.)"""
        self._not_done(ctx, host, "NSE enumeration failed", reason, "error",
                       severity=severity)

    def _not_done(self, ctx, target: str, title: str, detail: str, tag: str, *,
                  evidence: str = "", severity=Severity.INFO) -> None:
        """Record a check that was due and did not happen, always as a ``module_error``:
        the one type change detection takes as "not checked", so that a vulnerability
        found last time is not reported as gone. INFO, because it says nothing about the
        target's security and must not move its risk grade."""
        ctx.log.warning("nse_enum: %s: %s", target, detail)
        ctx.store.add_finding(
            module=self.manifest.name, type="module_error", severity=severity,
            target=target, title=title, detail=str(detail)[:600], evidence=evidence,
            tags=["nse", tag])

    def _crashed(self, ctx, exc: Exception) -> None:
        try:
            log.error("nse_enum: unexpected error: %s", exc)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error",
                severity=Severity.LOW, target=self._run_target(ctx),
                title="NSE enumeration failed",
                detail=str(exc)[:600], tags=["nse", "error"])
        except Exception:  # noqa: BLE001 — nothing left to report with
            pass
