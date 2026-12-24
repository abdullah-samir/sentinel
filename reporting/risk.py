# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Risk scoring and letter grading for Sentinel reports.

Generic over the run schema: it works from finding severities and types alone, so
it applies to recon, capture, ML, or any future module. The scoring formula is
exposed as FORMULA_TEXT and printed in the report footer so a grade is always
defensible.

What a grade means (Scan Engine v5):

* a HOST is graded from its own security findings;
* a RUN is graded by its worst host (:func:`grade_run`), never by adding hosts up:
  a bigger network is not a worse network;
* a host nobody scanned has no grade (:data:`NOT_GRADED`), because "nothing was
  found" and "nobody looked" are different statements. One that was scanned only in
  part is graded on the problems found there, and gets no letter when there are none;
* nearby Wi-Fi networks and the engine's own notes (skips, change notes, discovery
  notes) are never graded (:func:`finding_class`).
"""
from __future__ import annotations

import ipaddress
import re
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from core.device_kinds import radio_owner
from core.device_match import addresses_by_mac
from core.findings import finding_tags as _tags
from core.findings import finding_class, is_chain_finding, severity_counts  # noqa: F401
from core.schema import run_bounds

# Per-finding severity weights (higher = worse).
SEVERITY_WEIGHT: Dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 4,
    "high": 8,
    "critical": 16,
}

# (letter, inclusive lower bound on score). Ascending and monotonic: a higher
# score never earns a better grade.
GRADE_BANDS: List[Tuple[str, int]] = [
    ("A", 0),    # 0        -> A  (clean, or info-only)
    ("B", 1),    # 1-3      -> B
    ("C", 4),    # 4-7      -> C
    ("D", 8),    # 8-15     -> D
    ("F", 16),   # 16+      -> F
]

# How much REPEATS of one severity can add up to. Without a ceiling the grade
# measures how many findings a module likes to emit: 43 low IDS alerts scored 43 and
# read as F. With it, low findings alone stop at B and medium ones at D; an F needs a
# critical, two highs, or a high plus more than one medium.
REPEAT_CAP: Dict[str, int] = {"low": 3, "medium": 8}

# Shown where a letter would be when there is nothing to grade.
NOT_GRADED = "\u2013"

FORMULA_TEXT = (
    "Risk score = sum of a host's finding weights "
    "(info=0, low=1, medium=4, high=8, critical=16). Repeats are capped: low findings "
    "add at most 3 points and medium ones at most 8; one CVE, or one kind of exposed "
    "service on several ports, counts once per host. "
    "Grade by score: A=0, B=1-3, C=4-7, D=8-15, F>=16. The overall grade is that of the "
    "worst host in the scanned network. A host that was not scanned gets no grade, and "
    "neither do findings about it; a partly scanned host is graded on the problems found. "
    "Nearby Wi-Fi networks and scan notes are never graded."
)


# How somebody else's access point is configured, as opposed to an attack seen on air.
NEARBY_WIFI_TYPES = frozenset({"wifi_open", "wifi_wep", "wifi_wps", "open_wifi"})


def cve_of(f) -> str:
    """The CVE a finding is about (its ``cve:`` tag), uppercased, or ""."""
    for t in _tags(f):
        if t.startswith("cve:"):
            return t[4:].strip().upper()
    return ""


def finding_weight(severity) -> int:
    """Weight for a severity (Severity enum or string); unknown -> 0."""
    return SEVERITY_WEIGHT.get(str(severity).strip().lower(), 0)


def score(findings: Iterable) -> int:
    """Risk score of one host's findings: the weights, with repeats capped (see
    :data:`REPEAT_CAP`), one CVE counted once, and one kind of exposed service counted
    once however many ports it uses (SMB answers on 139 AND 445). Each item may be a
    finding dict or a bare severity string. Notices, change notes and Wi-Fi environment
    findings weigh nothing."""
    totals: Dict[str, int] = {}
    worst_by_cve: Dict[tuple, str] = {}
    exposures = set()
    for f in findings:
        if not isinstance(f, dict):
            sev = str(f).strip().lower()
        else:
            if finding_class(f) != "security" and not f.get("_own_wifi"):
                continue
            sev = str(f.get("severity", "")).strip().lower()
            cve = cve_of(f)
            if cve:
                # matched, verified and "public exploit" are three findings about ONE
                # vulnerability: keep the worst.
                key = (str(f.get("target", "")), cve)
                if finding_weight(sev) >= finding_weight(worst_by_cve.get(key, "info")):
                    worst_by_cve[key] = sev
                continue
            if f.get("type") == "open_service" and f.get("detail"):
                key = (str(f.get("target", "")), sev, str(f["detail"]))
                if key in exposures:
                    continue
                exposures.add(key)
        totals[sev] = totals.get(sev, 0) + finding_weight(sev)
    for sev in worst_by_cve.values():
        totals[sev] = totals.get(sev, 0) + finding_weight(sev)
    return sum(min(n, REPEAT_CAP.get(sev, n)) for sev, n in totals.items())


def grade_for_score(s: int) -> str:
    """Letter grade for a numeric score via the monotonic GRADE_BANDS."""
    grade = "A"
    for letter, lower in GRADE_BANDS:
        if s >= lower:
            grade = letter
    return grade


def grade_for_findings(findings: Iterable) -> str:
    return grade_for_score(score(findings))


# --------------------------------------------------------------------------- #
# P5 risk overlay (documented + defensible). The BASE formula above is unchanged
# and chain findings are EXCLUDED from its sum; their effect on the grade comes
# ONLY through this overlay, so risk is never double-counted. A result with no
# KEV-backed and no chain findings grades byte-identically to the base.
# --------------------------------------------------------------------------- #
_GRADE_ORDER = ["A", "B", "C", "D", "F"]          # best -> worst

OVERLAY_TEXT = (
    "Risk overlay: a host with any KEV-listed finding is floored at D (never "
    "A/B/C); a host with any high/critical attack-chain finding is bumped one "
    "grade worse (capped at F). Chain findings are excluded from the base score."
)


def is_kev_finding(f) -> bool:
    tags = set(map(str, _list(f.get("tags")))) if isinstance(f, dict) else set()
    # The hole in a client program says nothing about the service of that name.
    return bool({"kev", "kev-backed"} & tags) and "client-only" not in tags


def base_findings(findings: Iterable) -> List:
    """The base-score inputs: every finding EXCEPT chains."""
    return [f for f in findings if not is_chain_finding(f)]


def _worse(grade: str, steps: int = 1) -> str:
    i = _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else 0
    return _GRADE_ORDER[min(i + steps, len(_GRADE_ORDER) - 1)]


def _floor(grade: str, floor: str) -> str:
    """Return the WORSE of grade/floor (a floor can only lower a grade)."""
    gi = _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else 0
    fi = _GRADE_ORDER.index(floor) if floor in _GRADE_ORDER else 0
    return _GRADE_ORDER[max(gi, fi)]


def apply_overlay(base_grade: str, findings: Iterable, *,
                  enabled: bool = True) -> Tuple[str, List[str]]:
    """Apply the KEV/chain overlay to a base grade. Returns (grade, factors).
    With no KEV-backed and no high/critical chain finding (or disabled), the
    grade is returned unchanged and factors is empty. Change notes and notices are
    ignored: "a KEV appeared since the last run" is news about a finding, not one."""
    findings = [f for f in findings if finding_class(f) not in ("change", "notice")]
    if not enabled:
        return base_grade, []
    factors: List[str] = []
    grade = base_grade
    if any(is_kev_finding(f) for f in findings):
        floored = _floor(grade, "D")
        if floored != grade:
            factors.append("KEV-listed exposure → grade floored at D")
        grade = floored
    high_chain = any(is_chain_finding(f)
                     and str(f.get("severity", "")).lower() in ("high", "critical")
                     for f in findings)
    if high_chain:
        bumped = _worse(grade, 1)
        if bumped != grade:
            factors.append("high/critical attack chain → grade bumped one worse")
        else:
            factors.append("high/critical attack chain (already at F)")
        grade = bumped
    return grade, factors


def overlay_grade_for_findings(findings: Iterable, *,
                               enabled: bool = True) -> Tuple[str, List[str]]:
    """Convenience: base grade from non-chain findings, then the overlay."""
    base = grade_for_findings(base_findings(findings))
    return apply_overlay(base, findings, enabled=enabled)


# --------------------------------------------------------------------------- #
# which hosts were assessed, and what grade does the run get?
# --------------------------------------------------------------------------- #
_PASSIVE_SOURCES = frozenset({"passive_intel", "ids_monitor", "kismet", "capture"})
_PASSIVE_MODULES = frozenset({"blue.passive_intel", "blue.ids_monitor",
                              "blue.capture_tshark", "blue.dns_monitor",
                              "blue.kismet_monitor", "blue.device_enrich"})
_SEV_WORDS = ("critical", "high", "medium", "low")


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple, set)) else []


def _ip(value):
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def ip_sort_key(value) -> tuple:
    """Numeric order for addresses (.9 before .10); anything else sorts after."""
    ip = _ip(value)
    return (0, ip.version, int(ip), "") if ip is not None else (1, 0, 0, str(value))


def _is_passive_port(p) -> bool:
    # Recon always records a banner key; the passive modules never do.
    return isinstance(p, dict) and "banner" not in p and "method" not in p


def _active_protocols(asset: dict) -> set:
    """Protocols of the open ports an active scan recorded for this host (as opposed to
    ports merely seen in captured traffic)."""
    ports = [p for p in _list(asset.get("ports")) if isinstance(p, dict)]
    passive = str(_dict(asset.get("extra")).get("observed_by", "")) in _PASSIVE_SOURCES
    if ports:
        return {str(p.get("proto") or "tcp") for p in ports
                if not passive or not _is_passive_port(p)}
    return {"tcp"} if asset.get("open_ports") and not passive else set()


def _is_active_risk(f) -> bool:
    """A real problem found by a module that talks to the host (the ``red`` role). The
    other roles read traffic or match versions, and so does the exploit lookup: that says
    nothing about a scan. The host's own Wi-Fi counts: listening is how that is checked."""
    active = finding_class(f) == "security" and str(f.get("module", "")).startswith("red.") \
        and f.get("type") != "exploit_available"
    return bool(active or f.get("_own_wifi")) and finding_weight(f.get("severity", "")) > 0


def _named_by_recon(run: dict, key: str) -> List[str]:
    """The hosts recon lists under `key`, in address order. ``stats["recon"]`` has those
    of the main scan; a follow-up scan of single hosts only leaves its notice, whose
    evidence reads ``<key>=ip,ip``."""
    out = {str(i) for i in _list(_dict(_dict(run.get("stats")).get("recon")).get(key))}
    for f in _list(run.get("findings")):
        if isinstance(f, dict) and f.get("module") == "red.recon_nmap":
            name, _, hosts = str(f.get("evidence", "")).partition("=")
            if name == key:
                out.update(i for i in hosts.split(",") if i)
    return sorted(out, key=ip_sort_key)


def unswept_hosts(run: dict) -> List[str]:
    """Hosts that were found but gave the port scan no answer at all."""
    return _named_by_recon(run, "not_port_scanned")


def silent_hosts(run: dict) -> List[str]:
    """Hosts that were port-scanned to the end and answered not one TCP probe. Told not to
    ping, nmap calls every address up, so an empty port list from them means "unknown"."""
    return _named_by_recon(run, "no_port_answer")


def cut_short_hosts(run: dict) -> List[str]:
    """Hosts whose port sweep ran out of time before its last port."""
    return _named_by_recon(run, "sweep_timed_out")


def _rescanned(ip: str, recon: dict) -> bool:
    """Did a follow-up scan target this host? One scan may name several hosts."""
    return any(ip in re.split(r"[,\s]+", str(_dict(r).get("target", "")))
               for r in _list(recon.get("rescans")))


def assess_host(ip: str, asset: Optional[dict], findings: List[dict], stats: dict, *,
                unswept: Iterable[str] = (), cut_short: Iterable[str] = (),
                silent: Iterable[str] = (), finished: bool = True) -> Dict[str, str]:
    """Was this host actually scanned? ``{status, label, reason, note, gap}``.

    ``status`` is ``scanned`` | ``partial`` (its port scan stopped part of the way, or a
    single active check found a problem without one) | ``not_scanned``; ``reason`` says
    why it is not ``scanned`` and ``gap`` which kind of hole that is; ``note`` is a remark
    about a scanned host. `unswept`, `cut_short` and `silent` come from
    :func:`unswept_hosts`, :func:`cut_short_hosts` and :func:`silent_hosts`. "Scanned"
    needs a RESULT: a port, or the record recon writes for every host its port scan
    reached. Having been a target is not enough, because a target may not answer."""
    asset = asset or {}
    extra = _dict(asset.get("extra"))
    recon, disc = _dict(stats.get("recon")), _dict(stats.get("discovery"))
    active = _active_protocols(asset)
    tcp = bool(active - {"udp"})
    passive = str(extra.get("observed_by", "")) in _PASSIVE_SOURCES
    rescanned = _rescanned(ip, recon)
    none_swept = str(recon.get("hosts_port_scanned", "")) == "0" \
        and "port_sweep" not in _dict(recon.get("stages"))           # a discovery-only run

    def scanned() -> dict:
        notes = []
        if ip in _list(recon.get("timed_out")):
            notes.append("Service and OS detection ran out of time on this host. Its open "
                         "ports are complete, but versions, OS or script results may be "
                         "missing.")
        elif ip in _list(recon.get("service_detail_failed")):
            notes.append("Service and OS detection failed on this host. Its open ports are "
                         "complete, but what runs on them could not be determined.")
        elif ip in _list(recon.get("versions_only")):
            notes.append("Its services were identified on a second, lighter try, without OS "
                         "detection or scripts.")
        if ip in _list(recon.get("udp_incomplete")):
            notes.append("Its UDP scan did not finish, so UDP services may be missing.")
        since = _dict(recon.get("full_range_from_memory")).get(ip)
        if since:
            notes.append(f"Its full port range was last swept on {str(since)[:10]}. This run "
                         "checked its known ports and the most important ones.")
        return {"status": "scanned", "label": "scanned", "reason": "",
                "note": " ".join(notes), "gap": ""}

    def hole(gap: str, reason: str, partial: bool = False) -> dict:
        partial = partial or any(_is_active_risk(f) for f in findings)
        return {"status": "partial" if partial else "not_scanned",
                "label": "partly scanned" if partial else "not assessed",
                "reason": reason, "note": "", "gap": gap}

    if ip in unswept and not tcp:
        # Its answers to the naming questions (mDNS, NetBIOS) are open UDP ports, not a
        # port scan.
        return hole("not_port_scanned",
                    ("the scan was stopped before any of its ports were checked"
                     if ip in _list(recon.get("not_reached")) else
                     "it was found on the network but did not answer the port scan")
                    + (". Only a UDP service answered, so its other open ports are unknown"
                       if active else ", so its ports are unknown"))
    if not (recon or disc):                # no record of the scan: an older run, or one cut short
        if extra.get("discovery"):
            # Recon saves ports as it goes but writes its findings, and the record of the
            # scan, at the end: ports without findings are not a clean bill of health.
            return hole("unfinished",
                        ("its port scan did not complete" if finished else
                         "the run ended before its port scan was complete")
                        + (", so the ports listed here may not be all of them"
                           if active else ""))
        if active or asset.get("os_guess") or any(
                str(f.get("module", "")) not in _PASSIVE_MODULES for f in findings
                if finding_class(f) == "security"):
            return scanned()
        if asset.get("device_reasoning"):
            return hole("unknown", "no open port was recorded for it, and this run did not "
                        "record whether its port scan reached it")
    if ip in _list(disc.get("unconfirmed")) and not tcp:
        # Told not to ping, nmap calls any address up: its word alone proves nothing here.
        return hole("unconfirmed",
                    "it was overheard on the network but did not answer a direct probe")
    reached = bool(active or (asset.get("device_reasoning") and (rescanned or not none_swept)))
    if reached and (ip in cut_short or ip in _list(recon.get("sweep_timed_out"))):
        return hole("sweep_timed_out", "its port scan ran out of time, so some ports were not "
                    "checked", partial=True)
    if not tcp and (ip in silent or ip in _list(recon.get("no_port_answer"))):
        return hole("no_port_answer", "not one of its TCP ports replied: a firewall drops every "
                    "probe, or the device was asleep. That is unknown, not closed")
    if ip in _list(recon.get("long_sweep_unfinished")):
        return hole("sweep_unfinished", "only its most important ports were checked: the sweep "
                    "of the full range ended before it got there, so its other ports are "
                    "unknown", partial=True)
    if ip in _list(recon.get("long_sweep_no_answer")):
        return hole("sweep_no_answer", "it answered the first, most important ports but not the "
                    "sweep of the full range, so its other ports are unknown", partial=True)
    if reached:
        return scanned()
    if rescanned:
        return hole("no_answer", "it did not answer the port scan that was aimed at it")
    if extra.get("discovery"):
        return hole("discovery_only", "this run looked for live hosts only; no port scan "
                    "covered it") if none_swept else \
            hole("no_result", "no port scan result was recorded for it")
    if passive:
        return hole("never_probed", "it was only seen in network traffic and never probed")
    return hole("never_probed", "no port or service result was recorded for it")


def _mac(value) -> str:
    return str(value or "").strip().lower().replace("-", ":")


def _count_text(findings: List[dict]) -> str:
    n = {s: 0 for s in _SEV_WORDS}
    for f in findings:
        sev = str(f.get("severity", "")).lower()
        if sev in n:
            n[sev] += 1
    parts = [f"{n[s]} {s}" for s in _SEV_WORDS if n[s]]
    total = sum(n.values())
    return (", ".join(parts) + f" finding{'' if total == 1 else 's'}") if parts else ""


def in_words(f: dict) -> str:
    """What is wrong, where there is room for one line. Recon titles a service
    "ms-wbt-server (3389/tcp) open"; what that means is in its detail: "Remote Desktop
    (RDP) exposed"."""
    detail = str(f.get("detail") or "")
    text = (detail if f.get("type") == "open_service" and 0 < len(detail) <= 90
            else str(f.get("title") or ""))
    return " ".join(text.split())


def _worst_kinds(findings: List[dict]) -> str:
    """The two or three problems behind a host's grade, in a few words: anything on the
    known-exploited list, then its most severe findings."""
    weights = [finding_weight(f.get("severity", "")) for f in findings]
    worst = max(weights, default=0)
    picked = [f for f in findings if is_kev_finding(f)]
    picked += [f for f, w in zip(findings, weights) if w and w == worst]
    out: List[str] = []
    for f in picked:
        text = in_words(f)[:90]
        if text and text not in out:
            out.append(text)
    return "; ".join(out[:3]) + ("; …" if len(out) > 3 else "")


def _hosts_of(run: dict) -> Dict[str, dict]:
    return {str(a["ip"]): a for a in _list(run.get("assets")) if isinstance(a, dict)
            and str(a.get("kind", "host") or "host") == "host" and a.get("ip")}


def wifi_owner(run: dict) -> Callable[[dict], str]:
    """``owner(finding)``: the host of this run whose Wi-Fi a finding is about, "" for any
    other finding and for somebody else's network. The report, the map and the inventory all
    ask here. A router's radio rarely has the very address its network port has, so a network
    known to be ours is matched by a neighbouring address too, and else counts for the
    gateway, unless the gateway's own radio was heard: then it is another device, such as a
    repeater. A MAC with several addresses stands for its main one."""
    hosts = _hosts_of(run)
    by_mac = {mac: ips[0] for mac, ips in addresses_by_mac(hosts).items()}
    gateway = str(_dict(_dict(run.get("stats")).get("network")).get("gateway") or "")

    def of_host(mac: str) -> str:
        return by_mac.get(mac) or radio_owner(
            mac, [(ip, m) for m, ip in by_mac.items()], by_mac.values())

    # An access point of ours that belongs to no host may be the gateway's.
    fallback = gateway if gateway in hosts and not any(
        isinstance(a, dict) and a.get("kind") == "wifi_ap"
        and of_host(_mac(a.get("mac") or a.get("ip"))) == gateway
        for a in _list(run.get("assets"))) else ""

    def owner(f: dict) -> str:
        if finding_class(f) != "wireless":
            return ""
        mac = _mac(f.get("target"))
        if mac in by_mac:
            return by_mac[mac]
        if "own_network" not in _list(f.get("tags")):
            return ""
        # An access point of ours, so whichever host it belongs to is one.
        return of_host(mac) or fallback
    return owner


def grade_run(run: dict, *, enabled: bool = True) -> dict:
    """Grade a whole run: every in-scope host, then the worst of them.

    Returns ``{grade, score, reason, host, factors, hosts, outside, ignored}``.
    ``hosts`` maps ip -> ``{asset, findings, grade, score, factors, assessed}`` in
    numeric order; ``outside`` lists addresses beyond the scanned network and
    ``ignored`` broadcast/multicast addresses, neither of which is graded.
    ``grade`` is :data:`NOT_GRADED` when no host was assessed."""
    stats = _dict(run.get("stats"))
    findings = [f for f in _list(run.get("findings")) if isinstance(f, dict)]
    host_assets, wifi_host = _hosts_of(run), wifi_owner(run)

    by_host: Dict[str, List[dict]] = {}
    for f in findings:
        target, owner = str(f.get("target") or ""), wifi_host(f)
        if owner:
            # the access point IS one of the scanned hosts: its Wi-Fi is not a
            # neighbour's, so it counts for that host.
            by_host.setdefault(owner, []).append(dict(f, _own_wifi=True))
        elif finding_class(f) == "security" and (
                target in host_assets or _ip(target) is not None):
            by_host.setdefault(target, []).append(f)

    names = list(host_assets) + [t for t in by_host if t not in host_assets]
    bounds = run_bounds(run)
    recon_lists = {"unswept": unswept_hosts(run), "cut_short": cut_short_hosts(run),
                   "silent": silent_hosts(run)}

    hosts: Dict[str, dict] = {}
    outside: List[str] = []
    ignored: List[str] = []
    for name in sorted(names, key=ip_sort_key):
        place = bounds.place(name)
        if place in ("edge", "outside"):
            (ignored if place == "edge" else outside).append(name)
            continue
        fs = by_host.get(name, [])
        points = score(base_findings(fs))
        grade, factors = apply_overlay(grade_for_score(points), fs, enabled=enabled)
        assessed = assess_host(name, host_assets.get(name), fs, stats, **recon_lists,
                               finished=bool(run.get("finished_at")))
        if assessed["status"] == "not_scanned" or (
                assessed["status"] == "partial" and grade == "A"):
            grade, factors = NOT_GRADED, []        # nobody looked, or not everywhere
        hosts[name] = {"asset": host_assets.get(name), "findings": fs, "grade": grade,
                       "score": points, "factors": factors, "assessed": assessed}

    graded = {n: h for n, h in hosts.items() if h["grade"] in _GRADE_ORDER}
    result = {"grade": NOT_GRADED, "score": 0, "reason": "", "host": "", "factors": [],
              "hosts": hosts, "outside": outside, "ignored": ignored}
    for h in graded.values():
        result["factors"] += [x for x in h["factors"] if x not in result["factors"]]
    unscanned = [h for h in hosts.values() if h["assessed"]["status"] == "not_scanned"]
    tail = (f" {len(unscanned)} host{' was' if len(unscanned) == 1 else 's were'} not assessed."
            if unscanned else "")
    partly = sum(1 for h in hosts.values()
                 if h["grade"] == NOT_GRADED and h["assessed"]["status"] == "partial")
    if partly:
        tail += (f" {partly} host{' was' if partly == 1 else 's were'} scanned only in part, "
                 "without a problem so far.")
    left = sum(1 for h in unscanned for f in h["findings"]
               if finding_weight(f.get("severity", "")) >= SEVERITY_WEIGHT["medium"])
    outside_grade = (f" Not part of the grade: {left} finding{'' if left == 1 else 's'} of "
                     "medium severity or worse on hosts that were not scanned." if left else "")
    if not graded:
        result["reason"] = ("Not graded: no host in the target was "
                            + ("fully " if partly else "") + "assessed." + outside_grade)
        return result
    tail += outside_grade

    worst = max(graded, key=lambda n: (_GRADE_ORDER.index(graded[n]["grade"]),
                                       graded[n]["score"]))
    top = graded[worst]
    result.update(grade=top["grade"], score=top["score"], host=worst)
    if top["grade"] == "A":
        n = len(graded)
        result["reason"] = (f"No scored finding on {'the' if n == 1 else f'any of the {n}'} "
                            f"assessed host{'' if n == 1 else 's'}.{tail}")
        return result
    spread = {g: sum(1 for h in graded.values() if h["grade"] == g)
              for g in reversed(_GRADE_ORDER)}
    why = _count_text(top["findings"]) or "an attack chain"
    kinds = _worst_kinds(top["findings"])
    if kinds:
        why += f" ({kinds})"
    if top["factors"]:
        why += "; " + "; ".join(top["factors"])
    result["reason"] = (f"Set by the worst host, {worst}: {why}. Host grades: "
                        + ", ".join(f"{c} \u00d7 {g}" for g, c in spread.items() if c)
                        + "." + tail)
    return result
