# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""reporting/provenance.py — how the results came to be.

* "How we found this" chains + asset relationships (Scan Engine v4, Phase E8): for
  the most interesting findings a readable discovery chain (e.g. recon -> cert SAN ->
  vhost -> nuclei-verified), plus lightweight relationships (name<->IP, same-subnet
  clusters, shared vendor).
* Scan coverage (:func:`build_coverage`, Scan Engine v5): how many hosts were found,
  by which method, how many were scanned, where the time went, and what was NOT
  covered and why.

Pure and offline: derived entirely from the result JSON, and safe on an empty run or
one written before these records existed.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional

from core.baseline import why_silent
from core.device_match import same_mac
from core.radio import hearing, jam_run, jam_words, record, verdicts
from core.radio.ears_view import dbm
from core.radio.files import number
from core.radio.words import signal_word
from reporting.risk import ip_sort_key, unswept_hosts

# finding type -> human-readable discovery chain.
_CHAIN_BY_TYPE = {
    "vhost_discovered": "recon → TLS cert SAN/CN → virtual-host discovery",
    "vhost_fingerprint": "recon → cert SAN → vhost → HTTP probe",
    "vhost_probe": "recon → cert SAN → vhost → ProjectDiscovery probe",
    "vuln_confirmed": "service version → CVE match → nuclei verification (confirmed)",
    "exploit_available": "service version → CVE match → Exploit-DB lookup",
    "nse_vuln": "service → NSE vuln script",
    "nse_info": "service → NSE deep enumeration",
    "rogue_device": "MAC observed → OUI vendor lookup → rogue-device signal",
    "device_identified": "MAC observed → OUI vendor lookup",
    "vuln": "service version → offline CVE match (EPSS/KEV)",
    "open_service": "host discovery → port/service scan",
}

# findings worth a provenance row (the "top findings"); others are routine.
_INTERESTING = {
    "vuln_confirmed", "exploit_available", "vhost_fingerprint", "vhost_probe",
    "vhost_discovered", "nse_vuln", "rogue_device", "vuln",
}

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _tags(f: dict) -> List[str]:
    return [str(t) for t in (f.get("tags") or [])]


def provenance_chain(finding: dict) -> str:
    """A readable discovery chain for one finding ('' when nothing notable).
    Refines the base chain with discovery-source tags (cert vs DNS, verified,
    public exploit)."""
    ftype = str(finding.get("type", ""))
    chain = _CHAIN_BY_TYPE.get(ftype, "")
    tags = [t.lower() for t in _tags(finding)]
    if ftype in ("vhost_discovered", "vhost_fingerprint", "vhost_probe") and "dns" in tags:
        chain = chain.replace("cert SAN/CN", "DNS name").replace("cert SAN", "DNS name")
    if ftype == "vuln" and any(t.startswith("kev") or t == "kev" for t in tags):
        chain += " [KEV]"
    if "exploit-available" in tags and ftype != "exploit_available":
        chain += " + public exploit"
    return chain


def _subnet(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:3]) + ".0/24" if len(parts) == 4 else ""


def relationships(assets: List[dict], findings: List[dict]) -> Dict[str, list]:
    """Lightweight asset relationships from result data. Deterministic; each list
    is empty when nothing relates."""
    # name <-> IP from vhost findings (tag vhost:<name>, target = IP).
    name_to_ip, seen = [], set()
    for f in findings:
        if not str(f.get("type", "")).startswith("vhost"):
            continue
        ip = str(f.get("target", "") or "")
        for t in _tags(f):
            if t.startswith("vhost:"):
                name = t.split(":", 1)[1]
                k = (name, ip)
                if name and ip and k not in seen:
                    seen.add(k)
                    name_to_ip.append({"name": name, "ip": ip})

    # same-/24 clusters (only clusters with >1 host).
    buckets: Dict[str, list] = {}
    for a in assets:
        ip = str(a.get("ip", "") or "")
        sn = _subnet(ip)
        if sn:
            buckets.setdefault(sn, []).append(ip)
    subnets = [{"subnet": sn, "hosts": sorted(set(ips), key=ip_sort_key)}
               for sn, ips in sorted(buckets.items()) if len(set(ips)) > 1]

    # shared vendor (only vendors on >1 host).
    vbuckets: Dict[str, list] = {}
    for a in assets:
        vendor = str(a.get("vendor", "") or "")
        ip = str(a.get("ip", "") or "")
        if vendor and ip:
            vbuckets.setdefault(vendor, []).append(ip)
    vendors = [{"vendor": v, "hosts": sorted(set(ips), key=ip_sort_key)}
               for v, ips in sorted(vbuckets.items()) if len(set(ips)) > 1]

    return {"name_to_ip": name_to_ip, "subnets": subnets, "vendors": vendors}


def build_discovery(findings: List[dict], assets: List[dict], *, limit: int = 12) -> Dict:
    """The E8 report block: top findings with a discovery chain + relationships.
    Each part is present only when it has data (so an empty run renders nothing)."""
    rows = []
    for f in findings:
        if str(f.get("type", "")) not in _INTERESTING:
            continue
        chain = provenance_chain(f)
        if not chain:
            continue
        rows.append({
            "title": str(f.get("title", "")),
            "target": str(f.get("target", "")),
            "severity": str(f.get("severity", "info")),
            "chain": chain,
            "kev": bool({"kev", "kev-backed"} & set(_tags(f))),
        })
    rows.sort(key=lambda r: (not r["kev"], -_SEV_RANK.get(r["severity"], 0),
                             ip_sort_key(r["target"]), r["title"]))
    rel = relationships(assets, findings)
    has_rel = any(rel.values())
    return {
        "provenance": rows[:limit],
        "provenance_more": max(0, len(rows) - limit),
        "relationships": rel if has_rel else {},
        "present": bool(rows) or has_rel,
    }


# --------------------------------------------------------------------------- #
# scan coverage
# --------------------------------------------------------------------------- #
_STAGE_LABEL = {
    "discovery": "Finding hosts", "identity": "Naming devices",
    "port_sweep": "Checking ports", "services": "Identifying services",
    "udp": "Checking UDP ports", "late_check": "Looking for late arrivals",
}
_STATUS_LABEL = {
    "ran": "ran", "done": "ran", "ok": "ran", "complete": "ran", "skipped": "skipped",
    "refused": "not authorised", "error": "failed", "errored": "failed",
    "failed": "failed", "unregistered": "not installed", "deps_unmet": "skipped",
    "unavailable": "not available", "not_run": "not reached", "stopped": "stopped",
    "running": "still running",
}
# Follow-up checks dropped for these reasons lost nothing: the work was done elsewhere
# or never applied. Everything else in stats["chain"]["skipped"] is missing work.
_BENIGN_SKIPS = ("already-scanned", "dedup", "own-address", "not-a-host", "out-of-scope",
                 "scope-lock", "adaptive-depth", "depth-limit")
# Missing work with a cause of its own, by the skip category it is recorded under.
_CHAIN_GAPS = {
    "not-authorized": ("{checks} not authorised",
                       "They belong to offensive modules, and authorization was switched off "
                       "for this run."),
    "module-unavailable": ("{checks} did not run",
                           "The module they need was not available, usually because a tool or "
                           "data file was missing or its checks were switched off. The scan "
                           "notes give the reason."),
}
_FAILED_SWEEP = re.compile(r"failed_sweep_calls=(\d+)")
_POOR_BELOW = 0.8            # under 80 % of found hosts scanned = say so in a banner
_MAX_ROWS = 60
_MAX_PAIRS = 12              # notes about addresses that share a MAC


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple)) else []


def _int(v) -> int:
    try:
        return max(0, int(float(v)))
    except (TypeError, ValueError, OverflowError):
        return 0


def _num(v) -> Optional[float]:
    try:
        n = float(v)
    except (TypeError, ValueError):
        return None
    return n if 0 <= n < 1e9 else None         # also rejects NaN / inf


def duration_text(seconds) -> str:
    """12.3 -> "12s", 75 -> "1m 15s", 3700 -> "1h 1m"; "" when unknown."""
    n = _num(seconds)
    if n is None:
        return ""
    if n < 10:
        return f"{n:.1f}s".replace(".0s", "s")
    total = int(round(n))
    if total < 60:
        return f"{total}s"
    mins, secs = divmod(total, 60)
    if mins < 60:
        return f"{mins}m {secs}s"
    hours, mins = divmod(mins, 60)
    if hours < 48:
        return f"{hours}h {mins}m"
    return f"{hours // 24}d {hours % 24}h"


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:].rstrip(".")


def _pct(part, whole) -> int:
    return round(100 * part / whole) if whole else 0


def method_label(token: str) -> str:
    try:
        from core.hostdisc import FOUND_LABELS
    except Exception:  # noqa: BLE001 — labels are cosmetic
        FOUND_LABELS = {}
    token = str(token)
    if token == "late":
        return "Late check"
    return FOUND_LABELS.get(token, token.replace("-", " ").replace("_", " "))


def round_label(r: dict) -> str:
    """One search for hosts, in the words of the list of methods. Its number stays: the same
    search is repeated, because a sleeping phone may miss the first one."""
    label, words = str(r.get("label") or ""), method_label(r.get("method", ""))
    if label.startswith("known-host"):
        return "Devices known from earlier scans"
    number = re.match(r"round (\d+)\b", label)
    return f"Round {number.group(1)}: {words[:1].lower()}{words[1:]}" if number else words or label


def reason_text(reason) -> str:
    """An engine stop/skip reason in plain words (unknown text passes through)."""
    r = str(reason or "").strip()
    low = r.lower()
    try:
        from core.triggers import SKIP_LABELS
        if r in SKIP_LABELS:
            return SKIP_LABELS[r]
    except Exception:  # noqa: BLE001 — labels are cosmetic
        pass
    m = re.search(r"=(\d+)", r)
    n = m.group(1) if m else ""
    if "max_triggered_tasks" in low or "max_total_tasks" in low:
        return f"the limit of {n} follow-up tasks was reached" if n \
            else "the follow-up task limit was reached"
    if "wall_clock" in low:
        return (f"the follow-up time budget of {duration_text(n)} ran out" if n
                else "the follow-up time budget ran out")
    if "trigger_depth" in low or "max_depth" in low:
        return "the follow-up depth limit was reached"
    if low.startswith("dedup"):
        return "already done for the same host and port"
    if low.startswith("fanout"):
        return "one rule reached its own task limit"
    if "scope" in low and ("outside" in low or "lock" in low or "not in" in low
                           or low == "scope"):
        return "outside the authorised scope"
    if low.startswith("offensive") or low == "refused":
        return "active checks were not authorised"
    return re.sub(r"^skipped:\s*", "", r)


def _bars(rows: List[dict], whole) -> List[dict]:
    for r in rows:
        r["pct"] = min(100, _pct(r["n"], whole))
    return rows


def _gap(key: str, title: str, text: str, items=(), warn: bool = False) -> dict:
    """One "not covered" entry. `items` (hosts, modules) are listed under it."""
    items = [str(i) for i in items if i not in (None, "")]
    return {"key": key, "title": title, "text": text, "items": items[:_MAX_ROWS],
            "more": max(0, len(items) - _MAX_ROWS), "warn": warn}


def _and(items: List[str], most: int = 8) -> str:
    shown = items[:most] + ([f"{len(items) - most} more"] if len(items) > most else [])
    return ", ".join(shown[:-1]) + " and " + shown[-1]


def _service_detail(asset: dict) -> bool:
    return any(p.get("method") == "probed" or p.get("product") or p.get("version")
               for p in _list(asset.get("ports")) if isinstance(p, dict))


def build_coverage(run: dict, hosts: Dict[str, dict],
                   module_label: Callable[[str], str] = str) -> dict:
    """What this run looked at, and what it did not.

    `hosts` is ``risk.grade_run(run)["hosts"]``. Uses the run-level records recon and
    the orchestrator leave in ``stats``; for a run without them it derives what the
    assets and notices still show (``detailed`` is False then)."""
    stats = _dict(run.get("stats"))
    disc, recon = _dict(stats.get("discovery")), _dict(stats.get("recon"))
    findings = [f for f in _list(run.get("findings")) if isinstance(f, dict)]
    detailed = bool(disc or recon)

    found = len(hosts) or _int(recon.get("hosts_alive") or disc.get("hosts"))
    by_scan = [h for h in hosts.values() if h["assessed"]["status"] == "scanned"]
    scanned = len(by_scan)                 # to the end; a "partial" host is not in here
    detail = sum(1 for h in by_scan if _service_detail(h["asset"] or {}))
    if recon.get("hosts_with_service_detail") is not None:
        detail = _int(recon.get("hosts_with_service_detail"))
    detail = min(detail, scanned)
    # A scan without version detection cannot have service details: that is a choice, not a
    # result. (Older records do not say; then the numbers speak for themselves.)
    asked_services = recon.get("services_requested") is not False or bool(detail)
    stages = _dict(recon.get("stages"))
    discovery_only = bool(recon) and "hosts_port_scanned" in recon and \
        not _int(recon.get("hosts_port_scanned")) and "port_sweep" not in stages \
        and not scanned

    def in_gap(*keys) -> List[str]:
        return [ip for ip, h in hosts.items() if h["assessed"]["gap"] in keys]

    never, no_result = in_gap("never_probed"), in_gap("no_result", "unfinished")
    in_part, mute = in_gap("sweep_timed_out"), in_gap("no_port_answer")
    # Their most important ports were checked, the rest of the range was not.
    first_only = in_gap("sweep_no_answer", "sweep_unfinished")
    one_device, unclear_macs = same_mac({ip: _dict(h["asset"]) for ip, h in hosts.items()
                                         if ":" not in ip})
    overheard = [ip for ip in never
                 if _dict(_dict(hosts[ip]["asset"]).get("extra")).get("observed_by")]

    # --- headline + level -------------------------------------------------
    # Without a search for hosts, that none was found is no result.
    only_listened = not found and not detailed and record.heard(run) and not any(
        _dict(s).get("module") == "red.recon_nmap" for s in _list(stats.get("steps")))
    if only_listened:
        level = "none"
        headline = "This scan only listened: it looked for no hosts."
    elif not found:
        level = "none"
        headline = "No live host was found, so there was nothing to scan."
    elif discovery_only:
        level = "discovery"
        headline = (f"This run only looked for live hosts: {_plural(found, 'host')} found, "
                    "no ports were checked.")
    elif not detailed and not run.get("finished_at") and any(
            _dict(_dict(h["asset"]).get("extra")).get("discovery") for h in hosts.values()):
        level = "partial"                   # the run ended (or is still) mid-scan
        some = sum(1 for h in hosts.values() if _list(_dict(h["asset"]).get("ports")))
        headline = (f"{_plural(found, 'host')} found, {some} with open ports so far. The scan had "
                    "not finished when these results were saved.")
    elif not detailed:
        level = "unknown"
        headline = (f"{scanned} of {_plural(found, 'host')} have port or service results. "
                    "This run did not record its scan coverage, so a host without results "
                    "may have been scanned and found closed, or never scanned.")
        if scanned == found:
            headline = (f"All {found} hosts have port or service results." if found > 1
                        else "The host has port or service results.")
        elif len(overheard) + len(no_result) > (1 - _POOR_BELOW) * found:
            level = "poor"
            headline = (f"Only {scanned} of {_plural(found, 'host')} have port or service "
                        "results.")
            for n, what in ((len(overheard), "seen in network traffic but never scanned"),
                            (len(no_result), "found, but without a finished port scan")):
                if n:
                    headline += f" {_plural(n, 'host')} {'was' if n == 1 else 'were'} {what}."
    else:
        # A host that answers no probe was looked at: that is no failure of the scan.
        level = ("good" if scanned == found else
                 "partial" if scanned + len(mute) + len(first_only) >= _POOR_BELOW * found
                 else "poor")
        headline = (("The host found was" if found == 1 else f"All {found} hosts found were")
                    if scanned == found else
                    f"{scanned} of {found} hosts found {'was' if scanned == 1 else 'were'}")
        headline += " port-scanned"
        if not asked_services:
            headline += ". This scan did not ask what runs on the open ports."
        else:
            headline += (f"; {detail} of them gave service details."
                         if scanned > 1 else ".")
        some = len(in_part) + len(first_only)
        n = found - scanned - some - len(mute)
        if n > 0:
            headline += (f" {n} {'was' if n == 1 else 'were'} not, so "
                         f"{'its' if n == 1 else 'their'} open ports are unknown.")
        if some:
            headline += f" {some} {'was' if some == 1 else 'were'} scanned in part."
        if mute:
            headline += (f" {len(mute)} answered none of the port probes, so "
                         f"{'its' if len(mute) == 1 else 'their'} open ports are unknown.")

    funnel = _bars([
        {"label": "Hosts found", "n": found, "note": ""},
        {"label": "Port-scanned" if detailed else "With port results", "n": scanned,
         "note": ""},
        *([{"label": "With service details", "n": detail,
            "note": "product or version identified by asking the service"}]
          if asked_services else []),
    ], found) if found else []

    # --- how hosts were found ---------------------------------------------
    first = _dict(disc.get("first_by_method"))
    by_method = _dict(disc.get("by_method"))
    methods = _bars(sorted(
        ({"label": method_label(m), "token": str(m), "n": _int(n),
          "first": _int(first.get(m))} for m, n in by_method.items()),
        key=lambda r: (-r["n"], r["label"])), _int(disc.get("hosts")) or found)
    methods_skipped = [{"label": method_label(m), "reason": str(why)}
                       for m, why in sorted(_dict(disc.get("methods_skipped")).items())]
    rounds = [{"label": round_label(r),
               "probed": _int(r.get("probed")), "new": _int(r.get("new")),
               "total": _int(r.get("total")), "time": duration_text(r.get("seconds"))}
              for r in _list(disc.get("rounds")) if isinstance(r, dict)]

    # --- where the time went ----------------------------------------------
    timed = [(k, _num(v)) for k, v in stages.items()]
    timed = [(k, v) for k, v in timed if v is not None]
    longest = max((v for _, v in timed), default=0)
    stage_rows = [{"label": _STAGE_LABEL.get(k, str(k).replace("_", " ").capitalize()),
                   "seconds": v, "time": duration_text(v), "pct": _pct(v, longest)}
                  for k, v in timed]
    steps = _steps(stats, module_label)

    # --- what was not covered ---------------------------------------------
    gaps: List[dict] = []

    def ips(key, src=recon) -> List[str]:
        return sorted({str(i) for i in _list(src.get(key))}, key=ip_sort_key)

    def with_twin(addresses: List[str]) -> List[str]:
        """A device that got another address did not sleep or arrive: say where it was."""
        twin = {ip: other for a, b in one_device for ip, other in ((a, b), (b, a))}
        return [ip + (f" · the same device as {twin[ip]}" if ip in twin else "")
                for ip in addresses]

    still_finding = _int(disc.get("still_finding"))
    if still_finding:
        gaps.append(_gap("still_finding", "Some devices may not have been found",
                         "The search for devices ended while its last round still found "
                         f"{_plural(still_finding, 'device')}. Scan again"
                         + ("." if disc.get("plan") == "thorough" else
                            ", or choose a more thorough discovery plan."), warn=True))
    unasked = _int(disc.get("unasked_addresses"))
    if unasked:
        gaps.append(_gap("unasked",
                         f"{_plural(unasked, 'address', 'addresses')} of a large network "
                         f"{'was' if unasked == 1 else 'were'} not asked",
                         "The search for devices ended before it got there. A device there is "
                         "listed only if it was heard or known before. Scan these parts as "
                         "targets of their own.", _list(disc.get("unasked")), warn=True))
    # Recon's own list; a host leaves it only when a later scan did reach its ports.
    unswept = [i for i in unswept_hosts(run)
               if i not in hosts or hosts[i]["assessed"]["status"] != "scanned"]
    waiting = [i for i in unswept if i in ips("not_reached")]
    unswept = [i for i in unswept if i not in waiting]
    if unswept:
        gaps.append(_gap("not_port_scanned",
                         f"{_plural(len(unswept), 'live host')} could not be port-scanned",
                         "They were found on the network but did not answer the port scan. Their ports "
                         "are unknown, which is not the same as closed. Usual cause: a "
                         "device that sleeps or left the Wi-Fi during the scan.",
                         unswept, warn=True))
    if waiting:
        gaps.append(_gap("not_reached",
                         f"{_plural(len(waiting), 'live host')} not reached before the scan "
                         "was stopped",
                         "They were found on the network, but none of their ports were checked. "
                         "Their ports are unknown, which is not the same as closed.",
                         waiting, warn=True))
    silent_scan = in_gap("no_answer")
    if silent_scan:
        gaps.append(_gap("no_answer",
                         f"{_plural(len(silent_scan), 'host')} did not answer a targeted scan",
                         "Seen in network traffic, then port-scanned without any reply, so "
                         "the ports are unknown.", silent_scan, warn=True))
    if no_result:
        gaps.append(_gap("no_result",
                         f"{_plural(len(no_result), 'host')} without a finished port scan",
                         "Found on the network, but no completed port scan was recorded, so "
                         "open ports may be missing.", no_result, warn=True))
    if in_part:
        gaps.append(_gap("sweep_timed_out",
                         f"The port scan ran out of time on {_plural(len(in_part), 'host')}",
                         "Part of the port range was not checked, so open ports may be "
                         "missing.", in_part, warn=True))
    if mute:
        gaps.append(_gap("no_port_answer",
                         f"{_plural(len(mute), 'live host')} answered none of the port probes",
                         "A firewall drops everything, or the device was asleep, as phones and "
                         "battery sensors often are. Unknown is not the same as closed.", mute))
    dropped = ips("stopped_answering")
    unfinished = ips("long_sweep_unfinished")
    if dropped:
        gaps.append(_gap("side_effect",
                         f"{_plural(len(dropped), 'device')} stopped answering during the port "
                         "scan",
                         "They answered at first and no longer did, also after a pause. Check "
                         "that they work; one that does not come back by itself within 15 "
                         "minutes needs to be switched off and on."
                         + (" The long port sweep was ended early to protect the network."
                            if unfinished else ""), dropped, warn=True))
    if unfinished:
        gaps.append(_gap("sweep_unfinished",
                         f"The full port range was not swept on "
                         f"{_plural(len(unfinished), 'host')}",
                         "The long sweep ended before it reached them. Their most important "
                         "ports were checked.", unfinished, warn=True))
    asleep = ips("long_sweep_no_answer")
    if asleep:
        gaps.append(_gap("sweep_no_answer",
                         f"{_plural(len(asleep), 'host')} did not answer the long port sweep",
                         "They answered the first, most important ports and nothing during the "
                         "sweep of the whole range, as a device does that fell asleep or got a "
                         "new address. Their other ports are unknown, which is not the same as "
                         "closed.", with_twin(asleep), warn=True))
    if recon.get("ports_left_out"):
        gaps.append(_gap("ports_left_out", "The full port range was left out",
                         str(recon["ports_left_out"])))
    spared = ips("small_devices_spared")
    if spared:
        gaps.append(_gap("small_devices",
                         f"Full port range left out on {_plural(len(spared), 'small device')}",
                         "Smart switches and sensors can drop off the Wi-Fi, and take others "
                         "with them, under minutes of port probes. Their known ports, the most "
                         "important ones and the usual smart-home ports were checked.", spared))
    swept_before = _dict(recon.get("full_range_from_memory"))
    if swept_before:
        gaps.append(_gap("full_range",
                         f"Full port range not repeated on {_plural(len(swept_before), 'device')}",
                         "Small devices need minutes of slow probing for all 65535 ports. This "
                         "run checked their known ports and the most important ones; the date "
                         "is that of their last full sweep.",
                         [f"{ip} · {str(when)[:10]}" for ip, when in sorted(
                             swept_before.items(), key=lambda kv: ip_sort_key(kv[0]))]))
    lost = {ip: "versions only, no OS detection or scripts" for ip in ips("versions_only")}
    lost.update((ip, "nmap failed") for ip in ips("service_detail_failed"))
    lost.update((ip, "ran out of time") for ip in ips("timed_out"))
    if lost:
        gaps.append(_gap("service_detail",
                         f"Service detection incomplete on {_plural(len(lost), 'host')}",
                         "The port scan of these hosts finished, so their open ports are "
                         "complete. Some versions, OS or script results may be missing, and "
                         "without a version no CVE can be matched.",
                         [f"{ip} · {lost[ip]}" for ip in sorted(lost, key=ip_sort_key)]))
    udp = ips("udp_incomplete")
    if udp:
        gaps.append(_gap("udp_incomplete",
                         f"UDP scan incomplete on {_plural(len(udp), 'host')}",
                         "Their UDP services are unknown, not absent. The TCP results are not "
                         "affected.", udp))
    # a follow-up scan of single hosts leaves only its notice
    failed = max(_int(recon.get("failed_sweep_calls")), sum(
        _int(m.group(1)) for m in (_FAILED_SWEEP.match(str(f.get("evidence", "")))
                                   for f in findings) if m))
    if failed:
        gaps.append(_gap("failed_sweep", f"{_plural(failed, 'port-scan batch', 'port-scan batches')} "
                         "did not finish",
                         "Some ports were never probed. Results from the batches that "
                         "finished were kept.", warn=True))
    unconfirmed = [i for i in ips("unconfirmed", disc)
                   if i not in hosts or hosts[i]["assessed"]["gap"] == "unconfirmed"]
    if unconfirmed:
        gaps.append(_gap("unconfirmed",
                         f"{_plural(len(unconfirmed), 'host')} only overheard",
                         "They sent traffic while the scan was listening but did not answer "
                         "a direct probe, so their ports could not be checked.", unconfirmed))
    missed = never if detailed else overheard
    if missed:
        gaps.append(_gap("never_probed", f"{_plural(len(missed), 'host')} never port-scanned",
                         "Other modules saw these addresses, but no port scan covered them.",
                         missed, warn=True))
    silent = [k for k in _list(disc.get("known_unresponsive")) if isinstance(k, dict)]
    if silent:
        known = [why_silent(run, k.get("mac")) for k in silent]
        gaps.append(_gap("known_silent",
                         f"{_plural(len(silent), 'known device')} did not answer",
                         _silent_text(known),
                         [" · ".join(str(x) for x in (
                             k.get("ip"), k.get("mac"), k.get("vendor"),
                             f"last seen {str(k.get('last_seen'))[:10]}"
                             if k.get("last_seen") else "", _WHY_SILENT.get(why)) if x)
                          for k, why in zip(silent, known)]))
    late = sorted(set(ips("late")) | set(ips("late", disc)), key=ip_sort_key)
    if late:
        gaps.append(_gap("late", f"{_plural(len(late), 'host')} appeared during the scan",
                         "Nothing answered there when discovery ran. They were added and "
                         "scanned as well unless listed above.", with_twin(late)))
    gaps += _chain_gaps(stats, module_label)
    cve_facts, cve_gaps = _cve_coverage(stats)
    heard_facts, heard_gaps = _listening(stats)
    radio_facts, radio_gaps = _radio(run, module_label)
    gaps += cve_gaps + heard_gaps + radio_gaps
    strength = _own_strength(run)
    skipped = ([s for s in steps if s["status"] not in ("ran", "still running")]
               if steps else _skips(findings, module_label))
    if skipped:
        begun = any(s["status"] in ("failed", "stopped") for s in skipped)
        gaps.append(_gap("modules", f"{_plural(len(skipped), 'module')} did not run"
                         + (" or did not finish" if begun else ""),
                         "Their checks are missing from this report"
                         + (", or only partly in it." if begun else "."),
                         [f"{s['label']}: " + (s["reason"] if s["status"] != "not reached"
                                               and s["reason"] else s["status"])
                          for s in skipped], warn=begun))

    facts = [(k, v) for k, v in (
        ("Ports", str(recon.get("ports") or "")),
        ("UDP ports", str(recon.get("udp_ports") or "")),
        ("Technique", ", ".join(str(t) for t in _list(recon.get("techniques")))),
        ("Discovery effort", str(recon.get("discovery_plan") or disc.get("plan") or "")),
        ("Addresses checked", str(max(0, _int(disc.get("onlink_addresses"))
                                      - _int(disc.get("unasked_addresses"))) or "")),
        ("Left out on purpose", ", ".join(ips("excluded")[:8])),
        ("Interface", ", ".join(str(i) for i in _list(recon.get("interfaces")))
         + ("" if not recon.get("wireless") else " (Wi-Fi)" if strength is None else
            f" (Wi-Fi, {dbm(strength)}, {signal_word(strength)})")),
        ("Open services", str(recon.get("open_services"))
         if recon.get("open_services") is not None else ""),
        ("Scan time", duration_text(recon.get("seconds"))),
        *cve_facts, *heard_facts, *radio_facts,
    ) if v.strip()]

    notes: List[str] = []
    single = ips("single_source", disc)
    if single and len(methods) > 1:
        notes.append(f"{_plural(len(single), 'host')} confirmed by one method. A host that "
                     "has been found is not probed again by the others.")
    gentle = ips("gently_paced")
    if gentle:
        notes.append(f"{_plural(len(gentle), 'small device')} scanned at a gentler pace: fast "
                     "probes overload such devices and their answers get lost.")
    restored = _int(recon.get("restored_ports"))
    if restored:
        notes.append(f"{_plural(restored, 'open port')} kept from the port check because the "
                     "service step did not return it; service details may be missing there."
                     if restored == 1 else
                     f"{restored} open ports kept from the port check because the service step "
                     "did not return them; service details may be missing there.")
    if _list(disc.get("mac_conflicts")):
        notes.append(f"{_plural(len(disc['mac_conflicts']), 'address', 'addresses')} answered "
                     "from more than one MAC (see the findings).")
    for pair in one_device[:_MAX_PAIRS]:
        notes.append(f"{_and(sorted(pair, key=ip_sort_key))} have the same hardware address: "
                     "probably one device that got a new address during the scan, so they are "
                     "counted once. A Wi-Fi repeater or ARP spoofing can look the same.")
    for group in unclear_macs[:_MAX_PAIRS]:
        notes.append(f"{_and(sorted(group, key=ip_sort_key))} have the same hardware address: "
                     "a repeater may answer for the devices behind it, so they are counted one "
                     "by one.")
    notes += [str(n) for n in _list(disc.get("notes"))]

    return {
        "present": bool(found or detailed or steps or gaps),
        "detailed": detailed, "level": level, "headline": headline,
        "only_listened": only_listened,
        "found": found, "scanned": scanned, "with_detail": detail,
        "discovery_only": discovery_only,
        "funnel": funnel, "methods": methods, "methods_skipped": methods_skipped,
        "rounds": rounds, "stages": stage_rows, "steps": steps,
        "rescans": [{"target": str(r.get("target", "")), "time": duration_text(r.get("seconds")),
                     "services": _int(r.get("services"))}
                    for r in _list(recon.get("rescans")) if isinstance(r, dict)][:_MAX_ROWS],
        "gaps": sorted(gaps, key=lambda g: not g["warn"]), "facts": facts, "notes": notes,
        "chain": _chain(stats, module_label),
    }


def _cve_coverage(stats: dict) -> tuple:
    """(facts, gaps) about the CVE checks: "no CVE listed" means little when the local
    data has holes or a service gave no version to look up."""
    data, verify = _dict(stats.get("vuln_data")), _dict(stats.get("cve_verify"))
    facts, gaps = [], []
    if data:
        no_version = _int(data.get("services_without_version"))
        facts.append(("CVE matching",
                      f"{_plural(_int(data.get('services_matched')), 'service')} with known "
                      f"CVEs, {_int(data.get('services_without_match'))} with none, "
                      f"{no_version} without a version"))
        as_of = ", ".join(f"{str(k).upper()} {v}" for k, v in _dict(data.get("as_of")).items()
                          if v)
        facts.append(("CVE data as of", as_of))
        if data.get("complete") is False:
            why = "; ".join(str(r) for r in _list(data.get("reasons")))
            gaps.append(_gap("cve_data", "CVE data is incomplete",
                             (f"{_sentence(why)}. " if why else "")
                             + "No CVE in this report does not mean no known vulnerability."))
        if no_version:
            gaps.append(_gap("no_version",
                             f"{_plural(no_version, 'service')} not checked for CVEs",
                             "They did not reveal a product and version to look up."))
        unclear = _int(data.get("services_inconclusive"))
        if unclear:
            gaps.append(_gap("part_version",
                             f"{_plural(unclear, 'service')} with an incomplete version",
                             "The version it gives fits both affected and repaired releases. The "
                             "findings list the CVEs left open."))
    if verify.get("status") == "unavailable":
        gaps.append(_gap("cve_verify", "CVE candidates were not verified",
                         f"{_sentence(str(verify.get('reason') or 'the check could not run'))}. "
                         f"{_plural(_int(verify.get('candidates')), 'candidate')} "
                         f"{'stays' if _int(verify.get('candidates')) == 1 else 'stay'} "
                         "unconfirmed."))
    elif verify.get("candidates"):
        facts.append(("CVE verification",
                      f"{_int(verify.get('confirmed'))} confirmed, {_int(verify.get('tested'))} "
                      f"tested, of {_plural(_int(verify['candidates']), 'candidate')}"))
    return facts, gaps


def _size(n) -> str:
    n = _num(n) or 0
    for unit in ("bytes", "KB", "MB"):
        if n < 1000 or unit == "MB":
            break
        n /= 1000
    return f"{n:.0f} {unit}" if unit == "bytes" or n >= 10 else f"{n:.1f} {unit}"


def _listening(stats: dict) -> tuple:
    """(facts, gaps) about the sensors that only listen. "No alerts" means something only
    together with how long they listened and how much they heard."""
    facts, gaps = [], []
    for key, name in (("zeek", "Zeek"), ("suricata", "Suricata"), ("capture", "Capture")):
        rec = _dict(_dict(stats.get("passive_sensors")).get(key))
        if not rec:
            continue
        if rec.get("failure"):
            facts.append((name, "did not finish"))
            gaps.append(_gap(f"sensor_{key}", f"{name} did not finish",
                             f"{_sentence(str(rec['failure']))}. An empty result of this sensor "
                             "does not mean the network was quiet.", warn=True))
            continue
        said = [duration_text(rec.get("seconds"))]
        if key == "zeek":
            said += [_plural(_int(rec.get("connections")), "connection"),
                     _plural(_int(rec.get("hosts")), "host")]
        else:
            if rec.get("packets") is not None:
                said.append(_plural(_int(rec["packets"]), "packet"))
            if key == "suricata":
                if rec.get("rules") is not None:
                    said.append(_plural(_int(rec["rules"]), "rule"))
                said.append(_plural(_int(rec.get("alerts")), "alert"))
            elif rec.get("bytes"):
                said.append(_size(rec["bytes"]))
        facts.append((name, ", ".join(s for s in said if s)))
        if key == "capture" and rec.get("filter"):
            facts.append(("Capture filter", ("the scope of this scan" if
                          rec.get("filter_source") == "scope" else str(rec["filter"]))))
        lost, seen = _int(rec.get("packets_lost")), _int(rec.get("packets"))
        if lost and lost * 20 >= lost + seen:              # 5 % and more
            gaps.append(_gap(f"sensor_{key}_lost", f"{name} missed {_pct(lost, lost + seen)} % "
                             "of the traffic", "More arrived than this appliance could inspect, "
                             "so an attack may have passed without an alert."))
        if rec.get("ok") is False:
            silent = key != "suricata" or rec.get("packets") is not None
            gaps.append(_gap(f"sensor_{key}", f"{name} heard no traffic" if silent else
                             f"{name} did not say what it inspected",
                             "So its result says nothing about the network."))
    return facts, gaps


_WHY_SILENT = {"heard": "its Wi-Fi was heard, so it is on",
               "hotspot": "it has opened its own hotspot"}


def _silent_text(known: List[str]) -> str:
    """Where the known devices without an answer may be; ``known``: what the radio of the box
    says about each (``baseline.why_silent``)."""
    n, heard, doors = len(known), known.count("heard"), known.count("hotspot")
    if not heard + doors:
        return "Seen on this network in an earlier scan; switched off, asleep or gone this time."
    everybody = heard == n
    said = []
    if heard:
        who = ("It" if n == 1 else "All") if everybody else f"{heard} of them"
        one = n == 1 or not everybody and heard == 1
        said.append(f"{who} {'was' if one else 'were'} heard on Wi-Fi, so "
                    f"{'it is' if one else 'they are'} on"
                    + (f", but {'it' if one else 'they'} gave no answer" if everybody else ""))
    if doors:
        who = "It" if n == 1 else "All" if doors == n else f"{doors} of them"
        said.append(f"{who} {'has' if doors == 1 else 'have'} opened "
                    f"{'its own hotspot' if doors == 1 else 'their own hotspots'}")
    if heard + doors < n:
        rest = n - heard - doors
        said.append(f"the other{'s are' if rest > 1 else ' is'} switched off, asleep or gone")
    return f"Seen on this network in an earlier scan. {'; '.join(said)}."


def _own_strength(run: dict) -> Optional[int]:
    """dBm of the box's own Wi-Fi while it looked for hosts; None over a cable or not known."""
    recon = _dict(_dict(run.get("stats")).get("recon"))
    if not recon.get("wireless"):
        return None
    here = _dict(record.of(run).get("reach", {}).get("here"))
    n = number(recon.get("wifi_dbm"), number(here.get("signal")))
    return round(n) if n is not None and -120 <= n < 0 else None


def _radio(run: dict, module_label) -> tuple:
    """(facts, gaps): what the radio features know about how far this scan can be believed.
    A gap is only what was measured. That the board heard nothing for want of the addition, or
    listened too short to judge its ear, is no news and stands in the section Radio."""
    facts, gaps = [], []
    strength, records = _own_strength(run), record.of(run)
    if strength is not None and signal_word(strength) == "weak":
        gaps.append(_gap("radio_weak", "This scan ran where your Wi-Fi is weak",
                         f"The box heard your Wi-Fi with {dbm(strength)}. Devices that did not "
                         "answer may be there all the same. Put the box nearer to the access "
                         "point and scan again.", warn=True))
    jam, ears = records.get("jam", {}), records.get("ears", {})
    disturbed, silent = (number(jam.get(k), 0.0) for k in ("disturbed_s", "silent_s"))
    if disturbed >= 60 or silent >= 60:
        hit = _steps_hit(run, jam, disturbed >= 60)
        during = f"These steps ran meanwhile: {', '.join(map(module_label, hit))}. " \
            if hit else ""
        gap = _gap("radio_disturbed",
                   f"The radio was disturbed for {jam_words.took(disturbed)}",
                   f"{during}Devices on 2.4 GHz Wi-Fi may be missing, and an attack may have "
                   "gone unnoticed. Repeat the scan to be sure.", warn=True) \
            if disturbed >= 60 else \
            _gap("radio_silent", f"Almost no Wi-Fi was heard for {jam_words.took(silent)}",
                 f"{during}Whether something disturbed it or all was switched off cannot be "
                 "told.", warn=bool(hit))
        gaps.append({**gap, "hit": hit})
    far = _dict(jam.get("far"))              # 5 GHz: only a silence is ever noticed there
    quiet = number(far.get("silent_s"), 0.0) + number(far.get("reserved_s"), 0.0)
    if quiet >= 60:
        gaps.append(_gap("radio_silent_5",
                         f"Almost nothing was heard on 5 GHz for {jam_words.took(quiet)}",
                         "Devices there may be missing, and an attack there may have gone "
                         "unnoticed. Whether something disturbed it or it was switched off "
                         "cannot be told.", warn=False))
    shown = hearing.shown(ears)
    if shown and shown[0] == "bad":
        # An alarm wins: beside a proven attack nobody asks whether there was one.
        gaps.append(_gap("radio_hearing", "The radio ears could not hear well enough",
                         "There can have been more Wi-Fi alarms than this scan reports."
                         if verdicts.attacked(run, records.get("proof")) else shown[1],
                         warn=True))
    board = next((e for e in _list(ears.get("ears"))
                  if isinstance(e, dict) and e.get("key") == "board"), {})
    if hearing.of_100(board.get("share")) is not None:
        # Without the number: that stands in the section Radio, once in words and once counted.
        facts.append(("Radio hearing", hearing.words(board["share"])))
    return facts, gaps


def _steps_hit(run: dict, jam: dict, strong: bool) -> List[str]:
    """The modules that ran while the Wi-Fi was disturbed (``strong``), or only silent. The
    record itself holds the names for people, which cannot be asked for."""
    began, until = number(jam.get("began")), number(jam.get("until"))
    if not began or not until:
        return []
    spells = []
    for s in _list(jam.get("spells")):
        if isinstance(s, dict) and s.get("in_run") is True and strong is (
                s.get("verdict") in ("strong", "reserved")):
            start, end = number(s.get("from")), number(s.get("to"))
            pauses = [p for p in _list(s.get("pauses")) if isinstance(p, (list, tuple))
                      and len(p) == 2 and None not in map(number, p)]
            if start is not None and end is not None:
                spells.append({"from": start, "to": end, "pauses": pauses})
    steps = [s for s in _list(_dict(run.get("stats")).get("steps"))
             if isinstance(s, dict) and s.get("module") != "blue.jam_check"]
    return jam_run.steps_hit(jam_run.step_times(steps, began, until), spells)


def _steps(stats: dict, module_label) -> List[dict]:
    rows = []
    for s in _list(stats.get("steps")):
        if not isinstance(s, dict):
            continue
        status = str(s.get("status") or "").lower()
        trig = s.get("triggered")
        rows.append({
            "module": str(s.get("module") or s.get("name") or ""),
            "label": module_label(str(s.get("module") or s.get("name") or "")),
            "status": _STATUS_LABEL.get(status, status.replace("_", " ") or "ran"),
            "reason": reason_text(s.get("reason")),
            "seconds": _num(s.get("seconds")), "time": duration_text(s.get("seconds")),
            "findings": s.get("findings"), "assets": s.get("assets"),
            "triggered": ("yes" if trig is True else "" if not trig else str(trig)
                          + (f" in {duration_text(s.get('chain_seconds'))}"
                             if _num(s.get("chain_seconds")) else "")),
        })
    longest = max((r["seconds"] or 0 for r in rows), default=0)
    for r in rows:
        r["pct"] = _pct(r["seconds"] or 0, longest)
    return rows


def _skips(findings: List[dict], module_label) -> List[dict]:
    """Modules a run WITHOUT a step record says it skipped, from its notices."""
    out, seen = [], set()
    for f in findings:
        ftype = str(f.get("type", ""))
        if ftype not in ("skipped", "refused", "module_error", "esp_sensor_busy") and not (
                ftype == "module_status" and "skipped" in (f.get("tags") or [])):
            continue
        mod = str(f.get("module", ""))
        reason = reason_text(f.get("detail") or f.get("title"))
        if (mod, reason) in seen:
            continue
        seen.add((mod, reason))
        out.append({"label": module_label(mod),
                    "reason": reason if len(reason) <= 240 else reason[:239] + "…",
                    "status": "failed" if ftype == "module_error" else "skipped"})
    return out


def _chain(stats: dict, module_label) -> dict:
    """The follow-up (triggered) work: how much ran, per rule, and what was dropped."""
    c = _dict(stats.get("chain"))
    if not c or c.get("enabled") is False:         # follow-ups were switched off
        return {}
    skipped = [{"reason": reason_text(k), "n": _int(v)}
               for k, v in sorted(_dict(c.get("skipped")).items(), key=lambda kv: -_int(kv[1]))
               if _int(v)]
    return {"ran": _int(c.get("ran")), "time": duration_text(c.get("seconds")),
            "stopped": reason_text(c.get("stopped_reason")), "skipped": skipped,
            "left_to_steps": _int(c.get("left_to_steps")),
            "notes": [str(n) for n in _list(c.get("notes"))],
            "rules": [{"rule": str(k), "n": _int(v)} for k, v in sorted(
                _dict(c.get("by_rule")).items(), key=lambda kv: (-_int(kv[1]), str(kv[0])))]}


def _chain_gaps(stats: dict, module_label) -> List[dict]:
    """Follow-up checks that were due and did not run, each with its real cause."""
    c = _dict(stats.get("chain"))
    gaps: List[dict] = []
    cut: Dict[str, int] = {}                       # cause -> n, for the budgets and limits
    for key, count in _dict(c.get("skipped")).items():
        n, category = _int(count), str(key).lower()
        if not n or category.startswith(_BENIGN_SKIPS):
            continue
        if category in _CHAIN_GAPS:
            title, text = _CHAIN_GAPS[category]
            gaps.append(_gap("chain_" + category.replace("-", "_"),
                             title.format(checks=_plural(n, "follow-up check")), text))
        else:
            cause = "no reason was recorded" if category == "other" else reason_text(key)
            cut[cause] = cut.get(cause, 0) + n
    stopped = reason_text(c.get("stopped_reason"))
    dropped = max(_int(c.get("not_run_total")), sum(cut.values()))
    if not stopped and not dropped:
        return gaps
    items = []
    for t in _list(c.get("not_run")):
        if isinstance(t, dict):
            port = t.get("port")
            items.append(f"{module_label(str(t.get('module', '')))} on {t.get('target', '')}"
                         + (f":{port}" if port not in (None, "") else ""))
    text = (f"{_plural(_int(c.get('ran')), 'follow-up check')} ran"
            + (f" and {dropped} {'was' if dropped == 1 else 'were'} left out" if dropped else "")
            + ", so some hosts have fewer details than others.")
    if stopped:
        gap = _gap("budget", "Follow-up checks stopped early",
                   f"{_sentence(stopped)}. {text}", dict.fromkeys(items), warn=True)
    else:
        causes = ", ".join(cause + (f" ({n})" if len(cut) > 1 else "")
                           for cause, n in cut.items())
        gap = _gap("fanout", f"{_plural(dropped, 'follow-up check')} left out",
                   (f"Reason: {causes}. " if causes else "") + text, dict.fromkeys(items))
    if gap["items"]:                               # the run keeps only the first of the list
        gap["more"] = max(gap["more"], dropped - len(gap["items"]))
    return [gap] + gaps
