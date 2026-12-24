# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""red.cve_verify — CVE verification + public-exploit availability (Scan Engine
v4, Phase E5).

Takes the version-based CVE candidates blue.vuln_match emits (confidence
"potential (version)") and either:

  * VERIFY (category cve_verify): runs a CVE-specific nuclei template against the
    host:port; a match upgrades the match to "confirmed (verified)" — a vuln fact
    with verified=true and a higher KB confidence, plus a finding.
  * EXPLOIT (category exploit_lookup): an OFFLINE Exploit-DB (searchsploit) lookup,
    one per CVE and run, adds a "public-exploit-available" signal beside EPSS/KEV.

Triggered by vuln facts, scope-locked fail-closed, failure-isolated; cve_verify_max
bounds the nuclei runs. Intrusive nuclei templates stay behind the existing offensive
gate. is_available is always True (like pd_scan/vuln_match): the missing-tool
cases are reported by run() and stay silent when triggered. Tool layers are
injectable so tests run with zero network.

"0 confirmed" has very different meanings, so every candidate gets an OUTCOME
(tested and not confirmed, no template exists, template not usable, blocked by the
gate, check failed...). The run carries ONE summary finding with the totals, updated
as further candidates are handled, and the details under ``stats["cve_verify"]``. A CVE
that was tested and not confirmed says so in its own finding too (tag ``tested-negative``).

Only a template that tests the flaw itself is run. One that settles for the reported
version (see core.vuln.templates) would "confirm" what vuln_match had only assumed -
also on a patched distribution package - so it is left out and the CVE stays a candidate.
"""
from __future__ import annotations

import logging
from collections import Counter
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from core.enrichment import part_wanted
from core.exploits import is_available as exploit_db_available
from core.exploits import search_cve
from core.gating import offensive_gate_ok
from core.module import Manifest, Module
from core.projectdiscovery import (ToolRun, find_tool, load_jsonl, parse_nuclei, request_rate,
                                   run_tool, templates_dir, templates_present)
from core.registry import register
from core.schema import SEVERITY_RANK, Severity
from core.vuln.templates import Template, nuclei_ignores, read_template, template_index

log = logging.getLogger("sentinel.red.cve_verify")

_HTTPS_PORTS = {443, 8443, 9443, 4443, 993, 995, 465, 636, 990, 989}
_EXCLUDE_TAGS = ["intrusive", "dos", "fuzz", "fuzzing"]

# --- outcome of one candidate --------------------------------------------------
CONFIRMED = "confirmed"
VERSION_ONLY = "version-only"              # its template settles for the reported version
NOT_CONFIRMED = "not-confirmed"            # a real check ran and did not match
NO_TEMPLATE = "no-template"
UNSUPPORTED = "unsupported-template"       # local/browser/off-target/ignored template
CALLBACK = "needs-callback"                # only an outside server would notice the flaw
GATED = "gated"                            # intrusive, and the offensive gate is closed
ERROR = "error"                            # nuclei failed or timed out
OVER_BUDGET = "over-budget"
STOPPED = "stopped"
_TESTED = (CONFIRMED, NOT_CONFIRMED)
# What the summary says about each, in this order.
_OUTCOME_TEXT = (
    (NOT_CONFIRMED, "{n} tested with a CVE-specific check and not confirmed"),
    (VERSION_ONLY, "{n} whose template only looks at the reported version, which would "
                   "prove nothing new"),
    (NO_TEMPLATE, "{n} without a nuclei template"),
    (UNSUPPORTED, "{n} whose template cannot be run against a network service"),
    (CALLBACK, "{n} that only show when the target contacts a server on the internet, "
               "which Sentinel does not make it do"),
    (GATED, "{n} needing an intrusive template, blocked by the offensive gate"),
    (ERROR, "{n} whose check failed or timed out"),
    (OVER_BUDGET, "{n} left out by the budget (cve_verify_max)"),
    (STOPPED, "{n} not reached before the run was stopped"),
)

# Why a CVE was not looked up for public exploits.
_MISSED_TEXT = (
    (STOPPED, "Not reached before the run was stopped"),
    (ERROR, "The lookup failed or timed out"),
)

_OUTCOMES_KEY = "cve_verify.outcomes"      # (host, port, cve) -> outcome, whole run
_UNCHECKED_KEY = "cve_verify.unchecked"    # {(host, port, cve)} nuclei was missing for
_SUMMARY_KEY = "cve_verify.summary"        # the run's one summary Finding
_INDEX_KEY = "cve_verify.templates"        # CVE -> template files
_EXPLOITS_KEY = "cve_verify.exploits"      # CVE -> its public exploits, whole run
_MISSED_KEY = "cve_verify.missed"          # CVE -> why it was not looked up
_MISSED_NOTE_KEY = "cve_verify.missed_note"      # the run's one Finding about those

_NEGATIVE_TAG = "tested-negative"
_NEGATIVE_TEXT = "A CVE-specific check ran against this port and did not confirm it."
_POSITIVE_TEXT = "A CVE-specific check ran against this port and confirmed it."
# What core.vuln.match says against a match by version; a confirmed check settles it.
_DOUBT_TAGS = ("backport-possible", "conditional", "client-only")


def _gate_ok(ctx) -> bool:
    """The shared offensive gate (see core.gating): authorized lab AND (explicit
    per-run flag OR in-scope auto-authorization under max/full_spectrum)."""
    return offensive_gate_ok(ctx)


def _scheme(port, record: Optional[dict] = None) -> str:
    """http or https for a port: what recon saw there, else by port number."""
    record = record or {}
    service = str(record.get("service", "") or "").lower()
    if record.get("tunnel") == "ssl" or "https" in service or "ssl" in service:
        return "https"
    if record.get("method") == "probed" and service.startswith("http"):
        return "http"                                # -sV spoke to it in clear text
    try:
        return "https" if int(port) in _HTTPS_PORTS else "http"
    except (TypeError, ValueError):
        return "https"


def run_verify(cve: str, target: str, config, *, gate_ok: bool, templates: List[Template],
               should_stop: Optional[Callable[[], bool]] = None) -> Optional[List[dict]]:
    """Run the CVE's own nuclei template(s) against target; return parsed matches, or None
    when nuclei failed, timed out, was stopped or got no answer to one of its requests (none of
    which is "no match")."""
    to = int(getattr(config, "pd_timeout_seconds", 10) or 10)
    host = urlsplit(target if "://" in target else f"//{target}").hostname or ""
    # -no-interactsh: never make a host of this network contact nuclei's public server.
    # -disable-redirects: a redirect may lead to a host that is not ours to test.
    # -error-log: a target that does not answer is otherwise a quiet "no match", exit code 0.
    args = [find_tool(config, "nuclei")[0] or "nuclei", "-jsonl", "-silent", "-no-color",
            "-disable-update-check", "-no-interactsh", "-disable-redirects",
            "-error-log", "/dev/stderr"]
    for t in templates:
        args += ["-t", t.path]
    args += ["-timeout", str(to),
             "-rate-limit", str(request_rate(config, host)), "-u", target]
    if not gate_ok:
        args += ["-exclude-tags", ",".join(_EXCLUDE_TAGS)]
    run = run_tool(args, timeout=to + 40, should_stop=should_stop)
    run = run if isinstance(run, ToolRun) else ToolRun.of(*run)
    matches = parse_nuclei(load_jsonl(run[1]))
    lost = [r["error"] for r in load_jsonl(run.said) if r.get("error")]
    if (run[0] != 0 or lost) and not matches:
        log.warning("cve_verify: %s on %s was not checked: %s", cve, target,
                    f"{len(lost)} request(s) without an answer ({lost[0]})" if lost else
                    f"nuclei ended with exit code {run[0]} {run.error}")
        return None
    return matches


def _num(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return -1.0


def _key(v: Dict) -> Tuple[str, str, str]:
    return v["host"], str(v["port"] or ""), v["cve"]


def _names(cves: List[str], limit: int = 40) -> str:
    more = f" and {len(cves) - limit} more" if len(cves) > limit else ""
    return ", ".join(cves[:limit]) + more


@register
class CveVerify(Module):
    manifest = Manifest(
        name="red.cve_verify", category="red",
        title="CVE verification + exploit lookup",
        description="Verify version-based CVE candidates with nuclei and flag "
                    "public exploits (offline searchsploit); scope-locked.",
        requires_tools=[],
        consumes=["vuln"], provides=["cve_verify"],
        produces=["vuln", "observation"],
        offensive=False, phase="E5", display="CVE verify + exploit lookup")

    def is_available(self, ctx) -> Tuple[bool, str]:
        return (True, "")

    # --- which actions this invocation performs --------------------------
    def _modes(self, ctx) -> Tuple[bool, bool]:
        """(do_verify, do_exploit). A triggered task names one mode via options; a
        standalone run does both, each unless the settings or this run switched it off."""
        cfg = ctx.config
        trig = getattr(ctx, "trigger", None)
        verify_on = bool(getattr(cfg, "cve_verify_enabled", True))
        exploit_on = bool(getattr(cfg, "exploit_lookup_enabled", True))
        if trig:
            mode = ""
            opts = trig.get("options") or {}
            if isinstance(opts, dict):
                mode = str(opts.get("mode", "") or "")
            if mode == "verify":
                return (verify_on, False)
            if mode == "exploit":
                return (False, exploit_on)
        return (verify_on and part_wanted(ctx, "cve_verify"),
                exploit_on and part_wanted(ctx, "exploit_lookup"))

    # --- vuln candidates (scope-locked) ----------------------------------
    def _vulns(self, ctx) -> List[Dict]:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return []
        trig = getattr(ctx, "trigger", None)
        out, seen = [], set()
        host_filter = (ctx.target or "").strip() if trig else None
        port_filter = trig.get("port") if trig else None
        for f in kb.get_facts("vuln"):
            a = f.attributes
            host = str(a.get("host", "") or "")
            cve = str(a.get("cve", "") or "")
            port = a.get("port")
            if not host or not cve:
                continue
            if host_filter is not None and host != host_filter:
                continue
            if port_filter not in (None, "") and str(port) != str(port_filter):
                continue
            if not self._host_allowed(ctx, host, a):
                continue
            k = (host, str(port), cve)
            if k in seen:
                continue
            seen.add(k)
            out.append({"host": host, "port": port, "cve": cve,
                        "verified": bool(a.get("verified")),
                        "exploit_available": bool(a.get("exploit_available")),
                        "order": (not a.get("kev"), -_num(a.get("epss")),
                                  -_num(a.get("cvss")), cve)})
        return sorted(out, key=lambda v: v["order"])     # the budget goes to the worst

    def _host_allowed(self, ctx, host: str, attrs: dict) -> bool:
        from core.triggers import scope_lock_ok
        ok, _ = scope_lock_ok(host, (ctx.target or "").strip())
        return ok or bool(attrs.get("in_scope"))

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        do_verify, do_exploit = self._modes(ctx)
        if not (do_verify or do_exploit):
            if not triggered:
                self._skip(ctx, "cve_verify and exploit_lookup both disabled")
            return
        vulns = self._vulns(ctx)
        if not vulns:
            if not triggered:
                self._skip(ctx, "no in-scope CVE candidate to verify")
            return
        if do_verify:
            self._verify_all(ctx, vulns, int(getattr(cfg, "cve_verify_max", 50) or 50),
                             triggered)
        if do_exploit:
            self._exploit_all(ctx, vulns)

    # --- verification -----------------------------------------------------
    def _verify_all(self, ctx, vulns, budget: int, triggered: bool) -> None:
        problem = find_tool(ctx.config, "nuclei")[1]
        if not problem and not templates_present(ctx.config):
            problem = "no nuclei templates are cached (run `sentinel pd-update`)"
        if problem:
            # A triggered call sees one host:port only; the run's total is what counts.
            unchecked = (ctx.store.get(_UNCHECKED_KEY) or set()) \
                | {_key(v) for v in vulns if not v["verified"]}
            ctx.store.set(_UNCHECKED_KEY, unchecked)
            ctx.log.info("cve_verify: %d candidate(s) not verified so far: %s",
                         len(unchecked), problem)
            self._annotate(ctx, {"status": "unavailable", "reason": problem,
                                 "candidates": len(unchecked)})
            if not triggered and unchecked:
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_status", severity=Severity.INFO,
                    target=ctx.target or "(scan)", title="CVE verification could not run",
                    detail=f"{len(unchecked)} CVE candidate(s) were not checked: {problem}. "
                           "They remain potential matches.",
                    tags=["cve-verify", "verification-summary", "skipped"])
            return
        gate = _gate_ok(ctx)
        outcomes = ctx.store.get(_OUTCOMES_KEY) or {}
        should_stop = getattr(ctx, "should_stop", None) or (lambda: False)
        ran = 0
        for v in vulns:
            key = _key(v)
            if v["verified"] or outcomes.get(key, OVER_BUDGET) != OVER_BUDGET:
                continue                             # settled earlier in this run
            if should_stop():
                outcomes[key] = STOPPED
                continue
            try:
                templates, outcome = self._templates_for(ctx, v["cve"], gate)
                if templates and ran >= budget:
                    outcome = OVER_BUDGET
                elif templates:
                    ran += 1
                    outcome = self._verify_one(ctx, v, templates, gate)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("cve_verify: %s on %s failed: %s", v["cve"], v["host"], e)
                outcome = ERROR
            outcomes[key] = outcome
        ctx.store.set(_OUTCOMES_KEY, outcomes)
        self._summarize(ctx, outcomes)

    def _templates_for(self, ctx, cve: str, gate: bool) -> Tuple[List[Template], str]:
        """(templates to run, outcome when there are none)."""
        root = templates_dir(ctx.config)
        cached = ctx.store.get(_INDEX_KEY)
        if cached is None:
            cached = (template_index(root), nuclei_ignores(root))
            ctx.store.set(_INDEX_KEY, cached)
        index, ignores = cached
        files = index.get(cve.upper(), [])
        usable = [t for t in (read_template(f, root, ignores) for f in files)
                  if t is not None and t.usable]
        proving = [t for t in usable if t.proves]
        here = [t for t in proving if not t.callback]
        allowed = [t for t in here if gate or not t.tags & set(_EXCLUDE_TAGS)]
        return allowed, (NO_TEMPLATE if not files else UNSUPPORTED if not usable
                         else VERSION_ONLY if not proving else CALLBACK if not here
                         else GATED)

    def _verify_one(self, ctx, v, templates: List[Template], gate: bool) -> str:
        host, port = v["host"], v["port"]
        address = f"{host}:{port}" if port not in (None, "") else host
        target = f"{_scheme(port, self._port_record(ctx, host, port))}://{address}" \
            if any(t.web for t in templates) else address
        should_stop = getattr(ctx, "should_stop", None) or (lambda: False)
        matches = run_verify(v["cve"], target, ctx.config, gate_ok=gate, templates=templates,
                             should_stop=should_stop)
        if matches is None:
            return STOPPED if should_stop() else ERROR
        if not matches:
            self._mark_negative(ctx, v)
            return NOT_CONFIRMED
        self._fact(ctx, {"host": host, "port": port, "cve": v["cve"],
                         "verified": True, "state": "confirmed"}, 0.95)
        self._mark_confirmed(ctx, v)
        ctx.store.add_finding(
            module=self.manifest.name, type="vuln_confirmed", severity=Severity.HIGH,
            target=host,
            title=f"{v['cve']} CONFIRMED (verified) on {address}",
            detail="nuclei verification template matched — confidence upgraded "
                   "potential(version) -> confirmed(verified).",
            evidence=f"nuclei template {matches[0].get('template_id') or templates[0].id} "
                     f"matched {target}",
            tags=["vuln", "cve-verified", "confirmed", f"cve:{v['cve']}"]
                 + ([f"port:{port}"] if port not in (None, "") else []))
        return CONFIRMED

    @staticmethod
    def _reported(ctx, v) -> list:
        """The findings that report this CVE on this host, those for its port first."""
        found = [f for f in ctx.store.findings()
                 if f.type in ("vuln", "vuln_confirmed", "nse_vuln") and f.target == v["host"]
                 and f"cve:{v['cve']}" in f.tags]
        return sorted(found, key=lambda f: f"port:{v['port']}" not in f.tags)

    def _version_matches(self, ctx, v) -> list:
        """blue.vuln_match's own findings about this CVE on this very port."""
        return [f for f in self._reported(ctx, v)
                if f.module == "blue.vuln_match" and f"port:{v['port']}" in f.tags]

    def _mark_negative(self, ctx, v) -> None:
        """Say in the version match itself that a check did not confirm it. It stays listed:
        not confirmed is not cleared. What nuclei found by another template is left alone."""
        for f in self._version_matches(ctx, v):
            if not {"nuclei", _NEGATIVE_TAG} & set(f.tags):
                f.detail = f"{f.detail} {_NEGATIVE_TEXT}".strip()
                f.tags.append(_NEGATIVE_TAG)

    def _mark_confirmed(self, ctx, v) -> None:
        """Take the doubts off the version match: the correlation rules leave a doubtful
        one out, and a proven KEV hole must not be missing there."""
        for f in self._version_matches(ctx, v):
            if _POSITIVE_TEXT not in f.detail:
                f.detail = f"{f.detail} {_POSITIVE_TEXT}".strip()
            f.tags = [t for t in f.tags if t not in _DOUBT_TAGS]

    @staticmethod
    def _port_record(ctx, host, port) -> dict:
        """Recon's record of host:port ({} when it has none)."""
        for a in ctx.store.assets():
            if a.ip == host:
                return next((p for p in (a.ports or [])
                             if isinstance(p, dict) and str(p.get("port")) == str(port)), {})
        return {}

    # --- summary ----------------------------------------------------------
    def _summarize(self, ctx, outcomes: Dict[Tuple, str]) -> None:
        """Write the run's totals: the annotation, and one finding updated in place."""
        if not outcomes:
            return
        count = Counter(outcomes.values())
        total, confirmed = len(outcomes), count[CONFIRMED]
        tested = sum(count[o] for o in _TESTED)
        if confirmed:
            status, title = "confirmed", f"{confirmed} of {total} CVE candidate(s) confirmed"
        elif tested:
            status = "none-confirmed"
            title = f"none of the {tested} tested CVE candidate(s) was confirmed"
        else:
            status = "nothing-testable"
            title = f"none of the {total} CVE candidate(s) could be tested"
        self._annotate(ctx, {
            "status": status, "reason": "", "candidates": total, "tested": tested,
            "confirmed": confirmed, "outcomes": dict(count),
            "results": [{"host": h, "port": p, "cve": c, "outcome": o}
                        for (h, p, c), o in sorted(outcomes.items())][:200]})
        rest = [text.format(n=count[o]) for o, text in _OUTCOME_TEXT if count[o]]
        self._note(
            ctx, _SUMMARY_KEY, ["cve-verify", "verification-summary"],
            title=f"CVE verification: {title}",
            detail=(("Not confirmed: " + "; ".join(rest) + ". " if rest else "")
                    + "A candidate that was not confirmed is still a potential match, "
                      "not a cleared one."),
            evidence="; ".join(f"{c} {h}{':' + p if p else ''} {o}" for (h, p, c), o
                               in sorted(outcomes.items(), key=lambda x: x[0][2])[:25]))
        ctx.log.info("cve_verify: %s (%s)", title,
                     ", ".join(f"{o} {n}" for o, n in sorted(count.items())))

    @staticmethod
    def _annotate(ctx, values: dict) -> None:
        ctx.store.annotate("cve_verify", {**(ctx.store.annotation("cve_verify") or {}),
                                          **values})

    # --- public exploits (offline) ----------------------------------------
    def _exploit_all(self, ctx, vulns) -> None:
        """One lookup per CVE and run; its answer counts for every host and port."""
        ready = exploit_db_available(ctx.config)
        should_stop = getattr(ctx, "should_stop", None) or (lambda: False)
        exploits = ctx.store.get(_EXPLOITS_KEY) or {}
        missed = ctx.store.get(_MISSED_KEY) or {}
        for v in vulns:
            cve = v["cve"]
            if v["exploit_available"] or cve in missed:
                continue
            try:
                if cve not in exploits:
                    hits = None if should_stop() else search_cve(cve, ctx.config)
                    if hits is None:
                        missed[cve] = STOPPED if should_stop() else ERROR
                        continue
                    exploits[cve] = hits
                if exploits[cve]:
                    self._flag_exploit(ctx, v, exploits[cve])
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("cve_verify: exploit lookup for %s failed: %s", cve, e)
                missed[cve] = ERROR
        ctx.store.set(_EXPLOITS_KEY, exploits)
        ctx.store.set(_MISSED_KEY, missed)
        found = sum(1 for hits in exploits.values() if hits)
        self._annotate(ctx, {"exploit_db": ready, "exploits_found": found,
                             # without the tool nothing was checked
                             "exploits_checked": len(exploits) if ready else 0})
        ctx.log.info("cve_verify: exploit lookup: %s", "searchsploit is not installed"
                     if not ready else f"{found} of {len(exploits)} CVE(s) with a public exploit")
        if missed:
            self._note_missed(ctx, missed)

    def _note_missed(self, ctx, missed: Dict[str, str]) -> None:
        one = len(missed) == 1
        why = [f"{text}: {_names([c for c, o in missed.items() if o == outcome])}."
               for outcome, text in _MISSED_TEXT if outcome in missed.values()]
        self._note(
            ctx, _MISSED_NOTE_KEY, ["cve-verify", "exploit-lookup", "incomplete"],
            title=f"Public exploits not looked up for {len(missed)} CVE{'' if one else 's'}",
            detail=" ".join(why) + " A public exploit may exist for "
                   + ("it." if one else "any of them."),
            evidence=", ".join(missed))

    def _flag_exploit(self, ctx, v, hits: List[dict]) -> None:
        top = hits[0]
        reported = self._reported(ctx, v)
        # No worse than the CVE itself: that an exploit exists does not show it fits here.
        # (info is a CVE without a score, which says nothing.)
        severity = max((f.severity for f in reported if f.severity != "info"),
                       key=lambda s: SEVERITY_RANK.get(s, 0), default=Severity.MEDIUM)
        # (A generic nuclei sweep may rest on the version too: no confirmation, but more than
        # our own comparison.)
        confirmed = any(f.type == "vuln_confirmed" for f in reported)
        by_version = all(f.module == "blue.vuln_match" and "nuclei" not in f.tags
                         for f in reported)
        cpe = next((t for f in reported for t in f.tags if t.startswith("cpe:")), "")
        self._fact(ctx, {"host": v["host"], "port": v["port"], "cve": v["cve"],
                         "exploit_available": True, "exploit_count": len(hits)}, 0.7)
        ctx.store.add_finding(
            module=self.manifest.name, type="exploit_available", severity=severity,
            target=v["host"],
            title=f"Public exploit code exists for {v['cve']} "
                  + (f"on {v['host']}" if confirmed else f"(potential match on {v['host']})"),
            detail=f"{len(hits)} Exploit-DB entr{'y' if len(hits) == 1 else 'ies'} "
                   f"(e.g. {top.get('title','')}, EDB-ID {top.get('edb_id','')}). "
                   + ("The CVE was matched by version only, and the exploit may be written "
                      "for another product." if by_version else
                      "The exploit may be written for another product."),
            evidence=f"searchsploit --cve {v['cve']} -> {len(hits)} result(s)",
            tags=["vuln", "exploit-available", f"cve:{v['cve']}"]
                 + ([f"edb:{top.get('edb_id')}"] if top.get("edb_id") else [])
                 + ([cpe] if cpe else []))

    # --- helpers ----------------------------------------------------------
    def _note(self, ctx, key: str, tags: List[str], **text: str) -> None:
        """A note about the whole run: one finding, updated in place."""
        note = ctx.store.get(key)
        if note is None:
            ctx.store.set(key, ctx.store.add_finding(
                module=self.manifest.name, type="module_status", severity=Severity.INFO,
                target=ctx.store.run.target or "(scan)", tags=tags, **text))
            return
        for name, value in text.items():
            setattr(note, name, value)

    def _fact(self, ctx, attrs, conf) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            kb.add_fact("vuln", {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=self.manifest.name, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("cve_verify: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="CVE verification skipped",
            detail=f"skipped: {reason}", tags=["cve-verify", "skipped"])
