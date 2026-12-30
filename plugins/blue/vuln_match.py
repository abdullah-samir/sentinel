# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.vuln_match — map discovered service versions to CVEs, offline.

DEFENSIVE / OFFLINE: this module performs NO network I/O. It reads ONLY the local
cache built out of band by ``sentinel vuln-sync`` (opened read-only) plus the
services recon already discovered, and ranks matched CVEs by real-world risk
(KEV-listed -> high EPSS -> high CVSS; CVSS and EPSS are never multiplied).

Findings are framed as POTENTIAL matches to verify: each carries a confidence and
a "vuln data as of <dates>" line. Below the configured min confidence a match is
skipped rather than inflated. A host with many CVEs is bounded — individual
findings for KEV-listed + above-threshold CVEs (capped per service) plus one
rollup that names the rest.

``is_available`` stays True (the module is operational whenever it loads). An empty
result is always explained, once per run however often the module is triggered: no
cache, a cache with holes in it (CVE years never synced), services without a version, or
a version too short to tell ("Apache/2.4"), with the CVEs it leaves open. What was
checked, against which data, is saved under ``stats["vuln_data"]``.
Claims NO interface and is not offensive.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from core.module import Manifest, Module
from core.registry import register
from core.schema import Severity
from core.vuln import db_path_for, open_db
from core.vuln.db import year_ranges
from core.vuln.match import (check_service, parse_vuln_finding, rank_matches,
                             service_lookups, vuln_finding_tags)

_NO_DB_FLAG = "vuln.no_db_reported"
_NO_VERSION_FLAG = "vuln.no_version_reported"
_COVERAGE_KEY = "vuln.coverage"            # the cache does not change during a run
_CHECKED_KEY = "vuln.checked"              # (host, port, proto) -> outcome
_REPORTED_KEY = "vuln.reported"            # {(host, port, product, version)} with CVEs
_OUTCOMES = ("matched", "no-match", "inconclusive", "no-version")


@register
class VulnMatch(Module):
    manifest = Manifest(
        name="blue.vuln_match", category="blue", title="CVE match + prioritization",
        description="Map discovered service versions to CVEs from the local cache "
                    "and rank them by KEV / EPSS / CVSS (offline).",
        consumes=["service"], produces=["vuln"], offensive=False,
        phase="4", display="Vuln match (CVE)")

    def is_available(self, ctx) -> Tuple[bool, str]:
        # Operational whenever it loads; the missing/empty-DB case is reported by
        # run() as a single info finding (so it isn't repeated per triggered task).
        return (True, "")

    # --- target resolution (from the store's assets; no network, no KB need) --
    def _services(self, ctx) -> List[Dict]:
        """Service rows to match, from recon's Assets. Triggered -> only the
        trigger's host:port; standalone -> every discovered service. Only ports
        carrying product/version/CPE are matchable."""
        want_host = want_port = None
        trig = getattr(ctx, "trigger", None)
        if trig:
            want_host = (ctx.target or "").strip()
            want_port = trig.get("port")
        out: List[Dict] = []
        for a in ctx.store.assets():
            if getattr(a, "kind", "host") != "host":
                continue
            ip = a.ip
            if want_host and ip != want_host:
                continue
            for pd in (a.ports or []):
                port = pd.get("port")
                if want_port is not None and str(port) != str(want_port):
                    continue
                out.append({"host": ip, "port": port, "proto": pd.get("proto", "tcp"),
                            "name": pd.get("service", ""), "product": pd.get("product", ""),
                            "version": pd.get("version", ""), "cpe": pd.get("cpe", ""),
                            "cpes": pd.get("cpes") or [],
                            "extrainfo": pd.get("extrainfo", "")})
        return out

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        cfg = ctx.config
        db = open_db(db_path_for(cfg))
        if db is None or db.is_empty():
            if db is not None:
                db.close()
            if not ctx.store.get(_NO_DB_FLAG):
                ctx.store.set(_NO_DB_FLAG, True)
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_status",
                    severity=Severity.INFO, target=ctx.target or "(scan)",
                    title="No local vulnerability database",
                    detail="no local vulnerability DB — run `sentinel vuln-sync` "
                           "(last sync: never)", tags=["vuln", "skipped"])
            return
        try:
            dates = db.data_dates()
            coverage = self._coverage(ctx, db)
            asof = self._asof_human(dates, coverage)
            min_conf = str(getattr(cfg, "vuln_min_confidence", "medium"))
            checked = ctx.store.get(_CHECKED_KEY) or {}
            reported = ctx.store.get(_REPORTED_KEY) or set()
            total_cves = 0
            for svc in self._services(ctx):
                host, port = svc["host"], svc["port"]
                key = (host, port, svc["proto"])
                if checked.get(key) == "matched":
                    continue                      # by a triggered task earlier in this run
                software = (host, port, svc["product"], svc["version"])
                if software in reported:
                    checked[key] = "matched"      # e.g. a DNS server on 53/tcp and 53/udp
                    continue
                query = {k: svc[k] for k in ("product", "version", "cpe", "cpes")}
                try:
                    if not service_lookups(**query):
                        checked[key] = "no-version"
                        continue                  # nothing reliable to match on
                    result = check_service(db, **query, extrainfo=svc["extrainfo"],
                                           min_confidence=min_conf)
                    checked[key] = ("matched" if result.matches else "inconclusive"
                                    if result.inconclusive else "no-match")
                    if result.matches:
                        reported.add(software)
                        total_cves += self._emit(ctx, svc, rank_matches(result.matches),
                                                 dates, asof)
                    if result.undecided:
                        self._report_undecided(ctx, svc, result, asof)
                except Exception as e:  # noqa: BLE001 — one odd service can't stop the rest
                    ctx.log.error("vuln_match: %s:%s failed: %s", host, port, e)
                    checked.setdefault(key, "inconclusive")
            ctx.store.set(_CHECKED_KEY, checked)
            ctx.store.set(_REPORTED_KEY, reported)
            count = {o: sum(1 for v in checked.values() if v == o) for o in _OUTCOMES}
            self._annotate(ctx, dates, coverage, count, [
                f"{host}:{port}/{proto}" for (host, port, proto), outcome in checked.items()
                if outcome in ("no-version", "inconclusive")])
            if count["matched"] or count["no-match"] or count["inconclusive"]:
                self._report_coverage(ctx, coverage, asof)
            elif count["no-version"] and not getattr(ctx, "trigger", None):
                self._report_no_version(ctx, count["no-version"], asof)
            ctx.log.info("vuln_match: %d CVE finding(s); run so far: %d service(s) matched, "
                         "%d without a known CVE, %d inconclusive, %d without a version [%s]",
                         total_cves, *(count[o] for o in _OUTCOMES), asof)
        finally:
            db.close()

    # --- explaining the result --------------------------------------------
    @staticmethod
    def _coverage(ctx, db) -> Dict:
        """What the cache can match at all; worked out once per run."""
        cov = ctx.store.get(_COVERAGE_KEY)
        if cov is None:
            cov = db.coverage()
            ctx.store.set(_COVERAGE_KEY, cov)
        return cov

    def _annotate(self, ctx, dates, cov, count, not_matched) -> None:
        """Save what was checked against which data with the run, so a report can tell
        "nothing found" from "nothing could be checked". A service whose version settles
        nothing counts as one without a (usable) version; ``not_matched`` names both, so
        that a CVE which is no longer reported there is not taken for a repaired one."""
        ctx.store.annotate("vuln_data", {
            "complete": cov["complete"], "reasons": cov["reasons"], "cves": cov["cves"],
            "years": year_ranges(cov["years"]),
            "missing_years": year_ranges(cov["missing_years"]),
            "kev_total": cov["kev_total"], "kev_missing": len(cov["kev_missing"]),
            "as_of": dates, "services_matched": count["matched"],
            "services_without_match": count["no-match"],
            "services_without_version": count["no-version"] + count["inconclusive"],
            "services_inconclusive": count["inconclusive"], "not_matched": not_matched})

    def _report_coverage(self, ctx, cov, asof) -> None:
        """ONE info finding when the cache has holes: an empty (or short) CVE list then
        says nothing about the services."""
        if cov["complete"]:
            return
        ctx.store.add_finding(                     # identical text -> stored once per run
            module=self.manifest.name, type="module_status", severity=Severity.INFO,
            target=ctx.store.run.target or "(scan)", title="CVE data is incomplete",
            detail=("CVE data is incomplete: " + "; ".join(cov["reasons"]) + ". Services "
                    "were not checked against what is missing, so no CVE here does not "
                    "mean no known vulnerability. Run `sentinel vuln-sync` and scan again."),
            evidence=f"{cov['cves']:,} CVEs in the local cache; vuln data as of {asof}",
            tags=["vuln", "vuln-data-incomplete"])

    def _report_no_version(self, ctx, n, asof) -> None:
        # The dominant reason cve_match produces nothing is services with no version
        # to match on (recon ran without -sV): say so instead of looking dead.
        if ctx.store.get(_NO_VERSION_FLAG):
            return
        ctx.store.set(_NO_VERSION_FLAG, True)
        ctx.store.add_finding(
            module=self.manifest.name, type="module_status", severity=Severity.INFO,
            target=ctx.target or "(scan)",
            title="CVE matching had no service versions to work with",
            detail=(f"None of the {n} in-scope service(s) carried a product and version, so "
                    "no CVE could be matched. Enable service/version detection "
                    "(-sV) or pick a deeper profile (deep/paranoid/max) so recon "
                    "fingerprints services first."),
            evidence=f"{n} service(s) without a version; vuln data as of {asof}",
            tags=["vuln", "no-version"])

    def _report_undecided(self, ctx, svc, result, asof) -> None:
        """One info finding for a service whose version leaves CVEs open: they are not
        reported as findings, but their silence would read as "not affected"."""
        still_open = rank_matches(result.undecided)
        n, kev = len(still_open), sum(1 for m in still_open if m.kev)
        label = svc.get("product") or svc.get("name") or "service"
        component = still_open[0].component
        version = result.cut_short or svc["version"]
        if result.cut_short:
            why = (f"Only version {version} is revealed. {n} CVE(s) affect some {version}.x "
                   "releases and not others")
            advice = "Look up the exact version on the host to settle them."
        else:
            why = (f"{n} CVE(s) state an affected range that version {version} cannot be "
                   "compared with")
            advice = "Check them by hand."
        listed = ", ".join(m.cve + (" [KEV]" if m.kev else "") for m in still_open[:10])
        ctx.store.add_finding(
            module=self.manifest.name, type="module_status", severity=Severity.INFO,
            target=svc["host"],
            title=f"{n} CVE(s) could not be decided — "
                  f"{f'{component} on {label}' if component else f'{label} {version}'} "
                  f"({svc['port']}/{svc['proto']})",
            detail=f"{why}, so they were neither reported nor ruled out"
                   + (f" ({kev} of them known to be exploited)" if kev else "")
                   + f". {advice}",
            evidence=f"{svc['port']}/{svc['proto']} undecided: {listed}"
                     + (f" and {n - 10} more" if n > 10 else "")
                     + f"; vuln data as of {asof}",
            tags=["vuln", "vuln-undecided", f"port:{svc['port']}", f"count:{n}"])

    # --- emit (bounding: individual surfaced + capped, then one rollup) ----
    def _emit(self, ctx, svc, ranked, dates, asof) -> int:
        cfg = ctx.config
        host, port, proto = svc["host"], svc["port"], svc.get("proto", "tcp")
        epss_thr = float(getattr(cfg, "vuln_epss_threshold", 0.10))
        cvss_thr = float(getattr(cfg, "vuln_cvss_threshold", 7.0))
        cap = int(getattr(cfg, "vuln_max_findings_per_service", 10))

        def surfaces(m) -> bool:
            return bool(m.kev
                        or (m.epss is not None and m.epss >= epss_thr)
                        or (m.cvss_base is not None and m.cvss_base >= cvss_thr))

        surfaced = [m for m in ranked if surfaces(m)]
        emitted = surfaced[:cap] if cap > 0 else surfaced
        emitted_set = set(id(m) for m in emitted)
        remaining = [m for m in ranked if id(m) not in emitted_set]

        label = svc.get("product") or svc.get("name") or "service"
        for m in emitted:
            kevtxt = " [KEV]" if m.kev else ""
            ctx.store.add_finding(
                module=self.manifest.name, type="vuln", severity=m.severity, target=host,
                title=f"{m.cve}{kevtxt} — {m.component + ' on ' if m.component else ''}"
                      f"{label} ({port}/{proto})",
                detail=" ".join([f"Potential match to verify (confidence {m.confidence}), "
                                 "based on the reported version only.",
                                 *m.caveats(), m.description]).strip(),
                evidence=(f"{port}/{proto} cve={m.cve} "
                          f"cvss={m.cvss_base if m.cvss_base is not None else 'unknown'}"
                          f"({m.cvss_version or '-'}) "
                          f"epss={m.epss if m.epss is not None else '-'} "
                          f"(pct {m.epss_percentile if m.epss_percentile is not None else '-'}) "
                          f"kev={m.kev} cpe={m.matched_cpe} confidence={m.confidence}; "
                          f"vuln data as of {asof}"),
                tags=vuln_finding_tags(m, port, dates))
            self._write_fact(ctx, host, port, m)

        if remaining:
            kev_n = sum(1 for m in remaining if m.kev)
            # Left out by the cap alone: not "lower-priority".
            cut = sum(1 for m in remaining if surfaces(m) and not m.client_only)
            listed = ", ".join(
                f"{m.cve} ({'no score' if m.cvss_base is None else m.cvss_base}"
                f"{', KEV' if m.kev else ''}{', client only' if m.client_only else ''})"
                for m in remaining)
            ctx.store.add_finding(
                module=self.manifest.name, type="vuln_rollup", severity=Severity.INFO,
                target=host,
                title=(f"{len(remaining)} more CVE(s), {cut} of them above the reporting "
                       "thresholds" if cut else
                       f"{len(remaining)} additional lower-priority CVE(s)")
                      + f" — {label} ({port}/{proto})",
                detail=(f"{len(remaining)} further potential CVE match(es) below the "
                        f"surfacing thresholds (EPSS>={epss_thr}, CVSS>={cvss_thr}) or "
                        f"beyond the per-service cap of {cap}"
                        + (f", including {kev_n} KEV-listed" if kev_n else "")
                        + f". The CVE(s), with CVSS score: {listed}. Vuln data as of {asof}."),
                evidence=f"{port}/{proto} remaining={len(remaining)}",
                tags=["vuln", "vuln-rollup", f"port:{port}", f"count:{len(remaining)}"])
        return len(emitted)

    def _write_fact(self, ctx, host, port, m) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            attrs = {"host": host, "port": port, "cve": m.cve,
                     "confidence": m.confidence, "kev": m.kev, "rank": m.rank}
            if m.cvss_base is not None:
                attrs["cvss"] = m.cvss_base
            if m.epss is not None:
                attrs["epss"] = m.epss
            if m.distro:
                attrs["backport_possible"] = m.distro
            kb.add_fact("vuln", attrs, source_module=self.manifest.name, confidence=0.6)
        except Exception:  # noqa: BLE001 — a KB hiccup never aborts matching
            pass

    @staticmethod
    def _asof_human(dates: Dict[str, str], cov: Dict) -> str:
        span = f" (CVE years {year_ranges(cov['years'])} only)" \
            if cov["years"] and cov["missing_years"] else ""
        return (f"NVD {dates.get('nvd') or 'unknown'}{span}, "
                f"EPSS {dates.get('epss') or 'unknown'}, "
                f"KEV {dates.get('kev') or 'unknown'}")


# re-export the decoder so the report can parse vuln findings without importing
# the plugin directly
_parse_vuln_finding = parse_vuln_finding
