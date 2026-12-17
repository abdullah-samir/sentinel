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
rollup for the rest.

``is_available`` stays True (the module is operational whenever it loads); when
the cache is missing/empty it emits ONE info finding pointing at ``vuln-sync`` and
returns, so the guidance appears exactly once even if triggered per service.
Claims NO interface and is not offensive.
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple

from core.module import Manifest, Module
from core.registry import register
from core.schema import Severity
from core.vuln import open_db
from core.vuln.match import (match_service, parse_vuln_finding, rank_matches,
                             vuln_finding_tags)

_NO_DB_FLAG = "vuln.no_db_reported"


def _db_path(config) -> Path:
    p = Path(getattr(config, "vuln_db_path", "") or "data/state/vuln.sqlite")
    if not p.is_absolute():
        p = Path(config.root) / p
    return p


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
                            "version": pd.get("version", ""), "cpe": pd.get("cpe", "")})
        return out

    def _already_matched(self, ctx, host, port) -> bool:
        """In-run dedup (P2 pattern): skip a host:port this module already matched
        this run (e.g. a triggered task before the vuln_audit step)."""
        kb = getattr(ctx, "kb", None)
        if kb is None or port is None:
            return False
        try:
            for f in kb.get_facts("vuln", host=host, port=port):
                if f.source_module == self.manifest.name:
                    return True
        except Exception:  # noqa: BLE001
            return False
        return False

    # --- run --------------------------------------------------------------
    def run(self, ctx) -> None:
        cfg = ctx.config
        db = open_db(_db_path(cfg))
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
            asof = self._asof_human(dates)
            min_conf = str(getattr(cfg, "vuln_min_confidence", "medium"))
            matched_services = 0
            total_cves = 0
            considered = 0
            no_version = 0
            for svc in self._services(ctx):
                host, port = svc["host"], svc["port"]
                if self._already_matched(ctx, host, port):
                    continue
                considered += 1
                if not (svc.get("cpe") or (svc.get("product") and svc.get("version"))):
                    no_version += 1
                    continue                      # nothing reliable to match on
                matches = match_service(
                    db, product=svc.get("product", ""), version=svc.get("version", ""),
                    cpe=svc.get("cpe") or None, min_confidence=min_conf)
                if not matches:
                    continue
                ranked = rank_matches(matches)
                n = self._emit(ctx, svc, ranked, dates, asof)
                matched_services += 1
                total_cves += n
            # Explain an empty result instead of looking dead: the dominant reason
            # cve_match produces nothing is services with no version/CPE to match on
            # (recon ran without -sV). Surface it ONCE so the report says why.
            if matched_services == 0 and no_version > 0:
                ctx.store.add_finding(
                    module=self.manifest.name, type="module_status", severity=Severity.INFO,
                    target=ctx.target or "(scan)",
                    title="CVE matching had no service versions to work with",
                    detail=(f"{no_version} in-scope service(s) carried no version/CPE, so "
                            "no CVE could be matched. Enable service/version detection "
                            "(-sV) or pick a deeper profile (deep/paranoid/max) so recon "
                            "fingerprints services first."),
                    evidence=f"{considered} service(s) considered, {no_version} without a "
                             f"version; vuln data as of {asof}",
                    tags=["vuln", "no-version"])
            ctx.log.info("vuln_match: %d service(s) matched, %d CVE finding(s), "
                         "%d without version [%s]", matched_services, total_cves,
                         no_version, asof)
        finally:
            db.close()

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
            sev = m.cvss_severity or "info"      # "unknown" CVSS -> info bucket
            kevtxt = " [KEV]" if m.kev else ""
            ctx.store.add_finding(
                module=self.manifest.name, type="vuln", severity=sev, target=host,
                title=f"{m.cve}{kevtxt} — {label} ({port}/{proto})",
                detail=(f"Potential match to verify (confidence {m.confidence}). "
                        f"{m.description}".strip()),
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
            ctx.store.add_finding(
                module=self.manifest.name, type="vuln_rollup", severity=Severity.INFO,
                target=host,
                title=f"{len(remaining)} additional lower-priority CVE(s) — "
                      f"{label} ({port}/{proto})",
                detail=(f"{len(remaining)} further potential CVE match(es) below the "
                        f"surfacing thresholds (EPSS>={epss_thr}, CVSS>={cvss_thr}) or "
                        f"beyond the per-service cap of {cap}"
                        + (f", including {kev_n} KEV-listed" if kev_n else "")
                        + f". Review the full list after verifying. Vuln data as of {asof}."),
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
            kb.add_fact("vuln", attrs, source_module=self.manifest.name, confidence=0.6)
        except Exception:  # noqa: BLE001 — a KB hiccup never aborts matching
            pass

    @staticmethod
    def _asof_human(dates: Dict[str, str]) -> str:
        return (f"NVD {dates.get('nvd') or 'unknown'}, "
                f"EPSS {dates.get('epss') or 'unknown'}, "
                f"KEV {dates.get('kev') or 'unknown'}")


# re-export the decoder so the report can parse vuln findings without importing
# the plugin directly
_parse_vuln_finding = parse_vuln_finding
