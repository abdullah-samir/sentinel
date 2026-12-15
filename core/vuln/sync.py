# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Out-of-band builder for the local vulnerability cache (`sentinel vuln-sync`).

This is the ONLY module in core.vuln that touches the network, and it runs ONLY
from the CLI command — never during a scan. It downloads EPSS (bulk CSV.gz),
CISA KEV (JSON), and NVD CVE/CPE 2.0 JSON feeds, parses them, and builds the
SQLite cache at ``data/state/vuln.sqlite`` by populating a temp DB and atomically
swapping it in. Each source refreshes independently inside a copy of the prior
cache, so a failure in one source leaves that source's previous data intact.

Parsers are pure (bytes/obj -> rows) and unit-tested against small saved
fixtures; the HTTP fetcher is injected so tests never hit the network.

Security: the CVE feeds come from the fkie-cad NVD mirror (GitHub release assets)
and CISA/FIRST, none of which require authentication, so NO API key or credential
is transmitted anywhere. EPSS attribution is recorded in meta.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from core.schema import utcnow_iso
from core.vuln.db import init_schema
from core.vuln.match import EPSS_ATTRIBUTION

log = logging.getLogger("sentinel.vuln.sync")

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")

# CVSS metric keys, best first (v4 -> v3.1 -> v3.0 -> v2).
_CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


# --------------------------------------------------------------------------- #
# pure parsers
# --------------------------------------------------------------------------- #
def _severity_from_base(base: Optional[float]) -> str:
    if base is None:
        return ""
    try:
        b = float(base)
    except (TypeError, ValueError):
        return ""
    if b >= 9.0:
        return "critical"
    if b >= 7.0:
        return "high"
    if b >= 4.0:
        return "medium"
    if b > 0.0:
        return "low"
    return "info"


def _best_cvss(metrics: Dict) -> Tuple[str, Optional[float], str]:
    """Pick the highest-priority CVSS present. Returns (version, base, severity);
    ('', None, '') when the CVE carries no CVSS (kept, severity unknown)."""
    metrics = metrics or {}
    for key in _CVSS_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        data = (entries[0] or {}).get("cvssData", {}) or {}
        base = data.get("baseScore")
        version = str(data.get("version", "") or "")
        sev = (data.get("baseSeverity")
               or (entries[0] or {}).get("baseSeverity") or "")
        sev = str(sev).strip().lower() or _severity_from_base(base)
        try:
            base = float(base) if base is not None else None
        except (TypeError, ValueError):
            base = None
        return (version, base, sev)
    return ("", None, "")


def parse_cpe(criteria: str) -> Tuple[str, str, str, str]:
    """Parse a CPE 2.3 (``cpe:2.3:a:vendor:product:version:...``) or legacy URI
    (``cpe:/a:vendor:product:version``) string into (part, vendor, product,
    version). Missing fields -> ''. Vendor/product lowercased for matching."""
    s = (criteria or "").strip()
    if not s:
        return ("", "", "", "")
    if s.startswith("cpe:2.3:"):
        fields = s.split(":")
        # [cpe,2.3,part,vendor,product,version,...]
        get = lambda i: fields[i] if i < len(fields) else ""  # noqa: E731
        part, vendor, product, version = get(2), get(3), get(4), get(5)
    elif s.startswith("cpe:/"):
        fields = s[len("cpe:/"):].split(":")
        get = lambda i: fields[i] if i < len(fields) else ""  # noqa: E731
        part, vendor, product, version = get(0), get(1), get(2), get(3)
    else:
        return ("", "", "", "")

    def norm(x):
        x = (x or "").strip().lower()
        return "" if x in ("*", "-") else x.replace("\\", "")

    return (norm(part), norm(vendor), norm(product), norm(version))


def parse_nvd(payload) -> Tuple[List[Dict], List[Dict]]:
    """Parse an NVD 2.0 CVE feed (bytes/str/obj, gz-detected) into
    (cve_rows, cpe_rows). Only ``vulnerable: true`` cpeMatch entries for
    application/OS CPEs are kept."""
    obj = _as_json(payload)
    cves: List[Dict] = []
    cpes: List[Dict] = []
    # Two feed shapes: the official NVD 2.0 API nests each CVE under
    # {"vulnerabilities":[{"cve":{...}}]}; the fkie-cad mirror lists the raw CVE
    # objects directly under {"cve_items":[{...}]}. Normalise to a list of cves.
    wrapped = obj.get("vulnerabilities")
    if wrapped:
        cve_objs = [((w or {}).get("cve") or {}) for w in wrapped]
    else:
        cve_objs = obj.get("cve_items") or []
    for cve in cve_objs:
        cve = cve or {}
        cid = cve.get("id")
        if not cid:
            continue
        version, base, sev = _best_cvss(cve.get("metrics") or {})
        desc = ""
        for d in (cve.get("descriptions") or []):
            if (d or {}).get("lang") == "en":
                desc = str(d.get("value", "") or "")
                break
        cves.append({"id": cid, "cvss_version": version, "cvss_base": base,
                     "cvss_severity": sev, "description": desc})
        for cfg in (cve.get("configurations") or []):
            for node in (cfg.get("nodes") or []):
                for m in (node.get("cpeMatch") or []):
                    if not (m or {}).get("vulnerable"):
                        continue
                    part, vendor, product, ver = parse_cpe(m.get("criteria", ""))
                    if not product or part not in ("a", "o", "h", ""):
                        continue
                    vs = m.get("versionStartIncluding") or m.get("versionStartExcluding") or ""
                    vs_incl = 1 if m.get("versionStartIncluding") else 0
                    ve = m.get("versionEndIncluding") or m.get("versionEndExcluding") or ""
                    ve_incl = 1 if m.get("versionEndIncluding") else 0
                    # a concrete version in the CPE itself (and no range) = exact
                    exact = ver if (ver and not vs and not ve) else ""
                    cpes.append({"cve": cid, "vendor": vendor, "product": product,
                                 "version_start": vs, "vs_incl": vs_incl,
                                 "version_end": ve, "ve_incl": ve_incl,
                                 "exact_version": exact})
    return (cves, cpes)


def parse_epss(payload) -> Tuple[List[Dict], str]:
    """Parse the EPSS bulk CSV(.gz). Returns (rows, data_date). The leading
    ``#model_version:...,score_date:YYYY-MM-DD...`` comment carries the date."""
    text = _as_text(payload)
    data_date = ""
    rows: List[Dict] = []
    reader = csv.reader(io.StringIO(text))
    header_seen = False
    for rec in reader:
        if not rec:
            continue
        if rec[0].startswith("#"):
            joined = ",".join(rec)
            for tok in joined.lstrip("#").split(","):
                if "score_date" in tok:
                    data_date = tok.split(":", 1)[-1].strip()[:10]
            continue
        if not header_seen:
            header_seen = True
            if rec[0].strip().lower() == "cve":
                continue                        # skip the column header row
        if len(rec) < 3:
            continue
        cve = rec[0].strip()
        if not cve.upper().startswith("CVE-"):
            continue
        try:
            epss = float(rec[1]); pct = float(rec[2])
        except ValueError:
            continue
        rows.append({"cve": cve, "epss": epss, "percentile": pct, "date": data_date})
    return (rows, data_date)


def parse_kev(payload) -> Tuple[List[Dict], str]:
    """Parse the CISA KEV JSON. Returns (rows, catalog_date)."""
    obj = _as_json(payload)
    catalog_date = str(obj.get("dateReleased", "") or "")[:10]
    rows: List[Dict] = []
    for v in (obj.get("vulnerabilities") or []):
        cid = (v or {}).get("cveID")
        if not cid:
            continue
        ransom = 1 if str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known" else 0
        rows.append({"cve": cid, "date_added": str(v.get("dateAdded", "") or ""),
                     "ransomware": ransom})
    return (rows, catalog_date)


# --------------------------------------------------------------------------- #
# payload coercion (bytes / gz / str / already-parsed)
# --------------------------------------------------------------------------- #
def _maybe_gunzip(data: bytes) -> bytes:
    if len(data) >= 2 and data[0] == 0x1F and data[1] == 0x8B:           # gzip
        return gzip.decompress(data)
    if len(data) >= 6 and data[:6] == b"\xfd7zXZ\x00":                   # xz (NVD feeds)
        import lzma
        return lzma.decompress(data)
    return data


def _as_text(payload) -> str:
    if isinstance(payload, str):
        return payload
    if isinstance(payload, (bytes, bytearray)):
        return _maybe_gunzip(bytes(payload)).decode("utf-8", "replace")
    raise TypeError(f"cannot read text from {type(payload).__name__}")


def _as_json(payload):
    if isinstance(payload, (dict, list)):
        return payload if isinstance(payload, dict) else {"vulnerabilities": payload}
    return json.loads(_as_text(payload))


# --------------------------------------------------------------------------- #
# builder (populate a temp DB copied from the prior cache, then atomic swap)
# --------------------------------------------------------------------------- #
def _refresh_source(conn: sqlite3.Connection, tables: List[str], insert_sql: str,
                    rows: List[Dict], cols: List[str]) -> int:
    """Replace a source's table(s) with ``rows`` in one transaction; on any error
    rollback so the prior (copied) data for this source stays intact."""
    cur = conn.cursor()
    try:
        cur.execute("BEGIN")
        for t in tables:
            cur.execute(f"DELETE FROM {t}")
        cur.executemany(insert_sql, [tuple(r.get(c) for c in cols) for r in rows])
        conn.commit()
        return len(rows)
    except Exception:
        conn.rollback()
        raise


def _set_meta(conn: sqlite3.Connection, source: str, count: int, data_date: str,
              now: str) -> None:
    conn.execute(
        "INSERT INTO meta(source, fetched_at, record_count, data_date) VALUES(?,?,?,?) "
        "ON CONFLICT(source) DO UPDATE SET fetched_at=excluded.fetched_at, "
        "record_count=excluded.record_count, data_date=excluded.data_date",
        (source, now, count, data_date))
    conn.commit()


def build_cache(db_path, *, nvd=None, epss=None, kev=None,
                now: Optional[str] = None) -> Dict[str, Dict]:
    """Build/refresh the cache at ``db_path`` from the given raw payloads.

    Any of ``nvd``/``epss``/``kev`` left None is skipped (its prior data, if any,
    is preserved). Builds into a temp DB copied from the existing cache, so a
    source that fails to parse leaves its previous rows intact; the temp is
    atomically swapped in only at the end. Returns a per-source status report.
    """
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    now = now or utcnow_iso()
    report: Dict[str, Dict] = {}

    fd, tmp = tempfile.mkstemp(dir=str(db_path.parent), prefix=".vuln-", suffix=".sqlite")
    os.close(fd)
    tmp_path = Path(tmp)
    try:
        if db_path.exists():
            shutil.copy2(db_path, tmp_path)         # start from the prior cache
        conn = sqlite3.connect(str(tmp_path))
        try:
            init_schema(conn)

            if nvd is not None:
                try:
                    cves, cpes = parse_nvd(nvd)
                    cur = conn.cursor()
                    cur.execute("BEGIN")
                    cur.execute("DELETE FROM cve")
                    cur.execute("DELETE FROM cpe_match")
                    cur.executemany(
                        "INSERT INTO cve(id,cvss_version,cvss_base,cvss_severity,description) "
                        "VALUES(?,?,?,?,?)",
                        [(r["id"], r["cvss_version"], r["cvss_base"], r["cvss_severity"],
                          r["description"]) for r in cves])
                    cur.executemany(
                        "INSERT INTO cpe_match(cve,vendor,product,version_start,vs_incl,"
                        "version_end,ve_incl,exact_version) VALUES(?,?,?,?,?,?,?,?)",
                        [(r["cve"], r["vendor"], r["product"], r["version_start"],
                          r["vs_incl"], r["version_end"], r["ve_incl"], r["exact_version"])
                         for r in cpes])
                    conn.commit()
                    _set_meta(conn, "nvd", len(cves), _nvd_date(now), now)
                    report["nvd"] = {"status": "ok", "count": len(cves),
                                     "cpe_rows": len(cpes)}
                except Exception as e:  # noqa: BLE001
                    conn.rollback()
                    report["nvd"] = {"status": "failed", "error": str(e)}
                    log.error("vuln-sync: NVD refresh failed (prior data kept): %s", e)

            if epss is not None:
                try:
                    rows, data_date = parse_epss(epss)
                    _refresh_source(conn, ["epss"],
                                    "INSERT INTO epss(cve,epss,percentile,date) VALUES(?,?,?,?)",
                                    rows, ["cve", "epss", "percentile", "date"])
                    _set_meta(conn, "epss", len(rows), data_date, now)
                    # record attribution (EPSS asks for it) in a dedicated meta row
                    _set_meta(conn, "epss_attribution", 0, EPSS_ATTRIBUTION, now)
                    report["epss"] = {"status": "ok", "count": len(rows),
                                      "data_date": data_date}
                except Exception as e:  # noqa: BLE001
                    report["epss"] = {"status": "failed", "error": str(e)}
                    log.error("vuln-sync: EPSS refresh failed (prior data kept): %s", e)

            if kev is not None:
                try:
                    rows, cat_date = parse_kev(kev)
                    _refresh_source(conn, ["kev"],
                                    "INSERT INTO kev(cve,date_added,ransomware) VALUES(?,?,?)",
                                    rows, ["cve", "date_added", "ransomware"])
                    _set_meta(conn, "kev", len(rows), cat_date, now)
                    report["kev"] = {"status": "ok", "count": len(rows),
                                     "data_date": cat_date}
                except Exception as e:  # noqa: BLE001
                    report["kev"] = {"status": "failed", "error": str(e)}
                    log.error("vuln-sync: KEV refresh failed (prior data kept): %s", e)
        finally:
            conn.close()
        os.replace(str(tmp_path), str(db_path))     # atomic swap
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return report


def _nvd_date(now: str) -> str:
    return (now or "")[:10]


# --------------------------------------------------------------------------- #
# online fetch (CLI only) — the single network-touching function
# --------------------------------------------------------------------------- #
def fetch_http(url: str, *, timeout: float = 120.0, headers: Optional[Dict] = None) -> bytes:
    """Download a URL following redirects. Raises on HTTP error. Used ONLY by
    the vuln-sync CLI command; never imported by the scan-time module."""
    import httpx
    with httpx.Client(follow_redirects=True, timeout=timeout) as client:
        r = client.get(url, headers=headers or {})
        r.raise_for_status()
        return r.content


def sync(config, *, fetch=fetch_http, want_nvd: bool = True, want_epss: bool = True,
         want_kev: bool = True, nvd_years: Optional[List[int]] = None,
         log_fn=None) -> Dict[str, Dict]:
    """Online entry point for ``sentinel vuln-sync``. Downloads each enabled
    source (isolating failures) and builds the cache. ``fetch`` is injectable so
    tests drive it without a socket. Returns the per-source status report."""
    say = log_fn or log.info
    db_path = Path(getattr(config, "vuln_db_path", "") or
                   (Path(config.root) / "data" / "state" / "vuln.sqlite"))
    if not db_path.is_absolute():
        db_path = Path(config.root) / db_path

    nvd_payload = epss_payload = kev_payload = None
    fetch_report: Dict[str, Dict] = {}

    if want_epss:
        try:
            say("vuln-sync: downloading EPSS …")
            epss_payload = fetch(EPSS_URL)
        except Exception as e:  # noqa: BLE001
            fetch_report["epss"] = {"status": "download-failed", "error": str(e)}
            say(f"vuln-sync: EPSS download failed (prior data kept): {e}")
    if want_kev:
        try:
            say("vuln-sync: downloading CISA KEV …")
            kev_payload = fetch(KEV_URL)
        except Exception as e:  # noqa: BLE001
            fetch_report["kev"] = {"status": "download-failed", "error": str(e)}
            say(f"vuln-sync: KEV download failed (prior data kept): {e}")
    if want_nvd:
        # The CVE feeds come from the fkie-cad NVD mirror (GitHub release assets),
        # which needs no auth — so NO api key is attached here. Sending the NVD
        # apiKey to github.com would be useless and would leak the credential to a
        # third party.
        years = nvd_years or list(range(2002, _this_year() + 1))
        merged: Dict = {"cve_items": []}
        got_any = False
        for yr in years:
            # fkie-cad publishes aggregated per-year NVD 2.0 feeds as xz-compressed
            # release assets; the stable latest-download redirect avoids tag chasing
            # and _maybe_gunzip transparently decompresses the .xz payload.
            url = ("https://github.com/fkie-cad/nvd-json-data-feeds/releases/"
                   f"latest/download/CVE-{yr}.json.xz")
            try:
                say(f"vuln-sync: downloading NVD CVE-{yr} …")
                obj = _as_json(fetch(url))
                merged["cve_items"].extend(
                    obj.get("cve_items")
                    or [((w or {}).get("cve") or {}) for w in (obj.get("vulnerabilities") or [])])
                got_any = True
            except Exception as e:  # noqa: BLE001
                say(f"vuln-sync: NVD CVE-{yr} download failed: {e}")
        if got_any:
            nvd_payload = merged
        else:
            fetch_report["nvd"] = {"status": "download-failed",
                                   "error": "no NVD year feed downloaded"}

    report = build_cache(db_path, nvd=nvd_payload, epss=epss_payload, kev=kev_payload)
    report.update({k: v for k, v in fetch_report.items() if k not in report})
    return report


def _this_year() -> int:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).year
