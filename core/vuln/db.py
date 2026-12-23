# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Local vulnerability SQLite cache: schema + an OFFLINE read API.

The cache lives at ``data/state/vuln.sqlite`` (gitignored) and is built out of
band by ``sentinel vuln-sync`` (see core.vuln.sync). At scan time
``blue.vuln_match`` opens it READ-ONLY (``mode=ro`` URI) so there is no way to
mutate it and — being plain SQLite — no network is ever touched.

Tables (all additive; readers select named columns, tolerating schema drift):
  cve(id, cvss_version, cvss_base, cvss_severity, description)
  cpe_match(cve, vendor, product, version_start, vs_incl, version_end, ve_incl,
            exact_version, part, exact_update, target_sw, conditional)
                              -- CPE applicability parsed from each CVE
  epss(cve, epss, percentile, date)
  kev(cve, date_added, ransomware)
  meta(source, fetched_at, record_count, data_date)   -- honest staleness
  coverage(source, part, record_count, expected_count, last_success,
           last_attempt, data_date, error)
                              -- what was really loaded; for "nvd" one row per CVE
                                 year (part = "2024"), for epss/kev part = ''

``VulnDB.coverage()`` answers "can this cache match a modern service at all?".
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

# The oldest per-year CVE feed `sentinel vuln-sync` loads.
FIRST_CVE_YEAR = 2002
# A cached year holding less than this share of the CVEs EPSS lists for it is thin.
_THIN_YEAR_RATIO = 0.5
# Known-exploited CVEs without a record that are tolerated before the cache counts
# as incomplete (a brand-new KEV entry can be hours ahead of the CVE feed).
_KEV_MISSING_TOLERATED = 0.02

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cve (
    id            TEXT PRIMARY KEY,
    cvss_version  TEXT DEFAULT '',
    cvss_base     REAL,
    cvss_severity TEXT DEFAULT '',
    description   TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS cpe_match (
    cve           TEXT NOT NULL,
    vendor        TEXT DEFAULT '',
    product       TEXT DEFAULT '',
    version_start TEXT DEFAULT '',
    vs_incl       INTEGER DEFAULT 0,
    version_end   TEXT DEFAULT '',
    ve_incl       INTEGER DEFAULT 0,
    exact_version TEXT DEFAULT '',
    part          TEXT DEFAULT '',
    exact_update  TEXT DEFAULT '',
    target_sw     TEXT DEFAULT '',
    conditional   INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cpe_pv ON cpe_match(product, vendor);
CREATE INDEX IF NOT EXISTS idx_cpe_cve ON cpe_match(cve);
CREATE TABLE IF NOT EXISTS epss (
    cve        TEXT PRIMARY KEY,
    epss       REAL,
    percentile REAL,
    date       TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS kev (
    cve        TEXT PRIMARY KEY,
    date_added TEXT DEFAULT '',
    ransomware INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (
    source       TEXT PRIMARY KEY,
    fetched_at   TEXT DEFAULT '',
    record_count INTEGER DEFAULT 0,
    data_date    TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS coverage (
    source         TEXT NOT NULL,
    part           TEXT NOT NULL DEFAULT '',
    record_count   INTEGER DEFAULT 0,
    expected_count INTEGER DEFAULT 0,
    last_success   TEXT DEFAULT '',
    last_attempt   TEXT DEFAULT '',
    data_date      TEXT DEFAULT '',
    error          TEXT DEFAULT '',
    PRIMARY KEY (source, part)
);
"""

# Columns added to cpe_match after its first release: (name, SQL type + default).
_CPE_MATCH_ADDED = (("part", "TEXT DEFAULT ''"), ("exact_update", "TEXT DEFAULT ''"),
                    ("target_sw", "TEXT DEFAULT ''"), ("conditional", "INTEGER DEFAULT 0"))


def init_schema(conn: sqlite3.Connection) -> None:
    """Create the schema, or bring an older cache file up to it (additive only)."""
    conn.executescript(SCHEMA_SQL)
    have = {r[1] for r in conn.execute("PRAGMA table_info(cpe_match)")}
    for name, decl in _CPE_MATCH_ADDED:
        if name not in have:
            conn.execute(f"ALTER TABLE cpe_match ADD COLUMN {name} {decl}")
    # replaced by the one index that serves both lookups
    conn.execute("DROP INDEX IF EXISTS idx_cpe_product")
    conn.execute("DROP INDEX IF EXISTS idx_cpe_vp")
    conn.commit()


def year_counts(conn: sqlite3.Connection, table: str, column: str) -> Dict[int, int]:
    """{CVE year: rows} of a table keyed by CVE id (ids of any other shape skipped)."""
    out: Dict[int, int] = {}
    for year, n in conn.execute(
            f"SELECT substr({column}, 5, 4) AS y, COUNT(*) FROM {table} "
            f"WHERE {column} LIKE 'CVE-____-%' GROUP BY y"):
        if str(year).isdigit():
            out[int(year)] = int(n)
    return out


def year_ranges(years) -> str:
    """[2002, 2004, 2005, 2006] -> '2002, 2004-2006'."""
    spans: List[List[int]] = []
    for y in sorted({int(y) for y in years}):
        if spans and y == spans[-1][1] + 1:
            spans[-1][1] = y
        else:
            spans.append([y, y])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in spans)


class VulnDB:
    """Read-only accessor for the local cache. Open via :func:`open_db` so a
    missing file is handled cleanly (returns None) rather than raising."""

    def __init__(self, conn: sqlite3.Connection, path: Path) -> None:
        self._conn = conn
        self._conn.row_factory = sqlite3.Row
        self.path = Path(path)

    # --- lifecycle --------------------------------------------------------
    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "VulnDB":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # --- health -----------------------------------------------------------
    def count(self, table: str) -> int:
        try:
            row = self._conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()
            return int(row["n"]) if row else 0
        except sqlite3.Error:
            return 0

    def is_empty(self) -> bool:
        """Empty = no CVE rows (an EPSS/KEV-only file is not usable for matching)."""
        try:
            return self._conn.execute("SELECT 1 FROM cve LIMIT 1").fetchone() is None
        except sqlite3.Error:
            return True

    def meta(self) -> Dict[str, Dict]:
        out: Dict[str, Dict] = {}
        try:
            for r in self._conn.execute(
                    "SELECT source, fetched_at, record_count, data_date FROM meta"):
                out[r["source"]] = {"fetched_at": r["fetched_at"],
                                    "record_count": int(r["record_count"] or 0),
                                    "data_date": r["data_date"]}
        except sqlite3.Error:
            pass
        return out

    def data_dates(self) -> Dict[str, str]:
        """Best-effort {nvd, epss, kev} data dates for the honesty line. The NVD date
        is that of the OLDEST year feed in the cache, not of the last sync."""
        m = self.meta()
        return {src: (m.get(src, {}).get("data_date") or m.get(src, {}).get("fetched_at") or "")
                for src in ("nvd", "epss", "kev")}

    # --- coverage ---------------------------------------------------------
    def coverage(self) -> Dict:
        """What the cache really holds, and whether it can be trusted to match a
        modern service. Works on caches written before the coverage table existed
        (the CVE years are then counted from the rows). Keys:

          complete       bool   no reason below applies
          reasons        list   plain sentences, empty when complete
          cves           int    CVE records
          years          dict   {year: records}
          missing_years  list   expected (2002 .. year of the last sync), no records
          thin_years     list   far fewer records than EPSS lists for that year
          failed_years   list   last refresh failed; older data is still in use
          kev_total      int    KEV-listed CVEs
          kev_missing    list   KEV-listed CVE ids without a CVE record
        """
        rows: Dict[int, sqlite3.Row] = {}
        try:
            for r in self._conn.execute("SELECT * FROM coverage WHERE source='nvd'"):
                if str(r["part"]).isdigit():
                    rows[int(r["part"])] = r
        except sqlite3.Error:
            pass                                   # a cache from an older version
        try:
            years = ({y: int(r["record_count"] or 0) for y, r in rows.items()}
                     or year_counts(self._conn, "cve", "id"))
        except sqlite3.Error:
            years = {}
        years = {y: n for y, n in sorted(years.items()) if n > 0}

        last = self._last_sync_year()
        missing = [y for y in range(FIRST_CVE_YEAR, last + 1) if y not in years]
        thin = [y for y, r in sorted(rows.items())
                if y in years and years[y] < _THIN_YEAR_RATIO * int(r["expected_count"] or 0)]
        failed = [y for y, r in sorted(rows.items()) if y in years and r["error"]]
        kev_total = self.count("kev")
        kev_missing = self.kev_missing()

        cves = self.count("cve")
        reasons = []
        if not cves:
            reasons.append("it holds no CVE records")
        elif missing:
            reasons.append(f"CVE years {year_ranges(missing)} are missing"
                           + (f" (only {year_ranges(years)} loaded)" if years else ""))
        if thin:
            reasons.append(f"CVE years {year_ranges(thin)} are only partly loaded")
        if len(kev_missing) > _KEV_MISSING_TOLERATED * kev_total:
            reasons.append(f"{len(kev_missing):,} of {kev_total:,} known-exploited (KEV) "
                           "CVEs have no record")
        return {"complete": not reasons, "reasons": reasons, "cves": cves,
                "years": years, "missing_years": missing, "thin_years": thin,
                "failed_years": failed, "kev_total": kev_total, "kev_missing": kev_missing}

    def _last_sync_year(self) -> int:
        """The year the CVE data was last refreshed: later years cannot be expected."""
        nvd = self.meta().get("nvd", {})
        for stamp in (nvd.get("fetched_at"), nvd.get("data_date")):
            if str(stamp or "")[:4].isdigit():
                return int(str(stamp)[:4])
        return datetime.now(timezone.utc).year

    def kev_missing(self) -> List[str]:
        """KEV-listed CVE ids that have no CVE record: they can never be matched."""
        try:
            return [r[0] for r in self._conn.execute(
                "SELECT k.cve FROM kev k LEFT JOIN cve c ON c.id = k.cve "
                "WHERE c.id IS NULL ORDER BY k.cve DESC")]
        except sqlite3.Error:
            return []

    # --- matching lookups -------------------------------------------------
    def cpe_rows(self, vendor: str = "", product: str = "") -> List[sqlite3.Row]:
        """Applicability rows for a (vendor, product) pair, or all rows for a
        product when vendor is empty (fallback path)."""
        p = (product or "").strip().lower()
        if not p:
            return []
        v = (vendor or "").strip().lower()
        try:
            if v:
                return list(self._conn.execute(
                    "SELECT * FROM cpe_match WHERE product=? AND vendor=?", (p, v)))
            return list(self._conn.execute(
                "SELECT * FROM cpe_match WHERE product=?", (p,)))
        except sqlite3.Error:
            return []

    def cve_info(self, cve: str) -> Optional[sqlite3.Row]:
        try:
            return self._conn.execute(
                "SELECT id, cvss_version, cvss_base, cvss_severity, description "
                "FROM cve WHERE id=?", (cve,)).fetchone()
        except sqlite3.Error:
            return None

    def epss_for(self, cve: str) -> Optional[sqlite3.Row]:
        try:
            return self._conn.execute(
                "SELECT epss, percentile, date FROM epss WHERE cve=?", (cve,)).fetchone()
        except sqlite3.Error:
            return None

    def kev_for(self, cve: str) -> Optional[sqlite3.Row]:
        try:
            return self._conn.execute(
                "SELECT date_added, ransomware FROM kev WHERE cve=?", (cve,)).fetchone()
        except sqlite3.Error:
            return None


def db_path_for(config) -> Path:
    """Where this configuration keeps the cache."""
    p = Path(getattr(config, "vuln_db_path", "") or "data/state/vuln.sqlite")
    return p if p.is_absolute() else Path(config.root) / p


def open_db(path) -> Optional[VulnDB]:
    """Open the cache READ-ONLY. Returns None when the file is absent/unopenable
    (the caller then reports 'no local DB — run vuln-sync'). The ``mode=ro`` URI
    guarantees the scan path cannot write, and SQLite opens no socket."""
    p = Path(path)
    if not p.exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True, check_same_thread=False)
    except sqlite3.Error:
        return None
    return VulnDB(conn, p)
