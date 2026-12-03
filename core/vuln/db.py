# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Local vulnerability SQLite cache: schema + an OFFLINE read API.

The cache lives at ``data/state/vuln.sqlite`` (gitignored) and is built out of
band by ``sentinel vuln-sync`` (see core.vuln.sync). At scan time
``blue.vuln_match`` opens it READ-ONLY (``mode=ro`` URI) so there is no way to
mutate it and — being plain SQLite — no network is ever touched.

Tables (all additive; readers select named columns, tolerating schema drift):
  cve(id, cvss_version, cvss_base, cvss_severity, description)
  cpe_match(cve, vendor, product, version_start, vs_incl, version_end, ve_incl,
            exact_version)      -- CPE applicability parsed from each CVE
  epss(cve, epss, percentile, date)
  kev(cve, date_added, ransomware)
  meta(source, fetched_at, record_count, data_date)   -- honest staleness
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Dict, List, Optional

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
    exact_version TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cpe_product ON cpe_match(product);
CREATE INDEX IF NOT EXISTS idx_cpe_vp ON cpe_match(vendor, product);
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
"""


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_SQL)
    conn.commit()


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
        return self.count("cve") == 0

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
        """Best-effort {nvd, epss, kev} data dates for the honesty line."""
        m = self.meta()
        return {src: (m.get(src, {}).get("data_date") or m.get(src, {}).get("fetched_at") or "")
                for src in ("nvd", "epss", "kev")}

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
