# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Out-of-band builder for the local vulnerability cache (`sentinel vuln-sync`).

This is the ONLY module in core.vuln that touches the network, and it runs ONLY
from the CLI command — never during a scan. It downloads EPSS (bulk CSV.gz),
CISA KEV (JSON), and the per-year NVD CVE/CPE 2.0 JSON feeds and MERGES them into
the SQLite cache at ``data/state/vuln.sqlite``:

  * the work happens in a temp copy of the existing cache that is atomically swapped
    in at the end, so scans keep reading a complete cache meanwhile and a crash or
    power loss cannot damage it;
  * every feed is one transaction. A CVE year replaces the records of the CVEs it
    contains and nothing else: syncing one year never drops the others, and a feed
    that fails (or is cut short) leaves its previous data in place;
  * stopping it (Ctrl-C, `kill`, a service stop, a dropped SSH session) keeps the feeds
    that were already loaded, and `--missing` fetches the rest. Only a crash, power loss
    or `kill -9` loses the work of that sync - never the cache there was before;
  * the ``coverage`` table records per source/year what was loaded and when, which is
    what the report and ``VulnDB.coverage()`` base their honesty on.

One year is downloaded, parsed and stored at a time, CVE by CVE, so memory stays
flat however large the feeds grow. Parsers are pure and unit-tested against small
fixtures; the HTTP fetcher is injected so tests never hit the network.

Security: the CVE feeds come from the fkie-cad NVD mirror (GitHub release assets)
and CISA/FIRST, none of which require authentication, so NO API key or credential
is transmitted anywhere. EPSS attribution is recorded in meta.
"""
from __future__ import annotations

import csv
import fcntl
import gzip
import io
import json
import logging
import os
import re
import shutil
import signal
import sqlite3
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from core.schema import utcnow_iso
from core.vuln.cpe import parse_cpe, split_cpe  # noqa: F401 — parse_cpe re-exported
from core.vuln.db import FIRST_CVE_YEAR, db_path_for, init_schema, open_db, year_counts
from core.vuln.match import EPSS_ATTRIBUTION
from core.vuln.version import with_update

log = logging.getLogger("sentinel.vuln.sync")

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
# fkie-cad publishes one xz-compressed NVD 2.0 feed per CVE year as a release asset;
# the "latest" redirect avoids chasing release tags.
NVD_YEAR_URL = ("https://github.com/fkie-cad/nvd-json-data-feeds/releases/"
                "latest/download/CVE-{year}.json.xz")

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


def _feed_text(payload) -> io.TextIOBase:
    """A feed payload (plain, gzip or xz; bytes or str) as a readable text stream,
    decompressed on the fly."""
    if isinstance(payload, str):
        return io.StringIO(payload)
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError(f"cannot read text from {type(payload).__name__}")
    raw = io.BytesIO(payload)
    if payload[:2] == b"\x1f\x8b":
        raw = gzip.GzipFile(fileobj=raw)
    elif payload[:6] == b"\xfd7zXZ\x00":
        import lzma
        raw = lzma.LZMAFile(raw)
    return io.TextIOWrapper(raw, encoding="utf-8", errors="replace")


_FEED_LIST_RE = re.compile(r'"(?:cve_items|vulnerabilities)"\s*:\s*\[')
_FEED_DATE_RE = re.compile(r'"timestamp"\s*:\s*"(\d{4}-\d{2}-\d{2})')
_FEED_CHUNK = 1 << 20
_FEED_HEADER_MAX = 1 << 20
_JSON_SKIP_RE = re.compile(r"[\s,]*")


def iter_nvd(payload, info: Optional[Dict] = None) -> Iterator[Dict]:
    """Yield the raw CVE objects of an NVD 2.0 feed one at a time, without ever
    holding the whole feed in memory (a recent year is several hundred MB of JSON).

    Accepts the official ``{"vulnerabilities": [{"cve": {...}}]}`` shape and the
    mirror's ``{"cve_items": [{...}]}``, parsed or as (compressed) text. ``info``
    receives the feed's own ``date`` when it states one. Raises ValueError when the
    payload is not such a feed, or ends early."""
    info = info if info is not None else {}
    if isinstance(payload, (dict, list)):
        items = payload if isinstance(payload, list) else \
            (payload.get("vulnerabilities") or payload.get("cve_items") or [])
        if isinstance(payload, dict):
            info["date"] = str(payload.get("timestamp") or "")[:10]
        yield from (_unwrap(x) for x in items)
        return

    stream = _feed_text(payload)
    buf, start = "", None
    while start is None:
        chunk = stream.read(_FEED_CHUNK)
        buf += chunk
        m = _FEED_LIST_RE.search(buf)
        if m:
            start = m.end()
        elif not chunk or len(buf) > _FEED_HEADER_MAX:
            raise ValueError("not an NVD CVE feed")
    dated = _FEED_DATE_RE.search(buf, 0, start)
    if dated:
        info["date"] = dated.group(1)

    decoder, pos, want = json.JSONDecoder(), start, _FEED_CHUNK
    while True:
        pos = _JSON_SKIP_RE.match(buf, pos).end()
        if buf[pos:pos + 1] == "]":
            return
        try:
            if pos >= len(buf):
                raise ValueError("need more")
            item, pos = decoder.raw_decode(buf, pos)
        except ValueError:                        # an item cut off by the buffer
            chunk = stream.read(want)
            if not chunk:
                raise ValueError("the feed is truncated or damaged") from None
            buf, pos = buf[pos:] + chunk, 0
            want *= 2                             # a huge item must not re-parse forever
            continue
        want = _FEED_CHUNK
        yield _unwrap(item)


def _unwrap(item) -> Dict:
    item = item if isinstance(item, dict) else {}
    return item["cve"] if isinstance(item.get("cve"), dict) else item


def _cve_rows(cve: Dict) -> Tuple[Optional[Dict], List[Dict]]:
    """One raw CVE object -> (cve row, applicability rows). (None, []) for an entry
    without an id. Only ``vulnerable: true`` cpeMatch entries are kept."""
    cid = str(cve.get("id") or "")
    if not cid:
        return None, []
    version, base, sev = _best_cvss(cve.get("metrics") or {})
    desc = next((str(d.get("value", "") or "") for d in (cve.get("descriptions") or [])
                 if (d or {}).get("lang") == "en"), "")
    row = {"id": cid, "cvss_version": version, "cvss_base": base,
           "cvss_severity": sev, "description": desc}
    cpes: Dict[Tuple, Dict] = {}                  # NVD repeats rows per edition
    for cfg in (cve.get("configurations") or []):
        nodes = cfg.get("nodes") or []
        # "A running on B": vulnerable only in that combination
        conditional = int(str(cfg.get("operator", "")).upper() == "AND" and len(nodes) > 1)
        for node in nodes:
            for m in (node.get("cpeMatch") or []):
                if not (m or {}).get("vulnerable"):
                    continue
                cpe = split_cpe(m.get("criteria", ""))
                if cpe is None or not cpe.product or cpe.part not in ("a", "o", "h", ""):
                    continue
                vs = m.get("versionStartIncluding") or m.get("versionStartExcluding") or ""
                ve = m.get("versionEndIncluding") or m.get("versionEndExcluding") or ""
                # a concrete version in the CPE itself (and no range) = exact; its
                # update field ("p1", "rc2") is part of what the software prints
                exact = with_update(cpe.version, cpe.update) \
                    if (cpe.version and not vs and not ve) else ""
                r = {"cve": cid, "vendor": cpe.vendor, "product": cpe.product,
                     "version_start": vs,
                     "vs_incl": 1 if m.get("versionStartIncluding") else 0,
                     "version_end": ve,
                     "ve_incl": 1 if m.get("versionEndIncluding") else 0,
                     "exact_version": exact, "part": cpe.part,
                     "exact_update": "-" if exact and cpe.update == "-" else "",
                     "target_sw": cpe.target_sw, "conditional": conditional}
                cpes.setdefault(tuple(r.values()), r)
    return row, list(cpes.values())


def parse_nvd(payload) -> Tuple[List[Dict], List[Dict]]:
    """Parse an NVD 2.0 CVE feed (bytes/str/obj, gz/xz-detected) into
    (cve_rows, cpe_rows)."""
    cves: List[Dict] = []
    cpes: List[Dict] = []
    for raw in iter_nvd(payload):
        row, rows = _cve_rows(raw)
        if row is not None:
            cves.append(row)
            cpes.extend(rows)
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
            if rec[0].strip().lower() == "cve":     # the column header row
                # Read by position below: with other columns every score would be wrong,
                # and nothing would show it.
                if [c.strip().lower() for c in rec[1:3]] != ["epss", "percentile"]:
                    raise ValueError(f"unexpected columns: {','.join(rec)[:80]}")
                continue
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
# builder (work in a temp copy of the cache, then atomic swap)
# --------------------------------------------------------------------------- #
_CVE_COLS = ("id", "cvss_version", "cvss_base", "cvss_severity", "description")
_CPE_COLS = ("cve", "vendor", "product", "version_start", "vs_incl", "version_end",
             "ve_incl", "exact_version", "part", "exact_update", "target_sw",
             "conditional")
# A whole-catalogue source (EPSS, KEV) that suddenly shrinks this much was cut short.
_SHRINK_LIMIT = 0.5
_SHRINK_MIN_ROWS = 1000


class SyncBusy(RuntimeError):
    """Another vuln-sync is already writing this cache."""


_STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


@contextmanager
def _stop_signals_held():
    """Put a request to stop off until the block is done. A signal mask would not do: it
    covers one thread, and when another one gets the signal, Python runs the handler here
    all the same."""
    if threading.current_thread() is not threading.main_thread():
        yield                                      # handlers never run in this thread
        return
    asked, before = [], {}
    try:
        for s in _STOP_SIGNALS:
            handler = signal.getsignal(s)
            if handler not in (signal.SIG_IGN, None):
                before[s] = handler
                signal.signal(s, lambda signum, _frame: asked.append(signum))
        yield
    finally:
        for s, handler in before.items():
            signal.signal(s, handler)
        if asked:
            signal.raise_signal(asked[0])


def _insert_sql(table: str, cols, verb: str = "INSERT") -> str:
    return (f"{verb} INTO {table}({','.join(cols)}) "
            f"VALUES({','.join('?' * len(cols))})")


class CacheBuilder:
    """Context manager that updates the cache at ``db_path``, one feed at a time.

    Each ``load_*`` call is one transaction: it either replaces that feed's records or
    raises with the previous ones intact. On exit the temp copy is swapped in — also
    when the sync was stopped (KeyboardInterrupt), since only finished feeds are in it;
    any other error discards it. If nothing was loaded the cache file is not touched."""

    def __init__(self, db_path, now: Optional[str] = None) -> None:
        self.db_path = Path(db_path)
        self.now = now or utcnow_iso()
        self._changed = False
        self._conn: Optional[sqlite3.Connection] = None
        self._tmp: Optional[Path] = None
        self._lock = None

    # --- lifecycle --------------------------------------------------------
    def __enter__(self) -> "CacheBuilder":
        folder = self.db_path.parent
        folder.mkdir(parents=True, exist_ok=True)
        self._lock = open(folder / f".{self.db_path.name}.lock", "w", encoding="ascii")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lock.close()
            self._lock = None
            raise SyncBusy("another vuln-sync is already running") from None
        try:
            for orphan in folder.glob(".vuln-*.sqlite*"):    # left by a killed sync
                orphan.unlink(missing_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(folder), prefix=".vuln-", suffix=".sqlite")
            os.close(fd)
            self._tmp = Path(tmp)
            if self.db_path.exists():
                shutil.copy2(self.db_path, self._tmp)        # start from the prior cache
            try:
                self._open()
            except sqlite3.DatabaseError as e:
                log.error("vuln-sync: the existing cache is unreadable (%s); "
                          "building a new one", e)
                self._conn.close()
                self._tmp.write_bytes(b"")
                self._open()
        except BaseException:
            self._cleanup()
            raise
        return self

    def _open(self) -> None:
        self._conn = sqlite3.connect(str(self._tmp), isolation_level=None)
        # The temp copy is disposable until the swap, so durability is only paid for
        # once, at the end; rollback still works (journal in memory).
        for pragma in ("journal_mode=MEMORY", "synchronous=OFF", "cache_size=-131072",
                       "temp_store=MEMORY"):
            self._conn.execute(f"PRAGMA {pragma}")
        init_schema(self._conn)
        self._adopt_old_cache()

    def _adopt_old_cache(self) -> None:
        """Give the CVE years of a cache from before the coverage table their rows."""
        if self._conn.execute("SELECT 1 FROM coverage WHERE source='nvd'").fetchone():
            return
        meta = self._conn.execute(
            "SELECT fetched_at, data_date FROM meta WHERE source='nvd'").fetchone()
        fetched, dated = (meta[0], meta[1]) if meta else ("", "")
        for year, n in year_counts(self._conn, "cve", "id").items():
            self._conn.execute(_insert_sql("coverage", (
                "source", "part", "record_count", "last_success", "last_attempt",
                "data_date")), ("nvd", str(year), n, fetched, fetched, dated))

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if self._changed and (exc_type is None or exc_type is KeyboardInterrupt):
                with _stop_signals_held():         # an hour of downloads hangs on this
                    self._finish()
        finally:
            self._cleanup()

    def _finish(self) -> None:
        self._refresh_nvd_summary()
        self._conn.close()
        self._conn = None
        with open(self._tmp, "rb") as fh:
            os.fsync(fh.fileno())                  # content on disk before the rename
        os.replace(str(self._tmp), str(self.db_path))

    def _cleanup(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
        if self._tmp is not None:
            self._tmp.unlink(missing_ok=True)
        if self._lock is not None:
            self._lock.close()                     # releases the flock
            self._lock = None

    # --- bookkeeping ------------------------------------------------------
    def _transaction(self, work):
        """Run ``work(connection)`` atomically and return its result."""
        self._conn.execute("BEGIN")
        try:
            result = work(self._conn)
            self._conn.execute("COMMIT")
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        self._changed = True
        return result

    def _cover(self, source: str, part: str, count: int, data_date: str) -> None:
        self._conn.execute(
            "INSERT INTO coverage(source, part, record_count, last_success, last_attempt, "
            "data_date, error) VALUES(?,?,?,?,?,?,'') ON CONFLICT(source, part) DO UPDATE "
            "SET record_count=excluded.record_count, last_success=excluded.last_success, "
            "last_attempt=excluded.last_attempt, data_date=excluded.data_date, error=''",
            (source, part, count, self.now, self.now, data_date))

    def _set_meta(self, source: str, count: int, data_date: str,
                  fetched: Optional[str] = None) -> None:
        self._conn.execute(
            "INSERT INTO meta(source, fetched_at, record_count, data_date) VALUES(?,?,?,?) "
            "ON CONFLICT(source) DO UPDATE SET fetched_at=excluded.fetched_at, "
            "record_count=excluded.record_count, data_date=excluded.data_date",
            (source, fetched or self.now, count, data_date))

    def note_failure(self, source: str, part: str, error: str) -> None:
        """Record that a feed could not be refreshed (its previous data stays). Only
        kept when the sync changes something: a cache that was not updated is not
        rewritten just to say so."""
        self._conn.execute(
            "INSERT INTO coverage(source, part, last_attempt, error) VALUES(?,?,?,?) "
            "ON CONFLICT(source, part) DO UPDATE SET last_attempt=excluded.last_attempt, "
            "error=excluded.error", (source, part, self.now, error[:200]))

    def _refresh_nvd_summary(self) -> None:
        """Bring the per-year counts and the ``nvd`` meta row in line with the rows."""
        have = year_counts(self._conn, "cve", "id")
        listed = year_counts(self._conn, "epss", "cve")
        for (part,) in self._conn.execute(
                "SELECT part FROM coverage WHERE source='nvd'").fetchall():
            year = int(part) if part.isdigit() else -1
            self._conn.execute(
                "UPDATE coverage SET record_count=?, expected_count=? "
                "WHERE source='nvd' AND part=?", (have.get(year, 0), listed.get(year, 0), part))
        loaded = self._conn.execute(
            "SELECT MIN(NULLIF(data_date, '')), MAX(last_success) FROM coverage "
            "WHERE source='nvd' AND record_count > 0").fetchone()
        if loaded[1]:
            total = self._conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
            # The data is only as current as its oldest year.
            self._set_meta("nvd", total, loaded[0] or "", fetched=loaded[1])

    # --- feeds ------------------------------------------------------------
    def load_nvd(self, payload, year: Optional[int] = None) -> Dict:
        """Merge one CVE feed: the CVEs it contains replace their previous records
        (a rejected CVE is removed), every other CVE stays. ``year`` = the per-year
        feed this must be; a feed for another year is refused."""
        info: Dict = {}

        def work(conn):
            seen, dropped, cpe_rows, years = 0, 0, 0, set()
            for raw in iter_nvd(payload, info):
                row, cpes = _cve_rows(raw)
                if row is None:
                    continue
                seen += 1
                m = re.match(r"CVE-(\d{4})-", row["id"])
                if m:
                    years.add(int(m.group(1)))
                conn.execute("DELETE FROM cpe_match WHERE cve=?", (row["id"],))
                if str(raw.get("vulnStatus", "")).strip().lower() == "rejected":
                    conn.execute("DELETE FROM cve WHERE id=?", (row["id"],))
                    dropped += 1
                    continue
                conn.execute(_insert_sql("cve", _CVE_COLS, "INSERT OR REPLACE"),
                             [row[c] for c in _CVE_COLS])
                conn.executemany(_insert_sql("cpe_match", _CPE_COLS),
                                 [[r[c] for c in _CPE_COLS] for r in cpes])
                cpe_rows += len(cpes)
            if not seen:
                raise ValueError("the feed contains no CVEs")
            if year is not None and year not in years:
                raise ValueError(f"the feed contains no CVE-{year} records")
            dated = info.get("date") or self.now[:10]
            for y in ({year} if year is not None else years):
                self._cover("nvd", str(y), 0, dated)     # counted in the summary
            if not years:                                # ids of another shape (tests)
                self._set_meta("nvd", seen - dropped, dated)
            return {"count": seen - dropped, "cpe_rows": cpe_rows, "data_date": dated}

        return self._transaction(work)

    def _replace(self, source: str, table: str, cols, rows: List[Dict], data_date: str,
                 extra=None) -> Dict:
        """Replace a whole-catalogue source, refusing an empty or cut-short one."""
        before = self._conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        if not rows:
            raise ValueError("the download contains no records")
        if before >= _SHRINK_MIN_ROWS and len(rows) < _SHRINK_LIMIT * before:
            raise ValueError(f"the download has {len(rows)} records, the cache {before}: "
                             "it looks cut short")

        def work(conn):
            conn.execute(f"DELETE FROM {table}")
            conn.executemany(_insert_sql(table, cols, "INSERT OR REPLACE"),
                             [[r[c] for c in cols] for r in rows])
            self._set_meta(source, len(rows), data_date)
            self._cover(source, "", len(rows), data_date)
            if extra:
                extra()
            return {"count": len(rows), "data_date": data_date}

        return self._transaction(work)

    def load_epss(self, payload) -> Dict:
        rows, data_date = parse_epss(payload)
        # EPSS asks for attribution; it travels with the data in a meta row of its own.
        return self._replace("epss", "epss", ("cve", "epss", "percentile", "date"), rows,
                             data_date, extra=lambda: self._set_meta(
                                 "epss_attribution", 0, EPSS_ATTRIBUTION))

    def load_kev(self, payload) -> Dict:
        rows, data_date = parse_kev(payload)
        return self._replace("kev", "kev", ("cve", "date_added", "ransomware"), rows,
                             data_date)


def build_cache(db_path, *, nvd=None, epss=None, kev=None,
                now: Optional[str] = None) -> Dict[str, Dict]:
    """Merge the given raw payloads into the cache at ``db_path``.

    Any of ``nvd``/``epss``/``kev`` left None is skipped, and one that fails to parse
    is reported as failed; both keep that source's prior data. Returns a per-source
    status report."""
    report: Dict[str, Dict] = {}
    with CacheBuilder(db_path, now) as cache:
        for source, payload, load in (("nvd", nvd, cache.load_nvd),
                                      ("epss", epss, cache.load_epss),
                                      ("kev", kev, cache.load_kev)):
            if payload is not None:
                report[source] = _attempt(cache, source, "", lambda: load(payload))
    return report


def _attempt(cache: CacheBuilder, source: str, part: str, load) -> Dict:
    """Run one feed load; a failure is recorded and returned, not raised."""
    try:
        return {"status": "ok", **load()}
    except Exception as e:  # noqa: BLE001 — one bad feed must not stop the others
        label = f"{source} {part}".strip()
        log.error("vuln-sync: %s refresh failed (prior data kept): %s", label, e)
        cache.note_failure(source, part, str(e))
        return {"status": "failed", "error": str(e)}


# --------------------------------------------------------------------------- #
# online fetch (CLI only) — the single network-touching function
# --------------------------------------------------------------------------- #
def fetch_http(url: str, *, timeout: float = 120.0, headers: Optional[Dict] = None,
               attempts: int = 3) -> bytes:
    """Download a URL following redirects, retrying dropped connections and server
    errors. Raises on failure. Used ONLY by the vuln-sync CLI command; never imported
    by the scan-time module."""
    import httpx
    for attempt in range(1, attempts + 1):
        try:
            with httpx.Client(follow_redirects=True, timeout=timeout) as client:
                r = client.get(url, headers=headers or {})
                r.raise_for_status()
                return r.content
        except httpx.HTTPError as e:
            status = getattr(getattr(e, "response", None), "status_code", None)
            if attempt == attempts or (status is not None and status < 500 and status != 429):
                raise
            time.sleep(5 * attempt)
    raise RuntimeError("unreachable")


@contextmanager
def _stoppable():
    """Let `kill`, `systemctl stop`, `timeout` and a dropped SSH session stop a sync the
    way Ctrl-C does, so an hour of downloads is saved rather than thrown away. Only the
    first signal counts: a second one must not cut off the saving. A signal that is
    being ignored (SIGHUP under nohup) stays ignored."""
    if threading.current_thread() is not threading.main_thread():
        yield                                      # handlers can only be set there
        return
    before = {s: signal.getsignal(s) for s in _STOP_SIGNALS}
    ours = [s for s, handler in before.items() if handler not in (signal.SIG_IGN, None)]

    def stop(_signum, _frame):
        for s in ours:
            signal.signal(s, signal.SIG_IGN)
        raise KeyboardInterrupt

    try:
        for s in ours:
            signal.signal(s, stop)
        yield
    finally:
        for s in ours:
            signal.signal(s, before[s])


def cache_coverage(config) -> Dict:
    """``VulnDB.coverage()`` of the configured cache; {} when there is none."""
    db = open_db(db_path_for(config))
    if db is None:
        return {}
    with db:
        return db.coverage()


def sync(config, *, fetch=fetch_http, want_nvd: bool = True, want_epss: bool = True,
         want_kev: bool = True, nvd_years: Optional[List[int]] = None,
         only_missing: bool = False, log_fn=None) -> Dict[str, Dict]:
    """Online entry point for ``sentinel vuln-sync``: download each enabled source and
    merge it into the cache, isolating failures. ``nvd_years`` limits the CVE feeds
    to those years; ``only_missing`` to the years the cache does not (fully) hold.
    ``fetch`` is injectable so tests drive it without a socket.

    Returns {"nvd"|"epss"|"kev": {status, ...}, "coverage": VulnDB.coverage()}. Status
    is "ok", "partial" (nvd: some years failed), "failed", "download-failed", "busy"
    (another sync is running) or "interrupted"."""
    def say(message: str) -> None:
        try:
            (log_fn or log.info)(message)
        except Exception:  # noqa: BLE001 — a closed terminal must not end the sync
            pass

    db_path = db_path_for(config)
    report: Dict[str, Dict] = {}
    # Newest first: if the link drops, the years that matter most are in.
    years = sorted(nvd_years or range(FIRST_CVE_YEAR, _this_year() + 1), reverse=True)
    if only_missing:
        held = cache_coverage(config)
        if held:
            wanted = set(held["missing_years"] + held["thin_years"] + held["failed_years"])
            years = [y for y in years if y in wanted or y > max(held["years"], default=0)]

    def refresh(cache, source, part, url, load) -> Dict:
        label = f"{source.upper()} CVE-{part}" if part else source.upper()
        try:
            say(f"vuln-sync: downloading {label} ...")
            payload = fetch(url)
        except Exception as e:  # noqa: BLE001
            say(f"vuln-sync: {label} download failed (prior data kept): {e}")
            cache.note_failure(source, part, str(e))
            return {"status": "download-failed", "error": str(e)}
        result = _attempt(cache, source, part, lambda: load(payload))
        say(f"vuln-sync: {label}: {result['count']:,} records" if result["status"] == "ok"
            else f"vuln-sync: {label} not usable (prior data kept): {result['error']}")
        return result

    done: Dict[int, Dict] = {}
    try:
        with _stoppable(), CacheBuilder(db_path) as cache:
            try:
                if want_epss:
                    report["epss"] = refresh(cache, "epss", "", EPSS_URL, cache.load_epss)
                if want_kev:
                    report["kev"] = refresh(cache, "kev", "", KEV_URL, cache.load_kev)
                if want_nvd:
                    for y in years:
                        done[y] = refresh(
                            cache, "nvd", str(y), NVD_YEAR_URL.format(year=y),
                            lambda payload, y=y: cache.load_nvd(payload, year=y))
            except KeyboardInterrupt:
                say("vuln-sync: stopping; saving the feeds that are already loaded ...")
                raise
    except SyncBusy as e:
        report = {"nvd": {"status": "busy", "error": str(e)}}
    except KeyboardInterrupt:
        report["nvd"] = {"status": "interrupted", "years": sorted(done),
                         "error": "interrupted; the feeds already loaded were kept - "
                                  "run `sentinel vuln-sync --missing` for the rest"}
    except (OSError, sqlite3.Error) as e:            # disk full, unwritable folder, ...
        log.error("vuln-sync: cannot update the cache (prior cache kept): %s", e)
        report = {"nvd": {"status": "failed", "error": f"cannot update the cache: {e}"}}
    else:
        if want_nvd:
            report["nvd"] = _nvd_report(done)
    report["coverage"] = cache_coverage(config)
    return report


def _nvd_report(done: Dict[int, Dict]) -> Dict:
    """Fold the per-year results into the one ``nvd`` status."""
    good = {y: r for y, r in done.items() if r["status"] == "ok"}
    bad = {y: r["error"] for y, r in sorted(done.items()) if r["status"] != "ok"}
    out = {"status": "ok" if not bad else "partial" if good else "download-failed",
           "count": sum(r["count"] for r in good.values()),
           "cpe_rows": sum(r["cpe_rows"] for r in good.values()),
           "years": sorted(good), "failed_years": bad}
    if good:
        out["data_date"] = min(r["data_date"] for r in good.values())
    if bad:
        first = next(iter(bad.items()))
        out["error"] = (f"{len(bad)} of {len(done)} CVE years could not be refreshed "
                        f"(CVE-{first[0]}: {first[1]})")
    return out


def _this_year() -> int:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).year
