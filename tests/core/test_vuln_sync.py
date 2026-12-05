"""core.vuln.sync parsers + build_cache + core.vuln.db read API.
No network: parsers run on inline fixtures, build on a tmp SQLite."""
from __future__ import annotations

import gzip
import json
import sqlite3

from core.vuln import open_db
from core.vuln.sync import (build_cache, parse_cpe, parse_epss, parse_kev,
                            parse_nvd)

NVD_FIXTURE = {
    "vulnerabilities": [
        {"cve": {
            "id": "CVE-2021-41773",
            "descriptions": [{"lang": "es", "value": "ignorar"},
                             {"lang": "en", "value": "Apache HTTP Server path traversal"}],
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"version": "3.1", "baseScore": 7.5,
                                                "baseSeverity": "HIGH"}}],
                "cvssMetricV2": [{"cvssData": {"version": "2.0", "baseScore": 5.0}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True,
                 "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
                {"vulnerable": False,
                 "criteria": "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*"}]}]}]}},
        {"cve": {
            "id": "CVE-2021-44228",
            "descriptions": [{"lang": "en", "value": "Log4Shell"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                        "baseScore": 10.0,
                                                        "baseSeverity": "CRITICAL"}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True,
                 "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                 "versionStartIncluding": "2.0", "versionEndExcluding": "2.15.0"}]}]}]}},
        {"cve": {   # no CVSS -> kept, severity unknown
            "id": "CVE-2020-0001",
            "descriptions": [{"lang": "en", "value": "no score"}],
            "metrics": {},
            "configurations": []}},
    ]
}

EPSS_CSV = (
    "#model_version:v2023.03.01,score_date:2026-11-30T00:00:00+0000\n"
    "cve,epss,percentile\n"
    "CVE-2021-44228,0.97400,0.99999\n"
    "CVE-2021-41773,0.92000,0.98000\n"
    "junk,notafloat,0.1\n"
)

KEV_JSON = {
    "catalogVersion": "2026.11.30", "dateReleased": "2026-11-30T12:00:00.000Z",
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10",
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2021-41773", "dateAdded": "2021-11-05",
         "knownRansomwareCampaignUse": "Unknown"}],
}


def test_parse_cpe_2_3_and_uri():
    assert parse_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") == \
        ("a", "apache", "http_server", "2.4.49")
    assert parse_cpe("cpe:/a:apache:http_server:2.4.49") == \
        ("a", "apache", "http_server", "2.4.49")
    assert parse_cpe("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*") == \
        ("a", "apache", "log4j", "")        # wildcard version -> ''


def test_parse_nvd_cvss_preference_and_cpe_ranges():
    cves, cpes = parse_nvd(NVD_FIXTURE)
    by_id = {c["id"]: c for c in cves}
    assert by_id["CVE-2021-41773"]["cvss_version"] == "3.1"   # v3.1 beats v2
    assert by_id["CVE-2021-41773"]["cvss_base"] == 7.5
    assert by_id["CVE-2021-41773"]["cvss_severity"] == "high"
    assert "Apache HTTP Server" in by_id["CVE-2021-41773"]["description"]
    assert by_id["CVE-2020-0001"]["cvss_base"] is None        # no CVSS kept
    assert by_id["CVE-2020-0001"]["cvss_severity"] == ""
    # cpe: only the vulnerable=true entries
    http = [c for c in cpes if c["cve"] == "CVE-2021-41773"]
    assert len(http) == 1 and http[0]["exact_version"] == "2.4.49"
    log4j = [c for c in cpes if c["cve"] == "CVE-2021-44228"][0]
    assert log4j["version_start"] == "2.0" and log4j["vs_incl"] == 1
    assert log4j["version_end"] == "2.15.0" and log4j["ve_incl"] == 0
    assert log4j["exact_version"] == ""


def test_parse_epss_and_kev():
    rows, date = parse_epss(EPSS_CSV)
    assert date == "2026-11-30"
    m = {r["cve"]: r for r in rows}
    assert m["CVE-2021-44228"]["epss"] == 0.974 and m["CVE-2021-44228"]["percentile"] == 0.99999
    assert "junk" not in m                                   # bad row dropped
    krows, cat = parse_kev(KEV_JSON)
    assert cat == "2026-11-30"
    km = {r["cve"]: r for r in krows}
    assert km["CVE-2021-44228"]["ransomware"] == 1
    assert km["CVE-2021-41773"]["ransomware"] == 0


def test_parse_epss_accepts_gzip():
    gz = gzip.compress(EPSS_CSV.encode("utf-8"))
    rows, date = parse_epss(gz)
    assert date == "2026-11-30" and len(rows) == 2


# fkie-cad aggregated feed: raw CVE objects under "cve_items" (no {"cve":..} wrap).
FKIE_FIXTURE = {
    "timestamp": "2026-12-05T01:00:15",
    "cve_count": 2,
    "feed_name": "CVE-2021",
    "cve_items": [
        {"id": "CVE-2021-41773",
         "descriptions": [{"lang": "en", "value": "Apache HTTP Server path traversal"}],
         "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1", "baseScore": 7.5,
                                                     "baseSeverity": "HIGH"}}]},
         "configurations": [{"nodes": [{"cpeMatch": [
             {"vulnerable": True,
              "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]},
    ],
}


def test_parse_nvd_accepts_fkie_cve_items_shape():
    cves, cpes = parse_nvd(FKIE_FIXTURE)
    by_id = {c["id"]: c for c in cves}
    assert by_id["CVE-2021-41773"]["cvss_base"] == 7.5
    assert by_id["CVE-2021-41773"]["cvss_severity"] == "high"
    http = [c for c in cpes if c["cve"] == "CVE-2021-41773"]
    assert len(http) == 1 and http[0]["exact_version"] == "2.4.49"


def test_parse_nvd_accepts_xz_compressed_feed():
    import lzma
    raw = lzma.compress(json.dumps(FKIE_FIXTURE).encode("utf-8"))
    cves, _ = parse_nvd(raw)                              # xz magic auto-detected
    assert {c["id"] for c in cves} == {"CVE-2021-41773"}


def test_build_cache_populates_tables_and_meta(tmp_path):
    dbp = tmp_path / "vuln.sqlite"
    report = build_cache(dbp, nvd=NVD_FIXTURE, epss=EPSS_CSV, kev=KEV_JSON,
                         now="2026-12-01T00:00:00Z")
    assert report["nvd"]["status"] == "ok" and report["nvd"]["count"] == 3
    assert report["epss"]["status"] == "ok" and report["kev"]["status"] == "ok"
    db = open_db(dbp)
    assert db is not None and not db.is_empty()
    assert db.count("cve") == 3 and db.count("kev") == 2
    info = db.cve_info("CVE-2021-41773")
    assert info["cvss_base"] == 7.5 and info["cvss_severity"] == "high"
    assert db.epss_for("CVE-2021-44228")["epss"] == 0.974
    assert db.kev_for("CVE-2021-44228")["ransomware"] == 1
    rows = db.cpe_rows("apache", "http_server")
    assert rows and rows[0]["exact_version"] == "2.4.49"
    meta = db.meta()
    assert meta["nvd"]["data_date"] == "2026-12-01"
    assert meta["epss"]["data_date"] == "2026-11-30"
    assert "epss_attribution" in meta and "first.org" in meta["epss_attribution"]["data_date"].lower()
    db.close()


def test_open_db_missing_returns_none(tmp_path):
    assert open_db(tmp_path / "nope.sqlite") is None


def test_build_is_atomic_and_isolates_a_failing_source(tmp_path):
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=NVD_FIXTURE, epss=EPSS_CSV, kev=KEV_JSON,
                now="2026-12-01T00:00:00Z")
    # second build: NVD payload is corrupt -> that source fails, prior NVD kept;
    # EPSS refreshes to a smaller set.
    new_epss = ("#score_date:2026-12-02\ncve,epss,percentile\n"
                "CVE-2021-44228,0.50000,0.80000\n")
    report = build_cache(dbp, nvd=b"\x00not json", epss=new_epss, kev=None,
                         now="2026-12-02T00:00:00Z")
    assert report["nvd"]["status"] == "failed"
    assert report["epss"]["status"] == "ok"
    db = open_db(dbp)
    assert db.count("cve") == 3                 # prior NVD intact
    assert db.count("kev") == 2                 # untouched source preserved
    assert db.epss_for("CVE-2021-44228")["epss"] == 0.5    # refreshed
    assert db.meta()["epss"]["data_date"] == "2026-12-02"
    assert db.meta()["nvd"]["data_date"] == "2026-12-01"   # stale NVD date kept
    db.close()
