"""core.vuln.version comparator + core.vuln.match matching/prioritization.
Matching runs against a tiny in-memory fixture cache (no network)."""
from __future__ import annotations

import pytest

from core.vuln import open_db
from core.vuln.match import match_service, rank_matches
from core.vuln.sync import build_cache
from core.vuln.version import compare, in_range, parse_version


# --------------------------- version comparator --------------------------- #
def _c(a, b):
    return compare(parse_version(a), parse_version(b))


def test_numeric_components_not_lexical():
    assert _c("2.4.49", "2.4.9") == 1          # 49 > 9 numerically
    assert _c("2.4.9", "2.4.49") == -1


def test_trailing_zero_equal():
    assert _c("1.0", "1.0.0") == 0
    assert _c("1.0.0.0", "1.0") == 0


def test_prerelease_below_release():
    assert _c("1.0-rc1", "1.0") == -1
    assert _c("1.0", "1.0-beta") == 1
    assert _c("1.0-alpha", "1.0-beta") == -1


def test_epoch_dominates():
    assert _c("1:1.0", "2.0") == 1              # epoch 1 beats epoch 0


def test_unparseable_is_not_ok():
    assert parse_version("").ok is False
    assert parse_version("*").ok is False
    assert parse_version("notaversion").ok is False
    assert parse_version("2.4.49").ok is True


def test_in_range_bounds():
    # [2.0, 2.15.0)  -- start incl, end excl
    assert in_range("2.14.1", start="2.0", start_incl=True,
                    end="2.15.0", end_incl=False) is True
    assert in_range("2.15.0", start="2.0", start_incl=True,
                    end="2.15.0", end_incl=False) is False      # end excluded
    assert in_range("1.9", start="2.0", start_incl=True,
                    end="2.15.0", end_incl=False) is False      # below start
    assert in_range("2.0", start="2.0", start_incl=False) is False   # start excluded
    assert in_range("2.0", start="2.0", start_incl=True) is True


def test_in_range_exact_and_ambiguous():
    assert in_range("2.4.49", exact="2.4.49") is True
    assert in_range("2.4.50", exact="2.4.49") is False
    assert in_range("garbage", end="2.0") is None               # unparseable -> skip
    assert in_range("2.0", end="garbage") is None               # unparseable bound -> skip


# ----------------------------- matching ------------------------------------ #
NVD = {"vulnerabilities": [
    {"cve": {"id": "CVE-A-EXACT",
             "descriptions": [{"lang": "en", "value": "exact"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 7.5,
                                                         "baseSeverity": "HIGH"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
    {"cve": {"id": "CVE-B-RANGE",
             "descriptions": [{"lang": "en", "value": "range"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 10.0,
                                                         "baseSeverity": "CRITICAL"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                  "versionStartIncluding": "2.0", "versionEndExcluding": "2.15.0"}]}]}]}},
]}
EPSS = ("#score_date:2026-11-30\ncve,epss,percentile\n"
        "CVE-A-EXACT,0.20000,0.90000\nCVE-B-RANGE,0.97000,0.99900\n")
KEV = {"dateReleased": "2026-11-30", "vulnerabilities": [
    {"cveID": "CVE-A-EXACT", "dateAdded": "2021-11-05",
     "knownRansomwareCampaignUse": "Unknown"}]}


@pytest.fixture
def db(tmp_path):
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=NVD, epss=EPSS, kev=KEV, now="2026-12-01T00:00:00Z")
    d = open_db(dbp)
    yield d
    d.close()


def test_exact_cpe_version_in_range_is_high(db):
    ms = match_service(db, cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                       min_confidence="high")
    assert len(ms) == 1
    m = ms[0]
    assert m.cve == "CVE-A-EXACT" and m.confidence == "high"
    assert m.cvss_base == 7.5 and m.cvss_severity == "high"
    assert m.epss == 0.2 and m.kev is True and m.kev_date == "2021-11-05"


def test_cpe_version_out_of_range_no_match(db):
    ms = match_service(db, cpe="cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*",
                       min_confidence="low")
    assert ms == []                              # 2.4.50 != exact 2.4.49


def test_range_match_from_cpe(db):
    ms = match_service(db, cpe="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
                       min_confidence="high")
    assert [m.cve for m in ms] == ["CVE-B-RANGE"] and ms[0].confidence == "high"
    # above the range -> nothing
    assert match_service(db, cpe="cpe:2.3:a:apache:log4j:2.16.0:*:*:*:*:*:*:*",
                         min_confidence="low") == []


def test_product_version_fallback_is_medium(db):
    ms = match_service(db, product="http_server", version="2.4.49",
                       min_confidence="medium")
    assert ms and ms[0].confidence in ("medium", "high")
    # below min confidence filter drops low/fuzzy
    assert match_service(db, product="http_server", version="2.4.49",
                         min_confidence="high") == [] or \
        all(m.confidence == "high" for m in
            match_service(db, product="http_server", version="2.4.49",
                          min_confidence="high"))


def test_ambiguous_version_skipped_not_guessed(db):
    # unparseable version against an exact-version row -> no match (never guess)
    assert match_service(db, cpe="cpe:2.3:a:apache:http_server:garbage:*:*:*:*:*:*:*",
                         min_confidence="low") == []


def test_prioritization_kev_then_epss_then_cvss(db):
    ms = match_service(db, cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                       min_confidence="low")
    ms += match_service(db, cpe="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
                        min_confidence="low")
    ranked = rank_matches(ms)
    # CVE-A is KEV-listed -> ranks first even though CVE-B has higher EPSS+CVSS
    assert ranked[0].cve == "CVE-A-EXACT" and ranked[0].rank == 1
    assert ranked[1].cve == "CVE-B-RANGE" and ranked[1].rank == 2


def test_no_multiplication_separate_signals(db):
    ms = rank_matches(match_service(
        db, cpe="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", min_confidence="low"))
    m = ms[0]
    # the signals are exposed independently, not combined into one score
    assert m.epss == 0.97 and m.cvss_base == 10.0
    assert not hasattr(m, "combined_score")
