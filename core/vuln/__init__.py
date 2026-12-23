# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Local CVE intelligence (Scan Engine v2, Phase P4).

Two halves that NEVER share a network call:
  * ``core.vuln.sync``  — the ONLINE, out-of-band builder behind
    ``sentinel vuln-sync``: downloads EPSS + CISA KEV + NVD CVE/CPE data and
    builds the local SQLite cache. The only place that opens a socket.
  * ``core.vuln.db`` / ``core.vuln.match`` / ``core.vuln.version`` — the
    OFFLINE scan-time path used by ``blue.vuln_match``: pure local SQLite + the
    knowledge base, opened READ-ONLY, provably no network.
``core.vuln.templates`` (also offline) judges what the local nuclei template of a CVE can
prove, for ``red.cve_verify``.

Prioritization keeps CVSS and EPSS as SEPARATE signals (never multiplied) and
ranks KEV-listed first, then EPSS, then CVSS. Findings are framed as potential
matches to verify, carry a confidence, and state the data dates.
"""
from core.vuln.db import SCHEMA_SQL, VulnDB, db_path_for, open_db, year_ranges
from core.vuln.match import (CONFIDENCE_RANK, ServiceCheck, VulnMatch, check_service,
                             match_service, parse_vuln_finding, rank_matches, service_cpe,
                             service_lookups, vuln_finding_tags)
from core.vuln.version import (Version, clean_version, compare, in_range,
                               parse_version)

__all__ = [
    "SCHEMA_SQL", "VulnDB", "db_path_for", "open_db", "year_ranges",
    "Version", "clean_version", "in_range", "parse_version", "compare",
    "CONFIDENCE_RANK", "ServiceCheck", "VulnMatch", "check_service", "match_service",
    "rank_matches", "service_cpe", "service_lookups", "parse_vuln_finding",
    "vuln_finding_tags",
]
