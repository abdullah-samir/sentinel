# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Local CVE intelligence (Scan Engine v2, Phase P4).

Two halves that NEVER share a network call:
  * ``core.vuln.sync``  — the ONLINE, out-of-band builder behind
    ``sentinel vuln-sync``: downloads EPSS + CISA KEV + NVD CVE/CPE data and
    builds the local SQLite cache. The only place that opens a socket.
  * ``core.vuln.db`` / ``core.vuln.match`` / ``core.vuln.version`` — the
    OFFLINE scan-time path used by ``blue.vuln_match``: pure local SQLite + the
    knowledge base, opened READ-ONLY, provably no network.

Prioritization keeps CVSS and EPSS as SEPARATE signals (never multiplied) and
ranks KEV-listed first, then EPSS, then CVSS. Findings are framed as potential
matches to verify, carry a confidence, and state the data dates.
"""
from core.vuln.db import SCHEMA_SQL, VulnDB, open_db
from core.vuln.match import (CONFIDENCE_RANK, VulnMatch, match_service,
                             parse_vuln_finding, rank_matches, service_cpe,
                             vuln_finding_tags)
from core.vuln.version import Version, in_range, parse_version, compare

__all__ = [
    "SCHEMA_SQL", "VulnDB", "open_db",
    "Version", "in_range", "parse_version", "compare",
    "CONFIDENCE_RANK", "VulnMatch", "match_service", "rank_matches", "service_cpe",
    "parse_vuln_finding", "vuln_finding_tags",
]
