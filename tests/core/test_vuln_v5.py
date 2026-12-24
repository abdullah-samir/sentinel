"""Scan Engine v5 CVE matching: version ordering, which product a service stands for,
merging syncs, and the cache's own coverage. Synthetic data only, no network."""
from __future__ import annotations

import gzip
import json
import lzma
import os
import signal
import sqlite3
import threading
import time
from types import SimpleNamespace

import pytest

from core.config import Config
from core.vuln import open_db
from core.vuln import sync as vs
from core.vuln.cpe import split_cpe
from core.vuln.db import year_ranges
from core.vuln.match import (VulnMatch, application_cpes, check_service, distribution,
                             match_service, parse_vuln_finding, service_cpe,
                             service_lookups, vuln_finding_tags)
from core.vuln.sync import CacheBuilder, build_cache, iter_nvd, parse_nvd, sync
from core.vuln.version import (clean_version, compare, in_range, parse_version,
                               with_update)

NOW = "2026-12-20T10:00:00Z"


# --------------------------------------------------------------------------- #
# helpers: a small NVD-shaped feed
# --------------------------------------------------------------------------- #
def crit(vendor, product, version="*", update="*", part="a", target_sw="*"):
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:*:*:*:{target_sw}:*:*"


def cve(cid, *matches, score=7.5, status="Analyzed", operator=None, extra_nodes=()):
    """matches: (criteria, {versionStart/End...})."""
    nodes = [{"cpeMatch": [{"vulnerable": True, "criteria": c, **bounds}
                           for c, bounds in matches]}]
    nodes += [{"cpeMatch": [{"vulnerable": False, "criteria": c}]} for c in extra_nodes]
    cfg = {"nodes": nodes}
    if operator:
        cfg["operator"] = operator
    return {"id": cid, "vulnStatus": status,
            "descriptions": [{"lang": "en", "value": f"text of {cid}"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {
                "version": "3.1", "baseScore": score, "baseSeverity": "HIGH"}}]},
            "configurations": [cfg]}


def feed(*cves, date="2026-12-19"):
    return {"timestamp": f"{date}T03:00:05", "cve_count": len(cves), "cve_items": list(cves)}


def between(start=None, end=None, end_incl=False):
    out = {}
    if start:
        out["versionStartIncluding"] = start
    if end:
        out["versionEndIncluding" if end_incl else "versionEndExcluding"] = end
    return out


def database(tmp_path, *cves):
    path = tmp_path / "vuln.sqlite"
    assert build_cache(path, nvd=feed(*cves), now=NOW)["nvd"]["status"] == "ok"
    return open_db(path)


def found(db, **service):
    return {m.cve: m for m in match_service(db, **{"min_confidence": "low", **service})}


# --------------------------------------------------------------------------- #
# version ordering
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("low, high", [
    # numbers
    ("2.4.9", "2.4.49"), ("1.9", "1.10"), ("1.0", "1.0.1"), ("9.8", "10.0"),
    ("2011.54", "2012.55"), ("1.8.0_202", "1.8.0_292"),
    # OpenSSL letter releases
    ("1.0.1", "1.0.1a"), ("1.0.1a", "1.0.1b"), ("1.0.1f", "1.0.1g"), ("1.0.1g", "1.0.2"),
    ("0.9.8z", "0.9.8zg"), ("0.9.8zg", "0.9.9"), ("1.0.1", "1.0.1p"), ("1.0.1p", "1.0.1q"),
    # patch levels (OpenSSH, sudo, ntp)
    ("7.4", "7.4p1"), ("7.4p1", "7.4p2"), ("7.4p1", "7.5"), ("7.4p1", "7.4.1"),
    ("10.0", "10.0p2"), ("10.0p2", "10.3"), ("4.2.8p9", "4.2.8p10"), ("1.9.5", "1.9.5-patch2"),
    # pre-releases
    ("1.0-rc1", "1.0"), ("1.0rc1", "1.0"), ("1.0b2", "1.0"), ("1.0-beta", "1.0"),
    ("1.0-alpha", "1.0-beta"), ("1.0-beta.3", "1.0-rc.1"), ("1.0-rc1", "1.0-rc2"),
    ("2.0-dev", "2.0-alpha"), ("9.0.0.M1", "9.0.0"), ("9.0.0.M9", "9.0.0.M10"),
    ("1.0", "1.1-rc1"), ("1.3.5rc4", "1.3.5"), ("1.3.5", "1.3.5a"),
    # service packs, epoch
    ("6.1", "6.1-sp1"), ("6.1-sp1", "6.1-sp2"), ("2.0", "1:1.0"),
])
def test_version_order(low, high):
    a, b = parse_version(low), parse_version(high)
    assert a.ok and b.ok
    assert compare(a, b) == -1 and compare(b, a) == 1


@pytest.mark.parametrize("a, b", [
    ("1.0", "1.0.0"), ("7.0p1", "7.0.0p1"), ("1.0.0-rc1", "1.0-rc1"), ("v2.1", "2.1"),
    ("1.0.2k-fips", "1.0.2k"), ("2.0-final", "2.0"), ("1.9.5p2", "1.9.5-patch2"),
    ("1.0-rc.1", "1.0rc1"), ("7.4P1", "7.4p1"),
    # a distribution's packaging is not part of the upstream version
    ("9.2p1 Debian 2+deb12u3", "9.2p1"), ("8.0.35-0ubuntu0.22.04.1", "8.0.35"),
    ("1.1.1k-7.el8_6", "1.1.1k"), ("2.4.57-2+deb12u1", "2.4.57"),
    ("10.0p2-5~bpo12+1", "10.0p2"), ("5.5.5-10.3.39-MariaDB-0+deb10u1", "10.3.39"),
])
def test_equal_versions(a, b):
    assert parse_version(a).ok and compare(parse_version(a), parse_version(b)) == 0


@pytest.mark.parametrize("text", [
    "", None, "*", "-", "notaversion", "3.X - 4.X", "2.0.x", "9.4.1 - 9.4.4",
    "5.4.0 or later", "10.3.23 or earlier", "< 2.0", "for_Windows_8.1",
    # a placeholder is not a version: Jetty builds announce themselves like this
    "9.4.z-SNAPSHOT", "Jetty(9.4.z-SNAPSHOT)", "2.4.*", "2.4.x-dev"])
def test_text_without_one_version_is_not_a_version(text):
    assert parse_version(text).ok is False
    assert clean_version(text) == ""
    assert in_range(text, end="99") is None


@pytest.mark.parametrize("version, kw, expected", [
    # the audit's cases
    ("7.4p1", {"end": "7.4"}, False),                       # fixed in 7.4
    ("1.0.1f", {"start": "1.0.1", "end": "1.0.1g"}, True),  # Heartbleed
    ("1.0.1g", {"start": "1.0.1", "end": "1.0.1g"}, False),
    ("8.5p1", {"start": "8.5", "start_incl": True, "end": "9.8"}, True),
    ("9.8p1", {"start": "8.5", "start_incl": True, "end": "9.8"}, False),
    # NVD's "up to and including 7.3" covers 7.3p1, a bound with a patch level does not
    ("7.3p1", {"end": "7.3", "end_incl": True}, True),
    ("9.9p2", {"end": "9.9"}, False), ("9.9p2", {"start": "9.9", "start_incl": True}, True),
    # ... but a later patch level may be the fix itself: undecidable
    ("3.7.1p2", {"end": "3.7.1", "end_incl": True}, None), ("3.7.1p2", {"exact": "3.7.1"}, None),
    ("3.7.1p2", {"end": "3.7.1p1", "end_incl": True}, False),
    ("3.7.1p2", {"end": "3.8", "end_incl": True}, True),
    ("4.2.8p10", {"end": "4.2.8p10"}, False),
    ("4.2.8p9", {"end": "4.2.8p10"}, True),
    # a letter release is NOT covered by the bare version
    ("1.0.1f", {"end": "1.0.1", "end_incl": True}, False),
    ("2.0-rc1", {"end": "2.0"}, True),
    # exact versions and the CPE update field
    ("7.4p1", {"exact": "7.4p1"}, True), ("7.4p1", {"exact": "7.4p2"}, False),
    ("7.4p1", {"exact": "7.4"}, True), ("7.4p1", {"exact": "7.4", "exact_update": "-"}, False),
    ("7.4", {"exact": "7.4p1"}, False), ("1.0.1", {"exact": "1.0.1f"}, False),
    # nmap often knows only the major version of Samba: undecidable, not a match
    ("4", {"start": "3.5.0", "start_incl": True, "end": "4.4.14"}, None),
    ("4", {"end": "3.6.4"}, False), ("4", {"exact": "4.0.0"}, None),
    # "Apache/2.4" (ServerTokens Minor) may well be 2.4.62, "CUPS/2.4" a 2.4.10
    ("2.4", {"start": "2.4.0", "start_incl": True, "end": "2.4.52"}, None),
    ("2.4", {"start": "2.4.17", "start_incl": True, "end": "2.4.38", "end_incl": True}, None),
    ("2.4", {"start": "2.4.0", "end": "2.5.1"}, None), ("2.4", {"exact": "2.4.49"}, None),
    ("2.4", {"end": "2.4.0", "end_incl": True}, None),
    # ... but as far as it goes it can be compared
    ("2.4", {"start": "2.4.0", "start_incl": True, "end": "2.5.1"}, True),
    ("2.4", {"end": "2.6.1"}, True), ("2.4", {"end": "2.2.34"}, False),
    ("2.4", {"end": "2.4.0"}, False), ("2.4", {"exact": "2.2.15"}, False),
    # two numbers ARE the whole version of OpenSSH, IIS, dnsmasq and Dropbear
    ("7.4", {"end": "7.4"}, False), ("7.4", {"end": "7.4", "end_incl": True}, True),
    ("7.4", {"end": "9.8"}, True), ("10.0", {"exact": "10.0"}, True),
    ("2012.55", {"end": "2016.74"}, True),
    # three numbers or a suffix are taken as complete
    ("10.3.6.0", {"exact": "10.3.6.0.0"}, True), ("5.7.0", {"end": "5.7.0.1"}, True),
    ("2.4b", {"end": "2.4.52"}, True),
    # an exact version with an unordered suffix may be 2.0, but is certainly not 3.1
    ("3.1", {"exact": "2.0_enterprise"}, False), ("2.1", {"exact": "2.0_enterprise"}, False),
    ("2.0", {"exact": "2.0_enterprise"}, None), ("2.0.5", {"exact": "2.0_enterprise"}, None),
    ("2p1", {"exact": "2.0_enterprise"}, None), ("12.2", {"exact": "11.1(7)aa"}, False),
    ("11.1.7", {"exact": "11.1(7)aa"}, None),
    # an OpenSSL letter that looks like a placeholder
    ("0.9.8x", {"end": "0.9.8x"}, False), ("0.9.8w", {"end": "0.9.8x"}, True),
    # one unusable bound: the other may still rule it out, never in
    ("3.0", {"start": "garbage", "end": "2.0"}, False),
    ("1.0", {"start": "garbage", "end": "2.0"}, None),
    # markers without a defined order are not guessed
    ("7.0-sp1", {"end": "7.0-hf2"}, None),
])
def test_in_range(version, kw, expected):
    assert in_range(version, **kw) is expected


def test_with_update_folds_the_cpe_update_field():
    assert with_update("7.4", "p1") == "7.4p1"
    assert with_update("1.9.5", "patch2") == "1.9.5p2"
    assert with_update("2.0", "rc1") == "2.0-rc1"
    assert with_update("2.0", "*") == with_update("2.0", "-") == with_update("2.0", "") == "2.0"
    assert with_update("", "p1") == ""


# --------------------------------------------------------------------------- #
# which product is this service?
# --------------------------------------------------------------------------- #
OPENSSH = cve("CVE-2024-0001", (crit("openbsd", "openssh"), between("8.5", "9.8")))
KERNEL = cve("CVE-2024-0002", (crit("linux", "linux_kernel", part="o"), between("2.0", "12.0")))
PYTHON = cve("CVE-2024-0003", (crit("python", "python"), between("3.0", "3.20")))
AIOHTTP = cve("CVE-2024-0004", (crit("aiohttp", "aiohttp"), between(None, "3.15.0")))


def test_os_cpe_is_never_the_product(tmp_path):
    db = database(tmp_path, OPENSSH, KERNEL)
    # exactly what python-nmap used to leave: only the trailing OS CPE
    got = found(db, product="OpenSSH", version="9.2p1", cpe="cpe:/o:linux:linux_kernel")
    assert set(got) == {"CVE-2024-0001"}
    assert got["CVE-2024-0001"].matched_cpe == "openbsd:openssh:9.2p1"
    # an OS CPE alone names no service at all, with or without a version of its own
    assert found(db, version="9.2p1", cpe="cpe:/o:linux:linux_kernel") == {}
    assert found(db, cpe="cpe:/o:linux:linux_kernel:6.1") == {}


def test_rows_about_an_os_never_match_an_application(tmp_path):
    # same product name, but NVD's record is about an operating system
    db = database(tmp_path, cve("CVE-2024-0005", (crit("acme", "widgetd", part="o"),
                                                  between(None, "9.0"))))
    assert found(db, product="widgetd", version="1.0") == {}


def test_language_runtime_is_never_the_product(tmp_path):
    db = database(tmp_path, PYTHON, AIOHTTP)
    got = found(db, product="aiohttp", version="3.14.3", cpe="cpe:/a:python:python:3.14")
    assert set(got) == {"CVE-2024-0004"}
    assert got["CVE-2024-0004"].confidence == "medium"          # by product name
    assert found(db, product="Werkzeug httpd", version="3.0.1",
                 cpe="cpe:/a:python:python") == {}              # version not grafted


def test_application_cpe_is_preferred_wherever_it_stands(tmp_path):
    db = database(tmp_path, OPENSSH, KERNEL)
    cpes = ["cpe:/o:linux:linux_kernel", "cpe:/a:openbsd:openssh:9.2p1"]
    for service in ({"cpe": cpes[1], "cpes": cpes}, {"cpes": cpes}, {"cpe": cpes}):
        got = found(db, product="OpenSSH", version="9.2p1", **service)
        assert set(got) == {"CVE-2024-0001"} and got["CVE-2024-0001"].confidence == "high"


def test_service_version_is_not_grafted_onto_another_products_cpe(tmp_path):
    tomcat = cve("CVE-2024-0006", (crit("apache", "tomcat"), between(None, "8.0")))
    db = database(tmp_path, tomcat)
    # nmap: "Apache Tomcat/Coyote JSP engine 1.1"; 1.1 is Coyote's version, not Tomcat's
    cpes = ["cpe:/a:apache:coyote_http_connector:1.1", "cpe:/a:apache:tomcat"]
    for order in (cpes, cpes[::-1]):
        assert found(db, product="Apache Tomcat/Coyote JSP engine", version="1.1",
                     cpes=order) == {}
    assert set(found(db, product="Apache Tomcat", version="7.0.1",
                     cpe="cpe:/a:apache:tomcat")) == {"CVE-2024-0006"}


def test_component_with_its_own_version(tmp_path):
    db = database(tmp_path,
                  cve("CVE-2024-0007", (crit("apache", "http_server"), between(None, "2.4.50"))),
                  cve("CVE-2014-0160", (crit("openssl", "openssl"), between("1.0.1", "1.0.1g"))))
    got = found(db, product="Apache httpd", version="2.4.49",
                cpes=["cpe:/a:apache:http_server:2.4.49", "cpe:/a:openssl:openssl:1.0.1f"])
    assert set(got) == {"CVE-2024-0007", "CVE-2014-0160"}
    assert got["CVE-2024-0007"].confidence == "high" and not got["CVE-2024-0007"].component
    ssl = got["CVE-2014-0160"]
    assert ssl.component == "openssl 1.0.1f" and ssl.confidence == "medium"
    assert "component" in " ".join(ssl.caveats())


@pytest.mark.parametrize("nvd, service", [
    (("dropbear_ssh_project", "dropbear_ssh"),
     {"product": "Dropbear sshd", "cpe": "cpe:/a:matt_johnston:dropbear_ssh_server:2.0"}),
    (("dropbear_ssh_project", "dropbear_ssh"),
     {"product": "Dropbear sshd", "cpe": "cpe:/o:linux:linux_kernel"}),
    (("f5", "nginx"), {"product": "nginx", "cpe": "cpe:/a:igor_sysoev:nginx:2.0"}),
    (("vsftpd_project", "vsftpd"), {"product": "vsftpd", "cpe": "cpe:/a:vsftpd:vsftpd:2.0"}),
    (("libupnp_project", "libupnp"), {"product": "Portable SDK for UPnP devices",
                                      "cpe": "cpe:/o:linux:linux_kernel:2.6.36"}),
    (("apache", "http_server"), {"product": "Apache httpd"}),
    (("exim", "exim"), {"product": "Exim smtpd"}),
    # the web server in many cameras and routers; it changed hands and names
    (("embedthis", "goahead"),
     {"product": "GoAhead WebServer", "cpe": "cpe:/a:goahead:goahead_webserver"}),
    (("goahead", "goahead_webserver"), {"product": "GoAhead WebServer"}),
    (("microsoft", "internet_information_server"),
     {"product": "Microsoft IIS httpd", "cpe": "cpe:/a:microsoft:internet_information_services:2.0"}),
])
def test_nmap_names_reach_nvd_names(tmp_path, nvd, service):
    db = database(tmp_path, cve("CVE-2024-0008", (crit(*nvd), between(None, "3.0"))),
                  cve("CVE-2024-0009", (crit(*nvd), between("2.5", "3.0"))))
    got = match_service(db, version="2.0", **service)              # default confidence
    assert [m.cve for m in got] == ["CVE-2024-0008"]


def test_a_generic_product_name_never_borrows_another_vendors_cves(tmp_path):
    db = database(tmp_path, cve("CVE-2024-0010", (crit("apache", "http_server"),
                                                  between(None, "9.9"))))
    assert found(db, product="IBM HTTP Server", version="7.0",
                 cpe="cpe:/a:ibm:http_server:7.0") == {}
    assert found(db, product="HTTP server", version="1.0") == {}


def test_vague_version_text_is_not_matched(tmp_path):
    db = database(tmp_path, cve("CVE-2024-0011", (crit("postgresql", "postgresql"),
                                                  between("9.4.0", "9.4.3"))),
                  cve("CVE-2024-0012", (crit("samba", "samba"), between("3.5.0", "4.4.14"))))
    assert found(db, product="PostgreSQL DB", version="9.4.1 - 9.4.4",
                 cpe="cpe:/a:postgresql:postgresql:9.4") == {}
    assert found(db, product="Samba smbd", version="3.X - 4.X", cpe="cpe:/a:samba:samba") == {}
    assert found(db, product="Samba smbd", version="4", cpe="cpe:/a:samba:samba:4") == {}
    assert set(found(db, product="Samba smbd", version="4.3.11",
                     cpe="cpe:/a:samba:samba:4.3.11")) == {"CVE-2024-0012"}


def test_truncated_cpe_version_gives_way_to_the_reported_one(tmp_path):
    db = database(tmp_path, cve("CVE-2024-0013", (crit("acme", "widget"),
                                                  between("3.14.2", "3.14.9"))))
    assert set(found(db, product="widget", version="3.14.3",
                     cpe="cpe:/a:acme:widget:3.14")) == {"CVE-2024-0013"}


# --- a product that changed hands: NVD has CVEs under the old AND the new vendor
RENAMED = [("elasticsearch", "elastic", "elasticsearch", "Elasticsearch REST API"),
           ("mortbay", "eclipse", "jetty", "Jetty"), ("apple", "openprinting", "cups", "CUPS"),
           ("redislabs", "redis", "redis", "Redis key-value store"),
           ("proftpd", "proftpd_project", "proftpd", "ProFTPD")]


@pytest.mark.parametrize("old, new, name, product", RENAMED, ids=[r[2] for r in RENAMED])
def test_cves_under_the_new_vendor_are_not_missed(tmp_path, old, new, name, product):
    db = database(tmp_path,
                  cve("CVE-2014-0001", (crit(old, name), between(None, "1.2.0"))),
                  cve("CVE-2021-0001", (crit(new, name), between("7.10.0", "7.13.3"))),
                  cve("CVE-2021-0002", (crit(old, name), between("7.10.0", "7.13.3"))))
    service = {"product": product, "version": "7.12.0", "cpe": f"cpe:/a:{old}:{name}:7.12.0"}
    got = {m.cve: m for m in match_service(db, **service)}        # default confidence
    assert set(got) == {"CVE-2021-0001", "CVE-2021-0002"}
    # the exact CPE is worth more, and the other one says what it rests on
    assert got["CVE-2021-0002"].confidence == "high" and not got["CVE-2021-0002"].caveats()
    renamed = got["CVE-2021-0001"]
    assert renamed.confidence == "medium" and renamed.listed_as == f"{new}:{name}"
    assert f"lists it as {new}:{name}" in " ".join(renamed.caveats())


def test_an_ordinary_product_name_is_only_trusted_with_its_vendor(tmp_path):
    db = database(tmp_path,
                  cve("CVE-2024-0030", (crit("adobe", "connect"), between(None, "12.9"))),
                  cve("CVE-2024-0031", (crit("tenable", "security_center"), between(None, "6.4"))),
                  cve("CVE-2024-0032", (crit("ibm", "director"), between(None, "7.0"))))
    # Kerio Connect is not Adobe Connect, whether or not the cache knows Kerio's
    kerio = {"product": "Kerio Connect", "version": "9.2.0", "cpe": "cpe:/a:kerio:connect:9.2.0"}
    assert found(db, **kerio) == {}
    assert found(db, product="Genetec Security Center", version="5.7.0",
                 cpe="cpe:/a:genetec:security_center:5.7.0") == {}
    assert found(db, product="Connect httpd", version="9.2.0") == {}      # no vendor at all
    # with its own vendor the name is as good as any other
    assert set(found(db, product="IBM Director", version="6.1.0",
                     cpe="cpe:/a:ibm:director:6.1.0")) == {"CVE-2024-0032"}
    assert set(found(db, product="Connect", vendor="adobe", version="9.2.0")) == {"CVE-2024-0030"}


def test_a_shortened_version_leaves_cves_open_instead_of_matching(tmp_path):
    web = crit("apache", "http_server")
    db = database(tmp_path, cve("CVE-2021-0010", (web, between("2.4.0", "2.4.52"))),
                  cve("CVE-2021-0011", (web, between("2.2.0", "2.2.35"))),
                  cve("CVE-2021-0012", (web, between("2.4.0", "2.4.10")),
                      (web, between("2.0.0", "2.6.0"))))
    service = {"product": "Apache httpd", "version": "2.4", "cpe": "cpe:/a:apache:http_server:2.4"}
    got = check_service(db, **service)
    assert [m.cve for m in got.matches] == ["CVE-2021-0012"]       # affects every 2.4.x
    assert [m.cve for m in got.undecided] == ["CVE-2021-0010"]     # 2.2.x is ruled out
    assert got.cut_short == "2.4" and not got.inconclusive
    # patched or not: the full version settles it
    for version, affected in (("2.4.51", True), ("2.4.62", False)):
        full = check_service(db, product="Apache httpd", version=version,
                             cpe=f"cpe:/a:apache:http_server:{version}")
        assert full.undecided == [] and full.cut_short == ""
        assert ("CVE-2021-0010" in {m.cve for m in full.matches}) is affected


def test_inconclusive_is_not_the_same_as_no_known_cve(tmp_path):
    samba = crit("samba", "samba")
    db = database(tmp_path, cve("CVE-2017-0002", (samba, between("4.6.0", "4.6.4"))),
                  cve("CVE-2013-0001", (samba, between("3.0.0", "3.6.4"))),
                  cve("CVE-2020-0003", (crit("acme", "widget"), between(None, "7.0-hf2"))),
                  cve("CVE-2020-0004", (crit("acme", "gadget"), between(None, "7.0-hf2"))),
                  cve("CVE-2020-0005", (crit("acme", "gadget"), between(None, "6.0"))))

    def check(product, version):
        got = check_service(db, product=product, version=version)
        assert got.matches == []
        return got
    assert check("Samba smbd", "4").inconclusive                  # nmap knows no more
    assert not check("Samba smbd", "4.10.2").inconclusive         # compared, not affected
    assert not check("Unknownd", "1.2.3").inconclusive            # nothing to compare with
    # a full version that no range can be compared with, and one where most can
    assert check("widget", "7.0-sp1").inconclusive
    partly = check("gadget", "7.0-sp1")
    assert not partly.inconclusive and [m.cve for m in partly.undecided] == ["CVE-2020-0004"]


def test_an_odd_nvd_record_is_not_blamed_on_the_service(tmp_path):
    ssh, other = crit("openbsd", "openssh"), crit("acme", "widget")
    db = database(tmp_path, cve("CVE-2024-0050", (ssh, between(None, "9.8"))),
                  cve("CVE-2003-0050", (crit("openbsd", "openssh", "enterprise"), {})),
                  cve("CVE-2003-0051", (other, between("portable", "beta"))))
    # 10.3 is OpenSSH's whole version: compared, not affected, nothing to report
    got = check_service(db, product="OpenSSH", version="10.3", cpe="cpe:/a:openbsd:openssh:10.3")
    assert got.compared == 1 and not got.inconclusive
    assert (got.matches, got.undecided, got.cut_short) == ([], [], "")
    # only when there was nothing else to go by is the service left unchecked
    got = check_service(db, product="widget", version="4.2")
    assert got.inconclusive and [m.cve for m in got.undecided] == ["CVE-2003-0051"]
    assert got.cut_short == ""


def test_a_cve_settled_by_another_row_is_not_left_open(tmp_path):
    web = crit("apache", "http_server")
    db = database(tmp_path, cve("CVE-2021-0013", (web, between("2.4.0", "2.4.52")),
                                (web, between("2.3.0", "2.6.0"))))
    got = check_service(db, product="Apache httpd", version="2.4")
    assert [m.cve for m in got.matches] == ["CVE-2021-0013"] and got.undecided == []


def test_the_cpe_version_wins_unless_the_reported_one_spells_it_out():
    def used(cpe_version, reported):
        return service_lookups(product="widget", version=reported,
                               cpe=f"cpe:/a:acme:widget:{cpe_version}")[0].version
    assert used("3.14", "3.14.3") == "3.14.3" and used("7.4", "7.4p1") == "7.4p1"
    assert used("3.0", "3.5") == "3.0"                             # not a longer 3.0
    assert used("2.0", "3.1.4") == "2.0"


def test_service_cpe_and_lookups_helpers():
    port = {"cpe": "cpe:/a:openbsd:openssh:7.4:p1",
            "cpes": ["cpe:/a:openbsd:openssh:7.4:p1", "cpe:/o:linux:linux_kernel"]}
    assert service_cpe(port) == ("openbsd", "openssh", "7.4p1")
    assert service_cpe({"cpe": "cpe:/o:linux:linux_kernel"}) is None
    assert service_cpe({}) is None
    assert service_lookups(product="nginx") == []              # no version: nothing to compare
    assert service_lookups(version="1.0") == []
    assert [c.product for c in application_cpes(
        "cpe:/a:acme:widget", ["cpe:/a:acme:widget:1.0", "cpe:/a:php:php:7.4", "junk"])] \
        == ["widget"]


# --------------------------------------------------------------------------- #
# confidence: how sure can a version match be?
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text, name", [
    ("9.2p1 Debian 2+deb12u3", "Debian"), ("8.0.35-0ubuntu0.22.04.1", "Ubuntu"),
    ("1.1.1k-7.el8_6", "Red Hat"), ("cpe:/o:redhat:enterprise_linux:8", "Red Hat"),
    ("9.2p1 Raspbian-2+deb12u2", "Raspberry Pi OS"), ("(CentOS)", "CentOS"),
    ("7.8 (FreeBSD 20180909)", "FreeBSD"), ("1.0-1.fc38", "Fedora"),
    ("9.2p1", ""), ("protocol 2.0", ""), ("cpe:/o:linux:linux_kernel", ""),
])
def test_distribution(text, name):
    assert distribution(text) == name


@pytest.mark.parametrize("signs", [
    {"version": "9.2p1 Debian 2+deb12u3"},
    {"version": "9.2p1", "extrainfo": "Ubuntu Linux; protocol 2.0"},
    {"version": "9.2p1", "cpes": ["cpe:/a:openbsd:openssh:9.2p1", "cpe:/o:debian:debian_linux"]},
])
def test_distribution_package_is_never_a_high_confidence_match(tmp_path, signs):
    db = database(tmp_path, OPENSSH)
    m = found(db, product="OpenSSH", cpe="cpe:/a:openbsd:openssh:9.2p1", **signs)["CVE-2024-0001"]
    assert m.confidence == "medium" and m.distro
    assert "already be patched" in " ".join(m.caveats())
    tags = vuln_finding_tags(m, 22, {})
    assert "backport-possible" in tags
    assert parse_vuln_finding({"tags": tags, "target": "10.0.0.5"})["backport_possible"] is True
    # the same service built from upstream sources
    plain = found(db, product="OpenSSH", version="9.2p1",
                  cpe="cpe:/a:openbsd:openssh:9.2p1")["CVE-2024-0001"]
    assert plain.confidence == "high" and not plain.caveats()


@pytest.mark.parametrize("cvss, kev, distro, reported", [
    ("critical", False, "", "critical"), ("critical", False, "Debian", "medium"),
    ("critical", True, "Debian", "high"), ("medium", True, "Debian", "medium"),
    ("low", False, "Debian", "low"), ("", True, "Debian", "info"), ("", False, "", "info")])
def test_a_version_alone_says_little_about_a_distribution_package(cvss, kev, distro, reported):
    m = VulnMatch("CVE-2024-0001", cvss_severity=cvss, kev=kev, distro=distro)
    assert m.severity == reported


# Shaped like the texts NVD has for OpenSSH and Dropbear.
@pytest.mark.parametrize("text, client", [
    ("The dropbearconvert command in Dropbear SSH before 2016.74 allows ...", True),
    ("The dbclient in Dropbear SSH before 2016.74 allows ... a crafted -m argument.", True),
    ("scp.c in Dropbear before 2020.79 mishandles the filename of .", True),
    ("Due to a check in the client-side SSH code, an SSH server can change the login.", True),
    ("The client in OpenSSH before 7.2 mishandles failed cookie generation.", True),
    ("ssh in OpenSSH before 10.4 can have a use-after-free when a server changes its key.", True),
    ("The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has a search path flaw.", True),
    # the server is affected as well, or it is not clear that it is not
    ("The dbclient and server in Dropbear SSH before 2016.74 allows ... the -v argument.", False),
    ("In sshd and ssh in OpenSSH before 10.6, there is no check for the packet length.", False),
    ("sshd in OpenSSH before 9.8 has a race condition; a client-side timeout helps.", False),
    ("scp in OpenSSH through 8.3p1 allows command injection in the toremote function.", False),
    ("The process_open function in sftp-server.c in OpenSSH before 7.6 allows ...", False),
    ("Memory consumption grows on the server side until the client side stops.", False),
    ("OpenSSH 2.0 through 3.0.2 allows local users or remote malicious servers ...", False)])
def test_client_cves_of_an_ssh_package_are_told_from_server_ones(tmp_path, text, client):
    record = cve("CVE-2024-0001", (crit("openbsd", "openssh"), between(end="9.8")))
    other = cve("CVE-2024-0002", (crit("acme", "widget"), between(end="9.8")))
    for r in (record, other):
        r["descriptions"][0]["value"] = text
    db = database(tmp_path, record, other)
    m = found(db, cpe="cpe:/a:openbsd:openssh:9.2")["CVE-2024-0001"]
    assert m.client_only is client and m.severity == ("low" if client else "high")
    assert any("not the service on this port" in c for c in m.caveats()) is client
    # only for SSH packages: elsewhere the words may mean something else
    assert not found(db, product="widget", version="9.2")["CVE-2024-0002"].client_only


def test_the_doubts_about_a_match_travel_in_its_tags():
    plain = VulnMatch("CVE-2024-0001", cvss_severity="high")
    doubtful = VulnMatch("CVE-2024-0001", cvss_severity="high", conditional=True, client_only=True)
    for m, said in ((plain, False), (doubtful, True)):
        tags = vuln_finding_tags(m, 22, {})
        assert ("conditional" in tags, "client-only" in tags) == (said, said)
        row = parse_vuln_finding({"tags": tags, "target": "10.0.0.5", "severity": "high"})
        assert (row["conditional"], row["client_only"]) == (said, said)
        assert row["tested_negative"] is False



def test_unbounded_and_platform_specific_rows(tmp_path):
    ssh = crit("openbsd", "openssh")
    db = database(
        tmp_path,
        cve("CVE-2024-0020", (ssh, {})),                                     # every version
        cve("CVE-2024-0021", (crit("openbsd", "openssh", "-"), {})),         # none stated
        cve("CVE-2024-0022", (ssh, between(None, "9.8")), operator="AND",
            extra_nodes=[crit("apple", "macos", part="o")]),
        cve("CVE-2024-0023", (crit("openbsd", "openssh", target_sw="windows"),
                              between(None, "9.8"))),
        cve("CVE-2024-0024", (crit("acme", "openssh", target_sw="wordpress"),
                              between(None, "9.8"))))
    got = found(db, product="OpenSSH", version="9.2p1", cpe="cpe:/a:openbsd:openssh:9.2p1")
    assert {c: m.confidence for c, m in got.items()} == {
        "CVE-2024-0020": "low", "CVE-2024-0021": "low",
        "CVE-2024-0022": "medium", "CVE-2024-0023": "medium"}
    assert got["CVE-2024-0022"].conditional and got["CVE-2024-0022"].caveats()
    # the default threshold drops rows that say nothing about this version, and a
    # plugin that shares the product's name never matches
    assert {m.cve for m in match_service(db, product="OpenSSH", version="9.2p1")} == {
        "CVE-2024-0022", "CVE-2024-0023"}


def test_best_row_wins_when_a_cve_matches_twice(tmp_path):
    db = database(tmp_path, cve("CVE-2024-0025", (crit("openbsd", "openssh"), {}),
                                (crit("openbsd", "openssh"), between("9.0", "9.8"))))
    got = match_service(db, product="OpenSSH", version="9.2",
                        cpe="cpe:/a:openbsd:openssh:9.2", min_confidence="low")
    assert [(m.cve, m.confidence) for m in got] == [("CVE-2024-0025", "high")]


# --------------------------------------------------------------------------- #
# feed parsing
# --------------------------------------------------------------------------- #
def test_update_field_part_and_conditions_are_stored():
    _, rows = parse_nvd(feed(cve(
        "CVE-2024-0030", (crit("openbsd", "openssh", "7.4", "p1"), {}),
        (crit("openbsd", "openssh", "7.4", "-"), {}), (crit("openbsd", "openssh", "7.4"), {}),
        (crit("openbsd", "openssh", "7.4"), {}))))              # a repeated row
    assert [(r["exact_version"], r["exact_update"], r["part"]) for r in rows] == [
        ("7.4p1", "", "a"), ("7.4", "-", "a"), ("7.4", "", "a")]
    assert split_cpe("cpe:2.3:a:v:p\\:q:1.0:*:*:*:*:*:*:*").product == "p:q"
    assert split_cpe("not a cpe") is None


@pytest.mark.parametrize("pack", [
    lambda b: b, gzip.compress, lzma.compress, lambda b: b.decode()],
    ids=["plain", "gzip", "xz", "text"])
def test_streamed_feed_equals_the_parsed_one(monkeypatch, pack):
    # a chunk far smaller than one CVE: every item straddles several reads
    monkeypatch.setattr(vs, "_FEED_CHUNK", 64)
    data = feed(*[cve(f"CVE-2024-{i:04d}", (crit("v", "p"), between(None, "2.0")))
                  for i in range(1000, 1030)])
    info = {}
    got = list(iter_nvd(pack(json.dumps(data, indent=1).encode()), info))
    assert got == data["cve_items"] and info["date"] == "2026-12-19"


def test_official_api_shape_is_unwrapped():
    data = {"vulnerabilities": [{"cve": {"id": "CVE-2024-1"}}, {"cve": {"id": "CVE-2024-2"}}]}
    for payload in (data, json.dumps(data)):
        assert [c["id"] for c in iter_nvd(payload)] == ["CVE-2024-1", "CVE-2024-2"]


@pytest.mark.parametrize("payload", [
    b"<html>502 Bad Gateway</html>", b"", b'{"cve_items": [{"id": "CVE-2024-1"}, {"id": "CV',
    b'{"cve_items": [{"id": "CVE-2024-1"}'])
def test_damaged_feed_raises(payload):
    with pytest.raises(ValueError):
        list(iter_nvd(payload))


# --------------------------------------------------------------------------- #
# syncing merges
# --------------------------------------------------------------------------- #
def year_feed(year, n=3, date="2026-12-19", end="2.0"):
    return feed(*[cve(f"CVE-{year}-{i:04d}", (crit("acme", "widget"), between(None, end)))
                  for i in range(1, n + 1)], date=date)


EPSS = "#score_date:2026-12-19\ncve,epss,percentile\nCVE-2023-0001,0.5,0.9\n"
KEV = {"dateReleased": "2026-12-18", "vulnerabilities": [
    {"cveID": "CVE-2023-0001", "dateAdded": "2023-02-01"},
    {"cveID": "CVE-2024-0001", "dateAdded": "2024-02-01"}]}


class Web:
    """A fake download server: {url substring: payload or exception}."""

    def __init__(self, **years):
        self.pages = {"epss": EPSS, "cisa": KEV}
        self.pages.update({f"CVE-{y[1:]}.json": p for y, p in years.items()})
        self.asked = []

    def __call__(self, url):
        self.asked.append(url)
        for part, payload in self.pages.items():
            if part in url:
                if isinstance(payload, BaseException):
                    raise payload
                return payload
        raise RuntimeError("404 Not Found")

    def years_asked(self):
        return [int(u.rsplit("CVE-", 1)[1][:4]) for u in self.asked if "CVE-" in u]


@pytest.fixture
def cfg(tmp_path):
    c = Config(root=tmp_path)
    c.vuln_db_path = str(tmp_path / "state" / "vuln.sqlite")
    return c


def run_sync(cfg, web, **kw):
    return sync(cfg, fetch=web, log_fn=lambda _m: None, **kw)


def cve_ids(cfg):
    with open_db(cfg.vuln_db_path) as db:
        return sorted(r[0] for r in db._conn.execute("SELECT id FROM cve"))


def test_syncing_one_year_keeps_the_others(cfg):
    web = Web(y2023=year_feed(2023), y2024=year_feed(2024, 2))
    assert run_sync(cfg, web, nvd_years=[2023])["nvd"]["status"] == "ok"
    report = run_sync(cfg, web, nvd_years=[2024])
    assert report["nvd"]["count"] == 2 and report["nvd"]["years"] == [2024]
    assert report["coverage"]["years"] == {2023: 3, 2024: 2}
    with open_db(cfg.vuln_db_path) as db:
        assert db.meta()["nvd"]["record_count"] == 5            # the cache, not the sync
        assert len(db.cpe_rows("acme", "widget")) == 5


def test_resync_replaces_a_year_without_duplicates(cfg):
    run_sync(cfg, Web(y2023=year_feed(2023, end="2.0")), nvd_years=[2023])
    withdrawn = year_feed(2023, end="1.5")
    withdrawn["cve_items"][2]["vulnStatus"] = "Rejected"
    run_sync(cfg, Web(y2023=withdrawn), nvd_years=[2023])
    assert cve_ids(cfg) == ["CVE-2023-0001", "CVE-2023-0002"]   # the rejected one is gone
    with open_db(cfg.vuln_db_path) as db:
        assert [r["version_end"] for r in db.cpe_rows("acme", "widget")] == ["1.5", "1.5"]


@pytest.mark.parametrize("bad", [
    RuntimeError("connection reset"), b"<html>rate limited</html>", {"cve_items": []},
    json.dumps(year_feed(2023)).encode()[:-200],
    year_feed(2019)], ids=["download", "html", "empty", "truncated", "wrong-year"])
def test_a_bad_feed_keeps_that_years_old_data_and_is_reported(cfg, bad):
    run_sync(cfg, Web(y2023=year_feed(2023)), nvd_years=[2023])
    report = run_sync(cfg, Web(y2023=bad, y2024=year_feed(2024)), nvd_years=[2023, 2024])
    assert report["nvd"]["status"] == "partial"
    assert list(report["nvd"]["failed_years"]) == [2023] and "CVE-2023" in report["nvd"]["error"]
    assert report["coverage"]["years"] == {2023: 3, 2024: 3}
    assert report["coverage"]["failed_years"] == [2023]


def test_missing_only_fetches_what_is_not_there(cfg, monkeypatch):
    monkeypatch.setattr(vs, "FIRST_CVE_YEAR", 2022)
    monkeypatch.setattr(vs, "_this_year", lambda: 2025)
    first = Web(y2022=year_feed(2022), y2023=year_feed(2023), y2025=year_feed(2025))
    report = run_sync(cfg, first)
    assert first.years_asked() == [2025, 2024, 2023, 2022]      # newest first
    assert report["nvd"]["status"] == "partial"                 # 2024 was a 404
    second = Web(y2024=year_feed(2024))
    monkeypatch.setattr("core.vuln.db.FIRST_CVE_YEAR", 2022)
    monkeypatch.setattr("core.vuln.db.VulnDB._last_sync_year", lambda self: 2025)
    report = run_sync(cfg, second, only_missing=True)
    assert second.years_asked() == [2024] and report["nvd"]["status"] == "ok"
    assert report["coverage"]["complete"] is True


def test_interrupt_keeps_finished_feeds(cfg):
    web = Web(y2025=year_feed(2025), y2024=KeyboardInterrupt())
    report = run_sync(cfg, web, nvd_years=[2023, 2024, 2025])
    assert report["nvd"]["status"] == "interrupted" and "--missing" in report["nvd"]["error"]
    assert report["coverage"]["years"] == {2025: 3}
    assert [p.name for p in (cfg.root / "state").glob(".vuln-*")] == []


@pytest.fixture
def unhandled():
    """Signals nobody caught. A handler of the test's own stands in for the default one,
    so a sync that does not handle a signal fails the test instead of ending pytest."""
    seen = []
    before = {s: signal.signal(s, lambda n, _frame: seen.append(n))
              for s in (signal.SIGTERM, signal.SIGHUP)}
    yield seen
    for s, handler in before.items():
        signal.signal(s, handler)


class Stops(Web):
    """A download server during whose answer for ``year`` the process gets a signal."""

    def __init__(self, year, signum, **years):
        super().__init__(**years)
        self.year, self.signum = f"CVE-{year}", signum

    def __call__(self, url):
        if self.year in url:
            os.kill(os.getpid(), self.signum)
        return super().__call__(url)


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP], ids=["kill", "hangup"])
def test_a_stopped_sync_keeps_finished_feeds(cfg, unhandled, signum, monkeypatch):
    # `systemctl stop`, `timeout`, a dropped SSH session ... and impatience: a second
    # signal arrives while the finished feeds are being saved
    save = CacheBuilder._refresh_nvd_summary

    def slow_save(self):
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGINT)
        save(self)
    monkeypatch.setattr(CacheBuilder, "_refresh_nvd_summary", slow_save)
    before = signal.getsignal(signum)
    web = Stops(2024, signum, y2023=year_feed(2023), y2024=year_feed(2024), y2025=year_feed(2025))
    said = []
    report = sync(cfg, fetch=web, nvd_years=[2023, 2024, 2025], log_fn=said.append)
    assert unhandled == [] and web.years_asked() == [2025]
    assert report["nvd"]["status"] == "interrupted" and "saving" in said[-1]
    assert report["coverage"]["years"] == {2025: 3}             # and they are on disk
    assert signal.getsignal(signum) is before                   # handlers are put back
    monkeypatch.setattr(CacheBuilder, "_refresh_nvd_summary", save)
    rest = run_sync(cfg, Web(y2023=year_feed(2023), y2024=year_feed(2024)),
                    nvd_years=[2023, 2024], only_missing=True)
    assert rest["coverage"]["years"] == {2023: 3, 2024: 3, 2025: 3}


@pytest.mark.parametrize("another_thread", [False, True])
def test_a_stop_during_the_final_save_does_not_lose_the_sync(cfg, unhandled, monkeypatch,
                                                             another_thread):
    """The system may hand the signal to any thread of the process."""
    save, over = CacheBuilder._refresh_nvd_summary, threading.Event()
    handlers = [signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)]

    def slow_save(self):
        os.kill(os.getpid(), signal.SIGTERM)                    # the first and only signal
        time.sleep(0.05)
        save(self)
    monkeypatch.setattr(CacheBuilder, "_refresh_nvd_summary", slow_save)
    if another_thread:
        threading.Thread(target=over.wait, args=(30,), daemon=True).start()
    try:
        report = run_sync(cfg, Web(y2023=year_feed(2023), y2024=year_feed(2024)),
                          nvd_years=[2023, 2024])
    finally:
        over.set()
    assert report["coverage"]["years"] == {2023: 3, 2024: 3} and len(cve_ids(cfg)) == 6
    assert report["nvd"]["status"] == "interrupted"             # honoured, only later
    assert unhandled == [] and handlers == [
        signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)]
    assert [p.name for p in (cfg.root / "state").glob(".vuln-*")] == []


def test_a_hangup_ignored_by_nohup_stays_ignored(cfg, unhandled):
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    web = Stops(2024, signal.SIGHUP, y2023=year_feed(2023), y2024=year_feed(2024))
    assert run_sync(cfg, web, nvd_years=[2023, 2024])["nvd"]["status"] == "ok"
    assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN


def test_sync_runs_in_a_worker_thread_and_with_a_closed_terminal(cfg):
    def gone(_message):
        raise OSError(5, "Input/output error")
    reports = []
    worker = threading.Thread(target=lambda: reports.append(sync(
        cfg, fetch=Web(y2023=year_feed(2023)), nvd_years=[2023], log_fn=gone)))
    worker.start()
    worker.join(30)
    assert reports and reports[0]["nvd"]["status"] == "ok" and len(cve_ids(cfg)) == 3


def test_a_crash_leaves_the_cache_untouched_and_the_next_sync_cleans_up(cfg):
    run_sync(cfg, Web(y2023=year_feed(2023)), nvd_years=[2023])
    before = (cfg.root / "state" / "vuln.sqlite").read_bytes()
    with pytest.raises(MemoryError):
        with CacheBuilder(cfg.vuln_db_path) as cache:
            cache.load_nvd(year_feed(2024), year=2024)
            raise MemoryError
    assert (cfg.root / "state" / "vuln.sqlite").read_bytes() == before
    orphan = cfg.root / "state" / ".vuln-dead.sqlite"           # what a power cut leaves
    orphan.write_bytes(b"x")
    run_sync(cfg, Web(y2024=year_feed(2024)), nvd_years=[2024])
    assert not orphan.exists() and len(cve_ids(cfg)) == 6


def test_two_syncs_cannot_run_at_once(cfg):
    with CacheBuilder(cfg.vuln_db_path):
        report = run_sync(cfg, Web(y2023=year_feed(2023)), nvd_years=[2023])
    assert report["nvd"]["status"] == "busy" and report["coverage"] == {}
    assert run_sync(cfg, Web(y2023=year_feed(2023)), nvd_years=[2023])["nvd"]["status"] == "ok"


def test_nothing_downloaded_changes_nothing(cfg):
    report = run_sync(cfg, lambda _url: (_ for _ in ()).throw(RuntimeError("no route")),
                      nvd_years=[2023, 2024])
    assert {report[s]["status"] for s in ("nvd", "epss", "kev")} == {"download-failed"}
    assert open_db(cfg.vuln_db_path) is None


def test_an_empty_or_cut_short_catalogue_is_refused(cfg):
    rows = "".join(f"CVE-2023-{i:05d},0.1,0.2\n" for i in range(2000))
    head = "#score_date:2026-12-19\ncve,epss,percentile\n"
    path = cfg.vuln_db_path
    assert build_cache(path, epss=head + rows, kev=KEV)["epss"]["count"] == 2000
    report = build_cache(path, epss=head + rows[:5000], kev={"vulnerabilities": []})
    assert report["epss"]["status"] == report["kev"]["status"] == "failed"
    assert "cut short" in report["epss"]["error"]
    with open_db(path) as db:
        assert db.count("epss") == 2000 and db.count("kev") == 2


def test_unreadable_cache_is_rebuilt(cfg):
    path = cfg.root / "state" / "vuln.sqlite"
    path.parent.mkdir()
    path.write_bytes(b"this is not a database, but it is long enough to be read as one" * 40)
    assert run_sync(cfg, Web(y2023=year_feed(2023)), nvd_years=[2023])["nvd"]["status"] == "ok"
    assert len(cve_ids(cfg)) == 3


# --------------------------------------------------------------------------- #
# what the cache covers
# --------------------------------------------------------------------------- #
def test_nvd_date_is_that_of_the_oldest_year(cfg):
    run_sync(cfg, Web(y2023=year_feed(2023, date="2026-03-01")), nvd_years=[2023])
    run_sync(cfg, Web(y2024=year_feed(2024, date="2026-12-19")), nvd_years=[2024])
    with open_db(cfg.vuln_db_path) as db:
        assert db.data_dates()["nvd"] == "2026-03-01"
        assert db.data_dates()["epss"] == "2026-12-19"


def test_kev_without_a_cve_record_is_reported(cfg):
    report = run_sync(cfg, Web(y2023=year_feed(2023)), nvd_years=[2023])
    cov = report["coverage"]
    assert cov["kev_total"] == 2 and cov["kev_missing"] == ["CVE-2024-0001"]
    assert any("known-exploited" in r for r in cov["reasons"])
    report = run_sync(cfg, Web(y2024=year_feed(2024)), nvd_years=[2024])
    assert report["coverage"]["kev_missing"] == []


def test_a_year_with_far_fewer_records_than_epss_lists_is_thin(cfg):
    web = Web(y2023=year_feed(2023, n=3))
    web.pages["epss"] = "#score_date:2026-12-19\ncve,epss,percentile\n" + "".join(
        f"CVE-2023-{i:04d},0.1,0.2\n" for i in range(1, 11))
    cov = run_sync(cfg, web, nvd_years=[2023])["coverage"]
    assert cov["thin_years"] == [2023] and any("partly loaded" in r for r in cov["reasons"])
    web.pages["CVE-2023.json"] = year_feed(2023, n=10)
    assert run_sync(cfg, web, nvd_years=[2023])["coverage"]["thin_years"] == []


def old_cache(path):
    """A cache as the previous version wrote it: one CVE year, no coverage table."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE cve (id TEXT PRIMARY KEY, cvss_version TEXT, cvss_base REAL,
                          cvss_severity TEXT, description TEXT);
        CREATE TABLE cpe_match (cve TEXT, vendor TEXT, product TEXT, version_start TEXT,
                          vs_incl INTEGER, version_end TEXT, ve_incl INTEGER,
                          exact_version TEXT);
        CREATE INDEX idx_cpe_product ON cpe_match(product);
        CREATE TABLE epss (cve TEXT PRIMARY KEY, epss REAL, percentile REAL, date TEXT);
        CREATE TABLE kev (cve TEXT PRIMARY KEY, date_added TEXT, ransomware INTEGER);
        CREATE TABLE meta (source TEXT PRIMARY KEY, fetched_at TEXT, record_count INTEGER,
                          data_date TEXT);
        INSERT INTO cve VALUES('CVE-2003-0001', '2.0', 7.5, 'high', 'old');
        INSERT INTO cpe_match VALUES('CVE-2003-0001', 'openbsd', 'openssh', '', 0,
                                     '3.7', 1, '');
        INSERT INTO kev VALUES('CVE-2021-0001', '2021-11-03', 0);
        INSERT INTO meta VALUES('nvd', '2026-12-05T12:27:51Z', 1, '2026-12-05');
    """)
    conn.commit()
    conn.close()


def test_a_cache_from_before_this_version_still_works_and_is_seen_as_incomplete(cfg):
    path = cfg.root / "state" / "vuln.sqlite"
    old_cache(path)
    with open_db(path) as db:                                   # read-only, not migrated
        assert set(found(db, product="OpenSSH", version="3.6.1p2")) == {"CVE-2003-0001"}
        cov = db.coverage()
    assert cov["complete"] is False and cov["years"] == {2003: 1}
    assert cov["missing_years"] == [2002] + list(range(2004, 2027))
    assert "2002, 2004-2026" in cov["reasons"][0] and "only 2003" in cov["reasons"][0]
    assert cov["kev_missing"] == ["CVE-2021-0001"]
    # a sync upgrades it in place: the old year stays, with its own date
    run_sync(cfg, Web(y2024=year_feed(2024)), nvd_years=[2024])
    with open_db(path) as db:
        assert db.coverage()["years"] == {2003: 1, 2024: 3}
        assert db.data_dates()["nvd"] == "2026-12-05"
        assert set(found(db, product="OpenSSH", version="3.6.1p2")) == {"CVE-2003-0001"}


def test_year_ranges():
    assert year_ranges([2006, 2002, 2004, 2005]) == "2002, 2004-2006"
    assert year_ranges([]) == ""


# --------------------------------------------------------------------------- #
# the command
# --------------------------------------------------------------------------- #
def test_vuln_sync_command_says_what_the_cache_holds(cfg, monkeypatch, capsys):
    from core import cli
    web = Web(y2023=year_feed(2023), y2024=year_feed(2024))
    seen = {}

    def fake_sync(config, **kw):
        seen.update(kw)
        kw["log_fn"] = lambda _m: None
        return sync(config, fetch=web, **kw)
    monkeypatch.setattr(vs, "sync", fake_sync)
    monkeypatch.setattr(cli.Config, "from_env", classmethod(lambda cls: cfg))
    args = cli.build_parser().parse_args(["vuln-sync", "--year", "2023", "2024"])
    assert args.func(args) == 0                                 # what was asked for worked
    out = capsys.readouterr().out
    assert seen["nvd_years"] == [2023, 2024] and seen["only_missing"] is False
    assert "6 CVEs, years 2023-2024" in out and "2 of 2 have a CVE record" in out
    assert "INCOMPLETE" in out and "2002-2022" in out and "--missing" in out
    web.pages["CVE-2023.json"] = RuntimeError("timed out")
    assert args.func(args) == 1                                 # a failed year is an error
    assert "partial" in capsys.readouterr().out


def test_an_interrupted_command_says_what_it_kept_and_then_really_stops(cfg, monkeypatch, capsys):
    from core import cli
    web = Web(y2025=year_feed(2025), y2024=KeyboardInterrupt())
    monkeypatch.setattr(vs, "sync", lambda config, **kw: sync(config, fetch=web, **kw))
    monkeypatch.setattr(cli.Config, "from_env", classmethod(lambda cls: cfg))
    args = cli.build_parser().parse_args(["vuln-sync", "--year", "2024", "2025"])
    with pytest.raises(KeyboardInterrupt):                      # `feeds --update` must not go on
        args.func(args)
    out = capsys.readouterr().out
    assert "nvd: interrupted" in out and "3 CVEs, years 2025" in out and "--missing" in out


def test_coverage_helper_without_a_cache(tmp_path):
    assert vs.cache_coverage(SimpleNamespace(root=tmp_path, vuln_db_path="none.sqlite")) == {}
