"""blue.vuln_match: offline CVE matching, bounding (cap + rollup), the single
no-DB info finding, provable no-network, and in-run dedup. Fixture cache only."""
from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from core.vuln.sync import build_cache
from plugins.blue import vuln_match as vm_mod
from plugins.blue.vuln_match import VulnMatch

NVD = {"vulnerabilities": [
    {"cve": {"id": "CVE-KEV-1", "descriptions": [{"lang": "en", "value": "kev bug"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 7.5,
                                                         "baseSeverity": "HIGH"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
    {"cve": {"id": "CVE-HIEPSS", "descriptions": [{"lang": "en", "value": "hot"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 5.0,
                                                         "baseSeverity": "MEDIUM"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
    {"cve": {"id": "CVE-LOW", "descriptions": [{"lang": "en", "value": "meh"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 3.0,
                                                         "baseSeverity": "LOW"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
]}
EPSS = ("#score_date:2026-11-30\ncve,epss,percentile\n"
        "CVE-KEV-1,0.05000,0.40000\nCVE-HIEPSS,0.80000,0.99000\nCVE-LOW,0.00100,0.10000\n")
KEV = {"dateReleased": "2026-11-30", "vulnerabilities": [
    {"cveID": "CVE-KEV-1", "dateAdded": "2021-11-05",
     "knownRansomwareCampaignUse": "Known"}]}


def _cache(tmp_path):
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=NVD, epss=EPSS, kev=KEV, now="2026-12-01T00:00:00Z")
    return dbp


def _ctx(tmp_path, cfg, *, assets=(), target="10.0.0.5", trigger=None, kb=True):
    run = RunResult(run_id="r1", workflow="vuln_audit", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    for a in assets:
        store.add_asset(**a)
    run_kb = None
    kbobj = None
    if kb:
        kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
        run_kb = RunKB(kbobj, "r1")
    ctx = SimpleNamespace(target=target, workflow="vuln_audit", config=cfg, store=store,
                          kb=run_kb, trigger=trigger, log=logging.getLogger("t.vuln"))
    return ctx, store, kbobj


def _cfg(tmp_path, dbp, **over):
    cfg = Config(root=tmp_path)
    cfg.vuln_db_path = str(dbp)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


HTTP_ASSET = {"ip": "10.0.0.5", "alive": True, "open_ports": [443],
              "ports": [{"port": 443, "proto": "tcp", "service": "http",
                         "product": "Apache httpd", "version": "2.4.49",
                         "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}


def test_registered_manifest():
    assert "blue.vuln_match" in registry.discover()
    m = registry.discover()["blue.vuln_match"].manifest
    assert m.consumes == ["service"] and m.produces == ["vuln"]
    assert m.offensive is False and not m.requires_hw


def test_missing_db_single_info_finding(tmp_path):
    cfg = _cfg(tmp_path, tmp_path / "absent.sqlite")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    VulnMatch().run(ctx)                         # invoked twice -> still ONE finding
    nodb = [f for f in store.findings() if f.title == "No local vulnerability database"]
    assert len(nodb) == 1 and "vuln-sync" in nodb[0].detail
    kb.close()


NOVER_ASSET = {"ip": "10.0.0.6", "alive": True, "open_ports": [22],
               "ports": [{"port": 22, "proto": "tcp", "service": "ssh",
                          "product": "", "version": "", "cpe": ""}]}


def test_no_version_services_emit_one_visibility_finding(tmp_path):
    # Services with no version/CPE (recon ran without -sV): instead of a silent
    # empty result, emit ONE info finding explaining the gap.
    cfg = _cfg(tmp_path, _cache(tmp_path))
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[NOVER_ASSET])
    VulnMatch().run(ctx)
    note = [f for f in store.findings()
            if f.title == "CVE matching had no service versions to work with"]
    assert len(note) == 1 and "no-version" in note[0].tags
    assert "-sV" in note[0].detail
    assert not [f for f in store.findings() if f.type == "vuln"]
    kb.close()


def test_matched_services_suppress_the_no_version_note(tmp_path):
    # When at least one service matches, the no-version note is NOT emitted.
    cfg = _cfg(tmp_path, _cache(tmp_path))
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET, NOVER_ASSET])
    VulnMatch().run(ctx)
    assert [f for f in store.findings() if f.type == "vuln"]
    assert not [f for f in store.findings()
                if f.title == "CVE matching had no service versions to work with"]
    kb.close()


def test_matches_and_enriches_with_cvss_epss_kev(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    vulns = [f for f in store.findings() if f.type == "vuln"]
    assert {t for f in vulns for t in f.tags if t.startswith("cve:")}
    kev = [f for f in vulns if "kev" in f.tags]
    assert kev and kev[0].title.startswith("CVE-KEV-1 [KEV]")
    assert "vuln data as of" in kev[0].evidence and "NVD 2026-12-01" in kev[0].evidence
    # vuln facts written for dedup
    assert kb.get_facts("r1", "vuln") if False else RunKB(kb, "r1").get_facts("vuln")
    kb.close()


def test_prioritization_order_kev_first(tmp_path):
    # thresholds at 0 so all three surface individually and we can read the order
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high",
               vuln_epss_threshold=0.0, vuln_cvss_threshold=0.0,
               vuln_max_findings_per_service=10)
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    ranks = {}
    for f in store.findings():
        if f.type != "vuln":
            continue
        cve = next((t.split(":", 1)[1] for t in f.tags if t.startswith("cve:")), "")
        rank = next((int(t.split(":", 1)[1]) for t in f.tags if t.startswith("rank:")), 0)
        ranks[cve] = rank
    # KEV-1 (kev) ranks above HIEPSS (epss .8) above LOW
    assert ranks["CVE-KEV-1"] < ranks["CVE-HIEPSS"] < ranks["CVE-LOW"]
    kb.close()


def test_per_service_cap_and_rollup(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high",
               vuln_max_findings_per_service=1, vuln_epss_threshold=0.0,
               vuln_cvss_threshold=0.0)   # everything surfaces -> cap forces rollup
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    individual = [f for f in store.findings() if f.type == "vuln"]
    rollup = [f for f in store.findings() if f.type == "vuln_rollup"]
    assert len(individual) == 1                  # capped
    # two that pass the thresholds were cut: calling them "lower-priority" would hide that
    assert [f.title for f in rollup] == [
        "2 more CVE(s), 2 of them above the reporting thresholds — Apache httpd (443/tcp)"]
    assert "count:2" in rollup[0].tags
    assert "per-service cap of 1" in rollup[0].detail          # core.baseline reads it
    assert "CVE-HIEPSS (5.0), CVE-LOW (3.0)" in rollup[0].detail
    kb.close()


def test_rollup_of_minor_cves_names_them(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    rollup, = [f for f in store.findings() if f.type == "vuln_rollup"]
    assert rollup.title == "1 additional lower-priority CVE(s) — Apache httpd (443/tcp)"
    assert "CVE-LOW (3.0)" in rollup.detail
    assert not any(t.startswith("cve:") for t in rollup.tags)
    kb.close()


def test_a_client_cve_is_low_and_never_takes_the_place_of_a_server_one(tmp_path):
    feed = _feed(("CVE-2024-0001", "openbsd", "openssh", "9.8"),
                 ("CVE-2024-0002", "openbsd", "openssh", "9.8"))
    feed["cve_items"][0]["descriptions"][0]["value"] = "ssh in OpenSSH before 9.8 has a flaw."
    port = {**SSH_PORT, "version": "9.2", "cpe": "cpe:/a:openbsd:openssh:9.2", "cpes": []}
    ctx, store, kb = _run(tmp_path, port, feed)
    ctx.config.vuln_max_findings_per_service = 1
    VulnMatch().run(ctx)
    vuln, rollup = [f for f in store.findings() if f.type.startswith("vuln")]
    assert "cve:CVE-2024-0002" in vuln.tags and vuln.severity == "high"
    assert rollup.title == "1 additional lower-priority CVE(s) — OpenSSH (22/tcp)"
    assert ", client only)" in rollup.detail             # why a high score is minor here
    ctx, store, kb2 = _ctx(tmp_path, _cfg(tmp_path, tmp_path / "vuln.sqlite"), assets=[
        {"ip": "10.0.0.5", "open_ports": [22], "ports": [port]}])
    VulnMatch().run(ctx)
    client = next(f for f in store.findings() if "cve:CVE-2024-0001" in f.tags)
    assert client.severity == "low" and "client-only" in client.tags
    assert "not the service on this port" in client.detail
    kb.close()
    kb2.close()


def test_in_run_dedup_same_host_port(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])
    VulnMatch().run(ctx)
    n1 = len([f for f in store.findings() if f.type == "vuln"])
    VulnMatch().run(ctx)                          # second pass: host:port already matched
    n2 = len([f for f in store.findings() if f.type == "vuln"])
    assert n1 > 0 and n2 == n1                    # no duplicates
    kb.close()


def test_triggered_filters_to_host_port(tmp_path):
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    two_ports = dict(HTTP_ASSET)
    two_ports = {"ip": "10.0.0.5", "alive": True, "open_ports": [443, 22],
                 "ports": [HTTP_ASSET["ports"][0],
                           {"port": 22, "proto": "tcp", "service": "ssh",
                            "product": "OpenSSH", "version": "9.2"}]}
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[two_ports],
                          trigger={"port": 443, "options": {}, "depth": 1})
    VulnMatch().run(ctx)
    # only the 443 service was matched (22 has no matching CVE anyway, but assert
    # the matcher only looked at 443 by checking every finding's port tag)
    for f in store.findings():
        if f.type == "vuln":
            assert "port:443" in f.tags
    kb.close()


def test_no_network_access(tmp_path, monkeypatch):
    """Structural offline guarantee: poison socket so ANY network use raises."""
    import socket
    cfg = _cfg(tmp_path, _cache(tmp_path), vuln_min_confidence="high")
    ctx, store, kb = _ctx(tmp_path, cfg, assets=[HTTP_ASSET])

    def _boom(*a, **k):
        raise AssertionError("vuln_match attempted network I/O")
    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    VulnMatch().run(ctx)                          # must complete with no socket use
    assert [f for f in store.findings() if f.type == "vuln"]
    kb.close()


# --- v5: which product is matched, and explaining an empty result ----------
def _feed(*cves):
    """(cve id, vendor, product, versionEndExcluding[, part]) -> NVD payload."""
    return {"cve_items": [
        {"id": c[0], "descriptions": [{"lang": "en", "value": "synthetic"}],
         "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1", "baseScore": 8.1,
                                                     "baseSeverity": "HIGH"}}]},
         "configurations": [{"nodes": [{"cpeMatch": [
             {"vulnerable": True, "versionEndExcluding": c[3],
              "criteria": f"cpe:2.3:{c[4] if len(c) > 4 else 'a'}:{c[1]}:{c[2]}:"
                          "*:*:*:*:*:*:*:*"}]}]}]}
        for c in cves]}


SSH_FEED = _feed(("CVE-2024-0001", "openbsd", "openssh", "9.8"),
                 ("CVE-2024-0002", "linux", "linux_kernel", "99", "o"))


def _run(tmp_path, port, feed=SSH_FEED, **kw):
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=feed, now="2026-12-01T00:00:00Z")
    asset = {"ip": "10.0.0.5", "alive": True, "open_ports": [port["port"]], "ports": [port]}
    ctx, store, kb = _ctx(tmp_path, _cfg(tmp_path, dbp), assets=[asset], **kw)
    return ctx, store, kb


SSH_PORT = {"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH",
            "version": "9.2p1 Debian 2+deb12u3", "extrainfo": "protocol 2.0",
            "cpe": "cpe:/a:openbsd:openssh:9.2p1",
            "cpes": ["cpe:/a:openbsd:openssh:9.2p1", "cpe:/o:linux:linux_kernel"]}


def test_application_cpe_matched_and_distro_package_not_overstated(tmp_path):
    ctx, store, kb = _run(tmp_path, SSH_PORT)
    VulnMatch().run(ctx)
    vulns = [f for f in store.findings() if f.type == "vuln"]
    assert [f.title for f in vulns] == ["CVE-2024-0001 — OpenSSH (22/tcp)"]   # no kernel CVE
    f = vulns[0]
    assert f.detail.startswith("Potential match to verify (confidence medium)")
    assert "Debian package" in f.detail and "already be patched" in f.detail
    assert "confirmed" not in f.detail.lower()
    assert "backport-possible" in f.tags and "conf:medium" in f.tags
    fact = RunKB(kb, "r1").get_facts("vuln")[0]
    assert fact.attributes["backport_possible"] == "Debian"
    kb.close()


def test_component_is_named_in_the_title(tmp_path):
    port = {"port": 443, "proto": "tcp", "service": "https", "product": "Apache httpd",
            "version": "2.4.62", "cpe": "cpe:/a:apache:http_server:2.4.62",
            "cpes": ["cpe:/a:apache:http_server:2.4.62", "cpe:/a:openssl:openssl:1.0.1f"]}
    ctx, store, kb = _run(tmp_path, port, _feed(("CVE-2014-0160", "openssl", "openssl", "1.0.1g")))
    VulnMatch().run(ctx)
    assert [f.title for f in store.findings() if f.type == "vuln"] == [
        "CVE-2014-0160 — openssl 1.0.1f on Apache httpd (443/tcp)"]
    kb.close()


def test_incomplete_cache_is_said_once_instead_of_a_silent_empty_result(tmp_path):
    ctx, store, kb = _run(tmp_path, SSH_PORT, _feed(("CVE-2003-0001", "openbsd", "openssh", "3.7")),
                          target="10.0.0.0/24")
    for trigger in ({"port": 22}, {"port": 22}, None):          # triggered twice, then planned
        ctx.trigger, ctx.target = trigger, "10.0.0.5" if trigger else "10.0.0.0/24"
        VulnMatch().run(ctx)
    assert [f.title for f in store.findings()] == ["CVE data is incomplete"]
    f = store.findings()[0]
    assert f.type == "module_status" and f.severity == "info" and f.target == "10.0.0.0/24"
    assert "2002, 2004-2026" in f.detail and "sentinel vuln-sync" in f.detail
    note = store.annotation("vuln_data")
    assert note["complete"] is False and note["years"] == "2003"
    assert note["services_without_match"] == 1 and note["services_matched"] == 0
    kb.close()


def test_complete_cache_without_a_match_adds_no_finding(tmp_path, monkeypatch):
    monkeypatch.setattr("core.vuln.db.FIRST_CVE_YEAR", 2024)
    monkeypatch.setattr("core.vuln.db.VulnDB._last_sync_year", lambda self: 2024)
    port = {**SSH_PORT, "version": "9.9p2", "cpe": "cpe:/a:openbsd:openssh:9.9p2", "cpes": []}
    ctx, store, kb = _run(tmp_path, port)
    VulnMatch().run(ctx)
    assert store.findings() == []                               # checked, nothing known
    note = store.annotation("vuln_data")
    assert note["complete"] is True and note["services_without_match"] == 1
    kb.close()


def test_os_cpe_alone_counts_as_no_version(tmp_path):
    port = {"port": 135, "proto": "tcp", "service": "msrpc",
            "product": "Microsoft Windows RPC", "cpe": "cpe:/o:microsoft:windows"}
    ctx, store, kb = _run(tmp_path, port, trigger={"port": 135})
    VulnMatch().run(ctx)
    assert store.findings() == []                               # not repeated per trigger
    ctx.trigger = None
    VulnMatch().run(ctx)
    VulnMatch().run(ctx)
    assert [f.title for f in store.findings()] == [
        "CVE matching had no service versions to work with"]
    kb.close()


def test_one_failing_service_does_not_stop_the_others(tmp_path, monkeypatch):
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=SSH_FEED, now="2026-12-01T00:00:00Z")
    ports = [{**SSH_PORT, "port": 2222, "product": "boom"}, SSH_PORT]
    ctx, store, kb = _ctx(tmp_path, _cfg(tmp_path, dbp), assets=[
        {"ip": "10.0.0.5", "open_ports": [22, 2222], "ports": ports}])
    real = vm_mod.check_service

    def flaky(db, **kw):
        if kw["product"] == "boom":
            raise RuntimeError("odd service")
        return real(db, **kw)
    monkeypatch.setattr(vm_mod, "check_service", flaky)
    VulnMatch().run(ctx)
    assert [f.title for f in store.findings() if f.type == "vuln"] == [
        "CVE-2024-0001 — OpenSSH (22/tcp)"]
    note = store.annotation("vuln_data")                        # and it is not called clean
    assert (note["services_without_match"], note["services_inconclusive"]) == (0, 1)
    kb.close()


@pytest.fixture
def complete_cache(monkeypatch):
    """The one CVE year in the test feeds counts as all there is."""
    monkeypatch.setattr("core.vuln.db.FIRST_CVE_YEAR", 2024)
    monkeypatch.setattr("core.vuln.db.VulnDB._last_sync_year", lambda self: 2024)


def test_a_version_too_short_to_tell_is_not_reported_as_clean(tmp_path, complete_cache):
    # nmap knows some Samba servers only as "4": nothing can be compared with that
    port = {"port": 445, "proto": "tcp", "service": "netbios-ssn", "product": "Samba smbd",
            "version": "4", "cpe": "cpe:/a:samba:samba:4"}
    feed = _feed(("CVE-2024-0003", "samba", "samba", "4.6.4"),
                 ("CVE-2024-0004", "samba", "samba", "4.19.1"),
                 ("CVE-2024-0005", "samba", "samba", "3.6.4"))
    ctx, store, kb = _run(tmp_path, port, feed, target="10.0.0.0/24")
    build_cache(tmp_path / "vuln.sqlite", now="2026-12-01T00:00:00Z", kev={
        "vulnerabilities": [{"cveID": "CVE-2024-0004", "dateAdded": "2024-02-01"}]})
    for trigger in ({"port": 445}, None):                       # triggered, then planned
        ctx.trigger, ctx.target = trigger, "10.0.0.5" if trigger else "10.0.0.0/24"
        VulnMatch().run(ctx)
    note = store.annotation("vuln_data")
    assert note["complete"] is True
    assert (note["services_matched"], note["services_without_match"],
            note["services_without_version"], note["services_inconclusive"]) == (0, 0, 1, 1)
    assert note["not_matched"] == ["10.0.0.5:445/tcp"]
    assert [(f.type, f.title) for f in store.findings()] == [
        ("module_status", "2 CVE(s) could not be decided — Samba smbd 4 (445/tcp)")]
    f = store.findings()[0]
    assert f.target == "10.0.0.5" and f.severity == "info"
    assert "neither reported nor ruled out" in f.detail and "1 of them known" in f.detail
    assert "undecided: CVE-2024-0004 [KEV], CVE-2024-0003;" in f.evidence    # worst first
    assert "exact version on the host" in f.detail
    kb.close()


def test_cves_left_open_are_named_beside_those_that_match(tmp_path, complete_cache):
    port = {"port": 80, "proto": "tcp", "service": "http", "product": "Apache httpd",
            "version": "2.4", "cpe": "cpe:/a:apache:http_server:2.4"}
    ctx, store, kb = _run(tmp_path, port, _feed(
        ("CVE-2024-0006", "apache", "http_server", "2.4.52"),
        ("CVE-2024-0007", "apache", "http_server", "2.6.0")))
    VulnMatch().run(ctx)
    assert [f.title for f in store.findings()] == [
        "CVE-2024-0007 — Apache httpd (80/tcp)",
        "1 CVE(s) could not be decided — Apache httpd 2.4 (80/tcp)"]
    note = store.annotation("vuln_data")
    assert note["services_matched"] == 1 and note["services_inconclusive"] == 0
    kb.close()


def test_the_undecided_note_names_the_right_software(tmp_path, complete_cache):
    # the short version is the component's, not the web server's
    port = {"port": 443, "proto": "tcp", "service": "https", "product": "Apache httpd",
            "version": "2.4.62", "cpe": "cpe:/a:apache:http_server:2.4.62",
            "cpes": ["cpe:/a:apache:http_server:2.4.62", "cpe:/a:openssl:openssl:3.0"]}
    ctx, store, kb = _run(tmp_path, port, _feed(("CVE-2024-0013", "openssl", "openssl", "3.0.7")))
    # and an exact version that a range cannot be compared with needs other advice
    store.add_asset("10.0.0.6", ports=[{"port": 25, "proto": "tcp", "product": "widget",
                                        "version": "7.0-sp1"}])
    build_cache(tmp_path / "vuln.sqlite", now="2026-12-01T00:00:00Z",
                nvd=_feed(("CVE-2024-0014", "acme", "widget", "7.0-hf2")))
    VulnMatch().run(ctx)
    first, second = store.findings()
    assert first.title == "1 CVE(s) could not be decided — openssl 3.0 on Apache httpd (443/tcp)"
    assert "Only version 3.0 is revealed" in first.detail
    assert second.title == "1 CVE(s) could not be decided — widget 7.0-sp1 (25/tcp)"
    assert "cannot be compared with" in second.detail and "by hand" in second.detail
    kb.close()


def test_product_under_a_new_vendor_is_found_and_says_so(tmp_path, complete_cache):
    port = {"port": 9200, "proto": "tcp", "service": "http", "product": "Elasticsearch REST API",
            "version": "7.12.0", "cpe": "cpe:/a:elasticsearch:elasticsearch:7.12.0"}
    ctx, store, kb = _run(tmp_path, port, _feed(
        ("CVE-2024-0008", "elasticsearch", "elasticsearch", "1.2.0"),
        ("CVE-2024-0009", "elastic", "elasticsearch", "7.13.4")))
    VulnMatch().run(ctx)
    f, = store.findings()
    assert f.title == "CVE-2024-0009 — Elasticsearch REST API (9200/tcp)"
    assert "conf:medium" in f.tags and "lists it as elastic:elasticsearch" in f.detail
    kb.close()


def test_tcp_and_udp_on_one_port_are_two_services(tmp_path, complete_cache):
    dns = {"port": 53, "proto": "tcp", "service": "domain", "product": "dnsmasq",
           "version": "2.80", "cpe": "cpe:/a:thekelleys:dnsmasq:2.80"}
    feed = _feed(("CVE-2024-0011", "thekelleys", "dnsmasq", "2.83"),
                 ("CVE-2024-0012", "acme", "widget", "9.0"))
    ctx, store, kb = _run(tmp_path, dns, feed)
    # the same server on UDP is not reported twice, other software there is not skipped
    store.add_asset("10.0.0.5", ports=[{**dns, "proto": "udp"}])
    store.add_asset("10.0.0.6", ports=[dns, {"port": 53, "proto": "udp", "product": "widget",
                                             "version": "8.1.2"}])
    for _ in range(2):
        VulnMatch().run(ctx)
    assert [(f.target, f.title) for f in store.findings()] == [
        ("10.0.0.5", "CVE-2024-0011 — dnsmasq (53/tcp)"),
        ("10.0.0.6", "CVE-2024-0011 — dnsmasq (53/tcp)"),
        ("10.0.0.6", "CVE-2024-0012 — widget (53/udp)")]
    assert store.annotation("vuln_data")["services_matched"] == 4
    kb.close()
