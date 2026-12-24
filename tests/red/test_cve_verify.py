"""red.cve_verify (E5): nuclei verification flips a candidate to confirmed, the
offline searchsploit lookup adds a public-exploit signal, tools-absent is silent,
scope-lock holds, and the shipped rules fire. Tool layers mocked — no network."""
from __future__ import annotations

import json
import logging
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from core import projectdiscovery as cv_tools
from core import correlate, registry
from core.baseline import RunRecord
from core.config import Config
from core.enrichment import options_for_profile, resolve_options
from core.kb import Fact, KnowledgeBase, RunKB, make_key
from core.schema import RunResult
from core.store import Store
from core.triggers import TriggerEngine, load_rules
from plugins.red import cve_verify as cv
from plugins.red.cve_verify import CveVerify

REPO = Path(__file__).resolve().parents[2]


def _ctx(tmp_path, cfg, *, target="10.77.1.0/24", trigger=None):
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=None, log=logging.getLogger("t.cv"))
    return ctx, store


def _seed_vuln(ctx, host="10.77.1.7", port=443, cve="CVE-2021-1234", **more):
    ctx.kb.add_fact("vuln", {"host": host, "port": port, "cve": cve,
                             "confidence": "high", "kev": False, **more},
                    source_module="blue.vuln_match")


@pytest.fixture(autouse=True)
def _on_a_cable(monkeypatch):
    monkeypatch.setattr("core.hostdisc.route_is_wireless", lambda host: False)


# a step that tests the flaw itself: ask for a file no server should hand out
EXPLOIT = {"method": "GET", "path": ["{{BaseURL}}/x?f=../../etc/passwd"],
           "matchers": [{"type": "regex", "regex": ["root:.*:0:0:"]}]}


def _template(root, name, *, tags="web", folder="http/cves", **sections):
    """Write a synthetic nuclei template file into the run's template cache.
    ``sections`` are its top-level blocks; without any it has one exploit step."""
    doc = {"id": name, "info": {"name": "synthetic", "severity": "high",
                                "tags": f"cve,{tags}"},
           **(sections or {"http": [EXPLOIT]})}
    path = root / "data" / "state" / "nuclei-templates" / folder / f"{name}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _nuclei(monkeypatch, matches=(), rc=0):
    """nuclei is installed and answers with `matches` = {template id: matched-at}."""
    calls = []

    def run(args, *, timeout, should_stop=None):
        calls.append(args)
        return rc, "\n".join(json.dumps(
            {"template-id": t, "info": {"severity": "high"}, "matched-at": at})
            for t, at in dict(matches).items())
    monkeypatch.setattr(cv, "find_tool", lambda config, tool: ("/usr/bin/nuclei", ""))
    monkeypatch.setattr(cv, "run_tool", run)
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [])
    return calls


def _no_nuclei(monkeypatch):
    monkeypatch.setattr(cv, "find_tool", lambda config, tool: ("", f"{tool} not installed"))


def _summary(store):
    found = [f for f in store.findings() if "verification-summary" in f.tags]
    assert len(found) <= 1
    return found[0] if found else None


def test_verify_flips_to_confirmed(tmp_path, monkeypatch):
    # v5: only a CVE that HAS a template is run, so the test provides one
    _template(tmp_path, "CVE-2021-1234")
    _nuclei(monkeypatch, {"CVE-2021-1234": "https://10.77.1.7:443/x"})
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert any(f.type == "vuln_confirmed" and "CONFIRMED" in f.title for f in store.findings())
    # KB vuln fact upgraded: verified=true + higher confidence
    vf = [f for f in ctx.kb.get_facts("vuln") if f.attributes.get("verified")]
    assert vf and vf[0].confidence >= 0.95


def test_verify_no_match_no_finding(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-1234")
    calls = _nuclei(monkeypatch)                                      # no match
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert len(calls) == 1
    assert not any(f.type == "vuln_confirmed" for f in store.findings())
    s = _summary(store)
    assert s.type == "module_status" and s.severity == "info"
    assert "none of the 1 tested CVE candidate(s) was confirmed" in s.title
    assert "still a potential match" in s.detail
    assert store.annotation("cve_verify")["status"] == "none-confirmed"


def _report_vuln(store, cve="CVE-2021-1234", port=443, severity="medium", tags=(), **more):
    return store.add_finding(**{
        "module": "blue.vuln_match", "type": "vuln", "severity": severity,
        "target": "10.77.1.7", "title": f"{cve} — httpd ({port}/tcp)", "detail": "Potential match.",
        "tags": ["vuln", f"cve:{cve}", f"port:{port}", *tags], **more})


def test_a_negative_check_is_noted_in_the_cve_finding(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-1234")
    _nuclei(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    tested = _report_vuln(store)
    others = [_report_vuln(store, port=8443), _report_vuln(store, cve="CVE-2021-5678"),
              _report_vuln(store, tags=["nuclei"], title="proved by another template")]
    for _ in range(2):
        CveVerify().run(ctx)
    assert tested.tags.count("tested-negative") == 1
    assert tested.detail == "Potential match. A CVE-specific check ran against this port and " \
                            "did not confirm it."
    assert tested.severity == "medium"                                # not cleared
    assert not any("tested-negative" in f.tags or "did not confirm" in f.detail for f in others)


def test_a_confirmed_check_takes_the_doubts_off_the_version_match(tmp_path, monkeypatch):
    # the KEV rules leave doubtful matches out: a proven one must be in
    _template(tmp_path, "CVE-2021-1234")
    _nuclei(monkeypatch, {"CVE-2021-1234": "https://10.77.1.7:443/x"})
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    doubts = ["kev", "conditional", "backport-possible"]
    proven, other = _report_vuln(store, tags=doubts), _report_vuln(store, port=8443, tags=doubts)
    CveVerify().run(ctx)
    assert proven.tags == ["vuln", "cve:CVE-2021-1234", "port:443", "kev"]
    assert proven.detail.endswith("A CVE-specific check ran against this port and confirmed it.")
    assert set(doubts) <= set(other.tags) and other.detail == "Potential match."
    rules = correlate.load_rules(Config(root=REPO))
    chain, = correlate.evaluate(rules, [asdict(proven)], [Fact(
        run_id="r", kind="service", key="10.77.1.7|443|tcp",
        attributes={"host": "10.77.1.7", "port": 443})])
    assert (chain.rule_id, chain.severity) == ("kev_exposed_service", "critical")


def test_a_check_that_failed_is_not_a_negative_one(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-1234")
    _nuclei(monkeypatch, rc=1)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    f = _report_vuln(store)
    CveVerify().run(ctx)
    assert "tested-negative" not in f.tags
    assert store.annotation("cve_verify")["outcomes"] == {"error": 1}


@pytest.mark.parametrize("seen, severity, title, by_version", [
    ([], "medium", "(potential match on 10.77.1.7)", True),
    ([{"severity": "low"}], "low", "(potential match on 10.77.1.7)", True),
    ([{"severity": "info"}], "medium", "(potential match on 10.77.1.7)", True),   # no score
    ([{"severity": "medium"}, {"port": 80, "severity": "critical"}], "critical",
     "(potential match on 10.77.1.7)", True),
    ([{"severity": "medium"}, {"type": "vuln_confirmed", "module": "red.cve_verify",
                               "severity": "high"}], "high", "on 10.77.1.7", False),
    ([{"module": "red.nse_enum", "type": "nse_vuln", "severity": "high"}], "high",
     "(potential match on 10.77.1.7)", False),
    # a generic nuclei sweep may have gone by the version as well
    ([{"severity": "high", "tags": ["nuclei", "cpe:acme:httpd:1.0"]}], "high",
     "(potential match on 10.77.1.7)", False),
], ids=["unknown", "low", "no-score", "worst-port", "confirmed", "nse", "nuclei"])
def test_a_public_exploit_is_rated_like_its_cve(tmp_path, monkeypatch, seen, severity, title,
                                                by_version):
    _no_nuclei(monkeypatch)
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [{"title": "RCE", "edb_id": "50123"}])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    for f in seen:
        _report_vuln(store, **{"tags": ["cpe:acme:httpd:1.0"], **f})
    CveVerify().run(ctx)
    ex, = [f for f in store.findings() if f.type == "exploit_available"]
    assert ex.severity == severity
    assert ex.title == f"Public exploit code exists for CVE-2021-1234 {title}"
    assert ("matched by version only" in ex.detail) is by_version
    assert "written for another product" in ex.detail
    assert ("cpe:acme:httpd:1.0" in ex.tags) is bool(seen)            # names the product


def test_exploit_lookup_flag(tmp_path, monkeypatch):
    _no_nuclei(monkeypatch)
    monkeypatch.setattr(cv, "search_cve",
                        lambda cve, cfg: [{"title": "RCE", "edb_id": "50123", "type": "exploit"}])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    ex = [f for f in store.findings() if f.type == "exploit_available"]
    assert ex and "CVE-2021-1234" in ex[0].title
    assert any(f.attributes.get("exploit_available") for f in ctx.kb.get_facts("vuln"))


def test_tools_absent_is_silent_when_triggered(tmp_path, monkeypatch):
    _no_nuclei(monkeypatch)
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [])        # searchsploit absent
    ctx, store = _ctx(tmp_path, Config(root=tmp_path), target="10.77.1.7",
                      trigger={"rule": "cve-verify-vuln", "port": 443,
                               "options": {"mode": "verify"}, "depth": 1})
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert store.findings() == []                                     # silent, no skip finding


def test_scope_lock_standalone(tmp_path, monkeypatch):
    _no_nuclei(monkeypatch)
    seen = []
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: seen.append(cve) or
                        [{"title": "x", "edb_id": "1", "type": "exploit"}])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx, host="10.77.1.7")                     # in scope
    ctx.kb.add_fact("vuln", {"host": "8.8.8.8", "port": 443, "cve": "CVE-2000-9999",
                             "in_scope": False}, source_module="blue.vuln_match")
    CveVerify().run(ctx)
    assert "CVE-2021-1234" in seen and "CVE-2000-9999" not in seen   # out-of-scope skipped


def test_shipped_rules_fire_on_vuln():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    f = Fact(run_id="r", kind="vuln",
             key=make_key("vuln", {"host": "10.77.1.7", "port": 443, "cve": "CVE-2021-1234"}),
             attributes={"host": "10.77.1.7", "port": 443, "cve": "CVE-2021-1234", "in_scope": True},
             source_module="blue.vuln_match", confidence=0.6)
    fired = {(t.rule_id, t.options.get("mode")) for t in eng.propose([f], 1)
             if t.module == "red.cve_verify"}
    assert ("cve-verify-vuln", "verify") in fired
    assert ("exploit-lookup-vuln", "exploit") in fired


# --- v5: template lookup and outcomes ---------------------------------------
@pytest.mark.parametrize("name", ["CVE-2021-1234", "cve-2021-1234", "Cve-2021-1234-rce"])
def test_template_is_found_whatever_its_case(tmp_path, monkeypatch, name):
    path = _template(tmp_path, name)
    calls = _nuclei(monkeypatch, {name: "https://10.77.1.7:443/x"})
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx, cve="CVE-2021-1234")
    CveVerify().run(ctx)
    assert calls[0][calls[0].index("-t") + 1] == str(path)            # that file, nothing else
    assert calls[0][calls[0].index("-u") + 1] == "https://10.77.1.7:443"
    assert [f.title for f in store.findings() if f.type == "vuln_confirmed"] == [
        "CVE-2021-1234 CONFIRMED (verified) on 10.77.1.7:443"]


def test_a_longer_cve_number_is_not_the_same_cve(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-12345")
    calls = _nuclei(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx, cve="CVE-2021-1234")
    CveVerify().run(ctx)
    assert calls == [] and "without a nuclei template" in _summary(store).detail


VERSION_CHECK = {"method": "GET", "path": ["{{BaseURL}}/readme.txt"], "matchers": [
    {"type": "dsl", "dsl": ["compare_versions(version, '< 2.1')"]}]}


@pytest.mark.parametrize("template, text", [
    (None, "1 without a nuclei template"),
    ({"tags": "dos"}, "cannot be run against a network service"),
    ({"http": [EXPLOIT], "headless": [{"steps": []}]}, "cannot be run against a network service"),
    ({"http": [EXPLOIT], "self-contained": True}, "cannot be run against a network service"),
    ({"file": [{"extensions": ["all"]}]}, "cannot be run against a network service"),
    ({"http": [VERSION_CHECK]}, "1 whose template only looks at the reported version"),
], ids=["none", "ignored-by-nuclei", "browser", "off-target", "local", "version-only"])
def test_nothing_testable_is_not_the_same_as_not_confirmed(tmp_path, monkeypatch, template, text):
    _template(tmp_path, "CVE-1999-0001")                              # the cache is not empty
    if template is not None:
        _template(tmp_path, "CVE-2021-1234", **template)
    calls = _nuclei(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    s = _summary(store)
    assert calls == [] and "none of the 1 CVE candidate(s) could be tested" in s.title
    assert text in s.detail
    assert store.annotation("cve_verify")["status"] == "nothing-testable"


def test_intrusive_template_stays_behind_the_gate(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-1234", tags="intrusive")
    calls = _nuclei(monkeypatch, {"CVE-2021-1234": "https://10.77.1.7:443/x"})
    monkeypatch.setattr(cv, "_gate_ok", lambda _ctx: False)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert calls == [] and "blocked by the offensive gate" in _summary(store).detail
    # a closed gate still passes the exclusion to nuclei for everything it does run
    _template(tmp_path, "CVE-2021-9999")
    ctx.store.set("cve_verify.templates", None)
    _seed_vuln(ctx, cve="CVE-2021-9999")
    CveVerify().run(ctx)
    assert "-exclude-tags" in calls[0] and "intrusive" in calls[0][-1]


# Shaped like templates of the real set: a version regex on an error page
# (CVE-2023-45648), a banner compared with one version (CVE-2020-35359), a product page
# whose author tagged it passive (CVE-2024-40711).
BANNERS = {
    "error-page": {"http": [{"method": "GET", "path": ["{{BaseURL}}/{{randstr}}"], "matchers": [
        {"type": "dsl", "condition": "and", "dsl": [
            "status_code == 404", 'contains(body, "Acme Server/")',
            r'regex("Acme Server/(8\\.5\\.[0-9]|9\\.0\\.(0(-M\\d+)?|[1-9]))(?:[^0-9]|$)", body)']}]}]},
    "ftp-banner": {"tcp": [{"host": ["{{Hostname}}"], "port": 21, "matchers": [
        {"type": "dsl", "condition": "and", "dsl": [
            "contains(raw, 'AcmeFTPd')", "contains(version, '1.0.48')"]}]}]},
    "passive": {"tags": "acme,passive", "http": [{"method": "GET", "path": ["{{BaseURL}}/info"],
                "matchers": [{"type": "word", "words": ['"databaseVendor":']}]}]},
}


@pytest.mark.parametrize("shape", list(BANNERS))
def test_a_reported_version_never_becomes_a_confirmation(tmp_path, monkeypatch, shape):
    _template(tmp_path, "CVE-2021-1234", **BANNERS[shape])
    calls = _nuclei(monkeypatch, {"CVE-2021-1234": "https://10.77.1.7:443/x"})   # would match
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx, backport_possible="Debian")            # a package that may be patched
    CveVerify().run(ctx)
    assert calls == []                                     # nothing to learn, so not even sent
    assert not any(f.type == "vuln_confirmed" for f in store.findings())
    assert not any(f.attributes.get("verified") for f in ctx.kb.get_facts("vuln"))
    note = store.annotation("cve_verify")
    assert note["status"] == "nothing-testable" and note["outcomes"] == {"version-only": 1}


def test_a_version_check_before_the_exploit_does_not_void_a_match(tmp_path, monkeypatch):
    # shaped like CVE-2025-49113: an internal version gate, then the exploit
    gate = {"method": "GET", "path": ["{{BaseURL}}"], "matchers": [
        {"type": "dsl", "internal": True, "dsl": ["compare_versions(version, '< 1.5.10')"]}]}
    exploit = {"raw": ["POST /upload HTTP/1.1\nHost: {{Hostname}}\n\n$(id)"],
               "matchers": [{"type": "dsl", "condition": "and", "dsl": [
                   "status_code == 200", 'contains(body, "uid=0(root)")']}]}
    _template(tmp_path, "CVE-2021-1234", flow="http(1) && http(2)", http=[gate, exploit])
    calls = _nuclei(monkeypatch, {"CVE-2021-1234": "https://10.77.1.7:443/upload"})
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx, backport_possible="Debian")
    CveVerify().run(ctx)
    assert len(calls) == 1
    assert [f.title for f in store.findings() if f.type == "vuln_confirmed"] == [
        "CVE-2021-1234 CONFIRMED (verified) on 10.77.1.7:443"]
    assert store.annotation("cve_verify")["status"] == "confirmed"


def test_no_host_is_made_to_contact_an_outside_server(tmp_path, monkeypatch):
    """nuclei's call-back server is on the internet: it is never used, and a CVE that
    only shows through it was not tested, which must not read "not confirmed"."""
    calling = {"raw": ["GET /?u={{interactsh-url}} HTTP/1.1\nHost: {{Hostname}}\n\n"],
               "matchers": [{"type": "word", "part": "interactsh_protocol", "words": ["dns"]}]}
    _template(tmp_path, "CVE-2021-1234", http=[calling])
    _template(tmp_path, "CVE-2021-5678")
    calls = _nuclei(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    _seed_vuln(ctx, cve="CVE-2021-5678")
    CveVerify().run(ctx)
    assert len(calls) == 1 and "-no-interactsh" in calls[0]
    assert store.annotation("cve_verify")["outcomes"] == {"needs-callback": 1, "not-confirmed": 1}
    assert "1 that only show when the target contacts a server on the internet" in _summary(store).detail


def test_stop_ends_the_checks_and_says_what_was_not_reached(tmp_path, monkeypatch):
    for n in range(4):
        _template(tmp_path, f"CVE-2021-100{n}")
    calls = _nuclei(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.should_stop = lambda: len(calls) >= 1
    for n in range(4):
        _seed_vuln(ctx, cve=f"CVE-2021-100{n}")
    CveVerify().run(ctx)
    assert len(calls) == 1
    assert store.annotation("cve_verify")["outcomes"] == {"not-confirmed": 1, "stopped": 3}
    assert "3 not reached before the run was stopped" in _summary(store).detail


def test_a_stop_ends_the_check_that_is_running(tmp_path, monkeypatch):
    """nuclei may take most of a minute per CVE. Stop used to wait for it."""
    asked = []

    def run(args, *, timeout, should_stop):
        asked.append(should_stop)
        return (cv_tools.STOPPED, "") if should_stop() else (0, "")
    _template(tmp_path, "CVE-2021-1234")
    _nuclei(monkeypatch)
    monkeypatch.setattr(cv, "run_tool", run)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.should_stop = lambda: bool(asked)                    # pressed once nuclei runs
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert len(asked) == 1
    assert store.annotation("cve_verify")["outcomes"] == {"stopped": 1}
    assert "failed" not in _summary(store).detail


@pytest.mark.parametrize("rc, said", [
    (0, '{"template":"x.yaml","type":"http","error":"port closed or filtered"}\n'),
    (0, '{"error":"context deadline exceeded"}\n{"error":"context deadline exceeded"}\n'),
    (1, "[FTL] no templates provided for scan\n")])
def test_a_target_that_does_not_answer_was_not_tested(tmp_path, monkeypatch, caplog, rc, said):
    """nuclei ends with 0 and without a match, as for a target that is not vulnerable."""
    _template(tmp_path, "CVE-2021-1234")
    calls = _nuclei(monkeypatch)
    monkeypatch.setattr(cv, "run_tool", lambda args, **kw: calls.append(args)
                        or cv_tools.ToolRun.of(rc, "", said))
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert store.annotation("cve_verify")["outcomes"] == {"error": 1}
    assert "1 whose check failed or timed out" in _summary(store).detail
    assert calls[0][calls[0].index("-error-log") + 1] == "/dev/stderr"
    assert "was not checked" in caplog.text


def test_what_nuclei_found_before_a_timeout_counts(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-1234")
    _nuclei(monkeypatch, {"CVE-2021-1234": "https://10.77.1.7:443/x"}, rc=cv_tools.TIMED_OUT)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert store.annotation("cve_verify")["outcomes"] == {"confirmed": 1}


def test_a_check_never_leaves_the_host_it_was_given(tmp_path, monkeypatch):
    """A redirect may lead anywhere: into the router's cloud portal, onto the internet."""
    _template(tmp_path, "CVE-2021-1234")
    calls = _nuclei(monkeypatch)
    ctx, _ = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert "-disable-redirects" in calls[0] and "-no-interactsh" in calls[0]


def test_only_the_template_that_proves_something_is_run(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-1234", folder="a", http=[VERSION_CHECK])
    real = _template(tmp_path, "cve-2021-1234", folder="b")
    calls = _nuclei(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert [a for a, before in zip(calls[0][1:], calls[0]) if before == "-t"] == [str(real)]
    assert store.annotation("cve_verify")["outcomes"] == {"not-confirmed": 1}


def test_a_failed_check_is_not_a_negative_result(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-1234")
    _nuclei(monkeypatch, rc=1)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert "could be tested" in _summary(store).title
    assert "check failed or timed out" in _summary(store).detail


def test_one_summary_for_the_whole_run_and_no_check_twice(tmp_path, monkeypatch):
    for c in ("CVE-2021-1111", "CVE-2021-2222"):
        _template(tmp_path, c)
    calls = _nuclei(monkeypatch, {"CVE-2021-2222": "https://10.77.1.8:443/x"})
    monkeypatch.setattr(cv, "run_verify", lambda cve, target, cfg, *, gate_ok, templates, **kw: (
        calls.append(cve) or ([{"template_id": cve}] if cve == "CVE-2021-2222" else [])))
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx, host="10.77.1.7", cve="CVE-2021-1111")
    _seed_vuln(ctx, host="10.77.1.8", cve="CVE-2021-2222")
    for target, trigger in (("10.77.1.7", {"port": 443, "options": {"mode": "verify"}}),
                            ("10.77.1.8", {"port": 443, "options": {"mode": "verify"}}),
                            ("10.77.1.0/24", None)):                  # then the planned step
        ctx.target, ctx.trigger = target, trigger
        CveVerify().run(ctx)
    assert calls == ["CVE-2021-1111", "CVE-2021-2222"]
    s = _summary(store)
    assert "1 of 2 CVE candidate(s) confirmed" in s.title and s.target == "10.77.1.0/24"
    note = store.annotation("cve_verify")
    assert (note["candidates"], note["tested"], note["confirmed"]) == (2, 2, 1)
    assert {(r["host"], r["outcome"]) for r in note["results"]} == {
        ("10.77.1.7", "not-confirmed"), ("10.77.1.8", "confirmed")}


def test_budget_goes_to_testable_known_exploited_candidates_first(tmp_path, monkeypatch):
    for c in ("CVE-2021-1111", "CVE-2021-2222"):
        _template(tmp_path, c)
    calls = _nuclei(monkeypatch)
    cfg = Config(root=tmp_path)
    cfg.cve_verify_max = 1
    ctx, store = _ctx(tmp_path, cfg)
    _seed_vuln(ctx, cve="CVE-2021-0001")                              # no template: free
    _seed_vuln(ctx, cve="CVE-2021-1111")
    ctx.kb.add_fact("vuln", {"host": "10.77.1.7", "port": 443, "cve": "CVE-2021-2222",
                             "kev": True}, source_module="blue.vuln_match")
    CveVerify().run(ctx)
    assert len(calls) == 1 and "CVE-2021-2222" in calls[0][calls[0].index("-t") + 1]
    assert "1 left out by the budget" in _summary(store).detail


@pytest.mark.parametrize("record, target", [
    ({"port": 5001, "service": "http", "tunnel": "ssl"}, "https://10.77.1.7:5001"),
    ({"port": 5001, "service": "http"}, "http://10.77.1.7:5001"),
    ({"port": 8443, "service": "http", "method": "probed"}, "http://10.77.1.7:8443"),
    ({"port": 8443}, "https://10.77.1.7:8443"),
])
def test_url_scheme_follows_what_recon_saw(tmp_path, monkeypatch, record, target):
    _template(tmp_path, "CVE-2021-1234")
    calls = _nuclei(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    store.add_asset("10.77.1.7", ports=[{"proto": "tcp", **record}])
    _seed_vuln(ctx, port=record["port"])
    CveVerify().run(ctx)
    assert calls[0][calls[0].index("-u") + 1] == target


def test_network_template_gets_host_and_port(tmp_path, monkeypatch):
    _template(tmp_path, "CVE-2021-1234", tcp=[{"host": ["{{Hostname}}"], "matchers": [
        {"type": "word", "words": ["pwned"]}]}])
    calls = _nuclei(monkeypatch)
    ctx, _store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx, port=22)
    CveVerify().run(ctx)
    assert calls[0][calls[0].index("-u") + 1] == "10.77.1.7:22"


def test_missing_nuclei_is_said_when_planned_and_recorded_when_triggered(tmp_path, monkeypatch):
    _no_nuclei(monkeypatch)
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path), target="10.77.1.7",
                      trigger={"port": 443, "options": {"mode": "verify"}})
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert store.findings() == []
    note = store.annotation("cve_verify")
    assert note["status"] == "unavailable" and "nuclei not installed" in note["reason"]
    ctx.trigger, ctx.target = None, "10.77.1.0/24"
    CveVerify().run(ctx)
    assert _summary(store).title == "CVE verification could not run"


def test_unverified_candidates_are_counted_for_the_whole_run(tmp_path, monkeypatch):
    # each triggered call sees one host:port only
    _no_nuclei(monkeypatch)
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    hosts = {"10.77.1.7": 3, "10.77.1.8": 2, "10.77.1.9": 1}
    for host, n in hosts.items():
        for i in range(n):
            _seed_vuln(ctx, host=host, cve=f"CVE-2021-{1000 + i}")
    _seed_vuln(ctx, host="10.77.1.9", cve="CVE-2021-2000", verified=True)   # settled already
    for host in (*hosts, "10.77.1.8"):                                      # one fires twice
        ctx.target, ctx.trigger = host, {"port": 443, "options": {"mode": "verify"}}
        CveVerify().run(ctx)
    assert store.annotation("cve_verify")["candidates"] == 6
    ctx.target, ctx.trigger = "10.77.1.0/24", None
    CveVerify().run(ctx)
    assert _summary(store).detail.startswith("6 CVE candidate(s) were not checked")


# --- public exploits: one lookup per CVE and run ------------------------------
def _exploit_db(monkeypatch, **answers):
    """searchsploit is installed and knows an exploit for every CVE, except where
    `answers` says otherwise ({"CVE_2021_1": result}). Returns the lookups made."""
    asked = []

    def search(cve, cfg):
        asked.append(cve)
        return answers.get(cve.replace("-", "_"),
                           [{"title": "RCE", "edb_id": "1", "type": "exploit"}])
    monkeypatch.setattr(cv, "exploit_db_available", lambda cfg: True)
    monkeypatch.setattr(cv, "search_cve", search)
    return asked


def _exploit_note(store):
    notes = [f for f in store.findings() if "exploit-lookup" in f.tags]
    assert len(notes) <= 1
    return notes[0] if notes else None


def test_every_cve_is_looked_up_once_and_marked_on_every_host_and_port(tmp_path, monkeypatch):
    _no_nuclei(monkeypatch)
    asked = _exploit_db(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    hosts = [f"10.77.1.{n}" for n in range(1, 13)]
    cves = [f"CVE-2021-{n}" for n in range(1000, 1008)]
    for host in hosts:
        for port in (80, 443):
            for cve in cves:
                _seed_vuln(ctx, host=host, port=port, cve=cve)
    CveVerify().run(ctx)
    assert sorted(asked) == cves                       # 192 candidates, 8 lookups
    marked = [f for f in ctx.kb.get_facts("vuln") if f.attributes.get("exploit_available")]
    assert len(marked) == len(hosts) * 2 * len(cves)
    found = [f for f in store.findings() if f.type == "exploit_available"]
    assert len(found) == len(hosts) * len(cves) and _exploit_note(store) is None
    assert store.annotation("cve_verify")["exploits_checked"] == len(cves)


def test_follow_ups_share_the_lookups_of_the_run(tmp_path, monkeypatch):
    asked = _exploit_db(monkeypatch, CVE_2021_2000=[])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.trigger = {"port": 443, "options": {"mode": "exploit"}}
    for host in ("10.77.1.7", "10.77.1.8"):
        for cve in ("CVE-2021-1000", "CVE-2021-2000"):
            _seed_vuln(ctx, host=host, cve=cve)
        ctx.target = host
        CveVerify().run(ctx)
    assert sorted(asked) == ["CVE-2021-1000", "CVE-2021-2000"]
    assert [f.target for f in store.findings()] == ["10.77.1.7", "10.77.1.8"]


def test_stop_ends_the_exploit_lookups_and_the_rest_is_named(tmp_path, monkeypatch):
    _no_nuclei(monkeypatch)
    asked = _exploit_db(monkeypatch)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.should_stop = lambda: len(asked) >= 2          # pressed during the second lookup
    for n in range(1000, 1050):
        _seed_vuln(ctx, cve=f"CVE-2021-{n}")
    CveVerify().run(ctx)
    assert asked == ["CVE-2021-1000", "CVE-2021-1001"]
    assert len([f for f in store.findings() if f.type == "exploit_available"]) == 2
    note = _exploit_note(store)
    assert note.type == "module_status" and note.title == "Public exploits not looked up for 48 CVEs"
    assert note.detail.startswith("Not reached before the run was stopped: CVE-2021-1002, ")
    assert "CVE-2021-1041 and 8 more." in note.detail and "failed" not in note.detail


def test_a_failed_exploit_lookup_does_not_read_as_no_exploit(tmp_path, monkeypatch):
    asked = _exploit_db(monkeypatch, CVE_2021_1000=None, CVE_2021_2000=[])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.trigger = {"port": 443, "options": {"mode": "exploit"}}
    for host in ("10.77.1.7", "10.77.1.8"):
        for cve in ("CVE-2021-1000", "CVE-2021-2000"):
            _seed_vuln(ctx, host=host, cve=cve)
        ctx.target = host
        CveVerify().run(ctx)
    note, = store.findings()                           # one for the run, not one per host
    assert note.title == "Public exploits not looked up for 1 CVE"
    assert note.target == "10.77.1.0/24" and note.detail == (
        "The lookup failed or timed out: CVE-2021-1000. A public exploit may exist for it.")
    assert store.annotation("cve_verify")["exploits_checked"] == 1
    # a later run that finds this exploit must not call it new; anything else may be
    def checked(what):
        return RunRecord(asdict(store.run)).module_checked("red.cve_verify", "10.77.1.7",
                                                           names=frozenset({what}))
    assert checked("exploit_available CVE-2021-1000") is False
    assert checked("exploit_available CVE-2021-2000") is not False
    assert checked("vuln_confirmed CVE-2021-1000") is not False


def test_failed_lookups_of_several_follow_ups_add_up_and_are_not_repeated(tmp_path, monkeypatch):
    asked = _exploit_db(monkeypatch, CVE_2021_1000=None, CVE_2021_2000=[], CVE_2021_3000=None)
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.trigger = {"port": 443, "options": {"mode": "exploit"}}
    for host, cves in (("10.77.1.7", ("CVE-2021-1000", "CVE-2021-2000")),
                       ("10.77.1.8", ("CVE-2021-1000", "CVE-2021-3000"))):
        for cve in cves:
            _seed_vuln(ctx, host=host, cve=cve)
        ctx.target = host
        CveVerify().run(ctx)
    assert sorted(asked) == ["CVE-2021-1000", "CVE-2021-2000", "CVE-2021-3000"]
    note = _exploit_note(store)
    assert note.title == "Public exploits not looked up for 2 CVEs"
    assert note.evidence == "CVE-2021-1000, CVE-2021-3000" and note.evidence in note.detail


def test_without_the_exploit_database_no_cve_counts_as_looked_up(tmp_path, monkeypatch):
    _no_nuclei(monkeypatch)
    monkeypatch.setattr(cv, "exploit_db_available", lambda cfg: False)
    monkeypatch.setattr(cv, "search_cve", lambda cve, cfg: [])
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    recorded = store.annotation("cve_verify")
    assert (recorded["exploit_db"], recorded["exploits_checked"]) == (False, 0)


# --- what the owner switched off for this run ---------------------------------
@pytest.mark.parametrize("off, verified, looked_up", [
    ("cve_verify", 0, 1), ("exploit_lookup", 1, 0), ("detect", 1, 1)])
def test_a_step_leaves_out_what_was_switched_off_for_this_run(tmp_path, monkeypatch, off,
                                                              verified, looked_up):
    _template(tmp_path, "CVE-2021-1234")
    calls = _nuclei(monkeypatch)
    asked = _exploit_db(monkeypatch)
    ctx, _store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.enrichment = resolve_options(profile="max", overrides={
        "enabled_categories": options_for_profile("max").enabled_categories - {off}})
    _seed_vuln(ctx)
    CveVerify().run(ctx)
    assert (len(calls), len(asked)) == (verified, looked_up)
