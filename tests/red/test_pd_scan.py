"""red.pd_scan (S4): availability/silence, tool orchestration + parsing, CVE
mapping, scope-lock fail-closed, rate/request bounds, intrusive-gate, dedup with
vuln_match. All tool calls mocked with fixture JSONL — zero network."""
from __future__ import annotations

import json
import logging
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import registry
from core.baseline import finding_key
from core.config import Config
from core.enrichment import EnrichmentOptions
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.projectdiscovery import ToolRun
from core.store import Store
from plugins.red import pd_scan as pd
from plugins.red.pd_scan import PdScan
from reporting.report_engine import _cve_rows


@pytest.fixture(autouse=True)
def _fixed_interfaces(monkeypatch):
    """The machine the tests run on may itself hold one of the addresses used here."""
    import core.scope as scope
    monkeypatch.setattr(scope, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(scope, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])
    monkeypatch.setattr("core.hostdisc.route_is_wireless", lambda host: False)


FIX = Path(__file__).resolve().parents[1] / "fixtures" / "pd"
_H = (FIX / "httpx.jsonl").read_text(encoding="utf-8")
_T = (FIX / "tlsx.jsonl").read_text(encoding="utf-8")
_N = (FIX / "nuclei.jsonl").read_text(encoding="utf-8")
_NA = (FIX / "naabu.jsonl").read_text(encoding="utf-8")


def _ctx(tmp_path, cfg, *, target="10.77.1.0/24", trigger=None, run_id="r1"):
    run = RunResult(run_id=run_id, workflow="asset_discovery", target=target, started_at="t")
    store = Store(run, tmp_path / f"{run_id}.json")
    kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
    ctx = SimpleNamespace(target=target, workflow="asset_discovery", config=cfg,
                          store=store, kb=RunKB(kbobj, run_id), trigger=trigger,
                          log=logging.getLogger("t.pd"))
    return ctx, store


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


def _seed_templates(cfg):
    d = pd.templates_dir(cfg)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cve.yaml").write_text("id: x\n", encoding="utf-8")


def _tools(monkeypatch, *missing):
    """Every tool is there under its own name, except the ``missing`` ones."""
    monkeypatch.setattr(pd, "find_tool", lambda cfg, tool: (
        ("", f"{tool} not installed") if tool in missing else (tool, "")))


def _mock_tools(monkeypatch, calls):
    _tools(monkeypatch)

    def fake_exec(args, *, timeout, should_stop=None):
        calls.append(args)
        b = args[0]
        if b == "httpx":
            return (0, _H)
        if b == "tlsx":
            return (0, _T)
        if b == "nuclei":
            return (0, _N)
        if b == "naabu":
            return (0, _NA)
        return (1, "")
    monkeypatch.setattr(pd, "_exec", fake_exec)


def _add_service(ctx, host, port, name, **attrs):
    ctx.kb.add_fact("service", {"host": host, "port": port, "proto": "tcp",
                                "name": name, **attrs}, source_module="red.recon_nmap")


# --- availability / silence ------------------------------------------------
def test_registered_manifest():
    mods = registry.discover()
    assert "red.pd_scan" in mods
    m = mods["red.pd_scan"].manifest
    assert m.category == "red" and m.offensive is False
    assert "service" in m.consumes
    assert set(["web_app", "tls_cert", "vuln"]).issubset(set(m.produces))


def test_is_available_says_what_is_missing(tmp_path, monkeypatch):
    # it used to be True always: a host whose follow-up did nothing then counted as checked
    cfg = _cfg(tmp_path)
    ctx, _ = _ctx(tmp_path, cfg)
    _tools(monkeypatch, "httpx")
    assert PdScan().is_available(ctx) == (False, "httpx not installed")
    _tools(monkeypatch, "nuclei")
    assert PdScan().is_available(ctx) == (False, "nuclei not installed")
    _tools(monkeypatch, "tlsx", "naabu")                       # only an extra
    ok, why = PdScan().is_available(ctx)
    assert not ok and "sentinel pd-update" in why              # no templates yet
    _seed_templates(cfg)
    assert PdScan().is_available(ctx) == (True, "")
    cfg.pd_enabled = False
    assert PdScan().is_available(ctx) == (False, "pd_scan disabled (pd_enabled=false)")


def test_the_python_httpx_client_is_not_taken_for_the_scanner(tmp_path, monkeypatch):
    # an activated virtual environment puts the client's command of that name first
    venv, tools = tmp_path / "venv", tmp_path / "tools"
    for folder, name, text in ((venv, "httpx", "#!/opt/venv/bin/python3\n"),
                               (tools, "nuclei", "\x7fELF")):
        folder.mkdir()
        (folder / name).write_text(text, encoding="utf-8")
        (folder / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{venv}:{tools}")
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    ctx, store = _ctx(tmp_path, cfg)
    ok, why = PdScan().is_available(ctx)
    assert not ok and "Python client" in why and "SENTINEL_HTTPX_PATH" in why
    monkeypatch.setattr(pd, "_exec", lambda *a, **k: pytest.fail("started the wrong program"))
    _add_service(ctx, "10.77.1.5", 80, "http")
    PdScan().run(ctx)
    assert [f.type for f in store.findings()] == ["skipped"]

    (tools / "httpx").write_text("\x7fELF", encoding="utf-8")  # the real one, further down
    (tools / "httpx").chmod(0o755)
    assert PdScan().is_available(ctx) == (True, "")
    started = []
    monkeypatch.setattr(pd, "_exec", lambda args, **k: started.append(args[0]) or (0, ""))
    PdScan().run(ctx)
    assert started == [str(tools / "httpx"), str(tools / "nuclei")]


def test_standalone_without_tools_emits_single_skip(tmp_path, monkeypatch):
    _tools(monkeypatch, "httpx", "nuclei", "tlsx")
    ctx, store = _ctx(tmp_path, _cfg(tmp_path))
    PdScan().run(ctx)
    skip, = store.findings()
    assert skip.type == "skipped" and "httpx not installed" in skip.detail


def test_triggered_without_tools_is_silent(tmp_path, monkeypatch):
    # the orchestrator asked is_available, and has said it once for the whole run
    _tools(monkeypatch, "httpx", "nuclei", "tlsx")
    ctx, store = _ctx(tmp_path, _cfg(tmp_path),
                      trigger={"port": 8443, "options": {}}, target="10.77.1.5")
    PdScan().run(ctx)
    assert store.findings() == []          # byte-identical: nothing added


# --- full probe + parsing + CVE mapping ------------------------------------
def test_standalone_probe_emits_facts_and_findings(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.77.1.5", 8443, "https")
    PdScan().run(ctx)

    ftypes = {f.type for f in store.findings()}
    assert "web_fingerprint" in ftypes
    assert "tls_expired" in ftypes
    assert any(f.type == "vuln" and "cve:CVE-2021-41773" in (f.tags or [])
               for f in store.findings())
    # facts recorded in the KB
    assert ctx.kb.get_facts("web_app")
    assert ctx.kb.get_facts("tls_cert")
    assert any(v.attributes.get("cve") == "CVE-2021-41773"
               for v in ctx.kb.get_facts("vuln"))


# --- scope-lock fail-closed ------------------------------------------------
def test_scope_lock_runs_only_in_scope(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg, target="10.77.1.0/24")
    _add_service(ctx, "10.77.1.5", 8443, "https")            # in scope
    _add_service(ctx, "10.20.0.9", 443, "https")             # out of scope, not marked
    PdScan().run(ctx)

    probed = " ".join(" ".join(c) for c in calls)
    assert "10.77.1.5" in probed
    assert "10.20.0.9" not in probed                         # fail-closed refusal


def test_passive_in_scope_mark_allows_probe(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg, target="10.77.1.0/24")
    _add_service(ctx, "10.99.0.2", 8443, "https", in_scope=True)   # outside CIDR but marked
    PdScan().run(ctx)
    assert "10.99.0.2" in " ".join(" ".join(c) for c in calls)


# --- bounds ----------------------------------------------------------------
def test_request_cap(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, pd_max_requests=1)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.77.1.5", 80, "http")
    _add_service(ctx, "10.77.1.5", 8443, "https")
    PdScan().run(ctx)
    httpx_calls = [c for c in calls if c[0] == "httpx"]
    assert len(httpx_calls) == 1                             # capped to pd_max_requests


def test_rate_limit_passed_through(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, pd_rate_limit=7)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.77.1.5", 8443, "https")
    PdScan().run(ctx)
    nuclei = [c for c in calls if c[0] == "nuclei"][0]
    assert "-rate-limit" in nuclei and "7" in nuclei


# --- intrusive gate --------------------------------------------------------
def _arg(args, flag):
    return args[args.index(flag) + 1].split(",")


def test_intrusive_excluded_without_gate(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, authorized_lab=False)       # explicit opt-out closes the gate
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.77.1.5", 8443, "https")
    PdScan().run(ctx)
    nuclei = [c for c in calls if c[0] == "nuclei"][0]
    assert {"intrusive", "default-login", "dos", "fuzz"} <= set(_arg(nuclei, "-exclude-tags"))


def test_gate_opens_intrusive_but_never_dos_or_fuzz(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, authorized_lab=True)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    ctx, store = _ctx(tmp_path, cfg)
    _add_service(ctx, "10.77.1.5", 8443, "https")
    PdScan().run(ctx)
    left_out = set(_arg([c for c in calls if c[0] == "nuclei"][0], "-exclude-tags"))
    assert {"dos", "fuzz", "fuzzing"} <= left_out
    assert not left_out & {"intrusive", "default-login"}


# --- as many requests as needed, as fast as the way there can take ----------
def _front(status=200, tech=()):
    """What httpx says about the front page of a web server."""
    return json.dumps({"host": "10.0.0.5", "port": 80, "scheme": "http",
                       "url": "http://10.0.0.5:80", "status_code": status, "tech": list(tech)})


@pytest.mark.parametrize("fronts, runs, not_run", [
    ([_front(tech=["PHP", "Nginx"])], [], ["wordpress", "wp-plugin", "joomla", "drupal",
                                           "magento"]),
    ([_front(tech=["WordPress:6.4", "PHP"])], ["wordpress", "wp-plugin", "wpscan"], ["joomla"]),
    ([_front(tech=[]), _front(tech=["Drupal:10"])], ["drupal"], ["wordpress", "joomla"]),
    ([_front(404)], [], ["wordpress"]),                          # its own page, without the marks
    ([_front(302)], ["wordpress", "joomla"], []),                # what is behind it is not seen
    ([_front(401)], ["wordpress", "joomla"], []), ([_front(500)], ["drupal"], []),
    (["", _front(tech=["PHP"])], ["wordpress", "joomla"], [])])  # nor one that did not answer
def test_checks_for_a_product_run_where_its_front_page_shows_it(tmp_path, monkeypatch, fronts,
                                                                 runs, not_run):
    ctx, _store, calls = _ready(tmp_path, monkeypatch)
    answers = iter(fronts)
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: (
        calls.append(args), (0, next(answers) if args[0] == "httpx" else ""))[1])
    for i in range(len(fronts)):
        _add_service(ctx, "10.0.0.5", 80 + i, "http")
    PdScan().run(ctx)
    left_out = _arg([c for c in calls if c[0] == "nuclei"][0], "-exclude-tags")
    assert not set(runs) & set(left_out) and set(not_run) <= set(left_out)


@pytest.mark.parametrize("wireless, chosen, rate", [(False, 0, 150), (True, 0, 60), (True, 90, 90)])
def test_nuclei_is_slower_over_wifi_unless_told_otherwise(tmp_path, monkeypatch, wireless, chosen,
                                                          rate):
    """Each request is about ten packets, and the port scan keeps to 800 a second there."""
    ctx, _store, calls = _ready(tmp_path, monkeypatch, pd_rate_limit=chosen)
    asked = []
    monkeypatch.setattr("core.hostdisc.route_is_wireless",
                        lambda host: asked.append(host) or wireless)
    _add_service(ctx, "10.0.0.5", 80, "http")
    PdScan().run(ctx)
    nuclei, = [c for c in calls if c[0] == "nuclei"]
    assert _arg(nuclei, "-rate-limit") == [str(rate)] and set(asked) <= {"10.0.0.5"}


# --- dedup with vuln_match -------------------------------------------------
def test_vuln_dedup_with_existing_finding(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg)
    # a prior vuln finding for the same CVE (as blue.vuln_match would emit)
    store.add_finding(module="blue.vuln_match", type="vuln", severity="high",
                      target="10.77.1.5", title="CVE-2021-41773",
                      tags=["vuln", "cve:CVE-2021-41773"])
    _add_service(ctx, "10.77.1.5", 8443, "https")
    PdScan().run(ctx)
    cve_findings = [f for f in store.findings()
                    if f.type == "vuln" and "cve:CVE-2021-41773" in (f.tags or [])]
    assert len(cve_findings) == 1                            # pd_scan did not duplicate


def _version_match(store, port, cve="CVE-2021-41773"):
    """A CVE as blue.vuln_match lists it: from the version number alone."""
    return store.add_finding(
        module="blue.vuln_match", type="vuln", severity="high", target="10.77.1.5",
        title=f"{cve} — Apache httpd ({port}/tcp)", evidence=f"{port}/tcp cve={cve}",
        detail="Potential match to verify (confidence medium), based on the reported version only.",
        tags=["vuln", f"cve:{cve}", "conf:medium", f"port:{port}", "cvss:7.5"])


def test_what_nuclei_proves_is_added_to_the_cve_that_is_listed_already(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _seed_templates(cfg)
    _mock_tools(monkeypatch, [])
    ctx, store = _ctx(tmp_path, cfg)
    other, listed = _version_match(store, 80), _version_match(store, 8443)
    before = asdict(other)
    _add_service(ctx, "10.77.1.5", 8443, "https")
    PdScan().run(ctx)
    PdScan()._record_match(ctx, "10.77.1.5", ["https://10.77.1.5:8443"],
                           pd.parse_nuclei([json.loads(_N.splitlines()[0])])[0])    # again
    assert listed.detail == (
        "Potential match to verify (confidence medium), based on the reported version only. "
        "nuclei template CVE-2021-41773 also matched https://10.77.1.5:8443/cgi-bin/")
    assert listed.evidence == ("8443/tcp cve=CVE-2021-41773; "
                               "nuclei id=CVE-2021-41773 cve=CVE-2021-41773 sev=high")
    assert listed.tags.count("nuclei") == 1 and asdict(other) == before
    row, = [r for r in _cve_rows([asdict(f) for f in store.findings()])]
    assert (row["status"], row["ports"]) == ("reported by nuclei", ["80", "8443"])


def test_a_cve_proved_on_a_port_it_was_not_listed_for_names_both_ports(tmp_path, monkeypatch):
    ctx, store = _ctx(tmp_path, _cfg(tmp_path))
    _seed_templates(ctx.config)
    _mock_tools(monkeypatch, [])
    listed = _version_match(store, 80)
    key = finding_key(asdict(listed))
    _add_service(ctx, "10.77.1.5", 8443, "https")
    PdScan().run(ctx)
    row, = _cve_rows([asdict(f) for f in store.findings()])
    assert (row["status"], row["ports"]) == ("reported by nuclei", ["80", "8443"])
    assert finding_key(asdict(listed)) == key          # still what the run before listed


def test_matches_of_one_template_are_one_finding_that_names_them_all(tmp_path, monkeypatch, caplog):
    def match(template, name="", port=80, **over):
        return json.dumps({"template-id": template, "host": "10.0.0.5", "matcher-name": name,
                           "matched-at": f"http://10.0.0.5:{port}",
                           "info": {"name": template, "severity": "info", "tags": ["tech"]}, **over})
    out = "\n".join([
        match("headers", "x-frame-options"), match("tech", "nginx"), match("plain"),
        match("headers", "permissions-policy"), match("headers", "x-frame-options"),
        match("headers", "x-frame-options", 8080),
        match("version", **{"extracted-results": ["1.18.0"]}),
        *(match("many", f"m{n:02d}") for n in range(25))])
    ctx, store, _calls = _ready(tmp_path, monkeypatch)
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: (0, out if args[0] == "nuclei" else ""))
    for port in (80, 8080):
        _add_service(ctx, "10.0.0.5", port, "http")
    with caplog.at_level("INFO"):
        PdScan().run(ctx)
    said = [f.detail for f in store.findings() if f.type == "pd_finding"]
    where = "matched http://10.0.0.5:80"
    assert sorted(d for d in said if "many" not in d) == [
        f"nuclei template headers {where} (permissions-policy, x-frame-options)",
        f"nuclei template headers {where}80 (x-frame-options)",      # port 8080
        f"nuclei template plain {where}",
        f"nuclei template tech {where} (nginx)",
        f"nuclei template version {where} (1.18.0)"]
    many, = [d for d in said if "many" in d]
    assert many.endswith("m18, m19, and 5 more)")
    assert " 6 nuclei," in caplog.text                 # the findings, not nuclei's 32 lines


def _proves(*addresses):
    """What nuclei prints when it proves one CVE at these addresses."""
    return "\n".join(json.dumps({
        "template-id": "CVE-2021-41773", "host": "10.0.0.5", "matched-at": address,
        "info": {"name": "x", "severity": "high",
                 "classification": {"cve-id": ["CVE-2021-41773"]}}}) for address in addresses)


@pytest.mark.parametrize("first, second", [(80, 8080), (8080, 80)])
def test_a_cve_nuclei_finds_twice_on_a_host_is_one_finding_with_both_addresses(
        tmp_path, monkeypatch, first, second):
    # whichever nuclei prints first: the run before may have had them the other way round
    ctx, store, _calls = _ready(tmp_path, monkeypatch)
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: (0, _proves(
        f"http://10.0.0.5:{first}/x", f"http://10.0.0.5:{second}/x")
        if args[0] == "nuclei" else ""))
    for port in (80, 8080):
        _add_service(ctx, "10.0.0.5", port, "http")
    PdScan().run(ctx)
    found, = [asdict(f) for f in store.findings() if f.type == "vuln"]
    assert found["detail"] == ("nuclei template CVE-2021-41773 matched http://10.0.0.5:80/x. "
                               "nuclei template CVE-2021-41773 also matched http://10.0.0.5:8080/x")
    assert finding_key(found) == "red.pd_scan|vuln|10.0.0.5|80|CVE-2021-41773"
    assert _cve_rows([found])[0]["ports"] == ["80", "8080"]


def test_an_address_that_begins_like_one_already_named_is_named_too(tmp_path, monkeypatch):
    ctx, store, _calls = _ready(tmp_path, monkeypatch, target="10.0.0.5")
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: (0, _proves(
        f"http://10.0.0.5:{ctx.trigger['port']}") if args[0] == "nuclei" else ""))
    for port in (8080, 80):                            # one follow-up after the other
        ctx.trigger = {"port": port, "options": {"service": "http"}}
        PdScan().run(ctx)
    found, = [f for f in store.findings() if f.type == "vuln"]
    assert found.detail.endswith("matched http://10.0.0.5:8080. nuclei template "
                                 "CVE-2021-41773 also matched http://10.0.0.5:80")


# --- which services, which addresses ---------------------------------------
def _asked(calls, tool):
    return [c[i + 1] for c in calls if c[0] == tool for i, a in enumerate(c) if a == "-u"]


def _ready(tmp_path, monkeypatch, *, target="10.0.0.0/24", trigger=None, **over):
    cfg = _cfg(tmp_path, **over)
    _seed_templates(cfg)
    calls = []
    _mock_tools(monkeypatch, calls)
    ctx, store = _ctx(tmp_path, cfg, target=target, trigger=trigger)
    ctx.scope = ["10.0.0.0/24"]
    return ctx, store, calls


def test_nuclei_tags_exist_in_the_template_set(tmp_path, monkeypatch):
    # the plural forms select nothing, which looks exactly like a clean result
    ctx, _store, calls = _ready(tmp_path, monkeypatch)
    _add_service(ctx, "10.0.0.5", 8443, "https")
    PdScan().run(ctx)
    nuclei, = [c for c in calls if c[0] == "nuclei"]
    assert _arg(nuclei, "-tags") == ["cve", "exposure", "misconfig", "tech", "ssl"]


def test_tools_contact_nothing_outside_the_lab(tmp_path, monkeypatch):
    ctx, _store, calls = _ready(tmp_path, monkeypatch)
    _add_service(ctx, "10.0.0.5", 8443, "https")
    PdScan().run(ctx)
    assert {c[0] for c in calls} == {"httpx", "tlsx", "nuclei"}
    assert all("-disable-update-check" in c for c in calls)
    nuclei, = [c for c in calls if c[0] == "nuclei"]
    assert "-no-interactsh" in nuclei and _arg(nuclei, "-exclude-type") == ["dns", "whois"]
    # a device may redirect to its maker's cloud, or to a machine beyond the scope
    assert "-disable-redirects" in nuclei
    assert not any(a.startswith("-follow") for c in calls for a in c)


def test_a_port_nmap_only_names_from_its_table_is_probed_as_https(tmp_path, monkeypatch):
    # a default scan of a network has no other names than these
    names = {9443: "tungsten-https", 7443: "oracleas-https", 6443: "sun-sr-https",
             2381: "compaq-https", 16993: "amt-soap-https", 4849: "appserv-https",
             5989: "wbem-https"}
    ctx, _store, calls = _ready(tmp_path, monkeypatch)
    for port, name in names.items():
        _add_service(ctx, "10.0.0.5", port, name, method="table")
    monkeypatch.setattr(pd, "run_httpx", lambda url, cfg, vhost=None, should_stop=None: [
        {"scheme": "https"}])
    PdScan().run(ctx)
    assert sorted(_asked(calls, "nuclei")) == sorted(f"https://10.0.0.5:{p}" for p in names)
    assert len(_asked(calls, "tlsx")) == len(names)


def test_web_services_of_a_host_share_one_nuclei_run_and_tls_only_ones_get_none(
        tmp_path, monkeypatch):
    ctx, _store, calls = _ready(tmp_path, monkeypatch)
    _add_service(ctx, "10.0.0.2", 8123, "http")
    _add_service(ctx, "10.0.0.2", 4357, "http")
    _add_service(ctx, "10.0.0.2", 993, "imaps")
    _add_service(ctx, "10.0.0.2", 22, "ssh")
    ctx.store.add_asset(ip="10.0.0.2", ports=[
        {"port": 8006, "proto": "tcp", "service": "http", "tunnel": "ssl", "method": "probed"}])
    monkeypatch.setattr(pd, "run_httpx", lambda url, cfg, vhost=None, should_stop=None: [
        {"scheme": url.split(":")[0], "server": "x"}])
    PdScan().run(ctx)
    assert _asked(calls, "nuclei") == ["http://10.0.0.2:4357", "https://10.0.0.2:8006",
                                       "http://10.0.0.2:8123"]
    assert len([c for c in calls if c[0] == "nuclei"]) == 1
    assert _asked(calls, "tlsx") == ["10.0.0.2:993", "10.0.0.2:8006"]


def test_a_guessed_port_is_only_scanned_when_it_answers(tmp_path, monkeypatch):
    ctx, _store, calls = _ready(tmp_path, monkeypatch)
    _add_service(ctx, "10.0.0.2", 3000, "")
    _add_service(ctx, "10.0.0.2", 8081, "")
    asked = []

    def httpx(url, cfg, vhost=None, should_stop=None):
        asked.append(url)
        return [{"scheme": "https"}] if url.endswith("8081") else []
    monkeypatch.setattr(pd, "run_httpx", httpx)
    PdScan().run(ctx)
    assert asked == ["10.0.0.2:3000", "10.0.0.2:8081"]      # no scheme: httpx finds out
    assert _asked(calls, "nuclei") == ["https://10.0.0.2:8081"]


def test_never_the_appliance_broadcast_or_out_of_scope(tmp_path, monkeypatch):
    ctx, _store, calls = _ready(tmp_path, monkeypatch)
    for host in ("10.0.0.99", "10.0.0.255", "192.0.2.7"):
        _add_service(ctx, host, 80, "http", in_scope=True)
    PdScan().run(ctx)
    assert calls == []
    for host in ("10.0.0.99", "10.0.0.255"):
        ctx.target, ctx.trigger = host, {"port": 80, "options": {}}
        PdScan().run(ctx)
    assert calls == []


def test_triggers_for_one_host_do_the_work_once(tmp_path, monkeypatch):
    ctx, _store, calls = _ready(tmp_path, monkeypatch, target="10.0.0.2",
                                trigger={"port": 8123, "options": {}})
    _add_service(ctx, "10.0.0.2", 80, "http")
    _add_service(ctx, "10.0.0.2", 8123, "http")
    _add_service(ctx, "10.0.0.3", 80, "http")
    PdScan().run(ctx)
    assert sorted(_asked(calls, "httpx")) == ["http://10.0.0.2:80", "http://10.0.0.2:8123"]
    calls.clear()
    ctx.trigger = {"port": 80, "options": {}}
    PdScan().run(ctx)
    assert calls == []


@pytest.mark.parametrize("vendor,port", [("Espressif Inc.", 80), ("Tuya Smart Inc.", 80),
                                         ("Beken Corporation", 80), ("Bouffalo Lab", 80),
                                         ("", 6668)])
def test_a_microcontroller_is_scanned_gently(tmp_path, monkeypatch, vendor, port):
    ctx, _store, calls = _ready(tmp_path, monkeypatch)
    ctx.store.add_asset(ip="10.0.0.5", vendor=vendor)
    _add_service(ctx, "10.0.0.5", port, "irc" if port == 6668 else "http")
    _add_service(ctx, "10.0.0.5", 8080, "http")
    PdScan().run(ctx)
    nuclei, = [c for c in calls if c[0] == "nuclei"]
    assert _arg(nuclei, "-rate-limit") == ["10"] and _arg(nuclei, "-tags") == ["iot", "ssl"]


# --- what is left out is named ----------------------------------------------
def _left_out(store):
    return [f for f in store.findings() if f.type == "skipped" and "incomplete" in f.title]


def test_ports_beyond_the_limit_per_host_are_named(tmp_path, monkeypatch):
    ctx, store, calls = _ready(tmp_path, monkeypatch, detect_max_ports_per_host=3)
    for port in (81, 82, 83, 84):
        _add_service(ctx, "10.0.0.5", port, "http", method="probed")
    _add_service(ctx, "10.0.0.5", 80, "http", method="table")    # only a guess: goes last
    _add_service(ctx, "10.0.0.6", 80, "http")
    PdScan().run(ctx)
    assert len(_asked(calls, "httpx")) == 4                       # three, and the other host
    note, = _left_out(store)
    assert note.evidence == "10.0.0.5:80, 10.0.0.5:84" and note.title.startswith(
        "Active web recon incomplete: 2 ")
    assert note.severity == "info" and note.target == "10.0.0.0/24" and "coverage" in note.tags
    assert note.evidence in note.detail                  # the report shows that, not the evidence


def test_the_limit_per_host_holds_over_all_tasks_of_a_chain(tmp_path, monkeypatch):
    ctx, store, calls = _ready(tmp_path, monkeypatch, target="10.0.0.5",
                               detect_max_ports_per_host=2)
    for port in (81, 82, 83, 84):
        _add_service(ctx, "10.0.0.5", port, "http")
    for port in (81, 82, 83, 84):                    # every service starts a task of its own
        ctx.trigger = {"port": port, "options": {}}
        PdScan().run(ctx)
    assert _asked(calls, "httpx") == ["http://10.0.0.5:81", "http://10.0.0.5:82"]
    assert [f.evidence for f in _left_out(store)] == ["10.0.0.5:83, 10.0.0.5:84"]


def test_follow_ups_for_several_hosts_name_what_they_left_out_in_one_note(tmp_path, monkeypatch):
    ctx, store, _calls = _ready(tmp_path, monkeypatch, detect_max_ports_per_host=1)
    for host in ("10.0.0.5", "10.0.0.6"):
        for port in (81, 82):
            _add_service(ctx, host, port, "http")
    for host in ("10.0.0.5", "10.0.0.6"):
        ctx.target, ctx.trigger = host, {"port": 81, "options": {}}
        PdScan().run(ctx)
    note, = _left_out(store)
    assert note.evidence == "10.0.0.5:82, 10.0.0.6:82" and note.target == "10.0.0.0/24"
    assert note.title.startswith("Active web recon incomplete: 2 ")


def test_services_beyond_the_request_limit_are_named(tmp_path, monkeypatch):
    ctx, store, calls = _ready(tmp_path, monkeypatch, pd_max_requests=2)
    for i in (2, 3, 4):
        _add_service(ctx, f"10.0.0.{i}", 80, "http")
    PdScan().run(ctx)
    assert len(_asked(calls, "httpx")) == 2
    note, = _left_out(store)
    assert note.evidence == "10.0.0.4:80" and "pd_max_requests" in note.detail


# --- the operator's stop ----------------------------------------------------
def test_a_stop_ends_the_work_and_names_what_is_missing(tmp_path, monkeypatch):
    ctx, store, calls = _ready(tmp_path, monkeypatch)
    for host, port in (("10.0.0.5", 80), ("10.0.0.5", 443), ("10.0.0.6", 80)):
        _add_service(ctx, host, port, "https" if port == 443 else "http")
    ctx.should_stop = lambda: len(calls) >= 1                    # while httpx is running
    PdScan().run(ctx)
    assert [c[0] for c in calls] == ["httpx"]                    # nothing more was started
    note, = _left_out(store)
    assert note.evidence == "10.0.0.5:80, 10.0.0.5:443, 10.0.0.6:80"
    assert "stopped" in note.detail and note.target == "10.0.0.0/24"


def test_every_tool_can_be_stopped_while_it_runs(tmp_path, monkeypatch):
    seen = {}

    def fake_exec(args, *, timeout, should_stop=None):
        seen[args[0]] = should_stop
        return 0, {"httpx": _H, "naabu": '{"host": "10.0.0.5", "port": 8080}'}.get(args[0], "")
    ctx, _store, _calls = _ready(tmp_path, monkeypatch, pd_use_naabu=True)
    monkeypatch.setattr(pd, "_exec", fake_exec)
    ctx.should_stop = lambda: False
    _add_service(ctx, "10.0.0.5", 8443, "https")
    PdScan().run(ctx)
    assert set(seen) == {"httpx", "tlsx", "nuclei", "naabu"}
    assert all(stop is ctx.should_stop for stop in seen.values())


# --- nuclei's time budget ---------------------------------------------------
def _slow_nuclei(monkeypatch, seconds, out="", rc=pd.TIMED_OUT):
    """nuclei uses up ``seconds`` of a fake clock; records the timeout it was given."""
    clock, given = [0.0], []
    monkeypatch.setattr(pd, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def fake_exec(args, *, timeout, should_stop=None):
        if args[0] != "nuclei":
            return 0, ""
        given.append(timeout)
        clock[0] += min(seconds, timeout)
        return rc, out
    monkeypatch.setattr(pd, "_exec", fake_exec)
    return given


def test_a_nuclei_that_fails_says_why(tmp_path, monkeypatch):
    ctx, store, _calls = _ready(tmp_path, monkeypatch)
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: ToolRun.of(
        1, "", "[FTL] no templates provided") if args[0] == "nuclei" else (0, ""))
    _add_service(ctx, "10.0.0.5", 80, "http")
    PdScan().run(ctx)
    note, = [f for f in store.findings() if f.title.startswith("Nuclei failed")]
    assert note.detail == "It ended with exit code 1 and no result: no templates provided."


def test_nuclei_is_given_the_folder_itself_not_a_link_to_it(tmp_path, monkeypatch):
    """It follows no link, says "no templates found" and ends."""
    real = tmp_path / "elsewhere"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    calls = []
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: calls.append(args) or (0, ""))
    pd.run_nuclei("http://10.0.0.5", Config(root=tmp_path, pd_templates_dir="link"), gate_ok=True)
    assert calls[0][calls[0].index("-t") + 1] == str(real)


def test_a_cut_off_nuclei_keeps_its_matches_and_says_so(tmp_path, monkeypatch):
    ctx, store, _calls = _ready(tmp_path, monkeypatch, pd_nuclei_timeout_seconds=300)
    _slow_nuclei(monkeypatch, 999, out=_N + '{"template-id": "half a li')
    _add_service(ctx, "10.0.0.5", 80, "http")
    PdScan().run(ctx)
    assert any("cve:CVE-2021-41773" in f.tags for f in store.findings())
    note, = [f for f in store.findings() if f.type == "scan_timeout"]
    assert note.severity == "info" and "300 s" in note.detail and "2 match(es)" in note.detail


@pytest.mark.parametrize("ports, note", [
    ([8080], "gave up on 10.0.0.5:8080, which stopped answering"),
    ([5814, 8080], "gave up on 10.0.0.5:8080, which stopped answering"),
    ([5814], "")])                       # a port of the host that only its templates try
def test_a_server_that_nuclei_gives_up_on_is_named(tmp_path, monkeypatch, ports, note):
    """It leaves it alone after 30 failures, and ends as if all had been checked."""
    ctx, store, _calls = _ready(tmp_path, monkeypatch)
    started = []

    def fake_exec(args, **kw):
        if args[0] != "nuclei":
            return 0, ""
        started.append(args)
        return ToolRun.of(0, _N, "".join(
            f"[INF] Skipped 10.0.0.5:{p} from target list as found unresponsive 30 times\n"
            for p in ports) + "[INF] Scan completed in 9s.")
    monkeypatch.setattr(pd, "_exec", fake_exec)
    for port in (80, 8080):
        _add_service(ctx, "10.0.0.5", port, "http")
    PdScan().run(ctx)
    said = [f.detail for f in store.findings() if f.type == "scan_timeout"]
    assert len(said) == bool(note) and all(note in s and "2 match(es)" in s for s in said)
    assert "-silent" not in started[0]                           # it would not say so


def test_every_web_server_of_a_host_gets_its_time(tmp_path, monkeypatch):
    ctx, _store, _calls = _ready(tmp_path, monkeypatch, pd_nuclei_timeout_seconds=300)
    ctx.enrichment = EnrichmentOptions(wall_clock_seconds=0)
    given = _slow_nuclei(monkeypatch, 999999)
    for port in (80, 8080, 8123):
        _add_service(ctx, "10.0.0.5", port, "http")
    _add_service(ctx, "10.0.0.6", 80, "http")
    PdScan().run(ctx)
    assert given == [900, 300]


def test_every_host_gets_its_share_of_the_run_budget(tmp_path, monkeypatch):
    # it used to be first come, first served: [300, 100], and nothing for the third
    ctx, store, _calls = _ready(tmp_path, monkeypatch, pd_nuclei_timeout_seconds=300,
                                pd_nuclei_budget_seconds=400)
    given = _slow_nuclei(monkeypatch, 999)
    for i in (2, 3, 4):
        _add_service(ctx, f"10.0.0.{i}", 80, "http")
    _add_service(ctx, "10.0.0.5", 993, "imaps")                  # no web server, no share
    PdScan().run(ctx)
    assert given == [133, 133, 134]
    assert not [f for f in store.findings() if f.type == "skipped"]


def test_the_share_of_a_host_is_that_of_its_web_servers(tmp_path, monkeypatch):
    ctx, _store, _calls = _ready(tmp_path, monkeypatch, pd_nuclei_budget_seconds=400)
    given = _slow_nuclei(monkeypatch, 999)
    for port in (80, 8080, 8123):
        _add_service(ctx, "10.0.0.2", port, "http")
    _add_service(ctx, "10.0.0.3", 80, "http")
    PdScan().run(ctx)
    assert given == [300, 100]


def test_time_a_host_does_not_need_goes_to_the_next_ones(tmp_path, monkeypatch):
    ctx, _store, _calls = _ready(tmp_path, monkeypatch, pd_nuclei_timeout_seconds=300,
                                 pd_nuclei_budget_seconds=400)
    given = _slow_nuclei(monkeypatch, 40, rc=0)
    for i in (2, 3, 4):
        _add_service(ctx, f"10.0.0.{i}", 80, "http")
    PdScan().run(ctx)
    assert given == [133, 180, 300]                              # 400/3, 360/2, 320 (max 300)


def test_hosts_a_spent_budget_leaves_out_are_named(tmp_path, monkeypatch):
    # less than 30 s is not worth starting nuclei for: some get that, the rest is told
    ctx, store, _calls = _ready(tmp_path, monkeypatch, pd_nuclei_budget_seconds=70)
    given = _slow_nuclei(monkeypatch, 999)
    for i in (2, 3, 4):
        _add_service(ctx, f"10.0.0.{i}", 80, "http")
    PdScan().run(ctx)
    assert given == [30, 30]
    left, = [f for f in store.findings() if f.type == "skipped"]
    assert left.target == "10.0.0.4" and "already spent" in left.detail


def test_a_timed_chain_gives_nuclei_at_most_half(tmp_path, monkeypatch):
    ctx, _store, _calls = _ready(tmp_path, monkeypatch, target="10.0.0.2",
                                 trigger={"port": 80, "options": {}})
    ctx.enrichment = EnrichmentOptions(wall_clock_seconds=240)
    given = _slow_nuclei(monkeypatch, 999)
    _add_service(ctx, "10.0.0.2", 80, "http")
    PdScan().run(ctx)
    assert given == [120]


def test_the_tasks_of_a_chain_share_nucleis_time(tmp_path, monkeypatch):
    # one task per host: each has to leave something for the hosts whose turn is to come
    ctx, _store, _calls = _ready(tmp_path, monkeypatch)
    ctx.enrichment = EnrichmentOptions(wall_clock_seconds=600)
    given = _slow_nuclei(monkeypatch, 999)
    for i in (2, 3, 4):
        _add_service(ctx, f"10.0.0.{i}", 80, "http")
    _add_service(ctx, "10.0.0.99", 80, "http")                   # the appliance: never probed
    for i in (2, 3, 4):
        ctx.target, ctx.trigger = f"10.0.0.{i}", {"port": 80, "options": {}}
        PdScan().run(ctx)
    assert given == [100, 100, 100]


def test_uncapped_profile_only_has_the_limit_per_web_server(tmp_path, monkeypatch):
    ctx, _store, _calls = _ready(tmp_path, monkeypatch)
    ctx.enrichment = EnrichmentOptions(wall_clock_seconds=0)
    given = _slow_nuclei(monkeypatch, 999)
    for i in range(2, 12):
        _add_service(ctx, f"10.0.0.{i}", 80, "http")
    PdScan().run(ctx)
    assert given == [420] * 10


def test_a_failing_nuclei_is_not_a_clean_result(tmp_path, monkeypatch):
    ctx, store, _calls = _ready(tmp_path, monkeypatch)
    _slow_nuclei(monkeypatch, 1, rc=2)
    _add_service(ctx, "10.0.0.5", 80, "http")
    PdScan().run(ctx)
    assert any(f.type == "module_status" and "exit code 2" in f.detail
               for f in store.findings())


# --- certificates -----------------------------------------------------------
def test_a_certificate_defect_detect_already_reported_is_not_repeated(tmp_path, monkeypatch):
    ctx, store, _calls = _ready(tmp_path, monkeypatch)
    _add_service(ctx, "10.0.0.5", 443, "https")
    store.add_finding(module="red.detect", type="tls-self-signed", severity="medium",
                      target="10.0.0.5", title="TLS certificate is self-signed (443/tcp)",
                      tags=["tls", "port:443"])
    PdScan().run(ctx)
    types = {f.type for f in store.findings()}
    assert "tls_self_signed" not in types and "tls_expired" in types


def test_certificate_names_reach_the_knowledge_base(tmp_path, monkeypatch):
    ctx, _store, _calls = _ready(tmp_path, monkeypatch)
    _add_service(ctx, "10.0.0.5", 443, "https")
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: (0, (
        '{"host":"10.0.0.5","port":443,"subject_cn":"a.lab.test",'
        '"subject_an":["a.lab.test","b.lab.test"]}') if args[0] == "tlsx" else ""))
    PdScan().run(ctx)
    cert, = ctx.kb.get_facts("tls_cert")
    assert cert.attributes["san"] == "a.lab.test,b.lab.test"
