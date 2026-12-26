# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Readiness: honest module availability, the age of the downloaded data, health.

Deterministic: every host primitive is monkeypatched. No scan, no network. The run lock,
which needs a second process, is tested in test_cli_v5.py.

Changed in v5 (audit tests-docs-arch-6): readiness used to keep its own copy of nine
modules' checks, and the copies had drifted (the Wi-Fi one never looked for airodump-ng).
It asks the module now, so the old tests that patched those copies (``R._euid``,
``R._in_group``, ``R.has_cap_net_raw``, kismet's ``detect_adapter``) became
``test_what_the_module_says_is_what_readiness_says``; the checks themselves are tested
with their modules. An unknown module used to count as runnable although every run drops
it: it is unavailable now.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

import pytest

import core.readiness as R
from core import registry
from core.config import Config
from core.module import Manifest, Module
from core.schema import RunResult
from core.store import Store
from core.vuln.sync import build_cache

NOW = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)
MODULES = sorted(n for n in registry.discover() if ".fake" not in n)


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


def _program(folder, name, text="#!/bin/sh\n"):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(text, encoding="utf-8")
    (folder / name).chmod(0o755)
    return str(folder / name)


@pytest.fixture
def tools(monkeypatch, tmp_path):
    """tools("httpx", "nuclei"): only these programs are on PATH."""
    def only(*present):
        folder = tmp_path / "-".join(("bin", *present))
        folder.mkdir(exist_ok=True)
        for name in present:
            _program(folder, name)
        monkeypatch.setenv("PATH", str(folder))
    return only


@pytest.fixture
def ready(monkeypatch):
    """Every module's own check says yes, so only what readiness adds decides."""
    for cls in registry.discover().values():
        monkeypatch.setattr(cls, "is_available", lambda self, ctx: (True, ""))


@pytest.fixture
def templates(monkeypatch):
    import core.projectdiscovery as pd
    import plugins.red.pd_scan as pd_scan
    state = {"present": True}
    for module in (pd, pd_scan):
        monkeypatch.setattr(module, "templates_present", lambda c: state["present"])
    return state


# --- the module's own check decides -----------------------------------------
@pytest.mark.parametrize("name", MODULES)
def test_what_the_module_says_is_what_readiness_says(monkeypatch, tmp_path, name):
    monkeypatch.setattr(registry.get(name), "is_available",
                        lambda self, ctx: (False, "no such adapter"))
    r = R.probe_module(_cfg(tmp_path), name)
    assert (r.ok, r.reason) == (False, "no such adapter")
    assert R.readiness_probe(_cfg(tmp_path))(name) == (False, "no such adapter")


def test_a_check_that_crashes_counts_as_unavailable_as_it_does_in_a_run(monkeypatch, tmp_path):
    def boom(self, ctx):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(registry.get("red.recon_nmap"), "is_available", boom)
    r = R.probe_module(_cfg(tmp_path), "red.recon_nmap")
    assert not r.ok and "kaboom" in r.reason


def test_a_module_that_is_not_registered_cannot_run(tmp_path):
    r = R.probe_module(_cfg(tmp_path), "red.not_a_module")
    assert not r.ok and "no such module" in r.reason


def test_a_missing_tool_names_the_setting_that_points_at_it(monkeypatch, tmp_path):
    cls = registry.get("blue.passive_intel")
    monkeypatch.setattr(cls, "is_available", lambda self, ctx: (False, "zeek not installed"))
    reason = R.probe_module(_cfg(tmp_path), "blue.passive_intel").reason
    assert reason.startswith("zeek not installed") and "SENTINEL_ZEEK_PATH" in reason
    # a tool without such a setting keeps its own words
    monkeypatch.setattr(cls, "is_available", lambda self, ctx: (False, "tshark not installed"))
    assert R.probe_module(_cfg(tmp_path), "blue.passive_intel").reason == "tshark not installed"


def test_every_module_is_reported(tmp_path, ready):
    assert set(R.all_module_readiness(_cfg(tmp_path))) >= set(MODULES)


def test_a_sensor_url_is_only_asked_when_that_is_wanted(monkeypatch, tmp_path):
    asked = []
    monkeypatch.setattr(registry.get("blue.esp_sensor"), "is_available",
                        lambda self, ctx: asked.append(1) or (False, "did not respond"))
    cfg = _cfg(tmp_path, esp_url="http://192.0.2.50")
    preview = R.probe_module(cfg, "blue.esp_sensor")
    assert preview.ok and preview.detail == "http://192.0.2.50" and not asked
    assert not R.probe_module(cfg, "blue.esp_sensor", contact=True).ok and asked


@pytest.mark.parametrize("live,url,said", [
    (True, "http://192.0.2.50", "live through the dashboard"), (False, "http://192.0.2.50", "http://192.0.2.50"),
    (False, "", "a scan opens the serial port itself")])
def test_it_says_how_a_scan_would_reach_the_sensor(monkeypatch, tmp_path, live, url, said):
    from core import esp_link
    monkeypatch.setattr(registry.get("blue.esp_sensor"), "is_available", lambda self, ctx: (True, ""))
    monkeypatch.setattr(esp_link, "link_state", lambda cfg, port: type("L", (), {"live": live})())
    assert R.probe_module(_cfg(tmp_path, esp_url=url), "blue.esp_sensor", contact=True).detail == said


def _engine(monkeypatch, parts=None, **board):
    from core.radio import client
    view = {k: client.complete(v, 0) for k, v in (parts or {}).items()}
    monkeypatch.setattr(client, "live", lambda config: client.Live(
        True, "", board={"talking": True, **board}, parts=view))


def test_without_the_radio_addition_an_alarm_is_judged_only_while_kismet_records(
        monkeypatch, tmp_path):
    from core import esp_link
    monkeypatch.setattr(registry.get("blue.esp_sensor"), "is_available", lambda self, ctx: (True, ""))
    monkeypatch.setattr(esp_link, "link_state", lambda cfg, port: type("L", (), {"live": True})())

    def said(**over):
        return R.probe_module(_cfg(tmp_path, **over), "blue.esp_sensor").detail
    _engine(monkeypatch, addition=False)
    assert said() == "limited: alarms can only be judged while Kismet records"
    assert said(radio_enabled=False) == "live through the dashboard"
    _engine(monkeypatch, addition=True)
    assert said() == "live through the dashboard"


@pytest.mark.parametrize("step, key", [
    ("blue.radio_guard", "guard"), ("blue.ear_check", "ears"), ("blue.jam_check", "jam")])
def test_a_feature_that_still_learns_is_limited_and_nothing_else_is(monkeypatch, tmp_path, step,
                                                                    key):
    monkeypatch.setattr(registry.get(step), "is_available", lambda self, ctx: (True, ""))
    for state, detail in (("learning", "limited: It learns."), ("ok", ""), ("waiting", "")):
        _engine(monkeypatch, {key: {"state": state, "why": "It learns."}})
        r = R.probe_module(_cfg(tmp_path), step)
        assert r.ok and r.detail == detail


# --- the tools a module starts -----------------------------------------------
def test_vhost_needs_httpx(tmp_path, tools):
    tools("httpx")
    assert R.probe_module(_cfg(tmp_path), "red.vhost_enum").ok
    tools()
    r = R.probe_module(_cfg(tmp_path), "red.vhost_enum")
    assert not r.ok and r.reason.startswith("httpx not installed")
    assert "SENTINEL_HTTPX_PATH" in r.reason


def test_the_python_httpx_command_is_not_the_scanner(monkeypatch, tmp_path):
    _program(tmp_path / "venv", "httpx", f"#!{sys.executable}\nfrom httpx import main\n")
    monkeypatch.setenv("PATH", str(tmp_path / "venv"))
    r = R.probe_module(_cfg(tmp_path), "red.vhost_enum")
    assert not r.ok and "Python client" in r.reason
    # a configured path is taken at its word, and one further along PATH is found
    real = _program(tmp_path / "pd", "httpx")
    assert R.probe_module(_cfg(tmp_path, httpx_path=real), "red.vhost_enum").ok
    monkeypatch.setenv("PATH", os.pathsep.join((str(tmp_path / "venv"), str(tmp_path / "pd"))))
    assert R.probe_module(_cfg(tmp_path), "red.vhost_enum").ok


def test_cve_verify_says_which_half_works(tmp_path, tools, templates):
    def probe(**over):
        return R.probe_module(_cfg(tmp_path, **over), "red.cve_verify")
    tools("nuclei", "searchsploit")
    assert probe().ok and probe().detail == ""
    tools("nuclei")
    assert probe().ok and probe().detail.startswith("limited: searchsploit not installed")
    tools("searchsploit")
    r = probe()
    assert not r.ok and "nuclei not installed" in r.reason
    assert "only the offline exploit lookup runs" in r.reason
    tools()
    assert "exploit lookup runs" not in probe().reason        # nothing is left to run
    tools("nuclei", "searchsploit")
    templates["present"] = False
    assert not probe().ok and "sentinel pd-update" in probe().reason
    assert probe(cve_verify_enabled=False).ok                 # needs no templates
    assert not probe(cve_verify_enabled=False, exploit_lookup_enabled=False).ok


def test_pd_scan_tools_and_templates(tmp_path, tools, templates):
    every = ("httpx", "nuclei", "tlsx")

    def probe(*present):
        tools(*present)
        return R.probe_module(_cfg(tmp_path), "red.pd_scan")
    assert probe(*every).detail == ""
    assert probe("httpx", "nuclei").ok and "tlsx not installed" in probe("httpx", "nuclei").detail
    assert "httpx not installed" in probe("nuclei", "tlsx").reason
    assert "nuclei not installed" in probe("httpx", "tlsx").reason
    templates["present"] = False
    assert not probe(*every).ok and "templates" in probe(*every).reason


def test_name_discovery_without_tlsx_is_limited_not_missing(tmp_path, tools):
    tools()                                                   # it had no check at all before
    r = R.probe_module(_cfg(tmp_path), "red.name_discovery")
    assert r.ok and r.detail.startswith("limited: tlsx not installed")


@pytest.mark.parametrize("name, switch", [
    ("red.nse_enum", "nse_enum_enabled"), ("red.vhost_enum", "vhost_enum_enabled"),
    ("red.name_discovery", "name_discovery_enabled"), ("red.pd_scan", "pd_enabled"),
    ("blue.device_enrich", "device_enrich_enabled")])
def test_a_module_switched_off_in_the_settings_says_so_itself(tmp_path, tools, templates,
                                                              name, switch):
    tools("nmap", "httpx", "nuclei", "tlsx")
    r = R.probe_module(_cfg(tmp_path, **{switch: False}), name)
    assert not r.ok and "disabled" in r.reason and switch in r.reason


def test_device_enrich_needs_a_list_of_makers(tmp_path, ready):
    from core.oui import list_path
    cfg = _cfg(tmp_path, oui_db_path="")
    r = R.probe_module(cfg, "blue.device_enrich")
    assert not r.ok and "sentinel oui-update" in r.reason
    oui = tmp_path / "oui.txt"
    oui.write_text("00-11-22  Example Corp\n", encoding="utf-8")
    assert R.probe_module(_cfg(tmp_path, oui_db_path=str(oui)), "blue.device_enrich").ok
    list_path(cfg).parent.mkdir(parents=True, exist_ok=True)
    list_path(cfg).write_text("00:11:22\tEx\tExample Corp\n", encoding="utf-8")
    assert R.probe_module(cfg, "blue.device_enrich").detail == str(list_path(cfg))


def test_vuln_match_needs_a_cache_with_cves_in_it(tmp_path, ready):
    cfg = _cfg(tmp_path)
    assert "no local vulnerability database" in R.probe_module(cfg, "blue.vuln_match").reason
    _vuln_cache(cfg, nvd=None)
    assert "is empty" in R.probe_module(cfg, "blue.vuln_match").reason
    assert R.cve_gaps(cfg) == ("", "")           # nothing there is not "incomplete"
    _vuln_cache(cfg)
    r = R.probe_module(cfg, "blue.vuln_match")
    assert r.ok and r.detail == "NVD 2026-12-18" and R.cve_gaps(cfg) == ("", "")


@pytest.mark.parametrize("held, says", [
    ({"years": [2025, 2026]}, "CVE years 2002-2024 are missing (only 2025-2026 loaded)"),
    ({"kev": ("CVE-2024-0001", "CVE-2020-9999", "CVE-2021-9999")}, "2 of 3 known-exploited")])
def test_an_incomplete_cve_cache_is_limited_and_says_what_to_do(tmp_path, ready, held, says):
    """It matches something, so it is available; but "no known CVE" means little then."""
    cfg = _cfg(tmp_path)
    _vuln_cache(cfg, **held)
    r = R.probe_module(cfg, "blue.vuln_match")
    assert r.ok and r.detail.startswith("limited: the CVE data is incomplete: ")
    # when every year is there, fetching the missing ones would not help
    command = "sentinel vuln-sync --missing" if "years" in held else "sentinel vuln-sync"
    assert says in r.detail and f"(run `{command}`)" in r.detail
    assert R.cve_gaps(cfg)[1] == command


def test_cve_data_that_cannot_be_read_never_breaks_the_page(tmp_path):
    cfg = _cfg(tmp_path)
    db = cfg.root / cfg.vuln_db_path
    db.parent.mkdir(parents=True)
    db.write_bytes(b"not a database, but quite long enough to be opened as one" * 20)
    assert R.cve_gaps(cfg) == ("", "")


def test_a_probe_that_crashes_never_breaks_the_page(monkeypatch, tmp_path, ready):
    def boom(_name, _cfg):
        raise RuntimeError("kaboom")
    monkeypatch.setitem(R._PROBES, "blue.vuln_match", boom)
    assert R.probe_module(_cfg(tmp_path), "blue.vuln_match").ok


def test_the_plan_preview_uses_it(tmp_path, ready):
    from core.goals import resolve_plan
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "vuln_audit: { profile: deep, steps: [red.recon_nmap, red.detect, blue.vuln_match] }\n",
        encoding="utf-8")
    cfg = _cfg(tmp_path)
    plan = resolve_plan(cfg, "assess", scope=["192.0.2.0/24"], readiness=R.readiness_probe(cfg))
    by = {s.module: s for s in plan.steps}
    assert by["red.recon_nmap"].available is True
    assert by["blue.vuln_match"].available is False


# --- a module that is switched off in its manifest ---------------------------
def test_a_disabled_module_is_listed_but_never_available(monkeypatch, tmp_path):
    monkeypatch.setattr(registry, "_REG", dict(registry._REG))

    def make(name, enabled):
        @registry.register
        class Fake(Module):
            manifest = Manifest(name=name, category="red", title="Fake", description="",
                                enabled=enabled)

            def is_available(self, ctx):
                return (True, "")

            def run(self, ctx):
                raise AssertionError("must not run")
    make("red.fake_on", True)
    make("red.fake_off", False)
    assert R.probe_module(_cfg(tmp_path), "red.fake_on").ok
    r = R.probe_module(_cfg(tmp_path), "red.fake_off")
    assert not r.ok and "enabled=False" in r.reason


# --- the age of the feeds ----------------------------------------------------
def _vuln_cache(cfg, *, nvd="2026-12-18", epss="2026-12-19", synced="2026-12-19T03:00:00Z",
                kev=("CVE-2024-0001",), years=range(2002, 2027)):
    """A small cache, one CVE for each of these years, whose sources carry their own dates."""
    items = [{"id": f"CVE-{year}-0001", "descriptions": [], "metrics": {}, "configurations": []}
             for year in years]
    build_cache(
        cfg.root / cfg.vuln_db_path, now=synced,
        nvd=nvd and {"timestamp": f"{nvd}T00:00:00", "cve_items": items},
        epss=epss and f"#score_date:{epss}\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n",
        kev={"dateReleased": "2026-12-01T00:00:00Z",
             "vulnerabilities": [{"cveID": cve} for cve in kev]})


def _ruleset(cfg, date):
    d = cfg.root / cfg.ids_ruleset_dir
    d.mkdir(parents=True, exist_ok=True)
    (d / "suricata.rules").write_text("alert ip any any -> any any (sid:1;)\n", encoding="utf-8")
    if date:                                 # as core.suricata.update_ruleset writes it
        (d / "meta.json").write_text(json.dumps({"date": date, "count": 1}), encoding="utf-8")
    return d


def _dated(path, day):
    at = datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()
    os.utime(path, (at, at))


def _templates(cfg, written):
    d = cfg.root / cfg.pd_templates_dir
    (d / "http").mkdir(parents=True, exist_ok=True)
    (d / "http" / "x.yaml").write_text("id: x\n", encoding="utf-8")
    (d / "templates-checksum.txt").write_text("http/x.yaml:0\n", encoding="utf-8")
    _dated(d / "templates-checksum.txt", written)
    return d


def _ages(cfg):
    return {f.key: (f.date, f.age_days, f.old) for f in R.feeds(cfg, NOW)}


def test_feed_ages_come_from_the_data_itself(tmp_path):
    cfg = _cfg(tmp_path)
    _vuln_cache(cfg)
    _ruleset(cfg, "2026-12-04T09:32:12Z")
    _templates(cfg, "2026-12-05")
    assert _ages(cfg) == {
        "nvd": ("2026-12-18", 2, False), "epss": ("2026-12-19", 1, False),
        # CISA only re-dates its catalogue when it adds something: its age is the fetch
        "kev": ("2026-12-19", 1, False),
        "ids": ("2026-12-04", 16, True), "nuclei": ("2026-12-05", 15, True),
        "makers": ("", None, False)}


@pytest.mark.parametrize("date, age, old", [("2026-12-13", 7, False), ("2026-06-23", 180, False),
                                            ("2026-06-22", 181, True)])
def test_the_list_of_makers_stays_good_for_half_a_year(tmp_path, date, age, old):
    from core.oui import list_path
    cfg = _cfg(tmp_path)
    list_path(cfg).parent.mkdir(parents=True, exist_ok=True)
    list_path(cfg).write_text("00:11:22\tEx\tExample\n", encoding="utf-8")
    _dated(list_path(cfg), date)
    assert _ages(cfg)["makers"] == (date, age, old)
    # it hides no weakness, so no run is said to rest on old data because of it
    store = _store(tmp_path, steps=[("red.recon_nmap", "ran"), ("blue.device_enrich", "ran")])
    assert R.report_old_feeds(store, cfg, NOW) == [] and store.findings() == []


def test_a_mirror_that_stopped_updating_is_old_however_recent_the_sync(tmp_path):
    cfg = _cfg(tmp_path)
    _vuln_cache(cfg, nvd="2026-06-01", synced="2026-12-19T03:00:00Z")
    assert _ages(cfg)["nvd"] == ("2026-06-01", 202, True)


@pytest.mark.parametrize("date, age, old", [
    ("2026-12-06", 14, False), ("2026-12-05", 15, True),      # the limit itself is fine
    ("2027-03-01", 0, False)])                                # a clock that is behind
def test_older_than_fourteen_days_is_old(tmp_path, date, age, old):
    cfg = _cfg(tmp_path)
    _ruleset(cfg, date)
    assert _ages(cfg)["ids"] == (date, age, old)


def test_a_ruleset_without_a_date_is_dated_by_its_file(tmp_path):
    cfg = _cfg(tmp_path)
    _dated(_ruleset(cfg, None) / "suricata.rules", "2026-11-20")
    assert _ages(cfg)["ids"] == ("2026-11-20", 30, True)


def test_a_confirmed_update_counts_even_when_no_template_changed(tmp_path):
    cfg = _cfg(tmp_path)
    folder = _templates(cfg, "2026-12-01")
    assert _ages(cfg)["nuclei"] == ("2026-12-01", 19, True)
    stamp = R.nuclei_stamp_path(cfg)
    assert stamp.parent == folder.parent                 # nuclei must not load it
    stamp.write_text('{"date": "2026-12-19T04:30:00Z"}', encoding="utf-8")
    assert _ages(cfg)["nuclei"] == ("2026-12-19", 1, False)
    stamp.write_text("not json", encoding="utf-8")
    assert _ages(cfg)["nuclei"] == ("2026-12-01", 19, True)


def test_missing_feeds_are_missing_not_old(tmp_path):
    feeds = R.feeds(_cfg(tmp_path), NOW)
    assert [f.key for f in feeds] == ["nvd", "epss", "kev", "ids", "nuclei", "makers"]
    assert not any(f.present or f.old for f in feeds)


# --- the notice in the run ---------------------------------------------------
def _store(tmp_path, steps=(), chain=()):
    run = RunResult(run_id="r1", workflow="vuln_audit", target="192.0.2.0/24",
                    started_at="2026-12-20T09:00:00Z")
    run.stats = {"steps": [{"module": m, "status": s} for m, s in steps],
                 "chain": {"rules": {f"rule-{m}": {"module": m, "ran": n} for m, n in chain}}}
    return Store(run, tmp_path / "r1.json")


def test_a_run_that_used_old_data_says_so_once(tmp_path):
    from reporting.risk import finding_class, score
    cfg = _cfg(tmp_path)
    _vuln_cache(cfg, nvd="2026-12-01", epss="2026-12-01", synced="2026-12-01T03:00:00Z")
    _ruleset(cfg, "2026-11-01")
    store = _store(tmp_path, steps=[("red.recon_nmap", "ran"), ("blue.vuln_match", "ran")])
    assert [f.key for f in R.report_old_feeds(store, cfg, NOW)] == ["nvd", "epss", "kev"]
    assert R.report_old_feeds(store, cfg, NOW) == []
    (found,) = store.findings()
    assert (found.severity, found.type) == ("low", "module_status")
    assert "2026-12-01" in found.detail and "sentinel feeds --update" in found.detail
    # no IDS ran, so its old rules are nobody's business here
    assert "Suricata" not in found.detail
    assert [f["key"] for f in store.annotation("feeds")] == ["nvd", "epss", "kev"]
    # a note about the scan: it must never cost the network a grade
    as_dict = {"type": found.type, "severity": "low", "module": found.module,
               "tags": found.tags, "title": found.title}
    assert finding_class(as_dict) == "notice" and score([as_dict]) == 0


def test_a_follow_up_counts_like_a_step(tmp_path):
    cfg = _cfg(tmp_path)
    _templates(cfg, "2026-11-01")
    idle = _store(tmp_path, steps=[("red.recon_nmap", "ran"), ("red.pd_scan", "skipped")],
                  chain=[("red.cve_verify", 0)])
    assert R.report_old_feeds(idle, cfg, NOW) == [] and not idle.findings()
    used = _store(tmp_path, steps=[("red.recon_nmap", "ran")], chain=[("red.cve_verify", 3)])
    assert [f.key for f in R.report_old_feeds(used, cfg, NOW)] == ["nuclei"]


def test_fresh_data_is_recorded_without_a_finding(tmp_path):
    cfg = _cfg(tmp_path)
    _vuln_cache(cfg)
    store = _store(tmp_path, steps=[("blue.vuln_match", "ran")])
    assert R.report_old_feeds(store, cfg, NOW) == [] and store.findings() == []
    assert {f["key"]: f["age_days"] for f in store.annotation("feeds")} == \
        {"nvd": 2, "epss": 1, "kev": 1}


# --- appliance health -------------------------------------------------------
def test_system_health_shape(monkeypatch, tmp_path):
    monkeypatch.setattr(R, "_free_disk_bytes", lambda root: 5_000_000_000)
    monkeypatch.setattr(R, "_free_mem_bytes", lambda: 1_200_000_000)
    monkeypatch.setattr(R, "_service_active", lambda n: True)
    h = R.system_health(_cfg(tmp_path))
    assert h["free_disk_bytes"] == 5_000_000_000
    assert h["free_mem_bytes"] == 1_200_000_000
    assert h["dashboard_active"] is True and h["tunnel_active"] is True
    assert h["caches"] == {"nuclei_templates": False}
    assert [f["key"] for f in h["feeds"]] == ["nvd", "epss", "kev", "ids", "nuclei", "makers"]


def test_health_shows_the_date_of_the_ids_rules(monkeypatch, tmp_path):
    # It was always blank: readiness read "data_date", ids-update writes "date".
    monkeypatch.setattr(R, "_service_active", lambda n: None)
    cfg = _cfg(tmp_path)
    _ruleset(cfg, "2026-12-04T09:32:12Z")
    _vuln_cache(cfg)
    caches = R.system_health(cfg)["caches"]
    assert caches["suricata_ruleset"] == "2026-12-04"
    assert caches["vuln"] == {"nvd": "2026-12-18", "epss": "2026-12-19", "kev": "2026-12-19"}
