# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.tripwire: the cases since the last scan as findings, and the two stories that
correlation makes of them. All devices are invented."""
from __future__ import annotations

import logging
import time
from types import SimpleNamespace

import pytest

from core.config import Config
from core.correlate import run_correlation
from core.radio import files
from core.schema import RunResult
from core.store import Store
from core.tripwire import limits, scan, settings, shelf
from plugins.blue.tripwire import EACH_MAX, Tripwire
from tests.tripwire.test_view import LAMP, NOW, PHONE, case, running

HOUR = 3600


@pytest.fixture
def config(tmp_path):
    return Config(root=tmp_path)


def listened(config, *spans):
    settings.folder(config).mkdir(parents=True, exist_ok=True)
    files.write_json(settings.folder(config) / "listened.json",
                     {"spans": [[NOW - a, NOW - b, ""] for a, b in spans]})


def run(config, module=None, prepare=lambda store: None):
    """One scan with this step."""
    record = RunResult(run_id="r", workflow="full_audit", target="192.0.2.0/24", started_at="")
    store = Store(record, config.root / "run.json")
    ctx = SimpleNamespace(config=config, store=store, log=logging.getLogger("test"), kb=None)
    prepare(store)
    module = module or Tripwire()
    assert module.is_available(ctx) == (True, "")
    module.run(ctx)
    return ctx


def told(ctx):
    return [(f.type, f.severity, f.target) for f in ctx.store.findings()]


def test_each_level_is_a_finding_of_its_own(config):
    listened(config, (5 * HOUR, 0))
    running(config, case("aaaa", asked=120), case("bbbb", PHONE, "192.0.2.21", doors=["camera"],
                                                  typed=True),
            case("cccc", "", "192.0.2.22", doors=["ftp"]))
    ctx = run(config)
    assert told(ctx) == [("tripwire_login", "high", "192.0.2.21"),
                         ("tripwire_search", "medium", "192.0.2.20"),
                         ("tripwire_touch", "info", "192.0.2.22")]
    login = ctx.store.findings()[0]
    assert "tried to sign in at the false camera page" in login.title
    assert "What was typed is not kept" in login.detail and "\nRemediation: " in login.detail
    assert f"mac={PHONE}" in login.evidence and f"mac:{PHONE}" in login.tags
    rec = ctx.store.annotation("tripwire")
    assert (rec["cases_n"], rec["expected_n"], rec["by_level"]) == (3, 0, {"1": 1, "2": 1, "3": 1})
    assert rec["on"] and rec["listens"] and abs(rec["heard_s"] - 5 * HOUR) < 5


def test_a_case_belongs_to_the_host_with_its_hardware_address(config):
    running(config, case(asked=120), case("bbbb", PHONE, "192.0.2.21", doors=["ftp"]))

    def met(store):
        store.add_asset("192.0.2.77", mac=LAMP.lower(), alive=True)       # it has moved since
        store.add_asset("192.0.2.30", mac=PHONE, alive=True)              # two for one address:
        store.add_asset("192.0.2.31", mac=PHONE, alive=True)              # nobody knows whose
    ctx = run(config, prepare=met)
    assert {f.target for f in ctx.store.findings()} == {"192.0.2.77", "192.0.2.21"}
    assert "asset:192.0.2.77" in ctx.store.findings()[0].tags


def test_the_next_owner_of_an_address_is_not_blamed(config, rules):
    """The visitor of three days ago had .20. Today another device has it, with a weakness."""
    running(config, case(doors=["camera"], typed=True), case("bbbb", "", "192.0.2.31", asked=120))

    def met(store):
        store.add_asset("192.0.2.20", mac=PHONE, alive=True)
        vuln(store, "kev")
    ctx = run(config, prepare=met)
    assert told(ctx)[1:] == [("tripwire_login", "high", LAMP), ("tripwire_search", "medium", "192.0.2.31")]
    assert not any(t.startswith("asset:") for f in ctx.store.findings() for t in f.tags)
    assert chains(ctx) == {}


def test_only_what_no_scan_has_told_yet(config):
    running(config, case("aaaa", asked=120, ago=60))
    assert len(told(run(config))) == 1
    assert told(run(config)) == []                       # the next scan: nothing new
    running(config, case("aaaa", asked=120, ago=60), case(
        "bbbb", doors=["ftp"], ago=NOW - time.time()))
    assert [t[0] for t in told(run(config))] == ["tripwire_touch"]


def test_the_first_scan_looks_back_a_week_and_no_further(config):
    running(config, case("aaaa", asked=120, ago=8 * limits.DAY), case(
        "bbbb", asked=120, ago=6 * limits.DAY))
    ctx = run(config)
    assert len(told(ctx)) == 1
    assert ctx.store.annotation("tripwire")["window_s"] == scan.DAYS * limits.DAY


def test_what_is_all_right_and_the_own_test_are_no_findings(config):
    own = case("bbbb", "", "192.0.2.10", doors=["camera"], typed=True)
    own["test"] = True
    running(config, case(asked=120), own)
    settings.expect(config, LAMP, "search", "lamp", NOW)
    ctx = run(config)
    assert told(ctx) == []
    rec = ctx.store.annotation("tripwire")
    assert (rec["cases_n"], rec["expected_n"]) == (0, 1)


def test_a_flood_of_cases_stays_short_and_is_counted(config):
    many = [case(f"aa{i:02d}", f"02:00:00:00:01:{i:02d}", f"192.0.2.{i + 20}", doors=["ftp"])
            for i in range(30)]
    running(config, *many)
    ctx = run(config)
    assert len(told(ctx)) == EACH_MAX
    assert "25 more cases like it" in ctx.store.findings()[-1].detail
    rec = ctx.store.annotation("tripwire")
    assert rec["cases_n"] == 30 and len(rec["cases"]) == scan.CASES_MOST


def test_available_says_why_not(config):
    ctx = SimpleNamespace(config=config)
    assert Tripwire().is_available(ctx) == (False, "the Tripwire is switched off (page Tripwire)")
    settings.switch(config, True)
    ok, why = Tripwire().is_available(ctx)
    assert not ok and why
    listened(config, (3 * HOUR, 2 * HOUR))               # it did listen, and stopped
    assert Tripwire().is_available(ctx) == (True, "")
    settings.switch(config, False)
    assert Tripwire().is_available(ctx)[0] is False      # switched off, and nothing happened
    shelf.add(config, case(asked=120))
    assert Tripwire().is_available(ctx) == (True, "")    # switched off after it happened


def test_the_report_hears_that_it_was_deaf(config):
    listened(config, (5 * HOUR, 0))
    running(config)
    assert run(config).store.annotation("tripwire")["deaf"] is False
    running(config, ears={"ask": {"on": False, "why": "no right"}})
    assert run(config).store.annotation("tripwire")["deaf"] is True


def test_damaged_files_never_stop_a_scan(config, monkeypatch):
    folder = settings.folder(config)
    running(config, case(asked=120))
    (folder / "reported.json").write_text("[1")
    (folder / "listened.json").write_text('{"spans": "x"}')
    assert len(told(run(config))) == 1
    monkeypatch.setattr(scan, "since_last", lambda *a: 1 / 0)
    ctx = run(config, prepare=lambda s: shelf.add(config, case("bbbb", asked=99, ago=NOW - time.time())))
    assert told(ctx) == [("module_error", "low", "Tripwire")]


# --------------------------------------------------------------------------- the two stories
def chains(ctx):
    run_correlation(ctx)
    return {f.type: f for f in ctx.store.findings() if "chain" in f.tags}


@pytest.fixture
def rules(config, monkeypatch):
    from core import correlate
    from tests.core.test_correlate_rules import _rules
    monkeypatch.setattr(correlate, "load_rules", lambda *a, _r=_rules(): _r)


def vuln(store, *tags):
    store.add_finding("blue.vuln_match", "vuln", "high", "192.0.2.20", "Old program",
                      tags=["vuln", "cve:CVE-2020-0001", *tags])


@pytest.mark.parametrize("what,tags,yes", [
    ({"asked": 120}, ["kev"], True), ({"doors": ["camera"], "typed": True}, ["kev"], True),
    ({"doors": ["camera"]}, ["kev"], False),             # one touch is not enough
    ({"asked": 120}, [], False)])                        # nor is any weakness
def test_a_weak_device_that_searched_is_probably_taken_over(config, rules, what, tags, yes):
    def met(store):
        store.add_asset("192.0.2.20", mac=LAMP, alive=True)
        vuln(store, *tags)
    running(config, case(**what))
    found = chains(run(config, prepare=met))
    assert ("tripwire_search_from_weak_device" in found) is yes
    if yes:
        story = found["tripwire_search_from_weak_device"]
        assert story.severity == "critical" and story.target == "192.0.2.20"
        assert "CVE-2020-0001" in story.detail and "Take it off the network first" in story.detail


def test_a_new_device_that_touched_a_false_door(config, rules):
    running(config, case(doors=["ftp"]))

    def new(store):
        store.add_finding("blue.radio_guard", "radio_new_device", "low", LAMP, "An unknown device")
    found = chains(run(config, prepare=new))
    assert set(found) == {"tripwire_new_device"}
    assert LAMP in found["tripwire_new_device"].detail
