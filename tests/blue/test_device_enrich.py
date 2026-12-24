"""blue.device_enrich (E6): MAC->vendor/device-type, rogue-device signal, absent-OUI
skip, scope-lock, shipped rule. Offline; no network."""
from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.kb import Fact, KnowledgeBase, RunKB, make_key
from core.schema import RunResult
from core.store import Store
from core.triggers import TriggerEngine, load_rules
from plugins.blue.device_enrich import DeviceEnrich

@pytest.fixture(autouse=True)
def _fixed_interfaces(monkeypatch):
    """The machine the tests run on may itself be on one of the networks used here."""
    import core.scope as scope
    monkeypatch.setattr(scope, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


REPO = Path(__file__).resolve().parents[2]
_MANUF = "00:11:22\tAcme\tAcme Networks Inc\nA8-BB-CC\tHik\tHikvision Digital\n"


def _oui(tmp_path):
    p = tmp_path / "manuf"
    p.write_text(_MANUF, encoding="utf-8")
    return str(p)


def _ctx(tmp_path, cfg, *, target="10.77.1.0/24", trigger=None):
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=None, log=logging.getLogger("t.de"))
    return ctx, store


def test_vendor_and_device_type(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path=_oui(tmp_path))
    ctx, store = _ctx(tmp_path, cfg)
    ctx.kb.add_fact("host", {"ip": "10.77.1.5", "mac": "A8:BB:CC:00:00:01"},
                    source_module="blue.capture_tshark")
    DeviceEnrich().run(ctx)
    ident = [f for f in store.findings() if f.type == "device_identified"]
    assert ident and "Hikvision" in ident[0].title and "camera" in ident[0].title
    obs = [f for f in ctx.kb.get_facts("observation") if f.attributes.get("type") == "device"]
    assert obs and obs[0].attributes["device_type"] == "camera"


def test_rogue_device_signal(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path=_oui(tmp_path),
                 device_expected_vendors="Acme Networks")
    ctx, store = _ctx(tmp_path, cfg)
    ctx.kb.add_fact("host", {"ip": "10.77.1.6", "mac": "A8:BB:CC:00:00:02"},   # Hikvision
                    source_module="blue.capture_tshark")
    DeviceEnrich().run(ctx)
    assert any(f.type == "rogue_device" for f in store.findings())


def test_a_system_guess_is_left_where_recon_put_it(tmp_path):
    ctx, store = _ctx(tmp_path, Config(root=tmp_path))
    ctx.kb.add_fact("host", {"ip": "10.77.1.7", "os_guess": "Linux 5.x"},
                    source_module="red.recon_nmap")
    DeviceEnrich().run(ctx)
    assert ctx.kb.get_facts("observation") == [] and store.findings() == []


def test_absent_oui_is_silent_when_triggered(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path="")         # no DB
    ctx, store = _ctx(tmp_path, cfg, target="10.77.1.5",
                      trigger={"rule": "device-enrich-host", "options": {"mode": "device"},
                               "depth": 1})
    ctx.kb.add_fact("host", {"ip": "10.77.1.5", "mac": "A8:BB:CC:00:00:01"},
                    source_module="blue.capture_tshark")
    DeviceEnrich().run(ctx)
    assert store.findings() == []                        # silent, no device finding/skip


def test_scope_lock_standalone(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path=_oui(tmp_path))
    ctx, store = _ctx(tmp_path, cfg)
    ctx.kb.add_fact("host", {"ip": "10.77.1.5", "mac": "00:11:22:00:00:01"},
                    source_module="blue.capture_tshark")                  # in scope
    ctx.kb.add_fact("host", {"ip": "8.8.8.8", "mac": "A8:BB:CC:00:00:09", "in_scope": False},
                    source_module="blue.passive_intel")                   # out of scope
    DeviceEnrich().run(ctx)
    targets = {f.target for f in store.findings() if f.type == "device_identified"}
    assert "10.77.1.5" in targets and "8.8.8.8" not in targets


def test_the_shipped_rule_fires_once_for_a_host():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    h = Fact(run_id="r", kind="host", key=make_key("host", {"ip": "10.77.1.5"}),
             attributes={"ip": "10.77.1.5", "mac": "A8:BB:CC:00:00:01",
                         "os_guess": "Linux", "in_scope": True},
             source_module="blue.passive_intel", confidence=0.7)
    # one follow-up per host, not one more for each thing known about it
    assert [t.rule_id for t in eng.propose([h], 1)
            if t.module == "blue.device_enrich"] == ["device-enrich-host"]


# --- self-assigned MACs -----------------------------------------------------
def test_private_mac_is_marked_and_never_given_a_vendor(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path=_oui(tmp_path))
    ctx, store = _ctx(tmp_path, cfg, target="10.0.0.0/24")
    ctx.kb.add_fact("host", {"ip": "10.0.0.5", "mac": "02:00:00:00:00:01",
                             "hostname": "someones-iphone"})
    DeviceEnrich().run(ctx)
    asset, = store.assets()
    assert asset.vendor == "" and asset.extra["private_mac"] is True
    assert asset.device_type == "phone"                     # from its name, not its MAC
    fact, = [f for f in ctx.kb.get_facts("observation") if f.attributes["type"] == "device"]
    assert fact.attributes["private_mac"] is True and "vendor" not in fact.attributes
    assert store.findings() == []                           # not a weakness, not a rogue


def test_private_mac_cannot_be_checked_against_the_allow_list(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path=_oui(tmp_path), device_expected_vendors="Acme")
    ctx, store = _ctx(tmp_path, cfg, target="10.0.0.0/24")
    ctx.kb.add_fact("host", {"ip": "10.0.0.5", "mac": "02:00:00:00:00:01"})
    DeviceEnrich().run(ctx)
    found, = store.findings()
    assert (found.type, found.severity) == ("device_unverified", "info")


def test_an_already_known_vendor_wins_over_the_private_bit(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path=_oui(tmp_path))
    ctx, store = _ctx(tmp_path, cfg, target="10.0.0.0/24")
    ctx.kb.add_fact("host", {"ip": "10.0.0.5", "mac": "A8:BB:CC:00:00:01"})   # in the DB
    ctx.kb.add_fact("host", {"ip": "10.0.0.6", "mac": "02:00:00:00:00:01", "vendor": "QEMU"})
    DeviceEnrich().run(ctx)
    assert {a.ip: a.vendor for a in store.assets()} == {"10.0.0.5": "Hikvision Digital",
                                                        "10.0.0.6": "QEMU"}
    assert not any(a.extra.get("private_mac") for a in store.assets())


# --- which hosts, and until when ---------------------------------------------
MADE_UP = "02:00:00:00:00:01"            # needs no list of makers to be told apart


def _typed(ctx):
    return {f.attributes["host"] for f in ctx.kb.get_facts("observation")}


def test_every_host_of_the_scope_and_no_other(tmp_path):
    # The scope ends inside the network, so .63 and .64 are ordinary hosts, and it is
    # narrower than the launch target. A sensor's mark never widens it.
    ctx, _store = _ctx(tmp_path, Config(root=tmp_path), target="10.0.0.0/24")
    ctx.scope = ["10.0.0.0/26", "10.0.0.63/32"]
    for i in (5, 63, 64, 200):
        ctx.kb.add_fact("host", {"ip": f"10.0.0.{i}", "mac": MADE_UP, "in_scope": True})
    DeviceEnrich().run(ctx)
    assert _typed(ctx) == {"10.0.0.5", "10.0.0.63"}


def test_without_a_scope_the_target_or_the_mark_decides(tmp_path):
    ctx, _store = _ctx(tmp_path, Config(root=tmp_path), target="10.0.0.0/25")
    ctx.scope = []
    for ip, marked in (("10.0.0.5", False), ("10.0.0.200", True), ("10.0.0.201", False)):
        ctx.kb.add_fact("host", {"ip": ip, "mac": MADE_UP, "in_scope": marked})
    DeviceEnrich().run(ctx)
    assert _typed(ctx) == {"10.0.0.5", "10.0.0.200"}


def test_a_stop_ends_it_and_names_the_hosts_left(tmp_path):
    ctx, store = _ctx(tmp_path, Config(root=tmp_path), target="10.0.0.0/24")
    for i in (5, 6, 7):
        ctx.kb.add_fact("host", {"ip": f"10.0.0.{i}", "mac": MADE_UP})
    ctx.should_stop = lambda: bool(_typed(ctx))
    DeviceEnrich().run(ctx)
    assert _typed(ctx) == {"10.0.0.5"}
    note, = store.findings()
    assert note.evidence == "10.0.0.6, 10.0.0.7" and "was stopped" in note.detail
    assert note.detail.endswith(note.evidence)            # the report shows the text only
    assert (note.type, note.target) == ("skipped", "10.0.0.0/24") and "coverage" in note.tags


def test_switched_off_is_said_and_does_nothing(tmp_path):
    ctx, store = _ctx(tmp_path, Config(root=tmp_path, device_enrich_enabled=False),
                      target="10.0.0.0/24")
    ctx.kb.add_fact("host", {"ip": "10.0.0.5", "mac": MADE_UP})
    why = "device_enrich disabled (device_enrich_enabled=false)"
    assert DeviceEnrich().is_available(ctx) == (False, why)
    DeviceEnrich().run(ctx)
    note, = store.findings()
    assert why in note.detail and _typed(ctx) == set()


# --- one device, one description ----------------------------------------------
@pytest.mark.parametrize("raw, ports, shown", [
    ("Switch", [56800], "Smart-home device"),                    # nmap's guess; the port tells
    ("Computer / general-purpose host", [62078], "Phone or tablet"),
    ("Host", [], ""),                                            # nobody knows: left out
    ("Printer", [9100], "Printer")])
def test_the_finding_says_what_the_report_says(tmp_path, raw, ports, shown):
    from core.device_kinds import judge, wording
    ctx, store = _ctx(tmp_path, Config(root=tmp_path, oui_db_path=_oui(tmp_path)))
    why = "nmap OS fingerprint matched class 'x'"
    store.add_asset(ip="10.77.1.5", open_ports=ports, device_type=raw, device_confidence="high",
                    device_reasoning=why, mac="00:11:22:00:00:01")
    ctx.kb.add_fact("host", {"ip": "10.77.1.5", "mac": "00:11:22:00:00:01", "device_type": raw},
                    source_module="red.recon_nmap")
    DeviceEnrich().run(ctx)
    f, = store.findings()
    kind, _why = judge(raw, "Acme Networks Inc", ports, reasoning=why, confidence="high")
    assert wording(kind, raw) == shown
    assert f.title == "10.77.1.5 — Acme Networks Inc" + (f" ({shown})" if shown else "")
    assert (f"classified as {shown}. " in f.detail) if shown else "classified" not in f.detail
    # what recon recorded stays as it was, for the rules that read it
    assert store.assets()[0].device_type == raw and f"device:{raw}" in f.tags
    obs, = ctx.kb.get_facts("observation")
    assert obs.attributes["device_type"] == raw


def test_the_gateway_is_called_a_router(tmp_path):
    ctx, store = _ctx(tmp_path, Config(root=tmp_path, oui_db_path=_oui(tmp_path)))
    store.annotate("network", {"gateway": "10.77.1.1", "scanner_ips": []})
    ctx.kb.add_fact("host", {"ip": "10.77.1.1", "mac": "00:11:22:00:00:01"})
    DeviceEnrich().run(ctx)
    f, = store.findings()
    assert f.title.endswith("(Router)")
