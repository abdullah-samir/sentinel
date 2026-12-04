"""blue.device_enrich (E6): MAC->vendor/device-type, rogue-device signal, OS
surfacing, absent-OUI skip, scope-lock, shipped rules. Offline; no network."""
from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

from core import registry
from core.config import Config
from core.kb import Fact, KnowledgeBase, RunKB, make_key
from core.schema import RunResult
from core.store import Store
from core.triggers import TriggerEngine, load_rules
from plugins.blue.device_enrich import DeviceEnrich

REPO = Path(__file__).resolve().parents[2]
_MANUF = "00:11:22\tAcme\tAcme Networks Inc\nAA-BB-CC\tHik\tHikvision Digital\n"


def _oui(tmp_path):
    p = tmp_path / "manuf"
    p.write_text(_MANUF, encoding="utf-8")
    return str(p)


def _ctx(tmp_path, cfg, *, target="10.10.1.0/24", trigger=None):
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=None, log=logging.getLogger("t.de"))
    return ctx, store


def test_vendor_and_device_type(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path=_oui(tmp_path))
    ctx, store = _ctx(tmp_path, cfg)
    ctx.kb.add_fact("host", {"ip": "10.10.1.5", "mac": "AA:BB:CC:00:00:01"},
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
    ctx.kb.add_fact("host", {"ip": "10.10.1.6", "mac": "AA:BB:CC:00:00:02"},   # Hikvision
                    source_module="blue.capture_tshark")
    DeviceEnrich().run(ctx)
    assert any(f.type == "rogue_device" for f in store.findings())


def test_os_surfaced_as_fact(tmp_path):
    cfg = Config(root=tmp_path)                         # no OUI needed for OS mode
    ctx, store = _ctx(tmp_path, cfg, target="10.10.1.7",
                      trigger={"rule": "os-enrich-host", "options": {"mode": "os"}, "depth": 1})
    ctx.kb.add_fact("host", {"ip": "10.10.1.7", "os_guess": "Linux 5.x"},
                    source_module="red.recon_nmap")
    DeviceEnrich().run(ctx)
    osf = [f for f in ctx.kb.get_facts("observation") if f.attributes.get("type") == "os"]
    assert osf and osf[0].attributes["os"] == "Linux 5.x"


def test_absent_oui_is_silent_when_triggered(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path="")         # no DB
    ctx, store = _ctx(tmp_path, cfg, target="10.10.1.5",
                      trigger={"rule": "device-enrich-host", "options": {"mode": "device"},
                               "depth": 1})
    ctx.kb.add_fact("host", {"ip": "10.10.1.5", "mac": "AA:BB:CC:00:00:01"},
                    source_module="blue.capture_tshark")
    DeviceEnrich().run(ctx)
    assert store.findings() == []                        # silent, no device finding/skip


def test_scope_lock_standalone(tmp_path):
    cfg = Config(root=tmp_path, oui_db_path=_oui(tmp_path))
    ctx, store = _ctx(tmp_path, cfg)
    ctx.kb.add_fact("host", {"ip": "10.10.1.5", "mac": "00:11:22:00:00:01"},
                    source_module="blue.capture_tshark")                  # in scope
    ctx.kb.add_fact("host", {"ip": "8.8.8.8", "mac": "AA:BB:CC:00:00:09", "in_scope": False},
                    source_module="blue.passive_intel")                   # out of scope
    DeviceEnrich().run(ctx)
    targets = {f.target for f in store.findings() if f.type == "device_identified"}
    assert "10.10.1.5" in targets and "8.8.8.8" not in targets


def test_shipped_rules_fire():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    h = Fact(run_id="r", kind="host", key=make_key("host", {"ip": "10.10.1.5"}),
             attributes={"ip": "10.10.1.5", "mac": "AA:BB:CC:00:00:01",
                         "os_guess": "Linux", "in_scope": True},
             source_module="blue.passive_intel", confidence=0.7)
    fired = {(t.rule_id, t.options.get("mode")) for t in eng.propose([h], 1)
             if t.module == "blue.device_enrich"}
    assert ("device-enrich-host", "device") in fired
    assert ("os-enrich-host", "os") in fired
