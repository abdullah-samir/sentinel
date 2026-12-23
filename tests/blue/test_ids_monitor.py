"""blue.ids_monitor (S2): is_available skip (no binary / no ruleset), pcap run
emitting alert findings + facts, temp cleanup on success AND error, scope
marking, and the optional IDS-alert + KEV correlation rule. Suricata never runs."""
from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import registry
from core import scope as scope_mod
from core.config import Config
from core.correlate import evaluate, load_rules
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.sensor import EngineRun
from core.store import Store
from plugins.blue import ids_monitor as im
from plugins.blue.ids_monitor import IdsMonitor

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "suricata"
REPO = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _this_machine(monkeypatch):
    """The appliance is 10.0.0.99 on 10.0.0.0/24, wherever the tests run."""
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(scope_mod, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


def _seed_ruleset(root: Path):
    d = root / "data" / "state" / "suricata-rules"
    d.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIX / "rules" / "suricata.rules", d / "suricata.rules")


def _ctx(tmp_path, cfg, *, target="10.0.0.0/24"):
    run = RunResult(run_id="r1", workflow="ids_monitor", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
    ctx = SimpleNamespace(target=target, workflow="ids_monitor", config=cfg, store=store,
                          kb=RunKB(kbobj, "r1"), trigger=None,
                          log=logging.getLogger("t.ids"))
    return ctx, store, kbobj


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    cfg.ids_scope = "10.0.0.0/24"
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


def test_registered_manifest():
    mods = registry.discover()
    assert "blue.ids_monitor" in mods
    m = mods["blue.ids_monitor"].manifest
    assert m.category == "blue" and m.offensive is False and not m.requires_hw


def test_is_available_skips_without_binary(tmp_path, monkeypatch):
    _seed_ruleset(tmp_path)
    monkeypatch.setattr(im, "which", lambda _p: None)
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path))
    ok, reason = IdsMonitor().is_available(ctx)
    assert ok is False and "suricata" in reason.lower()


def test_is_available_skips_without_ruleset(tmp_path, monkeypatch):
    monkeypatch.setattr(im, "which", lambda _p: "/usr/bin/suricata")
    pcap = tmp_path / "c.pcap"; pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path, ids_pcap=str(pcap)))
    ok, reason = IdsMonitor().is_available(ctx)
    assert ok is False and "ruleset" in reason.lower()


def test_is_available_ok_with_pcap_and_ruleset(tmp_path, monkeypatch):
    _seed_ruleset(tmp_path)
    monkeypatch.setattr(im, "which", lambda _p: "/usr/bin/suricata")
    pcap = tmp_path / "c.pcap"; pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path, ids_pcap=str(pcap)))
    ok, _ = IdsMonitor().is_available(ctx)
    assert ok is True


# --- S2 capability-aware availability (euid / cap_net_raw / NoNewPrivs) -------
def _avail_ctx(tmp_path, monkeypatch, *, euid, cap, nnp):
    _seed_ruleset(tmp_path)
    monkeypatch.setattr(im, "which", lambda _p: "/usr/bin/suricata")
    monkeypatch.setattr(im, "_default_iface", lambda _c: "eth0")
    monkeypatch.setattr(im.os, "geteuid", lambda: euid)
    monkeypatch.setattr(im, "has_cap_net_raw", lambda _p: cap)
    monkeypatch.setattr(im, "no_new_privs", lambda: nnp)
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path))
    return ctx


def test_avail_root_regression(tmp_path, monkeypatch):
    # REGRESSION: euid 0 -> available regardless of cap / NoNewPrivs.
    ctx = _avail_ctx(tmp_path, monkeypatch, euid=0, cap=False, nnp=True)
    assert IdsMonitor().is_available(ctx) == (True, "")


def test_avail_nonroot_with_cap(tmp_path, monkeypatch):
    ctx = _avail_ctx(tmp_path, monkeypatch, euid=1000, cap=True, nnp=False)
    assert IdsMonitor().is_available(ctx) == (True, "")


def test_avail_nonroot_cap_but_nnp(tmp_path, monkeypatch):
    ctx = _avail_ctx(tmp_path, monkeypatch, euid=1000, cap=True, nnp=True)
    ok, why = IdsMonitor().is_available(ctx)
    assert ok is False and "NoNewPrivileges" in why


def test_avail_nonroot_no_cap(tmp_path, monkeypatch):
    ctx = _avail_ctx(tmp_path, monkeypatch, euid=1000, cap=False, nnp=False)
    ok, why = IdsMonitor().is_available(ctx)
    assert ok is False and "cap_net_raw" in why


def test_avail_ruleset_missing_reason(tmp_path, monkeypatch):
    # binary + pcap present but no ruleset -> the ruleset reason is most specific.
    monkeypatch.setattr(im, "which", lambda _p: "/usr/bin/suricata")
    pcap = tmp_path / "c.pcap"; pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path, ids_pcap=str(pcap)))
    ok, why = IdsMonitor().is_available(ctx)
    assert ok is False and "ruleset" in why.lower()


def test_pcap_run_emits_and_cleans_up(tmp_path, monkeypatch):
    _seed_ruleset(tmp_path)
    seen = {}

    def fake(args, logdir, *, timeout, live, should_stop=None):
        seen["dir"] = Path(logdir)
        seen["live"] = live
        shutil.copy(FIX / "eve.json", Path(logdir) / "eve.json")

    monkeypatch.setattr(im, "which", lambda _p: "/usr/bin/suricata")
    monkeypatch.setattr(im, "_run_suricata", fake)
    pcap = tmp_path / "c.pcap"; pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, store, kbobj = _ctx(tmp_path, _cfg(tmp_path, ids_pcap=str(pcap)))

    IdsMonitor().run(ctx)

    assert seen["live"] is False
    alerts = [f for f in store.findings() if f.type == "ids_alert"]
    assert len(alerts) == 2
    assert any(f.severity == "high" for f in alerts)
    assert not seen["dir"].exists()             # cleaned up on success


def test_cleanup_on_error(tmp_path, monkeypatch):
    _seed_ruleset(tmp_path)
    seen = {}

    def boom(args, logdir, *, timeout, live, should_stop=None):
        seen["dir"] = Path(logdir)
        raise RuntimeError("suricata crashed")

    monkeypatch.setattr(im, "which", lambda _p: "/usr/bin/suricata")
    monkeypatch.setattr(im, "_run_suricata", boom)
    pcap = tmp_path / "c.pcap"; pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, store, _ = _ctx(tmp_path, _cfg(tmp_path, ids_pcap=str(pcap)))

    IdsMonitor().run(ctx)
    assert any(f.type == "module_error" for f in store.findings())
    assert not seen["dir"].exists()


def test_scope_marking(tmp_path, monkeypatch):
    _seed_ruleset(tmp_path)
    monkeypatch.setattr(im, "which", lambda _p: "/usr/bin/suricata")
    monkeypatch.setattr(im, "_run_suricata",
                        lambda a, d, **kw: shutil.copy(FIX / "eve.json",
                                                       Path(d) / "eve.json"))
    pcap = tmp_path / "c.pcap"; pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, store, _ = _ctx(tmp_path, _cfg(tmp_path, ids_pcap=str(pcap)))
    IdsMonitor().run(ctx)
    by_ip = {a.ip: a for a in store.assets()}
    assert by_ip["10.0.0.5"].extra.get("in_scope") is True
    assert by_ip["10.0.0.5"].discovered_by == ["passive"]
    assert "8.8.8.8" not in by_ip               # external: not a host of this network


def _run(tmp_path, monkeypatch, events, *, engine=None, before=None, **cfg):
    """Run the module live over the given eve.json events (None = no file written)."""
    _seed_ruleset(tmp_path)

    def fake(args, logdir, *, timeout, live, should_stop=None):
        if events is not None:
            (Path(logdir) / "eve.json").write_text(
                "".join(json.dumps(e) + "\n" for e in events))
        return engine

    monkeypatch.setattr(im, "which", lambda _p: "/usr/bin/suricata")
    monkeypatch.setattr(im, "_default_iface", lambda _c: "eth0")
    monkeypatch.setattr(im, "_run_suricata", fake)
    ctx, store, kb = _ctx(tmp_path, _cfg(tmp_path, **cfg))
    if before:
        before(store)
    IdsMonitor().run(ctx)
    return store, kb


def _alert(src, dst, sig="ET TEST"):
    return {"event_type": "alert", "src_ip": src, "src_port": 40000, "dest_ip": dst,
            "dest_port": 80, "proto": "TCP", "flow": {"pkts_toclient": 2},
            "alert": {"signature": sig, "signature_id": 1, "severity": 2,
                      "category": "Web Application Attack"}}


def _stats(pkts, drops=0, rules=2):
    return {"event_type": "stats", "stats": {
        "decoder": {"pkts": pkts}, "capture": {"kernel_drops": drops},
        "detect": {"engines": [{"id": 0, "rules_loaded": rules}]}}}


RAN = dict(returncode=0, ready=True, seconds=60.4, startup_seconds=23.1)


def _coverage(store):
    """How Suricata did, as the saved run tells it."""
    store.run.compute_stats()
    return store.run.stats["passive_sensors"]["suricata"]


def _of(store, ftype):
    return [f for f in store.findings() if f.type == ftype]


def test_coverage_note_and_annotation(tmp_path, monkeypatch):
    store, _ = _run(tmp_path, monkeypatch,
                    [_alert("10.0.0.7", "10.0.0.5"), _alert("10.0.0.99", "10.0.0.5"),
                     _stats(1200, drops=4)], engine=EngineRun(**RAN))
    (note,) = _of(store, "module_status")
    assert note.severity == "info"
    for text in ("60 s", "1200 packet(s)", "2 rule(s)", "4 packet(s) lost", "2 alert(s)",
                 "1 of them set off by this appliance"):
        assert text in note.detail, text
    s = _coverage(store)
    assert s["ok"] and s["startup_seconds"] == 23 and s["own_alerts"] == 1
    assert [f.target for f in _of(store, "ids_alert")] == ["10.0.0.5"]


def test_engine_failure_is_not_a_clean_result(tmp_path, monkeypatch):
    store, _ = _run(tmp_path, monkeypatch, None, engine=EngineRun(
        returncode=1, ended_early=True, output="E: af-packet: failed to init"))
    assert not _of(store, "module_status")
    (err,) = _of(store, "module_error")
    assert "exit code 1" in err.detail and "failed to init" in err.detail
    assert _coverage(store)["ok"] is False


def test_missing_event_log_is_a_failure(tmp_path, monkeypatch):
    store, _ = _run(tmp_path, monkeypatch, None, engine=EngineRun(**RAN))
    assert "no event log" in _of(store, "module_error")[0].detail


# An empty log and a stopped engine used to count as "0 alerts, all fine".
@pytest.mark.parametrize("events,engine,title,why", [
    ([_stats(0)], RAN, "IDS saw no traffic", "no packet reached"),
    ([], RAN, "IDS coverage unknown", "did not say what it inspected"),
    (None, dict(stopped=True), "IDS coverage unknown", "did not say what it inspected")])
def test_no_alerts_without_proof_of_work_is_no_result(tmp_path, monkeypatch, events, engine,
                                                      title, why):
    store, _ = _run(tmp_path, monkeypatch, events, engine=EngineRun(**engine))
    assert not _of(store, "module_error")
    (note,) = _of(store, "module_status")
    assert note.title == title and why in note.detail
    assert "says nothing about the network" in note.detail
    assert _coverage(store)["ok"] is False


def test_engine_without_rules_is_a_failure(tmp_path, monkeypatch):
    store, _ = _run(tmp_path, monkeypatch, [_stats(5000, rules=0)], engine=EngineRun(**RAN))
    assert not _of(store, "module_status")
    (err,) = _of(store, "module_error")
    assert "no rules" in err.detail and "sentinel ids-update" in err.detail
    s = _coverage(store)
    assert s["ok"] is False and (s["packets"], s["rules"]) == (5000, 0)


def test_quiet_network_is_a_clean_result(tmp_path, monkeypatch):
    store, _ = _run(tmp_path, monkeypatch, [_stats(5000)], engine=EngineRun(**RAN))
    (note,) = _of(store, "module_status")
    assert note.title == "IDS coverage: 0 alert(s)" and "says nothing" not in note.detail
    assert _coverage(store)["ok"] is True


def test_alert_cap_is_reported(tmp_path, monkeypatch):
    events = [_alert("10.0.0.7", "10.0.0.5", sig=f"ET {i}") for i in range(5)]
    store, _ = _run(tmp_path, monkeypatch, events, engine=EngineRun(**RAN), ids_max_records=3)
    assert len(_of(store, "ids_alert")) == 3
    assert "only the first 3 alerts" in _of(store, "module_status")[0].detail
    # It wrote no counters, but its alerts prove that it worked.
    assert _coverage(store)["ok"] is True


def test_known_host_keeps_how_it_was_found(tmp_path, monkeypatch):
    store, kb = _run(tmp_path, monkeypatch, [_alert("10.0.0.7", "10.0.0.5")],
                     before=lambda s: s.add_asset("10.0.0.5", alive=True,
                                                  discovered_by=["arp-sweep"]))
    by_ip = {a.ip: a for a in store.assets()}
    assert by_ip["10.0.0.5"].discovered_by == ["arp-sweep"]
    assert "observed_by" not in by_ip["10.0.0.5"].extra
    assert by_ip["10.0.0.7"].extra["observed_by"] == "ids_monitor"
    assert [f.attributes["port"] for f in kb.get_facts("r1", "service")] == [80]


def _finding(module, type, target, **extra):
    base = {"finding_id": "f", "module": module, "type": type, "target": target,
            "severity": "high", "title": "t", "evidence": "", "tags": []}
    base.update(extra)
    return base


def test_ids_kev_correlation_rule_fires():
    rules = load_rules(Config(root=REPO))
    findings = [
        _finding("blue.ids_monitor", "ids_alert", "10.0.0.5",
                 title="IDS alert: traversal", tags=["ids", "suricata", "alert"]),
        _finding("blue.vuln_match", "vuln", "10.0.0.5",
                 title="CVE-2021-41773", tags=["vuln", "kev", "cve:CVE-2021-41773"]),
    ]
    chains = [c for c in evaluate(rules, findings, []) if c.rule_id == "ids_alert_on_kev_host"]
    assert len(chains) == 1
    assert chains[0].severity == "critical"
    assert chains[0].target == "10.0.0.5"
