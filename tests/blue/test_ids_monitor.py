"""blue.ids_monitor (S2): is_available skip (no binary / no ruleset), pcap run
emitting alert findings + facts, temp cleanup on success AND error, scope
marking, and the optional IDS-alert + KEV correlation rule. Suricata never runs."""
from __future__ import annotations

import logging
import shutil
from pathlib import Path
from types import SimpleNamespace

from core import registry
from core.config import Config
from core.correlate import evaluate, load_rules
from core.kb import Fact, KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from plugins.blue import ids_monitor as im
from plugins.blue.ids_monitor import IdsMonitor

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "suricata"
REPO = Path(__file__).resolve().parents[2]


def _seed_ruleset(root: Path):
    d = root / "data" / "state" / "suricata-rules"
    d.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIX / "rules" / "suricata.rules", d / "suricata.rules")


def _ctx(tmp_path, cfg, *, target="10.10.1.0/24"):
    run = RunResult(run_id="r1", workflow="ids_monitor", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
    ctx = SimpleNamespace(target=target, workflow="ids_monitor", config=cfg, store=store,
                          kb=RunKB(kbobj, "r1"), trigger=None,
                          log=logging.getLogger("t.ids"))
    return ctx, store, kbobj


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    cfg.ids_scope = "10.10.1.0/24"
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

    def fake(args, logdir, *, timeout, live):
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

    def boom(args, logdir, *, timeout, live):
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
                        lambda a, d, *, timeout, live: shutil.copy(FIX / "eve.json",
                                                                   Path(d) / "eve.json"))
    pcap = tmp_path / "c.pcap"; pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, store, _ = _ctx(tmp_path, _cfg(tmp_path, ids_pcap=str(pcap)))
    IdsMonitor().run(ctx)
    by_ip = {a.ip: a for a in store.assets()}
    assert by_ip["10.10.1.5"].extra.get("in_scope") is True
    assert by_ip["8.8.8.8"].extra.get("in_scope") is False


def _finding(module, type, target, **extra):
    base = {"finding_id": "f", "module": module, "type": type, "target": target,
            "severity": "high", "title": "t", "evidence": "", "tags": []}
    base.update(extra)
    return base


def test_ids_kev_correlation_rule_fires():
    rules = load_rules(Config(root=REPO))
    findings = [
        _finding("blue.ids_monitor", "ids_alert", "10.10.1.5",
                 title="IDS alert: traversal", tags=["ids", "suricata", "alert"]),
        _finding("blue.vuln_match", "vuln", "10.10.1.5",
                 title="CVE-2021-41773", tags=["vuln", "kev", "cve:CVE-2021-41773"]),
    ]
    chains = [c for c in evaluate(rules, findings, []) if c.rule_id == "ids_alert_on_kev_host"]
    assert len(chains) == 1
    assert chains[0].severity == "critical"
    assert chains[0].target == "10.10.1.5"
