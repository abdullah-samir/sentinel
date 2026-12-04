"""blue.passive_intel (S1): is_available skip, pcap `-r` run emitting facts +
findings, temp cleanup on success AND error, scope marking, and a software-version
service fact triggering vuln_match offline (no probing). Zeek is never executed."""
from __future__ import annotations

import logging
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import orchestrator, registry
from core.config import Config
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from core.vuln.sync import build_cache
from plugins.blue import passive_intel as pi
from plugins.blue.passive_intel import PassiveIntel

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "zeek"
REPO = Path(__file__).resolve().parents[2]


def _copy_fixtures(cwd: Path):
    for p in FIX.glob("*.log"):
        shutil.copy(p, cwd / p.name)


def _ctx(tmp_path, cfg, *, target="10.10.1.0/24"):
    run = RunResult(run_id="r1", workflow="passive_intel", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
    ctx = SimpleNamespace(target=target, workflow="passive_intel", config=cfg, store=store,
                          kb=RunKB(kbobj, "r1"), trigger=None,
                          log=logging.getLogger("t.pi"))
    return ctx, store, kbobj


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    cfg.passive_intel_scope = "10.10.1.0/24"
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


def test_registered_manifest():
    mods = registry.discover()
    assert "blue.passive_intel" in mods
    m = mods["blue.passive_intel"].manifest
    assert m.category == "blue" and m.offensive is False
    assert "service" in m.produces and not m.requires_hw


def test_is_available_skips_without_zeek(tmp_path, monkeypatch):
    monkeypatch.setattr(pi, "which", lambda _p: None)
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path))
    ok, reason = PassiveIntel().is_available(ctx)
    assert ok is False and "zeek" in reason.lower()


def test_is_available_with_pcap_no_capperm(tmp_path, monkeypatch):
    monkeypatch.setattr(pi, "which", lambda _p: "/usr/bin/zeek")
    monkeypatch.setattr(pi, "_capture_permitted", lambda: (False, "nope"))
    pcap = tmp_path / "x.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path, passive_intel_pcap=str(pcap)))
    ok, _ = PassiveIntel().is_available(ctx)
    assert ok is True                       # reading a pcap needs no capture privilege


# --- S1 capability-aware availability (euid / cap_net_raw / NoNewPrivs) -------
def _avail_ctx(tmp_path, monkeypatch, *, euid, cap, nnp):
    monkeypatch.setattr(pi, "which", lambda _p: "/usr/bin/zeek")
    monkeypatch.setattr(pi, "_default_iface", lambda _c: "eth0")
    monkeypatch.setattr(pi.os, "geteuid", lambda: euid)
    monkeypatch.setattr(pi, "has_cap_net_raw", lambda _p: cap)
    monkeypatch.setattr(pi, "no_new_privs", lambda: nnp)
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path))
    return ctx


def test_avail_root_regression(tmp_path, monkeypatch):
    # REGRESSION: euid 0 -> available regardless of cap / NoNewPrivs.
    ctx = _avail_ctx(tmp_path, monkeypatch, euid=0, cap=False, nnp=True)
    assert PassiveIntel().is_available(ctx) == (True, "")


def test_avail_nonroot_with_cap(tmp_path, monkeypatch):
    ctx = _avail_ctx(tmp_path, monkeypatch, euid=1000, cap=True, nnp=False)
    assert PassiveIntel().is_available(ctx) == (True, "")


def test_avail_nonroot_cap_but_nnp(tmp_path, monkeypatch):
    ctx = _avail_ctx(tmp_path, monkeypatch, euid=1000, cap=True, nnp=True)
    ok, why = PassiveIntel().is_available(ctx)
    assert ok is False and "NoNewPrivileges" in why


def test_avail_nonroot_no_cap(tmp_path, monkeypatch):
    ctx = _avail_ctx(tmp_path, monkeypatch, euid=1000, cap=False, nnp=False)
    ok, why = PassiveIntel().is_available(ctx)
    assert ok is False and "cap_net_raw" in why


def test_avail_pcap_overrides_missing_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(pi, "which", lambda _p: "/usr/bin/zeek")
    monkeypatch.setattr(pi.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(pi, "has_cap_net_raw", lambda _p: False)
    pcap = tmp_path / "x.pcap"; pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, _, _ = _ctx(tmp_path, _cfg(tmp_path, passive_intel_pcap=str(pcap)))
    assert PassiveIntel().is_available(ctx)[0] is True


def test_pcap_run_emits_and_cleans_up(tmp_path, monkeypatch):
    seen = {}

    def fake_zeek(args, cwd, *, timeout, live):
        seen["cwd"] = Path(cwd)
        seen["live"] = live
        _copy_fixtures(Path(cwd))

    monkeypatch.setattr(pi, "which", lambda _p: "/usr/bin/zeek")
    monkeypatch.setattr(pi, "_run_zeek", fake_zeek)
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    cfg = _cfg(tmp_path, passive_intel_pcap=str(pcap))
    ctx, store, kbobj = _ctx(tmp_path, cfg)

    PassiveIntel().run(ctx)

    assert seen["live"] is False            # pcap mode
    ips = {a.ip for a in store.assets()}
    assert {"10.10.1.5", "8.8.8.8"} <= ips
    ftypes = {f.type for f in store.findings()}
    assert "tls_deprecated_protocol" in ftypes and "tls_self_signed" in ftypes
    assert "ids_notice" in ftypes
    svc = kbobj.get_facts("r1", "service", host="10.10.1.5", port="80")
    assert svc and svc[0].attributes.get("version") == "2.4.49"
    assert not seen["cwd"].exists()         # logdir cleaned up on success


def test_cleanup_on_error(tmp_path, monkeypatch):
    seen = {}

    def boom(args, cwd, *, timeout, live):
        seen["cwd"] = Path(cwd)
        raise RuntimeError("zeek exploded")

    monkeypatch.setattr(pi, "which", lambda _p: "/usr/bin/zeek")
    monkeypatch.setattr(pi, "_run_zeek", boom)
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, store, _ = _ctx(tmp_path, _cfg(tmp_path, passive_intel_pcap=str(pcap)))

    PassiveIntel().run(ctx)

    assert any(f.type == "module_error" for f in store.findings())
    assert not seen["cwd"].exists()         # logdir cleaned up on error too


def test_scope_marking_in_assets(tmp_path, monkeypatch):
    monkeypatch.setattr(pi, "which", lambda _p: "/usr/bin/zeek")
    monkeypatch.setattr(pi, "_run_zeek",
                        lambda args, cwd, *, timeout, live: _copy_fixtures(Path(cwd)))
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, store, _ = _ctx(tmp_path, _cfg(tmp_path, passive_intel_pcap=str(pcap)))
    PassiveIntel().run(ctx)
    by_ip = {a.ip: a for a in store.assets()}
    assert by_ip["10.10.1.5"].extra.get("in_scope") is True
    assert by_ip["8.8.8.8"].extra.get("in_scope") is False


# --- offline vuln_match via the trigger path (no probing) ------------------
NVD = {"vulnerabilities": [
    {"cve": {"id": "CVE-2021-41773",
             "descriptions": [{"lang": "en", "value": "Apache path traversal"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1",
                                                         "baseScore": 7.5,
                                                         "baseSeverity": "HIGH"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True,
                  "criteria": "cpe:2.3:a:apache:apache:2.4.49:*:*:*:*:*:*:*"}]}]}]}}]}
KEV = {"dateReleased": "2026-11-30", "vulnerabilities": [
    {"cveID": "CVE-2021-41773", "dateAdded": "2021-11-05",
     "knownRansomwareCampaignUse": "Known"}]}
EPSS = "#score_date:2026-11-30\ncve,epss,percentile\nCVE-2021-41773,0.9,0.99\n"


def test_software_version_triggers_vuln_match_offline(tmp_path, monkeypatch):
    (tmp_path / "workflows").mkdir(parents=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "pi_flow: {steps: [blue.passive_intel]}\n", encoding="utf-8")
    for name in ("triggers.yaml", "correlations.yaml"):
        shutil.copy(REPO / "workflows" / name, tmp_path / "workflows" / name)
    dbp = tmp_path / "vuln.sqlite"
    build_cache(dbp, nvd=NVD, epss=EPSS, kev=KEV, now="2026-12-01T00:00:00Z")
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")

    monkeypatch.setattr(pi, "which", lambda _p: "/usr/bin/zeek")
    monkeypatch.setattr(pi, "_run_zeek",
                        lambda args, cwd, *, timeout, live: _copy_fixtures(Path(cwd)))

    cfg = Config(root=tmp_path)
    cfg.vuln_db_path = str(dbp)
    cfg.vuln_min_confidence = "medium"
    cfg.passive_intel_pcap = str(pcap)
    cfg.passive_intel_scope = "10.10.1.0/24"
    cfg.detect_templates_dir = str(tmp_path / "none")

    registry.discover()
    store = orchestrator.run_workflow("pi_flow", "10.10.1.0/24", config=cfg)
    cve = [f for f in store.findings()
           if f.type == "vuln" and "cve:CVE-2021-41773" in f.tags]
    assert cve, "a software-version service fact should trigger an offline CVE match"
    assert cve[0].target == "10.10.1.5"
