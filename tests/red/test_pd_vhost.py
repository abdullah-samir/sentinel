"""red.pd_scan vhost-awareness (E4): httpx/nuclei carry a Host header, and the
pd_scan vhost pass probes in-scope vhost web_app facts. Tools mocked."""
from __future__ import annotations

import logging
from types import SimpleNamespace

from core.config import Config
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from plugins.red import pd_scan as pd
from plugins.red.pd_scan import PdScan


def test_run_httpx_adds_host_header(monkeypatch):
    calls = []
    monkeypatch.setattr(pd, "_exec", lambda args, *, timeout: calls.append(args) or (0, ""))
    pd.run_httpx("https://10.10.1.7:443", Config(root="/tmp"), vhost="www.lab.test")
    args = calls[0]
    assert "-H" in args and "Host: www.lab.test" in args


def test_run_nuclei_adds_host_header(monkeypatch):
    calls = []
    monkeypatch.setattr(pd, "_exec", lambda args, *, timeout: calls.append(args) or (0, ""))
    pd.run_nuclei("https://10.10.1.7:443", Config(root="/tmp"), gate_ok=False, vhost="api.lab.test")
    assert "Host: api.lab.test" in calls[0]


def test_vhost_pass_probes_registered_vhosts(tmp_path, monkeypatch):
    # httpx returns a fingerprint for the vhost; no tlsx/nuclei needed here.
    monkeypatch.setattr(pd, "which", lambda _p: "/usr/bin/tool")
    monkeypatch.setattr(pd, "run_httpx",
                        lambda url, cfg, vhost=None: [{"server": "nginx", "status": 200}] if vhost else [])
    run = RunResult(run_id="r1", workflow="w", target="10.10.1.0/24", started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    kb.add_fact("web_app", {"host": "10.10.1.7", "port": 443, "scheme": "https",
                            "vhost": "www.lab.test"}, source_module="red.vhost_enum")
    ctx = SimpleNamespace(target="10.10.1.0/24", workflow="w", config=Config(root=tmp_path),
                          store=store, kb=kb, trigger=None, enrichment=None,
                          log=logging.getLogger("t.pdv"))
    n = PdScan()._probe_vhosts(ctx, gate=False)
    assert n == 1
    assert any(f.type == "vhost_probe" and "www.lab.test" in f.title for f in store.findings())
