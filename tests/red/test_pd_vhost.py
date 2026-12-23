"""red.pd_scan vhost-awareness (E4): httpx/nuclei carry a Host header, and the
pd_scan vhost pass probes in-scope vhost web_app facts. Tools mocked."""
from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from core.config import Config
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from plugins.red import pd_scan as pd
from plugins.red.pd_scan import PdScan


@pytest.fixture(autouse=True)
def _fixed_interfaces(monkeypatch):
    """The machine the tests run on may itself hold one of the addresses used here."""
    import core.scope as scope
    monkeypatch.setattr(scope, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(scope, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])
    monkeypatch.setattr("core.hostdisc.route_is_wireless", lambda host: False)


def test_run_httpx_adds_host_header(monkeypatch):
    calls = []
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: calls.append(args) or (0, ""))
    pd.run_httpx("https://10.77.1.7:443", Config(root="/tmp"), vhost="www.lab.test")
    args = calls[0]
    assert "-H" in args and "Host: www.lab.test" in args


def test_run_nuclei_adds_host_header(monkeypatch):
    calls = []
    monkeypatch.setattr(pd, "_exec", lambda args, **kw: calls.append(args) or (0, ""))
    pd.run_nuclei("https://10.77.1.7:443", Config(root="/tmp"), gate_ok=False, vhost="api.lab.test")
    assert "Host: api.lab.test" in calls[0]


def test_vhost_pass_probes_registered_vhosts(tmp_path, monkeypatch):
    # httpx returns a fingerprint for the vhost; no tlsx/nuclei needed here.
    monkeypatch.setattr(pd, "run_httpx", lambda url, cfg, vhost=None, should_stop=None: (
        [{"server": "nginx", "status": 200}] if vhost else []))
    run = RunResult(run_id="r1", workflow="w", target="10.77.1.0/24", started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    kb.add_fact("web_app", {"host": "10.77.1.7", "port": 443, "scheme": "https",
                            "vhost": "www.lab.test"}, source_module="red.vhost_enum")
    ctx = SimpleNamespace(target="10.77.1.0/24", workflow="w", config=Config(root=tmp_path),
                          store=store, kb=kb, trigger=None, enrichment=None,
                          log=logging.getLogger("t.pdv"))
    n = PdScan()._probe_vhosts(ctx, gate=False)
    assert n == 1
    assert any(f.type == "vhost_probe" and "www.lab.test" in f.title for f in store.findings())


def test_vhosts_are_probed_once_per_run_and_never_out_of_scope(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(pd, "run_httpx", lambda url, cfg, vhost=None, should_stop=None: (
        asked.append((url, vhost)) or []))
    run = RunResult(run_id="r1", workflow="w", target="10.0.0.0/24", started_at="t")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    for host in ("10.0.0.7", "192.0.2.7"):
        kb.add_fact("web_app", {"host": host, "port": 8006, "scheme": "https",
                                "vhost": "www.lab.test"}, source_module="red.vhost_enum")
    ctx = SimpleNamespace(target="10.0.0.0/24", workflow="w", config=Config(root=tmp_path),
                          store=Store(run, tmp_path / "r1.json"), kb=kb, trigger=None,
                          enrichment=None, scope=["10.0.0.0/24"], log=logging.getLogger("t.pdv"))
    PdScan()._probe_vhosts(ctx, gate=False)
    PdScan()._probe_vhosts(ctx, gate=False)
    assert asked == [("https://10.0.0.7:8006", "www.lab.test")]


def test_no_further_vhost_is_probed_after_a_stop(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(pd, "run_httpx", lambda url, cfg, vhost=None, should_stop=None: (
        asked.append((vhost, should_stop())) or []))
    run = RunResult(run_id="r1", workflow="w", target="10.0.0.0/24", started_at="t")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    for name in ("a.lab.test", "b.lab.test", "c.lab.test"):
        kb.add_fact("web_app", {"host": "10.0.0.7", "port": 443, "scheme": "https",
                                "vhost": name}, key=name, source_module="red.vhost_enum")
    ctx = SimpleNamespace(target="10.0.0.0/24", workflow="w", config=Config(root=tmp_path),
                          store=Store(run, tmp_path / "r1.json"), kb=kb, trigger=None,
                          enrichment=None, scope=["10.0.0.0/24"],
                          should_stop=lambda: len(asked) >= 2, log=logging.getLogger("t.pdv"))
    PdScan()._probe_vhosts(ctx, gate=False)
    assert asked == [("a.lab.test", False), ("b.lab.test", False)]
