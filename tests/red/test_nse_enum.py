"""red.nse_enum (E3): service->script selection, category gating, the intrusive
offensive-gate, nmap XML parsing, scope-lock, bounds. All nmap calls mocked with
canned XML — zero network."""
from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

from core import registry
from core.config import Config
from core.enrichment import EnrichmentOptions
from core.kb import KnowledgeBase, RunKB
from core.nse import parse_nmap_xml, select_scripts
from core.schema import RunResult
from core.store import Store
from core.triggers import TriggerEngine, load_rules
from plugins.red import nse_enum as ne
from plugins.red.nse_enum import NseEnum

REPO = Path(__file__).resolve().parents[2]

_SSL_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <address addr="10.10.1.7" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="443">
    <script id="ssl-cert" output="Subject: CN=example.test"/>
    <script id="ssl-enum-ciphers" output="TLSv1.0: weak ciphers offered"/>
   </port>
  </ports>
 </host>
</nmaprun>"""

_SMB_VULN_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <address addr="10.10.1.9" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="445">
    <script id="smb-vuln-ms17-010" output="VULNERABLE: MS17-010"/>
   </port>
  </ports>
 </host>
</nmaprun>"""


# --------------------------- pure: select_scripts --------------------------
def test_select_http_safe_default_excludes_intrusive():
    s = select_scripts("http", 80, {"safe", "default"}, gate_ok=False)
    assert "http-title" in s and "http-methods" in s
    assert "http-enum" not in s                       # intrusive withheld


def test_select_intrusive_only_with_gate():
    assert "http-enum" not in select_scripts("http", 80, {"discovery"}, gate_ok=False)
    assert "http-enum" in select_scripts("http", 80, {"discovery"}, gate_ok=True)


def test_select_category_honored():
    # ssh2-enum-algos is safe+discovery; with only {default} it should not appear.
    s = select_scripts("ssh", 22, {"default"}, gate_ok=False)
    assert "ssh-hostkey" in s and "ssh2-enum-algos" not in s


def test_select_by_port_when_name_unknown():
    assert "ssl-cert" in select_scripts("", 443, {"safe", "default", "discovery"}, gate_ok=False)


def test_select_empty_for_unmapped_or_no_categories():
    assert select_scripts("gopher", 70, {"safe"}, gate_ok=False) == []
    assert select_scripts("http", 80, set(), gate_ok=False) == []


# --------------------------- pure: XML parse -------------------------------
def test_parse_xml_ok():
    res = parse_nmap_xml(_SSL_XML)
    ids = {r.script_id for r in res}
    assert ids == {"ssl-cert", "ssl-enum-ciphers"}
    assert all(r.host == "10.10.1.7" and r.port == 443 for r in res)


def test_parse_xml_malformed_is_empty():
    assert parse_nmap_xml("<not xml") == []
    assert parse_nmap_xml("") == []


# --------------------------- module harness --------------------------------
def _ctx(tmp_path, cfg, *, target="10.10.1.0/24", trigger=None, nse_cats=None):
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")
    enr = EnrichmentOptions(nse_categories=frozenset(nse_cats)) if nse_cats else None
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=enr, log=logging.getLogger("t.nse"))
    return ctx, store


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


def _mock(monkeypatch, xml, calls=None):
    monkeypatch.setattr(ne, "which", lambda _p: "/usr/bin/nmap")

    def fake_exec(args, *, timeout):
        if calls is not None:
            calls.append(args)
        return (0, xml)
    monkeypatch.setattr(ne, "_exec", fake_exec)


def test_is_available(tmp_path, monkeypatch):
    monkeypatch.setattr(ne, "which", lambda _p: "/usr/bin/nmap")
    ok, _ = NseEnum().is_available(_ctx(tmp_path, _cfg(tmp_path))[0])
    assert ok is True
    monkeypatch.setattr(ne, "which", lambda _p: None)
    ok2, reason = NseEnum().is_available(_ctx(tmp_path, _cfg(tmp_path))[0])
    assert ok2 is False and "nmap" in reason


def test_triggered_emits_findings_and_facts(tmp_path, monkeypatch):
    _mock(monkeypatch, _SSL_XML)
    cfg = _cfg(tmp_path)
    ctx, store = _ctx(tmp_path, cfg, target="10.10.1.7",
                      trigger={"rule": "nse-enum-service", "port": 443,
                               "options": {"service": "https"}, "depth": 1},
                      nse_cats=["safe", "default", "discovery"])
    NseEnum().run(ctx)
    ids = {t for f in store.findings() for t in (f.tags or [])}
    assert "ssl-cert" in ids and "ssl-enum-ciphers" in ids
    assert ctx.kb.get_facts("observation")             # observation facts written


def test_intrusive_withheld_without_gate(tmp_path, monkeypatch):
    calls = []
    _mock(monkeypatch, _SMB_VULN_XML, calls)
    cfg = _cfg(tmp_path, authorized_lab=False)           # explicit opt-out closes the gate
    ctx, store = _ctx(tmp_path, cfg, target="10.10.1.9",
                      trigger={"rule": "nse-enum-service", "port": 445,
                               "options": {"service": "microsoft-ds"}, "depth": 1},
                      nse_cats=["safe", "default", "discovery", "vuln"])
    NseEnum().run(ctx)
    # the intrusive smb-vuln script must never be in the nmap command line
    joined = " ".join(" ".join(a) for a in calls)
    assert "smb-vuln-ms17-010" not in joined
    assert "smb-os-discovery" in joined or "smb-security-mode" in joined


def test_intrusive_runs_with_gate(tmp_path, monkeypatch):
    calls = []
    _mock(monkeypatch, _SMB_VULN_XML, calls)
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    cfg = _cfg(tmp_path, authorized_lab=True)
    ctx, store = _ctx(tmp_path, cfg, target="10.10.1.9",
                      trigger={"rule": "nse-enum-service", "port": 445,
                               "options": {"service": "microsoft-ds"}, "depth": 1},
                      nse_cats=["vuln"])
    NseEnum().run(ctx)
    joined = " ".join(" ".join(a) for a in calls)
    assert "smb-vuln-ms17-010" in joined                # gated script now allowed
    assert any(f.type == "nse_vuln" for f in store.findings())


def test_extra_categories_run_as_raw_script_tokens_with_gate(tmp_path, monkeypatch):
    # A dangerous category (exploit) the curated catalog has no script for must
    # still run — as a raw `--script exploit` token — when the gate is open.
    calls = []
    _mock(monkeypatch, _SSL_XML, calls)
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    cfg = _cfg(tmp_path, authorized_lab=True)
    ctx, _ = _ctx(tmp_path, cfg, target="10.10.1.7",
                  trigger={"rule": "nse-enum-service", "port": 443,
                           "options": {"service": "https"}, "depth": 1},
                  nse_cats=["safe", "exploit", "dos"])
    NseEnum().run(ctx)
    joined = " ".join(" ".join(a) for a in calls)
    assert "exploit" in joined and "dos" in joined       # raw category tokens on the CLI


def test_extra_dangerous_categories_withheld_without_gate(tmp_path, monkeypatch):
    # Without the gate, exploit/dos are dropped; only the curated safe scripts run.
    calls = []
    _mock(monkeypatch, _SSL_XML, calls)
    cfg = _cfg(tmp_path, authorized_lab=False)           # explicit opt-out closes the gate
    ctx, _ = _ctx(tmp_path, cfg, target="10.10.1.7",
                  trigger={"rule": "nse-enum-service", "port": 443,
                           "options": {"service": "https"}, "depth": 1},
                  nse_cats=["safe", "exploit", "dos"])
    NseEnum().run(ctx)
    joined = " ".join(" ".join(a) for a in calls)
    assert "exploit" not in joined and "dos" not in joined
    assert "ssl-cert" in joined                          # the safe curated scripts still run


def test_standalone_scope_lock(tmp_path, monkeypatch):
    calls = []
    _mock(monkeypatch, _SSL_XML, calls)
    cfg = _cfg(tmp_path)
    ctx, store = _ctx(tmp_path, cfg, target="10.10.1.0/24", nse_cats=["safe", "default"])
    # in-scope service -> probed; out-of-scope observed service -> never probed
    ctx.kb.add_fact("service", {"host": "10.10.1.7", "port": 443, "name": "https"},
                    source_module="blue.passive_intel")
    ctx.kb.add_fact("service", {"host": "8.8.8.8", "port": 443, "name": "https",
                                "in_scope": False}, source_module="blue.passive_intel")
    NseEnum().run(ctx)
    probed = {a[-1] for a in calls}                      # last arg is the host
    assert "10.10.1.7" in probed and "8.8.8.8" not in probed


def test_shipped_rule_fires_on_service():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    from core.kb import Fact, make_key
    attrs = {"host": "10.10.1.7", "port": 443, "name": "https", "in_scope": True}
    f = Fact(run_id="r", kind="service", key=make_key("service", attrs),
             attributes=attrs, source_module="blue.passive_intel", confidence=0.7)
    assert any(t.module == "red.nse_enum" and t.rule_id == "nse-enum-service"
               for t in eng.propose([f], 1))


# --------------------------- never enumerate ourselves / ephemeral ----------
def test_drop_target_appliance_own_ip(monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.10.1.99"})
    assert NseEnum()._drop_target("10.10.1.99", 443, "https") is True   # self -> drop
    assert NseEnum()._drop_target("10.10.1.7", 443, "https") is False   # peer -> keep


def test_drop_target_unnamed_ephemeral(monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: set())
    # unnamed ephemeral socket (the DNS-brute-against-ourselves noise) -> drop
    assert NseEnum()._drop_target("10.10.1.7", 44640, "") is True
    assert NseEnum()._drop_target("10.10.1.7", 38880, None) is True
    # a NAMED high port is a real service -> keep
    assert NseEnum()._drop_target("10.10.1.7", 32400, "plex") is False
    # an unnamed WELL-KNOWN port is kept (only ephemeral unnamed dropped)
    assert NseEnum()._drop_target("10.10.1.7", 445, "") is False


def test_targets_skips_self_and_ephemeral(tmp_path, monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.10.1.99"})
    cfg = _cfg(tmp_path)
    ctx, _ = _ctx(tmp_path, cfg, target="10.10.1.0/24", nse_cats=["safe"])
    ctx.kb.add_fact("service", {"host": "10.10.1.99", "port": 53, "name": "domain"},
                    source_module="blue.passive_intel")     # our own IP
    ctx.kb.add_fact("service", {"host": "10.10.1.7", "port": 44640, "name": ""},
                    source_module="blue.passive_intel")     # unnamed ephemeral
    ctx.kb.add_fact("service", {"host": "10.10.1.7", "port": 443, "name": "https"},
                    source_module="blue.passive_intel")     # real service
    hosts = {(h, p) for h, p, _ in NseEnum()._targets(ctx)}
    assert ("10.10.1.7", 443) in hosts
    assert ("10.10.1.99", 53) not in hosts
    assert ("10.10.1.7", 44640) not in hosts
