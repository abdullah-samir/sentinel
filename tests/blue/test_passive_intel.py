"""blue.passive_intel (S1): is_available skip, pcap `-r` run emitting facts +
findings, temp cleanup on success AND error, scope marking, and a software-version
service fact triggering vuln_match offline (no probing). Zeek is never executed."""
from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import orchestrator, registry
from core import scope as scope_mod
from core.config import Config
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.sensor import EngineRun
from core.store import Store
from core.vuln.sync import build_cache
from dashboard import assets as assets_page
from plugins.blue import passive_intel as pi
from plugins.blue.passive_intel import PassiveIntel
from plugins.red import name_discovery as nd

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "zeek"
REPO = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _this_machine(monkeypatch):
    """The appliance is 10.0.0.99 on 10.0.0.0/24, wherever the tests run."""
    monkeypatch.setattr(scope_mod, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(scope_mod, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


def _copy_fixtures(cwd: Path):
    for p in FIX.glob("*.log"):
        shutil.copy(p, cwd / p.name)


def _ctx(tmp_path, cfg, *, target="10.0.0.0/24"):
    run = RunResult(run_id="r1", workflow="passive_intel", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
    ctx = SimpleNamespace(target=target, workflow="passive_intel", config=cfg, store=store,
                          kb=RunKB(kbobj, "r1"), trigger=None,
                          log=logging.getLogger("t.pi"))
    return ctx, store, kbobj


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    cfg.passive_intel_scope = "10.0.0.0/24"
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

    def fake_zeek(args, cwd, *, timeout, live, should_stop=None):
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
    # The public resolver in the traffic is not a host of this network. (It used to be
    # recorded, with in_scope False; only the store's own gate kept it out of reports.)
    assert ips == {"10.0.0.5", "10.0.0.9"}
    ftypes = {f.type for f in store.findings()}
    assert "tls_deprecated_protocol" in ftypes and "tls_self_signed" in ftypes
    assert "ids_notice" in ftypes
    svc = kbobj.get_facts("r1", "service", host="10.0.0.5", port="80")
    assert svc and svc[0].attributes.get("version") == "2.4.49"
    assert not seen["cwd"].exists()         # logdir cleaned up on success


def test_cleanup_on_error(tmp_path, monkeypatch):
    seen = {}

    def boom(args, cwd, *, timeout, live, should_stop=None):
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
                        lambda args, cwd, **kw: _copy_fixtures(Path(cwd)))
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    ctx, store, _ = _ctx(tmp_path, _cfg(tmp_path, passive_intel_pcap=str(pcap)))
    PassiveIntel().run(ctx)
    by_ip = {a.ip: a for a in store.assets()}
    assert by_ip["10.0.0.5"].extra.get("in_scope") is True
    assert "8.8.8.8" not in by_ip


def _run(tmp_path, monkeypatch, logs=None, *, engine=None, before=None, ctx_over=None, **cfg):
    """Run the module over ``logs`` ({name: rows}; None = the fixtures)."""
    seen = {}

    def fake(args, cwd, *, timeout, live, should_stop=None):
        seen.update(args=args, live=live, timeout=timeout, should_stop=should_stop)
        if logs is None:
            _copy_fixtures(Path(cwd))
        for name, rows in (logs or {}).items():
            (Path(cwd) / f"{name}.log").write_text(
                "".join(json.dumps(r) + "\n" for r in rows))
        return engine

    monkeypatch.setattr(pi, "which", lambda _p: "/usr/bin/zeek")
    monkeypatch.setattr(pi, "_default_iface", lambda _c: "eth0")
    monkeypatch.setattr(pi, "zeek_scripts", lambda _b: ["protocols/ssh/software"])
    monkeypatch.setattr(pi, "_run_zeek", fake)
    ctx, store, kb = _ctx(tmp_path, _cfg(tmp_path, **cfg))
    for k, v in (ctx_over or {}).items():
        setattr(ctx, k, v)
    if before:
        before(store)
    PassiveIntel().run(ctx)
    return store, kb, seen


def _tcp(orig, resp, port, svc="", **over):
    return {"id.orig_h": orig, "id.orig_p": 40000, "id.resp_h": resp, "id.resp_p": port,
            "proto": "tcp", "conn_state": "SF", "history": "ShADadFf", "service": svc,
            "orig_pkts": 5, "resp_pkts": 5, **over}


def test_first_seen_passively(tmp_path, monkeypatch):
    store, kb, seen = _run(tmp_path, monkeypatch, {
        "conn": [_tcp("10.0.0.7", "10.0.0.5", 22, "ssh", orig_l2_addr="02:00:00:00:00:07",
                      resp_l2_addr="02:00:00:00:00:05")],
        "dhcp": [{"client_addr": "10.0.0.7", "host_name": "laptop"}],
        "software": [{"host": "10.0.0.5", "host_p": 22, "software_type": "SSH::SERVER",
                      "name": "OpenSSH", "unparsed_version": "OpenSSH_9.2p1"}]})
    by_ip = {a.ip: a for a in store.assets()}
    laptop, server = by_ip["10.0.0.7"], by_ip["10.0.0.5"]
    assert laptop.discovered_by == server.discovered_by == ["passive"]
    assert (laptop.mac, laptop.hostname) == ("02:00:00:00:00:07", "laptop")
    assert laptop.open_ports == []                 # its own port 40000 is not a service
    assert laptop.extra["passive"]["names"] == [{"name": "laptop", "source": "dhcp"}]
    assert server.open_ports == [22]
    assert server.ports[0]["product"] == "OpenSSH" and server.ports[0]["version"] == "9.2p1"
    fact = kb.get_facts("r1", "host", ip="10.0.0.7")[0].attributes
    assert fact["mac"] == "02:00:00:00:00:07" and fact["in_scope"] is True
    assert seen["args"][-1] == "protocols/ssh/software"


def test_heard_names_reach_the_dashboard(tmp_path, monkeypatch):
    # The device page printed them as "{'name': 'laptop', 'source': 'dhcp'}".
    _run(tmp_path, monkeypatch, {
        "dhcp": [{"client_addr": "10.0.0.7", "host_name": "laptop", "mac": "02:00:00:00:00:07"}],
        "dns": [{"id.orig_h": "10.0.0.5", "query": "laptop.lab", "answers": ["10.0.0.7"]}]}
    )[0].save()
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(tmp_path / "r1.json", cfg.results_dir / "r1.json")
    (row,) = assets_page.compute(cfg)
    assert [n["name"] for n in row["names"]] == ["laptop", "laptop.lab"]
    assert row["names"][1]["source"] == "dns"


def test_a_sensor_scope_inside_the_network_covers_all_its_hosts(tmp_path, monkeypatch):
    # .63 ends the /26 but is an ordinary host of the /24 the appliance is on; .0 is the
    # network address of both, and .64 is a neighbour outside the sensor's scope.
    logs = {"conn": [_tcp("10.0.0.63", "10.0.0.5", 22, "ssh"), _tcp("10.0.0.0", "10.0.0.5", 22),
                     _tcp("10.0.0.64", "10.0.0.5", 22)]}
    store, kb, _ = _run(tmp_path, monkeypatch, logs, passive_intel_scope="10.0.0.0/26")
    assert {a.ip for a in store.assets()} == {"10.0.0.5", "10.0.0.63"}
    assert all(f.attributes["in_scope"] for f in kb.get_facts("r1", "host"))


def test_udp_services_are_recorded_as_such(tmp_path, monkeypatch):
    def udp(uid, port, svc):
        return _tcp("10.0.0.7", "10.0.0.30", port, svc, uid=uid, proto="udp", history="Dd")

    def tls(uid, port, **over):
        return {"uid": uid, "id.orig_h": "10.0.0.7", "id.orig_p": 40000,
                "id.resp_h": "10.0.0.30", "id.resp_p": port, "established": True, **over}

    store, kb, _ = _run(tmp_path, monkeypatch, {
        "conn": [udp("C1", 5684, "dtls"), udp("C2", 443, "quic,ssl")],
        "ssl": [tls("C1", 5684, version="DTLSv12", subject="CN=meter", issuer="CN=meter"),
                tls("C2", 443, version="TLSv13", server_name="nas.lab")]})
    a = next(a for a in store.assets() if a.ip == "10.0.0.30")
    assert {(p["port"], p["proto"]) for p in a.ports} == {(443, "udp"), (5684, "udp")}
    assert {(f.attributes["port"], f.attributes["proto"])
            for f in kb.get_facts("r1", "service")} == {(443, "udp"), (5684, "udp")}
    assert a.tls["subject"] == "CN=meter"
    # What reads a tls_cert fact connects to host and port over TCP.
    assert kb.get_facts("r1", "tls_cert") == []


def test_a_hidden_certificate_is_still_fetched_later(tmp_path, monkeypatch):
    """TLS 1.3 encrypts the certificate. Zeek seeing such a handshake used to count as
    knowing the certificate, and name discovery left the server out."""
    grabbed = []

    def grab(host, port, _cfg, **_options):
        grabbed.append((host, port))
        return {"subject_cn": "nas.lab", "subject_dn": "CN=nas.lab", "subject_an": ["nas.lab"]}

    monkeypatch.setattr(nd, "_grab_cert", grab)
    monkeypatch.setattr(nd, "_reverse_dns", lambda *a, **k: "")
    hello = {"id.orig_h": "10.0.0.7", "id.orig_p": 40000, "id.resp_h": "10.0.0.30",
             "id.resp_p": 443, "version": "TLSv13", "server_name": "nas.lab",
             "established": True}
    store, kb, _ = _run(tmp_path, monkeypatch, {
        "conn": [_tcp("10.0.0.7", "10.0.0.30", 443, "ssl")], "ssl": [hello]})
    a = next(a for a in store.assets() if a.ip == "10.0.0.30")
    assert (a.hostname, a.open_ports) == ("nas.lab", [443])     # what it did give away
    ctx = SimpleNamespace(target="10.0.0.0/24", config=_cfg(tmp_path), store=store,
                          kb=RunKB(kb, "r1"), trigger=None, scope=["10.0.0.0/24"],
                          log=logging.getLogger("t.pi"))
    nd.NameDiscovery().run(ctx)
    assert grabbed == [("10.0.0.30", 443)]
    assert kb.get_facts("r1", "tls_cert")[0].attributes["subject"] == "CN=nas.lab"


def test_traffic_never_overwrites_what_a_scan_established(tmp_path, monkeypatch):
    def scanned(store):
        store.add_asset("10.0.0.5", alive=True, mac="02:00:00:00:00:AA", hostname="nas",
                        discovered_by=["arp-sweep"], open_ports=[80],
                        ports=[{"port": 80, "proto": "tcp", "state": "open", "service": "http",
                                "product": "nginx", "version": "", "banner": "nginx",
                                "method": "probed"}])
    store, _, _ = _run(tmp_path, monkeypatch, before=scanned)
    a = next(a for a in store.assets() if a.ip == "10.0.0.5")
    assert (a.mac, a.hostname, a.discovered_by) == ("02:00:00:00:00:AA", "nas", ["arp-sweep"])
    web = next(p for p in a.ports if p["port"] == 80)
    # Apache 2.4.49 was heard, but its version must not be glued to nginx.
    assert (web["product"], web["version"]) == ("nginx", "")
    assert sorted(a.open_ports) == [80, 443]       # the port the scan missed is added


def test_certificates_and_web_servers_reach_the_report(tmp_path, monkeypatch):
    store, _, _ = _run(tmp_path, monkeypatch)
    a = next(a for a in store.assets() if a.ip == "10.0.0.5")
    assert a.http == {"server": "Apache/2.4.49"}
    assert a.tls["subject"] == "CN=shop.example.com"
    assert any(f.type == "tls_certificate" and f.target == "10.0.0.5"
               for f in store.findings())


def test_run_scope_is_the_boundary_when_the_sensor_has_none(tmp_path, monkeypatch):
    logs = {"conn": [_tcp("10.0.0.7", "10.0.0.5", 22), _tcp("10.0.1.7", "10.0.0.5", 22)]}
    store, kb, _ = _run(tmp_path, monkeypatch, logs, passive_intel_scope="",
                        ctx_over={"scope": ["10.0.0.0/24"]})
    assert {a.ip for a in store.assets()} == {"10.0.0.5", "10.0.0.7"}
    # Recording is not licensing: without passive_intel_scope nothing is marked.
    assert not any(f.attributes["in_scope"] for f in kb.get_facts("r1", "host"))


def _coverage(store):
    """How Zeek did, as the saved run tells it."""
    store.run.compute_stats()
    return store.run.stats["passive_sensors"]["zeek"]


def _status(store, ftype="module_status"):
    return [f for f in store.findings() if f.type == ftype]


def test_coverage_note(tmp_path, monkeypatch):
    engine = EngineRun(returncode=0, seconds=60.2, startup_seconds=8, ready=True)
    store, _, _ = _run(tmp_path, monkeypatch, engine=engine)
    (note,) = _status(store)
    assert note.severity == "info" and "60 s" in note.detail and "eth0" in note.detail
    assert "2 host(s) heard" in note.detail and "1 address(es) outside the scope" in note.detail
    z = _coverage(store)
    assert z["ok"] is True and z["seconds"] == 60 and z["connections"] == 3


def test_crashed_engine_is_not_a_quiet_network(tmp_path, monkeypatch):
    engine = EngineRun(returncode=1, ended_early=True, output="fatal error: no such device")
    store, _, _ = _run(tmp_path, monkeypatch, {}, engine=engine)
    assert _status(store) == []
    (err,) = _status(store, "module_error")
    assert "exit code 1" in err.detail and "no such device" in err.detail
    assert _coverage(store)["ok"] is False


@pytest.mark.parametrize("engine,failed", [
    (EngineRun(returncode=0, ready=True, seconds=60), False),      # listened, heard nothing
    (EngineRun(returncode=0, ready=False, seconds=60), True),      # never got that far
    (None, True)])
def test_no_logs_at_all(tmp_path, monkeypatch, engine, failed):
    store, _, _ = _run(tmp_path, monkeypatch, {}, engine=engine)
    assert bool(_status(store, "module_error")) is failed
    if not failed:
        assert _status(store)[0].title == "Passive intel: no traffic heard"
    # As for the IDS and the capture: a sensor that saw nothing proves nothing.
    assert _coverage(store)["ok"] is False


def test_operators_stop_button_reaches_the_engine(tmp_path, monkeypatch):
    stop = lambda: True                                            # noqa: E731
    _, _, seen = _run(tmp_path, monkeypatch, ctx_over={"should_stop": stop})
    assert seen["should_stop"] is stop and seen["live"] is True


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
                        lambda args, cwd, **kw: _copy_fixtures(Path(cwd)))

    cfg = Config(root=tmp_path)
    cfg.vuln_db_path = str(dbp)
    cfg.vuln_min_confidence = "medium"
    cfg.passive_intel_pcap = str(pcap)
    cfg.passive_intel_scope = "10.0.0.0/24"
    cfg.detect_templates_dir = str(tmp_path / "none")

    registry.discover()
    store = orchestrator.run_workflow("pi_flow", "10.0.0.0/24", config=cfg)
    cve = [f for f in store.findings()
           if f.type == "vuln" and "cve:CVE-2021-41773" in f.tags]
    assert cve, "a software-version service fact should trigger an offline CVE match"
    assert cve[0].target == "10.0.0.5"
