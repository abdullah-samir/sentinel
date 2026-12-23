"""red.detect plugin: availability, target resolution (triggered + standalone
from KB), skip-with-reason, and fact/finding emission via an injected
FakeTransport (zero real network)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from core import registry
from core.config import Config
from core.detect.match import Response
from core.detect.transport import FakeTransport
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store
from plugins.red import detect as detect_mod


@pytest.fixture(autouse=True)
def _fixed_interfaces(monkeypatch):
    """The machine the tests run on may itself hold one of the addresses used here."""
    import core.scope as scope
    monkeypatch.setattr(scope, "local_ips", lambda: {"10.0.0.99"})
    monkeypatch.setattr(scope, "_iface_networks", lambda: [("eth0", "10.0.0.0/24")])


HSTS = """
id: http-missing-hsts
info: {name: Missing HSTS, severity: low}
match: {protocol: http, port_hints: [443]}
request: {method: GET, path: /}
matchers:
  - {type: status, values: [200]}
  - {type: header, part: strict-transport-security, negative: true}
matchers_condition: and
"""


@pytest.fixture
def templates_dir(tmp_path):
    d = tmp_path / "det"
    d.mkdir()
    (d / "hsts.yaml").write_text(HSTS, encoding="utf-8")
    return d


def _ctx(tmp_path, cfg, *, target="10.77.1.5", trigger=None):
    run = RunResult(run_id="r1", workflow="web_audit", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    run_kb = RunKB(kb, "r1")
    import logging
    ctx = SimpleNamespace(target=target, workflow="web_audit", config=cfg,
                          store=store, kb=run_kb, trigger=trigger,
                          log=logging.getLogger("test.detect"))
    return ctx, store, kb, run_kb


def _cfg(templates_dir):
    cfg = Config()
    cfg.detect_templates_dir = str(templates_dir)
    cfg.detect_per_host_interval_seconds = 0
    return cfg


def test_is_available_with_httpx():
    ok, _ = detect_mod.Detect().is_available(SimpleNamespace(config=Config()))
    assert ok is True


def test_registered():
    assert "red.detect" in registry.discover()
    cls = registry.discover()["red.detect"]
    assert cls.manifest.consumes == ["service"]
    assert set(cls.manifest.produces) == {"web_app", "tls_cert", "observation"}
    assert cls.manifest.offensive is False


def test_triggered_probes_supplied_host_port(tmp_path, templates_dir, monkeypatch):
    cfg = _cfg(templates_dir)
    fake = FakeTransport(responses={
        ("http", "10.77.1.5", 443, "/"): Response("http", status=200, headers={})})
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)
    ctx, store, kb, _ = _ctx(tmp_path, cfg,
                             trigger={"port": 443, "options": {"service": "https"},
                                      "depth": 1, "rule": "r"})
    detect_mod.Detect().run(ctx)
    assert any(c["host"] == "10.77.1.5" and c["port"] == 443 for c in fake.calls)
    assert [f for f in store.findings() if f.type == "http-missing-hsts"]
    kb.close()


def test_standalone_reads_services_from_kb(tmp_path, templates_dir, monkeypatch):
    cfg = _cfg(templates_dir)
    fake = FakeTransport(responses={
        ("http", "10.77.1.9", 443, "/"): Response("http", status=200, headers={})})
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)
    # Launch target is the /24 that CONTAINS the KB service host, so scope-lock
    # permits the active probe (detect never probes a host outside the launch scope).
    ctx, store, kb, run_kb = _ctx(tmp_path, cfg, target="10.77.1.0/24", trigger=None)
    run_kb.add_fact("service", {"host": "10.77.1.9", "port": 443, "name": "https"})
    detect_mod.Detect().run(ctx)
    assert any(c["host"] == "10.77.1.9" for c in fake.calls)
    kb.close()


def test_standalone_skips_out_of_scope_kb_host(tmp_path, templates_dir, monkeypatch):
    # A service fact for a host OUTSIDE the launch target (e.g. one a passive sensor
    # observed) is never actively probed unless a sensor marked it in_scope.
    cfg = _cfg(templates_dir)
    fake = FakeTransport(responses={
        ("http", "8.8.8.8", 443, "/"): Response("http", status=200, headers={})})
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)
    ctx, store, kb, run_kb = _ctx(tmp_path, cfg, target="10.77.1.0/24", trigger=None)
    run_kb.add_fact("service", {"host": "8.8.8.8", "port": 443, "name": "https"})
    detect_mod.Detect().run(ctx)
    assert not any(c["host"] == "8.8.8.8" for c in fake.calls)
    # but the same host passes once a sensor vouches it is in scope
    run_kb.add_fact("service", {"host": "8.8.8.8", "port": 443, "name": "https",
                                "in_scope": True})
    detect_mod.Detect().run(ctx)
    assert any(c["host"] == "8.8.8.8" for c in fake.calls)
    kb.close()


def test_no_services_and_no_port_skips_with_reason(tmp_path, templates_dir, monkeypatch):
    cfg = _cfg(templates_dir)
    monkeypatch.setattr(detect_mod, "build_transport",
                        lambda config: FakeTransport())
    ctx, store, kb, _ = _ctx(tmp_path, cfg, trigger=None)   # empty KB, no trigger
    detect_mod.Detect().run(ctx)
    skips = [f for f in store.findings() if f.type == "skipped"]
    assert skips and "does not port-scan" in skips[0].detail
    kb.close()


def test_no_templates_skips(tmp_path, monkeypatch):
    cfg = Config()
    cfg.detect_templates_dir = str(tmp_path / "empty")   # missing dir -> no templates
    monkeypatch.setattr(detect_mod, "build_transport",
                        lambda config: FakeTransport())
    ctx, store, kb, _ = _ctx(tmp_path, cfg,
                             trigger={"port": 443, "options": {}, "depth": 1})
    detect_mod.Detect().run(ctx)
    assert any(f.type == "skipped" and "no detection templates" in f.detail
               for f in store.findings())
    kb.close()


# --- every web/TLS service, bounded, and only hosts that may be probed ------
WEB = """
id: page
info: {name: Page, severity: low}
match: {protocol: http, service_hints: [http, https]}
request: {method: GET, path: /}
matchers: [{type: status, values: [200]}]
"""


@pytest.fixture
def web_ctx(tmp_path, monkeypatch):
    """Services on 10.0.0.x, one template, no real network."""
    d = tmp_path / "det"
    d.mkdir()
    (d / "page.yaml").write_text(WEB, encoding="utf-8")
    fake = FakeTransport(default=Response("http", status=200))
    monkeypatch.setattr(detect_mod, "build_transport", lambda config: fake)
    cfg = _cfg(d)
    ctx, store, kb, run_kb = _ctx(tmp_path, cfg, target="10.0.0.0/24")
    ctx.scope = ["10.0.0.0/24"]

    def service(host, port, name="http", **attrs):
        run_kb.add_fact("service", {"host": host, "port": port, "proto": "tcp", "name": name,
                                    **attrs})
    yield SimpleNamespace(ctx=ctx, store=store, fake=fake, cfg=cfg, service=service,
                          asked=lambda: [(c["host"], c["port"]) for c in fake.calls])
    kb.close()


def test_every_identified_web_port_is_checked(web_ctx):
    for port in (80, 4357, 8123, 34727):
        web_ctx.service("10.0.0.2", port)
    web_ctx.service("10.0.0.2", 22, "ssh")
    detect_mod.Detect().run(web_ctx.ctx)
    assert web_ctx.asked() == [("10.0.0.2", p) for p in (80, 4357, 8123, 34727)]
    assert len([f for f in web_ctx.store.findings() if f.type == "page"]) == 4


def test_a_triggered_task_learns_the_scheme_from_the_port_record(web_ctx):
    web_ctx.store.add_asset(ip="10.0.0.5", ports=[
        {"port": 8006, "proto": "tcp", "service": "http", "tunnel": "ssl", "method": "probed"}])
    web_ctx.ctx.target, web_ctx.ctx.trigger = "10.0.0.5", {"port": 8006, "options": {}}
    detect_mod.Detect().run(web_ctx.ctx)
    assert [c["request"]["scheme"] for c in web_ctx.fake.calls] == ["https"]


def test_the_appliance_and_broadcast_are_never_probed(web_ctx):
    for host in ("10.0.0.99", "10.0.0.255", "192.0.2.7"):
        web_ctx.service(host, 80, in_scope=True)
    web_ctx.service("10.0.0.5", 80)
    detect_mod.Detect().run(web_ctx.ctx)
    assert web_ctx.asked() == [("10.0.0.5", 80)]
    web_ctx.fake.calls.clear()
    web_ctx.ctx.target, web_ctx.ctx.trigger = "10.0.0.99", {"port": 80, "options": {}}
    before = len(web_ctx.store.findings())
    detect_mod.Detect().run(web_ctx.ctx)
    assert web_ctx.fake.calls == [] and len(web_ctx.store.findings()) == before


def test_nothing_but_the_appliance_itself_is_said(web_ctx):
    web_ctx.service("10.0.0.99", 80)
    detect_mod.Detect().run(web_ctx.ctx)
    note, = web_ctx.store.findings()
    assert web_ctx.fake.calls == [] and "the appliance itself" in note.detail


def test_per_host_limit_names_what_it_left_out(web_ctx):
    web_ctx.cfg.detect_max_ports_per_host = 2
    for port in (3000, 8081, 8123):
        web_ctx.service("10.0.0.2", port, "http" if port == 8123 else "")
    web_ctx.service("10.0.0.3", 80)
    detect_mod.Detect().run(web_ctx.ctx)
    # the port recon is sure about comes before the guesses
    assert web_ctx.asked() == [("10.0.0.2", 3000), ("10.0.0.2", 8123), ("10.0.0.3", 80)]
    note, = [f for f in web_ctx.store.findings() if f.type == "skipped"]
    assert "1 web/TLS" in note.title and note.evidence == "10.0.0.2:8081"


def _follow_up(web_ctx, host, port):
    ctx = SimpleNamespace(**{**vars(web_ctx.ctx), "target": host,
                             "trigger": {"port": port, "options": {}}})
    detect_mod.Detect().run(ctx)


def test_follow_ups_share_the_limit_per_host_and_one_note(web_ctx):
    # each of them is about one port and would never reach the limit alone
    web_ctx.cfg.detect_max_ports_per_host = 2
    ports = [("10.0.0.2", 80), ("10.0.0.2", 81), ("10.0.0.2", 82), ("10.0.0.3", 80),
             ("10.0.0.2", 83)]
    for host, port in ports:
        web_ctx.service(host, port)
    for host, port in ports:
        _follow_up(web_ctx, host, port)
    assert web_ctx.asked() == [("10.0.0.2", 80), ("10.0.0.2", 81), ("10.0.0.3", 80)]
    note, = [f for f in web_ctx.store.findings() if f.type == "skipped"]
    assert note.title == "Detection incomplete: 2 web/TLS service(s) not (fully) checked"
    assert note.evidence == "10.0.0.2:82, 10.0.0.2:83" and note.evidence in note.detail
    assert note.target == "10.0.0.0/24"


def test_what_a_follow_up_probed_is_neither_asked_again_nor_called_left_out(web_ctx):
    web_ctx.cfg.detect_max_ports_per_host = 2
    web_ctx.fake.default = Response("http", ok=False, error="timeout")       # leaves no fact
    for port in (80, 81):
        web_ctx.service("10.0.0.2", port)
        _follow_up(web_ctx, "10.0.0.2", port)
    web_ctx.fake.calls.clear()
    said = len(web_ctx.store.findings())
    detect_mod.Detect().run(web_ctx.ctx)
    assert web_ctx.fake.calls == [] and len(web_ctx.store.findings()) == said
    web_ctx.service("10.0.0.2", 82)
    detect_mod.Detect().run(web_ctx.ctx)
    assert web_ctx.fake.calls == []
    assert [f.evidence for f in web_ctx.store.findings()[said:]] == ["10.0.0.2:82"]


def test_only_web_and_tls_ports_use_up_the_limit_per_host(web_ctx):
    web_ctx.cfg.detect_max_ports_per_host = 1
    for port, name in ((21, "ftp"), (22, "ssh")):
        web_ctx.service("10.0.0.2", port, name)
    detect_mod.Detect().run(web_ctx.ctx)
    web_ctx.service("10.0.0.2", 80)
    _follow_up(web_ctx, "10.0.0.2", 80)
    assert web_ctx.asked() == [("10.0.0.2", 80)]


def test_spent_request_budget_names_what_it_left_out(web_ctx):
    web_ctx.cfg.detect_max_requests = 1
    for host in ("10.0.0.2", "10.0.0.3", "10.0.0.4"):
        web_ctx.service(host, 80)
    detect_mod.Detect().run(web_ctx.ctx)
    note, = [f for f in web_ctx.store.findings() if f.title.startswith("Detection incomplete")]
    # .3 is the one it ran out on: nothing was asked there either
    assert note.evidence == "10.0.0.3:80, 10.0.0.4:80" and "limit of 1 requests" in note.detail


def test_operator_stop_ends_it_and_is_reported(web_ctx):
    web_ctx.service("10.0.0.2", 80)
    web_ctx.service("10.0.0.3", 80)
    web_ctx.ctx.should_stop = lambda: bool(web_ctx.fake.calls)
    detect_mod.Detect().run(web_ctx.ctx)
    assert web_ctx.asked() == [("10.0.0.2", 80)]
    note, = [f for f in web_ctx.store.findings() if f.type == "skipped"]
    assert "was stopped" in note.detail and note.evidence == "10.0.0.3:80"
    assert note.target == "10.0.0.0/24"          # not the host: nothing was done about it


def test_a_service_the_stop_cut_short_is_not_passed_off_as_checked(web_ctx, tmp_path):
    (tmp_path / "det" / "git.yaml").write_text(
        WEB.replace("id: page", "id: git").replace("path: /}", "path: /.git/HEAD}"),
        encoding="utf-8")
    web_ctx.service("10.0.0.2", 80)
    web_ctx.ctx.should_stop = lambda: bool(web_ctx.fake.calls)      # after the first request
    detect_mod.Detect().run(web_ctx.ctx)
    assert len(web_ctx.fake.calls) == 1
    note, = [f for f in web_ctx.store.findings() if f.type == "skipped"]
    assert "was stopped" in note.detail and note.evidence == "10.0.0.2:80"


def test_two_reasons_for_being_incomplete_are_two_notes(web_ctx):
    web_ctx.cfg.detect_max_ports_per_host = 1
    for host in ("10.0.0.2", "10.0.0.3"):
        for port in (80, 81):
            web_ctx.service(host, port)
    web_ctx.ctx.should_stop = lambda: bool(web_ctx.fake.calls)
    detect_mod.Detect().run(web_ctx.ctx)
    notes = {f.evidence: f.detail for f in web_ctx.store.findings() if f.type == "skipped"}
    assert set(notes) == {"10.0.0.2:81, 10.0.0.3:81", "10.0.0.3:80"}
    assert "per-host" in notes["10.0.0.2:81, 10.0.0.3:81"] and "was stopped" in notes["10.0.0.3:80"]


def test_no_web_or_tls_service_is_said(web_ctx):
    web_ctx.service("10.0.0.2", 22, "ssh")
    detect_mod.Detect().run(web_ctx.ctx)
    note, = web_ctx.store.findings()
    assert note.type == "skipped" and "none of the 1" in note.detail
