"""Tests for red.recon_nmap — python-nmap is mocked so no real scan runs."""
from __future__ import annotations

import os

import nmap
import pytest

from core.config import Config
from core.context import RunContext
from core.events import EventBus
from core.hardware import build_hardware
from core.log import get_logger
from core.schema import RunResult, utcnow_iso
from core.store import Store
from plugins.red import recon_nmap as recon_mod
from plugins.red.recon_nmap import ReconNmap, estimate_cost


# --- fakes mimicking the python-nmap surface the module touches -----------
class FakeHost(dict):
    def __init__(self, state="up", protocols=None, osmatch=None, addresses=None,
                 vendor=None, hostname=""):
        super().__init__()
        self._state = state
        self._hostname = hostname
        if protocols:
            self.update(protocols)
        if osmatch is not None:
            self["osmatch"] = osmatch
        if addresses is not None:
            self["addresses"] = addresses
        if vendor is not None:
            self["vendor"] = vendor

    def state(self):
        return self._state

    def hostname(self):
        return self._hostname

    def all_protocols(self):
        return [p for p in ("ip", "tcp", "udp", "sctp") if p in self]


class FakeScanner:
    def __init__(self, hosts):
        self._hosts = hosts
        self.calls = []

    def scan(self, hosts=None, arguments=None, **kw):
        self.calls.append({"hosts": hosts, "arguments": arguments})
        return {}

    def all_hosts(self):
        return list(self._hosts)

    def __getitem__(self, h):
        return self._hosts[h]


def make_ctx(tmp_path, target="10.0.0.0/24", **cfg_over):
    cfg = Config(root=tmp_path)
    for k, v in cfg_over.items():
        setattr(cfg, k, v)
    run = RunResult(run_id="t", workflow="quick_recon", target=target,
                    started_at=utcnow_iso())
    store = Store(run, tmp_path / "t.json")
    return RunContext(target=target, workflow="quick_recon", config=cfg, store=store,
                      log=get_logger("sentinel.test"), hw=build_hardware(cfg),
                      events=EventBus())


# --- availability ---------------------------------------------------------
def test_is_available_true(monkeypatch):
    monkeypatch.setattr(recon_mod, "which", lambda name: "/usr/bin/nmap")
    ok, reason = ReconNmap().is_available(None)
    assert ok and reason == ""


def test_is_available_without_nmap(monkeypatch):
    monkeypatch.setattr(recon_mod, "which", lambda name: None)
    ok, reason = ReconNmap().is_available(None)
    assert not ok and "nmap" in reason


# --- arg construction: fast vs full ---------------------------------------
def test_full_arg_construction(tmp_path):
    args, fast = ReconNmap()._build_args(make_ctx(tmp_path, nmap_fast=False), "10.0.0.5")
    assert fast is False
    assert "-sT" in args and "-sV" in args
    assert "--top-ports 1000" in args
    assert "-O" not in args
    assert "-T4" in args


def test_fast_arg_construction(tmp_path):
    args, fast = ReconNmap()._build_args(make_ctx(tmp_path, nmap_fast=True), "10.0.0.0/24")
    assert fast is True
    assert "-sT" in args
    assert "-sV" not in args           # version detection skipped in fast mode
    assert "-O" not in args
    assert "--top-ports 100" in args


def test_auto_fast_for_large_target(tmp_path):
    args, fast = ReconNmap()._build_args(make_ctx(tmp_path), "10.0.0.0/24")
    assert fast is True and "-sV" not in args and "--top-ports 100" in args


def test_auto_full_for_single_host(tmp_path):
    args, fast = ReconNmap()._build_args(make_ctx(tmp_path), "10.0.0.5")
    assert fast is False and "-sV" in args and "--top-ports 1000" in args


def test_config_overrides_auto(tmp_path):
    # explicit full on a large target beats the fast auto-default, and vice versa
    _, fast_full = ReconNmap()._build_args(make_ctx(tmp_path, nmap_fast=False), "10.0.0.0/24")
    _, fast_fast = ReconNmap()._build_args(make_ctx(tmp_path, nmap_fast=True), "10.0.0.5")
    assert fast_full is False and fast_fast is True


def test_top_ports_override(tmp_path):
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_top_ports=50), "10.0.0.0/24")
    assert "--top-ports 50" in args


# --- arg construction: timeout --------------------------------------------
def test_timeout_arg_present_by_default(tmp_path):
    args, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_fast=True), "10.0.0.0/24")
    assert "--host-timeout 300s" in args


def test_timeout_override(tmp_path):
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_timeout=120), "10.0.0.0/24")
    assert "--host-timeout 120s" in args


def test_timeout_disabled(tmp_path):
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_timeout=0), "10.0.0.0/24")
    assert "--host-timeout" not in args


# --- arg construction: breadth-aware host-timeout floor -------------------
# Root-cause regression: an All-ports (-p-) sweep under the fixed 300s host-timeout
# truncated the port scan on a /24 -> hosts up but 0 ports. The floor raises (never
# lowers) the per-host timeout for a wide sweep so services are actually found.
def test_all_ports_raises_host_timeout_floor(tmp_path):
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=False, nmap_all_ports=True), "10.0.0.0/24")
    assert "-p-" in args.split()
    assert "--host-timeout 1800s" in args and "--host-timeout 300s" not in args


def test_deep_preset_all_ports_raises_floor(tmp_path):
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_preset="deep"), "10.0.0.0/24")
    assert "-p-" in args.split() and "--host-timeout 1800s" in args


def test_broad_top_ports_raises_half_floor(tmp_path):
    # >1024 ports is "broad" -> half the all-ports floor (900s), still >> 300s.
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_top_ports=5000), "10.0.0.0/24")
    assert "--top-ports 5000" in args and "--host-timeout 900s" in args


def test_narrow_top_ports_keeps_300(tmp_path):
    # top-1000 is narrow (<=1024) -> configured 300s unchanged (no over-inflation).
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=False, nmap_top_ports=1000), "10.0.0.0/24")
    assert "--top-ports 1000" in args and "--host-timeout 300s" in args


def test_custom_broad_ports_raise_floor_narrow_does_not(tmp_path):
    broad, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_port_spec="1-2000"), "10.0.0.0/24")
    assert "--host-timeout 900s" in broad
    narrow, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_port_spec="22,80,443"), "10.0.0.0/24")
    assert "--host-timeout 300s" in narrow


def test_floor_never_lowers_a_larger_configured_timeout(tmp_path):
    # configured 3600 > 1800 floor -> keep 3600 (floor only ever raises).
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=False, nmap_all_ports=True,
                 nmap_timeout=3600), "10.0.0.0/24")
    assert "--host-timeout 3600s" in args


def test_disabled_timeout_stays_disabled_even_for_all_ports(tmp_path):
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=False, nmap_all_ports=True,
                 nmap_timeout=0), "10.0.0.0/24")
    assert "--host-timeout" not in args


def test_floor_zero_disables_floor_for_wide_sweep(tmp_path):
    # Expert opt-out: floor=0 -> a wide sweep keeps the raw per-host timeout.
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=False, nmap_all_ports=True,
                 nmap_broad_timeout_floor=0), "10.0.0.0/24")
    assert "--host-timeout 300s" in args


def test_two_phase_all_ports_stage2_carries_floored_timeout(tmp_path, monkeypatch):
    # The real bug lived in stage-2 (-p- inherited there). It must carry the floor.
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _full_host()},
                             nmap_fast=False, nmap_all_ports=True)
    # v5: a quick priority tier (seconds) precedes the long sweep; the LONG one
    # carries the floored timeout, the priority tier keeps the short one.
    priority, wide = fake.calls[1]["arguments"], fake.calls[2]["arguments"]
    assert "--top-ports 1000" in priority and "--host-timeout 300s" in priority
    assert "-p-" in wide.split() and "--host-timeout 1800s" in wide


@pytest.mark.parametrize("spec", ["1-", "-65535", "T:1-", "1-65535"])
def test_open_ended_and_full_range_custom_specs_get_all_floor(tmp_path, spec):
    # A custom spec covering (nearly) all 65535 ports is the SAME scan as -p-,
    # so it earns the full 1800s floor -- not the half floor, and never 300s.
    # Open-ended ranges ('1-', '-65535', 'T:1-') must not silently parse to 0.
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_port_spec=spec), "10.0.0.0/24")
    assert "--host-timeout 1800s" in args, (spec, args)


def test_mid_open_range_is_broad_not_all(tmp_path):
    # '40000-' spans ~25k ports: broad (900s), but not a full sweep (not 1800s).
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_port_spec="40000-"), "10.0.0.0/24")
    assert "--host-timeout 900s" in args


def test_port_breadth_classifier_units():
    # Direct unit coverage of the breadth classifier edge cases.
    b = recon_mod._port_breadth
    assert b(("all", None)) == "all"
    assert b(("custom", "1-")) == "all"          # open-ended -> full range
    assert b(("custom", "1-65535")) == "all"
    assert b(("custom", "40000-")) == "broad"
    assert b(("custom", "22,80,443")) == "narrow"
    assert b(("custom", "T:")) == "narrow"        # bare protocol prefix -> 0 ports
    assert b(("custom", "nonsense")) == "narrow"  # unparseable -> narrow, never crash
    assert b(("top", 65535)) == "all"
    assert b(("top", 5000)) == "broad"
    assert b(("top", 100)) == "narrow"


# --- arg construction: privilege gating -----------------------------------
def test_full_with_privileged_has_sv_and_o(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=False, nmap_privileged=True), "10.0.0.5")
    assert "-sS" in args and "-sV" in args and "-O" in args
    assert "--top-ports 1000" in args


def test_fast_with_privileged_is_syn_no_version_no_os(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    args, fast = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_privileged=True), "10.0.0.0/24")
    assert fast is True
    assert "-sS" in args                # SYN scan honored
    assert "-sV" not in args            # no version in fast mode
    assert "-O" not in args             # OS detection skipped in fast mode
    assert "--top-ports 100" in args


def test_privileged_nonroot_uses_syn_os_via_scoped_sudo(tmp_path, monkeypatch):
    # "Privileged scan mode" now works without the dashboard being root: SYN/OS
    # args are chosen and nmap runs via the scoped `sudo nmap` grant.
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    ctx = make_ctx(tmp_path, nmap_fast=False, nmap_privileged=True)
    args, _ = ReconNmap()._build_args(ctx, "10.0.0.5")
    assert "-sS" in args and "-sT" not in args and "-O" in args and "-sV" in args
    assert ReconNmap()._use_sudo(ctx) is True        # elevated via scoped sudo


def test_privileged_off_is_unprivileged_connect_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    ctx = make_ctx(tmp_path, nmap_fast=False)        # privileged mode off (default)
    args, _ = ReconNmap()._build_args(ctx, "10.0.0.5")
    assert "-sT" in args and "-sS" not in args and "-O" not in args
    assert ReconNmap()._use_sudo(ctx) is False


def test_run_passes_sudo_when_privileged_nonroot(tmp_path, monkeypatch):
    rec = {}

    class _Fake:
        def scan(self, hosts=None, arguments=None, sudo=False, **kw):
            rec["sudo"] = sudo
            return {}

        def all_hosts(self):
            return []

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(nmap, "PortScanner", lambda: _Fake())
    ReconNmap().run(make_ctx(tmp_path, target="10.0.0.5", nmap_privileged=True))
    assert rec["sudo"] is True


def test_run_no_sudo_when_privileged_off(tmp_path, monkeypatch):
    rec = {}

    class _Fake:
        def scan(self, hosts=None, arguments=None, sudo=False, **kw):
            rec["sudo"] = sudo
            return {}

        def all_hosts(self):
            return []

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(nmap, "PortScanner", lambda: _Fake())
    ReconNmap().run(make_ctx(tmp_path, target="10.0.0.5"))     # privileged off
    assert rec["sudo"] is False


# --- full-mode scan: assets + findings + version evidence -----------------
def test_scan_emits_assets_and_findings(tmp_path, monkeypatch):
    tcp = {
        23: {"state": "open", "name": "telnet", "product": "", "version": "", "extrainfo": ""},
        80: {"state": "open", "name": "http", "product": "lighttpd", "version": "1.4", "extrainfo": ""},
        22: {"state": "open", "name": "ssh", "product": "OpenSSH", "version": "9.2", "extrainfo": ""},
        9999: {"state": "closed", "name": "", "product": "", "version": "", "extrainfo": ""},
    }
    up = FakeHost(
        state="up", protocols={"tcp": tcp},
        osmatch=[{"name": "Linux 3.x", "accuracy": "90"},
                 {"name": "Linux 5.x", "accuracy": "96"}],
        addresses={"ipv4": "10.0.0.8", "mac": "AA:BB:CC:DD:EE:FF"},
        vendor={"AA:BB:CC:DD:EE:FF": "Raspberry Pi"},
        hostname="pi.local",
    )
    down = FakeHost(state="down", protocols={})
    fake = FakeScanner({"10.0.0.8": up, "10.0.0.9": down})
    monkeypatch.setattr(nmap, "PortScanner", lambda: fake)

    # single-pass path: one scan carries the full -sV args (two-phase is covered
    # separately in the P3 tests below)
    ctx = make_ctx(tmp_path, nmap_fast=False, nmap_two_phase=False)
    ReconNmap().run(ctx)

    # full-mode args, correct target
    call = fake.calls[0]
    assert "-sT" in call["arguments"] and "-sV" in call["arguments"]
    assert "--top-ports 1000" in call["arguments"]
    assert call["hosts"] == "10.0.0.0/24"

    # one asset for the up host only
    assets = ctx.store.assets()
    assert len(assets) == 1
    a = assets[0]
    assert a.ip == "10.0.0.8"
    assert a.alive is True
    assert a.open_ports == [22, 23, 80]          # closed port excluded, sorted
    assert a.os_guess == "Linux 5.x"             # highest accuracy wins
    assert a.mac == "AA:BB:CC:DD:EE:FF"
    assert a.vendor == "Raspberry Pi"
    assert a.hostname == "pi.local"

    # one finding per open service, with sensible severities
    svc = [f for f in ctx.store.findings() if f.type == "open_service"]
    assert len(svc) == 3
    sev = {f.title: f.severity for f in svc}
    assert sev["telnet (23/tcp) open"] == "high"
    assert sev["http (80/tcp) open"] == "low"
    assert sev["ssh (22/tcp) open"] == "info"

    ctx.store.run.compute_stats()
    stats = ctx.store.run.stats
    assert stats["hosts_up"] == 1
    assert stats["findings_by_severity"]["high"] == 1


def test_recon_forwards_hosts_and_ports_to_scratch(tmp_path, monkeypatch):
    """Discovered hosts + their open ports are published to the store scratch so a
    later chained step (Full Audit) can consume them without retyping."""
    tcp = {22: {"state": "open", "name": "ssh"}, 80: {"state": "open", "name": "http"},
           443: {"state": "closed", "name": "https"}}
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    down = FakeHost(state="down", protocols={})
    fake = FakeScanner({"10.0.0.8": up, "10.0.0.9": down})
    monkeypatch.setattr(nmap, "PortScanner", lambda: fake)
    ctx = make_ctx(tmp_path, nmap_fast=True)
    ReconNmap().run(ctx)
    assert ctx.store.get("recon.hosts") == ["10.0.0.8"]          # only the up host
    assert ctx.store.get("recon.open_ports") == {"10.0.0.8": [22, 80]}  # open only


def test_recon_scratch_empty_when_no_hosts(tmp_path, monkeypatch):
    monkeypatch.setattr(nmap, "PortScanner", lambda: FakeScanner({}))
    ctx = make_ctx(tmp_path)
    ReconNmap().run(ctx)
    assert ctx.store.get("recon.hosts") is None                 # nothing forwarded


# --- unified device-type inference (pure; with and without nmap OS data) ----
def test_device_type_uses_nmap_when_matched():
    d = recon_mod.infer_device_type([80], {80: "http"}, "",
                                    nmap_os_type="router", nmap_matched=True)
    assert d["device_type"] == "Router" and d["device_confidence"] == "high"
    assert "nmap OS fingerprint" in d["device_reasoning"]


def test_device_type_nmap_general_purpose_label():
    d = recon_mod.infer_device_type([22], {22: "ssh"}, "",
                                    nmap_os_type="general purpose", nmap_matched=True)
    assert d["device_type"] == "Computer / general-purpose host"
    assert d["device_confidence"] == "high"


def test_device_type_printer_heuristic():
    d = recon_mod.infer_device_type([9100], {9100: "jetdirect"}, "")
    assert d["device_type"] == "Printer" and d["device_confidence"] == "medium"
    assert "heuristic" in d["device_reasoning"]


def test_device_type_windows_and_nas_and_vendor():
    assert recon_mod.infer_device_type([445, 139], {445: "microsoft-ds"}, "")["device_type"] \
        == "Windows host"
    assert "NAS" in recon_mod.infer_device_type([111, 2049], {2049: "nfs"}, "")["device_type"]
    assert "Router" in recon_mod.infer_device_type([80], {80: "http"},
                                                   "Ubiquiti Inc")["device_type"]


def test_device_type_one_coherent_guess_not_two():
    # printer signature wins outright even with an SMB port also open
    d = recon_mod.infer_device_type([9100, 445], {9100: "jetdirect", 445: "microsoft-ds"}, "")
    assert d["device_type"] == "Printer"           # single label, not "Printer / Windows"


def test_device_type_default_low_confidence():
    d = recon_mod.infer_device_type([], {}, "")
    assert d["device_confidence"] == "low" and d["device_type"]


# --- enriched asset population (ports / os_accuracy / device / scripts / tls) ---
def test_recon_enriches_ports_and_device(tmp_path, monkeypatch):
    tcp = {22: {"state": "open", "name": "ssh", "product": "OpenSSH",
                "version": "9.2", "extrainfo": "protocol 2.0"},
           445: {"state": "open", "name": "microsoft-ds"}}
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    assert a.open_ports == [22, 445]
    by_port = {p["port"]: p for p in a.ports}
    assert by_port[22]["service"] == "ssh" and by_port[22]["version"] == "9.2"
    assert by_port[22]["banner"] == "OpenSSH 9.2 protocol 2.0"
    assert a.device_type == "Windows host"            # heuristic (no OS data)


def test_recon_captures_os_accuracy_and_nmap_device(tmp_path, monkeypatch):
    up = FakeHost(state="up",
                  protocols={"tcp": {22: {"state": "open", "name": "ssh"}}},
                  osmatch=[{"name": "Linux 5.x", "accuracy": "96",
                            "osclass": [{"type": "general purpose"}]}],
                  addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    assert a.os_guess == "Linux 5.x" and a.os_accuracy == 96
    assert a.device_type == "Computer / general-purpose host"   # nmap-backed
    assert a.device_confidence == "high"


def test_recon_collects_scripts_tls_http(tmp_path, monkeypatch):
    tcp = {443: {"state": "open", "name": "https", "script": {
        "ssl-cert": "Subject: CN=example.com\nIssuer: CN=Test CA\nNot valid after: 2027-01-01",
        "http-title": "Example Domain"}}}
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    assert any("ssl-cert" in k for k in a.scripts)
    assert a.tls.get("subject") == "CN=example.com"
    assert a.http.get("title") == "Example Domain"


def test_text_from_a_server_is_stored_as_one_readable_line(tmp_path, monkeypatch):
    # nmap prints what is not ASCII as bytes, and a server can send anything
    tcp = {443: {"state": "open", "name": "https", "script": {
        "ssl-cert": "Subject: commonName=caf\\xC3\\xA9.example\nIssuer: CN=A\x07B",
        "http-title": "\n  Sam\\xE2\\x80\\x99s \t caf\\xC3\\xA9 \nRequested resource was /x",
        "http-server-header": "\n  nginx\x1b[31m\n"}}}
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    assert (a.tls["subject"], a.tls["issuer"]) == ("commonName=café.example", "CN=AB")
    assert a.http == {"title": "Sam’s café", "server": "nginx[31m"}


def test_recon_truncates_large_script(tmp_path, monkeypatch):
    big = "x" * 5000
    tcp = {80: {"state": "open", "name": "http", "script": {"http-enum": big}}}
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    val = next(v for k, v in a.scripts.items() if "http-enum" in k)
    assert "truncated" in val and len(val) < 5000


def _only_asset(tmp_path, monkeypatch, hosts):
    monkeypatch.setattr(nmap, "PortScanner", lambda: FakeScanner(hosts))
    ctx = make_ctx(tmp_path, nmap_fast=False)
    ReconNmap().run(ctx)
    assets = [a for a in ctx.store.assets() if a.kind == "host"]
    assert len(assets) == 1
    return assets[0]


def test_smbv1_is_high(tmp_path, monkeypatch):
    tcp = {445: {"state": "open", "name": "microsoft-ds", "product": "Samba",
                 "version": "", "extrainfo": "SMBv1"}}
    up = FakeHost(state="up", protocols={"tcp": tcp})
    fake = FakeScanner({"10.0.0.5": up})
    monkeypatch.setattr(nmap, "PortScanner", lambda: fake)
    ctx = make_ctx(tmp_path)
    ReconNmap().run(ctx)
    smb = [f for f in ctx.store.findings() if "445/tcp" in f.title]
    assert smb and smb[0].severity == "high"


# --- fast-mode scan: findings still emit without version detection --------
def test_findings_emit_without_version_in_fast_mode(tmp_path, monkeypatch):
    tcp = {
        23: {"state": "open", "name": "telnet", "product": "", "version": "", "extrainfo": ""},
        80: {"state": "open", "name": "http", "product": "", "version": "", "extrainfo": ""},
    }
    up = FakeHost(state="up", protocols={"tcp": tcp})
    fake = FakeScanner({"10.0.0.8": up})
    monkeypatch.setattr(nmap, "PortScanner", lambda: fake)

    ctx = make_ctx(tmp_path, nmap_fast=True, nmap_two_phase=False)   # single-pass fast args
    ReconNmap().run(ctx)

    assert "-sV" not in fake.calls[0]["arguments"]
    assert "--top-ports 100" in fake.calls[0]["arguments"]

    svc = {f.title: f for f in ctx.store.findings() if f.type == "open_service"}
    assert svc["telnet (23/tcp) open"].severity == "high"
    assert svc["http (80/tcp) open"].severity == "low"
    # evidence uses the port-table service name, with no version string
    assert svc["telnet (23/tcp) open"].evidence == "23/tcp telnet"
    assert ctx.store.assets()[0].open_ports == [23, 80]


# --- edge cases -----------------------------------------------------------
def test_no_target_is_graceful(tmp_path, monkeypatch):
    fake = FakeScanner({})
    monkeypatch.setattr(nmap, "PortScanner", lambda: fake)
    ctx = make_ctx(tmp_path, target="")
    ReconNmap().run(ctx)
    assert fake.calls == []                        # never scanned
    assert any("no target" in f.title.lower() for f in ctx.store.findings())


def test_scan_exception_is_recorded(tmp_path, monkeypatch):
    class Boom:
        def scan(self, **kw):
            raise RuntimeError("nmap boom")
    monkeypatch.setattr(nmap, "PortScanner", lambda: Boom())
    ctx = make_ctx(tmp_path)
    ReconNmap().run(ctx)
    errs = [f for f in ctx.store.findings() if f.type == "module_error"]
    assert errs and "boom" in errs[0].detail


# --- -Pn (skip host discovery) -------------------------------------------
def test_pn_absent_by_default(tmp_path):
    args, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_fast=True), "10.0.0.0/24")
    assert "-Pn" not in args


def test_pn_adds_flag(tmp_path):
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=True, nmap_pn=True), "10.0.0.0/24")
    assert "-Pn" in args


def test_pn_composes_with_privileged_full(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=False, nmap_privileged=True, nmap_pn=True), "10.0.0.5")
    assert "-Pn" in args and "-sS" in args and "-sV" in args and "-O" in args


# --- -Pn host accounting: alive must mean "responded", not "was scanned" ---
def _open_host(port=22, name="ssh"):
    return FakeHost(state="up", protocols={"tcp": {
        port: {"state": "open", "name": name, "product": "", "version": "", "extrainfo": ""}}})


def _dead_host(port=80):
    # -Pn forces state "up", but the address answered nothing (all filtered, no MAC)
    return FakeHost(state="up", protocols={"tcp": {
        port: {"state": "filtered", "name": "http", "product": "", "version": "", "extrainfo": ""}}})


def test_pn_drops_no_response_addresses(tmp_path, monkeypatch):
    hosts = {ip: _open_host() for ip in ("10.0.0.5", "10.0.0.6", "10.0.0.7")}
    for i in range(10, 30):                      # ~20 dead addresses forced "up" by -Pn
        hosts[f"10.0.0.{i}"] = _dead_host()
    hosts["10.0.0.40"] = FakeHost(state="up", protocols={"tcp": {}})   # nothing at all
    monkeypatch.setattr(nmap, "PortScanner", lambda: FakeScanner(hosts))

    ctx = make_ctx(tmp_path, nmap_pn=True, nmap_fast=True)
    ReconNmap().run(ctx)

    assets = ctx.store.assets()
    assert len(assets) == 3                      # not 24 — only responders kept
    assert {a.ip for a in assets} == {"10.0.0.5", "10.0.0.6", "10.0.0.7"}
    assert all(a.alive for a in assets)
    ctx.store.run.compute_stats()
    assert ctx.store.run.stats["hosts_up"] == 3


def test_pn_keeps_ping_silent_host_with_mac(tmp_path, monkeypatch):
    # ARP-replied (has MAC) but all ports filtered -> still alive under -Pn
    live = FakeHost(state="up",
                    protocols={"tcp": {80: {"state": "filtered", "name": "http",
                                            "product": "", "version": "", "extrainfo": ""}}},
                    addresses={"ipv4": "10.0.0.9", "mac": "DE:AD:BE:EF:00:09"},
                    vendor={"DE:AD:BE:EF:00:09": "Acme"})
    hosts = {"10.0.0.9": live, "10.0.0.50": FakeHost(state="up", protocols={"tcp": {}})}
    monkeypatch.setattr(nmap, "PortScanner", lambda: FakeScanner(hosts))

    ctx = make_ctx(tmp_path, nmap_pn=True, nmap_fast=True)
    ReconNmap().run(ctx)

    assets = ctx.store.assets()
    assert [a.ip for a in assets] == ["10.0.0.9"]     # MAC proves life; dead one dropped
    assert assets[0].mac == "DE:AD:BE:EF:00:09" and assets[0].vendor == "Acme"
    assert assets[0].open_ports == []


def test_mac_vendor_parsed_when_present(tmp_path, monkeypatch):
    host = FakeHost(state="up", protocols={"tcp": {
        22: {"state": "open", "name": "ssh", "product": "", "version": "", "extrainfo": ""}}},
        addresses={"ipv4": "10.0.0.8", "mac": "AA:BB:CC:00:00:08"},
        vendor={"AA:BB:CC:00:00:08": "Raspberry Pi"})
    monkeypatch.setattr(nmap, "PortScanner", lambda: FakeScanner({"10.0.0.8": host}))

    ctx = make_ctx(tmp_path, nmap_fast=True)          # default discovery
    ReconNmap().run(ctx)
    a = ctx.store.assets()[0]
    assert a.mac == "AA:BB:CC:00:00:08" and a.vendor == "Raspberry Pi"


def test_default_discovery_keeps_up_host_without_open_ports(tmp_path, monkeypatch):
    # No -Pn: nmap only reports up hosts, so a firewalled up host (all filtered,
    # no MAC) is authoritative and must NOT be dropped.
    monkeypatch.setattr(nmap, "PortScanner", lambda: FakeScanner({"10.0.0.2": _dead_host()}))
    ctx = make_ctx(tmp_path, nmap_fast=True)          # nmap_pn defaults False
    ReconNmap().run(ctx)
    assets = ctx.store.assets()
    assert [a.ip for a in assets] == ["10.0.0.2"]     # kept under default discovery
    assert assets[0].alive is True and assets[0].open_ports == []


# --- Phase 1 Commit 2: full option set (args per group), validation, estimator -
def test_technique_connect_and_udp_root(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    a, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_privileged=True, nmap_scan_type="udp"), "10.0.0.5")
    assert "-sU" in a
    b, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_scan_type="connect"), "10.0.0.5")
    assert "-sT" in b


def test_root_only_technique_rejected_when_unprivileged(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(ValueError):
        ReconNmap()._build_args(make_ctx(tmp_path, nmap_scan_type="syn"), "10.0.0.5")


def test_multiple_techniques_run_together(tmp_path, monkeypatch):
    # SYN + UDP now run in one scan: -sS -sU both present.
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    a, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_privileged=True, nmap_scan_type="syn,udp"), "10.0.0.5")
    assert "-sS" in a and "-sU" in a
    # ACK + UDP too
    b, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_privileged=True, nmap_scan_type="ack udp"), "10.0.0.5")
    assert "-sA" in b and "-sU" in b


def test_two_tcp_techniques_rejected(tmp_path, monkeypatch):
    # nmap accepts only ONE TCP scan type. connect/syn/ack are ALL TCP scan types,
    # so any two of them together must be rejected before reaching nmap. (This is the
    # regression for the live `-sT -sU -sA` failure: ack is a TCP type too, and the
    # old check only guarded connect+syn.)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    for combo in ("connect,syn", "connect,ack", "syn,ack", "connect,udp,ack", "syn,udp,ack"):
        with pytest.raises(ValueError):
            ReconNmap()._build_args(
                make_ctx(tmp_path, nmap_privileged=True, nmap_scan_type=combo), "10.0.0.5")


def test_os_detection_requires_root(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(ValueError):
        ReconNmap()._build_args(make_ctx(tmp_path, nmap_os=True), "10.0.0.5")


def test_port_selection_all_and_custom(tmp_path):
    a1, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_all_ports=True), "10.0.0.5")
    assert "-p-" in a1 and "--top-ports" not in a1
    a2, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_port_spec="22,80,443"), "10.0.0.5")
    assert "-p 22,80,443" in a2


def test_all_ports_flag_precedence_over_top_ports(tmp_path):
    # all-ports flag set -> -p- and NOT --top-ports, even with a top_ports value
    a_set, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_all_ports=True, nmap_top_ports=1000), "10.0.0.5")
    assert "-p-" in a_set and "--top-ports" not in a_set
    # flag unset -> args unchanged (the top_ports value is honored as before)
    a_unset, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_all_ports=False, nmap_top_ports=1000), "10.0.0.5")
    assert "--top-ports 1000" in a_unset and "-p-" not in a_unset


def test_all_ports_preset_not_downgraded_by_top_ports(tmp_path):
    # a preset that selects all ports ("deep") must win over a lingering
    # top_ports value -> -p-, not --top-ports
    a, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_preset="deep", nmap_top_ports=1000), "10.0.0.5")
    assert "-p-" in a and "--top-ports" not in a
    # but an explicit custom -p spec still narrows the deep preset
    a2, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_preset="deep", nmap_port_spec="22,80"), "10.0.0.5")
    assert "-p 22,80" in a2 and "-p-" not in a2


def test_version_intensity_only_when_sv_on(tmp_path):
    on, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_fast=False, nmap_version_intensity=7), "10.0.0.5")
    assert "-sV" in on and "--version-intensity 7" in on
    # intensity set but -sV off -> silently omitted, NOT an error
    off, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_version=False, nmap_version_intensity=7), "10.0.0.5")
    assert "--version-intensity" not in off and "-sV" not in off


_FAKE_NSE_DB = {
    "http-title": frozenset({"default", "discovery", "safe"}),
    "ssl-cert": frozenset({"default", "discovery", "safe"}),
    "banner": frozenset({"discovery", "safe"}),
    "http-open-proxy": frozenset({"default", "discovery", "external", "safe"}),
    "whois-ip": frozenset({"discovery", "external", "safe"}),
    "smb-vuln-ms17-010": frozenset({"vuln", "safe"}),
    "http-slowloris": frozenset({"dos", "intrusive"}),
    "ftp-brute": frozenset({"brute", "intrusive"}),
}


def _script_ids(args: str):
    tok = [t for t in args.split() if t.startswith("--script=")]
    assert len(tok) == 1, args
    return tok[0][len("--script="):].split(",")


def test_nse_default_and_categories(tmp_path, monkeypatch):
    # v5: a category selection is RESOLVED into explicit script ids. nmap's own
    # selectors (-sC / --script=default) would pull in scripts of the forbidden
    # "external" category (default ∩ external is not empty), so they never reach nmap.
    from core import nse
    monkeypatch.setattr(nse, "script_db", lambda path="": _FAKE_NSE_DB)
    a1, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_scripts="default"), "10.0.0.5")
    assert "-sC" not in a1.split() and "--script=default" not in a1
    assert _script_ids(a1) == ["http-title", "ssl-cert"]          # external one dropped
    assert "--script-timeout 60s" in a1
    a2, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_scripts="safe,discovery"), "10.0.0.5")
    ids = _script_ids(a2)
    assert {"http-title", "ssl-cert", "banner"} <= set(ids)
    assert not {"http-open-proxy", "whois-ip", "http-slowloris", "ftp-brute"} & set(ids)
    # a script named outright is honoured; one in the forbidden category never is
    a3, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_scripts="banner,whois-ip"), "10.0.0.5")
    assert _script_ids(a3) == ["banner"]
    # nothing left to run -> no --script at all (fail closed, never an open selector)
    a4, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_scripts="external"), "10.0.0.5")
    assert "--script" not in a4


def test_nse_without_script_db_uses_one_quoted_selector(tmp_path, monkeypatch):
    # No script database (nmap's scripts not installed where we look): fall back to a
    # boolean selector that still carries the exclusions, as ONE shell-safe argument.
    import shlex
    from core import nse
    monkeypatch.setattr(nse, "script_db", lambda path="": {})
    a, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_scripts="default"), "10.0.0.5")
    sel = [t for t in shlex.split(a) if t.startswith("--script=")]
    assert len(sel) == 1 and "external" in sel[0] and "not" in sel[0]
    assert "-sC" not in shlex.split(a)
    # an injection attempt never reaches the command line
    b, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_scripts="http-title;rm -rf /"), "10.0.0.5")
    assert "rm" not in b and ";" not in b


def test_performance_detail_flags(tmp_path):
    a, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_traceroute=True, nmap_reason=True,
                 nmap_min_rate=500, nmap_max_retries=1), "10.0.0.5")
    assert "--traceroute" in a and "--reason" in a
    assert "--min-rate 500" in a and "--max-retries 1" in a
    # defaults: none of the flags appear
    b, _ = ReconNmap()._build_args(make_ctx(tmp_path), "10.0.0.5")
    for flag in ("--traceroute", "--reason", "--min-rate", "--max-retries"):
        assert flag not in " ".join(b)


def test_ping_only_skips_port_scan(tmp_path):
    a, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_ping_only=True), "10.0.0.0/24")
    assert "-sn" in a and "--top-ports" not in a and "-sV" not in a


def test_timing_group(tmp_path):
    a, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_timing="3"), "10.0.0.5")
    assert "-T3" in a and "--max-rate" not in a
    # nmap's own T2 waits 0.4 s after every single probe, for a whole group of hosts: the
    # scan is held to a pace it can finish at instead
    a, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_timing="2"), "10.0.0.5")
    assert "-T2" not in a and "-T3" in a and "--max-rate 100" in a


def test_presets_expand(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    q, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_preset="quick"), "10.0.0.5")
    assert "--top-ports 100" in q and "-sV" not in q
    from core import nse
    monkeypatch.setattr(nse, "script_db", lambda path="": _FAKE_NSE_DB)
    s, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_preset="standard"), "10.0.0.5")
    assert "-sV" in s and "--top-ports 1000" in s
    assert _script_ids(s) == ["http-title", "ssl-cert"]           # the default set, resolved
    t, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_preset="thorough"), "10.0.0.5")
    assert "--version-intensity 7" in t
    assert _script_ids(t) == ["banner", "http-title", "smb-vuln-ms17-010", "ssl-cert"] \
        or _script_ids(t) == ["banner", "http-title", "ssl-cert"]
    d, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_preset="deep"), "10.0.0.5")
    assert "-p-" in d


def test_existing_fast_full_modes_still_work(tmp_path):
    f, fast = ReconNmap()._build_args(make_ctx(tmp_path, nmap_fast=True), "10.0.0.0/24")
    assert fast is True and "--top-ports 100" in f and "-sV" not in f
    g, full = ReconNmap()._build_args(make_ctx(tmp_path, nmap_fast=False), "10.0.0.5")
    assert full is False and "-sV" in g and "--top-ports 1000" in g


def test_estimator_flags_cost_drivers(tmp_path):
    e = estimate_cost(make_ctx(tmp_path, nmap_all_ports=True).config, "10.0.0.5")
    assert e["category"] == "very-slow" and "all 65535 ports" in e["drivers"]
    e2 = estimate_cost(make_ctx(tmp_path, nmap_scan_type="udp").config, "10.0.0.5")
    assert e2["category"] == "very-slow" and "UDP scan" in e2["drivers"]
    e3 = estimate_cost(make_ctx(tmp_path, nmap_scripts="vuln").config, "10.0.0.5")
    assert e3["intrusive"] is True and e3["category"] in ("slow", "very-slow")
    e4 = estimate_cost(make_ctx(tmp_path, nmap_fast=True).config, "10.0.0.5")
    assert e4["category"] == "fast" and e4["drivers"] == []
    e5 = estimate_cost(make_ctx(tmp_path).config, "10.0.0.0/24")
    assert "large subnet" in e5["drivers"]


def test_estimator_is_honest_categories_not_minutes(tmp_path):
    e = estimate_cost(make_ctx(tmp_path).config, "10.0.0.5")
    assert e["category"] in ("fast", "moderate", "slow", "very-slow")
    assert isinstance(e["drivers"], list) and isinstance(e["intrusive"], bool)


def test_effective_recon_summary_reflects_derived_state(tmp_path):
    from plugins.red.recon_nmap import effective_recon
    # full (version-on) mode -> readout says service detection on
    full = effective_recon(make_ctx(tmp_path, nmap_fast=False).config, "10.0.0.5")
    assert full["version"] is True and full["techniques"]
    assert isinstance(full["ports"], str) and full["ports"]
    # fast mode -> service detection off (nothing to version-match later)
    fast = effective_recon(make_ctx(tmp_path, nmap_fast=True).config, "10.0.0.5")
    assert fast["version"] is False
    # OS only when privileged + requested
    osd = effective_recon(
        make_ctx(tmp_path, nmap_fast=False, nmap_privileged=True, nmap_os=True).config,
        "10.0.0.5")
    assert osd["os"] is True
    # all-ports preset is reflected in the ports label
    allp = effective_recon(make_ctx(tmp_path, nmap_all_ports=True).config, "10.0.0.5")
    assert "all" in allp["ports"]


def test_resolve_plan_reads_thorough_discovery(tmp_path):
    from plugins.red.recon_nmap import _resolve_plan
    plain = _resolve_plan(make_ctx(tmp_path).config, "10.0.0.0/24", True)
    assert plain["thorough_discovery"] is False
    thr = _resolve_plan(make_ctx(tmp_path, nmap_thorough_discovery=True).config,
                        "10.0.0.0/24", True)
    assert thr["thorough_discovery"] is True


def test_discovery_args_thorough_adds_probes(tmp_path):
    from plugins.red.recon_nmap import _resolve_plan, _THOROUGH_DISCOVERY_TCP_PORTS
    mod = ReconNmap()
    ps_flag = "-PS" + _THOROUGH_DISCOVERY_TCP_PORTS
    plain = mod._discovery_args(_resolve_plan(make_ctx(tmp_path).config, "10.0.0.0/24", True))
    assert "-sn" in plain.split() and ps_flag not in plain.split()
    # PRIVILEGED: full multi-protocol probe mix (root/sudo has raw sockets)
    thr_plan = _resolve_plan(make_ctx(tmp_path, nmap_thorough_discovery=True).config,
                             "10.0.0.0/24", True)
    thr = mod._discovery_args(thr_plan)
    for flag in ("-sn", "-PE", "-PP", "-PM", ps_flag, "-PA80,443,3389"):
        assert flag in thr.split(), flag
    assert thr.count("--host-timeout") == 1


def test_discovery_args_thorough_unprivileged_omits_root_only_probes(tmp_path):
    """Regression: unprivileged nmap ABORTS on -PU ('only works if you are root —
    QUITTING'), so the thorough set must drop every raw-socket probe and keep only
    the TCP SYN ping (which nmap downgrades to a working TCP connect ping). Else a
    deep/paranoid/max subnet scan on the default non-root dashboard yields 0 hosts."""
    from plugins.red.recon_nmap import _resolve_plan, _THOROUGH_DISCOVERY_TCP_PORTS
    mod = ReconNmap()
    plan = _resolve_plan(make_ctx(tmp_path, nmap_thorough_discovery=True).config,
                         "10.0.0.0/24", False)      # privileged=False
    args = mod._discovery_args(plan)
    toks = args.split()
    # the one probe that works unprivileged is present...
    assert ("-PS" + _THOROUGH_DISCOVERY_TCP_PORTS) in toks
    # ...and NONE of the raw-socket probes that would abort/need root are present
    for bad in ("-PU", "-PE", "-PP", "-PM", "-PA"):
        assert not any(t.startswith(bad) for t in toks), bad
    assert "-sn" in toks


def test_effective_recon_reflects_thorough_discovery(tmp_path):
    from plugins.red.recon_nmap import effective_recon
    off = effective_recon(make_ctx(tmp_path).config, "10.0.0.0/24")
    assert off["thorough_discovery"] is False and "standard" in off["discovery"]
    assert off["discovery_plan"] == "standard"
    on = effective_recon(make_ctx(tmp_path, nmap_thorough_discovery=True).config, "10.0.0.0/24")
    assert on["thorough_discovery"] is True and "thorough" in on["discovery"]
    assert on["discovery_plan"] == "thorough"
    quick = effective_recon(make_ctx(tmp_path, nmap_preset="quick").config, "10.0.0.0/24")
    assert quick["discovery_plan"] == "quick"
    explicit = effective_recon(
        make_ctx(tmp_path, nmap_preset="quick", nmap_discovery_plan="classic").config,
        "10.0.0.0/24")
    assert explicit["discovery_plan"] == "classic" and "classic" in explicit["discovery"]
    pn = effective_recon(make_ctx(tmp_path, nmap_pn=True).config, "10.0.0.0/24")
    assert "skipped" in pn["discovery"]


def test_full_audit_default_is_not_deep(tmp_path):
    a, _ = ReconNmap()._build_args(make_ctx(tmp_path), "10.0.0.5")   # default config
    assert "-p-" not in a
    assert estimate_cost(make_ctx(tmp_path).config, "10.0.0.5")["category"] != "very-slow"


def test_defensive_parse_missing_port_fields(tmp_path, monkeypatch):
    tcp = {80: {"state": "open"}}                     # no name/product/version
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    assert a.open_ports == [80] and a.ports[0]["service"] == ""   # tolerated, no crash


# =========================================================================== #
# Phase P3: two-phase recon (host discovery -> fast ports -> targeted -sV)
# =========================================================================== #
def _run_two_phase(tmp_path, monkeypatch, hosts, target="10.0.0.0/24", **cfg_over):
    """Run recon (two-phase default on) against a canned dataset; return
    (ctx, fake) so tests can inspect both results and the nmap call sequence."""
    fake = FakeScanner(hosts)
    monkeypatch.setattr(nmap, "PortScanner", lambda: fake)
    cfg_over.setdefault("nmap_identity", False)
    ctx = make_ctx(tmp_path, target=target, **cfg_over)
    ReconNmap().run(ctx)
    return ctx, fake


def _full_host(ip="10.0.0.8"):
    tcp = {
        23: {"state": "open", "name": "telnet", "product": "", "version": "", "extrainfo": ""},
        80: {"state": "open", "name": "http", "product": "lighttpd", "version": "1.4", "extrainfo": ""},
        22: {"state": "open", "name": "ssh", "product": "OpenSSH", "version": "9.2", "extrainfo": ""},
        9999: {"state": "closed", "name": "", "product": "", "version": "", "extrainfo": ""},
    }
    return FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": ip})


def test_two_phase_stage_sequence_and_sv_only_open_ports(tmp_path, monkeypatch):
    # subnet -> discovery (-sn) runs; then a no-version port scan; the service pass
    # runs -sV against ONLY the open ports of that scan.
    ctx, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _full_host()},
                               nmap_fast=False)
    args = [c["arguments"] for c in fake.calls]
    assert len(fake.calls) == 3
    assert "-sn" in args[0].split()                       # host discovery
    assert "-sV" not in args[1].split()                   # port sweep: no version
    assert ("--top-ports" in args[1]) and ("-sV" not in args[1])
    assert "-sV" in args[2].split()                       # service pass: version
    # its -p list == the OPEN ports of the sweep (sorted), closed 9999 excluded
    assert "-p 22,23,80" in args[2]
    assert "--top-ports" not in args[2]
    assert fake.calls[2]["hosts"] == "10.0.0.8"           # targeted at the one host


def _snapshot(ctx):
    assets = sorted(ctx.store.assets(), key=lambda a: a.ip)
    asset_view = [(a.ip, a.alive, tuple(a.open_ports), a.os_guess, a.device_type) for a in assets]
    svc = sorted((f.target, f.title, f.severity, f.evidence)
                 for f in ctx.store.findings() if f.type == "open_service")
    return asset_view, svc


def test_two_phase_parity_with_single_pass(tmp_path, monkeypatch):
    # Same canned data, full mode: two-phase output == single-pass output.
    hosts = {"10.0.0.8": _full_host()}
    ctx_sp, _ = _run_two_phase(tmp_path / "sp", monkeypatch, hosts,
                               nmap_fast=False, nmap_two_phase=False)
    ctx_tp, _ = _run_two_phase(tmp_path / "tp", monkeypatch, hosts,
                               nmap_fast=False, nmap_two_phase=True)
    assert _snapshot(ctx_sp) == _snapshot(ctx_tp)
    # and the open-port set is exactly the single-pass one
    assert ctx_tp.store.assets()[0].open_ports == [22, 23, 80]


def test_two_phase_all_ports_flag_uses_dash_p_in_stage2(tmp_path, monkeypatch):
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _full_host()},
                             nmap_fast=False, nmap_all_ports=True)
    # v5 order: discovery, priority tier, the full -p- sweep, then services
    assert len(fake.calls) == 4
    wide = fake.calls[2]["arguments"]
    assert "-p-" in wide.split() and "--top-ports" not in wide
    assert "--min-rate" not in fake.calls[1]["arguments"]     # no rate floor on the quick tier
    assert "--min-rate" in wide                                # the long sweep is bounded
    # the service pass still targets only the discovered open ports
    assert "-p 22,23,80" in fake.calls[3]["arguments"]


def _scanner_one(tcp, ip="10.0.0.8", state="up"):
    return FakeScanner({ip: FakeHost(state=state,
                                     protocols={"tcp": tcp} if tcp else {},
                                     addresses={"ipv4": ip})})


def test_record_host_backfills_tcp_when_stage3_truncated(tmp_path):
    # A truncated stage-3 returns the host "up" with an EMPTY tcp table; the stage-2
    # base scanner still has the confirmed-open ports -> they must be restored.
    ctx = make_ctx(tmp_path)
    stage3 = _scanner_one({})                              # truncated: no tcp ports
    stage2 = _scanner_one({22: {"state": "open", "name": "ssh", "product": "OpenSSH",
                                "version": "9.2"},
                           6053: {"state": "open", "name": "x11"},
                           8266: {"state": "open", "name": "espeasy-p2p"}})
    m = ReconNmap()
    emitted = m._record_host(ctx, stage3, "10.0.0.8", False, base_scanner=stage2)
    a = ctx.store.assets()
    assert len(a) == 1 and a[0].open_ports == [22, 6053, 8266]   # all restored, sorted
    assert emitted == 3 and m._stage3_restored == 3
    titles = {f.title for f in ctx.store.findings() if f.type == "open_service"}
    assert "ssh (22/tcp) open" in titles


def test_record_host_no_backfill_when_stage3_complete(tmp_path):
    # Stage-3 kept the ports (richer -sV data) -> nothing restored, no duplicates.
    ctx = make_ctx(tmp_path)
    full = {22: {"state": "open", "name": "ssh", "product": "OpenSSH", "version": "9.2"},
            6053: {"state": "open", "name": "x11"}}
    stage3 = _scanner_one(full)
    stage2 = _scanner_one(full)
    m = ReconNmap()
    emitted = m._record_host(ctx, stage3, "10.0.0.8", False, base_scanner=stage2)
    a = ctx.store.assets()
    assert a[0].open_ports == [22, 6053]
    assert emitted == 2 and getattr(m, "_stage3_restored", 0) == 0
    assert len([f for f in ctx.store.findings() if f.type == "open_service"]) == 2  # no dupes


def test_two_phase_truncated_stage3_preserves_ports_and_notes(tmp_path, monkeypatch):
    # End-to-end: discovery -> stage-2 finds ports -> stage-3 truncates (empty tcp).
    # The stage-2 ports must survive and a self-heal module_status finding appears.
    disc = _scanner_one(None)                             # host up, discovery only
    stage2 = _scanner_one({22: {"state": "open", "name": "ssh"},
                           6053: {"state": "open", "name": "x11"}})
    stage3 = _scanner_one({})                             # truncated enrichment pass
    seq = iter([disc, stage2, stage3])
    monkeypatch.setattr(nmap, "PortScanner", lambda: next(seq))
    ctx = make_ctx(tmp_path, nmap_fast=False)             # version on -> service pass runs
    ReconNmap().run(ctx)
    a = ctx.store.assets()
    assert len(a) == 1 and a[0].open_ports == [22, 6053]   # NOT lost to the timeout
    heal = [f for f in ctx.store.findings()
            if f.type == "module_status" and "Recovered" in f.title]
    assert heal and "2" in heal[0].title


def test_record_host_falls_back_when_stage3_omits_host(tmp_path):
    # The stage-3 per-host scan returned a scanner that does NOT contain the host (it
    # went down under the heavy -p- sweep). _record_host must NOT raise KeyError — it
    # falls back to the stage-2 scanner so the host + its confirmed ports survive.
    ctx = make_ctx(tmp_path)
    stage3 = _scanner_one({22: {"state": "open", "name": "ssh"}}, ip="10.0.0.99")  # WRONG host
    stage2 = _scanner_one({22: {"state": "open", "name": "ssh", "product": "OpenSSH"},
                           6053: {"state": "open", "name": "x11"}}, ip="10.0.0.8")
    emitted = ReconNmap()._record_host(ctx, stage3, "10.0.0.8", False, base_scanner=stage2)
    a = ctx.store.assets()
    assert len(a) == 1 and a[0].open_ports == [22, 6053]   # recorded from stage-2, not lost
    assert emitted == 2


def test_record_host_returns_none_when_host_missing_everywhere(tmp_path):
    # Host absent from the stage-3 scanner AND no base scanner -> graceful None, no crash.
    ctx = make_ctx(tmp_path)
    stage3 = _scanner_one({22: {"state": "open"}}, ip="10.0.0.99")   # missing 10.0.0.8
    assert ReconNmap()._record_host(ctx, stage3, "10.0.0.8", False) is None   # no KeyError
    assert ctx.store.assets() == []


def test_two_phase_per_host_error_isolated_not_whole_run(tmp_path, monkeypatch):
    # A per-host error during stage-3 recording used to escape as a bare KeyError,
    # crash recon ("red.recon_nmap errored") and lose EVERY later host. Now it is
    # isolated: the bad host is skipped, later hosts are still scanned, no module_error
    # is emitted, and a benign 'Skipped N host(s)' notice appears.
    h8 = FakeHost(state="up", protocols={"tcp": {22: {"state": "open", "name": "ssh"}}},
                  addresses={"ipv4": "10.0.0.8"})
    h9 = FakeHost(state="up", protocols={"tcp": {80: {"state": "open", "name": "http"}}},
                  addresses={"ipv4": "10.0.0.9"})
    both = {"10.0.0.8": h8, "10.0.0.9": h9}
    seq = iter([FakeScanner(both), FakeScanner(both),            # discovery, stage-2
                FakeScanner(both), FakeScanner(both)])            # stage-3 per host
    monkeypatch.setattr(nmap, "PortScanner", lambda: next(seq))
    orig = ReconNmap._record_host

    def flaky(self, ctx, scanner, host, pn, base_scanner=None):
        if host == "10.0.0.8":
            raise RuntimeError("boom on one host")
        return orig(self, ctx, scanner, host, pn, base_scanner=base_scanner)
    monkeypatch.setattr(ReconNmap, "_record_host", flaky)

    ctx = make_ctx(tmp_path, target="10.0.0.0/24", nmap_fast=False)
    ReconNmap().run(ctx)                                          # must NOT raise
    ips = {a.ip for a in ctx.store.assets()}
    assert "10.0.0.9" in ips                                      # later host NOT lost
    assert not [f for f in ctx.store.findings() if f.type == "module_error"]   # no crash
    dropped = [f for f in ctx.store.findings()
               if f.type == "module_status" and "Dropped" in f.title]
    assert dropped and "1" in dropped[0].title                   # the bad host is reported
    # honest wording: the dropped host's data is NOT claimed to be kept
    assert "NOT in these results" in dropped[0].detail


def test_resolve_plan_derives_min_rate_for_all_ports(tmp_path):
    # All-ports (-p-) scans get a --min-rate floor (keeps the 65535-port SYN sweep from
    # crawling under loss -> the per-host timeout can't truncate it to 0 TCP). Top-ports
    # scans do not, and an explicit operator min-rate always wins.
    cfg_all = make_ctx(tmp_path, nmap_all_ports=True).config
    p_all = recon_mod._resolve_plan(cfg_all, "10.0.0.0/24", True)
    assert p_all["min_rate"] == recon_mod._ALL_PORTS_MIN_RATE and p_all["min_rate_derived"]
    assert "--min-rate" in ReconNmap()._fast_args(p_all)

    cfg_top = make_ctx(tmp_path, nmap_all_ports=False).config
    p_top = recon_mod._resolve_plan(cfg_top, "10.0.0.0/24", True)
    assert p_top["min_rate"] == 0 and not p_top["min_rate_derived"]
    assert "--min-rate" not in ReconNmap()._fast_args(p_top)

    cfg_x = make_ctx(tmp_path, nmap_all_ports=True, nmap_min_rate=200).config
    p_x = recon_mod._resolve_plan(cfg_x, "10.0.0.0/24", True)
    assert p_x["min_rate"] == 200 and not p_x["min_rate_derived"]   # explicit wins


def test_min_rate_scoped_to_tcp_all_ports_only(tmp_path):
    # The all-ports --min-rate floor is for the TCP -p- sweep ONLY. Stage-3 (targeted
    # open ports + bounded UDP top-N), pure-UDP scans, and ping-only runs must NOT carry
    # it — forcing a rate on a bounded UDP sweep defeats nmap's UDP congestion control.
    m = ReconNmap()
    cfg = make_ctx(tmp_path, nmap_scan_type="syn,udp", nmap_all_ports=True,
                   nmap_privileged=True).config
    p = recon_mod._resolve_plan(cfg, "10.0.0.0/24", True)
    tcp_plan = {**p, "techniques": [t for t in p["techniques"] if t != "-sU"]}
    assert "--min-rate" in m._fast_args(tcp_plan)                         # stage-2: floored
    assert "--min-rate" not in m._sv_args(p, "22,80", include_udp=True)   # stage-3 UDP: not
    assert "--min-rate" not in m._sv_args(p, "22,80", include_udp=False)  # stage-3 TCP: not
    # pure-UDP all-ports -> no TCP sweep to rescue -> never floored
    cfg_u = make_ctx(tmp_path, nmap_scan_type="udp", nmap_all_ports=True,
                     nmap_privileged=True).config
    pu = recon_mod._resolve_plan(cfg_u, "10.0.0.0/24", True)
    assert pu["min_rate"] == 0 and not pu["min_rate_derived"]
    assert "--min-rate" not in " ".join(recon_mod._args_from_plan(pu))
    # ping-only all-ports -> never floored
    cfg_p = make_ctx(tmp_path, nmap_scan_type="syn", nmap_all_ports=True,
                     nmap_ping_only=True, nmap_privileged=True).config
    assert recon_mod._resolve_plan(cfg_p, "10.0.0.0/24", True)["min_rate"] == 0


def test_effective_recon_reflects_min_rate_and_timing_clamp(tmp_path):
    # The launcher must be able to show the derived min-rate and the T5->T4 clamp.
    cfg = make_ctx(tmp_path, nmap_all_ports=True, nmap_privileged=True, nmap_timing="5").config
    ef = recon_mod.effective_recon(cfg, "10.0.0.0/24")        # /24 is a large target
    assert ef["timing"] == "4" and ef["timing_clamped"] is True
    assert ef["min_rate"] == recon_mod._ALL_PORTS_MIN_RATE and ef["min_rate_derived"] is True


def test_two_phase_stage3_dropped_emits_breadcrumb(tmp_path, monkeypatch):
    # Stage-3 OMITS the host (it went down during enrichment) -> recorded from stage-2
    # with ports but no versions. Expect a benign 'lost service/OS detail' breadcrumb
    # (so a user sees WHY versions vary run-to-run), and NO module_error.
    disc = _scanner_one(None)                                 # 10.0.0.8 up, discovery
    stage2 = _scanner_one({22: {"state": "open", "name": "ssh"}})
    stage3_missing = _scanner_one({22: {"state": "open"}}, ip="10.0.0.99")  # omits 10.0.0.8
    seq = iter([disc, stage2, stage3_missing])
    monkeypatch.setattr(nmap, "PortScanner", lambda: next(seq))
    ctx = make_ctx(tmp_path, nmap_fast=False)                 # version on -> service pass runs
    ReconNmap().run(ctx)
    a = ctx.store.assets()
    assert len(a) == 1 and a[0].open_ports == [22]            # kept from stage-2
    bc = [f for f in ctx.store.findings()
          if f.type == "module_status" and "lost service/OS detail" in f.title]
    assert bc and "1" in bc[0].title
    assert not [f for f in ctx.store.findings() if f.type == "module_error"]


def test_two_phase_incomplete_tcp_coverage_finding(tmp_path, monkeypatch):
    # Under an all-ports TCP sweep, most live hosts returning 0 open TCP is the signature
    # of a sweep that did not finish within the host-timeout -> emit the honest coverage
    # caveat (the real reason TCP counts swing between runs), not an ESP-blaming notice.
    hosts = {}
    for ip, tcp in [("10.0.0.1", {}), ("10.0.0.2", {}), ("10.0.0.3", {}),
                    ("10.0.0.4", {80: {"state": "open", "name": "http"}})]:
        hosts[ip] = FakeHost(state="up", protocols=({"tcp": tcp} if tcp else {}),
                             addresses={"ipv4": ip})
    seq = iter([FakeScanner(hosts), FakeScanner(hosts),       # discovery, priority tier,
                FakeScanner(hosts)])                          # full sweep (fast: no services)
    monkeypatch.setattr(nmap, "PortScanner", lambda: next(seq))
    ctx = make_ctx(tmp_path, target="10.0.0.0/24", nmap_all_ports=True, nmap_fast=True)
    ReconNmap().run(ctx)
    cov = [f for f in ctx.store.findings()
           if f.type == "module_status" and "TCP discovery may be incomplete" in f.title]
    assert cov and "3/4" in cov[0].title
    assert not [f for f in ctx.store.findings() if "Port sweep incomplete" in f.title]
    # does NOT fire on a healthy run where TCP came back
    hosts2 = {ip: FakeHost(state="up", protocols={"tcp": {80: {"state": "open", "name": "http"}}},
                           addresses={"ipv4": ip}) for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3")}
    seq2 = iter([FakeScanner(hosts2), FakeScanner(hosts2), FakeScanner(hosts2)])
    monkeypatch.setattr(nmap, "PortScanner", lambda: next(seq2))
    ctx2 = make_ctx(tmp_path, target="10.0.0.0/24", nmap_all_ports=True, nmap_fast=True)
    ReconNmap().run(ctx2)
    assert not [f for f in ctx2.store.findings()
                if f.type == "module_status" and "TCP discovery may be incomplete" in f.title]


def test_sv_args_raises_host_timeout_for_udp_and_os(tmp_path):
    m = ReconNmap()
    plan = recon_mod._resolve_plan(make_ctx(tmp_path, nmap_fast=False).config,
                                   "10.0.0.0/24", True)
    assert "--host-timeout 300s" in m._sv_args({**plan, "os": False}, "22,80")   # TCP -sV
    assert "--host-timeout 900s" in m._sv_args({**plan, "os": False}, "22,80",
                                               include_udp=True)                 # UDP sweep
    assert "--host-timeout 600s" in m._sv_args({**plan, "os": True}, "22,80")    # -O bump


def test_two_phase_top_ports_preset_respected_in_stage2(tmp_path, monkeypatch):
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _full_host()},
                             nmap_fast=False)        # default top-1000
    assert "--top-ports 1000" in fake.calls[1]["arguments"]
    assert "-p-" not in fake.calls[1]["arguments"].split()


def test_two_phase_single_host_skips_discovery(tmp_path, monkeypatch):
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.5": _full_host("10.0.0.5")},
                             target="10.0.0.5", nmap_fast=False)
    assert all("-sn" not in c["arguments"].split() for c in fake.calls)   # no discovery
    assert "-sV" in fake.calls[-1]["arguments"]


def test_two_phase_pn_skips_discovery(tmp_path, monkeypatch):
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _full_host()},
                             nmap_fast=False, nmap_pn=True)
    assert all("-sn" not in c["arguments"].split() for c in fake.calls)   # discovery skipped
    assert all("-Pn" in c["arguments"].split() for c in fake.calls)       # -Pn carried


# --- UDP folded into two-phase (the connect,udp regression) ---------------
def _udp_host(ip="10.0.0.8"):
    """A host with open TCP AND open UDP services, for the merge path."""
    tcp = {80: {"state": "open", "name": "http", "product": "nginx", "version": "1.2", "extrainfo": ""},
           22: {"state": "open", "name": "ssh", "product": "OpenSSH", "version": "9", "extrainfo": ""}}
    udp = {53: {"state": "open", "name": "domain", "product": "dnsmasq", "version": "2", "extrainfo": ""},
           161: {"state": "open", "name": "snmp", "product": "", "version": "", "extrainfo": ""}}
    return FakeHost(state="up", protocols={"tcp": tcp, "udp": udp}, addresses={"ipv4": ip})


def test_mixed_tcp_udp_takes_two_phase_not_single_pass(tmp_path, monkeypatch):
    # The regression: connect,udp + all-ports USED to force the heavy single pass
    # (-sV/-O/--script across all 65535 ports). It must now go two-phase.
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _udp_host()},
                             nmap_fast=False, nmap_scan_type="connect,udp",
                             nmap_all_ports=True, nmap_version=True, nmap_privileged=True)
    args = [c["arguments"] for c in fake.calls]
    # staged, not single-pass: discovery, priority tier, full sweep, services, then UDP
    # in two steps (which ports answer -> what runs on them)
    assert len(fake.calls) == 6
    assert "-sn" in args[0].split()                           # discovery
    assert not any("-sV" in a.split() and "-p-" in a.split() for a in args)   # never heavy+wide


def test_mixed_tcp_udp_stage2_is_tcp_only(tmp_path, monkeypatch):
    # Stage 2 (fast port state) must be TCP-only: no -sU, no -sV, across -p-.
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _udp_host()},
                             nmap_fast=False, nmap_scan_type="connect,udp",
                             nmap_all_ports=True, nmap_version=True, nmap_privileged=True)
    for sweep in (fake.calls[1]["arguments"], fake.calls[2]["arguments"]):
        assert "-sU" not in sweep.split() and "-sV" not in sweep.split()
        assert "-sT" in sweep.split()
    assert "-p-" in fake.calls[2]["arguments"].split()


def test_mixed_tcp_udp_services_then_separate_bounded_udp(tmp_path, monkeypatch):
    # v5: -sV runs on the OPEN TCP ports in one call, and the BOUNDED UDP sweep is its
    # own call with its own budget (a slow UDP sweep used to time out the TCP result
    # it shared a call with) — never -p- on UDP, never a full-port heavy pass.
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _udp_host()},
                             nmap_fast=False, nmap_scan_type="connect,udp",
                             nmap_all_ports=True, nmap_version=True, nmap_privileged=True)
    services, udp, named = (c["arguments"] for c in fake.calls[3:6])
    assert "-sV" in services.split() and "-sU" not in services.split()
    assert "-p 22,80" in services and "U:" not in services
    # the sweep itself carries no version detection (it would probe every silent port)…
    assert "-sU" in udp.split() and "-sT" not in udp.split() and "-sV" not in udp.split()
    # …which then runs on exactly the UDP ports that answered
    assert "-sV" in named.split() and "-p U:53,161" in named and "T:" not in named
    assert "-p U:" in udp and "T:" not in udp
    assert "U:-" not in udp and "-p-" not in udp.split()         # UDP never all-ports
    assert "--min-rate" not in udp                               # never force a rate on UDP
    assert "-O" not in udp.split()                               # OS detection is the TCP pass's job


def test_mixed_tcp_udp_merges_udp_services(tmp_path, monkeypatch):
    # The merged asset carries BOTH the open TCP and open UDP ports, and a UDP
    # open_service finding is emitted.
    ctx, _ = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _udp_host()},
                            nmap_fast=False, nmap_scan_type="connect,udp",
                            nmap_version=True, nmap_privileged=True)
    asset = ctx.store.assets()[0]
    assert set(asset.open_ports) >= {22, 80, 53, 161}
    titles = [f.title for f in ctx.store.findings() if f.type == "open_service"]
    assert any("/udp" in t for t in titles) and any("/tcp" in t for t in titles)


def test_pure_udp_gets_discovery_then_one_udp_pass(tmp_path, monkeypatch):
    # A UDP-ONLY plan has no TCP stage to narrow, but it needs the SAME host discovery
    # as every other scan: discovery first, then one UDP pass over the live hosts only.
    ctx, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _udp_host()},
                               nmap_fast=False, nmap_scan_type="udp", nmap_privileged=True)
    assert len(fake.calls) == 3
    assert "-sn" in fake.calls[0]["arguments"].split()
    assert "-p U:53,161" in fake.calls[2]["arguments"] and "-sV" in fake.calls[2]["arguments"]
    udp = fake.calls[1]
    assert "-sU" in udp["arguments"].split() and udp["hosts"] == "10.0.0.8"
    assert "--top-ports 1000" in udp["arguments"]            # the plan's own selection
    assert ctx.store.assets()[0].ip == "10.0.0.8"


def test_pure_udp_single_host_stays_one_call(tmp_path, monkeypatch):
    # One host, nothing to stage: exactly the single nmap call it always was.
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _udp_host()},
                             target="10.0.0.8", nmap_fast=False, nmap_scan_type="udp",
                             nmap_privileged=True)
    assert len(fake.calls) == 1
    assert "-sU" in fake.calls[0]["arguments"].split()


def test_two_phase_off_is_one_call(tmp_path, monkeypatch):
    _, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _full_host()},
                             nmap_fast=False, nmap_two_phase=False)
    assert len(fake.calls) == 1 and "-sn" not in fake.calls[0]["arguments"].split()


def test_sv_args_udp_only_host_drops_tcp_techniques(tmp_path):
    # A host with no open TCP port but UDP requested: stage-3 args must be UDP-only
    # (no bare -sT with no T: ports, which nmap rejects).
    plan = recon_mod._resolve_plan(
        make_ctx(tmp_path, nmap_scan_type="connect,udp", nmap_version=True).config,
        "10.0.0.0/24", True)
    args = ReconNmap()._sv_args(plan, "", include_udp=True)
    assert "-sU" in args.split() and "-sT" not in args.split()
    assert "-p U:" in args and "T:" not in args


def test_two_phase_subnet_only_live_hosts_reach_stage2(tmp_path, monkeypatch):
    up = _full_host("10.0.0.8")
    down = FakeHost(state="down", protocols={})
    _, fake = _run_two_phase(tmp_path, monkeypatch,
                             {"10.0.0.8": up, "10.0.0.9": down}, nmap_fast=False)
    # the port sweep is targeted at the live host only, not the whole /24
    assert fake.calls[1]["hosts"] == "10.0.0.8"


def test_two_phase_host_with_no_open_ports_skips_stage3(tmp_path, monkeypatch):
    # full mode, but the host has only a filtered port -> no stage-3 -sV, recorded
    # up with no services, no crash.
    filtered = FakeHost(state="up",
                        protocols={"tcp": {80: {"state": "filtered", "name": "http"}}},
                        addresses={"ipv4": "10.0.0.8"})
    ctx, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": filtered},
                               nmap_fast=False)
    assert all("-sV" not in c["arguments"] for c in fake.calls)   # service pass skipped
    assets = [a for a in ctx.store.assets() if a.kind == "host"]
    assert [a.ip for a in assets] == ["10.0.0.8"]
    assert assets[0].alive is True and assets[0].open_ports == []
    assert [f for f in ctx.store.findings() if f.type == "open_service"] == []


def test_two_phase_rustscan_backend_falls_back_to_nmap(tmp_path, monkeypatch):
    monkeypatch.setattr(recon_mod, "which", lambda name: None)     # rustscan absent
    ctx, fake = _run_two_phase(tmp_path, monkeypatch, {"10.0.0.8": _full_host()},
                               nmap_fast=False, nmap_fast_backend="rustscan")
    # fell back to nmap staging cleanly: stage-2 nmap scan ran, asset produced
    assert any("--top-ports" in c["arguments"] for c in fake.calls)
    assert ctx.store.assets()[0].open_ports == [22, 23, 80]


def test_two_phase_deterministic_sorted_hosts_and_ports(tmp_path, monkeypatch):
    hosts = {
        "10.0.0.20": _full_host("10.0.0.20"),
        "10.0.0.3": _full_host("10.0.0.3"),
        "10.0.0.11": _full_host("10.0.0.11"),
    }
    ctx, _ = _run_two_phase(tmp_path, monkeypatch, hosts, nmap_fast=False)
    assert ctx.store.get("recon.hosts") == ["10.0.0.3", "10.0.0.11", "10.0.0.20"]
    for a in ctx.store.assets():
        assert a.open_ports == sorted(a.open_ports)


def test_two_phase_scan_exception_recorded(tmp_path, monkeypatch):
    class Boom:
        def scan(self, **kw):
            raise RuntimeError("nmap boom")
    monkeypatch.setattr(nmap, "PortScanner", lambda: Boom())
    ctx = make_ctx(tmp_path, nmap_fast=False)        # two-phase default on
    ReconNmap().run(ctx)
    errs = [f for f in ctx.store.findings() if f.type == "module_error"]
    assert errs and "boom" in errs[0].detail


# =========================================================================== #
# Phase P4: nmap CPE capture (additive — present only when nmap reports a CPE)
# =========================================================================== #
def test_port_detail_without_cpe_is_unchanged(tmp_path, monkeypatch):
    # a port with no cpe field -> ports dict has NO 'cpe' key (byte-identical)
    tcp = {80: {"state": "open", "name": "http", "product": "lighttpd",
                "version": "1.4", "extrainfo": ""}}
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    assert "cpe" not in a.ports[0]


def test_a_scanned_port_without_a_name_is_told_from_an_overheard_one(tmp_path, monkeypatch):
    """nmap has nothing to say about a port it has no name for. Zeek heard this one first."""
    from reporting.risk import _is_passive_port
    up = FakeHost(state="up", protocols={"tcp": {4357: {"state": "open", "name": ""}}},
                  addresses={"ipv4": "10.0.0.8"})
    monkeypatch.setattr(nmap, "PortScanner", lambda: FakeScanner({"10.0.0.8": up}))
    ctx = make_ctx(tmp_path, nmap_fast=False)
    ctx.store.add_asset("10.0.0.8", ports=[{"port": 4357, "proto": "tcp", "state": "open"}])
    assert _is_passive_port(ctx.store.assets()[0].ports[0])
    ReconNmap().run(ctx)
    (p,) = ctx.store.assets()[0].ports
    assert p["method"] == "table" and not _is_passive_port(p)


def test_port_detail_captures_cpe_when_present(tmp_path, monkeypatch):
    tcp = {443: {"state": "open", "name": "https", "product": "Apache httpd",
                 "version": "2.4.49", "extrainfo": "",
                 "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}}
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    assert a.ports[0]["cpe"] == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def test_cpe_list_takes_first_cpe_string(tmp_path, monkeypatch):
    tcp = {443: {"state": "open", "name": "https", "product": "nginx", "version": "1.20",
                 "cpe": ["cpe:2.3:a:nginx:nginx:1.20:*:*:*:*:*:*:*", "cpe:/o:linux:linux"]}}
    up = FakeHost(state="up", protocols={"tcp": tcp}, addresses={"ipv4": "10.0.0.8"})
    a = _only_asset(tmp_path, monkeypatch, {"10.0.0.8": up})
    assert a.ports[0]["cpe"] == "cpe:2.3:a:nginx:nginx:1.20:*:*:*:*:*:*:*"


# --- UDP port cap: -sU across all 65535 ports never finishes --------------
def test_udp_all_ports_is_capped(tmp_path, monkeypatch):
    # The live failure: connect+udp with all-ports produced a bare `-p-` applied to
    # -sU, so every host exhausted its timeout and reported 0 ports. Now TCP keeps
    # full coverage (T:-) while UDP is bounded to the top-N common ports.
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_privileged=True, nmap_scan_type="connect,udp",
                 nmap_all_ports=True), "10.0.0.5")
    assert "-sT" in args and "-sU" in args
    assert "-p T:-,U:" in args            # per-protocol split
    assert "-p-" not in args.replace("-p T:-", "")   # no bare all-ports for UDP


def test_udp_only_all_ports_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_privileged=True, nmap_scan_type="udp",
                 nmap_all_ports=True), "10.0.0.5")
    assert "-sU" in args and "-p U:" in args and "-p-" not in args


def test_tcp_all_ports_unchanged_without_udp(tmp_path):
    # No UDP technique -> the existing bare -p- is preserved (byte-identical).
    args, _ = ReconNmap()._build_args(make_ctx(tmp_path, nmap_all_ports=True), "10.0.0.5")
    assert "-p-" in args and "U:" not in args


def test_udp_top_ports_config_bounds_list(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    args, _ = ReconNmap()._build_args(
        make_ctx(tmp_path, nmap_privileged=True, nmap_scan_type="udp",
                 nmap_all_ports=True, nmap_udp_top_ports=5), "10.0.0.5")
    # exactly 5 UDP ports in the spec
    seg = [p for p in args.split() if p.startswith("U:")][0]
    assert len(seg[2:].split(",")) == 5


def test_timing_insane_clamped_on_large_target(tmp_path):
    # -T5 on a /24 drops packets and worsens UDP timeouts; clamp to -T4.
    plan = recon_mod._resolve_plan(make_ctx(tmp_path, nmap_timing="5").config,
                                   "10.0.0.0/24", privileged=False)
    assert plan["timing"] == "4"
    # ...but a single host keeps the operator's -T5
    plan2 = recon_mod._resolve_plan(make_ctx(tmp_path, nmap_timing="5").config,
                                    "10.0.0.5", privileged=False)
    assert plan2["timing"] == "5"


# --- never scan ourselves: --exclude + local-ip drop ----------------------
def test_exclude_arg_for_cidr(tmp_path, monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.0.0.9", "192.168.1.1"})
    excl = ReconNmap()._exclude_arg("10.0.0.0/24")
    assert excl.startswith(" --exclude ")
    assert "10.0.0.9" in excl                  # our in-range IP
    assert "10.0.0.0" in excl and "10.0.0.255" in excl  # network + broadcast
    assert "192.168.1.1" not in excl           # out-of-range local IP not listed


def test_exclude_arg_empty_for_single_host(tmp_path, monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.0.0.9"})
    assert ReconNmap()._exclude_arg("10.0.0.5") == ""


def test_record_host_drops_appliance_own_ip(tmp_path, monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.0.0.9"})
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    tcp = {22: {"state": "open", "name": "ssh"}}
    hosts = {"10.0.0.9": FakeHost(state="up", protocols={"tcp": tcp},
                                  addresses={"ipv4": "10.0.0.9"})}
    ctx = make_ctx(tmp_path, target="10.0.0.0/24")   # RANGE scan -> self is noise
    assert ReconNmap()._record_host(ctx, FakeScanner(hosts), "10.0.0.9", pn=False) is None
    assert ctx.store.assets() == []            # self never recorded as an asset


def test_record_host_allows_explicit_single_host_self_scan(tmp_path, monkeypatch):
    # Explicitly scanning the appliance itself is a deliberate choice — allow it.
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.0.0.9"})
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    tcp = {22: {"state": "open", "name": "ssh"}}
    hosts = {"10.0.0.9": FakeHost(state="up", protocols={"tcp": tcp},
                                  addresses={"ipv4": "10.0.0.9"})}
    ctx = make_ctx(tmp_path, target="10.0.0.9")      # single host == self
    assert ReconNmap()._record_host(ctx, FakeScanner(hosts), "10.0.0.9", pn=False) == 1
    assert [a.ip for a in ctx.store.assets()] == ["10.0.0.9"]


# --- partial-result salvage: a killed scan keeps what it found -------------
_PARTIAL_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<nmaprun scanner="nmap" args="nmap" start="1" version="7.94">\n'
    '<hosthint><status state="up" reason="arp-response"/>'
    '<address addr="10.0.0.1" addrtype="ipv4"/>'
    '<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="TP-Link"/></hosthint>\n'
    '<hosthint><status state="up" reason="arp-response"/>'
    '<address addr="10.0.0.9" addrtype="ipv4"/></hosthint>\n'
    '<host starttime="1" endtime="2"><status state="up" reason="arp-response"/>'
    '<address addr="10.0.0.8" addrtype="ipv4"/>'
    '<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>'
    '<service name="ssh"/></port></ports></host>\n'
    '<hosthint><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/></hosthint>\n'
    # truncated here: no </nmaprun> (nmap was killed mid-scan)
)


def test_salvage_recovers_hosts_from_partial_xml(tmp_path, monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.0.0.9"})
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    ctx = make_ctx(tmp_path, target="10.0.0.0/24")
    n = ReconNmap()._salvage_partial(ctx, "10.0.0.0/24", _PARTIAL_XML, pn=False)
    ips = {a.ip for a in ctx.store.assets()}
    assert "10.0.0.1" in ips and "10.0.0.2" in ips     # ARP hosthints recovered
    assert "10.0.0.8" in ips                            # completed <host> re-parsed
    assert "10.0.0.9" not in ips                        # our own IP excluded
    assert n >= 3


def test_salvage_returns_zero_on_garbage(tmp_path):
    ctx = make_ctx(tmp_path)
    assert ReconNmap()._salvage_partial(ctx, "10.0.0.0/24", b"not xml at all", pn=False) == 0
    assert ReconNmap()._salvage_partial(ctx, "10.0.0.0/24", None, pn=False) == 0


def test_concise_error_hides_raw_xml():
    assert "parseable" in recon_mod._concise_error(Exception("<?xml version='1.0'?><nmaprun>"))
    assert recon_mod._concise_error(Exception("nmap not found")) == "nmap not found"
