"""red.nse_enum (E3, hardened in v5): explicit vetted script selection (external
never, crash tier only on opt-in, fail-closed), nmap + subprocess bounds, per-host
batching, per-host error isolation, an honest record of every check that did not
happen, the DB-less selector fallback, scope-lock and the never-scan-ourselves rule.

Every nmap call is a fake fed canned XML, the script database is synthetic, and
`which` / `ip addr` are stubbed — zero network, zero host state."""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import subprocess
from pathlib import Path
from types import SimpleNamespace
from xml.sax.saxutils import quoteattr

import pytest
import yaml

from core import orchestrator, registry
from core.config import Config
from core.enrichment import EnrichmentOptions, options_for_profile, resolve_options
from core.kb import KnowledgeBase, RunKB
from core.module import Manifest, Module
from core.nse import (ALL_NSE_CATEGORIES, CRASH_TIER_NSE_CATEGORIES,
                      DEFAULT_ON_NSE_CATEGORIES, NOTHING_FOUND, must_be_forced, parse_nmap_xml,
                      select_scripts)
from core.schema import RunResult
from core.store import Store
from core.triggers import TriggerEngine, load_rules
from plugins.red import nse_enum as ne
from plugins.red.nse_enum import NseEnum

REPO = Path(__file__).resolve().parents[2]
_REAL_EXEC = ne._exec                       # the autouse seal below replaces ne._exec

_SSL_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <address addr="10.0.0.7" addrtype="ipv4"/>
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
  <address addr="10.0.0.9" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="445">
    <script id="smb-vuln-ms17-010" output="VULNERABLE: MS17-010"/>
   </port>
  </ports>
 </host>
</nmaprun>"""

# --------------------------- a synthetic nmap script.db ---------------------
# Real nmap script names with the categories nmap ships them in (public data), so
# the fixtures read like the real thing. First the curated catalog of core.nse …
_CATALOG = {
    "http-title": "default discovery safe",
    "http-headers": "discovery safe",
    "http-methods": "default safe",
    "http-server-header": "version",
    "http-enum": "discovery intrusive vuln",
    "ssl-cert": "default discovery safe",
    "ssl-enum-ciphers": "discovery intrusive",
    "ssh2-enum-algos": "discovery safe",
    "ssh-hostkey": "default discovery safe",
    "smb-os-discovery": "default discovery safe",
    "smb-security-mode": "default discovery safe",
    "smb2-security-mode": "default discovery safe",
    "smb-vuln-ms17-010": "safe vuln",
    "dns-nsid": "default discovery safe",
    "dns-recursion": "default safe",
    "snmp-info": "default safe version",
    "snmp-sysdescr": "default discovery safe",
    "ftp-anon": "auth default safe",
    "ftp-syst": "default discovery safe",
    "smtp-commands": "default discovery safe",
    "mysql-info": "default discovery safe",
    "ms-sql-info": "default discovery safe",
    "rdp-ntlm-info": "default discovery safe",
}
# … then scripts only a category selection can reach. Several carry MORE than one
# category — which is exactly why a raw category token is not a safe selector.
_EXTERNAL = {                                  # third-party / internet lookups
    "http-open-proxy": "default discovery external safe",
    "socks-open-proxy": "default discovery external safe",
    "vulners": "external safe vuln",
    "dns-blacklist": "external safe",
    "smtp-open-relay": "discovery external intrusive",
    "dns-zeustracker": "discovery external malware safe",
    "http-virustotal": "external malware safe",
    "http-proxy-brute": "brute external intrusive",
    "hostmap-crtsh": "discovery external version",
    "http-xssed": "auth external safe",
}
_CRASH = {                                     # the crash / compromise tier
    "ftp-brute": "brute intrusive",
    "http-slowloris": "dos intrusive",
    "smb-flood": "dos intrusive",
    "dns-fuzz": "fuzzer intrusive",
    "http-shellshock": "exploit intrusive vuln",
    "smb-vuln-ms08-067": "dos exploit intrusive vuln",
    "ftp-vsftpd-backdoor": "exploit intrusive malware vuln",
    "dicom-brute": "auth brute",
}
_BROADCAST = {
    "broadcast-ping": "broadcast discovery safe",
    "broadcast-upnp-info": "broadcast safe",
    "broadcast-avahi-dos": "broadcast dos intrusive vuln",
}
_PLAIN = {                                     # ordinary non-curated scripts
    "http-sql-injection": "intrusive vuln",
    "dns-brute": "discovery intrusive",
    "http-default-accounts": "auth discovery intrusive",
    "smtp-strangeport": "malware safe",
    "amqp-info": "default discovery safe version",
}


def _database(changes=None) -> dict:
    rows = {**_CATALOG, **_EXTERNAL, **_CRASH, **_BROADCAST, **_PLAIN, **(changes or {})}
    return {sid: frozenset(cats.split()) for sid, cats in rows.items() if cats is not None}


DB = _database()


def test_fixture_database_can_expose_a_missing_filter():
    # The safety tests below are only meaningful if EVERY selectable category has a
    # script that is also external, and the gated ones a crash-tier sibling.
    for cat in ("safe", "default", "discovery", "vuln", "malware", "intrusive", "brute",
                "version", "auth"):
        assert any({cat, "external"} <= cats for cats in DB.values()), cat
    for cat in ("intrusive", "vuln", "malware", "auth", "broadcast"):
        assert any(cat in cats and cats & CRASH_TIER_NSE_CATEGORIES for cats in DB.values()), cat


# --------------------------- harness ----------------------------------------
_MS17_ID = "smb-vuln-ms17-010"


def _verdict(state, cve="CVE-2017-0143"):
    """The output of a script that reports through nmap's vulns library."""
    head = "NOT VULNERABLE" if state == "NOT VULNERABLE" else "VULNERABLE"
    return (f"\n  {head}:\n  Remote Code Execution vulnerability in Microsoft SMBv1 servers\n"
            f"    State: {state}\n    IDs:  CVE:{cve}\n    References:\n"
            f"      https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve}\n")


_MS17 = "Remote Code Execution vulnerability in Microsoft SMBv1 servers"
_VULNERABLE = {_MS17_ID: _verdict("VULNERABLE")}
_CLEAN = {_MS17_ID: _verdict("NOT VULNERABLE")}


class FakeNmap:
    """Stands in for ``ne._exec``. Records every argv + subprocess timeout and
    answers per host: canned XML, ``(rc, xml[, stderr])``, an exception to raise,
    or a callable taking the argv. A host without a reply gets a scan that found the
    ports open and nothing else. As in nmap, a vulnerability script says that a host
    is not vulnerable only if the command line asks for it."""

    def __init__(self):
        self.calls = []
        self.walls = []
        self.reply = {}
        self.default = None
        self.violations = []

    def __call__(self, args, *, timeout):
        self.calls.append(list(args))
        self.walls.append(timeout)
        try:
            _check_call(args, timeout)
        except AssertionError as e:           # reported by the fixture: the plugin
            self.violations.append(f"{args}: {e}")   # would swallow a raise here
        host = args[-1]
        reply = self.reply.get(host, self.default)
        if callable(reply):
            reply = reply(args)
        if isinstance(reply, BaseException):
            raise reply
        if reply is None:
            ports = _ports(args)
            told = "vulns.showall" in args and _MS17_ID in _terms(args) and {139, 445} & set(ports)
            reply = _xml(host, {p: {} for p in ports}, _CLEAN if told else None)
        return (0, reply) if isinstance(reply, str) else reply

    def hosts(self):
        return [c[-1] for c in self.calls]

    def for_host(self, host):
        return [c for c in self.calls if c[-1] == host]

    def all_terms(self):
        return [t for c in self.calls for t in _terms(c)]


def _opt(args, flag):
    return args[args.index(flag) + 1]


def _terms(args):
    """The --script value as nmap splits it (rules are comma-separated), without the "+"
    that forces a script (see _forced)."""
    return [t.removeprefix("+") for t in _opt(args, "--script").split(",")]


def _forced(args):
    """Does the call force its scripts onto ports where nmap would not start them?"""
    return "+" in _opt(args, "--script")


def _ports(args):
    return [int(p) for p in _opt(args, "-p").split(",")]


def _secs(args, flag):
    return int(_opt(args, flag).rstrip("s"))


def _check_call(args, wall):
    """What must hold for EVERY nmap command line this module builds."""
    assert isinstance(args, list) and all(isinstance(a, str) and a for a in args)
    assert args[0] == "nmap" and "-Pn" in args
    assert args.count("--script") == 1 and _opt(args, "--script").strip(), "no selection"
    assert all(t for t in _terms(args)), "empty selector term"
    assert re.fullmatch(r"[1-9][0-9]*s", _opt(args, "--script-timeout"))
    assert re.fullmatch(r"[1-9][0-9]*s", _opt(args, "--host-timeout"))
    assert _secs(args, "--script-timeout") <= _secs(args, "--host-timeout")
    assert isinstance(wall, int) and wall > _secs(args, "--host-timeout"), "no process backstop"
    assert args.count("-p") == 1 and all(0 < p < 65536 for p in _ports(args))
    assert _ports(args) == sorted(set(_ports(args))), "ports not unique + sorted"
    if _forced(args):                    # ... on every port of the call: each must need it
        assert _opt(args, "--script").count("+") == len(_terms(args)), "partly forced"
        assert all(t in _CATALOG and must_be_forced(t, p) for t in _terms(args)
                   for p in _ports(args)), "forced where it does not belong"
    assert not args[-1].startswith("-") and " " not in args[-1]


def _false(output="false"):
    """What nmap writes for a script that returned `false`, or `false` and a reason."""
    return output, "false"


def _xml(host, ports=None, hostscripts=None, *, timedout=False, prescripts=None, state="open"):
    """A minimal ``nmap -oX -`` document for one host.
    ports = {port: {script id: output}}; hostscripts / prescripts = {script id: output};
    an output may also be a pair (output, text of the element), see _false.
    state: that of the listed ports, one for all or {port: state} (default open)."""
    def scripts(table):
        pairs = [(k, *(v if isinstance(v, tuple) else (v, ""))) for k, v in (table or {}).items()]
        return "".join(f"<script id={quoteattr(k)} output={quoteattr(out)}>{text}</script>"
                       for k, out, text in pairs)
    pre = f"<prescript>{scripts(prescripts)}</prescript>" if prescripts else ""
    states = state if isinstance(state, dict) else dict.fromkeys(ports or {}, state)
    plist = "".join(f'<port protocol="tcp" portid="{p}"><state state="{states.get(p, "open")}"/>'
                    f"{scripts(s)}</port>" for p, s in (ports or {}).items())
    hs = f"<hostscript>{scripts(hostscripts)}</hostscript>" if hostscripts else ""
    flag = ' timedout="true"' if timedout else ""
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n<nmaprun>'
            f'{pre}<host{flag}><status state="up"/>'
            f'<address addr={quoteattr(host)} addrtype="ipv4"/>'
            f"<ports>{plist}</ports>{hs}</host>"
            '<runstats><finished elapsed="1.0"/></runstats></nmaprun>')


@pytest.fixture(autouse=True)
def sealed(monkeypatch):
    """No test here may touch the host: no real nmap or any other process, no real
    `ip addr`, no real script.db, and a clean authorization environment. A test
    that reaches nmap without installing the `nmap` fake fails."""
    stray = []

    def tripwire(args, *, timeout):
        stray.append(list(args))
        return (0, "")

    def no_process(*a, **k):
        stray.append(("subprocess.run", a))
        raise OSError("tests never start a process")

    monkeypatch.setattr(ne, "_exec", tripwire)
    monkeypatch.setattr(ne, "subprocess", SimpleNamespace(
        run=no_process, DEVNULL=subprocess.DEVNULL,
        TimeoutExpired=subprocess.TimeoutExpired))
    monkeypatch.setattr(ne, "which", lambda _p: "/usr/bin/nmap")
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(DB))
    monkeypatch.setattr("core.nse._SCRIPT_DB_PATHS", (), raising=False)
    monkeypatch.setattr("core.scope.local_ips", lambda: set())
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    yield
    assert not stray, f"nmap was reached without a fake: {stray}"


@pytest.fixture
def nmap(monkeypatch):
    fake = FakeNmap()
    monkeypatch.setattr(ne, "_exec", fake)
    yield fake
    assert not fake.violations, "\n".join(fake.violations)


@pytest.fixture
def kbs():
    opened = []
    yield opened
    for kb in opened:
        kb.close()


def _cfg(tmp_path, **over):
    cfg = Config(root=tmp_path)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


def _ctx(tmp_path, cfg=None, *, target="10.0.0.0/24", trigger=None, nse_cats=None, kbs=None):
    """A run context as the orchestrator builds it for a workflow STEP."""
    cfg = cfg or _cfg(tmp_path)
    run = RunResult(run_id="r1", workflow="w", target=target, started_at="t")
    store = Store(run, tmp_path / "r1.json")
    base = KnowledgeBase(tmp_path / "kb.sqlite")
    if kbs is not None:
        kbs.append(base)
    kb = RunKB(base, "r1")
    enr = None if nse_cats is None else EnrichmentOptions(nse_categories=frozenset(nse_cats))
    ctx = SimpleNamespace(target=target, workflow="w", config=cfg, store=store, kb=kb,
                          trigger=trigger, enrichment=enr, log=logging.getLogger("t.nse"))
    return ctx, store


def _task(ctx, host, port, service=None):
    """The context of a TRIGGERED follow-up in the same run (same store + KB), as
    the orchestrator derives it: target = the task's host, trigger = the task."""
    options = {"service": service} if service is not None else {}
    return SimpleNamespace(**{**vars(ctx), "target": host, "trigger": {
        "rule": "nse-enum-service", "port": port, "options": options, "depth": 1}})


def _svc(ctx, host, port, name="", **attrs):
    ctx.kb.add_fact("service", {"host": host, "port": port, "name": name, **attrs},
                    source_module="red.recon_nmap")


def _of(store, ftype):
    return [f for f in store.findings() if f.type == ftype]


_HTTP = ["http-headers", "http-methods", "http-server-header", "http-title"]
_SSL = ["ssl-cert", "ssl-enum-ciphers"]
_SSH = ["ssh-hostkey", "ssh2-enum-algos"]
_SMB = ["smb-os-discovery", "smb-security-mode", "smb2-security-mode"]
_FTP = ["ftp-anon", "ftp-syst"]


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
    assert all(r.host == "10.0.0.7" and r.port == 443 for r in res)


def test_parse_xml_malformed_is_empty():
    assert parse_nmap_xml("<not xml") == []
    assert parse_nmap_xml("") == []


# --------------------------- availability ----------------------------------
def test_is_available(tmp_path, monkeypatch):
    monkeypatch.setattr(ne, "which", lambda _p: "/usr/bin/nmap")
    ok, _ = NseEnum().is_available(_ctx(tmp_path)[0])
    assert ok is True
    monkeypatch.setattr(ne, "which", lambda _p: None)
    ok2, reason = NseEnum().is_available(_ctx(tmp_path)[0])
    assert ok2 is False and "nmap" in reason
    # Switched off is not available either: "yes" and then doing nothing would count as
    # having looked.
    off = _ctx(tmp_path, _cfg(tmp_path, nse_enum_enabled=False))[0]
    assert NseEnum().is_available(off) == (False, "nse_enum disabled (nse_enum_enabled=false)")


def test_is_available_never_raises(monkeypatch):
    def boom(_p):
        raise RuntimeError("PATH lookup exploded")
    monkeypatch.setattr(ne, "which", boom)
    ok, reason = NseEnum().is_available(SimpleNamespace(config=None))
    assert ok is False and reason
    assert NseEnum().is_available(object())[0] is False       # no config at all


# --------------------------- the records it emits (contract) ---------------
def test_triggered_emits_findings_and_facts(tmp_path, nmap, kbs):
    nmap.default = _SSL_XML
    ctx, store = _ctx(tmp_path, target="10.0.0.7", kbs=kbs,
                      trigger={"rule": "nse-enum-service", "port": 443,
                               "options": {"service": "https"}, "depth": 1},
                      nse_cats=["safe", "default", "discovery"])
    NseEnum().run(ctx)
    by_script = {f.tags[1]: f for f in _of(store, "nse_info")}
    assert set(by_script) == {"ssl-cert", "ssl-enum-ciphers"}
    f = by_script["ssl-cert"]
    assert (f.module, f.severity, f.target) == ("red.nse_enum", "info", "10.0.0.7")
    assert f.title == "NSE ssl-cert on 10.0.0.7:443"
    assert f.detail == "Subject: CN=example.test"
    assert f.evidence == "nmap --script ssl-cert"
    assert f.tags == ["nse", "ssl-cert", "port:443"]
    facts = {x.attributes["script"]: x for x in ctx.kb.get_facts("observation")}
    assert set(facts) == {"ssl-cert", "ssl-enum-ciphers"}
    a = facts["ssl-cert"].attributes
    assert (a["host"], a["port"], a["type"]) == ("10.0.0.7", 443, "nse_script")
    assert a["hash"] == "10.0.0.7:443:ssl-cert"
    assert facts["ssl-cert"].source_module == "red.nse_enum"


def test_a_result_about_the_host_is_one_finding(tmp_path, nmap, kbs):
    # smb-os-discovery reports per HOST, on Windows reachable through 139 and 445: one
    # result, not one per port.
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default", "malware"])
    _svc(ctx, "10.0.0.6", 445, "microsoft-ds")
    _svc(ctx, "10.0.0.6", 139, "netbios-ssn")
    _svc(ctx, "10.0.0.6", 22, "ssh")
    nmap.reply["10.0.0.6"] = _xml("10.0.0.6", {22: {"ssh-hostkey": "2048 aa:bb (RSA)"},
                                               139: {}, 445: {}},
                                  {"smb-os-discovery": "OS: Windows",
                                   "smtp-strangeport": "Mail on unusual port"})
    NseEnum().run(ctx)
    assert len(nmap.calls) == 1
    assert sorted((f.title, f.tags) for f in _of(store, "nse_info")) == [
        ("NSE smb-os-discovery on 10.0.0.6", ["nse", "smb-os-discovery"]),
        ("NSE smtp-strangeport on 10.0.0.6", ["nse", "smtp-strangeport"]),
        ("NSE ssh-hostkey on 10.0.0.6:22", ["nse", "ssh-hostkey", "port:22"])]
    assert {x.attributes["hash"] for x in ctx.kb.get_facts("observation")} == {
        "10.0.0.6:None:smb-os-discovery", "10.0.0.6:None:smtp-strangeport",
        "10.0.0.6:22:ssh-hostkey"}


def test_output_is_bounded_and_unicode_survives(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 80, "http")
    huge = "Ünïcödé ☃ <b>&\"'" + "A" * 5000
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {80: {
        "http-title": huge, "http-headers": "", "": "an id-less script",
        "http-methods": "GET HEAD"}})
    NseEnum().run(ctx)
    got = {f.tags[1]: f for f in _of(store, "nse_info")}
    assert set(got) == {"http-title", "http-methods"}        # empty output / empty id ignored
    assert len(got["http-title"].detail) == 1500
    assert got["http-title"].detail.startswith("Ünïcödé ☃ <b>&\"'AAA")


def test_same_result_twice_is_one_finding(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 80, "http")
    one = '<script id="http-title" output="Site"/>'
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5").replace(
        "<ports></ports>", f'<ports><port protocol="tcp" portid="80">{one}{one}</port></ports>')
    NseEnum().run(ctx)
    assert len(_of(store, "nse_info")) == 1


def test_a_script_rerun_as_a_side_effect_is_not_reported_twice(tmp_path, nmap, kbs):
    # Port 80 gets the http scripts. Later it turns out to speak TLS and 8080 shows
    # up: ONE call offers ssl (for 80) + http (for 8080), so the http scripts run
    # on 80 again — with a different Date header. That is not a second finding.
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 80)
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {80: {"http-headers": "Date: 10:00:01"}})
    NseEnum().run(_task(ctx, "10.0.0.5", 80))
    _svc(ctx, "10.0.0.5", 80, "https")
    _svc(ctx, "10.0.0.5", 8080, "http")
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {
        80: {"http-headers": "Date: 10:07:42", "ssl-cert": "CN=a.test"},
        8080: {"http-headers": "Date: 10:07:42"}},
        prescripts={"targets-sniffer": "seen 2 hosts"})
    NseEnum().run(_task(ctx, "10.0.0.5", 8080))
    assert _ports(nmap.calls[1]) == [80, 8080] and _terms(nmap.calls[1]) == sorted(_HTTP + _SSL)
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", prescripts={"targets-sniffer": "seen 3 hosts"})
    _svc(ctx, "10.0.0.5", 21, "ftp")
    NseEnum().run(_task(ctx, "10.0.0.5", 21))            # the same pre-scan output again
    got = sorted((f.title, f.detail) for f in _of(store, "nse_info"))
    assert got == [("NSE http-headers on 10.0.0.5:80", "Date: 10:00:01"),
                   ("NSE http-headers on 10.0.0.5:8080", "Date: 10:07:42"),
                   ("NSE ssl-cert on 10.0.0.5:80", "CN=a.test"),
                   ("NSE targets-sniffer (network)", "seen 2 hosts")]


# script id -> (what it prints when it found nothing or could not look, a real result).
# The first four are silent when nmap selects them by CATEGORY; naming them, which this
# module has to do, raises their verbosity (nse_main.lua) and makes them say so.
_NOTHING_AND_SOMETHING = {
    "http-malware-host": (
        ["Host appears to be clean"],
        "Host appears to be infected (/ts/in.cgi?open2 redirects to http://10.0.0.66/x)"),
    "http-iis-webdav-vuln": (
        ["WebDAV is DISABLED. Server is not currently vulnerable.",
         "Could not determine vulnerability, since root folder is password protected",
         "WebDAV is ENABLED. Protected folder found but could not be exploited. Server does "
         "not appear to be vulnerable.",
         "WebDAV is ENABLED. No protected folder found; check not run. If you know a protected "
         "folder, add --script-args=webdavfolder=<path>"],
        "WebDAV is ENABLED. Vulnerable folders discovered: /secret, /webdav"),
    "pjl-ready-message": (
        ["No response from printer: TIMEOUT", "Error reading printer response: x"], '"Ready"'),
    "smb-psexec": (
        ["Can't find the service file: nmap_service.exe (or nmap_service).\n"
         "Due to false positives in antivirus software, this module is no\nlonger included"],
        "Host info\n  Host name: LAB"),
    "amqp-info": (
        ["Unable to open connection: TIMEOUT",
         "ERROR: AMQP:handshake connection closed unexpectedly while reading frame header"],
        "capabilities: \n    basic.nack: YES\n  product: RabbitMQ"),
    "dns-brute": (
        ["Can't guess domain of \"10.0.0.5\"; use dns-brute.domain script argument.",
         "\n  DNS Brute-force hostnames: No results."],      # any host with a reverse-DNS name
        "\n  DNS Brute-force hostnames: \n    www.lab.test - 10.0.0.20"),
    "dns-nsec-enum": (
        ["Can't determine domain for host 10.0.0.5; use dns-nsec-enum.domains script arg.",
         "\n  No NSEC records found\n"], "lab.test\n    bulbasaur.lab.test"),
    "dns-nsec3-enum": (
        ["Can't determine domain for host 10.0.0.5; use dns-nsec3-enum.domains script arg.",
         "\n  DNSSEC NSEC3 not supported\n"], "domain lab.test\n    salt abcd"),
    "http-csrf": (["Couldn't find any CSRF vulnerabilities."],
                  "Found the following possible CSRF vulnerabilities: \n    Path: /login"),
    "http-devframework": (
        ["Couldn't determine the underlying framework or CMS. Try increasing "
         "'httpspider.maxpagecount' value to spider more pages."], "Django detected."),
    "http-dombased-xss": (["Couldn't find any DOM based XSS."], "Source: document.write("),
    "http-errors": (["Couldn't find any error pages."],
                    "Found the following error pages: \n  Error Code: 500"),
    "http-feed": (["Couldn't find any feeds."], "RSS (version 2.0): /feed/"),
    "http-server-header": (["<empty>"], "nginx/1.24.0"),
    "http-stored-xss": (["Couldn't find any stored XSS vulnerabilities."],
                        "Found the following stored XSS vulnerabilities: \n  Payload: x"),
    "smb-enum-users": (["\n  Couldn't find any account names, sorry!\n"],
                       "LAB\\\\guest (RID: 501)\n    Flags: Account disabled"),
    "sniffer-detect": (["Unknown (tests: \"1_1_____\")"],
                       "Likely in promiscuous mode (tests: \"11111111\")"),
    "ssh-auth-methods": (["Failed to connect to ssh server"],
                         "Supported authentication methods: \n    publickey\n    password"),
    "ssh-publickey-acceptance": (
        ["\n  Accepted Public Keys: No public keys accepted"],
        "\n  Accepted Public Keys: \n    Key x accepted for user root"),
    "ssh-run": (["Failed to specify credentials and command to run.",
                 "Failed to connect to ssh server"],
                "output:\n    Failed to connect to the database"),     # the command's own words
}


def _single_result(tmp_path, nmap, kbs, script, output, cve_db=False):
    """The findings and KB facts one script result on 10.0.0.5:80 leaves behind."""
    base = tmp_path / f"r{len(nmap.calls)}"
    base.mkdir()
    ctx, store = _ctx(base, _cfg(tmp_path) if cve_db else None, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 80, "http")
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {80: {script: output}})
    NseEnum().run(ctx)
    return store.findings(), ctx.kb.get_facts("observation")


@pytest.mark.parametrize("script", sorted(_NOTHING_AND_SOMETHING))
def test_nothing_found_is_not_a_finding_but_a_result_is(tmp_path, nmap, kbs, script):
    nothing, something = _NOTHING_AND_SOMETHING[script]
    for text in nothing:
        assert _single_result(tmp_path, nmap, kbs, script, text) == ([], []), text
    (f,), (fact,) = _single_result(tmp_path, nmap, kbs, script, something)
    assert f.type == "nse_info" and f.tags[1] == script and f.detail == something.strip()
    assert fact.attributes["script"] == script
    # the same words from any OTHER script stay: only a known text is dropped
    (f,), _facts = _single_result(tmp_path, nmap, kbs, "zz-unlisted", nothing[0])
    assert f.type == "nse_info" and f.tags[1] == "zz-unlisted"


def test_the_nothing_found_table_is_complete_in_these_tests_and_cannot_silence_a_script():
    assert set(NOTHING_FOUND) == set(_NOTHING_AND_SOMETHING)
    for script, phrases in NOTHING_FOUND.items():
        if script == "http-server-header":                # the one curated script: it says this
            assert phrases == ("<empty>",)                # of a server that hides its banner
            continue
        assert script not in _CATALOG                     # the other curated ones are not filtered
        for phrase in phrases:                            # "" would match every output
            assert len(phrase) >= 12 and phrase == phrase.strip(), (script, phrase)


def test_a_waf_is_a_possibility_not_a_fact(tmp_path, nmap, kbs):
    said = "IDS/IPS/WAF detected:\n10.0.0.5:80/?p4yl04d=../../../etc/passwd"
    (f,), _facts = _single_result(tmp_path, nmap, kbs, "http-waf-detect", said)
    assert f.detail.startswith("The server answered a suspicious request differently")
    assert "own error handling" in f.detail and f.detail.endswith(said)
    assert (f.title, f.evidence) == ("NSE http-waf-detect on 10.0.0.5:80",
                                     "nmap --script http-waf-detect")


def test_what_recon_already_reported_is_not_reported_twice(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 80, "http")
    store.add_finding(module="red.recon_nmap", type="nse_vuln", severity="low", target="10.0.0.5",
                      title="Likely: Hole (80/tcp)", tags=["nse", "http-title", "vuln", "port:80"])
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {80: {"http-title": _bad("Hole")}})
    NseEnum().run(ctx)
    assert len(_of(store, "nse_vuln")) == 1
    assert store.annotation("nse")["verdicts"] == {"http-title": {"10.0.0.5": [80]}}


@pytest.mark.parametrize("returned", [
    _false(), _false("NT_STATUS_ACCESS_DENIED"),
    _false("Could not negotiate a connection:SMB: ERROR"), "false"], ids=lambda r: str(r)[:24])
def test_a_script_that_returned_false_found_nothing(tmp_path, nmap, kbs, returned):
    # NSE's `return false[, reason]`: nmap prints the reason as if it were a result.
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default", "broadcast"])
    _svc(ctx, "10.0.0.6", 445, "microsoft-ds")
    nmap.reply["10.0.0.6"] = _xml(
        "10.0.0.6", {445: {"smb2-security-mode": returned, "zz-port": "a result"}},
        {"smb-vuln-ms10-061": returned, "smb-os-discovery": "OS: Windows"},
        prescripts={"lltd-discovery": returned, "broadcast-ping": "10.0.0.20"})
    NseEnum().run(ctx)
    assert {f.tags[1] for f in store.findings()} == {"zz-port", "smb-os-discovery",
                                                     "broadcast-ping"}
    assert {x.attributes["script"] for x in ctx.kb.get_facts("observation")} == {
        "zz-port", "smb-os-discovery", "broadcast-ping"}


def test_an_output_that_merely_contains_false_is_kept(tmp_path, nmap, kbs):
    (f,), _facts = _single_result(tmp_path, nmap, kbs, "smb-security-mode",
                                  "message_signing: false")
    assert f.detail == "message_signing: false"
    (f,), _facts = _single_result(tmp_path, nmap, kbs, "zz-table",
                                  ("signing: false", "<elem key='signing'>false</elem>"))
    assert f.detail == "signing: false"                   # a structured result, not `false`


_CRASH_TEXT = "ERROR: Script execution failed (use -d to debug)"
_NO_ANSWER = "NSE vulnerability check not done"


def test_a_crashed_vulnerability_script_is_no_vulnerability(tmp_path, nmap, kbs):
    # It used to be recorded as a (graded) nse_vuln titled like the real thing.
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {445: {"smb-vuln-ms17-010": _CRASH_TEXT,
                                                     "smb-security-mode": _CRASH_TEXT}})
    NseEnum().run(ctx)
    assert _of(store, "nse_vuln") == []
    (f,) = _of(store, "module_error")
    assert (f.severity, f.target, f.title) == ("info", "10.0.0.9", _NO_ANSWER)
    assert f.detail.startswith("smb-vuln-ms17-010 crashed on 10.0.0.9:445. ")
    assert f.tags == ["nse", "error"] and _CRASH_TEXT in f.evidence
    # An ordinary script's crash keeps its old record, which the report files as a note.
    (info,) = _of(store, "nse_info")
    assert info.tags[1] == "smb-security-mode" and info.detail == _CRASH_TEXT
    assert {x.attributes["script"] for x in ctx.kb.get_facts("observation")} == {
        "smb-security-mode"}


@pytest.mark.parametrize("reply, says", [
    # a host-level result, as the SMB scripts give, names every service that asked for it
    (_xml("10.0.0.9", {139: {}, 445: {}}, {"smb-vuln-ms17-010": _CRASH_TEXT}),
     "crashed on 10.0.0.9:139, 10.0.0.9:445"),
    # `return false, reason`: the script could not look
    (_xml("10.0.0.9", {139: {}, 445: {}}, {"smb-vuln-ms17-010": _false("NT_STATUS_X")}),
     "gave up on 10.0.0.9:139, 10.0.0.9:445 (NT_STATUS_X)"),
    # stopped at --script-timeout: nmap says nothing about it, but the verdict is missing
    (_xml("10.0.0.9", {139: {}, 445: {}}),
     "gave no answer on 10.0.0.9:139, 10.0.0.9:445 within its 60s limit (--script-timeout)"),
    (_xml("10.0.0.9", {139: {}, 445: {}}, state={139: "closed"}),
     "gave no answer on 10.0.0.9:445 within its 60s limit (--script-timeout)"),
    # nmap runs no script on a port that is not open: the host fell asleep, a firewall ...
    (_xml("10.0.0.9", {139: {}, 445: {}}, state="filtered"),
     "could not run on 10.0.0.9:139, 10.0.0.9:445: no longer open when nmap got there"),
    (_xml("10.0.0.9", {139: {}, 445: {}}, state="closed"),
     "could not run on 10.0.0.9:139, 10.0.0.9:445: no longer open when nmap got there"),
    # (nmap sums up many ports in one state instead of listing them)
    (_xml("10.0.0.9").replace("<ports>", '<ports><extraports state="filtered" count="2"/>'),
     "could not run on 10.0.0.9:139, 10.0.0.9:445: no longer open when nmap got there"),
    # a script that reports per port answered for one port only
    (_xml("10.0.0.9", {139: {}, 445: _CLEAN}),
     "gave no answer on 10.0.0.9:139 within its 60s limit (--script-timeout)"),
], ids=["crashed", "gave-up", "stopped", "stopped-one-port-open", "filtered", "closed", "summed-up",
        "one-port-of-two"])
def test_a_vulnerability_check_without_an_answer_is_on_record(tmp_path, nmap, kbs, reply, says):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.9", 139, "netbios-ssn")
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    nmap.reply["10.0.0.9"] = reply
    NseEnum().run(ctx)
    (f,) = store.findings()
    assert (f.type, f.severity, f.target, f.title) == (
        "module_error", "info", "10.0.0.9", _NO_ANSWER)
    assert f.detail == f"smb-vuln-ms17-010 {says}. Whether the vulnerability is there is not known."
    assert ctx.kb.get_facts("observation") == []


def test_smb_on_another_port_is_not_blamed_on_the_time_limit(tmp_path, nmap, kbs):
    # nmap's SMB library tries 445 and 139 and nothing else: here the script never started,
    # and no higher limit would help.
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.9", 4445, "microsoft-ds")
    NseEnum().run(ctx)
    assert _MS17_ID in _terms(nmap.calls[0]) and _ports(nmap.calls[0]) == [4445]
    (f,) = store.findings()
    assert (f.type, f.severity, f.target, f.title) == (
        "module_error", "info", "10.0.0.9", _NO_ANSWER)
    assert f.detail.startswith("smb-vuln-ms17-010 cannot look at 10.0.0.9:4445: ")
    assert "limit" not in f.detail and f.tags == ["nse", "unavailable"]


@pytest.mark.parametrize("reply", [
    None,                                                       # the fake's own clean host
    _xml("10.0.0.9", {139: {}, 445: {}}, _CLEAN, state={139: "closed"}),
    _xml("10.0.0.9", {139: _CLEAN, 445: _CLEAN}),
    _xml("10.0.0.9", {139: {}, 445: {}}, {_MS17_ID: _false()}),
], ids=["host-level", "one-port-open", "per-port", "returned-false"])
def test_a_vulnerability_check_that_found_nothing_leaves_no_record(tmp_path, nmap, kbs, reply):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.9", 139, "netbios-ssn")
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    nmap.reply["10.0.0.9"] = reply
    NseEnum().run(ctx)
    assert len(nmap.calls) == 1 and store.findings() == []
    assert ctx.kb.get_facts("observation") == []


def test_only_a_clean_verdict_is_left_out(tmp_path, nmap, kbs):
    # Asked for its verdicts, the library answers for every script of the call, and any of
    # them that calls the host vulnerable has found a vulnerability.
    both = _verdict("NOT VULNERABLE") + _verdict("VULNERABLE", "CVE-2017-0144")
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln", "intrusive"])
    _svc(ctx, "10.0.0.9", 80, "http")
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {
        80: {"http-sql-injection": _verdict("NOT VULNERABLE"), "http-enum": both,
             "http-title": "State: NOT VULNERABLE to boredom", "http-headers": "State: on"},
        445: {}}, {_MS17_ID: _verdict("LIKELY VULNERABLE")})
    NseEnum().run(ctx)
    assert {(f.type, f.tags[1]) for f in store.findings()} == {
        ("nse_vuln", "http-enum"), ("nse_info", "http-title"), ("nse_info", "http-headers"),
        ("nse_vuln", _MS17_ID)}
    (enum,) = [f for f in store.findings() if f.tags[1] == "http-enum"]
    assert enum.tags == ["nse", "http-enum", "vuln", "cve:CVE-2017-0144", "port:80"]


# What nmap's vulns library prints for a script, below the name of the vulnerability.
def _bad(name, *lines, state="VULNERABLE"):
    return "\n  VULNERABLE:\n  " + "\n    ".join([name, f"State: {state}", *lines]) + "\n"


@pytest.fixture
def cve_db(tmp_path):
    """A local CVE cache: a critical one, a medium one, and a high one that is exploited."""
    from core.vuln.db import init_schema
    path = tmp_path / "data" / "state" / "vuln.sqlite"
    path.parent.mkdir(parents=True)
    with sqlite3.connect(path) as conn:
        init_schema(conn)
        conn.executemany("INSERT INTO cve (id, cvss_severity) VALUES (?, ?)", [
            ("CVE-2099-0001", "critical"), ("CVE-2099-0002", "medium"),
            ("CVE-2099-0003", "medium"), ("CVE-2099-0004", None)])
        conn.execute("INSERT INTO kev (cve, date_added) VALUES ('CVE-2099-0003', '2099-01-01')")
    conn.close()


@pytest.mark.parametrize("output, severity, title, extra_tags", [
    (_bad("Hole A", "Risk factor: High  CVSSv2: 9.3"), "high", "Hole A (80/tcp)", []),
    (_bad("Hole B", "Risk factor: Low"), "low", "Hole B (80/tcp)", []),
    (_bad("Hole C"), "medium", "Hole C (80/tcp)", []),                 # nothing is known of it
    (_bad("Hole D", state="LIKELY VULNERABLE"), "low", "Likely: Hole D (80/tcp)", []),
    (_bad("Hole E", state="VULNERABLE (Exploitable)"), "high", "Hole E (80/tcp)", []),
    # the CVSS rating counts where it is worse than, or instead of, the script's own word
    (_bad("Hole F", "IDs:  CVE:CVE-2099-0001  BID:7", "Risk factor: High"), "critical",
     "Hole F (80/tcp)", ["cve:CVE-2099-0001"]),
    (_bad("Hole G", "IDs:  CVE:CVE-2099-0001", state="LIKELY VULNERABLE"), "high",
     "Likely: Hole G (80/tcp)", ["cve:CVE-2099-0001"]),
    (_bad("Hole H", "IDs:  CVE:CVE-2099-0003"), "high", "Hole H (80/tcp)",
     ["kev", "cve:CVE-2099-0003"]),                                     # exploited in the wild
    (_bad("Hole I", "IDs:  CVE:CVE-2099-0004", "Risk factor: Medium"), "medium",
     "Hole I (80/tcp)", ["cve:CVE-2099-0004"]),                         # not rated yet
    (_bad("Hole J", "IDs:  CVE:CVE-2099-9999"), "medium", "Hole J (80/tcp)",
     ["cve:CVE-2099-9999"]),                                            # not in the database
    # several at once: the worst speaks for all; a CVE that is only mentioned is not a tag
    (_bad("Hole K", "IDs:  CVE:CVE-2099-0002") + _bad(
        "Hole L", "IDs:  CVE:CVE-2099-0001", "References:", "  see also CVE-2099-0004"),
     "critical", "Hole L, and 1 more (80/tcp)", ["cve:CVE-2099-0001", "cve:CVE-2099-0002"]),
])
def test_a_vulnerable_verdict_is_as_serious_as_what_it_found(tmp_path, nmap, kbs, cve_db, output,
                                                              severity, title, extra_tags):
    # http-title stands for any script: what counts is the verdict, not the catalog.
    (f,), (fact,) = _single_result(tmp_path, nmap, kbs, "http-title", output, cve_db=True)
    assert (f.type, f.severity, f.title) == ("nse_vuln", severity, title)
    assert f.tags == ["nse", "http-title", "vuln", *extra_tags, "port:80"]
    assert f.evidence == "nmap --script http-title" and "State: " in f.detail
    assert fact.attributes["port"] == 80


def test_a_verdict_needs_no_vulnerability_database(tmp_path, nmap, kbs, monkeypatch):
    def broken(_path):
        raise RuntimeError("disk image is malformed")
    monkeypatch.setattr("core.nse.open_db", broken)
    (f,), _ = _single_result(tmp_path, nmap, kbs, "http-title",
                             _bad("Hole A", "IDs:  CVE:CVE-2099-0001", "Risk factor: High"))
    assert (f.type, f.severity, f.title) == ("nse_vuln", "high", "Hole A (80/tcp)")


def test_where_a_script_gave_its_verdict_is_on_record(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln", "intrusive"])
    for port, name in [(80, "http"), (8080, "http"), (139, "netbios-ssn"), (445, "microsoft-ds")]:
        _svc(ctx, "10.0.0.9", port, name)
    _svc(ctx, "10.0.0.5", 80, "http")
    unsure = _verdict("UNKNOWN (unable to test)")
    nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {
        80: {"zz-hole": _verdict("NOT VULNERABLE"), "http-title": "Hello"},
        8080: {"zz-hole": _verdict("VULNERABLE"), "zz-other": unsure}, 139: {}, 445: {}}, _CLEAN)
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {80: {"zz-hole": _verdict("NOT VULNERABLE")}})
    NseEnum().run(ctx)
    assert store.annotation("nse") == {"verdicts": {
        "zz-hole": {"10.0.0.9": [80, 8080], "10.0.0.5": [80]},
        _MS17_ID: {"10.0.0.9": [139, 445]}}}
    assert [f.tags[1] for f in _of(store, "nse_vuln")] == ["zz-hole"]
    assert "zz-other" not in {f.tags[1] for f in store.findings()}    # says nothing at all


def test_a_vulnerability_check_that_could_not_test_is_no_answer(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {445: {}},
                                  {_MS17_ID: _verdict("UNKNOWN (unable to test)")})
    NseEnum().run(ctx)
    (f,) = store.findings()
    assert (f.type, f.title) == ("module_error", _NO_ANSWER)
    assert f.detail.startswith("smb-vuln-ms17-010 could not test 10.0.0.9:445. ")
    assert store.annotation("nse") is None


def test_a_port_that_closed_is_no_matter_where_no_vulnerability_check_was_due(tmp_path, nmap, kbs):
    # A phone that fell asleep must not cost the whole network its comparison.
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.5", 80, "http")
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {80: {}}, state="filtered")
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.5", "10.0.0.9"] and store.findings() == []


def test_each_call_of_a_split_host_speaks_for_its_own_services(tmp_path, nmap, kbs,
                                                               monkeypatch):
    monkeypatch.setattr(ne, "_MAX_PORTS_PER_CALL", 1)
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.9", 139, "netbios-ssn")
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    nmap.reply["10.0.0.9"] = lambda args: _xml(
        "10.0.0.9", {p: {} for p in _ports(args)}, _VULNERABLE if 139 in _ports(args) else None)
    NseEnum().run(ctx)
    assert [(139 in _ports(c), 445 in _ports(c)) for c in nmap.calls] == [(True, False),
                                                                          (False, True)]
    vuln, stopped = store.findings()
    assert (vuln.type, vuln.title, vuln.target) == ("nse_vuln", _MS17, "10.0.0.9")
    assert stopped.type == "module_error" and "answer on 10.0.0.9:445 within" in stopped.detail
    assert store.annotation("nse")["verdicts"] == {_MS17_ID: {"10.0.0.9": [139]}}


def test_a_step_with_nothing_left_to_do_still_names_the_missing_check(tmp_path, nmap, kbs,
                                                                      monkeypatch):
    # The chain covered 10.0.0.5. The step finds an SMB host none of whose scripts exist.
    db = _database({sid: None for sid in _SMB + [_MS17_ID]})
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(db))
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(_task(ctx, "10.0.0.5", 22))
    assert store.findings() == []
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.5"]
    assert [(f.type, f.title) for f in store.findings()] == [
        ("skipped", "NSE enumeration skipped"), ("module_error", _NO_ANSWER)]


@pytest.mark.parametrize("why", ["cap", "not-in-database"])
def test_a_vulnerability_check_nmap_was_not_asked_for_is_on_record(tmp_path, nmap, kbs, monkeypatch,
                                                                   caplog, why):
    caplog.set_level(logging.INFO, logger="t.nse")
    if why == "not-in-database":
        db = _database({"smb-vuln-ms17-010": None})
        monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(db))
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, nse_max_scripts=2 if why == "cap" else 20),
                      kbs=kbs, nse_cats=["safe", "vuln"])
    _svc(ctx, "10.0.0.8", 445, "microsoft-ds")
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    NseEnum().run(_task(ctx, "10.0.0.8", 445))
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.8", "10.0.0.9"]
    assert "smb-vuln-ms17-010" not in nmap.all_terms()
    (f,) = store.findings()                               # once per run, not once per host
    assert (f.type, f.severity, f.target, f.title) == (
        "module_error", "info", "10.0.0.0/24", _NO_ANSWER)
    assert f.detail.startswith("smb-vuln-ms17-010 was not run on every service it applies to")
    assert f.tags == ["nse", "unavailable"]
    # Nor is the log told again by every task: the store hides that, it drops exact repeats.
    assert len([r for r in caplog.records if "ms17-010 was not run" in r.getMessage()]) == 1


def test_intrusive_runs_with_gate(tmp_path, nmap, kbs, monkeypatch):
    nmap.default = _SMB_VULN_XML
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=True), target="10.0.0.9",
                      kbs=kbs, nse_cats=["vuln"],
                      trigger={"rule": "nse-enum-service", "port": 445,
                               "options": {"service": "microsoft-ds"}, "depth": 1})
    NseEnum().run(ctx)
    assert _terms(nmap.calls[0]) == ["smb-vuln-ms17-010"]     # gated script now allowed
    (f,) = _of(store, "nse_vuln")
    assert f.severity == "low" and f.tags == ["nse", "smb-vuln-ms17-010", "vuln", "port:445"]


# --------------------------- SAFETY: what nmap is told to run ---------------
def test_every_term_is_an_explicit_vetted_script_id(tmp_path, nmap, kbs):
    # The "max" profile's default-on set, gate open: the raw tokens auth / intrusive
    # / malware / version used to reach nmap. Now: ids only, and exactly these.
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=sorted(DEFAULT_ON_NSE_CATEGORIES))
    _svc(ctx, "10.0.0.5", 443, "https")
    NseEnum().run(ctx)
    (call,) = nmap.calls
    terms = _terms(call)
    assert terms == sorted(set(terms)) and all(t in DB for t in terms)
    assert not set(terms) & (ALL_NSE_CATEGORIES | {"all"})    # never a raw category
    non_curated = set(terms) - set(_CATALOG)
    assert non_curated == {"http-sql-injection", "dns-brute", "http-default-accounts",
                           "smtp-strangeport", "amqp-info"}
    curated = set(terms) & set(_CATALOG)
    assert curated == {"http-title", "http-headers", "http-methods", "http-server-header",
                       "http-enum", "ssl-cert", "ssl-enum-ciphers",      # https service
                       "snmp-info", "ftp-anon"}                          # version / auth ticks
    for t in terms:
        assert not DB[t] & (CRASH_TIER_NSE_CATEGORIES | {"external", "broadcast"}), t


_SELECTIONS = [[c] for c in sorted(ALL_NSE_CATEGORIES)] + [
    sorted(ALL_NSE_CATEGORIES), sorted(DEFAULT_ON_NSE_CATEGORIES),
    ["safe", "external"], ["external", "intrusive", "malware"], ["external", "vuln"],
]
_SERVICES = [(21, "ftp"), (25, "smtp"), (53, "domain"), (80, "http"), (443, "https"),
             (445, "microsoft-ds"), (3306, "mysql")]


@pytest.mark.parametrize("triggered", [False, True], ids=["step", "triggered"])
@pytest.mark.parametrize("selection", _SELECTIONS, ids=lambda s: "+".join(s)[:40])
def test_external_runs_only_for_its_own_tick(tmp_path, nmap, kbs, selection, triggered):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=selection)      # gate open (the default)
    for port, name in _SERVICES:
        _svc(ctx, "10.0.0.5", port, name)
    NseEnum().run(_task(ctx, "10.0.0.5", 80) if triggered else ctx)
    for term in nmap.all_terms():
        assert term in DB, f"not an explicit script id: {term!r}"
    asked = {t for t in nmap.all_terms() if "external" in DB[t]}
    assert nmap.calls, "this selection has runnable scripts"      # the check is not vacuous
    if "external" not in selection:
        assert not asked, f"external script selected: {asked}"
    else:
        assert {"vulners", "dns-blacklist", "http-open-proxy"} <= asked
        assert ("http-proxy-brute" in asked) is ("brute" in selection)     # needs both ticks


def test_external_only_selection_without_the_gate_fails_closed(tmp_path, nmap, kbs, caplog):
    caplog.set_level(logging.INFO, logger="t.nse")
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=False), kbs=kbs,
                      nse_cats=["external"])
    for port in (80, 8080, 8000):
        _svc(ctx, "10.0.0.5", port, "http")
    for port in (80, 8080, 8000):                  # a triggered run: one task per service
        NseEnum().run(_task(ctx, "10.0.0.5", port))
    NseEnum().run(ctx)
    assert nmap.calls == []
    (f,) = _of(store, "skipped")                   # reported, against the RUN, and once
    assert f.severity == "info" and f.target == "10.0.0.0/24"
    assert "no permitted NSE script" in f.detail and "external" in f.detail
    assert len(store.findings()) == 1
    assert len([r for r in caplog.records if "skipped" in r.getMessage()]) == 1


def test_a_version_lookup_gets_its_own_call_with_version_detection(tmp_path, nmap, kbs):
    # vulners says nothing without -sV, which is slow: running out of time there must not
    # cost the host the results of the other scripts.
    def reply(args):
        said = {"vulners": "cpe:/a:x:y:1.0: CVE-2020-0001 9.8", "fingerprint-strings": "noise"} \
            if "-sV" in args else {"http-title": "Hello"}
        return _xml(args[-1], {80: said, 8080: {}})
    nmap.default = reply
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "external"])
    _svc(ctx, "10.0.0.5", 80, "http")
    _svc(ctx, "10.0.0.5", 8080, "http")
    NseEnum().run(ctx)
    plain, lookup = [c for c in nmap.calls if "-sV" not in c], [c for c in nmap.calls if "-sV" in c]
    (call,) = lookup
    assert _terms(call) == ["vulners"] and _ports(call) == [80, 8080] and not _forced(call)
    assert plain and "vulners" not in [t for c in plain for t in _terms(c)]
    titles = [f.title for f in store.findings()]
    assert "NSE vulners on 10.0.0.5:80" in titles and "NSE http-title on 10.0.0.5:80" in titles
    assert not any("fingerprint-strings" in t for t in titles)     # started by -sV, not by us
    before = len(nmap.calls)
    NseEnum().run(ctx)
    assert len(nmap.calls) == before                               # offered once per run


def test_a_small_device_is_not_looked_up_on_the_internet(tmp_path, nmap, kbs, monkeypatch):
    monkeypatch.setattr(NseEnum, "_known", lambda self, ctx, hosts: (set(), {"10.0.0.5"}))
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "external"])
    _svc(ctx, "10.0.0.5", 80, "http")
    NseEnum().run(ctx)
    assert nmap.calls and not any("external" in DB[t] for t in nmap.all_terms())
    assert not any("-sV" in c for c in nmap.calls)


def test_nothing_selected_runs_nothing(tmp_path, nmap, kbs):
    # Every category unticked is a choice, not a missing one: the default set is only for a
    # run that says nothing about it.
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=[])
    _svc(ctx, "10.0.0.5", 80, "http")
    why = "no NSE script category is selected for this run"
    assert NseEnum().is_available(ctx) == (False, why)
    NseEnum().run(_task(ctx, "10.0.0.5", 80))
    NseEnum().run(ctx)
    assert nmap.calls == [] and [f.detail for f in store.findings()] == [f"skipped: {why}"]
    ctx.enrichment = None
    assert NseEnum().is_available(ctx)[0]
    NseEnum().run(ctx)
    assert [_terms(c) for c in nmap.calls] == [sorted(_HTTP)]


def test_curated_script_tagged_external_or_crash_tier_is_dropped(tmp_path, nmap, kbs, monkeypatch):
    # Should a script of the curated catalog ever be (re)categorised by nmap as
    # external / crash tier, naming it outright must not get it past the policy.
    db = _database({"ssl-cert": "default discovery external safe",
                    "http-title": "default dos safe"})
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(db))
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 443, "https")
    NseEnum().run(ctx)
    terms = _terms(nmap.calls[0])
    assert "ssl-cert" not in terms and "http-title" not in terms
    assert terms == ["http-headers", "http-methods", "http-server-header", "ssl-enum-ciphers"]


@pytest.mark.parametrize("tick, never", [("intrusive", {"external", "broadcast"}),
                                         ("broadcast", {"external"})])
def test_a_faulty_resolver_cannot_leak_forbidden_or_crash_scripts(tmp_path, nmap, kbs, monkeypatch,
                                                                  tick, never):
    # Defence in depth: the module re-checks the resolved list itself.
    monkeypatch.setattr(ne, "resolve_scripts", lambda *a, **k: sorted(DB) + ["not-in-db", "all"])
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", tick])
    _svc(ctx, "10.0.0.5", 80, "http")
    NseEnum().run(ctx)
    terms = _terms(nmap.calls[0])
    assert any(tick in DB[t] for t in terms) and all(t in DB for t in terms)
    for t in terms:
        assert not DB[t] & (CRASH_TIER_NSE_CATEGORIES | never), t


def test_crash_tier_is_not_implied_by_another_category(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["intrusive", "vuln", "malware", "auth"])
    _svc(ctx, "10.0.0.5", 80, "http")
    NseEnum().run(ctx)
    terms = set(_terms(nmap.calls[0]))
    assert {"dns-brute", "http-sql-injection", "http-default-accounts"} <= terms
    assert not terms & set(_CRASH), terms & set(_CRASH)
    assert "broadcast-avahi-dos" not in terms


def test_crash_tier_runs_only_for_the_category_the_operator_ticked(tmp_path, nmap, kbs):
    def terms_for(cats, sub):
        ctx, _ = _ctx(tmp_path / sub, kbs=kbs, nse_cats=cats)
        _svc(ctx, "10.0.0.5", 80, "http")
        NseEnum().run(ctx)
        return set(_terms(nmap.calls[-1]))

    for sub in ("a", "b", "c"):
        (tmp_path / sub).mkdir()
    dos = terms_for(["safe", "dos"], "a")
    assert {"http-slowloris", "smb-flood"} <= dos
    assert "smb-vuln-ms08-067" not in dos          # also `exploit`, which nobody ticked
    assert "ftp-brute" not in dos and "dns-fuzz" not in dos and "http-shellshock" not in dos
    both = terms_for(["safe", "dos", "exploit"], "b")
    assert {"http-slowloris", "smb-flood", "smb-vuln-ms08-067", "http-shellshock",
            "ftp-vsftpd-backdoor"} <= both
    assert "ftp-brute" not in both and "dns-fuzz" not in both and "dicom-brute" not in both
    brute = terms_for(["safe", "brute"], "c")
    assert {"ftp-brute", "dicom-brute"} <= brute
    assert "http-proxy-brute" not in brute         # brute, but also external, which nobody ticked
    assert not brute & {"http-slowloris", "dns-fuzz", "http-shellshock"}


@pytest.mark.parametrize("how", ["authorized_lab", "env"])
def test_crash_tier_and_gated_categories_need_the_gate(tmp_path, nmap, kbs, monkeypatch, how):
    cfg = _cfg(tmp_path)
    if how == "env":
        monkeypatch.setenv("SENTINEL_AUTHORIZED", "0")
    else:
        cfg.authorized_lab = False
    ctx, _ = _ctx(tmp_path, cfg, target="10.0.0.7", kbs=kbs,
                  trigger={"rule": "nse-enum-service", "port": 443,
                           "options": {"service": "https"}, "depth": 1},
                  nse_cats=["safe", "exploit", "dos", "intrusive", "auth"])
    NseEnum().run(ctx)
    # only the curated safe scripts for the service run — nothing gated, no token
    assert _terms(nmap.calls[0]) == _HTTP + _SSL


def test_intrusive_withheld_without_gate(tmp_path, nmap, kbs):
    nmap.default = _SMB_VULN_XML
    cfg = _cfg(tmp_path, authorized_lab=False)           # explicit opt-out closes the gate
    ctx, store = _ctx(tmp_path, cfg, target="10.0.0.9", kbs=kbs,
                      trigger={"rule": "nse-enum-service", "port": 445,
                               "options": {"service": "microsoft-ds"}, "depth": 1},
                      nse_cats=["safe", "default", "discovery", "vuln"])
    NseEnum().run(ctx)
    # the intrusive smb-vuln script must never be in the nmap command line
    assert _terms(nmap.calls[0]) == _SMB


def test_a_closed_gate_names_what_it_withheld_once(tmp_path, nmap, kbs):
    # "No MS17-010 in the report" must not read as "checked, and not there".
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=False), kbs=kbs,
                      nse_cats=["safe", "discovery", "vuln", "intrusive", "auth", "external"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    NseEnum().run(_task(ctx, "10.0.0.5", 22))            # nothing curated is withheld here
    (first,) = store.findings()
    assert (first.type, first.severity, first.target) == ("refused", "info", "10.0.0.0/24")
    assert first.detail.startswith("refused (not authorized)")
    assert first.detail.endswith(": auth, external, intrusive")
    NseEnum().run(_task(ctx, "10.0.0.9", 445))
    (check,) = store.findings()[1:]                      # only what is new
    assert (check.type, check.severity, check.target, check.title) == (
        "module_error", "info", "10.0.0.0/24", _NO_ANSWER)
    assert check.detail.startswith("smb-vuln-ms17-010 was not run: intrusive work is switched off")
    assert check.tags == ["nse", "refused"]
    _svc(ctx, "10.0.0.8", 445, "microsoft-ds")
    _svc(ctx, "10.0.0.8", 80, "http")
    NseEnum().run(ctx)                                   # and the step, later in the same run
    NseEnum().run(ctx)
    (web,) = store.findings()[2:]
    assert web.type == "refused" and web.detail.endswith("about what they check: http-enum")
    assert len(nmap.calls) == 3 and not {"smb-vuln-ms17-010", "http-enum"} & set(nmap.all_terms())


def test_an_open_gate_refuses_nothing(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=sorted(ALL_NSE_CATEGORIES))
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    NseEnum().run(ctx)
    assert nmap.calls and store.findings() == []


def test_a_step_whose_only_scripts_are_withheld_is_a_skip(tmp_path, nmap, kbs):
    # A skip, not a refusal beside a step that "ran": change detection would take the
    # latter for a completed check.
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=False), kbs=kbs,
                      nse_cats=["vuln"])
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    NseEnum().run(ctx)
    (f,) = store.findings()
    assert nmap.calls == [] and f.type == "skipped"
    assert f.detail.endswith("(not authorized: smb-vuln-ms17-010)")


def test_a_task_whose_only_script_is_withheld_names_the_check(tmp_path, nmap, kbs):
    # A follow-up makes no "skipped" note. Without this one the run would not say that
    # MS17-010 was due.
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=False), kbs=kbs,
                      nse_cats=["vuln"])
    _svc(ctx, "10.0.0.9", 445, "microsoft-ds")
    NseEnum().run(_task(ctx, "10.0.0.9", 445))
    (f,) = store.findings()
    assert nmap.calls == []
    assert (f.type, f.severity, f.target, f.title) == (
        "module_error", "info", "10.0.0.0/24", _NO_ANSWER)
    assert f.detail.startswith("smb-vuln-ms17-010 was not run: intrusive work is switched off")
    assert f.tags == ["nse", "refused"]


@pytest.mark.parametrize("gate", [False, True])
@pytest.mark.parametrize("tick", ["version", "malware", "broadcast"])
def test_a_non_gated_category_cannot_pull_in_a_gated_script(tmp_path, nmap, kbs, monkeypatch,
                                                            tick, gate):
    # nmap really ships an intrusive script in `version` (iec61850-mms), which is not
    # a gated category itself: with the gate closed the script must stay out.
    db = _database({"iec61850-mms": "discovery intrusive version",
                    "zz-version-auth": "auth version",
                    "zz-malware-intrusive": "intrusive malware",
                    "zz-bcast-intrusive": "broadcast intrusive"})
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(db))
    ctx, _ = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=gate), kbs=kbs, nse_cats=[tick])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    (call,) = nmap.calls
    gated = {t for t in _terms(call) if db[t] & {"intrusive", "auth"}}
    expected = {"version": {"iec61850-mms", "zz-version-auth"},
                "malware": {"zz-malware-intrusive"},
                "broadcast": {"zz-bcast-intrusive"}}[tick]
    assert gated == (expected if gate else set())
    assert set(_terms(call)) - gated                     # the harmless ones still run


def test_crash_tier_runs_with_gate_and_tick(tmp_path, nmap, kbs, monkeypatch):
    # A dangerous category the curated catalog has no script for still runs when
    # the operator ticked it and the gate is open — as explicit ids.
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    ctx, _ = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=True), target="10.0.0.7", kbs=kbs,
                  trigger={"rule": "nse-enum-service", "port": 443,
                           "options": {"service": "https"}, "depth": 1},
                  nse_cats=["safe", "exploit", "dos"])
    NseEnum().run(ctx)
    terms = _terms(nmap.calls[0])
    assert "exploit" not in terms and "dos" not in terms       # no raw category token
    assert set(terms) - set(_CATALOG) == {"http-slowloris", "smb-flood", "http-shellshock",
                                          "smb-vuln-ms08-067", "ftp-vsftpd-backdoor"}


def test_garbage_database_ids_never_reach_the_command_line(tmp_path, nmap, kbs, monkeypatch):
    # A corrupt / hostile script.db must not turn an "id" into selector syntax
    # (`all` selects everything, `+x` forces a script, a path loads a directory …).
    evil = ["all", "x,all", "+http-title", "dns brute", "../scripts", "/etc", ".", "dos",
            "not", "a or b", "(all)", "http-*", "ünï-code", "", "x" * 200, "ok;id", "tab\tid"]
    db = _database({sid: "intrusive safe" for sid in evil})
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(db))
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "intrusive"])
    _svc(ctx, "10.0.0.5", 80, "http")
    NseEnum().run(ctx)
    selector = _opt(nmap.calls[0], "--script")
    assert re.fullmatch(r"[A-Za-z0-9_.\-]+(,[A-Za-z0-9_.\-]+)*", selector), selector
    terms = selector.split(",")
    assert not set(terms) & set(evil) and "dns-brute" in terms and "all" not in terms


@pytest.mark.parametrize("with_db", [True, False], ids=["db", "no-db"])
def test_a_hostile_catalog_entry_never_reaches_the_command_line(tmp_path, nmap, kbs,
                                                               monkeypatch, with_db):
    # The curated ids are named outright; whatever the catalog hands over, only a
    # plain script id may pass (with a database: only one the database knows).
    monkeypatch.setattr(ne, "select_scripts", lambda *a, **k: [
        "all", "ssh-hostkey", "x,y", "+forced", "http-*", "external", "a b", "", "not"])
    if not with_db:
        monkeypatch.setattr(ne, "script_db", lambda *a, **k: {})
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    assert [_terms(c) for c in nmap.calls] == [["ssh-hostkey"]]


def test_unreadable_database_is_treated_as_no_database(tmp_path, nmap, kbs, monkeypatch):
    def boom(*a, **k):
        raise OSError("script.db unreadable")
    monkeypatch.setattr(ne, "script_db", boom)
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    assert _terms(nmap.calls[0]) == _SSH and not _of(store, "module_error")


# --------------------------- FAIL CLOSED ------------------------------------
def test_only_gated_categories_with_gate_closed_fails_closed(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=False), kbs=kbs,
                      nse_cats=["intrusive", "exploit", "auth"])
    _svc(ctx, "10.0.0.5", 80, "http")
    NseEnum().run(ctx)
    assert nmap.calls == []
    (f,) = _of(store, "skipped")
    assert "no permitted NSE script" in f.detail
    assert "not allowed to run: auth, exploit, intrusive" in f.detail


def test_selection_that_resolves_to_nothing_fails_closed(tmp_path, nmap, kbs, monkeypatch):
    # `malware` is permitted, but this database has no runnable malware script.
    db = {k: v for k, v in DB.items() if "malware" not in v or "external" in v}
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(db))
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["malware"])
    _svc(ctx, "10.0.0.5", 25, "smtp")
    NseEnum().run(ctx)
    assert nmap.calls == [] and len(_of(store, "skipped")) == 1


def test_curated_scripts_missing_from_the_database_fail_closed(tmp_path, nmap, kbs, monkeypatch):
    # nmap would abort on a script it does not have; and with nothing left for a
    # service there is no call at all — never a bare / default selection.
    db = {k: v for k, v in DB.items() if not k.startswith(("ssh", "http-"))}
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(db))
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.6", 443, "https")
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.6"]                       # only the ssl scripts exist
    assert _terms(nmap.calls[0]) == _SSL
    (f,) = _of(store, "skipped")
    assert "script database" in f.detail and f.target == "10.0.0.0/24"


def test_unmapped_service_is_a_noop(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 70, "gopher")
    NseEnum().run(_task(ctx, "10.0.0.5", 70))                 # triggered: silent
    assert nmap.calls == [] and store.findings() == []
    NseEnum().run(ctx)                                        # step: says why it did nothing
    assert nmap.calls == []
    (f,) = store.findings()
    assert f.type == "skipped" and "no NSE script applies" in f.detail


def test_empty_selection_never_reaches_nmap(tmp_path, nmap, kbs):
    # The last line of defence: no selector, no call (never `--script ""`, never
    # a term nmap would read as "everything").
    assert ne._selector([]) == ""
    assert ne._selector(["all", "+x", "a,b", "", "http-*", "(x) or all", "intrusive",
                         "(all) and not (external)", "not external",
                         "(intrusive) and not (brute)",                 # external not excluded
                         "(external) and not (external)",
                         "(intrusive or external) and not (brute)"]) == ""
    ok = "(intrusive) and not (brute or external)"
    assert ne._selector(["zz", ok, "aa", ok, "aa"]) == ok + ",aa,zz"     # shape + order + dedup
    ctx, store = _ctx(tmp_path, kbs=kbs)
    mod = NseEnum()
    assert mod._scan(ctx, "10.0.0.5", [80], [], {}) == 0
    assert mod._scan(ctx, "10.0.0.5", [80], ["all", "intrusive", ""], {}) == 0
    assert nmap.calls == [] and store.findings() == []
    assert mod._scan(ctx, "10.0.0.5", [80], ["all", "http-title"], {}) == 0   # sanity: a
    assert [_terms(c) for c in nmap.calls] == [["http-title"]]                # real id does run


# --------------------------- which services get which scripts ----------------
def test_a_web_server_on_an_unusual_port_gets_its_scripts(tmp_path, nmap, kbs):
    # nmap starts http-title on 80 and 8080, not on 3000. Forced, a script runs on EVERY port
    # of its call, so web, SSH and the ports that need no force are kept apart.
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    for port, name in [(80, "http"), (3000, "http"), (8123, "http"), (2222, "ssh"), (22, "ssh")]:
        _svc(ctx, "10.0.0.5", port, name)
    NseEnum().run(ctx)
    assert [(_forced(c), _ports(c), _terms(c)) for c in nmap.calls] == [
        (False, [22, 80], _HTTP + _SSH), (True, [2222], _SSH), (True, [3000, 8123], _HTTP)]
    assert _opt(nmap.calls[1], "--script") == "+ssh-hostkey,+ssh2-enum-algos"


def test_only_a_services_own_scripts_are_forced(tmp_path, nmap, kbs):
    # "intrusive" selects http-enum for every service, but only the web server is its kind;
    # and a script outside the catalog is never forced, whatever the port.
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["discovery", "intrusive"])
    _svc(ctx, "10.0.0.5", 21, "ftp")
    _svc(ctx, "10.0.0.5", 3000, "http")
    NseEnum().run(ctx)
    plain, forced = nmap.calls
    assert _ports(plain) == [21, 3000] and "http-enum" in _terms(plain)
    assert "http-sql-injection" in _terms(plain) and not _forced(plain)
    assert (_ports(forced), _terms(forced)) == (
        [3000], ["http-enum", "http-headers", "http-server-header", "http-title"])


def test_a_forced_call_costs_no_budget_and_carries_no_run_level_script(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, nse_max_targets=2), kbs=kbs,
                      nse_cats=["safe", "malware", "broadcast"])
    _svc(ctx, "10.0.0.5", 3000, "http")
    _svc(ctx, "10.0.0.6", 22, "ssh")
    _svc(ctx, "10.0.0.7", 22, "ssh")
    NseEnum().run(ctx)
    # (malware selects a script that nmap may start on 3000 by itself: the plain call)
    assert [(c[-1], _forced(c)) for c in nmap.calls] == [
        ("10.0.0.5", False), ("10.0.0.5", True), ("10.0.0.6", False)]
    assert ["broadcast-ping" in _terms(c) for c in nmap.calls] == [True, False, False]
    (cut,) = _of(store, "module_error")
    assert cut.title == "NSE enumeration budget reached" and cut.evidence == "10.0.0.7:22"


def test_run_level_scripts_get_a_call_of_their_own_when_all_others_are_forced(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "broadcast"])
    _svc(ctx, "10.0.0.5", 3000, "http")
    NseEnum().run(ctx)
    forced, own = nmap.calls
    assert (_forced(forced), _terms(forced)) == (True, _HTTP)
    assert (_forced(own), _terms(own), _ports(own)) == (
        False, ["broadcast-ping", "broadcast-upnp-info"], [3000])


@pytest.mark.parametrize("script, port, forced", [
    ("http-title", 8080, False), ("http-title", 8123, True), ("ssh-hostkey", 22, False),
    ("ssh-hostkey", 2222, True), ("ftp-anon", 990, False), ("ftp-anon", 2121, True),
    ("mysql-info", 3307, True), ("rdp-ntlm-info", 3390, True),
    # these ask the port, or go to fixed ports whatever they are told
    ("ssl-cert", 10443, False), ("smb-os-discovery", 4445, False), ("ms-sql-info", 1500, False),
    ("zz-not-in-the-catalog", 8123, False), ("http-title", None, True),
])
def test_what_has_to_be_forced(script, port, forced):
    assert must_be_forced(script, port) is forced


def test_a_service_known_to_speak_tls_gets_the_tls_scripts(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "discovery"])
    store.add_asset(ip="10.0.0.5", ports=[
        {"port": 80, "proto": "tcp", "service": "http"},
        {"port": 9000, "proto": "tcp", "service": "http", "tunnel": "ssl"}])
    _svc(ctx, "10.0.0.5", 80, "http")
    _svc(ctx, "10.0.0.5", 9000, "http")
    NseEnum().run(ctx)
    asked = {(p, t) for c in nmap.calls for p in _ports(c) for t in _terms(c)}
    assert {t for p, t in asked if p == 9000} >= {"ssl-cert", "ssl-enum-ciphers", "http-title"}
    (alone,) = _ctx(tmp_path, kbs=kbs)[:1]                          # nothing known about TLS
    _svc(alone, "10.0.0.6", 9000, "http")
    NseEnum().run(alone)
    assert not {"ssl-cert"} & {t for c in nmap.for_host("10.0.0.6") for t in _terms(c)}


@pytest.mark.parametrize("how", ["step", "batched", "trigger"])
def test_a_udp_service_is_not_asked_over_tcp(tmp_path, nmap, kbs, how):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 161, "snmp", proto="udp")
    _svc(ctx, "10.0.0.5", 53, "domain", proto="udp")
    _svc(ctx, "10.0.0.5", 53, "domain", proto="tcp")
    _svc(ctx, "10.0.0.5", 22, "ssh", proto="tcp")
    NseEnum().run(ctx if how == "step" else _task(ctx, "10.0.0.5", 22 if how == "batched" else 161))
    (call,) = nmap.calls
    assert _ports(call) == [22, 53] and "snmp-info" not in _terms(call)
    assert not store.findings()


# --------------------------- small devices ----------------------------------
def _small(store, ip="10.0.0.7", ports=((80, "http"),)):
    """A light switch, as recon records it."""
    store.add_asset(ip=ip, vendor="Espressif Inc.",
                    ports=[{"port": p, "proto": "tcp", "service": s} for p, s in ports])


def test_a_small_device_gets_the_light_scripts_only(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default", "discovery", "intrusive"])
    _small(store)
    _svc(ctx, "10.0.0.7", 80, "http")
    _svc(ctx, "10.0.0.8", 80, "http")
    NseEnum().run(ctx)
    (small,), (other,) = nmap.for_host("10.0.0.7"), nmap.for_host("10.0.0.8")
    assert _terms(small) == _HTTP                        # no http-enum, nothing by category
    assert {"http-enum", "http-sql-injection", *_HTTP} <= set(_terms(other))
    (note,) = store.findings()
    assert (note.type, note.severity, note.target) == ("module_status", "info", "10.0.0.0/24")
    assert note.title == "Only light NSE scripts ran on 1 small device(s)"
    assert note.evidence == "10.0.0.7:80" and note.tags == ["nse", "skipped", "small-devices"]


def test_the_note_on_small_devices_is_one_for_the_run(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "discovery"])
    for ip in ("10.0.0.7", "10.0.0.8"):
        _small(store, ip, ((80, "http"), (6053, "esphome")))
        _svc(ctx, ip, 80, "http")
        NseEnum().run(_task(ctx, ip, 80))
    NseEnum().run(ctx)
    (note,) = store.findings()
    assert note.title == "Only light NSE scripts ran on 2 small device(s)"
    assert note.evidence == "10.0.0.7:80, 10.0.0.8:80" and len(nmap.calls) == 2


def test_nothing_is_said_about_a_small_device_that_misses_nothing(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])      # nothing heavier
    _small(store)
    _svc(ctx, "10.0.0.7", 80, "http")
    NseEnum().run(ctx)
    assert _terms(nmap.calls[0]) == _HTTP and store.findings() == []


def test_the_owner_can_have_small_devices_checked_in_full(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, nmap_full_sweep_small_devices=True), kbs=kbs,
                      nse_cats=["safe", "discovery", "intrusive"])
    _small(store)
    _svc(ctx, "10.0.0.7", 80, "http")
    NseEnum().run(ctx)
    assert {"http-enum", "http-sql-injection"} <= set(_terms(nmap.calls[0]))
    assert store.findings() == []


# --------------------------- BOUNDS -----------------------------------------
def test_every_call_is_bounded_three_ways(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    (call,) = nmap.calls
    assert _opt(call, "--script-timeout") == "60s"            # Config.nmap_script_timeout
    assert _opt(call, "--host-timeout") == "120s"             # Config.nse_timeout_seconds
    assert nmap.walls == [210]                                # the subprocess backstop
    # Silent about a clean host, a vulnerability script could not be told from one that
    # nmap stopped at --script-timeout. So the verdicts are always asked for.
    assert call == ["nmap", "-Pn", "-oX", "-", "--script", "ssh-hostkey,ssh2-enum-algos",
                    "--script-args", "vulns.showall", "--script-timeout", "60s",
                    "--host-timeout", "120s", "-p", "22", "10.0.0.5"]


def test_a_host_the_run_holds_is_reached_through_the_held_address(tmp_path, nmap, kbs):
    """A privileged nmap otherwise asks for it by broadcast, which Wi-Fi loses most."""
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    ctx.hold = SimpleNamespace(mac={"10.0.0.5": "02:00:00:00:00:05"}.get)
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.6", 22, "ssh")
    NseEnum().run(ctx)
    assert {c[-1]: "--send-ip" in c for c in nmap.calls} == {"10.0.0.5": True, "10.0.0.6": False}


def test_host_budget_grows_with_the_batch_but_is_capped(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    for port in (80, 8080, 8000):
        _svc(ctx, "10.0.0.5", port, "http")
    for port in (80, 631, 3872, 5800, 7080, 8000, 8080, 8088, 8180):
        _svc(ctx, "10.0.0.6", port, "http")
    NseEnum().run(ctx)
    three, nine = nmap.calls
    assert (_secs(three, "--host-timeout"), _secs(nine, "--host-timeout")) == (360, 480)
    assert _secs(three, "--script-timeout") == _secs(nine, "--script-timeout") == 60
    assert nmap.walls == [450, 570]


@pytest.mark.parametrize("knobs, expect", [
    ({"nse_timeout_seconds": 40}, (20, 40, 90)),            # script limit <= half the host budget
    ({"nmap_script_timeout": 15}, (15, 120, 165)),
    ({"nmap_script_timeout": 0}, (60, 120, 210)),           # "none" -> still bounded
    ({"nmap_script_timeout": 9999}, (60, 120, 210)),
    ({"nse_timeout_seconds": 0, "nmap_script_timeout": -5}, (60, 120, 210)),
    ({"nse_timeout_seconds": "garbage", "nmap_script_timeout": None}, (60, 120, 210)),
    ({"nse_timeout_seconds": 1}, (2, 5, 37)),               # floor
    ({"nse_timeout_seconds": 10 ** 9}, (60, 3600, 3690)),   # ceiling
])
def test_timeout_knobs_always_yield_finite_positive_bounds(tmp_path, nmap, kbs, knobs, expect):
    ctx, _ = _ctx(tmp_path, _cfg(tmp_path, **knobs), kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    (call,) = nmap.calls
    assert (_secs(call, "--script-timeout"), _secs(call, "--host-timeout"),
            nmap.walls[0]) == expect


def test_knob_reader_and_validators():
    cfg = SimpleNamespace(a=7, zero=0, neg=-3, none=None, text="12", junk="x", flag=True,
                          big=10 ** 12, lst=[1])
    read = ne._cfg_int
    assert [read(cfg, k, 50) for k in ("a", "zero", "neg", "none", "text", "junk", "lst",
                                       "missing")] == [7, 50, 50, 50, 12, 50, 50, 50]
    assert read(cfg, "big", 50, hi=900) == 900 and read(cfg, "a", 50, lo=20) == 20
    assert read(cfg, "flag", 50) == 1                       # bool counts as its int value
    # a host budget for no / nonsense ports is still one finite budget
    assert ne._timeouts(cfg, 0) == ne._timeouts(cfg, None) == ne._timeouts(cfg, 1) == (60, 120, 210)
    good = ["10.0.0.5", "2001:db8::5", "fe80::1%eth0", "printer.lab.test", "a-b.example",
            "nas", "3com", "10-0-0-5.lab", "host1.lab2", "0xbeef.lab"]
    bad = ["", None, "-h", "--script=all", "10.0.0.5 ", "a b", "a,b", "10.0.0.0/24", "http://x",
           "x" * 300, "-10.0.0.5", "a..b", "host_name!", "10.0.0.5;id",
           # nmap would expand these to many hosts ...
           "10.0.0.1-254", "10.0.0-255.1", "1-2.1-2.1-2.1-2", "10.0.0.*", "10.0.0.1,2", "10.0.0.-",
           # ... and the resolver would read these as an address (0.0.0.0, 10.0.0.5, ...)
           "0", "10.1", "167772165", "010.0.0.5", "10.0.0.256", "0x0a000005", "0x0a.0.0.0x5",
           "10.0.0.5."]
    assert [ne._safe_host(h) for h in good] == [True] * len(good)
    assert [ne._safe_host(h) for h in bad] == [False] * len(bad)
    assert [ne._port_num(p) for p in (1, 65535, "443", " 22 ", 8080.0)] == [1, 65535, 443, 22, 8080]
    assert [ne._port_num(p) for p in (None, "", 0, -1, 65536, True, False, "x", "1-2", 80.5,
                                      [80], "0x50")] == [None] * 12
    assert [ne._safe_id(s) for s in ("http-title", "smb2-security-mode", "a.b_c")] == [True] * 3
    assert [ne._safe_id(s) for s in ("", None, "all", "ALL", "dos", "Not", "+x", "a,b", "a b",
                                     "http-*", "-x", ".", "../x", "a/b", "é", "x" * 129)] \
        == [False] * 16


def test_exec_runs_an_argv_list_under_a_timeout_and_never_raises(monkeypatch):
    seen = {}

    def fake_run(args, **kw):
        seen["args"], seen["kw"] = args, kw
        return SimpleNamespace(returncode=0, stdout="<nmaprun/>", stderr="w" * 1000)

    monkeypatch.setattr(ne.subprocess, "run", fake_run)
    argv = ["nmap", "-Pn", "--script", "(a or b) and not (external)", "10.0.0.5"]
    rc, out, err = _REAL_EXEC(argv, timeout=77)
    assert (rc, out) == (0, "<nmaprun/>") and len(err) == 300      # stderr tail only
    assert seen["args"] is argv and isinstance(seen["args"], list)  # never a command string
    assert seen["kw"]["timeout"] == 77 and seen["kw"].get("shell", False) is False
    assert seen["kw"]["stdin"] is subprocess.DEVNULL and seen["kw"]["check"] is False

    def hang(args, **kw):
        raise subprocess.TimeoutExpired(args, kw["timeout"])
    monkeypatch.setattr(ne.subprocess, "run", hang)
    assert _REAL_EXEC(argv, timeout=3)[:2] == (124, "")

    for exc in (FileNotFoundError("nmap"), OSError(7, "Argument list too long"),
                ValueError("embedded null byte"), UnicodeDecodeError("utf-8", b"", 0, 1, "x")):
        def fail(args, _exc=exc, **kw):
            raise _exc
        monkeypatch.setattr(ne.subprocess, "run", fail)
        rc, out, err = _REAL_EXEC(argv, timeout=3)
        assert (rc, out) == (127, "") and err

    monkeypatch.setattr(ne.subprocess, "run",
                        lambda a, **k: SimpleNamespace(returncode=1, stdout=None, stderr=None))
    assert _REAL_EXEC(argv, timeout=3) == (1, "", "")


def test_a_hung_nmap_is_reported_not_silently_empty(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    nmap.reply["10.0.0.5"] = (124, "", "no result within 210s")
    NseEnum().run(ctx)
    (f,) = store.findings()
    assert (f.type, f.severity, f.target, f.title) == (
        "module_error", "info", "10.0.0.5", "NSE enumeration incomplete")
    assert "210s" in f.detail and "10.0.0.5" in f.detail and "port(s) 22 " in f.detail
    assert f.tags == ["nse", "timeout"]


def test_host_timeout_inside_nmap_is_reported(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", timedout=True)
    NseEnum().run(ctx)
    (f,) = store.findings()
    assert (f.type, f.severity, f.target, f.title) == (
        "module_error", "info", "10.0.0.5", "NSE enumeration incomplete")
    assert "--host-timeout" in f.detail and "120s" in f.detail and f.tags == ["nse", "timeout"]
    assert "host_timeout=120s" in f.evidence and "script_timeout=60s" in f.evidence


# --------------------------- EFFICIENCY: batching ---------------------------
def test_step_runs_one_nmap_per_host_not_per_port(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    for port, name in ((443, "https"), (22, "ssh"), (80, "http")):
        _svc(ctx, "10.0.0.5", port, name)
    for port, name in ((445, "microsoft-ds"), (139, "netbios-ssn")):
        _svc(ctx, "10.0.0.6", port, name)
    _svc(ctx, "10.0.0.7", 21, "ftp")
    _svc(ctx, "10.0.0.7", 70, "gopher")                 # nothing maps to it
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {22: {"ssh-hostkey": "2048 aa (RSA)"},
                                               80: {"http-title": "Home"},
                                               443: {"ssl-cert": "CN=a.test"}})
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]     # 7 services, 3 processes
    a, b, c = nmap.calls
    assert _ports(a) == [22, 80, 443] and _terms(a) == sorted(_HTTP + _SSH + _SSL)
    assert _ports(b) == [139, 445] and _terms(b) == _SMB
    assert _ports(c) == [21] and _terms(c) == _FTP                  # 70 is not scanned
    assert {f.title for f in _of(store, "nse_info")} == {
        "NSE ssh-hostkey on 10.0.0.5:22", "NSE http-title on 10.0.0.5:80",
        "NSE ssl-cert on 10.0.0.5:443"}


def test_first_triggered_task_covers_the_whole_host(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    for port, name in ((22, "ssh"), (80, "http"), (443, "https")):
        _svc(ctx, "10.0.0.5", port, name)
    _svc(ctx, "10.0.0.6", 22, "ssh")
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {22: {"ssh-hostkey": "k"}, 80: {"http-title": "t"},
                                               443: {"ssl-cert": "c"}})
    # the orchestrator fires one task per service fact
    for host, port in (("10.0.0.5", 22), ("10.0.0.5", 80), ("10.0.0.5", 443), ("10.0.0.6", 22)):
        NseEnum().run(_task(ctx, host, port))
    assert nmap.hosts() == ["10.0.0.5", "10.0.0.6"]                 # 4 tasks, 2 processes
    assert _ports(nmap.calls[0]) == [22, 80, 443]
    assert _terms(nmap.calls[0]) == sorted(_HTTP + _SSH + _SSL)
    assert _ports(nmap.calls[1]) == [22]                            # never another host's ports
    assert len(_of(store, "nse_info")) == 3


def test_step_after_triggers_does_not_repeat_work(tmp_path, nmap, kbs):
    # full_spectrum: the trigger chain runs first, then red.nse_enum is a step too.
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.5", 80, "http")
    _svc(ctx, "10.0.0.6", 21, "ftp")
    NseEnum().run(_task(ctx, "10.0.0.5", 22))
    NseEnum().run(ctx)
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.5", "10.0.0.6"]


def test_later_discovery_runs_only_what_is_new(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.5", 8080)                         # unnamed: http by port number
    NseEnum().run(_task(ctx, "10.0.0.5", 22))
    assert _ports(nmap.calls[0]) == [22, 8080] and _terms(nmap.calls[0]) == sorted(_HTTP + _SSH)
    _svc(ctx, "10.0.0.5", 21, "ftp")                    # a port found later in the run
    NseEnum().run(_task(ctx, "10.0.0.5", 21))
    assert _ports(nmap.calls[1]) == [21] and _terms(nmap.calls[1]) == _FTP
    _svc(ctx, "10.0.0.5", 8080, "https")                # the name is refined: TLS on top
    NseEnum().run(_task(ctx, "10.0.0.5", 8080))
    assert _ports(nmap.calls[2]) == [8080] and _terms(nmap.calls[2]) == _SSL   # http already done
    NseEnum().run(_task(ctx, "10.0.0.5", 8080))
    assert len(nmap.calls) == 3


def test_duplicate_and_dual_protocol_facts_are_one_port(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 53, "domain", proto="tcp")
    _svc(ctx, "10.0.0.5", 53, "domain", proto="udp")
    _svc(ctx, "10.0.0.5", "53", "domain", proto="sctp")     # a string port, same number
    _svc(ctx, "10.0.0.5", 53, "domain", proto="tcp")        # the same fact again
    NseEnum().run(ctx)
    (call,) = nmap.calls
    assert _ports(call) == [53] and _terms(call) == ["dns-nsid", "dns-recursion"]


def test_host_with_very_many_ports_is_split_into_bounded_calls(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    for port in range(8000, 8070):
        _svc(ctx, "10.0.0.5", port, "http")
    NseEnum().run(ctx)
    # (8000 is the one port of these on which nmap starts its web scripts by itself)
    assert [(_forced(c), len(_ports(c))) for c in nmap.calls] == [
        (False, 1), (True, 32), (True, 32), (True, 5)]
    assert sorted(p for c in nmap.calls for p in _ports(c)) == list(range(8000, 8070))
    for port in range(9000, 9032):
        _svc(ctx, "10.0.0.6", port, "ftp")
    _svc(ctx, "10.0.0.6", 9100, "ssh")
    NseEnum().run(ctx)
    ftp, ssh = nmap.for_host("10.0.0.6")                 # each with its own services' scripts
    assert _terms(ftp) == _FTP and (_ports(ssh), _terms(ssh)) == ([9100], _SSH)


def test_run_wide_service_budget_is_enforced_and_reported(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, nse_max_targets=3), kbs=kbs, nse_cats=["safe"])
    for host in ("10.0.0.5", "10.0.0.6", "10.0.0.7"):
        _svc(ctx, host, 80, "http")
        _svc(ctx, host, 8080, "http")
    NseEnum().run(ctx)
    assert [(c[-1], _ports(c)) for c in nmap.calls] == [("10.0.0.5", [80, 8080]),
                                                        ("10.0.0.6", [80])]
    (f,) = store.findings()
    assert (f.type, f.severity, f.target, f.title) == (
        "module_error", "info", "10.0.0.0/24", "NSE enumeration budget reached")
    assert f.detail.startswith("3 in-scope service(s) not enumerated")
    assert "nse_max_targets=3" in f.detail and f.tags == ["nse", "budget"]
    assert f.evidence == "10.0.0.6:8080, 10.0.0.7:80, 10.0.0.7:8080"      # by name
    # The budget is per RUN, not per call. A triggered task is about one host, so what
    # it had to leave out is recorded against that host, and once.
    for _ in range(2):
        NseEnum().run(_task(ctx, "10.0.0.7", 80))
        NseEnum().run(ctx)
    assert len(nmap.calls) == 2
    assert [(x.target, x.evidence) for x in store.findings()[1:]] == [
        ("10.0.0.7", "10.0.0.7:80, 10.0.0.7:8080")]
    _svc(ctx, "10.0.0.7", 443, "https")                 # found late, and left out as well
    NseEnum().run(_task(ctx, "10.0.0.7", 443))
    assert store.findings()[-1].evidence == "10.0.0.7:80, 10.0.0.7:443, 10.0.0.7:8080"


def test_a_long_list_of_left_out_services_is_shortened(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, nse_max_targets=1), target="2001:db8::/64",
                      kbs=kbs, nse_cats=["safe"])
    for port in range(8000, 8060):
        _svc(ctx, "2001:db8::5", port, "http")
    NseEnum().run(ctx)
    (f,) = store.findings()
    assert f.detail.startswith("59 in-scope service(s)")
    named = f.evidence.split(", ")
    assert named[0] == "[2001:db8::5]:8001" and len(named) == 41 and named[-1] == "..."


def test_budget_exactly_spent_is_not_reported_as_a_shortfall(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, nse_max_targets=2), kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 80, "http")
    _svc(ctx, "10.0.0.5", 8080, "http")
    NseEnum().run(ctx)
    assert len(nmap.calls) == 1 and store.findings() == []


def test_the_operators_stop_ends_the_work_between_two_hosts(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    for host in ("10.0.0.5", "10.0.0.6", "10.0.0.7"):
        _svc(ctx, host, 22, "ssh")
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {22: {"ssh-hostkey": "k"}})
    ctx.should_stop = lambda: len(nmap.calls) >= 1       # pressed while the first host runs
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.5"]                  # finished, its result kept
    done, cut = store.findings()
    assert done.type == "nse_info" and done.target == "10.0.0.5"
    assert (cut.type, cut.severity, cut.target, cut.title) == (
        "module_error", "info", "10.0.0.0/24", "NSE enumeration stopped")
    assert cut.detail.startswith("2 in-scope service(s) not enumerated: the run was stopped")
    assert cut.evidence == "10.0.0.6:22, 10.0.0.7:22" and cut.tags == ["nse", "stop"]


def test_nse_max_scripts_caps_the_curated_scripts_of_a_service(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, _cfg(tmp_path, nse_max_scripts=2), kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 80, "http")
    NseEnum().run(ctx)
    assert _terms(nmap.calls[0]) == _HTTP[:2]


# --------------------------- per-host error isolation -----------------------
def test_one_host_failing_never_costs_another_its_results(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    for host in ("10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"):
        _svc(ctx, host, 22, "ssh")
    nmap.reply["10.0.0.5"] = RuntimeError("nmap wrapper exploded")
    nmap.reply["10.0.0.6"] = (1, "", "NSE: failed to initialize the script engine:\n  bad rule")
    nmap.reply["10.0.0.7"] = (124, "")
    nmap.reply["10.0.0.8"] = _xml("10.0.0.8", {22: {"ssh-hostkey": "2048 aa (RSA)"}})
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"]
    errors = {f.target: f for f in _of(store, "module_error")}
    assert set(errors) == {"10.0.0.5", "10.0.0.6", "10.0.0.7"}
    assert errors["10.0.0.5"].detail == "nmap wrapper exploded"
    assert errors["10.0.0.5"].severity == "low" and errors["10.0.0.5"].tags == ["nse", "error"]
    assert errors["10.0.0.6"].detail == ("nmap exited with status 1: NSE: failed to "
                                         "initialize the script engine: bad rule")
    # a tool failure is reported, but it is not a weakness of the host: it must
    # not move the host's risk grade (info weighs 0, low weighs 1)
    assert errors["10.0.0.6"].severity == errors["10.0.0.7"].severity == "info"
    assert errors["10.0.0.7"].title == "NSE enumeration incomplete"
    assert [f.title for f in _of(store, "nse_info")] == ["NSE ssh-hostkey on 10.0.0.8:22"]


@pytest.mark.parametrize("output, why", [
    ("", "no parseable XML"),
    ("   \n", "no parseable XML"),
    ("Starting Nmap 7.95 ( https://nmap.org )", "no parseable XML"),
    ('<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>'
     '<ports><port protocol="tcp" portid="22"><script id="ssh-hostkey" outp', "no parseable XML"),
    ('<?xml version="1.0"?><nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats>'
     "</nmaprun>", "no record for the host"),
])
def test_unusable_nmap_output_is_an_error_not_a_clean_result(tmp_path, nmap, kbs, output, why):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.6", 22, "ssh")
    nmap.reply["10.0.0.5"] = output
    nmap.reply["10.0.0.6"] = _xml("10.0.0.6", {22: {"ssh-hostkey": "k"}})
    NseEnum().run(ctx)
    (err,) = _of(store, "module_error")
    assert err.target == "10.0.0.5" and why in err.detail
    assert [f.target for f in _of(store, "nse_info")] == ["10.0.0.6"]


def test_results_are_kept_when_nmap_exits_nonzero(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    nmap.reply["10.0.0.5"] = (2, _xml("10.0.0.5", {22: {"ssh-hostkey": "k"}}), "warning")
    NseEnum().run(ctx)
    assert len(_of(store, "nse_info")) == 1 and len(_of(store, "module_error")) == 1


def test_a_failed_host_is_attempted_once_per_run(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    for port in (22, 80, 443):
        _svc(ctx, "10.0.0.5", port)
    nmap.reply["10.0.0.5"] = (124, "")
    for port in (22, 80, 443):
        NseEnum().run(_task(ctx, "10.0.0.5", port))
    NseEnum().run(ctx)
    assert len(nmap.calls) == 1                          # not once per trigger for its ports
    assert len(_of(store, "module_error")) == 1


@pytest.mark.parametrize("reply", [None, 7, (), ("rc", "xml"), (0,), (0, None), (0, b"\xff\xfe"),
                                   (0, 12345), [0, "<nmaprun/>"]])
def test_run_never_raises_on_a_misbehaving_subprocess_layer(tmp_path, kbs, monkeypatch, reply):
    monkeypatch.setattr(ne, "_exec", lambda args, *, timeout: reply)
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)                                   # must not raise
    assert [f.type for f in store.findings()] == ["module_error"]
    assert store.findings()[0].target == "10.0.0.5"


def test_run_never_raises_when_the_run_state_is_broken(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")

    class BadKB:
        def get_facts(self, *a, **k):
            raise RuntimeError("kb locked")

        def add_fact(self, *a, **k):
            raise RuntimeError("kb locked")

    ctx.kb = BadKB()
    NseEnum().run(ctx)                                   # step: the KB read fails
    (f,) = store.findings()
    assert f.type == "module_error" and "kb locked" in f.detail
    nmap.default = _xml("10.0.0.5", {22: {"ssh-hostkey": "k"}})
    NseEnum().run(_task(ctx, "10.0.0.5", 22, "ssh"))     # triggered: degrades to the one port
    assert _ports(nmap.calls[0]) == [22] and len(_of(store, "nse_info")) == 1
    NseEnum().run(SimpleNamespace(config=None))          # not even a context
    for odd in ("not-a-dict", ["port", 22], 1):          # a trigger that is not a mapping
        NseEnum().run(SimpleNamespace(**{**vars(ctx), "target": "10.0.0.5", "trigger": odd}))
    NseEnum().run(_task(ctx, "", 22, "ssh"))             # a task with no target at all
    NseEnum().run(_task(ctx, None, 22, "ssh"))
    assert len(nmap.calls) == 1                          # none of those found work to do


# --------------------------- DB-less fallback -------------------------------
@pytest.fixture
def no_db(monkeypatch):
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: {})


def test_without_a_database_a_boolean_selector_applies_the_policy(tmp_path, nmap, kbs, no_db):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default", "intrusive", "auth"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    (call,) = nmap.calls
    expr = ("(auth or intrusive) and not "
            "(broadcast or brute or dos or exploit or external or fuzzer)")
    selector = expr + ",ssh-hostkey,ssh2-enum-algos"
    # ONE argv element, verbatim: spaces and parentheses intact, no quoting added
    assert call[call.index("--script") + 1] == selector and call.count(selector) == 1
    assert not any(q in selector for q in "\"'\\")
    assert len(call) == 15                               # the expression did not split


def test_without_a_database_crash_tier_still_needs_its_tick(tmp_path, nmap, kbs, no_db):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "intrusive", "dos", "exploit"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    assert _terms(nmap.calls[0])[0] == (
        "(dos or exploit or intrusive) and not (broadcast or brute or external or fuzzer)")


@pytest.mark.parametrize("tick,extra", [("version", "broadcast or "), ("broadcast", "")])
def test_without_a_database_a_closed_gate_excludes_gated_categories(tmp_path, nmap, kbs, no_db,
                                                                    tick, extra):
    ctx, _ = _ctx(tmp_path, _cfg(tmp_path, authorized_lab=False), kbs=kbs, nse_cats=[tick])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    assert _terms(nmap.calls[0]) == [f"({tick}) and not (auth or {extra}brute or dos or "
                                     "exploit or external or fuzzer or intrusive)"]


@pytest.mark.parametrize("cats", [["external"], ["external", "intrusive"]])
def test_without_a_database_external_is_always_excluded(tmp_path, nmap, kbs, no_db, cats):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=cats)
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    if cats == ["external"]:
        assert nmap.calls == [] and len(_of(store, "skipped")) == 1
    else:
        (term,) = _terms(nmap.calls[0])
        positive, negative = term.split(" and not ")
        assert "external" not in positive and "external" in negative


@pytest.mark.parametrize("broken", [
    "(intrusive)",                                              # no exclusion at all
    "(intrusive) and not (brute or dos or exploit or fuzzer)",  # forgot external
    "(intrusive) and not (broadcast or brute or dos or external or fuzzer)",   # forgot exploit
    "(intrusive or external) and not (broadcast or brute or dos or exploit or fuzzer)",
    "(all) and not (broadcast or brute or dos or exploit or external or fuzzer)",
    "intrusive", "all", "", None,
])
def test_a_selector_that_does_not_show_the_policy_is_refused(tmp_path, nmap, kbs, no_db,
                                                           monkeypatch, broken):
    monkeypatch.setattr(ne, "category_expression", lambda *a, **k: broken)
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "intrusive"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    assert _terms(nmap.calls[0]) == _SSH                 # curated only; the selector is dropped
    ctx2, store2 = _ctx(tmp_path, kbs=kbs, nse_cats=["intrusive"])
    _svc(ctx2, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx2)
    assert len(nmap.calls) == 1 and len(_of(store2, "skipped")) == 1     # fail closed


# --------------------------- long argument lists ----------------------------
def test_thousands_of_ids_stay_one_intact_argument(tmp_path, nmap, kbs, monkeypatch):
    big = {f"zz-check-{i:04d}": "intrusive" for i in range(4000)}
    db = _database(big)
    monkeypatch.setattr(ne, "script_db", lambda *a, **k: dict(db))
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["intrusive"])
    _svc(ctx, "10.0.0.5", 80, "http")
    NseEnum().run(ctx)
    (call,) = nmap.calls
    selector = _opt(call, "--script")
    assert len(call) == 15 and len(selector) > 50_000
    terms = selector.split(",")
    assert len(terms) == len(set(terms)) and set(big) <= set(terms)      # nothing lost
    assert set(terms) - set(big) == {"http-enum", "ssl-enum-ciphers", "http-sql-injection",
                                     "dns-brute", "http-default-accounts"}


def test_selection_too_large_for_one_argument_is_refused_not_truncated(tmp_path, nmap, kbs,
                                                                     monkeypatch):
    monkeypatch.setattr(ne, "_MAX_SELECTOR_CHARS", 20)
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "10.0.0.5", 22, "ssh")                     # 27 characters of script ids
    _svc(ctx, "10.0.0.6", 80, "http")
    NseEnum().run(ctx)
    assert nmap.calls == []
    errs = _of(store, "module_error")
    assert [e.target for e in errs] == ["10.0.0.5", "10.0.0.6"]
    assert "too large" in errs[0].detail and "not started" in errs[0].detail


# --------------------------- gates stay as strict ---------------------------
def test_standalone_scope_lock(tmp_path, nmap, kbs):
    nmap.default = None
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    # in-scope service -> probed; out-of-scope observed service -> never probed
    ctx.kb.add_fact("service", {"host": "10.0.0.7", "port": 443, "name": "https"},
                    source_module="blue.passive_intel")
    ctx.kb.add_fact("service", {"host": "192.0.2.8", "port": 443, "name": "https",
                                "in_scope": False}, source_module="blue.passive_intel")
    ctx.kb.add_fact("service", {"host": "10.0.1.7", "port": 443, "name": "https"},
                    source_module="blue.passive_intel")     # next subnet, no marker
    ctx.kb.add_fact("service", {"host": "198.51.100.9", "port": 22, "name": "ssh",
                                "in_scope": True}, source_module="blue.passive_intel")
    NseEnum().run(ctx)
    # the sensor-marked in-scope host is admitted exactly as before; nothing else
    assert sorted(nmap.hosts()) == ["10.0.0.7", "198.51.100.9"]


def test_triggered_batch_never_leaves_the_task_host(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.6", 22, "ssh")
    _svc(ctx, "10.0.0.50", 22, "ssh")                    # shares a prefix with the task host
    _svc(ctx, "192.0.2.8", 22, "ssh", in_scope=True)
    _svc(ctx, "10.0.0.6", 80, "http")
    kb = ctx.kb                                          # even a KB that ignores the filter
    ctx.kb = SimpleNamespace(get_facts=lambda kind, **_filter: kb.get_facts(kind),
                             add_fact=kb.add_fact)
    NseEnum().run(_task(ctx, "10.0.0.5", 22))
    assert nmap.hosts() == ["10.0.0.5"] and _ports(nmap.calls[0]) == [22]


def test_shipped_rule_fires_on_service():
    registry.discover()
    rules = load_rules(Config(root=REPO), set(registry.all_modules()),
                       path=REPO / "workflows" / "triggers.yaml")
    eng = TriggerEngine(rules)
    from core.kb import Fact, make_key
    attrs = {"host": "10.0.0.7", "port": 443, "name": "https", "in_scope": True}
    f = Fact(run_id="r", kind="service", key=make_key("service", attrs),
             attributes=attrs, source_module="blue.passive_intel", confidence=0.7)
    assert any(t.module == "red.nse_enum" and t.rule_id == "nse-enum-service"
               for t in eng.propose([f], 1))


def test_hostile_host_strings_never_become_nmap_options(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    hostile = ["-oN/tmp/owned", "--script=all", "10.0.0.9 --script all", "10.0.0.9\n-iL x",
               "http://10.0.0.9/", "10.0.0.0/24", "$(id)", "a;b",
               "10.0.0.1-254", "10.0.0-255.1", "167772169", "0x0a000009"]   # a range, a disguise
    for h in hostile:                                    # a sensor vouched for every one
        ctx.kb.add_fact("service", {"host": h, "port": 22, "name": "ssh", "in_scope": True},
                        source_module="blue.passive_intel")
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    assert nmap.hosts() == ["10.0.0.5"]
    for h in hostile:
        assert not any(h in arg for call in nmap.calls for arg in call)
        NseEnum().run(_task(ctx, h, 22, "ssh"))          # nor as a triggered task target
    assert nmap.hosts() == ["10.0.0.5"]


def test_unusable_ports_are_dropped_and_nmap_never_runs_without_ports(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "default"])
    for i, port in enumerate([None, "", "abc", 0, -1, 65536, 70000, True, "80; id", "22-80",
                              8080.5]):
        ctx.kb.add_fact("service", {"host": "10.0.0.5", "port": port, "name": "http",
                                    "proto": f"p{i}"}, source_module="red.recon_nmap")
    NseEnum().run(ctx)
    assert nmap.calls == []                              # not one usable port: no call
    _svc(ctx, "10.0.0.5", " 8080 ", "http")
    _svc(ctx, "10.0.0.5", 8088.0, "http")
    NseEnum().run(ctx)
    (call,) = nmap.calls
    assert _ports(call) == [8080, 8088]
    NseEnum().run(_task(ctx, "10.0.0.6", None, "http"))  # a port-less trigger: nothing to scan
    assert len(nmap.calls) == 1 and not _of(store, "module_error")


def test_ipv6_target_is_scanned_as_ipv6(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, target="2001:db8::/64", kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "2001:db8::5", 22, "ssh")
    NseEnum().run(ctx)
    (call,) = nmap.calls
    assert call[-1] == "2001:db8::5" and "-6" in call
    ctx4, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx4, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx4)
    assert "-6" not in nmap.calls[1]


@pytest.mark.parametrize("triggered", [False, True])
def test_disabled_or_missing_nmap_skips_cleanly(tmp_path, nmap, kbs, monkeypatch, triggered):
    ctx, store = _ctx(tmp_path, _cfg(tmp_path, nse_enum_enabled=False), kbs=kbs)
    _svc(ctx, "10.0.0.5", 22, "ssh")
    run_ctx = _task(ctx, "10.0.0.5", 22) if triggered else ctx
    NseEnum().run(run_ctx)
    ctx.config.nse_enum_enabled = True
    monkeypatch.setattr(ne, "which", lambda _p: None)
    NseEnum().run(run_ctx)
    assert nmap.calls == []
    details = [f.detail for f in _of(store, "skipped")]
    # a step explains itself; a triggered task stays silent (as before)
    assert details == ([] if triggered else ["skipped: nse_enum disabled (nse_enum_enabled=false)",
                                             "skipped: nmap not installed"])


def test_step_with_nothing_in_scope_says_so(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    _svc(ctx, "192.0.2.8", 22, "ssh")
    NseEnum().run(ctx)
    assert nmap.calls == []
    assert [f.detail for f in store.findings()] == ["skipped: no in-scope service to enumerate"]


# --------------------------- never enumerate ourselves / ephemeral ----------
def test_drop_target_appliance_own_ip(monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.0.0.99"})
    assert NseEnum()._drop_target("10.0.0.99", 443, "https") is True   # self -> drop
    assert NseEnum()._drop_target("10.0.0.7", 443, "https") is False   # peer -> keep


def test_drop_target_unnamed_ephemeral(monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: set())
    # unnamed ephemeral socket (the DNS-brute-against-ourselves noise) -> drop
    assert NseEnum()._drop_target("10.0.0.7", 44640, "") is True
    assert NseEnum()._drop_target("10.0.0.7", 38880, None) is True
    # a NAMED high port is a real service -> keep
    assert NseEnum()._drop_target("10.0.0.7", 32400, "plex") is False
    # an unnamed WELL-KNOWN port is kept (only ephemeral unnamed dropped)
    assert NseEnum()._drop_target("10.0.0.7", 445, "") is False


def test_targets_skips_self_and_ephemeral(tmp_path, monkeypatch, kbs):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.0.0.99"})
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    ctx.kb.add_fact("service", {"host": "10.0.0.99", "port": 53, "name": "domain"},
                    source_module="blue.passive_intel")     # our own IP
    ctx.kb.add_fact("service", {"host": "10.0.0.7", "port": 44640, "name": ""},
                    source_module="blue.passive_intel")     # unnamed ephemeral
    ctx.kb.add_fact("service", {"host": "10.0.0.7", "port": 443, "name": "https"},
                    source_module="blue.passive_intel")     # real service
    hosts = {(h, p) for h, p, _ in NseEnum()._targets(ctx)}
    assert ("10.0.0.7", 443) in hosts
    assert ("10.0.0.99", 53) not in hosts
    assert ("10.0.0.7", 44640) not in hosts


def test_the_appliance_is_never_enumerated_by_any_route(tmp_path, nmap, kbs, monkeypatch):
    monkeypatch.setattr("core.scope.local_ips", lambda: {"10.0.0.99"})
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=sorted(DEFAULT_ON_NSE_CATEGORIES))
    for port, name in ((22, "ssh"), (80, "http"), (8000, "http")):
        _svc(ctx, "10.0.0.99", port, name)
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)                                   # as a step
    NseEnum().run(_task(ctx, "10.0.0.99", 22, "ssh"))    # as a triggered task (+ its siblings)
    NseEnum().run(_task(ctx, "10.0.0.99", 80))
    assert nmap.hosts() == ["10.0.0.5"]
    assert not any("10.0.0.99" in arg for call in nmap.calls for arg in call)
    assert store.findings() == []


def test_unnamed_ephemeral_sibling_does_not_ride_along(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=sorted(DEFAULT_ON_NSE_CATEGORIES))
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.5", 44640)                         # a transient client socket
    _svc(ctx, "10.0.0.5", 32400, "plex")                 # named high port: a real service
    NseEnum().run(_task(ctx, "10.0.0.5", 22))
    NseEnum().run(_task(ctx, "10.0.0.5", 44640))
    assert len(nmap.calls) == 1 and _ports(nmap.calls[0]) == [22, 32400]


def test_own_addresses_are_looked_up_once_per_run_not_per_service(tmp_path, nmap, kbs,
                                                                  monkeypatch):
    lookups = []
    monkeypatch.setattr("core.scope.local_ips", lambda: lookups.append(1) or set())
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe"])
    for port in range(8000, 8040):
        _svc(ctx, "10.0.0.5", port, "http")
    NseEnum().run(ctx)
    assert len(lookups) == 1                             # was two `ip` processes per service


# --------------------------- run-level (broadcast) scripts ------------------
def test_broadcast_runs_once_per_run_and_its_output_is_reported(tmp_path, nmap, kbs):
    ctx, store = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "broadcast", "intrusive"])
    for host in ("10.0.0.5", "10.0.0.6", "10.0.0.7"):
        _svc(ctx, host, 22, "ssh")
    answer = "IP: 10.0.0.20  MAC: 02:00:00:aa:bb:01"
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {22: {"ssh-hostkey": "k"}},
                                  prescripts={"broadcast-ping": answer})
    NseEnum().run(ctx)
    NseEnum().run(_task(ctx, "10.0.0.8", 22, "ssh"))     # a later task of the same run
    with_bcast = [c[-1] for c in nmap.calls if "broadcast-ping" in _terms(c)]
    assert with_bcast == ["10.0.0.5"] and len(nmap.calls) == 4
    first = _terms(nmap.calls[0])
    assert {"broadcast-ping", "broadcast-upnp-info"} <= set(first)
    assert "broadcast-avahi-dos" not in nmap.all_terms()        # also `dos`: not ticked
    (f,) = [x for x in _of(store, "nse_info") if "prescan" in x.tags]
    assert (f.target, f.title) == ("10.0.0.0/24", "NSE broadcast-ping (network)")
    assert f.tags == ["nse", "broadcast-ping", "prescan"] and "02:00:00:aa:bb:01" in f.detail


def test_a_crash_tier_broadcast_script_never_runs_even_when_both_are_ticked(tmp_path, nmap, kbs):
    # broadcast-avahi-dos sends its probe to whoever answers a broadcast — in scope
    # or not. Nothing can scope-lock that, so ticking `dos` does not unlock it.
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=sorted(ALL_NSE_CATEGORIES))
    _svc(ctx, "10.0.0.5", 80, "http")
    NseEnum().run(ctx)
    terms = set(nmap.all_terms())
    assert {"broadcast-ping", "broadcast-upnp-info", "http-slowloris", "smb-flood"} <= terms
    assert "broadcast-avahi-dos" not in terms


def test_broadcast_is_not_implied_by_any_other_category(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs,
                  nse_cats=sorted(ALL_NSE_CATEGORIES - {"broadcast"}))
    _svc(ctx, "10.0.0.5", 22, "ssh")
    NseEnum().run(ctx)
    assert nmap.calls and not set(nmap.all_terms()) & set(_BROADCAST)


def test_broadcast_alone_rides_on_one_in_scope_service(tmp_path, nmap, kbs):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["broadcast"])
    _svc(ctx, "10.0.0.5", 8080, "http")
    _svc(ctx, "10.0.0.5", 80, "http")
    _svc(ctx, "10.0.0.6", 80, "http")
    NseEnum().run(ctx)
    NseEnum().run(ctx)
    (call,) = nmap.calls
    assert _terms(call) == ["broadcast-ping", "broadcast-upnp-info"]
    assert call[-1] == "10.0.0.5" and _ports(call) == [80]


def test_broadcast_without_a_database_is_its_own_selector(tmp_path, nmap, kbs, no_db):
    ctx, _ = _ctx(tmp_path, kbs=kbs, nse_cats=["safe", "broadcast", "intrusive"])
    _svc(ctx, "10.0.0.5", 22, "ssh")
    _svc(ctx, "10.0.0.6", 22, "ssh")
    NseEnum().run(ctx)
    per_host = "(intrusive) and not (broadcast or brute or dos or exploit or external or fuzzer)"
    run_level = "(broadcast) and not (brute or dos or exploit or external or fuzzer)"
    assert _terms(nmap.calls[0]) == [per_host, run_level] + _SSH
    assert _terms(nmap.calls[1]) == [per_host] + _SSH


# --------------------------- end to end: the real orchestrator --------------
# A synthetic producer stands in for recon; everything else is the real thing —
# run_workflow, the KB projection, the trigger engine with its guardrails, and the
# shipped `nse-enum-service` rule (on its own: the other shipped rules would start
# other active modules).
_SEED_SERVICES: list = []


class _Seed(Module):
    manifest = Manifest(name="red.seedsvc", category="red", title="Seed",
                        description="emits deterministic services (test double)")

    def is_available(self, ctx):
        return (True, "")

    def run(self, ctx):
        for ip, port, svc in _SEED_SERVICES:
            ctx.store.add_asset(ip=ip, alive=True, kind="host", open_ports=[port],
                                ports=[{"port": port, "proto": "tcp", "service": svc}])


def _nse_rule() -> dict:
    shipped = yaml.safe_load((REPO / "workflows" / "triggers.yaml").read_text(encoding="utf-8"))
    (rule,) = [r for r in shipped["rules"] if r["id"] == "nse-enum-service"]
    return rule


def _use_rule(root, **changes):
    (root / "workflows" / "triggers.yaml").write_text(
        yaml.safe_dump({"rules": [{**_nse_rule(), **changes}]}), encoding="utf-8")


@pytest.fixture
def engine(tmp_path):
    """A project root under tmp_path whose only trigger rule is the NSE one."""
    registry.discover()
    registry._REG[_Seed.manifest.name] = _Seed
    del _SEED_SERVICES[:]
    wf = tmp_path / "workflows"
    wf.mkdir()
    (wf / "workflows.yaml").write_text(
        "chain: {profile: deep, steps: [red.seedsvc]}\n"
        "chain_then_step: {profile: deep, steps: [red.seedsvc, red.nse_enum]}\n"
        "step_only: {profile: standard, steps: [red.seedsvc, red.nse_enum]}\n",
        encoding="utf-8")
    _use_rule(tmp_path)
    cfg = Config(root=tmp_path)
    cfg.min_free_disk_bytes = cfg.min_free_mem_bytes = 0     # the host's state decides nothing
    try:
        yield cfg
    finally:
        registry._REG.pop(_Seed.manifest.name, None)     # leave the registry pristine


def test_end_to_end_trigger_chain_runs_one_nmap_per_host(engine, nmap):
    _SEED_SERVICES.extend([
        ("10.0.0.5", 22, "ssh"), ("10.0.0.5", 80, "http"), ("10.0.0.5", 443, "https"),
        ("10.0.0.6", 445, "microsoft-ds"), ("10.0.0.6", 139, "netbios-ssn"),
        ("10.0.0.7", 70, "gopher"),                      # maps to no script
    ])
    nmap.reply["10.0.0.5"] = _xml("10.0.0.5", {22: {"ssh-hostkey": "2048 aa (RSA)"},
                                               443: {"ssl-cert": "CN=a.test"}})
    store = orchestrator.run_workflow("chain", "10.0.0.0/24", config=engine)
    # six service facts -> six triggered tasks -> TWO nmap processes
    assert sorted(nmap.hosts()) == ["10.0.0.5", "10.0.0.6"]
    by_host = {c[-1]: c for c in nmap.calls}
    assert _ports(by_host["10.0.0.5"]) == [22, 80, 443]
    assert _ports(by_host["10.0.0.6"]) == [139, 445]
    # deep profile = safe + default + discovery, gate open: the curated catalog only
    assert set(nmap.all_terms()) <= set(_CATALOG)
    assert "http-enum" in _terms(by_host["10.0.0.5"])    # intrusive curated: gate is open
    found = {f.title: f for f in _of(store, "nse_info")}
    assert set(found) == {"NSE ssh-hostkey on 10.0.0.5:22", "NSE ssl-cert on 10.0.0.5:443"}
    # the orchestrator's provenance stamp still lands on a batched sibling's result
    assert {"triggered", "rule:nse-enum-service"} <= set(found["NSE ssl-cert on 10.0.0.5:443"].tags)
    assert not _of(store, "module_error") and not _of(store, "skipped")


def test_end_to_end_one_task_per_host_reaches_every_service(engine, nmap):
    # One task enumerates its whole host, so the rule needs no more than one: as a batched
    # rule it does not spend its tasks on services that are already done.
    services = {(f"10.0.0.{h}", port) for h in range(1, 9)
                for port in (80, 443, 7080, 8000, 8080, 8088, 8180, 8443)}
    _SEED_SERVICES.extend((ip, port, "http") for ip, port in sorted(services))
    chain = orchestrator.run_workflow("chain", "10.0.0.0/24", config=engine).run.stats["chain"]
    assert {(c[-1], p) for c in nmap.calls for p in _ports(c)} == services
    assert (len(nmap.calls), chain["ran"], chain["not_run_total"]) == (8, 8, 0)


def test_end_to_end_step_after_the_chain_starts_no_second_nmap(engine, nmap):
    _SEED_SERVICES.extend([("10.0.0.5", 22, "ssh"), ("10.0.0.5", 80, "http"),
                           ("10.0.0.6", 21, "ftp")])
    store = orchestrator.run_workflow("chain_then_step", "10.0.0.0/24", config=engine)
    assert sorted(nmap.hosts()) == ["10.0.0.5", "10.0.0.6"]      # the step found it all done
    assert not _of(store, "skipped") and not _of(store, "module_error")


@pytest.mark.parametrize("target", ["10.0.0.0/28", "10.0.0.5-6"])
def test_end_to_end_step_alone_batches_and_respects_the_engine_scope(engine, nmap, target):
    # `standard` does not enable the nse trigger category: only the STEP runs.
    _SEED_SERVICES.extend([("10.0.0.5", 22, "ssh"), ("10.0.0.5", 80, "http"),
                           ("10.0.0.6", 21, "ftp"), ("10.0.0.20", 22, "ssh"),
                           ("192.0.2.8", 22, "ssh")])
    orchestrator.run_workflow("step_only", target, config=engine)
    assert sorted(nmap.hosts()) == ["10.0.0.5", "10.0.0.6"]
    assert _terms(nmap.calls[0]) == sorted(_HTTP + _SSH)         # default cats: safe + default


def _next_run(engine, workflow, first=None, **kw):
    """One run through the real orchestrator and the real change detection, `first` being
    the run before it. Returns the store and the saved findings grouped by type."""
    if first is not None:
        saved = json.loads(first.path.read_text(encoding="utf-8"))
        saved["started_at"] = "2000-01-01T00:00:00Z"     # clearly before this one
        first.path.write_text(json.dumps(saved), encoding="utf-8")
    store = orchestrator.run_workflow(workflow, "10.0.0.0/24", config=engine,
                                      options=options_for_profile("paranoid"), **kw)
    by_type = {}                                         # safe / default / discovery / vuln
    for f in json.loads(store.path.read_text(encoding="utf-8"))["findings"]:
        by_type.setdefault(f["type"], []).append(f)
    return store, by_type


def _second_run(engine, nmap, workflow, reply, *, should_stop=None, change=None):
    """The first run finds MS17-010 on 10.0.0.9. Then `change` happens, and in the second
    run nmap answers `reply` for that host (None: not vulnerable, if asked). Returns the
    second run's findings by type."""
    _SEED_SERVICES.extend([("10.0.0.5", 22, "ssh"), ("10.0.0.9", 445, "microsoft-ds")])
    nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {445: {}}, _VULNERABLE)
    first, found = _next_run(engine, workflow)
    assert [f["target"] for f in found["nse_vuln"]] == ["10.0.0.9"]
    nmap.calls.clear()
    nmap.reply["10.0.0.9"] = reply
    if change is not None:
        change()
    _store, found = _next_run(engine, workflow, first, should_stop=should_stop)
    assert "nse_vuln" not in found
    return found


@pytest.mark.parametrize("workflow", ["chain", "step_only"])
@pytest.mark.parametrize("reply, title", [
    (_xml("10.0.0.9", timedout=True), "NSE enumeration incomplete"),
    ((124, ""), "NSE enumeration incomplete"),
    ((1, "", "boom"), "NSE enumeration failed"),
    ("<nmaprun><host", "NSE enumeration failed"),
    (RuntimeError("wrapper exploded"), "NSE enumeration failed"),
    (_xml("10.0.0.9", {445: {"smb-vuln-ms17-010": _CRASH_TEXT}}), _NO_ANSWER),
    (_xml("10.0.0.9", {445: {"smb-vuln-ms17-010": _false("NT_STATUS_X")}}), _NO_ANSWER),
    (_xml("10.0.0.9", {445: {}}, state="filtered"), _NO_ANSWER),
    (_xml("10.0.0.9", {445: {}}), _NO_ANSWER),           # stopped at --script-timeout
], ids=["host-timeout", "wall-clock", "nmap-failed", "truncated", "exception", "script-crashed",
        "script-gave-up", "port-not-open", "script-timeout"])
def test_end_to_end_an_unfinished_check_never_reads_as_resolved(engine, nmap, workflow, reply,
                                                                title):
    found = _second_run(engine, nmap, workflow, reply)
    assert sorted(nmap.hosts()) == ["10.0.0.5", "10.0.0.9"]
    assert "change_resolved_vuln" not in found           # "the service was checked again ..."
    (err,) = found["module_error"]
    assert (err["module"], err["target"], err["title"]) == ("red.nse_enum", "10.0.0.9", title)


@pytest.mark.parametrize("workflow", ["chain", "step_only"])
@pytest.mark.parametrize("why", ["gate-closed", "cap", "not-in-database"])
def test_end_to_end_a_check_that_never_ran_never_reads_as_resolved(engine, nmap, monkeypatch,
                                                                   workflow, why):
    db = _database({"smb-vuln-ms17-010": None})
    change = {"gate-closed": lambda: setattr(engine, "authorized_lab", False),
              "cap": lambda: setattr(engine, "nse_max_scripts", 2),
              "not-in-database": lambda: monkeypatch.setattr(ne, "script_db",
                                                             lambda *a, **k: dict(db))}[why]
    found = _second_run(engine, nmap, workflow, None, change=change)
    assert sorted(nmap.hosts()) == ["10.0.0.5", "10.0.0.9"]          # its other scripts did run
    assert "smb-vuln-ms17-010" not in nmap.all_terms()
    assert "change_resolved_vuln" not in found
    (err,) = found["module_error"]
    assert (err["target"], err["title"]) == ("10.0.0.0/24", _NO_ANSWER)


@pytest.mark.parametrize("workflow", ["chain", "step_only"])
def test_end_to_end_a_module_switched_off_has_checked_nothing(engine, nmap, workflow):
    found = _second_run(engine, nmap, workflow, None,
                        change=lambda: setattr(engine, "nse_enum_enabled", False))
    assert nmap.calls == [] and "change_resolved_vuln" not in found
    (skip,) = found["skipped"]                           # said once, not once per service
    assert skip["module"] == "red.nse_enum" and "nse_enum_enabled=false" in skip["detail"]


@pytest.mark.parametrize("workflow", ["chain", "step_only"])
def test_end_to_end_with_every_category_unticked_nmap_is_not_started(engine, nmap, workflow):
    _SEED_SERVICES.extend([("10.0.0.5", 80, "http"), ("10.0.0.6", 22, "ssh")])
    none = resolve_options(profile="paranoid", overrides={"nse_categories": []})
    store = orchestrator.run_workflow(workflow, "10.0.0.0/24", config=engine, options=none)
    (skip,) = _of(store, "skipped")                      # said once, not once per host
    assert nmap.calls == [] and skip.module == "red.nse_enum"
    assert skip.detail == "skipped: no NSE script category is selected for this run"


@pytest.mark.parametrize("workflow", ["chain", "step_only"])
def test_end_to_end_a_host_the_budget_left_out_never_reads_as_resolved(engine, nmap, workflow):
    found = _second_run(engine, nmap, workflow, None,
                        change=lambda: setattr(engine, "nse_max_targets", 1))
    assert nmap.hosts() == ["10.0.0.5"] and "change_resolved_vuln" not in found
    # One record, or two when the engine asks again for what the step left undone.
    assert {(e["title"], e["evidence"]) for e in found["module_error"]} == {
        ("NSE enumeration budget reached", "10.0.0.9:445")}


def test_end_to_end_a_host_the_stop_button_left_out_never_reads_as_resolved(engine, nmap):
    found = _second_run(engine, nmap, "step_only", None,
                        should_stop=lambda: nmap.hosts() == ["10.0.0.5"])
    assert nmap.hosts() == ["10.0.0.5"] and "change_resolved_vuln" not in found
    (err,) = found["module_error"]
    assert err["title"] == "NSE enumeration stopped" and err["evidence"] == "10.0.0.9:445"


@pytest.mark.parametrize("workflow", ["chain", "step_only"])
def test_end_to_end_a_finished_check_that_finds_nothing_is_resolved(engine, nmap, workflow):
    # The other half: the tests above would also pass if nothing were ever "resolved".
    found = _second_run(engine, nmap, workflow, None)
    (change,) = found["change_resolved_vuln"]
    assert change["target"] == "10.0.0.9" and _MS17 in change["title"]
    assert "module_error" not in found


@pytest.mark.parametrize("answer", [None, "NOT VULNERABLE"])
def test_end_to_end_a_script_outside_the_catalog_needs_a_verdict_as_well(engine, nmap, answer):
    # nmap does not say that such a script did not run, or ran out of time.
    _SEED_SERVICES.append(("10.0.0.9", 80, "http"))
    nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {80: {"zz-hole": _verdict("VULNERABLE")}})
    first, found = _next_run(engine, "step_only")
    assert [f["title"] for f in found["nse_vuln"]] == [_MS17 + " (80/tcp)"]
    nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {80: {"zz-hole": _verdict(answer)} if answer else {}})
    store, found = _next_run(engine, "step_only", first)
    changes = store.annotation("changes")["findings"]
    assert ("change_resolved_vuln" in found) is bool(answer)
    assert (changes["not_checked"]["count"], changes["resolved"]["count"]) == (
        (0, 1) if answer else (1, 0))


@pytest.mark.parametrize("workflow", ["chain", "step_only"])
@pytest.mark.parametrize("missed_by", ["recon", "nmap"])
def test_end_to_end_a_vulnerability_stays_the_same_when_one_smb_port_is_missed(engine, nmap,
                                                                               workflow, missed_by):
    # Windows answers on 139 and 445, and the script reports per host. If the finding named
    # a port, the same vulnerability would look new (or fixed) whenever that port changes.
    _SEED_SERVICES.extend([("10.0.0.9", 139, "netbios-ssn"), ("10.0.0.9", 445, "microsoft-ds")])
    nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {139: {}, 445: {}}, _VULNERABLE)
    first, found = _next_run(engine, workflow)
    assert [f["title"] for f in found["nse_vuln"]] == [_MS17]
    if missed_by == "recon":
        del _SEED_SERVICES[0]
        nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {445: {}}, _VULNERABLE)
    else:                                                # open to recon, closed a minute later
        nmap.reply["10.0.0.9"] = _xml("10.0.0.9", {139: {}, 445: {}}, _VULNERABLE,
                                      state={139: "closed"})
    _store, found = _next_run(engine, workflow, first)
    assert [f["title"] for f in found["nse_vuln"]] == [_MS17]
    assert not {"change_new_vuln", "change_resolved_vuln"} & set(found)
