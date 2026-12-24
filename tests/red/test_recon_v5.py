"""Scan Engine v5 — the staged recon flow, end to end against a simulated LAN.

Two fakes, no network:

* ``FakeLAN`` (from the discovery-engine tests) plays the directly connected
  network: lossy broadcast ARP, reliable unicast re-probes, a neighbour table.
* ``FakeNet`` plays nmap. It answers every ``PortScanner.scan()`` from a table of
  hosts, and — like the real thing — only "finds" a port the call actually probed
  (``--top-ports N`` / ``-p <spec>`` / ``-p-``), so the tests can tell whether a
  port selection would really have seen a service.

Covers what the old flow got wrong: a live host missing from a later stage was
dropped, a narrow sweep could not see IoT ports, one slow host timed out a whole
serial queue, UDP shared a call (and a timeout) with TCP, and nothing recorded how
a host had been found.
"""
from __future__ import annotations

import json

import nmap
import pytest

from core import hostdisc as hd
from core import portsets
from core.hostdisc import HostEvidence, KnownHosts
from core.oui import vendor_for
from plugins.red import recon_nmap as recon_mod
from plugins.red.recon_nmap import ReconNmap, _MergedScan, _balanced, _port_text
from tests.core.test_hostdisc import FakeLAN, mac
from tests.red.test_recon_nmap import FakeHost, FakeScanner, make_ctx

_RealScanner = nmap.PortScanner
GW = "10.0.0.1"
VENDORS = {"02ESP0": "unused"}


# --------------------------------------------------------------------------- #
# a fake nmap that honours the port selection it is given
# --------------------------------------------------------------------------- #
def _probed_tcp(args: str):
    """The TCP ports a call would probe: a set, or None for "all 65535"."""
    toks = args.split()
    if "-p-" in toks:
        return None
    if "--top-ports" in toks:
        n = int(toks[toks.index("--top-ports") + 1])
        return set(portsets.top_tcp(n)) if n <= 1000 else None
    if "-p" in toks:
        spec = toks[toks.index("-p") + 1]
        out = set()
        for seg in spec.split(","):
            if seg.startswith("U:"):
                break
            out.update(portsets.expand(seg[2:] if seg.startswith("T:") else seg))
        return out
    return set(portsets.top_tcp(1000))


def _kind(args: str) -> str:
    toks = args.split()
    if "-sn" in toks:
        return "ping"
    if args.endswith("--host-timeout 20s"):
        return "health"                        # "do they still answer?" between long calls
    if "-sU" in toks and "U:137,161,1900,5353" in args:
        return "identity"
    if "-sU" in toks and not any(t in toks for t in ("-sS", "-sT", "-sA")):
        return "udp"
    if "-sV" in toks or "-O" in toks or any(t.startswith("--script=") for t in toks):
        return "services"
    return "sweep"


class FakeNet:
    """``nmap.PortScanner`` factory. hosts: ip -> {"tcp": {port: info}, "udp": {...},
    "hostscript": [...], "osmatch": [...], "mac": ..., "hide": {kinds}}"""

    def __init__(self, hosts, ping_up=()):
        self.hosts = hosts
        self.ping_up = set(ping_up)
        self.calls = []
        self.on_call = None            # callable(kind, hosts, args) -> None | Exception | raw xml
        self.raw = {}                  # kind -> raw XML string handed to get_nmap_last_output

    def of(self, kind):
        return [c for c in self.calls if c["kind"] == kind]

    def kinds(self):
        return [c["kind"] for c in self.calls]

    def __call__(self):
        return _Scanner(self)


class _Scanner:
    def __init__(self, net):
        self.net = net
        self._hosts = {}
        self._raw = ""

    def get_nmap_last_output(self):
        return self._raw

    def analyse_nmap_xml_scan(self, nmap_xml_output=None, **_kw):
        real = _RealScanner()                  # salvage parses what a killed nmap wrote
        real.analyse_nmap_xml_scan(nmap_xml_output=nmap_xml_output)
        self._hosts = {h: real[h] for h in real.all_hosts()}

    def all_hosts(self):
        return list(self._hosts)

    def __getitem__(self, h):
        return self._hosts[h]

    def scan(self, hosts=None, arguments=None, **kw):
        net = self.net
        kind = _kind(arguments)
        net.calls.append({"kind": kind, "hosts": hosts, "arguments": arguments, **kw})
        self._raw = net.raw.get(kind, "")
        if net.on_call is not None:
            out = net.on_call(kind, hosts, arguments)
            if isinstance(out, Exception):
                raise out
            if isinstance(out, str):
                self._raw = out
        if kind == "ping":
            self._hosts = {ip: FakeHost(state="up", addresses={"ipv4": ip, "mac": h.get("mac", "")}
                                        if h.get("mac") else {"ipv4": ip})
                           for ip, h in net.hosts.items() if ip in net.ping_up}
            return {}
        probed = _probed_tcp(arguments)
        found = {}
        for ip in (hosts or "").split():
            h = net.hosts.get(ip)
            if h is None or kind in h.get("hide", ()):
                continue
            protos = {}
            if kind in ("sweep", "services", "health"):
                tcp = {p: dict(info) for p, info in h.get("tcp", {}).items()
                       if probed is None or p in probed}
                if kind != "services":
                    tcp = {p: {"state": i.get("state", "open"), "name": i.get("name", "")}
                           for p, i in tcp.items()}
                if tcp:
                    protos["tcp"] = tcp
            if kind in ("udp", "identity"):
                udp = {p: dict(i) for p, i in h.get("udp", {}).items()
                       if kind == "udp" or p in (137, 161, 1900, 5353)}
                if udp:
                    protos["udp"] = udp
            fh = FakeHost(state="up", protocols=protos, addresses={"ipv4": ip},
                          osmatch=(h.get("osmatch") if kind == "services" else None))
            if kind == "identity" and h.get("hostscript"):
                fh["hostscript"] = h["hostscript"]
            found[ip] = fh
        self._hosts = found
        return {}


def _open(name="", product="", version=""):
    return {"state": "open", "name": name, "product": product, "version": version,
            "extrainfo": ""}


def _lan_hosts(*ips, **over):
    """LAN-side behaviour for the given host numbers (always includes the gateway)."""
    out = {GW: {"mac": mac(1)}}
    for n in ips:
        out[f"10.0.0.{n}"] = {"mac": mac(n)}
    out.update(over)
    return out


def _run(tmp_path, monkeypatch, lan_hosts, net_hosts, target="10.0.0.0/24", ping_up=(),
         prep=None, lan_cls=FakeLAN, **cfg):
    lan = lan_cls(lan_hosts)
    monkeypatch.setattr(hd, "default_backend", lambda: lan)
    # the real vendor files take half a second to parse; tests name the vendors they need
    monkeypatch.setattr(recon_mod, "maker_for", lambda mac, config: vendor_for(mac, VENDORS))
    recon_mod._WIRELESS_CACHE.clear()
    net = FakeNet(net_hosts, ping_up=ping_up)
    monkeypatch.setattr(nmap, "PortScanner", net)
    ctx = make_ctx(tmp_path, target=target, **cfg)
    if prep is not None:
        prep(ctx, lan, net)
    ReconNmap().run(ctx)
    return ctx, net, lan


def _assets(ctx):
    return {a.ip: a for a in ctx.store.assets()}


def _titles(ctx, type_=None):
    return [f.title for f in ctx.store.findings() if type_ is None or f.type == type_]


NET3 = {
    "10.0.0.1": {"tcp": {80: _open("http"), 53: _open("domain")}},
    "10.0.0.10": {"tcp": {22: _open("ssh", "OpenSSH", "9.2")}},
    "10.0.0.11": {"tcp": {6053: _open("x11")}},                # ESPHome: not in nmap's top-1000
    "10.0.0.12": {"tcp": {8123: _open("polipo")}},             # Home Assistant: likewise
}


# --------------------------------------------------------------------------- #
# the headline bug: a live host can no longer vanish
# --------------------------------------------------------------------------- #
def test_live_host_missing_from_the_port_scan_is_kept(tmp_path, monkeypatch):
    net_hosts = dict(NET3)
    net_hosts["10.0.0.12"] = {"hide": {"sweep", "services"}}   # alive, but never answers nmap
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), net_hosts)
    assets = _assets(ctx)
    assert set(assets) == {"10.0.0.1", "10.0.0.10", "10.0.0.11", "10.0.0.12"}
    lost = assets["10.0.0.12"]
    assert lost.alive and lost.open_ports == [] and lost.discovered_by
    assert lost.mac == mac(12).upper()                          # from discovery evidence
    assert lost.extra["discovery"]["confirmed"] is True
    note = [f for f in ctx.store.findings() if "could not be port-scanned" in f.title]
    assert note and "10.0.0.12" in note[0].detail and note[0].title.startswith("1 ")
    assert "10.0.0.12" in ctx.store.get("recon.hosts")          # still handed downstream
    rec = ctx.store.annotation("recon")
    assert rec["not_port_scanned"] == ["10.0.0.12"]
    assert rec["hosts_alive"] == 4 and rec["hosts_port_scanned"] == 3


def test_every_discovered_host_is_recorded_with_how_it_was_found(tmp_path, monkeypatch):
    ctx, net, lan = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3)
    for ip, a in _assets(ctx).items():
        assert a.discovered_by, ip
        assert set(a.discovered_by) <= set(hd.METHOD_LABELS)
        assert a.extra["discovery"]["methods"] == a.discovered_by
    disc = ctx.store.annotation("discovery")
    assert disc["hosts"] == 4 and disc["onlink_addresses"] > 0 and disc["rounds"]
    summary = [f for f in ctx.store.findings() if f.type == "host_discovery"]
    assert len(summary) == 1 and "4 live host(s)" in summary[0].title
    # the run JSON carries the record (reports read it back)
    ctx.store.save()
    saved = json.loads((tmp_path / "t.json").read_text())
    assert saved["stats"]["discovery"]["hosts"] == 4
    assert saved["stats"]["recon"]["hosts_alive"] == 4


def test_hosts_only_broadcast_lossy_are_still_found_and_scanned(tmp_path, monkeypatch):
    # .11 answers only the SECOND sweep, .12 never answers broadcast ARP at all but the
    # nmap ping pass sees it: one sweep would have listed 2 of 4 hosts.
    lan_hosts = _lan_hosts(10)
    lan_hosts["10.0.0.11"] = {"mac": mac(11), "broadcast": {1}}
    lan_hosts["10.0.0.12"] = {"mac": mac(12), "broadcast": False}
    net_hosts = dict(NET3)
    net_hosts["10.0.0.12"] = {"tcp": {8123: _open("polipo")}, "mac": mac(12)}
    ctx, net, lan = _run(tmp_path, monkeypatch, lan_hosts, net_hosts,
                         ping_up={"10.0.0.12"}, nmap_discovery_plan="thorough")
    assert set(_assets(ctx)) == {"10.0.0.1", "10.0.0.10", "10.0.0.11", "10.0.0.12"}
    assert lan.sweeps >= 2
    assert _assets(ctx)["10.0.0.12"].discovered_by == [hd.NMAP_PING]


# --------------------------------------------------------------------------- #
# stage 3: how proven-alive hosts are swept, and which ports
# --------------------------------------------------------------------------- #
def test_proven_local_hosts_are_swept_without_a_second_ping(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3)
    sweeps = net.of("sweep")
    assert len(sweeps) == 1
    toks = sweeps[0]["arguments"].split()
    assert "-Pn" in toks and "--send-ip" in toks
    assert sweeps[0]["hosts"] == "10.0.0.1 10.0.0.10 10.0.0.11 10.0.0.12"
    assert "--exclude" not in sweeps[0]["arguments"]


def test_narrow_sweep_on_the_local_network_also_covers_iot_ports(tmp_path, monkeypatch):
    # top-100 (fast mode) cannot see 6053 or 8123 — on the LAN the sweep adds them.
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, nmap_fast=True)
    args = net.of("sweep")[0]["arguments"]
    assert "--top-ports" not in args
    probed = _probed_tcp(args)
    assert set(portsets.top_tcp(100)) <= probed
    assert {6053, 8123, 8266, 3232, 1883} <= probed
    assert len(probed) < 200                                   # still a quick sweep
    assets = _assets(ctx)
    assert assets["10.0.0.11"].open_ports == [6053]
    assert assets["10.0.0.12"].open_ports == [8123]


def test_a_custom_port_spec_is_never_widened(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3,
                       nmap_port_spec="22,80")
    assert "-p 22,80" in net.of("sweep")[0]["arguments"]
    assert _assets(ctx)["10.0.0.11"].open_ports == []          # 6053 deliberately not asked


def test_routed_hosts_are_not_pinged_twice_and_keep_the_port_list(tmp_path, monkeypatch):
    # Nothing on-link (NullBackend): one nmap ping finds the host; the port scan must not
    # ask again (a lost second ping dropped live hosts) and does not add LAN-only ports.
    fake = FakeScanner({"10.0.0.8": FakeHost(state="up", protocols={
        "tcp": {22: _open("ssh")}}, addresses={"ipv4": "10.0.0.8"})})
    monkeypatch.setattr(nmap, "PortScanner", lambda: fake)
    ctx = make_ctx(tmp_path, nmap_fast=True)
    ReconNmap().run(ctx)
    sweep = fake.calls[1]["arguments"]
    assert "--top-ports 100" in sweep and "-Pn" in sweep.split()
    assert "--send-ip" not in sweep.split()                    # that is for on-link hosts
    assert not [f for f in ctx.store.findings() if f.type == "host_discovery"]


def test_all_ports_runs_priority_tier_first_then_a_bounded_chunk(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3,
                       nmap_all_ports=True, nmap_fast=True, nmap_privileged=True,
                       nmap_identity=False, nmap_full_sweep_small_devices=True)
    sweeps = net.of("sweep")
    priority, wide = sweeps[0]["arguments"], [s for s in sweeps[1:]]
    assert "-p-" not in priority.split()
    # a gentle floor and few retries, so mute hosts cannot stall the short pass
    assert "--min-rate 400" in priority and "--max-retries 3" in priority
    assert {22, 80, 443, 6053, 8123} <= _probed_tcp(priority)
    assert all("-p-" in w["arguments"].split() for w in wide)
    # 6053 on .11 marks it as a microcontroller: it is swept alone, gently
    gentle = [w for w in wide if w["hosts"] == "10.0.0.11"]
    assert len(gentle) == 1
    assert "--min-rate 300" in gentle[0]["arguments"] and "--max-rate 400" in gentle[0]["arguments"]
    strong = [w for w in wide if w["hosts"] != "10.0.0.11"]
    assert len(strong) == 1 and strong[0]["hosts"] == "10.0.0.1 10.0.0.10 10.0.0.12"
    assert "--min-rate 1000" in strong[0]["arguments"]
    assert "--max-rate" not in strong[0]["arguments"]
    assert ctx.store.annotation("recon")["gently_paced"] == ["10.0.0.11"]


_WIDE = {"ports": ("all", None), "timeout": 300, "broad_timeout_floor": 1800,
         "min_rate": 1000, "min_rate_derived": True}


def test_wide_sweep_is_chunked_so_no_call_can_outlive_its_timeout():
    m = ReconNmap()
    hosts = [f"10.0.0.{n}" for n in range(1, 41)]
    chunks = m._chunks(_WIDE, ("all", None), hosts, set(), set(), True)
    assert [h for c in chunks for h in c["hosts"]] == hosts            # order kept, none lost
    for c in chunks:
        # 65535 ports x hosts at the floor rate must fit in half the 1800 s timeout
        assert 65535 * len(c["hosts"]) / c["min_rate"] <= 900 * 1.01
        assert c["min_rate"] <= 1000 and not c["gentle"] and not c["silent"]
    # an operator-set rate is used as given — but never for a microcontroller
    explicit = m._chunks({**_WIDE, "min_rate_derived": False}, ("all", None), hosts,
                         {"10.0.0.5"}, {"10.0.0.6"}, True)
    weak = [c for c in explicit if c["gentle"]]
    assert [c["hosts"] for c in weak] == [["10.0.0.5"]] and weak[0]["max_rate"] == 400
    assert all(c["min_rate"] is None and not c["silent"] for c in explicit if not c["gentle"])
    # no timeout -> one chunk
    assert len(m._chunks({**_WIDE, "timeout": 0}, ("all", None), hosts, set(), set(), True)) == 1


def test_small_devices_share_one_measured_rate_however_many_there_are():
    # Measured: ~400 packets/s in TOTAL is what a group of ESPs answers without loss.
    m = ReconNmap()
    hosts = [f"10.0.0.{n}" for n in range(1, 31)]
    weak = {f"10.0.0.{n}" for n in range(1, 15)}
    chunks = m._chunks(_WIDE, ("all", None), hosts, weak, set(), True)
    gentle = [c for c in chunks if c["gentle"]]
    assert {h for c in gentle for h in c["hosts"]} == weak
    for c in gentle:
        assert (c["min_rate"], c["max_rate"]) == (300, 400)
        assert 65535 * len(c["hosts"]) / c["min_rate"] <= 900          # fits half the timeout
    assert all(not (set(c["hosts"]) & weak) for c in chunks if not c["gentle"])
    # a short sweep paces them too, but needs no cutting: one call each kind
    narrow = {**_WIDE, "ports": ("top", 1000), "min_rate": 0, "min_rate_derived": False}
    got = m._chunks(narrow, ("top", 1000), hosts, weak, set(), False)
    assert [(len(c["hosts"]), c["max_rate"]) for c in got] == [(16, 0), (14, 400)]


def test_hosts_that_answer_nothing_are_swept_apart_with_one_retry():
    m = ReconNmap()
    hosts = [f"10.0.0.{n}" for n in range(1, 9)]
    chunks = m._chunks(_WIDE, ("all", None), hosts, {"10.0.0.7", "10.0.0.8"},
                       {"10.0.0.3", "10.0.0.8"}, True)
    silent = [c for c in chunks if c["silent"]]
    assert [c["hosts"] for c in silent] == [["10.0.0.3", "10.0.0.8"]]  # a mute ESP goes here too
    assert silent[0]["retries"] == 1 and silent[0]["min_rate"] == 2000
    assert [c["hosts"] for c in chunks if c["gentle"]] == [["10.0.0.7"]]
    assert sorted(h for c in chunks for h in c["hosts"]) == hosts


def _raw(rows):
    """nmap XML with only port totals: ip -> (state, count) | 'timedout'."""
    body = ""
    for ip, what in rows.items():
        if what == "timedout":
            body += (f'<host timedout="true"><status state="up" reason="user-set"/>'
                     f'<address addr="{ip}" addrtype="ipv4"/></host>')
        else:
            body += (f'<host><status state="up" reason="user-set"/><address addr="{ip}" '
                     f'addrtype="ipv4"/><ports><extraports state="{what[0]}" count="{what[1]}"/>'
                     '</ports></host>')
    return ('<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap">' + body
            + '<runstats><finished time="1" elapsed="1"/><hosts up="1" down="0" total="1"/>'
              '</runstats></nmaprun>')


def _everything(tmp_path, monkeypatch, prep=None, **cfg):
    """All ports, small devices INCLUDED (off by default) so the pacing can be seen."""
    cfg.setdefault("nmap_full_sweep_small_devices", True)
    return _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep,
                nmap_all_ports=True, nmap_fast=True, nmap_privileged=True,
                nmap_identity=False, **cfg)


def _wide(net):
    return [c for c in net.of("sweep") if "-p-" in c["arguments"].split()]


def test_silence_is_read_from_nmaps_own_port_totals(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.raw["sweep"] = _raw({"10.0.0.1": ("closed", 1000), "10.0.0.10": ("closed", 1000),
                                 "10.0.0.11": ("closed", 1000), "10.0.0.12": ("filtered", 1000)})
    ctx, net, _ = _everything(tmp_path, monkeypatch, prep)
    by_hosts = {c["hosts"]: c["arguments"] for c in _wide(net)}
    assert "--max-retries 1" in by_hosts["10.0.0.12"]
    assert "--max-retries" not in by_hosts["10.0.0.1 10.0.0.10"]
    # its sweep is not a complete one, so it is never trusted from memory later
    stored = json.dumps(json.loads(KnownHosts.path_for(ctx.config).read_text()))
    assert stored.count("full_tcp") == 3


def test_a_host_that_times_out_in_the_long_sweep_is_reported(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            _raw({"10.0.0.11": "timedout"}) if "-p-" in args.split() and hosts == "10.0.0.11"
            else None)
    ctx, net, _ = _everything(tmp_path, monkeypatch, prep)
    note = [f for f in ctx.store.findings() if "ran out of time during the port sweep" in f.title]
    assert len(note) == 1 and "10.0.0.11" in note[0].detail
    rec = ctx.store.annotation("recon")
    assert rec["sweep_timed_out"] == rec["long_sweep_timed_out"] == ["10.0.0.11"]
    assert _assets(ctx)["10.0.0.11"].open_ports == [6053]             # priority tier kept
    hosts = json.loads(KnownHosts.path_for(ctx.config).read_text())["lans"].popitem()[1]["hosts"]
    assert "full_tcp" not in hosts["10.0.0.11"] and "full_tcp" in hosts["10.0.0.10"]


def test_a_host_that_times_out_in_the_first_sweep_is_told_apart(tmp_path, monkeypatch):
    """Then not even its most important ports are known to be closed."""
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            _raw({"10.0.0.11": "timedout"}) if kind == "sweep" and "10.0.0.11" in hosts.split()
            else None)
    ctx, net, _ = _everything(tmp_path, monkeypatch, prep)
    rec = ctx.store.annotation("recon")
    assert rec["sweep_timed_out"] == ["10.0.0.11"] and rec["long_sweep_timed_out"] == []


def test_a_finished_full_sweep_of_a_small_device_is_not_repeated_for_days(tmp_path, monkeypatch):
    ctx, net, _ = _everything(tmp_path, monkeypatch)
    assert "10.0.0.11" in [c["hosts"] for c in _wide(net)]
    # second run, same memory: sturdy hosts swept in full again, the ESP only its short list
    ctx2, net2, _ = _everything(tmp_path, monkeypatch)
    assert all("10.0.0.11" not in c["hosts"].split() for c in _wide(net2)) and _wide(net2)
    assert _assets(ctx2)["10.0.0.11"].open_ports == [6053]
    assert list(ctx2.store.annotation("recon")["full_range_from_memory"]) == ["10.0.0.11"]
    note = [f for f in ctx2.store.findings() if "Full port range not repeated" in f.title]
    assert len(note) == 1 and "10.0.0.11 on 20" in note[0].detail
    # 0 days = always sweep again
    _c, net3, _ = _everything(tmp_path, monkeypatch, nmap_full_resweep_days=0)
    assert "10.0.0.11" in [c["hosts"] for c in _wide(net3)]


def test_full_sweep_memory_expires_and_follows_the_device(tmp_path, monkeypatch):
    def age(days=0, new_mac=None):
        def prep(ctx, lan, net):
            path = KnownHosts.path_for(ctx.config)
            data = json.loads(path.read_text())
            for lan_rec in data["lans"].values():
                rec = lan_rec["hosts"]["10.0.0.11"]
                rec["full_tcp"] = f"{2020 if days else 2999}-01-01T00:00:00Z"
                if new_mac:
                    rec["mac"] = new_mac
            path.write_text(json.dumps(data))
        return prep
    _everything(tmp_path, monkeypatch)
    _c, net, _ = _everything(tmp_path, monkeypatch, age(days=1))
    assert "10.0.0.11" in [c["hosts"] for c in _wide(net)]            # too old
    _c, net, _ = _everything(tmp_path, monkeypatch, age(new_mac=mac(99)))
    assert "10.0.0.11" in [c["hosts"] for c in _wide(net)]            # another device now


def test_sweep_tiers():
    tiers = ReconNmap._sweep_tiers
    assert tiers({"ports": ("custom", "22,80")}, True, [9999]) == [("", ("custom", "22,80"))]
    assert tiers({"ports": ("top", 100)}, False, [9999]) == [("", ("top", 100))]
    (label, (kind, spec)), = tiers({"ports": ("top", 100)}, True, [9999])
    assert label == "" and kind == "custom"
    got = set(portsets.expand(spec))
    assert set(portsets.top_tcp(100)) <= got and {6053, 8123, 9999} <= got
    wide = tiers({"ports": ("all", None)}, True, [31337])
    assert [t[0] for t in wide] == ["priority", "full"] and wide[1][1] == ("all", None)
    assert 31337 in portsets.expand(wide[0][1][1])
    routed = tiers({"ports": ("all", None)}, False, [])
    assert routed[0] == ("priority", ("top", 1000))
    broad = tiers({"ports": ("top", 5000)}, False, [])
    assert [t[0] for t in broad] == ["priority", "full"] and broad[1][1] == ("top", 5000)


def test_a_failed_wide_sweep_keeps_the_priority_results_and_says_so(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("nmap killed") if kind == "sweep" and "-p-" in args.split() else None)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep,
                       nmap_all_ports=True, nmap_fast=True)
    assets = _assets(ctx)
    assert assets["10.0.0.10"].open_ports == [22] and assets["10.0.0.11"].open_ports == [6053]
    note = [f for f in ctx.store.findings() if "Port sweep incomplete" in f.title]
    assert len(note) == 1 and "full tier" in note[0].detail
    assert not [f for f in ctx.store.findings() if f.type == "module_error"]
    rec = ctx.store.annotation("recon")
    assert rec["failed_sweep_calls"] >= 1
    # not the small device: the long sweep leaves it out
    assert rec["failed_sweep_hosts"] == ["10.0.0.1", "10.0.0.10", "10.0.0.12"]


def test_every_sweep_call_failing_keeps_the_discovered_hosts(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("nmap killed") if kind == "sweep" else None)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, prep=prep)
    assert set(_assets(ctx)) == {"10.0.0.1", "10.0.0.10", "10.0.0.11"}
    assert "Partial recon — nmap interrupted" in _titles(ctx)
    assert "Nmap scan failed" not in _titles(ctx)
    assert set(ctx.store.get("recon.hosts")) == {"10.0.0.1", "10.0.0.10", "10.0.0.11"}


# --------------------------------------------------------------------------- #
# stage 4: one batched service pass
# --------------------------------------------------------------------------- #
def test_services_run_as_one_batch_over_the_union_of_open_ports(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, nmap_fast=False)
    svc = net.of("services")
    assert len(svc) == 1                                        # not one nmap per host
    assert svc[0]["hosts"] == "10.0.0.1 10.0.0.10 10.0.0.11 10.0.0.12"
    args = svc[0]["arguments"]
    assert "-p 22,53,80,6053,8123" in args and "-sV" in args.split()
    assert "--min-hostgroup 4" in args
    assert "--host-timeout 1200s" in args                       # a group shares one clock
    assert "-Pn" in args.split() and "--send-ip" in args.split()
    assert "--min-rate" not in args
    a = _assets(ctx)["10.0.0.10"]
    assert a.ports[0]["product"] == "OpenSSH" and a.ports[0]["version"] == "9.2"
    assert ctx.store.annotation("recon")["hosts_with_service_detail"] == 4


def test_hosts_without_open_tcp_are_not_sent_to_the_service_pass(tmp_path, monkeypatch):
    net_hosts = dict(NET3)
    net_hosts["10.0.0.12"] = {"tcp": {}}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), net_hosts,
                       nmap_fast=False)
    assert "10.0.0.12" not in net.of("services")[0]["hosts"].split()
    assert _assets(ctx)["10.0.0.12"].alive


_TIMEDOUT_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV">
<host><status state="up" reason="user-set"/><address addr="10.0.0.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
<service name="ssh" product="OpenSSH" method="probed" conf="10"/></port></ports></host>
<host timedout="true"><status state="up" reason="user-set"/>
<address addr="10.0.0.11" addrtype="ipv4"/></host>
<runstats><finished time="1" elapsed="1.0"/><hosts up="2" down="0" total="2"/></runstats>
</nmaprun>
"""


def test_a_host_that_times_out_is_retried_for_versions_alone(tmp_path, monkeypatch):
    seen = {"n": 0}

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            if kind == "services":
                seen["n"] += 1
                if seen["n"] == 1:
                    net.hosts["10.0.0.11"]["hide"] = set()
                    return _TIMEDOUT_XML
            return None
        net.on_call = on_call
    net_hosts = {GW: {"tcp": {}}, "10.0.0.10": {"tcp": {22: _open("ssh", "OpenSSH", "9.2")}},
                 "10.0.0.11": {"tcp": {8080: _open("http", "lighttpd", "1.4")}}}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), net_hosts, prep=prep,
                       nmap_fast=False, nmap_privileged=True, nmap_identity=False,
                       nmap_scripts="http-title")
    svc = net.of("services")
    assert len(svc) == 2
    first, retry = svc[0]["arguments"].split(), svc[1]["arguments"].split()
    assert "-O" in first and any(t.startswith("--script=") for t in first)
    assert svc[1]["hosts"] == "10.0.0.11"                       # only the slow host
    assert "-sV" in retry and "-O" not in retry
    assert not any(t.startswith("--script") for t in retry)
    rec = ctx.store.annotation("recon")
    assert rec["timed_out"] == [] and rec["versions_only"] == ["10.0.0.11"]
    assert "--host-timeout 1200s" in svc[1]["arguments"]        # not less than it just had
    assert not [t for t in _titles(ctx) if "Service detection incomplete" in t]
    assert _assets(ctx)["10.0.0.11"].ports[0]["product"] == "lighttpd"


def test_a_host_the_service_pass_omits_keeps_its_swept_ports(tmp_path, monkeypatch):
    net_hosts = dict(NET3)
    net_hosts["10.0.0.11"] = {"tcp": {6053: _open("x11")}, "hide": {"services"}}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), net_hosts,
                       nmap_fast=False)
    assert _assets(ctx)["10.0.0.11"].open_ports == [6053]
    crumbs = [t for t in _titles(ctx) if "lost service/OS detail" in t]
    assert crumbs and crumbs[0].startswith("1 host(s)")


def test_a_failed_service_batch_keeps_the_port_sweep(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("boom") if kind == "services" else None)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep,
                       nmap_fast=False)
    assets = _assets(ctx)
    assert assets["10.0.0.10"].open_ports == [22] and assets["10.0.0.12"].open_ports == [8123]
    assert not [f for f in ctx.store.findings() if f.type == "module_error"]


# --------------------------------------------------------------------------- #
# stage 5: UDP on its own
# --------------------------------------------------------------------------- #
def test_udp_is_its_own_pass_and_cannot_cost_the_tcp_result(tmp_path, monkeypatch):
    net_hosts = {GW: {"tcp": {80: _open("http")}, "udp": {53: _open("domain", "dnsmasq", "2.9")}},
                 "10.0.0.10": {"tcp": {22: _open("ssh")}, "udp": {161: _open("snmp")}}}

    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("udp timeout") if kind == "udp" and prep.fail else None)
    prep.fail = False
    ctx, net, _ = _run(tmp_path / "ok", monkeypatch, _lan_hosts(10), net_hosts, prep=prep,
                       nmap_fast=False, nmap_scan_type="syn,udp", nmap_privileged=True,
                       nmap_identity=False)
    assert net.kinds().count("udp") == 2                        # sweep, then services
    udp = net.of("udp")[0]["arguments"]
    assert "-sV" not in udp.split() and "-p U:53,161" in net.of("udp")[1]["arguments"]
    assert "-p U:" in udp and "T:" not in udp and "--min-rate" not in udp
    assert all("-sU" not in c["arguments"].split() for c in net.of("sweep") + net.of("services"))
    assets = _assets(ctx)
    assert set(assets[GW].open_ports) == {53, 80}
    assert "domain (53/udp) open" in _titles(ctx, "open_service")
    assert set(assets["10.0.0.10"].open_ports) == {22, 161}

    prep.fail = True
    ctx2, _net2, _ = _run(tmp_path / "bad", monkeypatch, _lan_hosts(10), net_hosts, prep=prep,
                          nmap_fast=False, nmap_scan_type="syn,udp", nmap_privileged=True,
                          nmap_identity=False)
    assert _assets(ctx2)["10.0.0.10"].open_ports == [22]        # TCP unaffected
    gap = [f for f in ctx2.store.findings() if "UDP scan incomplete" in f.title]
    assert len(gap) == 1 and "10.0.0.10" in gap[0].detail       # and the hole is reported
    assert ctx2.store.annotation("recon")["udp_incomplete"] == ["10.0.0.1", "10.0.0.10"]
    assert not [f for f in ctx2.store.findings() if f.type == "module_error"]


# --------------------------------------------------------------------------- #
# stage 2: names
# --------------------------------------------------------------------------- #
_NBSTAT = ("NetBIOS name: LABPC, NetBIOS user: <unknown>, NetBIOS MAC: 02:00:00:00:00:0a "
           "(unknown)\n  LABPC<00>  Flags: <unique><active>\n  WORKGROUP<00>  Flags: "
           "<group><active>")


def test_identity_pass_names_hosts_before_the_port_sweep(tmp_path, monkeypatch):
    net_hosts = dict(NET3)
    net_hosts["10.0.0.10"] = {"tcp": {445: _open("microsoft-ds")},
                              "udp": {137: _open("netbios-ns")},
                              "hostscript": [{"id": "nbstat", "output": _NBSTAT}]}
    order = []

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            if kind == "sweep" and "names" not in order:
                order.append("names" if any(
                    a.hostname == "LABPC" for a in ctx.store.assets()) else "no-names")
            return None
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), net_hosts, prep=prep,
                       nmap_privileged=True)
    ident = net.of("identity")
    # asked before the sweep; only the hosts that said nothing are asked a second time
    assert len(ident) == 2 and net.kinds()[1:4].count("sweep") <= 1
    assert max(i for i, k in enumerate(net.kinds()) if k == "identity") < net.kinds().index("sweep")
    assert "10.0.0.10" in ident[0]["hosts"].split()
    assert ident[1]["hosts"] == "10.0.0.1 10.0.0.11 10.0.0.12"
    args = ident[0]["arguments"]
    assert "-p U:137,161,1900,5353" in args and "--send-ip" in args.split()
    assert "--script=nbstat,snmp-info,snmp-sysdescr,upnp-info,dns-service-discovery" in args
    assert "--script-timeout 30s" in args and "--host-timeout 120s" in args
    assert order == ["names"]                                   # visible while the scan runs
    a = _assets(ctx)["10.0.0.10"]
    assert a.hostname == "LABPC"
    assert {"name": "LABPC", "source": "netbios"} in a.extra["identity"]["names"]
    assert 137 in a.open_ports and "nbstat" in a.scripts
    assert ctx.store.annotation("recon")["named"] == 1
    # one finding per open service: the interim records did not duplicate any
    svc = [f.title for f in ctx.store.findings() if f.type == "open_service"
           and f.target == "10.0.0.10"]
    assert len(svc) == len(set(svc)) == 2


def test_identity_pass_is_skipped_without_privilege_or_when_disabled(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path / "unpriv", monkeypatch, _lan_hosts(10), NET3)
    assert not net.of("identity")
    ctx, net, _ = _run(tmp_path / "off", monkeypatch, _lan_hosts(10), NET3,
                       nmap_privileged=True, nmap_identity=False)
    assert not net.of("identity")


def test_identity_failure_only_costs_the_names(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("udp blocked") if kind == "identity" else None)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, prep=prep,
                       nmap_privileged=True)
    assert _assets(ctx)["10.0.0.10"].open_ports == [22]
    assert not [f for f in ctx.store.findings() if f.type == "module_error"]


def test_port_table_guess_is_relabelled_but_never_given_a_product(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(11), NET3)
    a = _assets(ctx)["10.0.0.11"]
    port = a.ports[0]
    assert port["service"] == "esphome-api" and port["service_nmap"] == "x11"
    assert port["service_source"] == "port-table" and port.get("hint")
    assert port["product"] == ""                                # a guess invents no product
    assert "esphome-api (6053/tcp) open" in _titles(ctx, "open_service")
    assert "x11 (6053/tcp) open" not in _titles(ctx, "open_service")


# --------------------------------------------------------------------------- #
# stage 6 + memory
# --------------------------------------------------------------------------- #
def test_a_host_that_appears_during_the_scan_is_scanned_too(tmp_path, monkeypatch):
    lan_hosts = _lan_hosts(10)
    lan_hosts["10.0.0.13"] = {"mac": mac(13), "broadcast": False, "unicast": False}
    net_hosts = dict(NET3)
    net_hosts["10.0.0.13"] = {"tcp": {22: _open("ssh")}}

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            if kind == "services":                               # it joins mid-scan
                lan.table["10.0.0.13"] = (mac(13), "REACHABLE")
            return None
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, lan_hosts, net_hosts, prep=prep,
                       nmap_fast=False, nmap_discovery_plan="thorough")
    assets = _assets(ctx)
    assert "10.0.0.13" in assets and assets["10.0.0.13"].open_ports == [22]
    assert assets["10.0.0.13"].extra["discovery"]["late"] is True
    assert net.of("sweep")[-1]["hosts"] == "10.0.0.13"
    late = [f for f in ctx.store.findings() if f.type == "host_late"]
    assert late and "10.0.0.13" in late[0].detail
    assert ctx.store.annotation("recon")["late"] == ["10.0.0.13"]
    assert "10.0.0.13" in ctx.store.get("recon.hosts")


def _remember(ctx, pairs, tcp=None):
    k = KnownHosts(KnownHosts.path_for(ctx.config))
    k.record("10.0.0.0/24", mac(1), [HostEvidence(ip=ip, mac=m) for ip, m in pairs.items()])
    if tcp:
        k.remember_ports("10.0.0.0/24", mac(1), tcp)
    k.save()


def test_known_host_that_stays_silent_is_reported_not_invented(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        _remember(ctx, {"10.0.0.40": mac(40), "10.0.0.10": mac(10)})
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, prep=prep)
    assert "10.0.0.40" not in _assets(ctx)
    silent = [f for f in ctx.store.findings() if f.type == "known_host_silent"]
    assert len(silent) == 1 and "10.0.0.40" in silent[0].detail
    assert silent[0].title.startswith("1 previously seen")


def test_memory_can_be_switched_off(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        _remember(ctx, {"10.0.0.40": mac(40)})
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, prep=prep,
                       nmap_discovery_memory=False)
    assert not [f for f in ctx.store.findings() if f.type == "known_host_silent"]
    assert ctx.store.annotation("discovery")["known_candidates"] == 0


def test_open_ports_are_remembered_and_checked_first_next_time(tmp_path, monkeypatch):
    net_hosts = {GW: {"tcp": {}}, "10.0.0.10": {"tcp": {31337: _open("elite")}}}
    # run 1: a full sweep finds the odd port
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), net_hosts,
                       nmap_all_ports=True, nmap_fast=True)
    assert _assets(ctx)["10.0.0.10"].open_ports == [31337]
    stored = json.loads(KnownHosts.path_for(ctx.config).read_text())
    assert "31337" in json.dumps(stored)
    # run 2 (same root -> same memory): a quick top-100 sweep still checks it
    ctx2, net2, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), net_hosts, nmap_fast=True)
    assert 31337 in _probed_tcp(net2.of("sweep")[0]["arguments"])
    assert _assets(ctx2)["10.0.0.10"].open_ports == [31337]


def test_remembered_ports_are_dropped_when_the_address_changes_hands(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        _remember(ctx, {"10.0.0.10": mac(99)}, tcp={"10.0.0.10": [31337]})   # another device
    net_hosts = {GW: {"tcp": {}}, "10.0.0.10": {"tcp": {22: _open("ssh")}}}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), net_hosts, prep=prep,
                       nmap_fast=True)
    assert 31337 not in _probed_tcp(net.of("sweep")[0]["arguments"])


def test_mac_conflict_is_a_low_severity_note(tmp_path, monkeypatch):
    lan_hosts = _lan_hosts(10)

    def prep(ctx, lan, net):
        lan.passive.queue.append({"10.0.0.10": mac(77)})         # same IP, another MAC
    ctx, net, _ = _run(tmp_path, monkeypatch, lan_hosts, NET3, prep=prep)
    notes = [f for f in ctx.store.findings() if f.type == "arp_anomaly"]
    assert len(notes) == 1 and notes[0].target == "10.0.0.10"
    assert notes[0].severity == "low" and "repeater" in notes[0].detail


# --------------------------------------------------------------------------- #
# other entry points into the staged flow
# --------------------------------------------------------------------------- #
def test_single_local_host_gets_a_direct_liveness_check_not_a_ping_scan(tmp_path, monkeypatch):
    ctx, net, lan = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, target="10.0.0.10")
    assert "ping" not in net.kinds()                            # no -sn call at all
    toks = net.of("sweep")[0]["arguments"].split()
    assert "-Pn" in toks and "--send-ip" in toks
    assert _assets(ctx)["10.0.0.10"].open_ports == [22]
    assert not [f for f in ctx.store.findings() if f.type == "host_discovery"]


def test_single_host_that_does_not_answer_falls_back_to_nmaps_own_ping(tmp_path, monkeypatch):
    lan_hosts = {GW: {"mac": mac(1)}}                           # .10 is not there
    ctx, net, lan = _run(tmp_path, monkeypatch, lan_hosts, {}, target="10.0.0.10")
    assert net.kinds() == ["sweep"]
    assert "-Pn" not in net.of("sweep")[0]["arguments"].split()
    assert _assets(ctx) == {}


def test_ping_only_scan_lists_hosts_through_the_same_discovery(tmp_path, monkeypatch):
    ctx, net, lan = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3,
                         nmap_ping_only=True)
    assert set(net.kinds()) <= {"ping"}                         # never a port scan
    assert set(_assets(ctx)) == {"10.0.0.1", "10.0.0.10", "10.0.0.11", "10.0.0.12"}
    assert set(ctx.store.get("recon.hosts")) == set(_assets(ctx))
    assert not [t for t in _titles(ctx) if "could not be port-scanned" in t]


def test_classic_plan_is_one_nmap_ping_pass_and_touches_nothing_else(tmp_path, monkeypatch):
    ctx, net, lan = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3,
                         ping_up={"10.0.0.10"}, nmap_discovery_plan="classic")
    pings = net.of("ping")
    assert len(pings) == 1 and pings[0]["hosts"] == "10.0.0.0/24"
    assert "--exclude" in pings[0]["arguments"]
    assert lan.sweeps == 0 and lan.probe_calls == []            # the LAN engine never ran
    assert set(_assets(ctx)) == {"10.0.0.10"}
    assert not KnownHosts.path_for(ctx.config).exists()


def test_operator_pn_skips_discovery_entirely(tmp_path, monkeypatch):
    ctx, net, lan = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, nmap_pn=True,
                         target="10.0.0.10")
    assert "ping" not in net.kinds() and lan.sweeps == 0
    assert all("-Pn" in c["arguments"].split() for c in net.calls)


def test_a_rescan_never_shrinks_the_published_host_list(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        ctx.store.set("recon.hosts", ["10.0.0.50", "10.0.0.10"])
        ctx.store.set("recon.open_ports", {"10.0.0.50": [80]})
        ctx.store.annotate("recon", {"target": "10.0.0.0/24", "hosts_alive": 9})
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, prep=prep,
                       target="10.0.0.10")
    assert ctx.store.get("recon.hosts") == ["10.0.0.10", "10.0.0.50"]
    assert ctx.store.get("recon.open_ports") == {"10.0.0.50": [80], "10.0.0.10": [22]}
    rec = ctx.store.annotation("recon")
    assert rec["hosts_alive"] == 9 and rec["target"] == "10.0.0.0/24"     # main record kept
    assert rec["rescans"] and rec["rescans"][0]["target"] == "10.0.0.10"


def test_campaign_is_always_closed(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("boom") if kind != "ping" else None)
    ctx, net, lan = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, prep=prep)
    assert lan.passive.stopped is True
    m = ReconNmap()
    assert getattr(m, "_campaign", None) is None


def test_the_appliance_itself_is_never_a_result(tmp_path, monkeypatch):
    # FakeLAN's own address is 10.0.0.2; even if nmap reported it, it is not recorded.
    net_hosts = dict(NET3)
    net_hosts["10.0.0.2"] = {"tcp": {22: _open("ssh")}}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), net_hosts,
                       ping_up={"10.0.0.2"})
    assert "10.0.0.2" not in _assets(ctx)
    assert all("10.0.0.2" not in c["hosts"].split() for c in net.calls if c["kind"] != "ping")


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _fh(tcp=None, state="up", hostname="", hostscript=None, osmatch=None, udp=None):
    protos = {}
    if tcp is not None:
        protos["tcp"] = tcp
    if udp is not None:
        protos["udp"] = udp
    h = FakeHost(state=state, protocols=protos, hostname=hostname, osmatch=osmatch,
                 addresses={"ipv4": "10.0.0.8"})
    if hostscript:
        h["hostscript"] = hostscript
    return h


def test_merged_scan_keeps_the_best_state_and_the_richest_record():
    a = FakeScanner({"10.0.0.8": _fh({22: {"state": "open", "name": "ssh"},
                                      80: {"state": "filtered", "name": "http"},
                                      443: {"state": "closed", "name": "https"}})})
    b = FakeScanner({"10.0.0.8": _fh({22: {"state": "open", "name": "ssh", "product": "OpenSSH",
                                           "script": {"ssh-hostkey": "k"}},
                                      80: {"state": "open", "name": "http"},
                                      443: {"state": "filtered", "name": "https"},
                                      8080: {"state": "open", "name": "http-proxy"}},
                                     hostname="box", hostscript=[{"id": "nbstat", "output": "x"}]),
                     "10.0.0.9": _fh({}, state="down")})
    m = _MergedScan([a, None, b])
    assert sorted(m.all_hosts()) == ["10.0.0.8", "10.0.0.9"]
    h = m["10.0.0.8"]
    assert h.state() == "up" and h.hostname() == "box" and h.all_protocols() == ["tcp"]
    assert h["tcp"][22]["product"] == "OpenSSH" and h["tcp"][22]["script"] == {"ssh-hostkey": "k"}
    assert h["tcp"][80]["state"] == "open"            # an answer beats silence
    assert h["tcp"][443]["state"] == "closed"         # closed beats filtered
    assert h["tcp"][8080]["state"] == "open"
    assert h["hostscript"] == [{"id": "nbstat", "output": "x"}]
    assert m["10.0.0.9"].state() == "down"
    assert "10.0.0.8" in m and "10.0.0.7" not in m
    with pytest.raises(KeyError):
        m["10.0.0.7"]
    only = _MergedScan([a, b], only="10.0.0.8")
    assert only.all_hosts() == ["10.0.0.8"]
    assert _MergedScan([], only="10.0.0.8").all_hosts() == []
    assert _MergedScan(None).all_hosts() == []


def test_merged_scan_earlier_scanner_wins_ties_and_scripts_merge():
    a = FakeScanner({"10.0.0.8": _fh({80: {"state": "open", "name": "http", "product": "nginx",
                                           "script": {"http-title": "A"}}})})
    b = FakeScanner({"10.0.0.8": _fh({80: {"state": "open", "name": "http", "product": "apache",
                                           "version": "2.4", "script": {"http-title": "B",
                                                                        "http-server-header": "S"}}})})
    port = _MergedScan([a, b])["10.0.0.8"]["tcp"][80]
    assert port["product"] == "nginx" and port["version"] == "2.4"
    assert port["script"] == {"http-title": "A", "http-server-header": "S"}


def test_merged_scan_survives_a_broken_scanner():
    class Broken:
        def all_hosts(self):
            raise RuntimeError("nope")

    class Odd:
        def all_hosts(self):
            return ["10.0.0.8"]

        def __getitem__(self, h):
            return object()                            # not a host record at all

    good = FakeScanner({"10.0.0.8": _fh({22: {"state": "open"}})})
    m = _MergedScan([Broken(), Odd(), good])
    assert m["10.0.0.8"]["tcp"][22]["state"] == "open"


def test_balanced_chunks():
    assert _balanced([], 5) == []
    assert _balanced(list("abcdefg"), 3) == [["a", "b", "c"], ["d", "e"], ["f", "g"]]
    assert _balanced(list("abc"), 10) == [["a", "b", "c"]]
    assert _balanced(list("abc"), 0) == [["a"], ["b"], ["c"]]
    big = _balanced(list(range(100)), 24)
    assert len(big) == 5 and {len(c) for c in big} == {20}


def test_port_text():
    assert _port_text(("all", None)) == "all 65535 ports"
    assert _port_text(("top", 100)) == "top-100 ports"
    assert _port_text(("custom", "22,80")) == "ports 22,80"
    assert _port_text(("custom", portsets.priority_tcp([]))).endswith("selected ports")
    assert _port_text(None) == "ports"


def test_salvage_scanner_keeps_completed_hosts_of_a_killed_nmap():
    cut = _TIMEDOUT_XML.split("<host timedout")[0]              # killed mid-run
    sc = ReconNmap._salvage_scanner(cut)
    assert sc is not None and sc.all_hosts() == ["10.0.0.10"]
    assert sc["10.0.0.10"]["tcp"][22]["state"] == "open"
    assert ReconNmap._salvage_scanner(cut.encode()) is not None
    for junk in (None, "", b"", "not xml", "<nmaprun>", 12345):
        assert ReconNmap._salvage_scanner(junk) is None


def test_single_ip_helper():
    f = ReconNmap._single_ip
    assert f("10.0.0.5") == "10.0.0.5" and f(" 10.0.0.5/32 ") == "10.0.0.5"
    assert f("10.0.0.0/24") == "" and f("host.example") == "" and f("") == "" and f(None) == ""


def test_arg_builders_for_the_new_stages(tmp_path):
    m = ReconNmap()
    plan = recon_mod._resolve_plan(
        make_ctx(tmp_path, nmap_fast=False, nmap_scan_type="syn,udp").config, "10.0.0.0/24", True)
    tcp_plan = {**plan, "techniques": ["-sS"]}
    fast = m._fast_args(tcp_plan, ports=("custom", "22,80"), skip_ping="send-ip",
                        min_rate=300, max_rate=450).split()
    assert fast[:3] == ["-sS", "-Pn", "--send-ip"] and "-sV" not in fast and "-O" not in fast
    assert "--min-rate" in fast and "--max-rate" in fast
    assert "-Pn" in m._fast_args(tcp_plan, skip_ping="pn").split()
    assert "--send-ip" not in m._fast_args(tcp_plan, skip_ping="pn").split()
    sv = m._sv_args(plan, "22,80", skip_ping="send-ip", hosts=6)
    assert "--min-hostgroup 6" in sv and "--max-os-tries 2" in sv and "-sU" not in sv.split()
    assert "--host-timeout 1200s" in sv
    one = m._sv_args(plan, "22,80")
    assert "--min-hostgroup" not in one and "-Pn" not in one.split()
    udp = m._udp_args(plan, skip_ping="pn", hosts=3)
    assert udp.split()[0] == "-sU" and "-sS" not in udp.split() and "-O" not in udp.split()
    assert "-p U:" in udp and "--min-hostgroup 3" in udp and "--host-timeout 1200s" in udp
    solo = m._udp_args({**plan, "techniques": ["-sU"]}, udp_only=True)
    assert "--top-ports 1000" in solo
    ident = m._identity_args(plan, "pn")
    assert "--send-ip" not in ident.split() and "-Pn" in ident.split()


def test_an_interim_record_writes_the_asset_but_no_findings(tmp_path):
    # The store hides exact duplicates, so check the contract at its source: a finding
    # written from half-finished data could carry a label the final record corrects.
    ctx = make_ctx(tmp_path)
    m = ReconNmap()
    rec = m._collect(ctx, FakeScanner({"10.0.0.8": _fh({22: _open("ssh")})}), "10.0.0.8")
    assert m._emit(ctx, "10.0.0.8", rec, findings=False) == 1
    assert _assets(ctx)["10.0.0.8"].open_ports == [22] and ctx.store.findings() == []
    m._emit(ctx, "10.0.0.8", rec)
    assert _titles(ctx, "open_service") == ["ssh (22/tcp) open"]


def _osmatch(name, kind):
    return [{"name": name, "accuracy": "96", "osclass": [{"type": kind}]}]


def test_generic_nmap_class_never_outranks_a_specific_answer(tmp_path):
    ctx, m = make_ctx(tmp_path), ReconNmap()

    def collect(tcp, name, kind):
        return m._collect(ctx, FakeScanner({"10.0.0.8": _fh(
            tcp, osmatch=_osmatch(name, kind))}), "10.0.0.8")
    esp = {6053: _open("x11"), 3232: _open("unknown")}
    assert "ESPHome" in collect(esp, "Some plug (lwIP)", "specialized")["device"]["device_type"]
    win = collect({445: _open("microsoft-ds")}, "Microsoft Windows 11 21H2", "general purpose")
    assert win["device"]["device_type"] == "Windows computer"
    assert win["device"]["device_confidence"] == "high"
    bare = collect({}, "lwIP 1.4.0 or earlier", "general purpose")["device"]       # no computer
    assert bare["device_type"] == "IoT device" and "lwIP 1.4.0" in bare["device_reasoning"]
    # a specific nmap class still wins, and a generic one is kept when nothing is better
    assert collect({80: _open("http")}, "HP LaserJet", "printer")["device"]["device_type"] == "Printer"
    assert collect({22: _open("ssh")}, "Linux 5.4", "general purpose")["device"][
        "device_type"] == "Computer / general-purpose host"


@pytest.mark.parametrize("maker, os_guess, cpes", [
    ("Haier", "lwIP 1.4.1", ["cpe:/a:lwip_project:lwip:1.4"]),
    ("Philips Lighting BV", "Philips Hue Bridge (lwIP 1.4.1)",
     ["cpe:/h:philips:hue_bridge", "cpe:/a:lwip_project:lwip:1.4"])])
def test_a_gadget_nmap_only_borrowed_the_name_of_is_not_recorded(
        tmp_path, monkeypatch, maker, os_guess, cpes):
    from core import nmap_xml
    guess = "Philips Hue Bridge (lwIP 1.4.1)"
    monkeypatch.setattr(ReconNmap, "_vendor", lambda self, *a, **k: maker)
    sc = FakeScanner({"10.0.0.8": _fh({80: _open("http")}, osmatch=_osmatch(guess, "specialized"))})
    sc._sentinel_extras = nmap_xml.NmapRun(hosts={"10.0.0.8": nmap_xml.HostExtra(
        mac="A8:BB:CC:00:00:08",
        os_cpes=["cpe:/h:philips:hue_bridge", "cpe:/a:lwip_project:lwip:1.4"])})
    rec = ReconNmap()._collect(make_ctx(tmp_path), sc, "10.0.0.8")
    assert rec["os_guess"] == os_guess and rec["os_accuracy"] == 96
    assert os_guess in rec["device"]["device_reasoning"]
    assert rec["extra"]["nmap"]["os_cpes"] == cpes
    assert rec["extra"]["nmap"].get("os_guess", os_guess) == guess      # nmap's own words are kept


def test_what_the_host_says_it_runs_beats_the_stack_fingerprint(tmp_path, monkeypatch):
    from core import identity
    real = identity.identify
    monkeypatch.setattr(identity, "identify",
                        lambda *a, **k: {**real(*a, **k), "os": "ESPHome 1.2.3"})
    rec = ReconNmap()._collect(make_ctx(tmp_path), FakeScanner({"10.0.0.8": _fh(
        {80: _open("http")}, osmatch=_osmatch("Some plug", "specialized"))}), "10.0.0.8")
    assert rec["os_guess"] == "ESPHome 1.2.3" and rec["os_accuracy"] is None


def test_home_assistant_port_pair_names_the_hub(tmp_path):
    def kind(*ports):
        rec = ReconNmap()._collect(make_ctx(tmp_path), FakeScanner({"10.0.0.8": _fh(
            {p: _open("http") for p in ports})}), "10.0.0.8")
        return rec["device"]["device_type"]
    assert "Home Assistant" in kind(111, 4357, 8123)      # not "NAS" because of port 111
    assert "Home Assistant" not in kind(8123)             # one port alone proves nothing


def test_ports_are_saved_after_every_sweep_call_not_at_the_end(tmp_path, monkeypatch):
    seen = []

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            if kind == "sweep" and "-p-" in args.split():        # the long tier is starting
                saved = json.loads((tmp_path / "t.json").read_text())
                seen.append({a["ip"]: a["open_ports"] for a in saved["assets"]})
            return None
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep,
                       nmap_all_ports=True, nmap_fast=True)
    assert seen and seen[0]["10.0.0.10"] == [22] and seen[0]["10.0.0.11"] == [6053]
    # interim saves add no findings: still one per service at the end
    svc = [(f.target, f.title) for f in ctx.store.findings() if f.type == "open_service"]
    assert len(svc) == len(set(svc)) == 5


# --------------------------------------------------------------------------- #
# regressions from the adversarial review of the engine
# --------------------------------------------------------------------------- #
def _sweep_raw(**rows):
    return _raw({k.replace("_", "."): v for k, v in rows.items()})


def test_a_host_that_answers_no_port_probe_is_unknown_not_empty(tmp_path, monkeypatch):
    # -Pn makes nmap call every address "up"; only its port totals show who answered.
    def prep(ctx, lan, net):
        net.raw["sweep"] = _raw({"10.0.0.1": ("closed", 1000), "10.0.0.10": ("closed", 1000),
                                 "10.0.0.11": ("closed", 1000), "10.0.0.12": ("filtered", 1000)})
    net_hosts = {**NET3, "10.0.0.12": {"tcp": {}}}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), net_hosts, prep=prep)
    note = [f for f in ctx.store.findings() if "answered none of the port probes" in f.title]
    assert len(note) == 1 and "10.0.0.12" in note[0].detail and "unknown" in note[0].detail
    assert "10.0.0.10" not in note[0].detail
    rec = ctx.store.annotation("recon")
    assert rec["no_port_answer"] == ["10.0.0.12"] and rec["not_port_scanned"] == []


def test_ack_scan_answers_count_as_answers():
    from core import nmap_xml
    run = nmap_xml.parse(_raw({"10.0.0.8": ("unfiltered", 1000), "10.0.0.9": ("filtered", 1000)}))
    assert run.hosts["10.0.0.8"].responded() and not run.hosts["10.0.0.9"].responded()


def test_a_timed_out_host_gets_one_sweep_of_its_own(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            _raw({"10.0.0.1": ("closed", 9), "10.0.0.10": "timedout", "10.0.0.12": ("closed", 9)})
            if "-p-" in args.split() and " " in hosts else None)
    ctx, net, _ = _everything(tmp_path, monkeypatch, prep)
    solo = [c for c in _wide(net) if c["hosts"] == "10.0.0.10"]
    assert len(solo) == 1 and "--host-timeout 3600s" in solo[0]["arguments"]
    assert ctx.store.annotation("recon")["sweep_timed_out"] == []     # the retry finished
    assert not [t for t in _titles(ctx) if "ran out of time during the port sweep" in t]


def test_nmap_that_quits_half_way_is_not_a_clean_scan(tmp_path, monkeypatch):
    # nmap closes its XML properly even on a fatal error; python-nmap then says "fine".
    fatal = _raw({"10.0.0.1": ("closed", 9)}).replace(
        '<finished time="1" elapsed="1"/>',
        '<finished time="1" elapsed="1" exit="error" errormsg="pcap_open_live failed"/>')

    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: fatal if "-p-" in args.split() else None
    ctx, net, _ = _everything(tmp_path, monkeypatch, prep)
    note = [f for f in ctx.store.findings() if "Port sweep incomplete" in f.title]
    assert len(note) == 1 and "pcap_open_live failed" in note[0].detail
    assert "full_tcp" not in KnownHosts.path_for(ctx.config).read_text()   # never "done"
    assert _assets(ctx)["10.0.0.10"].open_ports == [22]                    # priority tier kept


def test_a_lost_service_batch_is_retried_then_reported(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("killed") if kind == "services" and
            (prep.always or "-O" in args.split()) else None)
    prep.always = False
    kw = dict(nmap_fast=False, nmap_privileged=True, nmap_identity=False)
    ctx, net, _ = _run(tmp_path / "a", monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep, **kw)
    svc = net.of("services")
    assert len(svc) == 3 and all("-O" not in c["arguments"].split() for c in svc[1:])
    assert sorted(h for c in svc[1:] for h in c["hosts"].split()) == sorted(NET3)   # in halves
    assert _assets(ctx)["10.0.0.10"].ports[0]["product"] == "OpenSSH"
    assert not [t for t in _titles(ctx) if "Service detection incomplete" in t]
    prep.always = True
    ctx, net, _ = _run(tmp_path / "b", monkeypatch, _lan_hosts(10, 11, 12), NET3, prep=prep, **kw)
    note = [f for f in ctx.store.findings() if "Service detection incomplete on 4" in f.title]
    assert len(note) == 1 and "killed" in note[0].detail
    rec = ctx.store.annotation("recon")
    assert rec["service_detail_failed"] == sorted(NET3) and rec["hosts_with_service_detail"] == 0


def test_a_tarpit_cannot_hold_up_the_service_batch(tmp_path, monkeypatch):
    many = {p: _open("tcpwrapped") for p in portsets.top_tcp(1000)[:400]}
    net_hosts = {GW: {"tcp": {80: _open("http")}}, "10.0.0.10": {"tcp": many}}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), net_hosts, nmap_fast=False)
    svc = {c["hosts"]: c["arguments"] for c in net.of("services")}
    assert "-p 80 " in svc["10.0.0.1"] + " "
    spec = svc["10.0.0.10"].split("-p ")[1].split()[0]
    assert len(portsets.expand(spec)) == 100
    assert len(_assets(ctx)["10.0.0.10"].open_ports) == 400            # all still recorded
    assert [f for f in ctx.store.findings() if f.title.startswith("400 TCP ports appear open")]


def test_operator_udp_ports_are_probed_and_recorded(tmp_path, monkeypatch):
    net_hosts = {GW: {"tcp": {22: _open("ssh")}, "udp": {47808: _open("bacnet")}}}
    kw = dict(nmap_fast=False, nmap_scan_type="syn,udp", nmap_privileged=True, nmap_identity=False)
    ctx, net, _ = _run(tmp_path / "a", monkeypatch, _lan_hosts(), net_hosts,
                       nmap_port_spec="T:22,U:47808", **kw)
    assert "-p 22 " in net.of("sweep")[0]["arguments"] + " "
    assert "-p U:47808" in net.of("udp")[0]["arguments"]
    assert _assets(ctx)[GW].open_ports == [22, 47808]
    assert ctx.store.annotation("recon")["udp_ports"] == "ports 47808"
    # only UDP ports named: no TCP sweep, and no complaint about missing TCP
    ctx, net, _ = _run(tmp_path / "b", monkeypatch, _lan_hosts(), net_hosts,
                       nmap_port_spec="U:47808", **kw)
    assert not net.of("sweep") and not net.of("services")
    assert not [t for t in _titles(ctx) if "could not be port-scanned" in t]
    # a huge range is capped for UDP (it would never finish)
    ctx, net, _ = _run(tmp_path / "c", monkeypatch, _lan_hosts(), net_hosts,
                       nmap_port_spec="1-20000", **kw)
    assert len(net.of("udp")[0]["arguments"].split("-p U:")[1].split()[0].split(",")) <= 200


def test_host_known_only_by_its_name_reply_is_scanned(tmp_path, monkeypatch):
    # One routed host that drops pings but answers NetBIOS: it is alive, scan it.
    net_hosts = {"192.0.2.9": {"tcp": {445: _open("microsoft-ds")},
                               "udp": {137: _open("netbios-ns")},
                               "hostscript": [{"id": "nbstat", "output": _NBSTAT}]}}
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(), net_hosts, target="192.0.2.9",
                       nmap_privileged=True)
    sweep = net.of("sweep")[0]
    assert sweep["hosts"] == "192.0.2.9" and "-Pn" in sweep["arguments"].split()
    a = _assets(ctx)["192.0.2.9"]
    assert a.open_ports == [137, 445] and a.discovered_by == ["name-reply"]


def test_first_and_last_address_of_a_sub_range_are_hosts(tmp_path, monkeypatch):
    # 10.0.0.64/26 inside the connected 10.0.0.0/24: .64 and .127 are ordinary hosts.
    lan_hosts = {**_lan_hosts(), "10.0.0.64": {"mac": mac(64)}, "10.0.0.127": {"mac": mac(127)}}
    net_hosts = {ip: {"tcp": {22: _open("ssh")}} for ip in ("10.0.0.64", "10.0.0.127")}
    ctx, net, _ = _run(tmp_path, monkeypatch, lan_hosts, net_hosts, target="10.0.0.64/26")
    assert set(_assets(ctx)) == {"10.0.0.64", "10.0.0.127"}
    edge = ReconNmap._network_edge_ips
    assert edge("10.0.0.0/25") == {"10.0.0.0"} and edge("10.0.0.0/24") == {"10.0.0.0", "10.0.0.255"}
    assert edge("192.0.2.0/26") == {"192.0.2.0", "192.0.2.63"}        # routed: its own edges
    assert edge("10.0.0.0/16") >= {"10.0.0.0", "10.0.255.255", "10.0.0.255"}


def test_an_address_range_is_many_hosts_not_one(tmp_path, monkeypatch):
    """10.0.0.10-12 used to take the path of a single host: a quick check, and whoever
    did not answer it was dropped without a word."""
    from core import scope
    monkeypatch.setattr(scope, "local_ips", lambda *a, **k: {"10.0.0.2"})

    def prep(ctx, lan, net):
        ctx.store.add_asset(ip="10.0.0.12", alive=True, discovered_by=["passive"])
        ctx.store.add_asset(ip="10.0.0.13", alive=True, discovered_by=["passive"])  # not asked for
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, target="10.0.0.10-12",
                       prep=prep)
    found = _assets(ctx)
    assert {ip: a.open_ports for ip, a in found.items() if ip != "10.0.0.13"} == {
        "10.0.0.10": [22], "10.0.0.11": [6053], "10.0.0.12": [8123]}
    assert not found["10.0.0.13"].open_ports
    assert ctx.store.annotation("discovery")["hosts"] == 3
    assert ctx.store.annotation("network") == {
        "gateway": "", "scanner_ips": [], "lans": ["10.0.0.0/24"]}
    swept = {h for c in net.of("sweep") for h in c["hosts"].split()}
    assert swept == {"10.0.0.10", "10.0.0.11", "10.0.0.12"}


@pytest.mark.parametrize("target, count, single", [
    ("10.0.0.1-50", 50, ""), ("10.0.0.0-255", 256, ""), ("10.0.0.7-7", 1, "10.0.0.7"),
    ("10.0.0.0/24", 256, ""), ("10.0.0.7", 1, "10.0.0.7"), ("10.0.0.7/32", 1, "10.0.0.7"),
    ("nas.example", 0, ""), ("10.0.0.7 10.0.0.9", 0, ""), ("", 0, ""), ("2001:db8::/120", 256, ""),
])
def test_what_a_target_stands_for(target, count, single):
    assert recon_mod._address_count(target) == count
    assert recon_mod._is_multi_host_target(target) is (count > 1)
    assert recon_mod._is_large_target(target) is (count >= 256)
    assert ReconNmap._single_ip(target) == single


def test_a_range_has_no_network_addresses_of_its_own(tmp_path, monkeypatch):
    monkeypatch.setattr(hd, "default_backend", lambda: FakeLAN(_lan_hosts()))
    edge = ReconNmap._network_edge_ips
    assert edge("10.0.0.0-255") == {"10.0.0.0", "10.0.0.255"}          # those of the LAN
    assert edge("10.0.0.5-60") == set() and edge("192.0.2.0-63") == set()
    from core import scope
    monkeypatch.setattr(scope, "local_ips", lambda *a, **k: {"10.0.0.2", "100.64.0.9"})
    assert ReconNmap._exclude_arg("10.0.0.5-60") == ""
    assert ReconNmap._exclude_arg("10.0.0.0-9") == " --exclude 10.0.0.0,10.0.0.2"
    assert ReconNmap()._excluded_in("10.0.0.0-9") == {"10.0.0.0", "10.0.0.2"}
    assert ReconNmap()._excluded_in("10.0.0.2") == set()


def test_own_address_is_excluded_from_ranges_of_every_shape(monkeypatch):
    from core import scope
    monkeypatch.setattr(scope, "local_ips", lambda *a, **k: {"10.0.0.2"})
    f = ReconNmap._exclude_arg
    assert "10.0.0.2" in f("10.0.0.2/31") and "10.0.0.2" in f("10.0.0.1-50")
    assert f("10.0.0.2") == "" and f("10.0.0.2/32") == "" and f("host-1.example") == ""


def test_ipv6_target_is_refused_not_reported_empty(tmp_path, monkeypatch):
    for i, target in enumerate(("2001:db8::1", "2001:db8::/120")):
        ctx, net, _ = _run(tmp_path / str(i), monkeypatch, _lan_hosts(), {}, target=target)
        assert net.calls == []
        assert [t for t in _titles(ctx) if "IPv6 targets are not supported" in t]


def test_failed_ping_of_a_routed_range_is_reported(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("nmap died") if kind == "ping" and "/" in hosts else None)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, target="10.0.0.0/16", prep=prep)
    assert "10.0.0.10" in _assets(ctx)
    gap = [f for f in ctx.store.findings() if f.title == "Host discovery incomplete"]
    assert len(gap) == 1 and "10.0" in gap[0].detail and "nmap died" in gap[0].detail


def test_65535_top_ports_means_all_ports(tmp_path):
    # The dashboard's saved default. nmap's --top-ports stops at its ~8400 known ports.
    plan = recon_mod._resolve_plan(make_ctx(tmp_path, nmap_top_ports=65535).config,
                                   "10.0.0.0/24", True)
    assert plan["ports"] == ("all", None) and plan["min_rate_derived"]
    assert recon_mod._resolve_plan(make_ctx(tmp_path, nmap_top_ports=5000).config,
                                   "10.0.0.0/24", True)["ports"] == ("top", 5000)


def test_a_wide_custom_range_gets_the_same_protections_but_is_not_widened(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10, 11, 12), NET3, nmap_fast=True,
                       nmap_port_spec="1-7000", nmap_privileged=True, nmap_identity=False)
    first, *rest = net.of("sweep")
    assert max(_probed_tcp(first["arguments"])) <= 7000 and 22 in _probed_tcp(first["arguments"])
    assert all("-p 1-7000" in c["arguments"] for c in rest)
    assert [c["hosts"] for c in rest if "--max-rate 400" in c["arguments"]] == ["10.0.0.11"]
    assert _assets(ctx)["10.0.0.12"].open_ports == []                  # 8123 is out of range


def test_gentle_timing_gets_enough_time():
    # a probe and three retries per port, at 10, 30 or 100 packets a second
    t = recon_mod._effective_host_timeout
    base = {"timeout": 300, "broad_timeout_floor": 1800}
    assert t({**base, "timing": "0", "ports": ("top", 1000)}) == 400
    assert t({**base, "timing": "2", "ports": ("top", 10000)}) == 900          # the usual floor
    assert t({**base, "timing": "0", "ports": ("top", 10000)}) == 4000
    assert t({**base, "timing": "4", "ports": ("top", 1000)}) == 300
    assert t({**base, "timing": "2", "ports": ("custom", "22,80")}) == 300
    assert t({**base, "timing": "2", "timeout": 0, "ports": ("top", 1000)}) == 0


def test_insane_timing_with_the_timeout_off_really_has_none(tmp_path):
    cfg = make_ctx(tmp_path, nmap_timing="5", nmap_timeout=0).config
    args = recon_mod._args_from_plan(recon_mod._resolve_plan(cfg, "10.0.0.5", True))
    assert "--host-timeout 0" in args


def test_raw_range_without_ping_sweeps_responders_in_full(tmp_path, monkeypatch):
    fake_hosts = {"10.0.0.8": {"tcp": {22: _open("ssh")}}, "10.0.0.9": {"tcp": {}}}

    class Net(FakeNet):
        pass
    net = Net(fake_hosts)
    net.raw["sweep"] = _raw({"10.0.0.8": ("closed", 9), "10.0.0.9": ("filtered", 9)})
    expand = net.__call__

    def factory():
        sc = expand()
        real = sc.scan

        def scan(hosts=None, arguments=None, **kw):
            return real(hosts=("10.0.0.8 10.0.0.9" if "/" in hosts else hosts),
                        arguments=arguments, **kw)
        sc.scan = scan
        return sc
    monkeypatch.setattr(nmap, "PortScanner", factory)
    ctx = make_ctx(tmp_path, nmap_pn=True, nmap_all_ports=True, nmap_fast=True)
    ReconNmap().run(ctx)
    wide = _wide(net)
    assert [c["hosts"] for c in wide] == ["10.0.0.8"]                  # not the dead address
    assert "--max-hostgroup 32" in net.of("sweep")[0]["arguments"]
    assert [t for t in _titles(ctx) if "limited to addresses that answered" in t]
    assert set(_assets(ctx)) == {"10.0.0.8"}


def test_single_host_main_scan_keeps_its_full_coverage_record(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, target="10.0.0.10")
    rec = ctx.store.annotation("recon")
    assert rec["target"] == "10.0.0.10" and rec["hosts_port_scanned"] == 1 and rec["stages"]


def test_a_probed_service_retires_the_guess_made_from_its_port(tmp_path):
    store = make_ctx(tmp_path).store
    store.add_asset(ip="10.0.0.8", ports=[{"port": 8123, "proto": "tcp", "service": "http",
                    "hint": "Home Assistant", "service_source": "port-table",
                    "service_nmap": "polipo"}])
    store.add_asset(ip="10.0.0.8", ports=[{"port": 8123, "proto": "tcp", "service": "http",
                                           "product": "nginx", "method": "probed"}])
    port, = store.assets()[0].ports
    assert port["product"] == "nginx"
    assert not {"hint", "service_source", "service_nmap"} & set(port)


def test_an_overheard_host_the_port_scan_reached_is_not_called_unreachable(tmp_path, monkeypatch):
    lan_hosts = _lan_hosts(10)
    lan_hosts["10.0.0.11"] = {"mac": mac(11), "broadcast": False, "unicast": False}

    def prep(ctx, lan, net):
        lan.passive.queue.append({"10.0.0.11": mac(11)})
    ctx, net, _ = _run(tmp_path, monkeypatch, lan_hosts, NET3, prep=prep)
    assert _assets(ctx)["10.0.0.11"].open_ports == [6053]
    assert not [f for f in ctx.store.findings() if f.type == "host_unconfirmed"]


def _classify(*a, **k):
    return recon_mod._classify(*a, **k)


def test_https_is_not_reported_as_plaintext(tmp_path):
    from core import nmap_xml
    raw = _raw({"10.0.0.8": ("closed", 9)}).replace("<ports>", (
        '<ports><port protocol="tcp" portid="8443"><state state="open" reason="syn-ack"/>'
        '<service name="http" product="nginx" tunnel="ssl" method="probed" conf="10"/></port>'))
    sc = FakeScanner({"10.0.0.8": _fh({8443: _open("http", "nginx")})})
    sc._sentinel_extras = nmap_xml.parse(raw)
    ctx = make_ctx(tmp_path)
    ReconNmap()._record_host(ctx, sc, "10.0.0.8", False)
    f, = [f for f in ctx.store.findings() if f.type == "open_service"]
    assert f.severity == "info" and "TLS" in f.detail and "Plaintext" not in f.detail
    assert _classify(80, "http", "http")[1] == "Plaintext HTTP (no TLS)"


def test_a_port_number_guess_is_worded_as_a_guess(tmp_path, monkeypatch):
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(11, 12), NET3)
    detail = {f.target: f.detail for f in ctx.store.findings() if f.type == "open_service"}
    assert "not verified" in detail["10.0.0.12"] and "Plaintext" not in detail["10.0.0.12"]
    assert "not verified" in detail["10.0.0.11"]


def test_a_port_that_closed_during_the_scan_is_not_called_a_timeout(tmp_path):
    ctx, m = make_ctx(tmp_path), ReconNmap()
    sweep = FakeScanner({"10.0.0.8": _fh({22: _open("ssh"), 5000: _open("upnp"), 81: _open("x")})})
    service = FakeScanner({"10.0.0.8": _fh({22: _open("ssh", "OpenSSH"),
                                            5000: {"state": "closed", "name": "upnp"}})})
    m._record_host(ctx, service, "10.0.0.8", False, base_scanner=sweep)
    notes = {p["port"]: p.get("note", "") for p in ctx.store.assets()[0].ports}
    assert "closed when its service was checked" in notes[5000] and notes[81] == ""
    assert m._stage3_restored == 1                              # 81 only: it got no answer


def test_when_no_port_was_scanned_the_report_says_why(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("sudo: a password is required") if kind == "sweep" else None)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, prep=prep)
    f, = [f for f in ctx.store.findings() if f.title.startswith("Partial recon")]
    assert "sudo: a password is required" in f.detail and f.severity == "low"
    rec = ctx.store.annotation("recon")
    assert rec["not_port_scanned"] == ["10.0.0.1", "10.0.0.10"] and rec["hosts_port_scanned"] == 0
    assert ctx.store.annotation("discovery")["hosts"] == 2


def test_a_known_vendor_is_paced_before_any_port_is_known(tmp_path, monkeypatch):
    monkeypatch.setitem(VENDORS, "020000", "Espressif Inc.")
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, nmap_fast=True)
    sweep, = net.of("sweep")
    assert "--max-rate 400" in sweep["arguments"] and "--max-retries 2" in sweep["arguments"]


def test_insane_timing_is_lowered_on_a_wifi_path_even_for_one_host(tmp_path, monkeypatch):
    cfg = make_ctx(tmp_path, nmap_timing="5").config
    monkeypatch.setattr(recon_mod, "_route_is_wireless", lambda t: True)
    plan = recon_mod._resolve_plan(cfg, "10.0.0.5", True)
    assert plan["timing"] == "4" and plan["timing_clamped"] and plan["wireless"]
    monkeypatch.setattr(recon_mod, "_route_is_wireless", lambda t: False)
    assert recon_mod._resolve_plan(cfg, "10.0.0.5", True)["timing"] == "5"


@pytest.mark.parametrize("kind", ["sweep", "services", "udp"])
def test_hosts_finished_before_nmap_died_are_salvaged(tmp_path, monkeypatch, kind):
    cut = _TIMEDOUT_XML.split("<host timedout")[0]               # .10 done, then killed
    if kind == "udp":
        cut = cut.replace('protocol="tcp" portid="22"', 'protocol="udp" portid="161"')

    def prep(ctx, lan, net):
        net.raw[kind] = cut                                     # what nmap had written so far
        net.on_call = lambda k, hosts, args: RuntimeError("killed") if k == kind else None
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), {**NET3, "10.0.0.10": {
        "tcp": {22: _open("ssh")}, "udp": {161: _open("snmp")}}}, prep=prep, nmap_fast=False,
        nmap_scan_type="syn,udp", nmap_privileged=True, nmap_identity=False)
    a = _assets(ctx)["10.0.0.10"]
    if kind == "udp":
        assert 161 in a.open_ports
    else:
        assert 22 in a.open_ports


def test_names_without_a_script_database_are_not_trusted(monkeypatch):
    from core import nse
    monkeypatch.setattr(nse, "script_db", lambda path="": {})
    for risky in ("vulners", "whois-ip", "*", "http-*", "all"):
        assert recon_mod._script_arg(risky) == "", risky
    assert "vulners" not in recon_mod._script_arg("default,vulners")


def test_stop_ends_the_scan_between_calls_and_keeps_what_was_found(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        ctx.should_stop = lambda: "sweep" in net.kinds()          # pressed during the sweep
    ctx, net, _ = _everything(tmp_path, monkeypatch, prep)
    assert net.kinds().count("sweep") == 1 and "services" not in net.kinds()
    assert _assets(ctx)["10.0.0.10"].open_ports == [22]
    assert "Recon was stopped before it finished" in _titles(ctx)
    assert ctx.store.annotation("recon")["stopped"] is True


def test_a_follow_up_for_several_hosts_scans_them_all_without_a_ping(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        ctx.trigger = {"rule": "x"}
        ctx.store.add_asset(ip="10.0.0.12", alive=True, discovered_by=["passive"])
        ctx.store.annotate("recon", {"target": "10.0.0.0/24", "hosts_alive": 9})
    lan_hosts = _lan_hosts(10)                                    # .12 does not answer ARP
    ctx, net, _ = _run(tmp_path, monkeypatch, lan_hosts, NET3, target="10.0.0.12 10.0.0.10",
                       prep=prep)
    assert "ping" not in net.kinds()
    assert sorted(" ".join(c["hosts"] for c in net.of("sweep")).split()) == ["10.0.0.10", "10.0.0.12"]
    assert all("-Pn" in c["arguments"].split() for c in net.of("sweep"))
    rec = ctx.store.annotation("recon")
    assert rec["hosts_alive"] == 9
    assert {r["target"]: r["services"] for r in rec["rescans"]} == {"10.0.0.10": 1, "10.0.0.12": 1}


def test_a_host_seen_by_a_passive_sensor_is_scanned_even_if_discovery_misses_it(tmp_path, monkeypatch):
    def prep(ctx, lan, net):
        ctx.store.add_asset(ip="10.0.0.12", alive=True, discovered_by=["passive"])
        ctx.store.add_asset(ip="02:00:00:00:00:77", kind="wifi_client", alive=True)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3, prep=prep)
    assert _assets(ctx)["10.0.0.12"].open_ports == [8123]
    assert ctx.store.annotation("discovery")["hosts"] == 3


def test_the_run_records_gateway_and_scanner(tmp_path, monkeypatch):
    from core import scope
    monkeypatch.setattr(scope, "local_ips", lambda *a, **k: {"10.0.0.2", "100.64.0.9"})
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), NET3)
    assert ctx.store.annotation("network") == {
        "gateway": GW, "scanner_ips": ["10.0.0.2"], "lans": ["10.0.0.0/24"]}


# --------------------------------------------------------------------------- #
# not harming the network (a real incident: a long sweep of seven ESPs took four
# OTHER devices off the Wi-Fi)
# --------------------------------------------------------------------------- #
def _wifi(monkeypatch):
    monkeypatch.setattr(recon_mod, "_route_is_wireless", lambda t: True)
    monkeypatch.setattr(recon_mod, "_BREAKER_PAUSE_S", 0)


def test_small_devices_get_no_full_range_sweep_by_default(tmp_path, monkeypatch):
    ctx, net, _ = _everything(tmp_path, monkeypatch, nmap_full_sweep_small_devices=False)
    assert all("10.0.0.11" not in c["hosts"].split() for c in _wide(net)) and _wide(net)
    first = net.of("sweep")[0]
    assert "10.0.0.11" in first["hosts"].split()                    # the short list: yes
    assert _assets(ctx)["10.0.0.11"].open_ports == [6053]
    note, = [f for f in ctx.store.findings() if "Full port range not swept on 1" in f.title]
    assert "10.0.0.11" in note.detail and "Full port sweep on small devices" in note.detail
    assert ctx.store.annotation("recon")["small_devices_spared"] == ["10.0.0.11"]
    assert recon_mod.Severity.INFO == note.severity


def test_an_operator_rate_does_not_lift_the_small_device_rule(tmp_path, monkeypatch):
    ctx, net, _ = _everything(tmp_path, monkeypatch, nmap_full_sweep_small_devices=False,
                              nmap_min_rate=5000)
    assert all("10.0.0.11" not in c["hosts"].split() for c in _wide(net))
    ctx, net, _ = _everything(tmp_path / "b", monkeypatch, nmap_min_rate=5000)
    esp, = [c for c in _wide(net) if c["hosts"] == "10.0.0.11"]
    assert "--max-rate 400" in esp["arguments"] and "5000" not in esp["arguments"]


def test_nothing_exceeds_the_wifi_ceiling_and_no_call_runs_long(monkeypatch):
    m = ReconNmap()
    hosts = [f"10.0.0.{n}" for n in range(1, 24)]
    plan = {**_WIDE, "wireless": True}
    chunks = m._chunks(plan, ("all", None), hosts, {"10.0.0.5", "10.0.0.6"},
                       {"10.0.0.7", "10.0.0.8", "10.0.0.9"}, True, True)
    assert sorted(h for c in chunks for h in c["hosts"]) == sorted(hosts)
    for c in chunks:
        assert 0 < c["max_rate"] <= 800 and c["min_rate"] <= c["max_rate"]
        # 4 minutes per call, unless a single host alone needs longer
        assert 65535 * len(c["hosts"]) / c["min_rate"] <= 241 or len(c["hosts"]) == 1
    assert [c["retries"] for c in chunks if c["silent"]] and all(
        c["retries"] == 0 for c in chunks if c["silent"])
    short = m._chunks({**plan, "ports": ("top", 1000)}, ("top", 1000), hosts, set(), set(),
                      False, True)
    assert [c["max_rate"] for c in short] == [800]
    wired = m._chunks(_WIDE, ("all", None), hosts, set(), set(), True, True)
    assert all(c["max_rate"] == 0 for c in wired)


@pytest.mark.parametrize("cfg", [
    dict(nmap_pn=True), dict(nmap_host_discovery=False), dict(nmap_two_phase=False),
    dict(nmap_two_phase=False, nmap_pn=True)])
@pytest.mark.parametrize("ports", [dict(nmap_top_ports=1000), dict(nmap_all_ports=True)])
def test_a_scan_that_starts_from_the_raw_range_keeps_the_ceiling_too(tmp_path, monkeypatch,
                                                                     cfg, ports):
    def rates(root, **over):
        ctx, net, _ = _run(tmp_path / root, monkeypatch, _lan_hosts(10, 11, 12), NET3,
                           **cfg, **ports, **over)
        calls = [c["arguments"].split() for c in net.of("sweep")]
        assert calls
        return [{a: int(c[c.index(a) + 1]) for a in ("--min-rate", "--max-rate") if a in c}
                for c in calls]
    cfg = {**cfg, "nmap_fast": True}
    assert all("--max-rate" not in r or r["--max-rate"] == 400 for r in rates("wired"))
    _wifi(monkeypatch)
    for r in rates("wifi"):
        assert r["--max-rate"] <= 800 and r.get("--min-rate", 0) <= r["--max-rate"]
    # an operator who sets a higher rate gets that rate, and nothing above it
    own = rates("own", nmap_min_rate=2000)
    assert {(2000, 2000)} <= {(r.get("--min-rate"), r.get("--max-rate")) for r in own}
    assert all("--max-rate" in r for r in own)


def test_one_call_for_everything_fits_its_groups_to_the_wifi():
    plan = {**_WIDE, "wireless": True, "techniques": ["-sS"], "ping_only": False,
            "timeout": 1800, "timing": "4", "broad_timeout_floor": 1800}
    assert _WIDE["ports"] == ("all", None)
    got = recon_mod._paced(plan)
    assert (got["max_rate"], got["min_rate"], got["max_hostgroup"]) == (800, 800, 10)
    # ten hosts share 800 packets/s: each is through in half its own time
    assert 10 * 65535 / 800 <= 0.5 * 1800
    assert recon_mod._paced({**plan, "techniques": ["-sU"]})["max_rate"] == 300
    assert recon_mod._paced({**plan, "wireless": False}) == {**plan, "wireless": False}
    assert "max_rate" not in recon_mod._paced({**plan, "ping_only": True})


def test_udp_over_wifi_is_capped(tmp_path):
    plan = recon_mod._resolve_plan(make_ctx(tmp_path, nmap_scan_type="syn,udp").config,
                                   "10.0.0.0/24", True)
    assert "--max-rate 300" in ReconNmap()._udp_args({**plan, "wireless": True})
    assert "--max-rate" not in ReconNmap()._udp_args({**plan, "wireless": False})


MANY = {f"10.0.0.{n}": {"tcp": {22: _open("ssh")}} for n in range(10, 20)}


def _incident(tmp_path, monkeypatch, victims, after=1, recover=False, **cfg):
    """Ten hosts; `victims` stop answering once `after` long calls have run."""
    _wifi(monkeypatch)

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            long_calls = len(_wide(net))
            if kind == "health" and long_calls >= after:
                checks = len([c for c in net.of("health")])
                for v in victims:
                    if recover and checks > after + 1:
                        net.hosts[v]["hide"] = set()
                    else:
                        net.hosts[v]["hide"] = {"health"}
            return None
        net.on_call = on_call
    hosts = {ip: dict(h) for ip, h in MANY.items()}
    return _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)), {GW: {"tcp": {}}, **hosts},
                prep=prep, nmap_all_ports=True, nmap_fast=True, nmap_privileged=True,
                nmap_identity=False, **cfg)


def test_the_long_sweep_ends_when_other_devices_drop_off(tmp_path, monkeypatch):
    victims = ["10.0.0.18", "10.0.0.19"]                      # not even swept yet
    ctx, net, _ = _incident(tmp_path, monkeypatch, victims)
    assert len(_wide(net)) == 1                               # nothing after the first call
    f, = [f for f in ctx.store.findings() if f.type == "scan_side_effect"]
    assert f.title.startswith("Long port sweep ended early: 2 device(s)")
    assert "10.0.0.18, 10.0.0.19" in f.detail and f.severity == "medium"
    rec = ctx.store.annotation("recon")
    assert rec["stopped_answering"] == victims and "10.0.0.19" in rec["long_sweep_unfinished"]
    assert "full_tcp" not in json.dumps(json.loads(
        KnownHosts.path_for(ctx.config).read_text())["lans"].popitem()[1]["hosts"]["10.0.0.19"])
    assert len(_assets(ctx)) == 11                            # and every host is still reported


def test_a_hiccup_does_not_end_the_sweep(tmp_path, monkeypatch):
    # two hosts miss one check but answer again after the pause
    ctx, net, _ = _incident(tmp_path / "a", monkeypatch, ["10.0.0.18", "10.0.0.19"], recover=True)
    swept = {h for c in _wide(net) for h in c["hosts"].split()}
    assert swept == {GW, *MANY} and not [f for f in ctx.store.findings()
                                         if f.type == "scan_side_effect"]
    assert len(net.of("health")) >= len(_wide(net))           # it really was checked
    # one of ten hosts leaving is not an incident either (somebody took a phone away)
    ctx, net, _ = _incident(tmp_path / "b", monkeypatch, ["10.0.0.19"])
    assert {h for c in _wide(net) for h in c["hosts"].split()} == {GW, *MANY}


def test_devices_that_only_forgot_our_address_do_not_end_the_sweep(tmp_path, monkeypatch):
    """Seen live: five minutes into the scan eight devices no longer knew the appliance's
    address and could not answer. They were fine, and one direct question each showed it."""
    from tests.core.test_hostdisc_hold import HoldLAN
    _wifi(monkeypatch)
    victims, since = ("10.0.0.18", "10.0.0.19"), []

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            if kind == "health" and _wide(net):
                since.append(len(lan.probe_calls))
                asked = {ip for call in lan.probe_calls[since[0]:] for ip, _mac in call}
                for v in victims:
                    net.hosts[v]["hide"] = set() if v in asked else {"health"}
            return None
        net.on_call = on_call
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)),
                       {GW: {"tcp": {}}, **{ip: dict(h) for ip, h in MANY.items()}}, prep=prep,
                       lan_cls=HoldLAN, nmap_all_ports=True, nmap_fast=True,
                       nmap_privileged=True, nmap_identity=False)
    assert {h for c in _wide(net) for h in c["hosts"].split()} == {GW, *MANY}
    assert not [f for f in ctx.store.findings() if f.type == "scan_side_effect"]


def test_devices_lost_during_the_last_call_are_reported_too(tmp_path, monkeypatch):
    calls = 6                                                 # 11 hosts, two per call
    ctx, net, _ = _incident(tmp_path, monkeypatch, ["10.0.0.18", "10.0.0.19"], after=calls)
    assert len(_wide(net)) == calls
    f, = [f for f in ctx.store.findings() if f.type == "scan_side_effect"]
    assert f.title.startswith("2 device(s) stopped answering")
    assert ctx.store.annotation("recon")["long_sweep_unfinished"] == []


def test_a_health_check_that_fails_itself_proves_nothing(tmp_path, monkeypatch):
    _wifi(monkeypatch)

    def prep(ctx, lan, net):
        # the first check works (so there is something to compare with), later ones break
        net.on_call = lambda kind, hosts, args: (
            RuntimeError("x") if kind == "health" and len(net.of("health")) > 1 else None)
    ctx, net, _ = _run(tmp_path, monkeypatch, _lan_hosts(*range(10, 20)),
                       {GW: {"tcp": {}}, **{k: dict(v) for k, v in MANY.items()}}, prep=prep,
                       nmap_all_ports=True, nmap_fast=True, nmap_privileged=True,
                       nmap_identity=False)
    assert len(net.of("health")) > 1
    assert {h for c in _wide(net) for h in c["hosts"].split()} == {GW, *MANY}
    assert not [f for f in ctx.store.findings() if f.type == "scan_side_effect"]


def test_found_hosts_are_held_for_the_whole_scan_and_released_after(tmp_path, monkeypatch):
    from tests.core.test_hostdisc_hold import HoldLAN
    states = {}

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            states[kind] = {st for _m, st in lan.table.values() if st in ("REACHABLE", "STALE")}
            return None
        net.on_call = on_call
    ctx, net, lan = _run(tmp_path, monkeypatch, _lan_hosts(10, 11), NET3, prep=prep,
                         lan_cls=HoldLAN, nmap_fast=False)
    assert states["sweep"] == states["services"] == {"REACHABLE"}
    assert lan.log[0][0] == "REACHABLE" and lan.log[-1][0] == "STALE"
    # not the gateway: if its hardware address changed while it was held, the appliance
    # would talk to the old one until the scan ends, and its owner could not reach it
    assert set(lan.log[-1][1]) == {"10.0.0.10", "10.0.0.11"}


def test_the_readout_names_the_limits(tmp_path, monkeypatch):
    _wifi(monkeypatch)
    cfg = make_ctx(tmp_path, nmap_all_ports=True).config
    r = recon_mod.effective_recon(cfg, "10.0.0.0/24")
    assert r["max_rate"] == 800 and r["small_devices"] == "priority and IoT ports only"
    cfg.nmap_full_sweep_small_devices = True
    assert recon_mod.effective_recon(cfg, "10.0.0.0/24")["small_devices"] == "full range"
    top = recon_mod.effective_recon(make_ctx(tmp_path).config, "10.0.0.0/24")
    assert top["small_devices"] == ""


def test_discovery_rate_counts_addresses_not_connect_probes(tmp_path, monkeypatch):
    def rate(root, **cfg):
        ctx, net, _ = _run(tmp_path / root, monkeypatch, _lan_hosts(10), NET3,
                           nmap_ping_only=True, nmap_discovery_plan="standard", **cfg)
        ping, = [c for c in net.of("ping")][:1]
        return int(ping["arguments"].split("--max-rate ")[1].split()[0])
    base = hd.plan_for("standard").nmap_rate
    assert rate("root", nmap_privileged=True) == base
    assert rate("user") == 2 * base                       # two connect probes per address
    assert rate("deep", nmap_thorough_discovery=True) == 19 * base


def test_the_readout_is_right_for_one_host_and_without_ping(tmp_path):
    def text(target, **cfg):
        return recon_mod.effective_recon(
            make_ctx(tmp_path, nmap_privileged=True, **cfg).config, target)
    one = text("10.0.0.5")
    assert "one host" in one["discovery"] and "sweeps" not in one["discovery"] and one["identity"]
    assert "nmap's own ping" == text("10.0.0.5", nmap_discovery_plan="classic")["discovery"]
    assert "ARP sweeps" in text("10.0.0.0/24")["discovery"]
    assert text("10.0.0.0/24", nmap_pn=True)["identity"] is False      # no names under -Pn
    assert text("10.0.0.5", nmap_pn=True)["identity"] is True


# --- what the scripts said ----------------------------------------------------------
_SLOWLORIS = ("\n  VULNERABLE:\n  Slowloris DOS attack\n    State: LIKELY VULNERABLE\n"
              "    IDs:  CVE:CVE-2007-6750\n" + "      Slowloris keeps connections open.\n" * 90)
_CRASHED = "ERROR: Script execution failed (use -d to debug)"
_NO_SV = "\n  WARNING: this script depends on Nmap's service/version detection (-sV)\n"


def _scripted(tmp_path, tcp, hostscript=None):
    """Recon's final record of one host whose ports had these scripts run on them."""
    ctx, m = make_ctx(tmp_path), ReconNmap()
    sc = FakeScanner({"10.0.0.8": _fh({p: {**_open("http"), "script": scripts}
                                       for p, scripts in tcp.items()}, hostscript=hostscript)})
    return ctx, lambda: m._record_host(ctx, sc, "10.0.0.8", False)


def test_a_script_that_calls_a_host_vulnerable_makes_one_finding(tmp_path):
    ctx, record = _scripted(tmp_path, {80: {"http-slowloris-check": _SLOWLORIS}})
    record(), record()                                   # a rescan does not repeat it
    f, = [f for f in ctx.store.findings() if f.type == "nse_vuln"]
    assert (f.title, f.severity) == ("Likely: Slowloris DOS attack (80/tcp)", "low")
    assert f.tags == ["nse", "http-slowloris-check", "vuln", "cve:CVE-2007-6750", "port:80"]
    assert f.evidence == "nmap --script http-slowloris-check"
    assert ctx.store.annotation("nse") == {
        "verdicts": {"http-slowloris-check": {"10.0.0.8": [80]}}}
    assert "http-slowloris-check (80/tcp)" in _assets(ctx)["10.0.0.8"].scripts


def test_a_verdict_beyond_the_cut_of_the_stored_text_counts(tmp_path):
    late = "x" * 3000 + "\n  VULNERABLE:\n  Hole\n    State: VULNERABLE\n"
    ctx, record = _scripted(tmp_path, {}, [{"id": "smb-vuln-zz", "output": late}])
    record()
    assert [f.title for f in ctx.store.findings() if f.type == "nse_vuln"] == ["Hole"]


def test_an_interim_record_gives_no_verdict_yet(tmp_path):
    ctx, m = make_ctx(tmp_path), ReconNmap()
    sc = FakeScanner({"10.0.0.8": _fh({80: {**_open("http"), "script": {
        "http-slowloris-check": _SLOWLORIS, "http-vuln-cve2099-0001": _CRASHED}}})})
    m._emit(ctx, "10.0.0.8", m._collect(ctx, sc, "10.0.0.8"), findings=False)
    assert ctx.store.findings() == [] and ctx.store.annotation("nse") is None


def test_script_output_without_a_result_is_not_shown_as_a_fact(tmp_path, monkeypatch):
    monkeypatch.setattr("core.nse.script_db", lambda path="": {
        "http-vuln-cve2099-0001": frozenset({"vuln"}), "http-backup-finder": frozenset({"safe"})})
    clean = "\n  NOT VULNERABLE:\n  Hole\n    State: NOT VULNERABLE\n"
    ctx, record = _scripted(tmp_path, {80: {
        "http-vuln-cve2099-0001": _CRASHED, "http-backup-finder": _CRASHED,
        "http-security-headers": "", "http-malware-host": "false", "unusual-port": _NO_SV,
        "http-server-header": "<empty>", "http-title": "ERROR: no such page",
        "http-zz-hole": clean, "http-date": "Thu, 01 Jan 2099"}},
        [{"id": "msrpc-enum", "output": "Could not negotiate a connection:SMB: ERROR"},
         {"id": "smb-mbenum", "output": "\n  ERROR: Failed to connect to browser service"},
         {"id": "smb2-time", "output": "date: 2099-01-01"}])
    record()
    a = _assets(ctx)["10.0.0.8"]
    assert set(a.scripts) == {"http-title (80/tcp)", "http-zz-hole (80/tcp)", "http-date (80/tcp)",
                              "smb2-time"}
    assert a.http == {"title": "ERROR: no such page"}            # the page's own words
    # Only the vulnerability check leaves a gap worth a note, and that is no module error.
    f, = [f for f in ctx.store.findings() if f.type != "open_service"]
    assert (f.type, f.severity, f.title) == ("module_status", "info",
                                             "NSE vulnerability check not done")
    assert f.detail.startswith("http-vuln-cve2099-0001 crashed on 10.0.0.8:80 during recon.")


def test_a_vulnerability_check_that_could_not_test_leaves_a_note(tmp_path, monkeypatch):
    monkeypatch.setattr("core.nse.script_db", lambda path="": {"http-zz-hole": frozenset({"vuln"})})
    unknown = "\n  VULNERABLE:\n  Hole\n    State: UNKNOWN (unable to test)\n"
    ctx, record = _scripted(tmp_path, {80: {"http-zz-hole": unknown}})
    record()
    f, = [f for f in ctx.store.findings() if f.type != "open_service"]
    assert (f.type, f.title) == ("module_status", "NSE vulnerability check not done")
    assert "gave up on 10.0.0.8:80 (VULNERABLE: Hole State: UNKNOWN (unable to test))" in f.detail
    assert not _assets(ctx)["10.0.0.8"].scripts and ctx.store.annotation("nse") is None


def test_an_uptime_shorter_than_the_host_was_seen_is_dropped(tmp_path):
    import time

    from core import nmap_xml
    seen = time.time() - 7200                            # it first answered two hours ago

    def uptime(booted, known=True):
        ctx = make_ctx(tmp_path)
        ctx.store.set("recon.first_seen", {"10.0.0.8": seen} if known else {})
        fh = _fh({22: _open("ssh")})
        fh["uptime"] = {"seconds": "131", "lastboot": time.ctime(booted) if booted else ""}
        sc = FakeScanner({"10.0.0.8": fh})
        sc._sentinel_extras = nmap_xml.NmapRun(hosts={"10.0.0.8": nmap_xml.HostExtra(
            uptime_s=131)})
        merged = recon_mod._MergedScan([sc], ReconNmap._extras, only="10.0.0.8")
        rec = ReconNmap()._collect(ctx, merged, "10.0.0.8")
        return (rec["extra"].get("nmap") or {}).get("uptime_s")
    assert uptime(seen + 7000) is None
    assert uptime(seen - 86400) == 131 and uptime(seen + 20) == 131
    assert uptime(seen + 7000, known=False) == 131 and uptime(None) == 131    # nothing to compare


def test_the_time_of_the_first_answer_is_kept_for_the_whole_run(tmp_path, monkeypatch):
    import time
    before = time.time()
    ctx, _net, _ = _run(tmp_path, monkeypatch, _lan_hosts(10), dict(NET3))
    first = ctx.store.get("recon.first_seen")
    assert set(first) >= {GW, "10.0.0.10"} and all(before <= t <= time.time() + 60
                                                   for t in first.values())


def test_the_class_of_a_borrowed_gadget_name_is_no_answer(tmp_path, monkeypatch):
    guess = "Ubiquiti USW-Flex switch (lwIP 2.1.0 - 2.2.0)"

    def device(maker):
        monkeypatch.setattr(ReconNmap, "_vendor", lambda self, *a, **k: maker)
        rec = ReconNmap()._collect(make_ctx(tmp_path), FakeScanner({"10.0.0.8": FakeHost(
            state="up", addresses={"ipv4": "10.0.0.8", "mac": "02:00:00:00:00:08"},
            osmatch=_osmatch(guess, "switch"))}), "10.0.0.8")
        return rec["device"]["device_type"], rec["device"]["device_confidence"]
    assert device("Some Appliance Maker") == ("IoT device", "medium")
    assert device("Ubiquiti Inc") == ("Switch", "high")          # that is what it is


# --- a device that changes its address during the scan ------------------------------
def _joins(tmp_path, monkeypatch, macs):
    """The hosts of NET3, and `macs` {address: MAC} that join during the service pass."""
    lan_hosts = _lan_hosts(10, 11)
    for ip, addr in macs.items():
        lan_hosts[ip] = {"mac": addr, "broadcast": False, "unicast": False}

    def prep(ctx, lan, net):
        def on_call(kind, hosts, args):
            if kind == "services":
                lan.table.update({ip: (addr, "REACHABLE") for ip, addr in macs.items()})
            return None
        net.on_call = on_call
    ctx, _net, _ = _run(tmp_path, monkeypatch, lan_hosts, dict(NET3), prep=prep,
                        nmap_fast=False, nmap_discovery_plan="thorough")
    return ctx, {f.type: f for f in ctx.store.findings()}


def test_a_known_device_at_a_new_address_did_not_appear(tmp_path, monkeypatch):
    ctx, found = _joins(tmp_path, monkeypatch, {"10.0.0.20": mac(10), "10.0.0.21": mac(21)})
    assert "10.0.0.21" in found["host_late"].detail and "10.0.0.20" not in found["host_late"].detail
    assert found["host_late"].title.startswith("1 host(s)")
    moved = found["known_host_moved"]
    assert "the device at 10.0.0.10 was later also seen at 10.0.0.20" in moved.detail
    assert "repeater" in moved.detail                     # it may be another device after all
    assert moved.title.startswith("1 device(s)") and moved.evidence == "moved=10.0.0.10>10.0.0.20"
    rec = ctx.store.annotation("recon")
    assert rec["late"] == ["10.0.0.20", "10.0.0.21"] and rec["moved"] == {"10.0.0.20": "10.0.0.10"}
    assert {"10.0.0.10", "10.0.0.20"} <= set(_assets(ctx))        # both records stay


def test_a_repeaters_mac_does_not_make_two_devices_one(tmp_path, monkeypatch):
    _ctx, found = _joins(tmp_path, monkeypatch, {"10.0.0.20": mac(10), "10.0.0.21": mac(10)})
    assert "known_host_moved" not in found
    assert found["host_late"].title.startswith("2 host(s)")


def test_a_device_that_moved_did_not_fall_asleep(tmp_path):
    def said(moved):
        ctx, m = make_ctx(tmp_path), ReconNmap()
        m._sweep_timeouts, m._no_first, m._not_finished = [], set(), []
        m._dropped_off, m._went_quiet, m._tripped_before = [], set(), False
        m._full_silent, m._not_swept_note = ["10.0.0.7", "10.0.0.9"], ""
        m._no_arp, m._no_reply = [], []
        m._sweep_gaps(ctx, "10.0.0.0/24", {}, moved)
        f, = ctx.store.findings()
        assert f.title.startswith("2 host(s)")
        assert "unknown, not closed: 10.0.0.7, 10.0.0.9." in f.detail
        return f.detail
    assert said({}).endswith(" A device that fell asleep does that.")
    both = said({"10.0.0.3": "10.0.0.7"})
    assert "10.0.0.7 at 10.0.0.3." in both and both.endswith("fell asleep does that too: 10.0.0.9.")
    assert "asleep" not in said({"10.0.0.3": "10.0.0.7", "10.0.0.5": "10.0.0.9"})
