# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""On-demand + background target discovery for the scan launcher.

Two modes (chosen by a Settings toggle):
  (a) **on-demand** (default): a bounded Wi-Fi sweep (airodump-ng) or a quick
      host discovery, run when the operator clicks "scan for targets"; returns a
      selectable list that fills the target field.
  (b) **background**: a dedicated monitor adapter continuously refreshes a live
      target list (shown busy in the interfaces panel). This REQUIRES a second
      monitor adapter; with only one present it falls back to mode (a) with a
      clear note — never a dead toggle, never blocking scans.

Every Wi-Fi operation claims its adapter through the Part A registry and the
central ``interface_safety_check()``, and releases it (restoring managed mode)
on finish AND on error — an abandoned discovery never holds the radio. Host
discovery runs the engine the real scan uses (``core.hostdisc``) on a short plan
and shares its per-LAN memory, so what one finds the other knows about.

A Wi-Fi sweep covers both bands: 5 GHz with a second adapter at the same time, with
the same one when it hears both, else by a passive search for networks.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import logging
import math
import os
import random
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, List, Optional

from core import adapters, airodump, airsearch, bands, hostdisc, orchestrator
from core import scope as scope_mod
from core.state import LOAN_WAIT, interface_safety_check
from core.triggers import scope_edges
from dashboard import interfaces as interfaces_mod
from plugins.red.wifi_scan import _parse_airodump_csv   # pure CSV parser (reused)

log = logging.getLogger("sentinel.discovery")

DISCOVERY_DEFAULT_SECONDS = 12
DISCOVERY_MIN_SECONDS = 1
DISCOVERY_MAX_SECONDS = 120
DISCOVERY_RUN_ID = "target-discovery"
DISCOVERY_LABEL = "Target discovery (Wi-Fi)"
BACKGROUND_RUN_ID = "background-monitor"
BACKGROUND_LABEL = "Background target monitor"
BACKGROUND_STALE_S = 15


# --------------------------------------------------------------------------- #
# interface selection helpers (built on the Part A / B1 registry + panel)
# --------------------------------------------------------------------------- #
def monitor_capable_ifaces(config, registry) -> List[dict]:
    """Present, monitor-capable Wi-Fi interfaces that are NOT the default-route/
    SSH interface (either free-selectable or busy)."""
    return [c for c in interfaces_mod.monitor_interface_choices(config, registry)
            if c["capable"] and not c["unsafe"]]


def pick_free_monitor_iface(config, registry, exclude=()) -> Optional[str]:
    """A free one; of several the least capable, so that the others stay free for more."""
    free = [c["iface"] for c in interfaces_mod.monitor_interface_choices(config, registry)
            if c["selectable"] and c["iface"] not in exclude]
    there = adapters.abilities()
    return min(free, key=lambda i: len(there[i].channels) if i in there else 0, default=None)


def clamp_seconds(seconds) -> int:
    try:
        n = int(seconds)
    except (TypeError, ValueError):
        return DISCOVERY_DEFAULT_SECONDS
    return max(DISCOVERY_MIN_SECONDS, min(n, DISCOVERY_MAX_SECONDS))


def effective_discovery_mode(mode: str, config, registry):
    """Resolve the configured mode against the hardware actually present.

    background requires 2+ monitor adapters; otherwise it falls back to
    on-demand with a note (so the toggle is never dead and scans never block).
    Returns (effective_mode, note)."""
    caps = monitor_capable_ifaces(config, registry)
    if mode == "background":
        if len(caps) >= 2:
            return ("background", "")
        return ("on_demand",
                "Background monitor requires a second monitor adapter "
                f"({len(caps)} present) — using on-demand discovery.")
    return ("on_demand", "")


# --------------------------------------------------------------------------- #
# Wi-Fi discovery (bounded airodump sweep)
# --------------------------------------------------------------------------- #
def _disc_base(config) -> Path:
    base = Path(getattr(config, "captures_dir", ".") )
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        base = Path(tempfile.gettempdir())
    return base


def _hop(iface: str, band: str = "") -> List[str]:
    """What airodump-ng has to be told so that it visits the channels of this adapter on 5 GHz
    too, or only those of one band. By itself it hops over 2.4 GHz, and never leaves it."""
    a = adapters.abilities().get(iface)
    there = [c for c in (a.channels if a else ())
             if airodump.takes(c) and band in ("", bands.band(c))]
    return ["-c", ",".join(map(str, there))] if any(c > 14 for c in there) else []


def _run_airodump(iface: str, outdir: Path, seconds: int, band: str = "") -> None:
    """Bounded, PASSIVE airodump-ng sweep writing CSV to `outdir`. No injection/
    deauth options. Stopped with SIGINT so airodump writes a final CSV and frees
    the interface."""
    prefix = str(outdir / "disc")
    args = interfaces_mod._priv(["airodump-ng", "--output-format", "csv",
                                 "--write-interval", "1", "-w", prefix,
                                 *_hop(iface, band), iface])
    try:
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        raise RuntimeError("airodump-ng not found")
    try:
        proc.wait(timeout=max(1, seconds))
    except subprocess.TimeoutExpired:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.terminate()


def _read_csv(outdir: Path) -> str:
    best = ""
    try:
        for p in sorted(Path(outdir).glob("*.csv")):
            if ".kismet" in p.name or ".log" in p.name:
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            if "BSSID," in txt and len(txt) >= len(best):
                best = txt
    except OSError:
        return best
    return best


def _shape_wifi_targets(aps: List[dict], clients: List[dict]) -> List[dict]:
    """Shape parsed APs/clients into selectable target rows (value fills the
    target field; display is human-readable)."""
    out = []
    for ap in aps:
        bssid = ap.get("bssid", "")
        if not bssid:
            continue
        ssid = ap.get("essid", "") or "<hidden>"
        out.append({
            "kind": "ap", "value": bssid,
            "display": f"{ssid}  ·  {bssid}  ·  ch {ap.get('channel', '?') or '?'}"
                       f"  ·  {ap.get('encryption', '')}  ·  {ap.get('signal', '')} dBm",
            "ssid": ap.get("essid", ""), "bssid": bssid,
            "channel": ap.get("channel", ""), "signal": ap.get("signal", ""),
        })
    for cl in clients:
        mac = cl.get("mac", "")
        if not mac:
            continue
        out.append({
            "kind": "client", "value": mac,
            "display": f"client  ·  {mac}  ·  {cl.get('signal', '')} dBm",
            "signal": cl.get("signal", ""),
        })
    return out


def discover_wifi(config, registry, seconds, iface: Optional[str] = None, *,
                  run_id: str = DISCOVERY_RUN_ID, label: str = DISCOVERY_LABEL,
                  airodump_fn: Optional[Callable] = None,
                  set_mode_fn: Optional[Callable] = None) -> dict:
    """Claim a free monitor adapter, set monitor, sweep for `seconds`, parse the
    discovered APs/clients, then restore managed + release (ALWAYS). A band that this
    adapter does not hear is covered at the same time, see _beside. Returns
    {ok, iface, seconds, targets, error}. Never raises."""
    seconds = clamp_seconds(seconds)
    sweep = dict(run_id=run_id, label=label, set_mode_fn=set_mode_fn
                 or interfaces_mod.set_interface_mode)
    iface = iface or pick_free_monitor_iface(config, registry)
    if not iface:
        return {"ok": False, "iface": "", "seconds": seconds, "targets": [],
                "error": "no free monitor-capable adapter available"}
    with ThreadPoolExecutor(1, "discovery") as pool:
        more = pool.submit(_beside, config, registry, seconds, iface,
                           airodump_fn=airodump_fn, **sweep)
        out = _sweep(config, registry, seconds, iface,
                     airodump_fn=airodump_fn or _run_airodump, **sweep)
        if out["ok"]:
            known = {t["value"] for t in out["targets"]}
            out["targets"] += [t for t in more.result() if t["value"] not in known]
    return out


def _beside(config, registry, seconds: int, iface: str, *, airodump_fn: Optional[Callable],
            **sweep) -> List[dict]:
    """What is on 5 GHz, when ``iface`` does not hear that: heard with a second adapter, else
    the networks that a search finds. Never raises; [] when neither is possible."""
    try:
        there = adapters.abilities()
        if iface in there and "5" in there[iface].bands():
            return []
        channel = next((c for a in there.values() if a.listen for c in a.channels if c > 14), 36)
        for other in adapters.pick(config, "listen", [channel])[0]:
            got = _sweep(config, registry, seconds, other, wait=LOAN_WAIT,
                         airodump_fn=airodump_fn or (lambda i, o, s: _run_airodump(i, o, s, "5")),
                         **sweep)
            if got["ok"]:
                return got["targets"]
        rows = airsearch.search(config, bands.on("5"), first=True).rows
        return _shape_wifi_targets([f.row() for f in rows], [])
    except Exception as e:  # noqa: BLE001 - the other band has its result all the same
        log.warning("nothing is known about 5 GHz: %s", e)
        return []


def _sweep(config, registry, seconds: int, iface: str, *, run_id: str, label: str,
           airodump_fn: Callable, set_mode_fn: Callable, wait: float = 0.0) -> dict:
    """discover_wifi with one adapter."""
    ok, reason = interface_safety_check(iface, run_id=run_id, reg=registry, wait=wait)
    if not ok:
        return {"ok": False, "iface": iface, "seconds": seconds, "targets": [],
                "error": reason}
    claimed, busy = registry.claim(iface, run_id, "monitor", label=label)
    if not claimed:
        return {"ok": False, "iface": iface, "seconds": seconds, "targets": [],
                "error": busy}

    # mkdtemp lives INSIDE the try so the finally always runs: if it raised (disk
    # full / read-only), the claim above would otherwise leak forever (pid is the
    # long-lived dashboard, so reset_dead never reaps it) and the exception would
    # escape, violating the "Never raises" contract.
    outdir = None
    try:
        outdir = Path(tempfile.mkdtemp(prefix="disc-", dir=str(_disc_base(config))))
        mok, mmsg = set_mode_fn(iface, "monitor")   # idempotent if already monitor
        if not mok:
            return {"ok": False, "iface": iface, "seconds": seconds, "targets": [],
                    "error": mmsg}
        airodump_fn(iface, outdir, seconds)
        aps, clients = _parse_airodump_csv(_read_csv(outdir))
        return {"ok": True, "iface": iface, "seconds": seconds, "error": "",
                "targets": _shape_wifi_targets(aps, clients)}
    except Exception as e:  # noqa: BLE001 — discovery must never crash the request
        return {"ok": False, "iface": iface, "seconds": seconds, "targets": [],
                "error": str(e)}
    finally:
        try:
            set_mode_fn(iface, "managed")            # restore managed (guaranteed)
        except Exception:  # noqa: BLE001
            pass
        registry.release(iface, run_id)              # release (guaranteed)
        if outdir is not None:
            shutil.rmtree(outdir, ignore_errors=True)


# --------------------------------------------------------------------------- #
# host discovery (the scan's own engine, core.hostdisc, on a short plan)
# --------------------------------------------------------------------------- #
# Soft limit for one host discovery. A /24 needs about 20 s: known hosts first, then
# one ARP sweep slow enough for Wi-Fi; what is left goes to the nmap pass. A step that
# is already running when time is up may add a few seconds.
HOST_SWEEP_SECONDS = 25
_HOST_SWEEP_MIN_S, _HOST_SWEEP_MAX_S = 20, 30
# The largest network that gets the ARP sweep: a /23. At that pace one run does not quite
# get through it, so each run goes through it in another order (see _AnyOrder).
_HOST_SWEEP_ADDRESSES = 510
# nmap gets on-link addresses in groups of this size (about 7 s each at worst). When time
# runs out, it is then known which of them were probed.
_NMAP_GROUP = 64
_NMAP_MIN_S = 3.0                   # with less than this left, do not start another call

# What a host's chip shows for each discovery method (full names in the tooltip).
_METHOD_TAGS = {
    hostdisc.ARP_UNICAST: "known", hostdisc.ARP_SWEEP: "ARP", hostdisc.NMAP_PING: "ping",
    hostdisc.PASSIVE: "heard", hostdisc.NEIGHBOUR: "in contact",
    hostdisc.NAME_REPLY: "named itself",
}


def default_subnet() -> str:
    """The network a scan page offers when nothing is typed, "" without one."""
    return scope_mod.uplink_network()


def _inside_scope(net, config):
    """The network to search: `net`, or for None what a blank target of a scan stands for.
    ValueError, in the words a scan is refused with, when the declared scope is unreadable or
    does not cover it, and when there is no single answer."""
    scope = list(getattr(config, "scope", None) or [])
    refused = scope_mod.unread_limit(scope) or (
        orchestrator.launch_scope(str(net), scope).error if net is not None else "")
    if refused:
        raise ValueError(refused)
    if net is not None:
        return net
    if config is None:                           # nothing says which network is meant
        raise ValueError("no network was given: enter the one to look at")
    try:
        found = orchestrator.network_here(config, default_subnet(), scope)
    except ValueError as e:
        raise ValueError(f"{e}: enter the one to look at") from None
    try:
        return ipaddress.ip_network(found, strict=False)
    except ValueError:                           # the whole scope is a range or a host name
        raise ValueError(f"the scope {found} is not a network: enter the part of it to look "
                         "at") from None


def offered_subnet(config) -> str:
    """What the search box starts with: the network a blank one stands for, "" without a
    single answer inside the declared scope."""
    try:
        return str(_inside_scope(None, config))
    except ValueError:
        return ""


class _TimeLimit:
    """The deadline of one host discovery, and whether it cut the work short."""

    def __init__(self, now: Callable[[], float], seconds: float) -> None:
        self.now = now
        self._end = now() + seconds
        self.cut = False

    def left(self) -> float:
        return self._end - self.now()

    def reached(self, need: float = 0.0) -> bool:
        """True when no more than `need` seconds are left."""
        if self.left() > need:
            return False
        self.cut = True
        return True


class _AnyOrder:
    """The engine's backend, sweeping in a different order each time. The engine goes from
    the first address to the last, so a sweep that runs out of time would leave out the
    same end of the network however often it is run. `asked`: the addresses probed."""

    def __init__(self, backend) -> None:
        self._backend = backend
        self.asked: set = set()

    def __getattr__(self, name: str):
        return getattr(self._backend, name)

    def neigh_probe(self, iface, pairs):
        ok, why = self._backend.neigh_probe(iface, pairs)
        if ok:
            self.asked.update(ip for ip, _mac in pairs)
        return ok, why

    def udp_poke(self, ips, rate, tick=None) -> int:
        order = random.sample(list(ips), len(ips))
        sent = self._backend.udp_poke(order, rate, tick)
        self.asked.update(order[:sent])
        return sent


def _host_failure(subnet: str, error: str) -> dict:
    return {"ok": False, "subnet": subnet, "targets": [], "error": error}


def _own_addresses(net) -> List[str]:
    """The appliance's own addresses inside `net`."""
    out = []
    for ip in scope_mod.local_ips():
        try:
            if ipaddress.ip_address(ip) in net:
                out.append(ip)
        except ValueError:
            continue
    return out


def _edge_addresses(net, backend) -> List[str]:
    """The network and broadcast addresses inside `net`. They belong to a real network,
    not to what was typed: the ends of a /25 cut out of a connected /24 are ordinary
    hosts, as they are for the real scan."""
    try:
        connected = [str(ln.network) for ln in backend.local_networks()]
    except Exception:  # noqa: BLE001 — unknown interfaces: assume the typed network's edges
        connected = []
    return [str(a) for a in scope_edges([str(net)], connected) if a in net]


def _host_plan(config, seconds: int, have_nmap: bool):
    """The engine's quick plan, held to `seconds` and to the configured switches. By itself
    that plan ends after a sweep that found nobody new, even one that failed; here nmap
    always gets its turn while there is time."""
    return dataclasses.replace(
        hostdisc.plan_for("quick"), budget_s=float(seconds), settle_s=3.0,
        min_rounds=2 if have_nmap else 1,
        max_sweep_addresses=_HOST_SWEEP_ADDRESSES, nmap=have_nmap,
        passive=bool(getattr(config, "nmap_discovery_passive", True)),
        use_known=bool(getattr(config, "nmap_discovery_memory", True)))


def _nmap_within(limit: _TimeLimit, config, exclude, backend: _AnyOrder, net) -> Callable:
    """An nmap ping pass over `net` for the engine that stays inside the time limit and, over
    Wi-Fi, under the ceiling of a scan. The on-link addresses it probed are added to
    `backend.asked`."""
    privileged = os.geteuid() == 0 or bool(getattr(config, "nmap_privileged", False))
    ceiling = hostdisc.WIFI_CEILING if hostdisc.route_is_wireless(str(net), backend) else 0

    def ping(specs, hints):
        found = hostdisc.PingHosts()
        onlink = bool(hints.get("onlink"))
        # Every n-th address, not consecutive blocks, and the groups in any order: if time
        # runs out, what is left unprobed is spread over the network and differs next time.
        n = math.ceil(len(specs) / _NMAP_GROUP) if onlink else 1
        for i in random.sample(range(n), n):
            if limit.reached(_NMAP_MIN_S):
                break
            run = hostdisc.nmap_ping_cli(privileged=privileged, exclude=exclude,
                                         timeout=limit.left(), ceiling=ceiling)
            try:
                part = run(specs[i::n], hints)
            except RuntimeError as e:
                if not found:
                    raise                   # the engine puts the reason on record
                found.problem = f"nmap ping pass failed: {e}; hosts may be missing"
                break                       # the next group would fare no better
            found.update(part)
            if limit.reached(0.05):
                break                       # nmap was stopped halfway: see _cut_note
            found.problem = found.problem or getattr(part, "problem", "")
            if onlink:
                backend.asked.update(specs[i::n])
        return found

    return ping


def _cut_note(seconds: int, res, asked: set) -> str:
    """What the time limit left undone. The addresses can be counted only where each one is
    probed by itself; a routed or very large network goes to nmap as a whole."""
    total = res.onlink_addresses
    left = total - len(asked | set(res.hosts))
    if left > 0 and total <= _HOST_SWEEP_ADDRESSES and not res.routed_specs:
        return (f"Stopped at the {seconds} s limit: {left} of {total} addresses were not "
                "checked. Run it again to check others, or start a full scan.")
    return f"Stopped at the {seconds} s limit; a full scan looks longer."


def _host_target(h) -> dict:
    return {"kind": "host", "value": h.ip, "display": h.ip, "methods": list(h.methods),
            "found_by": [hostdisc.METHOD_LABELS.get(m, m) for m in h.methods],
            "tag": " + ".join(_METHOD_TAGS.get(m, m) for m in h.methods)}


def discover_hosts(subnet: str, seconds: int = HOST_SWEEP_SECONDS, *, config=None,
                   backend=None, nmap_ping: Optional[Callable] = None) -> dict:
    """Which hosts of `subnet` are up right now? One short run of the scan's discovery
    engine, returned as a selectable list:

      {ok, subnet, error, note, elapsed_s,
       targets: [{kind: "host", value, display, methods, found_by, tag}]}

    `seconds` is a soft limit held to 20-30 s. The scope in `config` is kept to as a scan
    keeps to it, and the per-LAN host memory of that config is read and updated. `backend`
    and `nmap_ping` are test seams. Never raises."""
    subnet = str(subnet or "").strip()
    try:
        net = ipaddress.ip_network(subnet, strict=False) if subnet else None
    except ValueError:
        return _host_failure(subnet, f"invalid subnet: {subnet}")
    try:
        net = _inside_scope(net, config)
    except ValueError as e:
        return _host_failure(str(net or ""), str(e))
    if net.version != 4:
        return _host_failure(str(net), "quick host discovery covers IPv4 networks only")
    try:
        return _discover_hosts(net, seconds, config, backend, nmap_ping)
    except Exception as e:  # noqa: BLE001 — discovery must never crash the request
        log.exception("quick host discovery failed")
        return _host_failure(str(net), f"host discovery failed: {e}")


def _discover_hosts(net, seconds, config, backend, nmap_ping) -> dict:
    seconds = max(_HOST_SWEEP_MIN_S, min(clamp_seconds(seconds), _HOST_SWEEP_MAX_S))
    backend = _AnyOrder(backend or hostdisc.default_backend())
    own, edges = _own_addresses(net), _edge_addresses(net, backend)
    if net.num_addresses == 1 and (own or edges):
        return _host_failure(str(net), f"{net.network_address} is " + (
            "this appliance's own address" if own
            else "the network or broadcast address of the local network, not a host"))
    exclude = hostdisc.sort_ips({*own, *edges})
    have_nmap = nmap_ping is not None or shutil.which("nmap") is not None
    plan = _host_plan(config, seconds, have_nmap)
    known = (hostdisc.KnownHosts(hostdisc.KnownHosts.path_for(config))
             if config is not None and plan.use_known else None)
    limit = _TimeLimit(backend.now, seconds)
    res = hostdisc.discover(
        [str(net)], plan=plan, backend=backend, known=known, exclude=exclude,
        nmap_ping=nmap_ping or _nmap_within(limit, config, exclude, backend, net),
        progress=log.debug, should_stop=limit.reached)

    if not res.hosts:
        if not have_nmap and not res.onlink_addresses:
            return _host_failure(str(net), f"nmap is not installed and {net} is not directly "
                                 "connected, so there is no way to look for its hosts")
        for note in res.notes:
            if note.startswith("campaign error"):
                return _host_failure(str(net), f"host discovery failed ({note})")
            if note.startswith("nmap ping pass failed") and not backend.asked:
                return _host_failure(str(net), "; ".join(       # not one address was asked
                    n for n in res.notes if " failed: " in n))
    notes = []
    if limit.cut:
        notes.append(_cut_note(seconds, res, backend.asked))
    if res.known_unresponsive:
        n = len(res.known_unresponsive)
        notes.append(f"{n} host{'' if n == 1 else 's'} seen before did not answer.")
    if not have_nmap:
        notes.append("nmap is not installed, so hosts were looked for without it.")
    notes += [n[:1].upper() + n[1:] + "." for n in res.notes]
    return {"ok": True, "subnet": str(net), "error": "", "note": " ".join(notes),
            "elapsed_s": round(res.elapsed_s, 1),
            "targets": [_host_target(res.hosts[ip]) for ip in res.live()]}


# --------------------------------------------------------------------------- #
# background monitor (mode b) — dedicates ONE adapter, leaves others free
# --------------------------------------------------------------------------- #
class BackgroundMonitor:
    """Holds a dedicated monitor adapter and refreshes a target list on poll.
    Only active when 2+ monitor adapters are present (checked by the caller via
    effective_discovery_mode); with one adapter it is never engaged."""

    def __init__(self, config, registry, sweep_fn: Optional[Callable] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self._config = config
        self._registry = registry
        self._clock = clock
        # sweep_fn(iface, seconds) -> {targets: [...]}; defaults to a real sweep
        # that keeps the adapter (no per-call claim/release — we hold it).
        self._sweep_fn = sweep_fn or self._default_sweep
        self._lock = threading.Lock()
        self._iface = ""
        self._targets: List[dict] = []
        self._ts = 0.0

    def _default_sweep(self, iface: str, seconds: int) -> dict:
        outdir = Path(tempfile.mkdtemp(prefix="bgmon-", dir=str(_disc_base(self._config))))
        try:
            _run_airodump(iface, outdir, seconds)
            aps, clients = _parse_airodump_csv(_read_csv(outdir))
            return {"targets": _shape_wifi_targets(aps, clients)}
        except Exception:  # noqa: BLE001
            return {"targets": []}
        finally:
            shutil.rmtree(outdir, ignore_errors=True)

    def refresh(self, seconds: int = 5) -> dict:
        """Ensure a dedicated adapter is claimed (leaving others free) and refresh
        the target list if stale. Returns {iface, targets, active}."""
        with self._lock:
            if not self._iface:
                iface = pick_free_monitor_iface(self._config, self._registry)
                if not iface:
                    return {"iface": "", "targets": list(self._targets), "active": False}
                claimed, _busy = self._registry.claim(
                    iface, BACKGROUND_RUN_ID, "monitor", label=BACKGROUND_LABEL)
                if not claimed:
                    return {"iface": "", "targets": list(self._targets), "active": False}
                self._iface = iface
            if (self._clock() - self._ts) >= BACKGROUND_STALE_S or not self._targets:
                result = self._sweep_fn(self._iface, seconds) or {}
                self._targets = list(result.get("targets", []))
                self._ts = self._clock()
            return {"iface": self._iface, "targets": list(self._targets), "active": True}

    def targets(self) -> List[dict]:
        with self._lock:
            return list(self._targets)

    def stop(self) -> None:
        """Release the dedicated adapter (on mode switch or shutdown)."""
        with self._lock:
            if self._iface:
                self._registry.release(self._iface, BACKGROUND_RUN_ID)
                self._iface = ""
