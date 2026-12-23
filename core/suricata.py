# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Suricata IDS support (Scan Engine v3, Phase S2).

Two pure pieces, both fixture-tested, no network at scan time:
  * :func:`read_eve` / :func:`parse_eve` — stream the ALERT events out of Suricata's
    ``eve.json`` and turn them into findings + host/service/observation facts. The
    file also holds every flow, DNS and TLS record, so the cap counts alerts, not
    lines. Evidence is redacted (no raw payload) and capped.
    An alert is filed under the machine it is ABOUT (see :func:`_about`), never under a
    broadcast address, and alerts the appliance's own traffic set off are only counted.
  * :func:`update_ruleset` — the engine behind ``sentinel ids-update`` (ONLINE,
    out-of-band; NEVER run during a scan). It stages a fresh ruleset, atomically
    swaps it into ``data/state/suricata-rules/`` and records a meta date. A
    failing fetch leaves the prior cache intact.

Suricata is run by ``blue.ids_monitor`` in IDS (af-packet) mode only — never
inline/IPS — so it observes and never drops a packet.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from core.schema import utcnow_iso
from core.scope import HostFilter
from core.sensor import client_port
from core.zeek import in_scope       # shared scope predicate (fail-closed on empty)

log = logging.getLogger("sentinel.suricata")

# Suricata alert.severity: 1 = most severe. Documented map to Sentinel severity.
SURICATA_SEVERITY: Dict[int, str] = {1: "high", 2: "medium", 3: "low"}
DEFAULT_ALERT_SEVERITY = "low"
_EVIDENCE_CAP = 2048
# Who an alert is about, by its category. An attack is filed under the machine being
# attacked; anything else (policy, suspicious lookups, malware calling out) under the
# machine that started the conversation.
_ATTACK_WORDS = ("web application attack", "privilege gain", "denial of service",
                 "information leak", "executable code", "exploit", "vulnerable web",
                 "default username and password")
_OUTBOUND_WORDS = ("trojan", "command and control", "exploit kit")


@dataclass
class SuricataResult:
    """``own`` counts alerts set off by the appliance's own traffic (its scans, its
    tunnel): they describe the appliance, not the network, and are not findings."""

    hosts: List[dict] = field(default_factory=list)
    services: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    observations: List[dict] = field(default_factory=list)
    alerts: int = 0
    own: int = 0


@dataclass
class EveLog:
    """What :func:`read_eve` took out of an eve.json. ``alerts`` is capped, ``total``
    counts every alert in the file; ``stats`` is the engine's last counters record."""

    alerts: List[dict] = field(default_factory=list)
    total: int = 0
    stats: Dict = field(default_factory=dict)
    present: bool = False

    @property
    def dropped(self) -> int:
        return self.total - len(self.alerts)

    def _counter(self, *path) -> Optional[int]:
        node = self.stats
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        return int(node) if isinstance(node, (int, float)) else None

    @property
    def packets(self) -> Optional[int]:
        """Packets the engine inspected (None = it never said)."""
        return self._counter("decoder", "pkts")

    @property
    def packets_lost(self) -> Optional[int]:
        """Packets the kernel dropped before the engine could look at them."""
        return self._counter("capture", "kernel_drops")

    @property
    def rules(self) -> Optional[int]:
        engines = (self.stats.get("detect") or {}).get("engines") or []
        loaded = [e.get("rules_loaded") for e in engines if isinstance(e, dict)]
        return sum(n for n in loaded if isinstance(n, int)) if loaded else None


def _cap(s, n: int = _EVIDENCE_CAP) -> str:
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[:n] + "…"


def _port(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


@dataclass
class _Flow:
    """The conversation an alert belongs to. eve's src/dest are those of the PACKET that
    matched, so for a signature on a server's reply they are the wrong way round."""

    client: str
    client_port: int
    server: str
    server_port: int
    answered: bool                       # the server side sent something too


def _flow(ev: dict) -> _Flow:
    src, dst = str(ev.get("src_ip") or ""), str(ev.get("dest_ip") or "")
    sport, dport = _port(ev.get("src_port")), _port(ev.get("dest_port"))
    flow = ev.get("flow") if isinstance(ev.get("flow"), dict) else {}
    reply = str(ev.get("direction") or "") == "to_client"
    if flow.get("src_ip") and flow.get("dest_ip"):
        client, server = str(flow["src_ip"]), str(flow["dest_ip"])
        cport, port = _port(flow.get("src_port")), _port(flow.get("dest_port"))
        reply = reply or (src == server and sport == port and src != client)
    elif reply:
        client, cport, server, port = dst, dport, src, sport
    else:
        client, cport, server, port = src, sport, dst, dport
    return _Flow(client, cport, server, port,
                 answered=reply or _port(flow.get("pkts_toclient")) > 0)


def _about(alert: dict, flow: _Flow, is_host: HostFilter) -> str:
    """The address an alert is filed under: the machine it is about when that is a host
    of this run, else the other end; '' when neither is."""
    marked = alert.get("target")             # rules with a `target` keyword say it
    if isinstance(marked, dict) and is_host(marked.get("ip")):
        return str(marked["ip"])
    category = str(alert.get("category") or "").lower()
    attack = any(w in category for w in _ATTACK_WORDS) \
        and not any(w in category for w in _OUTBOUND_WORDS)
    order = (flow.server, flow.client) if attack else (flow.client, flow.server)
    return next((ip for ip in order if is_host(ip)), "")


def parse_eve(events: Iterable[dict], *, scope: Iterable[str] = (),
              hosts: Optional[HostFilter] = None,
              max_records: int = 5000) -> SuricataResult:
    """Translate Suricata eve.json events into a :class:`SuricataResult`.
    Only ``event_type == "alert"`` events contribute; everything else is
    ignored. Repeats of one alert between the same machines become one finding with a
    count. Deterministic ordering.

    ``scope`` only sets the ``in_scope`` marker; ``hosts`` decides which addresses may be
    recorded (default: ``scope``, or any private address when no scope is given)."""
    scope = tuple(scope or ())
    is_host = hosts or HostFilter(scope or None, own=(), networks=(),
                                  private_only=not scope)
    res = SuricataResult()
    seen: Dict[str, dict] = {}
    services: Dict[Tuple[str, int, str], dict] = {}
    repeats: Dict[tuple, dict] = {}

    def host(ip: str) -> bool:
        if not is_host(ip):
            return False
        seen.setdefault(ip, {"ip": ip, "in_scope": in_scope(ip, scope)})
        return True

    for ev in events:
        if not isinstance(ev, dict) or ev.get("event_type") != "alert":
            continue
        if max_records and res.alerts >= max_records:
            break
        res.alerts += 1
        alert = ev.get("alert") if isinstance(ev.get("alert"), dict) else {}
        flow = _flow(ev)
        proto = str(ev.get("proto") or "tcp").lower()
        app = str(ev.get("app_proto") or "")
        app = "" if app in ("failed", "unknown") else app

        host(str(ev.get("src_ip") or ""))     # it sent the packet that matched
        host(flow.client)                     # it opened the conversation
        if flow.answered and host(flow.server) and proto in ("tcp", "udp") \
                and flow.server_port and not client_port(flow.server_port, proto,
                                                         flow.client_port):
            s = services.setdefault((flow.server, flow.server_port, proto), {
                "host": flow.server, "port": flow.server_port, "proto": proto,
                "in_scope": in_scope(flow.server, scope)})
            if app:
                s.setdefault("name", app)

        if is_host.problem(flow.client) == "own-address":
            res.own += 1
            continue
        sig = str(alert.get("signature") or "alert")
        sid = alert.get("signature_id", "")
        category = str(alert.get("category") or "")
        try:
            sev = SURICATA_SEVERITY.get(int(alert.get("severity")), DEFAULT_ALERT_SEVERITY)
        except (TypeError, ValueError):
            sev = DEFAULT_ALERT_SEVERITY
        target = _about(alert, flow, is_host)
        if not target:
            target = ("(appliance)" if is_host.problem(flow.server) == "own-address"
                      else "(network)")
        path = f"{flow.client} -> {flow.server}:{flow.server_port or ''}"
        key = (target, sig, str(sid), path)
        if key in repeats:
            repeats[key]["count"] += 1
            continue
        tags = ["ids", "suricata", "alert", f"sid:{sid}"]
        # The port is part of the target's identity only when the target is the server.
        if target == flow.server and flow.server_port:
            tags.append(f"port:{flow.server_port}")
        repeats[key] = {
            "count": 1, "sid": str(sid), "category": category,
            "first": f"{flow.client}:{flow.client_port or ''} -> "
                     f"{flow.server}:{flow.server_port or ''}",
            "proto": proto, "app": app,
            "finding": {
                "type": "ids_alert", "severity": sev, "target": target,
                "title": _cap(f"IDS alert: {sig}", 180),
                "detail": _cap(f"{category or 'alert'} ({path})", 400), "tags": tags}}

    for r in repeats.values():
        f = r["finding"]
        f["evidence"] = _cap(f"SID={r['sid']} cat={r['category']} {r['first']} "
                             f"proto={r['proto']} app={r['app']} seen={r['count']}x")
        res.findings.append(f)
        res.observations.append({
            "type": "ids_alert", "target": f["target"],
            "title": f["title"].replace("IDS alert:", "IDS alert observed:", 1),
            "sid": r["sid"], "category": r["category"], "severity": f["severity"]})

    res.hosts = sorted(seen.values(), key=lambda h: h["ip"])
    res.services = sorted(services.values(), key=lambda s: (s["host"], s["port"], s["proto"]))
    res.findings.sort(key=lambda f: (str(f.get("target", "")), str(f.get("title", "")),
                                     str(f.get("detail", ""))))
    res.observations.sort(key=lambda o: (str(o.get("target", "")), str(o.get("title", ""))))
    return res


def read_eve(path, max_alerts: int = 5000) -> EveLog:
    """Stream an eve.json (JSON lines): keep the first ``max_alerts`` alerts, count them
    all, and keep the last stats record. Other events are skipped without being parsed.
    Malformed lines are skipped; a missing file gives ``present=False``."""
    out = EveLog()
    p = Path(path)
    try:
        with p.open(encoding="utf-8", errors="replace") as fh:
            out.present = True
            for line in fh:
                if '"alert"' not in line and '"stats"' not in line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(obj, dict):
                    continue
                if obj.get("event_type") == "alert":
                    out.total += 1
                    if not max_alerts or len(out.alerts) < max_alerts:
                        out.alerts.append(obj)
                elif obj.get("event_type") == "stats" and isinstance(obj.get("stats"), dict):
                    out.stats = obj["stats"]
    except OSError as e:
        log.debug("suricata: could not read %s: %s", p, e)
    if out.dropped:
        log.warning("suricata: %d alert(s) logged, only the first %d are reported",
                    out.total, len(out.alerts))
    return out


def load_eve(path, max_records: int = 5000) -> List[dict]:
    """The alert events of an eve.json, at most ``max_records`` of them."""
    return read_eve(path, max_alerts=max_records).alerts


# --------------------------------------------------------------------------- #
# ruleset cache (sentinel ids-update) — ONLINE, out-of-band; never at scan time
# --------------------------------------------------------------------------- #
def ruleset_dir(config) -> Path:
    d = Path(getattr(config, "ids_ruleset_dir", "data/state/suricata-rules"))
    if not d.is_absolute():
        d = Path(getattr(config, "root", ".")) / d
    return d


def ruleset_meta(config) -> Dict:
    """The cached ruleset's meta (``{date, count}``) or {} if none."""
    p = ruleset_dir(config) / "meta.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def ruleset_present(config) -> bool:
    """True iff a cached ruleset with at least one .rules file exists."""
    d = ruleset_dir(config)
    try:
        return d.is_dir() and any(d.glob("*.rules"))
    except OSError:
        return False


def _count_rules(d: Path) -> int:
    n = 0
    for rf in d.glob("*.rules"):
        try:
            with rf.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if s and not s.startswith("#"):
                        n += 1
        except OSError:
            continue
    return n


def _default_fetch(stage: Path, config) -> None:
    """Default online fetch: run suricata-update into ``stage``. Never invoked by
    the test suite (fetch is injected)."""
    import subprocess
    subprocess.run(["suricata-update", "--no-test", "--no-reload",
                    "--data-dir", str(stage), "--output", str(stage)],
                   capture_output=True, text=True, timeout=600, check=False)


def update_ruleset(config, *, fetch: Optional[Callable[[Path], None]] = None,
                   now: Optional[str] = None) -> Dict:
    """Stage a fresh ruleset via ``fetch(stage)``, then ATOMICALLY swap it into
    ``ruleset_dir``. On any fetch error the prior cache is left untouched.
    Returns a report dict. ``fetch`` is injectable so tests drop a fixture
    ruleset without network."""
    dest = ruleset_dir(config)
    dest.parent.mkdir(parents=True, exist_ok=True)
    stage = dest.with_name(dest.name + ".stage")
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True, exist_ok=True)
    fetch = fetch or (lambda s: _default_fetch(s, config))
    try:
        fetch(stage)
    except Exception as e:  # noqa: BLE001 — a failed update must keep the prior cache
        shutil.rmtree(stage, ignore_errors=True)
        log.error("ids-update: fetch failed, keeping prior cache: %s", e)
        return {"status": "error", "error": str(e), "kept_prior": ruleset_present(config)}

    count = _count_rules(stage)
    if count == 0:
        shutil.rmtree(stage, ignore_errors=True)
        return {"status": "error", "error": "no rules fetched",
                "kept_prior": ruleset_present(config)}

    date = now or utcnow_iso()
    meta = {"date": date, "count": count}
    try:
        (stage / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except OSError:
        pass

    # Atomic-ish swap: move current aside, move stage in, drop the old.
    backup = dest.with_name(dest.name + ".bak")
    shutil.rmtree(backup, ignore_errors=True)
    try:
        if dest.exists():
            os.replace(dest, backup)
        os.replace(stage, dest)
    except OSError as e:
        # Roll back if we moved the old one out but couldn't put the new in.
        if not dest.exists() and backup.exists():
            try:
                os.replace(backup, dest)
            except OSError:
                pass
        shutil.rmtree(stage, ignore_errors=True)
        return {"status": "error", "error": f"swap failed: {e}",
                "kept_prior": dest.exists()}
    shutil.rmtree(backup, ignore_errors=True)
    return {"status": "ok", "count": count, "date": date, "dir": str(dest)}
