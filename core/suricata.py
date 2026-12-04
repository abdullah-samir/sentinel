# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Suricata IDS support (Scan Engine v3, Phase S2).

Two pure pieces, both fixture-tested, no network at scan time:
  * :func:`parse_eve` — turn Suricata ``eve.json`` ALERT events into
    findings + host/service/observation facts. Non-alert events are ignored.
    Evidence is redacted (no raw payload) and capped; records are capped.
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
from core.zeek import in_scope       # shared scope predicate (fail-closed on empty)

log = logging.getLogger("sentinel.suricata")

# Suricata alert.severity: 1 = most severe. Documented map to Sentinel severity.
SURICATA_SEVERITY: Dict[int, str] = {1: "high", 2: "medium", 3: "low"}
DEFAULT_ALERT_SEVERITY = "low"
_EVIDENCE_CAP = 2048
# Never copy raw packet/payload bytes into a finding.
_DROP_FIELDS = {"payload", "payload_printable", "packet", "packet_info", "http",
                "files", "tls", "app_layer"}


@dataclass
class SuricataResult:
    hosts: List[dict] = field(default_factory=list)
    services: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    observations: List[dict] = field(default_factory=list)


def _cap(s, n: int = _EVIDENCE_CAP) -> str:
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[:n] + "…"


def parse_eve(events: Iterable[dict], *, scope: Iterable[str] = (),
              max_records: int = 5000) -> SuricataResult:
    """Translate Suricata eve.json events into a :class:`SuricataResult`.
    Only ``event_type == "alert"`` events contribute; everything else is
    ignored. Deterministic ordering."""
    scope = tuple(scope or ())
    res = SuricataResult()
    hosts: Dict[str, dict] = {}
    services: Dict[Tuple[str, str], dict] = {}

    def host(ip: str) -> None:
        ip = str(ip or "").strip()
        if ip and ip not in hosts:
            hosts[ip] = {"ip": ip, "in_scope": in_scope(ip, scope)}

    count = 0
    for ev in events:
        if not isinstance(ev, dict) or ev.get("event_type") != "alert":
            continue
        if max_records and count >= max_records:
            break
        count += 1
        alert = ev.get("alert") or {}
        src = str(ev.get("src_ip", ""))
        dst = str(ev.get("dest_ip", ""))
        dport = ev.get("dest_port")
        proto = str(ev.get("proto", "")).lower()
        sig = str(alert.get("signature", "") or "alert")
        sid = alert.get("signature_id", "")
        category = str(alert.get("category", ""))
        try:
            sev = SURICATA_SEVERITY.get(int(alert.get("severity")), DEFAULT_ALERT_SEVERITY)
        except (TypeError, ValueError):
            sev = DEFAULT_ALERT_SEVERITY

        host(src)
        if dst:
            host(dst)
        if dst and dport not in (None, ""):
            key = (dst, str(dport))
            if key not in services:
                services[key] = {"host": dst, "port": dport,
                                 "proto": proto or "tcp",
                                 "in_scope": in_scope(dst, scope)}

        evidence = _cap(f"SID={sid} cat={category} "
                        f"{src}:{ev.get('src_port', '')} -> {dst}:{dport} "
                        f"proto={proto} app={ev.get('app_proto', '')}")
        res.findings.append({
            "type": "ids_alert", "severity": sev, "target": dst or src,
            "title": _cap(f"IDS alert: {sig}", 180),
            "detail": _cap(f"{category or 'alert'} ({src} -> {dst}:{dport})", 400),
            "evidence": evidence,
            "tags": ["ids", "suricata", "alert", f"sid:{sid}"]
                    + ([f"port:{dport}"] if dport not in (None, "") else [])})
        res.observations.append({
            "type": "ids_alert", "target": dst or src,
            "title": _cap(f"IDS alert observed: {sig}", 180),
            "sid": str(sid), "category": category, "severity": sev})

    res.hosts = sorted(hosts.values(), key=lambda h: h["ip"])
    res.services = sorted(services.values(), key=lambda s: (s["host"], str(s["port"])))
    res.findings.sort(key=lambda f: (str(f.get("target", "")), str(f.get("title", ""))))
    res.observations.sort(key=lambda o: (str(o.get("target", "")), str(o.get("title", ""))))
    return res


def load_eve(path, max_records: int = 5000) -> List[dict]:
    """Read an eve.json file (JSON lines). Malformed lines are skipped."""
    rows: List[dict] = []
    p = Path(path)
    if not p.exists():
        return rows
    try:
        with p.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    rows.append(obj)
                    if max_records and len(rows) >= max_records:
                        break
    except OSError:
        return rows
    return rows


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
