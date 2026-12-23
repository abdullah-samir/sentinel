# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Per-run knowledge base: a typed, deduplicated fact store backing the trigger
engine (Scan Engine v2, Phase P1).

A run accumulates *facts* — host / service / web_app / tls_cert / wifi_ap /
ble_device / observation — projected centrally by the orchestrator from the
Findings/Assets modules already emit (see ``facts_from_step``). Facts are the
input the trigger engine matches rules against; P1 ships the plumbing with no
active rules, so this store is populated but nothing fires.

Storage: SQLite at ``data/state/kb.sqlite`` (already gitignored). WAL journal so
a reader never blocks the single writer; ``PRAGMA user_version`` carries the
schema version; every table is ``CREATE TABLE IF NOT EXISTS`` and readers select
named columns (tolerating extra/missing columns) so an older/newer file still
reads.

Concurrency: P1 is single-run and sequential — the dashboard's one-active-run
RLock guarantees a single writer at a time — so one connection, created with
``check_same_thread=False`` and guarded by an internal lock, is sufficient and
correct. **A future worker pool that runs modules concurrently MUST revisit KB
concurrency before enabling** (per-thread connections or a write queue); the
single-writer assumption is load-bearing here.

Security: this store NEVER holds credentials or secrets. The mapping that fills
it copies only already-emitted, already-redacted Finding/Asset fields (capture
redaction happens upstream); keep it that way. Logs here never include attribute
*values*, only kinds/keys/counts.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from core.schema import utcnow_iso
from core.state import make_folder, new_file

log = logging.getLogger("sentinel.kb")

# Schema version stamped into PRAGMA user_version. Bump on a breaking change;
# readers select named columns so additive changes need no bump.
SCHEMA_VERSION = 1

# The fact kinds the KB understands. Anything else is rejected at add time (a
# typo should fail loud, not create a silent mystery kind).
FACT_KINDS = (
    "host",
    "service",
    "web_app",
    "tls_cert",
    "wifi_ap",
    "ble_device",
    "observation",
    "vuln",            # P4: a CVE matched to a host:port (key host|port|cve)
)


# --------------------------------------------------------------------------- #
# the fact row
# --------------------------------------------------------------------------- #
@dataclass
class Fact:
    """One typed fact. ``attributes`` is free-form per kind (JSON-encoded on
    disk). ``key`` is the dedup identity within (run_id, kind) — see
    ``make_key``. ``seq`` is a per-store monotonic counter for incremental
    reads (``facts_since``)."""

    run_id: str
    kind: str
    key: str
    attributes: Dict = field(default_factory=dict)
    source_module: str = ""
    confidence: float = 0.5
    id: Optional[int] = None
    seq: int = 0
    first_seen: str = ""
    last_seen: str = ""


def _clamp_confidence(value) -> float:
    """Confidence is a probability in [0.0, 1.0]; coerce + clamp defensively."""
    try:
        c = float(value)
    except (TypeError, ValueError):
        return 0.5
    if c < 0.0:
        return 0.0
    if c > 1.0:
        return 1.0
    return c


# --- provenance (v4 E2) -----------------------------------------------------
# Each fact records the SET of distinct source modules that contributed it
# (attributes["sources"]). When a SECOND (or later) independent source agrees on
# the same fact identity, confidence gets a small, bounded corroboration bump —
# never reaching 1.0 (observed evidence is never treated as certainty).
_CORROBORATION_BUMP = 0.1
_CORROBORATION_CAP = 0.99


def _merge_sources(prev_attrs: Dict, prev_source: str, new_source: str):
    """Return (sorted distinct sources, added_a_new_distinct_source)."""
    sources = list(prev_attrs.get("sources") or ([prev_source] if prev_source else []))
    added = False
    if new_source and new_source not in sources:
        sources.append(new_source)
        added = True
    return sorted(sources), added


def make_key(kind: str, attributes: Optional[Dict], source_module: str = "") -> str:
    """Derive the dedup key for a fact from its attributes (and, for
    observations, the source module). Mirrors the spec's key formulas:

      host=ip; service=host|port|proto; web_app=host|port|path;
      tls_cert=host|port; wifi_ap=bssid; ble_device=mac;
      observation=source_module|type|hash

    Missing parts become empty strings (never fabricated) so the key is stable
    and comparable; the caller supplies whatever it actually has.
    """
    a = attributes or {}

    def g(name: str) -> str:
        v = a.get(name, "")
        return "" if v is None else str(v)

    if kind == "host":
        return g("ip")
    if kind == "service":
        return f"{g('host')}|{g('port')}|{g('proto')}"
    if kind == "web_app":
        return f"{g('host')}|{g('port')}|{g('path')}"
    if kind == "tls_cert":
        return f"{g('host')}|{g('port')}"
    if kind == "vuln":
        return f"{g('host')}|{g('port')}|{g('cve')}"
    if kind == "wifi_ap":
        return g("bssid")
    if kind == "ble_device":
        return g("mac")
    if kind == "observation":
        return f"{source_module}|{g('type')}|{g('hash')}"
    # Unknown kind: fall back to a stable rendering so add_fact can reject it by
    # kind (this key is never reached for a valid kind).
    return json.dumps(a, sort_keys=True, default=str)


# --------------------------------------------------------------------------- #
# central projection: emitted Assets/Findings -> typed facts (pure)
# --------------------------------------------------------------------------- #
@dataclass
class StepOutput:
    """What one module produced in a step: its name plus the Assets/Findings it
    emitted this step (the orchestrator computes the per-step delta and hands it
    here). Kept tiny and duck-typed so the mapping is unit-testable with plain
    stand-ins as well as real schema objects."""

    module: str
    assets: List[Any] = field(default_factory=list)
    findings: List[Any] = field(default_factory=list)


def _attr(obj, name, default=None):
    """Read a field from a dataclass OR a dict OR a plain namespace — so the
    mapping works on real Assets/Findings and on lightweight test doubles."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _put(d: Dict, name: str, value) -> None:
    """Add ``name`` only if ``value`` is actually present — never fabricate an
    attribute from an absent/empty field."""
    if value is None:
        return
    if isinstance(value, str) and value == "":
        return
    if isinstance(value, (list, dict, tuple)) and len(value) == 0:
        return
    d[name] = value


def _finding_hash(source_module: str, ftype: str, target: str, title: str,
                  evidence: str) -> str:
    """Stable short hash identifying an observation so genuinely-identical
    findings dedup (the observation key is source_module|type|hash)."""
    blob = "\x1f".join([source_module, ftype, target or "", title or "", evidence or ""])
    return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()[:12]


def _put_web(attrs: Dict, classify) -> None:
    """Add how the service can be asked for a page or a certificate, when it can."""
    if str(attrs.get("proto") or "tcp").lower() != "tcp":
        return
    scheme, tls, _sure = classify(attrs.get("port"), attrs.get("name", ""),
                                  tunnel=attrs.get("tunnel", ""), method=attrs.get("method", ""))
    _put(attrs, "web", scheme)
    if tls:
        attrs["tls"] = True


def facts_from_step(step_output: "StepOutput") -> List[Fact]:
    """Project a step's emitted Assets/Findings into typed facts (PURE — builds
    Fact objects, persists nothing; the orchestrator adds them under its run_id).

    Rules (map ONLY from fields that already exist; omit absent attributes,
    never fabricate):
      * host Asset (kind 'host' or unset) with an IP  -> one ``host`` fact, plus
        one ``service`` fact per known port (rich ``ports`` detail preferred,
        bare ``open_ports`` ints as a minimal fallback). ``web`` ("http"/"https") and
        ``tls`` say how core.detect.targets reads the port, so that the rules and the
        modules they start agree on what a web or TLS service is.
      * wifi_ap / wifi_client Asset                   -> one ``wifi_ap`` fact
        keyed by its BSSID/MAC (the Asset's ``ip`` field), with a ``role``.
      * any other Asset (the ESP sensor itself, ...)   -> nothing: not on the network.
      * every Finding                                  -> one ``observation`` fact.
    The result JSON and the modules stay untouched; this only reads their output.
    """
    from core.detect.targets import classify          # it needs this module (through scope)

    facts: List[Fact] = []
    module = step_output.module or ""

    for asset in (step_output.assets or []):
        kind = (_attr(asset, "kind", "host") or "host")
        addr = (_attr(asset, "ip", "") or "")
        if kind in ("wifi_ap", "wifi_client"):
            if not addr:
                continue
            attrs: Dict = {"bssid": addr, "role": "ap" if kind == "wifi_ap" else "client"}
            _put(attrs, "ssid", _attr(asset, "ssid", ""))
            _put(attrs, "channel", _attr(asset, "channel", ""))
            _put(attrs, "encryption", _attr(asset, "encryption", ""))
            _put(attrs, "signal", _attr(asset, "signal", ""))
            _put(attrs, "vendor", _attr(asset, "vendor", ""))
            facts.append(Fact(run_id="", kind="wifi_ap",
                              key=make_key("wifi_ap", attrs), attributes=attrs,
                              source_module=module, confidence=0.7))
            continue

        # host asset
        if not addr or kind != "host":
            continue
        hattrs: Dict = {"ip": addr}
        _put(hattrs, "mac", _attr(asset, "mac", ""))
        _put(hattrs, "vendor", _attr(asset, "vendor", ""))
        _put(hattrs, "hostname", _attr(asset, "hostname", ""))
        _put(hattrs, "os_guess", _attr(asset, "os_guess", ""))
        _put(hattrs, "os_accuracy", _attr(asset, "os_accuracy", None))
        _put(hattrs, "device_type", _attr(asset, "device_type", ""))
        if _attr(asset, "alive", False):
            hattrs["alive"] = True
        facts.append(Fact(run_id="", kind="host", key=make_key("host", hattrs),
                          attributes=hattrs, source_module=module, confidence=0.8))

        # services: prefer rich per-port detail, then any bare open_ports int
        seen_ports = set()
        for pd in (_attr(asset, "ports", []) or []):
            port = _attr(pd, "port", None)
            if port in (None, ""):
                continue
            proto = (_attr(pd, "proto", "") or "")
            sattrs: Dict = {"host": addr, "port": port}
            _put(sattrs, "proto", proto)
            _put(sattrs, "name", _attr(pd, "service", ""))
            _put(sattrs, "product", _attr(pd, "product", ""))
            _put(sattrs, "version", _attr(pd, "version", ""))
            _put(sattrs, "cpe", _attr(pd, "cpe", ""))      # P4: authoritative CPE if nmap gave one
            _put(sattrs, "state", _attr(pd, "state", ""))
            _put(sattrs, "banner", _attr(pd, "banner", ""))
            _put(sattrs, "tunnel", _attr(pd, "tunnel", ""))    # "ssl": the name is inside TLS
            _put(sattrs, "method", _attr(pd, "method", ""))    # "table": named, never heard
            _put(sattrs, "conf", _attr(pd, "conf", None))
            _put_web(sattrs, classify)
            # A name from the port number is a guess: whoever talks to the service may
            # replace it (a stored value only gives way to a higher confidence).
            conf = 0.8 if sattrs.get("name") and sattrs.get("method") != "table" else 0.6
            facts.append(Fact(run_id="", kind="service",
                              key=make_key("service", sattrs), attributes=sattrs,
                              source_module=module, confidence=conf))
            seen_ports.add((str(port), proto))
        for port in (_attr(asset, "open_ports", []) or []):
            if (str(port), "") in seen_ports or any(str(port) == p for p, _ in seen_ports):
                continue
            sattrs = {"host": addr, "port": port}
            _put_web(sattrs, classify)
            facts.append(Fact(run_id="", kind="service",
                              key=make_key("service", sattrs), attributes=sattrs,
                              source_module=module, confidence=0.6))

    for finding in (step_output.findings or []):
        fmod = (_attr(finding, "module", "") or module)
        ftype = (_attr(finding, "type", "") or "")
        target = (_attr(finding, "target", "") or "")
        title = (_attr(finding, "title", "") or "")
        evidence = (_attr(finding, "evidence", "") or "")
        oattrs: Dict = {"type": ftype,
                        "hash": _finding_hash(fmod, ftype, target, title, evidence)}
        _put(oattrs, "severity", _attr(finding, "severity", ""))
        _put(oattrs, "target", target)
        _put(oattrs, "title", title)
        _put(oattrs, "tags", list(_attr(finding, "tags", []) or []))
        facts.append(Fact(run_id="", kind="observation",
                          key=make_key("observation", oattrs, fmod),
                          attributes=oattrs, source_module=fmod, confidence=0.5))

    return facts


# --------------------------------------------------------------------------- #
# the store
# --------------------------------------------------------------------------- #
class KnowledgeBase:
    """SQLite-backed fact store. One instance per process; facts are isolated by
    ``run_id`` so concurrent/sequential runs never see each other's facts.

    All public methods take ``run_id`` explicitly; modules use the per-run
    ``RunKB`` facade (``ctx.kb``) which binds it, mirroring ``ctx.store``.
    """

    def __init__(self, path, events=None, lock: Optional[threading.RLock] = None) -> None:
        self._path = Path(path)
        self._events = events
        # One connection, shared across threads under _lock. P1's single-writer
        # invariant (one active run) makes this safe; a worker pool must revisit.
        self._lock = lock or threading.RLock()
        make_folder(self._path.parent)
        try:                                   # SQLite would leave a root run's file to root
            os.close(new_file(self._path, 0o644))
        except FileExistsError:
            pass
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    # --- lifecycle --------------------------------------------------------
    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS facts (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id        TEXT    NOT NULL,
                    kind          TEXT    NOT NULL,
                    key           TEXT    NOT NULL,
                    attributes    TEXT    NOT NULL DEFAULT '{}',
                    source_module TEXT    NOT NULL DEFAULT '',
                    confidence    REAL    NOT NULL DEFAULT 0.5,
                    first_seen    TEXT    NOT NULL DEFAULT '',
                    last_seen     TEXT    NOT NULL DEFAULT '',
                    seq           INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(run_id, kind, key)
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_facts_run_seq ON facts(run_id, seq)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_facts_run_kind ON facts(run_id, kind)"
            )
            cur.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:  # noqa: BLE001 — close must never raise
                pass

    # context-manager sugar so tests can round-trip WAL open/close cleanly
    def __enter__(self) -> "KnowledgeBase":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # --- internal helpers -------------------------------------------------
    def _next_seq(self, cur) -> int:
        row = cur.execute("SELECT COALESCE(MAX(seq), 0) + 1 AS n FROM facts").fetchone()
        return int(row["n"])

    def _row_to_fact(self, row) -> Fact:
        # Read named columns only, tolerating a forward/backward-compatible file.
        keys = row.keys()

        def col(name, default):
            return row[name] if name in keys else default

        raw_attrs = col("attributes", "{}")
        try:
            attrs = json.loads(raw_attrs) if raw_attrs else {}
            if not isinstance(attrs, dict):
                attrs = {}
        except (ValueError, TypeError):
            attrs = {}
        return Fact(
            run_id=col("run_id", ""),
            kind=col("kind", ""),
            key=col("key", ""),
            attributes=attrs,
            source_module=col("source_module", ""),
            confidence=_clamp_confidence(col("confidence", 0.5)),
            id=col("id", None),
            seq=int(col("seq", 0) or 0),
            first_seen=col("first_seen", ""),
            last_seen=col("last_seen", ""),
        )

    # --- writes -----------------------------------------------------------
    def add_fact(
        self,
        run_id: str,
        kind: str,
        attributes: Optional[Dict] = None,
        *,
        key: Optional[str] = None,
        source_module: str = "",
        confidence: float = 0.5,
    ) -> Fact:
        """Add or merge a fact, returning the stored (post-merge) Fact.

        Merge identity is (run_id, kind, key). On a re-add of the same identity:
          * ``last_seen`` is refreshed,
          * missing attributes are backfilled,
          * an existing attribute is overwritten ONLY if the incoming fact has a
            strictly higher confidence (never downgrade a higher-confidence
            value with a lower-confidence one),
          * stored confidence becomes ``max(existing, incoming)``,
          * ``seq`` is bumped so the updated fact resurfaces in ``facts_since``.

        Emits a ``fact_added`` event (``merged`` flag distinguishes insert from
        merge) for future live-view use. Never raises on a bus error.
        """
        if kind not in FACT_KINDS:
            raise ValueError(f"unknown fact kind: {kind!r} (valid: {FACT_KINDS})")
        attrs = dict(attributes or {})
        conf = _clamp_confidence(confidence)
        if key is None:
            key = make_key(kind, attrs, source_module)
        now = utcnow_iso()

        with self._lock:
            cur = self._conn.cursor()
            existing = cur.execute(
                "SELECT * FROM facts WHERE run_id=? AND kind=? AND key=?",
                (run_id, kind, key),
            ).fetchone()

            if existing is None:
                if source_module:                     # record first contributor
                    attrs = {**attrs, "sources": [source_module]}
                seq = self._next_seq(cur)
                cur.execute(
                    "INSERT INTO facts (run_id, kind, key, attributes, source_module, "
                    "confidence, first_seen, last_seen, seq) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (run_id, kind, key, json.dumps(attrs, default=str), source_module,
                     conf, now, now, seq),
                )
                self._conn.commit()
                merged = False
                stored = Fact(run_id=run_id, kind=kind, key=key, attributes=attrs,
                              source_module=source_module, confidence=conf,
                              id=cur.lastrowid, seq=seq, first_seen=now, last_seen=now)
            else:
                prev = self._row_to_fact(existing)
                merged_attrs = dict(prev.attributes)
                higher = conf > prev.confidence
                for k, v in attrs.items():
                    if k == "sources":
                        continue                       # provenance merged below, not here
                    if k not in merged_attrs or merged_attrs[k] in (None, ""):
                        merged_attrs[k] = v            # backfill missing/empty
                    elif higher and merged_attrs[k] != v:
                        merged_attrs[k] = v            # overwrite only if more confident
                    # else: keep the existing, higher-or-equal-confidence value
                # provenance: union the contributing source modules; a NEW distinct
                # source corroborating this fact earns a small bounded confidence bump.
                sources, added_source = _merge_sources(prev.attributes, prev.source_module,
                                                        source_module)
                if sources:
                    merged_attrs["sources"] = sources
                new_conf = max(prev.confidence, conf)
                if added_source and len(sources) >= 2:
                    new_conf = min(_CORROBORATION_CAP, new_conf + _CORROBORATION_BUMP)
                seq = self._next_seq(cur)
                # Backfill source_module too, if it was empty before.
                new_source = prev.source_module or source_module
                cur.execute(
                    "UPDATE facts SET attributes=?, confidence=?, last_seen=?, seq=?, "
                    "source_module=? WHERE id=?",
                    (json.dumps(merged_attrs, default=str), new_conf, now, seq,
                     new_source, prev.id),
                )
                self._conn.commit()
                merged = True
                stored = Fact(run_id=run_id, kind=kind, key=key,
                              attributes=merged_attrs, source_module=new_source,
                              confidence=new_conf, id=prev.id, seq=seq,
                              first_seen=prev.first_seen, last_seen=now)

        self._emit(stored, merged)
        log.debug("kb: %s %s/%s seq=%d (%s)", "merged" if merged else "added",
                  kind, key, stored.seq, run_id)
        return stored

    def _emit(self, fact: Fact, merged: bool) -> None:
        if self._events is None:
            return
        try:
            self._events.publish("fact_added", {
                "run_id": fact.run_id,
                "kind": fact.kind,
                "key": fact.key,
                "seq": fact.seq,
                "confidence": fact.confidence,
                "source_module": fact.source_module,
                "merged": merged,
            })
        except Exception as e:  # noqa: BLE001 — a bad subscriber can't break a write
            log.debug("kb: fact_added emit failed: %s", e)

    # --- reads ------------------------------------------------------------
    def get_facts(self, run_id: str, kind: Optional[str] = None, **filters) -> List[Fact]:
        """Return facts for ``run_id``, optionally of one ``kind``, optionally
        narrowed by attribute equality (``**filters`` match ``attributes[k]``,
        string-compared so an int port matches "80"). Ordered by seq."""
        with self._lock:
            cur = self._conn.cursor()
            if kind is not None:
                rows = cur.execute(
                    "SELECT * FROM facts WHERE run_id=? AND kind=? ORDER BY seq",
                    (run_id, kind),
                ).fetchall()
            else:
                rows = cur.execute(
                    "SELECT * FROM facts WHERE run_id=? ORDER BY seq", (run_id,)
                ).fetchall()
        facts = [self._row_to_fact(r) for r in rows]
        if filters:
            facts = [f for f in facts if self._matches(f, filters)]
        return facts

    @staticmethod
    def _matches(fact: Fact, filters: Dict) -> bool:
        for k, v in filters.items():
            if str(fact.attributes.get(k, "")) != str(v):
                return False
        return True

    def facts_since(self, run_id: str, seq: int) -> List[Fact]:
        """Return facts for ``run_id`` with ``seq`` strictly greater than the
        given watermark, ordered by seq (the incremental-read primitive the
        trigger engine uses between steps)."""
        with self._lock:
            cur = self._conn.cursor()
            rows = cur.execute(
                "SELECT * FROM facts WHERE run_id=? AND seq>? ORDER BY seq",
                (run_id, int(seq)),
            ).fetchall()
        return [self._row_to_fact(r) for r in rows]

    def max_seq(self, run_id: str) -> int:
        """Current high-water seq for a run (0 if none). Lets the orchestrator
        checkpoint where it last evaluated triggers."""
        with self._lock:
            cur = self._conn.cursor()
            row = cur.execute(
                "SELECT COALESCE(MAX(seq), 0) AS n FROM facts WHERE run_id=?",
                (run_id,),
            ).fetchone()
        return int(row["n"])


# --------------------------------------------------------------------------- #
# per-run facade (mirrors ctx.store) — bound to one run_id
# --------------------------------------------------------------------------- #
# Fact kinds that describe a network host, and the attribute holding its address.
_HOST_ADDRESS = {"host": "ip", "service": "host", "web_app": "host",
                 "tls_cert": "host", "vuln": "host"}


def _host_address(kind: str, attributes: Optional[Dict]) -> str:
    return str((attributes or {}).get(_HOST_ADDRESS.get(kind, ""), "") or "")


class RunKB:
    """Thin per-run view of a :class:`KnowledgeBase`, exposed as ``ctx.kb`` so a
    module reads/writes facts for *its* run without passing run_id.

    ``ignore(address)`` marks addresses that are not hosts to assess (the appliance
    itself, a broadcast address a passive sensor overheard). Facts about them are not
    stored: every fact is an invitation to scan its host.

    ``in_scope(address)`` is the run's own boundary. Given, it answers the ``in_scope``
    attribute of every host fact a module reads. What was recorded there is only what the
    fact's author knew: recon's facts say nothing, and a sensor goes by its own setting.
    So a module that asks the fact works on the same hosts whether the run was aimed at a
    CIDR, a range or a host name, and never on one outside the run's scope."""

    def __init__(self, kb: KnowledgeBase, run_id: str,
                 ignore: Optional[Callable[[str], bool]] = None,
                 in_scope: Optional[Callable[[str], bool]] = None) -> None:
        self._kb = kb
        self._run_id = run_id
        self._ignore = ignore
        self._in_scope = in_scope
        self._verdicts: Dict[str, bool] = {}

    @property
    def run_id(self) -> str:
        return self._run_id

    def add_fact(self, kind: str, attributes: Optional[Dict] = None, *,
                 key: Optional[str] = None, source_module: str = "",
                 confidence: float = 0.5) -> Fact:
        address = _host_address(kind, attributes)
        if address and self._ignore is not None and self._ignore(address):
            log.debug("kb: ignored a %s fact about a non-target address", kind)
            return Fact(run_id=self._run_id, kind=kind, attributes=dict(attributes or {}),
                        key=key if key is not None else make_key(kind, attributes),
                        source_module=source_module,
                        confidence=_clamp_confidence(confidence))
        return self._kb.add_fact(self._run_id, kind, attributes, key=key,
                                 source_module=source_module, confidence=confidence)

    def _judged(self, facts: List[Fact]) -> List[Fact]:
        for f in facts if self._in_scope is not None else ():
            address = _host_address(f.kind, f.attributes)
            if address:
                if address not in self._verdicts:
                    self._verdicts[address] = bool(self._in_scope(address))
                f.attributes["in_scope"] = self._verdicts[address]
        return facts

    def get_facts(self, kind: Optional[str] = None, **filters) -> List[Fact]:
        return self._judged(self._kb.get_facts(self._run_id, kind, **filters))

    def facts_since(self, seq: int) -> List[Fact]:
        return self._judged(self._kb.facts_since(self._run_id, seq))

    def max_seq(self) -> int:
        return self._kb.max_seq(self._run_id)
