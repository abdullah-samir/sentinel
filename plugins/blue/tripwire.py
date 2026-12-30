# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.tripwire — who searched your network, or tried a false door, since the last scan.

The Tripwire (``core/tripwire``) is a program of its own that listens day and night. A scan
sees minutes, the Tripwire the time between two scans, and this step puts it into the report:
the cases, and how long somebody really listened. It asks no device and sends nothing.

A case belongs to a device by its hardware address. When this scan has met exactly one host
with that address, the finding is about that host, and only then can correlation join it with
what else is known about the host. Otherwise it is about the address that the device had then, or,
when another device has that today, about the hardware address. What the owner has called all
right, and the box's own tests, are no findings.
"""
from __future__ import annotations

import time
from typing import Dict, Tuple

from core.esp_link import iso_utc
from core.module import Manifest, Module
from core.oui import hosts_by_mac
from core.radio import known
from core.registry import register
from core.schema import Severity
from core.tripwire import scan, words
from core.tripwire.cases import NOTE, SEARCHES, TRIES

EACH_MAX = 5                               # findings of one type; the last one counts the rest
TYPES = {TRIES: ("tripwire_login", Severity.HIGH), SEARCHES: ("tripwire_search", Severity.MEDIUM),
         NOTE: ("tripwire_touch", Severity.INFO)}


@register
class Tripwire(Module):
    manifest = Manifest(
        name="blue.tripwire",
        category="blue",
        title="Tripwire",
        description="Which devices searched your network or tried a false door of this box since "
                    "the last scan. Asks no device.",
        provides=["tripwire"],
        produces=["observation"],
        phase="T1",
        display="Tripwire",
    )

    def is_available(self, ctx) -> Tuple[bool, str]:
        try:
            return scan.available(ctx.config, time.time())
        except Exception as e:  # noqa: BLE001 - a probe must never raise
            return False, f"the Tripwire could not be asked: {e}"

    def run(self, ctx) -> None:
        try:
            self._run(ctx)
        except Exception as e:  # noqa: BLE001 - the scan goes on without it
            ctx.log.error("tripwire failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target="Tripwire", title="Tripwire failed", detail=str(e),
                tags=["tripwire", "error"])

    def _run(self, ctx) -> None:
        if ctx.store.annotation("tripwire"):
            return                         # this run has told it already
        rec = scan.since_last(ctx.config, time.time(), known.known(ctx.config))
        hosts, here = hosts_by_mac(ctx.store.assets()), {a.ip for a in ctx.store.assets()}
        for case in rec["cases"]:
            owners = [a.ip for a in hosts.get(case["mac"], ())]
            case["host"] = owners[0] if len(owners) == 1 else ""
            other = case["mac"] and case["ip"] in here and case["ip"] not in owners
            case["about"] = case["host"] or (not other and case["ip"]) or case["mac"]
        for level in TYPES:
            self._tell(ctx, rec, level)
        ctx.store.annotate("tripwire", rec)
        scan.told(ctx.config, rec["until"])
        ctx.log.info("tripwire: %s, %s expected, listened %s of %s",
                     words.many(rec["cases_n"], "case"), rec["expected_n"],
                     words.length(rec["heard_s"]), words.length(rec["window_s"]))

    def _tell(self, ctx, rec: dict, level: int) -> None:
        cases, all_ = [c for c in rec["cases"] if c["level"] == level], rec["by_level"][str(level)]
        kind, severity = TYPES[level]
        for i, c in enumerate(cases[:EACH_MAX]):
            rest = all_ - EACH_MAX if i == EACH_MAX - 1 else 0
            more = f" {words.many(rest, 'more case')} like it: see the page Tripwire." \
                if rest > 0 else ""
            ctx.store.add_finding(
                module=self.manifest.name, type=kind, severity=severity,
                target=c["about"] or "(unknown)", title=c["title"],
                detail=f"{c['why']} {c['means']}{more}"
                       + (f"\nRemediation: {' '.join(c['todo'])}" if c["todo"] else ""),
                evidence=_evidence(c), tags=_tags(c))


def _evidence(case: Dict) -> str:
    return (f"first={iso_utc(case['first'])} last={iso_utc(case['last'])} "
            f"address={case['ip'] or 'unknown'} mac={case['mac'] or 'unknown'} case={case['id']}")


def _tags(case: Dict) -> list:
    return ["tripwire", f"level:{case['level']}", *([f"mac:{case['mac']}"] if case["mac"] else ()),
            *([f"asset:{case['host']}"] if case["host"] else ())]
