# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.device_enrich — device & OS enrichment (Scan Engine v4, Phase E6).

Two offline enrichments over existing host facts (no new probing):

  * DEVICE (category device_enrich): resolve each host's MAC to a vendor via an
    offline OUI database, map vendor + hostname to a coarse device type, write it
    back onto the asset, and raise a rogue-device signal when the vendor is not on
    the expected allow-list.
  * OS (category os_fingerprint): surface the OS already observed by recon -O (and,
    when available, p0f) as an `os` observation fact so vuln_match / detect /
    correlation can use it. p0f is OPTIONAL — absent => degrade, never fail.

Reads host facts from the KB, scope-locked fail-closed, bounded, failure-isolated.
is_available is always True; a missing OUI DB / p0f is reported by run() and stays
silent when triggered. Offline + deterministic (no network).
"""
from __future__ import annotations

import logging
from typing import Dict, List, Tuple

from core.module import Manifest, Module
from core.oui import device_type_for, is_rogue, load_oui, vendor_for
from core.registry import register
from core.schema import Severity

log = logging.getLogger("sentinel.blue.device_enrich")


@register
class DeviceEnrich(Module):
    manifest = Manifest(
        name="blue.device_enrich", category="blue",
        title="Device & OS enrichment",
        description="Offline MAC->vendor->device-type (IEEE OUI) + rogue-device "
                    "signal; surfaces recon/p0f OS as an os fact. No probing.",
        requires_tools=[],
        consumes=["host"], provides=["device_enrich"],
        produces=["observation"],
        offensive=False, phase="E6", display="Device & OS enrichment")

    def is_available(self, ctx) -> Tuple[bool, str]:
        return (True, "")

    def _mode(self, ctx) -> Tuple[bool, bool]:
        """(do_device, do_os). A triggered task names one mode; standalone does
        both (each still gated by device_enrich_enabled)."""
        on = bool(getattr(ctx.config, "device_enrich_enabled", True))
        trig = getattr(ctx, "trigger", None)
        if trig:
            opts = trig.get("options") or {}
            mode = str(opts.get("mode", "") or "") if isinstance(opts, dict) else ""
            if mode == "device":
                return (on, False)
            if mode == "os":
                return (False, on)   # OS-only (device handled by its own rule)
        return (on, on)

    def _hosts(self, ctx) -> List[Dict]:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return []
        trig = getattr(ctx, "trigger", None)
        host_filter = (ctx.target or "").strip() if trig else None
        out, seen = [], set()
        for f in kb.get_facts("host"):
            a = f.attributes
            ip = str(a.get("ip", "") or "")
            if not ip or ip in seen:
                continue
            if host_filter is not None and ip != host_filter:
                continue
            if not self._host_allowed(ctx, ip, a):
                continue
            seen.add(ip)
            out.append({"ip": ip, "mac": str(a.get("mac", "") or ""),
                        "hostname": str(a.get("hostname", "") or ""),
                        "vendor": str(a.get("vendor", "") or ""),
                        "os_guess": str(a.get("os_guess", "") or ""),
                        "device_type": str(a.get("device_type", "") or "")})
        return out

    def _host_allowed(self, ctx, ip: str, attrs: dict) -> bool:
        from core.triggers import scope_lock_ok
        ok, _ = scope_lock_ok(ip, (ctx.target or "").strip())
        return ok or bool(attrs.get("in_scope"))

    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        do_device, do_os = self._mode(ctx)
        if not (do_device or do_os):
            if not triggered:
                self._skip(ctx, "device_enrich disabled")
            return
        hosts = self._hosts(ctx)
        if not hosts:
            if not triggered:
                self._skip(ctx, "no in-scope host to enrich")
            return

        db = load_oui(getattr(cfg, "oui_db_path", "") or "") if do_device else {}
        expected = [v for v in (getattr(cfg, "device_expected_vendors", "") or "").split(",")]
        n_dev = n_os = n_rogue = 0
        for h in hosts:
            try:
                if do_device and db:
                    d, r = self._enrich_device(ctx, h, db, expected)
                    n_dev += d
                    n_rogue += r
                if do_os:
                    n_os += self._enrich_os(ctx, h)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("device_enrich: %s failed: %s", h["ip"], e)
        if do_device and not db:
            ctx.log.info("device_enrich: no OUI DB (set oui_db_path) — vendor lookup skipped")
        ctx.log.info("device_enrich: %d host(s) -> %d typed, %d os, %d rogue",
                     len(hosts), n_dev, n_os, n_rogue)

    def _enrich_device(self, ctx, h, db, expected) -> Tuple[int, int]:
        vendor = h["vendor"] or vendor_for(h["mac"], db)
        if not vendor:
            return (0, 0)
        dtype = h["device_type"] or device_type_for(vendor, h["hostname"])
        ctx.store.add_asset(ip=h["ip"], vendor=vendor,
                            **({"device_type": dtype} if dtype else {}))
        self._fact(ctx, {"type": "device", "hash": f"{h['ip']}:device",
                         "host": h["ip"], "vendor": vendor, "device_type": dtype,
                         "mac": h["mac"]}, 0.6)
        rogue = 1 if is_rogue(vendor, expected) else 0
        if rogue:
            ctx.store.add_finding(
                module=self.manifest.name, type="rogue_device", severity=Severity.MEDIUM,
                target=h["ip"],
                title=f"Unexpected device vendor on {h['ip']}: {vendor}",
                detail=f"Vendor {vendor!r}"
                       + (f" (device type {dtype})" if dtype else "")
                       + " is not on the expected allow-list.",
                evidence=f"mac={h['mac']} vendor={vendor}",
                tags=["device", "rogue", f"vendor:{vendor}"]
                     + ([f"device:{dtype}"] if dtype else []))
        else:
            ctx.store.add_finding(
                module=self.manifest.name, type="device_identified", severity=Severity.INFO,
                target=h["ip"],
                title=f"{h['ip']} — {vendor}" + (f" ({dtype})" if dtype else ""),
                detail=f"MAC {h['mac']} -> {vendor}"
                       + (f"; classified as {dtype}" if dtype else ""),
                evidence=f"OUI {h['mac']} -> {vendor}",
                tags=["device", f"vendor:{vendor}"] + ([f"device:{dtype}"] if dtype else []))
        return (1, rogue)

    def _enrich_os(self, ctx, h) -> int:
        os_guess = h["os_guess"]
        if not os_guess:
            return 0
        self._fact(ctx, {"type": "os", "hash": f"{h['ip']}:os", "host": h["ip"],
                         "os": os_guess}, 0.6)
        return 1

    def _fact(self, ctx, attrs, conf) -> None:
        kb = getattr(ctx, "kb", None)
        if kb is None:
            return
        try:
            kb.add_fact("observation", {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=self.manifest.name, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("device_enrich: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="Device enrichment skipped",
            detail=f"skipped: {reason}", tags=["device", "skipped"])
