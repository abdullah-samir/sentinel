# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.device_enrich — device enrichment (Scan Engine v4, Phase E6).

Resolves the MAC of every known host to a vendor via the lists of makers on this
appliance (core.oui), maps vendor + hostname to a coarse device type, writes both back
onto the asset, and raises a rogue-device signal when the vendor is not on the expected
allow-list. A MAC the device made up itself (a phone's per-network address, a virtual
machine) names no vendor: it is marked as such, never guessed.

Reads host facts from the KB, scope-locked fail-closed, bounded, failure-isolated. A
missing list does not make it unavailable: made-up MACs are marked without one (what it
costs is told by core.readiness, and in the log). Offline + deterministic (no network).
"""
from __future__ import annotations

import logging
from typing import Dict, List, Tuple

from core.device_kinds import judge, wording
from core.module import Manifest, Module
from core.oui import device_type_for, is_private_mac, is_rogue, maker_for, maker_lists
from core.registry import register
from core.schema import Severity
from core.scope import in_scope

log = logging.getLogger("sentinel.blue.device_enrich")


@register
class DeviceEnrich(Module):
    manifest = Manifest(
        name="blue.device_enrich", category="blue",
        title="Device enrichment",
        description="Offline MAC->vendor->device-type (IEEE OUI) + rogue-device "
                    "signal. No probing.",
        requires_tools=[],
        consumes=["host"], provides=["device_enrich"],
        produces=["observation"],
        offensive=False, phase="E6", display="Device enrichment")

    def is_available(self, ctx) -> Tuple[bool, str]:
        if not bool(getattr(getattr(ctx, "config", None), "device_enrich_enabled", True)):
            return (False, "device_enrich disabled (device_enrich_enabled=false)")
        return (True, "")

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
                        "device_type": str(a.get("device_type", "") or "")})
        return out

    def _host_allowed(self, ctx, ip: str, attrs: dict) -> bool:
        """Inside the run's scope; without one, the launch target or a sensor's mark."""
        declared = getattr(ctx, "scope", None)
        if declared:
            return in_scope(ip, declared)
        return in_scope(ip, [(ctx.target or "").strip()]) or bool(attrs.get("in_scope"))

    def run(self, ctx) -> None:
        cfg = ctx.config
        triggered = bool(getattr(ctx, "trigger", None))
        ready, why = self.is_available(ctx)
        if not ready:
            if not triggered:
                self._skip(ctx, why)
            return
        hosts = self._hosts(ctx)
        if not hosts:
            if not triggered:
                self._skip(ctx, "no in-scope host to enrich")
            return

        lists = maker_lists(cfg)
        expected = [v for v in (getattr(cfg, "device_expected_vendors", "") or "").split(",")]
        n_dev = n_rogue = n_private = 0
        stop = getattr(ctx, "should_stop", None) or (lambda: False)
        for i, h in enumerate(hosts):
            if stop():
                self._incomplete(ctx, [x["ip"] for x in hosts[i:]])
                break
            try:
                vendor = h["vendor"] or (maker_for(h["mac"], cfg) if lists else "")
                if lists and vendor:
                    n_rogue += self._enrich_device(ctx, h, vendor, expected)
                    n_dev += 1
                if not vendor and is_private_mac(h["mac"]):
                    n_private += self._mark_private(ctx, h, expected)
            except Exception as e:  # noqa: BLE001 — never crash the run
                ctx.log.error("device_enrich: %s failed: %s", h["ip"], e)
        if not lists:
            ctx.log.info("device_enrich: no list of hardware makers (`sentinel oui-update` "
                         "fetches one) — vendor lookup skipped")
        ctx.log.info("device_enrich: %d host(s) -> %d typed, %d rogue, %d with a "
                     "self-assigned MAC", len(hosts), n_dev, n_rogue, n_private)

    def _enrich_device(self, ctx, h, vendor: str, expected) -> int:
        """Record what the maker tells about a host. Returns 1 for an unexpected maker."""
        dtype = h["device_type"] or device_type_for(vendor, h["hostname"])
        ctx.store.add_asset(ip=h["ip"], vendor=vendor,
                            **({"device_type": dtype} if dtype else {}))
        self._fact(ctx, {"type": "device", "hash": f"{h['ip']}:device",
                         "host": h["ip"], "vendor": vendor, "device_type": dtype,
                         "mac": h["mac"]}, 0.6)
        label, why = self._described(ctx, h, vendor, dtype)
        rogue = 1 if is_rogue(vendor, expected) else 0
        if rogue:
            ctx.store.add_finding(
                module=self.manifest.name, type="rogue_device", severity=Severity.MEDIUM,
                target=h["ip"],
                title=f"Unexpected device vendor on {h['ip']}: {vendor}",
                detail=f"Vendor {vendor!r}"
                       + (f" (device type {label})" if label else "")
                       + " is not on the expected allow-list.",
                evidence=f"mac={h['mac']} vendor={vendor}",
                tags=["device", "rogue", f"vendor:{vendor}"]
                     + ([f"device:{dtype}"] if dtype else []))
        else:
            ctx.store.add_finding(
                module=self.manifest.name, type="device_identified", severity=Severity.INFO,
                target=h["ip"],
                title=f"{h['ip']} — {vendor}" + (f" ({label})" if label else ""),
                detail=f"MAC {h['mac']} -> {vendor}"
                       + (f"; classified as {label}. {why}" if label else ""),
                evidence=f"OUI {h['mac']} -> {vendor}",
                tags=["device", f"vendor:{vendor}"] + ([f"device:{dtype}"] if dtype else []))
        return rogue

    @staticmethod
    def _described(ctx, h, vendor: str, dtype: str) -> Tuple[str, str]:
        """(what the device is, why) in the words of the report and the asset page, which
        weigh the scan's own label against the open ports and the maker. ("", "") when
        nobody knows."""
        asset = next((a for a in ctx.store.assets() if a.ip == h["ip"]), None)
        network = ctx.store.annotation("network") or {}
        kind, why = judge(
            dtype, vendor, getattr(asset, "open_ports", ()), mac=h["mac"],
            reasoning=getattr(asset, "device_reasoning", ""),
            confidence=getattr(asset, "device_confidence", ""),
            os_guess=getattr(asset, "os_guess", ""),
            is_self=h["ip"] in (network.get("scanner_ips") or ()),
            is_gateway=h["ip"] == network.get("gateway"))
        label = wording(kind, dtype)
        return label, why if label else ""

    def _mark_private(self, ctx, h, expected) -> int:
        """A self-assigned MAC: record that, and say so where it matters, i.e. when the
        operator checks vendors against an allow-list and this one cannot be checked."""
        dtype = h["device_type"] or device_type_for("", h["hostname"])
        ctx.store.add_asset(ip=h["ip"], extra={"private_mac": True},
                            **({"device_type": dtype} if dtype else {}))
        self._fact(ctx, {"type": "device", "hash": f"{h['ip']}:device", "host": h["ip"],
                         "device_type": dtype, "mac": h["mac"], "private_mac": True}, 0.6)
        if any(e.strip() for e in expected):
            ctx.store.add_finding(
                module=self.manifest.name, type="device_unverified", severity=Severity.INFO,
                target=h["ip"], title=f"Device vendor of {h['ip']} cannot be checked",
                detail="Its MAC address was made up by the device itself (phones and laptops "
                       "do this per network; virtual machines always). It names no "
                       "manufacturer and may change, so the expected-vendor list says "
                       "nothing about it.",
                evidence=f"mac={h['mac']} (locally administered)",
                tags=["device", "private_mac"])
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

    def _incomplete(self, ctx, ips: List[str]) -> None:
        named = ", ".join(ips[:40]) + (", ..." if len(ips) > 40 else "")
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"),
            title=f"Device enrichment incomplete: {len(ips)} host(s) not looked at",
            detail="skipped: the run was stopped. Vendor, device type and an "
                   f"unexpected vendor may be missing for: {named}",
            evidence=named,
            tags=["device", "skipped", "coverage"])

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("device_enrich: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target=(ctx.target or "(none)"), title="Device enrichment skipped",
            detail=f"skipped: {reason}", tags=["device", "skipped"])
