# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.kismet_monitor — passive Kismet wireless monitor (Scan Engine v3, S3).

OBSERVE-ONLY wireless: Kismet listens on monitor-capable adapters and never
transmits/deauths/injects. With two of them each has its own band; one that hears
both takes turns, twice as long. They are selected by CAPABILITY (``core/listening.py``,
not by name), the default-route / SSH interface is REFUSED (self-lockout guard), and
each is CLAIMED through the core.state registry before monitor mode is set
via the existing scoped sudo (iw/ip). Kismet runs headless, bounded by duration
(SIGINT stop); the resulting kismetdb is parsed by :mod:`core.kismetdb`. Managed
mode is RESTORED and the adapters RELEASED on success AND on any error. Where it
listened is written down in ``stats["wifi"]`` (:mod:`core.ears_words`).

The recording also tells how well the adapter heard the own access points
(``wifi.beacons``, for blue.ear_check). That never changes a finding from here.

Wi-Fi AP facts corroborate ESP deauth detections through the existing P5
``esp_wifi_active_attack`` correlation rule (same bssid join) — no new rule here.

The subprocess/detection layer is module-level so tests inject a kismetdb fixture
and mock iw/sudo without any radio.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from shutil import which
from typing import Dict, List, Optional, Tuple

from core import adapters, airodump, bands, ears_words, listening
from core.module import Module, Manifest
from core.oui import hosts_by_mac, mac_key
from core.radio import known
from core.this_device import own_macs as _own_macs
from core.registry import register
from core.schema import Severity
from core.kismetdb import parse_kismetdb
from core.sensor import EngineRun, run_engine
from core.state import interface_safety_check

log = logging.getLogger("sentinel.kismet_monitor")


def _receivers(receivers: Dict[str, int], hosts: Dict[str, list], limit: int = 8) -> str:
    """' They went to: ...', the devices by address and, where this scan knows it, IP."""
    if not receivers:
        return ""
    names = ["every device" if mac == "FF:FF:FF:FF:FF:FF" else
             " ".join([mac, *(f"({h.ip})" for h in hosts.get(mac_key(mac), [])[:1])]) + f" {n}x"
             for mac, n in list(receivers.items())[:limit]]
    more = f" and {len(receivers) - limit} more" if len(receivers) > limit else ""
    return f" They went to: {', '.join(names)}{more}."


def _kismet_path(config) -> str:
    return (getattr(config, "kismet_path", "") or "kismet").strip() or "kismet"


def _priv(args: List[str]) -> List[str]:
    """Prefix `sudo -n` when not already root (never prompts; a missing sudoers
    rule fails fast). The scoped rule for iw/ip lives in deploy/sudoers.d/."""
    if os.geteuid() == 0:
        return list(args)
    return ["sudo", "-n", *args]


def _run_cmd(args: List[str], timeout: int = 10) -> Tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           check=False)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # noqa: BLE001
        return 1, str(e)


def _source(post: listening.Post) -> str:
    """How Kismet is told about an adapter. One that has only 2.4 GHz knows its channels by
    itself. For any other they are named: else Kismet adds the wide variants of each channel on
    5 GHz to its list, and is on every single one only for a third of the time."""
    a = adapters.abilities().get(post.iface)
    if "5" not in post.bands and not (a and "5" in a.bands()):
        return post.iface
    return f'{post.iface}:channels="{",".join(map(str, post.channels))}"'


def _heard_at(result, posts: List[listening.Post]) -> List[int]:
    """The channels of the adapters that have heard anybody. One that heard nobody may be deaf,
    and Kismet goes on without an adapter that does not start."""
    said = {bands.band(int(m.group())) for row in (*result.wifi_aps, *result.clients)
            if (m := re.match(r"[0-9]{1,3}", str(row.get("channel") or "")))}
    return [c for p in posts if said.intersection(p.bands) for c in p.channels]


def _own_points(config) -> Dict[str, Optional[int]]:
    """The own access points and their channels. {} when they cannot be told: then their
    beacons are not counted, and nothing else is missing."""
    try:
        home = known.home(config)
        return {b: p.channel for b, p in home.points.items() if b not in home.own}
    except Exception as e:  # noqa: BLE001 - an extra must not cost the scan
        log.warning("the own access points are not known: %s", e)
        return {}


def _run_kismet(args: List[str], logdir: Path, *, duration: int,
                should_stop=None) -> Optional[EngineRun]:
    """Run Kismet headless for ``duration`` seconds then SIGINT (clean flush of
    the kismetdb). Module-level so tests monkeypatch it to drop a kismetdb
    fixture into ``logdir``. Never raises on a non-zero exit."""
    return run_engine(args, logdir, seconds=duration, live=True, should_stop=should_stop)


@register
class KismetMonitor(Module):
    manifest = Manifest(
        name="blue.kismet_monitor",
        category="blue",
        title="Wireless monitor (Kismet)",
        description="Passive Kismet wireless capture on a monitor adapter (observe-only)",
        requires_tools=["kismet"],
        requires_hw=["wifi_monitor"],
        provides=["kismet"],
        produces=["wifi_ap", "observation"],
        offensive=False,
        phase="S3",
        display="Wireless monitor (Kismet)",
    )

    def is_available(self, ctx) -> Tuple[bool, str]:
        cfg = ctx.config
        db = (getattr(cfg, "kismet_db", "") or "").strip()
        if db:                            # parse-only mode needs no adapter
            return (True, "") if Path(db).exists() else (False, f"kismetdb not found: {db}")
        if which(_kismet_path(cfg)) is None:
            return (False, "kismet not installed")
        whys = []
        for there in bands.split(listening.wanted(cfg)).values():
            ifaces, why = listening.order(cfg, there, listening.KISMET) if there else ([], "")
            for iface in ifaces:
                ok, why = interface_safety_check(iface, run_id=self._run_id(ctx),
                                                 config=cfg, lent_is_free=True)
                if ok:
                    return (True, "")
            whys += [why] if why else []
        return (False, whys[0] if whys else "no free monitor-capable Wi-Fi adapter detected")

    def run(self, ctx) -> None:
        cfg = ctx.config
        db = (getattr(cfg, "kismet_db", "") or "").strip()
        if db:
            self._parse_only(ctx, Path(db))
            return

        logdir = None
        try:
            logdir = self._make_logdir(cfg)
            with listening.hold(
                    cfg, listening.wanted(cfg), module=self.manifest.name,
                    run_id=self._run_id(ctx), label=f"kismet_monitor {ctx.workflow}",
                    on=lambda post: self._enable_monitor(ctx, post.iface),
                    off=lambda iface: self._restore_managed(ctx, iface), log=ctx.log,
                    check=lambda iface, **how: interface_safety_check(iface, config=cfg, **how)
                    ) as held:
                if held.posts:
                    self._listen(ctx, held.posts, logdir)
                elif held.failed:
                    raise RuntimeError("; ".join(dict.fromkeys(held.missing.values())))
                else:
                    self._skip(ctx, held.missing.get("2.4") or next(iter(held.missing.values())))
        except Exception as e:  # noqa: BLE001 — a scan failure must not crash the run
            ctx.log.error("kismet_monitor failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target="(kismet)", title="Wireless monitor failed", detail=str(e),
                tags=["wireless", "kismet", "error"])
        finally:
            if logdir is not None:
                self._cleanup(logdir)                # guaranteed cleanup

    def _listen(self, ctx, posts: List[listening.Post], logdir: Path) -> None:
        """One Kismet with all adapters: it puts together what they hear."""
        cfg = ctx.config
        duration = listening.seconds(cfg, self.manifest.name, posts)
        args = [_kismet_path(cfg), *(word for p in posts for word in ("-c", _source(p))),
                "--no-ncurses", "--silent", "--log-to-stdout=false", "--log-prefix", str(logdir),
                "--log-types", "kismet"]
        where = ", ".join(f"{p.iface} ({' and '.join(p.bands)} GHz)" for p in posts)
        ctx.log.info("kismet_monitor: capturing on %s for <=%ds (observe-only)", where, duration)
        began = time.monotonic()
        engine = _run_kismet(args, logdir, duration=duration,
                             should_stop=getattr(ctx, "should_stop", None))
        took = min(time.monotonic() - began, duration)
        failure = engine.describe() if engine is not None else ""
        kdb = self._find_kismetdb(logdir)
        if failure or (kdb is None and not (engine is not None and engine.stopped)):
            self._failed(ctx, posts[0].iface, failure or "it wrote no capture database")
        if kdb is not None:
            result = parse_kismetdb(
                kdb, own=_own_points(cfg),
                max_records=int(getattr(cfg, "kismet_max_records", 5000) or 5000))
            self._emit(ctx, result)
            if there := _heard_at(result, posts):
                ears_words.note(ctx.store, there, ears_words.LISTENED, took,
                                listening.each([(p, took) for p in posts]))

    def _parse_only(self, ctx, kdb: Path) -> None:
        if not kdb.exists():
            self._skip(ctx, f"kismetdb not found: {kdb}")
            return
        self._emit(ctx, parse_kismetdb(
            kdb, own=_own_points(ctx.config),
            max_records=int(getattr(ctx.config, "kismet_max_records", 5000) or 5000)))

    # --- monitor-mode control (iw/ip via scoped sudo) --------------------
    def _enable_monitor(self, ctx, iface: str) -> None:
        _run_cmd(_priv(["ip", "link", "set", iface, "down"]))
        rc, out = _run_cmd(_priv(["iw", "dev", iface, "set", "type", "monitor"]))
        _run_cmd(_priv(["ip", "link", "set", iface, "up"]))
        if rc != 0:
            raise RuntimeError(f"could not set {iface} to monitor mode (rc={rc})")

    def _restore_managed(self, ctx, iface: str) -> None:
        try:
            _run_cmd(_priv(["ip", "link", "set", iface, "down"]))
            _run_cmd(_priv(["iw", "dev", iface, "set", "type", "managed"]))
            _run_cmd(_priv(["ip", "link", "set", iface, "up"]))
            ctx.log.info("kismet_monitor: restored %s to managed mode", iface)
        except Exception as e:  # noqa: BLE001
            ctx.log.error("kismet_monitor: failed to restore %s: %s", iface, e)

    # --- emit -------------------------------------------------------------
    def _emit(self, ctx, result) -> None:
        kb = getattr(ctx, "kb", None)
        mod = self.manifest.name
        hosts = hosts_by_mac(ctx.store.assets())
        networks = {ap["bssid"]: ap for ap in result.wifi_aps if ap.get("bssid")}
        for bssid, ap in networks.items():
            for host in hosts.get(mac_key(bssid), []):
                self._on_wifi(ctx, host, "access point", bssid, ap, ap)
            ctx.store.add_asset(ip=bssid, kind="wifi_ap", mac=bssid,
                                ssid=ap.get("ssid", ""),
                                channel=str(ap.get("channel", "")),
                                encryption=ap.get("encryption", ""),
                                signal=ap.get("signal", ""), vendor=ap.get("vendor", ""),
                                extra={"observed_by": "kismet"})
            if kb is not None:
                self._fact(kb, "wifi_ap", {
                    "bssid": bssid, "ssid": ap.get("ssid", ""),
                    "channel": str(ap.get("channel", "")),
                    "encryption": ap.get("encryption", ""), "observed": "passive"},
                    mod, 0.7)
        access_points = {a.ip: {"ssid": a.ssid, "channel": a.channel}
                         for a in ctx.store.assets() if a.kind == "wifi_ap"} | networks
        mine = _own_macs()
        for c in result.clients:
            if not c.get("mac") or mac_key(c["mac"]) in mine:
                continue
            owners = hosts.get(mac_key(c["mac"]), [])
            # A "bridged" device is a wired machine heard through an AP: noted below, but
            # not listed as a Wi-Fi client.
            if "bridged" in c.get("type", "").lower() or c["mac"] in access_points:
                pass
            elif len(owners) == 1:               # a scanned host is that host, not a second one
                bssid = c.get("bssid", "")
                self._on_wifi(ctx, owners[0], "client", bssid,
                              access_points.get(bssid, {}), c)
            else:
                extra = {"observed_by": "kismet", "kismet_type": c.get("type", "")}
                if c.get("bssid") in access_points:
                    extra["bssid"] = c["bssid"]
                if times := self._times(c):
                    extra["wifi"] = times
                ctx.store.add_asset(ip=c["mac"], kind="wifi_client", mac=c["mac"],
                                    # its own is just the one the receiver was tuned to
                                    channel=str(access_points.get(c.get("bssid"), {}).get(
                                        "channel") or c.get("channel", "")),
                                    signal=c.get("signal", ""),
                                    vendor=c.get("vendor", ""), extra=extra)
            if kb is not None:
                self._fact(kb, "observation", {
                    "type": "wifi_client", "hash": c["mac"], "target": c["mac"],
                    "observed": "passive"}, mod, 0.5)
        # What the frames show about each sender: blue.esp_sensor only gets their number.
        ctx.store.set("wifi.deauth", {mac: v.as_dict() for mac, v in result.deauth.items()})
        ctx.store.set("wifi.beacons", result.beacons)
        if result.recorded:
            ctx.store.set("wifi.recorded", dict(zip(("from", "to"), result.recorded)))
        if result.counting:
            ctx.log.info("kismet_monitor: %s", result.counting)
        ours = _own_points(ctx.config) if result.findings else {}
        for f in result.findings:
            target, tags = f.get("target", "").upper(), list(f.get("tags") or [])
            if any(t.startswith("deauth:") for t in tags):
                if who := result.deauth.get(target):
                    f["detail"] += _receivers(who.receivers, hosts)
                if target not in ours:           # heard around here, nothing ties it to this
                    tags.append("ambient")       # network: the word of blue.esp_sensor
            ctx.store.add_finding(
                module=mod, type=f["type"], severity=f.get("severity", "info"),
                target=f.get("target", ""), title=f.get("title", ""),
                detail=f.get("detail", ""), evidence=f.get("evidence", ""), tags=tags)
        ctx.log.info("kismet_monitor: %d AP(s), %d client(s), %d alert(s)",
                     len(result.wifi_aps), len(result.clients), len(result.findings))

    @classmethod
    def _on_wifi(cls, ctx, host, role: str, bssid: str, network: dict, heard: dict) -> None:
        """Note on a host how it is on the air (the same record red.wifi_scan writes). When
        another ear has heard it before, ``heard`` keeps the strength of each ear."""
        wifi = {"role": role, "ap": bssid, "ssid": network.get("ssid", ""),
                "channel": str(network.get("channel") or heard.get("channel") or ""),
                "signal": heard.get("signal", ""), "seen_by": "kismet", **cls._times(heard)}
        before = host.extra.get("wifi") if isinstance(host.extra, dict) else None
        wifi["heard"] = airodump.ears(before, "kismet", heard.get("signal"))
        ctx.store.add_asset(ip=host.ip, extra={"wifi": {k: v for k, v in wifi.items() if v}})

    @staticmethod
    def _times(heard: dict) -> Dict[str, int]:
        """When a device was first and last heard, epoch seconds."""
        times = {"first": heard.get("first_seen"), "last": heard.get("last_seen")}
        return {k: int(v) for k, v in times.items() if isinstance(v, (int, float)) and v > 0}

    @staticmethod
    def _fact(kb, kind, attrs, mod, conf) -> None:
        try:
            kb.add_fact(kind, {k: v for k, v in attrs.items() if v not in (None, "")},
                        source_module=mod, confidence=conf)
        except Exception:  # noqa: BLE001
            pass

    # --- helpers ----------------------------------------------------------
    def _run_id(self, ctx) -> str:
        return getattr(getattr(ctx.store, "run", None), "run_id", "") or "kismet_monitor"

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("kismet_monitor: skipped — %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target="(kismet)", title="Wireless monitor skipped",
            detail=f"skipped: {reason}", tags=["wireless", "kismet", "skipped"])

    def _failed(self, ctx, iface: str, why: str) -> None:
        ctx.log.error("kismet_monitor: kismet failed: %s", why)
        ctx.store.add_finding(
            module=self.manifest.name, type="module_error", severity=Severity.LOW,
            target=iface, title="Wireless monitor incomplete: Kismet failed",
            detail=f"Kismet did not finish normally: {why}. An empty Wi-Fi list from this "
                   "run does not mean nothing was on air.",
            tags=["wireless", "kismet", "error"])

    def _find_kismetdb(self, logdir: Path) -> Optional[Path]:
        try:
            hits = sorted(logdir.glob("*.kismet"))
            return hits[0] if hits else None
        except OSError:
            return None

    def _make_logdir(self, config) -> Path:
        base = Path(getattr(config, "root", ".")) / "data" / "state" / "kismet-run"
        try:
            base.mkdir(parents=True, exist_ok=True)
        except Exception:  # noqa: BLE001
            base = Path(getattr(config, "captures_dir", "."))
            base.mkdir(parents=True, exist_ok=True)
        d = base / f"run-{int(time.time()*1000)}-{os.getpid()}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _cleanup(self, logdir: Path) -> None:
        try:
            shutil.rmtree(logdir, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass
