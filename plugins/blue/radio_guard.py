# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.radio_guard — what the sensor board heard since the last scan.

The radio guard (``core/radio/part_guard.py``) listens day and night inside the dashboard. A
scan sees minutes, the guard sees the hours between two scans, and this step puts them into
the report: how long the box really listened and why not in the rest, which hosts of the scan
are on Wi-Fi now, devices that nobody has met before, and attacks that were proven.

It listens to nothing itself, asks no device and sends nothing. ``core.radio.guard_run`` does
the arithmetic. Without a running dashboard the guard's own file tells the same up to the
moment it ended. With today's firmware, without the radio addition on the board, hours and
gaps are known and devices are not; the record then says so and never "none".

Each thing is told once. A new device that this scan has found is a host and no finding; one
that an earlier scan has met is no news; attacks during a scan are told by
``blue.esp_sensor``, those between two scans here.
"""
from __future__ import annotations

import time
from typing import Dict, List, Optional, Tuple

from core.device_kinds import called
from core.esp_link import iso_utc
from core.module import Manifest, Module
from core.oui import hosts_by_mac
from core.radio import client, guard_run, guard_words as words, known, record
from core.registry import register
from core.schema import NO_TIME, Severity, moment

EACH_MAX = 5                               # findings of one type; the last one counts the rest
DEAF_MAX = 3600                            # seconds; a shorter deafness is no finding
EAR = "the sensor board"                   # as the report says it: "heard by the sensor board"
EAR_5 = "the stick for 5 GHz"
NOT_HEARD = "the sensor board was not heard: connect it, or switch on its bridge (ESP page)"


@register
class RadioGuard(Module):
    manifest = Manifest(
        name="blue.radio_guard",
        category="blue",
        title="Radio guard",
        description="What the sensor board heard since the last scan: how long it listened, "
                    "who was on your Wi-Fi, new devices and proven attacks. Listens only.",
        requires_hw=["esp_sensor"],
        provides=["radio_guard"],
        produces=["host", "observation"],
        phase="R1",
        display="Radio guard",
    )

    def is_available(self, ctx) -> Tuple[bool, str]:
        try:
            return _available(ctx.config)
        except Exception as e:  # noqa: BLE001 - a probe must never raise
            return False, f"the radio guard could not be asked: {e}"

    def run(self, ctx) -> None:
        try:
            self._run(ctx)
        except Exception as e:  # noqa: BLE001 - the scan goes on without the guard
            ctx.log.error("radio_guard failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target="sensor board", title="Radio guard failed", detail=str(e),
                tags=["radio", "guard", "error"])

    def _run(self, ctx) -> None:
        rec = guard_run.since_last(ctx.config, _started(ctx))
        if rec is None:
            ctx.log.info("radio_guard: nothing to say: the board was never heard, or what it "
                         "heard cannot be read")
            return
        heard_now = {d["mac"]: d for d in rec.pop("devices", ())}
        hosts = hosts_by_mac(ctx.store.assets())
        _mark_hosts(ctx, rec, heard_now, hosts)
        unknown = _sort_new(ctx, rec, hosts)
        for n in unknown:
            _add_station(ctx, rec, n, heard_now.get(n["mac"]))
        self._new_devices(ctx, rec, unknown, heard_now, looked=bool(hosts))
        self._attacks(ctx, rec)
        self._deaf(ctx, rec)
        record.put(ctx.store, "guard", rec)
        ctx.store.set("radio.new", {n["mac"]: called("unknown", n["maker"]) for n in unknown})
        ctx.log.info("radio_guard: %s", _summary(rec))

    def _add(self, ctx, type_: str, severity: Severity, target: str, title: str, detail: str,
             evidence: str, *tags: str) -> None:
        ctx.store.add_finding(
            module=self.manifest.name, type=type_, severity=severity, target=target,
            title=title, detail=detail, evidence=evidence,
            tags=record.tags(ctx.store, "guard", *tags))

    def _new_devices(self, ctx, rec: dict, unknown: List[dict], heard_now: Dict[str, dict],
                     looked: bool) -> None:
        """``looked``: this scan knows hosts, so it can say that this is none of them."""
        for i, n in enumerate(unknown[:EACH_MAX]):
            rest = rec["new_n"] - EACH_MAX if i == EACH_MAX - 1 else 0
            uses = n["joined"] is True
            detail = (
                f"Maker: {n['maker'] or 'not known'}. It was first heard on {_date(n['first'])}"
                + (f' on "{n["ssid"]}"' if n["ssid"] else "") + ". "
                + ("" if uses else "Whether it got in is not known. ")
                + ("No saved scan knows it, and this one has not found it so far. " if looked
                   else "No saved scan knows it. ")
                + "It can be a new device of yours, a guest, or somebody who knows the password."
                + (f" {guard_run.at_least(rec)}{rest} more like it "
                   f"{'was' if rest == 1 else 'were'} heard and "
                   f"{'is' if rest == 1 else 'are'} not listed one by one." if rest > 0 else
                   " More new devices were heard at the same time and are not listed."
                   if rec["crowd"] and n is unknown[-1] else "")
                + "\nRemediation: Compare the address with the labels of your devices. If it is "
                  "yours, say so on the page Radio. If nobody knows it, change the Wi-Fi "
                  "password: then it has to leave.")
            self._add(ctx, "radio_new_device", Severity.LOW, n["mac"],
                      f"An unknown device {_verb(uses, n['mac'] in heard_now)}", detail,
                      f"mac={n['mac']} first={iso_utc(n['first'])} "
                      f"encrypted_data={'yes' if uses else 'not seen'}", *_ssid(n["ssid"]))

    def _attacks(self, ctx, rec: dict) -> None:
        found = rec["attacks"] or []
        for i, a in enumerate(found[:EACH_MAX]):
            rest = len(found) - EACH_MAX if i == EACH_MAX - 1 else 0
            signs = "; ".join(s.rstrip(".") for s in a["signs"])
            detail = (
                f"{_span(a['first'], a['last'])}, before this scan, somebody nearby sent "
                "messages that disconnect devices, in the name of your access point. "
                + (f"What shows it: {signs}. " if signs else "")
                + "Such messages can throw devices off the Wi-Fi, so cameras and sensors may "
                  "have missed something then."
                + (f" There {'was' if rest == 1 else 'were'} at least {rest} more, not listed "
                   "one by one." if rest > 0 else "")
                + '\nRemediation: Switch on "protected management frames" (802.11w) in the '
                  "router; use a cable"
                + (" or 5 GHz" if a.get("band") != "5" else "") + " for what must not drop out.")
            self._add(ctx, "radio_attack", Severity.HIGH, a["source"] or "own access point",
                      "Forged disconnect messages in the name of your access point", detail,
                      f"mac={a['source'] or '-'} first={iso_utc(a['first'])} "
                      f"last={iso_utc(a['last'])}; signs: {signs.replace('=', ':') or '-'}",
                      "deauth:forged", *_ssid(rec["net"]))

    def _deaf(self, ctx, rec: dict) -> None:
        """One notice for all the time in which Sentinel ran and the board heard nothing. That
        the Pi was off at night is no fault of the board and no finding."""
        if rec["deaf_s"] <= DEAF_MAX:
            return
        worst = max((g for g in rec["gaps"] if g["why"] in guard_run.DEAF),
                    key=lambda g: g["to"] - g["from"], default=None)
        why = worst["why"] if worst else ""
        detail = (
            "Sentinel was running, but the board did not hear your Wi-Fi. "
            + (f"The longest time was {words.length(worst['to'] - worst['from'])}, from "
               f"{_date(worst['from'])}. {worst['words']} " if worst else "")
            + "New devices and attacks in that time would not have been noticed. "
            + ("The board listens to one channel only, and goes on when your Wi-Fi is there "
               "again." if why == "channel" else
               "Check the board's cable, its antenna and its place."))
        self._add(ctx, "radio_guard_gap", Severity.INFO, "sensor board",
                  f"The sensor board was deaf for {words.length(rec['deaf_s'])}", detail,
                  "; ".join(f"{iso_utc(g['from'])} to {iso_utc(g['to'])} {g['why']}"
                            for g in rec["gaps"] if g["why"] in guard_run.DEAF))


# --------------------------------------------------------------------------- #
# what the run knows about it
# --------------------------------------------------------------------------- #
def _available(config) -> Tuple[bool, str]:
    if getattr(config, "radio_enabled", True) is False:
        return False, "the radio features are switched off (SENTINEL_RADIO=0)"
    live = client.live(config)
    part = live.part("guard")
    if live.fresh and part["state"] == "off":
        return False, "the radio guard is switched off (page Radio)"
    if live.fresh and part["state"] == "error":
        # Its file would tell of hours in which it may have failed. The next scan has them all.
        return False, f"the radio guard does not work at the moment: {part['why']}"
    # In its first minutes it has heard something and not written it down yet.
    if guard_run.has_run(config) or live.fresh and (
            part.get("begun") or (part.get("far") or {}).get("begun")):
        return True, ""
    return False, part["why"] or NOT_HEARD


def _started(ctx) -> float:
    """When the run began; now, if its record does not say."""
    begun, now = moment(getattr(ctx.store.run, "started_at", "")), time.time()
    return now if begun == NO_TIME else min(now, begun)


def _mark_hosts(ctx, rec: dict, heard_now: Dict[str, dict], hosts: Dict[str, list]) -> None:
    """Hosts of this scan that the board hears now are on Wi-Fi: only by their exact address,
    and only if it belongs to one host. What a USB adapter has noted says more (which access
    point) and stays. A device is never made a host because it was heard."""
    for mac, d in heard_now.items():
        owners = hosts.get(mac, ())
        if len(owners) != 1 or owners[0].extra.get("wifi"):
            continue
        ear, channel = _heard_by(rec, d)
        wifi = {"role": "client", "ssid": rec["net"], "channel": channel,
                "signal": _text(d.get("rssi")), "seen_by": ear}
        ctx.store.add_asset(owners[0].ip, extra={"wifi": {k: v for k, v in wifi.items() if v}})


def _heard_by(rec: dict, d: Optional[dict]) -> Tuple[str, str]:
    """Which ear hears this device now, and on which channel."""
    if d and d.get("band") == "5":
        return EAR_5, _text((rec["far"] or {}).get("channel"))
    return EAR, _text(rec["channel"])


def _sort_new(ctx, rec: dict, hosts: Dict[str, list]) -> List[dict]:
    """Which of the new devices are still unknown? One that this scan has found gets its
    address there. One that another scan has met since is no news and leaves the record.
    ``new_n`` then counts the unknown ones, and the headline follows."""
    book = known.known(ctx.config) if rec["new"] else None
    keep, unknown = [], []
    for n in rec["new"]:
        owners = hosts.get(n["mac"])
        if not owners and book.exact(n["mac"]) is not None:
            continue
        n["ip"] = owners[0].ip if owners else ""
        keep.append(n)
        if not owners:
            unknown.append(n)
    rec["new_n"] -= len(rec["new"]) - len(unknown)
    rec["new"] = keep
    rec["headline"], rec["level"] = guard_run.headline(rec)
    return unknown


def _add_station(ctx, rec: dict, n: dict, now: Optional[dict]) -> None:
    """A row for it on the page Assets, as the Wi-Fi scan writes one. ``alive`` and a strength
    only if it is heard now."""
    if any(a.ip == n["mac"] for a in ctx.store.assets()):
        return                             # the USB adapter has heard it in this scan
    ear, channel = _heard_by(rec, now)
    ctx.store.add_asset(
        ip=n["mac"], kind="wifi_client", mac=n["mac"], vendor=n["maker"],
        alive=now is not None, signal=_text((now or {}).get("rssi")), ssid=n["ssid"],
        channel=channel, extra={"observed_by": ear, "network": "own"})


def _summary(rec: dict) -> str:
    counts = rec["counts"]
    return (f"listened {rec['heard_s'] / 3600:.1f} of {rec['window_s'] / 3600:.1f} h"
            + (f", {words.many(counts['now'], 'device')} heard now" if counts else "")
            + (f", {rec['new_n']} unknown" if rec["mode"] == "full" or rec["new_n"] else
               ", devices not known without the radio addition"))


# --------------------------------------------------------------------------- #
# words
# --------------------------------------------------------------------------- #
def _verb(uses: bool, now: bool) -> str:
    """It may have left days ago."""
    return ("uses" if now else "used") + " your Wi-Fi" if uses else \
        ("talks" if now else "talked") + " to your access point"


def _text(value) -> str:
    return "" if value is None else str(value)


def _ssid(name: str) -> List[str]:
    return [f"ssid:{name}"] if name else []


def _local(at: float, form: str) -> str:
    try:
        return time.strftime(form, time.localtime(at))
    except (OverflowError, ValueError, OSError):
        return "an unknown time"


def _date(at: float) -> str:
    """"14 March at 03:12", in the time zone of this appliance."""
    return _local(at, "%-d %B at %H:%M")


def _span(first: float, last: float) -> str:
    """"On 14 March from 14:02 to 14:05"."""
    day, a, b = _local(first, "%-d %B"), _local(first, "%H:%M"), _date(last)
    if b == _date(first):
        return f"On {day} at {a}"
    return f"On {day} from {a} to {_local(last, '%H:%M')}" if _local(last, "%-d %B") == day \
        else f"From {_date(first)} to {b}"
