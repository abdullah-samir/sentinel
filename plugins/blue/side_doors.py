# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.side_doors: which of the hotspots that this scan heard belong to devices of the owner?

A lamp or a plug that cannot reach the Wi-Fi opens a hotspot of its own, often without a
password: a door into the house beside the router. The Wi-Fi steps of the run have heard it;
this one compares what they heard with the address book. A band on which none of them has been is
searched here (``core.airsearch``, some seconds, only listening), because phones open their
hotspots on 5 GHz. It sends nothing, so it is always available, and it needs neither the
dashboard nor the sensor board.

What it says is decided in ``core.radio.doors_rules`` (whose is it, how sure is that) and
``core.radio.doors_runs`` (how often earlier scans heard it), and worded in
``core.radio.doors_words``. The page and the panel judge the saved result with the same code,
so a finding and a page cannot disagree. The step belongs behind all that listen, and behind
the roll call, which asks silent devices once more: only then "it is not in the network" is
certain.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from core import airsearch, bands, ears_words
from core.module import Manifest, Module
from core.oui import mac_key, maker_for
from core.radio import doors_words, files, protocol, record
from core.radio.doors_rules import LEVELS
from core.radio.doors_runs import Looks, Story, checked_of, look_of, question_of, stories
from core.radio.doors_watch import FLOOD
from core.radio.known import home, known
from core.registry import register
from core.schema import Severity, host_assets, is_up, moment, utcnow_iso

DOORS_MAX = 64
_SEVERITY = {"bad": Severity.HIGH, "warn": Severity.MEDIUM}      # a note is no finding
_LOCK = {True: "open", False: "protected", None: "cipher_unknown"}
# The steps that listen on all channels, and the setting that says for how long.
_SECONDS = {"red.wifi_scan": "wifi_scan_seconds", "blue.kismet_monitor": "kismet_duration_seconds"}


@register
class SideDoors(Module):
    manifest = Manifest(
        name="blue.side_doors", category="blue", title="Side doors", display="Side doors",
        description="Compares the hotspots that were heard with your known devices. Sends "
                    "nothing.",
        consumes=["wifi_ap", "host"], provides=["side_doors"])

    def is_available(self, ctx) -> Tuple[bool, str]:
        if getattr(getattr(ctx, "config", None), "radio_enabled", True) is False:
            return False, "the radio features are switched off (SENTINEL_RADIO=0)"
        return True, ""

    def run(self, ctx) -> None:
        try:
            self._compare(ctx)
        except Exception as e:  # noqa: BLE001 - the run goes on without this comparison
            ctx.log.error("side_doors: failed (%s: %s)", type(e).__name__, e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target=ctx.target or "(wifi)", title="Side doors could not be checked",
                detail=f"{type(e).__name__}: {e}", tags=["radio", "doors", "error"])

    def _compare(self, ctx) -> None:
        found, book = _search(ctx), known(ctx.config)
        net = home(ctx.config, book)           # it knows what the search has found out
        for f in found:
            _keep(ctx, f, net)
        run = _so_far(ctx)
        here = [d for d in book.devices if d.here is not False]
        since, until = moment(run["started_at"]), moment(run["finished_at"])
        said = {"since": since, "until": until, "doors": [], "checked": None,
                "known": sum(bool(d.mac) for d in here), "no_mac": sum(not d.mac for d in here),
                "others": 0, "own_heard": False, "unknown_point": None,
                "asked": run["stats"]["radio"]["doors"]["asked"]}
        look = look_of(run)
        if look is None or not look.listened:
            why = doors_words.not_checked(look.problem if look else "")
            ctx.log.info("side_doors: not checked. %s", why)
            record.put(ctx.store, "doors", {**said, "state": "unavailable", "level": "none",
                                            "headline": "Not checked", "why": why})
            return
        told, judged = stories([look, *Looks(ctx.config).read()], book, net)
        heard = _in_order([(s, _entry(s)) for s in told if s.last == look.when])
        silent = [_entry(s) for s in sorted(told, key=lambda s: -s.last) if s.last != look.when]
        many = _many(heard, until)
        said.update(doors=[e for _, e in heard[:DOORS_MAX]], checked=checked_of(judged),
                    others=judged.others, own_heard=judged.own_heard,
                    unknown_point=question_of(judged))
        record.put(ctx.store, "doors", {**said, **doors_words.picture(
            said["doors"], said["checked"], said["known"], burst=many, earlier=silent,
            question=said["unknown_point"], now=until)})
        self._report(ctx, run, heard[:DOORS_MAX], many)
        ctx.log.info("side_doors: %d networks heard, %d of them from a device of yours",
                     judged.networks, sum(e["kind"] == "hotspot" for _, e in heard))

    def _report(self, ctx, run: dict, heard: List[Tuple[Story, dict]],
                many: Optional[dict]) -> None:
        """The findings, and in the run's list of networks whose hotspot each one is."""
        if many:
            ctx.store.add_finding(
                module=self.manifest.name, type="own_device_hotspot", severity=Severity.MEDIUM,
                target="(wifi)", title=many["title"], detail=f"{many['means']} {many['todo']}",
                evidence=f"hotspots={many['count']}", tags=record.tags(ctx.store, "doors"))
        rows = {mac_key(a.get("mac")) or mac_key(a.get("ip")): a for a in run["assets"]
                if a.get("kind") == "wifi_ap"}
        hosts = {mac_key(a.get("mac")): str(a.get("ip")) for a in host_assets(run)
                 if is_up(a)}
        reported = {mac_key(f.get("target")) for f in run["findings"]
                    if f.get("type") == "wifi_open"}
        for story, e in heard:
            if e["kind"] != "hotspot":
                continue                         # on somebody else's Wi-Fi: only in the report
            if many and _doubtful(e):
                continue                         # told above, all in one
            row, device = rows.get(e["bssid"], {}), e["device"]
            if device and not e["imitated"]:
                ctx.store.add_asset(ip=row.get("ip") or e["bssid"], kind="wifi_ap", extra={
                    "hotspot_of": device["name"], "hotspot_of_key": device["key"]})
            if e["level"] not in _SEVERITY or e["bssid"] in reported:
                continue
            extra = row.get("extra") or {}
            ctx.store.add_finding(
                module=self.manifest.name, type="own_device_hotspot",
                severity=_SEVERITY[e["level"]], target=e["bssid"], title=e["title"],
                detail=f"{e['means']} {e['why']}",
                evidence="; ".join(f"{k}={v}" for k, v in (
                    ("device", device["name"] if device else " or ".join(e["one_of"])),
                    ("channel", e["channel"]), ("heard_by", extra.get("observed_by"))) if v),
                tags=_tags(ctx.store, story, e, hosts))


def _search(ctx) -> Tuple[airsearch.Found, ...]:
    """Look for networks on the bands where no step of this run has been."""
    air, steps = ctx.store.annotation("wifi"), ctx.store.annotation("steps")
    if isinstance(air, dict):
        state = ears_words.of(air)
    else:                                      # steps that do not write down where they were
        said = _listening(ctx.config, steps)
        state = {"2.4": ears_words.LISTENED if said["seconds"] is not None else ears_words.NONE,
                 "5": ears_words.NONE}
    left = [c for b in bands.BANDS if state[b] == ears_words.NONE for c in bands.on(b)]
    if not left:
        return ()
    found = airsearch.search(ctx.config, left, getattr(ctx, "should_stop", None) or (lambda: False))
    if not found.channels:
        ctx.log.info("side_doors: %s was not searched. %s",
                     " and ".join(f"{b} GHz" for b in bands.BANDS if state[b] == "none"), found.why)
        return ()
    if not isinstance(air, dict) and state["2.4"] == ears_words.LISTENED:
        ears_words.note(ctx.store, bands.on("2.4") if said["channels"] == "all" else
                        said["channels"], ears_words.LISTENED, said["seconds"])
    ears_words.note(ctx.store, found.channels, ears_words.SEARCHED)
    here = {mac_key(a.mac) for a in ctx.store.assets() if a.kind == "wifi_ap"}
    return tuple(f for f in found.rows if f.bssid not in here)


def _keep(ctx, f: airsearch.Found, net) -> None:
    """A network that only the search has found is kept like what the other steps found, so that
    the page judges the saved run in the same way."""
    row, tie = f.row(), net.tie(f.bssid)
    by, why = ("address", net.points[f.bssid].why or "known as yours") if f.bssid in net.points \
        else ("host", "its address is next to that of an access point of yours") if tie else \
        ("name", "it has the name of your network") if f.ssid and f.ssid in net.names \
        and f.bssid not in net.not_mine else ("", "")
    extra = {"observed_by": "search", "network": "own" if by else "neighbour",
             **({"own_by": by, "own_because": why} if by else {}),
             **({"wps": "locked" if f.locked else "on"} if f.wps else {})}
    ctx.store.add_asset(ip=f.bssid, kind="wifi_ap", mac=f.bssid, alive=True,
                        vendor=maker_for(f.bssid, ctx.config), hostname=f.ssid, ssid=f.ssid,
                        channel=row["channel"], encryption=f.security, signal=row["signal"],
                        extra=extra)


def _so_far(ctx) -> dict:
    """This run as it would be saved now, with what only the run itself knows: how long and
    where its steps listened, and whom the roll call asked once more."""
    run = {**ctx.store.to_dict(), "finished_at": utcnow_iso()}
    stats = run["stats"] = dict(run.get("stats") or {})
    radio = stats.get("radio")
    stats["radio"] = {**(radio if isinstance(radio, dict) else {}), "doors": {
        "checked": _listening(ctx.config, stats.get("steps")), "asked": _asked(ctx.store)}}
    return run


def _listening(config, steps: Any) -> dict:
    """How long the steps of this run listened, and on which channels."""
    seconds, ran = 0.0, set()
    for step in steps if isinstance(steps, list) else ():
        name = step.get("module") if isinstance(step, dict) else None
        if name in _SECONDS and step.get("status") == "ran":
            ran.add(name)
            planned = files.number(getattr(config, _SECONDS[name], 0), 0.0)
            # One that was stopped early did not listen as long as it was meant to.
            seconds += min(planned, files.number(step.get("seconds"), planned))
    fixed = str(getattr(config, "wifi_scan_channel", "") or "").strip()
    only = [c for c in map(int, re.findall(r"[0-9]{1,3}", fixed)) if protocol.channel(c)]
    return {"seconds": round(seconds) or None,
            "channels": only if fixed and ran == {"red.wifi_scan"} else "all"}


def _asked(store) -> Dict[str, bool]:
    """{address: did it answer?} of the devices that the roll call asked once more."""
    missing = store.get("rollcall.missing")
    out = {mac_key(m): False for m, row in missing.items()
           if mac_key(m) and isinstance(row, dict) and row.get("asked") is True} \
        if isinstance(missing, dict) else {}
    call = record.of({"stats": {"radio": store.annotation("radio")}}).get("rollcall", {})
    asked = call.get("asked")
    back = asked.get("back") if isinstance(asked, dict) else None
    for row in back if isinstance(back, list) else ():
        mac = mac_key(row.get("mac")) if isinstance(row, dict) else ""
        if mac:
            out[mac] = True
    return out


def _entry(s: Story) -> dict:
    return doors_words.entry(s.door, first=s.first, last=s.last, seen=s.seen, looks=s.looks,
                             back=s.back, minutes=s.minutes, pushed=s.pushed)


def _doubtful(e: Mapping) -> bool:
    return e["kind"] == "hotspot" and e["level"] in _SEVERITY and not e["sure"]


def _many(heard: List[Tuple[Story, dict]], at: float) -> Optional[dict]:
    """Anybody can forge thirty hotspots with the addresses of our devices. More than a few that
    are not surely ours are one finding, or they would spoil the grade of every device."""
    doors = [e for _, e in heard if _doubtful(e)]
    if len(doors) <= FLOOD:
        return None
    copies = 2 * sum(e["imitated"] or e["where"] == "beside" for e in doors) > len(doors)
    return doors_words.burst("copies" if copies else "many", len(doors), at)


def _in_order(heard: List[Tuple[Story, dict]]) -> List[Tuple[Story, dict]]:
    return sorted(heard, key=lambda h: (LEVELS.index(h[1]["level"]), h[1]["id"]))


def _tags(store, story: Story, e: Mapping, hosts: Mapping[str, str]) -> List[str]:
    """A device that is a host of this run and offers a hotspot beside the Wi-Fi carries the
    finding itself. One that is gone has no card: then it counts for the network."""
    device = story.door.device
    more = [f"own_device:{device.mac.lower()}"] if device else []
    more += [f"door:{e['where']}", _LOCK[e["open"]]]
    if e["where"] == "beside":
        ip = hosts.get(device.mac) if device else ""
        if ip:
            return ["radio", "doors", "wireless", f"asset:{ip}", "own_network", *more]
    elif device and device.air and device.air.ap:
        more.append(f"left_ap:{device.air.ap}")
    return record.tags(store, "doors", *more)
