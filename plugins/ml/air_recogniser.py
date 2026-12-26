# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""ml.air_recogniser — what probably sent on 2.4 GHz while this scan ran?

It has the sensor board listen to the whole band fifteen times, about 21 seconds, and names
what it hears with the same rules as the live picture (``core/radio/air_rules.py``): Wi-Fi,
Bluetooth, a microwave oven, a steady signal, unknown. The questions go through the bridge of
the dashboard, not through the live picture, because that one pauses during a scan.

Without the bridge there are only the sweeps that ``blue.esp_sensor`` made earlier in the same
run, one or two long sums. They show what stays at its place, not what jumps or beats, so then
only Wi-Fi, Bluetooth in the background and a steady signal get a name, the rest is "unknown".

It listens only, and it names a kind of sender, never a device.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from typing import Any, List, Optional, Sequence, Tuple

from core import esp_link
from core.module import Manifest, Module
from core.radio import air_box, air_model, air_rules, air_words, known, record
from core.radio.air_rules import Label, Row
from core.registry import register
from core.schema import NO_TIME, Severity, moment

KEY = "air"
LOOKS = 15                                 # the rules say "sure" only from so many rows on
LOOK_SECONDS = 1.4                         # one, through the bridge's queue (measured)
PATIENCE = 14.0                            # seconds for one answer. The bridge itself waits up
#                                            to 12.5; before that it would not send the next one
OVERLAP = 5                                # MHz of the own channel that a disturber covers
IN_A_SUM = ("wifi", "beacons", "steady")   # kinds that one long sum can show

NOT_LOOKED = "The air was not looked at in this scan: "
ONE_LOOK = ("There was only one long look at the band. In that, nobody can tell what jumps from "
            "what stays.")
LONG_LOOKS = ("There were only long looks at the band. In those, nobody can tell what jumps from "
              "what stays.")
NO_LINK = "the dashboard's connection to the sensor board is missing"
NO_ANSWER = "the sensor board did not answer"
IN_USE = "the board's two small radios are in use, so they were left alone"
CHANGED = "the sensor board was set to other channels meanwhile"
STOPPED = "the scan was stopped before that"
UNUSABLE = {"few": "the sensor board is set to a few channels only",
            "silent": "the two radios of the sensor board do not answer"}

_now, _monotonic = time.time, time.monotonic       # seams for the tests


@dataclass
class _Heard:
    """What the looks of this step gave. ``why``: the last trouble, for when there are too few
    rows."""
    rows: List[Row] = field(default_factory=list)
    until: float = 0.0                     # when the last row came
    seconds: float = 0.0                   # from the first question to it
    why: str = ""


@register
class AirRecogniser(Module):
    manifest = Manifest(
        name="ml.air_recogniser", category="ml",
        title="Air recogniser",
        description="Says what probably sends strongly on 2.4 GHz: Wi-Fi, Bluetooth, a "
                    "microwave oven or something unknown. Listens only.",
        requires_hw=["esp_sensor"], provides=["air_sources"],
        phase="R", display="Air recogniser")

    def is_available(self, ctx) -> Tuple[bool, str]:
        cfg = ctx.config
        if not getattr(cfg, "radio_enabled", True):
            return False, "the radio features are switched off (SENTINEL_RADIO=0)"
        if not getattr(cfg, "esp_active_sweep", True):
            return False, "the sweeps of the 2.4 GHz band are switched off for this run"
        if esp_link.link_state(cfg, _port(cfg)).live or ctx.store.get("rf.sweeps"):
            return True, ""
        return False, ("needs the dashboard's connection to the sensor board, or a sweep made "
                       "earlier in the same scan")

    def run(self, ctx) -> None:
        try:
            self._run(ctx)
        except Exception as e:  # noqa: BLE001 - the air must not cost the scan
            ctx.log.error("air_recogniser failed (%s: %s)", type(e).__name__, e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target="2.4 GHz", title="The air could not be judged",
                detail=f"{type(e).__name__}: {e}", tags=["radio", KEY, "error"])

    def _run(self, ctx) -> None:
        home = known.home(ctx.config)
        heard = self._listen(ctx, home)
        own = air_box.own_channel(home) or _lab_channel(ctx)
        read = _read_channels(ctx, home)
        if len(heard.rows) >= air_rules.MIN_ROWS:
            said = self._name(ctx, heard, home, own, read)
        else:
            said = _from_sums(ctx, home, own, read)
            if said is None:
                self._not_looked(ctx, heard.why)
                return
        record.put(ctx.store, KEY, said)
        names = ", ".join(x["name"] + (f" ({x['sure']})" if x["sure"] else "")
                          for x in said["labels"])
        ctx.log.info("air_recogniser: %s", f"heard {names}" if names else said["headline"])

    # --- listening --------------------------------------------------------
    def _listen(self, ctx, home) -> _Heard:
        cfg, port = ctx.config, _port(ctx.config)
        heard, stop = _Heard(), ctx.should_stop

        def ask(command: str) -> Optional[dict]:
            reply = esp_link.request_command(cfg, command, port=port, timeout=PATIENCE,
                                             by=ctx.store.run.run_id, should_stop=stop)
            return reply.record.frame if reply.ok else None

        if not esp_link.link_state(cfg, port).live:
            heard.why = NO_LINK
            return heard
        at_rest = _at_rest(ask("status"))
        if at_rest is None and not stop():     # one refusal was seen on a board that was fine
            at_rest = _at_rest(ask("status"))
        if not at_rest:
            heard.why = STOPPED if stop() else NO_ANSWER if at_rest is None else IN_USE
            return heard
        ctx.log.info("air_recogniser: listening to the band %d times, about %d s", LOOKS,
                     round(LOOKS * LOOK_SECONDS))
        sending, failed, begun = air_box.Sending(), 0, _monotonic()
        sending.share(begun)
        for _ in range(LOOKS):
            if stop():
                heard.why = STOPPED
                break
            asked = _monotonic()
            frame = ask(f"scan {air_rules.PASSES}")
            own = air_box.beside(home, sending.share(_monotonic()))
            wrong = air_rules.unusable(frame, air_rules.PASSES) if frame else "no answer"
            row = None if wrong else air_rules.read_row(frame, air_rules.PASSES, own)
            if row is None:
                heard.why, failed = UNUSABLE.get(wrong, NO_ANSWER), failed + 1
                if failed == 2 or wrong in UNUSABLE:
                    break
                continue
            if heard.rows and heard.rows[-1].channels != row.channels:
                heard.rows, heard.why, begun = [], CHANGED, asked
            heard.rows.append(row)
            heard.until, heard.seconds, failed = _now(), _monotonic() - begun, 0
        if heard.rows and _at_rest(ask("status")) is False:
            heard.rows, heard.why = [], IN_USE     # then the rows may show the board itself
        return heard

    # --- what it was --------------------------------------------------------
    def _name(self, ctx, heard: _Heard, home, own: Optional[int],
              read: Sequence[int]) -> dict:
        rows = heard.rows
        reason, found = air_rules.verdict(rows, read)
        model, _why = air_model.load(ctx.config)
        labels = air_model.settle(found, rows, model)
        by = f"rules {air_rules.RULES}"
        if model and labels != air_model.settle(found, rows):
            by += f" and model {model.made}"
        shown = _shown(labels, home, own)
        disturber = self._disturber(ctx, labels, own, rows) if reason in ("", "one") else ""
        return _said(shown, reason, rows, since=heard.until - heard.seconds, until=heard.until,
                     looks=len(rows), passes=sum(r.n for r in rows),
                     seconds=max(1, round(heard.seconds)), by=by, disturber=disturber)

    def _disturber(self, ctx, labels: Sequence[Label], own: Optional[int],
                   rows: Sequence[Row]) -> str:
        """One finding when something that is not Wi-Fi lies over the own channel. Its kind,
        "" for none. Only information: it is no weakness, but it can cost a scan devices."""
        if own is None:
            return ""
        middle = air_rules.centre(own)
        over = [x for x in labels if x.kind in DISTURBERS and x.sure >= air_rules.LIKELY
                and min(x.hi, middle + 8) - max(x.lo, middle - 8) + 1 >= OVERLAP]
        if not over:
            return ""
        x = over[0]
        what, meanwhile, again = DISTURBERS[x.kind]
        ctx.store.add_finding(
            module=self.manifest.name, type="radio_air_disturber", severity=Severity.INFO,
            target="2.4 GHz", title="Something that is not Wi-Fi shares your Wi-Fi's channel",
            detail=f"Strong signals on channel {own}, which your network uses, {what} (likely). "
                   f"{meanwhile}, devices can answer late or not at all, so this scan may have "
                   f"missed some. {again} The box notices strong signals only and cannot see "
                   "which device sends.",
            evidence=f"looks={len(rows)} passes={sum(r.n for r in rows)} kind={x.kind} "
                     f"from={2400 + x.lo} to={2400 + x.hi} own_channel={own}",
            tags=record.tags(ctx.store, KEY))
        return x.kind

    def _not_looked(self, ctx, why: str) -> None:
        ctx.log.info("air_recogniser: the air was not looked at: %s", why)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO,
            target="2.4 GHz", title="Air recogniser skipped", detail=f"skipped: {why}",
            tags=["radio", KEY, "skipped"])
        now = _now()
        record.put(ctx.store, KEY, {
            "state": "unavailable", "why": f"{NOT_LOOKED}{why}.", "headline": "Not looked at",
            "level": "none", "since": now, "until": now, "looks": 0, "passes": 0, "seconds": 0,
            "reason": "", "labels": [], "signals": False, "note": "", "by": "",
            "disturber": ""})


# kind -> what the strong signals do, during which time, when to scan again
DISTURBERS = {
    "oven": ("look like a microwave oven", "While it runs", "Scan again when it is off."),
    "steady": ("never stop", "While they last", "Scan again at another time.")}


# --------------------------------------------------------------------------- #
# small helpers of the module
# --------------------------------------------------------------------------- #
def _port(cfg) -> str:
    return getattr(cfg, "esp_serial_port", "") or "/dev/ttyACM0"


def _at_rest(status: Optional[dict]) -> Optional[bool]:
    """Are the two radios free? None: the board has not said."""
    watch = esp_link.RadioWatch()
    if status:
        watch.feed(status)
    return watch.idle


def _in_band(value: Any) -> Optional[int]:
    text = str(value or "").strip()
    return int(text) if text.isascii() and text.isdigit() and 1 <= int(text) <= 13 else None


def _lab_channel(ctx) -> Optional[int]:
    """The own network's channel as ``blue.esp_sensor`` worked it out in this run."""
    rf = ctx.store.annotation("rf") or {}
    return _in_band((rf.get("lab_wifi") or {}).get("channel"))


def _read_channels(ctx, home) -> Tuple[int, ...]:
    """The Wi-Fi channels on which another ear has read an access point: the own ones, and what
    airodump-ng found in this run. Not Kismet's: it notes the channel on which it caught the
    last frame, which is often a neighbour of the real one."""
    listed = [_in_band(a.channel) for a in ctx.store.assets() if a.kind == "wifi_ap"
              and isinstance(a.extra, dict) and a.extra.get("observed_by") == "airodump-ng"]
    return tuple(sorted({*air_box.channels(home), *filter(None, (*listed, _lab_channel(ctx)))}))


def _shown(labels: Sequence[Label], home, own: Optional[int]) -> List[dict]:
    return air_words.shown(labels, own, ours=air_box.channels(home), linked=air_box.linked(home))


def _from_sums(ctx, home, own: Optional[int], read: Sequence[int]) -> Optional[dict]:
    """What the sweeps that this run has made already can tell; None without a usable one."""
    sweeps = ctx.store.get("rf.sweeps")
    rows = [r for r in map(air_rules.read_row, sweeps if isinstance(sweeps, list) else ()) if r]
    rows = [r for r in rows if r.channels == rows[-1].channels]
    judged = air_rules.judge(rows, read) if rows else None
    if judged is None:
        return None
    reason, labels = air_rules.radios(rows), judged.labels
    if reason in ("", "one") and any(x.kind == "everything" for x in labels):
        reason = "full"
    # what a sum cannot show stays a strong sender without a name, not "nothing strong"
    labels = [x if x.kind in IN_A_SUM else replace(x, kind="unknown") for x in labels] \
        if reason in ("", "one") else []
    rf = ctx.store.annotation("rf") or {}      # it says when that step listened
    since, until = (at if (at := moment(rf.get(k))) != NO_TIME else _now()
                    for k in ("window_start", "window_end"))
    seconds = sum(r.n * r.channels for r in rows) * air_rules.CHANNEL_MS / 1000
    return _said(_shown(labels, home, own), reason, rows, since=since, until=until, looks=0,
                 sums=len(rows), passes=sum(r.n for r in rows), seconds=max(1, round(seconds)),
                 by=f"rules {air_rules.RULES}")


def _said(shown: List[dict], reason: str, rows: Sequence[Row], *, looks: int, sums: int = 0,
          disturber: str = "", **more: Any) -> dict:
    """The record of this step. ``looks`` 0: it speaks about the run's own ``sums``."""
    signals = air_rules.signals(rows)
    said = air_words.say(reason, bool(shown)) if reason else None
    only = "" if looks else ONE_LOOK if sums == 1 else LONG_LOOKS
    why = " ".join(t for t in (only, said["about"] if said else "") if t)
    beat = air_rules.beat_shows(air_rules.PASSES, rows[-1].channels)
    return {"state": "ok", "why": why, "headline": air_words.headline(shown, reason, signals),
            "signals": signals, "sums": sums, "note": "" if beat else air_words.NO_OVEN,
            "level": "note" if reason or disturber else "none", "looks": looks,
            "reason": reason, "labels": shown, "disturber": disturber, **more}
