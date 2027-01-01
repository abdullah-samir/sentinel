# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.ear_check: how well could the radio ears of the box hear during this scan?

"No attack was heard" is worth as much as the ear that says it. A router calls "I am here"
about ten times a second, so it can be counted how many of its calls each ear missed. This
step works on what the others left behind and sends nothing:

  Big antenna         the engine in the dashboard counted along (``core/radio/part_ears.py``,
                      asked for exactly the time of this run). Without the engine or without
                      the addition to the board only its seconds and its channel are known.
  Stick for 5 GHz     the same engine counted along there. When nobody listened on 5 GHz, one
                      sentence says so, but only where the own network is.
  USB adapter         Kismet's recording (scratch ``wifi.beacons``): some seconds, an estimate,
                      for each band that was recorded.
  Pi's own Wi-Fi      its strength now; its driver does not count.
  Small radios        do both answer, and may their sweeps (scratch ``rf.sweeps``) be believed?

The result is ``stats["radio"]["ears"]``, also in the scratch space as ``radio.hearing``. It
changes no finding of anybody. A finding of its own comes only when the big antenna or the stick,
the two that watch for attacks, provably missed more than half.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Tuple

from core import adapters, ears_words, esp_link
from core.module import Manifest, Module
from core.radio import client, hearing, history, known, link, record
from core.radio.ears_checks import TWO_SENDERS
from core.radio.ears_math import TOO_MANY
from core.radio.ears_view import NAMES, UNPROVEN, WEAKER, on_five
from core.radio.files import number
from core.radio.part_ears import PROVEN
from core.registry import register
from core.schema import Severity, moment

KEY = "ears"
FINDING_S = 300                 # so long the big antenna must have been counted for a finding
BOTH_ANSWER = ("ok", "differ", "everywhere", "unclear")     # kinds of a sweep that both small
#                                 radios made; the last three say themselves what it is worth


class _Counted(NamedTuple):
    """What the engine has counted of the own router: the big antenna, and the stick on 5 GHz."""
    board: Optional[dict] = None
    far: Optional[dict] = None


def _now() -> float:
    return time.time()


@register
class EarCheck(Module):
    manifest = Manifest(
        name="blue.ear_check", category="blue", title="Ear check", display="Ear check",
        description="How much of the own router each radio ear heard during this scan. Works on "
                    "what the other steps left and sends nothing.",
        provides=["hearing"], phase="R")

    def is_available(self, ctx) -> Tuple[bool, str]:
        """Is there any radio? Whether this run heard something is known only afterwards."""
        if getattr(getattr(ctx, "config", None), "radio_enabled", True) is False:
            return False, "the radio features are switched off (SENTINEL_RADIO=0)"
        try:
            if esp_link.link_state(ctx.config).status != "absent" or known.wifi_ifaces() \
                    or getattr(ctx.config, "kismet_db", "") or ctx.store.annotation("rf"):
                return True, ""
        except Exception as e:  # noqa: BLE001 - a probe must never raise
            return False, f"the radios could not be looked for: {e}"
        return False, "there is no radio to check: no sensor board and no Wi-Fi adapter"

    def run(self, ctx) -> None:
        try:
            self._run(ctx)
        except Exception as e:  # noqa: BLE001 - what the other steps found must not be lost
            ctx.log.error("ear_check failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target="(ears)", title="Ear check failed", detail=str(e),
                tags=["radio", KEY, "error"])

    def _run(self, ctx) -> None:
        config, store, until = ctx.config, ctx.store, _now()
        since = moment(store.run.started_at)
        since = since if 0 < since < until else until
        rf = store.annotation("rf")
        rf = rf if isinstance(rf, dict) else {}
        live, home, before = client.live(config), known.home(config), _before(config)
        reading = link.read(home.link)

        counted = self._counted(ctx, since, until)
        board, far = board_row(counted.board, rf), counted_row("far", counted.far)
        high = _point_on_five(home, counted.far)

        def adapter(point: str) -> Optional[dict]:
            return adapter_row(store.get("wifi.beacons"), store.get("wifi.recorded"), since,
                               point, reading.connected and reading.bssid == point)
        far_too = adapter(high)
        ears = [board, far, adapter(_point(home, board, str((counted.board or {}).get("bssid")
                                                            or ""))),
                far_too and {**far_too, "key": "adapter5", "name": NAMES["adapter5"]}]
        if reading.connected and reading.signal is not None:
            ears.append(_row("link", signal=reading.signal,
                             words="Shows only the strength, it cannot count."))
        sweep, frames = None, store.get("rf.sweeps") or []
        if frames:
            sweep = hearing.sweep(frames, (board or {}).get("share"), _frames_a_second(rf),
                                  hearing.usual_rate(history.diary(config, until - 86400)))
            ears.append({"key": "radios", "name": NAMES["radios"], "asked": len(frames),
                         "words": "Both answered. They notice strong signals only."
                                  if sweep.kind in BOTH_ANSWER else sweep.words})
        ears = [e for e in ears if e]
        if not ears:
            self._skip(ctx, "no radio of the box listened in this scan")
            return
        if high and not far and not far_too:
            ears.append(nobody_there(config, store.annotation("wifi")))
        store_record(store, ears, _why(board, bool(rf), live), since, until, before, sweep,
                     _listened(rf) if rf else None)
        self._tell(ctx, ears)
        for ear in (board, far):
            if ear and self._deaf(config, ear, since, live):
                self._report(ctx, ear)

    @staticmethod
    def _counted(ctx, since: float, until: float) -> _Counted:
        """What the engine counted in this time."""
        said = client.ask(ctx.config, KEY, "window", {"since": since, "until": until},
                          by=ctx.store.run.run_id, timeout=4)
        if not said.ok:
            ctx.log.info("ear_check: no count for the big antenna: %s", said.words)
            return _Counted()
        return _Counted(*(next((r for r in rows if isinstance(r, dict)), None)
                          if isinstance(rows := said.data.get(what), list) else None
                          for what in ("rows", "far")))

    def _tell(self, ctx, ears: List[dict]) -> None:
        """One line for the log, and one on the page of the sensor board."""
        told = []
        for e in ears:
            n = hearing.of_100(e.get("share"))
            told.append(f"{e['name']}: " + (
                f"{n} of 100" if n is not None and not e["about"] else
                hearing.about(e["share"]) if n is not None else
                f"{e['signal']} dBm" if e.get("signal") is not None else e["words"].rstrip(".")))
            if e["key"] == "board" and n is not None:
                sensor = next((a.ip for a in ctx.store.assets() if a.kind == "esp_sensor"), "")
                if sensor:
                    ctx.store.add_asset(ip=sensor, extra={
                        "hearing": f"{n} of 100 calls of your router"})
        ctx.log.info("ear_check: %s", "; ".join(told))

    @staticmethod
    def _deaf(config, board: dict, since: float, live: client.Live) -> bool:
        """Is there something its owner should do? Not when somebody walked around with the
        box, and a disturbance is the business of the jamming alarm."""
        n = hearing.of_100(board["share"])
        return (n is not None and n < hearing.HALF and board["seconds"] >= FINDING_S
                and live.part("jam").get("verdict") not in ("strong", "reserved")
                and not live.slot.get("carried")
                and not any(row["carried"] for row in history.diary(config, since)))

    def _report(self, ctx, board: dict) -> None:
        """``board``: the row of the ear, also that of the stick."""
        n, on, far = hearing.of_100(board["share"]), board["channel"], board["key"] == "far"
        ctx.store.add_finding(
            module=self.manifest.name, type="radio_hearing", severity=Severity.LOW,
            target=board["name"],
            title=f"The {'stick for 5 GHz' if far else 'big antenna'} heard "
                  f"{f'only {n}' if n else 'none'} of 100 calls of your router",
            detail="Your router calls about ten times a second, so it can be counted how many "
                   f"calls should have arrived: {board['heard']:,} of {board['wanted']:,} did, "
                   f"on channel {on} in {hearing.span(board['seconds'])}. They are the easiest "
                   "messages to hear, so others were missed more often. What this ear did not "
                   "report may have happened all the same. Put the box nearer to the router and "
                   "away from metal, " + ("" if far else "see that the antenna's plug is tight, ")
                   + "and scan again."
                   + ("" if PROVEN else " This way of counting is new and not proven yet."),
            evidence=f"ear={board['key']} channel={on} heard={board['heard']} "
                     f"wanted={board['wanted']} seconds={board['seconds']} signal={board['signal']}",
            tags=record.tags(ctx.store, KEY, "coverage", f"ear:{board['key']}"))

    def _skip(self, ctx, reason: str) -> None:
        ctx.log.info("ear_check: skipped: %s", reason)
        ctx.store.add_finding(
            module=self.manifest.name, type="skipped", severity=Severity.INFO, target="(ears)",
            title="Ear check skipped", detail=f"skipped: {reason}",
            tags=["radio", KEY, "skipped"])


# --------------------------------------------------------------------------- #
# the rows of the record
# --------------------------------------------------------------------------- #
def _row(key: str, **more) -> dict:
    return {"key": key, "name": NAMES[key], "channel": None, "seconds": None, "heard": None,
            "wanted": None, "share": None, "about": False, "signal": None, "worst": None,
            "words": "", "weaker": "", **more}


def _whole(value: Any) -> Optional[int]:
    n = number(value)
    return None if n is None else round(n)


def board_row(counted: Optional[dict], rf: Mapping[str, Any]) -> Optional[dict]:
    """The big antenna: ``counted`` by the engine, else how long it listened and where, as the
    sensor step noted it. None when it did not listen."""
    row = counted_row("board", counted)
    if row:
        return row
    channels, seconds = rf.get("wifi_channels_heard") or [], _listened(rf)
    if not seconds:
        return None
    return _row("board", channel=channels[0] if len(channels) == 1 else None,
                seconds=seconds, words="Your router's calls were not counted.")


def counted_row(key: str, counted: Optional[dict]) -> Optional[dict]:
    """An ear that counted all the time, None when it has nothing."""
    counted = counted or {}
    heard, wanted = _whole(counted.get("heard")), _whole(counted.get("wanted"))
    if heard is None or not wanted:
        return None
    share = counted.get("share")
    n = hearing.of_100(share)
    words = (TWO_SENDERS if n is None and heard > TOO_MANY * wanted + 3 else
             "Too short to say." if n is None else hearing.words(share) + "."
             + ("" if PROVEN else f" {UNPROVEN}"))
    return _row(key, channel=_whole(counted.get("channel")),
                seconds=_whole(counted.get("seconds")) or 0, heard=heard, wanted=wanted,
                share=None if n is None else share, signal=_whole(counted.get("signal")),
                worst=counted.get("worst"), words=words,
                weaker=str(counted.get("weaker") or ""))


def nobody_there(config, wifi: Any) -> dict:
    """The own network is on 5 GHz, and nobody has counted there. ``wifi``: where this run has
    listened (``stats["wifi"]``)."""
    how = ears_words.of(wifi)["5"]
    if how == ears_words.LISTENED:
        words = "Your router's calls were not counted there."
    elif how == ears_words.SEARCHED:
        words = adapters.ONLY_SEARCHED["5"]
    else:
        words = ears_words.missing("listen", "5", config) or \
            "Nobody listened on 5 GHz in this scan."
    return _row("far", name="5\u00a0GHz", words=words)


def _listened(rf: Mapping[str, Any]) -> int:
    """The seconds in which the sensor step read what the big antenna reports."""
    seconds = rf.get("heard_seconds")
    if seconds is None and rf.get("wifi_channels_heard"):    # read over the network: only asked
        seconds = rf.get("window_seconds")
    return _whole(seconds) or 0


def adapter_row(beacons: Optional[Mapping[str, dict]], recorded: Optional[Mapping[str, float]],
                since: float, bssid: str, on: bool) -> Optional[dict]:
    """The USB adapter, from Kismet's recording of this run. ``on``: the Pi is connected to
    this access point now. Only then does hearing nothing speak about the ear."""
    got = (beacons or {}).get(bssid)
    if not got or not recorded or recorded["from"] < since - 60 or not (got["heard"] or on):
        return None                                  # also a recording of another day
    return _row("adapter", **{k: got[k] for k in (
        "channel", "seconds", "heard", "wanted", "signal")},
        share=round(got["heard"] / got["wanted"], 3), about=True,
        words="An experiment: an estimate, too short to say more.")


def _point(home: known.Home, board: Optional[dict], counted: str) -> str:
    """The address of the access point that this is about."""
    if counted:
        return counted
    point = home.main(board["channel"] if board else None) or (
        home.main(home.link.channel) if home.link else None) or next(
        (p for p in home.points.values() if p.low and p.bssid not in home.own), None)
    return point.bssid if point else ""


def _point_on_five(home: known.Home, counted: Optional[dict]) -> str:
    """... on 5 GHz; "" when it is not known to be there."""
    point = home.main(band="5") or next(iter(home.points_on("5")), None)
    return str((counted or {}).get("bssid") or (point.bssid if point else ""))


def _frames_a_second(rf: Mapping[str, Any]) -> Optional[float]:
    """Wi-Fi frames, only when the board talked nearly all the time: its counter goes on in
    the gaps."""
    frames, heard, window = (number(rf.get(k)) for k in (
        "wifi_frames_seen", "heard_seconds", "window_seconds"))
    return frames / heard if frames is not None and heard and heard >= .9 * (window or 0) \
        else None


# --------------------------------------------------------------------------- #
# the record
# --------------------------------------------------------------------------- #
def _before(config) -> Optional[Dict[str, Any]]:
    """What the big antenna heard in the scan before."""
    found = record.newest(config, KEY)
    rows = found[2].get("ears") if found else None
    for e in rows if isinstance(rows, list) else ():
        n = hearing.of_100(e.get("share")) if isinstance(e, dict) and e.get("key") == "board" \
            else None
        if n is not None:
            return {"of100": n, "at": found[1]}
    return None


def _why(board: Optional[dict], asked: bool, live: client.Live) -> str:
    """Why there is no number for the big antenna; "" when there is one."""
    if board is None:
        return "The big antenna did not listen in this scan." if asked else \
            "The big antenna was not part of this scan."
    if hearing.of_100(board["share"]) is not None:
        return ""
    if board["wanted"]:
        return board["words"]
    missed = "How much the big antenna missed is not known"
    if not live.fresh:
        return f"{missed}. {live.why}"
    if not live.board.get("addition"):
        return f"{missed}: it needs the radio addition on the board."
    now = live.part(KEY)
    said = "" if now["state"] in ("ok", "learning") else \
        f" At the end of the scan: {now['headline'].rstrip('.')}. {now['why']}"
    return f"{missed}: your router's calls were not counted in this time.{said}"


def store_record(store, ears: List[dict], why: str, since: float, until: float,
                 before: Optional[dict], sweep: Optional[hearing.Sweep],
                 alarms_s: Optional[int]) -> None:
    """``alarms_s``: so long its alarms were read, None when no step of this scan did."""
    board = next((e for e in ears if e["key"] == "board"), {})
    share = {e["key"]: e.get("share") for e in ears}
    data = {"state": "ok", "why": why, "headline": "Not counted in this scan", "level": "none",
            "since": since, "until": until, "watched": "board",
            "alarms_s": alarms_s, "before": before, "ears": ears,
            "sweep": sweep._asdict() if sweep else None}
    if share.get("board") is not None:
        data["headline"], data["level"] = hearing.headline(share["board"]), \
            hearing.level(share["board"])
        if data["level"] == "good" and board["weaker"]:
            data["headline"] = WEAKER
        if data["level"] == "good" and (hearing.said(data) or (True,))[0] is not True:
            data["level"] = "note"                   # a hole, weaker, or only for a while
    elif share.get("far") is not None:
        data["headline"], data["level"] = on_five(share["far"]), hearing.level(share["far"])
    elif share.get("adapter") is not None:
        data["headline"] = f"USB adapter: {hearing.about(share['adapter'])}"
    record.put(store, KEY, data, until)
    store.set("radio.hearing", store.annotation("radio")[KEY])
