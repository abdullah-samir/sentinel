# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.reach_test — how strong the own Wi-Fi is where the box scans, and where it is weak.

Two things for the report, both only read:

* how strong the box's own Wi-Fi connection is at the place of the scan. A device that did not
  answer may be there all the same when the box stood at a weak place;
* the newest walk with the box through the rooms ("Reach test" on the panel and on the page
  Radio), if it was made in this network and in the last 30 days. The box is portable: a walk
  through another house is not mentioned with a single word.

It asks the kernel and reads files. So it needs neither the dashboard nor the sensor board,
and nothing is sent. A later step can ask ``ctx.store.get("reach.here")`` how well the box was
connected.
"""
from __future__ import annotations

import time
from datetime import date
from typing import Any, Callable, List, Optional, Tuple

from core.module import Manifest, Module
from core.radio import known, link, reach_book, reach_words, record
from core.radio.words import signal_word
from core.registry import register
from core.schema import Severity

DAYS = 30                                  # an older walk says little about today


@register
class ReachTest(Module):
    manifest = Manifest(
        name="blue.reach_test", category="blue",
        title="Reach test",
        description="How strong your Wi-Fi is where this scan runs, and the newest walk with "
                    "the box through the rooms. Only reads.",
        provides=["reach"],
        phase="R", display="Reach test")

    def is_available(self, ctx) -> Tuple[bool, str]:
        """Also without a walk: the place of the scan is worth the step."""
        if getattr(getattr(ctx, "config", None), "radio_enabled", True) is False:
            return False, "the radio features are switched off (SENTINEL_RADIO=0)"
        return (True, "") if known.wifi_ifaces() else (False, "this box has no Wi-Fi adapter")

    def run(self, ctx) -> None:
        now = time.time()
        home = _tried(ctx, "the own network", lambda: known.home(ctx.config))
        if home is None:                   # then nothing can be said, not even "no walk"
            return
        here = _tried(ctx, "the strength at this place", lambda: _here(home, now))
        walk = _tried(ctx, "the last walk", lambda: _walk(ctx.config, home, now))
        ctx.store.set("reach.here", here)
        if walk:
            _tried(ctx, "the weak spots", lambda: self._finding(ctx, walk))
        data = _summary(here, walk, now)
        _tried(ctx, "the record", lambda: record.put(ctx.store, "reach", data, now))
        ctx.log.info("reach_test: %s", data["headline"])

    def _finding(self, ctx, walk: dict) -> None:
        """One for a walk with weak spots, in the first scan after it. The walk stays in the
        reports of the next weeks; repeating the finding there would tell nothing new."""
        weak = _weak(walk)
        if walk["outside"] or not weak or _told(ctx.config, walk["at"]):
            return
        day = date.fromtimestamp(walk["at"])
        said = ", ".join(f"spot {s['n']} {s['strength'] or 'nothing heard'}" for s in weak)
        ctx.store.add_finding(
            module=self.manifest.name, type="radio_weak_spot", severity=Severity.INFO,
            target="(wifi)", title=f"Your Wi-Fi is {walk['headline'].lower()}",
            detail=f"Devices there may lose the connection. {walk['advice']}",
            evidence=f"Reach test of {day.day} {day:%b %Y}: {said}",
            tags=record.tags(ctx.store, "reach"))


def _tried(ctx, what: str, work: Callable[[], Any]) -> Any:
    """Each step by itself: a damaged file costs the walk, not the strength at this place."""
    try:
        return work()
    except Exception as e:  # noqa: BLE001 - never cost the scan
        ctx.log.error("reach_test: %s cannot be read (%s: %s)", what, type(e).__name__, e)
        return None


def _here(home: known.Home, now: float) -> Optional[dict]:
    """How well the box hears the access point it is connected to; None over a cable."""
    reading = link.read(home.link)
    if not reading.connected or reading.signal is None:
        return None
    return {"at": now, "signal": reading.signal, "word": signal_word(reading.signal),
            "network": home.link.ssid, "band": home.link.band or ""}


def _walk(config, home: known.Home, now: float) -> Optional[dict]:
    """The newest walk of this network in ready words, and how many days ago it was."""
    test = reach_book.newest(config, home, now, DAYS)
    if test is None:
        return None
    days = (date.fromtimestamp(now) - date.fromtimestamp(test["end"])).days
    return {**reach_words.finished(test), "days": max(0, days)}


def _weak(walk: dict) -> List[dict]:
    """The spots that the headline counts: weak, or surely nothing heard."""
    return [s for s in walk["spots"]
            if s["state"] != "failed" and s["bars"] < 2 and s["word"] != "Not sure"]


def _told(config, at: float) -> bool:
    """Has an earlier finished scan put this walk into its report already?"""
    walks = (run.radio.get("reach", {}).get("walk") for run in known.runs(config) if run.end)
    return any(isinstance(walk, dict) and walk.get("at") == at for walk in walks)


def _summary(here: Optional[dict], walk: Optional[dict], now: float) -> dict:
    """The record of this run. ``level`` is never more than a note: a weak corner of the house
    is no alarm, and it would colour the overview for a month."""
    if not here and not walk:
        return {"state": "unavailable", "headline": "No reach test here", "level": "none",
                "why": f"The box was not on Wi-Fi, and there is no reach test of the last {DAYS} "
                       "days in this network.",
                "since": now, "until": now, "here": None, "walk": None}
    weak_here = bool(here) and here["word"] == "weak"
    return {"state": "ok", "why": "",
            "headline": walk["headline"] if walk else
            f"{here['word'].capitalize()} where this scan ran",
            "level": "note" if weak_here else walk["level"] if walk else "good",
            "since": walk["at"] if walk else now, "until": walk["end"] if walk else now,
            "here": here, "walk": walk}
