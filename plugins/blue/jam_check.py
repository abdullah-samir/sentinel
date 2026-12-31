# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.jam_check — was the 2.4 GHz radio disturbed while this scan ran, or since the last one?

The jamming alarm (``core/radio/part_jam.py``) listens all day inside the dashboard, and only
it knows what is usual at this place. So this step judges nothing by itself: it reads what the
alarm has noted, works out which steps of the scan were hit, and keeps that for the report.
It sends nothing, asks for no look at the band and does not judge the scan's own sweeps: a
busy band alone, however full, does not say that the Wi-Fi stopped.

Without the dashboard nobody knows what is usual, so the step is skipped and says why.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Sequence, Tuple

from core.module import Manifest, Module
from core.radio import client, jam_run, record
from core.radio import jam_words as words
from core.registry import all_modules, register
from core.schema import Severity, moment

KEY = "jam"
_now = time.time                           # a seam for the tests


@register
class JamCheck(Module):
    manifest = Manifest(
        name="blue.jam_check", category="blue",
        title="Jamming check",
        description="Says whether the Wi-Fi was disturbed during this scan or since the last one: "
                    "on 2.4 GHz, and on 5 GHz when a USB stick listens there. Only reads what the "
                    "box has heard.",
        provides=["radio_disturbance"], produces=["observation"],
        phase="R", display="Jamming check")

    def is_available(self, ctx) -> Tuple[bool, str]:
        live = client.live(ctx.config)
        if live.fresh and KEY not in live.parts:
            return False, "The jamming alarm did not start with the dashboard."
        view = live.part(KEY)
        if not live.fresh or view["state"] in ("off", "error"):
            return False, view["why"]
        return True, ""                    # also without the board: then the report says so

    def run(self, ctx) -> None:
        try:
            self._check(ctx, _now())
        except Exception as e:  # noqa: BLE001 - one odd file must not cost the scan
            ctx.log.error("jam_check: nothing can be said (%s: %s)", type(e).__name__, e)

    def _check(self, ctx, now: float) -> None:
        began = moment(ctx.store.run.started_at)
        if not 0 < began <= now:           # the clock was set back, or no date at all
            began = now
        steps = [s for s in ctx.store.annotation("steps") or ()      # its own is not worth a word
                 if s.get("module") != self.manifest.name]
        told = jam_run.during(ctx.config, began, now, steps)
        record.put(ctx.store, KEY, told)
        strong = [s for s in told["spells"] if s["verdict"] == "strong"]
        if strong:
            newest = strong[-1]            # one of this scan ends later than all before it
            hit = jam_run.steps_hit(jam_run.step_times(steps, began, now), [newest])
            self._finding(ctx, told["channel"], newest, len(strong), hit, now)
        count = sum(s["verdict"] in words.CAUSE for s in told["spells"])
        ctx.log.info("jam_check: %d disturbance%s, listened %d of %d min", count,
                     "" if count == 1 else "s", told["listened_s"][0] // 60, (now - began) // 60)

    def _finding(self, ctx, channel, spell: dict, count: int, hit: Sequence[str],
                 now: float) -> None:
        """One for all of them, about the newest. Only strong energy that came together with
        the silence counts: a reserved channel or a silence without a cause stays in the
        record. Medium and not high, because an oven looks the same as a disturbance on
        purpose, and because nobody has ever tried this on a real one."""
        say = words.FINDING
        heard = " ".join(f"{s['text']} {s['usual']}".strip() for s in spell["signs"])
        ctx.store.add_finding(
            module=self.manifest.name, type="radio_jam", severity=Severity.MEDIUM,
            target=f"Wi-Fi channel {channel}" if channel else "Wi-Fi 2.4 GHz",
            # only the board can measure strong signals, so this is never about 5 GHz
            title=_title(spell, count, now),
            detail=say["detail"].format(when=_when(spell, now), signs=heard).replace("  ", " ")
            + " " + (_during(hit) if spell["in_run"] else say["before"]),
            evidence=f"verdict=strong from={_iso(spell['from'])} to="
                     f"{'unknown' if spell['cut'] else _iso(spell['to'])} spells={count}. "
                     + " ".join(s["text"] for s in spell["signs"]),
            tags=record.tags(ctx.store, KEY, *([f"channel:{channel}"] if channel else [])))


def _when(spell: dict, now: float) -> str:
    at, to = words.clock(spell["from"], now), words.clock(spell["to"], now)
    how = "when_cut" if spell["cut"] else "when_short" if at == to else \
        "when_again" if spell["again"] else "when"
    return words.FINDING[how].format(at=at, to=to)


def _title(spell: dict, count: int, now: float) -> str:
    say = words.FINDING
    if count > 1:
        return say["title_many"].format(n=count)
    if spell["lasts"]:
        return say["title_lasts"].format(at=words.clock(spell["from"], now))
    if spell["cut"]:
        return say["title_cut"].format(day=words.clock(spell["from"], now, "at"))
    return say["title"].format(took=words.took(spell["to"] - spell["from"],
                                                spell["again"]))


def _during(hit: Sequence[str]) -> str:
    """What a disturbance in the middle of the scan may have cost it."""
    if not hit:                            # it touched no step for long enough to name one
        return words.FINDING["during"].partition(". ")[2]
    known = all_modules()
    return words.FINDING["during"].format(steps=", ".join(
        known[m].manifest.display or known[m].manifest.title if m in known else m for m in hit))


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
