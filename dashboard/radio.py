# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The dashboard's side of the radio features (``core/radio``): it runs their engine beside
the serial bridge, and shows them on the page ``/radio``.

A feature brings its own section: ``templates/radio/<key>.html``, and if it needs them
``static/js/radio/<key>.js`` and ``static/css/radio/<key>.css``. Nothing here has to be changed
for a new one. The routes are in ``app.py`` with all the others; this module has no web
framework in it, so it can be tested on its own.
"""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence

from core.radio import KEYS, adapter
from core.radio.engine import Engine
from core.radio.parts import Answer, complete, discover
from dashboard.live import sse

log = logging.getLogger("sentinel.dashboard.radio")

_HERE = Path(__file__).parent
ARGS_MAX = 8000                            # bytes of a request's arguments
NOT_RUNNING = "The radio features are switched off (SENTINEL_RADIO=0)."


def make_engine(config, bridge) -> Optional[Engine]:
    """The engine, connected to the bridge but not started. None when it is switched off or
    cannot be made: the rest of the dashboard does not depend on it."""
    if not getattr(config, "radio_enabled", True):
        return None
    try:
        engine = Engine(config, bridge)
        bridge.add_tap(engine.feed)
        return engine
    except Exception:  # noqa: BLE001
        log.exception("the radio features cannot run")
        return None


def put_back_strays(config) -> None:
    """A dashboard that was killed while a feature had borrowed the USB Wi-Fi adapter leaves
    it listening, where nobody finds it any more. Never raises."""
    try:
        for iface in adapter.put_back_strays(config):
            log.info("%s was left in monitor mode; it is back to normal", iface)
    except Exception:  # noqa: BLE001
        log.exception("a borrowed Wi-Fi adapter could not be put back")


def snapshot(engine: Optional[Engine], readonly: bool = False) -> dict:
    """What all features show now, for the page and for ``/api/radio``. A read-only dashboard
    is often on a wall: it tells nobody whether something moves in the room."""
    if engine is None or not engine.running:
        why = NOT_RUNNING if engine is None else "The radio features are not running."
        return {"running": False, "why": why, "at": 0.0, "board": {}, "parts": {},
                "titles": {p.key: p.title for p in discover()}}
    live = engine.live()
    parts = live["parts"]
    if readonly and "motion" in parts:
        v = parts["motion"]
        on = v.get("now") not in (None, "off")
        parts = {**parts, "motion": {"state": v["state"], "why": "", "at": v["at"],
                                     "level": "none", "now": "on" if on else "off",
                                     "headline": "Switched on" if on else "Switched off"}}
    return {"running": True, "why": "", "parts": parts,
            **{k: live[k] for k in ("at", "board", "slot", "titles")}}


def sections(live: dict) -> List[dict]:
    """The features that have a section on the page, in order, each with its present view."""
    out = []
    for key in KEYS:
        if not (_HERE / "templates" / "radio" / f"{key}.html").is_file():
            continue
        view = live["parts"].get(key) or complete(
            {"state": "unavailable", "why": live["why"] or "It has not started yet.",
             "headline": "Not running", "level": "none"}, live["at"])
        out.append({"key": key, "title": live["titles"].get(key, key.capitalize()), "v": view,
                    "js": (_HERE / "static" / "js" / "radio" / f"{key}.js").is_file(),
                    "css": (_HERE / "static" / "css" / "radio" / f"{key}.css").is_file()})
    return out


def ask(engine: Optional[Engine], key: str, verb: str, args: Any, by: str) -> Answer:
    """What a button on the page asks for. Blocks for some seconds at most."""
    if engine is None:
        return Answer(False, NOT_RUNNING)
    return engine.ask(key, verb, args if isinstance(args, dict) else {}, by)


def _shown(view: dict) -> dict:
    """A view without the time at which it was made."""
    return {k: v for k, v in view.items() if k != "at"}


async def stream(engine: Optional[Engine], look: Sequence[str],
                 readonly: bool = False) -> AsyncIterator[str]:
    """Server-sent events: ``live`` whenever something has changed, first with everything and
    then only with the features that differ; ``pulse`` with the quick values of the features
    in ``look`` (those that are on the screen)."""
    look = [k for k in look if k in KEYS and not (readonly and k == "motion")]
    turn = beat = -1
    ticks, sent = 0, {}
    while True:
        if engine is None or not engine.running:
            sent = {}
            yield sse("live", snapshot(engine))
            await asyncio.sleep(5)
            continue
        if ticks % 20 == 0:                            # every five seconds
            for key in look:
                engine.watch(key)
        if engine.turn != turn or ticks % 40 == 0:     # ... and at least every ten, so that
            turn = engine.turn                         # the page knows it is still connected
            now = snapshot(engine, readonly)
            new = {k: v for k, v in now["parts"].items() if _shown(v) != sent.get(k)}
            sent.update({k: _shown(v) for k, v in new.items()})
            yield sse("live", {**now, "parts": new})
        if engine.beat != beat:
            beat = engine.beat
            pulses: Dict[str, dict] = {k: v for k, v in engine.pulses.items() if k in look}
            if pulses:
                yield sse("pulse", pulses)
        ticks += 1
        await asyncio.sleep(0.25)
