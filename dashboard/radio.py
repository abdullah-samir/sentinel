# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The dashboard's side of the radio features (``core/radio``): it runs their engine beside
the serial bridge, and shows them on the page ``/radio``. The movement radar has a page of its own,
``/radar`` (``templates/radar.html``, ``static/js/radar/``), and only a short card on that one.

A feature brings its own section: ``templates/radio/<key>.html``, and if it needs them
``static/js/radio/<key>.js`` and ``static/css/radio/<key>.css``; a large one may have more
scripts beside it, ``<key>_*.js``, which are loaded first. Nothing here has to be changed for a
new one. The routes are in ``app.py`` with all the others; this module has no web framework in
it, so it can be tested on its own.
"""
from __future__ import annotations

import asyncio
import logging
import math
import time
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence

from core.radio import KEYS, adapter
from core.radio.about import ABOUT
from core.radio.engine import TICK, Engine, is_flow
from core.radio.flow import newer
from core.radio.parts import Answer, complete, discover
from dashboard.live import sse

log = logging.getLogger("sentinel.dashboard.radio")

_HERE = Path(__file__).parent
ARGS_MAX = 8000                            # bytes of a request's arguments
QUICK = 0.1                                # seconds between two looks while a picture moves
# The scripts of the page /radar, in the order in which they are loaded.
RADAR = ("home", "draw", "scene", "ground", "round", "disc", "waves", "log", "show", "house-draw", "house", "house-edit",
         "house-list", "cards", "question", "time", "strip", "span", "happened", "inside", "list", "choose", "guide",
         "rooms", "roomlist", "hour", "one", "ears", "phone", "records", "radar", "drawer")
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
        return {"running": False, "why": why, "at": 0.0, "board": {}, "far": {}, "parts": {},
                "titles": {p.key: p.title for p in discover()}}
    live = engine.live()
    parts = live["parts"]
    if readonly and "motion" in parts:
        v = parts["motion"]
        on = v.get("now") not in (None, "off")
        parts = {**parts, "motion": {"state": v["state"], "why": "", "at": v["at"],
                                     "level": "none", "now": "on" if on else "off",
                                     "headline": "Switched on" if on else "Switched off",
                                     "ears": _only_said(v.get("ears"))}}
    return {"running": True, "why": "", "parts": parts,
            "far": live.get("far", {}),
            **{k: live[k] for k in ("at", "board", "slot", "titles")}}


def _only_said(ears: Any) -> dict:
    """The radar's extra ears for a read-only dashboard: where they are, and whether they work."""
    return {"all": [{k: e[k] for k in ("room", "state", "say")} for e in (ears or {}).get("all", ())]}


def view_of(live: dict, key: str) -> dict:
    """What a feature shows now, also when it does not run."""
    return live["parts"].get(key) or complete(
        {"state": "unavailable", "why": live["why"] or "It has not started yet.",
         "headline": "Not running", "level": "none"}, live["at"])


def sections(live: dict) -> List[dict]:
    """The features that have a section on the page, in order, each with its present view."""
    out = []
    for key in KEYS:
        if not (_HERE / "templates" / "radio" / f"{key}.html").is_file():
            continue
        out.append({"key": key, "title": live["titles"].get(key, key.capitalize()),
                    "v": view_of(live, key),
                    "about": ABOUT.get(key), "js": scripts(key),
                    "css": (_HERE / "static" / "css" / "radio" / f"{key}.css").is_file()})
    return out


def scripts(key: str) -> List[str]:
    """The names of a feature's scripts in the order in which they are loaded."""
    folder = _HERE / "static" / "js" / "radio"
    return [p.name for p in (*sorted(folder.glob(f"{key}_*.js")), folder / f"{key}.js")
            if p.is_file()]


def ask(engine: Optional[Engine], key: str, verb: str, args: Any, by: str) -> Answer:
    """What a button on the page asks for. Blocks for some seconds at most."""
    if engine is None:
        return Answer(False, NOT_RUNNING)
    return engine.ask(key, verb, args if isinstance(args, dict) else {}, by)


def home_of(engine: Optional[Engine]) -> dict:
    """The home of now for the page of a saved record: its rooms, its plan and what stands where, by the
    keys of the page and without any address. {} where there is no plan, or the engine does not answer."""
    v = view_of(snapshot(engine), "motion")
    rooms, plan = v.get("rooms"), v.get("plan")
    if not isinstance(rooms, dict) or not isinstance(plan, dict) or not (rooms.get("home") or {}).get("id"):
        return {}
    said = ask(engine, "motion", "plan", {}, "a saved record")
    if not said.ok or len((said.data or {}).get("rooms") or ()) < 2:
        return {}
    points = [p for p in v.get("map", {}).get("points", ()) if p.get("kind") in ("router", "fixed")]
    return {"id": rooms["home"]["id"], "box": rooms.get("box_id", ""),
            "rooms": [{k: r[k] for k in ("id", "name")} for r in rooms.get("list", ())],
            "plan": {k: said.data[k] for k in ("guess", "floors", "rooms", "things")},
            "things": [{k: t.get(k) or "" for k in ("key", "name", "kind", "in", "ear")}
                       for t in (*points, *said.data.get("others", ()))]}


def _shown(view: dict) -> dict:
    """A view without the time at which it was made."""
    return {k: v for k, v in view.items() if k != "at"}


class _Pulses:
    """What one connection still needs of the quick values. The first one of a part is complete,
    later ones carry what differs: of a picture that moves only the new rows, of a value that
    has gone null. Once a second also ``{}``: still true."""

    def __init__(self) -> None:
        self._had: Dict[str, dict] = {}
        self._told: Dict[str, float] = {}

    def news(self, pulses: Dict[str, dict], now: float) -> Dict[str, dict]:
        self._had = {k: v for k, v in self._had.items() if k in pulses}
        out = {}
        for key, pulse in pulses.items():
            had = self._had.get(key)
            new = pulse if had is None else {
                **{k: newer(v, had.get(k)) if is_flow(v) else v
                   for k, v in pulse.items() if k not in had or v != had[k]},
                **{k: None for k in had if k not in pulse}}
            if new or now - self._told.get(key, 0.0) >= 0.9:
                out[key], self._told[key] = new, now
            self._had[key] = pulse
        return out


async def stream(engine: Optional[Engine], look: Sequence[str],
                 readonly: bool = False, only: str = "") -> AsyncIterator[str]:
    """Server-sent events: ``live`` whenever something has changed, first with everything and
    then only with the features that differ; ``pulse`` with the quick values of the features
    in ``look`` (those that are on the screen), see :class:`_Pulses`. ``only``: a page that shows
    one feature hears nothing of the others."""
    look = [k for k in look if k in KEYS and not (readonly and k == "motion")]
    turn = beat = -1
    looked = told = -math.inf
    sent: Dict[str, dict] = {}
    pulses = _Pulses()
    while True:
        if engine is None or not engine.running:
            sent, pulses, turn, beat = {}, _Pulses(), -1, -1
            yield sse("live", snapshot(engine))
            await asyncio.sleep(5)
            continue
        mono = time.monotonic()
        if mono - looked >= 5:
            looked = mono
            for key in look:
                engine.watch(key)
        if engine.turn != turn or mono - told >= 10:   # at least every ten seconds, so that the
            turn, told = engine.turn, mono             # page knows it is still connected
            now = snapshot(engine, readonly)
            new = {k: v for k, v in now["parts"].items()
                   if (not only or k == only) and _shown(v) != sent.get(k)}
            sent.update({k: _shown(v) for k, v in new.items()})
            yield sse("live", {**now, "parts": new})
        if engine.beat != beat:
            beat = engine.beat
            news = pulses.news({k: v for k, v in engine.pulses.items() if k in look}, mono)
            if news:
                yield sse("pulse", news)
        await asyncio.sleep(QUICK if engine.quick else TICK)
