# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The way to the radio features for everybody outside the engine: the front panel, a scan,
the command line. The engine runs in the dashboard; this reads what it shows and asks it for
things, through files in memory. Nothing raises, and without an engine everything says so."""
from __future__ import annotations

import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

from core.radio import files
from core.radio.parts import Answer, complete
from core.state import owner_alive

STALE = 12.0                               # seconds; the engine writes at least every 5
PULSE_STALE = 3.0                          # ... and the quick values every second
NOT_RUNNING = "The dashboard is not running, and the radio features run in it."


@dataclass(frozen=True)
class Live:
    """What all features showed last. ``fresh``: it is of this moment."""
    fresh: bool = False
    why: str = NOT_RUNNING
    at: float = 0.0
    board: Dict[str, Any] = field(default_factory=dict)
    slot: Dict[str, Any] = field(default_factory=dict)       # the diary's row of this moment
    parts: Dict[str, dict] = field(default_factory=dict)
    titles: Dict[str, str] = field(default_factory=dict)
    carried: bool = False                  # somebody walks around with the box, or just did
    far: Dict[str, Any] = field(default_factory=dict)        # the ear for 5 GHz: far_ear.Ear

    def part(self, key: str) -> dict:
        """The view of one feature; it always has state, why, headline, level and at."""
        if self.fresh and key in self.parts:
            return self.parts[key]
        return complete({"state": "unavailable", "why": self.why or "Not there.",
                         "headline": "Not running", "level": "none"}, self.at)


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def live(config, now: Optional[float] = None) -> Live:
    folder = files.live_dir(config)
    data = files.read_json(folder / "live.json") if files.ours(folder, config) else None
    if not isinstance(data, dict):
        off = getattr(config, "radio_enabled", True) is False
        return Live(why="The radio features are switched off (SENTINEL_RADIO=0)." if off
                    else NOT_RUNNING)
    at, now = files.number(data.get("at"), 0.0), time.time() if now is None else now
    alive = owner_alive(data)
    fresh = alive and -STALE <= now - at <= STALE
    return Live(fresh, "" if fresh else NOT_RUNNING if not alive else
                "The radio features do not answer. Restart the dashboard.",
                at, _dict(data.get("board")), _dict(data.get("slot")),
                {str(k): complete(v, at) for k, v in _dict(data.get("parts")).items()},
                {str(k): str(v) for k, v in _dict(data.get("titles")).items()},
                data.get("carried") is True, _dict(data.get("far")))


def pulses(config) -> Dict[str, dict]:
    """The quickly changing values of the features that somebody looks at now; {} as soon as
    they are older than a few seconds: an old "very hot" must not stay on a screen."""
    folder = files.live_dir(config)
    data = files.read_json(folder / "pulse.json") if files.ours(folder, config) else None
    if not 0 <= time.monotonic() - files.number(_dict(data).get("mono"), -1e9) < PULSE_STALE:
        return {}
    return {k: v for k, v in _dict(_dict(data).get("parts")).items() if isinstance(v, dict)}


def watch(config, key: str) -> None:
    """Tell the engine that somebody looks at this feature. Say it again every 5 seconds."""
    folder = files.live_dir(config)
    if not files.ours(folder, config):
        return
    try:
        with open(folder / f"watch-{key}", "w", encoding="ascii"):
            pass
        os.utime(folder / f"watch-{key}")
    except OSError:
        pass


def ask(config, key: str, verb: str, args: Optional[dict] = None, by: str = "",
        timeout: float = 8.0, *, sleep: Callable[[float], None] = time.sleep) -> Answer:
    """Ask a feature for something, as its ``act`` understands it, and wait for the answer."""
    now = live(config)
    if not now.fresh:
        return Answer(False, now.why)
    folder = files.live_dir(config)
    name = f"{int(time.time() * 1000):013d}-{secrets.token_hex(4)}.json"
    request, result = folder / "requests" / name, folder / "results" / name
    try:
        files.write_json(request, {"key": key, "verb": verb, "args": args or {},
                                   "by": str(by)[:80], "until": time.time() + timeout})
    except OSError as e:
        return Answer(False, f"The request could not be made: {e.strerror or e}.")
    end = time.monotonic() + timeout
    try:
        while time.monotonic() < end:
            said = files.read_json(result)
            if isinstance(said, dict):
                return Answer(said.get("ok") is True, str(said.get("words") or ""),
                              _dict(said.get("data")))
            sleep(0.05)
        return Answer(False, "No answer in time. Try again.")
    finally:
        files.unlink(request)
        files.unlink(result)
