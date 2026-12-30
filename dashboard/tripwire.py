# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The page Tripwire: what it shows, what its buttons do, and how it learns of something new.

The service (core/tripwire) is a process of its own. The dashboard reads what that has written
and writes the owner's choices into its settings; neither ever waits for the other.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from typing import Any, AsyncIterator, Callable, Dict, Mapping, Optional

from core import notify
from core.radio import files
from core.radio.known import known
from core.tripwire import settings, tryout
from core.tripwire import view as view_
from core.tripwire.table import DOORS
from core.tripwire.who import who
from core.tripwire.words import SHOWN

log = logging.getLogger("sentinel.tripwire")

LOOK = 0.15                                 # seconds between two looks for something new
AGAIN = 60.0                                # so often it is news anyway: "for 3 hours" gets old
_PASSING = ("at", "askers", "pid")          # a change of these alone is no news
FULL = "That could not be saved. The disk may be full."
GONE = "That case is not there any more."


def page(config) -> dict:
    v = view_.view(config, known(config))
    ways = notify.channels(config) if getattr(config, "alert_enabled", False) else []
    return {**v, "ways": ways}


def is_on(config) -> bool:
    return settings.load(config).on


def alarm(config, now: Optional[float] = None) -> Optional[dict]:
    """The bar on every page, as ``radio_shown.alarm`` makes it: somebody touched a false door
    or searched, and nobody has seen it yet."""
    found = view_.news(config, now)
    if not found:
        return None
    rest = len(found) - 1
    return {"key": "tripwire", "title": found[0]["title"], "since": found[0]["last"],
            "until": found[0]["last"], "href": "/tripwire",
            "look": SHOWN[found[0]["level"]],
            "more": f"And {rest} more." if rest else ""}


# --------------------------------------------------------------------------- the buttons
def _on(form: Mapping[str, str]) -> bool:
    return form.get("on") == "1"


def _switch(config, form) -> str:
    on = settings.switch(config, _on(form)).on
    return "The Tripwire is switched on." if on else "The Tripwire is switched off."


def _door(config, form) -> str:
    key = form.get("key", "")
    on = settings.switch_door(config, key, _on(form)).door(key)
    return f"{DOORS[key].title} is switched {'on' if on else 'off'}."


def _notify(config, form) -> str:
    return "It sends messages." if settings.tell(config, _on(form)).notify else \
        "It sends no messages."


def _expect(config, form) -> str:
    case = view_.find_case(config, form.get("id", ""))
    if case is None:
        raise ValueError(GONE)
    name = who(config, known(config), case["ip"], case["mac"])["name"]
    settings.expect(config, case["mac"], form.get("what", ""), name, time.time())
    return f"{name} may do that from now on. It is still noted, without an alarm."


def _forget(config, form) -> str:
    settings.forget(config, form.get("mac", ""), form.get("what", ""))
    return "Taken back. It is an alarm again."


def _seen(config, form) -> str:
    """The alarms that the page showed. One that came while it was on its way stays one."""
    try:
        newest = float(form.get("newest", ""))
    except ValueError:
        newest = 0.0
    if not 0 < newest < float("inf"):
        raise ValueError("The page did not say which alarms it showed. Load it again.")
    settings.looked(config, min(newest, time.time()))
    return "Seen. The cases stay in the list."


VERBS: Dict[str, Callable[[Any, Mapping[str, str]], str]] = {
    "switch": _switch, "door": _door, "notify": _notify, "expect": _expect, "forget": _forget,
    "seen": _seen}


def ask(config, verb: str, form: Mapping[str, str]) -> dict:
    """``{"ok", "words"}``, for a test also ``links``. Can take some seconds."""
    if verb == "test":
        return tryout.run(config)
    try:
        return {"ok": True, "words": VERBS[verb](config, form)}
    except KeyError:
        return {"ok": False, "words": "There is no such button."}
    except ValueError as e:                             # says it in words for the owner
        return {"ok": False, "words": str(e)}
    except OSError:
        return {"ok": False, "words": FULL}


# --------------------------------------------------------------------------- something new
def _mark(config) -> str:
    """Another one whenever the page would show something else."""
    now = view_.live(config)
    said = {k: v for k, v in now.now.items() if k not in _PASSING}
    return hashlib.blake2b(files.dumps([now.state, now.why, repr(now.settings), said]),
                           digest_size=12).hexdigest()


async def news(config) -> AsyncIterator[str]:
    """Endless: the mark at once, and whenever it has changed; "" as a sign of life."""
    sign, looked, mark, told = None, 0.0, "", 0.0
    while True:
        now, new_sign = time.monotonic(), view_.sign(config)
        # Without a new file as well now and then: the service can end without a word.
        if new_sign != sign or now - looked >= view_.STALE:
            sign, looked = new_sign, now
            new = await asyncio.to_thread(_mark, config)
            due = new != mark or now - told >= AGAIN
            if due:
                mark, told = new, now
            yield mark if due else ""
        await asyncio.sleep(LOOK)
