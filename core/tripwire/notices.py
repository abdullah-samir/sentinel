# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Tells the owner: a message for a new alarm, and the names of visitors for the front panel.

This runs in the dashboard, not in the service: whoever talks to strangers should not hold the
key to a mail account, and only the dashboard has the address book. A case is told once, and once
more when it gets worse; what the owner calls all right is never told, and no channel gets more
than three messages a day. What cannot be sent is tried again for half an hour.
"""
from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from core import notify
from core.radio import files, known
from core.radio.files import number
from core.tripwire import limits, settings, shelf, view, words
from core.tripwire.who import who

log = logging.getLogger("sentinel.tripwire.notices")

LOOK = 1.0                                  # seconds between two looks at the service's file
RETRY = (30, 120, 300)                      # after a failure; the last one repeats
SEE = "See the page Tripwire of Sentinel."
LAST = "This is the last message for today. If more happens, the page Tripwire shows it."


def path(config) -> Path:
    return settings.folder(config) / "told.json"


def names_path(config) -> Path:
    return shelf.live_dir(config) / "names.json"


def clean(data: Any) -> dict:
    """``told``: per channel, case -> [level, when]; ``sent``: per channel, when."""
    data = data if isinstance(data, dict) else {}
    told, sent = ({str(way): rows for way, rows in data[k].items()} if isinstance(
        data.get(k), dict) else {} for k in ("told", "sent"))
    return {"told": {w: {str(i): r for i, r in rows.items() if isinstance(r, list) and len(r) == 2
                         and all(number(n) is not None for n in r)}
                     for w, rows in told.items() if isinstance(rows, dict)},
            "sent": {w: [at for at in rows if number(at) is not None]
                     for w, rows in sent.items() if isinstance(rows, list)}}


def due(state: dict, way: str, alarms: List[dict], now: float) -> List[dict]:
    """Which of these go out on this channel now."""
    told = state["told"][way] = {i: r for i, r in state["told"].get(way, {}).items()
                                 if abs(now - r[1]) < 2 * limits.DAY}
    sent = state["sent"][way] = [at for at in state["sent"].get(way, ())
                                 if abs(now - at) < limits.DAY]
    if len(sent) >= limits.MESSAGES_DAY:
        return []
    return [c for c in alarms if c["level"] > told.get(c["id"], [0])[0]
            and now - c["last"] < limits.LATE]


def message(cases: List[dict], names: Dict[str, str], now: float, last: bool) -> tuple:
    lines = [f"{words.moment(c['last'], now)} {words.title(c, names[c['id']])}" for c in cases]
    title = lines[0] if len(lines) == 1 else f"The Tripwire has {len(lines)} new alarms"
    items = [{"kind": "tripwire", "severity": "high" if c["level"] >= 3 else "medium",
              "target": "", "title": line} for c, line in zip(cases, lines)]
    return title, "\n".join([*lines, "", words.means(cases[0]), "", SEE, *([LAST] * last)]), items


class Teller:
    """A thread of the dashboard. ``send`` and ``clock`` are for tests."""

    def __init__(self, config, *, clock: Callable[[], float] = time.time,
                 send: Callable[..., Dict[str, str]] = notify.send_event) -> None:
        self.config, self._clock, self._send = config, clock, send
        self._end, self._thread = threading.Event(), None
        self._sign: Optional[tuple] = None
        self._state: Optional[dict] = None
        self._wait_until, self._tries, self._waiting = 0.0, 0, False

    def start(self) -> None:
        if self._thread is None:
            self._end.clear()
            self._thread = threading.Thread(target=self._loop, name="tripwire-teller", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._end.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(2)

    def _loop(self) -> None:
        while not self._end.wait(LOOK):
            try:
                self.turn()
            except Exception as e:  # noqa: BLE001 - never the text of an error of a channel
                log.error("a message could not be handled (%s)", type(e).__name__)

    def turn(self) -> None:
        now, sign = self._clock(), view.sign(self.config)
        if sign == self._sign and not (self._waiting and now >= self._wait_until):
            return
        self._sign, self._waiting = sign, False
        alarms = view.alarms(self.config, now)
        if not alarms:
            return
        book = known.known(self.config)
        people = {c["id"]: who(self.config, book, c["ip"], c["mac"]) for c in alarms}
        self._name(people)
        ways = notify.channels(self.config) if settings.load(self.config).notify \
            and getattr(self.config, "alert_enabled", False) else []
        if now < self._wait_until and self._wait_until - now <= RETRY[-1]:
            self._waiting = bool(ways)
            return
        if self._state is None:
            self._state = clean(files.read_json(path(self.config)))
        plain = {i: p["plain"] for i, p in people.items()}
        said = [self._tell(way, due(self._state, way, alarms, now), plain, now) for way in ways]
        if all(said):
            self._tries = 0
        else:
            self._wait_until = now + RETRY[min(self._tries, len(RETRY) - 1)]
            self._tries, self._waiting = self._tries + 1, True

    def _tell(self, way: str, cases: List[dict], names: Dict[str, str], now: float) -> bool:
        """False: it did not arrive."""
        if not cases:
            return True
        sent = self._state["sent"][way]
        title, detail, items = message(cases, names, now, len(sent) == limits.MESSAGES_DAY - 1)
        why = self._send(self.config, title, detail, items, only=(way,),
                         workflow="tripwire").get(way, "")
        log.info("tripwire message by %s: %s", way, why or "sent")
        if why:
            return False
        sent.append(now)
        self._state["told"][way].update({c["id"]: [c["level"], now] for c in cases})
        try:
            files.write_json(path(self.config), self._state, durable=True)
        except OSError as e:
            log.warning("what was told could not be stored: %s", e)
        return True

    def _name(self, people: Dict[str, dict]) -> None:
        """For the front panel, which has no address book."""
        try:
            files.write_json(names_path(self.config), {i: p["name"] for i, p in people.items()})
        except OSError:
            pass                                # the service has just ended


def names(config) -> Dict[str, str]:
    data = files.read_json(names_path(config))
    return {str(k): v for k, v in data.items() if isinstance(v, str)} \
        if isinstance(data, dict) else {}
