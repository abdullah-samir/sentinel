# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which events of the radio features become a message, how few, and when.

Only three things are worth one: a proven attack, a second access point with the own name that
is surely not ours, and an open hotspot of an own device. What an ordinary evening brings (a new
phone, a router that starts again) stays in the history, and movement is told to nobody. A
message holds our own words and our own name of a device, never an address or a name that
somebody else has chosen.

Few: an attack or a second access point that goes on is told once (a pause of ten minutes ends
it), hotspots of several devices are put together, and more than three messages a day go out on
no channel. In the quiet hours everything waits and comes as one message at their end. Without
a connection it waits as well, for two days at most, and then says so.

The rules are plain functions of a state and a time; :func:`would_have_sent` runs the same ones
over the history. :class:`Sender` has a thread of its own, because a mail server may take half
a minute and the engine must not wait for it. What waits is written down before it is sent: a
power cut can bring a message twice, but loses none.
"""
from __future__ import annotations

import logging
import threading
import time
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core import notify
from core.radio import client, files, history, settings
from core.radio.protocol import text

log = logging.getLogger("sentinel.radio.notices")

DAY = 86400.0
A_DAY = 3                                  # messages on one channel
AGAIN = 600.0                              # a longer pause makes it a new story
KEPT, KEPT_FOR = 20, 2 * DAY               # what waits, and how long
RETRY = (60, 300, 900, 3600)               # seconds after a failure; the last one repeats
LOOK = 60.0                                # the thread looks at least so often while it waits
WAYS = ("webhook", "email")
# (feature, kind) -> how it is called in a message, "" for its own title
_TOLD = {("proof", "attack"): "Forged disconnect messages in the name of your router",
         ("proof", "twin"): "", ("doors", "door_open"): ""}
SEE = "See the page Radio of Sentinel."
LAST = "This is the last message for today. If more happens, the page Radio shows it."
LATE = "Reported late: the box had no connection."


# --------------------------------------------------------------------------- the rules
def notice(event: Any) -> Optional[dict]:
    """The event as something to tell, None when it is not worth a message."""
    if not isinstance(event, dict) or event.get("level") != "bad":
        return None
    what, at = (event.get("part"), event.get("kind")), files.number(event.get("at"))
    if at is None or not all(isinstance(w, str) for w in what) or what not in _TOLD:
        return None
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    # A hotspot of another device is news of its own; an attack that goes on is not.
    story = f"door {data.get('devices')}" if what[0] == "doors" else what[1]
    return {"at": at, "kind": what[1], "story": story[:200],
            "title": _TOLD[what] or text(event.get("title"), 80), "to": list(WAYS), "tried": False}


def empty() -> dict:
    """``waiting``: the notices; ``stories``: when each was last heard of; ``sent``: per channel
    [when, kinds]; ``tries`` and ``next``: after a failure."""
    return {"waiting": [], "stories": {}, "sent": {}, "tries": 0, "next": 0.0}


def clean(data: Any) -> dict:
    """What was stored, in that shape whatever the file held."""
    data, out = data if isinstance(data, dict) else {}, empty()
    for n in data["waiting"] if isinstance(data.get("waiting"), list) else ():
        to = n.get("to") if isinstance(n, dict) else None
        if isinstance(to, list) and files.number(n.get("at")) is not None \
                and all(isinstance(n.get(k), str) for k in ("kind", "story", "title")):
            out["waiting"].append({**{k: n[k] for k in ("at", "kind", "story", "title")},
                                   "to": [w for w in WAYS if w in to],
                                   "tried": n.get("tried") is True})
    stories = data.get("stories")
    out["stories"] = {str(k): v for k, v in stories.items() if files.number(v) is not None} \
        if isinstance(stories, dict) else {}
    sent = data.get("sent") if isinstance(data.get("sent"), dict) else {}
    out["sent"] = {w: [[r[0], [str(k) for k in r[1]]] for r in sent[w]
                       if isinstance(r, list) and len(r) == 2 and isinstance(r[1], list)
                       and files.number(r[0]) is not None]
                   for w in WAYS if isinstance(sent.get(w), list)}
    out["tries"] = max(0, min(99, int(files.number(data.get("tries"), 0))))
    out["next"] = files.number(data.get("next"), 0.0)
    return out


def add(state: dict, new: dict) -> bool:
    """A notice joins the ones that wait, unless its story has been told already."""
    last = state["stories"].get(new["story"])
    state["stories"][new["story"]] = new["at"]
    if last is not None and abs(new["at"] - last) <= AGAIN:
        return False
    state["waiting"] = [*state["waiting"], new][-KEPT:]
    return True


def quiet(hours: str, at: float) -> bool:
    """Is this moment in the quiet hours ("22:00-07:00", local time)?"""
    if not hours:
        return False
    start, end = hours.split("-")
    now = f"{datetime.fromtimestamp(at):%H:%M}"
    return start <= now < end if start <= end else now >= start or now < end


def due(state: dict, now: float, hours: str = "") -> Dict[str, List[dict]]:
    """``{channel: what to send on it now}``. Forgets what is too old or too much; the clock of
    the box may have been set in between, so a time in the future counts like one in the past."""
    state["stories"] = {k: v for k, v in state["stories"].items() if abs(now - v) <= AGAIN}
    state["sent"] = {w: [r for r in rows if abs(now - r[0]) < DAY]
                     for w, rows in state["sent"].items()}
    state["waiting"] = [n for n in state["waiting"] if n["to"] and abs(now - n["at"]) < KEPT_FOR]
    if quiet(hours, now):
        return {}
    for way, rows in state["sent"].items():
        if len(rows) >= A_DAY:
            for n in state["waiting"]:
                n["to"] = [w for w in n["to"] if w != way]
    state["waiting"] = [n for n in state["waiting"] if n["to"]]
    if 0 < state["next"] - now <= RETRY[-1] and all(n["tried"] for n in state["waiting"]):
        return {}
    out = {}
    for way in WAYS:
        # Another one of the same kind just after a message waits for its brothers.
        fresh = {k for at, kinds in state["sent"].get(way, ()) if abs(now - at) < AGAIN
                 for k in kinds}
        ready = [n for n in state["waiting"] if way in n["to"] and n["kind"] not in fresh]
        if ready:
            out[way] = ready
    return out


def message(state: dict, way: str, told: List[dict], now: float) -> Tuple[str, str, List[dict]]:
    """(subject, text, items) of these notices."""
    told = sorted(told, key=lambda n: n["at"])
    lines = [f"{n['title']}, {_clock(n['at'], now)}" for n in told]
    subject = lines[0] if len(lines) == 1 else f"{len(lines)} alarms about your Wi-Fi"
    more = [LATE] if any(n["tried"] for n in told) else []
    more += [SEE] + ([LAST] if len(state["sent"].get(way, ())) == A_DAY - 1 else [])
    return subject, "\n".join([*lines, "", *more]), [
        {"kind": f"radio-{n['kind']}", "severity": "high", "target": "", "title": line}
        for n, line in zip(told, lines)]


def note(state: dict, way: str, told: List[dict], failed: bool, now: float) -> None:
    """What became of the message."""
    for n in told:
        n["tried"] = n["tried"] or failed
        n["to"] = n["to"] if failed else [w for w in n["to"] if w != way]
    if not failed:
        state["sent"].setdefault(way, []).append([now, sorted({n["kind"] for n in told})])


def _clock(at: float, now: float) -> str:
    then = datetime.fromtimestamp(at)
    same = then.date() == datetime.fromtimestamp(now).date()
    return f"{then:%H:%M}" if same else f"{then.day} {then:%b}, {then:%H:%M}"


def _quiet_end(hours: str, at: float) -> float:
    """When the quiet hours end that this moment is in."""
    then, (hour, minute) = datetime.fromtimestamp(at), map(int, hours.split("-")[1].split(":"))
    end = then.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return (end if end > then else end + timedelta(days=1)).timestamp()


def would_have_sent(config, now: float) -> int:
    """How many messages the last seven days would have brought: the same rules, over what the
    history holds. So the owner decides by his own numbers."""
    hours, state, count = settings.load(config).quiet_hours, empty(), 0
    carried = [r["at"] for r in history.diary(config, now - 7 * DAY) if r["carried"]]

    def send(at: float) -> None:
        nonlocal count
        told = due(state, at, hours).get(WAYS[0])
        if told:
            note(state, WAYS[0], told, False, at)
            count += 1

    def pass_until(at: float) -> None:
        """What waited goes out as soon as it may, before the next event."""
        while state["waiting"]:
            first = max(n["at"] for n in state["waiting"])
            last = max((r[0] for r in state["sent"].get(WAYS[0], ())), default=0.0)
            when = max(first, last + AGAIN if last else 0.0)
            when = _quiet_end(hours, when) if quiet(hours, when) else when
            if when > at:
                return
            before = len(state["waiting"])
            send(when)
            if len(state["waiting"]) == before:
                return

    found = history.events(config, now - 7 * DAY, now, limit=100_000)
    for event in found:
        new = notice(event)
        if new is None or any(at <= new["at"] < at + history.SLOT for at in carried):
            continue
        new["to"] = [WAYS[0]]
        pass_until(new["at"])
        if add(state, new):
            send(new["at"])
    pass_until(now)
    return count


# --------------------------------------------------------------------------- the sender
def path(config) -> Path:
    return files.folder(config) / "notices.json"


class Sender:
    """Give :meth:`told` to ``Engine.on_event``. It only puts the event into a list; the rest
    happens on a thread of its own."""

    def __init__(self, config, *, clock: Callable[[], float] = time.time,
                 send: Callable[..., Dict[str, str]] = notify.send_event) -> None:
        self.config, self._clock, self._send = config, clock, send
        self._new: deque = deque(maxlen=100)
        self._wake, self._end = threading.Event(), threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state: Optional[dict] = None     # read when it is first needed

    def told(self, event: dict) -> None:
        if notice(event) is not None:
            self._new.append(event)
            self._wake.set()

    def start(self) -> None:
        if self._thread is None:
            self._end.clear()
            self._thread = threading.Thread(target=self._loop, name="radio-notices", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Does not wait for a mail server; what waits is on the card."""
        self._end.set()
        self._wake.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(2)

    def _loop(self) -> None:
        while not self._end.is_set():
            try:
                self.turn()
            except Exception as e:  # noqa: BLE001 - never the text of an error of a channel
                log.error("a message could not be handled (%s)", type(e).__name__)
            self._wake.wait(LOOK)
            self._wake.clear()

    def _may(self) -> bool:
        return bool(settings.load(self.config).notify
                    and getattr(self.config, "alert_enabled", False)
                    and notify.channels(self.config))

    def turn(self) -> None:
        """One look: take what is new, send what is due."""
        new = [self._new.popleft() for _ in range(len(self._new))]
        if self._state is None:
            self._state = clean(files.read_json(path(self.config)))
        state = self._state
        if not new and not state["waiting"]:
            return
        if not self._may():                    # switched off: nothing is kept for later
            if state["waiting"]:
                self._state = {**state, "waiting": []}
                self._store()
            return
        ways, now = notify.channels(self.config), self._clock()
        if new and client.live(self.config, now).carried:
            new = []                           # somebody walks with the box: it hears others
        for event in new:
            add(state, {**notice(event), "to": list(ways)})
        for n in state["waiting"]:             # a channel that was taken away in between
            n["to"] = [w for w in n["to"] if w in ways]
        ready = due(state, now, settings.load(self.config).quiet_hours)
        if new or ready:
            self._store()                      # before anything is sent
        if ready:
            self._deliver(ready, now)

    def _deliver(self, ready: Dict[str, List[dict]], now: float) -> None:
        state, failed = self._state, False
        for way, told in ready.items():
            title, detail, items = message(state, way, told, now)
            why = self._send(self.config, title, detail, items, only=(way,)).get(way, "")
            note(state, way, told, bool(why), now)
            failed = failed or bool(why)
            log.info("radio message by %s: %s", way, why or "sent")
        state["waiting"] = [n for n in state["waiting"] if n["to"]]
        if failed:
            state["next"] = now + RETRY[min(state["tries"], len(RETRY) - 1)]
            state["tries"] += 1
        else:
            state["tries"], state["next"] = 0, 0.0
        self._store()

    def _store(self) -> None:
        try:
            files.write_json(path(self.config), self._state, durable=True)
        except OSError as e:
            log.warning("the waiting messages could not be stored: %s", e)


__all__ = ["Sender", "would_have_sent"]
