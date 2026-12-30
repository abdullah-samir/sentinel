# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who sends how long on one Wi-Fi channel, by the free USB Wi-Fi adapter.

The two small radios of the board see that a channel is busy, not who it is. The adapter hears
the frames themselves; from the first bytes of each (``core/ear.py``) come its sender, its length
and its speed, and so its time on the air. Two things use that: *a closer look*, which a person
starts beside the live picture, for five minutes at most, and a recording that wants it. The
closer look works on 5 GHz as well, for an adapter that hears that channel: also with the stick
that listens there all day, which is lent for it and goes back to its work afterwards.

Devices of the own network are counted by name. All others are one number: their addresses are
compared and forgotten, and of their access points only how many there are is kept.

:class:`Heard` counts, on the adapter's thread. :class:`Near` borrows the adapter, lets go of it
and tells what was heard, on the engine's.
"""
from __future__ import annotations

import logging
import threading
from collections import deque
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from core import bands
from core import ear                       # called as ear.tap: the tests put another one there
from core.radio import adapter, air_words, protocol
from core.radio.adapter import NoAdapter
from core.radio.far_ear import own_channels
from core.radio.flow import MS, Flow, slot
from core.radio.parts import Answer

log = logging.getLogger("sentinel.radio")

LONGEST = 300.0                            # seconds of a closer look
SHOWN = 300                                # tenths of a second in the pulse: 30 s
LATELY = 100                               # ... over which the shares are taken: 10 s
BEHIND = .4                                # seconds until all frames of a moment have come
FREE_EVERY = 30.0                          # between two looks for a free adapter
LOAN_S = 20.0                              # until the last loan of the adapter is back
TOLD = 30.0                                # so long the reason of an end stands there
MOST = 12                                  # own devices in the view
STRANGERS = 2000                           # access points that are told apart: anybody can
#                                            invent more
OTHERS = -1
_FRAMES, _BYTES, _US, _UNKNOWN = range(4)
_Slot = Dict[int, List[float]]             # number of the sender -> the four above


def free_adapter(config, key: str) -> Tuple[bool, str]:
    """Could an adapter listen now, and if not, why? Runs programs: a job for a worker."""
    found = adapter.free(config, key)
    return found.ok, found.why


def free_both(config, key: str, far: Optional[int]) -> Tuple[Tuple[bool, str],
                                                             Optional[Tuple[bool, str]]]:
    """The same for 2.4 GHz and for this channel on 5 GHz, None without one."""
    found = adapter.free(config, key, (far,)) if far else None
    return free_adapter(config, key), found and (found.ok, found.why)


class Heard:
    """What the adapter hears on one channel, in tenths of a second."""

    def __init__(self, channel: int, known, home) -> None:
        self.channel = channel
        self.senders: List[Dict[str, str]] = []        # the own ones: {"key", "name"}
        self._number: Dict[str, int] = {}              # address -> its place in that list
        self._points = {mac for mac in home.points if home.is_own(mac)}
        self._home, self._known = home, known
        self.over = False                              # the engine wants an end
        self.since: Optional[float] = None             # steady: it listens since then
        self.strangers: Set[int] = set()               # access points of others
        self._lock = threading.Lock()
        self._slots: Dict[int, _Slot] = {}
        self._behind = 0.0                             # our clock less the time of day
        self._last = ("", "")                          # who spoke to whom a moment ago
        self._told = 0                                 # the newest slot that was handed out

    # --- the adapter's thread -------------------------------------------------------
    def listen(self, iface: str, box) -> None:
        self.since, self._told = box.mono(), slot(box.mono())
        ear.tap(iface, self.take, lambda: self.over or box.stopping(), everything=True)

    def take(self, f: ear.Frame) -> None:
        sender = f.sender
        if not sender and f.receiver and f.receiver == self._last[0]:
            who = self._whose(self._last[1])           # a short answer to the frame before it
        else:
            who = self._whose(sender) if sender else OTHERS
        self._last = (sender, f.receiver)
        if f.beacon is not None and who == OTHERS and len(self.strangers) < STRANGERS:
            self.strangers.add(hash(sender))
        with self._lock:
            row = self._slots.setdefault(slot(self._when(f)), {}).setdefault(who, [0, 0, 0.0, 0])
            row[_FRAMES] += 1
            row[_BYTES] += f.octets
            if f.air_us is None:
                row[_UNKNOWN] += 1
            else:
                row[_US] += f.air_us

    def _when(self, f: ear.Frame) -> float:
        """The frames come in packs, but the kernel has noted the time of each. The least that
        one took on its way is what the two clocks are apart."""
        late = f.at - f.stamp
        if not 0 <= late - self._behind < 2.0:         # the first one, or the clock was set
            self._behind = late
        self._behind += 1e-6                           # and they do not run quite alike
        return f.stamp + self._behind

    def _whose(self, mac: str) -> int:
        found = self._number.get(mac)
        if found is not None:
            return found
        name = self._own_name(mac)
        if name is None:
            return OTHERS                              # not noted: nobody's business
        self._number[mac] = len(self.senders)
        self.senders.append(name)
        return self._number[mac]

    def _own_name(self, mac: str) -> Optional[Dict[str, str]]:
        device = self._known.exact(mac)
        if device is not None and device.here is not False:
            return {"key": device.key, "name": protocol.text(device.name, 40) or device.key}
        if mac in self._points:
            device = self._known.by_mac(mac)
            name = protocol.text(device.name, 40) if device else ""
            return {"key": mac.lower(), "name": name or "access point"}
        if mac in self._home.own:
            return {"key": mac.lower(), "name": "this box"}
        return None

    # --- the engine's --------------------------------------------------------------
    def ready(self, mono: float) -> List[Tuple[int, _Slot]]:
        """The tenths of a second that are complete now, each once, the oldest first; {} for one
        in which nobody sent."""
        if self.since is None:
            return []
        first, end = self._told + 1, slot(mono - BEHIND)
        with self._lock:
            got = {n: self._slots.pop(n) for n in list(self._slots) if n <= end}
        self._told = max(self._told, end)
        return [(n, got.get(n, {})) for n in range(first, end + 1)]


class Beside:
    """What the adapter has heard while a recording ran, second by second."""

    def __init__(self, channel: int, begun: float) -> None:
        self.channel, self.why = channel, ""
        self._begun, self._from, self._to = begun, None, 0.0
        self._seconds: Dict[int, _Slot] = {}
        self._senders: List[Dict[str, str]] = []
        self._points = 0

    def add(self, heard: Heard, slots: List[Tuple[int, _Slot]]) -> None:
        self._senders, self._points = heard.senders, len(heard.strangers)
        for n, parts in slots:
            at = n * MS / 1000 - self._begun
            if at < 0:
                continue
            self._from = at if self._from is None else self._from
            self._to = at + MS / 1000
            second = self._seconds.setdefault(int(at), {})
            for who, row in parts.items():
                total = second.setdefault(who, [0, 0, 0.0, 0])
                for i, v in enumerate(row):
                    total[i] += v

    def contents(self) -> Optional[dict]:
        """As it stands in the recording. A second is ``[number, [[sender, frames, bytes,
        microseconds, frames of unknown length], ...]]``; sender -1 is everybody else."""
        return {"channel": self.channel, "why": self.why,
                "from_ms": round(1000 * (self._from or 0)), "to_ms": round(1000 * self._to),
                "senders": list(self._senders), "points": self._points,
                "seconds": [[s, [[who, int(r[0]), int(r[1]), round(r[2]), int(r[3])]
                                 for who, r in sorted(parts.items())]]
                            for s, parts in sorted(self._seconds.items())]}


@dataclass
class _Look:
    channel: int
    since: float                           # epoch
    until: float                           # steady
    flow: Flow = field(default_factory=lambda: Flow(SHOWN, None, _both))
    lately: Deque[_Slot] = field(default_factory=lambda: deque(maxlen=LATELY))


def _both(a: Any, b: Any) -> Any:
    return a or b if a is None or b is None else [round((a[0] + b[0]) / 2),
                                                  round((a[1] + b[1]) / 2, 3)]


class Near:
    """The adapter, as far as the live picture uses it."""

    def __init__(self, box, key: str) -> None:
        self.box, self.key = box, key
        self.free: Optional[Tuple[bool, str]] = None   # None: not looked yet
        self.free_far: Optional[Tuple[bool, str]] = None    # on the own channel on 5 GHz
        self._free_due = 0.0
        self._look: Optional[_Look] = None
        self._beside: Optional[Beside] = None
        self._heard: Optional[Heard] = None            # the adapter is asked for, or ours
        self._waits: Optional[float] = None            # since when the last loan is not back
        self._said = (0.0, "")                         # until when, why it has ended

    # --- a person ----------------------------------------------------------------
    def begin(self, channel: Any) -> Answer:
        if not bands.valid(channel) or channel == 14:
            return Answer(False, air_words.NO_SUCH)
        if self.box.scanning():
            return Answer(False, air_words.NEAR["scan"])
        if self._beside and self._beside.channel != channel:
            return Answer(False, air_words.near_recording(self._beside.channel))
        # for another channel on 5 GHz nobody has looked yet: the adapter itself tells it then
        free = self.free if bands.band(channel) == "2.4" else \
            self.free_far if channel == self._far() else None
        if free and not free[0]:
            return Answer(False, free[1])
        if self._look is None or self._look.channel != channel:
            self._look = _Look(channel, self.box.now(), self.box.mono() + LONGEST)
            self._look.flow.begin(self.box.mono())
        else:                                          # somebody else has pressed as well
            self._look.until = self.box.mono() + LONGEST
        self._said = (0.0, "")
        self._keep(self.box.mono())
        return Answer(True) if self._look else Answer(False, self._said[1])

    def end(self, why: str = "") -> None:
        """The closer look is over; ``why`` is told when nobody has asked for it."""
        if self._look is not None:
            self._look = None
            if why:
                self._said = (self.box.mono() + TOLD, why)
            self._let_go()

    def _far(self) -> Optional[int]:
        """The channel of the own network on 5 GHz."""
        return next(iter(own_channels(self.box)), None)

    @property
    def looking(self) -> bool:
        return self._look is not None

    # --- a recording --------------------------------------------------------------
    def beside(self, channel: int, begun: float) -> None:
        """A recording wants to know who sends on this channel. It comes before a closer look at
        another one."""
        if self._look and self._look.channel != channel:
            self.end(air_words.near_recording(channel))
        self._beside = Beside(channel, begun)
        self._keep(self.box.mono())

    def done(self) -> Optional[dict]:
        """The recording is over: what was heard beside it. This also runs after a mistake in the
        part, so nothing in it may keep the adapter from going back."""
        try:
            if self._heard and self._beside:
                self._hand_out(self.box.mono())
        except Exception:  # noqa: BLE001 - only the last moments are missing then
            log.exception("radio: the last moments beside a recording are lost")
        got, self._beside = self._beside, None
        self._keep(self.box.mono())
        return got.contents() if got else None

    # --- the engine ----------------------------------------------------------------
    def turn(self, mono: float) -> None:
        watched = self.box.watched(self.key)
        if self._look and not watched:
            self.end()
        elif self._look and mono >= self._look.until:
            self.end(air_words.NEAR["long"])
        if watched and mono >= self._free_due and not self.box.scanning() and self.box.job(
                "air-adapter", partial(free_both, self.box.config, self.key, self._far()),
                self._looked):
            self._free_due = mono + FREE_EVERY
        self._hand_out(mono)
        self._keep(mono)

    def _looked(self, result: Any, error: Optional[Exception]) -> None:
        self.free, self.free_far = (None, None) if error else result

    def _wanted(self) -> Optional[int]:
        if self._beside and not self._beside.why:
            return self._beside.channel
        return self._look.channel if self._look else None

    def _let_go(self) -> None:
        if self._heard:
            self._heard.over = self._heard.over or self._wanted() != self._heard.channel

    def _keep(self, mono: float) -> None:
        """Have the adapter listen where somebody wants it, and give it back when nobody does."""
        channel = self._wanted()
        self._let_go()
        if channel is None or self._heard and not self._heard.over:
            self._waits = None
            return
        if self._heard:
            self._wait(mono)
            return
        heard = Heard(channel, self.box.known(), self.box.home())
        self._heard = heard
        if self.box.adapter(self.key, lambda iface: heard.listen(iface, self.box),
                            partial(self._returned, heard), channel=channel):
            self._waits = None
            return
        self._heard = None
        if self.box.scanning():
            self._fail(air_words.NEAR["scan"])
        else:
            self._wait(mono)

    def _wait(self, mono: float) -> None:
        """The last loan is not back yet."""
        self._waits = mono if self._waits is None else self._waits
        if mono - self._waits > LOAN_S:
            self._fail(air_words.NEAR["back"])

    def _returned(self, heard: Heard, _result: Any, error: Optional[Exception]) -> None:
        """The adapter was given back. While somebody still wants it, that needs a reason."""
        if self._heard is heard:
            self._hand_out(self.box.mono() + BEHIND)
            self._heard = None
        if heard.over:                                 # as it was meant to be; the next turn
            return                                     # begins again on another channel
        if isinstance(error, NoAdapter):
            self._free_due = self.box.mono() + FREE_EVERY
            if bands.band(heard.channel) == "2.4":
                self.free = False, str(error)
            elif heard.channel == self._far():
                self.free_far = False, str(error)
            self._fail(str(error))
        elif error is not None:
            log.warning("radio: the live picture cannot listen with the adapter: %s", error)
            self._fail(air_words.NEAR["deaf"])
        else:
            self._fail(air_words.NEAR["scan" if self.box.scanning() else "wanted"])

    def _fail(self, why: str) -> None:
        self._waits = None
        if self._beside:
            self._beside.why = why
        self.end(why)

    def _hand_out(self, mono: float) -> None:
        heard = self._heard
        if heard is None or heard.over:                # what comes after the end is nobody's: the
            return                                     # next one numbers its senders anew
        slots = heard.ready(mono)
        if self._beside and self._beside.channel == heard.channel:
            self._beside.add(heard, slots)
        if self._look is None or self._look.channel != heard.channel:
            return
        for n, parts in slots:
            frames, us = (sum(row[i] for row in parts.values()) for i in (_FRAMES, _US))
            each = 1000 / MS
            self._look.flow.add([round(frames * each), round(min(1.0, us * each / 1e6), 3)],
                                (n + .5) * MS / 1000, MS / 2000)
            self._look.lately.append(parts)

    # --- what is shown -------------------------------------------------------------
    def view(self, now: float) -> Dict[str, Any]:
        mono = self.box.mono()
        until, why = self._said
        (free, blocked), (far, none) = self.free or (False, ""), self.free_far or (False, "")
        return {"closer": self._shown(mono) if self._look else None,
                "adapter": {"free": free, "why": why if mono < until else blocked},
                "far": {"channel": self._far(), "free": far, "why": none}}

    def _shown(self, mono: float) -> Dict[str, Any]:
        """The shares of the last ten seconds."""
        look, heard, total = self._look, self._heard, {}
        for parts in look.lately:
            for who, row in parts.items():
                sum_ = total.setdefault(who, [0, 0, 0.0, 0])
                for i, v in enumerate(row):
                    sum_[i] += v
        us = 1e6 * max(1, len(look.lately)) * MS / 1000
        others = total.pop(OTHERS, [0, 0, 0.0, 0])
        rows = sorted(total.items(), key=lambda x: (-x[1][_US], x[0]))
        names = heard.senders if heard else []
        unknown = int(others[_UNKNOWN] + sum(r[_UNKNOWN] for _, r in rows))
        frames = int(others[_FRAMES] + sum(r[_FRAMES] for _, r in rows))
        busy = min(1.0, (others[_US] + sum(r[_US] for _, r in rows)) / us)
        note = "" if not unknown else air_words.near_unknown(unknown, frames)
        if not frames and len(look.lately) == LATELY:
            note = air_words.NEAR["nothing"]
        return {"channel": look.channel, "since": round(look.since, 1),
                "left": max(0, round(look.until - mono)), "listens": bool(look.lately),
                "who": [{**names[who], "share": round(min(1.0, r[_US] / us), 3),
                         "frames": int(r[_FRAMES])} for who, r in rows[:MOST]
                        if who < len(names)],
                "others": round(min(1.0, others[_US] / us), 3), "free": round(1 - busy, 3),
                "points": len(heard.strangers) if heard else 0, "note": note}

    def pulse(self, mono: float) -> Optional[Dict[str, Any]]:
        if self._look is None:
            return None
        self._look.flow.skip(mono - BEHIND - 1.0)      # it has not begun, or stands still
        return self._look.flow.shown()


__all__ = ["Heard", "Near", "free_adapter"]
