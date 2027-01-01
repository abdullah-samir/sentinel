# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Runs the radio features: one thread in the dashboard, which owns the board's port.

The reader of the serial port hands every line to :meth:`Engine.feed` and goes on at once;
nothing here can hold it up. Four times a second the engine takes a *full turn*
(:meth:`Engine.step`): it takes what has arrived, gives it to the parts, answers requests, lets
the parts work, and publishes what they show: once a second as ``live.json``, and while
somebody looks closely as ``pulse.json``, both in memory (``files.live_dir``).

What somebody waits for (the answer to a sweep, ``guard_live``, ``guard_track``) does not wait
for the next full turn. It wakes the engine for a *quick turn* (:meth:`Engine.glance`): only what
has arrived is handed out, and only the quick values are published.

The board hears 2.4 GHz. For 5 GHz there is a second ear, a USB stick (``far_ear.py``). Its thread
hands its lines to :meth:`Engine.feed_ear`, and a part gets them only when it says that it can tell
the bands apart (``Part.ears``).

A part never stops the others: what raises is logged, shown as "not working" and tried again
after a minute. Slow work runs on threads of its own and comes back here when it is done, so
the parts need no locks.

The board gets only two kinds of command from here: ``status`` and the listening sweep
``scan <n>``, through the same check and one at a time like those of a scan
(``core.esp_link``), and the commands of the
addition, and those only after it has reported itself on this very connection. The engine alone
switches the addition on and off, because several parts need it.

A board that restarts by itself stops nothing: the addition is switched on again, at once or, when
restarts follow each other closely, after half a minute at most. While somebody has waves measured it is
always at once: he watches, and the reading has to go on.

While waves are measured the chip's own Wi-Fi falls now and then. Left alone, the board then hangs for
9 to 15 seconds until its watchdog ends that, and the addition refuses to measure waves for a minute,
later for up to an hour, or until a power cut. The reset line of the cable is as good as one. A board
that measures waves says something many times a second, so a second of silence is a fall
(:meth:`Engine._mind_silence`): its reset is pressed at once, and some four seconds later it measures
again.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple, Type

from core import esp_link
from core.radio import KEYS, adapter, files, heat, history, link, protocol, settings
from core.radio.asking import Pinger
from core.radio import known as known_
from core.radio.adapter import NoAdapter
from core.radio.far_ear import BAND as FAR, KEY as FAR_KEY, Ear, FarEar
from core.radio.parts import CLOCK_SET, NO_BOARD, Answer, Part, complete, discover
from core.radio.presence import Both, Presence
from core.radio.singles import Singles
from core.readiness import active_run
from core.scope import HostFilter, parse_scope, this_network
from core.state import boot_id

log = logging.getLogger("sentinel.radio")

TICK = 0.25                                # seconds
GLANCE = 0.04                              # between two quick turns on average: 25 a second ...
AT_ONCE = 0.12                             # ... but a few may follow each other closely
WAKING = frozenset({"guard_live", "guard_track"})      # lines that somebody waits for
PUBLISH = 1.0                              # between two looks at all views
BEAT = 5.0                                 # live.json is written at least this often ...
TALKING = 15.0                             # the board's heartbeat comes every 5 s
FRESH = 45.0                               # the addition has reported itself by then
WATCHED = 15.0                             # how long "somebody looks" holds
FACTS_EVERY = 30.0                         # the address book and the own network
RETRY = 60.0                               # a part that has failed is left alone this long
WAITING_MAX = 4000                         # lines; more than a minute of a busy board
FAR_MAX = 400                              # lines of the ear for 5 GHz
JOBS_MAX = 7                               # one of them is the ear for 5 GHz, all day
SWITCH_EVERY = 5.0                         # between two tries to switch the addition on
ROUND, JUST = 15_000, 1_500                # ms: so much older a line may be than the last one; and
NOW = frozenset({"guard_status", "guard_trace"})       # one of these, which tell their own moment
KEEP_ON = 300.0                            # without a command for 15 minutes it goes off
ANSWER_IN = 3.0                            # its status follows every command of the addition
QUICK_EVERY = 8.0                          # its quick lines end by themselves after 20 s
TEMP_EVERY = 35.0                          # it reports itself every 30 s; else it is asked
TEMP_HOLDS = 90.0                          # so long its last word about the temperature counts
OWN_MAX = 4                                # own access points that the addition remembers
SOON = 90.0                                # restarts that follow so soon after switching on ...
WAIT_MOST = 30.0                           # ... let it wait longer each time, but no longer than this
# Measured on 29 December 2026: with waves on and both small radios at work the board was never silent
# for longer than 0.05 s. After its reset the addition speaks in 1 s and measures again in 4.6 s.
SILENT, HUNG = 1.2, 0.5                    # seconds of silence that are a fall; so much of them
#                                            counts at most for one turn: the Pi may have hung itself
LIVELY = 15.0                              # so long after it has said that it measures waves
AGAIN_IN = (10.0, 20.0, 60.0)              # the next use of the reset line, when the last was in vain
EAGER, HURRY = 8.0, 0.4                    # so long after it "on" is said again and again, so often
TOLD_EVERY = 600.0                         # between two notes about the blocks that the board gave back
SETTLES, BEGINS_MS = 5.0, 10_000           # so long its own program needs to begin after a restart
ASKS = 3                                   # so often an addition that was there is asked again,
#                                            when what it says at its start got lost
NO_ROOM = 60.0                             # too little memory: the next try
DROPS, DROPS_WITHIN = 20, 600.0            # as many lost frames after switching on: worth a note
PASSES_MAX = 12                            # of one sweep: a lost answer blocks the board's
#                                            queue, and a scan waits only 15 s for it
CARRIED = 600.0                            # after a walk with the box, until all is as before
EVENTS_HOUR = 20                           # of one part; the rest becomes one line
PASSING_BY = ("last", "temp", "frames_s")  # of the board: a new number there is no news
_CLOCK_STEP = 5.0                          # seconds that the time of day jumps by
CLOCK_WAITS = 600.0                        # so long after a start somebody may still set it
_VERB = re.compile(r"[a-z_]{1,20}")
_REQUEST = re.compile(r"[0-9]{13}-[0-9a-f]{8}\.json")


class Board:
    """The sensor board, as far as its lines tell. Durations go by the steady clock."""

    def __init__(self, engine: "Engine") -> None:
        self._engine = engine
        self._radios = esp_link.RadioWatch()
        self.open = False                              # is its port open?
        self.why = NO_BOARD                            # ... and if not, why
        self.since: Optional[float] = None             # steady: when it was connected or began
        self.last: Optional[float] = None              # steady: when its latest line came
        self.addition: Optional[protocol.Status] = None
        self.other_version = False                     # there is one that we do not understand
        self.fault = ""                                # why the addition is left switched off
        self.channel: Optional[int] = None
        self.restarts = 0
        self.dropped: Optional[int] = None             # frames that the old firmware lost; None:
        #                                                it has not said since it was connected
        self._uptime: Optional[int] = None             # the board's, by its latest line
        self._booted = True                            # its own program has spoken since it began
        self._pressed: Optional[float] = None          # steady: when its reset was pressed last
        self._waves: Optional[float] = None            # steady: when it said that it measures waves
        self.cut_off = False                           # it measured waves when it began again
        self.caught = self._caught = 0                 # blocks that it gave back before the Wi-Fi library could
        #                                                fall over them: in all; since the board's start
        self.temp_at: Optional[float] = None           # steady: when it said how warm it is
        self._temp: Optional[int] = None
        self._hot: Optional[float] = None              # epoch: since when it is too hot
        self._beats: Deque[Tuple[float, int, int]] = deque(maxlen=2)   # when, uptime, frames

    @property
    def talking(self) -> bool:
        return self.open and self.last is not None \
            and self._engine.mono() - self.last <= TALKING

    @property
    def fresh(self) -> bool:
        """It was connected or restarted so recently that the addition may still be silent."""
        return self.since is not None and self._engine.mono() - self.since < FRESH

    @property
    def resting(self) -> Optional[bool]:
        """Are its two nRF24 radios at rest? None: it has not said yet."""
        return self._radios.idle

    @property
    def lively(self) -> bool:
        """Does it measure waves now? Then it says something many times a second."""
        return self._waves is not None and self._engine.mono() - self._waves < LIVELY

    @property
    def temp(self) -> Optional[int]:
        """Degrees Celsius inside its chip. Only the addition tells; None when its last word is
        too old."""
        at = self.temp_at
        return None if at is None or self._engine.mono() - at > TEMP_HOLDS else self._temp

    @property
    def frames_s(self) -> Optional[int]:
        """Wi-Fi frames a second, by its last two heartbeats. None: not known."""
        if len(self._beats) < 2 or self._engine.mono() - self._beats[-1][0] > TALKING:
            return None
        (_, up, seen), (_, up_now, seen_now) = self._beats
        return round(1000 * (seen_now - seen) / (up_now - up))

    def send(self, line: str) -> bool:
        """One command for the addition (made by ``protocol.command``). False when it is not
        there or the port is closed. Switching it on and off is the engine's business:
        ``box.need_addition``."""
        if self.addition is None or not protocol.is_command(line):
            return False
        self._engine.send(line)
        return True

    # --- for the engine -----------------------------------------------------
    def port(self, open_: bool, why: str = "") -> None:
        if open_ != self.open:
            self._radios, self.addition, self.last = esp_link.RadioWatch(), None, None
            self.other_version, self.since = False, self._engine.mono() if open_ else None
            self._uptime = self.temp_at = self._hot = self._pressed = self._waves = None
            self._booted, self._engine.lost_asks = True, 0     # it may have another program now
            self._beats.clear()
        self.open, self.why = open_, "" if open_ else why

    def frame(self, f: dict) -> None:
        self._radios.feed(f)
        self.last = self._engine.mono()
        if self._restarted(f):
            self._begins(self.last)
            self._booted = f.get("t") == "boot"
        if f.get("t") == "heartbeat":
            self.channel = protocol.channel(f.get("channel")) or self.channel
            self.dropped = protocol.whole(f.get("dropped")) or 0
            self._beat(f)
        said = self._engine.said
        if isinstance(said, (protocol.Status, protocol.Count)) and said.temp is not None:
            self._temp, self.temp_at = said.temp, self.last
            if said.temp >= heat.HOT:
                self._hot = self._hot or round(self._engine.now(), 1)
            elif said.temp < heat.COOLED:
                self._hot = None
        if isinstance(said, protocol.Blocks):          # fewer than before: it has begun again unseen
            self.caught += said.short - (self._caught if said.short >= self._caught else 0)
            self._caught = said.short
        if isinstance(said, protocol.Status):
            self.other_version = said.version != protocol.VERSION
            self.addition = None if self.other_version else said
            self.channel = said.channel or self.channel
            self._waves = self.last if said.on and said.waves else None
            self._engine.answered()

    def pressed(self) -> None:
        """Its reset was pressed just now: it begins again, whichever line tells of it first."""
        self._pressed, self._uptime = self._engine.mono(), 0
        self._begins(self._pressed)
        self._booted = False

    def _begins(self, at: float) -> None:
        self.cut_off = self.lively
        self.addition, self.since, self._waves = None, at, None        # it is off again, if it is there
        self.restarts += 1
        self._caught = 0

    def of_before(self, f: dict) -> bool:
        """Is this a line of before its reset, which was still on its way? Only in the first second:
        later such a line means that the reset does not reach the board."""
        up = protocol.whole(f.get("uptime_ms", f.get("up")))
        gone = None if self._pressed is None else self._engine.mono() - self._pressed
        return None not in (up, gone) and gone < 1 and up > 1000 * gone + 2000

    def _beat(self, f: dict) -> None:
        up, seen = protocol.whole(f.get("uptime_ms")), protocol.whole(f.get("frames_seen"))
        if up is None or seen is None:
            return
        if self._beats and (up <= self._beats[-1][1] or seen < self._beats[-1][2]):
            self._beats.clear()                        # it has begun again
        self._beats.append((self.last, up, seen))

    def _restarted(self, f: dict) -> bool:
        """Does this line show that the board has begun again? Every restart counts once,
        whichever line tells of it first."""
        boot = f.get("t") == "boot"
        up = 0 if boot else protocol.whole(f.get("uptime_ms", f.get("up")))
        if up is None:
            return False
        before = self._uptime
        if boot and not self._booted and before is not None and before < BEGINS_MS:
            self._booted = True
            return False                               # the addition spoke first: the same start
        if before is not None and not boot \
                and 0 < before - up <= (JUST if f.get("t") in NOW else ROUND):
            return False                               # one round comes in several lines, all with
        self._uptime = up                              # the same time, and others in between
        if before is None:
            return boot
        # its counter begins again after 49 days as well
        return up < before < 2 ** 32 - 120_000 and (not boot or before > 0)

    def view(self) -> dict:
        a, now, mono = self.addition, self._engine.now(), self._engine.mono()
        epoch = lambda at: None if at is None else round(now - (mono - at), 1)   # noqa: E731
        return {"open": self.open, "talking": self.talking, "why": self.why,
                "since": epoch(self.since), "last": epoch(self.last), "channel": self.channel,
                "resting": self.resting, "addition": a is not None, "fault": self.fault,
                "listening": bool(a and a.on), "csi": bool(a and a.csi), "temp": self.temp,
                "hot_since": None if self.temp is None else self._hot,
                "frames_s": self.frames_s}


class Box:
    """What the engine lends to the parts. ``bands``: whose lines the part gets."""

    def __init__(self, engine: "Engine", bands: Sequence[str] = ("2.4",)) -> None:
        self._e, self._bands = engine, tuple(bands)
        self.config = engine.config
        self.board = engine.board

    # time
    def now(self) -> float:
        return self._e.now()

    def mono(self) -> float:
        return self._e.mono()

    def clock_ok(self) -> bool:
        """Is the time of day right? This Pi has no clock of its own: after a start it goes on with the time
        at which it was switched off, until the network has set it. Before that nothing that comes from the
        card has an age."""
        return self._e.clock_ok()

    @property
    def said(self) -> Optional[protocol.Line]:
        """In ``frame``: this line, parsed, if it is one of the addition's."""
        return self._e.said

    @property
    def ear(self) -> str:
        """In ``frame``: whose line it is, "2.4" (the board) or "5" (the stick)."""
        return self._e.ear

    def ears(self) -> Dict[str, Ear]:
        """Both ears, by band: does it listen, on which channel, since when, and if not, why."""
        return self._e.ears()

    # who and where
    @property
    def settings(self) -> settings.Settings:
        return self._e.settings

    def known(self) -> known_.Known:
        return self._e.known

    def home(self) -> known_.Home:
        return self._e.home

    def view_of(self, key: str) -> dict:
        """What another part showed last ({} when there is none)."""
        return self._e.views.get(key, {})

    def diary(self) -> history.DiaryWriter:
        return self._e.diary

    @property
    def presence(self) -> Presence:
        """Who can be heard now, by the lists of the ears whose lines this part gets."""
        both = self._e.presence
        return both if len(self._bands) > 1 else both.ears[self._bands[0]]

    def carried(self) -> bool:
        """Does somebody walk around with the box (Reach test, Find it), or did until ten
        minutes ago? Then a weak router and lost devices mean nothing, and nothing that is
        "usual" may be learned."""
        return self._e.carried

    def scanning(self) -> bool:
        """Does a scan of Sentinel run now?"""
        return self._e.scan is not None

    def tap(self, tap: Callable[[dict], None]) -> None:
        """Every line of the board as it comes, at once and on the thread that reads it."""
        add = getattr(self._e.bridge, "add_tap", None)
        if add is not None:                            # without a board there is nothing to hear
            add(tap)

    def may_ask(self, ip: str) -> Tuple[bool, str]:
        """May this address get a gentle ping now? (True, "") or (False, why). Only devices
        in the scope, or without one in the own network, and only over the Wi-Fi."""
        return self._e.may_ask(ip)

    def ping(self, key: str, ip: str, rate: int = 1) -> Tuple[bool, str]:
        """Have this device answer ``rate`` small pings a second, so that it can be heard; ""
        ends it. (True, "") or (False, why). The engine ends them when a scan begins or the
        connection is lost: say it again every few seconds while you need them."""
        return self._e.ping(key, ip, rate)

    def pinging(self, key: str) -> str:
        """Who is being asked for this part now, "" for nobody."""
        return self._e.pinger.target(key)

    def watched(self, key: str) -> bool:
        """Has somebody opened this part right now?"""
        return self._e.watched(key)

    def need_addition(self, key: str, needed: bool) -> None:
        """Keep the addition switched on for this part, or not any longer. It is on anyway
        while the setting "guard" is."""
        self._e.need(key, needed)

    def track(self, key: str, mac: str) -> bool:
        """Have the board follow this address (``guard_track`` lines); "" ends it. False while
        another part uses it. The engine asks again after a restart of the board."""
        return self._e.track(key, mac)

    def quick(self, key: str, wanted: bool) -> None:
        """Have the addition count ten times a second (``guard_live`` lines) for this part, or
        not any longer. Only while it is on, and not beside a scan."""
        self._e.want_quick(key, wanted)

    def look_at_link(self, done: Callable[[link.Reading], None]) -> bool:
        """A fresh reading of the Pi's own Wi-Fi connection: ``done(reading)`` a moment
        later. False while the last one is still on its way."""
        return self._e.look_at_link(done)

    def prove(self) -> None:
        """Have the stick for 5 GHz hand over the messages of the last seconds (a ``Proof`` line).
        It does so by itself when somebody sends many disconnect messages."""
        self._e.far.prove()

    def try_again(self) -> None:
        """A person wants the addition on now, although it has just said that it cannot."""
        self._e.forgive()

    def wake_board(self) -> None:
        """The board has fallen, and the addition refuses waves for a while. Say it again as long
        as that is so: the engine ends it over the cable."""
        self._e.wake_board()

    # memory
    def load(self, name: str, default: Any = None) -> Any:
        return files.read_json(files.folder(self.config) / f"{_name(name)}.json", default)

    def store(self, name: str, value: Any) -> bool:
        """Keep a small file through a power cut. Every few minutes at most, or when
        something happened: it goes to the SD card. False when that was not possible; what
        could not be read there is put aside, never written over (``files.keep``)."""
        try:
            files.keep(files.folder(self.config) / f"{_name(name)}.json", value)
            return True
        except OSError as e:
            self._e.complain(f"{name} could not be saved: {e}")
            return False

    def event(self, part: str, kind: str, level: str, title: str, detail: str = "",
              **data: Any) -> dict:
        return self._e.event(part, kind, level, title, detail, data)

    # work
    def job(self, name: str, work: Callable[[], Any],
            done: Callable[[Any, Optional[Exception]], None]) -> bool:
        """Run ``work()`` on a thread, then ``done(result, None)`` or ``done(None, error)`` on
        the engine's. False while a job of this name still runs. A long one asks
        :meth:`stopping` at least once a second."""
        return self._e.job(name, work, done)

    def stopping(self) -> bool:
        """Must a job come to an end now? The engine ends, a scan has begun, or somebody else
        needs the adapter that the job has borrowed: the Pi's own hotspot, for example."""
        return self._e.ended.is_set() or self._e.scan is not None or self._e.wanted_back

    def sweep(self, passes: int, done: Callable[[Optional[dict], str], None],
              who: str = "") -> bool:
        """Have the two nRF24 radios listen to the whole band ``passes`` times, then
        ``done(frame, "")`` or ``done(None, why)``. False when they are not free now: ask again
        at the next tick, whoever was refused comes first. Every part sees every result in
        ``frame`` as well (``scan_result``), so look there before you ask for one. Single
        passes (``passes`` 1) are only for who asked; the others get ten of them as one sweep
        (``core.radio.singles``)."""
        return self._e.sweep(passes, done, who)

    def adapter(self, key: str, work: Callable[[str], Any],
                done: Callable[[Any, Optional[Exception]], None],
                channel: Optional[int] = None) -> bool:
        """Borrow a free USB Wi-Fi adapter as an ear: ``work(interface)`` on a thread, with the
        interface in monitor mode (and on ``channel``), then ``done``. Claiming it, switching
        it and putting it back is done here. ``done(None, NoAdapter)`` when none is free. False while a scan
        runs or this part still has one."""
        return self._e.adapter(key, work, done, channel)


def _name(name: str) -> str:
    if not re.fullmatch(r"[a-z0-9_-]{1,40}(/[a-z0-9_-]{1,60})?", name):
        raise ValueError(f"not a name for a file: {name!r}")
    return name


class Engine:
    """``bridge``: has ``send_guard(line) -> bool``, ``ask(command, done) -> bool`` and
    ``port_state() -> (open, why)``, as ``dashboard.esp_bridge.EspBridge``. One that has
    ``want_fast(wanted, starts)`` too can make the cable faster."""

    def __init__(self, config, bridge=None, *, clock: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic,
                 parts: Optional[Sequence[Type[Part]]] = None,
                 threads: bool = True) -> None:
        """``threads=False``: jobs run at once, on the caller's thread (for tests)."""
        self.config, self.bridge = config, bridge
        self.now, self.mono, self._threads = clock, mono, threads
        self.ended = threading.Event()
        self.said: Optional[protocol.Line] = None      # the line that is being handed out ...
        self.ear = "2.4"                               # ... and whose it is
        self.board = Board(self)
        self.settings = settings.load(config)
        self.known, self.home = known_.Known(), known_.Home()
        self.scan: Optional[dict] = None
        self.diary = history.DiaryWriter(config)
        self.diary_far = history.DiaryWriter(config, FAR)
        self.presence = Both()
        self.pinger = Pinger()
        self.carried = self.wanted_back = False
        self.wanted: frozenset = frozenset()           # parts whose adapter somebody asks for
        self._carried_until = 0.0
        self._track: Tuple[str, str] = ("", "")        # who follows which address
        self._commands: Deque[str] = deque(maxlen=16)  # for the addition, one after the other
        self._answer_by = 0.0                          # ... the next one when it has answered
        self._own_sent: Tuple[str, ...] = ()           # access points it was told are ours
        self.on_event: List[Callable[[dict], None]] = []     # told of every event
        self.parts: Dict[str, Part] = {}
        for cls in (discover() if parts is None else parts):
            try:
                self.parts[cls.key] = cls(Box(self, cls.ears))
            except Exception:  # noqa: BLE001 - one broken part must not cost the others
                log.exception("the radio feature %s cannot be made", cls.key)
        self.views: Dict[str, dict] = {}
        self.pulses: Dict[str, dict] = {}
        self.turn = 0                                  # grows whenever live.json changes ...
        self.beat = 0                                  # ... and when pulse.json does
        self.quick = False                             # do pictures move in the pulses now?
        self._live_raw = b""
        self._waiting: Deque[Tuple[float, dict]] = deque(maxlen=WAITING_MAX)
        self._from_far: Deque[Tuple[float, protocol.Line]] = deque(maxlen=FAR_MAX)
        self._news = threading.Event()                 # something has come that cannot wait
        self._restarts = 0                             # of the board, as far as _switch knows
        self._quick: set = set()                       # the parts that want quick lines
        self._singles = Singles()
        self._single: Optional[dict] = None            # the last answer that is one pass
        self._asked: "queue.SimpleQueue[tuple]" = queue.SimpleQueue()
        self._to_do: "queue.SimpleQueue[tuple]" = queue.SimpleQueue()      # see tell
        self._finished: "queue.SimpleQueue[tuple]" = queue.SimpleQueue()
        self._jobs: Dict[str, bool] = {}
        self._lent: List[threading.Thread] = []        # jobs with a borrowed adapter
        self._failing: Dict[str, float] = {}           # part -> when it is tried again
        self._looks: Dict[str, float] = {}             # part -> until when it is watched
        self._due = {"publish": 0.0, "ask": 0.0, "beat": 0.0, "facts": 0.0, "slow": 0.0, "forget": 0.0,
                     "switch": 0.0, "scan": 0.0, "track": 0.0, "pulse": 0.0, "keep": 0.0,
                     "quick": 0.0, "temp": 0.0, "reset": 0.0, "blocks": 0.0}
        self._settings_mark: Optional[int] = -1
        self._complained: Dict[str, float] = {}
        self._needs: set = set()                       # the parts that need the addition
        self._switched: Optional[float] = None         # when it was last told to go on
        self._soon = 0                                 # restarts that followed at once
        self._ours = False                             # the next one is our own reset
        self._eager = 0.0                              # until then "on" is said again and again
        self._silent = self._turned = 0.0              # so long nothing has come; the last turn
        self._vain = 0                                 # uses of the reset line that did not help
        self.lost_asks = 0                                 # while the addition is lost
        self._dropped: Optional[int] = None            # frames lost when it was switched on
        self._allowed: List[str] = []                  # networks that may get a ping
        self._may: Tuple[Optional[list], Optional[HostFilter]] = (None, None)      # for them
        self._sweeping = ""                            # who has the nRF24 radios now ...
        self._swept = ""                               # ... had them last ...
        self._refused: Dict[str, float] = {}           # ... and was refused, when
        self._quiet_line = 0.0                         # until then the board sends proofs
        self._offset: Optional[float] = None           # the time of day against the steady clock
        self.clock_set, self._clock_ok = Path(CLOCK_SET), False                # see clock_ok
        self._made = mono()
        self._told: Dict[str, List[float]] = {}        # part -> when its last events were
        self._folder: Optional[Path] = None
        self.far = FarEar(self)                        # the ear for 5 GHz
        self._thread: Optional[threading.Thread] = None
        self._begun = False

    # ----------------------------------------------------------------------- #
    # from other threads
    # ----------------------------------------------------------------------- #
    def feed(self, frame: dict) -> None:
        """A line of the board, from the thread that reads the port. Never waits. The answer to
        a sweep has come by :meth:`_ask_board` a moment before."""
        if frame is self._single:                      # its ten will come as one
            return
        self._waiting.append((self.now(), frame))
        if frame.get("t") in WAKING:
            self._news.set()

    def feed_ear(self, band: str, line: protocol.Line, at: float) -> None:
        """A line of the other ear, from its own thread; ``at``: the time of day. Never waits."""
        if band != FAR:
            raise ValueError(f"no such ear: {band}")
        self._from_far.append((at, line))
        if isinstance(line, protocol.Live):
            self._news.set()

    def start(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self.ended.clear()
            self._thread = threading.Thread(target=self._loop, name="radio", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """End the thread, and wait a moment for a job that has borrowed the adapter: only it
        can put it back."""
        self.ended.set()
        self._news.set()
        if self._thread is not None:
            self._thread.join(timeout=4)
            self._thread = None
        for t in list(self._lent):
            t.join(timeout=6)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def ask(self, key: str, verb: str, args: Optional[dict] = None, by: str = "",
            timeout: float = 8.0) -> Answer:
        """Ask a part for something and wait for its answer. For the dashboard's own threads;
        other processes use ``core.radio.client.ask``."""
        if not self.running:
            return Answer(False, "The radio features are not running.")
        box: "queue.SimpleQueue[Answer]" = queue.SimpleQueue()
        self._asked.put((key, verb, args or {}, by, self.mono() + timeout, box.put))
        try:
            return box.get(timeout=timeout)
        except queue.Empty:
            return Answer(False, "No answer in time. Try again.")

    def tell(self, key: str, what: str, *args: Any) -> None:
        """Have a part do something at the engine's next turn. For the dashboard itself: nobody waits for it, and
        nobody can ask for it from outside, as with :meth:`ask`."""
        self._to_do.put((key, what, args))

    def watch(self, key: str) -> None:
        """Somebody looks at this part; say it again every few seconds."""
        if key in KEYS:
            self._looks[key] = self.mono() + WATCHED

    def watched(self, key: str) -> bool:
        return self.mono() < self._looks.get(key, 0.0)

    # ----------------------------------------------------------------------- #
    # the thread
    # ----------------------------------------------------------------------- #
    def _loop(self) -> None:
        full = spent = time.monotonic()                # when the next full turn is due; and until
        while not self.ended.is_set():                 # when the quick ones are used up
            news = self._news.wait(max(0.0, full - time.monotonic()))
            began = time.monotonic()
            early = spent - AT_ONCE - began
            if news and early > 0 and began < full:
                self.ended.wait(min(early, full - began))
                began = time.monotonic()
            self._news.clear()
            whole = began >= full or not news
            try:
                (self.step if whole else self.glance)()
            except Exception:  # noqa: BLE001 - the thread must live as long as the dashboard
                log.exception("the radio engine stumbled")
            if whole:
                full = max(began + TICK, time.monotonic() + 0.02)
            else:
                spent = max(spent, began) + GLANCE
        self.close()

    def step(self) -> None:
        """One full turn. Tests call it directly."""
        now, mono = self.now(), self.mono()
        if not self._begun:
            self._begin(now)
        self._take(now, mono)
        self._mind_silence(mono)
        restarts, self._restarts = self._restarts, self.board.restarts
        self._switch(mono, self._restarts > restarts)
        self._follow(mono)
        self._keep_quick(mono)
        self.pinger.turn(mono)
        self._send_next()
        self._look_around(now, mono)
        self._guard(self.far.turn, mono)
        while not self._asked.empty():
            key, verb, args, by, until, answer = self._asked.get()
            if mono <= until:                          # else nobody waits for it any more
                answer(self._answer(key, verb, args, by))
        for _ in range(self._to_do.qsize()):
            key, what, args = self._to_do.get()
            if key in self.parts:
                self._run(self.parts[key], what, *args)
        for p in self.parts.values():
            self._run(p, "tick", now)
        self._publish(now, mono)

    def glance(self) -> None:
        """One quick turn: only what has just come, and only the quick values. All that goes by
        time or counts turns stays with :meth:`step`."""
        if not self._begun:
            return
        now, mono = self.now(), self.mono()
        self._take(now, mono)
        self._publish_pulses(now, mono)

    def _take(self, now: float, mono: float) -> None:
        """Hand out what has arrived: lines of the board, and what jobs have brought."""
        self._see_clock(now, mono)
        if self.bridge is not None:
            was = self.board.open
            self.board.port(*self.bridge.port_state())
            if was and not self.board.open:
                self.presence.forget("2.4")
        for _ in range(len(self._waiting)):
            self._hand_out(*self._waiting.popleft(), mono)
        for _ in range(len(self._from_far)):
            self._hand_out_far(*self._from_far.popleft(), mono)
        for _ in range(self._finished.qsize()):        # what these begin comes at the next turn
            name, done, result, error = self._finished.get()
            self._jobs.pop(name, None)
            self._guard(done, result, error)

    def _hand_out(self, at: float, frame: dict, mono: float) -> None:
        if self.board.of_before(frame):
            return
        self.said = protocol.parse(frame)
        self.board.frame(frame)
        if frame.get("t") == "guard_trace":            # once after a fall: why it falls is not known
            log.warning("radio: where the board fell: %.600s", json.dumps(frame, default=str))
        elif isinstance(self.said, protocol.Blocks) and mono >= self._due["blocks"]:
            self._due["blocks"] = mono + TOLD_EVERY
            log.info("radio: the board %s: %.400s", "gave back blocks that would have brought it down"
                     if self.said.short else "met blocks of an odd length", json.dumps(frame, default=str))
        if isinstance(self.said, protocol.Roster):
            self._guard(self.presence.feed, self.said, mono)
        elif isinstance(self.said, protocol.Proof) and self.said.part == self.said.of - 1:
            self._quiet_line = 0.0                     # that was all of it: the line is free
        self._guard(self.diary.frame, frame, at)
        for p in self.parts.values():
            if "2.4" in p.ears:
                self._run(p, "frame", frame, at)
        self.said = None

    def _hand_out_far(self, at: float, line: protocol.Line, mono: float) -> None:
        """The same for a line of the ear for 5 GHz, but only for the parts that can tell."""
        self.said, self.ear = line, FAR
        self._guard(self.far.heard, line, mono)
        if isinstance(line, protocol.Roster):
            self._guard(self.presence.feed, line, mono, FAR)
        elif isinstance(line, protocol.Count):
            self._guard(self.diary_far.frame, {"t": "heartbeat", "channel": line.channel,
                                               "frames_seen": self.far.frames}, at)
        for p in self.parts.values():
            if FAR in p.ears:
                self._run(p, "frame", {"t": "far"}, at)
        self.said, self.ear = None, "2.4"

    def ears(self) -> Dict[str, Ear]:
        board = self.board
        on = board.talking and board.addition is not None and board.addition.on
        since = None if board.since is None or not board.talking else round(
            self.now() - (self.mono() - board.since), 1)
        return {"2.4": Ear("2.4", on, board.channel, "", since, (), "" if on else
                           board.why or board.fault, "on" if on else "none", board.restarts),
                FAR: self.far.ear()}

    def close(self) -> None:
        self.pinger.end()
        self._want_fast(False)                         # nobody would say it any more
        self._guard(self.far.close)
        if self._begun:                                # else there is nothing to write yet, and
            for p in self.parts.values():              # what was written before must stay
                self._run(p, "stop")
            self._guard(self.diary.save)
            self._guard(self.diary_far.save)
        if self._folder:
            files.unlink(self._folder / "live.json")
            files.unlink(self._folder / "pulse.json")
        self._begun = False

    def _begin(self, now: float) -> None:
        self._begun = True
        self._begin_folder()
        try:
            if self._folder is None:
                raise OSError("no folder")
            for name in ("requests", "results"):       # left over from before
                for entry in os.scandir(self._folder / name):
                    files.unlink(Path(entry.path))
        except OSError:
            pass
        files.unlink(files.folder(self.config) / "fault.json")     # of versions that gave up for good
        for p in self.parts.values():
            self._run(p, "start")

    # --- keeping a fault where it is -----------------------------------------
    def _run(self, p: Part, what: str, *args: Any) -> Any:
        failing = self._failing.get(p.key)
        if failing is not None:
            if self.mono() < failing and what != "stop":
                return None
            del self._failing[p.key]
        try:
            return getattr(p, what)(*args)
        except Exception:  # noqa: BLE001
            log.exception("the radio feature %s failed in %s; it is tried again in a minute",
                          p.key, what)
            self._failing[p.key] = self.mono() + RETRY
            self._guard(p.calm)
            self.pinger.end(p.key)
            if self._track[0] == p.key:
                self.track(p.key, "")
            return None

    def _guard(self, fn: Callable, *args: Any) -> Any:
        try:
            return fn(*args)
        except OSError as e:
            self.complain(str(e))
        except Exception:  # noqa: BLE001
            log.exception("the radio engine: %s failed", getattr(fn, "__qualname__", fn))
        return None

    def complain(self, words: str) -> None:
        """Into the log, but the same thing only once an hour: this runs all day."""
        if self.mono() - self._complained.get(words, -1e9) > 3600:
            if len(self._complained) > 100:
                self._complained.clear()
            self._complained[words] = self.mono()
            log.warning("radio: %s", words)

    # --- what is going on around ----------------------------------------------
    def _see_clock(self, now: float, mono: float) -> None:
        offset, before = now - mono, self._offset
        self._offset = offset
        if before is not None and abs(offset - before) > _CLOCK_STEP:
            log.info("radio: the clock was set by %+.0f s", offset - before)
            self._clock_ok = True
            self.diary.clock_moved()
            self.diary_far.clock_moved()
            for p in self.parts.values():
                self._run(p, "clock_moved", offset - before)

    def clock_ok(self) -> bool:
        """systemd says so, somebody has set it just now, or nobody has for ten minutes."""
        self._clock_ok = self._clock_ok or self.mono() - self._made >= CLOCK_WAITS or self.clock_set.exists()
        return self._clock_ok

    def need(self, key: str, needed: bool) -> None:
        (self._needs.add if needed else self._needs.discard)(key)
        if needed:
            self._due["switch"] = 0.0

    def forgive(self) -> None:
        self.board.fault, self._soon = "", 0
        self._due["switch"] = 0.0

    def _mind_silence(self, mono: float) -> None:
        """A board that measures waves and falls silent has fallen: it would hang until its watchdog
        ends that, and refuse waves afterwards. Nobody waits for it. Only silence of the board counts,
        not a line that the cable garbles while it changes its speed, nor a Pi that was too busy to
        read (``EspBridge.silent_for``)."""
        passed, self._turned = min(HUNG, mono - self._turned), mono
        silent_for = getattr(self.bridge, "silent_for", None)
        quiet = self._guard(silent_for) if silent_for is not None and self.board.lively else None
        self._silent = min(self._silent + passed, quiet) if quiet else 0.0
        if self._silent >= SILENT and self.wake_board():
            self._silent = 0.0

    def wake_board(self) -> bool:
        """Press the board's reset over the cable, which it takes for a power cut: after a fall it
        measures waves again at once. Not while its two small radios work for somebody, and not again
        and again when it does not help."""
        mono, reset = self.mono(), getattr(self.bridge, "reset_board", None)
        if reset is None or mono < self._due["reset"] or self.scan is not None \
                or self.board.resting is False:
            return False
        self._due["reset"] = mono + AGAIN_IN[min(self._vain, len(AGAIN_IN) - 1)]
        self._vain += 1                                # until it measures waves again
        if not self._guard(reset):
            return False
        self._ours = True
        self._waiting.clear()
        self._commands.clear()
        self._answer_by = 0.0
        self.board.pressed()
        log.info("radio: the board was started again over the cable, so that it goes on at once")
        return True

    def _switch(self, mono: float, restarted: bool) -> None:
        """Have the addition on when somebody needs it, and only then."""
        board, ago = self.board, mono - (self._switched or 0.0)
        if self._dropped is None:                      # what it had lost before is not our doing
            self._dropped = board.dropped
        if self._switched is not None:
            if restarted and board.cut_off:
                self._ours = True                      # somebody watches: as quick as after our reset
            elif restarted and not self._ours:
                self._soon = self._soon + 1 if ago < SOON else 0
                self._due["switch"] = mono + min(WAIT_MOST, SETTLES * max(1, self._soon))
                self._switched = None
            elif ago <= DROPS_WITHIN and None not in (board.dropped, self._dropped) \
                    and board.dropped - self._dropped > DROPS:
                self._dropped = board.dropped
                self.complain("the board loses frames while the radio addition is on")
        if self._ours:                                 # what is said from now on it hears as soon as
            self._ours, self._switched = False, None   # its own program has begun
            self._due["switch"], self._eager = mono, mono + EAGER
        if board.lively:
            self._vain, self._due["reset"] = 0, 0.0    # the last reset has helped
        if board.fault and mono >= self._due["switch"]:
            board.fault = ""                           # the next try
        said = board.addition
        wanted = (self.settings.guard or bool(self._needs)) and not board.fault
        if said is None:
            if self.lost_asks and wanted and board.talking and not board.other_version \
                    and self.bridge is not None \
                    and mono >= max(self._due["ask"], (board.since or 0.0) + SETTLES):
                self.lost_asks, self._due["ask"] = self.lost_asks - 1, mono + SETTLES
                self._guard(self.bridge.send_guard, protocol.command("status"))
            return
        self.lost_asks = ASKS
        if said.trial:
            return
        if said.on == wanted:
            if wanted:
                self._name_own()
                if mono >= self._due["keep"]:
                    self._due["keep"] = mono + KEEP_ON
                    self.send(protocol.command("status"))
            return
        if wanted and self._switched is not None:      # it has just refused, and says why
            if said.why == "memory":
                self._switched, self._due["switch"] = None, mono + NO_ROOM
                board.fault = ("The board has too little free memory for the radio addition now. "
                               "The box tries again every minute.")
                log.warning("radio: %s", board.fault)
                return
            if said.why == "crashed":
                self.wake_board()
                self._due["switch"] = max(self._due["switch"], self._switched + NO_ROOM)
        if mono < self._due["switch"]:
            return
        self._due["switch"] = mono + (HURRY if mono < self._eager else SWITCH_EVERY)
        self._due["track"], self._own_sent = 0.0, ()
        self._due["keep"] = mono + KEEP_ON
        self.send(protocol.command("on" if wanted else "off"))
        if wanted:
            self._switched, self._dropped = mono, board.dropped

    def want_quick(self, key: str, wanted: bool) -> None:
        if wanted and key not in self._quick:
            self._due["quick"] = 0.0
        (self._quick.add if wanted else self._quick.discard)(key)

    def quick_on(self, band: str) -> bool:
        """Does a part that hears this band want quick lines?"""
        return any(band in self.parts[k].ears for k in self._quick if k in self.parts)

    def _keep_quick(self, mono: float) -> None:
        """The quick lines go on while a part wants them. And while the addition is off it
        says nothing but its status: that is how the temperature stays known."""
        said = self.board.addition
        self._want_fast(bool(self._quick) and self.scan is None and self.board.talking
                        and said is not None and said.on and not said.trial)
        if said is None or said.trial or not self.board.talking:
            self._due["quick"] = 0.0
        elif said.on:
            if self._quick and self.scan is None and mono >= self._due["quick"]:
                self._due["quick"] = mono + QUICK_EVERY
                self.send(protocol.command("quick"))
        elif self.board.temp_at is not None and mono >= max(
                self._due["temp"], self.board.temp_at + TEMP_EVERY):
            self._due["temp"] = mono + TEMP_EVERY
            self.send(protocol.command("status"))

    def _want_fast(self, wanted: bool) -> None:
        """The cable is the brake of every picture that moves. The bridge does the rest."""
        say = getattr(self.bridge, "want_fast", None)
        if say is not None:
            self._guard(say, wanted, self.board.restarts)

    def _name_own(self) -> None:
        """Tell the addition which access points are ours: they never lose their place in its
        tables, not in a crowd and not in a flood of invented addresses. Those on 5 GHz never
        get into them, so they take no place in the list either."""
        points = [p for p in self.home.points.values() if p.channel in (None, self.board.channel)]
        points.sort(key=lambda p: (not p.linked, self.home.tie(p.bssid) != "own", p.bssid))
        own = tuple(p.bssid for p in points[:OWN_MAX])
        if own != self._own_sent:
            self._own_sent = own
            for bssid in own:
                self.send(protocol.command("own", bssid))

    def _look_around(self, now: float, mono: float) -> None:
        self._take_requests(now)
        if mono >= self._due["scan"]:
            self._due["scan"] = mono + 0.5
            self.scan = self._guard(self._running_scan)
            if self.scan is not None or not self.home.link:
                self.pinger.end()
            self.wanted = (any(t.is_alive() for t in self._lent) and self._guard(
                adapter.wanted, self.config)) or frozenset()
            self.wanted_back = bool(self.wanted - {FAR_KEY})
        if mono >= self._due["slow"]:
            self._due["slow"] = mono + 2.0
            self._read_settings()
            self._see_watchers()
            self._guard(self.diary.turn, now)
            if self.far.listening:                     # else a row each ten minutes says nothing
                self._guard(self.diary_far.turn, now)
        if mono >= self._due["facts"] and self.job("facts", self._facts, self._have_facts):
            self._due["facts"] = mono + FACTS_EVERY
        if mono >= self._due["forget"]:
            if self._due["forget"]:
                self.job("forget", lambda: history.forget_before(
                    self.config, now - self.settings.keep_days * 86400), lambda r, e: None)
            self._due["forget"] = mono + 6 * 3600

    def _running_scan(self) -> Optional[dict]:
        return active_run(self.config)

    def _read_settings(self) -> None:
        try:
            mark = os.stat(settings.path(self.config)).st_mtime_ns
        except OSError:
            mark = None
        if mark != self._settings_mark:
            self._settings_mark, self.settings = mark, settings.load(self.config)

    def _facts(self) -> tuple:
        book = known_.known(self.config)
        here = known_.home(self.config, book, now=self.now())
        known_.remember(self.config, here, self.now())
        scope = getattr(self.config, "scope", None)
        allowed = parse_scope(scope) if scope else this_network(self.config)
        may = HostFilter(allowed)
        may("192.0.2.1")                               # reads the Pi's own addresses, which takes
        self._allowed, self._may = allowed, (allowed, may)             # programs: here, not later
        return book, here

    def _have_facts(self, result: Any, error: Optional[Exception]) -> None:
        if result:
            self.known, self.home = result
            self.diary.own_channels = frozenset(self.home.channels("2.4"))
            self.diary_far.own_channels = frozenset(self.home.channels(FAR))
        elif error:
            self.complain(f"the address book cannot be read: {type(error).__name__}: {error}")

    def track(self, key: str, mac: str) -> bool:
        owner, now = self._track
        if owner and owner != key:
            return False
        if mac and not protocol.address(mac):
            raise ValueError("not an address")
        self._track = (key, protocol.address(mac)) if mac else ("", "")
        if mac or now:
            self._due["track"] = 0.0
        return True

    def _follow(self, mono: float) -> None:
        """Keep the board on the address that a part follows, also after its restart."""
        said, mac = self.board.addition, self._track[1]
        if said is None or not said.on or said.track == mac or mono < self._due["track"]:
            return
        self._due["track"] = mono + 2.0
        self.send(protocol.command("track", mac or "off"))

    def look_at_link(self, done: Callable[[link.Reading], None]) -> bool:
        return self.job("link", lambda: self._read_link(self.home.link),
                        lambda r, e: done(r or link.Reading(False)))

    @staticmethod
    def _read_link(now: Optional[known_.Link]) -> link.Reading:
        return link.read(now)

    # --- requests from other processes ------------------------------------------
    def _take_requests(self, now: float) -> None:
        if self._folder is None:
            return
        try:
            names = sorted(e.name for e in os.scandir(self._folder / "requests")
                           if _REQUEST.fullmatch(e.name))[:20]
        except OSError:
            self._folder = None                        # somebody has cleared the memory
            self._begin_folder()
            return
        for name in names:
            path = self._folder / "requests" / name
            r = files.read_json(path, limit=20_000)
            if not files.unlink(path) or not isinstance(r, dict) \
                    or files.number(r.get("until"), 0.0) < now:
                continue                               # withdrawn meanwhile, or too late
            a = self._answer(r.get("key"), r.get("verb"), r.get("args"), str(r.get("by"))[:80])
            self._guard(files.write_json, self._folder / "results" / name,
                        {"ok": a.ok, "words": a.words, "data": a.data})

    def _begin_folder(self) -> None:
        try:
            self._folder = files.make_live(self.config, "requests", "results")
        except OSError as e:
            self.complain(f"the folder in memory cannot be used: {e}")

    def _see_watchers(self) -> None:
        """The panel and the command line say that they look by touching a file."""
        if self._folder is None:
            return
        for key in self.parts:
            try:
                ago = self.now() - os.stat(self._folder / f"watch-{key}").st_mtime
            except OSError:
                continue
            if -5.0 < ago < WATCHED:
                self._looks[key] = max(self._looks.get(key, 0.0), self.mono() + WATCHED - ago)

    def _answer(self, key: Any, verb: Any, args: Any, by: str) -> Answer:
        p = self.parts.get(key) if isinstance(key, str) else None
        if p is None or not isinstance(verb, str) or not _VERB.fullmatch(verb):
            return Answer(False, "There is no such radio feature.")
        self.watch(p.key)                              # whoever asks also wants to see it
        if self.mono() < self._failing.get(p.key, 0.0):
            return Answer(False, "Something went wrong here. Try again in a minute.")
        try:
            a = p.act(verb, args if isinstance(args, dict) else {}, by)
        except Exception:  # noqa: BLE001 - one odd request must not make the part deaf
            log.exception("the radio feature %s could not answer %r", p.key, verb)
            a = None
        self._due["publish"] = 0.0                     # show the change at once
        return a if isinstance(a, Answer) else Answer(False, "That did not work.")

    # --- showing ------------------------------------------------------------------
    def _publish(self, now: float, mono: float) -> None:
        if mono >= self._due["publish"]:
            self._due["publish"] = mono + PUBLISH
            for p in self.parts.values():
                view = self._run(p, "view", now)
                self.views[p.key] = complete(view if view is not None else {
                    "state": "error", "why": "Something went wrong here. It is tried again "
                                             "in a minute."}, now)
            if self.views.get("reach", {}).get("running") or self.views.get("find", {}).get(
                    "active"):
                self._carried_until = mono + CARRIED
            self.carried = mono < self._carried_until
            if self.carried:
                self.diary.note(now, carried=True)
            live = self.live()
            raw = files.dumps({**live, "at": 0, "slot": 0, "board": {
                k: v for k, v in live["board"].items() if k not in PASSING_BY}, "parts": {
                k: {f: x for f, x in v.items() if f != "at"} for k, v in self.views.items()}})
            if raw != self._live_raw or mono >= self._due["beat"]:
                changed, self._live_raw = raw != self._live_raw, raw
                self._due["beat"] = mono + BEAT
                self.turn += changed
                if self._folder:
                    self._guard(files.write_json, self._folder / "live.json", live)
        self._publish_pulses(now, mono)

    def _publish_pulses(self, now: float, mono: float) -> None:
        pulses = {}
        for p in self.parts.values():
            pulse = self._run(p, "pulse", now) if self.watched(p.key) else None
            if isinstance(pulse, dict):
                pulses[p.key] = pulse
        if pulses != self.pulses or (pulses and mono >= self._due["pulse"]):
            self._due["pulse"] = mono + PUBLISH        # also unchanged: it is still true
            self.pulses, self.quick = pulses, any(
                is_flow(v) for pulse in pulses.values() for v in pulse.values())
            self.beat += 1
            if self._folder:
                self._guard(files.write_json, self._folder / "pulse.json",
                            {"at": now, "mono": mono, "parts": pulses})

    def live(self) -> dict:
        """Everything that is shown, as in ``live.json``."""
        return {"v": 1, "at": round(self.now(), 2), "pid": os.getpid(), "boot": boot_id(),
                "board": self.board.view(), "slot": self.diary.now(), "parts": self.views,
                "far": self.far.ear(gaps=False).short(),
                "carried": self.carried,
                "titles": {p.key: p.title for p in self.parts.values()}}

    # --- what the parts may use ---------------------------------------------------
    def send(self, line: str) -> None:
        """One command at a time, the next when the board has answered: its buffer is small,
        and what a person types must not be pushed out of it."""
        if line not in self._commands:
            self._commands.append(line)
        self._send_next()

    def answered(self) -> None:
        self._answer_by = 0.0

    def _send_next(self) -> None:
        mono = self.mono()
        if not self._commands or mono < self._answer_by:
            return
        if self.board.addition is None or self.bridge is None:
            self._commands.clear()                     # it was for another connection
            return
        line = self._commands.popleft()
        self._answer_by = mono + (HURRY if mono < self._eager else ANSWER_IN)
        if line == protocol.command("proof"):
            self._quiet_line = mono + 1.5              # no sweep beside it: 11 KB a second
        self._guard(self.bridge.send_guard, line)

    def ping(self, key: str, ip: str, rate: int) -> Tuple[bool, str]:
        if not ip:
            self.pinger.end(key)
            return True, ""
        ok, why = self.may_ask(ip)
        if ok:
            why = self.pinger.begin(key, ip, rate)
            ok = not why
        if not ok:
            self.pinger.end(key)
        return ok, why

    def may_ask(self, ip: str) -> Tuple[bool, str]:
        if not self.home.link or not self.home.link.uplink:
            return False, "The Pi is not connected over Wi-Fi."
        if self.scan is not None:
            return False, "A scan is running."
        if self._may[0] is not self._allowed:
            self._may = (self._allowed, HostFilter(self._allowed))
        if not self._may[1](str(ip or "")):
            return False, "This address is outside of the network that may be checked."
        return True, ""

    def event(self, part: str, kind: str, level: str, title: str, detail: str,
              data: dict) -> dict:
        mono = self.mono()
        recent = [t for t in self._told.get(part, ()) if mono - t < 3600]
        self._told[part] = recent + [mono]
        record = {"at": self.now(), "part": part, "kind": kind, "level": level,
                  "title": title, "detail": detail, "data": data}
        if len(recent) > EVENTS_HOUR:                  # every one is written to the card
            return record
        if len(recent) == EVENTS_HOUR:
            kind, level, title, detail, data = "more", "note", "More of the same", \
                "There were more events like the last ones than can be listed.", {}
        stored = self._guard(history.add_event, self.config, self.now(), part, kind, level,
                             title, detail, data) or record
        for tell in self.on_event:
            self._guard(tell, stored)
        return stored

    def job(self, name: str, work: Callable[[], Any], done: Callable) -> bool:
        if name in self._jobs or len(self._jobs) >= JOBS_MAX:
            return False
        self._jobs[name] = True

        def run() -> None:
            result, error = None, None
            try:
                result = work()
            except Exception as e:  # noqa: BLE001 - the part hears of it in done()
                error = e
            self._finished.put((name, done, result, error))
        if self._threads:
            t = threading.Thread(target=run, name=f"radio-{name}", daemon=True)
            self._lent = [x for x in self._lent if x.is_alive()] + (
                [t] if name.startswith("adapter ") else [])
            t.start()
        else:
            run()
        return True

    def sweep(self, passes: int, done: Callable[[Optional[dict], str], None],
              who: str) -> bool:
        mono = self.mono()
        waiting = [w for w, t in self._refused.items() if w != who and mono - t < 1.0]
        if self._sweeping or mono < self._quiet_line or (who == self._swept and waiting):
            self._refused[who] = mono
            return False
        if self.scan is not None or not self.board.talking or self.board.resting is False \
                or not getattr(self.config, "esp_active_sweep", True):
            return False
        passes = max(esp_link.SWEEP_MIN, min(PASSES_MAX, int(passes)))
        questions = [f"scan {passes}"]
        if self.board.resting is None:                 # nobody has asked it yet; and once
            questions = ["status", "status", *questions]     # in a while it does not catch it
        self._refused.pop(who, None)
        self._sweeping = who or "somebody"

        def end(frame: Optional[dict], words: str) -> None:
            self._sweeping, self._swept = "", who
            self._guard(done, frame, words)            # first: it may ask for the next at once
            at = self.mono()
            total = self._singles.add(frame, at) if frame and passes == 1 else None
            if total:
                self._hand_out(self.now(), total, at)

        def next_question(said: Optional[tuple] = None) -> Optional[bool]:
            """On the engine's thread: judge the answer to the last one, ask the next."""
            if said is not None:
                ok, words, frame = said
                if questions[0].startswith("scan"):
                    return end(frame if ok else None, "" if ok else words)
                questions.pop(0)
                if ok:
                    if self.board.resting is not True:
                        return end(None, "the radios are in use")
                    questions[:] = questions[-1:]
                elif questions[0] != "status":
                    return end(None, words)
            if not self._ask_board(questions[0], next_question):
                if said is None:                       # refused at once: done() is not called
                    self._sweeping = ""
                    return False
                end(None, "the board is busy with another question")
            return True
        return bool(next_question())

    def _ask_board(self, command: str, then: Callable[[tuple], None]) -> bool:
        """``then((ok, words, frame))`` follows at a later turn of the engine."""
        def came(ok: bool, words: str, frame: Optional[dict]) -> None:
            if command == "scan 1":
                self._single = frame
            self._finished.put(("", lambda said, _error: then(said), (ok, words, frame), None))
            self._news.set()
        return bool(self.bridge is not None and self._guard(self.bridge.ask, command, came))

    def adapter(self, key: str, work: Callable[[str], Any], done: Callable,
                channel: Optional[int] = None) -> bool:
        if self.scan is not None:
            return False
        return self.job(f"adapter {key}", lambda: self._borrow(key, work, channel), done)

    def _borrow(self, key: str, work: Callable[[str], Any], channel: Optional[int]) -> Any:
        part = self.parts.get(key.partition("-")[0])   # "air-5": a second one for the same part
        title = part.title if part else "Radio"
        try:
            return adapter.borrow(self.config, key, title, work, channel)
        except NoAdapter:
            if not self.far.give(key, title, channel):
                raise
        try:                                           # a person or a recording goes first
            return adapter.borrow(self.config, key, title, work, channel)
        finally:
            self.far.back(key)


def is_flow(value: Any) -> bool:
    """A value in a pulse that moves on: ``{"n": number of the newest slot, "ms": length of a slot,
    "rows": [the newest first]}``. Rows are only ever added at the front."""
    return isinstance(value, dict) and type(value.get("n")) is int \
        and isinstance(value.get("rows"), list)


__all__ = ["Board", "Box", "Engine", "NoAdapter", "is_flow"]
