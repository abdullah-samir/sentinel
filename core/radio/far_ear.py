# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The standing ear for 5 GHz: a USB stick that listens day and night on the own channel there,
as the sensor board does on 2.4 GHz.

Nobody has to switch it on. When an adapter is there that can listen on 5 GHz and that nobody
needs, it is borrowed (``adapter.py``), put on the channel of the own network, and what it hears
goes to the engine as lines (``far_lines.py``, ``Engine.feed_ear``). It only receives.

There may be only one such stick, and others want it too. A scan, a hotspot or a person who looks
for a device gets it at once, and the ear goes on when they are done; a scan that does not want
the stick does not disturb it. It may be pulled out at any time, and put in again, also into
another socket.

A router chooses its channel itself and has to leave some of them when it hears a radar. When it
says where it goes, the ear goes along. When it only falls silent, the ear looks for it on all
channels, only by listening, and stands where it is again. A router that has moved to a channel
shared with radar must stay silent there for a minute or longer, so that long it is not missed.

Two halves: :class:`Stay` works on the thread that reads the stick, :class:`FarEar` decides on
the engine's thread. They tell each other things by simple values.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, NamedTuple, Optional, Sequence, Tuple

from core import adapters, bands, ear
from core.airsearch import Found
from core.radio import adapter, files, known, protocol
from core.radio.adapter import NoAdapter
from core.radio.far_lines import Lines, raw_macs, words_of
from core.radio.guard_rules import LEARN_S, Listening, epoch, heard, join
from core.state import LOAN_WAIT, boot_id

log = logging.getLogger("sentinel.radio")

BAND, KEY, TITLE = "5", adapter.STANDING, "Ear for 5 GHz"
ANY = 36                                   # every adapter for 5 GHz hears this channel
LOOK_S, SETTLE_S = 2.0, 2.0                # between two looks at what is plugged in; after a change
IDLE_S = 60.0                              # somebody has the stick, or the box has no connection
NONE_S = 600.0                             # there is no stick: a change is seen without asking
RETRY_S = (5.0, 15.0, 60.0, 300.0)         # after an error
NOWHERE_S = (60.0, 300.0, 900.0)           # the own network was nowhere on 5 GHz
AFTER_S, BACK_S = 5.0, 900.0               # after a scan; while one runs that has wanted the stick
SAVE_S = 600.0
GAPS_SHOWN, GAPS_MAX = 64, 500
SUM_S = 5.0                                # the gaps are put together again after so long
START_S = 3.0                              # dumpcap has begun by then, also when nobody sends
FOUND_MAX = 500                            # access points in one search
VISIT_S = 0.3                              # on each channel: almost three calls of a router
QUIET_S = 15.0                             # so long without a call of the own network
RADAR_S, WEATHER_S = 75.0, 620.0           # ... and after it has moved to a channel with radar
WEATHER = frozenset((120, 124, 128))
MOVE_S = 0.6                               # it said that it goes, and is silent since then
AGAIN_S = (45.0, 120.0, 300.0, 600.0)      # between two searches in vain


@dataclass(frozen=True)
class Ear:
    """One ear, as ``box.ears()`` tells of it."""
    band: str
    on: bool = False                       # does it listen now?
    channel: Optional[int] = None
    iface: str = ""
    since: Optional[float] = None          # epoch: it has listened without a gap since then
    gaps: Tuple[dict, ...] = ()            # {"from", "to" (None: it goes on), "why"}, times of day
    why: str = ""                          # one sentence: why it does not listen, or what is odd
    # on | search | off | none (no stick) | busy | lent | scan | nowhere | error; "": it begins
    state: str = ""
    stretch: int = 0                       # grows whenever it begins to listen somewhere
    begun: Optional[float] = None          # epoch: when it listened for the first time ever
    guess: str = ""                        # an access point with our name that nobody has confirmed
    frames_s: Optional[int] = None
    learned: bool = False                  # it has listened for 24 hours in all: before that
    #                                        nothing on 5 GHz is an alarm

    @property
    def said(self) -> str:
        """What the pages say about it, one or two sentences."""
        if self.state != "on" or not self.channel:
            return self.why
        return f"The stick for 5\u00a0GHz listens on channel {self.channel}." \
            + (f" {self.why}" if self.why else "")

    def short(self) -> dict:
        """For ``live.json``, without the gaps."""
        return {"band": self.band, "on": self.on, "channel": self.channel, "iface": self.iface,
                "since": self.since, "why": self.why, "state": self.state, "begun": self.begun,
                "guess": self.guess, "said": self.said}


class Nowhere(RuntimeError):
    """The own network was not heard on any channel."""


class Gone(RuntimeError):
    """The stick was pulled out."""


class Heard(NamedTuple):
    """An access point that the search has heard."""
    said: ear.Beacon
    channel: int
    dbm: int


# --------------------------------------------------------------------------- #
# on the thread that reads the stick
# --------------------------------------------------------------------------- #
class Stay:
    """One stay on a stick: on which channel, and what is done when the router is not there.

    ``tune(channel)`` puts the stick on a channel. ``learn(rows)`` is told what a search has found
    and says which of these addresses are the own ones. ``own``, ``names``, ``wish`` and ``first``
    are set from outside, at any time."""

    def __init__(self, channels: Sequence[int], lines: Lines, tune: Callable[[int], bool],
                 learn: Callable[[List[Found]], Sequence[str]], mono: Callable[[], float]) -> None:
        self.hears = frozenset(channels)
        self.channels = tuple(c for c in channels if bands.band(c) == BAND)
        self.lines, self._tune, self._learn, self._mono = lines, tune, learn, mono
        self.own: frozenset = frozenset()              # own access points, "AA:BB:..."
        self.names: frozenset = frozenset()            # what the own network is called
        self.wish: Optional[int] = None                # where the own network is, as others say
        self.refused: frozenset = frozenset()          # its owner has said: not one of ours
        self.first = ""                                # the access point that the Pi uses
        self.mode = ""                                 # "" not begun | stand | search
        self.channel: Optional[int] = None             # where it stands
        self.stretch = 0
        self.guess = ""
        self.found = False                             # has it heard the own network?
        self._learned: frozenset = frozenset()
        self._wished: Optional[int] = None
        self._arrived = self._patience = 0.0
        self._vain, self._search_at = 0, 0.0
        self._left: Deque[int] = deque()               # the channels that are still to be searched
        self._here, self._came, self._until = 0, 0.0, 0.0
        self._ready, self._since = False, mono()
        self._heard: Dict[bytes, Heard] = {}
        self._frames = 0

    # --- begin ------------------------------------------------------------------
    def _begin(self) -> None:
        """Only when the first frame has come: dumpcap needs a moment to start, and a search
        would be over the first channels by then."""
        self._wished = self.wish
        if self.wish in self.channels:
            self._stand(self.wish)
        else:
            self._search()

    def take(self, packet: bytes, now: float, size: int, stamp: float) -> None:
        if self.mode == "stand":
            self.lines.take(packet, now, size, stamp)
        elif self.mode == "search":
            self._listen(packet, now, size, stamp)
        else:
            self._ready = True

    def turn(self) -> None:
        """Several times a second."""
        now = self._mono()
        if self.mode == "stand":
            if self.guess in self.own:                 # its owner has said: it is mine
                self.guess = ""
            self.lines.own = raw_macs(self.own | self._learned | ({self.guess} - {""}))
            self.lines.turn(now)
            self._follow(now)
        elif self.mode == "search":
            if now >= self._until:
                self._hop(now)
        elif self._ready or now - self._since > START_S:
            self._begin()

    # --- it stands --------------------------------------------------------------
    def _stand(self, channel: int, patience: float = QUIET_S, guess: str = "") -> None:
        if not self._tune(channel):
            raise RuntimeError(f"it cannot listen on channel {channel}")
        self.channel, self.mode, self.guess = channel, "stand", guess
        self._arrived, self._patience = self._mono(), patience
        self.stretch += 1
        self.lines.begin(channel, self._arrived)

    def _follow(self, now: float) -> None:
        """Is the own network still here?"""
        heard = self.lines.own_at
        if self.guess in self.refused:
            self._search()
            return
        if now - heard < QUIET_S and heard > self._arrived:
            self.found, self._vain, self._patience = not self.guess, 0, QUIET_S
        wish, new = self.wish, self.wish != self._wished
        self._wished = wish
        if new and wish in self.channels and wish != self.channel and now - heard > 3.0:
            self._stand(wish)
            return
        move = self.lines.move
        if move is not None and now - heard > MOVE_S:
            # Anybody can say that in its name. So only when it has really left.
            self.lines.move = None
            if move.channel in self.channels:
                log.info("radio: the own network moves to %s", bands.words(move.channel))
                self._stand(move.channel, WEATHER_S if move.channel in WEATHER else
                            RADAR_S if bands.radar(move.channel) else QUIET_S)
                return
        if now - max(heard, self._arrived) >= self._patience and now >= self._search_at:
            self._search()

    # --- it searches ------------------------------------------------------------
    def _search(self) -> None:
        """Once through all channels, those without radar first: a router that had to go is
        most likely there."""
        self.mode = "search"
        order = sorted(self.channels, key=lambda c: (c != self.channel, bands.radar(c), c))
        self._left, self._heard, self._frames = deque(order), {}, 0
        self._until = 0.0
        self._hop(self._mono())

    def _hop(self, now: float) -> None:
        while self._left:
            self._here = self._left.popleft()
            if self._tune(self._here):
                self._came = self._mono()
                self._until = self._came + VISIT_S
                return
        self._decide(now)

    def _listen(self, packet: bytes, now: float, size: int, stamp: float) -> None:
        self._frames += 1
        seen = ear.glance(packet, size)
        if seen is None or packet[seen.start] not in (0x80, 0x50) \
                or len(packet) < seen.start + 24 or self.lines.when(now, stamp) < self._came:
            return
        bssid, dbm = packet[seen.start + 10:seen.start + 16], seen.dbm or -100
        before = self._heard.get(bssid)
        if bssid[0] & 1 or before is None and len(self._heard) >= FOUND_MAX \
                or before is not None and before.dbm >= dbm - 3:
            return                                     # strong ones are heard beside it too
        said = ear.beacon_of(packet, seen.start, self._here)
        if said is not None:
            self._heard[bssid] = Heard(said, said.channel or self._here, dbm)

    def _decide(self, now: float) -> None:
        """All channels were visited. Where is the own network?"""
        heard = {words_of(b): h for b, h in self._heard.items()}
        if not self._frames:
            raise RuntimeError("it hears nothing at all, on no channel")
        self._learned |= frozenset(self._learn([
            Found(b, h.said.ssid, h.channel, bands.mhz(h.channel) or 0, h.dbm, "", None)
            for b, h in heard.items()]))
        own, names = self.own | self._learned, self.names
        here = [b for b in heard if b in own and heard[b].channel in self.channels]
        alike = [b for b, h in heard.items() if h.said.ssid in names and b not in self.refused
                 and h.channel in self.channels]
        best = max(here or alike, key=lambda b: (b == self.first, heard[b].dbm), default=None)
        if best is not None:
            self._vain = 0
            self._stand(heard[best].channel, guess="" if here else best)
            return
        self._search_at = self._mono() + AGAIN_S[min(self._vain, len(AGAIN_S) - 1)]
        self._vain += 1
        back = self.channel or (self.wish if self.wish in self.channels else None)
        if back is None or not (self.found or own):
            raise Nowhere("Your Wi-Fi was not heard on 5 GHz.")
        self._stand(back)


def own_channels(box) -> Tuple[int, ...]:
    """Where the own network is on 5 GHz, the surest first: where the stick has found it, then
    what scans have noted. A router that its owner has marked as theirs has no channel there."""
    now = box.ears()[BAND]
    found = (now.channel,) if now.state == "on" and now.channel and not now.guess else ()
    return tuple(dict.fromkeys((*found, *box.home().channels(BAND))))


# --------------------------------------------------------------------------- #
# on the engine's thread
# --------------------------------------------------------------------------- #
@dataclass
class Past:
    """What came of it before this start: the content of ``ear5.json``."""
    begun: Optional[float] = None
    alive: Optional[float] = None
    boot: str = ""
    why: str = ""                          # why it was deaf when that was written, "" = it was not
    gaps: List[dict] = field(default_factory=list)

    @classmethod
    def read(cls, data: Any) -> "Past":
        if not isinstance(data, dict) or data.get("v") != 1:
            return cls()
        gaps = data.get("gaps")
        return cls(files.number(data.get("begun")), files.number(data.get("alive")),
                   str(data.get("boot") or ""), str(data.get("why") or "")[:20],
                   [g for g in join(gaps if isinstance(gaps, list) else ()) if g["to"]])


class FarEar:
    """``engine``: takes the lines (``feed_ear``) and runs the job."""

    def __init__(self, engine) -> None:
        self._e = engine
        self._lock = threading.Lock()
        self._stay: Optional[Stay] = None
        self.iface = ""                                # the stick that it has now
        self.leave = ""                                # why its thread has to end, "" = stay
        self._running = False
        self._lent: Dict[str, str] = {}                # radio feature -> its title
        self._state, self._why = "", ""                # without a stick; "": not looked yet
        self._next, self._tries = 0.0, 0
        self._mark: Optional[tuple] = None
        self._due = {"look": 0.0, "save": 0.0}
        self._scan = False
        self._past = Past.read(files.read_json(files.folder(engine.config) / f"{KEY}.json"))
        self._began = engine.mono()
        self._listening = Listening(self._began)
        self._beat: Optional[float] = None             # steady: when the last count came
        self.frames = 0                                # that it has heard since the start
        self._unheard: Optional[float] = None          # steady: since when the own network is not
        self._stretch = 0                              # of all stays
        self._told: tuple = ()                         # what its list of known devices was made of
        self._sum: Tuple[tuple, float, tuple, bool] = ((), 0.0, (), False)     # see _in_all

    # --- told by the engine --------------------------------------------------------
    def turn(self, mono: float) -> None:
        """Four times a second."""
        e = self._e
        wanted = e.settings.guard and e.settings.far_ear
        scan, ended = e.scan is not None, self._scan and e.scan is None
        self._scan = scan
        stay = self._stay
        if stay is not None:
            self._tell(stay)
        if not self._running:
            self._rest(mono, wanted, ended)
        elif not wanted:
            self.leave = self.leave or "off"
        elif KEY in e.wanted:
            self.leave = self.leave or "scan"
        state = "on" if stay is not None else self._state
        self._listening.tick(mono, self._beat, _GAP.get(state, "stick"),
                             "" if wanted else "off")
        if self._begun() is not None and mono >= self._due["save"]:
            if self._due["save"]:
                self._save()
            self._due["save"] = mono + SAVE_S

    def _tell(self, stay: Stay) -> None:
        """What the other thread should know."""
        e = self._e
        home = e.home
        stay.own, stay.names = frozenset(home.points), home.names
        stay.wish = next(iter(home.channels(BAND)), None)
        stay.first, stay.refused = home.link.bssid if home.link else "", home.not_mine
        stay.lines.fast = e.quick_on(BAND) and e.scan is None
        if self._told != (id(stay), id(e.known), home.own):
            self._told = id(stay), id(e.known), home.own
            stay.lines.known = raw_macs((*home.own, *(d.mac for d in e.known.devices)))

    def _rest(self, mono: float, wanted: bool, scan_ended: bool) -> None:
        """Nobody listens now. When does it begin (again)?"""
        if not wanted:
            self._state, self._why, self._next = "off", OFF, 0.0
            return
        if self._lent:
            self._state = "lent"
            self._why = f"{next(iter(self._lent.values()), 'Another feature')} uses the stick now."
            return
        if mono >= self._due["look"]:
            self._due["look"] = mono + LOOK_S
            mark, before = _plugged(), self._mark
            self._mark = mark
            if before is not None and mark != before:
                self._next, self._tries = mono + SETTLE_S, 0
        if scan_ended:
            self._next = min(self._next, mono + AFTER_S)
        if mono >= self._next and self._e.home.ready:
            self._start(mono)

    def _start(self, mono: float) -> None:
        self.leave = ""
        self._running = self._e.job(f"adapter {KEY}", self._work, self._ended)
        self._next = mono + 1.0                        # all places for jobs are taken

    def heard(self, line: protocol.Line, mono: float) -> None:
        """A line of its own comes back through the engine."""
        if not isinstance(line, protocol.Count):
            return
        self._beat = mono
        self.frames += line.frames
        stay = self._stay
        missing = stay is not None and mono - max(stay.lines.own_at, stay._arrived) > IDLE_S
        self._unheard = (self._unheard or mono - IDLE_S) if missing else None
        self._listening.heartbeat(line.uptime_ms, self.frames, mono,
                                  "unheard" if missing else "", self._unheard)

    # --- the job ----------------------------------------------------------------------
    def _work(self) -> str:
        """On a thread: until somebody wants the stick. Says why it has ended."""
        e, channel = self._e, next(iter(self._e.home.channels(BAND)), ANY)
        if not adapters.able("listen", (channel,)):
            channel = ANY
        adapter.borrow(e.config, KEY, TITLE, self._listen, channel)
        return self.leave or "off"

    def _listen(self, iface: str) -> None:
        e = self._e
        there = adapters.abilities().get(iface)
        lines = Lines(lambda line, at: e.feed_ear(BAND, line, e.now()))
        stay = Stay(there.channels if there else (), lines,
                    lambda channel: adapter.tune(iface, channel), self._learn, e.mono)
        self._tell(stay)
        plug, look = _number(iface), [e.mono()]

        def turn() -> None:
            if e.mono() - look[0] >= LOOK_S:
                look[0] = e.mono()
                if _number(iface) != plug:
                    raise Gone("it was pulled out")
            stay.turn()
        with self._lock:
            self.iface, self._stay = iface, stay
        try:
            ear.tap(iface, lambda _frame: None, self._stopping, everything=True, beacons=True,
                    turn=turn, raw=stay.take, mono=e.mono)
        except RuntimeError as error:
            raise Gone("it was pulled out") if _number(iface) != plug else error
        finally:
            with self._lock:
                self._stretch += stay.stretch
                self.iface, self._stay = "", None

    def _stopping(self) -> bool:
        return bool(self.leave or self._lent) or self._e.ended.is_set()

    def _learn(self, rows: List[Found]) -> List[str]:
        """Our router has one address for each band, beside each other. A name alone never makes an
        access point ours."""
        try:
            return [p.bssid for p in known.learn(self._e.config, rows, self._e.now())]
        except Exception:  # noqa: BLE001 - the address book must not cost us the ear
            log.exception("radio: what the search on 5 GHz found could not be used")
            return []

    def _ended(self, _result: Any, error: Optional[Exception]) -> None:
        """Back on the engine's thread."""
        self._running, mono = False, self._e.mono()
        why, self.leave = self.leave, ""
        if isinstance(error, NoAdapter):
            some = bool(adapters_there())
            self._state, self._why = "busy" if some else "none", str(error)
            self._next = mono + (IDLE_S if some else NONE_S)
        elif isinstance(error, Nowhere):
            self._state, self._why = "nowhere", str(error)
            self._next = mono + self._wait(NOWHERE_S)
        elif isinstance(error, Gone):
            self._state, self._why = "none", adapters.NO_EAR[BAND]
            self._mark, self._next = _plugged(), mono + SETTLE_S
        elif error is not None:
            log.warning("radio: the ear for 5 GHz has stopped: %s", error)
            self._state = "error"
            self._why = "The stick for 5 GHz has stopped. It is tried again in a while."
            self._next = mono + self._wait(RETRY_S)
        else:                                          # somebody else wants it, or nobody
            self._tries, self._state, self._next = 0, why or "off", mono
            self._why = BUSY if why == "scan" else ""
            if why == "scan":
                self._next = mono + (BACK_S if self._scan else 2 * AFTER_S)

    def _wait(self, waits: Sequence[float]) -> float:
        self._tries += 1
        return waits[min(self._tries, len(waits)) - 1]

    # --- somebody else wants the stick ---------------------------------------------------
    def give(self, key: str, title: str, channel: Optional[int]) -> bool:
        """On the thread of a radio feature that found no other adapter: have the ear put its
        stick back, if it can listen on this channel. True when it is free now; then
        :meth:`back` has to follow."""
        with self._lock:
            stay = self._stay
            if not self._running or stay is not None and channel \
                    and channel not in stay.hears:
                return False
            self._lent[key] = title
            self.leave = self.leave or "lent"
        until = time.monotonic() + LOAN_WAIT
        while adapter.has(self._e.config, KEY) and time.monotonic() < until \
                and not self._e.ended.is_set():
            time.sleep(0.05)
        if adapter.has(self._e.config, KEY):
            self.back(key)
            return False
        return True

    def back(self, key: str) -> None:
        with self._lock:
            self._lent.pop(key, None)
        self._next = 0.0

    # --- what everybody sees ----------------------------------------------------------------
    @property
    def listening(self) -> bool:
        stay = self._stay
        return stay is not None and bool(stay.stretch)

    def _begun(self) -> Optional[float]:
        """The time of day of its very first proof that it hears something."""
        first = self._listening.first
        return self._past.begun if self._past.begun is not None else None if first is None \
            else round(epoch(first, self._e.now(), self._e.mono()), 1)

    def gaps(self) -> List[dict]:
        """All of them, the oldest first, also those of before this start."""
        now, mono, past, begun = self._e.now(), self._e.mono(), self._past, self._begun()
        if begun is None:                              # nobody misses what was never there
            return []
        out = [{"from": epoch(g.start, now, mono), "why": g.why,
                "to": None if g.end is None else epoch(g.end, now, mono)}
               for g in self._listening.listed(mono)]
        if past.begun is None:
            out = [g for g in out if g["from"] >= begun]
        elif past.alive is not None:
            out.append({"from": past.alive, "to": epoch(self._began, now, mono), "why":
                        past.why or ("engine" if past.boot == boot_id() else "pi")})
        return join([*past.gaps, *out])

    def prove(self) -> None:
        """Hand over the messages of the last seconds: somebody wants to look at them."""
        stay = self._stay
        if stay is not None:
            stay.lines.wanted = True

    def _in_all(self, mono: float) -> Tuple[tuple, bool]:
        """(the gaps to show, has it listened for a day in all?). Hundreds of gaps are some work
        and everybody asks once a second, so this is put together every few seconds."""
        key = self._state, self.listening, self._listening.why, self._begun()
        if key != self._sum[0] or mono >= self._sum[1]:
            gaps, begun, now = self.gaps(), self._begun(), self._e.now()
            self._sum = key, mono + SUM_S, tuple(gaps[-GAPS_SHOWN:]), \
                begun is not None and heard(gaps, begun, now)[0] >= LEARN_S
        return self._sum[2:]

    def ear(self, gaps: bool = True) -> Ear:
        """``gaps``: put them together too?"""
        stay, e = self._stay, self._e
        state, why, guess = self._state, self._why, ""
        channel, stretch = None, self._stretch
        if stay is not None:
            channel, guess, stretch = stay.channel, stay.guess, stretch + stay.stretch
            state = "search" if stay.mode == "search" else "on"
            why = SEARCHES if state == "search" else IS_IT if guess else ""
        since = self._listening.since if not self._listening.why else None
        shown, learned = self._in_all(e.mono()) if gaps else ((), False)
        return Ear(BAND, self.listening, channel, self.iface,
                   None if since is None else round(epoch(since, e.now(), e.mono()), 1),
                   shown, why, state, stretch, self._begun(), guess, self._listening.frames_s,
                   learned)

    # --- memory -------------------------------------------------------------------------------
    def _save(self) -> None:
        now = self._e.now()
        gaps = [{**g, "from": round(g["from"], 1), "to": g["to"] and round(g["to"], 1)}
                for g in self.gaps()]
        # One that goes on now has its end at the next start, by "alive".
        open_ = gaps[-1] if gaps and gaps[-1]["to"] is None else None
        files.write_json(files.folder(self._e.config) / f"{KEY}.json", {
            "v": 1, "begun": self._begun(), "alive": open_["from"] if open_ else round(now, 1),
            "why": open_["why"] if open_ else "", "boot": boot_id(),
            "gaps": [g for g in gaps if g is not open_][-GAPS_MAX:]}, durable=True)

    def close(self) -> None:
        """The engine ends; its thread sees that by itself."""
        if self._begun() is not None:
            self._save()


# Why nothing is heard, in the words of guard_words.GAPS.
_GAP = {"off": "off", "none": "no_stick", "busy": "scan", "scan": "scan", "lent": "lent",
        "nowhere": "unheard", "on": "stick", "search": "unheard", "error": "stick"}
OFF = "Listening on 5 GHz is switched off in the settings."
BUSY = "A scan uses the stick for 5 GHz now."
SEARCHES = "The stick for 5\u00a0GHz looks for your Wi-Fi on all channels."
IS_IT = ("An access point on 5 GHz has the name of your Wi-Fi, but it is not known whether it is "
         "yours.")


def adapters_there() -> bool:
    return bool(adapters.able("listen", (ANY,)))


def _plugged() -> tuple:
    """What network adapters are there, for one question: has something changed?"""
    try:
        return tuple(sorted((d.name, d.inode()) for d in os.scandir(adapter.SYS_NET)))
    except OSError:
        return ()


def _number(iface: str) -> Optional[int]:
    """Another one after it was pulled out and put in again."""
    try:
        return os.lstat(adapter.SYS_NET / iface).st_ino
    except OSError:
        return None


__all__ = ["BAND", "Ear", "FarEar", "Gone", "KEY", "Nowhere", "Past", "Stay", "TITLE"]
