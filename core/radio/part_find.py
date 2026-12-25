# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Find it (feature 4): choose a device of the own network, carry the box through the rooms, and
follow one word from "Very cold" to "Very hot". An experiment: nobody has walked with it yet.

One ear follows the device's hardware address for the whole search: the sensor board (needs the
addition), else the free USB adapter, else, only for the access point that the Pi is connected
to, the Pi's own link. The ear is not changed on the way, because another antenna is another
scale; only while nothing at all was heard may the next one try. A quiet device is asked with
ordinary pings to answer, only while somebody looks.

Whom it may follow is decided in ``find_list.py`` and nowhere else: devices of the address book,
no phones, no strangers. Nothing about a search is kept; only a place that a person writes down
(``places.py``). The calm strength comes from ``find_math.py``, the words from ``find_words.py``.

What an ear hears goes into ``_Search.heard``, also from the adapter's thread; everything else
happens on the engine's thread, in ``tick``.
"""
from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Set, Tuple

from core import device_names, ear
from core.device_kinds import ROUTERS
from core.oui import mac_key
from core.radio import adapter, find_words as words, places, protocol
from core.radio.find_list import FindList, names
from core.radio.find_math import NEAR, WORD_S, Meter, Reading
from core.radio.parts import Answer, Part, part
from core.state import LOAN, get_interface_registry

log = logging.getLogger("sentinel.radio")

SEARCH_S, GRACE_S = 600.0, 45.0            # it ends by itself; ``watched`` adds 15 s to the second
FIRST_LINE_S, NEXT_LINE_S = 12.0, 45.0     # so long the board may say nothing about the device:
#                                            after a restart it reports itself within 30 s
LOAN_S = 15.0                              # until the last loan of the adapter is back
ROUND_S, AGAIN_S = 20.0, 60.0              # without a sign, then the next own channel; the second
#                                            where it was heard: it may only be asleep
LINK_S = 2.0                               # the driver has no newer value before
ASK_S, SLOW_S, HOPE_S = 0.5, 5.0, 18.0     # a look at the pings; without a sign for 18 s only one
#                                            every 5 s: after 20 s without an answer the box
#                                            would send no more at all for five minutes
ENDED_S = 600.0                            # so long the end of a search is told
FREE_EVERY, FREE_S = 30.0, 60.0            # looking for a free adapter, and what that is worth


def neighbours(path: str = "/proc/net/arp") -> List[Dict[str, str]]:
    """Who has which address now, as the kernel knows it: ``[{"ip", "mac"}]``."""
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            rows = [line.split() for line in fh.readlines()[1:]]
    except OSError:
        return []
    return [{"ip": r[0], "mac": mac} for r in rows if len(r) >= 6 and r[2] != "0x0"
            and (mac := protocol.address(r[3]))]


def ip_now(mac: str, noted: str, table: Sequence[Dict[str, str]]) -> Tuple[str, str]:
    """(address to ping, "") or ("", why not). Addresses move to other devices; the hardware
    address does not."""
    holder = {r["ip"]: r["mac"] for r in table}
    if noted and holder.get(noted, mac) == mac:
        return noted, ""
    moved = [ip for ip, m in holder.items() if m == mac]
    if len(moved) == 1:
        return moved[0], ""
    return "", words.MOVED if noted else words.NO_IP


def _free_adapter(config) -> Tuple[bool, str]:
    """Could a USB adapter listen now? If not, who has it ("" = there is none)."""
    registry = get_interface_registry(config)
    held = registry.reservations()
    usable = adapter.choose(config)[0]
    busy = [i for i in usable if held.get(i, {}).get("alive")
            and held[i].get("run_id") != f"{LOAN}{FindPart.key}"]
    if len(busy) < len(usable):
        return True, ""
    return False, registry.holder_label(busy[0]) if busy else ""


@dataclass
class _Search:
    id: int
    key: str
    name: str                              # "" when it has none
    what: str
    ip: str
    mac: str                               # the address that is listened to
    door: bool                             # ... is that of its own hotspot
    talks: bool                            # an access point: ten beacons a second, no pings
    by: str
    since: float                           # epoch
    began: float                           # from here on all times are steady seconds
    looked: float                          # when somebody looked last
    ears: List[str]                        # the next ones to try
    channel: Optional[int]                 # where the adapter listens
    restarts: int                          # of the board, as far as we have seen
    ear: str = ""
    opened: float = 0.0                    # the present ear
    meter: Meter = field(default_factory=Meter)
    reading: Reading = Reading()
    sign: Optional[float] = None           # its last sign of life, also without a strength
    line: Optional[float] = None           # the board's last line about it
    restarted: Optional[float] = None      # the board, while it was the ear
    lent: bool = False                     # the adapter was asked for
    tuned: float = 0.0                     # when the adapter began on this channel
    led: Set[int] = field(default_factory=set)     # channels to which its frames led us
    proven: bool = False                   # heard on the channel of its access point
    receiver: str = ""                     # to whom it spoke last (adapter only)
    read: float = 0.0                      # when the link was asked last
    offline: bool = False                  # the link is lost ...
    elsewhere: bool = False                # ... or goes to another access point
    asked: float = 0.0                     # when the pings were looked at last
    slow: float = 0.0                      # the next single ping
    wish: tuple = ()                       # what the box was asked for last ...
    wished: float = 0.0
    refused: str = ""                      # ... and why it did not do it
    note: str = ""
    over: bool = False
    heard: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=400))


@part
class FindPart(Part):
    key, title, order = "find", "Find it", 40

    def __init__(self, box) -> None:
        super().__init__(box)
        self._search: Optional[_Search] = None
        self._count = 0
        self._ended: Optional[dict] = None
        self._ended_at = 0.0
        self._list = FindList(box)
        self._free: Optional[Tuple[bool, str]] = None  # _free_adapter; None = not known
        self._free_at = self._free_due = 0.0

    # --- what the engine calls ------------------------------------------------
    def frame(self, f: dict, at: float) -> None:
        s, said = self._search, self.box.said
        if s is not None and s.ear == "board" and isinstance(said, protocol.Track) \
                and said.mac == s.mac:
            s.line = self.box.mono()
            if said.frames:
                # Of an access point the best: that is a beacon. Its data is sent weaker.
                s.heard.append(said.best if s.talks and said.best is not None else said.rssi)

    def tick(self, now: float) -> None:
        mono, s = self.box.mono(), self._search
        if self._ended and mono - self._ended_at >= ENDED_S:
            self._ended = None
        if s is None:
            return self._look_for_adapter(mono)
        if self.box.watched(self.key):
            s.looked = mono
        if mono - s.began >= SEARCH_S:
            return self._end(s, words.TIME_UP)
        if mono - s.looked >= GRACE_S:
            return self._end(s, words.NOBODY)
        if s.ear == "board":
            self._keep_board(s, mono)
        elif s.ear == "adapter":
            self._keep_adapter(s, mono)
        else:
            self._keep_link(s, mono)
        if not s.over:
            self._hear(s, mono)
            self._ask(s, mono)

    def act(self, verb: str, args: dict, by: str) -> Answer:
        who = by.split(" ")[0] if by.split(" ")[0] in words.WHO else ""   # never the user's name
        if verb == "start":
            return self._start(args, who)
        if verb == "place":
            return self._place(args)
        if verb == "stop":
            if self._search:
                self._end(self._search, words.STOPPED[who], by=who)
            return Answer(True)
        return super().act(verb, args, by)

    def calm(self) -> None:
        if self._search:
            self._end(self._search, words.BROKEN)

    def stop(self) -> None:
        if self._search:
            self._end(self._search)

    def clock_moved(self, seconds: float) -> None:
        if self._search:
            self._search.since += seconds
        if self._ended:
            self._ended["at"] += seconds

    # --- what is shown --------------------------------------------------------
    def view(self, now: float) -> dict:
        s, devices = self._search, self._list
        devices.refresh()
        source, state, level, headline, why = self._idle()
        rows = devices.rows
        if source == "link":                           # it can follow nobody but the router
            rows = [r for r in rows if r["key"] in devices.linked]
        target = None
        if s is not None:
            source, state, level, why = s.ear, "ok", "note", ""
            headline = words.headline(s.name or s.ip or s.what)
            target = {"id": s.id, "key": s.key, "name": s.name, "what": s.what, "ip": s.ip,
                      "place": devices.place_of(s.key), "mac": s.mac, "door": s.door}
        return {"state": state, "why": why, "headline": headline, "level": level, "at": now,
                "active": s is not None, "target": target, "by": s.by if s else "",
                "since": s.since if s else None, "source": source,
                "note": s.note if s else words.EARS[source], "ended": self._ended,
                "candidates": rows, "places": devices.places, "used": devices.used}

    def pulse(self, now: float) -> Optional[dict]:
        s, mono = self._search, self.box.mono()
        if s is None:
            return None
        word, step, say, hint, mood = words.moment(
            s.meter, s.reading, mono, silent=None if s.sign is None else mono - s.sign,
            waited=mono - s.opened, link=s.ear == "link",
            offline=s.offline or self.box.home().link is None,
            restarted=s.restarted is not None and (s.line or 0.0) <= s.restarted,
            asks=s.talks or not s.note)
        return {"id": s.id, "word": word, "step": step, "say": say, "hint": hint, "mood": mood,
                "rssi": None if step is None else s.reading.rssi,
                "ago": None if s.sign is None else round(mono - s.sign, 1),
                "series": s.meter.series(mono), "still": s.meter.still(mono)}

    def _idle(self) -> Tuple[str, str, str, str, str]:
        """(the ear that would listen, state, level, headline, why)."""
        known = self.box.known()
        if not known.ready:
            return "", "waiting", "none", "Waiting", "The list of devices is being read."
        if not self._list.rows:
            return "", "waiting", "none", "Scan the network first", \
                "No scan has found a device yet. Scan the network first." if not known.devices \
                else "No scan has found a device that can be looked for. Phones are left out."
        ready = "ok", "none", words.with_place(len(self._list.places)), ""
        if self._board_hears(None):
            return "board", *ready
        if self._adapter_hears():
            return "adapter", *ready
        headline, why = self._deaf()
        if headline != words.NOTHING:                  # a matter of minutes
            return "", "unavailable", "none", headline, why
        if self._list.linked:
            return "link", "not_installed", "none", "Only the router for now", words.ROUTER_ONLY
        return "", "unavailable", "warn", headline, why

    # --- with what ---------------------------------------------------------------
    def _board_hears(self, channel: Optional[int]) -> bool:
        """Can the board follow somebody on this channel (None: not known)?"""
        board = self.box.board
        return bool(board.talking and board.addition and not board.addition.trial
                    and not board.fault and channel in (None, board.channel))

    def _adapter_hears(self) -> bool:
        return not self.box.scanning() and (self._free is None or self._free[0])

    def _begin_on(self, channel: Optional[int]) -> Optional[int]:
        link = self.box.home().link
        return channel or (link.channel if link else None) or next(
            iter(self._list.own_channels()), None)

    def _deaf(self) -> Tuple[str, str]:
        """(headline, why) when neither the board nor the adapter can listen."""
        free, who = self._free or (True, "")
        if self.box.scanning() and (free or who):
            return "Waits for the scan to end", words.SCANNING
        if who:
            return "Waits for the USB adapter", words.busy(who)
        board = self.box.board
        return words.NOTHING, words.BOARD_SILENT if not board.talking else \
            words.BOARD_STARTS if board.fresh and not board.addition else \
            words.BOARD_FAULT if board.fault or board.addition or board.other_version else \
            words.NO_ADDITION

    def _look_for_adapter(self, mono: float) -> None:
        """Only while nobody searches, somebody looks, and it matters."""
        if self._free and mono - self._free_at > FREE_S:
            self._free = None                          # plugged in, or given back, by now?
        if mono >= self._free_due and self.box.watched(self.key) and not self.box.scanning() \
                and not self._board_hears(None) \
                and self.box.job("find adapter", lambda: _free_adapter(self.box.config),
                                 self._have_looked):
            self._free_due = mono + FREE_EVERY

    def _have_looked(self, result: Any, error: Optional[Exception]) -> None:
        self._free, self._free_at = None if error else result, self.box.mono()

    # --- the beginning and the end --------------------------------------------------
    def _start(self, args: dict, by: str) -> Answer:
        def no(why: str) -> Answer:
            return Answer(False, f"Not started: {why}")
        key, mac, door = args.get("key"), args.get("mac"), args.get("door", False)
        if not isinstance(key or mac, str) or not isinstance(door, bool):
            return no(words.ODD)
        known, mono = self.box.known(), self.box.mono()
        if not known.ready:
            return no(words.NOT_READ)
        d = known.by_key(key) if key else known.exact(mac)
        why = self._list.refusal(d) if d else words.NOT_LISTED
        if why:
            return no(why)
        radio, channel = self._list.door(d.key) if door \
            else (self._list.radio(d), self._list.channel(d))
        if not radio:
            return no(words.NO_DOOR)
        s = self._search
        if s and (s.key, s.door) == (d.key, door):
            return Answer(True, "", {"id": s.id})      # both look at the same search
        if s and s.key != d.key:
            return no(words.other(s.by))
        if mono - self._free_at > FREE_S:
            self._free = None                          # an adapter may be there by now
        ears = [e for e, can in (
            ("board", self._board_hears(channel) and self.box.track(self.key, radio)),
            ("adapter", self._adapter_hears() and self._begin_on(channel)),
            ("link", not door and self._list.linked_radio(d))) if can]
        if not ears:
            return no(self._why_not(channel))
        if s:
            self._end(s)                               # from the device to its hotspot, or back
        self._count, self._ended = self._count + 1, None
        name, what = names(d)
        self._search = s = _Search(
            self._count, d.key, name, what, d.ip, radio, door, door or d.kind in ROUTERS, by,
            self.box.now(), mono, mono, ears, self._begin_on(channel), self.box.board.restarts)
        self._open(s, mono)
        return Answer(True, "", {"id": s.id})

    def _why_not(self, channel: Optional[int]) -> str:
        here = self.box.board.channel
        if self._board_hears(None):
            return words.FOLLOWING if channel in (None, here) else \
                words.other_channel(channel, here)
        if self._adapter_hears():
            return words.NO_CHANNEL
        headline, why = self._deaf()
        return f"nothing can listen now. {why}" if headline == words.NOTHING \
            else why[:1].lower() + why[1:]

    def _open(self, s: _Search, mono: float) -> None:
        s.ear, s.opened, s.line, s.restarted = s.ears.pop(0), mono, None, None
        s.meter, s.reading = Meter(NEAR[s.ear]), Reading()
        if s.ear == "board":
            self.box.need_addition(self.key, True)
            self.box.track(self.key, s.mac)
        elif s.ear == "link" and self.box.home().link:
            s.mac = self.box.home().link.bssid         # it measures this radio of the router only

    def _close(self, s: _Search) -> None:
        if s.ear == "board":
            self.box.track(self.key, "")
            self.box.need_addition(self.key, False)

    def _lost(self, s: _Search, why: str, again: bool = True) -> None:
        """The present ear cannot go on. Before the first sign of the device the next one may
        try; after it another antenna would be another scale."""
        if s.sign is None and s.ears:
            self._close(s)
            self._open(s, self.box.mono())
        else:
            self._end(s, why, again)

    def _end(self, s: _Search, why: str = "", again: bool = True, by: str = "") -> None:
        """The one way out. Does nothing when this search is over already."""
        s.over = True                                  # the adapter's thread sees it
        if self._search is not s:
            return
        self._search = None
        self.box.ping(self.key, "")
        self._close(s)
        if why:
            self._ended_at = self.box.mono()
            self._ended = {"id": s.id, "key": s.key, "name": s.name or s.ip or s.what,
                           "door": s.door, "why": why, "again": again, "by": by,
                           "at": self.box.now()}

    # --- the three ears --------------------------------------------------------------
    def _keep_board(self, s: _Search, mono: float) -> None:
        board = self.box.board
        if board.restarts != s.restarts:
            s.restarts, s.restarted = board.restarts, mono
        if board.fault:
            self._lost(s, words.FAULT)
        elif not board.talking:
            self._lost(s, words.SILENT)
        elif mono - s.opened > FIRST_LINE_S if s.line is None else mono - s.line > NEXT_LINE_S:
            self._lost(s, words.SAYS_NOTHING)
        elif s.sign is None and not s.door and s.ears[:1] == ["adapter"] \
                and mono - s.opened > ROUND_S and not self.box.scanning() \
                and (channel := self._next_channel(board.channel)):
            # Perhaps it is on another own channel. The board cannot go there; it goes on when
            # the adapter cannot either.
            s.channel = channel
            s.ears.insert(1, "board")
            self._lost(s, "")

    def _next_channel(self, now: Optional[int]) -> Optional[int]:
        """The own channel after this one, None when there is no other."""
        others = [c for c in self._list.own_channels() if c != now]
        return next((c for c in others if c > (now or 0)), others[0] if others else None)

    def _keep_adapter(self, s: _Search, mono: float) -> None:
        if s.lent:
            if not s.door and mono - max(s.tuned, s.sign or 0.0) > (
                    AGAIN_S if s.proven else ROUND_S):
                channel = self._next_channel(s.channel)
                if channel:
                    self._tune(s, channel, mono)
        elif self.box.scanning():
            self._lost(s, words.SCAN, again=False)
        elif self.box.adapter(self.key, self._listen(s), partial(self._returned, s),
                              channel=s.channel):
            s.lent, s.tuned = True, mono
        elif mono - s.opened > LOAN_S:                 # the loan before this one is still out
            self._lost(s, words.IN_USE)

    def _listen(self, s: _Search) -> Callable[[str], None]:
        """The work for the adapter's thread: hear this one address until the search or the
        loan is over, and move to another channel when ``tick`` has chosen one."""
        tuned = s.channel                              # the base has put it there

        def each(frame: ear.Frame) -> None:
            if s.channel == tuned:                     # else it is from before the move
                self.hear(frame.dbm, frame.receiver, s)

        def over() -> bool:
            return s.over or self.box.stopping()

        def work(iface: str) -> None:
            nonlocal tuned
            while True:
                # Of an access point only the beacons: a download would look like a step away.
                ear.tap(iface, each, lambda: over() or s.channel != tuned, senders=[s.mac],
                        beacons=s.talks)
                if over() or s.channel == tuned:
                    return
                wanted = s.channel
                if not adapter.tune(iface, wanted):
                    raise RuntimeError(f"it cannot listen on channel {wanted}")
                tuned = wanted
        return work

    def _returned(self, s: _Search, _result: Any, error: Optional[Exception]) -> None:
        """The adapter was given back. While the search still runs, that needs a reason."""
        if self._search is not s:
            return
        if isinstance(error, adapter.NoAdapter):
            self._lost(s, f"Not started. {error}")
        elif error is not None:
            log.warning("radio: Find it cannot listen with the adapter: %s", error)
            self._lost(s, words.DEAF)
        elif self.box.scanning():
            self._lost(s, words.SCAN, again=False)
        else:
            self._lost(s, words.WANTED)

    def _keep_link(self, s: _Search, mono: float) -> None:
        if mono - s.read >= LINK_S and self.box.look_at_link(partial(self._link_said, s)):
            s.read = mono

    def _link_said(self, s: _Search, reading) -> None:
        s.offline = not reading.connected
        s.elsewhere = reading.connected and reading.bssid != s.mac
        silent = (reading.inactive_ms or 0) > 1000 * WORD_S        # then it is an old strength
        if reading.connected and not s.elsewhere and not silent:
            s.heard.append(reading.signal)

    # --- hearing and asking -------------------------------------------------------------
    def hear(self, dbm: Optional[float], receiver: str = "", s: Optional[_Search] = None) -> None:
        """One frame of the device: its strength (None = not measured), and to whom it went."""
        s = s or self._search
        if s is not None:
            s.receiver = receiver                      # first: tick reads them the other way
            s.heard.append(dbm)

    def _hear(self, s: _Search, mono: float) -> None:
        heard = [s.heard.popleft() for _ in range(len(s.heard))]
        if heard and s.ear == "adapter" and not s.talks:
            # Slow frames are also understood beside their channel, only much weaker. Follow
            # that once: a noted channel can be out of date. One that was right always counts.
            point = self.box.home().points.get(s.receiver)
            if point and point.channel == s.channel:
                s.proven = True
                s.led.discard(s.channel)
            elif point and point.channel and point.channel not in s.led:
                s.led.add(point.channel)
                self._tune(s, point.channel, mono)
                return
        if heard:
            s.sign = mono
            s.meter.add(mono, heard)
        s.reading = s.meter.read(mono)

    def _tune(self, s: _Search, channel: int, mono: float) -> None:
        s.channel, s.tuned = channel, mono             # first: the thread drops the old ones
        s.heard.clear()
        if not s.proven:                               # else the walk so far stays true
            s.meter, s.reading = Meter(NEAR[s.ear]), Reading()

    def _ask(self, s: _Search, mono: float) -> None:
        """Have the device answer small pings, so that there is something to hear."""
        if s.talks:
            s.note = words.OTHER_POINT if s.elsewhere else \
                words.EARS["link"] if s.ear == "link" else ""
            return
        if mono - s.asked < ASK_S:
            return
        s.asked = mono
        ip, why = ip_now(s.mac, s.ip, neighbours())
        if not self.box.settings.find_ping:
            ip, why = "", words.PINGS_OFF
        rate = self._pace(s, mono) if ip and self.box.watched(self.key) else 0
        if not rate:
            self.box.ping(self.key, "")
        # The box checks every request with care, and that takes time: only when something is
        # different, or it does not run, tried again every few seconds.
        wish = (ip, rate, self.box.scanning(), self.box.home().link is None)
        if rate and (wish != s.wish or (not self.box.pinging(self.key)
                                        and mono - s.wished >= SLOW_S)):
            s.refused, s.wished = self.box.ping(self.key, ip, rate)[1], mono
        s.wish, why = wish, why or s.refused
        s.note = f"The box only listens now. {why}" if why else ""

    @staticmethod
    def _pace(s: _Search, mono: float) -> int:
        """Pings a second."""
        if s.sign is not None and mono - s.sign <= WORD_S:
            return 4                                   # it answers: enough for a direction
        if mono - (s.sign or s.began) < HOPE_S:
            return 1
        if mono >= s.slow:                             # on now, off at the next look: one ping
            s.slow = mono + SLOW_S
            return 1
        return 0

    # --- places ------------------------------------------------------------------------
    def _place(self, args: dict) -> Answer:
        def no(why: str) -> Answer:
            return Answer(False, f"Not saved: {why}")
        key, text = args.get("key"), args.get("text")
        if not isinstance(key, str) or not isinstance(text, str):
            return no(words.ODD)
        wanted, key, text = text, key.strip().lower(), device_names.clean(text)
        if wanted and not text:                        # only "" forgets the place
            return no(words.EMPTY)
        if text or key not in places.places(self.box.config):
            if not mac_key(key):
                return no(words.NO_ADDRESS)            # an IP is another device's tomorrow
            if self.box.known().by_key(key) is None:
                return no(words.NOT_LISTED)
        try:
            text = places.set_place(self.box.config, key, text, self.box.now())
        except ValueError as e:
            return no(f"{e}.")
        except OSError:
            return no(words.DISK)
        self._list.renew()                             # it stands there at once
        if self._search and self._search.key == key:
            self._end(self._search)
        return Answer(True, "", {"place": text})
