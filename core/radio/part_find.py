# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Find it (feature 4): choose a device of the own network, carry the box through the rooms, and
follow one word from "Very cold" to "Very hot". An experiment: nobody has walked with it yet.

One ear at a time follows the device's hardware address: on 2.4 GHz the sensor board (needs the
addition), else a free USB adapter; on 5 GHz an adapter that hears it. Without any there is less,
only for access points: the Pi's own link to its own one, or a search for networks every three
seconds. The ear is not changed on the way, because another antenna is another scale; only while
it hears nothing may the next one try. A quiet device is asked with ordinary pings to answer,
only while somebody looks.

A device goes to the other band whenever it likes, also while somebody walks. So one that uses
both is looked for on the other band after ten silent seconds. Each ear and each band has its own
scale and its own curve, and what was heard before stays true for them.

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
from typing import (Any, Callable, Deque, Dict, FrozenSet, List, NamedTuple, Optional, Sequence,
                    Set, Tuple)

from core import adapters, airsearch, bands, device_names, ear
from core.device_kinds import ROUTERS
from core.oui import mac_key
from core.radio import adapter, find_words as words, outpost_book, places, protocol
from core.radio.find_list import FindList, names
from core.radio.find_math import WORD_S, Meter, Reading, near
from core.radio.parts import Answer, Part, part

log = logging.getLogger("sentinel.radio")

SEARCH_S, GRACE_S = 600.0, 45.0            # it ends by itself; ``watched`` adds 15 s to the second
FIRST_LINE_S, NEXT_LINE_S = 12.0, 45.0     # so long the board may say nothing about the device:
#                                            after a restart it reports itself within 30 s
LOAN_S = 15.0                              # until the last loan of the adapter is back
ROUND_S, AGAIN_S = 20.0, 60.0              # without a sign, then the next own channel; the second
#                                            where it was heard: it may only be asleep
BAND_S = 10.0                              # ... and so long, when it is known to use both bands
LINK_S = 2.0                               # the driver has no newer value before
SEARCH_EVERY, NO_ANSWER_S = 3.0, 15.0      # looking for networks; so long that may fail
ASK_S, SLOW_S, HOPE_S = 0.5, 5.0, 18.0     # a look at the pings; without a sign for 18 s one
#                                            every 5 s is enough: it is asleep or out of reach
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


def _free_adapter(config, channels: Sequence[int] = ()) -> Tuple[bool, str]:
    """Could an adapter listen now? If not, who has it ("" = there is none)."""
    found = adapter.free(config, FindPart.key, channels)
    return found.ok, found.holder


class _Adapters(NamedTuple):
    """What the adapters could do now."""
    low: Tuple[bool, str]                  # listen on 2.4 GHz; if not, who has the one that could
    high: Tuple[bool, str]                 # ... where the own network is on 5 GHz
    searches: FrozenSet[str]               # the bands on which one can at least look for networks


def _look_at_adapters(config, high: Sequence[int]) -> _Adapters:
    """``high``: the channels of the own network on 5 GHz, the most important one first."""
    return _Adapters(
        _free_adapter(config), _free_adapter(config, high[:1]) if high else (False, ""),
        frozenset(b for b in bands.BANDS
                  if adapters.pick(config, "search", [36 if b == "5" else 1])[0]))


def _seen_in_search(config, mac: str, channel: int,
                    stopping: Callable[[], bool]) -> Tuple[Optional[int], str]:
    """(its strength now, why nothing could be searched). None: it was not heard."""
    said = airsearch.search(config, [channel], stopping)
    rows = [f.dbm for f in said.rows if mac_key(f.bssid) == mac_key(mac)]
    return (rows[0] if rows else None), "" if channel in said.channels else said.why or "-"


Post = Tuple[str, Optional[int]]           # an ear and its channel
_MOVED_ON = object()                       # this adapter cannot go to the channel that is next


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
    ears: List[Post]                       # the next ones to try
    remark: str = ""                       # what is to be known until it is heard
    restarts: int = 0                      # of the board, as far as we have seen
    ear: str = ""
    channel: Optional[int] = None          # where the ear listens
    turn: int = 0                          # counts the ears: what an earlier one says is old
    here: bool = False                     # has this ear heard it here?
    on: Set[str] = field(default_factory=set)      # the bands on which was listened ...
    heard_on: Set[str] = field(default_factory=set)        # ... and on which it was heard
    left: Dict[int, float] = field(default_factory=dict)   # channel -> when it was given up
    failed: Set[Tuple[str, Optional[str]]] = field(default_factory=set)    # (ear, band)
    meters: Dict[Tuple[str, Optional[str]], Meter] = field(default_factory=dict)
    opened: float = 0.0                    # the present ear
    meter: Meter = field(default_factory=Meter)
    reading: Reading = Reading()
    sign: Optional[float] = None           # its last sign of life, also without a strength
    line: Optional[float] = None           # the board's last line about it
    restarted: Optional[float] = None      # the board, while it was the ear
    lent: bool = False                     # the adapter was asked for
    tuned: float = 0.0                     # when the adapter began on this channel
    led: Set[int] = field(default_factory=set)     # channels to which its frames led us
    proven: Optional[int] = None           # it was heard here, on the channel of its access point
    receiver: str = ""                     # to whom it spoke last (adapter only)
    read: float = 0.0                      # when the link was asked last, or a search began
    offline: bool = False                  # the link is lost ...
    elsewhere: bool = False                # ... or goes to another access point
    asked: float = 0.0                     # when the pings were looked at last
    slow: float = 0.0                      # the next single ping
    refused: str = ""                      # why the box sent none of them
    note: str = ""
    over: bool = False
    heard: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=400))


@part
class FindPart(Part):
    key, title, order = "find", "Find it", 40
    ears = bands.BANDS

    def __init__(self, box) -> None:
        super().__init__(box)
        self._search: Optional[_Search] = None
        self._count = 0
        self._ended: Optional[dict] = None
        self._ended_at = 0.0
        self._list = FindList(box)
        self._free: Optional[Tuple[bool, str]] = None  # _Adapters.low; None = not known
        self._far: Optional[Tuple[bool, str]] = None   # ... and .high
        self._searches: Optional[FrozenSet[str]] = None        # ... and .searches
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
        if self.box.home().channels("5"):
            self._look_for_adapter(mono)               # may the search go to the other band?
        if mono - s.began >= SEARCH_S:
            return self._end(s, words.TIME_UP)
        if mono - s.looked >= GRACE_S:
            return self._end(s, words.NOBODY)
        if s.ear == "board":
            self._keep_board(s, mono)
        elif s.ear == "adapter":
            self._keep_adapter(s, mono)
        elif s.ear == "search":
            self._keep_search(s, mono)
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
        if source in ("link", "search"):               # they can follow access points only
            rows = [r for r in rows if source == "link" and r["key"] in devices.linked
                    or self._can_search(devices.points.get(r["key"]))]
        # "Look again" is offered while something can follow it, so also when the scan is over.
        ended = self._ended and {**self._ended, "again": bool(source) and any(
            r["key"] == self._ended["key"] for r in rows)}
        target = None
        if s is not None:
            source, state, level, why = s.ear, "ok", "note", ""
            headline = words.headline(s.name or s.ip or s.what)
            target = {"id": s.id, "key": s.key, "name": s.name, "what": s.what, "ip": s.ip,
                      "place": devices.place_of(s.key), "mac": s.mac, "door": s.door}
        return {"state": state, "why": why, "headline": headline, "level": level, "at": now,
                "active": s is not None, "target": target, "by": s.by if s else "",
                "since": s.since if s else None, "source": source,
                "band": bands.band(s.channel) or "" if s else "",
                "note": self._remark(s) if s else self._ears_now(source), "ended": ended,
                "candidates": rows, "places": devices.places, "used": devices.used}

    def pulse(self, now: float) -> Optional[dict]:
        s, mono = self._search, self.box.mono()
        if s is None:
            return None
        word, step, say, hint, mood = words.moment(
            s.meter, s.reading, mono, silent=None if s.sign is None else mono - s.sign,
            waited=mono - (s.opened if len(s.on) < 2 else s.began),
            link=s.ear in ("link", "search"), five="5" in s.on,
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
        if any(map(self._can_search, self._list.points.values())):
            return "search", "not_installed", "none", "Only access points", words.POINTS_ONLY
        return "", "unavailable", "warn", headline, why

    def _ears_now(self, source: str) -> str:
        """Which ear would listen, and what there is for 5 GHz, if the own network is there."""
        said = words.EARS[source]
        if source not in ("board", "adapter") or not self.box.home().channels("5") \
                or self._far is None or self._far[1]:
            return said
        return f"{said} {words.BOTH}" if self._far[0] else f"{said} {self._lack('5')}"

    def _lack(self, band: str) -> str:
        only = band in (self._searches or ())
        return (adapters.ONLY_SEARCHED if only else adapters.NO_EAR)[band]

    def _can_search(self, channel: Optional[int]) -> bool:
        return bands.band(channel) in (self._searches or ())

    @staticmethod
    def _remark(s: _Search) -> str:
        """What stands below the meter: why nobody asks the device, else where the box listens
        now, when that is not where one would think."""
        return s.note or ("" if s.here else s.remark)

    # --- with what ---------------------------------------------------------------
    def _board_hears(self, channel: Optional[int]) -> bool:
        """Can the board follow somebody on this channel (None: not known)?"""
        board = self.box.board
        return bool(board.talking and board.addition and not board.addition.trial
                    and not board.fault and channel in (None, board.channel))

    def _adapter_hears(self, channel: Optional[int] = None) -> bool:
        """Not known yet counts as yes: whoever asks for it hears of it."""
        free = self._far if bands.band(channel) == "5" else self._free
        return not self.box.scanning() and (free is None or free[0])

    def _begin_on(self, channel: Optional[int]) -> Optional[int]:
        """Where an adapter begins on 2.4 GHz, when the channel is not known."""
        link = self.box.home().link
        return channel or (link.low if link else None) or next(
            iter(bands.split(self._list.own_channels())["2.4"]), None)

    def _posts(self, d, radio: str, channel: Optional[int], door: bool) -> List[Post]:
        """The ears that can follow this address now, the best one first."""
        point, five, out = door or d.kind in ROUTERS, bands.band(channel) == "5", []
        if five and self._adapter_hears(channel):
            out.append(("adapter", channel))
        if five and not point:                         # it may come to 2.4 GHz
            channel = None
        if not five or not point:
            here = self.box.board.channel
            # The first ear takes the board at once: another feature may have it.
            if self._board_hears(channel) and (out or self.box.track(self.key, radio)):
                out.append(("board", here))
            if (not five or not out) and self._adapter_hears() \
                    and (begin := self._begin_on(channel)):
                out.append(("adapter", begin))
        link = self.box.home().link
        if not door and link and self._list.linked_radio(d):
            out.append(("link", link.channel))
        if point and not self.box.scanning() and (
                self._can_search(channel) or five and self._searches is None):
            out.append(("search", channel))
        return out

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
        if mono - self._free_at > FREE_S:
            self._free = self._far = None              # plugged in, or given back, by now?
        high = self.box.home().channels("5")
        if mono >= self._free_due and self.box.watched(self.key) and not self.box.scanning() \
                and (high or not self._board_hears(None)) \
                and self.box.job("find adapter", lambda: _look_at_adapters(
                    self.box.config, high), self._have_looked):
            self._free_due = mono + FREE_EVERY

    def _have_looked(self, result: Any, error: Optional[Exception]) -> None:
        self._free, self._far, self._searches = (None, None, None) if error else result
        self._free_at = self.box.mono()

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
            self._free = self._far = None              # an adapter may be there by now
        point = door or d.kind in ROUTERS
        ears = self._posts(d, radio, channel, door)
        if not ears:
            return no(self._why_not(channel, point))
        if s:
            self._end(s)                               # from the device to its hotspot, or back
        self._count, self._ended = self._count + 1, None
        name, what = names(d)
        self._search = s = _Search(
            self._count, d.key, name, what, d.ip, radio, door, point, by, self.box.now(), mono,
            mono, ears, words.NOT_THERE if not point and bands.band(channel) == "5"
            and bands.band(ears[0][1]) != "5" else "")
        self._open(s, mono)
        return Answer(True, "", {"id": s.id})

    def _why_not(self, channel: Optional[int], point: bool) -> str:
        here = self.box.board.channel
        if bands.band(channel) == "5" and not self.box.scanning() \
                and (point or not self._board_hears(None)):
            who = self._far[1] if self._far else ""
            said = words.busy(who) if who else \
                words.not_heard_on(channel, point, self._lack("5"))
            return said[:1].lower() + said[1:]
        if self._board_hears(None):
            return words.FOLLOWING if channel in (None, here) or bands.band(channel) == "5" else \
                words.other_channel(channel, here)
        if self._adapter_hears():
            return words.NO_CHANNEL
        headline, why = self._deaf()
        return f"nothing can listen now. {why}" if headline == words.NOTHING \
            else why[:1].lower() + why[1:]

    def _open(self, s: _Search, mono: float) -> None:
        s.turn += 1                                    # first: the thread drops the old ones
        (s.ear, s.channel), s.lent = s.ears.pop(0), False
        s.opened, s.line, s.restarted = mono, None, None
        self._begin(s, new=False)
        if s.ear == "board":
            s.restarts = self.box.board.restarts
            self.box.need_addition(self.key, True)
            if not self.box.track(self.key, s.mac):
                self._lost(s, f"Stopped: {words.FOLLOWING}")
        elif s.ear == "link" and self.box.home().link:
            s.mac = self.box.home().link.bssid         # it measures this radio of the router only

    @staticmethod
    def _begin(s: _Search, new: bool) -> None:
        """The ear listens at another place: with the scale of that. ``new``: what it has heard
        on this band so far was perhaps from beside the channel."""
        post = s.ear, bands.band(s.channel)
        s.heard.clear()
        s.here = False
        s.on.add(post[1] or "")
        if new or post not in s.meters:
            s.meters[post] = Meter(near(s.ear, s.channel))
        s.meter, s.reading = s.meters[post], Reading()

    def _close(self, s: _Search) -> None:
        if s.ear == "board":
            self.box.track(self.key, "")
            self.box.need_addition(self.key, False)

    def _lost(self, s: _Search, why: str) -> None:
        """The present ear cannot go on. As long as it has heard nothing the next one may try;
        after that another antenna would be another scale."""
        s.failed.add((s.ear, bands.band(s.channel)))
        s.ears = [e for e in s.ears if (e[0], bands.band(e[1])) not in s.failed]
        if not s.here and s.ears:
            self._close(s)
            self._open(s, self.box.mono())
        else:
            self._end(s, why)

    def _end(self, s: _Search, why: str = "", by: str = "") -> None:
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
                           "door": s.door, "why": why, "by": by, "at": self.box.now()}

    # --- where to listen, while nothing is heard ----------------------------------------
    def _go_round(self, s: _Search, mono: float) -> None:
        """It may be on another own channel, or on the other band by now."""
        quiet = mono - max(s.opened, s.tuned, s.sign or 0.0)
        if s.door or quiet <= BAND_S or self.box.scanning():
            return
        own, ways = self._list.own_channels(), []
        for place, channel in enumerate([c for c in own if c > (s.channel or 0)] + own):
            ear_ = "" if channel == s.channel else self._ear_for(s, channel)
            if ear_ and quiet > self._patience(s, channel):
                ways.append((s.left.get(channel, 0.0), place, ear_, channel))
        if ways:                                       # first where it was not for the longest time
            self._go(s, *min(ways)[2:], mono)

    def _ear_for(self, s: _Search, channel: int) -> str:
        """The one that can go on there, "" for none."""
        band, here = bands.band(channel), bands.band(s.channel)
        if s.talks and band != here:
            return ""                                  # a radio of the router stays on its band
        if band == "5" and s.ear != "adapter" and not self._far:
            return ""                                  # an ear that hears is not left on a guess
        if band != here and self._board_hears(channel) and ("board", band) not in s.failed:
            return "board"
        return "adapter" if self._adapter_hears(channel) and ("adapter", band) not in s.failed \
            else ""

    def _patience(self, s: _Search, channel: int) -> float:
        """So long it may be silent before the box tries this channel."""
        other = bands.band(channel) != bands.band(s.channel)
        d = self.box.known().by_key(s.key)
        if other and (s.heard_on | (self._list.heard_on(d) if d else set())) >= set(bands.BANDS):
            return BAND_S
        if s.ear == "board" and s.sign is not None:    # it hears best, and has heard it
            return AGAIN_S if other else float("inf")
        return AGAIN_S if s.proven == s.channel else ROUND_S

    def _go(self, s: _Search, ear_: str, channel: int, mono: float) -> None:
        before, other = (s.ear, s.channel), bands.band(channel) != bands.band(s.channel)
        s.left[s.channel] = mono
        s.ears = [before, *(e for e in s.ears if e != before)]     # when nobody can listen there
        if other:
            s.remark = words.NOW_ON[bands.band(channel)]
        if ear_ == s.ear:
            self._tune(s, channel, mono)
        else:
            self._close(s)
            s.ears.insert(0, (ear_, channel))
            self._open(s, mono)

    # --- the four ears ---------------------------------------------------------------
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
        else:                                          # the board itself cannot go anywhere
            s.channel = board.channel
            self._go_round(s, mono)

    def _keep_adapter(self, s: _Search, mono: float) -> None:
        if s.lent:
            self._go_round(s, mono)
        elif self.box.scanning():
            self._lost(s, words.SCAN)
        elif self.box.adapter(self.key, self._listen(s), partial(self._returned, s, s.turn),
                              channel=s.channel):
            s.lent, s.tuned = True, mono
        elif mono - s.opened > LOAN_S:                 # the loan before this one is still out
            self._lost(s, words.IN_USE)

    def _listen(self, s: _Search) -> Callable[[str], None]:
        """The work for the adapter's thread: hear this one address until the search or the
        loan is over, and move to another channel when ``tick`` has chosen one."""
        tuned, turn = s.channel, s.turn                # the base has put it there

        def each(frame: ear.Frame) -> None:
            if s.channel == tuned and s.turn == turn:  # else it is from before the move
                self.hear(frame.dbm, frame.receiver, s)

        def over() -> bool:
            return s.over or s.turn != turn or self.box.stopping()

        def work(iface: str) -> Any:
            nonlocal tuned
            while True:
                # Of an access point only the beacons: a download would look like a step away.
                ear.tap(iface, each, lambda: over() or s.channel != tuned, senders=[s.mac],
                        beacons=s.talks)
                wanted = s.channel
                if over() or wanted == tuned:
                    return None
                if not adapter.tune(iface, wanted):
                    return _MOVED_ON                   # another one has to, if there is one
                tuned = wanted
        return work

    def _returned(self, s: _Search, turn: int, result: Any, error: Optional[Exception]) -> None:
        """The adapter was given back. While it is still the ear, that needs a reason."""
        if self._search is not s or s.turn != turn:
            return
        if result is _MOVED_ON and not self.box.scanning():
            s.lent, s.opened = False, self.box.mono()
        elif isinstance(error, adapter.NoAdapter):
            self._lost(s, f"Not started. {error}")
        elif error is not None:
            log.warning("radio: Find it cannot listen with the adapter: %s", error)
            self._lost(s, words.DEAF)
        elif self.box.scanning():
            self._lost(s, words.SCAN)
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

    def _keep_search(self, s: _Search, mono: float) -> None:
        if self.box.scanning():
            self._lost(s, words.SCAN)
        elif mono - max(s.opened, s.line or 0.0) > NO_ANSWER_S:
            self._lost(s, words.NO_SEARCH)
        elif mono - s.read >= SEARCH_EVERY and self.box.job(
                "find search", partial(_seen_in_search, self.box.config, s.mac, s.channel,
                                       self.box.stopping), partial(self._searched, s, s.turn)):
            s.read = mono

    def _searched(self, s: _Search, turn: int, result: Any, error: Optional[Exception]) -> None:
        if s.turn != turn or error is not None or result[1]:
            return
        s.line = self.box.mono()                       # there was a search, whatever it heard
        if result[0] is not None:
            s.heard.append(result[0])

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
                s.proven = s.channel
                s.led.discard(s.channel)
            elif point and point.channel and point.channel not in s.led \
                    and bands.band(point.channel) == bands.band(s.channel):
                s.led.add(point.channel)
                self._tune(s, point.channel, mono)
                return
        if heard:
            s.sign, s.here = mono, True
            s.heard_on.add(bands.band(s.channel) or "")
            s.meter.add(mono, heard)
        s.reading = s.meter.read(mono)

    def _tune(self, s: _Search, channel: int, mono: float) -> None:
        s.channel, s.tuned = channel, mono             # first: the thread drops the old ones
        self._begin(s, new=s.proven is None)           # else the walk so far stays true

    def _ask(self, s: _Search, mono: float) -> None:
        """Have the device answer small pings, so that there is something to hear."""
        if s.talks:
            s.note = words.OTHER_POINT if s.elsewhere else \
                words.EARS[s.ear] if s.ear in ("link", "search") else ""
            return
        if mono - s.asked < ASK_S:
            return
        s.asked = mono
        ip, why = ip_now(s.mac, s.ip, neighbours())
        if not self.box.settings.find_ping:
            ip, why = "", words.PINGS_OFF
        rate = self._pace(s, mono) if ip and self.box.watched(self.key) else 0
        if rate:
            s.refused = self.box.ping(self.key, ip, rate)[1]
        else:
            self.box.ping(self.key, "")
        why = why or s.refused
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
            text = outpost_book.write_down(self.box.config, key, text, self.box.now())
        except ValueError as e:
            return no(f"{str(e).rstrip('.')}.")
        except OSError:
            return no(words.DISK)
        self._list.renew()                             # it stands there at once
        if self._search and self._search.key == key:
            self._end(self._search)
        return Answer(True, "", {"place": text})
