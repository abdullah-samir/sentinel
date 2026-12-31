# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors, day and night: which of our own devices offer a hotspot of their own?

The scans and the ears tell one story. The saved scans hear all channels, and they are the memory:
a worker thread reads them whenever they, the address book or the own access points have changed
(``doors_runs``). Between two scans the board, if it has the addition, hears one channel of
2.4 GHz, and an adapter that stays on 5 GHz hears one there: their rosters are judged here by the
same rules (``doors_rules``), each by itself, because each says who was heard in ITS half minute.
What becomes an event, and only once, is decided in ``doors_watch``; every sentence about a door
comes from ``doors_words``.

This part only listens to what others have heard. It has no command for the board, borrows no
adapter and asks no device, so a door stays on the screen whether the board is there or not.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field, replace
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

from core import bands
from core.radio import doors_words as words
from core.radio import files, protocol, settings
from core.radio.doors_rules import APART, LEVELS, Door, Heard, Index, Spot, hotspots, index, \
    octets
from core.radio.doors_runs import Judged, Looks, Story, checked_of, could_not, in_network, \
    judge, key_of, question_of, stories
from core.radio.doors_watch import FLOOD_TIME, HEARD_NOW, Event, Watch
from core.radio.parts import Answer, Part, part

log = logging.getLogger("sentinel.radio")

READ_EVERY = 5.0                           # seconds between two looks for new results
RETRY = 60.0                               # after the results could not be read
PART_LATE, ROSTER_LONG = 1.0, 5.0          # a roster is whole so long after its last part,
#                                            or so long after its first
JOINED = 60.0                              # a device that sent data so lately is connected
BOTH = 300.0                               # connected and a hotspot, twice within this time
CLOSED = 45.0                              # a hotspot missed by two rosters in a row: a line
#                                            of a single one can be lost
AWAY_MAX = 1800.0                          # longer than any restart of a router
EAR_HEARS = 90.0                           # an ear listens: a roster comes every 30 s
SHOWN = 86400.0                            # a hotspot that no scan has heard
CROWD_SHOWN = 3600.0                       # many at once, as one line
DOORS_MAX, EARLIER_MAX = 64, 20
SAVE_AGAIN, SAVE_OFTEN = 60.0, 300.0       # not sooner after the last time; after a failure
SAVE_LAST = 6 * 3600.0                     # when nothing changed but "last heard"


@dataclass(frozen=True)
class News:
    """A scan that nobody has told of yet."""
    at: float                              # when it listened
    doors: Tuple[Door, ...]
    connected: Mapping[str, float]         # who was in the own network, and when
    own_heard: bool


@dataclass(frozen=True)
class Scans:
    """What the saved scans say, made on the worker thread."""
    stories: Tuple[Story, ...]
    newest: Optional[Judged]
    problem: str                           # why a newer one could not listen
    news: Tuple[News, ...]
    end: float                             # when the newest one ended, 0 when there is none
    devices: Mapping[str, Any]             # address -> device, of those that are looked for
    book: Index


def read_scans(looks: Looks, known, home, looked: Optional[float]) -> Scans:
    """Slow. ``looked``: scans that ended later are news; None: none is."""
    all_, book = looks.read(), index(known.devices)
    told, newest = stories(all_, known, home)
    news = []
    for look in reversed(all_):
        if look.listened and looked is not None and look.end > looked:
            judged = judge(look, known, home, book)
            news.append(News(look.when, judged.doors, in_network(look, home), judged.own_heard))
    return Scans(tuple(told), newest, could_not(all_), tuple(news),
                 max((k.end for k in all_), default=0.0),
                 {d.mac: d for d in known.devices if d.mac and d.here is not False}, book)


@dataclass(frozen=True, slots=True)
class Live:
    """A hotspot as an ear between the scans has heard it."""
    door: Door
    first: float                           # the time of day, fixed when it was noted
    last: float
    mono: float                            # ``last`` by the steady clock


@dataclass
class Coming:
    """The roster of an ear, while its lines come in."""
    first: float                           # when it began
    last: float = 0.0
    rows: Dict[str, protocol.Station] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Joined:
    """A device that has exchanged encrypted data with an access point."""
    mono: float
    ap: str
    rssi: Optional[int]
    ear: str


@dataclass
class Burst:
    """Many hotspots at once, which are one story."""
    kind: str                              # router | copies | many
    count: int
    at: float
    mono: float


@dataclass(frozen=True)
class Shown:
    """One hotspot, from both ears: what ``doors_words.entry`` needs."""
    key: str
    door: Door
    last: float
    more: Mapping[str, Any]

    def entry(self) -> dict:
        return words.entry(self.door, last=self.last, **self.more)


@part
class DoorsPart(Part):
    key, title, order = "doors", "Side doors", 60
    ears = ("2.4", "5")

    def __init__(self, box) -> None:
        super().__init__(box)
        self._watch = Watch()
        self._looks = Looks(box.config)
        self._looked: Optional[float] = None           # the end of the newest scan told of
        self._scans: Optional[Scans] = None            # None: not read yet
        self._failed = False
        self._mark: Optional[tuple] = None             # what the reading was made from
        self._since = 0.0
        # the ears, by band: the board and an adapter on 5 GHz
        self._coming: Dict[str, Coming] = {}
        self._joined: Dict[str, Joined] = {}           # by the device's address
        self._both: Dict[str, Tuple[int, float]] = {}  # device -> how often it was connected
        #                                       while its hotspot was heard, and when at last
        self._live: Dict[str, Live] = {}
        self._back: Dict[str, float] = {}              # door -> when its device was back
        self._met: Dict[str, float] = {}               # device -> when it was last heard
        #                                       connected
        self._own: Dict[str, Tuple[float, bool]] = {}  # band -> when its last roster came, and
        #                                       was the own access point in it?
        self._linked = False                           # had the Pi a Wi-Fi connection?
        self._burst: Optional[Burst] = None
        self._question: Optional[dict] = None
        self._due = {"read": 0.0, "minute": 0.0}
        # the card and the screen
        self._saved: tuple = ()
        self._saved_at = self._save_from = 0.0
        self._view: Optional[dict] = None
        self._sign: tuple = ()

    # --- the engine calls --------------------------------------------------------
    def start(self) -> None:
        now, mono = self.box.now(), self.box.mono()
        kept = self.box.load("doors", {})
        kept = kept if isinstance(kept, dict) and kept.get("v") == 1 else {}
        self._watch = Watch(kept.get("cases"), now - mono, mono)
        self._looked = files.number(kept.get("looked"))
        back = kept.get("back") if isinstance(kept.get("back"), dict) else {}
        self._back = {k: at for k, at in back.items() if files.number(at) is not None}
        self._since, self._saved, self._saved_at = now, self._state(), mono
        self._due["minute"] = mono + 60

    def frame(self, f: dict, at: float) -> None:
        said = self.box.said
        if isinstance(said, protocol.Roster):
            mono = self.box.mono()
            coming = self._coming.setdefault(getattr(self.box, "ear", "2.4"), Coming(mono))
            coming.rows.update((s.mac, s) for s in said.stations)
            coming.last = mono

    def tick(self, now: float) -> None:
        mono = self.box.mono()
        for ear, coming in list(self._coming.items()):
            if mono - coming.last >= PART_LATE or mono - coming.first >= ROSTER_LONG:
                del self._coming[ear]
                self._look(ear, coming.rows.values(), now, mono)
        if mono >= self._due["read"]:
            self._due["read"] = mono + READ_EVERY
            self._read()
        if mono >= self._due["minute"]:
            self._due["minute"] = mono + 60
            self._minute(mono)

    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb != "mine":
            return super().act(verb, args, by)
        bssid, yes = args.get("bssid"), args.get("yes")
        if self._question is None or bssid != self._question["bssid"]:
            return Answer(False, "This access point is not in question any more.")
        if not isinstance(yes, bool):
            return Answer(False, "Is it yours? Answer yes or no.")
        try:
            settings.is_mine(self.box.config, bssid, yes)
        except OSError:
            return Answer(False, "The answer could not be saved.")
        self._question = self._view = None
        return Answer(True, "Noted: it is yours." if yes else "Noted: it is not yours.")

    def clock_moved(self, seconds: float) -> None:
        self._since += seconds
        self._live = {k: replace(v, first=v.first + seconds, last=v.last + seconds)
                      for k, v in self._live.items()}
        self._back = {k: at + seconds for k, at in self._back.items()}
        self._met = {m: at + seconds for m, at in self._met.items()}
        if self._burst:
            self._burst.at += seconds
        self._watch.clock_moved(seconds)
        self._view = None

    def stop(self) -> None:
        if self._watch.cases or self._state() != self._saved:
            self._store()

    # --- the scans ---------------------------------------------------------------
    def _read(self) -> None:
        """Have the results read again if anything they are judged by has changed."""
        known, home = self.box.known(), self.box.home()
        if not known.ready or not home.ready or (self._scans and self.box.scanning()):
            return                             # a running scan rewrites its result all the time
        try:
            changed = os.stat(self.box.config.results_dir).st_mtime_ns
        except OSError:
            changed = 0
        mark = (changed, sorted(home.points), home.names, home.own, home.not_mine)
        if self._mark and self._mark[0] == mark and self._mark[1] is known:
            return
        looks, looked = self._looks, self._looked
        if self.box.job("doors", lambda: read_scans(looks, known, home, looked),
                        self._have_read):
            self._mark = (mark, known)

    def _have_read(self, scans: Optional[Scans], error: Optional[Exception]) -> None:
        now, mono = self.box.now(), self.box.mono()
        self._view = None
        if scans is None:
            if not self._failed:
                log.warning("side doors: the results cannot be read (%s: %s)",
                            type(error).__name__, error)
            self._failed, self._mark, self._due["read"] = True, None, mono + RETRY
            return
        self._scans, self._failed = scans, False
        self._refresh(scans.devices)
        self._question = question_of(scans.newest, {*self.box.settings.mine,
                                                    *self.box.settings.not_mine})
        events: List[Event] = []
        self._router(mono)
        for n in scans.news:
            away = self._watch.away_since
            if n.own_heard and away is not None and n.at + mono - now >= away:
                self._watch.deaf()             # it is on the air, only not where the ears are
            self._came_back(n.connected, {key_of(d) for d in n.doors})
            # What an ear heard of a hotspot since the device answered the scan is newer.
            cases, steady = self._watch.cases, mono - now
            back = {m for m, at in n.connected.items()
                    if m not in cases or cases[m].last < at + steady}
            events += self._watch.look(min(mono, n.at + steady), n.doors, back, "scan")
        self._looked = min(max(self._looked or 0.0, scans.end), now) or now
        self._tell(events, mono)
        self._save(mono)

    def _refresh(self, devices: Mapping[str, Any]) -> None:
        """A device may have another name now, or be gone from the address book."""
        live = {}
        for key, heard in self._live.items():
            door = heard.door
            ours = [devices.get(d.mac) for d in (door.one_of or (door.device,))]
            if all(ours):
                live[key] = replace(heard, door=replace(
                    door, one_of=tuple(ours)) if door.one_of else replace(door, device=ours[0]))
        self._live = live
        keys = live.keys() | {key_of(s.door) for s in self._scans.stories}
        self._back = {k: at for k, at in self._back.items() if k in keys}

    # --- the ears between the scans ----------------------------------------------
    def _look(self, ear: str, rows: Collection[protocol.Station], now: float, mono: float
              ) -> None:
        """A roster is whole: which hotspots of our devices are in it?"""
        if self._scans is None:
            return                             # nobody knows yet whom to look for
        home = self.box.home()
        for s in rows:                         # only data proves a connection
            if s.data and s.bssid and not s.ap:
                old = self._joined.get(s.mac)
                self._joined[s.mac] = Joined(mono, s.bssid, _calm(
                    old.rssi if old and old.ear == ear else None, s.rssi), ear)
        self._joined = {m: j for m, j in self._joined.items() if mono - j.mono <= JOINED}
        ours = {ap for ap in {j.ap for j in self._joined.values()} if home.tie(ap)}
        # Back is only who has sent data now: older data may be from before the hotspot.
        connected = {mac: now for mac, j in self._joined.items() if j.ap in ours and j.mono == mono}
        self._own[ear] = mono, any(s.ap and s.mac in home.points and _alive(s) for s in rows)
        self._router(mono)
        doors = self._doors_in(ear, rows, home, now, mono)
        for door in doors:
            key, at = key_of(door), round(now, 1)
            old = self._live.get(key)
            self._live[key] = Live(door, old.first if old else at, at, mono)
        self._met.update((m, at) for m, at in connected.items() if m in self._scans.devices)
        open_ = {v.door.device.mac for v in self._live.values()
                 if v.door.device and mono - v.mono < CLOSED}
        connected = {mac: at for mac, at in connected.items() if mac not in open_}
        self._came_back(connected, {key_of(d) for d in doors})
        self._tell(self._watch.look(mono, doors, connected, "board"), mono)
        self._save(mono)
        if self._live:
            self._view = None

    def _doors_in(self, ear: str, rows: Collection[protocol.Station], home, now: float,
                  mono: float) -> List[Door]:
        book, strength = self._scans.book, {
            v.door.spot.bssid: v.door.spot.rssi for v in self._live.values()
            if mono - v.mono <= HEARD_NOW}
        # Strangers' access points cannot matter here, so nothing is worked out for them: no
        # rule changes the four middle numbers of an address.
        near = book.keys() | {octets(b)[1:5] for b in home.points}
        spots = [Spot(s.mac, s.ssid, s.channel or 0, s.open, _calm(strength.get(s.mac), s.rssi),
                      bool(s.ssid or s.open is not None), now)
                 for s in rows if s.ap and _alive(s) and octets(s.mac)[1:5] in near]
        # Nor can strangers, unless they use a hotspot of ours: these are counted.
        ours, others = self._scans.devices, {s.bssid for s in spots} - home.points.keys()
        heard = [Heard(mac, j.ap, None, j.rssi, j.ear) for mac, j in self._joined.items()
                 if mac in ours or j.ap in others]
        doors, _others = hotspots(spots, heard, book, home, now=now)
        # A device that comes back closes its hotspot and connects within one roster. It has
        # both at the same time only when that is heard a second time.
        self._both = {m: b for m, b in self._both.items() if mono - b[1] <= BOTH}
        passing = set()
        for mac in {d.device.mac for d in doors if d.device and "joined" in d.signs}:
            times, last = self._both.get(mac, (0, 0.0))
            j = self._joined[mac]
            if j.mono == mono or j.ear != ear and j.mono > last and self._open_since(mac, j.mono):
                times += 1
                self._both[mac] = (times, mono)
            if times < 2:
                passing.add(mac)
        if passing:
            doors, _others = hotspots(spots, [h for h in heard if h.mac not in passing], book,
                                      home, now=now)
        return [self._as_before(d) for d in doors]

    def _open_since(self, mac: str, at: float) -> bool:
        """Was a hotspot of this device heard shortly before ``at``? Then data that another ear
        heard at that time were sent while it was open."""
        return any(v.door.device and v.door.device.mac == mac and 0 < at - v.mono <= JOINED
                   for v in self._live.values())

    def _as_before(self, door: Door) -> Door:
        """Two strengths that were too different stay so until they are clearly alike, or the
        judgement would change with every roster. And a device that was found to have both at
        the same time still has both while it says nothing."""
        old = self._live.get(key_of(door))
        if old and old.door.where == "beside" != door.where:
            return replace(door, where="beside", sure=False, imitated=old.door.imitated,
                           signs=old.door.signs)
        if old is None or "strength" not in old.door.signs or "strength" in door.signs \
                or "joined" not in door.signs or door.spot.rssi is None:
            return door
        j = self._joined[door.device.mac]
        if j.rssi is None or j.ear != bands.band(door.spot.channel or 1) \
                or abs(door.spot.rssi - j.rssi) < APART / 2:
            return door
        return replace(door, imitated=True, sure=False, signs=(*door.signs, "strength"))

    def _came_back(self, connected: Mapping[str, float], heard: Collection[str]) -> None:
        """These devices were in the own network at these times: their doors are closed."""
        newest = {key_of(s.door): (s.last, s.door) for s in self._scans.stories}
        for key, live in self._live.items():
            if key not in newest or live.last >= newest[key][0]:
                newest[key] = live.last, live.door
        for key, (last, door) in newest.items():
            at = connected.get(door.device.mac) if door.device else None
            if at is not None and at >= last and key not in heard and door.where != "beside" \
                    and self._back.get(key, 0.0) < last:
                self._back[key], self._view = round(at, 1), None

    def _router(self, mono: float) -> None:
        """Is the own access point on the air? Without an ear that could hear it, its silence
        means nothing: the board is gone, or the Pi hangs on a cable. With one on each band it is
        there as long as one of them hears it."""
        home = self.box.home()
        linked = home.link is not None
        self._linked = self._linked or linked
        latest = [there for at, there in self._own.values() if mono - at <= EAR_HEARS]
        if any(latest) or linked or self.box.carried():
            self._watch.router(mono, True)
        elif latest or self._linked and not home.router[0]:
            self._watch.router(mono, False)
        else:
            self._watch.deaf()
        # Silent for so long, it has rather moved to a channel that nobody listens on.
        if self._watch.away_since is not None and mono - self._watch.away_since > AWAY_MAX:
            self._watch.deaf()

    def _minute(self, mono: float) -> None:
        if self._scans is None:
            return
        self._router(mono)
        self._tell(self._watch.news(mono), mono)
        self._live = {k: v for k, v in self._live.items() if mono - v.mono <= SHOWN}
        self._save(mono)
        self._view = None                      # "now" and "good" run out with time

    # --- telling -------------------------------------------------------------------
    def _tell(self, events: Sequence[Event], mono: float) -> None:
        if not events:
            return
        self._view = None
        current, earlier = self._merged(mono)
        shown = [s for s in current + earlier if s.door.device and s.door.kind == "hotspot"]
        for kind, level, macs in events:
            mine = [s for s in shown if s.door.device.mac in macs]
            data = {"ids": [s.key for s in mine[:DOORS_MAX]],
                    "devices": list(dict.fromkeys(s.door.device.key for s in mine))[:DOORS_MAX]}
            if kind in ("doors_many", "doors_router_away"):
                title, detail = self._begin_burst(kind, macs, mono)
            elif kind == "door_closed":
                device = self._scans.devices.get(macs[0])
                if device is None:             # it was taken out of the address book
                    continue
                title, detail = f"{words.name_of(device)} is back in your network", ""
            elif mine:
                door = mine[0].entry()
                title = door["title"]
                detail = f"Heard on {words.channel_words(door['channel'])}. " \
                    if door["channel"] else ""
                if self.box.scanning():
                    detail += "A scan is running and may have pushed the device off. "
            else:
                continue
            self.box.event(self.key, kind, level, title,
                           f"{detail}See Radio, Side doors.", **data)

    def _begin_burst(self, kind: str, macs: Collection[str], mono: float) -> Tuple[str, str]:
        cases = [c for c in self._watch.cases.values() if c.mac in macs]
        copies = 2 * sum(c.imitated or c.where == "beside" for c in cases) > len(cases)
        self._burst = Burst("router" if kind == "doors_router_away" else
                            "copies" if copies else "many", len(macs),
                            round(self.box.now(), 1), mono)
        said = words.burst(self._burst.kind, len(macs), self._burst.at)
        return said["title"], "".join(f"{said[k]} " for k in ("means", "todo") if said[k])

    def _burst_now(self, mono: float) -> Optional[dict]:
        b = self._burst
        if b is None:
            return None
        if not self._watch.unsettled(mono) if b.kind == "router" else \
                mono - b.mono > CROWD_SHOWN:
            self._burst = None
            return None
        left = self._watch.crowd("router" if b.kind == "router" else "many", b.mono - FLOOD_TIME)
        if not left:                           # all of them are back
            self._burst = None
            return None
        b.count = max(b.count, left)           # stragglers
        return words.burst(b.kind, b.count, b.at)

    # --- keeping ---------------------------------------------------------------------
    def _state(self) -> tuple:
        return (self._looked, *sorted(self._back.items()),
                *((c.mac, c.told, c.worst) for c in self._watch.cases.values()))

    def _save(self, mono: float) -> None:
        """What must not be told twice goes to the card at once; "last heard" may be old."""
        if mono >= self._save_from and (
                self._state() != self._saved
                or self._watch.cases and mono - self._saved_at >= SAVE_LAST):
            self._save_from = mono + (SAVE_AGAIN if self._store() else SAVE_OFTEN)

    def _store(self) -> bool:
        now, mono = self.box.now(), self.box.mono()
        if not self.box.store("doors", {"v": 1, "looked": self._looked, "back": self._back,
                                        "cases": self._watch.stored(now - mono)}):
            return False
        self._saved, self._saved_at = self._state(), mono
        return True

    # --- showing ---------------------------------------------------------------------
    def view(self, now: float) -> dict:
        sign = (*self._between(), *self._far(), self.box.scanning())
        if self._view is None or sign != self._sign:
            self._sign, self._view = sign, self._build(now, self.box.mono(), *sign)
        return self._view

    def _between(self) -> Tuple[str, Optional[int]]:
        """Who listens between two scans, and on which channel."""
        board = self.box.board
        if not board.open:
            return "board", None
        if not board.talking:                  # just plugged in: its first line may still come
            return "new" if board.last is None and board.fresh else "silent", None
        if board.fault or board.other_version:
            return "fault" if board.fault else "version", None
        if board.addition is None:
            return "new" if board.fresh else "none", None
        if board.addition.on:
            return "on", board.channel
        return "new" if self.box.settings.guard else "off", None

    def _far(self) -> Tuple[Optional[int], str]:
        """The channel of 5 GHz on which an adapter listens now, or why none does."""
        ears = getattr(self.box, "ears", dict)()
        ear = ears.get("5")
        if ear is None:
            return None, ""
        return (ear.channel, "") if ear.on and ear.channel else (None, ear.why)

    def _build(self, now: float, mono: float, state: str, channel: Optional[int],
               five: Optional[int], why: str, scanning: bool) -> dict:
        scans = self._scans
        live = {"state": state, "channel": channel, "five": five,
                "words": words.between(state, channel, five, why)}
        current, earlier = self._merged(mono) if scans else ([], [])
        doors = [s.entry() for s in current[:DOORS_MAX]]
        earlier = [s.entry() for s in earlier[:EARLIER_MAX]]
        checked = checked_of(scans.newest, scans.problem) if scans else None
        if checked:
            checked["how"] = words.how(checked)
        known = len(scans.devices) if scans else 0
        burst = self._burst_now(mono)
        said = words.picture(doors, checked, known, ready=scans is not None,
                             listened=checked is not None, live=live, burst=burst, now=now,
                             earlier=earlier, question=self._question,
                             problem=scans.problem if scans else "")
        if scans is None and self._failed:
            said = self.short("error", "The saved scans could not be read. It is tried again in "
                              "a minute.", "Not working")
        at = max([v.last for v in self._live.values()] + ([checked["at"]] if checked else []),
                 default=self._since)
        return {**said, "at": at, "scanning": scanning, "known": known, "doors": doors,
                "earlier": earlier, "checked": checked,
                "live": live, "burst": burst, "unknown_point": self._question}

    def _merged(self, mono: float) -> Tuple[List[Shown], List[Shown]]:
        """(the doors, the earlier ones), from the scans and from the board."""
        told = {key_of(s.door): s for s in self._scans.stories}
        current, earlier = [], []
        for key in told.keys() | self._live.keys():
            scan, live = told.get(key), self._live.get(key)
            last = max(x.last for x in (scan, live) if x)
            back = min((at for at in (scan and scan.back, self._back.get(key))
                        if at and at >= last), default=None)
            more = {"first": min(x.first for x in (scan, live) if x), "back": back,
                    "now": bool(live and back is None and mono - live.mono <= EAR_HEARS)}
            if scan:
                more.update(seen=scan.seen, looks=scan.looks, minutes=scan.minutes,
                            pushed=scan.pushed)
            device = (live or scan).door.device
            met = max((at for at in (scan and scan.back, self._back.get(key),
                                     device and self._met.get(device.mac)) if at), default=0.0)
            shown = Shown(key, _door(scan, live, met), last, more)
            (current if back is None and (live or scan.current) else earlier).append(shown)
        # One look could not tell which device it is, another one could: one hotspot, one door.
        named = {s.door.spot.bssid for s in current if s.door.device}
        current = [s for s in current if s.door.device or s.door.spot.bssid not in named]
        current.sort(key=lambda s: (LEVELS.index(s.door.level), -s.last, s.key))
        earlier.sort(key=lambda s: (-s.last, s.key))
        return current, earlier


def _calm(before: Optional[int], now: Optional[int]) -> Optional[int]:
    """A strength that does not follow every flutter."""
    return now if before is None else before if now is None else round((2 * before + now) / 3)


def _alive(s: protocol.Station) -> bool:
    """A row stays for five minutes; was this one heard since the last roster?"""
    return s.frames > 0 if s.frames is not None else (s.ago or 0) < 40


def _door(scan: Optional[Story], live: Optional[Live], met: float) -> Door:
    """The worse of two judgements counts, with the strength and the guests heard last. ``met``:
    when the device was last in the own network. After that the scan's "gone" is an old story."""
    if not scan or not live:
        return (live or scan).door
    if live.last > scan.last and met > scan.last + JOINED:     # a scan notes only the minute
        return live.door
    door = min(scan.door, live.door, key=lambda d: (LEVELS.index(d.level), not d.spot.open))
    if live.last < scan.last:
        return door
    spot, heard = door.spot, live.door.spot
    return replace(door, users=live.door.users, spot=replace(
        spot, rssi=heard.rssi if heard.rssi is not None else spot.rssi,
        channel=heard.channel or spot.channel))
