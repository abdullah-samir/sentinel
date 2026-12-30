# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Some 60,000 alarms a day, a handful of cases.

The board repeats an alarm every few seconds for as long as its cause lasts, and nearly every
one names the own access points, which send disconnect messages themselves all day. So the
alarms in the name of an own access point are not a list: they are summed up (:class:`Ledger`)
and shown as one row. A *case* (:class:`Incident`) is only what a person should look at:
messages that did not fit the access point, an unknown one with the network's name, the own one
gone, many invented names, or an alarm that names nobody.

An attack arrives in the middle of the router's own messages, which go on for hours. So its
beginning and end come from the frames that did not fit, not from the alarms; and one such
proof decides, however many harmless ones follow.

Strangers are only counted: no address of theirs is kept, but that of an access point that uses
the network's own name. Pure, no I/O. All times are the steady seconds of the box
(``box.mono()``); they become a time of day for showing and storing only (``offset``).
"""
from __future__ import annotations

import re
from bisect import bisect_left
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Collection, Deque, Dict, List, Mapping, Optional, Set, Tuple

from core import bands, deauth
from core.radio import protocol
from core.radio.files import number
from core.radio.proof_passport import second_point

OWN, ATTACK, GONE, UNCLEAR = "own", "attack", "gone", "unclear"
DISCONNECT, SECOND, AWAY, NAMES = "disconnect", "second", "gone", "names"      # kinds

PAUSE = 60.0               # seconds without an alarm: it is over
AGAIN = 900.0              # the same within so long goes on with its case
JOIN = 10.0                # alarms and frames of so many seconds belong together
DAY = 86400.0
KEEP, KEEP_CLEARED = 50, 10
MANY = 4                   # unknown access points with one own name: a big network
BESIDE = 8                 # cases of access points beside an own one, for one name
TRIES = 3                  # proofs that decided nothing, before the board is asked less often
FEW = 6                    # so few alarms in ten minutes need no check of their own
BUSY = 30                  # alarms of one own device in ten minutes: no device leaves so often
SLOT, SLOTS, SOURCES = 600.0, 144, 40      # the ledger: ten minutes, a day, addresses a slot
CHECKS = 3000              # of one address: two a minute for a day

# Groups of alarms that are only counted; too many about own devices are a case of that kind.
OURS, DEVICES, NETWORKS, TWINS = "ours", "devices", "networks", "twins"
_BY = re.compile(r"\bby (\d{1,6}) BSSIDs")
_RANK = {"bad": 0, "warn": 1, "note": 2, "good": 3}


@dataclass
class Incident:
    """One case, or (with id 0, never listed) the alarms in the name of an own access point."""
    id: int
    kind: str                              # disconnect | second | gone | names | devices
    source: str                            # the address in whose name; "" = none, or several
    first: float
    last: float
    count: int = 1                         # alarms, as the board raised them
    ssid: str = ""
    verdict: str = UNCLEAR
    level: str = "note"                    # note | warn | bad
    signs: List[str] = field(default_factory=list)         # what does not fit, of `judged`
    # The seconds of the frames that were judged, and how many different ones:
    checked: Optional[Tuple[float, float, int]] = None
    asked_too_late: bool = False           # the board had kept nothing of these seconds
    apart: bool = False                    # begins and ends with the frames that did not fit
    judged: Dict[str, Any] = field(default_factory=dict)   # the numbers of its worst verdict
    channel: Optional[int] = None
    open: Optional[bool] = None            # an access point that wants no password
    how: str = ""                          # "" back restarted other many same_address
    by: str = ""                           # who recorded the frames: "board" | "stick" | "scan"
    ended: Optional[float] = None
    seen: bool = False                     # cleared
    told: str = ""                         # the level of the event that is out
    scan: bool = False                     # a scan ran at that time
    lost: bool = False                     # the board fell silent and did not hear its end
    many: int = 0                          # access points in it (how = many), or own devices
    tried: int = 0                         # proofs that decided nothing
    held: float = 0.0                      # it went on when the board fell silent, until then
    proved: float = -1e9                   # when the last frames came that did not fit
    band: str = "2.4"                      # whose ear: "2.4" the board, "5" the stick

    def running(self, now: float) -> bool:
        if self.kind == AWAY:
            return self.ended is None
        return self.ended is None and now - max(self.last, self.held) <= PAUSE

    @property
    def finished(self) -> bool:
        return self.ended is not None

    def over(self, now: float) -> bool:
        """May it be put away? An access point that stays away may be gone for good."""
        return self.ended is not None or self.kind == AWAY and now - self.first > AGAIN


def _numbers(v: deauth.Verdict) -> Dict[str, Any]:
    return {"compared": v.compared, "odd": v.odd, "fitting": v.fitting, "weaker": v.weaker,
            "broadcast": v.broadcast, "one_row": v.one_row}


# --------------------------------------------------------------------------- #
# the sums
# --------------------------------------------------------------------------- #
@dataclass
class Sum:
    """The disconnect alarms in the name of one own access point."""
    source: str
    alarms: int = 0
    checks: int = 0                        # how often kept frames were judged in this time
    own: int = 0                           # ... and showed that it had sent them itself
    apart: int = 0                         # of the alarms: those that belong to a case
    stretches: int = 0                     # ten-minute slots with alarms ...
    covered: int = 0                       # ... and of them those with such an own check
    first: float = 0.0
    last: float = 0.0
    missed: int = 0                        # stretches without, and with more than a few alarms

    @property
    def proven(self) -> bool:
        """It sent them itself: seen wherever there were many, and in most of the others."""
        return self.covered > 0 and not self.missed and 2 * self.covered >= self.stretches


class Ledger:
    """Alarms of the last 24 hours, per ten minutes. In memory only."""

    def __init__(self) -> None:
        # slot -> (own address -> [alarms, in a case, first, last])
        self._slots: Dict[int, Dict[str, list]] = {}
        self._others: Dict[int, Counter] = {}
        self._checks: Dict[str, Deque[Tuple[float, bool]]] = {}     # own address -> when, own?

    def _slot(self, at: float) -> Dict[str, list]:
        n = int(at // SLOT)
        if n not in self._slots:
            self._slots[n], self._others[n] = {}, Counter()
            while len(self._slots) > SLOTS:
                old = min(self._slots)
                del self._slots[old], self._others[old]
        return self._slots.get(n, {})      # {}: older than a day, it is not kept

    def _row(self, at: float, source: str) -> list:
        slot = self._slot(at)
        if source not in slot and len(slot) >= SOURCES:
            source = ""
        return slot.setdefault(source, [0, 0, at, at])

    def add(self, source: str, at: float, group: str = OURS, in_case: bool = False) -> None:
        if group != OURS:
            self._slot(at)
            others = self._others.get(int(at // SLOT))
            if others is not None:
                others[group] += 1
            return
        row = self._row(at, source)
        row[0], row[1] = row[0] + 1, row[1] + in_case
        row[2], row[3] = min(row[2], at), max(row[3], at)

    def move(self, source: str, at: float, count: int) -> None:
        """So many alarms that were already counted turned out to belong to a case."""
        row = self._row(at, source)
        row[1] = min(row[0], row[1] + count)

    def take_back(self, source: str, at: float, count: int) -> None:
        """So many alarms were told twice."""
        row = self._row(at, source)
        row[0], row[1] = max(0, row[0] - count), max(0, row[1] - count)

    def check(self, source: str, at: float, own: bool) -> None:
        if source not in self._checks and len(self._checks) >= SOURCES:
            del self._checks[next(iter(self._checks))]
        self._checks.setdefault(source, deque(maxlen=CHECKS)).append((at, own))

    def others(self, since: float, until: float = float("inf")) -> Counter:
        """How many alarms per group (devices, networks, twins)."""
        out: Counter = Counter()
        for n, counts in self._others.items():
            if (n + 1) * SLOT > since and n * SLOT <= until:
                out.update(counts)
        return out

    def rows(self, since: float, until: float = float("inf")) -> List[Sum]:
        """One row per own address that had alarms. The alarms of a stretch that touches this
        time are counted whole; a check counts only when it was made in this time."""
        out: Dict[str, Sum] = {}
        checks = {source: [c for c in done if since <= c[0] <= until]
                  for source, done in self._checks.items()}
        owns = {source: sorted(at for at, own in done if own) for source, done in checks.items()}
        for n, slot in self._slots.items():
            if (n + 1) * SLOT <= since or n * SLOT > until:
                continue
            for source, (alarms, apart, first, last) in slot.items():
                if last < since or first > until or not alarms:
                    continue
                own = owns.get(source, [])
                s = out.setdefault(source, Sum(source, 0, len(checks.get(source, ())), len(own),
                                               first=first))
                s.alarms, s.apart, s.stretches = s.alarms + alarms, s.apart + apart, \
                    s.stretches + 1
                look = bisect_left(own, first - PAUSE)
                if look < len(own) and own[look] <= last + PAUSE:
                    s.covered += 1
                elif alarms - apart >= FEW:
                    s.missed += 1
                s.first, s.last = min(s.first, first), max(s.last, last)
        return sorted(out.values(), key=lambda s: -s.alarms)


# --------------------------------------------------------------------------- #
# the cases
# --------------------------------------------------------------------------- #
class Book:
    """``tie(mac)`` as ``Home.tie``: "own", "through", "beside" or ""; ``mine(mac)``: is it a
    device of the own network? ``names()``: what the own network is called. ``where(mac)``: the
    band of an own access point."""

    def __init__(self, tie: Callable[[str], str], mine: Callable[[str], bool],
                 names: Callable[[], Collection[str]],
                 where: Callable[[str], str] = lambda mac: "2.4") -> None:
        self.tie, self.mine, self.names, self.where = tie, mine, names, where
        self.ledger = Ledger()
        self.cases: List[Incident] = []                # the newest last
        self.episodes: Dict[str, Incident] = {}        # own address -> its alarms now
        self.sent_itself: Dict[str, Incident] = {}     # own address -> its last "own" proof
        self.by_scan: Dict[str, float] = {}            # ... and when a scan proved it
        self.rowless: Counter = Counter()              # own address -> proofs without a row
        self.receivers: Deque[Tuple[float, Dict[str, int]]] = deque(maxlen=40)
        self.next = 1
        self.young: Collection[str] = ()               # bands on which nothing is learned yet:
        #                                                what is found there is only a note
        self._band = "2.4"                             # of what is being looked at now
        self.dirty = False                             # something is worth storing ...
        self.urgent = False                            # ... now
        self._over: Deque[Tuple[float, str]] = deque(maxlen=500)     # episodes: end, verdict
        self._recent: Dict[str, Deque[float]] = {}     # own address -> its last alarms
        self._kick: Dict[str, Tuple[float, str]] = {}  # band -> the last alarm with an address
        self._standing: Dict[str, Set[str]] = {}       # own name -> own addresses with it
        self._more: Dict[str, float] = {}              # own name -> one more since when
        # (band, own name) -> unknown addresses:
        self._crowd: Dict[Tuple[str, str], Set[str]] = {}
        self._leaving: Dict[str, Deque[float]] = {}    # own device -> its last alarms
        self._loaded: Set[int] = set()                 # cases from before the last start

    # --- alarms -------------------------------------------------------------
    def alarm(self, f: Mapping[str, Any], now: float, scan: bool = False, band: str = "2.4"
              ) -> Optional[float]:
        """One alarm of the board, or for 5 GHz what the stick heard. When its frames should be
        looked at: the seconds that must lie between two such looks; else None."""
        self._band = band
        kind, mac = f.get("type"), protocol.address(f.get("mac"))
        if kind == "deauth_flood_src" and mac:
            return self._disconnect(mac, now, scan)
        if kind in ("deauth_flood_src", "deauth_flood_aggregate"):
            return self._nameless(now, scan)
        if kind == "evil_twin":
            self._twin(mac, protocol.text(f.get("ssid")), f.get("evidence"),
                       _channel(f.get("channel"), band), now, scan)
        elif kind in ("beacon_flood", "beacon_ssid_spam"):
            self._names(now, scan)
        return None

    def _disconnect(self, mac: str, now: float, scan: bool) -> Optional[float]:
        self._kick[self._band] = now, mac
        for c in self.cases:               # the alarm without an address just before was this
            if c.kind == DISCONNECT and not c.source and c.band == self._band \
                    and now - c.first <= JOIN:
                self.ledger.take_back("", now, c.count)
                self.cases.remove(c)
                break
        if not self.tie(mac):
            ours = self.mine(mac)
            self.ledger.add("", now, DEVICES if ours else NETWORKS)
            if ours:
                self._device(mac, now, scan)
            return None
        episode, strange = self.episodes.get(mac), self._strange_one(mac, now)
        if episode is not None and now - episode.last > AGAIN:
            self._put_away(mac)
            episode = None
        if strange is not None:
            strange.count += 1
            strange.scan = strange.scan or scan
        self.ledger.add(mac, now, in_case=strange is not None)
        if episode is None and strange is not None:
            strange.last = max(strange.last, now)      # nothing of its own was going on
            return 20.0
        if episode is None:
            while len(self.episodes) >= SOURCES:       # addresses beside ours can be invented
                self._put_away(min(self.episodes, key=lambda m: self.episodes[m].last))
            episode = self.episodes[mac] = Incident(0, DISCONNECT, mac, now, now, 0,
                                                    band=self._band)
            self._recent[mac] = deque(maxlen=64)
        episode.count, episode.last = episode.count + 1, now
        self._recent[mac].append(now)
        if strange is not None:
            return 20.0
        if episode.checked is None and episode.tried < TRIES:
            return 10.0
        return 20.0 if scan else 60.0      # a scan counts only the checks of its own time

    def _device(self, mac: str, now: float, scan: bool) -> None:
        """A device says goodbye when it leaves. So many times in ten minutes is no leaving, and
        its address can be forged like the router's."""
        self._leaving.setdefault(mac, deque(maxlen=BUSY)).append(now)
        busy = {m for m, at in self._leaving.items() if len(at) == BUSY
                and at[0] >= now - SLOT and now - at[-1] <= SLOT}
        if mac not in busy:
            return
        case = self._latest(lambda c: c.kind == DEVICES, now)
        if case is None:
            case = self._add(DEVICES, mac, self._leaving[mac][0], count=BUSY - 1)
        case.many = max(case.many, len(busy))
        self._touch(case, now, scan)

    def _put_away(self, mac: str) -> None:
        episode = self.episodes.pop(mac)
        self._recent.pop(mac, None)
        self._over.append((episode.last, episode.verdict))

    def _strange_one(self, mac: str, now: float) -> Optional[Incident]:
        """The case of frames that did not fit this access point, while it goes on. The router's
        own alarms name the same address, so without new proof they do not prolong it."""
        return next((c for c in self.cases if c.apart and c.source == mac and c.running(now)
                     and now - c.proved <= PAUSE), None)

    def _nameless(self, now: float, scan: bool) -> float:
        at, mac = self._kick.get(self._band, (-1e9, ""))
        if now - at <= JOIN:               # the same frames, counted a second time by the board
            if mac in self.episodes:
                self.episodes[mac].last = now
            return 10.0 if self.tie(mac) else 60.0
        case = self._latest(lambda c: c.kind == DISCONNECT and not c.source
                            and c.band == self._band, now)
        if case is None:
            case = self._add(DISCONNECT, "", now, count=0)
        self.ledger.add("", now, in_case=True)
        self._touch(case, now, scan)
        return 10.0 if case.tried < TRIES else 60.0

    def _names(self, now: float, scan: bool) -> None:
        case = self._latest(lambda c: c.kind == NAMES and c.band == self._band, now)
        if case is None:
            self.cases = [c for c in self.cases if c.kind != NAMES or c.seen
                          or c.band != self._band]
            case = self._add(NAMES, "", now, count=0)
        self._touch(case, now, scan)

    def _latest(self, fits: Callable[[Incident], bool], now: float) -> Optional[Incident]:
        return next((c for c in reversed(self.cases) if fits(c) and now - c.last <= AGAIN), None)

    def _touch(self, case: Incident, now: float, scan: bool = False) -> None:
        """One more alarm for this case: it goes on, also when it was over or cleared."""
        if case.kind == SECOND and now - case.last > AGAIN:       # it was away meanwhile
            case.first = now
        case.count, case.last = case.count + 1, max(case.last, now)
        case.scan = case.scan or scan
        self._on_again(case)

    def _on_again(self, case: Incident) -> None:
        self._loaded.discard(case.id)
        if case.ended is not None or case.seen:
            case.ended, case.seen, case.lost, self.dirty = None, False, False, True

    # --- access points with the own name -----------------------------------------
    def _twin(self, mac: str, ssid: str, evidence: Any, channel: Optional[int], now: float,
              scan: bool) -> None:
        if not mac or not ssid or ssid not in self.names():
            self.ledger.add("", now, NETWORKS)
            return
        if self.tie(mac) != "own":
            self._second(mac, ssid, channel, now, scan)
            return
        own = self._standing.setdefault(ssid, set())
        own.add(mac)
        if len(own) > 1:                   # two of the own ones share a name: nothing new
            self.ledger.add("", now, TWINS)
        said = _BY.search(evidence) if isinstance(evidence, str) else None
        others = sum(max(1, c.many) for c in self.cases if c.kind == SECOND and c.source not in own
                     and c.ssid == ssid and c.band == self._band and now - c.last <= AGAIN)
        if said is None or int(said[1]) <= max(2, len(own) + others):
            self._more.pop(ssid, None)
        elif now - self._more.setdefault(ssid, now) >= JOIN:
            self._second("", ssid, channel, now, scan)     # its own alarm must have got lost

    def _second(self, mac: str, ssid: str, channel: Optional[int], now: float, scan: bool
                ) -> None:
        # Of one band: an access point has an address on each, so two would count as four.
        mine = [c for c in self.cases if c.kind == SECOND and c.ssid == ssid
                and c.band == self._band and c.how != "same_address"]
        case = next((c for c in mine if c.source == mac and not c.how), None)
        crowd = next((c for c in mine if c.how == "many" and now - c.last <= AGAIN), None)
        if case is None and mac:           # the one more has its address now
            case = next((c for c in mine if not c.source and not c.how), None)
            if case is not None:
                case.source, self.dirty = mac, True
        if case is None:
            tie = self.tie(mac) if mac else ""
            near = [c for c in mine if c.source and bool(self.tie(c.source)) == bool(tie)
                    and not c.how and now - c.last <= AGAIN]
            many = len(near) + 1 >= (BESIDE if tie else MANY)
            if many and crowd is None:     # so many at the same time
                crowd = self._gather(near, ssid, now)
            if crowd is not None and (many or not tie):
                known = self._crowd.setdefault((self._band, ssid), set())
                if mac and len(known) < 200:
                    known.add(mac)
                crowd.many = max(crowd.many, len(known))
                self._touch(crowd, now, scan)
                return
            case = self._add(SECOND, mac, now, count=0, ssid=ssid, level="note" if tie
                             else "warn", judged={"beside": bool(tie), "used": tie == "through"})
        case.channel = channel or case.channel
        self._touch(case, now, scan)

    def _gather(self, cases: List[Incident], ssid: str, now: float) -> Incident:
        """So many access points with one name: they become one case. One that is certainly
        wrong keeps its own."""
        calm = [c for c in cases if c.level != "bad"]
        self._crowd[self._band, ssid] = {c.source for c in cases}
        crowd = self._add(SECOND, "", min((c.first for c in calm), default=now), ssid=ssid,
                          how="many", count=sum(c.count for c in calm))
        self.cases = [c for c in self.cases if all(c is not x for x in calm) and (
            c is crowd or c.how != "many" or c.ssid != ssid or c.band != self._band)]
        return crowd

    def look(self, now: float, heard: Mapping[str, Any], own_open: Callable[[str], Optional[bool]]
             ) -> None:
        """What the board's list of who is there (``box.presence.seen``) adds about the access
        points with the own name: is it still there, on which channel, without a password?"""
        for c in list(self.cases):
            self._band = c.band
            if c.kind == SECOND and c.how == "many":
                self._open_one(c, now, heard, own_open)
            if c.kind != SECOND or c.how or not c.source:
                continue
            there = heard.get(c.source)
            if there is not None:
                c.channel = there.channel or c.channel
                if there.open is not None and there.open != c.open:
                    c.open, self.dirty = there.open, True
                if there.ssid == c.ssid and c.last < there.last and not c.seen:
                    c.last = min(now, there.last)
                    if now - c.last <= PAUSE:
                        self._on_again(c)
            tie = self.tie(c.source)
            c.judged.update(beside=bool(tie), used=tie == "through", own_open=own_open(c.ssid))
            verdict, level = second_point(tie=tie, open_=c.open, own_open=c.judged["own_open"],
                                          two_senders=(), known=1,
                                          hours=(c.last - c.first) / 3600)
            if verdict == OWN:             # marked as the owner's meanwhile
                self.cases.remove(c)
                self.dirty = True
            elif c.verdict != ATTACK:      # a verdict rises and never falls
                self._judge(c, verdict, level)

    def _open_one(self, crowd: Incident, now: float, heard: Mapping[str, Any],
                  own_open: Callable[[str], Optional[bool]]) -> None:
        """One of many that wants no password, while ours does, is a case of its own."""
        if own_open(crowd.ssid) is not False or any(
                c.kind == SECOND and c.ssid == crowd.ssid and c.level == "bad"
                and c.band == crowd.band
                for c in self.cases):
            return
        for mac in self._crowd.get((crowd.band, crowd.ssid), ()):
            there = heard.get(mac)
            if there is not None and there.open and now - there.last <= PAUSE:
                case = self._add(SECOND, mac, there.last, count=0, ssid=crowd.ssid, level="warn",
                                 channel=there.channel, open=True)
                self._judge(case, ATTACK, "bad")
                return

    def same_address(self, bssid: str, ssid: str, signs: Collection[str], now: float,
                     channel: Optional[int] = None, band: str = "2.4") -> None:
        """Two access points seem to use this own address at the same time."""
        self._band = band
        case = next((c for c in self.cases if c.how == "same_address" and c.source == bssid),
                    None)
        if case is None:
            case = self._add(SECOND, bssid, now, count=0, ssid=ssid, how="same_address",
                             level="warn")
        case.last, case.channel = max(case.last, now), channel or case.channel
        self._on_again(case)
        if len(signs) > len(case.signs):
            case.signs = list(signs)
        verdict, level = second_point(tie="own", open_=None, own_open=None, known=0, hours=0,
                                      two_senders=case.signs or ["clocks"])
        if case.verdict != ATTACK:
            self._judge(case, verdict, level)

    def _judge(self, case: Incident, verdict: str, level: str) -> None:
        if self._too_early(case) and level in ("warn", "bad"):
            verdict, level = UNCLEAR, "note"
        if (case.verdict, case.level) != (verdict, level):
            self.urgent = self.urgent or verdict == ATTACK
            case.verdict, case.level, self.dirty = verdict, level, True

    def _too_early(self, case: Incident) -> bool:
        """What is usual on that band is not learned yet. A scan judges by its own recording."""
        return case.band in self.young and case.by != "scan"

    # --- the own access point is gone ----------------------------------------------
    def gone(self, bssid: str, ssid: str, since: float, now: float, band: str = "2.4") -> None:
        self._band = band
        case = next((c for c in reversed(self.cases) if c.kind == AWAY and c.source == bssid
                     and (c.ended is None or now - c.ended <= AGAIN)), None)
        if case is None:
            case = self._add(AWAY, bssid, since, ssid=ssid, count=0)
        elif case.ended is None:
            return
        case.first = case.last = since
        case.verdict, case.how = GONE, ""
        case.level = "note" if self._too_early(case) else "warn"
        case.told = "" if case.told == "back" else case.told      # that it is gone again is news
        self._on_again(case)
        self.dirty = True

    def away(self, bssid: str) -> Optional[Incident]:
        """The case of this access point's absence, while it lasts."""
        return next((c for c in self.cases if c.kind == AWAY and c.source == bssid
                     and c.ended is None), None)

    def back(self, bssid: str, how: str, now: float) -> None:
        """It is heard again. ``how``: "back", "restarted" or "other", as its clock says."""
        case = self.away(bssid)
        if case is not None:
            case.ended = case.last = now
            case.how, case.level, self.dirty = how, "note", True

    def lose(self, case: Incident, listened: float) -> None:
        """Nobody listens to this access point any more: how it ended is not known."""
        case.ended, case.lost, case.level = max(case.first, listened), True, "note"
        case.last, self.dirty = case.ended, True

    # --- proofs -------------------------------------------------------------------
    def proof(self, verdicts: Mapping[str, deauth.Verdict], now: float, by: str = "board",
              late: Collection[str] = ()) -> None:
        """What the judge said about one set of frames, ``by`` whom they were recorded: "board",
        "stick" (on 5 GHz) or "scan". ``first`` and ``last`` of each verdict stand
        on the box's steady clock. Only what was sent in the name of an own access point is
        looked at; a harmless verdict counts only for alarms of the same seconds. ``late``:
        addresses of which the board had only older frames."""
        self._band = "5" if by == "stick" else "2.4"
        for source in late:
            if source in self.episodes:
                self.episodes[source].asked_too_late = self.episodes[source].checked is None
        for source, v in verdicts.items():
            if not self.tie(source):
                continue
            if by == "scan":
                self._band = self.where(source)
            if v.odd_one:
                self._strange(source, v, now, by)
            elif by == "scan":
                if v.verdict == deauth.OWN:
                    self.by_scan[source] = max(v.last, self.by_scan.get(source, v.last))
            elif v.verdict == deauth.OWN:
                self._itself(source, v)
            else:
                if source in self.episodes and v.frames >= 5 and v.one_row is not True:
                    self.rowless[source] += 1
                self._undecided(source)
        if by == "scan":
            return
        for source, e in self.episodes.items():
            if source not in verdicts and e.band == self._band and now - e.last <= JOIN:
                self._undecided(source)
        for c in self.cases:
            if c.kind == DISCONNECT and not c.source and c.band == self._band and c.running(now):
                c.tried += 1

    def _undecided(self, source: str) -> None:
        if source in self.episodes:
            self.episodes[source].tried += 1

    def _itself(self, source: str, v: deauth.Verdict) -> None:
        """The access point had sent these frames itself."""
        self.rowless.pop(source, None)
        e = self.episodes.get(source)
        if e is None:
            strange = next((c for c in self.cases if c.apart and c.source == source
                            and c.ended is None), None)
            if strange is None:
                return
            # From now on the alarms are its own again; else they would keep the case open.
            e = self.episodes[source] = Incident(0, DISCONNECT, source, v.last, v.last, 0,
                                                 band=self._band)
            self._recent[source] = deque(maxlen=64)
        if v.last < e.first - JOIN or v.first > e.last + JOIN:
            e.asked_too_late = e.checked is None
            e.tried += 1
            return
        e.verdict, e.level, e.asked_too_late = OWN, "good", False
        e.checked, e.judged = (v.first, v.last, v.compared), _numbers(v)
        self.sent_itself[source] = Incident(0, DISCONNECT, source, v.first, v.last,
                                            verdict=OWN, checked=e.checked, judged=e.judged,
                                            band=self._band)
        while len(self.sent_itself) > SOURCES:
            del self.sent_itself[next(iter(self.sent_itself))]
        self.receivers.append((v.last, dict(list(v.receivers.items())[:8])))
        self.ledger.check(source, v.last, own=True)

    def _strange(self, source: str, v: deauth.Verdict, now: float, by: str) -> None:
        """Forged or odd frames: they go on with the case of the last quarter of an hour, or
        begin one. It becomes an attack when the signs suffice, and never falls back."""
        since = min(now, v.first if v.odd_first is None else v.odd_first)
        until = min(now, v.last if v.odd_last is None else v.odd_last)
        case = next((c for c in reversed(self.cases) if c.apart and c.source == source
                     and since - c.last <= AGAIN and c.first - until <= AGAIN), None)
        if case is not None and case.seen and (until <= case.last + 1 or by == "scan"
                                               and since <= case.last + PAUSE):
            return                         # the board still keeps what was cleared already
        young = self.episodes.get(source)
        if young is not None and (young.checked is not None or until - young.first > PAUSE
                                  or since > young.last + JOIN or until < young.first - JOIN):
            young = None                   # the access point was busy before
        recent = self._recent.get(source, ())
        if case is None:
            case = self._add(DISCONNECT, source, since, apart=True, level="warn", by=by, count=0)
            case.count = young.count if young else sum(
                1 for t in recent if since - 1 <= t <= until + JOIN)
            self.ledger.move(source, now, case.count)
        elif young is not None and not case.running(now):
            case.count += young.count
            self.ledger.move(source, now, young.count)
        if young is not None:              # these alarms were the attack itself
            del self.episodes[source]
            self._recent.pop(source, None)
        nameless = [c for c in self.cases if c.kind == DISCONNECT and not c.source
                    and (c.band == self._band or by == "scan")
                    and since - JOIN <= c.last and c.first <= until + JOIN]
        case.count += sum(c.count for c in nameless)
        self.cases = [c for c in self.cases if all(c is not n for n in nameless)]
        if by != "scan":
            self.ledger.check(source, until, own=False)
        if until > case.last:
            case.first, case.last = min(case.first, since), until
        if now - case.last <= PAUSE:
            self._on_again(case)
        case.seen, case.proved = False, max(case.proved, until)
        forged = v.verdict == deauth.FORGED
        if (forged, len(v.signs), v.odd) > (case.verdict == ATTACK, len(case.signs),
                                            case.judged.get("odd") or 0) or not case.judged:
            case.signs, case.judged = list(v.signs), _numbers(v)
            case.checked, case.by, self.dirty = (since, until, v.compared), by, True
        if forged:
            self._judge(case, ATTACK, "bad")

    # --- the list -------------------------------------------------------------------
    def _add(self, kind: str, source: str, first: float, **more: Any) -> Incident:
        case = Incident(self.next, kind, source, first, first, band=self._band, **more)
        if self._too_early(case):
            case.level = "note"
        self.next += 1
        self.cases.append(case)
        self.dirty = True
        return case

    def turn(self, now: float, keep: float = 7 * DAY) -> None:
        """Every second: what is over is over, and what is old goes."""
        for c in self.cases:
            if c.ended is None and not c.running(now):
                c.ended, self.dirty = c.last, True
        old = [c for c in self.cases if c.ended is not None
               and now - c.last > (DAY if c.level == "note" and not c.seen else keep)]
        waiting = [c for c in self.cases if not c.seen]
        if len(waiting) > KEEP:            # the harmless ones go first, then the oldest
            waiting.sort(key=lambda c: (_RANK[c.level], -c.last))
            old += waiting[KEEP:]
        old += [c for c in self.cleared()[KEEP_CLEARED:]      # "No attack seen" rests on them
                if c.verdict != ATTACK or now - c.last > DAY]
        if old:
            self.cases = [c for c in self.cases if all(c is not o for o in old)]
            self.dirty = True

    def hold(self, now: float, band: str = "2.4") -> None:
        """The board (or the stick) is silent. That is no pause: what went on stays open for a
        quarter of an hour, then nobody can say how it ended."""
        for c in self.cases:
            if c.kind != AWAY and c.band == band and c.running(now):
                c.held, c.lost = (now, c.lost) if now - c.last <= AGAIN else (c.held, True)

    def listed(self, now: float) -> List[Incident]:
        """What needs a look, the most important first."""
        def place(c: Incident) -> tuple:
            on = c.running(now)
            rank = (0 if on else 1) if c.level == "bad" and c.kind != SECOND else \
                2 if c.level == "bad" or c.kind == SECOND and c.level == "warn" else \
                3 if c.kind == AWAY and c.level == "warn" else 4 if c.level == "warn" else 5
            return rank, -c.last if not on else -c.first, -c.id
        return sorted((c for c in self.cases if not c.seen and not (
            c.kind == DISCONNECT and not c.source and now - c.first < JOIN)), key=place)

    def cleared(self) -> List[Incident]:
        return sorted((c for c in self.cases if c.seen), key=lambda c: -c.last)

    def clear(self, now: float) -> int:
        """Put away what is over; what still goes on stays."""
        over = [c for c in self.cases if c.over(now) and not c.seen]
        for c in over:
            c.seen, self.dirty = True, True
        return len(over)

    def by_id(self, number_: Any) -> Optional[Incident]:
        return next((c for c in self.cases if c.id == number_ and not c.seen), None)

    def drop(self, case: Incident) -> None:
        self.cases = [c for c in self.cases if c is not case]
        self.dirty = True

    def today(self, now: float) -> Dict[str, Any]:
        """The last 24 hours by verdict, and when the last attack was (steady seconds)."""
        verdicts = [c.verdict for c in self.cases if now - c.last <= DAY]
        verdicts += [v for at, v in self._over if now - at <= DAY]
        verdicts += [e.verdict for e in self.episodes.values() if now - e.last <= DAY]
        count = Counter(verdicts)
        attacks = [c.last for c in self.cases if c.verdict == ATTACK]
        return {**{v: count[v] for v in (ATTACK, OWN, GONE, UNCLEAR)},
                "last": max(attacks) if attacks else None}

    def goes_to(self, now: float) -> str:
        """The device that got at least half of the judged messages, "" for none."""
        to: Counter = Counter()
        for at, receivers in self.receivers:
            if now - at <= DAY:
                to.update(receivers)
        mac, most = to.most_common(1)[0] if to else ("", 0)
        return mac if sum(to.values()) >= 20 and most * 2 >= sum(to.values()) else ""

    # --- through a restart -------------------------------------------------------------
    def dump(self, offset: float) -> List[dict]:
        """The cases as plain JSON, with times of day."""
        def day(at: Optional[float]) -> Optional[float]:
            return None if at is None else round(at + offset, 1)
        out = []
        for c in self.cases:
            row = {k: getattr(c, k) for k in _PLAIN}
            row.update(first=day(c.first), last=day(c.last), ended=day(c.ended),
                       signs=list(c.signs), judged=dict(c.judged), checked=c.checked and [
                           day(c.checked[0]), day(c.checked[1]), c.checked[2]])
            out.append(row)
        return out

    def load(self, data: Any, offset: float, now: float) -> None:
        """Read them back. Whatever is not as it should be is left out."""
        for row in data if isinstance(data, list) else ():
            case = _read(row, offset) if isinstance(row, dict) else None
            if case is None or any(case.id == c.id for c in self.cases):
                continue
            if case.kind != AWAY and case.ended is None and not 0 <= now - case.last <= PAUSE:
                case.ended = case.last     # its end was not heard; it may go on all the same
            self.cases.append(case)
            self._loaded.add(case.id)
            self.next = max(self.next, case.id + 1)
        self.cases.sort(key=lambda c: c.id)
        del self.cases[:-KEEP - KEEP_CLEARED]

    def clock_moved(self, seconds: float) -> None:
        """The time of day was set. What happened since the start moves with it, because only
        its steady time is known. The cases from before the start were written down with a time
        of day: they keep it."""
        for c in self.cases:
            if c.id in self._loaded:
                c.first, c.last = c.first - seconds, c.last - seconds
                c.ended = None if c.ended is None else c.ended - seconds
                if c.checked:
                    c.checked = (c.checked[0] - seconds, c.checked[1] - seconds, c.checked[2])


_PLAIN = ("id", "kind", "source", "count", "ssid", "verdict", "level", "asked_too_late", "apart",
          "channel", "open", "how", "by", "seen", "told", "scan", "lost", "many", "tried", "band")
_ONE_OF = {"kind": (DISCONNECT, SECOND, AWAY, NAMES, DEVICES), "verdict": (ATTACK, GONE, UNCLEAR),
           "level": ("note", "warn", "bad"), "by": ("", "board", "stick", "scan"),
           "how": ("", "back", "restarted", "other", "many", "same_address"),
           "told": ("", "warn", "bad", "back")}


def _channel(value: Any, band: str) -> Optional[int]:
    return protocol.channel(value) if band == "2.4" else \
        value if bands.band(value) == band else None


def _read(row: Mapping[str, Any], offset: float) -> Optional[Incident]:
    first, last, ended = (number(row.get(k)) for k in ("first", "last", "ended"))
    whole = protocol.whole
    id_, source = whole(row.get("id"), 1), row.get("source")
    if first is None or last is None or first > last or id_ is None or source and \
            protocol.address(source) != source \
            or any(row.get(k) not in v for k, v in _ONE_OF.items() if k in ("kind", "verdict",
                                                                            "level")):
        return None
    band = "5" if row.get("band") == "5" else "2.4"
    judged, checked, signs = row.get("judged"), row.get("checked"), row.get("signs")
    judged = judged if isinstance(judged, dict) else {}
    if not (isinstance(checked, list) and len(checked) == 3
            and all(number(n) is not None for n in checked)):
        checked = None
    out = Incident(
        id_, row["kind"], source or "", first - offset, last - offset,
        whole(row.get("count")) or 0, protocol.text(row.get("ssid")), row["verdict"],
        row["level"], [s for s in deauth.SIGNS if isinstance(signs, list) and s in signs],
        (checked[0] - offset, checked[1] - offset, int(checked[2])) if checked else None,
        judged={**{k: whole(judged.get(k), -200, 10 ** 6) for k in (
            "compared", "odd", "fitting", "weaker", "broadcast")},
            **{k: judged[k] if isinstance(judged.get(k), bool) else None
               for k in ("one_row", "own_open")},
            "jam": protocol.text(judged.get("jam")),
            **{k: judged.get(k) is True for k in ("beside", "used", "copy", "rest")}}
        if judged else {},
        channel=_channel(row.get("channel"), band), band=band, ended=None if ended is None
        else max(first, ended) - offset, many=whole(row.get("many"), 0, 10 ** 6) or 0,
        tried=whole(row.get("tried"), 0, 10 ** 6) or 0,
        open=row["open"] if isinstance(row.get("open"), bool) else None)
    for name in ("asked_too_late", "apart", "seen", "scan", "lost"):
        setattr(out, name, row.get(name) is True)
    for name in ("how", "by", "told"):
        value = row.get(name)
        setattr(out, name, value if isinstance(value, str) and value in _ONE_OF[name] else "")
    return out
