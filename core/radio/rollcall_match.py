# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Roll call: who was heard on the own Wi-Fi, and who answered the scan? Pure functions.

A scan can only ask, a radio can only listen. Here the two lists are joined by hardware
address. Who was heard but did not answer is the interesting part. Who answered but was not
heard says nothing: a cable, 5 GHz, too far away, or quiet.

The live part and the scan's module both use this file, so they cannot disagree. Nothing in it
sends, reads a clock or opens a file. Times are epoch seconds, addresses upper case.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Callable, Collection, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from core.device_kinds import same_device
from core.oui import is_private_mac

NOW_S = 900                # "here now": heard within a quarter of an hour
FRESH_S = NOW_S            # heard so shortly before the second question: still here
JOIN_S = 300               # sightings this close together are one stay
GAP_S = 1800               # heard before and after the question, at most this far apart: here
ROSTER_S = 30              # so often the board sends a roster
LINES_S = 120              # rosters this close together: no gap in listening
DAY_S = 86400              # what is older is forgotten
STAYS_MAX = 300            # a day of a device that speaks every five minutes
STATIONS_MAX = 256
SURE_ROSTERS, SURE_S = 3, 60       # an unknown device on an open network: so often, so long
ASK_MAX = 16               # devices that are asked again in one run
ALL_SILENT = 4             # so many without an answer, and more than half: one cause for all
# Set by hand, not measured. They only choose the words of a guess.
RARE, OFTEN = 0.5, 0.2     # share of the rosters without a word from it: rarely, often heard
SHARE_FROM = 10            # ... said only after so many rosters
WEAK_DBM = -85             # from here on a frame gets lost easily

# Where was a device when the scan asked? UNKNOWN: the ear that heard it had not listened then.
HERE, LATER, LEFT, UNKNOWN = "here", "later", "left", "unknown"


@dataclass(frozen=True)
class Heard:
    """A device on one of the own access points, from one ear or several. An access point's own
    beacons are a row as well, with its address as ``mac`` and ``bssid``."""
    mac: str
    bssid: str = ""
    ssid: str = ""
    rssi: Optional[int] = None
    first: float = 0.0
    last: float = 0.0
    ears: Tuple[str, ...] = ()          # "board", "adapter", "kismet"
    itself: bool = True                 # False: only an access point was heard speaking to it
    then: str = UNKNOWN                 # where it was when the scan asked
    quiet: Optional[float] = None       # share of the rosters without a word from it
    proven: bool = False                # encrypted data was heard: it is really connected
    band: str = "2.4"                   # where it was heard last


# --------------------------------------------------------------------------- #
# the live side: who is on the air, from the lists that an ear sends every half minute
# --------------------------------------------------------------------------- #
@dataclass
class Station:
    mac: str
    bssid: str = ""
    ssid: str = ""
    rssi: Optional[int] = None
    first: float = 0.0                  # its own frames; 0: never heard itself
    last: float = 0.0
    spoken: float = 0.0                 # when an access point last spoke to it
    rosters: int = 0                    # rosters with something new from it ...
    silent: int = 0                     # ... and those after the first one without
    joined: bool = False                # it has sent encrypted data
    stays: List[List[float]] = field(default_factory=list)       # [[from, to], ...]


def stay(stays: List[List[float]], at: float, join: float = JOIN_S) -> None:
    """Add one sighting. One that is older than the latest changes nothing."""
    if not stays or at > stays[-1][1] + join:
        stays.append([at, at])
        del stays[:-STAYS_MAX]
    else:
        stays[-1][1] = max(stays[-1][1], at)


def when_asked(stays: Sequence[Sequence[float]], asked: Sequence[Tuple[float, float]]) -> str:
    """Where was it when the scan asked? ``asked``: from when to when it did (at the start,
    and once more at the end). HERE: heard in such a time, or not long before and after it.
    LEFT: gone before. LATER: everything else, so also when we did not listen then: who may
    not have been here is not blamed."""
    said = {_when(stays, since, until) for since, until in asked}
    return next((v for v in (HERE, LATER, LEFT) if v in said), LATER)


def _when(stays: Sequence[Sequence[float]], since: float, until: float) -> str:
    if any(a <= until and b >= since for a, b in stays):
        return HERE
    after = min((a for a, _b in stays if a > until), default=None)
    if after is None:
        return LEFT
    before = max((b for _a, b in stays if b < since), default=None)
    return HERE if before is not None and after - before <= GAP_S else LATER


class OnAir:
    """The devices on the own access points, as one ear hears them: the sensor board on 2.4 GHz,
    or the stick on 5 GHz (``ear`` "adapter"). In memory only, and bounded."""

    def __init__(self, ear: str = "board", band: str = "2.4") -> None:
        self.ear, self.band = ear, band
        self.stations: Dict[str, Station] = {}
        self.points: Dict[str, Tuple[bool, float]] = {}      # own access points heard: without
        #                                                      encryption?, when last
        self.listened: List[List[float]] = []
        self.crowded = False                   # the board had no room for all
        self._spare: Optional[List[Station]] = None          # who may lose his place, see below

    def feed(self, rows: Iterable, at: float, own: Collection[str],
             known: Collection[str] = (), part: int = 0, more: int = 0) -> None:
        """One roster, or a part of one. ``rows``: ``core.radio.protocol.Station``. ``own``:
        the own access points. ``known``: the addresses in the address book."""
        if part == 0:
            stay(self.listened, at, LINES_S)
            self.crowded = more > 0
        self._spare = None
        for row in rows:
            if row.ap and row.mac in own:
                if row.frames or (row.frames is None and (row.ago or 0) < LINES_S):
                    self.points[row.mac] = (row.open is True, at - (row.ago or 0))
            elif not row.ap and row.bssid in own:    # else: somebody else's, or not connected
                self._hear(row, at, known)

    def _hear(self, row, at: float, known: Collection[str]) -> None:
        s = self.stations.get(row.mac)
        if s is None:
            # A stranger with a wrong password speaks to the own access point, too. Who is not
            # known gets a place only with encrypted data, or where there is no password.
            if not (row.mac in known or row.data or self._open(row.bssid)):
                return
            if not row.frames and not row.to and row.ago is None:
                return                               # a row alone means nothing
            if len(self.stations) >= STATIONS_MAX and not self._make_room(row.mac, known):
                return
            s = self.stations[row.mac] = Station(row.mac)
        s.bssid, s.ssid = row.bssid, row.ssid or s.ssid
        s.joined = s.joined or bool(row.data)
        if row.to:                                   # at some time since the last roster. The
            s.spoken = max(s.spoken, at - ROSTER_S)  # earliest: else who has just left when the
            #                                          scan begins seems to be spoken to in it
        # Search calls ("probes", if the board counts them) do not count: with those a device
        # that has lost the network looks for it. Without a new frame "ago" still tells of the
        # last one, unless the access point spoke meanwhile: then nobody knows whose time it is.
        talk = (row.frames or 0) - (getattr(row, "probes", None) or 0)
        own = talk > 0 or (not row.frames and not row.to and row.ago is not None
                           and row.rssi is not None)
        seen = at - (row.ago or 0) if own else 0.0
        if seen <= s.last + 1:                       # the same last frame as in the last roster
            s.silent += bool(s.rosters)
            return
        s.first, s.last, s.rosters = s.first or seen, seen, s.rosters + 1
        s.rssi = row.rssi if row.rssi is not None else s.rssi
        stay(s.stays, seen)

    def _open(self, bssid: str) -> bool:
        return self.points.get(bssid, (False, 0.0))[0]

    def _make_room(self, mac: str, known: Collection[str]) -> bool:
        """An unknown device never takes the place of a known one, nor of one that has proven
        itself. Sorted once for each line, because a flood of invented addresses comes here."""
        if self._spare is None:
            self._spare = sorted((s for s in self.stations.values() if s.mac not in known),
                                 key=lambda s: (s.joined, max(s.last, s.spoken)), reverse=True)
        if not self._spare or (self._spare[-1].joined and mac not in known):
            return False
        del self.stations[self._spare.pop().mac]
        return True

    def forget(self, now: float) -> None:
        """Once a minute: drop what is older than a day, and what lies in the future (the clock
        was set back while nobody could tell us)."""
        for mac in [m for m, s in self.stations.items()
                    if not -60 <= now - max(s.last, s.spoken) <= DAY_S]:
            del self.stations[mac]
        for mac in [m for m, (_open, at) in self.points.items() if not -60 <= now - at <= DAY_S]:
            del self.points[mac]
        for stays in (self.listened, *(s.stays for s in self.stations.values())):
            while stays and now - stays[0][1] > DAY_S:
                del stays[0]
            while stays and stays[-1][1] > now + 60:
                del stays[-1]

    def clock_moved(self, seconds: float) -> None:
        """The time of day was set: everything remembered moves along."""
        for s in self.stations.values():
            s.first, s.last, s.spoken = (t + seconds if t else t
                                         for t in (s.first, s.last, s.spoken))
        for stays in (self.listened, *(s.stays for s in self.stations.values())):
            stays[:] = [[a + seconds, b + seconds] for a, b in stays]
        self.points = {mac: (open_, at + seconds) for mac, (open_, at) in self.points.items()}

    def listened_s(self, since: float, until: float) -> float:
        """How many seconds of this time somebody listened."""
        return sum(max(0.0, min(b, until) - max(a, since)) for a, b in self.listened)

    def _sure(self, s: Station, known: Collection[str]) -> bool:
        """Is it really a device of this network? Without a password only patience tells."""
        return s.mac in known or s.joined or (
            self._open(s.bssid) and s.rosters >= SURE_ROSTERS and s.last - s.first >= SURE_S)

    def heard(self, now: float, known: Collection[str], asked: Sequence[Tuple[float, float]],
              since: float) -> List[Heard]:
        """Everybody since ``since``, also who was only spoken to (``itself`` False), and the
        own access points. ``asked``: when the scan asked."""
        out = [Heard(mac, mac, first=at, last=at, ears=(self.ear,), then=HERE, band=self.band)
               for mac, (_open, at) in self.points.items() if since <= at <= now + 60]
        for s in self.stations.values():
            if max(s.last, s.spoken) < since or s.mac in self.points or not self._sure(s, known):
                continue
            itself, rosters = s.last >= since, s.silent + s.rosters
            out.append(Heard(
                s.mac, s.bssid, s.ssid, s.rssi if itself else None, s.first,
                s.last if itself else s.spoken, (self.ear,), itself,
                when_asked(s.stays, asked) if itself else LATER,
                s.silent / rosters if rosters >= SHARE_FROM else None, s.joined, self.band))
        return out


def all_heard(ears: Sequence[OnAir], now: float, known: Collection[str],
              asked: Sequence[Tuple[float, float]], since: float) -> List[Heard]:
    """What several ears have heard, as one list. A device that changes the band while the scan
    asks was here all the time, though each ear alone has only half of its stay."""
    out = merge(*(ear.heard(now, known, asked, since) for ear in ears))
    for i, h in enumerate(out):
        both = [ear.stations[h.mac] for ear in ears if h.mac in ear.stations]
        if len(both) > 1 and h.itself and h.mac != h.bssid:
            stays = sorted(map(list, (s for one in both for s in one.stays)))
            quiet = h.quiet if len(h.ears) < 2 else None     # silent here, it was perhaps there
            out[i] = replace(h, then=when_asked(stays, asked), quiet=quiet)
    return out


# --------------------------------------------------------------------------- #
# the comparison
# --------------------------------------------------------------------------- #
def merge(*lists: Iterable[Heard]) -> List[Heard]:
    """The same device heard by several ears is one device."""
    out: Dict[str, Heard] = {}
    for h in (h for one in lists for h in one):
        old = out.get(h.mac)
        if old is None or h.itself and not old.itself:
            out[h.mac] = h                       # its own frames beat what others sent to it
        elif h.itself == old.itself:
            new, older = (h, old) if h.last >= old.last else (old, h)
            out[h.mac] = replace(
                new, bssid=new.bssid or older.bssid, ssid=new.ssid or older.ssid,
                first=min(old.first, h.first), then=_both(old.then, h.then),
                rssi=max((r for r in (old.rssi, h.rssi) if r is not None), default=None),
                ears=tuple(dict.fromkeys((*old.ears, *h.ears))),
                quiet=new.quiet if new.quiet is not None else older.quiet,
                proven=old.proven or h.proven)
    return list(out.values())


def _both(one: str, other: str) -> str:
    """What two ears know about where it was. The one that listened all the time knows better
    than "unknown"; if it lost the device before the scan and another ear heard it after that,
    the device came back later."""
    if one == other:
        return one
    return HERE if HERE in (one, other) else LATER


def is_equipment(mac: str, bssids: Collection[str]) -> bool:
    """Is this a radio of an access point, for example a repeater's way to the router?"""
    return mac in bssids or any(
        b[3:14] == mac[3:14] and (same_device(mac, b, router=True)
                                  or same_device(b, mac, router=True)) for b in bssids)


@dataclass(frozen=True)
class Host:
    """A device in the scan's list."""
    mac: str = ""                       # "" when the scan did not learn it
    ip: str = ""
    answered: bool = True               # False: its own calls were overheard, nothing more


@dataclass
class Call:
    """Who answered: ``both`` + ``spoken`` + ``unheard``. Who was heard: ``both`` + ``silent`` +
    ``later`` + ``guests`` + ``unclear``. ``silent`` is what the roll call is for."""
    both: List[Tuple[Heard, Host]] = field(default_factory=list)
    spoken: List[Host] = field(default_factory=list)       # answered; only spoken to on the air
    unheard: List[Host] = field(default_factory=list)      # answered, not heard at all
    silent: List[Heard] = field(default_factory=list)      # was here, but gave no answer
    later: List[Heard] = field(default_factory=list)       # perhaps not here when it asked
    hinted: List[Heard] = field(default_factory=list)      # no answer, and only spoken to
    places: Dict[str, str] = field(default_factory=dict)   # silent, but overheard: its address
    overheard: int = 0                  # hosts of the scan that never answered it
    guests: int = 0                     # on an access point that the scan did not reach
    unclear: int = 0                    # behind a repeater that hides who is who

    @property
    def answered(self) -> int:
        return len(self.both) + len(self.spoken) + len(self.unheard)

    @property
    def points(self) -> int:
        """How many of ``both`` are own access points."""
        return sum(s.mac == s.bssid for s, _host in self.both)

    @property
    def heard(self) -> int:
        return len(self.both) + len(self.silent) + len(self.later) + self.guests + self.unclear


def pair(heard: Sequence[Heard], hosts: Sequence[Host], last_ip: Mapping[str, str],
         router: str = "") -> Dict[str, Host]:
    """Which host is which device on the air: ``{heard MAC: host}``. In this order: the same
    address; behind a repeater the same last three pairs, because some repeaters give the
    devices behind them another beginning; a host whose address the scan did not learn, where
    the device was last. Neighbouring addresses are never joined: two lamps from one box."""
    by_mac = {h.mac: h for h in hosts if h.mac}
    out = {s.mac: by_mac[s.mac] for s in heard if s.mac in by_mac}
    rest = [s for s in heard if s.mac not in out]
    behind: Dict[str, List[Heard]] = {}
    for s in rest:
        if router and s.bssid and not is_equipment(s.bssid, (router,)):
            behind.setdefault(s.mac[9:], []).append(s)
    for host in hosts:
        like = behind.get(host.mac[9:], ()) if host.mac and host.mac not in out else ()
        if len(like) == 1:                       # two with this ending: nobody can tell
            out[like[0].mac] = host
    no_mac = {h.ip: h for h in hosts if h.ip and not h.mac}
    for s in rest:
        if s.mac not in out and last_ip.get(s.mac) in no_mac:
            out[s.mac] = no_mac.pop(last_ip[s.mac])
    return out


def compare(heard: Sequence[Heard], hosts: Sequence[Host], *, bssids: Collection[str],
            main: Collection[str], aired: Collection[str] = (), router: str = "",
            own_radios: Collection[str] = (), last_ip: Optional[Mapping[str, str]] = None,
            shared: Optional[Mapping[str, int]] = None) -> Call:
    """The roll call.

    ``heard``: everybody on the own access points. ``hosts``: one entry for each DEVICE in the
    scan's list, not for each address, and without the Pi. ``bssids``: the own access points.
    ``main``: addresses and names that surely belong to the network the scan asked. ``aired``:
    access points whose beacons were heard. ``router``: its MAC. ``own_radios``: the Pi's.
    ``last_ip``: MAC -> its address in the address book. ``shared``: MAC -> how many hosts a
    repeater answers for."""
    call, shared = Call(), dict(shared or {})
    aired = {*aired, *(s.mac for s in heard if s.itself and s.mac == s.bssid)}
    present = [s for s in heard
               if s.mac not in own_radios and not is_equipment(s.mac, bssids)]
    found = pair(present, hosts, last_ip or {}, router)
    call.overheard = sum(1 for h in hosts if not h.answered)
    # An access point belongs to the scanned network when the Pi is on it, or when the scan has
    # found somebody who is. A router keeps its guest network apart, so nobody there can
    # answer: they are counted and not blamed.
    reached = {s.bssid for s in present if s.mac in found}
    hidden, behind = sum(shared.values()), {b for b in bssids if is_equipment(b, shared)}
    for s in sorted(present, key=lambda s: (-s.last, s.mac)):
        host = found.get(s.mac)
        if host is not None and host.answered:
            call.both.append((s, host)) if s.itself else call.spoken.append(host)
        elif s.then == LEFT:
            continue                             # gone before the scan asked
        elif not s.itself:
            call.hinted.append(s)
        elif not (s.bssid in main or (s.ssid and s.ssid in main) or s.bssid in reached):
            call.guests += 1
        elif hidden > 0 and s.bssid in behind:
            call.unclear, hidden = call.unclear + 1, hidden - 1
        elif s.then == LATER and host is None:
            call.later.append(s)
        else:
            call.silent.append(s)
            if host is not None:
                call.places[s.mac] = host.ip
    named = {id(h) for h in found.values()}
    for h in hosts:
        if id(h) in named or not h.answered:
            continue
        # The router: its beacons were heard. Not whoever stands behind a repeater that answers
        # for several: those were counted above, as far as they were heard.
        if h.mac and h.mac not in shared and is_equipment(h.mac, aired):
            call.both.append((Heard(h.mac, h.mac), h))
        else:
            call.unheard.append(h)
    return call


# --------------------------------------------------------------------------- #
# why did it not answer? A guess, and said to be one
# --------------------------------------------------------------------------- #
GUESSES = ("overheard",      # its calls were overheard in this scan, but it answered no question
           "new",            # in no scan so far
           "new_private",    # the same, with an address that phones make up: only counted
           "not_asked",      # the scan did not ask where it was last
           "behind",         # its repeater answers at its address: nobody can tell who that was
           "moved",          # another device has its old address now
           "weak",           # a weak signal: the question or the answer may have got lost
           "rare",           # silent in half of the rosters or more
           "often",          # something from it in four of five rosters, and yet no answer
           "")               # nothing better is known


def why(s: Heard, known: Optional[object], taken: Mapping[str, str],
        covers: Callable[[str], bool] = lambda ip: True, place: str = "") -> str:
    """One of :data:`GUESSES`, the likeliest first. ``known``: its entry in the address book
    (``ip``, ``here``) or None. ``taken``: address -> MAC of whoever had it in this run.
    ``covers``: did the run ask there? ``place``: where it was overheard (``Call.places``)."""
    if place:
        return "overheard"
    if known is None:
        return "new_private" if is_private_mac(s.mac) else "new"
    ip = known.ip
    if known.here is False or ip and not covers(ip):
        return "not_asked"
    holder = taken.get(ip, "") if ip else ""
    if holder not in ("", s.mac):
        return "behind" if s.bssid and is_equipment(holder, (s.bssid,)) else "moved"
    if s.rssi is not None and s.rssi <= WEAK_DBM:            # far away it is heard rarely, too
        return "weak"
    if s.quiet is not None and s.quiet >= RARE:
        return "rare"
    return "often" if s.quiet is not None and s.quiet <= OFTEN else ""


def one_cause(silent: int, call: Call) -> bool:
    """So many gave no answer that it is not their fault: the access point keeps its devices
    apart, for example. One other device on the Wi-Fi that did answer proves the opposite."""
    return silent >= ALL_SILENT and 2 * silent > call.heard \
        and not call.spoken and len(call.both) == call.points


def ask_again(rows: Iterable[Tuple[Heard, Optional[object], str]],
              places: Optional[Mapping[str, str]] = None) -> List[Tuple[str, str]]:
    """Whom to ask once more, as (address, MAC), at most :data:`ASK_MAX`.

    ``rows``: ``silent``, ``later`` and ``hinted`` with what :func:`why` says (a question needs
    less proof than a claim). ``places``: ``Call.places``. Only at an address where the device
    was overheard in this run, or at its last one behind this router if nobody else has it
    now: the wrong question would cut the right device off for a moment."""
    out, places = [], places or {}
    for s, known, reason in rows:
        if places.get(s.mac):
            out.append((places[s.mac], s.mac))
        elif known is not None and known.ip and known.here is not False \
                and reason not in ("behind", "moved", "not_asked"):
            out.append((known.ip, s.mac))
    seen = Counter(ip for ip, _mac in out)
    return [(ip, mac) for ip, mac in out if seen[ip] == 1][:ASK_MAX]


def settle(call: Call, asked: Collection[str], answered: Mapping[str, str], at: float) -> Call:
    """The result after the second question, which was asked at ``at``. ``asked``: the MACs that
    were asked. ``answered``: MAC -> address of those that answered now; they are hosts of the
    run. Who was heard within the last quarter of an hour, was asked and gave no answer is here,
    whenever it came; its ``then`` still tells whether it was here for the first question. One
    that was last heard long ago has probably gone again."""
    asked = set(asked)
    out = replace(call, both=list(call.both), spoken=list(call.spoken), silent=[], later=[],
                  hinted=[], overheard=call.overheard - sum(m in call.places for m in answered))
    for before, stations in ((out.silent, call.silent), (out.later, call.later),
                             (out.hinted, call.hinted)):
        for s in stations:
            if s.mac in answered:
                host = Host(s.mac, answered[s.mac])
                out.both.append((s, host)) if s.itself else out.spoken.append(host)
            elif s.itself and s.mac in asked and at - s.last <= FRESH_S:
                out.silent.append(s)
            else:
                before.append(s)
    return out
