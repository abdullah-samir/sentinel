# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: who is around, and how much each one's waves change.

The board numbers everybody it hears on its channel and says four times a second how much the
waves of each one changed. Here a number becomes a *line* from the box to that device. Everybody
joins by himself as soon as he is heard, and leaves after ten silent minutes. Nothing has to be
scanned, chosen or placed.

* ``router``: the access point that the box is connected to.
* ``fixed``: a device or access point of the own network that stands somewhere.
* ``phone``: a phone, tablet or laptop of the own network. It is a dot that may move, no line.
* ``light``: a sender of another network. The board keeps the address of its devices to itself, so
  it has no name but a number that ends with the run; it is only listened to.

What a device is, the address book says, or its made-up address, or its own strength over minutes:
who keeps it stands somewhere, who does not is carried.

On 5 GHz the Pi's own chip is the ear (``measure.py``). It knows addresses, no numbers, and has no
score: only the signal chain says something of these lines. A device is one line, on the band on
which it was heard last; an access point has an address, and so a line, for each band.

An extra ear in another room (``motion_ears.py``) hears the same devices. What it hears belongs to the
same line, and whom only an ear hears becomes a line, too: of its strength at the box nothing is
known, so it lies far off.

Several lines may be one device (``core/device_bonds.py``): a router with two radios. Each stays a line with
everything that was learned of it. Only whether it counts is decided for all of them at once, because a
person chooses devices (``motion_watch.Choice``): it is watched with all of them, and left out only when all of
them are.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from itertools import islice
from typing import Callable, Container, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

from core.device_bonds import Bonds
from core.device_kinds import called
from core.oui import is_private_mac
from core.radio import motion_math as maths, protocol
from core.radio.known import Device, Home, Known
from core.radio.measure import Measured

ROUTER = "router"                          # the key of the line to the own access point
LEAVE_S = 600.0                            # so long silent, and it is not shown any more
SHOWN_S = 3.0                              # so long silent, and its line is "not measured"
TOP = 3.0                                  # a share of 1 is three times the limit
EDGE = 1 / TOP                             # ... so this share is the limit
NEAR, FAR, SLACK = -55, -72, 2             # dBm: the three rings, and how firmly one stays in his
FIRM_S = 10                                # so many seconds in another ring before the choice of
#                                            lines follows
LATELY_S = 10                              # measured in one of so many seconds: it is measured
STEADY_S = 180                             # seconds of strength that tell standing from carried
STEADY, UNSTEADY = 6, 12                   # dB between its weak and its strong tenth in that time
LYING, CARRIED = 5, 9                      # the same in ten seconds: it lies still, is carried
WAVE_MS, WAVES_KEPT = 250, 240             # the flow of the shares: one minute
CARRIED_KINDS = frozenset({"phone", "computer"})
CALM = .7 * EDGE                           # a line that is known to be calm shows no more
OTHER_S = 3.0                              # not heard on its band for so long, but on the other one
AGAIN_S, SENDERS = 5.0, 400                # the address book is asked again who that is; so many
#                                            addresses of 5 GHz are remembered


@dataclass(frozen=True)
class Heard:
    """What the signal chain (``motion_signals``) says of a line now."""
    share: float                           # 0: nothing moves; else on the scale of ``Line.share``
    knows: bool                            # it is surer than the board's score
    machine: bool = False                  # something turns steadily there: that is no movement
    rate: float = 0.0                      # waves a second that it gets of this line


@dataclass
class Line:
    """One device and its waves. Times are steady seconds."""
    key: str                               # short, for the page; never an address
    ident: str                             # what finds it again in the next run: its key in the
    #                                        address book, or its address; of a stranger nothing
    since: float
    number: Optional[int] = None           # the board's; None: only the router's old lines
    name: str = ""
    kind: str = "fixed"                    # "router", "fixed", "phone", "light"
    ip: str = ""                           # "" when nobody knows it, or it is not ours
    room: str = ""                         # where its owner says it stands
    point: bool = False                    # an access point: it answers no ping of ours
    at: str = ""                           # the key of the access point that it is connected to
    band: str = "2.4"                      # or "5": which of the two ears hears it
    by_look: bool = False                  # known only by the picture of its receipts (whose.py)
    laptop: bool = False                   # a computer: nobody walks about with it in his hand
    deaf: bool = False                     # its band is disturbed now, and the other one is not
    on: bool = True                        # False: left out by hand
    chosen: bool = True                    # by the rings or one by one (motion_watch)
    waits: bool = False                    # ... which cannot be said before it has a ring
    heard: float = 0.0
    got: Deque[int] = field(default_factory=lambda: deque(maxlen=12))      # samples, 3 s
    share: Optional[float] = None          # now
    ring: Optional[int] = None             # 1 near, 2 middle, 3 far
    lies: Optional[int] = None             # the same, but it follows only after FIRM_S
    rssi: Optional[int] = None             # the middle of the last ten seconds
    seconds: maths.Seconds = field(default_factory=lambda: maths.Seconds(maths.LINE_ENOUGH))
    fit: maths.Fit = field(default_factory=maths.Fit)
    judge: maths.Judge = field(default_factory=maths.Judge)
    hour: maths.Hour = field(default_factory=maths.Hour)
    values: Deque[Optional[float]] = field(default_factory=lambda: deque(maxlen=60))  # in limits
    strengths: Deque[int] = field(default_factory=lambda: deque(maxlen=STEADY_S))
    gain: float = 1.0                      # by its most sensitive carriers (motion_shape)
    chain: Optional[Heard] = None       # what the signal chain says
    simple: bool = True                    # may the board's score help out? (settings.radar_simple)
    _last_on: Dict[str, float] = field(default_factory=dict)       # when it was heard on each band
    _score: Optional[float] = None         # the share by the board's score alone
    _other: int = 0                        # seconds in another ring than ``lies``
    _dbm: List[int] = field(default_factory=list)          # of this second, also when it has too few
    #                                        waves for a score
    _last: Deque[Optional[int]] = field(default_factory=lambda: deque(maxlen=20))     # seconds

    @property
    def idents(self) -> Tuple[str, ...]:
        """Under which addresses something may stand about it. A device of several has more (``Whole``)."""
        return (self.ident,)

    @property
    def samples(self) -> float:
        """A second, over the last three."""
        return round(4 * sum(self.got) / len(self.got), 1) if self.got else 0.0

    @property
    def measured(self) -> float:
        """The same, or more when the signal chain has found out whose the receipts without a name
        are: a small device often gives nothing else."""
        return max(self.samples, self.chain.rate if self.chain else 0.0)

    @property
    def level(self) -> Optional[float]:
        """Of the last whole second, in limits. None: not measured."""
        return self.values[-1] if self.values else None

    @property
    def watched(self) -> bool:
        """Nobody is asked and nothing is said of a device that is not."""
        return self.on and self.chosen

    @property
    def stands(self) -> bool:
        """Who is carried about changes his own waves, so he says nothing about the place."""
        return self.kind != "phone" and self.steady() is not False

    @property
    def counts(self) -> bool:
        """Does it say something about the place, and does somebody want to know it?"""
        return self.watched and self.stands and not self.deaf

    @property
    def lately(self) -> bool:
        """Was it measured just now? A second that is missing changes nothing. Asked for each line, some times a
        second: the newest one is looked at first."""
        for value in islice(reversed(self.values), LATELY_S):
            if value is not None:
                return True
        return False

    def steady(self) -> Optional[bool]:
        """Has it kept its strength for minutes? None: not known, or between the two."""
        if len(self.strengths) < STEADY_S // 2:
            return None
        s = sorted(self.strengths)
        apart = s[9 * len(s) // 10] - s[len(s) // 10]
        return True if apart <= STEADY else False if apart > UNSTEADY else None

    def carried(self) -> Optional[bool]:
        """Is it being carried about now? By its strength in the last ten seconds, which hardly
        changes while it lies still. None: too little heard, or between the two."""
        last = sorted(list(self.strengths)[-10:])
        if len(last) < 8:
            return None
        apart = last[-2] - last[1]
        return True if apart >= CARRIED else False if apart <= LYING else None

    def take(self, wave: protocol.Wave, at: float) -> List[tuple]:
        """A new line of the board. Gives the seconds that have ended."""
        if wave.samples:
            self._on("2.4", at)
        if self.band != "2.4":                                 # it was here once: silence
            return self.seconds.until(at)
        self.got.append(wave.samples)
        if wave.samples:
            self.heard = at
            self._dbm += [wave.rssi] if wave.rssi is not None else []
        enough = self.samples >= maths.LINE_ENOUGH and (
            wave.score > 0 or self.samples >= maths.BOARD_MIN)
        score = min(1000, round(wave.score * self.gain))
        self._score = min(1.0, score / self.fit.limit / TOP) if enough else None
        self.share = self._both(self._score)
        return self.seconds.line(at, score, wave.samples, wave.rssi)

    def take_five(self, dbm: Sequence[int], at: float) -> None:
        """What the other ear has heard of it since the last time, a quarter of a second ago."""
        if dbm:
            self._on("5", at)
        if self.band == "5":
            self.got.append(len(dbm))
            self._dbm += dbm
            self.heard = at if dbm else self.heard

    def _on(self, band: str, at: float) -> None:
        """A device that goes to the other band is the same one, at the same place. A few frames
        there while it still speaks here are no move."""
        self._last_on[band] = at
        if band != self.band and at - self._last_on.get(self.band, -1e9) > OTHER_S:
            self.band = band
            self.got.clear()
            self.strengths.clear()                             # another ear, another strength
            self._dbm, self.rssi = [], None
            self._last.clear()
            self.silent()

    def hears(self, said: Optional[Heard]) -> None:
        self.chain = said
        self.share = self._both(self._score)

    def _both(self, share: Optional[float]) -> Optional[float]:
        """The board's score and the signal chain. Where the chain knows the line it decides: it
        needs no limit that was learned, and a fan is no movement for it. Where it gets too few
        waves for that, whichever of the two sees more; or, unless the owner wants that help, the
        line says nothing until the chain knows it."""
        said = self.chain
        if not self.simple:
            return said.share if said and (said.share or said.knows) else None
        if said is None:
            return share
        if said.share:
            return max(said.share, 0.0 if said.knows else share or 0.0)
        return min(CALM, share or 0.0) if said.knows else share

    @property
    def loud(self) -> Optional[float]:
        """The share that the cloud is made of: by the board's score, except beside a machine.
        Whether something moves the chain knows better, but where, it does not: in invented rooms
        with walls that throw the waves back its clouds lay no better, and one person was two of
        them more often (in 54 of 100 seconds, by the score in 24). Still, where the score is not
        wanted it does not draw either."""
        beside = not self.simple or self.chain is not None and self.chain.machine
        return self.share if beside or self._score is None else self._score

    def silent(self) -> None:
        self.share = self._score = self.chain = None

    def second(self, value: Optional[float], rssi: Optional[int]) -> None:
        level = self._both(None if value is None else value / self.fit.limit / TOP)
        level = None if level is None else TOP * level
        self.values.append(level)
        moving = self.judge.second(level, 1.0)
        self.hour.second(None if level is None or moving is None or not self.watched else
                         moving and level > 1)
        self.fit.second(value, rssi)
        if rssi is not None:
            self.strengths.append(rssi)
        elif self._dbm:
            rssi = sorted(self._dbm)[len(self._dbm) // 2]
        self._dbm = []
        self._last.append(rssi)
        if rssi is not None:
            last = sorted([x for x in self._last if x is not None][-10:])
            self.rssi = last[len(last) // 2]
            self._to_ring(self.rssi)
        self._settle()

    def _settle(self) -> None:
        """One more second in its ring. A device at the edge of a ring that somebody has switched
        off must not come and go."""
        self._other = 0 if self.ring in (None, self.lies) else self._other + 1
        if self.lies is None or self._other >= FIRM_S:
            self.lies, self._other = self.ring, 0

    def _to_ring(self, rssi: int) -> None:
        """A device at the edge of two rings must not jump to and fro."""
        ring = 1 if rssi >= NEAR else 3 if rssi < FAR else 2
        if self.ring is None:
            self.ring = ring
        elif ring != self.ring:
            edge = NEAR if 1 in (ring, self.ring) else FAR
            if abs(rssi - edge) >= SLACK or abs(ring - self.ring) == 2:
                self.ring = ring


Takes = Callable[..., Optional[bool]]      # given all lines of a device: does it count? None: not known
#                                            before one of them has a ring


class Rows:
    """The flow of the shares: a row for every quarter of a second, the newest first. As in
    ``core.radio.flow`` it only grows at the front, with one exception: when somebody joins or
    leaves, the columns are others. Then all rows are new, and the number jumps so far that every
    reader takes them all."""

    def __init__(self) -> None:
        self._order: Tuple[str, ...] = ()
        self._shares: Deque[Dict[str, float]] = deque(maxlen=WAVES_KEPT)
        self._rows: Deque[List[Optional[float]]] = deque(maxlen=WAVES_KEPT)    # the same in order
        self._n = self._ahead = 0
        self._shown: Optional[dict] = None

    def add(self, shares: Mapping[str, Optional[float]], at: float) -> None:
        n = int(at * 1000 / WAVE_MS + 1e-6)
        if n <= self._n and self._shares:
            n = self._n + 1 if self._n - n < 2 else self._n        # a bit early: the next slot
        if n == self._n and self._shares:
            return
        for _ in range(min(n - self._n - 1, WAVES_KEPT) if self._shares else 0):
            self._front({})
        self._front({k: round(v, 2) for k, v in shares.items() if v is not None})
        self._n, self._shown = n, None

    def _front(self, shares: Dict[str, float]) -> None:
        self._shares.appendleft(shares)
        self._rows.appendleft([shares.get(k) for k in self._order])

    def shown(self, order: Sequence[str]) -> dict:
        if tuple(order) != self._order:
            self._ahead += WAVES_KEPT + 1 if self._order else 0
            self._order, self._shown = tuple(order), None
            self._rows = deque(([row.get(k) for k in order] for row in self._shares),
                               maxlen=WAVES_KEPT)
        if self._shown is None:
            self._shown = {"n": self._n + self._ahead, "ms": WAVE_MS, "rows": list(self._rows)}
        return self._shown


class Lines:
    """Everybody who is heard now; it begins empty with every run. ``keys``: who had which key before.
    Whoever is heard again gets his back, and who is new is noted there."""

    def __init__(self, bssid: str = "", maker: Callable[[str], str] = lambda mac: "",
                 keys: Optional[Dict[str, str]] = None) -> None:
        self.bssid = bssid                 # whose line is the router's
        self.all: Dict[str, Line] = {}
        self.rows = Rows()
        self.many = False                  # does the board tell the lines of everybody?
        self.off: set = set()              # idents that somebody has left out by hand
        self.takes: Takes = lambda *device: True                   # the choice of lines
        self.bonds: Callable[[], Bonds] = Bonds                    # gives what is one device now
        self.own: Optional[int] = None     # the number of the box itself
        self.simple = True                 # for all lines: ``Line.simple``
        self.keys = {} if keys is None else keys
        self._maker = maker                # who made a device that no scan has seen
        self._by_number: Dict[int, str] = {}
        self._rows_of: Dict[int, protocol.Sender] = {}         # what the board said of it
        self._count = {"d": 0, "p": 0, "n": 0}                 # keys that were given out
        self._by_mac: Dict[str, Tuple[str, float]] = {}        # on 5 GHz: key, when it was asked
        self._by_ear: Dict[str, Tuple[str, float]] = {}        # the same for the extra ears
        self.named: Mapping[str, str] = {}     # address -> name: of the extra ears themselves

    # --- who counts ---------------------------------------------------------------
    def choose(self, takes: Takes, off: set) -> None:
        """Somebody has chosen: from now on, and for all who come later. Where a device lies now
        counts at once."""
        self.takes, self.off = takes, off
        for x in self.all.values():
            x.lies, x._other = x.ring, 0
        self.follow()

    def follow(self) -> None:
        """A device has come nearer, or its strength is known now, or somebody has put two together."""
        bonds = self.bonds()
        for x in self.all.values():
            x.simple = self.simple
            self._take(x, bonds)

    def _take(self, x: Line, bonds: Optional[Bonds] = None) -> None:
        """Who is one device is chosen as one, with all its lines."""
        bond = (bonds or self.bonds()).bond(x.ident)
        said = self.takes(x) if bond is None else self.takes(*(y for y in self.all.values() if y.ident in bond.of))
        x.chosen, x.waits = said is True, said is None
        if x.kind != "light":                                  # nobody can find it again
            x.on = x.ident not in self.off if bond is None else not self.left_out(x.ident)

    def left_out(self, ident: str) -> bool:
        """Did somebody leave this device out by hand? Of several lines only when all of them are, also those
        that are not heard now."""
        bond = self.bonds().bond(ident)
        return ident in self.off and (bond is None or all(
            k in self.off for k in bond.of if k in self.keys or any(x.ident == k for x in self.all.values())))

    # --- the two bands ------------------------------------------------------------
    def only(self, band: str) -> None:
        """Lines of the other band are gone at once; "both": all may stay."""
        self.all = {k: x for k, x in self.all.items() if band in ("both", x.band)}
        self._by_number = {n: k for n, k in self._by_number.items() if k in self.all}

    def deafen(self, deaf: bool) -> None:
        """2.4 GHz is disturbed, and the lines of 5 GHz go on without the others."""
        for x in self.all.values():
            x.deaf = deaf and x.band == "2.4"

    # --- who is there -----------------------------------------------------------
    def router(self, at: float, name: str, ip: str, rssi: Optional[int] = None) -> Line:
        line = self.all.get(ROUTER)
        if line is None:
            line = self._router(at)
        line.name, line.ip = name, ip
        if line.rssi is None and rssi is not None:
            line._to_ring(rssi)
            self._take(line)
        return line

    def moved_on(self, bssid: str) -> None:
        """The box is on another access point now. What was known of the old one counts no
        more; all others are where they were."""
        self.bssid = bssid
        for key in [k for k, x in self.all.items() if k == ROUTER or x.ident == bssid.lower()]:
            del self.all[key]
        self._by_number = {n: k for n, k in self._by_number.items() if k in self.all}
        self._rows_of.clear()

    def numbers_anew(self) -> None:
        """The board has begun again and gives out new numbers. Who has an address is found again by
        it, with all that is known of him; a stranger has none, so he comes back as somebody new."""
        self.all = {k: x for k, x in self.all.items() if x.kind != "light" or x.band == "5"}
        for x in self.all.values():
            x.number = None
            if x.band != "5":                                  # that ear has heard no pause
                x.judge.again()
        self._by_number.clear()
        self._rows_of.clear()
        self.own = None

    def who(self, said: protocol.Who, book: Known, home: Home, names: Mapping[str, str],
            at: float) -> List[str]:
        """The board says who has which number. ``names``: of the networks, by the address of
        their access point. A list may come in several parts, so who is missing is not gone; and
        a device may stand in it before its access point. Gives the keys of those who have no line
        any more, because that one is at another place."""
        for row in said.rows:
            before = self._rows_of.get(row.number)
            if before is not None and (before.mac, before.point, before.own) != (
                    row.mac, row.point, row.own):
                self._no_light(row.number)                     # nobody can find it again
                self._by_number.pop(row.number, None)          # it is somebody else's now
            self._rows_of[row.number] = row
        away = {row.number for row in said.rows if row.ap and row.mac in home.elsewhere}
        gone = {n: k for n, k in self._by_number.items() if k in self.all and self.all[k].kind != "light"
                and n in self._rows_of and self._rows_of[n].point in away}
        for number, key in gone.items():
            del self._by_number[number], self.all[key]
        for row in said.rows:
            if row.mac and (row.mac in home.own or self._ours(row, home)):
                self._no_light(row.number)                     # as long as the network was not known he was a stranger
            if row.mac and row.mac in home.own:
                self.own = row.number
                continue                                       # the Pi itself
            if row.number == self.own:
                self.own = None
            key = self._join(row, book, home, names, at)
            for number, k in list(self._by_number.items()):
                if k == key and number != row.number:
                    del self._by_number[number]                # it has got a new number
            self._by_number[row.number] = key
            self.all[key].number = row.number
            self.all[key].at = "" if row.ap or row.point is None else \
                self._by_number.get(row.point, "")
        for key, line in list(self.all.items()):
            if line.number is not None and self._by_number.get(line.number) != key:
                line.number = None
        return [key for key in gone.values() if key not in self.all]

    def _no_light(self, number: int) -> None:
        old = self._by_number.get(number, "")
        if old in self.all and self.all[old].kind == "light":
            del self.all[old], self._by_number[number]

    def _join(self, row: protocol.Sender, book: Known, home: Home, names: Mapping[str, str],
              at: float) -> str:
        if row.mac and row.mac == self.bssid:
            return (self.all.get(ROUTER) or self._router(at)).key
        if not row.mac or not self._ours(row, home):
            return self._stranger(row, names, at)
        return self._own(row, None if row.ap else book.exact(row.mac), names, at)

    def _own(self, row: protocol.Sender, d: Optional[Device], names: Mapping[str, str], at: float,
             band: str = "2.4") -> str:
        """The line of somebody of the own network, by whom the address book knows (``d``) or by
        his address."""
        ident = d.key if d else row.mac.lower()
        line = next((x for x in self.all.values() if x.ident == ident), None)
        if line is None:
            phone = not row.ap and row.mac not in self.named and self._carried(d, row.mac, None)
            line = self._new("p" if phone else "d", ident, at)
            line.kind, line.band = "phone" if phone else "fixed", band
            self._take(line)
            line.name = self._name(row, d, names, phone, int(line.key[1:]))
        elif d is not None and not (d.kind == "phone" and not d.named):
            line.name = d.name
        line.point, line.name = row.ap, self.named.get(row.mac, line.name)
        if not row.ap:
            phone = row.mac not in self.named and self._carried(d, row.mac, line.steady())
            line.kind = "phone" if phone else "fixed"
            line.room, line.laptop = (d.place, d.kind == "computer") if d else ("", False)
            if d is not None and d.ip and d.here is not False:
                line.ip = d.ip
        return line.key

    def _ours(self, row: protocol.Sender, home: Home) -> bool:
        """The board remembers four access points that it was told are ours, also those of the place where the box was
        before: who stands in its list with them is not here."""
        point = row if row.ap else self._rows_of.get(row.point)
        if point is not None and point.mac in home.elsewhere:
            return False
        if row.ap:
            return row.own or home.is_own(row.mac)
        return row.own or row.point is not None and self._by_number.get(row.point) == ROUTER

    def _stranger(self, row: protocol.Sender, names: Mapping[str, str], at: float) -> str:
        return self._light(self.all.get(self._by_number.get(row.number, "")), row, names, at)

    def _light(self, line: Optional[Line], row: protocol.Sender, names: Mapping[str, str],
               at: float, band: str = "2.4") -> str:
        """Somebody of another network. ``line``: his, as far as he was known before."""
        if line is None or line.kind != "light":
            line = self._new("n", "", at)
            line.kind, line.ident, line.band = "light", line.key, band
            self._take(line)
        line.point = row.ap
        line.name = names.get(row.mac, "") if row.ap and row.mac else ""
        line.name = line.name or f"Light {line.key[1:]}"
        return line.key

    def _router(self, at: float) -> Line:
        line = self.all[ROUTER] = Line(ROUTER, self.bssid.lower(), at, kind="router", point=True,
                                       heard=at, simple=self.simple)
        self._take(line)
        return line

    def _new(self, letter: str, ident: str, at: float) -> Line:
        key = self.keep(ident, letter) if ident else self._unused(letter)
        line = self.all[key] = Line(key, ident, at, heard=at, simple=self.simple)
        return line

    def keep(self, ident: str, letter: str, wish: str = "") -> str:
        """The key of this device: that of its line when it has one now, else his old one, else ``wish`` if nobody has
        it, else a new one."""
        old, there = self.keys.pop(ident, ""), next((k for k, x in self.all.items() if x.ident == ident), "")
        key, taken = there or old, {*self.keys.values(), *self.all} - {there}
        if key[:1] != letter or key in taken:
            key = wish if wish[:1] == letter and wish not in taken else self._unused(letter)
        self.keys[ident] = key                         # the one that came last is the last one
        return key

    def _unused(self, letter: str) -> str:
        taken = {*self.keys.values(), *self.all}
        while True:
            self._count[letter] += 1
            key = f"{letter}{self._count[letter]}"
            if key not in taken:
                return key

    @staticmethod
    def _carried(d: Optional[Device], mac: str, steady: Optional[bool]) -> bool:
        """Is it something that people carry about?"""
        kind = d.kind if d else "unknown"
        if kind == "phone":
            return True
        if kind == "computer":
            return not steady                                  # else it stands on a desk
        if kind == "unknown":
            return steady is False or is_private_mac(mac) and steady is not True
        return False

    def _name(self, row: protocol.Sender, d: Optional[Device], names: Mapping[str, str],
              phone: bool, number: int) -> str:
        if row.ap:
            return names.get(row.mac, "") or "Access point"
        if d is not None and (d.named or d.name != called(d.kind, d.vendor) or not phone):
            return d.name
        maker = "" if is_private_mac(row.mac) else self._maker(row.mac)
        if phone and not maker:
            return f"Phone {number}"
        return f"{called('unknown', maker)} {number}" if maker else f"Device {number}"

    def by_look(self, found: Mapping[str, Mapping[str, Optional[int]]], at: float) -> None:
        """Devices that the signal chain tells apart by their receipts, and nobody knows more of
        them: ``{key: {"dbm": -70}}``. Each one is a line like that of a stranger's device. Who is
        not among them any more has got his name, or is gone."""
        for key in [k for k, x in self.all.items() if x.by_look and k not in found]:
            del self.all[key]
        for key, what in found.items():
            line = self.all.get(key)
            if line is None:
                line = self.all[key] = Line(key, key, at, name="A device", kind="light",
                                            by_look=True, simple=self.simple)
            line.heard, dbm = at, what.get("dbm")
            if dbm is not None:
                line.rssi = dbm
                line._to_ring(dbm)
            if line.lies is None:                              # it is new
                self._take(line)

    def leave(self, at: float, silent: Optional[float] = None) -> List[str]:
        """Who was not heard for so many seconds (``LEAVE_S``) has no line any more. His key stays his."""
        most = LEAVE_S if silent is None else silent
        return self._without([k for k, x in self.all.items() if at - x.heard > most and k != ROUTER])

    def leave_for(self, keys: Mapping[str, str]) -> List[str]:
        """The box comes into another network, in which the devices have these ``keys``. Whose line has another one than
        there, or one that is somebody else's there, has no line any more: he comes back with his own."""
        whose = {key: ident for ident, key in keys.items()}
        return self._without([k for k, x in self.all.items() if k != ROUTER and x.kind != "light"
                              and (keys.get(x.ident, k) != k or whose.get(k, x.ident) != x.ident)])

    def _without(self, gone: List[str]) -> List[str]:
        for key in gone:
            number = self.all.pop(key).number
            if number is not None:
                self._by_number.pop(number, None)
                self._rows_of.pop(number, None)
        return gone

    def order(self) -> List[str]:
        """The router first, then as they came."""
        return sorted(self.all, key=lambda k: (k != ROUTER, self.all[k].since, len(k), k))

    def with_number(self, number: int) -> Optional[Line]:
        return self.all.get(self._by_number.get(number, ""))

    # --- what the other ear hears, on 5 GHz ---------------------------------------
    def five(self, rows: Sequence[Measured], book: Known, home: Home, names: Mapping[str, str],
             at: float, near: Container[str] = ()) -> List[Tuple[str, Measured]]:
        """The frames since the last time; to be called four times a second, also without any.
        Gives each one with the key of its line. ``near``: who has answered the Pi on its network,
        by the kernel; the address book does not know everybody."""
        out: List[Tuple[str, Measured]] = []
        dbm: Dict[str, List[int]] = {}
        for row in rows:
            key, asked = self._by_mac.get(row.mac, ("", -1e9))
            if key not in self.all or not 0 <= at - asked < AGAIN_S:
                old, key = key, self._join_five(row, book, home, names, at, near)
                self._by_mac[row.mac] = key, at
                if old != key and old in self.all and self.all[old].kind == "light":
                    del self.all[old]                          # it is known by now
            if key:
                out.append((key, row))
                dbm.setdefault(key, []).append(row.dbm)
        for key, line in self.all.items():
            line.take_five(dbm.get(key, ()), at)
        if len(self._by_mac) > SENDERS:
            self._by_mac = {mac: x for mac, x in self._by_mac.items() if x[0] in self.all}
        return [(key, row) for key, row in out if self.all[key].band == "5"]

    def _join_five(self, row: Measured, book: Known, home: Home, names: Mapping[str, str],
                   at: float, near: Container[str]) -> str:
        """Who sent it? "" for the box itself."""
        if row.mac in home.own:
            return ""
        if row.mac == self.bssid:
            return (self.all.get(ROUTER) or self._router(at)).key
        d = None if row.point else book.exact(row.mac)
        sender = protocol.Sender(-1, row.mac, -1 if row.point else None)
        if d is None and not (home.is_own(row.mac) if row.point else row.mac in near):
            before = self.all.get(self._by_mac.get(row.mac, ("", 0.0))[0])
            return self._light(before, sender, names, at, "5")
        return self._own(sender, d, names, at, "5")

    # --- what the extra ears hear ---------------------------------------------------
    def ears(self, heard: Mapping[str, bool], book: Known, names: Mapping[str, str], at: float
             ) -> Dict[str, str]:
        """These addresses (is it an access point?) were heard in another room just now. Gives the
        keys of their lines. The ears listen to nobody but the own network, so none is a light."""
        out = {}
        for mac, point in heard.items():
            key, asked = self._by_ear.get(mac, ("", -1e9))
            if key not in self.all or not 0 <= at - asked < AGAIN_S:
                key = (self.all.get(ROUTER) or self._router(at)).key if mac == self.bssid else \
                    self._own(protocol.Sender(-1, mac, -1 if point else None),
                              None if point else book.exact(mac), names, at)
                self._by_ear[mac] = key, at
            line = self.all[key]
            line._on("2.4", at)
            if line.band == "2.4":
                line.heard = at
                if line.ring is None and at - line.since >= FIRM_S:        # the box is deaf to it
                    line.ring = line.lies = 3
                    self._take(line)
                out[mac] = key
        return out

    # --- what the board says ------------------------------------------------------
    def waves(self, said: protocol.Waves, at: float) -> List[Tuple[Line, int, Optional[float]]]:
        """Its line about everybody. Gives the seconds that have ended: ``(line, second,
        value)``. Not everybody is in every line: they take turns when they do not all fit."""
        self.many, out = True, []
        for wave in said.rows:
            line = self.with_number(wave.number)
            if line is not None:
                out += self._done(line, line.take(wave, at))
        return out

    def router_only(self, said: protocol.Motion, at: float
                    ) -> List[Tuple[Line, int, Optional[float]]]:
        """The addition measures one access point only: that one is the picture. Where it tells
        everybody's lines, the router's is among them."""
        line = self.all.get(ROUTER)
        if line is None or self.many and line.number is not None:
            return []
        return self._done(line, line.take(
            protocol.Wave(0, said.score, said.samples, said.rssi), at))

    def until(self, at: float) -> List[Tuple[Line, int, Optional[float]]]:
        """The same when nothing was said: a silent board must not look like calm air."""
        out = []
        for line in self.all.values():
            out += self._done(line, line.seconds.until(at))
            if at - line.heard > SHOWN_S:
                line.silent()
        return out

    @staticmethod
    def _done(line: Line, seconds: list) -> list:
        for _, value, rssi in seconds:
            line.second(value, rssi)
        return [(line, second, value) for second, value, _ in seconds]

    def note(self, at: float, speaks: Mapping[str, str]) -> None:
        """One more row for the picture. Of the lines that count only: a phone that is carried
        changes his own waves, and the page would say that a line trembles there. ``speaks``: the lines that
        speak for a device now -> its key on the page."""
        self.rows.add({speaks[k]: x.share for k, x in self.all.items() if k in speaks and x.counts}, at)

    # --- what they say about the place ----------------------------------------------
    def telling(self) -> List[Line]:
        """The lines that were measured now and stand somewhere."""
        return [x for x in self.all.values() if x.counts and x.share is not None]


__all__ = ["EDGE", "Heard", "Line", "Lines", "ROUTER", "TOP"]
