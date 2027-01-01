# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the places where the box stands and stood. ``data/state/radio/motion-stands.json``.

The box is portable. In which room it stands, which way it faces, what a walk has taught, how a test went: all
of that holds at one place only. So it is kept by the place. When the box is carried away the place **rests**
with all that was learned there; when the box is back there, all of it counts again.

    {"v": 1, "now": {"02:00:00:00:00:01": "s1a2b3c"},
     "list": [{"id": "s1a2b3c", "net": "02:00:00:00:00:01", "room": "Study", "in": "r0c4d1e",
               "stood": {"02:00:00:00:01:01": -52}, "looked": false, "angles": {}, "hand": {}, "north": null,
               "beside": {...}, "walk": "w1a2b3c", "tests": {"alone": [9, 10]}, "taught": {...}, "faces": false,
               "at": 1767186000.0}]}

``now``: for each network the place where the box stands there, or stood last. It is in the list like all others, so
finding a place again changes one word. The list stands in the order of use, the newest last, and nothing goes by
``at``: this Pi has no clock of its own. ``walk`` names a file in ``walks/``. ``taught``: the lessons of "Teach", only
while the box is elsewhere. ``faces``: what is known of directions waits for the answer whether the box still faces
that way.

**How a place is known again.** By how strong the devices arrive (``stood``), and by nothing else; the strengths are
those of the place, so they are written down anew every half hour. In invented flats the same place was known on
another day in 97 to 100 of 100, another room was taken for it in 0 to 1, and one or two metres beside it in 18 to 22.
There are two rules, because the question is another one:

* The program has started again where it was. Then the box stands where it stood, unless half of the devices say
  something else (:func:`carried`).
* The box was carried. Then a place has to show that it is the one (:func:`which`); in doubt the owner is asked. When
  he has said in which room the box stands he is believed, and only the places of that room are looked at
  (:func:`there`).

Pure: no clock, no file, and nothing of a run.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import (Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence,
                    Tuple)

from core import device_names
from core.radio import room_book
from core.radio.files import number
from core.radio.motion_map import MOVED_DB, Directions, Together, is_stranger, point
from core.radio.motion_test import PIECES, STEPS
from core.radio.room_book import same_room

FILE, VERSION = "motion-stands", 1         # for box.load and box.store
MOST, ALL_MOST = 10, 60                    # places of one home, and of all of them
EACH_MOST, IDENT_MAX = 400, 64             # entries of one table, letters of one
PAIRS_MOST = 300                           # neighbours that are kept: the closest ones
ENOUGH, SAME_DB = 3, 5.0                   # so many devices tell a place, and so near they are in the mean
SOON_S, LATE_S = 120.0, 600.0              # the owner is not asked before; whoever has not come by then stays away
SAME, ASK = "same", "ask"                  # what ``which`` says
_ID = re.compile(r"s[0-9a-f]{6}")
_WALK = re.compile(r"w[0-9a-f]{6}")
Lead = Callable[[str], str]                # entry -> the first entry of the same device


class Faced(NamedTuple):
    """What is true only as long as the box faces one way."""
    directions: Directions
    north: Optional[float] = None          # the compass angle of the front


@dataclass(eq=False)
class Stand:
    """One place of the box. Devices are meant by ``Line.ident``, two lines beside each other by their keys."""
    id: str = ""                           # "": the network is not known yet, so nothing of it is kept
    net: str = ""                          # behind which router
    room: str = ""                         # in the owner's word ...
    in_: str = ""                          # ... and which room of the list that is, as it was written down
    stood: Dict[str, int] = field(default_factory=dict)            # dBm of all who stand somewhere
    router: str = ""                       # which of them was the router's own line
    directions: Directions = field(default_factory=Directions)
    north: Optional[float] = None
    waits: Optional[Faced] = None          # the same from before the box was carried, see ``faces``
    beside: Together = field(default_factory=Together)
    walk: str = ""                         # the id of what a walk has taught here
    begun: str = ""                        # the id of a walk that goes on here, or waits to go on
    tests: Dict[str, Tuple[int, int]] = field(default_factory=dict)            # of "Test it": right, of
    taught: Dict[str, Any] = field(default_factory=dict)
    before: str = ""                       # the place from which the box came
    moved: bool = False                    # ... as the strengths say; nobody has said yet whether that is so
    no: Tuple[str, ...] = ()               # places that this one is not: somebody has said so
    twin: str = ""                         # the same place as it was behind the router of before
    at: float = 0.0                        # when it began, epoch

    @property
    def faces(self) -> bool:
        """Is there something that waits for the answer to "Does the box face the same way as before?"?"""
        return self.waits is not None

    @property
    def shown(self) -> bool:
        """Has somebody shown here where devices stand?"""
        return self.faces or _ours(self.directions)

    @property
    def bare(self) -> bool:
        """Has nobody said here where the box stands and what is around it, nor walked?"""
        return not (self.room or self.shown or self.walk or self.begun)

    @property
    def worth(self) -> bool:
        """Is there anything that would be lost with it?"""
        return not self.bare or bool(self.tests or self.taught)

    def turned(self) -> None:
        """The box was carried since: nobody knows which way it faces now."""
        if _ours(self.directions) or self.north is not None:
            self.waits = _both(self.waits, Faced(self.directions, self.north))
        self.directions, self.north = Directions(), None

    def faces_as_before(self, yes: bool) -> None:
        """The answer. What was shown since the box is back counts either way."""
        if yes and self.waits:
            self.directions, self.north = _both(self.waits, Faced(self.directions, self.north))
        self.waits = None

    def looked(self, angles: Mapping[str, float], north: Optional[float]) -> None:
        """Somebody has turned round with the box: that says anew where everybody stands. Where he has put a device
        himself it stays."""
        self.directions, self.north = Directions(dict(angles), self.directions.hand, True), north
        hand = self.waits.directions.hand if self.waits else {}
        self.waits = Faced(Directions(hand=hand)) if hand else None

    def takes(self, now: "Stand") -> None:
        """The box is back here, as has just turned out. What somebody has made in the meantime, when it still
        looked like a new place, belongs to this one."""
        if now.directions.looked:
            self.looked(now.directions.angles, now.north)
        self.directions = Directions(self.directions.angles, {**self.directions.hand, **now.directions.hand},
                                     self.directions.looked)
        self.tests, self.taught = {**self.tests, **now.tests}, self.taught or now.taught
        self.begun = now.begun or self.begun
        self.room, self.in_ = (now.room, now.in_) if now.room else (self.room, self.in_)

    def since(self, twin: "Stand") -> Dict[str, Any]:
        """What somebody has made here after it was taken for the place that ``twin`` still is, but for the room."""
        mine, old = self.directions.without_strangers(), twin.directions
        angles = {k: a for k, a in mine.angles.items() if k not in old.angles}
        hand = {k: xy for k, xy in mine.hand.items() if old.hand.get(k) != xy}
        return {"directions": Directions(angles, hand, mine.looked and bool(angles)),
                "north": self.north if self.north != twin.north else None,
                "tests": {k: v for k, v in self.tests.items() if twin.tests.get(k) != v},
                "walk": self.walk if self.walk != twin.walk else "",
                "begun": self.begun if self.begun != twin.begun else ""}


def _ours(directions: Directions) -> bool:
    """Lights are for one run only."""
    return directions.any and directions.without_strangers().any


def _both(old: Optional[Faced], new: Faced) -> Faced:
    if old is None:
        return new
    return Faced(Directions({**old.directions.angles, **new.directions.angles},
                            {**old.directions.hand, **new.directions.hand},
                            old.directions.looked or new.directions.looked),
                 old.north if new.north is None else new.north)


# --- by how strong everybody arrives ------------------------------------------------------------------
def apart(then: Mapping[str, int], now: Mapping[str, int], lead: Lead = str) -> List[float]:
    """By how many dB each device that was heard both times arrives differently. Several entries of one device
    are one witness."""
    each: Dict[str, List[int]] = {}
    for ident, dbm in then.items():
        if ident in now:
            each.setdefault(lead(ident), []).append(abs(dbm - now[ident]))
    return [sum(x) / len(x) for x in each.values()]


def _elsewhere(off: Sequence[float]) -> bool:
    return 2 * sum(d >= MOVED_DB for d in off) >= len(off)


def carried(then: Mapping[str, int], now: Mapping[str, int], lead: Lead = str) -> Optional[bool]:
    """After a start in the same network: was the box put somewhere else than where it heard ``then``? None: too
    few of them are heard yet, and it has to be at least two, or the only one."""
    off = apart(then, now, lead)
    if not off or len(off) < min(2, len(set(map(lead, then)))):
        return None
    return _elsewhere(off)


def which(places: Iterable[Stand], now: Mapping[str, int], waited: float, lead: Lead = str
          ) -> Tuple[Optional[Stand], str]:
    """At which of these places does the box stand, by the strengths of ``now`` (without the router's own line)?
    ``SAME``: at this one. ``ASK``: perhaps, and only the owner knows. None and "": at none of them, or nobody can
    tell yet. ``waited``: seconds since the box began to listen where it is."""
    found = []
    for n, place in enumerate(places):
        then = {k: dbm for k, dbm in place.stood.items() if k != place.router}
        off = apart(then, now, lead)
        if not off or _elsewhere(off):
            continue
        enough = len(off) >= ENOUGH and 2 * len(off) > len(set(map(lead, then)))
        mean = sum(off) / len(off)
        if enough and mean <= SAME_DB:
            found.append((0, mean, -n, place, SAME))
        elif waited >= (SOON_S if enough else LATE_S):
            found.append((1 if enough else 2, mean, -n, place, ASK))
    best = min(found, key=lambda x: x[:3], default=None)       # of two alike the one used last
    return (None, "") if best is None else best[3:]


def there(places: Iterable[Stand], now: Mapping[str, int], waited: float, lead: Lead = str) -> Optional[Stand]:
    """The owner has said in which room the box stands, and these are its places in that room. He is believed: it
    is the one that fits best, unless the strengths say that the box stands at another spot of the room."""
    found = []
    for n, place in enumerate(places):
        off, says = apart(place.stood, now, lead), carried(place.stood, now, lead)
        if says is None and waited >= LATE_S:
            says = bool(off) and _elsewhere(off)
        if says is False:
            found.append((sum(off) / len(off) if off else float(MOVED_DB), -n, place))
    best = min(found, key=lambda x: x[:2], default=None)
    return best[2] if best else None


# --- all of them ---------------------------------------------------------------------------------------
class Stands:
    def __init__(self, stored: Any = None) -> None:
        said = stored if isinstance(stored, dict) and number(stored.get("v"), 0) <= VERSION else {}
        rows = said.get("list") if isinstance(said.get("list"), list) else []
        read = {s.id: s for s in map(_read, rows[-ALL_MOST:]) if s}
        self.list: List[Stand] = list(read.values())           # in the order of use, the newest last
        rows = said.get("now")
        self.now: Dict[str, str] = {net: id_ for net, id_ in rows.items() if is_id(id_) and id_ in read} \
            if isinstance(rows, dict) else {}                  # network -> its place of now or of the last time

    def of(self, id_: str) -> Optional[Stand]:
        return next((s for s in self.list if s.id == id_), None) if id_ else None

    def last(self, net: str) -> Optional[Stand]:
        """The place where the box stood last behind this router."""
        return self.of(self.now.get(net, ""))

    def use(self, stand: Stand, net: str, instead: Optional[Stand] = None) -> Stand:
        """The box stands here now. All others rest, as far as something would be lost with them. ``instead``: that
        one was only taken for another place, and nothing stays of it."""
        others = [s for s in self.list if s not in (stand, instead) and s.worth]
        for s in others:
            s.beside = _closest(s.beside)              # as they are on the card, or each writing would sort them anew
        rest = {s.id for s in others}
        self.now = {n: id_ for n, id_ in self.now.items() if n != net and id_ in rest}
        stand.net, self.now[net], self.list = net, stand.id, [*others, stand]
        return stand

    def _new_id(self) -> str:
        taken = {s.id for s in self.list}
        while (id_ := "s" + secrets.token_hex(3)) in taken:
            pass
        return id_

    def new(self, at: float = 0.0, **what: Any) -> Stand:
        """A place of which nothing is known yet; it counts from :meth:`use` on."""
        return Stand(self._new_id(), at=at, **what)

    def along(self, stand: Stand, net: str) -> Stand:
        """The box stands where it stood, only behind another router (``net``). Until the strengths have said so
        (:meth:`sure`) the place is also kept as it was: it may turn out that this is another home after all."""
        twin = self.of(stand.twin)
        if twin is not None and twin.net == net:       # it is behind the one of before again
            self.sure(stand)
        elif twin is None and stand.worth and stand.net != net:
            twin = _read({**_written(stand), "id": self._new_id()})
            self.list.insert(self.list.index(stand), twin)
            stand.twin = self.now[stand.net] = twin.id
        return stand

    def sure(self, stand: Stand) -> None:
        """It is the same place: nobody needs it twice."""
        self.forget([s for s in self.list if stand.twin and s.id == stand.twin])
        stand.twin = ""

    def as_before(self, stand: Stand) -> Optional[Stand]:
        """It was not the same place: that one is there again as it was, under its own name."""
        twin, stand.twin = self.of(stand.twin), ""
        if twin is not None:
            swap = {twin.id: stand.id, stand.id: twin.id}
            self.now = {net: swap.get(id_, id_) for net, id_ in self.now.items()}
            twin.id, stand.id = stand.id, twin.id
        return twin

    def trim(self, home: Lead) -> None:
        """No more than ``MOST`` places of a home, and ``ALL_MOST`` of all. The one that was not used for longest goes
        first, and those with a walk only after all others. Never the place of now, nor the one of which the owner
        is asked just now. ``home``: to which home a network belongs; one that has none is like a home."""
        here = self.list[-1] if self.list else None
        stay = {here.id, here.before} if here else set()
        homes = {s.id: home(s.net) or s.net for s in self.list}

        def too_many(of: Sequence[Stand], most: int) -> None:
            old = [s for s in sorted(of, key=lambda s: bool(s.walk or s.begun)) if s.id not in stay]
            self.forget(old[:max(0, len(of) - most)])
        for name in dict.fromkeys(homes.values()):
            too_many([s for s in self.list if homes[s.id] == name], MOST)
        too_many(self.list, ALL_MOST)

    def forget(self, places: Sequence[Stand]) -> None:
        self.list = [s for s in self.list if s not in places]
        left = {s.id for s in self.list}
        self.now = {net: id_ for net, id_ in self.now.items() if id_ in left}

    def take(self, net: str, head: Stand, of: str = "") -> None:
        """What ``motion-place.json`` says of this network. ``of``: the place from which that was copied, so there is
        nothing new in it. Without one an older program has written it, and what it says counts: it has only one
        place for each network. What it does not say it may have thrown away by itself, so that is not lost here."""
        if of and self.of(of) or not (head.worth or head.stood or head.beside.order):
            return
        now = self.last(net)
        says = carried(now.stood, head.stood) if now else True
        if now is None or says or says is None and head.bare and now.worth:
            head.id, head.before = of if is_id(of) else self._new_id(), now.id if now else ""
            self.use(head, net)
            return
        if head.room and same_room(head.room) != same_room(now.room) and (not head.in_ or head.in_ != now.in_):
            now.room, now.in_ = head.room, head.in_
        if _ours(head.directions):
            now.directions, now.north = head.directions, head.north
        now.stood, now.router = (head.stood, "") if head.stood else (now.stood, now.router)
        now.beside = head.beside if head.beside.order else now.beside

    def written(self) -> Dict[str, Any]:
        return {"v": VERSION, "now": dict(self.now), "list": [_written(s) for s in self.list]}


# --- the file ----------------------------------------------------------------------------------------
def faced(directions: Directions, north: Optional[float]) -> Dict[str, Any]:
    """As both files have it."""
    d = directions.without_strangers()
    return {"looked": d.looked, "angles": {k: round(a, 1) for k, a in d.angles.items()},
            "hand": {k: list(xy) for k, xy in d.hand.items()}, "north": north}


def read_faced(said: Mapping[str, Any]) -> Faced:
    angles = {k: float(a) % 360 for k, a in table(said, "angles") if number(a) is not None}
    hand = {k: where for k, xy in table(said, "hand")
            if isinstance(xy, list) and len(xy) == 2 and (where := point(*xy))}
    north = number(said.get("north"))
    return Faced(Directions(angles, hand, said.get("looked") is True and bool(angles)),
                 None if north is None else north % 360)


def read_strengths(said: Mapping[str, Any], name: str = "stood") -> Dict[str, int]:
    return {k: s for k, s in table(said, name) if type(s) is int and -127 <= s < 0}


def table(said: Mapping[str, Any], name: str) -> List[Tuple[str, Any]]:
    """The rows of a table that a file holds, without those of other networks."""
    rows = said.get(name)
    return [(k, v) for k, v in list(rows.items())[-EACH_MOST:]
            if 0 < len(k) <= IDENT_MAX and not is_stranger(k)] if isinstance(rows, dict) else []


def _written(s: Stand) -> Dict[str, Any]:
    """``waits`` stands where every reader looks for directions: that is what would be lost. What was shown since is
    beside it (``since``)."""
    first, since = (s.waits, Faced(s.directions, s.north)) if s.waits else (Faced(s.directions, s.north), None)
    out = {"id": s.id, "net": s.net, "room": s.room, "in": s.in_, "stood": s.stood, **faced(*first),
           "beside": _closest(s.beside).written(), "walk": s.walk, "tests": {k: list(v) for k, v in s.tests.items()},
           "taught": s.taught, "faces": s.faces, "at": round(s.at, 1)}
    more = {"router": s.router, "since": faced(*since) if since and _ours(since.directions) else None,
            "before": s.before, "moved": s.moved, "no": list(s.no), "twin": s.twin, "begun": s.begun}
    return {**out, **{k: v for k, v in more.items() if v}}


def _closest(beside: Together) -> Together:
    """Of many neighbours those that are the closest. Sixty lines have 1770 pairs, and most of them say nothing."""
    said = beside.written()
    if len(said["both"]) <= PAIRS_MOST:
        return beside
    alone = said["alone"]
    said["both"] = sorted(said["both"], key=lambda x: (-x[2] / min(alone[x[0]], alone[x[1]]), -x[2]))[:PAIRS_MOST]
    return Together.read(said)


def _read(said: Any) -> Optional[Stand]:
    """Whatever the file held; what makes no sense is left out."""
    if not isinstance(said, dict) or not is_id(said.get("id")) or not _text(said, "net"):
        return None
    room, first = device_names.clean(_text(said, "room")), read_faced(said)
    now = first
    if said.get("faces") is True and (_ours(first.directions) or first.north is not None):
        now = read_faced(said["since"]) if isinstance(said.get("since"), dict) else Faced(Directions())
    walk, begun, no = _text(said, "walk"), _text(said, "begun"), said.get("no")
    return Stand(
        said["id"], said["net"], room, said["in"] if room and room_book.is_id(said.get("in")) else "",
        stood=read_strengths(said), router=_text(said, "router"), directions=now.directions, north=now.north,
        waits=None if now is first else first, beside=Together.read(said.get("beside")),
        walk=walk if _WALK.fullmatch(walk) else "", begun=begun if _WALK.fullmatch(begun) else "",
        tests=read_tests(said.get("tests")),
        taught=said["taught"] if isinstance(said.get("taught"), dict) else {}, before=_text(said, "before"),
        moved=said.get("moved") is True, no=tuple(filter(is_id, no[:EACH_MOST])) if isinstance(no, list) else (),
        twin=_text(said, "twin"), at=number(said.get("at"), 0.0))


def _text(said: Mapping[str, Any], name: str) -> str:
    value = said.get(name)
    return value if isinstance(value, str) and len(value) <= 200 else ""


def read_tests(said: Any) -> Dict[str, Tuple[int, int]]:
    rows = {k: said[k] for k in STEPS if k in said} if isinstance(said, dict) else {}
    return {k: (v[0], v[1]) for k, v in rows.items() if isinstance(v, list) and len(v) == 2
            and all(type(x) is int for x in v) and 0 <= v[0] <= v[1] <= PIECES and v[1]}


def is_id(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def other_keys(beside: Together, names: Mapping[str, str]) -> Together:
    """The same neighbours, for a page that calls the devices something else (``names``: old key -> new key): behind
    another router every device has another key. Whom nobody knows there is left out."""
    said = beside.written()
    return Together.read({
        "alone": {names[k]: n for k, n in said["alone"].items() if k in names},
        "both": [[names[a], names[b], n] for a, b, n in said["both"] if a in names and b in names],
        "order": [names.get(k, "") for k in said["order"]]})


__all__ = ["ASK", "ENOUGH", "FILE", "Faced", "LATE_S", "MOST", "SAME", "SAME_DB", "SOON_S", "Stand", "Stands", "apart",
           "carried", "faced", "is_id", "other_keys", "read_faced", "read_strengths", "read_tests", "table", "there",
           "which"]
