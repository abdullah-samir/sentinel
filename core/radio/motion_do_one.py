# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: several entries that are one device, as a person says so, and as the box finds out.

The store is ``core/device_bonds.py``, the signs of one box ``one_box.py``, and rows from lines ``motion_one.py``.

**What a person says counts.** He puts together what he wants, and is told when it looks like two boxes. "Take
apart" and "No" hold for ever. Each of these orders can be taken back by its number, that one alone, and only while
nobody has changed the same entries since.

**What the box does by itself** is little: radios whose addresses say that they are one box, when no other radio
could be meant and nobody has said anything that would be hidden by it: two names, two rooms, a bond of his own. All
else is a question. It looks again when the list of the own radios changes, and what it would not put together any
more it takes apart itself, without a "no". It does nothing by itself while the list of the bonds, or one that was put
aside, could not be read: there may have been a "no" in it.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import (Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple, TypeVar,
                    Union)

from core import device_bonds, device_names
from core.device_bonds import BOX as BY_BOX, YOU, Bond, Bonds
from core.device_kinds import ROUTERS, called
from core.radio import motion_words as words, one_box, places, room_book
from core.radio.known import Home, Known
from core.radio.motion_lines import Line
from core.radio.motion_map import is_stranger
from core.radio.motion_one import Row, Whole
from core.radio.motion_run import AGAIN_S, RANKS, Orders, Question, Run
from core.radio.motion_things import BOX
from core.radio.motion_watch import FILE as CHOSEN
from core.radio.motion_words import NOT_NOW
from core.radio.one_box import Entry, Finding
from core.radio.parts import Answer

log = logging.getLogger("sentinel.radio")

LOOK_S = 600.0                             # the signs are looked at when something has changed, else so often
DAY_S = 86400.0                            # a radio that is new here for less may be one of several: wait
KEYS_MAX = 40                              # chosen at once
UNDO_MAX = 20                              # orders that can be taken back
T = TypeVar("T")


class Alike(NamedTuple):
    """A question of the box: are these one device?"""
    id: str                                # "a7", counted up; nothing made from an address
    entries: Tuple[str, ...]
    why: str


@dataclass
class Undo:
    """What one order has changed."""
    before: Bonds
    after: Bonds
    lead: str = ""
    room: str = ""                         # the id that was written down for it ...
    stood: Dict[str, dict] = field(default_factory=dict)       # ... and what had stood there before
    out: Set[str] = field(default_factory=set)                 # entries that are left out only since then
    net: str = ""


class Named(NamedTuple):
    """The last name that somebody gave a device here."""
    given: str
    called: str                            # what the page called it before
    names: Dict[str, str]                  # what its entries were called, "" for no name


class Found(NamedTuple):
    """What the signs say now, worked out in a job."""
    findings: List[Finding]
    over: List[Bond]                       # bonds of the box that it would not make any more
    twos: List[Tuple[Bond, str, str]]      # bonds of a person that look like two boxes: the entry that does not
    #                                        belong there, and why
    unknown: bool                          # there is a radio of which nobody knows the band: nothing is sure


def radios(home: Home, book: Known) -> Tuple[Dict[str, Entry], bool]:
    """The radios of the own network and the addresses that scans have found for its router and its access points,
    by entry. And is there one of which nobody knows on which band it is?"""
    cable = {d.mac for d in book.devices if d.mac and d.kind in ROUTERS and d.here is not False} | {home.router[1]}
    out = {mac.lower(): Entry(mac.lower()) for mac in cable if mac}
    out.update({p.bssid.lower(): Entry(p.bssid.lower(), p.band, p.channel, p.ssid, p.wps)
                for p in home.points.values() if p.band})
    return out, any(not p.band for p in home.points.values())


class OneOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_one(self) -> None:
        config = self.box.config
        self.rows = self.things.rows
        self._sound = device_bonds.readable(config) and not device_bonds.put_aside(config)
        self._alike: List[Alike] = []                  # the oldest first
        self._twos: List[Tuple[Alike, Bond, str]] = []         # the question, the bond, the entry
        self._looked: Any = None                       # what the signs were looked at for
        self._signs_due = 0.0                          # while the radar is off
        self._around: Tuple[Any, tuple] = (None, ())   # the own network as it was then, and its radios
        self._asked_ids = self._orders = 0             # counted up: questions, orders that can be taken back
        self._undos: Dict[int, Undo] = {}
        self._one_named: Dict[str, Named] = {}         # by lead

    def _enter_one(self, run: Optional[Run], net: str) -> None:
        self._alike, self._twos, self._looked = [], [], None

    def _tick_one(self, run: Optional[Run]) -> None:
        mono = self.box.mono()
        if run or mono >= self._signs_due:
            self._signs_due = mono + AGAIN_S           # while nobody uses it, a day has to cost nothing
            self._look_for_signs(run)

    def _second_one(self, run: Run, moves: bool) -> None:
        pass

    def _moved_one(self, run: Run) -> None:
        pass

    def _fell_one(self, run: Run) -> None:
        pass

    def _lines_one(self, run: Run) -> None:
        pass

    def _view_one(self, run: Optional[Run]) -> Dict[str, Any]:
        return {"alike": [{"id": x.id, "keys": [r.key for r in rows], "why": x.why}
                          for x, rows in self._proposed(run)]}

    def _pulse_one(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_one(self, run: Run, row: Row) -> Dict[str, Any]:
        """What stands below a device of several lines. One that a person has put together shows it also while only
        one of its lines is there: else he could not take it apart."""
        bond = self.things.bonds.bond(row.lead)
        if bond is None or len(row.lines) < 2 and bond.by != YOU:
            return {}
        return {"one": {"by": bond.by, "lines": [
            {"key": k, "band": x.band, "name": self._own_name(x), "dbm": x.rssi, "rate": round(x.measured, 1),
             "stands": k == row.stands} for k in row.lines for x in (run.lines.all[k],)]}}

    def _question_one(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        return [(RANKS["one"], self._ask_one(run, *x)) for x in self._proposed(run)[:1]] + \
            [(RANKS["two"], self._ask_two(*x)) for x in (self._twos[:1] if run else ())]

    def _ask_one(self, run: Run, x: Alike, rows: Sequence[Row]) -> Question:
        return Question(f"one:{x.id}", words.look_like_one(self._listed(run, rows), x.why), *words.BOTH_BUTTONS,
                        answer=lambda yes: (self._do_one_yes if yes else self._do_one_no)({"id": x.id}))

    def _ask_two(self, x: Alike, bond: Bond, entry: str) -> Question:
        name = self.things.called(entry, self._known_as(entry))
        return Question(f"two:{x.id}", words.may_be_two(name, x.why), *words.TWO_BUTTONS,
                        answer=lambda yes: self._two_answered(bond, entry, yes))

    def _end_one(self, run: Run) -> None:
        self.rows.forget()

    # --- devices of several lines, for whoever shows them --------------------------------------
    def _whole(self, run: Run, row: Row) -> Union[Line, Whole]:
        """The device of this row for the picture and the words: with the name and the place that its owner has
        written down, also for an access point. Where that is what the one line of it says, that line."""
        x, things = run.lines.all[row.stands], self.things
        if x.kind == "light":
            return x
        bond, name, room = things.bonds.bond(row.lead), things.called(row.lead, x.name), things.place(row.lead)
        if bond is None:
            return x if (name, room) == (x.name, x.room) else Whole(row.key, x.idents, name, x.kind, x.ring, room, x.share)
        lines = [run.lines.all[k] for k in row.lines]
        kind = "router" if things.is_router(row.lead) else next((y.kind for y in lines if y.ident == row.lead), x.kind)
        return Whole(row.key, bond.of, name, kind, min((y.ring for y in lines if y.ring), default=None), room, x.share)

    def _device(self, run: Run, key: str) -> Union[Line, Whole]:
        """The device of this line."""
        row = self.rows.of(key)
        return run.lines.all[key] if row is None else self._whole(run, row)

    def _devices(self, keys: Iterable[str]) -> List[str]:
        """The devices of these lines, each one once."""
        return list(dict.fromkeys(map(self.rows.row_of, keys)))

    def _by_device(self, table: Optional[Mapping[str, T]], best: Optional[Callable[[Iterable[T]], T]] = None) -> Any:
        """What is known of each line, for the page: a device has that of the line that speaks for it, or the
        ``best`` of them."""
        rows = [r for r in self.rows.bound if len(r.lines) > 1]
        if not rows or not table:
            return table
        out = dict(table)
        for r in rows:
            got = {k: out.pop(k) for k in r.lines if k in out}
            if got:
                out[r.key] = best(got.values()) if best else got.get(r.stands, next(iter(got.values())))
        return out

    def _turns_round(self, run: Run) -> Optional[Dict[str, Any]]:
        """"Look round" while it goes on: how strong each device arrives from every side."""
        said = run.round.pulse(run.at) if run.round else None
        return said and {**said, "seen": self._by_device(said["seen"])}

    def _dots(self, run: Run) -> List[list]:
        """The phones that are carried about, each one once: key, where, how sure that is."""
        return [[k, *dot[1:]] for k, dot in self._by_device({m[0]: m for m in run.dots.moving()}).items()]

    def _waiting(self, run: Run) -> int:
        """So many devices wait for their turn to be asked: those of which no line is asked all the time."""
        waits = run.turns.waiting
        return len(set(self._devices(waits)) - set(self._devices(k for k in run.turns.asked if k not in waits)))

    def _called(self, key: str) -> str:
        """What the page calls the device of this line or row, also while the radar is off."""
        row = self.rows.of(key) if self.run else None
        if row is not None and row.stands in self.run.lines.all:
            return self._whole(self.run, row).name
        entry = self.things.of(key)
        return self.things.called(entry, self._known_as(entry)) if entry else ""

    def _own_name(self, x: Line) -> str:
        """What the line itself is called below its device: an access point as the network that it calls."""
        point = self.box.home().points.get(x.ident.upper()) if x.point else None
        return point.ssid if point is not None and point.ssid else x.name

    def _known_as(self, entry: str) -> str:
        """The same of an entry that has no line now."""
        point, d = self.box.home().points.get(entry.upper()), self.box.known().by_key(entry)
        return d.name if d is not None else point.ssid if point is not None and point.ssid else "Access point"

    def _listed(self, run: Run, rows: Sequence[Row]) -> List[str]:
        """The names of several devices; two of one name with the band as well."""
        names = [self._whole(run, r).name for r in rows]
        return [n if names.count(n) < 2 else f"{n}, {run.lines.all[r.stands].band} GHz" for n, r in zip(names, rows)]

    # --- the signs of one box ---------------------------------------------------------------------
    def _radios(self) -> Dict[str, Entry]:
        return radios(self.box.home(), self.box.known())[0]

    def _look_for_signs(self, run: Optional[Run]) -> None:
        """Whenever something is another one, and every ten minutes, because a day may have passed. In a job: in an
        office there are thirty radios, each with a dozen neighbours."""
        busy = run is not None and (self.walk.walking or self._turning(run) or self.teacher.lesson or self.trial.now)
        if not self.places.net or not self._ready() or busy:   # nothing changes while somebody is at work here
            return
        home = self.box.home()
        if home is not self._around[0]:                # a new one twice a minute, and mostly the same
            self._around = home, tuple(sorted((p.bssid, p.channel or p.mhz or 0, p.ssid, p.wps)
                                              for p in home.points.values()))
        mark = (self.things.stamp, self.places.net, self._around[1], int(self.box.mono() // LOOK_S), self.box.clock_ok())
        if mark == self._looked:
            return
        book, bonds = self.box.known(), self.things.bonds

        def look() -> Found:
            own, unknown = radios(home, book)
            all_ = list(own.values())
            twos = [(b, one_box.stranger(here), one_box.doubt(here)) for b in bonds.one if b.by == YOU and not b.sure
                    and one_box.doubt(here := [own[k] for k in b.of if k in own])]
            return Found(one_box.findings(all_, bonds.may, bonds.lead),
                         [b for b in bonds.one if b.by == BY_BOX and not one_box.still_sure(b.of, all_)], twos, unknown)

        def looked(found: Optional[Found], error: Optional[Exception]) -> None:
            if error is not None:
                log.warning("movement radar: which entries are one device could not be found out: %s", error)
            elif self._looked == mark and bonds is self.things.bonds:
                self._found(found)
        if self.box.job("motion-one", look, looked):
            self._looked = mark

    def _found(self, found: Found) -> None:
        """What follows from the signs: bound by itself, asked, or nothing."""
        now = self.box.now()
        self._sound = self._sound and device_bonds.readable(self.box.config)
        by_itself = self._sound and not found.unknown
        wait = not self.box.clock_ok() or any(now - p.since < DAY_S for p in self.box.home().points.values())
        if found.over and by_itself:                   # then it looks once more, because the bonds are others
            return self._by_itself([(Bonds.loosen, b) for b in found.over])
        ask, bind = [], []
        for x in found.findings:
            if not x.sure or not by_itself or self._would_hide(x.keys):
                ask.append(x)
            elif not wait:                             # a sure one that is only too new is not worth a question
                bind.append((Bonds.bind, x.keys, BY_BOX, now, self._scanned()))
        self._alike = [next((x for x in self._alike if set(x.entries) == set(f.keys)), None) or self._ask_whether(f.keys, f.why)
                       for f in ask]
        self._alike.sort(key=lambda x: int(x.id[1:]))
        old = {(b.of, e): x for x, b, e in self._twos}
        self._twos = [(old.get((b.of, e)) or self._ask_whether(b.of, why), b, e) for b, e, why in found.twos]
        if bind:
            self._by_itself(bind)

    def _by_itself(self, changes: Iterable[tuple]) -> None:
        for how, *args in changes:
            try:
                device_bonds.change(self.box.config, how, *args)
            except (OSError, ValueError) as why:
                log.warning("movement radar: what the box puts together was not kept: %s", why)
        self._several_changed()

    def _ask_whether(self, entries: Iterable[str], why: str) -> Alike:
        self._asked_ids += 1
        return Alike(f"a{self._asked_ids}", tuple(entries), why)

    def _would_hide(self, entries: Iterable[str]) -> bool:
        """Would something vanish that a person has said, if these became one: a second name, a second room? Or has
        he put one of them together with others himself? Then it is his to say."""
        things, entries = self.things, list(entries)
        names = {name for k in entries for name in things.names(k).values()}
        rooms = {room for k in entries if (room := things.shown(k))}
        return len(names) > 1 or len(rooms) > 1 or any(
            (b := things.bonds.bond(k)) is not None and b.by == YOU for k in entries)

    def _scanned(self) -> List[str]:
        """Under these entries something stands on Assets."""
        return [d.key for d in self.box.known().devices]

    def _proposed(self, run: Optional[Run]) -> List[Tuple[Alike, List[Row]]]:
        """The questions that can be asked now: about devices that stand on the page. None while the radar is off."""
        if run is None or not self._alike:
            return []
        row_of = {run.lines.all[k].ident: r for r in self.rows.rows(run.lines) for k in r.lines}
        asked = [(x, list(dict.fromkeys(row_of[k] for k in x.entries if k in row_of))) for x in self._alike]
        return [(x, rows) for x, rows in asked if len(rows) > 1]

    # --- orders ---------------------------------------------------------------------------------------
    def _do_one(self, args: dict) -> Answer:
        """These ``keys`` are one device. When only he can say more the answer is not ok, and ``data.ask`` says what
        is missing: ``sure`` (they look like two boxes) or ``room`` (they stand in several)."""
        keys, entries = args.get("keys"), []
        self.things.look()
        for key in keys[:KEYS_MAX + 1] if isinstance(keys, list) else ():
            if isinstance(key, str) and is_stranger(key):
                return Answer(False, words.STRANGER)
            entry = self.things.of(key)
            if not entry or entry == BOX:
                return Answer(False, device_bonds.ITSELF if entry else NOT_NOW)
            entries.append(entry)
        return self._bind(entries, args)

    def _do_one_yes(self, args: dict) -> Answer:
        """"Yes, one device": the question of the box with this ``id``."""
        x = next((x for x in self._alike if x.id == args.get("id")), None)
        if x is None:
            return Answer(False, words.ANSWERED)
        said = self._bind(list(x.entries), args)
        if said.ok:
            self._alike.remove(x)
        return said

    def _do_one_no(self, args: dict) -> Answer:
        """"No": never again."""
        x = next((x for x in self._alike if x.id == args.get("id")), None)
        if x is None:
            return Answer(False, words.ANSWERED)
        said = self._change(words.NOT_AGAIN, Bonds.never, x.entries)
        if said.ok:
            self._alike.remove(x)
        return said

    def _do_one_apart(self, args: dict) -> Answer:
        """Take it apart, or with ``line`` take only this one out."""
        self.things.look()
        entry, line = self.things.of(args.get("key")), args.get("line")
        bond = self.things.bonds.bond(entry) if entry else None
        if bond is None:
            return Answer(False, words.NOT_ONE)
        if line is None:
            return self._change(words.APART, Bonds.take_apart, bond.of)
        out = self.things.of(line)
        if out not in bond.of:
            return Answer(False, NOT_NOW)
        return self._change(words.OUT if len(bond.of) > 2 else words.APART, Bonds.take_apart, [out])

    def _do_one_undo(self, args: dict) -> Answer:
        """The order with this number is taken back, and nothing else."""
        undo = self._undos.get(args.get("n")) if type(args.get("n")) is int else None
        if undo is None:
            return Answer(False, words.TOO_LATE)
        config = self.box.config
        try:
            device_bonds.load(config).undone(undo.before, undo.after)          # may it be?
            if undo.room and places.rooms(config).get(undo.lead, ("",))[0] == undo.room:
                # Unless he has given it another room by now. In one write: it never stands nowhere.
                places.put_back(config, {undo.lead: None, **undo.stood})
            device_bonds.change(config, Bonds.undone, undo.before, undo.after)
        except OSError:
            return Answer(False, words.NOT_SAVED)
        except ValueError as why:                      # these have been changed once more since
            return Answer(False, str(why))
        del self._undos[args["n"]]
        if undo.out and undo.net == self.watch.net:
            self.watch.now.leave_out(undo.out, False)
            self._keep_soon(CHOSEN, self.watch.written)
        self._looked = None                            # a question that was answered with it may come again
        self._several_changed()
        return Answer(True, "")

    def _do_name(self, args: dict) -> Answer:
        """What its owner calls this device; "" and it goes by what is known of it. ``was``: he takes back a name
        that he has given a moment ago. The answer says which one he had given before, "" for none."""
        self.things.look()
        entry, name, was = self.things.of(args.get("key")), args.get("name"), args.get("was")
        if not entry or entry == BOX or not isinstance(name, str):
            return Answer(False, NOT_NOW)
        now, key = self.things.name(entry), self.things.key(entry)
        lead, shown, name = self.things.lead(entry), self._called(key), device_names.clean(name)
        if was is not None and device_names.clean(was) not in (now, shown):
            return Answer(False, device_bonds.CHANGED)
        # Given at the lead, taken away at every entry, or an old name of another one would come up.
        given = {lead: name} if name else dict.fromkeys(self.things.bonds.of(entry), "")
        last = self._one_named.get(lead)
        if was is not None and last is not None and last.given == now and name in (last.called, last.names.get(lead)):
            given = last.names                         # taken back: all of them have what they had
        before = {k: self.things.names(entry).get(k, "") for k in self.things.bonds.of(entry)}
        try:
            device_names.save_all(self.box.config, given)
        except OSError:
            return Answer(False, words.NOT_SAVED)
        except ValueError as why:
            return Answer(False, str(why))
        self._one_named[lead] = Named(name, shown, before)
        self.things.look()
        return Answer(True, words.is_called(self._called(key)), {"was": now})

    # --- how they are carried out ------------------------------------------------------------------------
    def _bind(self, entries: List[str], args: Mapping[str, Any]) -> Answer:
        """These are one device from now on, because a person says so."""
        config, things, room = self.box.config, self.things, args.get("room")
        things.look()
        entries = list(dict.fromkeys(entries))
        entries += self._cable(entries, args.get("router") is True)
        bonds, own = things.bonds, self._radios()
        whole = list(dict.fromkeys(m for k in entries for m in bonds.of(k)))
        why = one_box.doubt([own[k] for k in whole if k in own])
        if why and args.get("sure") is not True and not any(b.sure for k in entries if (b := bonds.bond(k))):
            return Answer(False, why, {"ask": "two", "rooms": [], "say": why})
        stand: Dict[str, str] = {}                     # room -> the first that stands there
        for k in entries:
            if room_ := things.shown(k):
                stand.setdefault(room_, things.called(k, self._known_as(k)))
        try:
            bonds.bind(entries)                        # can it be at all? Else no room is made for it
            to = self._meant(room) if isinstance(room, str) and room else ""
        except (ValueError, room_book.NotDone) as no:
            return Answer(False, str(no))
        if len(stand) > 1 and not to:
            book = room_book.load(config)
            say = words.stand_apart(list(stand.values()), [book.name(k) for k in stand])
            return Answer(False, say, {"ask": "rooms", "rooms": list(stand), "say": say})
        out = self._all_out(entries)
        said = self._change("", Bonds.bind, entries, YOU, self.box.now(), self._scanned(), bool(why))
        if not said.ok:
            return said
        undo, lead = self._undos[said.data["n"]], things.lead(entries[0])
        if to and things.shown(lead) != to and not self._put_into(undo, lead, to):
            self._do_one_undo({"n": said.data["n"]})   # half of it is not what he wanted
            return Answer(False, words.NOT_SAVED)
        if out:                                        # it is left out, because all of them were
            undo.out, undo.net = set(things.bonds.of(lead)) - self.watch.now.off, self.watch.net or ""
            self.watch.now.leave_out(undo.out, True)
            self._keep_soon(CHOSEN, self.watch.written)
        self._several_changed()
        row = self.rows.of_lead(lead) if self.run else None
        lines = len(row.lines) if row else sum(k in self.place.keys for k in things.bonds.of(lead)) or len(entries)
        key = things.key(lead)
        return Answer(True, words.are_one(self._called(key), lines), {**said.data, "key": key})

    def _change(self, good: str, how: Callable[..., Bonds], *args: Any) -> Answer:
        """One change of the bonds, with a number by which it can be taken back. It counts when it is on the card."""
        try:
            before, after = device_bonds.step(self.box.config, how, *args)
        except OSError:
            return Answer(False, words.NOT_SAVED)
        except ValueError as why:
            return Answer(False, str(why))
        self._orders += 1
        self._undos[self._orders] = Undo(before, after)
        for n in list(self._undos)[:-UNDO_MAX]:
            del self._undos[n]
        self._several_changed()
        return Answer(True, good, {"n": self._orders})

    def entries_moved(self, moves: Mapping[str, str]) -> None:
        """Devices that were known by their network address have a hardware address now (``known_here`` in
        ``dashboard/app.py``, where their names, places, bonds and the plan go along): so does what the radar has
        in its hands. Told by :meth:`Engine.tell`, and again each time that somebody opens Assets."""
        moves = {str(k).lower(): str(v).lower() for k, v in moves.items()}
        self.kept.moved(moves)
        if self.watch.moved(moves):
            self._keep_soon(CHOSEN, self.watch.written)
        place = self.place
        for table in (place.keys, place.directions.hand, place.directions.angles):
            for old in [k for k in table if k in moves]:       # what stands under the new one already counts
                value = table.pop(old)
                table.setdefault(moves[old], value)
        self._keep_place(slowly=True)                  # only if something in it is another one
        self._several_changed()

    def _several_changed(self) -> None:
        """Other entries are one device now: the page and the pings hear of it at once."""
        self.things.look()
        if self.run is not None:
            self.run.lines.follow()
            self.rows.rows(self.run.lines)
            for what in ("lines", "plan"):
                self.run.due.pop(what, None)

    def _put_into(self, undo: Undo, lead: str, room: str) -> bool:
        """The room that he has chosen for it, written down at the lead."""
        config = self.box.config
        try:
            undo.stood = places.written_down(config, [lead])
            places.set_room(config, lead, room, self.box.now())
        except (OSError, ValueError):
            return False
        undo.lead, undo.room = lead, room
        return True

    def _meant(self, room: str) -> str:
        """The room of this id, or of this word."""
        book = room_book.load(self.box.config)
        if room_book.is_id(room) and book.knows(room):
            return book.now(room)
        return room_book.typed(self.box.config, room, net=self.places.net)[0].id

    def _cable(self, entries: Sequence[str], wanted: bool) -> List[str]:
        """The router's address on the cable has no line, so nobody can choose it; but its name and its room hang on
        it. It belongs to these when he says so (``wanted``), when it is near one of them, or when the network has
        no other access point. Never against a "no"."""
        cable, bonds = self.box.home().router[1].lower(), self.things.bonds
        own = self._radios()
        points = {p.bssid.lower() for p in self.box.home().points.values()}
        whole = {m for k in entries for m in bonds.of(k)}
        if not cable or cable in whole or not whole & points or not wanted and not all(
                bonds.may([cable, k]) for k in whole):
            return []
        near = any(k in own and one_box.near(Entry(cable), own[k]) for k in whole)
        return [cable] if wanted or near or points <= whole else []

    def _all_out(self, entries: Iterable[str]) -> bool:
        """Did he leave all of these out? Only then the device is left out."""
        if self.watch.net != self.places.net:
            self.watch.enter(self.places.net)
        off, known = self.watch.now.off, {*self.place.keys, *(x.ident for x in (self.run.lines.all.values() if self.run else ()))}
        here = [k for e in entries for k in self.things.bonds.of(e) if k in known]
        return bool(here) and all(k in off for k in here)

    def _two_answered(self, bond: Bond, entry: str, yes: bool) -> Answer:
        """They look like two boxes, and he had put them together. Now he knows it."""
        self._twos = [x for x in self._twos if x[1] != bond]
        if yes:
            return self._change(words.OUT if len(bond.of) > 2 else words.APART, Bonds.take_apart, [entry])
        return self._change("", Bonds.known_as_two, bond)


__all__ = ["OneOrders"]
