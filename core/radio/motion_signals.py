# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what the signal chain hears in the waves, as the radar uses it.

The arithmetic (``core/radio/signals``) runs in a process of its own. This file hands it the raw
waves of every line that stands somewhere, takes its answers twice a second, and says what they
mean here: how restless a line is, on the same scale as the board's score; who keeps still and
breathes; what only turns steadily; how quickly somebody goes; which lines should get more waves.

Without it everything is as before. It is silent when the board sends no raw waves (an older
addition, the slow cable), when numpy is missing, and when its process has fallen too often. An
answer that is older than three seconds is none.

Two ears may hear: the board on 2.4 GHz, and the Pi's own chip on 5 GHz (``measure.py``). Each has
its own picture of a device, so in the process a line of 5 GHz has a name of its own (:func:`_name`)
and tells how long its waves are. When one ear falls silent the other one goes on, and the clock of
the process with it.

And extra ears may stand in other rooms (``outposts.py``). What they hear of a device are lines of
their own in the process, and here they are put together again (``motion_many.py``): the radar and
its page know one line for each device, and which ear stands for it at this moment.

Nobody has to teach it anything, and it does not learn a place twice: what it knows of the devices of
the own network is kept on the card (``core/radio/signals/shelf.py``). What it says of a person's
breath is only the last minute, in memory, and gone when the radar is switched off.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from core import bands
from core.radio import motion_many as many, outposts, protocol
from core.radio.measure import Measured
from core.radio.motion_lines import EDGE, Heard, Line, Lines
from core.radio.motion_ask import Answer
from core.radio.motion_rooms import BOX, FIVE, Level, at_ear
from core.radio.motion_sure import CURVE
from core.radio.signals.pipe import DOUBT, KEY_MAX, LEARNS, SHIFT, Row, parted
from core.radio.signals.worker import Worker

# Waves a second, and the share of its noise that is known: from there on the chain is surer of a
# line than the board's score. Tried on 27 December 2026 with 1.4, 2, 3, 4, 6 and 10: five quiet
# pieces of our own board said movement in 8, 8, 10, 17, 36 and 52 of 100 seconds. Who walked was
# seen as often with 1.4 as with 3. From 6 on he was seen more often on weak lines of sister chips
# (98 instead of 81 of 100), but there a quiet room moved up to twice as often, too.
ENOUGH, LEARNED = 1.4, .9
SCALE = .084                               # a wave that changes by so much of itself: three limits
WIDE = {20: "t", 40: "u", 80: "w"}         # MHz: the kind of frame, see pipe.Row
DB_FROM, DB_EACH = -60.0, 50 / 99          # what its 0 to 99 for "how much" mean (movers.py)
BREATH_S = 64                              # seconds of calm that a breath is looked for in
SILENT_S = 10.0                            # without raw waves for so long: they do not come
WHO_S = 1.0                                # between two looks at who is a line
BEAM = 60                                  # a line that wants more than that gets a beam
PI = "pi"                                  # the box itself, as whose.py calls it
NAMELESS, NO_RATE = "n", 255               # of a wave from an extra ear: a receipt of nobody knows
#                                            whom; and it does not know how the frame was sent
INSIDE_S = 10.0                            # so long after the last question somebody looks inside
KEYS = 3                                   # breaths that are shown
LAG_S = 20.0                               # the quickest way from the board in so many seconds
CLOCKS_S = .05                             # the two clocks may drift apart by so much
LIGHT = 299.792458                         # metres and MHz
DOUBTS = False                             # is a movement that is doubted none? No, it is only told:
#                                            the doubt would hide real walks, see shift.py


@dataclass(frozen=True)
class Breath:
    """Somebody who keeps still, near these lines, the surest first."""
    keys: List[str]
    rate: float
    sure: float
    swing: List[float]
    ears: bool = False                     # only extra ears hear it: nobody has counted how often
    #                                        that is right


class Signals:
    def __init__(self, worker: Worker) -> None:
        self.worker = worker
        self._forget()

    def _forget(self) -> None:
        self.said: Dict[str, Any] = {}     # the newest answer, {}: none; one line for each device
        self._each: Dict[str, Any] = {}    # ... and with a line for each ear that hears it
        self._by: Dict[str, str] = {}      # which ear stands for each device
        self._who: Dict[str, dict] = {}    # the lines that the process was told of
        self._due = -1e9
        self._first: Optional[float] = None        # since when raw waves come without a pause
        self._last = -1e9
        self._asked, self._until = "", 0.0         # a line as the page calls it, and since when
        self._at = ""                              # ... and at which ear
        # One clock for the process: that of the board, and it goes on when the board begins again.
        self._ahead = 0.0                                          # so much it is before the board's
        self._up, self._starts = -1.0, 0                           # the board's last word, its starts
        self._lags: Deque[Tuple[float, float]] = deque()           # when, Pi's clock less that one
        self._nameless = -1e9                                      # when such a wave came last
        self._off: Optional[float] = None                          # the Pi's clock less that of the
        #                                                            process, for the other ear
        self._wave: Optional[float] = None                         # of 5 GHz, in metres
        self._five: Set[str] = set()                               # keys of lines there
        self._ears: Dict[str, str] = {}                            # letter -> what it is called in
        #                                                            the book: the extra ears
        self._told: Dict[str, str] = {}                            # ... of which the process knows
        self._router, self._enough = many.RouterClock(), many.Enough()
        self._far_nameless = -1e9                                  # one had a wave without a name

    def chosen(self, lines: Lines) -> None:
        """Somebody has chosen other lines: tell the process now, and do not wait for its answer."""
        self._due = -1e9
        out = {k for k, x in lines.all.items() if not x.watched}
        self.said = _without(self.said, out)
        self._each = _without(self._each, self._everywhere(out))

    # --- on and off ---------------------------------------------------------------------
    def begin(self, place: Optional[Mapping[str, str]], fresh: bool = False) -> None:
        """``place``: where what it learns is kept, see :meth:`enter`; ``fresh``: the box stands
        somewhere else, so nothing of what is there holds any more."""
        self._forget()
        self.worker.keep({**place, "fresh": True} if place and fresh else place)
        self.worker.begin()

    def enter(self, place: Optional[Mapping[str, str]]) -> None:
        """The box is in this network now: ``{"file": .., "net": ..}``, None: nobody knows in which."""
        self.worker.keep(place)

    def end(self) -> None:
        self.worker.end()
        self._forget()

    # --- waves in -------------------------------------------------------------------------
    def hear(self, raw: protocol.Raw, lines: Lines, at: float, mono: float, starts: int = 0) -> None:
        """A line of the board with raw waves. ``mono``: now, by the clock of the pings; ``starts``:
        how often the board has begun again."""
        rows, up = [], self._goes_on(raw.uptime_ms / 1000, mono, starts)
        for ago, number, how, rssi, agc, fft, rate, iq in raw.rows:
            key = PI if number == lines.own and self._unnamed else ""
            line = None if key else lines.with_number(-1 - number if number < 0 else number)
            if line is not None and line.key in self._who:
                key = line.key
            if key and how:
                rows.append(Row(up - ago / 10_000, key, how, rssi, agc, fft, iq, rate))
            if number < 0:
                self._nameless = at
        lag = mono - up
        while self._lags and (self._lags[-1][1] >= lag):           # the least one stays in front
            self._lags.pop()
        self._lags.append((mono, lag))
        while mono - self._lags[0][0] > LAG_S:
            self._lags.popleft()
        self._came(at)
        self.worker.feed(rows)

    def _came(self, at: float) -> None:
        if at - self._last > SILENT_S:
            self._first = at
        self._last = at

    def hear_five(self, rows: Sequence[Tuple[str, Measured]], channel: Optional[int], at: float
                  ) -> None:
        """Waves of 5 GHz with the keys of their lines, measured on this channel. Their times are
        the Pi's; the process has only one clock, that of the board, as far as it is known."""
        mhz = bands.mhz(channel)
        if not rows or not mhz:
            return
        self._wave = LIGHT / mhz
        off = self._one_clock()
        self._came(at)
        self.worker.feed([Row(x.at - off, _name(key, "5"), WIDE[x.wide], x.dbm, None, None,
                              x.iq, x.rate) for key, x in rows if _name(key, "5") in self._who])

    def hear_ears(self, waves: Sequence[Tuple[str, outposts.Heard]], ears: Mapping[str, str],
                  at: float) -> None:
        """Waves of the extra ears, each with the key of the page's line; of a receipt without a
        name (``how`` "n") it is the key of the access point. ``ears``: letter -> what the ear is
        called in the book (``outpost_book.py``), all that are known now. Their times are the Pi's,
        as those of :meth:`hear_five`. To be called with an empty list, too: so an ear that is gone
        is noticed."""
        if ears != self._ears:
            self._ears, self._due = dict(ears), -1e9               # tell the process now
        if not waves:
            return
        off, rows = self._one_clock(), []
        for key, x in waves:
            if x.how == NAMELESS:
                self._far_nameless = at
            line, moment = many.name(x.ear, key), self._router.of(x.at, x.router)
            if line in self._who and (x.how == NAMELESS or self._enough.takes(
                    line + x.how, moment, len(ears))):
                rows.append(Row(moment - off, line, x.how, x.rssi, x.agc, x.fft, x.iq,
                                None if x.rate == NO_RATE else x.rate))
        self._came(at)
        self.worker.feed(rows)

    def _one_clock(self) -> float:
        """By how much the Pi's clock is later than that of the process: for ears that use it."""
        if self._off is None or self._lags and abs(self._lags[0][1] - self._off) > CLOCKS_S:
            self._off = self._lags[0][1] if self._lags else 0.0
        return self._off

    def _goes_on(self, up: float, mono: float, starts: int) -> float:
        """The moment ``up`` of the board on the clock that goes on. A board that has begun again
        begins with 0, but nothing in the room has changed: measured on 29 December 2026, the picture
        of every device after three resets was as much like the one before as two halves of the same
        minute are. So all that was learned stays, and for the process it was only a pause."""
        if self._lags and (starts != self._starts or up < self._up - 1.0):
            self._ahead = mono - up - self._lags[0][1]
            self._lags.clear()
        elif not self._lags and self._off is not None:             # the other ear was first
            self._ahead = mono - up - self._off
        self._up, self._starts = up, starts
        return up + self._ahead

    @property
    def raw(self) -> bool:
        """Does the board send raw waves at all?"""
        return self._first is not None

    @property
    def _unnamed(self) -> bool:
        """Does the board send receipts that it cannot name?"""
        return self._last - self._nameless < SILENT_S

    def answered(self, pings: Sequence[Answer], mono: float) -> None:
        """All answers of devices since the last call, until ``mono``. They tell whose the receipts
        without a name are."""
        board = self._lags[0][1] if self._lags and self._unnamed else None
        ears = self._off if self._ears and self._last - self._far_nameless < SILENT_S else None
        if board is not None or ears is not None:
            pings = [p for p in pings if p[0] not in self._five] if self._five else pings
            self.worker.answered(pings, board, mono, *(() if ears is None else (ears,)))

    def _tell(self, lines: Lines) -> None:
        """Who is a line: everybody who stands somewhere. A phone that is carried changes its own
        waves all the time, so it is none. And whom nobody watches: he stays known, so that his
        waves are not taken for those of somebody else, but he counts for nothing. ``id``: by what he
        is found again in the next run; of other networks nobody is."""
        who = {_name(k, x.band): {"kind": x.kind, "point": x.point, "at": x.at,
                                  "id": "" if x.kind == "light" else x.ident}
               for k, x in lines.all.items() if x.stands and not x.by_look}
        self._five = {k for k, x in lines.all.items() if x.band == "5"}
        for name in filter(str.isupper, who):
            more = {"at": "", "wave": self._wave}
            who[name].update(more, id=who[name]["id"] and f"5 {who[name]['id']}")
        who = {k: v for k, v in who.items() if len(k) <= KEY_MAX}
        who.update(self._at_ears(lines))
        news: Dict[str, Optional[Mapping[str, Any]]] = {
            k: v for k, v in who.items() if self._who.get(k) != v}
        news.update({k: None for k in self._who if k not in who})
        self._who = who
        if news:
            self.worker.who(news)
        self.worker.aside([*(_name(k, x.band) for k, x in lines.all.items() if _out(x)),
                           *(e + k for e in self._told for k, x in lines.all.items() if _out(x))])

    def _at_ears(self, lines: Lines) -> Dict[str, dict]:
        """The same devices once more for each extra ear. On the shelf an ear goes by its name in
        the book, because its letter may be given to another one; and while that happens, the
        process first hears that the old one is gone."""
        new = {e: number for e, number in self._ears.items() if self._told.get(e, number) == number}
        if new != self._ears:
            self._due = -1e9
        self._told = new
        return {many.name(e, k): {
            "kind": x.kind, "point": x.point, "at": x.at if x.band == "2.4" else "",
            "id": x.ident and f"{x.ident}/{number}", "ear": number}
            for e, number in new.items() for k, x in lines.all.items()
            if x.stands and not x.by_look and x.kind != "light" and many.name(e, k)}

    def _everywhere(self, keys: Set[str]) -> Set[str]:
        return many.everywhere(keys, self._ears) if self._ears else keys

    # --- answers out ----------------------------------------------------------------------
    def turn(self, lines: Lines, at: float, listens: bool, learns: bool = True) -> None:
        """Four times a second. ``listens``: not paused, and nobody turns round with the box.
        ``learns``: nothing disturbs the air, so what is heard now may count for what is usual."""
        if at - self._last > SILENT_S:
            self._first = None
        if at >= self._due or at < self._due - 2 * WHO_S:
            self._due = at + WHO_S
            self._tell(lines)
        if self._asked and at > self._until:
            self._asked = self._at = ""
            self.worker.inside("")
        self.worker.more([SHIFT, *[DOUBT] * DOUBTS, *[LEARNS] * (listens and learns)])
        self.worker.turn()
        said = _keys((self.worker.answer() or {}) if listens and self.raw else {})
        self._each = _without(said, self._everywhere({k for k, x in lines.all.items() if _out(x)}))
        if self._ears or any(parted(k)[0] for k in self._each.get("lines") or ()):
            self.said, self._by = many.together(self._each, self._by)
        else:
            self.said, self._by = self._each, {}
        lines.by_look((self.said.get("whose") or {}).get("others") or {}, at)
        all_ = self.said.get("lines") or {}
        for key, line in lines.all.items():
            line.hears(_heard(all_.get(key)) if line.counts else None)

    @property
    def loudest(self) -> Optional[int]:
        """Above so many dBm a receipt without a name is the box's own: the board need not send it.
        None: not known, or an older board, which does not understand such a limit."""
        return (self.said.get("whose") or {}).get("loudest")

    @property
    def moving(self) -> bool:
        """Is it sure that something moves? False says nothing: it may only know too little."""
        return bool((self.said.get("movers") or {}).get("least"))

    @property
    def evidence(self) -> float:
        """How unlikely it is that noise alone looks like this: 7 is 1 in 10 million. Of the
        board's own lines only: what it means in percent is known of no others."""
        movers = self.said.get("movers") or {}
        return movers.get("board", movers.get("evidence")) or 0.0

    @property
    def shows(self) -> bool:
        """Do the board's own lines show the movement by themselves?"""
        return self.moving and (self.said["movers"].get("board") is None
                                or self.evidence >= CURVE[0][0])

    # --- the extra ears -----------------------------------------------------------------------
    @property
    def by_ear(self) -> Dict[str, str]:
        """Which ear stands for each line now: its letter, "" for the box."""
        return self._by or dict.fromkeys(self.said.get("lines") or (), "")

    @property
    def shown_at(self) -> List[str]:
        """The ears that show a movement now, the surest first, "" for the box."""
        return many.shown_at(self._each) if self.moving else []

    def heard_by(self) -> Dict[str, Dict[str, float]]:
        """How many waves a second each ear hears of each line, "" is the box."""
        out: Dict[str, Dict[str, float]] = {}
        for name, x in (self._each.get("lines") or {}).items():
            ear, key = parted(name)
            out.setdefault(key, {})[ear] = x["rate"]
        return out

    def ear_beams(self, lines: Lines) -> Dict[str, List[str]]:
        """letter -> the lines that this ear should not thin out."""
        out: Dict[str, List[str]] = {}
        for w in self._each.get("ask") or ():
            ear, key = parted(w["line"])
            if ear and w["rate"] >= BEAM and key in lines.all:
                out.setdefault(ear, []).append(key)
        return out

    def seen_by(self, lines: Mapping[str, Line], row_of: Callable[[str], str] = str
                ) -> List[Tuple[float, float, float]]:
        """Waves a second, share of its noise that is known, and how small a change it shows (0 to
        1), of each device that counts, on the board's own lines. ``row_of``: key of a line -> its device; of
        several lines the best one counts, because one is enough to see somebody who walks by."""
        best: Dict[str, Tuple[float, float, float]] = {}
        for k, x in (self._each.get("lines") or {}).items():
            if k in lines and lines[k].counts and lines[k].share is not None \
                    and lines[k].band == "2.4" and not x["machine"]:
                now, key = (x["rate"], x["learned"], x["good"]), row_of(k)
                best[key] = max(now, best.get(key, now), key=lambda y: (y[0] >= ENOUGH and y[1] >= LEARNED, y[2]))
        return list(best.values())

    def learns(self, lines: Mapping[str, Line]) -> Optional[int]:
        """In percent, while no line that counts is known well enough. None: that is not what is
        missing, only waves."""
        known = [x["learned"] for k, x in (self.said.get("lines") or {}).items()
                 if k in lines and lines[k].counts and not x["machine"]]
        return round(100 * max(known)) if known and max(known) < LEARNED else None

    @property
    def least(self) -> int:
        """So many people at least, by movement and breath together."""
        return self.said.get("least") or 0

    @property
    def why(self) -> str:
        """"move", "still", "move+still" or "": what ``least`` was counted from."""
        return self.said.get("why") or ""

    def breaths(self, lines: Mapping[str, Line]) -> List[Breath]:
        out = []
        for b in self.said.get("still") or ():
            keys = [k for k in b["lines"] if k in lines]
            if keys:
                out.append(Breath(keys, b["rate"], b["sure"], b["swing"], b.get("ears", False)))
        return out[:KEYS]

    def turning(self, lines: Mapping[str, Line]) -> List[str]:
        """The lines near which something turns or swings steadily, like a fan."""
        return [k for k, x in (self.said.get("lines") or {}).items() if x["machine"] and k in lines]

    @property
    def speed(self) -> Optional[str]:
        """"slow", "walk" or "quick", by the line that shows the movement best. None: not known,
        because no line gets enough waves for it."""
        if not self.moving:
            return None
        known = [x for x in self.said["lines"].values() if x["speed"] and x["sure"] > .5]
        return max(known, key=lambda x: x["move"])["speed"] if known else None

    # --- in which room, and the doubt ---------------------------------------------------------
    def levels(self, lines: Mapping[str, Line]) -> Dict[str, Level]:
        """How loud each line is now and usually, for ``motion_rooms.py``: of the router and of all
        devices that stand somewhere and count, by ``Line.ident``. On 5 GHz a device has another
        pattern, so there it goes by another name (``FIVE``), and at every extra ear, too
        (``at_ear``). ``motion_rooms.plain`` makes the ident of each of them."""
        out = {}
        for name, x in (self._each.get("lines") or {}).items():
            ear, key = parted(name)
            line, told = lines.get(key), x.get("shift")
            if told and line is not None and line.counts and line.kind in ("router", "fixed") \
                    and line.ident and not x["machine"] and (not ear or ear in self._told):
                called = at_ear(self._told[ear], line.ident) if ear \
                    else FIVE * (line.band == "5") + line.ident
                out[called] = Level(told["now"], told["floor"], told["usual"], told["spread"],
                                    ear or BOX)
        return out

    def shifts(self) -> Dict[str, Dict[str, Optional[float]]]:
        """Of each line in dB beside its whole wave: "now", its shift; "floor", what it can show;
        "usual" and "spread", while somebody walks somewhere; "loud", usual in the loudest hundred
        seconds. None: not known yet."""
        return {k: x["shift"] for k, x in (self.said.get("lines") or {}).items() if x.get("shift")}

    @property
    def doubt(self) -> Dict[str, Any]:
        """"now": the movement is far too faint on every line for somebody who walks; "on": then it
        is none (else it is only told); "loud": loud seconds that are known, of a hundred."""
        return self.said.get("doubt") or {"now": False, "on": DOUBTS, "loud": 0}

    # --- what it wishes for ------------------------------------------------------------------
    @property
    def wants(self) -> Dict[str, float]:
        """Lines that should get more waves now, and how many a second."""
        return {w["line"]: w["rate"] for w in self.said.get("ask") or ()}

    def beams(self, lines: Lines) -> List[int]:
        """The board's numbers of the lines that it should not thin out."""
        keys = [w["line"] for w in self._each.get("ask") or () if w["rate"] >= BEAM]
        numbers = [lines.all[k].number for k in keys
                   if k in lines.all and lines.all[k].band == "2.4"]
        return [n for n in numbers if n is not None][:protocol.BEAMS_MAX]

    # --- how far it is ---------------------------------------------------------------------------
    def state(self, at: float) -> dict:
        """"none" (the board sends no raw waves), "learns", "on", "waits" (its process has fallen
        and comes back) or "cannot"."""
        now = self.worker.state
        left = max(0, round(BREATH_S - (at - self._first))) if self._first is not None else None
        name = now if now in ("waits", "cannot") else "none" if left is None else \
            "learns" if left or not self.said else "on"
        return {"state": name, "breath_in": left if name == "learns" else None,
                "learned": round(100 * (self.said.get("learned") or 0))}

    @property
    def kept(self) -> Dict[str, Any]:
        """``knew``: so many devices went on where they had stopped before; ``here``: is anything kept
        at all; ``saved``: seconds since it was written to the card, None: not yet."""
        return self.said.get("kept") or {"knew": 0, "here": False, "saved": None}

    # --- how it calculates, for a page that shows it ------------------------------------------------
    def look_inside(self, key: str, at: float, ear: str = "") -> None:
        """Somebody looks at how it calculates on this line, at this ear ("": the box). To be said
        again every few seconds."""
        self._asked, self._at, self._until = key, ear, at + INSIDE_S
        self.worker.inside(ear + key if ear else
                           next((k for k in self._who if k.lower() == key), key))

    @property
    def inside(self) -> Optional[dict]:
        """With ``ear``, the letter of the ear, when there is any."""
        got = self.said.get("inside")
        return got if got and got.get("line") == self._asked and got.get("ear", "") == self._at \
            else None

    def shown(self) -> Optional[Dict[str, list]]:
        """All lines in short: how much moves (0 to 99), how sure (0 to 100), speed, machine (0 or
        1), waves a second, waves in all so far."""
        lines = self.said.get("lines")
        return None if lines is None else {
            k: [x["move"], round(100 * x["sure"]), x["speed"], int(x["machine"]), round(x["rate"]),
                x.get("heard", 0)] for k, x in lines.items()}

    @property
    def prints(self) -> Dict[str, str]:
        """What the waves of each line look like when nothing moves, as 52 letters."""
        return self.said.get("prints") or {}

    @property
    def owners(self) -> Optional[Dict[str, Any]]:
        """Of the waves without a name: how many in a hundred were given to a device, how many
        devices have a name by their picture and how many have none. None: the board sends none."""
        w = self.said.get("whose")
        return w and {"kept": round(100 * w["kept"]), "named": len(w["named"]),
                      "others": len(w["others"])}


def _out(x: Line) -> bool:
    """Does it count for nothing now, by choice or because its band is disturbed?"""
    return x.deaf or not x.watched


def _name(key: str, band: str) -> str:
    """What a line is called in the process: ``d12``, and ``D12`` when the other ear hears it."""
    return key.upper() if band == "5" else key


def _keys(said: Dict[str, Any]) -> Dict[str, Any]:
    """An answer with the keys of the lines, whichever ear hears them."""
    if not any(map(str.isupper, said.get("lines") or ())):
        return said
    low, movers = str.lower, said.get("movers") or {}
    out = {**said, "lines": {low(k): x for k, x in said["lines"].items()},
           "prints": {low(k): x for k, x in (said.get("prints") or {}).items()},
           "still": [{**b, "lines": [low(k) for k in b["lines"]]} for b in said.get("still") or ()],
           "movers": {**movers, "groups": [[low(k) for k in g]
                                           for g in movers.get("groups") or ()]},
           "ask": [{**w, "line": low(w["line"])} for w in said.get("ask") or ()]}
    if said.get("inside"):
        out["inside"] = {**said["inside"], "line": low(said["inside"]["line"])}
    return out


def _without(said: Dict[str, Any], out: Set[str]) -> Dict[str, Any]:
    """An answer from the moment before somebody chose still speaks of lines that do not count any
    more. The still pictures stay: they are how a device looks, not what happens there."""
    if out.isdisjoint(said.get("lines") or ()):
        return said
    movers = said.get("movers") or {}
    groups = [g for g in ([k for k in g if k not in out] for g in movers.get("groups") or ()) if g]
    still = [{**b, "lines": keys} for b in said.get("still") or ()
             if (keys := [k for k in b["lines"] if k not in out])]
    moves = min(movers.get("least") or 0, len(groups))
    return {**said, "lines": {k: x for k, x in said["lines"].items() if k not in out},
            "movers": {**movers, "groups": groups, "least": moves}, "still": still,
            "least": min(said.get("least") or 0, moves + len(still)),
            "ask": [w for w in said.get("ask") or () if w["line"] not in out]}


def _heard(x: Optional[Mapping[str, Any]]) -> Optional[Heard]:
    """One line of an answer on the radar's scale. How much moves is the strength of the changed
    part of the wave; the board's score is just that, too."""
    if not x or not x["rate"]:
        return None
    knows = x["learned"] >= LEARNED and x["rate"] >= ENOUGH or x["machine"]
    if x["sure"] <= .5:
        return Heard(0.0, knows, x["machine"], x["rate"])
    much = 10 ** ((DB_FROM + DB_EACH * x["move"]) / 20) / SCALE
    return Heard(min(1.0, max(1.05 * EDGE, much)), knows, x["machine"], x["rate"])


__all__ = ["Breath", "Signals"]
