# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check: how many of its own router's calls did each ear of the box hear?

"No alarm" means something only where the ears work, and a deaf ear is as quiet as a peaceful
one. A router calls about ten times a second, so its calls are the ruler. The board counts them
all day (that needs the addition), a stick for 5 GHz does the same there, and the free USB
adapter counts for a minute when somebody asks for a check. The Pi's own connection knows a
strength only, and the small radios only that something strong is there.

This file keeps what was counted and decides which case it is. The counting is in
``ears_math.py``, the check of a minute in ``ears_check.py`` and ``ears_checks.py``, what is
usual here in ``ears_usual.py``, the small radios in ``ears_radios.py``, the stick for 5 GHz in
``ears_far.py``, the words in
``ears_view.py`` and ``hearing.py``. It never raises an alarm and never touches one.
"""
from __future__ import annotations

from collections import deque
from statistics import median
from typing import Any, Deque, Dict, List, Optional, Tuple

from core import bands
from core.radio import ears_view as views
from core.radio import hearing, history, protocol, record
from core.radio.ears_checks import Checks
from core.radio.ears_far import FarCount
from core.radio.ears_math import KNOWN, SILENT_S, Ear, Round, Row, share, shown, who_is_silent
from core.radio.ears_radios import Radios
from core.radio.ears_usual import SLOT_S, Usual, Weaker
from core.radio.files import number
from core.radio.known import Point
from core.radio.link import Reading
from core.radio.parts import NO_BOARD, Answer, Part, part

PROVEN = False                             # True once the board's count was held against the
#                                            adapter's on the real board, near the router
WINDOW, DEAF_WINDOW = 300.0, 60.0          # the number is about the last five minutes; when the
#                                            ear has gone deaf, about the last one
MINUTE, STEP = 60.0, 3                     # a new number is shown once a minute, or at once
#                                            when it has moved by so many calls of 100
FULL_S = 30.0                              # so long without a place in the board's list
SHORT_HOLES = (240.0, 120.0)               # seconds without hearing that a scan names, too
OWN_MAX = 8                                # own access points on one channel
LINES_S = 60.0                             # a line is due every ten seconds
OTHERS_LINES = 60                          # lines (ten minutes) for the usual number of others
LINK_EVERY, LINK_OFTEN = 60.0, 10.0        # seconds between two looks at the Pi's connection
LINK_FRESH = 25.0                          # a reading holds until the next one, even a late one
LINK_TALKS = 10.0                          # ... when the router was heard in this time before
LINK_STEP = 3                              # dB; the driver's readings wander by less
NEAR_DBM = -65                             # the link hears the router so well: not the distance
STORE_EVERY, HOUR = 6 * 3600.0, 3600.0


@part
class EarsPart(Part):
    key, title, order = "ears", "Ear check", 50
    ears = bands.BANDS

    def __init__(self, box) -> None:
        super().__init__(box)
        self.ear, self._round = Ear(), Round()
        self.usual, self.radios, self.far = Usual(), Radios(), FarCount(box)
        self.checks = Checks(box, self.key, self._router_talks, self._new_check,
                             lambda: self.link)
        self.weaker: Optional[Weaker] = None
        self.main: Optional[Point] = None          # whose calls make the number
        self.own: List[str] = []                   # the own ones on the board's channel
        self._found: tuple = ()                    # ... and for which home and channel
        self._line = 0.0                           # when the last line came, or none was due
        # a silence: whose is it?
        self.whose, self._quiet_from = "", None    # "" | "router" | "ear" | "unclear"
        self._others = 0                           # other access points in the last line
        self._usual_others: Deque[int] = deque(maxlen=OTHERS_LINES)
        self._no_place: Optional[float] = None     # since when the list has had no room
        self._since: Tuple[Optional[float], str] = (None, "")
        # the Pi's connection
        self.link: Optional[Reading] = None
        self.link_at, self._link_asked = 0.0, -LINK_EVERY
        self.scan: Optional[dict] = None           # the newest scan's estimate for the adapter
        self._scanning = False
        # what is shown: taken over once a minute, or when it says something else
        self._case: Optional[views.Case] = views.START
        self._row: Optional[Row] = None
        self._shown: Dict[str, dict] = {}
        self._link_shown: Optional[Reading] = None
        self._due = {"show": 0.0, "slot": 0.0, "store": 0.0, "rate": 0.0, "scan": 0.0}
        self._news = False                         # is there something to store?

    def start(self) -> None:
        mono, kept = self.box.mono(), self.box.load(self.key)
        self._line = mono
        self._due.update(slot=mono + SLOT_S, store=mono + STORE_EVERY)
        try:
            if isinstance(kept, dict) and kept.get("v") == 1:
                self.checks.load(kept.get("checks"))
                self.usual.load(kept.get("usual"))
                self.far.usual.load(kept.get("usual_far", []))
        except (ValueError, TypeError, KeyError):
            pass                                   # damaged: begin empty

    # ----------------------------------------------------------------------- #
    # what arrives
    # ----------------------------------------------------------------------- #
    def frame(self, f: dict, at: float) -> None:
        said, kind = self.box.said, f.get("t")
        if self.box.ear != "2.4":
            if isinstance(said, protocol.Beacons):
                self.far.feed(said, self.box.mono())
        elif isinstance(said, protocol.Beacons):
            whole = self._round.add(said)
            if whole:
                self._count(whole, self.box.mono())
        elif kind == "heartbeat":
            self.radios.beat(f, self.box.mono())
        elif kind == "scan_result":
            counted = self.main and self._case is None
            self.radios.sweep(self.box, f, share(self.ear.count(
                self.main.bssid, self.box.mono())) if counted else None)

    def _count(self, said: protocol.Beacons, mono: float) -> None:
        self._find_own()
        self._line = mono
        self.checks.feed(mono, self.ear.feed(said, self.own, mono), bool(said.more))
        self.usual.hear(said.points)
        if self.main is None:
            return
        self._others = sum(p.heard > 0 and p.bssid != self.main.bssid for p in said.points)
        if not said.more or any(p.bssid == self.main.bssid for p in said.points):
            self._no_place = None
        elif self._no_place is None:
            self._no_place = mono
        if not self.ear.silent_s(self.main.bssid):
            self._usual_others.append(self._others)

    def _find_own(self) -> None:
        """The own access points on the board's channel, the one that counts first."""
        home, channel = self.box.home(), self.box.board.channel
        if self._found and self._found[0] is home and self._found[1] == channel:
            return
        self._found = (home, channel)
        here = [p for p in home.points.values() if channel and p.channel == channel
                and p.bssid not in home.own]
        main = home.main(channel) if here else None
        main = main if main in here else here[0] if here else None
        if (main and main.bssid) != (self.main and self.main.bssid):
            self._usual_others.clear()
            self._no_place, self.weaker, self._due["show"] = None, None, 0.0
        self.main = main
        self.own = [p.bssid for p in sorted(here, key=lambda p: p is not main)][:OWN_MAX]

    def clock_moved(self, seconds: float) -> None:
        self._since = (None, "")                   # the times of day that are shown are wrong
        self._due["show"] = 0.0

    # ----------------------------------------------------------------------- #
    # four times a second
    # ----------------------------------------------------------------------- #
    def tick(self, now: float) -> None:
        mono, addition = self.box.mono(), self.box.board.addition
        if addition is None or not (addition.on or self._wanted()):
            self._line = mono
        self._find_own()
        self._whose_silence(mono)
        self._look_at_link(mono)
        self.checks.tick(mono)
        if mono >= self._due["slot"]:
            self._due["slot"] = mono + SLOT_S
            self._ten_minutes()
        if mono >= self._due["rate"] and self.box.job("ears-usual", lambda: hearing.usual_rate(
                history.diary(self.box.config, now - 86400)), self._have_rate):
            self._due["rate"] = mono + HOUR
        scanning, before = self.box.scanning(), self._scanning
        self._scanning = scanning
        if before and not scanning:                # its file is complete in a moment
            self._due["scan"] = mono + 5
        if mono >= self._due["scan"] and self.box.known().ready and self.box.job(
                "ears-scan", lambda: record.newest(self.box.config, self.key), self._have_scan):
            self._due["scan"] = mono + HOUR
        if mono >= self._due["store"]:
            self._store(mono)

    def _whose_silence(self, mono: float) -> None:
        """Nothing comes from the router: is it off, or are we deaf?"""
        addition = self.box.board.addition
        silent = self.ear.silent_s(self.main.bssid) if self.main and addition and addition.on \
            and mono - self._line < LINES_S else 0.0
        if silent < SILENT_S:
            self.whose, self._quiet_from = "", None
            return
        if self._quiet_from is None:
            self._quiet_from, self._link_asked = mono, -LINK_EVERY
        if self.link_at < self._quiet_from and mono - self._quiet_from < LINK_FRESH:
            return                                 # the link was asked and answers in a moment
        on = self._router_talks(self.main.bssid)
        if on:
            self.ear.was_on(self.main.bssid)
        usual = median(self._usual_others) if self._usual_others else 0
        whose = who_is_silent(silent, self._others, usual, on)
        if (self.whose, whose) != ("router", "unclear"):      # the others were there without it
            self.whose = whose                                # once: that does not become unclear

    def _router_talks(self, bssid: str) -> bool:
        """Has the Pi's own connection heard this router just now, and later than the big
        antenna has? Then the router is on."""
        link, heard = self.link, self.ear.last_heard(bssid)
        if link is None or not link.connected or link.bssid != bssid:
            return False
        ago, quiet = self.box.mono() - self.link_at, (link.inactive_ms or 0) / 1000
        return ago <= LINK_FRESH and quiet < LINK_TALKS and (
            heard is None or self.link_at - quiet > heard + 1)

    def _look_at_link(self, mono: float) -> None:
        ago, n = mono - self._link_asked, hearing.of_100(self._number())
        often = self._quiet_from is not None or self.checks.running \
            or self.box.watched(self.key) or (n is not None and n < hearing.HALF)
        if ago >= (LINK_OFTEN if often else LINK_EVERY) and self.box.home().ready \
                and self.box.look_at_link(self._have_link):
            self._link_asked = mono

    def _have_link(self, reading: Reading) -> None:
        self.link, self.link_at = reading, self.box.mono()

    def _have_rate(self, rate: Any, _error: Optional[Exception]) -> None:
        self.radios.usual = rate

    def _have_scan(self, newest: Any, _error: Optional[Exception]) -> None:
        """The estimate for the adapter from the newest run that has a record of its ears."""
        self.scan = None
        rows = newest[2].get("ears") if newest else None
        for r in rows if isinstance(rows, list) else ():
            if isinstance(r, dict) and r.get("key") == "adapter" \
                    and hearing.of_100(r.get("share")) is not None:
                self.scan = {**{k: number(r.get(k)) for k in ("heard", "wanted", "share",
                                                              "signal", "channel")},
                             "seconds": number(r.get("seconds"), 0.0), "at": newest[1]}

    def _ten_minutes(self) -> None:
        self.far.ten_minutes(self.box.carried())
        if self._case is not None or self.main is None or self.box.carried():
            self.usual.skip()
            self.weaker = None
            return
        self.weaker = self.usual.close(self.main.bssid)
        self._news = True

    # ----------------------------------------------------------------------- #
    # which case it is
    # ----------------------------------------------------------------------- #
    def _target(self) -> Optional[Point]:
        """The access point whose calls a check counts: on 2.4 GHz, where two ears can be
        compared. Only when the own network is not there, on 5 GHz, if an ear may hear it."""
        low = self._on_two()
        high = [] if low or self.box.ears()["5"].state == "none" else self.box.home().points_on("5")
        found = Point(self.far.main, "", self.far.channel, "router") if self.far.main else None
        return low or next((p for p in high if p.bssid not in self.box.home().own),
                           None if low or self.box.ears()["5"].state == "none" else found)

    def _on_two(self) -> Optional[Point]:
        home = self.box.home()
        there = home.link.low if home.link else None
        return (None if self._elsewhere() else self.main) or (
            home.main(there) if there else None) or next(
            (p for p in home.points.values() if p.low and p.bssid not in home.own), None)

    def _elsewhere(self) -> Optional[int]:
        """The channel of the Pi's connection, when it is another one than the board's and the
        own access point that should be on the board's was never heard: an old one."""
        link = self.box.home().link
        there = link.low if link else None
        return there if there and there != self.box.board.channel and self.main \
            and self.whose in ("router", "unclear") \
            and self.ear.last_heard(self.main.bssid) is None else None

    def _nowhere(self) -> Optional[views.Case]:
        """There is no access point that a check could count."""
        home = self.box.home()
        if self._target():
            return None
        return views.no_ear(self.box.ears()["5"].why) if home.points_on("5") \
            or home.link and home.link.high else views.NO_ROUTER

    def _wanted(self) -> bool:
        """Is the addition switched on, or about to be?"""
        return self.box.settings.guard or self.checks.running

    def _look(self, mono: float) -> Tuple[Optional[views.Case], Optional[Row]]:
        """Why there is no number (the first reason that is true), or what was counted."""
        if not self.box.home().ready:
            return views.START, None
        target = self._target()
        if target and target.high:
            return views.FIVE_ONLY, None               # the state of the board matters to nobody
        case = self._board_case() or self._nowhere()
        if case:
            return case, None
        board, main = self.box.board, self.main
        if main is None:
            return views.channel(self._target().channel, board.channel), None
        if not board.addition.on and not self._wanted():
            return views.OFF, None
        if mono - self._line >= LINES_S:
            return views.NO_LINES, None
        if self.ear.two_senders(main.bssid, mono):
            return views.TWO, None
        if self._elsewhere():
            return views.channel(self._elsewhere(), board.channel), None
        if self.whose == "router":
            return views.not_heard(self._time_of(self.ear.last_heard(main.bssid))), None
        if self.whose == "unclear":
            return views.NOTHING, None
        if self._no_place is not None and mono - self._no_place >= FULL_S:
            return views.FULL, None
        row = self.ear.count(main.bssid, mono, DEAF_WINDOW if self.whose else WINDOW)
        if row.sent >= KNOWN and share(row) is None:
            row = self.ear.count(main.bssid, mono)     # a second sender was there and has gone
        return (views.FIRST, None) if share(row) is None else (None, row)

    def _board_case(self) -> Optional[views.Case]:
        board, base = self.box.board, self.missing(addition=True)
        if base is None:
            return views.TRIAL if board.addition.trial and not board.addition.on else \
                views.CONNECTED if board.channel is None else None
        if not board.open:
            return views.broken("unplugged", "not plugged in" if board.why in ("", NO_BOARD)
                                else "not connected", base)
        if not board.talking:
            since = self._time_of(board.last)
            return views.broken("silent", f"silent since {since}" if since else "silent", base)
        if board.fault:
            return views.broken("fault", "switched off", base)
        return views.VERSION if board.other_version else \
            views.CONNECTED if base["state"] == "waiting" else views.NEEDS

    def _time_of(self, at: Optional[float]) -> str:
        """The time of day of a steady second; the same words as long as it is the same one."""
        if at is None:
            return ""
        if self._since[0] != at:
            self._since = at, hearing.clock(self._epoch(at))
        return self._since[1]

    def _epoch(self, at: Optional[float]) -> Optional[float]:
        return None if at is None else round(self.box.now() - (self.box.mono() - at), 1)

    def _number(self) -> Optional[float]:
        return share(self._row) if self._row else None

    # ----------------------------------------------------------------------- #
    # what is shown
    # ----------------------------------------------------------------------- #
    def view(self, now: float) -> dict:
        mono = self.box.mono()
        self._take_over(mono)
        kind, words = self.radios.now(mono)
        checked, fresh = self.checks.adapter()
        ear = views.adapter(checked, fresh, self.scan, self.checks.refused, now)
        ears = [self._shown["board"], ear, self._shown["link"], self._shown["radios"]]
        ears += [self.far.shown] if self.far.shown else []
        less = self._less()
        if self._row and less:
            ears[0] = {**ears[0], "weaker": views.weaker(less)}
        counted = views.of_board(self._number(), less, self._advice()) if self._row else None
        nowhere = self._nowhere() if self.box.home().ready else None
        front = views.front(nowhere or self._case, counted, checked, fresh, ear, kind, words,
                            self.far.shown)
        if self.checks.running:
            front = views.running(front)
        main = next((e for e in ears if e["key"] == front.main), None)
        return {"state": front.state, "why": front.why, "headline": front.headline,
                "level": front.level, "at": main["at"] if main else now,
                "main": front.main, "say": front.say, "watched": "board",
                "best": self.checks.compare["best"],
                "busy": views.busy(nowhere, self.box.home().ready, self.box.scanning()),
                "ears": ears, "compare": self.checks.compare, "checks": self.checks.last}

    def _less(self) -> Optional[Weaker]:
        return None if self.box.carried() else self.weaker

    def _take_over(self, mono: float) -> None:
        """New numbers once a minute, all at the same moment, so that the open pages move no
        more than that; but at once when they say something else."""
        case, row = self._look(mono)
        n, old = hearing.of_100(share(row)) if row else None, hearing.of_100(self._number())
        turn = mono >= self._due["show"]
        if turn or case != self._case or (n is not None and abs(n - old) >= STEP):
            self._case, self._row, turn = case, row, True
            self._due["show"] = mono + MINUTE
            self._shown["board"] = self._board_row(mono)
        self.far.take_over(mono, turn, self._epoch)
        a, b = self.link, self._link_shown
        if turn or (a is None) != (b is None) or a and (
                (a.connected, a.bssid) != (b.connected, b.bssid)
                or abs((a.signal or 0) - (b.signal or 0)) >= LINK_STEP):
            self._link_shown = a
            self._shown["link"] = views.link(a, self._epoch(self.link_at) if a else None)
        radios = views.radios(*self.radios.now(mono), self._epoch(self.radios.at),
                              self.box.board.resting, self._case)
        if turn or {**radios, "at": 0} != {**self._shown.get("radios", {}), "at": 0}:
            self._shown["radios"] = radios

    def _board_row(self, mono: float) -> dict:
        case, row, channel = self._case, self._row, self.box.board.channel
        if case is not None:
            return views.row("board", state=case.row, small=case.small, words=case.words,
                             channel=channel)
        heard = share(row)
        words = [f"{hearing.words(heard)}."] + (
            [] if PROVEN else [views.UNPROVEN])
        for bssid in self.own[1:]:
            second = hearing.of_100(share(self.ear.count(bssid, mono, WINDOW)))
            if second is not None:
                words.append(f"Your second access point: {second} of 100.")
                break
        return views.row("board", state="ok", level=hearing.level(heard),
                         of100=hearing.of_100(heard), value="", small=views.dbm(row.signal),
                         words=" ".join(words), heard=shown(row), wanted=row.sent,
                         share=round(heard, 3), seconds=round(row.seconds), signal=row.signal,
                         usual=self.usual.each.get(self.main.bssid), channel=channel,
                         at=self._epoch(row.mono))

    def _advice(self) -> str:
        """The one thing to do when the big antenna hears badly. Never a cause."""
        link = self._link_shown
        if self.box.view_of("jam").get("verdict") in ("strong", "reserved"):
            return "See Jamming alarm."
        if link and link.connected and link.bssid == self.main.bssid \
                and link.signal is not None and link.signal >= NEAR_DBM:
            return "Check the antenna's plug."
        return "Put the box nearer to the router."

    def pulse(self, now: float) -> Optional[dict]:
        return self.checks.pulse()

    # ----------------------------------------------------------------------- #
    # what people and scans ask for
    # ----------------------------------------------------------------------- #
    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb == "compare":
            return self._compare(by)
        if verb == "stop":
            return self.checks.stop()
        if verb == "window":
            return self._window(number(args.get("since")), number(args.get("until")))
        return super().act(verb, args, by)

    def _compare(self, by: str) -> Answer:
        self._find_own()
        ready = self.box.home().ready
        busy = views.busy(self._nowhere() if ready else None, ready, self.box.scanning())
        if busy:
            return Answer(False, busy["words"])
        self._link_asked = -LINK_EVERY
        target = self._target()
        board = target is self.main and self._board_case() is None
        return self.checks.begin(target, board, by)

    def _window(self, since: Optional[float], until: Optional[float]) -> Answer:
        """What the board heard in exactly this time, for a scan."""
        if since is None or until is None or until <= since:
            return Answer(False, "No such time.")
        self._find_own()
        mono, now = self.box.mono(), self.box.now()
        end = min(mono, mono - (now - until))
        seconds = max(0.0, end - (mono - (now - since)))
        less = None if self.box.carried() else self.far.weaker
        rows = [self._counted(self.ear, bssid, self.box.board.channel, end, seconds,
                              self._less() if self.main and bssid == self.main.bssid else None)
                for bssid in self.own]
        far = [self._counted(self.far.ear, bssid, self.far.channel, end, seconds,
                             less if bssid == self.far.main else None)
               for bssid in self.far.own]
        known = [t for t in map(self.ear.since, self.own) if t is not None]
        return Answer(True, "", {"from": self._epoch(min(known)) if known else None,
                                 "rows": rows, "far": far})

    def _counted(self, by: Ear, bssid: str, channel: Optional[int], end: float, seconds: float,
                 less: Optional[Weaker]) -> dict:
        """What this ear has heard of an own access point in these seconds."""
        row, worst = by.count(bssid, end, seconds), self._hole(by, bssid, end, seconds)
        low = share(worst) if worst else None
        return {"bssid": bssid, "channel": channel, "heard": shown(row), "wanted": row.sent,
                "share": _short(share(row)), "seconds": round(row.seconds), "signal": row.signal,
                "weaker": views.weaker(less), "worst": None if low is None else {
                    "from": self._epoch(worst.mono - worst.seconds),
                    "to": self._epoch(worst.mono), "share": _short(low)}}

    @staticmethod
    def _hole(by: Ear, bssid: str, end: float, seconds: float) -> Optional[Row]:
        """The worst ten minutes. When they are no hole, a shorter time in which it was as good
        as deaf: that disappears in the average of ten minutes."""
        worst = by.worst(bssid, end, seconds)
        if worst and (hearing.of_100(share(worst)) or 0) >= hearing.HALF:
            for span in SHORT_HOLES:
                short = by.worst(bssid, end, seconds, span)
                n = hearing.of_100(share(short)) if short else None
                if n is not None and n < hearing.HARDLY:
                    return short
        return worst

    # ----------------------------------------------------------------------- #
    # the end
    # ----------------------------------------------------------------------- #
    def _store(self, mono: float) -> None:
        self._due["store"] = mono + STORE_EVERY
        if self._news:
            self._news = not self.box.store(self.key, {
                "v": 1, "usual": list(self.usual.slots), "checks": self.checks.last,
                "usual_far": list(self.far.usual.slots)})

    def _new_check(self) -> None:
        self._news = True
        self._store(self.box.mono())

    def calm(self) -> None:
        self.checks.drop()

    def stop(self) -> None:
        self.checks.drop()
        self._store(self.box.mono())


def _short(value: Optional[float]) -> Optional[float]:
    return None if value is None else round(value, 3)
