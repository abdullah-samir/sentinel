# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check: how many of its own router's calls did each ear of the box hear?

"No alarm" means something only where the ears work, and a deaf ear is as quiet as a peaceful
one. A router calls about ten times a second, so its calls are the ruler. The board counts them
all day (that needs the addition), the free USB adapter for a minute when somebody asks for a
check. The Pi's own connection knows a strength only, and the small radios only that something
strong is there.

This file keeps what was counted and decides which case it is. The counting is in
``ears_math.py``, the check of a minute in ``ears_check.py``, what is usual here in
``ears_usual.py``, the small radios in ``ears_radios.py``, the words in ``ears_view.py`` and
``hearing.py``. It never raises an alarm and never touches one.
"""
from __future__ import annotations

from collections import deque
from statistics import median
from typing import Any, Deque, Dict, List, Optional, Tuple

from core.radio import ears_view as say
from core.radio import hearing, history, protocol, record
from core.radio.beacons import Meter
from core.radio.ears_check import SECONDS, Check, kept_checks
from core.radio.ears_math import KNOWN, SILENT_S, Ear, Row, share, who_is_silent
from core.radio.ears_radios import EVERY, Radios, judge
from core.radio.ears_usual import SLOT_S, Usual, Weaker
from core.radio.engine import NoAdapter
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
OWN_MAX = 8                                # own access points on one channel
OTHERS_LINES = 60                          # lines (ten minutes) for the usual number of others
LINK_EVERY, LINK_OFTEN = 60.0, 10.0        # seconds between two looks at the Pi's connection
LINK_FRESH = 15.0                          # a reading proves something so long
LINK_TALKS_MS = 10_000                     # ... when the router was heard in this time before
LINK_STEP = 3                              # dB; the driver's readings wander by less
NEAR_DBM = -65                             # the link hears the router so well: not the distance
SWEEP_PASSES, SWEEP_WITHIN = 8, 20.0       # one sweep belongs to a check, early in it
REFUSED_S = 600.0                          # so long the page says that no adapter was free
STORE_EVERY, HOUR = 6 * 3600.0, 3600.0
CHECKS = 5


@part
class EarsPart(Part):
    key, title, order = "ears", "Ear check", 50

    def __init__(self, box) -> None:
        super().__init__(box)
        self.ear, self.meter = Ear(), Meter()      # the own access points; all of them
        self.usual, self.radios = Usual(), Radios()
        self.weaker: Optional[Weaker] = None
        self.main: Optional[Point] = None          # whose calls make the number
        self.own: List[str] = []                   # the own ones on the board's channel
        self._found: tuple = ()                    # ... and for which home and channel
        # a silence: whose is it?
        self.whose, self._quiet_from = "", None    # "" | "router" | "ear" | "unclear"
        self._others = 0                           # foreign access points in the last line
        self._usual_others: Deque[int] = deque(maxlen=OTHERS_LINES)
        self._no_place: Optional[float] = None     # since when the list has had no room
        self._since: Tuple[Optional[float], str] = (None, "")
        # the Pi's connection
        self.link, self.link_at, self._link_due = None, 0.0, 0.0
        # the small radios
        self._beats: Deque[Tuple[int, int, float]] = deque(maxlen=7)    # half a minute
        self._rate: Optional[Tuple[float, float]] = None      # the usual frames a second
        self._swept, self._sweep_by = -EVERY, 0.0
        # the check, and the last ones
        self.check: Optional[Check] = None
        self.compare: dict = say.NO_CHECK
        self.checks: List[dict] = []               # the newest first
        self._checked: Optional[float] = None      # when the newest was made, if since the start
        self._refused: Tuple[float, str] = (-REFUSED_S, "")
        self._quick: Tuple[int, tuple] = (-1, ())
        # the newest run with an estimate for the adapter
        self.scan: Optional[dict] = None
        self._scan_id: Any = None
        # what is shown: taken over once a minute, or when it says something else
        self._case: Optional[say.Case] = say.START
        self._row: Optional[Row] = None
        self._shown: Dict[str, dict] = {}
        self._link_shown: Optional[Reading] = None
        self._due = {"show": 0.0, "slot": 0.0, "store": 0.0, "rate": 0.0}
        self._news = False                         # is there something to store?

    def start(self) -> None:
        mono, kept = self.box.mono(), self.box.load(self.key)
        self._due.update(slot=mono + SLOT_S, store=mono + STORE_EVERY)
        try:
            if isinstance(kept, dict) and kept.get("v") == 1:
                checks = kept_checks(kept.get("checks"), CHECKS)
                self.usual.load(kept.get("usual"))
                self.checks = checks
        except (ValueError, TypeError, KeyError):
            pass                                   # damaged: begin empty

    # ----------------------------------------------------------------------- #
    # what arrives
    # ----------------------------------------------------------------------- #
    def frame(self, f: dict, at: float) -> None:
        said, kind = self.box.said, f.get("t")
        if isinstance(said, protocol.Beacons):
            self._count(said, self.box.mono())
        elif kind == "heartbeat":
            self._beat(f, self.box.mono())
        elif kind == "scan_result":
            self._swept_band(f, self.box.mono())

    def _count(self, said: protocol.Beacons, mono: float) -> None:
        self._find_own()
        self.ear.feed(said, self.own, mono)
        self.usual.hear(said.points)
        tallies = self.meter.feed(said)
        if self.check:
            self.check.lines.append((mono, tallies))
            self.check.full = self.check.full or bool(said.more)
        ours = self.box.home().points
        self._others = sum(p.heard > 0 and p.bssid not in ours for p in said.points)
        if self.main is None:
            return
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
            self._no_place, self.weaker = None, None
        self.main = main
        self.own = [p.bssid for p in sorted(here, key=lambda p: p is not main)][:OWN_MAX]

    def _beat(self, f: dict, mono: float) -> None:
        up, seen = protocol.whole(f.get("uptime_ms")), protocol.whole(f.get("frames_seen"))
        if up is None or seen is None:
            return
        if self._beats and (up <= self._beats[-1][0] or seen < self._beats[-1][1]):
            self._beats.clear()                    # the board has begun again
        self._beats.append((up, seen, mono))

    def _frames_s(self, mono: float) -> Optional[float]:
        """Wi-Fi frames a second in the last half minute."""
        if len(self._beats) < 2 or mono - self._beats[-1][2] > LINK_FRESH:
            return None
        first, last = self._beats[0], self._beats[-1]
        return 1000 * (last[1] - first[1]) / (last[0] - first[0])

    def _swept_band(self, f: dict, mono: float) -> None:
        if self.box.board.resting is False or mono - self._swept < EVERY:
            return
        beacons = share(self.ear.count(self.main.bssid, mono)) \
            if self.main and self._case is None else None
        told = f, beacons, self._frames_s(mono), self._rate
        if self.box.job("ears-sweep", lambda: judge(*told),
                        lambda said, _error: said and self.radios.take(said, mono)):
            self._swept = mono

    def clock_moved(self, seconds: float) -> None:
        self._since = (None, "")                   # the time of day in a sentence is wrong now

    # ----------------------------------------------------------------------- #
    # four times a second
    # ----------------------------------------------------------------------- #
    def tick(self, now: float) -> None:
        mono = self.box.mono()
        self._find_own()
        self._whose_silence(mono)
        self._look_at_link(mono)
        if self._sweep_by:
            if mono > self._sweep_by or not self.check or self.box.sweep(
                    SWEEP_PASSES, lambda frame, why: None, self.key):
                self._sweep_by = 0.0               # its result comes to frame() like all others
        if mono >= self._due["slot"]:
            self._due["slot"] = mono + SLOT_S
            self._ten_minutes()
        if mono >= self._due["rate"] and self.box.job("ears-usual", lambda: hearing.usual_rate(
                history.diary(self.box.config, now - 86400)), self._have_rate):
            self._due["rate"] = mono + HOUR
        book = self.box.known()
        newest = book.newest.get("id") if book.ready else self._scan_id
        if newest != self._scan_id and self.box.job("ears-scan", lambda: record.newest(
                self.box.config, self.key), self._have_scan):
            self._scan_id = newest
        if mono >= self._due["store"]:
            self._store(mono)

    def _whose_silence(self, mono: float) -> None:
        """Nothing comes from the router: is it off, or are we deaf?"""
        silent = self.ear.silent_s(self.main.bssid) if self.main else 0.0
        if silent < SILENT_S:
            self.whose, self._quiet_from = "", None
            return
        if self._quiet_from is None:
            self._quiet_from, self._link_due = mono, 0.0
        if self.link_at < self._quiet_from and mono - self._quiet_from < LINK_FRESH:
            return                                 # the link was asked and answers in a moment
        on = self._router_talks(self.main.bssid, mono)
        if on:
            self.ear.was_on(self.main.bssid)
        usual = median(self._usual_others) if self._usual_others else 0
        self.whose = who_is_silent(silent, self._others, usual, on)

    def _router_talks(self, bssid: str, mono: float) -> bool:
        """Has the Pi's own connection heard this router just now, and later than the big
        antenna has? Then the router is on."""
        link, heard = self.link, self.ear.last_heard(bssid)
        if link is None or not link.connected or link.bssid != bssid \
                or mono - self.link_at > LINK_FRESH or (link.inactive_ms or 0) >= LINK_TALKS_MS:
            return False
        return heard is None or self.link_at - (link.inactive_ms or 0) / 1000 > heard + 1

    def _look_at_link(self, mono: float) -> None:
        if mono < self._link_due or not self.box.home().ready:
            return
        if self.box.look_at_link(self._have_link):
            n = hearing.of_100(self._number())
            often = self._quiet_from is not None or self.check or self.box.watched(self.key) \
                or (n is not None and n < hearing.HALF)
            self._link_due = mono + (LINK_OFTEN if often else LINK_EVERY)

    def _have_link(self, reading: Reading) -> None:
        self.link, self.link_at = reading, self.box.mono()

    def _have_rate(self, rate: Any, _error: Optional[Exception]) -> None:
        self._rate = rate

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
        """The access point whose calls a check counts."""
        home = self.box.home()
        there = home.link.channel if home.link else None
        return self.main or (home.main(there) if there else None) or next(
            (p for p in home.points.values() if p.channel and 1 <= p.channel <= 14
             and p.bssid not in home.own), None)

    def _nowhere(self) -> Optional[say.Case]:
        """There is no access point that a check could count."""
        home = self.box.home()
        if self._target():
            return None
        return say.FIVE_GHZ if home.link and (home.link.mhz or 0) > 3000 else say.NO_ROUTER

    def _look(self, mono: float) -> Tuple[Optional[say.Case], Optional[Row]]:
        """Why there is no number (the first reason that is true), or what was counted."""
        if not self.box.home().ready:
            return say.START, None
        case = self._board_case(mono) or self._nowhere()
        if case:
            return case, None
        board, main = self.box.board, self.main
        if main is None:
            return say.channel(self._target().channel, board.channel), None
        if not board.addition.on and not self.box.settings.guard and not self.check:
            return say.OFF, None
        if self.ear.two_senders(main.bssid, mono):
            return say.TWO, None
        if self.whose == "router":
            return say.gone(self._time_of(self.ear.last_heard(main.bssid))), None
        if self.whose == "unclear":
            return say.NOTHING, None
        if self._no_place is not None and mono - self._no_place >= FULL_S:
            return say.FULL, None
        row = self.ear.count(main.bssid, mono, DEAF_WINDOW if self.whose else WINDOW)
        if row.sent >= KNOWN and share(row) is None:
            row = self.ear.count(main.bssid, mono)     # a second sender was there and has gone
        return (say.FIRST, None) if share(row) is None else (None, row)

    def _board_case(self, mono: float) -> Optional[say.Case]:
        board, base = self.box.board, self.missing(addition=True)
        if base is None:
            return say.TRIAL if board.addition.trial and not board.addition.on else \
                say.CONNECTED if board.channel is None else None
        if not board.open:
            return say.broken("unplugged", "not plugged in" if board.why in ("", NO_BOARD) else
                              "not connected", base)
        if not board.talking:
            since = self._time_of(board.last)
            return say.broken("silent", f"silent since {since}" if since else "silent", base)
        if board.fault:
            return say.broken("fault", "switched off", base)
        return say.VERSION if board.other_version else \
            say.CONNECTED if base["state"] == "waiting" else say.NEEDS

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
        checked = self._adapter_row()
        fresh = checked is not None and self._age(checked, now, mono) <= say.FRESH_S
        refused = self._refused[1] if mono - self._refused[0] < REFUSED_S else ""
        ears = [self._shown["board"], say.adapter(checked, fresh, self.scan, refused, now),
                self._shown["link"], self._shown["radios"]]
        counted = say.of_board(self._number(), self.weaker, self._advice()) if self._row else None
        nowhere = self._nowhere() if self.box.home().ready else None
        front = say.front(nowhere or self._case, counted, checked, fresh, kind, words)
        if self.check and not self.check.stop:
            front = say.running(front)
        main = next((e for e in ears if e["key"] == front.main), None)
        return {"state": front.state, "why": front.why, "headline": front.headline,
                "level": front.level, "at": main["at"] if main else now,
                "main": front.main, "say": front.say, "watched": "board", "best":
                    self.compare["best"],
                "busy": say.busy(nowhere, self.box.home().ready, self.box.scanning()),
                "ears": ears, "compare": self.compare, "checks": self.checks}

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
        a, b = self.link, self._link_shown
        if turn or (a is None) != (b is None) or a and (
                a.connected != b.connected or abs((a.signal or 0) - (b.signal or 0)) >= LINK_STEP):
            self._link_shown = a
            self._shown["link"] = say.link(a, self._epoch(self.link_at) if a else None)
        radios = say.radios(*self.radios.now(mono), self._epoch(self.radios.at),
                            self.box.board.resting, self._case)
        if turn or {**radios, "at": 0} != {**self._shown.get("radios", {}), "at": 0}:
            self._shown["radios"] = radios

    def _board_row(self, mono: float) -> dict:
        case, row, main = self._case, self._row, self.main
        channel = self.box.board.channel
        if case is not None:
            return say.row("board", state=case.row, small=case.small, words=case.why,
                           channel=channel)
        part_ = share(row)
        words = [f"{hearing.words(part_)}."] + (
            [] if PROVEN else ["This count is new and not proven yet."])
        for bssid in self.own[1:]:
            second = hearing.of_100(share(self.ear.count(bssid, mono, WINDOW)))
            if second is not None:
                words.append(f"Your second access point: {second} of 100.")
                break
        return say.row("board", state="ok", level=hearing.level(part_),
                       of100=hearing.of_100(part_), value="", small=say.dbm(row.signal),
                       words=" ".join(words), heard=row.heard, wanted=row.sent,
                       share=round(part_, 3), seconds=round(row.seconds), signal=row.signal,
                       usual=self.usual.each.get(main.bssid), channel=channel,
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

    def _adapter_row(self) -> Optional[dict]:
        """What the adapter heard in the last check."""
        last = self.checks[0] if self.checks else None
        r = next((r for r in last["rows"] if r["key"] == "adapter"), None) if last else None
        return {**r, "at": last["at"], "seconds": round(SECONDS), "channel": last["channel"]} \
            if r and r["share"] is not None else None

    def _age(self, checked: dict, now: float, mono: float) -> float:
        """The time of day may have been set since; the steady clock knows better."""
        return mono - self._checked if self._checked is not None else abs(now - checked["at"])

    def pulse(self, now: float) -> Optional[dict]:
        check = self.check
        if check is None or check.stop:
            return None
        left = check.left(self.box.mono())
        if left != self._quick[0]:                 # its rows are worked out once a second
            self._quick = left, say.judged(check.rows(self.box.mono()))
        return {"left": left, "rows": list(self._quick[1])}

    # ----------------------------------------------------------------------- #
    # what people and scans ask for
    # ----------------------------------------------------------------------- #
    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb == "compare":
            return self._compare(by)
        if verb == "stop":
            return self._stop_check()
        if verb == "window":
            return self._window(number(args.get("since")), number(args.get("until")))
        return super().act(verb, args, by)

    def _compare(self, by: str) -> Answer:
        mono, later = self.box.mono(), "The USB adapter is not free now. Try again in a moment."
        if self.check:
            left = self.check.left(mono)
            return Answer(False, later) if self.check.stop else Answer(
                True, f"Already running, {left} s left." if left else
                "Already running, almost done.")
        self._find_own()
        ready = self.box.home().ready
        busy = say.busy(self._nowhere() if ready else None, ready, self.box.scanning())
        if busy:
            return Answer(False, busy["words"])
        target = self._target()
        board = self.main is not None and self._board_case(mono) is None
        check = Check(target.bssid, target.channel, protocol.text(by, 40), board)
        self.check = check                         # first: a job may end before adapter() does
        self.box.need_addition(self.key, True)
        if not self.box.adapter(self.key, lambda iface: check.listen(iface, self.box),
                                self._checked_all, channel=target.channel):
            self.check = None
            self.box.need_addition(self.key, False)
            return Answer(False, later)
        self._sweep_by, self._quick = mono + SWEEP_WITHIN, (-1, ())
        self._link_due = 0.0
        self.compare = {**say.NO_CHECK, "running": True, "at": self._epoch(mono), "by": check.by}
        return Answer(True, "Started. It takes about a minute.")

    def _stop_check(self) -> Answer:
        check = self.check
        if check is None or check.stop:
            return Answer(True, "No check is running.")
        check.stop = True
        words = say.cut_short(self.box.mono() - check.begun if check.begun is not None else None)
        self._ended(check, cut=words)
        return Answer(True, words)

    def _checked_all(self, _result: Any, error: Optional[Exception]) -> None:
        """The adapter has been put back, whatever became of the check."""
        check, self.check, self._sweep_by = self.check, None, 0.0
        self.box.need_addition(self.key, False)
        if check is None:
            return
        took = check.ended - check.begun if check.ended is not None else None
        if check.stop:                             # by a person, who has been told already, ...
            if self.compare["running"]:            # ... or because this part has failed
                self._ended(check, cut=say.cut_short(took))
        elif isinstance(error, NoAdapter):
            self._refused = self.box.mono(), str(error)
            self._ended(check, cut=str(error))
        elif error is not None:
            self._ended(check, cut="The USB adapter could not listen: "
                                   f"{protocol.text(str(error), 120)}.")
        elif took is None or took < SECONDS:
            self._ended(check, cut=say.cut_short(took, "a scan has begun" if self.box.scanning()
                                                 else "somebody else needs the USB adapter"))
        else:
            self._keep(check)

    def _ended(self, check: Check, **result: Any) -> None:
        self.compare = {**say.NO_CHECK, "at": self._epoch(self.box.mono()), "by": check.by,
                        **result}

    def _keep(self, check: Check) -> None:
        mono = self.box.mono()
        rows, best = check.rows(mono), check.best()
        words = say.verdict(rows, best, check.deaf_adapter,
                            self._router_talks(check.bssid, mono))
        self._ended(check, rows=rows, best=best, words=words)
        self._refused = -REFUSED_S, ""
        if any(r["share"] for r in rows):          # else it says nothing about the ears
            self._checked = mono
            self.checks = [{"at": self.compare["at"], "rows": rows, "best": best,
                            "channel": check.channel}, *self.checks][:CHECKS]
            self._news = True
            self._store(mono)

    def _window(self, since: Optional[float], until: Optional[float]) -> Answer:
        """What the board heard in exactly this time, for a scan."""
        if since is None or until is None or until <= since:
            return Answer(False, "No such time.")
        self._find_own()
        mono, now, rows = self.box.mono(), self.box.now(), []
        end = min(mono, mono - (now - until))
        seconds = max(0.0, end - (mono - (now - since)))
        for bssid in self.own:
            row, worst = self.ear.count(bssid, end, seconds), self.ear.worst(bssid, end, seconds)
            low = share(worst) if worst else None
            rows.append({
                "bssid": bssid, "channel": self.box.board.channel, "heard": row.heard,
                "wanted": row.sent, "share": _short(share(row)), "seconds": round(row.seconds),
                "signal": row.signal, "worst": None if low is None else {
                    "from": self._epoch(worst.mono - worst.seconds),
                    "to": self._epoch(worst.mono), "share": _short(low)}})
        known = [t for t in map(self.ear.since, self.own) if t is not None]
        return Answer(True, "", {"from": self._epoch(min(known)) if known else None,
                                 "rows": rows})

    # ----------------------------------------------------------------------- #
    # the end
    # ----------------------------------------------------------------------- #
    def _store(self, mono: float) -> None:
        self._due["store"] = mono + STORE_EVERY
        if self._news:
            self._news = not self.box.store(self.key, {"v": 1, "usual": list(self.usual.slots),
                                                       "checks": self.checks})

    def calm(self) -> None:
        if self.check:
            self.check.stop = True
        self.box.need_addition(self.key, False)

    def stop(self) -> None:
        self.calm()
        self._store(self.box.mono())


def _short(value: Optional[float]) -> Optional[float]:
    return None if value is None else round(value, 3)
