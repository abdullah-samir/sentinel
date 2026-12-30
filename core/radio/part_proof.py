# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms: is somebody attacking the own Wi-Fi, or is it only the router itself?

The board raises an alarm whenever it hears many disconnect messages, and nearly all of them come
from the own access points. With the addition to its firmware it also keeps the messages
themselves for some seconds. So this part asks for them at the moment of an alarm, never later
and never by a timer, and has them judged (``core/deauth.py``). It also sees when the own router
falls silent, and when somebody else uses its name or its address.

What the alarms become is decided in ``proof_incidents.py``, what the beacons say in
``proof_passport.py``, and every word stands in ``proof_words.py``. This file brings them
together with the board, the files and the screens. The only thing it ever sends is
``guard proof``, over the cable.

Without the addition the alarms are still sorted and summed up, but none of them is called
proven: an attacker uses exactly the router's address.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from core import deauth
from core.device_kinds import same_device
from core.radio import history, protocol, record, settings
from core.radio import proof_words as words
from core.radio.far_ear import Ear
from core.radio.files import number
from core.radio.link import Reading
from core.radio.parts import Answer, Part, part
from core.radio.proof_incidents import (AGAIN, ATTACK, AWAY, DAY, DEVICES, JOIN, NAMES, NETWORKS,
                                        OWN, PAUSE, SECOND, TRIES, TWINS, UNCLEAR, Book, Incident)
from core.radio.proof_passport import Passport
from core.radio.proof_side import CROWD, QUIET, Side, alarms

COLLECT = 3.0                              # seconds for the parts of one proof to come in
ROWS_MAX = 128                             # frames of one proof that are judged ...
FRESH = 30.0                               # ... and not older than so many seconds
TURN = 1.0                                 # between two looks at everything that is slow
MINUTE = 60.0                              # how often numbers in the view may move
SAVE_EVERY = 300.0
TWIN_AFTER = 10.0                          # a big network shows itself by then
SENDERS_EVERY = 60.0                       # a look at an address that two may be using
LINK_EVERY = 30.0                          # a look at the Pi's connection while one is gone
WELL = .5                                  # of the router's calls: fewer, and an attack is missed
ROUND = 10.0                               # seconds between two reports about their calls
NAMED = 3600.0                             # an alarm in its name shows that it is in reach
POINTS_MAX, HABITS_MAX = 16, 16
ROWS_ANSWER, CASES_ANSWER = 32, 20         # for a scan
_NOTHING_YET = deauth.Habit()              # of an access point that is new here


@part
class ProofPart(Part):
    key, title, order = "proof", "Wi-Fi alarms", 30
    ears = ("2.4", "5")

    def __init__(self, box) -> None:
        super().__init__(box)
        self.book = Book(self.tie, self.mine, lambda: self.box.home().names, self.where)
        self.sides = {"2.4": Side("2.4"), "5": Side("5")}      # the board, the stick
        self.near, self.far = self.sides["2.4"], self.sides["5"]
        self._ear = Ear("5")                           # what the engine says of the stick
        self.offset = 0.0                              # time of day minus steady seconds
        self._started = 0.0                            # steady: this part
        # what is asked of the board
        self._restarts = 0
        self._wanted: Optional[Tuple[float, float]] = None    # (the alarm, seconds between)
        self._last_proof = -1e9
        # the own access points
        self._linked = ""                              # the one the Pi used last
        self._link_asked = False
        self._connected: Optional[bool] = None         # ... and now, when somebody looked
        # what is worked out only now and then
        self._ties: Dict[str, str] = {}
        self._ties_of: Optional[tuple] = None
        self._marked: set = set()                      # just answered with "It is mine"
        self._counted = (0.0, 0.0)                     # of the diary's row: which, how much
        self._named = -1e9                             # the last alarm in an own name
        self._scan_run = ""                            # the run whose record was read last
        self._scan_used = ""                           # ... and gave its cases to the list
        self._due = {"turn": 0.0, "numbers": 0.0, "link": 0.0}
        self._saved = -1e9
        self._shown: Optional[dict] = None
        self._shown_for: tuple = ()

    # ----------------------------------------------------------------------- #
    # whose
    # ----------------------------------------------------------------------- #
    def tie(self, mac: str) -> str:
        """As ``Home.tie``, with what the owner has marked. Asked for every alarm, so the
        answers are kept until the own network changes."""
        home, marked = self.box.home(), self.box.settings.mine
        if self._ties_of is None or home is not self._ties_of[0] or marked != self._ties_of[1]:
            self._ties_of = home, marked
            self._marked -= set(marked)                # the settings know it by now
            self._ties.clear()
        known = self._ties.get(mac)
        if known is None:
            known = "own" if mac in marked or mac in self._marked else home.tie(mac)
            if len(self._ties) >= 1000:
                self._ties.clear()
            self._ties[mac] = known
        return known

    def mine(self, mac: str) -> bool:
        device = self.box.known().exact(mac)
        return device is not None and device.here is not False

    def where(self, mac: str) -> str:
        """The band of an own access point."""
        point = self.box.home().points.get(mac)
        return "5" if point is not None and point.band == "5" else "2.4"

    def whose(self, mac: str) -> str:
        """The router is the one that the Pi uses, or used last: when it is gone, so is the
        connection."""
        home = self.box.home()
        linked = home.link.bssid if home.link else self._linked
        own = [b for b in home.points if self.tie(b) == "own"]
        if mac == linked or own == [mac] or same_device(mac, home.router[1], router=True):
            return words.YOUR_ROUTER
        return words.YOUR_POINT

    def ssid(self, bssid: str) -> str:
        """What an own access point is called."""
        home = self.box.home()
        point = home.points.get(bssid)
        if point is not None and point.ssid:
            return point.ssid
        return next(iter(home.names)) if len(home.names) == 1 else ""

    def device(self, mac: str) -> str:
        """The name of a device of the own network, "" for anybody else's."""
        device = self.box.known().exact(mac)
        return protocol.text(device.name) if device is not None and device.here is not False \
            else ""

    # ----------------------------------------------------------------------- #
    # what comes in
    # ----------------------------------------------------------------------- #
    def start(self) -> None:
        now, mono = self.box.now(), self.box.mono()
        self.offset, self._started = now - mono, mono
        data = self.box.load("proof", {})
        data = data if isinstance(data, dict) and data.get("v") == 1 else {}
        self.book.load(data.get("incidents"), self.offset, mono)
        self.book.next = max(self.book.next, protocol.whole(data.get("next"), 1) or 1)
        self.near.habits = _habits(data.get("habits"))
        self.far.habits = _habits(data.get("habits5"))
        self._scan_used = str(data.get("scan") or "")[:200]
        self.box.job("proof diary", lambda: history.diary(self.box.config, now - DAY),
                     self._have_diary)

    def frame(self, f: dict, at: float) -> None:
        mono = self.box.mono()
        side, board = self.sides[self.box.ear], self.box.board
        side.at = mono
        if side.began is None:
            side.began = mono
        if side is self.far:
            self._from_far(self.box.said, mono)
            return
        if board.restarts != self._restarts:
            self._restarts = board.restarts
            self._new_connection()
        up = protocol.whole(f.get("uptime_ms", f.get("up")), 1)
        if up is not None:
            side.clock.feed(mono, up)
        said = self.box.said
        if said is None:
            if f.get("t") == "detection" and self.box.home().ready:
                self._alarm(f, mono)
        elif isinstance(said, protocol.Proof):
            self._last_proof = mono
            self._collect(said, mono, side)
        elif isinstance(said, protocol.Beacons):
            self._beacons(said, mono, side)

    def _from_far(self, said: Optional[protocol.Line], mono: float) -> None:
        """The stick raises no alarms: they are worked out from what it heard. It sends the
        messages themselves with it, so nobody has to ask for them."""
        side = self.far
        if not self.box.home().ready or not isinstance(said, (protocol.Proof, protocol.Beacons)):
            return
        side.clock.feed(mono, said.uptime_ms)
        if isinstance(said, protocol.Proof):
            for source in alarms(said.rows):
                self._raise("deauth_flood_src" if source else "deauth_flood_aggregate", mono,
                            mac=source)
            self._collect(said, mono, side)
            return
        self._beacons(said, mono, side)
        names = self.box.home().names
        for p in said.points:
            if p.heard and p.ssid in names and self.tie(p.bssid) != "own":
                self._raise("evil_twin", mono, mac=p.bssid, ssid=p.ssid, channel=said.channel)
        if len(said.points) + said.more >= CROWD:
            self._raise("beacon_flood", mono)

    def _raise(self, kind: str, mono: float, **more: Any) -> None:
        self.book.alarm({"type": kind, **more}, mono, self.box.scanning(), "5")

    def _new_connection(self) -> None:
        """The board has started again, or another cable was plugged in: its clock began at
        zero, its rings are empty."""
        self.near.forget()
        self._wanted = None

    def _alarm(self, f: dict, mono: float) -> None:
        if self.tie(protocol.address(f.get("mac"))) == "own":
            self._named = mono
        wait = self.book.alarm(f, mono, self.box.scanning())
        if wait is not None:
            self._want(mono, wait)

    def _want(self, mono: float, wait: float) -> None:
        """The frames of this moment should be looked at, ``wait`` seconds after the last."""
        if self._wanted is not None and mono - self._wanted[0] <= JOIN:
            wait = min(wait, self._wanted[1])
        self._wanted = mono, wait

    def _collect(self, p: protocol.Proof, mono: float, side: Side) -> None:
        proof = side.parts.get(p.id)
        if proof is None:
            while len(side.parts) >= 4:
                del side.parts[next(iter(side.parts))]
            proof = side.parts[p.id] = {"at": mono, "of": p.of, "rows": {}}
        if sum(map(len, proof["rows"].values())) < ROWS_MAX:
            proof["rows"].setdefault(p.part, p.rows)

    # ----------------------------------------------------------------------- #
    # four times a second
    # ----------------------------------------------------------------------- #
    def tick(self, now: float) -> None:
        mono, board = self.box.mono(), self.box.board
        if abs(now - mono - self.offset) > 1:          # else rounding would make times flicker
            self.offset = now - mono
        if board.talking != self.near.talking:
            self.near.talks(board.talking, mono)
            if not board.talking and not board.open:
                self._new_connection()
        if self._wanted is not None:
            self._ask(mono)
        for side in self.sides.values():
            if side.parts:
                self._judge_one(mono, side)
        if mono >= self._due["turn"]:
            self._due["turn"] = mono + TURN
            self._turn(mono)

    def _ask(self, mono: float) -> None:
        at, wait = self._wanted
        if mono - at > JOIN:                           # the board has let go of these frames
            self._wanted = None
        elif mono - self._last_proof >= wait and self._judges():
            if self.box.board.send(protocol.command("proof")):
                self._last_proof = mono
            self._wanted = None

    def _judges(self) -> bool:
        """Does the board keep frames now?"""
        addition = self.box.board.addition
        return addition is not None and addition.on

    def _judge_one(self, mono: float, side: Side) -> None:
        """Hand over one proof that is complete. Its arithmetic takes some milliseconds, so it
        is done on a thread, like a file."""
        done = next((n for n, p in side.parts.items() if len(p["rows"]) >= p["of"]
                     or mono - p["at"] >= COLLECT), None)
        start = side.clock.start
        if done is None or start is None:
            return
        parts, carried = side.parts[done]["rows"], self.box.carried()
        # On the box's steady clock. While somebody walks with the box a strength says nothing.
        rows, late = _fresh([(at + start, None if carried else dbm, dlt, raw)
                             for n in sorted(parts) for at, dbm, dlt, raw in parts[n]][:ROWS_MAX],
                            side.parts[done]["at"] - FRESH)
        usual = self._usual(side)
        look = [b for b, asked in side.look_again.items() if mono - asked <= JOIN]
        if self.box.job(f"proof judge {side.band}", lambda: (
                deauth.judge(rows, usual), deauth.same_address(rows) if look else {}),
                lambda said, error: self._judged(said, error, side, carried, look, late)):
            del side.parts[done]

    def _judged(self, said: Optional[tuple], error: Optional[Exception], side: Side,
                carried: bool, look: List[str], late: Set[str]) -> None:
        if error is not None:
            raise error                                # the engine writes it into the log
        mono, hour = self.box.mono(), int(self.box.now() // 3600)
        verdicts, senders = said
        self.book.proof(verdicts, mono, by="stick" if side is self.far else "board", late=late)
        if not carried:                                # nothing that is "usual" is learned then
            for source, v in verdicts.items():
                if self.tie(source):
                    self._learn(side, source, v, hour)
        for bssid in look:
            if senders.get(bssid):
                self.book.same_address(bssid, self.ssid(bssid), senders[bssid], mono,
                                       self._channel(bssid, side.band), side.band)

    def _usual(self, side: Side) -> Dict[str, deauth.Usual]:
        """What is known of the own access points; also of one that nothing is known of yet:
        there a break in its row of numbers is only a hint."""
        seen, out = self.box.presence.ears[side.band].seen, {}
        for bssid in {*self.box.home().points, *self.book.episodes, *side.habits,
                      *self.box.settings.mine}:
            there = seen.get(bssid)
            out[bssid] = side.habits.get(bssid, _NOTHING_YET).usual(there.rssi if there else None)
        return out

    def _learn(self, side: Side, source: str, v: deauth.Verdict, hour: int) -> None:
        habit = side.habits.get(source)
        if habit is None:
            if len(side.habits) >= HABITS_MAX or self.tie(source) != "own":
                return
            habit = side.habits[source] = deauth.Habit()
        before = habit.usual()
        habit.learn(v, hour)
        habit.fits = min(habit.fits, 1000)
        self.book.dirty = self.book.dirty or habit.usual() != before

    # ----------------------------------------------------------------------- #
    # the beacons of the own access points
    # ----------------------------------------------------------------------- #
    def _beacons(self, said: protocol.Beacons, mono: float, side: Side) -> None:
        if said.channel != side.beacons_on:
            side.elsewhere(said.channel)
        side.beacons_at = mono
        tallies = side.meter.feed(said)
        for passport, waiting in side.silent:          # no answer about the link in time
            self._line(side, passport, waiting, None)
        side.silent.clear()
        home, start = self.box.home(), side.clock.start
        if not home.ready or not tallies:
            return
        if self.box.carried():                         # then a silence means nothing
            for passport in side.passports.values():
                passport.silent = 0
        own = [t for b, t in tallies.items() if self.tie(b) == "own"]
        if any(t.heard and t.share >= WELL for t in own):
            side.hear(self.box.now(), ROUND)
        if said.more or any(t.heard for t in own):
            side.deaf_since = None
        elif side.deaf_since is None:
            side.deaf_since = mono
        for p in said.points:
            tally = tallies.get(p.bssid)
            if tally is None or self.tie(p.bssid) != "own":
                continue
            passport = side.passports.get(p.bssid)
            if passport is None:
                if len(side.passports) >= POINTS_MAX:
                    continue
                passport = side.passports[p.bssid] = Passport(p.bssid)
            line = {"at": mono, "heard": tally.heard, "sent": tally.sent, "clock_us": p.clock_us,
                    "beacon_at": p.at_ms / 1000 + start
                    if p.at_ms is not None and start is not None else None,
                    "jumps": getattr(p, "jumps", None) or 0, "double": tally.double,
                    "others": sum(t.heard for b, t in tallies.items() if b != p.bssid)}
            if tally.heard:
                self._line(side, passport, line, None)
            elif self.box.carried():
                continue
            elif p.bssid == self._linked:              # ask the second witness first
                side.silent.append((passport, line))
                self._ask_link()
            else:
                self._line(side, passport, line, None)

    def _ask_link(self) -> None:
        if not self._link_asked:                       # another part may be asking just now
            self._link_asked = self.box.look_at_link(self._have_link)

    def _have_link(self, reading: Reading) -> None:
        self._link_asked, self._connected = False, reading.connected
        for side in self.sides.values():
            for passport, line in side.silent:
                self._line(side, passport, line,
                           reading.connected and reading.bssid == passport.bssid)
            side.silent.clear()
        away = self.book.away(reading.bssid) if reading.connected else None
        if away is not None and self.box.mono() - away.first > 2 * PAUSE:
            self.book.back(reading.bssid, "back", self.box.mono())     # on another channel?

    def _line(self, side: Side, passport: Passport, line: dict, linked: Optional[bool]) -> None:
        bssid, mono = passport.bssid, line["at"]
        happened = passport.line(linked=linked, **line)
        if line["heard"]:
            if self.book.away(bssid) is not None:      # also after a restart of the dashboard
                self.book.back(bssid, happened or "back", mono)
            if happened == "other":
                self.book.same_address(bssid, self.ssid(bssid), [deauth.CLOCKS], mono,
                                       self._channel(bssid, side.band), side.band)
                self._look(side, bssid, mono)
            elif passport.two_senders():
                self._look(side, bssid, mono)
                for c in self.book.cases:
                    if c.how == "same_address" and c.source == bssid and c.ended is None:
                        c.last = mono
        elif happened == "gone":
            self.book.gone(bssid, self.ssid(bssid), passport.gone_since or mono, mono, side.band)
            self._watch_the_absent(mono)

    def _look(self, side: Side, bssid: str, mono: float) -> None:
        """Two may be using this address: look at the frames."""
        if mono - side.look_again.get(bssid, -1e9) >= SENDERS_EVERY:
            side.look_again[bssid] = mono
            if side is self.far:
                self.box.prove()
            else:
                self._want(mono, 10.0)

    def _channel(self, bssid: str, band: str = "2.4") -> Optional[int]:
        there = self.box.presence.ears[band].seen.get(bssid)
        return there.channel if there else None

    # ----------------------------------------------------------------------- #
    # once a second
    # ----------------------------------------------------------------------- #
    def _turn(self, mono: float) -> None:
        home = self.box.home()
        if home.ready and home.link:
            self._linked = home.link.bssid
        self._count_hours(mono)
        self._hear_far(mono)
        for side in self.sides.values():
            if side.silent:
                self._ask_link()
            if not side.talking:
                self.book.hold(mono, side.band)
        if home.ready:
            self.book.look(mono, self.box.presence.seen, self._own_open)
            self._watch_the_absent(mono)
            for side in self.sides.values():
                side.passports = {b: p for b, p in side.passports.items() if self.tie(b) == "own"}
        self.book.turn(mono, self.box.settings.keep_days * DAY)
        self._read_scan(mono)
        self._tell(mono)
        self._save(mono)

    def _hear_far(self, mono: float) -> None:
        """The stick: is it there, and has it learned what is usual on 5 GHz? Before that nothing
        there is called an attack, and nobody is told."""
        side, self._ear = self.far, self.box.ears()["5"]
        side.talks(side.at is not None and mono - side.at <= QUIET, mono)
        if self._ear.stretch != side.stretch:          # another stick, or another place
            side.stretch = self._ear.stretch
            side.forget()
        self.book.young = () if self._ear.learned else ("5",)

    def _own_open(self, ssid: str) -> Optional[bool]:
        """Does the own network with this name want no password? None: nobody has heard."""
        said = [there.open for b in self.box.home().points if self.tie(b) == "own"
                and (there := self.box.presence.seen.get(b)) is not None
                and there.ssid == ssid and there.open is not None]
        return None if not said else any(said)

    def _watch_the_absent(self, mono: float) -> None:
        """An own access point is gone: which words are true now, and can anybody still hear
        that it comes back? The board hears one channel only. So the Wi-Fi is gone when no
        other own access point is heard and the Pi has lost its connection too; else this one
        may have moved. When all are gone, the last to go tells it."""
        absent = [c for c in self.book.cases if c.kind == AWAY and c.ended is None]
        away = {c.source for c in absent}
        # The stick's line comes every 10 s: a router that is switched off falls silent on both.
        rest = (self.box.home().link is not None if self._connected is None else
                self._connected) or any(
            p.last is not None and mono - p.last <= (PAUSE if side is self.near else 2 * ROUND)
            for side in self.sides.values() for b, p in side.passports.items() if b not in away)
        for c in sorted(absent, key=lambda c: -c.first):
            copy = any(x.kind == SECOND and x.running(mono) and x.level != "note"
                       for x in self.book.cases)
            jam = str(self.box.view_of("jam").get("verdict") or "")
            c.judged = {"jam": jam, "copy": copy or bool(c.judged.get("copy")), "rest": rest}
            c.level, rest = "note" if rest or c.band in self.book.young else "warn", True
            side = self.sides[c.band]
            listened = next(at for at in (side.beacons_at, side.began, self._started)
                            if at is not None)
            if self.tie(c.source) != "own" or mono - listened > AGAIN:
                self.book.lose(c, listened)
            elif mono >= self._due["link"]:            # the Pi may find it before the board
                self._due["link"] = mono + LINK_EVERY
                self._ask_link()
        if not absent:
            self._connected = None                     # an old look says nothing

    def _count_hours(self, mono: float) -> None:
        """Without the addition nobody counts the router's calls. Then the time counts in which
        there was Wi-Fi on its channel and alarms still named it."""
        row = self.box.diary().now()
        if row:
            at, before = self._counted
            self._counted = row["at"], row["own_s"]
            if not self._judges() and mono - self._named <= NAMED:
                self.near.hear(self.box.now(), max(
                    0.0, row["own_s"] - (before if at == row["at"] else 0.0)))

    def _have_diary(self, rows: Optional[List[dict]], error: Optional[Exception]) -> None:
        """The hours before this start: those in which most of the router's calls were heard."""
        for r in rows or ():
            heard, sent = r["own_beacons"]
            if heard and heard >= WELL * sent:
                self.near.hear(r["at"], r["own_s"])

    def _read_scan(self, mono: float) -> None:
        """A scan with Kismet has recorded such frames as well."""
        run = str(self.box.known().newest.get("id") or "")
        if run != self._scan_run and self.box.home().ready and self.box.job(
                "proof record", lambda: record.newest(self.box.config, "proof"),
                self._have_scan):
            self._scan_run = run

    def _have_scan(self, found: Optional[tuple], error: Optional[Exception]) -> None:
        if not found:
            return
        run, _end, data = found
        mono, verdicts = self.box.mono(), _verdicts(data.get("kismet"), self.offset)
        verdicts = {b: v for b, v in verdicts.items() if mono - v.last < DAY}
        if run == self._scan_used:                     # its cases are in the list already, or
            verdicts = {b: v for b, v in verdicts.items() if not v.odd_one}     # cleared
        self.book.proof(verdicts, mono, by="scan")
        if run != self._scan_used:
            self._scan_used, self.book.dirty = run, True

    def _tell(self, mono: float) -> None:
        """One line in the history when a case begins to matter, and one when the router is
        back. One more only if an access point with the own name turns out to be worse."""
        if self.box.carried():
            return
        for c in self.book.cases:
            if c.by == "scan" or c.kind == NAMES:      # a scan reports its own ones
                continue
            if c.kind == AWAY:
                due = "warn" if c.ended is None and c.level == "warn" and not c.told else \
                    "back" if c.ended is not None and c.told == "warn" and not c.lost else ""
            elif c.level == "bad" and c.told != "bad" and mono - c.last <= AGAIN:
                due = "bad"
            else:
                due = "warn" if c.kind == SECOND and c.level == "warn" and not c.told \
                    and mono - c.first >= TWIN_AFTER and c.running(mono) else ""
            if due:
                c.told, self.book.dirty, self.book.urgent = due, True, True
                around = self._around(mono)
                kind, level, title, detail = words.event(c, around)
                said = words.case(c, around)
                against = [s["long"] for s in said["signs"] if s["fits"] is False]
                self.box.event("proof", kind, level, title, detail, id=c.id, source=c.source,
                               band=c.band,
                               first=said["first"], last=None, verdict=c.verdict,
                               words=said["words"], signs=against)

    def _save(self, mono: float) -> None:
        if self.book.dirty and (self.book.urgent or mono - self._saved >= SAVE_EVERY):
            self._store(mono)

    def _store(self, mono: float) -> bool:
        self._saved, self.book.dirty, self.book.urgent = mono, False, False
        return self.box.store("proof", {
            "v": 1, "next": self.book.next, "incidents": self.book.dump(self.offset),
            "scan": self._scan_used, "habits": _plain(self.near.habits),
            "habits5": _plain(self.far.habits)})

    def stop(self) -> None:
        self._store(self.box.mono())

    def clock_moved(self, seconds: float) -> None:
        self.offset = self.box.now() - self.box.mono()
        self.book.clock_moved(seconds)

    # ----------------------------------------------------------------------- #
    # what everybody sees
    # ----------------------------------------------------------------------- #
    def view(self, now: float) -> dict:
        """The words change at once when something happens. Numbers move once a minute: every
        change of a view travels to every open page."""
        mono = self.box.mono()
        hindrance, why = self._in_the_way()
        far = self._far_view(mono)
        cases = self.book.listed(mono)
        jam = str(self.box.view_of("jam").get("verdict") or "")
        key = (hindrance, why, far, self.near.talking, self.far.talking, self.offset, jam,
               self.box.scanning(), self._judges(),
               frozenset((b, e.asked_too_late) for b, e in self.book.episodes.items()),
               frozenset(self.book.sent_itself),
               tuple(self.book.by_scan.items()), len(self.book.cleared()),
               tuple((c.id, c.verdict, c.level, c.how, c.source, c.running(mono), c.ended is None,
                      c.lost, c.scan, c.open, c.channel, c.by, c.many, c.tried > 0, *c.signs,
                      *c.judged.values())
                     for c in cases))
        if self._shown is None or key != self._shown_for or mono >= self._due["numbers"]:
            self._due["numbers"] = mono + MINUTE
            self._shown_for = key
            self._shown = {**self._build(cases, hindrance, why, mono), "far": far and {
                **far, "heard_s": round(self._heard_far(mono))}}
        last = self.box.board.last
        return {**self._shown, "at": int((mono if last is None else last) + self.offset)}

    def _build(self, cases: List[Incident], hindrance: dict, why: str, mono: float) -> dict:
        today = self.book.today(mono)
        around = self._around(mono, today["last"])
        if today["last"] is not None:
            today["last"] = around.epoch(today["last"])
        return words.view(
            [words.case(c, around) for c in cases], self._router(mono, around),
            others=self.book.ledger.others(mono - DAY), cleared=self.book.cleared(),
            today=today, heard_s=self._heard_s(mono, today["last"]),
            hindrance=hindrance, why=why,
            can_clear=any(c.over(mono) for c in cases), a=around)

    def _around(self, mono: float, last_attack: Optional[float] = None) -> words.Around:
        board = self.box.board
        return words.Around(
            mono, self.offset, self.near.talking, board.channel, self._own_channel(),
            str(self.box.view_of("jam").get("verdict") or ""), self.box.scanning(), self.whose,
            self.ssid, self.device, self._first_side().began or mono,
            last_attack if last_attack is not None else 0.0, self.box.home().not_mine,
            (self.far.talking, self._ear.channel, next(iter(self.box.home().channels("5")), None)))

    def _first_side(self) -> Side:
        """The ear on which "no attack seen" rests: the board, or on a box that never had one the
        stick."""
        return self.far if self._alone() else self.near

    def _alone(self) -> bool:
        """Is there only the stick, and never was a board?"""
        return self.near.began is None and self.far.talking \
            and self.box.view_of("guard").get("begun") is None

    def _heard_s(self, mono: float, last_attack: Optional[int]) -> float:
        """Seconds of the last day in which the own network was heard, after the last attack.
        The hours before a restart of the dashboard count as well."""
        begin = max(mono + self.offset - DAY, last_attack or 0.0)
        return min(DAY, self._first_side().heard_s(begin))

    def _heard_far(self, mono: float) -> float:
        return min(DAY, self.far.heard_s(mono + self.offset - DAY))

    def _far_view(self, mono: float) -> Optional[dict]:
        """What the pages say of the stick; None on a box that never had one."""
        ear = self._ear
        if ear.begun is None and not ear.on:
            return None
        return {"on": ear.on, "channel": ear.channel, "learning": ear.on and not ear.learned,
                "words": words.far(ear)}

    def _router(self, mono: float, around: words.Around) -> Optional[dict]:
        """Everything the own access points sent themselves, in one row."""
        book = self.book
        rows = [r for r in book.ledger.rows(mono - DAY) if r.source and r.alarms > r.apart]
        if not rows:
            return None
        proofs = [p for r in rows if (p := book.sent_itself.get(r.source)) is not None
                  and mono - p.last <= DAY]
        scans = [at for r in rows if (at := book.by_scan.get(r.source)) is not None
                 and mono - at <= DAY]
        now = [book.episodes[r.source] for r in rows if r.source in book.episodes]
        return words.router(
            rows, max(proofs, key=lambda p: p.last, default=None), max(scans, default=None),
            book.goes_to(mono), book.ledger.others(mono - DAY)[TWINS],
            any(book.rowless[r.source] >= TRIES for r in rows), around,
            late=any(e.asked_too_late for e in now),
            judging=self._judges())

    # --- what is in the way -------------------------------------------------------
    def _own_points(self) -> list:
        return [p for p in self.box.home().points.values() if self.tie(p.bssid) == "own"]

    def _own_channel(self) -> Optional[int]:
        """The channel of the own network on 2.4 GHz: where the Pi is connected, else any."""
        points = sorted(self._own_points(), key=lambda p: (not p.linked, p.bssid))
        return next((c for p in points if (c := p.low or self._channel(p.bssid))), None)

    def _in_the_way(self) -> Tuple[dict, str]:
        """({state, why, headline, level} of what is in the way or {}, what is half there)."""
        home, board = self.box.home(), self.box.board
        if not home.ready:
            return {"state": "waiting", "why": words.NOT_READY, "headline": "Waiting",
                    "level": "none"}, ""
        missing = self.missing()
        if missing and self._alone():
            return {"state": "ok", "level": "note", "why": words.only_5(missing["why"])}, ""
        if missing:
            return {k: missing[k] for k in ("state", "why", "headline", "level")}, ""
        points = self._own_points()
        if not points:
            return {"state": "waiting", "why": words.WHICH, "headline": "Which Wi-Fi is yours?",
                    "level": "note"}, ""
        channels = {p.low or self._channel(p.bssid) for p in points}
        if board.channel and board.channel not in channels:
            if channels - {None}:
                return {"state": "waiting",
                        **words.wrong_channel(self._own_channel() or 0, board.channel)}, ""
            if self.far.talking and len(points) == 1 and home.link and home.link.high:
                return {"state": "ok", "level": "note", "why": words.ONLY_5_HEARD}, ""
            if len(points) == 1 and home.link and home.link.high:
                return {"state": "waiting", "why": words.ONLY_5_GHZ, "level": "note",
                        "headline": "The box uses 5 GHz, the board 2.4"}, ""
        main = home.main(board.channel)
        passport = self.near.passports.get(main.bssid) if main else None
        share = passport.usual_share() if passport else None
        if share is not None and share < WELL:
            return {"state": "ok", **words.heard_little(share)}, ""
        mono, linked = self.box.mono(), self._own_channel() if home.link else None
        if self._judges():
            deaf = self.near.deaf_since
            if deaf is not None and mono - deaf >= PAUSE and not any(
                    c.kind == AWAY and c.ended is None and not c.seen and c.band == "2.4"
                    for c in self.book.cases):
                return {"state": "ok", **words.not_heard(board.channel)}, ""
        elif self.near.began is not None and mono - self.near.began >= history.SLOT \
                and mono - self._named > NAMED and self.near.heard_s() < history.SLOT:
            return {"state": "ok", **words.nobody_knows(self._half_there())}, ""
        if board.channel and linked and linked != board.channel:
            return {"state": "ok", "level": "note", "why": words.other_channel(linked)}, ""
        return {}, self._half_there()

    def _half_there(self) -> str:
        """Why the alarms are only counted, "" when they are checked."""
        board = self.box.board
        if self._judges():
            return ""
        if board.fault or board.other_version:         # the base has the words for these
            return (self.missing(addition=True) or {}).get("why") or ""
        if board.addition is not None and not self.box.settings.guard:
            return words.SWITCHED_OFF
        if board.fresh:                                # the engine is just switching it on
            return words.JUST_CONNECTED
        return words.NEEDS_ADDITION if board.addition is None else words.NOT_ON

    # ----------------------------------------------------------------------- #
    # what people and scans ask
    # ----------------------------------------------------------------------- #
    def act(self, verb: str, args: dict, by: str) -> Answer:
        mono = self.box.mono()
        if verb == "clear":
            if not self.book.clear(mono):
                return Answer(False, words.NOTHING_TO_CLEAR)
            self._store(mono)
            return Answer(True, words.CLEARED)
        if verb == "mine":
            return self._is_mine(protocol.whole(args.get("id"), 1), mono)
        if verb == "during":
            since, until = number(args.get("since"), 0.0), number(args.get("until"))
            return Answer(True, "", self._during(
                since - self.offset, mono if until is None else until - self.offset, mono))
        return super().act(verb, args, by)

    def _is_mine(self, id_: Optional[int], mono: float) -> Answer:
        case = self.book.by_id(id_)
        if case is None or case.kind != SECOND or case.how or not case.source:
            return Answer(False, words.NOT_IN_LIST)
        try:
            settings.is_mine(self.box.config, case.source, True)
        except (OSError, ValueError):
            return Answer(False, words.NOT_SAVED)
        self._marked.add(case.source)                  # the engine reads the settings later
        self._ties.clear()
        self.book.drop(case)
        self._store(mono)
        return Answer(True, words.NOTED)

    def _during(self, since: float, until: float, mono: float) -> dict:
        """What was heard and judged in this time, from memory."""
        begin, heard = self._first_side().listened(since, until, mono)
        _, heard_5 = self.far.listened(since, until, mono)
        around, book = self._around(mono), self.book
        cases = [c for c in book.cases if c.first <= until
                 and (c.last >= since or c.running(mono))]
        rows = []
        for r in book.ledger.rows(since, until):
            odd = [c for c in cases if c.apart and c.source == r.source and r.source]
            worst = next((c for c in odd if c.verdict == ATTACK), odd[0] if odd else None)
            rows.append({
                "source": r.source, "band": self.where(r.source), "alarms": r.alarms,
                "checks": r.checks,
                "stretches": r.stretches, "covered": r.covered, "first": around.epoch(r.first),
                "last": around.epoch(r.last), "verdict": worst.verdict if worst else
                OWN if r.own else UNCLEAR, "words": words.reasons(worst.judged, worst.signs)
                if worst else ""})
        rows.sort(key=lambda r: (r["verdict"] != ATTACK, -r["alarms"]))
        others = book.ledger.others(since, until)
        cases.sort(key=lambda c: (c.level != "bad", -c.last))
        return {"since": around.epoch(begin), "heard_s": int(heard),
                "far": None if self.far.began is None else {
                    "heard_s": int(heard_5), "channel": self._ear.channel,
                    "learning": not self._ear.learned, "alone": self._alone()},
                "addition": self._judges() or self._alone(), "rows": rows[:ROWS_ANSWER],
                "cases": [words.case(c, around) for c in cases[:CASES_ANSWER]],
                "others": {k: others[k] for k in (DEVICES, NETWORKS)}}


def _fresh(rows: Sequence[tuple], since: float) -> Tuple[List[tuple], Set[str]]:
    """The frames of the moment, and who sent disconnect messages only before it. A board that
    hears few of them keeps them for hours: an attack that is long over would be found again
    and again, and hide what the router sends now."""
    out, old, new = [], set(), set()
    for row in rows:
        beacon, late = row[3][0] >> 4 == 8, row[0] < since
        if not beacon:
            (old if late else new).add(row[3][10:16].hex(":").upper())
        if not late or beacon:             # beacons show where its row of numbers stood
            out.append(row)
    return out, old - new


# --------------------------------------------------------------------------- #
# what was stored
# --------------------------------------------------------------------------- #
def _habits(data: Any) -> Dict[str, deauth.Habit]:
    out: Dict[str, deauth.Habit] = {}
    for bssid, h in data.items() if isinstance(data, dict) else ():
        if len(out) >= HABITS_MAX or protocol.address(bssid) != bssid or not isinstance(h, dict):
            continue
        gaps = h.get("gaps") if isinstance(h.get("gaps"), dict) else {}
        out[bssid] = deauth.Habit(protocol.whole(h.get("fits"), 0, 1000) or 0, {
            int(hour): dB for hour, value in list(gaps.items())[:5] if hour.isascii()
            and hour.isdigit() and (dB := protocol.whole(value, -100, 100)) is not None})
    return out


def _plain(habits: Dict[str, deauth.Habit]) -> Dict[str, dict]:
    return {b: {"fits": h.fits, "gaps": {str(k): v for k, v in h.gaps.items()}}
            for b, h in habits.items()}


def _verdicts(data: Any, offset: float) -> Dict[str, deauth.Verdict]:
    """What Kismet's recording showed, as the record of a scan keeps it (times of day)."""
    out: Dict[str, deauth.Verdict] = {}
    for bssid, r in list(data.items())[:64] if isinstance(data, dict) else ():
        if protocol.address(bssid) != bssid or not isinstance(r, dict):
            continue
        first, last, signs = number(r.get("first")), number(r.get("last")), r.get("signs")
        if first is None or last is None or first > last or r.get("verdict") not in (
                deauth.OWN, deauth.FORGED, deauth.UNCLEAR):
            continue
        out[bssid] = deauth.Verdict(
            bssid, r["verdict"], **{k: protocol.whole(r.get(k), 0, 10 ** 7) or 0 for k in (
                "frames", "compared", "fitting", "broadcast", "odd")},
            weaker=protocol.whole(r.get("weaker"), -200, 200),
            **{k: None if (at := number(r.get(k))) is None else at - offset
               for k in ("odd_first", "odd_last")},
            signs=[s for s in deauth.SIGNS if isinstance(signs, list) and s in signs],
            one_row=r["one_row"] if isinstance(r.get("one_row"), bool) else None,
            first=first - offset, last=last - offset)
    return out
