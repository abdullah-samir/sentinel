# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm on 5 GHz: is the own Wi-Fi there still heard by the stick that listens there?

The same rules as on 2.4 GHz (``jam_rules``), with one thing less: no radio here can measure strong
signals on 5 GHz. So a silence is told, and also that its cause is not known; it is never called a
disturbance by strong signals, and it is no alarm that sends a message. Air that somebody keeps
reserved can be read, also here.

Three things look like jamming on 5 GHz and are none, so they are asked first:

* The stick is away for a while: a scan has it, the live picture, or it looks for the router on
  all channels, which it does after 15 seconds of silence (``far_ear``). Then nothing is judged.
* The router has moved. It says so, or the stick finds it elsewhere; there it learns anew.
* On channels that are shared with radar a router has to be silent when it hears one, for a minute
  or more. There a silence counts only after :data:`RADAR_S`.

It learns by itself what is usual, apart from 2.4 GHz and in a file of its own. Nothing is told
before six hours of that and before the stick has listened for a day in all.
"""
from __future__ import annotations

from collections import deque
from typing import Deque, Dict, List, Optional, Tuple

from core import bands
from core.radio import beacons, jam_book, jam_far_words as F, jam_rules as rules, jam_signs, \
    jam_words as W, protocol
from core.radio.jam_ear import Ear
from core.radio.jam_spells import KEEP, Spells

NAME = "jam-five"                          # of the file, see jam_book
NEED_H = 6                                 # hours of calm listening
SETTLE = 15.0                              # after the stick came to a channel
RADAR_S = 150.0                            # so long a router may be silent because of a radar
OLD = 12.0                                 # seconds: the lines of the stick come every five
LONG_AWAY = 900.0                          # after that, what was wrong before says nothing
GOOD = (rules.OF - 1) * rules.STEP
SHOW = 60.0


class FarSide(Ear):
    """What the stick has told in the last seconds. It has no heartbeat of its own: how many
    frames there are stands in the line that also says how much is reserved."""
    heard_here = False                     # was the own router heard on this channel at all?

    def frame(self, f: dict, mono: float) -> None:
        said = self.box.said
        if isinstance(said, protocol.Count):
            frames = said.mgmt + said.data + said.ctrl
            self._rates.append((mono, 1000 * frames / max(1, said.ms)))
        if isinstance(said, protocol.Beacons) and any(
                p.heard and p.bssid == self.own for p in said.points):
            self.heard_here = True
        super().frame(f, mono)

    def move(self, own: str) -> None:
        super().move(own)
        self.heard_here = False
        self._tally = -1e9, {}, False
        self._meter.forget()

    def _own_share(self, tally: Dict[str, beacons.Tally], full: bool) -> Optional[float]:
        """The stick begins its list anew whenever it comes back to the channel. So a router
        that is not in it is silent, if it was ever heard here."""
        mine = tally.get(self.own)
        if mine:
            return None if mine.double else mine.share
        return 0.0 if self.heard_here and not full else None


class FarJam:
    def __init__(self, box) -> None:
        self.box, self.ear = box, FarSide(box)
        self.held = "begins"                   # why nothing is judged now; "" when it is
        self.channel = 0
        self.book = jam_book.empty()
        self.place, self.learned = jam_book.place(), 0.0
        self.spells = Spells(box, self.book["spells"], 0.0)
        self.row: List[Tuple[Optional[float], Optional[float]]] = []
        self.look, self.usual, self.watch = rules.Look(), rules.Usual(), rules.Watch()
        self._heard: Deque[Optional[str]] = deque(maxlen=rules.OF)
        self._line = -1e9                      # steady: the last line of the stick
        self._stretch, self._settled = -1, 0.0
        self._bad: Optional[float] = None      # steady: since when something is wrong
        self._due = self._link_due = self._saved = self._signs_due = 0.0
        self._quiet: Optional[float] = None    # epoch: nothing was noticed since then
        self._signs: List[dict] = []
        self._ear = None                       # as box.ears() told it at the last tick

    def start(self) -> None:
        self.book = jam_book.clean(self.box.load(NAME, {}))
        self.spells = Spells(self.box, self.book["spells"], self.book["at"])

    def frame(self, f: dict) -> None:
        self._line = self.box.mono()
        self.ear.frame(f, self._line)

    # --- four times a second ---------------------------------------------------------
    def tick(self, now: float, scan: bool) -> None:
        mono, ear = self.box.mono(), self.box.ears()["5"]
        self._ear, self.held = ear, self._why_not(ear, mono, scan)
        if self.held in ("off", "none", "carried", "guess"):   # not only for a moment
            self._begin_anew(cut=True)
        if self.held or not ear.channel:
            return
        if ear.stretch != self._stretch:       # it came to this channel, or back to it
            self._stretch, self._settled = ear.stretch, mono + SETTLE
            if mono - self._due > LONG_AWAY:
                self._begin_anew(cut=True)
            self._settle(ear.channel)
        if self._bad is not None and mono >= self._link_due and self._linked_here():
            self._link_due = mono + 1.0
            self.box.look_at_link(self.ear.link)
        if mono >= self._due and mono >= self._settled:
            self._due = mono + rules.STEP
            self._judge(mono, now)

    def _why_not(self, ear, mono: float, scan: bool) -> str:
        if not self.box.settings.jam:
            return "off"
        if ear.state in ("", "none", "off", "nowhere", "error"):
            return "none"
        if not ear.on or mono - self._line > OLD:
            return "away"
        if scan or self.box.scanning():
            return "scan"
        return "carried" if self.box.carried() else "guess" if ear.guess else ""

    def _linked_here(self) -> bool:
        link = self.box.home().link
        return link is not None and link.channel == self.channel

    def _begin_anew(self, cut: bool = False) -> None:
        self.watch, self._bad, self._quiet = rules.Watch(), None, None
        self._heard.clear()
        self.ear.begin_anew()
        if self.spells.open:
            self.spells.end(cut=cut)
            self._save(self.box.mono())

    def _settle(self, channel: int) -> None:
        """Is this the place where it was before? The own router can also be another one now."""
        points = [p for p in self.box.home().points_on("5") if p.channel == channel]
        own = points[0].bssid if points else ""
        if channel == self.channel and (own == self.ear.own or self._bad is not None):
            return
        self._keep_row(rules.HALF)
        self._begin_anew()                     # it was found again: what was wrong is over
        self.ear.move(own)
        self.channel = channel
        self.place = self.book["places"].get(self._here) or jam_book.place()
        self._count_hours()

    @property
    def _here(self) -> str:
        return f"{self.ear.own or '-'}/{self.channel}"

    # --- one look -----------------------------------------------------------------------
    def _judge(self, mono: float, now: float) -> None:
        if len(self.row) % rules.FIRST == 0:
            row = rules.row_of(self.row)
            self.usual = rules.usual([*self.place["rows"], *([row] if row else [])], [])
        look = self.look = self.ear.look(mono, self.usual, None, calm=self._bad is None)
        if self.ear.own and look.own is None and not self.ear.heard_here:
            return                             # the first round of calls is not here yet
        heard, verdict = rules.hearing(look, self.usual), rules.judge(look, self.usual)
        self._heard.append(heard)
        if verdict == "clear" and heard in ("fine", None):
            self._bad = self._bad if self.watch.suspicious else None
        elif self._bad is None:
            self._bad = mono - rules.STEP
        if verdict != "clear" and bands.radar(self.channel) and mono - self._bad < RADAR_S:
            verdict = "clear"                  # it may have heard a radar, and has to wait
        what = self.watch.turn(mono, verdict)
        if self.judging:
            self._note(what, mono)
            quiet = self.watch.now == "clear" and heard in ("fine", None)
            self._quiet = (self._quiet or now) if quiet else None
        if self._bad is None and not self.watch.suspicious \
                and len(self.watch.last) == rules.OF:
            self.row.append((look.frames, look.own))
            if len(self.row) >= rules.HOUR:
                self._keep_row(rules.HOUR)
                self._save(mono)
        self._show(mono)

    @property
    def judging(self) -> bool:
        """Has it learned enough to say that something is wrong?"""
        return self.learned >= NEED_H and self._ear is not None and self._ear.learned

    def _note(self, what: str, mono: float) -> None:
        if what == "ends":
            self.spells.end(ago=GOOD)
        elif what:
            signs = [{k: s[k] for k in ("key", "text", "usual")}
                     for s in self._make() if s["bad"]]
            if what == "begins":
                ago = mono - min(self._bad or mono, self.watch.since)
                self.spells.begin(self.watch.now, ago, False, signs)
            else:
                self.spells.change(self.watch.now, signs)
        elif self.watch.now != "clear" and self.spells.open is None:
            # it had begun before enough was learned: told now, as far as it is known
            self.spells.begin(self.watch.now, 0.0, False, [])
            what = "begins"
        if what or self.spells.open and mono - self._saved >= KEEP:
            self._save(mono)

    def _keep_row(self, least: int) -> None:
        row = rules.row_of(self.row) if len(self.row) >= least else None
        if row:
            self.place["rows"].append({**row, "peak": [0.0, 0.0, 0.0]})
            self.book["places"][self._here] = self.place
            self._count_hours()
        self.row = []

    def _count_hours(self) -> None:
        self.learned = sum(r["n"] for r in self.place["rows"]) / rules.HOUR

    def _save(self, mono: float) -> None:
        self._saved, self.book["at"] = mono, round(self.box.now(), 1)
        self.place["at"] = self.book["at"]
        self.box.store(NAME, jam_book.trim(self.book, self._here))

    # --- what is shown --------------------------------------------------------------------
    def _make(self) -> List[dict]:
        return jam_signs.make(self.look, self.usual, None, self.channel, self.judging)

    def _show(self, mono: float) -> None:
        """New numbers once a minute, but at once when they mean something else."""
        signs = self._make()
        if mono >= self._signs_due or [s["word"] for s in signs] != [
                s["word"] for s in self._signs]:
            self._signs, self._signs_due = signs, mono + SHOW

    def view(self, now: float) -> Optional[dict]:
        """None when the alarm is switched off, and on a box that never had an ear for 5 GHz: the
        page Radio says once, for all features, what is missing."""
        ear = self._ear
        if ear is None or self.held == "off" or ear.state in ("none", "off") and not (
                self.book["places"] or self.book["spells"]):
            return None
        name = self._name()
        spell = self.spells.open
        state, level, headline, why = F.STATES[name]
        words = {"ch": self.channel, "n": int(self.learned), "need": NEED_H, "ear": ear.said,
                 "h": W.quiet_for(now - (self._quiet or now)),
                 "at": W.clock(spell["from"], now) if spell else ""}
        last = self.spells.last() or next((s for s in reversed(self.spells.rows)
                                           if s["to"] is not None), None)
        signs = [] if name == "none" else self._signs
        return {"state": state, "level": level, "headline": headline.format(**words),
                "why": why.format(**words), "channel": self.channel or None,
                "verdict": spell["verdict"] if spell else None,
                "since": spell["from"] if spell else None,
                "learned_h": int(self.learned), "need_h": NEED_H, "signs": signs,
                "summary": W.summary([s["word"] for s in signs]),
                "todo": list(F.TODO.get(name, ())),
                "quiet_since": self._quiet,
                "last": "" if spell or last is None else F.LAST.format(
                    at=W.clock(last["from"], now, "Today"), what=F.WHAT[last["verdict"]],
                    took=W.took(last["to"] - last["from"], bool(last["pauses"])))}

    def _name(self) -> str:
        """Which of ``jam_far_words.STATES`` is shown."""
        if self.spells.open:
            if [*self.watch.last][-2:] == ["clear", "clear"]:
                return "again"
            return self.spells.open["verdict"]
        if self.held:
            return {"begins": "away"}.get(self.held, self.held)
        if self.learned < NEED_H:
            return "learning"
        if not self.judging:
            return "day"
        if len(self.watch.last) < rules.NEED:
            return "start"
        if [*self._heard].count("worse") >= rules.NEED:
            return "partly"
        return "nothing"

    # --- the rest ---------------------------------------------------------------------------
    def clock_moved(self, seconds: float) -> None:
        if self._quiet is not None:
            self._quiet += seconds
        if self.spells.clock_moved(seconds):
            self._save(self.box.mono())

    def stop(self) -> None:
        self._keep_row(rules.HALF)
        if self.book["places"] or self.book["spells"]:         # else there is nothing to keep
            self._save(self.box.mono())


__all__ = ["FarJam", "NAME", "NEED_H"]
