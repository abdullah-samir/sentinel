# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: does something stop the Wi-Fi around the box?

Every ten seconds one look: is Wi-Fi heard as usual here? Only when it is not, the two small
radios are asked for strong energy, and the box's own connection is read once a second: while
that works, nothing is disturbed, whatever the board says.

What is usual belongs to a *place*: the own router and the board's channel. It is learned from
calm looks only, so a disturbance, a scan or a walk with the box never becomes usual.

This file decides when a look may count, and what becomes of it. The rest: ``jam_ear.py`` (what
is heard), ``jam_band.py`` (the small radios), ``jam_rules.py`` (the rules), ``jam_spells.py``
(the disturbances), ``jam_book.py`` (the file), ``jam_signs.py`` and ``jam_words.py`` (what is
shown).
"""
from __future__ import annotations

from collections import deque
from typing import Deque, List, Optional, Tuple

from core.radio import jam_far_words as far_words
from core.radio import jam_book, jam_rules as rules, jam_signs, jam_words as W
from core.radio.jam_band import BandEye
from core.radio.jam_ear import Ear
from core.radio.jam_far import FarJam
from core.radio.jam_spells import KEEP, PROVEN, Spells
from core.radio.parts import Answer, Part, part

NEED_H = 6                                 # hours of calm listening before an alarm may come
AFTER_START, AFTER_SCAN = 120.0, 60.0      # seconds in which nothing is judged / is raised
CALM_EVERY, CALM_FIRST = 900.0, 20.0       # between two looks at the band in calm times
SHOW = 60.0                                # the numbers on the screen are renewed this often
CHECK = 15.0                               # "Look now" ends after this at the latest
OVER_DAY = 86400.0                         # so long the headline tells of the last alarm
GOOD = (rules.OF - 1) * rules.STEP         # when a disturbance is called over, it was this long
ELSEWHERE = 1800.0                         # no own access point for so long: this is another place
TOLD = 300.0                               # so long the answer to "Look now" stays
MEASURED = ("", "carried", "channel")      # here "Look now" works; the last two are not judged


@part
class JamPart(Part):
    key, title, order = "jam", "Jamming alarm", 80
    ears = ("2.4", "5")                        # what the stick for 5 GHz says goes to self.far

    def __init__(self, box) -> None:
        super().__init__(box)
        self.ear, self.band = Ear(box), BandEye(box)
        self.held = "start"                    # why nothing is judged now; "" when it is
        self.scan, self._scan_until = False, 0.0       # one runs, or did a minute before
        # The place, and what is usual there
        self.book = jam_book.empty()
        self.spells = Spells(box, self.book["spells"], 0.0)
        self.channel = 0                       # the board's
        self.place, self.learned = jam_book.place(), 0.0       # hours of calm listening here
        self.row: List[Tuple[Optional[float], Optional[float]]] = []    # the row in progress
        self.peak = [0.0, 0.0, 0.0]
        # The judgement
        self.look, self.usual, self.watch = rules.Look(), rules.Usual(), rules.Watch()
        self._renew = True                     # what is usual has to be worked out again
        self._heard: Deque[Tuple[Optional[str], bool]] = deque(maxlen=rules.OF)
        self._close = False                    # something is odd: look closely
        self._looks: Deque[float] = deque(maxlen=48)       # at the band, on suspicion
        self._checking: Optional[float] = None     # somebody asked; it ends at this time
        self._due = self._link_due = self._signs_due = self._next_calm = self._saved = 0.0
        self._quiet: Optional[float] = None    # epoch: since when nothing was noticed, though
        #                                        an alarm was possible all the time
        self._told: Optional[Tuple[float, str]] = None     # steady; what "Look now" has found
        self._used = False                     # the small radios are; in a scan: were before it
        self._listening = box.mono()           # steady: since when the board is heard
        self._linked: Optional[float] = None   # steady: when the box was connected last
        self.at: Optional[float] = None        # epoch of the last look
        self.signs: List[dict] = []
        self.far = FarJam(box)                 # 5 GHz: it learns and judges apart from this

    def start(self) -> None:
        self.far.start()
        self.book = jam_book.clean(self.box.load(jam_book.NAME, {}))
        self.spells = Spells(self.box, self.book["spells"], self.book["at"])

    def frame(self, f: dict, at: float) -> None:
        if self.box.ear == "5":
            self.far.frame(f)
        elif f.get("t") == "scan_result":
            self.band.frame(f, self.box.mono())
        else:
            self.ear.frame(f, self.box.mono())

    # ----------------------------------------------------------------------- #
    # four times a second
    # ----------------------------------------------------------------------- #
    def tick(self, now: float) -> None:
        mono = self.box.mono()
        if self.box.home().link:
            self._linked, self.ear.met = mono, True
        if self.box.scanning():
            self._scan_until = mono + AFTER_SCAN
        self.scan = mono < self._scan_until
        if not self.scan:
            self._used = self.box.board.resting is False
        before, self.held = self.held, self._why_not(mono)
        if self.held and self.held != before:
            self._begin_anew(mono)
        elif not self.held:
            self._settle(mono)
            if self._close and mono >= self._link_due:
                self._link_due = mono + 1.0
                self.box.look_at_link(self.ear.link)
        self._look_at_band(mono)
        if mono >= self._due and self.held in MEASURED:
            self._due, self.at = mono + rules.STEP, now
            answered = self._checking is not None and not self.band.wanted
            self._measure(mono)
            if not self.held:
                self._judge(mono)
                self._quiet = (self._quiet or now) if self._plain(now) in W.QUIET else None
            if answered:
                self._end_check(mono, self.band.failures == 0)
            self._show(mono)
        if not self.scan and self.spells.tell_ends():
            self._save(mono)
        self.far.tick(now, self.scan)

    def _why_not(self, mono: float) -> str:
        """What keeps us from judging now, "" for nothing."""
        board, home = self.box.board, self.box.home()
        if not self.box.settings.jam:
            return "off"
        if self.missing():
            return "silent"
        if not home.ready or not board.channel or board.since is None \
                or mono - board.since < AFTER_START:
            return "start"
        if self.box.carried():
            return "carried"
        own = {p.low for p in home.points.values()} | {home.link and home.link.low}
        own.discard(None)                      # 5 GHz, or not known
        return "channel" if own and board.channel not in own else ""

    def _begin_anew(self, mono: float) -> None:
        """What was heard so far says nothing about what comes: something is in the way, or
        this is another place."""
        self.watch = rules.Watch()
        self.ear.begin_anew()
        self._heard.clear()
        self._close, self._signs_due, self._quiet = False, 0.0, None
        if self.held not in MEASURED:
            self.signs, self._checking, self._told = [], None, None
            self.band.forget()
            self.ear.met, self._listening = False, mono
        if self._checking is None:
            self.band.drop()
        if self.spells.open:
            self.spells.end(cut=True)
            self._save(mono)

    def _settle(self, mono: float) -> None:
        """Where are we? In a disturbance the connection is lost, and another access point
        could pass for the own one, so that question waits until nothing is odd. And of two
        own ones on this channel the first is kept, until the box is connected to the other.
        But when none was ever met, the box was switched on somewhere else."""
        channel, home = self.box.board.channel, self.box.home()
        away = not self.ear.met and mono - self._listening >= ELSEWHERE
        point, mine = None if away else home.main(channel), home.points.get(self.ear.own)
        if channel == self.channel and (
                (point.bssid if point else "") == self.ear.own
                or not away and (
                    self.watch.suspicious or self.spells.open
                    or mine and mine.channel == channel and not (point and point.linked))):
            return
        self._keep_row(rules.HALF)
        self._begin_anew(mono)
        self.band.forget()
        self.ear.move(point.bssid if point else "")
        self.channel = channel
        self.place = self.book["places"].get(self._here) or jam_book.place()
        self._count_hours()
        self._next_calm = 0.0

    @property
    def _here(self) -> str:
        return f"{self.ear.own or '-'}/{self.channel}"

    def _look_at_band(self, mono: float) -> None:
        if self.scan or self._used:            # somebody else needs the radios
            self.band.drop()
            self._checking = self._told = None
            return
        # In an alarm as well, or nobody would notice that the strong signals are gone.
        if not self.held and (not self._close or self.watch.now in PROVEN) \
                and mono >= self._next_calm and self.band.energy is None:
            self.band.want(mono)
        if self.band.turn(mono, self.box.board.channel) and self.band.failures:
            # One bad answer can be chance. After the second, do not insist.
            self._next_calm = mono + (CALM_FIRST if self.band.failures == 1 else CALM_EVERY)
        if self._checking is not None and mono >= self._checking:
            self.band.drop()
            self._end_check(mono, False)

    def _end_check(self, mono: float, good: bool) -> None:
        """Whoever has asked gets an answer, whatever came of it."""
        self._checking, self._signs_due = None, 0.0
        found = W.STATES["few"][3] if self.band.fault == "few" else W.NO_ANSWER
        if good:
            found = next(f"{s['text']} {s['usual']}" for s in self._signs(mono)
                         if s["key"] == "strong").strip()
        now = self.box.now()
        self._told = mono, W.LOOKED.format(at=W.clock(now, now), found=found)

    # ----------------------------------------------------------------------- #
    # one look
    # ----------------------------------------------------------------------- #
    def _measure(self, mono: float) -> None:
        """What was heard in the last seconds, and what is usual here."""
        if self._renew or len(self.row) % rules.FIRST == 0:        # half a millisecond
            row, self._renew = rules.row_of(self.row), False
            self.usual = rules.usual([*self.place["rows"], *([row] if row else [])],
                                     [rules.Energy(*c) for c in self.place["calm"]])
        energy = self.band.take()
        self.look = self.ear.look(mono, self.usual, None if self.scan else energy,
                                  calm=not self._close and not self.held)

    def _judge(self, mono: float) -> None:
        look, u, close = self.look, self.usual, self._close
        heard = rules.hearing(look, u)
        what = self.watch.turn(mono, rules.judge(look, u), look.energy is not None)
        hardly = (look.frames or 0) < rules.FEW_FRAMES
        # By the frames alone, a house that everybody has left looks lost as well.
        self._heard.append((
            "deaf" if heard == "lost" and (hardly or look.own is not None) else heard,
            (u.own or 0) >= rules.OWN_LEAST and (look.own or 0) >= rules.WORSE * u.own))
        self._close = self.watch.suspicious or heard in ("lost", "router", "worse")
        if look.energy and not close and not self._close and mono >= self._next_calm:
            calm = self.place["calm"] = [*self.place["calm"], [
                round(look.energy.share, 3), look.energy.steady]][-jam_book.CALM:]
            self._next_calm = mono + (CALM_EVERY if len(calm) == jam_book.CALM else CALM_FIRST)
            self._renew = True
        elif look.energy and self.watch.now in PROVEN:
            self._next_calm = mono + CALM_EVERY
        if self.learned >= NEED_H:
            self._note(what, mono)
            # Only when all is silent can strong signals change the verdict.
            if heard == "lost" and not self.scan and not self.band.wanted \
                    and self.watch.now not in PROVEN and rules.may_look(self._looks, mono):
                self._looks.append(mono)
                self.band.want(mono)
        if not (heard == "lost" and hardly):   # a deaf board never becomes usual
            self._learn(mono)

    def _note(self, what: str, mono: float) -> None:
        """Write down what has begun, changed or ended."""
        if what == "ends":                     # with the first of the good looks
            self.spells.end(ago=GOOD)
            self._quiet = self.box.now() - GOOD
            self._next_calm = mono             # the last look was made in the disturbance
        elif what:
            signs = [{k: s[k] for k in ("key", "text", "usual")}
                     for s in self._signs(mono) if s["bad"]]
            if what == "begins":
                self.spells.begin(self.watch.now, mono - self.watch.since, self.scan, signs)
            else:
                self.spells.change(self.watch.now, signs)
        tell = self.spells.untold and not self.scan
        if tell:
            self.spells.tell(self._signs(mono), self.look.link)
        if what or tell or self.spells.open and mono - self._saved >= KEEP:
            self._save(mono)

    def _learn(self, mono: float) -> None:
        """Is this look an example of what is usual here?"""
        look = self.look
        if self.scan or self.watch.suspicious or len(self.watch.last) < rules.OF \
                or self.box.view_of("motion").get("pinging"):
            return
        self.row.append((look.frames, look.own))
        share, each, _among = look.reserved or (0.0, 0.0, 0.0)
        now = (look.energy.share if look.energy else 0.0, share, each)
        self.peak = [max(pair) for pair in zip(self.peak, now)]
        if len(self.row) >= rules.HOUR:
            before = self.learned
            self._keep_row(rules.HOUR)
            if before < NEED_H <= self.learned:
                self.watch = rules.Watch()
            self._save(mono)

    def _keep_row(self, least: int) -> None:
        """Put the row in progress to the others if it is long enough, and begin a new one."""
        row = rules.row_of(self.row) if len(self.row) >= least else None
        if row:
            self.place["rows"].append({**row, "peak": [round(p, 3) for p in self.peak]})
            self.book["places"][self._here] = self.place
            self._count_hours()
        self.row, self.peak, self._renew = [], [0.0, 0.0, 0.0], True

    def _count_hours(self) -> None:
        self.learned = sum(r["n"] for r in self.place["rows"]) / rules.HOUR

    def _save(self, mono: float) -> None:
        self._saved, self.book["at"] = mono, round(self.box.now(), 1)
        self.place["at"] = self.book["at"]
        self.box.store(jam_book.NAME, jam_book.trim(self.book, self._here))

    # ----------------------------------------------------------------------- #
    # what is shown
    # ----------------------------------------------------------------------- #
    def _signs(self, mono: float) -> List[dict]:
        seen = self.band.seen
        fresh = seen and not self.scan and mono - seen[0] < 2 * CALM_EVERY
        return jam_signs.make(self.look, self.usual, seen[1] if fresh else None,
                              self.box.board.channel, not self.held and self.learned >= NEED_H)

    def _show(self, mono: float) -> None:
        """New numbers once a minute, but at once when they mean something else."""
        def meaning(signs: List[dict]) -> list:
            return [(s["key"], s["word"], s["bad"]) for s in signs]
        signs = self._signs(mono)
        if mono >= self._signs_due or meaning(signs) != meaning(self.signs):
            self.signs, self._signs_due = signs, mono + SHOW

    def view(self, now: float) -> dict:
        home, channel = self.box.home(), self.box.board.channel
        missing = self.missing() if self.box.settings.jam else None
        judged = not missing and not self.held and self.learned >= NEED_H
        spell = self.spells.open if judged else None
        name = self._name(now)
        verdict = spell["verdict"] if spell else \
            "clear" if judged and name in (*W.QUIET, "partly") else None
        told = self._told if self._told and self.box.mono() - self._told[0] < TOLD else None
        point = home.main(channel) or next((p for p in home.points.values() if p.low), None)
        own = home.link and home.link.low or point and point.low
        signs, far = self.signs if self.held in MEASURED else [], self.far.view(now)
        head = missing or self._head(name, now, own)
        if far and far["verdict"] and not spell and head["level"] in ("none", "good", "note"):
            head = {**head, **{k: far[k] for k in ("state", "level", "why")},
                    "headline": far_words.ALONE.format(headline=far["headline"])}
            far = {**far, "headed": True}            # its own headline would only say it again
        return {
            "far": far, "verdict": verdict, "since": spell["from"] if spell else None,
            "channel": channel, "own_channel": own, "can_look": not self._refusal(),
            "checking": self._checking is not None, "looked_at": self.band.looked_at,
            "learned_h": int(self.learned), "need_h": NEED_H, "signs": signs,
            "summary": W.summary([s["word"] for s in signs]),
            "not_measured": self._not_measured() if not missing and not self.held else "",
            "todo": self._todo(name, verdict) if spell else [],
            "looked": told[1] if told else "", "quiet_since": self._quiet,
            "hindered": missing["why"] if missing else self._hindered(now, own),
            "last_alarm": None if spell else self._last_alarm(now),
            **head}

    def _todo(self, name: str, verdict: str) -> List[str]:
        if verdict == "unclear" and name != "again":
            seen = self.band.seen
            if not seen or seen[0] < (self.watch.since or 0) or rules.blind(self.usual):
                return list(W.UNMEASURED)
        return list(W.TODO[name if name in W.TODO else verdict])

    def _hindered(self, now: float, own: Optional[int]) -> str:
        """For the report: why "nothing noticed" would say too much, also during a scan."""
        name = self._plain(now)
        if name in (*W.QUIET, "learning", "new_place") or self.spells.open:
            return ""
        why = self._head(name, now, own)["why"]
        return why if name == "partly" else W.NO_ALARM.format(why=why)

    def _head(self, name: str, now: float, own: Optional[int]) -> dict:
        """State, level, headline and the sentence below it."""
        state, level, headline, why = W.STATES[name]
        if name == "nothing" and 2 * sum(near for _, near in self._heard) > len(self._heard):
            level = "good"                     # and the own router is heard as well as ever
        s = self.spells.open or self.spells.last()
        quiet = self._quiet or now
        words = {"ch": self.box.board.channel, "own": own, "n": int(self.learned),
                 "need": NEED_H, "h": W.quiet_for(now - quiet), "quiet": W.clock(quiet, now),
                 "seen": W.clock(self.band.looked_at or now, now),
                 "look": W.look(self.band.looked_at, now)}
        if s:
            words.update(at=W.clock(s["from"], now), day=W.clock(s["from"], now, "today"),
                         cause=W.CAUSE.get(s["verdict"], ""),
                         took=W.took((s["to"] or now) - s["from"], bool(s["pauses"])),
                         what=W.STATES[s["verdict"]][2])
        return {"state": state, "level": level, "headline": headline.format(**words),
                "why": why.format(**words), "at": self.at or now}

    def _name(self, now: float) -> str:
        """Which of ``W.STATES`` is shown."""
        if self.scan and self.held not in ("off", "start", "silent"):
            return "scan_alarm" if self.spells.open else \
                "scan" if self.box.scanning() else "after_scan"
        return self._plain(now)

    def _plain(self, now: float) -> str:
        """... if no scan ran: the first that fits."""
        if self.held:
            return "start" if self.held == "silent" else self.held
        if self.spells.open:
            return self._lasting(self.spells.open["verdict"])
        if self.learned < NEED_H:
            others = (p for k, p in self.book["places"].items() if k != self._here)
            return "new_place" if any(p["rows"] for p in others) else "learning"
        if not self.box.config.esp_active_sweep:
            return "no_sweeps"
        if self._used:
            return "used"
        if self.band.fault:
            return self.band.fault
        if rules.blind(self.usual):
            return "blind"
        heard = [h for h, _ in self._heard]
        if heard.count("deaf") >= rules.NEED and self.look.link:
            return "deaf"
        if heard.count("router") >= rules.NEED and self.look.link:
            return "faint"
        if heard.count("worse") >= rules.NEED:
            return "partly"
        if len(self.watch.last) < rules.NEED:  # a disturbance could not have shown yet
            return "start"
        s = self.spells.last()
        if s and s is self.spells.rows[-1] and now - s["to"] < OVER_DAY:
            return "over_cut" if s["cut"] else "over"      # nothing was noticed since
        if not self.box.home().link and self._linked is not None \
                and self.box.mono() - self._linked < 3600:
            return "only_box" if self._heard and self._heard[-1][1] else "lost_link"
        return "nothing"

    def _lasting(self, verdict: str) -> str:
        """A disturbance is over only after a good minute. Until then: what changed in it?"""
        if [*self.watch.last][-2:] == ["clear", "clear"]:
            return "again"
        seen = self.band.seen
        if verdict == "strong" and seen and not rules.strong(seen[1], self.usual):
            return "strong_gone"
        return "not_here" if verdict == "router_off" and not self.ear.met else verdict

    def _not_measured(self) -> str:
        """Which signs are missing, and why, in one sentence."""
        board = self.box.board
        if board.fault or board.other_version:
            return self.missing(addition=True)["why"]
        if board.addition is None:
            return W.NO_ADDITION
        if not board.addition.on:
            return W.ADDITION_OFF
        far = self.ear.own and self.learned >= NEED_H and (self.usual.own or 0) < rules.OWN_LEAST
        return W.TOO_FAR if far else ""

    def _last_alarm(self, now: float) -> Optional[dict]:
        s = self.spells.last()
        if s is None:
            return None
        text = (W.LAST_CUT if s["cut"] else W.LAST).format(
            at=W.clock(s["from"], now, "Today"), cause=W.CAUSE[s["verdict"]],
            took=W.took(s["to"] - s["from"], bool(s["pauses"])))
        return {"from": s["from"], "to": s["to"], "verdict": s["verdict"], "text": text}

    # ----------------------------------------------------------------------- #
    # what is asked, and the rest
    # ----------------------------------------------------------------------- #
    def _refusal(self) -> str:
        """Why nobody can look now, "" when it is possible."""
        missing = self.missing()
        if not self.box.settings.jam:
            return W.ANSWERS["off"]
        if missing:
            return missing["why"]
        if self.box.scanning():
            return W.ANSWERS["scan"]
        if self.scan:
            return W.STATES["after_scan"][3]
        if self.held == "start":
            return W.STATES["start"][3]
        if not self.box.config.esp_active_sweep:
            return W.ANSWERS["no_sweeps"]
        return W.ANSWERS["used"] if self.box.board.resting is False else ""

    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb != "check":
            return super().act(verb, args, by)
        if self._checking is not None:
            return Answer(True, W.ANSWERS["already"])
        why = self._refusal()
        if why:
            return Answer(False, why)
        self._checking, self._told = self.box.mono() + CHECK, None
        self.band.want(self.box.mono())
        return Answer(True, W.ANSWERS["ok"])

    def clock_moved(self, seconds: float) -> None:
        self.far.clock_moved(seconds)
        if self.band.looked_at is not None:
            self.band.looked_at += seconds
        if self._quiet is not None:
            self._quiet += seconds
        self._told = None                      # it has a time of day in it
        if self.spells.clock_moved(seconds):
            self._save(self.box.mono())

    def calm(self) -> None:
        self.held = "start"                    # until the next tick finds out
        self._begin_anew(self.box.mono())

    def stop(self) -> None:
        self.far.stop()
        self._keep_row(rules.HALF)
        self._save(self.box.mono())
