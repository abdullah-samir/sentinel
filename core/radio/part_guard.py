# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Radio guard: the board listens day and night, and this part says what that was worth.

How long did it really listen, and why was it deaf in the rest of the time? That works with
every firmware, from the heartbeats alone. With the radio addition on the board it also knows
who is on the own Wi-Fi, names them from the address book of the scans, and tells of a device
that nobody has met before, once.

It judges no attack (that is "Wi-Fi alarms"), stops nobody, sends nothing, and keeps no
record of who came and went. An address that a phone makes up is counted and never told.

The rules are in ``guard_rules.py``, the words in ``guard_words.py``, the file in
``guard_store.py``, the memory of who was heard in ``guard_list.py``; ``guard_run.py`` tells a
scan what happened since the one before.
"""
from __future__ import annotations

import os
from dataclasses import replace
from typing import Dict, List, NamedTuple, Optional, Tuple

from core import device_names
from core.device_kinds import KINDS, called, maker
from core.ears_words import LISTENED, NONE
from core.esp_link import last_recorded, link_dir
from core.oui import load_oui, mac_key, maker_lists, vendor_for
from core.radio import beacons, files, guard_store, guard_words as words, history, protocol, \
    settings
from core.radio.far_ear import Ear
from core.radio.guard_far import FarSide, missed
from core.radio.guard_list import NOW_S, Here
from core.radio.guard_rules import (BEAT_MAX, DEAF_S, GAP_S, GAPS_MAX, LEARN_S, MOVED_S, POINT_S,
                                    UNHEARD_S, Channel, Listening, Newcomers, Steady, channel,
                                    epoch, heard, join, previous_end)
from core.radio.known import Home, Known, private
from core.radio.parts import NO_BOARD, SILENT, Answer, Part, part
from core.radio.words import signal_word
from core.state import boot_id

DAY = 86400.0
ROSTER_S = 45.0                            # the lists come every 30 s
NOBODY_S = 900.0                           # so long nobody was heard before it is said
NEW_DAYS = 7                               # a new device without an answer stays so long
SAVE_S = 600.0                             # between two writes, if nothing has happened
QUIET_S = 3600.0                           # between two "the board fell silent"
LIST_S = 30.0                              # the list is put together again at least this often
SHOWN, NEW_FIRST = 64, 16                  # devices in the view, and how many new ones of them
GAPS_SHOWN = 64
NAME_MAX = 64                              # letters
_LISTENED = {True: LISTENED, False: NONE}  # in every record: core/ears_words.py
CLOCK_SET = "/run/systemd/timesync/synchronized"       # there once the time of day is right
OURS = ("own", "through")                  # not "beside": that is often the guest network

# How the view calls each state of guard_words, and its colour.
STATES: Dict[str, Tuple[str, str]] = {
    "off": ("off", "none"), "no_board": ("unavailable", "warn"),
    "not_connected": ("unavailable", "none"), "silent": ("unavailable", "warn"),
    "starting": ("waiting", "none"), "which": ("waiting", "note"),
    "nothing": ("unavailable", "warn"), "channel": ("unavailable", "warn"),
    "unheard": ("unavailable", "warn"), "basic": ("ok", "note"),
    "learning": ("learning", "note"), "crowd": ("ok", "note"), "new": ("ok", "note"),
    "nobody": ("ok", "note"), "nobody_yet": ("ok", "good"), "listening": ("ok", "good")}


class Listed(NamedTuple):
    """What the view says about devices. None: it cannot be said, which is not "nobody"."""
    devices: List[dict]
    now: Optional[int] = None
    hidden: Optional[int] = None
    others: Optional[int] = None


@part
class GuardPart(Part):
    key, title, order = "guard", "Radio guard", 10
    ears = ("2.4", "5")

    def start(self) -> None:
        now, mono = self.box.now(), self.box.mono()
        self._began, self._clock = mono, (now, mono)
        self._boot = boot_id()
        self._kept = guard_store.parse(self.box.load(guard_store.NAME))
        gaps = self._kept.gaps
        # A gap that went on when Sentinel ended belongs to the time before this start.
        self._open = gaps.pop() if gaps and gaps[-1]["to"] is None else None
        self._begun: Optional[float] = None            # steady: first listening ever, if now
        self._settled = self._kept.begun is None       # is the time before this start clear?
        self._asked = False                            # ... have the records been asked, ...
        self._ended: Optional[Tuple[Optional[float]]] = None       # ... and what did they say?
        self._saved: Optional[dict] = None
        self._save_due = 0.0 if self._settled else mono + SAVE_S
        self._listening = Listening(mono)
        self._first: Optional[float] = None            # the first line of the board, the last
        self._last: Optional[float] = None
        self._points: Dict[str, float] = {}            # own access point -> heard last
        self._could = mono                             # ... and since when one could be missed
        self._meter = beacons.Meter()
        self._verdict = Channel(None, None, "unknown")
        self._right = Steady(MOVED_S)
        self._right_at: Optional[Tuple[str, Optional[int]]] = None    # where it was right
        self._told_move = False
        self._told_silent = False
        self._silent_from: Optional[float] = None      # None: from before this start
        self._quiet = mono                             # silence counts from here at the earliest
        self._silence_due = 0.0
        self._newcomers = Newcomers(self._kept.met, self._kept.learned, self._kept.young)
        self._far, self._ear = FarSide(), Ear("5")     # the stick for 5 GHz
        self._here = Here()
        self._counted = 0.0                            # seconds that are learned already
        self._full_since: Optional[float] = None       # the addition has been on since then ...
        self._lists_since: Optional[float] = None      # ... and its first list came then
        self._names: Dict[str, str] = {}
        self._names_mark: Optional[int] = -1
        self._makers: Optional[List[dict]] = None      # lists of makers, None: not read yet
        self._makers_due = 0.0
        self._maker_of: Dict[str, str] = {}
        self._ties: Dict[str, str] = {}
        self._ties_home: Optional[Home] = None
        self._ties_of: Tuple = ()
        self._near: frozenset = frozenset()
        self._book: Optional[Known] = None
        self._in_book: frozenset = frozenset()
        self._believed: Optional[Tuple[object, bool]] = None
        self._listed: Listed = Listed([])
        self._listed_for: Optional[Tuple[str, ...]] = None
        self._listed_book: Optional[Known] = None
        self._list_due = 0.0                           # 0: put it together again
        self._rate: Tuple[float, Optional[int]] = (-1e9, None)
        self._next = 0.0

    # ----------------------------------------------------------------------- #
    # what the board says
    # ----------------------------------------------------------------------- #
    def frame(self, f: dict, at: float) -> None:
        mono, said = self.box.mono(), self.box.said
        if self.box.ear == "5":
            self._from_far(said, mono)
            return
        self._last = mono
        if self._first is None:
            self._first = mono
        if isinstance(said, protocol.Roster):
            self._roster(said, mono)
        elif isinstance(said, protocol.Beacons):
            self._beacons(said, mono)
        elif f.get("t") == "heartbeat":
            up, count = protocol.whole(f.get("uptime_ms")), protocol.whole(f.get("frames_seen"))
            if up is not None and count is not None:
                self._listening.heartbeat(up, count, mono, self._block(), self._own_heard())
                if self._listening.first is not None and self._begun_at() is None:
                    self._begun = self._listening.first
        elif f.get("t") == "detection":
            # Today's firmware names the own access points all day: at least they are heard.
            mac = protocol.address(f.get("mac"))
            if mac and self._tie(mac) in OURS:
                self._points[mac] = mono

    def _from_far(self, said: Optional[protocol.Line], mono: float) -> None:
        """The same from the stick for 5 GHz. How long it listened it writes down itself."""
        if isinstance(said, protocol.Roster):
            self._roster(said, mono)
        elif isinstance(said, protocol.Beacons):
            for p in said.points:
                if p.heard and self._tie(p.bssid) in OURS:
                    self._far.points[p.bssid] = mono

    def _block(self) -> str:
        """Why listening is worth nothing now."""
        return "off" if not self._on() else "channel" if self._verdict.right is False else \
            "unheard" if self._unheard() else ""

    def _unheard(self) -> bool:
        """No own access point is heard any more. Without the addition only one that was named
        before can be missed."""
        return self._verdict.why == "unheard" and (bool(self._points) or self._full())

    def _own_heard(self) -> float:
        """The latest moment in which the own network was there, as far as anybody knows."""
        return max([self._could, *self._points.values()])

    def _unlinked(self) -> bool:
        """Has somebody switched the bridge off, or lent the board? That is no fault."""
        board = self.box.board
        return not board.open and board.why not in ("", NO_BOARD)

    def _beacons(self, said: protocol.Beacons, mono: float) -> None:
        for p in said.points:
            if p.heard and self._tie(p.bssid) in OURS:
                self._points[p.bssid] = mono
        heard_now = self._meter.feed(said)
        main = self.box.home().main(self.box.board.channel)
        tally = heard_now.get(main.bssid) if main else None
        if tally and self._on():
            self.box.diary().note(self.box.now(), mode="full",
                                  own_beacons=[tally.heard, tally.sent])

    def _roster(self, said: protocol.Roster, mono: float) -> None:
        """Who is on the own Wi-Fi? Asked once for each list, when its last part is there."""
        if not self._on():
            return
        self._here.feed(said, mono)
        if said.part != said.of - 1:
            return
        far, book, home = self.box.ear == "5", self.box.known(), self.box.home()
        # Each list is held against what its own ear has heard: the other one has its own turn.
        seen = self.box.presence.ears[self.box.ear].seen
        points = self._far.points if far else self._points
        for bssid in home.points:
            if bssid in seen and seen[bssid].ap:
                points[bssid] = max(seen[bssid].last, points.get(bssid, -1e9))
        if far:
            listened = self._far.listed(mono)
        else:
            listened = self._listening.heard - self._counted
            self._counted = self._listening.heard
        if not (book.ready and home.ready) or (not far and self._verdict.right is False):
            return
        # Somebody who walks around with the box meets devices that do not belong here.
        learns = not self.box.carried() and self._makers is not None
        if learns:
            self._newcomers.listened([b for b in home.points if mono - points.get(
                b, -1e9) <= ROSTER_S], min(listened, POINT_S))
        told, now = [], round(self.box.now())
        self._read_names()
        for s in seen.values():
            if s.ap or mono - s.last > ROSTER_S or s.mac in home.own \
                    or self._tie(s.bssid) not in OURS or self._tie(s.mac):
                continue
            point = seen.get(s.bssid)
            known = self._is_known(s.mac)
            joined = self._here.joined(s, bool(point and point.open))
            if joined is False and not known:
                continue                               # it knocks, but nothing says it is in
            self._here.note(s, joined is True)
            if joined and s.mac in self._kept.new:
                self._kept.new[s.mac]["joined"] = True
            what = self._newcomers.look(
                s.mac, s.bssid, now, mono, joined=joined is not False,
                # One that has a name already is nobody new, such as an extra ear of the radar.
                in_book=known or s.mac.lower() in self._names,
                book=bool(book.devices), private=private(s.mac),
                keep=self._keeps, far=far) if learns else ""
            if what:
                told.append((what, s.mac, joined is True, (point and point.ssid) or s.ssid
                             or home.points[s.bssid].ssid))
        self._here.trim(mono, self._keeps)
        self._list_due = 0.0
        if not far:
            self._lists_since = self._lists_since or mono
            self.box.diary().note(self.box.now(), mode="full", stations=len(
                [m for m in self._here.now(mono) if self._here.rows[m].band == "2.4"]))
        if told:
            self._tell_new(told, mono)

    def _tell_new(self, told: List[tuple], mono: float) -> None:
        """First into the file, then into the history: a power cut between the two must not
        tell the same device twice."""
        new = self._kept.new
        for what, mac, joined, ssid in told:
            if what == "new":
                new[mac] = {"first": round(self.box.now()), "joined": joined, "ssid": ssid}
        while len(new) > guard_store.NEW_MAX:
            del new[next(iter(new))]
        self._save(mono)
        for what, mac, joined, _ssid in told:
            if what == "new":
                self.box.event("guard", "new_device", "note", *words.new_device(
                    called("unknown", self._maker(mac)), joined), mac=mac, joined=joined)
            else:
                self.box.event("guard", "new_crowd", "note", *words.CROWD)

    # ----------------------------------------------------------------------- #
    # what time brings
    # ----------------------------------------------------------------------- #
    def tick(self, now: float) -> None:
        mono, board = self.box.mono(), self.box.board
        self._listening.tick(mono, self._last, "silent" if board.open else "unlinked"
                             if self._unlinked() else "closed", self._block())
        if mono < self._next:
            return
        self._next = mono + 1.0
        if abs(now - mono - self._clock[0] + self._clock[1]) >= 1.0:
            self._clock = (now, mono)                  # so that shown times do not tremble
        if self._on():
            self._kept.off = None                      # also when the settings page did it
        full = self._full()
        self._full_since = (self._full_since or mono) if full else None
        if not full:
            self._lists_since = None
        if self._makers_due <= mono and self.box.job(
                "guard makers", lambda: [load_oui(p) for p in maker_lists(self.box.config)],
                self._have_makers):
            self._makers_due = mono + DAY
        self._look_at_channel(mono)
        self._tell_silence(mono)
        if not self._settled:
            self._settle(mono)
        if mono >= self._save_due and (self._begun_at() is not None or self._newcomers.learned):
            self._save(mono)

    def _have_makers(self, lists: Optional[List[dict]], _error: Optional[Exception]) -> None:
        """Reading them takes seconds, so it is done on a thread, and nobody is called new
        before: his maker is the best that can be said about him."""
        self._makers = lists or self._makers or []
        self._maker_of.clear()

    def _look_at_channel(self, mono: float) -> None:
        home, board = self.box.home(), self.box.board
        if not home.ready:
            return
        link, lis = home.link, self._listening
        if lis.why not in ("", "unheard") or (link and link.low == board.channel):
            self._could = mono
        seen = self.box.presence.seen
        self._verdict = v = channel(
            board.channel, link.low if link else None, link.bssid if link else "",
            self._points, mono, mono - self._own_heard(),
            {b: seen[b].channel for b in self._points if b in seen and seen[b].channel})
        before = self._right_at
        if v.why == "link" and link:
            self._right_at = (link.bssid, v.own)
        if not self._right.feed(v.right, mono) or not self._on() or self.box.carried():
            return
        if v.right is False and link and before and before[0] == link.bssid:
            # Only the same access point can have moved: else the box is somewhere else.
            self._told_move = True
            self.box.event("guard", "channel_moved", "warn", *words.moved(
                before[1], v.own, board.channel), channel=v.own, was=before[1])
        elif v.right and self._told_move:
            self._told_move = False
            self.box.event("guard", "channel_right", "note", *words.right_again(v.own),
                           channel=v.own)

    def _tell_silence(self, mono: float) -> None:
        board, on = self.box.board, self._on()
        if not self._settled and self._ended is None:
            return                                     # was it told before this start?
        if not on or self._unlinked():
            # Nobody wants to listen, or somebody has switched the bridge off or lent the board:
            # no fault, and what comes after it begins anew.
            self._quiet, self._told_silent = mono, self._told_silent and on
            return
        last = max(self._quiet, self._quiet if self._last is None else self._last)
        if self._told_silent:
            if board.talking:
                seconds = 0.0 if self._silent_from is None else last - self._silent_from
                self._told_silent, self._silent_from = False, None
                self.box.event("guard", "board_back", "note", *words.back(seconds),
                               seconds=round(seconds) or None)
            return
        # A cable that comes and goes is one message an hour, not a hundred.
        if mono - last >= GAP_S and mono >= self._silence_due and self._begun_at() is not None:
            self._told_silent, self._silent_from = True, last
            self._silence_due = mono + QUIET_S
            self.box.event("guard", "board_silent", "warn", *words.SILENT)

    # ----------------------------------------------------------------------- #
    # the time before this start, and the file
    # ----------------------------------------------------------------------- #
    def _settle(self, mono: float) -> None:
        """Once after a start: how long did nobody listen before it? The board's record knows
        when the last line came. A Pi has no clock of its own, so after a start of the machine
        nothing is worked out before the time of day has been set, however late."""
        ran, talks = mono - self._began, self._first is not None
        if not self._asked and (mono - self._first >= BEAT_MAX if talks else ran >= GAP_S):
            self._asked = self.box.job("guard record", lambda: self._look_back(talks),
                                       self._have_end)
        same = bool(self._boot) and self._kept.boot == self._boot
        if self._ended is not None and (same or os.path.exists(CLOCK_SET)):
            self._clear_up(mono)

    def _look_back(self, talks: bool) -> Tuple[Optional[float], bool]:
        """On a thread: when the board's last line before this start came, and whether the
        history still waits for its return."""
        config = self.box.config
        end = previous_end(link_dir(config) / "frames.jsonl") if talks else last_recorded(config)
        told = [e["kind"] for e in history.events(config, part="guard")
                if e["kind"] in ("board_silent", "board_back")]
        return end, told[-1:] == ["board_silent"]

    def _have_end(self, said: Optional[tuple], _error: Optional[Exception]) -> None:
        end, self._told_silent = said or (None, False)
        self._ended = (end,)

    def _clear_up(self, mono: float) -> None:
        """The time before this start becomes a gap, if it was one, and is settled."""
        kept, lis = self._kept, self._listening
        gap, self._open, self._settled = self._open, None, True
        ends = [t for t in (kept.alive, *(self._ended or ())) if t is not None]
        if gap is None and ends:
            other = kept.boot and self._boot and kept.boot != self._boot
            gap = {"from": max(ends), "why": "pi" if other else "engine"}
        # Up to the first proof of this process, or to its start, if the board was missing then:
        # that is a gap of its own with its own reason.
        first = lis.first if lis.first is not None else mono
        end = self._epoch(first if first - self._began < GAP_S else self._began)
        if gap is not None and end - gap["from"] >= GAP_S:
            kept.gaps = join([*kept.gaps, {**gap, "to": end}])
        kept.alive, self._save_due = None, 0.0
        kept.begun = min(kept.begun, self.box.now())   # the clock was ahead when it began

    def _save(self, mono: float, alive: Optional[float] = None) -> bool:
        """Write the file if it would say something else than before."""
        kept = replace(
            self._kept, boot=self._boot, begun=self._begun_at(),
            alive=alive if self._settled else self._kept.alive, met=self._newcomers.met,
            young=self._newcomers.young,
            learned={b: round(s) for b, s in self._newcomers.learned.items()},
            gaps=join([*([self._open] if self._open else ()), *self._gaps(mono)])
            [-GAPS_MAX:]).dump()
        self._save_due = mono + SAVE_S
        if kept != self._saved:
            if not self.box.store(guard_store.NAME, kept):
                return False
            self._saved = kept
        return True

    def stop(self) -> None:
        if not self._settled:                          # it ran for a moment only
            if self._ended is None:
                self._have_end(self._look_back(self._first is not None), None)
            self._clear_up(self.box.mono())
        if self._begun_at() is not None or self._kept.off or self._newcomers.learned:
            self._save(self.box.mono(), alive=round(self.box.now(), 1))

    # ----------------------------------------------------------------------- #
    # small questions
    # ----------------------------------------------------------------------- #
    def _on(self) -> bool:
        """What the owner wants. The engine reads the settings every two seconds; until then
        what was just saved here is right."""
        now = self.box.settings
        if self._believed and self._believed[0] is now:
            return self._believed[1]
        self._believed = None
        return now.guard

    def _full(self) -> bool:
        """Does the addition listen?"""
        said = self.box.board.addition
        return bool(self.box.board.talking and said and said.on and not said.trial
                    and self._on())

    def _epoch(self, moment: float) -> int:
        return round(epoch(moment, *self._clock))

    def _begun_at(self) -> Optional[float]:
        return self._kept.begun if self._begun is None else self._epoch(self._begun)

    def _gaps(self, mono: float) -> List[dict]:
        """All that is known, the oldest first."""
        mine = [{"from": self._epoch(g.start), "to": None if g.end is None else self._epoch(
            g.end), "why": g.why} for g in self._listening.listed(mono)]
        return join([*self._kept.gaps, *mine])

    # A list has 64 rows, and in a flood of invented addresses all of them are new ones. So the
    # next three keep an answer instead of asking the address book for each.
    def _is_known(self, mac: str) -> bool:
        """Does the address book have exactly this address?"""
        book = self.box.known()
        if book is not self._book:
            self._book, self._in_book = book, frozenset(d.mac for d in book.devices if d.mac)
        return mac in self._in_book

    def _keeps(self, mac: str) -> bool:
        """Must this one not make room for a stranger?"""
        return self._is_known(mac) or mac in self._kept.new or mac.lower() in self._names

    def _tie(self, mac: str) -> str:
        """``home().tie``, asked only for an address that can be near an own one."""
        home = self.box.home()
        if self._ties_home is not home:                # read again, but mostly still the same
            self._ties_home = home
            if self._ties_of != (home.points, home.not_mine):
                self._ties_of = (home.points, home.not_mine)
                self._ties.clear()
                self._near = frozenset(b[3:14] for b in home.points)
        if mac[3:14] not in self._near:                # the radios of one box differ in the
            return ""                                  # first and the last number only
        if mac not in self._ties:
            if len(self._ties) > 2000:
                self._ties.clear()
            self._ties[mac] = home.tie(mac)
        return self._ties[mac]

    def _maker(self, mac: str) -> str:
        """The short name of who made it, "" when nobody knows."""
        if private(mac):
            return ""
        if mac not in self._maker_of:
            if len(self._maker_of) > 1000:
                self._maker_of.clear()
            self._maker_of[mac] = maker(next(filter(None, (
                vendor_for(mac, db) for db in self._makers or ())), ""))
        return self._maker_of[mac]

    # ----------------------------------------------------------------------- #
    # a person asks
    # ----------------------------------------------------------------------- #
    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb in ("on", "off"):
            return self._switch(verb == "on", "panel" if by == "panel" else "dashboard")
        if verb == "know":
            return self._know(args.get("mac"), args.get("name") or "")
        if verb == "forget":
            return self._forget()
        return super().act(verb, args, by)

    def _switch(self, on: bool, by: str) -> Answer:
        kept, board, mono = self._kept, self.box.board, self.box.mono()
        before = kept.off
        if not on and self._on():
            kept.off = {"at": round(self.box.now()), "by": by}
        if on or self._save(mono):
            try:
                settings.save(self.box.config, guard=on)
            except OSError:
                pass
            else:
                self._believed = (self.box.settings, on)
                if not on:
                    return Answer(True, words.OFF)
                kept.off = None
                if board.fault:
                    self.box.try_again()
                self._save(mono)
                return Answer(True, words.ON if board.talking else words.ON_DEAF)
        kept.off = before
        return Answer(False, words.NOT_SAVED)

    def _know(self, mac: object, name: object) -> Answer:
        """"Do you know it?" Yes, and this is its name."""
        mac, new, config = mac_key(mac), self._kept.new, self.box.config
        if mac not in new:
            return Answer(False, words.NOT_THERE)
        clean = device_names.clean(name) if isinstance(name, str) else ""
        if name and (not clean or len(name.strip()) > device_names.MAX_LENGTH):
            return Answer(False, words.BAD_NAME)
        before = new.pop(mac)
        try:
            if clean:
                clean = device_names.save(config, mac, self._free_name(mac, clean))
            # A name that is stored is an answer by itself.
            saved = self._save(self.box.mono()) or bool(clean)
        except (OSError, ValueError):
            saved = False
        self._list_due = 0.0
        if not saved:
            new[mac] = before
            return Answer(False, words.NOT_SAVED)
        return Answer(True, words.named(clean) if clean else words.KNOWN)

    def _free_name(self, mac: str, name: str) -> str:
        """"Lamp", or "Lamp 2" when another device is called so already."""
        taken = {n.lower() for k, n in device_names.load(self.box.config).items()
                 if k != mac.lower()}
        taken |= {d.name.lower() for d in self.box.known().devices if d.mac != mac}
        free, n = name, 1
        while free.lower() in taken:
            n += 1
            free = f"{name[:device_names.MAX_LENGTH - len(str(n)) - 1].rstrip()} {n}"
        return free

    def _forget(self) -> Answer:
        before = self._newcomers, self._kept.new
        self._newcomers, self._kept.new, self._list_due = Newcomers(), {}, 0.0
        if self._save(self.box.mono()):
            return Answer(True, words.FORGOTTEN)
        self._newcomers, self._kept.new = before
        return Answer(False, words.NOT_SAVED)

    # ----------------------------------------------------------------------- #
    # what everybody sees
    # ----------------------------------------------------------------------- #
    def view(self, now: float) -> dict:
        mono, board, verdict = self.box.mono(), self.box.board, self._verdict
        gaps, home = self._gaps(mono), self.box.home()
        deaf = bool(gaps) and gaps[-1]["to"] is None
        self._ear = ear = self.box.ears()["5"]
        name, since, values = self._in_the_way(mono, gaps)
        # Does the ear for 5 GHz tell who is there? A scan may have the stick for some minutes.
        there = self._on() and self._far.listing(mono, NOW_S)
        # A box that never had a board is a guard all the same, with that ear alone.
        alone = there and name in ("no_board", "not_connected") and self._begun_at() is None
        counting = (("2.4",) if not name and not deaf and self._lists_since is not None else ()) \
            + (("5",) if there else ())
        listed = self._list(now, mono, counting)
        missing = words.ONLY_5.format(why=values["why"]) if alone else ""
        if not name or alone:
            name, values = self._how_it_goes(mono, listed, alone)
            since = None if name == "starting" else round(ear.since) if alone and ear.since \
                else self._since(gaps)
        state, level = STATES[name]
        said = words.state(name, **values)
        half = missing or self._half(mono, now) if level == "good" else ""
        if half:
            level, said["why"] = "note", half
        elif ear.on and state == "unavailable" and name != "off":
            said["why"] = f"{said['why']} {words.ALSO_5}"
        first = now - self.box.settings.keep_days * DAY
        return {
            "state": state, "level": "note" if level == "good" and deaf else level,
            **said,
            "at": self._epoch(self._began if self._last is None else self._last),
            "on": self._on(),
            "mode": "full" if (self._full() or alone) and name != "starting" else "basic",
            "since": since, "by": (self._kept.off or {}).get("by", "") if name == "off" else "",
            "channel": board.channel if board.open else None, "own_channel": verdict.own,
            "right_channel": verdict.right if board.open else None, "net": self._net(home),
            "heard_day": self._heard_day(gaps, now), "begun": self._window_from(),
            "gaps": [{**g, "words": words.gap(g["why"])} for g in reversed(gaps)
                     if g["to"] is None or g["to"] >= first][:GAPS_SHOWN],
            "learned_h": self._learned_hours(), "devices": listed.devices,
            "devices_now": listed.now, "hidden_now": listed.hidden, "new_now": len(self._kept.new),
            "crowd": self._newcomers.crowded(mono), "neighbours_now": listed.others,
            "more": listed.now is not None and self.box.presence.more > 0,
            "frames_s": self._frames_s(mono) if name == "basic" else None,
            "far": self._far.view(ear, self._newcomers.learned, now, mono),
            "bands": {"2.4": _LISTENED[board.talking and not deaf], "5": _LISTENED[ear.on]},
            "not_heard": words.not_heard(("2.4", "5") if ear.on and not alone else
                                         ("5",) if alone else ("2.4",)),
            "alarms_day": self._alarms()}

    def _in_the_way(self, mono: float, gaps: List[dict]) -> Tuple[str, Optional[int], dict]:
        """The first thing that keeps the guard from doing all it is for, since when, and the
        values for its words; "" when nothing does."""
        board, lis, verdict = self.box.board, self._listening, self._verdict
        quiet = self._epoch(self._last) if self._last is not None else \
            gaps[-1]["from"] if gaps and gaps[-1]["to"] is None else None
        if not self._on():
            return "off", (self._kept.off or {}).get("at"), {}
        if not board.open:
            why = board.why or NO_BOARD
            return "no_board" if why == NO_BOARD else "not_connected", quiet, {"why": why}
        spoke = max(t for t in (board.last, board.since, self._began) if t is not None)
        if mono - spoke > BEAT_MAX:
            return "silent", quiet, {"why": SILENT}
        nothing = lis.why == "nothing" and mono - lis.why_since >= DEAF_S
        wrong = self._right.value is False and verdict.right is False
        missing = self.missing(addition=True)
        if not (self.box.known().ready and self.box.home().ready and board.talking) \
                or ((lis.first is None or self._resuming(gaps)) and not nothing and not wrong) \
                or (missing and missing["state"] == "waiting"):
            return "starting", None, {}
        if not self.box.home().points:
            return "which", None, {}
        if nothing:
            return "nothing", self._epoch(lis.why_since), {}
        if wrong:
            return "channel", self._epoch(self._right.since), {"own": verdict.own,
                                                               "channel": board.channel}
        if self._unheard():
            last = self._epoch(max(self._points.values())) if self._points else None
            return "unheard", last, {"channel": board.channel}
        if not self._full():
            return "basic", self._since(gaps), {
                "why": words.SWITCHING if missing is None else missing["why"]
                if board.fault or board.other_version else words.NOT_INSTALLED}
        return "", None, {}

    def _resuming(self, gaps: List[dict]) -> bool:
        """What made it deaf is over, but no heartbeat has proven yet that it listens again."""
        why = self._listening.why
        return bool(gaps) and gaps[-1]["to"] is None and why not in ("nothing", self._block())

    def _how_it_goes(self, mono: float, listed: Listed, alone: bool = False
                     ) -> Tuple[str, dict]:
        """The state of a guard that has nothing in its way, and the values for its words.
        ``alone``: it has only the ear for 5 GHz."""
        hours = self._learned_hours()
        if hours is not None:
            return "learning", {"hours": hours}
        if not alone and self._lists_since is None \
                and mono - (self._full_since or mono) < ROSTER_S:
            return "starting", {}                      # the first list is on its way
        if self._newcomers.crowded(mono):
            return "crowd", {}
        listening = mono - (self._far.lists_since or mono) if alone else \
            min(mono - (self._full_since or mono), mono - (self._listening.since or mono))
        if not listed.now and listening >= NOBODY_S:
            return "nobody", {}                        # before a new one that left days ago
        if self._kept.new:
            return "new", {"new": words.many(len(self._kept.new), "new device")}
        if listed.now:
            return "listening", {"devices": words.many(listed.now, "device")}
        return "nobody_yet", {}

    def _half(self, mono: float, now: float) -> str:
        """What a guard that has nothing in its way still misses, "" for nothing."""
        home, on, ear = self.box.home(), self.box.board.channel, self._ear
        if on and home.link and home.link.low not in (None, on):
            return words.ELSEWHERE.format(channel=home.link.channel)
        learned = self._newcomers.learned
        if any(learned.get(b, 0.0) < LEARN_S for b in home.points
               if mono - self._points.get(b, -1e9) <= UNHEARD_S):
            return words.STILL_LEARNS
        if ear.on and self._far.hours(learned) is not None:
            return words.STILL_LEARNS_5
        return words.MISSED_5.format(why=ear.why) if missed(ear, now) else ""

    def _since(self, gaps: List[dict]) -> Optional[int]:
        """Since when it has been listening."""
        if not self._settled:                          # the time before this start is not clear
            first = self._listening.since
            return None if first is None else self._epoch(first)
        ended = [g["to"] for g in gaps if g["to"] is not None]
        return max(ended) if ended else self._begun_at()

    def _window_from(self) -> Optional[int]:
        """From when on it can say how long it listened: since it began, or only since this
        start while the time before it is not clear."""
        begun = self._begun_at()
        return begun if self._settled or begun is None else max(begun, self._epoch(self._began))

    def _heard_day(self, gaps: List[dict], now: float) -> Optional[float]:
        """The share of the last 24 hours, or of the time since it began, rounded down: 1.0
        only without any gap. None in the first hour, when it would say nothing."""
        begun = self._window_from()
        window = 0.0 if begun is None else min(DAY, now - begun)
        return None if window < 3600 else \
            int(heard(gaps, now - window, now)[0] / window * 100 + 1e-9) / 100

    def _learned_hours(self) -> Optional[int]:
        """Whole hours of the first 24, at the own access point that it knows best."""
        best = max((self._newcomers.learned.get(b, 0.0) for b in self.box.home().points),
                   default=0.0)
        return None if best >= LEARN_S else int(best // 3600)

    def _net(self, home: Home) -> str:
        """The name of the own network, "" when it is not known."""
        if home.link and home.link.ssid:
            return home.link.ssid
        point = home.main(self.box.board.channel)
        return point.ssid if point and point.ssid else min(home.names, default="")

    def _frames_s(self, mono: float) -> Optional[int]:
        """Renewed once a minute: every change goes to every open page."""
        at, rate = self._rate
        if rate is None or mono - at >= 60:
            self._rate = mono, self._listening.frames_s
        return self._rate[1]

    def _alarms(self) -> Optional[dict]:
        """What "Wi-Fi alarms" has judged in the last 24 hours. None: nobody can judge now,
        because that needs the addition. An attack that was proven stays, whatever is wrong now."""
        proof = self.box.view_of("proof")
        today = proof.get("today")
        if not isinstance(today, dict):
            return None
        day = {**{k: protocol.whole(today.get(k)) or 0 for k in ("attack", "own", "gone",
                                                                 "unclear")},
               "last": files.number(today.get("last"))}
        return day if day["attack"] or (proof.get("state") == "ok" and self._full()) else None

    # --- the devices ----------------------------------------------------------
    def _list(self, now: float, mono: float, counting: Tuple[str, ...]) -> Listed:
        """The devices and their numbers. Put together only when something has come, and every
        30 seconds, because "now" runs out. ``counting``: the bands on which somebody listens;
        without any only the new ones that wait for an answer."""
        book = self.box.known()
        if mono >= self._list_due or counting != self._listed_for \
                or book is not self._listed_book:
            self._listed_for, self._listed_book = counting, book
            self._list_due = mono + LIST_S
            self._read_names()
            new = self._kept.new
            for mac in [m for m, n in new.items() if now - n["first"] > NEW_DAYS * DAY
                        or m.lower() in self._names]:
                del new[mac]                           # a name given elsewhere is an answer too
            self._listed = self._put_together(book, mono, counting) if counting else Listed(
                [self._device(mac, book, mono, False) for mac in self._latest_new()])
        return self._listed

    def _latest_new(self) -> List[str]:
        return sorted(self._kept.new, key=lambda m: self._kept.new[m]["first"], reverse=True)

    def _put_together(self, book: Known, mono: float, bands: Tuple[str, ...]) -> Listed:
        """Of who was heard last where nobody listens now, nothing can be said: neither that it
        is here nor that it is quiet."""
        there = self._far.listing(mono)
        rows = {m: r for m, r in self._here.rows.items() if r.band in bands
                and (there or r.band != "5" or mono - r.last <= NOW_S)}
        new = self._latest_new()
        here = {m for m in self._here.now(mono) if m in rows}
        known = {m for m in rows if self._is_known(m)}
        hidden = {m for m in rows if private(m) and m not in known}
        rest = sorted((m for m in rows if m not in hidden and m not in self._kept.new),
                      key=lambda m: (m not in known, -rows[m].last))
        shown = [*new[:NEW_FIRST], *(m for m in rest if m in known), *new[NEW_FIRST:],
                 *(m for m in rest if m not in known)][:SHOWN]
        devices = [self._device(m, book, mono, m in here) for m in shown]
        devices.sort(key=lambda d: (-(d["first"] or 0), d["name"].lower(), d["mac"]))
        others = self._others(here, mono, bands)
        return Listed(devices, len(here), len(here & hidden),
                      others if others < 10 else (others + 5) // 10 * 10)

    def _device(self, mac: str, book: Known, mono: float, now: bool) -> dict:
        row, new, known = self._here.rows.get(mac), self._kept.new.get(mac), book.exact(mac)
        made_by = maker(known.vendor) if known and known.vendor else self._maker(mac)
        beside = book.by_mac(mac) if new and not known else None
        # Of one that only the router still talks to, nobody knows how strong it is.
        rssi = row.rssi if row and mono - row.spoke <= NOW_S else None
        # A device says its name itself, so it can hold anything. The owner's name comes first:
        # the address book is read again only some time after he gave it.
        name = protocol.text(self._names.get(mac.lower()) or (known.name if known else ""),
                             NAME_MAX)
        return {
            "mac": mac, "key": known.key if known else mac.lower(),
            "name": name or called(known.kind if known else "unknown", made_by),
            "kind": KINDS[known.kind].label if known and known.kind in KINDS
            and known.kind != "unknown" else "",
            "ip": known.ip if known and known.here is not False else "", "maker": made_by,
            "known": known is not None, "new": new is not None,
            "joined": True if (row and row.joined) or (new and new["joined"]) else None,
            "near": protocol.text(beside.name, NAME_MAX) if beside else "",
            "rssi": rssi, "signal": signal_word(rssi) if rssi is not None else "", "now": now,
            "band": row.band if row else "",
            "first": new["first"] if new else None,
            "last": self._epoch(row.last) if row and not now else None}

    def _others(self, here: set, mono: float, bands: Tuple[str, ...]) -> int:
        """How many devices and access points of other people were heard lately. Not counted:
        the Pi itself, who is on its own hotspot, and who is on an access point beside the own
        ones, which is most likely the guest network."""
        own = self.box.home().own
        return sum(mono - s.last <= NOW_S and s.band in bands
                   and s.mac not in here and s.mac not in own
                   and s.bssid not in own and not self._tie(s.mac)
                   and self._tie(s.bssid) != "beside" for s in self.box.presence.seen.values())

    def _read_names(self) -> None:
        """The names that the owner has given. A small file, read when it has changed."""
        try:
            mark = os.stat(device_names.path(self.box.config)).st_mtime_ns
        except OSError:
            mark = None
        if mark != self._names_mark:
            self._names_mark = mark
            self._names = device_names.load(self.box.config) if mark else {}
