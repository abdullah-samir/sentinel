# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Roll call: who answered the newest scan of the own network, held against who was heard on
the own Wi-Fi since then.

With the addition on the board, or a stick that listens on 5 GHz, the list follows the air all
day. Without them the part shows what the scan itself has heard. It asks nobody: outside a scan there is no scope, so there is
nobody whom it may ask. It keeps no file and tells no history: a diary of who was at home is
nobody's business. What must survive a restart is in the scan's own record.

The comparison is in ``rollcall_match.py``, the words are in ``rollcall_words.py``. Here is only
when to compare: once a minute at most, and only when something is new.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

from core.device_kinds import maker
from core.ears_words import LISTENED, NONE
from core.oui import mac_key, maker_for
from core.radio import files, protocol, record
from core.radio import rollcall_words as words
from core.radio.known import Home, Known
from core.radio.parts import Answer, Part, part
from core.radio.rollcall_match import DAY_S, HERE, LINES_S, NOW_S, Heard, OnAir, all_heard
from core.radio.rollcall_run import Lists, call_of, listened, ours, own_points, read_run
from core.schema import valid_run_id

RUN_MAX = 64_000_000                       # bytes of a saved run
MAKERS_MAX = 64                            # looked up and kept
CALLS_S = 300                              # an access point on our channel is heard all the time
Times = List[Tuple[float, float]]


@dataclass
class Census:
    """The scan that the live list is compared with, as its file tells it."""
    run: Dict[str, Any]                    # {id, at, end, workflow}
    lists: Lists
    record: Optional[Dict[str, Any]]       # its own roll call
    blamed: FrozenSet[str]                 # who gave no answer, says that record
    first: bool                            # it was the first one here, says that record
    moved: float = 0.0                     # so far the clock was set since it ran


def read_census(config, about: Mapping[str, Any]) -> Optional[Census]:
    """The file of this run, None when it cannot be read. Slow: for a thread."""
    name = about.get("id")
    run = files.read_json(Path(config.results_dir) / f"{name}.json", limit=RUN_MAX) \
        if valid_run_id(name) else None
    if not isinstance(run, dict):
        return None
    lists, said = read_run(run), record.of(run).get("rollcall")
    facts = words.facts_in(said)
    silent = said.get("silent") if facts else None
    return Census({"id": name, "at": about.get("at"), "end": about.get("end"),
                   "workflow": str(run.get("workflow") or "")}, lists,
                  words.by_now(facts, lists) if facts else None,
                  frozenset(map(mac_key, silent if isinstance(silent, list) else ())),
                  bool(facts) and said.get("first") is True)


def _times(value: Any) -> Optional[Times]:
    """``[[from, to], ...]`` of a request, None when it is damaged."""
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= 4:
        return None
    out = []
    for pair in value:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            return None
        since, until = map(files.number, pair)
        if since is None or until is None or since > until:
            return None
        out.append((since, until))
    return out


@part
class RollcallPart(Part):
    key, title, order = "rollcall", "Roll call", 20
    ears = ("2.4", "5")

    def __init__(self, box) -> None:
        super().__init__(box)
        self.air = OnAir()                             # what the board hears ...
        self.far = OnAir("adapter", "5")               # ... and the stick for 5 GHz
        self.census: Optional[Census] = None
        self._book, self._home = Known(), Home()
        self._macs: FrozenSet[str] = frozenset()       # the addresses in the address book
        self._points: FrozenSet[str] = frozenset()     # the own access points
        self._tried = ""                               # the run that was read, or could not be
        self._reading = False
        self._began = 0.0
        self._new = self._news = False                 # other facts; another list of the board
        self._minute = 0
        self._live: Optional[dict] = None              # what the board's ear makes of it ...
        self._faint = ""                               # why that says nothing about now
        self._scan: Optional[dict] = None              # ... and what the scan's ears made
        self._makers: Dict[str, str] = {}              # of unknown devices
        self._version = 0
        self._shown: tuple = ()
        self._view: dict = {}

    def start(self) -> None:
        self._began = self.box.now()

    # --- listening ----------------------------------------------------------------------
    def frame(self, f: dict, at: float) -> None:
        said, far = self.box.said, self.box.ear == "5"
        if isinstance(said, protocol.Roster) and (far or self._elsewhere() is None):
            (self.far if far else self.air).feed(
                said.stations, min(at, self.box.now()), self._points, self._macs, said.part,
                said.more)
            self._news = True

    def tick(self, now: float) -> None:
        """Is there another address book, own network or scan? Nothing is compared here."""
        book, home = self.box.known(), self.box.home()
        if book is not self._book:
            self._book, self._new, self._tried = book, True, ""
            self._macs = frozenset(d.mac for d in book.devices if d.mac)
        if home is not self._home:                     # a new one comes every half minute
            self._new = self._new or _about(home) != _about(self._home)
            self._home, self._points = home, own_points(home)
        wanted = self._book.census.get("id")
        if not wanted:
            self._new = self._new or self.census is not None
            self.census = None
        elif wanted != self._tried and (self.census is None or self.census.run["id"] != wanted):
            self._read()

    def clock_moved(self, seconds: float) -> None:
        """What was heard moves along. So does the scan, if it ran on the clock that was wrong."""
        before = self.box.now() - seconds
        for ear in (self.air, self.far):
            ear.clock_moved(seconds)
        if self.census and self._began <= (self.census.run["end"] or 0) + self.census.moved \
                <= before:
            self.census.moved += seconds
            self.census.lists.asked = [(a + seconds, b + seconds)
                                       for a, b in self.census.lists.asked]
        self._began += seconds
        self._new = True

    # --- the scan's file ------------------------------------------------------------------
    def _read(self) -> None:
        """Read the newest scan's file on a thread, unless one is being read already."""
        about = dict(self._book.census)
        if self.box.job("rollcall-run", lambda: read_census(self.box.config, about),
                        self._have_read):
            self._tried, self._reading = about["id"], True

    def _have_read(self, census: Optional[Census], error: Optional[Exception]) -> None:
        """A file that cannot be read changes nothing: the result before stays."""
        self._reading = False
        if census is not None:
            self.census, self._new = census, True

    # --- asking ---------------------------------------------------------------------------
    def act(self, verb: str, args: dict, by: str) -> Answer:
        if verb == "refresh":
            if not self._book.census.get("id"):
                return Answer(False, "No scan has asked the whole network yet.")
            self._read()
            return Answer(True, "The scan is being read again.")
        if verb == "heard":
            return self._who_was_heard(_times(args.get("asked")))
        return super().act(verb, args, by)

    def _who_was_heard(self, asked: Optional[Times]) -> Answer:
        """For a scan: everybody since it began to ask."""
        if asked is None:
            return Answer(False, "That request was damaged.")
        now = self.box.now()
        deaf, ears = self._deaf(now, now - DAY_S), []
        if not deaf:
            ears.append(self.air)
        if not self._far_deaf(now, now - DAY_S):
            ears.append(self.far)
        if not ears:
            return Answer(False, deaf[2])
        since = min(asked)[0]
        return Answer(True, "", {
            "rows": [asdict(h) for h in self._heard(now, asked, since, ears)],
            "seconds": max(ear.listened_s(since, now) for ear in ears),
            "more": any(ear.crowded for ear in ears), "bands": self._bands(since, now, ears),
            "each": {ear.band: ear.listened_s(since, now) for ear in ears}})

    def _heard(self, now: float, asked: Times, since: float, ears: List[OnAir]) -> List[Heard]:
        return [h for h in all_heard(ears, now, self._macs, asked, since)
                if h.bssid in self._points]

    @staticmethod
    def _bands(since: float, now: float, ears: List[OnAir]) -> Dict[str, str]:
        """On which bands somebody listened, as in every record."""
        did = {ear.band for ear in ears if ear.listened_s(since, now) > 0}
        return {band: LISTENED if band in did else NONE for band in ("2.4", "5")}

    # --- can they hear who is here? ---------------------------------------------------------
    def _far_deaf(self, now: float, since: float) -> str:
        """The same for the ear for 5 GHz: a sentence, "" while it listens and has done so long
        enough since then."""
        ear, heard = self.box.ears()["5"], self.far.listened
        if not (self._book.ready and self._home.ready and self._points):
            return words.NOT_LISTENING[2]
        if not (heard and now - heard[-1][1] <= LINES_S):
            return ear.why or words.NOT_LISTENING[2]
        return "" if self.far.listened_s(since, now) >= words.LEARN_S else words.NOT_LONG_5

    def _deaf(self, now: float, since: float) -> Optional[tuple]:
        """Why it is not known who is here now: (state, headline, sentence, level). None when
        the board listens, on the right channel, and has done so long enough since then."""
        board, heard = self.box.board, self.air.listened
        lately = bool(heard) and now - heard[-1][1] <= LINES_S
        if not (self._book.ready and self._home.ready):
            return words.READING
        missing = self.missing(addition=True)
        # A board that has just begun again reports itself in a moment: nobody has left.
        if missing and not (lately and missing["state"] == "waiting"):
            return tuple(missing[k] for k in ("state", "headline", "why", "level"))
        if not missing and not board.addition.on and not (lately and self.box.settings.guard):
            return words.NOT_LISTENING if self.box.settings.guard else words.SWITCHED_OFF
        if not self._points:
            return words.NOT_KNOWN
        elsewhere = self._elsewhere()
        if elsewhere:
            return elsewhere
        if self.air.listened_s(since, now) < words.LEARN_S:
            return words.learning(next((max(a, since) for a, b in heard if b > since), now))
        return None if lately else words.NOT_LISTENING

    def _elsewhere(self) -> Optional[tuple]:
        """Does the board sit on another channel than the own network? What it hears itself
        counts more than what was written down about the channels."""
        ear, points = self.box.board.channel, self._home.points
        seen, mono = self.box.presence.seen, self.box.mono()
        if ear is None or any(
                b in seen and seen[b].channel == ear and mono - seen[b].last <= CALLS_S
                for b in self._points):
            return None
        own = sorted(points[b].low for b in self._points if points[b].low)
        if ear in own or (not own and self.box.presence.at is None):
            return None
        link = self._home.link
        return words.other_channel(ear, (link and link.low) or (own[0] if own else None))

    # --- comparing --------------------------------------------------------------------------
    def view(self, now: float) -> dict:
        minute = int(now // 60)
        if self._new or (self._news and minute != self._minute):
            for ear in (self.air, self.far):
                ear.forget(now)
            if self._new:
                self._scan = self._by_the_scan()
            self._live = self._by_the_ears(now)
            self._new, self._news, self._minute = False, False, minute
            self._version += 1
            self._find_makers()
        return self._show(now)

    def _since(self, now: float) -> float:
        """The live list begins when the scan began to ask, but is never longer than a day."""
        asked = self.census.lists.asked
        began = asked[0][0] if asked else (self.census.run["at"] or 0) + self.census.moved
        return max(began, now - DAY_S)

    def _by_the_ears(self, now: float) -> Optional[dict]:
        """What the big antenna and the stick for 5 GHz have heard, against the scan."""
        if self.census is None or not self._points:
            return None
        since, lists = self._since(now), self.census.lists
        ears = [ear for ear in (self.air, self.far) if ear.listened_s(since, now) > 0] \
            or [self.air]
        # Whom the scan's own record names was here when it asked, whatever we remember: after
        # a restart that is nothing.
        heard = [replace(h, then=HERE) if h.mac in self.census.blamed else h
                 for h in self._heard(now, lists.asked, since, ears)]
        lists = replace(lists, aired=set())            # only what they themselves have heard
        seconds = max(ear.listened_s(since, now) for ear in ears)
        lately = [h for h in heard if h.itself and now - h.last <= NOW_S]
        self._faint = self._why_faint(lately, now)
        return self._up_to_date(words.facts_of(
            call_of(heard, lists, self._home, self._book), lists, self._book, self._home,
            now={h.mac for h in lately}, first=self._first(),
            by="both" if len(ears) > 1 else ears[0].ear, bands=self._bands(since, now, ears),
            # in steps of ten minutes, or the view would change every minute
            seconds=seconds - seconds % 600 if seconds >= 600 else seconds,
            more=any(ear.crowded for ear in ears),
            maker=lambda mac: self._makers.get(mac, "")))

    def _why_faint(self, lately: List[Heard], now: float) -> str:
        """Why an ear that listens hears too little to say who is here now, "" for nothing."""
        points = {h.band for h in lately if h.mac == h.bssid}
        if not points:
            return words.NO_ROUTER
        for ear in (self.air, self.far):
            # The router may have no radio on this band, or it is switched off there.
            if ear.band not in points and self._home.channels(ear.band) and ear.listened \
                    and now - ear.listened[-1][1] <= LINES_S:
                return words.half_quiet(ear.band)
        return words.NO_DEVICE if all(h.mac == h.bssid for h in lately) else ""

    def _first(self) -> bool:
        """Was this the first scan of this network? For a run without a record: nobody in the
        address book has been found before it."""
        return self.census.first or not any(
            d.first_seen < (self.census.run["at"] or 0) for d in self._book.devices
            if d.here is not False)

    def _up_to_date(self, facts: dict) -> dict:
        return words.up_to_date(facts, self._book, self.census.run["end"] or 0)

    def _by_the_scan(self) -> Optional[dict]:
        """What the scan's own ears have heard: its record, for an older run its file. None
        when it had no ear."""
        if self.census is None:
            return None
        if self.census.record:
            return self._up_to_date(self.census.record)
        lists = self.census.lists
        each, by = listened(lists)
        if not by or not self._points:
            return None
        return self._up_to_date(words.facts_of(
            call_of(ours(lists, self._points), lists, self._home, self._book), lists,
            self._book, self._home, seconds=max(each.values()), by=by, first=self._first(),
            bands=lists.bands,
            maker=lambda mac: self._makers.get(mac, "")))

    def _find_makers(self) -> None:
        """Who made the unknown devices? The list of makers takes seconds to read."""
        wanted = [row["mac"] for facts in (self._live, self._scan) if facts
                  for row in facts["unknown"]["list"] if row["mac"] not in self._makers]
        if not wanted:
            return

        def done(found: Optional[Dict[str, str]], error: Optional[Exception]) -> None:
            before = self._makers if len(self._makers) < MAKERS_MAX else {}
            self._makers = {**before, **(found or dict.fromkeys(wanted, ""))}
            self._new = True
        self.box.job("rollcall-makers", lambda: {
            mac: maker(maker_for(mac, self.box.config)) for mac in wanted}, done)

    # --- showing ----------------------------------------------------------------------------
    def _show(self, now: float) -> dict:
        """The words again only when something is new, or the scan is a day older."""
        guard, running = self.box.view_of("guard"), self.box.scanning()
        guarded = guard.get("mode") == "full" and guard.get("state") in ("ok", "learning")
        run = self.census.run if self.census else None
        deaf = self._deaf(now, self._since(now)) if run else self._no_scan()
        far = self._far_deaf(now, self._since(now)) if run and self.far.listened else "no"
        days = (now - (run["end"] or 0)) // DAY_S if run else 0
        shown = (self._version, deaf, far, running, guarded, days)
        if shown != self._shown:
            self._shown = shown
            if self._live and not (deaf and far):
                why = words.only_on("5", deaf[2]) if deaf else \
                    self._faint and words.not_now(self._faint, True)
                self._view = words.finish(self._live, now, run=run, source="live", deaf=why,
                                          guarded=guarded, running=running)
            elif self._scan:
                installed = deaf[0] != "not_installed" or self.box.board.other_version
                why = words.NOT_LONG if deaf[0] == "learning" else deaf[2]
                self._view = words.finish(self._scan, now, run=run, source="scan",
                                          deaf=words.not_now(why, installed),
                                          guarded=guarded, running=running)
            else:
                state, headline, why, level = deaf
                self._view = words.without(state, headline, why, now, level, running)
        return self._view

    def _no_scan(self) -> tuple:
        wanted = self._book.census.get("id")
        if not self._book.ready or self._reading or (wanted or "") != self._tried:
            return words.READING
        return words.NOT_READABLE if wanted else words.NOT_CALLED


def _about(home: Home) -> tuple:
    """What of the own network the comparison depends on: not the strength of the link."""
    link = home.link
    return ({b: (p.ssid, p.channel, home.tie(b)) for b, p in home.points.items()}, home.router,
            home.own, link and (link.bssid, link.ssid, link.channel), home.ready)
