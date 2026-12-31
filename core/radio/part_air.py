# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Live picture of the air: while somebody looks, the two small radios of the board listen to
the whole 2.4 GHz band, and beside the picture stands what it probably is.

It has three paces. *Fast*: one pass after the other, for a picture that moves (``flow``). That
makes nine a second in calm air and three when much is on the air, because the answer needs its
time on the line (11 bytes a millisecond). The engine adds ten of them up to a row, and those are
judged. *Close*: whole sweeps of ten passes back to back, where single ones say too little or take
too long, and when another feature sweeps as well. *Slow*: one such sweep a second, for examples,
and when the board needs its strength for something else: what it did before comes first.

Only a person starts it (``start``), and it ends by itself: when nobody looks any more, after an
hour, or when the board suffers from it. It gives way to a scan and to every feature that
needs the radios more, and goes on afterwards by itself. The rows are nowhere but in memory, for
a minute. What the owner saves as an example goes to ``data/state/radio/air``, as numbers, and a
recording of up to ten minutes (``air_shelf``) to the folder below it; while one runs the picture
goes on although nobody looks. The USB adapter listens closer to one channel (``air_ear``).

All that is about 2.4 GHz. The picture of 5 GHz is another one, from the frames that a USB adapter
hears there (``five_ear``): it asks nothing of the board and runs only when somebody starts it.

Looking is cheap: judging takes some milliseconds every second row, and never comes between an
answer of the board and the next question.
"""
from __future__ import annotations

import errno
import logging
import math
import os
import re
import secrets
import time
from collections import Counter, deque
from functools import partial
from pathlib import Path
from statistics import mean
from typing import Any, Deque, Dict, List, Optional, Tuple

from core.radio import air_box, air_five_words, air_model, air_rules, air_words, files, heat, \
    protocol
from core.radio.air_ear import Near
from core.radio.air_shelf import Shelf
from core.radio.air_watch import HOLE, NAMED, PICTURE, Watch, louder, packed, text
from core.radio.five_ear import Five
from core.radio.flow import Flow
from core.radio.parts import Answer, Part, part

log = logging.getLogger("sentinel.radio")

EVERY = 1.0                                # seconds from one question to the next when it is slow
FLOW, HEARD = 120, 300                     # tenths of a second that are shown: 12 s and 30 s
RATE = 3.0                                 # seconds over which the sweeps are counted
EACH = 0.36                                # single sweeps that take longer are no gain. In ordinary
#                                            air 0.14 to 0.35, in a full band 0.5: whole ones are
WHOLE, WHOLE_MOST = 10.0, 60.0             # ... asked for so long, longer when that happens again
SHARED = 5.0                               # two sweeps of others in this time: they need the radios
SPARED = 600.0                             # the board suffers: so long the picture is slow
LATE = 7.0                                 # from one heartbeat to the next; they come every 5 s
MISSED = (9.6, 10.4)                       # ... but this is one whose line got damaged on its way
FINE = 1.0                                 # so old the last of the quick lines may be
HOUR = 3600.0
LOST = 25.0                                # a question that is open for longer is lost
SILENT = 15.0                              # so long without a row, and people are told
SLOW = 45.0                                # so long without enough rows on end for a name
BROKEN = 5                                 # answers in a row that cannot be used
AGAIN = {"busy": 1.0, "in use": 5.0, "few": 10.0, "silent": 10.0, "no answer": 30.0}
RESTARTS = 2                               # of the board while it runs, then it ends
SUFFERED = ("lost", "late", "hot", "restarts")         # it ended because the board did
EXAMPLE = 60.0                             # seconds
ROWS_MIN = 40                              # ... and rows in it: busy air brings one in 1.2 s
DELETE = 20                                # examples at once: each costs the engine some ms
SHOWN = 20.0                               # how long the end of an example stands there
STATIONS = 5.0                             # seconds from one count of the access points to the next
_FILE = re.compile(r"(quiet|download|music|oven|other)-\d{8}-[0-9a-f]{6}\.json")
# why an example came to nothing, by the reason why there were no rows; else "in use"
_LOST = {"scan": "scan", "few": "few", "silent": "radios", "no board": "silent",
         "no answer": "silent", "restarted": "silent"}


@part
class AirPart(Part):
    key, title, order = "air", "Live picture of the air", 70

    def __init__(self, box) -> None:
        super().__init__(box)
        self.watch = Watch()
        self.sending = air_box.Sending()
        self.model: Optional[air_model.Model] = None
        self._model_asked = False
        self.active, self.ended = False, ""    # "" | left | hour | stopped | lost | restarts
        self._started = 0.0
        # the question to the board
        self._asking = self._calling = False
        self._passes = 1                       # ... that it asks for
        self._ticket = 0                       # of the open question; an older one is void
        self._asked = self._next = 0.0
        self._trouble = ""                     # why the last question gave no row: AGAIN's keys
        self._bad = 0                          # answers in a row that could not be used ...
        self._lost = 0                         # ... and that did not come
        self._well = 0.0                       # when a row came, or none could have come
        self._named = 0.0                      # when names were possible, or no rows were
        self._ticked = 0.0
        # what the picture may do to the board
        self._restarts = 0                     # of the board, as far as they were seen here
        self._restarts_now = 0                 # ... and since the start
        self._restarted = False                # no row since the last one
        self._dropped: Optional[int] = None    # the board's count at its last heartbeat ...
        self._drops = 0                        # ... which grew in so many of them, on end
        self._row_since_beat = False
        self._up: Optional[int] = None         # its uptime at the last heartbeat
        self._lates = 0                        # ... which came late so many times on end
        # the pace
        self._spared = (0.0, "")               # slow until then, and why
        self._whole = (0.0, "")                # whole sweeps until then, and why
        self._wait = WHOLE                     # ... and so long the next time
        self._took: Deque[float] = deque(maxlen=5)             # the last single sweeps, seconds
        self._ten_from: Optional[float] = None  # when the first one since the last row was asked
        self._mine: Optional[dict] = None      # the answer to our last question
        self._others = -SHARED                 # when somebody else's sweep came last
        # what moves
        self.flow = Flow(FLOW, "", louder)
        self.heard = Flow(HEARD, None, _both)
        self._fine: Optional[float] = None     # when the last of the quick lines came ...
        self._behind = 0.0                     # ... and our clock less the board's, in seconds
        self._answers: Deque[float] = deque(maxlen=60)         # when the last sweeps came
        # examples
        self._example: Dict[str, Any] = {}     # the running one
        self._said: Dict[str, Any] = {}        # what became of the last one
        self._saved: Counter = Counter()
        self._pulse: Tuple[float, Optional[dict]] = (0.0, None)
        # recordings, and the USB adapter
        self.shelf = Shelf(box)
        self.near = Near(box, self.key)
        self.five = Five(box, self.key)
        self.five.on_end = self._five_ended
        self._stations: Tuple[float, List[dict]] = (-1e9, [])

    @property
    def tape(self):
        """The recording of 2.4 GHz that runs now, if there is one."""
        tape = self.shelf.tape
        return tape if tape is not None and tape.band == "2.4" else None

    # ------------------------------------------------------------------------- engine
    def start(self) -> None:
        self._saved = _count(self._folder())

    def frame(self, f: dict, at: float) -> None:
        if not self.active:
            self._dropped = self._up = None    # what happens now is not the picture's fault
        elif isinstance(self.box.said, protocol.Live):
            self._hear(self.box.said)
        elif f.get("t") == "heartbeat":
            self._beat(f)
        elif "merged" in f:
            self._came_ten(f)
        elif f.get("t") == "scan_result":
            self._see_others(f)

    def _see_others(self, f: dict) -> None:
        """Another feature sweeps as well, again and again: single sweeps in between would make
        no rows. Our own whole sweeps come by here too, before or after :meth:`_came`."""
        if f is self._mine or self._asking and f.get("passes") == self._passes:
            return
        before, self._others = self._others, self.box.mono()
        if self._others - before < SHARED:
            self._whole = (self._others + SHARED, "others")

    def _beat(self, f: dict) -> None:
        """Does the attack detection suffer? Then the picture gives way."""
        dropped, before = protocol.whole(f.get("dropped")), self._dropped
        up, last = protocol.whole(f.get("uptime_ms")), self._up
        busy, self._row_since_beat = self._row_since_beat, False
        self._dropped, self._up = dropped, up
        if self.tape and self.box.board.frames_s is not None \
                and not self._is_fine(self.box.mono()):
            self.tape.heard(self.box.mono(), self.box.board.frames_s, None, None)
        lost = busy and None not in (dropped, before) and dropped > before
        gap = (up - last) / 1000 if busy and None not in (up, last) else 0.0
        late = gap > LATE and not MISSED[0] <= gap <= MISSED[1]
        self._drops, self._lates = (n + 1 if bad else 0 for n, bad in (
            (self._drops, lost), (self._lates, late)))
        if not lost and not late:
            return
        if self._pace(self.box.mono()) != "slow":
            self._drops = self._lates = 0      # what counts is whether slow is slow enough
            self._spare("lost" if lost else "late")
        elif self._drops >= 2 or self._lates >= 2:
            self._end("lost" if self._drops >= 2 else "late")

    def _spare(self, why: str) -> None:
        self._spared = (self.box.mono() + SPARED, why)
        self._pulse = (0.0, None)

    def _watch_heat(self, mono: float) -> None:
        """A hot board gets ten minutes of a slow picture; if that does not help, it ends."""
        until, why = self._spared
        if heat.level(self.box.board.temp) != "hot":
            return
        if mono >= until:
            if why == "hot" and mono - until < 2 * EVERY:
                self._end("hot")
            else:
                self._spare("hot")

    def _hear(self, said: protocol.Live) -> None:
        """The line may have waited behind a long answer, up to 0.4 s. So its own time counts,
        and the least that a line took on its way is what the two clocks are apart."""
        mono, up, each = self.box.mono(), said.uptime_ms / 1000, 1000 / said.ms
        frames, octets = round(said.frames * each), round(said.bytes * each)
        if not self._is_fine(mono) or not 0 <= mono - up - self._behind < 1.0:
            self._behind = mono - up
        self._behind += .00005                 # and they do not run quite alike
        self._fine = mono
        if self.tape:
            self.tape.heard(min(mono, up + self._behind), frames, octets, said.kicks)
        self.heard.add([frames, octets, said.kicks], min(mono, up + self._behind),
                       said.ms / 1000, [frames, octets, 0])

    def tick(self, now: float) -> None:
        mono = self.box.mono()
        if not self._model_asked:              # once, but every worker may be busy at the start
            self._model_asked = self.box.job(
                "air-model", partial(air_model.load, self.box.config), self._have_model)
        if self._said and mono >= self._said["until"]:
            self._said = {}
        self.near.turn(mono)
        self._turn_five(mono)
        self.shelf.turn()
        if not self.active:
            if self.watch.last is not None and mono - self.watch.last > PICTURE:
                self.watch.wipe()              # the picture is kept nowhere
            return
        self._see_restarts(mono)
        before, self._ticked = self._ticked, mono
        needed = self._example or self.tape
        if self.active and mono - self._started >= HOUR and not needed:
            self._end("hour")
        elif self.active and not needed and not self.box.watched(self.key):
            self._end("left")
        if not self.active:
            return
        self._watch_heat(mono)
        if not self.active:
            return
        if not self.box.board.open:            # a program has borrowed the port, for example:
            self._dropped = self._up = None    # nobody has read the heartbeats, none was late
        if self._blocked():
            self._void()
            self._well = self._named = mono
            self._started += mono - before     # an hour of the radios, not of waiting
        elif self._asking:
            if mono - self._asked > LOST:
                self._void()
                self._failed("no answer")
        elif mono >= self._next:
            self._ask(mono)
        self._turn_example(mono)
        self._turn_tape(mono)

    def calm(self) -> None:
        self._void()
        self._fail_example("ended")
        self._stop_tape("broken")
        self._stop_five_tape("broken")
        self.near.end()
        self.five.end()

    def stop(self) -> None:
        self._stop_tape("ended")
        self._stop_five_tape("ended")
        self.near.end()
        self.five.end()
        self.shelf.stop()

    def clock_moved(self, seconds: float) -> None:
        if self.shelf.tape:
            self.shelf.tape.at += seconds

    def _have_model(self, result: Any, error: Optional[Exception]) -> None:
        if result:
            self.model = result[0]
        elif error:
            log.warning("the model for the air cannot be read (%s: %s). The rules go on.",
                        type(error).__name__, error)

    # ------------------------------------------------------------------------- begin and end
    def act(self, verb: str, args: dict, by: str) -> Answer:
        self._pulse = (0.0, None)              # show at once what comes of it
        if verb == "start":
            self._begin()
            return Answer(True)
        if verb == "stop":
            if self.active:
                self._end("stopped")
            return Answer(True)
        if verb == "cancel":
            if not self._example:
                return Answer(False, air_words.NOTHING_SAVED)
            self._example = {}
            return Answer(True, air_words.CANCELLED)
        if verb in ("teach", "forget"):
            kind = args.get("kind")
            if not isinstance(kind, str) or kind not in {k for k, _, _ in air_words.EXAMPLES}:
                return Answer(False, air_words.DAMAGED)
            return self._teach(kind) if verb == "teach" else self._delete(kind)
        if verb == "record":
            return self._record(args, by)
        if verb == "record_stop":
            if not self.shelf.tape:
                return Answer(False, air_words.NOT_RECORDING)
            self._stop_tape()
            self._stop_five_tape()
            return Answer(True)
        if verb == "five":
            return self.five.begin()
        if verb == "five_stop":
            self.five.end("stopped" if self.five.tape else "")
            return Answer(True)
        if verb == "record_rename":
            return self.shelf.rename(args.get("id"), args.get("name"))
        if verb == "record_delete":
            return self.shelf.delete(args.get("id"))
        if verb == "closer":
            return self.near.begin(args.get("channel"))
        if verb == "closer_stop":
            self.near.end()
            return Answer(True)
        return super().act(verb, args, by)

    def _begin(self) -> None:
        """Start, or join in when it runs already."""
        if self.active:
            return
        mono = self.box.mono()
        self.active, self.ended = True, ""
        self._started = self._ticked = self._named = mono
        self.watch.begin(mono)
        self._void()
        self._next, self._well, self._trouble, self._bad, self._lost = mono, mono, "", 0, 0
        self._restarts, self._restarts_now = self.box.board.restarts, 0
        self._restarted, self._drops, self._lates = False, 0, 0
        self._dropped = self._up = None
        if self._spared[0] <= mono:
            self._spared = (0.0, "")
        self._whole, self._wait, self._others, self._fine = (0.0, ""), WHOLE, -SHARED, None
        self._took.clear()
        self.flow.begin(mono)
        self.heard.begin(mono)
        self.box.quick(self.key, True)

    def _end(self, why: str) -> None:
        self.active, self.ended = False, why
        self.box.quick(self.key, False)
        self._void()
        self._fail_example("ended")
        self._stop_tape(why)

    def _see_restarts(self, mono: float) -> None:
        """After a restart the board is asked again at once: an answer that was on its way is
        lost, and that is no fault. After the second one the picture itself is suspected."""
        more = self.box.board.restarts - self._restarts
        if not more:
            return
        self._restarts += more
        self._restarts_now += more
        if self._restarts_now >= RESTARTS:
            self._end("restarts")
            return
        self._restarted = True
        self._void()
        self._next, self._well, self._trouble, self._bad, self._lost = mono, mono, "", 0, 0

    # ------------------------------------------------------------------------- one row
    def _blocked(self) -> str:
        """Why the board must not be asked now, "" when it may be: a key of
        ``air_words.STATES``, or the title of the feature that has the radios."""
        board = self.box.board
        if not board.open or not board.talking:
            return "no board"
        if not getattr(self.box.config, "esp_active_sweep", True):
            return "sweeps off"
        if self.box.scanning():
            return "scan"
        if _has(self.box.view_of("find"), "active"):
            return "Find it"
        if _has(self.box.view_of("reach"), "running"):
            return "Reach test"
        if _has(self.box.view_of("ears"), "compare", "running"):
            return "Ear check"
        radar = self.box.view_of("motion")
        if _has(radar, "learning") or radar.get("state") == "learning":
            return "Movement radar"
        return "in use" if board.resting is False else ""

    def _pace(self, mono: float) -> str:
        if self._example or mono < self._spared[0]:
            return "slow"
        return "close" if self.watch.closer.looking or mono < self._whole[0] else "fast"

    def _ask(self, mono: float) -> None:
        pace = self._pace(mono)
        passes = 1 if pace == "fast" else air_rules.PASSES
        self._ten_from = None if passes > 1 else mono if self._ten_from is None else self._ten_from
        self._ticket += 1
        self._asking, self._asked, self._passes = True, mono, passes
        self._calling = True                       # the answer may come inside sweep()
        if self.box.sweep(passes, partial(self._came, self._ticket), self.key):
            if self._asking:
                self._next = mono + EVERY if pace == "slow" else mono
        else:
            self._asking = False                   # somebody else's turn; again at the next tick
        self._calling = False

    def _void(self) -> None:
        """An answer that is still on its way does not count any more."""
        self._asking, self._ten_from = False, None
        self._ticket += 1

    def _came(self, ticket: int, frame: Optional[dict], why: str) -> None:
        own = self._own() if self._passes > 1 else None
        if ticket != self._ticket or not self._asking:
            return
        self._asking, self._mine, mono = False, frame, self.box.mono()
        if frame is None:
            trouble = "in use" if "in use" in why else "busy" if "busy" in why else "no answer"
            self._lost += trouble == "no answer"
            if trouble == "no answer" and self._lost == 1 and self._passes == 1:
                return                             # one line of thousands got lost: ask again
            self._failed(trouble)
            return
        if self._blocked():                        # a scan has begun meanwhile
            return
        row = air_rules.read_row(frame, self._passes, own)
        if row is None:
            wrong = air_rules.unusable(frame, self._passes)
            self._bad += 1
            self._next = max(self._next, self._asked + EVERY)
            if wrong in ("few", "silent"):
                self._failed(wrong)
            elif self._bad >= BROKEN:
                self._failed("no answer")
            return
        self._trouble, self._bad, self._lost, self._restarted = "", 0, 0, False
        self._well, self._row_since_beat = mono, True
        self._answers.append(mono)
        listened = row.n * row.channels * air_rules.CHANNEL_MS / 1000
        if self.tape and not self.tape.look(frame, min(mono, self._asked + listened)):
            self._stop_tape("changed")
        self.flow.add(text(row), mono, mono - self._asked)
        asked, passes = self._asked, self._passes
        if passes == 1:
            self._measure(mono - asked, mono)
        if self._pace(mono) != "slow" and not self._calling:
            self._ask(mono)                        # first, so that the board has no pause
        if passes > 1:
            self._take(row, asked, mono)

    def _measure(self, seconds: float, mono: float) -> None:
        """When the band is full an answer is long, and a whole sweep says ten times as much in
        twice the time. One slow answer among quick ones means nothing."""
        self._took.append(seconds)
        if len(self._took) >= 3 and sorted(self._took)[len(self._took) // 2] > EACH:
            self._took.clear()
            self._whole, self._wait = (mono + self._wait, "full"), min(2 * self._wait, WHOLE_MOST)

    def _came_ten(self, frame: dict) -> None:
        """The engine has added up ten of our single sweeps: a row like any other."""
        since, self._ten_from, own, self._wait = self._ten_from, None, self._own(), WHOLE
        row = None if self._blocked() else air_rules.read_row(frame, air_rules.PASSES, own)
        if row is not None:
            self._take(row, since or self._well, self._well)

    def _own(self) -> Optional[float]:
        """What this box itself has sent since the last row. It counts from call to call, so it
        is asked for every row, also for one that nobody needs any more."""
        own = air_box.beside(self.box.home(), self.sending.share(self.box.mono()))
        if self.tape:
            self.tape.sent(self.box.mono(), own)
        return own

    def _take(self, row: air_rules.Row, asked: float, until: float) -> None:
        """A row of ten passes: into the picture of the minute, and to be judged."""
        points = self.box.presence.points(self._well)
        known = air_box.channels(self.box.home(), points)
        self.watch.add(row, asked, known, self.model, max(0.0, until - asked))
        if not self.watch.names_in:
            self._named = self._well
        if self.tape:
            self.tape.known = known
            self.tape.named(self._labels(), self._well)
        if self._example and not row.split:
            self._keep(row, known, asked)
        self._pulse = (0.0, None)

    def _failed(self, why: str) -> None:
        self._next = self.box.mono() + AGAIN[why]
        if why != "busy":                          # another question was open: no trouble
            self._trouble = why

    def _reason(self, mono: float) -> str:
        """Why there is no new row, "" when all is well: one reason, the first that is true."""
        blocked, trouble = self._blocked(), self._trouble
        if blocked:
            return blocked
        if trouble and (trouble != "in use" or self.box.board.resting is not True):
            return trouble
        if mono - self._well > SILENT:
            return "no answer"
        return "restarted" if self._restarted else ""

    # ------------------------------------------------------------------------- examples
    def _folder(self) -> Path:
        return files.folder(self.box.config) / "air"

    def _teach(self, kind: str) -> Answer:
        mono = self.box.mono()
        if self._example:
            return Answer(False, air_words.already(self._left(mono)))
        if self.shelf.tape:
            return Answer(False, air_words.WHILE_RECORDING)
        if sum(self._saved.values()) >= air_words.EXAMPLES_MAX:
            return Answer(False, air_words.TOO_MANY)
        reason = self._no_rows(mono)
        if reason:
            return Answer(False, reason)
        self._begin()
        self._said = {}
        self._example = {"kind": kind, "until": mono + EXAMPLE, "rows": [], "last": mono}
        return Answer(True)

    def _no_rows(self, mono: float) -> str:
        """Why there would be no rows now, as a sentence, "" when all is well."""
        reason = self._reason(mono) if self.active else self._blocked()
        return ((self.missing() or {}).get("why") or air_words.state(reason)[3]) if reason else ""

    def _left(self, mono: float) -> int:
        return max(0, math.ceil(self._example["until"] - mono))

    def _keep(self, row: air_rules.Row, known: Tuple[int, ...], asked: float) -> None:
        e = self._example
        if asked < e["last"]:                      # asked for before the press
            return
        if e["rows"] and asked - e["last"] > HOLE:
            self._fail_example("silent")
        elif e["rows"] and row.channels != e["channels"]:
            self._fail_example("changed")
        else:
            e.update(last=asked, channels=row.channels, known=known)
            if len(e["rows"]) < EXAMPLE:
                e["rows"].append(packed(row))

    def _turn_example(self, mono: float) -> None:
        e = self._example
        if not e:
            return
        reason = self._reason(mono)
        if reason:
            self._fail_example(_LOST.get(reason, "in use"))
        elif mono >= e["until"]:
            if mono - e["last"] > HOLE + EVERY:
                self._fail_example("silent")
            elif len(e["rows"]) < ROWS_MIN:
                self._fail_example("slow")
            else:
                self._store_example()

    def _fail_example(self, why: str) -> None:
        if self._example:
            self._tell(self._example["kind"], "failed", air_words.NOT_SAVED[why])
            self._example = {}

    def _tell(self, kind: str, state: str, words: str = "") -> None:
        self._said = {"kind": kind, "state": state, "words": words,
                      "until": self.box.mono() + SHOWN}
        self._pulse = (0.0, None)

    def _store_example(self) -> None:
        """On a worker: the card can be slow. When none is free, again at the next tick."""
        e, folder, day = self._example, self._folder(), time.localtime(self.box.now())
        file = folder / f"{e['kind']}-{time.strftime('%Y%m%d', day)}-{secrets.token_hex(3)}.json"
        value = {"v": 1, "kind": e["kind"], "day": time.strftime("%Y-%m-%d", day),
                 "passes": air_rules.PASSES, "channels": e["channels"],
                 "known": list(e["known"]), "rows": e["rows"]}

        def work() -> Counter:
            files.write_json(file, value, durable=True)
            return _count(folder)
        if self.box.job("air-example", work, partial(self._stored, e["kind"])):
            self._example = {}
            self._tell(e["kind"], "saving")

    def _stored(self, kind: str, saved: Optional[Counter], error: Optional[Exception]) -> None:
        if error is None:
            self._saved = saved
            self._tell(kind, "saved", air_words.saved(kind, saved[kind]))
            return
        log.warning("an example of the air could not be saved: %s", error)
        full = getattr(error, "errno", None) in (errno.ENOSPC, errno.EDQUOT)
        self._tell(kind, "failed", air_words.NOT_SAVED["disk" if full else "file"])

    def _delete(self, kind: str) -> Answer:
        folder = self._folder()
        there = [name for name in _names(folder) if name.startswith(f"{kind}-")]
        gone = sum(files.unlink(folder / name) for name in there[:DELETE])
        self._saved = _count(folder)
        if not there:
            return Answer(False, air_words.NONE_THERE)
        return Answer(True, air_words.deleted(kind, gone)) if gone \
            else Answer(False, air_words.NOT_DELETED)

    # ------------------------------------------------------------------------- recordings
    def _record(self, args: dict, by: str) -> Answer:
        if args.get("band") == "5":
            return self._record_five(args, by)
        mono, own = self.box.mono(), air_box.own_channel(self.box.home())
        why = self.shelf.refuses(args) or (self._example and air_words.WHILE_SAVING) \
            or self._no_rows(mono)
        if not why and args.get("adapter"):
            if self.near.free and not self.near.free[0]:
                why = self.near.free[1]
            elif not (args.get("channel") or own):
                why = air_words.CHANNEL_UNKNOWN
        if why:
            return Answer(False, why)
        self._begin()
        tape = self.shelf.begin(args, by, own)
        if tape.channel:
            self.near.beside(tape.channel, mono)
        return Answer(True, data={"id": tape.id})

    def _turn_tape(self, mono: float) -> None:
        tape = self.tape
        if tape is None:
            return
        reason = self._blocked()
        if reason == "scan":
            self._stop_tape("scan")
        elif mono >= tape.ends:
            self._stop_tape()
        elif reason or self._trouble:
            headline = (self.missing() or {}).get("headline")
            tape.why = headline or air_words.state(reason or self._trouble)[2]

    def _stop_tape(self, why: str = "") -> None:
        """``why``: a key of ``air_words.CUT_SHORT``; "" when it is over as it was meant to."""
        if self.tape:
            self.shelf.finish(air_words.CUT_SHORT.get(why, ""), self.near.done())
            self._pulse = (0.0, None)

    # ------------------------------------------------------------------------- 5 GHz
    def _record_five(self, args: dict, by: str) -> Answer:
        why = self.shelf.refuses(args) or self.five.refuses()
        if why:
            return Answer(False, why)
        begun = self.five.begin()
        if not begun.ok:
            return begun
        own = self.five.own()
        self.five.tape = self.shelf.begin(args, by, own[0] if own else None)
        return Answer(True, data={"id": self.five.tape.id})

    def _turn_five(self, mono: float) -> None:
        self.five.turn(mono)
        if self.five.tape is not None and mono >= self.five.tape.ends:
            self._stop_five_tape()

    def _five_ended(self, why: str) -> None:
        self._pulse = (0.0, None)
        self._stop_five_tape(why if why in air_five_words.CUT_SHORT else "wanted")

    def _stop_five_tape(self, why: str = "") -> None:
        """``why``: a key of ``air_five_words.CUT_SHORT``; "" when it is over as it was meant."""
        if self.five.tape is not None:
            self.five.tape = None
            self.shelf.finish(air_five_words.CUT_SHORT.get(why, ""))
            self._pulse = (0.0, None)

    # ------------------------------------------------------------------------- what is shown
    def view(self, now: float) -> dict:
        mono, watch, home = self.box.mono(), self.watch, self.box.home()
        own, view, say = air_box.own_channel(home), self.missing(), None
        reason = "" if view else self._reason(mono) if self.active else self.ended or "left"
        # beside a reason the last names stay, as those of before; without one they are of now
        now_known = view is not None or reason or not self._stale(mono)
        labels = self._labels() if self.active and now_known else []
        if reason:
            state, level, headline, why = air_words.state(reason)
            view = self.short(state, why, headline, level)
        elif view is None:
            word = watch.reason
            if not now_known or watch.names_in and word in ("", "one"):
                word = "slow" if mono - self._named > SLOW else "few"
            say = air_words.say(word, bool(labels), watch.new is not None, watch.signals)
            view = self.short("ok", "", air_words.headline(labels, word, watch.signals),
                              air_words.level(word))
        if watch.last is not None:
            view["at"] = round(now - (mono - watch.last), 1)
        return {**view, **self.shelf.view(), **self.near.view(now), "active": self.active,
                "five": self.five.view(), "stations": self._stations_now(home, mono),
                "ended": "guard" if self.ended in SUFFERED else self.ended,
                "own_channel": own, "labels": labels, "say": say,
                "note": air_words.NO_OVEN if self.active and watch.beat_lost else "",
                "pace_note": self._pace_note(mono) if self.active and not reason else "",
                "example": self._example_shown(),
                "examples": [{"kind": kind, "name": name, "hint": hint,
                              "saved": self._saved[kind]}
                             for kind, name, hint in air_words.EXAMPLES],
                "model": {"made": self.model.made, "examples": self.model.examples,
                          "days": self.model.days} if self.model else None}

    def _labels(self) -> List[dict]:
        home, watch = self.box.home(), self.watch
        return air_words.shown(watch.labels, air_box.own_channel(home), watch.new,
                               ours=air_box.channels(home), linked=air_box.linked(home))

    def _stations_now(self, home, mono: float) -> List[dict]:
        """Which access points of the own network are on which channel, and how many others."""
        at, last = self._stations
        if mono - at >= STATIONS:
            last = air_box.stations(home, self.box.presence.points(mono))
            self._stations = mono, last
        return last

    def _pace_note(self, mono: float) -> str:
        until, why = self._spared
        if mono < until:
            return air_words.PACE[why]
        if self._pace(mono) != "close":
            return ""
        return air_words.PACE["oven" if self.watch.closer.looking else self._whole[1]]

    def _stale(self, mono: float) -> bool:
        """Is the newest row from before a pause?"""
        return self.watch.last is not None and mono - self.watch.last > SILENT

    def _example_shown(self) -> Optional[Dict[str, str]]:
        if not self._example and not self._said:
            return None
        e = self._said if not self._example else {**self._example, "state": "saving", "words": ""}
        return {"kind": e["kind"], "name": air_words.example_name(e["kind"]),
                "state": e["state"], "words": e["words"]}

    def pulse(self, now: float) -> Optional[dict]:
        """``flow`` and ``heard`` move on ten times a second (``core.radio.flow``). The minute is
        5 KB of text: it changes with a new row or a request, and not in between."""
        mono, (at, last) = self.box.mono(), self._pulse
        closer, tape, five = self.near.pulse(mono), self.shelf.tape, self.five.pulse()
        if not self.active and self.watch.last is None and closer is None:
            return {**five, "record_left": tape.left(mono) if tape else None} if five else None
        if last is None or mono - at > 1.5 * EVERY:
            last = {"rows": self.watch.picture, "start": self.watch.start,
                    "names_in": self._names_in(mono),
                    "example_left": self._left(mono) if self._example else None}
            self._pulse = (mono, last)
        if self.active:
            self._move_on(mono)
        lately = sum(mono - t <= RATE for t in self._answers)
        return {**last, **five, "record_left": tape.left(mono) if tape else None,
                **({"closer": closer} if closer else {}), "flow": self.flow.shown(),
                "heard": {**self.heard.shown(), "fine": self._is_fine(mono)},
                "rate": round(lately / RATE, 1) if lately else None, "pace": self._pace(mono)}

    def _names_in(self, mono: float) -> int:
        """Seconds until names can come. A row of a busy band takes longer than one."""
        rows = NAMED if self._stale(mono) else self.watch.names_in
        each = 10 * mean(self._took) if self._took and self._pace(mono) == "fast" else 1.0
        return math.ceil(rows * each - .2)

    def _is_fine(self, mono: float) -> bool:
        return self._fine is not None and mono - self._fine <= FINE

    def _move_on(self, mono: float) -> None:
        """Time passes also when nothing comes."""
        patience = 1.0 if self._passes == 1 else 2.5
        if not self._asking or mono - self._asked > patience:
            self.flow.skip(mono)
        else:
            self.flow.skip(self._asked)
        if not self._is_fine(mono):
            frames = self.box.board.frames_s if self.box.board.talking else None
            self.heard.add(None if frames is None else [frames, None, 0], mono,
                           mono - max(self._fine or 0.0, self._started))


def _both(a: Any, b: Any) -> Any:
    """Two values of ``heard`` for one tenth of a second."""
    if a is None or b is None:
        return a or b
    octets = [v for v in (a[1], b[1]) if v is not None]
    return [round((a[0] + b[0]) / 2), round(sum(octets) / len(octets)) if octets else None,
            a[2] + b[2]]


def _has(value: Any, *keys: str) -> bool:
    """Is there something true at this place in another feature's view, whatever its shape?"""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return bool(value)


def _names(folder: Path) -> List[str]:
    """The saved examples. By their names only: a file of somebody else does not count."""
    try:
        return [e.name for e in os.scandir(folder) if _FILE.fullmatch(e.name)]
    except OSError:
        return []


def _count(folder: Path) -> Counter:
    return Counter(name.split("-", 1)[0] for name in _names(folder))
