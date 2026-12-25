# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Live picture of the air: while somebody looks, the two small radios of the board listen to
the whole 2.4 GHz band about once a second, and beside the picture stands what it probably is.

Only a person starts it (``start``), and it ends by itself: when nobody looks any more, after an
hour, or when the board suffers from it. It gives way to a scan and to every feature that
needs the radios more, and goes on afterwards by itself. The rows are nowhere but in memory, for
a minute. What the owner saves as an example goes to ``data/state/radio/air``, as numbers.

Looking is cheap: judging takes some milliseconds every second row, and happens when the
answer of the board is handed over, not in ``frame`` or ``tick``.
"""
from __future__ import annotations

import errno
import logging
import math
import os
import re
import secrets
import time
from collections import Counter
from functools import partial
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.radio import air_box, air_model, air_rules, air_words, files, protocol
from core.radio.air_watch import HOLE, NAMED, PICTURE, Watch, packed
from core.radio.parts import Answer, Part, part

log = logging.getLogger("sentinel.radio")

EVERY = 1.0                                # seconds from one question to the next
HOUR = 3600.0
LOST = 25.0                                # a question that is open for longer is lost
SILENT = 15.0                              # so long without a row, and people are told
SLOW = 45.0                                # so long without enough rows on end for a name
BROKEN = 5                                 # answers in a row that cannot be used
AGAIN = {"busy": 1.0, "in use": 5.0, "few": 10.0, "silent": 10.0, "no answer": 30.0}
RESTARTS = 2                               # of the board while it runs, then it ends
EXAMPLE = 60.0                             # seconds
ROWS_MIN = 40                              # ... and rows in it: busy air brings one in 1.2 s
DELETE = 20                                # examples at once: each costs the engine some ms
SHOWN = 20.0                               # how long the end of an example stands there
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
        self._asking = False
        self._ticket = 0                       # of the open question; an older one is void
        self._asked = self._next = 0.0
        self._trouble = ""                     # why the last question gave no row: AGAIN's keys
        self._bad = 0                          # answers in a row that could not be used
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
        # examples
        self._example: Dict[str, Any] = {}     # the running one
        self._said: Dict[str, Any] = {}        # what became of the last one
        self._saved: Counter = Counter()
        self._pulse: Tuple[float, Optional[dict]] = (0.0, None)

    # ------------------------------------------------------------------------- engine
    def start(self) -> None:
        self._saved = _count(self._folder())

    def frame(self, f: dict, at: float) -> None:
        """Only the heartbeats: does the attack detection suffer?"""
        if f.get("t") != "heartbeat":
            return
        dropped, before = protocol.whole(f.get("dropped")), self._dropped
        grew = None not in (dropped, before) and dropped > before and self._row_since_beat
        self._drops = self._drops + 1 if grew else 0
        self._dropped, self._row_since_beat = dropped, False
        if self.active and self._drops >= 2:
            self._end("lost")

    def tick(self, now: float) -> None:
        mono = self.box.mono()
        if not self._model_asked:              # once, but every worker may be busy at the start
            self._model_asked = self.box.job(
                "air-model", partial(air_model.load, self.box.config), self._have_model)
        if self._said and mono >= self._said["until"]:
            self._said = {}
        if not self.active:
            if self.watch.last is not None and mono - self.watch.last > PICTURE:
                self.watch.wipe()              # the picture is kept nowhere
            return
        self._see_restarts(mono)
        before, self._ticked = self._ticked, mono
        if self.active and mono - self._started >= HOUR and not self._example:
            self._end("hour")
        elif self.active and not self._example and not self.box.watched(self.key):
            self._end("left")
        if not self.active:
            return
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

    def calm(self) -> None:
        self._void()
        self._fail_example("ended")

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
        self._next, self._well, self._trouble, self._bad = mono, mono, "", 0
        self._restarts, self._restarts_now = self.box.board.restarts, 0
        self._restarted, self._drops = False, 0

    def _end(self, why: str) -> None:
        self.active, self.ended = False, why
        self._void()
        self._fail_example("ended")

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
        self._next, self._well, self._trouble, self._bad = mono, mono, "", 0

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

    def _ask(self, mono: float) -> None:
        self._ticket += 1
        self._asking, self._asked = True, mono     # before: the answer may come inside sweep()
        if self.box.sweep(air_rules.PASSES, partial(self._came, self._ticket), self.key):
            if self._asking:
                self._next = mono + EVERY
        else:
            self._asking = False                   # somebody else's turn; again at the next tick

    def _void(self) -> None:
        """An answer that is still on its way does not count any more."""
        self._asking = False
        self._ticket += 1

    def _came(self, ticket: int, frame: Optional[dict], why: str) -> None:
        home, share = self.box.home(), self.sending.share(self.box.mono())
        own = air_box.beside(home, share)          # asked always: it counts since the last time
        if ticket != self._ticket or not self._asking:
            return
        self._asking = False
        if frame is None:
            self._failed("in use" if "in use" in why else "busy" if "busy" in why
                         else "no answer")
            return
        if self._blocked():                        # a scan has begun meanwhile
            return
        row = air_rules.read_row(frame, air_rules.PASSES, own)
        if row is None:
            wrong = air_rules.unusable(frame, air_rules.PASSES)
            self._bad += 1
            if wrong in ("few", "silent"):
                self._failed(wrong)
            elif self._bad >= BROKEN:
                self._failed("no answer")
            return
        self._trouble, self._bad, self._restarted = "", 0, False
        self._well, self._row_since_beat = self.box.mono(), True
        points = self.box.presence.points(self._well)
        known = air_box.channels(home, points)
        self.watch.add(row, self._asked, known, self.model)
        if not self.watch.names_in:
            self._named = self._well
        if self._example:
            self._keep(row, known)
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
        if sum(self._saved.values()) >= air_words.EXAMPLES_MAX:
            return Answer(False, air_words.TOO_MANY)
        reason = self._reason(mono) if self.active else self._blocked()
        if reason:
            return Answer(False, (self.missing() or {}).get("why") or air_words.state(reason)[3])
        self._begin()
        self._said = {}
        self._example = {"kind": kind, "until": mono + EXAMPLE, "rows": [], "last": mono}
        return Answer(True)

    def _left(self, mono: float) -> int:
        return max(0, math.ceil(self._example["until"] - mono))

    def _keep(self, row: air_rules.Row, known: Tuple[int, ...]) -> None:
        e = self._example
        if self._asked < e["last"]:                # asked for before the press
            return
        if e["rows"] and self._asked - e["last"] > HOLE:
            self._fail_example("silent")
        elif e["rows"] and row.channels != e["channels"]:
            self._fail_example("changed")
        else:
            e.update(last=self._asked, channels=row.channels, known=known)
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

    # ------------------------------------------------------------------------- what is shown
    def view(self, now: float) -> dict:
        mono, watch, home = self.box.mono(), self.watch, self.box.home()
        own, view, say = air_box.own_channel(home), self.missing(), None
        reason = "" if view else self._reason(mono) if self.active else self.ended or "left"
        # beside a reason the last names stay, as those of before; without one they are of now
        now_known = view is not None or reason or not self._stale(mono)
        labels = air_words.shown(watch.labels, own, watch.new, ours=air_box.channels(home),
                                 linked=air_box.linked(home)) if self.active and now_known else []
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
        return {**view, "active": self.active,
                "ended": "guard" if self.ended in ("lost", "restarts") else self.ended,
                "own_channel": own, "labels": labels, "say": say,
                "note": air_words.NO_OVEN if self.active and watch.beat_lost else "",
                "example": self._example_shown(),
                "examples": [{"kind": kind, "name": name, "hint": hint,
                              "saved": self._saved[kind]}
                             for kind, name, hint in air_words.EXAMPLES],
                "model": {"made": self.model.made, "examples": self.model.examples,
                          "days": self.model.days} if self.model else None}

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
        """The minute as text: 5 KB for everybody who looks. So it changes with a new row or a
        request and not in between, when only the seconds of an example have moved on."""
        if not self.active and self.watch.last is None:
            return None
        mono, (at, last) = self.box.mono(), self._pulse
        if last is None or mono - at > 1.5 * EVERY:
            last = {"rows": self.watch.picture, "start": self.watch.start,
                    "names_in": NAMED if self._stale(mono) else self.watch.names_in,
                    "example_left": self._left(mono) if self._example else None}
            self._pulse = (mono, last)
        return last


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
