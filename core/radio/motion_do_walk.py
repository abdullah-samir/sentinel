# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the walk through the rooms, as a person asks for it, and each second of it.

What lies between the walk and the arithmetic is in ``motion_walk.py``, that in ``motion_rooms.py``."""
# While the house view is built this file belongs to part W.
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.radio import motion_words as words
from core.radio.motion_one import Row
from core.radio.motion_run import LINES_S, Orders, Question, Run
from core.radio.motion_walk import FILE as WALK, seconds_ago
from core.radio.parts import Answer


class WalkOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_walk(self) -> None:
        pass

    def _enter_walk(self, run: Optional[Run], net: str) -> None:
        pass

    def _tick_walk(self, run: Optional[Run]) -> None:
        pass

    def _second_walk(self, run: Run, moves: bool) -> None:
        pass

    def _moved_walk(self, run: Run) -> None:
        pass

    def _fell_walk(self, run: Run) -> None:
        pass

    def _lines_walk(self, run: Run) -> None:
        pass

    def _view_walk(self, run: Optional[Run]) -> Dict[str, Any]:
        return {}

    def _pulse_walk(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_walk(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_walk(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        return []

    def _end_walk(self, run: Run) -> None:
        pass

    def _do_walk(self, args: dict) -> Answer:
        """The walk through these ``rooms`` begins."""
        run, rooms = self.run, args.get("rooms")
        if run is None or self._pause() or self._turning(run):
            return Answer(False, words.FIRST_ON)
        if not self._can_walk(run):
            return Answer(False, words.WALK_NO_LINES)
        why = self.walk.begin(rooms if isinstance(rooms, list) else [], run.at, self._walk_by(run))
        if not why:
            self.teacher.lesson = None
            self.trial.stop()
        return Answer(not why, why)

    def _do_walk_in(self, args: dict) -> Answer:
        """He goes into this ``room``, or did ``ago`` seconds ago: the phone's Wi-Fi may be weak."""
        run = self.run
        if run is None or not self.walk.walking:
            return Answer(False, words.NO_WALK)
        if self._pause():
            return Answer(False, words.WAIT_PAUSED)
        good = self.walk.enter(args.get("room"), run.at, seconds_ago(args.get("ago")))
        return Answer(good, "" if good else words.NO_SUCH_ROOM)

    def _do_walk_back(self, _args: dict) -> Answer:
        good = self.run is not None and self.walk.back(self.run.at)
        return Answer(good, "" if good else words.NOT_BACK)

    def _do_walk_pause(self, _args: dict) -> Answer:
        if self.run is not None:
            self.walk.pause(self.run.at)
        return Answer(True, "")

    def _do_walk_done(self, _args: dict) -> Answer:
        why = words.NO_WALK if self.run is None or not self.walk.walking else \
            self._walked(self.run)
        return Answer(not why, why)

    def _do_walk_stop(self, _args: dict) -> Answer:
        self.walk.stop()
        return Answer(True, "")

    def _do_walk_forget(self, _args: dict) -> Answer:
        self.walk.forget()
        self.box.store(WALK, {})
        return Answer(True, words.WALK_FORGOTTEN)

    def _walked(self, run: Run) -> str:
        """The walk is over: it is examined and kept. Else what is still missing."""
        why = self.walk.finish(run.at, self.box.now(), self.places.net, self._strengths(run))
        if not why:
            self.box.store(WALK, self.walk.written())
        return why

    def _walk_by(self, run: Run) -> str:
        """The lines that count now, in one word: also a band that is left out changes them."""
        return " ".join(filter(None, (self._by(), "" if run.bands == "both" else
                                      f"{run.bands} GHz")))

    def _in_rooms(self, run: Run, moves: bool) -> None:
        """One more second for "which room", and for the walk."""
        if run.is_due("homes", self.box.mono(), LINES_S):
            self.homes.look()
        found = self.walk.check(self.places.net, self._strengths(run))
        if found == "same":
            self.place.room = self.place.room or self.walk.box_room
        elif found:
            self.box.store(WALK, {})
        if self.walk.follow(self.extra.rooms) and self.walk.taught and not self.walk.walking:
            self.box.store(WALK, self.walk.written())
        levels = self.signals.levels(run.lines.all)
        self.walk.second(run.at, moves, levels,
                         {x.ident: self.homes.of(x.ident) for x in run.lines.all.values()
                          if x.kind in ("router", "fixed")},
                         self.place.room, [x.ident for x in run.lines.all.values()
                                           if x.kind == "phone" and x.ident])


__all__ = ["WalkOrders"]
