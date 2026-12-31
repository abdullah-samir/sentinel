# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: where the box stands and stood, and what a person can ask about that.

What is kept of a place is in ``motion_place.py``; turning round with the box in ``motion_round.py``."""
# While the house view is built this file belongs to part S.
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

from core.radio import motion_math as maths, motion_words as words
from core.radio.motion_map import MOVED_DB
from core.radio.motion_one import Row
from core.radio.motion_round import LookRound
from core.radio.motion_run import TAUGHT, Orders, Question, Run
from core.radio.motion_walk import FILE as WALK
from core.radio.parts import Answer

log = logging.getLogger("sentinel.radio")


class StandOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_stands(self) -> None:
        pass

    def _enter_stands(self, run: Optional[Run], net: str) -> None:
        pass

    def _tick_stands(self, run: Optional[Run]) -> None:
        pass

    def _second_stands(self, run: Run, moves: bool) -> None:
        pass

    def _moved_stands(self, run: Run) -> None:
        pass

    def _fell_stands(self, run: Run) -> None:
        pass

    def _lines_stands(self, run: Run) -> None:
        pass

    def _view_stands(self, run: Optional[Run]) -> Dict[str, Any]:
        return {}

    def _pulse_stands(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_stands(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_stands(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        return []

    def _end_stands(self, run: Run) -> None:
        pass

    def _do_round(self, _args: dict) -> Answer:
        """"Look round": somebody turns with the box."""
        run = self.run
        if run is None or self._pause():
            return Answer(False, words.FIRST_ON)
        if self.walk.walking:
            return Answer(False, words.WALK_FIRST)
        run.round = LookRound(run.at)
        self.teacher.lesson = None
        self.trial.stop()
        return Answer(True, run.round.say)

    def _do_round_stop(self, _args: dict) -> Answer:
        if self.run and self.run.round:
            self.run.round.stop(self.run.at)
        return Answer(True, "")

    def _moved_while_off(self, run: Run) -> bool:
        """Directions outlive "off", and so does the room of the box. When most arrive quite
        differently now than before it, the box was put somewhere else meanwhile."""
        stood = run.stood
        both = [abs(x.fit.rssi - stood[x.ident]) for x in run.lines.all.values()
                if x.ident in stood and x.kind != "phone" and x.fit.rssi is not None]
        if not both or len(both) < min(2, len(stood)):
            return False                               # not enough of them are known yet
        run.stood = {}
        return (self.place.directions.any or bool(self.place.room)) \
            and 2 * sum(d >= MOVED_DB for d in both) >= len(both)

    def _box_moved(self, run: Run) -> None:
        log.info("movement radar: the box stands somewhere else now")
        run.was_moved = run.was_moved or self.place.directions.any
        self.place.moved()
        self._keep_place()
        run.dots.forget()
        run.past.moved()
        self.trial.forget()
        for x in run.lines.all.values():
            x.fit, x.hour = maths.Fit(), maths.Hour()  # its way through the room is another one
            x.strengths.clear()
        if self.teacher.taught:
            self.teacher.forget()
            self.box.store(TAUGHT, {})
        if self.walk.box_moved():
            self.box.store(WALK, {})
        self._each("moved", run)


__all__ = ["StandOrders"]
