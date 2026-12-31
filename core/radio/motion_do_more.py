# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: devices that a person wants to be asked more often. How much one of them bears is found
out in ``motion_more.py``; whom he has chosen, ``motion_kept.py`` keeps."""
# While the house view is built this file belongs to part O.
from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict, List, Optional, Tuple

from core.radio import motion_plan as plan, motion_words as words, room_book
from core.radio.motion_lines import ROUTER, Line
from core.radio.motion_more import ASLEEP_MS, MOST, OF_PHONE, Seen
from core.radio.motion_one import Row
from core.radio.motion_run import MORE_MOST, ROOM_FOR, Orders, Question, Run
from core.radio.motion_words import NOT_NOW
from core.radio.parts import Answer


class MoreOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_more(self) -> None:
        pass

    def _enter_more(self, run: Optional[Run], net: str) -> None:
        pass

    def _tick_more(self, run: Optional[Run]) -> None:
        pass

    def _second_more(self, run: Run, moves: bool) -> None:
        pass

    def _moved_more(self, run: Run) -> None:
        pass

    def _fell_more(self, run: Run) -> None:
        self.more.fell(self.box.mono())

    def _lines_more(self, run: Run) -> None:
        pass

    def _view_more(self, run: Optional[Run]) -> Dict[str, Any]:
        return {}

    def _pulse_more(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_more(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_more(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        return []

    def _end_more(self, run: Run) -> None:
        pass

    def _do_more(self, args: dict) -> Answer:
        """Ask this device more often, or as usual again."""
        line, on = self._line(args), args.get("on")
        if line is None or not isinstance(on, bool) or line.kind == "light":
            return Answer(False, NOT_NOW)
        if on and (why := self._cannot_more(line)):
            return Answer(False, why)
        if not self.places.net:
            return Answer(False, room_book.NO_NET)
        if not self.kept.ask_more(self.places.net, [line.ident], on):
            return Answer(False, words.NOT_SAVED)
        self.more.forget(line.key)
        if self.run:
            self.run.due.pop("plan", None)
        return Answer(True, words.asked_more(line.name, on, line.kind == "phone"))

    def _cannot_more(self, line: Line) -> str:
        if line.kind == "router":
            return words.MORE_ROUTER
        if not line.on or not line.watched:
            return words.MORE_OUT.format(name=line.name)
        if not line.ip:
            return words.MORE_NO_IP.format(name=line.name)
        if self._is_alone(line.ident) or not self._may(line.ip):
            return words.MORE_ALONE.format(name=line.name)
        chosen = self.kept.more(self.places.net)
        if len(chosen) < MORE_MOST:                    # the usual case, and this is asked for every line
            return ""
        others = sum(x.ident in chosen for x in self.run.lines.all.values() if x is not line)
        return words.MORE_MANY.format(n=MORE_MOST) if others >= MORE_MOST else ""

    def _frames(self, run: Run) -> Optional[float]:
        """Frames a second between the addition's last two reports. None: no new one."""
        said, before = self.box.board.addition, run.reported
        run.reported = said
        if said is None or before is None or said.uptime_ms <= before.uptime_ms \
                or said.seen < before.seen:
            return None
        return 1000 * (said.seen - before.seen) / (said.uptime_ms - before.uptime_ms)

    def _more(self, run: Run, mono: float) -> Dict[str, float]:
        """The devices that the owner wants to hear more often: key -> pings a second now."""
        chosen = self.kept.more(self.places.net)
        mine = {k: x for k, x in run.lines.all.items() if x.ident in chosen and x.watched and x.ip}
        self.more.air(self._frames(run), mono, self.asker.suffers(mine))
        if not mine:
            return self.more.turn(mono, {}, {}, 0.0)
        rates = self.asker.rates()
        usual = sorted(r for k, r in rates.items() if k != ROUTER and k not in mine)
        seen = {k: replace(s, waves=mine[k].measured) for k, s in self.asker.seen().items()
                if k in mine}
        extra = self.more.turn(mono, {k: OF_PHONE if x.kind == "phone" else MOST
                                     for k, x in mine.items()}, seen,
                              usual[len(usual) // 2] if usual else plan.FULL)
        return {k: extra.get(k, 0.0) for k in mine}    # who rests does not have to wait either

    def _asked_more(self, x: Line, run: Run, how: Dict[str, Seen]) -> Optional[dict]:
        """How often it is asked and heard now, and what became of the owner's wish. ``warn``: what
        the owner is told before it is switched on. None: a light, which nobody can ask."""
        if x.kind == "light":
            return None
        on, usual = x.ident in self.kept.more(self.places.net), how.get(x.key, Seen()).usual
        s = self.more.state(x.key, self.box.mono()) if on else {"is": "off", "why": "", "left": 0}
        if s["is"] == "more" and run.turns.fewer < ROOM_FOR:
            s["is"] = "fewer"                          # the others need the rest
        got = round(x.measured)
        warn = "phone" if x.kind == "phone" else "sleeps" if (usual or 0) > ASLEEP_MS else ""
        return {**s, "on": on, "heard": got, "asked": round(self.asker.rates().get(x.key, 0.0)),
                "say": words.more_now(s["is"], s["why"], s["left"], got),
                "warn": words.MORE_WARN.get(warn, ""), "cannot": self._cannot_more(x)}


__all__ = ["MoreOrders"]
