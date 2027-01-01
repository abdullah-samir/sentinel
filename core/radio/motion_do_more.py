# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: devices that a person wants to be asked more often. How much one of them bears is found
out in ``motion_more.py``; whom he has chosen, ``motion_kept.py`` keeps.

He chooses a device, not a line: the wish hangs on the first of its entries (its lead), and so does what is
found out. Of a device with two addresses only the one is asked that is heard better: two would cost twice
and show the same way."""
from __future__ import annotations

import math
from dataclasses import replace
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

from core.radio import motion_plan as plan, motion_words as words, room_book
from core.radio.motion_lines import ROUTER, Line
from core.radio.motion_more import ASLEEP_MS, MOST, OF_PHONE
from core.radio.motion_one import Row
from core.radio.motion_run import MORE_MOST, ROOM_FOR, Orders, Question, Run
from core.radio.motion_words import NOT_NOW
from core.radio.parts import Answer

BETTER_DB = 6                              # another address takes over when it is heard so much better
LEFT_STEP = 10                             # seconds: in such steps the page is told how long a device rests


class MoreOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_more(self) -> None:
        self._more_at: Dict[str, str] = {}             # lead -> the line at which it is asked more often
        # For some seconds, because the page wants to know it all the time: may this device with this address be asked?
        # And what was said of each device, behind what it was said of: numbers that are others in every second would
        # make the whole view another one in every second.
        self._may_be: Dict[Tuple[str, str], bool] = {}
        self._more_said: Dict[str, Tuple[tuple, dict]] = {}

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
        self.rows.rows(self.run.lines)
        row = self.rows.of(line.key)
        self._more_anew()                              # now it has to be right
        if on and (why := self._cannot_more(self.run, row, self._wished())):
            return Answer(False, why)
        if not self.places.net:
            return Answer(False, room_book.NO_NET)
        # The wish is written at the lead. It is taken away at every entry, or that of another one would come up.
        entries = [row.lead] if on else self.things.bonds.of(row.lead)
        if not self.kept.ask_more(self.places.net, entries, on):
            return Answer(False, words.NOT_SAVED)
        self.more.forget(row.lead)
        self._more_anew()
        self.run.due.pop("plan", None)
        return Answer(True, words.asked_more(self._called(row.key), on, line.kind == "phone"))

    def _wished(self) -> FrozenSet[str]:
        """The devices that he wants to hear more often, by their lead: it is one when any of its entries is."""
        return frozenset(map(self.things.lead, self.kept.more(self.places.net)))

    def _cannot_more(self, run: Run, row: Row, wished: FrozenSet[str]) -> str:
        """Why this device cannot be asked more often, "" when it can."""
        all_ = run.lines.all
        if ROUTER in row.lines:
            return words.MORE_ROUTER
        if not all_[row.key].watched:
            return words.MORE_OUT.format(name=self._called(row.key))
        with_ip = [x for k in row.lines if (x := all_[k]).ip]
        if not with_ip:                                # a ping comes back through the access point of the box
            return words.MORE_ELSEWHERE if all(all_[k].point for k in row.lines) else \
                words.MORE_NO_IP.format(name=self._called(row.key))
        if not any([self._may_ask(x) for x in with_ip]):
            return words.MORE_ALONE.format(name=self._called(row.key))
        if len(wished) < MORE_MOST:                    # the usual case, and this is asked for every device
            return ""
        others = sum(r.lead in wished and r is not row for r in self.rows.rows(run.lines))
        return words.MORE_MANY.format(n=MORE_MOST) if others >= MORE_MOST else ""

    def _more_anew(self) -> None:
        """What was found out a moment ago does not count any more."""
        self._may_be.clear()
        self._more_said.clear()

    def _may_ask(self, x: Line) -> bool:
        if (x.ident, x.ip) not in self._may_be:
            self._may_be[x.ident, x.ip] = not self._is_alone(x.ident) and self._may(x.ip)
        return self._may_be[x.ident, x.ip]

    def _frames(self, run: Run) -> Optional[float]:
        """Frames a second between the addition's last two reports. None: no new one."""
        said, before = self.box.board.addition, run.reported
        run.reported = said
        if said is None or before is None or said.uptime_ms <= before.uptime_ms \
                or said.seen < before.seen:
            return None
        return 1000 * (said.seen - before.seen) / (said.uptime_ms - before.uptime_ms)

    def _line_asked(self, run: Run, row: Row) -> Optional[Line]:
        """The line at which this device is asked: the one that is heard best, and the same one as long as no other
        is clearly better. None: it has no address that could be asked."""
        if len(row.lines) == 1:
            x = run.lines.all[row.key]
            return x if x.ip and not x.point and x.watched else None
        there = [x for k in row.lines if (x := run.lines.all[k]).watched and x.ip and not x.point]
        if len(there) < 2:
            return there[0] if there else None
        best = max(there, key=lambda x: (x.rssi or -99, x.key))
        old = next((x for x in there if x.key == self._more_at.get(row.lead)), best)
        x = best if (best.rssi or -99) >= (old.rssi or -99) + BETTER_DB else old
        self._more_at[row.lead] = x.key
        return x

    def _more(self, run: Run, mono: float) -> Dict[str, float]:
        """The devices that the owner wants to hear more often: key of a line -> pings a second now."""
        wished = self._wished()
        mine = {r.lead: x for r in self.rows.rows(run.lines) if r.lead in wished
                and (x := self._line_asked(run, r)) is not None} if wished else {}
        lead_of = {x.key: lead for lead, x in mine.items()}
        self.more.air(self._frames(run), mono, self.asker.suffers(lead_of))
        if not mine:
            return self.more.turn(mono, {}, {}, 0.0)
        rates = self.asker.rates()
        usual = sorted(r for k, r in rates.items() if k != ROUTER and k not in lead_of)
        seen = {lead_of[k]: replace(s, waves=run.lines.all[k].measured) for k, s in self.asker.seen().items()
                if k in lead_of}
        extra = self.more.turn(mono, {lead: OF_PHONE if x.kind == "phone" else MOST
                                      for lead, x in mine.items()}, seen,
                               usual[len(usual) // 2] if usual else plan.FULL)
        return {k: extra.get(lead, 0.0) for k, lead in lead_of.items()}    # who rests does not have to wait either

    def _asked_more(self, run: Run, row: Row, usual: Mapping[str, Optional[float]], rates: Mapping[str, float],
                    wished: FrozenSet[str]) -> Optional[dict]:
        """How often it is asked and heard, and what became of the owner's wish. ``warn``: what the owner is told
        before it is switched on. None: a light, which nobody can ask. ``usual``, ``rates``: from the asker, once
        for all devices. The numbers are renewed every few seconds, what becomes of the wish is there at once."""
        x = run.lines.all[row.stands]
        if x.kind == "light":
            return None
        on = row.lead in wished
        mark, said = (row, x.watched, x.ip, on, len(wished), self.things.stamp), self._more_said.get(row.key)
        if said is None or said[0] != mark:
            x = self._line_asked(run, row) or x
            got = round(x.measured)
            warn = "phone" if x.kind == "phone" else "sleeps" if (usual.get(x.key) or 0) > ASLEEP_MS else ""
            said = self._more_said[row.key] = mark, {
                "is": "off", "why": "", "left": 0, "on": on, "heard": got, "asked": round(rates.get(x.key, 0.0)),
                "say": words.more_now("off", "", 0, got), "warn": words.MORE_WARN.get(warn, ""),
                "cannot": self._cannot_more(run, row, wished)}
        if not on:                                     # the usual case
            return said[1]
        s = self.more.state(row.lead, self.box.mono())
        if s["is"] == "more" and run.turns.fewer < ROOM_FOR:
            s["is"] = "fewer"                          # the others need the rest
        s["left"] = math.ceil(s["left"] / LEFT_STEP) * LEFT_STEP
        return {**said[1], **s, "say": words.more_now(s["is"], s["why"], s["left"], said[1]["heard"])}


__all__ = ["MoreOrders"]
