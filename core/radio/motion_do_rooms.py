# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what a person can ask about the rooms, the homes, and which rooms are watched.

The list of rooms is ``room_book.py``, in which room a device stands ``places.py``."""
# While the house view is built this file belongs to part R.
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

from core import device_names
from core.radio import motion_words as words, outpost_book, room_book, room_first
from core.radio.motion_one import Row
from core.radio.motion_run import AGAIN_S, Orders, Question, Run
from core.radio.motion_words import NOT_NOW
from core.radio.parts import Answer
from core.radio.places import room_of

log = logging.getLogger("sentinel.radio")


class RoomOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_rooms(self) -> None:
        self._words_due = 0.0                          # the next look at rooms that are only words

    def _enter_rooms(self, run: Optional[Run], net: str) -> None:
        pass

    def _tick_rooms(self, run: Optional[Run]) -> None:
        if self.things.waits and self.places.net and self.box.mono() >= self._words_due:
            self._words_due = self.box.mono() + AGAIN_S
            self._take_words(run)

    def _second_rooms(self, run: Run, moves: bool) -> None:
        pass

    def _moved_rooms(self, run: Run) -> None:
        pass

    def _fell_rooms(self, run: Run) -> None:
        pass

    def _lines_rooms(self, run: Run) -> None:
        pass

    def _view_rooms(self, run: Optional[Run]) -> Dict[str, Any]:
        return {}

    def _pulse_rooms(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_rooms(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_rooms(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        return []

    def _end_rooms(self, run: Run) -> None:
        pass

    def _do_room(self, args: dict) -> Answer:
        """In which room a device stands, or the box itself (``key`` "box"). "" forgets it."""
        run, room = self.run, args.get("room")
        if run is None or not isinstance(room, str):
            return Answer(False, words.FIRST_ON if run is None else NOT_NOW)
        if not self.places.net:
            return Answer(False, room_book.NO_NET)
        room = room_of(device_names.clean(room))
        if args.get("key") == "box":
            try:                                       # the list first: the place names one of its rooms
                id_ = room_book.typed(self.box.config, room, net=self.places.net)[0].id if room else ""
            except room_book.NotDone as why:
                return Answer(False, str(why))
            before = self.place.room, self.place.room_id
            self.place.room, self.place.room_id = room, id_
            if not self._keep_place():                 # what is not on the card does not count
                self.place.room, self.place.room_id = before
                return Answer(False, words.NOT_SAVED)
            return Answer(True, words.stands_in("The box", room))
        line = self._line(args)
        if line is None or line.kind not in ("router", "fixed"):
            return Answer(False, NOT_NOW if line is None else words.NO_ROOM_THERE)
        try:
            self.things.put(line.ident, room)
        except (OSError, ValueError):
            return Answer(False, words.NOT_SAVED)
        return Answer(True, words.stands_in(line.name, room))

    def _room_meant(self, word: str) -> str:
        """The id of the room that this word of an older file means here, "" when the list does not know it."""
        book = room_book.load(self.box.config)
        home = book.home_of(self.places.net)
        room = book.meant(word, home.id) if home else None
        return room.id if room else ""

    def _take_words(self, run: Optional[Run]) -> None:
        """Devices whose room is still only a word, because nobody knew to which home they belong
        (``room_first.py``): who was found behind this router, or is heard here, belongs to its home. A
        network without a home gets one by that only when the box knows no other: else it may be the known
        home with a new router, and that has to be found out first."""
        net, book = self.places.net, room_book.load(self.box.config)
        if book.homes and not book.home_of(net):
            return
        here = {d.key for d in self.box.known().devices if d.here}
        here |= {x.ident for x in run.lines.all.values() if x.kind != "light"} if run else set()
        if self.things.waits & here:
            try:
                room_first.take_over(self.box.config, net, here)
            except (OSError, room_book.NotDone, outpost_book.NotDone) as why:
                log.warning("movement radar: the rooms of some devices are still words: %s", why)


__all__ = ["RoomOrders"]
