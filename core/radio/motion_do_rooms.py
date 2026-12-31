# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what a person can ask about the rooms, the homes, and which rooms are watched.

The list of rooms is ``room_book.py``, in which room a device stands ``places.py``."""
# While the house view is built this file belongs to part R.
from __future__ import annotations

from core import device_names
from core.radio import motion_words as words
from core.radio.motion_run import Orders
from core.radio.motion_words import NOT_NOW
from core.radio.parts import Answer
from core.radio.places import room_of


class RoomOrders(Orders):
    def _do_room(self, args: dict) -> Answer:
        """In which room a device stands, or the box itself (``key`` "box"). "" forgets it."""
        run, room = self.run, args.get("room")
        if run is None or not isinstance(room, str):
            return Answer(False, words.FIRST_ON if run is None else NOT_NOW)
        room = room_of(device_names.clean(room))
        if args.get("key") == "box":
            self.place.room = room
            self._keep_place()
            return Answer(True, words.stands_in("The box", room))
        line = self._line(args)
        if line is None or line.kind not in ("router", "fixed"):
            return Answer(False, NOT_NOW if line is None else words.NO_ROOM_THERE)
        try:
            self.homes.put(line.ident, room)
        except (OSError, ValueError):
            return Answer(False, words.NOT_SAVED)
        return Answer(True, words.stands_in(line.name, room))


__all__ = ["RoomOrders"]
