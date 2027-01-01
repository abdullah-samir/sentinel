# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what is said of the places where the box stands and stood. ``room``: what the room of the place is
called now, "" when nobody has said in which room it is."""
from __future__ import annotations

UNSAVED = "The last change is not saved. The card may be full."
AGAIN = "Try again"
SAVED = "It is saved."
TRIES = "It is tried once more."
BOX_ROOM = "In which room does this box stand?"
FACES = "Does the box face the same way as before?"
FACES_YES = "The directions count again."
FACES_NO = "The directions of before are forgotten. Look round once, then they are right."
LOOK = "Look round once, then the directions are right."
NEW_PLACE = "Then this is a new place for the box."
TOO_LATE = "That can no longer be undone. Say in which room the box stands."
NO_ROOM = "The box has no room now."
WHICH_ANSWER = "Say yes or no."
# As a hint: the box thinks so, and the owner has not said it.
SEEMS_MOVED = "The box was moved, or so it seems. What it learned there waits."


def moved(room: str) -> str:
    return f"Was the box carried? What it learned {_in(room)} waits until it is back."


def still_there(room: str) -> str:
    """The second button of that question."""
    return f"No, it is still {'in ' + room if room else 'there'}"


def is_still(room: str) -> str:
    return f"The box is still {'in ' + room if room else 'there'}. All that it learned there counts."


def same(room: str) -> str:
    return f"Does the box stand in {room} again?" if room else "Does the box stand where it stood before?"


def back(room: str, walk: bool) -> str:
    return f"The box is back {'in ' + room if room else 'at its old place'}." + " Its walk counts again." * walk


def stands(room: str, left: str = "", learned: bool = False) -> str:
    """``left``: the room of the place from which it was carried just now, if it has ``learned`` something there."""
    return f"The box stands in {room} now." + (f" What it learned {_in(left)} waits." if learned else "")


def as_before(room: str) -> str:
    return f"The box stands {'in ' + room if room else 'there'} as before."


def _in(room: str) -> str:
    return f"in {room}" if room else "at its old place"


__all__ = ["AGAIN", "BOX_ROOM", "FACES", "FACES_NO", "FACES_YES", "LOOK", "NEW_PLACE", "NO_ROOM", "SAVED",
           "SEEMS_MOVED", "TOO_LATE", "TRIES", "UNSAVED", "WHICH_ANSWER", "as_before", "back", "is_still", "moved", "same",
           "stands", "still_there"]
