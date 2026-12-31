# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what it says of its extra ears. The steps of the set-up and the state of an ear
have their sentences where they are known: ``outpost_kit.py`` and ``outposts.py``."""
from __future__ import annotations

from typing import Sequence

NOT_HERE = "It is not in the network that the box is in now."
IN_A_MINUTE = "In a minute it is known whether the place is good."
SWITCH_ON = "Switch the radar on: a minute later it is known whether the place is good."
WALK_NEXT = "When all ears stand in their places, walk through your rooms once more: only then they count " \
            "for the rooms."
NO_EAR = "There is no such ear any more."
NO_ROOM = "Choose the room first."

# On the page, under "How it works".
GUIDE = (
    ("What it is", "A second small board in another room. It is in your Wi-Fi like every other "
     "device, listens there to the waves of your own devices, and tells the box how they arrive. It "
     "keeps nothing of what they say, and it listens neither to phones nor to other networks."),
    ("What you need", "An ESP32-S3 board with the module WROOM-1, best the one called N16R8, with at "
     "least 4 MB of flash. Not one with the module WROOM-2. A USB cable that carries data, and a "
     "phone charger for its room."),
    ("How it goes", "Press \"Add an ear\" and plug the new board into this box; the sensor board stays "
     "where it is. Choose the room, wait until the board is written, and plug it into the charger "
     "in its room. After a minute this page says whether the place is good. Without the button the "
     "box's helper for it is missing: deploy/README.md says how to install it."),
    ("Where it stands well", "Rather high, not behind a television or a cupboard, and where it hears "
     "at least half of the devices that keep their place. Never beside a fan, an air conditioner or "
     "a washing machine: what turns or shakes looks like movement. After a fan had started in an "
     "empty invented flat, movement was told in 5 of 100 looks of the next 7 minutes with the box "
     "alone, in 22 with one ear and in 42 with three. Later it was quiet."),
    ("What is known of it", "It was not tried on a real board yet. In 12 invented flats and after "
     "one walk through the rooms, the likeliest room was the right one in 49 of 100 looks with the "
     "box alone, in 68 with one ear and in 71 with two. In 12 other invented flats, with thick "
     "walls and few answers, it was 28, 50 and 57. Always saying the largest room was right in 37 "
     "and in 32. Right means: the room in which somebody was one and a half seconds before, for so "
     "long the answer takes. So the first ear helps much, a second one little more. A room that is "
     "named is right less often than the walk promised: in 24 harder invented flats, with two "
     "ears, in 67 of 100 looks instead of 84."),
)

# Of the walk through the rooms, beside its result.
EAR_GONE = "An ear that took part in your walk was moved or forgotten, so what it heard then does " \
           "not count any more. A new walk through the rooms is worth it."


def forgotten(room: str) -> str:
    return f"The ear in {room} is forgotten. It is told to delete the password of your Wi-Fi."


def leaving(room: str) -> str:
    """It was forgotten, but nobody could tell it so yet."""
    return f"The ear that was in {room} still has the password of your Wi-Fi, because the box " \
           "cannot reach it. Plug it in once, and it is told to delete it. If you do not have it " \
           "any more, give your Wi-Fi a new password."


def rooms(names: Sequence[str]) -> str:
    return " and ".join(filter(None, (", ".join(names[:-1]), names[-1]))) if names else ""


def alone(names: Sequence[str]) -> str:
    """Only these ears show the movement."""
    who = f"The ear in {names[0]} shows" if len(names) == 1 else f"The ears in {rooms(names)} show"
    return f"{who} it, the box's own lines do not. How often that is right has not been measured " \
           "yet, so there is no percentage."


ONLY_EARS = "Only lines of the extra ears count now. How often they are right has not been " \
            "measured yet."


def new_since_walk(names: Sequence[str]) -> str:
    """Ears that came after the walk."""
    many = len(names) > 1
    return f"The ear{'s' * many} in {rooms(names)} came after your walk. " \
           f"{'They count' if many else 'It counts'} for the rooms from the next walk on."


def without(right: int, of: int, before: int) -> str:
    """The same walk with the box alone (``right``), beside that with the ears (``before``)."""
    said = f"With the box alone it would have been {right} of {of}"
    return f"{said}." if before > right else \
        f"{said}, so the ears did not help. Try other places for them."


NOT_WITH_THEM = "Also with the ears the box cannot tell your rooms apart. It goes on showing " \
                "what is near."


def short_without(right: int, of: int) -> str:
    """The same for the panel."""
    return f" Without ears {right} of {of}."
