# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what it says of the walk through the rooms, beside the sentences that ``motion_words.py`` has
for the walk itself and for what it has shown. No promise: a walk says what it says of that day."""
from __future__ import annotations

from typing import Sequence

from core.radio.motion_ear_words import rooms as listed

INVITE = "Walk through your rooms once. Then the radar can say in which room something moves."
BEGIN, GO_ON, FINISH, DROP = "Begin", "Go on", "Finish with what there is", "Drop it"
WAITS = "The box stands somewhere else now. What it learned on the walk waits until it is back."
CHANGED = "The radio has changed since your walk. Walk through once more."
UNREAD = "Your walk could not be read. It was kept. Walk through once more."
ONE_MOMENT = "One moment."
NO_DRAFT = "There is no walk that waits."
WHAT = "Go on, finish it, or drop it?"
TOO_LITTLE = "That is too little to finish. Go into at least two rooms twice."
UNSAVED, AGAIN = "Your walk is not saved. The card may be full.", "Try again"

# Why a walk that was interrupted cannot go on.
ELSEWHERE = "The box stands somewhere else now, so the walk cannot go on."
OLD = "That is too long ago, so the walk cannot go on."
OTHER_LINES = "You watch other lines now, so the walk cannot go on."
IS_OFF = "Switch the radar on, and it can go on."
SOON = "Wait a moment, and it may go on."  # the radar has just begun, or the box does not know the time yet

# An ear that took part in the walk and is not where it was then.
EAR_FORGOTTEN = "An ear that took part in your walk is gone, so what it heard does not count any more. A new walk " \
                "through the rooms is worth it."


def ear_away(were: Sequence[str]) -> str:
    """``were``: the rooms in which these ears stood on the walk."""
    many = len(were) > 1
    return f"The ear{'s' * many} of {listed(were)} {'stand' if many else 'stands'} somewhere else now. What " \
           f"{'they' if many else 'it'} heard on your walk waits until {'they are' if many else 'it is'} back."


def interrupted(twice: int, why: str = "") -> str:
    """``twice``: so many rooms in which he was often enough. ``why``: it cannot go on."""
    been = "You have been in no room twice yet." if not twice else \
        f"You have been in {twice} room{'s' * (twice > 1)} twice."
    said = (been, why) if why in ("", SOON, IS_OFF) else (why,)
    return " ".join(filter(None, ("Your walk was interrupted.", *said)))
