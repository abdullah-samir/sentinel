# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what it says of the rooms. How the box stands to each of them, which are watched, what becomes
of one that is deleted or joined to another, and to which home a new network belongs.

Two promises are kept here. A room that somebody watches is never called quiet while anything moves: in many of
the seconds in which somebody is there the box does not name it. And no chance of a room is ever a number, only
what the walk through this home has shown."""
from __future__ import annotations

from typing import Sequence, Tuple

from core.radio.motion_told import ALL, ELSEWHERE, HERE, LIKELY, UNSURE


def listed(names: Sequence[str], last: str = "or") -> str:
    """"Study, Kitchen or Hall"."""
    return f" {last} ".join(filter(None, (", ".join(names[:-1]), names[-1]))) if names else ""


# --- where something moves ------------------------------------------------------------------------------
def where(named: str, also: Sequence[str]) -> str:
    """The rooms that are lit, in words, "" for none. ``named``: the one that the radar names."""
    if named:
        return f"{named}, likely." + (f" Or {listed(also)}." if also else "")
    return f"Not sure: {listed(also)}." if also else ""


NOT_SURE = "Not sure in which room."

# --- how the box stands to a room (motion_room_state) -----------------------------------------------------
STANDS_HERE = "The box stands here."
PROBABLY = {1: "Not tested yet. Movement here is probably noticed.",
            3: "Not tested yet. Movement here is probably often missed."}     # by the nearest ring
NOT_KNOWN = "Not known. Walk through the rooms once."
ONE_MOMENT = "One moment."                 # the walk is being read, or examined
OTHER_PLACE = "Not known here. The walk was made from another place."
NOT_WALKED = "Not on your walk, so it is never named."
NOT_COUNTED = "It was on your walk. How often movement was noticed was not counted then."
HARDLY_APART = "It could hardly tell it from the other rooms."
TOO_LITTLE = "That was too little, so it is never named."
ONCE_MORE = "Walk through the rooms once more."


def noticed(yes: int, of: int) -> str:
    return f"Noticed in {yes} of {of} seconds on your walk."


def device_helps(room: str) -> str:
    return f"A device that stands in {room} and is always on would help."


def ear_helps(room: str) -> str:
    return f"An extra ear in {room} would help most."


# --- watching some of them (motion_told) --------------------------------------------------------------------
MOVEMENT, QUIET = "Movement now", "Quiet"
NOT_APART = "It cannot tell your rooms apart yet, so every movement is told."


def told(state: str, room: str, maybe: Sequence[str], named: str, also: Sequence[str], likely: bool
         ) -> Tuple[str, str]:
    """The large word and the small one beside it. ``room``: the watched one that is named; ``maybe``: watched ones
    that are lit; ``named``, ``also``: all that are lit; ``likely``: is what is only likely told, too?"""
    if state == HERE:
        return f"Movement in {room}", ""
    if state == LIKELY:
        some = listed(maybe)
        if likely:
            return f"Movement, perhaps in {some}", ""
        if named and named not in maybe:               # the plan shows another one as the likely room in this second
            return "Movement", where(named, [*maybe, *(r for r in also if r not in maybe)])
        return "Movement", f"Not sure in which room. It may be {some}."
    if state == ELSEWHERE:
        return "Movement elsewhere", f"{named}, likely" if named else where("", also)
    if state == UNSURE:
        return "Movement", "It cannot say in which room."
    return (MOVEMENT, NOT_APART) if state == ALL else (QUIET, "")


def on_the_walk(there: Tuple[int, int], elsewhere: Tuple[int, int]) -> str:
    """How often a watched room was named on the walk of this home: (so often, of so many looks). A walk is easier
    than life: in 6 invented flats it was 86 of 100 looks there and later 59 of 100 seconds, elsewhere 3 and later 9."""
    return f"On your walk: {there[0]} of {there[1]} looks there, {elsewhere[0]} of {elsewhere[1]} elsewhere. " \
           "In daily life less there, more elsewhere."


WHOLE = "The whole home is told."
WALK_IT = "Walk through it first."
ONE_ROOM = "With one room there is nothing to choose, so every movement is told."


def only(names: Sequence[str], walked: bool = True) -> str:
    """``walked``: without a walk that counts the rooms are chosen, but every movement is told."""
    if names and not walked:
        return f"{listed(names, 'and')} {'is' if len(names) == 1 else 'are'} chosen. {NOT_APART}"
    return f"Only {listed(names, 'and')} {'is' if len(names) == 1 else 'are'} told." if names else WHOLE


# --- rooms are changed ----------------------------------------------------------------------------------------
FINISH_FIRST = "Finish the walk first."
CHOOSE_FOR_BOX = "Choose a room for the box."


def added(name: str) -> str:
    return f"{name} is in the list now."


def renamed(name: str) -> str:
    return f"It is called {name} now."


def stands(name: str, room: str) -> str:
    return f"{name} stands in {room} now." if room else f"{name} has no room now."


def ear_there(room: str) -> str:
    return f"An extra ear stands in {room}. Say first where it stands now."


def ask_delete(room: str, box: bool, devices: int) -> str:
    who = listed([*(["This box"] if box else []),
                  *([f"{devices} device{'s' * (devices != 1)}"] if devices else [])], "and")
    return f"Delete {room}? {who} will stand in no room. The radar will not name it any more. You can bring it back."


def deleted(room: str, alone: bool) -> str:
    """``alone``: it was the only one that somebody watched."""
    return f"{room} is deleted, so the whole home is told again." if alone else f"{room} is deleted."


def ask_join(room: str, into: str) -> str:
    return f"Put {room} into {into}? They become one room. You can undo this."


def joined(room: str, into: str) -> str:
    return f"{room} is part of {into} now."


# --- the homes --------------------------------------------------------------------------------------------------
NEW_PLACE = "This is a new place for the box. At home behind a new router? Then its rooms, plan and walk come back."
SAME_HOME, ANOTHER = "It is the same home", "Another place"
JOINED = "New router, same home."
ALL_BACK = "Rooms, plan and walk are back."
PLAN_STAYS = "Rooms and walk are back. The plan that was drawn here meanwhile could not be saved."
OF_ITS_OWN = "This place has rooms of its own now. Those of the other one wait until the box is back there."
HAS_ITS_OWN = "This place has rooms of its own already."
NO_OTHER = "There is no other place to forget."
FORGOTTEN = "That place is forgotten."
FORGET_IT = "Forget it"


def ask_forget(rooms: Sequence[str]) -> str:
    has = f"It has {len(rooms)} room{'s' * (len(rooms) != 1)}: {listed(rooms, 'and')}. " if rooms else ""
    return f"Forget the place used longest ago? {has}This cannot be taken back."


def ear_of(rooms: Sequence[str]) -> str:
    return f"An extra ear belongs to that place, in {listed(rooms, 'and')}. Forget the ear first."

