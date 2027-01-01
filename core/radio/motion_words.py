# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what it says. Plain words, and never more than was measured: a cloud is where
the waves change, not a person, and who keeps still is found only now and then, by their breath.

A *device* is a row of the page, a *line* one way to it: a router with two radios has two."""
from __future__ import annotations

import math
from typing import TYPE_CHECKING, Iterable, Mapping, Optional, Sequence, Tuple, Union

from core.radio.motion_cloud import Cloud
from core.radio.motion_lines import ROUTER, Line
from core.radio.motion_map import Spot, angle_of, apart
from core.radio.motion_people import Lesson, School
from core.radio.motion_rooms import Guess, Proof
from core.radio.motion_test import Trial

if TYPE_CHECKING:
    from core.radio.motion_one import Whole

STARTED = "Switched on."
OFF = "Switched off."
OFF_NOTED = "Switched off. What was noted stays in the records."
GOES_ON = "Goes on soon"
ALREADY = "It is on already."
SCAN = "It begins when the scan has ended."
NOT_NOW = "That device is not there now."
FIRST_ON = "Switch the radar on first, and wait until no scan runs."
NO_TEST = "There is no such step of the test."
NO_LESSON = "Choose a number of people from 0 to 9."
SHORT = "Too little was heard or moved in that minute, so it does not count. Try it again."
FORGOTTEN = "The examples are deleted."
TURNS = "Look round"
DISTURBED_WORD = "Disturbed"
DISTURBED = "Strong signals fill the band, from a microwave oven for example. Until they stop, " \
            "the radar cannot tell."
LOW_DISTURBED = "2.4 GHz is disturbed now, so only the lines on 5 GHz count."
JAMMED = "The jamming alarm has found a disturbance. Until it is over, the radar cannot tell."
IS_OFF = ("Switched off", "It is off until you switch it on.")
# What is shown while it runs: state, headline, why, level.
RUNNING = {
    "begins": ("waiting", "Listening", "The first answer comes in a few seconds.", "none"),
    "still": ("ok", "Quiet now", "", "none"),
    "moving": ("ok", "Movement now", "", "note"),
    "unsure": ("waiting", "Cannot tell now",
               "Too little was heard, or it is not clear yet. It goes on by itself.", "none"),
    "paused": ("waiting", "Paused", "The radar goes on by itself.", "none"),
}
PAUSED = {
    "scan": ("Paused by a scan", "The radar goes on by itself when the scan has ended."),
    "board": ("The board is silent", "The radar goes on by itself when the sensor board speaks "
              "again."),
    "restart": ("The board restarted", "Back in a few seconds. The radar still knows all that it "
                "has learned."),
    "carried": ("The box is carried", "Find it or Reach test is running. The radar goes on by "
                "itself afterwards."),
}
# The one thing that would give more.
HINTS = {
    "none": "The box is not on a Wi-Fi, so it only listens. Connect it to one on channel {on}: "
            "then it can ask the devices there and hears much more.",
    "cable": "The box is connected by cable, so it only listens. On a Wi-Fi on channel {on} it can "
             "ask the devices there and hears much more.",
    "five": "The Wi-Fi of the box is on 5 GHz, which the sensor board cannot hear. On 2.4 GHz your "
            "devices help, too.",
    "channel": "The Wi-Fi of the box is on channel {own}, the sensor board on {on}. Set the router "
               "to channel {on}, and your devices help, too.",
    "scope": "Your router is outside the lab scope, so the box only listens. Add this network "
             "to the scope, and your devices help, too.",
    "pings": "The box cannot ask all devices by itself, so only the router is asked.",
    "old": "The radio addition on the board measures only the router. With the newer one all "
           "devices help.",
    "alone": "Only the router is heard. Every other device on this Wi-Fi that is switched on "
             "helps.",
    "ears": "The sensor board hears badly here, so many devices are missed. The Ear check says "
            "what helps.",
    "moved": "The box was moved. Press \"Look round\" again: the directions are not known any "
             "more.",
    "round": "Press \"Look round\" once and turn with the box: then the radar knows the "
             "directions.",
}
_SIDES = ("in front of the box", "in front, to the right", "to the right", "behind, to the right",
          "behind the box", "behind, to the left", "to the left", "in front, to the left")


# The two ears: the sensor board on 2.4 GHz, the Pi's own Wi-Fi chip on 5 GHz.
BANDS = {"both": "Both bands count now.", "2.4": "Only 2.4 GHz counts now.",
         "5": "Only 5 GHz counts now."}
NO_BAND = "There is no such band."
FIVE_STARTS = "The ear for 5 GHz starts. That takes some seconds."
FIVE_SEARCHES = "The built-in Wi-Fi looks for your network on 5 GHz."
FIVE_OFFLINE = "The box has no connection, so its built-in Wi-Fi is left free to find one."
FIVE_WHERE = "Your network was not heard on 5 GHz yet. It is looked for again by itself."


def five_hears(channel: int, a_second: int) -> str:
    many = "1 measurement" if a_second == 1 else f"{a_second} measurements"
    return f"On 5 GHz it listens on channel {channel}: {many} a second."


def five_waits(why: str) -> str:
    """``why``: a sentence of the program that has the chip."""
    return f"{why} The ear for 5 GHz tries it again by itself."


def goes_on_in(seconds: float, broken: bool) -> str:
    """It was on when the program or the box ended, or when something went wrong (``broken``)."""
    n = math.ceil(seconds / 60)
    why = "Something went wrong" if broken else "It started again"
    return "It was on before, so it goes on in a moment." if not n else \
        f"{why} several times, so it waits {n} more minute{'s' * (n != 1)}."


def falls(n: int, share: int) -> str:
    """How well the radar gets on with a board that restarts."""
    return f"The board restarted {'once' if n == 1 else f'{n} times'} in the last hour. The radar " \
           f"listened {share} % of that time."


def unread(files: Iterable[str]) -> str:
    return " ".join(f"{LISTS[name]} could not be read. It was kept." for name in files if name in LISTS)


def kept(knew: int, here: bool, saved: Optional[int]) -> str:
    """Of what the signal chain has learned about the devices."""
    if knew:
        return f"It still knew {knew} device{'s' * (knew != 1)}, so nothing had to be learned again."
    if not here:
        return ""
    return "What it has learned here is saved." if saved is not None else \
        "What it learns here is saved after two minutes."


def lesson(now: Lesson) -> str:
    """What to do in this minute."""
    if now.label == 0:
        do = "Everybody leaves, or keeps still."
    else:
        do = "One person walks about." if now.label == 1 else f"{now.label} people walk about."
    return f"{do} One minute, round {now.turn} of 2."


def next_lesson(school: School) -> str:
    if school.gone:
        return "More phones are carried than people were counted, so the numbers are not used " \
               "any more. Teach it again."
    missing = sorted(school.rounds[0].keys() - school.rounds[1].keys())
    if len(school.rounds[0]) < 2:
        return "Now the same with another number."
    if missing:
        return f"Add one more, or begin the second round, the examination, with: {missing[0]}."
    return exam(school)


def exam(school: School) -> str:
    """What came of the examination."""
    said = school.exam
    if said is None:
        return ""
    if school.gone:
        return next_lesson(school)
    if said.ok:
        return f"Passed: {said.words}."
    worst = "1 person" if said.worst == 1 else f"{said.worst} people"
    return f"Not passed: too often wrong with {worst}. So nothing is said about it here. Other " \
           "places for the box may be better."


def people(n: int, most: bool) -> str:
    """``most``: more were never taught, so it can be more."""
    return f"{n} {'person' if n == 1 else 'people'} or more moving" if most else \
        f"About {n} {'person' if n == 1 else 'people'} moving"


# --- which room --------------------------------------------------------------------------------
WALK_INVITE = "Walk through your rooms once, and it can tell which one."
WALK_MOVED = "The box was moved, so the walk through your rooms does not count any more. Walk " \
             "through them once again."
WALK_OTHER_LINES = "It names no room now: the walk was made with other devices than those you watch."
WALK_FIRST = "Stop the walk through the rooms first."
NO_SUCH_ROOM = "That room is not part of this walk."
NOT_BACK = "There is nothing to take back."
WAIT_PAUSED = "The radar is paused. Tap the room again when it goes on."
NO_ROOM_THERE = "Only a device that stands somewhere has a room."
WALK_NO_LINES = "It needs at least two devices that stand somewhere and are heard now."
NO_WALK = "No walk is going on."
WALK_FORGOTTEN = "What it learned on the walks is forgotten. The rooms of the devices stay."
UNSURE = "Not sure which room."
MANY_VISITS = 20                           # so many had the invented walks of which two of three passed;
#                                            with 7 only 8 of 44 did (box alone, 8 devices)
CLOSE = .25                                # the second room is told from here on


def stands_in(name: str, room: str) -> str:
    return f"{name}: {room}." if room else f"{name} has no room now."


def close(guess: Optional[Guess]) -> str:
    """The second likely room when it is nearly as likely, else ""."""
    return guess.second if guess and guess.second_sure >= CLOSE else ""


def likely(guess: Guess) -> str:
    other = close(guess)
    return f"{guess.room}, likely, or {other}." if other else f"{guess.room}, likely."


def walk(here: str, waits: bool, paused: bool, enough: bool, missed: str) -> str:
    """What to do now. ``here``: the room that was tapped; ``waits``: a visit was ended by a pause;
    ``missed``: the last visit was in this room, and too little was noticed there."""
    if paused:
        return "The radar is paused. When it goes on, tap the room that you are in."
    if missed:
        return f"Too little was noticed in {missed}. Walk about there a little longer."
    if waits and not here:
        return "Paused. Tap the room that you are in, and it goes on."
    if not here:
        return "Tap the room that you are in."
    return "You can press Done now. Three visits of each room or more are better." if enough else \
        "Walk about as usual. Tap the room when you go in."


def often(share: float) -> str:
    """How much of the time, in words. Never more than it was."""
    return next(said for least, said in (
        (.9, "nearly always"), (.7, "about three quarters of the time"),
        (.45, "about half of the time"), (.29, "about a third of the time"),
        (.2, "about a quarter of the time"), (0, "only now and then")) if share >= least)


def proved(proof: Proof) -> Tuple[str, str]:
    """What came of the walk, beside chance, and what follows from it."""
    said = f"Right in {proof.right} of {proof.of} looks of your walk. Always saying " \
           f"{proof.always_room} would be right in {proof.always}."
    if proof.limit is None and proof.visits < MANY_VISITS:
        return said, "That is not enough to tell your rooms apart, so it names none. Another walk is " \
                     "added to this one and may help. It goes on showing what is near."
    if proof.limit is None:
        return said, "The box alone cannot tell your rooms apart. It goes on showing what is near."
    return said, f"From now on it names a room when it is sure, {often(proof.speaks / proof.of)}."


def when_sure(proof: Proof) -> str:
    few = "After so few visits perhaps much less: another walk is added to this one." \
        if proof.visits < MANY_VISITS else ""
    return "" if proof.limit is None else (
        f"When it was sure enough to name a room, it was right in {proof.speaks_right} of "
        f"{proof.speaks} looks. On other days it is right less often. {few}").strip()


def proved_short(proof: Proof) -> str:
    """For the panel."""
    return f"Rooms: right in {proof.right} of {proof.of} looks, always one room: {proof.always}." + (
        "" if proof.limit is not None else " Too little, so it names none.")


# --- what the signal chain hears -------------------------------------------------------------
SPEED = {"slow": "slowly", "walk": "walking", "quick": "quickly"}
SIGNALS = {
    "none": "",
    "learns": "Movement is seen already. Somebody who keeps still can be found by their breath after "
              "a calm minute{more}.",
    "on": "",
    "waits": "The part that listens for breath has stopped. It starts again by itself.",
    "cannot": "The part that listens for breath does not run on this box. The rest works without "
              "it."}


def signals(state: str, breath_in: Optional[int]) -> str:
    """``breath_in``: so many seconds until a breath can be heard; after a restart that is over."""
    return SIGNALS[state].format(more=f": {breath_in} s more" if breath_in else "")


NO_BREATH = "No breathing found near the lines. Somebody may still be there."
NO_BREATH_WATCHED = "No breathing found near the lines you watch. Somebody may still be there."


def keeps_still(rate: float, near: Union[Line, "Whole"]) -> str:
    return f"Somebody keeps still near the line to {named(near)}, about {rate:.0f} breaths a " \
           "minute."


def turns(near: Sequence[Union[Line, "Whole"]]) -> str:
    """Something that only turns or swings steadily is no movement."""
    if not near:
        return ""
    lines = " and ".join(named(x) for x in near[:2])
    return f"Something turns steadily near the line{'s' * (len(near) > 1)} to {lines}, perhaps a " \
           "fan. It does not count as movement."


def many(least: int, moves: bool, still: int, phones: int, speed: Optional[str]) -> str:
    """How many people at least, and from what that is known. One person disturbs many lines at
    once, so movement in two places is not two people."""
    if not least:
        return "Nothing to count now."
    who = ["one moves" + (f" ({SPEED[speed]})" if speed == "walk" else f" {SPEED[speed]}"
                          if speed else "")] if moves else []
    if still and least >= still + moves:
        who.append("one keeps still" if still == 1 else f"{still} keep still")
    if phones:
        who.append("1 phone seems to be carried" if phones == 1 else
                   f"{phones} phones seem to be carried")
    return f"At least {least}" + (f": {', '.join(who)}" if who else "")


# --- "Test it" -------------------------------------------------------------------------------
TEST = {
    "alone": "Everybody leaves the room, and the box stays.",
    "still": "Sit down a few steps from the box and keep still for two minutes.",
    "walk": "Walk about in the room as you usually do.",
    "two": "For two people. Both keep still for a minute. Then one of you walks about, best in the "
           "next room, and the other one stays seated."}
TESTED = {"alone": "in the empty room", "still": "while somebody kept still",
          "walk": "while somebody walked", "two": "at finding two people"}
TEST_ALL = "Every step is done. Press one to try it again."


def test(trial: Trial) -> str:
    """What to do now, or what came of it."""
    if trial.now:
        return TEST[trial.now.what]
    return " ".join(filter(None, (tested(trial), "" if trial.next else TEST_ALL)))


def tested(trial: Trial) -> str:
    """"Right in 9 of 10 in the empty room, in 10 of 10 while somebody walked."""
    said = [f"in {r} of {n} {TESTED[what]}" for what, (r, n) in trial.results.items()]
    return f"Right {', '.join(said)}." if said else ""


# --- the choice of devices ---------------------------------------------------------------------
SIMPLE_ON = "The board's simple measure helps out again. That brings more false movement."
SIMPLE_OFF = "Only the signal processing decides now."
NOT_SAVED = "That could not be saved."
# Files that could not be read when they were to be written: they were put aside (``files.spare``).
LISTS = {"device_names": "The list of names", "places": "The list of places", "rooms": "The list of rooms",
         "device_bonds": "The list of devices with several entries", "outposts": "The list of extra ears",
         "floor-plan": "The plan", "motion-place": "What was known of the place of the box",
         "motion-stands": "The list of places of the box", "motion-watch": "Your choice of devices",
         "motion-more": "Your choice of rooms and devices", "draft": "Your interrupted walk"}
ANSWERED = "That question is gone."
NO_ANSWER = "Answer it with one of its buttons."
# Without the simple score, for as long as nothing can be said:
LEARNING = ("Still learning, {n} %", "The signal processing gets to know the noise of each line "
            "first, for a minute or two. A line counts as soon as it is known.")
NO_CHAIN = {
    "none": ("No raw waves", "The sensor board sends no raw waves, so nothing can be calculated."),
    "waits": ("The signal processing is not running", "It has stopped and starts again by itself. "
              "Until then nothing is said about movement."),
    "cannot": ("The signal processing is not running", "It does not run on this box. The old "
               "simple measure can be switched on instead, under Set up.")}
NO_CHOICE = "That is no choice of devices."
NOTHING_LEFT = "No line is left"
CHOOSE_ONE = "Choose at least one."
ONLY_PHONES = "What is carried about says nothing about the place. Choose a device that stands."
NOT_HEARD = "What you chose is not heard now. It counts again as soon as it is."
OTHER_LINES = "The examples were made with other devices. Watch those again, or forget the examples."


# --- several entries that are one device (motion_one) --------------------------------------
STRANGER = "This belongs to another network."
NOT_ONE = "That is no device of several entries."
APART, OUT = "Taken apart. Each has its old name and room again.", "Taken out. It has its old name and room again."
NOT_AGAIN = "Good. The box will not ask again."
TOO_LATE = "That was too long ago."
BOTH_BUTTONS = ("Make them one", "No")
TWO_BUTTONS = ("Take apart", "Leave them together")


def and_(names: Sequence[str]) -> str:
    return " and ".join(filter(None, (", ".join(names[:-1]), names[-1]))) if names else ""


def are_one(name: str, lines: int) -> str:
    return f"{name} is one device now, with {lines} line{'s' * (lines != 1)}."


def look_like_one(names: Sequence[str], why: str) -> str:
    return f"{and_(names)} look like one device. {why}"


def stand_apart(names: Sequence[str], rooms: Sequence[str]) -> str:
    """Before they are put together: ``names[i]`` stands in ``rooms[i]``."""
    first, *others = [f"{name} is in {room}" for name, room in zip(names, rooms)]
    return f"{and_([first, *others])}. One device has one room."


def may_be_two(name: str, why: str) -> str:
    """Of a device that a person has put together. The first sentence is the question."""
    return f"{name} may be two boxes. {why}"


def is_called(name: str) -> str:
    return f"It is called {name} now."


# --- devices that are asked more often (motion_more) -------------------------------------
MORE_OUT = "{name} is left out now. Take it back first."
MORE_ROUTER = "The router sends with every question to anybody, so it is heard most of all already."
MORE_ELSEWHERE = "The box is connected to another access point, so it cannot ask this one more often."
MORE_NO_IP = "{name} has no known address, so it cannot be asked."
MORE_ALONE = "{name} is on the list of devices to leave alone, so it gets no questions."
MORE_MANY = "{n} devices are asked more often already. Set one of them back to usual first."
MORE_WARN = {
    "phone": "This one runs on a battery. Being asked often keeps it awake and empties it sooner. "
             "Ask it more often all the same?",
    "sleeps": "It sleeps between its answers. More questions may bring little, and if it runs on a "
              "battery they empty it sooner."}
MORE_WHY = {
    "late": "Its answers came late, so it is asked as usual again. Next try in {left}.",
    "away": "Some of its answers stayed away, so it is asked as usual again. Next try in {left}.",
    "silent": "It stopped answering, so it is asked as usual again. Next try in {left}.",
    "fall": "The sensor board has just restarted, so everybody is asked as usual. Goes on in "
            "{left}.",
    "full": "The air is very full, so everybody is asked as usual until it is calmer."}


def asked_more(name: str, on: bool, phone: bool) -> str:
    if not on:
        return f"{name} is asked as usual again."
    return f"{name} is asked more often from now on." + (
        " It is carried about and runs on a battery, so only a little more." if phone else "")


def more_now(state: str, why: str, left: float, heard: int) -> str:
    """One sentence for the card of a device. ``state`` "off": it is asked as everybody is."""
    if state == "off":
        return f"{heard} answer{'s' * (heard != 1)} a second now."
    if why in MORE_WHY:
        return MORE_WHY[why].format(left=lasts(left))
    if state == "up":
        return f"Going up step by step. {heard} answers a second now."
    if state == "little":
        return f"No more than {heard} answers a second arrive, so it is not asked more than that."
    if state == "bears":
        return f"{heard} answers a second now. When it was asked more than that, it answered badly."
    if state == "fewer":
        return f"{heard} answers a second now. There is no room for more while the others get theirs."
    if state == "more":
        return f"Asked more often. {heard} answers a second now."
    return f"{heard} answers a second now. That is what everybody gets here."


def lasts(seconds: float) -> str:
    if seconds < 90:
        return f"{max(1, round(seconds))} s"
    return f"{round(seconds / 60)} min" if seconds < 5400 else f"{round(seconds / 3600)} h"


def watching(on: int, of: int) -> str:
    """How many devices count."""
    return f"Watching all {of} devices" if on == of and of != 1 else \
        f"Watching {on} of {of} device{'s' * (of != 1)}"


def quiet_on(measured: int, watched: int) -> str:
    """Never "Quiet now" when somebody watches only a part of the place."""
    if watched == 1:
        return "Quiet on the device you watch"
    if measured < watched:
        return f"Quiet on {measured} of the {watched} devices you watch"
    return f"Quiet on the {watched} devices you watch"


def chosen(on: int, of: int, hand: int, none: str) -> str:
    """The answer to a choice. ``hand``: so many are left out by hand and stay so."""
    if none:
        return f"{NOTHING_LEFT}. {none}"
    more = f" {hand} {'is' if hand == 1 else 'are'} left out by hand." if hand else ""
    return f"{watching(on, of)}.{more}"


def side(angle: float) -> str:
    return _SIDES[round(angle / 45) % 8]


def named(x: Union[Line, "Whole"]) -> str:
    """"lamp (Kitchen)"."""
    name = "the router" if x.key == ROUTER and x.name in ("", "Router", "Access point") else x.name
    return f"{name} ({x.room})" if x.room else name


def direction(clouds: Sequence[Cloud], fixed: Mapping[str, Tuple[Union[Line, "Whole"], Spot]]) -> str:
    """Which lines are disturbed most, in one sentence. Left and right only when somebody has turned
    round with the box. It is said of the lines and not of who moves: walls throw the waves back, so
    in invented rooms the cloud lay on the side of whoever walked in only 54 to 63 of 100 seconds."""
    known = {k: v for k, v in fixed.items() if v[1].known}
    if not known:
        hot = sorted((v[0] for v in fixed.values() if v[0].share and v[0].share > 1 / 3),
                     key=lambda x: -(x.share or 0))[:2]
        # Not "between": what moves elsewhere in the room bends the line, too.
        return f"Near the line{'s' * (len(hot) > 1)} to " \
               f"{' and '.join(named(x) for x in hot)}." if hot else ""
    said = []
    for c in clouds:
        angle = angle_of(c.x, c.y)
        x, s = min(known.values(), key=lambda v: apart(angle, angle_of(v[1].x, v[1].y)))
        near = "" if apart(angle, angle_of(s.x, s.y)) > 30 else f", towards {named(x)}"
        said.append("all around the box" if (c.x ** 2 + c.y ** 2) ** .5 < .15 else side(angle) + near)
    return f"The lines {'; '.join(dict.fromkeys(said))}." if said else ""
