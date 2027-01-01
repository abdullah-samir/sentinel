# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: how sure it is of what it says, in percent, and how exact it is known to be.

The signal chain knows how unlikely it is that noise alone looks like this. That is no percentage
that a person can use: 1 in 10 million sounds like certainty, but somebody who shifts on his chair
is not noise either. So the percentages here were counted on recordings: when the evidence was as
strong as it is now, in how many of 100 seconds was somebody really walking? Walking and not walking
count as equally likely, because nobody knows how often people walk in a place.

The curve was made from one part of the recordings and tried on others that were kept apart
(``PROVEN``). What has only been tried with invented people gets no percentage at all.

"Quiet now" has a number of another kind. That nobody walks cannot be measured. But it is known how
often somebody who walked was noticed on a line with so many waves a second.

Who has pressed "Test it" knows more than any recording from elsewhere: his result counts more.
``KNOWN`` is the table "How exact is it?", the only place where these numbers stand. A new test
changes its line here, and in ``deploy/MOVEMENT-RADAR.md``, which a test compares with it.
"""
from __future__ import annotations

from collections import deque
from typing import Deque, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

THINGS = ("word", "many", "where", "still", "speed", "machine")
LEAST, MOST = 50, 99                       # what is said is never less sure, and never certain

# --- something moves ----------------------------------------------------------------------
# From this evidence on: so many percent. The evidence is the number of zeros of the chance that
# noise alone looks like it; from 7 on the chain says movement. The strongest of the last HOLD_S
# seconds counts, because the word stays for some calm seconds, too.
#
# Counted on 27 December 2026 on recordings with the chip of our board, asked 4 to 30 times a
# second. Moving: 13 times somebody walked. Not moving: our own board by night and early in the
# morning, empty rooms, people who sit, and people who sit and stand beside a router with two
# antennas. Each of these kinds counts alike. Then tried on 16 recordings in three other rooms
# that were kept apart: right in 79, 89, 91 and 98 of 100 seconds.
CURVE: Tuple[Tuple[float, int], ...] = ((7, 65), (9, 80), (40, 92), (60, 95))
HOLD_S = 6

# --- nothing moves ------------------------------------------------------------------------
# How good a line is (front.py: the smallest change that shows within a second), and in how many
# of 100 pieces of six seconds somebody who walked there was noticed. It counts from RATE waves a
# second on, when the line knows its noise. Fitted on 23 pairs of recordings, sits and then walks:
# 99 and 61. Tried on 21 others that were kept apart: 100 and 57. Weaker lines than the last were
# in none of them.
WALKS: Tuple[Tuple[float, int], ...] = ((.9, 95), (.47, 60))
RATE, KNOWS = 1.4, .9
OF_TEN = 90                                # never "in 10 of 10 cases"
AGAIN = 7                                  # so far off, and the tenth that is shown changes

# --- somebody keeps still -------------------------------------------------------------------
# While nothing moved, a breath was told in 4 of 100 seconds in which somebody sat there (21
# recordings that were kept apart), and never in 192 minutes of quiet nights and empty rooms. That
# little quiet shows no more (95 in 100) than that it is right in 68 of 100.
BREATH = 70

OWN = 5                                    # so many pieces of his own test weigh as much as this
TESTS = {"moving": ("alone", "walk"), "still": ("walk",), "breath": ("alone",)}
Trials = Mapping[str, Tuple[int, int]]     # step of "Test it": right, of


def step_of(evidence: float) -> int:
    """The place in the curve, -1: too weak to be movement."""
    return sum(evidence >= at for at, _ in CURVE) - 1


def of_walks(lines: Sequence[Sequence[float]]) -> Tuple[Optional[float], int]:
    """In how many of 100 cases a walk near one of these lines would show, and how many lines that
    are. ``lines``: waves a second, share of the noise that is known, how good it is. It is the
    middle of the lines and not more for many: who walks beside one may be far from all others."""
    seen = [next(much for least, much in WALKS if good >= least) for rate, learned, good in lines
            if rate >= RATE and learned >= KNOWS and good >= WALKS[-1][0]]
    return (sum(seen) / len(seen) if seen else None), len(seen)


def own(trials: Trials, what: str) -> Tuple[int, int]:
    """What his own test says about it: right, of."""
    got = [trials[s] for s in TESTS[what] if s in trials]
    return sum(r for r, _ in got), sum(n for _, n in got)


def with_own(percent: float, trials: Trials, what: str) -> int:
    """The number from the recordings and his own test, which counts more from its sixth piece on."""
    right, of = own(trials, what)
    return max(LEAST, min(MOST, round((OWN * percent + 100 * right) / (OWN + of))))


class Sure:
    """What stands beside the words. It changes once a second, and by one step of the curve."""

    def __init__(self) -> None:
        self.said: Dict[str, Optional[int]] = dict.fromkeys(THINGS)
        self.evidence: Optional[float] = None      # now; None: the chain says nothing
        self.say = ""
        self._last: Deque[Tuple[float, bool]] = deque(maxlen=HOLD_S)
        self.now = ""                      # the word that the numbers belong to
        self._step = self._tenth = 0
        self._most, self._sees = 0.0, False

    def hear(self, evidence: Optional[float], moving: bool) -> None:
        """An answer of the chain; there are two in a second."""
        self.evidence = evidence
        self._most, self._sees = max(self._most, evidence or 0.0), self._sees or moving

    def second(self, now: str, lines: Sequence[Sequence[float]], breaths: int, least: int,
               trials: Trials, five: bool = False, instead: str = "") -> None:
        """One second is over. ``now``: "moving", "still", or anything else: nothing is said.
        ``five``: only lines of 5 GHz say something. No recording tells how often they are right, so
        there is no percentage; ``lines`` and ``breaths`` are without them. ``instead``: only extra
        ears say something, and for the same reason this sentence stands where the percentage would
        be."""
        self._last.append((self._most, self._sees))
        self._most, self._sees = 0.0, False
        begins, self.now = now != self.now, now
        word, still, say = None, None, []
        if now == "moving":
            word = self._moves(begins, trials)
            say.append(f"About {word} % for movement, estimated." if word else
                       instead or (NO_FIVE if five else NO_PERCENT))
        elif now == "still":
            percent, many = of_walks(lines)
            word = self._quiet(begins, with_own(percent, trials, "still")) if many else None
            these = f"these {many} lines" if many > 1 else "this one line"
            say.append(f"A walk near {these} would show in about {word // 10} of 10 cases, "
                       "estimated." if word else instead or (FIVE_ALONE if five else NO_LINE))
            if breaths:                    # beside a movement it was only tried in invented rooms
                still = with_own(BREATH, trials, "breath")
                say.append(f"That somebody keeps still: about {still} %.")
        right, of = own(trials, now) if now in TESTS else (0, 0)
        if of:
            say.append(f"In your own test here: right in {right} of {of}." if now == "moving" else
                       f"In your own test here {right} of {of} showed.")
        self.said.update(word=word, still=still,
                         many=(word if now == "moving" else still) if least == 1 else None)
        self.say = " ".join(say)

    def _moves(self, begins: bool, trials: Trials) -> Optional[int]:
        if not any(sees for _, sees in self._last):
            return None                    # only the board's simple score shows it
        goal = max(0, step_of(max(e for e, _ in self._last)))
        self._step = goal if begins else self._step + (goal > self._step) - (goal < self._step)
        return with_own(CURVE[self._step][1], trials, "moving")

    def _quiet(self, begins: bool, goal: int) -> int:
        """In tenths, and only another one when it is clearly off: lines come and go."""
        if begins or not self._tenth or abs(goal - self._tenth) > AGAIN:
            self._tenth = max(LEAST, min(OF_TEN, 10 * round(goal / 10)))
        return self._tenth


NO_PERCENT = "Only the simple measure of the board shows it, so there is no percentage."
NO_FIVE = "Only lines on 5 GHz show it. How often they are right has not been measured yet."
FIVE_ALONE = "Only lines on 5 GHz count now. How often they are right has not been measured yet."
NO_LINE = "It still learns the noise here, so it cannot say how sure that is."


# --- how exact is it? ------------------------------------------------------------------------
class Known(NamedTuple):
    """One line of the table: what is known of one thing that the radar says."""
    says: str
    right: str
    tried: str
    wrong: str                             # what makes it wrong
    proof: str                             # "board": this one; "others": the same chip; "simulated"
    source: str                            # where the numbers come from, and since when


PROOF = {"board": "your board", "others": "other boards with this chip",
         "simulated": "simulated only"}
KNOWN: Tuple[Known, ...] = (
    Known("Quiet now",
          "In quiet recordings it said movement in 3 to 8 of 100 seconds, with the old simple "
          "measure as a backup in 6 to 12.",
          "This box by night and early in the morning, 15 minutes in three pieces, played again. "
          "It was not written down who was up.",
          "Somebody who got up or turned in bed may be in these numbers. It says nothing until "
          "it knows the noise of a line: on this box for 17 to 28 seconds, in recordings of "
          "others for up to 91.",
          "board", "done/sure.md and done/check7.md, 27 Dec 2026"),
    Known("Movement now",
          "Who walked was seen in 91 to 99 of 100 looks, for the first time after 0.5 to 3.8 "
          "seconds. While they only sat, the raw waves never said movement, in empty rooms in 0.4 of "
          "100 looks.",
          "10 times somebody sat and then walked, with one line. 14 recordings of empty rooms, "
          "1.2 hours, some of them with two sister chips.",
          "Who walks from the first second on is taken for noise. With only 1.5 to "
          "2 waves a second a line saw them in 83 to 87 of 100 seconds, weak ones much less.",
          "others", "done/check6.md and done/check7.md, 27 Dec 2026"),
    Known("How sure, for movement",
          "Where it said 65, 80, 92 and 95 of 100, somebody really walked in 79, 89, 91 and 98 "
          "of 100 such seconds.",
          "16 recordings in three rooms that were kept apart when the curve was made. They hold"
          " only the strength of the waves, which is half of what this box uses.",
          "Somebody who only shifts on a chair counts as not walking. Movement that only the "
          "simple measure shows has no percentage.",
          "others", "done/sure.md, 27 Dec 2026"),
    Known("How often a walk would show, for quiet",
          "On lines that hear very clearly 100 of 100 walks showed, on the others 57.",
          "21 recordings that were kept apart, one line each. 7 of them were clear ones, all "
          "with a sister chip.",
          "On a weak line it can be every walk or none, that depends on the place. Your own "
          "test says how it is here.",
          "others", "done/sure.md, 27 Dec 2026"),
    Known("Where",
          "The green fog lay on the side of whoever walked in 63 of 100 looks. By chance it would "
          "be 33.",
          "12 invented rooms with 8 devices and one who walks.",
          "Walls throw the waves back, so lines on the other side tremble, too. Which lines "
          "tremble is measured, the fog is only a hint.",
          "simulated", "done/show.md, 27 Dec 2026"),
    Known("Which room",
          "After a walk of half a minute in each room, three times, one box alone named a room in 91 "
          "of 100 seconds with movement. It was the right one in 65 of 100; by chance it would be 22. "
          "In 85 of 100 the right one was named or stood beside it as \"or here\".",
          "6 invented flats with 4 or 5 rooms and 12 devices, with which no rule was chosen. After "
          "the walk somebody lived there for 4 minutes. All 6 walks passed their examination, after "
          "two rounds 5. Of 10 short ones, two rounds and 13 seconds in each room, 7 did not, so no "
          "room was named.",
          "The first two seconds in another room (right in 27 of 100), somebody who stands still (60), "
          "few devices, moved furniture, two who walk in different rooms. The walk had promised 89 of "
          "100: expect less than it says.",
          "simulated", "house/build/M/RESULT.md, 31 Dec 2026"),
    Known("At least 2",
          "Never said of one alone in the last check. One who walks while another one sits: "
          "found in 10 of 12 places, there for 3 to 37 of 100 seconds.",
          "Invented rooms.",
          "Two who walk look like one. Before the last check a fan was once taken for a second "
          "one.",
          "simulated", "done/movers.md and done/check6.md, 27 Dec 2026"),
    Known("Somebody keeps still",
          "2 to 5 of 31 who sat there were found, the others not. In empty rooms it was never said,"
          " and never in 67 quiet minutes on this box.",
          "31 recordings of somebody who sits, 3 minutes each, with one line. 14 of empty "
          "rooms, 1.2 hours. Some of them with two sister chips.",
          "Most are missed, and small differences in the waves decide who is found. A pump that "
          "swings slowly, or a resting pet, can look the same.",
          "others", "done/tune.md and done/check7.md, 27 Dec 2026"),
    Known("Breaths a minute",
          "The right number was said in 7 of 16 recordings, a wrong one in none, and nothing in"
          " the other 9.",
          "Somebody breathed to a metronome, 6 to 20 times a minute, 2 minutes each.",
          "Below 6 breaths a minute nothing is said. A machine that swings slowly has a rate, "
          "too.",
          "others", "done/sure.md, 27 Dec 2026"),
    Known("Slowly, walking, quickly",
          "Slowly was right in 85 of 100 looks, walking in 86, quickly in 56.",
          "Invented people at 0.3, 1.1 and 2.3 metres a second, 12 lines each.",
          "It needs a line with 50 waves a second, else it says nothing.",
          "simulated", "done/movers.md, 27 Dec 2026"),
    Known("Something turns steadily",
          "A fan that started was told as movement in 11 of 100 seconds of its first two minutes: in "
          "8 of 10 flats never, in one for 19 seconds, in one for nearly two minutes. Then it is "
          "known. It was never a breath.",
          "10 fans in 10 invented flats, the box alone. For the breath 8 fans and 8 pumps in other "
          "invented rooms.",
          "A weak fan far from the lines is often not recognised.",
          "simulated", "house/build/M/RESULT.md and done/check6.md, 31 Dec 2026"),
    Known("Whose a wave is",
          "4 of 1,000 waves were given to another device.",
          "5 minutes on this box, with names that the board knew and kept to itself. Three "
          "pairs that are most likely one device each are not counted.",
          "While somebody walks beside a device: up to 43 of 1,000, in recordings of others "
          "that were mixed to one place.",
          "board", "sessions/README.md and done/whose.md, 27 Dec 2026"),
)
# What it cannot do at all, below the table.
MEASURED_ON = ("All figures here are for 2.4 GHz; only your own test counts every line. On 5 GHz it "
               "said no movement in two quiet recordings of this box, 10 minutes each, by night; "
               "its rules were mended with the first one. How often it finds somebody there has not "
               "been measured yet.")
CANNOT = ("It is blind while a scan runs, and for some seconds when the sensor board restarts by "
          "itself, which happens now and then while it measures. With one line only it sees who walks "
          "near that one way. It never knows who it is.")

__all__ = ["CANNOT", "CURVE", "KNOWN", "Known", "MEASURED_ON", "PROOF", "Sure", "of_walks", "step_of", "with_own"]
