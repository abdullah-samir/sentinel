# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The speed of the board's cable: 115,200 baud as always, four times that while somebody looks
at something that moves.

One look of the live picture is 1,000 bytes and more. At the usual speed they need longer on
the cable than the look itself took, so the cable is what makes the picture slow. The addition on
the board can change the speed. It leads, this side follows:

* asked with ``guard fast``, the board says ``guard_line`` at the old speed, changes, keeps silent
  for 25 ms and says ``guard_line`` once more at the new one. This side changes as soon as it has
  read the first and before it reads on;
* ``guard fast`` is said again every four seconds. Without it the board goes back by itself, after
  ten seconds, and after 1.5 when it was never heard at the new speed. ``guard slow`` ends it now.

Two rules keep the old console clean. While a change is on its way every other command waits: some
60 ms, 0.2 s when no answer comes, up to three seconds when a change goes wrong. And at a new speed
nothing is written before something was read: at the wrong one it would arrive as rubbish.

What goes wrong heals by itself. Rubbish at the fast speed: back to the usual one. Rubbish at the
usual speed while the board may still be fast (a lost ``guard_line``, a dashboard that was killed
and has come back): one look at the fast one. After two troubles on one connection, or three
questions that nobody answered (a board without this version of the addition), it stays as it is.

Only logic, no port and no thread: ``dashboard/esp_bridge.py`` feeds it, and holds its lock around
every call. Times come from the steady clock that it is given.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, List, Optional, Tuple

USUAL, FAST = 115_200, 460_800
COMMANDS = {FAST: b"guard fast\n", USUAL: b"guard slow\n"}
OFF = b"guard off\n"                       # the addition goes, and the fast speed with it

AGAIN = 4.0                                # between two "guard fast"; the board waits for 10
ANSWER_IN = 0.2                            # so long the commands wait for the board's answer
BLIND = 0.25                               # nothing came at the new speed: say something there
PROOF_IN = 1.5                             # ... and so long after the change it is given up
SETTLED = 0.3                              # back at the usual speed: a line comes within that
FRESH = 0.05                               # ... and rubbish before that may still be from before
SILENT = 7.0                               # the board's heartbeat comes every 5 s
MAYBE = 12.0                               # so long after a "guard fast" the board may be fast
LOOK = 1.0                                 # how long a look at the fast speed lasts
RETRY, PAUSE = 2.0, 5.0                    # after "not now"; after no answer at all
RUBBISH, LINES = 40, 3                     # bytes, or lines in a row, that cannot be the board's
TROUBLES, UNANSWERED = 2, 3
HELD_MAX = 64                              # commands

# What no line of the board holds. A name from the air may bring some of these, 32 at most.
_NO_TEXT = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f\ufffd]")
_BEGINS = '{"t":"'                         # every line of the board, but its start messages


def frame_of(line: str) -> Optional[dict]:
    """The JSON object in this line, None for everything else."""
    try:
        frame = json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return None
    return frame if isinstance(frame, dict) else None


def rubbish(text: str) -> int:
    """How many characters of it no line of the board can hold."""
    return len(_NO_TEXT.findall(text))


class Cable:
    def __init__(self, write: Callable[[bytes], Any], set_speed: Callable[[int], Any],
                 mono: Callable[[], float], usable: bool = True) -> None:
        """``usable``: False when the owner has set another speed than the usual one: then the
        line is left alone. ``write`` and ``set_speed`` may raise: the port is gone then."""
        self._write_port, self._set_port, self._mono = write, set_speed, mono
        self._usable = usable
        self.want = False                  # somebody looks, and the addition is on
        self.closing = False               # somebody else gets the port: back to the usual speed
        self._starts = 0                   # of the board, see begun_again()
        self.open()

    def open(self) -> None:
        """A new connection, at the usual speed. Whoever had the port before may have left the
        board at the fast one."""
        now = self._mono()
        self.speed, self.closing = USUAL, False
        self._asked: Optional[float] = None        # when it was asked for a change ...
        self._asked_for = USUAL
        self._turned: Optional[float] = None       # when this side has changed, until a line came
        self._looking = self._blind = False
        self._settled_in = SETTLED
        self._maybe_until = now + MAYBE            # so long the board may be fast without us
        self._heard_at = self._said_at = now       # the last good line; the last "guard fast"
        self._next_try = 0.0
        self._troubles = self._unanswered = 0
        self._bytes = self._lines = self._stale = 0        # rubbish since the last good line
        self._fresh_reads = 0
        self._spoilt = False                       # the old console may hold half a line of ours
        self._held: List[bytes] = []

    # --- for the bridge -----------------------------------------------------------
    @property
    def holding(self) -> bool:
        """A change is on its way: commands wait."""
        return self._asked is not None or self._turned is not None

    @property
    def unsure(self) -> bool:
        """Rubbish on the line can come from a change, so nobody has to see it."""
        return self._usable and (self.speed == FAST or self.holding
                                 or self._mono() < self._maybe_until)

    def begun_again(self, starts: int) -> None:
        """How often the board has restarted. That is a new beginning: old troubles are over."""
        if starts != self._starts:
            self._starts = starts
            self._troubles = self._unanswered = 0

    def send(self, payload: bytes, asking: bool) -> bool:
        """A command of somebody else. ``asking``: the board still works on a question. When it
        does not and the line shall be fast, this is the moment: the command comes right after.
        And ``guard off`` waits until the line is slow: else the board would go back by itself, and
        whatever is said at that moment would be lost."""
        if not asking and self._ready():
            self._ask(FAST)
        elif payload == OFF and self.speed == FAST and not self.holding:
            self._ask(USUAL)
        if not self.holding:
            self._write(payload)
        elif len(self._held) >= HELD_MAX:
            return False
        else:
            self._held.append(payload)
        return True

    def heard(self, line: str) -> Optional[Tuple[str, Optional[dict]]]:
        """One line of the board: (its text, its JSON or None). None: only rubbish of a change.
        When it is ``guard_line`` the speed has changed before this returns."""
        frame = frame_of(line)
        if frame is None and self.unsure:          # rubbish may stand before the first good line
            at = line.rfind(_BEGINS)
            frame = frame_of(line[at:]) if at > 0 else None
            line = line[at:] if frame else line
        if frame is None and self.unsure:
            strange = rubbish(line)
            if not strange and not line.startswith("{"):
                return line, None                  # a text; it proves nothing
            self._bytes += max(0, strange - self._stale)
            self._lines, self._stale = self._lines + 1, 0
            return None
        self._good_line(frame)
        return line, frame

    def turn(self, asking: bool, rest: bytes = b"") -> bool:
        """Let time pass, after every read. ``rest``: the beginning of a line that is not over.
        True: it is rubbish, throw it away."""
        if not self._usable:
            return False
        now, before = self._mono(), self.speed
        there = rubbish(rest.decode("utf-8", "replace")) if rest and self.unsure else 0
        if self._fresh_reads or self.speed == USUAL and self._turned is not None \
                and now - self._turned < FRESH:
            self._fresh_reads = max(0, self._fresh_reads - 1)      # it came before this side changed
            self._bytes, self._lines, self._stale = 0, 0, there
        strange = self._bytes + max(0, there - self._stale)
        bad = strange >= RUBBISH or self._lines >= LINES
        if self._asked is not None:
            if now - self._asked > ANSWER_IN:
                self._no_answer(now, strange + self._lines > 0)
        elif self.speed == FAST:
            self._mind_fast(now, bad)
        elif bad and now < self._maybe_until:      # the board is fast, and nobody has told us
            self._look()
        elif self._turned is not None:
            if now - self._turned > self._settled_in:
                self._calm()
        elif not asking and self._ready():
            self._ask(FAST)
        return self.speed != before

    # --- what a line and time do ----------------------------------------------------
    def _good_line(self, frame: Optional[dict]) -> None:
        now = self._mono()
        self._heard_at = now
        self._bytes = self._lines = self._stale = 0
        told = frame.get("baud") if frame is not None and frame.get("t") == "guard_line" else None
        if type(told) is int and told in COMMANDS and self._usable:
            self._unanswered = 0
            if told != self.speed:
                if told == USUAL and self._asked is None and self._wanted():
                    self._troubles += 1            # it went back by itself: it does not hear us
                self._change(told)
                return
            if self._asked is not None and self._asked_for == FAST:
                self._asked, self._next_try = None, now + RETRY          # "not now"
        if self._turned is not None:
            self._turned, self._looking = None, False
            if self.speed == FAST:
                self._go_on()
        if not self.holding:
            held, self._held = self._held, []
            for payload in held:
                self.send(payload, True)

    def _mind_fast(self, now: float, bad: bool) -> None:
        since = None if self._turned is None else now - self._turned
        if bad or since is None and now - self._heard_at > SILENT \
                or since is not None and since > (LOOK if self._looking else PROOF_IN):
            self._back()
        elif since is not None:
            if since > BLIND and not self._blind and not self._looking:
                self._blind = True                 # it has said that it is fast. Is it only quiet,
                if self._wanted():                 # and what it said first got lost?
                    self._write(COMMANDS[FAST])
                else:                              # nobody needs it any more, or somebody waits
                    self._ask(USUAL)               # for the port
        elif now >= self._next_try and (not self._wanted() or now - self._said_at >= AGAIN):
            self._go_on()

    def _go_on(self) -> None:
        """At the fast speed, and it works: for longer, or no more."""
        if self._wanted():
            self._said_at = self._mono()
            self._maybe_until = self._said_at + MAYBE
            self._write(COMMANDS[FAST])
        else:
            self._ask(USUAL)

    def _back(self) -> None:
        """Nothing that can be read any more. The board is at the usual speed, or will be soon."""
        if not self._looking and self._wanted():
            self._troubles += 1
        self._change(USUAL)
        self._settled_in, self._spoilt = PROOF_IN, True

    def _look(self) -> None:
        self._change(FAST)
        self._looking = True

    def _no_answer(self, now: float, something: bool) -> None:
        """``something``: it answered, but not so that anybody could read it."""
        if something:
            (self._look if self._asked_for == FAST else self._back)()
            return
        if self._asked_for == FAST:
            self._unanswered += 1
        self._next_try = now + (PAUSE if self._asked_for == FAST else ANSWER_IN)
        self._asked = None
        self._calm()

    # --- the moves --------------------------------------------------------------------
    def _wanted(self) -> bool:
        return self.want and self._usable and not self.closing \
            and self._troubles < TROUBLES and self._unanswered < UNANSWERED

    def _ready(self) -> bool:
        return self._wanted() and self.speed == USUAL and not self.holding \
            and self._mono() >= self._next_try

    def _ask(self, speed: int) -> None:
        self._asked, self._asked_for = self._mono(), speed
        self._bytes = self._lines = 0
        if speed == FAST:
            self._maybe_until = self._asked + MAYBE
        self._write(COMMANDS[speed])

    def _change(self, speed: int) -> None:
        if self._asked is None or self._asked_for != speed:
            self._spoilt = True                    # it came by itself: what was written last may
        self._set_port(speed)                      # have had the wrong speed
        self.speed, self._turned, self._asked = speed, self._mono(), None
        self._looking = self._blind = False
        self._settled_in, self._fresh_reads = SETTLED, 2

    def _calm(self) -> None:
        """No answer came: say what waits as things are."""
        self._turned = None
        held, self._held = self._held, []
        for payload in held:
            self._write(payload)

    def _write(self, payload: bytes) -> None:
        if self._spoilt:                           # end what may lie half in the old console
            payload, self._spoilt = b"\n" + payload, False
        self._write_port(payload)
