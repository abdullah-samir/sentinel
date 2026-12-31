# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radar's side of the signal chain: starts the process that does the arithmetic, hands it the
waves and takes its answers.

Everything here is called by the thread that reads the board, so nothing here ever waits: what the
pipe does not take at once is kept, and when too much is kept, the newest waves are left out. If
the process dies it is started again, three times at most and each time later; the radar goes on as
without it. When this program ends, in whatever way, the pipe is closed, and with that the other
one ends, after it has written down what it has learned.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence

from core.radio.signals.pipe import Row, pack, pack_say

log = logging.getLogger("sentinel.radio")

ROOT = Path(__file__).resolve().parents[3]
AT_ONCE = 200                              # lines in one message: more of them may not fit into it
WAIT_MAX = 512 * 1024                      # bytes that may wait for the pipe: twenty seconds of the
#                                            board alone, seven of it and three extra ears
AGAIN = (2.0, 10.0, 60.0)                  # seconds until it is started again: three times
OLD_S = 3.0                                # an answer older than that is none
HANGS_S = 30.0                             # waves came for so long, but no answer: it hangs
LASTS_S = 3600.0                           # who has run for so long may fall three times again
END_S = 20.0                               # so long it may take to end by itself: a card is slow
NO_NUMPY = 3                               # its exit code when it cannot work here at all


def _pieces(who: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """With eight extra ears there are nine lines for each device."""
    all_ = list(who.items())
    return [dict(all_[i:i + AT_ONCE]) for i in range(0, max(1, len(all_)), AT_ONCE)]


class Worker:
    def __init__(self, start: Callable[..., subprocess.Popen] = subprocess.Popen,
                 mono: Callable[[], float] = time.monotonic) -> None:
        self._start, self._mono = start, mono
        self._proc: Optional[subprocess.Popen] = None
        self._old: Optional[subprocess.Popen] = None       # was told to end
        self._ends = 0.0
        self._on = False
        self._falls, self._next = 0, 0.0
        self._ran = 0.0                                    # since when it runs
        self._fed: Optional[float] = None                  # the first waves after its last answer
        self._out, self._in = bytearray(), b""
        self._who: Dict[str, Any] = {}
        self._inside = ""
        self._aside: List[str] = []
        self._more: List[str] = []
        self._keep: Optional[Dict[str, Any]] = None        # where it keeps what it learns
        self._answer: Optional[Dict[str, Any]] = None
        self._came = 0.0
        self.lost = 0                                      # waves that were left out

    # --- on and off ---------------------------------------------------------------------
    def begin(self) -> None:
        """From now on it runs, until :meth:`end`."""
        if not self._on:
            self._on, self._falls, self._next = True, 0, self._mono()
            self.turn()

    def end(self) -> None:
        self._on, self._who, self._inside, self._aside, self._more = False, {}, "", [], []
        self._leave()

    def keep(self, place: Optional[Mapping[str, Any]]) -> None:
        """Where what it learns is kept: ``{"file": .., "net": ..}``, see ``shelf.py``. With "fresh": what is
        there counts no more, and neither does what it knows now. None: nowhere. It outlasts "off"."""
        place = None if place is None else dict(place)
        if place == self._keep:
            return
        self._keep = place
        if self._proc is not None:
            self._out += pack_say({"keep": self._place()})
            self._write()

    def _place(self) -> Optional[Dict[str, Any]]:
        """As it is told now: "fresh" once and not again when the process has to be started again."""
        told, self._keep = self._keep, self._keep and {k: v for k, v in self._keep.items()
                                                       if k != "fresh"}
        return told

    @property
    def state(self) -> str:
        """"off", "on", "waits" (it fell and is started again later) or "cannot" (it has fallen too
        often, or there is no numpy)."""
        if not self._on:
            return "off"
        return "on" if self._proc is not None else "cannot" if self._next == float("inf") \
            else "waits"

    def turn(self) -> None:
        """To be called several times a second, also when it is off: until its process has gone."""
        now = self._mono()
        if self._old is not None:
            if self._old.poll() is not None:
                self._old = None                           # collected: nothing of it is left
            elif now > self._ends:
                self._old.kill()
        if self._proc is not None:
            self._write()
            self._read()
            code = self._proc.poll()
            if code is not None:
                self._fell(f"ended with code {code}", now)
                if code == NO_NUMPY:
                    self._next = float("inf")
            elif self._fed is not None and now - self._fed > HANGS_S:
                self._fell("does not answer any more", now)
        elif self._on and now >= self._next and self._old is None:
            self._run(now)

    def _run(self, now: float) -> None:
        one = {"OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1", "PYTHONUNBUFFERED": "1"}
        try:
            proc = self._start([sys.executable, "-m", "core.radio.signals"], cwd=str(ROOT),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env={**os.environ, **one})
            os.set_blocking(proc.stdin.fileno(), False)
            os.set_blocking(proc.stdout.fileno(), False)
        except OSError as e:
            log.warning("radar: its arithmetic cannot be started: %s", e)
            return self._again(now)
        self._proc, self._ran, self._fed = proc, now, None
        some, *more = _pieces(self._who)
        first = {"who": some, "inside": self._inside, "aside": self._aside}
        if self._more:
            first["more"] = self._more
        if self._keep is not None:
            first["keep"] = self._place()
        self._out, self._in = bytearray(pack_say(first)), b""
        for piece in more:
            self._out += pack_say({"who": piece})

    def _fell(self, why: str, now: float) -> None:
        log.warning("radar: its arithmetic %s", why)
        if now - self._ran > LASTS_S:
            self._falls = 0
        self._leave()
        self._again(now)

    def _again(self, now: float) -> None:
        self._next = now + AGAIN[self._falls] if self._falls < len(AGAIN) else float("inf")
        self._falls += 1

    def _leave(self) -> None:
        """Without waiting for it: the closed pipe tells it to end."""
        proc, self._proc = self._proc, None
        self._out, self._in, self._answer = bytearray(), b"", None
        if proc is None:
            return
        for pipe in (proc.stdin, proc.stdout):
            try:
                pipe.close()
            except OSError:
                pass
        self._old, self._ends = proc, self._mono() + END_S

    # --- waves in, answers out ------------------------------------------------------------
    def feed(self, rows: Iterable[Row]) -> None:
        if self._proc is None:
            return
        rows = list(rows)
        if rows and self._fed is None:
            self._fed = self._mono()
        for row in rows:
            if len(self._out) > WAIT_MAX:
                self.lost += 1
            else:
                self._out += pack(row)
        self._write()

    def who(self, who: Mapping[str, Optional[Mapping[str, Any]]]) -> None:
        """What the lines are: ``{"d12": {"kind": "fixed", "point": "router"}}``, None: it is gone.
        Only changes need to be told; a process that is started again gets all of them."""
        for key, what in who.items():
            if what is None:
                self._who.pop(key, None)
            else:
                self._who[key] = dict(what)
        if self._proc is not None and who:
            for piece in _pieces(who):
                self._out += pack_say({"who": piece})
            self._write()

    def aside(self, keys: Iterable[str]) -> None:
        """These lines count for nothing from now on. They go on being known: their waves must not
        be taken for those of others, and when they are back they need not be learned again."""
        keys = sorted(keys)
        if keys != self._aside:
            self._aside = keys
            if self._proc is not None:
                self._out += pack_say({"aside": keys})
                self._write()

    def more(self, what: Iterable[str]) -> None:
        """What else it shall say from now on: see ``Chain.more`` in ``mind.py``."""
        what = sorted(what)
        if what != self._more:
            self._more = what
            if self._proc is not None:
                self._out += pack_say({"more": what})
                self._write()

    def answered(self, pings: Iterable[Sequence[Any]], lag: Optional[float], to: float,
                 ears: Optional[float] = None) -> None:
        """Who was asked when and answered when, up to ``to``, by this program's steady clock; and
        how much later than the board's that is (see ``whose.py``). ``ears``: how much later than
        the times of the waves from extra ears. None: from there comes nothing without a name."""
        if self._proc is not None and len(self._out) <= WAIT_MAX:
            self._out += pack_say({"asked": [list(p) for p in pings], "lag": lag, "to": to,
                                   **({} if ears is None else {"ears": ears})})
            self._write()

    def inside(self, line: str) -> None:
        """From now on the answers also tell how it calculates on this line, "" ends that."""
        if line != self._inside:
            self._inside = line
            if self._proc is not None:
                self._out += pack_say({"inside": line})
                self._write()

    def answer(self) -> Optional[Dict[str, Any]]:
        """The newest one, or None when there is none that is fresh."""
        return self._answer if self._mono() - self._came < OLD_S else None

    def _write(self) -> None:
        try:
            while self._out:
                n = os.write(self._proc.stdin.fileno(), self._out[:65536])
                del self._out[:n]
        except (OSError, ValueError):                      # full, or gone: poll() will tell
            pass

    def _read(self) -> None:
        try:
            while True:
                data = os.read(self._proc.stdout.fileno(), 65536)
                if not data:
                    break
                self._in += data
        except (OSError, ValueError):
            pass
        *lines, self._in = self._in.split(b"\n")
        for line in reversed(lines):
            try:
                said = json.loads(line)
            except ValueError:
                continue
            if isinstance(said, dict):
                self._answer, self._came, self._fed = said, self._mono(), None
                return


__all__ = ["Worker"]
