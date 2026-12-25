# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The two small radios as an ear: do they answer, does one hear nothing, and may what they
show be believed? Every sweep that passes by is judged, whoever has asked for it.

A radio at rest reports "module not ready" in the board's status. That is no fault, so only
sweeps count here. Answering is not working well either: a radio whose antenna is off answers
like the other one, and only its silence beside a busy one gives it away.
"""
from __future__ import annotations

from collections import deque
from typing import Deque, Dict, NamedTuple, Optional, Tuple

from core import esp_link
from core.radio import band, hearing, protocol

EVERY = 10.0                               # seconds between two sweeps that are judged
BEAT_S = 15.0                              # the board's heartbeat comes every five
DEAF_AFTER, OTHER_HEARS = 3, 10            # sweeps in a row without a hit, while the other one
#                                            has hits on so many channels
PASSING = ("everywhere", "disturbed", "unclear")     # speaks about the air of that moment
PASSED = 3600.0                            # ... which is over by then
SHOWN = {                                  # kind: its word, the small line, the level
    "ok": ("answer", "strong signals only", "good"),
    "none": ("silent", "check their wires", "warn"),
    "one": ("1 silent", "strong signals only", "warn"),
    "deaf": ("1 deaf", "strong signals only", "warn"),
    "differ": ("unclear", "not used now", "note"),
    "everywhere": ("unclear", "not used now", "note"),
    "unclear": ("unclear", "not used now", "note"),
    "disturbed": ("busy", "see Jamming alarm", "warn")}
HEADLINES = {"none": "The small radios do not answer", "one": "A small radio does not answer",
             "deaf": "A small radio hears nothing"}
WELL = "They notice strong signals and cannot count."


class Judged(NamedTuple):
    sweep: hearing.Sweep
    busy: Dict[int, int]                   # radio -> channels with hits; {} unless both worked


def judge(frame: dict, beacons: Optional[float], frames_s: Optional[float],
          usual: Optional[Tuple[float, float]]) -> Optional[Judged]:
    """Takes some milliseconds: for a job. None when the frame says nothing about the radios."""
    said, read = hearing.sweep([frame], beacons, frames_s, usual), band.read(frame)
    modules = esp_link.modules_of(frame)
    if read is None and (not modules or any(m.get("ok") is not False for m in modules)):
        return None                        # not a sweep that went well, and nobody's fault
    both = read is not None and read.whole and len(read.working) == len(read.modules) == 2
    return Judged(said, {m.id: sum(share > 0 for share in m.shares.values())
                         for m in read.modules} if both else {})


class Radios:
    def __init__(self) -> None:
        self._kind = self._words = ""
        self.at: Optional[float] = None    # steady seconds: when they were asked last
        self.usual: Optional[Tuple[float, float]] = None     # Wi-Fi frames a second: the range
        self._empty: Dict[int, int] = {}   # radio -> sweeps in a row without a hit
        self._beats: Deque[Tuple[int, int, float]] = deque(maxlen=7)     # half a minute
        self._judged: Optional[float] = None

    def beat(self, f: dict, mono: float) -> None:
        """A heartbeat of the board: how many Wi-Fi frames has it heard by now?"""
        up, seen = protocol.whole(f.get("uptime_ms")), protocol.whole(f.get("frames_seen"))
        if up is None or seen is None:
            return
        if self._beats and (up <= self._beats[-1][0] or seen < self._beats[-1][1]):
            self._beats.clear()            # it has begun again
        self._beats.append((up, seen, mono))

    def frames_s(self, mono: float) -> Optional[float]:
        """Wi-Fi frames a second in the last half minute."""
        if len(self._beats) < 2 or mono - self._beats[-1][2] > BEAT_S:
            return None
        first, last = self._beats[0], self._beats[-1]
        return 1000 * (last[1] - first[1]) / (last[0] - first[0])

    def sweep(self, box, f: dict, beacons: Optional[float]) -> None:
        """A sweep has come. ``beacons``: the share of the router's calls that the Wi-Fi ear
        beside them heard in the last minute."""
        mono = box.mono()
        if box.board.resting is False or (self._judged is not None
                                          and mono - self._judged < EVERY):
            return
        frames_s, usual = self.frames_s(mono), self.usual

        def done(judged: Optional[Judged], _error: Optional[Exception]) -> None:
            if judged is not None:
                self.take(judged, mono)
        if box.job("ears-sweep", lambda: judge(f, beacons, frames_s, usual), done):
            self._judged = mono

    def take(self, judged: Judged, mono: float) -> None:
        kind, words = judged.sweep.kind, judged.sweep.words
        if kind == "narrow":               # a few channels only: changes nothing
            return
        if not judged.busy:
            self._empty = {}
        for number, channels in judged.busy.items():
            if channels:
                self._empty.pop(number, None)
            elif max(judged.busy.values()) >= OTHER_HEARS:
                self._empty[number] = self._empty.get(number, 0) + 1
        deaf = next((n for n, times in self._empty.items() if times >= DEAF_AFTER), None)
        if deaf is not None:
            kind, words = "deaf", f"Small radio {deaf} hears nothing. Check its antenna."
        self._kind, self._words, self.at = kind, words, mono

    def now(self, mono: float) -> Tuple[str, str]:
        """(kind, sentence) of what still holds; ("", "") before the first sweep."""
        if self._kind == "ok" or self._kind in PASSING and mono - self.at > PASSED:
            return "ok", WELL
        return self._kind, self._words
