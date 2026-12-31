# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The box's side of a talk, as small as it can be: for the tests of an ear's program.

It has no clock and no socket. Packets go in, packets come out; who carries them is the test's
business (the logic on the Pi: ``tests/radio/test_ear_mind.py``; the emulated board: ``emulator/``).
"""
from __future__ import annotations

import random
from typing import Any, List, NamedTuple, Optional, Sequence, Tuple

from core.radio import outpost
from core.radio.outpost import FROM_BOX, FROM_EAR, Head

KEY = bytes(range(32))


class Got(NamedTuple):
    """A packet of the ear, opened."""
    head: Head
    says: Any
    ms: int = 0
    to: str = ""


def settings(host: str = "192.0.2.1", port: int = outpost.PORT, key: bytes = KEY,
             word: bytes = b"an invented one") -> bytes:
    a, b, c, d = (int(n) for n in host.split("."))
    return outpost.settings_image(outpost.Settings(
        port=port, key=key, box=bytes((a, b, c, d)), name=b"Lab-WiFi", password=word,
        country=b"EG"))


class Box:
    """One talk with one ear."""

    def __init__(self, key: bytes = KEY, seed: int = 1) -> None:
        self.key, self.ear = key, outpost.ear_id(key)
        self.chance = random.Random(seed)
        self.its = self.ours = self.count = self.heard = 0
        self.got: List[Got] = []

    def opens(self, packet: bytes, ms: int = 0, to: str = "") -> Got:
        """What the ear said. A packet that it must not send is an error of the ear."""
        found = outpost.opened(self.key, FROM_EAR, packet)
        assert found, "a packet that the box would throw away"
        head, body = found
        assert head.ear == self.ear
        if head.kind == outpost.HELLO:
            assert not head.ours
            if head.its != self.its:
                self.its, self.ours, self.heard = head.its, 0, 0
        else:
            assert (head.its, head.ours) == (self.its, self.ours), "out of another talk"
        # A hello goes to several places at once: the same packet, and the box takes the first one.
        assert head.count >= self.heard + (head.kind != outpost.HELLO), "the count has to grow"
        self.heard = head.count
        got = Got(head, outpost.read(head.kind, body), ms, to)
        self.got.append(got)
        return got

    def says(self, kind: bytes, said: Any = None, count: Optional[int] = None) -> bytes:
        if count is None:
            self.count = count = self.count + 1
        return outpost.seal(self.key, FROM_BOX, Head(kind, self.ear, self.its, self.ours, count),
                            b"" if said is None else outpost.body(said))

    def welcome(self) -> bytes:
        self.ours, self.count = self.chance.getrandbits(32) or 1, 0
        return self.says(outpost.WELCOME)

    def who(self) -> bytes:
        return outpost.seal(self.key, FROM_BOX, Head(outpost.WHO, self.ear, self.its, 0, 0))

    def lists(self, version: int, entries: Sequence[Tuple[int, int, bytes]]) -> List[bytes]:
        n = outpost.ENTRIES_MAX
        parts = [list(entries[k:k + n]) for k in range(0, len(entries), n)] or [[]]
        return [self.says(outpost.LIST, outpost.Listed(version, k, len(parts), part))
                for k, part in enumerate(parts)]

    def rate(self, on: bool = True, most: int = 400, step: int = 30,
             beams: Sequence[int] = ()) -> bytes:
        return self.says(outpost.RATE, outpost.Rate(on, most, step, list(beams)))
