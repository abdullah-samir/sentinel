# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Both sides of the language together: the logic of an ear's own program (``deploy/ear``, compiled
for this Pi) talks with the receiver of the box. Nobody here plays either of them; only the way
between them, the air and the clock are invented."""
from __future__ import annotations

import hashlib
import importlib
import random
import subprocess
from collections import Counter
from typing import Any, List, Tuple

import pytest

from core.config import Config
from core.radio import outpost as o, outpost_book as book, outposts as posts
from tests.radio.simear import BOX, EVERYBODY, LAN, ROUTER, Way, key_of

board = pytest.importorskip("tests.radio.ear_board", reason="the program of the ears is not here")
invented = importlib.import_module("air")  # deploy/ear/test, see ear_board.py

THERE = ("192.0.2.101", o.PORT)
STEP_S = .02


@pytest.fixture(scope="module")
def program(tmp_path_factory):
    return board.compiled("talks", tmp_path_factory.mktemp("ear"))


@pytest.fixture(scope="module")
def recording(tmp_path_factory):
    frames = invented.tape.everybody(20, asked=60)
    path = tmp_path_factory.mktemp("tape") / "home.air"
    path.write_bytes(invented.tape.tape(frames))
    return frames, path


class Both:
    def __init__(self, program: Any, tape: Any, root: Any, **way: float) -> None:
        self.p = subprocess.Popen([str(program)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True)
        self.config, self.at = Config(root=root), 1000.0
        book.add(self.config, key_of(1), "Kitchen", mac="02:00:00:00:0B:01", network=ROUTER,
                 now=1.8e9)
        self.up, self.down = Way(seed=1, **way), Way(seed=2, **way)
        self.did: List[str] = []
        self.sent: List[o.Waves] = []
        self.heard: List[posts.Heard] = []
        self.receiver()
        settings = o.settings_image(o.Settings(key_of(1), bytes([192, 0, 2, 10]), b"Lab-WiFi",
                                               b"an invented one", b"EG"))
        for words in (("begin", settings.hex(), "-", 0, 1, 0), ("tape", tape), ("air", 1),
                      ("online", 1)):
            self.do(*words)

    def receiver(self) -> None:
        """The dashboard is started (once more)."""
        self.out = posts.Outposts(
            self.config, lambda: self.at, lambda: 1.8e9 + self.at, wifi=lambda: "",
            around=lambda: posts.Net(ROUTER, "lo", LAN, ""), thread=False)
        self.out._send = lambda packet, to: self.down.put(self.at, packet)
        self.out.look()
        self.out.want({n: (mac, n < 10) for mac, n in invented.NUMBERS.items()}, {"b": [11]})

    def do(self, *words: Any) -> None:
        self.p.stdin.write(" ".join(map(str, words)) + "\n")
        self.p.stdin.flush()
        while (line := self.p.stdout.readline())[:1] != ".":
            assert line, f"the program ended at {words[0]!r}"
            what, _, rest = line.strip().partition(" ")
            if what != "send":
                self.did.append(line.strip())
                continue
            to, packet = rest.split()
            packet = bytes.fromhex(packet)
            head, body = o.opened(key_of(1), o.FROM_EAR, packet)
            if head.kind == o.WAVES:
                self.sent.append(o.read(head.kind, body))
            if to.split(":")[0] in (BOX[0], EVERYBODY):
                self.up.put(self.at, packet)

    def run(self, seconds: float, until: str = "") -> None:
        for _ in range(round(seconds / STEP_S)):
            for _came, packet in self.down.come(self.at):
                self.do("hear", f"{BOX[0]}:{BOX[1]}", packet.hex())
            self.at += STEP_S
            self.do("run", round(STEP_S * 1000))
            for came, packet in self.up.come(self.at):
                self.out.hear(packet, THERE, came)
            self.out.tick(self.at)
            self.heard += self.out.take()
            if until and until in self.did:
                break


@pytest.fixture
def both(program, recording, tmp_path):
    made = []

    def make(**way: float) -> Both:
        made.append(Both(program, recording[1], tmp_path, **way))
        return made[-1]
    yield make
    for b in made:
        b.p.kill()
        b.p.wait()


def _known(w: Any, number: int, how: str) -> Tuple[int, str, int, bytes]:
    return number, how, w.rssi, bytes(w.iq)


@pytest.mark.parametrize("way", [{}, {"lost": .1, "late": .05, "twice": .05}])
def test_every_wave_arrives_as_it_was(both, recording, way):
    b = both(**way)
    b.run(30)
    ear = b.out.ears()[0]
    assert (ear.state, ear.starts, ear.program) == ("on", 1, 1)
    truth = invented.Air(recording[0])
    assert not [x for said in b.sent for x in truth.wrong(said)]
    sent = {}
    for w in (w for said in b.sent for w in said.waves):
        sent.setdefault(_known(w, w.number, o.HOWS[w.how]), []).append(1000.0 + w.at / 1e6)
    got = Counter(_known(w, w.number, w.how) for w in b.heard)
    assert all(n <= len(sent.get(w, ())) for w, n in got.items()), "none is new, none comes twice"
    share = len(b.heard) / sum(map(len, sent.values()))
    assert share > (.8 if way else .99) and len(b.heard) > 1500
    off = sorted(min(abs(w.at - at) for at in sent[_known(w, w.number, w.how)]) for w in b.heard)
    assert off[len(off) * 99 // 100] < .03, "and when it was, on the box's clock"


def test_the_life_of_an_ear(both):
    b = both(lost=.05)
    b.run(12)
    b.receiver()
    b.heard = []
    b.run(15)
    assert b.out.ears()[0].state == "on" and len(b.heard) > 300, "the dashboard was started again"
    b.out.want(None)
    b.run(12)
    b.heard = []
    b.run(3)
    assert not b.heard and b.did[-1] == "measure 0", "nobody wants waves"
    image = b"\xe9" + random.Random(5).randbytes(60_000)
    assert b.out.update("b", 2, image)
    b.run(60, until="start_other")
    b.do("slot", len(image))
    assert b.did[-2:] == ["start_other", "slot " + hashlib.sha256(image).hexdigest()]


def test_an_ear_that_is_forgotten(both):
    b = both()
    b.run(5)
    assert b.out.forget("b") == ""
    b.run(5)
    assert "forget" in b.did, "it still had the password of the Wi-Fi"
