# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An extra ear and the box speak the same language: the board's side of it.

``deploy/ear/src/talk.h`` is the very file that the chip runs. It gets the examples by which
``core/radio/outpost.py`` is tested as well: each good packet must say the same there and be built
again byte for byte, each bad one must be refused.
"""
from __future__ import annotations

import hashlib
import json
import random
import subprocess

import pytest

from core.radio import outpost
from tests.radio.ear_board import ROOT, compiled

EXAMPLES = json.loads((ROOT / "tests/fixtures/radio/ear/packets.json").read_text())
KEY = bytes.fromhex(EXAMPLES["key"])


@pytest.fixture(scope="module")
def board(tmp_path_factory):
    """``board([question, ...])`` -> the answers, by the board's own code."""
    program = compiled("packets", tmp_path_factory.mktemp("ear"))

    def ask(questions):
        done = subprocess.run([str(program)], input="\n".join(questions) + "\n", text=True,
                              capture_output=True, timeout=60)
        assert not done.returncode, done.stderr[-2000:]
        answers = [json.loads(line) for line in done.stdout.splitlines()]
        assert len(answers) == len(questions)
        return answers
    return ask


def _open(way, packet, key=KEY):
    return f"open {key.hex()} {way} {packet if isinstance(packet, str) else packet.hex()}"


def test_the_sum_is_sha256(board):
    chance = random.Random(1)
    texts = [chance.randbytes(n) for n in [*range(1, 200), 1000, 4096, 70000]]
    assert board([f"sha {t.hex()}" for t in texts]) == [hashlib.sha256(t).hexdigest()
                                                        for t in texts]


def test_an_ear_has_the_same_id_on_both_sides(board):
    keys = [KEY, *(random.Random(k).randbytes(32) for k in range(20))]
    assert board([f"id {k.hex()}" for k in keys]) == [outpost.ear_id(k) for k in keys]


def test_every_good_packet_is_read_and_built_again(board):
    good = EXAMPLES["good"]
    assert len(good) == 18
    for example, got in zip(good, board([_open(g["way"], g["packet"]) for g in good])):
        for name in ("kind", "its", "ours", "count", "says", "packet"):
            assert got.get(name) == example[name], (example["name"], name)
        assert got["ear"] == EXAMPLES["ear"]


def test_every_bad_packet_is_refused(board):
    bad = EXAMPLES["bad"]
    assert len(bad) == 21
    for example, got in zip(bad, board([_open(b["way"], b["packet"]) for b in bad])):
        why = "head" if example["why"] in ("length", "mark", "language") else example["why"]
        assert got == {"why": why}, example["name"]


def test_both_sides_judge_rubbish_alike(board):
    """Signed rubbish: a box with a fault must not be able to stop an ear, nor the other way."""
    chance = random.Random(2)
    bodies = {g["kind"]: bytes.fromhex(g["packet"])[20:-16] for g in EXAMPLES["good"]}
    questions, wanted = [], []
    for _ in range(3000):
        kind = chance.choice(list(bodies)).encode()
        body = bytearray(bodies[kind.decode()] if chance.random() < .7 else
                         chance.randbytes(chance.randrange(200)))
        for _ in range(chance.randrange(3)):
            if body:
                body[chance.randrange(min(len(body), 30))] = chance.randrange(256)
        if chance.random() < .3:
            body = body[:chance.randrange(len(body) + 1)] + chance.randbytes(chance.randrange(4))
        body = bytes(body[:outpost.BODY_MAX])
        questions.append(_open("e", outpost.seal(
            KEY, b"e", outpost.Head(kind, outpost.ear_id(KEY), 1, 2, 3), body)))
        try:
            outpost.read(kind, body)
            wanted.append(True)
        except ValueError:
            wanted.append(False)
    assert [got.get("why") != "body" for got in board(questions)] == wanted
    assert 500 < sum(wanted) < 2500


def test_the_settings_are_read_as_they_were_written(board):
    written = EXAMPLES["settings"]
    assert len(written) == 3
    said = [w["says"] for w in written]
    assert board([f"settings {w['sector']}" for w in written]) == said
    whole = [outpost.settings_image(outpost.Settings(**{
        k: v if k == "port" else bytes.fromhex(v) for k, v in s.items()})) for s in said]
    assert board([f"settings {w.hex()}" for w in whole]) == said


def test_damaged_settings_are_no_settings(board):
    sector = bytes.fromhex(EXAMPLES["settings"][0]["sector"])
    damaged = [sector[:k] + bytes([sector[k] ^ 4]) + sector[k + 1:] for k in range(0, 188, 3)]
    damaged += [b"\xff" * 4096, bytes(4096), sector[:187], sector[:20]]
    assert board([f"settings {d.hex()}" for d in damaged]) == [None] * len(damaged)
