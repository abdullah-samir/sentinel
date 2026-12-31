# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The language between an extra ear and the box, with the same examples as the board's side
(deploy/ear): every good packet is read and built byte for byte, every bad one is refused."""
from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from core.radio import outpost as o

EXAMPLES = json.loads((Path(__file__).parents[1] / "fixtures/radio/ear/packets.json").read_text())
KEY = bytes.fromhex(EXAMPLES["key"])
WORDS = {"h": o.State, "s": o.State, "w": o.Waves, "L": o.Listed, "R": o.Rate, "U": o.Update,
         "g": o.Give, "P": o.Piece}
BYTES = {"mac", "point", "sha256", "data", "key", "box", "name", "password", "country"}


def said(kind, words):
    """The words of an example as the language has them."""
    if words is None:
        return None
    words = {k: bytes.fromhex(v) if k in BYTES else v for k, v in words.items()}
    if kind == "w":
        words["waves"] = [o.Wave(**{**w, "iq": bytes.fromhex(w["iq"])}) for w in words["waves"]]
    if kind == "L":
        words["entries"] = [(n, what, bytes.fromhex(mac)) for n, what, mac in words["entries"]]
    return WORDS[kind](**words)


@pytest.mark.parametrize("x", EXAMPLES["good"], ids=lambda x: x["name"])
def test_a_good_packet_is_read_and_built_byte_for_byte(x):
    packet, way, kind = bytes.fromhex(x["packet"]), x["way"].encode(), x["kind"].encode()
    head = o.Head(kind, EXAMPLES["ear"], x["its"], x["ours"], x["count"])
    got = o.opened(KEY, way, packet)
    assert got is not None and got[0] == head == o.head_of(packet)
    words = said(x["kind"], x["says"])
    assert o.read(kind, got[1]) == words
    assert o.seal(KEY, way, head, o.body(words)) == packet


@pytest.mark.parametrize("x", EXAMPLES["bad"], ids=lambda x: x["name"])
def test_a_bad_packet_is_refused(x):
    got = o.opened(KEY, x["way"].encode(), bytes.fromhex(x["packet"]))
    if x["why"] == "body":                       # signed well, and still nothing that is said
        with pytest.raises(ValueError):
            o.read(got[0].kind, got[1])
    else:
        assert got is None


def test_there_are_as_many_examples_as_the_board_is_tested_with():
    assert (len(EXAMPLES["good"]), len(EXAMPLES["bad"])) == (18, 21)
    assert {x["kind"].encode() for x in EXAMPLES["good"]} == set(o._READ)


@pytest.mark.parametrize("x", EXAMPLES["settings"], ids=["home", "open", "longest"])
def test_what_is_written_on_the_board(x):
    s = o.Settings(**{k: bytes.fromhex(v) if k in BYTES | {"point"} else v
                      for k, v in x["says"].items()})
    sector = o.settings_image(s)
    assert len(sector) == o.SETTINGS_BYTES and sector.startswith(bytes.fromhex(x["sector"]))
    assert o.settings_of(sector) == s
    assert o.settings_of(sector[:60] + b"\0" + sector[61:]) is None


def test_nothing_is_written_there():
    assert o.settings_of(b"\xff" * 4096) is None and o.settings_of(b"") is None


def test_a_moment_on_the_clock_of_the_access_point():
    waves = said("w", EXAMPLES["good"][3]["says"])
    assert [{"at": w.at, "by_router": o.by_router(waves, w)} for w in waves.waves] \
        == EXAMPLES["router"]


def test_a_packet_that_is_too_long_is_not_built():
    many = [o.Wave(0, 1, 0, -50, 1, 1, 11, bytes(o.IQ_BYTES))] * (o.WAVES_MAX + 1)
    with pytest.raises(ValueError):
        o.body(o.Waves(1, 0, 0, 0, 0, many))
    with pytest.raises(ValueError):
        o.body(o.Listed(1, 0, 1, [(1, o.DEVICE, bytes(6))] * (o.ENTRIES_MAX + 1)))
    full = o.body(o.Waves(1, 0, 0, 0, 0, many[1:]))
    assert len(o.seal(KEY, o.FROM_EAR, o.Head(o.WAVES, 1, 1, 1, 1), full)) <= o.PACKET_MAX


def test_rubbish_raises_nothing_but_valueerror():
    r = random.Random(7)
    for _ in range(4000):
        raw = r.randbytes(r.randrange(0, 200))
        try:
            o.read(r.choice(list(o._READ)), raw)
        except ValueError:
            pass
        o.head_of(raw), o.opened(KEY, o.FROM_EAR, raw), o.settings_of(raw)
