# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The finished files of an extra ear are in the repository, because a restored Pi has no compiler.
They must be what ``ear.json`` says, fit a board of 4 MB, and belong to the sources beside them."""
from __future__ import annotations

import hashlib
import json
import runpy
import struct

import pytest

from core.radio import outpost
from tests.radio.ear_board import EAR

IMAGE = EAR / "image"
NOTE = json.loads((IMAGE / "ear.json").read_text())
FILES = {f["name"]: (f, (IMAGE / f["name"]).read_bytes()) for f in NOTE["files"]}


def test_every_file_is_what_the_note_says():
    assert list(FILES) == ["boot.bin", "table.bin", "start.bin", "ear.bin"]
    for f, data in FILES.values():
        assert (len(data), hashlib.sha256(data).hexdigest()) == (f["size"], f["sha256"])


def test_nothing_lies_over_anything_else():
    end = 0
    places = [(f["at"], f["size"]) for f, _ in FILES.values()]
    for at, size in [*places, (NOTE["settings"]["at"], NOTE["settings"]["size"])]:
        assert at >= end and not at % 4096
        end = at + size
    assert end <= NOTE["flash"] == 4 * 1024 * 1024
    assert (NOTE["settings"]["at"], NOTE["settings"]["size"]) == (
        outpost.SETTINGS_AT, outpost.SETTINGS_BYTES)


def test_the_places_in_the_flash():
    data = FILES["table.bin"][1]
    rows = {}
    for at in range(0, len(data), 32):
        mark, kind, sub, offset, size, name = struct.unpack_from("<HBBII16s", data, at)
        if mark == 0x50AA:
            rows[name.rstrip(b"\0").decode()] = (kind, sub, offset, size)
    assert rows == {"nvs": (1, 2, 0x9000, 0x5000), "otadata": (1, 0, 0xE000, 0x2000),
                    "first": (0, 0x10, 0x10000, 0x180000), "second": (0, 0x11, 0x190000, 0x180000),
                    "settings": (0x40, 0, 0x310000, 0x1000), "book": (0x40, 1, 0x311000, 0x1000)}


def test_nothing_of_what_was_there_before_is_left():
    data = FILES["start.bin"][1]
    assert len(data) == 0x7000 and set(data[:0x5000]) == {255}
    assert struct.unpack_from("<I", data, 0x5000) == (1,), "the first program begins"


def test_the_program_is_ours_and_whole():
    for name in ("boot.bin", "ear.bin"):
        data = FILES[name][1]
        mark, _, mode, size_speed = data[:4]
        assert (mark, mode, size_speed >> 4) == (0xE9, 2, 2), "DIO and 4 MB: every board can that"
        assert struct.unpack_from("<H", data, 12) == (9,), "for the ESP32-S3"
        assert hashlib.sha256(data[:-32]).digest() == data[-32:]
    data = FILES["ear.bin"][1]
    assert len(data) <= 1_200_000
    mark, = struct.unpack_from("<I", data, 32)
    version, name = data[48:80].rstrip(b"\0"), data[80:112].rstrip(b"\0")
    assert (mark, version, name) == (0xABCD5432, str(NOTE["version"]).encode(), b"sentinel-ear")


def test_nothing_of_this_machine_is_in_it():
    for f, data in FILES.values():
        assert b"/home/sentinel" not in data and b"Lab-WiFi" not in data, f["name"]


def test_it_was_built_from_these_sources():
    note = runpy.run_path(str(EAR / "note.py"))
    assert NOTE["version"] == note["version"]((EAR / "src/mind.h").read_text("utf-8"))
    if NOTE["source"] != note["source"]():
        pytest.fail("the sources are newer than the files: run deploy/ear/build.sh")
