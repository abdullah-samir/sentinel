# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How an extra ear looks after itself: its reasons, the book of its starts, the trial of a new
program, and when it begins anew because it hears nothing (``deploy/ear/test/host/books.cpp``)."""
from __future__ import annotations

import subprocess

import pytest

from tests.radio.ear_board import compiled


@pytest.fixture(scope="module")
def program(tmp_path_factory):
    return compiled("books", tmp_path_factory.mktemp("ear"))


@pytest.mark.parametrize("name", ["reasons", "book", "trial", "watch"])
def test_the_ear_looks_after_itself(program, name):
    done = subprocess.run([str(program), name], capture_output=True, text=True, timeout=60)
    assert not done.returncode, done.stdout + done.stderr[-2000:]
