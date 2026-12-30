# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the tests of an extra ear's own program share: compiling its logic for this Pi.

The program lies in ``deploy/ear``. Its logic knows no chip, so the very same files run here. Where
there is no compiler (a restored Pi has none) these tests are left out: the finished program is in
the repository, and nothing here is needed to use it.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EAR = ROOT / "deploy/ear"
sys.path.insert(0, str(EAR / "test"))      # box.py and air.py, for the emulated board as well
FLAGS = ("-std=c++20 -O1 -g -Wall -Wextra -Werror -Wno-missing-field-initializers -pthread "
         "-fsanitize=undefined,bounds-strict,object-size -fno-sanitize-recover=all").split()


def compiled(name: str, folder: Path) -> Path:
    """``deploy/ear/test/host/<name>.cpp`` as a program of this Pi."""
    if not shutil.which("g++"):
        pytest.skip("no g++ on this machine: the board's code cannot be compiled here")
    program = folder / name
    subprocess.run(["g++", *FLAGS, "-o", str(program), str(EAR / f"test/host/{name}.cpp")],
                   check=True)
    return program
