# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""``deploy/RADIO.md``, the one paper about all ten radio features, agrees with the code and
promises nothing that nobody has measured."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import core.radio
from core.radio import KEYS, NAMES, ONLY_RADIO, STEPS

REPO = Path(core.radio.__file__).parents[2]
PAPER = (REPO / "deploy" / "RADIO.md").read_text(encoding="utf-8")


def _section(heading: str) -> str:
    return PAPER.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]


def test_it_describes_every_feature_by_the_name_that_the_screens_use():
    table = re.findall(r"^\| ([A-Z][^|]+?) \|", _section("The ten"), re.M)
    assert table == ["Name", *(NAMES[k] for k in KEYS)]
    assert re.findall(r"^### (.+)$", _section("One by one"), re.M) == [NAMES[k] for k in KEYS]


def test_it_names_every_step_and_workflow():
    for name in (*STEPS, *ONLY_RADIO):
        assert f"`{name}`" in PAPER, name


def test_it_names_every_file_that_lasts():
    """Read from the code, so that a new file cannot be forgotten here, nor in the backup."""
    code = "\n".join(p.read_text(encoding="utf-8")
                     for p in sorted((REPO / "core" / "radio").glob("*.py")))
    files = set(re.findall(r'folder\((?:self\.|self\.box\.)?config\) / "([\w.]+)"', code)) - {
        "live"}                            # beside them only in tests; else it is in memory
    assert {"settings.json", "places.json", "events.jsonl", "air"} <= files
    table = _section("Settings and files")
    # The features save the others by their own names, through the engine.
    for name in (*files, "guard.json", "proof.json", "doors.json", "ears.json", "jam.json",
                 "reach.json"):
        assert re.search(rf"`{re.escape(name)}/?`", table), name


def test_it_says_how_to_switch_all_of_it_off():
    assert "`SENTINEL_RADIO=0`" in PAPER


@pytest.mark.parametrize("word", ["accuracy", "safe", "secure", "guarantee", "always right"])
def test_it_promises_nothing(word):
    assert not re.search(rf"\b{word}\b", PAPER, re.I)
    assert "%" not in PAPER


def test_it_holds_no_address():
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b|([0-9A-Fa-f]{2}:){5}", PAPER)


def test_it_is_short_enough_to_be_read():
    lines = PAPER.splitlines()
    assert len(lines) <= 250
    assert max(len(x) for x in lines if not x.startswith("|")) <= 110
