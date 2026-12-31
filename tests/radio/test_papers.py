# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""``deploy/RADIO.md``, the one paper about all ten radio features, agrees with the code and
promises nothing that nobody has measured."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import core.radio
from core import adapters
from core.radio import KEYS, NAMES, ONLY_RADIO, STEPS
from dashboard.interfaces import ability_words

REPO = Path(core.radio.__file__).parents[2]
PAPER = (REPO / "deploy" / "RADIO.md").read_text(encoding="utf-8")
FIVE = (REPO / "deploy" / "FIVE-GHZ.md").read_text(encoding="utf-8")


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
                 "reach.json", "ear5.json", "jam-five.json", "diary-5.jsonl", "motion-stands.json", "motion-more.json",
                 "floor-plan.json", "walks", "device_bonds.json"):
        assert re.search(rf"`{re.escape(name)}/?`", table), name


def test_it_says_how_to_switch_all_of_it_off():
    assert "`SENTINEL_RADIO=0`" in PAPER


@pytest.mark.parametrize("word", ["accuracy", "safe", "secure", "guarantee", "always right"])
def test_it_promises_nothing(word):
    for paper in (PAPER, FIVE):
        assert not re.search(rf"\b{word}\b", paper, re.I)
        assert "%" not in paper


def test_it_holds_no_address():
    for paper in (PAPER, FIVE):
        assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b|([0-9A-Fa-f]{2}:){5}", paper)


def test_it_is_short_enough_to_be_read():
    lines = PAPER.splitlines()
    assert len(lines) <= 300
    for each in (lines, FIVE.splitlines()):
        assert max(len(x) for x in each if not x.startswith("|")) <= 110


# --- deploy/FIVE-GHZ.md: the stick for 5 GHz -------------------------------------------------------
def test_the_guide_for_5_ghz_says_what_the_screens_say():
    """Its words are those of the pages: who reads it has to find them there."""
    flat = re.sub(r"\s+", " ", FIVE)
    assert adapters.NO_EAR["5"] in flat
    page = " ".join((REPO / "dashboard" / "templates" / name).read_text(encoding="utf-8")
                    for name in ("settings.html", "radio/_air_five.html", "radio/air.html",
                                 "radio/proof.html"))
    for name in ("Listen on 5 GHz too", "Show 5 GHz", "It is mine"):
        assert f"*{name}*" in flat and name in page, name
    ear = adapters.Ability("wlan2", "02:00:00:00:00:05", "rtw88_8821au", True, (36,), listen=True)
    assert "It is kept for that alone and never sends." in flat
    assert ability_words(ear).endswith("It is kept for that alone and never sends.")


def test_no_sentence_asks_for_a_certain_socket():
    """Any one will do, since the driver is told to stay with USB 2."""
    from core.radio import air_five_words
    assert "Use any free USB socket" in FIVE
    assert not re.search(r"black|blue", " ".join(air_five_words.ENDED.values()))


def test_what_is_only_explained_does_not_sound_like_a_finding():
    from core.radio.air_five_words import MORE, MORE_LONG
    assert MORE_LONG.startswith(f'"{MORE}" stands where')


def test_the_guide_for_5_ghz_names_every_feature_and_what_cannot_be():
    table = FIVE.split("## What works on 5 GHz", 1)[1].split("## What stays", 1)[0]
    for key in KEYS:
        assert NAMES[key] in table, key
    stays = FIVE.split("## What stays on 2.4 GHz", 1)[1].split("\n## ", 1)[0]
    for word in ("energy", "Bluetooth", "oven", "mice and keyboards"):
        assert word in stays
    assert len(FIVE.splitlines()) <= 180
    for link in re.findall(r"\]\(#([\w-]+)\)", FIVE):
        heads = [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-")
                 for h in re.findall(r"^## (.+)$", FIVE, re.M)]
        assert link in heads, link
