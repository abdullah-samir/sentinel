#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Records what the emulated board says, for the tests of the Pi's side.

Run it after a change of the lines (``prove.py joints`` must have built the board before; a
quarter of an hour, more on a busy Pi):

    record.py            -> tests/fixtures/radio/guard_lines.jsonl   every line of the addition
                            tests/fixtures/radio/guard_board.txt     a short talk, old and new lines
                            tests/fixtures/radio/guard_waves.jsonl   the waves of everybody
    record.py waves      -> only the last one

All addresses and names in them are invented (emulator/tape.py).
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "emulator"))

import chip                                                   # noqa: E402
import compare                                                # noqa: E402
from build import BENCH, picture                              # noqa: E402
from compare import Scene                                     # noqa: E402
from scenes import ASKED, HOME, OWN, WAIT, scenes, typed      # noqa: E402

FIXTURES = HERE.parents[2] / "tests/fixtures/radio"


def waves(board: Path) -> bool:
    """Everybody is asked in turn; for two seconds the line is the faster one."""
    scene = compare.calm(Scene("waves", [
        *typed("guard on", OWN, "guard waves on", f"play {len(ASKED)}", "rest 13000",
               "guard waves on", "guard fast", "guard fast", "rest 2000", "guard slow"), WAIT,
        *typed("guard waves off")], "beat=2000 det=400", ASKED,
        ("guard_who", "guard_lines", "guard_shape")))
    talk = compare.play(board, scene, True)
    bad = compare.judge_ours(scene, talk)
    if bad or not talk.finished:
        print("not recorded:", bad or "the run did not end as it should")
        return False
    (FIXTURES / "guard_waves.jsonl").write_bytes(b"".join(talk.ours))
    print(f"{len(talk.ours)} lines about the waves of everybody -> {FIXTURES}")
    return True


def main() -> int:
    chip.end_cleanly()
    board = picture(BENCH / "air/joined")
    if not waves(board):
        return 1
    if sys.argv[1:] == ["waves"]:
        return 0
    whole = compare.calm(scenes()["all lines"])
    talk = compare.play(board, whole, True)
    bad = compare.judge_ours(whole, talk)
    short = compare.play(board, compare.calm(Scene("short", [
        *typed("status", "guard on", OWN, "play 1200", "diag", "search 10", "nonsense"), WAIT,
        *typed("guard proof", "guard off")], "beat=1500 det=400", HOME)), True)
    if bad or not talk.finished or not short.finished or short.unanswered:
        print("not recorded:", bad or "a run did not end as it should")
        return 1
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "guard_lines.jsonl").write_bytes(b"".join(talk.ours))
    (FIXTURES / "guard_board.txt").write_bytes(short.body)
    print(f"{len(talk.ours)} lines, {len(short.body)} bytes of talk -> {FIXTURES}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
