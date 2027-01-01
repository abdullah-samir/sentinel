# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A block that is shorter than the wave its head announces: the real Wi-Fi library and the addition.

The library copies such a block with a length below zero, which is 4 GB, over everything that lies behind
(``struct Blocks`` in src/guard_talk.h). Here its real code gets such blocks, in the emulator: a program
(``blocks.cpp``) plays the receiver, the rest of a frame's way is the library's own. Without the
addition's look at each block the board falls. With it every wrong block goes back, and every good one
still brings its frame and its wave.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import build
from chip import NO_BRAKE, Chip, lines

HERE = Path(__file__).resolve().parent
KINDS = {1: "what is there ends within the 44 bytes behind the wave", 2: "a receipt",
         3: "a short data frame", 4: "a frame that the radio could not read"}
FALLS = (1, 2, 3)                          # of the fourth the library takes the head alone
PATIENCE, MOST = 60.0, 300.0               # seconds for an answer, and for all wrong blocks
ENOUGH, UNDERWAY = 25, 3                   # wrong blocks; frames that may be on their way
STILL = 12.0                               # so long without a word: the board has fallen


def program(addition: Optional[Path] = None, name: str = "blocks") -> Path:
    """The folder of the program: the framework and the real library as in the step "real", and in
    place of the stand-in's own files ours and the addition (``addition``: another object of it)."""
    base = build.Plain(air=False).build()
    joined = addition or base.folder / "joined/guard/guard.o"
    if not joined.exists():
        base.joined()
    folder = base.folder / name
    ours = base.compile(HERE / "blocks.cpp", folder / "blocks.o", ["-fpermissive"])
    own = tuple(f"/src/{name}.cpp.o" for name in ("main", "radio", "air"))
    words: List[str] = []
    for word in base.commands["link"]:
        if word.endswith(own[2]):
            words += [str(ours), str(joined)]
        elif not word.endswith(own):
            words.append(word)
    base.commands = {**base.commands, "link": words}
    names = (build.GUARD / "join/names.txt").read_text().split()
    base.link(folder, [], [n for n in names if not n.startswith("esp_wifi_")])
    return folder


def _last(chip: Chip, kind: str) -> Dict:
    said = lines(bytes(chip.out), kind)
    return json.loads(said[-1]) if said else {}


def _goes_on(chip: Chip, until: Callable[[Dict], bool], most: float = PATIENCE) -> bool:
    """Let it run until ``until(now)``; False: it stands still, has started anew, or never comes there."""
    known, quiet, end = len(chip.out), 0.0, time.monotonic() + most
    while quiet < STILL and time.monotonic() < end:
        chip.turn(0.5)
        quiet = 0.0 if len(chip.out) > known else quiet + 0.5
        known = len(chip.out)
        if chip.starts > 1:
            return False
        if until(_last(chip, "now")):
            return True
    return False


def with_the_look(flash: Path, kind: int) -> Tuple[List[str], str]:
    """Everybody's waves are asked for over the line, as the box does it; then the wrong blocks come."""
    with Chip(flash, speed=NO_BRAKE) as chip:
        chip.boot(PATIENCE)
        if not _last(chip, "library").get("known"):
            return ["the library is not the one that was read"], ""
        for line, answer in ((b"guard on", b'"on":true'), (b"guard waves on", b'"waves":true')):
            if not chip.ask(line, answer, PATIENCE):
                return [f"no answer to '{line.decode()}'"], ""
        if not _goes_on(chip, lambda now: now.get("look") is True):
            return ["the look does not stand in the library's table"], ""
        before = _last(chip, "now")
        chip.say(b"blocks %d\n" % kind)
        on = _goes_on(chip, lambda now: now.get("bad", 0) >= ENOUGH, MOST)
        chip.say(b"blocks 0\n")
        on = on and _goes_on(chip, lambda now, at=_last(chip, "now"): now["played"] > at["played"] + 30)
        now = _last(chip, "now")
        if not on:
            return [f"the board fell after {now.get('bad')} wrong blocks"], ""
        bad: List[str] = []
        good = now["played"] - now["bad"] - before["played"]
        unread = now["bad"] if kind not in FALLS else 0      # these come as well, without a wave
        for what, due in (("frames", good + unread), ("waves", good)):
            if abs(due - (now[what] - before[what])) > UNDERWAY:
                bad.append(f"{now[what] - before[what]} {what} of {due}")
        found = 0 if kind not in FALLS else now["bad"]
        # The line about them comes at once for the first one, then twice a minute.
        said = _last(chip, "guard_blocks")
        if bool(said) != bool(found) or said and not 1 <= said["short"] <= found:
            bad.append(f"it says {said} about {found} wrong blocks")
        if said and (said["odd"] or len(said["last"]) != 8 or
                     int(said["last"][4], 16) >> 8 & 0x3ff != 128):
            bad.append(f"it says something else of the last one: {said}")
        chip.ask(b"guard off", b'"on":false', PATIENCE)
        if not _goes_on(chip, lambda now: now.get("look") is False):
            bad.append("the library's own function is not back after 'guard off'")
        return bad, f"{good} good blocks, {now['bad']} wrong ones"


def without_it(flash: Path, kind: int) -> Tuple[bool, str]:
    """The same blocks, but nobody has asked for waves, so the addition does not look. Did it fall?"""
    with Chip(flash, speed=NO_BRAKE) as chip:
        chip.boot(PATIENCE)
        if not chip.ask(b"guard on", b'"on":true', PATIENCE):
            return False, "no answer to 'guard on'"
        chip.say(b"blocks %d\n" % kind)
        on = _goes_on(chip, lambda now: now.get("bad", 0) >= ENOUGH, MOST)
        now = _last(chip, "now")
        return not on, f"{'went on after' if on else 'fell within'} {now.get('bad', 0) + (not on)} of them"
