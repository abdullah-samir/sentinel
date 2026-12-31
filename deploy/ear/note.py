# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The last step of build.sh: is the finished program as it should be, and the note about it.

    note.py FOLDER       proves the program in FOLDER (ear.elf, ear.map), or says what is wrong
    note.py FOLDER json  ... and writes ear.json beside the files: what is written where

What is proven: a frame of the Wi-Fi never waits for the flash (the box's own board once lost its
time there), nor does the note of a fall; the program fits; no password, name or address of
anybody can be in it, because the build takes none.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "esp-guard/join"))
import check  # noqa: E402

#: What the box writes on a board, and where. Its settings come behind it: see talk.h.
FILES = (("boot.bin", 0x0, 0x8000), ("table.bin", 0x8000, 0x1000), ("start.bin", 0x9000, 0x7000),
         ("ear.bin", 0x10000, 0x180000))
SETTINGS_AT, SETTINGS_BYTES = 0x310000, 4096
MOST = 1_200_000                           # bytes for the program: a third of a small board's flash
IN_WIFI = ("on_frame", "on_wave", "__wrap_lmacProcessRxSucData")
WHEN_IT_FALLS = ("fell",)
IN_FAST_MEMORY = ("__wrap_panicHandler", "__wrap_xt_unhandled_exception", "esp_restart_noos")


def wrong_ways(folder: Path) -> List[str]:
    """Steps on the way of a frame, or of the note of a fall, that would need the flash."""
    program, link = check.Program(folder / "ear.elf"), check.LinkMap(folder / "ear.map")
    bad: List[str] = []
    for names in (IN_WIFI, WHEN_IT_FALLS):
        starts = [at for at, who in program.functions if check.plain(who) in names]
        if len(starts) < len(names):
            bad.append("not in the program: " + ", ".join(names))
            continue
        ours = link.owner(starts[0])
        rom = [at for name, (at, *_) in program.names.items() if name == "lmacProcessRxSucData"]
        way = check.Way(program, link, ours, starts, rom)      # the chip's own code goes on there
        bad += dict.fromkeys(way.details or way.faults)
    return bad + [f"{name} lies in the flash" for name in IN_FAST_MEMORY
                  if not check.within(program.names[name][0], check.INSIDE[1:])]


def source() -> str:
    """One sum of our own sources: a test compares it, so nobody can forget to build the files in
    image/ anew. guard_radio.h is left out: when the box's board gets a new one, the ears keep
    theirs, which was tried, until somebody builds and tries them again."""
    whole = hashlib.sha256()
    for file in (*sorted((HERE / "src").iterdir()), HERE / "partitions.csv"):
        whole.update(file.name.encode() + b"\0" + file.read_bytes())
    return whole.hexdigest()


def version(text: str) -> int:
    return int(re.findall(r"#define EAR_PROGRAM (\d+)", text)[0])


def note(folder: Path) -> dict:
    files = []
    for name, at, room in FILES:
        data = (folder / name).read_bytes()
        if len(data) > room:
            raise SystemExit(f"{name} is too long: {len(data)} bytes")
        files.append({"name": name, "at": at, "size": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()})
    if files[-1]["size"] > MOST:
        raise SystemExit("the program is longer than it may be")
    return {"version": version((HERE / "src/mind.h").read_text("utf-8")), "chip": "esp32s3",
            "flash": 4 * 1024 * 1024, "files": files,
            "settings": {"at": SETTINGS_AT, "size": SETTINGS_BYTES}, "source": source()}


def main(folder: Path, what: str = "") -> None:
    bad = wrong_ways(folder)
    if bad:
        raise SystemExit("this would have to wait for the flash:\n  " + "\n  ".join(bad))
    if what == "json":
        (folder / "ear.json").write_text(json.dumps(note(folder), indent=1) + "\n", "utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]), *sys.argv[2:3])
