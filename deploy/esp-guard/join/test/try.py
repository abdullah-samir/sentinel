#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Joins the addition to eight small programs that use the system in different ways, through
PlatformIO, in the way the kit does it, and looks whether check.py gives the right answer with and
without the addition.

    try.py WORK_FOLDER [--guard ESP_GUARD_FOLDER] [NAME ...]

The first call builds one small project completely (about 10 minutes); every program then takes a
minute or two. Each one is built in a layer above that project: what the build writes lands in the
layer, the project itself cannot change, there is no network. Needs PlatformIO with the packages
of known.json. Exit 0: every answer was right.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = Path(".pio/build/small")
# Program -> the right answer with the addition, and words that must stand in it.
PROGRAMS: dict[str, tuple[int, tuple[str, ...]]] = {
    "serial0": (0, ("uart_write_bytes: used", "esp_wifi_set_promiscuous_rx_cb: used")),
    "serial": (0, ("uart_driver_delete: used", "esp_wifi_set_promiscuous_rx_cb: used",
                   "esp_wifi_deinit: used")),
    "driver": (0, ("uart_write_bytes_with_break: used", "uart_tx_chars: used",
                   "uart_read_bytes: used")),
    "printing": (0, ("esp_vfs_register_fs: used", "uart_read_bytes: used")),
    "late": (0, ("esp_wifi_set_promiscuous_rx_cb: used", "esp_wifi_get_promiscuous_filter: used",
                 "esp_wifi_set_promiscuous_ctrl_filter: used", "esp_wifi_deinit: used",
                 "esp_wifi_set_csi: used")),
    "elsewhere": (0, ("app_main: used", "come from the same files")),
    "past": (0, ("Note: The old program also writes to the line",)),
    "lto": (2, ("link time optimisation",)),  # already refused when the plain program is noted
}
# $1 the project, $2 the layer, then the command that shall see the project through the layer.
LAYER = """
ip link set lo up &&
mount -t overlay overlay -o "lowerdir=$1,upperdir=$2/new,workdir=$2/work" "$1" && cd "$1" || exit 90
shift 2
exec unshare -U --map-user="$ME" --map-group="$ME" -- "$@"
"""
QUIET = dict(PLATFORMIO_SETTING_ENABLE_TELEMETRY="no", PLATFORMIO_DISABLE_UPGRADE_CHECK="true",
             PLATFORMIO_DISABLE_PROGRESSBAR="true", PLATFORMIO_NO_ANSI="true",
             PLATFORMIO_UPLOAD_PORT="/nonexistent")
KEPT = ("firmware.elf", "firmware.map", "firmware.bin", "guard/guard.o", "guard/guard.ci",
        "guard/flags", "guard/join.json")


def pio(script: Path | None, log: Path) -> int:
    """One build in the folder we stand in, as the kit makes it: no upload, no cleaned folder."""
    env = {**os.environ, **QUIET}
    env.pop("PLATFORMIO_EXTRA_SCRIPTS", None)
    if script:
        env["PLATFORMIO_EXTRA_SCRIPTS"] = f"post:{script}"
    with log.open("a") as out:
        return subprocess.run([str(Path.home() / ".local/bin/pio"), "run", "-e", "small",
                               "-t", "buildprog", "--disable-auto-clean", "-j", "2"],
                              stdout=out, stderr=out, env=env).returncode


def ask(guard: Path, *words: object) -> tuple[int, str]:
    done = subprocess.run([sys.executable, "-B", str(guard / "join/check.py"), *map(str, words)],
                          capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def sums(folder: Path) -> str:
    whole = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        whole.update(f"{path.relative_to(folder)} ".encode())
        whole.update(hashlib.sha256(path.read_bytes()).digest())
    return whole.hexdigest()


def inside(name: str, guard: Path, out: Path) -> dict[str, object]:
    """Runs in the layer, standing in the project: put the program in, build it as it is, note it,
    join, prove."""
    for old in ("src", "lib"):
        shutil.rmtree(old, ignore_errors=True)
    for part in (HERE / "common", HERE / "programs" / name):
        shutil.copytree(part, ".", dirs_exist_ok=True)
    log, before, begun = out / "build.log", out / "before.json", time.monotonic()
    result: dict[str, object] = {"plain_build": pio(None, log)}
    result["parts"], result["said"] = ask(guard, "parts", BUILD, before)
    if result["parts"] == 0:
        result["without"], _ = ask(guard, "prove", BUILD, "--before", before)
        result["joined_build"] = pio(guard / "join/join.py", log)
        result["with"], result["said"] = ask(guard, "prove", BUILD, "--before", before,
                                             "--private", out / "private.txt")
    result["seconds"] = round(time.monotonic() - begun)
    for kept in KEPT:
        if (BUILD / kept).exists():
            shutil.copy(BUILD / kept, out)
    return result


def try_one(name: str, base: Path, guard: Path, work: Path) -> bool:
    layer, out = work / "layer", work / "out" / name
    for folder in (layer, out):
        shutil.rmtree(folder, ignore_errors=True)
    for folder in (layer / "new", layer / "work", out):
        folder.mkdir(parents=True)
    done = subprocess.run(["unshare", "-Urmn", "sh", "-c", LAYER, "sh", str(base), str(layer),
                           sys.executable, "-B", str(Path(__file__).resolve()), str(work),
                           "--guard", str(guard), "--inside", name],
                          env={**os.environ, "ME": str(os.getuid())})
    # The system makes a folder in the layer that nobody may enter.
    subprocess.run(["chmod", "-R", "u+rwX", str(layer)], check=False)
    shutil.rmtree(layer, ignore_errors=True)
    if done.returncode:
        print(f"{name:10} WRONG  nothing ran (exit {done.returncode})", flush=True)
        return False
    result = json.loads((out / "result.json").read_text())
    right, words = PROGRAMS[name]
    good = result["plain_build"] == 0 and all(w in result["said"] for w in words)
    if result["parts"]:
        good = good and result["parts"] == right
        answer = f"refused before anything was joined: {result['parts']}"
    else:
        good = (good and result["without"] == 1 and result["joined_build"] == 0
                and result["with"] == right)
        answer = f"without the addition: {result['without']}, with it: {result['with']}"
    print(f"{name:10} {'right' if good else 'WRONG'}  {answer}, {result['seconds']} s", flush=True)
    if not good:
        print(result["said"], flush=True)
    return good


def main() -> int:
    parser = argparse.ArgumentParser(description="Joins the addition to eight small programs.")
    parser.add_argument("work", type=Path, help="a folder outside of every project")
    parser.add_argument("--guard", type=Path, default=HERE.parent.parent,
                        help="the folder that holds src/ and join/")
    parser.add_argument("--inside", help=argparse.SUPPRESS)
    parser.add_argument("names", nargs="*", metavar="NAME", help=", ".join(PROGRAMS))
    asked = parser.parse_args()
    work, guard = asked.work.resolve(), asked.guard.resolve()
    if asked.inside:
        out = work / "out" / asked.inside
        (out / "result.json").write_text(json.dumps(inside(asked.inside, guard, out), indent=1))
        return 0
    if unknown := set(asked.names) - PROGRAMS.keys():
        parser.error("no such program: " + ", ".join(sorted(unknown)))
    base = work / "base"
    if not (base / BUILD / "firmware.bin").exists():
        for part in (HERE / "common", HERE / "programs/serial0"):
            shutil.copytree(part, base, dirs_exist_ok=True)
        shutil.copy(HERE / "platformio.ini", base)
        os.chdir(base)
        if pio(None, work / "base.log"):
            print("The small project does not build here; see base.log.")
            return 2
    before = sums(base)
    answers = [try_one(name, base, guard, work) for name in asked.names or PROGRAMS]
    same = sums(base) == before
    print("The project below the layers: " + ("every byte as before." if same else "CHANGED."))
    return 0 if all(answers) and same else 1


if __name__ == "__main__":
    sys.exit(main())
