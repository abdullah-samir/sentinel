#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Joins the addition to eight small programs that use the system in different ways, through PlatformIO, in the way
the kit does it, and looks whether check.py gives the right answer with and without the addition.

    try.py WORK_FOLDER [--guard ESP_GUARD_FOLDER] [NAME ...]

The first call builds one small project completely (about 10 minutes); every program then takes a minute or two. Each
one is built in a layer above that project: what the build writes lands in the layer, the project itself cannot
change, there is no network. Needs PlatformIO with the packages of known.json. Exit 0: every answer was right.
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
    "serial": (0, ("uart_driver_delete: used", "esp_wifi_set_promiscuous_rx_cb: used", "esp_wifi_deinit: used")),
    "driver": (0, ("uart_write_bytes_with_break: used", "uart_tx_chars: used", "uart_read_bytes: used")),
    "printing": (0, ("esp_vfs_register_fs: used", "uart_read_bytes: used")),
    "late": (0, ("esp_wifi_set_promiscuous_rx_cb: used", "esp_wifi_set_promiscuous_ctrl_filter: used",
                 "esp_wifi_get_promiscuous_filter: used", "esp_wifi_deinit: used", "esp_wifi_set_csi: used")),
    "elsewhere": (0, ("app_main: used", "come from the same files")),
    "past": (0, ("Note: The old program also writes to the line",)),
    "lto": (1, ("link time optimisation",)),
}
LAYER = """ip link set lo up && mount -t overlay overlay -o "lowerdir=$1,upperdir=$2/new,workdir=$2/work" "$1" && cd "$1" || exit 90
shift 2; exec unshare -U --map-user="$ME" --map-group="$ME" -- "$@" """


def pio(script: Path | None, log: Path) -> int:
    """One build in the folder we stand in, as the kit makes it: never an upload, never a cleaned folder."""
    env = dict(os.environ, PLATFORMIO_SETTING_ENABLE_TELEMETRY="no", PLATFORMIO_NO_ANSI="true", PLATFORMIO_DISABLE_PROGRESSBAR="true",
               PLATFORMIO_DISABLE_UPGRADE_CHECK="true", PLATFORMIO_UPLOAD_PORT="/nonexistent")
    env.pop("PLATFORMIO_EXTRA_SCRIPTS", None)
    if script:
        env["PLATFORMIO_EXTRA_SCRIPTS"] = f"post:{script}"
    with log.open("a") as out:
        return subprocess.run([str(Path.home() / ".local/bin/pio"), "run", "-e", "small", "-t", "buildprog", "--disable-auto-clean", "-j", "2"],
                              stdout=out, stderr=out, env=env).returncode


def ask(guard: Path, *words: str) -> tuple[int, str]:
    done = subprocess.run([sys.executable, "-B", str(guard / "join/check.py"), *words], capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def sums(folder: Path) -> str:
    whole = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        whole.update(f"{path.relative_to(folder)} {hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
    return whole.hexdigest()


def inside(name: str, guard: Path, out: Path) -> int:
    """Runs in the layer, standing in the project: put the program in, build it as it is, note it, join, prove."""
    for old in ("src", "lib"):
        shutil.rmtree(old, ignore_errors=True)
    shutil.copytree(HERE / "programs" / name, ".", dirs_exist_ok=True)
    log, times = out / "build.log", [time.monotonic()]
    result: dict[str, object] = {"plain_build": pio(None, log)}
    times.append(time.monotonic())
    result["parts"], _ = ask(guard, "parts", str(BUILD), str(out / "before.json"))
    result["without"], _ = ask(guard, "prove", str(BUILD), "--before", str(out / "before.json"))
    times.append(time.monotonic())
    result["joined_build"] = pio(guard / "join/join.py", log)
    times.append(time.monotonic())
    result["with"], result["said"] = ask(guard, "prove", str(BUILD), "--before", str(out / "before.json"), "--private", str(out / "private.txt"))
    times.append(time.monotonic())
    for kept in ("guard/guard.o", "guard/flags", "firmware.elf", "firmware.map", "firmware.bin", "guard/join.json", "guard/guard.ci"):
        if (BUILD / kept).exists():
            shutil.copy(BUILD / kept, out)
    result["seconds"] = [round(b - a) for a, b in zip(times, times[1:])]
    (out / "result.json").write_text(json.dumps(result, indent=1))
    return 0


def try_one(name: str, base: Path, guard: Path, work: Path) -> bool:
    layer, out = work / "layer", work / "out" / name
    for folder in (layer, out):
        shutil.rmtree(folder, ignore_errors=True)
    for folder in (layer / "new", layer / "work", out):
        folder.mkdir(parents=True)
    done = subprocess.run(["unshare", "-Urmn", "sh", "-c", LAYER, "sh", str(base), str(layer), sys.executable, "-B", str(Path(__file__).resolve()),
                           str(work), "--guard", str(guard), "--inside", name], env=dict(os.environ, ME=str(os.getuid())))
    subprocess.run(["chmod", "-R", "u+rwX", str(layer)], check=False)  # the layer's own folder comes without rights
    shutil.rmtree(layer, ignore_errors=True)
    if done.returncode:
        print(f"{name:10} FAILED: nothing ran (exit {done.returncode})")
        return False
    result = json.loads((out / "result.json").read_text())
    right, words = PROGRAMS[name]
    good = (result["plain_build"] == 0 and result["parts"] == 0 and result["without"] == 1 and result["joined_build"] == 0
            and result["with"] == right and all(w in result["said"] for w in words))
    print(f"{name:10} {'right ' if good else 'WRONG '} without the addition: {result['without']}, with it: {result['with']}, "
          f"seconds {result['seconds']}", flush=True)
    if not good:
        print(result["said"])
    return good


def main() -> int:
    parser = argparse.ArgumentParser(description="Joins the addition to eight small programs and checks the answers.")
    parser.add_argument("work", type=Path)
    parser.add_argument("--guard", type=Path, default=HERE.parent.parent, help="the folder that holds src/ and join/")
    parser.add_argument("--inside", help=argparse.SUPPRESS)
    parser.add_argument("names", nargs="*", choices=[[], *PROGRAMS], default=[])
    asked = parser.parse_args()
    work, guard = asked.work.resolve(), asked.guard.resolve()
    if asked.inside:
        return inside(asked.inside, guard, work / "out" / asked.inside)
    base = work / "base"
    if not (base / BUILD / "firmware.bin").exists():
        shutil.copytree(HERE / "programs/serial0", base, dirs_exist_ok=True)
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
