# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a recording of the live picture shows, in numbers and in plain words.

:func:`study` and :func:`compare` are pure functions. The box runs the first one as a program of
its own at low priority, so that ten minutes of air never hold up the board, the dashboard or a
scan::

    python -m core.radio.air_study FOLDER-OF-SENTINEL ID
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Sequence

from core.radio import air_range, air_record, files
from core.radio.air_looks import Looks

BUSY = .2                                  # a second counts as busy from this share of looks on
PART = 5                                   # seconds: parts that are compared with each other
LIMIT = 180.0                              # seconds that a study may take
_REPO = Path(__file__).resolve().parents[2]


def study(recording: Dict[str, Any]) -> Dict[str, Any]:
    """``recording``: as :func:`core.radio.air_record.load` gives it."""
    looks = Looks(recording)
    busy = _busy(looks)
    return {"v": air_record.VERSION, "id": recording["id"], "sentence": "It was studied.",
            "more": [], "level": "none", "busy": busy, "names": [], "repeats": [], "events": [],
            "wifi_heard": None, "air": None}


# --------------------------------------------------------------------------- how busy
def _busy(looks: Looks) -> Dict[str, Any]:
    seconds = list(looks.seconds.values())

    def row(places: Sequence[int]) -> List[float]:
        shares = [x.share(places) for x in seconds]
        total = sum(x.looks for x in seconds) * len(places)
        mean = sum(x.hits[n] for x in seconds for n in places) / total if total else 0.0
        return [round(v, 4) for v in (mean, max(shares, default=0.0),
                                      sum(v >= BUSY for v in shares) / max(1, len(shares)))]
    wifi = [(ch, row(looks.wifi(ch))) for ch in air_range.WIFI if looks.wifi(ch)]
    return {"mhz": [[2400 + n, *row((n,))] for n in looks.heard],
            "wifi": [{"channel": ch, "busy": mean, "worst": worst, "seconds": often}
                     for ch, (mean, worst, often) in wifi],
            "calmest": {"channel": None, "clear": False, "words": ""}}


# --------------------------------------------------------------------------- the program
def run(config, id_: str, stopping: Callable[[], bool],
        start: Callable[..., subprocess.Popen] = subprocess.Popen) -> bool:
    """Have it studied by a program of its own, and wait for it. False when it was broken off
    because ``stopping()``. ``RuntimeError`` when it failed."""
    if not air_record.valid_id(id_):
        raise ValueError("not a recording")
    proc = start([sys.executable, "-m", "core.radio.air_study", str(config.root), id_], cwd=_REPO,
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    end = time.monotonic() + LIMIT
    while True:
        try:
            said = proc.communicate(timeout=0.5)[1]
            break
        except subprocess.TimeoutExpired:
            late = time.monotonic() > end
            if late or stopping():
                proc.kill()
                proc.communicate()
                if late:
                    raise RuntimeError("the study took too long") from None
                return False
    if proc.returncode:
        lines = (said or b"").decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError(lines[-1][:200] if lines else f"it ended with {proc.returncode}")
    return True


def write(config, id_: str) -> None:
    """Study this recording and put the result beside it."""
    recording = air_record.load(config, id_)
    air_record.keep_study(config, id_, study(recording) if recording else {
        "v": air_record.VERSION, "id": id_, "failed": "The file is damaged."})


def main(args: Sequence[str]) -> int:
    root, id_ = args
    os.nice(15)
    write(SimpleNamespace(root=Path(root)), id_)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
