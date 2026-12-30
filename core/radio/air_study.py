# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a recording of the live picture shows, in numbers and in plain words.

:func:`study` and :func:`compare` are pure functions; both take a recording as
:func:`core.radio.air_record.load` gives it. The box runs the first one as a program of its own at
low priority, so that ten minutes of air never hold up the board, the dashboard or a scan::

    python -m core.radio.air_study FOLDER-OF-SENTINEL ID

The parts: how busy each place was (here), what was there from when to when (``air_names``), what
changed (``air_changes``), what came back regularly (``air_repeats``), and who used the air, if the
USB adapter listened as well. The words are in ``air_story``. A recording of 5 GHz is another
thing and has a study of its own (``air_five_study``).

A study must rather say nothing than something that is not there. How often it errs was measured
with invented air: ``tests/radio/test_air_study.py``.
"""
from __future__ import annotations

import math
import os
import subprocess
import sys
import time
from pathlib import Path
from statistics import fmean, pvariance
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.radio import air_changes, air_five_study, air_names, air_range, air_record, \
    air_repeats, air_story
from core.radio.air_looks import Looks
from core.radio.air_rules import OWN_MUCH

BUSY = .2                                  # a second counts as busy from this share of looks on
PART = 5                                   # seconds: parts that are held against each other
LEAST = .02                                # of the looks: a smaller difference is not told
LIMIT = 900.0                              # seconds that a study may take. Ten minutes of air need
#                                            ten of a processor, but a busy Pi gives it little
_REPO = Path(__file__).resolve().parents[2]


def study(recording: Dict[str, Any]) -> Dict[str, Any]:
    if recording.get("band") == "5":
        return air_five_study.study(recording)
    looks = Looks(recording)
    names, full = air_names.timeline(recording, looks)
    repeats = [{"lo": 2400 + r.lo, "hi": 2400 + r.hi, "every_s": round(r.every, 2), "met": r.met,
                "rounds": r.rounds} for r in air_repeats.find(looks)]
    events = [{"ms": 1000 * c.second, "lo": 2400 + c.lo, "hi": 2400 + c.hi,
               "before": round(c.before, 3), "after": round(c.after, 3)}
              for c in air_changes.find(looks)]
    reach = air_repeats.reach(looks)
    out = {"v": air_record.VERSION, "id": recording["id"], "busy": _busy(looks), "names": names,
           "full": full, "band": _band(looks, full, recording["own"]),
           "repeats": repeats, "events": events,
           "looked": {"rate": recording["fast"], "seconds": round(looks.length),
                      "silent": round(sum(b - a for a, b, _ in recording["pauses"]) / 1000),
                      # periods between these two would have been found; never more than is true
                      "shortest_s": math.ceil(10 * reach[0]) / 10 if reach else None,
                      "longest_s": math.floor(reach[1]) if reach else None},
           "wifi_heard": _heard(recording["heard"]), "air": _air(recording["air"])}
    return air_story.told(out, recording)


def _band(looks: Looks, full: Sequence[Sequence[int]],
          own: Sequence[Sequence[float]]) -> Optional[Dict[str, Any]]:
    """How much was heard all over the band while nothing else could be told, and whether this
    box itself was sending much then: that alone lights the whole band."""
    there = [x for s, x in looks.seconds.items() if any(a <= 1000 * s < b for a, b in full)]
    total = sum(x.looks for x in there) * len(looks.heard)
    if not total:
        return None
    sent = [share for ms, share in own if any(a <= ms <= b for a, b in full)]
    return {"share": round(sum(x.hits[n] for x in there for n in looks.heard) / total, 4),
            "own": bool(sent) and fmean(sent) >= OWN_MUCH}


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
    parts = {ch: looks.parts(looks.wifi(ch), PART) for ch in air_range.APART}
    calm = air_range.calmest(parts)
    return {"mhz": [[2400 + n, *row((n,))] for n in looks.heard],
            "wifi": [{"channel": ch, "busy": mean, "worst": worst, "seconds": often}
                     for ch, (mean, worst, often) in wifi],
            "calmest": {"channel": calm.channel, "clear": calm.channel is not None,
                        "words": air_story.calmest(calm, _enough(parts))}}


def _enough(parts: Dict[int, List[Optional[float]]]) -> bool:
    return all(sum(v is not None for v in p) >= air_range.FEWEST for p in parts.values())


# --------------------------------------------------------------------------- Wi-Fi
def _heard(rows: Sequence[Sequence[Any]]) -> Optional[Dict[str, Any]]:
    """By the board's big antenna, on its one channel. None when it has told nothing."""
    if not rows:
        return None
    seconds: Dict[int, List[int]] = {}
    for ms, frames, *_ in rows:
        seconds.setdefault(ms // 1000, []).append(frames)
    octets = [b for _, _, b, _ in rows if b is not None]
    kicks = [k for *_, k in rows if k is not None]
    return {"mean": round(fmean(f for _, f, *_ in rows)),
            "most": round(max(map(fmean, seconds.values()))),
            "kb_s": round(fmean(octets) / 1000) if octets else None,
            "kicks": sum(kicks) if kicks else None}


def _air(air: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Who used the channel how long, by the USB adapter."""
    length = (air["to_ms"] - air["from_ms"]) / 1000 if air else 0
    if length < 1:
        return None
    total: Dict[int, List[int]] = {}
    for _, parts in air["seconds"]:
        for who, *numbers in parts:
            row = total.setdefault(who, [0, 0, 0, 0])
            for i, v in enumerate(numbers):
                row[i] += v
    share = {who: row[2] / 1e6 / length for who, row in total.items()}
    own = sorted((who for who in total if who >= 0), key=lambda w: (-share[w], w))
    return {"channel": air["channel"], "free": round(max(0.0, 1 - sum(share.values())), 3),
            "own": [{**air["senders"][w], "share": round(min(1.0, share[w]), 3),
                     "frames": total[w][0]} for w in own],
            "others": round(min(1.0, share.get(-1, 0.0)), 3), "unknown_points": air["points"],
            "seconds": round(length), "untimed": sum(row[3] for row in total.values()),
            "frames": sum(row[0] for row in total.values()), "why": air["why"]}


# --------------------------------------------------------------------------- two recordings
def compare(first: Dict[str, Any], second: Dict[str, Any]) -> Dict[str, Any]:
    """Before and after: where is it busier or calmer now? Two recordings of the same evening
    are never alike, so only what differs far more than each differs in itself is ``clear``. Two of
    different bands cannot be compared: ``ValueError``."""
    if first.get("band", "2.4") != second.get("band", "2.4"):
        raise ValueError("two bands")
    if first.get("band") == "5":
        return air_five_study.compare(first, second)
    a, b = Looks(first), Looks(second)
    both = [n for n in a.heard if n in b.heard]

    def row(places: Sequence[int], least: float) -> List[Any]:
        x, y = ([v for v in looks.parts(places, PART) if v is not None] for looks in (a, b))
        if not x or not y:
            return [None, None, False]
        return [round(fmean(x), 4), round(fmean(y), 4), _clear(x, y, least)]
    wifi = []
    for ch in air_range.WIFI:
        places = [n for n in a.wifi(ch) if n in both]
        if places:
            before, after, clear = row(places, LEAST)
            wifi.append({"channel": ch, "before": before, "after": after, "clear": clear})
    out = {"wifi": wifi, "mhz": [[2400 + n, *row((n,), 1.5 * LEAST)] for n in both]}
    return {**air_story.compared(out, first, second), **out}


def _clear(x: Sequence[float], y: Sequence[float], least: float) -> bool:
    step, low, high = fmean(y) - fmean(x), *sorted((fmean(x), fmean(y)))
    if min(len(x), len(y)) < air_range.FEWEST or abs(step) < least or high < 1.5 * low:
        return False
    a, b = pvariance(x) / (len(x) - 1), pvariance(y) / (len(y) - 1)
    free = (a + b) ** 2 / (a * a / (len(x) - 1) + b * b / (len(y) - 1)) if a + b else 1.0
    # Welch's test, and strict: 13 channels are asked at once
    return air_range.beyond_chance(step, math.sqrt(a + b), free, air_range.IN_2000)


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
